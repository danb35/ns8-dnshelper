// Package dnsops implements the dnshelper operations on top of the optional
// libdns interfaces. It knows nothing about specific providers.
package dnsops

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/libdns/libdns"

	"github.com/danb35/ns8-dnshelper/helper/internal/contract"
	"github.com/danb35/ns8-dnshelper/helper/internal/zonefile"
)

// Capabilities reports which optional libdns interfaces a provider implements.
func Capabilities(p any) contract.Capabilities {
	_, get := p.(libdns.RecordGetter)
	_, app := p.(libdns.RecordAppender)
	_, set := p.(libdns.RecordSetter)
	_, del := p.(libdns.RecordDeleter)
	_, zl := p.(libdns.ZoneLister)
	_, atomic := p.(ChangeApplier)
	return contract.Capabilities{GetRecords: get, AppendRecords: app, SetRecords: set, DeleteRecords: del, ListZones: zl, AtomicChanges: atomic}
}

// Ops runs operations against one provider instance and one zone.
type Ops struct {
	Provider any
	Zone     string   // as given by the caller, with or without trailing dot
	Secrets  []string // credential values, scrubbed from provider error text
	// Resolver and DNSPort are used by CheckPropagation; nil and "" mean the
	// system resolver and port 53. Tests set them.
	Resolver Resolver
	DNSPort  string
	// Before is the zone as read just before a write was attempted (under
	// the zone lock), nil when nothing was written. It is reported whether
	// the write succeeded or not, for the zone snapshots.
	Before []contract.Record
}

type entry struct {
	c contract.Record
	l libdns.Record // as returned by the provider, ProviderData intact
}

func unsupported(what string) *contract.Error {
	return &contract.Error{Code: contract.CodeUnsupported, Message: "the provider package does not support " + what}
}

// read returns the zone's current records.
func (o *Ops) read(ctx context.Context) ([]entry, error) {
	g, ok := o.Provider.(libdns.RecordGetter)
	if !ok {
		return nil, unsupported("reading records")
	}
	recs, err := g.GetRecords(ctx, ZoneFQDN(o.Zone))
	if err != nil {
		return nil, ProviderError(err, o.Secrets)
	}
	z := zoneBare(o.Zone)
	out := make([]entry, 0, len(recs))
	for _, r := range recs {
		c := fromLibdns(r)
		if lc := strings.ToLower(c.Name); lc == z || strings.HasSuffix(lc, "."+z) {
			c.Name = libdns.RelativeName(lc, z)
		}
		// A zone transfer lists the SOA at both ends; drop exact repeats.
		dup := false
		for _, e := range out {
			if e.c == c {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, entry{c: c, l: r})
		}
	}
	return out, nil
}

func plain(es []entry) []contract.Record {
	out := make([]contract.Record, len(es))
	for i, e := range es {
		out[i] = e.c
	}
	return out
}

func lookup(es []entry, r contract.Record) (entry, bool) {
	for _, e := range es {
		if same(e.c, r) {
			return e, true
		}
	}
	return entry{}, false
}

// libFor builds the provider records for recs, reusing the provider's own
// record (with its ProviderData) whenever recs already exist.
func libFor(existing []entry, recs []contract.Record) ([]libdns.Record, error) {
	out := make([]libdns.Record, 0, len(recs))
	for _, r := range recs {
		if e, ok := lookup(existing, r); ok {
			out = append(out, e.l)
			continue
		}
		l, err := toLibdns(r)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

// RecordChecker is implemented by providers that refuse some records for
// reasons known without asking the DNS host (a record type it lacks, a field
// it cannot store, a TTL that differs from the rest of its record set).
// CheckRecords gets the records to add, converted, and the zone's records that
// stay (as the provider returned them, without those the change removes). It
// returns the provider's refusal, a contract.Error with code "unsupported" or
// "invalid_request" (any other error is reported as a provider error). It must
// not call the DNS host.
type RecordChecker interface {
	CheckRecords(zone string, add, keep []libdns.Record) error
}

// checkAdditions checks that every record to add converts to a libdns record
// (an A record's address parses, an MX has a preference, ...) and that the
// provider takes it (RecordChecker). Called right after planning, so such a
// record is refused before anything is written, and by a dry run too:
// otherwise the delete-and-append path would find it only after deleting the
// records it replaces (issue #170).
func (o *Ops) checkAdditions(es []entry, plan Plan) error {
	libs := make([]libdns.Record, 0, len(plan.Add))
	for _, r := range plan.Add {
		l, err := toLibdns(r)
		if err != nil {
			return err
		}
		libs = append(libs, l)
	}
	c, ok := o.Provider.(RecordChecker)
	if !ok || len(libs) == 0 {
		return nil
	}
	var keep []libdns.Record
	for _, e := range es {
		if !contains(plan.Remove, e.c) {
			keep = append(keep, e.l)
		}
	}
	if err := c.CheckRecords(ZoneFQDN(o.Zone), libs, keep); err != nil {
		return ProviderError(err, o.Secrets)
	}
	return nil
}

// reported is what a provider says it wrote, or, when its package returns
// records without a name or type (some do), what was asked for: a response
// must never hold a record that fails the action's output schema.
func reported(done []libdns.Record, planned []contract.Record) []contract.Record {
	out := fromLibdnsAll(done)
	for _, r := range out {
		if r.Name == "" || r.Type == "" {
			return nonNil(planned)
		}
	}
	return out
}

func nonNil(r []contract.Record) []contract.Record {
	if r == nil {
		return []contract.Record{}
	}
	return r
}

func fromLibdnsAll(rs []libdns.Record) []contract.Record {
	out := make([]contract.Record, 0, len(rs))
	for _, r := range rs {
		out = append(out, fromLibdns(r))
	}
	return out
}

func changes(p Plan) *contract.Changes {
	return &contract.Changes{Add: nonNil(p.Add), Remove: nonNil(p.Remove)}
}

// GetRecords lists the zone's records, optionally filtered.
func (o *Ops) GetRecords(ctx context.Context, f *contract.Filter) (contract.Response, error) {
	es, err := o.read(ctx)
	if err != nil {
		return contract.Response{}, err
	}
	var out []contract.Record
	for _, e := range es {
		if f != nil && f.Name != "" && e.c.Name != normName(f.Name) {
			continue
		}
		if f != nil && f.Type != "" && e.c.Type != strings.ToUpper(f.Type) {
			continue
		}
		out = append(out, e.c)
	}
	return contract.Response{OK: true, Records: nonNil(out)}, nil
}

// AppendRecords adds records that are not already present.
func (o *Ops) AppendRecords(ctx context.Context, input []contract.Record, dryRun bool) (contract.Response, error) {
	app, ok := o.Provider.(libdns.RecordAppender)
	if !ok {
		return contract.Response{}, unsupported("appending records")
	}
	in, err := NormalizeAll(o.Zone, input)
	if err != nil {
		return contract.Response{}, err
	}
	es, err := o.read(ctx)
	if err != nil {
		return contract.Response{}, err
	}
	plan, err := PlanAppend(plain(es), in)
	if err != nil {
		return contract.Response{}, err
	}
	if err := CheckAfter(o.Zone, plan); err != nil {
		return contract.Response{}, err
	}
	if err := o.checkAdditions(es, plan); err != nil {
		return contract.Response{}, err
	}
	resp := contract.Response{OK: true, DryRun: dryRun, Records: []contract.Record{}, Changes: changes(plan)}
	if dryRun || len(plan.Add) == 0 {
		return resp, nil
	}
	o.Before = plain(es)
	libs, err := libFor(nil, plan.Add)
	if err != nil {
		return contract.Response{}, err
	}
	done, err := app.AppendRecords(ctx, ZoneFQDN(o.Zone), libs)
	if err != nil {
		return contract.Response{}, ProviderError(err, o.Secrets)
	}
	resp.Records = reported(done, plan.Add)
	return resp, nil
}

// SetRecords replaces or merges RRsets. See contract.ModeMerge and ModeRRset.
//
// The change is computed here and applied as DeleteRecords + AppendRecords
// rather than SetRecords: provider packages do not agree on what SetRecords
// does (Cloudflare's updates one record per input by name and type, and fails
// when the RRset has several members). SetRecords is used only for providers
// that cannot delete or append.
func (o *Ops) SetRecords(ctx context.Context, input []contract.Record, mode string, replacePrefixes []string, dryRun bool) (contract.Response, error) {
	app, canApp := o.Provider.(libdns.RecordAppender)
	_, canDel := o.Provider.(libdns.RecordDeleter)
	set, canSet := o.Provider.(libdns.RecordSetter)
	if !(canApp && canDel) && !canSet {
		return contract.Response{}, unsupported("setting records")
	}
	in, err := NormalizeAll(o.Zone, input)
	if err != nil {
		return contract.Response{}, err
	}
	es, err := o.read(ctx)
	if err != nil {
		return contract.Response{}, err
	}
	plan, err := PlanSet(plain(es), in, mode, replacePrefixes)
	if err != nil {
		return contract.Response{}, err
	}
	if err := CheckAfter(o.Zone, plan); err != nil {
		return contract.Response{}, err
	}
	if err := o.checkAdditions(es, plan); err != nil {
		return contract.Response{}, err
	}
	resp := contract.Response{OK: true, DryRun: dryRun, Records: []contract.Record{}, Changes: changes(plan)}
	if dryRun || plan.Empty() {
		return resp, nil
	}
	o.Before = plain(es)

	if !(canApp && canDel) {
		libs, err := libFor(es, plan.Desired)
		if err != nil {
			return contract.Response{}, err
		}
		done, err := set.SetRecords(ctx, ZoneFQDN(o.Zone), libs)
		if err != nil {
			return contract.Response{}, ProviderError(err, o.Secrets)
		}
		resp.Records = reported(done, plan.Desired)
		return resp, nil
	}

	done, err := o.applyPlan(ctx, es, plan, app)
	if err != nil {
		return contract.Response{}, err
	}
	resp.Records = done
	return resp, nil
}

// applyPlan writes a plan as DeleteRecords, a check that the deletion took
// effect, then AppendRecords. If a step fails after records were removed, the
// removed records are put back.
func (o *Ops) applyPlan(ctx context.Context, es []entry, plan Plan, app libdns.RecordAppender) ([]contract.Record, error) {
	del := o.Provider.(libdns.RecordDeleter)
	zone := ZoneFQDN(o.Zone)
	if len(plan.Remove) > 0 {
		var old []libdns.Record
		for _, r := range plan.Remove {
			if e, ok := lookup(es, r); ok {
				old = append(old, e.l)
			}
		}
		if _, err := del.DeleteRecords(ctx, zone, old); err != nil {
			// Some may be gone already (a provider deleting one record per
			// request). Put those back: the write is all or nothing.
			return nil, o.restoreMissing(ctx, app, plan.Remove, ProviderError(err, o.Secrets))
		}
		if err := o.verifyRemoved(ctx, plan.Remove); err != nil {
			// Nothing has been added yet. Put back whatever did get removed.
			return nil, o.restoreMissing(ctx, app, plan.Remove, err)
		}
	}
	if len(plan.Add) > 0 {
		libs, err := libFor(nil, plan.Add)
		if err == nil {
			var done []libdns.Record
			if done, err = app.AppendRecords(ctx, zone, libs); err == nil {
				return reported(done, plan.Add), nil
			}
			err = ProviderError(err, o.Secrets)
		}
		return nil, o.restore(ctx, app, plan.Remove, err)
	}
	return []contract.Record{}, nil
}

// ChangeApplier is implemented by providers that can write a whole
// apply-changes change in one request the DNS host applies entirely or not
// at all. remove holds records as the provider returned them. It returns the
// added records.
type ChangeApplier interface {
	ApplyChanges(ctx context.Context, zone string, remove, add []libdns.Record) ([]libdns.Record, error)
}

// ApplyChanges removes exact existing records and adds new ones as one
// planned change (see PlanChanges). It works with every provider that can
// read records and either append and delete, or set record sets; a provider
// implementing ChangeApplier gets the change in one atomic write.
func (o *Ops) ApplyChanges(ctx context.Context, remove, add []contract.Record, dryRun bool) (contract.Response, error) {
	atomic, canAtomic := o.Provider.(ChangeApplier)
	app, canApp := o.Provider.(libdns.RecordAppender)
	_, canDel := o.Provider.(libdns.RecordDeleter)
	set, canSet := o.Provider.(libdns.RecordSetter)
	if !canAtomic && !(canApp && canDel) && !canSet {
		return contract.Response{}, unsupported("changing records")
	}
	if len(remove) == 0 && len(add) == 0 {
		return contract.Response{}, invalid("nothing to change: give records to remove or add")
	}
	rm, err := NormalizeAll(o.Zone, remove)
	if err != nil {
		return contract.Response{}, err
	}
	ad, err := NormalizeAll(o.Zone, add)
	if err != nil {
		return contract.Response{}, err
	}
	es, err := o.read(ctx)
	if err != nil {
		return contract.Response{}, err
	}
	plan, err := PlanChanges(plain(es), rm, ad)
	if err != nil {
		return contract.Response{}, err
	}
	if err := CheckAfter(o.Zone, plan); err != nil {
		return contract.Response{}, err
	}
	if err := o.checkAdditions(es, plan); err != nil {
		return contract.Response{}, err
	}
	resp := contract.Response{OK: true, DryRun: dryRun, Records: []contract.Record{}, Changes: changes(plan)}
	if dryRun || plan.Empty() {
		return resp, nil
	}
	o.Before = plain(es)

	switch {
	case canAtomic:
		var old []libdns.Record
		for _, r := range plan.Remove {
			if e, ok := lookup(es, r); ok {
				old = append(old, e.l)
			}
		}
		libs, err := libFor(nil, plan.Add)
		if err != nil {
			return contract.Response{}, err
		}
		done, err := atomic.ApplyChanges(ctx, ZoneFQDN(o.Zone), old, libs)
		if err != nil {
			return contract.Response{}, ProviderError(err, o.Secrets)
		}
		resp.Records = reported(done, plan.Add)
	case canApp && canDel:
		done, err := o.applyPlan(ctx, es, plan, app)
		if err != nil {
			return contract.Response{}, err
		}
		resp.Records = done
	default:
		// Only SetRecords: rewrite every touched record set with its new
		// members. An emptied set cannot be expressed that way.
		touched := map[string]bool{}
		for _, r := range append(append([]contract.Record{}, plan.Remove...), plan.Add...) {
			touched[groupKey(r)] = true
		}
		var desired []contract.Record
		for _, r := range plan.After {
			if touched[groupKey(r)] {
				desired = append(desired, r)
			}
		}
		left := map[string]bool{}
		for _, r := range desired {
			left[groupKey(r)] = true
		}
		for k := range touched {
			if !left[k] {
				return contract.Response{}, unsupported("removing every record of a name and type")
			}
		}
		libs, err := libFor(es, desired)
		if err != nil {
			return contract.Response{}, err
		}
		done, err := set.SetRecords(ctx, ZoneFQDN(o.Zone), libs)
		if err != nil {
			return contract.Response{}, ProviderError(err, o.Secrets)
		}
		resp.Records = reported(done, desired)
	}
	return resp, nil
}

// DiffRecords reports, as Changes, what apply-changes would have to remove
// and add to make the zone equal to target. It writes nothing.
func (o *Ops) DiffRecords(ctx context.Context, target []contract.Record, mode string) (contract.Response, error) {
	tg, err := NormalizeAll(o.Zone, target)
	if err != nil {
		return contract.Response{}, err
	}
	es, err := o.read(ctx)
	if err != nil {
		return contract.Response{}, err
	}
	plan := PlanDiff(plain(es), tg)
	if mode == contract.ModeAdd {
		plan = PlanDiffAdd(plain(es), tg)
	}
	return contract.Response{OK: true, Records: []contract.Record{}, Changes: changes(plan)}, nil
}

// ExportZone writes the zone as a zone file.
func (o *Ops) ExportZone(ctx context.Context) (contract.Response, error) {
	es, err := o.read(ctx)
	if err != nil {
		return contract.Response{}, err
	}
	return contract.Response{OK: true, Records: []contract.Record{}, Text: zonefile.Export(o.Zone, plain(es))}, nil
}

// verifyRemoved re-reads the zone and fails if any of removed is still there.
// Providers differ in what DeleteRecords returns, and some delete nothing yet
// report success when their matching does not fit the record, so the zone
// itself is the only reliable witness.
func (o *Ops) verifyRemoved(ctx context.Context, removed []contract.Record) error {
	es, err := o.read(ctx)
	if err != nil {
		return err
	}
	left := 0
	for _, r := range removed {
		if contains(plain(es), r) {
			left++
		}
	}
	if left > 0 {
		return &contract.Error{Code: contract.CodeProviderError,
			Message: fmt.Sprintf("the provider reported success but %d record(s) that should have been deleted are still in the zone", left)}
	}
	return nil
}

// restoreMissing re-adds those of removed that are no longer in the zone.
func (o *Ops) restoreMissing(ctx context.Context, app libdns.RecordAppender, removed []contract.Record, cause error) error {
	es, err := o.read(context.WithoutCancel(ctx))
	if err != nil {
		return cause
	}
	var gone []contract.Record
	for _, r := range removed {
		if !contains(plain(es), r) {
			gone = append(gone, r)
		}
	}
	return o.restore(ctx, app, gone, cause)
}

// restore puts back records removed by a write whose next step failed, and
// returns the error to report. It does not say whether the zone is as it was:
// Settle finds that out by reading the zone again.
func (o *Ops) restore(ctx context.Context, app libdns.RecordAppender, removed []contract.Record, cause error) error {
	if len(removed) == 0 {
		return cause
	}
	var back []libdns.Record
	for _, r := range removed {
		if l, err := toLibdns(r); err == nil {
			back = append(back, l)
		}
	}
	if _, err := app.AppendRecords(context.WithoutCancel(ctx), ZoneFQDN(o.Zone), back); err != nil {
		return &contract.Error{Code: contract.CodeProviderError,
			Message: "the write failed halfway and the removed records could not be restored"}
	}
	return cause
}

// settleTimeout bounds the read after a failed write. The caller allows the
// helper 30 s beyond its own timeout, and a write often fails by timing out.
const settleTimeout = 20 * time.Second

// Settle is called when a write failed after the zone was read for it
// (o.Before is set). Provider packages write record by record, and a request
// can fail after the DNS host applied it, so a failed write may have changed
// part of the zone. Settle reads the zone again and compares it with Before:
// it returns the outcome, what changed (for OutcomeChanged), and the error to
// report, which says the same in words. It never deletes what a failed write
// added: the zone may also hold changes made elsewhere.
func (o *Ops) Settle(ctx context.Context, cause error) (string, *contract.Changes, error) {
	ce := &contract.Error{Code: contract.CodeProviderError, Message: "internal error"}
	errors.As(cause, &ce)
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), settleTimeout)
	defer cancel()
	es, err := o.read(rctx)
	if err != nil {
		return contract.OutcomeUnknown, nil, &contract.Error{Code: ce.Code,
			Message: ce.Message + " (the zone could not be read again, so part of the change may have been made; check the zone)"}
	}
	ch := zoneChanges(o.Before, plain(es))
	if len(ch.Add) == 0 && len(ch.Remove) == 0 {
		return contract.OutcomeUnchanged, nil, &contract.Error{Code: ce.Code,
			Message: ce.Message + " (the zone was left unchanged)"}
	}
	return contract.OutcomeChanged, ch, &contract.Error{Code: ce.Code,
		Message: fmt.Sprintf("%s (part of the change was made: the zone now has %d record(s) added and %d removed; check the zone)",
			ce.Message, len(ch.Add), len(ch.Remove))}
}

// zoneChanges lists what after has that before lacks and the reverse,
// comparing name, type and value: a TTL a DNS host stores differently from
// the one asked for is no change. SOA and apex NS are left out, as in every
// plan (a serial moves with any write).
func zoneChanges(before, after []contract.Record) *contract.Changes {
	ch := &contract.Changes{Add: []contract.Record{}, Remove: []contract.Record{}}
	in := func(list []contract.Record) map[string]bool {
		m := map[string]bool{}
		for _, r := range list {
			m[key(r)] = true
		}
		return m
	}
	had, has := in(before), in(after)
	seen := map[string]bool{}
	for _, r := range after {
		if k := key(r); checkForbidden(r) == nil && !had[k] && !seen[k] {
			seen[k] = true
			ch.Add = append(ch.Add, r)
		}
	}
	for _, r := range before {
		if k := key(r); checkForbidden(r) == nil && !has[k] && !seen[k] {
			seen[k] = true
			ch.Remove = append(ch.Remove, r)
		}
	}
	return ch
}

// DeleteRecords removes existing records matching the input. Deleting
// something that is not there is not an error.
func (o *Ops) DeleteRecords(ctx context.Context, input []contract.Record, dryRun bool) (contract.Response, error) {
	del, ok := o.Provider.(libdns.RecordDeleter)
	if !ok {
		return contract.Response{}, unsupported("deleting records")
	}
	in := make([]contract.Record, 0, len(input))
	for _, r := range input {
		n, err := Normalize(o.Zone, r)
		if err != nil {
			return contract.Response{}, err
		}
		in = append(in, n)
	}
	es, err := o.read(ctx)
	if err != nil {
		return contract.Response{}, err
	}
	plan, err := PlanDelete(plain(es), in)
	if err != nil {
		return contract.Response{}, err
	}
	resp := contract.Response{OK: true, DryRun: dryRun, Records: []contract.Record{}, Changes: changes(plan)}
	if dryRun || len(plan.Remove) == 0 {
		return resp, nil
	}
	o.Before = plain(es)
	var libs []libdns.Record
	for _, r := range plan.Remove {
		if e, ok := lookup(es, r); ok {
			libs = append(libs, e.l)
		}
	}
	if _, err := del.DeleteRecords(ctx, ZoneFQDN(o.Zone), libs); err != nil {
		return contract.Response{}, ProviderError(err, o.Secrets)
	}
	if err := o.verifyRemoved(ctx, plan.Remove); err != nil {
		return contract.Response{}, err
	}
	// what was verified removed: provider packages differ in what
	// DeleteRecords returns (Cloudflare's lack the type)
	resp.Records = nonNil(plan.Remove)
	return resp, nil
}

// ListZones returns the zones the credentials can see, sorted, as bare names.
func (o *Ops) ListZones(ctx context.Context) (contract.Response, error) {
	zl, ok := o.Provider.(libdns.ZoneLister)
	if !ok {
		return contract.Response{}, unsupported("listing zones")
	}
	zones, err := zl.ListZones(ctx)
	if err != nil {
		return contract.Response{}, ProviderError(err, o.Secrets)
	}
	out := make([]string, 0, len(zones))
	for _, z := range zones {
		out = append(out, zoneBare(z.Name))
	}
	sort.Strings(out)
	return contract.Response{OK: true, Records: []contract.Record{}, Zones: out}, nil
}

// Validate checks that the credentials work for the zone. It is read-only
// unless writeTest is set, in which case it also creates and deletes a
// throwaway TXT record.
func (o *Ops) Validate(ctx context.Context, writeTest bool) (contract.Response, error) {
	v := contract.Validation{WriteTest: "skipped"}
	viaList := false
	if zl, ok := o.Provider.(libdns.ZoneLister); ok {
		// A zone-scoped token may be refused the zone list; then fall back
		// to reading the zone itself.
		if zones, err := zl.ListZones(ctx); err == nil {
			viaList = true
			v.Method = "list-zones"
			found := false
			for _, z := range zones {
				if zoneBare(z.Name) == zoneBare(o.Zone) {
					found = true
				}
			}
			if !found {
				return contract.Response{}, &contract.Error{Code: contract.CodeZoneNotFound,
					Message: "the credentials are valid but do not give access to zone " + zoneBare(o.Zone)}
			}
			v.ZoneFound = true
		}
	}
	if !viaList {
		v.Method = "get-records"
		if _, err := o.read(ctx); err != nil {
			return contract.Response{}, err
		}
		v.ZoneFound = true
	}
	if writeTest {
		v.WriteTest = "failed"
		if err := o.writeProbe(ctx); err != nil {
			return contract.Response{}, err
		}
		v.WriteTest = "passed"
	}
	caps := Capabilities(o.Provider)
	return contract.Response{OK: true, Records: []contract.Record{}, Validation: &v, Capabilities: &caps}, nil
}

func (o *Ops) writeProbe(ctx context.Context) error {
	if _, ok := o.Provider.(libdns.RecordAppender); !ok {
		return unsupported("appending records")
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	probe := contract.Record{Name: "_dnshelper-test-" + hex.EncodeToString(b[:]), Type: "TXT", TTL: 300, Data: "dnshelper write test"}
	if _, err := o.AppendRecords(ctx, []contract.Record{probe}, false); err != nil {
		return err
	}
	// Clean up even if the caller's context was cancelled meanwhile. The TTL is
	// left out of the delete: some providers raise a short TTL to their own
	// minimum, and a stated TTL must match exactly.
	probe.TTL = 0
	if _, err := o.DeleteRecords(context.WithoutCancel(ctx), []contract.Record{probe}, false); err != nil {
		return &contract.Error{Code: contract.CodeProviderError,
			Message: "write test record " + probe.Name + " was created but could not be removed; delete it manually"}
	}
	return nil
}

// authRe is a heuristic: provider packages do not export typed errors.
var authRe = regexp.MustCompile(`\b(401|403)\b|unauthori[sz]ed|forbidden|authentication|invalid (api )?token|bad credentials`)

// zoneRe matches the answers providers give for a domain they do not host.
var zoneRe = regexp.MustCompile(`unknown_domain`)

// ProviderError converts an error from a provider package into a structured
// error whose message cannot leak the credentials.
func ProviderError(err error, secrets []string) *contract.Error {
	var ce *contract.Error
	if errors.As(err, &ce) {
		return ce
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &contract.Error{Code: contract.CodeTimeout, Message: "the DNS provider did not answer in time"}
	}
	msg := err.Error()
	low := strings.ToLower(msg)
	if authRe.MatchString(low) {
		return &contract.Error{Code: contract.CodeAuthFailed,
			Message: "the DNS provider rejected the credentials, or they lack permission for this zone"}
	}
	if zoneRe.MatchString(low) {
		return &contract.Error{Code: contract.CodeZoneNotFound, Message: "the DNS provider does not host this zone"}
	}
	for _, s := range secrets {
		if len(s) >= 4 {
			msg = strings.ReplaceAll(msg, s, "***")
		}
	}
	if len(msg) > 300 {
		msg = msg[:300] + "..."
	}
	return &contract.Error{Code: contract.CodeProviderError, Message: "provider request failed: " + msg}
}
