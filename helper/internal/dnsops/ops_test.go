package dnsops

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/libdns/libdns"

	"github.com/danb35/ns8-dnshelper/helper/internal/contract"
	"github.com/danb35/ns8-dnshelper/helper/internal/fakedns"
)

const zone = "example.com"

func rec(name, typ, data string) contract.Record {
	return contract.Record{Name: name, Type: typ, Data: data}
}

func newOps(f *fakedns.Fake) *Ops { return &Ops{Provider: f, Zone: zone} }

func txt(name, text string) libdns.Record {
	return libdns.TXT{Name: name, TTL: 300 * time.Second, Text: text}
}

// ok unwraps a (Response, error) call result, failing the test on error:
// ok(t)(o.GetRecords(ctx, nil)).
func ok(t *testing.T) func(contract.Response, error) contract.Response {
	return func(r contract.Response, err error) contract.Response {
		t.Helper()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		return r
	}
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var ce *contract.Error
	if !errors.As(err, &ce) || ce.Code != code {
		t.Fatalf("want error code %q, got %v", code, err)
	}
}

func dataOf(rs []contract.Record) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.Name+" "+r.Type+" "+r.Data)
	}
	return out
}

func TestLongTXTIsPassedWholeAndChunkedByTheProvider(t *testing.T) {
	// A 2048-bit DKIM public key record is about 400 bytes.
	dkim := "v=DKIM1; k=rsa; p=" + strings.Repeat("MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A", 12)
	if len(dkim) <= 255 {
		t.Fatal("test value must exceed one TXT string")
	}
	f := fakedns.New(zone)
	o := newOps(f)
	ok(t)(o.AppendRecords(context.Background(), []contract.Record{rec("mail._domainkey", "TXT", dkim)}, false))

	// The fake, like a real provider, split it...
	if got := f.Chunks("mail._domainkey"); len(got) != 1 || got[0] != 2 {
		t.Fatalf("provider should have stored 2 strings, got %v", got)
	}
	// ...but the caller sees one unquoted string again.
	r := ok(t)(o.GetRecords(context.Background(), &contract.Filter{Name: "mail._domainkey"}))
	if len(r.Records) != 1 || r.Records[0].Data != dkim {
		t.Fatalf("round trip changed the value: %+v", r.Records)
	}
	// And it is handed to the provider unsplit and unquoted.
	var appendCall fakedns.Call
	for _, c := range f.Calls {
		if c.Op == "append" {
			appendCall = c
		}
	}
	if got := appendCall.Records[0].RR().Data; got != dkim {
		t.Fatalf("provider received a modified value: %q", got)
	}
}

func TestQuotedTXTIsRejected(t *testing.T) {
	_, err := newOps(fakedns.New(zone)).AppendRecords(context.Background(), []contract.Record{rec("@", "TXT", `"v=spf1 -all"`)}, false)
	wantCode(t, err, contract.CodeInvalidRequest)
}

func TestNamesMustBeRelative(t *testing.T) {
	for _, n := range []string{"www.example.com", "example.com", "www.", ""} {
		_, err := newOps(fakedns.New(zone)).AppendRecords(context.Background(), []contract.Record{rec(n, "A", "192.0.2.1")}, true)
		wantCode(t, err, contract.CodeInvalidRequest)
	}
}

func TestCNAMEConflicts(t *testing.T) {
	ctx := context.Background()
	newFake := func() *fakedns.Fake {
		f := fakedns.New(zone)
		f.Seed(libdns.Address{Name: "www", IP: netip.MustParseAddr("192.0.2.1")},
			libdns.CNAME{Name: "alias", Target: "www.example.com."})
		return f
	}
	cases := []struct {
		name string
		call func(o *Ops) error
	}{
		{"CNAME over existing A", func(o *Ops) error {
			_, err := o.AppendRecords(ctx, []contract.Record{rec("www", "CNAME", "other.example.net.")}, false)
			return err
		}},
		{"A next to existing CNAME", func(o *Ops) error {
			_, err := o.AppendRecords(ctx, []contract.Record{rec("alias", "A", "192.0.2.9")}, false)
			return err
		}},
		{"CNAME at apex", func(o *Ops) error {
			_, err := o.AppendRecords(ctx, []contract.Record{rec("@", "CNAME", "www.example.com.")}, false)
			return err
		}},
		{"two CNAMEs in one request", func(o *Ops) error {
			_, err := o.AppendRecords(ctx, []contract.Record{rec("x", "CNAME", "a.example.net."), rec("x", "CNAME", "b.example.net.")}, false)
			return err
		}},
		{"set CNAME where TXT exists", func(o *Ops) error {
			_, err := o.SetRecords(ctx, []contract.Record{rec("www", "CNAME", "a.example.net.")}, "", nil, false)
			return err
		}},
		{"SRV target is a CNAME", func(o *Ops) error {
			_, err := o.AppendRecords(ctx, []contract.Record{rec("_sip._tcp", "SRV", "10 5 5060 alias.example.com.")}, false)
			return err
		}},
		{"MX target is a CNAME", func(o *Ops) error {
			_, err := o.AppendRecords(ctx, []contract.Record{rec("@", "MX", "10 alias.example.com.")}, false)
			return err
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFake()
			wantCode(t, c.call(newOps(f)), contract.CodeConflict)
			for _, op := range f.Ops() {
				if op != "get" {
					t.Fatalf("a conflicting request must not write, calls: %v", f.Ops())
				}
			}
		})
	}
}

func TestExistingProblemsElsewhereDoNotBlockUnrelatedChanges(t *testing.T) {
	f := fakedns.New(zone)
	f.Seed(libdns.CNAME{Name: "bad", Target: "a.example.net."}, libdns.TXT{Name: "bad", Text: "already broken"})
	_, err := newOps(f).AppendRecords(context.Background(), []contract.Record{rec("ok", "TXT", "fine")}, false)
	if err != nil {
		t.Fatal(err)
	}
}

func TestAppendIsIdempotentAndDryRunWritesNothing(t *testing.T) {
	ctx := context.Background()
	f := fakedns.New(zone)
	o := newOps(f)
	in := []contract.Record{rec("@", "TXT", "site-verification=abc")}

	r := ok(t)(o.AppendRecords(ctx, in, true))
	if !r.DryRun || len(r.Changes.Add) != 1 {
		t.Fatalf("dry run should report one addition: %+v", r)
	}
	if got := f.Ops(); len(got) != 1 || got[0] != "get" {
		t.Fatalf("dry run must only read, calls: %v", got)
	}
	ok(t)(o.AppendRecords(ctx, in, false))
	r = ok(t)(o.AppendRecords(ctx, in, false))
	if len(r.Changes.Add) != 0 {
		t.Fatalf("second append should be a no-op: %+v", r.Changes)
	}
	all := ok(t)(o.GetRecords(ctx, nil))
	if len(all.Records) != 1 {
		t.Fatalf("want 1 record, got %v", dataOf(all.Records))
	}
}

func apexZone() *fakedns.Fake {
	f := fakedns.New(zone)
	f.Seed(
		txt("@", "site-verification=abc"),
		txt("@", "v=spf1 include:old.example.net -all"),
		libdns.NS{Name: "@", Target: "ns1.example.net."},
	)
	return f
}

func TestSetRecordsMergeKeepsOtherApexTXT(t *testing.T) {
	ctx := context.Background()
	f := apexZone()
	o := newOps(f)
	spf := rec("@", "TXT", "v=spf1 include:new.example.net -all")

	r := ok(t)(o.SetRecords(ctx, []contract.Record{spf}, "", []string{"v=spf1"}, false))
	if len(r.Changes.Add) != 1 || len(r.Changes.Remove) != 1 || !strings.HasPrefix(r.Changes.Remove[0].Data, "v=spf1") {
		t.Fatalf("expected the old SPF to be replaced: %+v", r.Changes)
	}
	all := ok(t)(o.GetRecords(ctx, &contract.Filter{Type: "TXT"}))
	got := dataOf(all.Records)
	if len(got) != 2 || !contains2(got, "@ TXT site-verification=abc") || !contains2(got, "@ TXT "+spf.Data) {
		t.Fatalf("merge must keep the verification record and hold the new SPF, got %v", got)
	}
	// The apex NS is untouched.
	if ns := ok(t)(o.GetRecords(ctx, &contract.Filter{Type: "NS"})); len(ns.Records) != 1 {
		t.Fatal("apex NS was disturbed")
	}
}

func contains2(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestSetRecordsMergeWithoutPrefixAddsAlongside(t *testing.T) {
	ctx := context.Background()
	f := apexZone()
	r := ok(t)(newOps(f).SetRecords(ctx, []contract.Record{rec("@", "TXT", "another=1")}, contract.ModeMerge, nil, false))
	if len(r.Changes.Remove) != 0 || len(r.Changes.Add) != 1 {
		t.Fatalf("%+v", r.Changes)
	}
	// Applied as an append of just the new record: the existing members are
	// never rewritten.
	if ops := f.Ops(); len(ops) != 2 || ops[1] != "append" {
		t.Fatalf("calls: %v", ops)
	}
	if got := len(ok(t)(newOps(f).GetRecords(ctx, &contract.Filter{Type: "TXT"})).Records); got != 3 {
		t.Fatalf("want 3 TXT records, got %d", got)
	}
}

func TestSetRecordsAppliesAsDeleteThenAppendWithProviderRecords(t *testing.T) {
	f := apexZone()
	ok(t)(newOps(f).SetRecords(context.Background(), []contract.Record{rec("@", "TXT", "v=spf1 -all")}, "", []string{"v=spf1"}, false))
	ops := f.Ops()
	// get, delete, get (verify the delete), append
	if len(ops) != 4 || ops[1] != "delete" || ops[2] != "get" || ops[3] != "append" {
		t.Fatalf("calls: %v", ops)
	}
	del := f.Calls[1]
	if len(del.Records) != 1 || del.Records[0].(libdns.TXT).ProviderData == nil {
		t.Fatalf("delete must be handed the provider's own record: %+v", del.Records)
	}
}

func TestSetRecordsFallsBackToSetWhenProviderCannotDeleteOrAppend(t *testing.T) {
	f := apexZone()
	o := &Ops{Provider: fakedns.SetOnly{F: f}, Zone: zone}
	ok(t)(o.SetRecords(context.Background(), []contract.Record{rec("@", "TXT", "another=1")}, contract.ModeMerge, nil, false))
	set := f.Calls[len(f.Calls)-1]
	if set.Op != "set" || len(set.Records) != 3 {
		t.Fatalf("SetRecords should get the full merged RRset, got %d records in %q", len(set.Records), set.Op)
	}
	for _, kept := range set.Records[:2] {
		if kept.(libdns.TXT).ProviderData == nil {
			t.Fatal("kept records must be passed through as the provider returned them")
		}
	}
}

func TestSetRecordsRestoresRemovedRecordsWhenAppendFails(t *testing.T) {
	ctx := context.Background()
	f := apexZone()
	o := newOps(f)
	before := len(ok(t)(o.GetRecords(ctx, &contract.Filter{Type: "TXT"})).Records)
	// The first append fails; the restore append that follows succeeds.
	failing := &failOnce{Fake: f, op: "append"}
	o = &Ops{Provider: failing, Zone: zone}
	_, err := o.SetRecords(ctx, []contract.Record{rec("@", "TXT", "v=spf1 -all")}, "", []string{"v=spf1"}, false)
	wantCode(t, err, contract.CodeProviderError)
	outcome, ch, err := o.Settle(ctx, err)
	wantCode(t, err, contract.CodeProviderError)
	if outcome != contract.OutcomeUnchanged || ch != nil || !strings.Contains(err.Error(), "left unchanged") {
		t.Fatalf("error should say the zone was restored: %v", err)
	}
	got := ok(t)(newOps(f).GetRecords(ctx, &contract.Filter{Type: "TXT"})).Records
	if len(got) != before {
		t.Fatalf("zone not restored: %v", dataOf(got))
	}
}

// failOnce fails the first call of one operation and then behaves normally.
type failOnce struct {
	*fakedns.Fake
	op   string
	done bool
}

func (p *failOnce) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	if !p.done {
		p.done = true
		return nil, errors.New("boom")
	}
	return p.Fake.AppendRecords(ctx, zone, recs)
}

func TestChunkedTXTFromProviderIsRejoinedForCallersButDeletableAsIs(t *testing.T) {
	ctx := context.Background()
	dkim := "v=DKIM1; k=rsa; p=" + strings.Repeat("MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A", 12)
	f := fakedns.New(zone)
	f.QuoteChunks = true // reads look like `<255>" "<rest>`, as Cloudflare's do
	o := newOps(f)
	ok(t)(o.AppendRecords(ctx, []contract.Record{rec("mail._domainkey", "TXT", dkim)}, false))

	got := ok(t)(o.GetRecords(ctx, nil)).Records
	if len(got) != 1 || got[0].Data != dkim {
		t.Fatalf("caller must see the plain value, got %q", got[0].Data)
	}
	// Appending the same value again is recognised as already present.
	if r := ok(t)(o.AppendRecords(ctx, []contract.Record{rec("mail._domainkey", "TXT", dkim)}, false)); len(r.Changes.Add) != 0 {
		t.Fatalf("duplicate not recognised: %+v", r.Changes)
	}
	// Delete by the plain value: the provider is handed its own (chunked) text.
	ok(t)(o.DeleteRecords(ctx, []contract.Record{rec("mail._domainkey", "TXT", dkim)}, false))
	var del fakedns.Call
	for _, c := range f.Calls {
		if c.Op == "delete" {
			del = c
		}
	}
	if !strings.Contains(del.Records[0].RR().Data, `" "`) {
		t.Fatalf("provider should get its own chunked form back: %q", del.Records[0].RR().Data)
	}
	if left := ok(t)(o.GetRecords(ctx, nil)).Records; len(left) != 0 {
		t.Fatalf("not deleted: %v", dataOf(left))
	}
}

func TestRejoinTXTOnlyAtExactChunkBoundaries(t *testing.T) {
	a, b := strings.Repeat("a", 255), "rest"
	if got := rejoinTXT(a + `" "` + b); got != a+b {
		t.Fatal("chunk boundary not rejoined")
	}
	for _, s := range []string{
		`say " " twice`,
		"short" + `" "` + b,
		a + `" "` + a + `" "` + b + `" "` + "x", // a short string in the middle: not chunking
	} {
		if rejoinTXT(s) != s {
			t.Fatalf("value %q must be left alone", s)
		}
	}
	if got := rejoinTXT(a + `" "` + a + `" "` + b); got != a+a+b {
		t.Fatal("three-chunk value not rejoined")
	}
}

func TestSetRecordsRRsetModeReplacesAndDryRunShowsIt(t *testing.T) {
	ctx := context.Background()
	f := apexZone()
	o := newOps(f)
	in := []contract.Record{rec("@", "TXT", "only=me")}

	r := ok(t)(o.SetRecords(ctx, in, contract.ModeRRset, nil, true))
	if len(r.Changes.Remove) != 2 || len(r.Changes.Add) != 1 {
		t.Fatalf("preview should show both existing TXT records going: %+v", r.Changes)
	}
	if len(ok(t)(o.GetRecords(ctx, &contract.Filter{Type: "TXT"})).Records) != 2 {
		t.Fatal("dry run modified the zone")
	}
	ok(t)(o.SetRecords(ctx, in, contract.ModeRRset, nil, false))
	if got := dataOf(ok(t)(o.GetRecords(ctx, &contract.Filter{Type: "TXT"})).Records); len(got) != 1 {
		t.Fatalf("rrset mode should leave only the input, got %v", got)
	}
}

func TestSetRecordsNoChangeMakesNoWriteAndKeepsTTL(t *testing.T) {
	f := apexZone()
	r := ok(t)(newOps(f).SetRecords(context.Background(), []contract.Record{rec("@", "TXT", "site-verification=abc")}, "", nil, false))
	if !(len(r.Changes.Add) == 0 && len(r.Changes.Remove) == 0) {
		t.Fatalf("%+v", r.Changes)
	}
	for _, op := range f.Ops() {
		if op == "set" {
			t.Fatal("no-op set must not call the provider")
		}
	}
}

func TestSetRecordsTTLChangeIsAnUpdate(t *testing.T) {
	f := apexZone()
	in := contract.Record{Name: "@", Type: "TXT", TTL: 60, Data: "site-verification=abc"}
	r := ok(t)(newOps(f).SetRecords(context.Background(), []contract.Record{in}, "", nil, false))
	if len(r.Changes.Add) != 1 || len(r.Changes.Remove) != 1 || r.Changes.Remove[0].TTL != 300 {
		t.Fatalf("%+v", r.Changes)
	}
}

func TestDeleteIsExactAndPassesProviderRecords(t *testing.T) {
	ctx := context.Background()
	f := fakedns.New(zone)
	f.Seed(txt("_acme-challenge", "token-1"), txt("_acme-challenge", "token-2"))
	o := newOps(f)

	// Different data: nothing is deleted, and that is not an error.
	r := ok(t)(o.DeleteRecords(ctx, []contract.Record{rec("_acme-challenge", "TXT", "nope")}, false))
	if len(r.Changes.Remove) != 0 {
		t.Fatalf("%+v", r.Changes)
	}
	// Wrong TTL: nothing.
	r = ok(t)(o.DeleteRecords(ctx, []contract.Record{{Name: "_acme-challenge", Type: "TXT", TTL: 5, Data: "token-1"}}, false))
	if len(r.Changes.Remove) != 0 {
		t.Fatalf("%+v", r.Changes)
	}
	// Exact: only token-1 goes, and the provider is handed its own record.
	ok(t)(o.DeleteRecords(ctx, []contract.Record{rec("_acme-challenge", "TXT", "token-1")}, false))
	var del fakedns.Call
	for _, c := range f.Calls {
		if c.Op == "delete" {
			del = c
		}
	}
	if del.Op != "delete" || len(del.Records) != 1 || del.Records[0].(libdns.TXT).ProviderData == nil {
		t.Fatalf("delete should pass the provider's own record: %+v", del)
	}
	if got := dataOf(ok(t)(o.GetRecords(ctx, nil)).Records); len(got) != 1 || !strings.HasSuffix(got[0], "token-2") {
		t.Fatalf("got %v", got)
	}
}

func TestDeleteWithoutTypeAndDataTakesAllAtNameButNotAtApex(t *testing.T) {
	ctx := context.Background()
	f := apexZone()
	f.Seed(txt("junk", "a"), libdns.Address{Name: "junk", IP: netip.MustParseAddr("192.0.2.5")})
	o := newOps(f)

	r := ok(t)(o.DeleteRecords(ctx, []contract.Record{{Name: "junk"}}, false))
	if len(r.Changes.Remove) != 2 {
		t.Fatalf("%+v", r.Changes)
	}
	_, err := o.DeleteRecords(ctx, []contract.Record{{Name: "@"}}, false)
	wantCode(t, err, contract.CodeForbidden)
}

func TestApexNSAndSOAAreNeverTouched(t *testing.T) {
	ctx := context.Background()
	o := newOps(apexZone())
	_, err := o.AppendRecords(ctx, []contract.Record{rec("@", "NS", "ns9.example.net.")}, false)
	wantCode(t, err, contract.CodeForbidden)
	_, err = o.SetRecords(ctx, []contract.Record{rec("@", "SOA", "x y 1 2 3 4 5")}, "", nil, false)
	wantCode(t, err, contract.CodeForbidden)
	_, err = o.DeleteRecords(ctx, []contract.Record{rec("@", "NS", "ns1.example.net.")}, false)
	wantCode(t, err, contract.CodeForbidden)
	// Delegating a subdomain is fine.
	if _, err := o.AppendRecords(ctx, []contract.Record{rec("sub", "NS", "ns.other.net.")}, false); err != nil {
		t.Fatal(err)
	}
}

func TestSRVRoundTrip(t *testing.T) {
	ctx := context.Background()
	o := newOps(fakedns.New(zone))
	ok(t)(o.AppendRecords(ctx, []contract.Record{rec("_sip._tcp", "SRV", "10 60 5060 sip.example.com.")}, false))
	got := ok(t)(o.GetRecords(ctx, &contract.Filter{Type: "SRV"})).Records
	if len(got) != 1 || got[0].Name != "_sip._tcp" || got[0].Data != "10 60 5060 sip.example.com." {
		t.Fatalf("%+v", got)
	}
}

func TestMissingInterfacesGiveUnsupported(t *testing.T) {
	ctx := context.Background()
	f := fakedns.New(zone)
	ro := &Ops{Provider: fakedns.ReadOnly{F: f}, Zone: zone}
	_, err := ro.AppendRecords(ctx, []contract.Record{rec("a", "TXT", "x")}, false)
	wantCode(t, err, contract.CodeUnsupported)
	ao := &Ops{Provider: fakedns.AppendOnly{F: f}, Zone: zone}
	_, err = ao.SetRecords(ctx, []contract.Record{rec("a", "TXT", "x")}, "", nil, false)
	wantCode(t, err, contract.CodeUnsupported)
	_, err = ao.DeleteRecords(ctx, []contract.Record{rec("a", "TXT", "x")}, false)
	wantCode(t, err, contract.CodeUnsupported)

	if c := Capabilities(fakedns.ReadOnly{F: f}); !c.GetRecords || c.AppendRecords || c.SetRecords || c.DeleteRecords || c.ListZones {
		t.Fatalf("%+v", c)
	}
	if c := Capabilities(f); !(c.GetRecords && c.AppendRecords && c.SetRecords && c.DeleteRecords && c.ListZones) {
		t.Fatalf("%+v", c)
	}
}

func TestValidate(t *testing.T) {
	ctx := context.Background()

	t.Run("zone listed", func(t *testing.T) {
		r := ok(t)(newOps(fakedns.New("example.com.")).Validate(ctx, false))
		if r.Validation.Method != "list-zones" || r.Validation.WriteTest != "skipped" || !r.Capabilities.ListZones {
			t.Fatalf("%+v", r.Validation)
		}
	})
	t.Run("zone not in list", func(t *testing.T) {
		_, err := newOps(fakedns.New("other.org.")).Validate(ctx, false)
		wantCode(t, err, contract.CodeZoneNotFound)
	})
	t.Run("no ZoneLister falls back to reading the zone", func(t *testing.T) {
		o := &Ops{Provider: fakedns.ReadOnly{F: fakedns.New()}, Zone: zone}
		r := ok(t)(o.Validate(ctx, false))
		if r.Validation.Method != "get-records" {
			t.Fatalf("%+v", r.Validation)
		}
	})
	t.Run("write test leaves nothing behind", func(t *testing.T) {
		f := fakedns.New(zone)
		r := ok(t)(newOps(f).Validate(ctx, true))
		if r.Validation.WriteTest != "passed" {
			t.Fatalf("%+v", r.Validation)
		}
		if got := ok(t)(newOps(f).GetRecords(ctx, nil)).Records; len(got) != 0 {
			t.Fatalf("probe record left behind: %v", dataOf(got))
		}
	})
	t.Run("write test needs write support", func(t *testing.T) {
		o := &Ops{Provider: fakedns.ReadOnly{F: fakedns.New()}, Zone: zone}
		_, err := o.Validate(ctx, true)
		wantCode(t, err, contract.CodeUnsupported)
	})
}

func TestProviderErrorsNeverEchoCredentials(t *testing.T) {
	f := fakedns.New(zone)
	f.Fail = errors.New(`GET https://api.example.net/zones?token=s3cr3t-token-value failed: 500 boom`)
	o := &Ops{Provider: f, Zone: zone, Secrets: []string{"s3cr3t-token-value"}}
	_, err := o.GetRecords(context.Background(), nil)
	wantCode(t, err, contract.CodeProviderError)
	if strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("credential leaked: %v", err)
	}
}

func TestProviderErrorClassification(t *testing.T) {
	cases := map[string]string{
		"HTTP 403 Forbidden":                    contract.CodeAuthFailed,
		"unauthorized":                          contract.CodeAuthFailed,
		"dial tcp 10.0.0.4011: connection lost": contract.CodeProviderError,
	}
	for msg, want := range cases {
		if got := ProviderError(errors.New(msg), nil); got.Code != want {
			t.Errorf("%q: got %s, want %s", msg, got.Code, want)
		}
	}
	if got := ProviderError(context.DeadlineExceeded, nil); got.Code != contract.CodeTimeout {
		t.Errorf("got %s", got.Code)
	}
}

func TestSilentDeleteFailureIsDetected(t *testing.T) {
	ctx := context.Background()
	f := fakedns.New(zone)
	f.Seed(txt("x", "one"))
	f.IgnoreDeletes = true
	o := newOps(f)

	_, err := o.DeleteRecords(ctx, []contract.Record{rec("x", "TXT", "one")}, false)
	wantCode(t, err, contract.CodeProviderError)
	if !strings.Contains(err.Error(), "still in the zone") {
		t.Fatal(err)
	}

	// A set-records whose delete step does nothing must not go on to append:
	// that would leave the old and the new value side by side.
	_, err = o.SetRecords(ctx, []contract.Record{rec("x", "TXT", "two")}, contract.ModeRRset, nil, false)
	wantCode(t, err, contract.CodeProviderError)
	for _, op := range f.Ops() {
		if op == "append" {
			t.Fatalf("appended after a failed delete: %v", f.Ops())
		}
	}
}

func TestIdenticalRecordsFromAZoneTransferAreListedOnce(t *testing.T) {
	f := fakedns.New(zone)
	f.Seed(libdns.RR{Name: "@", TTL: 300 * time.Second, Type: "SOA", Data: "ns1.example.com. h.example.com. 1 2 3 4 5"},
		libdns.RR{Name: "@", TTL: 300 * time.Second, Type: "SOA", Data: "ns1.example.com. h.example.com. 1 2 3 4 5"})
	if got := ok(t)(newOps(f).GetRecords(context.Background(), nil)).Records; len(got) != 1 {
		t.Fatalf("want the SOA once, got %v", dataOf(got))
	}
}

func TestHTTPSAndSVCBCompareWithoutParameterQuotes(t *testing.T) {
	for _, c := range []struct {
		typ, a, b string
		same      bool
	}{
		{"HTTPS", `1 . alpn="h2,h3"`, "1 . alpn=h2,h3", true},
		{"SVCB", "1 Svc.Example.com. port=8443", "1 svc.example.com port=8443", true},
		{"HTTPS", "1 . alpn=h2", "1 . alpn=h3", false},
	} {
		if got := normData(c.typ, c.a) == normData(c.typ, c.b); got != c.same {
			t.Errorf("%s %q %q: %v", c.typ, c.a, c.b, got)
		}
	}
}

func TestApplyChangesEditAcrossTypes(t *testing.T) {
	f := fakedns.New(zone)
	f.Seed(libdns.RR{Name: "www", Type: "A", TTL: 300 * time.Second, Data: "192.0.2.1"})
	o := newOps(f)
	ctx := context.Background()
	// Appending a CNAME next to the A record is refused...
	if _, err := o.AppendRecords(ctx, []contract.Record{rec("www", "CNAME", "web.example.net.")}, false); err == nil {
		t.Fatal("append of a CNAME next to an A record must fail")
	}
	// ...but replacing the A record with it in one change is fine.
	r := ok(t)(o.ApplyChanges(ctx, []contract.Record{rec("www", "A", "192.0.2.1")},
		[]contract.Record{rec("www", "CNAME", "web.example.net.")}, false))
	if len(r.Changes.Add) != 1 || len(r.Changes.Remove) != 1 {
		t.Fatalf("changes: %+v", r.Changes)
	}
	got := dataOf(ok(t)(o.GetRecords(ctx, nil)).Records)
	if len(got) != 1 || got[0] != "www CNAME web.example.net." {
		t.Fatalf("zone after: %v", got)
	}
}

func TestApplyChangesStaleRemoveChangesNothing(t *testing.T) {
	f := fakedns.New(zone)
	f.Seed(txt("_dmarc", "v=DMARC1; p=none"))
	o := newOps(f)
	ctx := context.Background()
	_, err := o.ApplyChanges(ctx, []contract.Record{rec("_dmarc", "TXT", "v=DMARC1; p=quarantine")},
		[]contract.Record{rec("_dmarc", "TXT", "v=DMARC1; p=reject")}, false)
	wantCode(t, err, contract.CodeStale)
	for _, op := range f.Ops() {
		if op != "get" {
			t.Fatalf("a stale change must write nothing, saw %v", f.Ops())
		}
	}
	// A TTL that no longer matches is stale too.
	r := rec("_dmarc", "TXT", "v=DMARC1; p=none")
	r.TTL = 3600
	_, err = o.ApplyChanges(ctx, []contract.Record{r}, nil, false)
	wantCode(t, err, contract.CodeStale)
}

func TestApplyChangesTTLAndNoOpEdits(t *testing.T) {
	f := fakedns.New(zone)
	f.Seed(libdns.RR{Name: "www", Type: "A", TTL: 300 * time.Second, Data: "192.0.2.1"})
	o := newOps(f)
	ctx := context.Background()
	// Saving an edit without changing anything (no TTL given) changes nothing.
	r := ok(t)(o.ApplyChanges(ctx, []contract.Record{rec("www", "A", "192.0.2.1")},
		[]contract.Record{rec("www", "A", "192.0.2.1")}, false))
	if len(r.Changes.Add)+len(r.Changes.Remove) != 0 {
		t.Fatalf("unchanged edit: %+v", r.Changes)
	}
	// A TTL change replaces the record.
	n := rec("www", "A", "192.0.2.1")
	n.TTL = 600
	r = ok(t)(o.ApplyChanges(ctx, []contract.Record{rec("www", "A", "192.0.2.1")}, []contract.Record{n}, false))
	if len(r.Changes.Add) != 1 || len(r.Changes.Remove) != 1 {
		t.Fatalf("TTL edit: %+v", r.Changes)
	}
	got := ok(t)(o.GetRecords(ctx, nil)).Records
	if len(got) != 1 || got[0].TTL != 600 {
		t.Fatalf("zone after: %+v", got)
	}
}

func TestApplyChangesDryRunAndForbidden(t *testing.T) {
	f := fakedns.New(zone)
	f.Seed(libdns.RR{Name: "www", Type: "A", TTL: 300 * time.Second, Data: "192.0.2.1"})
	o := newOps(f)
	ctx := context.Background()
	r := ok(t)(o.ApplyChanges(ctx, []contract.Record{rec("www", "A", "192.0.2.1")},
		[]contract.Record{rec("www", "A", "192.0.2.2")}, true))
	if !r.DryRun || len(r.Changes.Add) != 1 || len(r.Changes.Remove) != 1 {
		t.Fatalf("dry run: %+v", r)
	}
	if got := dataOf(ok(t)(o.GetRecords(ctx, nil)).Records); got[0] != "www A 192.0.2.1" {
		t.Fatalf("dry run must not write: %v", got)
	}
	_, err := o.ApplyChanges(ctx, nil, []contract.Record{rec("@", "NS", "ns1.example.net.")}, false)
	wantCode(t, err, contract.CodeForbidden)
	_, err = o.ApplyChanges(ctx, nil, nil, false)
	wantCode(t, err, contract.CodeInvalidRequest)
}

func TestApplyChangesRestoresWhenAppendFails(t *testing.T) {
	f := fakedns.New(zone)
	f.Seed(libdns.RR{Name: "www", Type: "A", TTL: 300 * time.Second, Data: "192.0.2.1"})
	ctx := context.Background()
	o := &Ops{Provider: &failOnce{Fake: f, op: "append"}, Zone: zone}
	_, err := o.ApplyChanges(ctx, []contract.Record{rec("www", "A", "192.0.2.1")},
		[]contract.Record{rec("www", "A", "192.0.2.2")}, false)
	if err == nil {
		t.Fatal("want an error")
	}
	if outcome, _, err := o.Settle(ctx, err); outcome != contract.OutcomeUnchanged || !strings.Contains(err.Error(), "left unchanged") {
		t.Fatalf("want an error saying the zone was restored: %v", err)
	}
	if got := dataOf(ok(t)(newOps(f).GetRecords(ctx, nil)).Records); len(got) != 1 || got[0] != "www A 192.0.2.1" {
		t.Fatalf("removed record must be put back: %v", got)
	}
}

func TestApplyChangesSetOnlyProvider(t *testing.T) {
	f := fakedns.New(zone)
	f.Seed(libdns.RR{Name: "www", Type: "A", TTL: 300 * time.Second, Data: "192.0.2.1"},
		libdns.RR{Name: "www", Type: "A", TTL: 300 * time.Second, Data: "192.0.2.2"})
	o := &Ops{Provider: fakedns.SetOnly{F: f}, Zone: zone}
	ctx := context.Background()
	ok(t)(o.ApplyChanges(ctx, []contract.Record{rec("www", "A", "192.0.2.2")},
		[]contract.Record{rec("www", "A", "192.0.2.3")}, false))
	got := dataOf(ok(t)(o.GetRecords(ctx, nil)).Records)
	if strings.Join(got, ",") != "www A 192.0.2.1,www A 192.0.2.3" {
		t.Fatalf("zone after: %v", got)
	}
	// Emptying a set cannot be done with SetRecords alone.
	_, err := o.ApplyChanges(ctx, []contract.Record{rec("www", "A", "192.0.2.1"), rec("www", "A", "192.0.2.3")}, nil, false)
	wantCode(t, err, contract.CodeUnsupported)
}

// atomicFake records whether ApplyChanges was used instead of delete + append.
type atomicFake struct {
	*fakedns.Fake
	calls int
}

func (a *atomicFake) ApplyChanges(ctx context.Context, zone string, remove, add []libdns.Record) ([]libdns.Record, error) {
	a.calls++
	if _, err := a.Fake.DeleteRecords(ctx, zone, remove); err != nil {
		return nil, err
	}
	return a.Fake.AppendRecords(ctx, zone, add)
}

func TestApplyChangesUsesChangeApplier(t *testing.T) {
	f := fakedns.New(zone)
	f.Seed(libdns.RR{Name: "www", Type: "A", TTL: 300 * time.Second, Data: "192.0.2.1"})
	a := &atomicFake{Fake: f}
	o := &Ops{Provider: a, Zone: zone}
	if !Capabilities(a).AtomicChanges || Capabilities(f).AtomicChanges {
		t.Fatal("AtomicChanges capability")
	}
	ok(t)(o.ApplyChanges(context.Background(), []contract.Record{rec("www", "A", "192.0.2.1")},
		[]contract.Record{rec("www", "A", "192.0.2.2")}, false))
	if a.calls != 1 {
		t.Fatalf("ChangeApplier not used: %d calls", a.calls)
	}
}

func TestBeforeIsTheZoneReadBeforeAWrite(t *testing.T) {
	f := fakedns.New(zone)
	f.Seed(libdns.RR{Name: "www", Type: "A", TTL: 300 * time.Second, Data: "192.0.2.1"})
	ctx := context.Background()
	o := newOps(f)
	ok(t)(o.AppendRecords(ctx, []contract.Record{rec("www", "A", "192.0.2.1")}, false))
	if o.Before != nil {
		t.Fatal("no write, no Before")
	}
	ok(t)(o.AppendRecords(ctx, []contract.Record{rec("x", "TXT", "a")}, true))
	if o.Before != nil {
		t.Fatal("dry run, no Before")
	}
	ok(t)(o.AppendRecords(ctx, []contract.Record{rec("x", "TXT", "a")}, false))
	if got := dataOf(o.Before); len(got) != 1 || got[0] != "www A 192.0.2.1" {
		t.Fatalf("Before: %v", got)
	}
	// A failed write still reports what the zone held.
	f.FailOps = map[string]error{"delete": errors.New("boom")}
	o = newOps(f)
	if _, err := o.DeleteRecords(ctx, []contract.Record{rec("x", "TXT", "a")}, false); err == nil {
		t.Fatal("want an error")
	}
	f.FailOps = nil
	if len(o.Before) != 2 {
		t.Fatalf("Before after a failed write: %v", dataOf(o.Before))
	}
}

func TestDiffRecords(t *testing.T) {
	f := fakedns.New(zone)
	f.Seed(libdns.RR{Name: "@", Type: "NS", TTL: 3600 * time.Second, Data: "ns1.example.net."},
		libdns.RR{Name: "www", Type: "A", TTL: 300 * time.Second, Data: "192.0.2.1"},
		libdns.RR{Name: "new", Type: "A", TTL: 300 * time.Second, Data: "192.0.2.9"},
		libdns.RR{Name: "ttl", Type: "A", TTL: 600 * time.Second, Data: "192.0.2.5"})
	o := newOps(f)
	ctx := context.Background()
	snap := []contract.Record{
		{Name: "@", Type: "NS", TTL: 3600, Data: "ns2.example.net."}, // apex NS: ignored
		{Name: "www", Type: "A", TTL: 300, Data: "192.0.2.1"},
		{Name: "old", Type: "TXT", TTL: 300, Data: "gone"},
		{Name: "ttl", Type: "A", TTL: 300, Data: "192.0.2.5"},
	}
	r := ok(t)(o.DiffRecords(ctx, snap, ""))
	if got := strings.Join(dataOf(r.Changes.Remove), ","); got != "new A 192.0.2.9,ttl A 192.0.2.5" {
		t.Errorf("remove: %s", got)
	}
	if got := strings.Join(dataOf(r.Changes.Add), ","); got != "old TXT gone,ttl A 192.0.2.5" {
		t.Errorf("add: %s", got)
	}
	if r.Changes.Add[1].TTL != 300 {
		t.Errorf("the snapshot's TTL must be restored: %+v", r.Changes.Add[1])
	}
	// Applying the diff makes the zone equal to the snapshot.
	ok(t)(o.ApplyChanges(ctx, r.Changes.Remove, r.Changes.Add, false))
	if r := ok(t)(o.DiffRecords(ctx, snap, "")); len(r.Changes.Add)+len(r.Changes.Remove) != 0 {
		t.Fatalf("still different: %+v", r.Changes)
	}
	for _, c := range f.Calls {
		if c.Op != "get" && c.Op != "delete" && c.Op != "append" {
			t.Fatalf("unexpected call %s", c.Op)
		}
	}
}

func TestDiffRecordsAddOnly(t *testing.T) {
	f := fakedns.New(zone)
	f.Seed(libdns.RR{Name: "www", Type: "A", TTL: 300 * time.Second, Data: "192.0.2.1"},
		libdns.RR{Name: "old", Type: "A", TTL: 300 * time.Second, Data: "192.0.2.9"})
	o := newOps(f)
	target := []contract.Record{
		{Name: "www", Type: "A", TTL: 600, Data: "192.0.2.1"}, // present, other TTL: left alone
		{Name: "new", Type: "TXT", TTL: 300, Data: "x"},
		{Name: "@", Type: "NS", TTL: 300, Data: "ns9.example.net."}, // apex NS: never
	}
	r := ok(t)(o.DiffRecords(context.Background(), target, contract.ModeAdd))
	if len(r.Changes.Remove) != 0 || strings.Join(dataOf(r.Changes.Add), ",") != "new TXT x" {
		t.Fatalf("add-only diff: %+v", r.Changes)
	}
}

// An addition that does not convert to a libdns record is refused before
// anything is written, also in a dry run, on every write path (issue #170;
// cases from jmartens's regression tests).
func TestInvalidAdditionRefusedBeforeWriting(t *testing.T) {
	ctx := context.Background()
	old := rec("www", "A", "192.0.2.1")
	bad := rec("www", "A", "not-an-ip")
	cases := []struct {
		name string
		run  func(*Ops, bool) error
	}{
		{"append", func(o *Ops, dry bool) error {
			_, err := o.AppendRecords(ctx, []contract.Record{bad}, dry)
			return err
		}},
		{"set", func(o *Ops, dry bool) error {
			_, err := o.SetRecords(ctx, []contract.Record{bad}, contract.ModeRRset, nil, dry)
			return err
		}},
		{"apply", func(o *Ops, dry bool) error {
			_, err := o.ApplyChanges(ctx, []contract.Record{old}, []contract.Record{bad}, dry)
			return err
		}},
	}
	for _, tt := range cases {
		for _, dry := range []bool{false, true} {
			name := tt.name
			if dry {
				name += "-dry-run"
			}
			t.Run(name, func(t *testing.T) {
				f := fakedns.New(zone)
				f.Seed(libdns.RR{Name: "www", Type: "A", Data: "192.0.2.1", TTL: 300 * time.Second})
				wantCode(t, tt.run(newOps(f), dry), contract.CodeInvalidRequest)
				for _, op := range f.Ops() {
					if op != "get" {
						t.Fatalf("an invalid addition must not write, calls: %v", f.Ops())
					}
				}
			})
		}
	}
}

func TestInvalidAdditionRefusedBeforeAtomicWrite(t *testing.T) {
	for _, dry := range []bool{false, true} {
		f := fakedns.New(zone)
		f.Seed(libdns.RR{Name: "www", Type: "A", Data: "192.0.2.1", TTL: 300 * time.Second})
		a := &atomicFake{Fake: f}
		o := &Ops{Provider: a, Zone: zone}
		_, err := o.ApplyChanges(context.Background(), []contract.Record{rec("www", "A", "192.0.2.1")},
			[]contract.Record{rec("www", "A", "not-an-ip")}, dry)
		wantCode(t, err, contract.CodeInvalidRequest)
		if a.calls != 0 {
			t.Fatalf("dry run %v: an invalid addition must not write, %d atomic changes", dry, a.calls)
		}
	}
}

// partialFake applies only the first record of the first multi-record request
// of op, then fails, as a provider writing record by record can.
type partialFake struct {
	*fakedns.Fake
	op     string
	failed bool
}

func (p *partialFake) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	if p.op == "append" && !p.failed && len(recs) > 1 {
		p.failed = true
		done, _ := p.Fake.AppendRecords(ctx, zone, recs[:1])
		return done, errors.New("failure with test-secret")
	}
	return p.Fake.AppendRecords(ctx, zone, recs)
}

func (p *partialFake) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	if p.op == "delete" && !p.failed && len(recs) > 1 {
		p.failed = true
		done, _ := p.Fake.DeleteRecords(ctx, zone, recs[:1])
		return done, errors.New("failure with test-secret")
	}
	return p.Fake.DeleteRecords(ctx, zone, recs)
}

// A failed write reports what it left behind: the zone is read again and
// compared with what it held before (issue #169; cases from jmartens's
// regression tests). What a failed write added is never deleted, and what a
// set or apply-changes removed is put back.
func TestFailedWriteReportsOutcome(t *testing.T) {
	ctx := context.Background()
	oldTwo := []contract.Record{rec("mail", "TXT", "old-one"), rec("mail", "TXT", "old-two")}
	newTwo := []contract.Record{rec("mail", "TXT", "new-one"), rec("mail", "TXT", "new-two")}
	cases := []struct {
		name        string
		op          string
		run         func(*Ops) error
		outcome     string
		added, gone []string
		left        []string // the zone afterwards
	}{
		{"set-append", "append", func(o *Ops) error {
			_, err := o.SetRecords(ctx, newTwo, contract.ModeRRset, nil, false)
			return err
		}, contract.OutcomeChanged, []string{"new-one"}, nil, []string{"new-one", "old-one", "old-two"}},
		{"apply-append", "append", func(o *Ops) error {
			_, err := o.ApplyChanges(ctx, oldTwo, newTwo, false)
			return err
		}, contract.OutcomeChanged, []string{"new-one"}, nil, []string{"new-one", "old-one", "old-two"}},
		{"append", "append", func(o *Ops) error {
			_, err := o.AppendRecords(ctx, newTwo, false)
			return err
		}, contract.OutcomeChanged, []string{"new-one"}, nil, []string{"new-one", "old-one", "old-two"}},
		{"set-delete", "delete", func(o *Ops) error {
			_, err := o.SetRecords(ctx, newTwo[:1], contract.ModeRRset, nil, false)
			return err
		}, contract.OutcomeUnchanged, nil, nil, []string{"old-one", "old-two"}},
		{"apply-delete", "delete", func(o *Ops) error {
			_, err := o.ApplyChanges(ctx, oldTwo, newTwo[:1], false)
			return err
		}, contract.OutcomeUnchanged, nil, nil, []string{"old-one", "old-two"}},
		{"delete", "delete", func(o *Ops) error {
			_, err := o.DeleteRecords(ctx, oldTwo, false)
			return err
		}, contract.OutcomeChanged, nil, []string{"old-one"}, []string{"old-two"}},
	}
	data := func(rs []contract.Record) []string {
		var out []string
		for _, r := range rs {
			out = append(out, r.Data)
		}
		sort.Strings(out)
		return out
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			f := fakedns.New(zone)
			f.Seed(txt("mail", "old-one"), txt("mail", "old-two"))
			p := &partialFake{Fake: f, op: tt.op}
			o := &Ops{Provider: p, Zone: zone, Secrets: []string{"test-secret"}}
			err := tt.run(o)
			if err == nil || !p.failed {
				t.Fatalf("the failure was not reported: %v", err)
			}
			outcome, ch, err := o.Settle(ctx, err)
			wantCode(t, err, contract.CodeProviderError)
			msg := err.Error()
			if strings.Contains(msg, "test-secret") {
				t.Fatal("the error holds a secret")
			}
			if outcome != tt.outcome {
				t.Fatalf("outcome %q, want %q: %v", outcome, tt.outcome, msg)
			}
			if outcome == contract.OutcomeChanged {
				if !reflect.DeepEqual(data(ch.Add), tt.added) || !reflect.DeepEqual(data(ch.Remove), tt.gone) {
					t.Fatalf("changes %+v, want added %v removed %v", ch, tt.added, tt.gone)
				}
				if strings.Contains(msg, "unchanged") || !strings.Contains(msg, "check the zone") {
					t.Fatalf("message: %v", msg)
				}
			} else if ch != nil || !strings.Contains(msg, "left unchanged") {
				t.Fatalf("changes %+v, message %v", ch, msg)
			}
			got := ok(t)(newOps(f).GetRecords(ctx, nil)).Records
			if d := data(got); !reflect.DeepEqual(d, tt.left) {
				t.Fatalf("zone holds %v, want %v", d, tt.left)
			}
		})
	}
}

func TestFailedWriteOutcomeUnknownWhenZoneUnreadable(t *testing.T) {
	ctx := context.Background()
	f := fakedns.New(zone)
	o := newOps(f)
	f.FailOps = map[string]error{"append": errors.New("connection lost")}
	_, err := o.AppendRecords(ctx, []contract.Record{rec("mail", "TXT", "new")}, false)
	if err == nil {
		t.Fatal("want an error")
	}
	f.FailOps = map[string]error{"get": errors.New("still lost")}
	outcome, ch, err := o.Settle(ctx, err)
	wantCode(t, err, contract.CodeProviderError)
	if outcome != contract.OutcomeUnknown || ch != nil || !strings.Contains(err.Error(), "check the zone") {
		t.Fatalf("outcome %q, changes %+v: %v", outcome, ch, err)
	}
}

func TestZoneChangesIgnoresTTLAndSOA(t *testing.T) {
	before := []contract.Record{
		{Name: "@", Type: "SOA", Data: "ns1. host. 1 7200 900 1209600 300"},
		{Name: "www", Type: "A", TTL: 300, Data: "192.0.2.1"},
	}
	after := []contract.Record{
		{Name: "@", Type: "SOA", Data: "ns1. host. 2 7200 900 1209600 300"},
		{Name: "www", Type: "A", TTL: 3600, Data: "192.0.2.1"},
	}
	if ch := zoneChanges(before, after); len(ch.Add)+len(ch.Remove) != 0 {
		t.Fatalf("a TTL or SOA serial is no change: %+v", ch)
	}
}

// checkingFake refuses MX records, as a provider's RecordChecker would.
type checkingFake struct {
	*fakedns.Fake
	checked int
	keep    []string
}

func (c *checkingFake) CheckRecords(_ string, add, keep []libdns.Record) error {
	c.checked++
	c.keep = nil
	for _, r := range keep {
		c.keep = append(c.keep, r.RR().Data)
	}
	for _, r := range add {
		if r.RR().Type == "MX" {
			return &contract.Error{Code: contract.CodeUnsupported, Message: "no MX here"}
		}
	}
	return nil
}

// A provider's own refusal comes before any write and in dry runs (#170).
func TestRecordCheckerRefusesBeforeWriting(t *testing.T) {
	ctx := context.Background()
	mx := rec("@", "MX", "10 mail.example.com.")
	old := rec("www", "A", "192.0.2.1")
	runs := map[string]func(*Ops, bool) error{
		"append": func(o *Ops, dry bool) error {
			_, err := o.AppendRecords(ctx, []contract.Record{mx}, dry)
			return err
		},
		"set": func(o *Ops, dry bool) error {
			_, err := o.SetRecords(ctx, []contract.Record{mx}, contract.ModeRRset, nil, dry)
			return err
		},
		"apply": func(o *Ops, dry bool) error {
			_, err := o.ApplyChanges(ctx, []contract.Record{old}, []contract.Record{mx}, dry)
			return err
		},
	}
	for name, run := range runs {
		for _, dry := range []bool{false, true} {
			f := fakedns.New(zone)
			f.Seed(libdns.RR{Name: "www", Type: "A", Data: "192.0.2.1", TTL: 300 * time.Second})
			c := &checkingFake{Fake: f}
			wantCode(t, run(&Ops{Provider: c, Zone: zone}, dry), contract.CodeUnsupported)
			for _, op := range f.Ops() {
				if op != "get" {
					t.Fatalf("%s dry run %v: a refused record must not write, calls: %v", name, dry, f.Ops())
				}
			}
		}
	}
	// Accepted records are written; with nothing to add the check is skipped.
	f := fakedns.New(zone)
	f.Seed(libdns.RR{Name: "www", Type: "A", Data: "192.0.2.1", TTL: 300 * time.Second})
	c := &checkingFake{Fake: f}
	o := &Ops{Provider: c, Zone: zone}
	ok(t)(o.AppendRecords(ctx, []contract.Record{rec("mail", "TXT", "fine")}, false))
	ok(t)(o.ApplyChanges(ctx, []contract.Record{old}, nil, false))
	if c.checked != 1 {
		t.Fatalf("checked %d times, want 1", c.checked)
	}
}

// The checker sees the records that stay: not those the change removes.
func TestRecordCheckerGetsTheRecordsThatStay(t *testing.T) {
	ctx := context.Background()
	f := fakedns.New(zone)
	f.Seed(libdns.RR{Name: "www", Type: "A", Data: "192.0.2.1", TTL: 300 * time.Second},
		libdns.RR{Name: "www", Type: "A", Data: "192.0.2.2", TTL: 300 * time.Second})
	c := &checkingFake{Fake: f}
	o := &Ops{Provider: c, Zone: zone}
	ok(t)(o.ApplyChanges(ctx, []contract.Record{rec("www", "A", "192.0.2.1")},
		[]contract.Record{rec("www", "A", "192.0.2.3")}, true))
	if len(c.keep) != 1 || c.keep[0] != "192.0.2.2" {
		t.Fatalf("keep %v", c.keep)
	}
}
