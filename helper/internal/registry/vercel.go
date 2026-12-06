package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/libdns/libdns"

	"github.com/danb35/ns8-dnshelper/helper/internal/contract"
)

// vercelProvider talks to the Vercel REST API itself. The libdns vercel
// package (v1 API since July 2026) cannot be used: its record struct has only
// type, name, value and TTL, so it can neither send an MX's priority nor an
// SRV's structured fields, both of which Vercel requires, and it knows no
// teams.
//
// From Vercel's OpenAPI description (openapi.vercel.sh, read 2026-12-06) and
// the Vercel Terraform provider's client, confirmed against the live API the
// same day unless marked otherwise:
//
//   - the token is sent as a Bearer token; teamId (or slug) in the query
//     picks a team's domains;
//   - records have IDs (GET /v5/domains/{domain}/records, POST
//     /v2/domains/{domain}/records, DELETE /v2/domains/{domain}/records/{id}),
//     so appends and deletes touch only the records named;
//   - names are relative to the domain, "" for the apex;
//   - MX takes the preference as mxPriority, required; SRV takes an object
//     srv {priority, weight, port, target}, HTTPS an object https {priority,
//     target, params}. Every number is sent, 0 included (issue #19);
//   - the list endpoint gives MX and SRV with the whole value in "value"
//     ("10 mail.example.net.", "0 0 443 target."), but HTTPS without its
//     priority, which is in "priority"; a value without the priority is
//     completed from mxPriority or priority;
//   - IPv6 addresses are stored in upper case, and are read back in the
//     usual form;
//   - TXT values are sent and read back unquoted; double quotes, backslashes
//     and values over 255 bytes round-trip;
//   - adding a CAA record at a name makes Vercel add its own CAA records for
//     the authorities it uses (pki.goog, sectigo.com) there; they go when the
//     last other CAA record at the name is deleted;
//   - the rate limit is 50 requests a minute (X-RateLimit-Limit, with
//     X-RateLimit-Reset); a 429 is waited out, up to 90 seconds at a time;
//   - a wrong token gets 403;
//   - the TTL is between 60 and 2147483647; without one a record gets 60;
//   - lists are paged: pagination.next is a time stamp passed as "until".
type vercelProvider struct {
	APIToken string
	Team     string // team ID (team_...) or slug; "" for the token's own account
	baseURL  string // overridden in tests
	perPage  int    // 0 means vercelPage, set in tests
	client   *http.Client
}

const (
	vercelBase   = "https://api.vercel.com"
	vercelMinTTL = 60
	vercelPage   = 100 // the largest page Vercel allows
)

// vcRecord is a record as Vercel lists it.
type vcRecord struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	Value      string `json:"value"`
	TTL        int    `json:"ttl"`
	MXPriority *int   `json:"mxPriority"`
	Priority   *int   `json:"priority"`
}

// vcSRV and vcHTTPS are the structured values Vercel takes for SRV and HTTPS.
// The numbers are plain ints without omitempty: 0 is a real value and must be
// sent (issue #19).
type vcSRV struct {
	Priority int    `json:"priority"`
	Weight   int    `json:"weight"`
	Port     int    `json:"port"`
	Target   string `json:"target"`
}

type vcHTTPS struct {
	Priority int    `json:"priority"`
	Target   string `json:"target"`
	Params   string `json:"params,omitempty"`
}

// vcCreate is the body of a create request.
type vcCreate struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Value      string   `json:"value,omitempty"`
	TTL        int      `json:"ttl,omitempty"`
	MXPriority *int     `json:"mxPriority,omitempty"`
	SRV        *vcSRV   `json:"srv,omitempty"`
	HTTPS      *vcHTTPS `json:"https,omitempty"`
}

// query adds the team to a path that may already have a query.
func (p *vercelProvider) query(path string) string {
	if p.Team == "" {
		return path
	}
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	key := "slug"
	if strings.HasPrefix(p.Team, "team_") {
		key = "teamId"
	}
	return path + sep + key + "=" + url.QueryEscape(p.Team)
}

// do sends one request. Vercel answers 429 when a rate limit is reached and
// says in X-RateLimit-Reset (Unix seconds) when it ends; a wait of up to 90
// seconds is waited out, a few times.
func (p *vercelProvider) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return 0, nil, err
		}
	}
	for attempt := 0; ; attempt++ {
		status, hdr, out, err := p.once(ctx, method, p.query(path), payload)
		if err != nil || status != http.StatusTooManyRequests || attempt >= 3 {
			return status, out, err
		}
		wait := time.Second
		if reset, e := strconv.ParseInt(hdr.Get("X-RateLimit-Reset"), 10, 64); e == nil {
			wait = time.Until(time.Unix(reset, 0)) + time.Second
		}
		if wait > 90*time.Second {
			return status, out, nil
		}
		if wait < time.Second {
			wait = time.Second
		}
		select {
		case <-ctx.Done():
			return status, out, ctx.Err()
		case <-time.After(wait):
		}
	}
}

func (p *vercelProvider) once(ctx context.Context, method, path string, payload []byte) (int, http.Header, []byte, error) {
	var rd io.Reader
	if payload != nil {
		rd = bytes.NewReader(payload)
	}
	base := p.baseURL
	if base == "" {
		base = vercelBase
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, rd)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+p.APIToken)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c := p.client
	if c == nil {
		c = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, resp.Header, out, err
}

// fail turns an error answer into a structured error where the status says
// what happened. Vercel answers {"error": {"code", "message"}}; its messages
// do not contain the token.
func (p *vercelProvider) fail(what string, status int, body []byte) error {
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	msg := strings.TrimSpace(string(body))
	if json.Unmarshal(body, &e) == nil && e.Error.Message != "" {
		msg = e.Error.Message
	}
	if len(msg) > 300 {
		msg = msg[:300] + "..."
	}
	switch {
	case status == http.StatusUnauthorized, status == http.StatusForbidden && e.Error.Code != "not_found":
		return &contract.Error{Code: contract.CodeAuthFailed, Message: "Vercel refused the request (" + msg + "); check the token and, for a team's domains, the team"}
	case status == http.StatusNotFound || e.Error.Code == "not_found":
		return &contract.Error{Code: contract.CodeZoneNotFound, Message: "Vercel has no such domain in this account or team"}
	case status == http.StatusTooManyRequests:
		return &contract.Error{Code: contract.CodeProviderError, Message: "Vercel's rate limit was reached; try again later"}
	}
	return fmt.Errorf("%s: Vercel answered %d: %s", what, status, msg)
}

func vcDomain(zone string) string { return url.PathEscape(strings.TrimSuffix(zone, ".")) }

// pages reads every page of a list. Each page gives the time stamp to ask
// the next one with as pagination.next; items are deduplicated by the caller
// in case two share the time stamp at a page boundary.
func (p *vercelProvider) pages(ctx context.Context, what, path string, each func([]byte) error) error {
	size := p.perPage
	if size == 0 {
		size = vercelPage
	}
	until := ""
	for n := 0; n < 10000; n++ {
		q := path + "?limit=" + strconv.Itoa(size)
		if until != "" {
			q += "&until=" + url.QueryEscape(until)
		}
		status, body, err := p.do(ctx, http.MethodGet, q, nil)
		if err != nil {
			return err
		}
		if status != http.StatusOK {
			return p.fail(what, status, body)
		}
		var page struct {
			Pagination *struct {
				Next *json.Number `json:"next"`
			} `json:"pagination"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return fmt.Errorf("could not decode Vercel's answer: %w", err)
		}
		if err := each(body); err != nil {
			return fmt.Errorf("could not decode Vercel's answer: %w", err)
		}
		if page.Pagination == nil || page.Pagination.Next == nil || page.Pagination.Next.String() == until {
			return nil
		}
		until = page.Pagination.Next.String()
	}
	return fmt.Errorf("%s: Vercel's list did not end", what)
}

// ListZones lists the domains of the account or team.
func (p *vercelProvider) ListZones(ctx context.Context) ([]libdns.Zone, error) {
	var zones []libdns.Zone
	seen := map[string]bool{}
	err := p.pages(ctx, "could not list domains", "/v5/domains", func(b []byte) error {
		var res struct {
			Domains []struct {
				Name string `json:"name"`
			} `json:"domains"`
		}
		if err := json.Unmarshal(b, &res); err != nil {
			return err
		}
		for _, d := range res.Domains {
			if !seen[d.Name] {
				seen[d.Name] = true
				zones = append(zones, libdns.Zone{Name: d.Name + "."})
			}
		}
		return nil
	})
	return zones, err
}

func (p *vercelProvider) list(ctx context.Context, zone string) ([]vcRecord, error) {
	var all []vcRecord
	seen := map[string]bool{}
	err := p.pages(ctx, "could not get records", "/v5/domains/"+vcDomain(zone)+"/records", func(b []byte) error {
		var res struct {
			Records []vcRecord `json:"records"`
		}
		if err := json.Unmarshal(b, &res); err != nil {
			return err
		}
		for _, r := range res.Records {
			if !seen[r.ID] {
				seen[r.ID] = true
				all = append(all, r)
			}
		}
		return nil
	})
	return all, err
}

func (p *vercelProvider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	recs, err := p.list(ctx, zone)
	if err != nil {
		return nil, err
	}
	out := make([]libdns.Record, len(recs))
	for i, r := range recs {
		out[i] = r.toLibdns()
	}
	return out, nil
}

// toLibdns renders the record in libdns' text form: MX is "priority target",
// SRV is "priority weight port target", HTTPS "priority target params", TXT
// unquoted, targets with a final dot.
func (r vcRecord) toLibdns() libdns.RR {
	typ := strings.ToUpper(r.Type)
	data := strings.TrimSpace(r.Value)
	prio := func() string {
		switch {
		case r.MXPriority != nil:
			return strconv.Itoa(*r.MXPriority)
		case r.Priority != nil:
			return strconv.Itoa(*r.Priority)
		}
		return "0"
	}
	f := strings.Fields(data)
	switch {
	case isTXT(typ):
		data = txtUnquote(data)
	case typ == "A" || typ == "AAAA":
		// Vercel stores IPv6 addresses in upper case (seen live).
		if ip, err := netip.ParseAddr(data); err == nil {
			data = ip.String()
		}
	case typ == "MX" && len(f) == 1, typ == "SRV" && len(f) == 3:
		f = append([]string{prio()}, f...)
	case typ == "HTTPS" && len(f) > 0:
		if _, err := strconv.Atoi(f[0]); err != nil {
			f = append([]string{prio()}, f...)
		}
		if len(f) > 1 {
			f[1] = pbFQDN(f[1])
		}
		data = strings.Join(f, " ")
	}
	if hasTarget[typ] && len(f) > 0 {
		f[len(f)-1] = pbFQDN(f[len(f)-1])
		data = strings.Join(f, " ")
	}
	return libdns.RR{Name: gdName(r.Name), Type: typ, TTL: time.Duration(r.TTL) * time.Second, Data: data}
}

// vcFromLibdns converts a record to a create request.
func vcFromLibdns(rec libdns.Record) (vcCreate, error) {
	rr := rec.RR()
	name := strings.ToLower(rr.Name)
	if name == "@" {
		name = ""
	}
	out := vcCreate{Name: name, Type: strings.ToUpper(rr.Type), Value: rr.Data, TTL: int(rr.TTL / time.Second)}
	if out.TTL > 0 && out.TTL < vercelMinTTL {
		out.TTL = vercelMinTTL
	}
	num := func(s string) (int, error) {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > 65535 {
			return 0, fmt.Errorf("%q is not a valid number", s)
		}
		return n, nil
	}
	f := strings.Fields(rr.Data)
	switch out.Type {
	case "MX":
		if len(f) != 2 {
			return out, fmt.Errorf("MX data must be \"priority target\"")
		}
		prio, err := num(f[0])
		if err != nil {
			return out, err
		}
		out.MXPriority, out.Value = &prio, pbFQDN(f[1])
	case "SRV":
		if len(f) != 4 {
			return out, fmt.Errorf("SRV data must be \"priority weight port target\"")
		}
		var n [3]int
		for i := range n {
			var err error
			if n[i], err = num(f[i]); err != nil {
				return out, err
			}
		}
		out.SRV, out.Value = &vcSRV{Priority: n[0], Weight: n[1], Port: n[2], Target: pbFQDN(f[3])}, ""
	case "HTTPS":
		if len(f) < 2 {
			return out, fmt.Errorf("HTTPS data must be \"priority target [parameters]\"")
		}
		prio, err := num(f[0])
		if err != nil {
			return out, err
		}
		out.HTTPS, out.Value = &vcHTTPS{Priority: prio, Target: pbFQDN(f[1]), Params: strings.Join(f[2:], " ")}, ""
	case "CNAME", "NS", "ALIAS":
		out.Value = pbFQDN(strings.TrimSpace(out.Value))
	}
	return out, nil
}

// vcSame reports whether the record read from Vercel is what want describes:
// same name and, when want states them, the same type, value and TTL.
func vcSame(have, want libdns.RR) bool {
	return strings.EqualFold(gdName(have.Name), gdName(want.Name)) &&
		(want.Type == "" || strings.EqualFold(have.Type, want.Type)) &&
		(want.Data == "" || sameRData(have.Type, have.Data, want.Data)) &&
		(want.TTL == 0 || want.TTL == have.TTL)
}

func (p *vercelProvider) create(ctx context.Context, zone string, r vcCreate) error {
	status, body, err := p.do(ctx, http.MethodPost, "/v2/domains/"+vcDomain(zone)+"/records", r)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return p.fail("could not create a "+r.Type+" record", status, body)
	}
	return nil
}

func (p *vercelProvider) remove(ctx context.Context, zone, id string) error {
	status, body, err := p.do(ctx, http.MethodDelete, "/v2/domains/"+vcDomain(zone)+"/records/"+url.PathEscape(id), nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusNoContent && status != http.StatusNotFound {
		return p.fail("could not delete a record", status, body)
	}
	return nil
}

func vcConvert(recs []libdns.Record) ([]vcCreate, error) {
	out := make([]vcCreate, len(recs))
	for i, r := range recs {
		var err error
		if out[i], err = vcFromLibdns(r); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// AppendRecords creates the records. It returns those created before an error.
func (p *vercelProvider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	in, err := vcConvert(recs)
	if err != nil {
		return nil, err
	}
	var done []libdns.Record
	for i, r := range in {
		if err := p.create(ctx, zone, r); err != nil {
			return done, err
		}
		rr := recs[i].RR()
		rr.Data = strings.TrimSpace(rr.Data) // an HTTPS record without parameters ends in a space
		done = append(done, rr)
	}
	return done, nil
}

// DeleteRecords removes the records that match by name and, when the input
// states them, by type, value and TTL.
func (p *vercelProvider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	existing, err := p.list(ctx, zone)
	if err != nil {
		return nil, err
	}
	var deleted []libdns.Record
	for _, e := range existing {
		have := e.toLibdns()
		for _, w := range recs {
			if vcSame(have, w.RR()) {
				if err := p.remove(ctx, zone, e.ID); err != nil {
					return deleted, err
				}
				deleted = append(deleted, have)
				break
			}
		}
	}
	return deleted, nil
}

// SetRecords makes the given records the only members of their sets: members
// with another value are deleted, missing ones created, equal ones left alone.
func (p *vercelProvider) SetRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	in, err := vcConvert(recs)
	if err != nil {
		return nil, err
	}
	existing, err := p.list(ctx, zone)
	if err != nil {
		return nil, err
	}
	kept := make([]bool, len(in))
	for _, e := range existing {
		have := e.toLibdns()
		inSet, keep := false, false
		for i, r := range recs {
			w := r.RR()
			if !strings.EqualFold(have.Type, w.Type) || !strings.EqualFold(gdName(have.Name), gdName(w.Name)) {
				continue
			}
			inSet = true
			if !kept[i] && vcSame(have, w) {
				kept[i], keep = true, true
				break
			}
		}
		if inSet && !keep {
			if err := p.remove(ctx, zone, e.ID); err != nil {
				return nil, err
			}
		}
	}
	for i, r := range in {
		if !kept[i] {
			if err := p.create(ctx, zone, r); err != nil {
				return nil, err
			}
		}
	}
	return recs, nil
}
