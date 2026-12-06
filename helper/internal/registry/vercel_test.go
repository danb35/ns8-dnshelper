package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/libdns/libdns"

	"github.com/danb35/ns8-dnshelper/helper/internal/contract"
)

// fakeVercel is an in-memory Vercel API holding example.com. Like the
// documented one it requires mxPriority for MX and an srv object for SRV,
// reads records back with the whole value in "value", pages lists newest
// first with pagination.next passed as "until", answers 403 to a wrong token
// and 404 to an unknown domain, and needs teamId=team_x for the team's
// domains.
type fakeVercel struct {
	mu      sync.Mutex
	recs    []map[string]any
	created int
	bodies  []map[string]any // decoded create bodies
	queries []string
	team    bool // example.com belongs to team_x
}

func (f *fakeVercel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = append(f.queries, r.URL.RawQuery)
	answer := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	fail := func(status int, code, msg string) {
		answer(status, map[string]any{"error": map[string]string{"code": code, "message": msg}})
	}
	if r.Header.Get("Authorization") != "Bearer tok" {
		fail(http.StatusForbidden, "forbidden", "The request is missing an authentication token")
		return
	}
	q := r.URL.Query()
	if f.team && q.Get("teamId") != "team_x" {
		fail(http.StatusNotFound, "not_found", "Domain not found")
		return
	}
	// page returns the items created before "until", newest first.
	page := func(items []map[string]any) ([]map[string]any, any) {
		limit, _ := strconv.Atoi(q.Get("limit"))
		until, _ := strconv.Atoi(q.Get("until"))
		var sel []map[string]any
		for i := len(items) - 1; i >= 0; i-- {
			if c := items[i]["created"].(int); until == 0 || c < until {
				sel = append(sel, items[i])
			}
		}
		if len(sel) <= limit {
			return sel, nil
		}
		sel = sel[:limit]
		return sel, sel[limit-1]["created"]
	}
	p := r.URL.Path
	switch {
	case p == "/v5/domains":
		answer(http.StatusOK, map[string]any{"domains": []map[string]string{{"name": "example.com"}}, "pagination": map[string]any{"count": 1, "next": nil}})
	case p == "/v5/domains/example.com/records" && r.Method == http.MethodGet:
		sel, next := page(f.recs)
		answer(http.StatusOK, map[string]any{"records": sel, "pagination": map[string]any{"count": len(sel), "next": next}})
	case p == "/v2/domains/example.com/records" && r.Method == http.MethodPost:
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.bodies = append(f.bodies, body)
		f.created++
		rec := map[string]any{"id": "rec_" + strconv.Itoa(f.created), "name": body["name"], "type": body["type"], "ttl": 60, "created": f.created}
		if t, ok := body["ttl"].(float64); ok {
			rec["ttl"] = int(t)
		}
		value, _ := body["value"].(string)
		switch body["type"] {
		case "MX":
			prio, ok := body["mxPriority"].(float64)
			if !ok {
				fail(http.StatusBadRequest, "bad_request", "Invalid request: missing required property `mxPriority`.")
				return
			}
			value = fmt.Sprintf("%d %s", int(prio), value)
		case "SRV":
			s, ok := body["srv"].(map[string]any)
			if !ok {
				fail(http.StatusBadRequest, "bad_request", "Invalid request: missing required property `srv`.")
				return
			}
			value = fmt.Sprintf("%v %v %v %v", s["priority"], s["weight"], s["port"], s["target"])
		}
		rec["value"] = value
		f.recs = append(f.recs, rec)
		answer(http.StatusOK, map[string]any{"uid": rec["id"]})
	case strings.HasPrefix(p, "/v2/domains/example.com/records/") && r.Method == http.MethodDelete:
		id := p[strings.LastIndex(p, "/")+1:]
		for i, rec := range f.recs {
			if rec["id"] == id {
				f.recs = append(f.recs[:i], f.recs[i+1:]...)
				answer(http.StatusOK, map[string]any{})
				return
			}
		}
		fail(http.StatusNotFound, "not_found", "Record not found")
	default:
		fail(http.StatusNotFound, "not_found", "Domain not found")
	}
}

func newFakeVercel(t *testing.T) (*fakeVercel, *vercelProvider) {
	f := &fakeVercel{}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, &vercelProvider{APIToken: "tok", baseURL: srv.URL, perPage: 2}
}

func vcData(t *testing.T, p *vercelProvider) []string {
	t.Helper()
	recs, err := p.GetRecords(context.Background(), "example.com.")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range recs {
		rr := r.RR()
		out = append(out, rr.Name+" "+rr.Type+" "+rr.Data)
	}
	return out
}

// Issue #19: zero SRV priority and weight and a zero MX preference must reach
// the API explicitly, in the structured fields Vercel requires.
func TestVercelZeroValuesSentExplicitly(t *testing.T) {
	f, p := newFakeVercel(t)
	in := []libdns.Record{
		libdns.RR{Name: "_autodiscover._tcp", Type: "SRV", Data: "0 0 443 mail.example.net."},
		libdns.RR{Name: "@", Type: "MX", Data: "0 mail.example.net."},
	}
	if _, err := p.AppendRecords(context.Background(), "example.com.", in); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(f.bodies[0])
	if !strings.Contains(string(b), `"srv":{"port":443,"priority":0,"target":"mail.example.net.","weight":0}`) || strings.Contains(string(b), `"value"`) {
		t.Errorf("SRV body %s", b)
	}
	if b := f.bodies[1]; b["mxPriority"] != float64(0) || b["value"] != "mail.example.net." || b["name"] != "" {
		t.Errorf("MX body %v", b)
	}
	// The bytes the provider sends, not only the decoded map.
	raw, _ := json.Marshal(vcCreate{Type: "HTTPS", HTTPS: &vcHTTPS{Priority: 0, Target: "."}})
	if !strings.Contains(string(raw), `"priority":0`) {
		t.Errorf("HTTPS priority 0 dropped: %s", raw)
	}
	got := strings.Join(vcData(t, p), ",")
	if got != "@ MX 0 mail.example.net.,_autodiscover._tcp SRV 0 0 443 mail.example.net." {
		t.Fatalf("read back %s", got)
	}
}

func TestVercelRecordForms(t *testing.T) {
	f, p := newFakeVercel(t)
	ctx := context.Background()
	in := []libdns.Record{
		libdns.RR{Name: "WWW", Type: "CNAME", Data: "target.example.net"},
		libdns.RR{Name: "@", Type: "TXT", Data: "v=spf1 mx -all", TTL: 30e9},
		libdns.RR{Name: "@", Type: "A", Data: "192.0.2.1", TTL: 3600e9},
		libdns.RR{Name: "@", Type: "HTTPS", Data: "1 . alpn=h2,h3"},
	}
	if _, err := p.AppendRecords(ctx, "example.com.", in); err != nil {
		t.Fatal(err)
	}
	if b := f.bodies[0]; b["name"] != "www" || b["value"] != "target.example.net." {
		t.Errorf("CNAME body %v", b)
	}
	if b := f.bodies[1]; b["ttl"] != float64(60) || b["value"] != "v=spf1 mx -all" {
		t.Errorf("TXT body %v (TTL raised to 60, value unquoted)", b)
	}
	if b := f.bodies[2]; b["ttl"] != float64(3600) {
		t.Errorf("A body %v", b)
	}
	for _, k := range []string{"mxPriority", "srv", "https"} {
		if _, ok := f.bodies[2][k]; ok {
			t.Errorf("an A record must not carry %s: %v", k, f.bodies[2])
		}
	}
	h, _ := f.bodies[3]["https"].(map[string]any)
	if h["priority"] != float64(1) || h["target"] != "." || h["params"] != "alpn=h2,h3" {
		t.Errorf("HTTPS body %v", f.bodies[3])
	}
}

// Records read back with the priority apart from the value (as the list
// endpoint may give them) and with quoted TXT are put in libdns form.
func TestVercelReadForms(t *testing.T) {
	for in, want := range map[string]string{
		`{"id":"1","name":"","type":"MX","value":"mail.example.net","mxPriority":10,"ttl":60}`:         "@ MX 10 mail.example.net.",
		`{"id":"2","name":"","type":"MX","value":"10 mail.example.net.","mxPriority":10,"ttl":60}`:     "@ MX 10 mail.example.net.",
		`{"id":"3","name":"_s._tcp","type":"SRV","value":"0 443 t.example.net","priority":5,"ttl":60}`: "_s._tcp SRV 5 0 443 t.example.net.",
		`{"id":"4","name":"x","type":"TXT","value":"\"a\" \"b\"","ttl":60}`:                            "x TXT ab",
		`{"id":"5","name":"x","type":"TXT","value":"plain text","ttl":60}`:                             "x TXT plain text",
		`{"id":"6","name":"","type":"HTTPS","value":"1 example.net alpn=h2","ttl":60}`:                 "@ HTTPS 1 example.net. alpn=h2",
		`{"id":"7","name":"","type":"ALIAS","value":"cname.vercel-dns.com","ttl":60}`:                  "@ ALIAS cname.vercel-dns.com.",
		`{"id":"9","name":"v6","type":"AAAA","value":"2001:DB8::1","ttl":60}`:                          "v6 AAAA 2001:db8::1",
		`{"id":"8","name":"","type":"CAA","value":"0 issue \"letsencrypt.org\"","ttl":60}`:             "@ CAA 0 issue \"letsencrypt.org\"",
	} {
		var r vcRecord
		if err := json.Unmarshal([]byte(in), &r); err != nil {
			t.Fatal(err)
		}
		rr := r.toLibdns()
		if got := rr.Name + " " + rr.Type + " " + rr.Data; got != want || rr.TTL != 60e9 {
			t.Errorf("%s: got %q %v, want %q", in, got, rr.TTL, want)
		}
	}
}

func TestVercelDeleteExactAndSet(t *testing.T) {
	_, p := newFakeVercel(t)
	ctx := context.Background()
	txt := func(d string) libdns.Record { return libdns.RR{Name: "x", Type: "TXT", Data: d, TTL: 300e9} }
	if _, err := p.AppendRecords(ctx, "example.com.", []libdns.Record{txt("a"), txt("b"), txt("c"),
		libdns.RR{Name: "x", Type: "A", Data: "192.0.2.1"}}); err != nil {
		t.Fatal(err)
	}
	if del, err := p.DeleteRecords(ctx, "example.com.", []libdns.Record{libdns.RR{Name: "x", Type: "TXT", Data: "nope"}}); err != nil || len(del) != 0 {
		t.Fatalf("inexact delete: %v %v", del, err)
	}
	if del, err := p.DeleteRecords(ctx, "example.com.", []libdns.Record{txt("b")}); err != nil || len(del) != 1 {
		t.Fatalf("exact delete: %v %v", del, err)
	}
	if _, err := p.SetRecords(ctx, "example.com.", []libdns.Record{txt("a"), txt("d")}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(vcData(t, p), ","); got != "x TXT d,x A 192.0.2.1,x TXT a" {
		t.Fatalf("after set (the A record with the same name stays): %s", got)
	}
	if del, err := p.DeleteRecords(ctx, "example.com.", []libdns.Record{libdns.RR{Name: "x", Type: "TXT"}}); err != nil || len(del) != 2 {
		t.Fatalf("type-only delete: %v %v", del, err)
	}
	if got := strings.Join(vcData(t, p), ","); got != "x A 192.0.2.1" {
		t.Fatalf("after delete: %s", got)
	}
}

func TestVercelZonesTeamAndErrors(t *testing.T) {
	f, p := newFakeVercel(t)
	ctx := context.Background()
	zones, err := p.ListZones(ctx)
	if err != nil || len(zones) != 1 || zones[0].Name != "example.com." {
		t.Fatalf("zones %v %v", zones, err)
	}
	var ce *contract.Error
	if _, err := p.GetRecords(ctx, "other.org."); !errors.As(err, &ce) || ce.Code != contract.CodeZoneNotFound {
		t.Fatalf("unknown zone: %v", err)
	}
	if _, err := p.AppendRecords(ctx, "example.com.", []libdns.Record{libdns.RR{Name: "x", Type: "SRV", Data: "0 443 t."}}); err == nil {
		t.Error("a malformed SRV value must be refused")
	}
	if _, err := p.AppendRecords(ctx, "example.com.", []libdns.Record{libdns.RR{Name: "x", Type: "MX", Data: "70000 t."}}); err == nil {
		t.Error("an MX preference over 65535 must be refused")
	}

	// A team's domain: found only with the team in the query, on every request.
	f.team = true
	if _, err := p.GetRecords(ctx, "example.com."); !errors.As(err, &ce) || ce.Code != contract.CodeZoneNotFound {
		t.Fatalf("team domain without team: %v", err)
	}
	p.Team = "team_x"
	f.queries = nil
	if _, err := p.AppendRecords(ctx, "example.com.", []libdns.Record{libdns.RR{Name: "t", Type: "A", Data: "192.0.2.9"}}); err != nil {
		t.Fatal(err)
	}
	if got := vcData(t, p); len(got) != 1 {
		t.Fatalf("team records %v", got)
	}
	for _, q := range f.queries {
		if !strings.Contains(q, "teamId=team_x") {
			t.Errorf("query without the team: %q", q)
		}
	}
	p.Team = "my-team"
	if got := p.query("/v5/domains?limit=2"); got != "/v5/domains?limit=2&slug=my-team" {
		t.Errorf("slug query %q", got)
	}

	p.Team = "team_x"
	p.APIToken = "wrong"
	if _, err := p.GetRecords(ctx, "example.com."); !errors.As(err, &ce) || ce.Code != contract.CodeAuthFailed {
		t.Fatalf("bad token: %v", err)
	}
}

// Paging: every record is read once, however the pages fall.
func TestVercelPaging(t *testing.T) {
	_, p := newFakeVercel(t)
	ctx := context.Background()
	var in []libdns.Record
	for i := 0; i < 7; i++ {
		in = append(in, libdns.RR{Name: "p" + strconv.Itoa(i), Type: "A", Data: "192.0.2.1"})
	}
	if _, err := p.AppendRecords(ctx, "example.com.", in); err != nil {
		t.Fatal(err)
	}
	if got := vcData(t, p); len(got) != 7 {
		t.Fatalf("read %d records: %v", len(got), got)
	}
}
