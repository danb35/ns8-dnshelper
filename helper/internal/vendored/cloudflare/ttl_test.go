package cloudflare

// Tests for the local TTL PATCH in models.go: Cloudflare's API uses ttl 1 for
// "automatic" (served as 300 s). Upstream read it as a literal 1-second TTL,
// so a zone exported from Cloudflare and imported into PowerDNS served every
// record with TTL 1 (kirk.club, 2026-11-29).

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

func TestTTLFromCloudflare(t *testing.T) {
	for _, c := range []struct {
		in   int
		want time.Duration
	}{
		{1, 300 * time.Second}, // automatic
		{0, 0},
		{30, 30 * time.Second},
		{60, 60 * time.Second},
		{300, 300 * time.Second},
		{3600, time.Hour},
	} {
		if got := ttlFromCloudflare(c.in); got != c.want {
			t.Errorf("ttlFromCloudflare(%d) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestTTLToCloudflare(t *testing.T) {
	for _, c := range []struct {
		in   time.Duration
		want int
	}{
		{300 * time.Second, 1}, // back to automatic
		{0, 0},                 // unspecified: left out, Cloudflare picks automatic
		{time.Second, 1},       // an old snapshot's literal 1 is still automatic
		{60 * time.Second, 60},
		{3600 * time.Second, 3600},
	} {
		if got := ttlToCloudflare(c.in); got != c.want {
			t.Errorf("ttlToCloudflare(%v) = %d, want %d", c.in, got, c.want)
		}
	}
}

// Every record type goes through the same TTL conversion, including the
// types parsed through libdns.RR (SRV and the default branch).
func TestLibdnsRecordAutoTTLIsServedTTL(t *testing.T) {
	flags := 0
	recs := []cfDNSRecord{
		{Type: "A", Name: "www.example.com", Content: "192.0.2.1", TTL: 1},
		{Type: "AAAA", Name: "www.example.com", Content: "2001:db8::1", TTL: 1},
		{Type: "CNAME", Name: "alias.example.com", Content: "www.example.com", TTL: 1},
		{Type: "MX", Name: "example.com", Content: "mail.example.com", TTL: 1},
		{Type: "NS", Name: "sub.example.com", Content: "ns1.example.net", TTL: 1},
		{Type: "TXT", Name: "example.com", Content: `"v=spf1 -all"`, TTL: 1},
	}
	caa := cfDNSRecord{Type: "CAA", Name: "example.com", Content: `0 issue "letsencrypt.org"`, TTL: 1}
	caa.Data.Flags = &flags
	caa.Data.Tag = "issue"
	caa.Data.Value = "letsencrypt.org"
	srv := cfDNSRecord{Type: "SRV", Name: "_imaps._tcp.example.com", TTL: 1}
	srv.Data.Priority, srv.Data.Weight, srv.Data.Port, srv.Data.Target = 0, 0, 993, "mail.example.com"
	ds := cfDNSRecord{Type: "DS", Name: "sub.example.com", Content: "2371 13 2 1F987CC6583E92DF0890718C42", TTL: 1}
	recs = append(recs, caa, srv, ds)

	for _, r := range recs {
		got, err := r.libdnsRecord("example.com")
		if err != nil {
			t.Fatalf("%s: libdnsRecord: %v", r.Type, err)
		}
		if ttl := got.RR().TTL; ttl != 300*time.Second {
			t.Errorf("%s: TTL %v, want 5m0s", r.Type, ttl)
		}
	}

	explicit := cfDNSRecord{Type: "A", Name: "www.example.com", Content: "192.0.2.1", TTL: 120}
	got, err := explicit.libdnsRecord("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if ttl := got.RR().TTL; ttl != 120*time.Second {
		t.Errorf("explicit TTL changed: %v, want 2m0s", ttl)
	}
}

// What is sent: 300 goes out as "ttl":1, no TTL leaves the key out, any
// other TTL is sent as it is.
func TestCloudflareRecordSendsAutoTTL(t *testing.T) {
	for _, c := range []struct {
		ttl  time.Duration
		want any // nil: key absent
	}{
		{300 * time.Second, float64(1)},
		{0, nil},
		{120 * time.Second, float64(120)},
	} {
		rec, err := cloudflareRecord(libdns.TXT{Name: "@", TTL: c.ttl, Text: "x"})
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		var top map[string]any
		if err := json.Unmarshal(b, &top); err != nil {
			t.Fatal(err)
		}
		if got := top["ttl"]; got != c.want {
			t.Errorf("TTL %v: sent ttl %v, want %v (%s)", c.ttl, got, c.want, b)
		}
	}
}

// fakeCloudflare answers the few API calls GetRecords and SetRecords make,
// and records the bodies it was sent.
type fakeCloudflare struct {
	records []cfDNSRecord
	sent    []map[string]any
}

func (f *fakeCloudflare) Do(req *http.Request) (*http.Response, error) {
	var result any
	info := &cfResultInfo{Page: 1, PerPage: 100}
	switch {
	case req.Method == http.MethodGet && req.URL.Path == "/client/v4/zones":
		result = []cfZone{{ID: "zone1", Name: "example.com"}}
	case req.Method == http.MethodGet:
		var out []cfDNSRecord
		for _, r := range f.records {
			if typ := req.URL.Query().Get("type"); typ != "" && r.Type != typ {
				continue
			}
			if name := req.URL.Query().Get("name"); name != "" && r.Name != strings.TrimSuffix(name, ".") {
				continue
			}
			out = append(out, r)
		}
		result = out
	default: // POST or PATCH: echo the record back as Cloudflare would store it
		body, _ := io.ReadAll(req.Body)
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		f.sent = append(f.sent, m)
		var r cfDNSRecord
		_ = json.Unmarshal(body, &r)
		if r.TTL == 0 {
			r.TTL = 1
		}
		r.Name = r.Name + ".example.com"
		result = r
	}
	raw, _ := json.Marshal(result)
	if list, ok := result.([]cfDNSRecord); ok {
		info.Count, info.TotalCount = len(list), len(list)
	}
	resp, _ := json.Marshal(cfResponse{Result: raw, Success: true, ResultInfo: info})
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(resp)), Header: http.Header{}}, nil
}

// End to end through the provider: an automatic record reads as 300, and
// writing it back unchanged sends it as automatic again.
func TestProviderAutoTTLRoundTrip(t *testing.T) {
	fake := &fakeCloudflare{records: []cfDNSRecord{
		{ID: "r1", Type: "A", Name: "www.example.com", Content: "192.0.2.1", TTL: 1, Proxied: true},
		{ID: "r2", Type: "A", Name: "api.example.com", Content: "192.0.2.2", TTL: 3600},
	}}
	p := &Provider{APIToken: "t", HTTPClient: fake}
	ctx := context.Background()

	recs, err := p.GetRecords(ctx, "example.com.")
	if err != nil {
		t.Fatalf("GetRecords: %v", err)
	}
	want := map[string]time.Duration{"www": 300 * time.Second, "api": time.Hour}
	for _, r := range recs {
		rr := r.RR()
		if rr.TTL != want[rr.Name] {
			t.Errorf("%s: TTL %v, want %v", rr.Name, rr.TTL, want[rr.Name])
		}
	}

	if _, err := p.SetRecords(ctx, "example.com.", recs); err != nil {
		t.Fatalf("SetRecords: %v", err)
	}
	if len(fake.sent) != 2 {
		t.Fatalf("sent %d bodies, want 2", len(fake.sent))
	}
	sentTTL := map[string]any{}
	for _, m := range fake.sent {
		sentTTL[m["name"].(string)] = m["ttl"]
	}
	if sentTTL["www"] != float64(1) || sentTTL["api"] != float64(3600) {
		t.Errorf("sent TTLs %v, want www:1 api:3600", sentTTL)
	}
}
