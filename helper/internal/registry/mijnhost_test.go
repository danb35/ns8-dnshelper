package registry

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/libdns/libdns"
	"github.com/libdns/mijnhost"
	"github.com/libdns/mijnhost/client"

	"github.com/danb35/ns8-dnshelper/helper/internal/contract"
	"github.com/danb35/ns8-dnshelper/helper/internal/dnsops"
)

func TestMijnHostRegistration(t *testing.T) {
	d, ok := Get("mijnhost")
	if !ok {
		t.Fatal("provider not registered")
	}
	if _, err := d.Check(nil); err == nil {
		t.Fatal("missing API key accepted")
	}
	if got := d.Secrets(map[string]string{"api_key": "secret"}); !reflect.DeepEqual(got, []string{"secret"}) {
		t.Fatalf("secret fields: %v", got)
	}
	p, ok := d.New(map[string]string{"api_key": "secret"}).(mijnHostProvider)
	if !ok || p.provider.ApiKey != "secret" {
		t.Fatal("constructor did not pass API key")
	}
	if _, ok := any(p).(libdns.RecordSetter); ok {
		t.Fatal("unsafe SetRecords interface exposed")
	}
}

func TestMijnHostRecordTypeRoundTrips(t *testing.T) {
	tests := []contract.Record{
		{Name: "www", Type: "A", Data: "192.0.2.1", TTL: 300},
		{Name: "ipv6", Type: "AAAA", Data: "2001:db8::1", TTL: 300},
		{Name: "alias", Type: "ALIAS", Data: "target.example.net.", TTL: 300},
		{Name: "caa", Type: "CAA", Data: `0 issue "letsencrypt.org"`, TTL: 300},
		{Name: "cname", Type: "CNAME", Data: "target.example.net.", TTL: 300},
		{Name: "child", Type: "DS", Data: "12345 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF", TTL: 300},
		{Name: "web", Type: "HTTPS", Data: "1 .", TTL: 300},
		{Name: "web-alias", Type: "HTTPS", Data: "0 target.example.net.", TTL: 300},
		{Name: "delegated", Type: "NS", Data: "ns.example.net.", TTL: 300},
		{Name: "host", Type: "SSHFP", Data: "1 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF", TTL: 300},
		{Name: "_sip", Type: "SVCB", Data: "1 sip.example.net.", TTL: 300},
		{Name: "_smtp", Type: "SVCB", Data: "0 mail.example.net.", TTL: 300},
		{Name: "_443._tcp", Type: "TLSA", Data: "3 1 1 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF", TTL: 300},
	}
	def, _ := Get("mijnhost")
	for _, record := range tests {
		t.Run(record.Type+"/"+record.Name, func(t *testing.T) {
			advertised := false
			for _, typ := range def.Info().Types {
				advertised = advertised || typ == record.Type
			}
			if !advertised {
				t.Fatalf("%s not advertised", record.Type)
			}
			var records []client.DNSRecord
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.Method {
				case http.MethodGet:
					_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"records": records}})
				case http.MethodPut:
					var body struct {
						Records []client.DNSRecord `json:"records"`
					}
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
					}
					records = body.Records
					_, _ = w.Write([]byte(`{"status":200}`))
				default:
					t.Errorf("unexpected method %s", r.Method)
				}
			}))
			defer server.Close()
			base, err := url.Parse(server.URL + "/")
			if err != nil {
				t.Fatal(err)
			}
			p := mijnHostProvider{&mijnhost.Provider{ApiKey: "secret", BaseUri: (*mijnhost.ApiBaseUri)(base)}}
			o := dnsops.Ops{Provider: p, Zone: "example.com"}
			ctx := context.Background()
			if _, err := o.AppendRecords(ctx, []contract.Record{record}, false); err != nil {
				t.Fatal(err)
			}
			if len(records) != 1 || records[0].Type != record.Type ||
				records[0].Name != record.Name+".example.com." ||
				strings.TrimSpace(records[0].Value) != record.Data {
				t.Fatalf("unexpected wire record: %+v", records)
			}
			got, err := o.GetRecords(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Records) != 1 || got.Records[0].Type != record.Type ||
				got.Records[0].Name != record.Name || strings.TrimSpace(got.Records[0].Data) != record.Data {
				t.Fatalf("unexpected record read: %+v", got.Records)
			}
			if _, err := o.DeleteRecords(ctx, []contract.Record{record}, false); err != nil {
				t.Fatal(err)
			}
			if len(records) != 0 {
				t.Fatalf("record not deleted: %+v", records)
			}
		})
	}
}

func TestMijnHostWritesAndPreservesZone(t *testing.T) {
	records := []client.DNSRecord{
		{Type: "A", Name: "www.example.com.", Value: "192.0.2.1", TTL: 300},
		{Type: "TXT", Name: "keep.example.com.", Value: "existing", TTL: 600},
	}
	var puts int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("api-key") != "secret" || r.URL.Path != "/domains/example.com/dns" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"records": records}})
		case http.MethodPut:
			var body struct {
				Records []client.DNSRecord `json:"records"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			records = body.Records
			puts++
			_, _ = w.Write([]byte(`{"status":200}`))
		default:
			t.Errorf("unexpected method %s", r.Method)
		}
	}))
	defer server.Close()
	base, err := url.Parse(server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	p := mijnHostProvider{&mijnhost.Provider{ApiKey: "secret", BaseUri: (*mijnhost.ApiBaseUri)(base)}}
	ctx := context.Background()
	add := []libdns.Record{
		libdns.RR{Name: "_autodiscover._tcp", Type: "SRV", TTL: 300 * time.Second, Data: "0 0 443 mail.example.com."},
		libdns.RR{Name: "@", Type: "MX", TTL: 300 * time.Second, Data: "0 mail.example.com."},
		libdns.RR{Name: "long", Type: "TXT", TTL: 300 * time.Second, Data: strings.Repeat("x", 400)},
		libdns.RR{Name: "escaped", Type: "TXT", TTL: 300 * time.Second, Data: `quoted "value" and \ backslash`},
	}
	if _, err := p.AppendRecords(ctx, "example.com.", add); err != nil {
		t.Fatal(err)
	}
	for _, want := range []client.DNSRecord{
		{Type: "A", Name: "www.example.com.", Value: "192.0.2.1", TTL: 300},
		{Type: "TXT", Name: "keep.example.com.", Value: "existing", TTL: 600},
		{Type: "SRV", Name: "_autodiscover._tcp.example.com.", Value: "0 0 443 mail.example.com.", TTL: 300},
		{Type: "MX", Name: "example.com.", Value: "0 mail.example.com.", TTL: 300},
		{Type: "TXT", Name: "long.example.com.", Value: strings.Repeat("x", 400), TTL: 300},
		{Type: "TXT", Name: "escaped.example.com.", Value: `quoted "value" and \ backslash`, TTL: 300},
	} {
		found := false
		for _, got := range records {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Errorf("missing wire record %#v in %#v", want, records)
		}
	}
	if _, err := p.DeleteRecords(ctx, "example.com.", add[:1]); err != nil {
		t.Fatal(err)
	}
	if puts != 2 || len(records) != 5 {
		t.Fatalf("delete: %d writes, records %#v", puts, records)
	}
	records[0].TTL = 172800
	if _, err := p.AppendRecords(ctx, "example.com.", add[:1]); err == nil || puts != 2 {
		t.Fatalf("unsafe existing TTL accepted: %v", err)
	}
	records[0].TTL = 300
	tooLong := []libdns.Record{libdns.RR{Name: "x", Type: "A", Data: "192.0.2.2", TTL: 172800 * time.Second}}
	if _, err := p.AppendRecords(ctx, "example.com.", tooLong); err == nil || puts != 2 {
		t.Fatalf("unsafe requested TTL accepted: %v", err)
	}

	second := libdns.RR{Name: "keep", Type: "TXT", Data: "second", TTL: 600 * time.Second}
	if _, err := p.AppendRecords(ctx, "example.com.", []libdns.Record{second}); err != nil {
		t.Fatal(err)
	}
	o := dnsops.Ops{Provider: p, Zone: "example.com"}
	_, err = o.SetRecords(ctx, []contract.Record{
		{Name: "keep", Type: "TXT", Data: "second", TTL: 600},
		{Name: "keep", Type: "TXT", Data: "third", TTL: 600},
	}, contract.ModeRRset, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, record := range records {
		if record.Type == "TXT" && record.Name == "keep.example.com." {
			kept = append(kept, record.Value)
		}
	}
	if !reflect.DeepEqual(kept, []string{"second", "third"}) {
		t.Fatalf("RRset replacement lost or kept a value: %v", kept)
	}
}
