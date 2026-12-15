package registry

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/libdns/mijnhost"
	"github.com/libdns/mijnhost/client"

	"github.com/danb35/ns8-dnshelper/helper/internal/contract"
	"github.com/danb35/ns8-dnshelper/helper/internal/dnsops"
)

// These run against a fake API, but currently fail with libdns/mijnhost v1.3.1.
// Re-run after upgrading the provider; remove the gate once they pass.
func mijnHostRegression(t *testing.T, records []client.DNSRecord) (*dnsops.Ops, *[]client.DNSRecord, *[]string) {
	t.Helper()
	if os.Getenv("DNSHELPER_MIJNHOST_REGRESSION") != "1" {
		t.Skip("awaiting upstream Mijn Host fixes; set DNSHELPER_MIJNHOST_REGRESSION=1 to run against the fake")
	}
	var writes []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": 200, "data": map[string]any{"records": records}})
			return
		}
		var payload struct {
			Records []client.DNSRecord `json:"records"`
			Record  struct {
				client.DNSRecord
				OldValue string `json:"old_value"`
			} `json:"record"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode request: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		writes = append(writes, r.Method)
		switch r.Method {
		case http.MethodPut:
			records = payload.Records
		case http.MethodPost:
			records = append(records, payload.Record.DNSRecord)
		case http.MethodDelete, http.MethodPatch:
			old := payload.Record.Value
			if r.Method == http.MethodPatch {
				old = payload.Record.OldValue
			}
			found := false
			for i, record := range records {
				if record.Name == payload.Record.Name && record.Type == payload.Record.Type && record.Value == old {
					if r.Method == http.MethodDelete {
						records = append(records[:i], records[i+1:]...)
					} else {
						records[i] = payload.Record.DNSRecord
					}
					found = true
					break
				}
			}
			if !found {
				http.Error(w, "record not found", http.StatusNotFound)
				return
			}
		default:
			t.Errorf("unexpected method %s", r.Method)
			http.Error(w, "unexpected method", http.StatusMethodNotAllowed)
			return
		}
		_, _ = w.Write([]byte(`{"status":200}`))
	}))
	t.Cleanup(server.Close)
	base, err := url.Parse(server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	p := mijnHostProvider{&mijnhost.Provider{ApiKey: "test", BaseUri: (*mijnhost.ApiBaseUri)(base)}}
	return &dnsops.Ops{Provider: p, Zone: "example.com"}, &records, &writes
}

func TestMijnHostRegressionUnrelatedHTTPSName(t *testing.T) {
	existing := client.DNSRecord{Name: "_8443._https.www.example.com.", Type: "HTTPS", Value: `1 . alpn=h2 port=8443`, TTL: 300}
	o, records, _ := mijnHostRegression(t, []client.DNSRecord{existing})
	_, err := o.AppendRecords(context.Background(), []contract.Record{{Name: "new", Type: "A", Data: "192.0.2.1", TTL: 300}}, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range *records {
		if record == existing {
			if _, err := o.GetRecords(context.Background(), nil); err != nil {
				t.Fatalf("zone became unreadable: %v", err)
			}
			return
		}
	}
	t.Fatalf("unrelated HTTPS record changed: %+v", *records)
}

func TestMijnHostRegressionDeleteHTTPSParameters(t *testing.T) {
	for i := 0; i < 30; i++ {
		existing := client.DNSRecord{Name: "web.example.com.", Type: "HTTPS", Value: `1 . alpn=h2 ipv4hint=192.0.2.1 ipv6hint=2001:db8::1`, TTL: 300}
		keep := client.DNSRecord{Name: "keep.example.com.", Type: "A", Value: "192.0.2.2", TTL: 300}
		o, records, _ := mijnHostRegression(t, []client.DNSRecord{existing, keep})
		_, err := o.DeleteRecords(context.Background(), []contract.Record{{Name: "web", Type: existing.Type, Data: existing.Value}}, false)
		if err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
		if len(*records) != 1 || (*records)[0] != keep {
			t.Fatalf("attempt %d: HTTPS was not deleted or another record changed: %+v", i, *records)
		}
	}
}

func TestMijnHostRegressionTTLValidationBeforeDelete(t *testing.T) {
	existing := client.DNSRecord{Name: "www.example.com.", Type: "A", Value: "192.0.2.1", TTL: 300}
	o, records, writes := mijnHostRegression(t, []client.DNSRecord{existing})
	_, err := o.SetRecords(context.Background(), []contract.Record{{Name: "www", Type: "A", Data: existing.Value, TTL: 172800}}, contract.ModeRRset, nil, false)
	if err != nil {
		if len(*writes) != 0 || len(*records) != 1 || (*records)[0] != existing {
			t.Fatalf("rejected TTL after a write: %v, records %+v, error %v", *writes, *records, err)
		}
		return
	}
	if len(*records) != 1 || (*records)[0].TTL != 172800 {
		t.Fatalf("accepted TTL was not preserved: %+v", *records)
	}
}

// libdns/mijnhost#11 proposes APIError.Code; use it for classification after
// upgrading instead of depending on the provider's error-message wording.
func TestMijnHostRegressionAuthenticationErrors(t *testing.T) {
	if os.Getenv("DNSHELPER_MIJNHOST_REGRESSION") != "1" {
		t.Skip("awaiting upstream structured API errors")
	}
	const secret = "test-secret-value"
	tests := []struct {
		name        string
		httpStatus  int
		bodyStatus  int
		description string
		want        string
	}{
		{"invalid-token", 401, 401, "No valid API key set", contract.CodeAuthFailed},
		{"ip-allowlist", 401, 401, "Remote IP address is not found in the API key whitelist", contract.CodeAuthFailed},
		{"forbidden", 403, 403, "Access denied", contract.CodeAuthFailed},
		{"http-200-body-401", 200, 401, "No valid API key set", contract.CodeAuthFailed},
		{"rate-limit", 429, 429, "Too many requests", contract.CodeProviderError},
		{"server-error-scrubbed", 500, 500, "Request failed: " + secret, contract.CodeProviderError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.httpStatus)
				_ = json.NewEncoder(w).Encode(map[string]any{"status": tt.bodyStatus, "status_description": tt.description})
			}))
			defer server.Close()
			base, err := url.Parse(server.URL + "/")
			if err != nil {
				t.Fatal(err)
			}
			p := mijnHostProvider{&mijnhost.Provider{ApiKey: secret, BaseUri: (*mijnhost.ApiBaseUri)(base)}}
			for _, op := range []struct {
				name string
				call func() error
			}{
				{"get-records", func() error { _, err := p.GetRecords(context.Background(), "example.com."); return err }},
				{"list-zones", func() error { _, err := p.ListZones(context.Background()); return err }},
			} {
				t.Run(op.name, func(t *testing.T) {
					err := op.call()
					if err == nil {
						t.Fatal("provider accepted an error response")
					}
					got := dnsops.ProviderError(err, []string{secret})
					if got.Code != tt.want || strings.Contains(got.Message, secret) {
						t.Fatalf("got code %q, want %q; secret exposed: %t", got.Code, tt.want, strings.Contains(got.Message, secret))
					}
				})
			}
		})
	}
}
