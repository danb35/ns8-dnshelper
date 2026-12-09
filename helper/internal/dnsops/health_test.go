package dnsops

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/danb35/ns8-dnshelper/helper/internal/contract"
)

// fakeAuth is one fake authoritative server: the zones it serves, as records
// in presentation format. A child zone's NS records in a parent zone it
// serves make a delegation; the DS records for it sit in the parent too.
type fakeAuth struct {
	mu    sync.Mutex
	zones map[string][]dns.RR // zone FQDN -> records
	down  bool
}

func (f *fakeAuth) set(zone string, rrs ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.zones == nil {
		f.zones = map[string][]dns.RR{}
	}
	var out []dns.RR
	for _, s := range rrs {
		rr, err := dns.NewRR(s)
		if err != nil {
			panic(s + ": " + err.Error())
		}
		out = append(out, rr)
	}
	f.zones[dns.Fqdn(zone)] = out
}

func (f *fakeAuth) setDown(down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down = down
}

func (f *fakeAuth) serve(w dns.ResponseWriter, req *dns.Msg) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return // no answer: the client times out
	}
	m := new(dns.Msg)
	m.SetReply(req)
	q := req.Question[0]
	qname := strings.ToLower(q.Name)
	// the deepest zone served that contains the name
	zone := ""
	for z := range f.zones {
		if dns.IsSubDomain(z, qname) && len(z) > len(zone) {
			zone = z
		}
	}
	if zone == "" {
		m.Rcode = dns.RcodeRefused
		_ = w.WriteMsg(m)
		return
	}
	rrs := f.zones[zone]
	// a delegation below the zone that contains the name
	cut := ""
	for _, rr := range rrs {
		n := strings.ToLower(rr.Header().Name)
		if rr.Header().Rrtype == dns.TypeNS && n != zone && dns.IsSubDomain(n, qname) && len(n) > len(cut) {
			cut = n
		}
	}
	if cut != "" && !(q.Qtype == dns.TypeDS && qname == cut) {
		for _, rr := range rrs {
			if strings.EqualFold(rr.Header().Name, cut) && rr.Header().Rrtype == dns.TypeNS {
				m.Ns = append(m.Ns, rr)
				ns := strings.ToLower(rr.(*dns.NS).Ns)
				for _, g := range rrs {
					if strings.EqualFold(g.Header().Name, ns) && (g.Header().Rrtype == dns.TypeA || g.Header().Rrtype == dns.TypeAAAA) {
						m.Extra = append(m.Extra, g)
					}
				}
			}
		}
		_ = w.WriteMsg(m)
		return
	}
	m.Authoritative = true
	exists := false
	for _, rr := range rrs {
		if strings.EqualFold(rr.Header().Name, qname) {
			exists = true
			if rr.Header().Rrtype == q.Qtype {
				m.Answer = append(m.Answer, rr)
			}
		}
	}
	if !exists {
		m.Rcode = dns.RcodeNameError
	}
	if len(m.Answer) == 0 {
		for _, rr := range rrs {
			if rr.Header().Rrtype == dns.TypeSOA {
				m.Ns = append(m.Ns, rr)
			}
		}
	}
	_ = w.WriteMsg(m)
}

// healthWorld is a root, a "test." TLD and two servers for example.test, at
// documentation addresses mapped to local ports.
type healthWorld struct {
	root, tld, ns1, ns2 *fakeAuth
	targets             map[string]string
	key, otherKey       *dns.DNSKEY
}

func startFake(t *testing.T, f *fakeAuth) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(f.serve)}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

const (
	rootAddr = "192.0.2.1"
	tldAddr  = "192.0.2.2"
	ns1Addr  = "192.0.2.3"
	ns2Addr  = "192.0.2.4"
)

func newHealthWorld(t *testing.T) *healthWorld {
	w := &healthWorld{root: &fakeAuth{}, tld: &fakeAuth{}, ns1: &fakeAuth{}, ns2: &fakeAuth{}, targets: map[string]string{}}
	w.key = newKey(t)
	w.otherKey = newKey(t)
	w.root.set(".",
		". 86400 IN SOA a.root. nstld. 1 1800 900 604800 86400",
		". 86400 IN NS a.root.",
		"test. 86400 IN NS ns.tld.test.",
		"ns.tld.test. 86400 IN A "+tldAddr)
	w.tld.set("test.",
		"test. 3600 IN SOA ns.tld.test. h. 1 1800 900 604800 3600",
		"test. 3600 IN NS ns.tld.test.",
		"ns.tld.test. 3600 IN A "+tldAddr,
		"example.test. 3600 IN NS ns1.example.test.",
		"example.test. 3600 IN NS ns2.example.test.",
		"ns1.example.test. 3600 IN A "+ns1Addr,
		"ns2.example.test. 3600 IN A "+ns2Addr,
		"undelegated.test. 3600 IN TXT \"no NS here\"")
	w.setChild(w.ns1, 10, "", nil)
	w.setChild(w.ns2, 10, "", nil)
	for addr, f := range map[string]*fakeAuth{rootAddr: w.root, tldAddr: w.tld, ns1Addr: w.ns1, ns2Addr: w.ns2} {
		w.targets[addr] = startFake(t, f)
	}
	return w
}

func newKey(t *testing.T) *dns.DNSKEY {
	t.Helper()
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags: 257, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}
	if _, err := k.Generate(256); err != nil {
		t.Fatal(err)
	}
	return k
}

// setChild fills a child server: a SOA with the serial, NS records, extra
// records, and the DNSKEY when key is given.
func (w *healthWorld) setChild(f *fakeAuth, serial int, extraNS string, key *dns.DNSKEY, extra ...string) {
	rrs := []string{
		"example.test. 3600 IN SOA ns1.example.test. h. " + strconv.Itoa(serial) + " 1800 900 604800 3600",
		"example.test. 3600 IN NS ns1.example.test.",
		"example.test. 3600 IN NS ns2.example.test.",
		"ns1.example.test. 3600 IN A " + ns1Addr,
		"ns2.example.test. 3600 IN A " + ns2Addr,
	}
	if extraNS != "" {
		rrs = append(rrs, "example.test. 3600 IN NS "+extraNS)
	}
	if key != nil {
		rrs = append(rrs, key.String())
	}
	f.set("example.test.", append(rrs, extra...)...)
}

func (w *healthWorld) withDS(keys ...*dns.DNSKEY) {
	rrs := []string{
		"test. 3600 IN SOA ns.tld.test. h. 1 1800 900 604800 3600",
		"test. 3600 IN NS ns.tld.test.",
		"ns.tld.test. 3600 IN A " + tldAddr,
		"example.test. 3600 IN NS ns1.example.test.",
		"example.test. 3600 IN NS ns2.example.test.",
		"ns1.example.test. 3600 IN A " + ns1Addr,
		"ns2.example.test. 3600 IN A " + ns2Addr,
	}
	for _, k := range keys {
		rrs = append(rrs, k.ToDS(dns.SHA256).String())
	}
	w.tld.set("test.", rrs...)
}

func (w *healthWorld) checker() *HealthChecker {
	return &HealthChecker{Roots: []string{rootAddr}, Timeout: 300 * time.Millisecond,
		Resolver: fakeResolver{}, Target: func(a string) string {
			if t, ok := w.targets[a]; ok {
				return t
			}
			return "127.0.0.1:9" // nothing listens: no answer
		}}
}

func (w *healthWorld) check(t *testing.T, zone string, recs ...contract.Record) contract.ZoneHealth {
	t.Helper()
	rep := w.checker().Check(context.Background(), []contract.HealthZone{{Zone: zone, Records: recs}})
	if rep.NodeDNS != "ok" || len(rep.Zones) != 1 {
		t.Fatalf("report %+v", rep)
	}
	return rep.Zones[0]
}

func wantStatus(t *testing.T, z contract.ZoneHealth, check, status string) {
	t.Helper()
	if got := z.Checks[check]; got.Status != status {
		t.Errorf("%s: %s (%s %v), want %s", check, got.Status, got.Message, got.Details, status)
	}
}

func TestHealthAllGood(t *testing.T) {
	w := newHealthWorld(t)
	z := w.check(t, "Example.Test.")
	if z.Zone != "example.test" {
		t.Errorf("zone %q", z.Zone)
	}
	for _, c := range []string{CheckDelegation, CheckServers, CheckSerial, CheckDNSSEC} {
		wantStatus(t, z, c, HealthOK)
	}
	if !strings.Contains(z.Checks[CheckDelegation].Message, "delegated from test") {
		t.Errorf("delegation message %q", z.Checks[CheckDelegation].Message)
	}
	if !strings.Contains(z.Checks[CheckDNSSEC].Message, "not signed") {
		t.Errorf("dnssec message %q", z.Checks[CheckDNSSEC].Message)
	}
}

func TestHealthNodeUnreachable(t *testing.T) {
	w := newHealthWorld(t)
	w.root.setDown(true)
	rep := w.checker().Check(context.Background(), []contract.HealthZone{{Zone: "example.test"}})
	if rep.NodeDNS != "unreachable" || len(rep.Zones) != 0 {
		t.Fatalf("report %+v", rep)
	}
}

func TestHealthNoDelegation(t *testing.T) {
	w := newHealthWorld(t)
	z := w.check(t, "missing.test", contract.Record{Name: "@", Type: "MX"})
	wantStatus(t, z, CheckDelegation, HealthFailed)
	wantStatus(t, z, CheckServers, HealthUnknown)
	if len(z.Records) != 1 || z.Records[0].Status != HealthUnknown {
		t.Errorf("records %+v", z.Records)
	}
	z = w.check(t, "undelegated.test")
	wantStatus(t, z, CheckDelegation, HealthFailed)
	if !strings.Contains(z.Checks[CheckDelegation].Message, "no delegation") {
		t.Errorf("message %q", z.Checks[CheckDelegation].Message)
	}
}

func TestHealthServersAndSerial(t *testing.T) {
	w := newHealthWorld(t)
	w.setChild(w.ns2, 9, "", nil)
	z := w.check(t, "example.test")
	wantStatus(t, z, CheckServers, HealthOK)
	wantStatus(t, z, CheckSerial, HealthWarning)

	w.ns2.setDown(true)
	z = w.check(t, "example.test")
	wantStatus(t, z, CheckServers, HealthWarning)
	wantStatus(t, z, CheckSerial, HealthOK)
	wantStatus(t, z, CheckDelegation, HealthOK)

	w.ns1.setDown(true)
	z = w.check(t, "example.test")
	wantStatus(t, z, CheckServers, HealthFailed)
	wantStatus(t, z, CheckDelegation, HealthFailed)
	wantStatus(t, z, CheckSerial, HealthUnknown)
}

func TestHealthDelegationMismatch(t *testing.T) {
	w := newHealthWorld(t)
	w.setChild(w.ns1, 10, "ns3.example.net.", nil)
	w.setChild(w.ns2, 10, "ns3.example.net.", nil)
	z := w.check(t, "example.test")
	wantStatus(t, z, CheckDelegation, HealthWarning)
	if d := z.Checks[CheckDelegation].Details; len(d) != 2 || !strings.Contains(d[1], "ns3.example.net") {
		t.Errorf("details %v", d)
	}
}

func TestHealthDNSSEC(t *testing.T) {
	w := newHealthWorld(t)
	w.setChild(w.ns1, 10, "", w.key)
	w.setChild(w.ns2, 10, "", w.key)
	w.withDS(w.key)
	wantStatus(t, w.check(t, "example.test"), CheckDNSSEC, HealthOK)

	w.withDS(w.key, w.otherKey)
	wantStatus(t, w.check(t, "example.test"), CheckDNSSEC, HealthWarning)

	w.withDS(w.otherKey)
	z := w.check(t, "example.test")
	wantStatus(t, z, CheckDNSSEC, HealthFailed)
	if !strings.Contains(z.Checks[CheckDNSSEC].Message, "refuse") {
		t.Errorf("message %q", z.Checks[CheckDNSSEC].Message)
	}
}

func TestHealthWatchedRecords(t *testing.T) {
	w := newHealthWorld(t)
	extra := []string{
		"example.test. 3600 IN MX 10 mail.example.test.",
		`example.test. 3600 IN TXT "v=spf1 mx -all"`,
		`example.test. 3600 IN TXT "google-site-verification=x"`,
	}
	w.setChild(w.ns1, 10, "", nil, extra...)
	w.setChild(w.ns2, 10, "", nil, extra[0])
	z := w.check(t, "example.test",
		contract.Record{Name: "@", Type: "mx"},
		contract.Record{Name: "@", Type: "MX", Data: "10 MAIL.example.test"},
		contract.Record{Name: "@", Type: "TXT", Data: "v=spf1 mx -all"},
		contract.Record{Name: "_dmarc", Type: "TXT"},
		contract.Record{Name: "@", Type: "MX", Data: "20 other.example.test."})
	want := []string{HealthOK, HealthOK, HealthWarning, HealthFailed, HealthFailed}
	for i, r := range z.Records {
		if r.Status != want[i] {
			t.Errorf("record %d %s %s %q: %s (%s), want %s", i, r.Name, r.Type, r.Data, r.Status, r.Message, want[i])
		}
		if len(r.Servers) != 2 {
			t.Errorf("record %d: %d servers", i, len(r.Servers))
		}
	}
	if z.Records[0].Type != "MX" || z.Records[0].Servers[0].Values[0] != "10 mail.example.test." {
		t.Errorf("first record %+v", z.Records[0])
	}
}
