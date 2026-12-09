package dnsops

// Zone health checks (DESIGN.md, "Zone health checks"): run on a timer, from
// the node, with no provider and no credentials. Each check reports its raw
// result for this run; the hysteresis (a status changes only after several
// runs agree) is applied by the Python side, which keeps the history.

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/danb35/ns8-dnshelper/helper/internal/contract"
	"github.com/danb35/ns8-dnshelper/helper/internal/txtfmt"
)

// Health statuses.
const (
	HealthOK      = "ok"
	HealthWarning = "warning"
	HealthFailed  = "failed"
	HealthUnknown = "unknown"
)

// The checks of a zone, besides its watched records.
const (
	CheckDelegation = "delegation"
	CheckServers    = "servers"
	CheckSerial     = "serial"
	CheckDNSSEC     = "dnssec"
)

// RootServers are the root servers' addresses (IANA root hints, b changed in
// 2023). The walk starts from them, so it sees the delegation as the parent
// zone publishes it, not as a resolver has cached the zone's own NS records.
var RootServers = []string{
	"198.41.0.4", "170.247.170.2", "192.33.4.12", "199.7.91.13", "192.203.230.10", "192.5.5.241",
	"192.112.36.4", "198.97.190.53", "192.36.148.17", "192.58.128.30", "193.0.14.129", "199.7.83.42",
	"202.12.27.33",
	"2001:503:ba3e::2:30", "2801:1b8:10::b", "2001:500:2::c", "2001:500:2d::d", "2001:500:a8::e",
	"2001:500:2f::f", "2001:500:12::d0d", "2001:500:1::53", "2001:7fe::53", "2001:503:c27::2:30",
	"2001:7fd::1", "2001:500:9f::42", "2001:dc3::35",
}

const (
	maxWalkDepth     = 12
	maxTriesPerLevel = 4
	healthParallel   = 4
	rootProbes       = 3
)

// HealthChecker runs check-health. The zero value uses the real root servers,
// port 53 and the system resolver (only for name servers without glue).
type HealthChecker struct {
	Roots    []string
	Port     string
	Resolver Resolver
	Timeout  time.Duration
	// Target, for tests, maps a server address to the host:port to dial.
	Target func(addr string) string
}

func (h *HealthChecker) port() string {
	if h.Port == "" {
		return "53"
	}
	return h.Port
}

func (h *HealthChecker) resolver() Resolver {
	if h.Resolver == nil {
		return net.DefaultResolver
	}
	return h.Resolver
}

// query asks one address without recursion, over UDP and again over TCP when
// the answer is truncated.
func (h *HealthChecker) query(ctx context.Context, addr, name string, qtype uint16, dnssec bool) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = false
	m.SetEdns0(4096, dnssec)
	timeout := h.Timeout
	if timeout == 0 {
		timeout = propagationTimeout
	}
	target := net.JoinHostPort(addr, h.port())
	if h.Target != nil {
		target = h.Target(addr)
	}
	c := &dns.Client{Timeout: timeout}
	r, _, err := c.ExchangeContext(ctx, m, target)
	if err == nil && r.Truncated {
		c.Net = "tcp"
		r, _, err = c.ExchangeContext(ctx, m, target)
	}
	return r, err
}

func isIPv6(addr string) bool {
	ip := net.ParseIP(addr)
	return ip != nil && ip.To4() == nil
}

// Check runs every check on every zone.
func (h *HealthChecker) Check(ctx context.Context, zones []contract.HealthZone) *contract.HealthReport {
	roots := h.Roots
	if roots == nil {
		roots = RootServers
	}
	v4, v6 := h.probe(ctx, roots)
	rep := &contract.HealthReport{NodeDNS: "ok", IPv6: v6, Zones: []contract.ZoneHealth{}}
	if !v4 && !v6 {
		rep.NodeDNS = "unreachable"
		return rep
	}
	var usable []string
	for _, r := range roots {
		if (isIPv6(r) && v6) || (!isIPv6(r) && v4) {
			usable = append(usable, r)
		}
	}
	out := make([]contract.ZoneHealth, len(zones))
	sem := make(chan struct{}, healthParallel)
	var wg sync.WaitGroup
	for i, z := range zones {
		wg.Add(1)
		go func(i int, z contract.HealthZone) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[i] = h.checkZone(ctx, z, usable, v6)
		}(i, z)
	}
	wg.Wait()
	rep.Zones = out
	return rep
}

// probe asks a few root servers of each address family for ". NS": whether
// the node can reach DNS at all, and over IPv6. A node without IPv6 would
// otherwise fail every name server's IPv6 address in every run.
func (h *HealthChecker) probe(ctx context.Context, roots []string) (v4, v6 bool) {
	try := func(want6 bool) bool {
		n := 0
		for _, r := range roots {
			if isIPv6(r) != want6 {
				continue
			}
			if n++; n > rootProbes {
				break
			}
			if resp, err := h.query(ctx, r, ".", dns.TypeNS, false); err == nil && resp.Rcode == dns.RcodeSuccess {
				return true
			}
		}
		return false
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); v4 = try(false) }()
	go func() { defer wg.Done(); v6 = try(true) }()
	wg.Wait()
	return v4, v6
}

// server is one name server and the addresses it is asked at.
type server struct {
	host  string
	addrs []string
}

// delegation is what the walk found: the parent zone, the servers asked for
// it, the name servers it delegates to and their glue.
type delegation struct {
	parent        string
	parentServers []string
	ns            []string
	glue          map[string][]string
	sameServers   bool // the parent's servers answered for the zone themselves
}

// walk follows referrals from the root to the zone. On failure it returns
// the check result to report.
func (h *HealthChecker) walk(ctx context.Context, zone string, roots []string) (*delegation, *contract.HealthCheck) {
	servers, current := roots, "."
	for depth := 0; depth < maxWalkDepth; depth++ {
		var resp *dns.Msg
		tried := 0
		for _, a := range servers {
			if tried++; tried > maxTriesPerLevel {
				break
			}
			r, err := h.query(ctx, a, zone, dns.TypeNS, false)
			if err == nil && (r.Rcode == dns.RcodeSuccess || r.Rcode == dns.RcodeNameError) {
				resp = r
				break
			}
		}
		if resp == nil {
			return nil, &contract.HealthCheck{Status: HealthUnknown,
				Message: fmt.Sprintf("the servers of %s do not answer", zoneLabel(current))}
		}
		if resp.Rcode == dns.RcodeNameError {
			return nil, &contract.HealthCheck{Status: HealthFailed,
				Message: fmt.Sprintf("%s does not exist in %s", strings.TrimSuffix(zone, "."), zoneLabel(current))}
		}
		// A referral: NS records in the authority section, for a zone below
		// the current one that contains ours.
		owner, ns := "", []string{}
		for _, rr := range resp.Ns {
			if n, ok := rr.(*dns.NS); ok {
				o := strings.ToLower(n.Hdr.Name)
				if o != current && dns.IsSubDomain(current, o) && dns.IsSubDomain(o, zone) {
					owner = o
					ns = append(ns, strings.ToLower(n.Ns))
				}
			}
		}
		if !resp.Authoritative && owner != "" {
			glue := map[string][]string{}
			for _, rr := range resp.Extra {
				switch g := rr.(type) {
				case *dns.A:
					k := strings.ToLower(g.Hdr.Name)
					glue[k] = append(glue[k], g.A.String())
				case *dns.AAAA:
					k := strings.ToLower(g.Hdr.Name)
					glue[k] = append(glue[k], g.AAAA.String())
				}
			}
			if owner == zone {
				sort.Strings(ns)
				return &delegation{parent: current, parentServers: servers, ns: uniq(ns), glue: glue}, nil
			}
			next := []string{}
			for _, s := range h.addresses(ctx, uniq(ns), glue, true) {
				next = append(next, s.addrs...)
			}
			if len(next) == 0 {
				return nil, &contract.HealthCheck{Status: HealthUnknown,
					Message: fmt.Sprintf("the name servers of %s cannot be found", strings.TrimSuffix(owner, "."))}
			}
			servers, current = next, owner
			continue
		}
		if resp.Authoritative {
			// The servers of the current zone answer for ours themselves:
			// the same servers host both. Their answer is the delegation.
			answer := []string{}
			for _, rr := range resp.Answer {
				if n, ok := rr.(*dns.NS); ok && strings.EqualFold(n.Hdr.Name, zone) {
					answer = append(answer, strings.ToLower(n.Ns))
				}
			}
			if len(answer) > 0 {
				sort.Strings(answer)
				return &delegation{parent: current, parentServers: servers, ns: uniq(answer),
					glue: map[string][]string{}, sameServers: true}, nil
			}
			return nil, &contract.HealthCheck{Status: HealthFailed,
				Message: fmt.Sprintf("%s has no delegation for the zone", zoneLabel(current))}
		}
		return nil, &contract.HealthCheck{Status: HealthUnknown,
			Message: fmt.Sprintf("the servers of %s gave no usable answer", zoneLabel(current))}
	}
	return nil, &contract.HealthCheck{Status: HealthUnknown, Message: "the delegation is too deep"}
}

// addresses finds each name server's addresses: glue first, then the system
// resolver. IPv6 addresses are left out when the node has no IPv6.
func (h *HealthChecker) addresses(ctx context.Context, hosts []string, glue map[string][]string, v6 bool) []server {
	var out []server
	for _, host := range hosts {
		if len(out) >= maxServers {
			break
		}
		addrs := glue[dns.Fqdn(host)]
		if len(addrs) == 0 {
			if ip := net.ParseIP(strings.TrimSuffix(host, ".")); ip != nil {
				addrs = []string{ip.String()}
			} else if ips, err := h.resolver().LookupIPAddr(ctx, strings.TrimSuffix(host, ".")); err == nil {
				for _, ip := range ips {
					addrs = append(addrs, ip.IP.String())
				}
			}
		}
		var keep []string
		for _, a := range uniq(addrs) {
			if !v6 && isIPv6(a) {
				continue
			}
			keep = append(keep, a)
		}
		sort.Strings(keep)
		if len(keep) > maxAddrsPerServer {
			keep = keep[:maxAddrsPerServer]
		}
		out = append(out, server{host: strings.TrimSuffix(host, "."), addrs: keep})
	}
	return out
}

func uniq(s []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range s {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// answered is one address that answered for the zone authoritatively.
type answered struct {
	host, addr string
	serial     uint32
}

func (h *HealthChecker) checkZone(ctx context.Context, z contract.HealthZone, roots []string, v6 bool) contract.ZoneHealth {
	zone := ZoneFQDN(z.Zone)
	res := contract.ZoneHealth{Zone: strings.TrimSuffix(zone, "."), Checks: map[string]contract.HealthCheck{},
		Records: []contract.RecordHealth{}}
	unknownAll := func(msg string) {
		for _, c := range []string{CheckServers, CheckSerial, CheckDNSSEC} {
			res.Checks[c] = contract.HealthCheck{Status: HealthUnknown, Message: msg}
		}
		for _, r := range z.Records {
			res.Records = append(res.Records, contract.RecordHealth{Name: normName(r.Name), Type: strings.ToUpper(r.Type),
				Data: r.Data, Status: HealthUnknown, Message: msg, Servers: []contract.ServerCheck{}})
		}
	}

	d, fail := h.walk(ctx, zone, roots)
	if fail != nil {
		res.Checks[CheckDelegation] = *fail
		unknownAll("the delegation could not be checked")
		return res
	}

	// servers: each delegated name server answers SOA authoritatively.
	servers := h.addresses(ctx, d.ns, d.glue, v6)
	var good []answered
	var details []string
	total := 0
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, s := range servers {
		if len(s.addrs) == 0 {
			total++
			details = append(details, s.host+": its address cannot be found")
			continue
		}
		for _, a := range s.addrs {
			total++
			wg.Add(1)
			go func(host, addr string) {
				defer wg.Done()
				msg := ""
				r, err := h.query(ctx, addr, zone, dns.TypeSOA, false)
				switch {
				case err != nil:
					msg = "no answer"
				case r.Rcode != dns.RcodeSuccess:
					msg = "answered " + dns.RcodeToString[r.Rcode]
				case !r.Authoritative:
					msg = "not authoritative for the zone"
				default:
					for _, rr := range r.Answer {
						if soa, ok := rr.(*dns.SOA); ok && strings.EqualFold(soa.Hdr.Name, zone) {
							mu.Lock()
							good = append(good, answered{host: host, addr: addr, serial: soa.Serial})
							mu.Unlock()
							return
						}
					}
					msg = "no SOA record"
				}
				mu.Lock()
				details = append(details, fmt.Sprintf("%s (%s): %s", host, addr, msg))
				mu.Unlock()
			}(s.host, a)
		}
	}
	wg.Wait()
	sort.Strings(details)
	sort.Slice(good, func(i, j int) bool {
		if good[i].host != good[j].host {
			return good[i].host < good[j].host
		}
		return good[i].addr < good[j].addr
	})
	switch {
	case total == 0 || len(good) == 0:
		res.Checks[CheckServers] = contract.HealthCheck{Status: HealthFailed,
			Message: "no name server answers for the zone", Details: details}
	case len(good) < total:
		res.Checks[CheckServers] = contract.HealthCheck{Status: HealthWarning,
			Message: fmt.Sprintf("%d of %d server addresses do not answer for the zone", total-len(good), total), Details: details}
	default:
		res.Checks[CheckServers] = contract.HealthCheck{Status: HealthOK,
			Message: fmt.Sprintf("%d server addresses answer", total)}
	}

	// delegation: found; does the parent's NS set match the zone's own?
	switch {
	case len(good) == 0:
		res.Checks[CheckDelegation] = contract.HealthCheck{Status: HealthFailed,
			Message: "no server in the delegation answers for the zone", Details: prefixed("delegated to ", d.ns)}
	default:
		own := h.apexNS(ctx, zone, good)
		parent := zoneLabel(d.parent)
		if own != nil && !sameSet(own, d.ns) {
			res.Checks[CheckDelegation] = contract.HealthCheck{Status: HealthWarning,
				Message: fmt.Sprintf("%s delegates to other name servers than the zone lists", parent),
				Details: []string{"in " + parent + ": " + strings.Join(trimDots(d.ns), ", "),
					"in the zone: " + strings.Join(trimDots(own), ", ")}}
		} else {
			res.Checks[CheckDelegation] = contract.HealthCheck{Status: HealthOK,
				Message: fmt.Sprintf("delegated from %s", parent), Details: prefixed("", trimDots(d.ns))}
		}
	}

	// serial
	serials := map[uint32][]string{}
	for _, g := range good {
		serials[g.serial] = append(serials[g.serial], g.host+" ("+g.addr+")")
	}
	switch len(serials) {
	case 0:
		res.Checks[CheckSerial] = contract.HealthCheck{Status: HealthUnknown, Message: "no server answered"}
	case 1:
		res.Checks[CheckSerial] = contract.HealthCheck{Status: HealthOK,
			Message: fmt.Sprintf("serial %d everywhere", good[0].serial)}
	default:
		var det []string
		for s, hosts := range serials {
			det = append(det, fmt.Sprintf("%d: %s", s, strings.Join(hosts, ", ")))
		}
		sort.Strings(det)
		res.Checks[CheckSerial] = contract.HealthCheck{Status: HealthWarning,
			Message: "the servers serve different serials", Details: det}
	}

	res.Checks[CheckDNSSEC] = h.dnssec(ctx, zone, d, good)

	for _, r := range z.Records {
		res.Records = append(res.Records, h.watched(ctx, zone, r, good))
	}
	return res
}

// apexNS asks the zone's own servers for its NS records; nil if none says.
func (h *HealthChecker) apexNS(ctx context.Context, zone string, good []answered) []string {
	for _, g := range good {
		r, err := h.query(ctx, g.addr, zone, dns.TypeNS, false)
		if err != nil || r.Rcode != dns.RcodeSuccess || !r.Authoritative {
			continue
		}
		var out []string
		for _, rr := range r.Answer {
			if n, ok := rr.(*dns.NS); ok && strings.EqualFold(n.Hdr.Name, zone) {
				out = append(out, strings.ToLower(n.Ns))
			}
		}
		if len(out) > 0 {
			sort.Strings(out)
			return uniq(out)
		}
	}
	return nil
}

// dnssec compares the DS records at the parent with the zone's DNSKEYs. A DS
// that matches no key makes validating resolvers refuse the whole zone.
func (h *HealthChecker) dnssec(ctx context.Context, zone string, d *delegation, good []answered) contract.HealthCheck {
	var ds []*dns.DS
	got := false
	for i, a := range d.parentServers {
		if i >= maxTriesPerLevel {
			break
		}
		r, err := h.query(ctx, a, zone, dns.TypeDS, true)
		if err != nil || (r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError) {
			continue
		}
		got = true
		for _, rr := range r.Answer {
			if x, ok := rr.(*dns.DS); ok && strings.EqualFold(x.Hdr.Name, zone) {
				ds = append(ds, x)
			}
		}
		break
	}
	if !got {
		return contract.HealthCheck{Status: HealthUnknown, Message: "the parent zone's servers do not answer for DS"}
	}
	if len(ds) == 0 {
		return contract.HealthCheck{Status: HealthOK, Message: "not signed (no DS record at the parent)"}
	}
	if len(good) == 0 {
		return contract.HealthCheck{Status: HealthUnknown, Message: "no server answered for the zone's keys"}
	}
	var keys []*dns.DNSKEY
	asked := false
	for _, g := range good {
		r, err := h.query(ctx, g.addr, zone, dns.TypeDNSKEY, true)
		if err != nil || r.Rcode != dns.RcodeSuccess || !r.Authoritative {
			continue
		}
		asked = true
		for _, rr := range r.Answer {
			if k, ok := rr.(*dns.DNSKEY); ok && strings.EqualFold(k.Hdr.Name, zone) {
				keys = append(keys, k)
			}
		}
		break
	}
	if !asked {
		return contract.HealthCheck{Status: HealthUnknown, Message: "no server answered for the zone's keys"}
	}
	matched, unmatched := 0, []string{}
	for _, x := range ds {
		found, checkable := false, false
		for _, k := range keys {
			if k.KeyTag() != x.KeyTag || k.Algorithm != x.Algorithm {
				continue
			}
			if c := k.ToDS(x.DigestType); c != nil {
				checkable = true
				if strings.EqualFold(c.Digest, x.Digest) {
					found = true
				}
			}
		}
		switch {
		case found:
			matched++
		case checkable || len(keys) == 0 || !hasTag(keys, x.KeyTag):
			unmatched = append(unmatched, fmt.Sprintf("DS key tag %d, algorithm %d matches no DNSKEY", x.KeyTag, x.Algorithm))
		}
	}
	switch {
	case matched > 0 && len(unmatched) == 0:
		return contract.HealthCheck{Status: HealthOK, Message: "signed; the DS records match the zone's keys"}
	case matched > 0:
		return contract.HealthCheck{Status: HealthWarning, Message: "a DS record at the parent matches no key", Details: unmatched}
	case len(unmatched) > 0:
		return contract.HealthCheck{Status: HealthFailed,
			Message: "no DS record at the parent matches the zone's keys: validating resolvers refuse the zone", Details: unmatched}
	}
	return contract.HealthCheck{Status: HealthUnknown, Message: "the DS digest types cannot be checked"}
}

func hasTag(keys []*dns.DNSKEY, tag uint16) bool {
	for _, k := range keys {
		if k.KeyTag() == tag {
			return true
		}
	}
	return false
}

// watched checks one watched record at every address that answered for the
// zone.
func (h *HealthChecker) watched(ctx context.Context, zone string, r contract.Record, good []answered) contract.RecordHealth {
	typ := strings.ToUpper(r.Type)
	name := normName(r.Name)
	out := contract.RecordHealth{Name: name, Type: typ, Data: r.Data, Servers: []contract.ServerCheck{}}
	qtype, ok := dns.StringToType[typ]
	if !ok {
		out.Status, out.Message = HealthUnknown, "unknown record type"
		return out
	}
	if len(good) == 0 {
		out.Status, out.Message = HealthUnknown, "no server answered for the zone"
		return out
	}
	fqdn := zone
	if name != "@" {
		fqdn = name + "." + zone
	}
	want := ""
	if r.Data != "" {
		want = normData(typ, r.Data)
	}
	checks := make([]contract.ServerCheck, len(good))
	var wg sync.WaitGroup
	for i, g := range good {
		wg.Add(1)
		go func(i int, g answered) {
			defer wg.Done()
			c := contract.ServerCheck{Server: g.host, Address: g.addr, Values: []string{}}
			resp, err := h.query(ctx, g.addr, fqdn, qtype, false)
			switch {
			case err != nil:
				c.Status, c.Message = "error", "no answer"
			case resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError:
				c.Status, c.Message = "error", "answered "+dns.RcodeToString[resp.Rcode]
			case !resp.Authoritative:
				c.Status, c.Message = "error", "not authoritative for the zone"
			default:
				for _, rr := range resp.Answer {
					hd := rr.Header()
					if hd.Rrtype != qtype || !strings.EqualFold(hd.Name, dns.Fqdn(fqdn)) {
						continue
					}
					data := strings.TrimSpace(strings.TrimPrefix(rr.String(), hd.String()))
					if typ == "TXT" || typ == "SPF" {
						data = txtfmt.Unquote(data)
					}
					c.Values = append(c.Values, data)
				}
				sort.Strings(c.Values)
				c.Status = "same"
			}
			checks[i] = c
		}(i, g)
	}
	wg.Wait()
	out.Servers = checks

	answeredN, have, empty := 0, 0, 0
	sets := map[string]bool{}
	for i := range checks {
		c := &checks[i]
		if c.Status == "error" {
			continue
		}
		answeredN++
		norm := make([]string, 0, len(c.Values))
		has := false
		for _, v := range c.Values {
			n := normData(typ, v)
			norm = append(norm, n)
			if want != "" && n == want {
				has = true
			}
		}
		sort.Strings(norm)
		sets[strings.Join(norm, "\x00")] = true
		if len(c.Values) == 0 {
			empty++
		}
		if want != "" {
			if has {
				have++
			} else {
				c.Status, c.Message = "different", "does not serve the expected value"
			}
		} else if len(c.Values) == 0 {
			c.Status, c.Message = "different", "serves no such record"
		}
	}
	switch {
	case answeredN == 0:
		out.Status, out.Message = HealthUnknown, "no server answered"
	case want != "" && have == answeredN:
		out.Status, out.Message = HealthOK, "every server serves the expected value"
	case want != "" && have == 0:
		out.Status, out.Message = HealthFailed, "no server serves the expected value"
	case want != "":
		out.Status, out.Message = HealthWarning, fmt.Sprintf("%d of %d servers serve the expected value", have, answeredN)
	case empty == answeredN:
		out.Status, out.Message = HealthFailed, "no server serves the record"
	case empty > 0 || len(sets) > 1:
		out.Status, out.Message = HealthWarning, "the servers do not agree"
	default:
		out.Status, out.Message = HealthOK, "every server serves the same value"
	}
	return out
}

func sameSet(a, b []string) bool {
	norm := func(s []string) string {
		c := make([]string, len(s))
		for i, v := range s {
			c[i] = strings.ToLower(strings.TrimSuffix(v, "."))
		}
		sort.Strings(c)
		return strings.Join(uniq(c), " ")
	}
	return norm(a) == norm(b)
}

func trimDots(s []string) []string {
	out := make([]string, len(s))
	for i, v := range s {
		out[i] = strings.TrimSuffix(v, ".")
	}
	return out
}

func prefixed(p string, s []string) []string {
	out := make([]string, len(s))
	for i, v := range s {
		out[i] = p + strings.TrimSuffix(v, ".")
	}
	return out
}

// zoneLabel names a zone in a message: without the final dot, the root as
// "the root".
func zoneLabel(z string) string {
	if z == "." || z == "" {
		return "the root"
	}
	return strings.TrimSuffix(z, ".")
}
