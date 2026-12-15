package app

// Live tests against real DNS services. They are skipped unless a provider's
// environment variables are set, so `go test ./...` never touches the network.
// Never put tokens or keys in a file.
//
// Cloudflare (optional DNSHELPER_LIVE_CF_ZONE_TOKEN for a separate Zone:Read token):
//
//	DNSHELPER_LIVE_CF_TOKEN=... DNSHELPER_LIVE_CF_ZONE=example.com go test ./internal/app -run Live -v
//
// Hetzner DNS:
//
//	DNSHELPER_LIVE_HETZNER_TOKEN=... DNSHELPER_LIVE_HETZNER_ZONE=example.com go test ...
//
// GoDaddy and name.com:
//
//	DNSHELPER_LIVE_GODADDY_TOKEN=... DNSHELPER_LIVE_GODADDY_ZONE=example.com go test ...
//	(or the legacy DNSHELPER_LIVE_GODADDY_KEY=... DNSHELPER_LIVE_GODADDY_SECRET=... instead of the token)
//	DNSHELPER_LIVE_NAMECOM_USER=... DNSHELPER_LIVE_NAMECOM_TOKEN=... DNSHELPER_LIVE_NAMECOM_ZONE=example.com go test ...
//
// DigitalOcean:
//
//	DNSHELPER_LIVE_DO_TOKEN=... DNSHELPER_LIVE_DO_ZONE=example.com go test ...
//
// deSEC:
//
//	DNSHELPER_LIVE_DESEC_TOKEN=... DNSHELPER_LIVE_DESEC_ZONE=example.com go test ...
//
// Gandi LiveDNS:
//
//	DNSHELPER_LIVE_GANDI_TOKEN=... DNSHELPER_LIVE_GANDI_ZONE=example.com go test ...
//
// Google Cloud DNS (the key file is read from the path given; never copy it
// into the repository):
//
//	DNSHELPER_LIVE_GCP_KEY_FILE=~/key.json DNSHELPER_LIVE_GCP_ZONE=example.com go test ...
//
// IONOS:
//
//	DNSHELPER_LIVE_IONOS_PREFIX=... DNSHELPER_LIVE_IONOS_SECRET=... DNSHELPER_LIVE_IONOS_ZONE=example.com go test ...
//
// Linode:
//
//	DNSHELPER_LIVE_LINODE_TOKEN=... DNSHELPER_LIVE_LINODE_ZONE=example.com go test ...
//
// Mijn Host: use a disposable zone and a verified restorable backup. The
// current provider rewrites the entire zone on every change, including cleanup,
// and can overwrite concurrent edits or damage unrelated records. Stop other
// writers before testing.
//
//	DNSHELPER_LIVE_MIJNHOST_TOKEN=... DNSHELPER_LIVE_MIJNHOST_ZONE=example.com \
//	DNSHELPER_LIVE_MIJNHOST_CONFIRM_FULL_ZONE_WRITES=1 go test ...
//
// Core-Networks:
//
//	DNSHELPER_LIVE_CORENETWORKS_LOGIN=... DNSHELPER_LIVE_CORENETWORKS_PASSWORD=... DNSHELPER_LIVE_CORENETWORKS_ZONE=example.com go test ...
//
// OVHcloud (a service account; or DNSHELPER_LIVE_OVH_APP_KEY, _APP_SECRET and
// _CONSUMER_KEY instead of the client ID and secret; DNSHELPER_LIVE_OVH_ENDPOINT
// defaults to ovh-eu):
//
//	DNSHELPER_LIVE_OVH_CLIENT_ID=EU.... DNSHELPER_LIVE_OVH_CLIENT_SECRET=... DNSHELPER_LIVE_OVH_ZONE=example.com go test ...
//
// Porkbun:
//
//	DNSHELPER_LIVE_PORKBUN_KEY=pk1_... DNSHELPER_LIVE_PORKBUN_SECRET=sk1_... DNSHELPER_LIVE_PORKBUN_ZONE=example.com go test ...
//
// Route 53:
//
//	DNSHELPER_LIVE_R53_KEY_ID=... DNSHELPER_LIVE_R53_SECRET=... DNSHELPER_LIVE_R53_ZONE=example.com go test ...
//
// ClouDNS (an API sub-user; or DNSHELPER_LIVE_CLOUDNS_AUTH_ID or
// DNSHELPER_LIVE_CLOUDNS_SUB_USER instead of the sub-user ID):
//
//	DNSHELPER_LIVE_CLOUDNS_SUB_ID=... DNSHELPER_LIVE_CLOUDNS_PASSWORD=... DNSHELPER_LIVE_CLOUDNS_ZONE=example.com go test ...
//
// Vercel (DNSHELPER_LIVE_VERCEL_TEAM: a team ID or slug, for a team's domain):
//
//	DNSHELPER_LIVE_VERCEL_TOKEN=... DNSHELPER_LIVE_VERCEL_ZONE=example.com go test ...
//
// Vultr:
//
//	DNSHELPER_LIVE_VULTR_TOKEN=... DNSHELPER_LIVE_VULTR_ZONE=example.com go test ...
//
// PowerDNS (see testdata/powerdns/README.md for a local server):
//
//	DNSHELPER_LIVE_PDNS_URL=http://127.0.0.1:8081 DNSHELPER_LIVE_PDNS_KEY=... DNSHELPER_LIVE_PDNS_ZONE=example.test go test ...
//
// RFC 2136 (see testdata/bind/README.md for a local BIND):
//
//	DNSHELPER_LIVE_RFC2136_SERVER=127.0.0.1:5354 DNSHELPER_LIVE_RFC2136_ZONE=example.test \
//	DNSHELPER_LIVE_RFC2136_KEY_NAME=dnshelper-test DNSHELPER_LIVE_RFC2136_KEY=... go test ...
//
// The tests create randomly named records and attempt to delete them afterwards.
// Some providers rewrite unrelated records as part of a write.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/danb35/ns8-dnshelper/helper/internal/contract"
)

type live struct {
	t        *testing.T
	provider string
	zone     string
	cred     map[string]string
	prefix   string
}

// liveTarget describes one configured provider, or nil when its variables are unset.
func liveTarget(provider string) (zone string, cred map[string]string) {
	switch provider {
	case "cloudflare":
		tok, zone := os.Getenv("DNSHELPER_LIVE_CF_TOKEN"), os.Getenv("DNSHELPER_LIVE_CF_ZONE")
		if zone == "" {
			zone = os.Getenv("DNSHELPER_LIVE_ZONE") // older name
		}
		if tok == "" || zone == "" {
			return "", nil
		}
		cred = map[string]string{"api_token": tok}
		if zt := os.Getenv("DNSHELPER_LIVE_CF_ZONE_TOKEN"); zt != "" {
			cred["zone_token"] = zt
		}
		return zone, cred
	case "hetzner":
		tok, zone := os.Getenv("DNSHELPER_LIVE_HETZNER_TOKEN"), os.Getenv("DNSHELPER_LIVE_HETZNER_ZONE")
		if tok == "" || zone == "" {
			return "", nil
		}
		return zone, map[string]string{"api_token": tok}
	case "godaddy":
		key, secret, zone := os.Getenv("DNSHELPER_LIVE_GODADDY_KEY"), os.Getenv("DNSHELPER_LIVE_GODADDY_SECRET"), os.Getenv("DNSHELPER_LIVE_GODADDY_ZONE")
		if tok := os.Getenv("DNSHELPER_LIVE_GODADDY_TOKEN"); tok != "" && zone != "" {
			return zone, map[string]string{"api_token": tok}
		}
		if key == "" || secret == "" || zone == "" {
			return "", nil
		}
		return zone, map[string]string{"api_key": key, "api_secret": secret}
	case "namedotcom":
		user, tok, zone := os.Getenv("DNSHELPER_LIVE_NAMECOM_USER"), os.Getenv("DNSHELPER_LIVE_NAMECOM_TOKEN"), os.Getenv("DNSHELPER_LIVE_NAMECOM_ZONE")
		if user == "" || tok == "" || zone == "" {
			return "", nil
		}
		return zone, map[string]string{"user": user, "api_token": tok}
	case "digitalocean":
		tok, zone := os.Getenv("DNSHELPER_LIVE_DO_TOKEN"), os.Getenv("DNSHELPER_LIVE_DO_ZONE")
		if tok == "" || zone == "" {
			return "", nil
		}
		return zone, map[string]string{"api_token": tok}
	case "linode":
		tok, zone := os.Getenv("DNSHELPER_LIVE_LINODE_TOKEN"), os.Getenv("DNSHELPER_LIVE_LINODE_ZONE")
		if tok == "" || zone == "" {
			return "", nil
		}
		return zone, map[string]string{"api_token": tok}
	case "mijnhost":
		tok, zone := os.Getenv("DNSHELPER_LIVE_MIJNHOST_TOKEN"), os.Getenv("DNSHELPER_LIVE_MIJNHOST_ZONE")
		if tok == "" || zone == "" || os.Getenv("DNSHELPER_LIVE_MIJNHOST_CONFIRM_FULL_ZONE_WRITES") != "1" {
			return "", nil
		}
		return zone, map[string]string{"api_key": tok}
	case "corenetworks":
		login, pw, zone := os.Getenv("DNSHELPER_LIVE_CORENETWORKS_LOGIN"), os.Getenv("DNSHELPER_LIVE_CORENETWORKS_PASSWORD"), os.Getenv("DNSHELPER_LIVE_CORENETWORKS_ZONE")
		if login == "" || pw == "" || zone == "" {
			return "", nil
		}
		return zone, map[string]string{"login": login, "password": pw}
	case "desec":
		token, zone := os.Getenv("DNSHELPER_LIVE_DESEC_TOKEN"), os.Getenv("DNSHELPER_LIVE_DESEC_ZONE")
		if token == "" || zone == "" {
			return "", nil
		}
		return zone, map[string]string{"token": token}
	case "googleclouddns":
		file, zone := os.Getenv("DNSHELPER_LIVE_GCP_KEY_FILE"), os.Getenv("DNSHELPER_LIVE_GCP_ZONE")
		if file == "" || zone == "" {
			return "", nil
		}
		key, err := os.ReadFile(file)
		if err != nil {
			return "", nil
		}
		return zone, map[string]string{"service_account_key": string(key)}
	case "ionos":
		prefix, secret, zone := os.Getenv("DNSHELPER_LIVE_IONOS_PREFIX"), os.Getenv("DNSHELPER_LIVE_IONOS_SECRET"), os.Getenv("DNSHELPER_LIVE_IONOS_ZONE")
		if prefix == "" || secret == "" || zone == "" {
			return "", nil
		}
		return zone, map[string]string{"key_prefix": prefix, "key_secret": secret}
	case "gandi":
		token, zone := os.Getenv("DNSHELPER_LIVE_GANDI_TOKEN"), os.Getenv("DNSHELPER_LIVE_GANDI_ZONE")
		if token == "" || zone == "" {
			return "", nil
		}
		return zone, map[string]string{"api_token": token}
	case "ovh":
		zone := os.Getenv("DNSHELPER_LIVE_OVH_ZONE")
		cred = map[string]string{"endpoint": os.Getenv("DNSHELPER_LIVE_OVH_ENDPOINT")}
		if cred["endpoint"] == "" {
			cred["endpoint"] = "ovh-eu"
		}
		if id, secret := os.Getenv("DNSHELPER_LIVE_OVH_CLIENT_ID"), os.Getenv("DNSHELPER_LIVE_OVH_CLIENT_SECRET"); id != "" && secret != "" {
			cred["client_id"], cred["client_secret"] = id, secret
		} else if ak, as, ck := os.Getenv("DNSHELPER_LIVE_OVH_APP_KEY"), os.Getenv("DNSHELPER_LIVE_OVH_APP_SECRET"), os.Getenv("DNSHELPER_LIVE_OVH_CONSUMER_KEY"); ak != "" && as != "" && ck != "" {
			cred["application_key"], cred["application_secret"], cred["consumer_key"] = ak, as, ck
		} else {
			return "", nil
		}
		if zone == "" {
			return "", nil
		}
		return zone, cred
	case "porkbun":
		key, secret, zone := os.Getenv("DNSHELPER_LIVE_PORKBUN_KEY"), os.Getenv("DNSHELPER_LIVE_PORKBUN_SECRET"), os.Getenv("DNSHELPER_LIVE_PORKBUN_ZONE")
		if key == "" || secret == "" || zone == "" {
			return "", nil
		}
		return zone, map[string]string{"api_key": key, "secret_key": secret}
	case "powerdns":
		u, key, zone := os.Getenv("DNSHELPER_LIVE_PDNS_URL"), os.Getenv("DNSHELPER_LIVE_PDNS_KEY"), os.Getenv("DNSHELPER_LIVE_PDNS_ZONE")
		if u == "" || key == "" || zone == "" {
			return "", nil
		}
		return zone, map[string]string{"api_url": u, "api_key": key}
	case "cloudns":
		pw, zone := os.Getenv("DNSHELPER_LIVE_CLOUDNS_PASSWORD"), os.Getenv("DNSHELPER_LIVE_CLOUDNS_ZONE")
		cred = map[string]string{"auth_password": pw}
		for env, field := range map[string]string{"DNSHELPER_LIVE_CLOUDNS_AUTH_ID": "auth_id",
			"DNSHELPER_LIVE_CLOUDNS_SUB_ID": "sub_auth_id", "DNSHELPER_LIVE_CLOUDNS_SUB_USER": "sub_auth_user"} {
			if v := os.Getenv(env); v != "" {
				cred[field] = v
			}
		}
		if pw == "" || zone == "" || len(cred) != 2 {
			return "", nil
		}
		return zone, cred
	case "vercel":
		token, zone := os.Getenv("DNSHELPER_LIVE_VERCEL_TOKEN"), os.Getenv("DNSHELPER_LIVE_VERCEL_ZONE")
		if token == "" || zone == "" {
			return "", nil
		}
		cred = map[string]string{"api_token": token}
		if team := os.Getenv("DNSHELPER_LIVE_VERCEL_TEAM"); team != "" {
			cred["team"] = team
		}
		return zone, cred
	case "vultr":
		token, zone := os.Getenv("DNSHELPER_LIVE_VULTR_TOKEN"), os.Getenv("DNSHELPER_LIVE_VULTR_ZONE")
		if token == "" || zone == "" {
			return "", nil
		}
		return zone, map[string]string{"api_token": token}
	case "route53":
		id, secret, zone := os.Getenv("DNSHELPER_LIVE_R53_KEY_ID"), os.Getenv("DNSHELPER_LIVE_R53_SECRET"), os.Getenv("DNSHELPER_LIVE_R53_ZONE")
		if id == "" || secret == "" || zone == "" {
			return "", nil
		}
		return zone, map[string]string{"access_key_id": id, "secret_access_key": secret}
	case "rfc2136":
		srv, zone, name, key := os.Getenv("DNSHELPER_LIVE_RFC2136_SERVER"), os.Getenv("DNSHELPER_LIVE_RFC2136_ZONE"),
			os.Getenv("DNSHELPER_LIVE_RFC2136_KEY_NAME"), os.Getenv("DNSHELPER_LIVE_RFC2136_KEY")
		if srv == "" || zone == "" || name == "" || key == "" {
			return "", nil
		}
		cred = map[string]string{"server": srv, "key_name": name, "key": key}
		if alg := os.Getenv("DNSHELPER_LIVE_RFC2136_KEY_ALG"); alg != "" {
			cred["key_alg"] = alg
		}
		return zone, cred
	}
	return "", nil
}

// eachLive runs fn once per provider that has live credentials configured.
func eachLive(t *testing.T, providers []string, fn func(t *testing.T, l *live)) {
	ran := false
	for _, p := range providers {
		zone, cred := liveTarget(p)
		if cred == nil {
			continue
		}
		ran = true
		t.Run(p, func(t *testing.T) {
			var b [4]byte
			_, _ = rand.Read(b[:])
			l := &live{t: t, provider: p, zone: zone, cred: cred, prefix: "_dnshelper-live-" + hex.EncodeToString(b[:])}
			t.Cleanup(l.cleanup)
			fn(t, l)
		})
	}
	if !ran {
		t.Skip("no live provider configured (see the comment at the top of live_test.go)")
	}
}

var (
	cacheOnce sync.Once
	cacheDir  string
)

// liveCacheDir is shared by all the runs of one test binary, as the module's
// state/cache is shared by its runs of the helper, so a provider that limits
// logins is not asked to log in for every call. DNSHELPER_LIVE_CACHE_DIR names it
// (to reuse a token); otherwise it is a temporary directory.
func liveCacheDir() string {
	cacheOnce.Do(func() {
		if d := os.Getenv("DNSHELPER_LIVE_CACHE_DIR"); d != "" {
			cacheDir = d
			return
		}
		cacheDir, _ = os.MkdirTemp("", "dnshelper-live-cache-")
	})
	return cacheDir
}

var allProviders = []string{"cloudflare", "cloudns", "corenetworks", "desec", "digitalocean", "gandi", "godaddy", "googleclouddns", "hetzner", "ionos", "linode", "mijnhost", "namedotcom", "ovh", "porkbun", "powerdns", "rfc2136", "route53", "vercel", "vultr"}

func TestMijnHostLiveTargetRequiresConfirmation(t *testing.T) {
	t.Setenv("DNSHELPER_LIVE_MIJNHOST_TOKEN", "test-token")
	t.Setenv("DNSHELPER_LIVE_MIJNHOST_ZONE", "example.test")
	t.Setenv("DNSHELPER_LIVE_MIJNHOST_CONFIRM_FULL_ZONE_WRITES", "")
	if zone, cred := liveTarget("mijnhost"); zone != "" || cred != nil {
		t.Fatal("Mijn Host live tests must require explicit full-zone-write confirmation")
	}
	t.Setenv("DNSHELPER_LIVE_MIJNHOST_CONFIRM_FULL_ZONE_WRITES", "1")
	zone, cred := liveTarget("mijnhost")
	if zone != "example.test" || len(cred) != 1 || cred["api_key"] != "test-token" {
		t.Fatal("Mijn Host live target did not use the configured zone and token")
	}
	t.Setenv("DNSHELPER_LIVE_MIJNHOST_TOKEN", "")
	if zone, cred = liveTarget("mijnhost"); zone != "" || cred != nil {
		t.Fatal("Mijn Host live tests must require a token")
	}
	t.Setenv("DNSHELPER_LIVE_MIJNHOST_TOKEN", "test-token")
	t.Setenv("DNSHELPER_LIVE_MIJNHOST_ZONE", "")
	if zone, cred = liveTarget("mijnhost"); zone != "" || cred != nil {
		t.Fatal("Mijn Host live tests must require a zone")
	}
}

func (l *live) name(n int) string { return fmt.Sprintf("%s-%d", l.prefix, n) }

// hostName is name without the leading underscore, for A, AAAA and MX records:
// some providers refuse an underscore there (DigitalOcean in A and AAAA
// names, OVHcloud in MX names).
func (l *live) hostName(n int) string { return strings.TrimPrefix(l.name(n), "_") }

func (l *live) run(op string, mut func(*contract.Request), recs ...contract.Record) contract.Response {
	l.t.Helper()
	rq := contract.Request{Op: op, Provider: l.provider, Zone: l.zone, Credentials: l.cred, Records: recs}
	if mut != nil {
		mut(&rq)
	}
	return Run(context.Background(), rq, Options{LockDir: l.t.TempDir(), CacheDir: liveCacheDir(), Timeout: 120 * time.Second})
}

func (l *live) must(op string, recs ...contract.Record) contract.Response {
	l.t.Helper()
	r := l.run(op, nil, recs...)
	if !r.OK {
		l.t.Fatalf("%s failed: %+v", op, r.Error)
	}
	return r
}

func (l *live) mine() []contract.Record {
	var out []contract.Record
	for _, r := range l.must(contract.OpGetRecords).Records {
		if strings.HasPrefix(r.Name, l.prefix) || strings.HasPrefix(r.Name, strings.TrimPrefix(l.prefix, "_")) {
			out = append(out, r)
		}
	}
	return out
}

func (l *live) cleanup() {
	defer func() {
		if left := l.mine(); len(left) != 0 {
			l.t.Errorf("CLEANUP INCOMPLETE, delete manually: %+v", left)
		}
	}()
	names := map[string]bool{}
	for _, r := range l.mine() {
		names[r.Name] = true
	}
	for n := range names {
		// A name-only delete removes every record at that name; the name is ours.
		if r := l.run(contract.OpDeleteRecords, nil, contract.Record{Name: n}); !r.OK {
			l.t.Errorf("CLEANUP FAILED for %s.%s: %+v", n, l.zone, r.Error)
		}
	}
}

func TestLiveValidate(t *testing.T) {
	eachLive(t, allProviders, func(t *testing.T, l *live) {
		r := l.must(contract.OpValidate)
		t.Logf("validate: method=%s capabilities=%+v", r.Validation.Method, *r.Capabilities)
		w := l.run(contract.OpValidate, func(q *contract.Request) { q.WriteTest = true })
		if !w.OK || w.Validation.WriteTest != "passed" {
			t.Fatalf("write test: %+v %+v", w.Error, w.Validation)
		}
		for _, rec := range l.must(contract.OpGetRecords).Records {
			if strings.HasPrefix(rec.Name, "_dnshelper-test-") {
				t.Fatalf("write test left %s behind", rec.Name)
			}
		}
	})
}

func TestLiveBadCredentialsCloudflare(t *testing.T) {
	eachLive(t, []string{"cloudflare"}, func(t *testing.T, l *live) {
		r := l.run(contract.OpValidate, func(q *contract.Request) {
			q.Credentials = map[string]string{"api_token": "0123456789-not-a-real-token-0123456789abcd"}
		})
		if r.OK || r.Error.Code != contract.CodeAuthFailed {
			t.Fatalf("want auth_failed, got ok=%v err=%+v", r.OK, r.Error)
		}
		if strings.Contains(r.Error.Message, "not-a-real") {
			t.Fatal("token echoed")
		}
	})
}

func TestLiveBadCredentialsHetzner(t *testing.T) {
	eachLive(t, []string{"hetzner"}, func(t *testing.T, l *live) {
		r := l.run(contract.OpValidate, func(q *contract.Request) {
			q.Credentials = map[string]string{"api_token": "0123456789-not-a-real-token-0123456789abcd"}
		})
		t.Logf("bad token gives ok=%v err=%+v", r.OK, r.Error)
		if r.OK {
			t.Fatal("a bad token must not validate")
		}
		if strings.Contains(fmt.Sprint(r.Error), "not-a-real") {
			t.Fatal("token echoed")
		}
	})
}

func TestLiveBadCredentialsDigitalOcean(t *testing.T) {
	eachLive(t, []string{"digitalocean"}, func(t *testing.T, l *live) {
		r := l.run(contract.OpValidate, func(q *contract.Request) {
			q.Credentials = map[string]string{"api_token": "dop_v1_0123456789-not-a-real-token-0123456789abcd"}
		})
		if r.OK || r.Error.Code != contract.CodeAuthFailed {
			t.Fatalf("want auth_failed, got ok=%v err=%+v", r.OK, r.Error)
		}
		if strings.Contains(fmt.Sprint(r.Error), "not-a-real") {
			t.Fatal("token echoed")
		}
	})
}

func TestLiveBadCredentialsLinode(t *testing.T) {
	eachLive(t, []string{"linode"}, func(t *testing.T, l *live) {
		r := l.run(contract.OpValidate, func(q *contract.Request) {
			q.Credentials = map[string]string{"api_token": "0123456789not-a-real-token0123456789abcdef0123456789abcdef012"}
		})
		if r.OK || r.Error.Code != contract.CodeAuthFailed {
			t.Fatalf("want auth_failed, got ok=%v err=%+v", r.OK, r.Error)
		}
		if strings.Contains(fmt.Sprint(r.Error), "not-a-real") {
			t.Fatal("token echoed")
		}
	})
}

func TestLiveBadCredentialsRoute53(t *testing.T) {
	eachLive(t, []string{"route53"}, func(t *testing.T, l *live) {
		r := l.run(contract.OpValidate, func(q *contract.Request) {
			q.Credentials = map[string]string{"access_key_id": l.cred["access_key_id"], "secret_access_key": "not-the-secret-0123456789abcdefghijklmnop"}
		})
		if r.OK || r.Error.Code != contract.CodeAuthFailed {
			t.Fatalf("want auth_failed, got ok=%v err=%+v", r.OK, r.Error)
		}
		if strings.Contains(fmt.Sprint(r.Error), "not-the-secret") {
			t.Fatal("secret echoed")
		}
	})
}

func TestLiveBadCredentialsDeSEC(t *testing.T) {
	eachLive(t, []string{"desec"}, func(t *testing.T, l *live) {
		r := l.run(contract.OpValidate, func(q *contract.Request) {
			q.Credentials = map[string]string{"token": "not-the-token-0123456789ab"}
		})
		if r.OK || r.Error.Code != contract.CodeAuthFailed {
			t.Fatalf("want auth_failed, got ok=%v err=%+v", r.OK, r.Error)
		}
		if strings.Contains(fmt.Sprint(r.Error), "not-the-token") {
			t.Fatal("token echoed")
		}
	})
}

func TestLiveBadCredentialsPowerDNS(t *testing.T) {
	eachLive(t, []string{"powerdns"}, func(t *testing.T, l *live) {
		r := l.run(contract.OpValidate, func(q *contract.Request) {
			q.Credentials = map[string]string{"api_url": l.cred["api_url"], "api_key": "not-the-key-0123456789"}
		})
		if r.OK || r.Error.Code != contract.CodeAuthFailed {
			t.Fatalf("want auth_failed, got ok=%v err=%+v", r.OK, r.Error)
		}
		if strings.Contains(fmt.Sprint(r.Error), "not-the-key") {
			t.Fatal("key echoed")
		}
	})
}

func TestLiveBadCredentialsClouDNS(t *testing.T) {
	eachLive(t, []string{"cloudns"}, func(t *testing.T, l *live) {
		r := l.run(contract.OpValidate, func(q *contract.Request) {
			q.Credentials = map[string]string{}
			for k, v := range l.cred {
				q.Credentials[k] = v
			}
			q.Credentials["auth_password"] = "not-the-password-0123456789"
		})
		if r.OK || r.Error.Code != contract.CodeAuthFailed {
			t.Fatalf("want auth_failed, got ok=%v err=%+v", r.OK, r.Error)
		}
		if strings.Contains(fmt.Sprint(r.Error), "not-the-password") {
			t.Fatal("password echoed")
		}
	})
}

func TestLiveBadCredentialsVercel(t *testing.T) {
	eachLive(t, []string{"vercel"}, func(t *testing.T, l *live) {
		r := l.run(contract.OpValidate, func(q *contract.Request) {
			q.Credentials = map[string]string{"api_token": "NOTTHETOKEN0123456789abcdefgh"}
		})
		if r.OK || r.Error.Code != contract.CodeAuthFailed {
			t.Fatalf("want auth_failed, got ok=%v err=%+v", r.OK, r.Error)
		}
		if strings.Contains(fmt.Sprint(r.Error), "NOTTHETOKEN") {
			t.Fatal("token echoed")
		}
	})
}

func TestLiveBadCredentialsVultr(t *testing.T) {
	eachLive(t, []string{"vultr"}, func(t *testing.T, l *live) {
		r := l.run(contract.OpValidate, func(q *contract.Request) {
			q.Credentials = map[string]string{"api_token": "NOTTHETOKEN0123456789ABCDEFGHIJKLMNO"}
		})
		if r.OK || r.Error.Code != contract.CodeAuthFailed {
			t.Fatalf("want auth_failed, got ok=%v err=%+v", r.OK, r.Error)
		}
		if strings.Contains(fmt.Sprint(r.Error), "NOTTHETOKEN") {
			t.Fatal("token echoed")
		}
	})
}

func TestLiveBadCredentialsGoogleCloudDNS(t *testing.T) {
	eachLive(t, []string{"googleclouddns"}, func(t *testing.T, l *live) {
		// The same service account with a freshly made key Google has never seen.
		k, err := keyWithUnknownPrivateKey(l.cred["service_account_key"])
		if err != nil {
			t.Fatal(err)
		}
		r := l.run(contract.OpValidate, func(q *contract.Request) { q.Credentials = map[string]string{"service_account_key": k} })
		if r.OK || r.Error.Code != contract.CodeAuthFailed {
			t.Fatalf("want auth_failed, got ok=%v err=%+v", r.OK, r.Error)
		}
		if strings.Contains(fmt.Sprint(r.Error), "PRIVATE KEY") {
			t.Fatal("key echoed")
		}
	})
}

func TestLiveBadCredentialsIONOS(t *testing.T) {
	eachLive(t, []string{"ionos"}, func(t *testing.T, l *live) {
		r := l.run(contract.OpValidate, func(q *contract.Request) {
			q.Credentials = map[string]string{"key_prefix": l.cred["key_prefix"], "key_secret": "not-the-secret-0123456789abcdef"}
		})
		if r.OK || r.Error.Code != contract.CodeAuthFailed {
			t.Fatalf("want auth_failed, got ok=%v err=%+v", r.OK, r.Error)
		}
		if strings.Contains(fmt.Sprint(r.Error), "not-the-secret") {
			t.Fatal("secret echoed")
		}
	})
}

func TestLiveBadCredentialsOVH(t *testing.T) {
	eachLive(t, []string{"ovh"}, func(t *testing.T, l *live) {
		cred := map[string]string{"endpoint": l.cred["endpoint"]}
		if l.cred["client_id"] != "" {
			cred["client_id"], cred["client_secret"] = l.cred["client_id"], "not-the-secret-0123456789abcdef"
		} else {
			cred["application_key"], cred["application_secret"], cred["consumer_key"] = l.cred["application_key"], "not-the-secret-0123456789abcdef", l.cred["consumer_key"]
		}
		r := l.run(contract.OpValidate, func(q *contract.Request) { q.Credentials = cred })
		if r.OK || r.Error.Code != contract.CodeAuthFailed {
			t.Fatalf("want auth_failed, got ok=%v err=%+v", r.OK, r.Error)
		}
		if strings.Contains(fmt.Sprint(r.Error), "not-the-secret") {
			t.Fatal("secret echoed")
		}
	})
}

func TestLiveBadCredentialsGandi(t *testing.T) {
	eachLive(t, []string{"gandi"}, func(t *testing.T, l *live) {
		r := l.run(contract.OpValidate, func(q *contract.Request) {
			q.Credentials = map[string]string{"api_token": "not-the-token-0123456789abcdef01234567"}
		})
		if r.OK || r.Error.Code != contract.CodeAuthFailed {
			t.Fatalf("want auth_failed, got ok=%v err=%+v", r.OK, r.Error)
		}
		if strings.Contains(fmt.Sprint(r.Error), "not-the-token") {
			t.Fatal("token echoed")
		}
	})
}

func TestLiveBadCredentialsPorkbun(t *testing.T) {
	eachLive(t, []string{"porkbun"}, func(t *testing.T, l *live) {
		r := l.run(contract.OpValidate, func(q *contract.Request) {
			q.Credentials = map[string]string{"api_key": l.cred["api_key"], "secret_key": "sk1_not-the-secret-0123456789abcdef"}
		})
		if r.OK || r.Error.Code != contract.CodeAuthFailed {
			t.Fatalf("want auth_failed, got ok=%v err=%+v", r.OK, r.Error)
		}
		if strings.Contains(fmt.Sprint(r.Error), "not-the-secret") {
			t.Fatal("secret echoed")
		}
	})
}

func TestLiveBadCredentialsCoreNetworks(t *testing.T) {
	eachLive(t, []string{"corenetworks"}, func(t *testing.T, l *live) {
		r := l.run(contract.OpValidate, func(q *contract.Request) {
			q.Credentials = map[string]string{"login": l.cred["login"], "password": "not-the-password-0123456789"}
		})
		if r.OK || r.Error.Code != contract.CodeAuthFailed {
			t.Fatalf("want auth_failed, got ok=%v err=%+v", r.OK, r.Error)
		}
		if strings.Contains(fmt.Sprint(r.Error), "not-the-password") {
			t.Fatal("password echoed")
		}
	})
}

func TestLiveBadCredentialsRFC2136(t *testing.T) {
	eachLive(t, []string{"rfc2136"}, func(t *testing.T, l *live) {
		r := l.run(contract.OpValidate, func(q *contract.Request) {
			q.Credentials = map[string]string{"server": l.cred["server"], "key_name": l.cred["key_name"], "key_alg": "hmac-sha256",
				"key": "d3JvbmcgcGFzc3dvcmQgd3JvbmcgcGFzc3dvcmQ="}
		})
		t.Logf("wrong TSIG key gives ok=%v err=%+v", r.OK, r.Error)
		if r.OK {
			t.Fatal("a wrong TSIG key must not validate")
		}
		if strings.Contains(fmt.Sprint(r.Error), "d3JvbmcgcGFzc3dvcmQ") {
			t.Fatal("key echoed")
		}
	})
}

func TestLiveWrongZone(t *testing.T) {
	eachLive(t, allProviders, func(t *testing.T, l *live) {
		r := l.run(contract.OpValidate, func(q *contract.Request) { q.Zone = "dnshelper-no-such-zone.invalid" })
		if r.OK {
			t.Fatal("validate must fail for a zone the credentials cannot see")
		}
		t.Logf("wrong zone gives code=%s", r.Error.Code)
	})
}

func TestLiveLongTXTRoundTrip(t *testing.T) {
	eachLive(t, allProviders, func(t *testing.T, l *live) {
		dkim := "v=DKIM1; k=rsa; p=" + strings.Repeat("MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A", 12)
		l.must(contract.OpAppendRecords, contract.Record{Name: l.name(1), Type: "TXT", TTL: 120, Data: dkim})
		got := l.mine()
		if len(got) != 1 || got[0].Data != dkim {
			t.Fatalf("round trip changed a %d-byte value: %+v", len(dkim), got)
		}
		// Not starting with v=spf1: IONOS refuses a TXT value that does but is
		// not valid SPF, and this value is about the semicolon and the spaces.
		odd := "site-verification=a.example.net; note=x  end"
		l.must(contract.OpAppendRecords, contract.Record{Name: l.name(2), Type: "TXT", TTL: 120, Data: odd})
		for _, r := range l.mine() {
			if r.Name == l.name(2) && r.Data != odd {
				t.Fatalf("odd TXT came back as %q", r.Data)
			}
		}
	})
}

func TestLiveTXTQuotesAndBackslashes(t *testing.T) {
	eachLive(t, allProviders, func(t *testing.T, l *live) {
		v := `a "quoted" word and a back\slash`
		r := l.run(contract.OpAppendRecords, nil, contract.Record{Name: l.name(1), Type: "TXT", TTL: 120, Data: v})
		if !r.OK {
			if r.Error.Code != contract.CodeInvalidRequest {
				t.Fatalf("%+v", r.Error)
			}
			t.Logf("refused: %s", r.Error.Message)
			return
		}
		if got := l.mine(); len(got) != 1 || got[0].Data != v {
			t.Fatalf("a provider that accepts quotes must round-trip them: %+v", got)
		}
	})
}

func TestLiveCNAMEConflictsAndRecordTypes(t *testing.T) {
	eachLive(t, allProviders, func(t *testing.T, l *live) {
		l.must(contract.OpAppendRecords, contract.Record{Name: l.hostName(1), Type: "A", TTL: 120, Data: "192.0.2.10"})
		if r := l.run(contract.OpAppendRecords, nil, contract.Record{Name: l.hostName(1), Type: "CNAME", Data: "example.net."}); r.OK || r.Error.Code != contract.CodeConflict {
			t.Fatalf("CNAME beside A must be refused: %+v", r)
		}
		l.must(contract.OpAppendRecords, contract.Record{Name: l.name(2), Type: "CNAME", TTL: 120, Data: "target.example.net."})
		l.must(contract.OpAppendRecords, contract.Record{Name: l.name(3) + "._tcp", Type: "SRV", TTL: 120, Data: "10 5 5060 sip.example.net."})
		l.must(contract.OpAppendRecords, contract.Record{Name: l.hostName(4), Type: "MX", TTL: 120, Data: "10 mail.example.net."})
		// Issue #19: zero priority and weight, as ns8-automx's _autodiscover._tcp.
		l.must(contract.OpAppendRecords, contract.Record{Name: l.name(6) + "._tcp", Type: "SRV", TTL: 120, Data: "0 0 443 mail.example.net."})
		l.must(contract.OpAppendRecords, contract.Record{Name: l.hostName(7), Type: "MX", TTL: 120, Data: "0 mail.example.net."})
		l.must(contract.OpAppendRecords, contract.Record{Name: l.hostName(5), Type: "AAAA", TTL: 120, Data: "2001:db8::1"})
		seen := map[string]string{}
		for _, r := range l.mine() {
			if r.Name == l.name(6)+"._tcp" {
				if got := strings.TrimSuffix(r.Data, "."); got != "0 0 443 mail.example.net" {
					t.Errorf("zero SRV: got %q", r.Data)
				}
				continue
			}
			if r.Name == l.hostName(7) {
				if got := strings.TrimSuffix(r.Data, "."); got != "0 mail.example.net" {
					t.Errorf("zero MX: got %q", r.Data)
				}
				continue
			}
			seen[r.Type] = r.Data
		}
		for typ, want := range map[string]string{"A": "192.0.2.10", "CNAME": "target.example.net", "SRV": "10 5 5060 sip.example.net", "MX": "10 mail.example.net", "AAAA": "2001:db8::1"} {
			if got := strings.TrimSuffix(seen[typ], "."); got != want {
				t.Errorf("%s: got %q want %q", typ, seen[typ], want)
			}
		}
	})
}

func TestLiveSetMergeAndExactDelete(t *testing.T) {
	eachLive(t, allProviders, func(t *testing.T, l *live) {
		n := l.name(1)
		l.must(contract.OpAppendRecords,
			contract.Record{Name: n, Type: "TXT", TTL: 120, Data: "site-verification=abc"},
			contract.Record{Name: n, Type: "TXT", TTL: 120, Data: "v=spf1 include:old.example.net -all"})

		r := l.run(contract.OpSetRecords, func(q *contract.Request) { q.ReplacePrefixes = []string{"v=spf1"} },
			contract.Record{Name: n, Type: "TXT", TTL: 120, Data: "v=spf1 include:new.example.net -all"})
		if !r.OK {
			t.Fatalf("%+v", r.Error)
		}
		var data []string
		for _, x := range l.mine() {
			data = append(data, x.Data)
		}
		if len(data) != 2 || !(contains(data, "site-verification=abc") && contains(data, "v=spf1 include:new.example.net -all")) {
			t.Fatalf("merge went wrong: %v", data)
		}

		if r := l.must(contract.OpDeleteRecords, contract.Record{Name: n, Type: "TXT", Data: "nope"}); len(r.Changes.Remove) != 0 {
			t.Fatalf("inexact delete removed %+v", r.Changes.Remove)
		}
		l.must(contract.OpDeleteRecords, contract.Record{Name: n, Type: "TXT", Data: "site-verification=abc"})
		if got := l.mine(); len(got) != 1 || !strings.HasPrefix(got[0].Data, "v=spf1") {
			t.Fatalf("after exact delete: %+v", got)
		}
	})
}

// The mail-module use case: replace a DKIM key that is longer than one TXT string.
func TestLiveReplaceLongDKIM(t *testing.T) {
	eachLive(t, allProviders, func(t *testing.T, l *live) {
		n := l.name(1)
		old := "v=DKIM1; k=rsa; p=" + strings.Repeat("OLDKEY0123456789", 26)
		new := "v=DKIM1; k=rsa; p=" + strings.Repeat("NEWKEY0123456789", 26)
		l.must(contract.OpAppendRecords, contract.Record{Name: n, Type: "TXT", TTL: 120, Data: old})
		r := l.run(contract.OpSetRecords, func(q *contract.Request) { q.ReplacePrefixes = []string{"v=DKIM1"} },
			contract.Record{Name: n, Type: "TXT", TTL: 120, Data: new})
		if !r.OK {
			t.Fatalf("%+v", r.Error)
		}
		if got := l.mine(); len(got) != 1 || got[0].Data != new {
			t.Fatalf("replace went wrong: %+v", got)
		}
		l.must(contract.OpDeleteRecords, contract.Record{Name: n, Type: "TXT", Data: new})
		if got := l.mine(); len(got) != 0 {
			t.Fatalf("long value not deleted: %+v", got)
		}
	})
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// keyWithUnknownPrivateKey returns the service account key file with its
// private key replaced by a new random one, which Google will refuse.
func keyWithUnknownPrivateKey(keyJSON string) (string, error) {
	var m map[string]any
	if err := json.Unmarshal([]byte(keyJSON), &m); err != nil {
		return "", err
	}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", err
	}
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	m["private_key"] = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	out, err := json.Marshal(m)
	return string(out), err
}
