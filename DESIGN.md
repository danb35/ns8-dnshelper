# ns8-dnshelper: design brief

Helper module for NethServer 8 (NS8) that lets other modules create, edit and remove DNS
records through DNS hosts' APIs. Built on Go `libdns` (github.com/libdns/libdns, v1.x).
Status: build order steps 1-7 done (scaffold, Go helper, actions + credential store, roles/policy/audit, backup/restore, UI, node integration test); adoption of ns8-powerdns zones (tested live 2026-11-05); the records editor (snapshots, editing, pending and bulk changes, zone files, record owners, PTR records, propagation check) and record-ownership cleanup (2026-11-06/07, each tried on a node); phase 1 of delegated access for an API module (2026-11-21, tried on a node); phase 2, delegated zones (2026-11-27, tried on a node with ns8-dnsapi); zone health checks (2026-12-09, tried on a node); the reverse DNS check and automatic PTR records (2026-12-10, tried on a node). See README. Items marked **VERIFY** were not confirmed from docs.

## Requirements (from the owner)

1. Extend the NS8 API (module actions) so other modules can: check the module is present,
   check whether it manages a zone, and set / append / edit / delete records.
2. Admin web UI: add zones; per zone choose a DNS provider and credentials; validate the
   credentials against provider and zone.
   - Bonus: read zones already configured in the web server / mail modules.
3. Store credentials securely.
4. Must handle at least CNAME and arbitrary TXT (SPF, DKIM); SRV desirable.
5. Suggest further appropriate goals (see below).

## Architecture

- Rootless NS8 module. Repo is a copy of the ns8-kickstart template (rename kickstart -> dnshelper;
  module names must not end in a digit). Decide whether a long-running service is needed at all;
  probably not, since everything is on-demand actions.
- The API is the module agent's actions. Consumers call
  `agent.tasks.run(agent_id='module/dnshelper1', action=..., data=...)` from their own action
  steps (module agents cannot LPUSH tasks directly; this goes through the api-server with the
  module's Redis credentials). Verified 2026-09-19 in ns8-core `agent/tasks/run.py`: `run(agent_id, action, data={}, **kwargs)`.
- DNS work is done by a static Go binary `dnshelper` (CGO_ENABLED=0) shipped under `imageroot/`,
  invoked by action steps. Input JSON on stdin (zone, provider, credentials, records), output JSON
  on stdout. Credentials never appear in argv or environment. Python steps do validation and NS8
  plumbing. Alternative: run the binary in a container (isolation) instead of on the host.
- Provider adapters: a curated registry (name -> constructor + credential field schema).
  Do not reflect over libdns provider structs; field names vary. Type-assert the optional
  interfaces (RecordGetter/Appender/Setter/Deleter, ZoneLister) and report capabilities.

## Actions

| Group | Actions |
|---|---|
| Snapshots (admin) | `list-snapshots`, `get-snapshot`, `create-snapshot`, `delete-snapshot`, `diff-snapshot` |
| UI convention | `configure-module`, `get-configuration` |
| Admin | `add-zone`, `update-zone`, `remove-zone`, `validate-zone`, `sync-powerdns`, `audit-ptr` |
| Consumer API | `list-zones`, `has-zone`, `get-records`, `append-records`, `set-records`, `delete-records`, `apply-changes`, `list-owners`, `check-propagation`, `list-providers`, `get-zone-health`, `watch-records`, `unwatch-records` |

Each action: `validate-input.json` and `validate-output.json` (NS8 validation framework).
Record types in the API map to libdns v1 types: CNAME, TXT, SRV, Address (A/AAAA), MX, NS, CAA,
ServiceBinding, plus generic RR.

Presence check: register a service-provider entry (Redis `module/<id>/srv/...` hash) so consumers
can use `agent.list_service_providers()` / the base `list-service-providers` action; raise a
change event when zones change (follow the documented event naming convention).

## libdns semantics to respect

- `SetRecords` makes the input the ONLY members of each (name, type) RRset. Setting an SPF TXT at
  the apex would delete other apex TXT records (site verification etc.). Prefer read-merge-set,
  or `AppendRecords`. Offer a dry-run / preview.
- `DeleteRecords` only removes exact matches (name, type, TTL, value) unless type/TTL/value are
  left empty.
- CNAME: adding one where other records exist may fail, leave the zone invalid, or delete the
  others. Read first and refuse conflicts.
- SRV target must not point at a CNAME.
- TXT: whole value as one unquoted, unescaped string; provider package handles quoting and
  255-byte chunking. Test long DKIM keys per provider.
- Names are relative to the zone ("@" for apex). Use `libdns.RelativeName` / `AbsoluteName`.
- libdns assumes only this code manipulates the zone and gives no locking: serialize per zone
  (flock).
- Providers are community-maintained; each may lack record types. Show a capability matrix.
- Many provider packages are separate Go modules; some may still target the old (v0.x) API.
  Checked 2026-09-19: cloudflare v0.2.2, hetzner v1.0.0, rfc2136 v1.0.1, route53 v1.6.2 and gandi v1.1.0
  all require libdns v1.x (a provider's own 0.x version number does not mean the old API).
  Cloudflare does not handle HTTPS/SVCB records. Later live testing found that libdns/hetzner v1
  targets a retired API; use `github.com/libdns/hetzner/v2` (Hetzner Cloud DNS API).
  2026-09-25: `libdns/gandi` v1.1.0 is not used either (its SetRecords appends to the record set
  and TXT values do not round-trip); `registry/gandi.go` talks to the LiveDNS API itself. Nor is
  `libdns/desec` v1.1.1 (long TXT values misread, prints to stdout); `registry/desec.go` does the
  same, sharing the record-set logic in `registry/rrset.go`.
  `libdns/powerdns` v0.1.4 (pre-release libdns API) is not used either; `registry/powerdns.go`
  uses the same shared logic, tested against PowerDNS 4.9 and 5.0 in Docker. `libdns/googleclouddns`
  v1.2.0 wants the key as a file path; `registry/googleclouddns.go` signs its own token request.
  `libdns/ionos` v1.2.0 (pre-release libdns API, TXT sent as plain text, which IONOS mangles) is
  replaced by `registry/ionos.go`. 2026-09-28: `libdns/ovh` v1.1.0 only knows OVH's older
  application-key login, not OAuth2 service accounts; `registry/ovh.go` talks to the API itself and
  takes either.
  2026-12-06: `libdns/vercel` (libdns v1 API since 2026-07) has no MX priority or SRV fields and no
  teams; `registry/vercel.go` talks to the Vercel API itself, written from Vercel's OpenAPI
  description and the Vercel Terraform provider's client, then tested live the same day (the live
  suite plus HTTPS and CAA by hand): MX and SRV are listed with the whole value, HTTPS with its
  priority apart; IPv6 comes back in upper case; TXT with `"`, `\` and long values round-trips;
  adding a CAA makes Vercel add its own CAA records at that name; 50 requests a minute. Paging
  over more than 100 records was only tested against the fake.
  2026-11-09: `libdns/cloudns` v1.2.0 (libdns v1 API) is used as it is, behind a small adapter
  (`registry/cloudns.go`) that maps ClouDNS's `"status": "Failed"` answers to structured errors;
  tested live. ClouDNS drops `"` from TXT values and its name servers drop `\`, so both are refused.
- 2026-09-23: live SRV creation through Cloudflare (a real `0 0 443 <target>` record, for
  ns8-automx) failed with a 400 from Cloudflare's own API ("weight is a required data field").
  Root cause: `libdns/cloudflare` v0.2.2 serializes SRV priority/weight/port as plain (non-pointer)
  ints with `omitempty`, so a legitimately zero value -- the common case for SRV -- is dropped from
  the request instead of sent as an explicit 0. Auditing every provider for the same mistake found
  the identical pattern in `libdns/namedotcom` v0.9.0's SRV/MX priority field. 2026-09-30, both
  confirmed live: name.com rejects a zero SRV/MX priority ("Priority is required"), and Cloudflare
  also rejects an MX record with preference 0 ("priority is a required field"), the same mistake on
  its top-level `priority` field.
  Both patched locally (vendored copies under `helper/internal/vendored/`) rather than upstream;
  see [issue #19](https://github.com/danb35/ns8-dnshelper/issues/19) and the README's Providers
  section. The other four providers were checked and don't have this problem, for two different
  reasons: GoDaddy already uses pointer ints; Core-Networks, Hetzner and RFC 2136 send the whole
  record value as one opaque string, so there's no separate field for `omitempty` to drop.
- 2026-11-29: kirk.club, moved from Cloudflare to PowerDNS by export and import, served every
  record with TTL 1. Cloudflare's API uses `ttl: 1` for "Auto" (served as 300 s), and
  `libdns/cloudflare` (v0.2.2 and master) passes it through as a 1-second TTL. Patched in the
  vendored copy: reads map 1 to 300, writes map 300 to 1, so an Auto record stays Auto when written
  back and a proxied record (always Auto at Cloudflare) is never sent an explicit TTL; an explicit
  300 becomes Auto when rewritten, served the same. Mapping on read in the provider covers every
  path (records page, `get-records`, `export-zone`, snapshots, diffs, plans). Snapshots taken
  before the fix hold TTL 1; `dnshelper_lib` reads a TTL of 1 in a Cloudflare zone's snapshot as
  300 (`_snapshot_records`: the snapshot view, its diff and so its revert, its zone-file export),
  without rewriting the files, so old snapshots show no false TTL change. The other providers
  were checked in the code for a sentinel TTL: none maps a non-zero value to another TTL. Linode
  (`ttl_sec` 0), OVHcloud (`ttl` 0) and Hetzner (no TTL on the set) may use 0 or nothing for "the
  zone's default" (not checked live); dnshelper reads that as TTL unknown (exported under
  `$TTL 3600`), which can differ from what is served but is never a 1-second TTL.

## Adding a provider

Checklist, in addition to the usual live test against a real zone (README's Providers section):

- **Refuse early (issue #170).** When the adapter refuses a record for a reason it knows without
  asking the DNS host (a type it lacks, a field it cannot store), also implement
  `dnsops.RecordChecker` with the same check, so the refusal comes before any write and in dry
  runs. Otherwise `set-records` and `apply-changes` find it only after deleting the records being
  replaced. The check also gets the zone's records that stay, for rules that depend on them.
  Linode (`lnFromLibdns`: CAA flags, SRV names, HTTPS/SVCB), DigitalOcean (`doFromLibdns`: CAA,
  an underscore in an A or AAAA name) and Hetzner (TXT encoding; one TTL per name and type, from
  the `libdns/hetzner` documentation, not tested live: **VERIFY**) do this. TXT characters a
  provider cannot store are refused earlier still, by `TXTForbidden` in the registry.

- **Zero-value check (issue [#19](https://github.com/danb35/ns8-dnshelper/issues/19)).** Before
  trusting a new provider package with SRV (or anything else with a numeric sub-field that's
  routinely 0 -- SRV priority/weight, HTTPS/SVCB priority, a null MX's preference), read how it
  marshals that record type to the wire. If it's JSON and the field is a plain, non-pointer numeric
  type tagged `omitempty`, a legitimately-zero value (SRV priority 0, weight 0 -- the common case,
  and what this project's own `_autodiscover._tcp` record uses) gets silently dropped instead of
  sent as an explicit 0, and the provider's API then answers "field required" for a field that
  *was* given, just given as zero. This bit both `libdns/cloudflare` and `libdns/namedotcom`
  identically. It does not affect a provider that either uses pointer fields (GoDaddy, DigitalOcean, Linode) or sends the
  whole record value as one opaque string with no structured sub-fields (Core-Networks, deSEC, Gandi, Hetzner,
  RFC 2136) -- check which shape the new provider uses before assuming either way.
  - A related trap (found adding DigitalOcean, 2026-09-24): `libdns/digitalocean` does not drop
    the zero, it never fills the structured fields at all, sending the whole `0 0 443 target.` as
    the record's data. So also check that the package *uses* the provider's structured fields,
    not only how it marshals them. dnshelper talks to DigitalOcean's API itself
    (`registry/digitalocean.go`), as it does for GoDaddy.
  - Write a test asserting the actual bytes the provider would send include the zero value
    explicitly, not just that construction doesn't error. `internal/vendored/cloudflare/models_test.go`
    and `internal/vendored/namedotcom/namedotcom_test.go` are the template: build a zero-priority/
    zero-weight SRV record, marshal (or otherwise render) it the way the provider package would,
    and assert the zero survives. Confirm the test actually catches the bug by temporarily
    reverting the relevant field to its naive form and checking the test fails, the way both of
    those were verified.
  - If the provider package does have the bug, patch it the same way: a local vendored copy under
    `helper/internal/vendored/<provider>/`, copied from the pinned module version, patched only at
    the specific field(s), with a file-level comment naming the upstream version and linking back
    to whichever issue is tracking it -- not a silent in-place edit of `go.sum`'s checked-out
    source, and not skipped because "it's just the zero case."

## Credentials

- NS8 mirrors `state/environment` into Redis in plain text. Never store secrets there and never
  use `agent.set_env` for them. Use separate mode-0600 files under the module state dir
  (convention seen in other NS8 modules: `state/passwords.env`), written atomically.
- Model credentials as separate objects; zones reference a credential. One token often covers
  many zones, and rotation becomes a single edit.
- `get-configuration` never returns secrets ("set / not set" only); blank field in UI = keep.
- Encryption at rest with a co-located key adds little; the real mitigation is provider-scoped,
  least-privilege tokens. The UI should recommend zone-scoped tokens.
- Backup: state files are included only if listed in `imageroot/etc/state-include.conf`.
  Credentials must be included for restore to work; NS8 backups are restic with a destination
  data-encryption key. Decision (2026-09-19): included, documented in the README. Verified in
  ns8-core: `module-backup` runs restic with `--files-from=etc/state-include.conf` from a workdir
  holding `state/`; `10restore` runs `restic restore --target .` excluding only `state/environment`.
- Logging (journald): audit lines with caller, zone, record changes. Never log credentials or
  raw provider errors that might echo them. Map provider errors to structured NS8 errors.
- Task records (issue #142). NS8 keeps every finished task in Redis for 8 hours. It masks input
  keys ending in `password`, `secret`, `token`, `key` or `pass` (any case, at any depth), but
  stores output and `error` as they are. So: a secret credential field must end in one of those
  suffixes (`registry/secrets_test.go` checks it); no action returns a secret (`get-configuration`
  gives `secrets_set`, the names only); no secret reaches stderr, which becomes the task's
  `error`. A secret dnshelper receives as task output is sealed for it (see "The API key").
  Review every new action and field against this.

## Authorization

- Roles are Redis sets of action names/globs, created in `create-module`, e.g.
  `redis-exec SADD "${AGENT_ID}/roles/dnswriter" "set-records"`. Suggested roles: read, write.
- Consumers get roles via the image label
  `org.nethserver.authorizations = dnshelper@cluster:dnswriter` (resolved at consumer
  instantiation). Verified 2026-09-19 in ns8-core: `<module>@cluster` resolves to
  `cluster/default_instance/<module>`, and `add-module` persists each module's authorizations and
  runs `refresh_permissions` after every install, so a consumer installed BEFORE dnshelper is
  granted the role when dnshelper arrives (dnshelper's roles exist by then: `create-module` has
  run). The built-in `reader` role additionally gets `get-*` and `list-*`.
- Caveat for `@cluster`, found on the test node on 2026-11-21. ns8-core's `remove-module` deletes
  `cluster/default_instance/<module>` when that instance is removed, and `add-module` only sets the
  key when it is missing, so nothing becomes the default again. After an administrator installs a
  second dnshelper and removes the first, a `dnshelper@cluster` consumer is granted nothing, and
  the api-server refuses its calls before dnshelper sees them. On the node, automx39 had no role
  on dnshelper4 for this reason.
  - Fix, by hand on the leader: set the key and run `cluster.grants.refresh_permissions` (user
    guide, "When something goes wrong").
  - `dnshelper@any` avoids the problem, but grants the role on every dnshelper instance.
  - dnshelper cannot set the key itself, since it holds no cluster rights. Consumers, including
    the planned dnsapi, should know this.
- Roles are module-wide. Add an in-module policy table: which caller may touch which zone,
  record types and name patterns (e.g. mail: `_domainkey` TXT, SPF, MX; ACME: `_acme-challenge`
  only). Verified 2026-09-19 in ns8-core (`agent/htask.go`, `bind-user-domains`): `AGENT_TASK_USER` is
  `module/<id>` for module-originated tasks, the user name for humans, empty for automatic runs.

## Validation (validate-zone)

Read-only by default: `ListZones` if supported, else `GetRecords` on the zone. Optional opt-in
write test: create then delete a throwaway TXT record.

## Web UI

Vue 2 + Carbon + ns8-ui-lib (as in the NS8 template). Pages: Status, Zones (wizard: provider ->
dynamic credential form from `list-providers` -> validate -> save), Access (which modules may
change what), Audit log.

Bonus, zone import: the admin session can call any action, so the UI collects host names and
dnshelper reduces them. Action names verified 2026-09-19 against the modules' sources: cluster
`list-installed-modules` (a map of image -> modules, each with `module` = app type), mail
`list-domains` (array of `{domain}`), Traefik `list-routes` (only with `{"expand_list": true}`
does it return route objects with `host`; otherwise just route names) and webserver
`get-configuration` (`hostname`, `virtualhost[].ServerNames`). The helper's `registrable-domains`
operation reduces the names with the public suffix list (`golang.org/x/net/publicsuffix`),
dropping IPs, single labels, public suffixes and unknown top-level domains such as `.lan`; the
`suggest-zones` action marks candidates that are already managed; `list-provider-zones` lets the
wizard confirm them against the provider's own zone list. Results are candidates only: a mail
domain is not necessarily a DNS zone the administrator controls.

## Adopting ns8-powerdns zones (pull model)

ns8-powerdns is an NS8 authoritative DNS module (PowerDNS 5). dnshelper finds its primary and
takes over its zones without the administrator copying the API key. This section is the dnshelper
side of ns8-powerdns DESIGN §8 (the contract is there: §8.1 what powerdns provides, §8.2 what
dnshelper adds, §8.4 more than one primary; also §3, §9.2-9.4, §10). Verified 2026-11-05 against
ns8-powerdns master and ns8-core sources.

What powerdns provides (summary, not repeated in full):

- service key `module/<id>/srv/tcp/powerdns-api` (`host`, `port`, `role`), written only by the
  primary and not while it is a standby copy (powerdns §10); at most one primary (§3);
- role `dnsprovider` = `get-provider-config` and `list-zones`;
- `get-provider-config` returns `{"provider": "powerdns", "fields": {"api_url", "api_key",
  "server_id"}, "zones": [...]}`, zone names without the final dot;
- events `powerdns-zones-changed` (after add-zone / remove-zone) and `powerdns-provider-changed`
  (address, port or key changed; also on leaving standby), payload `{"module_id", "module_uuid"}`;
- it asks dnshelper's `has-zone` (role `dnsreader`, unchanged here) and refuses its own record
  writes with `managed_by_dnshelper` while dnshelper manages the zone.

### Authorization

`build-images.sh` declares `org.nethserver.authorizations=powerdns@any:dnsprovider`. Verified in
ns8-core: `add-module` grants a new module's authorizations *before* it runs `create-module`, and
`update-module` grants the new image's authorizations before the module's update hooks, so the
sync can call `get-provider-config` from either; `refresh_permissions` after every install means
install order does not matter (a primary installed after dnshelper is reachable too).

### The reconcile (`sync-powerdns`)

One function, `dnshelper_lib.sync_powerdns()`, run from every trigger. It is idempotent and never
trusts an event's payload: it always looks at the cluster as it is.

1. Read the `powerdns-api` service keys (`agent.list_service_providers(rdb, 'powerdns-api',
   'tcp')`) from the **leader**. If the leader is unreachable, stop with `leader_unreachable` and
   change nothing: a stale replica must not make dnshelper drop zones.
2. **More than one key (powerdns §8.4):** change nothing (no new zones, existing adopted zones
   and credentials left as they are), log an error naming the modules, and report
   `status: "multiple_primaries"` with their ids so the UI can show it.
3. **No key: the primary is gone.** Remove every managed credential and the zones adopted
   through it (see "Removing an adopted zone").
4. **One key:** call its `get-provider-config` with `agent.tasks.run()`. If the call fails or the
   output is not a PowerDNS configuration, stop with `primary_unreachable` and change nothing (the
   primary may be restarting; the next event or Sync tries again). The response is never logged:
   it holds the key.
5. Create or update the managed credential (below). Its file is rewritten only when a field
   changed, so a sync with nothing new writes nothing. If a credential made by hand already has
   that id (impossible with `add-credential`'s ids), stop with `credential_id_taken`.
6. For each zone the primary lists (normalized like `add-zone`; a name `add-zone` would refuse is
   skipped and logged):
   - not configured in dnshelper: add it with the managed credential;
   - already adopted from an earlier primary: point it at the current managed credential
     (reported as `moved`);
   - configured by hand (any provider, including a hand-made PowerDNS credential): leave it
     alone and report it as `skipped`. The administrator can remove it and press Sync to adopt
     it instead.
7. Adopted zones the primary no longer lists are removed.
8. Managed credentials of any other module (an earlier primary) are removed, after their zones
   were moved or removed in 6-7.

The whole run holds `state/sync.lock` (flock), so an event and a Sync click do not interleave;
the file updates also take the existing configuration lock. The output is
`{"status": "adopted" | "no_primary" | "multiple_primaries", "primary", "modules", "added",
"moved", "removed", "skipped"}`.

When the set of zones changed, the run writes one audit line (`action=sync-powerdns`, the
primary, added, moved and removed zones; never a field value) and publishes
`service-dnshelper-changed`, like `add-zone` / `remove-zone`.

### Triggers

| Trigger | Where | On failure |
|---|---|---|
| `powerdns-zones-changed`, `powerdns-provider-changed` | `imageroot/events/<name>/10sync` | log, exit 0 (the next event or Sync retries) |
| primary removed | `imageroot/events/module-removed/10sync`: the core publishes `cluster/event/module-removed` `{"module", "node"}` after deleting the module's keys; the handler runs only when `module` owns a managed credential | as above |
| dnshelper installed after the primary | `create-module/60sync_powerdns` | warning only: an install must not fail because powerdns is down |
| dnshelper updated (an install from before this feature) | `update-module.d/20sync_powerdns` | warning only |
| restore and clone | `restore-module/60sync_powerdns` (clone runs it through `clone-module`), after the state check | warning only |
| Sync button on the Zones page | action `sync-powerdns`, admin only (in no role) | the error is shown |

Agents subscribe to `*/event/*` (ns8-core `agent/hevent.go`), so a dnshelper handler receives
events published on `module/powerdns1/event/...`. Handlers ignore the payload, as said above.

### The managed credential and the `managed_by` marker

- The credential's id is the module id (`powerdns1`), its name the module id too. Hand-made
  credentials have random ids `c<8 hex>`, so the two cannot collide, and a fixed id keeps the
  reconcile idempotent.
- The marker lives in the credential file itself, `state/credentials/powerdns1.json`:
  `{"name": "powerdns1", "provider": "powerdns", "fields": {...}, "managed_by": "module/powerdns1"}`.
  A zone is **adopted** when its credential carries `managed_by`; zones.json is unchanged
  (`{"credential": "powerdns1"}`), so there is one source of truth and no second marker to keep in
  step.
- **Backup and restore:** `state/credentials` is already in `state-include.conf`, so the marker is
  backed up and restored with the credential. After a restore or clone the sync runs and brings it
  in line with the cluster as it is then: a primary restored under a new id gets a new credential
  and the zones move to it (step 6), the old one is removed (step 8); with no primary, adopted zones
  are removed (and come back when the primary is restored and publishes its events).
  `check_restored_state` accepts the field.
- `get-configuration` reports `managed_by` on credentials and on zones (derived), for the UI.

### The API key

The key is stored like the key of any PowerDNS credential: in `fields.api_key` of the credential
file, mode 0600, written atomically by the existing `_write_private`. It is never passed to
`agent.set_env()`, never in argv or environment (it reaches the Go helper on stdin as for every
credential), never in the audit line, and `get-configuration` shows it only as "set" (the
provider schema marks `api_key` secret).

Task output of `get-provider-config` holds the key, and NS8 keeps finished tasks in Redis for 8
hours, output in clear (issue #142). So each call sends a `public_key`: a new RSA-OAEP 2048 key
pair is made in `_provider_config()`, the private key stays in that process and is never stored.
powerdns (since danb35/ns8-powerdns#36) answers `{"sealed": {"key", "iv", "data"}}`, ns8-kopia's
format: an AES-GCM key wrapped with the public key. A seal that cannot be opened is
`primary_unreachable`, changing nothing. An older powerdns ignores the key and answers in clear,
which cannot be told apart from a broken one: accepted, with a warning to update powerdns. Once
older versions are gone, treat a clear answer as an error. powerdns's caller check
(`module/dnshelper<N>` only) is what stops another module from sending its own key. Not a
protection against a cluster administrator, who can run the action without a key.

### Read-only for the administrator

- Hand-written changes to managed objects are refused by the backend, not only hidden in the UI:
  `update-credential` and `remove-credential` on a managed credential (`managed_credential`),
  `update-zone` and `remove-zone` on an adopted zone (`managed_zone`), and `add-zone` or
  `update-zone` with a managed credential (`managed_credential`: a zone attached by hand would be
  taken for an adopted one and removed by the next sync). `validate-zone` and
  `list-provider-zones` still work: they only read.
- The UI shows an "Adopted from powerdns1" tag on the credential and its zones and offers no
  edit, change-credential or delete entries for them; "Validate" stays.
- Record changes through dnshelper (Records page, consumer actions) work on adopted zones as on any
  zone: that is the point of adopting them. The policy table is not touched: an adopted zone is
  default-deny for other modules until the administrator adds rules.

### Removing an adopted zone

"Remove" means: delete the zone's entry from `zones.json`, exactly what `remove-zone` does.

- **Records** written through dnshelper stay on the PowerDNS server. dnshelper never deletes
  records when it stops managing a zone, and it keeps no record ownership that would need
  cleaning. (When the primary dropped the zone, the records are gone with it anyway.)
- **Policy rules** naming the zone are kept, as the policy table is not touched. They have no
  effect while the zone is not managed (consumers get `zone_not_found`) and apply again if the
  zone is adopted again, for instance after a move or restore of the primary. The administrator
  removes them on the Access page if they are no longer wanted.
- `has-zone` then answers `managed: false`, so powerdns allows edits on its own Records page again.

### Moves, clones and restores of the primary

An NS8 move is a clone followed by removing the source; the copy starts as a standby that does not
register the key (powerdns §10). Removing the source fires `module-removed`, the sync sees no key
and removes the adopted zones; when the copy leaves standby it publishes
`powerdns-provider-changed` and `powerdns-zones-changed`, and the next sync adopts them again under
the copy's module id. Between the two, consumers get `zone_not_found` for those zones, and
powerdns's own Records page is writable. Accepted for v1: the window is the copy's reconcile
interval, nothing is lost, and the alternative (keeping zones of a primary that is gone) would
leave them pointing at a dead API.

### Records page deep link and PTR

- The Records page reads `zone` from its query (`/apps/dnshelper1?page=records&zone=example.com`,
  the link powerdns's read-only Records view opens) and selects that zone when dnshelper manages
  it; otherwise the first zone, as before.
- `PTR` is added to the PowerDNS provider's record types, so PTR records in adopted reverse zones
  can be edited here. The shared record-set code (`registry/rrset.go`, also used by deSEC, Gandi,
  Google Cloud DNS, IONOS, OVH and Vultr) treats PTR's value as a host name, like CNAME: made
  absolute before sending and compared without case and final dot.

## Additional goals

- Consumer helper library + README (presence check, call wrapper, error mapping) for other modules.
- Record ownership and cleanup (consumer registers records; removed on consumer `destroy-module`).
  Done (2026-11-07), see "Managed-by marker" in the records editor: an owner index records which
  modules wrote each record (a module that writes a record that already exists claims it too, so
  a moved or cloned module keeps its records). On `module-removed` the module is dropped as a
  writer; records left with none are flagged on the Records page, which offers to put their
  deletion in the pending changes or to keep them (`release-records`). Decision: nothing is
  deleted automatically, since a wrong guess removes live DNS.
  libdns has no ownership marker, so track it in the module.
- Safety rails: never touch apex NS/SOA; per-zone lock; dry-run for `set-records`.
- Provider capability matrix in UI (e.g. warn when SRV unsupported).
- Optional propagation check against authoritative nameservers (done as part of the records
  editor, below).
- Later: dynamic-IP updater (A/AAAA); DNS-01 for wildcard certificates via Traefik (**VERIFY**
  how NS8 configures ACME).
- Standard NS8 hygiene: Robot Framework tests, Weblate i18n, pinned images + Renovate.

## Minimum core version

`org.nethserver.min-core=3.23.0`. The earlier 3.20.1 was inherited from the ns8-kickstart template,
not derived. Checked 2026-11-06 against ns8-core history (first release containing each feature):

| Feature dnshelper relies on | Core |
|---|---|
| `AGENT_TASK_USER` (caller identity; without it every caller is unrestricted by the policy table) | 2.4.0 |
| `min-core` enforced (new installs and update candidates); `max-per-node` in the Software center install | 2.10.0 |
| `max-per-node` for clone/move | 3.4.0 |
| `max-per-node` for restore | 3.9.3 |
| `max-per-node` in the `add-module` command (`--force` skips it) | 3.23.0 |
| everything else: `agent.tasks.run` (incl. `extra=`), `list_service_providers(..., 'tcp')`, `*/event/*` subscription, `module-removed` `{module, node}` after key deletion, `update-module.d`, grants before `create-module` / update hooks, `refresh_permissions`, `@any`/`@cluster` scopes, `reader` `get-*`/`list-*`, `state-include.conf`, `module-dump-state`, `clone-module/10recvstate` | pre-1.0 (2021-2023) |

Decision (2026-11-06): 3.23.0, so the one-instance-per-node rule (two instances on a node would not
share the per-zone lock) is enforced on every path. The module would run from 2.4.0. Raise the
label when a newer core feature is used. ns8-ui-lib and the Go helper are bundled, so they add no
core requirement.

## Suggested build order

1. Scaffold from the template, rename, get an empty module installing and passing the template CI.
2. Go helper with libdns: fake in-memory provider for unit tests, then 2-3 real providers; JSON
   stdin/stdout contract; tests for TXT chunking, CNAME conflict, SetRecords merge, exact delete.
3. Actions + JSON schemas + credential store + `validate-zone`.
4. Roles, service-provider registration, policy table, audit logging.
5. Backup/restore (`state-include.conf`, restore steps).
6. UI: zones and credentials first, then access, then zone import.
7. Consumer client snippet + README; integration test with a consumer module on a real NS8 node.

## Sources consulted

- NS8 dev manual: Agents, Module agent, Service providers, Backup & Restore
  (nethserver.github.io/ns8-core)
- libdns package docs (pkg.go.dev/github.com/libdns/libdns), v1.1.1 read on 2026-09-19
- NethServer/agents module-conventions PR; ns8-odoo 1.1.0 release notes (secrets handling)

## Records editor

Now that dnshelper is the main frontend for ns8-powerdns zones, the Records page should become a
full records editor rather than a test tool. Today it can only append or delete one record at a
time (`append-records`, `delete-records`); `set-records` replaces whole (name, type) RRsets and
cannot express "turn this record into that one" when the name or type changes. Status: step 1
(`apply-changes`), step 2 (snapshots and revert, with the Records page's Snapshots dialog and a
Settings page for retention) and step 3 (editing with per-type forms) implemented. Steps 1-3 were
tested on a node against Cloudflare (snapshot, write, diff, revert; add, edit, A to CNAME, delete,
TXT hints and the second-SPF warning, apex NS refused, in the browser). Step 4 (staged changes and
bulk operations) implemented and tried on a node against Cloudflare in the browser (pending add and
undo, review and apply, bulk TTL, find and replace, bulk delete); its logic is checked
(`ui/src/lib/pending.js`) and its screens are in the CI screenshots. Step 5 (zone file import and
export) implemented and tried on a node (export, snapshot download, add-mode import applied,
replace-mode preview). Step 6, the other additions, in progress: the managed-by marker, the
grouped view, linked PTR records and the propagation check are implemented, which completes the
records editor as designed.

**Scope: every supported DNS provider.** PowerDNS is why this became a priority, but the editor,
snapshots, bulk operations and import are built on the generic libdns operations and work on any
zone dnshelper manages, whatever its provider. Provider-specific code is limited to optional fast
paths (the atomic PowerDNS write below); a provider without one gets the generic path, never a
missing feature. Where a provider lacks a record type, the per-type forms follow its declared
`Types`, as the Add dialog does today.

### Foundation: one changeset operation

Editing, bulk operations, zone import and snapshot revert all reduce to "remove these exact
records, add these", previewed and then applied. Build that once:

- New admin action `apply-changes` (admin only, in no role at first), input
  `{zone, remove: [records], add: [records], dry_run}`, output the usual changes / records shape.
  Helper operation of the same name in `dnsops`.
- **Planned together.** One `Plan` with both lists; `CheckAfter` runs on the combined result, so an
  A -> CNAME swap at one name passes, where delete-then-add as two calls would fail or leave the
  zone briefly invalid. `checkForbidden` applies to both lists (no SOA, no apex NS).
- **Strict removes (optimistic concurrency).** Every record in `remove` must exist exactly
  (name, type, value; TTL ignored, as in the Records page's delete today), otherwise the whole
  changeset is refused with a `stale` error code and nothing is written. Unlike `delete-records`,
  where deleting something absent is success: in an editor that would let an edit of a value a
  consumer has since rewritten (DKIM rotation, ACME) silently add a second record.
- **Atomic where the host allows it.** The PowerDNS adapter already writes all its changes in one
  PATCH, applied entirely or not at all (`registry/powerdns.go`, `apply`). Expose that through an
  optional interface (e.g. `ChangeApplier`, type-asserted like the libdns ones) so PowerDNS zones
  (adopted or not) get true atomicity. Every other provider uses the existing delete -> verify ->
  append path with best-effort `restore()` (and the `SetRecords` fallback for a provider that can
  only set RRsets), so the same changeset works everywhere. Report in the capability matrix which
  providers are atomic.
- **Failed writes (issue #169, 2026-12-16).** A provider package writes record by record, and a
  request can fail after the DNS host applied it, so a failed write may have changed part of the
  zone even after the restore. All the write operations now check every record to add before the
  first write, dry runs included, and ask the provider too when it implements `RecordChecker`
  (#170). After any write that fails once the zone was read, the
  helper reads the zone again (20 s, even past the timeout) and compares it with `before`, without
  TTL, SOA or apex NS: `outcome` is `unchanged`, `changed` (with `changes`: what the zone actually
  gained and lost) or `unknown` (the zone could not be read), and the error message says the same.
  A delete that fails halfway in `set-records` or `apply-changes` puts back what it removed, like
  a failed append. Nothing a failed write added is deleted: the zone may also hold changes made
  elsewhere, and deleting on a guess removes live DNS. Python records a `changed` outcome in the
  snapshot history as `partial`, with the real changes, and updates the owners: removed records
  are forgotten, and the caller owns only added records it asked for. `unknown` is recorded with
  the records asked for, like a plain failure. Automatic PTR records follow successful writes only;
  `audit-ptr` finds what a partial write left.
- **Limits.** Keep the 100-records-per-request schema limit; the UI splits larger bulk changes
  into several changesets and says so in the preview. Per-zone lock as for every write.
- **Audit.** One audit line per changeset, as for the other write actions.
- The UI always runs `dry_run` first and shows a before / after diff; the apply button sends the
  same changeset.

### Snapshots and revert

- **Automatic** snapshot of the zone before every write through dnshelper from any caller, not
  only the Records page: a consumer's bad `set-records` is as worth undoing as an admin's mistake.
  As built: the helper already reads the zone before planning a write, under the zone lock, so it
  reports that read as `before` in its response (also when the write then fails, when a snapshot
  matters most) and Python stores it. No extra provider call, and no window in which another write
  could slip in. Nothing is stored for a dry run or a write that changes nothing.
- Each snapshot carries `changes`: what was done to the zone after it (time, caller, action, result,
  records added and removed; for a failed write, the records requested, or what actually changed
  when it was partly applied: result `partial`, see "Failed writes" above). When the content hash
  equals the latest snapshot's (a manual snapshot followed by a write, or a write that failed and
  was rolled back), no new snapshot is stored and the change is added to the latest one.
- **Manual** "Take snapshot", with an optional label (`create-snapshot`, which reads the zone).
- Stored as `state/snapshots/<zone>/<id>.json`, the id a UTC time stamp
  (`20261106T101500.123456Z`), mode 0600, with metadata (kind, caller, action, label, hash).
- Actions: `list-snapshots`, `get-snapshot`, `create-snapshot`, `delete-snapshot`,
  `diff-snapshot`. Admin only: in no role, and refused for module callers in code too (the
  built-in `reader` role matches `list-*` and `get-*`).
- **Retention** is configurable (`configure-module`, not a secret): a maximum count per zone and a
  maximum age, both applied, the newest snapshot always kept. Default: 50 per zone, 90 days.
  Pruned after each new snapshot; snapshots of zones no longer managed (see below) are pruned on
  every `sync-powerdns` run, since they get no new snapshots to trigger it.
- **Backed up** (decision 2026-11-06): `state/snapshots` and `state/settings.json` are listed in
  `state-include.conf`, so a restore brings back the history with the zones. `ensure_state`
  creates both, and the restore check drops an unreadable snapshot with a warning instead of
  failing the restore (snapshots are history, not configuration).
- **Revert** computes the difference between the snapshot and the zone as it is now (helper
  operation `diff-records`, so the comparison uses the same record normalization as every other
  operation) and presents it as a changeset preview whose rows can be unticked; the selection goes
  to `apply-changes` with a `label` ("revert to <time>") recorded in the history. A full revert also undoes consumer changes
  made since (ACME challenges, DKIM, automx records), so the preview marks rows touched by other
  callers since the snapshot.
- The snapshot list, with caller and action per entry, doubles as a per-zone change history in the
  UI, which journald audit lines alone cannot provide.
- **Removing a zone deletes its snapshots** (decision 2026-11-06). The remove-zone dialog warns
  that the zone's snapshots go with it and gives their count.
- **Except when `sync-powerdns` removes an adopted zone** (decision 2026-11-06): there is no
  dialog to warn in, and the removal is often temporary (a move or restore of the primary removes
  the zone, then adopts it again). Its snapshots are kept and retention prunes them as usual, by
  age, though the newest-snapshot exception does not apply to a zone that is no longer managed, so
  a zone that never comes back loses its last snapshot at the maximum age too. A zone re-adopted
  under the same name gets its history back.

### Editing

- "Edit" on a row builds a changeset of one remove plus one add (a TTL-only change stays in one
  RRset). Stale edits fail with the `stale` error and the page offers to reload.
- **Per-type forms** instead of one free-text Data field: MX (preference, target), SRV (priority,
  weight, port, target), CAA (flags, tag, value), TXT as a multi-line field with a length counter
  and hints for SPF / DKIM (warn on a second `v=spf1` at one name), host-name fields for
  CNAME / NS / PTR. Fewer malformed values, and it matches the structured fields providers send
  (issue #19).
- SOA and apex NS stay visible but read-only, with a tooltip explaining why.
- As built: one `RecordForm` component serves the Add and Edit dialogs; the per-type parsing,
  composing and checks live in `ui/src/lib/records.js` (host names with a dot are made absolute;
  a TXT value pasted over several lines, such as a DKIM key, is joined; a value that does not fit
  its type's form is kept in the form's last field rather than lost). Types without a form
  (HTTPS, SVCB, ...) keep one free field. The edit sends the old record without its TTL, as the
  delete did, since a DNS host may store a different TTL from the one asked for.
- NS records: refused at `@` (by the backend, and by the form before saving); allowed at other
  names, where they delegate the name, with help text saying so.
- Found in that test (2026-11-06): `libdns/cloudflare`'s `DeleteRecords` returns the deleted
  records without their type, which failed `validate-output.json` after a successful delete. Write
  responses now report the planned records when a provider's answer lacks a name or type, and a
  delete always reports the records verified removed.

### Staged changes and bulk operations

- **Staged editing:** adds, edits and deletes accumulate as pending changes, shown in the table,
  and go out through one "Review and apply" (the changeset preview). Discard all is one click.
- **Multi-select delete.**
- **Find and replace in values**, scoped by type and name pattern: bulk-retargeting CNAMEs, and the
  more common case of changing an IP across A / AAAA records during a server move.
- **Bulk TTL change** (lower TTLs ahead of a migration).
- As built (decision 2026-11-06: both ways per dialog): the Add, Edit and Delete dialogs keep
  applying at once and gain "Add to pending changes"; bulk actions always go to the pending list.
  The list is a panel above the table (each change with Undo; Review and apply; Discard all);
  rows with a pending change get a tag and only an "Undo pending change" menu, and are not
  selectable again. The zone can't be switched while changes are pending. Review runs
  `apply-changes` with `dry_run` and shows the backend's plan (so a no-op, a CNAME conflict or a
  stale record shows before anything is written), then applies with the label "Records page: n
  changes". More than 100 removals or additions are split into groups (an edit is never split),
  applied one after the other without a dry run; if one fails, the groups before it stay applied
  and leave the pending list. Selection: a checkbox per changeable row and "Select all on this
  page". Find and replace: plain text (not a regular expression), case-insensitive unless asked,
  narrowed by type and a `*`/`?` name pattern, over the selection or the whole zone, with a
  preview. Logic in `ui/src/lib/pending.js`.

### Zone file import and export

- Export the zone as a BIND-format zone file (download).
- Import by pasting or uploading a zone file: parsed (`github.com/miekg/dns` is already an indirect
  dependency), SOA and apex NS dropped, then shown as a changeset preview against the current zone
  (add only, or full replace). Also the practical way to move a zone between DNS hosts.
- As built: helper operations `export-zone` (the zone, or given records: a snapshot, which needs no
  provider) and `parse-zone` (needs no provider, and gets no credential), package
  `helper/internal/zonefile` on `miekg/dns`, TXT quoting shared with the record-set providers
  (`internal/txtfmt`). Export writes `$ORIGIN`, `$TTL 3600` for records of unknown TTL, SOA and NS
  first; TXT as quoted 255-byte strings, non-ASCII as `\DDD`. Parse refuses `$INCLUDE` (it would
  read files on the node), files over 2 MB or 10,000 records and records with no value; it skips,
  with a reason, SOA, apex NS, other classes and names outside the zone. Admin actions
  `export-zone` (optional `snapshot`) and `import-zone` (`mode` `add`: records the zone lacks,
  compared without TTL, via `diff-records` mode `add`; `replace`: also removals) plan only; the
  Records page adds the plan to its pending changes, so an import goes through the same review,
  dry run and grouping as any other change. A Download button on each snapshot exports it.

### Other additions

- **Managed-by marker on records:** show which consumer module wrote a record (from the record
  ownership goal below, or the audit / snapshot metadata as a stopgap) and warn before an admin
  edits it ("written by mail1; it may rewrite this").
  As built: an owner index, `state/owners/<zone>.json` (backed up; removed with the zone; an
  unreadable one is dropped on restore), updated after every successful write: a module's
  addition makes it the owner, any removal forgets the record, an administrator's addition has
  no owner (so an administrator's edit of a module's record takes it over). Keys are name, type
  and value, host names without case or final dot. Records written before this existed have no
  owner. Admin action `list-owners`; the Records page shows a "by mail1" tag and a warning in the
  Edit and Delete dialogs. Later (2026-11-07) a record can have several writers (`callers`), a
  module claims a record it asks for even if nothing changes, and a removed module's records are
  flagged rather than deleted (see "Record ownership and cleanup" under Additional goals).
- **Grouped view:** group by name, then type; type filter chips; toggle relative / full names;
  IDNs shown in Unicode with the punycode form available.
  As built: a chip per record type present (none selected: all), a Relative / Full names
  toggle, and a name dimmed when it repeats the row above, so each name's records read as a
  group whatever the sort. `xn--` labels of names are shown in Unicode (a small RFC 3492
  decoder in `ui/src/lib/records.js`; browsers have none) with the stored form on hover; values
  are shown as stored, since that is what an edit changes.
- **Linked PTR records:** when an A / AAAA is added and its reverse zone is also managed (common
  with adopted PowerDNS zones), offer the matching PTR in the same changeset.
  As built: not the same changeset (a changeset is one zone), but a second `apply-changes` on the
  reverse zone right after the record is saved, labelled "PTR for <host>"; if it fails, the record
  stays saved and the page says so. Offered with Save only (pending changes are per zone). Reverse
  zones are managed zones under `.arpa` whose provider declares PTR (today: PowerDNS); the longest
  one containing the reverse name is used. Add: set the PTR (replacing what is there, shown).
  Edit: the same for the new address, and remove the old address's PTR if it pointed at this
  host. Delete: delete the PTR if it points at this host. Wildcard names get none. Logic in
  `ui/src/lib/reverse.js` (IPv4 and IPv6 nibble names).
- **Propagation check** per record after an apply (moved here from Additional goals): query the
  zone's authoritative nameservers.
  As built: helper operation and admin action `check-propagation` (zone, name, type). The name
  servers come from the zone's delegation in DNS (system resolver of the node), or, failing that,
  the apex NS records at the DNS host (`servers_from`). Each server (at most 8) is asked at each
  address (at most 4), without recursion, UDP with TCP on truncation, 4 s timeout; an answer that
  is not authoritative counts as an error. The values are compared with the records at the DNS
  host with the same normalization as everywhere else: `same`, `different` or `error`. Records
  page: "Check propagation" in each row's menu, with Check again.
- Rewrite the page intro, which still describes a test tool.

### Out of scope

Creating and deleting zones, DNSSEC and other zone-level settings belong to the DNS host
(ns8-powerdns for adopted zones); libdns does not cover them. The editor links out instead.

### Order

1. `apply-changes` with strict removes and the atomic PowerDNS path.
2. Automatic snapshots and revert.
3. Editing with per-type forms.
4. Staged changes, multi-select and bulk operations.
5. Zone file import and export.
6. The rest, in any order.

## Delegated access for an API module (draft)

Status: phase 1 implemented and tried on a node (2026-11-21); phase 2 implemented and tried on a
node (2026-11-27); phase 3 is design only.
Phase 1 was tested on the test node with a throwaway consumer module that had the `dnswriter`
role (`tests/integration/consumer`):
- default deny;
- `access` and `full` under a full rule and under a read-only rule;
- `apply-changes` as a dry run, as a write, and refused with `stale`;
- `on_behalf_of` in the snapshot history and the audit line, with no owner recorded, and an edit
  on behalf of a tenant taking over a module's record;
- `list-owners` and `check-propagation` limited by the rules;
- NS8's schema refusing a malformed `on_behalf_of`;
- the update hook adding the new role actions.

Also checked: ns8-automx (`get-dnshelper-status`, and `has-zone` with records) still works with
the two new fields, and the Access preset and the history line in the browser.
Origin: forum topic 28774, posts 32-37 (2026-11-18/20).
A hosting operator wants their billing or client portal (Blesta, WHMCS, their own) to manage DNS
records for their customers through dnshelper, from outside the cluster. A customer control panel
was deferred (2026-11-21).

**Decision (2026-11-21): a separate module, not part of dnshelper.** The new module (`dnsapi`,
its own repository [danb35/ns8-dnsapi](https://github.com/danb35/ns8-dnsapi), design in its
DESIGN.md) does the public HTTPS API, the API keys and the
tenants. It is an ordinary consumer: one caller, `module/dnsapi1`, limited by the policy table.
dnshelper gets no service, no route and no authentication of its own, and keeps no idea of
tenants: dnsapi keeps the tenant -> zone map and checks it, and dnshelper's policy checks that
dnsapi may write the zone at all. The changes below are what dnshelper needs for that. They are
general (any consumer can use them), not tied to dnsapi.

### Phase 1: records in zones the administrator grants

- **`apply-changes` in the `dnswriter` role.** It already runs `_require_access` on both lists, so
  the policy covers it. What a consumer gets is the strict remove (`stale`), which is what an edit
  from a client panel needs: without it, editing a value someone else has changed since adds a
  second record. `update-module.d/10grants` re-runs `create-module/30grants`, so existing installs
  get the role change on update. The `label` input stays allowed (it only shows in the history).
- **`check-propagation` for modules.** Today `_refuse_modules()` refuses it. Allow a module caller
  that has a read rule for the zone (the record values it returns are ones the caller may read
  anyway), and add it to `dnsreader` and `dnswriter`. Optional: dnsapi works without it.
- **Say how much a module may do in each zone.** For module callers, `list-zones` and `has-zone`
  add `access`: `write` when some write rule covers the zone, `read` otherwise. They also add
  `full: true` when a write rule covers every name and type there (names `*`, types `*`). dnsapi
  offers only `full` zones to its tenants, so the dnshelper Access page is where the administrator
  decides which zones the API may hand out, and dnsapi cannot widen that. Today `has-zone`'s
  `allowed` is true for a read-only rule too, and `list-zones` lists the zones with any rule, so
  neither says enough.
- **Access page preset** "API module (all records)": write, names `*`, types `*`, on the zones
  chosen. The safety rails still apply (no SOA, no apex NS, CNAME conflicts).
- **`on_behalf_of`** (optional input on `append-records`, `set-records`, `delete-records`,
  `apply-changes`): a short label from the caller, pattern `^[A-Za-z0-9_.@:-]{1,64}$`, such as
  dnsapi's tenant and key id. It is recorded and shown, never used to decide anything:
  - in the audit line;
  - in the snapshot's `changes` entry;
  - on the Records page history ("dnsapi1 for t1a2b3c4d").
- **A write with `on_behalf_of` records no owner**, as an administrator's write does today. Any
  removal still forgets the record. The reason: what a tenant writes through dnsapi is the
  tenant's record, not one dnsapi needs. If dnsapi became its owner, removing dnsapi would flag
  every tenant record on the Records page as orphaned and offer to delete it. A side effect: a
  tenant who edits a record another module wrote takes it over, as an administrator's edit does.
- **`list-owners` for modules**, limited to the records the caller's rules let it read, and added
  to `dnsreader` and `dnswriter`. Decision (2026-11-21): a tenant may change records another
  module wrote in its zones, with a warning. dnsapi needs the owners to give that warning (see
  ns8-dnsapi's DESIGN.md, "Records written by other modules").
- Unchanged: snapshots, export, import, credentials, zones and policy stay admin only.
- **`list-providers` for modules** (added 2026-11-25, in `dnsreader` and `dnswriter`): an API
  module can show which DNS hosts dnshelper supports and the credential fields each one takes,
  without keeping its own copy of the list (ns8-dnsapi's `GET /v1/providers`, forum topic 29504,
  post 7). The output is the helper's built-in registry (names, labels, field descriptions and
  defaults, notes, record types), the same for every caller: it says nothing about the
  administrator's credentials or zones, so it needs no policy rule. Until 0.7.0 it was admin only,
  as part of the credential form.

### Phase 2: delegated zones (the operator's tool adds domains)

The operator's described workflow is "add a domain in our admin tool, assign its provider". That
means a module creates credentials and zones, which today only an administrator can do.

- **Opt-in per module.** Setting `delegates` (`configure-module`, Settings page): module ids that
  may add zones. Empty by default. New role `dnszoneadmin`, made up of:
  - `dnswriter`;
  - `list-provider-zones`, `validate-zone` (`list-providers` is in `dnsreader` already);
  - `add-credential`, `update-credential`, `remove-credential`;
  - `add-zone`, `update-zone`, `remove-zone`.

  A module caller not in `delegates` is refused (`not_permitted`), so having the role alone is not
  enough. That is the same two-step pattern as roles plus the policy table.
- **Marker `delegated_to: "module/<id>"`** in the credential file, set when a delegate creates it.
  It is a new field: reusing `managed_by` would break the PowerDNS adoption, because
  `_apply_sync` treats every credential with `managed_by` as an earlier primary's and deletes it
  (verified in `dnshelper_lib.py`). A zone is delegated when its credential is. As with adoption,
  there is one source of truth and zones.json is unchanged.
- **What a delegate may do:**
  - create credentials (marked as its own);
  - update or remove only its own credentials;
  - add zones only with its own credentials, never an administrator's or a managed one. An
    administrator's token is often valid for the whole account, so attaching a zone to it would
    reach zones the administrator never handed out;
  - update or remove only zones whose credential is its own.
- **A delegate needs no policy rule for its own zones:** a delegated zone is writable by its
  delegate as if a rule gave it names `*`, types `*`. Safety rails as everywhere.
- **Administrator:**
  - sees a "Delegated to dnsapi1" tag;
  - can validate and remove delegated objects;
  - can take one over (clear the marker, so it becomes hand-configured), but not edit it in
    place.

  Decision (2026-11-21): the administrator cannot edit a delegated credential or zone in place.
  `update-credential` and `update-zone` refuse it with `delegated` until it is taken over. This
  stops the delegate and the administrator from rewriting each other's changes. It is the same
  rule as for adopted PowerDNS objects, except that taking over is possible here.
  - Take-over is a new admin-only action, `take-over-credential`. It clears the marker on the
    credential, and so on every zone that uses it, and writes one audit line.
  - After a take-over, the delegate gets `not_permitted` for those zones, unless a policy rule
    covers them.
  - The UI offers "Take over" in place of "Edit" on delegated objects.
- **The delegate is removed (`module-removed`):** clear the marker. Zones and credentials stay,
  as the administrator's, and the change is logged. Nothing is deleted automatically, consistent
  with record ownership: a wrong guess removes live DNS.
- **Removing a zone** through a delegate does what `remove-zone` does today (snapshots and owner
  index go with it).
- **Secrets in transit:** the credential fields reach dnshelper in the task input, as they do
  from the UI today. dnsapi must not store or log them. `get-configuration` shows them as "set"
  only, as for every credential.
- Backup and restore: the marker is in the credential file, already backed up;
  `check_restored_state` must accept the field.

Built (2026-11-27), with these decisions made while building it:

- **Being listed counts for records too.** A delegate's own zones are writable without a rule
  only while it is in `delegates`. Taken out of the setting, it loses them as well as the zone
  actions; the zones stay, tagged, until the administrator takes them over or removes them. The
  setting is then a single switch for the whole feature.
- **How the rule-free access is done.** `_rules_for(zone)` adds a rule (write, names `*`, types
  `*`) for the delegate's own zone, so every check that reads the rules (`_require_access`,
  `get-records`, `list-owners`, `check-propagation`, `list-zones`, `has-zone`) treats the zone
  the same way without code of its own.
- **`delegated` in `list-zones` and `has-zone`**: true when the zone is the caller's own, so a
  delegate can tell the zones it added from the ones a rule gives it (dnsapi removes only its
  own). Always false for administrators, who get `delegated_to` from `get-configuration`.
- **No overlapping zones** (`zone_overlaps`): a delegate may not add a zone inside or around one
  that is not its own. `has-zone` picks the longest managed zone, so `shop.example.com` added by
  a delegate inside the administrator's `example.com` would send other modules' writes for those
  names to the customer's credential. Inside its own zones it may.
- **`validate-zone` and `list-provider-zones`** for a delegate: inline `provider` and `fields`
  (nothing stored), its own credentials, its own zones. Not other zones: `write_test` writes a
  record, which a rule limited to some names would not allow.
- **The administrator** cannot give a zone a delegated credential either (`add-zone` and
  `update-zone` refuse with `delegated`): that would hand the zone to the delegate.
- **Errors**: a delegate gets `not_permitted` for any object that is not its own, including a
  zone that does not exist, so `remove-zone` and `update-zone` do not say which zones exist.
  `add-zone` still says `zone_already_configured`, which dnsapi needs.
- **Restores.** A restored delegate has a new module id, and its credentials still name the old
  one. dnshelper's own restore warns about credentials delegated to a module that does not exist,
  and about such a module in `delegates`; if only the delegate is restored, removing the old
  instance hands its objects to the administrator (`module-removed`). In both cases the
  administrator takes them over and adds a rule for the new instance. No "move to another
  delegate" action: it would let one module's identity pass to another without the
  administrator looking at it. Revisit if restores of the API module turn out to be common.
- `take-over-credential` and the removal of a delegate publish `service-dnshelper-changed`: the
  delegate's access changed, though the set of zones did not.
- The UI: the "Delegated to dnsapi1" tag, "Take over" in place of "Edit" and "Change
  credential", and the delegates as a comma-separated list on the Settings page. The harness
  seeds a delegated zone with `POST /dev/delegate`.

Tried on the test node (2026-11-27), with ns8-dnsapi's phase 2 branch as the delegate
(`dnsapi4`, its grant `dnshelper@any:dnswriter,dnszoneadmin`) and a throwaway PowerDNS on the
node's loopback; ns8-dnsapi's DESIGN.md, build order step 12, lists every check. What it showed
for dnshelper:

- `update-module` created the `dnszoneadmin` role and the api-server let the module run its
  actions; a module not in `delegates` got `not_permitted`, listed it was let through.
- Credentials and zones the module added were marked `delegated_to: "module/dnsapi4"`, shown so
  by `get-configuration`, with secrets hidden; the module wrote records in its zone with no
  policy rule, and the history named its `on_behalf_of`.
- `zone_already_configured` for one of the administrator's zones and `zone_overlaps` for a zone
  inside one; the administrator's `update-zone` on a delegated zone refused with `delegated`.
- `remove-zone` and `remove-credential` by the module; `take-over-credential` cleared the
  marker, after which the module's `list-zones` reported the zone `delegated: false`.
- The PowerDNS API key given in the tasks' input was not in NS8's task records in Redis.

- `module-removed` for a delegate (2026-11-27): a second ns8-dnsapi instance (`dnsapi6`), listed
  in `delegates` and not otherwise configured, added a credential and a zone with its own NS8
  identity; `remove-module` then cleared the marker on both, kept them as the administrator's
  (editable with `update-credential`), and `30delegated` logged an audit line naming the
  credential and the zone.
- A write still running when its zone is removed finishes (2026-11-27, seen while testing
  ns8-dnsapi's one-shot clean-up): `append-records` waiting for a paused DNS host completed once
  the host answered, after `remove-zone`, and saved a snapshot of the zone no longer managed. The
  request had its credential already; retention ages the orphan snapshot out. Not changed: an
  administrator's `remove-zone` during a write behaves the same.

Not tried on a node: a restore with delegated credentials (unit tests only).

### Phase 3: zones hosted on ns8-powerdns

"Offer DNS hosting via PowerDNS" means creating the zone itself, which is ns8-powerdns's job
(libdns cannot create zones). Sketch:

- ns8-powerdns gets a role (for example `zoneadmin`: `add-zone`, `remove-zone`, `get-zone`) that
  dnsapi asks for with `powerdns@any:zoneadmin`.
- dnshelper adopts the new zone through `sync-powerdns` as today.
- Open: an adopted zone is default-deny for other modules, so dnsapi would still need a policy
  rule for it. Either the administrator adds one, or `add-zone` on powerdns records who asked and
  dnshelper treats that module as the zone's delegate.

Not designed further until phase 2 is in use.

## Zone health checks

Status: implemented (issue #143), with unit tests, the Go checks run against real DNS and the UI
tried in the harness. Tried on the test node (2026-12-09): a Cloudflare zone and a signed zone ok, a
subzone with no delegation failed; the timer running every minute and doing nothing until the
interval had passed, turned off with the last zone; module calls through the api-server (`dnsapi4`
with a rule, `automx39` refused without one, `health` in `list-zones` and `has-zone`); watches with
and without a value; the event published on each change and on nothing else; a consumer module's
removal through NS8 dropping its watches and keeping the administrator's on the same record; the
timer's own runs over 40 minutes, statuses unchanged; a clone to another node and a restore there
from a backup in a local repository: settings and watches kept, the timer running, every zone
`unknown` until three runs agreed (the clone needed the fix below). That test found that
a just-added watch made an ok zone `unknown` for two runs (fixed: an unknown check counts only when
no check has a result). Origin: forum topic 28774, posts 45 and 47 (2026-12). The first
consumer is a kumoMTA module that wants to stop sending mail through a domain whose DNS is broken.
Other modules will act on what dnshelper reports, so the status model matters more than the checks.

### What is checked

Each check gets its own status. Every query goes from the node to the zone's servers and to the
parent zone's servers, without recursion, as `check-propagation` does today
(`helper/internal/dnsops/propagation.go`: at most 8 servers, 4 addresses each, UDP with TCP on
truncation, 4 s timeout). **The checks never call the DNS host's API.** Several hosts limit requests
(Vercel 50 a minute, Core-Networks logins, Vultr is slow), and a timer that read every zone from its
host every few minutes would use up the limit that consumers' writes need. `check-propagation` keeps
comparing with the DNS host, on demand.

| Check | `failed` | `warning` |
|---|---|---|
| `delegation`: walk down from the root servers to the parent zone and read its referral (NS and glue) | no delegation, or no server in it answers for the zone | the parent's NS set differs from the zone's own apex NS |
| `servers`: each delegated server answers SOA authoritatively | none does | some do not |
| `serial`: SOA serials across the servers | never | they differ (a secondary lags) |
| `dnssec`: DS at the parent against DNSKEY at the servers | a DS matches no DNSKEY (validating resolvers then refuse the whole zone) | never |
| `records`: each watched record (below) | absent at every server, or, with an expected value, different from it at every server | servers disagree, or some lack it |

An unsigned zone has `dnssec` `ok` with `"signed": false`; dnshelper only reports, it does not
manage DNSSEC. The walk from the root replaces the node's resolver used today: that usually gives
the zone's own NS records, not the parent's, so it would miss a broken delegation.

### Status model

- Values: `ok`, `warning`, `failed`, `unknown`. Per check, and per zone as the worst of its checks.
  `unknown` only when no check has a result yet, or the node could not reach DNS (below).
- **Hysteresis.** A check's status changes only after `threshold` runs in a row (default 3) agree
  on the new value. The raw result of the last run is reported as well (`last_result`), so the UI
  can show "failing for 2 of 3 checks" without the status moving yet.
- **The node's own connectivity.** Each run first asks a few root servers for `. NS`. If none
  answers, the run records nothing and every zone keeps its status, with `node_dns: "unreachable"`
  in the output and a warning in the log. Also, when every checked zone's `servers` check fails in
  the same run, the run is treated the same way (if everything fails at once, suspect the node).
  A consumer should never treat `unknown` as `failed`.
- Each zone records `checked` (time of the last run that counted) and `changed` (time of its last
  status change), per check and for the zone.
- The consumer decides what is fatal: the output names every check, so a mail module can stop
  only on `delegation`, `servers`, `dnssec` or a watched MX, and ignore a lagging serial.

### Which zones are checked

Opt-in per zone, by the administrator (Settings page, or a switch on the Zones page): the setting
`health` in `settings.json`, `{"interval": 10, "threshold": 3, "zones": ["example.com"]}`. Not all
zones by default: an adopted ns8-powerdns zone that is only used inside the network has no public
delegation and would fail forever.

Decision (2026-12-09): the interval and the threshold are settings for the whole module
(`configure-module`, Settings page), defaults 10 minutes and 3 runs, so a broken zone is reported
after about 30 minutes. Interval 5-1440 minutes, threshold 1-10 runs; the page shows the time to a
reported change (interval × threshold). Not per zone for now.

### Watched records

A module registers names and types to watch in a zone, for example its MX, SPF, DKIM and DMARC,
with an optional expected value. These matter more for mail than the zone-wide checks.

- Actions `watch-records` and `unwatch-records`, input `{zone, records: [{name, type, data?}]}`.
  A module may watch only what its policy rules let it read, as for `check-propagation`.
- `state/watches/<zone>.json`: per record, the modules that watch it. Like the owner index, a
  `module-removed` drops the module from it; a record no module watches any more is dropped.
- Without `data`, the check wants the same non-empty answer from every server; with it, that
  value (compared with the normalization used everywhere else: host names without case or final
  dot, TXT as one string).
- Watches of a zone whose health checks are off are kept but not run; the read action says so
  (`enabled: false`) so a consumer can tell the administrator.
- Decision (2026-12-09): turning checks on for a zone is the administrator's decision only. A
  module's `watch-records` does not turn them on. Open to change if consumers need it, for
  example a module allowed to turn on checks for zones it may write.

### Actions and event

- `get-zone-health`, input `{zone?}` (all zones the caller may read when left out), in `dnsreader`
  and `dnswriter`, limited by the policy table like the other read actions. Output per zone:
  `{zone, enabled, status, checked, changed, checks: {<check>: {status, last_result, checked,
  changed, message, details}}, records: [...]}`, plus `node_dns`. Modules see the watched records
  they registered; administrators see all.
- `has-zone` and `list-zones` add `health` (the zone's status, or `null` when not checked), so a
  consumer that already calls them needs no second call for the common case. `has-zone` gives
  `null` too when the caller may not use the zone.
- Event **`dnshelper-zone-health-changed`** on `module/<id>/event/`, payload
  `{"zone", "status", "previous"}`, when a zone's status changes (after hysteresis). Minimal as the
  NS8 convention asks (verified in the ns8-core developer manual, Events: past tense, a JSON
  parameter with the minimal required information); the consumer then calls `get-zone-health`.
  The `dnshelper-` prefix keeps it apart from other modules' events, since agents receive
  `*/event/*`. Changes of a single check without a change of the zone's status publish nothing.

### Running it

- dnshelper's first periodic component: `dnshelper-health.timer` and `dnshelper-health.service`
  in `imageroot/systemd/user/`, a oneshot running `runagent health-check`. `configure-module`
  enables the timer when at least one zone is checked and disables it otherwise. ns8-powerdns's
  reconcile timer is the precedent. As built: the timer fires every minute and `health-check`
  returns at once unless `interval` minutes have passed since the last run, so changing the
  interval needs no systemd drop-in or reload. `health-check --now` runs at once.
- The Go helper gets an operation `check-health` (`helper/internal/dnsops/health.go`): zones and
  watched records in, this run's raw results out. It needs no credentials and gets none. Zones
  run four at a time. As built, the helper keeps no state: the hysteresis is applied in Python,
  which has the history. It first asks three root servers of each address family for `. NS`:
  none answering means `node_dns: "unreachable"`, and when only IPv4 answers, the name servers'
  IPv6 addresses are skipped, so an IPv4-only node does not warn about every zone.
- The "every zone fails at once" rule counts only with two or more checked zones: with one, the
  root probe has already shown the node reaches DNS.
- `state/health.json` holds the statuses and counters, written atomically under its own flock, so
  a run that takes longer than the interval does not overlap the next.
- Audit: a status change writes a log line (zone, check, old and new status), not every run.

### Backup and restore

- `state/health.json` is **not** backed up: results go stale and the next runs rebuild them.
  After a restore or clone, every zone is `unknown` until `threshold` runs have agreed. A clone
  or move copies the whole state directory, so its `70health_timer` step deletes the copied
  `health.json` (found on the test node, 2026-12-09: the clone showed the source node's results).
- `state/watches` **is** backed up, like the owner index: it is what consumers asked for. A
  consumer restored under a new module id registers its watches again; the old id's are dropped by
  its `module-removed`, or stay until then.
- The `health` setting is in `settings.json`, already backed up. The restore steps enable the timer
  again when it lists zones.

### UI

- Zones page: a status tag per checked zone, with the failing check in its tooltip; a switch per
  zone to check it.
- Status page: a notification when a zone is `failed`; the node's DNS reachability.
- Settings page: interval and threshold.
- Records page: watched records are tagged with the modules that watch them, as owners are.
  As built: the page reads the zone's watches from `get-zone-health`; a watch without a value tags
  every record of that name and type. The Edit and Delete dialogs warn that the check may fail.

### Out of scope

- Open AXFR. From the node it gives false alarms (an adopted ns8-powerdns zone may allow
  transfers to the node), probing other DNS hosts with AXFR on a timer is questionable, and it
  says nothing about whether mail is delivered.
- Comparing with the DNS host on the timer (see above), and mail-specific checks beyond the
  records a module watches (SPF syntax, DKIM key validity): the consumer knows its records best.

### Open questions

- Only one dnshelper instance per node, but a cluster may have several, each checking its own
  zones. Nothing needs to be shared; noted so it is a decision.

## Reverse DNS: audit and automatic PTR records

Status: implemented (issue #144), both parts. Origin: forum topic 28774, post 45 (2026-12-08), and post 48, which
put the read-only audit first. Decisions (2026-12-10): the audit runs per reverse zone from the
Records page; automatic writes are stricter than the Records page; the audit offers to delete
stale PTR records, unticked.

Today the Records page offers the matching PTR when an administrator saves an A or AAAA record
("Linked PTR records" in the records editor). Nothing else keeps forward and reverse DNS in step:
a module's writes, imports and reverts leave PTR records as they were.

### Shared ground

- **Reverse zones** are managed zones under `.arpa` whose provider declares `PTR`. Today that is
  PowerDNS (adopted ns8-powerdns zones in practice) and ClouDNS. The longest one containing an
  address's reverse name is used, as on the Records page.
- **Reverse names** in Python come from the standard library (`ipaddress.ip_address(a)
  .reverse_pointer`), IPv4 and IPv6 alike. The UI keeps `ui/src/lib/reverse.js`. One table of
  cases (IPv4, compressed IPv6, an IPv4 tail, invalid input) is checked against both, so they
  cannot drift apart.
- A record's **host** is its absolute name (`@` is the zone). Wildcard names have no PTR. PTR
  values are compared without case or final dot, as everywhere else.
- **Shared addresses** (several hosts with one address) have no right answer: reported, never
  fixed automatically.

### Part 1: the audit (read only)

- Admin action `audit-ptr`, input `{zone}`, a reverse zone. Refused for module callers in code
  too, like the snapshot actions. It reads the reverse zone and every managed forward zone from
  their DNS hosts: on demand only, never on a timer, since some hosts limit requests.
- It plans nothing and writes nothing. Output: the findings, and `errors` for forward zones that
  could not be read. PTR records pointing into such a zone are never called stale: dnshelper does
  not know what that zone holds.
- One finding per address that falls in the reverse zone, and per PTR record there:

| Finding | Meaning | Fix offered |
|---|---|---|
| `ok` | the PTR points to the one host with that address | none |
| `missing` | an A or AAAA record has no PTR | add the PTR, ticked |
| `different` | the PTR points to a host that no longer has that address (or there are several PTR values) | replace it, ticked |
| `shared` | several hosts have the address; `ok` instead when the PTR points to one of them | none |
| `stale` | a PTR points to a host in a managed forward zone that no longer has that address | delete it, unticked |
| `unknown` | a PTR points into a forward zone that could not be read | none |
| `unmanaged` | a PTR points outside the managed zones | none |

- A new PTR takes the TTL of the A or AAAA record it comes from.
- **Records page:** with an `.arpa` zone selected, "Check reverse DNS" runs the audit and shows the
  findings, with the fixes ticked as above. "Add to pending changes" puts the ticked fixes in the
  pending list of that zone, to review and apply as any other change. Pending changes hold one
  zone, which is why the audit runs per reverse zone and not across all of them at once.
- As built: `dnshelper_lib.audit_ptr`, forward zones read four at a time; a finding's `fix` is
  the `remove` and `add` lists for `apply-changes`, and the page makes a single replaced PTR an
  edit. The reverse zone itself must be readable (its error is the action's error). Both sides
  refuse an IPv4 part with a leading zero (`010`, octal or not) and an IPv6 scope (`%eth0`):
  Python's `ipaddress` does, so `reverse.js` was made to agree. The shared cases are
  `tests/unit/reverse_cases.json`; `test_reverse.py` runs them through `reverse.js` with node
  when it is installed (it is on CI's runners).

### Part 2: automatic PTR records (`auto_ptr`)

- **Setting.** `auto_ptr` in `settings.json`, a list of forward zones, set by the administrator
  (`configure-module`; a switch in the zone's menu on the Zones page, as for health checks). Not in
  `zones.json`, so adopted zones, whose entries are read-only, can be opted in too. Refused for
  `.arpa` zones.
- **Not for delegated zones** (refused with `delegated`; a zone taken over is the administrator's
  again). An A record a delegate's tenant writes would otherwise set PTR records in the
  administrator's reverse zones, for addresses the tenant may not hold.
- **Which writes.** Every successful write to an opted-in zone, by any caller: `append-records`,
  `set-records`, `delete-records`, `apply-changes` (so also the Records page, imports and
  reverts). Not dry runs, and not a write that failed.
- **Authorization.** This is the first time a write to one zone changes another. A module needs
  no policy rule for the reverse zone: the administrator's `auto_ptr` setting is what allows it,
  and the rules below limit what it can do. The Access page says so for an opted-in zone.
- **What changed** is taken from the helper's response (`changes`: records added and removed),
  not from the request, since `set-records` replaces whole RRsets. Only A and AAAA count, and a
  record removed and added again with the same value (a TTL change) is no change.
- **Stricter than the Records page.** For each address:
  - an address removed from a host: delete the PTR values that point to that host, nothing else;
  - an address added to a host: add a PTR only where there is none, after the removals above (so
    an edit of an address, or a renamed host, moves its PTR);
  - a PTR that points to another host is never replaced: skipped and reported. A second host on
    a shared address is skipped the same way, as its PTR already exists.
- **How it is written.** One `apply-changes` per reverse zone, after the forward write has
  finished, with strict removes (a PTR changed in between gives `stale` and is skipped). Each
  write takes its own zone lock, as today, so two locks are never held at once and their order
  does not matter. Each zone gets its own snapshot and owner update. The reverse write carries the
  forward write's caller and `on_behalf_of`, so owners and history name who caused it; its label
  is "Automatic PTR for <zone>".
- **Failures** never undo the forward write. The output of the forward action gains `ptr`:
  `{"changed": [...], "skipped": [{"name", "reason"}], "error"}` (when anything was due), the
  audit line names the outcome, and the next audit finds what was left. The output schemas of the
  four actions are extended accordingly.
- **Records page.** In an opted-in zone, the Add, Edit and Delete dialogs drop their own PTR
  offer and say that dnshelper updates the PTR, so it is not written twice; the result (and any
  skipped PTR) is shown after saving.
- As built (`dnshelper_lib.auto_ptr`):
  - `ptr` is `{"changed": [{"zone", "add", "remove"}], "skipped": [{"zone", "name", "address",
    "host", "reason", "ptr"}], "errors": [{"zone", "error"}]}`: a list of errors, since one write
    can touch several reverse zones (IPv4 and IPv6). It is left out when nothing was due.
  - The reverse zone is read once per write, under no lock, then written with strict removes: a
    PTR changed in between fails that zone's write with `stale`, reported in `errors`.
  - Removing a zone drops it from `auto_ptr`; `sync-powerdns` removing an adopted zone does not, so
    a zone adopted again keeps the setting.
  - A delegated zone in the list (only by editing `settings.json` by hand) gets no PTR records.
  - Review and apply collects `ptr` from each group it applies. The dry run before it shows only
    the forward change: PTR records are worked out after the write.

### Build order

1. Python reverse-name helpers with the shared test cases; `audit-ptr`; the Records page dialog.
2. The `auto_ptr` setting and the Zones page switch.
3. The automatic writes, then the Records page changes.

### Out of scope

- Creating reverse zones: ns8-powerdns's job (libdns cannot create zones).
- PTR records in reverse zones dnshelper does not manage, such as a hosting provider's.
- Forward-confirmed checks against public DNS (that is the health checks' job, through a watched
  record).

## Future improvements

- More DNS hosts
- More of the records editor's ideas, as needs show up; the editor itself is done (see "Records
  editor" above).
