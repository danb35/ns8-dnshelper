# ns8-dnshelper

Helper module for [NethServer 8](https://nethserver.github.io/ns8-core/) that lets other
modules create, edit and remove DNS records through DNS hosts' APIs, using
[libdns](https://github.com/libdns/libdns). See [DESIGN.md](DESIGN.md) for the full design
and the build order.

**Administering it?** The [user guide](docs/USER-GUIDE.md) explains adding zones, deciding which
modules may change which records, and working with records (editing, bulk changes, zone files,
snapshots), with screenshots. This README is for people
who build, test or call dnshelper.

## Status

The latest release is [0.8.2](https://github.com/danb35/ns8-dnshelper/releases/tag/0.8.2), and
[0.9.0-testing.1](https://github.com/danb35/ns8-dnshelper/releases/tag/0.9.0-testing.1) is a testing
release of 0.9.0 (offered by NethForge only with its testing switch on); the first release was
[0.1.0](https://github.com/danb35/ns8-dnshelper/releases/tag/0.1.0). See the
[releases](https://github.com/danb35/ns8-dnshelper/releases) for what changed. Every step of the
build order in [DESIGN.md](DESIGN.md) is implemented: the module, its Go helper, actions,
credential store, roles, policy, audit log, backup and restore, and the admin UI.

What has been checked, and where:

- A real consumer module was tested against dnshelper on a real NS8 3.22.0 node with a real DNS
  server (see [tests/integration](tests/integration/README.md); it needs a node and is not part of
  CI).
- The admin UI has been used in the real NS8 admin shell.
- Zone health checks were tried on a node (2026-12-09): a Cloudflare zone, a signed zone and a
  subzone with no delegation; module calls and watched records; the event; the timer over 40
  minutes; module removal; a clone and a restore to another node.
- The reverse DNS check and automatic PTR records were tried on a node against adopted PowerDNS
  zones, IPv4 and IPv6 (2026-12-10): the check's findings and fixes; automatic PTR records through
  the Records page, `set-records`, an import, a revert, module writes with and without
  `on_behalf_of`, a PTR pointing to another host, an unreadable reverse zone, a PTR changed during
  the write (`stale`), and the refusal for delegated zones. ClouDNS reverse zones were not tried.
- Adoption of ns8-powerdns zones was tested on an NS8 test cluster with a live PowerDNS primary
  (2026-11-05): zones adopted, followed when added and removed at the primary, a reverse zone,
  record changes through dnshelper, the read-only refusals, and removal of the primary. Moves,
  clones, restores and two primaries were only covered by unit tests.
- All supported providers except Mijn Host were tested against real zones or local DNS servers
  (see [Providers](#providers)).
- CI builds and publishes the image with `build-images.sh`, runs the Go tests, and runs the
  module's Robot Framework tests on Rocky Linux 9 and Debian 13 (NethServer's
  `ns8-github-actions` QEMU workflow, which reports each leg as a status on the pull request).

Known gaps: the French, German, Italian, Spanish and Portuguese translations were written without
a native-speaker review (including those of the health checks, the reverse DNS check and automatic
PTR records, added for 0.9.0), and the Basque (`eu`) locale still carries the template's placeholder text.

## Install

**Requires NS8 core 3.23.0 or later** (image label `org.nethserver.min-core=3.23.0`). It is the
first core that enforces one instance per node on every path (see "One instance per node" below).
The module itself works from core 2.4.0, the first to give actions the caller's identity
(`AGENT_TASK_USER`), without which the policy table would not apply. On an older core the
Software center neither installs nor offers updates to this version; an instance already installed
keeps running. See DESIGN.md, "Minimum core version".

### From the Software center (recommended)

dnshelper is published in [NethForge](https://github.com/NethServer/ns8-nethforge), the NethServer
community's software repository. Every NS8 cluster already has the repository, but it is disabled by
default, so enable it once:

1. In the cluster admin UI, open **Settings → Software repositories**, open the menu on the
   `nethforge` row and choose **Enable**.
2. Open the **Software center**, find **dnshelper**, and click **Install**.

Or enable the repository from a shell on the leader node:

    api-cli run alter-repository --data '{"name":"nethforge","status":true}'

With the repository enabled, new releases are offered as updates in the Software center like any
other app. NethForge rebuilds its index several times a day, so a release can take some hours to
appear.

**If you installed from `danb35.github.io/ns8-repomd`:** dnshelper is no longer listed there. Your
instance keeps running and needs no reinstall; enable NethForge as above and it is offered updates
again, because NS8 matches an installed module to a repository by its image
(`ghcr.io/danb35/dnshelper`). [automx](https://github.com/danb35/ns8-automx) has moved to NethForge
too, so you can remove the old repository unless you use another module still published there.

### From the command line

Instantiate the module with:

    add-module ghcr.io/danb35/dnshelper:latest 1

The output of the command returns the instance name:

    {"module_id": "dnshelper1", "image_name": "dnshelper", "image_url": "ghcr.io/danb35/dnshelper:latest"}

To install a particular release instead of the newest build, use its tag in place of `latest`,
for example `ghcr.io/danb35/dnshelper:0.7.1`.

Then open the module's page in the NS8 admin UI to add credentials and zones.

## Actions

Each action has `validate-input.json` and `validate-output.json` under `imageroot/actions/<action>/`.

| Group | Actions |
|---|---|
| Admin | `list-provider-zones`, `suggest-zones`, `add-credential`, `update-credential`, `remove-credential`, `take-over-credential`, `add-zone`, `update-zone`, `remove-zone`, `validate-zone`, `get-policy`, `set-policy`, `sync-powerdns` |
| Delegates | `list-provider-zones`, `validate-zone`, the credential and zone actions, for a module's own credentials and zones (see [Delegates](#delegates-modules-that-add-zones)) |
| Consumer | `list-zones`, `has-zone`, `get-records`, `append-records`, `set-records`, `delete-records`, `apply-changes`, `list-owners`, `check-propagation`, `list-providers` |
| Snapshots (admin) | `list-snapshots`, `get-snapshot`, `create-snapshot`, `delete-snapshot`, `diff-snapshot` |
| Zone files (admin) | `export-zone`, `import-zone` (plans only) |
| Record owners | `list-owners`: which modules wrote which record (modules too, limited to what they may read); `release-records` (admin): keep records of removed modules |
| Propagation | `check-propagation`: what each authoritative name server serves for a name and type (modules too, for what they may read) |
| Reverse DNS (admin) | `audit-ptr`: the PTR records of a managed reverse zone against the A and AAAA records of every managed zone, with fixes to apply; writes nothing |
| Zone health | `get-zone-health`, `watch-records`, `unwatch-records` (modules too, for what they may read); see [Zone health checks](#zone-health-checks) |
| UI convention | `configure-module` (snapshot retention, delegates, health checks, automatic PTR records), `get-configuration` |

`has-zone` takes a zone or a host name (`mail.example.com`) and returns the longest managed
zone containing it. `validate-zone` checks a saved zone, a zone with a saved credential, or a
zone with inline provider fields, so a wizard can validate before saving anything.
`validate-zone` is read-only unless `write_test` is set.

`apply-changes` (role `dnswriter`; for a module, the policy must cover both lists) takes `zone`, `remove` and `add` record lists and an
optional `dry_run`, and applies them as one planned change: the CNAME and target checks run on the
zone as it will be afterwards, so an A record can be turned into a CNAME in one step. Every record
in `remove` must still be in the zone (name, type and value; TTL too when given), otherwise nothing
is changed and the error is `stale`. It works with every provider; on PowerDNS the change is sent
in one request that PowerDNS applies entirely or not at all (`atomic_changes` in `validate-zone`'s
capabilities), elsewhere as delete, check, append, with the removed records put back if the append
fails.

**Zone snapshots.** Before every write through dnshelper (`append-records`, `set-records`,
`delete-records`, `apply-changes`, by any caller), the helper reports the zone as it read it under
the zone lock, and dnshelper keeps it as a snapshot in `state/snapshots/<zone>/`, with the change
that followed (caller, action, records added and removed, or "failed"). A snapshot is kept even when
the write failed. If the zone did not change since the latest snapshot, the change is added to that
one instead. `create-snapshot` takes one by hand, with an optional label. `diff-snapshot` reports
what `apply-changes` would need to make the zone equal to a snapshot (SOA and apex NS left out),
and for each record which callers changed it since; the Records page uses that to revert all or
part of it. Retention (`configure-module`: `snapshot_max_count`, default 50 per zone, and
`snapshot_max_age_days`, default 90) is applied after each new snapshot; the latest snapshot of a
managed zone is always kept. `remove-zone` deletes the zone's snapshots. A zone that
`sync-powerdns` removes keeps them, in case it is adopted again, and they age out on later syncs.
Snapshot actions refuse module callers.

## Using dnshelper from another module

**1. Get the role.** In the consumer's `build-images.sh`:

```bash
--label="org.nethserver.authorizations=dnshelper@cluster:dnswriter"
```

`dnsreader` allows `get-records`, `list-zones`, `has-zone`, `list-owners`, `check-propagation` and
`list-providers`; `dnswriter` adds `append-records`, `set-records`, `delete-records` and
`apply-changes`. (Releases up to 0.6.1 give `dnsreader` only the first three and `dnswriter` no
`apply-changes`; releases up to 0.7.0 have no `list-providers` in either role.) `list-providers`
returns the DNS hosts dnshelper supports and the credential fields each one takes: a description,
the same for every caller, with nothing from the administrator's credentials or zones. `@cluster` means the default dnshelper instance of the
cluster (`@node` and `@any` work too). The grant also reaches consumers installed *before*
dnshelper: ns8-core stores each module's authorizations and re-applies them after every
`add-module` (`cluster.grants.refresh_permissions`).

`@cluster` depends on the cluster's default instance (`cluster/default_instance/dnshelper`), and
ns8-core does not choose a new one when the default instance is removed: `remove-module` deletes the
key and `add-module` only sets it when it is missing. After an administrator installs a second
dnshelper and removes the first, a `@cluster` consumer is granted nothing and its calls are refused
by the api-server. `dnshelper@any` avoids that, but grants the role on every dnshelper instance. The
user guide describes how an administrator restores the default
([A module stopped changing records…](docs/USER-GUIDE.md#a-module-stopped-changing-records-after-a-dnshelper-instance-was-removed)).

**2. Check that dnshelper is there and covers the name.** The role is granted on the cluster's
*default* dnshelper instance (the first one installed, `cluster/default_instance/dnshelper`), so
that is the one to call if a cluster ever has more than one.

```python
rdb = agent.redis_connect(use_replica=True)
if not agent.list_service_providers(rdb, 'dnshelper'):   # module absent
    ...
r = agent.tasks.run(agent_id='module/dnshelper1', action='has-zone', data={'name': 'mail.example.com'})
r['output']   # {"managed": true, "zone": "example.com", "allowed": true}
```

**3. Change records.** `data=` verified against ns8-core `agent/tasks/run.py`.

```python
r = agent.tasks.run(agent_id='module/dnshelper1', action='append-records', data={
    'zone': 'example.com',
    'records': [{'name': 'mail._domainkey', 'type': 'TXT', 'data': 'v=DKIM1; k=rsa; p=...'}]})
agent.assert_exp(r['exit_code'] == 0)
```

User-fixable problems (conflict, forbidden, `not_permitted`, bad credentials, unknown zone) are
reported as NS8 `validation-failed` with an `error` code and a `message`; provider outages and
timeouts fail the step with a journal message.

### The consumer actions in detail

A record is `{"name", "type", "ttl", "data"}`. `name` is relative to the zone (`@` for the apex);
`ttl` is optional (0 or omitted means "unspecified": kept when merging, and the provider's default
otherwise; providers with a minimum raise a shorter TTL). `data` is the value in libdns text form:
TXT is one plain, unquoted string of any length, MX is `"priority target"` and SRV is
`"priority weight port target"`. The exact schemas are `imageroot/actions/<action>/validate-*.json`.

| Action | Input | Output |
|---|---|---|
| `has-zone` | `name`: a zone or a host name; optional `records`: `[{"name", "type"}]` with full host names | `{"managed", "zone", "allowed", "delegated", "access", "full"}`; `zone` is the longest managed zone containing the name, `allowed` is whether the caller has any rule for it, `access` and `full` say how much it may do there (see below), `delegated` whether it is the caller's own (see [Delegates](#delegates-modules-that-add-zones)). With `records`, also `"records": [{"name", "type", "read", "write"}]`, in the same order: whether the caller may read each record and change it (see below) |
| `list-zones` | none | `{"zones": [{"zone", "credential", "provider", "delegated", "access", "full"}]}`, only the zones the caller has a rule for, or that are its own as a delegate |
| `get-records` | `zone`; optional `name`, `type` filters | `{"records": [...]}`, only records the caller's rules cover |
| `append-records` | `zone`, `records`, optional `dry_run` | `{"dry_run", "changes": {"add", "remove"}, "records"}`; adds records, never removes; adding one that already exists is not an error |
| `set-records` | `zone`, `records`, optional `dry_run`, `mode`, `replace_prefixes` | as above; see below |
| `delete-records` | `zone`, `records` (only `name` required), optional `dry_run` | as above; removes the records that match |
| `apply-changes` | `zone`, `remove`, `add`, optional `dry_run`, `label` | as above; removes exact records and adds others as one planned change, refused as a whole with `stale` if a record to remove is no longer there (see [Actions](#actions)) |
| `list-owners` | `zone` | `{"zone", "owners": [{"name", "type", "data", "callers", "removed", "time"}]}`: the records modules wrote, only those the caller may read |
| `check-propagation` | `zone`, `name`, `type` | what each authoritative name server answers, compared with the DNS host; the caller needs a rule that lets it read that name and type |

- In a zone where the administrator turned on automatic PTR records (`auto_ptr`), a write that
  changes A or AAAA records also updates the PTR records in the managed reverse zones, and its
  output gains `ptr`: `{"changed": [{"zone", "add", "remove"}], "skipped": [{"zone", "name",
  "address", "host", "reason", "ptr"}], "errors": [{"zone", "error"}]}`. The caller needs no rule
  for the reverse zone. A PTR is added only where there is none and removed only when it points to
  the host that lost the address; one pointing to another host is skipped. The write itself
  stands whatever `ptr` says.
- `set-records` defaults to `"mode": "merge"`: it keeps the other members of an RRset, so setting an
  SPF record does not delete site-verification TXT records. `replace_prefixes` (for example
  `["v=spf1"]`) names existing values to replace. `"mode": "rrset"` makes the input the only
  members of each `(name, type)` set. Use merge to rotate a DKIM key: the old value is replaced,
  the rest kept.
- `delete-records` matches exactly on name, type, value and TTL, where a `type`, `ttl` or `data` you
  leave out matches anything. Leaving the type out therefore needs an access rule with type `*`.
  A provider that raised a TTL on write stores a different one, so leave the TTL out.
- `dry_run` returns `changes` and writes nothing, for a preview or a permission check.
- `on_behalf_of` (optional on the four write actions): whom the caller acts for, such as an API
  module's tenant (`^[A-Za-z0-9_.@:-]{1,64}$`). It goes in the audit line and the zone's change
  history ("module/dnsapi1 for t1a2b3c4d") and is never used to decide anything. A write that
  carries it records no owner for the records it adds, as an administrator's write does: they
  are the tenant's records, not ones the module needs, so removing the module does not flag them.
- A change is refused as a whole, before any provider call, if the access rules do not cover every
  record. dnshelper also refuses results that would be invalid (a CNAME at the apex or beside other
  records, an SRV or MX target that is a CNAME) and never changes apex NS or SOA records.
- Errors a caller can act on come back as NS8 validation failures whose `error` is one of
  `not_permitted`, `zone_not_found`, `conflict`, `forbidden`, `auth_failed`, `unsupported`,
  `invalid_request` or `unknown_provider`. Timeouts and provider outages fail the step instead.
- Speed: every call reads the zone first. Most providers answer in a second or two, Hetzner takes 8
  to 15 seconds per API call, and the helper gives up after 120 seconds. Do not call in a tight loop.
- Which record types work, and which values a provider refuses (for example `"` and `\` in TXT on
  some), depends on the DNS host: see [Providers](#providers).
- A working consumer is `tests/integration/consumer/`: its `call-dnshelper` action finds dnshelper
  the way step 2 does and reports what came back. `tests/integration/test_node.py` shows the calls
  and their results on a real node.

### What a module may touch: the policy table

Roles are module-wide, so they only decide which actions a module can call. Which zones, record
names and types it may change is the policy table (`get-policy`, `set-policy`, stored in
`state/policy.json`). It is **default deny** for modules: until an administrator adds a rule, a
module with the role can call the actions but is refused everything.

```json
{"rules": [
  {"caller": "module/mail1", "zones": ["example.com", "example.org"], "access": "write",
   "names": ["@", "*._domainkey"], "types": ["TXT", "MX"]},
  {"caller": "module/traefik*", "zones": ["*"], "access": "write",
   "names": ["_acme-challenge", "_acme-challenge.*"], "types": ["TXT"]}
]}
```

- `caller` is `module/<id>`, with `*` and `?` wildcards. `zones` is a list of managed zones, or `["*"]` for all of them. Rules saved with a single `zone` (the earlier format, still accepted by `set-policy`) are read as a list of one, and `get-policy` always returns `zones`.
- `access` is `read` or `write` (write implies read). Names are relative to the zone and matched
  with glob patterns; `names` and `types` default to `*`.
- A request with any record the rules do not cover is refused as a whole, before the provider is
  contacted. A delete without a `type` needs a rule with type `*`.
- `get-records` returns only the records a rule covers; `list-zones` only zones with a rule;
  `has-zone` says `allowed`.
- `list-zones` and `has-zone` also say how much: `access` is `write` when some write rule covers
  the zone (whatever names and types it allows), `read` when only read rules do, `none` otherwise;
  `full` is true when one write rule allows every name and type there (names `*`, types `*`), as
  the Access page's "API module" preset does. For administrators they are always `write` and
  true. Releases up to 0.6.1 do not return them.
- A record the rules do not let the caller read is simply absent from `get-records`, which looks
  the same as a record that does not exist. To tell them apart, pass the records to `has-zone`
  as `records`: each comes back with `read` and `write`, decided from the rules alone without
  contacting the provider. A consumer can then say which rule is missing instead of reporting the
  record as missing. Releases up to 0.4.4 refuse the `records` field (their schema does not allow
  it), so fall back to `allowed` when the call is refused.
- Administrators (any caller that is not `module/...`, seen as `AGENT_TASK_USER`) are not
  restricted by the policy.

### Delegates: modules that add zones

A module such as [ns8-dnsapi](https://github.com/danb35/ns8-dnsapi) may need to add zones itself:
a hosting portal adds a customer's domain with the customer's DNS host and credentials. That is
off by default, and takes two steps, as the policy table does for records:

- **The role** `dnszoneadmin`: `dnswriter` plus `list-provider-zones`, `validate-zone`,
  `add-credential`, `update-credential`, `remove-credential`, `add-zone`, `update-zone` and
  `remove-zone`. The module asks for it with `dnshelper@any:dnszoneadmin`.
- **The setting** `delegates` (`configure-module`, Settings page): the module ids allowed to use
  it, for example `["dnsapi1"]`. Empty by default. A module with the role that is not listed is
  refused every one of those actions with `not_permitted`.

What a delegate may do:

- `add-credential` marks the credential `"delegated_to": "module/<id>"` (the caller; it cannot
  be given in the input). A zone is delegated when its credential is.
- It may update or remove only its own credentials, add zones only with its own credentials, and
  update or remove only its own zones. Anything else is `not_permitted`, the administrator's
  zones and credentials and other delegates' included.
- It may not add a zone inside, or around, a zone that is not its own (`zone_overlaps`): names
  there would be written with the wrong credential. A zone already managed is
  `zone_already_configured`.
- `validate-zone` works with inline `provider` and `fields` (nothing stored), with one of its
  own credentials, or on one of its own zones; `list-provider-zones` with inline fields or one
  of its own credentials.
- Its own zones need no policy rule: it reads and writes every record there, as under a rule with
  names `*` and types `*`. `list-zones` and `has-zone` report them with `delegated: true`,
  `access: "write"` and `full: true`. The safety rails apply (no SOA, no apex NS, CNAME checks).
- Taken out of `delegates`, the module loses all of that, its own zones included, until it is
  listed again. The zones and credentials stay.

What the administrator may do with delegated objects (`get-configuration` returns `delegated_to`
for each credential and zone, and the Zones page tags them):

- validate and remove them;
- not edit them in place, nor give a delegated credential another zone: `update-credential`,
  `update-zone` and `add-zone` refuse with `delegated`;
- take one over with `take-over-credential` (`{"id"}`, administrators only): the marker is
  cleared on the credential, so on every zone that uses it, and the delegate keeps access only
  where a policy rule gives it some. The output is `{"id", "delegated_to", "zones"}`.

When a delegate is removed (`module-removed`), its credentials and zones become the
administrator's: the marker is cleared, nothing is deleted, and an audit line names what it left.
A restored delegate has a new id, so its old objects are no longer its own: a restore of
dnshelper warns about credentials delegated to a module that does not exist, and the
administrator takes them over.

Credential fields reach dnshelper in the task input, as they do from the UI: a delegate must not
store or log them. `get-configuration` shows secrets only as "set", as for every credential.

### Audit log and events

Every change, and every call by another module, writes one line to the module's journal, for
example `dnshelper audit: caller="module/mail1" action="append-records" result="ok"
zone="example.com" add=["mail._domainkey TXT v=DKIM1..."] remove=[]`. Refusals are logged with
`result="rejected"` and the error code. Credentials and provider messages never appear.

Adding, changing or removing a zone, or taking a credential over, publishes `service-dnshelper-changed` on
`module/<id>/event/`, with `{"key", "module_id", "module_uuid"}` as payload. The service key is
`module/<id>/srv/api/dnshelper`.

### Zone health checks

The administrator turns scheduled checks on per zone (Zones page; `configure-module` with
`health.zones`). Every `health.interval` minutes (default 10) dnshelper asks, from the node:

- `delegation`: walking down from the root servers, does the parent zone delegate the zone, and to
  the same name servers the zone lists?
- `servers`: does each delegated name server answer for the zone?
- `serial`: do they serve the same SOA serial?
- `dnssec`: does a DS record at the parent match one of the zone's keys? (An unsigned zone is ok.)
- the records modules asked to watch.

It never calls the DNS host's API. Each check is `ok`, `warning`, `failed` or `unknown`, and a
status changes only after `health.threshold` checks in a row agree (default 3), so one lost answer
does not move it. When the node itself cannot reach DNS, nothing changes and `node_dns` says
`unreachable`. Treat `unknown` as "no information", never as failed.

For a module (roles `dnsreader` and `dnswriter`, limited by the policy table like the other read
actions):

- `has-zone` and `list-zones` give `health`: the zone's status, or `null` when it is not checked.
- `get-zone-health` (optional `zone`) gives every check with its `status`, `last_result`,
  `checked`, `changed`, `message` and `details`, and the records the module watches. The
  consumer decides what is fatal: a mail module may stop on `delegation`, `servers`, `dnssec` or
  its MX, and ignore a lagging `serial`.
- `watch-records` / `unwatch-records`: `{zone, records: [{name, type, data?}]}`, names relative to
  the zone. Without `data` the servers must agree on a non-empty answer; with it they must serve
  that value. A module may watch what its rules let it read. Watching does not turn checks on: the
  answer's `enabled` says whether they run for the zone. A removed module's watches are dropped.
- When a zone's status changes, dnshelper publishes `dnshelper-zone-health-changed` on
  `module/<id>/event/` with `{"zone", "status", "previous"}`.

`state/watches` is backed up; the results (`state/health.json`) are not, so after a restore every
zone is `unknown` until enough checks agree. Design: DESIGN.md, "Zone health checks".

## Credentials

Credentials are separate objects; a zone references one. They are never stored in
`state/environment` or Redis. They live in `state/credentials/<id>.json` (directory 0700, files
0600, written atomically) and reach the helper on stdin only. `get-configuration` reports only
which secret fields are set; on update an empty secret field means "keep". Use zone-scoped,
least-privilege tokens.

A provider that limits logins (Core-Networks) makes the helper keep the short-lived session token it
receives in `state/cache` (directory 0700, files 0600), so that each call does not log in again. The
token is derived from the credential, is not part of the backup, and expires within the hour.

## Backup and restore

**What is backed up** (`imageroot/etc/state-include.conf`): `state/zones.json`,
`state/policy.json`, `state/credentials/`, `state/settings.json`, the zone snapshots in
`state/snapshots/` and the record owner index in `state/owners/`. Lock files are not. The core adds
`state/environment` itself; dnshelper keeps nothing in it.

**Decision: credentials are included.** Without them a restored module cannot manage any zone,
and the operator would have to re-enter every token. The cost is that provider tokens sit in the
backup. They are protected by the backup destination's encryption (NS8 backups are Restic
repositories encrypted with the destination's key), which is the same protection the rest of the
module state gets; encrypting them again with a key stored next to them would add nothing. The
mitigation is the token itself: create zone-scoped, least-privilege tokens, and rotate them if a
backup destination is ever exposed.

**Backup.** `module-backup` runs `bin/module-dump-state` first. There is nothing to dump (all
state is in atomically written plain files), so it only makes sure every listed path exists: a
module that has not been configured yet still backs up cleanly, whatever the Restic version does
with a missing path. `create-module/10init_state` creates the same empty state at install.

**Restore.** The core `10restore` step puts the files back into the state directory (Restic
keeps their modes) and `restore-module/50check_state` then:

- fails the restore if `zones.json`, `policy.json` or a credential file is missing, is not valid
  JSON, or has the wrong structure (the message names the file, never its contents);
- enforces the modes again (files 0600, `credentials/` 0700) and removes leftover `.tmp` files;
- warns (journal, `<4>` level) about a zone whose credential is missing, a provider this version
  no longer supports, an invalid policy rule, and policy rules for a `module/<id>` that does not
  exist in this cluster;
- logs a one-line summary and publishes `service-dnshelper-changed`.

Restoring under a different module id works: `create-module` runs first for the new instance and
creates its roles and service key. Policy callers such as `module/mail1` are matched by id, so
after restoring into a cluster where the consumer has another id, fix the policy with
`set-policy`; the restore warns about exactly this.

**Clone and move.** The core copies the whole state directory, credentials included, from the
source instance. `clone-module/50check_state` then runs the same checks as a restore. A clone
manages the same zones as its source: each instance only serializes its own changes, so remove
one of them, or the zone from one of them, rather than let both change a zone.

**Zones adopted from ns8-powerdns** are reconciled after a restore or clone
(`restore-module/60sync_powerdns`, `clone-module/60sync_powerdns`): the managed credential and its
`managed_by` marker are restored with the other credentials, then brought in line with the primary
the cluster has now (another module id, other zones, or none).

**One instance per node.** The image sets `org.nethserver.max-per-node=1`, because two instances on
a node would not share a lock for the zones they both manage, and modules use the cluster's default
instance anyway. The core then refuses a second instance on a node for an install (Software center
or `add-module`), a clone, a move or a restore; that complete set of checks is why core 3.23.0 is
required. Another node is still allowed, and so are updates. For a test, `add-module --force`
skips the check.

## Zones adopted from ns8-powerdns

[ns8-powerdns](https://github.com/danb35/ns8-powerdns) is an authoritative DNS module for NS8.
When its primary is installed in the cluster, dnshelper finds it and manages its zones with no input
from the administrator: the API key is never shown or typed. Design: DESIGN.md, "Adopting
ns8-powerdns zones", and powerdns DESIGN §8.

- The image declares `org.nethserver.authorizations=powerdns@any:dnsprovider`, which lets dnshelper
  call the primary's `get-provider-config` (API URL, key, server id and zone list). dnshelper sends
  a public key made for that call, so powerdns returns the answer encrypted and NS8's task records
  in Redis hold no API key in clear. A powerdns from before sealing answers in clear: it still
  works, with a warning in the log to update it.
- One reconcile, `sync-powerdns`, runs on the primary's `powerdns-zones-changed` and
  `powerdns-provider-changed` events, when the primary is removed (`module-removed`), at install,
  update, restore and clone, and from the **Sync with PowerDNS** button on the Zones page.
- It keeps a credential named after the module (`powerdns1`) and marked
  `managed_by: module/powerdns1`, adds the primary's zones that are not configured here, and removes
  adopted zones the primary no longer lists. If the primary is gone, its credential and zones are
  removed. A zone you configured by hand is left alone (reported as skipped).
- Adopted zones and their credential are read-only: the UI labels them "Adopted from powerdns1" and
  the admin actions refuse to change or remove them (`managed_credential`, `managed_zone`). Records
  are changed through dnshelper as in any zone, and powerdns refuses its own record changes while
  dnshelper manages a zone (it asks `has-zone`).
- The policy table is not touched: an adopted zone is closed to other modules until you add rules.
  Removing an adopted zone keeps its records on the server and its policy rules (they apply again
  if the zone comes back).
- If more than one module registers the `powerdns-api` key, nothing is adopted or removed and an
  error naming them is logged.
- The Records page opens a given zone with `/apps/dnshelper1?page=records&zone=example.com`; the
  powerdns Records page links there.

## Providers

Supported providers today: Cloudflare, ClouDNS, Core-Networks (core-networks.de, new in 0.2.0), deSEC, DigitalOcean, Gandi LiveDNS, GoDaddy, Google Cloud DNS, Hetzner (Cloud DNS API), IONOS, Linode (Akamai), name.com, OVHcloud, Porkbun,
Mijn Host, PowerDNS (HTTP API), RFC 2136, Amazon Route 53, Vercel and Vultr. Cloudflare, ClouDNS, Core-Networks, deSEC, DigitalOcean, Gandi, GoDaddy, Google Cloud DNS, Hetzner, IONOS, Linode, name.com, OVHcloud, Porkbun, Route 53, Vercel and Vultr have been tested against
real zones, PowerDNS 4.9 and 5.0 in Docker (see [helper/testdata/powerdns](helper/testdata/powerdns/README.md)), RFC 2136 against a local BIND (see [helper/testdata/bind](helper/testdata/bind/README.md)) and Technitium DNS Server 15.5 in Docker (see [helper/testdata/technitium](helper/testdata/technitium/README.md)).

| Provider | Credentials | Record types | Zones listed in the wizard |
|---|---|---|---|
| Cloudflare | API token with Zone:DNS:Edit, and a Zone:Read token if the first is scoped to one zone | A, AAAA, CAA, CNAME, MX, NS, SRV, TXT | Yes |
| ClouDNS | API user ID, or the ID or name of an API sub-user (preferred: one limited to the zones dnshelper manages), and its password | A, AAAA, CAA, CNAME, MX, NS, PTR, SRV, TXT | Yes |
| Core-Networks ([core-networks.de](https://www.core-networks.de/)) | Login and password of an API account (made under API user accounts in the Core-Networks web interface; not the login of the web interface) | A, AAAA, CAA, CNAME, MX, NS, SRV, TXT | Yes (master zones) |
| deSEC | API token (no permission to create or delete domains needed) | A, AAAA, CAA, CNAME, MX, NS, SRV, TXT | Yes |
| DigitalOcean | Personal access token with custom scopes: `domain` create, read, update and delete | A, AAAA, CNAME, MX, NS, SRV, TXT | Yes |
| Gandi LiveDNS | Personal access token from the Gandi Admin application with "Manage domain name technical configurations" | A, AAAA, CAA, CNAME, MX, NS, SRV, TXT | Yes |
| GoDaddy | Personal access token (PAT) from developer.godaddy.com with the domain and DNS scopes. The older **classic** API key and secret still work but GoDaddy is deprecating them; give one or the other | A, AAAA, CNAME, MX, NS, SRV, TXT | Yes; type the zone if the credential may not list domains |
| Google Cloud DNS | JSON key of a service account with the DNS Administrator role (paste the whole file); the project ID if not the key's own | A, AAAA, CAA, CNAME, HTTPS, MX, NS, SRV, SVCB, TXT | Yes (public managed zones) |
| Hetzner | Hetzner Cloud API token with read and write, from the project that holds the zone | A, AAAA, CNAME, MX, NS, SRV, TXT | Yes |
| IONOS | API key prefix and secret (developer.hosting.ionos.com/keys) | A, AAAA, CAA, CNAME, MX, NS, SRV, TXT | Yes |
| Linode (Akamai) | Personal access token with Domains: Read/Write | A, AAAA, CAA, CNAME, MX, NS, SRV, TXT | Yes (master zones) |
| Mijn Host | Personal access token from the Mijn Host control panel, or an existing API key | A, AAAA, ALIAS, CAA, CNAME, DS, HTTPS, MX, NS, SRV, SSHFP, SVCB, TLSA, TXT | Yes (account domains) |
| name.com | User name and a production API token (Settings > Security > API Tokens; accounts with two-step authentication must switch API access on) | A, AAAA, CNAME, MX, NS, SRV, TXT | Yes |
| OVHcloud | Client ID and secret of a service account (OAuth2) with an IAM policy for the zones, or the older application key, application secret and consumer key; the endpoint (`ovh-eu`, `ovh-ca` or `ovh-us`) | A, AAAA, CAA, CNAME, MX, NS, SRV, TXT | Yes |
| Porkbun | API key and secret API key | A, AAAA, CAA, CNAME, MX, NS, SRV, TXT | Yes |
| Route 53 | Access key ID and secret access key of an IAM user (policy below) | A, AAAA, CAA, CNAME, MX, NS, SRV, TXT | Yes (public hosted zones) |
| Vercel | Access token scoped to the team (or personal account) that holds the domains; the team's ID or slug only if the token reaches more than one team | A, AAAA, CAA, CNAME, HTTPS, MX, NS, SRV, TXT | Yes |
| Vultr | API key of a service user with the Manage DNS policy (the account's own key works too, but reaches the whole account); the node's address must be in the key's access control list | A, AAAA, CAA, CNAME, MX, NS, SRV, TXT | Yes |
| PowerDNS | API URL of the Authoritative server, its API key and server id (usually `localhost`) | A, AAAA, CAA, CNAME, HTTPS, MX, NS, PTR, SRV, SVCB, TXT | Yes (native and primary zones) |
| RFC 2136 | Server address, TSIG key name, algorithm and key | A, AAAA, CAA, CNAME, HTTPS, MX, NS, SRV, SVCB, TXT | No: type the zone |

The record types are those the provider package is tested or documented to handle; the wizard
shows what dnshelper can do for a zone once its credentials are checked. Prefer tokens limited to
the zones you need.

What to know about each provider:

- **Mijn Host**: Create a personal access token in the [control panel](https://mijn.host/cp/account/api/)
  with the `domains:write` scope; an existing API key works too, but API keys are deprecated. If the credential
  uses an IP allowlist, include the NethServer node's public address.
  The provider replaces the entire zone record list on every write: changes made concurrently
  outside dnshelper can be lost. An unspecified TTL becomes 3600 seconds. Writes are refused
  when the requested TTL exceeds 86400 seconds or an existing record has a TTL that the
  provider would change. The integration uses `github.com/libdns/mijnhost` v1.3.1.
- **Cloudflare**: HTTPS and SVCB records are not supported. TXT values containing `"` or `\` are
  refused. The provider package (`github.com/libdns/cloudflare` v0.2.2) has a bug creating an SRV
  or HTTPS record with a legitimately zero priority or weight (an SRV priority/weight of 0 is the
  common case), or an MX record with preference 0: it silently drops that field from the request
  instead of sending an explicit 0, and Cloudflare then rejects the record as missing a required
  field. Patched locally with a
  vendored copy of the package (`helper/internal/vendored/cloudflare`) until this is fixed
  upstream; see [issue #19](https://github.com/danb35/ns8-dnshelper/issues/19).
  Cloudflare's API stores an "Auto" TTL as 1, which its name servers serve as 300 seconds; the
  package read it as a 1-second TTL. The vendored copy reads it as 300, so the Records page,
  exports and snapshots show 300, and writes a TTL of 300 back as Auto (proxied records are always
  Auto at Cloudflare). A record set to 300 in Cloudflare's dashboard becomes Auto when dnshelper
  rewrites it; both are served as 300. Snapshots taken before this change hold TTL 1 for those
  records; dnshelper reads that as 300 too, so their diffs, reverts and zone-file exports are
  unaffected (the snapshot files are not rewritten).
- **Core-Networks**: TTLs under 60 seconds are raised to 60, and a record without a TTL gets 1800.
  The service limits how often one can log in, so dnshelper keeps the session token (valid for an
  hour) between calls; see [Credentials](#credentials). Every change is committed to the name
  servers at once. TXT values, including ones with `"` or `\`, are stored as written.
- **deSEC**: create a token under **Token Management** (desec.io/tokens); it needs neither
  **Can create domains** nor **Can delete domains**. Leave **Maximum unused period** empty (or long):
  dnshelper only uses the token when a record changes, so a short one lets the token expire
  between changes; a **Maximum age** means replacing the token before then. If you limit the
  token to some subnets (advanced settings), include the
  NethServer node's public address, and if you give it RRset policies, they must allow the names
  dnshelper writes. Each domain has its own minimum TTL, shown in its settings at deSEC: shorter TTLs
  are raised to it, and a record without a TTL gets 3600; the maximum is 86400. deSEC keeps one TTL per
  name and type. It limits changes to 15 a minute and 100 an hour per domain: dnshelper makes each
  change one request, waits up to 90 seconds when the limit is reached, and otherwise reports how
  long to wait. TXT values, including ones with `"` or `\`, are stored as written. dnshelper talks
  to the API itself rather than through `github.com/libdns/desec` (see below).
- **ClouDNS**: API users and sub-users are made under **API & Resellers** in the ClouDNS control
  panel; not every ClouDNS plan includes API access. An API user (`auth_id`) reaches every zone
  of the account; prefer a **sub-user** given only the zones dnshelper manages, and give its ID
  (`sub_auth_id`) or its name (`sub_auth_user`). Give exactly one of the three. If the user or
  sub-user has an allowed IP address, it must be the NethServer node's public address. ClouDNS
  accepts only certain TTLs (60, 300, 900, 1800, 3600, 21600, 43200, 86400 and longer), and a TTL
  in between is rounded up to the next one. TXT values containing `"` or `\` are refused: ClouDNS
  drops the quote, and its name servers drop the backslash. Tested live with an API user; a
  sub-user was not tested.
- **DigitalOcean**: a token cannot be limited to some domains; it can change every domain of the
  account (or team), so keep zones you do not want dnshelper to reach elsewhere. TTLs under 30
  seconds are raised to 30, and a record without a TTL gets the zone's default (1800). TXT values
  containing `\` are refused by DigitalOcean, as are A and AAAA names containing `_`. CAA records
  are not supported yet. dnshelper talks to the API itself rather than through
  `github.com/libdns/digitalocean`, which cannot write MX or SRV records correctly (see below).
- **Gandi LiveDNS**: create a personal access token in the Gandi Admin application, for the
  organization that holds the domains, with the permission **Manage domain name technical
  configurations** (Gandi then also ticks **See and renew domain names**); it can be limited to
  some domains. Gandi tokens expire, so
  renew or replace the token before its end date and update the credential. TTLs under 300
  seconds are raised to 300, and a record without a TTL gets 10800. Gandi keeps one TTL per name
  and type, so adding a record with a TTL changes it for the records already there with the same
  name and type. TXT values, including ones with `"` or `\`, are stored as written. dnshelper
  talks to the API itself rather than through `github.com/libdns/gandi` (see below).
- **GoDaddy**: TTLs under 600 seconds are raised to 600. The API allows about 60 requests a minute
  and dnshelper waits and retries when it is exceeded. A credential that is not allowed to list
  domains needs the zone name typed in.
- **Google Cloud DNS**: in the Google Cloud project that holds the zones, create a service account
  with the **DNS Administrator** role and add a JSON key to it (Keys > Add key > Create new key >
  JSON); paste the whole file into the credential. The role covers every zone of the project, so
  keep other zones in another project if that matters. Only public managed zones are used, and
  record sets with a routing policy are left alone. Each change is one Cloud DNS change, applied
  entirely or not at all; dnshelper waits until Google reports it done. A record without a TTL
  gets 300. TXT values, including ones with `"`, `\` or non-ASCII text, are stored as written.
  dnshelper talks to the API itself rather than through `github.com/libdns/googleclouddns` (see
  below).
- **Hetzner**: uses the Cloud DNS API (zones in the Hetzner Console), not the retired DNS Console
  API. Each API action takes 8 to 15 seconds. A TXT value beginning or ending with `"` is refused.
- **IONOS**: create a key at developer.hosting.ionos.com/keys and copy both parts, the prefix and
  the secret. The key reaches every zone of the IONOS account. A domain registered elsewhere can be
  hosted with IONOS's DNS Standard package (set up the external domain with IONOS name servers);
  its zone then appears in the API like the others. TTLs under 60 seconds are raised to 60, and a
  record without a TTL gets 3600. IONOS checks SPF syntax: a TXT value starting with `v=spf1` that
  is not valid SPF is refused ("Record is invalid"). TXT values, including ones with `"`, `\` or
  non-ASCII text, are stored as written. Disabled records are left alone. dnshelper talks to the
  API itself rather than through `github.com/libdns/ionos` (see below).
- **Linode (Akamai)**: a token reaches every domain of the account, unless it is made by a
  restricted user granted only some domains. TTLs are rounded up to the next value Linode allows
  (30, 120, 300, 3600, 7200, ...), and a record without a TTL gets the zone's default. SRV records
  can only sit directly under the zone (`_service._protocol`), not under a subdomain; CAA records
  cannot have flags. Changes can take several minutes to reach Linode's name servers. dnshelper
  talks to the API itself rather than through `github.com/libdns/linode` (see below).
- **name.com**: TTLs under 300 seconds are raised to 300. TXT values containing `"` or `\` are
  refused. The provider package (`github.com/libdns/namedotcom` v0.9.0) has the same class of bug
  as Cloudflare's, above, for a zero SRV/MX priority: name.com rejects such a record with
  "Priority is required" (confirmed against the live API). Patched locally the same way
  (`helper/internal/vendored/namedotcom`); see [issue #19](https://github.com/danb35/ns8-dnshelper/issues/19).
- **OVHcloud**: preferably a service account, which OVHcloud's IAM can limit to some zones. Make
  one in the Control Panel or through the API (`POST /me/api/oauth2/client` with
  `"flow": "CLIENT_CREDENTIALS"`, see [OVHcloud's guide](https://help.ovhcloud.com/csm/en-manage-service-account?id=kb_article_view&sysparm_article=KB0059343)),
  keep its client ID (`EU.…`) and secret, then give it an IAM policy on the DNS zones it should
  change, allowing the zone's record actions (read, create, delete) and zone refresh. The older application key also works:
  make one at `https://eu.api.ovh.com/createToken/` (or `ca.`) with the rights `GET /domain/zone`
  and `GET`, `POST` and `DELETE` on `/domain/zone/example.com/*`; that login was not tested live.
  Changes are published by refreshing the zone after each change. TTLs under 60 seconds are raised
  to 60, and a record without a TTL gets the zone's default. Records made in OVHcloud's web
  interface with its SPF, DKIM or DMARC types are served as TXT and read as TXT. OVHcloud refuses
  an underscore in an MX record's name. The API lists record IDs only, so reading a zone reads each
  record on its own (eight at a time): a zone of a few hundred records takes a while. dnshelper
  talks to the API itself rather than through `github.com/libdns/ovh` (see below).
- **Porkbun**: create an API key at porkbun.com/account/api, and switch on API access either for
  all domains at once (the account-wide switch) or for each domain dnshelper should manage (in the
  domain's settings). The key reaches every domain that has API access. With the account-wide
  switch on, a domain's own switch is ignored (the domain list then still reports `apiAccess: 0`). TTLs under 60 seconds are raised to 60, and a record without a TTL gets 600.
  TXT values containing `\` are refused: Porkbun's name servers drop the backslash although the API
  keeps it. dnshelper talks to the API itself rather than through `github.com/libdns/porkbun`
  (see below).
- **Route 53**: use an IAM user with an access key and only this policy, with the hosted zone
  IDs filled in. The record permissions can be limited to the zones; the two list permissions
  cannot (they only reveal zone names and IDs). `ListHostedZones` is only needed for the zone list
  in the wizard, and `GetChange` is not used today. Private hosted zones are not listed.
  ```json
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Effect": "Allow",
        "Action": ["route53:ListResourceRecordSets", "route53:ChangeResourceRecordSets"],
        "Resource": ["arn:aws:route53:::hostedzone/ZONEID"]
      },
      {
        "Effect": "Allow",
        "Action": ["route53:ListHostedZonesByName", "route53:ListHostedZones"],
        "Resource": "*"
      }
    ]
  }
  ```
  TXT values, including ones with `"` or `\`, are stored as written.
- **Vercel**: create an access token under Account Settings > Tokens and
  scope it to the team (or personal account) that holds the domains. Vercel tokens cannot be
  limited to DNS or to some domains: the token can change everything in that scope, so prefer a
  team of its own for the domains if that matters. A token scoped to one team reaches that team's
  domains (tested live); give the team's ID (`team_...`, under the team's Settings) or its slug
  only if the token's scope is wider. Records are only served while the domain
  uses Vercel's name servers. TTLs under 60 seconds are raised to 60, and a record without a TTL
  gets 60. TXT values with `"`, `\` or more than 255 bytes are stored as written (tested live).
  Adding a CAA record at a name makes Vercel add its own CAA records there for the certificate
  authorities it uses (`pki.goog`, `sectigo.com`); they go away with the last of yours. Vercel
  allows 50 API requests a minute; dnshelper waits when the limit is reached, so a large change
  can take a few minutes. ALIAS records are shown on the Records page but cannot be added. dnshelper talks to
  the API itself rather than through `github.com/libdns/vercel` (see below).
- **Vultr**: the account's API key (Account > API at my.vultr.com) reaches the whole account, not
  only DNS. Prefer a **service user** of your organization with only the **Manage DNS** policy:
  its API key can list domains and change their records, and is refused account details and
  servers (tested live). Vultr asks for an e-mail address for the user that no other Vultr account
  uses. Every key has its own API access control list of allowed addresses: add the NethServer
  node's public address to it, or Vultr answers "Unauthorized IP address". TTLs under 60 seconds
  are raised to 60, and a record without a TTL gets 300. TXT values containing `"` or `\` are refused:
  Vultr refuses the quote and its name servers drop the backslash. Each API request takes a few
  seconds. dnshelper talks to the API itself rather than through `github.com/libdns/vultr/v2`
  (see below).
- **PowerDNS**: for a PowerDNS Authoritative server (4.x or 5.x; 4.9 and 5.0 tested) with its HTTP
  API switched on (`api=yes`, `api-key=...`, `webserver=yes`, and `webserver-address` and
  `webserver-allow-from` letting the NethServer node in). Give the API URL as
  `https://host:port` (with or without `/api/v1`). The key reaches every zone of the server, and
  over `http://` it crosses the network unencrypted, so prefer `https://` through a reverse proxy
  or a private network. Secondary zones are not listed. dnshelper keeps a record set's disabled
  records and comments when it changes the set, and writes each change as one request, which
  PowerDNS applies entirely or not at all. For secondaries to see changes, the zone's SOA serial
  must go up: zones created through the API have `SOA-EDIT-API` set; for others run
  `pdnsutil set-meta <zone> SOA-EDIT-API DEFAULT`. TXT values, including ones with `"` or `\`,
  are stored as written. dnshelper talks to the API itself rather than through
  `github.com/libdns/powerdns` (see below). For the NS8 PowerDNS module, nothing has to be entered:
  see [Zones adopted from ns8-powerdns](#zones-adopted-from-ns8-powerdns).
- **RFC 2136**: reading a zone needs zone transfer (AXFR) to be allowed for the TSIG key. TXT values
  containing `"` or `\` are refused.
  - **Technitium DNS Server** (tested with 15.5) works through RFC 2136. Create a TSIG key in its
    settings (the TSIG section), then in the zone's options allow **zone transfer** for that key
    and **dynamic updates** with a security policy for that key on the zone and on `*.` the zone
    (every record type). Without the key, both are refused. In API terms:
    `settings/set` with `tsigKeys`, then `zones/options/set` with `zoneTransferTsigKeyNames` and
    `updateSecurityPolicies` (see `helper/testdata/technitium/start.sh`).

A provider that raises a TTL stores a different one from the one asked for, so an exact delete that
states the old TTL will not match: leave the TTL out, or use the value as read back.

**Adding another provider?** Check it for the zero-priority/zero-weight bug described above for
Cloudflare and name.com first -- DESIGN.md's [Adding a provider](DESIGN.md#adding-a-provider)
section has the checklist and a template test.

## The `dnshelper` binary

One JSON request on stdin, one JSON response on stdout, exit status 0 only when `"ok": true`.
Credentials are accepted on stdin only. The contract is in
[helper/internal/contract/contract.go](helper/internal/contract/contract.go).

```bash
echo '{"op":"list-providers"}' | helper/dnshelper
```

Operations: `list-providers`, `capabilities`, `validate`, `list-zones`, `get-records`,
`append-records`, `set-records`, `delete-records`, `apply-changes`, `diff-records`, `export-zone`,
`parse-zone`, and `registrable-domains` (reduces host names to
the registrable domains containing them, with the public suffix list; needs no provider). Records are `{"name","type","ttl","data"}` with names relative
to the zone (`@` for the apex) and TXT data as one plain, unquoted string of any length.

Behaviour worth knowing:

- Every change reads the zone first and refuses results that would be invalid: a CNAME at the
  apex or next to other data, several CNAMEs at one name, an SRV/MX target that is a CNAME.
- Apex NS and any SOA record are never changed. Deleting everything at the apex is refused.
- `dry_run` returns the `changes` that would be made and writes nothing.
- `set-records` defaults to `"mode": "merge"`: existing members of an RRset are kept, so setting
  an SPF record does not delete site-verification TXT records. `replace_prefixes`
  (e.g. `["v=spf1"]`) names the existing values to replace. `"mode": "rrset"` is the raw libdns
  behaviour where the input becomes the only members of the RRset.
- Deletes are exact (name, type, value, and TTL if given). They are resolved against the zone and
  the provider is handed its own records back, so provider record IDs are preserved.
- `set-records` is applied as a delete followed by an append (with the removed records put back
  if the append fails), not as libdns `SetRecords`, whose behaviour differs between provider
  packages. Every delete is verified by re-reading the zone, so a provider that reports success
  but deletes nothing is caught.
- Changes to one zone are serialized with `flock` under `-lock-dir`.
- Errors are `{"code","message"}`. Provider error text has the supplied credentials scrubbed.

Build and test (Go 1.27, Python 3):

```bash
cd helper && go test ./... && go build -o dnshelper ./cmd/dnshelper && cd ..
DNSHELPER_REAL_BIN=$PWD/helper/dnshelper python3 -m unittest discover -s tests/unit
```

`build-images.sh` builds a static (`CGO_ENABLED=0`) binary into `imageroot/bin/dnshelper`, running
the Go tests first, and the CI publish workflow uses it. The integration test assembles the same
image layout with podman (`tests/integration/build-on-node.sh`), which lets it run on a node that
has no buildah.

The providers, their credentials and their limits are described under [Providers](#providers). The
live tests are in `helper/internal/app/live_test.go`, skipped unless a provider's variables are set
(never put tokens or keys in a file). Mijn Host also requires
`DNSHELPER_LIVE_MIJNHOST_CONFIRM_FULL_ZONE_WRITES=1`: use a disposable zone and a verified
restorable backup, and stop other writers, because each write can alter unrelated records.
Pending fake-API regression tests for Mijn Host and partial writes can be run with
`DNSHELPER_MIJNHOST_REGRESSION=1`; they currently fail and must pass before their gate is removed.
The tests found these provider-package quirks, handled in
`registry/providers.go`, `registry/cloudns.go`, `registry/hetzner.go`, `registry/godaddy.go`, `registry/desec.go`, `registry/digitalocean.go`, `registry/gandi.go`, `registry/googleclouddns.go`, `registry/ionos.go`, `registry/linode.go`, `registry/namedotcom.go`, `registry/ovh.go`, `registry/porkbun.go`, `registry/powerdns.go`, `registry/route53.go`, `registry/vercel.go`, `registry/vultr.go`,
`dnsops` and the registry's `TXTForbidden`:

- Cloudflare returns long TXT values with `" "` between strings and only deletes them when the
  outer quotes are present (a small adapter fixes the delete).
- Cloudflare's `SetRecords` fails on multi-member RRsets, hence set-records is delete + append.
- Cloudflare's "Auto" TTL (1 in its API) is read as 300 and 300 is written as Auto (patched in the
  vendored package).
- The libdns ClouDNS package (v1.2.0) is used as it is, with an adapter that turns ClouDNS's
  refusals (always HTTP 200 with `"status": "Failed"`) into structured errors. It sends MX and SRV
  priority, weight and port as explicit values, 0 included, and deletes by record ID.
- Cloudflare and RFC 2136 do not round-trip TXT values containing `"` or `\`, so those are refused.
- The libdns Hetzner package v1 talks to the retired DNS Console API (`dns.hetzner.com` now
  redirects and answers with HTML); v2 uses the Cloud DNS API and needs a Hetzner Cloud API
  token. v2 neither chunks nor escapes TXT values, which the API demands, so an adapter encodes
  them on write and decodes them on read. A TXT value beginning or ending with `"` is refused.
- Hetzner API actions take 8-15 seconds each; the helper's overall timeout is 120 s. Its RRsets
  share one TTL, so appending a record with a different explicit TTL to an existing RRset can be
  rejected by the provider.
- The libdns GoDaddy package cannot be used for writing: its append PUTs a single record and so
  replaces the whole `(type, name)` set, its delete removes the whole set whatever the value, and
  it drops MX priorities and cannot write SRV records. `registry/godaddy.go` talks to the GoDaddy
  API itself, reading the zone and rewriting the affected sets. It sends a personal access token
  as a Bearer token (or, for the legacy credential, `sso-key key:secret`) to the v1 endpoints,
  which accept both, and lists the account's active domains (`GET /v1/domains`), so the wizard can
  offer them; a credential refused the list falls back to typing the zone name. GoDaddy accepts no
  TTL under 600 seconds (shorter or unset TTLs are raised) and allows about 60 requests a minute (a
  429 answer is retried). GoDaddy also serves an apex A record whose value is a placeholder text,
  not an address; it is passed through as is.
- The libdns DigitalOcean package sends the whole value (`0 0 443 target.`) as the record's data
  and never fills the API's separate priority, weight and port fields, so MX and SRV records are
  refused or stored wrong, and on read it loses them. `registry/digitalocean.go` talks to the API
  itself: MX and SRV use the structured fields (an explicit 0 is sent and kept, checked live with
  a `0 0 443` SRV record), host-name targets are sent fully qualified (the API demands the final
  dot and returns names without it), and records are created and deleted one by one by ID. The
  API's SOA entry carries only the zone TTL as its value and is left out of the records read.
- The libdns Linode package (v0.5.0) sends SRV fields correctly, zeros included, but reads SRV
  names doubled (`_sip._tcp._sip._tcp`: Linode returns the name and the package prepends the
  service and protocol again), so SRV records cannot be deleted by the name it shows.
  `registry/linode.go` talks to the API itself. Linode ignores a name sent with an SRV record and
  places it at `_service._protocol` under the zone, so an SRV record below a subdomain is refused
  before anything is sent.
- The libdns Porkbun package (v1.1.0) cannot be used: its delete removes every record with the
  name and type whatever the value, it never sends an MX or SRV priority (Porkbun takes it as a
  separate `prio` field), it drops MX and NS records when reading and misnames SRV records, and it
  has no request timeout. `registry/porkbun.go` talks to the API itself, deleting by record ID and
  always sending `prio` for MX and SRV, "0" included.
- The libdns deSEC package (v1.1.1) cannot be used as it is: it reads a TXT value that deSEC has
  split into several strings (any value over 255 bytes, such as a DKIM key) with a stray `" "`
  inside, it prints to standard output when a value does not parse (where the helper writes its
  answer), it deletes only values written exactly as it would write them (deSEC stores
  `2001:DB8:0::1` as `2001:db8::1`), it assumes a minimum TTL of 3600 where each domain has its
  own, and it fails on zones with more than 500 record sets. `registry/desec.go` talks to the API
  itself; it shares the record-set logic of `registry/rrset.go` with the Gandi adapter, and writes
  every change as one bulk request, which deSEC applies entirely or not at all.
- The libdns Gandi package (v1.1.0) cannot be used: its SetRecords adds a value to the record set
  instead of replacing the set, it sends TXT values unquoted but reads them back quoted (so a TXT
  record cannot be deleted from a set holding two values), and it has no zone list and no request
  timeout. `registry/gandi.go` talks to the LiveDNS API itself. LiveDNS stores whole record sets
  with one TTL; every value is one zone-file string, so an SRV `0 0 443` is sent as written.
  Values it holds relative to the zone (a target without a final dot) are read back absolute.
- The libdns Google Cloud DNS package (v1.2.0) reads the service account key from a file path, so
  the key would have to be written to disk; with no key it falls back to whatever Google
  credentials the machine has; and it pulls in Google's whole API client.
  `registry/googleclouddns.go` signs the service account's token request itself (RS256 JWT, Go's
  standard library) and uses the record-set logic of `registry/rrset.go`. Cloud DNS refuses
  non-ASCII bytes in a TXT value, so they are sent as `\DDD`; it stores an SVCB `port=8443` as
  `port="8443"`, which the quote-insensitive HTTPS/SVCB comparison covers.
- The libdns IONOS package (v1.2.0) is built on a pre-release libdns API and sends TXT values as
  plain text, which IONOS mangles: it turns a `"` inside the value into a string boundary and
  replaces accented letters (`café` becomes `cafe`). `registry/ionos.go` sends TXT values already
  quoted and escaped, with non-ASCII bytes as `\DDD`, which IONOS stores and serves as sent. It
  always sends the `prio` of MX and SRV records, 0 included, and reads IPv6 addresses, which IONOS
  writes in full, in their short form.
- The libdns OVH package (v1.1.0) only knows the older application key login, not the OAuth2
  service accounts OVHcloud now recommends (which can be limited to some zones through IAM).
  `registry/ovh.go` takes either. OVHcloud stores a TXT value sent already quoted as sent, `\"` and
  `\\` included, but turns `\DDD` into a literal backslash, so non-ASCII text is sent as it is.
  An SRV value is one string, so `0 0 443` cannot lose its zeros.
- The libdns PowerDNS package (v0.1.4) is built on a pre-release libdns API (v1.0.0-beta.1) and a
  third-party client, and writes record sets one request at a time. `registry/powerdns.go` talks to
  the API itself with the record-set logic of `registry/rrset.go`, and sends a set's disabled
  records again when it replaces the set (a replace would otherwise drop them). PowerDNS stores an
  HTTPS value `alpn="h2,h3"` as `alpn=h2,h3`, so `dnsops` compares HTTPS and SVCB values without
  those quotes.
- The libdns Vultr package (v2.0.4) cannot be used: to delete a record it has no ID for, it
  takes the last record with the same name, whatever its type or value, and its SetRecords updates
  one record instead of replacing the set. `registry/vultr.go` talks to the API itself, deleting
  by record ID and always sending the priority of MX and SRV records, 0 included.
- The libdns Vercel package (v1 API since July 2026) cannot be used: its record has only a type,
  name, value and TTL, so it can send neither an MX's priority nor an SRV's priority, weight,
  port and target, which Vercel requires as separate fields, and it knows no teams.
  `registry/vercel.go` talks to the API itself, always sending those numbers, 0 included (tested
  live with `0 0 443`). Vercel stores IPv6 addresses in upper case, read back in the usual form,
  and lists an HTTPS record's priority apart from its value.
- name.com accepts no TTL under 300 seconds, so an adapter raises shorter or unset ones. It reads a
  TXT value as zone-file text: `"` and `\` do not round-trip and are refused.
- Core-Networks has no libdns package; `registry/corenetworks.go` talks to the API. It differs from
  the others in these ways, all verified against a live zone: a login gives a one hour token and
  logins are rate limited (429), so the token is cached in `-cache-dir`; changes are held in a
  database until an explicit `commit`, which follows every change; a delete removes everything the
  posted partial record matches and an empty one wipes the zone, so only complete records read from
  the zone are ever sent; there is no update (a set is delete and add); TTLs below 60 are refused
  and none means 1800; a TXT value is read as zone-file text, so plain text (even 600 characters, the
  service splits it) is sent as it is but a value with `"` or `\` is sent as quoted, escaped strings
  (sent raw it is split at every space and loses backslashes), and values entered with quotes are
  decoded when read; the same record with another TTL becomes a second record.
- An RFC 2136 zone transfer lists the SOA twice; repeats are dropped.
- RFC 2136 reading needs AXFR allowed for the TSIG key; a zone the server does not serve is
  reported as `auth_failed`.

## Admin UI

Vue 2 with Carbon and `ns8-ui-lib`, in `ui/`. Four pages besides About:

- **Status**: number of managed zones and access rules with shortcuts, instance and node, backup,
  and a card that opens the system logs filtered on `dnshelper audit`.
- **Zones**: managed zones (check credentials, change a zone's credential, remove) and the
  credentials they use (edit, delete; a credential still used by a zone cannot be deleted).
  *Add zone* is a wizard: pick a DNS host, enter its credential (or reuse a saved one), choose the
  zone from the ones that credential can manage or type it, and review what dnshelper can do
  there, with an optional write test, before anything is saved. *Find zones used by my modules*
  suggests zones from the mail, web server and Traefik modules' host names; these are candidates
  only. Secrets are never shown again after saving: an empty secret field means "keep".
- **Records**: pick a managed zone to list its records (filter by type, relative or full names,
  internationalised names in Unicode), add, edit or delete one. Records a module wrote are tagged
  with it; when a module is removed, the records only it wrote are flagged, and the page offers to
  add their deletion to the pending changes or to keep them. Nothing is deleted automatically. The value has
  a form of its own for the common types (MX preference and server; SRV priority, weight, port
  and target; CAA flags, tag and value; TXT with a byte count, SPF / DKIM / DMARC hints and a
  warning about a second SPF record at one name); other types take the value in zone-file syntax.
  An edit is one `apply-changes`: if the record was changed at the DNS host meanwhile, nothing is
  changed and the page offers to reload. When an A or AAAA record's reverse zone is managed too
  (a zone under `.arpa` on a host that handles PTR, such as PowerDNS), the dialogs offer to set,
  replace or delete the matching PTR record, as a second change to the reverse zone. **Check
  propagation** (row menu) asks each of the zone's authoritative name servers, directly and
  without caches, what it serves for that name and type, and compares it with the DNS host. It calls the same `get-records`, `append-records` and
  `delete-records` actions a consumer module uses, as an administrator, so it is also a way to
  check that a credential really works. Apex NS and SOA records cannot be deleted. **Snapshots**
  lists the zone's snapshots and their change history, takes one, and compares one with the zone:
  the differences are listed (records another module changed since are marked), any can be
  unticked, and the rest is applied in one `apply-changes`. **Pending changes:** the Add, Edit and
  Delete dialogs can also add their change to a pending list instead of applying it, and the bulk
  actions always do: delete the selected records, give them a new TTL, or find and replace text in
  record values (narrowed by type and a name pattern, over the selection or the whole zone). Review
  and apply shows the backend's plan (a dry run) and sends everything as one `apply-changes`, in
  groups of up to 100 when there are more. **Export** downloads the zone as a BIND-format zone
  file (each snapshot has a Download button too). **Import** reads a pasted or chosen zone file
  (`$INCLUDE` refused; SOA, the zone's own NS records and names outside the zone left out) and
  adds what would change to the pending changes: only the records the zone lacks, or, to make the
  zone match the file, removals too.
- **Settings**: snapshot retention.
- **Access**: the policy table (which module may change which record names and types), with
  presets for a mail server, for mail auto-configuration (ns8-automx), for ACME DNS-01 and for a
  web server or service (CNAME records with any name, for modules such as the web server, SOGo or
  Grafana that publish a name for their own FQDN), and the authorization label a consumer module
  needs.

```bash
cd ui && yarn install && NODE_OPTIONS=--openssl-legacy-provider yarn build
```

The UI only runs inside the NS8 admin shell. To look at it without a node, `ui/dev` is a harness:
a fake shell around the built UI, backed by the real Python actions and a fake DNS host (see
[ui/dev/README.md](ui/dev/README.md)). English is the source language in
`ui/public/i18n/en/translation.json`; the other languages were translated from it and have not
been reviewed by native speakers.

## Acknowledgements

Thanks to Marko for providing a test domain and credentials, which made it possible to build and
test the Core-Networks provider against the live service.  Thanks also to Matthieu for providing a test domain and credentials for OVH, allowing me to support that host.

## Development

Agent guidance for this repository is in [AGENTS.md](AGENTS.md); the NethServer module skill it
relies on is vendored in [.claude/skills/](.claude/skills/).

## Testing on a node

`tests/integration/` is a re-runnable test on a real node: it installs dnshelper and a minimal
consumer module, uses a real DNS server, and covers role grants, default deny, policy scoping,
audit lines, a real backup and restore, and removal. See
[tests/integration/README.md](tests/integration/README.md).

The Robot suite in `tests/` is the smoke test that CI runs (`test-module.sh`):

```bash
./test-module.sh <NODE_ADDR> ghcr.io/danb35/dnshelper:latest
```

Use a node without a dnshelper instance: its install step uses `add-module`, which refuses a second
instance on a node once the repository lists a version with the `max-per-node` label.

Its `ui`-tagged case takes screenshots of every page, the record Edit dialog and the Snapshots
dialog with a comparison. For a Records page with real data it starts a throwaway PowerDNS
container (`docker.io/powerdns/pdns-auth-49`) on the node's loopback and manages a zone there;
it removes both afterwards. It runs when `ui/` or `build-images.sh` changes, which includes
Renovate's pull requests, or on demand with the `ui_tests` input of the "Test module on QEMU"
workflow. On a pull request the images go to the `ci-screenshots` branch and are linked from a
comment; otherwise they are in the run's artifacts.

## Author
[Dan Brown](https://community.nethserver.org/u/dan)
