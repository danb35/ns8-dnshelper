#
# Copyright (C) 2026 dnshelper contributors
# SPDX-License-Identifier: GPL-3.0-or-later
#

"""Shared code for the dnshelper action steps.

Configuration lives in the module state directory, never in Redis or in
state/environment (both readable by other modules):

  state/zones.json            {"zones": {"example.com": {"credential": "<id>"}}}
  state/credentials/<id>.json {"name", "provider", "fields": {...}}  mode 0600

Credentials are separate objects so that one token can serve many zones and be
rotated in one place. They reach the Go helper on its stdin only.

Callers: the api-server sets AGENT_TASK_USER to "module/<id>" for a task started
by another module, and to the user name for a human. Roles (created in
create-module/30grants) only say which actions a module may call. What it may
change is decided by the policy table in state/policy.json, default deny.
Human administrators are not restricted by it.

  state/policy.json           {"rules": [{"caller", "zone", "access", "names", "types"}]}

A credential with "managed_by": "module/<id>" was created by sync_powerdns()
from an ns8-powerdns primary; the zones that use it are "adopted". Neither can
be changed by hand: the next sync would undo it (DESIGN.md, Adopting
ns8-powerdns zones).

A credential with "delegated_to": "module/<id>" was created by that module, a
delegate (listed in the "delegates" setting, with the dnszoneadmin role); the
zones that use it are "delegated". The delegate may change only its own
credentials and zones, and writes every record of its own zones without a
policy rule. The administrator may remove them or take them over, but not edit
them in place (DESIGN.md, Delegated access, phase 2).
"""

import base64
import datetime
import fcntl
import fnmatch
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import sys

ZONE_RE = re.compile(r'^[a-z0-9_]([a-z0-9._-]*[a-z0-9_])?\.[a-z0-9_-]*[a-z0-9_]$')
ID_RE = re.compile(r'^[a-z0-9-]{1,40}$')

# helper error code -> field the UI should mark
_CODE_FIELD = {
    'auth_failed': 'credentials',
    'zone_not_found': 'zone',
    'unsupported': 'provider',
}
_USER_FIXABLE = {'invalid_request', 'conflict', 'forbidden', 'zone_not_found',
                 'auth_failed', 'unsupported', 'unknown_provider', 'stale'}


class ActionError(Exception):
    """A problem the caller can fix; reported as an NS8 validation failure."""

    def __init__(self, field, error, value='', message=''):
        super().__init__(error)
        self.entry = {'field': field, 'parameter': field, 'value': value, 'error': error}
        if message:
            self.entry['message'] = message


class HelperFailure(Exception):
    """The helper failed for a reason the caller cannot fix (timeout, provider outage)."""


# ---------------------------------------------------------------- paths

def _state_dir():
    return os.environ['AGENT_STATE_DIR']


def _zones_path():
    return os.path.join(_state_dir(), 'zones.json')


def _policy_path():
    return os.path.join(_state_dir(), 'policy.json')


def _cred_dir():
    return os.path.join(_state_dir(), 'credentials')


def _cred_path(cred_id):
    if not ID_RE.match(cred_id):
        raise ActionError('id', 'invalid_credential_id', cred_id)
    return os.path.join(_cred_dir(), cred_id + '.json')


# ---------------------------------------------------------------- storage

def _write_private(path, obj):
    """Atomically write obj as JSON, readable by the module user only."""
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o700, exist_ok=True)
    tmp = '%s.%d.tmp' % (path, os.getpid())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(obj, f, indent=2, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        return default


class _ConfigLock:
    """Serializes read-modify-write of the configuration files."""

    def __enter__(self):
        os.makedirs(_state_dir(), exist_ok=True)
        self.f = open(os.path.join(_state_dir(), 'config.lock'), 'w')
        fcntl.flock(self.f, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        self.f.close()


def _load_zones():
    return _read_json(_zones_path(), {'zones': {}})['zones']


def _save_zones(zones):
    _write_private(_zones_path(), {'zones': zones})


def _load_credential(cred_id):
    cred = _read_json(_cred_path(cred_id), None)
    if cred is None:
        raise ActionError('credential', 'credential_not_found', cred_id)
    return cred


def _managed_by(cred):
    """The module that owns a credential created by sync_powerdns(), or ''."""
    owner = cred.get('managed_by') if isinstance(cred, dict) else None
    return owner if isinstance(owner, str) else ''


def _refuse_managed_credential(field, cred_id, cred):
    if _managed_by(cred):
        raise ActionError(field, 'managed_credential', cred_id, _managed_by(cred))


def _refuse_adopted_zone(zone, entry):
    cred = _read_json(_cred_path(entry['credential']), None) if ID_RE.match(entry['credential']) else None
    if _managed_by(cred):
        raise ActionError('zone', 'managed_zone', zone, _managed_by(cred))


def _delegated_to(cred):
    """The delegate module that created a credential ("module/<id>"), or ''."""
    owner = cred.get('delegated_to') if isinstance(cred, dict) else None
    return owner if isinstance(owner, str) else ''


def _zone_credential(zone, zones=None):
    """The credential of a managed zone, or None."""
    entry = (_load_zones() if zones is None else zones).get(zone)
    cred_id = entry.get('credential') if isinstance(entry, dict) else None
    if not isinstance(cred_id, str) or not ID_RE.match(cred_id):
        return None
    return _read_json(_cred_path(cred_id), None)


def normalize_zone(zone):
    z = zone.strip().lower().rstrip('.')
    if not ZONE_RE.match(z) or len(z) > 253:
        raise ActionError('zone', 'invalid_zone', zone)
    return z


# ---------------------------------------------------------------- helper

def _helper_path():
    return os.environ.get('DNSHELPER_BIN') or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), '..', 'bin', 'dnshelper')


def call_helper(request, timeout=120):
    """Run the Go helper and return its response; raise on failure."""
    return _helper_result(_helper_response(request, timeout))


def _helper_response(request, timeout=120):
    """Run the Go helper. Credentials go on stdin only, never argv or env.

    Returns the parsed response, successful or not."""
    lock_dir = os.path.join(_state_dir(), 'locks')
    # session tokens of providers that limit logins; not in state-include.conf, so not backed up
    cache_dir = os.path.join(_state_dir(), 'cache')
    try:
        p = subprocess.run(
            [_helper_path(), '-lock-dir', lock_dir, '-cache-dir', cache_dir, '-timeout', '%ds' % timeout],
            input=json.dumps(request), capture_output=True, text=True, timeout=timeout + 30)
        resp = json.loads(p.stdout)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        # Say nothing about the cause: the request holds credentials.
        raise HelperFailure('the dnshelper binary could not be run')
    if not isinstance(resp, dict):
        raise HelperFailure('the dnshelper binary could not be run')
    return resp


def _helper_result(resp):
    if resp.get('ok'):
        return resp
    err = resp.get('error') or {}
    code, message = err.get('code', 'provider_error'), err.get('message', '')
    if code in _USER_FIXABLE:
        raise ActionError(_CODE_FIELD.get(code, 'records'), code, message=message)
    raise HelperFailure('%s: %s' % (code, message))


def _providers():
    return {p['name']: p for p in call_helper({'op': 'list-providers'})['providers']}


def _check_fields(provider, fields, creating):
    """Validate credential fields against the provider schema.

    Returns the fields with defaults filled in. Secrets are never echoed.
    """
    info = _providers().get(provider)
    if info is None:
        raise ActionError('provider', 'unknown_provider', provider)
    known = {f['name']: f for f in info['fields']}
    for name in fields:
        if name not in known:
            raise ActionError('fields', 'unknown_field', name)
    out = dict(fields)
    for name, f in known.items():
        if not out.get(name) and f.get('default') and creating:
            out[name] = f['default']
        if creating and f['required'] and not out.get(name):
            raise ActionError('fields.' + name, 'required')
    return out, known


# ---------------------------------------------------------------- policy

CALLER_RE = re.compile(r'^module/[a-z0-9_*?-]+$')
NAME_PATTERN_RE = re.compile(r'^[a-z0-9@_.*?-]+$')
TYPE_RE = re.compile(r'^([A-Z0-9]+|\*)$')
MAX_RULES = 200
MAX_RULE_ZONES = 200


def caller():
    return os.environ.get('AGENT_TASK_USER', '')


def _restricted():
    """Module callers are bound by the policy table; humans are not."""
    return caller().startswith('module/')


def _load_rules():
    """The stored rules. Rules saved before a rule could name several zones hold
    a single 'zone'; they are read as a list of one."""
    rules = _read_json(_policy_path(), {'rules': []})['rules']
    return [r if 'zones' in r else dict({k: v for k, v in r.items() if k != 'zone'}, zones=[r['zone']])
            for r in rules]


def _normalize_zones(r, i):
    """The zones of rule number i as a list of zone names, or ['*'] for all."""
    if 'zones' in r and 'zone' in r:
        raise ActionError('rules.%d.zones' % i, 'invalid_request', message='give zones, not zone and zones')
    zones = r['zones'] if 'zones' in r else [r.get('zone', '')]
    if not isinstance(zones, list) or not zones or len(zones) > MAX_RULE_ZONES:
        raise ActionError('rules.%d.zones' % i, 'required' if not zones else 'invalid_request')
    out = []
    for z in zones:
        z = '*' if z == '*' else normalize_zone(z)
        if z not in out:
            out.append(z)
    return ['*'] if '*' in out else out


def _normalize_rules(rules):
    if len(rules) > MAX_RULES:
        raise ActionError('rules', 'too_many_rules')
    out = []
    for i, r in enumerate(rules):
        who = str(r.get('caller', '')).strip().lower()
        if not CALLER_RE.match(who):
            raise ActionError('rules.%d.caller' % i, 'invalid_caller', who)
        zones = _normalize_zones(r, i)
        if r.get('access') not in ('read', 'write'):
            raise ActionError('rules.%d.access' % i, 'invalid_access')
        names = [str(n).strip().lower() for n in r.get('names', ['*'])] or ['*']
        for n in names:
            if not NAME_PATTERN_RE.match(n):
                raise ActionError('rules.%d.names' % i, 'invalid_name_pattern', n)
        types = [str(t).strip().upper() for t in r.get('types', ['*'])] or ['*']
        for t in types:
            if not TYPE_RE.match(t):
                raise ActionError('rules.%d.types' % i, 'invalid_type', t)
        out.append({'caller': who, 'zones': zones, 'access': r['access'],
                    'names': names, 'types': types})
    return out


def _rules_for(zone):
    """The rules that apply to the current caller in zone."""
    who = caller().lower()
    rules = [r for r in _load_rules()
             if fnmatch.fnmatchcase(who, r['caller']) and ('*' in r['zones'] or zone in r['zones'])]
    if _owns_zone(zone):
        # a delegate's own zone: as if a rule allowed every name and type
        rules.append({'caller': who, 'zones': [zone], 'access': 'write', 'names': ['*'], 'types': ['*']})
    return rules


def _covers(rule, name, rtype):
    """Does rule cover the record (name, rtype)? rtype None means "any type"."""
    n = name.strip().lower().rstrip('.') or '@'
    if not any(fnmatch.fnmatchcase(n, p) for p in rule['names']):
        return False
    if '*' in rule['types']:
        return True
    return rtype is not None and rtype.upper() in rule['types']


def _may(rules, name, rtype, write):
    return any((r['access'] == 'write' or not write) and _covers(r, name, rtype) for r in rules)


def _zone_access(zone):
    """How much the caller may do in a managed zone: {'access': 'write' | 'read'
    | 'none', 'full': bool}. 'write' when some write rule covers the zone,
    whatever names and types it allows; 'full' when a write rule allows every
    name and type there (an API module hands out only such zones)."""
    if not _restricted():
        return {'access': 'write', 'full': True}
    rules = _rules_for(zone)
    writes = [r for r in rules if r['access'] == 'write']
    access = 'write' if writes else ('read' if rules else 'none')
    full = any('*' in r['names'] and '*' in r['types'] for r in writes)
    return {'access': access, 'full': full}


def _require_access(zone, records):
    """Refuse a change the caller's rules do not cover."""
    if not _restricted():
        return
    rules = _rules_for(zone)
    if not any(r['access'] == 'write' for r in rules):
        raise ActionError('zone', 'not_permitted', zone, 'this module may not change zone %s' % zone)
    for r in records:
        if not _may(rules, r['name'], r.get('type'), write=True):
            what = r['name'] + (' ' + r['type'] if r.get('type') else '')
            raise ActionError('records', 'not_permitted', what,
                              'the policy does not let this module change %s in %s' % (what, zone))


# ---------------------------------------------------------------- delegates

MODULE_ID_RE = re.compile(r'^[a-z][a-z0-9_-]{0,62}$')
MAX_DELEGATES = 50


def _is_delegate():
    """Is the caller a module listed in the delegates setting?"""
    who = caller()
    return who.startswith('module/') and who[len('module/'):] in load_settings()['delegates']


def _require_delegate():
    """Credentials and zones are the administrator's, and a delegate's own."""
    if _restricted() and not _is_delegate():
        raise ActionError('zone', 'not_permitted', caller(),
                          "this module may not add or change zones and credentials: it is not "
                          "one of the delegates in dnshelper's settings")


def _owned(cred):
    """Is cred the calling delegate's own credential?"""
    return _restricted() and _is_delegate() and _delegated_to(cred).lower() == caller().lower()


def _owns_zone(zone):
    return _restricted() and zone is not None and _owned(_zone_credential(zone))


def _check_credential(field, cred_id, cred, removing=False):
    """Refuse a change to a credential, or attaching a zone to it, that the
    caller may not make: adopted credentials are nobody's to change; a
    delegate may use only its own; the administrator may remove a delegated
    one but not edit it in place or give it more zones."""
    _refuse_managed_credential(field, cred_id, cred)
    if _restricted():
        if not _owned(cred):
            raise ActionError(field, 'not_permitted', cred_id, 'credential %s is not this module\'s' % cred_id)
    elif _delegated_to(cred) and not removing:
        raise ActionError(field, 'delegated', cred_id,
                          'credential %s belongs to %s: take it over first' % (cred_id, _delegated_to(cred)))


def _check_zone(zone, entry, removing=False):
    """As _check_credential, for changing or removing a configured zone."""
    _refuse_adopted_zone(zone, entry)
    cred = _zone_credential(zone)
    if _restricted():
        if not _owned(cred):
            raise ActionError('zone', 'not_permitted', zone, 'zone %s is not this module\'s' % zone)
    elif _delegated_to(cred) and not removing:
        raise ActionError('zone', 'delegated', zone,
                          'zone %s belongs to %s: take its credential over first' % (zone, _delegated_to(cred)))


def _refuse_overlap(zone, zones):
    """A delegate may not add a zone inside, or around, a zone that is not its
    own: names there would be written with its credential, or the other way."""
    if not _restricted():
        return
    for z in zones:
        if (z.endswith('.' + zone) or zone.endswith('.' + z)) and not _owned(_zone_credential(z, zones)):
            raise ActionError('zone', 'zone_overlaps', zone, '%s overlaps a zone dnshelper already manages' % zone)


def take_over_credential(data):
    """The administrator takes a delegated credential, and so its zones, over:
    they become hand-configured, and the delegate loses access to them unless
    a policy rule gives it some (administrators only)."""
    if _restricted():
        raise ActionError('id', 'not_permitted', data['id'], 'only an administrator can take a credential over')
    with _ConfigLock():
        cred = _load_credential(data['id'])
        owner = _delegated_to(cred)
        if not owner:
            raise ActionError('id', 'not_delegated', data['id'])
        del cred['delegated_to']
        _write_private(_cred_path(data['id']), cred)
        zones = sorted(z for z, v in _load_zones().items() if v['credential'] == data['id'])
    return {'id': data['id'], 'delegated_to': owner, 'zones': zones}


def forget_delegate(module_id):
    """A delegate was removed: its credentials and zones become the
    administrator's. Returns {credential id: [zones]} of what it left."""
    who = 'module/' + module_id
    out = {}
    with _ConfigLock():
        zones = _load_zones()
        if not os.path.isdir(_cred_dir()):
            return out
        for fn in sorted(os.listdir(_cred_dir())):
            cid = fn[:-len('.json')]
            if not (fn.endswith('.json') and ID_RE.match(cid)):
                continue
            cred = _read_json(os.path.join(_cred_dir(), fn), None)
            if _delegated_to(cred).lower() != who:
                continue
            del cred['delegated_to']
            _write_private(_cred_path(cid), cred)
            out[cid] = sorted(z for z, v in zones.items() if v['credential'] == cid)
    return out


def get_policy(data):
    return {'rules': _load_rules()}


def set_policy(data):
    rules = _normalize_rules(data['rules'])
    with _ConfigLock():
        _write_private(_policy_path(), {'rules': rules})
    return {}


# ---------------------------------------------------------------- actions

def list_providers(data):
    return {'providers': call_helper({'op': 'list-providers'})['providers']}


def add_credential(data):
    _require_delegate()
    fields, _ = _check_fields(data['provider'], data['fields'], creating=True)
    cred_id = 'c' + secrets.token_hex(4)
    cred = {'name': data['name'], 'provider': data['provider'],
            'fields': {k: v for k, v in fields.items() if v != ''}}
    if _restricted():
        cred['delegated_to'] = caller()
    with _ConfigLock():
        _write_private(_cred_path(cred_id), cred)
    return {'id': cred_id}


def update_credential(data):
    _require_delegate()
    with _ConfigLock():
        cred = _load_credential(data['id'])
        _check_credential('id', data['id'], cred)
        _, known = _check_fields(cred['provider'], data.get('fields', {}), creating=False)
        if 'name' in data:
            cred['name'] = data['name']
        for name, value in data.get('fields', {}).items():
            if value == '' and known[name]['secret']:
                continue  # blank secret means keep
            if value == '':
                cred['fields'].pop(name, None)
            else:
                cred['fields'][name] = value
        for name, f in known.items():
            if f['required'] and not cred['fields'].get(name):
                raise ActionError('fields.' + name, 'required')
        _write_private(_cred_path(data['id']), cred)
    return {}


def remove_credential(data):
    _require_delegate()
    with _ConfigLock():
        _check_credential('id', data['id'], _load_credential(data['id']), removing=True)
        users = sorted(z for z, v in _load_zones().items() if v['credential'] == data['id'])
        if users:
            raise ActionError('id', 'credential_in_use', data['id'], ', '.join(users))
        os.unlink(_cred_path(data['id']))
    return {}


def add_zone(data):
    _require_delegate()
    zone = normalize_zone(data['zone'])
    with _ConfigLock():
        _check_credential('credential', data['credential'], _load_credential(data['credential']))
        zones = _load_zones()
        if zone in zones:
            raise ActionError('zone', 'zone_already_configured', zone)
        _refuse_overlap(zone, zones)
        zones[zone] = {'credential': data['credential']}
        _save_zones(zones)
    return {}


def update_zone(data):
    _require_delegate()
    zone = normalize_zone(data['zone'])
    with _ConfigLock():
        zones = _load_zones()
        if zone not in zones:
            raise ActionError('zone', 'not_permitted' if _restricted() else 'zone_not_found', zone)
        _check_zone(zone, zones[zone])
        _check_credential('credential', data['credential'], _load_credential(data['credential']))
        zones[zone] = {'credential': data['credential']}
        _save_zones(zones)
    return {}


def remove_zone(data):
    _require_delegate()
    zone = normalize_zone(data['zone'])
    with _ConfigLock():
        zones = _load_zones()
        if zone not in zones:
            raise ActionError('zone', 'not_permitted' if _restricted() else 'zone_not_found', zone)
        _check_zone(zone, zones[zone], removing=True)
        del zones[zone]
        _save_zones(zones)
        remove_snapshots(zone)
        remove_owners(zone)
        remove_health(zone)
        remove_auto_ptr(zone)
    return {}


def get_configuration(data):
    providers = _providers()
    creds = []
    if os.path.isdir(_cred_dir()):
        for fn in sorted(os.listdir(_cred_dir())):
            if not fn.endswith('.json'):
                continue
            cred = _read_json(os.path.join(_cred_dir(), fn), None)
            if cred is None:
                continue
            known = {f['name']: f for f in providers.get(cred['provider'], {}).get('fields', [])}
            secret = {n for n, f in known.items() if f['secret']}
            creds.append({
                'id': fn[:-len('.json')],
                'name': cred['name'],
                'provider': cred['provider'],
                'values': {k: v for k, v in cred['fields'].items() if k not in secret and k in known},
                'secrets_set': sorted(k for k, v in cred['fields'].items() if k in secret and v),
                'managed_by': _managed_by(cred),
                'delegated_to': _delegated_to(cred),
            })
    owner = {c['id']: c['managed_by'] for c in creds}
    delegate = {c['id']: c['delegated_to'] for c in creds}
    zones = [{'zone': z, 'credential': v['credential'], 'managed_by': owner.get(v['credential'], ''),
              'delegated_to': delegate.get(v['credential'], ''), 'snapshots': len(_snapshot_ids(z)),
              'health': _zone_health_status(z)}
             for z, v in sorted(_load_zones().items())]
    return {'credentials': creds, 'zones': zones, 'settings': load_settings()}


def list_zones(data):
    zones = _load_zones()
    out = []
    for z, v in sorted(zones.items()):
        if _restricted() and not _rules_for(z):
            continue
        cred = _read_json(_cred_path(v['credential']), None)
        entry = {'zone': z, 'credential': v['credential'], 'provider': cred['provider'] if cred else None,
                 'delegated': _owned(cred), 'health': _zone_health_status(z)}
        entry.update(_zone_access(z))
        out.append(entry)
    return {'zones': out}


def has_zone(data):
    name = data['name'].strip().lower().rstrip('.')
    best = None
    for z in _load_zones():
        if (name == z or name.endswith('.' + z)) and (best is None or len(z) > len(best)):
            best = z
    allowed = best is not None and (not _restricted() or bool(_rules_for(best)))
    out = {'managed': best is not None, 'zone': best, 'allowed': allowed, 'delegated': _owns_zone(best),
           'health': _zone_health_status(best) if allowed else None}
    out.update(_zone_access(best) if best is not None else {'access': 'none', 'full': False})
    if 'records' in data:
        out['records'] = [_record_access(best, r) for r in data['records']]
    return out


def _record_access(zone, rec):
    """What the caller may do with one record, named by its full host name:
    read it (get-records shows it) and write it (append, set, delete). Decided
    from the rules alone; the provider is not contacted."""
    out = {'name': rec['name'], 'type': rec.get('type'), 'read': False, 'write': False}
    host = rec['name'].strip().lower().rstrip('.')
    if zone is None or not (host == zone or host.endswith('.' + zone)):
        return out
    if not _restricted():
        out['read'] = out['write'] = True
        return out
    name = '@' if host == zone else host[:-len('.' + zone)]
    rules = _rules_for(zone)
    out['read'] = _may(rules, name, rec.get('type'), write=False)
    out['write'] = _may(rules, name, rec.get('type'), write=True)
    return out


def _zone_request(zone):
    zone = normalize_zone(zone)
    entry = _load_zones().get(zone)
    if entry is None:
        raise ActionError('zone', 'zone_not_found', zone)
    cred = _load_credential(entry['credential'])
    return {'provider': cred['provider'], 'zone': zone, 'credentials': cred['fields']}


def validate_zone(data):
    """A delegate may validate inline credentials, its own credentials and its
    own zones."""
    _require_delegate()
    if 'provider' in data:
        zone = normalize_zone(data['zone'])
        fields, _ = _check_fields(data['provider'], data['fields'], creating=True)
        req = {'provider': data['provider'], 'zone': zone, 'credentials': fields}
    elif 'credential' in data:
        zone = normalize_zone(data['zone'])
        cred = _load_credential(data['credential'])
        if _restricted() and not _owned(cred):
            raise ActionError('credential', 'not_permitted', data['credential'],
                              'credential %s is not this module\'s' % data['credential'])
        req = {'provider': cred['provider'], 'zone': zone, 'credentials': cred['fields']}
    else:
        zone = normalize_zone(data['zone'])
        if _restricted() and not _owns_zone(zone):
            raise ActionError('zone', 'not_permitted', zone, 'zone %s is not this module\'s' % zone)
        req = _zone_request(zone)
    req.update(op='validate', write_test=bool(data.get('write_test')))
    resp = call_helper(req)
    return {'valid': True, 'validation': resp['validation'], 'capabilities': resp['capabilities']}


def list_provider_zones(data):
    """The zones a credential can see at the DNS host, for the "add zone" wizard.

    Not every provider package can list zones: then supported is false and the
    wizard asks for the name instead.
    """
    _require_delegate()
    if 'provider' in data:
        fields, _ = _check_fields(data['provider'], data['fields'], creating=True)
        req = {'provider': data['provider'], 'credentials': fields}
    else:
        cred = _load_credential(data['credential'])
        if _restricted() and not _owned(cred):
            raise ActionError('credential', 'not_permitted', data['credential'],
                              'credential %s is not this module\'s' % data['credential'])
        req = {'provider': cred['provider'], 'credentials': cred['fields']}
    req['op'] = 'list-zones'
    try:
        zones = call_helper(req)['zones']
    except ActionError as e:
        if e.entry['error'] == 'unsupported':
            return {'supported': False, 'zones': []}
        raise
    return {'supported': True, 'zones': zones}


def suggest_zones(data):
    """Reduce host names (collected by the UI from the mail, web server and
    Traefik modules) to the registrable domains that would be candidate zones,
    and say which are already managed. Candidates only: a mail domain is not
    necessarily a DNS zone the administrator can manage."""
    resp = call_helper({'op': 'registrable-domains', 'names': data['names']})
    managed = _load_zones()
    out = []
    for c in resp.get('candidates', []):
        owner = next((z for z in managed if c['zone'] == z or c['zone'].endswith('.' + z)), None)
        out.append({'zone': c['zone'], 'names': c['names'], 'managed': owner is not None, 'managed_zone': owner})
    return {'candidates': out}


def get_records(data):
    zone = normalize_zone(data['zone'])
    rules = _rules_for(zone) if _restricted() else None
    if rules is not None and not rules:
        raise ActionError('zone', 'not_permitted', zone, 'this module may not read zone %s' % zone)
    req = _zone_request(zone)
    req['op'] = 'get-records'
    flt = {k: data[k] for k in ('name', 'type') if k in data}
    if flt:
        req['filter'] = flt
    records = call_helper(req)['records']
    if rules is not None:
        records = [r for r in records if _may(rules, r['name'], r['type'], write=False)]
    return {'records': records}


def _write(op, zone, req, requested_add, requested_remove, label='', on_behalf_of=''):
    """Run a record-changing helper request and keep a snapshot of the zone
    as the helper read it just before writing, whether the write worked.

    on_behalf_of is the caller's own label for whom it acts (an API module's
    tenant). It is recorded, never used to decide anything, and a write
    that carries it records no owner, as an administrator's write does: the
    records are the tenant's, not ones the module needs.

    A failed write is recorded by its outcome (issue #169): the helper reads
    the zone again and says whether it is unchanged, changed (with what was
    actually added and removed: result "partial", and the owners follow it)
    or unknown (the zone could not be read: the records asked for are kept,
    as for a plain failure)."""
    resp = _helper_response(req)
    if 'before' in resp:
        ok = bool(resp.get('ok'))
        outcome = resp.get('outcome')
        changes = resp.get('changes')
        change = {'time': _now().isoformat(), 'caller': caller() or '-', 'action': op}
        if ok:
            change.update(result='ok', add=changes['add'], remove=changes['remove'])
        elif outcome == 'changed' and changes:
            change.update(result='partial', add=changes['add'], remove=changes['remove'])
        else:
            change.update(result='unknown' if outcome == 'unknown' else 'failed',
                          add=requested_add, remove=requested_remove)
        if label:
            change['label'] = label
        if on_behalf_of:
            change['on_behalf_of'] = on_behalf_of
        save_snapshot(zone, resp['before'], 'auto', op, change=change)
        if ok:
            record_owners(zone, changes, claimed=requested_add, claim=not on_behalf_of)
        elif change['result'] == 'partial':
            # The caller owns what it asked for and got; the zone may also
            # hold changes made elsewhere meanwhile.
            asked = {_owner_key(r) for r in requested_add}
            record_owners(zone, {'add': [r for r in changes['add'] if _owner_key(r) in asked],
                                 'remove': changes['remove']}, claim=not on_behalf_of)
    return _helper_result(resp)


def _change(op):
    def handler(data):
        zone = normalize_zone(data['zone'])
        _require_access(zone, data['records'])
        req = _zone_request(zone)
        req.update(op=op, records=data['records'], dry_run=bool(data.get('dry_run')))
        for k in ('mode', 'replace_prefixes'):
            if k in data:
                req[k] = data[k]
        removing = op == 'delete-records'
        resp = _write(op, zone, req, [] if removing else data['records'], data['records'] if removing else [],
                      on_behalf_of=data.get('on_behalf_of', ''))
        out = {'dry_run': bool(resp.get('dry_run')), 'changes': resp['changes'], 'records': resp['records']}
        ptr = auto_ptr(zone, resp, data.get('on_behalf_of', ''))
        if ptr:
            out['ptr'] = ptr
        return out
    return handler


append_records = _change('append-records')
set_records = _change('set-records')
delete_records = _change('delete-records')


def apply_changes(data):
    """Remove exact records and add others as one planned change (role
    dnswriter, within the policy). A record to remove that is no longer in
    the zone fails the whole change with 'stale'."""
    zone = normalize_zone(data['zone'])
    remove, add = data.get('remove', []), data.get('add', [])
    _require_access(zone, remove + add)
    req = _zone_request(zone)
    req.update(op='apply-changes', remove=remove, add=add, dry_run=bool(data.get('dry_run')))
    resp = _write('apply-changes', zone, req, add, remove, data.get('label', ''), data.get('on_behalf_of', ''))
    out = {'dry_run': bool(resp.get('dry_run')), 'changes': resp['changes'], 'records': resp['records']}
    ptr = auto_ptr(zone, resp, data.get('on_behalf_of', ''))
    if ptr:
        out['ptr'] = ptr
    return out


# ---------------------------------------------------------------- settings

DEFAULT_SETTINGS = {'snapshot_max_count': 50, 'snapshot_max_age_days': 90}


def _settings_path():
    return os.path.join(_state_dir(), 'settings.json')


def load_settings():
    """The settings, with defaults for what is missing or invalid.

    delegates: the module ids (dnsapi1) that may add credentials and zones
    (DESIGN.md, Delegated access, phase 2). Empty by default."""
    stored = _read_json(_settings_path(), {})
    out = dict(DEFAULT_SETTINGS)
    out['delegates'] = []
    out['health'] = _health_settings(stored.get('health') if isinstance(stored, dict) else None)
    out['auto_ptr'] = _auto_ptr_zones(stored.get('auto_ptr') if isinstance(stored, dict) else None)
    if isinstance(stored, dict):
        for k in DEFAULT_SETTINGS:
            v = stored.get(k)
            if isinstance(v, int) and not isinstance(v, bool) and v >= 1:
                out[k] = v
        if isinstance(stored.get('delegates'), list):
            out['delegates'] = [d for d in stored['delegates'] if isinstance(d, str) and MODULE_ID_RE.match(d)]
    return out


def _normalize_delegates(values):
    out = []
    for v in values:
        d = str(v).strip().lower()
        if d.startswith('module/'):
            d = d[len('module/'):]
        if not MODULE_ID_RE.match(d):
            raise ActionError('delegates', 'invalid_module_id', str(v))
        if d == os.environ.get('MODULE_ID'):
            raise ActionError('delegates', 'invalid_module_id', str(v), 'dnshelper cannot be its own delegate')
        if d not in out:
            out.append(d)
    if len(out) > MAX_DELEGATES:
        raise ActionError('delegates', 'too_many_delegates')
    return sorted(out)


def configure_module(data):
    """Module-wide settings: snapshot retention, delegates. Missing keys keep
    their value."""
    data = data or {}
    with _ConfigLock():
        settings = load_settings()
        for k in DEFAULT_SETTINGS:
            if k in data:
                settings[k] = data[k]
        if 'delegates' in data:
            settings['delegates'] = _normalize_delegates(data['delegates'])
        if 'health' in data:
            settings['health'] = _normalize_health(data['health'], settings['health'], _load_zones())
        if 'auto_ptr' in data:
            settings['auto_ptr'] = _normalize_auto_ptr(data['auto_ptr'], _load_zones())
        _write_private(_settings_path(), settings)
    for zone in _snapshot_zones():
        prune_snapshots(zone, managed=zone in _load_zones())
    if 'health' in data:
        apply_health_timer()
    return {}


# ---------------------------------------------------------------- zone snapshots

# A snapshot is the zone as it was before a change (or when the administrator
# asked), in state/snapshots/<zone>/<id>.json, id a UTC time stamp. Its
# "changes" are what was done to the zone after it, until the next snapshot.
# See DESIGN.md, Records editor: Snapshots and revert.

SNAPSHOT_ID_RE = re.compile(r'^\d{8}T\d{6}\.\d{6}Z$')


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def _snapshots_root():
    return os.path.join(_state_dir(), 'snapshots')


def _snapshot_dir(zone):
    return os.path.join(_snapshots_root(), zone)


class _SnapshotLock(_ConfigLock):
    def __enter__(self):
        os.makedirs(_state_dir(), exist_ok=True)
        self.f = open(os.path.join(_state_dir(), 'snapshots.lock'), 'w')
        fcntl.flock(self.f, fcntl.LOCK_EX)
        return self


def _snapshot_ids(zone):
    try:
        names = os.listdir(_snapshot_dir(zone))
    except FileNotFoundError:
        return []
    return sorted(n[:-len('.json')] for n in names if n.endswith('.json') and SNAPSHOT_ID_RE.match(n[:-len('.json')]))


def _snapshot_zones():
    try:
        return sorted(d for d in os.listdir(_snapshots_root()) if ZONE_RE.match(d))
    except FileNotFoundError:
        return []


def _snapshot_path(zone, sid):
    if not isinstance(sid, str) or not SNAPSHOT_ID_RE.match(sid):
        raise ActionError('id', 'invalid_snapshot_id', sid)
    return os.path.join(_snapshot_dir(zone), sid + '.json')


def _load_snapshot(zone, sid):
    snap = _read_json(_snapshot_path(zone, sid), None)
    if not isinstance(snap, dict):
        raise ActionError('id', 'snapshot_not_found', sid)
    return snap


# Cloudflare's API stores an "Auto" TTL as 1, served as 300 seconds. The
# helper reads it as 300 since PR #126; snapshots taken before that hold 1.
# Reading them as 300 keeps their diffs (and so reverts) free of a TTL change
# that is not one, and their zone-file exports free of 1-second TTLs. The
# helper never reports a TTL of 1 for Cloudflare now, so no real TTL is
# changed by this. Only reads are mapped: snapshot files stay as stored.
_LEGACY_TTLS = {'cloudflare': {1: 300}}


def _snapshot_records(zone, snap):
    records = snap.get('records', [])
    try:
        provider = _zone_request(zone)['provider']
    except (ActionError, OSError, KeyError, TypeError):
        return records
    legacy = _LEGACY_TTLS.get(provider)
    if not legacy:
        return records
    return [dict(r, ttl=legacy[r['ttl']]) if r.get('ttl') in legacy else r for r in records]


def _records_hash(records):
    rows = sorted([r['name'], r['type'], r.get('ttl', 0), r['data']] for r in records)
    return hashlib.sha256(json.dumps(rows).encode()).hexdigest()


def _sid_time(sid):
    return datetime.datetime.strptime(sid, '%Y%m%dT%H%M%S.%fZ').replace(tzinfo=datetime.timezone.utc)


def save_snapshot(zone, records, kind, action, label='', change=None):
    """Store a snapshot of zone; returns its id. An automatic snapshot equal to
    the latest one is not stored again: the change is added to that one.
    Never raises for a storage problem: a write must not fail because of it."""
    try:
        with _SnapshotLock():
            digest = _records_hash(records)
            ids = _snapshot_ids(zone)
            if kind == 'auto' and ids:
                latest = _read_json(_snapshot_path(zone, ids[-1]), None)
                if isinstance(latest, dict) and latest.get('hash') == digest:
                    if change:
                        latest.setdefault('changes', []).append(change)
                        _write_private(_snapshot_path(zone, ids[-1]), latest)
                    return ids[-1]
            now = _now()
            sid = now.strftime('%Y%m%dT%H%M%S.%fZ')
            while sid in ids or (ids and sid < ids[-1]):
                now += datetime.timedelta(microseconds=1)
                sid = now.strftime('%Y%m%dT%H%M%S.%fZ')
            snap = {'id': sid, 'zone': zone, 'time': now.isoformat(), 'kind': kind, 'action': action,
                    'caller': caller() or '-', 'label': label, 'hash': digest, 'records': records,
                    'changes': [change] if change else []}
            _write_private(_snapshot_path(zone, sid), snap)
            os.chmod(_snapshots_root(), 0o700)
            _prune_locked(zone, managed=True)
            return sid
    except OSError as e:
        print('<4>dnshelper: cannot save a snapshot of %s: %s' % (zone, type(e).__name__), file=sys.stderr)
        return None


def _prune_locked(zone, managed):
    settings = load_settings()
    ids = _snapshot_ids(zone)
    oldest = _now() - datetime.timedelta(days=settings['snapshot_max_age_days'])
    drop = set(ids[:-settings['snapshot_max_count']]) if len(ids) > settings['snapshot_max_count'] else set()
    drop |= {i for i in ids if _sid_time(i) < oldest}
    if managed and ids:
        drop.discard(ids[-1])  # a managed zone keeps its latest snapshot whatever its age
    for i in drop:
        try:
            os.unlink(_snapshot_path(zone, i))
        except FileNotFoundError:
            pass
    if not _snapshot_ids(zone):
        shutil.rmtree(_snapshot_dir(zone), ignore_errors=True)


def prune_snapshots(zone, managed):
    with _SnapshotLock():
        _prune_locked(zone, managed)


def prune_orphan_snapshots():
    """Age out the snapshots of zones no longer managed (removed by
    sync-powerdns, which keeps them in case the zone is adopted again)."""
    managed = _load_zones()
    for zone in _snapshot_zones():
        if zone not in managed:
            prune_snapshots(zone, managed=False)


def remove_snapshots(zone):
    with _SnapshotLock():
        shutil.rmtree(_snapshot_dir(zone), ignore_errors=True)


def _refuse_modules():
    if _restricted():
        raise ActionError('zone', 'not_permitted', '', 'snapshots are for administrators only')


def _managed_zone(data):
    zone = normalize_zone(data['zone'])
    if zone not in _load_zones():
        raise ActionError('zone', 'zone_not_found', zone)
    return zone


def list_snapshots(data):
    _refuse_modules()
    zone = _managed_zone(data)
    out = []
    for sid in reversed(_snapshot_ids(zone)):
        snap = _read_json(_snapshot_path(zone, sid), None)
        if not isinstance(snap, dict):
            continue
        out.append({k: snap.get(k, d) for k, d in (('id', sid), ('time', ''), ('kind', 'auto'), ('action', ''),
                                                  ('caller', '-'), ('label', ''), ('changes', []))})
        out[-1]['records'] = len(snap.get('records', []))
    settings = load_settings()
    return {'zone': zone, 'snapshots': out, 'settings': {k: settings[k] for k in DEFAULT_SETTINGS}}


def get_snapshot(data):
    _refuse_modules()
    zone = _managed_zone(data)
    snap = _load_snapshot(zone, data['id'])
    out = {k: snap.get(k) for k in ('id', 'zone', 'time', 'kind', 'action', 'caller', 'label', 'changes')}
    out['records'] = _snapshot_records(zone, snap)
    return {'snapshot': out}


def create_snapshot(data):
    _refuse_modules()
    zone = _managed_zone(data)
    req = _zone_request(zone)
    req['op'] = 'get-records'
    records = call_helper(req)['records']
    sid = save_snapshot(zone, records, 'manual', 'create-snapshot', label=data.get('label', ''))
    if sid is None:
        raise HelperFailure('the snapshot could not be stored')
    return {'id': sid}


def delete_snapshot(data):
    _refuse_modules()
    zone = _managed_zone(data)
    path = _snapshot_path(zone, data['id'])
    with _SnapshotLock():
        try:
            os.unlink(path)
        except FileNotFoundError:
            raise ActionError('id', 'snapshot_not_found', data['id'])
        if not _snapshot_ids(zone):
            shutil.rmtree(_snapshot_dir(zone), ignore_errors=True)
    return {}


def _rec_key(r):
    data = r.get('data', '')
    if r.get('type') in ('CNAME', 'NS', 'PTR', 'MX', 'SRV'):
        data = data.lower().rstrip('.')
    return (r.get('name', '').lower(), r.get('type'), data)


def diff_snapshot(data):
    """What apply-changes would need to make the zone equal to a snapshot.

    Each row says which callers changed that record since the snapshot was
    taken (from the change history), so the UI can point out records another
    module wrote and that a revert would undo."""
    _refuse_modules()
    zone = _managed_zone(data)
    snap = _load_snapshot(zone, data['id'])
    req = _zone_request(zone)
    req.update(op='diff-records', records=_snapshot_records(zone, snap))
    changes = call_helper(req)['changes']
    touched = {}
    for sid in _snapshot_ids(zone):
        if sid < data['id']:
            continue
        later = _read_json(_snapshot_path(zone, sid), None) or {}
        for c in later.get('changes', []):
            for r in c.get('add', []) + c.get('remove', []):
                touched.setdefault(_rec_key(r), set()).add(c.get('caller', '-'))
    rows = lambda recs: [{'record': r, 'changed_by': sorted(touched.get(_rec_key(r), ()))} for r in recs]
    return {'id': data['id'], 'remove': rows(changes['remove']), 'add': rows(changes['add'])}


# ---------------------------------------------------------------- record owners

# Which modules wrote which record, in state/owners/<zone>.json, so that the
# Records page can say so, warn before an administrator changes it, and point
# out records left behind by a module that was removed. Kept up to date by
# every successful write through dnshelper:
# - a module that adds a record, or asks for one that is already there,
#   becomes one of its writers ("callers"; a moved or cloned module that
#   writes the same records claims them this way);
# - any removal (by anyone) forgets the record;
# - an administrator's addition has no writer.
# When a module is removed (event module-removed), it is dropped from every
# record's writers; a record left with none is "orphaned" and keeps the
# removed module in "removed" until the administrator deletes or keeps it.
# Nothing is deleted automatically (decision 2026-11-07). Records written
# before this existed have no entry. See DESIGN.md, Records editor.

def _owners_root():
    return os.path.join(_state_dir(), 'owners')


def _owners_path(zone):
    return os.path.join(_owners_root(), zone + '.json')


def _owner_key(r):
    return '|'.join(_rec_key(r))


def _owner_entry(e):
    """An owners entry in the current form (callers and removed lists)."""
    callers = e.get('callers')
    if not isinstance(callers, list):
        callers = [e['caller']] if isinstance(e.get('caller'), str) else []
    removed = e.get('removed') if isinstance(e.get('removed'), list) else []
    return {'name': e.get('name', ''), 'type': e.get('type', ''), 'data': e.get('data', ''),
            'callers': callers, 'removed': removed, 'time': e.get('time', '')}


def load_owners(zone):
    data = _read_json_or_none(_owners_path(zone))
    owners = data.get('records') if isinstance(data, dict) else None
    if not isinstance(owners, dict):
        return {}
    return {k: _owner_entry(v) for k, v in owners.items() if isinstance(v, dict)}


def record_owners(zone, changes, claimed=(), claim=True):
    """Update the owners of zone after a successful write. Never raises.

    claim=False (a write on behalf of someone else) only forgets removed
    records, as an administrator's write does."""
    who = caller()
    try:
        with _SnapshotLock():
            owners = load_owners(zone)
            before = json.dumps(owners, sort_keys=True)
            for r in changes.get('remove', []):
                owners.pop(_owner_key(r), None)
            if claim and who.startswith('module/'):
                for r in list(changes.get('add', [])) + list(claimed or []):
                    if not r.get('type') or not r.get('data'):
                        continue
                    e = owners.setdefault(_owner_key(r), {
                        'name': r['name'], 'type': r['type'], 'data': r['data'],
                        'callers': [], 'removed': [], 'time': ''})
                    if who not in e['callers']:
                        e['callers'].append(who)
                    e['time'] = _now().isoformat()
            if json.dumps(owners, sort_keys=True) != before:
                _write_private(_owners_path(zone), {'records': owners})
    except OSError as e:
        print('<4>dnshelper: cannot record the owners of %s: %s' % (zone, type(e).__name__), file=sys.stderr)


def forget_module(module_id):
    """A module was removed: drop it from every record's writers. Returns the
    number of records it leaves with no writer (orphaned), per zone."""
    who = 'module/' + module_id
    orphaned = {}
    try:
        names = os.listdir(_owners_root())
    except FileNotFoundError:
        return orphaned
    with _SnapshotLock():
        for fn in sorted(names):
            zone = fn[:-len('.json')] if fn.endswith('.json') else ''
            if not ZONE_RE.match(zone):
                continue
            owners = load_owners(zone)
            changed = False
            for e in owners.values():
                if who in e['callers']:
                    e['callers'].remove(who)
                    if who not in e['removed']:
                        e['removed'].append(who)
                    changed = True
                    if not e['callers']:
                        orphaned[zone] = orphaned.get(zone, 0) + 1
            if changed:
                _write_private(_owners_path(zone), {'records': owners})
    return orphaned


def remove_owners(zone):
    try:
        os.unlink(_owners_path(zone))
    except FileNotFoundError:
        pass


def release_records(data):
    """The administrator keeps records of removed modules: forget their
    writers, so that they are ordinary records (administrators only)."""
    _refuse_modules()
    zone = _managed_zone(data)
    with _SnapshotLock():
        owners = load_owners(zone)
        n = 0
        for r in data['records']:
            if owners.pop(_owner_key(r), None) is not None:
                n += 1
        if n:
            _write_private(_owners_path(zone), {'records': owners})
    return {'released': n}


def list_owners(data):
    """The records of a zone that a module wrote. A module sees only the
    records its rules let it read, and needs a rule for the zone."""
    zone = _managed_zone(data)
    owners = sorted(load_owners(zone).values(), key=lambda o: (o['name'], o['type'], o['data']))
    if _restricted():
        rules = _rules_for(zone)
        if not rules:
            raise ActionError('zone', 'not_permitted', zone, 'this module may not read zone %s' % zone)
        owners = [o for o in owners if _may(rules, o['name'], o['type'], write=False)]
    return {'zone': zone, 'owners': owners}


# ---------------------------------------------------------------- propagation

def check_propagation(data):
    """Ask the zone's authoritative name servers for one name and type and
    compare with the records at the DNS host. Reads only; queries go from
    the node to the name servers. A module needs a rule that lets it read
    that name and type."""
    zone = _managed_zone(data)
    if _restricted() and not _may(_rules_for(zone), data['name'], data['type'], write=False):
        what = '%s %s' % (data['name'], data['type'].upper())
        raise ActionError('name', 'not_permitted', what, 'the policy does not let this module read %s in %s' % (what, zone))
    req = _zone_request(zone)
    req.update(op='check-propagation', filter={'name': data['name'], 'type': data['type']})
    resp = call_helper(req)
    return {'zone': zone, 'name': data['name'], 'type': data['type'].upper(), 'records': resp['records'],
            'servers_from': resp.get('servers_from', ''), 'servers': resp.get('servers') or []}


# ---------------------------------------------------------------- reverse DNS

# The audit of PTR records against the managed A and AAAA records (DESIGN.md,
# Reverse DNS). Reverse names agree with ui/src/lib/reverse.js: the cases in
# tests/unit/reverse_cases.json are checked against both.

AUDIT_WORKERS = 4
AUDIT_ORDER = ('different', 'missing', 'stale', 'shared', 'unknown', 'unmanaged', 'ok')


def reverse_name(rtype, address):
    """The PTR owner name of an A or AAAA record's address, without final
    dot, or '' when the address does not fit the type."""
    a = (address or '').strip()
    if '%' in a:  # a scope (fe80::1%eth0) is not part of an address record
        return ''
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:  # also an IPv4 part with a leading zero (010): octal or not
        return ''
    if (rtype, ip.version) not in (('A', 4), ('AAAA', 6)):
        return ''
    return ip.reverse_pointer


def address_of(name):
    """The address a reverse name stands for, or '' (a partial name, or not
    a reverse name)."""
    labels = name.lower().split('.')
    if labels[-2:] == ['in-addr', 'arpa'] and len(labels) == 6:
        try:
            return str(ipaddress.IPv4Address('.'.join(reversed(labels[:4]))))
        except ValueError:
            return ''
    if labels[-2:] == ['ip6', 'arpa'] and len(labels) == 34 and all(re.match(r'^[0-9a-f]$', x) for x in labels[:32]):
        nibbles = ''.join(reversed(labels[:32]))
        return str(ipaddress.IPv6Address(int(nibbles, 16)))
    return ''


def _host(s):
    return (s or '').strip().lower().rstrip('.')


def _absolute(name, zone):
    return zone if name == '@' else '%s.%s' % (name.lower(), zone)


def _relative(name, zone):
    return '@' if name == zone else name[:-(len(zone) + 1)]


def _zone_of(name, zones):
    """The longest of zones that contains name, or ''."""
    best = ''
    for z in zones:
        if (name == z or name.endswith('.' + z)) and len(z) > len(best):
            best = z
    return best


def _reverse_zones():
    """Managed zones under .arpa whose DNS host takes PTR records."""
    zones = _load_zones()
    arpa = [z for z in zones if z.endswith('.arpa')]
    if not arpa:
        return []
    providers = _providers()
    out = []
    for z in arpa:
        try:
            prov = _load_credential(zones[z]['credential'])['provider']
        except Exception:
            continue
        if 'PTR' in (providers.get(prov) or {}).get('types', []):
            out.append(z)
    return sorted(out)


def _read_zone(zone):
    req = _zone_request(zone)
    req['op'] = 'get-records'
    return call_helper(req)['records']


def _read_zones(zones):
    """{zone: records} for the zones that could be read, and the errors of
    the others. Never says why beyond the error code: messages may echo what
    a DNS host sent."""
    from concurrent.futures import ThreadPoolExecutor
    records, errors = {}, []

    def one(z):
        try:
            return z, _read_zone(z), None
        except ActionError as e:
            return z, None, e.entry['error']
        except HelperFailure:
            return z, None, 'provider_error'

    with ThreadPoolExecutor(max_workers=AUDIT_WORKERS) as pool:
        for z, recs, err in pool.map(one, sorted(zones)):
            if err:
                errors.append({'zone': z, 'error': err})
            else:
                records[z] = recs
    return records, errors


def audit_ptr(data):
    """Compare the PTR records of a managed reverse zone with the A and AAAA
    records of every managed forward zone. Reads only; writes nothing. The
    findings carry the fix the Records page offers (ticked or not)."""
    _refuse_modules()
    rz = _managed_zone(data)
    reverse = _reverse_zones()
    if rz not in reverse:
        raise ActionError('zone', 'not_reverse_zone', rz,
                          'not a reverse zone (under .arpa) at a DNS host that takes PTR records')
    forward = [z for z in _load_zones() if not z.endswith('.arpa')]
    read, errors = _read_zones(forward + [rz])
    errors = [e for e in errors if e['zone'] != rz]
    if rz not in read:
        # the zone under audit must be readable: its error, as for any read
        read[rz] = _read_zone(rz)
    unread = {e['zone'] for e in errors}

    # address -> hosts that have it, and the TTL of the first such record
    hosts, ttls = {}, {}
    for z in forward:
        for r in read.get(z, []):
            if r['type'] not in ('A', 'AAAA') or '*' in r['name']:
                continue
            rev = reverse_name(r['type'], r['data'])
            if not rev or _zone_of(rev, reverse) != rz:
                continue
            h = _host(_absolute(r['name'], z))
            hosts.setdefault(rev, [])
            if h not in hosts[rev]:
                hosts[rev].append(h)
            ttls.setdefault(rev, r.get('ttl', 0))

    # reverse name -> PTR records in the zone
    ptrs = {}
    for r in read[rz]:
        if r['type'] == 'PTR':
            ptrs.setdefault(_absolute(r['name'], rz), []).append(r)

    def ptr_rec(rev, target, ttl):
        return {'name': _relative(rev, rz), 'type': 'PTR', 'ttl': ttl, 'data': target + '.'}

    findings = []
    for rev in sorted(hosts):
        hs = sorted(hosts[rev])
        have = ptrs.get(rev, [])
        values = [_host(p['data']) for p in have]
        f = {'name': _relative(rev, rz), 'address': address_of(rev), 'hosts': hs,
             'ptr': [p['data'] for p in have], 'fix': None, 'ticked': False}
        if len(hs) > 1:
            f['status'] = 'ok' if len(values) == 1 and values[0] in hs else 'shared'
        elif not have:
            f.update(status='missing', ticked=True,
                     fix={'remove': [], 'add': [ptr_rec(rev, hs[0], ttls[rev])]})
        elif values == hs:
            f['status'] = 'ok'
        else:
            f.update(status='different', ticked=True,
                     fix={'remove': have, 'add': [ptr_rec(rev, hs[0], have[0].get('ttl') or ttls[rev])]})
        findings.append(f)

    # PTR records at names no managed address has
    for rev in sorted(set(ptrs) - set(hosts)):
        for p in ptrs[rev]:
            target = _host(p['data'])
            fz = _zone_of(target, forward)
            f = {'name': p['name'], 'address': address_of(rev), 'hosts': [], 'ptr': [p['data']],
                 'fix': None, 'ticked': False}
            if not fz:
                f['status'] = 'unmanaged'
            elif fz in unread:
                f['status'] = 'unknown'
            else:
                f.update(status='stale', fix={'remove': [p], 'add': []})
            findings.append(f)

    findings.sort(key=lambda f: (AUDIT_ORDER.index(f['status']), f['address'] or f['name']))
    counts = {s: sum(1 for f in findings if f['status'] == s) for s in AUDIT_ORDER}
    return {'zone': rz, 'findings': findings, 'counts': counts, 'errors': errors}


# ---------------------------------------------------------------- automatic PTR records

# auto_ptr (settings.json): forward zones whose A and AAAA changes also update
# the PTR records in the managed reverse zones, whoever made them (DESIGN.md,
# Reverse DNS, part 2). Stricter than the Records page: a PTR is added only
# where there is none, and removed only when it points to the host that lost
# the address. The forward change stands whatever happens to the reverse one.

AUTO_PTR_LABEL = 'Automatic PTR for %s'


def _auto_ptr_zones(stored):
    if not isinstance(stored, list):
        return []
    return sorted({z for z in stored if isinstance(z, str) and ZONE_RE.match(z) and not z.endswith('.arpa')})


def _zone_delegate(zone, zones):
    try:
        return _delegated_to(_load_credential(zones[zone]['credential']))
    except Exception:
        return ''


def _normalize_auto_ptr(values, zones):
    out = set()
    for z in values:
        name = normalize_zone(z)
        if name not in zones:
            raise ActionError('auto_ptr', 'zone_not_found', name)
        if name.endswith('.arpa'):
            raise ActionError('auto_ptr', 'reverse_zone', name, 'automatic PTR records are set for forward zones')
        if _zone_delegate(name, zones):
            raise ActionError('auto_ptr', 'delegated', name,
                              'zone %s belongs to %s: take its credential over first' % (name, _zone_delegate(name, zones)))
        out.add(name)
    return sorted(out)


def remove_auto_ptr(zone):
    """remove-zone: the zone leaves the auto_ptr list."""
    settings = load_settings()
    if zone in settings['auto_ptr']:
        settings['auto_ptr'].remove(zone)
        _write_private(_settings_path(), settings)


def _address_records(records, zone):
    """{(host, type, address): ttl} of the A and AAAA records among records,
    without wildcard names."""
    out = {}
    for r in records:
        if r.get('type') not in ('A', 'AAAA') or '*' in r.get('name', ''):
            continue
        if not reverse_name(r['type'], r.get('data', '')):
            continue
        addr = str(ipaddress.ip_address(r['data'].strip()))
        out[(_host(_absolute(r['name'], zone)), r['type'], addr)] = r.get('ttl', 0)
    return out


def auto_ptr(zone, resp, on_behalf_of=''):
    """After a successful write to zone: update the PTR records its address
    changes call for. Returns the 'ptr' output, or None when nothing was due."""
    if resp.get('dry_run') or zone not in load_settings()['auto_ptr']:
        return None
    zones = _load_zones()
    if zone not in zones or _zone_delegate(zone, zones):
        return None
    added = _address_records(resp['changes'].get('add', []), zone)
    removed = _address_records(resp['changes'].get('remove', []), zone)
    # a record removed and added again with the same address is no change (a TTL edit)
    added, removed = ({k: v for k, v in a.items() if k not in b} for a, b in ((added, removed), (removed, added)))
    if not added and not removed:
        return None
    reverse = _reverse_zones()
    plans = {}  # reverse zone -> {'remove': [(rev, host)], 'add': [(rev, host, address, ttl)]}
    for (host, rtype, addr), _ in sorted(removed.items()):
        rev = reverse_name(rtype, addr)
        rz = _zone_of(rev, reverse)
        if rz:
            plans.setdefault(rz, {'remove': [], 'add': []})['remove'].append((rev, host))
    for (host, rtype, addr), ttl in sorted(added.items()):
        rev = reverse_name(rtype, addr)
        rz = _zone_of(rev, reverse)
        if rz:
            plans.setdefault(rz, {'remove': [], 'add': []})['add'].append((rev, host, addr, ttl))
    if not plans:
        return None
    out = {'changed': [], 'skipped': [], 'errors': []}
    for rz in sorted(plans):
        try:
            current = _read_zone(rz)
        except ActionError as e:
            out['errors'].append({'zone': rz, 'error': e.entry['error']})
            continue
        except HelperFailure:
            out['errors'].append({'zone': rz, 'error': 'provider_error'})
            continue
        ptrs = {}
        for r in current:
            if r['type'] == 'PTR':
                ptrs.setdefault(_absolute(r['name'], rz), []).append(r)
        remove, add = [], []
        for rev, host in plans[rz]['remove']:
            for p in ptrs.get(rev, []):
                if _host(p['data']) == host and p not in remove:
                    remove.append(p)
        for rev, host, addr, ttl in plans[rz]['add']:
            left = [p['data'] for p in ptrs.get(rev, []) if p not in remove]
            left += [a['data'] for a in add if _absolute(a['name'], rz) == rev]
            if not left:
                add.append({'name': _relative(rev, rz), 'type': 'PTR', 'ttl': ttl, 'data': host + '.'})
            elif any(_host(v) != host for v in left):
                out['skipped'].append({'zone': rz, 'name': _relative(rev, rz), 'address': addr, 'host': host,
                                       'reason': 'points_elsewhere', 'ptr': left})
        if not remove and not add:
            continue
        req = _zone_request(rz)
        req.update(op='apply-changes', remove=remove, add=add, dry_run=False)
        try:
            done = _write('apply-changes', rz, req, add, remove, AUTO_PTR_LABEL % zone, on_behalf_of)
        except ActionError as e:
            out['errors'].append({'zone': rz, 'error': e.entry['error']})
            continue
        except HelperFailure:
            out['errors'].append({'zone': rz, 'error': 'provider_error'})
            continue
        out['changed'].append({'zone': rz, 'add': done['changes']['add'], 'remove': done['changes']['remove']})
    if not (out['changed'] or out['skipped'] or out['errors']):
        return None
    return out


# ---------------------------------------------------------------- zone health checks

# Scheduled checks of the zones the administrator chose (DESIGN.md, Zone health
# checks): the Go helper asks the DNS servers and reports what it saw in this
# run; here a status changes only after `threshold` runs in a row agree.
# state/health.json (not backed up) keeps the statuses; state/watches/<zone>.json
# (backed up) the records modules asked to watch.

HEALTH_DEFAULTS = {'interval': 10, 'threshold': 3, 'zones': []}
HEALTH_LIMITS = {'interval': (5, 1440), 'threshold': (1, 10)}
HEALTH_STATUSES = ('ok', 'unknown', 'warning', 'failed')  # from best to worst
HEALTH_CHECKS = ('delegation', 'servers', 'serial', 'dnssec')
HEALTH_EVENT = 'dnshelper-zone-health-changed'
HEALTH_TIMER = 'dnshelper-health.timer'
HEALTH_HELPER_TIMEOUT = 300
MAX_WATCHES = 200
WATCH_NAME_RE = re.compile(r'^(@|[a-z0-9_*]([a-z0-9._-]*[a-z0-9_])?)$')
WATCH_TYPE_RE = re.compile(r'^[A-Z0-9]{1,10}$')


def _health_settings(stored):
    """The health setting, with defaults for what is missing or invalid."""
    out = {'interval': HEALTH_DEFAULTS['interval'], 'threshold': HEALTH_DEFAULTS['threshold'], 'zones': []}
    if isinstance(stored, dict):
        for k, (lo, hi) in HEALTH_LIMITS.items():
            v = stored.get(k)
            if isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi:
                out[k] = v
        if isinstance(stored.get('zones'), list):
            out['zones'] = sorted({z for z in stored['zones'] if isinstance(z, str) and ZONE_RE.match(z)})
    return out


def _normalize_health(data, current, zones):
    """configure-module's health input: keys left out keep their value."""
    out = dict(current)
    for k, (lo, hi) in HEALTH_LIMITS.items():
        if k in data:
            v = data[k]
            if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
                raise ActionError('health.' + k, 'out_of_range', str(v))
            out[k] = v
    if 'zones' in data:
        wanted = set()
        for z in data['zones']:
            name = normalize_zone(z)
            if name not in zones:
                raise ActionError('health.zones', 'zone_not_found', name)
            wanted.add(name)
        out['zones'] = sorted(wanted)
    return out


def _systemctl(*args):
    return subprocess.run(['systemctl', '--user'] + list(args), capture_output=True, text=True)


def apply_health_timer():
    """Run the timer only while some zone is checked. Never raises: settings are
    saved already, and the next configure, update or restore tries again."""
    on = bool(load_settings()['health']['zones'])
    try:
        p = _systemctl('enable' if on else 'disable', '--now', HEALTH_TIMER)
        if p.returncode != 0:
            raise OSError(p.stderr.strip()[:200])
    except OSError as e:
        print('<4>dnshelper: cannot %s %s: %s' % ('start' if on else 'stop', HEALTH_TIMER, e), file=sys.stderr)


def _health_path():
    return os.path.join(_state_dir(), 'health.json')


def forget_health_results():
    """After a clone or move: the copied results were measured from another
    node. Every zone is then 'unknown' until enough runs here agree."""
    try:
        os.remove(_health_path())
    except FileNotFoundError:
        pass


def _watches_root():
    return os.path.join(_state_dir(), 'watches')


def _watches_path(zone):
    return os.path.join(_watches_root(), zone + '.json')


def _load_health():
    data = _read_json_or_none(_health_path())
    if not isinstance(data, dict) or not isinstance(data.get('zones'), dict):
        data = {'zones': {}}
    return data


def _worst(statuses):
    """The worst status that has a result. 'unknown' only when nothing has one
    yet, so a check still waiting for its first agreed runs (a record a module
    just asked to watch) does not move a zone that is ok."""
    known = [s for s in statuses if s in HEALTH_STATUSES and s != 'unknown']
    return max(known, key=HEALTH_STATUSES.index) if known else 'unknown'


def _zone_health_status(zone, health=None):
    """The zone's status for has-zone, list-zones and get-configuration: None
    when the zone is not checked, 'unknown' until enough runs agreed."""
    if zone is None or zone not in load_settings()['health']['zones']:
        return None
    entry = (health or _load_health())['zones'].get(zone)
    return entry.get('status', 'unknown') if isinstance(entry, dict) else 'unknown'


def _watch_key(r):
    return '|'.join(_rec_key({'name': r['name'], 'type': r['type'], 'data': r.get('data', '')}))


def load_watches(zone):
    data = _read_json_or_none(_watches_path(zone))
    recs = data.get('records') if isinstance(data, dict) else None
    if not isinstance(recs, dict):
        return {}
    out = {}
    for k, e in recs.items():
        if isinstance(e, dict) and isinstance(e.get('callers'), list) and e.get('name') and e.get('type'):
            out[k] = {'name': e['name'], 'type': e['type'], 'data': e.get('data', ''),
                      'callers': [c for c in e['callers'] if isinstance(c, str)]}
    return out


def _watch_records_input(data):
    out = []
    for r in data['records']:
        name = r['name'].strip().lower().rstrip('.') or '@'
        if name.endswith('.' + data['zone']) or name == data['zone']:
            raise ActionError('records', 'invalid_name', r['name'], 'give names relative to the zone, "@" for the apex')
        rtype = r['type'].strip().upper()
        if not WATCH_NAME_RE.match(name):
            raise ActionError('records', 'invalid_name', r['name'])
        if not WATCH_TYPE_RE.match(rtype) or rtype in ('SOA', 'ANY', 'AXFR', 'IXFR'):
            raise ActionError('records', 'invalid_type', r['type'])
        out.append({'name': name, 'type': rtype, 'data': (r.get('data') or '').strip()})
    return out


def _watchable_zone(data):
    zone = normalize_zone(data['zone'])
    if zone not in _load_zones() or (_restricted() and not _rules_for(zone)):
        raise ActionError('zone', 'not_permitted' if _restricted() else 'zone_not_found', zone)
    data['zone'] = zone
    return zone


def watch_records(data):
    """A module asks dnshelper to check records on the health timer. It may watch
    only what its rules let it read. Checks run only in zones the administrator
    turned them on for (get-zone-health says enabled: false otherwise)."""
    zone = _watchable_zone(data)
    recs = _watch_records_input(data)
    if _restricted():
        rules = _rules_for(zone)
        for r in recs:
            if not _may(rules, r['name'], r['type'], write=False):
                what = '%s %s' % (r['name'], r['type'])
                raise ActionError('records', 'not_permitted', what,
                                  'the policy does not let this module read %s in %s' % (what, zone))
    who = caller() or 'admin'
    with _SnapshotLock():
        watches = load_watches(zone)
        added = 0
        for r in recs:
            e = watches.setdefault(_watch_key(r), dict(r, callers=[]))
            if who not in e['callers']:
                e['callers'].append(who)
                added += 1
        if len(watches) > MAX_WATCHES:
            raise ActionError('records', 'too_many_watches', zone, 'at most %d watched records per zone' % MAX_WATCHES)
        _write_private(_watches_path(zone), {'records': watches})
    return {'zone': zone, 'watched': added, 'enabled': zone in load_settings()['health']['zones']}


def unwatch_records(data):
    """Stop watching records: the caller's own watches only."""
    zone = _watchable_zone(data)
    recs = _watch_records_input(data)
    who = caller() or 'admin'
    removed = 0
    with _SnapshotLock():
        watches = load_watches(zone)
        for r in recs:
            e = watches.get(_watch_key(r))
            if e and who in e['callers']:
                e['callers'].remove(who)
                removed += 1
                if not e['callers']:
                    del watches[_watch_key(r)]
        if removed:
            _write_private(_watches_path(zone), {'records': watches})
    return {'zone': zone, 'unwatched': removed}


def forget_watcher(module_id):
    """A module was removed: drop its watches. Returns the zones changed."""
    who = 'module/' + module_id
    changed = []
    try:
        names = os.listdir(_watches_root())
    except FileNotFoundError:
        return changed
    with _SnapshotLock():
        for fn in sorted(names):
            zone = fn[:-len('.json')] if fn.endswith('.json') else ''
            if not ZONE_RE.match(zone):
                continue
            watches = load_watches(zone)
            hit = False
            for k in list(watches):
                if who in watches[k]['callers']:
                    watches[k]['callers'].remove(who)
                    hit = True
                    if not watches[k]['callers']:
                        del watches[k]
            if hit:
                _write_private(_watches_path(zone), {'records': watches})
                changed.append(zone)
    return changed


def remove_health(zone):
    """remove-zone: the zone's watches and health go with it, and it leaves the
    checked zones."""
    try:
        os.unlink(_watches_path(zone))
    except FileNotFoundError:
        pass
    settings = load_settings()
    if zone in settings['health']['zones']:
        settings['health']['zones'].remove(zone)
        _write_private(_settings_path(), settings)
        apply_health_timer()


def _advance(entry, raw, now, threshold):
    """Hysteresis: the status moves to the raw result only after `threshold`
    runs in a row gave it. Returns True when the status changed."""
    status = raw.get('status') if raw.get('status') in HEALTH_STATUSES else 'unknown'
    entry.setdefault('status', 'unknown')
    entry.setdefault('changed', None)
    entry['last_result'] = status
    entry['message'] = raw.get('message', '')
    entry['details'] = raw.get('details') or []
    entry['checked'] = now
    if status == entry['status']:
        entry.pop('pending', None)
        return False
    pending = entry.get('pending')
    if isinstance(pending, dict) and pending.get('status') == status:
        pending['count'] = pending.get('count', 0) + 1
    else:
        pending = entry['pending'] = {'status': status, 'count': 1}
    if pending['count'] >= threshold:
        entry['status'], entry['changed'] = status, now
        entry.pop('pending', None)
        return True
    return False


class _HealthLock:
    """One health run at a time; a run that finds the lock taken skips."""

    def __enter__(self):
        os.makedirs(_state_dir(), exist_ok=True)
        self.f = open(os.path.join(_state_dir(), 'health.lock'), 'w')
        try:
            fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.f.close()
            return None
        return self

    def __exit__(self, *exc):
        if not self.f.closed:
            self.f.close()


def _publish_health(agent, zone, status, previous):
    try:
        agent.redis_connect(privileged=True).publish(
            '%s/event/%s' % (os.environ['AGENT_ID'], HEALTH_EVENT),
            json.dumps({'zone': zone, 'status': status, 'previous': previous}))
    except Exception:
        _log('SD_WARNING', 'cannot publish %s for %s' % (HEALTH_EVENT, zone))


def run_health_check(agent=None, force=False):
    """One run of the health timer. Returns the state written, or None when no
    run was due (or another is in progress)."""
    agent = agent or _agent()
    settings = load_settings()['health']
    managed = _load_zones()
    zones = [z for z in settings['zones'] if z in managed]
    with _HealthLock() as lock:
        if lock is None:
            return None
        state = _load_health()
        now_dt = _now()
        now = now_dt.isoformat()
        last = state.get('last_run')
        if not force and isinstance(last, str):
            try:
                due = datetime.datetime.fromisoformat(last) + datetime.timedelta(minutes=settings['interval'], seconds=-30)
                if now_dt < due:
                    return None
            except ValueError:
                pass
        state['last_run'] = now
        state['zones'] = {z: e for z, e in state['zones'].items() if z in zones and isinstance(e, dict)}
        if not zones:
            _write_private(_health_path(), state)
            return state
        watched = {z: sorted(load_watches(z).values(), key=lambda r: (r['name'], r['type'], r['data'])) for z in zones}
        req = {'op': 'check-health', 'health': [
            {'zone': z, 'records': [{'name': r['name'], 'type': r['type'], 'ttl': 0, 'data': r['data']}
                                    for r in watched[z]]} for z in zones]}
        try:
            report = call_helper(req, timeout=HEALTH_HELPER_TIMEOUT)['health']
        except (HelperFailure, ActionError, KeyError) as e:
            _log('SD_ERR', 'health check failed: %s' % e)
            return None
        results = {r['zone']: r for r in report.get('zones') or []}
        node_down = report.get('node_dns') != 'ok' or (
            len(zones) >= 2 and all(results.get(z, {}).get('checks', {}).get('servers', {}).get('status') == 'failed'
                                    for z in zones))
        if node_down:
            if state.get('node_dns') != 'unreachable':
                _log('SD_WARNING', 'health check: this node cannot reach DNS; no zone status was changed')
            state['node_dns'] = 'unreachable'
            _write_private(_health_path(), state)
            return state
        if state.get('node_dns') == 'unreachable':
            _log('SD_INFO', 'health check: this node reaches DNS again')
        state['node_dns'], state['ipv6'] = 'ok', bool(report.get('ipv6'))
        events = []
        for z in zones:
            res = results.get(z)
            if not res:
                continue
            entry = state['zones'].setdefault(z, {'status': 'unknown', 'changed': None, 'checks': {}, 'records': {}})
            entry.setdefault('checks', {})
            old_records = entry.get('records') if isinstance(entry.get('records'), dict) else {}
            entry['records'] = {}
            changes = []
            for name in HEALTH_CHECKS:
                c = entry['checks'].setdefault(name, {})
                if _advance(c, res['checks'].get(name, {}), now, settings['threshold']):
                    changes.append('%s %s' % (name, c['status']))
            for w, r in zip(watched[z], res.get('records') or []):
                k = _watch_key(w)
                c = old_records.get(k) if isinstance(old_records.get(k), dict) else {}
                c.update({'name': w['name'], 'type': w['type'], 'data': w['data']})
                if _advance(c, r, now, settings['threshold']):
                    changes.append('%s %s %s' % (w['name'], w['type'], c['status']))
                c['servers'] = r.get('servers') or []
                entry['records'][k] = c
            statuses = [c['status'] for c in entry['checks'].values()]
            statuses += [c['status'] for c in entry['records'].values()]
            previous = entry.get('status', 'unknown')
            entry['status'] = _worst(statuses)
            entry['checked'] = now
            if entry['status'] != previous:
                entry['changed'] = now
                events.append((z, entry['status'], previous))
                _log('SD_WARNING' if entry['status'] in ('warning', 'failed') else 'SD_INFO',
                     'health of %s: %s -> %s (%s)' % (z, previous, entry['status'], ', '.join(changes) or 'watched records changed'))
        _write_private(_health_path(), state)
    for z, status, previous in events:
        _publish_health(agent, z, status, previous)
    return state


def _health_view(entry):
    out = {k: entry.get(k) for k in ('status', 'last_result', 'checked', 'changed', 'message')}
    out['details'] = entry.get('details') or []
    return out


def get_zone_health(data):
    """The health of the zones the caller may read: per check, and the watched
    records (a module sees the ones it watches; administrators see all)."""
    zones = _load_zones()
    if data.get('zone'):
        wanted = [normalize_zone(data['zone'])]
        if wanted[0] not in zones or (_restricted() and not _rules_for(wanted[0])):
            raise ActionError('zone', 'not_permitted' if _restricted() else 'zone_not_found', wanted[0])
    else:
        wanted = [z for z in sorted(zones) if not _restricted() or _rules_for(z)]
    settings = load_settings()['health']
    health = _load_health()
    who = caller() or 'admin'
    out = []
    for z in wanted:
        enabled = z in settings['zones']
        entry = health['zones'].get(z) if enabled else None
        entry = entry if isinstance(entry, dict) else {}
        checks = {n: _health_view(c) for n, c in (entry.get('checks') or {}).items() if isinstance(c, dict)}
        results = entry.get('records') if isinstance(entry.get('records'), dict) else {}
        records = []
        for k, w in sorted(load_watches(z).items()):
            if _restricted() and who not in w['callers']:
                continue
            r = {'name': w['name'], 'type': w['type'], 'data': w['data']}
            res = results.get(k) if enabled else None
            r.update(_health_view(res) if isinstance(res, dict) else
                     {'status': 'unknown' if enabled else None, 'last_result': None, 'checked': None,
                      'changed': None, 'message': '', 'details': []})
            r['servers'] = res.get('servers', []) if isinstance(res, dict) else []
            if not _restricted():
                r['callers'] = w['callers']
            records.append(r)
        out.append({'zone': z, 'enabled': enabled,
                    'status': entry.get('status', 'unknown') if enabled else None,
                    'checked': entry.get('checked'), 'changed': entry.get('changed'),
                    'checks': checks, 'records': records})
    return {'node_dns': health.get('node_dns', 'unknown'), 'ipv6': bool(health.get('ipv6')),
            'checked': health.get('last_run'), 'interval': settings['interval'],
            'threshold': settings['threshold'], 'zones': out}


# ---------------------------------------------------------------- zone files

def export_zone(data):
    """The zone, or one of its snapshots, as a BIND zone file (administrators only)."""
    _refuse_modules()
    zone = _managed_zone(data)
    if data.get('snapshot'):
        snap = _load_snapshot(zone, data['snapshot'])
        req = {'op': 'export-zone', 'zone': zone, 'records': _snapshot_records(zone, snap)}
        name = '%s-%s.zone' % (zone, data['snapshot'])
    else:
        req = _zone_request(zone)
        req['op'] = 'export-zone'
        name = '%s.zone' % zone
    return {'zone': zone, 'filename': name, 'text': call_helper(req)['text']}


def import_zone(data):
    """Plan an import: what apply-changes would have to remove and add.

    mode "add" only adds what the zone lacks; "replace" also removes what the
    file lacks. Writes nothing: the Records page adds the result to its
    pending changes. SOA, the zone's own NS records and names outside the
    zone are left out and reported in skipped."""
    _refuse_modules()
    zone = _managed_zone(data)
    # parsing needs no provider: no credentials in this request
    parsed = call_helper({'op': 'parse-zone', 'zone': zone, 'text': data['text']})
    req = _zone_request(zone)
    req.update(op='diff-records', records=parsed['records'])
    if data.get('mode', 'add') == 'add':
        req['mode'] = 'add'
    changes = call_helper(req)['changes']
    return {'zone': zone, 'parsed': len(parsed['records']), 'skipped': parsed.get('skipped') or [],
            'add': changes['add'], 'remove': changes['remove']}


# ---------------------------------------------------------------- ns8-powerdns adoption

POWERDNS_SERVICE = 'powerdns-api'
POWERDNS_FIELDS = ('api_url', 'api_key', 'server_id')


def _agent():
    import agent  # only present on a node
    import agent.tasks  # a submodule: not loaded by "import agent"
    return agent


def _log(level, message):
    print(getattr(_agent(), level) + 'dnshelper: ' + message, file=sys.stderr)


class _SyncLock:
    """One sync at a time: an event and a click on Sync must not interleave."""

    def __enter__(self):
        os.makedirs(_state_dir(), exist_ok=True)
        self.f = open(os.path.join(_state_dir(), 'sync.lock'), 'w')
        fcntl.flock(self.f, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        self.f.close()


def _managed_credentials():
    """{credential id: owner} of the credentials sync_powerdns() created."""
    out = {}
    if os.path.isdir(_cred_dir()):
        for fn in os.listdir(_cred_dir()):
            cid = fn[:-len('.json')]
            if fn.endswith('.json') and ID_RE.match(cid):
                owner = _managed_by(_read_json(os.path.join(_cred_dir(), fn), None))
                if owner:
                    out[cid] = owner
    return out


def managed_owners():
    """The module ids (powerdns1) that own a managed credential."""
    return sorted({o[len('module/'):] for o in _managed_credentials().values() if o.startswith('module/')})


def _powerdns_primaries(agent):
    """The modules that register the powerdns-api key, read from the leader.

    A replica may lag: dropping zones because of it would be wrong, so an
    unreachable leader is an error.
    """
    try:
        rdb = agent.redis_connect()
        rdb.ping()
        providers = agent.list_service_providers(rdb, POWERDNS_SERVICE, 'tcp')
    except Exception:
        raise ActionError('primary', 'leader_unreachable',
                          message='the cluster leader cannot be reached; nothing was changed')
    return sorted({p['module_id'] for p in providers if p.get('module_id')})


SEAL_KEY_BITS = 2048


def _new_seal_key_pair():
    """An RSA key pair for one get-provider-config call (issue #142).

    The private key never leaves this process and is never stored: there is
    nothing to leak from a copy of the state. Returns (private key, base64 DER
    SPKI public key), the form powerdns's get-provider-config takes.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    private = rsa.generate_private_key(public_exponent=65537, key_size=SEAL_KEY_BITS)
    public = private.public_key().public_bytes(serialization.Encoding.DER,
                                               serialization.PublicFormat.SubjectPublicKeyInfo)
    return private, base64.b64encode(public).decode()


def _open_sealed(sealed, private_key):
    """The JSON sealed by powerdns (ns8-kopia's format): an AES-GCM key wrapped
    with RSA-OAEP (SHA-256). None when it cannot be opened."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    try:
        aes_key = private_key.decrypt(base64.b64decode(sealed['key']), oaep)
        data = AESGCM(aes_key).decrypt(base64.b64decode(sealed['iv']), base64.b64decode(sealed['data']), None)
        return json.loads(data)
    except (KeyError, TypeError, ValueError, InvalidTag):
        return None


def _provider_config(agent, module_id):
    """The PowerDNS fields and zones of the primary, from its get-provider-config.

    The answer holds the API key, and NS8 keeps task output in Redis for 8 hours,
    so dnshelper sends a public key and powerdns seals the answer for it. A powerdns
    from before sealing ignores the key and answers in clear: accepted, with a
    warning to update it, since it cannot be told apart from one that should have
    sealed. powerdns's caller check is what stops another module from sending its
    own key.
    """
    private_key, public_key = _new_seal_key_pair()
    try:
        response = agent.tasks.run('module/' + module_id, action='get-provider-config',
                                   data={'public_key': public_key}, extra={'isNotificationHidden': True})
    except Exception:
        response = {}
    out = response.get('output') if isinstance(response, dict) and response.get('exit_code') == 0 else None
    if isinstance(out, dict) and 'sealed' in out:
        out = _open_sealed(out['sealed'], private_key) if isinstance(out['sealed'], dict) else None
        if out is None:
            _log('SD_ERR', 'sync-powerdns: the answer of %s is sealed but cannot be opened' % module_id)
    elif isinstance(out, dict):
        _log('SD_WARNING', 'sync-powerdns: %s answered get-provider-config in clear, so its API key '
             'stays readable in Redis for 8 hours; update powerdns to a version that seals it' % module_id)
    fields = out.get('fields') if isinstance(out, dict) else None
    zones = out.get('zones') if isinstance(out, dict) else None
    if (not isinstance(fields, dict) or out.get('provider') != 'powerdns' or not isinstance(zones, list)
            or not all(isinstance(fields.get(k), str) and fields.get(k) for k in POWERDNS_FIELDS)):
        # Never print the response: it holds the API key.
        raise ActionError('primary', 'primary_unreachable', module_id,
                          'get-provider-config of %s failed; nothing was changed' % module_id)
    return {k: fields[k] for k in POWERDNS_FIELDS}, zones


def _apply_sync(primary, fields, listed):
    """Bring credentials and zones in line with the primary (None: there is none).

    Returns {added, moved, removed, skipped}. Called with the configuration lock held.
    """
    managed = _managed_credentials()
    zones = _load_zones()
    out = {'added': [], 'moved': [], 'removed': [], 'skipped': []}
    wanted = set()
    if primary is not None:
        cred_id = primary
        cred = {'name': primary, 'provider': 'powerdns', 'fields': fields, 'managed_by': 'module/' + primary}
        current = _read_json(_cred_path(cred_id), None)
        if current is not None and not _managed_by(current):
            # cannot happen with ids made by add-credential (c + hex), but never overwrite one
            raise ActionError('primary', 'credential_id_taken', cred_id,
                              'a credential made by hand has the id %s; nothing was changed' % cred_id)
        if current != cred:
            _write_private(_cred_path(cred_id), cred)
        managed[cred_id] = cred['managed_by']
        for name in listed:
            try:
                zone = normalize_zone(name if isinstance(name, str) else '')
            except ActionError:
                _log('SD_WARNING', 'sync-powerdns: skipping zone %s of %s: not a valid zone name'
                     % (json.dumps(name), primary))
                continue
            wanted.add(zone)
            entry = zones.get(zone)
            if entry is None:
                zones[zone] = {'credential': cred_id}
                out['added'].append(zone)
            elif entry['credential'] == cred_id:
                pass
            elif entry['credential'] in managed:
                entry['credential'] = cred_id  # adopted from an earlier primary
                out['moved'].append(zone)
            else:
                out['skipped'].append(zone)  # configured by hand: left alone
    for zone, entry in list(zones.items()):
        if entry['credential'] in managed and zone not in wanted:
            del zones[zone]
            out['removed'].append(zone)
    if out['added'] or out['moved'] or out['removed']:
        _save_zones(zones)
    for cid in managed:
        if cid != primary:
            try:
                os.unlink(_cred_path(cid))
            except FileNotFoundError:
                pass
    return {k: sorted(set(v)) for k, v in out.items()}


def sync_powerdns(data=None, agent=None):
    """Adopt the zones of the ns8-powerdns primary (DESIGN.md, Adopting ns8-powerdns zones).

    Raises ActionError, after changing nothing, when the cluster cannot be read.
    """
    agent = agent or _agent()
    with _SyncLock():
        primaries = _powerdns_primaries(agent)
        result = {'status': 'adopted', 'primary': '', 'modules': primaries,
                  'added': [], 'moved': [], 'removed': [], 'skipped': []}
        if len(primaries) > 1:
            _log('SD_ERR', 'sync-powerdns: more than one module registers %s (%s); nothing was changed'
                 % (POWERDNS_SERVICE, ', '.join(primaries)))
            result['status'] = 'multiple_primaries'
            return result
        if primaries:
            primary = primaries[0]
            fields, listed = _provider_config(agent, primary)
            result['primary'] = primary
        else:
            primary, fields, listed = None, None, []
            result['status'] = 'no_primary'
        with _ConfigLock():
            result.update(_apply_sync(primary, fields, listed))
        try:
            prune_orphan_snapshots()
        except OSError:
            _log('SD_WARNING', 'sync-powerdns: could not prune snapshots of zones no longer managed')
    for zone in result['skipped']:
        _log('SD_INFO', 'sync-powerdns: %s is configured by hand; not adopted from %s' % (zone, primary))
    if result['added'] or result['moved'] or result['removed']:
        print(agent.SD_INFO + 'dnshelper audit: ' + ' '.join('%s=%s' % kv for kv in (
            ('caller', json.dumps(caller() or '-')), ('action', json.dumps('sync-powerdns')),
            ('result', json.dumps('ok')), ('primary', json.dumps(result['primary'] or '-')),
            ('add', json.dumps(result['added'])), ('move', json.dumps(result['moved'])),
            ('remove', json.dumps(result['removed'])))), file=sys.stderr)
        _publish_change(agent)
    return result


def run_sync(context):
    """sync_powerdns() for the triggers that must not fail (events, install,
    update, restore): log the outcome, never raise."""
    try:
        result = sync_powerdns()
    except ActionError as e:
        _log('SD_WARNING', 'sync-powerdns (%s): %s' % (context, e.entry.get('message') or e.entry['error']))
        return None
    except Exception as e:
        _log('SD_WARNING', 'sync-powerdns (%s) failed: %s' % (context, type(e).__name__))
        return None
    if result['status'] != 'multiple_primaries':
        _log('SD_INFO', 'sync-powerdns (%s): primary %s, %d added, %d moved, %d removed, %d skipped' % (
            context, result['primary'] or 'none', len(result['added']), len(result['moved']),
            len(result['removed']), len(result['skipped'])))
    return result

HANDLERS = {
    'list-providers': list_providers,
    'add-credential': add_credential,
    'update-credential': update_credential,
    'remove-credential': remove_credential,
    'take-over-credential': take_over_credential,
    'add-zone': add_zone,
    'update-zone': update_zone,
    'remove-zone': remove_zone,
    'get-configuration': get_configuration,
    'list-zones': list_zones,
    'get-policy': get_policy,
    'set-policy': set_policy,
    'has-zone': has_zone,
    'validate-zone': validate_zone,
    'list-provider-zones': list_provider_zones,
    'suggest-zones': suggest_zones,
    'get-records': get_records,
    'append-records': append_records,
    'set-records': set_records,
    'delete-records': delete_records,
    'apply-changes': apply_changes,
    'configure-module': configure_module,
    'list-snapshots': list_snapshots,
    'get-snapshot': get_snapshot,
    'create-snapshot': create_snapshot,
    'delete-snapshot': delete_snapshot,
    'diff-snapshot': diff_snapshot,
    'export-zone': export_zone,
    'list-owners': list_owners,
    'release-records': release_records,
    'check-propagation': check_propagation,
    'audit-ptr': audit_ptr,
    'import-zone': import_zone,
    'sync-powerdns': sync_powerdns,
    'get-zone-health': get_zone_health,
    'watch-records': watch_records,
    'unwatch-records': unwatch_records,
}


# ---------------------------------------------------------------- backup and restore

class StateError(Exception):
    """The module state is unusable (for instance corrupt after a restore)."""


def ensure_state():
    """Create the state layout listed in etc/state-include.conf if it is missing.

    Every listed path always exists, whatever the restic version does with a
    missing one, and a module that has not been configured yet still has a
    complete (empty) state to back up.
    """
    with _ConfigLock():
        os.makedirs(_cred_dir(), mode=0o700, exist_ok=True)
        os.chmod(_cred_dir(), 0o700)
        if not os.path.exists(_zones_path()):
            _save_zones({})
        if not os.path.exists(_policy_path()):
            _write_private(_policy_path(), {'rules': []})
        if not os.path.exists(_settings_path()):
            _write_private(_settings_path(), dict(DEFAULT_SETTINGS))
        os.makedirs(_snapshots_root(), mode=0o700, exist_ok=True)
        os.makedirs(_owners_root(), mode=0o700, exist_ok=True)
        os.makedirs(_watches_root(), mode=0o700, exist_ok=True)


def _parse(path, kind):
    try:
        with open(path) as f:
            obj = json.load(f)
    except (OSError, ValueError):
        raise StateError('%s is missing or is not valid JSON' % os.path.basename(path))
    if not isinstance(obj, dict) or not isinstance(obj.get(kind), (dict, list)):
        raise StateError('%s has an unexpected structure' % os.path.basename(path))
    return obj


def check_restored_state(module_exists=None):
    """Validate and repair the state after a restore.

    Returns (summary, warnings). Raises StateError when a file cannot be used
    at all: better to fail the restore loudly than to run with half a
    configuration. Semantic oddities (a zone whose credential is missing, a
    policy rule for a module that does not exist here) are warnings, because the
    administrator can fix them and must not lose the rest.

    module_exists: optional callable(module_id) -> bool, to check policy callers.
    """
    ensure_state()
    warnings = []

    zones = _parse(_zones_path(), 'zones')['zones']
    if not isinstance(zones, dict) or not all(isinstance(v, dict) and isinstance(v.get('credential'), str)
                                              for v in zones.values()):
        raise StateError('zones.json has an unexpected structure')
    rules = _parse(_policy_path(), 'rules')['rules']
    if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
        raise StateError('policy.json has an unexpected structure')

    creds = {}
    for fn in sorted(os.listdir(_cred_dir())):
        path = os.path.join(_cred_dir(), fn)
        if fn.endswith('.tmp'):
            os.unlink(path)          # left by an interrupted write
            continue
        if not fn.endswith('.json') or not ID_RE.match(fn[:-len('.json')]):
            warnings.append('ignoring unexpected file credentials/%s' % fn)
            continue
        try:
            with open(path) as f:
                cred = json.load(f)
        except (OSError, ValueError):
            raise StateError('credentials/%s is not valid JSON' % fn)
        if not (isinstance(cred, dict) and isinstance(cred.get('name'), str) and isinstance(cred.get('provider'), str)
                and isinstance(cred.get('fields'), dict) and isinstance(cred.get('managed_by', ''), str)
                and isinstance(cred.get('delegated_to', ''), str)):
            raise StateError('credentials/%s has an unexpected structure' % fn)
        creds[fn[:-len('.json')]] = cred
        os.chmod(path, 0o600)
    os.chmod(_cred_dir(), 0o700)
    for path in (_zones_path(), _policy_path()):
        os.chmod(path, 0o600)

    try:
        known = set(_providers())
    except (HelperFailure, ActionError):
        known = None
    if known is not None:
        for cid, cred in sorted(creds.items()):
            if cred['provider'] not in known:
                warnings.append('credential %s uses provider %s, which this version does not support'
                                % (cid, cred['provider']))
    for z, v in sorted(zones.items()):
        if v['credential'] not in creds:
            warnings.append('zone %s refers to missing credential %s' % (z, v['credential']))
    try:
        _normalize_rules(rules)
    except ActionError as e:
        warnings.append('policy has an invalid rule (%s): fix it with set-policy' % e.entry['error'])
    if module_exists is not None:
        for who in sorted({r.get('caller', '') for r in rules if isinstance(r.get('caller'), str)}):
            if who.startswith('module/') and not re.search(r'[*?]', who) and module_exists(who[len('module/'):]) is False:
                warnings.append('policy refers to %s, which does not exist in this cluster' % who)
        for cid, cred in sorted(creds.items()):
            who = _delegated_to(cred)
            if who.startswith('module/') and module_exists(who[len('module/'):]) is False:
                warnings.append('credential %s is delegated to %s, which does not exist in this cluster: '
                                'take it over, or remove it' % (cid, who))
        for d in load_settings()['delegates']:
            if module_exists(d) is False:
                warnings.append('the delegates setting lists %s, which does not exist in this cluster' % d)

    if os.path.exists(_settings_path()):
        stored = _read_json_or_none(_settings_path())
        if not isinstance(stored, dict):
            warnings.append('settings.json is not valid; using the default settings')
            _write_private(_settings_path(), dict(DEFAULT_SETTINGS))
        else:
            os.chmod(_settings_path(), 0o600)
    snapshots = _check_restored_snapshots(warnings)
    _check_restored_owners(warnings)
    _check_restored_watches(warnings, module_exists)

    summary = {'zones': len(zones), 'credentials': len(creds), 'rules': len(rules), 'snapshots': snapshots}
    return summary, warnings


def _read_json_or_none(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _check_restored_owners(warnings):
    """Like snapshots, the owner index is history: a bad file is dropped."""
    root = _owners_root()
    if not os.path.isdir(root):
        return
    os.chmod(root, 0o700)
    for fn in sorted(os.listdir(root)):
        path = os.path.join(root, fn)
        if fn.endswith('.tmp'):
            os.unlink(path)
            continue
        data = _read_json_or_none(path) if fn.endswith('.json') and ZONE_RE.match(fn[:-len('.json')]) else None
        if not (isinstance(data, dict) and isinstance(data.get('records'), dict)):
            warnings.append('removing unreadable record owners file owners/%s' % fn)
            os.unlink(path)
            continue
        os.chmod(path, 0o600)


def _check_restored_watches(warnings, module_exists=None):
    """Watched records: a bad file is dropped, like the owner index. A watcher
    that does not exist here (a consumer restored under a new id) is reported;
    its module-removed, or the consumer's next watch-records, sorts it out."""
    root = _watches_root()
    if not os.path.isdir(root):
        return
    os.chmod(root, 0o700)
    for fn in sorted(os.listdir(root)):
        path = os.path.join(root, fn)
        if fn.endswith('.tmp'):
            os.unlink(path)
            continue
        data = _read_json_or_none(path) if fn.endswith('.json') and ZONE_RE.match(fn[:-len('.json')]) else None
        if not (isinstance(data, dict) and isinstance(data.get('records'), dict)):
            warnings.append('removing unreadable watched records file watches/%s' % fn)
            os.unlink(path)
            continue
        os.chmod(path, 0o600)
        if module_exists:
            for who in sorted({c for e in load_watches(fn[:-len('.json')]).values() for c in e['callers']}):
                if who.startswith('module/') and module_exists(who[len('module/'):]) is False:
                    warnings.append('records in %s are watched by %s, which does not exist here'
                                    % (fn[:-len('.json')], who))


def _check_restored_snapshots(warnings):
    """Snapshots are history, not configuration: a bad one is dropped with a
    warning, never a reason to fail the restore."""
    root = _snapshots_root()
    if not os.path.isdir(root):
        return 0
    os.chmod(root, 0o700)
    count = 0
    for zone in sorted(os.listdir(root)):
        d = os.path.join(root, zone)
        if not (ZONE_RE.match(zone) and os.path.isdir(d)):
            warnings.append('ignoring unexpected entry snapshots/%s' % zone)
            continue
        os.chmod(d, 0o700)
        for fn in sorted(os.listdir(d)):
            path = os.path.join(d, fn)
            sid = fn[:-len('.json')] if fn.endswith('.json') else ''
            if fn.endswith('.tmp'):
                os.unlink(path)
                continue
            snap = _read_json_or_none(path) if SNAPSHOT_ID_RE.match(sid) else None
            if not (isinstance(snap, dict) and isinstance(snap.get('records'), list)):
                warnings.append('removing unreadable snapshot snapshots/%s/%s' % (zone, fn))
                os.unlink(path)
                continue
            os.chmod(path, 0o600)
            count += 1
    return count


# ---------------------------------------------------------------- audit, events

# Actions that change something. Every call by another module is logged too.
MUTATING = {'add-credential', 'update-credential', 'remove-credential', 'take-over-credential',
            'add-zone', 'update-zone', 'remove-zone', 'set-policy', 'append-records', 'set-records', 'delete-records',
            'apply-changes', 'configure-module', 'create-snapshot', 'delete-snapshot',
            'release-records', 'watch-records', 'unwatch-records'}
# Actions after which listeners must look at the zones again: the set of zones,
# or what a module may do in them, changed.
ZONE_ACTIONS = {'add-zone', 'update-zone', 'remove-zone', 'take-over-credential'}
EVENT = 'service-dnshelper-changed'


def _brief(rec):
    return '%s %s %s' % (rec['name'], rec['type'], rec['data'][:80])


def _requested(r):
    return _brief({'name': r['name'], 'type': r.get('type', '*'), 'data': r.get('data', '')})


def audit_line(action, data, result, outcome, error=None):
    """One journal line: who did what to which zone, and what changed.

    Built only from a whitelist of fields: never a credential field, and no
    provider message.
    """
    f = [('caller', caller() or '-'), ('action', action), ('result', outcome)]
    if error:
        f.append(('error', error))
    for key in ('zone', 'id', 'credential', 'provider', 'name', 'on_behalf_of'):
        if isinstance(data.get(key), str):
            f.append((key, data[key]))
    if 'dry_run' in data:
        f.append(('dry_run', bool(data['dry_run'])))
    if action == 'set-policy':
        f.append(('rules', len(data.get('rules', []))))
    if result and 'changes' in result:
        f.append(('add', [_brief(r) for r in result['changes']['add']]))
        f.append(('remove', [_brief(r) for r in result['changes']['remove']]))
    if result and result.get('ptr'):
        ptr = result['ptr']
        f.append(('ptr', {'changed': [{'zone': c['zone'], 'add': [_brief(r) for r in c['add']],
                                       'remove': [_brief(r) for r in c['remove']]} for c in ptr['changed']],
                          'skipped': ['%s %s' % (x['zone'], x['name']) for x in ptr['skipped']],
                          'errors': ['%s %s' % (x['zone'], x['error']) for x in ptr['errors']]}))
    elif action in ('append-records', 'set-records', 'delete-records'):
        f.append(('requested', [_requested(r) for r in data.get('records', [])]))
    elif action == 'apply-changes':
        f.append(('requested_add', [_requested(r) for r in data.get('add', [])]))
        f.append(('requested_remove', [_requested(r) for r in data.get('remove', [])]))
    return 'dnshelper audit: ' + ' '.join(
        '%s=%s' % (k, v if isinstance(v, (int, bool)) else json.dumps(v)) for k, v in f)


def _audit(agent, action, data, result, outcome, error=None):
    if action in MUTATING or caller().startswith('module/'):
        print(agent.SD_INFO + audit_line(action, data, result, outcome, error), file=sys.stderr)


def _publish_change(agent):
    """Tell listeners the set of managed zones changed. Best effort."""
    module_id = os.environ['MODULE_ID']
    payload = {'key': 'module/%s/srv/api/dnshelper' % module_id, 'module_id': module_id,
               'module_uuid': os.environ.get('MODULE_UUID', '')}
    try:
        agent.redis_connect(privileged=True).publish(
            '%s/event/%s' % (os.environ['AGENT_ID'], EVENT), json.dumps(payload))
    except Exception:
        print(agent.SD_WARNING + 'dnshelper: cannot publish %s' % EVENT, file=sys.stderr)


def run(action):
    """Entry point of an action step: JSON on stdin, JSON on stdout."""
    import agent  # only present on a node

    data = json.load(sys.stdin)
    if data is None:  # configure-module may be sent with no payload
        data = {}
    try:
        result = HANDLERS[action](data)
    except ActionError as e:
        _audit(agent, action, data, None, 'rejected', e.entry['error'])
        agent.set_status('validation-failed')
        json.dump([e.entry], fp=sys.stdout)
        sys.exit(2)
    except HelperFailure as e:
        _audit(agent, action, data, None, 'failed')
        print(agent.SD_ERR + str(e), file=sys.stderr)
        sys.exit(1)
    _audit(agent, action, data, result, 'ok')
    if action in ZONE_ACTIONS:
        _publish_change(agent)
    json.dump(result, fp=sys.stdout)
