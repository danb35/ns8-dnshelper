"""Zone health checks (DESIGN.md, Zone health checks)."""
import datetime
import io
import json
import os
import sys
import types
import unittest
from unittest import mock

from test_dnshelper_lib import Base, as_module, lib

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
CHECKS = ('delegation', 'servers', 'serial', 'dnssec')


def report(zones, node='ok'):
    """A check-health response: zones maps a zone to its raw statuses, a
    status for every check, or a dict of check -> status, plus records."""
    out = []
    for z, spec in zones.items():
        if isinstance(spec, str):
            spec = {c: spec for c in CHECKS}
        recs = spec.pop('records', [])
        out.append({'zone': z, 'checks': {c: {'status': spec.get(c, 'ok'), 'message': 'm ' + c} for c in CHECKS},
                    'records': [{'name': 'x', 'type': 'MX', 'status': s, 'message': 'r', 'servers': []} for s in recs]})
    return {'ok': True, 'records': [], 'health': {'node_dns': node, 'ipv6': False, 'zones': out}}


class FakeAgent:
    SD_ERR, SD_INFO, SD_WARNING = '<3>', '<6>', '<4>'

    def __init__(self):
        self.redis = mock.Mock()

    def redis_connect(self, **kw):
        return self.redis

    def published(self):
        return [(c, json.loads(m)) for (c, m), _ in self.redis.publish.call_args_list]


def validate(action, kind, data):
    """Check data against the action's schema, as NS8 does."""
    try:
        from jsonschema import Draft7Validator
    except ImportError:
        return
    with open(os.path.join(ROOT, 'imageroot', 'actions', action, 'validate-%s.json' % kind)) as f:
        errors = list(Draft7Validator(json.load(f)).iter_errors(data))
    if errors:
        raise AssertionError('%s %s: %s' % (action, kind, errors[0].message))


class HealthTests(Base):
    def setUp(self):
        super().setUp()
        env = mock.patch.dict(os.environ, {'MODULE_ID': 'dnshelper1', 'AGENT_ID': 'module/dnshelper1'})
        env.start()
        self.addCleanup(env.stop)
        self.systemctl = mock.patch.object(lib, '_systemctl', return_value=types.SimpleNamespace(returncode=0, stderr=''))
        self.systemctl_mock = self.systemctl.start()
        self.addCleanup(self.systemctl.stop)
        cred = self.add_cred()
        for z in ('example.com', 'example.org'):
            lib.add_zone({'zone': z, 'credential': cred})
        self.agent = FakeAgent()
        self.clock = datetime.datetime(2026, 12, 9, 12, 0, tzinfo=datetime.timezone.utc)
        clock = mock.patch.object(lib, '_now', side_effect=lambda: self.clock)
        clock.start()
        self.addCleanup(clock.stop)

    def configure(self, **health):
        validate('configure-module', 'input', {'health': health})
        lib.configure_module({'health': health})

    def run_check(self, response, minutes=10, force=False):
        self.clock += datetime.timedelta(minutes=minutes)
        self.respond({'check-health': response})
        err = io.StringIO()
        with mock.patch.object(sys, 'stderr', err), mock.patch.object(lib, '_agent', return_value=self.agent):
            out = lib.run_health_check(self.agent, force=force)
        self.log_text = err.getvalue()
        return out

    def health(self, zone=None):
        data = {'zone': zone} if zone else {}
        out = lib.get_zone_health(data)
        validate('get-zone-health', 'output', out)
        return out

    def test_settings_have_defaults_and_limits(self):
        self.assertEqual(lib.load_settings()['health'], {'interval': 10, 'threshold': 3, 'zones': []})
        self.configure(zones=['Example.COM.'], interval=15)
        self.assertEqual(lib.load_settings()['health'], {'interval': 15, 'threshold': 3, 'zones': ['example.com']})
        self.systemctl_mock.assert_called_with('enable', '--now', 'dnshelper-health.timer')
        self.assertRejects(lib.configure_module, {'health': {'zones': ['nope.example']}}, 'zone_not_found', 'health.zones')
        self.assertRejects(lib.configure_module, {'health': {'interval': 2}}, 'out_of_range', 'health.interval')
        self.configure(zones=[])
        self.systemctl_mock.assert_called_with('disable', '--now', 'dnshelper-health.timer')
        cfg = lib.get_configuration({})
        validate('get-configuration', 'output', cfg)
        self.assertEqual(cfg['settings']['health']['interval'], 15)

    def test_a_status_changes_only_after_threshold_runs_agree(self):
        self.configure(zones=['example.com'])
        self.assertEqual(lib.has_zone({'name': 'www.example.com'})['health'], 'unknown')
        self.assertIsNone(lib.has_zone({'name': 'www.example.org'})['health'])
        for _ in range(2):
            self.run_check(report({'example.com': 'ok'}))
            self.assertEqual(self.health('example.com')['zones'][0]['status'], 'unknown')
        self.run_check(report({'example.com': 'ok'}))
        z = self.health('example.com')['zones'][0]
        self.assertEqual(z['status'], 'ok')
        self.assertEqual(self.agent.published(), [('module/dnshelper1/event/dnshelper-zone-health-changed',
                                                   {'zone': 'example.com', 'status': 'ok', 'previous': 'unknown'})])
        # one failing run, then ok again: nothing moves
        self.run_check(report({'example.com': {'servers': 'failed'}}))
        z = self.health('example.com')['zones'][0]
        self.assertEqual((z['status'], z['checks']['servers']['status'], z['checks']['servers']['last_result']),
                         ('ok', 'ok', 'failed'))
        self.run_check(report({'example.com': 'ok'}))
        for _ in range(3):
            self.run_check(report({'example.com': {'servers': 'failed'}}))
        z = self.health('example.com')['zones'][0]
        self.assertEqual(z['status'], 'failed')
        self.assertEqual(z['changed'], self.clock.isoformat())
        self.assertIn('health of example.com: ok -> failed (servers failed)', self.log_text)
        listed = lib.list_zones({})
        validate('list-zones', 'output', listed)
        self.assertEqual(listed['zones'][0]['health'], 'failed')
        validate('has-zone', 'output', lib.has_zone({'name': 'www.example.com'}))
        with self.assertRaises(AssertionError):
            validate('has-zone', 'output', dict(lib.has_zone({'name': 'example.com'}), health='bad'))
        self.assertEqual(len(self.agent.published()), 2)

    def test_a_run_waits_for_the_interval(self):
        self.configure(zones=['example.com'], interval=10)
        self.assertIsNotNone(self.run_check(report({'example.com': 'ok'})))
        self.assertIsNone(self.run_check(report({'example.com': 'ok'}), minutes=1))
        self.assertIsNotNone(self.run_check(report({'example.com': 'ok'}), minutes=1, force=True))
        self.assertEqual(len([c for c in self.calls() if c['req']['op'] == 'check-health']), 2)

    def test_an_unreachable_node_changes_nothing(self):
        self.configure(zones=['example.com', 'example.org'], threshold=1)
        self.run_check(report({'example.com': 'ok', 'example.org': 'ok'}))
        self.run_check(report({}, node='unreachable'))
        out = self.health()
        self.assertEqual(out['node_dns'], 'unreachable')
        self.assertEqual([z['status'] for z in out['zones']], ['ok', 'ok'])
        self.assertIn('cannot reach DNS', self.log_text)
        # every zone's servers failing at once is taken for the node, too
        self.run_check(report({'example.com': 'failed', 'example.org': 'failed'}))
        self.assertEqual([z['status'] for z in self.health()['zones']], ['ok', 'ok'])
        self.run_check(report({'example.com': 'failed', 'example.org': 'ok'}))
        out = self.health()
        self.assertEqual((out['node_dns'], [z['status'] for z in out['zones']]), ('ok', ['failed', 'ok']))

    def test_watched_records(self):
        lib.set_policy({'rules': [{'caller': 'module/mail1', 'zones': ['example.com'], 'access': 'read',
                                   'names': ['@', '_dmarc'], 'types': ['MX', 'TXT']}]})
        with as_module('mail1'):
            data = {'zone': 'example.com', 'records': [{'name': '@', 'type': 'mx'}, {'name': '_dmarc', 'type': 'TXT'}]}
            validate('watch-records', 'input', data)
            out = lib.watch_records(data)
            validate('watch-records', 'output', out)
            self.assertEqual(out, {'zone': 'example.com', 'watched': 2, 'enabled': False})
            self.assertRejects(lib.watch_records, {'zone': 'example.com', 'records': [{'name': 'www', 'type': 'A'}]},
                               'not_permitted', 'records')
            self.assertRejects(lib.watch_records, {'zone': 'example.org', 'records': [{'name': '@', 'type': 'MX'}]},
                               'not_permitted', 'zone')
            z = self.health('example.com')['zones'][0]
            self.assertEqual((z['enabled'], z['status'], [r['status'] for r in z['records']]), (False, None, [None, None]))
        lib.watch_records({'zone': 'example.com', 'records': [{'name': '@', 'type': 'MX', 'data': '10 mail.example.com.'}]})
        self.configure(zones=['example.com'], threshold=1)
        self.run_check(report({'example.com': {'records': ['ok', 'failed', 'warning']}}))
        sent = [c for c in self.calls() if c['req']['op'] == 'check-health'][-1]['req']['health']
        self.assertEqual([(r['name'], r['type'], r['data']) for r in sent[0]['records']],
                         [('@', 'MX', ''), ('@', 'MX', '10 mail.example.com.'), ('_dmarc', 'TXT', '')])
        admin = self.health('example.com')['zones'][0]
        self.assertEqual(admin['status'], 'failed')
        self.assertEqual([r['callers'] for r in admin['records']], [['module/mail1'], ['admin'], ['module/mail1']])
        with as_module('mail1'):
            mine = self.health('example.com')['zones'][0]
            self.assertEqual([(r['type'], r['status']) for r in mine['records']], [('MX', 'ok'), ('TXT', 'warning')])
            self.assertNotIn('callers', mine['records'][0])
            out = lib.unwatch_records({'zone': 'example.com', 'records': [{'name': '_dmarc', 'type': 'TXT'}]})
            self.assertEqual(out['unwatched'], 1)
        self.assertEqual(lib.forget_watcher('mail1'), ['example.com'])
        self.assertEqual([r['callers'] for r in self.health('example.com')['zones'][0]['records']], [['admin']])

    def test_a_new_watch_does_not_move_an_ok_zone(self):
        # seen on the test node: the new record's 'unknown' made the zone unknown
        # for two runs, and published two events for nothing
        self.configure(zones=['example.com'])
        for _ in range(3):
            self.run_check(report({'example.com': 'ok'}))
        self.assertEqual(len(self.agent.published()), 1)
        lib.watch_records({'zone': 'example.com', 'records': [{'name': '_x', 'type': 'TXT'}]})
        for _ in range(2):
            self.run_check(report({'example.com': {'records': ['failed']}}))
            z = self.health('example.com')['zones'][0]
            self.assertEqual((z['status'], z['records'][0]['status']), ('ok', 'unknown'))
        self.assertEqual(len(self.agent.published()), 1)
        self.run_check(report({'example.com': {'records': ['failed']}}))
        self.assertEqual(self.health('example.com')['zones'][0]['status'], 'failed')
        self.assertEqual(self.agent.published()[-1][1], {'zone': 'example.com', 'status': 'failed', 'previous': 'ok'})
        # unwatching the failing record puts the zone back at once
        lib.unwatch_records({'zone': 'example.com', 'records': [{'name': '_x', 'type': 'TXT'}]})
        self.run_check(report({'example.com': 'ok'}))
        self.assertEqual(self.health('example.com')['zones'][0]['status'], 'ok')
        self.assertIn('failed -> ok (watched records changed)', self.log_text)

    def test_a_module_sees_only_zones_it_may_read(self):
        lib.set_policy({'rules': [{'caller': 'module/mail1', 'zones': ['example.org'], 'access': 'read'}]})
        self.configure(zones=['example.com', 'example.org'])
        with as_module('mail1'):
            self.assertEqual([z['zone'] for z in self.health()['zones']], ['example.org'])
            self.assertRejects(lib.get_zone_health, {'zone': 'example.com'}, 'not_permitted', 'zone')
            self.assertIsNone(lib.has_zone({'name': 'example.com'})['health'])

    def test_removing_a_zone_drops_its_checks_and_watches(self):
        lib.watch_records({'zone': 'example.com', 'records': [{'name': '@', 'type': 'MX'}]})
        self.configure(zones=['example.com', 'example.org'], threshold=1)
        self.run_check(report({'example.com': 'ok', 'example.org': 'ok'}))
        lib.remove_zone({'zone': 'example.com'})
        self.assertEqual(lib.load_settings()['health']['zones'], ['example.org'])
        self.assertFalse(os.path.exists(os.path.join(self.state, 'watches', 'example.com.json')))
        self.run_check(report({'example.org': 'ok'}))
        self.assertEqual(list(lib._load_health()['zones']), ['example.org'])

    def test_a_clone_forgets_the_source_nodes_results(self):
        self.configure(zones=['example.com'], threshold=1)
        self.run_check(report({'example.com': 'ok'}))
        lib.watch_records({'zone': 'example.com', 'records': [{'name': '@', 'type': 'MX'}]})
        self.assertEqual(self.health('example.com')['zones'][0]['status'], 'ok')
        lib.forget_health_results()
        lib.forget_health_results()  # nothing left: no error
        z = self.health('example.com')['zones'][0]
        self.assertEqual((z['status'], len(z['records'])), ('unknown', 1))
        self.assertEqual(lib.has_zone({'name': 'example.com'})['health'], 'unknown')

    def test_a_failed_helper_run_records_nothing(self):
        self.configure(zones=['example.com'])
        self.assertIsNone(self.run_check({'ok': False, 'records': [], 'error': {'code': 'provider_error', 'message': 'x'}}))
        self.assertIn('health check failed', self.log_text)
        self.assertIsNone(self.health()['checked'])

    def test_restore_keeps_watches_and_drops_bad_files(self):
        lib.watch_records({'zone': 'example.com', 'records': [{'name': '@', 'type': 'MX'}]})
        with as_module('gone1'), mock.patch.object(lib, '_require_access'):
            lib.set_policy({'rules': []})
        os.makedirs(os.path.join(self.state, 'watches'), exist_ok=True)
        with open(os.path.join(self.state, 'watches', 'example.org.json'), 'w') as f:
            f.write('not json')
        with open(os.path.join(ROOT, 'imageroot', 'etc', 'state-include.conf')) as f:
            self.assertIn('state/watches\n', f.read())
        _, warnings = lib.check_restored_state(lambda m: m != 'gone1')
        self.assertIn('removing unreadable watched records file watches/example.org.json', warnings)
        self.assertTrue(os.path.exists(os.path.join(self.state, 'watches', 'example.com.json')))


if __name__ == '__main__':
    unittest.main()
