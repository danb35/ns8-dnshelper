"""Automatic PTR records (DESIGN.md, Reverse DNS: audit and automatic PTR records, part 2)."""
import json
import os
import unittest
from unittest import mock

from test_dnshelper_lib import Base, as_module, lib
from test_health import validate
from test_reverse import V4, V6, WITH_PTR, rec


def changes(add=(), remove=()):
    return {'ok': True, 'dry_run': False, 'records': [], 'changes': {'add': list(add), 'remove': list(remove)}}


class AutoPtrTests(Base):
    def setUp(self):
        super().setUp()
        self.respond({'list-providers': WITH_PTR})
        self.cf = self.add_cred()
        pdns = self.add_cred(name='PDNS', provider='powerdns', fields={'api_key': 'k'})
        for z in ('example.com', 'example.org'):
            lib.add_zone({'zone': z, 'credential': self.cf})
        for z in (V4, V6):
            lib.add_zone({'zone': z, 'credential': pdns})
        lib.configure_module({'auto_ptr': ['example.com']})
        self.zones = {V4: [], V6: []}
        self.failing = {}
        self.writes = []
        self.write_error = None
        for name, fn in (('_read_zone', self.read), ('_write', self.write)):
            p = mock.patch.object(lib, name, side_effect=fn)
            p.start()
            self.addCleanup(p.stop)

    def read(self, zone):
        if zone in self.failing:
            raise self.failing[zone]
        return self.zones[zone]

    def write(self, op, zone, req, add, remove, label='', on_behalf_of=''):
        self.writes.append({'zone': zone, 'add': add, 'remove': remove, 'label': label,
                             'on_behalf_of': on_behalf_of, 'op': req['op']})
        if self.write_error:
            raise self.write_error
        return {'ok': True, 'changes': {'add': add, 'remove': remove}, 'records': []}

    def run_ptr(self, add=(), remove=(), zone='example.com', **kw):
        out = lib.auto_ptr(zone, changes(add, remove), **kw)
        if out:
            validate('apply-changes', 'output', {'dry_run': False, 'records': [], 'ptr': out,
                                                 'changes': {'add': list(add), 'remove': list(remove)}})
        return out

    # the setting

    def test_the_setting(self):
        self.assertEqual(lib.load_settings()['auto_ptr'], ['example.com'])
        self.assertRejects(lib.configure_module, {'auto_ptr': [V4]}, 'reverse_zone', 'auto_ptr')
        self.assertRejects(lib.configure_module, {'auto_ptr': ['nope.example']}, 'zone_not_found', 'auto_ptr')
        lib.configure_module({'auto_ptr': ['Example.ORG.', 'example.com']})
        self.assertEqual(lib.load_settings()['auto_ptr'], ['example.com', 'example.org'])
        # other settings keep it
        lib.configure_module({'snapshot_max_count': 10})
        self.assertEqual(lib.load_settings()['auto_ptr'], ['example.com', 'example.org'])
        with mock.patch.object(lib, '_providers', return_value={p['name']: p for p in WITH_PTR['providers']}):
            out = lib.get_configuration({})
        validate('get-configuration', 'output', out)
        self.assertEqual(out['settings']['auto_ptr'], ['example.com', 'example.org'])

    def test_removing_the_zone_drops_it(self):
        lib.remove_zone({'zone': 'example.com'})
        self.assertEqual(lib.load_settings()['auto_ptr'], [])

    def test_not_for_delegated_zones(self):
        lib.configure_module({'delegates': ['dnsapi1']})
        with as_module('dnsapi1'):
            cid = lib.add_credential({'name': 'T', 'provider': 'cloudflare', 'fields': {'api_token': 't'}})['id']
            lib.add_zone({'zone': 'tenant.example', 'credential': cid})
        self.assertRejects(lib.configure_module, {'auto_ptr': ['tenant.example']}, 'delegated', 'auto_ptr')
        # a delegated zone that slipped into the list (hand-edited settings) gets no PTR
        settings = lib.load_settings()
        settings['auto_ptr'].append('tenant.example')
        lib._write_private(lib._settings_path(), settings)
        self.assertIsNone(self.run_ptr(add=[rec('www', 'A', '192.0.2.2')], zone='tenant.example'))
        self.assertEqual(self.writes, [])

    # what is written

    def test_an_added_address_gets_its_ptr(self):
        out = self.run_ptr(add=[rec('www', 'A', '192.0.2.2', 600)], on_behalf_of='t1')
        self.assertEqual(self.writes, [{'zone': V4, 'op': 'apply-changes', 'remove': [], 'label': 'Automatic PTR for example.com',
                                        'on_behalf_of': 't1', 'add': [rec('2', 'PTR', 'www.example.com.', 600)]}])
        self.assertEqual(out['changed'][0]['zone'], V4)
        self.assertEqual((out['skipped'], out['errors']), ([], []))

    def test_ipv6_and_the_apex(self):
        self.run_ptr(add=[rec('@', 'AAAA', '2001:DB8::1')])
        self.assertEqual(self.writes[0]['zone'], V6)
        self.assertEqual(self.writes[0]['add'][0]['data'], 'example.com.')
        self.assertEqual(self.writes[0]['add'][0]['name'], '1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0')

    def test_a_ptr_to_another_host_is_never_replaced(self):
        self.zones[V4] = [rec('2', 'PTR', 'other.example.org.')]
        out = self.run_ptr(add=[rec('www', 'A', '192.0.2.2')])
        self.assertEqual(self.writes, [])
        self.assertEqual(out['skipped'], [{'zone': V4, 'name': '2', 'address': '192.0.2.2', 'host': 'www.example.com',
                                           'reason': 'points_elsewhere', 'ptr': ['other.example.org.']}])

    def test_a_ptr_already_right_needs_nothing(self):
        self.zones[V4] = [rec('2', 'PTR', 'WWW.example.com')]
        self.assertIsNone(self.run_ptr(add=[rec('www', 'A', '192.0.2.2')]))
        self.assertEqual(self.writes, [])

    def test_a_removed_address_takes_only_its_own_ptr(self):
        self.zones[V4] = [rec('2', 'PTR', 'www.example.com.'), rec('2', 'PTR', 'other.example.org.'),
                          rec('3', 'PTR', 'mail.example.com.')]
        self.run_ptr(remove=[rec('www', 'A', '192.0.2.2'), rec('mail', 'A', '192.0.2.9')])
        self.assertEqual(self.writes[0]['remove'], [rec('2', 'PTR', 'www.example.com.')])
        self.assertEqual(self.writes[0]['add'], [])

    def test_a_new_address_moves_the_ptr(self):
        self.zones[V4] = [rec('2', 'PTR', 'www.example.com.', 3600)]
        self.run_ptr(remove=[rec('www', 'A', '192.0.2.2')], add=[rec('www', 'A', '192.0.2.3', 300)])
        self.assertEqual(len(self.writes), 1)
        self.assertEqual(self.writes[0]['remove'], [rec('2', 'PTR', 'www.example.com.', 3600)])
        self.assertEqual(self.writes[0]['add'], [rec('3', 'PTR', 'www.example.com.', 300)])

    def test_a_renamed_host_takes_over_the_ptr(self):
        self.zones[V4] = [rec('2', 'PTR', 'www.example.com.')]
        self.run_ptr(remove=[rec('www', 'A', '192.0.2.2')], add=[rec('web', 'A', '192.0.2.2')])
        self.assertEqual(self.writes[0]['remove'], [rec('2', 'PTR', 'www.example.com.')])
        self.assertEqual(self.writes[0]['add'][0]['data'], 'web.example.com.')

    def test_a_ttl_change_is_no_change(self):
        self.assertIsNone(self.run_ptr(remove=[rec('www', 'A', '192.0.2.2', 300)], add=[rec('www', 'A', '192.0.2.2', 60)]))
        self.assertEqual(self.writes, [])

    def test_two_hosts_on_one_new_address(self):
        out = self.run_ptr(add=[rec('a', 'A', '192.0.2.7'), rec('b', 'A', '192.0.2.7')])
        self.assertEqual([r['data'] for r in self.writes[0]['add']], ['a.example.com.'])
        self.assertEqual([s['host'] for s in out['skipped']], ['b.example.com'])

    def test_nothing_without_the_setting_a_reverse_zone_or_an_address(self):
        self.assertIsNone(self.run_ptr(add=[rec('www', 'A', '192.0.2.2')], zone='example.org'))
        self.assertIsNone(self.run_ptr(add=[rec('www', 'A', '198.51.100.1')]))
        self.assertIsNone(self.run_ptr(add=[rec('*', 'A', '192.0.2.2'), rec('www', 'TXT', 'x')]))
        resp = changes([rec('www', 'A', '192.0.2.2')])
        resp['dry_run'] = True
        self.assertIsNone(lib.auto_ptr('example.com', resp))
        self.assertEqual(self.writes, [])

    def test_failures_are_reported_not_raised(self):
        self.failing[V4] = lib.HelperFailure('provider_error: echo of a secret')
        out = self.run_ptr(add=[rec('www', 'A', '192.0.2.2')])
        self.assertEqual(out['errors'], [{'zone': V4, 'error': 'provider_error'}])
        self.assertNotIn('secret', json.dumps(out))
        del self.failing[V4]
        self.write_error = lib.ActionError('records', 'stale')
        out = self.run_ptr(add=[rec('www', 'A', '192.0.2.2')])
        self.assertEqual(out['errors'], [{'zone': V4, 'error': 'stale'}])

    def test_a_module_needs_no_rule_for_the_reverse_zone(self):
        with as_module('mail1'):
            self.run_ptr(add=[rec('mail', 'A', '192.0.2.20')])
        self.assertEqual(self.writes[0]['zone'], V4)


class AutoPtrActionTests(Base):
    """Through the write actions, with the stub helper."""

    def setUp(self):
        super().setUp()
        self.respond({'list-providers': WITH_PTR})
        lib.add_zone({'zone': 'example.com', 'credential': self.add_cred()})
        lib.add_zone({'zone': V4, 'credential': self.add_cred(name='PDNS', provider='powerdns', fields={'api_key': 'k'})})
        lib.configure_module({'auto_ptr': ['example.com']})
        p = mock.patch.object(lib, '_read_zone', return_value=[])
        p.start()
        self.addCleanup(p.stop)

    def test_the_write_actions_report_ptr(self):
        add = [rec('www', 'A', '192.0.2.2')]
        self.respond({'apply-changes': dict(changes(add), before=[]), 'append-records': dict(changes(add), before=[])})
        for action, fn, data in (('apply-changes', lib.apply_changes, {'zone': 'example.com', 'remove': [], 'add': add}),
                                 ('append-records', lib.append_records, {'zone': 'example.com', 'records': add})):
            out = fn(data)
            validate(action, 'output', out)
            self.assertEqual(out['ptr']['changed'][0]['zone'], V4)
            line = lib.audit_line(action, data, out, 'ok')
            self.assertIn(' ptr=', line)
        # the reverse write went through the helper as its own apply-changes, with its label
        reverse = [c['req'] for c in self.calls() if c['req'].get('zone') == V4 and c['req']['op'] == 'apply-changes']
        self.assertEqual(reverse[0]['add'], [rec('2', 'PTR', 'www.example.com.')])

    def test_a_dry_run_writes_no_ptr(self):
        add = [rec('www', 'A', '192.0.2.2')]
        self.respond({'apply-changes': dict(changes(add), dry_run=True)})
        out = lib.apply_changes({'zone': 'example.com', 'remove': [], 'add': add, 'dry_run': True})
        self.assertNotIn('ptr', out)


if __name__ == '__main__':
    unittest.main()
