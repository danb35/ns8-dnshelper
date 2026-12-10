"""Reverse DNS audit (DESIGN.md, Reverse DNS: audit and automatic PTR records)."""
import json
import os
import shutil
import subprocess
import unittest
from unittest import mock

from test_dnshelper_lib import PROVIDERS, Base, as_module, lib
from test_health import validate

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
CASES = os.path.join(HERE, 'reverse_cases.json')

WITH_PTR = dict(PROVIDERS, providers=PROVIDERS['providers'] + [{
    'name': 'powerdns', 'label': 'PowerDNS', 'types': ['A', 'AAAA', 'PTR'],
    'fields': [{'name': 'api_key', 'label': 'API key', 'secret': True, 'required': True}]}])

V4 = '2.0.192.in-addr.arpa'
V6 = '8.b.d.0.1.0.0.2.ip6.arpa'


def rec(name, rtype, data, ttl=300):
    return {'name': name, 'type': rtype, 'ttl': ttl, 'data': data}


class ReverseNameTests(unittest.TestCase):
    def test_the_shared_cases(self):
        with open(CASES) as f:
            for rtype, address, want in json.load(f):
                self.assertEqual(lib.reverse_name(rtype, address), want, (rtype, address))

    def test_the_ui_agrees_on_the_shared_cases(self):
        """ui/src/lib/reverse.js gives the same names (skipped without node)."""
        node = shutil.which('node')
        if not node:
            self.skipTest('node not installed')
        script = r'''
import fs from "fs";
const src = fs.readFileSync(process.argv[1], "utf8");
const m = await import("data:text/javascript," + encodeURIComponent(src));
const cases = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
console.log(JSON.stringify(cases.map(([t, a]) => m.reverseName(t, a))));
'''
        out = subprocess.run([node, '--input-type=module', '-e', script,
                              os.path.join(ROOT, 'ui', 'src', 'lib', 'reverse.js'), CASES],
                             capture_output=True, text=True, check=True).stdout
        with open(CASES) as f:
            cases = json.load(f)
        for (rtype, address, want), got in zip(cases, json.loads(out)):
            self.assertEqual(got, want, (rtype, address))

    def test_address_of_a_reverse_name(self):
        self.assertEqual(lib.address_of('10.2.0.192.in-addr.arpa'), '192.0.2.10')
        self.assertEqual(lib.address_of(lib.reverse_name('AAAA', '2001:db8::1')), '2001:db8::1')
        self.assertEqual(lib.address_of('2.0.192.in-addr.arpa'), '')
        self.assertEqual(lib.address_of('www.example.com'), '')


class AuditTests(Base):
    def setUp(self):
        super().setUp()
        self.respond({'list-providers': WITH_PTR})
        cf = self.add_cred()
        pdns = self.add_cred(name='PDNS', provider='powerdns', fields={'api_key': 'k'})
        for z in ('example.com', 'example.org'):
            lib.add_zone({'zone': z, 'credential': cf})
        for z in (V4, V6):
            lib.add_zone({'zone': z, 'credential': pdns})
        self.zones = {'example.com': [], 'example.org': [], V4: [], V6: []}
        self.failing = {}
        patcher = mock.patch.object(lib, '_read_zone', side_effect=self.read)
        patcher.start()
        self.addCleanup(patcher.stop)

    def read(self, zone):
        if zone in self.failing:
            raise self.failing[zone]
        return self.zones[zone]

    def audit(self, zone=V4):
        out = lib.audit_ptr({'zone': zone})
        validate('audit-ptr', 'output', out)
        return out

    def by_status(self, out):
        return {(f['status'], f['address'] or f['name']) for f in out['findings']}

    def test_ok_missing_and_different(self):
        self.zones['example.com'] = [rec('@', 'A', '192.0.2.1'), rec('www', 'A', '192.0.2.2', 600),
                                     rec('mail', 'A', '192.0.2.3'), rec('www', 'TXT', 'x')]
        self.zones[V4] = [rec('1', 'PTR', 'example.com.', 3600), rec('3', 'PTR', 'old.example.com.', 3600)]
        out = self.audit()
        self.assertEqual(self.by_status(out), {('ok', '192.0.2.1'), ('missing', '192.0.2.2'),
                                               ('different', '192.0.2.3')})
        f = {x['address']: x for x in out['findings']}
        self.assertEqual(f['192.0.2.2']['fix'], {'remove': [], 'add': [rec('2', 'PTR', 'www.example.com.', 600)]})
        self.assertTrue(f['192.0.2.2']['ticked'])
        self.assertEqual(f['192.0.2.3']['fix'], {'remove': [rec('3', 'PTR', 'old.example.com.', 3600)],
                                                 'add': [rec('3', 'PTR', 'mail.example.com.', 3600)]})
        self.assertEqual(f['192.0.2.1']['fix'], None)
        # the most urgent first
        self.assertEqual([x['status'] for x in out['findings']], ['different', 'missing', 'ok'])
        self.assertEqual(out['counts']['missing'], 1)

    def test_ptr_values_compare_without_case_or_final_dot(self):
        self.zones['example.com'] = [rec('www', 'A', '192.0.2.2')]
        self.zones[V4] = [rec('2', 'PTR', 'WWW.Example.COM')]
        self.assertEqual(self.by_status(self.audit()), {('ok', '192.0.2.2')})

    def test_several_ptr_values_are_different(self):
        self.zones['example.com'] = [rec('www', 'A', '192.0.2.2')]
        self.zones[V4] = [rec('2', 'PTR', 'www.example.com.'), rec('2', 'PTR', 'other.example.org.')]
        f = self.audit()['findings'][0]
        self.assertEqual(f['status'], 'different')
        self.assertEqual(len(f['fix']['remove']), 2)

    def test_a_shared_address_gets_no_fix(self):
        self.zones['example.com'] = [rec('www', 'A', '192.0.2.5')]
        self.zones['example.org'] = [rec('@', 'A', '192.0.2.5')]
        f = self.audit()['findings'][0]
        self.assertEqual((f['status'], f['hosts'], f['fix']), ('shared', ['example.org', 'www.example.com'], None))
        # pointing to one of them is fine
        self.zones[V4] = [rec('5', 'PTR', 'example.org.')]
        self.assertEqual(self.audit()['findings'][0]['status'], 'ok')

    def test_stale_unmanaged_and_unknown_ptr_records(self):
        self.zones['example.com'] = [rec('www', 'A', '192.0.2.9')]
        self.zones[V4] = [rec('7', 'PTR', 'gone.example.com.'), rec('8', 'PTR', 'host.elsewhere.net.'),
                          rec('6', 'PTR', 'www.example.com.'), rec('4', 'PTR', 'x.example.org.')]
        self.failing['example.org'] = lib.HelperFailure('provider_error: secret echo')
        out = self.audit()
        self.assertEqual(self.by_status(out), {('missing', '192.0.2.9'), ('stale', '192.0.2.7'), ('stale', '192.0.2.6'),
                                               ('unmanaged', '192.0.2.8'), ('unknown', '192.0.2.4')})
        stale = [f for f in out['findings'] if f['status'] == 'stale']
        self.assertTrue(all(not f['ticked'] and f['fix']['add'] == [] for f in stale))
        self.assertEqual(out['errors'], [{'zone': 'example.org', 'error': 'provider_error'}])
        self.assertNotIn('secret', json.dumps(out))

    def test_addresses_outside_the_zone_and_wildcards_are_left_out(self):
        self.zones['example.com'] = [rec('www', 'A', '198.51.100.1'), rec('*', 'A', '192.0.2.1'),
                                     rec('v6', 'AAAA', '2001:db8::1'), rec('bad', 'A', 'not-an-address')]
        self.assertEqual(self.audit()['findings'], [])
        out = self.audit(V6)
        self.assertEqual(self.by_status(out), {('missing', '2001:db8::1')})
        self.assertEqual(out['findings'][0]['fix']['add'][0]['name'], '1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0')

    def test_a_more_specific_reverse_zone_takes_its_addresses(self):
        lib.add_zone({'zone': '10.2.0.192.in-addr.arpa', 'credential': lib._load_zones()[V4]['credential']})
        self.zones['10.2.0.192.in-addr.arpa'] = []
        self.zones['example.com'] = [rec('www', 'A', '192.0.2.10'), rec('mail', 'A', '192.0.2.11')]
        self.assertEqual(self.by_status(self.audit()), {('missing', '192.0.2.11')})

    def test_only_a_reverse_zone_with_ptr_records(self):
        self.assertRejects(lib.audit_ptr, {'zone': 'example.com'}, 'not_reverse_zone')
        self.assertRejects(lib.audit_ptr, {'zone': '3.0.192.in-addr.arpa'}, 'zone_not_found')
        lib.add_zone({'zone': '100.51.198.in-addr.arpa', 'credential': lib._load_zones()['example.com']['credential']})
        self.assertRejects(lib.audit_ptr, {'zone': '100.51.198.in-addr.arpa'}, 'not_reverse_zone')

    def test_an_unreadable_reverse_zone_is_an_error(self):
        self.failing[V4] = lib.ActionError('credential', 'auth_failed')
        self.assertRejects(lib.audit_ptr, {'zone': V4}, 'auth_failed')

    def test_administrators_only(self):
        with as_module('dnsapi1'):
            self.assertRejects(lib.audit_ptr, {'zone': V4}, 'not_permitted')

    def test_reads_only(self):
        self.zones['example.com'] = [rec('www', 'A', '192.0.2.2')]
        with mock.patch.object(lib, '_write') as write:
            self.audit()
        write.assert_not_called()
        self.assertNotIn('audit-ptr', lib.MUTATING)


if __name__ == '__main__':
    unittest.main()
