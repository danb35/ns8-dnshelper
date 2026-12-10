"""The Records page's pending changes (ui/src/lib/pending.js), run with node.

DESIGN.md, Records editor: Staged changes and bulk operations. Skipped without
node, unless DNSHELPER_REQUIRE_NODE is set (as in CI), where that is a failure.
"""
import json
import os
import shutil
import subprocess
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
PENDING = os.path.join(ROOT, 'ui', 'src', 'lib', 'pending.js')


def node_or_skip(test):
    node = shutil.which('node')
    if not node:
        if os.environ.get('DNSHELPER_REQUIRE_NODE'):
            test.fail('node not installed, and DNSHELPER_REQUIRE_NODE is set')
        test.skipTest('node not installed')
    return node


def call(test, fn, *args):
    """pending.js's fn(*args), through JSON."""
    script = r'''
import fs from "fs";
const src = fs.readFileSync(process.argv[1], "utf8");
const m = await import("data:text/javascript," + encodeURIComponent(src));
const [fn, args] = JSON.parse(process.argv[2]);
let out = m[fn](...args);
if (typeof out === "function") {
  out = args.length > 1 ? args[1].map(out) : null;
}
console.log(JSON.stringify(out === undefined ? null : out));
'''
    out = subprocess.run([node_or_skip(test), '--input-type=module', '-e', script, PENDING,
                          json.dumps([fn, list(args)])],
                         capture_output=True, text=True, check=True).stdout
    return json.loads(out)


def rec(name, rtype, data, ttl=300):
    return {'name': name, 'type': rtype, 'ttl': ttl, 'data': data}


WWW = rec('www', 'A', '192.0.2.1')
MAIL = rec('mail', 'A', '192.0.2.2')
MX = rec('@', 'MX', '10 Mail.Example.com.')


class PendingTests(unittest.TestCase):
    def test_a_changeset_removes_old_records_without_their_ttl(self):
        changes = [{'kind': 'add', 'new': MAIL},
                   {'kind': 'edit', 'old': WWW, 'new': rec('www', 'A', '192.0.2.9')},
                   {'kind': 'delete', 'old': MX}]
        self.assertEqual(call(self, 'changeset', changes), {
            'remove': [{'name': 'www', 'type': 'A', 'data': '192.0.2.1'},
                       {'name': '@', 'type': 'MX', 'data': '10 Mail.Example.com.'}],
            'add': [MAIL, rec('www', 'A', '192.0.2.9')]})

    def test_groups_respect_the_limit_and_keep_edits_whole(self):
        adds = [{'kind': 'add', 'new': rec(f'h{i}', 'A', '192.0.2.1')} for i in range(3)]
        edits = [{'kind': 'edit', 'old': rec(f'e{i}', 'A', '192.0.2.1'),
                  'new': rec(f'e{i}', 'A', '192.0.2.2')} for i in range(2)]
        got = call(self, 'groups', adds + edits, 2)
        self.assertEqual([len(g) for g in got], [2, 2, 1])
        for g in got:
            self.assertLessEqual(sum(1 for c in g if c.get('new')), 2)
            self.assertLessEqual(sum(1 for c in g if c.get('old')), 2)
        self.assertEqual(call(self, 'groups', []), [])

    def test_name_patterns_match_whole_names_without_case(self):
        names = ['www', 'WWW2', 'mail', 'a.b', 'axb']
        self.assertEqual(call(self, 'nameMatcher', 'www*', names),
                         [True, True, False, False, False])
        self.assertEqual(call(self, 'nameMatcher', 'a.b', names),
                         [False, False, False, True, False])
        self.assertEqual(call(self, 'nameMatcher', '???l', names),
                         [False, False, True, False, False])
        self.assertEqual(call(self, 'nameMatcher', '', names), [True] * 5)

    def test_find_and_replace(self):
        records = [WWW, MAIL, rec('@', 'TXT', 'v=spf1 ip4:192.0.2.1 -all')]
        got = call(self, 'findReplace', records,
                   {'find': '192.0.2.1', 'replace': '198.51.100.1', 'type': 'A', 'name': ''})
        self.assertEqual(got, [{'kind': 'edit', 'old': WWW,
                                'new': rec('www', 'A', '198.51.100.1')}])
        # any type; a pattern taken literally, not as a regular expression
        got = call(self, 'findReplace', records, {'find': '.0.2.1', 'replace': '.0.2.7'})
        self.assertEqual([c['new']['data'] for c in got],
                         ['192.0.2.7', 'v=spf1 ip4:192.0.2.7 -all'])
        self.assertEqual(call(self, 'findReplace', records, {'find': '192x0'}), [])
        # case
        mx = [MX]
        self.assertEqual(len(call(self, 'findReplace', mx, {'find': 'mail.example', 'replace': 'mx.example'})), 1)
        self.assertEqual(call(self, 'findReplace', mx,
                              {'find': 'mail.example', 'replace': 'x', 'matchCase': True}), [])
        self.assertEqual(call(self, 'findReplace', mx, {'find': ''}), [])

    def test_set_ttl_leaves_out_records_that_have_it(self):
        got = call(self, 'setTtl', [WWW, rec('mail', 'A', '192.0.2.2', 60)], 60)
        self.assertEqual(got, [{'kind': 'edit', 'old': WWW, 'new': rec('www', 'A', '192.0.2.1', 60)}])

    def test_stage_skips_a_second_change_to_one_record(self):
        first = [{'kind': 'delete', 'old': WWW}]
        got = call(self, 'stage', first, [
            {'kind': 'edit', 'old': WWW, 'new': rec('www', 'A', '192.0.2.5')},
            {'kind': 'add', 'new': MAIL},
            {'kind': 'delete', 'old': MX},
            {'kind': 'delete', 'old': MX}])
        self.assertEqual((got['added'], got['skipped']), (2, 2))
        self.assertEqual([c['kind'] for c in got['pending']], ['delete', 'add', 'delete'])

    def test_owner_keys_ignore_host_name_case_and_final_dot(self):
        self.assertEqual(call(self, 'ownerKey', MX), '@|MX|10 mail.example.com')
        self.assertEqual(call(self, 'ownerKey', rec('WWW', 'TXT', 'Abc.')), 'www|TXT|Abc.')

    def test_watchers(self):
        watches = [{'name': '@', 'type': 'MX', 'callers': ['module/mail1']},
                   {'name': '@', 'type': 'MX', 'data': '10 mail.example.com',
                    'callers': ['module/mail1', 'module/kumo1']},
                   {'name': '@', 'type': 'MX', 'data': '20 other.example.com',
                    'callers': ['module/other1']}]
        self.assertEqual(call(self, 'watchersOf', watches, MX), ['mail1', 'kumo1'])
        self.assertEqual(call(self, 'watchersOf', watches, WWW), [])
        self.assertEqual(call(self, 'watchersOf', None, WWW), [])


if __name__ == '__main__':
    unittest.main()
