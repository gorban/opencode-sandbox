"""Fix round 1 (adversarial review of S5): the delta covers every judgment input, live replies are parsed against closed shapes,
stamp exceptions must be used, the INFORM table is escaped, and the branches the mutation sweep found untested."""
import copy
import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import lock_review as lr  # noqa: E402
from tools.dashboard.tests import lock_review_support as sup  # noqa: E402
from tools.dashboard.tests.lock_review_support import TODAY, World, dump, make_policy, make_stamp, neg, rec  # noqa: E402
from tools.dashboard.tests.test_lock_review_l import FRESH, Run, base_world, single  # noqa: E402

MSG = 'compromised, do not use'


def promoted():
    """base: ms is a deprecated transitive dependency; head: package.json makes ms direct. The ms lock entry is byte-identical."""
    base = World()
    base.add('debug', '4.3.4', direct=True)
    base.add('ms', '2.1.3', lock={'deprecated': MSG}, reg={'deprecated': MSG})
    head = copy.deepcopy(base)
    head.direct['ms'] = '2.1.3'
    return head, base


def scripted(allow_base, allow_head):
    base = World()
    base.add('esb', '1.0.0', direct=True, lock={'hasInstallScript': True}, reg={'scripts': {'postinstall': 'node x.js'}})
    base.allow_scripts = dict(allow_base)
    head = copy.deepcopy(base)
    head.allow_scripts = dict(allow_head)
    return head, base


class DeltaCoversEveryJudgmentInput(unittest.TestCase):
    @neg('L-DEPRECATED')
    def test_a_package_that_becomes_direct_is_judged_as_direct(self):
        head, base = promoted()
        r = Run(head, base=base)
        self.assertEqual((r.code, r.ids, r.packument_calls()), (1, {'L-DEPRECATED'}, ['ms']), r.out)
        # the control: nothing about ms changes, nothing about ms is judged, the run passes
        r = Run(base, base=base)
        self.assertEqual((r.code, r.packument_calls()), (0, []), r.out)
        return {'L-DEPRECATED'}

    def test_a_deprecation_accepted_record_still_clears_the_promoted_package(self):
        import hashlib
        record = rec('ms', '2.1.3', 'deprecated-direct', '2026-12-20', message_sha256=hashlib.sha256(MSG.encode()).hexdigest())
        policy = make_policy([record])
        head, base = promoted()
        r = Run(head, base=base, policy=policy, base_policy=policy, exceptions=[record])
        self.assertEqual(r.code, 0, r.out)

    @neg('L-ALLOWSCRIPTS')
    def test_removing_an_allow_scripts_entry_judges_the_unchanged_script_bearing_package(self):
        head, base = scripted({'esb': False}, {})
        r = Run(head, base=base)
        self.assertEqual((r.code, r.ids, r.packument_calls()), (1, {'L-ALLOWSCRIPTS'}, ['esb']), r.out)
        # the key may change form (name to name@version) without a finding, and a value that is not false is one
        h2, b2 = scripted({'esb': False}, {'esb@1.0.0': False})
        self.assertEqual(Run(h2, base=b2).code, 0)
        h3, b3 = scripted({'esb': False}, {'esb': True})
        self.assertIn('L-ALLOWSCRIPTS', Run(h3, base=b3).ids)
        return r.ids

    def test_a_package_json_change_that_touches_nothing_judged_judges_nothing(self):
        head, base = promoted()
        head = copy.deepcopy(base)
        extra = json.loads(head.package_json())
        extra['description'] = 'unrelated'
        r = Run(head, base=base, package_json=dump(extra))
        self.assertEqual((r.code, r.packument_calls()), (0, []), r.out)

    def test_a_stamp_record_added_for_an_unchanged_package_does_not_judge_it_and_is_refused(self):
        # fix round 2 (re-review 1 P2-1): a stamp record is not a judgment input. An unchanged entry is not re-judged live, and a record the
        # base stamp did not hold for it is neither used nor carried, so it is L-STAMP-UNUSED (here also S-STAMP-ONLY: the lock is unchanged) (round 1 had it re-judge the package and pass).
        w = base_world()
        base = copy.deepcopy(w)
        record = rec('ms', '2.1.3', 'age', '2026-12-20')
        policy = make_policy([record])
        base_stamp = make_stamp(base, base.lock_bytes(), review='2026-11-30')
        r = Run(w, base=base, policy=policy, base_policy=policy, exceptions=[record], exclude=['ms'], base_stamp=base_stamp)
        self.assertEqual((r.code, r.ids, r.packument_calls()), (1, {'S-STAMP-ONLY', 'L-STAMP-UNUSED'}, []), r.out)
        r2 = Run(w, base=base, base_stamp=base_stamp)
        self.assertEqual(r2.packument_calls(), [], r2.out)

    def test_a_smaller_before_judges_the_whole_lock(self):
        w = base_world()
        base = copy.deepcopy(w)
        later_base = make_stamp(base, base.lock_bytes(), review='2026-12-02')
        r = Run(w, base=base, review='2026-11-30', base_stamp=later_base)          # head's before (11-23) is earlier than base's (11-25)
        self.assertEqual(r.packument_calls(), ['debug', 'ms'], r.out)
        self.assertEqual(Run(w, base=base, review='2026-12-02', base_stamp=later_base).packument_calls(), [])

    def test_an_unreadable_base_package_json_re_judges_every_direct_entry(self):
        w = base_world()
        r = Run(w, base=copy.deepcopy(w), base_package_json=b'{')
        self.assertEqual(r.packument_calls(), ['debug', 'ms'], r.out)


class ReplyShapes(unittest.TestCase):
    """r11 A.3: never skip and pass. A live reply that is not the expected shape is exit 2."""

    def osv_run(self, reply_for_dash):
        w, base = single()
        net = w.net()

        def batch(queries):
            net.calls.append(('osv_batch', len(queries)))
            return {'results': [reply_for_dash if q['package']['name'] == 'dash' else {} for q in queries]}
        net.osv_batch = batch
        return Run(w, base=base, net=net)

    def test_osv_replies_that_are_not_the_shape_are_exit_two_and_never_pass(self):
        vulns = 'OSV vulns is not a list of records with a string id'
        token = 'OSV next_page_token is not a non-empty string'
        bad = {
            'vulns an object': ({'vulns': {'id': 'MAL-2026-0001', 'modified': 'x'}}, vulns),
            'vuln item without id': ({'vulns': [{'ID': 'MAL-2026-0001'}]}, vulns),
            'vulns a string': ({'vulns': 'MAL-2026-0001'}, vulns),
            'vuln item a string': ({'vulns': ['MAL-2026-0001']}, vulns),
            'vuln id a number': ({'vulns': [{'id': 5}]}, vulns),
            'empty page token': ({'vulns': [], 'next_page_token': ''}, token),
            'page token a number': ({'vulns': [], 'next_page_token': 5}, token),
            'page token a list': ({'vulns': [], 'next_page_token': ['t']}, token),
            'result a list': ([], 'OSV result has the wrong shape'),
            'result a string': ('MAL-2026-0001', 'OSV result has the wrong shape'),
        }
        for label, (reply, needle) in bad.items():
            r = self.osv_run(reply)
            self.assertEqual(r.code, 2, (label, r.out))
            self.assertIn(needle, r.out, label)
            self.assertNotIn('PASS', r.out, label)
        good = self.osv_run({'vulns': []})
        self.assertEqual(good.code, 0, good.out)

    def test_osv_pagination_must_end_and_every_page_must_be_the_shape(self):
        w, base = single()
        net = w.net()
        net.osv_batch = lambda queries: {'results': [{'vulns': [], 'next_page_token': 'again'} if q.get('package', {}).get('name') == 'dash'
                                                     else {} for q in queries]}
        r = Run(w, base=base, net=net)
        self.assertEqual(r.code, 2, r.out)
        self.assertIn('OSV pagination did not end', r.out)
        w2, base2 = single()
        net2 = w2.net()

        def batch(queries):
            if queries[0].get('page_token'):
                return {'results': []}                                    # the page reply is not one result for one query
            return {'results': [{'vulns': [], 'next_page_token': 't'} if q['package']['name'] == 'dash' else {} for q in queries]}
        net2.osv_batch = batch
        r2 = Run(w2, base=base2, net=net2)
        self.assertEqual(r2.code, 2, r2.out)
        self.assertIn('OSV page reply has the wrong shape', r2.out)

    def test_an_osv_id_without_a_record_is_exit_two(self):
        w, base = single()
        w.osv[('dash', '1.0.0')] = ['GHSA-gone']              # listed by querybatch, no record behind it
        r = Run(w, base=base)
        self.assertEqual(r.code, 2, r.out)
        self.assertIn('OSV has no record for a listed id', r.out)

    def test_osv_batch_replies_of_the_wrong_shape_are_exit_two(self):
        for reply in (None, [], {}, {'results': {}}, {'results': []}, {'results': [{}, {}, {}, {}]}, 'x'):
            w, base = single()
            net = w.net()
            net.osv_batch = lambda q, reply=reply: reply
            r = Run(w, base=base, net=net)
            self.assertEqual(r.code, 2, reply)
            self.assertIn('OSV batch reply has the wrong shape', r.out)

    def test_osv_vulnerability_records_of_the_wrong_shape_are_exit_two(self):
        bad = {
            'not an object': 'GHSA',
            'no id': {'summary': 'x'},
            'aliases a string': {'id': 'G-1', 'aliases': 'MAL-2026-1'},
            'aliases with a number': {'id': 'G-1', 'aliases': [1]},
            'database_specific a list': {'id': 'G-1', 'database_specific': []},
            'severity a number': {'id': 'G-1', 'database_specific': {'severity': 5}},
            'cwe_ids a string': {'id': 'G-1', 'database_specific': {'cwe_ids': 'CWE-506'}},
            'severity a dict': {'id': 'G-1', 'severity': {'score': 'CVSS:3.1'}},
            'severity score a number': {'id': 'G-1', 'severity': [{'type': 'CVSS_V3', 'score': 9.8}]},
            'withdrawn a bool': {'id': 'G-1', 'withdrawn': True},
        }
        for label, doc in bad.items():
            w, base = single()
            w.osv[('dash', '1.0.0')] = ['G-1']
            w.vulns['G-1'] = doc
            r = Run(w, base=base)
            self.assertEqual(r.code, 2, (label, r.out))
            self.assertIn('an OSV record is not the expected shape', r.out, label)

    def test_registry_documents_that_are_not_the_shape_are_exit_two(self):
        dist_bad = lambda v: (lambda doc: doc.__setitem__('dist', v))
        mutations = {
            'dist a list': dist_bad([]),
            'dist missing': lambda d: d.pop('dist'),
            'integrity a number': lambda d: d['dist'].__setitem__('integrity', 5),
            'tarball a list': lambda d: d['dist'].__setitem__('tarball', ['x']),
            'signatures a string': lambda d: d['dist'].__setitem__('signatures', 'x'),
            'signature item a string': lambda d: d['dist'].__setitem__('signatures', ['x']),
            'signature keyid a number': lambda d: d['dist'].__setitem__('signatures', [{'keyid': 5, 'sig': 'x'}]),
            'attestations a list': lambda d: d['dist'].__setitem__('attestations', []),
            'scripts a list': lambda d: d.__setitem__('scripts', []),
            'hasInstallScript a string': lambda d: d.__setitem__('hasInstallScript', 'true'),
            'deprecated a number': lambda d: d.__setitem__('deprecated', 5),
            'license a number': lambda d: d.__setitem__('license', 5),
            'os a dict': lambda d: d.__setitem__('os', {'x': 1}),
            'cpu a list of numbers': lambda d: d.__setitem__('cpu', [1]),
            'bin a number': lambda d: d.__setitem__('bin', 5),
            'bin value a number': lambda d: d.__setitem__('bin', {'x': 5}),
            'engines a string': lambda d: d.__setitem__('engines', 'node'),
            '_npmUser a string': lambda d: d.__setitem__('_npmUser', 'x'),
            'bundleDependencies a string': lambda d: d.__setitem__('bundleDependencies', 'x'),
            'optionalDependencies a list': lambda d: d.__setitem__('optionalDependencies', []),
        }
        for label, mutate in mutations.items():
            w, base = single()
            mutate(w.packuments['dash']['versions']['1.0.0'])
            r = Run(w, base=base)
            self.assertEqual(r.code, 2, (label, r.out))
            self.assertIn("registry or OSV unreachable: 'dash'@'1.0.0'", r.out, label)
            self.assertNotIn('PASS', r.out)
        for label, mutate in {'versions a list': lambda p: p.__setitem__('versions', []),
                              'time a list': lambda p: p.__setitem__('time', []),
                              'time without versions': lambda p: p.pop('versions'),
                              'a time value a dict': lambda p: p['time'].__setitem__('modified', {})}.items():
            w, base = single()
            mutate(w.packuments['dash'])
            r = Run(w, base=base)
            self.assertEqual(r.code, 2, label)
            self.assertIn('is not the expected shape', r.out, label)
        w, base = single()
        w.packuments['dash'] = ['not', 'an', 'object']
        r = Run(w, base=base)
        self.assertEqual(r.code, 2)
        self.assertIn('is not the expected shape', r.out)

    def test_shapes_the_registry_really_returns_pass(self):
        # a registry that returns string forms, optional fields and other fields it is not asked about
        w, base = single(lock={'os': ['linux'], 'bin': {'dash': 'bin/x'}},
                         reg={'os': 'linux', 'bin': 'bin/x', 'deprecated': '', 'dist_other': 1, 'maintainers': [{'name': 'x'}],
                              'scripts': {'test': 'x'}, 'license': {'type': 'MIT'}, '_npmUser': {'name': 'x'}, 'engines': {}})
        w.packuments['dash']['versions']['1.0.0']['dist']['attestations'] = {'url': 'x', 'provenance': {'predicateType': 'p'}}
        self.assertEqual(Run(w, base=base).code, 0)
        w.packuments['dash']['readme'] = 'ignored'
        self.assertEqual(Run(w, base=base).code, 0)

    def test_a_missing_package_is_still_a_finding_not_an_outage(self):
        w, base = single()
        del w.packuments['dash']
        r = Run(w, base=base)
        self.assertEqual((r.code, r.ids), (1, {'L-REGISTRY'}))


class StampExceptionsMustBeUsed(unittest.TestCase):
    @neg('L-STAMP-UNUSED')
    def test_an_online_review_refuses_a_stamp_that_records_an_exception_it_did_not_use(self):
        w = base_world()
        record = rec('dash', '1.0.1', 'age', '2026-12-20')
        policy = make_policy([record])
        stamp = make_stamp(w, w.lock_bytes(), exceptions=[record], exclude=['dash'])
        r = Run(w, base=copy.deepcopy(w), policy=policy, base_policy=policy, stamp=stamp)
        self.assertEqual((r.code, r.ids), (1, {'L-STAMP-UNUSED'}), r.out)
        # the same stamp with the exception used passes
        w2, base2 = single(version='1.0.1', published=FRESH)
        self.assertEqual(Run(w2, base=base2, policy=policy, base_policy=policy, exceptions=[record], exclude=['dash']).code, 0)
        return r.ids

    @neg('S-STAMP-ONLY')
    def test_the_stamp_only_rule_applies_when_package_json_changes_without_the_lock(self):
        w = base_world()
        w.add('dash', '1.0.1')
        lock = w.lock_bytes()
        record = rec('dash', '1.0.1', 'age', '2026-12-20')
        policy = make_policy([record])
        base_stamp = make_stamp(w, lock, review='2026-11-30')
        head_stamp = make_stamp(w, lock, review='2026-12-01', exceptions=[record], exclude=['dash'])
        pkg_base = w.package_json()
        pkg_head = dump(dict(json.loads(pkg_base), description='x'))
        got = set()
        for mode in ('--offline', '--online'):
            case = sup.Case()
            try:
                argv = [mode, '--ci', '--today', TODAY, '--policy', case.put('p.json', policy), '--base-policy', case.put('bp.json', policy),
                        '--lock', case.put('l.json', lock), '--base-lock', case.put('bl.json', lock),
                        '--stamp', case.put('s.json', head_stamp), '--base-stamp', case.put('bs.json', base_stamp),
                        '--package-json', case.put('pk.json', pkg_head), '--base-package-json', case.put('bpk.json', pkg_base)]
                code, out = case.run(argv, net=w.net())
                self.assertEqual(code, 1, (mode, out))
                self.assertIn('S-STAMP-ONLY', sup.ids_of_output(out), mode)
                got |= sup.ids_of_output(out)
            finally:
                case.close()
        return got

    def test_a_malformed_base_stamp_fails_the_stamp_only_rule(self):
        w = base_world()
        lock = w.lock_bytes()
        case = sup.Case()
        try:
            argv = ['--offline', '--ci', '--today', TODAY, '--policy', case.put('p.json', make_policy()), '--lock', case.put('l.json', lock),
                    '--base-lock', case.put('bl.json', lock), '--stamp', case.put('s.json', make_stamp(w, lock)),
                    '--base-stamp', case.put('bs.json', b'{"not": "a stamp"}')]
            code, out = case.run(argv)
            self.assertEqual(code, 1, out)
            self.assertIn('S-STAMP-ONLY', sup.ids_of_output(out))
            self.assertIn('the base stamp is not well-formed', lr_detail(case, argv))
        finally:
            case.close()


def lr_detail(case, argv):
    code, out = case.run([a for a in argv if a != '--ci'] + ['--explain'])
    return out


class InformIsEscaped(unittest.TestCase):
    def test_registry_control_characters_never_reach_the_private_table_raw(self):
        esc = '\x1b]0;owned\x07\x1b[2J\r\n|'
        base = World()
        base.add('debug', '4.3.4', direct=True)
        head = copy.deepcopy(base)
        head.add('ms', '2.1.3', lock={'deprecated': 'old' + esc}, reg={'deprecated': 'old' + esc})
        tmp = pathlib.Path(tempfile.mkdtemp(prefix='lr-inform-')).resolve()
        self.addCleanup(shutil.rmtree, tmp, True)
        target = tmp / 'inform.md'
        r = Run(head, base=base, extra=['--inform-out', str(target)])
        self.assertEqual(r.code, 0, r.out)
        data = target.read_bytes()
        for byte in (b'\x1b', b'\x07', b'\r'):
            self.assertNotIn(byte, data)
        self.assertTrue(data.isascii())
        self.assertIn(b'old\\x1b]0;owned\\x07\\x1b[2J\\r\\n\\|', data)          # escaped, readable, and the table cell is not broken
        self.assertEqual(sum(1 for line in data.splitlines() if line.startswith(b'| deprecated-transitive')), 1)


class UntestedBranches(unittest.TestCase):
    @neg('S-LOCK-SHAPE')
    def test_each_shape_departure_of_the_lock_is_its_own_finding(self):
        # review P2-5 (the survivor L0602): the rule is asserted per input, not as a union
        got = set()
        for label, mutate in {'dependencies section': lambda o: o.__setitem__('dependencies', {}),
                              'extra top-level key': lambda o: o.__setitem__('extra', 1),
                              'no packages': lambda o: o.pop('packages'),
                              'packages a list': lambda o: o.__setitem__('packages', []),
                              'no root entry': lambda o: o['packages'].pop(''),
                              'root entry a string': lambda o: o['packages'].__setitem__('', 'x')}.items():
            w = base_world()
            obj = w.lock()
            mutate(obj)
            data = dump(obj)
            case = sup.Case()
            try:
                code, out = case.run(sup.offline_args(case, data, make_stamp(w, data)))
            finally:
                case.close()
            self.assertEqual(code, 1, label)
            self.assertIn('S-LOCK-SHAPE', sup.ids_of_output(out), label)
            got |= sup.ids_of_output(out)
        return got

    def test_a_response_over_the_size_cap_is_refused_even_when_the_prefix_parses(self):
        import io
        from unittest import mock

        class Opener:
            def open(self, req, timeout=None):
                return io.BytesIO(b'{}' + b' ' * 40)
        with mock.patch.object(lr.urllib.request, 'build_opener', lambda *h: Opener()), mock.patch.object(lr, 'SMALL_LIMIT', 8):
            net = lr.HttpNetwork()
            with self.assertRaisesRegex(lr.Unreachable, 'response too large'):
                net.keys()

    @neg('S-ENTRY-KIND')
    def test_a_lock_entry_that_is_not_an_object_is_a_finding_not_dropped(self):
        w = base_world()
        lock = w.lock()
        lock['packages']['node_modules/odd'] = 'a string'
        data = dump(lock)
        case = sup.Case()
        try:
            code, out = case.run(sup.offline_args(case, data, make_stamp(w, data)))
            self.assertEqual(code, 1, out)
            self.assertIn('S-ENTRY-KIND', sup.ids_of_output(out))
            return sup.ids_of_output(out)
        finally:
            case.close()

    @neg('L-INPUT')
    def test_package_json_that_is_not_strict_json_is_a_finding(self):
        w = base_world()
        for data in (b'{', b'{"a": 1, "a": 2}', b'\xff'):
            r = Run(w, package_json=data)
            self.assertEqual((r.code, r.ids), (1, {'L-INPUT'}), (data, r.out))
        return {'L-INPUT'}

    def test_the_stamp_is_over_the_whole_exception_set(self):
        # a stamp that names an exception twice is not a stamp
        w = base_world()
        record = rec('dash', '1.0.1', 'age', '2026-12-20')
        stamp = make_stamp(w, w.lock_bytes(), exceptions=[record, dict(record)], exclude=['dash'])
        case = sup.Case()
        try:
            code, out = case.run(sup.offline_args(case, w.lock_bytes(), stamp, make_policy([record])))
            self.assertIn('S-STAMP-FORMAT', sup.ids_of_output(out))
        finally:
            case.close()


if __name__ == '__main__':
    unittest.main()
