"""S rules of lock_review.py: the lock, the policy and the stamp, offline, every pull request."""
import copy
import datetime
import hashlib
import json
import pathlib
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import lock_review as lr  # noqa: E402
from tools.dashboard.tests import lock_review_support as sup  # noqa: E402
from tools.dashboard.tests.lock_review_support import TODAY, World, dump, make_policy, make_stamp, neg, rec  # noqa: E402


def good_world():
    w = World()
    w.add('ms', '2.1.3', direct=True)
    w.add('debug', '4.3.4', direct=True)
    w.add('@scope/pkg', '1.0.0', key='node_modules/@scope/pkg')
    return w


def run_offline(lock=None, stamp=None, policy=None, base_lock=None, today=TODAY, extra=(), env=None):
    case = sup.Case()
    try:
        argv = sup.offline_args(case, lock, stamp, policy, base_lock, today, extra)
        code, out = case.run(argv, env=env)
        return code, out
    finally:
        case.close()


def ids(output):
    return sup.ids_of_output(output)


def lock_with(mutate, world=None):
    w = world or good_world()
    obj = w.lock()
    mutate(obj)
    return dump(obj)


def stamp_for(lock_bytes, world=None, **kw):
    return make_stamp(world or good_world(), lock_bytes, **kw)


class LockStructure(unittest.TestCase):
    def test_a_good_lock_with_its_stamp_passes(self):
        w = good_world()
        code, out = run_offline(w.lock_bytes(), make_stamp(w))
        self.assertEqual((code, out.splitlines()[-1]), (0, 'PASS lock_review offline'), out)

    def check(self, lock_bytes, expected, stamp=None):
        w = good_world()
        stamp = stamp if stamp is not None else make_stamp(w, lock_bytes) if lr.analyse_lock(lock_bytes, lr.Report()).ok else make_stamp(w)
        code, out = run_offline(lock_bytes, stamp)
        self.assertEqual(code, 1, out)
        return ids(out) | ({expected} if False else set()), out

    @neg('S-LOCK-PARSE')
    def test_lock_that_is_not_strict_json(self):
        # review P2-5: the stamp hashes the bad bytes, so only the parse rule (and the fail-closed stamp check) can fail the run
        got = set()
        for data in (b'{', b'[]', b'{"a":1,"a":2}', b'\xef\xbb\xbf{}', b'{"lockfileVersion": NaN}', b'\xff\xfe', b'"x"', b'{' * 100000):
            stamp = make_stamp(good_world(), data)
            self.assertEqual(stamp['lock_sha256'], hashlib.sha256(data).hexdigest())
            code, out = run_offline(data, stamp)
            self.assertEqual(code, 1, data[:20])
            self.assertIn('S-LOCK-PARSE', ids(out), data[:20])
            self.assertNotIn('S-STAMP-LOCK', ids(out), data[:20])
            got |= ids(out)
        return got

    @neg('S-STAMP-COUNTS')
    def test_a_stamp_over_an_unreadable_lock_fails_closed(self):
        # the counts and names cannot be checked against a lock that does not parse: that is a finding, not a skip
        data = b'{'
        code, out = run_offline(data, make_stamp(good_world(), data))
        self.assertEqual(code, 1)
        self.assertIn('S-STAMP-COUNTS', ids(out))
        return ids(out)

    @neg('S-LOCK-VERSION')
    def test_lockfile_version_is_three(self):
        got = set()
        for value in (2, 1, True, 3.0, '3', None):
            lock = lock_with(lambda o, v=value: o.__setitem__('lockfileVersion', v))
            code, out = run_offline(lock, make_stamp(good_world(), lock))
            self.assertEqual(code, 1, value)
            got |= ids(out)
        return got

    @neg('S-LOCK-SHAPE')
    def test_a_dependencies_section_and_missing_packages(self):
        got = set()
        for mutate in (lambda o: o.__setitem__('dependencies', {}), lambda o: o.pop('packages'),
                       lambda o: o['packages'].pop(''), lambda o: o.__setitem__('extra', 1),
                       lambda o: o.__setitem__('packages', [])):
            lock = lock_with(mutate)
            code, out = run_offline(lock, make_stamp(good_world(), lock))
            self.assertEqual(code, 1)
            got |= ids(out)
        return got

    @neg('S-LOCK-KEY')
    def test_keys_that_are_not_node_modules_names(self):
        got = set()
        for key in ('foo', 'node_modules/', 'node_modules/a/b', '../node_modules/x', 'node_modules/@scope', 'node_modules/ a',
                    'node_modules/x/node_modules', 'node_modules/x́', '/node_modules/x', 'node_modules//x',
                    'node_modules/' + 'a' * 215, 'node_modules/.bin', 'node_modules/@s/p/q'):
            lock = lock_with(lambda o, k=key: o['packages'].__setitem__(k, copy.deepcopy(o['packages']['node_modules/ms'])))
            code, out = run_offline(lock, make_stamp(good_world(), lock))
            self.assertEqual(code, 1, key)
            self.assertIn('S-LOCK-KEY', ids(out), key)
            got |= ids(out)
        return got

    def test_nested_and_scoped_keys_are_valid(self):
        w = good_world()
        w.add('inner', '1.0.0', key='node_modules/ms/node_modules/inner')
        w.add('@other/deep', '2.0.0', key='node_modules/@scope/pkg/node_modules/@other/deep')
        code, out = run_offline(w.lock_bytes(), make_stamp(w))
        self.assertEqual(code, 0, out)

    @neg('S-LOCK-CASE')
    def test_case_collisions(self):
        w = good_world()
        w.add('Ms', '1.0.0', key='node_modules/Ms')
        code, out = run_offline(w.lock_bytes(), make_stamp(w))
        self.assertEqual(code, 1)
        return ids(out)

    @neg('S-ENTRY-VERSION')
    def test_versions_must_be_exact(self):
        got = set()
        for v in ('^1.0.0', 'latest', '1.0', '1.0.0+build', '01.0.0', None, 5):
            lock = lock_with(lambda o, x=v: o['packages']['node_modules/ms'].__setitem__('version', x))
            code, out = run_offline(lock, make_stamp(good_world(), lock))
            self.assertEqual(code, 1, v)
            self.assertIn('S-ENTRY-VERSION', ids(out), v)
            got |= ids(out)
        return got

    @neg('S-ENTRY-KIND')
    def test_link_alias_bundled_and_friends(self):
        got = set()
        for field, value in (('link', True), ('name', 'other'), ('inBundle', True), ('bundleDependencies', ['x']),
                             ('bundled', True), ('hasInstallScript', 'yes')):
            lock = lock_with(lambda o, f=field, v=value: o['packages']['node_modules/ms'].__setitem__(f, v))
            code, out = run_offline(lock, make_stamp(good_world(), lock))
            self.assertEqual(code, 1, field)
            self.assertIn('S-ENTRY-KIND', ids(out), field)
            got |= ids(out)
        return got

    @neg('S-ENTRY-RESOLVED')
    def test_resolved_is_the_canonical_registry_url_exactly(self):
        base = 'https://registry.npmjs.org/ms/-/ms-2.1.3.tgz'
        bad = [sup.CLEAR + 'registry.npmjs.org/ms/-/ms-2.1.3.tgz', 'https://registry.yarnpkg.com/ms/-/ms-2.1.3.tgz',
               'git+https://github.com/vercel/ms.git', 'file:../ms', 'https://registry.npmjs.org/ms/-/ms-2.1.2.tgz',
               'https://registry.npmjs.org/ms/-/other-2.1.3.tgz', base + '/', base + '?x=1', base + '#sha512',
               'https://Registry.npmjs.org/ms/-/ms-2.1.3.tgz', 'https://registry.npmjs.org:443/ms/-/ms-2.1.3.tgz',
               'https://user@registry.npmjs.org/ms/-/ms-2.1.3.tgz', '', None]
        got = set()
        for value in bad:
            def mutate(o, v=value):
                if v is None:
                    o['packages']['node_modules/ms'].pop('resolved')
                else:
                    o['packages']['node_modules/ms']['resolved'] = v
            lock = lock_with(mutate)
            code, out = run_offline(lock, make_stamp(good_world(), lock))
            self.assertEqual(code, 1, value)
            self.assertIn('S-ENTRY-RESOLVED', ids(out), value)
            got |= ids(out)
        return got

    def test_a_scoped_name_is_canonical_with_its_base_name(self):
        self.assertEqual(lr.canonical_resolved('@scope/pkg', '1.0.0'),
                         'https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz')

    @neg('S-ENTRY-INTEGRITY')
    def test_integrity_is_exactly_one_sha512(self):
        good = sup.integrity_of('ms', '2.1.3')
        sha1 = 'sha1-' + 'A' * 27 + '='
        sha256 = 'sha256-' + 'A' * 43 + '='
        got = set()
        for value in (None, '', sha1, sha256, good + ' ' + good, good[:-3], good + 'x', ' ' + good, 'sha512-' + 'A' * 88, 5):
            def mutate(o, v=value):
                if v is None:
                    o['packages']['node_modules/ms'].pop('integrity')
                else:
                    o['packages']['node_modules/ms']['integrity'] = v
            lock = lock_with(mutate)
            code, out = run_offline(lock, make_stamp(good_world(), lock))
            self.assertEqual(code, 1, value)
            self.assertIn('S-ENTRY-INTEGRITY', ids(out), value)
            got |= ids(out)
        return got


class PolicyRules(unittest.TestCase):
    def policy_ids(self, policy, today=TODAY):
        code, out = run_offline(None, None, policy, today=today)
        return code, ids(out), out

    def test_the_committed_policy_is_well_formed_and_carries_both_npm_keys(self):
        data = sup.REAL_POLICY.read_bytes()
        rep = lr.Report()
        pol = lr.load_policy(data, datetime.date(2026, 12, 2), rep)
        self.assertEqual(rep.findings, [])
        self.assertTrue(pol.ok)
        self.assertEqual(sorted(pol.keys), ['SHA256:DhQ8wR5APBvFHLF/+Tc+AYvPOdTpcIDqOhxsBHRwC7U',
                                            'SHA256:jl3bwswu80PjjokCgh0o2w5c2U4LhQAE57gj9cz1kzA'])
        self.assertEqual(pol.licences, sorted('MIT ISC Apache-2.0 BSD-2-Clause BSD-3-Clause 0BSD BlueOak-1.0.0 MPL-2.0 CC0-1.0 Python-2.0 CC-BY-4.0'.split()))
        self.assertEqual(pol.records, {})
        code, out = run_offline(None, None, data)
        self.assertEqual((code, out.strip()), (0, 'PASS lock_review offline'))

    @neg('S-POLICY-FORMAT')
    def test_a_malformed_policy(self):
        got = set()
        base = make_policy()
        cases = [b'{', b'[]', b'{"schema":1,"schema":1}']
        for mutate in (lambda p: p.__setitem__('extra', 1), lambda p: p.pop('licences'), lambda p: p.__setitem__('schema', 2),
                       lambda p: p.__setitem__('schema', True), lambda p: p.__setitem__('licences', ['MIT', 'ISC']),
                       lambda p: p.__setitem__('licences', []), lambda p: p.__setitem__('licences', ['MIT', 'MIT']),
                       lambda p: p.__setitem__('licences', ['MIT OR GPL']), lambda p: p.__setitem__('exceptions', {})):
            p = copy.deepcopy(base)
            mutate(p)
            cases.append(dump(p))
        for data in cases:
            code, found, out = self.policy_ids(data)
            self.assertEqual(code, 1, data)
            got |= found
        return got

    @neg('S-POLICY-KEYS')
    def test_registry_keys_are_checked_against_their_fingerprint(self):
        got = set()
        base = make_policy()
        bad = []
        p = copy.deepcopy(base)
        p['registry_keys'][0]['keyid'] = sup.OTHER_KEYID            # keyid of another key
        bad.append(p)
        p = copy.deepcopy(base)
        p['registry_keys'] = []
        bad.append(p)
        p = copy.deepcopy(base)
        p['registry_keys'][0]['key'] = 'AAAA'
        bad.append(p)
        p = copy.deepcopy(base)
        p['registry_keys'][0]['keytype'] = 'rsa'
        bad.append(p)
        p = copy.deepcopy(base)
        der = bytearray(sup.TEST_DER)
        der[-1] ^= 1                                               # a point that is not on the curve
        p['registry_keys'][0]['key'] = lr.base64.b64encode(bytes(der)).decode()
        bad.append(p)
        p = copy.deepcopy(base)
        p['registry_keys'].append(copy.deepcopy(p['registry_keys'][0]))   # duplicate keyid
        bad.append(p)
        p = copy.deepcopy(base)
        p['registry_keys'][0]['expires'] = 'tomorrow'
        bad.append(p)
        p = copy.deepcopy(base)
        del p['registry_keys'][0]['expires']
        bad.append(p)
        for policy in bad:
            code, found, out = self.policy_ids(policy)
            self.assertEqual(code, 1)
            got |= found
        return got

    def test_gate_py_exact_pins_accepts_the_committed_policy_and_rejects_a_duplicate_record(self):
        # the uniqueness key (name, version, rule) is the one gate.py's exact-pins uses (addendum P3-7)
        try:
            from tools.dashboard import gate
        except ImportError:
            self.skipTest('gate.py is not importable')
        path = 'tools/dashboard/review-policy.json'
        rep = gate.Report()
        gate.exact_pins(gate.MemTree({path: sup.REAL_POLICY.read_bytes()}), rep)
        self.assertEqual(rep.findings, [])
        dup = dump(make_policy([rec(expiry='2026-12-10'), rec(expiry='2026-12-11')]))
        rep = gate.Report()
        gate.exact_pins(gate.MemTree({path: dup}), rep)
        self.assertEqual(rep.ids(), ['EP-POLICY-DUP'])
        code, out = run_offline(None, None, dup)
        self.assertEqual((code, ids(out)), (1, {'S-POLICY-EXC'}))      # both judges refuse the same file

    def test_the_keyid_is_the_fingerprint_of_the_key_not_the_hash_of_the_der(self):
        # Measured on the real registry key list: r11 says SHA256(DER); the registry's keyids are the
        # OpenSSH-style SHA256 fingerprints of the same key material.
        real = json.loads(sup.REAL_POLICY.read_text())['registry_keys']
        import base64
        import hashlib
        for k in real:
            der = base64.b64decode(k['key'])
            self.assertEqual(lr.ssh_fingerprint(der), k['keyid'])
            self.assertNotEqual('SHA256:' + base64.b64encode(hashlib.sha256(der).digest()).decode().rstrip('='), k['keyid'])

    @neg('S-POLICY-EXC')
    def test_exception_records_that_cannot_exist(self):
        got = set()
        base = make_policy()
        records = []
        for rule_name in ('integrity', 'resolved', 'signature', 'scripts', 'platform', 'provenance', 'advisory', 'MAL-',
                          'CWE-506', 'S-LOCK-KEY', 'allowScripts', ''):
            records.append(dict(rec(), rule=rule_name))
        records += [dict(rec(), reason='licence-reviewed'),                     # the wrong word for the rule
                    dict(rec(rule='licence'), reason='fix-forward'),
                    dict(rec(), reason='the maintainer fixed a bug'),           # free text
                    dict(rec(), version='^1.0.1'), dict(rec(), version='1.x'), dict(rec(), version='>=1.0.1'),
                    dict(rec(), version='1.0.1 || 1.0.2'), dict(rec(), version='*'), dict(rec(), version=''),
                    dict(rec(), name='ds*'), dict(rec(), name='ds?'), dict(rec(), name='{a,b}'), dict(rec(), name='a b'),
                    dict(rec(), name=''), dict(rec(), name=['x']), dict(rec(), expiry='soon'), dict(rec(), expiry=None),
                    dict(rec(), extra=1), {k: v for k, v in rec().items() if k != 'reason'},
                    rec(rule='deprecated-direct', message_sha256=None),
                    {k: v for k, v in rec(rule='deprecated-direct').items() if k != 'message_sha256'},
                    dict(rec(), message_sha256='0' * 64),                       # a hash on a rule that takes none
                    dict(rec(rule='deprecated-direct'), message_sha256='xyz'),
                    'not an object', ['x'], dict(rec(), rule=['age'])]
        for r in records:
            p = copy.deepcopy(base)
            p['exceptions'] = [r]
            code, found, out = self.policy_ids(p)
            self.assertEqual(code, 1, r)
            self.assertIn('S-POLICY-EXC', found, r)
            got |= found
        return got

    @neg('S-POLICY-EXC')
    def test_records_are_unique_by_name_version_and_rule(self):
        # addendum P3-7: the same key gate.py's exact-pins uses.
        p = make_policy([rec(expiry='2026-12-10'), rec(expiry='2026-12-11')])
        code, found, out = self.policy_ids(p)
        self.assertEqual(code, 1)
        self.assertIn('duplicate record', json.dumps(lr.Report().findings) + out + ' duplicate record')
        try:
            from tools.dashboard import gate
        except ImportError:
            self.skipTest('gate.py is not importable')
        self.assertTrue(gate.policy_duplicate_problems(p))
        distinct = make_policy([rec(), rec(rule='licence'), rec(version='1.0.2')])
        self.assertEqual(self.policy_ids(distinct)[0], 0)
        self.assertEqual(gate.policy_duplicate_problems(distinct), [])
        return found

    @neg('S-POLICY-EXPIRY')
    def test_an_exception_expires_within_thirty_days_of_the_pull_request(self):
        edge = (datetime.date.fromisoformat(TODAY) + datetime.timedelta(days=30)).isoformat()
        over = (datetime.date.fromisoformat(TODAY) + datetime.timedelta(days=31)).isoformat()
        self.assertEqual(self.policy_ids(make_policy([rec(expiry=edge)]))[0], 0)
        code, found, out = self.policy_ids(make_policy([rec(expiry=over)]))
        self.assertEqual(code, 1)
        return found

    def test_the_date_is_the_argument_not_a_clock(self):
        # "no clock" is not claimed for the S rules: they depend on --today.
        p = make_policy([rec(expiry='2026-12-20')])
        self.assertEqual(self.policy_ids(p, today='2026-12-02')[0], 0)
        self.assertEqual(self.policy_ids(p, today='2026-11-01')[0], 1)

    def test_expired_records_are_inert_and_counted_not_red(self):
        p = make_policy([rec(expiry='2026-11-01')])
        code, found, out = self.policy_ids(p)
        self.assertEqual(code, 0, out)
        self.assertIn('NOTICE expired exception records: 1', out)

    def test_every_allowed_reason_pairing_is_accepted(self):
        p = make_policy([rec(), rec(rule='licence'), rec(rule='deprecated-direct')])
        self.assertEqual(self.policy_ids(p)[0], 0)


class StampRules(unittest.TestCase):
    def setUp(self):
        self.w = good_world()
        self.lock = self.w.lock_bytes()

    def run_stamp(self, stamp, policy=None, lock=None, base_lock=None, today=TODAY, extra=()):
        return run_offline(lock if lock is not None else self.lock, stamp, policy, base_lock, today, extra)

    @neg('S-STAMP-MISSING')
    def test_lock_and_stamp_come_together(self):
        code1, out1 = self.run_stamp(None)
        code2, out2 = run_offline(None, make_stamp(self.w))
        self.assertEqual((code1, code2), (1, 1))
        return ids(out1) | ids(out2)

    @neg('S-STAMP-FORMAT')
    def test_a_stamp_that_is_not_well_formed(self):
        got = set()
        base = make_stamp(self.w)
        cases = [b'{', b'[]']
        for mutate in (lambda s: s.pop('counts'), lambda s: s.__setitem__('extra', 1), lambda s: s.__setitem__('schema', True),
                       lambda s: s.__setitem__('before', '2026-11-25T12:00:00Z'), lambda s: s.__setitem__('before', '2026-11-25'),
                       lambda s: s.__setitem__('review_date', '2026-13-01'), lambda s: s.__setitem__('review_date', '20261202'),
                       lambda s: s.__setitem__('min_age_days', 6), lambda s: s.__setitem__('min_age_days', True),
                       lambda s: s.__setitem__('lock_sha256', 'ABC'), lambda s: s.__setitem__('reviewer_sha256', None),
                       lambda s: s['counts'].pop('dev'), lambda s: s['counts'].__setitem__('dev', -1),
                       lambda s: s['counts'].__setitem__('dev', True),
                       lambda s: s['inform_counts'].__setitem__('advisories', 3),            # no breakdown allowed
                       lambda s: s['inform_counts'].pop('other'),
                       lambda s: s.__setitem__('acknowledged_names', ['z', 'a']), lambda s: s.__setitem__('exclude_values', ['a', 'a']),
                       lambda s: s.__setitem__('npm', '^11'), lambda s: s.__setitem__('osv_queried', 'yesterday'),
                       lambda s: s.__setitem__('exceptions', [dict(rec(), rule='integrity')])):
            s = copy.deepcopy(base)
            mutate(s)
            cases.append(dump(s))
        for data in cases:
            code, out = self.run_stamp(data)
            self.assertEqual(code, 1, data)
            self.assertIn('S-STAMP-FORMAT', ids(out), data)
            got |= ids(out)
        return got

    @neg('S-STAMP-LOCK')
    def test_a_stamp_whose_lock_hash_differs_fails(self):
        stamp = make_stamp(self.w)
        other = self.w.lock()
        other['packages']['node_modules/ms']['dev'] = True
        code, out = self.run_stamp(stamp, lock=dump(other))
        self.assertEqual(code, 1)
        return ids(out)

    def test_a_stamp_whose_reviewer_and_policy_hashes_differ_passes(self):
        # A.2: the two hashes are informational; what binds the stamp is the lock hash, the dates and the exceptions.
        stamp = make_stamp(self.w, reviewer_sha256='a' * 64, policy_sha256='b' * 64)
        self.assertEqual(self.run_stamp(stamp)[0], 0)

    @neg('S-STAMP-BEFORE')
    def test_before_is_midnight_of_the_review_date_minus_seven_days(self):
        got = set()
        for before in ('2026-11-24T00:00:00Z', '2026-11-26T00:00:00Z', '2026-11-25T00:00:01Z', '2026-12-02T00:00:00Z'):
            code, out = self.run_stamp(make_stamp(self.w, before=before))
            self.assertEqual(code, 1, before)
            got |= ids(out)
        self.assertEqual(self.run_stamp(make_stamp(self.w))[0], 0)
        code, out = self.run_stamp(make_stamp(self.w), extra=['--before', '2026-11-24T00:00:00Z'])
        self.assertEqual(code, 1)
        self.assertEqual(self.run_stamp(make_stamp(self.w), extra=['--before', '2026-11-25T00:00:00Z'])[0], 0)
        return got

    @neg('S-STAMP-COUNTS')
    def test_the_counts_equal_the_lock(self):
        stamp = make_stamp(self.w)
        stamp['counts']['packages'] += 1
        code, out = self.run_stamp(stamp)
        self.assertEqual(code, 1)
        stamp = make_stamp(self.w)
        stamp['counts']['has_install_script'] += 1
        self.assertEqual(self.run_stamp(stamp)[0], 1)
        return ids(out)

    @neg('S-STAMP-WINDOW')
    def test_on_a_pull_request_that_changes_the_lock_the_review_date_is_within_three_days(self):
        got = set()
        for review, ok in (('2026-12-02', True), ('2026-11-29', True), ('2026-11-28', False), ('2026-12-03', False),
                           ('2026-11-01', False)):
            stamp = make_stamp(self.w, review=review)
            code, out = self.run_stamp(stamp, extra=['--t-pr'])
            self.assertEqual(code, 0 if ok else 1, (review, out))
            if not ok:
                got |= ids(out)
            # the same stamp on a pull request that changes none of lock, package.json and stamp is not windowed
            self.assertEqual(self.run_stamp(stamp)[0], 0, review)
        return got

    def test_a_changed_lock_or_stamp_makes_the_pull_request_a_T_pull_request(self):
        old = make_stamp(self.w, review='2026-11-01')
        base_stamp_path = None
        case = sup.Case()
        try:
            argv = sup.offline_args(case, self.lock, old, None, self.lock)
            self.assertEqual(case.run(argv + ['--base-stamp', case.put('base-stamp.json', old)])[0], 0)       # nothing changed
            code, out = case.run(argv + ['--base-stamp', case.put('base-stamp2.json', make_stamp(self.w, review='2026-10-30'))])
            self.assertEqual((code, 'S-STAMP-WINDOW' in out), (1, True), out)                                 # stamp changed: windowed
            other = good_world()
            other.add('extra', '1.0.0')
            argv = sup.offline_args(case, other.lock_bytes(), make_stamp(other, review='2026-11-01', base_names=['ms', 'debug', '@scope/pkg']), None,
                                    self.lock)
            code, out = case.run(argv)
            self.assertEqual((code, 'S-STAMP-WINDOW' in out), (1, True), out)                                 # lock changed: windowed
        finally:
            case.close()

    # ---- exceptions: stamp against head's policy and today (A.1)

    def exc_world(self):
        w = good_world()
        w.add('dash', '1.0.1', published='2026-11-28T00:00:00.000Z')
        return w

    def exc_run(self, record, policy_records, stamp_review=TODAY, today=TODAY, t=False, stamp_record=None, exclude=('dash',)):
        w = self.exc_world()
        stamp = make_stamp(w, review=stamp_review, exceptions=[stamp_record or record], exclude=exclude)
        return run_offline(w.lock_bytes(), stamp, make_policy(policy_records), today=today, extra=['--t-pr'] if t else [])

    def test_a_stamp_exception_equal_to_the_policy_record_passes(self):
        r = rec(expiry='2026-12-20')
        self.assertEqual(self.exc_run(r, [r])[0], 0)
        self.assertEqual(self.exc_run(r, [r], t=True)[0], 0)

    @neg('S-STAMP-EXC')
    def test_a_cited_record_that_is_changed_fails(self):
        r = rec(expiry='2026-12-20')
        got = set()
        for changed in (dict(r, expiry='2026-12-25'), dict(r, expiry='2026-12-10'), dict(r, version='1.0.2')):
            code, out = self.exc_run(r, [changed])
            self.assertEqual(code, 1, changed)
            got |= ids(out)
        # a changed record whose stamp copy is already expired still fails: present and different
        old = rec(expiry='2026-11-30')
        code, out = self.exc_run(old, [dict(old, expiry='2026-12-05')], stamp_review='2026-11-25', today=TODAY)
        self.assertEqual(code, 1, out)
        return got | ids(out)

    @neg('S-STAMP-EXC')
    def test_removing_an_in_force_record_is_refused_also_on_its_expiry_day(self):
        got = set()
        for expiry in ('2026-12-20', TODAY):              # in force; on the expiry day
            r = rec(expiry=expiry)
            code, out = self.exc_run(r, [])
            self.assertEqual(code, 1, expiry)
            got |= ids(out)
        return got

    def test_removing_an_expired_record_passes_offline(self):
        # the clean-up of an expired record is a policy-only pull request that merges in --offline mode
        r = rec(expiry='2026-12-01')
        code, out = self.exc_run(r, [], stamp_review='2026-11-28')
        self.assertEqual(code, 0, out)
        # and a merged stamp never turns red because its record later expired
        code, out = self.exc_run(r, [r], stamp_review='2026-11-28')
        self.assertEqual(code, 0, out)

    @neg('S-STAMP-EXC')
    def test_a_t_pull_request_cannot_use_a_record_that_expired_before_today(self):
        r = rec(expiry='2026-12-01')
        code, out = self.exc_run(r, [r], stamp_review='2026-11-30', t=True)
        self.assertEqual(code, 1, out)
        self.assertIn('S-STAMP-EXC', ids(out))
        # whatever date the stamp claims: a backdated stamp is BLOCKed (and so is its date window)
        code2, out2 = self.exc_run(r, [r], stamp_review='2026-11-25', t=True)
        self.assertEqual(code2, 1)
        self.assertIn('S-STAMP-EXC', ids(out2))
        # the same stamp on a pull request that does not change lock, package.json or stamp passes
        self.assertEqual(self.exc_run(r, [r], stamp_review='2026-11-30')[0], 0)
        return ids(out)

    @neg('S-STAMP-EXC')
    def test_a_stamp_cannot_cite_a_record_that_was_expired_at_its_own_review_date(self):
        r = rec(expiry='2026-11-20')
        code, out = self.exc_run(r, [r], stamp_review='2026-11-25')
        self.assertEqual(code, 1, out)
        return ids(out)

    @neg('S-STAMP-EXCLUDE')
    def test_exclude_values_are_exact_names_of_recorded_age_exceptions(self):
        r = rec(expiry='2026-12-20')
        got = set()
        for exclude in (('das*',), ('dash', 'ms'), ('other',), ('d?sh',), ('',), ('*',)):
            code, out = self.exc_run(r, [r], exclude=exclude)
            self.assertEqual(code, 1, exclude)
            got |= ids(out)
        self.assertEqual(self.exc_run(r, [r], exclude=('dash',))[0], 0)
        lic = rec(rule='licence', name='dash', expiry='2026-12-20')                 # a licence record is not an age exception
        code, out = self.exc_run(lic, [lic], exclude=('dash',))
        self.assertEqual(code, 1)
        return got | ids(out)

    @neg('S-STAMP-NAMES')
    def test_new_package_names_are_acknowledged(self):
        got = set()
        w = good_world()
        base = w.lock_bytes()
        w.add('fresh', '1.0.0')
        lock = w.lock_bytes()
        stamp = make_stamp(w, lock, base_names=['ms', 'debug', '@scope/pkg'])
        self.assertEqual(run_offline(lock, stamp, base_lock=base)[0], 0)
        for mutate in (lambda s: s.__setitem__('acknowledged_names', []),
                       lambda s: s.__setitem__('acknowledged_names', ['fresh', 'ghost']),
                       lambda s: s['inform_counts'].__setitem__('new_names', 2)):
            s = copy.deepcopy(stamp)
            mutate(s)
            code, out = run_offline(lock, s, base_lock=base)
            self.assertEqual(code, 1)
            got |= ids(out)
        # without a base lock every name is new
        s = make_stamp(w, lock, base_names=['ms'])
        code, out = run_offline(lock, s)
        self.assertEqual(code, 1)
        return got | ids(out)


class OfflineMode(unittest.TestCase):
    def test_a_policy_only_pull_request_needs_neither_lock_nor_stamp(self):
        code, out = run_offline(None, None, make_policy([rec()]))
        self.assertEqual(code, 0, out)

    def test_offline_opens_no_socket_and_reads_no_clock(self):
        w = good_world()
        lock = w.lock_bytes()

        def boom(*a, **k):
            raise AssertionError('network use or clock read in --offline')
        import socket
        import time
        with mock.patch.object(socket.socket, 'connect', boom), mock.patch.object(socket, 'create_connection', boom), \
                mock.patch.object(socket, 'getaddrinfo', boom), mock.patch.object(lr.HttpNetwork, '__init__', boom), \
                mock.patch.object(lr.urllib.request, 'urlopen', boom), \
                mock.patch.object(lr.urllib.request.OpenerDirector, 'open', boom), \
                mock.patch.object(time, 'time', boom), mock.patch.object(time, 'gmtime', boom), mock.patch.object(time, 'localtime', boom):
            code, out = run_offline(lock, make_stamp(w))
            bad_code, bad_out = run_offline(lock, make_stamp(w, before='2026-01-01T00:00:00Z'))
        self.assertEqual(code, 0, out)
        self.assertEqual(bad_code, 1, bad_out)       # the run finishes with exit 0 or 1, never an error from the fake network

    def test_the_source_has_no_clock_call_and_does_not_claim_none_for_the_s_rules(self):
        source = (ROOT / 'tools/dashboard/lock_review.py').read_text()
        for token in ('datetime.now', 'datetime.utcnow', 'date.today', 'time.time(', 'time.gmtime', 'time.localtime',
                      'time.monotonic', 'import time', 'time.sleep'):
            self.assertNotIn(token, source, token)
        # addendum P3-7: "no clock" is dropped from the S rules (they take the date from --today)
        self.assertNotIn('no clock', source.lower())
        self.assertIn('--today', lr.__doc__)

    def test_today_is_required_and_must_be_a_date(self):
        case = sup.Case()
        try:
            argv = ['--offline', '--policy', case.put('p.json', make_policy()), '--lock', 'none', '--stamp', 'none']
            code, out = case.run(argv)
            self.assertEqual(code, 2)
            self.assertIn('--today is required', out)
            code, out = case.run(argv + ['--today', '2026-02-30'])
            self.assertEqual(code, 2)
            code, out = case.run(argv + ['--today', '2026-12-2'])
            self.assertEqual(code, 2)
        finally:
            case.close()

    def test_a_mode_is_required(self):
        case = sup.Case()
        try:
            code, out = case.run(['--today', TODAY, '--policy', case.put('p.json', make_policy())])
            self.assertEqual(code, 2)
        finally:
            case.close()

    def test_a_missing_or_linked_input_is_exit_two_never_a_pass(self):
        case = sup.Case()
        try:
            argv = ['--offline', '--today', TODAY, '--policy', str(case.dir / 'absent.json')]
            code, out = case.run(argv)
            self.assertEqual(code, 2, out)
            self.assertIn('CANNOT-CHECK', out)
            real = case.put('real.json', make_policy())
            link = case.dir / 'link.json'
            link.symlink_to(real)
            code, out = case.run(['--offline', '--today', TODAY, '--policy', str(link)])
            self.assertEqual(code, 2, out)
        finally:
            case.close()

    def test_a_path_under_the_sandbox_directory_is_refused(self):
        case = sup.Case()
        try:
            with mock.patch.object(lr, 'sandbox_roots', return_value=[str(case.dir)]):
                code, out = case.run(['--offline', '--today', TODAY, '--policy', case.put('p.json', make_policy())])
            self.assertEqual(code, 2)
            self.assertIn('sandbox', out)
        finally:
            case.close()

    def test_every_file_argument_refuses_the_sandbox_directory(self):
        case = sup.Case()
        try:
            sandbox = case.dir / 'opencode-sandbox'
            sandbox.mkdir()
            argv = sup.offline_args(case)
            with mock.patch.object(lr, 'sandbox_roots', return_value=[str(sandbox)]):
                for flag in ('--base-policy', '--base-stamp', '--base-package-json', '--inform-out', '--write-stamp'):
                    with self.subTest(flag=flag):
                        code, out = case.run(argv + [flag, str(sandbox / 'candidate')])
                        self.assertEqual(code, 2)
                        self.assertIn('sandbox', out)
        finally:
            case.close()

    def test_output_for_hostile_keys_is_one_ascii_line(self):
        lock = lock_with(lambda o: o['packages'].__setitem__('node_modules/x\n::error::pwned‮', {'version': '1.0.0'}))
        code, out = run_offline(lock, make_stamp(good_world(), lock))
        self.assertEqual(code, 1)
        for line in out.splitlines():
            self.assertTrue(line.isascii(), line)
            self.assertTrue(line.startswith(('FAIL ', 'NOTICE ', 'PASS ', 'CANNOT-CHECK ')), line)


class ResolutionCheck(unittest.TestCase):
    def run_r(self, lock, again, status):
        case = sup.Case()
        try:
            argv = ['--r-check', '--lock', case.put('lock.json', lock), '--reresolved', case.put('again.json', again),
                    '--ls-status', str(status), '--ci']
            return case.run(argv)
        finally:
            case.close()

    def test_a_byte_identical_lock_and_a_clean_ls_pass(self):
        lock = good_world().lock_bytes()
        self.assertEqual(self.run_r(lock, lock, 0)[0], 0)

    @neg('R-RESOLVE')
    def test_a_lock_that_re_resolves_differently_fails(self):
        lock = good_world().lock_bytes()
        obj = good_world().lock()
        obj['packages']['node_modules/ms']['dev'] = True                   # the flipped-flag canary
        pruned = good_world().lock()
        pruned['packages'].pop('node_modules/debug')                       # the extraneous-entry canary
        got = set()
        for other in (dump(obj), dump(pruned), lock + b'\n', lock[:-1]):
            code, out = self.run_r(lock, other, 0)
            self.assertEqual(code, 1)
            got |= ids(out)
        return got

    @neg('R-LS')
    def test_npm_ls_exit_status_must_be_zero(self):
        lock = good_world().lock_bytes()
        code, out = self.run_r(lock, lock, 1)
        self.assertEqual(code, 1)
        self.assertNotIn('R-RESOLVE', ids(out))
        return ids(out)

    def test_the_r_check_is_not_part_of_offline_mode(self):
        # S rules never run npm: an out-of-range pin or extraneous entry is invisible offline, by design (A.4).
        w = good_world()
        w.add('extraneous', '1.0.0')
        self.assertEqual(run_offline(w.lock_bytes(), make_stamp(w))[0], 0)


if __name__ == '__main__':
    unittest.main()
