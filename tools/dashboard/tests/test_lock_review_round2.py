"""Fix round 2 (re-review 1 of S5): an exception record that an earlier lock pull request used is CARRIED, not re-judged, so the stamp
the reviewer writes passes CI and a lapsed record never blocks an unrelated lock pull request; a record newly added for an unchanged
package is still refused; a changed exception record in a lock pull request is a widening of the policy."""
import copy
import hashlib
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import lock_review as lr  # noqa: E402
from tools.dashboard.tests import lock_review_support as sup  # noqa: E402
from tools.dashboard.tests.lock_review_support import World, make_policy, make_stamp, rec  # noqa: E402
from tools.dashboard.tests.test_lock_review_l import Run, base_world, single  # noqa: E402

DAY1 = '2026-12-02'         # the pull request that first used the exception
DAY2 = '2026-12-06'         # a later unrelated lock pull request: before = 2026-11-29
LAPSED = '2026-12-21'       # a later one still: the record (expiry 2026-12-20) has lapsed
EXPIRY = '2026-12-20'
PUBLISHED = '2026-11-28T00:00:00.000Z'      # inside the cooldown on DAY1 (before 2026-11-25), outside it on DAY2 (before 2026-11-29)


def exempt_world(rule, extra=()):
    """base_world plus `gpl`, a direct dependency that only the exception record for `rule` clears; plus the names in `extra`."""
    w = base_world()
    if rule == 'licence':
        w.add('gpl', '1.0.0', direct=True, reg={'license': 'GPL-3.0-only'}, lock={'license': 'GPL-3.0-only'})
    else:
        w.add('gpl', '1.0.0', direct=True, published=PUBLISHED)
    for name in extra:
        w.add(name, '1.0.0', direct=True)
    return w


def lock_pr(head, base, policy, base_stamp, head_stamp=None, today=DAY1, write=False, base_policy='same', full=False):
    """One online run the way a lock pull request is judged (the policy is the same on both sides). With write=True the reviewer
    writes the stamp and the written stamp is returned too. Returns (exit code, output, written stamp or None)."""
    case = sup.Case()
    try:
        base_policy = policy if base_policy == 'same' else base_policy
        argv = ['--online', '--explain', '--today', today, '--policy', case.put('p.json', policy), '--base-policy', case.put('bp.json', base_policy),
                '--lock', case.put('l.json', head.lock_bytes()), '--base-lock', case.put('bl.json', base.lock_bytes()),
                '--stamp', case.put('s.json', head_stamp) if head_stamp is not None else 'none',
                '--base-stamp', case.put('bs.json', base_stamp) if base_stamp is not None else 'none',
                '--package-json', case.put('pk.json', head.package_json()), '--base-package-json', case.put('bpk.json', base.package_json())]
        if full:
            argv.append('--full')
        target = case.dir / 'written-stamp.json'
        if write:
            argv += ['--write-stamp', str(target), '--now', today + 'T10:00:00Z', '--npm-version', '11.20.0', '--node-version', '26.13.1']
        code, out = case.run(argv, net=head.net())
        written = json.loads(target.read_text()) if write and target.exists() else None
        return code, out, written
    finally:
        case.close()


def fails(out):
    return sorted(sup.ids_of_output(out))


def first_use(test, rule):
    """The pull request that adds `gpl` with the exception (the start of every sequence below): the reviewer writes the stamp, CI passes it."""
    base = base_world()
    head = exempt_world(rule)
    r = rec('gpl', '1.0.0', rule, EXPIRY)
    policy = make_policy([r])
    code, out, written = lock_pr(head, base, policy, None, write=True)
    test.assertEqual(code, 0, out)
    test.assertEqual([x['name'] for x in written['exceptions']], ['gpl'])
    code, out, _ = lock_pr(head, base, policy, None, head_stamp=written)
    test.assertEqual(code, 0, out)
    return head, policy, written, r


class CarriedRecords(unittest.TestCase):
    """r11 A.3: an entry unchanged since base is not re-judged live. The writer and CI apply one rule to a record of the base stamp."""

    def sequence(self, rule):
        head1, policy, stamp1, r = first_use(self, rule)
        # PR 2: an unrelated new dependency. The stamp the reviewer writes must pass CI (the old code: L-STAMP-UNUSED).
        head2 = copy.deepcopy(head1)
        head2.add('dash', '1.0.0', direct=True)
        code, out, stamp2 = lock_pr(head2, head1, policy, stamp1, today=DAY1, write=True)
        self.assertEqual(code, 0, out)
        self.assertEqual([x['name'] for x in stamp2['exceptions']], ['gpl'], 'the unchanged package keeps its record')
        self.assertEqual(stamp2['exclude_values'], ['gpl'] if rule == 'age' else [])
        code, out, _ = lock_pr(head2, head1, policy, stamp1, head_stamp=stamp2, today=DAY1)
        self.assertEqual((code, fails(out)), (0, []), out)
        # ... and so does a stamp that drops the record: an unchanged entry is not judged again (the old code: L-EXC-UNRECORDED)
        bare = make_stamp(head2, head2.lock_bytes(), base_names=('ms', 'debug', 'gpl'), review=DAY1)
        code, out, _ = lock_pr(head2, head1, policy, stamp1, head_stamp=bare, today=DAY1)
        self.assertEqual((code, fails(out)), (0, []), out)
        # PR 3: the exception for a package this pull request did not touch, which the base stamp did not hold, is refused
        head3 = copy.deepcopy(head2)
        head3.add('fresh', '1.0.0', direct=True)
        other = rec('dash', '1.0.0', rule, EXPIRY)         # dash is unchanged since PR 2 and nothing about it needs an exception
        policy3 = make_policy([r, other])
        forged = make_stamp(head3, head3.lock_bytes(), base_names=('ms', 'debug', 'gpl', 'dash'), review=DAY1,
                            exceptions=[r, other], exclude=['gpl', 'dash'] if rule == 'age' else [])
        code, out, _ = lock_pr(head3, head2, policy3, stamp2, head_stamp=forged, today=DAY1)
        self.assertEqual(code, 1, out)
        self.assertIn('L-STAMP-UNUSED', fails(out), out)
        self.assertIn('dash@1.0.0', out)
        self.assertNotIn('gpl@1.0.0', out.split('L-STAMP-UNUSED', 1)[1].split('\n', 1)[0], 'the carried record is not the one refused')
        # and the writer does not write it either
        code, out, stamp3 = lock_pr(head3, head2, policy3, stamp2, today=DAY1, write=True)
        self.assertEqual(code, 0, out)
        self.assertEqual([x['name'] for x in stamp3['exceptions']], ['gpl'])
        return head2, policy, stamp2

    def test_licence_exception_the_stamp_written_by_a_later_unrelated_pull_request_passes_ci(self):
        self.sequence('licence')

    def test_age_exception_the_stamp_written_by_a_later_unrelated_pull_request_passes_ci(self):
        self.sequence('age')

    def test_deprecated_direct_exception_is_carried_too(self):
        base = World()
        base.add('debug', '4.3.4', direct=True)
        msg = 'compromised, do not use'
        head1 = copy.deepcopy(base)
        head1.add('old', '1.0.0', direct=True, lock={'deprecated': msg}, reg={'deprecated': msg})
        r = rec('old', '1.0.0', 'deprecated-direct', EXPIRY, message_sha256=hashlib.sha256(msg.encode()).hexdigest())
        policy = make_policy([r])
        code, out, stamp1 = lock_pr(head1, base, policy, None, write=True)
        self.assertEqual(code, 0, out)
        head2 = copy.deepcopy(head1)
        head2.add('dash', '1.0.0', direct=True)
        code, out, stamp2 = lock_pr(head2, head1, policy, stamp1, write=True)
        self.assertEqual((code, [x['name'] for x in stamp2['exceptions']]), (0, ['old']), out)
        code, out, _ = lock_pr(head2, head1, policy, stamp1, head_stamp=stamp2)
        self.assertEqual((code, fails(out)), (0, []), out)

    def test_a_lapsed_record_does_not_block_an_unrelated_lock_pull_request(self):
        for rule in ('licence', 'age'):
            with self.subTest(rule=rule):
                head1, policy, stamp1, r = first_use(self, rule)
                head2 = copy.deepcopy(head1)
                head2.add('dash', '1.0.0', direct=True)
                # the writer drops the lapsed record without judging gpl again, and the stamp it wrote passes CI
                code, out, stamp2 = lock_pr(head2, head1, policy, stamp1, today=LAPSED, write=True)
                self.assertEqual(code, 0, out)
                self.assertEqual((stamp2['exceptions'], stamp2['exclude_values']), ([], []))
                code, out, _ = lock_pr(head2, head1, policy, stamp1, head_stamp=stamp2, today=LAPSED)
                self.assertEqual((code, fails(out)), (0, []), out)
                # keeping the lapsed record is the stamp error (it clears nothing), not a licence or age finding about gpl
                kept = make_stamp(head2, head2.lock_bytes(), base_names=('ms', 'debug', 'gpl'), review=LAPSED, exceptions=[r],
                                  exclude=['gpl'] if rule == 'age' else [])
                code, out, _ = lock_pr(head2, head1, policy, stamp1, head_stamp=kept, today=LAPSED)
                self.assertEqual(code, 1, out)
                self.assertEqual(set(fails(out)), {'S-STAMP-EXC'}, out)

    def test_an_age_exception_that_crosses_the_cooldown_cut_off_is_carried_not_judged(self):
        head1, policy, stamp1, r = first_use(self, 'age')
        self.assertEqual(stamp1['before'], '2026-11-25T00:00:00Z')      # gpl (11-28) is inside the cooldown: the record was needed
        head2 = copy.deepcopy(head1)
        head2.add('dash', '1.0.0', direct=True)
        code, out, stamp2 = lock_pr(head2, head1, policy, stamp1, today=DAY2, write=True)
        self.assertEqual(code, 0, out)
        self.assertEqual(stamp2['before'], '2026-11-29T00:00:00Z')      # gpl is now older than the cut-off, nothing is re-judged
        self.assertEqual(([x['name'] for x in stamp2['exceptions']], stamp2['exclude_values']), (['gpl'], ['gpl']))
        code, out, _ = lock_pr(head2, head1, policy, stamp1, head_stamp=stamp2, today=DAY2)
        self.assertEqual((code, fails(out)), (0, []), out)
        # dropping the record after the cut-off is accepted as well: the package is unchanged
        bare = make_stamp(head2, head2.lock_bytes(), base_names=('ms', 'debug', 'gpl'), review=DAY2)
        code, out, _ = lock_pr(head2, head1, policy, stamp1, head_stamp=bare, today=DAY2)
        self.assertEqual((code, fails(out)), (0, []), out)

    def test_a_changed_package_is_judged_again_and_its_record_is_used_not_carried(self):
        head1, policy, stamp1, r = first_use(self, 'age')
        # the same name at another version is a different lock entry: the old record (gpl@1.0.0) no longer matches a package of the lock
        head2 = copy.deepcopy(head1)
        del head2.entries['node_modules/gpl']
        del head2.packuments['gpl']
        del head2.direct['gpl']
        head2.add('gpl', '1.0.1', direct=True, published=PUBLISHED)
        stale = make_stamp(head2, head2.lock_bytes(), base_names=('ms', 'debug', 'gpl'), review=DAY1, exceptions=[r], exclude=['gpl'])
        code, out, _ = lock_pr(head2, head1, policy, stamp1, head_stamp=stale)
        self.assertEqual(code, 1, out)
        self.assertIn('L-STAMP-UNUSED', fails(out), out)         # the record names a version that is not in the lock any more
        self.assertIn('L-AGE', fails(out), out)                  # and the new version has no exception
        code, out, written = lock_pr(head2, head1, policy, stamp1, write=True)
        self.assertEqual(code, 1, out)                           # the writer refuses a lock the policy does not clear
        self.assertIsNone(written)

    def test_a_record_for_a_package_that_changed_in_this_pull_request_is_not_carried(self):
        # the lock entry of gpl changes (a new integrity for the same version): it is in the delta, judged live, and the record is used
        head1, policy, stamp1, r = first_use(self, 'licence')
        head2 = copy.deepcopy(head1)
        head2.entries['node_modules/gpl']['integrity'] = sup.integrity_of('gpl', 'other')
        head2.packuments['gpl']['versions']['1.0.0']['dist']['integrity'] = head2.entries['node_modules/gpl']['integrity']
        message = ('gpl@1.0.0:%s' % head2.entries['node_modules/gpl']['integrity']).encode()
        import base64
        head2.packuments['gpl']['versions']['1.0.0']['dist']['signatures'] = [
            {'keyid': sup.TEST_KEYID, 'sig': base64.b64encode(sup.sign(message)).decode()}]
        code, out, stamp2 = lock_pr(head2, head1, policy, stamp1, write=True)
        self.assertEqual((code, [x['name'] for x in stamp2['exceptions']]), (0, ['gpl']), out)
        # a lock entry that needs no exception any more (its licence is fine): the written stamp drops the record, CI refuses keeping it
        fixed = copy.deepcopy(head2)
        fixed.entries['node_modules/gpl']['license'] = 'MIT'
        fixed.packuments['gpl']['versions']['1.0.0']['license'] = 'MIT'
        code, out, stamp3 = lock_pr(fixed, head1, policy, stamp1, write=True)
        self.assertEqual((code, stamp3['exceptions']), (0, []), out)
        kept = make_stamp(fixed, fixed.lock_bytes(), base_names=('ms', 'debug', 'gpl'), review=DAY1, exceptions=[r])
        code, out, _ = lock_pr(fixed, head1, policy, stamp1, head_stamp=kept)
        self.assertEqual((code, fails(out)), (1, ['L-STAMP-UNUSED']), out)

    def test_a_full_review_judges_every_entry_so_nothing_is_carried(self):
        head1, policy, stamp1, r = first_use(self, 'licence')
        # --full re-judges gpl: the record is used by the review itself
        code, out, written = lock_pr(head1, head1, policy, stamp1, write=True, full=True)
        self.assertEqual((code, [x['name'] for x in written['exceptions']]), (0, ['gpl']), out)
        # and a record the review does not need is refused under --full even though the base stamp held it
        fixed = copy.deepcopy(head1)
        fixed.entries['node_modules/gpl']['license'] = 'MIT'
        fixed.packuments['gpl']['versions']['1.0.0']['license'] = 'MIT'
        kept = make_stamp(fixed, fixed.lock_bytes(), base_names=('ms', 'debug', 'gpl'), review=DAY1, exceptions=[r])
        code, out, _ = lock_pr(fixed, head1, policy, stamp1, head_stamp=kept, full=True)
        self.assertEqual((code, fails(out)), (1, ['L-STAMP-UNUSED']), out)

    def test_a_record_the_base_stamp_never_held_is_not_carried_even_for_an_unchanged_package(self):
        base = exempt_world('licence')
        r = rec('gpl', '1.0.0', 'licence', EXPIRY)
        policy = make_policy([r])
        base_stamp = make_stamp(base, base.lock_bytes(), review=DAY1, base_names=('ms', 'debug'))      # no exception recorded
        head = copy.deepcopy(base)
        head.add('dash', '1.0.0', direct=True)
        forged = make_stamp(head, head.lock_bytes(), base_names=('ms', 'debug', 'gpl'), review=DAY1, exceptions=[r])
        code, out, _ = lock_pr(head, base, policy, base_stamp, head_stamp=forged)
        self.assertEqual((code, fails(out)), (1, ['L-STAMP-UNUSED']), out)
        code, out, written = lock_pr(head, base, policy, base_stamp, write=True)
        self.assertEqual((code, written['exceptions']), (0, []), out)

    def test_a_carried_record_still_has_to_equal_the_policy_record(self):
        # the base stamp carries a record the policy no longer holds in that form: S-STAMP-EXC, as before
        head1, policy, stamp1, r = first_use(self, 'licence')
        head2 = copy.deepcopy(head1)
        head2.add('dash', '1.0.0', direct=True)
        altered = dict(r, expiry='2026-12-19')
        carried = make_stamp(head2, head2.lock_bytes(), base_names=('ms', 'debug', 'gpl'), review=DAY1, exceptions=[altered])
        code, out, _ = lock_pr(head2, head1, policy, stamp1, head_stamp=carried)
        self.assertEqual(code, 1, out)
        self.assertIn('S-STAMP-EXC', fails(out), out)


class PolicyRecordChangeIsWidening(unittest.TestCase):
    """re-review 1 P3-3: a changed exception record is a widening of the base policy, exactly like a new one."""

    def test_the_function_flags_a_changed_record(self):
        base = lr.load_policy(json.dumps(make_policy([rec('dash', '1.0.1', 'age', '2026-12-10')])).encode(), lr.parse_date('2026-12-02'), lr.Report())
        for changed in (rec('dash', '1.0.1', 'age', '2026-12-20'),):
            head = lr.load_policy(json.dumps(make_policy([changed])).encode(), lr.parse_date('2026-12-02'), lr.Report())
            self.assertEqual(len(lr.policy_widening(head, base)), 1, changed)
        same = lr.load_policy(json.dumps(make_policy([rec('dash', '1.0.1', 'age', '2026-12-10')])).encode(), lr.parse_date('2026-12-02'), lr.Report())
        self.assertEqual(lr.policy_widening(same, base), [])

    def test_an_extended_expiry_in_a_lock_pull_request_is_refused(self):
        base_policy = make_policy([rec('dash', '1.0.1', 'age', '2026-12-10')])
        head_policy = make_policy([rec('dash', '1.0.1', 'age', '2026-12-20')])
        w, base = single(version='1.0.1')
        r = Run(w, base=base, policy=head_policy, base_policy=base_policy)
        self.assertEqual(r.code, 1, r.out)
        self.assertIn('S-POLICY-WIDEN', r.ids, r.out)

    def test_a_changed_message_hash_of_a_deprecation_record_in_a_lock_pull_request_is_refused(self):
        old = rec('dash', '1.0.1', 'deprecated-direct', '2026-12-10')
        new = dict(old, message_sha256=hashlib.sha256(b'another message').hexdigest())
        w, base = single(version='1.0.1')
        r = Run(w, base=base, policy=make_policy([new]), base_policy=make_policy([old]))
        self.assertEqual(r.code, 1, r.out)
        self.assertIn('S-POLICY-WIDEN', r.ids, r.out)

    def test_the_same_change_in_a_policy_only_pull_request_is_the_notice_route(self):
        base_policy = make_policy([rec('dash', '1.0.1', 'age', '2026-12-10')])
        head_policy = make_policy([rec('dash', '1.0.1', 'age', '2026-12-20')])
        case = sup.Case()
        try:
            argv = ['--offline', '--today', DAY1, '--policy', case.put('p.json', head_policy), '--base-policy', case.put('bp.json', base_policy),
                    '--lock', 'none', '--stamp', 'none']
            code, out = case.run(argv)
        finally:
            case.close()
        self.assertEqual(code, 0, out)
        self.assertIn('NOTICE policy-only change: 1 widening', out)


if __name__ == '__main__':
    unittest.main()
