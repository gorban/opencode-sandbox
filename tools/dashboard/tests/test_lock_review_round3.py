"""Fix round 3 (re-review 2 of S5).

P2: the stamp the writer writes must pass CI for a pull request that leaves the lock unchanged (a package.json-only change, a pure
stamp refresh, dropping a lapsed record): S-STAMP-ONLY forbids ADDITIONS, an added record needs a package this pull request re-judges, and
the writer and CI run one predicate and one function for it. Additions stay refused.
Notes: a writer run with a past --today judges the way CI does; a lapsed age record dropped inside the cooldown is announced.
P3-1: the edges of the carried rule (name only, rule ignored, context changes ignored in CI and in the writer)."""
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
from tools.dashboard.tests.test_lock_review_l import base_world  # noqa: E402
from tools.dashboard.tests.test_lock_review_round2 import (DAY1, EXPIRY, LAPSED, exempt_world, fails, first_use,  # noqa: E402
                                                            lock_pr)

LATER = '2026-12-06'        # four days after DAY1: a stamp from DAY1 is outside the 3-day window of a pull request


def offline_pr(head, base, policy, base_policy, stamp, base_stamp, today):
    """The trusted job's offline call: all six files given. Returns (exit code, output)."""
    case = sup.Case()
    try:
        argv = ['--offline', '--explain', '--today', today, '--policy', case.put('p.json', policy), '--base-policy', case.put('bp.json', base_policy),
                '--lock', case.put('l.json', head.lock_bytes()), '--base-lock', case.put('bl.json', base.lock_bytes()),
                '--stamp', case.put('s.json', stamp), '--base-stamp', case.put('bs.json', base_stamp),
                '--package-json', case.put('pk.json', head.package_json()), '--base-package-json', case.put('bpk.json', base.package_json())]
        return case.run(argv)
    finally:
        case.close()


def main_after_pr2(test, rule='licence'):
    """main after PR 1 (gpl added with its exception) and PR 2 (dash added, the record carried): (world, policy, stamp, record)."""
    head1, policy, stamp1, r = first_use(test, rule)
    head2 = copy.deepcopy(head1)
    head2.add('dash', '1.0.0', direct=True)
    code, out, stamp2 = lock_pr(head2, head1, policy, stamp1, write=True)
    test.assertEqual(code, 0, out)
    test.assertEqual([x['name'] for x in stamp2['exceptions']], ['gpl'])
    return head2, policy, stamp2, r


def scripts_edit(world):
    """A copy of the world whose package.json differs from the original's (a `scripts` entry) and judges exactly the same."""
    out = copy.deepcopy(world)
    pkg = json.loads(world.package_json())
    pkg['scripts'] = {'test:e2e': 'playwright test'}
    out.package_json = lambda: sup.dump(pkg)
    return out


def both_modes(test, head, base, policy, base_policy, stamp, base_stamp, today, expect_code=0, expect_ids=(), online_ids=None):
    """CI's online call (the dashboard.yml job) and the trusted offline call over the same files must agree."""
    code, out, _ = lock_pr(head, base, policy, base_stamp, head_stamp=stamp, today=today, base_policy=base_policy)
    test.assertEqual((code, fails(out)), (expect_code, sorted(expect_ids if online_ids is None else online_ids)), 'online: ' + out)
    code, out = offline_pr(head, base, policy, base_policy, stamp, base_stamp, today)
    test.assertEqual((code, fails(out)), (expect_code, sorted(expect_ids)), 'offline: ' + out)


class StampOnlyIsNoAdditions(unittest.TestCase):
    """Every sequence of the re-review: what the writer writes passes CI whenever the lock does not change."""

    def test_e1_a_package_json_only_change_after_a_lock_pull_request(self):
        main, policy, stamp, r = main_after_pr2(self)      # the base stamp acknowledges `dash`
        head = scripts_edit(main)
        # without a new stamp, the window refuses it (T_dep, the base stamp is four days old)
        code, out, _ = lock_pr(head, main, policy, stamp, head_stamp=stamp, today=LATER)
        self.assertEqual((code, fails(out)), (1, ['S-STAMP-WINDOW']), out)
        code, out, written = lock_pr(head, main, policy, stamp, today=LATER, write=True)
        self.assertEqual(code, 0, out)
        self.assertEqual(written['acknowledged_names'], [], 'the lock did not change: no name is new')
        self.assertEqual([x['name'] for x in written['exceptions']], ['gpl'], 'the carried record stays')
        both_modes(self, head, main, policy, policy, written, stamp, LATER)

    def test_e2_a_pure_stamp_refresh_past_the_window(self):
        main, policy, stamp, r = main_after_pr2(self)
        code, out, written = lock_pr(main, main, policy, stamp, today=LATER, write=True)
        self.assertEqual(code, 0, out)
        self.assertNotEqual(written['review_date'], stamp['review_date'])
        both_modes(self, main, main, policy, policy, written, stamp, LATER)

    def test_a1_dropping_a_lapsed_record(self):
        main, policy, stamp, r = main_after_pr2(self)
        code, out, written = lock_pr(main, main, policy, stamp, today=LAPSED, write=True)
        self.assertEqual((code, written['exceptions']), (0, []), out)
        self.assertIn('NOTICE lapsed exception records not carried: 1 (rules: licence)', out)
        both_modes(self, main, main, policy, policy, written, stamp, LAPSED)
        # keeping the lapsed record is still refused: a T pull request compares every record with today
        kept = dict(written, exceptions=[r])
        both_modes(self, main, main, policy, policy, kept, stamp, LAPSED, 1, ['S-STAMP-EXC'])

    def test_a3_a_package_json_only_change_that_re_judges_a_package_with_a_record(self):
        main, policy, stamp, r = main_after_pr2(self)
        head = copy.deepcopy(main)
        head.allow_scripts['gpl'] = False           # a judgment input of gpl changes: gpl is re-judged and its record is used
        code, out, written = lock_pr(head, main, policy, stamp, today=LATER, write=True)
        self.assertEqual((code, [x['name'] for x in written['exceptions']]), (0, ['gpl']), out)
        both_modes(self, head, main, policy, policy, written, stamp, LATER)
        # the stamp without the record: the review used it and the stamp does not record it
        bare = dict(written, exceptions=[])
        code, out, _ = lock_pr(head, main, policy, stamp, head_stamp=bare, today=LATER)
        self.assertIn('L-EXC-UNRECORDED', fails(out))

    def test_a3_an_added_record_for_a_re_judged_package_that_uses_it(self):
        # the base stamp holds no record (a lapse was dropped); the policy holds one in force; the package.json-only change uses it
        for rule in ('licence', 'age'):
            with self.subTest(rule=rule):
                head_base = exempt_world(rule)
                r = rec('gpl', '1.0.0', rule, EXPIRY)
                policy = make_policy([r])
                # main holds gpl without any record in its stamp (the record was dropped); the lock is the same in head
                lock_world = copy.deepcopy(head_base)
                base_stamp = make_stamp(lock_world, lock_world.lock_bytes(), base_names=('ms', 'debug'), review='2026-12-03')
                head = copy.deepcopy(lock_world)
                head.allow_scripts['gpl'] = False
                today = '2026-12-03'                # before = 11-26: the age rule needs the record for gpl (published 11-28)
                code, out, written = lock_pr(head, lock_world, policy, base_stamp, today=today, write=True)
                self.assertEqual((code, [x['name'] for x in written['exceptions']]), (0, ['gpl']), out)
                self.assertEqual(written['exclude_values'], ['gpl'] if rule == 'age' else [])
                both_modes(self, head, lock_world, policy, policy, written, base_stamp, today)

    def test_an_added_record_for_a_package_that_needs_none_is_refused_online(self):
        main, policy, stamp, r = main_after_pr2(self)
        head = copy.deepcopy(main)
        head.allow_scripts['dash'] = False          # dash is re-judged, and needs no exception
        extra = rec('dash', '1.0.0', 'licence', EXPIRY)
        pol = make_policy([r, extra])
        forged = make_stamp(head, head.lock_bytes(), base_names=('ms', 'debug', 'gpl', 'dash'), review=LATER, exceptions=[r, extra])
        forged['acknowledged_names'] = []
        forged['inform_counts'] = dict(stamp['inform_counts'], new_names=0)
        code, out, _ = lock_pr(head, main, pol, stamp, head_stamp=forged, today=LATER, base_policy=pol)
        self.assertEqual((code, fails(out)), (1, ['L-STAMP-UNUSED']), out)
        # the writer does not write it
        code, out, written = lock_pr(head, main, pol, stamp, today=LATER, write=True, base_policy=pol)
        self.assertEqual((code, [x['name'] for x in written['exceptions']]), (0, ['gpl']), out)

    def test_an_added_record_for_a_package_this_pull_request_does_not_re_judge_is_refused_in_both_modes(self):
        main, policy, stamp, r = main_after_pr2(self)
        for label, head in (('package.json-only change', scripts_edit(main)), ('pure refresh', main)):
            with self.subTest(label):
                extra = rec('dash', '1.0.0', 'licence', EXPIRY)
                pol = make_policy([r, extra])
                forged = make_stamp(head, head.lock_bytes(), base_names=('ms', 'debug', 'gpl', 'dash'), review=LATER, exceptions=[r, extra])
                forged['inform_counts'] = dict(stamp['inform_counts'], new_names=0)
                both_modes(self, head, main, pol, pol, forged, stamp, LATER, 1, ['S-STAMP-ONLY'], online_ids=['S-STAMP-ONLY', 'L-STAMP-UNUSED'])
                # base's record can stay while a second one is added: still an addition
                code, out = offline_pr(head, main, pol, pol, forged, stamp, LATER)
                self.assertIn('dash@1.0.0 licence', out)

    def test_an_added_record_the_base_policy_does_not_hold_is_refused_even_for_a_re_judged_package(self):
        main, policy, stamp, r = main_after_pr2(self)
        head = copy.deepcopy(main)
        head.allow_scripts['dash'] = False
        extra = rec('dash', '1.0.0', 'licence', EXPIRY)
        base_pol = policy                                        # base policy has no dash record
        head_pol = make_policy([r, extra])
        forged = make_stamp(head, head.lock_bytes(), base_names=('ms', 'debug', 'gpl', 'dash'), review=LATER, exceptions=[r, extra])
        forged['acknowledged_names'] = []
        forged['inform_counts'] = dict(stamp['inform_counts'], new_names=0)
        code, out = offline_pr(head, main, head_pol, base_pol, forged, stamp, LATER)
        self.assertEqual(code, 1, out)
        self.assertIn('S-STAMP-ONLY', fails(out))
        self.assertIn('S-POLICY-WIDEN', fails(out))

    def test_a_record_with_the_base_records_key_but_another_body_is_an_addition(self):
        # the same name, version and rule with a later expiry is not the record the base stamp holds (head's policy extends it too)
        main, policy, stamp, r = main_after_pr2(self)
        extended = dict(r, expiry='2026-12-31')
        pol = make_policy([extended])
        forged = dict(stamp, review_date=LATER, before=lr.before_for(LATER), exceptions=[extended])
        code, out = offline_pr(main, main, pol, policy, forged, stamp, LATER)
        self.assertEqual(code, 1, out)
        self.assertIn('S-STAMP-ONLY', fails(out))
        self.assertIn('S-POLICY-WIDEN', fails(out))

    def test_the_writer_refuses_a_stamp_ci_would_refuse(self):
        # --full judges every entry, so a pure refresh would add the record the base stamp does not hold; CI (no --full) would refuse it
        main, policy, stamp, r = main_after_pr2(self)
        code, out, written = lock_pr(main, main, policy, stamp, today=LAPSED, write=True)
        self.assertEqual((code, written['exceptions']), (0, []), out)          # the base stamp is now without a record
        renewed = dict(r, expiry='2027-01-10')
        pol = make_policy([renewed])
        code, out, written2 = lock_pr(main, main, pol, written, today=LAPSED, write=True, full=True)
        self.assertEqual(code, 2, out)
        self.assertIn('S-STAMP-ONLY', out)
        self.assertIsNone(written2)

    def test_a_package_json_only_change_right_after_the_first_lock_pull_request(self):
        head1, policy, stamp1, r = first_use(self, 'licence')          # the stamp acknowledges every name
        head = scripts_edit(head1)
        code, out, written = lock_pr(head, head1, policy, stamp1, today=LATER, write=True)
        self.assertEqual((code, written['acknowledged_names']), (0, []), out)
        both_modes(self, head, head1, policy, policy, written, stamp1, LATER)

    def test_a_stamp_with_an_earlier_before_re_judges_the_lock_and_may_add_the_record_it_uses(self):
        # the base stamp is dated 12-03 and holds no record; this stamp is dated 12-02 (an earlier before) in a pull request that changes
        # package.json (T_dep: the online run exists), so every package is judged again, gpl among them, and the in-force base-policy
        # record it needs is an addition the rule allows (the online run checks it was used). Without a package.json change no online run
        # exists and the addition is refused (test_lock_review_round4.RefreshWithAnEarlierBefore).
        world = exempt_world('licence')
        r = rec('gpl', '1.0.0', 'licence', EXPIRY)
        policy = make_policy([r])
        base_stamp = make_stamp(world, world.lock_bytes(), base_names=('ms', 'debug'), review='2026-12-03')
        head = scripts_edit(world)
        code, out, written = lock_pr(head, world, policy, base_stamp, today='2026-12-02', write=True)
        self.assertEqual((code, [x['name'] for x in written['exceptions']]), (0, ['gpl']), out)
        both_modes(self, head, world, policy, policy, written, base_stamp, '2026-12-02')
        # a stamp with the same date as base's re-judges nothing, so the same record is an addition CI refuses
        same_day = dict(written, review_date='2026-12-03', before=lr.before_for('2026-12-03'))
        both_modes(self, head, world, policy, policy, same_day, base_stamp, '2026-12-03', 1, ['S-STAMP-ONLY'],
                   online_ids=['S-STAMP-ONLY', 'L-STAMP-UNUSED'])

    def test_the_renewal_sequence_needs_no_unrelated_lock_pull_request(self):
        main, policy, stamp, r = main_after_pr2(self)
        renewed = dict(r, expiry='2027-01-10')
        new_pol = make_policy([renewed])
        # (a) one pull request cannot do both: the stamp changes (a T pull request), so the renewal is a widening
        code, out, dropped = lock_pr(main, main, policy, stamp, today=LAPSED, write=True)
        self.assertEqual((code, dropped['exceptions']), (0, []), out)
        both_modes(self, main, main, new_pol, policy, dropped, stamp, LAPSED, 1, ['S-POLICY-WIDEN'])
        # (b) pull request 1: the stamp refresh drops the lapsed record (the stamp-only rule allows it)
        both_modes(self, main, main, policy, policy, dropped, stamp, LAPSED)
        # (c) pull request 2: the policy-only renewal; main's stamp no longer holds the lapsed copy
        code, out = offline_pr(main, main, new_pol, policy, dropped, dropped, LAPSED)
        self.assertEqual((code, fails(out)), (0, []), out)
        self.assertIn('NOTICE policy-only change', out)
        # (d) pull request 3: the wanted package.json-only change, which re-judges gpl and uses the renewed record
        head = copy.deepcopy(main)
        head.allow_scripts['gpl'] = False
        code, out, final = lock_pr(head, main, new_pol, dropped, today=LAPSED, write=True)
        self.assertEqual((code, [x['name'] for x in final['exceptions']]), (0, ['gpl']), out)
        both_modes(self, head, main, new_pol, new_pol, final, dropped, LAPSED)


class WriterAndCiDifference(unittest.TestCase):
    def test_a_writer_run_with_a_past_today_judges_the_way_ci_does(self):
        # base reviewed on 12-02 (before 11-25); `late` was published 11-24T12 and passed there. A writer run with --today 12-01 has the
        # earlier before (11-24), which judges the whole lock again: `late` is too new for it. Before this round the writer passed it
        # (it never applied the smaller-before rule) and CI refused the stamp (L-AGE).
        base = base_world()
        base.add('late', '1.0.0', direct=True, published='2026-11-24T12:00:00.000Z')
        policy = make_policy([])
        code, out, s_base = lock_pr(base, base_world(), policy, None, today='2026-12-02', write=True)
        self.assertEqual(code, 0, out)
        head = copy.deepcopy(base)
        head.add('dash', '1.0.0', direct=True)
        code, out, written = lock_pr(head, base, policy, s_base, today='2026-12-01', write=True)
        self.assertEqual((code, fails(out), written), (1, ['L-AGE'], None), out)
        # the same run with today equal to base's date passes, and CI agrees on the stamp
        code, out, written = lock_pr(head, base, policy, s_base, today='2026-12-02', write=True)
        self.assertEqual(code, 0, out)
        code, out, _ = lock_pr(head, base, policy, s_base, head_stamp=written, today='2026-12-02')
        self.assertEqual(code, 0, out)


class LapsedAgeRecord(unittest.TestCase):
    def test_a_lapsed_age_record_is_dropped_with_its_exclude_value_and_the_writer_says_what_follows(self):
        # the stamp of the first pull request is the one a writer from before fix round 4 would have written (the writer now refuses a
        # record that lapses before the package leaves the cooldown: test_lock_review_round4)
        head = exempt_world('age')
        r = rec('gpl', '1.0.0', 'age', '2026-12-03')
        policy = make_policy([r])
        s1 = make_stamp(head, head.lock_bytes(), base_names=('ms', 'debug'), review=DAY1, exceptions=[r], exclude=['gpl'])
        head2 = copy.deepcopy(head)
        head2.add('dash', '1.0.0', direct=True)
        # gpl was published 11-28; on 12-04 the cut-off is 11-27, so it is outside the cooldown and the record is not needed to judge it,
        # but it is still dropped (lapsed) together with its exclude value
        code, out, s2 = lock_pr(head2, head, policy, s1, today='2026-12-04', write=True)
        self.assertEqual((code, s2['exceptions'], s2['exclude_values']), (0, [], []), out)
        self.assertIn('NOTICE lapsed exception records not carried: 1 (rules: age)', out)
        self.assertIn('NOTICE an age record lapsed and its package stays in the lock', out)
        self.assertIn('(at most 7 days)', out)
        both_modes(self, head2, head, policy, policy, s2, s1, '2026-12-04')


class CarriedEdges(unittest.TestCase):
    """The three edges of carried_keys (name only, the rule ignored, context changes ignored) and the writer's use of it. Each case
    kills a mutant that bends one of them."""

    def test_a_record_of_a_removed_version_is_not_carried_while_another_version_of_the_name_stays(self):
        base = base_world()
        base.add('gpl', '1.0.0', direct=True, reg={'license': 'GPL-3.0-only'}, lock={'license': 'GPL-3.0-only'})
        base.add('gpl', '2.0.0', key='node_modules/debug/node_modules/gpl')
        r = rec('gpl', '1.0.0', 'licence', EXPIRY)
        policy = make_policy([r])
        code, out, s1 = lock_pr(base, base_world(), policy, None, write=True)
        self.assertEqual((code, [x['name'] for x in s1['exceptions']]), (0, ['gpl']), out)
        head = copy.deepcopy(base)
        del head.entries['node_modules/gpl']
        del head.direct['gpl']
        head.add('dash', '1.0.0', direct=True)
        kept = make_stamp(head, head.lock_bytes(), base_names=('ms', 'debug', 'gpl'), review=DAY1, exceptions=[r])
        code, out, _ = lock_pr(head, base, policy, s1, head_stamp=kept)
        self.assertEqual((code, fails(out)), (1, ['L-STAMP-UNUSED']), out)
        # the writer does not carry it either
        code, out, written = lock_pr(head, base, policy, s1, write=True)
        self.assertEqual((code, written['exceptions']), (0, []), out)

    def test_a_second_rule_for_a_carried_name_and_version_is_not_carried(self):
        base, policy, stamp, r = main_after_pr2(self)          # a licence record carried for gpl@1.0.0
        age = rec('gpl', '1.0.0', 'age', EXPIRY)
        pol = make_policy([r, age])
        head = copy.deepcopy(base)
        head.add('more', '1.0.0', direct=True)
        forged = make_stamp(head, head.lock_bytes(), base_names=('ms', 'debug', 'gpl', 'dash'), review=DAY1,
                            exceptions=sorted([r, age], key=lr.record_key), exclude=['gpl'])
        code, out, _ = lock_pr(head, base, pol, stamp, head_stamp=forged, base_policy=pol)
        self.assertEqual((code, fails(out)), (1, ['L-STAMP-UNUSED']), out)
        code, out, written = lock_pr(head, base, pol, stamp, write=True, base_policy=pol)
        self.assertEqual((code, [x['rule'] for x in written['exceptions']]), (0, ['licence']), out)

    def test_a_deprecated_package_that_stops_being_direct_is_re_judged_and_its_record_is_dropped(self):
        base = World()
        base.add('debug', '4.3.4', direct=True)
        msg = 'old api'
        base.add('old', '1.0.0', direct=True, lock={'deprecated': msg}, reg={'deprecated': msg})
        r = rec('old', '1.0.0', 'deprecated-direct', EXPIRY, message_sha256=hashlib.sha256(msg.encode()).hexdigest())
        policy = make_policy([r])
        code, out, s1 = lock_pr(base, World(), policy, None, write=True)
        self.assertEqual((code, [x['name'] for x in s1['exceptions']]), (0, ['old']), out)
        head = copy.deepcopy(base)
        del head.direct['old']                       # node_modules/old is unchanged (another package may depend on it): only its context changed
        head.add('dash', '1.0.0', direct=True)
        code, out, written = lock_pr(head, base, policy, s1, write=True)
        # the writer: `old` is in the delta (context change), no longer a direct dependency, needs no exception: the record is dropped
        self.assertEqual((code, written['exceptions']), (0, []), out)
        # CI: keeping it is L-STAMP-UNUSED
        kept = dict(written, exceptions=[r])
        code, out, _ = lock_pr(head, base, policy, s1, head_stamp=kept)
        self.assertEqual((code, fails(out)), (1, ['L-STAMP-UNUSED']), out)
        code, out, _ = lock_pr(head, base, policy, s1, head_stamp=written)
        self.assertEqual(code, 0, out)


if __name__ == '__main__':
    unittest.main()
