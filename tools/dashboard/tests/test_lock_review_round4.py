"""Fix round 4 (re-review 3 of S5).

RR3-P3-1: a pure stamp refresh dated before base's stamp re-judges nothing (no online run exists for it), so it may add nothing. The
offline (trusted) call refuses what no online run will prove used.
RR3-P3-2: the writer refuses an age record that expires before its package leaves the cooldown; the way out is a longer record.
RR3-P3-3: a --full writer run in a lock pull request writes only what CI's online check accepts, or exits 2.
RR3-P3-4: four surviving mutants (name-only matching, today's date in CI, an unreadable package.json, the stamp's own `before`)."""
import copy
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import lock_review as lr  # noqa: E402
from tools.dashboard.tests import lock_review_support as sup  # noqa: E402
from tools.dashboard.tests.lock_review_support import make_policy, make_stamp, rec  # noqa: E402
from tools.dashboard.tests.test_lock_review_l import base_world  # noqa: E402
from tools.dashboard.tests.test_lock_review_round2 import DAY1, EXPIRY, exempt_world, fails, lock_pr  # noqa: E402
from tools.dashboard.tests.test_lock_review_round3 import both_modes, main_after_pr2, offline_pr, scripts_edit  # noqa: E402


class RefreshWithAnEarlierBefore(unittest.TestCase):
    """RR3-P3-1: no online run exists for a pull request that leaves package.json and the lock alone, so an earlier `before` re-judges
    nothing there."""

    def setup_q1(self):
        # main after PRs 1 and 2 (stamp 12-02). A policy-only pull request later added an in-force age record for dash@1.0.0, which dash
        # (published long ago) does not need. The pure refresh below is dated 12-01, one day before base's stamp, and adds it.
        main, policy, stamp, r = main_after_pr2(self)
        extra = rec('dash', '1.0.0', 'age', EXPIRY)
        pol = make_policy([r, extra])
        forged = make_stamp(main, main.lock_bytes(), base_names=('ms', 'debug', 'gpl', 'dash'), review='2026-12-01',
                            exceptions=sorted([r, extra], key=lr.record_key), exclude=['dash'])
        return main, pol, stamp, forged, r

    def test_a_pure_refresh_dated_before_base_cannot_add_a_record_the_trusted_offline_call_cannot_prove_used(self):
        main, pol, stamp, forged, r = self.setup_q1()
        code, out = offline_pr(main, main, pol, pol, forged, stamp, '2026-12-03')
        self.assertEqual((code, fails(out)), (1, ['S-STAMP-ONLY']), out)
        self.assertIn('dash@1.0.0 age', out)
        # the same addition dated like base's stamp was refused before, too
        same = dict(forged, review_date='2026-12-02', before=lr.before_for('2026-12-02'))
        code, out = offline_pr(main, main, pol, pol, same, stamp, '2026-12-03')
        self.assertEqual((code, fails(out)), (1, ['S-STAMP-ONLY']), out)

    def test_the_writer_for_that_pull_request_writes_no_record_and_the_next_lock_pull_request_cannot_launder_one(self):
        main, pol, stamp, forged, r = self.setup_q1()
        code, out, written = lock_pr(main, main, pol, stamp, today='2026-12-01', write=True)
        self.assertEqual((code, [x['name'] for x in written['exceptions']], written['exclude_values']), (0, ['gpl'], []), out)
        both_modes(self, main, main, pol, pol, written, stamp, '2026-12-03')
        # the forged stamp is not accepted, so the next lock pull request's writer has no such record to carry into R's exclude values
        head = copy.deepcopy(main)
        head.add('more', '1.0.0', direct=True)
        code, out, w2 = lock_pr(head, main, pol, written, today='2026-12-04', write=True)
        self.assertEqual((code, w2['exclude_values']), (0, []), out)

    def test_a_pure_refresh_dated_before_base_whose_review_would_use_a_record_is_refused_by_the_writer(self):
        # base's stamp (12-03) holds no record for gpl (dropped); the refresh dated 12-02 judges everything again (the online rule would, if
        # one ran) and uses the in-force record, an addition that no CI call would ever prove used: exit 2, nothing written
        world = exempt_world('licence')
        r = rec('gpl', '1.0.0', 'licence', EXPIRY)
        policy = make_policy([r])
        base_stamp = make_stamp(world, world.lock_bytes(), base_names=('ms', 'debug'), review='2026-12-03')
        code, out, written = lock_pr(world, world, policy, base_stamp, today='2026-12-02', write=True)
        self.assertEqual((code, written), (2, None), out)
        self.assertIn('S-STAMP-ONLY', out)
        # a stamp dated like that, written by hand, is refused by the trusted offline call
        forged = make_stamp(world, world.lock_bytes(), base_names=('ms', 'debug'), review='2026-12-02', exceptions=[r])
        code, out = offline_pr(world, world, policy, policy, forged, base_stamp, '2026-12-02')
        self.assertEqual((code, fails(out)), (1, ['S-STAMP-ONLY']), out)

    def test_a_package_json_change_with_an_earlier_before_re_judges_the_lock_and_may_add_the_record_it_uses(self):
        # the same stamp is fine when package.json changed (a T_dep pull request: the online run judges every entry and proves the use)
        world = exempt_world('licence')
        r = rec('gpl', '1.0.0', 'licence', EXPIRY)
        policy = make_policy([r])
        base_stamp = make_stamp(world, world.lock_bytes(), base_names=('ms', 'debug'), review='2026-12-03')
        head = scripts_edit(world)
        code, out, written = lock_pr(head, world, policy, base_stamp, today='2026-12-02', write=True)
        self.assertEqual((code, [x['name'] for x in written['exceptions']]), (0, ['gpl']), out)
        both_modes(self, head, world, policy, policy, written, base_stamp, '2026-12-02')

    def test_ci_judges_the_stamp_by_its_own_before_not_by_the_date_it_runs_on(self):
        # the stamp is dated 12-02 (earlier than base's 12-03) and CI runs two days later; today's before (11-27) is later than base's
        # (11-26), so a CI that used it would see nothing re-judged and refuse the record the online run proves used
        world = exempt_world('licence')
        r = rec('gpl', '1.0.0', 'licence', EXPIRY)
        policy = make_policy([r])
        base_stamp = make_stamp(world, world.lock_bytes(), base_names=('ms', 'debug'), review='2026-12-03')
        head = scripts_edit(world)
        code, out, written = lock_pr(head, world, policy, base_stamp, today='2026-12-02', write=True)
        self.assertEqual(code, 0, out)
        both_modes(self, head, world, policy, policy, written, base_stamp, '2026-12-04')

    def test_a_record_for_another_version_of_a_re_judged_name_is_an_addition_the_offline_call_refuses(self):
        # gpl@1.0.0 is re-judged (its allowScripts input changed); the stamp also adds gpl@2.0.0, which is not in the lock: the match is
        # name@version, never the name
        main, policy, stamp, r = main_after_pr2(self)
        other = rec('gpl', '2.0.0', 'licence', EXPIRY)
        pol = make_policy([r, other])
        head = copy.deepcopy(main)
        head.allow_scripts['gpl'] = False
        forged = make_stamp(head, head.lock_bytes(), base_names=('ms', 'debug', 'gpl', 'dash'), review='2026-12-06',
                            exceptions=sorted([r, other], key=lr.record_key))
        code, out = offline_pr(head, main, pol, pol, forged, stamp, '2026-12-06')
        self.assertEqual((code, fails(out)), (1, ['S-STAMP-ONLY']), out)
        self.assertIn('gpl@2.0.0 licence', out)
        self.assertNotIn('gpl@1.0.0', out)

    def test_a_base_package_json_that_was_not_given_re_judges_nothing(self):
        # nothing is guessed: with no --base-package-json the offline call cannot tell whether package.json changed, so an earlier-dated
        # refresh adds nothing (the options gate.py passes always name it; this is the same rule for a call that omits it)
        main, policy, stamp, r = main_after_pr2(self)
        dropped = dict(stamp, exceptions=[])
        head = scripts_edit(main)
        added = make_stamp(head, head.lock_bytes(), base_names=('ms', 'debug', 'gpl', 'dash'), review='2026-12-01', exceptions=[r])
        case = sup.Case()
        try:
            argv = ['--offline', '--explain', '--today', '2026-12-03', '--policy', case.put('p.json', policy), '--base-policy', case.put('bp.json', policy),
                    '--lock', case.put('l.json', head.lock_bytes()), '--base-lock', case.put('bl.json', main.lock_bytes()),
                    '--stamp', case.put('s.json', added), '--base-stamp', case.put('bs.json', dropped), '--package-json', case.put('pk.json', head.package_json())]
            code, out = case.run(argv)
        finally:
            case.close()
        self.assertEqual((code, fails(out)), (1, ['S-STAMP-ONLY']), out)
        # the same files with the base package.json named: the package.json change is known, every package is re-judged, the record is allowed
        code, out = offline_pr(head, main, policy, policy, added, dropped, '2026-12-03')
        self.assertEqual((code, fails(out)), (0, []), out)

    def test_an_unreadable_head_package_json_re_judges_nothing(self):
        # base's stamp lacks the record; head's package.json differs from base's but is not JSON, or not an object: nothing is re-judged
        # (the online run refuses it as L-INPUT), so the offline call cannot allow an addition
        main, policy, stamp, r = main_after_pr2(self)
        dropped = dict(stamp, exceptions=[])
        for label, data in (('not JSON', b'{ not json'), ('not an object', b'[]\n'), ('a duplicate key', b'{"a": 1, "a": 2}')):
            with self.subTest(label):
                head = copy.deepcopy(main)
                head.package_json = lambda data=data: data
                added = make_stamp(head, head.lock_bytes(), base_names=('ms', 'debug', 'gpl', 'dash'), review='2026-12-06', exceptions=[r])
                code, out = offline_pr(head, main, policy, policy, added, dropped, '2026-12-06')
                self.assertEqual((code, fails(out)), (1, ['S-STAMP-ONLY']), out)


def first_use_ci(test, head, base, policy, written, today=DAY1):
    """CI's online call on the stamp the writer wrote for a pull request whose base has no stamp (the offline call needs a base stamp file)."""
    code, out, _ = lock_pr(head, base, policy, None, head_stamp=written, today=today)
    test.assertEqual((code, fails(out)), (0, []), out)


class FullWriterInALockPullRequest(unittest.TestCase):
    """RR3-P3-3: --full judges every entry, so it can use a record for a package CI's online run does not judge."""

    def dropped_base(self):
        main, policy, stamp, r = main_after_pr2(self)
        dropped = dict(stamp, exceptions=[])         # main's stamp no longer holds gpl's in-force record (a stamp-only drop)
        head = copy.deepcopy(main)
        head.add('more', '1.0.0', direct=True)
        return main, head, policy, stamp, dropped, r

    def test_a_full_writer_run_that_would_record_a_record_for_an_unchanged_package_exits_2(self):
        main, head, policy, stamp, dropped, r = self.dropped_base()
        code, out, written = lock_pr(head, main, policy, dropped, today='2026-12-04', write=True, full=True)
        self.assertEqual((code, written), (2, None), out)
        self.assertIn('L-STAMP-UNUSED', out)
        # without --full the same pull request is written and CI accepts it (gpl is unchanged and not judged)
        code, out, written = lock_pr(head, main, policy, dropped, today='2026-12-04', write=True)
        self.assertEqual((code, written['exceptions']), (0, []), out)
        both_modes(self, head, main, policy, policy, written, dropped, '2026-12-04')

    def test_a_full_writer_run_where_the_base_stamp_holds_the_record_still_writes_it_and_ci_carries_it(self):
        main, head, policy, stamp, dropped, r = self.dropped_base()
        code, out, written = lock_pr(head, main, policy, stamp, today='2026-12-04', write=True, full=True)
        self.assertEqual((code, [x['name'] for x in written['exceptions']]), (0, ['gpl']), out)
        both_modes(self, head, main, policy, policy, written, stamp, '2026-12-04')

    def test_a_full_writer_run_records_the_record_of_a_package_the_pull_request_changes(self):
        base = base_world()
        head = exempt_world('licence')
        r = rec('gpl', '1.0.0', 'licence', EXPIRY)
        policy = make_policy([r])
        code, out, written = lock_pr(head, base, policy, None, write=True, full=True)
        self.assertEqual((code, [x['name'] for x in written['exceptions']]), (0, ['gpl']), out)
        first_use_ci(self, head, base, policy, written)


class AgeRecordThatExpiresInsideTheCooldown(unittest.TestCase):
    """RR3-P3-2: gpl@1.0.0 is published 11-28T00:00Z, so it leaves the cooldown on review date 12-05 (before 11-28T00:00Z). A record that
    expires on E lapses on E+1, when the writer would drop it with its exclude value; for E+1 before 12-05 the R re-resolve of a
    dependency pull request in between would refuse. The writer refuses to rely on such a record."""

    def first_pr(self, expiry, published=None, version='1.0.0'):
        base = base_world()
        head = exempt_world('age')
        if published is not None or version != '1.0.0':
            head = base_world()
            head.add('gpl', version, direct=True, published=published or '2026-11-28T00:00:00.000Z')
        r = rec('gpl', version, 'age', expiry)
        policy = make_policy([r])
        code, out, written = lock_pr(head, base, policy, None, today=DAY1, write=True)
        return head, base, policy, r, code, out, written

    def test_the_writer_refuses_a_record_that_lapses_before_the_package_leaves_the_cooldown(self):
        head, base, policy, r, code, out, written = self.first_pr('2026-12-02')
        self.assertEqual((code, written), (2, None), out)
        self.assertIn('CANNOT-CHECK', out)
        self.assertIn('gpl@1.0.0 published 2026-11-28T00:00:00.000Z, record expires 2026-12-02, needs to run to 2026-12-04', out)
        self.assertIn('Extend it in a policy-only pull request merged first', out)

    def test_the_last_expiry_that_is_too_early_and_the_first_that_is_enough(self):
        # published 11-28T00:00Z: outside the cooldown from review date 12-05; lapses on E+1, so E = 12-04 is enough and E = 12-03 is not
        for expiry, expect in (('2026-12-03', 2), ('2026-12-04', 0)):
            with self.subTest(expiry=expiry):
                head, base, policy, r, code, out, written = self.first_pr(expiry)
                self.assertEqual(code, expect, out)
                if expect == 0:
                    self.assertEqual(written['exclude_values'], ['gpl'])
                    first_use_ci(self, head, base, policy, written)

    def test_a_publish_time_after_midnight_leaves_the_cooldown_on_the_next_review_date(self):
        # published 11-28T12:00Z: before_for(12-05) = 11-28T00:00Z is still earlier, so the first date is 12-06 and E = 12-05 is enough.
        # Registry times carry milliseconds: 11-28T00:00:00.500Z is also after midnight, so it needs the same record as 12:00Z (a check that
        # drops the microseconds would treat it as midnight and accept E = 12-04 for a package CI on 12-05 still judges inside the cooldown).
        for published in ('2026-11-28T12:00:00.000Z', '2026-11-28T00:00:00.500Z'):
            for expiry, expect in (('2026-12-04', 2), ('2026-12-05', 0)):
                with self.subTest(published=published, expiry=expiry):
                    *_, code, out, written = self.first_pr(expiry, published=published)
                    self.assertEqual(code, expect, out)
                    if expect == 2:
                        self.assertIn('needs to run to 2026-12-05', out)

    def test_a_longer_record_is_the_way_out_and_the_stamp_passes_ci(self):
        # the policy-only pull request that extends the record is merged first; the lock pull request then writes and passes
        head, base, policy, r, code, out, written = self.first_pr('2026-12-02')
        self.assertEqual(code, 2, out)
        head, base, policy, r, code, out, written = self.first_pr('2026-12-20')
        self.assertEqual((code, written['exclude_values']), (0, ['gpl']), out)
        first_use_ci(self, head, base, policy, written)

    def test_only_an_age_record_has_this_limit(self):
        # a licence record cannot make the R re-resolve refuse (the cooldown is about age alone): a short one is fine, next to an age
        # record that is long enough, for a package that is inside the cooldown
        base = base_world()
        head = base_world()
        head.add('gpl', '1.0.0', direct=True, published='2026-11-28T00:00:00.000Z', reg={'license': 'GPL-3.0-only'}, lock={'license': 'GPL-3.0-only'})
        age = rec('gpl', '1.0.0', 'age', EXPIRY)
        licence = rec('gpl', '1.0.0', 'licence', DAY1)
        policy = make_policy([age, licence])
        code, out, written = lock_pr(head, base, policy, None, today=DAY1, write=True)
        self.assertEqual((code, sorted(x['rule'] for x in written['exceptions'])), (0, ['age', 'licence']), out)
        first_use_ci(self, head, base, policy, written)

    def test_a_prerelease_that_was_published_long_ago_needs_no_long_record(self):
        # the prerelease rule needs an age record whatever the age, but an old package is outside the cooldown already
        base = base_world()
        head = base_world()
        head.add('gpl', '1.0.0-beta.1', direct=True)           # published long ago
        r = rec('gpl', '1.0.0-beta.1', 'age', DAY1)
        policy = make_policy([r])
        code, out, written = lock_pr(head, base, policy, None, today=DAY1, write=True)
        self.assertEqual((code, [x['name'] for x in written['exceptions']]), (0, ['gpl']), out)
        first_use_ci(self, head, base, policy, written)

    def test_the_documented_way_out_of_a_lapsed_record_is_a_change_that_re_checks_the_package(self):
        # a stamp written before the refusal existed holds the short record; it lapses on 12-03, inside the cooldown (to 12-05)
        base = base_world()
        head = exempt_world('age')
        r = rec('gpl', '1.0.0', 'age', '2026-12-02')
        policy = make_policy([r])
        s1 = make_stamp(head, head.lock_bytes(), base_names=('ms', 'debug'), review=DAY1, exceptions=[r], exclude=['gpl'])
        h2 = copy.deepcopy(head)
        h2.add('dash', '1.0.0', direct=True)
        code, out, s2 = lock_pr(h2, head, policy, s1, today='2026-12-03', write=True)
        self.assertEqual((code, s2['exceptions'], s2['exclude_values']), (0, [], []), out)
        self.assertIn('NOTICE renewing the record (a policy-only pull request) brings its exclude value back only for a pull request that also makes the review re-check that package', out)
        # renewal (a policy-only pull request), then another unrelated lock pull request: gpl is unchanged, so nothing brings it back
        renewed = dict(r, expiry='2026-12-20')
        pol2 = make_policy([renewed])
        h3 = copy.deepcopy(h2)
        h3.add('more', '1.0.0', direct=True)
        code, out, s3 = lock_pr(h3, h2, pol2, s2, today='2026-12-04', write=True)
        self.assertEqual((code, s3['exceptions'], s3['exclude_values']), (0, [], []), out)
        by_hand = dict(s3, exceptions=[renewed], exclude_values=['gpl'])
        code, out, _ = lock_pr(h3, h2, pol2, s2, head_stamp=by_hand, today='2026-12-04')
        self.assertEqual((code, fails(out)), (1, ['L-STAMP-UNUSED']), out)
        # a change that makes the review re-check gpl (its allowScripts input) uses the renewed record and brings the exclude value back
        h4 = copy.deepcopy(h3)
        h4.allow_scripts['gpl'] = False
        code, out, s4 = lock_pr(h4, h2, pol2, s2, today='2026-12-04', write=True)
        self.assertEqual((code, s4['exclude_values']), (0, ['gpl']), out)
        both_modes(self, h4, h2, pol2, pol2, s4, s2, '2026-12-04')


if __name__ == '__main__':
    unittest.main()
