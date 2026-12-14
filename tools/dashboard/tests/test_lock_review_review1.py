"""External review 1: P2-1 (a pull request must not widen the policy it is judged by) and P2-3 (a stamp-only change must not carry
widened exceptions or exclude values forward). Each case here fails against the reviewer as it was before these rules."""
import copy
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import lock_review as lr  # noqa: E402
from tools.dashboard.tests import lock_review_support as sup  # noqa: E402
from tools.dashboard.tests.lock_review_support import TODAY, World, make_policy, make_stamp, neg, rec  # noqa: E402
from tools.dashboard.tests.test_lock_review_l import FRESH, Run, base_world, single  # noqa: E402

GPL = 'GPL-3.0-only'


def with_licences(*extra):
    return make_policy(licences=sorted(set(make_policy()['licences']) | set(extra)))


class P21LicencesKeysExceptionsComeFromBase(unittest.TestCase):
    @neg('S-POLICY-WIDEN')
    def test_head_adding_a_licence_neither_helps_nor_passes(self):
        w, base = single(lock={'license': GPL}, reg={'license': GPL})
        r = Run(w, base=base, policy=with_licences(GPL), base_policy=make_policy())
        self.assertEqual(r.code, 1, r.out)
        self.assertIn('S-POLICY-WIDEN', r.ids)               # the widening is itself a finding
        self.assertIn('S-POLICY-FORMAT', r.ids)              # and the allowlist is the fixed list of the code
        return r.ids

    @neg('S-POLICY-WIDEN')
    def test_a_blanket_licence_is_refused_in_a_policy_only_pull_request_too(self):
        # coordinator decision (review P2-3): no blanket licence widening, whatever else the PR changes
        case = sup.Case()
        try:
            argv = ['--offline', '--ci', '--today', TODAY, '--policy', case.put('head.json', with_licences(GPL)),
                    '--base-policy', case.put('base.json', make_policy()), '--lock', 'none', '--stamp', 'none']
            code, out = case.run(argv)
            self.assertEqual(code, 1, out)
            self.assertIn('S-POLICY-WIDEN', sup.ids_of_output(out))
            return sup.ids_of_output(out)
        finally:
            case.close()

    def test_a_licence_outside_the_list_needs_an_exact_name_version_record_with_an_expiry(self):
        record = rec('dash', '1.0.0', 'licence', '2026-12-20')
        policy = make_policy([record])
        w, base = single(lock={'license': GPL}, reg={'license': GPL})
        self.assertEqual(Run(w, base=base, policy=policy, base_policy=policy, exceptions=[record]).code, 0)
        other = rec('dash', '1.0.1', 'licence', '2026-12-20')
        p2 = make_policy([other])
        self.assertIn('L-LICENCE', Run(w, base=base, policy=p2, base_policy=p2, exceptions=[other]).ids)
        expired = rec('dash', '1.0.0', 'licence', '2026-12-01')
        p3 = make_policy([expired])
        self.assertIn('L-LICENCE', Run(w, base=base, policy=p3, base_policy=p3, exceptions=[expired]).ids)

    def test_the_licence_list_is_code_not_data(self):
        self.assertEqual(sorted(lr.LICENCES), list(lr.LICENCES))
        self.assertEqual(json.loads(sup.REAL_POLICY.read_text())['licences'], list(lr.LICENCES))
        self.assertEqual(make_policy()['licences'], list(lr.LICENCES))
        for narrowed in ([x for x in lr.LICENCES if x != 'MPL-2.0'], list(lr.LICENCES) + [GPL], list(reversed(lr.LICENCES))):
            case = sup.Case()
            try:
                code, out = case.run(['--offline', '--today', TODAY, '--policy', case.put('p.json', make_policy(licences=narrowed)),
                                      '--lock', 'none', '--stamp', 'none'])
                self.assertEqual((code, sup.ids_of_output(out)), (1, {'S-POLICY-FORMAT'}), narrowed)
            finally:
                case.close()

    def test_without_a_base_policy_the_head_policy_is_the_only_one_for_keys_and_exceptions(self):
        # local use and the bootstrap: nothing to judge against
        record = rec('dash', '1.0.1', 'age', '2026-12-20')
        w, base = single(version='1.0.1', published=FRESH)
        self.assertEqual(Run(w, base=base, policy=make_policy([record]), exceptions=[record], exclude=['dash']).code, 0)

    def test_registry_keys_are_taken_from_the_base_policy(self):
        other = sup.key_record(sup.OTHER_KEYID, sup.OTHER_DER)
        head = make_policy(keys=[sup.key_record(), other])
        w, base = single(keyid=sup.OTHER_KEYID, sign_with=sup.OTHER_D)
        # the registry's key list is base's: with the head list as the committed material this run would STOP (exit 2);
        # judged from base it reaches the signature and blocks the unknown key
        r = Run(w, base=base, policy=head, base_policy=make_policy(), net=w.net(keys={'keys': [sup.key_record()]}))
        self.assertEqual(r.code, 1, r.out)
        self.assertIn('L-SIGNATURE', r.ids)
        self.assertIn('S-POLICY-WIDEN', r.ids)

    @neg('S-POLICY-WIDEN')
    def test_a_changed_key_record_counts_as_widening(self):
        changed = make_policy(keys=[sup.key_record(expires='2030-01-01T00:00:00.000Z')])
        w, base = single()
        r = Run(w, base=base, policy=changed, base_policy=make_policy())
        self.assertIn('S-POLICY-WIDEN', r.ids, r.out)
        return r.ids

    @neg('S-POLICY-WIDEN')
    def test_exceptions_added_in_a_pull_request_that_changes_the_lock_are_refused(self):
        record = rec('dash', '1.0.1', 'age', '2026-12-20')
        w, base = single(version='1.0.1', published=FRESH)
        r = Run(w, base=base, policy=make_policy([record]), base_policy=make_policy(), exceptions=[record], exclude=['dash'])
        self.assertEqual(r.code, 1, r.out)
        self.assertEqual(r.ids, {'S-POLICY-WIDEN', 'L-AGE', 'L-STAMP-UNUSED'}, r.out)
        return r.ids

    def test_removing_keys_or_exceptions_is_not_widening(self):
        record = rec('dash', '1.0.1', 'age', '2026-12-20')
        other = sup.key_record(sup.OTHER_KEYID, sup.OTHER_DER)
        base_policy = make_policy([record], keys=[sup.key_record(), other])
        w, base = single()
        r = Run(w, base=base, policy=make_policy(), base_policy=base_policy, net=w.net(keys={'keys': [sup.key_record(), other]}))
        self.assertEqual(r.code, 0, r.out)

    def test_what_head_removes_does_not_apply_in_its_own_pull_request(self):
        # review P3-2: head narrowing takes effect at once (the intersection of base and head judges)
        other = sup.key_record(sup.OTHER_KEYID, sup.OTHER_DER)
        base_policy = make_policy(keys=[sup.key_record(), other])
        w, base = single(keyid=sup.OTHER_KEYID, sign_with=sup.OTHER_D)
        r = Run(w, base=base, policy=make_policy(), base_policy=base_policy, net=w.net(keys={'keys': [sup.key_record(), other]}))
        self.assertIn('L-SIGNATURE', r.ids, r.out)                       # the removed key no longer vouches
        w2, base2 = single(keyid=sup.OTHER_KEYID, sign_with=sup.OTHER_D)
        self.assertEqual(Run(w2, base=base2, policy=base_policy, base_policy=base_policy,
                             net=w2.net(keys={'keys': [sup.key_record(), other]})).code, 0)
        record = rec('dash', '1.0.1', 'age', '2026-12-20')
        w3, base3 = single(version='1.0.1', published=FRESH)
        r3 = Run(w3, base=base3, policy=make_policy(), base_policy=make_policy([record]), exceptions=[record], exclude=['dash'])
        self.assertIn('L-AGE', r3.ids, r3.out)                           # head removed the record: it clears nothing
        self.assertEqual(Run(w3, base=base3, policy=make_policy([record]), base_policy=make_policy([record]),
                             exceptions=[record], exclude=['dash']).code, 0)

    def test_the_policy_only_pull_request_is_the_route_for_keys_and_exception_records(self):
        record = rec('dash', '1.0.1', 'age', '2026-12-20')
        licence_record = rec('gplpkg', '1.0.0', 'licence', '2026-12-20')
        head = make_policy([record, licence_record], keys=[sup.key_record(), sup.key_record(sup.OTHER_KEYID, sup.OTHER_DER)])
        case = sup.Case()
        try:
            argv = ['--offline', '--ci', '--today', TODAY, '--policy', case.put('head.json', head),
                    '--base-policy', case.put('base.json', make_policy()), '--lock', 'none', '--stamp', 'none']
            code, out = case.run(argv)
            self.assertEqual(code, 0, out)
            self.assertIn('NOTICE policy-only change: 3 widening(s)', out)
        finally:
            case.close()

    @neg('S-POLICY-BASE')
    def test_an_unreadable_base_policy_fails_closed(self):
        case = sup.Case()
        try:
            argv = ['--offline', '--today', TODAY, '--policy', case.put('head.json', make_policy()),
                    '--base-policy', case.put('base.json', b'{'), '--lock', 'none', '--stamp', 'none']
            code, out = case.run(argv)
            self.assertEqual(code, 1, out)
            return sup.ids_of_output(out)
        finally:
            case.close()

    def test_a_base_policy_that_does_not_exist_is_the_bootstrap(self):
        case = sup.Case()
        try:
            head = make_policy([rec('dash', '1.0.1', 'age', '2026-12-20')])
            argv = ['--offline', '--today', TODAY, '--policy', case.put('head.json', head),
                    '--base-policy', 'none', '--lock', 'none', '--stamp', 'none']
            self.assertEqual(case.run(argv)[0], 0)
        finally:
            case.close()

    def test_the_offline_invocation_gate_py_makes_over_head_objects(self):
        # tools/dashboard/gate.py run_lock_review: one --policy, one --base-policy and the three file pairs, `none` for an absent file
        w = base_world()
        lock = w.lock_bytes()
        stamp = make_stamp(w, lock)
        case = sup.Case()
        try:
            argv = ['--offline', '--ci', '--today', TODAY, '--policy', case.put('h-policy.json', make_policy()),
                    '--base-policy', case.put('b-policy.json', make_policy()),
                    '--lock', case.put('h-lock.json', lock), '--base-lock', case.put('b-lock.json', lock),
                    '--stamp', case.put('h-stamp.json', stamp), '--base-stamp', case.put('b-stamp.json', stamp),
                    '--package-json', case.put('h-pkg.json', w.package_json()), '--base-package-json', case.put('b-pkg.json', w.package_json())]
            self.assertEqual(case.run(argv), (0, 'PASS lock_review offline\n'))
            # the first pull request with an app: every base file is none
            first = ['--offline', '--ci', '--today', TODAY, '--policy', case.put('h2-policy.json', make_policy()),
                     '--base-policy', 'none', '--lock', case.put('h2-lock.json', lock), '--base-lock', 'none',
                     '--stamp', case.put('h2-stamp.json', stamp), '--base-stamp', 'none',
                     '--package-json', case.put('h2-pkg.json', w.package_json()), '--base-package-json', 'none']
            self.assertEqual(case.run(first)[0], 0)
        finally:
            case.close()


class P23StampOnlyChange(unittest.TestCase):
    def setUp(self):
        self.w = base_world()
        self.w.add('dash', '1.0.1', published=FRESH)
        self.lock = self.w.lock_bytes()
        self.record = rec('dash', '1.0.1', 'age', '2026-12-20')
        self.policy = make_policy([self.record])
        self.base_stamp = make_stamp(self.w, self.lock, review='2026-11-30')

    def run_stamp_only(self, head_stamp, base_stamp='same'):
        case = sup.Case()
        try:
            base = self.base_stamp if base_stamp == 'same' else base_stamp
            argv = ['--offline', '--ci', '--today', TODAY, '--policy', case.put('policy.json', self.policy),
                    '--base-policy', case.put('base-policy.json', self.policy),
                    '--lock', case.put('lock.json', self.lock), '--base-lock', case.put('base-lock.json', self.lock),
                    '--stamp', case.put('stamp.json', head_stamp),
                    '--base-stamp', case.put('base-stamp.json', base) if base is not None else 'none',
                    '--package-json', case.put('pkg.json', self.w.package_json()),
                    '--base-package-json', case.put('base-pkg.json', self.w.package_json())]
            code, out = case.run(argv)
            return code, sup.ids_of_output(out), out
        finally:
            case.close()

    def test_a_refresh_of_dates_and_hashes_passes(self):
        refreshed = make_stamp(self.w, self.lock, review='2026-12-01', reviewer_sha256='9' * 64, policy_sha256='8' * 64)
        refreshed['osv_queried'] = '2026-12-01T09:00:00Z'
        code, ids, out = self.run_stamp_only(refreshed)
        self.assertEqual((code, ids), (0, set()), out)

    def test_an_unchanged_stamp_passes(self):
        self.assertEqual(self.run_stamp_only(self.base_stamp)[0], 0)

    @neg('S-STAMP-ONLY')
    def test_a_stamp_only_change_cannot_add_an_exception_and_an_exclude_value(self):
        # the head stamp copies a record of the (in-force) policy: S-STAMP-EXC and S-STAMP-EXCLUDE accept it, and a later run
        # would build --min-release-age-exclude=dash from it. Only this rule stops it.
        widened = make_stamp(self.w, self.lock, review='2026-12-01', exceptions=[self.record], exclude=['dash'])
        code, ids, out = self.run_stamp_only(widened)
        self.assertEqual((code, ids), (1, {'S-STAMP-ONLY'}), out)
        return ids

    @neg('S-STAMP-ONLY')
    def test_neither_exclude_values_nor_acknowledged_names_may_be_added(self):
        # fix round 3 (re-review 2 P2): the rule forbids ADDING; dropping is a narrowing (a lapsed record, the writer's empty list of
        # acknowledged names) and passes (`test_lock_review_round3` has the sequences)
        got = set()
        base_none = make_stamp(self.w, self.lock, review='2026-11-30', acknowledged_names=[],
                               inform_counts={'new_names': 0, 'changed_entries': 0, 'other': 0})
        base_rec = make_stamp(self.w, self.lock, review='2026-11-30', exceptions=[self.record], exclude=[])
        for head, base in (
                # acknowledged names added to a base stamp that holds none
                (make_stamp(self.w, self.lock, review='2026-12-01'), base_none),
                # an exclude value added although the base stamp holds the record without it
                (make_stamp(self.w, self.lock, review='2026-12-01', exceptions=[self.record], exclude=['dash']), base_rec)):
            code, ids, out = self.run_stamp_only(head, base_stamp=base)
            self.assertEqual(code, 1, out)
            self.assertIn('S-STAMP-ONLY', ids)
            got |= ids
        return got

    def test_dropping_exceptions_exclude_values_and_acknowledged_names_passes(self):
        base_with = make_stamp(self.w, self.lock, review='2026-11-30', exceptions=[self.record], exclude=['dash'])
        head = make_stamp(self.w, self.lock, review='2026-12-01', acknowledged_names=[],
                          inform_counts={'new_names': 0, 'changed_entries': 0, 'other': 0})
        code, ids, out = self.run_stamp_only(head, base_stamp=base_with)
        self.assertEqual((code, ids), (0, set()), out)

    def test_a_base_without_a_stamp_carries_nothing(self):
        widened = make_stamp(self.w, self.lock, review='2026-12-01', exceptions=[self.record], exclude=['dash'])
        code, ids, out = self.run_stamp_only(widened, base_stamp=None)
        self.assertIn('S-STAMP-ONLY', ids, out)
        self.assertEqual(self.run_stamp_only(make_stamp(self.w, self.lock, review='2026-12-01'), base_stamp=None)[0], 0)

    def test_a_pull_request_that_changes_the_lock_is_not_a_stamp_only_change(self):
        # it gets the online review (T_dep); the stamp-only rule does not apply to it
        other = copy.deepcopy(self.w)
        other.add('extra', '1.0.0')
        lock2 = other.lock_bytes()
        stamp2 = make_stamp(other, lock2, review='2026-12-01', base_names=['ms', 'debug', 'dash'], exceptions=[self.record], exclude=['dash'])
        case = sup.Case()
        try:
            argv = ['--offline', '--today', TODAY, '--policy', case.put('p.json', self.policy), '--lock', case.put('l.json', lock2),
                    '--base-lock', case.put('bl.json', self.lock), '--stamp', case.put('s.json', stamp2),
                    '--base-stamp', case.put('bs.json', self.base_stamp)]
            code, out = case.run(argv)
            self.assertNotIn('S-STAMP-ONLY', sup.ids_of_output(out), out)
        finally:
            case.close()


if __name__ == '__main__':
    unittest.main()
