"""lock_review.py: the readers and judges of malformed input that the main tests do not reach. The pure helpers (strict
JSON, semantic version keys, the P-256 arithmetic and the DER reader, CVSS and advisory classification, the registry
document normalisers, the SPDX evaluator) are called directly; the command line paths (usage errors, the R check, the
online phase and the stamp writer) go through lr.main over scratch files and the recording fake network."""
import json
import os
import pathlib
import stat
import sys
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import lock_review as lr  # noqa: E402
from tools.dashboard.tests import lock_review_support as sup  # noqa: E402
from tools.dashboard.tests.lock_review_support import TODAY, World, make_policy, make_stamp, rec  # noqa: E402
from tools.dashboard.tests.test_lock_review_l import Run, base_world, single  # noqa: E402


class StrictJson(unittest.TestCase):
    def test_a_document_over_the_limit_is_refused_before_it_is_decoded(self):
        with self.assertRaisesRegex(ValueError, 'over 3 bytes'):
            lr.strict_json(b'[1,2]', 3)
        self.assertEqual(lr.strict_json(b'[1]', 3), [1])
        with self.assertRaisesRegex(ValueError, 'over 3 bytes'):
            lr.strict_json(b'[11]', 3)                    # exactly one byte over the limit
        self.assertEqual(lr.strict_json(b'[1 ]', 4), [1])      # exactly at the limit

    def test_nesting_deeper_than_the_parser_allows_is_a_value_error_not_a_crash(self):
        data = b'[' * 200000 + b']' * 200000
        with self.assertRaisesRegex(ValueError, 'nesting too deep'):
            lr.strict_json(data, len(data))


class RegistryTime(unittest.TestCase):
    def test_a_time_of_the_right_shape_but_no_calendar_day_is_not_a_time(self):
        self.assertIsNone(lr.parse_registry_time('2026-13-45T00:00:00.000Z'))
        self.assertIsNone(lr.parse_registry_time('2026-02-30T00:00:00.000Z'))
        self.assertEqual(lr.parse_registry_time('2026-11-10T08:00:00.000Z').isoformat(), '2026-11-10T08:00:00+00:00')


class SemverKey(unittest.TestCase):
    def test_a_version_that_is_not_x_y_z_has_no_key(self):
        for bad in ('1.0', '01.0.0', 'v1.0.0', '', None, '1.0.0+build'):
            self.assertIsNone(lr.semver_key(bad), bad)

    def test_a_release_sorts_after_its_prereleases_and_numeric_identifiers_sort_numerically(self):
        order = ['1.0.0-alpha', '1.0.0-alpha.1', '1.0.0-alpha.beta', '1.0.0-beta', '1.0.0-beta.2', '1.0.0-beta.11', '1.0.0-rc.1', '1.0.0']
        keys = [lr.semver_key(v) for v in order]
        self.assertEqual(sorted(keys), keys)
        self.assertEqual(lr.semver_key('1.2.3-x.7'), ((1, 2, 3), (0, ((1, 0, 'x'), (0, 7, '')))))
        self.assertEqual(lr.semver_key('1.2.3'), ((1, 2, 3), (1,)))


class EllipticCurve(unittest.TestCase):
    def test_adding_a_point_to_nothing_gives_the_point_and_a_point_to_its_negation_gives_nothing(self):
        g = lr.P256_G
        self.assertEqual(lr._ec_add(g, None), g)
        self.assertEqual(lr._ec_add(None, g), g)
        self.assertIsNone(lr._ec_add(g, (g[0], lr.P256_P - g[1])))
        self.assertEqual(lr._ec_add(g, g), lr._ec_mul(2, g))

    def test_the_der_integer_reader_refuses_every_malformed_integer(self):
        self.assertEqual(lr._der_int(b'\x02\x01\x05', 0), (5, 3))
        self.assertEqual(lr._der_int(b'\x02\x02\x00\x80', 0), (128, 4))
        cases = {
            'past the end': (b'\x02', 0),
            'not an integer tag': (b'\x03\x01\x05', 0),
            'zero length': (b'\x02\x00', 0),
            'long form length': (b'\x02\x81\x01\x05', 0),
            'long form length with all its data': (b'\x02\x81' + b'\x01' * 129, 0),
            'length runs past the data': (b'\x02\x05\x01', 0),
            'negative': (b'\x02\x01\x80', 0),
            'padded with a needless zero': (b'\x02\x02\x00\x01', 0),
        }
        for label, (data, at) in cases.items():
            self.assertIsNone(lr._der_int(data, at), label)

    def test_the_signature_reader_refuses_every_malformed_signature(self):
        good = b'\x30\x06\x02\x01\x01\x02\x01\x02'
        self.assertEqual(lr.parse_der_signature(good), (1, 2))
        cases = {
            'first is not an integer': b'\x30\x06\x03\x01\x01\x02\x01\x02',
            'second is not an integer': b'\x30\x06\x02\x01\x01\x03\x01\x02',
            'second is cut off': b'\x30\x06\x02\x01\x01\x02\x05\x02',
            'trailing bytes inside the sequence': b'\x30\x08\x02\x01\x01\x02\x01\x02\xff\xff',
            'wrong outer length': b'\x30\x07\x02\x01\x01\x02\x01\x02',
            'not a sequence': b'\x31\x06\x02\x01\x01\x02\x01\x02',
            'too short': b'\x30\x04\x02\x01\x01',
            'empty': b'',
            'an empty sequence': b'\x30\x00',
        }
        for label, data in cases.items():
            self.assertIsNone(lr.parse_der_signature(data), label)

    def test_a_sum_that_is_the_point_at_infinity_never_verifies_and_never_raises(self):
        # u1*G + u2*Q is infinity when r = -z/d (mod n) for the key d: the test key makes such a signature
        message = b'a message for infinity'
        z = int.from_bytes(sup.hashlib.sha256(message).digest(), 'big')
        r = (-z * pow(sup.TEST_D, -1, lr.P256_N)) % lr.P256_N
        body = sup._der_int(r) + sup._der_int(1)
        forged = b'\x30' + bytes([len(body)]) + body
        self.assertEqual(lr.parse_der_signature(forged), (r, 1))
        self.assertIsNone(lr._ec_add(lr._ec_mul(z, lr.P256_G), lr._ec_mul(r, sup.TEST_POINT)))
        self.assertIs(lr.ecdsa_verify(sup.TEST_POINT, message, forged), False)

    def test_a_signature_with_r_or_s_outside_the_group_never_verifies(self):
        message = b'a message'
        sig = sup.sign(message)
        self.assertTrue(lr.ecdsa_verify(sup.TEST_POINT, message, sig))
        for r, s in ((0, 1), (1, 0), (lr.P256_N, 1), (1, lr.P256_N)):
            body = sup._der_int(r) + sup._der_int(s)
            forged = b'\x30' + bytes([len(body)]) + body
            self.assertIsNotNone(lr.parse_der_signature(forged), (r, s))
            self.assertFalse(lr.ecdsa_verify(sup.TEST_POINT, message, forged), (r, s))
        self.assertFalse(lr.ecdsa_verify(None, message, sig))
        self.assertFalse(lr.ecdsa_verify(sup.TEST_POINT, message, b'junk'))


class Cvss(unittest.TestCase):
    BASE = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'

    def test_a_vector_repeating_a_metric_or_leaving_one_empty_has_no_score(self):
        self.assertEqual(lr.cvss3_score(self.BASE), 9.8)
        self.assertIsNone(lr.cvss3_score(self.BASE + '/AV:L'))
        self.assertIsNone(lr.cvss3_score(self.BASE + '/UI:'))
        self.assertIsNone(lr.cvss3_score(self.BASE + '/:N'))
        self.assertIsNone(lr.cvss3_score(['not a string']))

    def test_the_advisory_judge_is_conservative_about_what_it_cannot_read(self):
        self.assertEqual(lr.classify_vuln('not a document'), 'block')
        self.assertEqual(lr.classify_vuln({'withdrawn': '2026-01-01T00:00:00Z'}), 'ignore')
        self.assertEqual(lr.classify_vuln({'database_specific': {'severity': 'UNKNOWN'}}), 'block')
        self.assertEqual(lr.classify_vuln({'database_specific': {'severity': 'moderate'}}), 'inform')
        self.assertEqual(lr.classify_vuln({'database_specific': {'severity': 'critical'}}), 'block')
        self.assertIsNone(lr._database_severity('UNKNOWN'))
        self.assertIsNone(lr._database_severity(5))

    def test_a_severity_list_with_entries_that_are_not_objects_scores_by_the_readable_ones(self):
        self.assertIsNone(lr._best_cvss(['x', 5, None]))
        self.assertEqual(lr._best_cvss(['x', {'score': self.BASE}, {'score': 'junk'}]), 9.8)
        low = 'CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N'
        self.assertEqual(lr.classify_vuln({'severity': ['x', {'score': low}]}), 'inform')
        self.assertEqual(lr.classify_vuln({'severity': ['x']}), 'block')


class RegistryKeys(unittest.TestCase):
    def key(self, **over):
        k = sup.key_record()
        k.update(over)
        return k

    def test_the_committed_form_of_a_key_is_accepted(self):
        self.assertIsNone(lr.registry_key_problem(self.key()))

    def test_a_keyid_or_key_that_is_not_a_string_of_the_form_is_refused(self):
        for over in ({'keyid': 5}, {'key': 5}, {'keyid': 'SHA256:short'}):
            self.assertEqual(lr.registry_key_problem(self.key(**over)), 'keyid or key is not a string of the expected form', over)

    def test_a_key_that_is_not_base64_is_refused(self):
        self.assertEqual(lr.registry_key_problem(self.key(key='not base64 !!')), 'key is not base64')

    def test_the_live_key_list_must_be_a_list_of_objects_with_a_keyid(self):
        policy = lr.load_policy(sup.dump(make_policy()), lr.parse_date(TODAY), lr.Report())
        self.assertTrue(policy.ok)
        self.assertTrue(lr.keys_match(policy, {'keys': [sup.key_record()]}))
        self.assertFalse(lr.keys_match(policy, {'keys': ['a string']}))
        self.assertFalse(lr.keys_match(policy, {'keys': [{'keyid': 5}]}))
        self.assertFalse(lr.keys_match(policy, {'keys': 'no'}))
        self.assertFalse(lr.keys_match(policy, []))


class StampShape(unittest.TestCase):
    def test_exceptions_that_are_not_a_list_are_a_shape_problem(self):
        w = base_world()
        good = make_stamp(w)
        self.assertIsNone(lr.stamp_shape_problem(good))
        bad = dict(good, exceptions={'a': 1})
        self.assertEqual(lr.stamp_shape_problem(bad), 'exceptions')

    def test_an_exception_a_stamp_records_is_not_judged_against_a_policy_that_failed_to_load(self):
        w = base_world()
        case = sup.Case()
        try:
            record = rec('dash', '1.0.1', 'age', '2026-12-20')
            argv = ['--offline', '--today', TODAY, '--policy', case.put('policy.json', b'{}'),
                    '--lock', case.put('lock.json', w.lock_bytes()),
                    '--stamp', case.put('stamp.json', make_stamp(w, exceptions=[record], exclude=['dash']))]
            code, out = case.run(argv)
        finally:
            case.close()
        ids = sup.ids_of_output(out)
        self.assertEqual(code, 1, out)
        self.assertIn('S-POLICY-FORMAT', ids)
        self.assertNotIn('S-STAMP-EXC', ids, out)


class RegistryNormalisers(unittest.TestCase):
    def test_lists_that_are_not_lists_of_strings_are_marked_invalid(self):
        self.assertIsNone(lr.norm_list(None))
        self.assertIsNone(lr.norm_list([]))
        self.assertEqual(lr.norm_list('x'), ['x'])
        self.assertEqual(lr.norm_list(['b', 'a']), ['a', 'b'])
        self.assertEqual(lr.norm_list(5), ('invalid', '5'))
        self.assertEqual(lr.norm_list(['a', 3]), ('invalid', "['a', 3]"))
        self.assertEqual(lr.norm_list({'a': 1}), ('invalid', "{'a': 1}"))

    def test_a_bin_path_that_is_not_a_string_is_kept_and_other_paths_are_normalised(self):
        self.assertEqual(lr.norm_bin_path(5), 5)
        self.assertEqual(lr.norm_bin_path('./bin//x'), 'bin/x')
        self.assertEqual(lr.norm_bin_path('../x'), 'x')
        self.assertEqual(lr.norm_bin_path('bin\\x'), 'bin/x')

    def test_a_bin_that_is_neither_a_string_nor_an_object_is_marked_invalid(self):
        self.assertIsNone(lr.norm_bin(None, 'p'))
        self.assertIsNone(lr.norm_bin('', 'p'))
        self.assertIsNone(lr.norm_bin({}, 'p'))
        self.assertEqual(lr.norm_bin('./cli.js', '@s/p'), {'p': 'cli.js'})
        self.assertEqual(lr.norm_bin({'a': './x'}, 'p'), {'a': 'x'})
        self.assertEqual(lr.norm_bin(5, 'p'), ('invalid', '5'))
        self.assertEqual(lr.norm_bin(['x'], 'p'), ('invalid', "['x']"))

    def test_a_licence_list_with_an_entry_that_has_no_licence_has_no_licence(self):
        self.assertEqual(lr.norm_license('MIT'), 'MIT')
        self.assertIsNone(lr.norm_license(''))
        self.assertEqual(lr.norm_license({'type': 'ISC'}), 'ISC')
        self.assertEqual(lr.norm_license(['MIT']), 'MIT')
        self.assertEqual(lr.norm_license(['MIT', {'type': 'ISC'}]), '(MIT OR ISC)')
        self.assertIsNone(lr.norm_license([]))
        self.assertIsNone(lr.norm_license(['MIT', None]))
        self.assertIsNone(lr.norm_license(['MIT', '']))
        self.assertIsNone(lr.norm_license(5))
        self.assertIsNone(lr.norm_license({'type': 5}))

    def test_the_registry_licence_falls_back_to_the_licenses_field(self):
        self.assertEqual(lr.registry_license({'licenses': [{'type': 'MIT'}]}), 'MIT')
        self.assertIsNone(lr.registry_license({'licenses': []}))
        self.assertEqual(lr.registry_license({'license': 'ISC', 'licenses': ['MIT']}), 'ISC')

    def test_a_version_document_that_is_not_an_object_is_refused(self):
        self.assertEqual(lr.vdoc_shape_problem('x'), 'a version document is not an object')
        self.assertEqual(lr.vdoc_shape_problem([]), 'a version document is not an object')
        self.assertEqual(lr.vdoc_shape_problem({'dist': 'x'}), 'dist is not an object')


class SpdxExpressions(unittest.TestCase):
    ALLOWED = {'MIT', 'ISC'}

    def test_expressions_that_are_not_made_of_identifiers_and_the_two_operators_are_refused(self):
        self.assertTrue(lr.spdx_allowed('MIT OR GPL-3.0', self.ALLOWED))
        self.assertTrue(lr.spdx_allowed('(MIT AND ISC) OR GPL-3.0', self.ALLOWED))
        self.assertFalse(lr.spdx_allowed('MIT AND GPL-3.0', self.ALLOWED))
        for bad in ('OR MIT', 'MIT OR', 'AND', ')', 'MIT AND OR ISC', 'MIT WITH Exception', 'WITH', '( MIT', '(MIT', 'MIT)', 'M$T', 'MIT ISC', '', 5):
            self.assertFalse(lr.spdx_allowed(bad, self.ALLOWED), bad)


class SandboxRoots(unittest.TestCase):
    def test_without_a_home_variable_only_the_account_home_names_a_root(self):
        with mock.patch.dict(os.environ, {'HOME': ''}):
            roots = lr.sandbox_roots()
        self.assertEqual(roots, [os.path.join(lr.account_home(), 'opencode-sandbox')])

    def test_a_home_variable_adds_its_own_root(self):
        with mock.patch.dict(os.environ, {'HOME': '/somewhere/else'}):
            roots = lr.sandbox_roots()
        self.assertIn('/somewhere/else/opencode-sandbox', roots)
        self.assertIn(os.path.join(lr.account_home(), 'opencode-sandbox'), roots)


class Files(unittest.TestCase):
    def setUp(self):
        self.case = sup.Case()
        self.addCleanup(self.case.close)

    def test_a_failed_write_leaves_no_file_behind_and_the_error_goes_on(self):
        path = str(self.case.dir / 'new.txt')
        with self.assertRaises(TypeError):
            lr.write_new_file(path, 'text, not bytes', 0o600)
        self.assertFalse(os.path.lexists(path))

    def test_a_failed_write_whose_cleanup_also_fails_still_raises_the_first_error(self):
        path = str(self.case.dir / 'new.txt')
        with mock.patch.object(lr.os, 'unlink', side_effect=OSError('gone')) as unlink:
            with self.assertRaises(TypeError):
                lr.write_new_file(path, 'text, not bytes', 0o600)
        unlink.assert_called_once_with(path)

    def test_a_new_file_is_written_with_the_mode_and_never_replaces_one(self):
        path = str(self.case.dir / 'new.txt')
        lr.write_new_file(path, b'data', 0o600)
        self.assertEqual(pathlib.Path(path).read_bytes(), b'data')
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        with self.assertRaises(FileExistsError):
            lr.write_new_file(path, b'other', 0o600)
        self.assertEqual(pathlib.Path(path).read_bytes(), b'data')

    def test_an_input_that_is_too_big_or_not_a_regular_file_is_refused(self):
        big = self.case.put('big.json', b'0123456789')
        with self.assertRaisesRegex(lr.CannotCheck, r'lock is not a regular file of at most 4 bytes'):
            lr.read_input(big, 4, 'lock')
        self.assertEqual(lr.read_input(big, 10, 'lock'), b'0123456789')
        fifo = str(self.case.dir / 'fifo')
        os.mkfifo(fifo)
        with self.assertRaisesRegex(lr.CannotCheck, r'lock is not a regular file'):
            lr.read_input(fifo, 4, 'lock')
        self.assertIsNone(lr.read_input('none', 4, 'lock'))


class UsageErrors(unittest.TestCase):
    def setUp(self):
        self.case = sup.Case()
        self.addCleanup(self.case.close)

    def run_main(self, argv, **kw):
        return self.case.run(argv, **kw)

    def policy_file(self):
        return self.case.put('policy.json', make_policy())

    def test_a_review_without_a_policy_is_a_usage_error(self):
        code, out = self.run_main(['--offline', '--today', TODAY])
        self.assertEqual(code, 2)
        self.assertIn('--policy is required', out)

    def test_a_before_that_is_not_midnight_utc_is_a_usage_error(self):
        code, out = self.run_main(['--offline', '--today', TODAY, '--policy', self.policy_file(), '--before', '2026-11-25T01:00:00Z'])
        self.assertEqual(code, 2)
        self.assertIn('--before must be YYYY-MM-DDT00:00:00Z', out)

    def test_the_inform_and_stamp_outputs_need_the_online_mode(self):
        for extra in (['--inform-out', str(self.case.dir / 'i.md')], ['--write-stamp', str(self.case.dir / 's.json')]):
            code, out = self.run_main(['--offline', '--today', TODAY, '--policy', self.policy_file()] + extra)
            self.assertEqual(code, 2, extra)
            self.assertIn('--inform-out and --write-stamp need --online', out)
            self.assertFalse(os.path.exists(extra[1]))

    def test_the_r_check_needs_its_three_inputs(self):
        lock = self.case.put('lock.json', World().lock_bytes())
        for argv in (['--r-check'], ['--r-check', '--lock', lock], ['--r-check', '--lock', lock, '--reresolved', lock],
                     ['--r-check', '--reresolved', lock, '--ls-status', '0']):
            code, out = self.run_main(argv)
            self.assertEqual(code, 2, argv)
            self.assertIn('--r-check needs --lock, --reresolved and --ls-status', out)

    def test_the_r_check_reports_an_unreadable_input_as_cannot_check(self):
        lock = self.case.put('lock.json', World().lock_bytes())
        code, out = self.run_main(['--r-check', '--lock', lock, '--reresolved', str(self.case.dir / 'missing.json'), '--ls-status', '0'])
        self.assertEqual(code, 2)
        self.assertIn('CANNOT-CHECK', out)
        self.assertIn('re-resolved lock', out)
        self.assertNotIn('PASS', out)

    def test_the_r_check_compares_the_lock_and_the_ls_status(self):
        data = World().lock_bytes()
        lock = self.case.put('lock.json', data)
        same = self.case.put('same.json', data)
        other = self.case.put('other.json', data + b' ')
        code, out = self.run_main(['--r-check', '--lock', lock, '--reresolved', same, '--ls-status', '0'])
        self.assertEqual((code, sup.ids_of_output(out)), (0, set()))
        code, out = self.run_main(['--r-check', '--lock', lock, '--reresolved', other, '--ls-status', '1'])
        self.assertEqual((code, sup.ids_of_output(out)), (1, {'R-RESOLVE', 'R-LS'}))

    def test_a_policy_that_names_no_file_cannot_be_checked(self):
        code, out = self.run_main(['--offline', '--today', TODAY, '--policy', 'none'])
        self.assertEqual(code, 2)
        self.assertIn('CANNOT-CHECK', out)
        self.assertIn('--policy must name a file', out)

    def test_an_unreadable_base_lock_does_not_stop_the_review_and_names_no_base_packages(self):
        w = base_world()
        argv = ['--offline', '--today', TODAY, '--policy', self.policy_file(), '--lock', self.case.put('lock.json', w.lock_bytes()),
                '--stamp', self.case.put('stamp.json', make_stamp(w)), '--base-lock', self.case.put('base.json', b'not json')]
        code, out = self.run_main(argv)
        self.assertEqual(code, 0, out)
        self.assertEqual(out.strip().splitlines()[-1], 'PASS lock_review offline')


def write_stamp_args(tmp, **over):
    args = {'--write-stamp': str(tmp / 'stamp.json'), '--now': TODAY + 'T10:00:00Z', '--npm-version': '11.20.0', '--node-version': '26.13.1'}
    args.update(over)
    return [x for pair in args.items() for x in pair]


class OnlinePhase(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(sup.tempfile.mkdtemp(prefix='lr-c3-'))
        self.addCleanup(sup.shutil.rmtree, str(self.tmp), True)

    def world(self):
        return single('dash', '1.0.0')

    def test_the_l_rules_do_not_run_when_the_policy_failed_and_the_run_cannot_pass(self):
        w, base = self.world()
        r = Run(w, base=base, policy={'schema': 1})
        self.assertEqual(r.code, 1, r.out)
        self.assertIn('S-POLICY-FORMAT', r.ids)
        self.assertIn('the S rules failed; the L rules were not run', r.out)
        self.assertEqual(r.net.calls, [])

    def test_the_l_rules_do_not_run_when_the_stamp_failed(self):
        w, base = self.world()
        r = Run(w, base=base, stamp={'schema': 1})
        self.assertEqual(r.code, 1, r.out)
        self.assertIn('S-STAMP-FORMAT', r.ids)
        self.assertIn('the S rules failed; the L rules were not run', r.out)
        self.assertEqual(r.net.calls, [])

    def test_a_base_package_json_that_is_not_an_object_leaves_every_entry_to_be_judged(self):
        w, base = self.world()
        for base_pkg in (b'[1, 2]', b'{', None):
            r = Run(w, base=base, base_package_json=base_pkg if base_pkg is not None else b'')
            self.assertEqual((r.code, r.ids), (0, set()), (base_pkg, r.out))
            self.assertIn('dash', r.packument_calls(), base_pkg)

    def test_a_base_package_json_named_none_is_nothing_direct_and_nothing_allowed(self):
        w, base = self.world()
        case = sup.Case()
        try:
            stamp = make_stamp(w, base_names=lr.analyse_lock(base.lock_bytes(), lr.Report()).names)
            argv = ['--online', '--today', TODAY, '--policy', case.put('p.json', make_policy()), '--lock', case.put('l.json', w.lock_bytes()),
                    '--stamp', case.put('s.json', stamp), '--package-json', case.put('pkg.json', w.package_json()),
                    '--base-lock', case.put('bl.json', base.lock_bytes()), '--base-package-json', 'none']
            net = w.net()
            code, out = case.run(argv, net=net)
        finally:
            case.close()
        self.assertEqual(code, 0, out)
        self.assertEqual(sorted(c[1] for c in net.calls if c[0] == 'packument'), ['dash', 'debug', 'ms'])

    def test_a_base_stamp_that_does_not_parse_carries_nothing(self):
        w, base = self.world()
        r = Run(w, base=base, base_stamp=b'{"schema": 1}')
        self.assertEqual((r.code, r.ids), (0, set()), r.out)
        self.assertIn('dash', r.packument_calls())

    def test_the_stamp_writer_refuses_what_its_own_loader_would_refuse(self):
        w, base = self.world()
        path = self.tmp / 'stamp.json'
        r = Run(w, base=base, no_stamp=True, extra=write_stamp_args(self.tmp, **{'--npm-version': 'eleven'}))
        self.assertEqual(r.code, 2, r.out)
        self.assertIn('CANNOT-CHECK', r.out)
        self.assertIn('S-STAMP-FORMAT', r.out)
        self.assertFalse(path.exists())

    def test_the_stamp_writer_reports_a_destination_it_cannot_create(self):
        w, base = self.world()
        target = self.tmp / 'no-such-directory' / 'stamp.json'
        r = Run(w, base=base, no_stamp=True, extra=write_stamp_args(self.tmp, **{'--write-stamp': str(target)}))
        self.assertEqual(r.code, 2, r.out)
        self.assertIn('cannot write the stamp: No such file or directory', r.out)
        self.assertFalse(target.exists())


class LapsingRecords(unittest.TestCase):
    def test_a_used_age_record_for_a_version_with_no_publish_time_is_left_to_the_time_rule(self):
        key = ('dash', '1.0.1', 'age')
        ctx = types.SimpleNamespace(used_at={key: {'node_modules/dash'}}, used={key: rec('dash', '1.0.1', 'age', '2026-12-05')},
                                    packs={'dash': {'time': {}}})
        self.assertEqual(lr.lapsing_age_records(ctx, {'node_modules/dash'}), [])

    def test_a_used_age_record_that_expires_before_the_package_leaves_the_cooldown_is_named(self):
        key = ('dash', '1.0.1', 'age')
        ctx = types.SimpleNamespace(used_at={key: {'node_modules/dash'}}, used={key: rec('dash', '1.0.1', 'age', '2026-12-03')},
                                    packs={'dash': {'time': {'1.0.1': '2026-11-28T10:00:00.000Z'}}})
        lines = lr.lapsing_age_records(ctx, {'node_modules/dash'})
        self.assertEqual(len(lines), 1)
        self.assertIn('dash@1.0.1 published 2026-11-28T10:00:00.000Z, record expires 2026-12-03, needs to run to 2026-12-05', lines[0])
        self.assertEqual(lr.lapsing_age_records(ctx, {'node_modules/other'}), [])


if __name__ == '__main__':
    unittest.main()
