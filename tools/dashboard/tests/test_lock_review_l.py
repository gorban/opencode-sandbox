"""L rules of lock_review.py (registry and OSV data, delta judging, exceptions), the CI output filter, INFORM output
and the stamp writer. The network is always a fake that records every call."""
import shutil
import copy
import hashlib
import json
import os
import pathlib
import stat
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import lock_review as lr  # noqa: E402
from tools.dashboard.tests import lock_review_support as sup  # noqa: E402
from tools.dashboard.tests.lock_review_support import TODAY, World, dump, make_policy, make_stamp, neg, rec  # noqa: E402

FRESH = '2026-11-28T00:00:00.000Z'          # after BEFORE (2026-11-25T00:00:00Z) for review day 2026-12-02
BEFORE = '2026-11-25T00:00:00.000Z'


def base_world():
    w = World()
    w.add('ms', '2.1.3', direct=True)
    w.add('debug', '4.3.4', direct=True)
    return w


def head_world(base=None):
    """The base world plus one new entry, `dash`."""
    w = copy.deepcopy(base) if base is not None else base_world()
    return w


class Run:
    """One online run over a world, with its fake network."""

    def __init__(self, world, base=None, policy=None, base_policy='same', exceptions=(), exclude=(), net=None, extra=(),
                 env=None, review=sup.REVIEW, package_json=None, stamp=None, ci=False, explain=False, keys=None, no_stamp=False,
                 base_package_json=None, base_stamp=None):
        self.case = sup.Case()
        case = self.case
        lock = world.lock_bytes()
        base_names = lr.analyse_lock(base.lock_bytes(), lr.Report()).names if base is not None else ()
        stamp = stamp if stamp is not None else make_stamp(world, lock, base_names=base_names, exceptions=exceptions,
                                                           exclude=exclude, review=review)
        policy = policy if policy is not None else make_policy()
        argv = ['--online', '--today', TODAY, '--policy', case.put('policy.json', policy),
                '--lock', case.put('lock.json', lock), '--stamp', 'none' if no_stamp else case.put('stamp.json', stamp),
                '--package-json', case.put('package.json', package_json if package_json is not None else world.package_json())]
        if base is not None:
            argv += ['--base-lock', case.put('base-lock.json', base.lock_bytes()),
                     '--base-package-json', case.put('base-pkg.json', base_package_json if base_package_json is not None else base.package_json())]
            if base_stamp is not None:
                argv += ['--base-stamp', case.put('base-stamp.json', base_stamp)]
        if base_policy != 'same' and base_policy is not None:
            argv += ['--base-policy', case.put('base-policy.json', base_policy)]
        if ci:
            argv.append('--ci')
        if explain:
            argv.append('--explain')
        self.net = net if net is not None else world.net(**({'keys': keys} if keys is not None else {}))
        self.code, self.out = case.run(argv + list(extra), net=self.net, env=env)
        self.ids = sup.ids_of_output(self.out)
        self.case.close()

    def packument_calls(self):
        return sorted(c[1] for c in self.net.calls if c[0] == 'packument')


def single(name='dash', version='1.0.0', **kw):
    w = base_world()
    base = copy.deepcopy(w)
    w.add(name, version, **kw)
    return w, base


class HappyPath(unittest.TestCase):
    def test_a_consistent_lock_passes_and_only_the_registry_and_osv_were_asked(self):
        w = base_world()
        r = Run(w)
        self.assertEqual((r.code, r.out.strip().splitlines()[-1]), (0, 'PASS lock_review online'), r.out)
        self.assertEqual(r.packument_calls(), ['debug', 'ms'])
        self.assertEqual([c[0] for c in r.net.calls if c[0] != 'packument'], ['keys', 'osv_batch'])

    def test_the_real_registry_signature_of_ms_2_1_3_verifies_with_the_committed_keys(self):
        # a real packument slice recorded from registry.npmjs.org (public data, trimmed): the committed policy keys verify it
        fx = json.loads((ROOT / 'tools/dashboard/fixtures/lock_review/registry-ms-2.1.3.json').read_text())
        w = World()
        w.entries['node_modules/ms'] = sup.lock_entry('ms', '2.1.3')
        w.direct['ms'] = '2.1.3'
        w.entries['node_modules/ms']['integrity'] = fx['dist']['integrity']
        w.packuments['ms'] = {'name': 'ms', 'versions': {'2.1.3': fx}, 'time': {'2.1.3': '2020-12-08T13:35:23.000Z'}}
        real = json.loads(sup.REAL_POLICY.read_text())
        net = w.net(keys={'keys': real['registry_keys']})
        r = Run(w, policy=real, net=net)
        self.assertEqual((r.code, r.out), (0, 'PASS lock_review online\n'), r.out)
        # the registry's integrity changed under the signature: the integrity comparison fails
        fx2 = copy.deepcopy(fx)
        fx2['dist']['integrity'] = sup.integrity_of('ms', 'tampered')
        w.packuments['ms']['versions']['2.1.3'] = fx2
        r = Run(w, policy=real, net=w.net(keys={'keys': real['registry_keys']}))
        self.assertEqual((r.code, r.ids), (1, {'L-INTEGRITY'}))
        # lock and registry agree on a different integrity, but the real signature covers the old one: the signature fails
        w.entries['node_modules/ms']['integrity'] = fx2['dist']['integrity']
        r = Run(w, policy=real, net=w.net(keys={'keys': real['registry_keys']}))
        self.assertEqual((r.code, r.ids), (1, {'L-SIGNATURE'}))

    def test_the_outage_is_exit_two_and_never_a_pass(self):
        w = base_world()
        r = Run(w, net=w.net(unreachable=True))
        self.assertEqual(r.code, 2, r.out)
        self.assertIn('CANNOT-CHECK', r.out)
        self.assertNotIn('PASS', r.out)

    def test_osv_alone_being_unreachable_is_exit_two(self):
        w = base_world()
        net = w.net()
        original = net.osv_batch

        def down(queries):
            net.calls.append(('osv_batch', 0))
            raise lr.Unreachable('osv down')
        net.osv_batch = down
        r = Run(w, net=net)
        self.assertEqual(r.code, 2, r.out)

    def test_a_malformed_osv_reply_is_exit_two(self):
        w = base_world()
        net = w.net()
        net.osv_batch = lambda q: {'results': []}
        self.assertEqual(Run(w, net=net).code, 2)

    def test_package_json_is_required_for_the_install_script_rule(self):
        w = base_world()
        case = sup.Case()
        try:
            lock = w.lock_bytes()
            argv = ['--online', '--today', TODAY, '--policy', case.put('p.json', make_policy()), '--lock', case.put('l.json', lock),
                    '--stamp', case.put('s.json', make_stamp(w, lock))]
            code, out = case.run(argv, net=w.net())
            self.assertEqual(code, 1, out)
            self.assertIn('L-INPUT', sup.ids_of_output(out))
        finally:
            case.close()

    @neg('L-INPUT')
    def test_package_json_must_be_an_object(self):
        w = base_world()
        r = Run(w, package_json=b'[]')
        self.assertEqual(r.code, 1)
        return r.ids


class RegistryComparison(unittest.TestCase):
    @neg('L-REGISTRY')
    def test_a_version_or_package_the_registry_does_not_have(self):
        w, base = single()
        del w.packuments['dash']['versions']['1.0.0']
        r1 = Run(w, base=base)
        w2, base2 = single()
        del w2.packuments['dash']
        r2 = Run(w2, base=base2)
        self.assertEqual((r1.code, r2.code), (1, 1))
        return r1.ids | r2.ids

    @neg('L-INTEGRITY')
    def test_integrity_must_equal_the_registry(self):
        w, base = single(reg={'dist': {'tarball': lr.canonical_resolved('dash', '1.0.0'), 'integrity': sup.integrity_of('dash', 'x'),
                                       'signatures': []}})
        r = Run(w, base=base)
        self.assertEqual(r.code, 1)
        return r.ids

    @neg('L-RESOLVED')
    def test_resolved_must_equal_the_registry_tarball(self):
        w, base = single()
        w.packuments['dash']['versions']['1.0.0']['dist']['tarball'] = 'https://registry.npmjs.org/dash/-/dash-1.0.0-other.tgz'
        r = Run(w, base=base)
        self.assertEqual(r.code, 1)
        return r.ids

    @neg('L-BUNDLE')
    def test_a_manifest_declaring_bundle_dependencies(self):
        got = set()
        for field in ('bundleDependencies', 'bundledDependencies'):
            w, base = single(reg={field: ['x']})
            r = Run(w, base=base)
            self.assertEqual(r.code, 1, field)
            got |= r.ids
        w, base = single(reg={'bundleDependencies': []})            # declares nothing
        self.assertEqual(Run(w, base=base).code, 0)
        return got

    @neg('L-SCRIPTS')
    def test_hidden_and_invented_install_scripts(self):
        # hidden: the registry manifest has a postinstall, the lock says nothing
        w, base = single(reg={'scripts': {'postinstall': 'node x.js'}})
        r1 = Run(w, base=base)
        # invented: the lock claims one the registry does not have
        w2, base2 = single(lock={'hasInstallScript': True})
        r2 = Run(w2, base=base2)
        self.assertEqual((r1.code, r2.code), (1, 1))
        self.assertIn('L-SCRIPTS', r1.ids)
        self.assertIn('L-SCRIPTS', r2.ids)
        # gypfile counts as an install script; so does an explicit registry flag
        for reg in ({'gypfile': True}, {'hasInstallScript': True}, {'scripts': {'preinstall': 'x'}}, {'scripts': {'install': 'x'}}):
            w3, base3 = single(reg=reg)
            self.assertIn('L-SCRIPTS', Run(w3, base=base3).ids, reg)
        return r1.ids | r2.ids

    @neg('L-ALLOWSCRIPTS')
    def test_script_bearing_packages_must_be_recorded_false(self):
        got = set()
        for allow, ok in (({}, False), ({'dash': True}, False), ({'dash': 'false'}, False), ({'dash': False}, True),
                          ({'dash@1.0.0': False}, True), ({'other': False}, False)):
            w, base = single(lock={'hasInstallScript': True}, reg={'scripts': {'install': 'x'}})
            w.allow_scripts = allow
            r = Run(w, base=base)
            self.assertEqual(r.code, 0 if ok else 1, (allow, r.out))
            if not ok:
                self.assertIn('L-ALLOWSCRIPTS', r.ids)
                got |= r.ids
        return got

    @neg('L-PLATFORM')
    def test_the_os_bypass_and_other_differences_block(self):
        got = set()
        # the A.4 canary: os widened on a platform package (the registry says win32, the lock claims linux)
        w, base = single('@esbuild/win32-x64', '0.28.2', lock={'os': ['linux'], 'cpu': ['x64']}, reg={'os': ['win32'], 'cpu': ['x64']})
        r = Run(w, base=base)
        self.assertEqual(r.code, 1, r.out)
        got |= r.ids
        cases = [
            ({}, {'os': ['linux']}),                                    # the lock's os key deleted while the registry declares one
            ({}, {'libc': ['glibc']}), ({}, {'cpu': ['x64']}),
            ({'os': ['linux']}, {}),                                    # the lock invents one
            ({'bin': {'x': 'a.js'}}, {'bin': {'x': 'b.js'}}), ({}, {'bin': 'cli.js'}),
            ({'engines': {'node': '>=1'}}, {'engines': {'node': '>=2'}}), ({}, {'engines': {'node': '>=2'}}),
            ({'license': 'ISC'}, {}), ({'optionalDependencies': {'a': '1.0.0'}}, {}),
            ({'deprecated': 'x'}, {}), ({}, {'deprecated': 'y'}),
        ]
        for lock, reg in cases:
            w, base = single(lock=lock, reg=reg)
            r = Run(w, base=base)
            self.assertEqual(r.code, 1, (lock, reg, r.out))
            self.assertIn('L-PLATFORM', r.ids, (lock, reg))
        return got

    def test_bin_paths_are_compared_the_way_npm_writes_them(self):
        # measured on real data: the registry says ./bin/x, the lock says bin/x
        for lock_bin, reg_bin, ok in (({'dash': 'bin/x'}, {'dash': './bin/x'}, True), ({'dash': 'bin/x'}, './bin/x', True),
                                      ({'dash': 'bin/x'}, 'bin//x', True), ({'dash': 'x'}, '../x', True),
                                      ({'dash': 'bin/x'}, {'dash': 'bin\\x'}, True), ({'dash': 'bin/x'}, {'dash': './bin/y'}, False),
                                      ({'dash': 'bin/x'}, {'other': 'bin/x'}, False), ({'dash': 'bin/x'}, {'dash': '/bin/x'}, True)):
            w, base = single(lock={'bin': lock_bin}, reg={'bin': reg_bin})
            r = Run(w, base=base)
            self.assertEqual(r.code, 0 if ok else 1, (lock_bin, reg_bin, r.out))

    def test_equivalent_shapes_do_not_differ(self):
        w, base = single(lock={'os': ['linux'], 'bin': {'dash': 'cli.js'}}, reg={'os': 'linux', 'bin': 'cli.js'})
        self.assertEqual(Run(w, base=base).code, 0)
        w, base = single(lock={}, reg={'os': [], 'engines': {}})
        self.assertEqual(Run(w, base=base).code, 0)


class Signatures(unittest.TestCase):
    @neg('L-SIGNATURE')
    def test_missing_unknown_expired_and_bad_signatures(self):
        got = set()
        w, base = single(signed=False)
        r = Run(w, base=base)
        self.assertEqual(r.code, 1)
        got |= r.ids
        # one-signature tamper: a valid signature over another message
        w, base = single()
        sig = w.packuments['dash']['versions']['1.0.0']['dist']['signatures'][0]
        sig['sig'] = lr.base64.b64encode(sup.sign(b'dash@1.0.0:something-else')).decode()
        self.assertIn('L-SIGNATURE', Run(w, base=base).ids)
        # signed by another key under the committed key's id
        w, base = single(sign_with=sup.OTHER_D)
        self.assertIn('L-SIGNATURE', Run(w, base=base).ids)
        # unknown keyid blocks
        w, base = single(keyid=sup.OTHER_KEYID, sign_with=sup.OTHER_D)
        self.assertIn('L-SIGNATURE', Run(w, base=base).ids)
        # EVERY signature must verify: a good one beside a bad one
        w, base = single()
        good = w.packuments['dash']['versions']['1.0.0']['dist']['signatures'][0]
        w.packuments['dash']['versions']['1.0.0']['dist']['signatures'].append(
            {'keyid': sup.TEST_KEYID, 'sig': lr.base64.b64encode(b'\x30\x06\x02\x01\x01\x02\x01\x01').decode()})
        self.assertIn('L-SIGNATURE', Run(w, base=base).ids)
        # garbage and non-base64
        for junk in ('', '!!!', 'AA=='):
            w, base = single()
            w.packuments['dash']['versions']['1.0.0']['dist']['signatures'][0]['sig'] = junk
            self.assertIn('L-SIGNATURE', Run(w, base=base).ids, junk)
        # a signature that is not a string, or a list that is not a list: the reply is not the shape (exit 2, see ReplyShapes)
        for bad in (None, 5, ['x']):
            w, base = single()
            w.packuments['dash']['versions']['1.0.0']['dist']['signatures'][0]['sig'] = bad
            self.assertEqual(Run(w, base=base).code, 2, bad)
        w, base = single()
        w.packuments['dash']['versions']['1.0.0']['dist']['signatures'] = 'x'
        self.assertEqual(Run(w, base=base).code, 2)
        return got

    def test_a_key_that_expired_before_publication_does_not_vouch_for_it(self):
        policy = make_policy(keys=[sup.key_record(expires='2026-11-01T00:00:00.000Z')])
        w, base = single(published='2026-11-10T00:00:00.000Z')
        net = w.net(keys={'keys': policy['registry_keys']})
        r = Run(w, base=base, policy=policy, net=net)
        self.assertIn('L-SIGNATURE', r.ids, r.out)
        # published before the key expired: valid
        w, base = single(published='2026-10-10T00:00:00.000Z')
        net = w.net(keys={'keys': policy['registry_keys']})
        self.assertEqual(Run(w, base=base, policy=policy, net=net).code, 0)

    @neg('S-POLICY-KEYS')
    def test_a_changed_registry_key_list_stops_for_a_human(self):
        w, base = single()
        got = set()
        # a key added, a key removed, the material or the expiry changed: exit 2 with a STOP line, never a pass
        extra = sup.key_record(sup.OTHER_KEYID, sup.OTHER_DER)
        for live in ({'keys': [sup.key_record(), extra]}, {'keys': []}, {'keys': [sup.key_record(expires='2030-01-01T00:00:00.000Z')]},
                     {'keys': [dict(sup.key_record(), key=sup.key_record(sup.OTHER_KEYID, sup.OTHER_DER)['key'])]}, {}, None):
            r = Run(w, base=base, net=w.net(keys=live) if live is not None else _null_keys_net(w))
            self.assertEqual(r.code, 2, (live, r.out))
            self.assertIn('CANNOT-CHECK STOP', r.out)
        # the policy with a malformed key is also a BLOCK of its own
        bad = make_policy(keys=[dict(sup.key_record(), keyid=sup.OTHER_KEYID)])
        case = sup.Case()                      # one scratch directory, removed on every path (two unclosed `lr-test-*` directories were left here)
        try:
            code, out = case.run(['--offline', '--today', TODAY, '--policy', case.put('p.json', bad)])
        finally:
            case.close()
        self.assertEqual(code, 1)
        return sup.ids_of_output(out)


def _null_keys_net(w):
    net = w.net()
    net.keys = lambda: (net.calls.append(('keys',)), None)[1]
    return net


class AgeAndLicence(unittest.TestCase):
    @neg('L-AGE')
    def test_published_after_before_blocks_and_the_boundary_is_inclusive(self):
        w, base = single(published=FRESH)
        r = Run(w, base=base)
        self.assertEqual(r.code, 1)
        w2, base2 = single(published=BEFORE)                               # exactly at before: allowed
        self.assertEqual(Run(w2, base=base2).code, 0)
        w3, base3 = single(published='2026-11-25T00:00:00.001Z')
        self.assertIn('L-AGE', Run(w3, base=base3).ids)
        return r.ids

    @neg('L-TIME')
    def test_a_missing_or_unusable_publish_time(self):
        got = set()
        for value in (None, '', 'yesterday', '2026-11-01', '2026-11-01 10:00:00'):
            w, base = single()
            if value is None:
                del w.packuments['dash']['time']['1.0.0']
            else:
                w.packuments['dash']['time']['1.0.0'] = value
            r = Run(w, base=base)
            self.assertEqual(r.code, 1, value)
            got |= r.ids
        return got

    @neg('L-PRERELEASE')
    def test_prerelease_versions(self):
        w, base = single(version='1.0.0-beta.2')
        r = Run(w, base=base)
        self.assertEqual(r.code, 1)
        return r.ids

    def test_a_prerelease_is_cleared_only_by_an_age_exception_for_that_exact_version(self):
        # real locks of the svelte stack carry prerelease-only packages (@polka/url 1.0.0-next.*, @emnapi/* 2.0.0-beta.*)
        record = rec('dash', '1.0.0-beta.2', 'age', '2026-12-20')
        policy = make_policy([record])
        w, base = single(version='1.0.0-beta.2')
        self.assertEqual(Run(w, base=base, policy=policy, base_policy=policy, exceptions=[record]).code, 0)
        for other in (rec('dash', '1.0.0-beta.3', 'age', '2026-12-20'), rec('dash', '1.0.0-beta.2', 'licence', '2026-12-20')):
            p = make_policy([other])
            r = Run(w, base=base, policy=p, base_policy=p, exceptions=[other])
            self.assertIn('L-PRERELEASE', r.ids, other)
        # a missing publish time is not an age question: the same record does not clear it
        w2, base2 = single(version='1.0.0-beta.2')
        del w2.packuments['dash']['time']['1.0.0-beta.2']
        r = Run(w2, base=base2, policy=policy, base_policy=policy, exceptions=[record])
        self.assertIn('L-TIME', r.ids)

    @neg('L-LICENCE')
    def test_licence_must_be_on_the_allowlist_with_spdx_evaluated(self):
        got = set()
        for lic, ok in (('GPL-3.0-only', False), ('MIT', True), ('(MIT OR GPL-3.0-only)', True), ('MIT AND GPL-3.0-only', False),
                        ('(MIT AND ISC) OR GPL-2.0', True), ('SEE LICENSE IN LICENSE', False), ('MIT WITH Foo', False),
                        ('Apache-2.0+', False), ('', False), ('MIT OR', False), ('(MIT', False), ('MIT ISC', False),
                        ('BSD-3-Clause OR (ISC AND MIT)', True), ('Unlicense', False)):
            w, base = single(lock={'license': lic} if lic else {}, reg={'license': lic} if lic else {})
            w.packuments['dash']['versions']['1.0.0'].pop('license', None) if not lic else None
            r = Run(w, base=base)
            self.assertEqual(r.code, 0 if ok else 1, (lic, r.out))
            if not ok:
                self.assertIn('L-LICENCE', r.ids, lic)
                got |= r.ids
        return got

    def test_legacy_licence_shapes_are_normalised(self):
        w, base = single(lock={'license': 'MIT'}, reg={'license': {'type': 'MIT', 'url': 'x'}})
        self.assertEqual(Run(w, base=base).code, 0)
        w, base = single(lock={'license': 'MIT'})
        w.packuments['dash']['versions']['1.0.0'].pop('license')
        w.packuments['dash']['versions']['1.0.0']['licenses'] = [{'type': 'MIT'}]
        self.assertEqual(Run(w, base=base).code, 0)


class Advisories(unittest.TestCase):
    def run_with(self, ids_, vulns):
        w, base = single()
        w.osv[('dash', '1.0.0')] = ids_
        w.vulns.update(vulns)
        return Run(w, base=base)

    @neg('L-ADVISORY')
    def test_malware_cwe_506_and_high_severity_all_print_the_one_advisory_id(self):
        got = set()
        cases = {
            'mal id': (['MAL-2026-1'], {}),
            'mal alias': (['GHSA-aaaa-bbbb-cccc'], {'GHSA-aaaa-bbbb-cccc': {'id': 'GHSA-aaaa-bbbb-cccc', 'aliases': ['MAL-2026-2'],
                                                    'database_specific': {'severity': 'LOW'}}}),
            'cwe-506 moderate': (['GHSA-1'], {'GHSA-1': {'id': 'GHSA-1', 'database_specific': {'severity': 'MODERATE', 'cwe_ids': ['CWE-506']}}}),
            'high': (['GHSA-2'], {'GHSA-2': {'id': 'GHSA-2', 'database_specific': {'severity': 'HIGH'}}}),
            'critical': (['GHSA-3'], {'GHSA-3': {'id': 'GHSA-3', 'database_specific': {'severity': 'critical'}}}),
            'cvss 9.8': (['X-1'], {'X-1': {'id': 'X-1', 'severity': [{'type': 'CVSS_V3', 'score': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'}]}}),
            'cvss 7.5': (['X-2'], {'X-2': {'id': 'X-2', 'severity': [{'type': 'CVSS_V3', 'score': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'}]}}),
            'unreadable severity': (['X-3'], {'X-3': {'id': 'X-3'}}),
            'only a v4 vector': (['X-4'], {'X-4': {'id': 'X-4', 'severity': [{'type': 'CVSS_V4', 'score': 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'}]}}),
        }
        for label, (ids_, vulns) in cases.items():
            r = self.run_with(ids_, vulns)
            self.assertEqual(r.code, 1, label)
            self.assertEqual(r.ids, {'L-ADVISORY'}, label)
            got |= r.ids
        return got

    def test_moderate_low_and_withdrawn_advisories_do_not_block(self):
        cases = {
            'moderate': {'id': 'G-1', 'database_specific': {'severity': 'MODERATE'}},
            'low': {'id': 'G-1', 'database_specific': {'severity': 'LOW'}},
            'cvss 5.3': {'id': 'G-1', 'severity': [{'type': 'CVSS_V3', 'score': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N'}]},
            'withdrawn high': {'id': 'G-1', 'withdrawn': '2026-11-01T00:00:00Z', 'database_specific': {'severity': 'HIGH'}},
        }
        for label, doc in cases.items():
            r = self.run_with(['G-1'], {'G-1': doc})
            self.assertEqual(r.code, 0, (label, r.out))

    def test_paginated_osv_results_are_followed(self):
        w, base = single()
        net = w.net(osv_pages={(('dash', '1.0.0'), 'tok'): ['MAL-2026-9']})
        r = Run(w, base=base, net=net)
        self.assertEqual((r.code, r.ids), (1, {'L-ADVISORY'}), r.out)
        self.assertGreaterEqual(sum(1 for c in net.calls if c[0] == 'osv_batch'), 2)

    def test_osv_is_asked_about_the_delta_only(self):
        w, base = single()
        net = w.net()
        Run(w, base=base, net=net)
        self.assertEqual([c for c in net.calls if c[0] == 'osv_batch'], [('osv_batch', 1)])

    def test_cvss3_known_scores(self):
        self.assertEqual(lr.cvss3_score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 9.8)
        self.assertEqual(lr.cvss3_score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'), 10.0)
        self.assertEqual(lr.cvss3_score('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'), 6.1)
        self.assertEqual(lr.cvss3_score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'), 7.5)
        self.assertEqual(lr.cvss3_score('CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H'), 7.8)
        self.assertEqual(lr.cvss3_score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N'), 0.0)
        for bad in (None, '', 'CVSS:2.0/AV:N', 'CVSS:3.1/AV:N/AC:L', 'CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 5):
            self.assertIsNone(lr.cvss3_score(bad))


class Provenance(unittest.TestCase):
    def two_versions(self, old_prov, new_prov, old_user='alice', new_user='alice', native=False):
        w = base_world()
        w.add('dash', '1.0.0', reg={'dist_extra': 1}, lock={})
        old_doc = w.packuments['dash']['versions']['1.0.0']
        old_doc['_npmUser'] = {'name': old_user}
        if old_prov:
            old_doc['dist']['attestations'] = {'provenance': {'predicateType': 'x'}}
        base = copy.deepcopy(w)
        # replace 1.0.0 by 1.0.1 in the head lock (a bump), keep 1.0.0 in the registry
        del w.entries['node_modules/dash']
        extra = {'os': ['linux'], 'cpu': ['x64']} if native else {}
        w.add('dash', '1.0.1', lock=extra, reg=dict(extra, _npmUser={'name': new_user}))
        if new_prov:
            w.packuments['dash']['versions']['1.0.1']['dist']['attestations'] = {'provenance': {'predicateType': 'x'}}
        return w, base

    @neg('L-PROVENANCE')
    def test_provenance_lost_against_the_previous_reviewed_version(self):
        w, base = self.two_versions(old_prov=True, new_prov=False)
        r = Run(w, base=base)
        self.assertEqual(r.code, 1, r.out)
        w2, base2 = self.two_versions(old_prov=False, new_prov=False)
        self.assertEqual(Run(w2, base=base2).code, 0)
        w3, base3 = self.two_versions(old_prov=True, new_prov=True)
        self.assertEqual(Run(w3, base=base3).code, 0)
        return r.ids

    @neg('L-PUBLISHER')
    def test_a_publisher_change_on_a_native_package_without_provenance_blocks(self):
        w, base = self.two_versions(False, False, new_user='mallory', native=True)
        r = Run(w, base=base)
        self.assertEqual(r.code, 1, r.out)
        # the same change with provenance, or on a non-native package, only informs
        w2, base2 = self.two_versions(False, True, new_user='mallory', native=True)
        self.assertEqual(Run(w2, base=base2).code, 0)
        w3, base3 = self.two_versions(False, False, new_user='mallory', native=False)
        self.assertEqual(Run(w3, base=base3).code, 0)
        return r.ids


class Deprecation(unittest.TestCase):
    MESSAGE = 'old'

    def deprecated(self, direct, **kw):
        w = base_world()
        base = copy.deepcopy(w)
        w.add('dash', '1.0.0', direct=direct, lock={'deprecated': self.MESSAGE}, reg={'deprecated': self.MESSAGE})
        return w, base

    @neg('L-DEPRECATED')
    def test_a_deprecated_direct_dependency_blocks_and_a_transitive_one_informs(self):
        w, base = self.deprecated(direct=True)
        r = Run(w, base=base)
        self.assertEqual(r.code, 1)
        w2, base2 = self.deprecated(direct=False)
        self.assertEqual(Run(w2, base=base2).code, 0)
        return r.ids

    def test_the_exception_needs_the_hash_of_the_message_it_accepts(self):
        digest = hashlib.sha256(self.MESSAGE.encode()).hexdigest()
        record = rec('dash', '1.0.0', 'deprecated-direct', '2026-12-20', message_sha256=digest)
        policy = make_policy([record])
        w, base = self.deprecated(direct=True)
        self.assertEqual(Run(w, base=base, policy=policy, exceptions=[record]).code, 0)
        # a later message such as "compromised, do not use" does not ride on it
        w.packuments['dash']['versions']['1.0.0']['deprecated'] = 'compromised, do not use'
        w.entries['node_modules/dash']['deprecated'] = 'compromised, do not use'
        r = Run(w, base=base, policy=policy, exceptions=[record])
        self.assertEqual((r.code, 'L-DEPRECATED' in r.ids), (1, True), r.out)
        # a record with another hash applies to nothing
        other = rec('dash', '1.0.0', 'deprecated-direct', '2026-12-20', message_sha256='0' * 64)
        w2, base2 = self.deprecated(direct=True)
        self.assertEqual(Run(w2, base=base2, policy=make_policy([other]), exceptions=[other]).code, 1)


class Exceptions(unittest.TestCase):
    def fresh(self):
        return single(version='1.0.1', published=FRESH)

    def test_age_passes_through_the_record_of_the_base_policy(self):
        # the defined exception-only path: PR A added the record (policy-only, merged); PR B bumps and is judged by the base policy
        record = rec('dash', '1.0.1', 'age', '2026-12-20')
        policy = make_policy([record])
        w, base = self.fresh()
        r = Run(w, base=base, policy=policy, base_policy=policy, exceptions=[record], exclude=['dash'])
        self.assertEqual(r.code, 0, r.out)

    @neg('L-AGE')
    def test_a_record_added_by_the_same_pull_request_does_not_help(self):
        record = rec('dash', '1.0.1', 'age', '2026-12-20')
        w, base = self.fresh()
        r = Run(w, base=base, policy=make_policy([record]), base_policy=make_policy(), exceptions=[record], exclude=['dash'])
        self.assertEqual(r.code, 1)
        return r.ids

    def test_an_exception_clears_only_its_own_name_version_and_rule(self):
        w, base = self.fresh()
        for record in (rec('dash', '1.0.2', 'age', '2026-12-20'), rec('other', '1.0.1', 'age', '2026-12-20'),
                       rec('dash', '1.0.1', 'licence', '2026-12-20'), rec('dash', '1.0.1', 'age', '2026-12-01')):
            policy = make_policy([record])
            r = Run(w, base=base, policy=policy, base_policy=policy, exceptions=[record])
            self.assertIn('L-AGE', r.ids, record)

    def test_the_expiry_day_is_still_in_force(self):
        record = rec('dash', '1.0.1', 'age', TODAY)
        policy = make_policy([record])
        w, base = self.fresh()
        self.assertEqual(Run(w, base=base, policy=policy, base_policy=policy, exceptions=[record], exclude=['dash']).code, 0)

    @neg('L-EXC-UNRECORDED')
    def test_the_stamp_must_record_the_exception_that_was_used(self):
        record = rec('dash', '1.0.1', 'age', '2026-12-20')
        policy = make_policy([record])
        w, base = self.fresh()
        r = Run(w, base=base, policy=policy, base_policy=policy, exceptions=[])
        self.assertEqual(r.code, 1, r.out)
        return r.ids

    def test_the_licence_exception_clears_only_the_licence(self):
        record = rec('dash', '1.0.0', 'licence', '2026-12-20')
        policy = make_policy([record])
        w, base = single(lock={'license': 'GPL-3.0-only'}, reg={'license': 'GPL-3.0-only'})
        self.assertEqual(Run(w, base=base, policy=policy, base_policy=policy, exceptions=[record]).code, 0)
        w2, base2 = single(published=FRESH, lock={'license': 'GPL-3.0-only'}, reg={'license': 'GPL-3.0-only'})
        r = Run(w2, base=base2, policy=policy, base_policy=policy, exceptions=[record])
        self.assertEqual(r.ids, {'L-AGE'})

    def test_no_exception_clears_a_signature_integrity_platform_or_advisory_block(self):
        # whatever record is written, those rules have none: the validator rejects the record, and the reviewer ignores a
        # base policy that does not validate
        for rule_name in ('signature', 'integrity', 'platform', 'advisory', 'MAL-', 'scripts', 'provenance', 'resolved'):
            bad = make_policy([dict(rec('dash', '1.0.0'), rule=rule_name)])
            w, base = single(signed=False)
            r = Run(w, base=base, policy=make_policy(), base_policy=bad)
            self.assertIn('L-SIGNATURE', r.ids, rule_name)
        # and an age record does not turn a signature failure off
        record = rec('dash', '1.0.0', 'age', '2026-12-20')
        w, base = single(signed=False)
        self.assertIn('L-SIGNATURE', Run(w, base=base, policy=make_policy([record]), exceptions=[record]).ids)

    def test_an_unreadable_base_policy_grants_nothing(self):
        w, base = self.fresh()
        r = Run(w, base=base, policy=make_policy([rec('dash', '1.0.1', 'age', '2026-12-20')]), base_policy=b'{')
        self.assertIn('L-AGE', r.ids)


class DeltaJudging(unittest.TestCase):
    def test_a_package_deprecated_after_merge_does_not_turn_an_unrelated_pull_request_red(self):
        # A.3: the pre-existing entries are not re-judged live. The fake registry has deprecated `ms` since the merge.
        w = base_world()
        base = copy.deepcopy(w)
        w.add('dash', '1.0.0')
        w.packuments['ms']['versions']['2.1.3']['deprecated'] = 'moved'
        net = w.net()
        r = Run(w, base=base, net=net)
        self.assertEqual(r.code, 0, r.out)
        self.assertEqual(r.packument_calls(), ['dash'])

    def test_the_same_deprecation_blocks_when_the_entry_is_in_the_delta(self):
        w = base_world()
        base = copy.deepcopy(w)
        w.entries['node_modules/ms']['dev'] = True          # the entry object differs from base's: it is in the delta
        w.packuments['ms']['versions']['2.1.3']['deprecated'] = 'moved'
        r = Run(w, base=base)
        self.assertEqual((r.code, 'L-PLATFORM' in r.ids), (1, True), r.out)
        self.assertEqual(r.packument_calls(), ['ms'])

    def test_a_pre_existing_entry_that_is_new_at_another_path_is_judged(self):
        w = base_world()
        base = copy.deepcopy(w)
        w.add('ms', '2.1.3', key='node_modules/debug/node_modules/ms')
        w.packuments['ms']['versions']['2.1.3']['deprecated'] = 'moved'
        r = Run(w, base=base)
        self.assertEqual(r.code, 1, r.out)

    def test_without_a_base_lock_every_entry_is_judged(self):
        w = base_world()
        r = Run(w)
        self.assertEqual(r.packument_calls(), ['debug', 'ms'])

    def test_full_runs_the_l_rules_on_the_whole_lock(self):
        w = base_world()
        base = copy.deepcopy(w)
        w.packuments['ms']['versions']['2.1.3']['deprecated'] = 'moved'
        self.assertEqual(Run(w, base=base).code, 0)
        r = Run(w, base=base, extra=['--full'])
        self.assertEqual((r.code, r.packument_calls()), (1, ['debug', 'ms']), r.out)

    def test_an_offline_run_never_touches_the_registry_whatever_it_holds(self):
        w = base_world()
        w.packuments['ms']['versions']['2.1.3']['deprecated'] = 'moved'
        w.osv[('ms', '2.1.3')] = ['MAL-1']
        net = w.net()
        case = sup.Case()
        try:
            lock = w.lock_bytes()
            argv = sup.offline_args(case, lock, make_stamp(w, lock), None, lock)
            code, out = case.run(argv, net=net)
        finally:
            case.close()
        self.assertEqual((code, net.calls), (0, []))

    def test_stamp_only_pull_request_judges_nothing_live(self):
        w = base_world()
        case = sup.Case()
        try:
            lock = w.lock_bytes()
            net = w.net()
            argv = sup.offline_args(case, lock, make_stamp(w, lock), None, lock,
                                    extra=['--base-stamp', case.put('bs.json', make_stamp(w, lock, review='2026-11-30'))])
            code, out = case.run(argv, net=net)
        finally:
            case.close()
        self.assertEqual((code, net.calls), (0, []), out)


class CiOutput(unittest.TestCase):
    DISTINCT = ('DEPRECATION-TEXT-QQ', 'GHSA-zzzz-9999-aaaa', 'SUMMARY-TEXT-QQ', 'LICENCE-TEXT-QQ', 'CWE-506', 'MAL-2026-QQ',
                'MODERATE', 'registry.example.invalid', 'keyid-QQ')

    def world(self):
        w = base_world()
        base = copy.deepcopy(w)
        w.add('dash', '1.0.0', direct=True, lock={'deprecated': 'DEPRECATION-TEXT-QQ', 'license': 'LICENCE-TEXT-QQ'},
              reg={'deprecated': 'DEPRECATION-TEXT-QQ', 'license': 'LICENCE-TEXT-QQ', 'os': ['plan9']})
        w.add('evil', '1.0.0')
        w.osv[('evil', '1.0.0')] = ['MAL-2026-QQ', 'GHSA-zzzz-9999-aaaa']
        w.vulns['GHSA-zzzz-9999-aaaa'] = {'id': 'GHSA-zzzz-9999-aaaa', 'summary': 'SUMMARY-TEXT-QQ',
                                          'database_specific': {'severity': 'MODERATE', 'cwe_ids': ['CWE-506']}}
        return w, base

    def test_ci_output_carries_rule_ids_and_fixed_text_only(self):
        w, base = self.world()
        r = Run(w, base=base, ci=True)
        self.assertEqual(r.code, 1)
        self.assertIn('L-ADVISORY', r.ids)
        for text in self.DISTINCT:
            self.assertNotIn(text, r.out, text)
        # every advisory rule prints the single ID; the log never says malware or severity class
        self.assertNotIn('malware', r.out.lower())
        self.assertEqual({i for i in r.ids if 'ADVIS' in i}, {'L-ADVISORY'})
        # a registry-supplied keyid, tarball or integrity never appears either
        w2, base2 = single(keyid='SHA256:' + 'k' * 43, sign_with=sup.OTHER_D)
        w2.packuments['dash']['versions']['1.0.0']['dist']['tarball'] = 'https://registry.example.invalid/x.tgz'
        r2 = Run(w2, base=base2, ci=True)
        self.assertEqual(r2.code, 1)
        self.assertNotIn('registry.example.invalid', r2.out)
        self.assertNotIn('k' * 43, r2.out)

    def test_ci_prints_name_at_version_only_for_new_entries(self):
        w, base = self.world()
        r = Run(w, base=base, ci=True)
        self.assertIn('evil@1.0.0', r.out)
        # the same name@version in base's lock: the entry is omitted and the line says to run --explain locally
        w2 = base_world()
        base2 = copy.deepcopy(w2)
        w2.entries['node_modules/ms']['dev'] = True
        w2.osv[('ms', '2.1.3')] = ['MAL-2026-1']
        r2 = Run(w2, base=base2, ci=True)
        self.assertEqual(r2.code, 1)
        self.assertNotIn('ms@2.1.3', r2.out)
        self.assertIn('run --explain locally', r2.out)

    def test_explain_prints_the_detail_locally(self):
        w, base = self.world()
        r = Run(w, base=base, explain=True)
        self.assertIn('GHSA-zzzz-9999-aaaa', r.out)
        self.assertIn('DEPRECATION-TEXT-QQ', r.out)

    def test_explain_and_full_refuse_in_github_actions(self):
        w = base_world()
        for flag in ('--explain', '--full'):
            net = w.net()
            r = Run(w, extra=[flag], env={'GITHUB_ACTIONS': 'true'}, net=net)
            self.assertEqual(r.code, 2, flag)
            self.assertEqual(net.calls, [], flag)
        r = Run(w, explain=True, ci=True)
        self.assertEqual(r.code, 2)
        self.assertIn('exclusive', r.out)

    def test_write_stamp_and_inform_out_are_local_only(self):
        w = base_world()
        for extra in (['--write-stamp', '/nonexistent/x'], ['--inform-out', '/nonexistent/y']):
            r = Run(w, extra=extra, env={'GITHUB_ACTIONS': 'true'})
            self.assertEqual(r.code, 2, extra)


class InformAndStamp(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix='lr-inform-')).resolve()
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))

    def world(self):
        w = base_world()
        base = copy.deepcopy(w)
        w.add('dash', '1.0.0', lock={'optional': True, 'os': ['linux'], 'cpu': ['x64']}, reg={'os': ['linux'], 'cpu': ['x64']})
        w.add('under', '1.0.0', lock={'deprecated': 'DEPRECATION-TEXT-QQ'}, reg={'deprecated': 'DEPRECATION-TEXT-QQ'})
        w.osv[('dash', '1.0.0')] = ['G-9']
        w.vulns['G-9'] = {'id': 'G-9', 'summary': 'SUMMARY-TEXT-QQ', 'database_specific': {'severity': 'MODERATE'}}
        return w, base

    def test_the_inform_table_is_private_and_complete(self):
        w, base = self.world()
        out = self.tmp / 'inform.md'
        r = Run(w, base=base, extra=['--inform-out', str(out)])
        self.assertEqual(r.code, 0, r.out)
        text = out.read_text()
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
        for needle in ('new-name', 'dash', 'under', 'deprecated-transitive', 'DEPRECATION-TEXT-QQ', 'platform-limited-optional',
                       'advisory-moderate-low', 'G-9'):
            self.assertIn(needle, text, needle)
        digest = hashlib.sha256(text.encode()).hexdigest()
        self.assertIn(digest, r.out)

    def test_inform_out_refuses_a_path_under_a_repository_and_an_existing_file(self):
        w, base = self.world()
        for bad in (str(ROOT / 'tools' / 'dashboard' / 'inform.md'), str(ROOT / 'inform.md')):
            r = Run(w, base=base, extra=['--inform-out', bad])
            self.assertEqual(r.code, 2, bad)
            self.assertFalse(os.path.exists(bad))
        repo = self.tmp / 'clone'
        (repo / '.git').mkdir(parents=True)
        r = Run(w, base=base, extra=['--inform-out', str(repo / 'sub' / 'x.md')])
        self.assertEqual(r.code, 2)
        existing = self.tmp / 'taken.md'
        existing.write_text('x')
        r = Run(w, base=base, extra=['--inform-out', str(existing)])
        self.assertEqual(r.code, 2)
        self.assertEqual(existing.read_text(), 'x')
        target = self.tmp / 'real.md'
        target.write_text('keep')
        link = self.tmp / 'link.md'
        link.symlink_to(target)
        r = Run(w, base=base, extra=['--inform-out', str(link)])
        self.assertEqual(r.code, 2)
        self.assertEqual(target.read_text(), 'keep')

    def test_inform_counts_carry_no_advisory_breakdown(self):
        w, base = self.world()
        out = self.tmp / 'inform.md'
        stamp_path = self.tmp / 'stamp.json'
        r = Run(w, base=base, no_stamp=True, extra=['--inform-out', str(out), '--write-stamp', str(stamp_path), '--now', TODAY + 'T10:00:00Z',
                                                    '--npm-version', '11.20.0', '--node-version', '26.13.1'])
        self.assertEqual(r.code, 0, r.out)
        stamp = json.loads(stamp_path.read_text())
        self.assertEqual(set(stamp['inform_counts']), {'new_names', 'changed_entries', 'other'})
        self.assertEqual(stamp['inform_counts']['new_names'], 2)
        # platform-limited optional, deprecation, advisory and two missing-provenance rows fold into one number
        self.assertEqual(stamp['inform_counts']['other'], 5)
        self.assertEqual(stamp['inform_sha256'], hashlib.sha256(out.read_bytes()).hexdigest())
        blob = stamp_path.read_text()
        for needle in ('DEPRECATION-TEXT-QQ', 'SUMMARY-TEXT-QQ', 'G-9', 'MODERATE', 'advisory'):
            self.assertNotIn(needle, blob)
        self.assertEqual(stamp['acknowledged_names'], ['dash', 'under'])

    def test_a_stamp_the_reviewer_writes_passes_the_s_rules(self):
        w, base = self.world()
        stamp_path = self.tmp / 'stamp.json'
        r = Run(w, base=base, no_stamp=True, extra=['--write-stamp', str(stamp_path), '--now', TODAY + 'T10:00:00Z',
                                                    '--npm-version', '11.20.0', '--node-version', '26.13.1'])
        self.assertEqual(r.code, 0, r.out)
        self.assertEqual(stat.S_IMODE(stamp_path.stat().st_mode), 0o644)
        case = sup.Case()
        try:
            argv = ['--offline', '--today', TODAY, '--policy', case.put('p.json', make_policy()), '--lock', case.put('l.json', w.lock_bytes()),
                    '--stamp', str(stamp_path), '--base-lock', case.put('b.json', base.lock_bytes()), '--t-pr']
            code, out = case.run(argv)
            self.assertEqual(code, 0, out)
        finally:
            case.close()
        written = json.loads(stamp_path.read_text())
        self.assertEqual(written['before'], '2026-11-25T00:00:00Z')
        self.assertEqual(written['reviewer_sha256'], hashlib.sha256((ROOT / 'tools/dashboard/lock_review.py').read_bytes()).hexdigest())

    def test_a_stamp_records_the_exceptions_it_used_and_their_exclude_values(self):
        record = rec('dash', '1.0.1', 'age', '2026-12-20')
        policy = make_policy([record])
        w, base = single(version='1.0.1', published=FRESH)
        stamp_path = self.tmp / 'stamp.json'
        r = Run(w, base=base, policy=policy, base_policy=policy, no_stamp=True,
                extra=['--write-stamp', str(stamp_path), '--now', TODAY + 'T10:00:00Z', '--npm-version', '11.20.0', '--node-version', '26.13.1'])
        self.assertEqual(r.code, 0, r.out)
        written = json.loads(stamp_path.read_text())
        self.assertEqual(written['exceptions'], [record])
        self.assertEqual(written['exclude_values'], ['dash'])

    def test_no_stamp_is_written_when_a_rule_blocks(self):
        w, base = single(published=FRESH)
        stamp_path = self.tmp / 'stamp.json'
        r = Run(w, base=base, no_stamp=True, extra=['--write-stamp', str(stamp_path), '--now', TODAY + 'T10:00:00Z', '--npm-version', '11.20.0',
                                                    '--node-version', '26.13.1'])
        self.assertEqual(r.code, 1)
        self.assertFalse(stamp_path.exists())

    def test_write_stamp_needs_its_arguments(self):
        w, base = self.world()
        r = Run(w, base=base, extra=['--write-stamp', str(self.tmp / 's.json')])
        self.assertEqual(r.code, 2)
        r = Run(w, base=base, extra=['--write-stamp', str(self.tmp / 's.json'), '--now', '2026-12-03T10:00:00Z', '--npm-version', '1.0.0',
                                    '--node-version', '1.0.0'])
        self.assertEqual(r.code, 2)               # --now is not on --today


if __name__ == '__main__':
    unittest.main()
