"""Real-Podman canaries behind the resolution check and the lock rules (r11 Appendix A.4; gated: OC_DASHBOARD_PODMAN=1).

Each case runs the real npm 11.20.0 under Node 26.13.1 in a throwaway rootless box (network `pasta:--map-guest-addr,none`, empty
HOME, `--cap-drop=all`, `--read-only`, `--ignore-scripts`) on a lock the test mutates, and records what `npm ci`, the re-resolve
and `npm ls` do with it. The same lock is then judged by lock_review.py: the S rules (offline) and the R check must catch exactly
what the table says npm does not. Nothing runs on the host but Python; every container is `--rm`.
"""
import copy
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import box, lock_review as lr  # noqa: E402
from tools.dashboard.tests import lock_review_support as sup  # noqa: E402
from tools.dashboard.tests import podman_node_support as pns  # noqa: E402
from tools.dashboard.tests.box_support import BoundedTestCase  # noqa: E402

BEFORE = '2026-11-29'
# The A.4 canaries ran with no allow-* lines: that is what shows `npm ci` accepting an http: or other-host `resolved`. The committed
# .npmrc of decision D15 adds `allow-remote=none`, which makes npm itself refuse those two (a second layer, measured below).
NPMRC_PLAIN = 'registry=https://registry.npmjs.org/\nreplace-registry-host=never\n'
FLAGS = '--workspaces=false --ignore-scripts --no-audit --no-fund'
RESOLVE = 'npm install --package-lock-only %s --before=%s' % (FLAGS, BEFORE)
OBSERVED = {}
NPM = '/opt/node/bin/npm'


def pkg(**kw):
    base = {'name': 'canary', 'version': '1.0.0', 'private': True}
    base.update(kw)
    return json.dumps(base, indent=2) + '\n'


class Lab:
    """A scratch directory mounted at /work and the scripts that run npm in it."""

    def __init__(self, env, parent):
        self.env = env
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix='lab-', dir=parent))
        os.chmod(self.dir, 0o755)
        (self.dir / 'cfg').mkdir()
        for name in ('user', 'global'):                         # two DIFFERENT empty files: two /dev/null values abort npm
            (self.dir / 'cfg' / name).write_text('')
            os.chmod(self.dir / 'cfg' / name, 0o600)

    def project(self, name, package_json, lock=None, npmrc=pns.NPMRC):
        d = self.dir / name
        d.mkdir(parents=True, exist_ok=True)
        (d / 'package.json').write_text(package_json)
        if npmrc is not None:
            (d / '.npmrc').write_text(npmrc)
        if lock is not None:
            (d / 'package-lock.json').write_bytes(lock if isinstance(lock, bytes) else lock.encode())
        return d

    def run(self, script, network='pasta', extra_env=(), timeout=240):
        env = [('npm_config_userconfig', '/work/cfg/user'), ('npm_config_globalconfig', '/work/cfg/global'),
               ('npm_config_update_notifier', 'false')] + list(extra_env)
        status, out, err = self.env.sh('export PATH=/opt/node/bin:$PATH; ' + script, self.dir, network=network, env=env, timeout=timeout)
        return status, out.decode('utf-8', 'replace'), err.decode('utf-8', 'replace')

    def read(self, rel):
        p = self.dir / rel
        return p.read_text() if p.exists() else None


def step(cwd, command, tag):
    """A script step: run npm in cwd, keep its output and exit status under /work/<tag>.{out,rc}."""
    return 'cd %s && (%s) > /work/%s.out 2>&1; echo $? > /work/%s.rc' % (cwd, command, tag, tag)


@unittest.skipUnless(pns.available(), 'real Podman probe: set OC_DASHBOARD_PODMAN=1')
class Canaries(BoundedTestCase):
    HARD_LIMIT = 3600

    def hard_cleanup(self):
        pns.hard_cleanup()

    @classmethod
    def setUpClass(cls):
        try:
            cls.env = pns.get()
        except pns.Unavailable as exc:
            raise unittest.SkipTest(str(exc))
        cls.parent = box.make_scratch_dir('oc-box-scratch-')          # a directory the guard accepts as a mount source
        cls.control_pkg = pkg(dependencies={'debug': '4.3.4'})
        lab = Lab(cls.env, cls.parent)
        lab.project('p', cls.control_pkg)
        status, out, err = lab.run(step('/work/p', NPM + ' --version; node --version; ' + RESOLVE, 'resolve'))
        cls.versions = lab.read('resolve.out')
        assert status == 0, (status, out, err)
        assert lab.read('resolve.rc').strip() == '0', lab.read('resolve.out')
        cls.control_lock = (lab.dir / 'p' / 'package-lock.json').read_bytes()
        cls.control_obj = json.loads(cls.control_lock)
        # real entries to splice into mutated locks: is-number@7.0.0 (extraneous) and ms@2.1.3 (out of range)
        lab2 = Lab(cls.env, cls.parent)
        lab2.project('p', pkg(dependencies={'is-number': '7.0.0', 'ms': '2.1.3'}))
        status, out, err = lab2.run(step('/work/p', RESOLVE, 'resolve'))
        assert lab2.read('resolve.rc').strip() == '0', lab2.read('resolve.out')
        extra = json.loads((lab2.dir / 'p' / 'package-lock.json').read_text())['packages']
        cls.is_number = extra['node_modules/is-number']
        cls.ms_213 = extra['node_modules/ms']

    @classmethod
    def tearDownClass(cls):
        leftovers = cls.env.leftover_containers() if hasattr(cls, 'env') else []
        if getattr(cls, 'parent', None):
            box.remove_scratch_tree(cls.parent)
        out = os.environ.get('OC_DASHBOARD_CANARY_OUT')
        if out:
            pathlib.Path(out).write_text(json.dumps({'versions': cls.versions, 'observed': OBSERVED, 'leftover_containers': leftovers},
                                                    indent=2, sort_keys=True) + '\n')
        assert leftovers == [], leftovers

    # ---- helpers

    def judge(self, package_json, lock_bytes, tag, npmrc=pns.NPMRC):
        """What npm does with a lock: npm ci, the re-resolve and npm ls, each on its own copy. Returns (record, lab)."""
        lab = Lab(self.env, self.parent)
        for name in ('ci', 're', 'ls'):
            lab.project(name, package_json, lock_bytes, npmrc)
        script = ' ; '.join([
            step('/work/ci', 'npm ci %s' % FLAGS, 'ci'),
            'ls /work/ci/node_modules > /work/ci.ls 2>&1',
            step('/work/re', RESOLVE, 're'),
            step('/work/ls', 'npm ls --all --package-lock-only --workspaces=false', 'ls'),
        ])
        status, out, err = lab.run(script)
        self.assertEqual(status, 0, (out, err))
        rec = {'ci_rc': int(lab.read('ci.rc')), 'resolve_rc': int(lab.read('re.rc')), 'ls_rc': int(lab.read('ls.rc')),
               'installed': sorted((lab.read('ci.ls') or '').split()),
               're_identical': (lab.dir / 're' / 'package-lock.json').read_bytes() == lock_bytes,
               'ci_out': (lab.read('ci.out') or '')[-4000:], 'ls_out': (lab.read('ls.out') or '')[-4000:]}
        OBSERVED[tag] = {k: v for k, v in rec.items() if k not in ('ci_out', 'ls_out')}
        return rec, lab

    def s_ids(self, lock_bytes):
        case = sup.Case()
        try:
            stamp = sup.make_stamp(sup.World(), lock_bytes)
            argv = sup.offline_args(case, lock_bytes, stamp)
            code, out = case.run(argv)
            return code, sup.ids_of_output(out)
        finally:
            case.close()

    def r_ids(self, lab, lock_bytes, rec):
        case = sup.Case()
        try:
            again = (lab.dir / 're' / 'package-lock.json').read_bytes()
            argv = ['--r-check', '--ci', '--lock', case.put('lock.json', lock_bytes), '--reresolved', case.put('again.json', again),
                    '--ls-status', str(rec['ls_rc'])]
            code, out = case.run(argv)
            return code, sup.ids_of_output(out)
        finally:
            case.close()

    def mutated(self, mutate):
        obj = copy.deepcopy(self.control_obj)
        mutate(obj)
        return (json.dumps(obj, indent=2) + '\n').encode()

    # ---- the table of A.4

    def test_the_versions_are_the_pins(self):
        self.assertIn('11.20.0', self.versions)
        self.assertIn('v26.13.1', self.versions)

    def test_control_lock_written_by_npm(self):
        rec, lab = self.judge(self.control_pkg, self.control_lock, 'control')
        self.assertEqual((rec['ci_rc'], rec['resolve_rc'], rec['ls_rc'], rec['re_identical']), (0, 0, 0, True), rec)
        self.assertEqual(rec['installed'], ['debug', 'ms'])
        self.assertEqual(self.s_ids(self.control_lock), (0, set()))                  # S rules accept what npm writes
        self.assertEqual(self.r_ids(lab, self.control_lock, rec), (0, set()))

    def test_extraneous_signed_entry_is_not_installed_and_only_the_re_resolve_sees_it(self):
        lock = self.mutated(lambda o: o['packages'].__setitem__('node_modules/is-number', copy.deepcopy(self.is_number)))
        rec, lab = self.judge(self.control_pkg, lock, 'extraneous')
        self.assertEqual(rec['ci_rc'], 0, rec)
        self.assertNotIn('is-number', rec['installed'])
        self.assertFalse(rec['re_identical'])
        self.assertEqual(rec['ls_rc'], 0)                                           # npm ls does not flag it
        self.assertEqual(self.s_ids(lock)[0], 0)                                    # nor can an offline structural rule
        self.assertEqual(self.r_ids(lab, lock, rec), (1, {'R-RESOLVE'}))

    def test_flipped_dev_and_optional_flags(self):
        pjson = pkg(devDependencies={'ms': '2.1.3'})
        lab0 = Lab(self.env, self.parent)
        lab0.project('p', pjson)
        lab0.run(step('/work/p', RESOLVE, 'resolve'))
        lock0 = (lab0.dir / 'p' / 'package-lock.json').read_bytes()
        obj = json.loads(lock0)
        self.assertIs(obj['packages']['node_modules/ms'].get('dev'), True)
        obj['packages']['node_modules/ms'].pop('dev')
        obj['packages']['node_modules/ms']['optional'] = True
        lock = (json.dumps(obj, indent=2) + '\n').encode()
        rec, lab = self.judge(pjson, lock, 'flags')
        self.assertEqual(rec['ci_rc'], 0, rec)
        self.assertIn('ms', rec['installed'])
        self.assertFalse(rec['re_identical'])                                        # npm restores the flags
        self.assertEqual(rec['ls_rc'], 0)
        self.assertEqual(self.r_ids(lab, lock, rec), (1, {'R-RESOLVE'}))

    def test_a_pin_outside_its_dependants_range(self):
        def mutate(o):
            e = o['packages']['node_modules/ms']
            e.update({k: v for k, v in self.ms_213.items() if k in ('version', 'resolved', 'integrity')})
        lock = self.mutated(mutate)
        rec, lab = self.judge(self.control_pkg, lock, 'out-of-range')
        self.assertEqual(rec['ci_rc'], 1, rec)
        self.assertIn('Missing: ms@2.1.2 from lock file', rec['ci_out'])
        self.assertFalse(rec['re_identical'])
        self.assertEqual(rec['ls_rc'], 1, rec['ls_out'])
        self.assertEqual(self.s_ids(lock)[0], 0)
        self.assertEqual(self.r_ids(lab, lock, rec), (1, {'R-RESOLVE', 'R-LS'}))

    def test_integrity_removed_is_installed_by_npm_and_caught_by_the_s_rule(self):
        lock = self.mutated(lambda o: o['packages']['node_modules/ms'].pop('integrity'))
        rec, lab = self.judge(self.control_pkg, lock, 'integrity-missing')
        self.assertEqual(rec['ci_rc'], 0, rec)
        self.assertIn('ms', rec['installed'])
        self.assertTrue(rec['re_identical'])                                         # the re-resolve keeps it absent
        self.assertEqual(self.r_ids(lab, lock, rec), (0, set()))                      # neither R command sees it
        code, ids = self.s_ids(lock)
        self.assertEqual((code, 'S-ENTRY-INTEGRITY' in ids), (1, True), ids)

    def test_http_resolved_is_installed_by_npm_and_caught_by_the_s_rule(self):
        def mutate(o):
            e = o['packages']['node_modules/ms']
            e['resolved'] = e['resolved'].replace('https://', sup.CLEAR, 1)
        lock = self.mutated(mutate)
        rec, lab = self.judge(self.control_pkg, lock, 'http-resolved', npmrc=NPMRC_PLAIN)
        self.assertEqual(rec['ci_rc'], 0, rec)
        self.assertIn('ms', rec['installed'])
        self.assertTrue(rec['re_identical'])
        self.assertEqual(self.r_ids(lab, lock, rec), (0, set()))
        code, ids = self.s_ids(lock)
        self.assertEqual((code, 'S-ENTRY-RESOLVED' in ids), (1, True), ids)
        # with the committed .npmrc (allow-remote=none) npm itself also refuses: a second layer, not the control
        rec2, _ = self.judge(self.control_pkg, lock, 'http-resolved-with-D15-npmrc')
        self.assertEqual(rec2['ci_rc'], 1, rec2)
        self.assertIn('EALLOWREMOTE', rec2['ci_out'])

    def test_resolved_on_another_host_is_installed_by_npm_and_caught_by_the_s_rule(self):
        def mutate(o):
            e = o['packages']['node_modules/ms']
            e['resolved'] = e['resolved'].replace('registry.npmjs.org', 'registry.yarnpkg.com', 1)
        lock = self.mutated(mutate)
        lab = Lab(self.env, self.parent)
        lab.project('ci', self.control_pkg, lock, NPMRC_PLAIN)
        lab.project('ci2', self.control_pkg, lock)
        lab.run(' ; '.join([step('/work/ci', 'npm ci %s' % FLAGS, 'ci'), step('/work/ci2', 'npm ci %s' % FLAGS, 'ci2')]))
        self.assertEqual(lab.read('ci.rc').strip(), '0', lab.read('ci.out'))
        self.assertEqual(lab.read('ci2.rc').strip(), '1')
        self.assertIn('EALLOWREMOTE', lab.read('ci2.out'))
        OBSERVED['other-host'] = {'ci_rc': 0, 'ci_rc_with_D15_npmrc': 1}
        code, ids = self.s_ids(lock)
        self.assertEqual((code, 'S-ENTRY-RESOLVED' in ids), (1, True), ids)

    def test_os_widened_on_a_platform_package_installs_both_and_only_the_registry_comparison_blocks(self):
        pjson = pkg(dependencies={'esbuild': '0.28.2'})
        lab0 = Lab(self.env, self.parent)
        lab0.project('p', pjson)
        lab0.run(step('/work/p', RESOLVE, 'resolve'))
        self.assertEqual(lab0.read('resolve.rc').strip(), '0', lab0.read('resolve.out'))
        lock0 = (lab0.dir / 'p' / 'package-lock.json').read_bytes()
        obj = json.loads(lock0)
        win = obj['packages']['node_modules/@esbuild/win32-x64']
        self.assertEqual(win['os'], ['win32'])
        win['os'] = ['linux']
        lock = (json.dumps(obj, indent=2) + '\n').encode()
        rec, lab = self.judge(pjson, lock, 'os-widened')
        self.assertEqual(rec['ci_rc'], 0, rec)
        self.assertIn('esbuild', rec['installed'])
        installed = lab.read('ci.ls')
        win_installed = (lab.dir / 'ci' / 'node_modules' / '@esbuild' / 'win32-x64').exists()
        linux_installed = (lab.dir / 'ci' / 'node_modules' / '@esbuild' / 'linux-x64').exists()
        OBSERVED['os-widened']['win32_installed'] = win_installed
        OBSERVED['os-widened']['linux_installed'] = linux_installed
        self.assertTrue(win_installed and linux_installed)                           # the bypass: both are installed
        self.assertTrue(rec['re_identical'])                                          # byte-identical: the R check does not see it
        self.assertEqual(self.r_ids(lab, lock, rec), (0, set()))
        self.assertEqual(self.s_ids(lock)[0], 0)                                      # the S rules do not either: it is the L comparison
        # the L rule: the registry says win32, the lock says linux (registry data is the real fact, supplied by a fake)
        w = sup.World()
        w.add('@esbuild/win32-x64', '0.28.2', lock={'os': ['linux'], 'cpu': ['x64']}, reg={'os': ['win32'], 'cpu': ['x64']})
        w.direct['@esbuild/win32-x64'] = '0.28.2'
        case = sup.Case()
        try:
            wl = w.lock_bytes()
            argv = ['--online', '--ci', '--today', sup.TODAY, '--policy', case.put('p.json', sup.make_policy()), '--lock', case.put('l.json', wl),
                    '--stamp', case.put('s.json', sup.make_stamp(w, wl)), '--package-json', case.put('pj.json', w.package_json())]
            code, out = case.run(argv, net=w.net())
            self.assertEqual((code, 'L-PLATFORM' in sup.ids_of_output(out)), (1, True), out)
        finally:
            case.close()

    def test_engines_with_engine_strict(self):
        wrong = pkg(engines={'node': '24.0.1', 'npm': '11.0.0'}, dependencies={'ms': '2.1.3'})
        lab = Lab(self.env, self.parent)
        lab.project('p', wrong)
        lab.run(' ; '.join([step('/work/p', RESOLVE, 'gen'),
                            step('/work/p', RESOLVE + ' --engine-strict=false', 'gen2'),
                            'cp -r /work/p /work/q',
                            step('/work/q', 'npm ci %s' % FLAGS, 'ci')]))
        self.assertEqual(lab.read('gen.rc').strip(), '1', lab.read('gen.out'))
        self.assertIn('EBADENGINE', lab.read('gen.out'))
        self.assertEqual(lab.read('gen2.rc').strip(), '0', lab.read('gen2.out'))
        lock = json.loads((lab.dir / 'p' / 'package-lock.json').read_text())
        self.assertEqual(lock['packages']['']['engines'], {'node': '24.0.1', 'npm': '11.0.0'})      # the lock records the root engines
        self.assertEqual(lab.read('ci.rc').strip(), '1', lab.read('ci.out'))
        self.assertIn('EBADENGINE', lab.read('ci.out'))
        right = pkg(engines={'node': '26.13.1', 'npm': '11.20.0'}, dependencies={'ms': '2.1.3'})
        lab2 = Lab(self.env, self.parent)
        lab2.project('p', right)
        lab2.run(' ; '.join([step('/work/p', RESOLVE, 'gen'), 'cp -r /work/p /work/q', step('/work/q', 'npm ci %s' % FLAGS, 'ci')]))
        self.assertEqual((lab2.read('gen.rc').strip(), lab2.read('ci.rc').strip()), ('0', '0'), lab2.read('ci.out'))
        OBSERVED['engines'] = {'mismatch_resolve_rc': 1, 'mismatch_ci_rc': 1, 'match_resolve_rc': 0, 'match_ci_rc': 0}

    def test_two_dev_null_config_files_abort_npm_and_two_distinct_empty_files_do_not(self):
        lab = Lab(self.env, self.parent)
        lab.project('p', pkg())
        lab.run(' ; '.join([step('/work/p', 'npm config ls', 'distinct'),
                            step('/work/p', 'npm_config_userconfig=/dev/null npm_config_globalconfig=/dev/null npm config ls', 'devnull')]),
                network='none')
        self.assertEqual(lab.read('distinct.rc').strip(), '0', lab.read('distinct.out'))
        self.assertEqual(lab.read('devnull.rc').strip(), '1', lab.read('devnull.out'))
        self.assertIn('double-loading config "/dev/null" as "global", previously loaded as "user"', lab.read('devnull.out'))
        OBSERVED['config-dev-null'] = {'distinct_rc': 0, 'dev_null_rc': 1}

    # ---- workspace-root detection (step 3 table): the parent manifest rows

    def parent_lab(self, parent_lock):
        lab = Lab(self.env, self.parent)
        (lab.dir / 'apps').mkdir()
        (lab.dir / 'apps' / 'package.json').write_text(json.dumps({'name': 'parent', 'private': True, 'workspaces': ['dashboard']}))
        lab.project('apps/dashboard', pkg(name='dash', dependencies={'ms': '2.1.3'}))
        steps = [step('/work/apps/dashboard', RESOLVE, 'child-lock'), 'cp /work/apps/dashboard/package-lock.json /work/child.lock']
        if parent_lock:
            steps = ['cd /work/apps && (npm install --package-lock-only %s --before=%s) > /work/parent.out 2>&1' % (FLAGS.replace('--workspaces=false ', ''), BEFORE)] + steps
        lab.run(' ; '.join(steps))
        return lab

    def test_a_parent_workspaces_manifest_without_a_lock_makes_npm_ci_fail(self):
        lab = self.parent_lab(parent_lock=False)
        self.assertEqual(lab.read('child-lock.rc').strip() if lab.read('child-lock.rc') else None, lab.read('child-lock.rc') and lab.read('child-lock.rc').strip())
        lab.run(step('/work/apps/dashboard', 'npm ci --ignore-scripts --no-audit --no-fund', 'ci'))
        self.assertEqual(lab.read('ci.rc').strip(), '1', lab.read('ci.out'))
        self.assertIn('EUSAGE', lab.read('ci.out'))
        OBSERVED['parent-no-lock'] = {'ci_rc': 1}

    def test_a_parent_manifest_and_lock_make_npm_install_the_parents_lock_unless_the_flag_is_on_the_command_line(self):
        lab = self.parent_lab(parent_lock=True)
        child = lab.dir / 'apps' / 'dashboard'
        self.assertTrue((lab.dir / 'apps' / 'package-lock.json').exists(), lab.read('parent.out'))
        # without the flag: installs from the parent's lock into the parent's node_modules, the app has none
        lab.run(step('/work/apps/dashboard', 'npm ci --ignore-scripts --no-audit --no-fund', 'ci-plain'))
        self.assertEqual(lab.read('ci-plain.rc').strip(), '0', lab.read('ci-plain.out'))
        self.assertTrue((lab.dir / 'apps' / 'node_modules' / 'ms').exists())
        self.assertFalse((child / 'node_modules').exists())
        shutil.rmtree(lab.dir / 'apps' / 'node_modules')
        # with --workspaces=false on the command line: the app's own lock into the app's own node_modules
        lab.run(step('/work/apps/dashboard', 'npm ci %s' % FLAGS, 'ci-flag'))
        self.assertEqual(lab.read('ci-flag.rc').strip(), '0', lab.read('ci-flag.out'))
        self.assertTrue((child / 'node_modules' / 'ms').exists())
        self.assertFalse((lab.dir / 'apps' / 'node_modules').exists())
        shutil.rmtree(child / 'node_modules')
        # with the variable in the environment instead: refused
        lab.run(step('/work/apps/dashboard', 'npm ci --ignore-scripts --no-audit --no-fund', 'ci-env'), extra_env=[('npm_config_workspaces', 'false')])
        self.assertEqual(lab.read('ci-env.rc').strip(), '1', lab.read('ci-env.out'))
        self.assertIn('Cannot use --no-workspaces and --workspace at the same time', lab.read('ci-env.out'))
        OBSERVED['parent-with-lock'] = {'plain_rc': 0, 'flag_rc': 0, 'env_rc': 1}


if __name__ == '__main__':
    unittest.main()
