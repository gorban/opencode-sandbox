"""Regression tests for S4 round 3 (re-review 2): the root paragraph rule, check-name spoofing defence in depth, no shell emulation
in dashboard.yml, exact argv forms, the policy-changed mark, lock-review inputs, tag lookups. Each fails on the round-2 gate.py."""
import shutil
import inspect
import json
import pathlib
import sys
import tempfile
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard.tests import gate_support
from tools.dashboard import box  # noqa: E402
from tools.dashboard import gate  # noqa: E402
from tools.dashboard.tests.gate_support import (DOCKER_HEAD, SHA, agent, good_dashboard_yml, neg)  # noqa: E402
from tools.dashboard.tests.test_gate_round2 import POLICY, LockReview as _LockReviewBase, lr_trees, fake_reviewer, with_control  # noqa: E402

FIX = ROOT / 'tools' / 'dashboard' / 'fixtures' / 'gate'
GOOD = good_dashboard_yml()
NONET = DOCKER_HEAD % '--network=none '
NET = DOCKER_HEAD % ''


def load(name):
    return json.loads((FIX / name).read_text())


def wf(text):
    rep = gate.Report()
    gate.check_workflow_pin(gate.MemTree({gate.WORKFLOW_PATH: text}), rep, gate.mask_workflow(text)[0], skip_tags=True)
    return rep


def step(line, name='Extra'):
    return '      - name: %s\n        run: %s\n' % (name, line)


def with_step(line):
    return GOOD.replace('      - name: Cleanup', step(line) + '      - name: Cleanup')


class RootAgentsRound3(unittest.TestCase):
    def test_crafted_inputs_are_caught_and_controls_pass(self):
        data = load('agent_cases_round3.json')
        for case in data['root_cases']:
            self.assertIn(case['rule'], agent(case['files']).ids(), case['id'])
        for case in data['root_controls']:
            self.assertEqual(agent(case['files']).findings, [], case['id'])

    def test_the_paragraph_rule(self):
        lines = ['a `x`', 'tick `', 'then `npx`', '', 'b `npx`', '```bash', 'c `d`']
        spans = gate.root_span_map(lines)
        self.assertEqual([bool(x) for x in spans], [False, False, False, False, True, False, True])
        self.assertEqual(gate.root_span_map(['x \\` y `z`']), [[]])

    def test_the_real_root_agents_md_passes(self):
        text = (ROOT / 'AGENTS.md').read_text()
        self.assertEqual(agent({'AGENTS.md': text}).findings, [])


def spoof(text, path='.github/workflows/pr.yml', extra=None):
    files = {path: text}
    files.update(extra or {})
    rep = gate.Report()
    gate.check_name_spoofing(gate.MemTree(gate_support.with_ci_baselines(files)), rep)
    return rep


class SpoofDefence(unittest.TestCase):
    @neg('WF-SPOOF')
    def test_every_crafted_workflow_fails(self):
        rep = None
        for case in load('spoof_cases.json')['cases']:
            rep = spoof(case['text'])
            self.assertIn('WF-SPOOF', rep.ids(), case['id'])
        return rep

    def test_the_real_workflows_pass_including_the_matrix_name_of_main(self):
        rep = gate.Report()
        gate.check_name_spoofing(gate.DirTree(ROOT), rep)
        self.assertEqual(rep.findings, [])
        self.assertEqual(gate.ALLOWED_JOB_USES, ())

    def test_a_dynamic_name_is_allowed_only_for_the_one_recorded_job(self):
        text = (ROOT / '.github/workflows/ci-baselines.yml').read_text()
        self.assertEqual(spoof(text, '.github/workflows/ci-baselines.yml').findings, [])
        self.assertIn('WF-SPOOF', spoof(text, '.github/workflows/pr.yml').ids())
        self.assertIn('WF-SPOOF', spoof(text.replace('CodeQL baseline (${{ matrix.language }})', 'CodeQL ${{ matrix.language }}'),
                                        '.github/workflows/ci-baselines.yml').ids())

    def test_the_owner_keeps_its_own_name_only(self):
        rep = gate.Report()
        gate.check_name_spoofing(gate.MemTree(gate_support.with_ci_baselines({gate.WORKFLOW_PATH: GOOD})), rep)
        self.assertEqual(rep.findings, [])
        self.assertIn('WF-SPOOF', spoof(GOOD.replace('name: oc-sandbox dashboard / required', 'name: oc-sandbox dashboard-trusted / required'), gate.WORKFLOW_PATH).ids())


class NoShellEmulation(unittest.TestCase):
    @neg('WF-FORBIDDEN')
    def test_continuations_and_hash_are_refused(self):
        for line in ('# judges follow \\\n          /usr/bin/python3 -I -B head/tools/dashboard/toolchain.py validate',
                     'echo a \\\n            b', 'echo a # trailing', 'echo word#word'):
            text = GOOD.replace('      - run: ' + gate.judge_line('base', 'plan') + '\n', '', 1) if False else GOOD.replace(
                '      - name: Head checks\n        run: |\n', '      - name: Head checks\n        run: |\n          ' + line + '\n', 1)
            self.assertIn('WF-FORBIDDEN', wf(text).ids(), line)
        rep = wf(GOOD.replace('      - name: Head checks\n        run: |\n', '      - name: Head checks\n        run: |\n          echo x \\\n          y\n', 1))
        self.assertEqual(wf(GOOD).findings, [])
        return rep

    def test_hash_inside_a_docker_line_is_not_a_comment(self):
        line = NONET + '-v $RUNNER_TEMP/app:/app dashboard-userspace:ci npm run check --workspaces=false#|| true; node $RUNNER_TEMP/app/x.js'
        ids = wf(with_step(line)).ids()
        self.assertTrue({'WF-DOCKER-FLAGS', 'WF-ORDER'} & set(ids), ids)
        inv = gate.parse_docker(line)
        self.assertFalse(inv['package_code'])
        self.assertTrue(inv['compound'])


class ExactArgv(unittest.TestCase):
    @neg('WF-DOCKER-FLAGS')
    def test_no_prefix_allowlists(self):
        mount_node = '-v $RUNNER_TEMP/node:/opt/node:ro '
        bad = {
            'node -e': NONET + mount_node + '-v $RUNNER_TEMP/app:/app dashboard-userspace:ci /opt/node/bin/node -e "require(1)"',
            'node script argument': NONET + mount_node + '-v $RUNNER_TEMP/pins:/pins:ro dashboard-userspace:ci /opt/node/bin/node /pins/check-versions.js x',
            'node check with the app': NONET + mount_node + '-v $RUNNER_TEMP/pins:/pins:ro -v $RUNNER_TEMP/app:/app dashboard-userspace:ci /opt/node/bin/node /pins/check-versions.js',
            'node check with a writable pins': NONET + mount_node + '-v $RUNNER_TEMP/pins:/pins dashboard-userspace:ci /opt/node/bin/node /pins/check-versions.js',
            'cp with another mount': NONET + '-v $RUNNER_TEMP/app:/out dashboard-userspace:ci /bin/cp /usr/share/oc-dashboard/build-record /out/build-record',
            'cp other file': NONET + '-v $RUNNER_TEMP/record:/out dashboard-userspace:ci /bin/cp /etc/passwd /out/build-record',
            'npm ci foreground scripts': NET + '-v $RUNNER_TEMP/inst:/work dashboard-userspace:ci npm ci --workspaces=false --ignore-scripts --foreground-scripts',
            'npm ci scripts on': NET + '-v $RUNNER_TEMP/inst:/work dashboard-userspace:ci npm ci --workspaces=false --ignore-scripts=false',
            'npm ci without ignore-scripts': NET + '-v $RUNNER_TEMP/inst:/work dashboard-userspace:ci npm ci --workspaces=false',
            'npm ci without workspaces': NET + '-v $RUNNER_TEMP/inst:/work dashboard-userspace:ci npm ci --ignore-scripts',
            'npm ci duplicate': NET + '-v $RUNNER_TEMP/inst:/work dashboard-userspace:ci npm ci --workspaces=false --ignore-scripts --workspaces=true',
            'npm exec': NET + '-v $RUNNER_TEMP/inst:/work dashboard-userspace:ci npm exec foo',
            'npm install a package': NET + '-v $RUNNER_TEMP/inst:/work dashboard-userspace:ci npm install --workspaces=false --ignore-scripts left-pad',
            'npm audit fix': NET + '-v $RUNNER_TEMP/inst:/work dashboard-userspace:ci npm audit fix --workspaces=false',
            'env LD_PRELOAD': NONET + '-e LD_PRELOAD=/x -v $RUNNER_TEMP/app:/app dashboard-userspace:ci npm run check --workspaces=false',
            'env NODE_OPTIONS': NONET + '-e NODE_OPTIONS=--import=x -v $RUNNER_TEMP/app:/app dashboard-userspace:ci npm run check --workspaces=false',
            'env with substitution': NONET + '-e HOME=$HOME -v $RUNNER_TEMP/app:/app dashboard-userspace:ci npm run check --workspaces=false',
        }
        rep = None
        for label, line in bad.items():
            rep = wf(with_step(line))
            self.assertIn('WF-DOCKER-FLAGS', rep.ids(), label)
        return rep

    def test_the_exact_forms_pass(self):
        ok = [NONET + '-v $RUNNER_TEMP/node:/opt/node:ro -v $RUNNER_TEMP/pins:/pins:ro dashboard-userspace:ci /opt/node/bin/node /pins/check-versions.js',
              NONET + '-v $RUNNER_TEMP/record:/out dashboard-userspace:ci /bin/cp /usr/share/oc-dashboard/build-record /out/build-record',
              NET + '-e PATH=/opt/node/bin:/usr/bin:/bin -e HOME=/tmp/home -e npm_config_registry=https://registry.npmjs.org/ -v $RUNNER_TEMP/inst:/work dashboard-userspace:ci npm ci --workspaces=false --ignore-scripts --no-audit --no-fund',
              NET + '-v $RUNNER_TEMP/rcheck:/work dashboard-userspace:ci npm install --package-lock-only --workspaces=false --ignore-scripts --no-audit --no-fund --before=2026-11-25T00:00:00Z --min-release-age-exclude=svelte',
              NET + '-v $RUNNER_TEMP/inst:/work dashboard-userspace:ci npm audit signatures --workspaces=false',
              NET + '-v $RUNNER_TEMP/rcheck:/work dashboard-userspace:ci npm ls --all --package-lock-only --workspaces=false']
        for line in ok:
            self.assertEqual(wf(GOOD.replace('      - name: Install', step(line, 'Early') + '      - name: Install', 1)).findings, [], line)

    def test_node_and_cp_commands_are_not_package_code(self):
        inv = gate.parse_docker(NONET + '-v $RUNNER_TEMP/node:/opt/node:ro -v $RUNNER_TEMP/pins:/pins:ro dashboard-userspace:ci /opt/node/bin/node /pins/check-versions.js')
        self.assertFalse(inv['package_code'])

    @neg('WF-DOCKER-FLAGS')
    def test_user_is_exactly_the_caller(self):
        for user in ('--user 0:0', '--user root', '--user "$(id -u):0"', '--user 1000:1000', '--user $(id -u)'):
            text = GOOD.replace('--user "$(id -u):$(id -g)"', user, 1)
            self.assertIn('WF-DOCKER-FLAGS', wf(text).ids(), user)
        self.assertEqual(wf(GOOD).findings, [])
        return wf(GOOD.replace('--user "$(id -u):$(id -g)"', '--user 0:0', 1))

    def test_no_startswith_on_a_run_line_in_the_workflow_rules(self):
        source = inspect.getsource(gate)
        region = source[source.index('def parse_docker'):source.index('def _unmask')]
        self.assertNotIn('.startswith(INSPECTION', region)
        self.assertNotIn('NPM_ONLY_RE', source)
        self.assertFalse(hasattr(gate, 'INSPECTION_COMMAND_PREFIXES'))


class PolicyChanged(unittest.TestCase):
    @neg('PC-WIDEN')
    def test_a_widening_in_any_form_is_a_fixed_fail_line(self):
        record = {'name': 'a', 'version': '1.0.0', 'rule': 'age', 'reason': 'fix-forward', 'expiry': '2026-12-20'}
        rep = None
        for head_policy in (dict(POLICY, licences=['MIT', 'ISC']), dict(POLICY, registry_keys=[{'keyid': 'a', 'key': 'rotated'}]),
                            dict(POLICY, exceptions=[record])):
            base, head = lr_trees(head_policy)
            rep = gate.Report()
            gate.policy_changed(base, head, rep)
            self.assertEqual([f[0] for f in rep.findings], ['PC-WIDEN'])
            self.assertTrue(rep.lines()[0].startswith('FAIL PC-WIDEN '))
        return rep

    def test_no_widening_is_green(self):
        for head_policy in (POLICY, dict(POLICY, licences=[]), dict(POLICY, registry_keys=[])):
            base, head = lr_trees(head_policy)
            rep = gate.Report()
            gate.policy_changed(base, head, rep)
            self.assertEqual(rep.findings, [])
        base, head = lr_trees(dict(POLICY, licences=['MIT', 'ISC']), base_policy=None)       # the bootstrap: nothing to compare
        rep = gate.Report()
        gate.policy_changed(base, head, rep)
        self.assertEqual(rep.findings, [])

    def test_command_line(self):
        parser = gate.build_parser()
        self.assertIn('policy-changed', next(a for a in parser._actions if a.dest == 'command').choices)

    def test_the_dashboard_job_is_exactly_one_line_and_not_required(self):
        self.assertEqual(wf(GOOD).findings, [])
        for old, new in (('      - run: ' + gate.POLICY_CHANGED_LINE, '      - run: ' + gate.POLICY_CHANGED_LINE + ' || true'),
                         ('  policy-changed:\n    needs: gate', '  policy-changed:\n    needs: [gate, checks]')):
            self.assertIn('WF-NEEDS', wf(GOOD.replace(old, new, 1)).ids(), new)
        self.assertIn('WF-NEEDS', wf(GOOD.replace('needs: [gate, checks]', 'needs: [gate, checks, policy-changed]')).ids())


class LicenceRoute(_LockReviewBase):
    def test_a_blanket_licence_addition_fails_in_every_pr(self):
        for lock_changed in (False, True):
            base, head = lr_trees(dict(POLICY, licences=['MIT', 'ISC']), lock_changed=lock_changed)
            rep, _ = self.run_lr(base, head)
            self.assertIn('LR-POLICY-WIDEN', rep.ids(), lock_changed)

    def test_per_package_licence_records_are_the_policy_only_route(self):
        record = {'name': 'a', 'version': '1.0.0', 'rule': 'licence', 'reason': 'licence-reviewed', 'expiry': '2026-12-20'}
        base, head = lr_trees(dict(POLICY, exceptions=[record]))
        rep, _ = self.run_lr(base, head)
        self.assertEqual(rep.findings, [])
        self.assertTrue(any(n.startswith('policy-only change') for n in rep.notices))
        base, head = lr_trees(dict(POLICY, exceptions=[record]), lock_changed=True)
        self.assertIn('LR-POLICY-WIDEN', self.run_lr(base, head)[0].ids())

    def test_the_policy_comparison_closes_the_files_it_reads(self):
        import warnings
        base, head = lr_trees(dict(POLICY, licences=['MIT', 'ISC']), lock_changed=True)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            rep, _ = self.run_lr(base, head)
        self.assertIn('LR-POLICY-WIDEN', rep.ids())
        self.assertEqual([str(w.message) for w in caught if issubclass(w.category, ResourceWarning)], [])


class LockInputs(unittest.TestCase):
    def run_lr(self, base, head):
        d, script, control = fake_reviewer(0)
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        rep = gate.Report()
        gate.run_lock_review(with_control(base, control), with_control(head, control), rep, '2026-12-02', script=script)
        return rep

    def test_a_symlink_or_gitlink_input_fails_the_judge(self):
        for mode in ('120000', '160000'):
            for path in (gate.APP_LOCK, gate.APP_PKG, gate.STAMP, gate.POLICY_PATH):
                base_files = {gate.POLICY_PATH: json.dumps(POLICY)}
                head_files = {gate.POLICY_PATH: json.dumps(POLICY)}
                head_files[path] = (mode, b'x')
                rep = self.run_lr(gate.MemTree(base_files), gate.MemTree(head_files))
                self.assertIn('LR-INPUT', rep.ids(), (mode, path))
        rep = self.run_lr(gate.MemTree({gate.POLICY_PATH: '{}', gate.APP_LOCK: ('120000', b'x')}), gate.MemTree({gate.POLICY_PATH: '{}'}))
        self.assertIn('LR-INPUT', rep.ids())      # base side too


class TagLookups(unittest.TestCase):
    def test_a_rejected_pin_is_never_looked_up_and_a_good_one_once(self):
        calls = []

        def fetch(url, token=None):
            calls.append(url)
            return {'object': {'type': 'commit', 'sha': SHA}}
        for text in (GOOD.replace('# ' + gate.CHECKOUT_PIN[2], '# v1.0.0'), GOOD.replace('actions/checkout@' + SHA, 'actions/checkout@' + 'b' * 40),
                     GOOD.replace('uses: actions/checkout@' + SHA, 'uses: ../../x/y/..@' + SHA, 1)):
            del calls[:]
            rep = gate.Report()
            gate.check_workflow_pin(gate.MemTree({gate.WORKFLOW_PATH: text}), rep, gate.mask_workflow(text)[0], fetch=fetch)
            self.assertEqual(calls, [], text[:0])
            self.assertTrue(rep.findings)
        del calls[:]
        rep = gate.Report()
        gate.check_workflow_pin(gate.MemTree({gate.WORKFLOW_PATH: GOOD}), rep, gate.mask_workflow(GOOD)[0], fetch=fetch)
        self.assertEqual(rep.findings, [])
        self.assertEqual(len(calls), 1)             # several checkout lines, one lookup


class SvelteDocsBaseRev(unittest.TestCase):
    def run_with(self, check):
        stub = types.ModuleType('svelte_docs_stub')
        stub.gate_check = check
        old = gate.load_svelte_docs
        gate.load_svelte_docs = lambda: stub
        self.addCleanup(lambda: setattr(gate, 'load_svelte_docs', old))
        rep = gate.Report()
        gate.run_svelte_docs(gate.MemTree({gate.SVELTE_DOCS_DIR + '/manifest.json': '{}'}), rep, '/repo', 'abc', '2026-12-02', base_rev='def')
        return rep

    def test_base_rev_is_passed_when_gate_check_accepts_it(self):
        seen = {}
        self.run_with(lambda root, tree=None, rev=None, today=None, notices=None, base_rev=None: seen.update(base_rev=base_rev) or [])
        self.assertEqual(seen['base_rev'], 'def')

    def test_it_is_not_passed_to_an_older_signature(self):
        seen = {}
        self.run_with(lambda root, tree=None, rev=None, today=None, notices=None: seen.update(ok=True) or [])
        self.assertTrue(seen['ok'])


class ReadOnlyMounts(unittest.TestCase):
    @neg('WF-DOCKER-FLAGS')
    def test_every_named_mount_but_four_is_read_only(self):
        base = NONET + '%s dashboard-userspace:ci npm run check --workspaces=false'
        rep = None
        for name, dest in (('node', '/opt/node'), ('node-rcheck', '/opt/node'), ('pins', '/pins'), ('manifest', '/manifest'),
                           ('npmrc-user', '/npmrc/user'), ('npmrc-global', '/npmrc/global')):
            for opts in ('', ':rw', ':z', ':Z'):
                line = base % ('-v $RUNNER_TEMP/app:/app -v $RUNNER_TEMP/%s:%s%s' % (name, dest, opts))
                rep = wf(with_step(line))
                self.assertIn('WF-DOCKER-FLAGS', rep.ids(), (name, opts))
            ok = base % ('-v $RUNNER_TEMP/app:/app -v $RUNNER_TEMP/%s:%s:ro' % (name, dest))
            self.assertNotIn('WF-DOCKER-FLAGS', wf(with_step(ok)).ids(), name)
        for name in gate.WRITABLE_MOUNTS:
            line = NET + '-v $RUNNER_TEMP/%s:/work dashboard-userspace:ci npm ci --workspaces=false --ignore-scripts' % name
            self.assertNotIn('WF-DOCKER-FLAGS', wf(with_step(line)).ids(), name)
        self.assertEqual(gate.WRITABLE_MOUNTS, ('app', 'inst', 'rcheck', 'record'))
        return rep

    def test_npm_config_cannot_negate_ignore_scripts(self):
        for env in ('npm_config_ignore_scripts=false', 'npm_config_ignore_scripts=', 'npm_config_script_shell=/x', 'npm_config_engine_strict=false'):
            line = NET + '-e %s -v $RUNNER_TEMP/inst:/work dashboard-userspace:ci npm ci --workspaces=false --ignore-scripts' % env
            self.assertIn('WF-DOCKER-FLAGS', wf(with_step(line)).ids(), env)
        line = NET + '-e npm_config_ignore_scripts=true -e npm_config_cache=/tmp/c -v $RUNNER_TEMP/inst:/work dashboard-userspace:ci npm ci --workspaces=false --ignore-scripts'
        self.assertNotIn('WF-DOCKER-FLAGS', wf(with_step(line)).ids())


def wt_text(text, templates=None):
    rep = gate.Report()
    files = gate_support.with_ci_baselines({gate.TRUSTED_PATH: text, '.github/workflows/pr.yml': PR_OK})
    gate.check_name_spoofing(gate.MemTree(files), rep, templates)
    return rep


PR_OK = 'name: pr\non:\n  pull_request:\n    branches: [main]\npermissions: {}\njobs:\n  x:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo\n'


class TrustedFileAndOtherWorkflows(unittest.TestCase):
    TRUSTED = gate_support.good_trusted_yml()

    @neg('WF-SPOOF')
    def test_head_trusted_file_must_equal_the_base_template(self):
        templates = gate.Templates(gate.mask_workflow(self.TRUSTED)[0], None, gate.TRUSTED_TEMPLATE_PATH, gate.TRUSTED_TEMPLATE_PATH + '.next')
        self.assertEqual(wt_text(self.TRUSTED, templates).findings, [])
        rep = wt_text(self.TRUSTED.replace('timeout-minutes: 15', 'timeout-minutes: 30'), templates)
        self.assertIn('WF-SPOOF', rep.ids())
        for trigger in ('pull_request:', 'push:\n    branches: [main]\n  pull_request_target:'):
            text = self.TRUSTED.replace('pull_request_target:', trigger, 1)
            self.assertIn('WF-SPOOF', wt_text(text).ids(), trigger)                 # even with no template to compare
            self.assertIn('WF-SPOOF', wt_text(text, templates).ids(), trigger)
        self.assertIn('WF-SPOOF', wt_text('a: &x 1\n').ids())
        return rep

    @neg('WF-SPOOF')
    def test_privileged_triggers_and_missing_permissions_in_other_workflows(self):
        base = PR_OK
        cases = {
            'pull_request_target': base.replace('  pull_request:\n    branches: [main]\n', '  pull_request_target:\n    branches: [main]\n'),
            'target in a list': base.replace('on:\n  pull_request:\n    branches: [main]\n', 'on: [push, pull_request_target]\n'),
            'target as a string': base.replace('on:\n  pull_request:\n    branches: [main]\n', 'on: pull_request_target\n'),
            'workflow_run': base.replace('  pull_request:\n    branches: [main]\n', '  workflow_run:\n    workflows: [x]\n'),
            'no permissions': base.replace('permissions: {}\n', ''),
            'write permissions at the top': base.replace('permissions: {}\n', 'permissions:\n  contents: write\n'),
            'write-all': base.replace('permissions: {}\n', 'permissions: write-all\n'),
        }
        rep = None
        for label, text in cases.items():
            rep = gate.Report()
            gate.check_name_spoofing(gate.MemTree(gate_support.with_ci_baselines({'.github/workflows/pr.yml': text})), rep)
            self.assertIn('WF-SPOOF', rep.ids(), label)
        for ok in (base, base.replace('permissions: {}\n', 'permissions: read-all\n'), base.replace('permissions: {}\n', 'permissions:\n  contents: read\n')):
            rep2 = gate.Report()
            gate.check_name_spoofing(gate.MemTree(gate_support.with_ci_baselines({'.github/workflows/pr.yml': ok})), rep2)
            self.assertEqual(rep2.findings, [])
        return rep

    def test_dashboard_yml_needs_its_permissions_key_too(self):
        text = good_dashboard_yml().replace('permissions: {}\ndefaults', 'defaults')
        rep = gate.Report()
        gate.check_name_spoofing(gate.MemTree(gate_support.with_ci_baselines({gate.WORKFLOW_PATH: text})), rep)
        self.assertIn('WF-SPOOF', rep.ids())


class TrustedExactForms(unittest.TestCase):
    TRUSTED = TrustedFileAndOtherWorkflows.TRUSTED

    def wt(self, text):
        rep = gate.Report()
        gate.check_trusted_workflow(gate.MemTree({gate.TRUSTED_PATH: text}), rep, None, skip_tags=True)
        return rep

    @neg('WT-GIT')
    def test_the_git_lines_are_required_once_each_in_order(self):
        lines = list(gate.TRUSTED_GIT_LINES)
        self.assertEqual(len(lines), 5)
        rep = None
        for i, line in enumerate(lines):
            rep = self.wt(self.TRUSTED.replace('          ' + line + '\n', ''))
            self.assertIn('WT-GIT', rep.ids(), 'removed line %d' % i)
            twice = self.TRUSTED.replace('          ' + line + '\n', '          ' + line + '\n          ' + line + '\n')
            self.assertIn('WT-GIT', self.wt(twice).ids(), 'duplicated line %d' % i)
        for i in range(len(lines) - 1):
            swapped = self.TRUSTED.replace(lines[i], 'XX').replace(lines[i + 1], lines[i]).replace('XX', lines[i + 1])
            self.assertIn('WT-GIT', self.wt(swapped).ids(), 'swapped %d and %d' % (i, i + 1))
        self.assertEqual(self.wt(self.TRUSTED).findings, [])
        return rep

    def test_concurrency_group_is_exact(self):
        good = gate.TRUSTED_CONCURRENCY_GROUP
        for group in ('x-${{ github.run_id }}-${{ github.event.number }}', good + '-x', 'x' + good, 'oc-sandbox-dashboard-trusted-${{ github.event.number }}',
                      'oc-sandbox-dashboard-trusted'):
            self.assertIn('WT-CONCURRENCY', self.wt(self.TRUSTED.replace(good, group)).ids(), group)
        self.assertEqual(self.wt(self.TRUSTED).findings, [])


class StrictConstantReader(unittest.TestCase):
    def test_gate_uses_the_toolchain_reader(self):
        self.assertIn('toolchain.read_constant', inspect.getsource(gate.read_constants))
        toolchain = gate.load_toolchain()
        self.assertTrue(hasattr(toolchain, 'read_constant'))
        self.assertEqual(toolchain.__file__, str(ROOT / 'tools' / 'dashboard' / 'toolchain.py'))

    def test_what_the_old_reader_accepted_is_unreadable_now(self):
        for src in (b"# -*- coding: utf-7 -*-\nMISE_URL = 'u'\n", b"MISE_URL = 'u'\ngetattr(globals(), 'x')\n", b"import builtins\nMISE_URL = 'u'\n",
                    b"MISE_URL = 'u'\nMISE_URL.__dict__\n"):
            values, problems = gate.read_constants(src, ['MISE_URL'], {'MISE_URL': str})
            self.assertIn('MISE_URL', problems, src)
            self.assertNotIn('MISE_URL', values)
        values, problems = gate.read_constants(b"from . import run as ci\nMISE_URL = 'u'\nMISE_BINARY_SIZE = 5\n", ['MISE_URL', 'MISE_BINARY_SIZE'],
                                               {'MISE_URL': str, 'MISE_BINARY_SIZE': int})
        self.assertEqual((values, problems), ({'MISE_URL': 'u', 'MISE_BINARY_SIZE': 5}, {}))

    def test_the_real_tools_ci_file_is_read(self):
        values, problems = gate.read_constants((ROOT / 'tools/ci/toolchain.py').read_bytes(), gate.MISE_CONSTANTS, gate.MISE_KINDS)
        self.assertEqual(problems, {})


# ---------------------------------------------------------------------------------------
# Round 3, part 3 (2026-11-30): the trusted job judges the test merge of the head into main
# ---------------------------------------------------------------------------------------

class TrustedMergeTree(unittest.TestCase):
    """User decision of 2026-11-30: no `Require branches to be up to date`; the trusted job judges main's code over the tree that
    would land: a test merge of the head into ${{ github.sha }} built as git objects (merge-tree, commit-tree), a conflict fails closed."""
    TRUSTED = gate_support.good_trusted_yml()

    def wt(self, text, templates=None):
        rep = gate.Report()
        files = {gate.TRUSTED_PATH: text}
        if templates is not None:
            files[gate.TRUSTED_TEMPLATE_PATH] = templates.current       # a PR that touches no template
        gate.check_trusted_workflow(gate.MemTree(files), rep, templates, skip_tags=True)
        return rep

    def test_the_exact_lines_the_interface_gives_to_s7(self):
        self.assertEqual(gate.TRUSTED_GIT_LINES, (
            'test "$(git rev-parse HEAD)" = "$MAIN_SHA"',
            'git fetch --no-tags --no-recurse-submodules origin "pull/$PR_NUMBER/head"',
            'test "$(git rev-parse FETCH_HEAD)" = "$PR_HEAD_SHA"',
            'MERGE_TREE="$(git merge-tree --write-tree --no-messages "$MAIN_SHA" "$PR_HEAD_SHA")"',
            'MERGE_SHA="$(git commit-tree "$MERGE_TREE" -p "$MAIN_SHA" -p "$PR_HEAD_SHA" -m test-merge)"'))
        self.assertEqual(gate.TRUSTED_CHECKOUT_REFS, ('${{ github.sha }}',))
        self.assertEqual(sorted(gate.TRUSTED_ENV), sorted([
            'GIT_CONFIG_NOSYSTEM', 'GIT_CONFIG_GLOBAL', 'GIT_ATTR_NOSYSTEM', 'GIT_NO_REPLACE_OBJECTS', 'GIT_AUTHOR_NAME', 'GIT_AUTHOR_EMAIL', 'GIT_COMMITTER_NAME',
            'GIT_COMMITTER_EMAIL', 'MAIN_SHA', 'PR_HEAD_SHA', 'PR_NUMBER']))
        for name in gate.TRUSTED_JUDGES:
            self.assertIn('$MERGE_SHA', gate.trusted_judge_line(name))
            self.assertNotIn('PR_HEAD_SHA', gate.trusted_judge_line(name))
        self.assertEqual(self.wt(self.TRUSTED).findings, [])

    def test_no_ancestor_requirement_and_no_head_checkout(self):
        """The deferred ruleset item is not replaced by a line in the workflow: an ancestor check is not an allowed line."""
        extra = 'git merge-base --is-ancestor "$MAIN_SHA" "$PR_HEAD_SHA"'
        text = self.TRUSTED.replace('          ' + gate.TRUSTED_GIT_LINES[1], '          ' + extra + '\n          ' + gate.TRUSTED_GIT_LINES[1])
        rep = self.wt(text)
        self.assertTrue({'WT-RUN', 'WT-GIT'} <= set(rep.ids()), rep.ids())
        self.assertNotIn('is-ancestor', self.TRUSTED)
        for bad in ('git checkout "$MERGE_SHA"', 'git merge "$PR_HEAD_SHA"', 'git merge --no-commit "$PR_HEAD_SHA"', 'git reset --hard "$MERGE_SHA"',
                    'git read-tree "$MERGE_SHA"', 'git worktree add /tmp/m "$MERGE_SHA"', 'git archive "$MERGE_SHA"', 'git diff "$MAIN_SHA" "$MERGE_SHA"',
                    'git switch -c x', 'git cat-file -p "$MERGE_SHA"'):
            text = self.TRUSTED.replace('          ' + gate.TRUSTED_GIT_LINES[-1], '          ' + gate.TRUSTED_GIT_LINES[-1] + '\n          ' + bad)
            self.assertIn('WT-GIT', self.wt(text).ids(), bad)

    def test_the_merge_variables_cannot_be_set_by_hand(self):
        for bad in ('MERGE_SHA="$PR_HEAD_SHA"', 'MERGE_SHA=$PR_HEAD_SHA', 'export MERGE_SHA="$PR_HEAD_SHA"', 'MERGE_TREE="$(git rev-parse "$PR_HEAD_SHA^{tree}")"',
                    'MERGE_SHA="$(git rev-parse FETCH_HEAD)"', 'MAIN_SHA="$PR_HEAD_SHA"', 'MERGE_SHA="$(git commit-tree "$MERGE_TREE" -p "$PR_HEAD_SHA" -m test-merge)"',
                    'MERGE_TREE="$(git merge-tree --write-tree "$MAIN_SHA" "$PR_HEAD_SHA")"', 'MERGE_TREE="$(git merge-tree --write-tree --no-messages "$MAIN_SHA" "$PR_HEAD_SHA" || true)"'):
            for line in gate.TRUSTED_GIT_LINES[3:]:
                self.assertIn('WT-RUN', self.wt(self.TRUSTED.replace(line, bad)).ids(), (bad, line))
            text = self.TRUSTED.replace('          ' + gate.TRUSTED_GIT_LINES[-1], '          ' + gate.TRUSTED_GIT_LINES[-1] + '\n          ' + bad)
            self.assertIn('WT-RUN', self.wt(text).ids(), bad)

    def test_a_git_line_after_a_judge_is_refused_and_a_git_assignment_is_a_git_line(self):
        first_judge = '          ' + gate.trusted_judge_line(gate.TRUSTED_JUDGES[0]) + '\n'
        for line in gate.TRUSTED_GIT_LINES:
            text = self.TRUSTED.replace('          ' + line + '\n', '').replace(first_judge, first_judge + '          ' + line + '\n')
            self.assertIn('WT-GIT', self.wt(text).ids(), line)
        for bad in ('MERGE_TREE="$(git write-tree)"', 'MERGE_SHA="$(git rev-parse HEAD)"', 'X="$(git config core.fsmonitor)"'):
            text = self.TRUSTED.replace('          ' + gate.TRUSTED_GIT_LINES[-1], '          ' + gate.TRUSTED_GIT_LINES[-1] + '\n          ' + bad)
            self.assertTrue({'WT-RUN', 'WT-GIT'} <= set(self.wt(text).ids()), bad)

    def test_the_judges_read_the_merge_and_take_main_as_the_base(self):
        merge = '--rev "$MERGE_SHA"'
        for name in gate.TRUSTED_JUDGES:
            line = gate.trusted_judge_line(name)
            for bad in (line.replace(merge, '--rev "$PR_HEAD_SHA"'), line.replace(merge, '--rev "$FETCH_HEAD"'), line.replace(merge, '--rev HEAD'),
                        line.replace(merge, '--rev "$MAIN_SHA"'), line.replace('"$MAIN_SHA"', '"$BASE_SHA"'),
                        line.replace('"$MAIN_SHA"', '"$PR_HEAD_SHA"')):
                if bad == line:
                    continue
                self.assertIn('WT-JUDGE', self.wt(self.TRUSTED.replace(line, bad)).ids(), bad)
        plan = gate.trusted_judge_line('plan')
        self.assertIn('--base-rev "$MAIN_SHA"', plan)
        self.assertIn('WT-JUDGE', self.wt(self.TRUSTED.replace(plan, plan.replace('--base-rev "$MAIN_SHA" ', ''))).ids())
        docs = gate.trusted_judge_line('svelte-docs')
        self.assertEqual(docs, '/usr/bin/python3 -I -B tools/dashboard/gate.py svelte-docs --base-rev "$MAIN_SHA" --rev "$MERGE_SHA" --summary "$GITHUB_STEP_SUMMARY"')
        for bad in (docs.replace('--base-rev "$MAIN_SHA" ', ''), docs.replace(' --summary "$GITHUB_STEP_SUMMARY"', ''), docs.replace('"$GITHUB_STEP_SUMMARY"', '/tmp/x'),
                    docs + ' --today 2026-12-01'):
            self.assertIn('WT-JUDGE', self.wt(self.TRUSTED.replace(docs, bad)).ids(), bad)

    def test_the_env_is_the_closed_list_and_every_entry_is_required(self):
        for key, value in gate.TRUSTED_ENV.items():
            line = [l for l in self.TRUSTED.split('\n') if l.startswith('      %s:' % key)]
            self.assertEqual(len(line), 1, key)
            missing = self.wt(self.TRUSTED.replace(line[0] + '\n', ''))
            self.assertIn('WT-GIT' if key.startswith('GIT_') else 'WT-FORBIDDEN', missing.ids(), 'missing ' + key)
            changed = self.wt(self.TRUSTED.replace(line[0], '      %s: changed' % key))
            self.assertIn('WT-GIT' if key.startswith('GIT_') else 'WT-FORBIDDEN', changed.ids(), 'changed ' + key)
        for extra in ('BASE_SHA: ${{ github.event.pull_request.base.sha }}', 'GIT_DIR: /tmp/x', 'GIT_EXEC_PATH: /tmp/x', 'GIT_CONFIG_COUNT: 1', 'PATH: /tmp/x',
                      'MERGE_SHA: ${{ github.event.pull_request.head.sha }}', 'GIT_ALTERNATE_OBJECT_DIRECTORIES: /tmp/x', 'LD_PRELOAD: /tmp/x', 'HOME: /tmp/x'):
            self.assertTrue({'WT-FORBIDDEN', 'WT-GIT'} & set(self.wt(self.TRUSTED.replace("      GIT_CONFIG_NOSYSTEM: '1'\n", "      GIT_CONFIG_NOSYSTEM: '1'\n      %s\n" % extra)).ids()), extra)
        self.assertIn('WT-FORBIDDEN', self.wt(self.TRUSTED.replace('MAIN_SHA: ${{ github.sha }}', 'MAIN_SHA: ${{ github.event.pull_request.base.sha }}')).ids())
        self.assertIn('WT-FORBIDDEN', self.wt(self.TRUSTED.replace('MAIN_SHA: ${{ github.sha }}', 'MAIN_SHA: ${{ github.event.pull_request.head.sha }}')).ids())
        self.assertEqual(self.wt(self.TRUSTED).findings, [])

    def test_the_checkout_is_main_at_github_sha_with_the_full_history(self):
        for old, new in (('ref: ${{ github.sha }}', 'ref: ${{ github.event.pull_request.base.sha }}'), ('          ref: ${{ github.sha }}\n', ''),
                         ('          fetch-depth: 0\n', ''), ('fetch-depth: 0', 'fetch-depth: 1'), ('fetch-depth: 0', 'fetch-depth: true'),
                         ('fetch-depth: 0', 'fetch-depth: 0\n          fetch-tags: true'), ('fetch-depth: 0', 'fetch-depth: 0\n          sparse-checkout: x'),
                         ('persist-credentials: false', 'persist-credentials: true')):
            self.assertIn('WT-CHECKOUT', self.wt(self.TRUSTED.replace(old, new, 1)).ids(), new)

    def test_two_steps_and_one_run_step(self):
        run_head = '      - name: Test-merge the head into main as objects and judge the merge\n'
        third = '      - name: Third\n        run: |\n          /usr/bin/python3 -I -B tools/dashboard/gate.py register --rev "$MERGE_SHA"\n'
        for label, text in {'a third step': self.TRUSTED + third.replace('          /usr', '          /usr'),
                            'a step before the checkout': self.TRUSTED.replace('    steps:\n', '    steps:\n      - name: First\n        run: |\n          ' + gate.TRUSTED_GIT_LINES[0] + '\n'),
                            'the run step split': self.TRUSTED.replace('          ' + gate.TRUSTED_GIT_LINES[3], '      - name: Second\n        run: |\n          ' + gate.TRUSTED_GIT_LINES[3], 1)}.items():
            self.assertIn('WT-RUN', self.wt(text).ids(), label)
        self.assertIn('WT-RUN', self.wt(self.TRUSTED.replace('    steps:\n', '    steps:\n      - name: Order\n        uses: actions/checkout@%s # v7.0.1\n        with:\n'
                                                                  '          ref: ${{ github.sha }}\n          persist-credentials: false\n          fetch-depth: 0\n' % SHA)).ids())
        for key in ('if: always()', 'shell: bash', 'working-directory: /tmp', 'continue-on-error: true', 'timeout-minutes: 1'):
            text = self.TRUSTED.replace('        run: |\n', '        %s\n        run: |\n' % key)
            self.assertIn('WT-FORBIDDEN', self.wt(text).ids(), key)
        self.assertIn(run_head, self.TRUSTED)

    def test_the_job_holds_no_token_and_no_step_env(self):
        """Round 3 allowed GH_TOKEN on the run step; round 4 removes it (N3): the lookup is skipped by an exact argument of the trusted judge line."""
        self.assertNotIn('GH_TOKEN', self.TRUSTED)
        self.assertNotIn('github.token', self.TRUSTED)
        for bad in ('GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}', 'GH_TOKEN: ${{ github.token }}\n          EXTRA: x', 'GITHUB_TOKEN: ${{ github.token }}', 'GH_TOKEN: x'):
            self.assertIn('WT-FORBIDDEN', self.wt(self.TRUSTED.replace('        run: |\n', '        env:\n          %s\n        run: |\n' % bad, 1)).ids(), bad)
        self.assertEqual(self.wt(self.TRUSTED).findings, [])

    def test_the_head_is_not_in_the_checkout_and_the_file_has_no_pr_text(self):
        for word in ('pull_request.title', 'pull_request.body', 'head_ref', 'head.ref', 'head.repo', 'base.sha', 'base.ref'):
            self.assertNotIn(word, self.TRUSTED, word)
            text = self.TRUSTED.replace('          fetch-depth: 0\n', '          fetch-depth: 0\n          repository: ${{ github.event.%s }}\n' % word)
            self.assertIn('WT-CHECKOUT', self.wt(text).ids(), word)

    def test_a_template_pin_still_holds_for_the_new_file(self):
        templates = gate.Templates(gate.mask_workflow(self.TRUSTED)[0], None, gate.TRUSTED_TEMPLATE_PATH, gate.TRUSTED_TEMPLATE_PATH + '.next')
        self.assertEqual(self.wt(self.TRUSTED, templates).findings, [])
        old_style = self.TRUSTED.replace('MAIN_SHA: ${{ github.sha }}', 'BASE_SHA: ${{ github.event.pull_request.base.sha }}')
        ids = self.wt(old_style, templates).ids()
        self.assertIn('WT-TEMPLATE', ids)


class TrustedMergeCommands(unittest.TestCase):
    """The merge commands are what the guard's scratch repository can run: commit-tree with the two parents. (merge-tree is not in the guard's
    closed table, so the conflict behaviour is recorded in the report as a local check and for the supervised run, not exercised here.)"""

    def test_commit_tree_gives_a_merge_commit_over_main_and_the_head(self):
        top = box.make_scratch_dir('oc-box-scratch-')
        self.addCleanup(lambda: shutil.rmtree(top, ignore_errors=True))
        repo = top + '/repo'
        import os
        os.mkdir(repo)
        run = lambda *a: box.run_git_writer(repo, list(a)).stdout.decode().strip()
        run('init', '-q')
        (pathlib.Path(repo) / 'f').write_text('a\n')
        run('add', 'f')
        run('commit', '-q', '-m', 'base')
        main = run('rev-parse', 'HEAD')
        (pathlib.Path(repo) / 'f').write_text('b\n')
        run('commit', '-q', '-a', '-m', 'head')
        head = run('rev-parse', 'HEAD')
        tree = run('rev-parse', head + '^{tree}')
        merge = run('commit-tree', tree, '-p', main, '-p', head, '-m', 'test-merge')
        self.assertEqual(run('merge-base', main, merge), main)       # both parents are ancestors of the merge commit
        self.assertEqual(run('merge-base', head, merge), head)
        self.assertEqual(run('rev-parse', merge + '^{tree}'), tree)
        tree_tree = gate.GitTree(repo, merge)
        self.addCleanup(tree_tree.close)
        self.assertEqual([e.path for e in tree_tree.entries()], ['f'])


class DashboardYmlSvelteDocsLine(unittest.TestCase):
    """S6's request: the docs judge gets the base (the 3-day window applies only to a PR that changes the docs) and the summary file."""
    def test_the_judge_line_has_the_base_and_the_summary(self):
        line = gate.judge_line('base', 'svelte-docs')
        self.assertEqual(line, '/usr/bin/python3 -I -B base/tools/dashboard/gate.py svelte-docs --repo head --base-rev "$BASE" --rev "$HEAD" --summary "$GITHUB_STEP_SUMMARY"')
        self.assertEqual(wf(GOOD).findings, [])
        old = GOOD.replace(line, '/usr/bin/python3 -I -B base/tools/dashboard/gate.py svelte-docs --repo head --rev "$HEAD"')
        self.assertNotEqual(old, GOOD)
        self.assertTrue(set(wf(old).ids()) & {'WF-JUDGE-ORDER', 'WF-JUDGE', 'WF-RUN'}, wf(old).ids())
        for bad in (line.replace(' --base-rev "$BASE"', ''), line.replace(' --summary "$GITHUB_STEP_SUMMARY"', ''), line + ' --today 2026-12-01',
                    line.replace('"$GITHUB_STEP_SUMMARY"', '/tmp/x'), line + ' || true'):
            self.assertTrue(wf(GOOD.replace(line, bad)).ids(), bad)


class SvelteDocsReviewedPages(unittest.TestCase):
    """S6's request: `reviewed=` is passed when the signature has it and the summary is svelte_docs.summary_text(reviewed, notices)."""
    def run_with(self, stub):
        d = pathlib.Path(tempfile.mkdtemp(prefix='gate-sd-'))
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        summary = d / 'summary.md'
        old = gate.load_svelte_docs
        gate.load_svelte_docs = lambda: stub
        self.addCleanup(lambda: setattr(gate, 'load_svelte_docs', old))
        rep = gate.Report()
        gate.run_svelte_docs(gate.MemTree({gate.SVELTE_DOCS_DIR + '/manifest.json': '{}'}), rep, '/repo', 'abc', '2026-12-02', str(summary), 'basesha')
        return rep, summary

    def test_reviewed_is_passed_and_the_summary_text_is_written_unchanged(self):
        stub = types.ModuleType('svelte_docs_stub')
        seen = {}

        def check(root, tree=None, rev=None, today=None, base_rev=None, notices=None, app_lock=None, reviewed=None):
            seen['reviewed'] = reviewed
            seen['base_rev'] = base_rev
            reviewed.extend(['apps/dashboard/svelte-docs/pages/docs/kit/a.txt', "x'\n```\n<b>"])
            notices.append('patch drift')
            return []
        stub.gate_check = check
        stub.summary_text = lambda reviewed, notices=(): 'TEXT %r %r\n' % (list(reviewed), list(notices))
        rep, summary = self.run_with(stub)
        self.assertEqual(seen['base_rev'], 'basesha')
        self.assertEqual(summary.read_text(), "TEXT ['apps/dashboard/svelte-docs/pages/docs/kit/a.txt', \"x'\\n```\\n<b>\"] ['patch drift']\n")
        lines = rep.lines()
        self.assertIn('NOTICE patch drift', lines)
        self.assertTrue(any(l.startswith('NOTICE reviewed pages (2): ') and '\n' not in l and '`' not in l.split(': ', 1)[0] for l in lines), lines)

    def test_an_old_signature_without_reviewed_still_works_and_writes_the_notes(self):
        stub = types.ModuleType('svelte_docs_stub')
        stub.gate_check = lambda root, tree=None, rev=None, today=None, notices=None: notices.append('n1') or []
        stub.summary_block = lambda notes: '```\n' + '\n'.join(notes) + '\n```'
        rep, summary = self.run_with(stub)
        self.assertEqual(summary.read_text(), '```\nn1\n```')


class SnapshotLicenceNames(unittest.TestCase):
    """S6's request: gate.LICENSE_RE is the closed alternation, so agent-config agrees with svelte_docs (SD-SET)."""
    def test_only_the_four_notices_are_allowed(self):
        for name in ('svelte', 'kit', 'cli', 'ai-tools'):
            self.assertTrue(gate.LICENSE_RE.fullmatch('LICENSES/%s.txt' % name), name)
        for name in ('other', 'svelte.dev', 'Svelte', 'kit.txt.bak', 'a', 'x-y'):
            self.assertFalse(gate.LICENSE_RE.fullmatch('LICENSES/%s.txt' % name), name)
        base = {gate.SVELTE_DOCS_DIR + '/LICENSES/%s.txt' % n: 'MIT\n' for n in ('svelte',)}
        self.assertNotIn('AC-SNAP-PATH', agent(base).ids())
        bad = {gate.SVELTE_DOCS_DIR + '/LICENSES/other.txt': 'MIT\n'}
        self.assertIn('AC-SNAP-PATH', agent(bad).ids())


if __name__ == '__main__':
    unittest.main()
