"""Regression tests for S4 round 2: no code-span emulation, pinned dashboard.yml shape, the trusted workflow's token, tag check and
lock review, name spoofing, policy widening, and the real repository files. Each fails on the round-1 gate.py."""
import shutil
import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import box, gate  # noqa: E402
from tools.dashboard.tests.gate_support import (DOCKER_HEAD, SHA, agent, good_dashboard_yml, good_trusted_yml, neg, with_ci_baselines)  # noqa: E402

FIX = ROOT / 'tools' / 'dashboard' / 'fixtures' / 'gate'
APP = gate.APP
GOOD = good_dashboard_yml()
TRUSTED = good_trusted_yml()


def load():
    return json.loads((FIX / 'agent_cases_round2.json').read_text())


def wt(text, templates=None):
    rep = gate.Report()
    gate.check_trusted_workflow(gate.MemTree({gate.TRUSTED_PATH: text}), rep, templates, skip_tags=True)
    return rep


def wf(text):
    rep = gate.Report()
    gate.check_workflow_pin(gate.MemTree({gate.WORKFLOW_PATH: text}), rep, gate.mask_workflow(text)[0], skip_tags=True)
    return rep


class MarkdownRound2(unittest.TestCase):
    def test_every_crafted_input_is_caught_in_every_expanded_file(self):
        data = load()
        for case in data['cases'] + data['root_cases']:
            self.assertIn(case['rule'], agent(case['files']).ids(), case['id'])

    def test_controls_pass(self):
        data = load()
        for case in data['controls'] + data['root_controls']:
            self.assertEqual(agent(case['files']).findings, [], case['id'])

    def test_fence_grammar_is_restricted(self):
        ok = 'a\n```bash\n@x\n```\nb\n```\n@y\n```\n'
        self.assertEqual(agent({APP + '/AGENTS.md': ok}).findings, [])
        for text in ('```Bash\n@x\n```\n', '```js title\n@x\n```\n', '````\n@x\n````\n', '```\n@x\n', '```\n@x\n```js\n', '  ```\n@x\n  ```\n', '~~~\n@x\n~~~\n'):
            ids = agent({APP + '/AGENTS.md': text}).ids()
            self.assertIn('AC-FENCE', ids, text)
            self.assertIn('AC-AT-IMPORT', ids, text)    # tracking is off for the whole file: the @ is prose

    def test_a_line_starting_with_an_angle_bracket_turns_tracking_off_for_the_whole_file(self):
        self.assertIn('AC-AT-IMPORT', agent({APP + '/AGENTS.md': '<br>\n```\n@x\n```\n'}).ids())
        self.assertIn('AC-AT-IMPORT', agent({APP + '/AGENTS.md': '```\n@x\n```\n   <i>x</i>\n'}).ids())
        self.assertEqual(agent({APP + '/AGENTS.md': 'a < b and c > d\n```\n@x\n```\n'}).findings, [])

    def test_root_spans_are_one_line_and_never_ambiguous(self):
        self.assertEqual(agent({'AGENTS.md': 'x `npx` y `uvx`\n'}).findings, [])
        for line in ('x `npx\n', 'x \\`npx\\`\n', 'x <b> `npx`\n', 'x | `npx`\n', 'x ``npx``\n', 'x `a` `npx\n', 'x `npx` `\n'):
            self.assertIn('AC-RUNNER', agent({'AGENTS.md': line}).ids(), line)
        self.assertEqual(gate.line_code_spans('`a` and `b`'), [(0, 3), (8, 11)])

    def test_the_root_file_still_tracks_no_fences(self):
        self.assertEqual(agent({'AGENTS.md': '- item:\n  ```bash\n  git fetch\n  ```\n'}).findings, [])
        self.assertIn('AC-AT-IMPORT', agent({'AGENTS.md': '```\n@node_modules/x\n```\n'}).ids())


class DashboardRound2(unittest.TestCase):
    @neg('WF-SPOOF')
    def test_no_other_workflow_reports_a_control_check_name(self):
        def spoof(files):
            rep = gate.Report()
            gate.check_name_spoofing(gate.MemTree(with_ci_baselines(files)), rep)
            return rep
        pr = 'name: pr\\non:\\n  pull_request:\\n    branches: [main]\\njobs:\\n  %s\\n'
        for job, wname in (('required:\\n    name: oc-sandbox dashboard-trusted / required\\n    runs-on: ubuntu-24.04', 'x'),
                           ('required:\\n    runs-on: ubuntu-24.04', 'oc-sandbox dashboard-trusted'),
                           ('required:\\n    name: oc-sandbox dashboard / required\\n    runs-on: ubuntu-24.04', 'x'),
                           ('\"oc-sandbox dashboard-trusted / required\":\\n    runs-on: ubuntu-24.04', 'x')):
            text = ('name: %s\\non:\\n  pull_request:\\n    branches: [main]\\njobs:\\n  %s\\n' % (wname, job)).replace('\\\\n', '\\n')
            rep = spoof({'.github/workflows/pr.yml': text})
            self.assertIn('WF-SPOOF', rep.ids(), job)
        # the owners may carry their names; an unreadable workflow cannot be checked and fails
        self.assertEqual(spoof({gate.WORKFLOW_PATH: GOOD, gate.TRUSTED_PATH: TRUSTED}).findings, [])
        rep = spoof({'.github/workflows/pr.yml': 'a: &x 1\\n'})
        self.assertIn('WF-SPOOF', rep.ids())
        spoofed_in_dashboard = GOOD.replace('name: oc-sandbox dashboard / required', 'name: oc-sandbox dashboard-trusted / required')
        self.assertIn('WF-SPOOF', spoof({gate.WORKFLOW_PATH: spoofed_in_dashboard}).ids())
        return rep

    def test_the_real_workflows_do_not_spoof(self):
        rep = gate.Report()
        gate.check_name_spoofing(gate.DirTree(ROOT), rep)
        self.assertEqual(rep.findings, [])

    def test_continued_lines_are_never_joined(self):
        self.assertEqual(gate.logical_lines('a \\\nb'), ['a \\', 'b'])

    def test_checkout_pin_is_one_constant_pair(self):
        for tag in ('v7.0.0', 'v1.0.0', 'v7.0.1-rc'):
            text = GOOD.replace('# ' + gate.CHECKOUT_PIN[2], '# ' + tag)
            self.assertIn('WF-USES', wf(text).ids(), tag)
        self.assertEqual(wf(GOOD).findings, [])
        self.assertIn('WT-CHECKOUT', wt(TRUSTED.replace('# ' + gate.CHECKOUT_PIN[2], '# v1.0.0')).ids())

    def test_trusted_runner_is_exact(self):
        for runner in ('ubuntu-latest', 'ubuntu-selfhosted-pool', 'self-hosted', 'ubuntu-22.04'):
            self.assertIn('WT-PARSE', wt(TRUSTED.replace('runs-on: ubuntu-24.04', 'runs-on: ' + runner)).ids(), runner)


class TrustedRound2(unittest.TestCase):
    def test_the_fixture_passes(self):
        self.assertEqual(wt(TRUSTED).findings, [])

    def test_seven_judges_and_the_exact_lock_review_line(self):
        self.assertEqual(len(gate.TRUSTED_JUDGES), 7)
        self.assertEqual(gate.trusted_judge_line('lock-review'),
                         '/usr/bin/python3 -I -B tools/dashboard/gate.py lock-review --base-rev "$MAIN_SHA" --rev "$MERGE_SHA"')
        line = gate.trusted_judge_line('lock-review')
        self.assertIn('WT-JUDGE', wt(TRUSTED.replace('          ' + line + '\\n', '').replace('          ' + line + '\n', '')).ids())
        for bad in (line + ' --today 2026-12-01', line.replace('--base-rev "$MAIN_SHA" ', ''), line + ' || true'):
            self.assertIn('WT-JUDGE', wt(TRUSTED.replace(line, bad)).ids(), bad)

    def test_no_shell_date_line_and_no_today_option(self):
        today = 'TODAY="$(date -u +%F)"'
        self.assertIn('WT-RUN', wt(TRUSTED.replace('          ' + gate.trusted_judge_line('exact-pins'), '          ' + today + '\n          ' + gate.trusted_judge_line('exact-pins'), 1)).ids())
        self.assertIn('WT-JUDGE', wt(TRUSTED.replace(gate.trusted_judge_line('svelte-docs'), gate.trusted_judge_line('svelte-docs') + ' --today "$TODAY"')).ids())

    @neg('WT-FORBIDDEN')
    def test_no_token_anywhere_in_the_trusted_job(self):
        """Round 4 (re-review 3, N3): the trusted job holds no token at all; the unauthenticated tag lookup is skipped by `workflow-pin --no-tag-lookup`."""
        run_step = '        env:\n          GH_TOKEN: ${{ github.token }}\n        run: |\n'
        self.assertNotIn(run_step, TRUSTED)
        bad = {
            'the round-3 form on the run step': TRUSTED.replace('        run: |\n', run_step, 1),
            'another secret': TRUSTED.replace('        run: |\n', run_step.replace('github.token', 'secrets.TOKEN'), 1),
            'another expression': TRUSTED.replace('        run: |\n', run_step.replace('github.token', 'github.event.pull_request.title'), 1),
            'literal': TRUSTED.replace('        run: |\n', run_step.replace('${{ github.token }}', 'abc'), 1),
            'other name': TRUSTED.replace('        run: |\n', run_step.replace('GH_TOKEN', 'GITHUB_TOKEN'), 1),
            'job level': TRUSTED.replace("      GIT_CONFIG_NOSYSTEM: '1'\n", "      GIT_CONFIG_NOSYSTEM: '1'\n      GH_TOKEN: ${{ github.token }}\n"),
            'on the checkout': TRUSTED.replace('        uses: actions/checkout', '        env:\n          GH_TOKEN: ${{ github.token }}\n        uses: actions/checkout'),
        }
        rep = None
        for label, text in bad.items():
            rep = wt(text)
            self.assertIn('WT-FORBIDDEN', rep.ids(), label)
        return rep

    @neg('WT-CONCURRENCY')
    def test_an_edit_queues_instead_of_cancelling(self):
        rep = wt(TRUSTED.replace('cancel-in-progress: false', 'cancel-in-progress: true'))
        self.assertIn('WT-CONCURRENCY', rep.ids())
        self.assertIn('WT-CONCURRENCY', wt(TRUSTED.replace('      cancel-in-progress: false\n', '')).ids())
        self.assertEqual(wt(TRUSTED).findings, [])
        return rep

    def test_backslash_continuations_are_refused(self):
        line = gate.trusted_judge_line('register')
        text = TRUSTED.replace(line, line.replace('gate.py register', 'gate.py \\\n          register'))
        self.assertIn('WT-RUN', wt(text).ids())

    def test_the_token_is_read_from_gh_token_first(self):
        import inspect
        self.assertIn("os.environ.get('GH_TOKEN') or os.environ.get('GITHUB_TOKEN')", inspect.getsource(gate._command_workflow_pin))


class ExtraFilesCheck(unittest.TestCase):
    LINE = (DOCKER_HEAD % '--network=none ' + '-v $RUNNER_TEMP/app:/app:ro -v $RUNNER_TEMP/manifest:/manifest:ro -v $RUNNER_TEMP/pins:/pins:ro '
            'dashboard-userspace:ci /bin/sh /pins/extra-files.sh')

    def with_step(self, line):
        return GOOD.replace('      - name: Cleanup', '      - name: Extra files\n        run: ' + line + '\n      - name: Cleanup')

    def test_the_exact_line_passes_as_the_last_package_code_container(self):
        self.assertEqual(wf(self.with_step(self.LINE)).findings, [])

    @neg('WF-DOCKER-FLAGS')
    def test_every_variant_fails(self):
        variants = {
            'writable app': self.LINE.replace('/app:ro', '/app'),
            'writable pins': self.LINE.replace('/pins:ro', '/pins'),
            'writable manifest': self.LINE.replace('/manifest:ro', '/manifest'),
            'no manifest mount': self.LINE.replace('-v $RUNNER_TEMP/manifest:/manifest:ro ', ''),
            'extra mount': self.LINE.replace('dashboard-userspace:ci', '-v $RUNNER_TEMP/node:/opt/node:ro dashboard-userspace:ci'),
            'network': self.LINE.replace('--network=none ', ''),
            'other script': self.LINE.replace('extra-files.sh', 'other.sh'),
            'sh -c': self.LINE.replace('/bin/sh /pins/extra-files.sh', '/bin/sh -c /pins/extra-files.sh'),
            'bare sh': self.LINE.replace('/bin/sh /pins', 'sh /pins'),
            'bash': self.LINE.replace('/bin/sh', '/bin/bash'),
            'argument': self.LINE + ' --fix',
            'script from the app': self.LINE.replace('/pins/extra-files.sh', '/app/extra-files.sh'),
            'wrong destination': self.LINE.replace('$RUNNER_TEMP/pins:/pins:ro', '$RUNNER_TEMP/pins:/app/pins:ro'),
        }
        rep = None
        for label, line in variants.items():
            rep = wf(self.with_step(line))
            self.assertIn('WF-DOCKER-FLAGS', rep.ids(), label)
        return rep


class DockerCleanupLine(unittest.TestCase):
    def test_cleanup_succeeds_on_an_empty_list(self):
        self.assertEqual(gate.CLEANUP_LINE, '/usr/bin/docker ps -aq --filter label=dashboard-run=$GITHUB_RUN_ID | /usr/bin/xargs -r /usr/bin/docker rm -f')
        self.assertIn('xargs -r', gate.CLEANUP_LINE)
        self.assertEqual(wf(GOOD).findings, [])

    def test_the_old_cleanup_line_is_refused(self):
        self.assertIn('WF-ORDER', wf(GOOD.replace(gate.CLEANUP_LINE, '/usr/bin/docker rm -f $(docker ps -aq --filter label=dashboard-run=$GITHUB_RUN_ID)')).ids())


FAKE_REVIEWER = pathlib.Path(__file__).resolve().parent / 'helpers' / 'fake_lock_review.py'


def fake_reviewer(exit_code, output=''):
    """A scratch directory for the record of the stand-in lock_review.py (tests/helpers/fake_lock_review.py) and the stand-in itself. Its
    behaviour travels in the head and base package-lock.json it is given (the `_fake_reviewer` key), so no code is written or registered."""
    d = pathlib.Path(box.make_scratch_dir('oc-box-scratch-'))
    return d, FAKE_REVIEWER, {'exit': exit_code, 'output': output, 'record': str(d / 'argv.json')}


def with_control(tree, control):
    """The same tree with the control in its package-lock.json (when it has one; base and head get the same key, so equal locks stay equal)."""
    files = {}
    for entry in tree.entries():
        data = tree.read(entry)
        if entry.path == gate.APP_LOCK and entry.mode in ('100644', '100755'):
            try:
                data = json.dumps({**json.loads(data), '_fake_reviewer': control}).encode()
            except (ValueError, TypeError):
                pass                                                        # not a JSON object: the judge sees it as it is
        files[entry.path] = (entry.mode, data)
    return gate.MemTree(files)


POLICY = {'schema': 1, 'licences': ['MIT'], 'registry_keys': [{'keyid': 'a', 'key': 'k'}], 'exceptions': []}


def lr_trees(head_policy=None, base_policy=POLICY, lock_changed=False, head_has_policy=True):
    base = {gate.APP_LOCK: '{"a": 1}', gate.APP_PKG: '{}'}
    head = {gate.APP_LOCK: '{"a": 2}' if lock_changed else '{"a": 1}', gate.APP_PKG: '{}'}
    if base_policy is not None:
        base[gate.POLICY_PATH] = json.dumps(base_policy)
    if head_has_policy:
        head[gate.POLICY_PATH] = json.dumps(head_policy if head_policy is not None else base_policy or POLICY)
    return gate.MemTree(base), gate.MemTree(head)


class LockReview(unittest.TestCase):
    def run_lr(self, base, head, code=0, output=''):
        d, script, control = fake_reviewer(code, output)
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        rep = gate.Report()
        gate.run_lock_review(with_control(base, control), with_control(head, control), rep, '2026-12-02', script=script)
        argv = json.loads((d / 'argv.json').read_text()) if (d / 'argv.json').exists() else None
        return rep, argv

    def test_the_command_is_offline_ci_and_reads_head_as_data(self):
        base, head = lr_trees()
        rep, argv = self.run_lr(base, head)
        self.assertEqual(rep.findings, [])
        self.assertEqual(argv[:6], ['--offline', '--ci', '--today', '2026-12-02', '--policy', argv[5]])
        for forbidden in ('--online', '--full', '--explain', '--inform-out', '--write-stamp'):
            self.assertNotIn(forbidden, argv)
        self.assertEqual(argv[argv.index('--stamp') + 1], 'none')
        self.assertTrue(argv[argv.index('--lock') + 1].endswith('head/package-lock.json'))
        self.assertTrue(argv[argv.index('--base-lock') + 1].endswith('base/package-lock.json'))
        self.assertTrue(argv[argv.index('--base-policy') + 1].endswith('base/review-policy.json'))

    @neg('LR-BLOCK')
    def test_a_block_is_a_finding(self):
        base, head = lr_trees(lock_changed=True)
        rep, _ = self.run_lr(base, head, 1, 'FAIL S-LOCK-INTEGRITY lock: fixed text')
        self.assertEqual([f[0] for f in rep.findings], ['LR-BLOCK'])
        self.assertIn('S-LOCK-INTEGRITY', rep.findings[0][2])
        return rep

    def test_could_not_check_is_exit_2(self):
        base, head = lr_trees()
        for code in (2, 3, 127):
            with self.assertRaises(gate.CannotCheck):
                self.run_lr(base, head, code, 'CANNOT-CHECK x')
        with self.assertRaises(gate.CannotCheck):
            gate.run_lock_review(base, head, gate.Report(), '2026-12-02', script=pathlib.Path('/nonexistent/lock_review.py'))

    @neg('LR-INPUT')
    def test_a_missing_head_policy_fails(self):
        base, head = lr_trees(head_has_policy=False)
        rep, argv = self.run_lr(base, head)
        self.assertEqual([f[0] for f in rep.findings], ['LR-INPUT'])
        self.assertIsNone(argv)
        return rep

    @neg('LR-POLICY-WIDEN')
    def test_a_policy_plus_lock_change_cannot_widen(self):
        record = {'name': 'a', 'version': '1.0.0', 'rule': 'age', 'reason': 'fix-forward', 'expiry': '2026-12-20'}
        wider = (dict(POLICY, licences=['MIT', 'GPL-3.0-only']),
                 dict(POLICY, registry_keys=[{'keyid': 'a', 'key': 'k'}, {'keyid': 'b', 'key': 'other'}]),
                 dict(POLICY, registry_keys=[{'keyid': 'a', 'key': 'rotated'}]),
                 dict(POLICY, exceptions=[record]))
        rep = None
        for head_policy in wider:
            base, head = lr_trees(head_policy, lock_changed=True)
            rep, _ = self.run_lr(base, head)
            self.assertIn('LR-POLICY-WIDEN', rep.ids())
        base, head = lr_trees(dict(POLICY, licences=[]), lock_changed=True)
        self.assertEqual(self.run_lr(base, head)[0].findings, [])      # narrowing is not widening
        return rep

    def test_a_policy_only_pr_may_widen_with_a_notice(self):
        record = {'name': 'a', 'version': '1.0.0', 'rule': 'age', 'reason': 'fix-forward', 'expiry': '2026-12-20'}
        licence_record = dict(record, rule='licence', reason='licence-reviewed')
        for head_policy in (dict(POLICY, registry_keys=[{'keyid': 'a', 'key': 'rotated'}]), dict(POLICY, exceptions=[record]),
                            dict(POLICY, exceptions=[licence_record])):
            base, head = lr_trees(head_policy)
            rep, argv = self.run_lr(base, head)
            self.assertEqual(rep.findings, [])
            self.assertTrue(any(n.startswith('policy-only change: ') for n in rep.notices), rep.notices)
            self.assertIn('NOTICE policy-only change', ' '.join(rep.lines()))
        base, head = lr_trees()
        rep, _ = self.run_lr(base, head)
        self.assertEqual((rep.findings, rep.notices), ([], []))        # no change, no notice

    def test_a_stamp_or_package_json_change_also_counts_as_more_than_the_policy(self):
        base, head = lr_trees(dict(POLICY, licences=['MIT', 'ISC']))
        head = gate.MemTree({**{e.path: head.read(e) for e in head.entries()}, gate.APP_PKG: '{"name": "x"}'})
        self.assertIn('LR-POLICY-WIDEN', self.run_lr(base, head)[0].ids())

    def test_a_bootstrap_head_without_a_base_policy_is_not_compared(self):
        base, head = lr_trees(dict(POLICY, licences=['MIT', 'ISC']), base_policy=None)
        rep, argv = self.run_lr(base, head)
        self.assertEqual(rep.findings, [])
        self.assertNotIn('--base-policy', argv)

    def test_heads_own_reviewer_is_never_run(self):
        import inspect
        source = inspect.getsource(gate.run_lock_review)
        self.assertIn("REPO_ROOT / 'tools' / 'dashboard' / 'lock_review.py'", source)
        self.assertNotIn('head.read(', source.split('def put')[0])


class SvelteDocsNotices(unittest.TestCase):
    def test_notices_are_passed_in_and_printed(self):
        import types
        stub = types.ModuleType('svelte_docs_stub')
        seen = {}

        def check(root, **kw):
            seen.update(kw)
            kw['notices'].append('patch drift: svelte 5.59.1 to 5.59.2')
            return []
        stub.gate_check = check
        old = gate.load_svelte_docs
        gate.load_svelte_docs = lambda: stub
        self.addCleanup(lambda: setattr(gate, 'load_svelte_docs', old))
        rep = gate.Report()
        gate.run_svelte_docs(gate.MemTree({gate.SVELTE_DOCS_DIR + '/manifest.json': '{}'}), rep, '/repo', 'abc', '2026-12-02')
        self.assertEqual(rep.findings, [])
        self.assertIn('NOTICE patch drift: svelte 5.59.1 to 5.59.2', rep.lines())
        self.assertEqual(seen['today'], '2026-12-02')


class RealRepositoryFiles(unittest.TestCase):
    """Every judge over the files of this working tree (not fixtures), so drift between the workflows and gate.py fails the suite."""

    def judge(self, argv):
        rep, code = gate.run(gate.build_parser().parse_args(argv))
        self.assertIsNone(code)
        return rep

    def setUp(self):
        old = gate.fetch_json
        gate.fetch_json = lambda url, token=None: {'object': {'type': 'commit', 'sha': gate.CHECKOUT_PIN[1]}}
        self.addCleanup(lambda: setattr(gate, 'fetch_json', old))

    def test_the_workflows_and_templates_exist_and_pass_workflow_pin(self):
        for path in (gate.WORKFLOW_PATH, gate.TRUSTED_PATH, gate.TEMPLATE_PATH, gate.TRUSTED_TEMPLATE_PATH):
            self.assertTrue((ROOT / path).is_file(), path + ' is missing')
        rep = self.judge(['workflow-pin', '--dir', str(ROOT)])
        self.assertEqual(rep.findings + rep.unchecked, [])

    def test_every_judge_passes_over_the_working_tree(self):
        for argv in (['agent-config'], ['exact-pins'], ['register'], ['svelte-docs'], ['plan', '--base-dir', str(ROOT)]):
            rep = self.judge(argv + ['--dir', str(ROOT)])
            self.assertEqual(rep.findings + rep.unchecked, [], argv)

    def test_the_trusted_judges_pass_as_the_workflow_runs_them(self):
        """lock-review (main's reviewer over head's files) on the working tree as both base and head."""
        rep = self.judge(['lock-review', '--dir', str(ROOT), '--base-dir', str(ROOT)])
        self.assertEqual(rep.findings + rep.unchecked, [])

    def test_the_trusted_workflow_runs_exactly_the_judges_of_the_cli(self):
        text = (ROOT / gate.TRUSTED_PATH).read_text()
        for name in gate.TRUSTED_JUDGES:
            self.assertIn(gate.trusted_judge_line(name), text)
        parser = gate.build_parser()
        for name in gate.TRUSTED_JUDGES:
            self.assertIn(name, next(a for a in parser._actions if a.dest == 'command').choices)


if __name__ == '__main__':
    unittest.main()
