"""The rule-ID meta-test, the command line, and the properties that hold for the whole of gate.py."""
import inspect
import shutil
import pathlib
import re
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import box, gate  # noqa: E402
from tools.dashboard.tests import gate_support  # noqa: E402
from tools.dashboard.tests.gate_support import CASES, neg, uncovered_rules  # noqa: E402
# Importing the test modules registers their negative cases.
from tools.dashboard.tests import test_gate_cache_record, test_gate_paths, test_gate_pins, test_gate_review1, test_gate_round2, test_gate_round3, test_gate_round4, test_gate_round5, test_gate_round6, test_gate_round7, test_gate_round8, test_gate_round9, test_gate_round10, test_gate_round11, test_gate_round12, test_gate_round15, test_gate_round17, test_gate_round18, test_gate_round21, test_gate_round22, test_gate_round24, test_gate_round25, test_gate_round26, test_gate_round27, test_gate_round28, test_gate_round29, test_gate_round30, test_gate_round31, test_gate_round32, test_gate_round33, test_gate_round34, test_gate_round35, test_gate_round37, test_gate_refactor_equivalence, test_gate_option_paths, test_gate_workflows  # noqa: E402,F401

GATE = ROOT / 'tools' / 'dashboard' / 'gate.py'


def cli(*args, cwd=None):
    proc = box.run_program(['/usr/bin/python3', '-I', '-B', str(GATE), *args], cwd=cwd, capture_output=True, text=True,
                          env={'PATH': '/usr/bin:/bin'})
    return proc.returncode, proc.stdout, proc.stderr


class RuleIdMeta(unittest.TestCase):
    def test_every_rule_id_has_a_negative_case(self):
        self.assertEqual(uncovered_rules(gate.RULES, CASES), [], 'rule IDs without a negative test')

    def test_the_meta_test_fails_when_a_rule_has_no_test(self):
        rules = dict(gate.RULES)
        rules['XX-NEW-RULE'] = 'a rule that nobody tested'
        self.assertEqual(uncovered_rules(rules, CASES), ['XX-NEW-RULE'])
        without = {k: v for k, v in CASES.items() if k != 'AC-FENCE'}
        self.assertEqual(uncovered_rules(gate.RULES, without), ['AC-FENCE'])

    def test_every_case_is_a_real_test_method(self):
        for rule_id, fns in CASES.items():
            self.assertIn(rule_id, gate.RULES)
            for fn in fns:
                cls_name, _, name = fn.__qualname__.partition('.')
                cls = getattr(inspect.getmodule(fn), cls_name, None)
                self.assertTrue(isinstance(cls, type) and issubclass(cls, unittest.TestCase), fn.__qualname__)
                method = getattr(cls, name)
                self.assertIn(rule_id, getattr(method, 'rule_ids', ()), fn.__qualname__)
                self.assertFalse(getattr(method, '__unittest_skip__', False), fn.__qualname__ + ' is skipped')

    def test_unregistered_rule_ids_cannot_be_reported(self):
        with self.assertRaises(ValueError):
            gate.Report().fail('NOT-A-RULE', 'x', 'y')
        with self.assertRaises(ValueError):
            gate.rule('AC-FENCE', 'duplicate')

    def test_every_rule_in_the_source_is_registered_and_reported(self):
        source = (ROOT / 'tools/dashboard/gate.py').read_text()
        reported = set(re.findall(r'\.fail\(\s*(R_[A-Z0-9_]+)', source)) | set(re.findall(r"\.fail\(\s*'([A-Z]+-[A-Z0-9-]+)'", source))
        defined = {name: getattr(gate, name) for name in dir(gate) if re.fullmatch(r'R_[A-Z0-9_]+', name)}
        self.assertEqual(set(defined.values()), set(gate.RULES))
        for name, rule_id in defined.items():
            self.assertGreaterEqual(len(re.findall(r'\b%s\b' % name, source)), 2, name + ' is defined but never used')
        for name in reported:
            if name.startswith('R_'):
                self.assertIn(name, defined, name)
            else:
                self.assertIn(name, gate.RULES)


class FailurePrefix(unittest.TestCase):
    def test_every_failure_line_starts_with_the_fixed_prefix(self):
        rep = gate.Report()
        rep.fail('AC-FENCE', 'a\n::error::x\r‮', 'msg\n::error::y')
        for line in rep.lines():
            self.assertTrue(line.startswith('FAIL AC-FENCE '))
            self.assertEqual(len(line.splitlines()), 1)
            self.assertTrue(line.isascii())

    def test_cannot_check_is_not_a_pass(self):
        rep = gate.Report()
        rep.cannot('no git')
        self.assertEqual(rep.exit_code(), 2)
        rep.fail('AC-FENCE', 'x', 'y')
        self.assertEqual(rep.exit_code(), 1)


class CommandLine(unittest.TestCase):
    def tmp(self):
        d = tempfile.mkdtemp(prefix='gate-cli-')
        self.addCleanup(lambda: shutil.rmtree(d, ignore_errors=True))
        return pathlib.Path(d)

    def test_exit_0_and_1(self):
        d = self.tmp()
        for name, payload in gate_support.sonar_mirror_fixture().items():
            leaf = d / name
            leaf.parent.mkdir(exist_ok=True, parents=True)
            leaf.write_bytes(payload)
        (d / 'AGENTS.md').write_text('Plain.\n')
        code, out, _ = cli('agent-config', '--dir', str(d))
        self.assertEqual((code, out.strip()), (0, 'OK agent-config'))
        (d / 'apps').mkdir()
        (d / 'apps' / 'CLAUDE.md').write_text('x')
        code, out, _ = cli('agent-config', '--dir', str(d))
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("FAIL AC-INSTR-MD 'apps/CLAUDE.md'"))

    def test_exit_2_for_a_bad_rev_a_missing_repo_and_no_template(self):
        self.assertEqual(cli('agent-config', '--rev', 'no-such-rev-xyz')[0], 2)
        self.assertEqual(cli('agent-config', '--repo', '/nonexistent-repo-for-gate', '--rev', 'HEAD')[0], 2)
        d = self.tmp()
        (d / '.github' / 'workflows').mkdir(parents=True)
        (d / '.github' / 'workflows' / 'dashboard.yml').write_text('name: x\non:\n  pull_request:\n    branches: [main]\npermissions: {}\njobs: {}\n')
        (d / gate.CI_BASELINES_PATH).write_bytes(gate_support.CI_BASELINES)
        code, out, _ = cli('workflow-pin', '--dir', str(d), '--template', str(d / 'missing.template'))
        self.assertEqual(code, 2)
        self.assertIn('CANNOT-CHECK', out)

    def test_truncated_list_is_exit_2(self):
        old = gate.Git.run

        class Fake(gate.GitTree):
            pass
        tree = gate.GitTree(gate_support.scratch_repo_of(self, files={'a.txt': 'x\n', 'b/c.txt': 'y\n'}), 'HEAD')
        self.addCleanup(tree.close)
        orig = gate.Git.run

        def fake_run(self, *args, **kw):
            proc = orig(self, *args, **kw)
            if args and args[0] == 'ls-tree':
                proc.stdout = proc.stdout[:-5]
            return proc
        gate.Git.run = fake_run
        try:
            with self.assertRaises(gate.CannotCheck):
                tree.entries()
        finally:
            gate.Git.run = old

    def test_plan_prints_and_writes_outputs(self):
        d = self.tmp()
        out_file = d / 'out.txt'
        summary = d / 'summary.md'
        # --dir/--base-dir: the container cannot read git objects of this worktree (its .git points outside the mount)
        code, out, _ = cli('plan', '--base-dir', str(ROOT), '--dir', str(ROOT), '--output', str(out_file), '--summary', str(summary))
        self.assertEqual(code, 0)
        self.assertIn('PLAN t_dep=false', out)
        self.assertEqual(out_file.read_text().splitlines()[0], 't_dep=false')
        self.assertIn('### dashboard plan', summary.read_text())

    def test_real_head_passes_the_other_judges(self):
        for command in ('exact-pins', 'register', 'svelte-docs'):
            code, out, _ = cli(command, '--dir', str(ROOT), '--today', '2026-12-02')
            self.assertEqual(code, 0, (command, out))

    def test_workflow_template_command(self):
        d = self.tmp()
        src = d / 'dashboard.yml'
        src.write_text(gate_support.good_dashboard_yml())
        code, out, _ = cli('workflow-template', '--source', str(src))
        self.assertEqual(code, 0)
        self.assertEqual(out, gate.mask_workflow(gate_support.good_dashboard_yml())[0])
        self.assertNotIn(gate_support.SHA, out)

    def test_workflow_pin_through_the_command_line_uses_the_given_templates(self):
        d = self.tmp()
        (d / '.github' / 'workflows').mkdir(parents=True)
        text = gate_support.good_dashboard_yml()
        (d / '.github' / 'workflows' / 'dashboard.yml').write_text(text)
        (d / gate.CI_BASELINES_PATH).write_bytes(gate_support.CI_BASELINES)
        (d / 'tools' / 'dashboard').mkdir(parents=True)
        template = d / 'tools' / 'dashboard' / 'dashboard.yml.template'
        template.write_text(gate.mask_workflow(text)[0] + '# drift\n')
        args = gate.build_parser().parse_args(['workflow-pin', '--dir', str(d), '--template', str(template), '--trusted-template', str(d / 'none.template')])
        old = gate.fetch_json
        gate.fetch_json = lambda url, token=None: {'object': {'type': 'commit', 'sha': gate_support.SHA}}
        self.addCleanup(lambda: setattr(gate, 'fetch_json', old))
        rep, _ = gate.run(args)
        self.assertEqual(rep.exit_code(), 1)
        self.assertEqual([f[0] for f in rep.findings], ['WF-TEMPLATE'])
        template.write_text(gate.mask_workflow(text)[0])
        rep, _ = gate.run(args)
        self.assertEqual((rep.exit_code(), rep.findings), (0, []))
        register = gate.judge_line('base', 'register')
        next_text = text.replace(register, register + '\n          ' + gate.judge_line('base', 'cache-record'), 1)
        next_text = next_text.replace('timeout-minutes: 5', 'timeout-minutes: 6')
        (template.parent / 'dashboard.yml.template.next').write_text(gate.mask_workflow(next_text)[0])
        (d / '.github' / 'workflows' / 'dashboard.yml').write_text(next_text)
        rep, _ = gate.run(args)
        self.assertEqual(rep.findings, [])


class WholeFileProperties(unittest.TestCase):
    SOURCE = (ROOT / 'tools/dashboard/gate.py').read_text()

    def test_no_bare_command_name_in_any_host_argv(self):
        self.assertEqual(gate.GIT, '/usr/bin/git')
        self.assertNotRegex(self.SOURCE, r"\[\s*'git'")
        self.assertNotRegex(self.SOURCE, r"\[\s*\"git\"")
        self.assertNotIn("shell=True", self.SOURCE)
        for match in re.finditer(r'subprocess\.(run|Popen|check_output|call)\(([^\n]*)', self.SOURCE):
            self.assertTrue('self.git.argv' in match.group(2) or 'self.argv' in match.group(2) or match.group(2).startswith('argv,'), match.group(0))
        for match in re.finditer(r"argv = \[('[^']*')", self.SOURCE):
            self.assertTrue(match.group(1).startswith("'/usr/bin/"), match.group(0))

    def test_the_source_holds_no_suppression_word(self):
        for path in ('tools/dashboard/gate.py', 'tools/dashboard/tests/gate_support.py', 'tools/dashboard/tests/test_gate_paths.py',
                     'tools/dashboard/tests/test_gate_pins.py', 'tools/dashboard/tests/test_gate_workflows.py', 'tools/dashboard/tests/test_gate_zmeta.py'):
            self.assertNotIn('no' + 'sonar', (ROOT / path).read_text().casefold(), path)

    def test_standard_library_only(self):
        import ast
        tree = ast.parse(self.SOURCE)
        stdlib = set(sys.stdlib_module_names)
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name.split('.')[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                names = [(node.module or '').split('.')[0]]
            for n in names:
                self.assertTrue(n in stdlib or n == 'tools', n)

    def test_no_clock_is_read(self):
        for needle in ('time.time(', 'date.today', 'utcnow', 'time.gmtime', 'time.localtime', 'time.strftime'):
            self.assertNotIn(needle, self.SOURCE)
        self.assertEqual(self.SOURCE.count('datetime.datetime.now('), 1)     # the one clock read, inside utc_today
        body = self.SOURCE[self.SOURCE.index('def utc_today'):self.SOURCE.index('def parse_iso_day')]
        self.assertIn('datetime.datetime.now(', body)

    def test_five_constants_wording(self):
        self.assertNotIn('three constants', self.SOURCE)
        self.assertNotIn('module hash', self.SOURCE)
        self.assertIn('the five constants', self.SOURCE)

    def test_the_real_tree_passes_the_whole_agent_config_once_integrated(self):
        """With the Sonar edit applied (S7) and no stray files, the tree under test passes agent-config entirely."""
        tree = gate.DirTree(ROOT)
        rep = gate.Report()
        try:
            gate.agent_config(tree, rep)
        finally:
            tree.close()
        self.assertEqual((ROOT / '.sonarcloud.properties').read_bytes(), gate_support.live_sonar_properties())
        self.assertEqual(rep.findings, [])


if __name__ == '__main__':
    unittest.main()
