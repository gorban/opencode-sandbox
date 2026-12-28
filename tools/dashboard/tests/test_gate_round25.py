"""Regression tests for S4 round 25 (an external review finding on PR 235 at 584e29d).

G-P1-1: `dashboard.yml` passes the relative `--repo head`; `Git` kept it as given, the executor refuses a relative repository, so `gate` exited
2 on every PR. `Git` now makes the path absolute once, and `run` makes every path argument absolute once (a link is still refused by the guard).
The tests run gate.py with a relative `--repo` and each workflow command line as written, against a scratch repository, so the suite catches it.
"""
import os
import pathlib
import re
import shlex
import shutil
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tools.dashboard import box, gate  # noqa: E402
from tools.dashboard.tests import gate_support  # noqa: E402
from tools.dashboard.tests.test_gate_round6 import AsciiAndAnchors, _regex_parser  # noqa: E402

from tools.dashboard.tests.test_gate_round15 import ANALYSIS, ANALYSIS_PATH  # noqa: E402
from tools.dashboard.tests.test_gate_round17 import NEXT_PATH, TEMPLATE, TEMPLATE_PATH  # noqa: E402
from tools.dashboard.tests.test_gate_round24 import BASELINES, COVERAGE, PR  # noqa: E402

GATE = ROOT / 'tools' / 'dashboard' / 'gate.py'
WORKFLOWS = ROOT / '.github' / 'workflows'
MINIMAL = gate_support.sonar_mirror_fixture() | {'AGENTS.md': 'Plain text.\n', '.gitignore': 'x\n'}


def head_sha(repo):
    return box.run_git_writer(repo, ['rev-parse', 'HEAD'], timeout=60).stdout.decode().strip()


class RelativeRepository(unittest.TestCase):
    def setUp(self):
        self.repo = gate_support.scratch_repo_of(self, files=MINIMAL)
        self.top = os.path.dirname(self.repo)
        self.previous = os.getcwd()
        os.chdir(self.top)
        self.addCleanup(os.chdir, self.previous)

    def run_in_process(self, *argv):
        rep, status = gate.run(gate.build_parser().parse_args(list(argv)))
        return rep, status

    def test_git_makes_the_path_absolute_once(self):
        git = gate.Git('repo')
        self.assertEqual(git.repo, self.repo)
        self.assertTrue(os.path.isabs(git.repo))
        self.assertEqual(gate.Git(self.repo).repo, self.repo)

    def test_a_relative_repo_is_judged_not_refused(self):
        rep, status = self.run_in_process('agent-config', '--repo', 'repo', '--rev', 'HEAD')
        self.assertIsNone(status)
        self.assertEqual(rep.unchecked, [], rep.unchecked)
        self.assertEqual((rep.findings, rep.exit_code()), ([], 0))

    def test_gate_py_with_a_relative_repo_exits_zero(self):
        for judge in ('agent-config', 'exact-pins', 'register'):
            with self.subTest(judge):
                proc = box.run_program(['/usr/bin/python3', '-I', '-B', str(GATE), judge, '--repo', 'repo', '--rev', 'HEAD'], cwd=self.top,
                                       capture_output=True, text=True, env={'PATH': '/usr/bin:/bin'})
                self.assertNotIn('CANNOT-CHECK', proc.stdout, proc.stdout)
                self.assertIn(proc.returncode, (0, 1), proc.stdout)

    def test_every_path_argument_is_made_absolute(self):
        args = gate.build_parser().parse_args(['plan', '--repo', 'a', '--dir', 'b', '--base-dir', 'c', '--root', 'd', '--lock', 'e', '--manifest-out', 'f',
                                               '--summary', 'g', '--output', 'h', '--source', 'i', '--out', 'j', '--template', 'k', '--template-next', 'l',
                                               '--trusted-template', 'm', '--trusted-template-next', 'n',
                                               '--head-repo', 'o', '--base-repo', 'p'])
        gate.absolute_arguments(args)
        for name in gate.PATH_ARGUMENTS:
            value = vars(args)[name]
            self.assertTrue(os.path.isabs(value), (name, value))
            self.assertEqual(value, os.path.join(self.top, os.path.basename(value)))
        untouched = gate.absolute_arguments(gate.build_parser().parse_args(['plan']))
        self.assertEqual([vars(untouched)[n] for n in gate.PATH_ARGUMENTS], [None] * len(gate.PATH_ARGUMENTS))
        self.assertEqual(vars(untouched)['rev'], None)

    def test_a_relative_directory_argument_still_works(self):
        rep, status = self.run_in_process('agent-config', '--dir', 'repo')
        self.assertEqual((rep.unchecked, rep.findings), ([], []))

    def test_a_repository_reached_through_a_link_is_still_refused(self):
        os.symlink(self.repo, os.path.join(self.top, 'link'))
        rep, status = self.run_in_process('agent-config', '--repo', 'link', '--rev', 'HEAD')
        self.assertTrue(rep.unchecked, 'refused, not judged')
        self.assertEqual(rep.findings, [])


class TheWorkflowCommandLines(unittest.TestCase):
    """The lines of dashboard.yml (the judges run from base over `--repo head`) and of dashboard-trusted.yml, as written, against a scratch
    repository. The executor runs python only for the lane's own gate.py, so the one word that differs from the workflow is the path of that
    script; every argument (the relative `--repo head`, the revisions, the flags) is the workflow's, and the current directory is the one that
    holds `head`, as on the runner."""

    @classmethod
    def lines(cls, text, pattern):
        found = []
        for line in text.split('\n'):
            stripped = line.strip()
            if stripped.startswith('run: '):
                stripped = stripped[len('run: '):]
            if re.match(pattern, stripped):
                found.append(stripped)
        return found

    def setUp(self):
        repo = gate_support.scratch_repo_of(self)
        self.top = os.path.dirname(repo)
        os.rename(repo, os.path.join(self.top, 'head'))
        self.sha = head_sha(os.path.join(self.top, 'head'))
        self.summary = os.path.join(self.top, 'summary.md')
        self.env = {'PATH': '/usr/bin:/bin', 'HEAD': self.sha, 'BASE': self.sha, 'MERGE_SHA': self.sha, 'MAIN_SHA': self.sha,
                    'GITHUB_STEP_SUMMARY': self.summary, 'RUNNER_TEMP': self.top, 'src': 'base'}

    def argv(self, line, extra=()):
        expanded = line.replace('$(git -C base rev-parse --verify HEAD)', self.sha)
        words = [re.sub(r'\$(\w+)', lambda m: self.env.get(m.group(1), m.group(0)), w) for w in shlex.split(expanded)]
        index = next(i for i, w in enumerate(words) if w.endswith('tools/dashboard/gate.py'))
        words[index] = str(GATE)
        return words + list(extra)

    def run_line(self, line, extra=(), cwd=None):
        words = self.argv(line, extra)
        self.assertEqual(words[:3], ['/usr/bin/python3', '-I', '-B'], line)
        return box.run_program(words, cwd=cwd or self.top, capture_output=True, text=True, env=self.env)

    # every line of dashboard.yml that runs gate.py with the relative `--repo head`: the judges run from base (6), the same judges run
    # from head in the bootstrap branch (6), the plan with its summary and output (2), the two `--toolchain-changed` lines, `policy-changed`
    # and the second plan of the `checks` job
    REPO_HEAD_LINES = 18

    def repo_head_lines(self):
        found = []
        for raw in (WORKFLOWS / 'dashboard.yml').read_text().split('\n'):
            if 'gate.py' in raw and '--repo head' in raw:
                line = raw[raw.index('/usr/bin/python3'):]
                found.append(line.split(' || ')[0].strip())
        return found

    def test_every_repo_head_line_of_dashboard_yml_is_run_as_written(self):
        lines = self.repo_head_lines()
        self.assertEqual(len(lines), self.REPO_HEAD_LINES, 'a new line of dashboard.yml with `--repo head` must be counted here\n' + '\n'.join(lines))
        words = [shlex.split(l) for l in lines]
        judges = {w[next(i for i, x in enumerate(w) if x.endswith('gate.py')) + 1] for w in words}
        self.assertEqual(judges, {'agent-config', 'exact-pins', 'workflow-pin', 'register', 'svelte-docs', 'plan', 'policy-changed'})
        self.assertEqual(sum(1 for l in lines if '--toolchain-changed' in l), 2)
        self.assertEqual(sum(1 for l in lines if '"$src/tools/dashboard/gate.py"' in l), 2)
        self.assertEqual(sum(1 for l in lines if ' head/tools/dashboard/gate.py' in l), 6 + 1)
        for line in lines:
            with self.subTest(line):
                extra = ['--no-tag-lookup'] if ' workflow-pin ' in line else []        # the hosted job holds a token and asks api.github.com; this host has none
                proc = self.run_line(line, extra)
                self.assertNotIn('CANNOT-CHECK', proc.stdout, proc.stdout)
                self.assertIn(proc.returncode, (0, 1), proc.stdout)

    def test_the_trusted_job_lines_have_no_relative_path_and_run(self):
        """dashboard-trusted.yml runs `tools/dashboard/gate.py <judge> --rev "$MERGE_SHA"` from the main checkout, with no path argument; run
        here against the scratch repository by naming it with an absolute `--repo`."""
        text = (WORKFLOWS / 'dashboard-trusted.yml').read_text()
        lines = self.lines(text, r'/usr/bin/python3 -I -B tools/dashboard/gate\.py ')
        self.assertEqual(len(lines), 7, lines)
        for line in lines:
            self.assertNotRegex(line, r'--(repo|dir|base-dir|root|lock|output|manifest-out|template)\b', line)
            if ' lock-review ' in line:
                continue                                    # lock-review reads apps/dashboard files: covered by its own tests
            with self.subTest(line):
                proc = self.run_line(line, ['--repo', os.path.join(self.top, 'head')] + (['--summary', self.summary] if ' svelte-docs ' in line else []))
                self.assertNotIn('CANNOT-CHECK', proc.stdout, proc.stdout)
                self.assertIn(proc.returncode, (0, 1), proc.stdout)

def nested_repeats(pattern):
    """True when an unbounded repeat of the parsed pattern contains another unbounded repeat (a nested quantifier: the shape of catastrophic
    backtracking when the two can match the same text)."""
    parser = _regex_parser()
    try:
        tree = parser.parse(pattern)
    except re.error:
        return False

    def unbounded(op, av):
        return str(op) in ('MAX_REPEAT', 'MIN_REPEAT') and av[1] >= parser.MAXREPEAT

    def has_repeat(node):
        if isinstance(node, parser.SubPattern):
            for op, av in node.data:
                if unbounded(op, av) or has_repeat(av):
                    return True
        elif isinstance(node, (list, tuple)):
            return any(has_repeat(item) for item in node)
        return False

    def find(node):
        if isinstance(node, parser.SubPattern):
            for op, av in node.data:
                if unbounded(op, av) and has_repeat(av[2]):
                    return True
                if find(av):
                    return True
        elif isinstance(node, (list, tuple)):
            return any(find(item) for item in node)
        return False
    return find(tree)


class Backtracking(unittest.TestCase):
    """S-P2-1: `exact_line_problems` matched a line with a repeated group that has two ways to match the same text (exponential on
    `'a=b=c ' * 30 + '!'`), in the job that runs for a fork's pull request. The pattern is now linear, and every regular expression of gate.py
    is scanned for an unbounded repeat inside an unbounded repeat; each one that remains is listed with the reason it cannot blow up."""

    def test_a_hostile_run_line_is_judged_in_linear_time(self):
        import time
        for hostile in ('a=b=c ' * 200 + '!', 'a="" ' * 200 + '!', 'A=' + 'x' * 5000 + ' ' + '=' * 5000, '"' * 5000, 'a=b ' * 2000 + 'git', ' ' * 5000 + 'x'):
            start = time.monotonic()
            problems, name = gate.exact_line_problems(hostile)
            self.assertLess(time.monotonic() - start, 0.5, hostile[:20])
            self.assertTrue(problems)

    def test_the_whole_trusted_check_is_fast_on_a_hostile_run_line(self):
        import time
        text = (WORKFLOWS / 'dashboard-trusted.yml').read_text()
        lines = text.split('\n')
        index = next(i for i, l in enumerate(lines) if l.strip().startswith('git fetch'))
        lines[index] = lines[index][:len(lines[index]) - len(lines[index].lstrip())] + 'a=b=c ' * 200 + '!'
        rep = gate.Report()
        head = gate.MemTree({gate.TRUSTED_PATH: '\n'.join(lines)})
        start = time.monotonic()
        gate.check_trusted_workflow(head, rep, None, skip_tags=True)
        self.assertLess(time.monotonic() - start, 2.0)

    def test_the_git_start_is_recognised_as_before(self):
        for line in ('git status', '/usr/bin/git status', 'A=1 git status', 'A=1 B="x y" /usr/bin/git x', 'a=b=c git', 'A="x y"   git log'):
            self.assertTrue(gate.starts_with_git(line), line)
        for line in ('echo git', 'gitx', 'A=1 echo git', 'A="x', '', 'python3 x', 'A= git x'[:0] + 'echo'):
            self.assertFalse(gate.starts_with_git(line), line)

    def test_the_old_pattern_is_the_one_that_blows_up(self):
        """The shape the scanner must see: a repeated group of a repeated group."""
        self.assertTrue(nested_repeats(r'^(\S+=("[^"]*"|\S*)\s+)*(\S*/)?git\b'))
        self.assertTrue(nested_repeats(r'(a+)+b'))
        self.assertFalse(nested_repeats(r'[^\s=]+=(?:"[^"\n]*"|[^\s"]*)\s+'))
        self.assertFalse(nested_repeats(r'(?:\S*/)?git\b'))

    # pattern -> why it cannot take exponential time. Each is a repeat of a group whose alternatives are disjoint in their first character
    # or whose body is a single character class with no overlap with what follows, or the text it reads is bounded or fixed by earlier checks.
    NESTED_OK = {
        r'(?:[A-Za-z0-9_./~+$]|-(?=[A-Za-z0-9_./~+]))[A-Za-z0-9_./~+*$=-]*(?: [A-Za-z0-9_./~+*$=-]+)*':
            'the repeated group starts with a literal space and its body is a class that has no space: the iterations cannot overlap',
        r'v[0-9]+(?:\.[0-9]+)*(?:-[0-9A-Za-z.]+)?':
            'the repeated group starts with a literal dot and its body is digits: the iterations cannot overlap, and the line is one workflow line',
    }

    def test_every_pattern_with_a_nested_repeat_is_listed_with_its_reason(self):
        found = AsciiAndAnchors('test_no_digit_class_and_only_the_listed_dollars').patterns()
        hits = sorted(p for p in found if nested_repeats(p))
        self.assertEqual(hits, sorted(self.NESTED_OK), 'a nested unbounded repeat: judge it and list it with its reason\n' + '\n'.join(hits))

    OTHER_FILES = ('box.py', 'toolchain.py', 'lock_review.py', 'svelte_docs.py', 'generate.py', 'images.py', 'mcp_filter.py', 'supervisor.py', 'treehash.py')

    def test_report_the_other_modules_of_the_lane_that_have_a_nested_repeat(self):
        """Not an assertion (those files are other streams'): print the patterns with a nested unbounded repeat so the coordinator can pass them on."""
        import ast
        from tools.dashboard.tests.test_gate_round6 import _approximate
        calls = {'compile', 'match', 'search', 'fullmatch', 'findall', 'finditer', 'split', 'sub', 'subn'}
        print()
        for name in self.OTHER_FILES:
            path = ROOT / 'tools' / 'dashboard' / name
            if not path.exists():
                continue
            hits = set()
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) \
                        and node.func.value.id == 're' and node.func.attr in calls and node.args:
                    text = _approximate(node.args[0])
                    if text is not None and nested_repeats(text):
                        hits.add((node.lineno, text))
            for lineno, text in sorted(hits):
                print('NESTED-REPEAT %s:%d %s' % (name, lineno, text))


class TokensAreNeverShown(unittest.TestCase):
    """S-P2-3: a token with a line break made http.client raise InvalidHeader, whose text holds `Bearer <token>`, and the lookup put that text in
    the message that is printed. The token is validated before it is used (refused, not shown), the lookup reports the type of a failure only,
    and every message that `run` prints is stripped of the token of the environment."""
    SECRET = 'ghs_SUPERSECRETTOKEN1234567890'

    def test_a_token_with_a_break_or_a_space_or_a_control_character_is_refused_without_being_shown(self):
        for bad in (self.SECRET + '\nX-Injected: 1', self.SECRET + '\r\n', self.SECRET + ' extra', self.SECRET + '\x00', self.SECRET + 'é',
                    self.SECRET + '\t', ' ' + self.SECRET, self.SECRET + '"'):
            with self.subTest(repr(bad[-6:])):
                with self.assertRaises(gate.CannotCheck) as caught:
                    gate.fetch_json('https://api.github.com/repos/x/y', bad)
                self.assertNotIn('SUPERSECRET', str(caught.exception))
                with self.assertRaises(gate.CannotCheck):
                    gate.check_token(bad)

    def test_ordinary_tokens_are_accepted(self):
        for good in (self.SECRET, 'github_pat_11AAAAAAA0abcdefghijkl_mnopqrstuvwxyz0123456789', 'a-b.c_d~e+f/g=h', 'x'):
            self.assertEqual(gate.check_token(good), good)
        self.assertIsNone(gate.check_token(None))
        self.assertEqual(gate.check_token(''), '')

    def test_a_failed_lookup_reports_the_type_and_never_the_text(self):
        for exc in (ValueError("Invalid header value b'Bearer %s'" % self.SECRET), OSError('Bearer %s' % self.SECRET), KeyError(self.SECRET)):
            def fetch(url, token, exc=exc):
                raise exc
            rep = gate.Report()
            with self.assertRaises(gate.CannotCheck) as caught:
                gate.check_pin_tags([('actions/checkout', 'a' * 40, 'v1')], rep, self.SECRET, fetch)
            self.assertEqual(str(caught.exception), 'GitHub tag lookup failed: %s' % type(exc).__name__)
            self.assertNotIn('SUPERSECRET', str(caught.exception))

    def test_scrub_removes_a_bearer_value_and_reads_no_environment(self):
        # round 33: `redact` read the token variables to replace their values in a message, so a code scanner traced them to the print. `scrub`
        # keeps the Bearer rule and reads nothing from the environment.
        with mock.patch.dict(os.environ, {'GH_TOKEN': self.SECRET, 'GITHUB_TOKEN': 'other_token_value_123'}):
            text = gate.scrub("boom %s then Bearer abc.def and b'Bearer %s'" % ('plain', self.SECRET))
        self.assertNotIn('SUPERSECRET', text)
        self.assertNotIn('abc.def', text)
        self.assertIn('boom plain', text)
        self.assertFalse(hasattr(gate, 'redact'))
        self.assertFalse(hasattr(gate, 'TOKEN_ENVIRONMENT'))

    def test_only_run_reads_the_token_variables(self):
        import ast
        source = (ROOT / 'tools/dashboard/gate.py').read_text()
        tree = ast.parse(source)
        holders = set()
        for func in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
            for node in ast.walk(func):
                if isinstance(node, ast.Constant) and node.value in ('GH_TOKEN', 'GITHUB_TOKEN'):
                    holders.add(func.name)
        self.assertEqual(holders, {'_command_workflow_pin'})
        # and no read of the environment takes its name from a variable (a loop over the token names was the path the scanner followed)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'get' and ast.unparse(node.func.value) == 'os.environ':
                self.assertIsInstance(node.args[0], ast.Constant, ast.unparse(node))

    def test_what_run_prints_carries_no_token_whatever_raised(self):
        repo = gate_support.scratch_repo_of(self, files=MINIMAL)
        for raised, shown in ((RuntimeError('boom %s' % self.SECRET), 'internal error RuntimeError'),
                              (gate.CannotCheck('lookup failed: Bearer %s' % self.SECRET), 'lookup failed: Bearer ***')):
            with mock.patch.dict(os.environ, {'GH_TOKEN': self.SECRET}), mock.patch.object(gate, 'check_workflow_pin', side_effect=raised):
                rep, status = gate.run(gate.build_parser().parse_args(['workflow-pin', '--repo', repo, '--rev', 'HEAD', '--no-tag-lookup']))
            printed = '\n'.join(rep.lines())
            self.assertIn('CANNOT-CHECK', printed)
            self.assertIn(shown, printed)
            self.assertNotIn('SUPERSECRET', printed)

    def test_a_bad_token_in_the_environment_stops_the_lookup_with_a_message_that_does_not_hold_it(self):
        repo = gate_support.scratch_repo_of(self)
        with mock.patch.dict(os.environ, {'GH_TOKEN': self.SECRET + '\nX-Injected: 1', 'GITHUB_TOKEN': ''}):
            rep, status = gate.run(gate.build_parser().parse_args(['workflow-pin', '--repo', repo, '--rev', 'HEAD']))
        printed = '\n'.join(rep.lines())
        self.assertNotIn('SUPERSECRET', printed)
        self.assertNotIn('Injected', printed)


class JobLevelWrites(unittest.TestCase):
    """S-P3-1 (settles a comment of the external review): a job-level permission of an editable workflow is read or none, except the listed
    (workflow, job, permission) triples; today main has one, the CodeQL upload."""

    def test_the_allowlist_is_main_s_one_write(self):
        self.assertEqual(
            gate.JOB_WRITE_ALLOWED,
            (
                ('.github/workflows/ci-baselines.yml', 'codeql', 'security-events'),
                ('.github/workflows/ci-images-mirror.yml', 'mirror', 'packages'),
                ('.github/workflows/sonar-analysis.yml', 'retry', 'actions'),
            ),
        )

    def test_the_writes_of_main_s_workflows_are_exactly_the_allowlist(self):
        found = set()
        for path in sorted(WORKFLOWS.glob('*.yml')):
            doc = gate.parse_yaml(path.read_text())
            for job_id, job in (doc.get('jobs') or {}).items():
                perms = job.get('permissions') if isinstance(job, dict) else None
                for key, value in (perms.items() if isinstance(perms, dict) else ()):
                    if value not in ('read', 'none'):
                        found.add(('.github/workflows/' + path.name, job_id, key))
        # Include staged pinned templates whose live workflow lands in the follow-up PR.
        for wf_path, tpl_path in gate.PINNED_WORKFLOWS:
            if not (ROOT / wf_path).exists() and (ROOT / tpl_path).exists():
                doc = gate.parse_yaml((ROOT / tpl_path).read_text())
                for job_id, job in (doc.get('jobs') or {}).items():
                    perms = job.get('permissions') if isinstance(job, dict) else None
                    for key, value in (perms.items() if isinstance(perms, dict) else ()):
                        if value not in ('read', 'none'):
                            found.add((wf_path, job_id, key))
        self.assertEqual(found, set(gate.JOB_WRITE_ALLOWED))

    def test_the_real_tree_stays_green(self):
        rep = gate.Report()
        gate.check_name_spoofing(gate.DirTree(ROOT), rep)
        self.assertEqual([f for f in rep.findings if 'permission' in f[2]], [])

    def spoof_with(self, path, text):
        rep = gate.Report()
        gate.check_name_spoofing(gate.MemTree({'.github/workflows/ci-baselines.yml': BASELINES, '.github/workflows/pr.yml': PR,
                                               '.github/workflows/sonar-coverage.yml': COVERAGE, path: text}), rep)
        return [f for f in rep.findings if f[1] == path and 'is not read or none' in f[2]]

    def job(self, permissions):
        return '''
  extra:
    name: Extra job
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions:
''' + ''.join('      %s: %s\n' % kv for kv in permissions) + '''    steps:
      - run: echo
'''

    def test_a_write_in_any_other_job_or_file_is_red(self):
        for path, text in (('.github/workflows/ci-baselines.yml', BASELINES), ('.github/workflows/pr.yml', PR), ('.github/workflows/sonar-coverage.yml', COVERAGE)):
            for key in ('contents', 'actions', 'id-token', 'pull-requests', 'packages', 'issues', 'deployments', 'security-events', 'attestations'):
                with self.subTest(path=path, key=key):
                    self.assertTrue(self.spoof_with(path, text + self.job([(key, 'write')])))

    def test_the_listed_write_is_only_that_job_and_that_permission(self):
        codeql_perm = '      security-events: write\n'
        self.assertIn(codeql_perm, BASELINES)
        self.assertEqual(self.spoof_with('.github/workflows/ci-baselines.yml', BASELINES), [])
        more = BASELINES.replace('      contents: read\n' + codeql_perm, '      contents: write\n' + codeql_perm, 1)
        self.assertNotEqual(more, BASELINES)
        self.assertTrue(self.spoof_with('.github/workflows/ci-baselines.yml', more))
        other_file = self.spoof_with('.github/workflows/pr.yml', PR + self.job([('security-events', 'write')]))
        self.assertTrue(other_file)
        other_job = self.spoof_with('.github/workflows/ci-baselines.yml', BASELINES + self.job([('security-events', 'write')]))
        self.assertTrue(other_job)

    def test_what_stays_green(self):
        for permissions in ([('contents', 'read')], [('contents', 'none'), ('actions', 'read')], [('id-token', 'none')]):
            self.assertEqual(self.spoof_with('.github/workflows/pr.yml', PR + self.job(permissions)), [], permissions)
        text = PR + '\n  extra:\n    name: Extra job\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    permissions: read-all\n    steps:\n      - run: echo\n'
        self.assertEqual(self.spoof_with('.github/workflows/pr.yml', text), [])

    def test_a_value_that_is_not_a_permission_value_is_red(self):
        for value in ('admin', 'Write', 'WRITE', 'true', 'yes'):
            with self.subTest(value):
                self.assertTrue(self.spoof_with('.github/workflows/pr.yml', PR + self.job([('contents', value)])))
        self.assertTrue(self.spoof_with('.github/workflows/pr.yml', PR + self.job([('id-token', 'read')])))

    def test_write_all_is_red_by_both_rules(self):
        text = PR + '\n  extra:\n    name: Extra job\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    permissions: write-all\n    steps:\n      - run: echo\n'
        rep = gate.Report()
        gate.check_name_spoofing(gate.MemTree({'.github/workflows/pr.yml': text}), rep)
        self.assertTrue([f for f in rep.findings if f[0] == 'WF-SPOOF' and 'write-all' in f[2]])


class PinnedCopyDeletionAndCharacters(unittest.TestCase):
    """S-P3-4: deleting the current pinned copy was accepted (and left every later pull request red), and a pinned copy was not held to the
    characters the workflow it becomes is held to."""

    def spoof_with(self, files, templates):
        rep = gate.Report()
        gate.check_name_spoofing(gate.MemTree(files), rep, None, templates)
        return [(f[0], f[1], f[2]) for f in rep.findings if f[0] in ('SA-PIN', 'WF-OTHER-CHARS') and f[1] != ANALYSIS_PATH]

    def files(self, **extra):
        out = {ANALYSIS_PATH: ANALYSIS, TEMPLATE_PATH: TEMPLATE}
        out.update(extra)
        return {k: v for k, v in out.items() if v is not None}

    def templates(self, nxt=None):
        return gate.Templates(TEMPLATE, nxt, TEMPLATE_PATH, NEXT_PATH)

    def test_the_current_copy_deleted_is_red(self):
        found = self.spoof_with(self.files(**{TEMPLATE_PATH: None}), self.templates())
        self.assertTrue(any(m[1] == TEMPLATE_PATH and 'missing from head' in m[2] for m in found), found)

    def test_the_next_copy_removed_is_the_promotion_and_stays_green(self):
        self.assertEqual(self.spoof_with(self.files(), self.templates(nxt=ANALYSIS + '# next\n')), [])

    def test_no_current_copy_on_main_means_nothing_to_delete(self):
        self.assertEqual(self.spoof_with({ANALYSIS_PATH: ANALYSIS}, gate.Templates(None, None, TEMPLATE_PATH, NEXT_PATH)), [])

    def test_without_the_workflow_the_copy_is_not_demanded_here(self):
        """Deleting the consumer is red by `plan` (it is in base); the copy check is about a workflow that stays."""
        self.assertEqual(self.spoof_with({}, self.templates()), [])
        rep = gate.Report()
        gate.plan(gate.MemTree({ANALYSIS_PATH: ANALYSIS, TEMPLATE_PATH: TEMPLATE}), gate.MemTree({}), rep)
        self.assertTrue([f for f in rep.findings if f[0] == 'SA-PIN' and f[1] == ANALYSIS_PATH])

    def test_a_character_the_workflow_refuses_is_refused_in_either_copy(self):
        for label, text in (('NEL', ANALYSIS + '# note\u0085 x\n'), ('line separator', ANALYSIS + '# a b\n'), ('carriage return', ANALYSIS.replace('\n', '\r\n', 1)),
                            ('tab', ANALYSIS + '#\tx\n'), ('byte order mark', '﻿' + ANALYSIS), ('non-ASCII text', ANALYSIS + '# é\n'), ('NUL', ANALYSIS + '\x00')):
            for path in (NEXT_PATH, TEMPLATE_PATH):
                with self.subTest(label=label, path=path):
                    found = self.spoof_with(self.files(**{path: text}), self.templates())
                    self.assertTrue(any(m[1] == path and m[0] == 'SA-PIN' and 'printable ASCII and LF' in m[2] for m in found), found)

    def test_a_clean_next_copy_is_green(self):
        self.assertEqual(self.spoof_with(self.files(**{NEXT_PATH: ANALYSIS + '# clean\n'}), self.templates()), [])


if __name__ == '__main__':
    unittest.main()
