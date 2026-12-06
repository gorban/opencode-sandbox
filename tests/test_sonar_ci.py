"""K1-A Sonar consumer: untrusted-artifact, binding, baseline and token boundaries, all stubbed."""

from contextlib import contextmanager, redirect_stdout
from hashlib import sha256
from io import StringIO
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools' / 'ci'))

import core_coverage as wheel
import sonar_checkout as checkout
import sonar_ci as ci
import sonar_cloud as cloud
import sonar_coverage as coverage
from sonar_exec import PublishError
import sonar_http as http


MAIN = 'a' * 40
HEAD = 'b' * 40
OLD = 'c' * 40
FORK = 'fork/opencode-sandbox'
PR_REVISION = checkout.Revision(HEAD, MAIN, 7, 'fix/core', FORK)
MAIN_REVISION = checkout.Revision(MAIN, MAIN)
REPO = Path(__file__).resolve().parents[1]


# The coverage measurement sets exactly this, and runs on a copy of the tree without .git. Only
# there may a test that needs the Git checkout skip; anywhere else a missing .git fails it.
MEASUREMENT_COPY = os.environ.get('COVERAGE_RCFILE') == '/inputs/coverage.ini'
MEASURED = wheel.measured_files(REPO)[0]
CORE_COUNTS = {'lines_to_cover': 2, 'uncovered_lines': 0, 'conditions_to_cover': 0, 'uncovered_conditions': 0}


def producer_run(**changes):
    run = {'id': 41, 'path': ci.PRODUCER, 'event': 'pull_request', 'conclusion': 'success',
           'head_sha': HEAD, 'head_branch': 'fix/core', 'repository': {'full_name': checkout.REPOSITORY},
           'head_repository': {'full_name': FORK}}
    run.update(changes)
    return run


@contextmanager
def actions_env(run=None, sha=MAIN):
    """A scratch Actions environment: event file, outputs file and RUNNER_TEMP."""
    with TemporaryDirectory() as directory:
        root = Path(directory)
        (root / 'event.json').write_text(json.dumps({'workflow_run': run or producer_run()}))
        (root / 'temp').mkdir()
        env = {'GITHUB_EVENT_PATH': str(root / 'event.json'), 'GITHUB_OUTPUT': str(root / 'out'),
               'GITHUB_SHA': sha, 'RUNNER_TEMP': str(root / 'temp'), 'HOME': str(root)}
        with patch.dict(os.environ, env, clear=True):
            yield root


def outputs(root):
    path = root / 'out'
    return dict(line.split('=', 1) for line in path.read_text().splitlines()) if path.exists() else {}


class StrictInputTest(unittest.TestCase):
    def test_json_rejects_duplicates_extra_missing_constants_links_and_size(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            good = {'schema': 1, 'event': 'push', 'head_sha': MAIN, 'pr': None}
            (root / 'good.json').write_text(json.dumps(good))
            self.assertEqual(ci.read_json(root / 'good.json', 1024, ci.META_KEYS), good)
            cases = {
                'dup': '{"schema": 1, "event": "push", "event": "push", "head_sha": "x", "pr": null}',
                'extra': json.dumps({**good, 'base': MAIN}),
                'missing': json.dumps({k: v for k, v in good.items() if k != 'pr'}),
                'schema': json.dumps({**good, 'schema': 2}),
                'nan': '{"schema": 1, "event": "push", "head_sha": NaN, "pr": null}',
                'list': '[]',
                'big': json.dumps({**good, 'event': 'x' * 2000}),
            }
            for name, text in cases.items():
                (root / f'{name}.json').write_text(text)
                with self.subTest(name), self.assertRaises(PublishError):
                    ci.read_json(root / f'{name}.json', 1024, ci.META_KEYS)
            (root / 'link.json').symlink_to(root / 'good.json')
            with self.assertRaises(OSError):
                ci.read_json(root / 'link.json', 1024, ci.META_KEYS)

    def test_artifact_must_hold_exactly_the_two_regular_files(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'report.xml').write_bytes(b'x')
            (root / 'meta.json').write_bytes(b'{}')
            ci.exact_files(root, ('report.xml', 'meta.json'))
            (root / 'extra').write_bytes(b'')
            with self.assertRaises(PublishError):
                ci.exact_files(root, ('report.xml', 'meta.json'))
            (root / 'extra').unlink()
            (root / 'meta.json').unlink()
            (root / 'meta.json').symlink_to(root / 'report.xml')
            with self.assertRaises(PublishError):
                ci.exact_files(root, ('report.xml', 'meta.json'))

    def test_triggering_run_must_be_a_successful_producer_run_here(self):
        with actions_env():
            self.assertEqual(ci.workflow_run()['id'], 41)
        for change in ({'path': '.github/workflows/other.yml'}, {'event': 'pull_request_target'},
                       {'conclusion': 'failure'}, {'head_sha': 'short'},
                       {'repository': {'full_name': 'someone/else'}}):
            with self.subTest(change=change), actions_env(producer_run(**change)), \
                    self.assertRaises(PublishError):
                ci.workflow_run()


NEWER = 'd' * 40


def main_api(tip, status='ahead', behind_by=0):
    """GitHub's main ref and compare answers, with main at `tip`."""
    def read(endpoint):
        if endpoint == 'git/ref/heads/main':
            return {'object': {'sha': tip}}
        if endpoint.startswith('compare/'):
            return {'status': status, 'behind_by': behind_by}
        raise AssertionError(endpoint)
    return read


class BindingTest(unittest.TestCase):
    def bind(self, tip, workflow_sha, trusted_head, **compare):
        completed = SimpleNamespace(stdout=trusted_head + '\n')
        with actions_env(sha=workflow_sha), \
                patch.object(cloud, 'github', side_effect=main_api(tip, **compare)), \
                patch.object(ci.subprocess, 'run', return_value=completed):
            return ci.bind_main(Path('trusted'))

    def test_trusted_code_is_the_bound_main(self):
        self.assertEqual(self.bind(MAIN, MAIN, MAIN), MAIN)

    def test_main_moved_on_by_merges_still_binds_the_trusted_commit(self):
        # Merges landing during a run no longer stop it: it keeps the main it was created for.
        self.assertEqual(self.bind(NEWER, MAIN, MAIN), MAIN)

    def test_trusted_checkout_must_be_the_workflow_commit_and_main_must_contain_it(self):
        for workflow_sha, trusted_head in ((MAIN, OLD), (OLD, MAIN), ('short', 'short')):
            with self.subTest(workflow=workflow_sha, trusted=trusted_head), self.assertRaises(PublishError):
                self.bind(MAIN, workflow_sha, trusted_head)
        for status, behind_by in (('diverged', 1), ('behind', 3), ('ahead', 1), ('identical', 0)):
            with self.subTest(status=status), \
                    self.assertRaisesRegex(PublishError, 'no longer contains the approved base'):
                self.bind(NEWER, MAIN, MAIN, status=status, behind_by=behind_by)

    def test_push_runs_publish_the_main_their_trusted_code_is(self):
        # PR #233 re-review: producers can finish out of commit order, and a late older one can
        # displace the newest main's waiting run. Every main run analyzes its bound main.
        def history(_read, base, other):
            order = [OLD, MAIN, NEWER]
            if base == other:
                return 'identical'
            if base in order and other in order:
                return 'ahead' if order.index(other) > order.index(base) else 'behind'
            return 'diverged'

        with patch.object(checkout, 'resolve', return_value=MAIN_REVISION) as resolve, \
                patch.object(checkout, 'comparison', side_effect=history):
            for pushed in (MAIN, OLD):
                with self.subTest(pushed=pushed):
                    push = producer_run(event='push', head_sha=pushed, head_branch='main')
                    self.assertEqual(ci.revision_for(push, MAIN, None), MAIN_REVISION)
                    resolve.assert_called_with(cloud.github, MAIN, MAIN, base_moved_ok=True)
            for pushed in (NEWER, 'f' * 40):
                with self.subTest(pushed=pushed), self.assertRaisesRegex(PublishError, 'not in the history'):
                    ci.revision_for(producer_run(event='push', head_sha=pushed, head_branch='main'), MAIN, None)
            push = producer_run(event='push', head_sha=MAIN, head_branch='main')
            with self.assertRaises(PublishError):
                ci.revision_for(push, MAIN, 7)
            feature = {**push, 'head_branch': 'feature'}
            with self.assertRaises(PublishError):
                ci.revision_for(feature, MAIN, None)

    def test_pr_identity_comes_from_github_not_the_artifact(self):
        with patch.object(checkout, 'resolve', return_value=PR_REVISION) as resolve:
            self.assertEqual(ci.revision_for(producer_run(), MAIN, 7), PR_REVISION)
            resolve.assert_called_once_with(cloud.github, HEAD, MAIN, 7, pr_base_current=False,
                                            base_moved_ok=True)
            # A fork event has no pull_requests list; the claimed number is still resolved.
            other = producer_run(head_repository={'full_name': 'other/fork'})
            with self.assertRaises(PublishError):
                ci.revision_for(other, MAIN, 7)
            run = producer_run()
            for number in (None, 0, True, '7'):
                with self.subTest(number=number), self.assertRaises(PublishError):
                    ci.revision_for(run, MAIN, number)
        run = producer_run()
        with patch.object(checkout, 'resolve', side_effect=PublishError('stale')), \
                self.assertRaises(PublishError):
            ci.revision_for(run, MAIN, 8)

    def test_a_pushed_or_closed_pr_skips_without_a_retry(self):
        # Its newer head has its own producer run; a closed PR needs none.
        with patch.object(checkout, 'resolve', side_effect=checkout.Moved('moved')), \
                self.assertRaises(ci.Skip) as skipped:
            ci.revision_for(producer_run(), MAIN, 7)
        self.assertFalse(skipped.exception.retry)


def git(repo, *args):
    env = {'PATH': '/usr/bin:/bin', 'HOME': str(repo / '.home'), 'GIT_CONFIG_NOSYSTEM': '1',
           'GIT_CONFIG_GLOBAL': os.devnull}
    command = ['/usr/bin/git', '-C', str(repo), '-c', 'user.name=t', '-c', 'user.email=t@t']
    subprocess.run([*command, *args], check=True, capture_output=True, env=env)
    if args[0] != 'commit':
        return None
    return subprocess.run([*command, 'rev-parse', 'HEAD'], check=True, capture_output=True, text=True,
                          env=env).stdout.strip()


class NewCoverableTest(unittest.TestCase):
    def count(self, before, after, covered):
        with TemporaryDirectory() as directory:
            repo = Path(directory)
            git(repo, 'init', '-q')
            git(repo, 'config', 'diff.algorithm', 'myers')
            git(repo, 'config', 'diff.indentHeuristic', 'true')
            (repo / 'core.py').write_text(before)
            git(repo, 'add', 'core.py')
            base = git(repo, 'commit', '-qm', 'base')
            (repo / 'core.py').write_text(after)
            head = git(repo, 'commit', '-qam', 'head')
            lines = ''.join(f'<line number="{n}" hits="1"/>' for n in covered)
            xml = f'<coverage><packages><package><classes><class filename="core.py"><lines>{lines}' \
                  '</lines></class></classes></package></packages></coverage>'.encode()
            env = checkout.git_env(repo / '.home')
            revision = checkout.Revision(head, base, 7, 'x', FORK)
            # The required-file inventory remains byte-sensitive, even for the whitespace test.
            self.assertEqual(checkout.changed_cores(repo, env, base, revision, ['core.py']), {'core.py'})
            return ci.new_coverable(repo, env, base, revision, xml)

    def test_counts_only_changed_lines_the_report_marks_coverable(self):
        before = 'a = 1\n# note\nb = 2\n'
        self.assertEqual(self.count(before, 'a = 1\n# changed\nb = 2\n', [1, 3]), 0)
        self.assertEqual(self.count(before, 'a = 1\n# note\nb = 3\nc = 4\n', [1, 3, 4]), 2)
        self.assertEqual(self.count(before, 'a = 1\nb = 2\n', [1, 2]), 0)

    def test_reindented_existing_lines_are_not_new_coverable_lines(self):
        before = ('def close():\n'
                  '    self._active = False\n'
                  '    self._discard()\n')
        after = ('def close():\n'
                 '    if self._same_owner():\n'
                 '        self._active = False\n'
                 '        self._discard()\n')
        edited = after.replace('self._discard()', 'self._discard("changed")')
        for head, expected in ((after, 1), (edited, 2)):
            with self.subTest(expected=expected):
                self.assertEqual(self.count(before, head, [2, 3, 4]), expected)

    def test_whitespace_only_edit_still_requires_its_measured_file(self):
        self.assertEqual(self.count('value = 1\n', '  value = 1\n', [1]), 0)

    def test_repeated_lines_follow_histogram_attribution(self):
        before = 'draw()\ndraw()\nshow()\n'
        after = 'show()\ndraw()\ndraw()\n'
        for covered, expected in (([1, 2, 3], 2), ([1], 0), ([2], 1), ([3], 1)):
            with self.subTest(covered=covered):
                self.assertEqual(self.count(before, after, covered), expected)

    def test_pr_branched_from_an_older_main_is_compared_with_the_current_main(self):
        # Main advanced after the PR branched, and touched the measured file. The checkout's merge
        # base is the PR's branch point, so only the PR's own lines count, as Sonar counts them.
        with TemporaryDirectory() as directory:
            root = Path(directory)
            origin = root / 'origin'
            origin.mkdir()
            git(origin, 'init', '-q', '-b', 'main')
            (origin / 'oc_controller.py').write_text('a = 1\nb = 2\nc = 3\n')
            (origin / 'other.py').write_text('x = 1\n')
            git(origin, 'add', '.')
            branch_point = git(origin, 'commit', '-qm', 'base')
            git(origin, 'checkout', '-q', '-b', 'pr')
            (origin / 'oc_controller.py').write_text('a = 1\nb = 2\nc = 3\nd = 4\n')
            head = git(origin, 'commit', '-qam', 'pr adds one line')
            git(origin, 'update-ref', 'refs/pull/7/head', head)
            git(origin, 'checkout', '-q', 'main')
            (origin / 'oc_controller.py').write_text('a = 10\nb = 20\nc = 3\n')
            current = git(origin, 'commit', '-qam', 'main changes two lines')
            revision = checkout.Revision(head, current, 7, 'pr', FORK)
            work = root / 'work'
            work.mkdir()
            with patch.object(checkout, 'ORIGIN', str(origin)):
                repo, env, merge_base = checkout.checkout(work, revision)
            self.assertEqual(merge_base, branch_point)
            self.assertEqual(checkout.changed_cores(repo, env, merge_base, revision, ['oc_controller.py']),
                             {'oc_controller.py'})
            lines = ''.join(f'<line number="{n}" hits="1"/>' for n in (1, 2, 3, 4))
            xml = ('<coverage><packages><package><classes><class filename="oc_controller.py"><lines>'
                   f'{lines}</lines></class></classes></package></packages></coverage>').encode()
            self.assertEqual(ci.new_coverable(repo, env, merge_base, revision, xml), 1)

    def test_checkout_binds_the_approved_main_after_main_moves_on(self):
        # Merges after binding used to fail with "Fetched revisions differ". The consumer now
        # analyzes against the bound main, which the fetched main must still contain.
        with TemporaryDirectory() as directory:
            root = Path(directory)
            origin = root / 'origin'
            origin.mkdir()
            git(origin, 'init', '-q', '-b', 'main')
            (origin / 'oc_controller.py').write_text('a = 1\n')
            branch_point = git(origin, 'commit', '-qm', 'base', '--allow-empty')
            git(origin, 'add', '.')
            bound = git(origin, 'commit', '-qm', 'bound main')
            git(origin, 'checkout', '-q', '-b', 'pr')
            (origin / 'oc_controller.py').write_text('a = 1\nb = 2\n')
            head = git(origin, 'commit', '-qam', 'pr')
            git(origin, 'update-ref', 'refs/pull/7/head', head)
            git(origin, 'checkout', '-q', 'main')
            (origin / 'other.py').write_text('x = 1\n')
            git(origin, 'add', '.')
            git(origin, 'commit', '-qm', 'a later merge')
            for name, revision in (('pr', checkout.Revision(head, bound, 7, 'pr', FORK)),
                                   ('main', checkout.Revision(bound, bound))):
                with self.subTest(name), patch.object(checkout, 'ORIGIN', str(origin)):
                    work = root / f'work-{name}'
                    work.mkdir()
                    with self.assertRaisesRegex(PublishError, 'Fetched revisions differ'):
                        checkout.checkout(work, revision)
                    work = root / f'moved-{name}'
                    work.mkdir()
                    repo, env, merge_base = checkout.checkout(work, revision, base_moved_ok=True)
                    self.assertEqual(merge_base, bound)
                    self.assertEqual(checkout.git(repo, env, 'rev-parse', 'refs/remotes/origin/main').decode().strip(),
                                     bound)
            git(origin, 'checkout', '-q', '--orphan', 'rewritten')
            git(origin, 'commit', '-qm', 'unrelated history', '--allow-empty')
            git(origin, 'branch', '-qf', 'main', 'rewritten')
            work = root / 'rewritten'
            work.mkdir()
            with patch.object(checkout, 'ORIGIN', str(origin)), self.assertRaises(PublishError):
                checkout.checkout(work, checkout.Revision(head, bound, 7, 'pr', FORK), base_moved_ok=True)
            self.assertNotEqual(branch_point, bound)

    def test_main_runs_have_no_pr_count(self):
        self.assertIsNone(ci.new_coverable(None, None, MAIN, MAIN_REVISION, b''))


def receipt(**changes):
    value = {'schema': 1, 'run_id': 41, 'event': 'pull_request', 'head': HEAD, 'base': MAIN, 'pr': 7,
             'branch': 'fix/core', 'repository': FORK, 'merge_base': OLD, 'report_sha256': '',
             'generic_report_sha256': None,
             'counts': {'oc_controller.py': CORE_COUNTS}, 'required': ['oc_controller.py'],
             'new_coverable': 2}
    if coverage.GENERIC_COHORTS:
        value['coverage_inputs'] = {'assets': coverage.generic_asset_digests(),
                                    'settings': sha256(ci.SETTINGS.read_bytes()).hexdigest()}
    value.update(changes)
    return value


def validated(root, report=b'<coverage/>', *, generic=None, **changes):
    directory = root / 'validated'
    directory.mkdir()
    (directory / 'report.xml').write_bytes(report)
    if generic is not None:
        (directory / coverage.GENERIC_REPORT).write_bytes(generic)
        changes.setdefault('generic_report_sha256', sha256(generic).hexdigest())
    ci.write_json(directory / 'receipt.json', receipt(report_sha256=sha256(report).hexdigest(), **changes))
    return directory


class GenericReportTest(unittest.TestCase):
    NAME = 'app/main.ts'

    def source(self, root):
        path = root / self.NAME
        path.parent.mkdir()
        path.write_text('first\nsecond\nthird\n')
        return path

    def test_empty_registry_preserves_the_python_report(self):
        report = coverage.Coverage(b'python', {})
        self.assertIs(coverage.with_generic(report, None, None), report)

    def test_canonical_rows_keep_uncovered_lines_and_true_branch_counts(self):
        report = coverage.Coverage(b'python', {'oc_controller.py': CORE_COUNTS})
        measured = {self.NAME: [(1, True, 2, 1), (2, False, 1, 0), (3, True, 0, 0)]}
        measure = Mock(return_value=measured)
        cohort = coverage.GenericCohort((self.NAME,), ('pinned input',), measure)
        with actions_env() as root, patch.object(coverage, 'GENERIC_COHORTS', (cohort,)):
            self.source(root)
            combined = coverage.with_generic(report, root, 'private store')
        measure.assert_called_once_with('private store', root, unittest.mock.ANY)
        self.assertEqual(combined.xml, report.xml)
        self.assertEqual(combined.metrics, report.metrics | {self.NAME: {
            'lines_to_cover': 3, 'uncovered_lines': 1, 'conditions_to_cover': 3, 'uncovered_conditions': 2,
        }})
        root = coverage.XML.fromstring(combined.generic_xml)
        self.assertEqual(root.attrib, {'version': '1'})
        self.assertEqual(root.find('file').attrib, {'path': self.NAME})
        self.assertEqual([node.attrib for node in root.iter('lineToCover')], [
            {'lineNumber': '1', 'covered': 'true', 'branchesToCover': '2', 'coveredBranches': '1'},
            {'lineNumber': '2', 'covered': 'false', 'branchesToCover': '1', 'coveredBranches': '0'},
            {'lineNumber': '3', 'covered': 'true'},
        ])

    def test_cohort_registry_rejects_overlap_and_keeps_exact_ownership(self):
        report = coverage.Coverage(b'python', {'oc_controller.py': CORE_COUNTS})
        cohort = coverage.GenericCohort((self.NAME,), (), lambda _store, _source, _asset: {})
        for cohorts, error in (
            ((cohort, cohort), 'cohorts overlap'),
            ((coverage.GenericCohort(('app/../main.ts',), (), None),), 'invalid source path'),
            ((coverage.GenericCohort(('/app/main.ts',), (), None),), 'invalid source path'),
            ((coverage.GenericCohort(('app/main*.ts',), (), None),), 'invalid source path'),
            ((coverage.GenericCohort(('.git/config',), (), None),), 'invalid source path'),
            ((coverage.GenericCohort((), (), None),), 'inventory is empty'),
            ((coverage.GenericCohort(('oc_controller.py',), (), None),), 'overlaps Python coverage'),
            ((cohort,), 'exactly the files owned'),
        ):
            with self.subTest(error=error), patch.object(coverage, 'GENERIC_COHORTS', cohorts), \
                    self.assertRaisesRegex(PublishError, error):
                coverage.with_generic(report, None, None)

    def test_empty_cohort_fails_before_any_callback(self):
        callback = Mock(side_effect=AssertionError('called'))
        registry = (coverage.GenericCohort((self.NAME,), (), callback), coverage.GenericCohort((), (), callback))
        with patch.object(coverage, 'GENERIC_COHORTS', registry), \
                self.assertRaisesRegex(PublishError, 'inventory is empty'):
            coverage.with_generic(coverage.Coverage(b'python', {}), None, None)
        callback.assert_not_called()

    def test_canonical_generic_refuses_paths_before_opening_source(self):
        paths = ('../outside.txt', '/abs/path.ts', '.git/config', 'app/.GiT/config', 'app//main.ts', 5)
        with patch.object(coverage, 'open_directory', side_effect=AssertionError('read source')):
            for name in paths:
                with self.subTest(name=name), self.assertRaisesRegex(PublishError, 'invalid source path'):
                    coverage.canonical_generic(None, {name: [(1, True, 0, 0)]})
            with self.assertRaisesRegex(PublishError, 'no source files'):
                coverage.canonical_generic(None, {})

    def test_generic_rows_must_be_bounded_valid_and_source_relative(self):
        cases = (
            ([], 'no coverable lines'),
            ([(4, True, 0, 0)], 'invalid or duplicate line'),
            ([(1, 1, 0, 0)], 'invalid or duplicate line'),
            ([(1, True, 0, 0)] * 2, 'invalid or duplicate line'),
            ([(1, True, 0, 1)], 'invalid branch data'),
            ([(1, True, 256, 1)], 'invalid branch data'),
            ([(1, False, 2, 1)], 'inconsistent branch hits'),
        )
        with actions_env() as root:
            path = self.source(root)
            for rows, error in cases:
                with self.subTest(rows=rows), self.assertRaisesRegex(PublishError, error):
                    coverage.canonical_generic(root, {self.NAME: rows})
            data = {self.NAME: [(1, True, 0, 0)]}
            for limit, error in (('GENERIC_LINE_LIMIT', 'line limit'), ('REPORT_LIMIT', 'report limit'),
                                 ('GENERIC_SOURCE_LIMIT', 'source is invalid')):
                with self.subTest(limit=limit), patch.object(coverage, limit, 0), \
                        self.assertRaisesRegex(PublishError, error):
                    coverage.canonical_generic(root, data)
            target = root / 'alias'
            path.rename(target)
            path.symlink_to(target)
            with self.assertRaisesRegex(PublishError, 'source is invalid'):
                coverage.canonical_generic(root, data)
            path.unlink()
            parent = path.parent
            parent.rename(root / 'linked')
            parent.symlink_to(root / 'linked', target_is_directory=True)
            with self.assertRaisesRegex(PublishError, 'source is invalid'):
                coverage.canonical_generic(root, data)

    def test_generic_scope_is_bound_to_main_and_pr_changed_source(self):
        cohort = coverage.GenericCohort((self.NAME,), ('image', 'suite'), None)
        with patch.object(coverage, 'GENERIC_COHORTS', (cohort,)):
            self.assertEqual(ci.identity(MAIN)['generic'], [{'paths': [self.NAME], 'pins': ['image', 'suite'], 'assets': {}}])
            self.assertIn(f'sonar.coverageReportPaths=/inputs/{coverage.GENERIC_REPORT}',
                          ci.scanner_properties(PR_REVISION))
            with patch.object(ci, 'measured_files', return_value=({'oc_controller.py'}, set())):
                ci.baseline_measures(None, True, {'oc_controller.py': CORE_COUNTS, self.NAME: CORE_COUNTS})
            ci.baseline_measures(None, False, {'oc_controller.py': CORE_COUNTS, self.NAME: CORE_COUNTS})
            with self.assertRaisesRegex(PublishError, 'did not measure the files'):
                ci.baseline_measures(None, False, {'oc_controller.py': CORE_COUNTS})
        python = b'<coverage><class filename="oc_controller.py"><line number="2"/></class></coverage>'
        generic = (b'<coverage version="1"><file path="app/main.ts"><lineToCover lineNumber="1" covered="true"/>'
                   b'<lineToCover lineNumber="5" covered="false"/></file></coverage>')
        with patch.object(checkout, 'git', side_effect=[b'@@ -1 +1 @@\n', b'@@ -2 +2 @@\n']) as diff:
            self.assertEqual(ci.new_coverable(None, None, OLD, PR_REVISION, python, generic), 2)
        self.assertEqual([call.args[-1] for call in diff.call_args_list], [self.NAME, 'oc_controller.py'])
        for call in diff.call_args_list:
            with self.subTest(path=call.args[-1]):
                for option in ('-w', '--diff-algorithm=histogram', '--no-indent-heuristic'):
                    self.assertIn(option, call.args)

    def test_live_404_is_relaxed_only_for_unchanged_pr_files(self):
        expected = {'oc_controller.py': CORE_COUNTS, self.NAME: CORE_COUNTS}

        def missing(*_args, **_kwargs):
            raise HTTPError('https://sonarcloud.io', 404, 'Fixture path not indexed', None, None)

        with patch.object(checkout, 'git', return_value=b''), patch.object(cloud, 'sonar', side_effect=missing):
            required = checkout.changed_cores(None, None, OLD, PR_REVISION, expected)
            self.assertEqual(cloud.verify_metrics(PR_REVISION, expected, required), {})
        for changed in expected:
            good = {'path': changed, 'measures': [{'metric': key, 'value': str(value)}
                                                  for key, value in CORE_COUNTS.items()]}
            bad = {'path': changed, 'measures': [{'metric': 'lines_to_cover', 'value': '1'}]}
            with self.subTest(changed=changed), patch.object(checkout, 'git', return_value=f'{changed}\0'.encode()):
                pr_required = checkout.changed_cores(None, None, OLD, PR_REVISION, expected)
                self.assertEqual(pr_required, {changed})
                main_required = checkout.changed_cores(None, None, MAIN, MAIN_REVISION, expected)

                def measures(_endpoint, *, component, **_scope):
                    if component.endswith(':' + changed):
                        return {'component': good}
                    return missing()

                with patch.object(cloud, 'sonar', side_effect=measures):
                    self.assertEqual(cloud.verify_metrics(PR_REVISION, expected, pr_required),
                                     {changed: CORE_COUNTS})
                    with self.assertRaises(HTTPError):
                        cloud.verify_metrics(MAIN_REVISION, expected, main_required)
                for revision, required in ((PR_REVISION, pr_required), (MAIN_REVISION, main_required)):
                    with patch.object(cloud, 'sonar', side_effect=missing), self.assertRaises(HTTPError):
                        cloud.verify_metrics(revision, expected, required)
                    with patch.object(cloud, 'sonar', return_value={'component': bad}), \
                            self.assertRaisesRegex(PublishError, 'did not import'):
                        cloud.verify_metrics(revision, {changed: CORE_COUNTS}, required)


def production_python_files():
    """Every Python file outside the tests and docs: what the measurement may eventually cover."""
    return sorted(path.relative_to(REPO).as_posix() for path in REPO.rglob('*.py')
                  if not any(part.startswith('.') or part in ('tests', 'docs', '__pycache__')
                             for part in path.relative_to(REPO).parts))


class GenericAssetsTest(unittest.TestCase):
    NAME = 'tooling/runner.py'
    DATA = b'reviewed runner data\n'
    SOURCE = 'app/main.ts'

    def registry(self, assets, measure=None, source=SOURCE):
        return (coverage.GenericCohort((source,), (), measure, assets),)

    def assets(self):
        return ((self.NAME, sha256(self.DATA).hexdigest()),)

    def test_empty_or_assetless_registry_never_calls_loader_or_opens_checkout(self):
        loader = Mock(side_effect=AssertionError('called'))
        for registry in ((), self.registry(())):
            with self.subTest(registry=registry), patch.object(coverage, 'GENERIC_COHORTS', registry), \
                    patch.object(coverage, 'open_directory', side_effect=AssertionError('opened')):
                self.assertEqual(coverage.capture_generic_assets(loader).digests, {})
                self.assertEqual(coverage.checkout_generic_assets(None).digests, {})
        loader.assert_not_called()

    def test_capture_freezes_reviewed_bytes_before_callbacks_and_closes_ownership(self):
        second_name = 'tooling/second.py'
        second_source = 'app/second.ts'
        second_data = b'other reviewed bytes\n'
        readback = []

        def measure(store, source, read_asset):
            self.assertEqual((store, source), ('private', root / 'analyzed'))
            self.assertIs(type(read_asset(self.NAME)), bytes)
            for path in (second_name, '../runner.py', ['unhashable']):
                with self.assertRaisesRegex(PublishError, 'outside the cohort inventory'):
                    read_asset(path)
            readback.append(read_asset(self.NAME))
            return {self.SOURCE: [(1, True, 0, 0)]}

        def measure_second(_store, _source, read_asset):
            readback.append(read_asset(second_name))
            with self.assertRaisesRegex(PublishError, 'outside the cohort inventory'):
                read_asset(self.NAME)
            return {second_source: [(1, False, 1, 0)]}

        registry = (*self.registry(self.assets(), measure), *self.registry(
            ((second_name, sha256(second_data).hexdigest()),), measure_second, second_source))
        with TemporaryDirectory() as tmp, patch.object(coverage, 'GENERIC_COHORTS', registry):
            root = Path(tmp)
            trusted, analyzed = root / 'trusted', root / 'analyzed'
            (trusted / 'tooling').mkdir(parents=True)
            (analyzed / 'tooling').mkdir(parents=True)
            (analyzed / 'app').mkdir()
            (trusted / self.NAME).write_bytes(self.DATA)
            (trusted / second_name).write_bytes(second_data)
            (trusted / 'tooling/extra.py').write_bytes(b'undeclared local file')
            (analyzed / self.NAME).write_bytes(b'analyzed asset must stay unread')
            (analyzed / self.SOURCE).write_text('one\n')
            (analyzed / second_source).write_text('one\n')
            snapshot = coverage.checkout_generic_assets(trusted)
            self.assertEqual(dict(snapshot.digests), dict((*self.assets(), *registry[1].assets)))
            with self.assertRaises(TypeError):
                snapshot.digests[self.NAME] = 'f' * 64
            (trusted / self.NAME).write_bytes(b'changed after capture')
            (trusted / second_name).unlink()
            report = coverage.with_generic(coverage.Coverage(b'python', {}), analyzed, 'private', assets=snapshot)
        self.assertEqual(readback, [self.DATA, second_data])
        self.assertEqual(set(report.metrics), {self.SOURCE, second_source})
        self.assertEqual(report.metrics[second_source]['uncovered_conditions'], 1)

    def test_refuses_invalid_or_ambiguous_declarations_before_the_first_read(self):
        name, digest = self.assets()[0]
        good = self.registry(self.assets())
        for assets, error in (
            ([(name, digest)], 'declaration is invalid'),
            (((name,),), 'declaration is invalid'),
            (((name, None),), 'SHA-256 is invalid'),
            (((name, 'A' * 64),), 'SHA-256 is invalid'),
            ((('../runner.py', digest),), 'invalid asset path'),
            ((('tooling//runner.py', digest),), 'invalid asset path'),
            ((('/tooling/runner.py', digest),), 'invalid asset path'),
            ((('tooling/.GiT/runner.py', digest),), 'invalid asset path'),
            (((name, digest),), 'asset inventories overlap'),
            (((name.upper(), digest),), 'asset inventories overlap'),
        ):
            registry = (*good, *self.registry(assets, source='app/second.ts'))
            loader = Mock(side_effect=AssertionError('called'))
            with self.subTest(assets=assets), patch.object(coverage, 'GENERIC_COHORTS', registry), \
                    self.assertRaisesRegex(PublishError, error):
                coverage.capture_generic_assets(loader)
            loader.assert_not_called()

    def test_refuses_mutable_empty_wrong_or_oversized_asset_bytes(self):
        with patch.object(coverage, 'GENERIC_COHORTS', self.registry(self.assets())):
            for payload, error in (
                (b'', 'empty, mutable, or exceeds'),
                (bytearray(self.DATA), 'empty, mutable, or exceeds'),
                (b'x' * (2 * 1024**2 + 1), 'empty, mutable, or exceeds'),
                (b'wrong reviewed bytes', 'SHA-256 differs'),
            ):
                read_asset = Mock(return_value=payload)
                with self.subTest(error=error), self.assertRaisesRegex(PublishError, error):
                    coverage.capture_generic_assets(read_asset)
                read_asset.assert_called_once_with(self.NAME, 2 * 1024**2)

    def test_capture_bounds_the_entire_snapshot_before_opening_the_next_asset(self):
        mib = 1024**2
        two, one = b'a' * (2 * mib), b'b' * mib
        data = {'a': two, 'b': one, 'c': one}
        calls = []

        def loader(path, limit):
            calls.append((path, limit))
            return data[path]

        assets = tuple((name, sha256(payload).hexdigest()) for name, payload in reversed(tuple(data.items())))
        with patch.object(coverage, 'GENERIC_COHORTS', self.registry(assets)):
            self.assertEqual(dict(coverage.capture_generic_assets(loader).digests), dict(assets))
        self.assertEqual(calls, [('a', 2 * mib), ('b', 2 * mib), ('c', mib)])
        calls.clear()
        with patch.object(coverage, 'GENERIC_COHORTS', self.registry((*assets, ('d', 'f' * 64)))), \
                self.assertRaisesRegex(PublishError, 'snapshot byte limit'):
            coverage.capture_generic_assets(loader)
        self.assertEqual(calls, [('a', 2 * mib), ('b', 2 * mib), ('c', mib)])

    def test_checkout_refuses_missing_nonregular_and_symlinked_paths(self):
        with TemporaryDirectory() as tmp, patch.object(coverage, 'GENERIC_COHORTS', self.registry(self.assets())):
            root = Path(tmp)
            path = root / self.NAME
            path.parent.mkdir()
            with self.assertRaisesRegex(PublishError, 'asset is invalid'):
                coverage.checkout_generic_assets(root)
            os.mkfifo(path)
            with self.assertRaisesRegex(PublishError, 'asset is invalid'):
                coverage.checkout_generic_assets(root)
            path.unlink()
            target = root / 'target'
            target.write_bytes(self.DATA)
            path.symlink_to(target)
            with self.assertRaisesRegex(PublishError, 'asset is invalid'):
                coverage.checkout_generic_assets(root)
            path.unlink()
            real = root / 'real'
            path.parent.rename(real)
            (real / path.name).write_bytes(self.DATA)
            path.parent.symlink_to(real, target_is_directory=True)
            with self.assertRaisesRegex(PublishError, 'asset is invalid'):
                coverage.checkout_generic_assets(root)

    def test_missing_unverified_or_extra_snapshot_is_rejected_before_any_callback(self):
        measure = Mock(side_effect=AssertionError('called'))
        loader = Mock(return_value=self.DATA)
        report = coverage.Coverage(b'python', {})
        assets = self.assets()
        extra = ('extra', assets[0][1])
        with patch.object(coverage, 'GENERIC_COHORTS', self.registry((*assets, extra))):
            unexpected = coverage.capture_generic_assets(loader)
        with patch.object(coverage, 'GENERIC_COHORTS', self.registry(assets, measure)):
            for snapshot in (None, dict(assets), unexpected):
                with self.subTest(snapshot=type(snapshot)), \
                        self.assertRaisesRegex(PublishError, 'asset snapshot does not match'):
                    coverage.with_generic(report, None, None, assets=snapshot)
        measure.assert_not_called()


class ReceiptTest(unittest.TestCase):
    def test_writer_keeps_string_contents_in_compact_json(self):
        value = {'label': 'one field', 'schema': 1}
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'receipt.json'
            ci.write_json(path, value)
            self.assertEqual(path.read_bytes(), b'{"label":"one field","schema":1}\n')
            self.assertEqual(ci.read_json(path, ci.RECEIPT_LIMIT, set(value)), value)

    def test_the_limit_holds_twice_every_production_file_with_wide_counters(self):
        files = production_python_files()
        self.assertIn('oc_controller.py', files)
        self.assertGreater(len(files), 100)
        files += [f'grown/{name}' for name in files]
        generic = GenericReportTest.NAME
        files.append(generic)
        wide = dict.fromkeys(CORE_COUNTS, 99_999)
        counts = dict.fromkeys(files, wide)
        largest = receipt(run_id=10 ** 12, pr=99_999, branch='b' * 255, repository='o' * 39 + '/' + 'r' * 100,
                          report_sha256='d' * 64, generic_report_sha256='e' * 64,
                          counts=counts, required=files, new_coverable=10 ** 6)
        cohort = coverage.GenericCohort((generic,), ('sha256:' + 'f' * 64,), None)
        with patch.object(coverage, 'GENERIC_COHORTS', (cohort,)):
            identity = ci.identity(MAIN)
        record = {'schema': 1, 'main': MAIN, 'identity': identity, 'policy': 'p' * 64,
                  'task': 't' * 64, 'analysis': 'a' * 64, 'date': '2026-12-02T00:00:00+00:00', 'measures': counts}
        with TemporaryDirectory() as directory:
            for name, value, keys in (('receipt.json', largest, ci.RECEIPT_KEYS),
                                      ('baseline.json', record, ci.BASELINE_KEYS)):
                with self.subTest(name=name):
                    path = Path(directory) / name
                    ci.write_json(path, value)
                    self.assertEqual(ci.read_json(path, ci.RECEIPT_LIMIT, keys), value)

    def test_report_is_hashed_against_the_receipt_and_never_parsed(self):
        with actions_env() as root:
            directory = validated(root, report=b'not xml at all')
            with patch.object(coverage, 'canonical_report', side_effect=AssertionError('parsed')):
                self.assertEqual(ci.load_receipt(directory, producer_run())['pr'], 7)
            (directory / 'report.xml').write_bytes(b'changed')
            run = producer_run()
            with self.assertRaises(PublishError):
                ci.load_receipt(directory, run)

    def test_generic_report_is_a_distinct_hashed_file_copied_without_xml_parsing(self):
        name = coverage.GENERIC_REPORT
        cohort = coverage.GenericCohort((GenericReportTest.NAME,), (), None)
        with actions_env() as root, patch.object(coverage, 'GENERIC_COHORTS', (cohort,)), \
                patch.object(coverage.XML, 'fromstring', side_effect=AssertionError('parsed')):
            directory = validated(root, report=b'python', generic=b'generic')
            loaded = ci.load_receipt(directory, producer_run())
            inputs = root / 'inputs'
            inputs.mkdir()
            ci.checked_reports(directory, loaded, inputs)
            self.assertEqual({path.name: path.read_bytes() for path in inputs.iterdir()},
                             {'coverage.xml': b'python', name: b'generic'})
            (inputs / 'coverage.xml').unlink()
            (directory / name).write_bytes(b'changed')
            with self.assertRaisesRegex(PublishError, 'changed after validation'):
                ci.checked_reports(directory, loaded, inputs)

    def test_generic_artifact_presence_and_digest_must_match_the_registry(self):
        name = coverage.GENERIC_REPORT
        cohort = coverage.GenericCohort((GenericReportTest.NAME,), (), None)
        for active, payload, changes, message in (
            (False, b'unexpected', {}, 'Expected exactly'),
            (False, None, {'generic_report_sha256': 'a' * 64}, 'without a configured cohort'),
            (True, None, {}, 'Expected exactly'),
            (True, b'generic', {'generic_report_sha256': None}, 'missing or matches'),
            (True, b'<coverage/>', {}, 'missing or matches'),
            (True, b'generic', {'generic_report_sha256': 'a' * 64}, 'does not match its receipt'),
        ):
            with self.subTest(active=active, payload=payload, message=message), actions_env() as root, \
                    patch.object(coverage, 'GENERIC_COHORTS', (cohort,) if active else ()):
                directory = validated(root, generic=payload, **changes)
                with self.assertRaisesRegex(PublishError, message):
                    ci.load_receipt(directory, producer_run())
        with actions_env() as root, patch.object(coverage, 'GENERIC_COHORTS', (cohort,)):
            directory = validated(root, generic=b'generic')
            path = directory / name
            path.unlink()
            path.symlink_to(directory / 'report.xml')
            with self.assertRaisesRegex(PublishError, 'is not a regular file'):
                ci.load_receipt(directory, producer_run())
            path.unlink()
            os.mkfifo(path)
            with self.assertRaisesRegex(PublishError, 'is not a regular file'):
                ci.load_receipt(directory, producer_run())

    def test_scanner_copy_must_match_the_same_digest(self):
        with actions_env() as root:
            directory = validated(root)
            loaded = ci.load_receipt(directory, producer_run())
            inputs = root / 'inputs'
            inputs.mkdir()
            with patch.object(ci, 'read_bytes', side_effect=[b'<coverage/>', b'modified']), \
                    self.assertRaisesRegex(PublishError, 'scanner report copy'):
                ci.checked_reports(directory, loaded, inputs)

    def test_active_receipt_refuses_unreviewed_settings_or_assets(self):
        asset = ('proof/runner.py', 'a' * 64)
        cohort = coverage.GenericCohort((GenericReportTest.NAME,), (), None, (asset,))
        with patch.object(coverage, 'GENERIC_COHORTS', (cohort,)):
            for changes in ({'assets': {}}, {'settings': 'b' * 64}):
                with self.subTest(changes=changes), actions_env() as root:
                    expected = receipt()['coverage_inputs']
                    path = validated(root, generic=b'generic', coverage_inputs=expected | changes)
                    with self.assertRaisesRegex(PublishError, 'different assets or scanner settings'):
                        ci.load_receipt(path, producer_run())

    def test_active_prepare_records_scanner_input_and_receipt_identities_without_a_token(self):
        cohort = coverage.GenericCohort((GenericReportTest.NAME,), (), None)
        run = producer_run(event='push', head_sha=MAIN, head_branch='main',
                           head_repository={'full_name': checkout.REPOSITORY})
        with actions_env(run) as root, patch.object(coverage, 'GENERIC_COHORTS', (cohort,)):
            validated_dir = validated(root, generic=b'generic', event='push', pr=None, head=MAIN,
                                      branch='main', repository=checkout.REPOSITORY, merge_base=MAIN)
            opts = SimpleNamespace(input=validated_dir, work=root / 'prepared', trusted=root / 'trusted')
            with patch.object(ci, 'bind_main', return_value=MAIN), \
                    patch.object(ci, 'revision_for', return_value=MAIN_REVISION), \
                    patch.object(ci, 'current_policy', return_value={'gate': 1}), \
                    patch.object(checkout, 'checkout', return_value=(None, None, MAIN)), \
                    patch.object(ci.sandbox, 'scanner', side_effect=AssertionError('scanned')):
                self.assertNotIn('SONAR_TOKEN', os.environ)
                ci.prepare(opts)
            state = ci.read_json(opts.work / 'state.json', ci.RECEIPT_LIMIT, ci.state_keys())
            staged = ci.prepared_scanner(state)
            self.assertEqual(staged['receipt'], sha256((validated_dir / 'receipt.json').read_bytes()).hexdigest())
            self.assertEqual(set(staged['inputs']['files']),
                             {'coverage.xml', 'generic-coverage.xml', 'sonar-project.properties'})
        with self.assertRaisesRegex(PublishError, 'no prepared scanner input receipt'):
            ci.prepared_scanner({'staged_scanner': {'inputs': {}, 'receipt': None}})

    def test_receipt_from_another_run_is_rejected(self):
        with actions_env() as root:
            directory = validated(root, run_id=40)
            run = producer_run()
            with self.assertRaises(PublishError):
                ci.load_receipt(directory, run)


def consumer_run(run_id, **changes):
    value = {'id': run_id, 'path': ci.CONSUMER, 'event': 'workflow_run', 'head_branch': 'main',
             'head_sha': MAIN, 'status': 'completed', 'conclusion': 'success',
             'repository': {'full_name': checkout.REPOSITORY}}
    value.update(changes)
    return value


class BaselineTest(unittest.TestCase):
    def github(self, runs, artifacts, tip=MAIN):
        def read(endpoint):
            if endpoint == 'git/ref/heads/main' or endpoint.startswith('compare/'):
                return main_api(tip)(endpoint)
            if endpoint.startswith('actions/workflows/'):
                self.assertIn(f'head_sha={MAIN}', endpoint)
                return {'workflow_runs': runs}
            run_id = int(endpoint.split('/')[2])
            return {'artifacts': artifacts.get(run_id, [])}
        return read

    def test_status_free_listing_uses_only_trusted_main_consumer_runs(self):
        name = f'sonar-baseline-{MAIN}'
        runs = [consumer_run(1), consumer_run(2, path=ci.PRODUCER), consumer_run(3, event='push'),
                consumer_run(4, head_branch='fix/core'), consumer_run(5, head_sha=OLD),
                consumer_run(6, repository={'full_name': 'fork/x'}), consumer_run(7),
                consumer_run(8, conclusion='failure'), consumer_run(9, status='in_progress'),
                consumer_run(True), consumer_run(0), consumer_run('10'), consumer_run(11)]
        artifacts = {i: [{'name': name, 'expired': False}] for i in range(1, 12)}
        artifacts[7] = [{'name': name, 'expired': True}]
        artifacts[11] = [{'name': f'sonar-baseline-{OLD}', 'expired': False}]
        api = self.github(runs, artifacts)
        clock = [0]

        def read(endpoint):
            if 'status=success' in endpoint:
                clock[0] = 1
                return {'workflow_runs': []}
            return api(endpoint)

        with patch.object(cloud, 'github', side_effect=read) as github, \
                patch.object(ci.time, 'monotonic', side_effect=lambda: clock[0]):
            self.assertEqual(ci.find_baseline(MAIN, wait=1), 1)
        self.assertEqual([call.args[0] for call in github.call_args_list], [
            'actions/workflows/sonar-analysis.yml/runs?event=workflow_run'
            f'&branch=main&head_sha={MAIN}&per_page=100',
            *(f'actions/runs/{run_id}/artifacts?name={name}' for run_id in (1, 7, 11)),
        ])

    def test_immediate_expiry_does_not_start_a_poll(self):
        with patch.object(cloud, 'github', side_effect=main_api(MAIN)) as github, \
                self.assertRaisesRegex(PublishError, 'No verified K1-A baseline'):
            ci.find_baseline(MAIN, wait=0)
        github.assert_called_once_with('git/ref/heads/main')

    def test_timeout_classifies_fixed_and_superseded_main_after_a_full_poll(self):
        for tip, expected in ((MAIN, PublishError), (NEWER, ci.Skip)):
            with self.subTest(tip=tip):
                with patch.object(cloud, 'github', side_effect=self.github([consumer_run(1)], {}, tip)) as github, \
                        patch.object(ci.time, 'monotonic', side_effect=[0, 0, 0, 0, 0, 1, 1]), \
                        patch.object(ci.time, 'sleep') as slept, self.assertRaises(expected) as stopped:
                    ci.find_baseline(MAIN, wait=1)
                self.assertIn('K1-A baseline' if tip == MAIN else 'before main moved on', str(stopped.exception))
                if tip == NEWER:
                    self.assertTrue(stopped.exception.retry)
                self.assertEqual(sum('/artifacts?' in call.args[0] for call in github.call_args_list), 1)
                slept.assert_called_once_with(1)

    def test_expiry_during_artifact_lookup_discards_partial_poll(self):
        name = f'sonar-baseline-{MAIN}'
        for first_artifact in ([], [{'name': name, 'expired': False}]):
            with self.subTest(first_artifact=first_artifact):
                api = self.github([consumer_run(i) for i in range(1, 101)], {1: first_artifact})
                clock = [0]
                requested = []

                def read(endpoint):
                    if '/artifacts?' in endpoint:
                        requested.append(endpoint)
                        if len(requested) == 2:
                            clock[0] = 1
                    return api(endpoint)

                with patch.object(cloud, 'github', side_effect=read), \
                        patch.object(ci.time, 'monotonic', side_effect=lambda: clock[0]), \
                        patch.object(ci.time, 'sleep') as slept, \
                        self.assertRaisesRegex(PublishError, 'No verified K1-A baseline'):
                    ci.find_baseline(MAIN, wait=1)
                self.assertEqual(requested, [f'actions/runs/{run_id}/artifacts?name={name}' for run_id in (1, 2)])
                slept.assert_not_called()

    def test_final_artifact_response_cannot_authorize_a_result_after_expiry(self):
        name = f'sonar-baseline-{MAIN}'
        api = self.github([consumer_run(1)], {1: [{'name': name, 'expired': False}]})
        clock = [0]

        def read(endpoint):
            if '/artifacts?' in endpoint:
                clock[0] = 1
            return api(endpoint)

        with patch.object(cloud, 'github', side_effect=read), \
                patch.object(ci.time, 'monotonic', side_effect=lambda: clock[0]), \
                self.assertRaisesRegex(PublishError, 'No verified K1-A baseline'):
            ci.find_baseline(MAIN, wait=1)

    def record(self, **changes):
        value = {'schema': 1, 'main': MAIN, 'identity': {'trusted': MAIN}, 'policy': {'gate': 1},
                 'task': 'T' * 12, 'analysis': 'A' * 12, 'date': '2026-11-30T00:00:00+00:00',
                 'measures': {name: CORE_COUNTS for name in MEASURED}}
        value.update(changes)
        return value

    def verify(self, record, latest=('A' * 12, MAIN)):
        with actions_env() as root:
            directory = validated(root)
            work = root / 'work'
            work.mkdir()
            ci.write_json(work / 'state.json', {'schema': 1, 'run_id': 41, 'base': MAIN,
                                                'identity': {'trusted': MAIN}, 'policy': {'gate': 1},
                                                'baseline_run': 9, 'baseline': None})
            (root / 'baseline').mkdir()
            ci.write_json(root / 'baseline/baseline.json', record)
            metrics = Mock()
            with patch.object(cloud, 'latest_main', return_value=(*latest, None)), \
                    patch.object(cloud, 'verify_metrics', metrics):
                ci.baseline(SimpleNamespace(trusted=REPO, input=directory, work=work,
                                            baseline=root / 'baseline'))
            return json.loads((work / 'state.json').read_text()), metrics

    def test_verified_baseline_is_recorded(self):
        state, metrics = self.verify(self.record())
        self.assertEqual(state['baseline'], 'A' * 12)
        revision, expected, required = metrics.call_args.args
        self.assertEqual((revision, set(required)), (MAIN_REVISION, MEASURED))
        self.assertIn('oc_claude/text_turn.py', required)

    def test_same_sha_analysis_without_matching_receipt_is_rejected(self):
        cases = {
            'automatic analysis is latest': (self.record(), ('Z' * 12, MAIN)),
            'other main': (self.record(main=OLD), ('A' * 12, MAIN)),
            'other trusted code': (self.record(identity={'trusted': OLD}), ('A' * 12, MAIN)),
            'other policy': (self.record(policy={'gate': 2}), ('A' * 12, MAIN)),
            'missing core': (self.record(measures={'oc_controller.py': CORE_COUNTS}), ('A' * 12, MAIN)),
            'missing package file': (self.record(measures={name: CORE_COUNTS for name in MEASURED
                                                           if name != 'oc_claude/fixture.py'}),
                                     ('A' * 12, MAIN)),
            'cores only, from before the package was measured': (
                self.record(measures={name: CORE_COUNTS for name in wheel.CORES}), ('A' * 12, MAIN)),
        }
        for name, (record, latest) in cases.items():
            with self.subTest(name), self.assertRaises(PublishError):
                self.verify(record, latest)

    def test_imported_coverage_must_match_the_receipt(self):
        with patch.object(cloud, 'sonar', return_value={'component': {'path': 'x', 'measures': []}}):
            with self.assertRaises(PublishError):
                cloud.verify_metrics(MAIN_REVISION, {'oc_controller.py': CORE_COUNTS}, {'oc_controller.py'})


class LateBindingTest(unittest.TestCase):
    """Merges landing during a run: a PR binds to the newest main, and moving main is not an error."""

    LATE = checkout.Revision(HEAD, NEWER, 7, 'fix/core', FORK)

    def prepare(self, merge_base=OLD, pr=7):
        with actions_env() as root:
            changes = {} if pr else {'pr': None, 'event': 'push', 'head': MAIN, 'branch': 'main',
                                     'repository': checkout.REPOSITORY, 'merge_base': MAIN, 'new_coverable': None}
            directory = validated(root, **changes)
            run = producer_run() if pr else producer_run(event='push', head_sha=MAIN, head_branch='main')
            bound = self.LATE if pr else MAIN_REVISION
            with patch.object(ci, 'workflow_run', return_value=run), \
                    patch.object(ci, 'bind_main', return_value=MAIN), \
                    patch.object(checkout, 'main_at_or_after', return_value=NEWER) as tip, \
                    patch.object(ci, 'revision_for', return_value=bound) as resolved, \
                    patch.object(checkout, 'checkout', return_value=(root, {}, merge_base)) as fetched, \
                    patch.object(ci, 'current_policy', return_value={'gate': 1}), \
                    patch.object(ci, 'find_baseline', return_value=9) as found:
                ci.prepare(SimpleNamespace(trusted=Path('trusted'), input=directory, work=root / 'work'))
                state = json.loads((root / 'work/state.json').read_text())
                return state, outputs(root), tip, resolved, fetched, found

    def test_a_pr_binds_to_the_newest_main_that_keeps_its_merge_base(self):
        state, out, tip, resolved, fetched, found = self.prepare()
        tip.assert_called_once_with(cloud.github, MAIN)
        resolved.assert_called_once_with(producer_run(), NEWER, 7)
        self.assertEqual(fetched.call_args.args[1], self.LATE)
        self.assertEqual(fetched.call_args.kwargs, {'base_moved_ok': True})
        found.assert_called_once_with(NEWER)
        self.assertEqual((state['base'], state['identity']['trusted'], out['main']), (NEWER, NEWER, NEWER))

    def test_a_main_run_analyzes_its_own_commit(self):
        state, out, tip, _resolved, fetched, found = self.prepare(merge_base=MAIN, pr=None)
        tip.assert_not_called()
        found.assert_not_called()
        self.assertEqual(fetched.call_args.args[1], MAIN_REVISION)
        self.assertEqual((state['base'], out['main']), (MAIN, MAIN))

    def test_a_changed_merge_base_asks_for_a_retry(self):
        with self.assertRaises(ci.Skip) as skipped:
            self.prepare(merge_base='e' * 40)
        self.assertTrue(skipped.exception.retry)

    UNRELATED = 'f' * 40
    NEWEST = 'e' * 40

    @staticmethod
    def relation(base, other):
        """How `other` relates to `base` in a history OLD < MAIN < NEWER < NEWEST."""
        order = [OLD, MAIN, NEWER, LateBindingTest.NEWEST]
        if other == base:
            return 'identical'
        if base not in order or other not in order:
            return 'diverged'
        return 'ahead' if order.index(other) > order.index(base) else 'behind'

    def published(self, *latest_reads, tip=NEWEST):
        """Patches for Sonar's latest main (one answer per read) and GitHub's commit history."""
        reads = iter(latest_reads)
        return (patch.object(cloud, 'latest_main', side_effect=lambda **_: (*next(reads), None)),
                patch.object(checkout, 'comparison', side_effect=lambda _read, base, other: self.relation(base, other)),
                patch.object(checkout, 'main_at_or_after',
                             side_effect=lambda _read, base: tip if self.relation(base, tip) in ('identical', 'ahead')
                             else (_ for _ in ()).throw(PublishError('rewritten'))))

    def verify(self, record, *latest_reads):
        latest_reads = latest_reads or (('A' * 12, NEWER), ('A' * 12, NEWER))
        with actions_env() as root:
            directory = validated(root)
            work = root / 'work'
            work.mkdir()
            ci.write_json(work / 'state.json', {'schema': 1, 'run_id': 41, 'base': NEWER,
                                                'identity': {'trusted': NEWER}, 'policy': {'gate': 1},
                                                'baseline_run': 9, 'baseline': None})
            (root / 'baseline').mkdir()
            ci.write_json(root / 'baseline/baseline.json', {
                'schema': 1, 'main': NEWER, 'identity': {'trusted': NEWER}, 'policy': {'gate': 1},
                'task': 'T' * 12, 'analysis': 'A' * 12, 'date': '2026-12-01T00:00:00+00:00',
                'measures': {core: CORE_COUNTS for core in wheel.CORES}, **record})
            latest, compare, tip = self.published(*latest_reads)
            with latest, compare, tip, patch.object(cloud, 'verify_metrics'):
                ci.baseline(SimpleNamespace(trusted=REPO, input=directory, work=work, baseline=root / 'baseline'))
            return json.loads((work / 'state.json').read_text())

    def test_late_bound_baseline_is_verified_like_any_other(self):
        self.assertEqual(self.verify({})['baseline'], 'A' * 12)

    def test_a_newer_main_may_add_or_remove_measured_files(self):
        # The trusted checkout is the older bound main, so its own file list cannot be required of
        # the newer main's baseline: a package file added or removed there is not an error.
        for name, measures in (
            ('package file added', {name: CORE_COUNTS for name in {*MEASURED, 'oc_claude/added.py'}}),
            ('package file removed', {name: CORE_COUNTS for name in MEASURED if name != 'oc_claude/fixture.py'}),
        ):
            with self.subTest(name):
                self.assertEqual(self.verify({'measures': measures})['baseline'], 'A' * 12)

    def test_a_late_bound_baseline_still_measures_only_this_harness(self):
        for name, measures in (
            ('outside the include list', {name: CORE_COUNTS for name in {*MEASURED, 'examples/client.py'}}),
            ('missing core', {name: CORE_COUNTS for name in MEASURED if name != 'oc_controller.py'}),
            ('not a mapping', sorted(MEASURED)),
        ):
            with self.subTest(name), self.assertRaises(PublishError):
                self.verify({'measures': measures})

    def test_a_newer_harness_or_a_proven_newer_main_asks_for_a_retry(self):
        for name, record, reads in (
            ('harness changed', {'identity': {'trusted': NEWER, 'scanner': 'newer'}}, ()),
            ('newer main before verification', {}, (('B' * 12, self.NEWEST),)),
            # PR #233 review: a newer main published between the two reads is churn, not an error.
            ('newer main after verification', {}, (('A' * 12, NEWER), ('B' * 12, self.NEWEST))),
        ):
            with self.subTest(name), self.assertRaises(ci.Skip) as skipped:
                self.verify(record, *reads)
            self.assertTrue(skipped.exception.retry)

    def test_other_published_revisions_and_baseline_mismatches_fail(self):
        # PR #233 review: retry only for a proven descendant; an older, unrelated or same-SHA
        # analysis is an error, even with GitHub's main ahead.
        for name, record, reads in (
            ('another analysis at the same main', {}, (('Z' * 12, NEWER),)),
            ('older revision published', {}, (('B' * 12, MAIN),)),
            ('unrelated revision published', {}, (('B' * 12, self.UNRELATED),)),
            ('record for another main', {'main': OLD}, ()),
            ('other policy', {'policy': {'gate': 2}}, ()),
            ('claims another trusted main', {'identity': {'trusted': OLD}}, ()),
            # PR #233 review: harness drift must not hide an independent mismatch.
            ('drift and another main', {'main': OLD, 'identity': {'trusted': NEWER, 'scanner': 'x'}}, ()),
            ('drift and another policy', {'policy': {'gate': 2}, 'identity': {'trusted': NEWER, 'scanner': 'x'}}, ()),
            ('drift and other measures', {'measures': {}, 'identity': {'trusted': NEWER, 'scanner': 'x'}}, ()),
        ):
            with self.subTest(name), self.assertRaises(PublishError):
                self.verify(record, *reads)

    def admit(self, latest, resolved=None, revision=None, baseline='A' * 12):
        revision = revision or self.LATE
        state = {'base': revision.base, 'policy': {'gate': 1}, 'baseline': baseline}
        read, compare, tip = self.published(latest)
        with patch.object(ci, 'revision_for', return_value=resolved or revision) as revision_for, \
                patch.object(ci, 'current_policy', return_value={'gate': 1}), read, compare, tip:
            ci.admitted(producer_run(), receipt(pr=revision.number), state, revision)
        revision_for.assert_called_once_with(producer_run(), revision.base, revision.number)

    def test_merges_during_the_scan_alone_do_not_stop_it(self):
        self.admit(('A' * 12, NEWER))

    def test_scan_admission_retries_only_after_a_proven_newer_main_analysis(self):
        with self.assertRaises(ci.Skip) as skipped:
            self.admit(('B' * 12, self.NEWEST))
        self.assertTrue(skipped.exception.retry)
        for latest in (('Z' * 12, NEWER), ('B' * 12, MAIN), ('B' * 12, self.UNRELATED)):
            with self.subTest(latest=latest), self.assertRaisesRegex(PublishError, 'latest main analysis'):
                self.admit(latest)
        with self.assertRaisesRegex(PublishError, 'no longer matches'):
            self.admit(('A' * 12, NEWER), resolved=PR_REVISION)

    def test_a_delayed_older_main_run_never_scans_over_a_newer_analysis(self):
        # PR #233 review: GitHub does not order queued runs by commit.
        main = checkout.Revision(NEWER, NEWER)
        self.admit(('B' * 12, MAIN), revision=main)            # an older main is published: go ahead
        self.admit(('B' * 12, NEWER), revision=main)           # this main again, as on a re-run
        with self.assertRaises(ci.Skip) as skipped:
            self.admit(('B' * 12, self.NEWEST), revision=main)
        self.assertFalse(skipped.exception.retry)
        with self.assertRaisesRegex(PublishError, 'not in the history'):
            self.admit(('B' * 12, self.UNRELATED), revision=main)
        with patch.object(cloud, 'sonar', return_value={'analyses': []}), \
                patch.object(ci, 'revision_for', return_value=main), \
                patch.object(ci, 'current_policy', return_value={'gate': 1}), \
                patch.object(checkout, 'comparison', side_effect=AssertionError('compared')):
            ci.admitted(producer_run(), receipt(pr=None), {'base': NEWER, 'policy': {'gate': 1}}, main)

    def test_a_skipped_older_main_run_does_not_reach_the_scanner(self):
        with actions_env(producer_run(event='push', head_sha=NEWER, head_branch='main',
                                      head_repository={'full_name': checkout.REPOSITORY})) as root:
            os.environ['SONAR_TOKEN'] = 'secret-value'
            directory = validated(root, event='push', head=NEWER, base=NEWER, pr=None, branch='main',
                                  repository=checkout.REPOSITORY, merge_base=NEWER, new_coverable=None)
            work = root / 'work'
            work.mkdir()
            (work / 'source').mkdir()
            ci.write_json(work / 'state.json', {'schema': 1, 'run_id': 41, 'base': NEWER, 'identity': {},
                                                'policy': {'gate': 1}, 'baseline_run': None, 'baseline': None})

            @contextmanager
            def store(*_args):
                yield Mock()

            read, compare, tip = self.published(('B' * 12, self.NEWEST))
            with patch.object(ci.sandbox, 'private_store', store), read, compare, tip, \
                    patch.object(ci, 'revision_for', return_value=checkout.Revision(NEWER, NEWER)), \
                    patch.object(ci, 'current_policy', return_value={'gate': 1}), \
                    patch.object(ci.sandbox, 'scanner', side_effect=AssertionError('scanned')), \
                    self.assertRaises(ci.Skip):
                ci.scan(SimpleNamespace(input=directory, work=work, output=root / 'out'))


class RetryDispatchTest(unittest.TestCase):
    def dispatched(self, inputs, api_run):
        with TemporaryDirectory() as directory:
            event = Path(directory) / 'event.json'
            event.write_text(json.dumps({'inputs': inputs}))
            env = {'GITHUB_EVENT_PATH': str(event), 'GITHUB_EVENT_NAME': 'workflow_dispatch'}
            with patch.dict(os.environ, env, clear=True), \
                    patch.object(cloud, 'github', return_value=api_run) as read:
                return ci.workflow_run(), read

    def test_a_retry_reads_the_named_pull_request_producer_run_from_github(self):
        run, read = self.dispatched({'producer_run': '41', 'attempt': '2'}, producer_run())
        self.assertEqual(run, producer_run())
        read.assert_called_once_with('actions/runs/41')

    def test_a_retry_names_only_a_successful_pull_request_producer_run_here(self):
        cases = (
            ({'producer_run': '41x'}, producer_run()),
            ({'producer_run': '\N{ARABIC-INDIC DIGIT FOUR}\N{ARABIC-INDIC DIGIT ONE}'}, producer_run()),
            ({'producer_run': '0'}, producer_run()),
            ({}, producer_run()),
            ({'producer_run': '42'}, producer_run()),
            ({'producer_run': '41'}, producer_run(event='push', head_branch='main', head_sha=MAIN)),
            ({'producer_run': '41'}, producer_run(conclusion='failure')),
            ({'producer_run': '41'}, producer_run(path='.github/workflows/other.yml')),
            ({'producer_run': '41'}, producer_run(repository={'full_name': 'someone/else'})),
        )
        for inputs, api_run in cases:
            with self.subTest(inputs=inputs, run=api_run), self.assertRaises(PublishError):
                self.dispatched(inputs, api_run)


class CoverageRuleTest(unittest.TestCase):
    def gate(self, conditions, ignored=False, sonar_count=None, coverable=0, status='OK'):
        measures = [] if sonar_count is None else [
            {'metric': 'new_lines_to_cover', 'periods': [{'index': 1, 'value': str(sonar_count)}]}]

        def sonar(endpoint, **params):
            if endpoint == 'qualitygates/project_status':
                return {'projectStatus': {'status': status, 'ignoredConditions': ignored,
                                          'conditions': conditions}}
            self.assertEqual((endpoint, params['pullRequest']), ('measures/component', 7))
            return {'component': {'measures': measures}}

        with patch.object(cloud, 'sonar', side_effect=sonar):
            return cloud.gate_for(PR_REVISION, 'A' * 12, status, coverable)

    @staticmethod
    def coverage(value=None, status='OK', threshold='100'):
        condition = {'metricKey': 'new_coverage', 'comparator': 'LT', 'errorThreshold': threshold,
                     'status': status}
        if value is not None:
            condition['actualValue'] = value
        return condition

    def test_documentation_only_pr_passes_only_when_nothing_is_coverable(self):
        self.gate([])
        self.gate([self.coverage()])
        self.gate([], sonar_count=0)
        for name, kwargs in {
            'sonar sees coverable lines': {'conditions': [], 'sonar_count': 3},
            'ignored conditions': {'conditions': [], 'ignored': True},
            'relaxed threshold': {'conditions': [self.coverage(threshold='80')]},
            'failing condition': {'conditions': [self.coverage(status='ERROR')], 'status': 'ERROR'},
        }.items():
            with self.subTest(name), self.assertRaises(PublishError):
                self.gate(**kwargs)

    def test_coverable_lines_need_a_computed_full_value(self):
        self.gate([self.coverage('100.0')], sonar_count=2, coverable=2)
        for name, kwargs in {
            'no value': {'conditions': [self.coverage()], 'sonar_count': 2, 'coverable': 2},
            'no condition': {'conditions': [], 'sonar_count': 2, 'coverable': 2},
            'ignored': {'conditions': [self.coverage('100.0')], 'sonar_count': 2, 'coverable': 2,
                        'ignored': True},
        }.items():
            with self.subTest(name), self.assertRaises(PublishError):
                self.gate(**kwargs)

    def test_local_and_live_new_coverable_counts_must_agree_exactly(self):
        for count in (1, 3):
            with self.subTest(count=count), self.assertRaisesRegex(
                    PublishError, '^Sonar and the consumer disagree on new lines to cover$'):
                self.gate([self.coverage('100.0')], sonar_count=count, coverable=2)

    def test_full_coverage_preserves_an_independent_native_error(self):
        issues = {'metricKey': 'new_violations', 'status': 'ERROR', 'actualValue': '1'}
        conditions = [self.coverage('100.0'), issues]
        result = self.gate(conditions, sonar_count=2, coverable=2, status='ERROR')
        self.assertEqual(result['status'], 'ERROR')
        self.assertEqual(result['conditions'], conditions)

    def test_publisher_path_is_unchanged_without_a_count(self):
        with patch.object(cloud, 'sonar', return_value={'projectStatus': {
                'status': 'OK', 'conditions': [self.coverage()]}}), self.assertRaises(PublishError):
            cloud.gate_for(PR_REVISION, 'A' * 12, 'OK')


class RepositoryTreeTest(unittest.TestCase):
    @unittest.skipIf(MEASUREMENT_COPY, 'the coverage measurement runs on a copy of the tree without .git')
    def test_this_repository_passes_the_consumers_tree_checks(self):
        # The consumer refuses a tree with an unsupported path or over its limits. Running its check
        # here makes the PR that would break it fail its own tests, not the next Sonar analysis.
        root = Path(__file__).resolve().parents[1]
        listing = subprocess.run(['git', 'ls-tree', '-rlz', 'HEAD'], cwd=root, check=True,
                                 capture_output=True, timeout=60).stdout
        self.assertLess(len(listing), checkout.LISTING_LIMIT)
        entries = list(checkout.parse_tree(listing))
        self.assertGreater(len(entries), 100)


class TokenBoundaryTest(unittest.TestCase):
    def test_phases_without_the_token_refuse_to_start_with_it(self):
        for phase in ('validate', 'prepare', 'baseline'):
            argv = [phase, '--input', 'in', '--output', 'out', '--work', 'w', '--baseline', 'b']
            with self.subTest(phase), patch.dict(os.environ, {'SONAR_TOKEN': 'secret'}, clear=True), \
                    patch.object(ci, phase, side_effect=AssertionError('started')), \
                    self.assertRaisesRegex(PublishError, 'without the Sonar token'):
                ci.main(argv)

    def test_malformed_artifact_fails_in_validate_before_any_scan_code(self):
        with actions_env() as root, \
                patch.object(cloud, 'github', return_value={'object': {'sha': MAIN}}), \
                patch.object(ci.subprocess, 'run', return_value=SimpleNamespace(stdout=MAIN)), \
                patch.object(ci.sandbox, 'scanner', side_effect=AssertionError('scanner')), \
                patch.object(checkout, 'checkout', side_effect=AssertionError('fetched')):
            producer = root / 'producer'
            producer.mkdir()
            (producer / 'meta.json').write_text('{"schema": 1}')
            opts = SimpleNamespace(trusted=Path('trusted'), input=producer, output=root / 'o')
            with self.assertRaises(PublishError):
                ci.validate(opts)
            self.assertFalse((root / 'o').exists())


FORGED = (coverage.REPORT_HEADER + b'<coverage><packages><package><classes>'
          + b''.join(f'<class filename="{core}"><lines><line number="1" hits="1"/></lines></class>'.encode()
                     for core in wheel.CORES)
          + b'</classes></package></packages></coverage>')


FORGED_SCRIPT = 'tools/ci/core_coverage.py'


class TrustedMeasurementTest(unittest.TestCase):
    """The PR supplies code and suites; the coverage numbers come only from main's harness."""

    @contextmanager
    def validating(self, files, report=None):
        with actions_env(producer_run(event='push', head_sha=MAIN, head_branch='main')) as root, \
                TemporaryDirectory() as tree:
            repo = Path(tree)
            for core in wheel.CORES:
                (repo / core).write_text('x = 1\n')
            # A PR that rewrites its own coverage script to report everything as covered.
            (repo / 'tools/ci').mkdir(parents=True)
            (repo / FORGED_SCRIPT).write_text('print("forged")\n')
            producer = root / 'producer'
            producer.mkdir()
            for name, data in files.items():
                (producer / name).write_bytes(data)
            seen = {}

            def measured(store, source, tooling, module):
                seen.update(source=source, entry=(tooling / 'measure.py').read_text(),
                            ini=(tooling / 'coverage.ini').read_text(), module=module)
                if report is not None:
                    return coverage.REPORT_HEADER + report
                return coverage.REPORT_HEADER + (
                    b'<coverage><packages><package><classes>'
                    + b''.join(f'<class filename="{name}"><lines><line number="1" hits="0" branch="true" '
                               f'condition-coverage="0% (0/2)"/></lines></class>'.encode()
                               # The cores, and the forged script, since tools/ is a measured package too.
                               for name in (*wheel.CORES, FORGED_SCRIPT))
                    + b'</classes></package></packages></coverage>')

            @contextmanager
            def store(*_args, **kwargs):
                seen['generic_measurement'] = kwargs.get('generic_measurement')
                yield Mock()

            with patch.object(cloud, 'github', return_value={'object': {'sha': MAIN}}), \
                    patch.object(ci.subprocess, 'run', return_value=SimpleNamespace(stdout=MAIN)), \
                    patch.object(checkout, 'resolve', return_value=MAIN_REVISION), \
                    patch.object(checkout, 'checkout', return_value=(repo, {}, MAIN)), \
                    patch.object(checkout, 'changed_cores', return_value=set(wheel.CORES)), \
                    patch.object(cloud, 'download', return_value=b'wheel'), \
                    patch.object(ci.sandbox, 'measurement_inputs', wraps=self.inputs), \
                    patch.object(ci.sandbox, 'private_store', store), \
                    patch.object(ci.sandbox, 'measure', side_effect=measured):
                yield SimpleNamespace(trusted=Path('trusted'), input=producer, output=root / 'o'), seen, repo

    @staticmethod
    def inputs(tooling, module, _data):
        (tooling / 'measure.py').write_text(module.COVERAGE_ENTRY)
        (tooling / 'coverage.ini').write_text(module.coverage_config('root'))
        (tooling / 'own.ini').write_text(module.coverage_config('own'))

    def test_forged_all_covered_report_in_the_artifact_is_rejected(self):
        meta = json.dumps({'schema': 1, 'event': 'push', 'head_sha': MAIN, 'pr': None}).encode()
        with self.validating({'meta.json': meta, 'report.xml': FORGED}) as (opts, seen, _repo), \
                self.assertRaisesRegex(PublishError, 'Expected exactly'):
            ci.validate(opts)
        self.assertEqual(seen, {})

    def test_coverage_comes_from_mains_harness_not_the_prs_script(self):
        meta = json.dumps({'schema': 1, 'event': 'push', 'head_sha': MAIN, 'pr': None}).encode()
        with self.validating({'meta.json': meta}) as (opts, seen, repo):
            ci.validate(opts)
            receipt = json.loads((opts.output / 'receipt.json').read_text())
            # The scan job's concurrency group and the retry job use these, not the artifact.
            self.assertEqual(outputs(opts.output.parent), {'target': 'main', 'head': MAIN})
        self.assertEqual(seen['source'], repo)
        self.assertIsNone(seen['generic_measurement'])
        self.assertIs(seen['module'], wheel)
        self.assertEqual(seen['entry'], wheel.COVERAGE_ENTRY)
        self.assertNotIn('forged', seen['entry'])
        self.assertEqual(sorted(receipt['counts']), sorted((*wheel.CORES, FORGED_SCRIPT)))
        for counts in receipt['counts'].values():
            self.assertEqual((counts['lines_to_cover'], counts['uncovered_lines']), (1, 1))

    def test_validate_writes_both_reports_with_separate_hashes_and_partial_coverage(self):
        meta = json.dumps({'schema': 1, 'event': 'push', 'head_sha': MAIN, 'pr': None}).encode()
        name = GenericReportTest.NAME
        measure = Mock(return_value={name: [(1, False, 2, 0)]})
        cohort = coverage.GenericCohort((name,), ('pin',), measure)
        with self.validating({'meta.json': meta}) as (opts, seen, repo), \
                patch.object(coverage, 'GENERIC_COHORTS', (cohort,)):
            path = repo / name
            path.parent.mkdir()
            path.write_text('uncovered\n')
            ci.validate(opts)
            loaded = ci.load_receipt(opts.output, {'id': 41})
            self.assertEqual(loaded['counts'][name], {
                'lines_to_cover': 1, 'uncovered_lines': 1, 'conditions_to_cover': 2, 'uncovered_conditions': 2,
            })
            self.assertNotEqual(loaded['report_sha256'], loaded['generic_report_sha256'])
            self.assertEqual(loaded['generic_report_sha256'],
                             sha256((opts.output / coverage.GENERIC_REPORT).read_bytes()).hexdigest())
            measure.assert_called_once_with(unittest.mock.ANY, repo, unittest.mock.ANY)
        self.assertIs(seen['generic_measurement'], True)

    def test_a_core_without_branch_data_is_refused_even_when_a_module_has_some(self):
        # PR #229 review: the per-core branch requirement survives the package rollout.
        meta = json.dumps({'schema': 1, 'event': 'push', 'head_sha': MAIN, 'pr': None}).encode()
        package = next(iter(wheel.PACKAGES))
        first, second = sorted(wheel.CORES)
        branch = b'<line number="1" hits="1" branch="true" condition-coverage="50% (1/2)"/>'
        flat = b'<line number="1" hits="1"/>'
        report = (b'<coverage><packages><package><classes>'
                  + b''.join(f'<class filename="{name}"><lines>'.encode() + lines + b'</lines></class>'
                             for name, lines in ((first, flat), (second, branch), (f'{package}/m.py', branch),
                                                 (FORGED_SCRIPT, branch)))
                  + b'</classes></package></packages></coverage>')
        with self.validating({'meta.json': meta}, report) as (opts, _seen, repo):
            (repo / package).mkdir()
            (repo / package / 'm.py').write_text('if a:\n    b()\n')
            with self.assertRaisesRegex(PublishError, 'core has no branch coverage data'):
                ci.validate(opts)
            self.assertFalse((opts.output / 'receipt.json').exists())

    def test_a_package_module_missing_from_the_report_fails_closed(self):
        # A PR that adds a module no suite imports: Coverage.py leaves it out of the report, so
        # the run fails instead of publishing coverage without it.
        meta = json.dumps({'schema': 1, 'event': 'push', 'head_sha': MAIN, 'pr': None}).encode()
        for name, source, error in (
            ('untested module', 'def new():\n    return 1\n', 'exactly the measured files'),
            ('unparsable module', 'def (:\n', 'Could not list the measured files'),
            ('nested past the parser limit', 'x = ' + '(' * 100_000 + ')' * 100_000 + '\n',
             'Could not list the measured files'),
        ):
            with self.subTest(name), self.validating({'meta.json': meta}) as (opts, seen, repo):
                package = next(iter(wheel.PACKAGES))
                (repo / package).mkdir()
                (repo / package / 'new.py').write_text(source)
                with self.assertRaisesRegex(PublishError, error):
                    ci.validate(opts)
                self.assertFalse((opts.output / 'receipt.json').exists())

    def test_measurement_container_has_no_network_and_a_read_only_tree(self):
        store = Mock()
        store.run.return_value = (0, FORGED, b'')
        with TemporaryDirectory() as directory:
            (Path(directory) / 'tree').mkdir()
            ci.sandbox.measure(store, Path(directory) / 'tree', Path(directory) / 'tools', wheel)
        options = store.run.call_args.args[1]
        self.assertIn('--network=none', options)
        self.assertIn(f'{Path(directory) / "tree"}:/work:ro,Z', options)


    def scan_setup(self, root):
        directory = validated(root)
        work = root / 'work'
        work.mkdir()
        ci.write_json(work / 'state.json', {'schema': 1, 'run_id': 41, 'base': MAIN, 'identity': {}, 'policy': {'gate': 1},
                                            'baseline_run': 9, 'baseline': 'A' * 12})
        return SimpleNamespace(input=directory, work=work, output=root / 'baseline-out')

    @contextmanager
    def store(self, *_args):
        yield Mock()

    def test_token_reaches_only_the_scanner_and_leaves_the_environment(self):
        seen = {}

        def scanner(store, source, inputs, properties, token):
            seen.update(token=token, env=dict(os.environ), inputs=sorted(os.listdir(inputs)))
            return ['OK', 'T' * 12]

        with actions_env() as root:
            os.environ['SONAR_TOKEN'] = 'secret-value'
            opts = self.scan_setup(root)
            with patch.object(ci.sandbox, 'private_store', self.store), \
                    patch.object(ci.sandbox, 'scanner', side_effect=scanner), \
                    patch.object(ci, 'admitted'), patch.object(ci, 'scanner_properties', return_value=[]), \
                    patch.object(cloud, 'native_check_id', return_value=5), \
                    patch.object(cloud, 'confirm', return_value={'gate': 'OK'}) as confirm:
                self.assertEqual(ci.scan(opts), 0)
        self.assertEqual(seen['token'], b'secret-value')
        self.assertNotIn('SONAR_TOKEN', seen['env'])
        self.assertEqual(seen['inputs'], ['coverage.xml', 'sonar-project.properties'])
        args = confirm.call_args.args
        self.assertEqual((args[4], args[5], args[6]), ({'oc_controller.py'}, 5, 2))

    def scan_with_gate(self, gate, main, generic=None):
        with actions_env(producer_run(event='push', head_sha=MAIN, head_branch='main',
                                      head_repository={'full_name': checkout.REPOSITORY})
                         if main else None) as root:
            os.environ['SONAR_TOKEN'] = 'secret-value'
            opts = self.scan_setup(root)
            counts = {'oc_controller.py': CORE_COUNTS}
            generic_digest = None
            if generic is not None:
                counts[GenericReportTest.NAME] = dict(CORE_COUNTS, uncovered_lines=1)
                (opts.input / coverage.GENERIC_REPORT).write_bytes(generic)
                generic_digest = sha256(generic).hexdigest()
            if main:
                ci.write_json(opts.input / 'receipt.json', receipt(
                    event='push', head=MAIN, pr=None, branch='main', repository=checkout.REPOSITORY,
                    merge_base=MAIN, new_coverable=None, counts=counts, required=sorted(counts),
                    generic_report_sha256=generic_digest,
                    report_sha256=sha256((opts.input / 'report.xml').read_bytes()).hexdigest()))
            if generic is not None:
                self.stage_generic_inputs(opts)
            outcome = {'gate': gate, 'task': 'T' * 12, 'analysis': 'A' * 12, 'date': 'now',
                       'measures': counts}
            with patch.object(ci.sandbox, 'private_store', self.store), \
                    patch.object(ci.sandbox, 'scanner', return_value=[gate, 'T' * 12]), \
                    patch.object(ci, 'admitted'), patch.object(ci, 'scanner_properties', return_value=[]), \
                    patch.object(cloud, 'native_check_id', return_value=5), \
                    patch.object(cloud, 'confirm', return_value=outcome), \
                    patch('sys.stdout', new_callable=io.StringIO) as stdout:
                status = ci.scan(opts)
            kept = opts.output / 'baseline.json'
            return status, outputs(root), json.loads(kept.read_text()) if kept.exists() else None, stdout.getvalue()

    def stage_generic_inputs(self, opts):
        state_file = opts.work / 'state.json'
        current = json.loads(state_file.read_bytes())
        measured = ci.load_receipt(opts.input, producer_run())
        current['staged_scanner'] = ci.stage_active_scanner(opts.work, opts.input, measured)
        ci.write_json(state_file, current)

    def test_active_token_phase_reads_only_prepared_reports_and_checks_identity(self):
        cohort = coverage.GenericCohort((GenericReportTest.NAME,), ('pin',), None)
        for change in ('none', 'same bytes replaced', 'receipt replaced'):
            with self.subTest(change=change), actions_env() as root, \
                    patch.object(coverage, 'GENERIC_COHORTS', (cohort,)):
                work = root / 'work'
                work.mkdir()
                ci.write_json(work / 'state.json', {'schema': 1, 'run_id': 41, 'base': MAIN, 'identity': {},
                                                    'policy': {}, 'baseline_run': 9, 'baseline': 'A' * 12})
                opts = SimpleNamespace(input=validated(root, generic=b'generic'), work=work, output=root / 'out')
                self.stage_generic_inputs(opts)
                (opts.input / 'report.xml').unlink()
                (opts.input / coverage.GENERIC_REPORT).unlink()
                if change == 'same bytes replaced':
                    active = work / 'inputs' / coverage.GENERIC_REPORT
                    alternative = root / 'replacement'
                    alternative.write_bytes(active.read_bytes())
                    alternative.replace(active)
                if change == 'receipt replaced':
                    shared = opts.input / 'receipt.json'
                    shared.write_bytes(shared.read_bytes() + b' ')
                os.environ['SONAR_TOKEN'] = 'secret-value'
                with patch.object(ci.sandbox, 'private_store', self.store), \
                        patch.object(ci.sandbox, 'scanner', return_value=['OK', 'T' * 12]) as scanner, \
                        patch.object(coverage.XML, 'fromstring', side_effect=AssertionError('parsed during scan')), \
                        patch.object(ci, 'admitted'), patch.object(cloud, 'native_check_id', return_value=5), \
                        patch.object(cloud, 'confirm', return_value={'gate': 'OK'}):
                    if change == 'none':
                        self.assertEqual(ci.scan(opts), 0)
                        scanner.assert_called_once()
                    else:
                        with self.assertRaisesRegex(PublishError, 'changed'):
                            ci.scan(opts)
                        scanner.assert_not_called()

    def test_failing_main_gate_still_keeps_the_baseline(self):
        # PR #217 review: main's gate was ERROR, and a failed scan step skipped the baseline upload,
        # so no PR could ever find a baseline. The run must succeed once the analysis is verified.
        status, out, kept, printed = self.scan_with_gate('ERROR', main=True)
        self.assertEqual(status, 0)
        self.assertEqual(out, {'baseline': 'written'})
        self.assertEqual((kept['main'], kept['analysis']), (MAIN, 'A' * 12))
        self.assertIn('::warning::Main quality gate is ERROR', printed)
        self.assertEqual(self.scan_with_gate('OK', main=True)[:2], (0, {'baseline': 'written'}))

    def test_failing_main_gate_keeps_truthful_generic_metrics(self):
        name = GenericReportTest.NAME
        cohort = coverage.GenericCohort((name,), ('pin',), None)
        with patch.object(coverage, 'GENERIC_COHORTS', (cohort,)):
            status, out, kept, _ = self.scan_with_gate('ERROR', main=True, generic=b'partial report')
        self.assertEqual((status, out), (0, {'baseline': 'written'}))
        self.assertEqual(kept['measures'][name]['uncovered_lines'], 1)

    def test_failing_pr_gate_still_fails_the_run_and_keeps_no_baseline(self):
        status, out, kept, _ = self.scan_with_gate('ERROR', main=False)
        self.assertEqual((status, out, kept), (1, {}, None))

    def test_moved_revision_skips_without_scanning(self):
        with actions_env() as root:
            os.environ['SONAR_TOKEN'] = 'secret-value'
            opts = self.scan_setup(root)
            with patch.object(ci.sandbox, 'private_store', self.store), \
                    patch.object(ci.sandbox, 'scanner', side_effect=AssertionError('scanned')), \
                    patch.object(ci, 'admitted', side_effect=ci.Skip('moved')), \
                    self.assertRaises(ci.Skip):
                ci.scan(opts)

    def test_empty_token_fails_before_reading_anything(self):
        with actions_env(), patch.object(ci, 'workflow_run', side_effect=AssertionError('read')), \
                self.assertRaisesRegex(PublishError, 'empty'):
            ci.scan(SimpleNamespace())

    def test_pr_scan_requires_a_verified_baseline(self):
        with actions_env() as root:
            os.environ['SONAR_TOKEN'] = 'secret-value'
            opts = self.scan_setup(root)
            state = json.loads((opts.work / 'state.json').read_text())
            ci.write_json(opts.work / 'state.json', {**state, 'baseline': None})
            with patch.object(ci.sandbox, 'scanner', side_effect=AssertionError('scanned')), \
                    self.assertRaisesRegex(PublishError, 'no verified main baseline'):
                ci.scan(opts)

    def test_skip_is_reported_as_an_output(self):
        for retry in (False, True):
            with self.subTest(retry=retry), actions_env() as root, \
                    patch.object(ci, 'prepare', side_effect=ci.Skip('moved', retry=retry)):
                self.assertEqual(ci.main(['prepare', '--input', 'in', '--work', 'w']), 0)
                self.assertEqual(outputs(root), {'skip': 'true', 'retry': str(retry).lower()})


class GitHubTransportTest(unittest.TestCase):
    def test_token_goes_on_stdin_and_only_to_the_github_api(self):
        calls = []

        def capture(command, **kwargs):
            calls.append((command, kwargs.get('payload')))
            return 0, b'{}', b''

        with patch.object(cloud, 'capture', side_effect=capture), patch.object(cloud, 'GITHUB_TOKEN', 'ghs_x'):
            cloud.download('https://api.github.com/repos/o/r/pulls/1', 100)
            cloud.download('https://sonarcloud.io/api/x', 100)
        (github_command, github_payload), (sonar_command, sonar_payload) = calls
        self.assertEqual((github_command[-1], github_payload), ('github', b'ghs_x\n'))
        self.assertEqual((sonar_command[-1], sonar_payload), ('api', None))
        self.assertNotIn('ghs_x', ' '.join(github_command))

    def test_authenticated_mode_refuses_other_hosts_and_missing_tokens(self):
        for url, token in (('https://sonarcloud.io/api/x', 't'), ('https://api.github.com/x', None),
                           ('https://api.github.com.evil/x', 't')):
            with self.subTest(url=url), self.assertRaises(ValueError):
                http.request(url, 10, 'github', token)



class ConsumerEdgeTests(unittest.TestCase):
    """Refusals of the consumer phases that the scenario tests do not reach."""

    def test_reads_refuse_growth_and_invalid_json(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'state.json'
            path.write_bytes(b'xxxxx')
            real_fstat = os.fstat

            def shrunk(number):
                info = real_fstat(number)
                return os.stat_result((*tuple(info)[:6], 0, *tuple(info)[7:]))

            with patch.object(ci.os, 'fstat', side_effect=shrunk), self.assertRaisesRegex(PublishError, 'exceeds 2'):
                ci.read_bytes(path, 2)
            path.write_bytes(b'not json')
            with self.assertRaisesRegex(PublishError, 'not valid JSON'):
                ci.read_json(path, 100, ci.STATE_KEYS)

    def meta(self, root, **changes):
        directory = root / 'input'
        directory.mkdir(exist_ok=True)
        ci.write_json(directory / ci.META, {'schema': 1, 'event': 'pull_request', 'head_sha': HEAD, 'pr': 7,
                                            **changes})
        return SimpleNamespace(input=directory, output=root / 'output', trusted=REPO)

    def test_validate_needs_matching_metadata_and_a_tree_without_sonar_settings(self):
        with actions_env() as root, patch.object(ci, 'bind_main', return_value=MAIN):
            with self.assertRaisesRegex(PublishError, 'metadata does not match'):
                ci.validate(self.meta(root, head_sha=OLD))
            tree = root / 'tree'
            tree.mkdir()
            (tree / ci.PROPERTIES).write_text('sonar.projectKey=x\n')
            with patch.object(ci, 'revision_for', return_value=PR_REVISION), \
                    patch.object(checkout, 'checkout', return_value=(tree, {}, OLD)), \
                    self.assertRaisesRegex(PublishError, 'its own sonar-project.properties'):
                ci.validate(self.meta(root))

    def test_the_policy_must_not_be_automatic(self):
        with patch.object(cloud, 'mode_policy', return_value=(True, {'gate': 1})), \
                self.assertRaisesRegex(PublishError, 'Automatic Analysis'):
            ci.current_policy()
        with patch.object(cloud, 'mode_policy', return_value=(False, {'gate': 1})):
            self.assertEqual(ci.current_policy(), {'gate': 1})

    def test_finding_a_baseline_waits_for_one_to_appear(self):
        with patch.object(ci, 'baseline_runs', side_effect=[[], [5, 7]]), patch.object(ci.time, 'sleep') as slept:
            self.assertEqual(ci.find_baseline(MAIN, wait=60), 7)
        slept.assert_called_once_with(20)

    def test_prepare_needs_the_validated_main_and_revision(self):
        with actions_env() as root:
            opts = SimpleNamespace(input=validated(root), work=root / 'work', trusted=REPO)
            with patch.object(ci, 'bind_main', return_value=OLD), \
                    self.assertRaisesRegex(PublishError, 'validated against another main'):
                ci.prepare(opts)
            with patch.object(ci, 'bind_main', return_value=MAIN), \
                    patch.object(checkout, 'main_at_or_after', return_value=MAIN), \
                    patch.object(ci, 'revision_for', return_value=MAIN_REVISION), \
                    self.assertRaisesRegex(PublishError, 'no longer matches the validated revision'):
                ci.prepare(opts)

    def test_baseline_expects_a_pull_request_run(self):
        with actions_env() as root:
            work = root / 'work'
            work.mkdir()
            ci.write_json(work / ci.STATE, {'schema': 1, 'run_id': 99, 'base': MAIN, 'identity': {}, 'policy': {},
                                            'baseline_run': None, 'baseline': None})
            opts = SimpleNamespace(input=validated(root), work=work, baseline=root / 'baseline')
            with self.assertRaisesRegex(PublishError, 'No pull request baseline is expected'):
                ci.baseline(opts)

    def test_scan_admission_and_report_integrity(self):
        self.assertIn('sonar.pullrequest.key=7', ci.scanner_properties(PR_REVISION))
        state = {'base': MAIN, 'policy': {'gate': 1}}
        with patch.object(ci, 'revision_for', return_value=PR_REVISION), \
                patch.object(ci, 'current_policy', return_value={'gate': 2}), \
                self.assertRaisesRegex(PublishError, 'gate policy changed'):
            ci.admitted(producer_run(), {'pr': 7}, state, PR_REVISION)
        with actions_env() as root, patch.dict(os.environ, {'SONAR_TOKEN': 'token'}), \
                patch.object(ci, 'workflow_run', return_value=producer_run()), \
                patch.object(ci, 'load_receipt', return_value=receipt(report_sha256='0' * 64, pr=None)), \
                patch.object(ci, 'read_json', return_value={'run_id': 41, 'base': MAIN}), \
                patch.object(ci, 'receipt_revision', return_value=MAIN_REVISION), \
                patch.object(ci, 'read_bytes', return_value=b'<coverage/>'), \
                self.assertRaisesRegex(PublishError, 'report changed after validation'):
            ci.scan(SimpleNamespace(input=root, work=root, output=root / 'out'))

    def test_arguments_and_the_script_entry_point(self):
        with patch('sys.stderr', StringIO()), self.assertRaises(SystemExit):
            ci.arguments(['validate', '--input', 'x'])
        with patch.dict(os.environ, {}, clear=True), patch.object(ci, 'validate', side_effect=ci.Skip('newer run')), \
                redirect_stdout(StringIO()) as printed:
            self.assertEqual(ci.main(['validate', '--input', 'x', '--output', 'y']), 0)
        self.assertIn('Skipped: newer run', printed.getvalue())
        stderr = StringIO()
        with patch.dict(os.environ, {'SONAR_TOKEN': 'token'}, clear=True), \
                patch.object(sys, 'argv', ['sonar_ci.py', 'validate', '--input', 'x', '--output', 'y']), \
                patch('sys.stderr', stderr), self.assertRaises(SystemExit) as exited:
            runpy.run_path(ci.__file__, run_name='__main__')
        self.assertEqual(exited.exception.code, 1)
        self.assertIn('validate must run without the Sonar token', stderr.getvalue())


if __name__ == '__main__':
    unittest.main()
