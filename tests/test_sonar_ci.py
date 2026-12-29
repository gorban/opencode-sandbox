"""K1-A Sonar consumer: untrusted-artifact, binding, baseline and token boundaries, all stubbed."""

from contextlib import ExitStack, contextmanager, redirect_stdout
from hashlib import sha256
from io import StringIO
import base64
import copy
import io
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError
import copy as CE_BASE_copy
import datetime as CE_BASE_datetime
import tempfile as CE_BASE_tempfile
from pathlib import Path as CE_BASE_Path
from types import SimpleNamespace as CE_BASE_Namespace
import unittest as CE_BASE_unittest
from unittest.mock import patch as CE_BASE_patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools' / 'ci'))

import core_coverage as wheel
import sonar_checkout as checkout
import sonar_ci as ci
import sonar_cloud as cloud
import sonar_coverage as coverage
import sonar_js as js
import sonar_r5_python_copy as python_copy
import sonar_r5_roles as roles
import sonar_r5_source as held_source
import sonar_r5_stage as native_stage
import sonar_exec
from sonar_exec import PublishError
import sonar_http as http
import sonar_ci as CE_BASE_ci
import sonar_cloud as CE_BASE_cloud
import sonar_checkout as CE_BASE_checkout



SCANNER_TOKEN = 'synthetic-scanner-credential-12345'
MAIN = 'a' * 40
HEAD = 'b' * 40
OLD = 'c' * 40
FORK = 'fork/opencode-sandbox'
FORK_ID = 2000001
PR_REVISION = checkout.Revision(HEAD, MAIN, 7, 'fix/core', FORK)
MAIN_REVISION = checkout.Revision(MAIN, MAIN)
REPO = Path(__file__).resolve().parents[1]


# The coverage measurement sets exactly this, and runs on a copy of the tree without .git. Only
# there may a test that needs the Git checkout skip; anywhere else a missing .git fails it.
MEASUREMENT_COPY = os.environ.get('COVERAGE_RCFILE') == '/inputs/coverage.ini'
MEASURED = wheel.measured_files(REPO)[0]
CORE_COUNTS = {'lines_to_cover': 2, 'uncovered_lines': 0, 'conditions_to_cover': 0, 'uncovered_conditions': 0}


def assert_context_refused(test, manager, reason):
    with ExitStack() as stack:
        test.assertRaisesRegex(PublishError, reason, stack.enter_context, manager)


def producer_run(**changes):
    run = {'id': 41, 'path': ci.PRODUCER, 'event': 'pull_request', 'conclusion': 'success',
           'head_sha': HEAD, 'head_branch': 'fix/core', 'repository': {'full_name': checkout.REPOSITORY},
           'head_repository': {'id': FORK_ID, 'full_name': FORK}}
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


class GeneratorAdapterTest(unittest.TestCase):
    """Exercise the entire Python adapter with in-memory native report shapes."""

    negative = 'apps/dashboard/src/lib/fixtures/generate/negative.mjs'

    @staticmethod
    def encode(data):
        return base64.b64encode(data).decode('ascii')

    @staticmethod
    def frame(envelope):
        return js.FRAME + json.dumps(envelope, separators=(',', ':')).encode('ascii') + b'\n'

    def setUp(self):
        self.assets = {name: (REPO / name).read_bytes() for name, _ in js.ASSETS}
        paths = self.assets[str(js.PATH_LIST)].decode('ascii').splitlines()
        self.sources = {str(path): b'{}\n' for path in js.INPUTS}
        self.totals = dict(js.DENOMINATORS)
        self.sources.update({name: b'// test\n' * lines for name, (lines, _, _) in self.totals.items()})
        for name, versions in js.REVIEWED_GENERATORS.items():
            data = (REPO / name).read_bytes()
            self.sources[name] = data
            self.totals[name] = dict(versions)[sha256(data).hexdigest()]
        self.sources.update({str(js.FIXTURES / path): b'{}\n' for path in paths})
        self.sources[str(js.FIXTURES / 'manifest.json')] = json.dumps({
            'files': {name: {} for name in paths if name != 'manifest.json'},
        }).encode('ascii')
        self.read = Mock(side_effect=self.read_source)
        self.asset = Mock(side_effect=self.assets.__getitem__)
        self.inputs = js.prepare(self.read, self.asset)
        self.golden = self.frame({'fixtures': [
            {'path': name, 'data': self.encode(self.sources[str(js.FIXTURES / name)])}
            for name in self.inputs.paths
        ]})
        self.events = []

    def read_source(self, name, limit):
        data = self.sources[name]
        self.assertLessEqual(len(data), limit)
        self.assertNotIn(name, self.assets)
        return data

    def worker(self, number, urls):
        function = {'functionName': '', 'isBlockCoverage': True,
                    'ranges': [{'startOffset': 0, 'endOffset': 1, 'count': 1}]}
        body = json.dumps({'timestamp': 12.5, 'result': [
            {'scriptId': str(index), 'url': url, 'functions': [function]}
            for index, url in enumerate(urls, 1)
        ]}).encode('ascii')
        return {'name': f'coverage-{number}-1234567890123-0.json', 'data': self.encode(body)}

    def report(self, change=None, *, target=None):
        target = target or self.negative
        rows = ['TN:']
        for name, (lines, branches, functions) in self.totals.items():
            variant = change if name == target else None
            rows.append(f'SF:{name}')
            rows.extend(f'FN:{i},toy{i}' for i in range(1, functions + 1))
            missed_function = variant == 'missed-function'
            rows.extend(f'FNDA:{int(not missed_function or i != 1)},toy{i}' for i in range(1, functions + 1))
            rows.extend((f'FNF:{functions}', f'FNH:{functions - int(missed_function)}'))
            branch_rows = [(52 if i < 2 and name == target else i + 1, i)
                           for i in range(branches)]
            if variant == 'shortened':
                branch_rows.pop()
            rows.extend(f'BRDA:{line},0,{i},' + ('-' if variant == 'partial' and i == 1 else '1')
                        for line, i in branch_rows)
            rows.extend((f'BRF:{len(branch_rows)}', f'BRH:{len(branch_rows) - (variant == "partial")}'))
            missed = {'contradiction': 52, 'missed-line': lines}.get(variant)
            rows.extend(f'DA:{i},{int(i != missed)}'
                        for i in range(1, lines + 1) if variant != 'orphan' or i != 52)
            rows.extend((f'LH:{lines - (variant in ("orphan", "contradiction", "missed-line"))}',
                         f'LF:{lines - (variant == "orphan")}', 'end_of_record'))
        urls = [js.FILE_PREFIX + str(path) for path in js.EXECUTABLES]
        return {'lcov': self.encode(('\n'.join(rows) + '\n').encode('ascii')),
                'coverage': [self.worker(1, ['node:fs', *urls]), self.worker(2, urls[:1])]}

    def test_asset_callbacks_and_generated_report_shapes(self):
        self.assertEqual([call.args for call in self.asset.call_args_list], [(name,) for name, _ in js.ASSETS])
        names = [call.args[0] for call in self.read.call_args_list]
        self.assertEqual(len(names), len(set(names)))
        self.assertEqual((len(self.inputs.staged), len(self.inputs.golden)), (28, 157))
        with self.assertRaisesRegex(PublishError, 'input custody'):
            js.prepare(self.read_source, lambda name: self.assets[name] + b'\n')
        full = js.parse_measurement(self.frame(self.report()), self.inputs)
        unchanged = str(js.GENERATE / 'events.mjs')
        partial = js.parse_measurement(self.frame(self.report('partial', target=unchanged)), self.inputs)
        self.assertEqual(set(full), set(js.PATHS))
        self.assertEqual({name: (len(rows), sum(row[2] for row in rows)) for name, rows in full.items()},
                         {name: totals[:2] for name, totals in self.totals.items()})
        self.assertEqual([row for rows in full.values() for row in rows if not row[1] or row[2] != row[3]], [])
        self.assertEqual([(name, row) for name, rows in partial.items() for row in rows if row[2] != row[3]],
                         [(unchanged, (52, True, 2, 1))])

    def test_generator_ledger_has_two_versions_only_for_the_reviewed_paths(self):
        reviewed = {'common.mjs', 'crew-parts.mjs', 'crew.mjs', 'design.mjs', 'negative.mjs'}
        self.assertEqual(set(js.REVIEWED_GENERATORS), {str(js.GENERATE / name) for name in reviewed})
        self.assertTrue(js.DENOMINATORS.keys().isdisjoint(js.REVIEWED_GENERATORS))
        self.assertEqual(set(self.totals), set(js.PATHS))
        for versions in js.REVIEWED_GENERATORS.values():
            self.assertEqual(len(versions), 2)
            self.assertEqual(len(dict(versions)), 2)
            for digest, counts in versions:
                self.assertRegex(digest, r'\A[0-9a-f]{64}\Z')
                self.assertEqual(len(counts), 3)
                self.assertTrue(all(type(n) is int and n >= 0 for n in counts))

    def test_same_length_edit_cannot_reuse_generator_counts(self):
        before = self.sources[self.negative]
        self.sources[self.negative] = b'!' + before[1:]
        inputs = js.prepare(self.read_source, self.asset)
        with self.assertRaisesRegex(PublishError, 'native receipt') as failure:
            js.parse_measurement(self.frame(self.report()), inputs)
        self.assertIn('generator source', str(failure.exception.__cause__))

    def test_source_selects_one_row_even_when_both_have_the_same_line_count(self):
        name = self.negative
        first = self.sources[name]
        second = b'!' + first[1:]
        lines, branches, functions = self.totals[name]
        old = sha256(first).hexdigest(), (lines, branches, functions)
        new = sha256(second).hexdigest(), (lines, branches + 1, functions + 1)
        pins = {name: (old, new)}
        # Keep the other four paths in the same column for the two acceptance cases.
        for column, (content, accepted, other) in enumerate(((first, old, new), (second, new, old))):
            self.sources[name] = content
            inputs = js.prepare(self.read_source, self.asset)
            for path in js.REVIEWED_GENERATORS.keys() - {name}:
                actual = sha256(self.sources[path]).hexdigest(), self.totals[path]
                slots = [('0' * 64, self.totals[path])] * 2
                slots[column] = actual
                pins[path] = tuple(slots)
            with patch.object(js, 'REVIEWED_GENERATORS', pins):
                self.totals[name] = accepted[1]
                self.assertIn(name, js.parse_measurement(self.frame(self.report()), inputs))
                for wrong in (other[1], (lines, other[1][1], accepted[1][2]),
                              (lines, accepted[1][1], other[1][2])):
                    self.totals[name] = wrong
                    with self.assertRaisesRegex(PublishError, 'native receipt') as failure:
                        js.parse_measurement(self.frame(self.report()), inputs)
                    self.assertIn('denominator', str(failure.exception.__cause__))
                mixed = dict(self.sources)
                mixed[name] = second if column == 0 else first
                with self.assertRaisesRegex(ValueError, 'Mixed'):
                    js.generator_totals(mixed)
        with patch.object(js, 'REVIEWED_GENERATORS', {name: (old, old)}):
            with self.assertRaisesRegex(ValueError, 'ambiguous'):
                js.generator_totals({name: first})

    def test_full_role_refuses_a_missed_branch_or_line_in_a_reviewed_generator(self):
        for variant in ('partial', 'missed-line'):
            with self.subTest(variant=variant), self.assertRaisesRegex(PublishError, 'native receipt') as failure:
                self.measure(change=variant)
            self.assertIn('uncovered lines, branches or functions', str(failure.exception.__cause__))

    def test_full_role_refuses_a_missed_function_with_full_lines_and_branches(self):
        with self.assertRaisesRegex(PublishError, 'native receipt') as failure:
            self.measure(change='missed-function')
        self.assertIn('uncovered lines, branches or functions', str(failure.exception.__cause__))

    def test_native_numeric_fields_only_accept_ascii_digits(self):
        self.assertIsNotNone(js.INTEGER.fullmatch('12'))
        self.assertIsNone(js.INTEGER.fullmatch('1\N{ARABIC-INDIC DIGIT TWO}'))
        self.assertIsNotNone(js.PROFILE.fullmatch('coverage-12-1234567890123-0.json'))
        self.assertIsNone(js.PROFILE.fullmatch('coverage-1\N{ARABIC-INDIC DIGIT TWO}-1234567890123-0.json'))
        self.assertIsNone(js.PROFILE.fullmatch('coverage-12-123456789012\N{ARABIC-INDIC DIGIT THREE}-0.json'))

    def test_invalid_native_shapes_refuse(self):
        invalid = [(self.frame(self.report(variant)), reason) for variant, reason in (
            ('orphan', 'line and branch'), ('contradiction', 'line and branch'),
            ('shortened', 'independent generator denominator'),
        )]
        receipt = self.report()
        receipt['coverage'][1]['name'] = receipt['coverage'][0]['name']
        invalid.append((self.frame(receipt), 'duplicate V8 worker'))
        receipt = self.report()
        receipt['coverage'][1] = self.worker(2, [js.FILE_PREFIX + 'unowned.mjs'])
        invalid.append((self.frame(receipt), 'Unlisted V8 file'))
        invalid.append((js.FRAME + b'{"coverage":NaN,"lcov":""}\n', 'Invalid JSON constant'))
        for frame, reason in invalid:
            with self.subTest(reason=reason), self.assertRaisesRegex(PublishError, 'native receipt') as failure:
                js.parse_measurement(frame, self.inputs)
            self.assertIn(reason, str(failure.exception.__cause__))

    def measure(self, *, identity=None, golden=None, stage_failure=False, change=None):
        store = Mock(root=Path('/held/js-store'))

        def require(*command, **limits):
            if command[0] == 'pull':
                self.assertEqual(command, ('pull', '--quiet', '--platform=linux/amd64',
                                           '--authfile=/held/js-store/auth.json', js.IMAGE))
                self.assertEqual(limits, {'timeout': 360, 'limit': 131_072, 'label': 'pull_js'})
            else:
                self.assertEqual(command, ('image', 'inspect', js.IMAGE, '--format',
                                           '{{.Digest}}|{{.Id}}|{{.Created}}|{{.Architecture}}|{{.Os}}'))
                self.assertEqual(limits, {'timeout': 30, 'limit': 4096, 'label': 'inspect_js'})
            self.events.append(command[0])
            return js.IMAGE_INSPECT.encode('ascii') + b'\n' if identity is None else identity

        def run(image, options, entry, **limits):
            mode = entry[3]
            self.events.append(mode)
            self.assertEqual(image, js.IMAGE)
            self.assertEqual(limits, {'timeout': 45, 'limit': js.RESULT_LIMIT, 'user': '111:112', 'label': 'run_js'})
            self.assertIn('--network=none', options)
            self.assertIn('-v=/held/repo:/work/repo:ro,Z', options)
            self.assertIn('-v=/held/assets/resolv.conf:/etc/resolv.conf:ro,Z', options)
            includes = tuple('--test-coverage-include=' + path for path in js.PATHS)
            specs = (str(js.REGEN_SPEC), str(js.EDGE_SPEC)) if mode == 'full' else (str(js.REGEN_SPEC),)
            self.assertEqual(entry, ('-ec', js.RUN, 'js-coverage', mode, *includes, *specs))
            output = (self.golden if golden is None else golden) if mode == 'golden' else self.frame(self.report(change))
            return 0, output, b''

        @contextmanager
        def stage(mode, sources, tooling):
            self.assertIs(sources, self.inputs.staged)
            self.assertIs(tooling, self.inputs.tooling)
            self.events.append(mode + '-enter')
            yield Path('/held/repo'), Path('/held/assets')
            self.events.append(mode + '-exit')
            if stage_failure:
                raise OSError('private inert stage identity changed')

        store.check_pins.side_effect = lambda: self.events.append('pin')
        store.require.side_effect = require
        store.run.side_effect = run
        with patch.object(js.os, 'getuid', return_value=111), patch.object(js.os, 'getgid', return_value=112):
            return js.measure_prepared(store, self.inputs, stage)

    def test_golden_and_full_use_closed_roles_and_keep_pins(self):
        self.assertEqual(self.measure(), js.parse_measurement(self.frame(self.report()), self.inputs))
        self.assertEqual(self.events, ['pin', 'pull', 'pin', 'image', 'pin', 'golden-enter', 'pin',
                                       'golden', 'pin', 'golden-exit', 'full-enter', 'pin', 'full', 'pin',
                                       'full-exit'])

    def test_failed_image_golden_and_stage_exit_stop_before_full(self):
        for options, message, events in (
            ({'identity': b'wrong\n'}, 'image identity', ['pin', 'pull', 'pin', 'image']),
            ({'golden': self.frame({'fixtures': []})}, 'golden verification', [
                'pin', 'pull', 'pin', 'image', 'pin', 'golden-enter', 'pin', 'golden', 'pin', 'golden-exit',
            ]),
            ({'stage_failure': True}, 'measurement', [
                'pin', 'pull', 'pin', 'image', 'pin', 'golden-enter', 'pin', 'golden', 'pin', 'golden-exit',
            ]),
        ):
            self.events.clear()
            with self.subTest(options=options), self.assertRaisesRegex(PublishError, message):
                self.measure(**options)
            self.assertEqual(self.events, events)


HELD_C = 'oc_claude/native_namespace.c'
HELD_GO = 'docs/prds/spikes/e1/clients/go_tls.go'
HELD_JS = 'apps/dashboard/src/lib/fixtures/generate/commands.mjs'
HELD_SUPPORT = 'docs/prds/spikes/m/web-ui/fixtures/workspace.mjs'
HELD_REFERENCE = 'apps/dashboard/src/lib/fixtures/commands/golden.json'


class R5HeldSourceTest(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory(prefix='r5-source-inert-')
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name) / 'checkout'
        self.root.mkdir(mode=0o700)
        for path in held_source.OWNERS:
            self.write(path, b'one\ntwo\n')
        self.write(HELD_REFERENCE, b'{}\n')
        self.write(HELD_SUPPORT, b'fixture\n')
        self.write('apps/dashboard/.claude/private-scope.note', b'example\n')
        self.write('apps/dashboard/package-lock.json', b'{}\n')
        self.write('docs/prds/spikes/i4f/ordinary-client', b'fixture\n', mode=0o755)
        self.write('docs/prds/spikes/k1/fixture.sh', b'fixture\n')
        (self.root / '.git').mkdir()
        (self.root / '.git/opaque').symlink_to('ordinary-unexamined')

    def write(self, path, body, mode=0o644):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(body)
        file.chmod(mode)
        return file

    def captured(self, *, root=None, owners=held_source.OWNERS, coverage=held_source.COVERAGE_EXCLUSIONS,
                 source=held_source.SOURCE_EXCLUSIONS):
        return held_source.materialized_source(root or self.root, owners, source_exclusions=source,
                                               coverage_exclusions=coverage)

    def measure(self, capture, extra=()):
        read = capture.reader(held_source.OWNERS | set(extra))
        for path in sorted(held_source.OWNERS | set(extra)):
            read(path, 256)
        return read

    def test_active_scope_and_only_captured_owner_line_limits(self):
        with self.captured() as capture:
            slot = capture.reader((HELD_C, HELD_GO, HELD_REFERENCE, HELD_SUPPORT))
            self.assertEqual(slot(HELD_C, 256), b'one\ntwo\n')
            read = self.measure(capture, (HELD_REFERENCE, HELD_SUPPORT))
            receipt = capture.recheck()
            self.assertEqual(receipt.line_limits, {name: 2 for name in held_source.OWNERS})
            self.assertEqual(set(receipt.bindings), held_source.OWNERS | {HELD_REFERENCE, HELD_SUPPORT})
            self.assertEqual(receipt.bindings[HELD_REFERENCE].line_limit, 1)
            self.assertEqual(receipt.counted_entries, len(capture.scope) + 2)
            self.assertIn('docs/prds/spikes/k1', capture.scope)
            self.assertNotIn('docs/prds/spikes/k1/fixture.sh', capture.scope)
            self.assertNotIn('apps/dashboard/.claude/private-scope.note', capture.scope)
            self.assertIn('apps/dashboard/package-lock.json', capture.scope)
            self.assertFalse(any('.git' in path for path in capture.scope))
            with self.assertRaisesRegex(PublishError, 'unavailable'):
                read(HELD_JS, 256)

    def test_empty_registry_does_not_inspect_path_config_or_clock(self):
        with (
            patch.object(held_source, 'open_directory', side_effect=AssertionError('opened')) as opened,
            patch.object(held_source.time, 'monotonic_ns', side_effect=AssertionError('clock')) as clock,
        ):
            with held_source.materialized_source(object(), (), source_exclusions=object(),
                                                   coverage_exclusions=object()) as result:
                self.assertIsNone(result)
        opened.assert_not_called()
        clock.assert_not_called()

    def test_wrong_settings_or_owner_set_refuse_before_root_open(self):
        with patch.object(held_source, 'open_directory', side_effect=AssertionError('opened')):
            assert_context_refused(self, self.captured(owners=held_source.OWNERS - {HELD_C}), 'ownership differs')
            for options in ({'coverage': 'apps/**'}, {'source': held_source.SOURCE_EXCLUSIONS + ',oc_claude/**'}):
                with self.subTest(options=options):
                    assert_context_refused(self, self.captured(**options), 'settings differ')
        self.assertTrue(held_source.excluded('apps/dashboard/svelte-docs/extra.js'))
        self.assertTrue(held_source.excluded('apps/dashboard/src/lib/contract/generated/new.data'))
        self.assertFalse(held_source.excluded('apps/dashboard/new/extra.data'))

    def test_unclassified_leaf_under_direct_pattern_is_not_pruned(self):
        for path in ('apps/direct/leaf.data', 'docs/prds/new/a', 'apps/dashboard/unowned/child.jsx',
                     'apps/dashboard/src/lib/fixtures/generate/extra.cjs'):
            with self.subTest(path=path):
                file = self.write(path, b'fixture\n', mode=0o755)
                assert_context_refused(self, self.captured(), 'no exact coverage owner')
                file.unlink()

    def test_symlinks_and_hardlinks_never_admit_source(self):
        file = self.root / HELD_GO
        parked = self.root / 'parked'
        file.rename(parked)
        file.symlink_to(parked)
        assert_context_refused(self, self.captured(), 'not an admitted regular file')
        file.unlink()
        parked.rename(file)
        linked = self.root.parent / 'alias'
        linked.hardlink_to(file)
        assert_context_refused(self, self.captured(), 'not an admitted regular file')
        linked.unlink()
        shortcut = self.root.parent / 'shortcut'
        shortcut.symlink_to(self.root, target_is_directory=True)
        assert_context_refused(self, self.captured(root=shortcut), 'scope preflight')
        explicit = self.root / HELD_SUPPORT
        explicit.unlink()
        explicit.symlink_to(file)
        with self.captured() as captured:
            read = captured.reader((HELD_SUPPORT,))
            with self.assertRaisesRegex(PublishError, 'mode, links or size'):
                read(HELD_SUPPORT, 256)

    def test_missing_owners_and_invalid_path_components_refuse(self):
        (self.root / HELD_C).unlink()
        assert_context_refused(self, self.captured(), 'scope preflight')
        self.write(HELD_C, b'one\ntwo\n')
        branches = 'docs/' + '/'.join(f'd{i}' for i in range(17)) + '/x'
        self.write(branches, b'x')
        assert_context_refused(self, self.captured(), 'source path or depth')
        with self.assertRaisesRegex(PublishError, 'source path or depth'):
            held_source.validate_parts(('apps', '.git'))

    def test_entry_budget_combines_unpruned_roots_and_explicit_extra_leaves(self):
        with self.captured() as probe:
            count = len(probe.scope)
        with patch.object(held_source, 'FILE_COUNT_LIMIT', count - 1):
            assert_context_refused(self, self.captured(), 'entry budget')
        with patch.object(held_source, 'FILE_COUNT_LIMIT', count + 1):
            with self.captured() as capture:
                read = capture.reader((HELD_REFERENCE, HELD_SUPPORT))
                self.assertEqual(read(HELD_REFERENCE, 256), b'{}\n')
                self.assertEqual(read(HELD_REFERENCE, 256), b'{}\n')
                with self.assertRaisesRegex(PublishError, 'entry budget'):
                    read(HELD_SUPPORT, 256)

    def test_size_limit_and_private_reader_authority(self):
        with self.captured() as capture:
            read = capture.reader((HELD_JS,))
            with self.assertRaisesRegex(PublishError, 'outside the read authority'):
                read(HELD_GO, 256)
        with self.captured() as capture:
            read = capture.reader((HELD_JS,))
            with self.assertRaisesRegex(PublishError, 'mode, links or size'):
                read(HELD_JS, 2)

    def test_missing_explicit_leaf_latches_the_whole_capture(self):
        missing = 'docs/prds/spikes/m/web-ui/fixtures/not-present.json'
        with self.captured() as capture:
            read = capture.reader((missing, HELD_GO))
            with self.assertRaisesRegex(PublishError, 'source I/O or identity failed') as refused:
                read(missing, 256)
            self.assertIsInstance(refused.exception.__cause__, FileNotFoundError)
            self.assertNotIn(missing, capture.leaves)
            with self.assertRaisesRegex(PublishError, 'unavailable'):
                read(HELD_GO, 256)

    def test_file_growth_during_bounded_read_fails_before_binding(self):
        with self.captured() as capture:
            read = capture.reader((HELD_JS,))
            original_read = os.read

            def grow_then_read(fd, count):
                with (self.root / HELD_JS).open('ab') as leaf:
                    leaf.write(b'x')
                return original_read(fd, count)

            with patch.object(held_source.os, 'read', side_effect=grow_then_read):
                with self.assertRaisesRegex(PublishError, 'size changed during read'):
                    read(HELD_JS, 256)
            self.assertNotIn(HELD_JS, capture.leaves)
            with self.assertRaisesRegex(PublishError, 'unavailable'):
                read(HELD_JS, 256)

    def test_in_place_and_same_size_name_replacement_refuse_during_read(self):
        original_read = os.read
        for attack in ('in-place', 'replacement'):
            with self.subTest(attack=attack), self.captured() as capture:
                path = self.root / HELD_JS
                read = capture.reader((HELD_JS,))

                def touched(fd, count):
                    value = original_read(fd, count)
                    if value:
                        if attack == 'in-place':
                            path.write_bytes(b'bad\ntwo\n')
                        else:
                            path.rename(self.root / 'displaced')
                            self.write(HELD_JS, b'one\ntwo\n')
                    return value

                with patch.object(held_source.os, 'read', side_effect=touched):
                    with self.assertRaisesRegex(PublishError, 'changed during'):
                        read(HELD_JS, 256)
                with self.assertRaisesRegex(PublishError, 'unavailable'):
                    read(HELD_JS, 256)
            self.write(HELD_JS, b'one\ntwo\n')
            (self.root / 'displaced').unlink(missing_ok=True)

    def test_recheck_refuses_changed_root_late_scope_leaf_and_captured_digest(self):
        for attack in ('root', 'late scope leaf', 'same-length digest', 'mode'):
            with self.subTest(attack=attack), self.captured() as capture:
                self.measure(capture, (HELD_REFERENCE,))
                target = self.root / HELD_REFERENCE
                if attack == 'root':
                    self.root.rename(self.root.with_name('departed'))
                    self.root.mkdir(mode=0o700)
                elif attack == 'late scope leaf':
                    self.write('apps/dashboard/unowned/x', b'x')
                elif attack == 'same-length digest':
                    target.write_bytes(b'[]\n')
                else:
                    target.chmod(0o755)
                with self.assertRaises(PublishError):
                    capture.recheck()
            if attack == 'root':
                self.root.rmdir()
                self.root.with_name('departed').rename(self.root)
            elif attack == 'late scope leaf':
                (self.root / 'apps/dashboard/unowned/x').unlink()
            else:
                self.write(HELD_REFERENCE, b'{}\n')

    def test_pruned_parent_replacement_is_detected_even_with_equal_bytes(self):
        with self.captured() as capture:
            self.measure(capture, (HELD_SUPPORT,))
            target = self.root / HELD_SUPPORT
            target.parent.rename(target.parent.with_name('departed'))
            self.write(HELD_SUPPORT, b'fixture\n')
            with self.assertRaisesRegex(PublishError, 'parent identity changed'):
                capture.recheck()

    def test_same_stamp_wrong_bytes_are_rejected_by_digest_recheck(self):
        with self.captured() as capture:
            self.measure(capture, (HELD_REFERENCE,))
            previous = capture.bounded_leaf

            def inconsistent(parent, name, initial, limit):
                raw = previous(parent, name, initial, limit)
                return b'[]\n' if name == 'golden.json' else raw

            with patch.object(capture, 'bounded_leaf', side_effect=inconsistent):
                with self.assertRaisesRegex(PublishError, 'bytes changed'):
                    capture.recheck()

    def test_recheck_does_not_publish_partial_or_after_close(self):
        with self.captured() as capture:
            read = capture.reader((HELD_JS,))
            self.assertEqual(read(HELD_JS, 256), b'one\ntwo\n')
            with self.assertRaisesRegex(PublishError, 'no captured source'):
                capture.recheck()
        with self.assertRaisesRegex(PublishError, 'unavailable'):
            read(HELD_JS, 256)

    def test_shared_monotonic_allowance_excludes_inactive_wait_but_accumulates_work(self):
        clock = Mock(return_value=1)
        real_read = os.read
        with patch.object(held_source.time, 'monotonic_ns', clock), self.captured() as capture:
            read = capture.reader((HELD_JS, HELD_GO))

            def slow(fd, n):
                clock.return_value += 30_000_000_000
                return real_read(fd, n)

            with patch.object(held_source.os, 'read', side_effect=slow):
                read(HELD_JS, 256)
                self.assertEqual(capture.budget.remaining, 60_000_000_000)
                clock.return_value += 3_000_000_000_000
                read(HELD_GO, 256)
                self.assertEqual(capture.budget.remaining, 0)
                with self.assertRaisesRegex(PublishError, 'cannot start'):
                    read(HELD_JS, 256)

    def test_source_charging_refuses_clock_regression_and_mid_read_expiry(self):
        for move in (-1, 120_000_000_001):
            clock = Mock(return_value=10)
            real_read = os.read
            with self.subTest(move=move), patch.object(held_source.time, 'monotonic_ns', clock):
                with self.captured() as capture:
                    read = capture.reader((HELD_JS,))

                    def move_clock(fd, n):
                        clock.return_value += move
                        return real_read(fd, n)

                    with patch.object(held_source.os, 'read', side_effect=move_clock):
                        with self.assertRaisesRegex(PublishError, 'clock|expired'):
                            read(HELD_JS, 256)


COPY_OWNER = 'oc_claude/native_namespace.c'
COPY_PAYLOAD = 'ordinary scripts/example.txt'
COPY_STAMP = 946_684_802_345_678_901


class R5PythonCopyTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(prefix='r5-python-copy-inert-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.original = self.root / 'original'
        self.scratch = self.root / 'scratch'
        self.sandbox = self.root / 'sandbox'
        self.scanner = self.root / 'scanner'
        for path in (self.original, self.scratch, self.sandbox, self.scanner):
            path.mkdir(mode=0o700)
        for path in held_source.OWNERS:
            self.write(path, b'information\n')
        self.write(COPY_PAYLOAD, b'ordinary text\n', mode=0o755)
        self.write('empty', b'')
        for i, (path, mode) in enumerate((
            (self.original / COPY_PAYLOAD, 0o755),
            (self.original / 'empty', 0o644),
            (self.original / 'ordinary scripts', 0o550),
            (self.original, 0o751),
        )):
            path.chmod(mode)
            os.utime(path, ns=(COPY_STAMP - 5, COPY_STAMP + i))
        self.addCleanup((self.original / 'ordinary scripts').chmod, 0o700)

    def write(self, relative, body, mode=0o644):
        path = self.original / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
        path.chmod(mode)
        return path

    @contextmanager
    def slot(self, scratch=None, *, worktree=False):
        with held_source.materialized_source(
            self.original, held_source.OWNERS, source_exclusions=held_source.SOURCE_EXCLUSIONS,
            coverage_exclusions=held_source.COVERAGE_EXCLUSIONS,
        ) as captured:
            with python_copy.python_copy_slot(captured, scratch if scratch is not None else self.scratch,
                                         scanner_inputs=(self.scanner,), sandbox_home=self.sandbox,
                                         allow_git_worktree=worktree) as copy:
                yield copy

    def test_missing_git_repeated_fresh_censuses_and_exact_metadata_restoration(self):
        with self.slot() as copy:
            old = os.umask(0o077)
            try:
                staged = copy.stage()
            finally:
                os.umask(old)
            self.assertEqual(staged, self.scratch / 'python-copy/source')
            self.assertEqual(stat.S_IMODE(staged.parent.stat().st_mode), 0o700)
            for path in ('.', 'ordinary scripts', COPY_PAYLOAD, 'empty', COPY_OWNER):
                original = (self.original / path).stat()
                target = (staged / path).stat()
                self.assertEqual((target.st_mode, target.st_mtime_ns), (original.st_mode, original.st_mtime_ns))
                self.assertNotEqual(target.st_ino, original.st_ino)
            self.assertEqual((staged / COPY_PAYLOAD).read_bytes(), b'ordinary text\n')
            self.assertEqual((staged / 'empty').read_bytes(), b'')
            self.assertFalse((staged / '.git').exists())
            copy.recheck()
            copy.retire()
            self.assertFalse(copy.present())
            self.assertEqual(list(self.scratch.iterdir()), [])

    def test_git_dir_and_pointer_are_opaque(self):
        git = self.original / '.git'
        git.mkdir()
        (git / 'unreadable').symlink_to('missing')
        for is_checkout in (True, False):
            with self.subTest(original_is_checkout=is_checkout):
                if not is_checkout:
                    (git / 'unreadable').unlink()
                    git.rmdir()
                    git.write_bytes(b'ordinary ignored bytes\0\xff')
                    git.chmod(0o400)
                read = os.open

                def deny_git_open(path, *args, **kwargs):
                    self.assertNotEqual(path, '.git')
                    return read(path, *args, **kwargs)

                with self.slot(worktree=not is_checkout) as copy, patch.object(os, 'open', side_effect=deny_git_open):
                    staged = copy.stage()
                    self.assertEqual(set(p.name for p in staged.parent.iterdir()), {'source'})
                    self.assertFalse((staged / '.git').exists())
                    copy.recheck()
                    copy.retire()
        with self.slot() as copy:
            with self.assertRaisesRegex(PublishError, 'Git entry is unsupported'):
                copy.stage()
            copy.retire()

    def test_bad_git_entries_fail_without_traversal(self):
        git = self.original / '.git'
        for style in ('symlink', 'fifo', 'hardlink', 'case', 'nested'):
            with self.subTest(style=style):
                target = git
                if style == 'symlink':
                    git.symlink_to('empty')
                elif style == 'fifo':
                    os.mkfifo(git)
                elif style == 'hardlink':
                    os.link(self.original / 'empty', git)
                else:
                    target = self.original / ('.Git' if style == 'case' else 'oc_claude/.GIT')
                    target.mkdir()
                with self.slot() as copy:
                    with self.assertRaisesRegex(PublishError, 'Git entry is unsupported|path or depth|not admitted'):
                        copy.stage()
                    copy.retire()
                    self.assertFalse(copy.present())
                if style in ('case', 'nested'):
                    target.rmdir()
                else:
                    target.unlink()

    def test_invalid_source_mode_links_and_depth(self):
        for style in ('symlink', 'file-mode', 'directory-mode', 'special-mode', 'hardlink', 'depth'):
            with self.subTest(style=style):
                bad = self.original / 'unsupported'
                if style == 'symlink':
                    bad.symlink_to('empty')
                elif style == 'file-mode':
                    self.write(bad, b'ordinary', mode=0o664)
                elif style in ('directory-mode', 'special-mode'):
                    bad.mkdir()
                    bad.chmod(0o770 if style == 'directory-mode' else 0o4750)
                elif style == 'hardlink':
                    os.link(self.original / 'empty', bad)
                else:
                    bad.mkdir()
                    deep = bad.joinpath(*('abc',) * 16)
                    deep.mkdir(parents=True)
                with self.slot() as copy:
                    with self.assertRaisesRegex(PublishError, 'not admitted|is unsafe|path or depth'):
                        copy.stage()
                    copy.retire()
                if style == 'depth':
                    while deep != bad:
                        deep.rmdir()
                        deep = deep.parent
                if style in ('directory-mode', 'special-mode', 'depth'):
                    bad.rmdir()
                else:
                    bad.unlink()

    def test_one_entry_per_directory_and_leaf_and_exact_byte_budgets(self):
        count = 1 + sum(len(names) + len(dirs) for _, dirs, names in os.walk(self.original))
        size = sum(path.stat().st_size for path in self.original.rglob('*') if path.is_file())
        for field, limit in (('FILE_COUNT_LIMIT', count - 1), ('FILE_LIMIT', 10), ('TREE_LIMIT', size - 1)):
            with self.subTest(limit=field), self.slot() as copy, patch.object(python_copy, field, limit):
                with self.assertRaisesRegex(PublishError, 'limit exceeded|not admitted'):
                    copy.stage()
                copy.retire()
        with (
            self.slot() as copy,
            patch.object(python_copy, 'FILE_COUNT_LIMIT', count),
            patch.object(python_copy, 'TREE_LIMIT', size),
        ):
            copy.stage()
            copy.recheck()
            copy.retire()

    def test_shared_source_budget_stops_before_creation(self):
        with self.slot() as copy:
            copy.capture.budget.remaining = 0
            with self.assertRaisesRegex(PublishError, 'cannot start'):
                copy.stage()
            self.assertFalse(copy.present())
            copy.retire()
        with self.slot() as copy:
            budget = copy.capture.budget
            remaining = budget.remaining
            first = budget.last + 1
            with patch.object(budget, 'clock', side_effect=[first, first + remaining + 1]):
                with self.assertRaisesRegex(PublishError, 'expired'):
                    copy.stage()
            self.assertFalse(copy.present())

    def test_disposable_ctime_only_and_strict_original(self):
        original = self.original / COPY_OWNER
        with self.slot() as copy:
            staged = copy.stage()
            before = original.stat()
            target = staged / COPY_OWNER
            earlier = target.stat().st_ctime_ns
            for path in (target, staged):
                mode = stat.S_IMODE(path.stat().st_mode)
                path.chmod(mode ^ 0o100)
                path.chmod(mode)
            self.assertGreater(target.stat().st_ctime_ns, earlier)
            self.assertEqual(original.stat().st_ctime_ns, before.st_ctime_ns)
            copy.recheck()
            copy.retire()
        with self.slot() as copy:
            copy.stage()
            original.chmod(0o755)
            original.chmod(0o644)
            with self.assertRaisesRegex(PublishError, 'original differs from capture'):
                copy.recheck()
            copy.retire()
        with self.slot() as copy:
            copy.stage()
            payload = self.original / COPY_PAYLOAD
            payload.chmod(0o644)
            payload.chmod(0o755)
            with self.assertRaisesRegex(PublishError, 'original changed during measurement'):
                copy.recheck()
            copy.retire()

    def test_mtime_mode_and_same_length_digest_decline(self):
        for change in ('mtime', 'mode', 'digest'):
            with self.subTest(change=change), self.slot() as copy:
                staged = copy.stage()
                target = staged / COPY_OWNER
                initial = target.stat()
                if change == 'mtime':
                    os.utime(target, ns=(initial.st_atime_ns, initial.st_mtime_ns + 1))
                elif change == 'mode':
                    (staged / 'ordinary scripts').chmod(0o750)
                else:
                    self.assertEqual(initial.st_size, len(b'alterations\n'))
                    target.write_bytes(b'alterations\n')
                    os.utime(target, ns=(initial.st_atime_ns, initial.st_mtime_ns))
                with self.assertRaisesRegex(PublishError, 'Sealed Python copy'):
                    copy.recheck()
                copy.retire()

    def test_extra_entries_are_preserved_until_explicit_owner_recovery(self):
        for level in ('envelope', 'tree'):
            with self.subTest(level=level), self.slot() as copy:
                staged = copy.stage()
                foreign = (staged.parent if level == 'envelope' else staged) / 'foreign'
                foreign.write_text('toy')
                with self.assertRaisesRegex(PublishError, 'must contain only source|unverified identity'):
                    copy.recheck()
                with self.assertRaisesRegex(PublishError, 'unverified identity'):
                    copy.retire()
                self.assertTrue(copy.present())
                self.assertEqual(foreign.read_bytes(), b'toy')
                foreign.unlink()
                copy.retire()

    def test_missing_replaced_and_dangling_entries_are_refused(self):
        for style in ('missing', 'replacement', 'dangling'):
            with self.subTest(style=style), self.slot() as copy:
                staged = copy.stage()
                target = staged / COPY_OWNER
                backup = self.scratch / 'held-original-copy-leaf'
                target.rename(backup)
                if style == 'replacement':
                    target.write_bytes(backup.read_bytes())
                if style == 'dangling':
                    target.symlink_to('missing')
                with self.assertRaisesRegex(PublishError, 'Sealed Python copy|unverified identity'):
                    copy.recheck()
                with self.assertRaisesRegex(PublishError, 'retirement|unverified identity'):
                    copy.retire()
                if style != 'missing':
                    target.unlink()
                backup.rename(target)
                copy.retire()

    def test_existing_envelope_is_never_reused_but_dangling_entry_counts_as_present(self):
        for dangling in (False, True):
            with self.subTest(dangling=dangling), self.slot() as copy:
                envelope = self.scratch / 'python-copy'
                if dangling:
                    envelope.symlink_to('missing')
                else:
                    envelope.mkdir(mode=0o700)
                self.assertTrue(copy.present())
                with self.assertRaises(PublishError) as error:
                    copy.stage()
                self.assertIsInstance(error.exception.__cause__, FileExistsError)
                with self.assertRaisesRegex(PublishError, 'envelope has unverified identity'):
                    copy.retire()
                if dangling:
                    envelope.unlink()
                else:
                    envelope.rmdir()
                copy.retire()
                self.assertFalse(copy.present())

    def test_scratch_path_privacy_and_boundaries_before_creation(self):
        alias = self.root / 'alias'
        alias.symlink_to(self.scratch, target_is_directory=True)
        assert_context_refused(self, self.slot(alias), 'physical directory')
        for protected in (self.original, self.original / 'new', self.sandbox, self.scanner):
            with self.subTest(protected=protected):
                protected.mkdir(exist_ok=True)
                assert_context_refused(self, self.slot(protected), 'overlaps')
        self.scratch.chmod(0o750)
        assert_context_refused(self, self.slot(), 'privacy changed')
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_new_directory_open_drift_closes_its_unadmitted_descriptor(self):
        with self.slot() as copy:
            real_open = python_copy.open_directory
            foreign_fd = os.open(self.scanner, os.O_RDONLY | os.O_DIRECTORY)

            def different_directory(name, parent, what):
                if name == 'python-copy':
                    return foreign_fd
                return real_open(name, parent, what)

            with patch.object(python_copy, 'open_directory', side_effect=different_directory):
                with self.assertRaisesRegex(PublishError, 'New Python copy directory is not private'):
                    copy.stage()
            with self.assertRaises(OSError):
                os.fstat(foreign_fd)
            self.assertTrue(copy.present())
            copy.retire()

    def test_retirement_requires_name_absence_even_if_unlink_claims_success(self):
        with self.slot() as copy:
            staged = copy.stage()
            with patch.object(python_copy.os, 'unlink'):
                with self.assertRaisesRegex(PublishError, 'entry remains'):
                    copy.retire()
            self.assertTrue((staged / 'empty').is_file())
            self.assertTrue(copy.present())
            copy.retire()

    def test_partial_write_and_retirement_deadline_keep_explicit_lifecycle(self):
        with self.slot() as copy:
            with patch.object(python_copy.os, 'write', return_value=0):
                with self.assertRaisesRegex(PublishError, 'did not advance'):
                    copy.stage()
            self.assertTrue(copy.present())
            stop = KeyboardInterrupt('inert cleanup deadline')

            def interrupted():
                raise stop

            with self.assertRaises(KeyboardInterrupt) as raised:
                copy.retire(check=interrupted)
            self.assertIs(raised.exception, stop)
            self.assertTrue(copy.present())
            copy.retire()
            self.assertFalse(copy.present())


class R5GenericStageTest(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(self.enterContext(TemporaryDirectory()))
        self.files = {'source/nested/fixture.c': b'captured bytes\n', 'tooling/resolv.conf': b''}

    def test_exact_initial_bytes_and_ctime_only_change_are_allowed(self):
        with native_stage.staged_inputs(self.scratch, self.files) as root:
            for name, data in self.files.items():
                path = root / name
                self.assertEqual(path.read_bytes(), data)
                current = path.lstat()
                os.utime(path, ns=(current.st_atime_ns + 2_000_000_000, current.st_mtime_ns))
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual((root / 'source/nested').stat().st_mode & 0o777, 0o700)
        self.assertFalse(root.exists())

    def test_staged_directory_creation_is_anchored_and_requires_private_modes(self):
        mkdir = os.mkdir

        def loose_child(path, mode=0o777, *, dir_fd=None):
            mkdir(path, mode, dir_fd=dir_fd)
            if Path(path).name == 'nested':
                os.chmod(path, 0o750, dir_fd=dir_fd)

        with patch.object(native_stage.os, 'mkdir', side_effect=loose_child):
            assert_context_refused(self, native_stage.staged_inputs(self.scratch, self.files), 'stage directory is not private')
        self.assertEqual(list(self.scratch.iterdir()), [])

        with patch.object(native_stage.os, 'mkdir', wraps=mkdir) as make_directory:
            with native_stage.staged_inputs(self.scratch, self.files) as root:
                root_inode = root.stat().st_ino
                writes = [args for args in make_directory.call_args_list if args.kwargs.get('dir_fd') is not None]
                self.assertEqual([args.args[0] for args in writes], ['source', 'source/nested', 'tooling'])
                self.assertTrue(all(os.fstat(args.kwargs['dir_fd']).st_ino == root_inode for args in writes))

    def test_rejects_malformed_paths_payloads_and_collisions(self):
        for value in ({0: b'x'}, {'../../outside': b'x'}, {'/outside': b'x'}, {'.git/config': b'x'},
                      {'/'.join(['too-deep'] * 17): b'x'}, {'source': 'x'}):
            with self.subTest(value=value), self.assertRaisesRegex(PublishError, 'invalid (path|payload)'):
                native_stage.expected_inputs(value)
        for value in ({}, {'source': b'x', 'source/fixture': b'x'}):
            with self.subTest(value=value), self.assertRaisesRegex(PublishError, 'inventory is inconsistent'):
                native_stage.expected_inputs(value)
        for limit, cap, files, reason in (
            ('FILE_COUNT_LIMIT', 1, self.files, 'capacity'),
            ('TREE_LIMIT', 2, {'source': b'abc'}, 'capacity'),
            ('FILE_LIMIT', 2, {'source': b'abc'}, 'invalid payload'),
        ):
            with self.subTest(limit=limit), patch.object(native_stage, limit, cap):
                with self.assertRaisesRegex(PublishError, reason):
                    native_stage.expected_inputs(files)

    def test_refuses_substitution_and_hard_links_without_touching_sentinel(self):
        sentinel = self.scratch / 'sentinel'
        sentinel.write_bytes(b'captured bytes\n')
        for kind, reason in (
            ('link', 'unsafe input'), ('symlink', 'could not be verified'),
            ('content', 'input changed'), ('mode', 'unsafe input'), ('extra', 'unexpected entry'),
            ('missing', 'inventory changed'), ('new inode', 'changed during measurement'),
        ):
            with self.subTest(kind=kind), ExitStack() as stage:
                root = stage.enter_context(native_stage.staged_inputs(self.scratch, self.files))
                path = root / 'source/nested/fixture.c'
                if kind == 'link':
                    path.unlink()
                    path.hardlink_to(sentinel)
                elif kind == 'symlink':
                    path.unlink()
                    path.symlink_to(sentinel)
                elif kind == 'content':
                    path.write_bytes(b'different data\n')
                elif kind == 'mode':
                    path.chmod(0o644)
                elif kind == 'extra':
                    (root / 'unlisted').touch()
                elif kind == 'missing':
                    path.unlink()
                elif kind == 'new inode':
                    replacement = self.scratch / 'replacement'
                    replacement.write_bytes(path.read_bytes())
                    replacement.chmod(0o600)
                    replacement.replace(path)
                with self.assertRaisesRegex(PublishError, reason):
                    stage.close()
            self.assertEqual(sentinel.read_bytes(), b'captured bytes\n')
            self.assertEqual(list(self.scratch.iterdir()), [sentinel])

    def test_refuses_replaced_name_after_opening_directory(self):
        same = os.path.samestat
        expected = native_stage.expected_inputs(self.files)
        with native_stage.staged_inputs(self.scratch, self.files) as root:
            inode = (root / 'source/nested').stat().st_ino
            with patch.object(native_stage.os.path, 'samestat',
                              side_effect=lambda held, named: held.st_ino != inode and same(held, named)), _open_r5_stage_fd(root) as fd:
                with self.assertRaisesRegex(PublishError, 'stage directory changed'):
                    native_stage.stage_snapshot(fd, root, *expected)

    def test_fresh_stage_census_must_match_the_held_directory(self):
        expected = native_stage.expected_inputs(self.files)
        with native_stage.staged_inputs(self.scratch, self.files) as root, _open_r5_stage_fd(root) as fd:
            info = os.fstat(fd)
            replacement = Mock(wraps=info, st_ino=info.st_ino + 1)
            with patch.object(native_stage, 'private_directory', side_effect=(info, replacement)), \
                    self.assertRaisesRegex(PublishError, 'stage directory changed'):
                native_stage.stage_snapshot(fd, root, *expected)

    def test_shared_budget_has_pre_and_post_staging_checkpoints(self):
        order = []

        @contextmanager
        def operation():
            order.append('begin')
            try:
                yield
            finally:
                order.append('end')

        with native_stage.staged_inputs(self.scratch, self.files, operation=operation):
            order.append('measurement')
        self.assertEqual(order, ['begin', 'end', 'measurement', 'begin', 'end'])
        empty = native_stage.staged_inputs(self.scratch, {}, operation=operation)
        assert_context_refused(self, empty, 'inventory is inconsistent')
        self.assertEqual(list(self.scratch.iterdir()), [])


@contextmanager
def _open_r5_stage_fd(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        yield fd
    finally:
        os.close(fd)


class GenericReportTest(unittest.TestCase):
    NAME = 'app/main.ts'

    def source(self, root):
        path = root / self.NAME
        path.parent.mkdir()
        path.write_text('first\nsecond\nthird\n')
        return path

    @patch.object(coverage, 'GENERIC_COHORTS', ())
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

        def tree(items):
            return {
                'baseComponent': {'key': cloud.PROJECT},
                'paging': {'pageIndex': 1, 'pageSize': cloud.METRIC_PAGE_SIZE, 'total': len(items)},
                'components': items,
            }

        empty = tree([])
        with patch.object(cloud, 'METRIC_LAG_WAIT', 0), patch.object(checkout, 'git', return_value=b''), \
                patch.object(cloud, 'sonar', return_value=empty):
            required = checkout.changed_cores(None, None, OLD, PR_REVISION, expected)
            self.assertEqual(cloud.verify_metrics(PR_REVISION, expected, required), {})
        for changed in expected:
            good = {
                'key': f'{cloud.PROJECT}:{changed}', 'qualifier': 'FIL', 'path': changed,
                'measures': [{'metric': key, 'value': str(value)} for key, value in CORE_COUNTS.items()],
            }
            bad = {
                'key': f'{cloud.PROJECT}:{changed}', 'qualifier': 'FIL', 'path': changed,
                'measures': [{'metric': 'lines_to_cover', 'value': '1'}, {'metric': 'uncovered_lines', 'value': '0'}],
            }
            with self.subTest(changed=changed), patch.object(cloud, 'METRIC_LAG_WAIT', 0), \
                    patch.object(checkout, 'git', return_value=f'{changed}\0'.encode()):
                pr_required = checkout.changed_cores(None, None, OLD, PR_REVISION, expected)
                self.assertEqual(pr_required, {changed})
                main_required = checkout.changed_cores(None, None, MAIN, MAIN_REVISION, expected)

                with patch.object(cloud, 'sonar', return_value=tree([good])):
                    self.assertEqual(cloud.verify_metrics(PR_REVISION, expected, pr_required),
                                     {changed: CORE_COUNTS})
                    with self.assertRaisesRegex(PublishError, 'did not index required file'):
                        cloud.verify_metrics(MAIN_REVISION, expected, main_required)
                for revision, required in ((PR_REVISION, pr_required), (MAIN_REVISION, main_required)):
                    with patch.object(cloud, 'sonar', return_value=empty), \
                            self.assertRaisesRegex(PublishError, 'did not index required file'):
                        cloud.verify_metrics(revision, expected, required)
                    with patch.object(cloud, 'sonar', return_value=tree([bad])), \
                            self.assertRaisesRegex(PublishError, 'did not import'):
                        cloud.verify_metrics(revision, {changed: CORE_COUNTS}, {changed})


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

    def test_receipt_reader_accepts_exact_limit_and_rejects_one_byte_more(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'receipt.json'
            value = {'schema': 1, 'label': ''}
            value['label'] = 'x' * (ci.RECEIPT_LIMIT - len(ci.json_bytes(value)))
            ci.write_json(path, value)
            self.assertEqual(path.stat().st_size, ci.RECEIPT_LIMIT)
            self.assertEqual(ci.read_json(path, ci.RECEIPT_LIMIT, set(value)), value)
            value['label'] += 'x'
            ci.write_json(path, value)
            self.assertEqual(path.stat().st_size, ci.RECEIPT_LIMIT + 1)
            with self.assertRaisesRegex(PublishError, 'within 262144 bytes'):
                ci.read_json(path, ci.RECEIPT_LIMIT, set(value))

    def test_the_limit_holds_twice_every_production_file_with_wide_counters(self):
        measured, empty = wheel.measured_files(REPO)
        self.assertIn('oc_controller.py', measured)
        active = coverage.GENERIC_COHORTS
        self.assertEqual(len(active), 3)
        self.assertEqual(len(coverage.generic_paths()), 19)
        self.assertEqual(len(coverage.generic_asset_digests()), 7)
        self.assertEqual(ci.RECEIPT_LIMIT, 262_144)
        wide = dict.fromkeys(CORE_COUNTS, 99_999)
        policy = {'gate': '1', 'conditions': [['new_coverage', 'LT', '100'], ['new_violations', 'GT', '0']],
                  'settings': [{'key': 'sonar.leak.period', 'value': 'previous_version'}]}
        run = producer_run(id=10 ** 12, head_branch='b' * 255,
                           head_repository={'full_name': 'o' * 39 + '/' + 'r' * 100})
        for registry in ((), active):
            with self.subTest(active=bool(registry)), patch.object(coverage, 'GENERIC_COHORTS', registry), \
                    actions_env(run) as root:
                native = coverage.generic_paths()
                self.assertFalse((measured | empty) & native)
                originals = measured | empty | native
                file_names = sorted(originals | {f'grown/{name}' for name in originals})
                self.assertEqual(len(file_names), 2 * len(originals))
                counts = dict.fromkeys(file_names, wide)
                generic = b'<coverage version="1"/>' if registry else None
                artifact = validated(root, generic=generic, run_id=run['id'], pr=99_999, branch=run['head_branch'],
                                     repository=run['head_repository']['full_name'], counts=counts, required=file_names,
                                     new_coverable=10 ** 6)
                loaded = ci.load_receipt(artifact, run)
                self.assertEqual(loaded['counts'], counts)
                self.assertEqual(loaded['required'], file_names)
                if registry:
                    self.assertEqual(loaded['coverage_inputs']['assets'], coverage.generic_asset_digests())
                    self.assertEqual(loaded['generic_report_sha256'], sha256(generic).hexdigest())
                self.assertLessEqual((artifact / ci.RECEIPT).stat().st_size, 196_608)

                identity = ci.identity(MAIN)
                baseline_path = root / ci.BASELINE
                record = {'schema': 1, 'main': MAIN, 'identity': identity, 'policy': policy,
                          'task': 't' * 64, 'analysis': 'a' * 64, 'date': '2026-12-02T00:00:00+00:00',
                          'measures': counts}
                ci.write_json(baseline_path, record)
                self.assertLessEqual(baseline_path.stat().st_size, 196_608)
                self.assertEqual(ci.read_json(baseline_path, ci.RECEIPT_LIMIT, ci.BASELINE_KEYS), record)

                opts = SimpleNamespace(input=artifact, work=root / 'prepared', trusted=REPO)
                with patch.object(ci, 'bind_main', return_value=MAIN), \
                        patch.object(ci, 'revision_for', return_value=ci.receipt_revision(loaded)), \
                        patch.object(ci, 'current_policy', return_value=policy), \
                        patch.object(ci, 'find_baseline', return_value=10 ** 12), \
                        patch.object(checkout, 'main_at_or_after', return_value=MAIN), \
                        patch.object(checkout, 'checkout', return_value=(None, None, OLD)):
                    ci.prepare(opts)
                state_path = opts.work / ci.STATE
                self.assertLessEqual(state_path.stat().st_size, 196_608)
                prepared = ci.read_json(state_path, ci.RECEIPT_LIMIT, ci.state_keys())
                expected = {'schema': 1, 'run_id': run['id'], 'base': MAIN, 'identity': identity,
                            'policy': policy, 'baseline_run': 10 ** 12, 'baseline': None}
                if registry:
                    inputs = ci.sandbox.scanner_inputs(opts.work / 'inputs', ci.active_scanner_hashes(loaded))
                    expected['staged_scanner'] = {'receipt': sha256((artifact / ci.RECEIPT).read_bytes()).hexdigest(),
                                                  'inputs': inputs}
                self.assertEqual(prepared, expected)

    @patch.object(coverage, 'GENERIC_COHORTS', ())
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

    @patch.object(coverage, 'GENERIC_COHORTS', ())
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

    def test_active_scanner_inputs_are_private_even_with_a_group_write_umask(self):
        cohort = coverage.GenericCohort((GenericReportTest.NAME,), (), None)
        with actions_env() as root, patch.object(coverage, 'GENERIC_COHORTS', (cohort,)):
            artifacts = validated(root, generic=b'generic')
            loaded = ci.load_receipt(artifacts, producer_run())
            work = root / 'prepared'
            work.mkdir(mode=0o700)
            previous = os.umask(0o002)
            try:
                ci.stage_active_scanner(work, artifacts, loaded)
            finally:
                os.umask(previous)
            inputs = work / 'inputs'
            self.assertEqual(stat.S_IMODE(inputs.stat().st_mode), 0o700)
            for path in inputs.iterdir():
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600, path.name)

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_receipt_from_another_run_is_rejected(self):
        with actions_env() as root:
            directory = validated(root, run_id=40)
            run = producer_run()
            with self.assertRaisesRegex(PublishError, 'does not match its receipt'):
                ci.load_receipt(directory, run)


def consumer_run(run_id, **changes):
    value = {'id': run_id, 'path': ci.CONSUMER, 'event': 'workflow_run', 'head_branch': 'main',
             'head_sha': MAIN, 'status': 'completed', 'conclusion': 'success',
             'repository': {'full_name': checkout.REPOSITORY}}
    value.update(changes)
    return value


@patch.object(coverage, 'GENERIC_COHORTS', ())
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

    def verify(self, record, latest=('A' * 12, MAIN), *, trusted_sha=MAIN, receipt_base=MAIN):
        with actions_env(sha=trusted_sha) as root:
            directory = validated(root, base=receipt_base)
            work = root / 'work'
            work.mkdir()
            ci.write_json(work / 'state.json', {'schema': 1, 'run_id': 41, 'base': MAIN,
                                                'identity': {'trusted': trusted_sha}, 'policy': {'gate': 1},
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
        wrong = {
            'baseComponent': {'key': cloud.PROJECT},
            'paging': {'pageIndex': 1, 'pageSize': cloud.METRIC_PAGE_SIZE, 'total': 1},
            'components': [{'key': f'{cloud.PROJECT}:x', 'qualifier': 'FIL', 'path': 'x', 'measures': []}],
        }
        with patch.object(cloud, 'METRIC_LAG_WAIT', 0), patch.object(cloud, 'sonar', return_value=wrong):
            with self.assertRaises(PublishError):
                cloud.verify_metrics(MAIN_REVISION, {'oc_controller.py': CORE_COUNTS}, {'oc_controller.py'})


@patch.object(coverage, 'GENERIC_COHORTS', ())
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
            os.environ['SONAR_TOKEN'] = SCANNER_TOKEN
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
    def test_cli_materializes_only_private_directories_under_a_group_write_umask(self):
        with actions_env() as root:
            def validate(opts):
                checkout_path = opts.output / 'materialized' / 'nested'
                checkout_path.mkdir(parents=True)
                self.assertEqual(stat.S_IMODE(checkout_path.stat().st_mode), 0o700)

            previous = os.umask(0o002)
            try:
                with patch.object(ci, 'validate', side_effect=validate):
                    self.assertEqual(ci.main(['validate', '--input', 'in', '--output', str(root / 'out')]), 0)
                after = root / 'after'
                after.mkdir()
                self.assertEqual(stat.S_IMODE(after.stat().st_mode), 0o775)
            finally:
                os.umask(previous)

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

            def measured(store, source, tooling, module, *, mount_source=None):
                seen.update(source=source, mount_source=mount_source, entry=(tooling / 'measure.py').read_text(),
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
    def inputs(tooling, module, _data, root_wheel_data=None):
        (tooling / 'measure.py').write_text(module.COVERAGE_ENTRY)
        (tooling / 'coverage.ini').write_text(module.coverage_config('root'))
        (tooling / 'own.ini').write_text(module.coverage_config('own'))

    def test_forged_all_covered_report_in_the_artifact_is_rejected(self):
        meta = json.dumps({'schema': 1, 'event': 'push', 'head_sha': MAIN, 'pr': None}).encode()
        with self.validating({'meta.json': meta, 'report.xml': FORGED}) as (opts, seen, _repo), \
                self.assertRaisesRegex(PublishError, 'Expected exactly'):
            ci.validate(opts)
        self.assertEqual(seen, {})

    @patch.object(coverage, 'GENERIC_COHORTS', ())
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
        import sonar_r5_roles as roles

        measured_name, = roles.c.PATHS
        js_report = {name: [(1, True, 0, 0)] for name in roles.js.PATHS}
        meta = json.dumps({'schema': 1, 'event': 'push', 'head_sha': MAIN, 'pr': None}).encode()
        paths = [str(path) for path in roles.js.INPUTS]
        fixture_dir = roles.js.FIXTURES
        frozen_paths = (REPO / roles.js.PATH_LIST).read_text(encoding='ascii').splitlines()
        manifest = json.dumps({'files': {name: {} for name in frozen_paths if name != 'manifest.json'}})
        events = []

        with self.validating({'meta.json': meta}) as (opts, seen, repo):
            opts.trusted = REPO
            for name in {measured_name, roles.go.SOURCE, *paths, *(str(fixture_dir / p) for p in frozen_paths)}:
                if name in dict(roles.js.ASSETS):
                    continue
                target = repo / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text('{}\n')
            (repo / fixture_dir / 'manifest.json').write_text(manifest)
            for path in repo.rglob('*'):
                if path.is_file():
                    path.chmod(0o644)
            measurement = opts.output.parent / 'temp' / 'sonar-measure'
            python_copy = measurement / 'python-copy' / 'source'

            @contextmanager
            def parent_store(path, *, generic_measurement):
                self.assertEqual(path, measurement / 'measure-store')
                self.assertTrue(generic_measurement)
                self.assertTrue(python_copy.is_dir())
                events.append('python-c-open')
                yield Mock()
                events.append('python-c-closed')

            @contextmanager
            def child_store(scratch, role):
                self.assertEqual(scratch, measurement)
                self.assertFalse(python_copy.parent.exists())
                events.append(role + '-open')
                yield role
                events.append(role + '-closed')

            def c_rows(_store, read_source, read_asset, _stage):
                self.assertEqual(seen['mount_source'], python_copy)
                self.assertFalse(python_copy.parent.exists())
                self.assertEqual(read_source(measured_name, 32), b'{}\n')
                name, digest = roles.c.ASSETS[0]
                self.assertEqual(sha256(read_asset(name)).hexdigest(), digest)
                return {measured_name: [(1, False, 2, 0)]}

            def go_rows(child, read_source, read_asset):
                self.assertEqual(child, 'go')
                self.assertEqual(read_source(roles.go.SOURCE, 32), b'{}\n')
                name, digest = roles.go.ASSETS[0]
                self.assertEqual(sha256(read_asset(name)).hexdigest(), digest)
                return {roles.go.SOURCE: [(1, True, 0, 0)]}

            def js_rows(child, prepared, stage):
                self.assertEqual(child, 'js')
                self.assertEqual(set(prepared.staged) & set(roles.js.PATHS), set(roles.js.PATHS))
                self.assertEqual(prepared.paths, tuple(frozen_paths))
                with stage('full', {'fixture.txt': b'one'}, {'fixture.txt': b'two'}) as (input_path, tools):
                    self.assertEqual((input_path / 'fixture.txt').read_bytes(), b'one')
                    self.assertEqual((tools / 'fixture.txt').read_bytes(), b'two')
                self.assertFalse(input_path.exists())
                return js_report

            with patch.object(ci.sandbox, 'private_store', parent_store), \
                    patch.object(ci.sandbox, 'generic_child_store', child_store), \
                    patch.object(ci.sandbox, 'measure_checkout', wraps=ci.sandbox.measure_checkout) as measure, \
                    patch.object(roles.c, 'measure', side_effect=c_rows) as c, \
                    patch.object(roles.go, 'measure', side_effect=go_rows) as go, \
                    patch.object(roles.js, 'measure_prepared', side_effect=js_rows) as js:
                self.assertNotIn('SONAR_TOKEN', os.environ)
                ci.validate(opts)
            self.assertEqual(measure.call_args.kwargs['trusted_settings'], ci.SETTINGS.read_bytes())
            for adapter in (c, go, js):
                adapter.assert_called_once()
            self.assertEqual(events, ['python-c-open', 'python-c-closed', 'go-open', 'go-closed',
                                      'js-open', 'js-closed'])
            loaded = ci.load_receipt(opts.output, {'id': 41})
            self.assertEqual(loaded['coverage_inputs'], {'assets': coverage.generic_asset_digests(),
                                                          'settings': sha256(ci.SETTINGS.read_bytes()).hexdigest()})
            self.assertEqual(len(loaded['coverage_inputs']['assets']), 7)
            self.assertEqual(set(loaded['counts']) - {*wheel.CORES, FORGED_SCRIPT}, coverage.generic_paths())
            self.assertEqual(len(coverage.generic_paths()), 19)
            self.assertEqual(loaded['counts'][measured_name], {
                'lines_to_cover': 1, 'uncovered_lines': 1, 'conditions_to_cover': 2, 'uncovered_conditions': 2,
            })
            self.assertNotEqual(loaded['report_sha256'], loaded['generic_report_sha256'])
            self.assertEqual(loaded['generic_report_sha256'],
                             sha256((opts.output / coverage.GENERIC_REPORT).read_bytes()).hexdigest())

    @patch.object(coverage, 'GENERIC_COHORTS', ())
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

    @patch.object(coverage, 'GENERIC_COHORTS', ())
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
        return SimpleNamespace(trusted=REPO, input=directory, work=work, output=root / 'baseline-out')

    @contextmanager
    def store(self, *_args):
        yield Mock()

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_token_reaches_only_the_scanner_and_leaves_the_environment(self):
        seen = {}

        def scanner(store, source, inputs, properties, token):
            seen.update(token=token, env=dict(os.environ), inputs=sorted(os.listdir(inputs)))
            return ['OK', 'T' * 12]

        with actions_env() as root:
            os.environ['SONAR_TOKEN'] = SCANNER_TOKEN
            opts = self.scan_setup(root)
            with patch.object(ci.sandbox, 'private_store', self.store), \
                    patch.object(ci.sandbox, 'scanner', side_effect=scanner), \
                    patch.object(ci, 'admitted'), patch.object(ci, 'scanner_properties', return_value=[]), \
                    patch.object(cloud, 'native_check_id', return_value=5), \
                    patch.object(cloud, 'confirm', return_value={'gate': 'OK'}) as confirm:
                self.assertEqual(ci.scan(opts), 0)
        self.assertEqual(seen['token'], SCANNER_TOKEN.encode('ascii'))
        self.assertEqual(confirm.call_args.kwargs, {'ce_credential': SCANNER_TOKEN.encode('ascii')})
        self.assertNotIn('SONAR_TOKEN', seen['env'])
        self.assertEqual(seen['inputs'], ['coverage.xml', 'sonar-project.properties'])
        args = confirm.call_args.args
        self.assertEqual((args[4], args[5], args[6]), ({'oc_controller.py'}, 5, 2))

    def scan_with_gate(self, gate, main, generic=None, *, trusted_sha=MAIN):
        with actions_env(producer_run(event='push', head_sha=MAIN, head_branch='main',
                                      head_repository={'full_name': checkout.REPOSITORY})
                         if main else None, sha=trusted_sha) as root:
            os.environ['SONAR_TOKEN'] = SCANNER_TOKEN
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
                os.environ['SONAR_TOKEN'] = SCANNER_TOKEN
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

    @patch.object(coverage, 'GENERIC_COHORTS', ())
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

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_failing_pr_gate_still_fails_the_run_and_keeps_no_baseline(self):
        status, out, kept, _ = self.scan_with_gate('ERROR', main=False)
        self.assertEqual((status, out, kept), (1, {}, None))

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_moved_revision_skips_without_scanning(self):
        with actions_env() as root:
            os.environ['SONAR_TOKEN'] = SCANNER_TOKEN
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

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_pr_scan_requires_a_verified_baseline(self):
        with actions_env() as root:
            os.environ['SONAR_TOKEN'] = SCANNER_TOKEN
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

    @patch.object(coverage, 'GENERIC_COHORTS', ())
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

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_baseline_expects_a_pull_request_run(self):
        with actions_env() as root:
            work = root / 'work'
            work.mkdir()
            ci.write_json(work / ci.STATE, {'schema': 1, 'run_id': 99, 'base': MAIN, 'identity': {}, 'policy': {},
                                            'baseline_run': None, 'baseline': None})
            opts = SimpleNamespace(input=validated(root), work=work, baseline=root / 'baseline')
            with self.assertRaisesRegex(PublishError, 'No pull request baseline is expected'):
                ci.baseline(opts)

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_scan_admission_and_report_integrity(self):
        self.assertIn('sonar.pullrequest.key=7', ci.scanner_properties(PR_REVISION))
        state = {'base': MAIN, 'policy': {'gate': 1}}
        with patch.object(ci, 'revision_for', return_value=PR_REVISION), \
                patch.object(ci, 'current_policy', return_value={'gate': 2}), \
                self.assertRaisesRegex(PublishError, 'gate policy changed'):
            ci.admitted(producer_run(), {'pr': 7}, state, PR_REVISION)
        with actions_env() as root, patch.dict(os.environ, {'SONAR_TOKEN': SCANNER_TOKEN}), \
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
        with patch.dict(os.environ, {'SONAR_TOKEN': SCANNER_TOKEN}, clear=True), \
                patch.object(sys, 'argv', ['sonar_ci.py', 'validate', '--input', 'x', '--output', 'y']), \
                patch('sys.stderr', stderr), self.assertRaises(SystemExit) as exited:
            runpy.run_path(ci.__file__, run_name='__main__')
        self.assertEqual(exited.exception.code, 1)
        self.assertIn('validate must run without the Sonar token', stderr.getvalue())


class NativeRoleAdmissionTest(unittest.TestCase):
    def test_source_settings_require_exact_scope_and_no_duplicate_keys(self):
        for config, reason in (
            (None, 'Missing or oversized'), (b'\xff', 'Invalid trusted'),
            (b'malformed', 'Invalid or duplicate'), (b'=unknown', 'Invalid or duplicate'),
            (b'sonar.sources=.\nsonar.sources=.\n', 'Invalid or duplicate'),
            (b'sonar.sources=unexpected\n', 'Unexpected trusted'),
        ):
            with self.subTest(config=config), self.assertRaisesRegex(PublishError, reason):
                roles.coverage_scope(None, config, ())

    def test_role_rows_require_expected_owners_and_checked_line_limits(self):
        with self.assertRaisesRegex(PublishError, 'exactly the files owned'):
            roles.require_owned({}, {'fixture.mjs'})
        with self.assertRaisesRegex(PublishError, 'different inventory'):
            coverage.canonical_generic(None, {'fixture.mjs': [(1, True, 0, 0)]},
                                       line_limits={'other.mjs': 1})

    def test_python_copy_failure_retires_only_after_the_parent_has_retired(self):
        for retired in (True, False):
            copy = Mock()
            copy.present.return_value = True
            parent = Mock(retired=False)
            primary = KeyboardInterrupt('fixture Python interrupted')

            @contextmanager
            def private(_path, *, generic_measurement):
                self.assertTrue(generic_measurement)
                try:
                    yield parent
                finally:
                    parent.retired = retired

            @contextmanager
            def copy_slot():
                yield copy

            scratch = Path('/private')
            measurement = Mock(side_effect=primary)
            copy_manager = copy_slot()
            with self.subTest(retired=retired), patch.object(roles.sandbox, 'private_store', private), \
                    self.assertRaises(KeyboardInterrupt) as failure:
                roles.measure_python_and_c(None, scratch, measurement, None, copy_manager)
            self.assertIs(failure.exception, primary)
            self.assertEqual(copy.retire.call_count, int(retired))
            self.assertEqual(bool(getattr(primary, '__notes__', [])), not retired)

    def test_token_free_combination_refuses_overlapping_python_measurement(self):
        name = roles.c.SOURCE
        report = coverage.Coverage(b'python report', {name: {}})
        py_and_c = (report, {name: [(1, True, 0, 0)]})
        go_report = {roles.go.SOURCE: [(1, True, 0, 0)]}
        js_report = {name: [(1, True, 0, 0)] for name in roles.js.PATHS}

        @contextmanager
        def child(_path, role):
            yield role

        scratch = Path('/private')
        source = Mock()
        assets = Mock()
        with patch.object(roles, 'measure_python_and_c', return_value=py_and_c), \
                patch.object(roles.sandbox, 'generic_child_store', child), \
                patch.object(roles.go, 'measure', return_value=go_report), \
                patch.object(roles, 'prepare_js'), \
                patch.object(roles.js, 'measure_prepared', return_value=js_report), \
                self.assertRaisesRegex(PublishError, 'overlaps Python'):
            roles.collect_roles(source, scratch, None, assets, None)


class CEScanCredentialLifetimeTest(unittest.TestCase):
    def test_scan_closes_store_before_auth_confirmation_and_clears_token_on_every_exit(self):
        for phase in ('success', 'scanner', 'cleanup', 'confirm', 'interrupt'):
            with self.subTest(phase=phase), actions_env() as root, patch.object(coverage, 'GENERIC_COHORTS', ()):
                os.environ['SONAR_TOKEN'] = SCANNER_TOKEN
                opts = TrustedMeasurementTest().scan_setup(root)
                events, frames = [], []
                failure = KeyboardInterrupt() if phase == 'interrupt' else PublishError('synthetic refusal')

                @contextmanager
                def store(_path):
                    try:
                        yield Mock()
                    finally:
                        events.append('closed')
                        if phase == 'cleanup':
                            raise failure

                def scanner(*args):
                    frame = sys._getframe()
                    while frame.f_code is not ci.scan.__code__:
                        frame = frame.f_back
                    frames.append(frame)
                    self.assertEqual(args[-1], SCANNER_TOKEN.encode('ascii'))
                    self.assertNotIn('SONAR_TOKEN', os.environ)
                    if phase == 'scanner':
                        raise failure
                    return ['OK', 'T' * 12]

                def confirm(*_args, **kwargs):
                    self.assertEqual(events, ['closed'])
                    self.assertEqual(kwargs.get('ce_credential'), SCANNER_TOKEN.encode('ascii'))
                    events.append('confirmed')
                    if phase in ('confirm', 'interrupt'):
                        raise failure
                    return {'gate': 'OK'}

                with patch.object(ci.sandbox, 'private_store', store), patch.object(ci.sandbox, 'scanner', side_effect=scanner), \
                        patch.object(ci, 'admitted'), patch.object(ci, 'scanner_properties', return_value=[]), \
                        patch.object(cloud, 'native_check_id', return_value=5), \
                        patch.object(cloud, 'confirm', side_effect=confirm), redirect_stdout(StringIO()):
                    if phase == 'success':
                        self.assertEqual(ci.scan(opts), 0)
                    else:
                        with self.assertRaises(type(failure)) as caught:
                            ci.scan(opts)
                        self.assertIs(caught.exception, failure)
                self.assertNotIn('token', frames[0].f_locals)
                self.assertEqual('confirmed' in events, phase not in ('scanner', 'cleanup'))

    def test_bad_raw_token_is_removed_without_encoding_or_secret_exception(self):
        for raw in ('short', 'x' * 129, 'x' * 24 + '\n', '\u00e9' * 30):
            with self.subTest(length=len(raw)), actions_env(), patch.dict(os.environ, {'SONAR_TOKEN': raw}), \
                    patch.object(ci, 'workflow_run', side_effect=AssertionError('read before validation')):
                try:
                    ci.scan(SimpleNamespace())
                except PublishError as error:
                    self.assertRegex(str(error), 'credential format')
                    self.assertNotIn(raw, str(error))
                    frames = []
                    tb = error.__traceback__
                    while tb:
                        if tb.tb_frame.f_code is ci.scan.__code__:
                            frames.append(tb.tb_frame)
                        tb = tb.tb_next
                    self.assertEqual(len(frames), 1)
                    self.assertNotIn('token', frames[0].f_locals)
                else:
                    self.fail('Invalid credential reached scan')
                self.assertNotIn('SONAR_TOKEN', os.environ)


class TaggedCodeOriginHelperTest(unittest.TestCase):
    """Pure API/event doubles. No request download, process, Git or scanner is entered."""

    CODE = 'd' * 40
    MAIN = 'a' * 40
    HEAD = 'b' * 40

    def setUp(self):
        self.repo = {'id': 1459197050, 'full_name': checkout.REPOSITORY, 'owner': {'id': 1393236}}
        self.current = self.consumer(1001, '2026-12-15T12:30:00Z', False)
        self.issuer = self.consumer(1000, '2026-12-15T12:00:00Z', True)
        self.producer = {
            'id': 41, 'run_attempt': 1, 'path': ci.PRODUCER, 'event': 'push', 'head_sha': self.MAIN,
            'head_branch': 'main', 'repository': copy.deepcopy(self.repo), 'status': 'completed',
            'conclusion': 'success', 'created_at': '2026-12-15T11:00:00Z',
            'run_started_at': '2026-12-15T11:00:00Z', 'updated_at': '2026-12-15T11:05:00Z'}
        self.attempt = copy.deepcopy(self.producer)
        self.request = {
            'id': 12, 'name': 'sonar-request', 'expired': False, 'digest': 'sha256:' + 'c' * 64,
            'created_at': '2026-12-15T11:02:00Z', 'expires_at': '2026-12-16T11:02:00Z',
            'workflow_run': {'id': 41, 'repository_id': 1459197050,
                             'head_sha': self.MAIN, 'head_branch': 'main'}}
        self.inventory = {'total_count': 1, 'artifacts': [self.request]}
        self.tag = {'ref': 'refs/tags/' + ci.BOOTSTRAP_TAG, 'object': {'type': 'commit', 'sha': self.CODE}}
        self.main = {'ref': 'refs/heads/main', 'object': {'type': 'commit', 'sha': self.MAIN}}
        self.workflow = {'id': 9, 'path': ci.CONSUMER, 'state': 'active'}
        self.event = {'ref': 'refs/tags/' + ci.BOOTSTRAP_TAG, 'repository': copy.deepcopy(self.repo),
                      'sender': {'id': 1393236}, 'inputs': {'producer_run': '41', 'attempt': '1'}}
        self.env = {'GITHUB_EVENT_NAME': 'workflow_dispatch', 'GITHUB_REF_TYPE': 'tag',
                    'GITHUB_REF': self.event['ref'], 'GITHUB_REPOSITORY': checkout.REPOSITORY,
                    'GITHUB_SHA': self.CODE, 'GITHUB_WORKFLOW_SHA': self.CODE, 'GITHUB_RUN_ID': '1001',
                    'GITHUB_RUN_ATTEMPT': '1', 'GITHUB_EVENT_PATH': '/unused/event.json',
                    'GITHUB_WORKFLOW_REF': checkout.REPOSITORY + '/' + ci.CONSUMER + '@' + self.event['ref']}
        self.now = cloud.stamp('2026-12-15T12:40:00Z')
        self.branch_error = HTTPError('https://api.github.com/unused', 404, 'missing', None, None)

    def consumer(self, number, created, completed):
        return {'id': number, 'path': ci.CONSUMER, 'event': 'workflow_dispatch', 'workflow_id': 9,
                'run_attempt': 1, 'head_branch': ci.BOOTSTRAP_TAG, 'head_sha': self.CODE,
                'repository': copy.deepcopy(self.repo), 'head_repository': copy.deepcopy(self.repo),
                'actor': {'id': 1393236}, 'triggering_actor': {'id': 1393236},
                'status': 'completed' if completed else 'in_progress',
                'conclusion': 'success' if completed else None,
                'created_at': created, 'run_started_at': created,
                'updated_at': '2026-12-15T12:35:00Z' if not completed else '2026-12-15T12:05:00Z'}

    def api(self, endpoint):
        if endpoint == 'git/ref/heads/' + ci.BOOTSTRAP_TAG:
            if self.branch_error is not None:
                raise self.branch_error
            return {'ref': 'refs/heads/' + ci.BOOTSTRAP_TAG, 'object': {'type': 'commit', 'sha': self.CODE}}
        routes = {'actions/runs/1001': self.current, 'actions/runs/1000': self.issuer,
                  'actions/workflows/9': self.workflow, 'git/ref/tags/' + ci.BOOTSTRAP_TAG: self.tag,
                  'git/ref/heads/main': self.main, 'actions/runs/41': self.producer,
                  'actions/runs/41/attempts/' + str(self.producer['run_attempt']): self.attempt,
                  'actions/runs/41/artifacts?name=sonar-request&per_page=100': self.inventory}
        self.assertIn(endpoint, routes)
        return copy.deepcopy(routes[endpoint])

    @contextmanager
    def doubles(self):
        with patch.dict(os.environ, self.env, clear=True), \
                patch.object(ci, 'read_bytes', side_effect=lambda *args: json.dumps(self.event).encode()), \
                patch.object(cloud, 'github', side_effect=self.api) as api, \
                patch.object(cloud, 'now', side_effect=lambda: self.now):
            yield api

    def test_code_main_and_original_issuer_are_separate(self):
        with self.doubles():
            self.assertTrue(ci.tagged_mode())
            context = ci.tagged_context(self.CODE, issuer_id=1000)
            self.assertEqual(context, (self.CODE, self.MAIN, 1000, '2026-12-15T12:00:00Z'))
            run, witness = ci.tagged_producer(context, 41)
            self.assertEqual(run, self.producer)
            self.assertEqual(witness, (41, 1, '2026-12-15T11:00:00Z', '2026-12-15T11:05:00Z', 12,
                                       '2026-12-15T11:02:00Z', '2026-12-16T11:02:00Z',
                                       'sha256:' + 'c' * 64, self.MAIN, 1000, '2026-12-15T12:00:00Z'))
            self.assertEqual(ci.tagged_producer(context, 41, expected=witness)[1], witness)

    def test_rerun_attempt_creation_after_start_preserves_the_actual_request_window(self):
        # Captured A2 timestamp shape, with a synthetic in-progress consumer, not the failed B0.
        self.now = cloud.stamp('2026-12-16T00:09:00Z')
        self.current = self.consumer(1001, '2026-12-16T00:07:56Z', False)
        self.current['updated_at'] = '2026-12-16T00:08:10Z'
        self.producer.update(run_attempt=2, created_at='2026-12-15T01:03:40Z',
                             run_started_at='2026-12-15T23:21:38Z', updated_at='2026-12-15T23:21:47Z')
        self.attempt = copy.deepcopy(self.producer)
        self.attempt['created_at'] = '2026-12-15T23:21:40Z'
        self.request.update(created_at='2026-12-15T23:21:45Z', expires_at='2026-12-16T23:21:44Z')
        with self.doubles() as api:
            context = ci.tagged_context(self.CODE)
            try:
                run, witness = ci.tagged_producer(context, 41)
                repeated = ci.tagged_producer(context, 41, expected=witness)[1]
            except PublishError as error:
                self.fail(f'A valid rerun attempt creation time must not replace its start: {error}')
            self.assertEqual(run, self.producer)
            self.assertEqual(witness, (41, 2, '2026-12-15T23:21:38Z', '2026-12-15T23:21:47Z', 12,
                                       '2026-12-15T23:21:45Z', '2026-12-16T23:21:44Z',
                                       'sha256:' + 'c' * 64, self.MAIN, 1001, '2026-12-16T00:07:56Z'))
            self.assertEqual(repeated, witness)
            self.assertEqual([call.args[0] for call in api.call_args_list].count('actions/runs/41/attempts/2'), 2)
            self.assertEqual((self.current['status'], self.current['conclusion']), ('in_progress', None))

    def test_attempt_creation_exception_keeps_invalid_and_crossed_bounds_closed(self):
        cases = (('attempt', 'created_at', None), ('attempt', 'created_at', 'not-a-timestamp'),
                 ('attempt', 'created_at', '2026-12-17T00:00:01Z'),
                 ('attempt', 'created_at', '2026-12-15T11:05:01Z'),
                 ('attempt', 'run_started_at', None), ('attempt', 'updated_at', None),
                 ('attempt', 'run_started_at', '2026-12-15T11:05:01Z'),
                 ('attempt', 'updated_at', '2026-12-15T10:59:59Z'),
                 ('request', 'created_at', '2026-12-15T10:59:59Z'),
                 ('request', 'created_at', '2026-12-15T11:05:01Z'))
        for kind, field, value in cases:
            target = getattr(self, kind)
            saved = target[field]
            with self.subTest(kind=kind, field=field, value=value), self.doubles():
                context = ci.tagged_context(self.CODE)
                if value is None:
                    del target[field]
                else:
                    target[field] = value
                with self.assertRaises(PublishError):
                    ci.tagged_producer(context, 41)
            target[field] = saved
        self.producer['updated_at'] = self.current['created_at']
        self.attempt['updated_at'] = self.current['created_at']
        with self.doubles():
            context = ci.tagged_context(self.CODE)
            with self.assertRaisesRegex(PublishError, 'predate original'):
                ci.tagged_producer(context, 41)

    def test_resource_creation_does_not_define_execution_start(self):
        for kind, value in (('producer', '2026-12-15T11:00:01Z'),
                            ('current', '2026-12-15T12:30:01Z'),
                            ('issuer', '2026-12-15T12:00:01Z')):
            target = getattr(self, kind)
            saved = target['created_at']
            with self.subTest(kind=kind, boundary='after start'), self.doubles():
                target['created_at'] = value
                try:
                    if kind == 'producer':
                        context = ci.tagged_context(self.CODE)
                        self.assertEqual(ci.tagged_producer(context, 41)[0], self.producer)
                    else:
                        context = ci.tagged_context(self.CODE, issuer_id=1000 if kind == 'issuer' else None)
                        self.assertEqual(context[3], value)
                except PublishError as error:
                    self.fail(f'Resource creation does not determine execution start for {kind}: {error}')
            target['created_at'] = saved
        for kind, value in (('producer', '2026-12-15T11:05:01Z'),
                            ('current', '2026-12-15T12:35:01Z'),
                            ('issuer', '2026-12-15T12:05:01Z')):
            target = getattr(self, kind)
            saved = target['created_at']
            with self.subTest(kind=kind, boundary='after update'), self.doubles():
                target['created_at'] = value
                with self.assertRaisesRegex(PublishError, 'chronology'):
                    if kind == 'producer':
                        context = ci.tagged_context(self.CODE)
                        ci.tagged_producer(context, 41)
                    else:
                        ci.tagged_context(self.CODE, issuer_id=1000 if kind == 'issuer' else None)
            target['created_at'] = saved

    def test_retired_bootstrap_tag_refuses_before_any_reliance(self):
        for retired in ('sonar-ce-auth-bootstrap-20261215-a15e4f6d',
                        'sonar-ce-auth-bootstrap-20261215-b7c2e941',
                        'sonar-ce-auth-bootstrap-20261218-a3fbc26d',
                        'sonar-ce-auth-bootstrap-20261218-8e5cf2a9'):
            ref = 'refs/tags/' + retired
            self.env.update(GITHUB_REF=ref,
                            GITHUB_WORKFLOW_REF=checkout.REPOSITORY + '/' + ci.CONSUMER + '@' + ref)
            self.event['ref'] = ref
            self.tag['ref'] = ref
            self.current['head_branch'] = retired
            self.issuer['head_branch'] = retired
            with self.subTest(retired=retired), self.doubles() as api:
                with self.assertRaises(PublishError):
                    ci.tagged_context(self.CODE)
                api.assert_not_called()

    def test_tag_routing_and_event_corruption_refuse_before_api(self):
        for value in ('refs/tags/other', 'refs/tags/' + ci.BOOTSTRAP_TAG):
            with patch.dict(os.environ, {'GITHUB_REF': value}, clear=True):
                self.assertTrue(ci.tagged_mode())
        with patch.dict(os.environ, {'GITHUB_REF': 'refs/heads/main'}, clear=True):
            self.assertFalse(ci.tagged_mode())
        for key, value in (('GITHUB_EVENT_NAME', 'push'), ('GITHUB_REF_TYPE', 'branch'),
                           ('GITHUB_REF', 'refs/tags/other'), ('GITHUB_RUN_ATTEMPT', '2'),
                           ('GITHUB_REPOSITORY', 'foreign/repo')):
            with self.subTest(key=key):
                saved = self.env[key]
                self.env[key] = value
                with self.doubles() as api, self.assertRaises(PublishError):
                    ci.tagged_context(self.CODE)
                api.assert_not_called()
                self.env[key] = saved

    def test_event_inputs_and_repository_do_not_coerce(self):
        for field, value in (('producer_run', True), ('producer_run', '٤١'), ('producer_run', '041'),
                             ('attempt', 1), ('attempt', '2')):
            with self.subTest(field=field, value=value):
                saved = self.event['inputs'][field]
                self.event['inputs'][field] = value
                with self.doubles() as api, self.assertRaises(PublishError):
                    ci.tagged_context(self.CODE)
                api.assert_not_called()
                self.event['inputs'][field] = saved
        self.event['repository']['id'] = True
        with self.doubles() as api, self.assertRaises(PublishError):
            ci.tagged_context(self.CODE)
        api.assert_not_called()

    def test_only_direct_commit_and_real_branch_404_are_admitted(self):
        self.tag['object']['type'] = 'tag'
        with self.doubles(), self.assertRaisesRegex(PublishError, 'direct commit'):
            ci.tagged_context(self.CODE)
        self.tag['object']['type'] = 'commit'
        self.branch_error = None
        with self.doubles(), self.assertRaisesRegex(PublishError, 'same-name branch'):
            ci.tagged_context(self.CODE)
        for code in (403, 429, 500):
            failure = HTTPError('https://api.github.com/unused', code, 'refused', None, None)
            self.branch_error = failure
            with self.subTest(code=code), self.doubles(), self.assertRaises(HTTPError) as caught:
                ci.tagged_context(self.CODE)
            self.assertIs(caught.exception, failure)

    def test_checkout_workflow_consumer_actor_and_attempt_are_exact(self):
        for target, key, value in ((self.env, 'GITHUB_SHA', self.MAIN),
                                   (self.env, 'GITHUB_WORKFLOW_SHA', self.MAIN),
                                   (self.env, 'GITHUB_WORKFLOW_REF', 'foreign/ref'),
                                   (self.current, 'run_attempt', True), (self.current, 'head_sha', self.MAIN),
                                   (self.current, 'path', ci.PRODUCER), (self.workflow, 'state', 'disabled_manually')):
            saved = target[key]
            with self.subTest(key=key):
                target[key] = value
                with self.doubles(), self.assertRaises(PublishError):
                    ci.tagged_context(self.CODE)
                target[key] = saved
        self.current['triggering_actor']['id'] = 2
        with self.doubles(), self.assertRaisesRegex(PublishError, 'actor'):
            ci.tagged_context(self.CODE)

    def test_baseline_issuer_must_be_original_success_on_same_code(self):
        for key, value in (('conclusion', 'failure'), ('run_attempt', 2), ('head_sha', self.MAIN),
                           ('created_at', '2026-12-15T12:39:00Z')):
            with self.subTest(key=key):
                saved = self.issuer[key]
                self.issuer[key] = value
                with self.doubles(), self.assertRaises(PublishError):
                    ci.tagged_context(self.CODE, issuer_id=1000)
                self.issuer[key] = saved

    def test_expiry_and_malformed_server_time_refuse(self):
        self.now = cloud.stamp(ci.BOOTSTRAP_DEADLINE)
        with self.doubles() as api, self.assertRaisesRegex(PublishError, 'expired'):
            ci.tagged_context(self.CODE)
        api.assert_not_called()
        self.now = cloud.stamp('2026-12-15T12:40:00Z')
        for value in ('2026-12-15T12:30:00', '2026-12-15T12:30:00+00:00', '2026-12-99T12:30:00Z', None):
            with self.subTest(value=value):
                self.current['created_at'] = value
                with self.doubles(), self.assertRaisesRegex(PublishError, 'timestamp'):
                    ci.tagged_context(self.CODE)

    def test_successor_bootstrap_window_and_normal_mode(self):
        self.assertEqual(ci.BOOTSTRAP_TAG, 'sonar-ce-auth-bootstrap-20261225-6b8712d4')
        deadline = cloud.stamp(ci.BOOTSTRAP_DEADLINE)
        self.assertEqual(ci.BOOTSTRAP_TAG.split('-')[4], ci.BOOTSTRAP_DEADLINE[:10].replace('-', ''))
        self.assertTrue(ci.BOOTSTRAP_DEADLINE.endswith('T00:00:00Z'))
        second = CE_BASE_datetime.timedelta(seconds=1)
        self.now = deadline - second
        with self.doubles():
            self.assertEqual(ci.tagged_context(self.CODE),
                             (self.CODE, self.MAIN, 1001, self.current['created_at']))
        for instant in (deadline, deadline + second):
            self.now = instant
            with self.subTest(instant=instant), self.doubles() as api:
                with self.assertRaisesRegex(PublishError, 'expired'):
                    ci.tagged_context(self.CODE)
                api.assert_not_called()
        with patch.dict(os.environ, {'GITHUB_REF': 'refs/heads/main', 'GITHUB_REF_TYPE': 'branch'}, clear=True), \
                patch.object(cloud, 'now', return_value=deadline + second):
            self.assertFalse(ci.tagged_mode())
            ci.tagged_checkpoint(self.MAIN)
        workflow = (REPO / '.github/workflows/sonar-analysis.yml').read_text()
        template = (REPO / 'tools/dashboard/sonar-analysis.yml.template').read_text()
        self.assertEqual(workflow, template)
        self.assertEqual(workflow.count(f"github.ref == 'refs/tags/{ci.BOOTSTRAP_TAG}'"), 2)

    def test_original_b_not_later_c_bounds_producer_rerun(self):
        self.producer.update(run_attempt=2, run_started_at='2026-12-15T12:10:00Z',
                             updated_at='2026-12-15T12:20:00Z')
        self.attempt = copy.deepcopy(self.producer)
        self.request.update(id=13, created_at='2026-12-15T12:15:00Z')
        with self.doubles():
            original = ci.tagged_context(self.CODE, issuer_id=1000)
            with self.assertRaisesRegex(PublishError, 'predate original'):
                ci.tagged_producer(original, 41)
            # Same R/A2/Q2 may be chronologically eligible for separately allocated new C,
            # never a renewal of original B. This supplies no allocation or qualification.
            fresh = ci.tagged_context(self.CODE)
            self.assertEqual(ci.tagged_producer(fresh, 41)[1][1], 2)

    def test_request_expiry_during_last_producer_read_refuses_the_held_witness(self):
        self.request['expires_at'] = '2026-12-15T12:40:01Z'
        with self.doubles():
            context = ci.tagged_context(self.CODE)
            _run, witness = ci.tagged_producer(context, 41)
            reads = []

            def expire_on_last_read(endpoint):
                row = self.api(endpoint)
                if endpoint == 'actions/runs/41':
                    reads.append(endpoint)
                    if len(reads) == 2:
                        self.now = cloud.stamp(self.request['expires_at'])
                return row

            with patch.object(cloud, 'github', side_effect=expire_on_last_read):
                with self.assertRaises(PublishError):
                    ci.tagged_producer(context, 41, expected=witness)
            self.assertEqual(len(reads), 2)
            self.assertLess(self.now, cloud.stamp(ci.BOOTSTRAP_DEADLINE))

    def test_attempt_metadata_and_second_latest_read_detect_drift(self):
        self.attempt['run_attempt'] = 2
        with self.doubles():
            context = ci.tagged_context(self.CODE)
            with self.assertRaisesRegex(PublishError, 'attempt changed'):
                ci.tagged_producer(context, 41)
        self.attempt = copy.deepcopy(self.producer)
        original_api, calls = self.api, []
        def racing(endpoint):
            result = original_api(endpoint)
            if endpoint == 'actions/runs/41':
                calls.append(endpoint)
                if len(calls) == 2:
                    result['run_attempt'] = 2
            return result
        with self.doubles(), patch.object(cloud, 'github', side_effect=racing):
            context = ci.tagged_context(self.CODE)
            with self.assertRaisesRegex(PublishError, 'changed during'):
                ci.tagged_producer(context, 41)

    def test_request_inventory_is_unique_complete_and_typed(self):
        for inventory in ({'total_count': 2, 'artifacts': [self.request]},
                          {'total_count': 2, 'artifacts': [self.request, self.request]},
                          {'total_count': True, 'artifacts': [self.request]},
                          {'total_count': 0, 'artifacts': []}, {'total_count': 101, 'artifacts': [self.request]}):
            self.inventory = inventory
            with self.subTest(inventory=inventory['total_count']), self.doubles():
                context = ci.tagged_context(self.CODE)
                with self.assertRaisesRegex(PublishError, 'ambiguous or truncated'):
                    ci.tagged_producer(context, 41)

    def test_request_bounds_digest_link_and_held_witness_refuse_changes(self):
        cases = (('created_at', '2026-12-15T10:59:59Z'), ('created_at', '2026-12-15T11:05:01Z'),
                 ('expires_at', '2026-12-15T11:02:00Z'), ('expires_at', '2026-12-15T12:40:00Z'),
                 ('expired', True), ('digest', None), ('digest', 'sha256:' + 'C' * 64), ('id', True))
        for key, value in cases:
            saved = self.request[key]
            with self.subTest(key=key), self.doubles():
                self.request[key] = value
                context = ci.tagged_context(self.CODE)
                with self.assertRaises(PublishError):
                    ci.tagged_producer(context, 41)
            self.request[key] = saved
        with self.doubles():
            context = ci.tagged_context(self.CODE)
            _, witness = ci.tagged_producer(context, 41)
            self.request['digest'] = 'sha256:' + 'e' * 64
            with self.assertRaisesRegex(PublishError, 'witness changed'):
                ci.tagged_producer(context, 41, expected=witness)
            self.request['workflow_run']['id'] = 42
            with self.assertRaisesRegex(PublishError, 'producer differs'):
                ci.tagged_producer(context, 41)

    def test_exact_main_and_genuine_pr_event_remain_separate(self):
        with self.doubles():
            context = ci.tagged_context(self.CODE)
            self.producer['head_sha'] = self.HEAD
            with self.assertRaisesRegex(PublishError, 'exact current main'):
                ci.tagged_producer(context, 41)
            self.producer.update(event='pull_request', head_branch='fix/real-pr',
                                 head_repository={'id': FORK_ID, 'full_name': FORK})
            self.attempt = copy.deepcopy(self.producer)
            self.request['workflow_run'].update(head_sha=self.HEAD, head_branch='fix/real-pr')
            self.assertEqual(ci.tagged_producer(context, 41)[0]['event'], 'pull_request')
            # Genuine open-PR resolution and exact downloaded meta are root caller obligations.

    def test_ids_and_original_witness_are_exact_builtin_types(self):
        for value in (True, 0, -1, 2**63, '41'):
            with self.subTest(value=value), self.doubles():
                with self.assertRaises(PublishError):
                    ci.tagged_producer((self.CODE, self.MAIN, 1000, '2026-12-15T12:00:00Z'), value)
        with self.doubles():
            context = ci.tagged_context(self.CODE)
            _, witness = ci.tagged_producer(context, 41)
            with self.assertRaisesRegex(PublishError, 'witness changed'):
                ci.tagged_producer(context, 41, expected=list(witness))
            self.assertEqual(ci._tag_number(str(2**63 - 1)), 2**63 - 1)
            with self.assertRaises(PublishError):
                ci._tag_number(str(2**63))

    def test_equal_second_to_original_issuer_is_not_before(self):
        self.producer['updated_at'] = self.issuer['created_at']
        self.attempt = copy.deepcopy(self.producer)
        with self.doubles():
            context = ci.tagged_context(self.CODE, issuer_id=1000)
            with self.assertRaisesRegex(PublishError, 'predate original'):
                ci.tagged_producer(context, 41)

    def _setup_held_a3_split(self):
        """Minimal fixture reproducing the observed A3 update split and Q3 timing."""
        main_sha = 'db932fce2b5f72f056ce2c87fe5fbad369098649'
        self.main = {'ref': 'refs/heads/main', 'object': {'type': 'commit', 'sha': main_sha}}
        self.now = cloud.stamp('2026-12-18T04:16:00Z')
        self.current = self.consumer(1001, '2026-12-18T04:15:00Z', False)
        self.current['updated_at'] = '2026-12-18T04:15:05Z'
        self.producer = {
            'id': 49730996153, 'run_attempt': 3, 'path': ci.PRODUCER, 'event': 'push',
            'head_sha': main_sha, 'head_branch': 'main',
            'repository': copy.deepcopy(self.repo), 'status': 'completed', 'conclusion': 'success',
            'created_at': '2026-12-16T06:00:00Z',
            'run_started_at': '2026-12-18T04:07:24Z', 'updated_at': '2026-12-18T04:07:38Z',
        }
        self.attempt = copy.deepcopy(self.producer)
        self.attempt['updated_at'] = '2026-12-18T04:07:39Z'
        self.request = {
            'id': 17194645216, 'name': 'sonar-request', 'expired': False,
            'digest': 'sha256:92c5b22bbf45ffcd657e93fadd999f112e3c960c22ab2850925f295d02e1eb40',
            'created_at': '2026-12-18T04:07:36Z', 'expires_at': '2026-12-19T04:07:35Z',
            'workflow_run': {'id': 49730996153, 'repository_id': 1459197050,
                             'head_sha': main_sha, 'head_branch': 'main'},
        }
        self.inventory = {'total_count': 1, 'artifacts': [self.request]}
        self.event['inputs']['producer_run'] = '49730996153'
        return main_sha

    def _a3_api(self, endpoint):
        if endpoint == 'actions/runs/49730996153':
            return copy.deepcopy(self.producer)
        if endpoint == 'actions/runs/49730996153/attempts/3':
            return copy.deepcopy(self.attempt)
        if endpoint == 'actions/runs/49730996153/artifacts?name=sonar-request&per_page=100':
            return copy.deepcopy(self.inventory)
        return self.api(endpoint)

    def test_split_attempt_resource_clock_accepts_held_a3_and_both_orders(self):
        main_sha = self._setup_held_a3_split()
        expected_witness = (
            49730996153, 3, '2026-12-18T04:07:24Z', '2026-12-18T04:07:39Z',
            17194645216, '2026-12-18T04:07:36Z', '2026-12-19T04:07:35Z',
            'sha256:92c5b22bbf45ffcd657e93fadd999f112e3c960c22ab2850925f295d02e1eb40',
            main_sha, 1001, '2026-12-18T04:15:00Z',
        )
        with self.doubles(), patch.object(cloud, 'github', side_effect=self._a3_api) as api:
            context = ci.tagged_context(self.CODE)
            api.reset_mock()
            run, witness = ci.tagged_producer(context, 49730996153)
            self.assertEqual(run, self.producer)
            self.assertEqual(witness, expected_witness)
            # Zero extra API calls: run, attempt, artifact list, fresh run recheck.
            self.assertEqual(
                [call.args[0] for call in api.call_args_list],
                ['actions/runs/49730996153', 'actions/runs/49730996153/attempts/3',
                 'actions/runs/49730996153/artifacts?name=sonar-request&per_page=100',
                 'actions/runs/49730996153'],
            )
            self.assertEqual(ci.tagged_producer(context, 49730996153, expected=witness)[1], witness)

        # Reverse order: attempt.updated_at < run.updated_at; witness keeps attempt.updated_at.
        self.producer['updated_at'] = '2026-12-18T04:07:39Z'
        self.attempt['updated_at'] = '2026-12-18T04:07:38Z'
        with self.doubles(), patch.object(cloud, 'github', side_effect=self._a3_api):
            context = ci.tagged_context(self.CODE)
            _, rev_witness = ci.tagged_producer(context, 49730996153)
            self.assertEqual(rev_witness[3], '2026-12-18T04:07:38Z')
            self.assertEqual(ci.tagged_producer(context, 49730996153, expected=rev_witness)[1], rev_witness)

        # Equal-clock historical shape (A1/A2) remains accepted identically.
        self.producer['updated_at'] = '2026-12-18T04:07:38Z'
        self.attempt['updated_at'] = '2026-12-18T04:07:38Z'
        with self.doubles(), patch.object(cloud, 'github', side_effect=self._a3_api):
            context = ci.tagged_context(self.CODE)
            _, eq_witness = ci.tagged_producer(context, 49730996153)
            self.assertEqual(eq_witness[3], '2026-12-18T04:07:38Z')

    def test_split_attempt_clock_bounds_and_drift_remain_closed(self):
        self._setup_held_a3_split()
        with self.doubles(), patch.object(cloud, 'github', side_effect=self._a3_api):
            context = ci.tagged_context(self.CODE)
            _, held_witness = ci.tagged_producer(context, 49730996153)

        # Malformed, before-start, at-or-after-issuer, and at-or-after-deadline updated_at on either endpoint.
        deadline = ci.BOOTSTRAP_DEADLINE
        clock_cases = (
            ('producer', 'not-a-timestamp', 'timestamp'),
            ('attempt', 'not-a-timestamp', 'timestamp'),
            ('producer', None, 'timestamp'),
            ('attempt', None, 'timestamp'),
            ('producer', '2026-12-18T04:07:23Z', 'predate original'),
            ('attempt', '2026-12-18T04:07:23Z', 'predate original'),
            ('producer', self.current['created_at'], 'predate original'),
            ('attempt', self.current['created_at'], 'predate original'),
            ('producer', '2026-12-18T04:15:01Z', 'predate original'),
            ('attempt', '2026-12-18T04:15:01Z', 'predate original'),
            ('producer', deadline, 'chronology'),
            ('attempt', deadline, 'chronology'),
        )
        for kind, value, regex in clock_cases:
            self._setup_held_a3_split()
            target = getattr(self, kind)
            if value is None:
                del target['updated_at']
            else:
                target['updated_at'] = value
            with self.subTest(kind=kind, value=value), self.doubles(), \
                    patch.object(cloud, 'github', side_effect=self._a3_api):
                context = ci.tagged_context(self.CODE)
                with self.assertRaisesRegex(PublishError, regex):
                    ci.tagged_producer(context, 49730996153)

        # Artifact created_at must lie inside the intersection [start, min(run.updated_at, attempt.updated_at)].
        for run_u, att_u, q_created in (
            ('2026-12-18T04:07:38Z', '2026-12-18T04:07:39Z', '2026-12-18T04:07:39Z'),
            ('2026-12-18T04:07:39Z', '2026-12-18T04:07:38Z', '2026-12-18T04:07:39Z'),
            ('2026-12-18T04:07:38Z', '2026-12-18T04:07:39Z', '2026-12-18T04:07:23Z'),
        ):
            self._setup_held_a3_split()
            self.producer['updated_at'] = run_u
            self.attempt['updated_at'] = att_u
            self.request['created_at'] = q_created
            with self.subTest(run_u=run_u, att_u=att_u, q_created=q_created), self.doubles(), \
                    patch.object(cloud, 'github', side_effect=self._a3_api):
                context = ci.tagged_context(self.CODE)
                with self.assertRaisesRegex(PublishError, 'chronology or expiry'):
                    ci.tagged_producer(context, 49730996153)

        # Identity, attempt, start clock, and origin mismatches between run and attempt remain refused.
        mismatch_cases = (
            ('run_attempt', 2, 'attempt changed'),
            ('path', '.github/workflows/other.yml', 'did not succeed'),
            ('event', 'pull_request', 'attempt changed'),
            ('head_sha', self.HEAD, 'attempt changed'),
            ('head_branch', 'other-branch', 'attempt changed'),
            ('run_started_at', '2026-12-18T04:07:25Z', 'attempt changed'),
            ('head_repository', {'id': FORK_ID, 'full_name': FORK}, 'repository'),
        )
        for field, value, regex in mismatch_cases:
            self._setup_held_a3_split()
            self.attempt[field] = value
            if field == 'event':
                self.attempt['head_repository'] = copy.deepcopy(self.repo)
            with self.subTest(mismatch=field), self.doubles(), \
                    patch.object(cloud, 'github', side_effect=self._a3_api):
                context = ci.tagged_context(self.CODE)
                with self.assertRaisesRegex(PublishError, regex):
                    ci.tagged_producer(context, 49730996153)

        # Same-endpoint run.updated_at drift mid-call is refused by _tag_producer_unchanged.
        self._setup_held_a3_split()
        calls = []
        def racing_run_updated(endpoint):
            row = self._a3_api(endpoint)
            if endpoint == 'actions/runs/49730996153':
                calls.append(endpoint)
                if len(calls) == 2:
                    row['updated_at'] = '2026-12-18T04:07:39Z'
            return row
        with self.doubles(), patch.object(cloud, 'github', side_effect=racing_run_updated):
            context = ci.tagged_context(self.CODE)
            with self.assertRaisesRegex(PublishError, 'changed during'):
                ci.tagged_producer(context, 49730996153)

        # Held witness refuses attempt.updated_at change across checkpoints.
        self._setup_held_a3_split()
        self.attempt['updated_at'] = '2026-12-18T04:07:40Z'
        with self.doubles(), patch.object(cloud, 'github', side_effect=self._a3_api):
            context = ci.tagged_context(self.CODE)
            with self.assertRaisesRegex(PublishError, 'witness changed'):
                ci.tagged_producer(context, 49730996153, expected=held_witness)

        # Cross-checkpoint run.updated_at moving past issuer or before Q.created_at is refused.
        for shifted, regex in (
            (self.current['created_at'], 'predate original'),
            ('2026-12-18T04:07:35Z', 'chronology or expiry'),
        ):
            self._setup_held_a3_split()
            self.producer['updated_at'] = shifted
            with self.subTest(shifted_run_updated=shifted), self.doubles(), \
                    patch.object(cloud, 'github', side_effect=self._a3_api):
                context = ci.tagged_context(self.CODE)
                with self.assertRaisesRegex(PublishError, regex):
                    ci.tagged_producer(context, 49730996153, expected=held_witness)

        # Expiry still refuses on the split A3 fixture (request expiry and bootstrap deadline).
        self._setup_held_a3_split()
        self.now = cloud.stamp(self.request['expires_at'])
        with self.doubles(), patch.object(cloud, 'github', side_effect=self._a3_api):
            context = ci.tagged_context(self.CODE)
            with self.assertRaisesRegex(PublishError, 'chronology or expiry'):
                ci.tagged_producer(context, 49730996153)

        self._setup_held_a3_split()
        self.now = cloud.stamp(ci.BOOTSTRAP_DEADLINE)
        with self.doubles(), patch.object(cloud, 'github', side_effect=self._a3_api):
            with self.assertRaisesRegex(PublishError, 'expired'):
                ci.tagged_context(self.CODE)


    def test_twenty_digit_dispatch_id_refuses_before_any_api_read(self):
        self.event['inputs']['producer_run'] = '1' * 20
        with self.doubles() as api, self.assertRaisesRegex(PublishError, 'numeric input'):
            ci.tagged_context(self.CODE)
        api.assert_not_called()

    def test_malformed_checkout_identity_does_not_reach_consumer_metadata(self):
        for value in (None, True, self.CODE[:-1], self.CODE.upper()):
            with self.subTest(value=value), self.doubles() as api:
                with self.assertRaisesRegex(PublishError, 'commit identity'):
                    ci.tagged_context(value)
                self.assertFalse(any(call.args[0].startswith('actions/runs/') for call in api.call_args_list))

    def test_consumer_repository_and_owner_are_authenticated_api_facts(self):
        valid = copy.deepcopy(self.current['repository'])
        wrong_owner = copy.deepcopy(valid)
        wrong_owner['owner']['id'] = 2
        missing_owner = copy.deepcopy(valid)
        missing_owner['owner'] = None
        for row, reason in ((None, 'repository differs'),
                            ({'full_name': 'foreign/repository'}, 'repository differs'),
                            (wrong_owner, 'repository owner differs'),
                            (missing_owner, 'repository owner differs')):
            self.current['repository'] = copy.deepcopy(row)
            with self.subTest(row=row), self.doubles() as api:
                with self.assertRaisesRegex(PublishError, reason):
                    ci.tagged_context(self.CODE)
                self.assertIn('actions/runs/1001', [call.args[0] for call in api.call_args_list])
                self.assertNotIn('git/ref/heads/main', [call.args[0] for call in api.call_args_list])

    def test_unavailable_or_nonrunning_current_consumer_cannot_admit_tag(self):
        valid = copy.deepcopy(self.current)
        cases = ((None, 'Invalid bootstrap consumer'),
                 (dict(valid, status='queued'), 'consumer is not running'),
                 (dict(valid, conclusion='failure'), 'consumer is not running'))
        for row, reason in cases:
            self.current = row
            with self.subTest(row=row), self.doubles() as api:
                with self.assertRaisesRegex(PublishError, reason):
                    ci.tagged_context(self.CODE)
                self.assertNotIn('actions/workflows/9', [call.args[0] for call in api.call_args_list])

    def test_event_body_ref_and_sender_cannot_disagree_with_tag_environment(self):
        valid = copy.deepcopy(self.event)
        cases = (([], 'event ref differs'),
                 (dict(valid, ref='refs/heads/main'), 'event ref differs'),
                 (dict(valid, sender=None), 'event actor differs'),
                 (dict(valid, sender={'id': 2}), 'event actor differs'))
        for event, reason in cases:
            self.event = event
            with self.subTest(event=event), self.doubles() as api:
                with self.assertRaisesRegex(PublishError, reason):
                    ci.tagged_context(self.CODE)
                api.assert_not_called()

    def test_main_ref_requires_exact_named_direct_commit_api_response(self):
        for row in (None, {'ref': 'refs/heads/foreign', 'object': {'type': 'commit', 'sha': self.MAIN}},
                    {'ref': 'refs/heads/main', 'object': {'type': 'tag', 'sha': self.MAIN}},
                    {'ref': 'refs/heads/main', 'object': None}):
            self.main = row
            with self.subTest(row=row), self.doubles() as api:
                with self.assertRaisesRegex(PublishError, 'main ref differs'):
                    ci.tagged_context(self.CODE)
                self.assertEqual(api.call_args_list[-1].args, ('git/ref/heads/main',))

    def test_current_and_original_issuer_ids_match_requested_api_routes(self):
        self.current['id'] = 1002
        with self.doubles() as api, self.assertRaisesRegex(PublishError, 'consumer ID differs'):
            ci.tagged_context(self.CODE)
        self.assertNotIn('actions/workflows/9', [call.args[0] for call in api.call_args_list])
        self.current['id'] = 1001
        self.issuer['id'] = 1002
        with self.doubles(), self.assertRaisesRegex(PublishError, 'original issuer differs'):
            ci.tagged_context(self.CODE, issuer_id=1000)

    def test_valid_but_later_original_issuer_cannot_be_attributed_to_current_c(self):
        self.issuer.update(created_at='2026-12-15T12:36:00Z', run_started_at='2026-12-15T12:36:00Z',
                           updated_at='2026-12-15T12:37:00Z')
        with self.doubles() as api, self.assertRaisesRegex(PublishError, 'original issuer differs'):
            ci.tagged_context(self.CODE, issuer_id=1000)
        self.assertNotIn('git/ref/heads/main', [call.args[0] for call in api.call_args_list])

    def test_unavailable_wrong_id_or_unsuccessful_producer_api_rows_refuse(self):
        valid = copy.deepcopy(self.producer)
        cases = ((None, 'producer ID differs'),
                 (dict(valid, id=42), 'producer ID differs'),
                 (dict(valid, path=ci.CONSUMER), 'producer did not succeed'),
                 (dict(valid, event='workflow_dispatch'), 'producer did not succeed'),
                 (dict(valid, status='queued'), 'producer did not succeed'),
                 (dict(valid, conclusion='failure'), 'producer did not succeed'),
                 (dict(valid, head_branch=None), 'producer branch differs'),
                 (dict(valid, head_branch=''), 'producer branch differs'))
        for row, reason in cases:
            with self.subTest(row=row), self.doubles() as api:
                context = ci.tagged_context(self.CODE)
                original_api = api.side_effect
                api.side_effect = lambda endpoint, row=row: (
                    copy.deepcopy(row) if endpoint == 'actions/runs/41' else original_api(endpoint))
                with self.assertRaisesRegex(PublishError, reason):
                    ci.tagged_producer(context, 41)
                self.assertEqual(api.call_args_list[-1].args, ('actions/runs/41',))

    def test_unavailable_request_inventory_refuses_without_projection(self):
        for inventory in (None, {}, {'total_count': 1, 'artifacts': None},
                          {'total_count': 1, 'artifacts': {}}):
            self.inventory = inventory
            with self.subTest(inventory=inventory), self.doubles() as api:
                context = ci.tagged_context(self.CODE)
                with self.assertRaisesRegex(PublishError, 'request inventory unavailable'):
                    ci.tagged_producer(context, 41)
                self.assertEqual(api.call_args_list[-1].args,
                                 ('actions/runs/41/artifacts?name=sonar-request&per_page=100',))

    def test_held_request_attempt_cannot_use_bool_integer_equality(self):
        with self.doubles():
            context = ci.tagged_context(self.CODE)
            _, witness = ci.tagged_producer(context, 41)
            substituted = (witness[0], True, *witness[2:])
            self.assertEqual(substituted, witness)  # Equality alone would silently admit True as attempt1.
            with self.assertRaisesRegex(PublishError, 'witness changed'):
                ci.tagged_producer(context, 41, expected=substituted)


    def test_private_request_holders_and_witnesses_refuse_missing_or_reused_state(self):
        with self.doubles():
            holder = []
            self.assertEqual(ci.tagged_workflow_run('41', holder), self.producer)
            self.assertEqual(len(holder), 1)
            held = holder[0]
            witness = held[1]
            ci._tag_request_live(witness)
            ci.tagged_handoff(holder, self.MAIN, refresh=True)
            for invalid in (None, list(witness), witness[:-1], (*witness, 'extra')):
                with self.subTest(witness=invalid), self.assertRaisesRegex(PublishError, 'witness is unavailable'):
                    ci._tag_request_live(invalid)
            for invalid in ((), {}, [held]):
                with self.subTest(capture=invalid), self.assertRaisesRegex(PublishError, 'holder is invalid'):
                    ci.tagged_workflow_run('41', invalid)
            for invalid in (None, (), [], [held, held]):
                with self.subTest(handoff=invalid), self.assertRaisesRegex(PublishError, 'binding is unavailable'):
                    ci.tagged_handoff(invalid, self.MAIN, refresh=True)
            self.assertEqual(holder, [held])

    def test_handoff_main_change_refuses_before_refreshing_the_original_producer(self):
        with self.doubles() as api:
            holder = []
            ci.tagged_workflow_run('41', holder)
            ci.tagged_handoff(holder, self.MAIN, refresh=True)
            held = holder[0]
            before = len(api.call_args_list)
            self.main['object']['sha'] = self.HEAD
            with self.assertRaisesRegex(PublishError, 'phase origin or main changed'):
                ci.tagged_handoff(holder, self.MAIN, refresh=True)
            reads = [call.args[0] for call in api.call_args_list[before:]]
            self.assertIn('git/ref/heads/main', reads)
            self.assertFalse(any(endpoint.startswith('actions/runs/41') for endpoint in reads))
            self.assertEqual(holder, [held])

    def test_malformed_pr_source_repository_refuses_before_attempt_or_request_use(self):
        valid = {'id': FORK_ID, 'full_name': FORK}
        self.producer.update(event='pull_request', head_sha=self.HEAD, head_branch='fix/core',
                             head_repository=valid)
        self.attempt = copy.deepcopy(self.producer)
        self.request['workflow_run'].update(head_sha=self.HEAD, head_branch='fix/core')
        with self.doubles() as api:
            context = ci.tagged_context(self.CODE)
            _run, witness = ci.tagged_producer(context, 41)
            for label, source in (('absent', None), ('not a mapping', []),
                                  ('non-string name', {'id': FORK_ID, 'full_name': 7}),
                                  ('empty name', {'id': FORK_ID, 'full_name': ''})):
                if label == 'absent':
                    self.producer.pop('head_repository', None)
                else:
                    self.producer['head_repository'] = source
                start = len(api.call_args_list)
                with self.subTest(source=label), self.assertRaisesRegex(PublishError, 'source repository differs'):
                    ci.tagged_producer(context, 41, expected=witness)
                self.assertEqual([call.args[0] for call in api.call_args_list[start:]], ['actions/runs/41'])
            self.producer['head_repository'] = valid
            self.assertEqual(ci.tagged_producer(context, 41, expected=witness)[1], witness)

    def test_request_must_be_created_before_it_expires_even_while_unexpired_now(self):
        self.now = cloud.stamp('2026-12-15T11:01:00Z')
        self.request['expires_at'] = '2026-12-15T11:02:01Z'
        with self.doubles():
            context = ci.tagged_context(self.CODE)
            self.assertEqual(ci.tagged_producer(context, 41)[0]['id'], 41)
        for expires in ('2026-12-15T11:02:00Z', '2026-12-15T11:01:59Z'):
            self.request['expires_at'] = expires
            with self.subTest(expires=expires), self.doubles():
                context = ci.tagged_context(self.CODE)
                with self.assertRaisesRegex(PublishError, 'chronology or expiry differs'):
                    ci.tagged_producer(context, 41)

    def test_pull_read_accepts_only_exact_mappings_with_the_producer_source_id(self):
        class Mapping(dict):
            pass

        def read(row, endpoint='pulls/7'):
            with patch.object(cloud, 'github', return_value=row) as api:
                result = ci._tag_pr_read(endpoint, 7, FORK_ID)
            api.assert_called_once_with(endpoint)
            return result

        valid = {'number': 7, 'head': {'repo': {'id': FORK_ID, 'full_name': FORK}}}
        self.assertIs(read(valid), valid)
        other = [None, 'not checked']
        self.assertIs(read(other, 'pulls/7/commits'), other)
        refused = (
            ('row None', None), ('row list', []), ('row subclass', Mapping(valid)),
            ('head absent', {'number': 7}), ('head None', {'head': None}), ('head list', {'head': []}),
            ('head subclass', {'head': Mapping(repo={'id': FORK_ID})}),
            ('repo absent', {'head': {}}), ('repo None', {'head': {'repo': None}}),
            ('repo list', {'head': {'repo': [FORK_ID]}}), ('repo subclass', {'head': {'repo': Mapping(id=FORK_ID)}}),
            ('other id', {'head': {'repo': {'id': FORK_ID + 1}}}),
        )
        for label, row in refused:
            with self.subTest(row=label), self.assertRaisesRegex(PublishError, 'source repository ID differs'):
                read(row)
        for label, value in (('id absent', None), ('id bool', True), ('id string', str(FORK_ID)), ('id zero', 0)):
            row = {'head': {'repo': {} if label == 'id absent' else {'id': value}}}
            with self.subTest(row=label), self.assertRaisesRegex(PublishError, 'Invalid bootstrap numeric identity'):
                read(row)

    def test_missing_original_context_refuses_before_any_api_read(self):
        for context in (None, [], ('code', 'main', 9), ('code', 'main', 9, 'time', 'extra')):
            with self.subTest(context=context), self.doubles() as api:
                with self.assertRaisesRegex(PublishError, 'context unavailable'):
                    ci.tagged_producer(context, 41)
                api.assert_not_called()


class TaggedCallerTest(unittest.TestCase):
    CODE = '9' * 40

    def test_dispatch_accepts_only_the_authenticated_tagged_producer(self):
        with self.live_request_phase() as (_root, phase):
            self.assertEqual(ci.workflow_run(), phase.producer)

    def test_code_head_stays_distinct_from_the_bound_main(self):
        with patch.dict(os.environ, {'GITHUB_SHA': self.CODE}), \
                patch.object(ci, 'tagged_mode', return_value=True), \
                patch.object(ci.subprocess, 'run', return_value=SimpleNamespace(stdout=self.CODE + '\n')), \
                patch.object(ci, 'tagged_context', return_value=(self.CODE, MAIN, 9, 'time')) as read, \
                patch.object(checkout, 'main_at_or_after', side_effect=AssertionError('code treated as main')):
            self.assertEqual(ci.bind_main(Path('trusted')), MAIN)
            read.assert_called_once_with(self.CODE)
        with patch.dict(os.environ, {'GITHUB_SHA': self.CODE}), \
                patch.object(ci, 'tagged_mode', return_value=True), patch.object(ci, 'identity') as identity:
            ci.prepared_identity(MAIN)
            identity.assert_called_once_with(self.CODE)

    def revision(self, fresh, *, base=MAIN, number=7, original=None, resolved=PR_REVISION):
        issued = '2026-12-15T12:30:00Z'
        context = self.CODE, MAIN, 9, issued
        witness = (fresh['id'], 1, '2026-12-15T11:00:00Z', '2026-12-15T11:05:00Z', 12,
                   '2026-12-15T11:02:00Z', '2026-12-16T11:02:00Z', 'sha256:' + 'c' * 64,
                   fresh['head_sha'], 9, issued)
        with patch.dict(os.environ, {'GITHUB_SHA': self.CODE}), \
                patch.object(ci, 'tagged_mode', return_value=True), \
                patch.object(ci, 'tagged_context', return_value=context), \
                patch.object(ci, 'tagged_producer', return_value=(fresh, witness)), \
                patch.object(ci, '_tag_main', return_value=MAIN), \
                patch.object(cloud, 'now', return_value=cloud.stamp('2026-12-15T12:40:00Z')), \
                patch.object(checkout, 'resolve', return_value=resolved) as resolve:
            result = ci.revision_for(original or fresh, base, number)
            return result, resolve

    def test_tagged_subject_revision_is_exact_and_refuses_drift(self):
        push = producer_run(event='push', head_sha=MAIN, head_branch='main',
                            head_repository={'id': ci.BOOTSTRAP_REPOSITORY, 'full_name': checkout.REPOSITORY,
                                             'owner': {'id': ci.BOOTSTRAP_OWNER}})
        self.assertEqual(self.revision(push, number=None, resolved=MAIN_REVISION)[0], MAIN_REVISION)
        result, resolve = self.revision(producer_run())
        self.assertEqual(result, PR_REVISION)
        resolve.assert_called_once()
        self.assertTrue(callable(resolve.call_args.args[0]))
        self.assertEqual(resolve.call_args.args[1:], (HEAD, MAIN, 7))
        self.assertEqual(resolve.call_args.kwargs, {'pr_base_current': False})
        cases = (
            (push, {'number': 7}),
            (producer_run(event='push', head_sha=MAIN, head_branch='other'), {'number': None}),
            (producer_run(event='push', head_sha=OLD, head_branch='main'), {'number': None}),
            (producer_run(), {'base': OLD}),
            (producer_run(head_sha=OLD), {'original': producer_run()}),
            (producer_run(), {'number': None}), (producer_run(), {'number': True}),
            (producer_run(), {'number': 0}),
            (producer_run(), {'resolved': checkout.Revision(HEAD, MAIN, 7, 'fix/core', 'elsewhere/fork')}),
        )
        for fresh, options in cases:
            with self.subTest(options=options), self.assertRaises(PublishError):
                self.revision(fresh, **options)

    @contextmanager
    def live_request_phase(self, *, pr=False):
        """Use the existing strict R2 API fixture, with distinct current and original-B producers."""
        origin = TaggedCodeOriginHelperTest()
        origin.CODE = self.CODE
        origin.setUp()
        origin.request['expires_at'] = '2026-12-15T12:40:02Z'
        current = copy.deepcopy(origin.producer)
        request = copy.deepcopy(origin.request)
        if pr:
            current.update(id=42, event='pull_request', head_sha=HEAD, head_branch='fix/core',
                           head_repository={'id': FORK_ID, 'full_name': FORK}, created_at='2026-12-15T12:10:00Z',
                           run_started_at='2026-12-15T12:10:00Z', updated_at='2026-12-15T12:15:00Z')
            request.update(id=13, created_at='2026-12-15T12:12:00Z', expires_at='2026-12-15T12:40:01Z')
            request['workflow_run'].update(id=42, head_sha=HEAD, head_branch='fix/core')
            origin.event['inputs']['producer_run'] = '42'
        else:
            current, request = origin.producer, origin.request
        phase = SimpleNamespace(origin=origin, producer=current, request=request,
                                original_request=origin.request, artifacts=[])

        def api(endpoint):
            if pr:
                routes = {
                    'actions/runs/42': current,
                    'actions/runs/42/attempts/1': current,
                    'actions/runs/42/artifacts?name=sonar-request&per_page=100':
                        {'total_count': 1, 'artifacts': [request]},
                    'pulls/7': {'number': 7, 'state': 'open',
                                'base': {'repo': {'id': ci.BOOTSTRAP_REPOSITORY, 'full_name': checkout.REPOSITORY}, 'ref': 'main', 'sha': MAIN},
                                'head': {'repo': {'id': FORK_ID, 'full_name': FORK}, 'ref': 'fix/core', 'sha': HEAD}},
                }
                if endpoint in routes:
                    return copy.deepcopy(routes[endpoint])
            if endpoint == f'compare/{MAIN}...{NEWER}':
                return {'status': 'ahead', 'behind_by': 0}
            if endpoint == 'actions/runs/1000/artifacts?per_page=100&page=1':
                return {'total_count': len(phase.artifacts), 'artifacts': copy.deepcopy(phase.artifacts)}
            return origin.api(endpoint)

        with actions_env(sha=self.CODE) as root:
            (root / 'event.json').write_text(json.dumps(origin.event))
            env = dict(origin.env, GITHUB_EVENT_PATH=str(root / 'event.json'),
                       GITHUB_OUTPUT=str(root / 'out'), RUNNER_TEMP=str(root / 'temp'), HOME=str(root))
            with patch.dict(os.environ, env, clear=True), \
                    patch.object(cloud, 'github', side_effect=api), \
                    patch.object(cloud, 'now', side_effect=lambda: origin.now), \
                    patch.object(ci.subprocess, 'run', return_value=SimpleNamespace(stdout=self.CODE + '\n')):
                yield root, phase

    def live_phase_files(self, root, phase, *, pr=False):
        """Only existing closed receipts, state and artifact metadata; no new runtime record fields."""
        work = root / 'work'
        work.mkdir()
        counts = {name: CORE_COUNTS for name in MEASURED}
        changes = {'run_id': phase.producer['id'], 'counts': counts, 'required': sorted(counts)}
        if not pr:
            changes.update(event='push', head=MAIN, pr=None, branch='main', repository=checkout.REPOSITORY,
                           merge_base=MAIN, new_coverable=None)
        directory = validated(root, **changes)
        state = {'schema': 1, 'run_id': phase.producer['id'], 'base': MAIN,
                 'identity': {'trusted': self.CODE}, 'policy': {'gate': 1},
                 'baseline_run': 1000 if pr else None, 'baseline': 'A' * 12 if pr else None}
        ci.write_json(work / 'state.json', state)
        opts = SimpleNamespace(trusted=REPO, input=directory, work=work, output=root / 'baseline-out',
                               baseline=root / 'baseline')
        if pr:
            opts.baseline.mkdir()
            record = {'schema': 1, 'main': MAIN, 'identity': state['identity'], 'policy': state['policy'],
                      'task': 'T' * 12, 'analysis': 'A' * 12, 'date': '2026-12-15T12:03:00+00:00',
                      'measures': counts}
            ci.write_json(opts.baseline / ci.BASELINE, record)
            validated_main = root / 'baseline-validated'
            validated_main.mkdir()
            report = b'<coverage/>'
            (validated_main / ci.REPORT).write_bytes(report)
            ci.write_json(validated_main / ci.RECEIPT, receipt(
                run_id=41, event='push', head=MAIN, base=MAIN, pr=None, branch='main',
                repository=checkout.REPOSITORY, merge_base=MAIN, new_coverable=None,
                counts=counts, required=sorted(counts), report_sha256=sha256(report).hexdigest()))
            created = cloud.stamp('2026-12-15T12:04:00Z')
            for number, name, days in ((10001, 'sonar-baseline-' + MAIN, 90), (10002, 'sonar-validated', 1)):
                phase.artifacts.append({
                    'id': number, 'name': name, 'expired': False, 'digest': 'sha256:' + str(number % 10) * 64,
                    'created_at': created.strftime('%Y-%m-%dT%H:%M:%SZ'),
                    'expires_at': (created + CE_BASE_datetime.timedelta(days=days)).strftime('%Y-%m-%dT%H:%M:%SZ'),
                    'workflow_run': {'id': 1000, 'repository_id': ci.BOOTSTRAP_REPOSITORY,
                                     'head_sha': self.CODE, 'head_branch': ci.BOOTSTRAP_TAG}})
        return opts, state

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_current_request_expiry_during_measurement_refuses_the_handoff(self):
        with self.live_request_phase() as (root, phase):
            source = root / 'source'
            source.mkdir()
            producer = root / 'producer'
            producer.mkdir()
            ci.write_json(producer / ci.META, {'schema': 1, 'event': 'push', 'head_sha': MAIN, 'pr': None})
            opts = SimpleNamespace(trusted=REPO, input=producer, output=root / 'validated')

            def measured(*_args, **_kwargs):
                phase.origin.now = cloud.stamp(phase.request['expires_at'])
                return SimpleNamespace(xml=b'<coverage/>', generic_xml=None, metrics={'oc_controller.py': CORE_COUNTS})

            with patch.object(checkout, 'checkout', return_value=(source, {}, MAIN)), \
                    patch.object(checkout, 'changed_cores', return_value={'oc_controller.py'}), \
                    patch.object(ci, 'measure', side_effect=measured) as measure:
                with self.assertRaises(PublishError):
                    ci.validate(opts)
            measure.assert_called_once()
            self.assertEqual(phase.origin.now, cloud.stamp(phase.request['expires_at']))
            self.assertEqual(outputs(root), {})
            self.assertFalse((opts.output / ci.RECEIPT).exists())
            self.assertLess(phase.origin.now, cloud.stamp(ci.BOOTSTRAP_DEADLINE))

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_current_request_expiry_during_prepare_refuses_baseline_lookup(self):
        with self.live_request_phase(pr=True) as (root, phase):
            opts, _state = self.live_phase_files(root, phase, pr=True)
            # prepare owns a fresh work directory; files above only prepare the closed input and baseline data.
            (opts.work / 'state.json').unlink()
            opts.work.rmdir()

            def checked_out(*_args, **_kwargs):
                phase.origin.now = cloud.stamp(phase.request['expires_at'])
                return root, {}, OLD

            with patch.object(checkout, 'checkout', side_effect=checked_out) as fetched, \
                    patch.object(ci, 'prepared_identity', return_value={'trusted': self.CODE}), \
                    patch.object(ci, 'current_policy', return_value={'gate': 1}), \
                    patch.object(ci, 'find_baseline', return_value=1000) as found:
                with self.assertRaises(PublishError):
                    ci.prepare(opts)
            fetched.assert_called_once()
            found.assert_not_called()
            self.assertEqual(phase.origin.now, cloud.stamp(phase.request['expires_at']))
            self.assertEqual(outputs(root), {})
            self.assertFalse((opts.work / 'state.json').exists())

    def baseline_expiring_during_metrics(self, original):
        with self.live_request_phase(pr=True) as (root, phase):
            opts, state = self.live_phase_files(root, phase, pr=True)
            state['baseline'] = None
            ci.write_json(opts.work / ci.STATE, state)
            if original:
                phase.request['expires_at'] = '2026-12-15T12:40:03Z'
            expires = phase.original_request if original else phase.request

            def verified_metrics(*_args, **_kwargs):
                phase.origin.now = cloud.stamp(expires['expires_at'])

            with patch.object(ci, 'tagged_baseline_scope'), \
                    patch.object(cloud, 'latest_main', return_value=('A' * 12, MAIN, None)), \
                    patch.object(cloud, 'verify_metrics', side_effect=verified_metrics) as metrics:
                with self.assertRaises(PublishError):
                    ci.baseline(opts)
            metrics.assert_called_once()
            self.assertEqual(phase.origin.now, cloud.stamp(expires['expires_at']))
            other = phase.request if original else phase.original_request
            self.assertLess(phase.origin.now, cloud.stamp(other['expires_at']))
            self.assertIsNone(json.loads((opts.work / ci.STATE).read_text())['baseline'])
            self.assertEqual(outputs(root), {})
            self.assertLess(phase.origin.now, cloud.stamp(ci.BOOTSTRAP_DEADLINE))

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_current_request_expiry_during_baseline_metrics_refuses_acceptance(self):
        self.baseline_expiring_during_metrics(False)

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_original_B_request_expiry_during_baseline_metrics_refuses_acceptance(self):
        self.baseline_expiring_during_metrics(True)

    def scan_after_store_change(self, *, move_main=False, expire_original=False):
        fixture = TrustedMeasurementTest()

        @contextmanager
        def inputs():
            if expire_original:
                def configure(_opts, phase):
                    phase.request['expires_at'] = '2026-12-15T12:40:03Z'
                with self.verified_pr_inputs(configure) as prepared:
                    yield prepared
            else:
                with self.live_request_phase() as (root, phase):
                    opts, _state = self.live_phase_files(root, phase)
                    yield root, phase, opts

        with inputs() as (root, phase, opts):
            os.environ['SONAR_TOKEN'] = SCANNER_TOKEN

            @contextmanager
            def store(*_args):
                with fixture.store() as opened:
                    yield opened
                if move_main:
                    phase.origin.main['object']['sha'] = NEWER
                else:
                    phase.origin.now = cloud.stamp(phase.original_request['expires_at'])

            with patch.object(ci, 'current_policy', return_value={'gate': 1}), \
                    patch.object(ci, 'scanner_properties', return_value=[]), \
                    patch.object(ci.sandbox, 'private_store', store), \
                    patch.object(ci.sandbox, 'scanner', return_value=['OK', 'T' * 12]) as scanner, \
                    patch.object(cloud, 'native_check_id', return_value=5), \
                    patch.object(cloud, 'latest_main', return_value=('A' * 12, MAIN, None)), \
                    patch.object(cloud, 'confirm', return_value={'gate': 'OK'}) as confirm, \
                    patch('sys.stdout', new_callable=io.StringIO) as stdout:
                with self.assertRaises(PublishError):
                    ci.scan(opts)
            scanner.assert_called_once()
            confirm.assert_not_called()
            if move_main:
                self.assertEqual(phase.origin.main['object']['sha'], NEWER)
            else:
                self.assertEqual(phase.origin.now, cloud.stamp(phase.original_request['expires_at']))
                self.assertLess(phase.origin.now, cloud.stamp(phase.request['expires_at']))
            self.assertEqual((outputs(root), stdout.getvalue()), ({}, ''))
            self.assertFalse((opts.output / ci.BASELINE).exists())

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_main_movement_during_store_exit_prevents_confirmation(self):
        self.scan_after_store_change(move_main=True)

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_original_B_request_expiry_during_store_exit_prevents_confirmation(self):
        self.scan_after_store_change(expire_original=True)

    @contextmanager
    def verified_pr_inputs(self, configure=None):
        """Carry the exact state actually written by baseline into the next scan invocation."""
        with self.live_request_phase(pr=True) as (root, phase):
            opts, state = self.live_phase_files(root, phase, pr=True)
            if configure is not None:
                configure(opts, phase)
            state['baseline'] = None
            ci.write_json(opts.work / ci.STATE, state)
            with patch.object(ci, 'tagged_baseline_scope'), \
                    patch.object(cloud, 'latest_main', return_value=('A' * 12, MAIN, None)), \
                    patch.object(cloud, 'verify_metrics'):
                ci.baseline(opts)
            self.assertTrue(json.loads((opts.work / ci.STATE).read_text())['baseline'])
            yield root, phase, opts

    @contextmanager
    def verified_pr_scan(self, configure=None):
        fixture = TrustedMeasurementTest()
        with self.verified_pr_inputs(configure) as (root, phase, opts):
            os.environ['SONAR_TOKEN'] = SCANNER_TOKEN
            with patch.object(ci, 'current_policy', return_value={'gate': 1}), \
                    patch.object(ci, 'scanner_properties', return_value=[]) as properties, \
                    patch.object(ci.sandbox, 'private_store', fixture.store), \
                    patch.object(ci.sandbox, 'scanner', return_value=['OK', 'T' * 12]) as scanner, \
                    patch.object(cloud, 'native_check_id', return_value=5) as native, \
                    patch.object(cloud, 'latest_main', return_value=('A' * 12, MAIN, None)) as latest, \
                    patch.object(cloud, 'confirm', return_value={'gate': 'OK'}) as confirm, \
                    patch('sys.stdout', new_callable=io.StringIO) as stdout:
                yield root, phase, opts, SimpleNamespace(scanner=scanner, native=native, latest=latest,
                                                         confirm=confirm, stdout=stdout, properties=properties)

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_verified_baseline_handoff_preserves_a_stable_genuine_fork(self):
        with self.verified_pr_scan() as (_root, _phase, opts, ports):
            self.assertEqual(ci.scan(opts), 0)
            ports.scanner.assert_called_once()
            ports.confirm.assert_called_once()
            revision = ports.properties.call_args.args[0]
            self.assertEqual((revision.repository, revision.branch, revision.head), (FORK, 'fix/core', HEAD))

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_resolved_pr_source_id_must_match_before_scanning(self):
        for label, value in (('missing', None), ('boolean', True), ('zero', 0),
                             ('string', str(FORK_ID)), ('different', FORK_ID + 1)):
            with self.subTest(source_id=label), self.verified_pr_scan() as (root, phase, opts, ports):
                original_api = cloud.github.side_effect
                producer = copy.deepcopy(phase.producer)
                altered = []

                def read(endpoint):
                    row = original_api(endpoint)
                    if endpoint == 'pulls/7':
                        if label == 'missing':
                            del row['head']['repo']['id']
                        else:
                            row['head']['repo']['id'] = value
                        altered.append(endpoint)
                    return row

                with patch.object(cloud, 'github', side_effect=read):
                    with self.assertRaises(PublishError):
                        ci.scan(opts)
                self.assertTrue(altered)
                self.assertEqual(phase.producer, producer)
                ports.native.assert_not_called()
                ports.scanner.assert_not_called()
                ports.confirm.assert_not_called()
                self.assertEqual((outputs(root), ports.stdout.getvalue()), ({}, ''))

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_malformed_tagged_pr_metadata_refuses_before_scanning(self):
        for row in (None, {'head': None}, {'head': {'repo': None}}):
            with self.subTest(metadata=row), self.verified_pr_scan() as (root, _phase, opts, ports):
                original_api = cloud.github.side_effect
                altered = []

                def read(endpoint):
                    if endpoint == 'pulls/7':
                        altered.append(endpoint)
                        return row
                    return original_api(endpoint)

                with patch.object(cloud, 'github', side_effect=read):
                    with self.assertRaises(PublishError):
                        ci.scan(opts)
                self.assertTrue(altered)
                ports.native.assert_not_called()
                ports.scanner.assert_not_called()
                ports.confirm.assert_not_called()
                self.assertEqual((outputs(root), ports.stdout.getvalue()), ({}, ''))

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_resolved_pr_source_id_cannot_change_at_final_admission(self):
        with self.verified_pr_scan() as (root, phase, opts, ports):
            original_api = cloud.github.side_effect
            producer = copy.deepcopy(phase.producer)
            confirmed = [False]
            altered = []

            def confirm(*_args, **_kwargs):
                confirmed[0] = True
                return {'gate': 'OK'}

            def read(endpoint):
                row = original_api(endpoint)
                if confirmed[0] and endpoint == 'pulls/7':
                    row['head']['repo']['id'] = FORK_ID + 1
                    altered.append(endpoint)
                return row

            ports.confirm.side_effect = confirm
            with patch.object(cloud, 'github', side_effect=read):
                with self.assertRaises(PublishError):
                    ci.scan(opts)
            self.assertTrue(altered)
            self.assertEqual(phase.producer, producer)
            ports.scanner.assert_called_once()
            ports.confirm.assert_called_once()
            self.assertEqual((outputs(root), ports.stdout.getvalue()), ({}, ''))

    def phase_origin_drift_after_native_check(self, changed):
        with self.verified_pr_scan() as (root, phase, opts, ports):
            original_api = cloud.github.side_effect
            armed = [False]
            after_request = [False]
            altered = []

            def native(_revision):
                armed[0] = True
                if changed == 'dispatch':
                    event_path = root / 'event.json'
                    event = json.loads(event_path.read_text())
                    event['inputs']['producer_run'] = '43'
                    event_path.write_text(json.dumps(event))
                    altered.append(changed)
                return 5

            def read(endpoint):
                row = original_api(endpoint)
                if armed[0] and changed in ('repository', 'repository_id'):
                    if endpoint == 'actions/runs/42/artifacts?name=sonar-request&per_page=100':
                        after_request[0] = True
                    elif after_request[0] and endpoint == 'actions/runs/42':
                        row['head_repository'][('full_name' if changed == 'repository' else 'id')] = (
                            'different/opencode-sandbox' if changed == 'repository' else FORK_ID + 1)
                        altered.append(changed)
                elif armed[0] and changed == 'branch':
                    if endpoint in ('actions/runs/42', 'actions/runs/42/attempts/1'):
                        row['head_branch'] = 'fix/changed-at-same-sha'
                        altered.append(changed)
                    elif endpoint == 'actions/runs/42/artifacts?name=sonar-request&per_page=100':
                        row['artifacts'][0]['workflow_run']['head_branch'] = 'fix/changed-at-same-sha'
                return row

            ports.native.side_effect = native
            with patch.object(cloud, 'github', side_effect=read):
                with self.assertRaises(PublishError):
                    ci.scan(opts)
            self.assertTrue(armed[0])
            self.assertTrue(altered)
            ports.scanner.assert_not_called()
            ports.confirm.assert_not_called()
            self.assertEqual((outputs(root), ports.stdout.getvalue()), ({}, ''))

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_last_producer_reread_cannot_replace_only_the_source_repository(self):
        for field in ('repository', 'repository_id'):
            with self.subTest(field=field):
                self.phase_origin_drift_after_native_check(field)

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_consistent_refreshed_branch_change_cannot_replace_the_held_same_sha_origin(self):
        self.phase_origin_drift_after_native_check('branch')

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_refreshed_dispatch_input_cannot_replace_the_held_active_producer_id(self):
        self.phase_origin_drift_after_native_check('dispatch')

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_verified_baseline_task_or_date_cannot_change_before_the_first_scan_binding(self):
        for key, value in (('task', 'U' * 12), ('date', '2026-12-15T12:03:01+00:00')):
            with self.subTest(field=key), self.verified_pr_scan() as (root, _phase, opts, ports):
                record_path = opts.baseline / ci.BASELINE
                record = json.loads(record_path.read_text())
                record[key] = value
                ci.write_json(record_path, record)
                with self.assertRaises(PublishError):
                    ci.scan(opts)
                ports.scanner.assert_not_called()
                ports.confirm.assert_not_called()
                self.assertEqual((outputs(root), ports.stdout.getvalue()), ({}, ''))

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_held_artifact_expiry_and_age_refuse_at_the_last_reliance_read(self):
        # Accepted-state server metadata only: long original Q lifetimes and differing artifact
        # creation times for one old issuer do not assert physical GitHub provenance or qualification.
        cases = ((0, 'expiry', 'scanner'), (1, 'expiry', 'confirm'),
                 (0, 'age', 'accept'), (1, 'age', 'scanner'))
        for artifact_index, kind, boundary in cases:
            target = cloud.stamp('2026-12-15T12:40:00Z')

            def configure(_opts, phase):
                phase.origin.now = target - CE_BASE_datetime.timedelta(seconds=2)
                selected = phase.artifacts[artifact_index]
                if kind == 'expiry':
                    selected['expires_at'] = target.strftime('%Y-%m-%dT%H:%M:%SZ')
                    return
                lifetime = CE_BASE_datetime.timedelta(days=90 if artifact_index == 0 else 1)
                created = target - lifetime - CE_BASE_datetime.timedelta(seconds=1)
                selected['created_at'] = created.strftime('%Y-%m-%dT%H:%M:%SZ')
                selected['expires_at'] = (target + CE_BASE_datetime.timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%SZ')
                other = phase.artifacts[1 - artifact_index]
                other['created_at'] = (target - CE_BASE_datetime.timedelta(minutes=10)).strftime('%Y-%m-%dT%H:%M:%SZ')
                other['expires_at'] = (target + CE_BASE_datetime.timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%SZ')
                issued = created - CE_BASE_datetime.timedelta(minutes=4)
                for key in ('created_at', 'run_started_at'):
                    phase.origin.issuer[key] = issued.strftime('%Y-%m-%dT%H:%M:%SZ')
                phase.origin.issuer['updated_at'] = (issued + CE_BASE_datetime.timedelta(minutes=5)).strftime('%Y-%m-%dT%H:%M:%SZ')
                for key in ('created_at', 'run_started_at'):
                    phase.origin.producer[key] = (issued - CE_BASE_datetime.timedelta(hours=1)).strftime('%Y-%m-%dT%H:%M:%SZ')
                phase.origin.producer['updated_at'] = (issued - CE_BASE_datetime.timedelta(minutes=55)).strftime('%Y-%m-%dT%H:%M:%SZ')
                phase.origin.attempt = copy.deepcopy(phase.origin.producer)
                phase.original_request['created_at'] = (issued - CE_BASE_datetime.timedelta(minutes=58)).strftime('%Y-%m-%dT%H:%M:%SZ')

            with self.subTest(artifact=artifact_index, kind=kind, boundary=boundary), \
                    self.verified_pr_scan(configure) as (root, phase, opts, ports):
                original_api = cloud.github.side_effect
                armed, request_seen, producer_seen, crossed, confirmed = [False], [False], [False], [], [False]

                def read(endpoint):
                    row = original_api(endpoint)
                    if armed[0] and endpoint == 'actions/runs/42/artifacts?name=sonar-request&per_page=100':
                        request_seen[0] = True
                    elif armed[0] and request_seen[0] and endpoint == 'actions/runs/42':
                        producer_seen[0] = True
                    elif armed[0] and producer_seen[0] and endpoint == 'git/ref/heads/main':
                        phase.origin.now = target
                        crossed.append(endpoint)
                        armed[0] = False
                    return row

                def native(_revision):
                    armed[0] = boundary == 'scanner'
                    return 5

                def scanner(*_args):
                    armed[0] = boundary == 'confirm'
                    return ['OK', 'T' * 12]

                def confirm(*_args, **_kwargs):
                    confirmed[0] = True
                    return {'gate': 'OK'}

                def latest(**_kwargs):
                    if confirmed[0] and boundary == 'accept':
                        armed[0] = True
                    return 'A' * 12, MAIN, None

                ports.native.side_effect = native
                ports.scanner.side_effect = scanner
                ports.confirm.side_effect = confirm
                ports.latest.side_effect = latest
                with patch.object(cloud, 'github', side_effect=read):
                    with self.assertRaises(PublishError):
                        ci.scan(opts)
                self.assertEqual(crossed, ['git/ref/heads/main'])
                self.assertLess(phase.origin.now, cloud.stamp(phase.request['expires_at']))
                self.assertLess(phase.origin.now, cloud.stamp(phase.original_request['expires_at']))
                self.assertLess(phase.origin.now, cloud.stamp(ci.BOOTSTRAP_DEADLINE))
                if boundary == 'scanner':
                    ports.scanner.assert_not_called()
                    ports.confirm.assert_not_called()
                elif boundary == 'confirm':
                    ports.scanner.assert_called_once()
                    ports.confirm.assert_not_called()
                else:
                    ports.scanner.assert_called_once()
                    ports.confirm.assert_called_once()
                self.assertEqual((outputs(root), ports.stdout.getvalue()), ({}, ''))

    def baseline_bound_phase(self, *, actual=None, receipt_base=MAIN):
        with self.live_request_phase(pr=True) as (root, phase):
            opts, state = self.live_phase_files(root, phase, pr=True)
            state['baseline'] = None
            ci.write_json(opts.work / ci.STATE, state)
            record_path = opts.input / ci.RECEIPT
            record = json.loads(record_path.read_text())
            record['base'] = receipt_base
            ci.write_json(record_path, record)
            metrics = Mock()
            with patch.object(ci.subprocess, 'run', return_value=SimpleNamespace(
                    stdout=(self.CODE if actual is None else actual) + '\n')), \
                    patch.object(ci, 'tagged_baseline_scope'), \
                    patch.object(cloud, 'latest_main', return_value=('A' * 12, MAIN, None)), \
                    patch.object(cloud, 'verify_metrics', metrics):
                ci.baseline(opts)
            return json.loads((opts.work / ci.STATE).read_text()), metrics

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_tagged_baseline_authenticates_its_actual_trusted_checkout(self):
        state, _metrics = self.baseline_bound_phase()
        self.assertTrue(state['baseline'])
        with self.assertRaises(PublishError):
            self.baseline_bound_phase(actual=OLD)

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_tagged_baseline_refuses_receipt_base_drift(self):
        with self.assertRaises(PublishError):
            self.baseline_bound_phase(receipt_base=OLD)

    @contextmanager
    def bound_scan(self, *, actual=None, receipt_base=MAIN, baseline_run=1000):
        fixture = TrustedMeasurementTest()
        with self.verified_pr_inputs() as (root, _phase, opts):
            state_path = opts.work / ci.STATE
            state = json.loads(state_path.read_text())
            state['baseline_run'] = baseline_run
            ci.write_json(state_path, state)
            record_path = opts.input / ci.RECEIPT
            record = json.loads(record_path.read_text())
            record['base'] = receipt_base
            ci.write_json(record_path, record)
            os.environ['SONAR_TOKEN'] = SCANNER_TOKEN
            with patch.object(ci.subprocess, 'run', return_value=SimpleNamespace(
                    stdout=(self.CODE if actual is None else actual) + '\n')) as git, \
                    patch.object(ci, 'admitted'), patch.object(ci, 'scanner_properties', return_value=[]), \
                    patch.object(ci.sandbox, 'private_store', fixture.store), \
                    patch.object(ci.sandbox, 'scanner', return_value=['OK', 'T' * 12]) as scanner, \
                    patch.object(cloud, 'native_check_id', return_value=5), \
                    patch.object(cloud, 'confirm', return_value={'gate': 'OK'}) as confirm, \
                    patch('sys.stdout', new_callable=io.StringIO) as stdout:
                yield opts, root, git, scanner, confirm, stdout

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_tagged_scan_authenticates_its_actual_trusted_checkout(self):
        with self.bound_scan() as (opts, _root, git, scanner, confirm, _stdout):
            self.assertEqual(ci.scan(opts), 0)
            git.assert_called_once_with(
                ['/usr/bin/git', '-C', str(opts.trusted), 'rev-parse', '--verify', 'HEAD^{commit}'],
                capture_output=True, text=True, check=True, timeout=30)
            scanner.assert_called_once()
            confirm.assert_called_once()
        with self.bound_scan(actual=OLD) as (opts, root, _git, scanner, confirm, stdout):
            with self.assertRaises(PublishError):
                ci.scan(opts)
            scanner.assert_not_called()
            confirm.assert_not_called()
            self.assertEqual((outputs(root), stdout.getvalue()), ({}, ''))

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_tagged_scan_refuses_receipt_base_drift(self):
        with self.bound_scan(receipt_base=OLD) as (opts, root, _git, scanner, confirm, stdout):
            with self.assertRaises(PublishError):
                ci.scan(opts)
            scanner.assert_not_called()
            confirm.assert_not_called()
            self.assertEqual((outputs(root), stdout.getvalue()), ({}, ''))

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_tagged_scan_requires_the_baseline_issuer_as_well_as_analysis(self):
        with self.bound_scan(baseline_run=None) as (opts, root, _git, scanner, confirm, stdout):
            with self.assertRaises(PublishError):
                ci.scan(opts)
            scanner.assert_not_called()
            confirm.assert_not_called()
            self.assertEqual((outputs(root), stdout.getvalue()), ({}, ''))

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_valid_report_and_run_id_do_not_admit_a_receipt_from_another_source(self):
        with self.live_request_phase(pr=True) as (root, phase):
            opts, _state = self.live_phase_files(root, phase, pr=True)
            run = ci.workflow_run()
            self.assertEqual(ci.load_receipt(opts.input, run)['repository'], FORK)
            receipt_path = opts.input / ci.RECEIPT
            record = json.loads(receipt_path.read_text())
            report_digest = record['report_sha256']
            record['repository'] = 'different/opencode-sandbox'
            ci.write_json(receipt_path, record)
            self.assertEqual(record['run_id'], run['id'])
            self.assertEqual(sha256((opts.input / ci.REPORT).read_bytes()).hexdigest(), report_digest)
            for reader in (ci.receipt_metadata, ci.load_receipt):
                with self.subTest(reader=reader.__name__), self.assertRaisesRegex(
                        PublishError, 'receipt producer source differs'):
                    reader(opts.input, run)

    def test_equal_sha_different_pr_branch_refuses_the_producer_binding(self):
        other_ref = checkout.Revision(HEAD, MAIN, 7, 'fix/other', FORK)
        with self.assertRaises(PublishError):
            self.revision(producer_run(), resolved=other_ref)

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_tagged_prepare_refuses_main_drift_before_baseline_lookup(self):
        with self.live_request_phase(pr=True) as (root, phase):
            opts, _state = self.live_phase_files(root, phase, pr=True)
            (opts.work / ci.STATE).unlink()
            opts.work.rmdir()
            bind = ci.bind_main

            def bind_then_move(trusted):
                bound = bind(trusted)
                phase.origin.main['object']['sha'] = NEWER
                return bound

            with patch.object(ci, 'bind_main', side_effect=bind_then_move), \
                    patch.object(checkout, 'checkout', return_value=(root, {}, OLD)) as fetched, \
                    patch.object(ci, 'prepared_identity', return_value={'trusted': self.CODE}), \
                    patch.object(ci, 'current_policy', return_value={'gate': 1}), \
                    patch.object(ci, 'find_baseline', return_value=1000) as found:
                with self.assertRaises(PublishError):
                    ci.prepare(opts)
            found.assert_not_called()
            self.assertFalse(any(call.args[1].base != MAIN for call in fetched.call_args_list))
            self.assertFalse((opts.work / ci.STATE).exists())
            self.assertEqual(outputs(root), {})

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_ordinary_prepare_keeps_descendant_main_late_binding(self):
        with patch.object(ci, 'tagged_mode', return_value=False):
            state, out, _tip, _resolved, fetched, found = LateBindingTest().prepare()
        self.assertEqual(fetched.call_args.args[1].base, NEWER)
        found.assert_called_once_with(NEWER)
        self.assertEqual((state['base'], out['main']), (NEWER, NEWER))

    def scan_crossing_deadline(self, crossing):
        """Keep Q genuinely live while the last latest-main response crosses the bootstrap deadline."""
        fixture = TrustedMeasurementTest()
        with self.live_request_phase() as (root, phase):
            for row in (phase.origin.current, phase.origin.issuer, phase.origin.producer,
                        phase.origin.attempt, phase.origin.request):
                for key, value in row.items():
                    if type(value) is str and value.startswith('2026-12-15T'):
                        row[key] = '2026-12-16T' + value[11:]
            phase.origin.request['expires_at'] = '2026-12-17T11:02:00Z'
            phase.origin.now = cloud.stamp('2026-12-16T23:59:59Z')
            opts, _state = self.live_phase_files(root, phase)
            reads = []

            def latest(**_kwargs):
                reads.append(None)
                if len(reads) == crossing:
                    phase.origin.now = cloud.stamp(ci.BOOTSTRAP_DEADLINE)
                return 'A' * 12, MAIN, None

            os.environ['SONAR_TOKEN'] = SCANNER_TOKEN
            with patch.object(ci, 'current_policy', return_value={'gate': 1}), \
                    patch.object(ci, 'scanner_properties', return_value=[]), \
                    patch.object(ci.sandbox, 'private_store', fixture.store), \
                    patch.object(ci.sandbox, 'scanner', return_value=['OK', 'T' * 12]) as scanner, \
                    patch.object(cloud, 'latest_main', side_effect=latest), \
                    patch.object(cloud, 'confirm', return_value={
                        'gate': 'OK', 'task': 'T' * 12, 'analysis': 'A' * 12, 'date': 'now',
                        'measures': {'oc_controller.py': CORE_COUNTS}}) as confirm, \
                    patch('sys.stdout', new_callable=io.StringIO) as stdout:
                with self.assertRaisesRegex(PublishError, 'expired'):
                    ci.scan(opts)
            self.assertEqual(len(reads), crossing)
            self.assertEqual(scanner.call_count, crossing - 1)
            self.assertEqual(confirm.call_count, crossing - 1)
            self.assertEqual(outputs(root), {})
            self.assertFalse((opts.output / ci.BASELINE).exists())
            self.assertEqual(stdout.getvalue(), '')

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_deadline_crossed_by_prescan_read_never_enters_scanner(self):
        self.scan_crossing_deadline(1)

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_deadline_crossed_by_postscan_read_never_writes_success(self):
        self.scan_crossing_deadline(2)

    def test_tagged_baseline_discovery_never_enters_the_normal_poll(self):
        with patch.dict(os.environ, {'GITHUB_SHA': self.CODE}), \
                patch.object(ci, 'tagged_mode', return_value=True), \
                patch.object(ci, 'tagged_baseline_runs', return_value=[3, 8]) as find, \
                patch.object(ci.time, 'sleep', side_effect=AssertionError('normal poll')):
            self.assertEqual(ci.find_baseline(MAIN), 8)
            find.assert_called_once_with(MAIN, self.CODE)
        with patch.dict(os.environ, {'GITHUB_SHA': self.CODE}), \
                patch.object(ci, 'tagged_mode', return_value=True), \
                patch.object(ci, 'tagged_baseline_runs', return_value=[]), \
                patch.object(ci.time, 'sleep', side_effect=AssertionError('normal poll')), \
                self.assertRaisesRegex(PublishError, 'same-issuer evidence'):
            ci.find_baseline(MAIN)

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_tagged_baseline_phase_keeps_existing_metrics_and_currentness_checks(self):
        with self.live_request_phase(pr=True) as (root, phase):
            opts, state = self.live_phase_files(root, phase, pr=True)
            state['baseline'] = None
            ci.write_json(opts.work / ci.STATE, state)
            with patch.object(ci, 'tagged_baseline_evidence', wraps=ci.tagged_baseline_evidence) as evidence, \
                    patch.object(ci, 'tagged_baseline_scope') as scope, \
                    patch.object(cloud, 'latest_main', return_value=('A' * 12, MAIN, None)), \
                    patch.object(cloud, 'verify_metrics') as metrics:
                ci.baseline(opts)
            self.assertTrue(json.loads((opts.work / ci.STATE).read_text())['baseline'])
            self.assertEqual(metrics.call_count, 1)
            self.assertEqual(evidence.call_count, 2)
            self.assertEqual(scope.call_count, 1)

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_scan_rechecks_the_original_baseline_binding_and_record(self):
        with self.verified_pr_inputs() as (root, _phase, opts):
            state = json.loads((opts.work / ci.STATE).read_text())
            record_path = opts.baseline / ci.BASELINE
            record = json.loads(record_path.read_text())
            with patch.object(ci, 'tagged_baseline_evidence', wraps=ci.tagged_baseline_evidence) as evidence:
                original = ci.tagged_scan_baseline(opts, state)
                ci.require_tagged_baseline(opts, state, original)
                with self.assertRaisesRegex(PublishError, 'binding changed'):
                    ci.require_tagged_baseline(opts, state, ('replacement',))
                for key, value in (('analysis', 'Z' * 12), ('main', OLD), ('identity', {}), ('policy', {})):
                    with self.subTest(key=key):
                        ci.write_json(record_path, dict(record, **{key: value}))
                        with self.assertRaises(PublishError):
                            ci.tagged_scan_baseline(opts, state)
                for key, value in (('task', 'U' * 12), ('date', '2026-12-15T12:03:01+00:00')):
                    with self.subTest(key=key):
                        ci.write_json(record_path, dict(record, **{key: value}))
                        with self.assertRaises(PublishError):
                            ci.require_tagged_baseline(opts, state, original)
                evidence.assert_called()
                self.assertIsNone(ci.tagged_scan_baseline(opts, dict(state, baseline_run=None)))

    @patch.object(coverage, 'GENERIC_COHORTS', ())
    def test_tagged_main_red_gate_does_not_write_a_baseline(self):
        fixture = TrustedMeasurementTest()
        for gate in ('ERROR', 'OK'):
            with self.subTest(gate=gate), self.live_request_phase() as (root, phase):
                opts, _state = self.live_phase_files(root, phase)
                os.environ['SONAR_TOKEN'] = SCANNER_TOKEN
                outcome = {'gate': gate, 'task': 'T' * 12, 'analysis': 'A' * 12, 'date': 'now',
                           'measures': {'oc_controller.py': CORE_COUNTS}}
                with patch.object(ci, 'current_policy', return_value={'gate': 1}), \
                        patch.object(ci, 'scanner_properties', return_value=[]), \
                        patch.object(ci.sandbox, 'private_store', fixture.store), \
                        patch.object(ci.sandbox, 'scanner', return_value=[gate, 'T' * 12]), \
                        patch.object(cloud, 'latest_main', return_value=('A' * 12, MAIN, None)), \
                        patch.object(cloud, 'confirm', return_value=outcome), \
                        patch('sys.stdout', new_callable=io.StringIO):
                    if gate == 'ERROR':
                        with self.assertRaisesRegex(PublishError, 'quality gate did not pass'):
                            ci.scan(opts)
                        self.assertEqual(outputs(root), {})
                        self.assertFalse((opts.output / ci.BASELINE).exists())
                    else:
                        self.assertEqual(ci.scan(opts), 0)
                        kept = json.loads((opts.output / ci.BASELINE).read_text())
                        self.assertEqual((outputs(root), kept['main']), ({'baseline': 'written'}, MAIN))

    def test_tagged_skip_never_emits_a_retry_or_success(self):
        with actions_env() as root, patch.object(ci, 'tagged_mode', return_value=True), \
                patch.object(ci, 'prepare', side_effect=ci.Skip('moved', retry=True)):
            with self.assertRaisesRegex(PublishError, 'cannot skip'):
                ci.main(['prepare', '--input', 'in', '--work', 'w'])
            self.assertEqual(outputs(root), {})



CE_BASE_CODE = 'f' * 40
CE_BASE_MAIN = 'a' * 40
CE_BASE_OTHER = 'b' * 40
CE_BASE_ISSUER = 31
CE_BASE_CURRENT = 40
CE_BASE_PRODUCER = 11
CE_BASE_B_CREATED = '2026-12-15T00:10:00Z'
CE_BASE_C_CREATED = '2026-12-15T01:00:00Z'
CE_BASE_NOW = '2026-12-15T02:00:00Z'


class CE_BASE_Fixture:
    def __init__(self, root):
        self.root, self.main = root, CE_BASE_MAIN
        self.context_calls, self.producer_calls, self.api_calls = [], [], []
        self.current_producer = {
            'id': CE_BASE_PRODUCER, 'event': 'push', 'head_sha': CE_BASE_MAIN,
            'head_branch': 'main', 'repository': {'id': CE_BASE_ci.BOOTSTRAP_REPOSITORY,
                                                  'full_name': CE_BASE_checkout.REPOSITORY,
                                                  'owner': {'id': CE_BASE_ci.BOOTSTRAP_OWNER}},
        }
        self.binding = (CE_BASE_PRODUCER, 2, '2026-12-15T00:00:00Z', '2026-12-15T00:05:00Z',
                101, '2026-12-15T00:02:00Z', '2026-12-16T00:02:00Z', 'sha256:' + '3' * 64,
                CE_BASE_MAIN, CE_BASE_ISSUER, CE_BASE_B_CREATED)
        self.rows = [{'id': CE_BASE_ISSUER, 'status': 'completed', 'conclusion': 'success'}]
        self.artifacts = {CE_BASE_ISSUER: self.artifact_pair(CE_BASE_ISSUER)}
        self.opts = CE_BASE_Namespace(baseline=root / 'baseline', work=root / 'work')
        self.directory = root / 'baseline-validated'
        self.directory.mkdir()
        self.policy = {'synthetic_gate': 'fixed'}
        self.identity = {'trusted': CE_BASE_CODE, 'synthetic_harness': 'same'}
        self.counts = {'synthetic.py': {'covered_lines': 1, 'uncovered_lines': 0}}
        self.receipt = {
            'schema': 1, 'run_id': CE_BASE_PRODUCER, 'event': 'push', 'head': CE_BASE_MAIN,
            'base': CE_BASE_MAIN, 'pr': None, 'branch': 'main', 'repository': CE_BASE_checkout.REPOSITORY,
            'merge_base': CE_BASE_MAIN, 'counts': self.counts, 'required': ['synthetic.py'], 'new_coverable': None,
        }
        python = b'opaque synthetic Python report'
        self.receipt['report_sha256'] = CE_BASE_ci.sha256(python).hexdigest()
        (self.directory / CE_BASE_ci.REPORT).write_bytes(python)
        self.receipt['generic_report_sha256'] = None
        if CE_BASE_ci.coverage.GENERIC_COHORTS:
            generic = b'opaque synthetic generic report'
            self.receipt['generic_report_sha256'] = CE_BASE_ci.sha256(generic).hexdigest()
            (self.directory / CE_BASE_ci.coverage.GENERIC_REPORT).write_bytes(generic)
            self.receipt['coverage_inputs'] = {
                'assets': CE_BASE_ci.coverage.generic_asset_digests(),
                'settings': CE_BASE_ci.sha256(CE_BASE_ci.SETTINGS.read_bytes()).hexdigest(),
            }
        self.save_receipt()
        self.state = {'base': CE_BASE_MAIN, 'baseline_run': CE_BASE_ISSUER,
                      'identity': self.identity, 'policy': self.policy}
        self.record = {'main': CE_BASE_MAIN, 'identity': self.identity, 'policy': self.policy,
                       'measures': self.counts}

    def save_receipt(self):
        (self.directory / CE_BASE_ci.RECEIPT).write_bytes(CE_BASE_ci.json_bytes(self.receipt))

    @staticmethod
    def artifact_pair(issuer):
        def row(name, number, days, digit):
            created = CE_BASE_datetime.datetime(2026, 12, 15, 0, 20, tzinfo=CE_BASE_datetime.timezone.utc)
            return {'id': number, 'name': name, 'expired': False, 'digest': 'sha256:' + digit * 64,
                    'created_at': created.strftime('%Y-%m-%dT%H:%M:%SZ'),
                    'expires_at': (created + CE_BASE_datetime.timedelta(days=days)).strftime('%Y-%m-%dT%H:%M:%SZ'),
                    'workflow_run': {'id': issuer, 'head_sha': CE_BASE_CODE,
                                     'repository_id': CE_BASE_ci.BOOTSTRAP_REPOSITORY,
                                     'head_branch': CE_BASE_ci.BOOTSTRAP_TAG}}
        return [row('sonar-baseline-' + CE_BASE_MAIN, issuer * 10 + 1, 90, '1'),
                row('sonar-validated', issuer * 10 + 2, 1, '2')]

    def context(self, code, issuer_id=None):
        self.context_calls.append((code, issuer_id))
        if code != CE_BASE_CODE:
            CE_BASE_ci.fail('Synthetic code mismatch')
        issuer = CE_BASE_CURRENT if issuer_id is None else issuer_id
        created = CE_BASE_C_CREATED if issuer_id is None else CE_BASE_B_CREATED
        return code, self.main, issuer, created

    def producer(self, context, producer_id, expected=None, *, origin=None):
        self.producer_calls.append((context, producer_id, expected))
        if producer_id != CE_BASE_PRODUCER or context[2:] != (CE_BASE_ISSUER, CE_BASE_B_CREATED):
            CE_BASE_ci.fail('Synthetic producer used current C instead of original B')
        if CE_BASE_cloud.stamp(self.binding[5]) >= CE_BASE_cloud.stamp(context[3]):
            CE_BASE_ci.fail('Synthetic replacement Q postdates ORIGINAL B')
        if expected is not None and expected != self.binding:
            CE_BASE_ci.fail('Synthetic original tuple changed')
        if origin is not None:
            source = self.current_producer.get('head_repository', self.current_producer['repository'])
            current = (self.current_producer['event'], self.current_producer['head_sha'],
                       self.current_producer['head_branch'], source['id'], source['full_name'])
            if origin != current:
                CE_BASE_ci.fail('Synthetic original producer origin changed')
        return self.current_producer.copy(), self.binding

    def github(self, endpoint):
        self.api_calls.append(endpoint)
        if endpoint.startswith('actions/workflows/'):
            return {'total_count': len(self.rows), 'workflow_runs': self.rows}
        issuer = int(endpoint.split('/')[2])
        rows = self.artifacts.get(issuer, [])
        return {'total_count': len(rows), 'artifacts': rows}


class CETaggedBaselineTest(CE_BASE_unittest.TestCase):
    def setUp(self):
        self.temporary = CE_BASE_tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.fixture = CE_BASE_Fixture(CE_BASE_Path(self.temporary.name))
        for target, name, value in (
                (CE_BASE_ci, 'tagged_context', self.fixture.context),
                (CE_BASE_ci, 'tagged_producer', self.fixture.producer),
                (CE_BASE_ci, '_tag_consumer', lambda row, code, successful=False: row),
                (CE_BASE_cloud, 'github', self.fixture.github),
                (CE_BASE_cloud, 'now', lambda: CE_BASE_cloud.stamp(CE_BASE_NOW))):
            patcher = CE_BASE_patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def evidence(self):
        return CE_BASE_ci.tagged_baseline_evidence(self.fixture.opts, self.fixture.state, self.fixture.record)

    def test_discovery_is_finite_and_returns_newest_candidates_without_polling(self):
        older = CE_BASE_ISSUER - 1
        self.fixture.rows = [{'id': older, 'status': 'completed', 'conclusion': 'success'},
                             self.fixture.rows[0], {'id': 99, 'status': 'in_progress', 'conclusion': None}]
        self.fixture.artifacts[older] = self.fixture.artifact_pair(older)
        with CE_BASE_patch.object(CE_BASE_ci.time, 'sleep', side_effect=AssertionError('polling')):
            found = CE_BASE_ci.tagged_baseline_runs(CE_BASE_MAIN, CE_BASE_CODE)
        self.assertEqual(found, [older, CE_BASE_ISSUER])
        self.assertEqual(max(found), CE_BASE_ISSUER)
        self.assertIn('&head_sha=' + CE_BASE_CODE, self.fixture.api_calls[0])
        self.assertNotIn('&head_sha=' + CE_BASE_MAIN, self.fixture.api_calls[0])

    def test_old_issuers_missing_or_expired_validated_data_do_not_block_new_checkpoint(self):
        older = CE_BASE_ISSUER - 1
        self.fixture.rows.insert(0, {'id': older, 'status': 'completed', 'conclusion': 'success'})
        self.fixture.artifacts[older] = self.fixture.artifact_pair(older)[:1]
        self.assertEqual(CE_BASE_ci.tagged_baseline_runs(CE_BASE_MAIN, CE_BASE_CODE), [CE_BASE_ISSUER])
        self.fixture.artifacts[older] = self.fixture.artifact_pair(older)
        self.fixture.artifacts[older][1]['expired'] = True
        self.assertEqual(CE_BASE_ci.tagged_baseline_runs(CE_BASE_MAIN, CE_BASE_CODE), [CE_BASE_ISSUER])

    def test_truncated_duplicate_and_wrong_type_inventories_refuse(self):
        for reply in ({'total_count': True, 'workflow_runs': []}, {'total_count': 101, 'workflow_runs': []},
                      {'total_count': 2, 'workflow_runs': self.fixture.rows},
                      {'total_count': 1, 'workflow_runs': [None]},
                      {'total_count': 2, 'workflow_runs': self.fixture.rows * 2}):
            with self.subTest(reply=reply), CE_BASE_patch.object(CE_BASE_cloud, 'github', return_value=reply):
                with self.assertRaises(CE_BASE_ci.PublishError):
                    CE_BASE_ci.tagged_baseline_runs(CE_BASE_MAIN, CE_BASE_CODE)

    def test_artifact_duplicate_wrong_issuer_digest_and_missing_facts_refuse(self):
        for mutate in (
            lambda rows: rows.append(CE_BASE_copy.deepcopy(rows[0])),
            lambda rows: rows[0]['workflow_run'].update(id=CE_BASE_CURRENT),
            lambda rows: rows[0]['workflow_run'].update(head_sha=CE_BASE_MAIN),
            lambda rows: rows[0]['workflow_run'].update(repository_id=True),
            lambda rows: rows[0]['workflow_run'].update(head_branch='main'),
            lambda rows: rows[0].update(digest='sha256:' + 'A' * 64),
            lambda rows: rows[0].update(expired=None),
            lambda rows: rows[0].update(created_at='2026-12-15T00:00:00Z'),
        ):
            rows = self.fixture.artifact_pair(CE_BASE_ISSUER)
            mutate(rows)
            self.fixture.artifacts[CE_BASE_ISSUER] = rows
            with self.subTest(mutation=mutate), self.assertRaises(CE_BASE_ci.PublishError):
                self.evidence()

    def test_same_issuer_real_receipt_loader_binds_push_reports_counts_and_harness(self):
        receipt, binding = self.evidence()
        self.assertEqual(receipt, self.fixture.receipt)
        self.assertEqual(binding[0], self.fixture.binding)
        self.assertEqual(binding[1][0], CE_BASE_ISSUER * 10 + 1)
        self.assertEqual(binding[2][0], CE_BASE_ISSUER * 10 + 2)
        self.assertEqual(binding[3], CE_BASE_ci.sha256(CE_BASE_ci.json_bytes(receipt)).hexdigest())
        self.assertTrue(all(call[0][2:] == (CE_BASE_ISSUER, CE_BASE_B_CREATED) for call in self.fixture.producer_calls))
        self.fixture.opts.baseline = None
        self.assertEqual(self.evidence()[1], binding)

    def test_real_report_hash_and_closed_receipt_directory_refuse_drift(self):
        (self.fixture.directory / CE_BASE_ci.REPORT).write_bytes(b'changed report')
        with self.assertRaises(CE_BASE_ci.PublishError):
            self.evidence()
        (self.fixture.directory / 'unexpected').write_bytes(b'extra')
        with self.assertRaises(CE_BASE_ci.PublishError):
            self.evidence()

    def test_push_identity_counts_policy_and_code_subject_separation_refuse(self):
        original = CE_BASE_copy.deepcopy(self.fixture.receipt)
        for field, value in (('head', CE_BASE_CODE), ('base', CE_BASE_CODE), ('pr', 7),
                             ('event', 'pull_request'), ('branch', 'other'), ('repository', 'fork/other'),
                             ('merge_base', CE_BASE_OTHER), ('new_coverable', 0), ('required', [])):
            self.fixture.receipt = CE_BASE_copy.deepcopy(original)
            self.fixture.receipt[field] = value
            self.fixture.save_receipt()
            with self.subTest(field=field), self.assertRaises(CE_BASE_ci.PublishError):
                self.evidence()
        self.fixture.receipt = original
        self.fixture.save_receipt()
        for field, value in (('identity', {'trusted': CE_BASE_MAIN}), ('policy', {'other': True}),
                             ('measures', {'synthetic.py': {'covered_lines': True, 'uncovered_lines': 0}}),
                             ('measures', [])):
            record = dict(self.fixture.record, **{field: value})
            with self.subTest(field=field), self.assertRaises(CE_BASE_ci.PublishError):
                CE_BASE_ci.tagged_baseline_evidence(self.fixture.opts, self.fixture.state, record)

    def test_original_B_not_later_C_governs_identical_request_refresh(self):
        # Q2 is before later C but after ORIGINAL B; unchanged JSON/counts cannot renew B.
        self.fixture.binding = (*self.fixture.binding[:4], 102, '2026-12-15T00:30:00Z',
                *self.fixture.binding[6:])
        with self.assertRaisesRegex(CE_BASE_ci.PublishError, 'ORIGINAL B'):
            self.evidence()

    def test_live_artifact_or_producer_drift_during_evidence_refuses(self):
        original = CE_BASE_ci.load_receipt
        def load_then_change(*args, **kwargs):
            result = original(*args, **kwargs)
            self.fixture.artifacts[CE_BASE_ISSUER][1]['digest'] = 'sha256:' + '9' * 64
            return result
        with CE_BASE_patch.object(CE_BASE_ci, 'load_receipt', side_effect=load_then_change):
            with self.assertRaisesRegex(CE_BASE_ci.PublishError, 'evidence changed'):
                self.evidence()

    def test_main_roster_uses_one_actual_M_checkout_not_PR_or_code_tree(self):
        tree = self.fixture.root / 'actual-main'
        self.fixture.opts.work = self.fixture.root / 'pr-work'
        with CE_BASE_patch.object(CE_BASE_ci, 'scratch', return_value=self.fixture.root / 'main-scratch') as scratch, \
                CE_BASE_patch.object(CE_BASE_checkout, 'checkout', return_value=(tree, {}, CE_BASE_MAIN)) as checkout, \
                CE_BASE_patch.object(CE_BASE_ci, 'baseline_measures') as measures:
            CE_BASE_ci.tagged_baseline_scope(self.fixture.state, self.fixture.record)
        scratch.assert_called_once_with('sonar-baseline-source')
        checkout.assert_called_once_with(self.fixture.root / 'main-scratch',
                CE_BASE_checkout.Revision(CE_BASE_MAIN, CE_BASE_MAIN), base_moved_ok=False)
        measures.assert_called_once_with(tree, True, self.fixture.counts)

    def test_wrong_main_and_roster_mergebase_refuse(self):
        self.fixture.main = CE_BASE_OTHER
        with self.assertRaises(CE_BASE_ci.PublishError):
            CE_BASE_ci.tagged_baseline_runs(CE_BASE_MAIN, CE_BASE_CODE)
        self.fixture.main = CE_BASE_MAIN
        with CE_BASE_patch.object(CE_BASE_ci, 'scratch', return_value=self.fixture.root / 'main-scratch'), \
                CE_BASE_patch.object(CE_BASE_checkout, 'checkout', return_value=(self.fixture.root, {}, CE_BASE_OTHER)):
            with self.assertRaises(CE_BASE_ci.PublishError):
                CE_BASE_ci.tagged_baseline_scope(self.fixture.state, self.fixture.record)


    def test_artifact_pair_without_named_main_baseline_is_ineligible(self):
        self.fixture.artifacts[CE_BASE_ISSUER] = self.fixture.artifact_pair(CE_BASE_ISSUER)[1:]
        context = self.fixture.context(CE_BASE_CODE, CE_BASE_ISSUER)
        self.assertIsNone(CE_BASE_ci._tagged_baseline_artifacts(context, CE_BASE_MAIN))
        self.assertEqual(self.fixture.api_calls,
                [f'actions/runs/{CE_BASE_ISSUER}/artifacts?per_page=100&page=1'])

    def test_duplicate_named_main_baselines_with_distinct_ids_refuse(self):
        rows = self.fixture.artifact_pair(CE_BASE_ISSUER)
        duplicate = CE_BASE_copy.deepcopy(rows[0])
        duplicate['id'] += 1000
        rows.append(duplicate)
        self.fixture.artifacts[CE_BASE_ISSUER] = rows
        self.assertEqual(len({row['id'] for row in rows}), 3)
        context = self.fixture.context(CE_BASE_CODE, CE_BASE_ISSUER)
        with self.assertRaisesRegex(CE_BASE_ci.PublishError, 'artifacts are not unique'):
            CE_BASE_ci._tagged_baseline_artifacts(context, CE_BASE_MAIN)

    def test_direct_evidence_missing_artifact_refuses_before_receipt_access(self):
        for missing in (0, 1):
            rows = self.fixture.artifact_pair(CE_BASE_ISSUER)
            del rows[missing]
            self.fixture.artifacts[CE_BASE_ISSUER] = rows
            with self.subTest(missing=missing), CE_BASE_patch.object(
                    CE_BASE_ci, 'read_json', side_effect=AssertionError('receipt must not be opened')) as read:
                with self.assertRaisesRegex(CE_BASE_ci.PublishError, 'no live artifact pair'):
                    self.evidence()
                read.assert_not_called()
            self.assertEqual(self.fixture.producer_calls, [])

    def test_direct_evidence_expired_artifact_refuses_before_receipt_access(self):
        for expired in (0, 1):
            rows = self.fixture.artifact_pair(CE_BASE_ISSUER)
            rows[expired]['expired'] = True
            self.fixture.artifacts[CE_BASE_ISSUER] = rows
            with self.subTest(expired=expired), CE_BASE_patch.object(
                    CE_BASE_ci, 'read_json', side_effect=AssertionError('receipt must not be opened')) as read:
                with self.assertRaisesRegex(CE_BASE_ci.PublishError, 'no live artifact pair'):
                    self.evidence()
                read.assert_not_called()
            self.assertEqual(self.fixture.producer_calls, [])


    def test_scan_phase_uses_fixed_sibling_evidence_without_a_baseline_argument(self):
        self.fixture.opts.baseline = None
        self.assertEqual(self.evidence()[0], self.fixture.receipt)


class TaggedWorkflowContractTest(unittest.TestCase):
    def test_retained_validator_and_exact_normal_shape_accept_the_future_template(self):
        gate = runpy.run_path(str(REPO / 'tools/dashboard/gate.py'), run_name='inert_workflow_contract')
        candidate = REPO / 'tools/dashboard/sonar-analysis.yml.template.next'
        if not candidate.exists():
            candidate = REPO / 'tools/dashboard/sonar-analysis.yml.template'
        text = candidate.read_text()
        current = (REPO / '.github/workflows/sonar-analysis.yml').read_text()
        self.assertEqual(text.split('jobs:\n', 1)[0], current.split('jobs:\n', 1)[0])
        self.assertEqual(text.split('  retry:\n', 1)[1], current.split('  retry:\n', 1)[1])
        doc = gate['parse_yaml'](text)
        self.assertEqual(gate['sonar_analysis_problems'](doc), [])
        self.assertEqual(set(doc['jobs']), {'validate', 'scan', 'retry'})
        scan = doc['jobs']['scan']
        self.assertEqual((scan['environment'], scan['timeout-minutes']), ('sonar-analysis', 25))
        evidence = [step for step in scan['steps']
                    if step.get('with', {}).get('path') == '${{ runner.temp }}/baseline-validated']
        self.assertEqual(len(evidence), 1)
        self.assertEqual(evidence[0]['with']['run-id'], '${{ steps.prepare.outputs.baseline-run }}')
        self.assertIn('refs/tags/' + ci.BOOTSTRAP_TAG, evidence[0]['if'])
        uploads = [step for step in scan['steps'] if step.get('uses', '').startswith('actions/upload-artifact@')]
        self.assertEqual(len(uploads), 2)
        self.assertEqual(uploads[0]['with']['name'], 'sonar-baseline-${{ github.sha }}')
        self.assertEqual(uploads[0]['if'],
                         "${{ github.event.workflow_run.event == 'push' && steps.scan.outputs.baseline == 'written' }}")
        self.assertEqual(uploads[1]['with']['name'], 'sonar-baseline-${{ steps.prepare.outputs.main }}')
        self.assertIn('refs/tags/' + ci.BOOTSTRAP_TAG, uploads[1]['if'])


class MeasureTimeoutNoticeTest(unittest.TestCase):
    """Only validate prints one bounded line, for the primary error's exact record."""
    CANARY = 'notice-canary-2c41'

    @staticmethod
    def expired(label, expiry='drain'):
        error = ci.PublishError('Command timed out')
        error.timeout_record = sonar_exec._Timing(label, 10.0, 55.0, None).record(
            expiry, 55.25, 0 if expiry == 'wait' else 1, None)
        return error

    def run_main(self, phase, failure, stdout=None):
        stdout = StringIO() if stdout is None else stdout
        environment = {key: value for key, value in os.environ.items() if key != 'SONAR_TOKEN'}
        with patch.object(ci, 'arguments', return_value=SimpleNamespace(phase=phase)), \
             patch.object(ci, phase, side_effect=failure), patch.dict(os.environ, environment, clear=True), \
             patch.object(cloud, 'GITHUB_TOKEN', None), redirect_stdout(stdout):
            with self.assertRaises(BaseException) as raised:
                ci.main([])
        return raised.exception, stdout

    def test_validate_prints_one_line_for_an_expired_command(self):
        failure = self.expired('run_py_own')
        error, printed = self.run_main('validate', failure)
        self.assertIs(error, failure)
        self.assertEqual(printed.getvalue(),
                         '::notice::measure-timeout v1 label=run_py_own expiry=drain budget_ms=45000 '
                         'elapsed_ms=45250 spawn_ms=0 payload_ms=0 origin_budget_ms=none '
                         'origin_elapsed_ms=none open=1 child=unknown\n')

    def test_other_phases_and_other_failures_stay_quiet(self):
        for phase in ('prepare', 'baseline', 'scan'):
            with self.subTest(phase=phase):
                failure = self.expired('github_api', 'wait')
                error, printed = self.run_main(phase, failure)
                self.assertIs(error, failure)
                self.assertEqual(printed.getvalue(), '')
        hostile = ci.PublishError('Command timed out')
        hostile.timeout_record = sonar_exec.TimeoutRecord(self.CANARY, 'drain', 1, 1, 0, 0, None, None, 0, 'unknown')
        lookalike = ci.PublishError(self.CANARY)
        lookalike.timeout_record = SimpleNamespace(**{name: 0 for name in sonar_exec.NOTICE_FIELDS})
        for failure in (ci.PublishError(self.CANARY), hostile, lookalike, KeyboardInterrupt()):
            with self.subTest(failure=type(failure).__name__):
                error, printed = self.run_main('validate', failure)
                self.assertIs(error, failure)
                self.assertEqual(printed.getvalue(), '')

    def test_a_broken_output_never_masks_the_primary_error(self):
        class Broken(StringIO):
            def write(self, text):
                raise BrokenPipeError('closed')
        failure = self.expired('pull_go')
        error, _ = self.run_main('validate', failure, Broken())
        self.assertIs(error, failure)

    def removal_store(self, status, removal):
        store = Mock(spec=ci.sandbox.Store)
        store.invoke.return_value = (status, b'', b'')
        store.require.side_effect = removal
        store.remove_container.side_effect = lambda: ci.sandbox.Store.remove_container(store)
        return store

    def measured(self, store):
        return lambda _opts: ci.sandbox.Store.run(store, 'image', [], ['-ec', 'unused'], limit=8, timeout=1)

    def test_validate_reports_the_first_failure_through_container_removal(self):
        store = self.removal_store(7, [self.expired('container_remove')])
        error, printed = self.run_main('validate', self.measured(store))
        self.assertEqual(str(error), 'Private container run failed (exit 7)')
        self.assertEqual(printed.getvalue(), '')
        store = self.removal_store(0, [b'', self.expired('container_remove', 'wait')])
        error, printed = self.run_main('validate', self.measured(store))
        self.assertEqual(str(error), 'Command timed out')
        self.assertIn(' label=container_remove expiry=wait ', printed.getvalue())
        self.assertEqual(printed.getvalue().count('\n'), 1)
        store = self.removal_store(0, [self.expired('container_remove')])
        store.invoke.side_effect = self.expired('run_py_root')
        error, printed = self.run_main('validate', self.measured(store))
        self.assertIn(' label=run_py_root ', printed.getvalue())
        self.assertEqual(error.__notes__, ['Private container removal failed (PublishError)'])


if __name__ == '__main__':
    unittest.main()
