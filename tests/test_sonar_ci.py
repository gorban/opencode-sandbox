"""K1-A Sonar consumer: untrusted-artifact, binding, baseline and token boundaries, all stubbed."""

from contextlib import contextmanager
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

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


class BindingTest(unittest.TestCase):
    def bind(self, tip, workflow_sha, trusted_head):
        completed = SimpleNamespace(stdout=trusted_head + '\n')
        with actions_env(sha=workflow_sha), \
                patch.object(cloud, 'github', return_value={'object': {'sha': tip}}), \
                patch.object(ci.subprocess, 'run', return_value=completed):
            return ci.bind_main(Path('trusted'))

    def test_trusted_code_is_the_bound_main(self):
        self.assertEqual(self.bind(MAIN, MAIN, MAIN), MAIN)

    def test_main_moving_before_binding_stops_without_publishing(self):
        for workflow_sha, trusted_head in ((OLD, OLD), (MAIN, OLD), (OLD, MAIN)):
            with self.subTest(workflow=workflow_sha, trusted=trusted_head), self.assertRaises(ci.Skip):
                self.bind(MAIN, workflow_sha, trusted_head)

    def test_push_runs_publish_only_the_tip(self):
        with patch.object(checkout, 'resolve', return_value=MAIN_REVISION) as resolve:
            push = producer_run(event='push', head_sha=MAIN, head_branch='main')
            self.assertEqual(ci.revision_for(push, MAIN, None), MAIN_REVISION)
            resolve.assert_called_once_with(cloud.github, MAIN, MAIN)
            stale = producer_run(event='push', head_sha=OLD, head_branch='main')
            with self.assertRaises(ci.Skip):
                ci.revision_for(stale, MAIN, None)
            with self.assertRaises(PublishError):
                ci.revision_for(push, MAIN, 7)
            feature = {**push, 'head_branch': 'feature'}
            with self.assertRaises(PublishError):
                ci.revision_for(feature, MAIN, None)

    def test_pr_identity_comes_from_github_not_the_artifact(self):
        with patch.object(checkout, 'resolve', return_value=PR_REVISION) as resolve:
            self.assertEqual(ci.revision_for(producer_run(), MAIN, 7), PR_REVISION)
            resolve.assert_called_once_with(cloud.github, HEAD, MAIN, 7, pr_base_current=False)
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
            return ci.new_coverable(repo, env, base, revision, xml)

    def test_counts_only_changed_lines_the_report_marks_coverable(self):
        before = 'a = 1\n# note\nb = 2\n'
        self.assertEqual(self.count(before, 'a = 1\n# changed\nb = 2\n', [1, 3]), 0)
        self.assertEqual(self.count(before, 'a = 1\n# note\nb = 3\nc = 4\n', [1, 3, 4]), 2)
        self.assertEqual(self.count(before, 'a = 1\nb = 2\n', [1, 2]), 0)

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

    def test_main_runs_have_no_pr_count(self):
        self.assertIsNone(ci.new_coverable(None, None, MAIN, MAIN_REVISION, b''))


def receipt(**changes):
    value = {'schema': 1, 'run_id': 41, 'event': 'pull_request', 'head': HEAD, 'base': MAIN, 'pr': 7,
             'branch': 'fix/core', 'repository': FORK, 'merge_base': OLD, 'report_sha256': '',
             'counts': {'oc_controller.py': CORE_COUNTS}, 'required': ['oc_controller.py'],
             'new_coverable': 2}
    value.update(changes)
    return value


def validated(root, report=b'<coverage/>', **changes):
    directory = root / 'validated'
    directory.mkdir()
    (directory / 'report.xml').write_bytes(report)
    ci.write_json(directory / 'receipt.json', receipt(report_sha256=sha256(report).hexdigest(), **changes))
    return directory


class ReceiptTest(unittest.TestCase):
    def test_report_is_hashed_against_the_receipt_and_never_parsed(self):
        with actions_env() as root:
            directory = validated(root, report=b'not xml at all')
            with patch.object(coverage, 'canonical_report', side_effect=AssertionError('parsed')):
                self.assertEqual(ci.load_receipt(directory, producer_run())['pr'], 7)
            (directory / 'report.xml').write_bytes(b'changed')
            run = producer_run()
            with self.assertRaises(PublishError):
                ci.load_receipt(directory, run)

    def test_receipt_from_another_run_is_rejected(self):
        with actions_env() as root:
            directory = validated(root, run_id=40)
            run = producer_run()
            with self.assertRaises(PublishError):
                ci.load_receipt(directory, run)


def consumer_run(run_id, **changes):
    value = {'id': run_id, 'path': ci.CONSUMER, 'event': 'workflow_run', 'head_branch': 'main',
             'head_sha': MAIN, 'conclusion': 'success', 'repository': {'full_name': checkout.REPOSITORY}}
    value.update(changes)
    return value


class BaselineTest(unittest.TestCase):
    def github(self, runs, artifacts):
        def read(endpoint):
            if endpoint.startswith('actions/workflows/'):
                self.assertIn(f'head_sha={MAIN}', endpoint)
                return {'workflow_runs': runs}
            run_id = int(endpoint.split('/')[2])
            return {'artifacts': artifacts.get(run_id, [])}
        return read

    def test_only_trusted_main_consumer_runs_at_the_bound_sha_count(self):
        name = f'sonar-baseline-{MAIN}'
        runs = [consumer_run(1), consumer_run(2, path=ci.PRODUCER), consumer_run(3, event='push'),
                consumer_run(4, head_branch='fix/core'), consumer_run(5, head_sha=OLD),
                consumer_run(6, repository={'full_name': 'fork/x'}), consumer_run(7),
                consumer_run(8, conclusion='failure')]
        artifacts = {i: [{'name': name, 'expired': False}] for i in range(1, 9)}
        artifacts[7] = [{'name': name, 'expired': True}]
        with patch.object(cloud, 'github', side_effect=self.github(runs, artifacts)):
            self.assertEqual(ci.find_baseline(MAIN, wait=0), 1)

    def test_missing_baseline_fails_after_the_wait(self):
        with patch.object(cloud, 'github', side_effect=self.github([consumer_run(1)], {})), \
                self.assertRaisesRegex(PublishError, 'No verified K1-A baseline'):
            ci.find_baseline(MAIN, wait=0)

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
            ci.write_json(work / 'state.json', {'schema': 1, 'run_id': 41, 'identity': {'trusted': MAIN},
                                                'policy': {'gate': 1}, 'baseline_run': 9, 'baseline': None})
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
            'counts disagree': {'conditions': [self.coverage('100.0')], 'sonar_count': 3, 'coverable': 2},
            'ignored': {'conditions': [self.coverage('100.0')], 'sonar_count': 2, 'coverable': 2,
                        'ignored': True},
        }.items():
            with self.subTest(name), self.assertRaises(PublishError):
                self.gate(**kwargs)

    def test_publisher_path_is_unchanged_without_a_count(self):
        with patch.object(cloud, 'sonar', return_value={'projectStatus': {
                'status': 'OK', 'conditions': [self.coverage()]}}), self.assertRaises(PublishError):
            cloud.gate_for(PR_REVISION, 'A' * 12, 'OK')


class RepositoryTreeTest(unittest.TestCase):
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
            (repo / 'tools/ci/core_coverage.py').write_text('print("forged")\n')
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
                    + b''.join(f'<class filename="{core}"><lines><line number="1" hits="0" branch="true" '
                               f'condition-coverage="0% (0/2)"/></lines></class>'.encode() for core in wheel.CORES)
                    + b'</classes></package></packages></coverage>')

            @contextmanager
            def store(*_args):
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
        config = '[run]\nbranch = true\nrelative_files = true\ninclude =\n    ' + '\n    '.join(module.INCLUDE)
        (tooling / 'coverage.ini').write_text(config + '\n')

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
        self.assertEqual(seen['source'], repo)
        self.assertIs(seen['module'], wheel)
        self.assertEqual(seen['entry'], wheel.COVERAGE_ENTRY)
        self.assertNotIn('forged', seen['entry'])
        self.assertEqual(sorted(receipt['counts']), sorted(wheel.CORES))
        for counts in receipt['counts'].values():
            self.assertEqual((counts['lines_to_cover'], counts['uncovered_lines']), (1, 1))

    def test_a_core_without_branch_data_is_refused_even_when_a_module_has_some(self):
        # PR #229 review: the per-core branch requirement survives the package rollout.
        meta = json.dumps({'schema': 1, 'event': 'push', 'head_sha': MAIN, 'pr': None}).encode()
        package = next(iter(wheel.PACKAGES))
        first, second = sorted(wheel.CORES)
        branch = b'<line number="1" hits="1" branch="true" condition-coverage="50% (1/2)"/>'
        flat = b'<line number="1" hits="1"/>'
        report = (b'<coverage><packages><package><classes>'
                  + b''.join(f'<class filename="{name}"><lines>'.encode() + lines + b'</lines></class>'
                             for name, lines in ((first, flat), (second, branch), (f'{package}/m.py', branch)))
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
            ci.sandbox.measure(store, Path(directory) / 'tree', Path(directory) / 'tools', wheel)
        options = store.run.call_args.args[1]
        self.assertIn('--network=none', options)
        self.assertIn(f'{Path(directory) / "tree"}:/work:ro,Z', options)


    def scan_setup(self, root):
        directory = validated(root)
        work = root / 'work'
        work.mkdir()
        ci.write_json(work / 'state.json', {'schema': 1, 'run_id': 41, 'identity': {}, 'policy': {'gate': 1},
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

    def scan_with_gate(self, gate, main):
        with actions_env(producer_run(event='push', head_sha=MAIN, head_branch='main',
                                      head_repository={'full_name': checkout.REPOSITORY})
                         if main else None) as root:
            os.environ['SONAR_TOKEN'] = 'secret-value'
            opts = self.scan_setup(root)
            if main:
                ci.write_json(opts.input / 'receipt.json', receipt(
                    event='push', head=MAIN, pr=None, branch='main', repository=checkout.REPOSITORY,
                    merge_base=MAIN, new_coverable=None,
                    report_sha256=sha256((opts.input / 'report.xml').read_bytes()).hexdigest()))
            outcome = {'gate': gate, 'task': 'T' * 12, 'analysis': 'A' * 12, 'date': 'now',
                       'measures': {'oc_controller.py': CORE_COUNTS}}
            with patch.object(ci.sandbox, 'private_store', self.store), \
                    patch.object(ci.sandbox, 'scanner', return_value=[gate, 'T' * 12]), \
                    patch.object(ci, 'admitted'), patch.object(ci, 'scanner_properties', return_value=[]), \
                    patch.object(cloud, 'native_check_id', return_value=5), \
                    patch.object(cloud, 'confirm', return_value=outcome), \
                    patch('sys.stdout', new_callable=io.StringIO) as stdout:
                status = ci.scan(opts)
            kept = opts.output / 'baseline.json'
            return status, outputs(root), json.loads(kept.read_text()) if kept.exists() else None, stdout.getvalue()

    def test_failing_main_gate_still_keeps_the_baseline(self):
        # PR #217 review: main's gate was ERROR, and a failed scan step skipped the baseline upload,
        # so no PR could ever find a baseline. The run must succeed once the analysis is verified.
        status, out, kept, printed = self.scan_with_gate('ERROR', main=True)
        self.assertEqual(status, 0)
        self.assertEqual(out, {'baseline': 'written'})
        self.assertEqual((kept['main'], kept['analysis']), (MAIN, 'A' * 12))
        self.assertIn('::warning::Main quality gate is ERROR', printed)
        self.assertEqual(self.scan_with_gate('OK', main=True)[:2], (0, {'baseline': 'written'}))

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
        with actions_env() as root, patch.object(ci, 'prepare', side_effect=ci.Skip('moved')):
            self.assertEqual(ci.main(['prepare', '--input', 'in', '--work', 'w']), 0)
            self.assertEqual(outputs(root), {'skip': 'true'})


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


if __name__ == '__main__':
    unittest.main()
