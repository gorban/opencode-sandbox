"""Test exact-revision admission and the publisher's untrusted boundaries."""

from contextlib import contextmanager, redirect_stdout
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO, StringIO
import json
import shutil
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools' / 'ci'))

import core_coverage as wheel
import sonar_checkout as checkout
import sonar_cloud as cloud
import sonar_coverage as coverage
from sonar_exec import PublishError, capture
import sonar_http as http
import sonar_publish as publish
import sonar_sandbox as sandbox
import sonar_state as state


BASE = 'a' * 40
HEAD = 'b' * 40
TASK = 'AaH_hkQkkJctEnst8Jf9'
ANALYSIS = 'f963b3df-c976-45f9-aa0e-ef912e10f1a6'
SINCE = datetime(2026, 11, 21, 19, 12, 1, tzinfo=timezone.utc)
REVISION = checkout.Revision(HEAD, BASE, 36, 'fix/readme', 'fork/opencode-sandbox')
COUNTS = {'lines_to_cover': 1, 'uncovered_lines': 0, 'conditions_to_cover': 2, 'uncovered_conditions': 1}
PATH = 'core.py'


class TrustAnchorTransportTest(unittest.TestCase):
    def setUp(self):
        opener = patch('urllib.request.OpenerDirector.open', side_effect=AssertionError('generic URL opener used'))
        opener.start()
        self.addCleanup(opener.stop)

    def test_pinned_wheel_uses_binary_mode_only(self):
        class WheelResponse(BytesIO):
            status = 200

        with patch.object(http, 'HTTPSConnection', create=True) as connect:
            connect.return_value.getresponse.return_value = WheelResponse(b'wheel')
            self.assertEqual(http.request(wheel.WHEEL, 300_000, 'wheel'), b'wheel')
            connect.assert_called_once_with('files.pythonhosted.org', timeout=12)
            request = connect.return_value.request.call_args
            self.assertEqual(request.args, ('GET', urlsplit(wheel.WHEEL).path))
            self.assertNotIn('Accept', request.kwargs['headers'])
        for url, mode in ((wheel.WHEEL, 'api'), (wheel.WHEEL + '?changed=1', 'wheel')):
            with self.subTest(url=url, mode=mode), self.assertRaises(ValueError):
                http.request(url, 300_000, mode)

    def test_store_cleanup_attempts_both_directories_and_preserves_error(self):
        with TemporaryDirectory() as directory:
            parent = Path(directory)
            runtime = parent / 'runtime'
            runtime.mkdir()
            root = parent / 'root'
            remove = shutil.rmtree
            failure = PublishError('verification failed')
            stderr = StringIO()

            def remove_tree(path):
                if path == runtime:
                    raise PermissionError('fixture runtime cleanup failure')
                remove(path)

            with patch.object(sandbox, 'owner_directory'), patch.object(sandbox.tempfile, 'mkdtemp',
                    return_value=str(runtime)), patch.object(sandbox, 'Store', side_effect=failure), \
                    patch.object(sandbox.shutil, 'rmtree', side_effect=remove_tree), \
                    patch.object(sys, 'stderr', stderr):
                with self.assertRaises(PublishError) as result, sandbox.private_store(root):
                    self.fail('unverified store admitted')
            self.assertIs(result.exception, failure)
            self.assertFalse(root.exists())
            self.assertTrue(runtime.is_dir())
            self.assertIn(str(runtime), stderr.getvalue())
            self.assertIn('fixture runtime cleanup failure', stderr.getvalue())
            self.assertIn('fixture runtime cleanup failure', failure.__notes__[0])

    def test_worker_contacts_only_fixed_origins_and_never_follows_redirects(self):
        class RedirectResponse(BytesIO):
            status = 302

        with patch.object(http, 'HTTPSConnection', create=True) as connect:
            for url in ('http://sonarcloud.io/api', 'https://sonarcloud.io@other.invalid/api',
                        'https://sonarcloud.io:443/api', 'https://sonarcloud.io//other.invalid/api'):
                with self.subTest(url=url), self.assertRaises(ValueError):
                    http.request(url, 8)
            connect.assert_not_called()
            connect.return_value.getresponse.return_value = RedirectResponse()
            with self.assertRaises(HTTPError) as failure:
                http.request('https://sonarcloud.io/api?component=example', 8)
            self.assertEqual(failure.exception.code, 302)
            failure.exception.close()
            connect.assert_called_once_with('sonarcloud.io', timeout=12)
            connect.return_value.request.assert_called_once_with(
                'GET', '/api?component=example',
                headers={'User-Agent': 'opencode-sandbox-sonar-publisher', 'Accept': 'application/json'},
            )
            connect.return_value.close.assert_called_once_with()

    def test_download_has_one_deadline_and_preserves_only_http_status(self):
        url = 'https://sonarcloud.io/api'
        with patch.object(cloud, 'urlopen', side_effect=AssertionError('direct fetch'), create=True), \
                patch.object(cloud, 'capture', side_effect=[(0, b'{}', b''), (1, b'', b'404\n')], create=True) as call:
            self.assertEqual(cloud.download(url, 8), b'{}')
            self.assertEqual(call.call_args.kwargs['timeout'], 12)
            self.assertEqual(call.call_args.kwargs['limit'], 16)
            with self.assertRaises(HTTPError) as failure:
                cloud.download(url, 8)
            self.assertEqual(failure.exception.code, 404)
            failure.exception.close()

    def test_store_initialization_failure_removes_only_private_paths(self):
        for failed_at in ('constructor', 'verification'):
            with self.subTest(failed_at=failed_at), TemporaryDirectory() as directory:
                parent = Path(directory)
                runtime = parent / 'private-runtime'
                runtime.mkdir()
                root = parent / 'private-store'
                sentinel = parent / 'untouched'
                sentinel.touch()
                with patch.object(sandbox, 'owner_directory'), patch.object(sandbox.tempfile, 'mkdtemp',
                        return_value=str(runtime)), patch.object(sandbox, 'Store') as store:
                    if failed_at == 'constructor':
                        store.side_effect = PublishError('fixture failure')
                    else:
                        store.return_value.verify.side_effect = PublishError('fixture failure')
                    with self.assertRaises(PublishError), sandbox.private_store(root):
                        self.fail('unverified store admitted')
                    store.return_value.cleanup.assert_not_called()
                self.assertEqual(list(parent.iterdir()), [sentinel])


def github_pr():
    return {'number': 36, 'state': 'open',
            'head': {'repo': {'full_name': REVISION.repository}, 'ref': REVISION.branch, 'sha': HEAD},
            'base': {'repo': {'full_name': checkout.REPOSITORY}, 'ref': 'main', 'sha': BASE}}


def ce_task():
    return {'id': TASK, 'componentKey': cloud.PROJECT, 'pullRequest': '36', 'branch': None, 'status': 'SUCCESS',
            'analysisId': ANALYSIS, 'submittedAt': '2026-11-21T19:12:31+0000',
            'startedAt': '2026-11-21T19:12:32+0000', 'executedAt': '2026-11-21T19:12:33+0000'}


class CheckoutTest(unittest.TestCase):
    def test_fork_selection_and_rejects_stale_or_closed_pr(self):
        pr = github_pr()

        def read(endpoint):
            return {'object': {'sha': BASE}} if endpoint == 'git/ref/heads/main' else pr

        self.assertEqual(checkout.resolve(read, HEAD, BASE, 36), REVISION)
        with self.assertRaises(PublishError):
            checkout.resolve(read, HEAD, 'c' * 40, 36)
        pr['head']['sha'] = BASE
        with self.assertRaises(PublishError):
            checkout.resolve(read, HEAD, BASE, 36)
        pr.update(github_pr())
        pr['state'] = 'closed'
        with self.assertRaises(PublishError):
            checkout.resolve(read, HEAD, BASE, 36)

    def test_consumer_pr_need_not_be_updated_to_the_current_main(self):
        # The third K1-A switch-on: GitHub's base.sha is main as of the PR's last push, so every PR
        # not pushed since the latest merge failed. The consumer compares the PR with current main.
        pr = github_pr()
        pr['base']['sha'] = 'c' * 40

        def read(endpoint):
            return {'object': {'sha': BASE}} if endpoint == 'git/ref/heads/main' else pr

        self.assertEqual(checkout.resolve(read, HEAD, BASE, 36, pr_base_current=False), REVISION)
        with self.assertRaises(PublishError):
            checkout.resolve(read, HEAD, BASE, 36)  # the maintainer publisher keeps its rule
        for change in ({'state': 'closed'}, {'number': 35}):
            with self.subTest(change=change), patch.dict(pr, change), self.assertRaises(PublishError):
                checkout.resolve(read, HEAD, BASE, 36, pr_base_current=False)
        for side, key, value in (('base', 'ref', 'release'), ('head', 'sha', 'd' * 40)):
            with self.subTest(side=side, key=key), patch.dict(pr[side], {key: value}), \
                    self.assertRaises(PublishError):
                checkout.resolve(read, HEAD, BASE, 36, pr_base_current=False)
        with self.assertRaises(PublishError):
            checkout.resolve(read, HEAD, 'e' * 40, 36, pr_base_current=False)

    def test_consumer_accepts_a_main_moved_on_by_merges_but_not_a_rewritten_one(self):
        # Merges landing during a K1-A run failed it with "The approved base is no longer the
        # current upstream main". The consumer now needs only that main still contains the base.
        pr = github_pr()
        newer = 'f' * 40
        answers = {'status': 'ahead', 'behind_by': 0}
        asked = []

        def read(endpoint):
            asked.append(endpoint)
            if endpoint == 'git/ref/heads/main':
                return {'object': {'sha': newer}}
            if endpoint == f'compare/{BASE}...{newer}?per_page=1&page=2':
                return answers
            return pr

        self.assertEqual(checkout.resolve(read, HEAD, BASE, 36, pr_base_current=False, base_moved_ok=True),
                         REVISION)
        self.assertIn(f'compare/{BASE}...{newer}?per_page=1&page=2', asked)
        self.assertEqual(checkout.resolve(read, BASE, BASE, base_moved_ok=True), checkout.Revision(BASE, BASE))
        with self.assertRaisesRegex(PublishError, 'no longer the current upstream main'):
            checkout.resolve(read, HEAD, BASE, 36, pr_base_current=False)  # the publisher's rule
        for status, behind_by in (('diverged', 2), ('behind', 1), ('identical', 0)):
            answers.update(status=status, behind_by=behind_by)
            with self.subTest(status=status), self.assertRaisesRegex(PublishError, 'no longer contains'):
                checkout.resolve(read, HEAD, BASE, 36, pr_base_current=False, base_moved_ok=True)

    def test_a_pushed_or_closed_pr_is_reported_as_moved(self):
        pr = github_pr()

        def read(endpoint):
            return {'object': {'sha': BASE}} if endpoint == 'git/ref/heads/main' else pr

        for side, change in ((pr, {'state': 'closed'}), (pr['head'], {'sha': 'd' * 40})):
            with self.subTest(change=change), patch.dict(side, change), self.assertRaises(checkout.Moved):
                checkout.resolve(read, HEAD, BASE, 36, pr_base_current=False)
        with patch.dict(pr['base'], {'ref': 'release'}), self.assertRaises(PublishError) as caught:
            checkout.resolve(read, HEAD, BASE, 36, pr_base_current=False)
        self.assertNotIsInstance(caught.exception, checkout.Moved)

    def test_tree_rejects_links_submodules_and_unsafe_paths(self):
        for mode, kind, path in [
            ('120000', 'blob', 'link'), ('160000', 'commit', 'module'),
            ('100644', 'blob', 'a/.git/config'), ('100644', 'blob', 'a/../b'),
            ('100644', 'blob', 'control\nfile'), ('100644', 'blob', 'a' * 121),
            ('100644', 'blob', 'a/./b'), ('100644', 'blob', 'a/.GIT/b'), ('100644', 'blob', 'back\\slash'),
            ('100644', 'blob', 'star*'), ('100644', 'blob', 'question?'), ('100644', 'blob', 'a/' * 16 + 'b'),
        ]:
            with self.subTest(path=path, mode=mode), self.assertRaises(PublishError):
                list(checkout.parse_tree(f'{mode} {kind} {HEAD} 1\t{path}\0'.encode()))
        with self.assertRaises(PublishError):
            list(checkout.parse_tree(f'100644 blob {HEAD} 2000001\ttoo-large\0'.encode()))

    def test_tree_accepts_web_route_paths(self):
        # Main gained SvelteKit route folders, and the first K1-A switch-on failed on them.
        paths = [
            'docs/prds/spikes/m/web-ui/src/routes/dashboard/[section]/+page.svelte',
            'docs/prds/spikes/m/web-ui/src/routes/dashboard/[section]/+page.ts',
            'web/src/routes/[...rest]/+page.ts', 'web/src/routes/[[lang]]/+layout.ts',
            'web/src/routes/item/[id=integer]/+page.ts', 'web/src/routes/(group)/@slot/page.tsx',
        ]
        data = ''.join(f'100644 blob {HEAD} 1\t{path}\0' for path in paths).encode()
        self.assertEqual([str(entry[0]) for entry in checkout.parse_tree(data)], paths)

    def test_tree_limits_leave_room_for_main_to_grow(self):
        # Main was 718 files and 16.6 MB, over the old 16 MB total, when the switch-on was tried.
        def tree(count, size):
            return ''.join(f'100644 blob {HEAD} {size}\tf/{index}\0' for index in range(count)).encode()

        self.assertEqual(len(list(checkout.parse_tree(tree(3_000, 15_000)))), 3_000)  # 45 MB
        self.assertEqual(len(list(checkout.parse_tree(tree(checkout.FILE_COUNT_LIMIT, 1)))),
                         checkout.FILE_COUNT_LIMIT)
        for count, size in ((checkout.FILE_COUNT_LIMIT + 1, 1), (40, 1_700_000)):
            with self.subTest(count=count, size=size), self.assertRaises(PublishError):
                list(checkout.parse_tree(tree(count, size)))

    def test_materialization_uses_blob_bytes_even_with_git_eol_attributes(self):
        with TemporaryDirectory() as directory:
            repo = Path(directory)
            env = checkout.git_env(repo / 'no-home')

            def git(*args):
                return checkout.git(repo, env, *args)

            git('init', '--quiet', '--template=')
            (repo / '.gitattributes').write_text('example text eol=crlf\n', encoding='ascii')
            (repo / 'example').write_bytes(b'a\nb\n')
            git('add', '--', '.gitattributes', 'example')
            git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                'commit', '--quiet', '-m', 'Set fixture attributes')
            (repo / '.gitattributes').unlink()
            (repo / 'example').unlink()
            checkout.materialize(repo, env, 'HEAD')
            self.assertEqual((repo / 'example').read_bytes(), b'a\nb\n')

    def test_rejects_git_object_indirection(self):
        with TemporaryDirectory() as directory:
            repo = Path(directory)
            (repo / '.git/objects/info').mkdir(parents=True)
            (repo / '.git/objects/info/alternates').touch()
            with self.assertRaises(PublishError):
                checkout.check_objects(repo)


class CoverageTest(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.source = Path(scratch.name)
        (self.source / PATH).write_text('if check():\n    action()\n', encoding='ascii')
        self.body = (
            '<coverage><packages><package><classes><class filename="core.py">'
            '<lines><line number="1" hits="1" branch="true" condition-coverage="50% (1/2)"/>'
            '</lines></class></classes></package></packages></coverage>'
        )

    def decode(self, xml):
        return coverage.canonical_report(coverage.REPORT_HEADER + xml.encode(), self.source, ({PATH}, set()), {PATH})

    def test_rewrites_untrusted_metadata_and_counts(self):
        got = self.decode(self.body.replace('<coverage>', '<coverage ignored="anything">'))
        self.assertEqual(got.metrics, {PATH: COUNTS})
        self.assertNotIn(b'ignored=', got.xml)

    def test_rejects_entities_paths_inconsistent_counts_and_invalid_lines(self):
        for xml in (
            '<!DOCTYPE coverage [<!ENTITY use SYSTEM "file:///etc/passwd">]>' + self.body,
            self.body.replace(PATH, '../core.py'),
            self.body.replace('1/2', '3/2'),
            self.body.replace('number="1"', 'number="3"'),
            self.body.replace('number="1"', 'number="١"'),
            self.body.replace('1/2', '١/2'),
            self.body.replace('hits="1"', 'hits="0"'),
            self.body.replace('</line>', '')[:-1],
        ):
            with self.subTest(xml=xml), self.assertRaises(PublishError):
                self.decode(xml)

    def entries(self, *names, lines=None):
        body = ''.join(f'<class filename="{name}"><lines>{lines.get(name, "") if lines else ""}</lines></class>'
                       for name in names)
        return f'<coverage><packages><package><classes>{body}</classes></package></packages></coverage>'

    def test_statement_free_files_may_be_listed_without_lines_and_are_dropped(self):
        (self.source / 'pkg').mkdir()
        (self.source / 'pkg/flat.py').write_text('VALUE = 1\n', encoding='ascii')
        line = '<line number="1" hits="1" branch="true" condition-coverage="50% (1/2)"/>'
        flat = '<line number="1" hits="1"/>'
        xml = self.entries(PATH, 'pkg/__init__.py', 'pkg/flat.py', lines={PATH: line, 'pkg/flat.py': flat})
        measured = ({PATH, 'pkg/flat.py'}, {'pkg/__init__.py'})
        got = coverage.canonical_report(coverage.REPORT_HEADER + xml.encode(), self.source, measured, {PATH})
        self.assertEqual(set(got.metrics), {PATH, 'pkg/flat.py'})
        self.assertEqual(got.metrics['pkg/flat.py'], {'lines_to_cover': 1, 'uncovered_lines': 0,
                                                      'conditions_to_cover': 0, 'uncovered_conditions': 0})
        self.assertNotIn(b'pkg/__init__.py', got.xml)

    def test_rejects_missing_extra_duplicate_and_branchless_reports(self):
        (self.source / 'pkg').mkdir()
        (self.source / 'pkg/flat.py').write_text('VALUE = 1\n', encoding='ascii')
        line = '<line number="1" hits="1" branch="true" condition-coverage="50% (1/2)"/>'
        flat = '<line number="1" hits="1"/>'
        measured = ({PATH, 'pkg/flat.py'}, {'pkg/__init__.py'})
        cases = {
            'required file missing': self.entries(PATH, lines={PATH: line}),
            'required file without lines': self.entries(PATH, 'pkg/flat.py', lines={PATH: line}),
            'unlisted file': self.entries(PATH, 'pkg/flat.py', 'pkg/other.py',
                                          lines={PATH: line, 'pkg/flat.py': flat, 'pkg/other.py': flat}),
            'unlisted file without lines': self.entries(PATH, 'pkg/flat.py', 'pkg/other.py',
                                                        lines={PATH: line, 'pkg/flat.py': flat}),
            'statement-free file with lines': self.entries(PATH, 'pkg/flat.py', 'pkg/__init__.py',
                                                           lines={PATH: line, 'pkg/flat.py': flat,
                                                                  'pkg/__init__.py': flat}),
            'duplicate file': self.entries(PATH, PATH, 'pkg/flat.py', lines={PATH: line, 'pkg/flat.py': flat}),
            'no branch data at all': self.entries(PATH, 'pkg/flat.py', lines={PATH: flat, 'pkg/flat.py': flat}),
        }
        for name, xml in cases.items():
            with self.subTest(name), self.assertRaises(PublishError):
                coverage.canonical_report(coverage.REPORT_HEADER + xml.encode(), self.source, measured, {PATH})

    def test_each_core_needs_its_own_branch_data(self):
        # PR #229 review: branches in one file must not stand in for a core that has none.
        (self.source / 'pkg').mkdir()
        (self.source / 'pkg/flat.py').write_text('VALUE = 1\n', encoding='ascii')
        branch = '<line number="1" hits="1" branch="true" condition-coverage="50% (1/2)"/>'
        flat = '<line number="1" hits="1"/>'
        measured = ({PATH, 'pkg/flat.py'}, set())
        branchless_core = self.entries(PATH, 'pkg/flat.py', lines={PATH: flat, 'pkg/flat.py': branch})
        with self.assertRaisesRegex(PublishError, 'core has no branch coverage data'):
            coverage.canonical_report(coverage.REPORT_HEADER + branchless_core.encode(), self.source,
                                      measured, {PATH})
        branchless_module = self.entries(PATH, 'pkg/flat.py', lines={PATH: branch, 'pkg/flat.py': flat})
        got = coverage.canonical_report(coverage.REPORT_HEADER + branchless_module.encode(), self.source,
                                        measured, {PATH})
        self.assertEqual(got.metrics['pkg/flat.py']['conditions_to_cover'], 0)
        with self.assertRaisesRegex(PublishError, 'must have branch data is not measured'):
            coverage.canonical_report(coverage.REPORT_HEADER + branchless_module.encode(), self.source,
                                      measured, {PATH, 'other.py'})

    def test_publisher_requires_branch_data_for_each_core(self):
        # PR #229 review: the publisher path applies the same per-core rule as the consumer.
        branch = '<line number="1" hits="1" branch="true" condition-coverage="50% (1/2)"/>'
        flat = '<line number="1" hits="1"/>'
        with TemporaryDirectory() as directory:
            root = Path(directory)
            tree = root / 'tree'
            (tree / 'oc_claude').mkdir(parents=True)
            for core in wheel.CORES:
                (tree / core).write_text('if a:\n    b()\n', encoding='ascii')
            (tree / 'oc_claude/m.py').write_text('if a:\n    b()\n', encoding='ascii')
            first, second = sorted(wheel.CORES)
            raw = coverage.REPORT_HEADER + self.entries(
                first, second, 'oc_claude/m.py', lines={first: flat, second: branch, 'oc_claude/m.py': branch},
            ).encode()

            @contextmanager
            def store(_root, *, generic_measurement=False):
                self.assertFalse(generic_measurement)
                yield Mock()

            opts = SimpleNamespace(head=HEAD, base=BASE, pr=None, publisher=HEAD, prepare_only=True)
            with patch.object(checkout, 'resolve', return_value=REVISION), \
                    patch.object(checkout, 'checkout', return_value=(tree, {}, BASE)), \
                    patch.object(cloud, 'download', return_value=b'wheel'), \
                    patch.object(sandbox, 'measurement_inputs'), \
                    patch.object(sandbox, 'private_store', store), \
                    patch.object(sandbox, 'measure', return_value=raw), \
                    redirect_stdout(StringIO()), \
                    self.assertRaisesRegex(PublishError, 'core has no branch coverage data'):
                publish.publish(opts, root, (None, None), b'config')

    def test_requires_bounded_framing(self):
        with self.assertRaises(PublishError):
            self.decode('x' * coverage.REPORT_LIMIT)
        unframed = self.body.encode()
        with self.assertRaises(PublishError):
            coverage.canonical_report(unframed, self.source, ({PATH}, set()), {PATH})

    def test_attended_publisher_stops_if_the_analyzed_tree_has_scanner_properties(self):
        opts = SimpleNamespace(head=HEAD, base=BASE, pr=None, publisher=HEAD, prepare_only=True)
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'sonar-project.properties').touch()
            with patch.object(checkout, 'resolve', return_value=REVISION), \
                    patch.object(checkout, 'checkout', return_value=(root, {}, BASE)), \
                    self.assertRaisesRegex(PublishError, 'analyzed tree has its own'):
                publish.publish(opts, root, (None, None), b'config')

    def test_attended_publisher_refuses_cohorts_without_a_reviewed_asset_inventory(self):
        cohort = coverage.GenericCohort(('app.ts',), (), None, (('tests/proof.py', 'a' * 64),))
        with patch.object(coverage, 'GENERIC_COHORTS', (cohort,)), \
                self.assertRaisesRegex(PublishError, 'no reviewed asset inventory'):
            publish.publish(None, None, None, None)

    @contextmanager
    def active_attended(self, *, prepare_only):
        asset = 'tests/proof.py'
        raw = b'trusted proof fixture'
        cohort = coverage.GenericCohort(('app.ts',), ('pin',), None, ((asset, sha256(raw).hexdigest()),))
        report = coverage.Coverage(b'python report', {'app.ts': COUNTS}, b'distinct generic report')
        config = b'trusted shared settings'
        with TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'source'
            source.mkdir()
            opts = SimpleNamespace(checkout=root, publisher=HEAD, head=HEAD, base=BASE, pr=36,
                                   prepare_only=prepare_only)
            with patch.object(coverage, 'GENERIC_COHORTS', (cohort,)), \
                    patch.object(publish, 'PUBLISHER_ASSETS', (asset,)), \
                    patch.object(publish, 'bounded_publisher_blob', side_effect=[raw, config]) as read, \
                    patch.object(checkout, 'resolve', return_value=REVISION), \
                    patch.object(checkout, 'checkout', return_value=(source, {}, BASE)), \
                    patch.object(checkout, 'changed_cores', return_value={'app.ts'}), \
                    patch.object(wheel, 'measured_files', return_value=(set(), set())), \
                    patch.object(sandbox, 'measure_checkout', return_value=report) as measure, \
                    patch.object(coverage, 'new_coverable', return_value=1), redirect_stdout(StringIO()) as logged:
                yield opts, root, read, measure, logged

    def test_active_attended_prepare_captures_only_reviewed_git_input_without_a_token(self):
        with self.active_attended(prepare_only=True) as (opts, root, read, measure, logged), \
                patch.object(publish, 'token_from_terminal', side_effect=AssertionError('prompted')), \
                patch.object(sandbox, 'private_store', side_effect=AssertionError('scanner opened')):
            self.assertEqual(publish.publish(opts, root, (None, None), b'unused legacy properties'), 0)
            self.assertEqual([call.args[2] for call in read.call_args_list], ['tests/proof.py', 'tools/ci/sonar-project.properties'])
            receipt = json.loads(logged.getvalue().splitlines()[-1])
            self.assertEqual(receipt['phase'], 'prepared')
            self.assertEqual(receipt['new_coverable'], 1)
            self.assertNotEqual(receipt['generic_report_sha256'], receipt['report_sha256'])
            self.assertEqual(receipt['identity']['generic'][0]['assets'], dict(measure.call_args.kwargs['assets'].digests))

    def test_active_attended_rechecks_report_identity_after_the_prompt(self):
        @contextmanager
        def store(_path):
            yield Mock()

        with self.active_attended(prepare_only=False) as (opts, root, _read, _measure, _logged):
            def tamper():
                inputs = root / 'scan'
                old = inputs / coverage.GENERIC_REPORT
                incoming = root / 'incoming'
                incoming.write_bytes(old.read_bytes())
                incoming.replace(old)
                return b'synthetic-token'

            with patch.object(publish, 'verify_admission', return_value={'gate': 1}), \
                    patch.object(publish, 'token_from_terminal', side_effect=tamper), \
                    patch.object(sandbox, 'private_store', store), \
                    patch.object(sandbox, 'scanner', side_effect=AssertionError('scanned')), \
                    patch.object(cloud, 'native_check_id', return_value=1), \
                    patch.object(coverage.XML, 'fromstring', side_effect=AssertionError('parsed')), \
                    self.assertRaisesRegex(PublishError, 'identities changed'):
                publish.publish(opts, root, (None, None), b'unused legacy properties')

    def test_active_attended_requires_a_distinct_generic_report(self):
        for generic in (None, b'python'):
            report = coverage.Coverage(b'python', {}, generic)
            with self.subTest(generic=generic), self.assertRaisesRegex(PublishError, 'missing or matches'):
                publish.active_report_fields(None, {}, BASE, REVISION, report, sha256(report.xml).hexdigest())

    def test_attended_passes_the_strict_count_only_for_active_coverage(self):
        @contextmanager
        def store(_path):
            yield Mock()

        for active in (False, True):
            with self.subTest(active=active), self.active_attended(prepare_only=False) as (
                    opts, root, _read, _measure, logged):
                registry = coverage.GENERIC_COHORTS if active else ()
                with patch.object(coverage, 'GENERIC_COHORTS', registry), \
                        patch.object(publish, 'verify_admission', return_value={'gate': 1}) as admit, \
                        patch.object(publish, 'token_from_terminal', return_value=b'synthetic-token'), \
                        patch.object(sandbox, 'private_store', store), \
                        patch.object(sandbox, 'scanner', return_value=['OK', TASK]) as scanner, \
                        patch.object(cloud, 'native_check_id', return_value=1), \
                        patch.object(cloud, 'confirm', return_value={'gate': 'OK'}) as confirm:
                    self.assertEqual(publish.publish(opts, root, (None, None), b'legacy properties'), 0)
                self.assertEqual(confirm.call_args.args[-1], 1 if active else None)
                self.assertEqual(admit.call_count, 4)
                options = scanner.call_args.args[3]
                self.assertEqual('sonar.coverageReportPaths=/inputs/generic-coverage.xml' in options, active)
                result = json.loads(logged.getvalue().splitlines()[-1])
                self.assertEqual('generic_report_sha256' in result, active)

    def test_active_admission_checks_the_owned_baseline_against_an_exact_scope(self):
        opts = SimpleNamespace(head=HEAD, base=BASE, pr=36)
        remote = Mock()
        remote.mode_policy.return_value = (False, {'gate': 1})
        scope = {'oc-bridge.py'}
        with patch.object(checkout, 'resolve', return_value=REVISION), \
                patch.object(publish, 'verify_baseline') as verify:
            self.assertEqual(publish.verify_admission(opts, REVISION, checkout, remote, (None, None), {},
                                                     exact_scope=scope), {'gate': 1})
        self.assertEqual(verify.call_args.kwargs['exact_scope'], scope)


class CloudTest(unittest.TestCase):
    def test_exact_ce_task_context_and_timestamps(self):
        response = {'queue': [], 'current': ce_task()}
        with patch.object(cloud, 'sonar', return_value=response):
            self.assertEqual(cloud.task_snapshot(REVISION, TASK, SINCE)[0], ANALYSIS)
            for key, value in [('pullRequest', '37'), ('componentKey', 'other'),
                               ('submittedAt', '2026-11-21T19:10:00+0000'), ('id', 'another-task')]:
                with self.subTest(key=key), patch.dict(response['current'], {key: value}):
                    with self.assertRaises(PublishError):
                        cloud.task_snapshot(REVISION, TASK, SINCE)
            with patch.dict(response, {'queue': [{'id': 'another-task'}]}), self.assertRaises(PublishError):
                cloud.task_snapshot(REVISION, TASK, SINCE)

    def test_main_task_as_sonarqube_cloud_reports_it(self):
        # The task from the first main scan on 2026-12-01: Sonar leaves `branch` empty for main,
        # and the consumer refused it, so no baseline was kept.
        main = checkout.Revision(HEAD, HEAD)
        current = dict(ce_task(), pullRequest=None, branch=None)
        with patch.object(cloud, 'sonar', return_value={'queue': [], 'current': current}):
            self.assertEqual(cloud.task_snapshot(main, TASK, SINCE)[0], ANALYSIS)
            for key, value in [('branch', 'main'), ('branch', 'feature'), ('pullRequest', '36'),
                               ('analysisId', '')]:
                with self.subTest(key=key, value=value), patch.dict(current, {key: value}):
                    if (key, value) == ('branch', 'main'):
                        self.assertEqual(cloud.task_snapshot(main, TASK, SINCE)[0], ANALYSIS)
                    else:
                        with self.assertRaises(PublishError):
                            cloud.task_snapshot(main, TASK, SINCE)

    def test_scope_verification_requires_expected_file_but_allows_unchanged_absence(self):
        absent = HTTPError('https://example.invalid', 404, 'missing', {}, None)
        with patch.object(cloud, 'sonar', side_effect=absent):
            self.assertEqual(cloud.verify_metrics(REVISION, {PATH: COUNTS}, set()), {})
            with self.assertRaises(HTTPError):
                cloud.verify_metrics(REVISION, {PATH: COUNTS}, {PATH})
        case = {'component': {'path': PATH, 'measures': [
            {'metric': k, 'value': str(v)} for k, v in COUNTS.items()
        ]}}
        with patch.object(cloud, 'sonar', return_value=case):
            self.assertEqual(cloud.verify_metrics(REVISION, {PATH: COUNTS}, {PATH}), {PATH: COUNTS})
            case['component']['measures'][0]['value'] = '0'
            with self.assertRaises(PublishError):
                cloud.verify_metrics(REVISION, {PATH: COUNTS}, {PATH})

    def test_main_error_is_distinct_from_coverage_waiver(self):
        gate = {'status': 'ERROR', 'conditions': []}
        main = checkout.Revision(BASE, BASE)
        with patch.object(cloud, 'sonar', return_value={'projectStatus': gate}):
            self.assertEqual(cloud.gate_for(main, ANALYSIS, 'ERROR'), gate)
            with self.assertRaises(PublishError):
                cloud.gate_for(REVISION, ANALYSIS, 'ERROR')

    def test_native_gate_red_and_green(self):
        condition = {'metricKey': 'new_coverage', 'status': 'ERROR', 'errorThreshold': '100',
                     'comparator': 'LT', 'actualValue': '96.6'}
        gate = {'status': 'ERROR', 'conditions': [condition], 'ignoredConditions': False}
        with patch.object(cloud, 'sonar', return_value={'projectStatus': gate}):
            self.assertEqual(cloud.gate_for(REVISION, ANALYSIS, 'ERROR'), gate)
            gate['status'] = 'OK'
            with self.assertRaises(PublishError):
                cloud.gate_for(REVISION, ANALYSIS, 'OK')
            condition.update(status='OK', actualValue='100.0')
            self.assertEqual(cloud.gate_for(REVISION, ANALYSIS, 'OK'), gate)
            gate['ignoredConditions'] = True
            with self.assertRaises(PublishError):
                cloud.gate_for(REVISION, ANALYSIS, 'OK')

    def test_fresh_exact_pr_native_check(self):
        response = {'total_count': 1, 'check_runs': [{
            'id': 1, 'name': 'SonarCloud Code Analysis', 'app': {'id': 12526},
            'head_sha': HEAD, 'status': 'completed', 'conclusion': 'success',
            'completed_at': '2026-11-21T19:12:33Z', 'html_url': 'expected',
            'details_url': f'https://sonarcloud.io/dashboard?id={cloud.PROJECT}&pullRequest=36',
        }]}
        with patch.object(cloud, 'github', return_value=response):
            self.assertEqual(cloud.wait_for_check(REVISION, 'OK', SINCE, 0), 'expected')
            check = response['check_runs'][0]
            with patch.dict(check, {'conclusion': 'neutral'}), self.assertRaises(PublishError):
                cloud.wait_for_check(REVISION, 'OK', SINCE, 0)
            for overrides in ({'completed_at': '2026-11-21T19:10:00Z'},
                              {'details_url': check['details_url'].replace('36', '37')},
                              {'head_sha': BASE}, {'app': {'id': 57789}}):
                with patch.dict(check, overrides), patch.object(cloud.time, 'monotonic', side_effect=(0, 1, 181)):
                    with patch.object(cloud.time, 'sleep'), self.assertRaises(PublishError):
                        cloud.wait_for_check(REVISION, 'OK', SINCE, 0)

    def test_preexisting_same_second_check_cannot_satisfy_freshness(self):
        existing = {'id': 15, 'name': 'SonarCloud Code Analysis', 'app': {'id': 12526},
                    'head_sha': HEAD, 'status': 'completed', 'conclusion': 'success',
                    'completed_at': '2026-11-21T19:12:01Z', 'html_url': 'old',
                    'details_url': f'https://sonarcloud.io/dashboard?id={cloud.PROJECT}&pullRequest=36'}
        response = {'total_count': 1, 'check_runs': [existing]}
        with patch.object(cloud, 'github', return_value=response):
            previous = cloud.native_check_id(REVISION)
            self.assertEqual(previous, 15)
            same_second = SINCE.replace(microsecond=500000)
            with patch.object(cloud.time, 'monotonic', side_effect=(0, 1, 181)):
                with patch.object(cloud.time, 'sleep'), self.assertRaises(PublishError):
                    cloud.wait_for_check(REVISION, 'OK', same_second, previous)
            response.update(total_count=2, check_runs=[existing, {**existing, 'id': 16, 'html_url': 'new'}])
            self.assertEqual(cloud.wait_for_check(REVISION, 'OK', SINCE, previous), 'new')

    def test_incomplete_native_check_inventory_is_rejected(self):
        with patch.object(cloud, 'github', return_value={'total_count': 101, 'check_runs': []}):
            with self.assertRaises(PublishError):
                cloud.native_check_id(REVISION)


class BootstrapTest(unittest.TestCase):
    def test_checkout_rejects_unlisted_git_operations_before_subprocess(self):
        root = Path.cwd()
        with patch.object(publish.subprocess, 'check_output') as run:
            with self.assertRaises(ValueError):
                publish.trusted_git(root, '--version')
            run.assert_not_called()

    def test_blob_reader_rejects_bad_revision_or_path_before_subprocess(self):
        root = Path.cwd()
        with patch.object(publish.subprocess, 'check_output') as run:
            for revision, path in [('--help', '.sonarcloud.properties'), (HEAD, 'AGENTS.md')]:
                with self.subTest(revision=revision, path=path), self.assertRaises(ValueError):
                    publish.publisher_blob(root, revision, path)
            run.assert_not_called()

    def test_blob_reader_only_reads_a_single_regular_inventory_entry(self):
        root = Path.cwd()
        path = '.sonarcloud.properties'
        record = f'100644 blob {BASE}\t{path}\0'.encode('ascii')
        with patch.object(publish.subprocess, 'check_output', side_effect=[record, b'reviewed']) as run:
            self.assertEqual(publish.publisher_blob(root, HEAD, path), b'reviewed')
            self.assertEqual(run.call_args_list[-1].args[0][-3:], ['cat-file', 'blob', BASE])
        for entries in [b'', record * 2, record.replace(b'100644', b'120000'),
                        record.replace(b'.sonarcloud.properties', b'other-file')]:
            with patch.object(publish.subprocess, 'check_output', return_value=entries) as run:
                with self.assertRaises(ValueError):
                    publish.publisher_blob(root, HEAD, path)
                run.assert_called_once()

    def test_active_asset_blob_is_size_admitted_before_git_read(self):
        path = publish.PUBLISHER_SETTINGS
        exact = f'100644 blob {BASE}      5\t{path}\0'.encode('ascii')
        with patch('sonar_exec.capture', side_effect=[(0, exact, b''), (0, b'input', b'')]) as run:
            self.assertEqual(publish.bounded_publisher_blob(Path.cwd(), HEAD, path, 6), b'input')
            self.assertEqual(run.call_args_list[-1].kwargs['limit'], 5)
        for rejected in (exact.replace(b'      5\t', b'      7\t'), exact.replace(b'100644', b'120000'), exact * 2):
            with self.subTest(rejected=rejected), patch('sonar_exec.capture', return_value=(0, rejected, b'')) as run:
                with self.assertRaisesRegex(PublishError, 'bounded mode-100644'):
                    publish.bounded_publisher_blob(Path.cwd(), HEAD, path, 6)
                run.assert_called_once()
        with patch('sonar_exec.capture') as run, self.assertRaisesRegex(PublishError, 'outside the reviewed'):
            publish.bounded_publisher_blob(Path.cwd(), HEAD, 'unexpected.py', 6)
        run.assert_not_called()
        with patch('sonar_exec.capture', side_effect=[(0, exact, b''), (0, b'four', b'')]), \
                self.assertRaisesRegex(PublishError, 'admitted Git blob size'):
            publish.bounded_publisher_blob(Path.cwd(), HEAD, path, 6)

    def test_active_bootstrap_stages_reviewed_modules_without_reading_legacy_settings(self):
        opts = SimpleNamespace(checkout=Path.cwd(), publisher=HEAD)
        cohort = coverage.GenericCohort(('app.ts',), (), None)
        for registry in ((), (cohort,)):
            with self.subTest(active=bool(registry)), TemporaryDirectory() as directory, \
                    patch.object(coverage, 'GENERIC_COHORTS', registry), patch.object(sys, 'path', list(sys.path)), \
                    patch.object(publish, 'publisher_blob', return_value=b'reviewed') as fetch:
                code = Path(directory)
                settings = publish.stage_modules(code, opts)
                self.assertEqual({file.name for file in code.iterdir()}, {name + '.py' for name in publish.MODULES})
                expected = len(publish.MODULES) + (not registry)
                self.assertEqual(fetch.call_count, expected)
                if registry:
                    self.assertIsNone(settings)
                else:
                    self.assertEqual(fetch.call_args.args[-1], '.sonarcloud.properties')

    def test_legacy_bootstrap_imports_coverage_from_the_reviewed_staged_modules(self):
        checkout_root = Path(__file__).resolve().parents[1]
        code = '''
import sys
from pathlib import Path
from types import SimpleNamespace

checkout, staging = map(Path, sys.argv[1:])
sys.path.insert(0, str(checkout / 'tools' / 'ci'))
import sonar_publish

assert 'sonar_coverage' not in sys.modules
sonar_publish.publisher_blob = lambda repo, _, path: (repo / path).read_bytes()
config = sonar_publish.stage_modules(staging, SimpleNamespace(checkout=checkout, publisher='a' * 40))
assert Path(sys.modules['sonar_coverage'].__file__).parent == staging
assert config == (checkout / '.sonarcloud.properties').read_bytes() + (
    b'\\nsonar.sca.enabled=false\\nsonar.scm.exclusions.disabled=true\\n'
)
'''
        with TemporaryDirectory(prefix='publisher-bootstrap-') as directory:
            status, _out, errors = capture([sys.executable, '-IB', '-c', code, str(checkout_root), directory],
                                           cwd=checkout_root, env={}, limit=4096)
            self.assertEqual(status, 0, errors.decode('utf-8', 'replace'))

    def test_caller_environment_is_cleared_before_network_boundary(self):
        options = SimpleNamespace(checkout=Path.cwd(), publisher=HEAD)
        ambient = {'HTTPS_PROXY': 'synthetic-proxy', 'SSL_CERT_FILE': 'synthetic-ca',
                   'SSLKEYLOGFILE': 'synthetic-log', 'SONAR_TOKEN': 'synthetic-token'}

        def enter_network_boundary(*args):
            self.assertFalse(os.environ)
            return 0

        with (patch.dict(os.environ, ambient, clear=True),
              patch.object(sys, 'argv', ['-']),
              patch.object(sys, 'flags', SimpleNamespace(isolated=True)),
              patch.object(os, 'umask'),
              patch.object(publish, 'require_host'),
              patch.object(publish.resource, 'setrlimit'),
              patch.object(publish.signal, 'signal'),
              patch.object(publish, 'parse_args', return_value=options),
              patch.object(publish, 'trusted_checkout'),
              patch.object(publish, 'run', side_effect=enter_network_boundary)):
            self.assertEqual(publish.main(), 0)


class SandboxTest(unittest.TestCase):
    def test_scan_entry_requires_distinct_sensors_and_exact_report_names_when_generic_is_present(self):
        log = ['Sensor Cobertura Sensor for Python coverage',
               "Parsing report '/inputs/coverage.xml'", 'Sensor Generic Coverage Report',
               'Parsing /inputs/generic-coverage.xml', 'QUALITY GATE STATUS: PASSED']
        variants = [
            (log, 0, 0, b'OK\nQualified123\n'),
            (log[:-1] + ['QUALITY GATE STATUS: FAILED'], 1, 0, b'ERROR\nQualified123\n'),
            (['HTTP 401: token is invalid'], 1, 21, b''),
            (log[:3] + log[4:], 0, 22, b''),
            (log[:2] + log[3:], 0, 22, b''),
            (log[:1] + log[2:], 0, 22, b''),
            (log[1:], 0, 22, b''),
            (log + ['Coverage data ignored for 2 unknown files'], 0, 22, b''),
        ]
        for original, other in (
            ('/inputs/coverage.xml', '/inputs/generic-coverage.xml'),
            ('/inputs/generic-coverage.xml', '/other/generic-coverage.xml'),
            ('/inputs/coverage.xml', '/inputs/extra-coverage.xml'),
            ('/inputs/generic-coverage.xml', '/inputs/extra-generic-coverage.xml'),
        ):
            variants.append(([line.replace(original, other) for line in log], 0, 22, b''))
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'inputs').mkdir()
            (root / 'scan/scanner').mkdir(parents=True)
            (root / 'inputs' / coverage.GENERIC_REPORT).touch()
            (root / 'scan/scanner/report-task.txt').write_text('ceTaskId=Qualified123\n')
            scanner = root / 'fake-scanner'
            scanner.write_text('#!/bin/sh\ncat "$1"\nexit "$2"\n')
            scanner.chmod(0o700)
            entry = (sandbox.SCAN_ENTRY.replace('/scan/', f'{root}/scan/')
                     .replace('/opt/sonar-scanner/bin/sonar-scanner', str(scanner))
                     .replace('[ -f /inputs/', f'[ -f {root}/inputs/'))
            for lines, scanner_status, expected_status, expected_output in variants:
                with self.subTest(log=lines):
                    result = root / 'result.log'
                    result.write_text('\n'.join(lines) + '\n')
                    status, stdout, stderr = capture(['/bin/sh', '-ec', entry, 'fixture', str(result), str(scanner_status)],
                                                     cwd=root, env={'PATH': '/usr/bin:/bin'},
                                                     payload=b'scanner-sentinel\n', limit=1024)
                    self.assertEqual(status, expected_status)
                    self.assertEqual(stdout, expected_output)
                    self.assertEqual(stderr, b'')

    def test_attached_stdout_and_stderr_share_output_bound(self):
        command = [sys.executable, '-c',
                   'import os; os.write(1, b"o" * 256); os.write(2, b"e" * 256)']
        with self.assertRaisesRegex(PublishError, 'output limit'):
            capture(command, cwd=Path.cwd(), env={}, limit=400)

    def test_container_removed_even_if_attached_output_fails(self):
        store = Mock(spec=sandbox.Store)
        store.invoke.side_effect = PublishError('output limit')
        store.require.return_value = b''
        with self.assertRaises(PublishError):
            sandbox.Store.run(store, 'image', ['--network=none'], ['-ec', 'unused'],
                              limit=8, timeout=1)
        store.require.assert_any_call('rm', '--force', '--ignore', 'sonar-publisher', timeout=45)
        store.require.assert_any_call('ps', '--all', '--quiet')

    def test_a_failed_copy_of_the_tree_stops_the_measurement(self):
        store = Mock()
        store.run.return_value = (0, coverage.REPORT_HEADER + b'<coverage><packages><package><classes/></package></packages></coverage>', b'')
        sandbox.measure(store, Path('/source'), Path('/inputs'), Mock(suite_jobs=Mock(return_value=[('tests', 'tests', 'test core.py')])))
        entry = store.run.call_args.args[2]
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            tools, scratch_root, source_root = root / 'bin', root / 'measure', root / 'src'
            tools.mkdir()
            scratch_root.mkdir()
            source_root.mkdir()
            # Reading the tree fails; anything else, including a pipe's extracting end, succeeds.
            (tools / 'tar').write_text('#!/bin/sh\ncase "$*" in *-cf*) exit 2;; esac\nexit 0\n')
            (tools / 'python').write_text(f'#!/bin/sh\ntouch {root}/suites-ran\n')
            for tool in tools.iterdir():
                tool.chmod(0o755)
            script = re.sub(r'/measure(?=[/\s])', str(scratch_root), entry[1])
            script = re.sub(r'/src(?=[/\s])', str(source_root), script)
            # The container's script ends by killing every process of its user. `kill` is a shell
            # builtin that no PATH stub replaces, so the line goes before the script runs here.
            signal_all = 'kill -KILL -1 2>/dev/null || :'
            self.assertEqual(script.count(signal_all), 1)
            script = script.replace(signal_all, ':')
            self.assertNotIn('kill', script)
            try:
                status = capture(['/bin/sh', '-ec', script, *entry[2:]], cwd=root,
                                 env={'PATH': f'{tools}:/usr/bin:/bin'}, limit=65536)[0]
            finally:
                capture(['/bin/chmod', '-R', 'u+w', str(root)], cwd=root, env={}, limit=4096)
            self.assertEqual(status, 2)
            self.assertFalse((root / 'suites-ran').exists())

    def test_coverage_has_no_writable_host_mount_or_token(self):
        store = Mock()
        store.run.return_value = (0, coverage.REPORT_HEADER + b'<coverage><packages><package><classes/></package></packages></coverage>', b'')
        suite = 'test core.py'
        wheel = Mock(suite_jobs=Mock(return_value=[('tests', 'tests', suite)]))
        sandbox.measure(store, Path('/source'), Path('/inputs'), wheel)
        args, options = store.run.call_args
        self.assertIn('--network=none', args[1])
        self.assertIn('--tmpfs=/measure:rw,exec,nosuid,nodev,size=512m,mode=1777', args[1])
        # Temporary files use the sticky /tmp, as on the runner, not the world-writable /measure.
        self.assertIn('--env=TMPDIR=/tmp', args[1])
        self.assertNotIn('--env=TMPDIR=/measure', args[1])
        # The suites run unprivileged, as on the hosted runner, with private scratch only.
        self.assertIn('--userns=keep-id:uid=1000,gid=1000', args[1])
        self.assertEqual(options['user'], '1000:1000')
        self.assertIn('--tmpfs=/tmp:rw,nosuid,nodev,size=256m,mode=1777', args[1])
        self.assertIn('--tmpfs=/dev/shm:rw,nosuid,nodev,noexec,size=64m,mode=1777', args[1])
        # The passwd home is private and user-owned, as the runner's is, not the read-only tree.
        self.assertIn('--passwd-entry=measure:*:$UID:$GID:measure:/home/measure:/bin/sh', args[1])
        self.assertIn('--tmpfs=/home/measure:rw,nosuid,nodev,noexec,size=128m,mode=0700,U', args[1])
        # The suites run from a copy in a private, user-owned tmpfs directly under the root-owned /:
        # code that pins its own checkout refuses a copy under the world-writable /measure.
        self.assertIn('--tmpfs=/src:rw,exec,nosuid,nodev,size=256m,mode=0700,U', args[1])
        script = args[2][1]
        self.assertIn('tar -C /src/work -xf /measure/tree.tar', script)
        self.assertIn('chmod -R a-w /src/work', script)
        self.assertIn('cd /src/work', script)
        self.assertNotIn('/measure/home/work', script)
        # HOME is still /measure/home (mounts()), so the script creates it: oc-sandbox resolves its
        # default sandbox directory under HOME and refuses to run if that cannot be resolved.
        self.assertIn('mkdir /measure/home /src/work', script)
        self.assertIn('--env=HOME=/measure/home', args[1])
        self.assertEqual([arg for arg in args[1] if arg.startswith('--network')], ['--network=none'])
        self.assertEqual(options['timeout'], sandbox.MEASURE_TIMEOUT)
        self.assertIn('/source:/work:ro,Z', args[1])
        mounts = [arg for arg in args[1] if ':ro,Z' in arg]
        self.assertEqual(mounts, ['/source:/work:ro,Z', '/inputs:/inputs:ro,Z'])
        self.assertNotIn('payload', options)
        self.assertNotIn('SONAR_TOKEN', ' '.join(args[1] + args[2]))
        self.assertNotIn(suite, args[2][1])
        self.assertEqual(args[2][3:], ['tests', 'tests', suite])
        wheel.suite_jobs.assert_called_once_with(Path('/source'))

    def test_reports_of_several_containers_merge_under_the_checks_of_one(self):
        anything = lambda name: True  # noqa: E731

        def report(*names):
            return (coverage.REPORT_HEADER + b'<coverage><packages><package><classes>'
                    + b''.join(f'<class filename="{name}"><lines><line number="1" hits="1"/></lines></class>'.encode()
                               for name in names) + b'</classes></package></packages></coverage>')

        merged = coverage.merge_reports([report('a.py'), report('b.py'), report('c.py', 'd.py')], [anything] * 3)
        self.assertTrue(merged.startswith(coverage.REPORT_HEADER))
        self.assertEqual([entry.get('filename') for entry in coverage.parse_report(merged).iter('class')],
                         ['a.py', 'b.py', 'c.py', 'd.py'])
        with TemporaryDirectory() as tree:
            for name in 'abcd':
                (Path(tree) / f'{name}.py').write_text('x = 1\n')
            measured = ({f'{name}.py' for name in 'abcd'}, set())
            self.assertEqual(sorted(coverage.canonical_report(merged, Path(tree), measured, ()).metrics),
                             ['a.py', 'b.py', 'c.py', 'd.py'])
            # A file that two containers both report is refused, as one report holding it twice is.
            twice = coverage.merge_reports([report('a.py', 'b.py'), report('b.py')], [anything] * 2)
            with self.assertRaisesRegex(PublishError, 'exactly the measured files'):
                coverage.canonical_report(twice, Path(tree), ({'a.py', 'b.py'}, set()), ())
        # A single report is returned as the checks leave it, and a bad later one is refused like a bad first one.
        self.assertEqual([entry.get('filename') for entry in coverage.parse_report(
            coverage.merge_reports([report('a.py')], [anything])).iter('class')], ['a.py'])
        for name, bad, error in (
            ('no header', b'<coverage/>', 'missing framing'),
            ('declaration', coverage.REPORT_HEADER + b'<!DOCTYPE x><coverage/>', 'forbidden declaration'),
            ('malformed', coverage.REPORT_HEADER + b'<coverage>', 'malformed'),
            ('wrong root', coverage.REPORT_HEADER + b'<other><packages><package><classes/></package></packages></other>', 'root is not coverage'),
        ):
            with self.subTest(name), self.assertRaisesRegex(PublishError, error):
                coverage.merge_reports([report('a.py'), bad], [anything] * 2)
        with self.assertRaisesRegex(PublishError, 'exactly the measured files'):
            coverage.merge_reports([coverage.REPORT_HEADER + b'<coverage><packages/></coverage>', report('a.py')], [anything] * 2)
        with patch.object(coverage, 'REPORT_LIMIT', len(report('a.py'))), \
                self.assertRaisesRegex(PublishError, 'exceeds the report limit'):
            coverage.merge_reports([report('a.py'), report('b.py')], [anything] * 2)

    def test_each_container_may_report_only_its_own_files(self):
        def report(*names):
            return (coverage.REPORT_HEADER + b'<coverage><packages><package><classes>'
                    + b''.join(f'<class filename="{name}"/>'.encode() for name in names)
                    + b'</classes></package></packages></coverage>')

        accepts = [lambda name: name.startswith('root/'), lambda name: name.startswith('own/')]
        merged = coverage.merge_reports([report('root/a.py'), report('own/b.py')], accepts)
        self.assertEqual([entry.get('filename') for entry in coverage.parse_report(merged).iter('class')],
                         ['root/a.py', 'own/b.py'])
        for name, outputs, index in (
            ('the second container adds a file of the first', [report('root/a.py'), report('own/b.py', 'root/new.py')], 2),
            ('the first container reports a file of the second', [report('root/a.py', 'own/b.py'), report('own/c.py')], 1),
            ('a class without a name', [report('root/a.py'), report('own/b.py').replace(b'filename="own/b.py"', b'')], 2),
        ):
            with self.subTest(name), self.assertRaisesRegex(
                    PublishError, f'container {index} reported a file that is not its own'):
                coverage.merge_reports(outputs, accepts)

    def test_measurement_runs_every_measured_suite_and_includes_every_package(self):
        store = Mock()
        store.run.return_value = (0, coverage.REPORT_HEADER + b'<coverage><packages><package><classes/></package></packages></coverage>', b'')
        with TemporaryDirectory() as tree:
            sandbox.measure(store, Path(tree), Path('/inputs'), wheel)
            # Without a package's own suites: one container, the root suites, on the root image.
            self.assertEqual(store.run.call_count, 1)
            self.assertEqual(store.run.call_args.args[0], sandbox.PYTHON)
            self.assertEqual(store.run.call_args.args[2][3:],
                             [word for suite in wheel.SUITES for word in ('tests', 'tests', suite)])
            self.assertEqual([call.args[:2] for call in store.require.call_args_list], [('pull', '--quiet')])
            self.assertEqual(store.require.call_args.args[2], sandbox.PYTHON)

    def test_single_container_refuses_files_owned_by_another_group(self):
        store = Mock()
        with TemporaryDirectory() as tree:
            for name in ('tools/dashboard/box.py', 'docs/x.py'):
                with self.subTest(name):
                    output = (coverage.REPORT_HEADER + b'<coverage><packages><package><classes>'
                              + f'<class filename="{name}"/>'.encode()
                              + b'</classes></package></packages></coverage>')
                    store.run.return_value = (0, output, b'')
                    with self.assertRaisesRegex(PublishError, 'not its own'):
                        sandbox.measure(store, Path(tree), Path('/inputs'), wheel)

    def test_invalid_suite_inventory_is_a_publisher_error(self):
        store = Mock()
        for error in (ValueError('link'), OSError('unreadable')):
            with self.subTest(error=type(error).__name__), patch.object(wheel, 'suite_jobs', side_effect=error), \
                    self.assertRaisesRegex(PublishError, 'Could not list package suites'):
                sandbox.measure(store, Path('/missing'), Path('/inputs'), wheel)
        store.require.assert_not_called()

    def test_a_package_own_suites_run_in_their_own_container_and_the_reports_are_merged(self):
        def report(name):
            return (coverage.REPORT_HEADER + b'<coverage><packages><package><classes>'
                    + f'<class filename="{name}"/>'.encode() + b'</classes></package></packages></coverage>')

        store = Mock()
        store.run.side_effect = [(0, report('oc_bridge_merge.py'), b''), (0, report('tools/dashboard/b.py'), b'')]
        with TemporaryDirectory() as tree:
            (Path(tree) / 'tools/dashboard/tests').mkdir(parents=True)
            (Path(tree) / 'tools/dashboard/tests/test_box.py').write_text('')
            merged = sandbox.measure(store, Path(tree), Path('/inputs'), wheel)
        root, own = store.run.call_args_list
        self.assertEqual((root.args[0], own.args[0]), (sandbox.PYTHON, sandbox.PYTHON_OWN))
        self.assertEqual(root.args[2][3:], [word for suite in wheel.SUITES for word in ('tests', 'tests', suite)])
        self.assertEqual(own.args[2][3:], ['tools/dashboard/tests', '.', 'test_*.py'])
        self.assertEqual(root.args[2][:3], own.args[2][:3])
        # The later --env wins: the own container reads its own settings, with every other option the same.
        self.assertEqual(root.args[1].count('--env=COVERAGE_RCFILE=/inputs/coverage.ini'), 1)
        self.assertEqual(own.args[1], [*root.args[1], '--env=COVERAGE_RCFILE=/inputs/own.ini'])
        self.assertEqual([call.args[2] for call in store.require.call_args_list if call.args[0] == 'pull'],
                         [sandbox.PYTHON, sandbox.PYTHON_OWN])
        for call in (root, own):
            self.assertEqual(call.kwargs['timeout'], sandbox.MEASURE_TIMEOUT)
        names = [entry.get('filename') for entry in coverage.parse_report(merged).iter('class')]
        self.assertEqual(names, ['oc_bridge_merge.py', 'tools/dashboard/b.py'])
        # A container that reports a file of the other one is refused, whichever it is.
        for name, first, second in (
            ('root reports a package of the own suites', 'tools/dashboard/a.py', 'tools/dashboard/b.py'),
            ('own reports a root file', 'oc_bridge_merge.py', 'oc_claude/new.py'),
            ('own reports a test file', 'oc_bridge_merge.py', 'tools/dashboard/tests/test_a.py'),
            ('own reports a file nothing measures', 'oc_bridge_merge.py', 'docs/x.py'),
            ('root reports a file nothing measures', 'docs/x.py', 'tools/dashboard/b.py'),
        ):
            store.run.side_effect = [(0, report(first), b''), (0, report(second), b'')]
            with self.subTest(name), TemporaryDirectory() as tree:
                (Path(tree) / 'tools/dashboard/tests').mkdir(parents=True)
                (Path(tree) / 'tools/dashboard/tests/test_box.py').write_text('')
                with self.assertRaisesRegex(PublishError, 'not its own'):
                    sandbox.measure(store, Path(tree), Path('/inputs'), wheel)
        # A failing own container fails the measurement, naming its status.
        store.run.side_effect = [(0, report('oc_bridge_merge.py'), b''), (3, b'', b'')]
        with TemporaryDirectory() as tree:
            (Path(tree) / 'tools/dashboard/tests').mkdir(parents=True)
            (Path(tree) / 'tools/dashboard/tests/test_box.py').write_text('')
            with self.assertRaisesRegex(PublishError, r'container exit 3'):
                sandbox.measure(store, Path(tree), Path('/inputs'), wheel)

    def test_the_images_are_pinned_by_digest_and_the_own_one_can_measure_branches_by_monitoring(self):
        self.assertRegex(sandbox.PYTHON, r'^docker\.io/library/python:3\.12-bookworm@sha256:[0-9a-f]{64}$')
        # Coverage.py 7.11 measures branches through sys.monitoring only from Python 3.14.
        self.assertRegex(sandbox.PYTHON_OWN, r'^docker\.io/library/python:3\.14\.\d+-bookworm@sha256:[0-9a-f]{64}$')
        self.assertNotEqual(sandbox.PYTHON, sandbox.PYTHON_OWN)

    def test_measurement_inputs_write_the_settings_of_each_container(self):
        with TemporaryDirectory() as directory:
            data = b'wheel'
            with patch.object(wheel, 'WHEEL_HASH', sha256(data).hexdigest()):
                sandbox.measurement_inputs(Path(directory), wheel, data)
            root = (Path(directory) / 'coverage.ini').read_text()
            own = (Path(directory) / 'own.ini').read_text()
        self.assertEqual((root, own), (wheel.coverage_config('root'), wheel.coverage_config('own')))
        include, _, omit = root.split('include =\n')[1].partition('omit =\n')
        self.assertEqual(include.split(), list(wheel.INCLUDE))
        # The root container leaves a package of own suites to the other one, and both leave out the tests.
        self.assertEqual(omit.split(), [*wheel.OMIT, *wheel.OWN_INCLUDE])
        include, _, omit = own.split('include =\n')[1].partition('omit =\n')
        self.assertEqual((include.split(), omit.split()), (list(wheel.OWN_INCLUDE), list(wheel.OMIT)))

    def test_the_measurement_script_runs_each_job_from_its_start_directory_without_globbing_the_pattern(self):
        store = Mock()
        store.run.return_value = (0, coverage.REPORT_HEADER + b'<coverage><packages><package><classes/></package></packages></coverage>', b'')
        jobs = [('tests', 'tests', 'test core.py'), ('tools/own/tests', '.', 'test_*.py'),
                ('tests', 'tests', 'test_other.py')]
        sandbox.measure(store, Path('/source'), Path('/inputs'),
                        Mock(suite_jobs=Mock(return_value=[('tests', 'tests', 'unused.py')])))
        # The script, run here with these jobs: the own one is as the second container would get it.
        entry = [*store.run.call_args.args[2][:3], *(word for job in jobs for word in job)]
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            tools, scratch_root, source_root = root / 'bin', root / 'measure', root / 'src'
            tools.mkdir()
            scratch_root.mkdir()
            source_root.mkdir()
            # The copied tree holds a file that the pattern `test_*.py` matches, were the shell to expand it.
            (tools / 'tar').write_text('#!/bin/sh\nprev=\nfor a; do [ "$a" = . ] && touch "$prev"; prev=$a; done\n'
                                       'case "$*" in *-xf*) touch "$2/test_a.py";; esac\n')
            (tools / 'python').write_text('#!/bin/sh\nmkdir -p "$3/bin"\ncp "$0.log" "$3/bin/python"\n')
            (tools / 'python.log').write_text(f'#!/bin/sh\nprintf "%s|" "$@" >>{root}/calls\nstat -c %a test_a.py >>{root}/calls\n')
            for tool in tools.iterdir():
                tool.chmod(0o755)
            script = re.sub(r'/measure(?=[/\s])', str(scratch_root), entry[1])
            script = re.sub(r'/src(?=[/\s])', str(source_root), script)
            script = script.replace('kill -KILL -1 2>/dev/null || :', ':')
            try:
                capture(['/bin/sh', '-ec', script, *entry[2:]], cwd=root,
                        env={'PATH': f'{tools}:/usr/bin:/bin'}, limit=65536)
            finally:
                capture(['/bin/chmod', '-R', 'u+w', str(root)], cwd=root, env={}, limit=4096)
            lines = [line.split('|') for line in (root / 'calls').read_text().splitlines()]
        calls, modes = [line[:-1] for line in lines], [line[-1] for line in lines]
        runs = [call[call.index('discover'):] for call in calls if 'discover' in call]
        self.assertEqual(runs, [
            ['discover', '-s', 'tests', '-t', 'tests', '--pattern=test core.py'],
            ['discover', '-s', 'tools/own/tests', '-t', '.', '--pattern=test_*.py'],
            ['discover', '-s', 'tests', '-t', 'tests', '--pattern=test_other.py']])
        # The tree is write-protected for the root suites; a package's own suites, which copy the tree and
        # write beside themselves, get a writable one.
        self.assertEqual([mode for call, mode in zip(calls, modes) if 'discover' in call], ['444', '644', '644'])
        # Every run and the report that follows are made by the private environment's interpreter.
        self.assertEqual([call[0] for call in calls if 'discover' in call], ['-IB'] * 3)
        self.assertEqual(calls[-1][:3], ['-IB', '/inputs/measure.py', 'xml'])

    def test_store_runs_as_root_unless_told_otherwise(self):
        store = Mock(flags=['podman'])
        store.invoke.return_value = (0, b'', b'')
        store.require.return_value = b''
        for kwargs, expected in (({}, '--user=0'), ({'user': '1000:1000'}, '--user=1000:1000')):
            with self.subTest(kwargs=kwargs):
                sandbox.Store.run(store, 'image', [], ['-ec', 'true'], limit=8, timeout=1, **kwargs)
                options = store.invoke.call_args.args
                self.assertEqual([arg for arg in options if arg.startswith('--user=')], [expected])

    def test_measurement_image_is_a_pinned_debian_python(self):
        self.assertRegex(sandbox.PYTHON,
                         r'^docker\.io/library/python:3\.12-bookworm@sha256:[0-9a-f]{64}$')

    def test_generic_measurement_stages_empty_private_rootless_mounts_overrides(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            home = root / 'home'
            home.mkdir(mode=0o700)
            store = SimpleNamespace(env={'HOME': str(home), 'XDG_CONFIG_HOME': str(home)})
            sandbox.measurement_mounts(store)
            for relative in ('.config/containers/mounts.conf', 'containers/mounts.conf'):
                path = home / relative
                self.assertEqual(path.read_bytes(), b'')
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
            self.assertEqual(set(root.iterdir()), {home})

    def test_generic_measurement_writes_one_override_for_a_shared_config_path(self):
        with TemporaryDirectory() as directory:
            home = Path(directory) / 'home'
            home.mkdir(mode=0o700)
            shared = home / '.config'
            store = SimpleNamespace(env={'HOME': str(home), 'XDG_CONFIG_HOME': str(shared)})
            sandbox.measurement_mounts(store)
            self.assertEqual(list(home.rglob('mounts.conf')), [shared / 'containers' / 'mounts.conf'])

    def test_non_scanner_store_calls_have_no_ambient_credentials_or_candidate_arguments(self):
        with TemporaryDirectory() as directory, patch.dict(os.environ, {'SONAR_TOKEN': 'synthetic-token'}):
            parent = Path(directory)
            root, runtime = parent / 'private', parent / 'runtime'
            root.mkdir(mode=0o700)
            runtime.mkdir(mode=0o700)
            store = sandbox.Store(root, runtime)
            commands = []

            def capture_store(command, *, env, cwd, **limits):
                self.assertEqual(cwd, root)
                self.assertNotIn('SONAR_TOKEN', env)
                self.assertNotIn('payload', limits)
                self.assertEqual(Path(env['REGISTRY_AUTH_FILE']).read_bytes(), b'{"auths":{}}\n')
                args = command[len(store.flags):]
                commands.append(args)
                output = f'{root}/graph|{runtime}/run|vfs|true\n'.encode() if args[0] == 'info' else b''
                return 0, output, b''

            try:
                with patch.object(sandbox, 'capture', side_effect=capture_store):
                    store.verify()
                    store.require('pull', '--quiet', sandbox.SCANNER, timeout=300)
                    store.cleanup()
            finally:
                store.release()
            self.assertEqual([args[0] for args in commands], ['info', 'pull', 'rm', 'ps', 'rmi', 'images', 'unshare'])
            self.assertEqual(commands[1], ['pull', '--quiet', sandbox.SCANNER])

    def test_only_active_measurement_configures_mounts_before_store_verification(self):
        for active in (False, True):
            with self.subTest(active=active), TemporaryDirectory() as directory:
                root = Path(directory)
                runtime = root / 'runtime'
                runtime.mkdir(mode=0o700)
                operations = []
                inner = Mock(verify=Mock(side_effect=lambda: operations.append('verify')))
                with patch.object(sandbox, 'owner_directory'), \
                        patch.object(sandbox.tempfile, 'mkdtemp', return_value=str(runtime)), \
                        patch.object(sandbox, 'Store', return_value=inner), \
                        patch.object(sandbox, 'measurement_mounts', side_effect=lambda store: operations.append('mounts')):
                    with sandbox.private_store(root / 'owned', generic_measurement=active) as store:
                        self.assertIs(store, inner)
                self.assertEqual(operations, ['mounts', 'verify'] if active else ['verify'])
                inner.cleanup.assert_called_once_with()

    def test_generic_measurement_refuses_to_take_a_statement_free_python_name(self):
        cohort = coverage.GenericCohort(('empty.py',), (), None)
        with patch.object(coverage, 'GENERIC_COHORTS', (cohort,)), \
                patch.object(cloud, 'download', side_effect=AssertionError('downloaded')):
            with self.assertRaisesRegex(PublishError, 'overlaps Python coverage'):
                sandbox.measure_checkout(None, None, None, (set(), {'empty.py'}))

    def test_scanner_rejects_unexpected_unsafe_or_changed_inputs(self):
        for variant in ('extra', 'symlink', 'hard link', 'digest', 'directory before', 'directory during'):
            with self.subTest(variant=variant), TemporaryDirectory() as directory:
                root = Path(directory)
                inputs = root / 'inputs'
                inputs.mkdir(mode=0o700)
                report = inputs / 'coverage.xml'
                report.write_bytes(b'canonical fixture')
                hashes = {'coverage.xml': sha256(report.read_bytes()).hexdigest()}
                if variant == 'extra':
                    (inputs / 'unexpected').touch()
                if variant == 'symlink':
                    target = root / 'other'
                    report.replace(target)
                    report.symlink_to(target)
                if variant == 'hard link':
                    os.link(report, root / 'link')
                if variant == 'digest':
                    report.write_bytes(b'changed')
                initial = sandbox.scanner_input

                def check_then_change(*args):
                    result = initial(*args)
                    (inputs / 'changed-during-check').touch()
                    return result

                owner = sandbox.owner_directory
                with patch.object(sandbox, 'owner_directory', side_effect=(lambda *_args, **_kwargs: root.stat())
                                  if variant == 'directory before' else owner), \
                        patch.object(sandbox, 'scanner_input', side_effect=check_then_change
                                     if variant == 'directory during' else initial):
                    with self.assertRaises(PublishError):
                        sandbox.scanner_inputs(inputs, hashes)

    def test_main_scanner_properties_omit_pull_request_arguments(self):
        props = sandbox.scanner_properties(checkout.Revision(HEAD, HEAD), cloud)
        self.assertFalse(any(option.startswith('sonar.pullrequest.') for option in props))
        self.assertIn('sonar.python.coverage.reportPaths=/inputs/coverage.xml', props)

    def test_scanner_token_goes_only_to_stdin(self):
        store = Mock()
        store.run.return_value = (0, f'OK\n{TASK}\n'.encode(), b'')
        secret = b'local-test-token-never-in-argv'
        got = sandbox.scanner(store, Path('/source'), Path('/inputs'), ['fixed=property'], secret)
        args, options = store.run.call_args
        self.assertEqual(got, ['OK', TASK])
        self.assertEqual(options['payload'], secret + b'\n')
        self.assertNotIn(secret.decode(), str(args))
        self.assertIn('/inputs:/inputs:ro,Z', args[1])
        self.assertIn('--tmpfs=/scan:rw,exec,nosuid,nodev,size=2g,mode=0700', args[1])
        self.assertIn('--env=HOME=/scan/home', args[1])
        self.assertIn('--env=TMPDIR=/scan', args[1])
        self.assertIn('--env=SONAR_USER_HOME=/scan/scanner-home', args[1])
        self.assertIn('--env=JAVA_TOOL_OPTIONS=-XX:ActiveProcessorCount=4 -Djava.io.tmpdir=/scan', args[1])
        self.assertIn('/scan/scanner/report-task.txt', args[2][1])

    def test_scanner_working_directory_matches_the_task_receipt_path(self):
        props = publish.scanner_properties(REVISION, cloud)
        self.assertIn('sonar.working.directory=/scan/scanner', props)


class BaselineTest(unittest.TestCase):
    def test_receipt_roundtrip_rejects_link_and_relaxed_permissions(self):
        with TemporaryDirectory() as directory:
            home = Path(directory)
            with state.state_directory(home) as (folder, fd):
                state.record_baseline(folder, fd, {'example': True})
                self.assertEqual(state.read_baseline(folder, fd), {'example': True})
                file = folder / 'main.json'
                file.chmod(0o644)
                with self.assertRaises(PublishError):
                    state.read_baseline(folder, fd)
                file.unlink()
                file.symlink_to(home / 'elsewhere')
                with self.assertRaises(OSError):
                    state.read_baseline(folder, fd)

    def test_publisher_baseline_must_hold_the_cores_and_only_measured_paths(self):
        identity = {'cores': ['oc_claude/*'], 'publisher': HEAD}
        remote = Mock()
        remote.latest_main.return_value = (ANALYSIS, BASE, SINCE)
        cores = {name: COUNTS for name in wheel.CORES}
        for name, measures, accepted in (
            ('cores and a package file', {**cores, 'oc_claude/text_turn.py': COUNTS}, True),
            ('a core missing', {'oc_controller.py': COUNTS, 'oc_claude/text_turn.py': COUNTS}, False),
            ('an unmeasured path', {**cores, 'examples/session_broker.py': COUNTS}, False),
        ):
            old = {'head': BASE, 'identity': identity, 'policy': {'gate': 1},
                   'result': {'analysis': ANALYSIS, 'measures': measures}}
            with self.subTest(name), patch.object(state, 'read_baseline', return_value=old):
                if accepted:
                    publish.verify_baseline(remote, checkout, REVISION, (None, None), identity, {'gate': 1})
                else:
                    with self.assertRaisesRegex(PublishError, 'measured files'):
                        publish.verify_baseline(remote, checkout, REVISION, (None, None), identity, {'gate': 1})

    def test_published_baseline_is_required_to_match_policy_revision_and_tools(self):
        identity = {'cores': [PATH], 'publisher': HEAD}
        old = {'head': BASE, 'identity': identity, 'policy': {'gate': 1},
               'result': {'analysis': ANALYSIS, 'measures': {PATH: COUNTS}}}
        remote = Mock()
        remote.latest_main.return_value = (ANALYSIS, BASE, SINCE)
        with patch.object(state, 'read_baseline', return_value=old), \
                patch.dict(wheel.CORES, {PATH: 'suite'}, clear=True), \
                patch.object(wheel, 'INCLUDE', (PATH,)):
            publish.verify_baseline(remote, checkout, REVISION, (None, None), identity, {'gate': 1})
            with self.assertRaises(PublishError):
                publish.verify_baseline(remote, checkout, REVISION, (None, None), identity, {'gate': 2})
            remote.latest_main.return_value = ('later-analysis', BASE, SINCE)
            with self.assertRaises(PublishError):
                publish.verify_baseline(remote, checkout, REVISION, (None, None), identity, {'gate': 1})


if __name__ == '__main__':
    unittest.main()
