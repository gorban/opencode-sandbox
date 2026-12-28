"""Test exact-revision admission and the publisher's untrusted boundaries."""

from contextlib import ExitStack, contextmanager, redirect_stdout
from datetime import datetime, timedelta, timezone
from hashlib import sha1, sha256
from copy import deepcopy
import inspect
from inspect import signature
from io import BytesIO, StringIO
import json
import shutil
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import time
import traceback
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools' / 'ci'))

import core_coverage as wheel
import sonar_c as native_c
import sonar_checkout as checkout
import sonar_cloud as cloud
import sonar_coverage as coverage
import sonar_exec
from sonar_exec import PublishError, capture
import sonar_go as go
import sonar_js as js
import sonar_http as http
import sonar_publish as publish
import sonar_sandbox as sandbox
import sonar_state as state


CE_TOKEN = b'synthetic-scanner-credential-12345'
BASE = 'a' * 40
HEAD = 'b' * 40
TASK = 'AaH_hkQkkJctEnst8Jf9'
ANALYSIS = 'f963b3df-c976-45f9-aa0e-ef912e10f1a6'
SINCE = datetime(2026, 11, 21, 19, 12, 1, tzinfo=timezone.utc)
REVISION = checkout.Revision(HEAD, BASE, 36, 'fix/readme', 'fork/opencode-sandbox')
COUNTS = {'lines_to_cover': 1, 'uncovered_lines': 0, 'conditions_to_cover': 2, 'uncovered_conditions': 1}
PATH = 'core.py'


def assert_context_refused(test, manager, reason):
    with ExitStack() as stack:
        test.assertRaisesRegex(PublishError, reason, stack.enter_context, manager)


class TrustAnchorTransportTest(unittest.TestCase):
    def setUp(self):
        opener = patch('urllib.request.OpenerDirector.open', side_effect=AssertionError('generic URL opener used'))
        opener.start()
        self.addCleanup(opener.stop)

    def test_pinned_wheel_uses_binary_mode_only(self):
        class WheelResponse(BytesIO):
            status = 200

        for pinned_url in (wheel.WHEEL, sandbox.WHEEL_ROOT_X86_64):
            with self.subTest(url=pinned_url), patch.object(http, 'HTTPSConnection', create=True) as connect:
                connect.return_value.getresponse.return_value = WheelResponse(b'wheel')
                self.assertEqual(http.request(pinned_url, 300_000, 'wheel'), b'wheel')
                connect.assert_called_once_with('files.pythonhosted.org', timeout=12)
                request = connect.return_value.request.call_args
                self.assertEqual(request.args, ('GET', urlsplit(pinned_url).path))
                self.assertNotIn('Accept', request.kwargs['headers'])
        for url, mode in (
            (wheel.WHEEL, 'api'),
            (wheel.WHEEL + '?changed=1', 'wheel'),
            (sandbox.WHEEL_ROOT_X86_64, 'api'),
            (sandbox.WHEEL_ROOT_X86_64 + '?changed=1', 'wheel'),
            ('https://files.pythonhosted.org/packages/other/coverage-7.11.0.whl', 'wheel'),
        ):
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
            with patch.object(coverage, 'GENERIC_COHORTS', ()), \
                    patch.object(checkout, 'resolve', return_value=REVISION), \
                    patch.object(checkout, 'checkout', return_value=(tree, {}, BASE)), \
                    patch.object(cloud, 'download', return_value=b'wheel'), \
                    patch.object(sandbox, 'measurement_inputs'), \
                    patch.object(sandbox, 'private_store', store), \
                    patch.object(sandbox, 'measure', return_value=raw), \
                    redirect_stdout(StringIO()), \
                    self.assertRaisesRegex(PublishError, 'core has no branch coverage data'):
                publish.publish(opts, root, (None, None), b'config')

    def test_requires_bounded_framing(self):
        self.assertEqual(coverage.REPORT_LIMIT, 8_000_000)
        oversized = coverage.REPORT_HEADER + (b'x' * coverage.REPORT_LIMIT)
        expected_size = len(oversized)
        with self.assertRaisesRegex(
            PublishError,
            rf'^Coverage output exceeds the report limit, {expected_size} of {coverage.REPORT_LIMIT} bytes$',
        ):
            coverage.parse_report(oversized)
        unframed = self.body.encode()
        with self.assertRaisesRegex(PublishError, r'^Coverage output has missing framing$'):
            coverage.canonical_report(unframed, self.source, ({PATH}, set()), {PATH})
        # A valid report just below the 8_000_000 limit passes both parse_report and merge_reports.
        prefix = coverage.REPORT_HEADER + b'<coverage><sources><source>'
        suffix = (
            b'</source></sources><packages><package><classes>'
            b'<class filename="a.py"><lines><line number="1" hits="1"/></lines></class>'
            b'</classes></package></packages></coverage>'
        )
        pad_len = coverage.REPORT_LIMIT - 1 - len(prefix) - len(suffix)
        near_limit = prefix + (b'a' * pad_len) + suffix
        self.assertEqual(len(near_limit), coverage.REPORT_LIMIT - 1)
        parsed = coverage.parse_report(near_limit)
        self.assertEqual(parsed.tag, 'coverage')
        merged = coverage.merge_reports([near_limit], [lambda _: True])
        self.assertLessEqual(len(merged), coverage.REPORT_LIMIT)

    def test_attended_publisher_stops_if_the_analyzed_tree_has_scanner_properties(self):
        opts = SimpleNamespace(head=HEAD, base=BASE, pr=None, publisher=HEAD, prepare_only=True)
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'sonar-project.properties').touch()
            with patch.object(coverage, 'GENERIC_COHORTS', ()), \
                    patch.object(checkout, 'resolve', return_value=REVISION), \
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
            measurement = root / sandbox.MEASUREMENT_SCRATCH
            self.assertEqual(measure.call_args.args[:3],
                             (root / 'source', measurement / 'tooling', measurement / sandbox.MEASURE_STORE))
            self.assertEqual(measure.call_args.kwargs['scanner_inputs'], (root / 'scan',))
            self.assertEqual(measure.call_args.kwargs['trusted_settings'], b'trusted shared settings')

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
        task_doc = ce_task()
        response = {'queue': [], 'current': task_doc}
        with patch.object(cloud, '_ce_component', return_value=response), \
                patch.object(cloud, '_ce_task', return_value={'task': task_doc}):
            self.assertEqual(cloud.task_snapshot(REVISION, TASK, SINCE, ce_credential=CE_TOKEN)[0], ANALYSIS)
            for key, value in [('pullRequest', '37'), ('branch', 'feature'), ('componentKey', 'other'),
                               ('submittedAt', '2026-11-21T19:10:00+0000'), ('id', 'another-task-01'),
                               ('status', 'FAILED')]:
                with self.subTest(key=key), patch.dict(task_doc, {key: value}):
                    with self.assertRaises(PublishError):
                        cloud.task_snapshot(REVISION, TASK, SINCE, ce_credential=CE_TOKEN)
            with patch.dict(response, {'queue': [{'id': 'another-task-01'}]}), self.assertRaises(PublishError):
                cloud.task_snapshot(REVISION, TASK, SINCE, ce_credential=CE_TOKEN)
            with patch.dict(response, {'current': {'id': 'another-task-01', 'componentKey': cloud.PROJECT, 'pullRequest': '36'}}), \
                    self.assertRaises(PublishError):
                cloud.task_snapshot(REVISION, TASK, SINCE, ce_credential=CE_TOKEN)

    def test_main_task_as_sonarqube_cloud_reports_it(self):
        # The task from the first main scan on 2026-12-01: Sonar leaves `branch` empty for main,
        # and the consumer refused it, so no baseline was kept.
        main = checkout.Revision(HEAD, HEAD)
        current = dict(ce_task(), pullRequest=None, branch=None)
        with patch.object(cloud, '_ce_component', return_value={'queue': [], 'current': current}), \
                patch.object(cloud, '_ce_task', return_value={'task': current}):
            self.assertEqual(cloud.task_snapshot(main, TASK, SINCE, ce_credential=CE_TOKEN)[0], ANALYSIS)
            for key, value in [('branch', 'main'), ('branch', 'feature'), ('pullRequest', '36'),
                               ('analysisId', '')]:
                with self.subTest(key=key, value=value), patch.dict(current, {key: value}):
                    if (key, value) == ('branch', 'main'):
                        self.assertEqual(cloud.task_snapshot(main, TASK, SINCE, ce_credential=CE_TOKEN)[0], ANALYSIS)
                    else:
                        with self.assertRaises(PublishError):
                            cloud.task_snapshot(main, TASK, SINCE, ce_credential=CE_TOKEN)

    @staticmethod
    def _tree_page(components, *, page=1, total=None, page_size=None, base_key=None):
        return {
            'baseComponent': {'key': cloud.PROJECT if base_key is None else base_key},
            'paging': {
                'pageIndex': page,
                'pageSize': cloud.METRIC_PAGE_SIZE if page_size is None else page_size,
                'total': len(components) if total is None else total,
            },
            'components': components,
        }

    @staticmethod
    def _tree_item(path, counts=None, *, key=None, qualifier='FIL', measures=None):
        if measures is None:
            measures = [] if counts is None else [{'metric': k, 'value': str(v)} for k, v in counts.items()]
        return {
            'key': f'{cloud.PROJECT}:{path}' if key is None else key,
            'qualifier': qualifier,
            'path': path,
            'measures': measures,
        }

    def test_scope_verification_requires_expected_file_but_allows_unchanged_absence(self):
        empty_tree = self._tree_page([])
        with patch.object(cloud, 'METRIC_LAG_WAIT', 0), patch.object(cloud, 'sonar', return_value=empty_tree):
            self.assertEqual(cloud.verify_metrics(REVISION, {PATH: COUNTS}, set()), {})
            with self.assertRaisesRegex(PublishError, 'did not index required file'):
                cloud.verify_metrics(REVISION, {PATH: COUNTS}, {PATH})
        item = self._tree_item(PATH, COUNTS)
        case = self._tree_page([item])
        with patch.object(cloud, 'METRIC_LAG_WAIT', 0), patch.object(cloud, 'sonar', return_value=case):
            self.assertEqual(cloud.verify_metrics(REVISION, {PATH: COUNTS}, {PATH}), {PATH: COUNTS})
            item['measures'][0]['value'] = '0'
            with self.assertRaisesRegex(PublishError, 'expected coverage counters'):
                cloud.verify_metrics(REVISION, {PATH: COUNTS}, {PATH})
        err = HTTPError('https://example.invalid', 500, 'server error', {}, None)
        try:
            with patch.object(cloud, 'sonar', side_effect=err), self.assertRaises(HTTPError):
                cloud.verify_metrics(REVISION, {PATH: COUNTS}, {PATH})
        finally:
            err.close()

    def _assert_metric_request(self, revision, **scope):
        page = self._tree_page([self._tree_item(PATH, COUNTS)])
        with patch.object(cloud, 'sonar', return_value=page) as api:
            self.assertEqual(cloud.verify_metrics(revision, {PATH: COUNTS}, {PATH}), {PATH: COUNTS})
        api.assert_called_once_with(
            'measures/component_tree', component='gorban_opencode-sandbox', qualifiers='FIL',
            metricKeys='lines_to_cover,uncovered_lines,conditions_to_cover,uncovered_conditions',
            ps=500, p=1, **scope)

    def test_metric_request_for_pull_request(self):
        self._assert_metric_request(REVISION, pullRequest=36)

    def test_metric_request_for_main(self):
        self._assert_metric_request(SimpleNamespace(number=None), branch='main')

    def test_duplicate_metric_path_across_pages(self):
        pages = [self._tree_page([self._tree_item(PATH, COUNTS)], page=i, total=2, page_size=1) for i in (1, 2)]
        with patch.object(cloud, 'METRIC_PAGE_SIZE', 1), patch.object(cloud, 'sonar', side_effect=pages), \
                self.assertRaisesRegex(PublishError, 'duplicate path'):
            cloud.verify_metrics(REVISION, {PATH: COUNTS}, {PATH})

    def test_batch_metrics_paging_duplicates_unexpected_files_and_lag_wait(self):
        paths = [f'pkg/f{i}.py' for i in range(4)]
        expected = {p: COUNTS for p in paths}
        pages = [
            self._tree_page([self._tree_item(paths[0], COUNTS), self._tree_item(paths[1], COUNTS)],
                            page=1, total=5, page_size=2),
            self._tree_page([self._tree_item(paths[2], COUNTS), self._tree_item('docs/note.md', None)],
                            page=2, total=5, page_size=2),
            self._tree_page([self._tree_item(paths[3], COUNTS)],
                            page=3, total=5, page_size=2),
        ]
        with patch.object(cloud, 'METRIC_PAGE_SIZE', 2), patch.object(cloud, 'sonar', side_effect=pages) as api:
            self.assertEqual(cloud.verify_metrics(REVISION, expected, set(paths)), expected)
        self.assertEqual(api.call_count, 3)
        self.assertEqual([c.kwargs['p'] for c in api.call_args_list], [1, 2, 3])
        self.assertEqual(api.call_args_list[0].args, ('measures/component_tree',))
        self.assertEqual(api.call_args_list[0].kwargs['qualifiers'], 'FIL')

        # Unmeasured unexpected file (0% covered) allowed so ERROR PRs still publish; covered unexpected file refused.
        uncovered = {'lines_to_cover': 3, 'uncovered_lines': 3, 'conditions_to_cover': 2, 'uncovered_conditions': 2}
        covered = {'lines_to_cover': 3, 'uncovered_lines': 2, 'conditions_to_cover': 2, 'uncovered_conditions': 2}
        covered_branch = {'lines_to_cover': 3, 'uncovered_lines': 3, 'conditions_to_cover': 2, 'uncovered_conditions': 1}
        ok_extra = self._tree_page([self._tree_item(PATH, COUNTS), self._tree_item('new_dir/a.py', uncovered)])
        with patch.object(cloud, 'sonar', return_value=ok_extra):
            self.assertEqual(cloud.verify_metrics(REVISION, {PATH: COUNTS}, {PATH}), {PATH: COUNTS})
        for bad_extra in (covered, covered_branch):
            tree = self._tree_page([self._tree_item(PATH, COUNTS), self._tree_item('rogue.py', bad_extra)])
            with patch.object(cloud, 'sonar', return_value=tree), \
                    self.assertRaisesRegex(PublishError, 'unexpected covered file'):
                cloud.verify_metrics(REVISION, {PATH: COUNTS}, {PATH})

        # Missing branch metrics default to 0.
        no_branch = {'lines_to_cover': 4, 'uncovered_lines': 0, 'conditions_to_cover': 0, 'uncovered_conditions': 0}
        raw_item = self._tree_item(PATH, measures=[
            {'metric': 'lines_to_cover', 'value': '4'}, {'metric': 'uncovered_lines', 'value': '0'},
        ])
        with patch.object(cloud, 'sonar', return_value=self._tree_page([raw_item])):
            self.assertEqual(cloud.verify_metrics(REVISION, {PATH: no_branch}, {PATH}), {PATH: no_branch})

        # Required path missing from expected fails closed.
        with self.assertRaisesRegex(PublishError, 'not in expected'):
            cloud.verify_metrics(REVISION, {}, {PATH})

        # Bounded lag wait succeeds when tree settles, and fails closed when deadline expires.
        stale = self._tree_page([self._tree_item(PATH, uncovered)])
        fresh = self._tree_page([self._tree_item(PATH, COUNTS)])
        sleeps = []
        with patch.object(cloud, 'sonar', side_effect=[stale, fresh]), \
                patch.object(cloud.time, 'monotonic', side_effect=[0.0, 1.0]), \
                patch.object(cloud.time, 'sleep', side_effect=sleeps.append):
            self.assertEqual(cloud.verify_metrics(REVISION, {PATH: COUNTS}, {PATH}), {PATH: COUNTS})
        self.assertEqual(sleeps, [cloud.METRIC_LAG_INTERVAL])

        with patch.object(cloud, 'sonar', side_effect=[stale, stale]), \
                patch.object(cloud.time, 'monotonic', side_effect=[0.0, 1.0, 20.0]), \
                patch.object(cloud.time, 'sleep', side_effect=sleeps.append):
            with self.assertRaisesRegex(PublishError, 'expected coverage counters'):
                cloud.verify_metrics(REVISION, {PATH: COUNTS}, {PATH})

        # Fail-closed validation on malformed paging, truncation, overflow, duplicates, and bad measures.
        bad_cases = [
            ('not-a-dict', 'Invalid Sonar component tree response'),
            (self._tree_page([], base_key='wrong'), 'metadata'),
            ({'baseComponent': {'key': cloud.PROJECT}, 'paging': 'bad', 'components': []}, 'metadata'),
            (self._tree_page([], page=2), 'paging'),
            (self._tree_page([], page_size=10), 'paging'),
            (self._tree_page([], total=-1), 'paging'),
            (self._tree_page([], total=cloud.METRIC_PAGE_SIZE * cloud.MAX_METRIC_PAGES + 1), 'page limit'),
            ({**self._tree_page([]), 'components': 'bad'}, 'listing'),
            (self._tree_page([self._tree_item(PATH, COUNTS)], total=0), 'paging total'),
            (self._tree_page(['bad']), 'file entry'),
            (self._tree_page([self._tree_item(PATH, COUNTS, qualifier='DIR')]), 'file entry'),
            (self._tree_page([self._tree_item('', COUNTS)]), 'file identity'),
            (self._tree_page([self._tree_item(PATH, COUNTS, key='other:x')]), 'file identity'),
            (self._tree_page([self._tree_item(PATH, COUNTS), self._tree_item(PATH, COUNTS)]), 'duplicate path'),
            (self._tree_page([self._tree_item(PATH, measures='bad')]), 'malformed measures'),
            (self._tree_page([self._tree_item(PATH, measures=['bad'])]), 'malformed measure entry'),
            (self._tree_page([self._tree_item(PATH, measures=[{'metric': 'other', 'value': '1'}])]), 'invalid coverage measure'),
            (self._tree_page([self._tree_item(PATH, measures=[
                {'metric': 'lines_to_cover', 'value': '1'}, {'metric': 'lines_to_cover', 'value': '1'}])]), 'invalid coverage measure'),
            (self._tree_page([self._tree_item(PATH, measures=[{'metric': 'lines_to_cover', 'value': '-1'}])]), 'invalid coverage measure'),
            (self._tree_page([self._tree_item(PATH, measures=[{'metric': 'lines_to_cover', 'value': '1'}])]), 'incomplete coverage counters'),
            (self._tree_page([self._tree_item(PATH, measures=[
                {'metric': 'lines_to_cover', 'value': '1'}, {'metric': 'uncovered_lines', 'value': '2'}])]), 'inconsistent coverage counters'),
            (self._tree_page([self._tree_item(PATH, measures=[
                {'metric': 'lines_to_cover', 'value': '2'}, {'metric': 'uncovered_lines', 'value': '0'},
                {'metric': 'conditions_to_cover', 'value': '1'}, {'metric': 'uncovered_conditions', 'value': '2'}])]), 'inconsistent coverage counters'),
        ]
        for payload, pattern in bad_cases:
            with self.subTest(pattern=pattern), patch.object(cloud, 'sonar', return_value=payload):
                with self.assertRaisesRegex(PublishError, pattern):
                    cloud.verify_metrics(REVISION, {PATH: COUNTS}, {PATH})

        # Changing total mid-pagination fails closed.
        drift = [
            self._tree_page([self._tree_item(paths[0], COUNTS)], page=1, total=2, page_size=1),
            self._tree_page([self._tree_item(paths[1], COUNTS)], page=2, total=3, page_size=1),
        ]
        with patch.object(cloud, 'METRIC_PAGE_SIZE', 1), patch.object(cloud, 'sonar', side_effect=drift):
            with self.assertRaisesRegex(PublishError, 'total changed during pagination'):
                cloud.verify_metrics(REVISION, {paths[0]: COUNTS, paths[1]: COUNTS}, {paths[0], paths[1]})

        # Truncated second page (empty components before total reached) fails closed.
        short = [
            self._tree_page([self._tree_item(paths[0], COUNTS)], page=1, total=2, page_size=1),
            self._tree_page([], page=2, total=2, page_size=1),
        ]
        with patch.object(cloud, 'METRIC_PAGE_SIZE', 1), patch.object(cloud, 'sonar', side_effect=short):
            with self.assertRaisesRegex(PublishError, 'does not match paging total'):
                cloud.verify_metrics(REVISION, {paths[0]: COUNTS}, {paths[0]})

        # Server dribbling fewer than pageSize items per page until MAX_METRIC_PAGES fails closed.
        dribble = [self._tree_page([self._tree_item(paths[0], COUNTS)], page=1, total=2, page_size=2)]
        with patch.object(cloud, 'METRIC_PAGE_SIZE', 2), patch.object(cloud, 'MAX_METRIC_PAGES', 1), \
                patch.object(cloud, 'sonar', side_effect=dribble):
            with self.assertRaisesRegex(PublishError, 'does not match paging total'):
                cloud.verify_metrics(REVISION, {paths[0]: COUNTS}, {paths[0]})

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

    def test_bootstrap_imports_coverage_from_the_reviewed_staged_modules(self):
        checkout_root = Path(__file__).resolve().parents[1]
        code = '''
import sys
from pathlib import Path
from types import SimpleNamespace

checkout, staging = map(Path, sys.argv[1:3])
active = sys.argv[3] == 'active'
sys.path.insert(0, str(checkout / 'tools' / 'ci'))
import sonar_publish

assert 'sonar_coverage' not in sys.modules
def read_blob(repo, _, path):
    data = (repo / path).read_bytes()
    if not active and path == 'tools/ci/sonar_coverage.py':
        data += b'\\nGENERIC_COHORTS = ()\\n'
    return data

sonar_publish.publisher_blob = read_blob
config = sonar_publish.stage_modules(staging, SimpleNamespace(checkout=checkout, publisher='a' * 40))
coverage = sys.modules['sonar_coverage']
assert Path(coverage.__file__).parent == staging
if active:
    assert config is None and len(coverage.generic_paths()) == 19
    assert len(coverage.generic_asset_digests()) == 7
else:
    assert config == (checkout / '.sonarcloud.properties').read_bytes() + (
        b'\\nsonar.sca.enabled=false\\nsonar.scm.exclusions.disabled=true\\n'
    )
'''
        for mode in ('active', 'legacy'):
            with self.subTest(mode=mode), TemporaryDirectory(prefix='publisher-bootstrap-') as directory:
                status, _out, errors = capture([sys.executable, '-IB', '-c', code, str(checkout_root), directory, mode],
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
        store.remove_container.side_effect = lambda: sandbox.Store.remove_container(store)
        with self.assertRaises(PublishError):
            sandbox.Store.run(store, 'image', ['--network=none'], ['-ec', 'unused'],
                              limit=8, timeout=1)
        self.assertEqual(store.require.call_args_list, [
            call('rm', '--force', '--ignore', 'sonar-publisher', timeout=45, label='container_remove'),
            call('ps', '--all', '--quiet', label='container_remove')])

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
        limit = len(report('a.py'))
        with patch.object(coverage, 'REPORT_LIMIT', limit), \
                self.assertRaisesRegex(PublishError, rf'^Coverage output exceeds the report limit, \d+ of {limit} bytes$'):
            coverage.merge_reports([report('a.py'), report('b.py')], [anything] * 2)

    def test_merge_discards_report_indentation_before_enforcing_the_combined_limit(self):
        def report(name):
            return coverage.REPORT_HEADER + f'''<coverage>
          <sources><source>.</source></sources>
          <packages><package><classes>
            <class filename="{name}"><lines><line number="1" hits="1"/></lines></class>
          </classes></package></packages>
        </coverage>'''.encode()

        outputs = [report('root.py'), report('dashboard.py')]
        with patch.object(coverage, 'REPORT_LIMIT', max(map(len, outputs)) + 32):
            merged = coverage.merge_reports(outputs, [lambda _: True] * 2)
            parsed = coverage.parse_report(merged)

        self.assertEqual(parsed.findtext('./sources/source'), '.')
        self.assertEqual([entry.get('filename') for entry in parsed.iter('class')],
                         ['root.py', 'dashboard.py'])
        self.assertEqual([line.attrib for line in parsed.iter('line')],
                         [{'number': '1', 'hits': '1'}] * 2)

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
        with TemporaryDirectory() as tree, \
                patch.object(sandbox.os, 'uname', return_value=SimpleNamespace(machine='x86_64')):
            (Path(tree) / 'tools/dashboard/tests').mkdir(parents=True)
            (Path(tree) / 'tools/dashboard/tests/test_box.py').write_text('')
            merged = sandbox.measure(store, Path(tree), Path('/inputs'), wheel)
        root, own = store.run.call_args_list
        self.assertEqual((root.args[0], own.args[0]), (sandbox.PYTHON, sandbox.PYTHON_OWN))
        self.assertEqual(root.args[2][3:], [word for suite in wheel.SUITES for word in ('tests', 'tests', suite)])
        self.assertEqual(own.args[2][3:], ['tools/dashboard/tests', '.', 'test_*.py'])
        self.assertEqual(root.args[2][:3], own.args[2][:3])
        # On x86_64 the root container adds its compiled-wheel requirements and tracer assertion;
        # the own container stays on the portable wheel and adds only its own rcfile.
        self.assertEqual(root.args[1].count('--env=COVERAGE_RCFILE=/inputs/coverage.ini'), 1)
        self.assertEqual(root.args[1][-2:], [
            '--env=COVERAGE_REQUIREMENTS=/inputs/requirements-root.txt',
            '--env=OC_COVERAGE_EXPECT_TRACER=CTracer',
        ])
        self.assertEqual(own.args[1], [*root.args[1][:-2], '--env=COVERAGE_RCFILE=/inputs/own.ini'])
        self.assertNotIn('--env=COVERAGE_REQUIREMENTS=/inputs/requirements-root.txt', own.args[1])
        self.assertNotIn('--env=OC_COVERAGE_EXPECT_TRACER=CTracer', own.args[1])
        # On non-x86_64 hosts both containers share the portable wheel with no root-only overrides.
        store_arm = Mock()
        store_arm.run.side_effect = [(0, report('oc_bridge_merge.py'), b''), (0, report('tools/dashboard/b.py'), b'')]
        with TemporaryDirectory() as tree, \
                patch.object(sandbox.os, 'uname', return_value=SimpleNamespace(machine='aarch64')):
            (Path(tree) / 'tools/dashboard/tests').mkdir(parents=True)
            (Path(tree) / 'tools/dashboard/tests/test_box.py').write_text('')
            sandbox.measure(store_arm, Path(tree), Path('/inputs'), wheel)
        arm_root, arm_own = store_arm.run.call_args_list
        self.assertEqual(arm_own.args[1], [*arm_root.args[1], '--env=COVERAGE_RCFILE=/inputs/own.ini'])
        self.assertNotIn('--env=COVERAGE_REQUIREMENTS=/inputs/requirements-root.txt', arm_root.args[1])
        self.assertNotIn('--env=OC_COVERAGE_EXPECT_TRACER=CTracer', arm_root.args[1])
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
            self.assertFalse((Path(directory) / 'requirements-root.txt').exists())
            self.assertFalse((Path(directory) / 'check_tracer.py').exists())
        self.assertEqual((root, own), (wheel.coverage_config('root'), wheel.coverage_config('own')))
        include, _, omit = root.split('include =\n')[1].partition('omit =\n')
        self.assertEqual(include.split(), list(wheel.INCLUDE))
        # The root container leaves a package of own suites to the other one, and both leave out the tests.
        self.assertEqual(omit.split(), [*wheel.OMIT, *wheel.OWN_INCLUDE])
        include, _, omit = own.split('include =\n')[1].partition('omit =\n')
        self.assertEqual((include.split(), omit.split()), (list(wheel.OWN_INCLUDE), list(wheel.OMIT)))
        with TemporaryDirectory() as directory:
            data, root_data = b'wheel', b'root-wheel'
            root_hash = sha256(root_data).hexdigest()
            with patch.object(wheel, 'WHEEL_HASH', sha256(data).hexdigest()), \
                    patch.object(sandbox, 'WHEEL_ROOT_X86_64_HASH', root_hash):
                sandbox.measurement_inputs(Path(directory), wheel, data, root_wheel_data=root_data)
            root_name = Path(sandbox.WHEEL_ROOT_X86_64).name
            self.assertEqual((Path(directory) / root_name).read_bytes(), root_data)
            self.assertEqual(
                (Path(directory) / 'requirements-root.txt').read_text(),
                f'/inputs/{root_name} --hash=sha256:{root_hash}\n',
            )
            self.assertEqual((Path(directory) / 'check_tracer.py').read_text(), sandbox.ROOT_TRACER_CHECK)

    def test_coverage_identity_binds_wheel_root_and_fails_closed_against_legacy_baseline(self):
        with patch.object(sandbox.os, 'uname', return_value=SimpleNamespace(machine='x86_64')):
            x64_id = sandbox.coverage_identity('publisher', BASE, b'config')
        with patch.object(sandbox.os, 'uname', return_value=SimpleNamespace(machine='aarch64')):
            arm_id = sandbox.coverage_identity('publisher', BASE, b'config')
        self.assertEqual(x64_id['wheel'], wheel.WHEEL_HASH)
        self.assertEqual(x64_id['wheel_root'], sandbox.WHEEL_ROOT_X86_64_HASH)
        self.assertEqual(arm_id['wheel'], wheel.WHEEL_HASH)
        self.assertEqual(arm_id['wheel_root'], wheel.WHEEL_HASH)
        self.assertNotEqual(x64_id, arm_id)
        legacy_id = {k: v for k, v in x64_id.items() if k != 'wheel_root'}
        self.assertNotEqual(legacy_id, x64_id)
        self.assertNotEqual(legacy_id, arm_id)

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
                                       'case "$*" in *-xf*) touch "$2/test_a.py" && chmod 0644 "$2/test_a.py";; esac\n')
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
        pip_call = next(call for call in calls if 'pip' in call)
        self.assertEqual(pip_call[-2:], ['-r', '/inputs/requirements.txt'])
        self.assertFalse(any('/inputs/check_tracer.py' in call for call in calls))
        # When COVERAGE_REQUIREMENTS and OC_COVERAGE_EXPECT_TRACER are passed (x86_64 root),
        # pip installs from requirements-root.txt and check_tracer.py runs before discover.
        with TemporaryDirectory() as scratch:
            root = Path(scratch)
            tools, scratch_root, source_root = root / 'bin', root / 'measure', root / 'src'
            tools.mkdir()
            scratch_root.mkdir()
            source_root.mkdir()
            (tools / 'tar').write_text('#!/bin/sh\nprev=\nfor a; do [ "$a" = . ] && touch "$prev"; prev=$a; done\n')
            (tools / 'python').write_text('#!/bin/sh\nmkdir -p "$3/bin"\ncp "$0.log" "$3/bin/python"\n')
            (tools / 'python.log').write_text(f'#!/bin/sh\nprintf "%s|" "$@" >>{root}/calls\nprintf "\\n" >>{root}/calls\n')
            for tool in tools.iterdir():
                tool.chmod(0o755)
            script = re.sub(r'/measure(?=[/\s])', str(scratch_root), entry[1])
            script = re.sub(r'/src(?=[/\s])', str(source_root), script)
            script = script.replace('kill -KILL -1 2>/dev/null || :', ':')
            try:
                capture(['/bin/sh', '-ec', script, *entry[2:]], cwd=root,
                        env={'PATH': f'{tools}:/usr/bin:/bin',
                             'COVERAGE_REQUIREMENTS': '/inputs/requirements-root.txt',
                             'OC_COVERAGE_EXPECT_TRACER': 'CTracer'}, limit=65536)
            finally:
                capture(['/bin/chmod', '-R', 'u+w', str(root)], cwd=root, env={}, limit=4096)
            root_calls = [line.split('|')[:-1] for line in (root / 'calls').read_text().splitlines()]
        root_pip = next(call for call in root_calls if 'pip' in call)
        self.assertEqual(root_pip[-2:], ['-r', '/inputs/requirements-root.txt'])
        check_idx = next(i for i, call in enumerate(root_calls) if call == ['-IB', '/inputs/check_tracer.py'])
        discover_idx = next(i for i, call in enumerate(root_calls) if 'discover' in call)
        self.assertLess(check_idx, discover_idx)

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
                if args == ['images', '--quiet', '--no-trunc']:
                    output = f'sha256:{"c" * 64}\n'.encode()
                return 0, output, b''

            try:
                with patch.object(sandbox, 'capture', side_effect=capture_store):
                    store.verify()
                    store.require('pull', '--quiet', sandbox.SCANNER, timeout=300)
                    store.cleanup()
            finally:
                store.release()
            self.assertEqual([args[0] for args in commands],
                             ['info', 'pull', 'rm', 'ps', 'images', 'rmi', 'images', 'unshare'])
            self.assertEqual(commands[1], ['pull', '--quiet', sandbox.SCANNER])
            self.assertEqual(commands[5], ['rmi', '--force', f'sha256:{"c" * 64}'])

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
            with self.subTest(name), patch.object(state, 'read_baseline', return_value=old), \
                    patch.object(coverage, 'GENERIC_COHORTS', ()):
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
                patch.object(coverage, 'GENERIC_COHORTS', ()), \
                patch.dict(wheel.CORES, {PATH: 'suite'}, clear=True), \
                patch.object(wheel, 'INCLUDE', (PATH,)):
            publish.verify_baseline(remote, checkout, REVISION, (None, None), identity, {'gate': 1})
            with self.assertRaises(PublishError):
                publish.verify_baseline(remote, checkout, REVISION, (None, None), identity, {'gate': 2})
            remote.latest_main.return_value = ('later-analysis', BASE, SINCE)
            with self.assertRaises(PublishError):
                publish.verify_baseline(remote, checkout, REVISION, (None, None), identity, {'gate': 1})


class GoAdapterTest(unittest.TestCase):
    """Small synthetic profile and store contracts for the shared-reader Go adapter."""

    SOURCE = b'package main\nfunc main() {\n\ta(); b()\n\tc()\n}\n'
    PATH = 'docs/prds/spikes/e1/clients/go_tls.go'
    SOURCE_NAME = 'go_tls.go'
    ASSET_PATH = 'tests/go-tls-coverage/go_tls_test.go'
    HEADER = b'OC-GO-COVERPROFILE 1\nmode: set\n'
    PREFIX = b'coverage.invalid/oc-sandbox/go_tls.go:'
    BLOCKS = (b'3.2,3.6 2', b'3.7,3.10 1', b'4.2,5.1 1')
    INVENTORY_SLOT = '^$'
    TEST_SLOT = '^TestBoth$'
    INPUT_SHAPE = 'Invalid or oversized'

    @classmethod
    def profile(cls, counts):
        return cls.HEADER + b''.join(cls.PREFIX + block + b' ' + hit + b'\n'
                                     for block, hit in zip(cls.BLOCKS, counts, strict=True))

    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.asset = (Path(__file__).resolve().parents[1] / self.ASSET_PATH).read_bytes()
        self.source = Mock(return_value=self.SOURCE)
        self.read_asset = Mock(return_value=self.asset)

    def store(self, counts=(b'1', b'1', b'1')):
        return Mock(root=self.root / 'measure-go-store',
                    require=Mock(side_effect=[b'', (go.IMAGE_INSPECT + '\n').encode('ascii')]),
                    run=Mock(side_effect=[(0, self.profile((b'0',) * 3), b''), (0, self.profile(counts), b'')]))

    @staticmethod
    def mounts(options):
        source, resolver = (options[index + 1] for index, value in enumerate(options) if value == '-v')
        return Path(source.split(':', 1)[0]), Path(resolver.split(':', 1)[0])

    def measure(self, store):
        return go.measure(store, self.source, self.read_asset)

    def test_shared_reader_stages_only_the_fixed_inputs(self):
        store = self.store()
        stage = None
        revised = self.SOURCE + b'// changed analyzed bytes outside the denominator\n'
        self.source.return_value = revised
        reports = iter(store.run.side_effect)

        def measured(_image, options, _entry, **_limits):
            nonlocal stage
            stage, resolver = self.mounts(options)
            self.assertEqual({file.name: file.read_bytes() for file in stage.iterdir()},
                             {'go.mod': go.MODULE, self.SOURCE_NAME: revised, 'go_tls_test.go': self.asset})
            self.assertEqual(resolver.read_bytes(), b'')
            return next(reports)

        store.run.side_effect = measured
        with patch.object(go, 'open_directory', wraps=go.open_directory) as opened:
            rows = self.measure(store)
        self.assertEqual(rows, {self.PATH: [(3, True, 0, 0), (4, True, 0, 0)]})
        self.source.assert_called_once_with(self.PATH, 4096)
        self.read_asset.assert_called_once_with(self.ASSET_PATH)
        first, second, *censuses = (record.args for record in opened.call_args_list)
        self.assertEqual(first, (stage.parent, None, 'Go coverage scratch'))
        self.assertEqual((second[0], second[2]), ('src', 'Go coverage stage'))
        self.assertIs(type(second[1]), int)
        self.assertEqual(len(censuses), 8)
        stage_fd = censuses[1][1]
        self.assertIs(type(stage_fd), int)
        self.assertNotEqual(stage_fd, second[1])
        self.assertEqual(censuses, [
            ('.', second[1], 'Go coverage census'), ('.', stage_fd, 'Go coverage census'),
        ] * 4)
        self.assertFalse(stage.exists())

        acquisition, identification = store.require.call_args_list
        self.assertEqual(acquisition.args, ('pull', '--quiet', '--platform=linux/amd64',
                                            f'--authfile={store.root}/auth.json', go.IMAGE))
        self.assertEqual(acquisition.kwargs, {'timeout': 360, 'limit': 131_072, 'label': 'pull_go'})
        self.assertEqual(identification.args[:3], ('image', 'inspect', go.IMAGE))
        self.assertEqual(identification.kwargs, {'timeout': 30, 'limit': 4096, 'label': 'inspect_go'})
        slots = (self.INVENTORY_SLOT, self.TEST_SLOT)
        for record, slot in zip(store.run.call_args_list, slots, strict=True):
            image, options, entry = record.args
            self.assertEqual((image, entry), (go.IMAGE, ('-ec', go.RUN, 'go-coverage', slot)))
            user = f'{os.getuid()}:{os.getgid()}'
            self.assertEqual(record.kwargs, {'timeout': 130, 'limit': 32_768, 'user': user, 'label': 'run_go'})
            self.assertLessEqual({'--network=none', '--userns=keep-id', '--http-proxy=false',
                                  '--env=GOPROXY=off', '--env=CGO_ENABLED=0',
                                  '--tmpfs=/go-coverage-tmp:rw,nosuid,nodev,size=1g,mode=0700,U',
                                  '--env=TMPDIR=/go-coverage-tmp', '--env=GOCACHE=/go-coverage-tmp/go-build',
                                  '--env=GOMODCACHE=/go-coverage-tmp/go-mod', '--env=GOPATH=/go-coverage-tmp/go-path'},
                                 set(options))
            self.assertIn(f'{stage}:/src:ro,Z', options)
            self.assertIn(f'{stage.parent / "resolv.conf"}:/etc/resolv.conf:ro,Z', options)

    def test_synthetic_opposite_declines_preserve_row_ownership(self):
        for hits, flags in (((b'1', b'0', b'1'), (False, True)), ((b'1', b'1', b'0'), (True, False))):
            with self.subTest(missing=flags):
                self.assertEqual(self.measure(self.store(hits)),
                                 {self.PATH: [(3, flags[0], 0, 0), (4, flags[1], 0, 0)]})

    def test_profile_framing_and_exact_inventory_refusals(self):
        full = self.profile((b'1',) * 3)
        inventory = self.profile((b'0',) * 3)
        row = full.splitlines(keepends=True)[-1]
        for bad, reason in (
            (full[:-1], 'framing'), (bytearray(full), 'framing'), (full + b'x' * 4096, 'framing'),
            (full.replace(b'coverage.invalid', b'wrong.invalid'), 'Malformed'),
            (full.replace(b'3.6 2 1', b'3.6 2 2'), 'Malformed'),
            (full.replace(b'3.2,3.6', b'3.2,3.2'), 'Out-of-range'),
            (full.replace(b'3.2,3.6', b'3.2,7.1'), 'Out-of-range'),
            (full.replace(b'3.2,3.6', b'3.2,3.99'), 'Out-of-range'),
            (full.replace(b'3.2,3.6', b'3.99,5.1'), 'Out-of-range'),
            (full + row, 'Duplicate'), (self.HEADER + row * 65, 'Too many Go coverage blocks'),
            (full.replace(b'4.2,5.1', b'3.8,5.1'), 'Overlapping'),
            (full.replace(b'3.6 2 1', b'3.6 512 1'), 'Too many Go coverage statements'),
            (full.replace(b'3.6 2', b'3.6 1').replace(b'3.10 1', b'3.10 2'), 'compiler inventory'),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(PublishError, reason):
                go.native_rows(self.SOURCE, inventory, bad)
        store = self.store()
        store.run.side_effect = [(0, full, b'')]
        with self.assertRaisesRegex(PublishError, 'inventory contains a hit'):
            self.measure(store)
        self.assertEqual(store.run.call_count, 1)

    def test_byte_projection_and_source_refusals(self):
        inventory = self.profile((b'0',) * 3)
        for bad in (b'\n' * 4097, b'\xff\n', b'x\r\n', b'x\x00\n', b'x'):
            with self.subTest(source=bad[:10]), self.assertRaises(PublishError):
                go.native_rows(bad, inventory, inventory)
        for source, expected in ((b'// comment\n', 'comment-only'), (b'{}\n', 'no eligible lines')):
            row = self.HEADER + self.PREFIX + f'1.1,1.{len(source)} 1 '.encode('ascii')
            with self.subTest(source=source), self.assertRaisesRegex(PublishError, expected):
                go.native_rows(source, row + b'0\n', row + b'1\n')
        source = 'print("é//", `/* text */`, \'/\') // inline\n'.encode()
        row = self.HEADER + self.PREFIX + f'1.1,1.{len(source)} 1 '.encode('ascii')
        self.assertEqual(go.native_rows(source, row + b'0\n', row + b'1\n'), [(1, True, 0, 0)])

    def test_preconditions_refuse_before_tool_or_stage_use(self):
        store = self.store()
        store.root = self.root / 'measure-store'
        with self.assertRaisesRegex(PublishError, 'dedicated measurement'):
            self.measure(store)
        store.root = self.root / 'measure-go-store'
        for function in ('getuid', 'getgid'):
            with patch.object(go.os, function, return_value=0), self.assertRaisesRegex(PublishError, 'non-root'):
                self.measure(store)
        for asset in (b'', bytearray(self.asset), b'changed', b'x' * 32_769):
            self.read_asset.return_value = asset
            with self.subTest(asset_length=len(asset)), self.assertRaisesRegex(PublishError, 'companion differs'):
                self.measure(store)
        self.read_asset.return_value = self.asset
        for content in ('not bytes', b'', b'x' * 4097):
            self.source.return_value = content
            with self.subTest(source_type=type(content)), self.assertRaisesRegex(PublishError, 'invalid or oversized bytes'):
                self.measure(store)
        self.source.side_effect = OSError('synthetic read failure')
        with self.assertRaisesRegex(PublishError, 'input custody'):
            self.measure(store)
        self.assertEqual(store.mock_calls, [])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_failed_identity_run_or_final_pin_never_returns_rows(self):
        store = self.store()
        store.require.side_effect = [b'', b'wrong image']
        with self.assertRaisesRegex(PublishError, 'image identity'):
            self.measure(store)
        store.run.assert_not_called()
        store = self.store()
        store.run.side_effect = [(124, b'', b'synthetic timeout')]
        with self.assertRaisesRegex(PublishError, 'slot failed'):
            self.measure(store)
        self.assertEqual(store.run.call_count, 1)
        store = self.store()
        store.check_pins.side_effect = [None] * 4 + [PublishError('synthetic final pin refusal')]
        with self.assertRaisesRegex(PublishError, 'final pin refusal'):
            self.measure(store)

    def test_stage_readback_refuses_directory_resolver_shape_and_bytes(self):
        def replace_directory(stage, _resolver):
            stage.rename(stage.parent / 'prior')
            stage.mkdir()

        for mutate, reason in (
            (replace_directory, 'stage directory changed'),
            (lambda _stage, resolver: resolver.write_bytes(b'x'), self.INPUT_SHAPE),
            (lambda stage, _resolver: (stage / 'extra.go').touch(), 'stage file inventory differs'),
            (lambda stage, _resolver: (stage / self.SOURCE_NAME).write_bytes(b'x' * len(self.SOURCE)), 'stage bytes differ'),
        ):
            with self.subTest(reason=reason):
                store = self.store()

                def run(_image, options, _entry, **_limits):
                    mutate(*self.mounts(options))
                    return 0, self.profile((b'0',) * 3), b''

                store.run.side_effect = run
                with self.assertRaisesRegex(PublishError, reason):
                    self.measure(store)
                self.assertEqual(store.run.call_count, 1)

    def assert_refuses_after_first_profile(self, mutate, reason):
        store = self.store()
        outputs = iter(store.run.side_effect)

        def run(_image, options, _entry, **_limits):
            if store.run.call_count == 1:
                mutate(*self.mounts(options))
            return next(outputs)

        store.run.side_effect = run
        with self.assertRaisesRegex(PublishError, reason):
            self.measure(store)
        self.assertEqual(store.run.call_count, 1)

    def test_go_stage_requires_private_modes_and_closed_scratch(self):
        for name, mutate, reason in (
            ('scratch mode', lambda stage, _: stage.parent.chmod(0o750), 'stage directory mode'),
            ('source dir mode', lambda stage, _: stage.chmod(0o750), 'stage directory mode'),
            ('resolver mode', lambda _, resolver: resolver.chmod(0o640), self.INPUT_SHAPE),
            ('source mode', lambda stage, _: (stage / self.SOURCE_NAME).chmod(0o640), self.INPUT_SHAPE),
            ('extra parent leaf', lambda stage, _: (stage.parent / 'extra').touch(), 'scratch inventory differs'),
        ):
            with self.subTest(name=name):
                self.assert_refuses_after_first_profile(mutate, reason)

    def test_go_stage_rejects_a_different_owner(self):
        fstat = os.fstat
        for target, reason in (
            ('scratch', 'stage directory mode or owner'),
            ('src', 'stage directory mode or owner'),
            (self.SOURCE_NAME, self.INPUT_SHAPE),
        ):
            with self.subTest(target=target):
                changed_inode = None

                def mark(stage, _resolver):
                    nonlocal changed_inode
                    filename = stage.parent if target == 'scratch' else stage
                    if target == self.SOURCE_NAME:
                        filename /= target
                    changed_inode = filename.stat().st_ino

                def changed_owner(descriptor):
                    info = fstat(descriptor)
                    if info.st_ino != changed_inode:
                        return info
                    fields = {name: getattr(info, name) for name in dir(info) if name.startswith('st_')}
                    fields['st_uid'] += 1
                    return SimpleNamespace(**fields)

                with patch.object(go.os, 'fstat', side_effect=changed_owner):
                    self.assert_refuses_after_first_profile(mark, reason)

    def test_stage_census_checks_and_closes_the_fresh_descriptor(self):
        foreign = self.root / 'foreign'
        foreign.mkdir(mode=0o700)
        original = go.open_directory
        opened = []

        def open_candidate(name, parent, what):
            if name != '.':
                return original(name, parent, what)
            probe = original(foreign, None, what)
            opened.append(probe)
            return probe

        store = self.store()
        with patch.object(go, 'open_directory', side_effect=open_candidate):
            with self.assertRaisesRegex(PublishError, 'stage directory changed'):
                self.measure(store)
        store.require.assert_not_called()
        store.run.assert_not_called()
        self.assertEqual(len(opened), 1)
        with self.assertRaises(OSError):
            os.fstat(opened[0])

    def test_same_byte_stage_entry_replacement_is_refused(self):
        original = os.stat

        def swapped(name, *args, **kwargs):
            parent = kwargs.get('dir_fd')
            if name == self.SOURCE_NAME and parent is not None:
                os.rename(name, 'prior.go', src_dir_fd=parent, dst_dir_fd=parent)
                go.stage_input(parent, name, self.SOURCE)
            return original(name, *args, **kwargs)

        store = self.store()
        with patch.object(go.os, 'stat', side_effect=swapped), self.assertRaisesRegex(PublishError, 'changed while reading'):
            self.measure(store)
        self.assertEqual(store.mock_calls, [])


class TestBaselineLimit(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(TemporaryDirectory()))
        self.directory, self.fd = self.enterContext(state.state_directory(self.home))
        self.target = self.directory / 'main.json'

    def record(self, document):
        state.record_baseline(self.directory, self.fd, document)

    def read(self):
        return state.read_baseline(self.directory, self.fd)

    def test_doubled_active_main_receipt_roundtrips_below_the_fixture_ceiling(self):
        repo = Path(__file__).resolve().parents[1]
        measured, empty = wheel.measured_files(repo)
        native = coverage.generic_paths()
        self.assertEqual(len(native), 19)
        self.assertFalse((measured | empty) & native)
        originals = measured | empty | native
        names = originals | {f'grown/{name}' for name in originals}
        self.assertEqual(len(names), 2 * len(originals))
        config = (repo / publish.PUBLISHER_SETTINGS).read_bytes()
        identity = sandbox.coverage_identity('publisher', BASE, config)
        self.assertEqual(len(identity['generic']), 3)
        assets = {path: digest for cohort in identity['generic'] for path, digest in cohort['assets'].items()}
        self.assertEqual(len(assets), 7)
        self.assertEqual(assets, coverage.generic_asset_digests())
        self.assertCountEqual(assets, publish.PUBLISHER_ASSETS)
        self.assertEqual({path for cohort in identity['generic'] for path in cohort['paths']}, native)
        policy = {'gate': '1', 'conditions': [['new_coverage', 'LT', '100'], ['new_violations', 'GT', '0']],
                  'settings': [{'key': 'sonar.leak.period', 'value': 'previous_version'}]}
        result = {'task': TASK, 'analysis': ANALYSIS, 'gate': 'ERROR', 'new_coverage': None, 'check': None,
                  'date': SINCE.isoformat(), 'measures': dict.fromkeys(names, dict.fromkeys(COUNTS, 99_999))}
        document = {'identity': identity, 'head': BASE, 'base': BASE, 'pr': None, 'head_repository': checkout.REPOSITORY,
                    'merge_base': BASE, 'report_sha256': 'd' * 64, 'generic_report_sha256': 'e' * 64, 'new_coverable': None,
                    'phase': 'published', 'policy': policy, 'previous_check_id': None, 'result': result}
        self.record(document)
        self.assertLessEqual(self.target.stat().st_size, 98_304)
        self.assertEqual(self.read(), document)

    def test_exact_limit_and_one_byte_over_preserves_prior(self):
        self.assertEqual(state.BASELINE_LIMIT, 131_072)
        value = 'x' * (131_072 - len(b'{"x":""}\n'))
        exact = {'x': value}
        self.record(exact)
        self.assertEqual(self.target.stat().st_size, 131_072)
        self.assertEqual(self.read(), exact)
        with patch.object(state, 'secrets') as secrets:
            with self.assertRaisesRegex(PublishError, 'exceeds the size limit'):
                self.record({'x': value + 'x'})
            secrets.token_hex.assert_not_called()
        self.assertEqual(self.read(), exact)
        with self.target.open('ab') as file:
            file.write(b' ')
        with self.assertRaisesRegex(PublishError, 'Unsafe or oversized'):
            self.read()

    def test_spaced_receipt_and_finite_numbers(self):
        self.record({'label': 'é', 'number': 12.5})
        self.assertEqual(self.target.read_bytes(), b'{"label":"\\u00e9","number":12.5}\n')
        self.target.write_bytes(b'{ "label": "legacy", "number" : 12.5 }')
        self.assertEqual(self.read(), {'label': 'legacy', 'number': 12.5})

    def test_rejects_nonfinite_and_unserializable_values(self):
        self.record({'retained': True})
        for value in (float('nan'), float('inf'), float('-inf'), object()):
            with self.subTest(value=value), self.assertRaisesRegex(PublishError, 'cannot be serialized'):
                self.record({'bad': value})
        self.assertEqual(self.read(), {'retained': True})
        for literal in (b'NaN', b'Infinity', b'-Infinity', b'1e9999', b'?'):
            with self.subTest(literal=literal):
                self.target.write_bytes(b'{"number":' + literal + b'}')
                with self.assertRaisesRegex(PublishError, 'invalid JSON'):
                    self.read()

    def test_detects_same_size_write_and_name_replacement(self):
        actual_stat = os.stat
        for replace in (False, True):
            self.record({'x': 'a'})
            previous = self.target.stat()

            def change_before_stat(path, *args, **kwargs):
                if path == 'main.json' and kwargs.get('dir_fd') == self.fd:
                    if replace:
                        sibling = self.directory / 'replacement'
                        sibling.write_bytes(b'{"x":"b"}\n')
                        sibling.chmod(0o600)
                        sibling.replace(self.target)
                    else:
                        self.target.write_bytes(b'{"x":"b"}\n')
                        os.utime(self.target, ns=(previous.st_atime_ns, previous.st_mtime_ns + 2_000_000_000))
                return actual_stat(path, *args, **kwargs)

            with self.subTest(replace=replace), patch.object(state.os, 'stat', side_effect=change_before_stat):
                with self.assertRaisesRegex(PublishError, 'receipt (changed|was replaced) during read'):
                    self.read()

    def test_open_flags_explicitly_include_cloexec(self):
        with TemporaryDirectory() as other_home:
            with patch.object(state.os, 'open', wraps=os.open) as opened:
                with state.state_directory(Path(other_home)) as (directory, descriptor):
                    state.record_baseline(directory, descriptor, {'kept': 1})
                    self.assertEqual(state.read_baseline(directory, descriptor), {'kept': 1})
        flags = [call.args[1] for call in opened.call_args_list if len(call.args) >= 2]
        self.assertEqual(len(flags), 3)
        self.assertTrue(all(flag & os.O_CLOEXEC for flag in flags))

    def test_name_refused_while_original_link_is_stable(self):
        self.record({'x': 'a'})
        original_stat = os.stat

        def different_entry(path, *args, **kwargs):
            current = original_stat(path, *args, **kwargs)
            if path == 'main.json' and kwargs.get('dir_fd') == self.fd:
                return SimpleNamespace(st_dev=current.st_dev, st_ino=current.st_ino + 1)
            return current

        with patch.object(state.os, 'stat', side_effect=different_entry):
            with self.assertRaisesRegex(PublishError, 'receipt was replaced during read'):
                self.read()

    def test_missing_receipt_and_conflicting_lock(self):
        with self.assertRaisesRegex(PublishError, 'No trusted main receipt'):
            self.read()
        assert_context_refused(self, state.state_directory(self.home), 'Another publisher')

    def test_refuses_untrusted_or_substituted_state_directory(self):
        self.home.chmod(0o777)
        assert_context_refused(self, state.state_directory(self.home), 'owner-controlled publisher directory')
        self.home.chmod(0o700)
        with TemporaryDirectory() as other:
            other = Path(other)
            with self.assertRaisesRegex(PublishError, 'state directory changed$'):
                state.check_directory(other, self.fd)
            with patch.object(state.os.path, 'samestat', return_value=False):
                assert_context_refused(self, state.state_directory(other), 'changed while opening')


class NativeCoverageTest(unittest.TestCase):
    SOURCE = b'fixture a\nfixture b\n'

    @staticmethod
    def frame(rows, source=native_c.SOURCE):
        return native_c.HEADER + json.dumps({'source': source, 'rows': rows}).encode('ascii') + b'\n'

    def test_complete_and_partial_c_rows_are_distinct(self):
        for covered in (1, 2):
            rows = [[1, True, 2, covered], [2, False, 0, 0]]
            self.assertEqual(native_c.read_rows(0, self.frame(rows), 2), {native_c.SOURCE: rows})

    def test_c_frame_refuses_invalid_status_framing_and_rows(self):
        good = self.frame([[1, True, 2, 2]])
        header = native_c.HEADER
        line_error = 'invalid or duplicate line data'
        branch_error = 'invalid branch data'
        cases = (
            (3, good, 'collector failed'),
            (False, good, 'collector failed'),
            (0, None, 'framing'),
            (0, good[1:], 'framing'),
            (0, good[:-1], 'framing'),
            (0, header + b' ' * native_c.LIMIT, 'framing'),
            (0, good + b'\n', 'one JSON line'),
            (0, header + b'{}\r\n', 'one JSON line'),
            (0, header + b'\xff\n', 'invalid JSON'),
            (0, header + b'{"source":"other","rows":[],"rows":[]}\n', 'duplicate field'),
            (0, self.frame([[1, True, 2, 2]], 'foreign.c'), 'wrong source or fields'),
            (0, self.frame([]), 'no line rows'),
            (0, self.frame([[1, True, 2]]), 'invalid line row'),
            (0, self.frame([[1, True, 2, 2], [1, True, 0, 0]]), line_error),
            (0, self.frame([[1, True, 2, 2], [3, True, 0, 0]]), line_error),
            (0, self.frame([[True, True, 2, 2]]), line_error),
            (0, self.frame([[1, 1, 2, 2]]), line_error),
            (0, self.frame([[1, True, True, 1]]), branch_error),
            (0, self.frame([[1, True, 2, 3]]), branch_error),
            (0, self.frame([[1, True, 256, 0]]), branch_error),
            (0, self.frame([[1, False, 2, 1]]), 'inconsistent branch'),
            (0, self.frame([[1, True, 0, 0]]), 'no branch outcomes'),
        )
        for case, (status, output, reason) in enumerate(cases):
            with self.subTest(case=case), self.assertRaisesRegex(PublishError, reason):
                native_c.read_rows(status, output, 2)

    @staticmethod
    def image_record(*, config=native_c.CONFIG, digest=native_c.INDEX, architecture='amd64', system='linux', names=None):
        if names is None:
            names = [f'{native_c.REPOSITORY}@{pin}' for pin in (native_c.LEAF, native_c.INDEX)]
        return f'{config}|{digest}|{architecture}|{system}|{json.dumps(names)}\n'.encode('ascii')

    @staticmethod
    def asset(name):
        return (Path(__file__).resolve().parents[1] / name).read_bytes()

    def test_c_bookworm_requires_pinned_platform_and_image_metadata(self):
        index = f'{native_c.REPOSITORY}@{native_c.INDEX}'
        leaf = f'{native_c.REPOSITORY}@{native_c.LEAF}'
        for data in (self.image_record(), self.image_record(names=[index]), self.image_record(digest=native_c.LEAF)):
            store = Mock(require=Mock(return_value=data))
            native_c.verify_image(store)
            self.assertEqual(store.require.call_args.args[-1], native_c.IMAGE)
            self.assertEqual(store.require.call_args.kwargs, {'timeout': 20, 'limit': 4096, 'label': 'inspect_c'})
        wrong_pin = 'Unexpected Bookworm'
        for data, reason in (
            (b'malformed', 'Invalid coverage image identity'),
            (self.image_record(config='other'), wrong_pin),
            (self.image_record(digest='changed'), wrong_pin),
            (self.image_record(architecture='arm64'), wrong_pin),
            (self.image_record(system='other'), wrong_pin),
            (self.image_record(names=[leaf]), wrong_pin),
            (self.image_record(names=[index, 'unreviewed']), wrong_pin),
            (self.image_record(digest=native_c.LEAF, names=[index]), wrong_pin),
        ):
            store = Mock(require=Mock(return_value=data))
            stage = Mock()
            with self.subTest(reason=reason), self.assertRaisesRegex(PublishError, reason):
                native_c.measure(store, lambda *_: self.SOURCE, self.asset, stage)
            store.run.assert_not_called()

    def test_c_reuses_the_parent_and_foreign_inputs_never_run(self):
        partial = [[1, True, 2, 1]]
        store = Mock(require=Mock(return_value=self.image_record()),
                     run=Mock(return_value=(0, self.frame(partial), b'')))
        order = []

        @contextmanager
        def stage(data):
            expected = {
                'target/' + native_c.SOURCE: self.SOURCE,
                'target/' + native_c.MODEL: self.asset(native_c.MODEL),
                'tooling/c_native_namespace.py': self.asset(native_c.DRIVER),
            }
            self.assertEqual(data, expected)
            order.append('staged')
            yield Path('/fixed/private/inputs')
            order.append('retired')

        read_source = Mock(return_value=self.SOURCE)
        self.assertEqual(native_c.measure(store, read_source, self.asset, stage), {native_c.SOURCE: partial})
        self.assertEqual(order, ['staged', 'retired'])
        read_source.assert_called_once_with(native_c.SOURCE, native_c.SOURCE_LIMIT)
        store.require.assert_called_once()
        image, args, entry = store.run.call_args.args
        self.assertEqual(image, native_c.IMAGE)
        self.assertIn('/fixed/private/inputs:/inputs:ro,Z', args)
        self.assertIn('--userns=keep-id:uid=1000,gid=1000', args)
        self.assertIn('--network=none', args)
        self.assertTrue(entry[-1].endswith('--export-rows'))
        self.assertEqual(store.run.call_args.kwargs, {'timeout': 75, 'limit': native_c.LIMIT, 'user': '1000:1000',
                                                     'label': 'run_c'})
        store.reset_mock()
        for data, asset, reason in (
            (None, self.asset, 'source'), (b'', self.asset, 'source'),
            (b'x' * (native_c.SOURCE_LIMIT + 1), self.asset, 'source'),
            (self.SOURCE, lambda _: None, 'asset'), (self.SOURCE, lambda _: b'', 'asset'),
            (self.SOURCE, lambda _: b'x', 'asset'),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(PublishError, reason):
                native_c.measure(store, lambda *_: data, asset, stage)
        store.require.assert_not_called()
        refused_stage = Mock(side_effect=PermissionError('fixture'))
        with self.assertRaisesRegex(PublishError, 'input custody or execution'):
            native_c.measure(store, read_source, self.asset, refused_stage)
        store.run.assert_not_called()


@contextmanager
def fixture_store(store, calls, path):
    calls.append(('verified', path.name))
    try:
        yield store
    finally:
        calls.append(('closed', path.name))


class ChildStoreTest(unittest.TestCase):
    def test_uses_one_empty_inventory_deadline_and_cleans_on_exit(self):
        calls = []
        store = Mock()
        store.require.side_effect = lambda *args, **limits: calls.append((args, limits)) or b''
        store.check_pins.side_effect = lambda: calls.append('pins')
        private = lambda path: fixture_store(store, calls, path)

        with patch.object(sandbox, 'private_store', private), \
             patch.object(sandbox, 'measurement_mounts', side_effect=lambda _store: calls.append('mounted')), \
             patch.object(sandbox.time, 'monotonic', side_effect=[40, 40, 62, 63]):
            with sandbox.generic_child_store(Path('/unused-test-path'), 'go') as entered:
                self.assertIs(entered, store)
                calls.append('measured')
        self.assertEqual(calls, [('verified', 'measure-go-store'),
                                 (('images', '--quiet'), {'timeout': 30, 'label': 'store_inventory', 'origin': (40, 70)}),
                                 (('ps', '--all', '--quiet'), {'timeout': 8, 'label': 'store_inventory', 'origin': (40, 70)}),
                                 'pins', 'mounted', 'measured', ('closed', 'measure-go-store')])

    def test_never_stages_after_an_elapsed_nonempty_or_failed_inventory(self):
        scratch = Path('/unused-test-path')
        options = (
            ([0, 30], [b''], 'timed out', 0),
            ([0, 0, 30], [b''], 'timed out', 1),
            ([0, 0, 0, 30], [b'', b''], 'timed out', 2),
            ([0, 0], [b'image-id'], 'not empty', 1),
            ([0, 0, 0], [b'', b'container-id'], 'not empty', 2),
            ([0, 0], [PublishError('fixture engine failed')], 'fixture engine failed', 1),
        )
        for times, results, error, calls in options:
            order = []
            store = Mock(require=Mock(side_effect=results))
            private = lambda path: fixture_store(store, order, path)
            with self.subTest(times=times, results=results), patch.object(sandbox, 'private_store', private), \
                 patch.object(sandbox.time, 'monotonic', side_effect=times), \
                 patch.object(sandbox, 'measurement_mounts') as mounts:
                assert_context_refused(self, sandbox.generic_child_store(scratch, 'js'), error)
                self.assertEqual(store.require.call_count, calls)
                mounts.assert_not_called()
                self.assertEqual(order, [('verified', 'measure-js-store'), ('closed', 'measure-js-store')])

    def test_existing_mount_configuration_stops_the_role(self):
        with TemporaryDirectory() as directory:
            home = Path(directory)
            config = home / '.config/containers'
            config.parent.mkdir(mode=0o700)
            config.mkdir(parents=True, mode=0o700)
            sentinel = config / 'mounts.conf'
            sentinel.write_bytes(b'retained fixture')
            store = Mock(env={'HOME': str(home), 'XDG_CONFIG_HOME': str(home)}, require=Mock(return_value=b''))
            private = lambda path: fixture_store(store, [], path)
            with patch.object(sandbox, 'private_store', private):
                assert_context_refused(self, sandbox.generic_child_store(home, 'go'),
                                       'Could not configure private generic measurement mounts')
            self.assertEqual(sentinel.read_bytes(), b'retained fixture')
            self.assertEqual([call.args[0] for call in store.require.call_args_list], ['images', 'ps'])


class StoreBindingTest(unittest.TestCase):
    def setUp(self):
        parent = Path(self.enterContext(TemporaryDirectory()))
        self.root, self.runtime = parent / 'store', parent / 'runtime'
        for path in (self.root, self.runtime):
            path.mkdir(mode=0o700)
        self.store = sandbox.Store(self.root, self.runtime)
        self.addCleanup(self.store.release)

    def test_refuses_removal_after_graph_change_even_if_restored(self):
        graph, displaced = self.root / 'graph', self.root / 'displaced'

        def run(*_args, **_kwargs):
            graph.rename(displaced)
            graph.mkdir(mode=0o700)
            return 0, b'ok', b''

        with patch.object(sandbox, 'capture', side_effect=run) as capture:
            with self.assertRaisesRegex(PublishError, 'store identity changed'):
                self.store.run('fixture', [], ['-ec', 'true'], limit=16, timeout=1)
            self.assertEqual(capture.call_count, 1)
            graph.rmdir()
            displaced.rename(graph)
            with self.assertRaisesRegex(PublishError, 'store identity changed'):
                self.store.cleanup()
            self.assertEqual(capture.call_count, 1)
            self.assertTrue(graph.is_dir())

    def test_unreadable_or_changed_runtime_cannot_begin_engine_call(self):
        for failure in (False, OSError('fixture identity failure')):
            self.store.pin_failure = None
            with self.subTest(failure=failure), patch.object(sandbox, 'capture') as capture, \
                 patch.object(self.store, 'pinned', side_effect=[True, failure]):
                with self.assertRaisesRegex(PublishError, 'runtime identity'):
                    self.store.require('images', '--quiet')
                capture.assert_not_called()

    def test_pin_refusal_during_store_setup_preserves_owned_scratch(self):
        extra = self.root / 'owned'
        expected = PublishError('Private Podman store identity changed')
        instance = Mock(pin_failure=str(expected))
        instance.verify.side_effect = expected
        with patch.object(sandbox, 'owner_directory'), patch.object(sandbox, 'Store', return_value=instance), \
             patch.object(sandbox.tempfile, 'mkdtemp', return_value=str(self.runtime)), \
             patch.object(sandbox.shutil, 'rmtree') as rmtree:
            assert_context_refused(self, sandbox.private_store(extra), 'store identity changed')
        instance.release.assert_called_once_with()
        instance.cleanup.assert_not_called()
        rmtree.assert_not_called()

    def test_every_store_leaf_including_dangling_or_unreadable_preserves_scratch(self):
        self.assertFalse(sandbox.retained_store(self.root))
        self.assertEqual(sandbox.STORE_LEAVES,
                         ('measure-store', 'measure-own-store', 'measure-go-store', 'measure-js-store',
                          'scan-store', 'python-copy', 'python-copy-own', 'tooling-own'))
        for name in sandbox.STORE_LEAVES:
            with self.subTest(name=name):
                path = self.root / name
                path.symlink_to(self.root / 'missing')
                self.assertTrue(sandbox.retained_store(self.root))
                path.unlink()
        with patch.object(Path, 'lstat', side_effect=PermissionError('fixture')):
            self.assertTrue(sandbox.retained_store(self.root))

    def test_retirement_needs_confirmed_absence_after_engine_cleanup(self):
        with patch.object(sandbox, 'capture', return_value=(0, b'', b'')), \
                patch.object(sandbox.shutil, 'rmtree'), \
                self.assertRaisesRegex(PublishError, 'path remains'):
            self.store.cleanup()
        self.assertFalse(self.store.retired)
        self.assertTrue(self.root.is_dir())

    def fresh_store(self):
        parent = Path(self.enterContext(TemporaryDirectory()))
        root, runtime = parent / 'store', parent / 'runtime'
        for path in (root, runtime):
            path.mkdir(mode=0o700)
        store = sandbox.Store(root, runtime)
        self.addCleanup(store.release)
        return store

    def interrupted_label_lookup(self, store, run):
        # The label lookup is the first step of retirement. Interrupt it with one exact object.
        held = sorted(store.pins.values())
        self.assertEqual(len(held), 2)
        interrupt = KeyboardInterrupt('fixture interruption')
        with patch.object(sandbox, 'retire_labels', side_effect=interrupt) as labels, \
             patch.object(sandbox, 'capture', side_effect=AssertionError('engine called')) as engine, \
             patch.object(sandbox.shutil, 'rmtree', side_effect=AssertionError('removed')) as rmtree, \
             patch.object(sandbox.os, 'close', wraps=os.close) as close:
            escaped = run()
        labels.assert_called_once_with('store')
        engine.assert_not_called()
        rmtree.assert_not_called()
        self.assertEqual(store.pins, {})
        self.assertEqual(sorted(entry.args[0] for entry in close.call_args_list), held)
        self.assertFalse(store.retired)
        self.assertTrue((store.root / 'graph').is_dir())
        self.assertTrue(store.runtime.is_dir())
        return escaped, interrupt

    def test_an_interrupted_label_lookup_still_releases_both_pins(self):
        store = self.fresh_store()

        def run():
            with self.assertRaises(KeyboardInterrupt) as raised:
                store.cleanup()
            return raised.exception
        escaped, interrupt = self.interrupted_label_lookup(store, run)
        self.assertIs(escaped, interrupt)

    def test_an_interrupted_label_lookup_under_a_primary_failure_keeps_the_primary(self):
        for primary in (PublishError('fixture measurement failed'), KeyboardInterrupt('fixture primary')):
            with self.subTest(primary=type(primary).__name__):
                store = self.fresh_store()

                def run():
                    with self.assertRaises(type(primary)) as raised, \
                         sandbox.preserve_failure(store.cleanup, 'Private Podman store cleanup failed'):
                        raise primary
                    return raised.exception
                escaped, _ = self.interrupted_label_lookup(store, run)
                self.assertIs(escaped, primary)
                self.assertEqual(primary.__notes__, ['Private Podman store cleanup failed (KeyboardInterrupt)'])

    def test_primary_interruption_survives_secondary_cleanup_failure(self):
        primary = KeyboardInterrupt('measurement interrupted')
        cleanup = Mock(side_effect=PublishError('cleanup refused'))
        preserve = sandbox.preserve_failure(cleanup, 'Unverified cleanup')
        with self.assertRaises(KeyboardInterrupt) as result, preserve:
            raise primary
        self.assertIs(result.exception, primary)
        self.assertEqual(primary.__notes__, ['Unverified cleanup (PublishError)'])
        cleanup.assert_called_once_with()
        with ExitStack() as stage:
            stage.enter_context(sandbox.preserve_failure(cleanup, 'Unverified cleanup'))
            with self.assertRaisesRegex(PublishError, 'cleanup refused'):
                stage.close()

    def test_unavailable_cleanup_note_preserves_primary_failure(self):
        primary = KeyboardInterrupt('measurement interrupted')
        primary.add_note = Mock(side_effect=RuntimeError('fixture note failed'))
        cleanup = Mock(side_effect=PublishError('cleanup refused'))
        preserve = sandbox.preserve_failure(cleanup, 'Unverified cleanup')
        with self.assertRaises(KeyboardInterrupt) as result, preserve:
            raise primary
        self.assertIs(result.exception, primary)
        cleanup.assert_called_once_with()


class CEAttendedCredentialLifetimeTest(unittest.TestCase):
    def test_attended_store_closes_before_auth_confirmation_and_local_token_dies_on_every_exit(self):
        for phase in ('success', 'scanner', 'cleanup', 'confirm', 'interrupt'):
            with self.subTest(phase=phase), CoverageTest().active_attended(prepare_only=False) as (
                    opts, root, _read, _measure, _logged):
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
                    while frame.f_code is not publish.publish.__code__:
                        frame = frame.f_back
                    frames.append(frame)
                    self.assertEqual(args[-1], CE_TOKEN)
                    if phase == 'scanner':
                        raise failure
                    return ['OK', TASK]

                def confirm(*_args, **kwargs):
                    self.assertEqual(events, ['closed'])
                    self.assertEqual(kwargs.get('ce_credential'), CE_TOKEN)
                    events.append('confirmed')
                    if phase in ('confirm', 'interrupt'):
                        raise failure
                    return {'gate': 'OK'}

                with patch.object(publish, 'verify_admission', return_value={'gate': 1}), \
                        patch.object(publish, 'token_from_terminal', return_value=CE_TOKEN), \
                        patch.object(sandbox, 'private_store', store), patch.object(sandbox, 'scanner', side_effect=scanner), \
                        patch.object(cloud, 'native_check_id', return_value=1), \
                        patch.object(cloud, 'confirm', side_effect=confirm):
                    if phase == 'success':
                        self.assertEqual(publish.publish(opts, root, (None, None), b'legacy'), 0)
                    else:
                        with self.assertRaises(type(failure)) as caught:
                            publish.publish(opts, root, (None, None), b'legacy')
                        self.assertIs(caught.exception, failure)
                self.assertNotIn('token', frames[0].f_locals)
                self.assertEqual('confirmed' in events, phase not in ('scanner', 'cleanup'))

    def test_terminal_parser_drops_raw_input_before_return_or_format_refusal(self):
        for raw in ('x' * 25, 'x' * 128, 'short', '\u00e9' * 30, 'x' * 25 + '\n'):
            with self.subTest(length=len(raw)), patch.object(publish, 'open', create=True) as tty, \
                    patch.object(publish, 'getpass', return_value=raw):
                tty.return_value.__enter__.return_value.isatty.return_value = True
                if raw in ('x' * 25, 'x' * 128):
                    self.assertEqual(publish.token_from_terminal(), raw.encode('ascii'))
                else:
                    try:
                        publish.token_from_terminal()
                    except ValueError as error:
                        self.assertRegex(str(error), 'token format')
                        frames = []
                        tb = error.__traceback__
                        while tb:
                            if tb.tb_frame.f_code is publish.token_from_terminal.__code__:
                                frames.append(tb.tb_frame)
                            tb = tb.tb_next
                        self.assertEqual(len(frames), 1)
                        self.assertNotIn('value', frames[0].f_locals)
                    else:
                        self.fail('Invalid terminal credential was accepted')


CE_CONFIRM_TOKEN = b'test-only-ce_credential-bytes'
CE_CONFIRM_GITHUB_TOKEN = 'test-only-github-credential'
CE_CONFIRM_SINCE = datetime(2026, 12, 15, 11, 30, tzinfo=timezone.utc)
CE_CONFIRM_HEAD = 'b' * 40
CE_CONFIRM_BASE = 'a' * 40
CE_CONFIRM_MAIN = checkout.Revision(CE_CONFIRM_HEAD, CE_CONFIRM_BASE)
CE_CONFIRM_PR = checkout.Revision(CE_CONFIRM_HEAD, CE_CONFIRM_BASE, 36, 'fix/coverage', 'fork/opencode-sandbox')
CE_CONFIRM_TASK = 'testScannerTask01'
CE_CONFIRM_ANALYSIS = 'testScannerAnalysis01'
CE_CONFIRM_PATH = 'tools/ci/example.py'
CE_CONFIRM_COUNTS = {
    'lines_to_cover': 2, 'uncovered_lines': 0, 'conditions_to_cover': 4, 'uncovered_conditions': 0,
}
CE_CONFIRM_COUNTS_BY_PATH = {CE_CONFIRM_PATH: CE_CONFIRM_COUNTS}
CE_CONFIRM_REQUIRED = frozenset({CE_CONFIRM_PATH})
CE_CONFIRM_MAIN_URL = 'https://sonarcloud.io/api/ce/component?component=gorban_opencode-sandbox&branch=main'
CE_CONFIRM_PR_URL = 'https://sonarcloud.io/api/ce/component?component=gorban_opencode-sandbox&pullRequest=36'
CE_CONFIRM_TASK_URL = f'https://sonarcloud.io/api/ce/task?id={CE_CONFIRM_TASK}'
CE_CONFIRM_NATIVE_URL = 'https://github.com/gorban/opencode-sandbox/runs/99'


def _ce_confirm_stamp(offset):
    return (CE_CONFIRM_SINCE + timedelta(seconds=offset)).isoformat()


class CEConfirmServer:
    """Imitate only the child transport's responses. Never start an HTTP child."""

    def __init__(self, revision=CE_CONFIRM_PR, *, task_id=CE_CONFIRM_TASK, foreign_queue=None, foreign_current=None):
        self.revision = revision
        self.task_id = task_id
        self.labels = []
        current = {
            'id': task_id, 'componentKey': cloud.PROJECT, 'status': 'SUCCESS',
            'analysisId': CE_CONFIRM_ANALYSIS, 'submittedAt': _ce_confirm_stamp(1),
            'startedAt': _ce_confirm_stamp(2), 'executedAt': _ce_confirm_stamp(4),
        }
        if revision.number is not None:
            current['pullRequest'] = str(revision.number)
        comp_current = deepcopy(current) if foreign_current is None else deepcopy(foreign_current)
        comp_queue = [] if foreign_queue is None else deepcopy(foreign_queue)
        self.snapshots = [{'current': deepcopy(comp_current), 'queue': deepcopy(comp_queue)} for _ in range(2)]
        self.tasks = [{'task': deepcopy(current)} for _ in range(2)]
        self.analysis = [{
            'key': CE_CONFIRM_ANALYSIS, 'revision': revision.head, 'date': _ce_confirm_stamp(1),
        } for _ in range(2)]
        self.gate = {'status': 'OK', 'conditions': [{
            'metricKey': 'new_coverage', 'comparator': 'LT', 'errorThreshold': '100',
            'status': 'OK', 'actualValue': '100',
        }]}
        self.metrics = {
            'path': CE_CONFIRM_PATH,
            'measures': [{'metric': name, 'value': str(value)} for name, value in CE_CONFIRM_COUNTS.items()],
        }
        self.native = {
            'id': 99, 'name': 'SonarCloud Code Analysis', 'app': {'id': 12526}, 'head_sha': revision.head,
            'status': 'completed', 'completed_at': _ce_confirm_stamp(4), 'conclusion': 'success',
            'details_url': f'https://sonarcloud.io/dashboard?id={cloud.PROJECT}&pullRequest={revision.number}',
            'html_url': CE_CONFIRM_NATIVE_URL,
        }
        self.calls = []
        self.ce_responses = {}

    @property
    def ce_calls(self):
        return [call for call in self.calls if urlsplit(call[0][-3]).path in ('/api/ce/component', '/api/ce/task')]

    @property
    def ce_component_calls(self):
        return [call for call in self.calls if urlsplit(call[0][-3]).path == '/api/ce/component']

    @property
    def ce_task_calls(self):
        return [call for call in self.calls if urlsplit(call[0][-3]).path == '/api/ce/task']

    def __call__(self, argv, *, cwd, env, timeout, limit, payload, label):
        self.calls.append((argv, cwd, env, timeout, limit, payload))
        self.labels.append(label)
        url, mode = argv[-3], argv[-1]
        path = urlsplit(url).path
        if path in ('/api/ce/component', '/api/ce/task'):
            if mode != 'ce' or payload != CE_CONFIRM_TOKEN + b'\n':
                return 1, b'', b'401\n'
            ce_index = len(self.ce_calls) - 1
            if ce_index in self.ce_responses:
                return self.ce_responses[ce_index]
            if path == '/api/ce/component':
                response = self.snapshots[len(self.ce_component_calls) - 1]
            else:
                response = self.tasks[len(self.ce_task_calls) - 1]
        else:
            response = self.other_response(url, path)
        return 0, json.dumps(response).encode('ascii'), b''

    def other_response(self, url, path):
        if path == '/api/project_analyses/search':
            return {'analyses': [self.analysis.pop(0)]}
        if path == '/api/project_pull_requests/list':
            result = self.analysis.pop(0)
            return {'pullRequests': [{
                'key': str(self.revision.number), 'branch': self.revision.branch, 'target': 'main',
                'commit': {'sha': result['revision']}, 'analysisDate': result['date'],
            }]}
        if path == '/api/qualitygates/project_status':
            return {'projectStatus': self.gate}
        if path == '/api/measures/component_tree':
            query = parse_qs(urlsplit(url).query)
            if query.get('component') != [cloud.PROJECT] or query.get('qualifiers') != ['FIL']:
                raise AssertionError('Unexpected measures component_tree in CE fixture')
            if self.metrics is None:
                return {
                    'baseComponent': {'key': cloud.PROJECT},
                    'paging': {'pageIndex': 1, 'pageSize': cloud.METRIC_PAGE_SIZE, 'total': 0},
                    'components': [],
                }
            item = {'key': f'{cloud.PROJECT}:{CE_CONFIRM_PATH}', 'qualifier': 'FIL', **self.metrics}
            return {
                'baseComponent': {'key': cloud.PROJECT},
                'paging': {'pageIndex': 1, 'pageSize': cloud.METRIC_PAGE_SIZE, 'total': 1},
                'components': [item],
            }
        if urlsplit(url).netloc == 'api.github.com' and path.endswith('/check-runs'):
            return {'total_count': 1, 'check_runs': [self.native]}
        raise AssertionError('Unexpected API route in the CE fixture')


class CEConfirmCloudTest(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(cloud, 'GITHUB_TOKEN', CE_CONFIRM_GITHUB_TOKEN))
        self.stack.enter_context(patch.object(cloud.time, 'sleep', side_effect=AssertionError('Unexpected wait')))

    def call_confirm(self, server, **kwargs):
        revision = kwargs.pop('revision', server.revision)
        options = {'ce_credential': CE_CONFIRM_TOKEN, **kwargs}
        with patch.object(cloud, 'capture', side_effect=server):
            return cloud.confirm(revision, ['OK', CE_CONFIRM_TASK], CE_CONFIRM_SINCE,
                                 CE_CONFIRM_COUNTS_BY_PATH, CE_CONFIRM_REQUIRED, 7, **options)

    def test_real_confirmation_requires_two_authenticated_ce_reads(self):
        # Exercise the predecessor's real anonymous request when checking this test on its older interface.
        options = {'ce_credential': CE_CONFIRM_TOKEN} if 'ce_credential' in signature(cloud.confirm).parameters else {}
        for revision, expected_url in ((CE_CONFIRM_MAIN, CE_CONFIRM_MAIN_URL), (CE_CONFIRM_PR, CE_CONFIRM_PR_URL)):
            with self.subTest(role=revision.branch):
                server = CEConfirmServer(revision)
                with patch.object(cloud, 'capture', side_effect=server):
                    try:
                        result = cloud.confirm(revision, ['OK', CE_CONFIRM_TASK], CE_CONFIRM_SINCE,
                                               CE_CONFIRM_COUNTS_BY_PATH, CE_CONFIRM_REQUIRED, 7, **options)
                    except HTTPError as error:
                        self.fail(f'Valid scan could not reach both CE snapshots (HTTP {error.code})')
                self.assertEqual(result, {
                    'task': CE_CONFIRM_TASK, 'analysis': CE_CONFIRM_ANALYSIS, 'gate': 'OK',
                    'new_coverage': '100', 'measures': CE_CONFIRM_COUNTS_BY_PATH,
                    'check': CE_CONFIRM_NATIVE_URL if revision.number else None, 'date': _ce_confirm_stamp(1),
                })
                self.assertEqual(len(server.ce_calls), 4)
                expected_urls = [expected_url, CE_CONFIRM_TASK_URL, expected_url, CE_CONFIRM_TASK_URL]
                for (argv, cwd, env, timeout, limit, payload), want_url in zip(server.ce_calls, expected_urls):
                    self.assertEqual(argv[-3:], [want_url, '2000000', 'ce'])
                    self.assertEqual(argv[:2], [sys.executable, '-IB'])
                    self.assertEqual(Path(argv[2]), cwd / 'sonar_http.py')
                    self.assertEqual((env, timeout, limit), ({'PATH': '/usr/bin:/bin', 'LANG': 'C'}, 12, 2_000_008))
                    self.assertNotIn(CE_CONFIRM_TOKEN.decode('ascii'), ' '.join(argv))
                    self.assertEqual(payload, CE_CONFIRM_TOKEN + b'\n')
                self.assertEqual(server.calls[0], server.ce_calls[0])
                self.assertEqual(server.calls[1], server.ce_calls[1])
                self.assertEqual(server.calls[-3], server.ce_calls[2])
                self.assertEqual(server.calls[-2], server.ce_calls[3])
                for argv, _cwd, _env, _timeout, _limit, payload in server.calls:
                    mode = argv[-1]
                    if mode == 'api':
                        self.assertIsNone(payload)
                    elif mode == 'github':
                        self.assertEqual(payload, CE_CONFIRM_GITHUB_TOKEN.encode('ascii') + b'\n')
                    else:
                        self.assertEqual(mode, 'ce')

    def test_first_task_must_be_success_and_second_look_refuses_pending_or_identity_drift(self):
        for pending in ('PENDING', 'IN_PROGRESS'):
            server = CEConfirmServer(CE_CONFIRM_MAIN)
            server.tasks[0]['task']['status'] = pending
            with self.subTest(phase='first', status=pending), \
                    self.assertRaisesRegex(PublishError, 'did not expose the completed scanner task'):
                self.call_confirm(server)
            self.assertEqual(len(server.calls), 2)

            second_pending = CEConfirmServer(CE_CONFIRM_MAIN)
            second_pending.tasks[1]['task']['status'] = pending
            with self.subTest(phase='second', status=pending), \
                    self.assertRaisesRegex(PublishError, 'identity changed during verification'):
                self.call_confirm(second_pending)
            self.assertEqual(len(second_pending.ce_calls), 4)

        absent = CEConfirmServer(CE_CONFIRM_MAIN)
        del absent.snapshots[1]['current']
        result = self.call_confirm(absent)
        self.assertEqual(result['analysis'], CE_CONFIRM_ANALYSIS)
        self.assertEqual(len(absent.ce_calls), 4)
        changed = CEConfirmServer(CE_CONFIRM_MAIN)
        del changed.snapshots[1]['current']
        changed.analysis[1]['date'] = _ce_confirm_stamp(2)
        with self.assertRaisesRegex(PublishError, 'identity changed during verification'):
            self.call_confirm(changed)
        self.assertEqual(len(changed.ce_calls), 4)

    def test_authentication_failures_never_retry_or_become_missing_current(self):
        for index in (0, 1, 2, 3):
            for code in (401, 403):
                server = CEConfirmServer(CE_CONFIRM_MAIN)
                server.ce_responses[index] = (1, b'untrusted body', f'{code}\n'.encode('ascii'))
                with self.subTest(ce_call=index + 1, code=code):
                    with self.assertRaises(HTTPError) as failure:
                        self.call_confirm(server)
                    self.assertEqual(failure.exception.code, code)
                    self.assertNotIn('untrusted body', str(failure.exception))
                    self.assertNotIn(CE_CONFIRM_TOKEN.decode('ascii'), str(failure.exception))
                    self.assertEqual(len(server.ce_calls), index + 1)
                    self.assertTrue(all(call[0][-1] == 'ce' for call in server.ce_calls))

    def test_competing_queue_current_task_status_project_scope_and_timestamps_still_refuse(self):
        component_cases = (
            ('queue', [{'id': 'another task'}], 'Invalid Sonar CE queue entry'),
            ('queue', [{'id': 'anotherTask01'}], 'competing'),
            ('queue', [{'id': 'anotherTask01', 'componentKey': cloud.PROJECT, 'pullRequest': '36'}], 'competing'),
            ('current_id', 'another task', 'Invalid Sonar CE current task entry'),
            ('current_id', 'anotherTask01', 'different Sonar task'),
        )
        for kind, value, denial in component_cases:
            server = CEConfirmServer()
            if kind == 'queue':
                server.snapshots[0]['queue'] = value
            else:
                server.snapshots[0]['current']['id'] = value
            with self.subTest(kind=kind, value=value), self.assertRaisesRegex(PublishError, denial):
                self.call_confirm(server)
            self.assertEqual(len(server.calls), 1)

        task_cases = (
            ('id', 'anotherTask01', 'did not complete'),
            ('status', 'FAILED', 'did not complete'),
            ('status', 'CANCELED', 'did not complete'),
            ('componentKey', 'other_project', 'did not complete'),
            ('pullRequest', '37', 'wrong branch, PR or analysis ID'),
            ('branch', 'feature', 'wrong branch, PR or analysis ID'),
            ('analysisId', 'invalid?', 'wrong branch, PR or analysis ID'),
            ('submittedAt', _ce_confirm_stamp(-11), 'timestamps'),
            ('startedAt', _ce_confirm_stamp(5), 'timestamps'),
        )
        for key, value, denial in task_cases:
            server = CEConfirmServer()
            server.tasks[0]['task'][key] = value
            with self.subTest(task_field=key), self.assertRaisesRegex(PublishError, denial):
                self.call_confirm(server)
            self.assertEqual(len(server.calls), 2)

        server = CEConfirmServer(CE_CONFIRM_MAIN)
        server.tasks[0]['task']['branch'] = 'other'
        with self.assertRaisesRegex(PublishError, 'wrong branch'):
            self.call_confirm(server)
        self.assertEqual(len(server.calls), 2)

    def test_six_overlapping_prs_and_main_overlap_pass_while_same_target_and_untargeted_fail(self):
        prs = (427, 429, 433, 431, 432, 365)
        for idx, number in enumerate(prs):
            rev = checkout.Revision(CE_CONFIRM_HEAD, CE_CONFIRM_BASE, number, f'branch-{number}')
            my_task = f'taskPR{number:06d}'
            others = [
                {'id': f'taskPR{other:06d}', 'componentKey': cloud.PROJECT, 'pullRequest': str(other)}
                for other in prs if other != number
            ]
            foreign_current = others[(idx + 1) % len(others)]
            server = CEConfirmServer(rev, task_id=my_task, foreign_queue=others, foreign_current=foreign_current)
            with self.subTest(pr=number), patch.object(cloud, 'capture', side_effect=server):
                result = cloud.confirm(
                    rev, ['OK', my_task], CE_CONFIRM_SINCE,
                    CE_CONFIRM_COUNTS_BY_PATH, CE_CONFIRM_REQUIRED, 7, ce_credential=CE_CONFIRM_TOKEN,
                )
            self.assertEqual(result['task'], my_task)
            self.assertEqual(result['analysis'], CE_CONFIRM_ANALYSIS)
            self.assertEqual(len(server.ce_calls), 4)

        for main_entry in (
            {'id': 'mainTask00001', 'componentKey': cloud.PROJECT},
            {'id': 'mainTask00002', 'componentKey': cloud.PROJECT, 'branch': 'main'},
        ):
            server = CEConfirmServer(CE_CONFIRM_PR, foreign_queue=[main_entry], foreign_current=main_entry)
            with self.subTest(pr_with_main=main_entry):
                result = self.call_confirm(server)
            self.assertEqual(result['analysis'], CE_CONFIRM_ANALYSIS)

        foreign_pr = {'id': 'prTask000429', 'componentKey': cloud.PROJECT, 'pullRequest': '429'}
        server_main = CEConfirmServer(CE_CONFIRM_MAIN, foreign_queue=[foreign_pr], foreign_current=foreign_pr)
        self.assertEqual(self.call_confirm(server_main)['analysis'], CE_CONFIRM_ANALYSIS)

        for comp in (
            {'id': 'mainOther0001', 'componentKey': cloud.PROJECT},
            {'id': 'mainOther0002', 'componentKey': cloud.PROJECT, 'branch': 'main'},
        ):
            for place in ('queue', 'current'):
                s = CEConfirmServer(CE_CONFIRM_MAIN)
                if place == 'queue':
                    s.snapshots[0]['queue'] = [comp]
                else:
                    s.snapshots[0]['current'] = comp
                with self.subTest(main_comp=comp, place=place), self.assertRaises(PublishError):
                    self.call_confirm(s)

        empty_task = {'id': 'samePrEmpty01', 'componentKey': cloud.PROJECT}
        raced = CEConfirmServer(CE_CONFIRM_PR, foreign_queue=[empty_task], foreign_current=empty_task)
        raced.analysis[1]['date'] = _ce_confirm_stamp(3)
        with self.assertRaisesRegex(PublishError, 'identity changed during verification'):
            self.call_confirm(raced)

        for bad_payload in ('not-a-dict', {'queue': 'not-a-list'}):
            with self.subTest(bad_component=bad_payload), \
                    patch.object(cloud, '_ce_component', return_value=bad_payload):
                with self.assertRaisesRegex(PublishError, 'Invalid Sonar CE component response'):
                    cloud.task_snapshot(CE_CONFIRM_PR, CE_CONFIRM_TASK, CE_CONFIRM_SINCE, ce_credential=CE_CONFIRM_TOKEN)
        for bad_task_resp in ('not-a-dict', {'task': 'not-a-dict'}):
            with self.subTest(bad_task=bad_task_resp), \
                    patch.object(cloud, '_ce_component', return_value={'queue': []}), \
                    patch.object(cloud, '_ce_task', return_value=bad_task_resp):
                with self.assertRaisesRegex(PublishError, 'Invalid Sonar CE task response'):
                    cloud.task_snapshot(CE_CONFIRM_PR, CE_CONFIRM_TASK, CE_CONFIRM_SINCE, ce_credential=CE_CONFIRM_TOKEN)
        for bad_entry in (
            'not-a-dict',
            {'id': 'short'},
            {'id': 'ambigTask0001', 'componentKey': 'wrong_project', 'pullRequest': '429'},
            {'id': 'ambigTask0002', 'componentKey': cloud.PROJECT, 'branch': 'feature'},
            {'id': 'ambigTask0003', 'componentKey': cloud.PROJECT, 'branch': 'main', 'pullRequest': '429'},
            {'id': 'ambigTask0004', 'componentKey': cloud.PROJECT, 'pullRequest': '0'},
            {'id': 'ambigTask0005', 'componentKey': cloud.PROJECT, 'pullRequest': 429},
        ):
            s = CEConfirmServer(CE_CONFIRM_PR)
            s.snapshots[0]['queue'] = [bad_entry]
            with self.subTest(bad_queue_entry=bad_entry), self.assertRaises(PublishError):
                self.call_confirm(s)
        s_bad_cur = CEConfirmServer(CE_CONFIRM_PR)
        s_bad_cur.snapshots[0]['current'] = 'not-a-dict'
        with self.assertRaisesRegex(PublishError, 'Invalid Sonar CE current task entry'):
            self.call_confirm(s_bad_cur)

    def test_gate_counters_native_identity_and_second_task_drift_still_refuse(self):
        def counters(server):
            server.metrics['measures'][0]['value'] = '3'

        def wrong_native(server):
            server.native['conclusion'] = 'failure'

        def moved(server):
            server.analysis[0]['revision'] = 'c' * 40

        def second_task(server):
            server.tasks[1]['task']['analysisId'] = 'anotherAnalysis01'

        def wrong_gate(server):
            server.gate['status'] = 'ERROR'

        for mutate, denial, ce_count in (
            (counters, 'expected coverage counters', 2),
            (wrong_native, 'Native GitHub check disagrees', 2),
            (moved, 'approved revision', 2),
            (wrong_gate, 'Published gate does not match', 2),
            (second_task, 'identity changed', 4),
        ):
            server = CEConfirmServer()
            mutate(server)
            lag = patch.object(cloud, 'METRIC_LAG_WAIT', 0) if mutate is counters else ExitStack()
            with self.subTest(mutation=mutate.__name__), lag, self.assertRaisesRegex(PublishError, denial):
                self.call_confirm(server)
            self.assertEqual(len(server.ce_calls), ce_count)

    def test_bad_scanner_receipt_and_invalid_credential_never_reach_capture(self):
        with patch.object(cloud, 'capture') as cap:
            with self.assertRaisesRegex(PublishError, 'Scanner did not emit'):
                cloud.confirm(CE_CONFIRM_MAIN, ['OK', '?'], CE_CONFIRM_SINCE, {}, set(), 0,
                              ce_credential=CE_CONFIRM_TOKEN)
            with self.assertRaisesRegex(PublishError, 'valid Sonar CE credential'):
                cloud.confirm(CE_CONFIRM_MAIN, ['OK', CE_CONFIRM_TASK], CE_CONFIRM_SINCE, {}, set(), 0,
                              ce_credential=None)
            with self.assertRaisesRegex(PublishError, 'valid Sonar CE credential'):
                cloud.task_snapshot(CE_CONFIRM_MAIN, CE_CONFIRM_TASK, CE_CONFIRM_SINCE, ce_credential=b'invalid')
        cap.assert_not_called()

    def test_changed_traceback_frames_release_credential_on_failures(self):
        for fault in (OSError('inert capture failure'), KeyboardInterrupt(), 'http', 'http_task', 'semantic'):
            server = CEConfirmServer(CE_CONFIRM_MAIN)
            server.metrics = None
            if fault == 'http':
                server.ce_responses[2] = (1, b'', b'403\n')
            if fault == 'http_task':
                server.ce_responses[3] = (1, b'', b'403\n')
            if fault == 'semantic':
                server.tasks[1]['task']['componentKey'] = 'other_project'

            def capture(*args, **kwargs):
                if isinstance(fault, BaseException):
                    raise fault
                return server(*args, **kwargs)

            with self.subTest(failure=type(fault).__name__, boundary=fault):
                try:
                    with patch.object(cloud, 'capture', side_effect=capture):
                        cloud.confirm(CE_CONFIRM_MAIN, ['OK', CE_CONFIRM_TASK], CE_CONFIRM_SINCE, {}, set(), 0,
                                      ce_credential=CE_CONFIRM_TOKEN)
                except (OSError, KeyboardInterrupt, PublishError) as error:
                    if isinstance(fault, BaseException):
                        self.assertIs(error, fault)
                    elif fault in ('http', 'http_task'):
                        self.assertIsInstance(error, HTTPError)
                        self.assertEqual(error.code, 403)
                    else:
                        self.assertRegex(str(error), 'did not complete successfully')
                    frames = self.check_credential_frames(error)
                else:
                    self.fail('Confirmation unexpectedly completed')
                expected = {'confirm', 'task_snapshot'}
                if fault == 'http_task':
                    expected.update({'_ce_task', 'download'})
                elif fault != 'semantic':
                    expected.update({'_ce_component', 'download'})
                self.assertEqual(frames, expected)

        try:
            cloud.ce_token(b'wrong-token')
        except PublishError as error:
            self.assertEqual(self.check_credential_frames(error), {'ce_token'})
        else:
            self.fail('Invalid credential unexpectedly passed validation')

    def check_credential_frames(self, error):
        names = set()
        trace = error.__traceback__
        while trace is not None:
            frame = trace.tb_frame
            if frame.f_globals is cloud.__dict__:
                name = frame.f_code.co_name
                if name in {'confirm', 'task_snapshot', '_ce_component', '_ce_task', 'download', 'ce_token'}:
                    names.add(name)
                    self.assertTrue({'ce_credential', 'payload', 'raw'}.isdisjoint(frame.f_locals))
            trace = trace.tb_next
        return names


class CEConfirmTransportTest(unittest.TestCase):
    def test_ce_credential_bytes_and_grammar_refuse_before_child_spawn(self):
        class CEConfirmBytesAlias(bytes):
            pass

        with patch.object(cloud, 'capture') as cap:
            for value in (None, '', 'test-only-credential-str', b'', b'A' * 24, b'A' * 129,
                          b'A' * 26 + b'\n', b'\xff' * 26, b'A' * 26 + b' ', b'?' * 26,
                          bytearray(CE_CONFIRM_TOKEN), CEConfirmBytesAlias(CE_CONFIRM_TOKEN)):
                with self.subTest(kind=type(value).__name__), self.assertRaisesRegex(PublishError, 'valid Sonar CE'):
                    cloud.download(CE_CONFIRM_MAIN_URL, 200, mode='ce', ce_credential=value)
        cap.assert_not_called()
        for size in (25, 128):
            raw = b'_-' + b'A' * (size - 2)
            with self.subTest(size=size):
                self.assertIs(cloud.ce_token(raw), raw)

    def test_parent_requires_raw_canonical_url_and_bounded_integer_limit(self):
        alternatives = (
            None, CE_CONFIRM_MAIN_URL.encode('ascii'), CE_CONFIRM_MAIN_URL.replace('https', 'HTTPS', 1),
            'https://different.example/api/ce/component?component=gorban_opencode-sandbox&branch=main',
            CE_CONFIRM_MAIN_URL.replace('sonarcloud.io', 'SonarCloud.io'),
            CE_CONFIRM_MAIN_URL.replace('sonarcloud.io', 'sonarcloud.io:443'),
            CE_CONFIRM_MAIN_URL.replace('sonarcloud.io', 'user@sonarcloud.io'),
            CE_CONFIRM_MAIN_URL.replace('/api/ce/component', '/api/ce/task'),
            CE_CONFIRM_MAIN_URL.replace('/api/ce/component', '/api/ce/activity'),
            'https://sonarcloud.io/api/ce/submit?component=gorban_opencode-sandbox',
            CE_CONFIRM_TASK_URL + '&additionalFields=stacktrace',
            'https://sonarcloud.io/api/ce/task?id=short',
            'https://sonarcloud.io/api/ce/task?id=' + 'A' * 91,
            'https://sonarcloud.io/api/ce/task?id=bad%20task1234',
            CE_CONFIRM_MAIN_URL + '#', CE_CONFIRM_MAIN_URL + '\n',
            CE_CONFIRM_MAIN_URL.replace('branch=', 'branc\th='),
            CE_CONFIRM_MAIN_URL.replace('branch=main', 'branch=m%61in'),
            CE_CONFIRM_MAIN_URL.replace('component', 'com%70onent'),
            CE_CONFIRM_MAIN_URL.replace('branch=main', 'branch='),
            CE_CONFIRM_MAIN_URL.replace('component=gorban_opencode-sandbox&branch=main',
                                        'branch=main&component=gorban_opencode-sandbox'),
            CE_CONFIRM_MAIN_URL + '&branch=main', CE_CONFIRM_MAIN_URL + '&extra=1',
            CE_CONFIRM_PR_URL.replace('=36', '=036'), CE_CONFIRM_PR_URL.replace('=36', '=0'),
            CE_CONFIRM_PR_URL.replace('=36', '=12345678901'),
        )
        with patch.object(cloud, 'capture') as cap:
            for url in alternatives:
                with self.subTest(url=url), self.assertRaisesRegex(PublishError, 'Invalid Sonar CE request scope'):
                    cloud.download(url, 200, mode='ce', ce_credential=CE_CONFIRM_TOKEN)
            for limit in (-1, 0, True, 2_000_001, 10.0, '12'):
                with self.subTest(limit=limit), self.assertRaisesRegex(PublishError, 'Invalid Sonar CE request scope'):
                    cloud.download(CE_CONFIRM_MAIN_URL, limit, mode='ce', ce_credential=CE_CONFIRM_TOKEN)
            cap.assert_not_called()
        with patch.object(cloud, 'capture', return_value=(0, b'A', b'')) as cap:
            for url in (
                CE_CONFIRM_PR_URL.replace('=36', '=1'),
                CE_CONFIRM_PR_URL.replace('=36', '=9999999999'),
                'https://sonarcloud.io/api/ce/task?id=' + 'a' * 10,
                'https://sonarcloud.io/api/ce/task?id=' + 'Z' * 90,
            ):
                cloud.download(url, 1, mode='ce', ce_credential=CE_CONFIRM_TOKEN)
                self.assertEqual((cap.call_args.args[0][-3], cap.call_args.kwargs['limit']), (url, 9))

    def test_parent_constructs_ce_only_for_exact_number_or_main(self):
        with patch.object(cloud, 'capture', side_effect=[
            (0, b'{"queue":[]}', b''),
            (0, json.dumps({'task': {'id': CE_CONFIRM_TASK, 'componentKey': cloud.PROJECT, 'status': 'PENDING'}}).encode(), b''),
            (0, b'{"queue":[]}', b''),
            (0, json.dumps({'task': {'id': CE_CONFIRM_TASK, 'componentKey': cloud.PROJECT, 'status': 'PENDING'}}).encode(), b''),
        ]) as cap:
            for invalid in (False, True, 0, -1, 10**10, '36', 36.0):
                revision = checkout.Revision(CE_CONFIRM_HEAD, CE_CONFIRM_BASE, invalid)
                with self.subTest(number=invalid), self.assertRaisesRegex(PublishError, 'pull request number'):
                    cloud.task_snapshot(revision, CE_CONFIRM_TASK, CE_CONFIRM_SINCE,
                                        ce_credential=CE_CONFIRM_TOKEN)
            for invalid_task in (None, 'short', 'A' * 91, 'bad task 123'):
                with self.subTest(task=invalid_task), self.assertRaisesRegex(PublishError, 'Invalid Sonar CE task ID'):
                    cloud._ce_task(invalid_task, ce_credential=CE_CONFIRM_TOKEN)
            cap.assert_not_called()
            self.assertIsNone(cloud.task_snapshot(CE_CONFIRM_MAIN, CE_CONFIRM_TASK, CE_CONFIRM_SINCE,
                                                 ce_credential=CE_CONFIRM_TOKEN))
            self.assertEqual(cap.call_args_list[0].args[0][-3], CE_CONFIRM_MAIN_URL)
            self.assertEqual(cap.call_args_list[1].args[0][-3], CE_CONFIRM_TASK_URL)
            self.assertIsNone(cloud.task_snapshot(CE_CONFIRM_PR, CE_CONFIRM_TASK, CE_CONFIRM_SINCE,
                                                 ce_credential=CE_CONFIRM_TOKEN))
            self.assertEqual(cap.call_args_list[2].args[0][-3], CE_CONFIRM_PR_URL)
            self.assertEqual(cap.call_args_list[3].args[0][-3], CE_CONFIRM_TASK_URL)

    def test_wheel_api_and_github_are_isolated_and_ce_response_limit_stays_bounded(self):
        with patch.object(cloud, 'capture', return_value=(0, b'{}', b'')) as cap:
            for mode in ('wheel', 'api', 'github'):
                with self.subTest(mode=mode), self.assertRaisesRegex(PublishError, 'limited to CE requests'):
                    cloud.download(CE_CONFIRM_MAIN_URL, 100, mode=mode, ce_credential=CE_CONFIRM_TOKEN)
            cap.assert_not_called()
            cloud.download('https://files.pythonhosted.org/synthetic.whl', 10, mode='wheel')
            self.assertEqual(cap.call_args.args[0][-1], 'wheel')
            self.assertIsNone(cap.call_args.kwargs['payload'])
            cloud.sonar('measures/component', component=cloud.PROJECT)
            self.assertEqual(cap.call_args.args[0][-1], 'api')
            self.assertIsNone(cap.call_args.kwargs['payload'])
            with patch.object(cloud, 'GITHUB_TOKEN', CE_CONFIRM_GITHUB_TOKEN):
                cloud.github('commits/test/check-runs')
            self.assertEqual(cap.call_args.args[0][-1], 'github')
            self.assertEqual(cap.call_args.kwargs['payload'], CE_CONFIRM_GITHUB_TOKEN.encode('ascii') + b'\n')
        with patch.object(cloud, 'capture', return_value=(0, b'12345', b'')) as cap:
            with self.assertRaisesRegex(PublishError, 'exceeded the response limits'):
                cloud.download(CE_CONFIRM_MAIN_URL, 4, mode='ce', ce_credential=CE_CONFIRM_TOKEN)
            cap.assert_called_once()
            self.assertEqual(cap.call_args.kwargs['limit'], 12)

    def test_http_and_unrecognized_child_diagnostics_stay_generic(self):
        for child_result, expected_error, status in (
            ((1, b'private response', b'302\n'), HTTPError, 302),
            ((1, b'private response', b'403\n'), HTTPError, 403),
            ((1, b'private response', CE_CONFIRM_TOKEN), PublishError, None),
        ):
            with self.subTest(status=status), patch.object(cloud, 'capture', return_value=child_result) as cap:
                with self.assertRaises(expected_error) as error:
                    cloud.download(CE_CONFIRM_MAIN_URL, 100, mode='ce', ce_credential=CE_CONFIRM_TOKEN)
                if status is not None:
                    self.assertEqual(error.exception.code, status)
                self.assertNotIn('private response', str(error.exception))
                self.assertNotIn(CE_CONFIRM_TOKEN.decode('ascii'), str(error.exception))
                cap.assert_called_once()


import inspect as CE_HTTP_inspect
import io as CE_HTTP_io
from types import SimpleNamespace as CE_HTTP_SimpleNamespace
import unittest as CE_HTTP_unittest
from unittest.mock import Mock as CE_HTTP_Mock, patch as CE_HTTP_patch
from urllib.error import HTTPError as CE_HTTP_HTTPError
from urllib.parse import urlsplit as CE_HTTP_urlsplit
import sonar_http as CE_HTTP_http

# BEGIN CE HTTP FRAGMENT: bounded helper and case definitions.
CE_HTTP_TOKEN = 'synthetic_CE_token_0123456789'
CE_HTTP_URL = 'https://sonarcloud.io/api/ce/component?component=gorban_opencode-sandbox&branch=main'
CE_HTTP_PR_URL = 'https://sonarcloud.io/api/ce/component?component=gorban_opencode-sandbox&pullRequest=7'
CE_HTTP_GITHUB_URL = 'https://api.github.com/repos/example/repository'
CE_HTTP_WHEEL_URL = 'https://files.pythonhosted.org/coverage.whl'


class CE_HTTP_Response:
    def __init__(self, body=b'{}', status=200):
        self.body, self.status = body, status
        self.reads, self.closed = [], False
        self.failure = None

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.closed = True

    def read(self, size):
        self.reads.append(size)
        if self.failure is not None:
            raise self.failure
        return self.body if size < 0 else self.body[:size]


class CE_HTTP_Connection:
    def __init__(self, owner, host, timeout):
        self.owner, self.host, self.timeout = owner, host, timeout
        self.closed, self.request_frame, self.caller_frame = False, None, None
        self.calls = []

    def request(self, method, target, headers):
        self.request_frame = CE_HTTP_inspect.currentframe().f_back
        self.caller_frame = self.request_frame.f_back
        self.calls.append((method, target, headers.copy()))
        if self.owner.failure is not None:
            raise self.owner.failure
        if (self.owner.auth_required and target.startswith(('/api/ce/component?', '/api/ce/task?'))
                and headers.get('Authorization') != 'Bearer ' + CE_HTTP_TOKEN):
            self.owner.response.status = 401

    def getresponse(self):
        return self.owner.response

    def close(self):
        self.closed = True


class CE_HTTP_Transport:
    def __init__(self, *, body=b'{}', status=200, auth_required=False):
        self.response = CE_HTTP_Response(body, status)
        self.connections, self.failure = [], None
        self.auth_required = auth_required

    def connect(self, host, timeout):
        connection = CE_HTTP_Connection(self, host, timeout)
        self.connections.append(connection)
        return connection


class CE_HTTP_BinaryInput(CE_HTTP_io.BytesIO):
    def __init__(self, raw):
        super().__init__(raw)
        self.reads = []

    def read(self, size):
        self.reads.append(size)
        return super().read(size)


def CE_HTTP_cli(raw, *, argv=None):
    binary = CE_HTTP_BinaryInput(raw)
    output, error = CE_HTTP_io.BytesIO(), CE_HTTP_io.StringIO()
    stdin = CE_HTTP_SimpleNamespace(buffer=binary, readline=CE_HTTP_Mock(side_effect=AssertionError('wrong stdin mode')))
    fake = CE_HTTP_SimpleNamespace(
        argv=['sonar_http.py', CE_HTTP_URL, '2000000', 'ce'] if argv is None else argv,
        stdin=stdin, stdout=CE_HTTP_SimpleNamespace(buffer=output), stderr=error)
    return fake, binary, output, error


def CE_HTTP_assert_cleared(case, error):
    traceback = error.__traceback__
    seen = []
    while traceback is not None:
        frame = traceback.tb_frame
        if frame.f_code.co_filename == CE_HTTP_http.__file__:
            seen.append(frame.f_code.co_name)
            for name in ('credential', 'headers', 'extra', 'connection', 'response', 'payload', 'tail', 'stream'):
                if name in frame.f_locals:
                    case.assertIsNone(frame.f_locals[name], (frame.f_code.co_name, name))
        traceback = traceback.tb_next
    case.assertTrue(seen)


class CEHttpRequestTest(CE_HTTP_unittest.TestCase):
    def test_exact_main_and_pr_targets_authenticate_only_fixed_ce_get(self):
        for url in (
            CE_HTTP_URL,
            CE_HTTP_PR_URL,
            CE_HTTP_PR_URL[:-1] + '9999999999',
            'https://sonarcloud.io/api/ce/task?id=' + 'A' * 10,
            'https://sonarcloud.io/api/ce/task?id=' + 'aZ09_-' * 15,
        ):
            transport = CE_HTTP_Transport(auth_required=True)
            with self.subTest(url=url), CE_HTTP_patch.object(CE_HTTP_http, 'HTTPSConnection', transport.connect):
                self.assertEqual(CE_HTTP_http.request(url, 2_000_000, 'ce', CE_HTTP_TOKEN), b'{}')
            connection, = transport.connections
            self.assertEqual((connection.host, connection.timeout), ('sonarcloud.io', 12))
            self.assertEqual(connection.calls, [('GET', url.removeprefix('https://sonarcloud.io'), {
                'User-Agent': 'opencode-sandbox-sonar-publisher', 'Accept': 'application/json',
                'Authorization': 'Bearer ' + CE_HTTP_TOKEN})])
            self.assertTrue(connection.closed and transport.response.closed)
            self.assertEqual(transport.response.reads, [2_000_001])
            self.assertIsNone(connection.request_frame.f_locals['credential'])
            self.assertIsNone(connection.request_frame.f_locals['headers'])

    def test_raw_noncanonical_ce_targets_refuse_before_urlsplit_or_header(self):
        query = '?component=gorban_opencode-sandbox&branch=main'
        bad = [None, b'not a string', True,
               CE_HTTP_URL.replace('https:', 'HTTPS:'), CE_HTTP_URL.replace('sonarcloud.io', 'SONARCLOUD.IO'),
               CE_HTTP_URL.replace('sonarcloud.io', 'sonarcloud.io:443'),
               CE_HTTP_URL.replace('sonarcloud.io', 'user@sonarcloud.io'),
               CE_HTTP_URL.replace('https:', 'http:'), CE_HTTP_URL.replace('sonarcloud.io', 'example.invalid'),
               CE_HTTP_URL + '#', CE_HTTP_URL + '#fragment', CE_HTTP_URL + '\n', ' ' + CE_HTTP_URL,
               CE_HTTP_URL.replace('/api/', '/api\t/'), CE_HTTP_URL.replace('/api/', '/api\r/'),
               CE_HTTP_URL.replace('/api/', '//api/'), CE_HTTP_URL.replace('component?', 'component/?'),
               CE_HTTP_URL.replace('component=', 'component=%20'),
               CE_HTTP_URL.replace('component=', 'Component='),
               CE_HTTP_URL.replace('gorban_', 'gorban%5F'), CE_HTTP_URL.replace('branch=main', 'branch=other'),
               CE_HTTP_URL.replace(query, '?branch=main&component=gorban_opencode-sandbox'),
               CE_HTTP_URL + '&pullRequest=1', CE_HTTP_URL.replace('&branch=main', '')]
        bad += [CE_HTTP_PR_URL[:-1] + suffix for suffix in ('', '0', '01', '+1', '10000000000', '١', '%31', '1&x=1')]
        bad += [
            'https://sonarcloud.io/api/ce/activity?component=gorban_opencode-sandbox',
            'https://sonarcloud.io/api/ce/task?component=gorban_opencode-sandbox&branch=main',
            'https://sonarcloud.io/api/ce/task?id=short',
            'https://sonarcloud.io/api/ce/task?id=' + 'A' * 91,
            'https://sonarcloud.io/api/ce/task?id=Aa12345678&additionalFields=stacktrace',
        ]
        for url in bad:
            with self.subTest(url=url), CE_HTTP_patch.object(CE_HTTP_http, 'urlsplit') as split, \
                    CE_HTTP_patch.object(CE_HTTP_http, 'HTTPSConnection') as connect:
                with self.assertRaises(ValueError):
                    CE_HTTP_http.request(url, 10, 'ce', CE_HTTP_TOKEN)
                split.assert_not_called()
                connect.assert_not_called()

    def test_malformed_tokens_refuse_without_encoding_or_diagnostic_disclosure(self):
        class CE_HTTP_UntrustedString(str):
            def __str__(self):
                raise AssertionError('credential conversion')
        tokens = (None, b'x' * 25, True, 1, {}, CE_HTTP_UntrustedString('x' * 25), '', 'x' * 24,
                  'x' * 129, 'é' * 25, 'x' * 24 + '\n', 'x' * 24 + ' ', 'x' * 24 + '\x00')
        for token in tokens:
            with self.subTest(kind=type(token).__name__), CE_HTTP_patch.object(CE_HTTP_http, 'HTTPSConnection') as connect:
                try:
                    CE_HTTP_http.request(CE_HTTP_URL, 10, 'ce', token)
                except ValueError as error:
                    self.assertEqual(str(error), 'Invalid CE credential')
                    CE_HTTP_assert_cleared(self, error)
                else:
                    self.fail('Invalid token was accepted')
                connect.assert_not_called()
        for token in ('x' * 25, 'A_-' + 'x' * 125):
            transport = CE_HTTP_Transport()
            with CE_HTTP_patch.object(CE_HTTP_http, 'HTTPSConnection', transport.connect):
                self.assertEqual(CE_HTTP_http.request(CE_HTTP_URL, 10, 'ce', token), b'{}')

    def test_direct_ce_origin_checks_parsed_identity_and_releases_credential(self):
        parsed = CE_HTTP_urlsplit(CE_HTTP_URL)
        for field, value in (('scheme', 'http'), ('netloc', 'other.invalid'), ('path', '/api/other'),
                             ('fragment', 'bad'), ('query', 'component=wrong')):
            with self.subTest(field=field):
                try:
                    CE_HTTP_http.origin(CE_HTTP_URL, parsed._replace(**{field: value}), 'ce', CE_HTTP_TOKEN)
                except ValueError as error:
                    CE_HTTP_assert_cleared(self, error)
                else:
                    self.fail('Mismatched parsed target was accepted')

    def test_exact_positive_integer_response_limit_is_checked_before_connection(self):
        for limit in (None, True, False, 0, -2, 2_000_001, 1.0, '10'):
            with self.subTest(limit=limit), CE_HTTP_patch.object(CE_HTTP_http, 'HTTPSConnection') as connect:
                with self.assertRaises(ValueError):
                    CE_HTTP_http.request(CE_HTTP_URL, limit, 'ce', CE_HTTP_TOKEN)
                connect.assert_not_called()

    def test_exact_two_megabyte_body_and_sentinel_overflow(self):
        for size in (2_000_000, 2_000_001):
            transport = CE_HTTP_Transport(body=b'x' * size)
            with self.subTest(size=size), CE_HTTP_patch.object(CE_HTTP_http, 'HTTPSConnection', transport.connect):
                if size == 2_000_000:
                    self.assertEqual(len(CE_HTTP_http.request(CE_HTTP_URL, 2_000_000, 'ce', CE_HTTP_TOKEN)), size)
                else:
                    with self.assertRaisesRegex(ValueError, '^Publisher response exceeded the byte limit$'):
                        CE_HTTP_http.request(CE_HTTP_URL, 2_000_000, 'ce', CE_HTTP_TOKEN)
            self.assertEqual(transport.response.reads, [2_000_001])

    def test_http_failures_do_not_follow_redirects_read_bodies_or_retry(self):
        for status in (301, 401, 403, 500, 201, 600):
            transport = CE_HTTP_Transport(body=CE_HTTP_TOKEN.encode(), status=status)
            with self.subTest(status=status), CE_HTTP_patch.object(CE_HTTP_http, 'HTTPSConnection', transport.connect):
                try:
                    CE_HTTP_http.request(CE_HTTP_URL, 10, 'ce', CE_HTTP_TOKEN)
                except (ValueError, CE_HTTP_HTTPError) as error:
                    self.assertNotIn(CE_HTTP_TOKEN, str(error))
                    CE_HTTP_assert_cleared(self, error)
                    if isinstance(error, CE_HTTP_HTTPError):
                        self.assertEqual(error.code, status)
                        error.close()
                else:
                    self.fail('Non-200 response was accepted')
            self.assertEqual(len(transport.connections), 1)
            self.assertEqual(transport.response.reads, [])

    def test_transport_and_interrupt_failures_clear_owned_locals_and_preserve_primary(self):
        for failure in (OSError('inert transport'), KeyboardInterrupt()):
            transport = CE_HTTP_Transport()
            transport.failure = failure
            with self.subTest(kind=type(failure).__name__), CE_HTTP_patch.object(CE_HTTP_http, 'HTTPSConnection', transport.connect):
                try:
                    CE_HTTP_http.request(CE_HTTP_URL, 10, 'ce', CE_HTTP_TOKEN)
                except BaseException as error:
                    self.assertIs(error, failure)
                    CE_HTTP_assert_cleared(self, error)
                else:
                    self.fail('Transport failure disappeared')
            self.assertTrue(transport.connections[0].closed)

    def test_other_modes_keep_credentials_independent(self):
        for mode, url in (('api', CE_HTTP_URL), ('wheel', CE_HTTP_WHEEL_URL)):
            for credential in (CE_HTTP_TOKEN, '', False):
                with self.subTest(mode=mode, credential_type=type(credential).__name__), \
                        CE_HTTP_patch.object(CE_HTTP_http, 'HTTPSConnection') as connect:
                    with self.assertRaises(ValueError):
                        CE_HTTP_http.request(url, 10, mode, credential)
                    connect.assert_not_called()
        transport = CE_HTTP_Transport()
        with CE_HTTP_patch.object(CE_HTTP_http, 'HTTPSConnection', transport.connect), \
                CE_HTTP_patch.object(CE_HTTP_http, 'run_path', return_value={'WHEEL': CE_HTTP_WHEEL_URL}):
            self.assertEqual(CE_HTTP_http.request(CE_HTTP_GITHUB_URL, 10, 'github', 'github-short'), b'{}')
            self.assertEqual(CE_HTTP_http.request(CE_HTTP_URL, 10), b'{}')
            self.assertEqual(CE_HTTP_http.request(CE_HTTP_WHEEL_URL, 10, 'wheel'), b'{}')
        self.assertEqual(transport.connections[0].calls[0][2]['Authorization'], 'Bearer github-short')
        self.assertNotIn('Authorization', transport.connections[1].calls[0][2])
        self.assertNotIn('Authorization', transport.connections[2].calls[0][2])


class CEHttpFramingAndCLITest(CE_HTTP_unittest.TestCase):
    def test_finite_exact_frame_preserves_boundaries_and_requires_eof(self):
        for token in ('x' * 25, 'x' * 128):
            stream = CE_HTTP_BinaryInput(token.encode() + b'\n')
            self.assertEqual(CE_HTTP_http.ce_frame(stream), token)
            self.assertEqual(stream.reads, [129, 1])
        for raw in (b'', b'x' * 25, b'x' * 24 + b'\n', b'x' * 129 + b'\n',
                    b'x' * 25 + b'\r\n', b'x' * 25 + b'\n\n', b'x' * 25 + b' \n',
                    b'x' * 25 + b'\nextra', b'x' * 24 + b'\xff\n', b'x' * 12 + b'\n' + b'x' * 13 + b'\n'):
            stream = CE_HTTP_BinaryInput(raw)
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                CE_HTTP_http.ce_frame(stream)
            self.assertEqual(stream.reads, [129, 1])

    def test_frame_wrong_read_types_and_failure_release_input_refs(self):
        for values in ((CE_HTTP_TOKEN + '\n', b''), (CE_HTTP_TOKEN.encode() + b'\n', ''),
                       (CE_HTTP_TOKEN.encode() + b'\n', b'x')):
            stream = CE_HTTP_SimpleNamespace(read=CE_HTTP_Mock(side_effect=values))
            with self.assertRaises(ValueError):
                CE_HTTP_http.ce_frame(stream)
        for values in ((OSError('inert read'),), (CE_HTTP_TOKEN.encode() + b'\n', OSError('inert EOF'))):
            stream = CE_HTTP_SimpleNamespace(read=CE_HTTP_Mock(side_effect=values))
            try:
                CE_HTTP_http.ce_frame(stream)
            except OSError as error:
                CE_HTTP_assert_cleared(self, error)
            else:
                self.fail('Input failure disappeared')

    def test_cli_four_arguments_and_public_preflight_precede_credential_read(self):
        cases = ([], ['http.py', CE_HTTP_URL, '10'], ['http.py', CE_HTTP_URL, '10', 'ce', 'extra'],
                 ['http.py', CE_HTTP_URL, 'bad', 'ce'], ['http.py', CE_HTTP_URL, '-1', 'ce'],
                 ['http.py', CE_HTTP_URL + '#', '10', 'ce'])
        for argv in cases:
            fake, stream, output, error = CE_HTTP_cli(CE_HTTP_TOKEN.encode() + b'\n', argv=argv)
            with self.subTest(argv=argv), CE_HTTP_patch.object(CE_HTTP_http, 'sys', fake), \
                    CE_HTTP_patch.object(CE_HTTP_http, 'HTTPSConnection') as connect:
                self.assertEqual(CE_HTTP_http.main(), 2)
                self.assertEqual(stream.reads, [])
                self.assertEqual((output.getvalue(), error.getvalue()), (b'', ''))
                connect.assert_not_called()

    def test_cli_success_sends_only_framed_stdin_and_clears_caller_reference(self):
        fake, stream, output, error = CE_HTTP_cli(CE_HTTP_TOKEN.encode() + b'\n')
        transport = CE_HTTP_Transport(auth_required=True)
        with CE_HTTP_patch.object(CE_HTTP_http, 'sys', fake), CE_HTTP_patch.object(CE_HTTP_http, 'HTTPSConnection', transport.connect):
            self.assertEqual(CE_HTTP_http.main(), 0)
        self.assertEqual(stream.reads, [129, 1])
        self.assertEqual((output.getvalue(), error.getvalue()), (b'{}', ''))
        request_frame = transport.connections[0].request_frame
        self.assertIsNone(request_frame.f_locals['credential'])
        self.assertIsNone(transport.connections[0].caller_frame.f_locals['credential'])
        self.assertNotIn(CE_HTTP_TOKEN, repr(fake.argv))

    def test_cli_no_missing_credential_fallback_and_status_only_failure(self):
        for raw, status, expected, diagnostic in ((b'', 200, 2, ''),
                (CE_HTTP_TOKEN.encode() + b'\n', 401, 1, '401\n'),
                (CE_HTTP_TOKEN.encode() + b'\n', 403, 1, '403\n')):
            fake, _stream, output, error = CE_HTTP_cli(raw)
            transport = CE_HTTP_Transport(body=CE_HTTP_TOKEN.encode(), status=status)
            with self.subTest(status=status), CE_HTTP_patch.object(CE_HTTP_http, 'sys', fake), \
                    CE_HTTP_patch.object(CE_HTTP_http, 'HTTPSConnection', transport.connect):
                self.assertEqual(CE_HTTP_http.main(), expected)
            self.assertEqual(output.getvalue(), b'')
            self.assertEqual(error.getvalue(), diagnostic)
            self.assertNotIn(CE_HTTP_TOKEN, error.getvalue())

    def test_cli_interrupt_preserves_primary_and_clears_main_credential(self):
        fake, _stream, _output, _error = CE_HTTP_cli(CE_HTTP_TOKEN.encode() + b'\n')
        transport = CE_HTTP_Transport()
        primary = KeyboardInterrupt()
        transport.failure = primary
        with CE_HTTP_patch.object(CE_HTTP_http, 'sys', fake), CE_HTTP_patch.object(CE_HTTP_http, 'HTTPSConnection', transport.connect):
            try:
                CE_HTTP_http.main()
            except KeyboardInterrupt as error:
                self.assertIs(error, primary)
                CE_HTTP_assert_cleared(self, error)
            else:
                self.fail('Interrupt was suppressed')

    def test_cli_github_and_anonymous_api_keep_independent_stdin_behavior(self):
        for mode, url in (('api', CE_HTTP_URL), ('github', CE_HTTP_GITHUB_URL)):
            fake, stream, output, error = CE_HTTP_cli(b'', argv=['http.py', url, '10', mode])
            fake.stdin.readline = CE_HTTP_Mock(return_value=' github-short\n')
            transport = CE_HTTP_Transport()
            with self.subTest(mode=mode), CE_HTTP_patch.object(CE_HTTP_http, 'sys', fake), \
                    CE_HTTP_patch.object(CE_HTTP_http, 'HTTPSConnection', transport.connect):
                self.assertEqual(CE_HTTP_http.main(), 0)
            self.assertEqual(stream.reads, [])
            self.assertEqual(fake.stdin.readline.call_count, int(mode == 'github'))
            self.assertEqual((output.getvalue(), error.getvalue()), (b'{}', ''))


class CEHttpOld401ControlTest(CE_HTTP_unittest.TestCase):
    def test_existing_anonymous_ce_request_observes_auth_required_401(self):
        # This exact preexisting request API/target also runs against original9faf source.
        transport = CE_HTTP_Transport(auth_required=True)
        with CE_HTTP_patch.object(CE_HTTP_http, 'HTTPSConnection', transport.connect):
            with self.assertRaises(CE_HTTP_HTTPError) as got:
                CE_HTTP_http.request(CE_HTTP_URL, 10)
        self.assertEqual(got.exception.code, 401)
        got.exception.close()
        self.assertEqual(len(transport.connections), 1)
        self.assertNotIn('Authorization', transport.connections[0].calls[0][2])

    def test_unused_api_credential_refuses_before_the_old_auth_required_401_seam(self):
        # On original source this reaches actual anonymous401, then fails the final
        # assertion semantically. It does not call a missing CE mode/helper.
        transport = CE_HTTP_Transport(auth_required=True)
        refused = False
        with CE_HTTP_patch.object(CE_HTTP_http, 'HTTPSConnection', transport.connect):
            try:
                CE_HTTP_http.request(CE_HTTP_URL, 10, 'api', CE_HTTP_TOKEN)
            except ValueError:
                refused = True
            except CE_HTTP_HTTPError as error:
                self.assertEqual(error.code, 401)
                error.close()
        self.assertTrue(refused, 'Unused credential was ignored and anonymous CE reached401')
        self.assertEqual(transport.connections, [])



ARGV_CANARY = 'argv-canary-7f3a9c'
CHILD_CANARY = b'child-output-canary-51e0'


def expired_capture(command, *, timeout, monitor=None, label=None, origin=None):
    """Run a real local shell child until capture raises, and return what it raised."""
    keywords = {} if label is None else {'label': label, 'origin': origin}
    try:
        capture(['/bin/sh', '-c', command, ARGV_CANARY], cwd=Path.cwd(), env={'PATH': '/usr/bin:/bin'},
                timeout=timeout, monitor=monitor, **keywords)
    except BaseException as error:  # the test inspects whatever escaped
        return error
    raise AssertionError('capture returned')


def timeout_error(label, expiry='drain'):
    error = PublishError('Command timed out')
    # A wait expiry leaves no pipe open, and a drain expiry leaves at least one.
    error.timeout_record = sonar_exec._Timing(label, 100.0, 145.0, None).record(
        expiry, 145.5, 0 if expiry == 'wait' else 3, None)
    return error


class TimeoutRecordTest(unittest.TestCase):
    """Bounded evidence for an expired command, built before teardown."""

    def test_wait_expiry_is_generic_and_never_names_the_command(self):
        # The child closes both pipes, so drain ends and the timed wait expires.
        with patch.object(sonar_exec.os, 'killpg', wraps=os.killpg) as killpg, \
             patch.object(subprocess.Popen, 'wait', autospec=True, side_effect=subprocess.Popen.wait) as wait:
            error = expired_capture('exec >&- 2>&-; exec sleep 5', timeout=0.5)
        self.assertIs(type(error), PublishError)
        self.assertEqual(str(error), 'Command timed out')
        self.assertTrue(error.__suppress_context__)
        self.assertNotIn(ARGV_CANARY, ''.join(traceback.format_exception(error)))
        killpg.assert_called_once()
        # One timed wait, then the reap after the kill (and Popen's own exit wait, already reaped).
        self.assertEqual(['timeout' in entry.kwargs for entry in wait.call_args_list], [True, False, False])

    def test_wait_expiry_record_knows_only_what_was_already_observed(self):
        start = time.monotonic()
        error = expired_capture('exec >&- 2>&-; exec sleep 5', timeout=0.5, label='run_go', origin=(start, start + 30))
        record = error.timeout_record
        self.assertIs(type(record), sonar_exec.TimeoutRecord)
        self.assertEqual((record.label, record.expiry, record.open, record.child), ('run_go', 'wait', 0, 'unknown'))
        self.assertEqual(record.budget_ms, 500)
        self.assertGreaterEqual(record.elapsed_ms, 500)
        self.assertEqual((record.payload_ms, record.origin_budget_ms), (0, 30_000))
        self.assertGreaterEqual(record.origin_elapsed_ms, record.elapsed_ms)
        self.assertLessEqual(record.spawn_ms, record.elapsed_ms)

    def test_drain_expiry_records_the_still_registered_pipes(self):
        for command, mask in (('exec sleep 5', 3), ('exec >&-; exec sleep 5', 2), ('exec 2>&-; exec sleep 5', 1)):
            with self.subTest(mask=mask), patch.object(sonar_exec.os, 'killpg', wraps=os.killpg) as killpg:
                error = expired_capture(command, timeout=0.25, label='run_js')
                self.assertIs(type(error), PublishError)
                self.assertEqual(str(error), 'Command timed out')
                record = error.timeout_record
                self.assertEqual((record.expiry, record.open, record.child, record.label), ('drain', mask, 'unknown', 'run_js'))
                self.assertEqual(record.budget_ms, 250)
                self.assertGreaterEqual(record.elapsed_ms, 250)
                self.assertEqual((record.origin_budget_ms, record.origin_elapsed_ms), (None, None))
                killpg.assert_called_once()

    def test_drain_expiry_reports_an_exit_only_when_it_was_already_known(self):
        for returncode, child in ((0, 'exited'), (None, 'unknown')):
            out_read, out_write = os.pipe()
            err_read, err_write = os.pipe()
            with self.subTest(child=child), open(out_read, 'rb', buffering=0) as out, \
                 open(err_read, 'rb', buffering=0) as err:
                process = SimpleNamespace(stdout=out, stderr=err, returncode=returncode,
                                          poll=Mock(side_effect=AssertionError('polled')),
                                          wait=Mock(side_effect=AssertionError('reaped')))
                timing = sonar_exec._Timing('run_c', 10.0, 11.0, None)
                with patch.object(sonar_exec.time, 'monotonic', return_value=11.5), \
                     self.assertRaisesRegex(PublishError, '^Command timed out$') as raised:
                    sonar_exec.drain_output(process, 11.0, 100, None, timing)
                self.assertEqual(raised.exception.timeout_record, sonar_exec.TimeoutRecord(
                    'run_c', 'drain', 1000, 1500, 0, 0, None, None, 3, child))
            os.close(out_write)
            os.close(err_write)

    def test_a_pipe_snapshot_that_fails_leaves_the_record_out(self):
        selector = Mock(get_map=Mock(side_effect=ValueError(ARGV_CANARY)))
        process = SimpleNamespace(stdout=object(), stderr=object(), returncode=None)
        self.assertIsNone(sonar_exec._drain_record(sonar_exec._Timing('run_go', 0, 1, None), 2, selector, process))

    def test_a_drain_without_timing_keeps_the_generic_error_only(self):
        out_read, out_write = os.pipe()
        err_read, err_write = os.pipe()
        self.addCleanup(os.close, out_write)
        self.addCleanup(os.close, err_write)
        with open(out_read, 'rb', buffering=0) as out, open(err_read, 'rb', buffering=0) as err:
            process = SimpleNamespace(stdout=out, stderr=err, returncode=None)
            with patch.object(sonar_exec.time, 'monotonic', return_value=5.0), \
                 self.assertRaisesRegex(PublishError, '^Command timed out$') as raised:
                sonar_exec.drain_output(process, 5.0, 100, None)
        self.assertFalse(hasattr(raised.exception, 'timeout_record'))

    def test_a_monitor_timeout_is_not_converted(self):
        raised = subprocess.TimeoutExpired(['monitor-canary'], 1)
        with patch.object(sonar_exec.os, 'killpg', wraps=os.killpg) as killpg:
            error = expired_capture('exec sleep 5', timeout=5, monitor=Mock(side_effect=raised), label='git_fetch')
        self.assertIs(error, raised)
        self.assertFalse(hasattr(error, 'timeout_record'))
        killpg.assert_called_once()

    def test_success_is_unchanged_and_never_kills(self):
        with patch.object(sonar_exec.os, 'killpg') as killpg:
            result = capture(['/bin/sh', '-c', 'printf ok; printf err >&2'], cwd=Path.cwd(), env={}, label='git_read')
            payload = capture(['/bin/cat'], cwd=Path.cwd(), env={}, payload=b'in', label='ce_api')
        self.assertEqual(result, (0, b'ok', b'err'))
        self.assertEqual(payload, (0, b'in', b''))
        killpg.assert_not_called()

    def test_record_uses_the_original_clocks_and_bounds_every_value(self):
        timing = sonar_exec._Timing('pull_go', 100, 460, (90, 120))
        timing.spawned, timing.written = 100.25, 101.0
        self.assertEqual(timing.record('drain', 461, 2, None), sonar_exec.TimeoutRecord(
            'pull_go', 'drain', 360_000, 361_000, 250, 750, 30_000, 371_000, 2, 'unknown'))
        huge = sonar_exec._Timing('pull_go', 0.0, 1e308, (0.0, 1e308)).record('wait', 1e308, 0, None)
        self.assertEqual((huge.budget_ms, huge.elapsed_ms, huge.origin_budget_ms), (10 ** 9,) * 3)
        backwards = sonar_exec._Timing('pull_go', 100.0, 130.0, None).record('wait', 50.0, 0, 3)
        self.assertEqual((backwards.elapsed_ms, backwards.child), (0, 'exited'))
        endless = sonar_exec._Timing('pull_go', -1e308, 1e308, None).record('wait', 0.0, 0, None)
        self.assertEqual(endless.budget_ms, 0)

    def test_untrusted_labels_and_origins_fall_back_without_conversion(self):
        class Loud(str):
            def __str__(self):
                raise AssertionError('converted')
        for label in ('git_push', 'run_go\n', Loud('run_go'), b'run_go', None, ['run_go'], {'run_go': 1}):
            with self.subTest(label=label):
                record = sonar_exec._Timing(label, 0, 30, None).record('drain', 31, 3, None)
                self.assertEqual(record.label, 'unknown')
        for origin in ((True, 30), (0,), [0, 30], (30, 0), (float('nan'), 30), (0, float('inf')),
                       ('0', '30'), (0, 30, 60), 'origin'):
            with self.subTest(origin=origin):
                record = sonar_exec._Timing('run_go', 0, 30, origin).record('drain', 31, 3, None)
                self.assertEqual((record.origin_budget_ms, record.origin_elapsed_ms), (None, None))

    def test_drain_expiry_observes_an_exited_child_without_reaping_it(self):
        # The direct child exits at once; its background job keeps both pipes, so the drain expires.
        states = []
        real_killpg = os.killpg

        def killpg(pgid, signum):
            # At the kill the child must still be an unreaped zombie, so its pid and group are reserved.
            states.append(Path(f'/proc/{pgid}/stat').read_text().rsplit(')', 1)[1].split()[0])
            return real_killpg(pgid, signum)
        with patch.object(sonar_exec.os, 'killpg', side_effect=killpg) as kill:
            error = expired_capture('sleep 5 & exit 0', timeout=0.5, label='retire_rmi')
        record = error.timeout_record
        self.assertEqual((record.expiry, record.open, record.child), ('drain', 3, 'exited'))
        self.assertEqual(states, ['Z'])
        kill.assert_called_once()

    def test_a_running_or_unobservable_child_stays_unknown(self):
        error = expired_capture('exec sleep 5', timeout=0.25, label='retire_rmi')
        self.assertEqual((error.timeout_record.open, error.timeout_record.child), (3, 'unknown'))
        for failure in (OSError('fixture'), ChildProcessError('fixture'), ValueError('fixture')):
            with self.subTest(failure=type(failure).__name__), \
                 patch.object(sonar_exec.os, 'waitid', side_effect=failure), \
                 patch.object(sonar_exec.os, 'killpg', wraps=os.killpg) as kill:
                error = expired_capture('sleep 5 & exit 0', timeout=0.25, label='retire_rmi')
                self.assertEqual(str(error), 'Command timed out')
                self.assertEqual(error.timeout_record.child, 'unknown')
                kill.assert_called_once()

    def test_the_observation_reports_only_this_childs_exit(self):
        process = Mock(pid=4242, returncode=None)
        for observed, expected in ((None, None), (SimpleNamespace(si_pid=4243, si_status=0), None),
                                   (SimpleNamespace(si_pid=4242, si_status=None), None),
                                   (SimpleNamespace(si_pid=4242, si_status=0), 0),
                                   (SimpleNamespace(si_pid=4242, si_status=9), 9)):
            with self.subTest(observed=observed), patch.object(sonar_exec.os, 'waitid', return_value=observed) as waitid:
                self.assertEqual(sonar_exec._observed_exit(process), expected)
                waitid.assert_called_once_with(os.P_PID, 4242, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        process.returncode = 3
        with patch.object(sonar_exec.os, 'waitid') as waitid:
            self.assertEqual(sonar_exec._observed_exit(process), 3)
        waitid.assert_not_called()

    def test_an_interruption_while_observing_is_not_masked_and_still_tears_down(self):
        with patch.object(sonar_exec.os, 'waitid', side_effect=KeyboardInterrupt), \
             patch.object(sonar_exec.os, 'killpg', wraps=os.killpg) as kill:
            error = expired_capture('sleep 5 & exit 0', timeout=0.25, label='retire_rmi')
        self.assertIs(type(error), KeyboardInterrupt)
        kill.assert_called_once()

    def test_a_record_that_cannot_be_built_is_left_out(self):
        timing = sonar_exec._Timing('run_go', 0, 30, None)
        with patch.object(sonar_exec, 'TimeoutRecord', side_effect=RuntimeError('broken')):
            self.assertIsNone(timing.record('drain', 31, 3, None))
        with patch.object(sonar_exec.time, 'monotonic', side_effect=RuntimeError('clock')):
            self.assertIsNone(timing.record('wait', None, 0, None))

    def test_notice_renders_exactly_ten_validated_fields(self):
        record = sonar_exec.TimeoutRecord('run_py_root', 'drain', 1_200_000, 1_200_013, 41, 0, None, None, 3, 'unknown')
        error = PublishError('Command timed out')
        error.timeout_record = record
        self.assertEqual(sonar_exec.timeout_notice(error),
                         '::notice::measure-timeout v1 label=run_py_root expiry=drain budget_ms=1200000 '
                         'elapsed_ms=1200013 spawn_ms=41 payload_ms=0 origin_budget_ms=none '
                         'origin_elapsed_ms=none open=3 child=unknown')
        error.timeout_record = sonar_exec.TimeoutRecord('store_inventory', 'wait', 8000, 8001, 1, 0, 30_000, 30_001, 0, 'exited')
        self.assertTrue(sonar_exec.timeout_notice(error).endswith(
            'origin_budget_ms=30000 origin_elapsed_ms=30001 open=0 child=exited'))

    def test_notice_refuses_anything_but_an_exact_valid_record(self):
        good = dict(label='run_c', expiry='wait', budget_ms=1, elapsed_ms=1, spawn_ms=0, payload_ms=0,
                    origin_budget_ms=None, origin_elapsed_ms=None, open=0, child='unknown')
        lookalike = SimpleNamespace(**good)
        Sub = type('Sub', (sonar_exec.TimeoutRecord,), {'__slots__': ()})
        cases = [None, lookalike, Sub(**good), str(ARGV_CANARY)]
        for name, value in (('label', ARGV_CANARY), ('label', 'run_c\n'), ('expiry', 'poll'), ('child', 'live'),
                            ('open', 4), ('open', True), ('budget_ms', -1), ('budget_ms', 10 ** 9 + 1),
                            ('budget_ms', 1.0), ('elapsed_ms', True), ('origin_budget_ms', 'none'),
                            ('origin_elapsed_ms', -5)):
            cases.append(sonar_exec.TimeoutRecord(**{**good, name: value}))
        for record in cases:
            with self.subTest(record=record):
                error = PublishError('Command timed out')
                error.timeout_record = record
                self.assertIsNone(sonar_exec.timeout_notice(error))
        self.assertIsNone(sonar_exec.timeout_notice(PublishError('Command timed out')))
        self.assertIsNone(sonar_exec.timeout_notice(ValueError(ARGV_CANARY)))

    def test_notice_refuses_fields_that_cannot_occur_together(self):
        good = dict(label='run_c', expiry='wait', budget_ms=1, elapsed_ms=1, spawn_ms=0, payload_ms=0,
                    origin_budget_ms=None, origin_elapsed_ms=None, open=0, child='unknown')
        error = PublishError('Command timed out')
        for expiry, mask in (('wait', 0), ('drain', 1), ('drain', 2), ('drain', 3)):
            for origin in ((None, None), (30_000, 30_001)):
                with self.subTest(expiry=expiry, open=mask, origin=origin):
                    error.timeout_record = sonar_exec.TimeoutRecord(**{
                        **good, 'expiry': expiry, 'open': mask,
                        'origin_budget_ms': origin[0], 'origin_elapsed_ms': origin[1]})
                    budget, elapsed = ('none', 'none') if origin[0] is None else origin
                    self.assertEqual(sonar_exec.timeout_notice(error),
                                     f'::notice::measure-timeout v1 label=run_c expiry={expiry} budget_ms=1 '
                                     f'elapsed_ms=1 spawn_ms=0 payload_ms=0 origin_budget_ms={budget} '
                                     f'origin_elapsed_ms={elapsed} open={mask} child=unknown')
        # Each case breaks one rule of an otherwise valid record.
        for change in ({'open': 1}, {'open': 2}, {'open': 3}, {'expiry': 'drain'},
                       {'origin_budget_ms': 30_000}, {'origin_elapsed_ms': 30_001},
                       {'expiry': 'drain', 'open': 3, 'origin_elapsed_ms': 30_001}):
            with self.subTest(**change):
                error.timeout_record = sonar_exec.TimeoutRecord(**{**good, **change})
                self.assertIsNone(sonar_exec.timeout_notice(error))


def bound_store(**methods):
    """A store whose removal and engine calls run the real Store code over mocks."""
    store = Mock(spec=sandbox.Store)
    store.flags, store.env, store.root, store.pin_failure = ['podman'], {}, Path('/unused-test-path'), None
    for name in methods.get('real', ()):
        getattr(store, name).side_effect = (lambda name: lambda *args, **kwargs:
                                            getattr(sandbox.Store, name)(store, *args, **kwargs))(name)
    return store


def run_container(store):
    try:
        return sandbox.Store.run(store, 'image', ['--network=none'], ['-ec', 'unused'], limit=8, timeout=1)
    except BaseException as error:  # the test inspects whatever escaped
        return error


class RunRemovalPrecedenceTest(unittest.TestCase):
    """A returned run failure stays first when its single removal sequence then fails."""

    def removal(self, *results):
        store = bound_store(real=('remove_container',))
        store.invoke.return_value = (7, CHILD_CANARY, CHILD_CANARY)
        store.require.side_effect = list(results)
        return store

    def test_a_failed_run_survives_a_failed_removal(self):
        expired = PublishError('Command timed out')
        for name, results, calls in (
                ('rm expiry', [expired], 1),
                ('verification expiry', [b'', expired], 2),
                ('container remains', [b'', b'container-id'], 2)):
            store = self.removal(*results)
            with self.subTest(name):
                error = run_container(store)
                self.assertIs(type(error), PublishError)
                self.assertEqual(str(error), 'Private container run failed (exit 7)')
                self.assertEqual(error.__notes__, ['Private container removal failed (PublishError)'])
                self.assertTrue(error.__suppress_context__)
                rendered = ''.join(traceback.format_exception(error))
                self.assertNotIn(CHILD_CANARY.decode(), rendered)
                self.assertEqual([entry.args for entry in store.require.call_args_list],
                                 [('rm', '--force', '--ignore', 'sonar-publisher'), ('ps', '--all', '--quiet')][:calls])
                store.remove_container.assert_called_once_with()

    def test_failed_run_after_failed_removal_carries_no_timeout_record(self):
        store = self.removal(timeout_error('container_remove'))
        error = run_container(store)
        self.assertIsNone(sonar_exec.timeout_notice(error))

    def test_a_clean_exit_keeps_the_removal_failure_first(self):
        for results in ([timeout_error('container_remove')], [b'', timeout_error('container_remove', 'wait')]):
            store = self.removal(*results)
            store.invoke.return_value = (0, b'', b'')
            with self.subTest(calls=len(results)):
                error = run_container(store)
                self.assertIs(error, results[-1])
                self.assertIn('label=container_remove', sonar_exec.timeout_notice(error))
                self.assertFalse(hasattr(error, '__notes__'))

    def test_a_raised_run_stays_first_and_keeps_its_own_record(self):
        primary = timeout_error('run_py_root')
        store = self.removal(timeout_error('container_remove'))
        store.invoke.side_effect = primary
        error = run_container(store)
        self.assertIs(error, primary)
        self.assertEqual(error.__notes__, ['Private container removal failed (PublishError)'])
        self.assertIn('label=run_py_root', sonar_exec.timeout_notice(error))
        store.remove_container.assert_called_once_with()

    def test_a_successful_removal_returns_the_exact_result(self):
        for status in (0, 7, 21, 22, 23, 125):
            store = self.removal(b'', b'')
            store.invoke.return_value = (status, b'out', b'err')
            with self.subTest(status=status):
                self.assertEqual(run_container(store), (status, b'out', b'err'))

    def test_an_interruption_during_removal_is_not_converted(self):
        for interruption in (KeyboardInterrupt(), SystemExit(3)):
            store = self.removal(interruption)
            with self.subTest(interruption=type(interruption).__name__):
                self.assertIs(run_container(store), interruption)

    def test_a_malformed_result_cannot_break_the_cleanup_error(self):
        expired = PublishError('Command timed out')
        for result in (None, 7, (7,), ('7', b'', b''), (True, b'', b''), [7, b'', b'']):
            store = self.removal(expired)
            store.invoke.return_value = result
            with self.subTest(result=result):
                self.assertIs(run_container(store), expired)

    def test_a_pin_failure_during_removal_stays_latched(self):
        store = bound_store(real=('remove_container', 'require'))

        def invoke(*args, **kwargs):
            # The run returns exit 7; the removal then reaches the real pin check.
            return (7, b'', b'') if args[0] == 'run' else sandbox.Store.invoke(store, *args, **kwargs)

        def identity_changed():
            store.pin_failure = 'Private Podman store identity changed'
            raise PublishError(store.pin_failure)
        store.invoke.side_effect = invoke
        store.check_pins.side_effect = identity_changed
        with patch.object(sandbox, 'capture', side_effect=AssertionError('engine called')) as engine:
            error = run_container(store)
            self.assertEqual(str(error), 'Private container run failed (exit 7)')
            self.assertEqual(store.pin_failure, 'Private Podman store identity changed')
            store.check_pins.side_effect = lambda: sandbox.Store.check_pins(store)
            store.retired = False
            with patch.object(sandbox.shutil, 'rmtree', side_effect=AssertionError('removed')):
                self.assertRaisesRegex(PublishError, 'identity changed', sandbox.Store.cleanup, store)
            engine.assert_not_called()
        self.assertFalse(store.retired)
        store.release.assert_called_once_with()


class TimeoutLabelTest(unittest.TestCase):
    """Fixed call-site labels reach capture by explicit keyword."""

    def test_both_removal_commands_are_labelled_and_run_once(self):
        store = bound_store(real=('remove_container',))
        store.require.return_value = b''
        sandbox.Store.remove_container(store)
        self.assertEqual(store.require.call_args_list, [
            call('rm', '--force', '--ignore', 'sonar-publisher', timeout=45, label='container_remove'),
            call('ps', '--all', '--quiet', label='container_remove')])

    def test_store_retirement_and_identity_keep_their_own_labels(self):
        store = bound_store(real=('cleanup',))
        store.require.return_value = b''
        with patch.object(sandbox.shutil, 'rmtree'), patch.object(Path, 'lstat', side_effect=FileNotFoundError):
            store.runtime = Path('/unused-runtime')
            sandbox.Store.cleanup(store)
        self.assertEqual([entry.kwargs['label'] for entry in store.require.call_args_list],
                         ['retire_rm', 'retire_ps', 'retire_inventory', 'retire_images', 'retire_unshare'])
        store = bound_store(real=('verify',))
        store.runtime = Path('/unused-runtime')
        store.require.return_value = b'/unused-test-path/graph|/unused-runtime/run|vfs|true'
        sandbox.Store.verify(store)
        self.assertEqual(store.require.call_args.kwargs, {'label': 'store_info'})

    def test_store_calls_forward_only_explicit_keywords(self):
        store = bound_store(real=('require', 'invoke'))
        seen = []
        with patch.object(sandbox, 'capture', side_effect=lambda command, **kwargs: seen.append(kwargs) or (0, b'', b'')):
            sandbox.Store.require(store, 'ps', label='retire_ps')
            sandbox.Store.invoke(store, 'run', payload=b'x', timeout=5, limit=9, label='run_go', origin=(1, 2))
        self.assertEqual(seen[0], {'env': {}, 'cwd': store.root, 'timeout': 30, 'limit': 1_000_000,
                                   'label': 'retire_ps', 'origin': None})
        self.assertEqual(seen[1], {'env': {}, 'cwd': store.root, 'timeout': 5, 'limit': 9, 'payload': b'x',
                                   'label': 'run_go', 'origin': (1, 2)})
        with self.assertRaises(TypeError):
            sandbox.Store.require(store, 'ps', payload=b'x')
        with self.assertRaises(TypeError):
            sandbox.Store.invoke(store, 'ps', unexpected=1)
        monitored = []
        with patch.object(sandbox, 'capture', side_effect=lambda command, **kwargs: monitored.append(kwargs) or (0, b'', b'')):
            sandbox.Store.invoke(store, 'ps', monitor=print)
        self.assertIn('monitor', monitored[0])

    def test_python_measurement_roles_come_from_the_fixed_image_map(self):
        self.assertEqual(sandbox.PYTHON_LABELS, {sandbox.PYTHON: ('pull_py_root', 'run_py_root'),
                                                 sandbox.PYTHON_OWN: ('pull_py_own', 'run_py_own')})
        self.assertLessEqual({label for pair in sandbox.PYTHON_LABELS.values() for label in pair}, sonar_exec.LABELS)

    def test_cloud_requests_carry_their_fixed_labels(self):
        seen = []

        def http_child(command, **kwargs):
            seen.append(kwargs['label'])
            return 0, b'{}', b''
        with patch.object(cloud, 'capture', side_effect=http_child), patch.object(cloud, 'GITHUB_TOKEN', None):
            cloud.github('pulls/1')
            cloud.sonar('qualitygates/project_status', projectKey=cloud.PROJECT)
            cloud.download('https://example.invalid/wheel', 10, mode='wheel', label='wheel')
            cloud.download('https://example.invalid/other', 10)
        self.assertEqual(seen, ['github_api', 'sonar_api', 'wheel', 'unknown'])

    def test_every_label_used_in_the_sources_is_in_the_closed_set(self):
        sources = Path(sandbox.__file__).parent
        used = set()
        for name in ('sonar_sandbox.py', 'sonar_cloud.py'):
            used |= set(re.findall(r"label='([a-z_]+)'", (sources / name).read_text()))
        self.assertTrue(used)
        self.assertLessEqual(used, sonar_exec.LABELS)


class StoreRetirementRoleTest(unittest.TestCase):
    """Each fixed store leaf names its role in every retirement label; any other leaf stays generic."""

    def retire(self, leaf, inventory=b''):
        store = bound_store(real=('cleanup',))
        store.root = Path('/unused-test-path') / leaf
        store.runtime = Path('/unused-runtime')
        store.require.side_effect = lambda *args, **kwargs: inventory if '--no-trunc' in args else b''
        with patch.object(sandbox.shutil, 'rmtree'), patch.object(Path, 'lstat', side_effect=FileNotFoundError):
            sandbox.Store.cleanup(store)
        return [entry.kwargs['label'] for entry in store.require.call_args_list]

    def test_every_fixed_store_leaf_names_its_role(self):
        image = f'sha256:{"a" * 64}\n'.encode()
        for leaf, role in (('measure-store', 'measure'), ('measure-go-store', 'go'),
                           ('measure-js-store', 'js'), ('scan-store', 'scan')):
            with self.subTest(leaf=leaf):
                self.assertEqual(self.retire(leaf, image), [
                    f'retire_rm_{role}', f'retire_ps_{role}', f'retire_inventory_{role}', f'retire_rmi_{role}',
                    f'retire_images_{role}', f'retire_unshare_{role}'])

    def test_any_other_leaf_keeps_the_generic_labels(self):
        for leaf in ('store', 'python-copy', 'measure-store-2'):
            with self.subTest(leaf=leaf):
                self.assertEqual(self.retire(leaf), ['retire_rm', 'retire_ps', 'retire_inventory',
                                                     'retire_images', 'retire_unshare'])
        for leaf in (None, b'measure-store', 7):
            with self.subTest(leaf=leaf):
                self.assertEqual(sandbox.retire_labels(leaf)['rmi'], 'retire_rmi')

    def test_the_role_tables_are_closed_and_agree(self):
        self.assertEqual(sorted(sandbox.RETIRE_ROLES.values()), sorted(sonar_exec.RETIRE_ROLES))
        self.assertEqual(set(sandbox.RETIRE_ROLES),
                         set(sandbox.STORE_LEAVES) - {sandbox.PYTHON_COPY, sandbox.PYTHON_COPY_OWN,
                                                      sandbox.TOOLING_OWN})
        every = {label for leaf in (*sandbox.RETIRE_ROLES, 'store') for label in sandbox.retire_labels(leaf).values()}
        self.assertEqual(len(every), len(sonar_exec.RETIRE_STEPS) * (len(sonar_exec.RETIRE_ROLES) + 1))
        self.assertLessEqual(every, sonar_exec.LABELS)
        self.assertTrue(all(re.fullmatch(r'[a-z_]+', label) for label in sonar_exec.LABELS))

    def test_a_role_label_reaches_the_one_safe_notice(self):
        error = PublishError('Command timed out')
        error.timeout_record = sonar_exec._Timing('retire_rmi_measure', 0.0, 45.0, None).record('drain', 45.001, 3, None)
        self.assertEqual(sonar_exec.timeout_notice(error),
                         '::notice::measure-timeout v1 label=retire_rmi_measure expiry=drain budget_ms=45000 '
                         'elapsed_ms=45001 spawn_ms=0 payload_ms=0 origin_budget_ms=none origin_elapsed_ms=none '
                         'open=3 child=unknown')


class StoreImageRetirementTest(unittest.TestCase):
    """Images leave a store one bounded command per distinct full ID, or retirement stops."""

    A, B = f'sha256:{"a" * 64}', 'b' * 64

    def store(self, inventory, *, failing=None, remaining=b'', leaf='measure-store'):
        store = bound_store(real=('cleanup',))
        store.root = Path('/unused-test-path') / leaf
        store.runtime = Path('/unused-runtime')
        store.retired = False

        def require(*args, **kwargs):
            if args == failing:
                raise failing_error
            if args == ('images', '--quiet', '--no-trunc'):
                return inventory
            if args == ('images', '--quiet'):
                return remaining
            return b''
        failing_error = PublishError('Command timed out')
        store.require.side_effect = require
        store.error = failing_error
        return store

    def cleanup(self, store):
        with patch.object(sandbox.shutil, 'rmtree') as rmtree, patch.object(Path, 'lstat', side_effect=FileNotFoundError):
            try:
                sandbox.Store.cleanup(store)
            except BaseException as error:  # the test inspects whatever escaped
                return error, rmtree
        return None, rmtree

    def calls(self, store):
        return [(entry.args, entry.kwargs) for entry in store.require.call_args_list]

    def test_each_distinct_image_is_removed_once_by_its_full_id(self):
        store = self.store(f'{self.B}\n{self.A}\n{self.A}\nsha256:{self.B}\n'.encode(), leaf='sonar-store')
        error, rmtree = self.cleanup(store)
        self.assertIsNone(error)
        self.assertEqual(self.calls(store), [
            (('rm', '--force', '--all'), {'timeout': 45, 'label': 'retire_rm'}),
            (('ps', '--all', '--quiet'), {'label': 'retire_ps'}),
            (('images', '--quiet', '--no-trunc'), {'limit': 4096, 'label': 'retire_inventory'}),
            (('rmi', '--force', self.A), {'timeout': 45, 'label': 'retire_rmi'}),
            (('rmi', '--force', self.B), {'timeout': 45, 'label': 'retire_rmi'}),
            (('images', '--quiet'), {'label': 'retire_images'}),
            (('unshare', '/usr/bin/rm', '-rf', '--', '/unused-test-path/sonar-store/graph'),
             {'timeout': 45, 'label': 'retire_unshare'})])
        self.assertTrue(store.retired)
        self.assertEqual(rmtree.call_count, 2)
        store.release.assert_called_once_with()

    def test_an_empty_inventory_removes_nothing_and_still_checks_and_retires(self):
        store = self.store(b'')
        self.assertIsNone(self.cleanup(store)[0])
        self.assertEqual([args[0] for args, _ in self.calls(store)], ['rm', 'ps', 'images', 'images', 'unshare'])
        self.assertTrue(store.retired)

    def test_a_failed_removal_stops_every_later_step(self):
        inventory = f'{self.A}\n{self.B}\n'.encode()
        for failing, removed in ((('rmi', '--force', self.A), [self.A]), (('rmi', '--force', self.B), [self.A, self.B])):
            with self.subTest(failing=failing[2][:12]):
                store = self.store(inventory, failing=failing, leaf='sonar-store')
                error, rmtree = self.cleanup(store)
                self.assertIs(error, store.error)
                self.assertEqual([args[2] for args, _ in self.calls(store) if args[0] == 'rmi'], removed)
                self.assertNotIn(('images', '--quiet'), [args for args, _ in self.calls(store)])
                self.assertNotIn('unshare', [args[0] for args, _ in self.calls(store)])
                rmtree.assert_not_called()
                self.assertFalse(store.retired)
                store.release.assert_called_once_with()

    def test_a_refused_inventory_removes_no_image(self):
        long = f'{self.A}\n'.encode() * 80
        cases = {
            'no final newline': self.A.encode(),
            'blank record': f'{self.A}\n\n'.encode(),
            'short id': f'{"a" * 63}\n'.encode(),
            'long id': f'{"a" * 65}\n'.encode(),
            'upper case': f'{"A" * 64}\n'.encode(),
            'option-like': b'--all\n',
            'name': b'docker.io/library/python:3.12\n',
            'prefix only': b'sha256:\n',
            'other digest': f'sha512:{"a" * 64}\n'.encode(),
            'spaces': f' {self.A}\n'.encode(),
            'carriage return': f'{self.A}\r\n'.encode(),
            'three images': ''.join(f'{c * 64}\n' for c in 'abc').encode(),
        }
        for name, inventory in cases.items():
            with self.subTest(name=name):
                store = self.store(inventory)
                error, rmtree = self.cleanup(store)
                self.assertIsInstance(error, PublishError)
                self.assertRegex(str(error), 'image inventory is malformed|more images than expected')
                self.assertEqual([args[0] for args, _ in self.calls(store)], ['rm', 'ps', 'images'])
                rmtree.assert_not_called()
                self.assertFalse(store.retired)
        # Duplicates of two images stay within the bound however often they are listed.
        self.assertEqual(sandbox.image_inventory(long + f'{self.B}\n'.encode(), 2), [self.A, self.B])

    def test_only_the_serial_python_pair_retires_two_images_from_the_measurement_store(self):
        inventory = (self.A + '\n' + self.B + '\n').encode()
        store = self.store(inventory)
        store.serial_pair = True
        self.assertIsNone(self.cleanup(store)[0])
        extra = self.store(inventory, leaf='measure-own-store')
        extra.serial_pair = True
        self.assertRegex(str(self.cleanup(extra)[0]), 'more images than expected')

    def test_each_fixed_store_refuses_more_images_than_its_role_pulls(self):
        two = f'{self.A}\n{self.B}\n'.encode()
        for leaf in ('measure-store', 'measure-own-store', 'measure-go-store', 'measure-js-store', 'scan-store'):
            with self.subTest(leaf=leaf):
                store = self.store(two, leaf=leaf)
                error, rmtree = self.cleanup(store)
                self.assertRegex(str(error), 'more images than expected')
                self.assertEqual([args[0] for args, _ in self.calls(store)], ['rm', 'ps', 'images'])
                rmtree.assert_not_called()
                self.assertFalse(store.retired)
                store = self.store(f'{self.B}\n{self.B}\n'.encode(), leaf=leaf)
                self.assertIsNone(self.cleanup(store)[0])
                self.assertEqual([args[2] for args, _ in self.calls(store) if args[0] == 'rmi'], [self.B])
        # Any other leaf, such as the scanner store of the hosted job, keeps the Python measurement bound.
        for leaf in ('sonar-store', 'sonar-measure-store'):
            with self.subTest(leaf=leaf):
                store = self.store(two, leaf=leaf)
                self.assertIsNone(self.cleanup(store)[0])
                self.assertEqual([args[2] for args, _ in self.calls(store) if args[0] == 'rmi'], [self.A, self.B])
                store = self.store(two + f'{"c" * 64}\n'.encode(), leaf=leaf)
                self.assertRegex(str(self.cleanup(store)[0]), 'more images than expected')
                self.assertNotIn('rmi', [args[0] for args, _ in self.calls(store)])
        self.assertEqual(sandbox.RETIRE_IMAGES, {'measure-store': 1, 'measure-own-store': 1, 'measure-go-store': 1,
                                                 'measure-js-store': 1, 'scan-store': 1})

    def test_an_inventory_failure_or_timeout_stops_before_any_removal(self):
        store = self.store(b'', failing=('images', '--quiet', '--no-trunc'))
        error, rmtree = self.cleanup(store)
        self.assertIs(error, store.error)
        self.assertEqual([args[0] for args, _ in self.calls(store)], ['rm', 'ps', 'images'])
        self.assertFalse(store.retired)
        rmtree.assert_not_called()

    def test_an_image_left_after_removal_still_refuses_retirement(self):
        store = self.store(f'{self.A}\n'.encode(), remaining=b'abc\n')
        error, rmtree = self.cleanup(store)
        self.assertRegex(str(error), 'An image remains')
        self.assertNotIn('unshare', [args[0] for args, _ in self.calls(store)])
        self.assertFalse(store.retired)
        rmtree.assert_not_called()

    def test_a_remaining_container_stops_before_the_inventory(self):
        store = bound_store(real=('cleanup',))
        store.root = Path('/unused-test-path/measure-store')
        store.retired = False
        store.require.side_effect = lambda *args, **kwargs: b'abc\n' if args[0] == 'ps' else b''
        error, _ = self.cleanup(store)
        self.assertRegex(str(error), 'A container remains')
        self.assertEqual([entry.args[0] for entry in store.require.call_args_list], ['rm', 'ps'])

    def test_an_interruption_during_a_removal_is_not_converted(self):
        store = self.store(f'{self.A}\n'.encode())
        interrupt = KeyboardInterrupt()
        store.require.side_effect = lambda *args, **kwargs: (
            (_ for _ in ()).throw(interrupt) if args[0] == 'rmi' else
            f'{self.A}\n'.encode() if '--no-trunc' in args else b'')
        error, rmtree = self.cleanup(store)
        self.assertIs(error, interrupt)
        self.assertFalse(store.retired)
        rmtree.assert_not_called()
        store.release.assert_called_once_with()

    def test_the_retirement_clock_grows_by_one_inventory_and_one_removal_per_extra_image(self):
        # Worst case: every command uses its whole cap and the store holds its most distinct images.
        # The previous single bulk removal was rm 45, ps 30, rmi --all 45, images 30, unshare 45 = 195.
        two = f'{self.A}\n{self.B}\n'.encode()
        for leaf, caps in (('measure-store', [45, 30, 30, 45, 30, 45]),
                           ('measure-own-store', [45, 30, 30, 45, 30, 45]),
                           ('measure-go-store', [45, 30, 30, 45, 30, 45]),
                           ('measure-js-store', [45, 30, 30, 45, 30, 45]),
                           ('scan-store', [45, 30, 30, 45, 30, 45]),
                           ('sonar-store', [45, 30, 30, 45, 45, 30, 45])):
            with self.subTest(leaf=leaf):
                store = self.store(two if sandbox.RETIRE_IMAGES.get(leaf, 2) == 2 else f'{self.A}\n'.encode(), leaf=leaf)
                self.assertIsNone(self.cleanup(store)[0])
                spent = [kwargs.get('timeout', sonar_exec.DEFAULT_TIMEOUT) for _, kwargs in self.calls(store)]
                self.assertEqual(spent, caps)
                self.assertEqual(sum(spent) - 195, 75 if len(caps) == 7 else 30)
        self.assertEqual(sandbox.RETIRE_IMAGE_LIMIT, 2)


class InventoryOriginTest(unittest.TestCase):
    def test_direct_inventory_refusals_stay_distinct_and_carry_no_record(self):
        for times, results in (([0, 30], [b'']), ([0, 0, 30], [b'']), ([0, 0, 0, 30], [b'', b''])):
            store = Mock(require=Mock(side_effect=results))
            private = lambda path: fixture_store(store, [], path)
            with self.subTest(times=times), patch.object(sandbox, 'private_store', private), \
                 patch.object(sandbox.time, 'monotonic', side_effect=times), patch.object(sandbox, 'measurement_mounts'):
                with self.assertRaisesRegex(PublishError, '^Generic Podman store inventory timed out$') as raised:
                    with sandbox.generic_child_store(Path('/unused-test-path'), 'go'):
                        pass
                self.assertIsNone(sonar_exec.timeout_notice(raised.exception))
                for entry in store.require.call_args_list:
                    self.assertEqual(entry.kwargs['origin'], (0, 30))


FIVE_BASE = '1' * 40
FIVE_HEAD = '2' * 40
FIVE_MOVED = '3' * 40


class DisjointFiveLabelTest(unittest.TestCase):
    """Fixed labels in checkout, coverage, C, Go and JS (integrated from the disjoint lane)."""

    def test_checkout_git_signature_default_and_explicit_label_forwarding(self):
        sig = inspect.signature(checkout.git)
        self.assertNotIn(
            inspect.Parameter.VAR_KEYWORD,
            [param.kind for param in sig.parameters.values()],
        )
        self.assertIn('label', sig.parameters)
        label_param = sig.parameters['label']
        self.assertEqual(label_param.kind, inspect.Parameter.KEYWORD_ONLY)
        self.assertEqual(label_param.default, sonar_exec.UNKNOWN)

        calls = []

        def fake_capture(command, **kwargs):
            calls.append((command, kwargs))
            return 0, b'ok\n', b''

        with TemporaryDirectory() as tmp, patch.object(checkout, 'capture', side_effect=fake_capture):
            env = checkout.git_env(Path(tmp))
            self.assertEqual(checkout.git(Path(tmp), env, 'status'), b'ok\n')
            self.assertEqual(checkout.git(Path(tmp), env, 'diff', label='git_diff'), b'ok\n')

        self.assertEqual(calls[0][1].get('label'), 'unknown')
        self.assertEqual(calls[1][1].get('label'), 'git_diff')

    def test_checkout_labels_all_git_calls_and_distinguishes_fetch_and_read(self):
        blob = b'print(1)\n'
        oid = sha1(f'blob {len(blob)}\0'.encode('ascii') + blob, usedforsecurity=False).hexdigest()
        listing = f'100644 blob {oid} {len(blob)}\ttool.py\0'.encode('ascii')
        recorded = []

        def fake_capture(command, **kwargs):
            recorded.append((command, kwargs))
            if 'fetch' in command:
                return 0, b'', b''
            if 'rev-parse' in command:
                ref = command[-1]
                if ref == 'refs/remotes/origin/main^{commit}':
                    seen = sum(1 for c, _ in recorded if 'rev-parse' in c and c[-1] == ref)
                    return 0, (FIVE_MOVED if seen == 1 else FIVE_BASE).encode('ascii') + b'\n', b''
                return 0, FIVE_HEAD.encode('ascii') + b'\n', b''
            if 'merge-base' in command:
                return 0, FIVE_BASE.encode('ascii') + b'\n', b''
            if '--count' in command:
                return 0, b'2\n', b''
            if 'ls-tree' in command:
                return 0, listing, b''
            if 'cat-file' in command:
                return 0, blob, b''
            return 0, b'', b''

        revision = checkout.Revision(head=FIVE_HEAD, base=FIVE_BASE, number=42, branch='feat')
        with TemporaryDirectory() as tmp, patch.object(checkout, 'capture', side_effect=fake_capture):
            repo, _env, merge_base = checkout.checkout(Path(tmp), revision, base_moved_ok=True)
            self.assertEqual(merge_base, FIVE_BASE)
            self.assertEqual((repo / 'tool.py').read_bytes(), blob)

        observed = []
        for command, kwargs in recorded:
            git_index = command.index('/usr/bin/git')
            args = command[git_index + 1:]
            if 'fetch' in args:
                kind = 'fetch'
            elif 'ls-tree' in args:
                kind = 'ls-tree'
            elif 'cat-file' in args:
                kind = 'cat-file'
            else:
                kind = args[-1] if args[0] == '-c' else 'other'
            observed.append((kind, kwargs.get('label'), kwargs.get('timeout'), kwargs.get('monitor') is not None))

        labels = [item[1] for item in observed]
        self.assertEqual(len(labels), 16)
        self.assertEqual(labels[0], 'git_checkout')
        self.assertEqual(labels[1], 'git_checkout')
        self.assertEqual(labels[2], 'git_fetch')
        self.assertEqual(observed[2][2], 150)
        self.assertTrue(observed[2][3])
        self.assertEqual(labels[3:12], ['git_checkout'] * 9)
        self.assertEqual(labels[12:14], ['git_read', 'git_read'])
        self.assertEqual(labels[14:16], ['git_checkout', 'git_checkout'])

    def test_checkout_refusal_branches_forward_git_checkout_label(self):
        revision = checkout.Revision(head=FIVE_HEAD, base=FIVE_BASE, number=42, branch='feat')

        # Branch 1: moved main does not contain approved base (L143 -> L145).
        calls_base = []

        def fake_diverged(command, **kwargs):
            calls_base.append(kwargs.get('label'))
            if 'rev-parse' in command:
                return 0, FIVE_MOVED.encode('ascii') + b'\n', b''
            if 'merge-base' in command:
                return 0, ('9' * 40).encode('ascii') + b'\n', b''
            return 0, b'', b''

        with TemporaryDirectory() as tmp, patch.object(checkout, 'capture', side_effect=fake_diverged):
            with self.assertRaisesRegex(sonar_exec.PublishError, 'no longer contains'):
                checkout.checkout(Path(tmp), revision, base_moved_ok=True)
        self.assertEqual(calls_base, ['git_checkout', 'git_checkout', 'git_fetch', 'git_checkout', 'git_checkout'])

        # Branch 2: fetched revision differs from expected (L148 -> L149).
        calls_mismatch = []

        def fake_mismatch(command, **kwargs):
            calls_mismatch.append(kwargs.get('label'))
            if 'rev-parse' in command:
                return 0, ('9' * 40).encode('ascii') + b'\n', b''
            return 0, b'', b''

        with TemporaryDirectory() as tmp, patch.object(checkout, 'capture', side_effect=fake_mismatch):
            with self.assertRaisesRegex(sonar_exec.PublishError, 'differ from the approved'):
                checkout.checkout(Path(tmp), revision, base_moved_ok=False)
        self.assertEqual(calls_mismatch, ['git_checkout', 'git_checkout', 'git_fetch', 'git_checkout'])

    def test_changed_cores_labels_git_diff(self):
        calls = []

        def fake_capture(command, **kwargs):
            calls.append((command, kwargs))
            return 0, b'oc_providers/a.py\0', b''

        pr = checkout.Revision(head=FIVE_HEAD, base=FIVE_BASE, number=9, branch='feat')
        with TemporaryDirectory() as tmp, patch.object(checkout, 'capture', side_effect=fake_capture):
            env = checkout.git_env(Path(tmp))
            result = checkout.changed_cores(Path(tmp), env, FIVE_BASE, pr, ('oc_providers/a.py',))

        self.assertEqual(result, {'oc_providers/a.py'})
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1].get('label'), 'git_diff')

    def test_coverage_new_coverable_labels_git_diff(self):
        calls = []

        def fake_git(repo, env, *args, **kwargs):
            calls.append((args, kwargs))
            return b'@@ -0,0 +1,1 @@\n'

        report_xml = (
            b'<coverage><packages><package><classes>'
            b'<class filename="tools/ci/native_c.py"><lines><line number="1" hits="1"/></lines></class>'
            b'</classes></package></packages></coverage>'
        )
        pr = checkout.Revision(head=FIVE_HEAD, base=FIVE_BASE, number=7, branch='feat')
        with patch.object(coverage.checkout, 'git', side_effect=fake_git):
            count = coverage.new_coverable(Path('/unused-test-path/repo'), {}, FIVE_BASE, pr, report_xml)

        self.assertEqual(count, 1)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1].get('limit'), 4_000_000)
        self.assertEqual(calls[0][1].get('label'), 'git_diff')

    def test_sonar_c_verify_image_and_measure_forward_fixed_labels(self):
        source = b'int f(int x) {\n    return x ? 1 : 0;\n}\n'
        assets = {path: b'asset-' + path.encode('ascii') for path, _ in native_c.ASSETS}
        patched_assets = tuple((path, sha256(data).hexdigest()) for path, data in assets.items())

        inspect_reply = (
            f'{native_c.CONFIG}|{native_c.INDEX}|amd64|linux|'
            f'{json.dumps([f"{native_c.REPOSITORY}@{native_c.INDEX}"])}\n'
        ).encode('ascii')
        frame = native_c.HEADER + json.dumps({
            'source': native_c.SOURCE,
            'rows': [[1, True, 2, 2]],
        }).encode('ascii') + b'\n'

        store = Mock()
        store.require.return_value = inspect_reply
        store.run.return_value = (0, frame, b'')

        @contextmanager
        def fake_stage(_data):
            yield Path('/unused-test-path/c-inputs')

        with patch.object(native_c, 'ASSETS', patched_assets):
            rows = native_c.measure(
                store,
                lambda _path, _limit: source,
                lambda path: assets[path],
                fake_stage,
            )

        self.assertEqual(rows, {native_c.SOURCE: [[1, True, 2, 2]]})
        self.assertEqual(store.require.call_count, 1)
        self.assertEqual(store.require.call_args.kwargs, {'timeout': 20, 'limit': 4096, 'label': 'inspect_c'})
        self.assertEqual(store.run.call_count, 1)
        self.assertEqual(
            store.run.call_args.kwargs,
            {'timeout': 75, 'limit': native_c.LIMIT, 'user': '1000:1000', 'label': 'run_c'},
        )

    def test_sonar_go_run_profiles_forwards_pull_inspect_and_run_labels(self):
        source = b'package p\nfunc f() int {\n\treturn 1\n}\n'
        inputs = {
            go.SOURCE_LEAF: source,
            go.FIXTURE_LEAF: b'package p\n',
            'go.mod': go.MODULE,
            go.RESOLV_LEAF: b'nameserver 127.0.0.1\n',
        }
        inventory_profile = (
            go.HEADER
            + b'coverage.invalid/oc-sandbox/go_tls.go:2.1,3.10 1 0\n'
        )
        measured_profile = (
            go.HEADER
            + b'coverage.invalid/oc-sandbox/go_tls.go:2.1,3.10 1 1\n'
        )
        store = Mock(root=Path('/unused-test-path/measure-go-store'))
        store.require.side_effect = [b'', (go.IMAGE_INSPECT + '\n').encode('ascii')]
        store.run.side_effect = [(0, inventory_profile, b''), (0, measured_profile, b'')]

        with TemporaryDirectory() as tmp:
            scratch = Path(tmp)
            (scratch / 'src').mkdir(mode=0o700)
            for name, payload in inputs.items():
                dest = scratch / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(payload)
            with patch.object(go, 'check_inputs'):
                rows = go.run_profiles(store, scratch, None, None, inputs, '1000:1000')

        self.assertTrue(rows)
        self.assertEqual(store.require.call_count, 2)
        self.assertEqual(
            store.require.call_args_list[0].kwargs,
            {'timeout': go.PULL_TIMEOUT, 'limit': 131_072, 'label': 'pull_go'},
        )
        self.assertEqual(
            store.require.call_args_list[1].kwargs,
            {'timeout': go.INSPECT_TIMEOUT, 'limit': 4096, 'label': 'inspect_go'},
        )
        self.assertEqual(store.run.call_count, 2)
        for entry in store.run.call_args_list:
            self.assertEqual(
                entry.kwargs,
                {'timeout': go.RUN_TIMEOUT, 'limit': 32_768, 'user': '1000:1000', 'label': 'run_go'},
            )

    def test_sonar_js_acquire_image_and_run_case_forward_pull_inspect_and_run_labels(self):
        store = Mock(root=Path('/unused-test-path/measure-js-store'))
        store.require.side_effect = [b'', (js.IMAGE_INSPECT + '\n').encode('ascii')]
        store.run.side_effect = [(0, b'golden-out', b''), (0, b'full-out', b'')]

        js.acquire_image(store)
        with patch.object(js.os, 'getuid', return_value=111), \
                patch.object(js.os, 'getgid', return_value=112):
            self.assertEqual(
                js.run_case(store, Path('/held/repo'), Path('/held/assets'), 'golden'),
                b'golden-out',
            )
            self.assertEqual(
                js.run_case(store, Path('/held/repo'), Path('/held/assets'), 'full'),
                b'full-out',
            )

        self.assertEqual(store.require.call_count, 2)
        self.assertEqual(
            store.require.call_args_list[0].kwargs,
            {'timeout': 360, 'limit': 131_072, 'label': 'pull_js'},
        )
        self.assertEqual(
            store.require.call_args_list[1].kwargs,
            {'timeout': 30, 'limit': 4096, 'label': 'inspect_js'},
        )
        self.assertEqual(store.run.call_count, 2)
        for entry in store.run.call_args_list:
            self.assertEqual(
                entry.kwargs,
                {'timeout': 45, 'limit': js.RESULT_LIMIT, 'user': '111:112', 'label': 'run_js'},
            )


class CoverageLauncherTest(unittest.TestCase):
    """Exercise every host path with fixture wheel bytes and replies from an offline engine."""

    def setUp(self):
        if __package__:
            from . import test_sonar_ci as fixtures
        else:
            import test_sonar_ci as fixtures
        self.generator = fixtures.GeneratorAdapterTest()
        self.generator.setUp()
        self.repo = Path(__file__).resolve().parents[1]
        self.required, self.empty = wheel.measured_files(self.repo)

    def checkout(self):
        files = {name: b'value = 1\n' for name in self.required}
        files.update(dict.fromkeys(self.empty, b''))
        files['tools/dashboard/tests/test_example.py'] = b'pass\n'
        files[native_c.SOURCE] = b'example\n'
        files[go.SOURCE] = GoAdapterTest.SOURCE
        files.update(self.generator.sources)
        files.update({name: (self.repo / name).read_bytes() for name in coverage.generic_asset_digests()})
        for name, data in files.items():
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        self.assertEqual(wheel.measured_files(self.source), (self.required, self.empty))

    def python_report(self, role, omit):
        paths = sorted(name for name in self.required if wheel.reported_by(role, name))
        if omit:
            paths.pop()
        rows = ''.join(f'<class filename="{name}"><lines><line number="1" hits="1" '
                       'branch="true" condition-coverage="100% (2/2)"/></lines></class>' for name in paths)
        return (coverage.REPORT_HEADER + b'<coverage><packages><package><classes>' + rows.encode()
                + b'</classes></package></packages></coverage>')

    def engine(self, command, *, cwd, env, label, monitor=None, **kwargs):
        if monitor:
            monitor()
        self.calls.append(label)
        if label == 'store_info':
            runtime = Path(env['XDG_RUNTIME_DIR']).parent
            return 0, f'{cwd}/graph|{runtime}/run|vfs|true'.encode(), b''
        if label.startswith('run_py_'):
            fault = self.fault if label == self.target else None
            if fault == 'engine':
                return 17, b'', b''
            if fault == 'change':
                (self.source / go.SOURCE).write_bytes(b'changed\n')
            return 0, self.python_report(label.removeprefix('run_py_'), fault == 'missing'), b''
        return 0, next(self.replies[label]) if label in self.replies else b'', b''

    def launch(self, root, mode, fault):
        import coverage_check as check

        self.source = root / 'source'
        self.checkout()
        self.calls = []
        self.fault = fault
        self.target = 'run_py_own' if mode == 'dashboard' else 'run_py_root'
        self.replies = {
            'inspect_c': iter([f'{native_c.CONFIG}|{native_c.INDEX}|amd64|linux|'
                               f'{json.dumps([native_c.REPOSITORY + "@" + native_c.INDEX])}'.encode()]),
            'inspect_go': iter([(go.IMAGE_INSPECT + '\n').encode()]),
            'inspect_js': iter([js.IMAGE_INSPECT.encode()]),
            'run_c': iter([NativeCoverageTest.frame([[1, True, 2, 2]])]),
            'run_go': iter([GoAdapterTest.profile((value,) * 3) for value in (b'0', b'1')]),
            'run_js': iter([self.generator.golden, self.generator.frame(self.generator.report())]),
        }
        runtime = root / 'runtime'
        runtime.mkdir(mode=0o700)
        fixture = b'offline wheel fixture'
        digest = sha256(fixture).hexdigest()

        def private_path(path):
            return runtime if str(path) == f'/run/user/{os.getuid()}' else Path(path)

        with patch.dict(os.environ, RUNNER_TEMP=str(root)), patch.object(check, 'ROOT', self.source), \
                patch.object(sandbox, 'Path', private_path), patch.object(sandbox, 'capture', self.engine), \
                patch.object(cloud, 'download', return_value=fixture), patch.object(wheel, 'WHEEL_HASH', digest), \
                patch.object(sandbox, 'WHEEL_ROOT_X86_64_HASH', digest), redirect_stdout(StringIO()) as out:
            result = check.main([] if mode == 'serial' else [mode])
        self.assertEqual(list(runtime.iterdir()), [], out.getvalue())
        scratch = root / 'coverage-check'
        self.assertEqual(sorted(p.name for p in scratch.iterdir()), ['tooling'], out.getvalue())
        return result, out.getvalue()

    def test_complete_and_refused_modes(self):
        dashboard = {name for name in self.required if wheel.reported_by('own', name)}
        all_files = self.required | coverage.generic_paths()
        expected = {'dashboard': dashboard, 'core': all_files - dashboard, 'shared': all_files, 'serial': all_files}
        failures = {'missing': 'exactly the measured files', 'change': 'original differs from capture', 'engine': 'container exit 17'}
        for mode, paths in expected.items():
            for fault in (None, *failures):
                with self.subTest(mode=mode, fault=fault), TemporaryDirectory() as directory:
                    status, output = self.launch(Path(directory), mode, fault)
                    rows = [line.split(':', 1)[0] for line in output.splitlines() if line.endswith(' branches')]
                    self.assertEqual(status, int(bool(fault)), output)
                    self.assertEqual(rows, [] if fault else sorted(paths), output)
                    if fault:
                        self.assertIn(failures[fault], output)
                    else:
                        self.assertEqual(self.calls.count('run_py_own'), int(mode != 'core'))
                        self.assertEqual(self.calls.count('run_py_root'), int(mode != 'dashboard'))
                        for label, count in (('run_c', 1), ('run_go', 2), ('run_js', 2)):
                            self.assertEqual(self.calls.count(label), 0 if mode == 'dashboard' else count)


class ConcurrentPythonMeasurementTest(unittest.TestCase):
    def test_timing_modes_execute_only_the_requested_groups(self):
        wheel = self._wheel()
        core = self._xml('oc_controller.py', 1)
        own = self._xml('tools/dashboard/app.py', 1)
        for mode, expected in [('serial', [core, own]), ('core', [core]), ('dashboard', [own])]:
            store = Mock()
            store.run.side_effect = [(0, report, b'') for report in expected]
            with self.subTest(mode=mode), redirect_stdout(StringIO()) as output:
                report = sandbox.measure(store, Path('/tree'), Path('/tooling'), wheel, trial=mode)
                self.assertEqual(store.run.call_count, len(expected))
                self.assertEqual(b'oc_controller.py' in report, core in expected)
                self.assertEqual(b'tools/dashboard/app.py' in report, own in expected)
                self.assertEqual(store.serial_pair is True, mode == 'serial')
                roles = ['python_root' if item == core else 'python_own' for item in expected]
                self.assertEqual([call.kwargs['label'] for call in store.run.call_args_list],
                                 ['run_py_root' if item == core else 'run_py_own' for item in expected])
                lines = output.getvalue().splitlines()
                self.assertEqual(len(lines), 2 * len(roles))
                for role, pair in zip(roles, zip(lines[::2], lines[1::2])):
                    for phase, line in zip(('pull', 'run'), pair):
                        self.assertRegex(line, rf'^Coverage timing role={role} phase={phase} '
                                               r'start_ns=[0-9]+ elapsed_ns=[0-9]+$')

    def test_dashboard_trial_binds_native_inputs_without_publishing_native_rows(self):
        from contextlib import contextmanager
        import sonar_r5_roles as roles

        owners = coverage.generic_paths()
        settings = Path(sandbox.__file__).with_name('sonar-project.properties').read_bytes()
        with TemporaryDirectory() as root:
            source = Path(root) / 'source'
            scratch = Path(root) / 'scratch'
            scratch.mkdir(mode=0o700)
            for path in owners:
                leaf = source / path
                leaf.parent.mkdir(parents=True, exist_ok=True)
                leaf.write_bytes(b'input\n')
            target = source / go.SOURCE
            store = Mock(retired=True)

            @contextmanager
            def engine(*args, **kwargs):
                yield store

            with patch.object(coverage, 'bound_generic_assets'), \
                    patch.object(sandbox, 'prepare_tooling'), \
                    patch.object(sandbox, 'private_store', engine), \
                    patch.object(sandbox, 'measure', return_value=b'raw') as measure, \
                    patch.object(coverage, 'canonical_report', return_value='own') as canonical, \
                    patch.object(roles, 'collect_roles', side_effect=AssertionError), \
                    patch.object(roles.c, 'measure', side_effect=AssertionError), \
                    redirect_stdout(StringIO()):
                def run():
                    return sandbox.measure_with_native(
                        source, scratch / 'tooling', scratch, (set(), set()), owners, None, settings,
                        (), False, trial='dashboard',
                    )

                self.assertEqual(run(), 'own')
                self.assertEqual(measure.call_args.kwargs['trial'], 'dashboard')
                self.assertEqual(canonical.call_args.args[2:], ((set(), set()), ()))
                self.assertEqual(list(scratch.iterdir()), [])
                target.write_bytes(b'x' * (go.SOURCE_LIMIT + 1))
                with self.assertRaises(PublishError):
                    run()
                target.write_bytes(b'')
                with self.assertRaises(PublishError):
                    run()
                self.assertEqual(measure.call_count, 1)

                target.write_bytes(b'input\n')
                measure.side_effect = PublishError('dashboard command failed')
                with self.assertRaisesRegex(PublishError, 'dashboard command failed'):
                    run()
                self.assertEqual(list(scratch.iterdir()), [])
                measure.side_effect = None

                @contextmanager
                def late_change(*args, **kwargs):
                    yield store
                    target.write_bytes(b'changed\n')

                with patch.object(sandbox, 'private_store', late_change), self.assertRaises(PublishError):
                    run()
                self.assertEqual(measure.call_count, 3)
                self.assertEqual(list(scratch.iterdir()), [])

    def test_split_modes_require_their_own_inventory_and_source_recheck(self):
        from contextlib import nullcontext
        import sonar_r5_roles as roles

        core, own = 'oc_controller.py', 'tools/dashboard/app.py'
        for mode in ('dashboard', 'core'):
            held, copy, store = Mock(), Mock(), Mock()
            copy.present.return_value = False
            with self.subTest(mode=mode), \
                    patch.object(sandbox.coverage, 'bound_generic_assets'), \
                    patch.object(roles, 'coverage_scope', return_value=nullcontext(held)), \
                    patch.object(sandbox, 'prepare_tooling'), \
                    patch('sonar_r5_python_copy.python_copy_slot', return_value=nullcontext(copy)), \
                    patch.object(sandbox, 'private_store', return_value=nullcontext(store)), \
                    patch.object(sandbox, 'measure', return_value=b'raw'), \
                    patch.object(sandbox.coverage, 'canonical_report', return_value='report') as canonical, \
                    patch.object(roles.c, 'measure', side_effect=PublishError('C collector reached')) as native:
                def run():
                    inventory = ({core, own}, {'tools/ci/blank.py', 'tools/dashboard/blank.py'})
                    return sandbox.measure_with_native(Path('/src'), Path('/tooling'), Path('/scratch'),
                                                       inventory, set(), None, b'', (), False, trial=mode)
                if mode == 'dashboard':
                    self.assertEqual(run(), 'report')
                    native.assert_not_called()
                    held.recheck.assert_called_once_with()
                    self.assertEqual(canonical.call_args.args[3], ())
                    path = own
                else:
                    with self.assertRaisesRegex(PublishError, 'C collector reached'):
                        run()
                    path = core
                self.assertEqual(canonical.call_args.args[2], ({path}, {'tools/dashboard/blank.py' if path == own else 'tools/ci/blank.py'}))
                copy.recheck.assert_called_once_with()
                copy.retire.assert_called_once()

    def _xml(self, filename, hits):
        return (
            'OC-COVERAGE-XML\n'
            '<?xml version="1.0" ?>'
            '<coverage><packages><package name="."><classes>'
            f'<class filename="{filename}" name="{filename}"><lines>'
            f'<line number="1" hits="{hits}"/>'
            '</lines></class></classes></package></packages></coverage>'
        ).encode('ascii')

    def _wheel(self, *, has_own=True):
        jobs = [('tests', 'tests', 'test_root.py')]
        if has_own:
            jobs.append(('tools/dashboard/tests', '.', 'test_own.py'))

        def reported_by(role, name):
            return name.startswith('tools/dashboard/') if role == 'own' else not name.startswith('tools/dashboard/')

        return SimpleNamespace(
            suite_jobs=lambda _source: list(jobs),
            reported_by=reported_by,
            WHEEL=sandbox.coverage_wheel.WHEEL,
            WHEEL_HASH=sandbox.coverage_wheel.WHEEL_HASH,
            COVERAGE_ENTRY=sandbox.coverage_wheel.COVERAGE_ENTRY,
            coverage_config=sandbox.coverage_wheel.coverage_config,
            CORES=sandbox.coverage_wheel.CORES,
        )

    def _disjoint_dirs(self):
        base = Path(self.enterContext(TemporaryDirectory()))
        dirs = {}
        for name in ('root_copy', 'own_copy', 'tooling', 'tooling_own'):
            path = base / name
            path.mkdir(mode=0o700)
            dirs[name] = path
        return base, dirs

    def test_capture_wait_loop_polls_monitor_and_preserves_wait_timeout_record(self):
        class FakeProcess:
            def __init__(self, wait_effects):
                self.pid = 999999
                self.stdout = object()
                self.stderr = object()
                self.stdin = None
                self.returncode = None
                self._effects = iter(wait_effects)

            def __enter__(self):
                return self

            def __exit__(self, *_exc):
                return False

            def wait(self, timeout=None):
                if timeout is None:
                    self.returncode = -9
                    return -9
                effect = next(self._effects)
                if isinstance(effect, BaseException):
                    raise effect
                self.returncode = effect
                return effect

        # 1. Monitor aborts during wait loop after one slice TimeoutExpired -> no TimeoutRecord.
        proc = FakeProcess([subprocess.TimeoutExpired(['x'], 0.25)])
        calls = 0

        def abort_on_second():
            nonlocal calls
            calls += 1
            if calls >= 2:
                raise sandbox._SiblingAborted('python_own')

        with patch.object(sonar_exec.subprocess, 'Popen', return_value=proc), \
                patch.object(sonar_exec, 'drain_output', return_value=(b'', b'')), \
                patch.object(sonar_exec.os, 'killpg') as killpg, \
                self.assertRaises(sandbox._SiblingAborted) as raised:
            sonar_exec.capture(['true'], cwd='/', env={}, timeout=5, monitor=abort_on_second, label='run_py_own')
        self.assertIsNone(sonar_exec.timeout_notice(raised.exception))
        killpg.assert_called_once_with(proc.pid, sonar_exec.signal.SIGKILL)

        # 2. Deadline expires during wait loop (with monitor active) -> exact expiry='wait' TimeoutRecord.
        proc2 = FakeProcess([subprocess.TimeoutExpired(['x'], 0.25)])
        clocks = iter([10.0, 10.1, 10.2, 11.5, 11.6])
        with patch.object(sonar_exec.subprocess, 'Popen', return_value=proc2), \
                patch.object(sonar_exec, 'drain_output', return_value=(b'', b'')), \
                patch.object(sonar_exec.time, 'monotonic', side_effect=lambda: next(clocks)), \
                patch.object(sonar_exec.os, 'killpg') as killpg2, \
                self.assertRaises(PublishError) as timed:
            sonar_exec.capture(['true'], cwd='/', env={}, timeout=1, monitor=lambda: None, label='run_py_root')
        notice = sonar_exec.timeout_notice(timed.exception)
        self.assertIsNotNone(notice)
        self.assertIn('label=run_py_root expiry=wait ', notice)
        killpg2.assert_called_once_with(proc2.pid, sonar_exec.signal.SIGKILL)

        # 3. Monitored wait succeeds cleanly on normal exit -> returns exit code.
        proc3 = FakeProcess([0])
        with patch.object(sonar_exec.subprocess, 'Popen', return_value=proc3), \
                patch.object(sonar_exec, 'drain_output', return_value=(b'ok', b'')):
            code, out, err = sonar_exec.capture(['true'], cwd='/', env={}, timeout=5, monitor=lambda: None,
                                                label='run_py_root')
        self.assertEqual((code, out, err), (0, b'ok', b''))

    def test_store_monitor_propagates_to_pull_and_run_only_never_teardown(self):
        store = bound_store(real=('invoke', 'require', 'run', 'remove_container', 'cleanup'))
        store.root = Path('/unused-test-path/measure-own-store')
        store.runtime = Path('/unused-test-path/runtime')
        store.flags = ['/usr/bin/podman']
        store.env = {}
        store.retired = False
        seen = []

        def fake_capture(command, **kwargs):
            seen.append((command, kwargs))
            if 'monitor' in kwargs:
                kwargs['monitor']()
            return 0, b'', b''

        marker = Mock()
        with patch.object(sandbox, 'capture', side_effect=fake_capture):
            store.require('pull', '--quiet', sandbox.PYTHON_OWN, timeout=600, label='pull_py_own', monitor=marker)
            store.run(sandbox.PYTHON_OWN, [], ['-ec', 'true'], limit=1024, timeout=1200, label='run_py_own',
                      monitor=marker)
            with patch.object(sandbox.shutil, 'rmtree'), patch.object(Path, 'lstat', side_effect=FileNotFoundError):
                store.cleanup()

        # Pull and run passed monitor (wrapped with check_pins); remove_container and cleanup passed NO monitor.
        self.assertEqual(marker.call_count, 2)
        pull_entry = [kw for cmd, kw in seen if 'pull' in cmd]
        run_entry = [kw for cmd, kw in seen if 'run' in cmd]
        teardown_entries = [kw for cmd, kw in seen if 'pull' not in cmd and 'run' not in cmd]
        self.assertEqual(len(pull_entry), 1)
        self.assertIn('monitor', pull_entry[0])
        self.assertEqual(len(run_entry), 1)
        self.assertIn('monitor', run_entry[0])
        self.assertGreater(len(teardown_entries), 0)
        for kw in teardown_entries:
            self.assertNotIn('monitor', kw)

    def test_concurrent_measure_out_of_order_parity_and_disjoint_ro_z_mounts(self):
        _, dirs = self._disjoint_dirs()
        root_xml = self._xml('oc_controller.py', 1)
        own_xml = self._xml('tools/dashboard/app.py', 1)
        wheel = self._wheel(has_own=True)

        results = {}
        for first_to_finish in ('own', 'root'):
            gate = threading.Event()
            root_store = Mock()
            own_store = Mock()
            recorded_mounts = {}

            def run_root(_image, args, _entry, **kwargs):
                recorded_mounts['root'] = args
                kwargs['monitor']()
                if first_to_finish == 'own':
                    gate.wait(timeout=5)
                else:
                    gate.set()
                return 0, root_xml, b''

            def run_own(_image, args, _entry, **kwargs):
                recorded_mounts['own'] = args
                if first_to_finish == 'root':
                    gate.wait(timeout=5)
                else:
                    gate.set()
                return 0, own_xml, b''

            root_store.run.side_effect = run_root
            own_store.run.side_effect = run_own
            out = sandbox.measure(
                root_store, dirs['root_copy'], dirs['tooling'], wheel,
                mount_source=dirs['root_copy'], own_store=own_store,
                own_mount_source=dirs['own_copy'], own_tooling=dirs['tooling_own'],
            )
            results[first_to_finish] = out
            self.assertIn(f"{dirs['root_copy']}:/work:ro,Z", recorded_mounts['root'])
            self.assertIn(f"{dirs['tooling']}:/inputs:ro,Z", recorded_mounts['root'])
            self.assertIn(f"{dirs['own_copy']}:/work:ro,Z", recorded_mounts['own'])
            self.assertIn(f"{dirs['tooling_own']}:/inputs:ro,Z", recorded_mounts['own'])
            self.assertIn('monitor', root_store.require.call_args.kwargs)
            self.assertIn('monitor', own_store.require.call_args.kwargs)
            self.assertIn('monitor', root_store.run.call_args.kwargs)
            self.assertIn('monitor', own_store.run.call_args.kwargs)

        self.assertEqual(results['own'], results['root'])
        self.assertIn(b'oc_controller.py', results['own'])
        self.assertIn(b'tools/dashboard/app.py', results['own'])

    def test_concurrent_measure_rejects_partial_missing_same_store_or_overlapping_mounts(self):
        base, dirs = self._disjoint_dirs()
        wheel = self._wheel(has_own=True)
        s1, s2 = Mock(), Mock()

        with self.assertRaisesRegex(PublishError, 'distinct store, source and tooling'):
            sandbox.measure(s1, dirs['root_copy'], dirs['tooling'], wheel, own_store=s2,
                            own_mount_source=dirs['own_copy'])
        with self.assertRaisesRegex(PublishError, 'distinct store, source and tooling'):
            sandbox.measure(s1, dirs['root_copy'], dirs['tooling'], wheel, own_store=s2,
                            own_tooling=dirs['tooling_own'])
        with self.assertRaisesRegex(PublishError, 'distinct store, source and tooling'):
            sandbox.measure(s1, dirs['root_copy'], dirs['tooling'], wheel,
                            own_mount_source=dirs['own_copy'], own_tooling=dirs['tooling_own'])
        with self.assertRaisesRegex(PublishError, 'distinct Podman stores'):
            sandbox.measure(s1, dirs['root_copy'], dirs['tooling'], wheel, mount_source=dirs['root_copy'],
                            own_store=s1, own_mount_source=dirs['own_copy'], own_tooling=dirs['tooling_own'])
        with self.assertRaisesRegex(PublishError, 'mounts must exist'):
            sandbox.measure(s1, dirs['root_copy'], dirs['tooling'], wheel, mount_source=dirs['root_copy'],
                            own_store=s2, own_mount_source=base / 'missing', own_tooling=dirs['tooling_own'])
        # Equal paths and parent/child containment (recursive :ro,Z) must both fail closed.
        nested = dirs['root_copy'] / 'nested'
        nested.mkdir(mode=0o700)
        for bad_own_mount, bad_own_tool in (
            (dirs['root_copy'], dirs['tooling_own']),
            (dirs['own_copy'], dirs['tooling']),
            (nested, dirs['tooling_own']),
            (base, dirs['tooling_own']),
        ):
            with self.subTest(bad_own_mount=bad_own_mount, bad_own_tool=bad_own_tool), \
                    self.assertRaisesRegex(PublishError, 'mounts must be disjoint'):
                sandbox.measure(s1, dirs['root_copy'], dirs['tooling'], wheel, mount_source=dirs['root_copy'],
                                own_store=s2, own_mount_source=bad_own_mount, own_tooling=bad_own_tool)

    def test_concurrent_measure_fail_fast_cancels_sibling_during_pull_and_preserves_teardown_notes(self):
        _, dirs = self._disjoint_dirs()
        wheel = self._wheel(has_own=True)
        root_store, own_store = Mock(), Mock()
        sibling_aborted = threading.Event()

        def own_pull(*_args, **kwargs):
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                try:
                    kwargs['monitor']()
                except sandbox._SiblingAborted as aborted:
                    aborted.add_note('Private container removal failed (PublishError)')
                    sibling_aborted.set()
                    raise
                time.sleep(0.01)
            return b''

        own_store.require.side_effect = own_pull
        root_store.run.return_value = (7, b'', b'')

        with self.assertRaisesRegex(PublishError, r'Coverage measurement failed in python_root \(container exit 7\)') as raised:
            sandbox.measure(
                root_store, dirs['root_copy'], dirs['tooling'], wheel,
                mount_source=dirs['root_copy'], own_store=own_store,
                own_mount_source=dirs['own_copy'], own_tooling=dirs['tooling_own'],
            )
        self.assertTrue(sibling_aborted.is_set())
        self.assertIn('[python_own] Private container removal failed (PublishError)', raised.exception.__notes__)

    def test_concurrent_measure_dual_failure_and_dual_timeout_and_both_aborted_notes(self):
        _, dirs = self._disjoint_dirs()
        wheel = self._wheel(has_own=True)
        barrier = threading.Barrier(2, timeout=5)
        root_store, own_store = Mock(), Mock()

        root_err = PublishError('Command timed out')
        root_err.timeout_record = sonar_exec._Timing('run_py_root', 0.0, 10.0, None).record('wait', 10.1, 0, None)
        own_err = PublishError('Command timed out')
        own_err.timeout_record = sonar_exec._Timing('run_py_own', 0.0, 10.0, None).record('drain', 10.1, 1, None)
        own_err.add_note('own diagnostic')

        def fail_root(*_a, **_kw):
            barrier.wait()
            raise root_err

        def fail_own(*_a, **_kw):
            barrier.wait()
            raise own_err

        root_store.run.side_effect = fail_root
        own_store.run.side_effect = fail_own

        with self.assertRaises(PublishError) as raised:
            sandbox.measure(
                root_store, dirs['root_copy'], dirs['tooling'], wheel,
                mount_source=dirs['root_copy'], own_store=own_store,
                own_mount_source=dirs['own_copy'], own_tooling=dirs['tooling_own'],
            )
        self.assertIs(raised.exception, root_err)
        self.assertIn('label=run_py_root expiry=wait', sonar_exec.timeout_notice(raised.exception))
        notes = '\n'.join(raised.exception.__notes__)
        self.assertIn('[python_own] PublishError: Command timed out', notes)
        self.assertIn('[python_own] ::notice::measure-timeout v1 label=run_py_own expiry=drain', notes)
        self.assertIn('[python_own] own diagnostic', notes)

        # Both workers raising _SiblingAborted -> Coverage measurement aborted.
        e1 = sandbox._SiblingAborted('python_root')
        e2 = sandbox._SiblingAborted('python_own')
        e2.add_note('orphan note')
        with self.assertRaisesRegex(PublishError, 'Coverage measurement aborted') as aborted_err:
            sandbox._raise_concurrent_failure([('python_root', e1), ('python_own', e2)])
        self.assertIn('[python_own] orphan note', aborted_err.exception.__notes__)

        # Dual real failure where secondary has no timeout_record -> no timeout_notice note added.
        s_root, s_own = PublishError('root err'), PublishError('own err')
        with self.assertRaises(PublishError) as dual_no_timeout:
            sandbox._raise_concurrent_failure([('python_root', s_root), ('python_own', s_own)])
        self.assertEqual(dual_no_timeout.exception.__notes__, ['[python_own] PublishError: own err'])

    def test_main_thread_keyboard_interrupt_sets_abort_before_executor_join(self):
        _, dirs = self._disjoint_dirs()
        wheel = self._wheel(has_own=True)
        root_store, own_store = Mock(), Mock()
        started = threading.Barrier(3, timeout=5)
        aborted = []

        def wait_for_abort(role):
            def run(*_args, **kwargs):
                started.wait()
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    try:
                        kwargs['monitor']()
                    except sandbox._SiblingAborted:
                        aborted.append(role)
                        raise
                    time.sleep(0.01)
                return 0, b'', b''
            return run

        root_store.run.side_effect = wait_for_abort('python_root')
        own_store.run.side_effect = wait_for_abort('python_own')

        def interrupt_wait(_futures):
            started.wait()
            raise KeyboardInterrupt('user interrupt')

        with patch.object(sandbox, 'wait_futures', side_effect=interrupt_wait), \
                self.assertRaises(KeyboardInterrupt):
            sandbox.measure(
                root_store, dirs['root_copy'], dirs['tooling'], wheel,
                mount_source=dirs['root_copy'], own_store=own_store,
                own_mount_source=dirs['own_copy'], own_tooling=dirs['tooling_own'],
            )
        self.assertEqual(sorted(aborted), ['python_own', 'python_root'])

    def test_prepare_tooling_own_and_remove_own_tooling_guards(self):
        base = Path(self.enterContext(TemporaryDirectory()))
        tooling = base / 'tooling'
        own_tooling = base / 'tooling-own'
        wheel_bytes = b'wheel-bytes'
        root_bytes = b'root-wheel-bytes'
        wheel_hash = sha256(wheel_bytes).hexdigest()
        root_hash = sha256(root_bytes).hexdigest()
        with patch.object(sandbox.cloud, 'download', side_effect=[wheel_bytes, root_bytes]) as download, \
                patch.object(sandbox, 'root_wheel', return_value=('https://example/root.whl', root_hash, 'CTracer')), \
                patch.object(sandbox.coverage_wheel, 'WHEEL_HASH', wheel_hash), \
                patch.object(sandbox, 'WHEEL_ROOT_X86_64_HASH', root_hash):
            sandbox.prepare_tooling(tooling, own_tooling=own_tooling)
        self.assertEqual(download.call_count, 2)
        self.assertTrue((own_tooling / 'own.ini').is_file())
        self.assertTrue((own_tooling / 'requirements.txt').is_file())
        self.assertFalse((own_tooling / 'requirements-root.txt').exists())

        # Safe removal + idempotent when absent + fail closed if path survives rmtree.
        sandbox.remove_own_tooling(own_tooling)
        self.assertFalse(own_tooling.exists())
        sandbox.remove_own_tooling(own_tooling)

        surviving = base / 'surviving'
        surviving.mkdir(mode=0o700)
        with patch.object(sandbox.shutil, 'rmtree'), \
                self.assertRaisesRegex(PublishError, 'own tooling directory remains'):
            sandbox.remove_own_tooling(surviving)

    def test_python_copy_slot_supports_python_copy_own_and_rejects_unknown_envelope(self):
        import sonar_r5_python_copy as py_copy
        import sonar_r5_source as r5_source

        base = Path(self.enterContext(TemporaryDirectory())).resolve()
        src = base / 'repo'
        scratch = base / 'scratch'
        src.mkdir(mode=0o700)
        scratch.mkdir(mode=0o700)
        (src / 'a.py').write_text('x = 1\n', encoding='ascii')
        for rel in r5_source.OWNERS:
            target = src / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text('x\n', encoding='ascii')

        with r5_source.materialized_source(
            src, r5_source.OWNERS, source_exclusions=r5_source.SOURCE_EXCLUSIONS,
            coverage_exclusions=r5_source.COVERAGE_EXCLUSIONS,
        ) as held:
            with self.assertRaisesRegex(PublishError, 'Unsupported Python copy envelope'):
                with py_copy.python_copy_slot(held, scratch, scanner_inputs=(), sandbox_home=base / 'sb',
                                              envelope='bad-envelope'):
                    pass
            with py_copy.python_copy_slot(held, scratch, scanner_inputs=(), sandbox_home=base / 'sb',
                                          envelope=py_copy.ENVELOPE_OWN) as slot:
                staged = slot.stage()
                self.assertEqual(staged, scratch / 'python-copy-own' / 'source')
                self.assertTrue(slot.present())
                slot.recheck()
                slot.retire()
                self.assertFalse(slot.present())

    def test_measure_checkout_non_generic_and_measure_with_native_prelaunch_and_roles(self):
        import sonar_r5_roles as roles

        base = Path(self.enterContext(TemporaryDirectory())).resolve()
        src = base / 'repo'
        src.mkdir(mode=0o700)

        # 1. Legacy non-generic measure_checkout opens generic_child_store('own') iff has_own.
        for has_own in (True, False):
            with self.subTest(non_generic_has_own=has_own):
                scratch = base / f'ng-{has_own}'
                scratch.mkdir(mode=0o700)
                child_calls = []

                @contextmanager
                def fake_private(_path, **_kw):
                    yield 'parent'

                @contextmanager
                def fake_child(_root, role):
                    child_calls.append(role)
                    yield 'own'

                jobs = [('tests', 'tests', 't.py')] + ([('tools/dashboard/tests', '.', 'o.py')] if has_own else [])
                with patch.object(sandbox.coverage, 'GENERIC_COHORTS', ()), \
                        patch.object(sandbox.coverage_wheel, 'suite_jobs', return_value=jobs), \
                        patch.object(sandbox, 'prepare_tooling'), \
                        patch.object(sandbox, 'private_store', fake_private), \
                        patch.object(sandbox, 'generic_child_store', fake_child), \
                        patch.object(sandbox, 'measure', return_value=b'raw') as measure_mock, \
                        patch.object(sandbox.coverage, 'canonical_report', return_value='canon'):
                    out = sandbox.measure_checkout(src, scratch / 'tooling', scratch / 'measure-store', (set(), set()))
                self.assertEqual(out, 'canon')
                self.assertEqual(child_calls, ['own'] if has_own else [])
                self.assertEqual(measure_mock.call_args.kwargs.get('own_store'), 'own' if has_own else None)

        # 2. measure_with_native pre-launch failure cleans tooling-own; zero-own bypasses own_slot/own_tooling.
        scratch_pre = base / 'prelaunch'
        scratch_pre.mkdir(mode=0o700)
        own_tool_dir = scratch_pre / sandbox.TOOLING_OWN

        def make_both(tooling, *, own_tooling=None):
            tooling.mkdir(mode=0o700)
            if own_tooling is not None:
                own_tooling.mkdir(mode=0o700)

        @contextmanager
        def fake_scope(*_a):
            yield Mock()

        with patch.object(sandbox.coverage, 'bound_generic_assets', return_value=Mock()), \
                patch.object(sandbox.coverage, 'generic_asset_digests', return_value={}), \
                patch.object(roles, 'coverage_scope', fake_scope), \
                patch.object(sandbox.coverage_wheel, 'suite_jobs', return_value=[('tools/dashboard/tests', '.', 'o.py')]), \
                patch.object(sandbox, 'prepare_tooling', side_effect=make_both), \
                patch('sonar_r5_python_copy.python_copy_slot', side_effect=PublishError('slot fail')), \
                self.assertRaisesRegex(PublishError, 'slot fail'):
            sandbox.measure_with_native(src, scratch_pre / 'tooling', scratch_pre, (set(), set()), set(), None,
                                        b'', (), False, trial='shared')
        self.assertFalse(own_tool_dir.exists())

        # Zero-own-jobs and with-own-jobs paths in measure_with_native.
        for has_own in (False, True):
            with self.subTest(native_has_own=has_own):
                scratch_nat = base / f'native-{has_own}'
                scratch_nat.mkdir(mode=0o700)
                captured_roles = {}

                def fake_collect(_held, _scratch, py_fn, _assets, slot, *, own_copy_slot=None, own_tooling=None):
                    captured_roles['own_copy_slot'] = own_copy_slot
                    captured_roles['own_tooling'] = own_tooling
                    if has_own:
                        return py_fn('parent', src, own_store='own', own_mount_source=src)
                    return py_fn('parent', src)

                jobs = [('tests', 'tests', 't.py')] + ([('tools/dashboard/tests', '.', 'o.py')] if has_own else [])
                with patch.object(sandbox.coverage, 'bound_generic_assets', return_value=Mock()), \
                        patch.object(sandbox.coverage, 'generic_asset_digests', return_value={}), \
                        patch.object(roles, 'coverage_scope', fake_scope), \
                        patch.object(sandbox.coverage_wheel, 'suite_jobs', return_value=jobs), \
                        patch.object(sandbox, 'prepare_tooling', side_effect=make_both), \
                        patch('sonar_r5_python_copy.python_copy_slot', side_effect=['root-slot', 'own-slot']) as slot_mock, \
                        patch.object(roles, 'collect_roles', side_effect=fake_collect), \
                        patch.object(sandbox, 'measure', return_value=b'raw') as measure_mock, \
                        patch.object(sandbox.coverage, 'canonical_report', return_value='canon-nat'):
                    self.assertEqual(
                        sandbox.measure_with_native(src, scratch_nat / 'tooling', scratch_nat, (set(), set()), set(), None,
                                                    b'', (), False, trial='shared'),
                        'canon-nat',
                    )
                self.assertEqual(slot_mock.call_count, 2 if has_own else 1)
                if has_own:
                    self.assertEqual(captured_roles['own_copy_slot'], 'own-slot')
                    self.assertEqual(captured_roles['own_tooling'], scratch_nat / sandbox.TOOLING_OWN)
                    self.assertEqual(measure_mock.call_args.kwargs['own_store'], 'own')
                    self.assertEqual(measure_mock.call_args.kwargs['own_tooling'], scratch_nat / sandbox.TOOLING_OWN)
                else:
                    self.assertIsNone(captured_roles['own_copy_slot'])
                    self.assertIsNone(captured_roles['own_tooling'])
                    self.assertNotIn('own_store', measure_mock.call_args.kwargs)

        # 3. measure_python_and_c concurrent ordering & retention when own_store fails retirement.
        for own_retired in (True, False):
            with self.subTest(roles_own_retired=own_retired):
                events = []
                root_copy = Mock(stage=Mock(return_value=Path('/r')), present=Mock(return_value=True))
                own_copy = Mock(stage=Mock(return_value=Path('/o')), present=Mock(return_value=True))
                own_dir = base / f'own-tool-{own_retired}'
                own_dir.mkdir(mode=0o700)
                parent_obj = SimpleNamespace(retired=False, check_pins=Mock())
                own_obj = SimpleNamespace(retired=False)

                @contextmanager
                def fake_parent(_path, **_kw):
                    try:
                        yield parent_obj
                    finally:
                        parent_obj.retired = True

                @contextmanager
                def fake_own(_root, _role):
                    try:
                        yield own_obj
                    finally:
                        own_obj.retired = own_retired
                        events.append(('own_exit', own_retired))

                @contextmanager
                def slot_cm(obj):
                    yield obj

                def fail_py(_p, _ri, **_kw):
                    raise KeyboardInterrupt('boom')

                with patch.object(roles.sandbox, 'private_store', fake_parent), \
                        patch.object(roles.sandbox, 'generic_child_store', fake_own), \
                        self.assertRaises(KeyboardInterrupt) as exc_info:
                    roles.measure_python_and_c(None, base, fail_py, None, slot_cm(root_copy),
                                               own_copy_slot=slot_cm(own_copy), own_tooling=own_dir)
                self.assertEqual(own_copy.retire.call_count, int(own_retired))
                self.assertEqual(own_dir.exists(), not own_retired)
                if not own_retired:
                    notes = '\n'.join(exc_info.exception.__notes__)
                    self.assertIn('Private Python own source copy retained', notes)
                    self.assertIn('Private own tooling retained', notes)

        # Happy path of measure_python_and_c with own_copy_slot + own_tooling + own_tooling=None.
        for with_own_tooling in (True, False):
            with self.subTest(roles_happy_own_tooling=with_own_tooling):
                order = []
                root_copy = Mock(stage=Mock(return_value=Path('/r')),
                                 recheck=Mock(side_effect=lambda: order.append('root_recheck')),
                                 retire=Mock(side_effect=lambda **_kw: order.append('root_retire')),
                                 present=Mock(return_value=False))
                own_copy = Mock(stage=Mock(return_value=Path('/o')),
                                recheck=Mock(side_effect=lambda: order.append('own_recheck')),
                                retire=Mock(side_effect=lambda: order.append('own_retire')),
                                present=Mock(return_value=False))
                own_dir = None
                if with_own_tooling:
                    own_dir = base / 'happy-own-tool'
                    own_dir.mkdir(mode=0o700)
                parent_obj = SimpleNamespace(retired=False, check_pins=Mock())
                own_obj = SimpleNamespace(retired=False)

                @contextmanager
                def fake_parent(_path, **_kw):
                    try:
                        yield parent_obj
                    finally:
                        parent_obj.retired = True

                @contextmanager
                def fake_own(_root, _role):
                    try:
                        yield own_obj
                    finally:
                        own_obj.retired = True
                        order.append('own_store_retired')

                @contextmanager
                def slot_cm(obj):
                    yield obj

                def ok_py(p, ri, *, own_store=None, own_mount_source=None):
                    order.append(('measure', p is parent_obj, own_store is own_obj, ri, own_mount_source))
                    return 'py-report'

                with patch.object(roles.sandbox, 'private_store', fake_parent), \
                        patch.object(roles.sandbox, 'generic_child_store', fake_own), \
                        patch.object(roles.c, 'measure', side_effect=lambda *_a: (order.append('c_measure'), {roles.c.SOURCE: []})[1]):
                    rep, rows = roles.measure_python_and_c(
                        Mock(reader=Mock(), operation=Mock()), base, ok_py, Mock(reader=Mock()),
                        slot_cm(root_copy), own_copy_slot=slot_cm(own_copy), own_tooling=own_dir,
                    )
                self.assertEqual(rep, 'py-report')
                self.assertIn(roles.c.SOURCE, rows)
                self.assertEqual(order[1:5], ['own_store_retired', 'own_recheck', 'own_retire', 'root_recheck'])
                self.assertEqual(order[5:7], ['root_retire', 'c_measure'])
                if own_dir is not None:
                    self.assertFalse(own_dir.exists())


if __name__ == '__main__':
    unittest.main()
