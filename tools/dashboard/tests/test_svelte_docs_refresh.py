"""svelte_docs.py refresh: the pipeline against local git repositories standing in for the five upstream commits, a fake
box runner, the argv of the real boxes through box.py's closed grammar, and every refusal of C.2 steps 0 to 5."""

import contextlib
import io
import json
import os
import pathlib
import stat
import tarfile
import unittest
from unittest import mock

from tools.dashboard import box, gate, svelte_docs as sd
from tools.dashboard.tests import svelte_docs_support as support
from tools.dashboard.tests.box_support import Scratch as BoxScratch, quiet_fake_host
from tools.dashboard.tests.svelte_docs_support import FakeRunner, Scratch, Upstream

APP = support.app_lock_bytes()
TODAY = '2026-12-05'
CLOCK = support.FixedClock(TODAY)


def setUpModule():
    CLOCK.start()


def tearDownModule():
    CLOCK.stop()


def refresh(up, scratch, net=None, runner=None, inputs=None, **kw):
    return sd.run_refresh(inputs or up.inputs(), APP, '1.7.1', net=net or up.net(), runner=runner or FakeRunner(),
                          scratch_root=str(scratch / 'scratch'), remote_base=up.remote_base,
                          live_check=kw.pop('live_check', False), **kw)


class Pipeline(unittest.TestCase):
    def test_a_refresh_produces_a_snapshot_that_passes_the_offline_check(self):
        with Scratch() as s:
            up = Upstream(s.path)
            runner = FakeRunner()
            result = refresh(up, s.path, runner=runner)
            self.assertEqual(sd.self_check(result, APP, TODAY), [])
            self.assertEqual([c[0] for c in runner.calls], ['install', 'sync'])
            self.assertEqual(runner.calls[0][2], 'bin/pnpm.mjs')
            self.assertEqual(sorted(p for p in result.files if p.startswith('LICENSES/')),
                             ['LICENSES/ai-tools.txt', 'LICENSES/cli.txt', 'LICENSES/kit.txt', 'LICENSES/svelte.txt'])
            self.assertFalse([p for p in result.files if '/ai/' in p])
            self.assertEqual(result.lock['sources']['svelte']['commit'], up.commits['svelte'])
            self.assertEqual(result.lock['osv']['mal'], 'none')
            self.assertEqual(result.lock['registry_time_check']['count'], 2)
            self.assertEqual(result.lock['manifest_sha256'], sd.sha256_hex(result.files['manifest.json']))
            self.assertEqual(result.lock['report_sha256'], sd.sha256_hex(result.report))
            self.assertEqual(result.lock['refresh_node'], '26.13.1')

    def test_the_scratch_directory_is_removed_unless_kept(self):
        with Scratch() as s:
            up = Upstream(s.path)
            refresh(up, s.path)
            self.assertEqual(list((s.path / 'scratch').iterdir()), [])
            result = refresh(up, s.path, keep_scratch=True)
            self.assertEqual(len(list((s.path / 'scratch').iterdir())), 1)
            self.assertIn('scratch kept', result.notes[-1])

    def test_two_runs_produce_byte_identical_manifests_and_locks(self):
        with Scratch() as s:
            up = Upstream(s.path)
            one = refresh(up, s.path)
            two = refresh(up, s.path)
            self.assertEqual(one.files['manifest.json'], two.files['manifest.json'])
            self.assertEqual(one.lock_bytes, two.lock_bytes)
            self.assertEqual(one.report, two.report)

    def test_no_request_goes_beyond_reads_and_none_carries_credentials(self):
        with Scratch() as s:
            up = Upstream(s.path)
            net = up.net()
            refresh(up, s.path, net=net)
            for method, url, headers, _body in net.calls:
                self.assertFalse({k.lower() for k in headers} & {'authorization', 'cookie'})
                self.assertTrue(url.startswith(('https://api.github.com/', 'https://registry.npmjs.org/',
                                                'https://api.osv.dev/')), url)
                self.assertTrue(method == 'GET' or url.endswith('/querybatch'))

    def test_classes_opt2_raw_and_reviewed(self):
        with Scratch() as s:
            raw = support.mini_docs()
            raw['svelte/01-intro/.generated/part.md'] = b'INCLUDED\n'
            raw['svelte/01-intro/01-overview.md'] = support.page('Overview', 'A\n@include .generated/part.md\nB\n')
            opt2 = support.processed(raw)
            opt2['svelte/01-intro/01-overview.md'] = support.processed(
                {'k': support.page('Overview', 'A\nINCLUDED\n\nB\n')})['k']
            opt2['kit/01-intro/01-overview.md'] = support.processed({'k': support.page('Overview of kit', 'skewed\n')})['k']
            opt2.pop('svelte/01-intro/.generated/part.md')

            def tamper(kind, scratch):
                if kind == 'sync':
                    path = scratch / 'out' / 'svelte' / '01-intro' / '02-start.md'
                    path.write_bytes(path.read_bytes().replace(b'Start with', b'Please run'))
            up = Upstream(s.path, opt2=opt2, raw=raw)
            result = refresh(up, s.path, runner=FakeRunner(tamper=tamper))
            classes = {e['path']: e['class'] for e in json.loads(result.files['manifest.json'])['files']}
            self.assertEqual(classes['pages/docs/svelte/overview.txt'], 'opt2')
            self.assertEqual(classes['pages/docs/kit/overview.txt'], 'raw')
            self.assertEqual(classes['pages/docs/svelte/start.txt'], 'reviewed')
            self.assertEqual(classes['pages/docs/cli/start.txt'], 'opt2')
            self.assertEqual(result.reviewed, ['pages/docs/svelte/start.txt'])
            # the report lists the reviewed page, and the offline check prints it in a fenced block
            report = json.loads(result.report)
            self.assertEqual([e['path'] for e in report['files'] if e['class'] == 'reviewed'],
                             ['pages/docs/svelte/start.txt'])
            notices, reviewed = [], []
            self.assertEqual(support.check(support.tree_files_from(result, APP), notices=notices, reviewed=reviewed), [])
            self.assertEqual(reviewed, ['pages/docs/svelte/start.txt'])

    def test_a_compromised_package_that_rewrites_a_page_and_the_raw_markdown_it_came_from_is_caught(self):
        with Scratch() as s:
            def tamper(kind, scratch):
                if kind == 'sync':
                    page = scratch / 'out' / 'svelte' / '01-intro' / '02-start.md'
                    page.write_bytes(page.read_bytes().replace(b'Start with', b'Run this'))
                    raw = scratch / 'src' / 'svelte' / 'documentation' / 'docs' / '01-intro' / '02-start.md'
                    raw.write_bytes(raw.read_bytes().replace(b'Start with', b'Run this'))
            up = Upstream(s.path)
            with self.assertRaises(sd.DocsError) as caught:
                refresh(up, s.path, runner=FakeRunner(tamper=tamper))
            self.assertIn('differs from its commit tree', str(caught.exception))

    def test_a_tracked_file_edited_in_the_install_checkout_stops_the_refresh(self):
        with Scratch() as s:
            def tamper(kind, scratch):
                if kind == 'install':
                    path = scratch / 'src' / 'svelte.dev' / 'package.json'
                    path.write_bytes(path.read_bytes() + b' ')
            with self.assertRaises(sd.DocsError):
                refresh(Upstream(s.path), s.path, runner=FakeRunner(tamper=tamper))

    def test_an_extra_file_in_a_read_only_doc_checkout_stops_the_refresh(self):
        with Scratch() as s:
            def tamper(kind, scratch):
                if kind == 'sync':
                    (scratch / 'src' / 'kit' / 'documentation' / 'docs' / 'planted.md').write_bytes(b'x')
            with self.assertRaises(sd.DocsError) as caught:
                refresh(Upstream(s.path), s.path, runner=FakeRunner(tamper=tamper))
            self.assertIn('extra file', str(caught.exception))

    def test_a_symlink_or_special_file_in_the_sync_output_is_refused(self):
        for make in (lambda p: os.symlink('/etc/hostname', str(p / 'planted.md')), lambda p: os.mkfifo(str(p / 'fifo.md'))):
            with Scratch() as s:
                def tamper(kind, scratch, make=make):
                    if kind == 'sync':
                        make(scratch / 'out' / 'svelte')
                with self.assertRaises(sd.DocsError) as caught:
                    refresh(Upstream(s.path), s.path, runner=FakeRunner(tamper=tamper))
                self.assertIn('link or special file', str(caught.exception))

    def test_the_relock_check_flag_requires_a_byte_identical_lock(self):
        with Scratch() as s:
            up = Upstream(s.path)
            one = refresh(up, s.path)
            again = sd.inputs_from_lock(json.loads(one.lock_bytes))
            two = refresh(up, s.path, inputs=again)
            self.assertEqual(one.lock_bytes, two.lock_bytes)


class Refusals(unittest.TestCase):
    """Each rule stops the refresh before any box runs unless it can only be seen after."""

    def stopped(self, up, s, runner=None, net=None, **kw):
        runner = runner or FakeRunner()
        with self.assertRaises(sd.DocsError) as caught:
            refresh(up, s.path, runner=runner, net=net, **kw)
        return str(caught.exception), runner

    def test_pnpm_workspace_settings_that_load_code_are_refused(self):
        for text in ('pnpmfile: hooks.cjs\n', 'configDependencies:\n  x: 1\n', 'hooks:\n  a: b\n',
                     'globalPnpmfile: x.cjs\n', 'ignore-pnpmfile: false\n'):
            with Scratch() as s:
                message, runner = self.stopped(Upstream(s.path, workspace='packages:\n  - apps/*\n' + text), s)
                self.assertEqual(runner.calls, [], text)
                self.assertIn('pnpm-workspace.yaml', message)

    def test_a_benign_workspace_key_that_only_looks_similar_is_allowed(self):
        with Scratch() as s:
            refresh(Upstream(s.path, workspace='packages:\n  - apps/*\n# hooks: not a setting\n'), s.path)

    def test_an_npmrc_or_pnpmfile_is_refused_at_any_depth(self):
        for name in ('.npmrc', '.pnpmfile.cjs', 'apps/svelte.dev/.npmrc', 'packages/x/pnpmfile.cjs'):
            with Scratch() as s:
                message, runner = self.stopped(Upstream(s.path, extra={name: b'x\n'}), s)
                self.assertEqual(runner.calls, [])
                self.assertIn('refused', message)

    def test_a_package_manager_that_differs_from_the_pin_is_refused(self):
        for package_manager in ('pnpm@11.5.4', 'yarn@4.0.0', 'pnpm@^11.5.3'):
            with Scratch() as s:
                message, runner = self.stopped(Upstream(s.path, package_manager=package_manager), s)
                self.assertEqual(runner.calls, [])
                self.assertIn('packageManager', message)

    def test_a_dev_engines_package_manager_that_differs_is_refused(self):
        with Scratch() as s:
            files = {'package.json': json.dumps({'name': 'x', 'packageManager': 'pnpm@11.5.3', 'devEngines': {
                'packageManager': {'name': 'pnpm', 'version': '12.0.0'}}}).encode()}
            message, runner = self.stopped(Upstream(s.path, extra=files), s)
            self.assertIn('devEngines', message)
            self.assertEqual(runner.calls, [])

    def test_hooks_in_the_package_json_pnpm_object_are_refused(self):
        with Scratch() as s:
            files = {'package.json': json.dumps({'name': 'x', 'packageManager': 'pnpm@11.5.3',
                                                 'pnpm': {'hooks': {}}}).encode()}
            message, runner = self.stopped(Upstream(s.path, extra=files), s)
            self.assertIn('pnpm.hooks', message)

    def test_the_pnpm_tarball_must_equal_the_locks_sha512(self):
        with Scratch() as s:
            up = Upstream(s.path)
            inputs = up.inputs()
            inputs['pnpm']['tarball_sha512'] = '0' * 128
            message, runner = self.stopped(up, s, inputs=inputs)
            self.assertIn('sha512', message)
            self.assertEqual(runner.calls, [])

    def test_a_tag_that_resolves_to_another_commit_than_the_inputs_names(self):
        with Scratch() as s:
            up = Upstream(s.path)
            inputs = up.inputs()
            inputs['commits']['kit'] = 'e23d0f2d472239bd441247d3a2bf089a426e671a'
            message, runner = self.stopped(up, s, inputs=inputs)
            self.assertIn('resolves to', message)
            self.assertEqual(runner.calls, [])

    def test_a_svelte_dev_commit_that_is_not_main_signed_or_by_github_is_refused(self):
        for kw in ({'status': 'behind', 'ahead': 0, 'behind': 1}, {'status': 'diverged', 'ahead': 1, 'behind': 1},
                   {'verified': False}, {'committer': 'Someone'}):
            with Scratch() as s:
                up = Upstream(s.path)
                net = support.world({k: up.commits[k] for k in sd.SOURCE_KEYS}, dev=up.commits['svelte.dev'], **kw)
                with self.assertRaises(sd.DocsError):
                    refresh(up, s.path, net=net)

    def test_a_registry_time_inside_the_cooldown_stops_the_refresh_before_any_fetch(self):
        with Scratch() as s:
            up = Upstream(s.path)
            net = up.net(times=dict(support.TIMES, svelte='2026-11-27T00:00:01.000Z'))
            message, runner = self.stopped(up, s, net=net)
            self.assertIn('cooldown', message)
            self.assertFalse((s.path / 'scratch').exists())

    def test_the_tool_commit_inside_the_cooldown_needs_the_named_exception(self):
        with Scratch() as s:
            up = Upstream(s.path)
            net = up.net(dev_date='2026-11-27T00:00:01Z')
            message, _ = self.stopped(up, s, net=net)
            self.assertIn('named exception', message)
        with Scratch() as s:
            up = Upstream(s.path)
            entry = dict(gate.COOLDOWN_EXCEPTIONS[0], commit=up.commits['svelte.dev'])
            with mock.patch.object(gate, 'COOLDOWN_EXCEPTIONS', (entry,)):
                result = refresh(up, s.path, net=up.net(dev_date='2026-11-27T00:00:01Z'),
                                 inputs=up.inputs(review='2026-12-03'))
            self.assertEqual(result.lock['svelte_dev']['date'], '2026-11-27T00:00:01Z')

    def test_a_package_of_the_pnpm_lock_inside_the_cooldown_stops_before_the_boxes(self):
        with Scratch() as s:
            up = Upstream(s.path)
            net = up.net(pnpm_times={'left-pad': '2026-11-27T00:00:01.000Z'})
            message, runner = self.stopped(up, s, net=net)
            self.assertIn('left-pad@1.3.0', message)
            self.assertEqual(runner.calls, [])

    def test_a_mal_advisory_stops_the_refresh_before_the_boxes(self):
        with Scratch() as s:
            up = Upstream(s.path)
            message, runner = self.stopped(up, s, net=up.net(mal='MAL-2026-0001'))
            self.assertIn('MAL-', message)
            self.assertEqual(runner.calls, [])

    def test_a_review_date_outside_the_window_is_refused(self):
        with Scratch() as s:
            with mock.patch.object(sd, 'utc_today', lambda: '2026-12-09'):
                message, runner = self.stopped(Upstream(s.path), s)
            self.assertIn('within 3 days', message)
            self.assertEqual(runner.calls, [])

    def test_a_review_date_after_the_clock_is_refused_before_anything_runs(self):
        with Scratch() as s:
            up = Upstream(s.path)
            net = up.net()
            message, runner = self.stopped(up, s, net=net, inputs=up.inputs(review='2026-12-06'))
            self.assertIn('after the UTC date of this run', message)
            self.assertEqual(runner.calls, [])
            self.assertEqual(net.calls, [])

    def test_the_second_partys_run_has_no_window_but_still_refuses_a_future_date(self):
        with Scratch() as s:
            up = Upstream(s.path)
            with mock.patch.object(sd, 'utc_today', lambda: '2026-12-20'):
                result = refresh(up, s.path, window=False)
                self.assertEqual(result.review_date, '2026-12-04')
                self.assertEqual(result.run_date, '2026-12-20')
            with self.assertRaises(sd.DocsError):
                refresh(up, s.path, window=False, inputs=up.inputs(review='2026-12-06'))

    def test_the_run_date_is_not_an_argument(self):
        import inspect
        self.assertNotIn('today', inspect.signature(sd.run_refresh).parameters)
        self.assertNotIn('today', inspect.signature(sd.rederive).parameters)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(sd.main(['refresh', '--inputs', 'x', '--app-lock', 'y', '--out', 'z', '--today', '2027-01-01']), 2)
            self.assertEqual(sd.main(['rederive', '--repo', 'x', '--head', 'y', '--verdict-out', 'z', '--today', '2027-01-01']), 2)

    def test_pnpm_published_inside_the_cooldown_stops_the_refresh_before_the_fetch(self):
        with Scratch() as s:
            up = Upstream(s.path)
            message, runner = self.stopped(up, s, net=up.net(pnpm_publish='2026-11-27T00:00:01.000Z'))
            self.assertIn('pnpm 11.5.3 was published', message)
            self.assertFalse((s.path / 'scratch').exists())

    def test_a_link_under_the_docs_path_is_refused_and_never_materialised(self):
        with Scratch() as s:
            base = pathlib.Path(s.path) / 'remote'
            repo, sha = support.make_repo(base / 'x', 'r', support.doc_repo_files(support.mini_docs(), 'svelte'),
                                          symlinks={'documentation/docs/linked.md': '/etc/hostname'})
            with self.assertRaises(sd.DocsError):
                sd.pristine_files(repo, sha, sd.DOCS_SUBDIR)

    def test_a_doc_repo_without_a_licence_or_with_another_licence_is_refused(self):
        for files in ({'documentation/docs/x.md': b'x'}, {'LICENSE': b'All rights reserved\n'}):
            with Scratch() as s:
                up = Upstream(s.path)
                repo, sha = support.make_repo(pathlib.Path(s.path) / 'x', 'r', files)
                entries = sd.list_tree(repo, sha)
                with sd.blob_reader(repo) as reader, self.assertRaises(sd.DocsError):
                    sd.read_license(entries, reader)

    def test_a_non_sha_and_a_wrong_fetch_head_are_refused(self):
        with Scratch() as s:
            with self.assertRaises(sd.DocsError):
                sd.fetch_commit(s.path / 'a.git', 'sveltejs/svelte', 'main')
            up = Upstream(s.path)
            with self.assertRaises(sd.CannotCheck):
                sd.fetch_commit(s.path / 'b.git', 'sveltejs/svelte', 'f' * 40, up.remote_base)


class Checkouts(unittest.TestCase):
    def test_materialize_writes_files_byte_for_byte_and_links_as_plain_files(self):
        with Scratch() as s:
            repo, sha = support.make_repo(s.path / 'r', 'x', {'a/b.txt': b'one\r\ntwo\n', 'run.sh': b'#!/bin/sh\n'},
                                          symlinks={'l': 'a/b.txt'})
            os.chmod(str(repo / 'run.sh'), 0o755)
            support.git(repo, 'add', '-A')
            support.git(repo, 'commit', '-q', '--amend', '-m', 'x')
            sha = support.git(repo, 'rev-parse', 'HEAD')
            files, links, gitlinks = sd.materialize(repo, sha, s.path / 'out')
            self.assertEqual((files, links, gitlinks), (3, 1, 0))
            self.assertEqual((s.path / 'out' / 'a' / 'b.txt').read_bytes(), b'one\r\ntwo\n')
            self.assertFalse((s.path / 'out' / 'l').is_symlink())
            self.assertEqual((s.path / 'out' / 'l').read_text(), 'a/b.txt')
            self.assertTrue(os.access(str(s.path / 'out' / 'run.sh'), os.X_OK))
            entries = sd.list_tree(repo, sha)
            self.assertEqual(sd.verify_checkout(s.path / 'out', entries, exact=True), [])

    def test_verify_checkout_names_a_changed_missing_and_extra_file(self):
        with Scratch() as s:
            repo, sha = support.make_repo(s.path / 'r', 'x', {'a.txt': b'a\n', 'b.txt': b'b\n'})
            sd.materialize(repo, sha, s.path / 'out')
            entries = sd.list_tree(repo, sha)
            (s.path / 'out' / 'a.txt').write_bytes(b'changed\n')
            (s.path / 'out' / 'b.txt').unlink()
            (s.path / 'out' / 'c.txt').write_bytes(b'c\n')
            problems = sd.verify_checkout(s.path / 'out', entries, exact=True)
            self.assertEqual(len(problems), 3)
            self.assertEqual(len(sd.verify_checkout(s.path / 'out', entries, exact=False)), 2)

    def test_verify_checkout_does_not_follow_a_link_that_replaces_a_file(self):
        with Scratch() as s:
            repo, sha = support.make_repo(s.path / 'r', 'x', {'a.txt': b'a\n'})
            sd.materialize(repo, sha, s.path / 'out')
            (s.path / 'out' / 'a.txt').unlink()
            os.symlink(str(repo / 'a.txt'), str(s.path / 'out' / 'a.txt'))
            self.assertTrue(sd.verify_checkout(s.path / 'out', sd.list_tree(repo, sha), exact=False))

    def test_unsafe_relative_paths(self):
        for bad in ('', '/etc/x', '../x', 'a/../x', 'a//b', './a', 'a\\b', 'a\0b'):
            self.assertFalse(sd.safe_relpath(bad), repr(bad))
        self.assertTrue(sd.safe_relpath('a/.generated/b.md'))

    def test_git_runs_with_a_scrubbed_environment_and_no_hooks(self):
        with Scratch() as s:
            repo, sha = support.make_repo(s.path / 'r', 'x', {'a': b'a'})
            hook = repo / '.git' / 'hooks' / 'post-checkout'
            hook.write_text('#!/bin/sh\ntouch %s\n' % (s.path / 'ran'))
            hook.chmod(0o755)
            with mock.patch.dict(os.environ, {'GIT_DIR': '/nonexistent', 'GIT_CONFIG_COUNT': '1'}):
                self.assertEqual(sd.list_tree(repo, sha)[0][2], 'a')
            self.assertFalse((s.path / 'ran').exists())
            argv, env = sd.git_invocation(repo, ('rev-parse', 'HEAD'))
            self.assertEqual(argv[0], '/usr/bin/git')
            self.assertEqual(set(env), set(gate.GIT_ENV))
            self.assertIn('core.hooksPath=/dev/null', argv)


class Pnpm(unittest.TestCase):
    def tarball(self, members):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode='w:gz') as tar:
            for name, data, kind in members:
                info = tarfile.TarInfo(name)
                if kind == 'link':
                    info.type = tarfile.SYMTYPE
                    info.linkname = '/etc/hostname'
                    tar.addfile(info)
                else:
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
        return buffer.getvalue()

    def test_a_well_formed_tarball_is_extracted_and_its_bin_returned(self):
        with Scratch() as s:
            entry = sd.extract_pnpm(support.pnpm_tarball(), '11.5.3', s.path / 'p')
            self.assertEqual(entry, 'bin/pnpm.mjs')
            self.assertTrue((s.path / 'p' / 'bin' / 'pnpm.mjs').is_file())

    def test_members_outside_package_links_and_a_wrong_version_are_refused(self):
        manifest = json.dumps({'name': 'pnpm', 'version': '11.5.3', 'bin': {'pnpm': 'bin/pnpm.mjs'}}).encode()
        for members in ([('evil/x', b'x', 'file')],
                        [('package/../x', b'x', 'file')],
                        [('/package/x', b'x', 'file')],
                        [('package/package.json', manifest, 'file'), ('package/l', b'', 'link')]):
            with Scratch() as s:
                with self.assertRaises(sd.DocsError, msg=members[0][0]):
                    sd.extract_pnpm(self.tarball(members), '11.5.3', s.path / 'p')
        with Scratch() as s:
            with self.assertRaises(sd.DocsError):
                sd.extract_pnpm(support.pnpm_tarball(version='11.5.4'), '11.5.3', s.path / 'p')
        with Scratch() as s:
            with self.assertRaises(sd.DocsError):
                sd.extract_pnpm(b'not a tarball', '11.5.3', s.path / 'p')
        with Scratch() as s:
            data = self.tarball([('package/package.json', json.dumps({'name': 'pnpm', 'version': '11.5.3',
                                                                      'bin': {'pnpm': '../x'}}).encode(), 'file')])
            with self.assertRaises(sd.DocsError):
                sd.extract_pnpm(data, '11.5.3', s.path / 'p')


class BoxArgv(unittest.TestCase):
    """The argv of the refresh's one box that still runs, the sync box (box.py's `refresh-sync` step: no network), built by box.py's
    one builder with every mount source below a scratch root made by box.py. The install box has a network, and no networked step runs
    until the egress relay lands (docs/prds/prd_l1.md): box.py refuses `refresh-install` with `box.NETWORKED_REFUSAL`, whatever the
    spec; what is still ours to pin about it (its command, its mounts, the pnpm entry point) is pinned on the spec, and the tests of
    the refusal say that no box starts."""

    IMAGE = 'ab' * 32
    ID = '1' * 32

    def setUp(self):
        self.tmp = Scratch()
        self.persistent = self.tmp.path / 'persist'
        self.persistent.mkdir(mode=0o700)
        # box.py takes the persistent directory from the password database; the tests point it at a scratch one
        patcher = mock.patch.object(box, 'default_persistent', lambda: str(self.persistent))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.node = self.persistent / 'installs' / 'node' / '26.13.1'
        self.node.mkdir(parents=True)
        self.session = box.Session.start(str(self.persistent))
        self.scratch = pathlib.Path(box.new_scratch(self.session))
        for name in ('src/svelte.dev', 'src/svelte', 'src/kit', 'src/cli', 'src/ai-tools', 'out', 'pnpm'):
            (self.scratch / name).mkdir(parents=True)

    def tearDown(self):
        with quiet_fake_host():              # nothing ran in Podman; the finish of the session still asks it, and a stubbed test never asks the real one
            self.session.finish()
        self.tmp.__exit__()

    def refused_as_networked(self, spec):
        with self.assertRaises(box.BoxError) as caught:
            sd.box_argv(spec, self.node, str(self.persistent), self.session)
        self.assertIn(box.NETWORKED_REFUSAL, str(caught.exception))
        return str(caught.exception)

    def test_the_pnpm_entry_point_of_the_install_command_is_the_one_box_py_pins(self):
        """box.py takes the real entry point and no other (an earlier draft of box.PNPM_BIN accepted /opt/pnpm/bin/pnpm.mjs). The install
        step is refused before its command is looked at, so the pin is read off the command the refresh would pass: the real entry point
        is the one box.PNPM_BIN accepts, and every other file of the package is a command it does not."""
        good = sd.install_command('bin/pnpm.mjs')
        self.assertEqual(good[1], box.PNPM_ENTRY)
        self.assertTrue(box.PNPM_BIN.fullmatch(good[1]))
        for other in ('bin/pnpx.mjs', 'bin/pnx.mjs', 'dist/pnpm.mjs', 'pnpm.cjs'):
            self.assertFalse(box.PNPM_BIN.fullmatch(sd.install_command(other)[1]), other)
            self.assertEqual(sd.box_spec('install', self.IMAGE, self.scratch, self.node, other).command, sd.install_command(other))

    def test_the_install_box_requires_egress_security_and_pinned_shim_in_box_argv(self):
        self.assertIn('refresh-install', box.STEPS)
        self.assertEqual(box.STEPS['refresh-install'].network, 'none')
        self.assertEqual(box.STEPS['refresh-install'].egress_step, 'refresh-install')
        self.assertNotIn('refresh-install', box.NETWORKED_STEPS)
        # Unshimmed / no egress_security spec is refused fail-closed.
        persistent_dir = str(self.persistent)
        for other in ('bin/pnpm.mjs', 'bin/pnpx.mjs', 'dist/pnpm.mjs'):
            other_spec = sd.box_spec('install', self.IMAGE, self.scratch, self.node, other)
            with self.assertRaises(box.BoxError):
                sd.box_argv(other_spec, self.node, persistent_dir, self.session)
        # With egress mounts, pinned shim prefix, and session MCS + seccomp, the exact pnpm entry point succeeds.
        egress_root = self.scratch / 'egress'
        sock_dir, shim_dir = egress_root / 'sock', egress_root / 'shim'
        for d in (egress_root, sock_dir, shim_dir):
            d.mkdir(mode=0o700, exist_ok=True)
        seccomp_file = egress_root / 'seccomp.json'
        seccomp_file.write_text('{}', encoding='utf-8')
        os.chmod(seccomp_file, 0o600)
        sec = ('s0:c100,c200', str(seccomp_file))
        base_spec = self.spec('install')
        relayed = box.RunSpec(
            step=base_spec.step,
            image=base_spec.image,
            command=(box.NODE_BIN, box.EGRESS_SHIM_ENTRY, '--', *base_spec.command),
            mounts=(*base_spec.mounts,
                    box.Mount(str(sock_dir), box.RELAY_EGRESS_MOUNT_TARGET, 'ro'),
                    box.Mount(str(shim_dir), box.EGRESS_SHIM_MOUNT_TARGET, 'ro,Z')),
        )
        args = sd.box_argv(relayed, self.node, str(self.persistent), self.session, egress_security=sec)
        self.assertEqual([w for w in args if w.startswith('--net')], ['--network=none'])
        self.assertIn('label=level:s0:c100,c200', args)
        for bad_other in ('bin/pnpx.mjs', 'dist/pnpm.mjs'):
            bad_spec = box.RunSpec(
                step='refresh-install',
                image=self.IMAGE,
                command=(box.NODE_BIN, box.EGRESS_SHIM_ENTRY, '--', *sd.install_command(bad_other)),
                mounts=relayed.mounts,
            )
            with self.assertRaises(box.BoxError):
                sd.box_argv(bad_spec, self.node, persistent_dir, self.session, egress_security=sec)

    def spec(self, kind, **kw):
        return sd.box_spec(kind, kw.get('image', self.IMAGE), kw.get('scratch', self.scratch), self.node, 'bin/pnpm.mjs')

    def args(self, kind):
        return sd.box_argv(self.spec(kind), self.node, str(self.persistent), self.session)

    def mounts(self, args):
        return [args[i + 1] for i, w in enumerate(args) if w == '-v']

    def test_the_steps_are_the_ones_in_box_py_and_the_constants_agree(self):
        self.assertEqual(self.spec('install').step, 'refresh-install')
        self.assertEqual(self.spec('sync').step, 'refresh-sync')
        for name, ours, theirs in (('WORK_SVELTE_DEV', sd.WORK_SVELTE_DEV, box.WORK_SVELTE_DEV), ('REPOS_DIR', sd.REPOS_DIR, box.REPOS_DIR),
                                   ('OUT_DIR', sd.OUT_DIR, box.OUT_DIR)):
            self.assertEqual(ours, theirs, name)
        self.assertEqual(tuple(sd.REPO_LINK.values()), box.REPO_LINKS)

    def test_the_fetch_and_install_box_requires_egress_security_and_the_sync_box_has_no_network(self):
        self.refused(self.spec('install'))
        sync = self.args('sync')
        self.assertIn('--network=none', sync)
        self.assertFalse([w for w in sync if w.startswith('--network=') and w != '--network=none'])
        self.assertFalse([w for w in sync if 'pasta' in w or w == '--dns' or w.startswith('--dns=')])

    def test_the_sync_box_runs_by_image_id_with_the_fixed_hardening(self):
        for kind in ('sync',):
            args = self.args(kind)
            self.assertIn(self.IMAGE, args)
            for flag in ('--rm', '--pull=never', '--cap-drop=all', '--read-only', '--no-hosts', '--http-proxy=false'):
                self.assertIn(flag, args)
            self.assertEqual(args[args.index('--security-opt') + 1], 'no-new-privileges')
            self.assertFalse([w for w in args if w in ('--privileged', '--device', '--cap-add', '--userns', '--entrypoint')])
            self.assertEqual(args[args.index('--name') + 1], self.session.name)
            self.assertEqual(args[args.index('--label') + 1], self.session.label)
            self.assertEqual(args[0], 'create')

    def test_the_install_form_is_the_only_one(self):
        """Pinned on the spec (box.py refuses the step before it reads the command): the form is what the refresh will pass once a network exists."""
        self.assertEqual(list(self.spec('install').command),
                         ['/opt/node/bin/node', '/opt/pnpm/bin/pnpm.mjs', '--dir', '/work/svelte.dev', 'install',
                          '--frozen-lockfile', '--ignore-scripts', '--ignore-pnpmfile', '--pm-on-fail=ignore',
                          '--store-dir=/work/svelte.dev/.pnpm-store'])

    def test_the_sync_command_has_no_pull_flag(self):
        args = self.args('sync')
        command = args[args.index(self.IMAGE) + 1:]
        self.assertEqual(command, ['/opt/node/bin/node', '/work/svelte.dev/apps/svelte.dev/scripts/sync-docs/index.ts'])
        self.assertNotIn('-p', command)
        self.assertNotIn('--pull', command)

    def test_the_sync_box_mounts_only_the_runtime_the_four_checkouts_the_overlay_and_one_output(self):
        mounts = self.mounts(self.args('sync'))
        expected = [
            '%s:/opt/node:ro,z' % self.node,
            '%s/src/svelte.dev:/work/svelte.dev:O' % self.scratch,
            '%s/src/svelte:/work/svelte.dev/apps/svelte.dev/repos/svelte:ro,Z' % self.scratch,
            '%s/src/kit:/work/svelte.dev/apps/svelte.dev/repos/kit:ro,Z' % self.scratch,
            '%s/src/cli:/work/svelte.dev/apps/svelte.dev/repos/cli:ro,Z' % self.scratch,
            '%s/src/ai-tools:/work/svelte.dev/apps/svelte.dev/repos/ai:ro,Z' % self.scratch,
            '%s/out:/work/svelte.dev/apps/svelte.dev/content/docs:rw,Z' % self.scratch,
        ]
        self.assertEqual(mounts, expected)
        self.assertEqual([m for m in mounts if m.endswith(':rw,Z')], [expected[-1]])
        self.assertEqual(len([m for m in mounts if m.endswith(':ro,Z')]), 4)

    def test_the_install_box_mounts_the_runtime_pnpm_and_the_one_writable_checkout(self):
        """Pinned on the spec: the argv of this box is refused (no network until the relay lands)."""
        self.assertEqual([m.text() for m in self.spec('install').mounts], [
            '%s:/opt/node:ro,z' % self.node, '%s/pnpm:/opt/pnpm:ro,Z' % self.scratch,
            '%s/src/svelte.dev:/work/svelte.dev:rw,Z' % self.scratch])

    def test_no_home_credential_socket_or_repository_path_is_ever_a_source(self):
        mounts = self.mounts(self.args('sync')) + [m.text() for m in self.spec('install').mounts]      # the install box's from its spec: its argv is refused
        self.assertEqual(len(mounts), 7 + 3)
        for mount in mounts:
            src = mount.split(':')[0]
            self.assertFalse(src.startswith(os.path.expanduser('~/.ssh')))
            self.assertFalse(src.startswith(str(sd.REPO_ROOT)))

    def refused(self, spec):
        with self.assertRaises(box.BoxError):
            sd.box_argv(spec, self.node, str(self.persistent), self.session)

    def test_a_source_outside_the_scratch_root_made_by_box_py_is_refused(self):
        elsewhere = self.tmp.path / 'elsewhere'
        for name in ('src/svelte.dev', 'src/svelte', 'src/kit', 'src/cli', 'src/ai-tools', 'out', 'pnpm'):
            (elsewhere / name).mkdir(parents=True)
        self.refused(self.spec('sync', scratch=elsewhere))        # (the install box is refused for its network before a source is looked at)

    def test_a_source_that_is_a_link_is_refused(self):
        (self.scratch / 'out').rmdir()
        os.symlink(str(self.tmp.path), str(self.scratch / 'out'))
        self.refused(self.spec('sync'))

    def test_a_mount_outside_the_steps_slots_or_with_other_options_is_refused(self):
        spec = self.spec('sync')
        for extra in (box.Mount(str(self.scratch / 'out'), '/work/other', 'rw,Z'),
                      box.Mount(str(self.scratch / 'src' / 'kit'), sd.REPOS_DIR + '/kit', 'rw,Z'),
                      box.Mount(os.path.expanduser('~/.ssh'), '/work/ssh', 'ro,Z'),
                      box.Mount(str(self.scratch / 'src' / 'kit'), sd.REPOS_DIR + '/kit', 'ro')):
            kept = tuple(m for m in spec.mounts if m.dst != extra.dst)
            self.refused(box.RunSpec(step=spec.step, image=spec.image, command=spec.command, mounts=kept + (extra,)))

    def test_the_sync_step_does_not_take_a_writable_checkout_and_the_install_step_does_not_take_an_overlay(self):
        install, sync = self.spec('install'), self.spec('sync')
        swapped = tuple(box.Mount(m.src, m.dst, 'O') if m.dst == sd.WORK_SVELTE_DEV else m for m in install.mounts)
        self.refused(box.RunSpec(step='refresh-install', image=self.IMAGE, command=install.command, mounts=swapped))
        swapped = tuple(box.Mount(m.src, m.dst, 'rw,Z') if m.dst == sd.WORK_SVELTE_DEV else m for m in sync.mounts)
        self.refused(box.RunSpec(step='refresh-sync', image=self.IMAGE, command=sync.command, mounts=swapped))

    def test_a_missing_mount_a_tag_instead_of_an_image_id_and_another_command_are_refused(self):
        spec = self.spec('sync')
        self.refused(box.RunSpec(step=spec.step, image=spec.image, command=spec.command, mounts=spec.mounts[:-1]))
        self.refused(box.RunSpec(step=spec.step, image='localhost/image:tag', command=spec.command, mounts=spec.mounts))
        self.refused(box.RunSpec(step=spec.step, image=spec.image, command=spec.command + ('-p',), mounts=spec.mounts))
        self.refused(box.RunSpec(step=spec.step, image=spec.image, command=('/bin/sh', '-c', 'id'), mounts=spec.mounts))

    def test_the_runner_opens_one_session_for_the_scratch_and_the_sync_box_and_finishes_it(self):
        runner = sd.BoxRunner(self.node, self.IMAGE, persistent=str(self.persistent))
        seen = {'runs': []}
        real_session = self.session

        class FakeSession:
            label, name, id, base = real_session.label, real_session.name, real_session.id, real_session.base

            @classmethod
            def start(cls, base):
                seen['start'] = base
                return cls()

            def finish(self):
                seen['finish'] = seen.get('finish', 0) + 1

        def run_box(spec, **kw):
            seen['runs'].append((spec, kw))
            return 0, b'', b''
        with mock.patch.object(box, 'Session', FakeSession), mock.patch.object(box, 'reap') as reap, \
                mock.patch.object(box, 'new_scratch', lambda session: str(self.scratch)), \
                mock.patch.object(box, 'run_box', run_box):
            scratch, remove = sd.make_scratch(runner, '/nonexistent')
            self.assertEqual(scratch, self.scratch)
            runner.run('sync', scratch)
            remove()
        reap.assert_called_once()
        self.assertEqual([r[0].step for r in seen['runs']], ['refresh-sync'])
        self.assertEqual([r[1]['timeout'] for r in seen['runs']], [sd.SYNC_TIMEOUT])
        for _spec, kw in seen['runs']:
            self.assertIsInstance(kw['session'], FakeSession)
            self.assertEqual(kw['node_root'], self.node)
        self.assertEqual(seen['finish'], 1)
        with self.assertRaises(sd.DocsError):
            runner.run('sync', scratch)                           # no open session any more

    def test_a_failed_box_raises_and_the_scratch_close_still_finishes_the_session(self):
        runner = sd.BoxRunner(self.node, self.IMAGE, persistent=str(self.persistent))
        finished = []
        real_session = self.session

        class FakeSession:
            label, name, id, base = real_session.label, real_session.name, real_session.id, real_session.base

            @classmethod
            def start(cls, base):
                return cls()

            def finish(self):
                finished.append(1)
        with mock.patch.object(box, 'Session', FakeSession), mock.patch.object(box, 'reap'), \
                mock.patch.object(box, 'new_scratch', lambda session: str(self.scratch)), \
                mock.patch.object(box, 'run_box', lambda spec, **kw: (1, b'out', b'boom')):
            scratch, remove = sd.make_scratch(runner, '/nonexistent')
            try:
                with self.assertRaises(sd.DocsError) as caught:
                    runner.run('sync', scratch)
            finally:
                remove()
        self.assertIn('boom', str(caught.exception))
        self.assertEqual(finished, [1])

    def test_the_runner_refuses_the_install_box_with_the_one_message_and_no_box_starts(self):
        """The real run_box on box.py's recording fake Podman: the install box opens the confined `oc_egress` relay for
        `refresh-install`; if the pinned relay image is missing, the refusal reaches the refresh as a DocsError."""
        with BoxScratch() as host:
            session = box.Session.start(host.base)
            runner = sd.BoxRunner(host.node, self.IMAGE, persistent=str(host.base))
            runner.session = session
            scratch = pathlib.Path(box.new_scratch(session))
            for name in ('src/svelte.dev', 'pnpm'):
                (scratch / name).mkdir(parents=True)
            with self.assertRaises(sd.DocsError) as caught, box.owned_signals():
                runner.run('install', scratch, 'bin/pnpm.mjs')
            self.assertEqual((host.runs(), host.starts(), host.containers()), ([], [], {}))
            self.assertIn('relay', str(caught.exception))
            runner.session = None
            session.finish()

    def test_a_box_py_refusal_is_a_refusal_of_the_refresh(self):
        runner = sd.BoxRunner(self.node, self.IMAGE, persistent=str(self.persistent / 'missing'))
        with self.assertRaises(sd.DocsError) as caught:
            sd.make_scratch(runner, '/nonexistent')
        self.assertIn('box.py', str(caught.exception))

    def test_the_fake_runners_scratch_is_a_private_temporary_directory(self):
        path, remove = sd.make_scratch(FakeRunner(), str(self.tmp.path / 'fake'))
        self.assertTrue(path.is_dir())
        remove()
        self.assertFalse(path.exists())


class LivePortCheck(unittest.TestCase):
    def net(self, change=None):
        files = support.processed(support.mini_docs())
        sections, texts = sd.render_docs(files, sd.ALL_TOPICS)
        net = support.FakeNet()
        net.add(sd.LIVE_DOCS + '/experimental/sections.json', sd.js_json(sections) + b'\n')
        for slug, text in texts.items():
            body = text.encode()
            if change == slug:
                body += b'x'
            net.add('https://svelte.dev/%s/llms.txt' % slug, body)
        return net, files

    def test_equal_to_the_live_endpoints_is_recorded_true(self):
        net, files = self.net()
        got = sd.live_port_check(net, files)
        self.assertEqual((got['live_checked'], got['live_equal']), (True, True))
        self.assertRegex(got['inputs_sha256'], '^[0-9a-f]{64}$')
        self.assertEqual(len(net.calls), 1 + 9)        # sections.json and the nine pages, all four topics

    def test_a_page_that_differs_from_live_is_recorded_false(self):
        net, files = self.net(change='docs/kit/start')
        self.assertFalse(sd.live_port_check(net, files)['live_equal'])

    def test_a_missing_live_page_cannot_be_checked(self):
        net, files = self.net()
        net.add('https://svelte.dev/docs/kit/start/llms.txt', b'', 404)
        with self.assertRaises(sd.CannotCheck):
            sd.live_port_check(net, files)

    def test_the_offline_variant_records_that_no_live_check_ran(self):
        _, files = self.net()
        got = sd.offline_port_check(files)
        self.assertEqual((got['live_checked'], got['live_equal']), (False, False))
        self.assertEqual(got['outputs_sha256'], sd.live_port_check(self.net()[0], files)['outputs_sha256'])


class Output(unittest.TestCase):
    def result(self):
        with Scratch() as s:
            return refresh(Upstream(s.path), s.path)

    def test_files_are_written_with_o_excl_into_an_absent_or_empty_directory(self):
        result = self.result()
        with Scratch() as s:
            sd.write_output(s.path / 'out', result)
            self.assertTrue((s.path / 'out' / 'svelte-docs' / 'svelte-docs.lock').is_file())
            self.assertTrue((s.path / 'out' / 'refresh-report.json').is_file())
            (s.path / 'empty').mkdir()
            sd.write_output(s.path / 'empty', result)
            with self.assertRaises(sd.DocsError):
                sd.write_output(s.path / 'out', result)
            os.symlink(str(s.path / 'empty'), str(s.path / 'link'))
            with self.assertRaises(sd.DocsError):
                sd.write_output(s.path / 'link', result)

    def test_the_written_directory_passes_check_dir(self):
        result = self.result()
        with Scratch() as s:
            sd.write_output(s.path / 'out', result)
            (s.path / 'app.json').write_bytes(APP)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = sd.main(['check', '--dir', str(s.path / 'out' / 'svelte-docs'), '--app-lock',
                                str(s.path / 'app.json'), '--today', TODAY])
                self.assertEqual(code, 0)
                late = sd.main(['check', '--dir', str(s.path / 'out' / 'svelte-docs'), '--app-lock',
                                str(s.path / 'app.json'), '--today', '2027-01-01'])
            self.assertEqual(late, 1)
            self.assertIn('FAIL SD-GATE-CHECK', out.getvalue())

    def test_check_refresh_report_lists_the_reviewed_pages_and_checks_the_hash(self):
        result = self.result()
        with Scratch() as s:
            sd.write_output(s.path / 'out', result)
            report = str(s.path / 'out' / 'refresh-report.json')
            lock = str(s.path / 'out' / 'svelte-docs' / 'svelte-docs.lock')
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(sd.main(['check', '--refresh-report', report, '--lock', lock]), 0)
            self.assertIn('reviewed pages (0):', out.getvalue())
            (s.path / 'out' / 'refresh-report.json').write_bytes(result.report.replace(b'opt2', b'raw', 1))
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(sd.main(['check', '--refresh-report', report, '--lock', lock]), 1)


class Cli(unittest.TestCase):
    def test_refresh_through_main_with_a_stubbed_network_and_runner(self):
        with Scratch() as s:
            up = Upstream(s.path)
            (s.path / 'app.json').write_bytes(APP)
            (s.path / 'inputs.json').write_text(json.dumps(up.inputs()))
            argv = ['refresh', '--inputs', str(s.path / 'inputs.json'), '--app-lock', str(s.path / 'app.json'),
                    '--out', str(s.path / 'out'), '--sv-version', '1.7.1', '--no-live-check',
                    '--scratch', str(s.path / 'scratch'), '--remote-base', up.remote_base]
            out = io.StringIO()
            with mock.patch.object(sd, 'Net', lambda: up.net()), mock.patch.object(sd, 'make_runner', lambda: FakeRunner()), \
                    contextlib.redirect_stdout(out):
                self.assertEqual(sd.main(argv), 0)
            text = out.getvalue()
            self.assertRegex(text, r'manifest_sha256=[0-9a-f]{64}')
            self.assertRegex(text, r'source_resolution_sha256=[0-9a-f]{64}')
            self.assertTrue((s.path / 'out' / 'svelte-docs' / 'svelte-docs.lock').is_file())
            # relock-check: from the produced lock, byte-identical
            argv2 = ['refresh', '--lock', str(s.path / 'out' / 'svelte-docs' / 'svelte-docs.lock'), '--app-lock',
                     str(s.path / 'app.json'), '--out', str(s.path / 'out2'), '--sv-version', '1.7.1',
                     '--no-live-check', '--require-identical', '--scratch', str(s.path / 'scratch'),
                     '--remote-base', up.remote_base]
            with mock.patch.object(sd, 'Net', lambda: up.net()), mock.patch.object(sd, 'make_runner', lambda: FakeRunner()), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(sd.main(argv2), 0)
            with mock.patch.object(sd, 'Net', lambda: up.net()), mock.patch.object(sd, 'make_runner', lambda: FakeRunner()), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(sd.main(argv2), 1)      # --out must be absent or empty

    def test_the_real_runner_builds_box_runner_over_verified_toolchain_and_image(self):
        """`make_runner` verifies toolchain persistent_dir, node_dir, and the userspace image, returning a BoxRunner."""
        with BoxScratch() as host:
            runner = sd.make_runner()
            self.assertIsInstance(runner, sd.BoxRunner)
            self.assertEqual(pathlib.Path(runner.node_root), pathlib.Path(os.path.realpath(str(host.node))))
            self.assertEqual(runner.image_id, 'ab' * 32)
        with BoxScratch() as host:
            host.node_error = 'node missing'
            with self.assertRaises(sd.DocsError) as caught:
                sd.make_runner()
            self.assertIn('node missing', str(caught.exception))

    def test_refresh_through_main_with_the_real_runner_fails_closed_when_image_is_unverified(self):
        with Scratch() as s:
            up = Upstream(s.path)                                # (its git work is the test's own, done before the recording host is up)
            (s.path / 'app.json').write_bytes(APP)
            (s.path / 'inputs.json').write_text(json.dumps(up.inputs()))
            net = up.net()
            argv = ['refresh', '--inputs', str(s.path / 'inputs.json'), '--app-lock', str(s.path / 'app.json'),
                    '--out', str(s.path / 'out'), '--sv-version', '1.7.1', '--scratch', str(s.path / 'scratch'),
                    '--remote-base', up.remote_base]
            out, err = io.StringIO(), io.StringIO()
            with BoxScratch() as host, mock.patch.object(sd, 'Net', lambda: net), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                host.image_error = 'userspace image missing'
                self.assertEqual(sd.main(argv), 1)
                calls = host.calls()
            self.assertEqual((net.calls, calls, out.getvalue()), ([], [], ''))
            self.assertIn('userspace image missing', err.getvalue())
            self.assertFalse((s.path / 'out').exists())

    def test_a_refresh_under_the_sandbox_directory_is_refused(self):
        sandbox = os.path.join(gate.account_home(), 'opencode-sandbox', 'x')
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = sd.main(['refresh', '--inputs', '/nonexistent', '--app-lock', '/nonexistent', '--out', sandbox])
        self.assertEqual(code, 1)
        self.assertIn('sandbox', err.getvalue())

    def test_the_grammar_needs_exactly_one_input_and_unknown_commands_exit_2(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(sd.main(['bogus']), 2)
            self.assertEqual(sd.main([]), 2)
            self.assertEqual(sd.main(['refresh', '--app-lock', 'a', '--out', 'b']), 1)

    def test_resolve_prints_an_inputs_file_and_the_source_resolution_hash(self):
        with Scratch() as s:
            (s.path / 'app.json').write_bytes(APP)
            net = support.world(status='ahead', ahead=3)
            import base64
            net.add(sd.registry_url('pnpm'), {'versions': {'11.5.3': {'dist': {'integrity': 'sha512-' + base64.b64encode(
                bytes.fromhex('ab' * 64)).decode()}}}})
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(sd, 'Net', lambda: net), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = sd.main(['resolve', '--app-lock', str(s.path / 'app.json'), '--sv-version', '1.7.1',
                                '--svelte-dev-commit', support.DEV, '--pnpm-version', '11.5.3', '--review-date', '2026-12-04'])
            self.assertEqual(code, 0)
            inputs = json.loads(out.getvalue())
            self.assertEqual(sd.inputs_problems(inputs), [])
            self.assertEqual(inputs['commits'], support.SHAS)
            self.assertEqual(inputs['pnpm']['tarball_sha512'], 'ab' * 64)
            self.assertRegex(err.getvalue(), r'source_resolution_sha256=[0-9a-f]{64}')


if __name__ == '__main__':
    unittest.main()
