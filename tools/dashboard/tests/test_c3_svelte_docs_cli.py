"""svelte_docs.py: the box spec and runner state, the sync output reader, the live port check, the refresh inputs and
pipeline refusals, the head and the second party, and the command line (`resolve`, `refresh`, `rederive`, `check`,
`compare`) on the paths the main tests leave out. The network is the recording fake and the boxes are the fake runner."""

import base64
import contextlib
import datetime
import io
import json
import os
import pathlib
import types
import unittest
from unittest import mock

from tools.dashboard import gate, svelte_docs as sd
from tools.dashboard.tests import svelte_docs_support as support
from tools.dashboard.tests.svelte_docs_support import FakeNet, FakeRunner, Scratch, Upstream, tree_files

APP = support.app_lock_bytes()
TODAY = '2026-12-05'
CLOCK = support.FixedClock(TODAY)


def setUpModule():
    CLOCK.start()


def tearDownModule():
    CLOCK.stop()


def run_main(argv, net=None, runner=None):
    out, err = io.StringIO(), io.StringIO()
    patches = []
    if net is not None:
        patches.append(mock.patch.object(sd, 'Net', lambda: net))
    if runner is not None:
        patches.append(mock.patch.object(sd, 'make_runner', lambda: runner))
    with contextlib.ExitStack() as stack:
        for patch in patches:
            stack.enter_context(patch)
        stack.enter_context(contextlib.redirect_stdout(out))
        stack.enter_context(contextlib.redirect_stderr(err))
        code = sd.main(argv)
    return code, out.getvalue(), err.getvalue()


class Help(unittest.TestCase):
    def test_asking_for_help_prints_the_usage_and_exits_zero_but_a_usage_error_exits_two(self):
        code, out, err = run_main(['--help'])
        self.assertEqual((code, err), (0, ''))
        self.assertIn('usage: svelte_docs.py', out)
        for command in ('resolve', 'refresh', 'rederive', 'check', 'compare'):
            code, out, err = run_main([command, '--help'])
            self.assertEqual((code, err), (0, ''), command)
            self.assertIn('usage: svelte_docs.py %s' % command, out)
        code, out, err = run_main(['resolve'])
        self.assertEqual((code, out), (2, ''))
        self.assertIn('the following arguments are required', err)


class BoxSpecAndRunner(unittest.TestCase):
    def test_a_box_kind_that_is_neither_install_nor_sync_is_refused(self):
        with self.assertRaisesRegex(sd.DocsError, 'unknown box kind sneaky'):
            sd.box_spec('sneaky', 'img', '/scratch', '/node')
        self.assertEqual(sd.box_spec('sync', 'img', '/scratch', '/node').step, 'refresh-sync')
        self.assertEqual(sd.box_spec('install', 'img', '/scratch', '/node', 'bin/pnpm.mjs').step, 'refresh-install')

    def test_a_runner_that_never_opened_a_scratch_has_nothing_to_close(self):
        runner = sd.BoxRunner('/node', 'img')
        self.assertIsNone(runner.close_scratch())
        self.assertIsNone(runner.session)

    def test_a_runner_closes_its_session_once(self):
        runner = sd.BoxRunner('/node', 'img')
        finished = []
        runner.session = types.SimpleNamespace(finish=lambda: finished.append(1))
        runner.close_scratch()
        runner.close_scratch()
        self.assertEqual((finished, runner.session), ([1], None))

    def test_a_teardown_that_was_not_confirmed_is_an_error_and_keeps_the_first_one(self):
        runner = sd.BoxRunner('/node', 'img')
        runner.session = types.SimpleNamespace(finish=lambda: False)
        with self.assertRaisesRegex(sd.DocsError, '^the session container teardown was not confirmed$'):
            runner.close_scratch()
        runner.session = types.SimpleNamespace(finish=lambda: False)
        with self.assertRaisesRegex(sd.DocsError, '^the sync box failed; the session container teardown was not confirmed$'):
            try:
                raise sd.DocsError('the sync box failed')
            finally:
                runner.close_scratch()

    def test_the_runner_refuses_a_run_without_a_session(self):
        with self.assertRaisesRegex(sd.DocsError, 'has no open session'):
            sd.BoxRunner('/node', 'img').run('sync', '/scratch')


class SyncOutput(unittest.TestCase):
    def test_files_that_are_not_documents_or_are_hidden_are_left_out(self):
        with Scratch() as s:
            top = s.path / 'svelte' / 'sub'
            top.mkdir(parents=True)
            (top / 'a.md').write_bytes(b'A')
            (top / 'notes.txt').write_bytes(b'text')
            (top / '.hidden.md').write_bytes(b'hidden')
            (s.path / 'svelte' / '.git').mkdir()
            (s.path / 'svelte' / '.git' / 'x.md').write_bytes(b'x')
            self.assertEqual(sd.read_output_tree(s.path), {'svelte/sub/a.md': b'A'})

    def test_a_name_that_is_not_a_safe_relative_path_is_refused(self):
        with Scratch() as s:
            (s.path / 'svelte').mkdir()
            (s.path / 'svelte' / 'a\\b.md').write_bytes(b'x')
            with self.assertRaisesRegex(sd.DocsError, r'unsafe name in the sync output'):
                sd.read_output_tree(s.path)

    def test_too_many_files_or_too_many_bytes_are_refused(self):
        with Scratch() as s:
            top = s.path / 'svelte'
            top.mkdir()
            for n in range(5001):
                (top / ('f%d.md' % n)).write_bytes(b'x')
            with self.assertRaisesRegex(sd.DocsError, 'the sync output is too large'):
                sd.read_output_tree(s.path)
        with Scratch() as s:
            top = s.path / 'svelte'
            top.mkdir()
            for n in range(17):
                with open(str(top / ('f%d.md' % n)), 'wb') as fh:
                    fh.truncate(4 * 1024 * 1024)
            with self.assertRaisesRegex(sd.DocsError, 'the sync output is too large'):
                sd.read_output_tree(s.path)
            os.unlink(str(top / 'f16.md'))
            self.assertEqual(len(sd.read_output_tree(s.path)), 16)


class LivePortCheck(unittest.TestCase):
    def setUp(self):
        self.opt2 = support.processed(support.mini_docs())
        sections, texts = sd.render_docs(self.opt2, sd.ALL_TOPICS)
        self.sections_bytes = sd.js_json(sections)
        self.texts = texts

    def net(self, sections_status=200, sections_body=None, llms_status=200, llms_body=None):
        net = FakeNet()
        net.add(sd.LIVE_DOCS + '/experimental/sections.json', self.sections_bytes if sections_body is None else sections_body, sections_status)
        for slug, text in self.texts.items():
            net.add('https://svelte.dev/' + slug + '/llms.txt', text.encode('utf-8') if llms_body is None else llms_body, llms_status)
        return net

    def test_live_endpoints_that_equal_the_rendering_are_recorded_as_equal(self):
        record = sd.live_port_check(self.net(), self.opt2)
        self.assertEqual((record['live_checked'], record['live_equal']), (True, True))
        self.assertEqual(record['inputs_sha256'], sd.files_digest(self.opt2))

    def test_a_sections_file_that_differs_is_recorded_as_not_equal(self):
        record = sd.live_port_check(self.net(sections_body=b'{"changed":true}'), self.opt2)
        self.assertEqual((record['live_checked'], record['live_equal']), (True, False))

    def test_a_page_that_differs_is_recorded_as_not_equal(self):
        record = sd.live_port_check(self.net(llms_body=b'another text'), self.opt2)
        self.assertEqual((record['live_checked'], record['live_equal']), (True, False))

    def test_a_live_site_that_does_not_answer_200_cannot_be_checked(self):
        with self.assertRaisesRegex(sd.CannotCheck, 'svelte.dev answered 503 for sections.json'):
            sd.live_port_check(self.net(sections_status=503), self.opt2)
        with self.assertRaisesRegex(sd.CannotCheck, r'svelte.dev answered 502 for docs/'):
            sd.live_port_check(self.net(llms_status=502), self.opt2)


class RefreshInputs(unittest.TestCase):
    def test_a_lock_that_is_not_well_formed_cannot_start_a_refresh(self):
        files, classes = support.snapshot_files()
        lock, _manifest, _report = support.make_lock(files, classes)
        self.assertEqual(sd.inputs_from_lock(lock)['pnpm']['version'], '11.5.3')
        lock['pnpm']['version'] = 'latest'
        with self.assertRaisesRegex(sd.DocsError, 'the lock is not usable as inputs: pnpm.version must be x.y.z'):
            sd.inputs_from_lock(lock)

    def test_an_sv_version_is_exact_and_without_one_the_generator_pin_of_the_repository_is_used(self):
        self.assertEqual(sd.sv_version_from('1.7.1'), '1.7.1')
        for bad in ('1.7', 'latest', '1.7.1 '):
            with self.assertRaisesRegex(sd.DocsError, '--sv-version must be an exact version'):
                sd.sv_version_from(bad)
        with Scratch() as s:
            generator = s.path / sd.GENERATOR_REL
            generator.parent.mkdir(parents=True)
            generator.write_text("%s = '2.3.4'\n" % sd.GENERATOR_SV_CONSTANT)
            self.assertEqual(sd.sv_version_from(None, repo_root=s.path), '2.3.4')
            self.assertEqual(sd.sv_version_from('1.7.1', repo_root=s.path), '1.7.1')

    def test_without_an_sv_version_and_without_a_readable_pin_the_refresh_asks_for_one(self):
        with Scratch() as s:
            with self.assertRaisesRegex(sd.DocsError, 'no generator pin is readable .*pass --sv-version'):
                sd.sv_version_from(None, repo_root=s.path)

    def test_an_app_lock_that_resolves_nothing_is_refused_as_versions(self):
        with self.assertRaisesRegex(sd.DocsError, 'the app lock has no packages object'):
            sd.resolved_versions(b'[]', '1.7.1')
        self.assertEqual(sd.resolved_versions(APP, '1.7.1'), {'svelte': '5.59.2', '@sveltejs/kit': '3.4.1', 'sv': '1.7.1', '@sveltejs/mcp': '0.1.31'})

    def test_a_clock_that_gives_no_day_stops_the_run_before_anything_is_fetched(self):
        with self.assertRaisesRegex(sd.DocsError, 'the system clock gave no usable date'):
            sd._check_run_date('2026-12-04', 'garbage', True)
        with self.assertRaisesRegex(sd.DocsError, 'is after the UTC date of this run'):
            sd._check_run_date('2026-12-06', '2026-12-05', False)
        with self.assertRaisesRegex(sd.DocsError, 'is not within 3 days before'):
            sd._check_run_date('2026-12-01', '2026-12-05', True)
        sd._check_run_date('2026-12-01', '2026-12-05', False)

    def test_the_utc_clock_gives_an_iso_day_close_to_now(self):
        CLOCK.stop()
        self.addCleanup(CLOCK.start)
        day = sd.utc_today()
        self.assertRegex(day, r'^[0-9]{4}-[0-9]{2}-[0-9]{2}$')
        now = datetime.datetime.now(datetime.timezone.utc).date()
        self.assertLessEqual(abs((datetime.date.fromisoformat(day) - now).days), 1)


class PipelineRefusals(unittest.TestCase):
    def test_a_svelte_dev_commit_without_a_lock_file_is_refused_before_any_package_runs(self):
        entries = [('100644', '1' * 40, 'package.json')]
        blobs = {'1' * 40: json.dumps({'name': 'svelte.dev', 'packageManager': 'pnpm@11.5.3'}).encode()}

        class Reader:
            def read(self, oid, limit=None):
                return blobs[oid]

        @contextlib.contextmanager
        def opener(bare):
            yield Reader()

        bound = (None, None, None, None, {'date': '2026-11-26T18:15:09Z'})
        source = ({sd.SVELTE_DEV_NAME: '/bare'}, {sd.SVELTE_DEV_NAME: 'a' * 40}, {sd.SVELTE_DEV_NAME: entries}, '11.5.3')
        net = FakeNet()
        with mock.patch.object(sd, 'blob_reader', opener):
            with self.assertRaisesRegex(sd.DocsError, 'the svelte.dev commit has no pnpm-lock.yaml'):
                sd._check_pnpm_lock(sd.Refresh(), bound, (None, ''), net, source, lambda text: None)
        self.assertEqual(net.calls, [])

    def test_links_and_submodules_of_the_checkouts_are_noted_and_nothing_else_is(self):
        for counts, notes in (((1, 2, 1), ['4 link entries written as plain files, 2 submodule entries skipped']),
                              ((1, 1, 0), ['2 link entries written as plain files, 0 submodule entries skipped']),
                              ((1, 0, 1), ['0 link entries written as plain files, 2 submodule entries skipped']),
                              ((1, 0, 0), [])):
            with Scratch() as s:
                result = sd.Refresh()
                sha_of = {'svelte': 'a' * 40, sd.SVELTE_DEV_NAME: 'b' * 40}
                source = ({k: '/bare/' + k for k in sha_of}, sha_of, {k: [] for k in sha_of})
                with mock.patch.object(sd, 'materialize', return_value=counts) as materialize:
                    sd._materialise_checkouts(result, s.path, source, lambda text: None)
                self.assertEqual(materialize.call_count, 2)
                self.assertEqual(result.notes, notes, counts)
                self.assertTrue((s.path / 'out').is_dir())
                self.assertTrue((s.path / 'src' / sd.SVELTE_DEV_NAME / 'apps' / sd.SVELTE_DEV_NAME / 'repos' / 'ai').is_dir())


def make_head_repo(s, files, name='pr'):
    return support.make_repo(s.path / 'heads', name, files)


class Head(unittest.TestCase):
    def test_a_head_that_git_does_not_resolve_to_a_commit_cannot_be_checked(self):
        class SilentGit:
            def __init__(self, repo):
                pass

            def run(self, *args, **kwargs):
                return types.SimpleNamespace(stdout=b'not a commit id\n', returncode=0)

        with mock.patch.object(sd.gate, 'Git', SilentGit):
            with self.assertRaisesRegex(sd.CannotCheck, 'the head does not name a commit'):
                sd.head_values('/repo', 'a' * 40)

    def test_a_licence_file_the_head_commits_too_large_to_read_counts_as_absent(self):
        with Scratch() as s:
            files = tree_files(extra={sd.DOCS_REL + '/LICENSES/svelte.txt': b'x' * (sd.MAX_PAGE_BYTES + 1)})
            repo, head = make_head_repo(s, files)
            values, resolved = sd.head_values(repo, head)
            self.assertEqual(resolved, head)
            self.assertIsNone(values['notices']['svelte'])
            self.assertEqual(values['notices']['kit'], support.MIT)
            self.assertEqual(sd.licence_reasons(values)[0], 'the head has no regular file LICENSES/svelte.txt')

    def test_a_manifest_the_report_cannot_be_derived_from_is_a_reason(self):
        values = {'notices': {key: support.MIT for key in sd.SOURCE_KEYS}, 'licenses': {key: support.LICENSE_HASH for key in sd.SOURCE_KEYS},
                  'manifest_bytes': b'not json', 'report_sha256': '0' * 64}
        reasons = sd.licence_reasons(values)
        self.assertEqual(len(reasons), 1, reasons)
        self.assertTrue(reasons[0].startswith('manifest.json at the head: '), reasons)

    def test_a_head_without_an_app_lock_cannot_be_rederived(self):
        with Scratch() as s:
            repo, head = make_head_repo(s, tree_files(drop=(sd.APP_LOCK_REL,)))
            with self.assertRaisesRegex(sd.DocsError, 'the head has no app lock'):
                sd.rederive(repo, head, str(s.path / 'verdict.json'), net=None, runner=None, scratch_root=str(s.path / 'sc'),
                            sv_version='1.7.1')
            self.assertFalse((s.path / 'verdict.json').exists())


class DirectoryTrees(unittest.TestCase):
    def test_a_directory_with_a_link_in_it_becomes_a_tree_that_the_gate_refuses(self):
        with Scratch() as s:
            (s.path / 'pages').mkdir()
            (s.path / 'pages' / 'a.txt').write_bytes(b'A')
            os.symlink('/etc/hostname', str(s.path / 'pages' / 'l.txt'))
            tree = sd.tree_from_directory(s.path)
            self.assertEqual([(e.path, e.mode) for e in tree.entries()],
                             [(sd.DOCS_REL + '/pages/a.txt', '100644'), (sd.DOCS_REL + '/pages/l.txt', '120000')])

    def test_a_directory_with_far_too_many_files_is_refused(self):
        with Scratch() as s:
            for n in range(52):
                (s.path / ('f%d' % n)).write_bytes(b'x')
            with mock.patch.object(sd, 'MAX_FILES', 0):
                with self.assertRaisesRegex(sd.DocsError, 'too many files in'):
                    sd.tree_from_directory(s.path)
            self.assertEqual(len(sd.tree_from_directory(s.path).entries()), 52)


class ResolveCommand(unittest.TestCase):
    def argv(self, s, **over):
        values = {'--app-lock': str(s.path / 'app.json'), '--sv-version': '1.7.1', '--svelte-dev-commit': support.DEV,
                  '--pnpm-version': '11.5.3', '--review-date': '2026-12-04'}
        values.update(over)
        return ['resolve'] + [x for pair in values.items() for x in pair]

    def test_a_pnpm_version_that_is_not_x_y_z_is_refused(self):
        with Scratch() as s:
            (s.path / 'app.json').write_bytes(APP)
            code, out, err = run_main(self.argv(s, **{'--pnpm-version': 'latest'}), net=support.world())
        self.assertEqual((code, out), (1, ''))
        self.assertIn('--pnpm-version must be x.y.z', err)

    def test_a_registry_without_a_sha512_for_the_version_is_refused(self):
        for packument in ({'versions': {'11.5.3': {'dist': {'integrity': 'sha1-abc'}}}}, {'versions': {'11.5.3': {'dist': {}}}},
                          {'versions': {'11.5.3': {'dist': 'text'}}}, {'versions': {}}, ['not an object']):
            net = support.world()
            net.add(sd.registry_url('pnpm'), packument)
            with Scratch() as s:
                (s.path / 'app.json').write_bytes(APP)
                code, out, err = run_main(self.argv(s), net=net)
            self.assertEqual((code, out), (1, ''), packument)
            self.assertIn('the registry has no sha512 integrity for pnpm@11.5.3', err)

    def test_the_review_date_defaults_to_the_utc_day(self):
        net = support.world()
        net.add(sd.registry_url('pnpm'), {'versions': {'11.5.3': {'dist': {'integrity': 'sha512-' + base64.b64encode(bytes(64)).decode()}}}})
        with Scratch() as s:
            (s.path / 'app.json').write_bytes(APP)
            argv = self.argv(s)
            del argv[argv.index('--review-date'):argv.index('--review-date') + 2]
            code, out, err = run_main(argv, net=net)
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)['review_date'], TODAY)


class RefreshCommand(unittest.TestCase):
    def refresh(self, s, up, extra=(), lock=None):
        (s.path / 'app.json').write_bytes(APP)
        source = ['--lock', lock] if lock else ['--inputs', self.inputs(s, up)]
        argv = ['refresh'] + source + ['--app-lock', str(s.path / 'app.json'), '--out', str(s.path / ('out%d' % len(list(s.path.glob('out*'))))),
                                      '--sv-version', '1.7.1', '--no-live-check', '--scratch', str(s.path / 'scratch'),
                                      '--remote-base', up.remote_base] + list(extra)
        return run_main(argv, net=up.net(), runner=FakeRunner())

    def inputs(self, s, up):
        path = s.path / 'inputs.json'
        path.write_text(json.dumps(up.inputs()))
        return str(path)

    def test_a_kept_scratch_is_a_notice_and_the_relock_check_refuses_a_lock_that_differs(self):
        with Scratch() as s:
            up = Upstream(s.path)
            code, out, err = self.refresh(s, up, extra=['--keep-scratch'])
            self.assertEqual(code, 0, err)
            lines = out.splitlines()
            kept = [line for line in lines if line.startswith(sd.NOTICE_PREFIX + 'scratch kept at ')]
            self.assertEqual(len(kept), 1, out)
            self.assertTrue(pathlib.Path(kept[0].rsplit(' ', 1)[1]).is_dir())
            written = s.path / 'out0' / 'svelte-docs' / 'svelte-docs.lock'
            lock = json.loads(written.read_bytes())
            self.assertEqual(code, 0)
            same = self.refresh(s, up, extra=['--require-identical'], lock=str(written))
            self.assertEqual(same[0], 0, same[2])
            lock['osv']['packages'] += 1                       # not an input of the refresh: only the lock's own record differs
            different = s.path / 'different.lock'
            different.write_bytes(sd.pretty_bytes(lock))
            code, out, err = self.refresh(s, up, extra=['--require-identical'], lock=str(different))
            self.assertEqual(code, 1, out)
            self.assertIn('relock-check: the refreshed lock differs from the input lock', err)
            self.assertFalse((s.path / 'out2' / 'svelte-docs').exists() and (s.path / 'out2' / 'svelte-docs' / 'svelte-docs.lock').exists())

    def test_require_identical_needs_a_lock_and_exactly_one_source_of_inputs(self):
        with Scratch() as s:
            up = Upstream(s.path)
            code, out, err = self.refresh(s, up, extra=['--require-identical'])
            self.assertEqual(code, 1)
            self.assertIn('--require-identical is the relock-check of an existing lock: it needs --lock', err)


class RederiveCommand(unittest.TestCase):
    def test_a_head_that_is_not_a_full_sha_is_refused_before_anything_runs(self):
        with Scratch() as s:
            code, out, err = run_main(['rederive', '--repo', str(s.path), '--head', 'main', '--verdict-out', str(s.path / 'v.json'),
                                       '--scratch', str(s.path / 'sc')], net=FakeNet(), runner=FakeRunner())
        self.assertEqual((code, out), (1, ''))
        self.assertIn('--head must be a 40-hex commit SHA', err)

    def test_a_kept_scratch_of_the_second_run_is_a_notice(self):
        with Scratch() as s:
            up = Upstream(s.path)
            honest = sd.run_refresh(up.inputs(), APP, '1.7.1', net=up.net(), runner=FakeRunner(), scratch_root=str(s.path / 'sc'),
                                    remote_base=up.remote_base, live_check=False)
            repo, head = support.make_repo(s.path / 'heads', 'pr', support.tree_files_from(honest, APP))
            argv = ['rederive', '--repo', str(repo), '--head', head, '--verdict-out', str(s.path / 'v.json'), '--sv-version', '1.7.1',
                    '--no-live-check', '--keep-scratch', '--scratch', str(s.path / 'sc2'), '--remote-base', up.remote_base]
            code, out, err = run_main(argv, net=up.net(), runner=FakeRunner())
            self.assertEqual(code, 0, err)
            self.assertEqual(len([line for line in out.splitlines() if line.startswith(sd.NOTICE_PREFIX + 'scratch kept at ')]), 1, out)
            self.assertTrue(out.rstrip().splitlines()[-1].startswith('verdict_sha256='))


class CheckCommand(unittest.TestCase):
    def test_one_of_a_repository_or_a_directory_is_needed_and_a_directory_needs_its_app_lock(self):
        for argv, message in ((['check'], 'give --repo (with --rev) or --dir'), (['check', '--dir', '/x', '--repo', '/y'], 'give --repo (with --rev) or --dir'),
                              (['check', '--dir', '/x'], '--dir needs --app-lock')):
            code, out, err = run_main(argv)
            self.assertEqual((code, out), (1, ''), argv)
            self.assertIn(message, err)

    def test_the_committed_tree_of_a_repository_is_judged_and_a_failure_is_printed_and_exits_one(self):
        with Scratch() as s:
            repo, head = make_head_repo(s, tree_files())
            code, out, err = run_main(['check', '--repo', str(repo), '--rev', head, '--today', TODAY])
            self.assertEqual(code, 0, err)
            self.assertEqual([line.split(' ', 2)[:2] for line in out.splitlines()], [['NOTICE', 'sv:']])
            code, out, err = run_main(['check', '--repo', str(repo), '--rev', head, '--today', '2027-01-01'])
            self.assertEqual(code, 1, err)
            self.assertIn('FAIL SD-GATE-CHECK', out)
            code, out, err = run_main(['check', '--repo', str(repo), '--rev', head, '--no-window'])
            self.assertEqual(code, 0, err)
            self.assertNotIn('FAIL', out)

    def test_the_reviewed_pages_of_a_directory_are_listed_after_the_notices(self):
        files, classes = support.snapshot_files()
        classes['pages/docs/svelte/$state.txt'] = 'reviewed'
        with Scratch() as s:
            tree = tree_files(files=files, classes=classes)
            for path, data in tree.items():
                if path.startswith(sd.DOCS_REL + '/'):
                    target = s.path / 'docs' / path[len(sd.DOCS_REL) + 1:]
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(data)
            (s.path / 'app.json').write_bytes(APP)
            code, out, err = run_main(['check', '--dir', str(s.path / 'docs'), '--app-lock', str(s.path / 'app.json'), '--today', TODAY])
        self.assertEqual(code, 0, out + err)
        lines = out.splitlines()
        self.assertTrue(any(line.startswith(sd.NOTICE_PREFIX + "1 page(s) of class reviewed") for line in lines), out)
        self.assertEqual(lines[-4:], ['reviewed pages (1):', '```', "'pages/docs/svelte/$state.txt'", '```'])


class RefreshReport(unittest.TestCase):
    def report(self, s, data):
        path = s.path / 'report.json'
        path.write_bytes(data)
        return str(path)

    def test_a_report_that_is_not_in_the_canonical_form_or_not_a_report_is_refused(self):
        canonical = sd.canonical_bytes({'files': [{'class': 'reviewed', 'path': 'pages/a.txt', 'sha256': '0' * 64}], 'schema': 1})
        with Scratch() as s:
            code, out, err = run_main(['check', '--refresh-report', self.report(s, canonical)])
            self.assertEqual(code, 0, err)
            self.assertEqual(out.splitlines()[:1], ['reviewed pages (1):'])
            for data in (canonical.replace(b'"class"', b' "class"'), b'[]\n', b'{"schema":1}\n', b'{"files":"x"}\n'):
                code, out, err = run_main(['check', '--refresh-report', self.report(s, data)])
                self.assertEqual((code, out), (1, ''), data)
                self.assertIn('the report is not in the canonical form', err)

    def test_a_report_is_matched_with_the_lock_s_hash_only_when_a_lock_is_given(self):
        canonical = sd.canonical_bytes({'files': [], 'schema': 1})
        with Scratch() as s:
            report = self.report(s, canonical)
            lock = s.path / 'lock.json'
            lock.write_bytes(sd.canonical_bytes({'report_sha256': sd.sha256_hex(canonical)}))
            self.assertEqual(run_main(['check', '--refresh-report', report, '--lock', str(lock)])[0], 0)
            lock.write_bytes(sd.canonical_bytes({'report_sha256': '0' * 64}))
            code, out, err = run_main(['check', '--refresh-report', report, '--lock', str(lock)])
            self.assertEqual(code, 1)
            self.assertIn("the report's sha256 is not the lock's report_sha256", err)


class CompareCommand(unittest.TestCase):
    def test_a_check_that_could_not_run_still_ends_with_the_answer_no(self):
        with mock.patch.object(sd, 'compare', side_effect=sd.CannotCheck('the object store is gone')):
            code, out, err = run_main(['compare', '--repo', '/nowhere', '--head', 'a' * 40, '--verdict', '/nowhere'])
        self.assertEqual((code, out), (2, sd.EQUAL_NO + '\n'))
        self.assertIn('could not check: the object store is gone', err)

    def test_a_check_that_could_not_read_a_file_ends_with_the_answer_no(self):
        with mock.patch.object(sd, 'compare', side_effect=OSError(5, 'input/output error')):
            code, out, err = run_main(['compare', '--repo', '/nowhere', '--head', 'a' * 40, '--verdict', '/nowhere'])
        self.assertEqual((code, out), (2, sd.EQUAL_NO + '\n'))
        self.assertIn('could not check', err)


if __name__ == '__main__':
    unittest.main()
