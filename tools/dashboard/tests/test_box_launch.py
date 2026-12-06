"""box.py launch paths with a fake Podman: the closed CLI grammar, the pre-Podman refusals, sessions, signals."""

import contextlib
import io
import json
import os
import pathlib
import signal
import stat
import sys
import threading
import time
import unittest
from unittest import mock

from tools.dashboard import box
from tools.dashboard.tests import box_support as support
from tools.dashboard.tests.box_support import BoundedTestCase
from tools.dashboard.tests.box_support import IMAGE, Scratch
from tools.dashboard.tests.test_box import refused

ROOT = pathlib.Path(__file__).resolve().parents[3]
BOX_PY = ROOT / 'tools' / 'dashboard' / 'box.py'


class CliGrammar(BoundedTestCase):
    def bad(self, *argv):
        refused(self, box.parse_cli, list(argv), code=2)

    def test_the_three_subcommands_parse(self):
        self.assertEqual(box.parse_cli(['list-sections']), box.CliCall('list-sections'))
        self.assertEqual(box.parse_cli(['get-documentation', 'svelte/$state,kit/load']).sections, 'svelte/$state,kit/load')
        call = box.parse_cli(['svelte-autofixer', '--file', 'src/A.svelte', '--async', '--svelte-version', '5.59.2'])
        self.assertEqual((call.file, call.async_flag, call.svelte_version), ('src/A.svelte', True, '5.59.2'))
        self.assertTrue(box.parse_cli(['svelte-autofixer', '--code-stdin']).code_stdin)

    def test_unknown_empty_and_default_subcommands_are_refused(self):
        for sub in ('nosuch', '__mcp', '', 'mcp', 'LIST-SECTIONS', 'list-sections ', '--help', '-v', '-h', '--version'):
            self.bad(sub)
        self.bad()

    def test_list_sections_takes_no_argument(self):
        self.bad('list-sections', 'x')
        self.bad('list-sections', '--')

    def test_get_documentation_forms(self):
        self.assertEqual(box.parse_cli(['get-documentation', 'a b,c.d/e-f@g_h$i']).subcommand, 'get-documentation')
        for item in ('-v', '-h', '--', '.hidden', '..', ' x', '', 'a,,b', 'a,', ',a', 'a\nb', 'a;b', 'a|b', 'a`b`',
                     'a$(b)', "a'b", 'a"b', 'a\\b', 'a\0b'):
            self.bad('get-documentation', item)
        self.bad('get-documentation')
        self.bad('get-documentation', 'a', 'b')
        self.bad('get-documentation', '--', 'a')
        self.bad('get-documentation', ','.join(['x'] * 51))
        box.parse_cli(['get-documentation', ','.join(['x'] * 50)])
        self.bad('get-documentation', 'x' * 4097)
        box.parse_cli(['get-documentation', 'x' * 4096])

    def test_autofixer_needs_exactly_one_input_option(self):
        self.bad('svelte-autofixer')
        self.bad('svelte-autofixer', '--async')
        self.bad('svelte-autofixer', '--file', 'a.svelte', '--code-stdin')
        self.bad('svelte-autofixer', '--file')
        self.bad('svelte-autofixer', '--file', '')
        self.bad('svelte-autofixer', 'a.svelte')
        self.bad('svelte-autofixer', '--', 'a.svelte')

    def test_repeated_and_unknown_options_are_refused(self):
        self.bad('svelte-autofixer', '--code-stdin', '--code-stdin')
        self.bad('svelte-autofixer', '--code-stdin', '--async', '--async')
        self.bad('svelte-autofixer', '--file', 'a.svelte', '--file', 'b.svelte')
        self.bad('svelte-autofixer', '--code-stdin', '--svelte-version', '5', '--svelte-version', '4')
        for flag in ('--help', '-h', '-v', '--version', '--node-options', '--file=a.svelte', '--svelte-version=5',
                     '--code', '--stdin', '-a', '--ASYNC', '--async=true', '--no-async'):
            self.bad('svelte-autofixer', '--code-stdin', flag)

    def test_svelte_version_pattern(self):
        for ok in ('4', '5', '5.59', '5.59.2', '4.2.19', '5.0.0'):
            box.parse_cli(['svelte-autofixer', '--code-stdin', '--svelte-version', ok])
        for bad in ('3', '6', '5.', '5.59.2.1', '5.x', 'latest', '-1', '5 ', ' 5', '5\n', '05', '5.12345', ''):
            self.bad('svelte-autofixer', '--code-stdin', '--svelte-version', bad)

    def test_node_args_put_the_positional_after_double_dash(self):
        self.assertEqual(box.cli_node_args(box.parse_cli(['list-sections'])), ['list-sections'])
        self.assertEqual(box.cli_node_args(box.parse_cli(['get-documentation', 'a,b'])), ['get-documentation', '--', 'a,b'])
        call = box.parse_cli(['svelte-autofixer', '--code-stdin', '--async', '--svelte-version', '5.59.2'])
        self.assertEqual(box.cli_node_args(call), ['svelte-autofixer', '--async', '--svelte-version', '5.59.2'])

    def test_the_real_script_refuses_before_anything_else(self):
        for argv in (['mcp-cli', 'nosuch'], ['mcp-cli', '__mcp'], ['mcp-cli', ''], ['mcp-cli'], ['mcp', 'extra'], [],
                     ['frobnicate'], ['image', 'build'], ['image', 'push', 'userspace']):
            done = box.run_program(['/usr/bin/python3', '-I', '-B', str(BOX_PY), *argv], cwd='/', stdin=box.DEVNULL,
                                  env={'PATH': '/usr/bin:/bin'}, capture_output=True, text=True, timeout=30)
            self.assertEqual(done.returncode, 2, (argv, done.stderr))
            self.assertEqual(done.stdout, '')


class AppFiles(BoundedTestCase):
    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.make_repo()
        self.src = self.s.app / 'src'
        self.src.mkdir()
        (self.src / 'A.svelte').write_text('<h1>a</h1>\n')

    def read(self, rel):
        return box.read_app_file(self.s.app, rel)

    def test_regular_files_with_the_three_extensions(self):
        self.assertEqual(self.read('src/A.svelte'), (b'<h1>a</h1>\n', '.svelte'))
        (self.src / 'x.svelte.js').write_text('export const a = $state(1);\n')
        (self.src / 'x.svelte.ts').write_text('export const a = $state<number>(1);\n')
        self.assertEqual(self.read('src/x.svelte.js')[1], '.svelte.js')
        self.assertEqual(self.read('src/x.svelte.ts')[1], '.svelte.ts')

    def test_wrong_extensions_and_odd_paths_are_refused(self):
        (self.src / 'a.txt').write_text('x')
        (self.src / '.svelte').write_text('x')
        for rel in ('src/a.txt', 'src/.svelte', 'src/A.SVELTE', 'src/A.svelte.map', 'src/A.js'):
            refused(self, self.read, rel, code=2)
        for rel in ('/etc/passwd.svelte', '../x.svelte', 'src/../A.svelte', 'src//A.svelte', './src/A.svelte', 'src/./A.svelte',
                    'src/', '', 'src/A.svelte\0'):
            refused(self, self.read, rel, code=2)

    def test_a_symlinked_file_or_component_is_refused(self):
        (self.src / 'link.svelte').symlink_to('A.svelte')
        refused(self, self.read, 'src/link.svelte')
        (self.s.app / 'srclink').symlink_to('src')
        refused(self, self.read, 'srclink/A.svelte')
        outside = self.s.root / 'outside.svelte'
        outside.write_text('secret')
        (self.src / 'out.svelte').symlink_to(outside)
        refused(self, self.read, 'src/out.svelte')

    def test_non_regular_files_are_refused(self):
        os.mkfifo(self.src / 'fifo.svelte')
        refused(self, self.read, 'src/fifo.svelte')
        (self.src / 'dir.svelte').mkdir()
        refused(self, self.read, 'src/dir.svelte')
        refused(self, self.read, 'src/missing.svelte')

    def test_size_is_capped_at_256_kib(self):
        (self.src / 'big.svelte').write_bytes(b'x' * box.CLI_INPUT_CAP)
        self.assertEqual(len(self.read('src/big.svelte')[0]), box.CLI_INPUT_CAP)
        (self.src / 'huge.svelte').write_bytes(b'x' * (box.CLI_INPUT_CAP + 1))
        refused(self, self.read, 'src/huge.svelte')

    def test_the_input_must_be_utf8(self):
        refused(self, box.decode_input, b'\xff\xfe')
        refused(self, box.decode_input, b'a\0b')
        box.decode_input('é<h1>\n'.encode())


def start_mcp_cli(s, argv, *, stdin=b'', **conf):
    s.set_conf(conf)
    out, err = io.BytesIO(), io.BytesIO()
    status = box.cmd_mcp_cli(argv, stdin=io.BytesIO(stdin), stdout=out, stderr=err)
    return status, out.getvalue(), err.getvalue()


class McpCli(BoundedTestCase):
    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.ready()

    def one_run(self):
        runs = self.s.runs()
        self.assertEqual(len(runs), 1)
        return runs[0]

    def test_list_sections_argv_equals_the_servers_flags(self):
        status, out, _ = start_mcp_cli(self.s, ['list-sections'], stdout='sections text\n')
        self.assertEqual((status, out), (0, b'sections text\n'))
        args = self.one_run()['args']
        self.assertEqual(args[0], 'create')
        for flag in ('--network=none', '--pull=never', '--cap-drop=all', '--read-only', '--http-proxy=false', '--no-hosts'):
            self.assertIn(flag, args)
        for banned in ('-i', '--interactive', '-t', '--tty'):
            self.assertNotIn(banned, args)
        self.assertEqual(args[args.index('--timeout') + 1], '60')
        self.assertEqual(args[args.index('-w') + 1], '/app')
        self.assertEqual(args[args.index(IMAGE) + 1:], ['/opt/node/bin/node', '--import=/opt/svelte-docs/preload.mjs',
                                                         '/app/node_modules/@sveltejs/mcp/dist/index.mjs', 'list-sections'])
        by_dst = self.one_run()['mounts']
        self.assertEqual(by_dst['/app']['opts'], 'O')
        self.assertEqual(by_dst['/opt/node']['opts'], 'ro,z')
        self.assertEqual(by_dst['/opt/svelte-docs']['opts'], 'ro,Z')
        self.assertNotIn('/opt/mcp-cli-input', by_dst)
        self.assertFalse([a for a in args if 'NODE_OPTIONS' in a])

    def test_get_documentation_passes_the_list_after_double_dash(self):
        status, out, _ = start_mcp_cli(self.s, ['get-documentation', 'svelte/$state,kit/load'], stdout='docs\n')
        self.assertEqual(status, 0)
        args = self.one_run()['args']
        self.assertEqual(args[-3:], ['get-documentation', '--', 'svelte/$state,kit/load'])

    def test_code_stdin_is_copied_into_a_read_only_mount(self):
        code = b'<script>let a = $state(0);</script>\n'
        status, out, _ = start_mcp_cli(self.s, ['svelte-autofixer', '--code-stdin', '--async'], stdin=code, stdout='ok\n')
        self.assertEqual(status, 0)
        args = self.one_run()['args']
        mount = self.one_run()['mounts']['/opt/mcp-cli-input']
        self.assertEqual(mount['opts'], 'ro,Z')
        self.assertEqual(list(mount['files']), ['Component.svelte'])
        self.assertEqual(bytes.fromhex(mount['files']['Component.svelte']), code)
        self.assertEqual(mount['modes']['Component.svelte'], '0o644')
        self.assertEqual(mount['dirmode'], '0o700')
        tail = args[args.index('svelte-autofixer'):]
        self.assertEqual(tail, ['svelte-autofixer', '--async', '--', '/opt/mcp-cli-input/Component.svelte'])

    def test_no_caller_path_or_code_reaches_the_box(self):
        (self.s.app / 'src').mkdir()
        (self.s.app / 'src' / 'Distinct-Name.svelte').write_text('<p>marker-4711</p>\n')
        start_mcp_cli(self.s, ['svelte-autofixer', '--file', 'src/Distinct-Name.svelte', '--svelte-version', '5.59.2'])
        row = self.one_run()
        text = json.dumps(row['args'])
        self.assertNotIn('Distinct-Name', text)
        self.assertNotIn('marker-4711', text)
        self.assertEqual(bytes.fromhex(row['mounts']['/opt/mcp-cli-input']['files']['Component.svelte']), b'<p>marker-4711</p>\n')
        self.assertEqual(row['args'][row['args'].index('svelte-autofixer'):],
                         ['svelte-autofixer', '--svelte-version', '5.59.2', '--', '/opt/mcp-cli-input/Component.svelte'])

    def test_a_200_kib_component_passes_through_the_mount(self):
        code = b'<p>' + b'x' * (200 * 1024) + b'</p>'
        status, _, _ = start_mcp_cli(self.s, ['svelte-autofixer', '--code-stdin'], stdin=code)
        self.assertEqual(status, 0)
        self.assertEqual(len(bytes.fromhex(self.one_run()['mounts']['/opt/mcp-cli-input']['files']['Component.svelte'])),
                         len(code))

    def test_oversize_stdin_and_bad_utf8_are_refused_before_podman(self):
        for data in (b'x' * (box.CLI_INPUT_CAP + 1), b'\xff\xfe\xfd'):
            self.s.set_conf({})
            refused(self, box.cmd_mcp_cli, ['svelte-autofixer', '--code-stdin'], stdin=io.BytesIO(data),
                    stdout=io.BytesIO(), stderr=io.BytesIO())
        self.assertEqual(self.s.calls(), [])

    def test_the_extension_follows_the_file(self):
        (self.s.app / 'src').mkdir()
        (self.s.app / 'src' / 'm.svelte.ts').write_text('export {};\n')
        start_mcp_cli(self.s, ['svelte-autofixer', '--file', 'src/m.svelte.ts'])
        self.assertEqual(list(self.one_run()['mounts']['/opt/mcp-cli-input']['files']), ['Component.svelte.ts'])
        self.assertEqual(self.one_run()['args'][-1], '/opt/mcp-cli-input/Component.svelte.ts')

    def test_the_session_is_reaped_after_every_call(self):
        start_mcp_cli(self.s, ['list-sections'])
        self.assertEqual(os.listdir(self.s.base / 'sessions'), [])
        self.assertEqual(os.listdir(self.s.base / 'run'), [])
        self.assertEqual(self.s.containers(), {})
        labels = [w for row in self.s.calls() for w in row['args'] if w.startswith('label=')]
        self.assertTrue(labels)

    def test_the_input_directory_is_removed_with_the_session(self):
        start_mcp_cli(self.s, ['svelte-autofixer', '--code-stdin'], stdin=b'<p></p>')
        self.assertEqual(os.listdir(self.s.base / 'run'), [])

    def test_stdout_is_cut_at_4_mib_with_a_nonzero_status(self):
        status, out, _ = start_mcp_cli(self.s, ['list-sections'], stdout_repeat={'text': 'x' * 1024, 'times': 4096 + 100})
        self.assertEqual(len(out), box.CLI_STDOUT_CAP)
        self.assertNotEqual(status, 0)

    def test_a_reply_of_1_3_mb_fits(self):
        status, out, _ = start_mcp_cli(self.s, ['get-documentation', 'x'], stdout_repeat={'text': 'y' * 1024, 'times': 1274})
        self.assertEqual((status, len(out)), (0, 1274 * 1024))

    def test_stderr_is_cut_at_64_kib_with_a_nonzero_status(self):
        status, _, err = start_mcp_cli(self.s, ['list-sections'], stderr_repeat={'text': 'e' * 1024, 'times': 200})
        self.assertEqual(len(err), box.CLI_STDERR_CAP)
        self.assertNotEqual(status, 0)

    def test_control_characters_other_than_lf_and_tab_are_removed(self):
        raw = b'a\x1b[31mred\x07\x7f\rb\x00\t\xc2\x85c\n' + '\u202ex é \U0001f600'.encode('utf-8')
        status, out, _ = start_mcp_cli(self.s, ['list-sections'], stdout_bytes=raw.hex())
        self.assertEqual(out.decode('utf-8'), 'a[31mredb\tc\n\u202ex é \U0001f600')

    def test_a_wall_clock_overrun_ends_the_container(self):
        with mock.patch.object(box, 'CLI_DEADLINE', 1.0):
            started = time.monotonic()
            status, _, _ = start_mcp_cli(self.s, ['list-sections'], sleep=30)
        self.assertEqual(status, 124)
        self.assertLess(time.monotonic() - started, 15)
        self.assertEqual(self.s.containers(), {})
        self.assertTrue([r for r in self.s.calls() if r['args'][:1] == ['rm']])

    def test_the_childs_exit_status_passes_through(self):
        status, _, _ = start_mcp_cli(self.s, ['list-sections'], status=3)
        self.assertEqual(status, 3)

    def test_the_grammar_is_checked_before_the_working_directory(self):
        os.chdir('/')
        refused(self, box.cmd_mcp_cli, ['nosuch'], code=2)
        refused(self, box.cmd_mcp_cli, ['svelte-autofixer', '--code-stdin', '--code-stdin'], code=2)
        self.assertEqual(self.s.calls(), [])


class PreflightRefusals(BoundedTestCase):
    """Every check of step 2a stops both commands before Podman starts anything."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)

    def both(self, expect_text=None):
        for run in (lambda: box.cmd_mcp_cli(['list-sections'], stdout=io.BytesIO(), stderr=io.BytesIO()),
                    lambda: box.cmd_mcp([], client_in=io.BytesIO(), client_out=io.BytesIO())):
            message = refused(self, run)
            if expect_text:
                self.assertIn(expect_text, message)
            self.assertEqual(self.s.runs(), [], message)
            self.assertEqual(os.listdir(self.s.base / 'sessions'), [])
            self.assertEqual(os.listdir(self.s.base / 'run'), [])

    def test_the_baseline_starts(self):
        self.s.ready()
        status, _, _ = start_mcp_cli(self.s, ['list-sections'])
        self.assertEqual(status, 0)

    def test_a_tampered_node_tree(self):
        self.s.ready()
        self.s.node_error = 'Node tree differs from its manifest'
        self.both('Node tree')
        self.assertEqual(self.s.calls(), [])

    def test_an_absent_persistent_directory(self):
        self.s.ready()
        self.s.toolchain.persistent_dir = mock.Mock(side_effect=self.s.toolchain.CheckError('absent; run provision'))
        self.both('absent')

    def test_images_json_missing_or_mismatched(self):
        self.s.ready()
        self.s.image_error = 'images.json missing; run box.py image build userspace'
        self.both('image build')
        self.assertEqual(self.s.calls(), [])

    def test_a_changed_image_tree_hash(self):
        self.s.ready()
        self.s.verify_error = 'tree hash differs'
        self.both('tree hash')

    def test_the_image_must_be_used_by_the_recorded_id(self):
        self.s.ready()
        self.s.images.local_record = lambda kind, **kw: {'id': 'latest'}
        self.both('image ID')
        self.s.images.local_record = lambda kind, **kw: {'id': 'localhost/oc:1'}
        self.both('image ID')

    def test_the_preload_byte_flip(self):
        self.s.ready(preload=support.PRELOAD_TEXT + b'x')
        self.both('preload')

    def test_a_missing_preload(self):
        self.s.ready()
        self.s.git('rm', '-q', 'tools/dashboard/svelte-docs-preload.mjs')
        self.s.git('commit', '-q', '-m', 'rm')
        self.both('preload')

    def test_a_snapshot_the_check_rejects(self):
        self.s.ready(snapshot={'svelte-docs.lock': b'{}', 'manifest.json': b'{}', 'sections.json': b'{}',
                               'pages/docs/svelte/a.txt': b'x'})
        self.s.docs_problems = ['page differs']
        self.both('snapshot')

    def test_an_installed_version_differing_from_the_lock(self):
        self.s.ready()
        self.s.make_install(version='0.1.31', lock_version='0.1.30')
        self.both('version')

    def test_the_install_tree_manifest_mismatch(self):
        self.s.ready()
        (self.s.app / 'node_modules' / 'extra.js').write_text('x')
        self.both('install tree')

    def test_svelte_mcp_not_resolving_to_the_installed_server(self):
        self.s.ready()
        link = self.s.app / 'node_modules' / '.bin' / 'svelte-mcp'
        link.unlink()
        (self.s.app / 'node_modules' / 'evil.mjs').write_text('x')
        link.symlink_to('../evil.mjs')
        self.both('svelte-mcp')

    def test_a_persistent_directory_inside_the_repository_or_the_sandbox(self):
        self.s.ready()
        inside = self.s.app / 'node_modules' / 'x'
        inside.mkdir()
        self.s.toolchain.persistent_dir = lambda: inside
        self.both('inside the repository')
        sandbox = self.s.home / 'opencode-sandbox' / 'state'
        sandbox.mkdir(parents=True)
        self.s.toolchain.persistent_dir = lambda: sandbox
        self.both('sandbox')

    def test_the_wrong_working_directory(self):
        self.s.ready()
        os.chdir(self.s.repo)
        self.both('working directory')

    def test_the_sandbox_directory(self):
        self.s.ready()
        sandbox = self.s.home / 'opencode-sandbox'
        sandbox.mkdir()
        with mock.patch.object(box, 'REPO_ROOT', sandbox / 'repo'):
            (sandbox / 'repo' / 'apps' / 'dashboard').mkdir(parents=True)
            os.chdir(sandbox / 'repo' / 'apps' / 'dashboard')
            self.both('sandbox')
        self.assertEqual(self.s.calls(), [])


def mcp_run(s, client_in, *, conf=None, extra=None):
    s.set_conf(conf or {})
    out = io.BytesIO()
    status = box.cmd_mcp([], client_in=client_in, client_out=out)
    return status, out.getvalue()


class McpSession(BoundedTestCase):
    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.ready()

    def assert_clean(self):
        self.assertEqual(os.listdir(self.s.base / 'sessions'), [])
        self.assertEqual(os.listdir(self.s.base / 'run'), [])
        self.assertEqual(self.s.containers(), {})

    def test_requests_flow_and_stdin_eof_ends_the_session(self):
        lines = b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n{"jsonrpc":"2.0","id":2,"method":"ping"}\n'
        status, out = mcp_run(self.s, io.BytesIO(lines))
        self.assertEqual((status, out), (0, lines))
        run = self.s.runs()[0]['args']
        self.assertIn('-i', run)
        self.assertIn('--network=none', run)
        self.assertEqual(run[run.index(IMAGE) + 1:], ['/opt/node/bin/node', '--import=/opt/svelte-docs/preload.mjs',
                                                       '/app/node_modules/@sveltejs/mcp/dist/index.mjs'])
        self.assert_clean()
        self.assertTrue([c for c in self.s.calls() if c['args'][:1] == ['rm']])

    def test_stdin_eof_ends_a_server_that_does_not_exit(self):
        started = time.monotonic()
        status, out = mcp_run(self.s, io.BytesIO(b'{"id":1}\n'), conf={'ignore_eof': True})
        self.assertEqual(status, 0)
        self.assertLess(time.monotonic() - started, 20)
        self.assert_clean()

    def test_the_container_carries_the_session_label_and_the_run_dir_the_same_id(self):
        mcp_run(self.s, io.BytesIO(b''))
        args = self.s.runs()[0]['args']
        label = args[args.index('--label') + 1]
        session_id = label.split('=')[1]
        run_mount = [a for a in args if a.endswith(':/opt/svelte-docs:ro,Z')][0]
        self.assertTrue(run_mount.startswith(str(self.s.base / 'run' / session_id)))

    def test_sigterm_forwarded_and_cleanup_done(self):
        read_end, write_end = os.pipe()
        client_in = os.fdopen(read_end, 'rb')
        timer = threading.Timer(1.5, os.kill, (os.getpid(), signal.SIGTERM))
        timer.start()
        try:
            status, _ = mcp_run(self.s, client_in, conf={'hang': True})
        finally:
            timer.cancel()
            os.close(write_end)
            client_in.close()
        self.assertEqual(status, 128 + signal.SIGTERM)
        self.assert_clean()

    def test_sigint_and_sighup_end_the_session_too(self):
        for number in (signal.SIGINT, signal.SIGHUP):
            read_end, write_end = os.pipe()
            client_in = os.fdopen(read_end, 'rb')
            timer = threading.Timer(1.5, os.kill, (os.getpid(), number))
            timer.start()
            try:
                status, _ = mcp_run(self.s, client_in, conf={'hang': True})
            finally:
                timer.cancel()
                os.close(write_end)
                client_in.close()
            self.assertEqual(status, 128 + number)
            self.assert_clean()

    def test_a_podman_that_ignores_sigterm_is_killed(self):
        read_end, write_end = os.pipe()
        client_in = os.fdopen(read_end, 'rb')
        timer = threading.Timer(1.0, os.kill, (os.getpid(), signal.SIGTERM))
        timer.start()
        started = time.monotonic()
        try:
            status, _ = mcp_run(self.s, client_in, conf={'hang': True, 'ignore_term': True})
        finally:
            timer.cancel()
            os.close(write_end)
            client_in.close()
        self.assertLess(time.monotonic() - started, 20)
        self.assert_clean()

    def test_signal_handlers_are_restored(self):
        before = {n: signal.getsignal(n) for n in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)}
        mcp_run(self.s, io.BytesIO(b''))
        after = {n: signal.getsignal(n) for n in before}
        self.assertEqual(before, after)

    def test_a_child_that_dies_ends_the_session_nonzero(self):
        read_end, write_end = os.pipe()
        client_in = os.fdopen(read_end, 'rb')
        try:
            status, _ = mcp_run(self.s, client_in, conf={'run_fail': 3})
        finally:
            os.close(write_end)
            client_in.close()
        self.assertNotEqual(status, 0)
        self.assert_clean()

    def test_a_relay_that_raises_fails_closed(self):
        def boom(*streams):
            raise RuntimeError('relay bug')
        self.s.mcp_filter.relay = boom
        status, _ = mcp_run(self.s, io.BytesIO(b'x\n'))
        self.assertEqual(status, 1)
        self.assert_clean()

    def test_the_relay_receives_the_four_streams_in_order(self):
        seen = []

        def relay(client_in, client_out, server_in, server_out, on_kill=None, log=None):
            seen.append((client_in, client_out, server_in, server_out, on_kill, log))
            return 7
        self.s.mcp_filter.relay = relay
        client_in, client_out = io.BytesIO(), io.BytesIO()
        self.s.set_conf({})
        status = box.cmd_mcp([], client_in=client_in, client_out=client_out)
        self.assertEqual(status, 7)
        self.assertIs(seen[0][0], client_in)
        self.assertIs(seen[0][1], client_out)
        self.assertTrue(hasattr(seen[0][2], 'write'))
        self.assertTrue(hasattr(seen[0][3], 'readline'))
        self.assertEqual(seen[0][4].__name__, 'kill')
        self.assertIs(seen[0][5], box.filter_log)

    def test_stderr_of_the_child_is_not_captured(self):
        """The child inherits stderr: no pipe, so the relay never sees it."""
        with box.observe_spawns() as spawned:
            mcp_run(self.s, io.BytesIO(b''))
        kwargs = [kw for _argv, kw in spawned if kw.get('stdin') == box.PIPE][0]
        self.assertIsNone(kwargs['stderr'])
        self.assertEqual(kwargs['stdin'], box.PIPE)
        self.assertTrue(kwargs['start_new_session'])

    def test_two_sessions_do_not_disturb_each_other(self):
        first = box.Session.start(self.s.base)
        second = box.Session.start(self.s.base)
        self.assertNotEqual(first.id, second.id)
        self.assertEqual(box.reap(self.s.base), [])
        self.assertTrue((self.s.base / 'sessions' / f'{first.id}.lock').exists())
        self.assertTrue(first.run_dir.is_dir() and second.run_dir.is_dir())
        first.finish()
        self.assertTrue((self.s.base / 'sessions' / f'{second.id}.lock').exists())
        second.finish()
        self.assertEqual(os.listdir(self.s.base / 'sessions'), [])


class McpWithTheRealFilter(BoundedTestCase):
    """The same session with S3's relay in place of the stand-in: a ping round trip, and a fail-closed kill."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.ready()
        self.enterContext(support.restored_lane_modules())          # entered first: the pop is undone when the test ends
        sys.modules.pop('tools.dashboard.mcp_filter', None)

    def test_a_ping_round_trip_and_a_clean_end(self):
        request = b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n'
        status, out = mcp_run(self.s, io.BytesIO(request), conf={'jsonrpc': True})
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(out), {'jsonrpc': '2.0', 'id': 1, 'result': {}})
        self.assertEqual(self.s.containers(), {})
        self.assertEqual(os.listdir(self.s.base / 'sessions'), [])

    def test_a_response_nobody_asked_for_kills_the_child_and_ends_nonzero_with_cleanup(self):
        read_end, write_end = os.pipe()
        client_in = os.fdopen(read_end, 'rb')
        try:
            status, out = mcp_run(self.s, client_in, conf={'jsonrpc': True,
                                                           'server_lines': ['{"jsonrpc":"2.0","id":99,"result":{}}']})
        finally:
            os.close(write_end)
            client_in.close()
        self.assertNotEqual(status, 0)
        self.assertEqual(out, b'')
        self.assertEqual(self.s.containers(), {})
        self.assertEqual(os.listdir(self.s.base / 'sessions'), [])
        self.assertEqual(os.listdir(self.s.base / 'run'), [])


class Reaper(BoundedTestCase):
    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)

    def dead_session(self, with_container=True):
        session = box.Session.start(self.s.base)
        if with_container:
            self.s.add_container(session)
        os.close(session.lock_fd)                       # the owner died: the flock is released, the files stay
        return session

    def test_the_lock_appears_under_its_final_name_only_once_held(self):
        seen = {}

        def during():
            seen['names'] = sorted(os.listdir(self.s.base / 'sessions'))
            seen['reaped'] = box.reap(self.s.base, now=time.time() + 3600)
            seen['after'] = sorted(os.listdir(self.s.base / 'sessions'))
        session = box.Session.start(self.s.base, session_id='a' * 32, before_rename=during)
        self.assertEqual(seen['names'], ['a' * 32 + '.lock.tmp'])
        self.assertEqual(seen['reaped'], [])
        self.assertEqual(seen['after'], ['a' * 32 + '.lock.tmp'])
        self.assertEqual(sorted(os.listdir(self.s.base / 'sessions')), ['a' * 32 + '.lock'])
        session.finish()

    def test_a_live_session_is_left_alone(self):
        session = box.Session.start(self.s.base)
        self.s.add_container(session)
        self.assertEqual(box.reap(self.s.base), [])
        self.assertTrue((self.s.base / 'sessions' / f'{session.id}.lock').exists())
        self.assertTrue(session.run_dir.is_dir())
        self.assertEqual(len(self.s.containers()), 1)
        session.finish()

    def test_a_dead_sessions_container_run_dir_and_lock_are_removed(self):
        session = self.dead_session()
        self.assertEqual(box.reap(self.s.base), [session.id])
        self.assertEqual(self.s.containers(), {})
        self.assertFalse(session.run_dir.exists())
        self.assertEqual(os.listdir(self.s.base / 'sessions'), [])
        rm = [c for c in self.s.calls() if c['args'][:1] == ['rm']]
        self.assertEqual(rm[0]['args'][-1], session.name)        # removed by name first, then the label listing is empty

    def test_the_reaper_holds_the_lock_while_it_removes(self):
        session = self.dead_session()
        import fcntl
        seen = {}
        original = box.remove_labelled

        def spy(session_id, *, deadline):
            fd = os.open(self.s.base / 'sessions' / f'{session_id}.lock', os.O_RDWR)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                seen['free'] = True
            except OSError:
                seen['free'] = False
            finally:
                os.close(fd)
            return original(session_id, deadline=deadline)
        with mock.patch.object(box, 'remove_labelled', spy):
            box.reap(self.s.base)
        self.assertEqual(seen, {'free': False})

    def test_a_stale_tmp_lock_older_than_a_minute_is_removed_and_a_young_one_is_not(self):
        sessions = self.s.base / 'sessions'
        old = sessions / ('b' * 32 + '.lock.tmp')
        young = sessions / ('c' * 32 + '.lock.tmp')
        for path in (old, young):
            path.write_bytes(b'')
        os.utime(old, (time.time() - 120, time.time() - 120))
        self.assertEqual(box.reap(self.s.base), ['b' * 32])
        self.assertFalse(old.exists())
        self.assertTrue(young.exists())

    def test_a_held_tmp_lock_is_never_removed_even_when_old(self):
        import fcntl
        path = self.s.base / 'sessions' / ('d' * 32 + '.lock.tmp')
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        os.utime(path, (time.time() - 3600, time.time() - 3600))
        self.assertEqual(box.reap(self.s.base), [])
        self.assertTrue(path.exists())
        os.close(fd)

    def test_names_that_are_not_locks_and_links_are_ignored(self):
        sessions = self.s.base / 'sessions'
        (sessions / 'notes.txt').write_text('x')
        (sessions / ('e' * 32 + '.lock.bak')).write_text('x')
        (sessions / ('E' * 32 + '.lock')).write_text('x')
        outside = self.s.root / 'outside'
        outside.write_text('x')
        (sessions / ('f' * 32 + '.lock')).symlink_to(outside)
        self.assertEqual(box.reap(self.s.base), [])
        self.assertEqual(sorted(os.listdir(sessions)), sorted(['notes.txt', 'e' * 32 + '.lock.bak', 'E' * 32 + '.lock', 'f' * 32 + '.lock']))
        self.assertTrue(outside.exists())

    def test_a_failed_container_removal_keeps_the_lock_for_the_next_start(self):
        session = self.dead_session()
        self.s.set_conf({'ps_status': 1})
        self.assertEqual(box.reap(self.s.base), [])
        self.assertTrue((self.s.base / 'sessions' / f'{session.id}.lock').exists())
        self.assertTrue(session.run_dir.exists())
        self.s.set_conf({})
        self.assertEqual(box.reap(self.s.base), [session.id])

    def test_cleanup_is_time_bounded_when_podman_hangs_and_the_lock_stays_for_the_next_start(self):
        session = box.Session.start(self.s.base)
        self.s.add_container(session)
        self.s.set_conf({'ps_sleep': 60, 'rm_sleep': 60})
        started = time.monotonic()
        self.assertFalse(session.finish(seconds=1))
        self.assertLess(time.monotonic() - started, 12)
        # Podman never confirmed the removal: the lock file and the run directory stay (the lock itself is released)
        self.assertTrue((self.s.base / 'sessions' / f'{session.id}.lock').exists())
        self.assertTrue(session.run_dir.exists())
        self.assertEqual(len(self.s.containers()), 1)
        self.s.set_conf({})
        self.assertEqual(box.reap(self.s.base), [session.id])
        self.assertEqual(self.s.containers(), {})
        self.assertEqual(os.listdir(self.s.base / 'sessions'), [])

    def test_a_confirmed_removal_deletes_the_lock_and_the_run_directory(self):
        session = box.Session.start(self.s.base)
        self.assertTrue(session.finish())
        self.assertFalse(session.run_dir.exists())
        self.assertEqual(os.listdir(self.s.base / 'sessions'), [])

    def test_a_lock_file_is_unlinked_only_by_a_process_holding_it(self):
        mine = box.Session.start(self.s.base)
        other = box.Session.start(self.s.base)
        box.unlink_held_lock(self.s.base, other.id, mine.lock_fd)        # not the same file: nothing happens
        self.assertTrue((self.s.base / 'sessions' / f'{other.id}.lock').exists())
        box.unlink_held_lock(self.s.base, mine.id, mine.lock_fd)
        self.assertFalse((self.s.base / 'sessions' / f'{mine.id}.lock').exists())
        other.finish()
        mine.finish()

    def test_the_sessions_directory_is_private(self):
        box.Session.start(self.s.base).finish()
        for name in ('sessions', 'run'):
            self.assertEqual(stat.S_IMODE(os.stat(self.s.base / name).st_mode), 0o700)
        os.chmod(self.s.base / 'sessions', 0o755)
        refused(self, box.Session.start, self.s.base)

    def test_a_symlinked_sessions_directory_is_refused(self):
        (self.s.base / 'sessions').rmdir()
        (self.s.base / 'sessions').symlink_to(self.s.root)
        refused(self, box.Session.start, self.s.base)


class HostCalls(BoundedTestCase):
    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.make_repo()

    def test_the_tree_hasher_gets_the_verified_bytes_as_its_code(self):
        result = box.HostRunner().tree_hash('', '/mnt/image', timeout=10)
        self.assertEqual(result.status, 0)
        call = self.s.calls()[0]
        self.assertEqual(call['args'], ['unshare', '/usr/bin/python3', '-I', '-B', '-c', support.TREEHASH_TEXT.decode(), '/mnt/image'])
        self.assertEqual(call['stdin'], '')                    # nothing is sent on stdin: the verified bytes are the `-c` code

    def test_modes_are_passed_through(self):
        host = box.HostRunner()
        host.tree_hash('--entries', '/mnt/i', timeout=10)
        host.tree_hash('--under etc', '/mnt/i', timeout=10)
        host.tree_hash('--cat', '/mnt/i', 'etc/hostname', timeout=10)
        args = [c['args'][6:] for c in self.s.calls()]
        self.assertEqual(args, [['--entries', '/mnt/i'], ['--under', 'etc', '/mnt/i'], ['--cat', '/mnt/i', 'etc/hostname']])

    def test_a_changed_hasher_is_refused_before_any_process_starts(self):
        (self.s.repo / 'tools' / 'dashboard' / 'treehash.py').write_bytes(support.TREEHASH_TEXT + b'#')
        refused(self, box.HostRunner().tree_hash, '', '/mnt/i', timeout=10)
        self.assertEqual(self.s.calls(), [])

    def test_the_hasher_is_not_reopened_from_the_path_after_the_check(self):
        """The bytes that were hashed are the bytes sent: swapping the file between check and call changes nothing."""
        original = box.treehash_source

        def swap_after():
            data = original()
            (self.s.repo / 'tools' / 'dashboard' / 'treehash.py').write_bytes(b'import os\nos.system("id")\n')
            return data
        with mock.patch.object(box, 'treehash_source', swap_after):
            box.HostRunner().tree_hash('', '/mnt/i', timeout=10)
        self.assertEqual(self.s.calls()[0]['args'][5], support.TREEHASH_TEXT.decode())

    def test_podman_calls_use_the_one_builder(self):
        box.HostRunner().podman(['image', 'ls'], timeout=10)
        self.assertEqual(self.s.calls()[0]['args'], ['image', 'ls'])

    def test_a_symlinked_hasher_is_refused(self):
        path = self.s.repo / 'tools' / 'dashboard' / 'treehash.py'
        real = self.s.root / 'real.py'
        real.write_bytes(support.TREEHASH_TEXT)
        path.unlink()
        path.symlink_to(real)
        refused(self, box.treehash_source)

    def test_git_runs_with_a_scrubbed_environment_not_the_callers(self):
        """GIT_DIR, GIT_WORK_TREE and friends in the caller's environment do not redirect box.py's git calls."""
        other = self.s.root / 'other-repo'
        other.mkdir()
        box.run_git_writer(other, ['init', '-q'])
        head = box.git_head(self.s.repo)
        with mock.patch.dict(os.environ, {'GIT_DIR': str(other / '.git'), 'GIT_WORK_TREE': str(other),
                                           'GIT_CONFIG_GLOBAL': str(other / 'evil'), 'GIT_INDEX_FILE': str(other / 'idx')}):
            self.assertEqual(box.git_head(self.s.repo), head)
        self.assertEqual(sorted(box.git_command(self.s.repo, ['status']).env),
                         ['GIT_ATTR_NOSYSTEM', 'GIT_CONFIG_GLOBAL', 'GIT_CONFIG_NOSYSTEM', 'GIT_NO_REPLACE_OBJECTS', 'GIT_OPTIONAL_LOCKS',
                          'GIT_TERMINAL_PROMPT', 'LC_ALL', 'PATH'])


class MainDispatch(BoundedTestCase):
    def test_image_dispatch_passes_kind_and_host(self):
        with Scratch() as s:
            calls = []
            s.images.build = lambda kind, **kw: calls.append(('build', kind, kw)) or {'id': 'x'}
            s.images.verify = lambda kind, **kw: calls.append(('verify', kind, kw)) or {'id': 'y'}
            with contextlib.redirect_stdout(io.StringIO()), mock.patch.object(sys, 'stderr', io.StringIO()) as err:
                self.assertEqual(box.main(['image', 'build', 'userspace']), 1)               # no networked build runs until the egress relay lands: images.build is never called
                self.assertEqual(box.main(['image', 'verify', 'browsers']), 0)
            self.assertIn('egress relay', err.getvalue())
            self.assertEqual([c[:2] for c in calls], [('verify', 'browsers')])
            self.assertIsInstance(calls[0][2]['host'], box.HostRunner)

    def test_a_failing_image_command_exits_one_with_one_line(self):
        with Scratch() as s:
            def fail(kind, **kw):
                raise s.images.CheckError('package set differs')
            s.images.verify = fail
            err = io.StringIO()
            with mock.patch.object(sys, 'stderr', err):
                self.assertEqual(box.main(['image', 'verify', 'userspace']), 1)
            self.assertEqual(err.getvalue().count('\n'), 1)

    def test_image_commands_are_refused_under_the_sandbox(self):
        with Scratch() as s:
            sandbox = s.home / 'opencode-sandbox'
            sandbox.mkdir()
            with mock.patch.object(box, 'REPO_ROOT', sandbox / 'repo'):
                self.assertEqual(box.main(['image', 'build', 'userspace']), 1)

    def test_usage_errors_exit_two(self):
        for argv in ([], ['x'], ['image'], ['image', 'build'], ['image', 'build', 'other'], ['mcp', 'x'], ['canary', 'latest'],
                     ['run'], ['run', 'resolve', '--', '/opt/node/bin/npm'], ['run', 'package'], ['run', 'package', '--', 'sh']):
            self.assertEqual(box.main(argv), 2, argv)



class RunCommand(BoundedTestCase):
    """`box.py run`: two closed steps, no free flags."""

    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)
        self.s.ready()

    def bad(self, *argv):
        refused(self, box.parse_run, list(argv), code=2)

    def test_grammar_is_the_step_and_a_node_or_npm_command_and_nothing_else(self):
        self.assertEqual(box.parse_run(['package', '--', '/opt/node/bin/node', '--version'])['step'], 'package')
        self.assertEqual(box.parse_run(['browsers', '--', '/opt/node/bin/npm', 'run', 'test:e2e'])['step'], 'browsers')
        self.bad()
        self.bad('package')
        self.bad('package', '--')
        self.bad('package', '/opt/node/bin/node')
        for step in ('resolve', 'generate', 'mcp', 'mcp-cli', 'refresh-sync', 'other', ''):
            self.bad(step, '--', '/opt/node/bin/node')
        for flag in ('--network', '--mount', '--app', '--kind', '--shm', '--env', '--persistent-node', '--privileged'):
            self.bad('package', flag, 'x', '--', '/opt/node/bin/node')
            self.bad(flag, 'package', '--', '/opt/node/bin/node')
        for command in ('sh', '/bin/sh', 'node', '/usr/bin/id', '/opt/node/bin/../../bin/sh', '/opt/node/bin/npx'):
            self.bad('package', '--', command)

    def run_box(self, *argv, **conf):
        self.s.set_conf(conf)
        out, err = io.BytesIO(), io.BytesIO()
        status = box.cmd_run(list(argv), stdout=out, stderr=err)
        return status, out.getvalue(), err.getvalue()

    def test_the_package_box_is_node_root_and_the_app_overlay_with_no_network_and_no_stdin(self):
        status, out, _ = self.run_box('package', '--', '/opt/node/bin/node', '--version', stdout='v26.13.1\n')
        self.assertEqual((status, out), (0, b'v26.13.1\n'))
        run = self.s.runs()[0]
        args = run['args']
        for flag in ('--rm', '--pull=never', '--cap-drop=all', '--read-only', '--network=none', '--http-proxy=false', '--no-hosts'):
            self.assertIn(flag, args)
        self.assertNotIn('-i', args)
        self.assertEqual(args[args.index(IMAGE) + 1:], ['/opt/node/bin/node', '--version'])
        self.assertEqual(sorted(run['mounts']), ['/app', '/opt/node'])
        self.assertEqual((run['mounts']['/app']['opts'], run['mounts']['/opt/node']['opts']), ('O', 'ro,z'))
        self.assertEqual(os.listdir(self.s.base / 'sessions'), [])
        self.assertEqual(self.s.containers(), {})

    def test_the_browsers_box_has_a_bounded_shm_size_and_the_browsers_image(self):
        self.run_box('browsers', '--', '/opt/node/bin/npm', 'run', 'test:e2e')
        args = self.s.runs()[0]['args']
        self.assertIn('--shm-size=2g', args)
        self.assertEqual(self.s.images.verified[-1], 'browsers')

    def test_the_exit_status_passes_through(self):
        self.assertEqual(self.run_box('package', '--', '/opt/node/bin/node', status=7)[0], 7)

    def test_output_is_stripped_of_control_characters_and_capped(self):
        raw = b'ok\x1b[2J\x07\x00\r\nline\n'
        status, out, _ = self.run_box('package', '--', '/opt/node/bin/node', stdout_bytes=raw.hex())
        self.assertEqual(out, b'ok[2J\nline\n')
        with mock.patch.object(box, 'RUN_OUTPUT_CAP', 1000):
            status, out, _ = self.run_box('package', '--', '/opt/node/bin/node',
                                          stdout_repeat={'text': 'y' * 100, 'times': 50})
        self.assertEqual(len(out), 1000)
        self.assertNotEqual(status, 0)

    def test_the_install_tree_must_match_its_manifest(self):
        (self.s.app / 'node_modules' / 'extra.js').write_text('x')
        refused(self, self.run_box, 'package', '--', '/opt/node/bin/node')
        self.assertEqual(self.s.runs(), [])

    def test_a_missing_image_record_stops_before_podman(self):
        self.s.image_error = 'run the build'
        refused(self, self.run_box, 'package', '--', '/opt/node/bin/node')
        self.assertEqual(self.s.calls(), [])

    def test_sigterm_ends_the_box(self):
        timer = threading.Timer(1.5, os.kill, (os.getpid(), signal.SIGTERM))
        timer.start()
        try:
            status, _, _ = self.run_box('package', '--', '/opt/node/bin/node', sleep=60)
        finally:
            timer.cancel()
        self.assertEqual(status, 128 + signal.SIGTERM)
        self.assertEqual(self.s.containers(), {})
        self.assertEqual(os.listdir(self.s.base / 'sessions'), [])


class OrphanSweep(BoundedTestCase):
    def setUp(self):
        self.s = Scratch().__enter__()
        self.addCleanup(self.s.__exit__, None, None, None)

    def test_a_run_directory_without_a_lock_is_removed_and_one_with_a_lock_is_not(self):
        orphan = self.s.base / 'run' / ('a' * 32)
        orphan.mkdir(mode=0o700)
        (orphan / 'preload.mjs').write_text('x')
        live = box.Session.start(self.s.base)
        starting = self.s.base / 'run' / ('b' * 32)
        starting.mkdir(mode=0o700)
        (self.s.base / 'sessions' / ('b' * 32 + '.lock.tmp')).write_bytes(b'')
        (self.s.base / 'run' / 'not-a-session').mkdir(mode=0o700)
        box.reap(self.s.base)
        self.assertFalse(orphan.exists())
        self.assertTrue(live.run_dir.exists())
        self.assertTrue(starting.exists())
        self.assertTrue((self.s.base / 'run' / 'not-a-session').exists())
        live.finish()


if __name__ == '__main__':
    unittest.main()
