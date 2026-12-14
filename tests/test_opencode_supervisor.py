"""Exercise updater supervision with fake processes and scratch receipts."""

from contextlib import redirect_stderr
from io import StringIO
import os
from pathlib import Path
import runpy
import signal
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch


SCRIPT = Path(__file__).resolve().parents[1] / 'oc-opencode-supervisor.py'
CID = 'a' * 64
TOKEN = 'b' * 32
DIGEST = 'c' * 64


def arguments(state):
    return [str(SCRIPT), str(state), 's0:c1,c2', 'volume', 'image:tag', '64m', '2.3.0', DIGEST]


class SupervisorTest(unittest.TestCase):
    def setUp(self):
        self.namespace = runpy.run_path(str(SCRIPT))['main'].__globals__
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.environment = {}
        self.stderr = StringIO()
        self.streams = SimpleNamespace(argv=arguments(self.root), stderr=self.stderr)
        self.spawn = Mock(side_effect=AssertionError('unexpected process launch'))
        self.namespace.update(sys=self.streams, os=SimpleNamespace(environ=self.environment),
                              subprocess=SimpleNamespace(Popen=self.spawn, DEVNULL=subprocess.DEVNULL,
                                                         SubprocessError=subprocess.SubprocessError),
                              signal=SimpleNamespace(), time=SimpleNamespace())

    def test_command_waits_checks_limits_and_reaps_only_the_fake_group_on_failure(self):
        argv = ['fixture-command', 'argument']
        for label, parents, times, sizes, error, missed_group in (
            ('ok', [2], [0, 1], [1, 2], None, False),
            ('parent gone', [3], [0], [], InterruptedError, False),
            ('timeout', [2], [0, 8], [], TimeoutError, True),
            ('output limit', [2], [0, 1], [3], ValueError, False),
        ):
            with self.subTest(label=label):
                child = Mock(pid=73, returncode=19)
                child.poll.side_effect = [None, 19]
                output = Mock()
                kill = Mock(side_effect=ProcessLookupError if missed_group else None)
                sleep = Mock()
                self.spawn.side_effect = None
                self.spawn.return_value = child
                self.spawn.reset_mock()
                self.namespace.update(
                    os=SimpleNamespace(getppid=Mock(side_effect=parents), killpg=kill,
                                       fstat=Mock(side_effect=[SimpleNamespace(st_size=size) for size in sizes])),
                    time=SimpleNamespace(monotonic=Mock(side_effect=times), sleep=sleep),
                    signal=SimpleNamespace(SIGKILL=signal.SIGKILL),
                )
                run = self.namespace['command']
                if error:
                    with self.assertRaises(error):
                        run(argv, stdout=output, timeout=7, parent=2, max_output=2)
                    kill.assert_called_once_with(73, signal.SIGKILL)
                    child.wait.assert_called_once_with(timeout=5)
                    sleep.assert_not_called()
                else:
                    self.assertEqual(run(argv, stdout=output, timeout=7, parent=2, max_output=2), 19)
                    kill.assert_not_called()
                    child.wait.assert_not_called()
                    sleep.assert_called_once_with(.05)
                self.spawn.assert_called_once_with(argv, stdin=subprocess.DEVNULL, stdout=output,
                                                   stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)

    def test_command_accepts_a_supplied_input_and_error_stream_for_an_already_exited_child(self):
        child = Mock(returncode=0)
        child.poll.return_value = 0
        self.spawn.side_effect = None
        self.spawn.return_value = child
        self.namespace['time'] = SimpleNamespace(monotonic=lambda: 0)
        source, error = object(), object()
        self.assertEqual(self.namespace['command'](['fixture-command'], stdin=source, stderr=error), 0)
        self.spawn.assert_called_once_with(['fixture-command'], stdin=source, stdout=subprocess.DEVNULL,
                                           stderr=error, start_new_session=True, close_fds=True)

    def test_receipt_observations_require_a_small_single_link_regular_file_and_full_id(self):
        info = {'st_mode': stat.S_IFREG | 0o600, 'st_uid': 1000, 'st_nlink': 1, 'st_size': 65}
        opened, get_stat, read, close = Mock(return_value=80), Mock(), Mock(), Mock()
        self.namespace['os'] = SimpleNamespace(open=opened, fstat=get_stat, read=read, close=close,
                                               geteuid=lambda: 1000, O_RDONLY=os.O_RDONLY,
                                               O_NOFOLLOW=os.O_NOFOLLOW, O_NONBLOCK=os.O_NONBLOCK)
        receipt = self.root / 'stage.cid'
        for changed, contents, error in (
            ({}, (CID + '\n').encode(), None),
            ({'st_mode': stat.S_IFDIR}, b'', 'unsafe'),
            ({'st_uid': 1001}, b'', 'unsafe'),
            ({'st_nlink': 2}, b'', 'unsafe'),
            ({'st_size': 129}, b'', 'unsafe'),
            ({}, b'short ID', 'invalid'),
        ):
            with self.subTest(changed=changed, error=error):
                get_stat.return_value = SimpleNamespace(**{**info, **changed})
                read.return_value = contents
                close.reset_mock()
                read.reset_mock()
                if error:
                    with self.assertRaisesRegex(ValueError, error):
                        self.namespace['read_cid'](receipt)
                    if error == 'unsafe':
                        read.assert_not_called()
                else:
                    self.assertEqual(self.namespace['read_cid'](receipt), CID)
                    read.assert_called_once_with(80, 129)
                close.assert_called_once_with(80)
        opened.assert_called_with(receipt, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)

    def test_podman_text_rewinds_bounded_scratch_output(self):
        def run(argv, *, stdout, **kwargs):
            self.assertEqual(argv, ['fixture-host', 'podman', 'fixture-op'])
            self.assertEqual(kwargs, {'timeout': 10, 'max_output': 4096})
            stdout.write(b'  \xff output  \n')
            return 7

        self.namespace['command'] = run
        self.assertEqual(self.namespace['podman_text'](['fixture-host'], ['fixture-op'], self.root),
                         (7, '\ufffd output'))
        self.assertEqual(list(self.root.iterdir()), [])

    def test_cleanup_requires_known_presence_and_exact_identity_before_removal(self):
        clean = self.namespace['cleanup_container']
        failure = self.namespace['UnsafeCleanup']
        owned = f'{CID} {TOKEN}'
        present, absent = (0, ''), (1, '')
        commands = [
            ['container', 'exists', CID],
            ['container', 'inspect', '--format',
             '{{.Id}} {{index .Config.Labels "io.github.gorban.opencode-sandbox.update"}}', CID],
            ['rm', '-f', CID],
            ['container', 'exists', CID],
        ]
        for responses, want_calls, message in (
            ([absent], 1, None),
            ([(7, '')], 1, 'whether updater container exists'),
            ([present, (7, '')], 2, 'ownership label'),
            ([present, (0, 'foreign')], 2, 'ownership label'),
            ([present, (0, owned), (7, '')], 3, 'could not remove'),
            ([present, (0, owned), present, present], 4, 'verify updater container removal'),
            ([present, (0, owned), present, absent], 4, None),
        ):
            with self.subTest(responses=responses):
                output = Mock(side_effect=responses)
                self.namespace['podman_text'] = output
                if message:
                    with self.assertRaisesRegex(failure, message):
                        clean([], CID, TOKEN, self.root)
                else:
                    clean([], CID, TOKEN, self.root)
                self.assertEqual(output.call_args_list, [call([], args, self.root) for args in commands[:want_calls]])
        self.namespace['podman_text'] = Mock(side_effect=OSError('readback unavailable'))
        with self.assertRaisesRegex(failure, 'readback unavailable'):
            clean([], CID, TOKEN, self.root)

    def test_phase_orders_readback_start_and_cleanup_and_restores_the_fake_signal_mask(self):
        ownership = 'io.github.gorban.opencode-sandbox.update'
        for name, statuses, readbacks, failure in (
            ('stage', [0, 0], [CID], None),
            ('snapshot', [6], [CID], 'container creation failed'),
            ('snapshot', [0, 7], [CID], 'updater command failed'),
            ('snapshot', [0], [OSError(), CID], 'missing or invalid ID receipt'),
            ('snapshot', [0], [OSError(), OSError()], 'cannot prove which container was created'),
        ):
            with self.subTest(name=name, failure=failure):
                run = Mock(side_effect=statuses)
                read = Mock(side_effect=readbacks)
                cleanup = Mock()
                mask = Mock(return_value={'prior'})
                self.namespace.update(command=run, read_cid=read, cleanup_container=cleanup,
                                      signal=SimpleNamespace(pthread_sigmask=mask, SIG_BLOCK=signal.SIG_BLOCK,
                                                             SIG_SETMASK=signal.SIG_SETMASK, SIGINT=signal.SIGINT,
                                                             SIGTERM=signal.SIGTERM))
                source, destination = Mock(), Mock()
                phase = self.namespace['phase']
                inputs = (['fixture-host'], self.root, TOKEN, name, ['--network=none'], 'fixture-image',
                          's0:c1,c2', '64m', source if name == 'stage' else None, destination, 8, 51)
                if failure:
                    error = self.namespace['UnsafeCleanup'] if 'receipt' in failure or 'prove' in failure else RuntimeError
                    with self.assertRaisesRegex(error, failure):
                        phase(*inputs)
                else:
                    phase(*inputs)
                    source.seek.assert_called_once_with(0)
                create = run.call_args_list[0]
                self.assertEqual(create.kwargs, {'timeout': 30, 'parent': 51})
                self.assertEqual(create.args[0][:7], [
                    'fixture-host', 'podman', 'create', '--cidfile', str(self.root / (name + '.cid')),
                    '--label', f'{ownership}={TOKEN}',
                ])
                self.assertEqual(create.args[0][-7:],
                                 ['--memory=64m', '--network=none', '--', 'fixture-image', '-I',
                                  '/usr/local/bin/oc-opencode-update', name])
                self.assertEqual('label=level:s0:c1,c2' in create.args[0], name != 'stage')
                self.assertEqual(len(run.call_args_list), len(statuses))
                if len(statuses) == 2:
                    self.assertEqual(run.call_args_list[1], call(['fixture-host', 'podman', 'start', '-ai', CID],
                                     stdin=source if name == 'stage' else None, stdout=destination, timeout=8, parent=51))
                if failure and 'cannot prove' in failure:
                    cleanup.assert_not_called()
                else:
                    cleanup.assert_called_once_with(['fixture-host'], CID, TOKEN, self.root)
                self.assertEqual(mask.call_args_list, [call(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM}),
                                                       call(signal.SIG_SETMASK, {'prior'})])

    def test_failed_phase_construction_does_not_attempt_cleanup(self):
        cleanup = Mock()
        command = Mock()
        self.namespace.update(command=command, cleanup_container=cleanup)
        with self.assertRaises(TypeError):
            self.namespace['phase']([], self.root, TOKEN, 'stage', None, 'image',
                                    's0:c1,c2', '64m', None, None, 8, 51)
        cleanup.assert_not_called()
        command.assert_not_called()

    def test_main_refuses_invalid_metadata_and_unsafe_state_without_phases(self):
        phase = Mock()
        self.namespace['phase'] = phase
        self.namespace['os'].geteuid = os.geteuid
        invalid = [(None, ['unknown-prefix'], 'command prefix'), (2, 'wrong', 'SELinux level'),
                   (7, 'wrong', 'SHA-256 digest'), (3, '-bad', 'volume or image'),
                   (4, '/bad', 'volume or image'), (1, str(self.root / 'missing'), 'unsafe state directory')]
        for index, value, message in invalid:
            argv = arguments(self.root)
            if index is None:
                argv.extend(value)
            else:
                argv[index] = value
            self.streams.argv = argv
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, message):
                self.namespace['main']()
        self.streams.argv = arguments(self.root)
        self.environment['OC_OPENCODE_ARCHIVE_SHA256'] = 'bad'
        with self.assertRaisesRegex(ValueError, 'archive SHA-256 digest'):
            self.namespace['main']()
        phase.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_main_passes_frames_across_phases_and_only_retains_ambiguous_scratch_state(self):
        phases = []
        failure_type = self.namespace['UnsafeCleanup']
        self.namespace['os'].geteuid = os.geteuid
        self.namespace['os'].getppid = lambda: 51
        self.namespace['secrets'] = SimpleNamespace(token_hex=lambda size: TOKEN)

        def phase(prefix, directory, token, name, options, image, level, memory, inp, out, timeout, parent):
            self.assertTrue(directory.is_relative_to(self.root))
            self.assertEqual((prefix, token, image, level, memory, parent),
                             ([], TOKEN, 'image:tag', 's0:c1,c2', '64m', 51))
            phases.append((name, options))
            if name == 'snapshot':
                self.assertIsNone(inp)
                out.write(b'snapshot')
            elif name == 'stage':
                inp.seek(0)
                self.assertEqual(inp.read(), b'snapshot')
                out.write(b'candidate')
            else:
                self.assertIsNone(out)
                inp.seek(0)
                self.assertEqual(inp.read(), b'candidate')

        self.namespace['phase'] = phase
        self.environment['OC_OPENCODE_ARCHIVE_SHA256'] = CID
        self.namespace['main']()
        self.assertEqual([name for name, _ in phases], ['snapshot', 'stage', 'promote'])
        self.assertIn(f'OC_OPENCODE_ARCHIVE_SHA256={CID}', phases[1][1])
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertIn('OpenCode update check complete', self.stderr.getvalue())
        self.environment.clear()
        self.namespace['phase'] = Mock(side_effect=RuntimeError('phase failed'))
        with self.assertRaisesRegex(RuntimeError, 'phase failed'):
            self.namespace['main']()
        self.assertEqual(list(self.root.iterdir()), [])
        self.namespace['phase'] = Mock(side_effect=failure_type('cleanup unknown'))
        with self.assertRaisesRegex(failure_type, 'cleanup unknown'):
            self.namespace['main']()
        self.assertEqual(len(list(self.root.glob('opencode-update.*'))), 1)
        self.assertIn('receipts retained at', self.stderr.getvalue())

    def test_script_entry_reports_argument_failure_or_retained_receipts_without_launching(self):
        (self.root / 'opencode-update.prior').mkdir()
        for argv, code, expected in (
            ([str(SCRIPT)], 1, 'invalid updater supervisor arguments'),
            (arguments(self.root), 2, 'prior updater receipts require inspection'),
        ):
            stderr = StringIO()
            with patch.object(sys, 'argv', argv), patch.dict(os.environ, {'OC_OPENCODE_ARCHIVE_SHA256': ''}), \
                    patch.object(signal, 'signal') as register, redirect_stderr(stderr), \
                    patch.object(subprocess, 'Popen', side_effect=AssertionError('unexpected process launch')) as spawn, \
                    self.assertRaises(SystemExit) as stopped:
                runpy.run_path(str(SCRIPT), run_name='__main__')
            self.assertEqual(stopped.exception.code, code)
            self.assertIn(expected, stderr.getvalue())
            spawn.assert_not_called()
            signum, handler = register.call_args.args
            self.assertEqual(signum, signal.SIGTERM)
            with self.assertRaises(InterruptedError):
                handler(signum, None)
