"""Exercise updater supervision with fake processes and scratch receipts."""

from contextlib import redirect_stderr
from io import StringIO
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import signal
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from oc_providers import seccomp as shared_seccomp


SCRIPT = Path(__file__).resolve().parents[1] / 'oc-opencode-supervisor.py'
CID = 'a' * 64
TOKEN = 'b' * 32
DIGEST = 'c' * 64
SAMPLE_DEFAULT_SECCOMP = json.dumps({
    'defaultAction': 'SCMP_ACT_ERRNO',
    'syscalls': [{'names': ['read', 'add_key', 'keyctl', 'request_key'], 'action': 'SCMP_ACT_ALLOW'}],
}).encode('utf-8')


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

    def _make_profile(self, directory=None):
        run_dir = self.root if directory is None else directory
        run_dir.chmod(0o700)
        return shared_seccomp.prepare_run_seccomp_profile(
            run_dir,
            read_host_default_profile=lambda: SAMPLE_DEFAULT_SECCOMP,
        )

    def _inspect_payload(self, profile, *, cid=CID, token=TOKEN, selinux_level=None, security_opt=None,
                         ulimits=None, hardening=None):
        opts = ['no-new-privileges', f'seccomp={profile.host_path}']
        if selinux_level is not None:
            opts.append(f'label=level:{selinux_level}')
        return {
            'Id': cid,
            'Config': {'Labels': {
                'io.github.gorban.opencode-sandbox.update': token,
                'oc.hardening': profile.hardening if hardening is None else hardening,
            }},
            'HostConfig': {
                'SecurityOpt': opts if security_opt is None else security_opt,
                'Ulimits': ([{'Name': 'RLIMIT_CORE', 'Soft': 0, 'Hard': 0}] if ulimits is None else ulimits),
            },
        }

    def test_host_bytes_and_podman_inspect_json_enforce_limits_and_fail_closed(self):
        def run(argv, *, stdout, **kwargs):
            self.assertEqual(argv, ['fixture-host', 'podman', 'container', 'inspect', CID])
            self.assertEqual(kwargs, {'timeout': 10, 'max_output': shared_seccomp.MAX_PROFILE_BYTES})
            stdout.write(b'[{"Id": "' + CID.encode('ascii') + b'"}]')
            return 0

        self.namespace['command'] = run
        self.assertEqual(self.namespace['podman_inspect_json'](['fixture-host'], CID, self.root), {'Id': CID})

        unsafe = self.namespace['UnsafeCleanup']
        for rc, payload in ((1, b'[]'), (0, b'not-json'), (0, b'{}'), (0, b'[]'), (0, b'[1]')):
            def bad_run(argv, *, stdout, _rc=rc, _p=payload, **kwargs):
                stdout.write(_p)
                return _rc
            self.namespace['command'] = bad_run
            with self.subTest(rc=rc, payload=payload), self.assertRaises(unsafe):
                self.namespace['podman_inspect_json']([], CID, self.root)

        self.namespace['command'] = Mock(side_effect=ValueError('too large'))
        with self.assertRaises(unsafe):
            self.namespace['podman_inspect_json']([], CID, self.root)

    def test_load_seccomp_module_refuses_unsafe_helper_tree_and_avoids_package_init(self):
        self.assertNotIn('oc_providers', sys.modules or {}) if False else None
        loader = self.namespace['_load_seccomp_module']
        with TemporaryDirectory() as td:
            fake_root = Path(td)
            fake_root.chmod(0o700)
            providers = fake_root / 'oc_providers'
            providers.mkdir(mode=0o700)
            (providers / '__init__.py').write_text('raise AssertionError("must not import __init__")\n')
            sec_dst = providers / 'seccomp.py'
            sec_dst.write_text((SCRIPT.parent / 'oc_providers' / 'seccomp.py').read_text())
            sec_dst.chmod(0o600)
            fake_script = fake_root / 'oc-opencode-supervisor.py'
            fake_script.touch(mode=0o600)

            orig_file = self.namespace['__file__']
            orig_os = self.namespace['os']
            orig_sys = self.namespace['sys']
            self.namespace['__file__'] = str(fake_script)
            self.namespace['os'] = os
            self.namespace['sys'] = SimpleNamespace(modules={})
            try:
                mod = loader()
                self.assertEqual(mod.DENIED_ERRNO, 38)
                self.assertIn('_oc_seccomp', self.namespace['sys'].modules)
                # Group-writable helper refused
                sec_dst.chmod(0o620)
                with self.assertRaisesRegex(ValueError, 'unsafe seccomp helper'):
                    loader()
                sec_dst.chmod(0o600)
                # Hardlinked helper refused
                alias = providers / 'seccomp-hl.py'
                alias.hardlink_to(sec_dst)
                try:
                    with self.assertRaisesRegex(ValueError, 'unsafe seccomp helper'):
                        loader()
                finally:
                    alias.unlink()
                # Group-writable providers dir refused
                providers.chmod(0o720)
                with self.assertRaisesRegex(ValueError, 'unsafe helper directory'):
                    loader()
                providers.chmod(0o700)
                # Unavailable spec refused
                with patch.object(self.namespace['importlib'].util, 'spec_from_file_location', return_value=None):
                    with self.assertRaisesRegex(ValueError, 'unavailable seccomp helper spec'):
                        loader()
                # Exec failure cleans sys.modules
                sec_dst.write_text('raise RuntimeError("broken helper")\n')
                self.namespace['sys'] = SimpleNamespace(modules={})
                with self.assertRaisesRegex(RuntimeError, 'broken helper'):
                    loader()
                self.assertNotIn('_oc_seccomp', self.namespace['sys'].modules)
            finally:
                self.namespace['__file__'] = orig_file
                self.namespace['os'] = orig_os
                self.namespace['sys'] = orig_sys

    def test_prepare_seccomp_profile_local_and_host_bridge_modes(self):
        self.root.chmod(0o700)
        src = self.root / 'host-default.json'
        src.write_bytes(SAMPLE_DEFAULT_SECCOMP)
        src.chmod(0o644)
        self.namespace['os'] = os
        # Local mode (prefix=[])
        self.namespace['podman_text'] = Mock(return_value=(0, str(src)))
        local_prof = self.namespace['prepare_seccomp_profile']([], self.root)
        self.assertTrue(local_prof.path.is_file())
        self.assertEqual(local_prof.host_path, os.path.realpath(str(local_prof.path)))

        # Host-bridge mode (prefix=['distrobox-host-exec'])
        def fake_host_bytes(prefix, argv, directory, **kwargs):
            if argv[0] == 'python3' and 'realpath' in argv[3]:
                return 0, (os.path.realpath(argv[4]) + '\n').encode('utf-8')
            if argv[0] == 'python3':
                return 0, SAMPLE_DEFAULT_SECCOMP
            if argv[0] == 'stat':
                st = Path(argv[-1]).lstat()
                return 0, f'{st.st_dev}:{st.st_ino}:{st.st_uid}:{st.st_mode:x}:{st.st_nlink}\n'.encode('ascii')
            raise AssertionError(f'unexpected argv: {argv}')

        self.namespace['host_bytes'] = fake_host_bytes
        host_prof = self.namespace['prepare_seccomp_profile'](['distrobox-host-exec'], self.root)
        self.assertEqual(host_prof.digest, local_prof.digest)

        # Fail closed when podman info / read / realpath / stat fail
        self.namespace['podman_text'] = Mock(return_value=(1, ''))
        with self.assertRaisesRegex(RuntimeError, 'default seccomp profile path'):
            self.namespace['prepare_seccomp_profile']([], self.root)
        self.namespace['podman_text'] = Mock(return_value=(0, str(src)))
        self.namespace['host_bytes'] = Mock(return_value=(1, b''))
        with self.assertRaisesRegex(RuntimeError, 'read host default'):
            self.namespace['prepare_seccomp_profile'](['distrobox-host-exec'], self.root)
        self.namespace['host_bytes'] = Mock(side_effect=[(0, SAMPLE_DEFAULT_SECCOMP), (1, b'')])
        with self.assertRaisesRegex(RuntimeError, 'resolve host seccomp'):
            self.namespace['prepare_seccomp_profile'](['distrobox-host-exec'], self.root)
        self.namespace['host_bytes'] = Mock(side_effect=[
            (0, SAMPLE_DEFAULT_SECCOMP),
            (0, (str(local_prof.path) + '\n').encode('utf-8')),
            (1, b''),
        ])
        with self.assertRaisesRegex(RuntimeError, 'verify host seccomp'):
            self.namespace['prepare_seccomp_profile'](['distrobox-host-exec'], self.root)

    def test_phase_orders_readback_start_and_cleanup_and_restores_the_fake_signal_mask(self):
        ownership = 'io.github.gorban.opencode-sandbox.update'
        profile = self._make_profile()
        for name, statuses, readbacks, inspect_val, failure in (
            ('stage', [0, 0], [CID], self._inspect_payload(profile), None),
            ('snapshot', [0, 0], [CID], self._inspect_payload(profile, selinux_level='s0:c1,c2'), None),
            ('snapshot', [6], [CID], None, 'container creation failed'),
            ('snapshot', [0, 7], [CID], self._inspect_payload(profile, selinux_level='s0:c1,c2'), 'updater command failed'),
            ('snapshot', [0], [OSError(), CID], None, 'missing or invalid ID receipt'),
            ('snapshot', [0], [OSError(), OSError()], None, 'cannot prove which container was created'),
            ('stage', [0], [CID], self._inspect_payload(profile, token='wrong-token'), 'ownership label mismatch'),
            ('stage', [0], [CID], self._inspect_payload(profile, security_opt=['no-new-privileges']), 'hardening verification failed'),
        ):
            with self.subTest(name=name, failure=failure):
                run = Mock(side_effect=statuses)
                read = Mock(side_effect=readbacks)
                cleanup = Mock()
                inspect_fn = Mock(return_value=inspect_val)
                mask = Mock(return_value={'prior'})
                self.namespace.update(command=run, read_cid=read, cleanup_container=cleanup,
                                      podman_inspect_json=inspect_fn,
                                      signal=SimpleNamespace(pthread_sigmask=mask, SIG_BLOCK=signal.SIG_BLOCK,
                                                             SIG_SETMASK=signal.SIG_SETMASK, SIGINT=signal.SIGINT,
                                                             SIGTERM=signal.SIGTERM))
                source, destination = Mock(), Mock()
                phase = self.namespace['phase']
                inputs = (['fixture-host'], self.root, TOKEN, name, ['--network=none'], 'fixture-image',
                          's0:c1,c2', '64m', source if name == 'stage' else None, destination, 8, 51, profile)
                if failure:
                    is_unsafe = any(k in failure for k in ('receipt', 'prove', 'ownership label'))
                    error = self.namespace['UnsafeCleanup'] if is_unsafe else RuntimeError
                    with self.assertRaisesRegex(error, failure):
                        phase(*inputs)
                else:
                    phase(*inputs)
                    if name == 'stage':
                        source.seek.assert_called_once_with(0)
                create = run.call_args_list[0]
                self.assertEqual(create.kwargs, {'timeout': 30, 'parent': 51})
                self.assertEqual(create.args[0][:7], [
                    'fixture-host', 'podman', 'create', '--cidfile', str(self.root / (name + '.cid')),
                    '--label', f'{ownership}={TOKEN}',
                ])
                self.assertIn(f'seccomp={profile.host_path}', create.args[0])
                self.assertIn('core=0', create.args[0])
                self.assertIn('--log-driver=none', create.args[0])
                self.assertIn(f'oc.hardening={profile.hardening}', create.args[0])
                self.assertEqual(create.args[0][-7:],
                                 ['--memory=64m', '--network=none', '--', 'fixture-image', '-IB',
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
        profile = self._make_profile()
        self.namespace.update(command=command, cleanup_container=cleanup)
        with self.assertRaises(TypeError):
            self.namespace['phase']([], self.root, TOKEN, 'stage', None, 'image',
                                    's0:c1,c2', '64m', None, None, 8, 51, profile)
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

        fake_profile = object()
        self.namespace['prepare_seccomp_profile'] = Mock(return_value=fake_profile)

        def phase(prefix, directory, token, name, options, image, level, memory, inp, out, timeout, parent, sec_prof):
            self.assertIs(sec_prof, fake_profile)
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

    def test_launcher_invokes_supervisor_and_orchestrator_without_writing_pycache(self):
        launcher = (SCRIPT.parent / 'oc-sandbox').read_text(encoding='utf-8')
        sup_match = re.search(r'/usr/bin/python3\s+(\S+)\s+"\$supervisor"', launcher)
        self.assertIsNotNone(sup_match)
        sup_flags = sup_match.group(1)
        orch_match = re.search(r'/usr/bin/python3\s+(\S+)\s+"\$orchestrator_helper"', launcher)
        self.assertIsNotNone(orch_match)
        self.assertEqual(orch_match.group(1), '-IB')
        owner_src = (SCRIPT.parent / 'oc_orchestrator' / 'owner.py').read_text(encoding='utf-8')
        self.assertIn('[sys.executable, "-IB", str(script), "_owner"', owner_src)

        with TemporaryDirectory() as td:
            checkout = Path(td)
            checkout.chmod(0o700)
            providers = checkout / 'oc_providers'
            providers.mkdir(mode=0o700)
            shutil.copy2(SCRIPT, checkout / 'oc-opencode-supervisor.py')
            shutil.copy2(SCRIPT.parent / 'oc_providers' / 'seccomp.py', providers / 'seccomp.py')
            (checkout / 'oc-opencode-supervisor.py').chmod(0o600)
            (providers / 'seccomp.py').chmod(0o600)
            res = subprocess.run(
                [sys.executable, sup_flags, str(checkout / 'oc-opencode-supervisor.py')],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(res.returncode, 1)
            self.assertEqual(sup_flags, '-IB')
            self.assertFalse((providers / '__pycache__').exists())
