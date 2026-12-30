"""Exercise launch recovery and OpenCode's entry point with local test fixtures."""

from contextlib import nullcontext, redirect_stderr, redirect_stdout
import fcntl
from hashlib import sha256
from io import BytesIO, StringIO
import json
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


ROOT = Path(__file__).resolve().parents[1]
RECOVERY = ROOT / 'oc-launch-recovery.py'
RUNNER = ROOT / 'oc-opencode-run.py'
TOKEN = '1' * 32
POD = 'a' * 64
SIDECAR = 'b' * 64
RECEIPT = 'demo.launch-rollback'
INTENT = f'1 demo oc-demo {TOKEN}\n'.encode('ascii')
BOUND = INTENT[:-1] + f' {POD}\n'.encode('ascii')


def script_globals(path):
    return runpy.run_path(str(path))['main'].__globals__


class RecoveryTest(unittest.TestCase):
    def setUp(self):
        self.namespace = script_globals(RECOVERY)
        self.runner = Mock()
        self.namespace['subprocess'] = SimpleNamespace(run=self.runner, DEVNULL=subprocess.DEVNULL)

    def test_directory_observation_requires_identity_kind_owner_and_safe_permissions(self):
        valid = {'st_dev': 2, 'st_ino': 4, 'st_mode': stat.S_IFDIR | 0o700, 'st_uid': 1000}
        opened = Mock()
        named = Mock()
        self.namespace['os'] = SimpleNamespace(fstat=opened, stat=named, path=os.path, geteuid=lambda: 1000)
        check = self.namespace['_directory_identity']
        for own, alternate, valid_case in (
            ({}, {}, True), ({'st_uid': 0}, {}, True),
            ({'st_uid': 65534, 'st_mode': stat.S_IFDIR | 0o1777}, {}, True),
            ({}, {'st_ino': 5}, False), ({}, {'st_mode': stat.S_IFREG}, False),
            ({'st_uid': 1001}, {}, False), ({'st_mode': stat.S_IFDIR | 0o770}, {}, False),
        ):
            with self.subTest(own=own, alternate=alternate):
                opened.return_value = SimpleNamespace(**{**valid, **own})
                named.return_value = SimpleNamespace(**{**valid, **alternate})
                expectation = nullcontext() if valid_case else self.assertRaisesRegex(ValueError, 'unsafe recovery')
                with expectation:
                    check(81, 80, 'state')
        named.assert_called_with('state', dir_fd=80, follow_symlinks=False)

    def test_directory_walk_pins_components_and_syncs_pinned_parent_entries_in_reverse_order(self):
        open_directory = Mock(side_effect=[80, 81, 82, 83])
        sync, close, verify = Mock(), Mock(), Mock()
        final = SimpleNamespace(st_uid=1000, st_mode=stat.S_IFDIR | 0o700)
        fstat = Mock(return_value=final)
        self.namespace.update(os=SimpleNamespace(open=open_directory, fsync=sync, close=close,
                              fstat=fstat, geteuid=lambda: 1000, path=os.path), _directory_identity=verify)
        walk = self.namespace['receipt_directory']
        for invalid in ('relative', '/state/../alias', '/'):
            with self.subTest(path=invalid), self.assertRaisesRegex(ValueError, 'invalid recovery state'):
                with walk(invalid):
                    self.fail('invalid path returned a directory')
        open_directory.assert_not_called()
        flags = self.namespace['DIRECTORY_FLAGS']
        with walk('/state/child', sync_ancestors=True) as directory:
            self.assertEqual(directory, 83)
            self.assertEqual(open_directory.call_args_list, [
                call('/', flags), call('state', flags, dir_fd=80),
                call('child', flags, dir_fd=81), call('worktrees', flags, dir_fd=82),
            ])
            self.assertEqual(sync.call_args_list, [call(82), call(81), call(80)])
            descent = [call(81, 80, 'state'), call(82, 81, 'child'), call(83, 82, 'worktrees')]
            self.assertEqual(verify.call_args_list, [*descent, *reversed(descent)])
            close.assert_not_called()
        self.assertEqual(close.call_args_list, [call(83), call(82), call(81), call(80)])
        open_directory.side_effect = [80, 81, 82, 83]
        sync.reset_mock()
        close.reset_mock()
        with walk('/state/child') as directory:
            self.assertEqual(directory, 83)
        sync.assert_not_called()
        self.assertEqual(close.call_args_list, [call(83), call(82), call(81), call(80)])
        open_directory.side_effect = [80, 81, FileNotFoundError()]
        close.reset_mock()
        with walk('/state/child') as directory:
            self.assertIsNone(directory)
        self.assertEqual(close.call_args_list, [call(81), call(80)])
        for bad in (SimpleNamespace(st_uid=1001, st_mode=final.st_mode),
                    SimpleNamespace(st_uid=1000, st_mode=stat.S_IFDIR | 0o750)):
            with self.subTest(stat=bad):
                open_directory.side_effect = [80, 81, 82]
                fstat.return_value = bad
                close.reset_mock()
                with self.assertRaisesRegex(ValueError, 'directory is not private'):
                    with walk('/state'):
                        self.fail('unsafe directory was returned')
                self.assertEqual(close.call_args_list, [call(82), call(81), call(80)])

    def test_receipt_readback_checks_opened_metadata_and_the_exact_byte_count(self):
        original = {'st_dev': 2, 'st_ino': 4, 'st_mode': stat.S_IFREG | 0o600, 'st_uid': 1000,
                    'st_nlink': 1, 'st_size': len(INTENT)}
        get_opened, get_named, open_source = Mock(), Mock(), Mock()
        self.namespace['os'] = SimpleNamespace(open=Mock(return_value=81), fdopen=open_source,
                                               fstat=get_opened, stat=get_named, path=os.path,
                                               O_RDONLY=os.O_RDONLY, O_NOFOLLOW=os.O_NOFOLLOW,
                                               O_NONBLOCK=os.O_NONBLOCK, O_CLOEXEC=os.O_CLOEXEC,
                                               geteuid=lambda: 1000)
        read = self.namespace['_read_entry']
        for changed, named, data, error in (
            ({}, {}, INTENT, None),
            ({'st_mode': stat.S_IFIFO | 0o600}, {}, INTENT, 'unsafe'),
            ({'st_uid': 1001}, {}, INTENT, 'unsafe'),
            ({'st_mode': stat.S_IFREG | 0o644}, {}, INTENT, 'unsafe'),
            ({'st_nlink': 2}, {}, INTENT, 'unsafe'),
            ({}, {'st_ino': 5}, INTENT, 'unsafe'),
            ({'st_size': 257}, {}, INTENT, 'unsafe'),
            ({}, {}, INTENT[:-1], 'changed during readback'),
        ):
            with self.subTest(changed=changed, named=named, error=error):
                get_opened.return_value = SimpleNamespace(**{**original, **changed})
                get_named.return_value = SimpleNamespace(**{**original, **named})
                stream = BytesIO(data)
                open_source.return_value = stream
                if error:
                    with self.assertRaisesRegex(ValueError, error):
                        read(80, RECEIPT)
                else:
                    self.assertEqual(read(80, RECEIPT), (INTENT, get_opened.return_value))
                self.assertTrue(stream.closed)
        get_named.assert_called_with(RECEIPT, dir_fd=80, follow_symlinks=False)

    def test_scratch_receipt_intent_bind_and_clear_verify_the_bytes_and_identity(self):
        check = self.namespace['_check']
        publish = self.namespace['_publish']
        apply = self.namespace['_apply_bound_action']
        self.namespace['secrets'] = SimpleNamespace(token_hex=lambda size: '0' * (size * 2))
        result = Mock(return_value=7)
        self.namespace['_podman_result'] = result
        self.assertEqual(check(None, 'demo'), 0)
        with TemporaryDirectory() as path:
            scratch = Path(path)
            directory = os.open(scratch, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                self.assertEqual(check(directory, '*'), 0)
                self.assertEqual(check(directory, 'demo'), 0)
                publish(directory, RECEIPT, INTENT, None)
                self.assertEqual(check(directory, '*'), 1)
                self.assertEqual(check(directory, 'demo'), 1)
                self.assertEqual((scratch / RECEIPT).read_bytes(), INTENT)
                self.assertEqual(apply(directory, RECEIPT, INTENT, TOKEN, 'bind', [POD]), 0)
                self.assertEqual((scratch / RECEIPT).read_bytes(), BOUND)
                self.assertEqual(sorted(child.name for child in scratch.iterdir()), [RECEIPT])
                for mode, args, message in (
                    ('bind', [], 'invalid recovery pod identity'),
                    ('bind', ['bad'], 'invalid recovery pod identity'),
                    ('bind', [POD, 'surplus'], 'invalid recovery action'),
                    ('run', [POD, 'pod', SIDECAR], 'removal target does not match'),
                    ('clear', [SIDECAR], 'failed exact readback'),
                ):
                    with self.subTest(mode=mode, args=args), self.assertRaisesRegex(ValueError, message):
                        apply(directory, RECEIPT, INTENT, TOKEN, mode, args)
                result.assert_not_called()
                self.assertEqual(apply(directory, RECEIPT, INTENT, TOKEN, 'run', [POD, 'sidecar', SIDECAR]), 7)
                result.assert_called_once_with('sidecar', SIDECAR, TOKEN)
                other = (scratch / RECEIPT).stat()
                self.namespace['_verify_entry'](directory, RECEIPT, BOUND, other)
                with self.assertRaisesRegex(ValueError, 'failed exact readback'):
                    self.namespace['_verify_entry'](
                        directory, RECEIPT, BOUND, SimpleNamespace(st_dev=other.st_dev, st_ino=other.st_ino + 1))
                self.assertEqual(apply(directory, RECEIPT, INTENT, TOKEN, 'clear', [POD]), 0)
                self.assertEqual(list(scratch.iterdir()), [])
            finally:
                os.close(directory)

    def test_trusted_podman_uses_only_the_fixed_path_and_synthetic_metadata(self):
        directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        regular = SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=0)
        lstat, observed, access = Mock(return_value=directory), Mock(return_value=regular), Mock(return_value=True)
        self.namespace['Path'] = Mock(return_value=SimpleNamespace(parents=[SimpleNamespace(lstat=lstat)]))
        self.namespace['os'] = SimpleNamespace(stat=observed, access=access, X_OK=os.X_OK)
        path = self.namespace['_trusted_podman']
        self.assertEqual(path(), '/usr/bin/podman')
        observed.assert_called_once_with('/usr/bin/podman', follow_symlinks=False)
        access.assert_called_once_with('/usr/bin/podman', os.X_OK)
        lstat.return_value = SimpleNamespace(st_mode=stat.S_IFLNK, st_uid=0)
        observed.reset_mock()
        with self.assertRaisesRegex(ValueError, 'unsafe host Podman directory'):
            path()
        observed.assert_not_called()
        lstat.return_value = directory
        access.return_value = False
        with self.assertRaisesRegex(ValueError, 'unsafe host Podman executable'):
            path()

    def test_failed_receipt_replacement_removes_only_the_temporary_scratch_entry(self):
        self.namespace['secrets'] = SimpleNamespace(token_hex=lambda size: '0' * (size * 2))
        publish = self.namespace['_publish']
        with TemporaryDirectory() as path:
            scratch = Path(path)
            descriptor = os.open(scratch, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                publish(descriptor, RECEIPT, INTENT, None)
                operations = SimpleNamespace(**vars(os))
                operations.replace = Mock(side_effect=PermissionError('replacement refused'))
                self.namespace['os'] = operations
                with self.assertRaisesRegex(PermissionError, 'replacement refused'):
                    publish(descriptor, RECEIPT, BOUND, INTENT)
                operations.replace.assert_called_once_with(
                    '.launch-rollback-' + '0' * 32, RECEIPT,
                    src_dir_fd=descriptor, dst_dir_fd=descriptor)
                self.assertEqual((scratch / RECEIPT).read_bytes(), INTENT)
                self.assertEqual([entry.name for entry in scratch.iterdir()], [RECEIPT])
            finally:
                os.close(descriptor)

    def test_fake_podman_command_uses_fixed_launcher_timeout_and_config(self):
        self.namespace['_trusted_podman'] = Mock(return_value='/usr/bin/podman')
        self.namespace['os'] = SimpleNamespace(environ={'PATH': '/fixture', 'LC_ALL': 'C'})
        self.assertIs(self.namespace['_host_podman'](['pod', 'exists', '--', POD], 'out'),
                      self.runner.return_value)
        self.runner.assert_called_once_with(
            ['/usr/bin/timeout', '--kill-after=1s', '8s', '/usr/bin/podman', '--remote=false',
             'pod', 'exists', '--', POD], stdin=subprocess.DEVNULL, stdout='out', check=False,
            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})

    def test_probe_and_cleanup_adapters_keep_validated_arguments_and_normalize_status(self):
        run = Mock(return_value=SimpleNamespace(returncode=5))
        self.namespace['_host_podman'] = run
        probe, cleanup = self.namespace['_read_probe'], self.namespace['_podman_result']
        with self.assertRaisesRegex(ValueError, 'invalid cleanup probe'):
            probe('unknown', POD)
        with self.assertRaisesRegex(ValueError, 'invalid cleanup probe'):
            probe('pod', 'bad')
        with self.assertRaisesRegex(ValueError, 'invalid cleanup identity'):
            cleanup('pod', 'bad', TOKEN)
        with self.assertRaisesRegex(ValueError, 'invalid cleanup command'):
            cleanup('unknown', POD, TOKEN)
        run.assert_not_called()
        self.assertEqual(probe('pod', POD), 5)
        run.assert_called_once_with(['pod', 'inspect', '--format', '{{json .}}', '--', POD], None)
        run.reset_mock()
        self.assertEqual(probe('sidecar-list', SIDECAR), 5)
        run.assert_called_once_with(['ps', '-a', '--no-trunc', '--format', 'json', '--filter',
                                    f'id=^{SIDECAR}$'], None)
        out = StringIO()
        with redirect_stdout(out):
            for command, target, arguments in (
                ('sidecar', SIDECAR, ['rm', '-f', '--filter', f'id=^{SIDECAR}$', '--filter', f'label=oc.launch={TOKEN}']),
                ('pod', POD, ['pod', 'rm', '--', POD]), ('exists', POD, ['pod', 'exists', '--', POD]),
            ):
                run.reset_mock()
                self.assertEqual(cleanup(command, target, TOKEN), 0)
                run.assert_called_once_with(arguments, subprocess.DEVNULL)
                run.return_value = SimpleNamespace(returncode=-15)
        self.assertEqual(out.getvalue(), 'COMPLETE 5\nCOMPLETE 143\nCOMPLETE 143\n')

    def test_main_dispatch_uses_verified_intent_and_refuses_invalid_requests(self):
        directory = Mock(return_value=nullcontext(80))
        check, publish, apply, probe = Mock(return_value=4), Mock(), Mock(return_value=5), Mock(return_value=6)
        self.namespace.update(receipt_directory=directory, _check=check, _publish=publish,
                              _apply_bound_action=apply, _read_probe=probe)
        main = self.namespace['main']
        self.assertEqual(main(['probe', 'pod', POD]), 6)
        probe.assert_called_once_with('pod', POD)
        for args, message in (
            (['check', '/fixture', 'BAD'], 'invalid recovery instance'),
            (['intent', '/fixture', 'demo', 'oc-other', TOKEN], 'invalid recovery intent'),
            (['intent', '/fixture', 'demo', 'oc-demo', 'bad'], 'invalid recovery intent'),
        ):
            with self.subTest(args=args), self.assertRaisesRegex(ValueError, message):
                main(args)
        directory.assert_not_called()
        self.assertEqual(main(['check', '/fixture', '*']), 4)
        directory.assert_called_once_with('/fixture')
        check.assert_called_once_with(80, '*')
        directory.reset_mock()
        self.assertEqual(main(['intent', '/fixture', 'demo', 'oc-demo', TOKEN]), 0)
        directory.assert_called_once_with('/fixture', sync_ancestors=True)
        publish.assert_called_once_with(80, RECEIPT, INTENT, None)
        self.assertEqual(main(['clear', '/fixture', 'demo', 'oc-demo', TOKEN, POD]), 5)
        apply.assert_called_once_with(80, RECEIPT, INTENT, TOKEN, 'clear', [POD])
        self.assertEqual(main(['intent', '/fixture', 'default', 'oc', TOKEN]), 0)
        publish.assert_called_with(80, 'default.launch-rollback', f'1 default oc {TOKEN}\n'.encode('ascii'), None)
        directory.return_value = nullcontext(None)
        with self.assertRaisesRegex(ValueError, 'recovery state is missing'):
            main(['intent', '/fixture', 'demo', 'oc-demo', TOKEN])

    def test_recovery_entry_reports_invalid_probe_without_dispatching(self):
        stderr = StringIO()
        with patch.object(sys, 'argv', [str(RECOVERY), 'probe']), redirect_stderr(stderr), \
                self.assertRaises(SystemExit) as stopped:
            runpy.run_path(str(RECOVERY), run_name='__main__')
        self.assertEqual(stopped.exception.code, 2)
        self.assertEqual(stderr.getvalue(), 'could not verify launch recovery state: invalid cleanup probe\n')


class RunnerTest(unittest.TestCase):
    def setUp(self):
        self.namespace = script_globals(RUNNER)
        self.spawn = Mock()
        self.environment = {}
        self.streams = SimpleNamespace(argv=[str(RUNNER), '--arg'], stderr=StringIO())
        self.namespace.update(os=SimpleNamespace(environ=self.environment), sys=self.streams,
                              fcntl=SimpleNamespace(), signal=SimpleNamespace(),
                              subprocess=SimpleNamespace(Popen=self.spawn))

    def test_reaping_stops_on_no_exited_child_or_no_children(self):
        wait = Mock(side_effect=[(901, 0), (0, 0), ChildProcessError()])
        self.namespace['os'] = SimpleNamespace(waitpid=wait, WNOHANG=os.WNOHANG)
        self.namespace['reap_exited_children']()
        self.namespace['reap_exited_children']()
        self.assertEqual(wait.call_args_list, [call(-1, os.WNOHANG | self.namespace['WAIT_ALL_CHILDREN'])] * 3)

    def test_snapshot_retries_a_short_write_and_refuses_zero_progress(self):
        data = Mock(side_effect=[2, 4, 0])
        self.namespace['os'] = SimpleNamespace(write=data)
        write = self.namespace['_write_all']
        write(90, b'abcdef')
        self.assertEqual(data.call_args_list, [call(90, b'abcdef'), call(90, b'cdef')])
        with self.assertRaisesRegex(OSError, 'short write'):
            write(90, b'ab')

    def test_volume_path_opens_each_component_and_cleans_up_owned_descriptors(self):
        types = {'st_mode': stat.S_IFREG | 0o700, 'st_size': 5}
        open_path, close, fstat = Mock(), Mock(), Mock()
        defaults = {name: getattr(os, name) for name in (
            'O_RDONLY', 'O_DIRECTORY', 'O_NOFOLLOW', 'O_CLOEXEC', 'O_NONBLOCK')}
        self.namespace['os'] = SimpleNamespace(**defaults, open=open_path, close=close, fstat=fstat)
        open_binary = self.namespace['_open_volume_binary']
        fstat.return_value = SimpleNamespace(**types)
        open_path.side_effect = [80, 81, 82, 83]
        self.assertEqual(open_binary('/fixture'), 83)
        parents = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        binary = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        self.assertEqual(open_path.call_args_list, [
            call('/fixture', parents), call('.opencode', parents, dir_fd=80),
            call('bin', parents, dir_fd=81), call('opencode', binary, dir_fd=82),
        ])
        self.assertEqual(close.call_args_list, [call(82), call(81), call(80)])
        open_path.side_effect = [80, 81, FileNotFoundError()]
        close.reset_mock()
        with self.assertRaises(FileNotFoundError):
            open_binary('/fixture')
        self.assertEqual(close.call_args_list, [call(81), call(80)])
        for fields, message in (({'st_mode': stat.S_IFDIR}, 'executable regular file'),
                                ({'st_mode': stat.S_IFREG | 0o600}, 'executable regular file'),
                                ({'st_size': 0}, 'invalid size'),
                                ({'st_size': self.namespace['MAX_BINARY'] + 1}, 'invalid size')):
            with self.subTest(fields=fields):
                close.reset_mock()
                open_path.side_effect = [80, 81, 82, 83]
                fstat.return_value = SimpleNamespace(**{**types, **fields})
                with self.assertRaisesRegex(ValueError, message):
                    open_binary('/fixture')
                self.assertEqual(close.call_args_list, [call(82), call(81), call(80), call(83)])

    def test_snapshot_copies_and_checks_exact_bytes_then_seals_before_handoff(self):
        data = b'test bytes'
        source = Mock(return_value=80)
        self.namespace['_open_volume_binary'] = source
        self.namespace['_write_all'] = Mock()
        self.namespace['MAX_BINARY'] = len(data)
        digest = sha256(data).hexdigest()
        for chunks, expected, error in (
            ([data[:4], data[4:], b''], digest, None),
            ([b''], digest, 'digest does not match'),
            ([data, b'x'], digest, 'exceeds size limit'),
            ([data, b''], sha256(b'other').hexdigest(), 'digest does not match'),
        ):
            with self.subTest(error=error):
                create, read, seek, mode, close, seal = (
                    Mock(return_value=81), Mock(side_effect=chunks), Mock(), Mock(), Mock(), Mock())
                self.namespace['os'] = SimpleNamespace(memfd_create=create, read=read, close=close,
                                                       lseek=seek, fchmod=mode, SEEK_SET=os.SEEK_SET)
                self.namespace['fcntl'] = SimpleNamespace(fcntl=seal)
                copy = self.namespace['_load_verified_memfd']
                if error:
                    with self.assertRaisesRegex(ValueError, error):
                        copy('/fixture', expected)
                    self.assertEqual(close.call_args_list, [call(80), call(81)])
                    seek.assert_not_called()
                    mode.assert_not_called()
                    seal.assert_not_called()
                else:
                    self.assertEqual(copy('/fixture', expected), 81)
                    self.assertEqual(self.namespace['_write_all'].call_args_list,
                                     [call(81, data[:4]), call(81, data[4:])])
                    seek.assert_called_once_with(81, 0, os.SEEK_SET)
                    mode.assert_called_once_with(81, 0o700)
                    seal.assert_called_once_with(81, self.namespace['F_ADD_SEALS'], self.namespace['SEAL_IMMUTABLE'])
                    close.assert_called_once_with(80)
                create.assert_called_once_with('opencode-verified', self.namespace['MFD_ALLOW_SEALING'])
        close = Mock()
        self.namespace['os'] = SimpleNamespace(memfd_create=Mock(side_effect=OSError('unavailable')), close=close)
        with self.assertRaisesRegex(OSError, 'unavailable'):
            self.namespace['_load_verified_memfd']('/fixture', digest)
        close.assert_called_once_with(80)

    def test_baked_and_compat_binary_resolvers_use_exact_paths_and_modes(self):
        fixed = self.namespace['BAKED_OPENCODE']
        metadata = Mock(return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o755))
        access = Mock(return_value=True)
        self.namespace['os'] = SimpleNamespace(path=os.path, lstat=metadata, access=access, X_OK=os.X_OK)
        resolve = self.namespace['_resolve_baked_binary']
        self.assertEqual(resolve(), fixed)
        metadata.assert_called_once_with(fixed)
        metadata.return_value = SimpleNamespace(st_mode=stat.S_IFREG | 0o644)
        with self.assertRaisesRegex(ValueError, 'executable regular file'):
            resolve()
        self.namespace['BAKED_OPENCODE'] = 'relative'
        metadata.reset_mock()
        with self.assertRaisesRegex(ValueError, 'path must be absolute'):
            resolve()
        metadata.assert_not_called()
        self.namespace['_resolve_baked_binary'] = Mock(return_value=fixed)
        compat = self.namespace['_resolve_volume_compat_binary']
        with TemporaryDirectory() as scratch:
            binary = Path(scratch) / '.opencode/bin/opencode'
            binary.parent.mkdir(parents=True)
            self.assertEqual(compat(scratch), fixed)
            access.assert_not_called()
            actual = Path(scratch) / 'actual'
            actual.touch()
            binary.symlink_to(actual)
            self.assertEqual(compat(scratch), fixed)
            access.assert_not_called()
            binary.unlink()
            binary.touch(mode=0o700)
            self.assertEqual(compat(scratch), str(binary))
            access.assert_called_once_with(binary, os.X_OK)
            access.return_value = False
            self.assertEqual(compat(scratch), fixed)

    def test_spawn_validates_selector_and_attempts_only_the_selected_path(self):
        baked, volume = Mock(return_value='/baked'), Mock(return_value='/fixture/opencode')
        snapshot, close = Mock(return_value=81), Mock()
        self.namespace.update(_resolve_baked_binary=baked, _resolve_volume_compat_binary=volume,
                              _load_verified_memfd=snapshot)
        self.namespace['os'].close = close
        spawn = self.namespace['_spawn_opencode']
        digest_key, volume_key = 'OC_OPENCODE_EXPECTED_SHA256', 'OC_OPENCODE_USE_VOLUME'
        for variables, message in (({digest_key: POD, volume_key: '1'}, 'cannot both be set'),
                                   ({digest_key: 'wrong'}, 'lowercase hex digest'),
                                   ({volume_key: 'true'}, 'must be 1 or unset')):
            self.environment.clear()
            self.environment.update(variables)
            with self.subTest(variables=variables), self.assertRaisesRegex(ValueError, message):
                spawn(['--help'])
        self.spawn.assert_not_called()
        baked.assert_not_called()
        volume.assert_not_called()
        snapshot.assert_not_called()
        self.environment.clear()
        self.assertIs(spawn(['--help']), self.spawn.return_value)
        self.spawn.assert_called_once_with(['/baked', '--help'])
        self.environment.update({volume_key: '1', 'HOME': '/fixture'})
        self.spawn.reset_mock()
        self.assertIs(spawn(['--help']), self.spawn.return_value)
        volume.assert_called_once_with('/fixture')
        self.spawn.assert_called_once_with(['/fixture/opencode', '--help'])
        self.environment.clear()
        self.environment[digest_key] = POD
        close.assert_not_called()
        self.assertIs(spawn(['--help']), self.spawn.return_value)
        snapshot.assert_called_once_with('/root', POD)
        self.spawn.assert_called_with(['opencode', '--help'], executable='/proc/self/fd/81', pass_fds=(81,))
        close.assert_called_once_with(81)
        close.reset_mock()
        self.spawn.side_effect = OSError('spawn failed')
        with self.assertRaisesRegex(OSError, 'spawn failed'):
            spawn([])
        close.assert_called_once_with(81)

    def fake_signal_calls(self, register, deliver):
        self.namespace['signal'] = SimpleNamespace(signal=register, pidfd_send_signal=deliver,
                                                   SIGTERM=signal.SIGTERM, SIGINT=signal.SIGINT, SIGHUP=signal.SIGHUP)

    def test_main_queues_early_signals_and_forwards_later_signals_to_the_same_child(self):
        for rc, expected in ((9, 9), (-signal.SIGTERM, 143)):
            with self.subTest(rc=rc):
                handlers = {}
                child = SimpleNamespace(pid=901, returncode=None)
                deliver = Mock(side_effect=[None, ProcessLookupError()])
                self.fake_signal_calls(Mock(side_effect=handlers.__setitem__), deliver)

                def start(argv):
                    self.assertEqual(argv, ['--arg'])
                    handlers[signal.SIGINT](signal.SIGINT, None)
                    deliver.assert_not_called()
                    return child

                def unrelated():
                    handlers[signal.SIGHUP](signal.SIGHUP, None)
                    return 900, 0

                records = iter((unrelated, lambda: (901, 25)))
                wait = Mock(side_effect=lambda *_args: next(records)())
                opened, closed, converted, reap = Mock(return_value=82), Mock(), Mock(return_value=rc), Mock()
                self.namespace.update(
                    os=SimpleNamespace(environ=self.environment, pidfd_open=opened, waitpid=wait,
                                       waitstatus_to_exitcode=converted, close=closed),
                    _spawn_opencode=start, reap_exited_children=reap,
                )
                self.assertEqual(self.namespace['main'](), expected)
                self.assertEqual(set(handlers), {signal.SIGINT, signal.SIGHUP, signal.SIGTERM})
                opened.assert_called_once_with(901)
                self.assertEqual(deliver.call_args_list, [call(82, signal.SIGINT), call(82, signal.SIGHUP)])
                self.assertEqual(wait.call_args_list, [call(-1, self.namespace['WAIT_ALL_CHILDREN'])] * 2)
                converted.assert_called_once_with(25)
                closed.assert_called_once_with(82)
                reap.assert_called_once_with()

    def test_opencode_starts_without_its_key_that_suspends_the_terminal(self):
        """A setting from outside doesn't bring the key back. The three ways to choose the program share this start."""
        setting = 'OPENCODE_CLI_CONFIG_CONTENT'
        self.fake_signal_calls(Mock(), Mock())
        self.environment[setting] = '{"keybinds":{"terminal.suspend":"ctrl+z"}}'
        seen = []

        def start(_argv):
            seen.append(json.loads(self.environment[setting]))
            raise OSError('unavailable')
        self.namespace['_spawn_opencode'] = start
        self.assertEqual(self.namespace['main'](), 127)
        self.assertEqual(seen, [{'keybinds': {'terminal.suspend': 'none'}}])

    def test_main_reports_spawn_failure_without_a_pidfd_or_wait(self):
        self.fake_signal_calls(Mock(), Mock())
        for problem, code in ((ValueError('invalid selection'), 126), (OSError('unavailable'), 127)):
            self.namespace['_spawn_opencode'] = Mock(side_effect=problem)
            self.assertEqual(self.namespace['main'](), code)
            self.assertTrue(self.streams.stderr.getvalue().endswith(f'cannot start OpenCode: {problem}\n'))

    def test_runner_entry_refuses_conflicting_selectors_before_a_fake_spawn(self):
        stderr = StringIO()
        conflicting = {'OC_OPENCODE_EXPECTED_SHA256': POD, 'OC_OPENCODE_USE_VOLUME': '1'}
        with patch.dict(os.environ, conflicting), patch.object(sys, 'argv', [str(RUNNER)]), \
                patch.object(signal, 'signal'), redirect_stderr(stderr), \
                patch.object(subprocess, 'Popen', side_effect=AssertionError('unqualified spawn')) as spawn, \
                self.assertRaises(SystemExit) as stopped:
            runpy.run_path(str(RUNNER), run_name='__main__')
        spawn.assert_not_called()
        self.assertEqual(stopped.exception.code, 126)
        self.assertIn('cannot both be set', stderr.getvalue())
