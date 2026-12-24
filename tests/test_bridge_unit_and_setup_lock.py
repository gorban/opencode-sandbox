"""Exercise the host bridge record checker and lock holder with offline fixtures."""

from contextlib import nullcontext, redirect_stderr, redirect_stdout
import fcntl
from io import StringIO
import os
from pathlib import Path
import runpy
import shlex
import signal
import stat
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch


ROOT = Path(__file__).resolve().parents[1]
UNIT = ROOT / 'oc-bridge-unit.py'
LOCK = ROOT / 'oc-setup-lock.py'


def script_globals(path):
    return runpy.run_path(str(path))['main'].__globals__


def record(**fields):
    return ''.join(f'{key}={value}\n' for key, value in fields.items())


def command(path, *args):
    return '{ path=' + shlex.quote(path) + ' ; argv[]=' + shlex.join([path, *args]) + ' ; ignore_errors=no ; }'


class BridgeRecordTest(unittest.TestCase):
    def setUp(self):
        self.namespace = script_globals(UNIT)
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.units = self.root / 'units'
        self.units.mkdir()
        self.runner = self.root / 'runner with spaces'
        self.sandbox = self.root / 'sandbox'
        self.stage = self.root / 'stage'
        self.caller_stage = self.root / 'caller stage'
        self.drop_in = self.namespace['FEDORA_DROP_IN']
        self.drop_in_stat = Mock(return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0))

        def realpath(path):
            candidate = Path(path)
            if candidate == Path('/usr/bin/sleep'):
                return path
            if not candidate.is_relative_to(self.root):
                raise AssertionError(f'unexpected path resolution: {path}')
            return os.path.realpath(path)

        self.namespace['os'] = SimpleNamespace(path=SimpleNamespace(realpath=realpath), stat=self.drop_in_stat)

    def check_unit(self, name, phase, raw, *, units=None, caller_units=None,
                   runner=None, caller_runner=None, sandbox=None, stage=None, caller_stage=None):
        output = StringIO()
        with redirect_stdout(output):
            self.namespace['check_unit'](
                raw, name,
                str(self.units if units is None else units),
                str(self.units if caller_units is None else caller_units),
                str(self.runner if runner is None else runner),
                str(self.runner if caller_runner is None else caller_runner),
                str(self.sandbox if sandbox is None else sandbox),
                str(self.stage if stage is None else stage),
                str(self.caller_stage if caller_stage is None else caller_stage),
                phase,
            )
        return output.getvalue()

    def properties(self, name, **overrides):
        return record(**{'Id': name, 'LoadState': 'loaded', 'ActiveState': 'inactive', 'Job': '',
                         'FragmentPath': self.units / name, 'DropInPaths': '', 'Triggers': '',
                         'TriggeredBy': '', 'WantedBy': '', 'RequiredBy': '', 'UpheldBy': '', **overrides})

    def service(self, **overrides):
        return self.properties('oc-bridge.service', **{'TriggeredBy': 'oc-bridge.path oc-bridge.timer',
                               'Type': 'oneshot', 'ExecStart': command(str(self.runner)), 'Environment':
                                   shlex.join([f'OC_SB={self.sandbox}', f'OC_BRIDGE_STAGE={self.caller_stage}']),
                               **overrides})

    def test_properties_refuse_unknown_duplicate_and_non_assignment_records(self):
        props = self.namespace['properties']
        self.assertEqual(props('Id=a\nJob=\n', {'Id', 'Job'}), {'Id': 'a', 'Job': ''})
        for raw in ('bad', 'Unknown=1', 'Id=a\nId=b\n'):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, 'did not verify'):
                props(raw, {'Id'})

    def test_command_and_environment_accept_expected_real_paths_and_exact_arguments(self):
        runner_alias = self.root / 'alias'
        runner_alias.symlink_to(self.runner)
        verify = self.namespace['one_command']
        verify(command(str(self.runner), '1'), [str(runner_alias), '1'])
        for raw in ('invalid', command(str(self.runner), '1') + ' }',
                    command(str(self.runner)).replace('ignore_errors=no', 'ignore_errors=yes'),
                    command(str(self.runner)), command(str(self.root / 'wrong'), '1'),
                    command(str(self.runner), '2')):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, 'did not verify'):
                verify(raw, [str(runner_alias), '1'])
        env = self.namespace['check_environment']
        accepted = shlex.join([f'OC_SB={self.sandbox}', f'OC_BRIDGE_STAGE={self.caller_stage}'])
        env(accepted, str(self.sandbox), str(self.stage), str(self.caller_stage))
        for raw in (accepted + ' BROKEN', accepted + ' OC_UNKNOWN=1', accepted + ' OC_SB=x',
                    f'OC_SB={self.sandbox}', f'OC_BRIDGE_STAGE={self.stage}'):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, 'did not verify'):
                env(raw, str(self.sandbox), str(self.stage), str(self.caller_stage))

    def test_service_accepts_only_the_pinned_drop_in_and_expected_prestart_when_disarmed(self):
        self.assertEqual(self.check_unit('oc-bridge.service', 'existing', self.service()),
                         'LoadState=loaded\nActiveState=inactive\nJob=\n')
        self.drop_in_stat.assert_not_called()
        valid = self.service(DropInPaths=self.drop_in, ExecStartPre=command('/usr/bin/sleep', '1'))
        self.assertEqual(self.check_unit('oc-bridge.service', 'disarmed', valid),
                         'LoadState=loaded\nActiveState=inactive\nJob=\n')
        self.drop_in_stat.assert_called_once_with(self.drop_in, follow_symlinks=False)
        for fields, phase in (
            ({'Type': 'notify'}, 'existing'), ({'TriggeredBy': 'other.timer'}, 'existing'),
            ({'WantedBy': 'default.target'}, 'existing'), ({'DropInPaths': str(self.root / 'other')}, 'existing'),
            ({'ExecStop': 'some hook'}, 'existing'), ({'ExecStartPre': command('/usr/bin/sleep', '1')}, 'replacement'),
        ):
            with self.subTest(fields=fields, phase=phase), self.assertRaisesRegex(ValueError, 'did not verify'):
                self.check_unit('oc-bridge.service', phase, self.service(**fields))
        for mode, owner in ((stat.S_IFDIR | 0o755, 0), (stat.S_IFREG | 0o644, 1), (stat.S_IFREG | 0o664, 0)):
            self.drop_in_stat.return_value = SimpleNamespace(st_mode=mode, st_uid=owner)
            with self.subTest(mode=mode, owner=owner), self.assertRaisesRegex(ValueError, 'did not verify'):
                self.check_unit('oc-bridge.service', 'existing', valid)

    def test_service_accepts_linked_home_runner_and_rejects_foreign_or_sandbox_aliases(self):
        real_home = self.root / 'var-home' / 'u'
        sym_parent = self.root / 'home'
        sym_parent.symlink_to(self.root / 'var-home')
        sym_home = sym_parent / 'u'
        real_units = real_home / '.config' / 'systemd' / 'user'
        caller_units = sym_home / '.config' / 'systemd' / 'user'
        real_bin = real_home / '.local' / 'bin'
        real_stage = real_home / '.local' / 'share' / 'oc-sandbox' / 'bridge-stage'
        real_sandbox = real_home / 'opencode-sandbox'
        for directory in (real_units, real_bin, real_stage, real_sandbox):
            directory.mkdir(parents=True)
        real_runner = real_bin / 'oc-bridge'
        real_runner.write_text('#!/usr/bin/python3\n', encoding='ascii')
        caller_runner = sym_home / '.local' / 'bin' / 'oc-bridge'
        caller_sandbox = sym_home / 'opencode-sandbox'

        def make_service(exec_start, sandbox_env=real_sandbox):
            return self.properties(
                'oc-bridge.service',
                FragmentPath=caller_units / 'oc-bridge.service',
                TriggeredBy='oc-bridge.timer',
                Type='oneshot',
                ExecStart=exec_start,
                Environment=shlex.join([f'OC_SB={sandbox_env}', f'OC_BRIDGE_STAGE={real_stage}']),
            )

        for observed_runner, sandbox_env in (
            (caller_runner, real_sandbox),
            (real_runner, real_sandbox),
            (caller_runner, caller_sandbox),
        ):
            with self.subTest(observed_runner=observed_runner, sandbox_env=sandbox_env):
                self.assertEqual(
                    self.check_unit(
                        'oc-bridge.service', 'replacement',
                        make_service(command(str(observed_runner)), sandbox_env=sandbox_env),
                        units=real_units, caller_units=caller_units,
                        runner=real_runner, caller_runner=caller_runner,
                        sandbox=caller_sandbox, stage=real_stage, caller_stage=real_stage,
                    ),
                    'LoadState=loaded\nActiveState=inactive\nJob=\n',
                )

        sandbox_link = real_sandbox / 'oc-bridge'
        sandbox_link.symlink_to(real_runner)
        other_dir = self.root / 'other-bin'
        other_dir.mkdir()
        same_name_other_dir = other_dir / 'oc-bridge'
        same_name_other_dir.write_text('#!/usr/bin/python3\n', encoding='ascii')
        foreign_runner = self.root / 'foreign' / 'other-runner'

        mismatched_argv = (
            '{ path=' + shlex.quote(str(caller_runner))
            + ' ; argv[]=' + shlex.join([str(sandbox_link)]) + ' ; ignore_errors=no ; }'
        )
        for label, bad_exec in (
            ('foreign runner', command(str(foreign_runner))),
            ('same filename in another folder', command(str(same_name_other_dir))),
            ('symlink inside sandbox to real runner (real path)', command(str(sandbox_link))),
            ('symlink inside sandbox to real runner (linked home)', command(str(caller_sandbox / 'oc-bridge'))),
            ('valid path with sandbox-linked argv[0]', mismatched_argv),
        ):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, 'did not verify'):
                self.check_unit(
                    'oc-bridge.service', 'existing', make_service(bad_exec),
                    units=real_units, caller_units=caller_units,
                    runner=real_runner, caller_runner=caller_runner,
                    sandbox=caller_sandbox, stage=real_stage, caller_stage=real_stage,
                )

    def test_timer_and_path_accept_existing_or_quiescent_valid_records(self):
        timer, legacy = 'oc-bridge.timer', 'oc-bridge.path'
        absent = self.properties(timer, LoadState='not-found', FragmentPath='')
        self.assertEqual(self.check_unit(timer, 'existing', absent),
                         'LoadState=not-found\nActiveState=inactive\nJob=\n')
        for name in (timer, legacy):
            raw = self.properties(name, ActiveState='failed', Triggers='oc-bridge.service')
            self.assertEqual(self.check_unit(name, 'replacement', raw),
                             'LoadState=loaded\nActiveState=failed\nJob=\n')
        for fields, phase in (
            ({'LoadState': 'not-found', 'FragmentPath': ''}, 'replacement'),
            ({'LoadState': 'not-found', 'FragmentPath': '', 'ActiveState': 'active'}, 'disarmed'),
            ({'LoadState': 'not-found', 'FragmentPath': '', 'Triggers': 'other.service'}, 'disarmed'),
            ({'Id': 'other.timer'}, 'existing'), ({'Job': 'non-numeric'}, 'existing'),
            ({'FragmentPath': self.root / timer}, 'existing'),
            ({'Triggers': 'other.service'}, 'existing'),
            ({'Triggers': 'oc-bridge.service', 'ActiveState': 'active'}, 'replacement'),
            ({'Triggers': 'oc-bridge.service', 'WantedBy': 'default.target'}, 'disarmed'),
        ):
            with self.subTest(fields=fields, phase=phase), self.assertRaisesRegex(ValueError, 'did not verify'):
                self.check_unit(timer, phase, self.properties(timer, **fields))

    def test_activation_scan_checks_only_scratch_unit_roots_and_detects_remaining_links(self):
        raw = record(UnitPath=shlex.join([str(self.root / 'missing'), str(self.units)]))
        scan = self.namespace['check_links']
        (self.units / 'unrelated').touch()
        wants = self.units / 'default.target.wants'
        wants.mkdir()
        scan(raw, 'oc-bridge.timer')
        (wants / 'oc-bridge.timer').symlink_to(self.units / 'oc-bridge.timer')
        with self.assertRaisesRegex(ValueError, 'activation link remains'):
            scan(raw, 'oc-bridge.timer')
        for path in ('', 'relative'):
            with self.assertRaisesRegex(ValueError, 'did not verify'):
                scan(record(UnitPath=path), 'oc-bridge.timer')
        with self.assertRaisesRegex(ValueError, 'did not verify'):
            scan(raw, 'oc-bridge.service')

    def test_main_bounds_input_and_dispatches_the_exact_mode(self):
        links, unit = Mock(), Mock()
        self.namespace.update(check_links=links, check_unit=unit)
        for mode, called, other in (('links', links, unit), ('unit', unit, links)):
            stream = StringIO('Id=a\n')
            self.namespace['sys'] = SimpleNamespace(stdin=stream, argv=[str(UNIT), mode, 'fixture'])
            self.assertIsNone(self.namespace['main']())
            called.assert_called_once_with('Id=a\n', 'fixture')
            other.assert_not_called()
            called.reset_mock()
        self.namespace['sys'].stdin = StringIO('x' * 65537)
        with self.assertRaisesRegex(ValueError, 'did not verify'):
            self.namespace['main']()
        unit.assert_not_called()
        links.assert_not_called()

    def test_entry_point_refuses_an_unknown_action(self):
        with patch.object(sys, 'argv', [str(UNIT), 'unknown']), \
                patch.object(sys, 'stdin', StringIO('')), self.assertRaises(SystemExit) as stopped:
            runpy.run_path(str(UNIT), run_name='__main__')
        self.assertEqual(stopped.exception.code, 'host bridge manager state could not be verified')


class SetupLockTest(unittest.TestCase):
    def setUp(self):
        self.namespace = script_globals(LOCK)
        self.opened = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=1000, st_nlink=1,
                                      st_dev=2, st_ino=123)
        self.stdin = StringIO()
        self.stderr = StringIO()
        self.streams = SimpleNamespace(stdin=self.stdin, stderr=self.stderr, argv=[str(LOCK)])
        blocked = Mock(side_effect=AssertionError('unexpected process file open'))
        self.namespace.update(sys=self.streams, open=blocked, os=SimpleNamespace(),
                              fcntl=SimpleNamespace(), select=SimpleNamespace(),
                              signal=SimpleNamespace(), time=SimpleNamespace())

    def test_guard_record_requires_the_expected_lock_and_inode(self):
        check = self.namespace['has_guard_lock']
        valid = 'lock: 1: FLOCK ADVISORY WRITE 301 00:18:123 0 EOF\n'
        other = ['lock: short\n', valid.replace('lock:', 'noop:'),
                 valid.replace('WRITE', 'READ'), valid.replace(':123', ':124')]
        self.assertFalse(check(other, 123, 301, 'WRITE'))
        self.assertTrue(check([*other, valid], 123, 301, 'WRITE'))

    def test_descriptor_readback_requires_the_same_inode_and_valid_metadata(self):
        descriptor = SimpleNamespace(name='5', path='/fixture/fd/5')
        stat_descriptor = Mock(return_value=self.opened)
        self.namespace['os'] = SimpleNamespace(stat=stat_descriptor)
        opened = Mock(return_value=StringIO('lock: 1: FLOCK ADVISORY WRITE 301 00:18:123 0 EOF\n'))
        self.namespace['open'] = opened
        check = self.namespace['descriptor_holds_lock']
        self.assertFalse(check('/fixture', SimpleNamespace(name='other'), self.opened, 301, 'WRITE'))
        stat_descriptor.assert_not_called()
        opened.assert_not_called()
        stat_descriptor.return_value = SimpleNamespace(st_dev=2, st_ino=130)
        self.assertFalse(check('/fixture', descriptor, self.opened, 301, 'WRITE'))
        opened.assert_not_called()
        stat_descriptor.return_value = self.opened
        self.assertTrue(check('/fixture', descriptor, self.opened, 301, 'WRITE'))
        opened.assert_called_once_with('/fixture/fdinfo/5', encoding='ascii')
        opened.side_effect = FileNotFoundError('closed descriptor')
        self.assertFalse(check('/fixture', descriptor, self.opened, 301, 'WRITE'))

    def test_guard_identity_is_checked_before_walking_the_descriptor_table(self):
        owner = Mock(return_value=SimpleNamespace(st_uid=1000))
        entries = Mock(side_effect=lambda path: nullcontext(iter([path])))
        descriptor = Mock(return_value=True)
        status = Mock()
        self.namespace.update(os=SimpleNamespace(stat=owner, geteuid=lambda: 1000, scandir=entries),
                              open=status, descriptor_holds_lock=descriptor)
        check = self.namespace['guard_holds_lock']
        self.assertTrue(check(301, self.opened))
        owner.assert_called_once_with('/proc/301')
        entries.assert_called_once_with('/proc/301/fd')
        descriptor.assert_called_once_with('/proc/301', '/proc/301/fd', self.opened, 301, 'WRITE')
        status.assert_not_called()
        entries.reset_mock()
        status.return_value = StringIO('301 (guard with spaces) S 303\n')
        self.assertFalse(check(301, self.opened, mode='READ', parent=302))
        entries.assert_not_called()
        status.return_value = StringIO('301 (guard with spaces) S 302\n')
        self.assertTrue(check(301, self.opened, mode='READ', parent=302))
        self.assertEqual(status.call_args_list, [call('/proc/301/stat', encoding='ascii')] * 2)
        descriptor.assert_called_with('/proc/301', '/proc/301/fd', self.opened, 301, 'READ')
        status.side_effect = OSError('status disappeared')
        self.assertFalse(check(301, self.opened, parent=302))
        owner.return_value = SimpleNamespace(st_uid=1001)
        entries.reset_mock()
        self.assertFalse(check(301, self.opened))
        entries.assert_not_called()

    def test_lock_file_requires_ownership_mode_kind_and_current_name(self):
        observed_name = Mock(return_value=self.opened)
        get_opened = Mock(return_value=self.opened)
        self.namespace['os'] = SimpleNamespace(fstat=get_opened, stat=observed_name, geteuid=lambda: 1000)
        check = self.namespace['validate_lock_file']
        self.assertIsNone(check(71, 72, 'setup.lock'))
        get_opened.assert_called_once_with(71)
        observed_name.assert_called_once_with('setup.lock', dir_fd=72, follow_symlinks=False)
        for mismatch in ({'st_mode': stat.S_IFDIR | 0o600}, {'st_uid': 1001},
                         {'st_mode': stat.S_IFREG | 0o644}, {'st_nlink': 2}, {'st_ino': 130}):
            with self.subTest(mismatch=mismatch), self.assertRaisesRegex(ValueError, 'unsafe ownership'):
                get_opened.return_value = SimpleNamespace(**{**vars(self.opened), **mismatch})
                check(71, 72, 'setup.lock')

    def test_holder_diagnostic_requires_valid_metadata_and_live_lock_confirmation(self):
        read = Mock(return_value=b'pid=303 instance=demo guard=301\n')
        get_opened = Mock(return_value=self.opened)
        guard = Mock(return_value=True)
        self.namespace.update(os=SimpleNamespace(pread=read, fstat=get_opened), guard_holds_lock=guard)
        holder = self.namespace['setup_holder']
        self.assertEqual(holder(71), 'pid=303 instance=demo')
        guard.assert_called_once_with(301, self.opened)
        read.assert_called_once_with(71, 256, 0)
        guard.return_value = False
        self.assertIsNone(holder(71))
        guard.reset_mock()
        read.return_value = b'invalid'
        self.assertIsNone(holder(71))
        guard.assert_not_called()

    def test_wait_status_is_throttled_until_a_holder_or_enough_time_is_known(self):
        clock = Mock(side_effect=[0.5, 1.0])
        holder = Mock(return_value='pid=303 instance=demo')
        self.namespace.update(time=SimpleNamespace(monotonic=clock), setup_holder=holder)
        report = self.namespace['report_lock_wait']
        self.assertTrue(report(71, 'setup', 0.0))
        clock.assert_not_called()
        holder.assert_called_once_with(71)
        self.assertFalse(report(71, 'lifecycle', 0.0))
        self.assertTrue(report(71, 'lifecycle', 0.0))
        self.assertEqual(self.stderr.getvalue(), 'Waiting for setup (pid=303 instance=demo) to finish...\n'
                                                  'Waiting for lifecycle (holder unknown) to finish...\n')

    def test_wait_for_lock_polls_a_finite_number_of_times_and_only_announces_once(self):
        select = Mock(side_effect=[([], [], [])] * 7)
        flock = Mock(side_effect=[BlockingIOError(), BlockingIOError(), BlockingIOError(), None])
        waiting = Mock(side_effect=[False, True])
        self.namespace.update(
            select=SimpleNamespace(select=select),
            fcntl=SimpleNamespace(flock=flock, LOCK_SH=fcntl.LOCK_SH, LOCK_EX=fcntl.LOCK_EX,
                                  LOCK_NB=fcntl.LOCK_NB),
            os=SimpleNamespace(getppid=Mock(side_effect=[303] * 4)),
            time=SimpleNamespace(monotonic=lambda: 10.0),
            report_lock_wait=waiting,
        )
        wait = self.namespace['wait_for_lock']
        self.assertTrue(wait(71, 'lifecycle', 'shared', 303))
        self.assertEqual(flock.call_args_list, [call(71, fcntl.LOCK_SH | fcntl.LOCK_NB)] * 4)
        self.assertEqual([attempt.args[3] for attempt in select.call_args_list], [0, 0.1, 0, 0.1, 0, 0.1, 0])
        self.assertEqual(waiting.call_args_list, [call(71, 'lifecycle', 10.0)] * 2)
        for actual_parent, readable in ((302, False), (303, True)):
            self.namespace['os'].getppid.side_effect = [actual_parent]
            select.side_effect = [([self.stdin] if readable else [], [], [])]
            flock.reset_mock()
            self.assertFalse(wait(71, 'installation', 'exclusive', 303))
            flock.assert_not_called()

    def fake_lock_files(self, *, directories, results):
        directory_flags = SimpleNamespace(**{name: getattr(os, name) for name in (
            'O_RDONLY', 'O_RDWR', 'O_CREAT', 'O_DIRECTORY', 'O_NOFOLLOW', 'O_NONBLOCK', 'O_CLOEXEC')})
        opened = Mock(side_effect=results)
        closed = Mock()
        fake_stat = Mock(side_effect=lambda fd: directories.get(fd, self.opened))
        fake_os = SimpleNamespace(**vars(directory_flags), open=opened, close=closed, fstat=fake_stat,
                                  path=SimpleNamespace(join=os.path.join), geteuid=lambda: 1000)
        self.namespace['os'] = fake_os
        return fake_os

    def test_launch_verification_checks_both_lock_modes_and_closes_each_level(self):
        valid_dir = SimpleNamespace(st_uid=1000, st_mode=stat.S_IFDIR | 0o700)
        for second_guard, expected in ((True, 0), (False, 1)):
            with self.subTest(second_guard=second_guard):
                files = self.fake_lock_files(directories={80: valid_dir, 82: valid_dir}, results=[80, 81, 82, 83])
                validator, readback = Mock(), Mock(side_effect=[True, second_guard])
                self.namespace.update(validate_lock_file=validator, guard_holds_lock=readback)
                self.assertEqual(self.namespace['verify_launch_guards'](
                    ['/fixture', '/fixture/worktrees', 'demo', '303', '301', '302']), expected)
                self.assertEqual(validator.call_args_list, [call(81, 80, 'lifecycle.lock'), call(83, 82, 'demo.lock')])
                self.assertEqual(readback.call_args_list, [call(301, self.opened, 'READ', 303),
                                                           call(302, self.opened, 'WRITE', 303)])
                self.assertEqual(files.close.call_args_list, [call(81), call(80), call(83), call(82)])
                self.assertEqual([args.args[0] for args in files.open.call_args_list],
                                 ['/fixture', 'lifecycle.lock', '/fixture/worktrees', 'demo.lock'])

    def test_launch_verification_refuses_invalid_arguments_or_unsafe_directories(self):
        check = self.namespace['verify_launch_guards']
        files = self.fake_lock_files(directories={
            80: SimpleNamespace(st_uid=1000, st_mode=stat.S_IFDIR | 0o770)}, results=[80])
        for path, name in (('/fixture/worktrees', 'Invalid'), ('/other', 'demo')):
            with self.assertRaisesRegex(ValueError, 'invalid launch guard verification'):
                check(['/fixture', path, name, '303', '301', '302'])
        files.open.assert_not_called()
        with self.assertRaisesRegex(ValueError, 'unsafe launch lock directory'):
            check(['/fixture', '/fixture/worktrees', 'demo', '303', '301', '302'])
        files.close.assert_called_once_with(80)

    def test_lock_holder_checks_again_after_wait_and_only_exclusive_locks_write_diagnostics(self):
        for mode, acquired, parents, events, expected in (
            ('exclusive', False, [], [], 1),
            ('exclusive', True, [303], [([self.stdin], [], [])], 0),
            ('shared', True, [303, 302], [([], [], [])], 0),
        ):
            with self.subTest(mode=mode, acquired=acquired):
                validator, truncate, write, wait = Mock(), Mock(), Mock(), Mock(return_value=acquired)
                self.namespace.update(
                    validate_lock_file=validator, wait_for_lock=wait,
                    os=SimpleNamespace(getppid=Mock(side_effect=parents), getpid=lambda: 301,
                                       ftruncate=truncate, pwrite=write),
                    select=SimpleNamespace(select=Mock(side_effect=events)),
                )
                out = StringIO()
                with redirect_stdout(out):
                    self.assertEqual(self.namespace['hold_lock'](71, 72, 'setup.lock', 'setup', mode, 303, 'demo'),
                                     expected)
                wait.assert_called_once_with(71, 'setup', mode, 303)
                self.assertEqual(validator.call_args_list, [call(71, 72, 'setup.lock')] * (2 if acquired else 1))
                self.assertEqual(out.getvalue(), 'LOCKED\n' if acquired else '')
                if acquired and mode == 'exclusive':
                    truncate.assert_called_once_with(71, 0)
                    write.assert_called_once_with(71, b'pid=303 instance=demo guard=301\n', 0)
                else:
                    truncate.assert_not_called()
                    write.assert_not_called()

    def test_main_dispatches_verification_and_refuses_incomplete_or_invalid_arguments(self):
        verify = Mock(return_value=13)
        self.namespace['verify_launch_guards'] = verify
        main = self.namespace['main']
        args = ['/fixture', '/fixture/worktrees', 'demo', '303', '301', '302']
        self.streams.argv = [str(LOCK), '--verify-launch', *args]
        self.assertEqual(main(), 13)
        verify.assert_called_once_with(args)
        verify.reset_mock()
        for rest in (['--verify-launch'], ['/fixture', 'other', 'exclusive', 'demo', '303'],
                     ['/fixture', 'setup', 'bad', 'demo', '303'], ['/fixture', 'setup', 'exclusive', 'demo', 'bad'],
                     ['/fixture', 'setup', 'exclusive', 'BAD', '303']):
            self.streams.argv = [str(LOCK), *rest]
            with self.subTest(args=rest), self.assertRaisesRegex(ValueError, 'invalid setup-lock arguments'):
                main()
        self.streams.argv = [str(LOCK), '/fixture', 'setup', 'shared', 'demo', '303']
        with self.assertRaisesRegex(ValueError, 'must be exclusive'):
            main()
        verify.assert_not_called()

    def test_main_keeps_lock_filenames_descriptors_and_signals_separate(self):
        handler = Mock()
        self.namespace['signal'] = SimpleNamespace(signal=handler, SIGINT=signal.SIGINT, SIGTERM=signal.SIGTERM,
                                                   SIGHUP=signal.SIGHUP, SIG_IGN=signal.SIG_IGN)
        good_dir = SimpleNamespace(st_uid=1000, st_mode=stat.S_IFDIR | 0o700)
        for name, mode, filename, signals in (
            ('installation', 'exclusive', 'installation.lock', []),
            ('lifecycle', 'shared', 'lifecycle.lock', [signal.SIGINT, signal.SIGTERM, signal.SIGHUP]),
            ('worktree', 'exclusive', 'demo.lock', [signal.SIGINT, signal.SIGTERM, signal.SIGHUP]),
        ):
            with self.subTest(name=name):
                files = self.fake_lock_files(directories={80: good_dir}, results=[80, 81])
                hold = Mock(return_value=15)
                self.namespace['hold_lock'] = hold
                self.streams.argv = [str(LOCK), '/fixture', name, mode, 'demo', '303']
                handler.reset_mock()
                self.assertEqual(self.namespace['main'](), 15)
                self.assertEqual(handler.call_args_list, [call(sig, signal.SIG_IGN) for sig in signals])
                hold.assert_called_once_with(81, 80, filename, name, mode, 303, 'demo')
                self.assertEqual(files.open.call_args_list, [
                    call('/fixture', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC),
                    call(filename, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=80),
                ])
                self.assertEqual(files.close.call_args_list, [call(81), call(80)])
        unsafe = SimpleNamespace(st_uid=1001, st_mode=stat.S_IFDIR | 0o700)
        files = self.fake_lock_files(directories={80: unsafe}, results=[80])
        self.streams.argv = [str(LOCK), '/fixture', 'setup', 'exclusive', 'demo', '303']
        with self.assertRaisesRegex(ValueError, 'setup state directory'):
            self.namespace['main']()
        files.close.assert_called_once_with(80)

    def test_entry_point_rejects_invalid_arguments_before_opening_lock_state(self):
        stderr = StringIO()
        with patch.object(sys, 'argv', [str(LOCK)]), redirect_stderr(stderr), \
                self.assertRaises(SystemExit) as stopped:
            runpy.run_path(str(LOCK), run_name='__main__')
        self.assertEqual(stopped.exception.code, 1)
        self.assertEqual(stderr.getvalue(), 'cannot acquire shared setup lock: invalid setup-lock arguments\n')
