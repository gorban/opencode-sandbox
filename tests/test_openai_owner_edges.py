"""Edge cases of the OpenAI managed worker driver and the shell cleanup owner that the scenario suites do not reach."""

from contextlib import contextmanager
import errno
import json
import runpy
import signal
import socket
import sys
import fcntl
import os
from pathlib import Path
import stat
import subprocess
import threading
import time
from tempfile import TemporaryDirectory
import types
import unittest
from unittest.mock import Mock, patch

from oc_openai import shell_cleanup_owner as owner
from oc_openai import worker
from oc_openai.managed import protocol
from oc_openai.managed.client import ProbeError
from oc_openai.managed.runtime import JobRuntimeError


THREAD = 'ses_thread'
ASSISTANT = 'msg_assistant'


def _event(kind, **data):
    return {'type': kind, 'data': {'sessionID': THREAD, **data}}


def _turn(*, final=protocol.FINAL_TEXT, early=protocol.INITIAL_TEXT, call_id='call_1', extra=()):
    expected = {'path': protocol.PROOF_PATH, 'content': protocol.PROOF_BYTES.decode('ascii')}
    tool = {'assistantMessageID': ASSISTANT, 'id': call_id}
    return [
        _event('session.inbox.delivered', inboxID='msg_' + 'f' * 32),
        _event('session.step.started', assistantMessageID=ASSISTANT),
        {'type': 'session.other'},
        _event('session.text.delta', assistantMessageID=ASSISTANT, delta=early, ordinal=0),
        _event('session.tool.input.started', name='write', **tool),
        _event('session.tool.input.delta', **tool),
        _event('session.tool.called', executed=False, input=expected, **tool),
        _event('session.tool.success', executed=False, **tool),
        _event('session.text.delta', assistantMessageID=ASSISTANT, delta=final, ordinal=1),
        *extra,
        _event('session.execution.succeeded'),
    ]


class _Client:
    def __init__(self, events):
        self._events = events
        self.prompts = []

    def create_session(self, deadline):
        return THREAD

    @contextmanager
    def events(self, deadline):
        yield iter(self._events)

    def prompt(self, pins, text, deadline):
        self.prompts.append(text)


def _job():
    return types.SimpleNamespace(control_socket=Path('/x'), run_label='run', incarnation='inc_x', generation=1,
                                 lease=types.SimpleNamespace(deadline_ns=time.monotonic_ns() + 10**12))


class WorkerErrorTests(unittest.TestCase):
    def test_error_categories_and_receipt_leaves_are_validated(self):
        with self.assertRaisesRegex(ValueError, 'failure category'):
            worker.WorkerProofError('other', protocol.Fault.NATIVE)
        with self.assertRaisesRegex(ValueError, 'failure category'):
            worker.WorkerProofError(None, 'native')
        with self.assertRaisesRegex(ValueError, 'receipt leaf'):
            worker.WorkerCleanupError('../escape')

    def test_prerequisite_failures_are_reported_without_detail(self):
        with patch.object(worker, 'check_devbox', side_effect=JobRuntimeError('not a devbox')), \
                self.assertRaisesRegex(worker.WorkerError, 'not a devbox'):
            worker.require_worker_prerequisites()
        with patch.object(worker, 'check_devbox', side_effect=OSError('detail')), \
                self.assertRaisesRegex(worker.WorkerError, '^Managed worker prerequisites could not be verified$'):
            worker.require_worker_prerequisites()
        with patch.object(worker, 'check_devbox'), patch.object(worker, 'image_environments') as images:
            worker.require_worker_prerequisites()
        images.assert_called_once_with({'worker': worker.WORKER_IMAGE, 'relay': worker.RELAY_IMAGE})


class NativeTurnTests(unittest.TestCase):
    def run_turn(self, events):
        client = _Client(events)
        with patch.object(worker, 'OpenCode', return_value=client), \
                patch.object(worker.secrets, 'token_hex', return_value='f' * 32):
            return worker._native_turn(_job()), client

    def test_an_approved_native_write_turn_returns_its_call(self):
        call_id, client = self.run_turn(_turn())
        self.assertEqual((call_id, client.prompts), ('call_1', [protocol.PROMPT]))
        call_id, _ = self.run_turn(_turn(early=''))
        self.assertEqual(call_id, 'call_1')

    def test_observer_events_of_other_kinds_are_skipped(self):
        class Observer:
            def __init__(self, pins):
                self.kinds = iter(['other', 'turn_completed'])
                self.delivered, self.assistants, self.pins = True, {ASSISTANT}, pins

            def accept(self, event):
                return types.SimpleNamespace(kind=next(self.kinds))

        with patch.object(worker, 'TurnEvents', Observer), \
                self.assertRaisesRegex(worker.WorkerError, 'terminal lacks'):
            self.run_turn([{}, {}])

    def test_unapproved_text_or_failed_and_unterminated_turns_are_refused(self):
        for events, message in (
            (_turn(early='Something else'), 'approved workflow'),
            (_turn(final='Different ending'), 'approved workflow'),
            (_turn()[:-1] + [_event('session.execution.failed')], 'managed turn failed'),
            (_turn()[:7] + [_event('session.execution.succeeded')], 'terminal lacks'),
            (_turn()[:-1], 'ended before the terminal'),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(worker.WorkerError, message):
                self.run_turn(events)

    def test_tool_evidence_must_be_bound_consistent_and_exact(self):
        observer = types.SimpleNamespace(delivered=True, assistants={ASSISTANT},
                                         pins=types.SimpleNamespace(thread_id=THREAD))
        expected = {'path': protocol.PROOF_PATH, 'content': protocol.PROOF_BYTES.decode('ascii')}
        tool = {'assistantMessageID': ASSISTANT, 'id': 'call_1'}
        cases = (
            ([_event('session.tool.input.started', name='write', assistantMessageID='msg_other', id='call_1')],
             'unbound tool evidence'),
            ([_event('session.tool.input.started', name='write', assistantMessageID=ASSISTANT, id='bad')],
             'unbound tool evidence'),
            ([_event('session.tool.input.started', name='read', **tool)], 'unexpected tool start'),
            ([_event('session.tool.input.started', name='write', **tool)] * 2, 'unexpected tool start'),
            ([_event('session.tool.called', executed=False, input=expected, **tool)], 'identity or failure'),
            ([_event('session.tool.input.started', name='write', **tool), _event('session.tool.failed', **tool)],
             'identity or failure'),
            ([_event('session.tool.input.started', name='write', **tool),
              _event('session.tool.called', executed=True, input=expected, **tool)], 'unexpected tool call'),
            ([_event('session.tool.input.started', name='write', **tool),
              _event('session.tool.called', executed=False, input={**expected, 'content': 'other'}, **tool)],
             'unexpected tool call'),
            ([_event('session.tool.input.started', name='write', **tool),
              _event('session.tool.called', executed=False, input={**expected, 'path': '/workspace/other'}, **tool)],
             'unexpected tool call'),
            ([_event('session.tool.input.started', name='write', **tool),
              _event('session.tool.success', executed=False, **tool)], 'unexpected tool result'),
        )
        for events, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(worker.WorkerError, message):
                write = worker._NativeWrite()
                for event in events:
                    write.accept(event, observer)
        write = worker._NativeWrite()
        for event in ({'type': 'session.text.delta', 'data': {}}, _event('session.tool.called', **tool) | {'data': 'x'},
                      {'type': 'session.tool.called', 'data': {'sessionID': 'other'}}):
            write.accept(event, observer)
        self.assertIsNone(write.identity)


class WorkerCleanupTests(unittest.TestCase):
    def test_an_unconfirmed_revoke_still_closes_everything(self):
        job = types.SimpleNamespace(lease=object(), revoke=Mock(side_effect=JobRuntimeError('x')), close=Mock())
        broker = Mock()
        with self.assertRaisesRegex(worker.WorkerError, 'termination was unconfirmed'):
            worker._cleanup(job, broker)
        broker.close.assert_called_once_with()
        job.close.assert_called_once_with()
        job = types.SimpleNamespace(lease=None, close=Mock())
        worker._cleanup(job, None)
        job.close.assert_called_once_with()

    def job(self):
        return types.SimpleNamespace(prepare=Mock(), assert_file=Mock(), start=Mock(), activate=Mock())

    def test_a_missing_continuation_receipt_is_reported_from_the_broker(self):
        broker = Mock(done=threading.Event(), failure=Mock(return_value=('continuation', protocol.Fault.REPLAY)))
        broker.done.set()
        broker.complete.return_value = False
        guarded = []
        stack = types.SimpleNamespace(enter_context=guarded.append)
        with patch.object(worker, 'Broker', return_value=broker), patch.object(worker, '_native_turn', return_value='c'), \
                self.assertRaises(worker.WorkerProofError) as caught:
            worker._execute_worker_turn(self.job(), stack, None, None, [None], lease_guard=lambda job: 'guard',
                                        allow_progress=False, allow_metadata=False)
        self.assertEqual((caught.exception.phase, caught.exception.fault), ('continuation', protocol.Fault.REPLAY))
        self.assertEqual(guarded, ['guard'])

    def test_a_completed_turn_checks_the_proof_file_last(self):
        job = self.job()
        broker = Mock(done=threading.Event())
        broker.done.set()
        broker.complete.return_value = True
        with patch.object(worker, 'Broker', return_value=broker), patch.object(worker, '_native_turn', return_value='c'):
            worker._execute_worker_turn(job, None, None, None, [None], lease_guard=None, allow_progress=False,
                                        allow_metadata=False)
        self.assertEqual(job.assert_file.call_args.args, (protocol.PROOF_BYTES,))
        broker.complete.assert_called_once_with('c')

    def test_a_placement_failure_before_the_broker_exists_is_a_placement_fault(self):
        job = self.job()
        job.prepare.side_effect = JobRuntimeError('no scratch')
        with self.assertRaises(worker.WorkerProofError) as caught:
            worker._execute_worker_turn(job, None, None, None, [None], lease_guard=None, allow_progress=False,
                                        allow_metadata=False)
        self.assertEqual((caught.exception.phase, caught.exception.fault), (None, protocol.Fault.PLACEMENT))


class RunWorkerTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.shared = Path(scratch.name)
        patcher = patch.object(worker, 'SHARED_TMP', self.shared)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_worker(self, **kwargs):
        values = dict(responses=lambda *args, **kwargs: [], model='gpt', before_dispatch=lambda phase: None)
        values.update(kwargs)
        return worker.run_worker(**values)

    def test_invalid_invocations_are_refused_before_any_placement(self):
        for kwargs in ({'responses': None}, {'model': 7}, {'lease_guard': 'x'}, {'worker_image': 'other'},
                       {'relay_image': 'other'}):
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(worker.WorkerError, 'Invalid managed worker'):
                self.run_worker(**kwargs)
        self.assertEqual(list(self.shared.iterdir()), [])

    def test_a_verified_turn_returns_evidence_and_removes_its_scratch(self):
        with patch.object(worker, '_execute_worker_turn'), patch.object(worker, '_cleanup'):
            self.assertEqual(self.run_worker(), worker.WorkerEvidence())
        self.assertEqual(list(self.shared.iterdir()), [])

    def test_unverified_results_and_cleanups_are_reported(self):
        with patch.object(worker, '_execute_worker_turn', side_effect=worker.WorkerProofError(None, protocol.Fault.NATIVE)), \
                patch.object(worker, '_cleanup'), self.assertRaises(worker.WorkerProofError):
            self.run_worker()
        with patch.object(worker, '_execute_worker_turn'), \
                patch.object(worker, '_cleanup', side_effect=JobRuntimeError('left')), \
                self.assertRaises(worker.WorkerCleanupError) as caught:
            self.run_worker()
        self.assertTrue((self.shared / caught.exception.receipt_leaf).is_dir())
        with patch.object(worker, '_execute_worker_turn'), patch.object(worker, '_cleanup'), \
                patch.object(worker.shutil, 'rmtree', side_effect=OSError('busy')), \
                self.assertRaises(worker.WorkerCleanupError):
            self.run_worker()

    def test_an_interrupted_turn_still_cleans_up(self):
        # An interrupt propagates after cleanup; it never returns evidence.
        with patch.object(worker, '_execute_worker_turn', side_effect=KeyboardInterrupt), \
                patch.object(worker, '_cleanup'), self.assertRaises(KeyboardInterrupt):
            self.run_worker()



def _stat(mode=stat.S_IFDIR | 0o700, *, uid=None, nlink=1, dev=1, ino=1):
    return os.stat_result((mode, ino, dev, nlink, os.geteuid() if uid is None else uid, 0, 0, 0, 0, 0))


def _owned(test):
    directory = TemporaryDirectory()
    test.addCleanup(directory.cleanup)
    path = Path(directory.name)
    path.chmod(0o700)
    return path


def _fd(test, path, flags=os.O_RDONLY | os.O_DIRECTORY):
    fd = os.open(path, flags)
    test.addCleanup(lambda: os.close(fd) if _is_open(fd) else None)
    return fd


def _is_open(fd):
    try:
        os.fstat(fd)
        return True
    except OSError:
        return False


def _ident(path):
    info = os.lstat(path)
    return info.st_dev, info.st_ino


class PodmanCommandTests(unittest.TestCase):
    def test_commands_go_through_the_bridge_only_inside_a_devbox(self):
        self.assertIsInstance(owner._is_devbox(), bool)
        with patch.object(owner, '_is_devbox', return_value=True):
            cmd, env = owner._podman_command(['ps'])
        self.assertEqual(cmd[0], owner._HOST_BRIDGE)
        self.assertNotIn('XDG_RUNTIME_DIR', env)
        with patch.object(owner, '_is_devbox', return_value=False):
            cmd, env = owner._podman_command(['ps'])
        self.assertEqual(cmd[:3], ['/usr/bin/podman', '--remote=false', '--default-mounts-file=/dev/null'])
        self.assertIn('XDG_RUNTIME_DIR', env)

    def test_timeouts_and_missing_binaries_become_exit_codes(self):
        for error, code in ((subprocess.TimeoutExpired('podman', 1), 124), (OSError('missing'), 127)):
            with self.subTest(code=code), patch.object(owner.subprocess, 'run', side_effect=error):
                self.assertEqual(owner._run_podman(['ps']).returncode, code)
        done = subprocess.CompletedProcess([], 0, b'ok', b'')
        with patch.object(owner.subprocess, 'run', return_value=done):
            self.assertIs(owner._run_podman(['ps']), done)


class AtomicWriteTests(unittest.TestCase):
    def test_failed_writes_leave_no_temporary_file(self):
        root = _owned(self)
        for target, error in (('replace', OSError('rename')), ('fchmod', OSError('chmod'))):
            with self.subTest(target=target), patch.object(owner.os, target, side_effect=error), \
                    self.assertRaises(OSError):
                owner._atomic_fsync_write(root / 'journal.json', b'{}')
            self.assertEqual(list(root.iterdir()), [])
        dir_fd = _fd(self, root)
        with patch.object(owner.os, 'replace', side_effect=OSError('rename')), self.assertRaises(OSError):
            owner._atomic_fsync_write_dir_fd(dir_fd, 'state', b'x')
        self.assertEqual(list(root.iterdir()), [])


@contextmanager
def _foreign(*paths, nlink=None):
    """Report another owner (or another link count) for exactly these inodes, wherever they are stat'ed."""
    targets = {_ident(path) for path in paths}
    real = (os.fstat, os.stat, os.lstat)

    def answer(info):
        if (info.st_dev, info.st_ino) not in targets:
            return info
        fields = list(info)
        if nlink is None:
            fields[4] = os.geteuid() + 1
        else:
            fields[3] = nlink
        return os.stat_result(fields)

    with patch.object(owner.os, 'fstat', lambda fd: answer(real[0](fd))), \
            patch.object(owner.os, 'stat', lambda *a, **k: answer(real[1](*a, **k))), \
            patch.object(owner.os, 'lstat', lambda *a, **k: answer(real[2](*a, **k))):
        yield


class OwnerCheckTests(unittest.TestCase):
    """Every owner and link-count check refuses on its own, with all other identities intact."""

    def setUp(self):
        self.parent = _owned(self)
        self.root = self.parent / 'slot'
        (self.root / 'grant').mkdir(parents=True, mode=0o700)
        self.lock = self.root / 'grant' / 'lock'
        self.lock.write_bytes(b'')
        self.lock.chmod(0o600)
        self.entry = dict(zip(('slot_root_dev', 'slot_root_ino'), _ident(self.root)))
        self.entry.update(zip(('grant_dev', 'grant_ino'), _ident(self.root / 'grant')))
        self.entry.update(zip(('lock_dev', 'lock_ino'), _ident(self.lock)))

    def test_a_trusted_parent_is_owned_or_the_sticky_system_temp(self):
        shared = owner._SHARED_TMP
        self.assertTrue(owner._is_trusted_parent_dir(_stat(stat.S_IFDIR | 0o755), self.parent))
        self.assertFalse(owner._is_trusted_parent_dir(_stat(stat.S_IFDIR | 0o755, uid=os.geteuid() + 1),
                                                      self.parent))
        self.assertTrue(owner._is_trusted_parent_dir(_stat(stat.S_IFDIR | 0o1777, uid=0), shared))
        for info, parent in ((_stat(stat.S_IFDIR | 0o777, uid=0), shared),
                             (_stat(stat.S_IFDIR | 0o1777, uid=os.geteuid() + 1), shared),
                             (_stat(stat.S_IFDIR | 0o1777, uid=0), self.parent)):
            with self.subTest(mode=oct(info.st_mode), uid=info.st_uid, parent=parent):
                self.assertFalse(owner._is_trusted_parent_dir(info, parent))

    def test_a_pinned_directory_must_be_owned_and_its_entry_must_match(self):
        with _foreign(self.root):
            self.assertIsNone(owner._open_owned_dir_pin(str(self.root)))
        real_stat = os.stat

        def other_entry(name, *args, **kwargs):
            info = real_stat(name, *args, **kwargs)
            if kwargs.get('dir_fd') is None:
                return info
            fields = list(info)
            fields[1] += 1
            return os.stat_result(fields)

        with patch.object(owner.os, 'stat', other_entry):
            self.assertIsNone(owner._open_owned_dir_pin(str(self.root)))
        pinned = owner._open_owned_dir_pin(str(self.root))
        self.assertIsNotNone(pinned)
        for fd in pinned[:2]:
            os.close(fd)

    def test_grant_files_are_pinned_only_when_owned_and_singly_linked(self):
        root_fd = _fd(self, self.root)

        def pinned():
            grant_fd, grant_id, lock_fd, lock_id = owner._open_pinned_grant_files(root_fd)
            for fd in (grant_fd, lock_fd):
                if fd is not None:
                    os.close(fd)
            return grant_id, lock_id

        self.assertEqual(pinned(), ((self.entry['grant_dev'], self.entry['grant_ino']),
                                    (self.entry['lock_dev'], self.entry['lock_ino'])))
        with _foreign(self.root / 'grant'):
            self.assertEqual(pinned(), (None, None))
        for options in ({}, {'nlink': 2}):
            with self.subTest(**options), _foreign(self.lock, **options):
                self.assertEqual(pinned(), ((self.entry['grant_dev'], self.entry['grant_ino']), None))

    def test_leaves_and_pins_of_another_owner_are_replacements(self):
        parent_fd = _fd(self, self.parent)
        dev, ino = _ident(self.root)
        with _foreign(self.root):
            self.assertEqual(owner._open_pinned_leaf_dir(parent_fd, 'slot', dev, ino), (None, 'replaced'))
            pin = _fd(self, self.root)
            self.assertEqual(owner._check_preexisting_pin(parent_fd, self.root, dev, ino, pin), 'replaced')
        self.assertIsNone(owner._check_preexisting_pin(parent_fd, self.root, dev, ino, pin))

    def test_the_revocation_lock_must_be_owned_singly_linked_and_recorded(self):
        grant_fd = _fd(self, self.root / 'grant')
        dev, ino = self.entry['lock_dev'], self.entry['lock_ino']
        status, lock_fd = owner._acquire_pinned_grant_lock(grant_fd, dev, ino, timeout=0.5)
        self.assertEqual(status, 'locked')
        os.close(lock_fd)
        for options in ({}, {'nlink': 2}):
            with self.subTest(**options), _foreign(self.lock, **options):
                self.assertEqual(owner._acquire_pinned_grant_lock(grant_fd, dev, ino, timeout=0.5),
                                 ('mismatch', None))
        self.assertEqual(owner._acquire_pinned_grant_lock(grant_fd, None, None, timeout=0.5), ('mismatch', None))
        # A recorded identity must be the exact ints the owner wrote; equal floats from a damaged journal are not.
        self.assertEqual(owner._acquire_pinned_grant_lock(grant_fd, float(dev), float(ino), timeout=0.5),
                         ('mismatch', None))

    def test_revocation_skips_a_root_or_grant_of_another_owner(self):
        root_fd = _fd(self, self.root)
        for path in (self.root, self.root / 'grant'):
            with self.subTest(path=path.name), _foreign(path):
                self.assertEqual(owner._revoke_pinned_grant_dir(root_fd, self.entry), 'skipped')
        self.assertFalse((self.root / 'grant' / 'state').exists())
        self.assertEqual(owner._revoke_pinned_grant_dir(root_fd, self.entry), 'revoked')

    def test_the_lock_helper_must_belong_to_root_or_this_user(self):
        helper = self.parent / 'oc-setup-lock.py'
        helper.write_text('print("locked")\n')
        helper.chmod(0o644)
        self.assertEqual(owner._read_lock_helper_source(helper), 'print("locked")\n')
        with _foreign(helper), self.assertRaisesRegex(owner.CleanupOwnerError, 'untrusted lock helper'):
            owner._read_lock_helper_source(helper)


class OwnedPinTests(unittest.TestCase):
    def setUp(self):
        self.parent = _owned(self)
        self.root = self.parent / 'slot'
        self.root.mkdir(mode=0o700)

    def test_only_an_owned_directory_under_a_trusted_parent_is_pinned(self):
        pinned = owner._open_owned_dir_pin(str(self.root))
        self.assertIsNotNone(pinned)
        for fd in pinned[:2]:
            os.close(fd)
        self.assertFalse(owner._is_trusted_parent_dir(_stat(stat.S_IFREG | 0o600), self.parent))
        self.assertIsNone(owner._open_owned_dir_pin(''))
        self.assertIsNone(owner._open_owned_dir_pin(str(self.parent / 'absent' / 'slot')))
        self.parent.chmod(0o770)
        self.assertIsNone(owner._open_owned_dir_pin(str(self.root)))
        self.parent.chmod(0o700)
        real_lstat = os.lstat
        with patch.object(owner.os, 'lstat', lambda path, **kw: _stat(ino=0) if Path(path) == self.root
                          else real_lstat(path, **kw)):
            self.assertIsNone(owner._open_owned_dir_pin(str(self.root)))
        # A directory owned by another account is never pinned, even at the expected inode.
        real_fstat, seen = os.fstat, []

        def foreign(fd):
            seen.append(fd)
            info = real_fstat(fd)
            if len(seen) == 2:
                values = list(info[:10])
                values[4] = os.geteuid() + 1
                return os.stat_result(values)
            return info

        with patch.object(owner.os, 'fstat', foreign):
            self.assertIsNone(owner._open_owned_dir_pin(str(self.root)))
        before = set(os.listdir('/proc/self/fd'))
        with patch.object(owner.os, 'stat', side_effect=OSError('raced')):
            self.assertIsNone(owner._open_owned_dir_pin(str(self.root)))
        with patch.object(owner.os, 'fstat', side_effect=OSError('raced')):
            self.assertIsNone(owner._open_owned_dir_pin(str(self.root)))
        self.assertEqual(set(os.listdir('/proc/self/fd')), before)

    def test_grant_files_are_pinned_only_when_owned_and_regular(self):
        root_fd = _fd(self, self.root)
        self.assertEqual(owner._open_pinned_grant_files(root_fd), (None, None, None, None))
        (self.root / 'grant').mkdir(mode=0o700)
        (self.root / 'grant' / 'lock').symlink_to('/etc/hostname')
        grant_fd, grant_id, lock_fd, lock_id = owner._open_pinned_grant_files(root_fd)
        self.addCleanup(os.close, grant_fd)
        self.assertEqual((grant_id, lock_fd, lock_id), (_ident(self.root / 'grant'), None, None))
        real_fstat = os.fstat
        calls = []

        def fstat(fd):
            calls.append(fd)
            if len(calls) == 1:
                return effect(fd)
            return real_fstat(fd)

        for effect in (lambda fd: _stat(stat.S_IFREG | 0o600), Mock(side_effect=OSError('gone'))):
            calls.clear()
            with self.subTest(effect=effect), patch.object(owner.os, 'fstat', fstat):
                self.assertEqual(owner._open_pinned_grant_files(root_fd), (None, None, None, None))
        (self.root / 'grant' / 'lock').unlink()
        # A lock that is not a regular file is never pinned.
        (self.root / 'grant' / 'lock').mkdir()
        grant_fd, _, lock_fd, lock_id = owner._open_pinned_grant_files(root_fd)
        self.addCleanup(os.close, grant_fd)
        self.assertEqual((lock_fd, lock_id), (None, None))
        (self.root / 'grant' / 'lock').rmdir()
        (self.root / 'grant' / 'lock').write_bytes(b'')
        calls.clear()

        def second_fails(fd):
            calls.append(fd)
            if len(calls) == 2:
                raise OSError('lock stat')
            return real_fstat(fd)

        with patch.object(owner.os, 'fstat', second_fails):
            grant_fd, _, lock_fd, _ = owner._open_pinned_grant_files(root_fd)
        self.addCleanup(os.close, grant_fd)
        self.assertIsNone(lock_fd)


class PinnedRemovalTests(unittest.TestCase):
    def setUp(self):
        self.parent = _owned(self)
        self.root = self.parent / 'slot'
        self.root.mkdir(mode=0o700)
        self.parent_fd = _fd(self, self.parent)
        self.dev, self.ino = _ident(self.root)

    def test_leaf_opening_reports_absent_replaced_and_errors(self):
        self.assertEqual(owner._open_pinned_leaf_dir(self.parent_fd, 'absent', 0, 0), (None, 'absent'))
        (self.parent / 'file').write_bytes(b'')
        self.assertEqual(owner._open_pinned_leaf_dir(self.parent_fd, 'file', 0, 0), (None, 'replaced'))
        self.assertEqual(owner._open_pinned_leaf_dir(self.parent_fd, 'slot', 0, 0), (None, 'replaced'))
        with patch.object(owner.os, 'open', side_effect=PermissionError(errno.EACCES, 'denied')):
            self.assertEqual(owner._open_pinned_leaf_dir(self.parent_fd, 'slot', self.dev, self.ino), (None, 'error'))
        with patch.object(owner.os, 'lstat', side_effect=PermissionError(errno.EACCES, 'denied')):
            self.assertEqual(owner._stat_leaf_status(self.parent_fd, self.root, self.dev, self.ino), 'error')

    def test_rmdir_verification_reports_each_outcome(self):
        leaf_fd = _fd(self, self.root)
        verify = owner._verify_and_rmdir_pinned
        with patch.object(owner, '_stat_leaf_status', return_value='absent'):
            self.assertEqual(verify(self.parent_fd, self.root, leaf_fd, self.dev, self.ino), 'replaced')
        real_fstat = os.fstat
        with patch.object(owner.os, 'fstat', lambda fd: _stat(nlink=5) if fd == leaf_fd else real_fstat(fd)):
            self.assertEqual(verify(self.parent_fd, self.root, leaf_fd, self.dev, self.ino), 'replaced')
        with patch.object(owner.os, 'rmdir', side_effect=FileNotFoundError):
            self.assertEqual(verify(self.parent_fd, self.root, leaf_fd, self.dev, self.ino), 'replaced')
        with patch.object(owner.os, 'rmdir', side_effect=OSError('busy')):
            self.assertEqual(verify(self.parent_fd, self.root, leaf_fd, self.dev, self.ino), 'error')
        with patch.object(owner.os, 'rmdir'):
            self.assertEqual(verify(self.parent_fd, self.root, leaf_fd, self.dev, self.ino), 'replaced')
        os.rmdir(self.root)
        self.root.mkdir(mode=0o700)
        self.assertEqual(verify(self.parent_fd, self.root, leaf_fd, self.dev, self.ino), 'replaced')

    def test_a_removal_that_leaves_a_replacement_is_reported(self):
        leaf_fd = _fd(self, self.root)
        real_fstat = os.fstat
        statuses = iter(['same', 'replaced'])
        removed = [False]

        def rmdir(name, dir_fd):
            removed[0] = True

        # rmdir unlinked the pinned directory, yet the name now resolves to something else.
        with patch.object(owner, '_stat_leaf_status', lambda *args: next(statuses)), \
                patch.object(owner.os, 'rmdir', rmdir), \
                patch.object(owner.os, 'fstat', lambda fd: _stat(nlink=0 if removed[0] else 2)
                             if fd == leaf_fd else real_fstat(fd)):
            self.assertEqual(owner._verify_and_rmdir_pinned(self.parent_fd, self.root, leaf_fd, self.dev, self.ino),
                             'replaced')

    def test_preexisting_pins_and_parent_resolution(self):
        self.assertIsNone(owner._check_preexisting_pin(self.parent_fd, self.root, self.dev, self.ino, None))
        leaf_fd = _fd(self, self.root)
        self.assertEqual(owner._check_preexisting_pin(self.parent_fd, self.root, 0, 0, leaf_fd), 'replaced')
        self.assertEqual(owner._resolve_pinned_parent(self.root, 99, None), (99, False, 'ok'))
        fd, owned, status = owner._resolve_pinned_parent(self.root, None, None)
        os.close(fd)
        self.assertEqual((owned, status), (True, 'ok'))
        self.assertEqual(owner._resolve_pinned_parent(self.parent / 'x' / 'y', None, leaf_fd), (None, False, 'replaced'))
        self.assertEqual(owner._resolve_pinned_parent(self.parent / 'x' / 'y', None, None), (None, False, 'absent'))
        with patch.object(owner.os, 'open', side_effect=PermissionError):
            self.assertEqual(owner._resolve_pinned_parent(self.root, None, None), (None, False, 'error'))
        with patch.object(owner, '_clear_dir_fd', side_effect=OSError('busy')):
            self.assertEqual(owner._clear_and_rmdir_pinned(self.parent_fd, self.root, leaf_fd, self.dev, self.ino),
                             'error')

    def test_removal_refuses_untrusted_parents_and_replaced_leaves(self):
        remove = owner._remove_pinned_dir
        self.assertEqual(remove(self.parent / 'x' / 'y', 0, 0), 'absent')
        self.parent.chmod(0o770)
        self.assertEqual(remove(self.root, self.dev, self.ino), 'replaced')
        self.parent.chmod(0o700)
        leaf_fd = _fd(self, self.root)
        self.assertEqual(remove(self.root, 0, 0, pinned_fd=leaf_fd), 'replaced')
        with patch.object(owner, '_stat_leaf_status', return_value='replaced'):
            self.assertEqual(remove(self.root, self.dev, self.ino), 'replaced')
        # The pinned directory was moved away: its path is empty, but the directory still exists elsewhere.
        os.rename(self.root, self.parent / 'moved')
        with patch.object(owner, '_check_preexisting_pin', return_value=None), \
                patch.object(owner, '_stat_leaf_status', return_value='same'):
            self.assertEqual(remove(self.root, self.dev, self.ino, pinned_fd=leaf_fd), 'replaced')
            self.assertEqual(remove(self.root, self.dev, self.ino), 'absent')
        self.assertEqual(remove(self.root, self.dev, self.ino, pinned_parent_fd=self.parent_fd), 'absent')
        self.assertTrue(_is_open(self.parent_fd))


class GrantRevocationTests(unittest.TestCase):
    def setUp(self):
        self.root = _owned(self) / 'slot'
        (self.root / 'grant').mkdir(parents=True, mode=0o700)
        (self.root / 'grant' / 'lock').write_bytes(b'')
        self.root_fd = _fd(self, self.root)
        self.grant_fd = _fd(self, self.root / 'grant')
        self.entry = dict(zip(('slot_root_dev', 'slot_root_ino'), _ident(self.root)))
        self.entry.update(zip(('grant_dev', 'grant_ino'), _ident(self.root / 'grant')))
        self.entry.update(zip(('lock_dev', 'lock_ino'), _ident(self.root / 'grant' / 'lock')))

    def test_a_grant_is_revoked_under_its_pinned_lock(self):
        self.assertEqual(owner._revoke_pinned_grant_dir(self.root_fd, self.entry), 'revoked')
        self.assertEqual((self.root / 'grant' / 'state').read_bytes(), b'revoked\n')

    def test_lock_acquisition_reports_each_status(self):
        acquire = owner._acquire_pinned_grant_lock
        lock = (self.entry['lock_dev'], self.entry['lock_ino'])
        self.assertEqual(acquire(self.grant_fd, None, None), ('mismatch', None))
        holder = _fd(self, self.root / 'grant' / 'lock', os.O_RDONLY)
        fcntl.flock(holder, fcntl.LOCK_EX)
        self.assertEqual(acquire(self.grant_fd, *lock, timeout=0), ('timeout', None))
        fcntl.flock(holder, fcntl.LOCK_UN)
        (self.root / 'grant' / 'lock').unlink()
        self.assertEqual(acquire(self.grant_fd, None, None), ('unlocked_absent', None))
        self.assertEqual(acquire(self.grant_fd, *lock), ('mismatch', None))
        with patch.object(owner.os, 'open', side_effect=PermissionError):
            self.assertEqual(acquire(self.grant_fd, *lock), ('error', None))
        (self.root / 'grant' / 'lock').write_bytes(b'')
        with patch.object(owner.os, 'fstat', side_effect=OSError('gone')):
            self.assertEqual(acquire(self.grant_fd, *lock), ('error', None))

    def test_revocation_is_skipped_unless_every_pin_still_matches(self):
        revoke = owner._revoke_pinned_grant_dir
        self.assertEqual(revoke(None, self.entry), 'skipped')
        self.assertEqual(revoke(self.root_fd, {**self.entry, 'slot_root_ino': 0}), 'skipped')
        self.assertEqual(revoke(self.root_fd, {**self.entry, 'grant_ino': 0}), 'skipped')
        self.assertEqual(revoke(self.root_fd, {**self.entry, 'lock_ino': 0}), 'mismatch')
        with patch.object(owner.os, 'fstat', side_effect=OSError('gone')):
            self.assertEqual(revoke(self.root_fd, self.entry), 'error')
        os.rename(self.root / 'grant', self.root / 'moved')
        self.assertEqual(revoke(self.root_fd, self.entry), 'skipped')
        os.rename(self.root / 'moved', self.root / 'grant')
        with patch.object(owner, '_atomic_fsync_write_dir_fd', side_effect=OSError('disk')):
            self.assertEqual(revoke(self.root_fd, self.entry), 'error')


class LockHelperSourceTests(unittest.TestCase):
    def test_only_a_trusted_bounded_utf8_helper_is_read(self):
        root = _owned(self)
        helper = root / 'oc-setup-lock.py'
        helper.write_bytes(b'print(1)\n')
        helper.chmod(0o644)
        self.assertEqual(owner._read_lock_helper_source(helper), 'print(1)\n')
        for content, mode, message in ((None, 0o644, 'unavailable'), (b'x', 0o664, 'untrusted'),
                                       (b'x' * 65_537, 0o644, 'size cap'), (b'\xff', 0o644, 'UTF-8')):
            with self.subTest(message=message):
                target = root / 'absent.py' if content is None else helper
                if content is not None:
                    helper.write_bytes(content)
                    helper.chmod(mode)
                with self.assertRaisesRegex(owner.CleanupOwnerError, message):
                    owner._read_lock_helper_source(target)



RUN_ID, INSTANCE, IMAGE = 'a' * 32, 'e2e-0000abcd', 'b' * 64
LOCKED_HELPER = "import sys\nprint('LOCKED', flush=True)\nsys.stdin.read()\n"


def _done(rc=0, out=b''):
    return subprocess.CompletedProcess([], rc, out, b'')


class _Podman:
    """A scripted podman runner for the ownership journal; the first matching prefix answers."""

    def __init__(self, *rules):
        self.rules, self.calls = list(rules), []

    def __call__(self, args, timeout=30.0):
        self.calls.append(args)
        for prefix, rc, out in self.rules:
            if args[:len(prefix)] == list(prefix):
                return _done(rc, out)
        return _done()


def _spec(journal_path=None):
    return owner.JournalSpec(run_id=RUN_ID, instance=INSTANCE, pod_name=f'oc-{INSTANCE}', volume_name='oc-vol',
                             sandbox_dir=Path('/sandbox'), cwd=f'wt/{INSTANCE}', level='s0:c1,c2',
                             agent_image_id=IMAGE, journal_path=journal_path)


class LifecycleLockTests(unittest.TestCase):
    def setUp(self):
        self.state = _owned(self) / 'state'

    def test_the_lock_is_held_while_the_helper_reports_it(self):
        with owner._LifecycleLock(LOCKED_HELPER, self.state, INSTANCE) as lock:
            self.assertIsNotNone(lock._proc)
        self.assertIsNone(lock._proc)

    def test_a_helper_that_refuses_or_never_answers_fails_closed(self):
        with self.assertRaisesRegex(owner.CleanupOwnerError, 'could not acquire'):
            owner._LifecycleLock("print('NOPE')", self.state, INSTANCE).__enter__()
        with patch.object(owner.select, 'select', return_value=([], [], [])), \
                self.assertRaisesRegex(owner.CleanupOwnerError, 'timed out acquiring'):
            owner._LifecycleLock("import sys; sys.stdin.read()", self.state, INSTANCE).__enter__()

    def test_a_helper_that_ignores_its_stdin_is_killed(self):
        lock = owner._LifecycleLock('', self.state, INSTANCE)
        lock._close_proc()
        proc = types.SimpleNamespace(stdin=None, stdout=None, stderr=None, kill=Mock(),
                                     wait=Mock(side_effect=[subprocess.TimeoutExpired('helper', 5), 0]))
        lock._proc = proc
        lock._close_proc()
        proc.kill.assert_called_once_with()


class JournalCreationTests(unittest.TestCase):
    def setUp(self):
        self.root = _owned(self)
        self.helper = self.root / 'oc-setup-lock.py'
        self.helper.write_text(LOCKED_HELPER)
        self.helper.chmod(0o644)

    def journal(self, *rules):
        journal = owner._OwnershipJournal(_spec(self.root / 'journal.json'), podman_runner=_Podman(*rules))
        self.addCleanup(journal._close_all_pinned_slot_fds)
        return journal

    def create(self, *rules):
        journal = self.journal(*rules)
        return journal, journal.create_under_lock(self.helper, self.root / 'state')

    def test_a_pod_volume_and_worktree_are_created_and_journalled(self):
        journal, info = self.create((('pod', 'exists'), 1, b''), (('volume', 'exists'), 1, b''),
                                    (('pod', 'create'), 0, b'c' * 64 + b'\n'), (('run',), 0, b'5:6\n'))
        self.assertEqual((info['pod_id'], journal.worktree_dev_ino, journal.volume_owned), ('c' * 64, (5, 6), True))
        self.assertTrue(json.loads((self.root / 'journal.json').read_text())['worktree_owned'])

    def test_existing_or_uncertain_resources_are_refused(self):
        pod_absent, volume_absent = (('pod', 'exists'), 1, b''), (('volume', 'exists'), 1, b'')
        absent = (pod_absent, volume_absent)
        created = (('pod', 'create'), 0, b'c' * 64)
        cases = (
            (((('pod', 'exists'), 0, b''),), 'pre-existing pod'),
            (((('pod', 'exists'), 125, b''),), 'pod existence check failed'),
            ((pod_absent, (('volume', 'exists'), 0, b'')), 'pre-existing volume'),
            ((pod_absent, (('volume', 'exists'), 125, b'')), 'volume existence check failed'),
            ((*absent, (('pod', 'create'), 1, b'')), 'pod creation failed'),
            ((*absent, (('pod', 'create'), 0, b'nope')), 'malformed pod ID'),
            ((*absent, created, (('volume', 'create'), 1, b'')), 'volume creation'),
            ((*absent, created, (('run',), 1, b'')), 'worktree directory creation'),
            ((*absent, created, (('run',), 0, b'nope')), 'valid \\(dev, ino\\)'),
        )
        for rules, message in cases:
            with self.subTest(message=message):
                journal = self.journal(*rules)
                with self.assertRaisesRegex(owner.CleanupOwnerError, message):
                    journal.create_under_lock(self.helper, self.root / 'state')
                if 'creation' in message or 'malformed' in message or 'dev, ino' in message:
                    self.assertTrue(journal.ownership_uncertain)

    def test_session_roots_must_be_given_and_owned(self):
        journal = self.journal()
        with self.assertRaisesRegex(owner.CleanupOwnerError, 'required'):
            journal.register_session_root('')
        with self.assertRaisesRegex(owner.CleanupOwnerError, 'missing or untrusted'):
            journal.register_session_root(str(self.root / 'absent'))


class JournalTeardownTests(unittest.TestCase):
    def setUp(self):
        self.root = _owned(self)

    def journal(self, *rules):
        journal = owner._OwnershipJournal(_spec(), podman_runner=_Podman(*rules))
        self.addCleanup(journal._close_all_pinned_slot_fds)
        return journal

    def test_session_root_teardown_reports_unknown_replaced_and_failed_roots(self):
        journal = self.journal()
        journal.session_root = str(self.root / 'session')
        journal._teardown_session_root()
        self.assertEqual(journal.cleanup_errors, ['session_root_identity_unknown'])
        for outcome, error in (('replaced', 'session_root_identity_mismatch'), ('error', 'session_root_remove_failed')):
            journal = self.journal()
            journal.session_root, journal.session_root_dev_ino = str(self.root / 'session'), (1, 2)
            with self.subTest(outcome=outcome), patch.object(owner, '_remove_pinned_dir', return_value=outcome):
                journal._teardown_session_root()
                self.assertEqual(journal.cleanup_errors, [error])

    def test_slot_pins_and_records(self):
        journal = self.journal()
        journal.prepare_slot('s', container_name='c', slot_root=str(self.root / 'absent'))
        self.assertIsNone(journal.slots['s']['slot_root_dev'])
        slot = self.root / 'slot'
        slot.mkdir(mode=0o700)
        journal.prepare_slot('t', container_name='c', slot_root=str(slot))
        journal.begin_slot_create('t', container_name='c', slot_root=str(slot))
        self.assertIsNone(journal.slots['t']['grant_dev'])
        with self.assertRaisesRegex(owner.CleanupOwnerError, 'invalid container ID'):
            journal.finish_slot_create('t', 'short')
        journal.mark_lease_released('unknown')
        self.assertNotIn('unknown', journal.slots)

    def test_inspection_parses_only_well_formed_records(self):
        cases = ((_done(1), None), (_done(0, b'{'), None), (_done(0, b'[{"Id": "other"}]'), None),
                 (_done(0, json.dumps([{'Id': 'p' * 64}]).encode()), {'Id': 'p' * 64}))
        for result, expected in cases:
            journal = owner._OwnershipJournal(_spec(), podman_runner=lambda args, timeout=0: result)
            with self.subTest(result=result.stdout):
                self.assertEqual(journal._inspect_pod_details('p' * 64), expected)
        for result, expected in ((_done(1), None), (_done(0, b'{'), None), (_done(0, b'[1]'), None),
                                 (_done(0, b'[{"Labels": null}]'), {}), (_done(0, b'{"Labels": {"a": "b"}}'), {'a': 'b'})):
            journal = owner._OwnershipJournal(_spec(), podman_runner=lambda args, timeout=0: result)
            with self.subTest(result=result.stdout):
                self.assertEqual(journal._inspect_volume_labels('v'), expected)

    def test_a_lifecycle_lock_failure_leaves_teardown_uncertain(self):
        journal = self.journal()
        journal._lock_helper_source, journal._state_dir = "print('NOPE')", self.root / 'state'
        result = journal.teardown()
        self.assertEqual(result['errors'], ['teardown_lifecycle_lock_failed'])
        self.assertFalse(result['cleanup_verified'])

    def test_unreleased_and_released_slots(self):
        journal = self.journal((('rm',), 1, b''), (('container', 'exists'), 1, b''))
        journal._retire_unreleased_slot('a', {'status': 'created', 'cid': 'bad'})
        journal._retire_unreleased_slot('b', {'status': 'created', 'cid': 'c' * 64})
        self.assertIn('invalid_container_id:a', journal.cleanup_errors)
        self.assertNotIn('container_remove_failed:cccccccccccc', journal.cleanup_errors)
        journal = self.journal()
        journal._remove_released_slot_root('a', {'slot_root': ''})
        journal._remove_released_slot_root('b', {'slot_root': str(self.root), 'slot_root_dev': None})
        self.assertEqual(journal.cleanup_errors, ['slot_root_identity_unknown:b'])

    def test_pod_teardown_requires_the_owned_pod_with_only_owned_members(self):
        infra, member = 'd' * 64, 'e' * 64
        details = {'Id': 'p' * 64, 'Labels': {owner.PROOF_OWNER_LABEL: RUN_ID}, 'InfraContainerID': infra,
                   'Containers': [{'Id': infra}, {'Id': member}]}
        journal = self.journal()
        self.assertTrue(journal._pod_has_untracked_members(details))
        self.assertTrue(journal._pod_has_untracked_members({**details, 'Containers': ['not a member']}))
        journal.owned_cids.add(member)
        self.assertFalse(journal._pod_has_untracked_members(details))
        for changed, error in (({'Id': 'other'}, 'pod_id_mismatch'), ({'Labels': {}}, 'pod_owner_label_mismatch')):
            journal = self.journal()
            journal.pod_id = 'p' * 64
            with self.subTest(error=error), patch.object(journal, '_inspect_pod_details',
                                                         return_value={**details, **changed}):
                self.assertFalse(journal._teardown_pod())
                self.assertEqual(journal.cleanup_errors, [error])
        journal = self.journal((('pod', 'rm'), 1, b''), (('pod', 'exists'), 1, b''))
        journal.pod_id = 'p' * 64
        journal.owned_cids.add(member)
        with patch.object(journal, '_inspect_pod_details', return_value=details):
            self.assertFalse(journal._teardown_pod())
        self.assertEqual(journal.cleanup_errors, ['pod_remove_failed'])
        # A pod still present after removal is recorded once, by the absence check.
        journal = self.journal((('pod', 'exists'), 0, b''))
        journal.pod_id = 'p' * 64
        journal.owned_cids.add(member)
        with patch.object(journal, '_inspect_pod_details', return_value=details):
            self.assertFalse(journal._teardown_pod())
        self.assertEqual(journal.cleanup_errors, ['pod_remove_failed'])

    def test_volume_and_worktree_teardown_outcomes(self):
        journal = self.journal((('volume', 'exists'), 1, b''))
        journal.volume_owned = True
        with patch.object(journal, '_inspect_volume_labels', return_value=None):
            journal._teardown_volume()
        self.assertEqual(journal.cleanup_errors, [])
        with patch.object(journal, '_inspect_volume_labels', return_value={}):
            journal._teardown_volume()
        self.assertEqual(journal.cleanup_errors, ['volume_owner_label_mismatch'])
        journal = self.journal((('volume', 'rm'), 1, b''), (('volume', 'exists'), 1, b''))
        journal.volume_owned = True
        with patch.object(journal, '_inspect_volume_labels', return_value={owner.PROOF_OWNER_LABEL: RUN_ID}):
            journal._teardown_volume()
        self.assertEqual(journal.cleanup_errors, ['volume_remove_failed'])
        journal = self.journal((('volume', 'exists'), 0, b''))
        journal.volume_owned = True
        with patch.object(journal, '_inspect_volume_labels', return_value={owner.PROOF_OWNER_LABEL: RUN_ID}):
            journal._teardown_volume()
        self.assertEqual(journal.cleanup_errors, ['volume_remove_failed'])
        journal = self.journal((('run',), 1, b''))
        journal.worktree_owned, journal.worktree_dev_ino = True, (1, 2)
        journal._teardown_worktree()
        self.assertEqual(journal.cleanup_errors, ['worktree_remove_failed'])


class OwnerControlTests(unittest.TestCase):
    def test_the_lifeline_and_control_frames(self):
        read_fd, write_fd = os.pipe()
        os.close(write_fd)
        self.assertTrue(owner._lifeline_closed(read_fd))
        os.close(read_fd)
        self.assertTrue(owner._lifeline_closed(read_fd))
        sock, peer = socket.socketpair()
        self.addCleanup(sock.close)
        self.addCleanup(peer.close)
        life_r, life_w = os.pipe()
        self.addCleanup(os.close, life_r)
        self.addCleanup(os.close, life_w)
        writer = threading.Timer(0.3, lambda: peer.sendall(b'"x": 1}\n'))
        writer.start()
        self.addCleanup(writer.join, 5)
        peer.sendall(b'{')
        self.assertEqual(owner._recv_line(sock, life_r), {'x': 1})
        # The peer then hangs up, so a missing size limit fails this test instead of hanging it.
        with patch.object(owner, '_MAX_CMD_BYTES', 4):
            peer.sendall(b'123456')
            peer.shutdown(socket.SHUT_WR)
            with self.assertRaisesRegex(owner.CleanupOwnerError, 'exceeds limit'):
                owner._recv_line(sock, life_r)
        sock2, peer2 = socket.socketpair()
        self.addCleanup(sock2.close)
        peer2.close()
        self.assertIsNone(owner._recv_line(sock2, life_r))

    def test_slot_operations_need_a_created_journal(self):
        with self.assertRaisesRegex(owner.CleanupOwnerError, 'not created'):
            owner._handle_slot_op(owner._OP_PREPARE_SLOT, {'slot_key': 's'}, None)
        journal = Mock()
        for op, method in ((owner._OP_PREPARE_SLOT, 'prepare_slot'), (owner._OP_BEGIN_SLOT, 'begin_slot_create'),
                           (owner._OP_FINISH_SLOT, 'finish_slot_create'),
                           (owner._OP_LEASE_RELEASED, 'mark_lease_released')):
            owner._handle_slot_op(op, {'slot_key': 's', 'cid': 'c'}, journal)
            self.assertTrue(getattr(journal, method).called, method)
        journal.reset_mock()
        owner._handle_slot_op('other', {'slot_key': 's'}, journal)
        self.assertEqual(journal.method_calls, [])

    def dispatch(self, msg, journal=None):
        sock, peer = socket.socketpair()
        self.addCleanup(sock.close)
        self.addCleanup(peer.close)
        state = {'journal': journal}
        done = owner._dispatch_owner_op(sock, msg, state)
        peer.settimeout(2)
        return done, json.loads(peer.recv(65536).split(b'\n')[0]), state

    def test_dispatch_routes_each_operation(self):
        journal = Mock(teardown=Mock(return_value={'cleanup_verified': True}))
        with self.assertRaisesRegex(owner.CleanupOwnerError, 'already created'):
            self.dispatch({'op': 'create'}, journal)
        self.assertEqual(self.dispatch({'op': owner._OP_FINISH_SLOT, 'slot_key': 's', 'cid': 'c'}, journal)[:2],
                         (False, {'ok': True}))
        with self.assertRaisesRegex(owner.CleanupOwnerError, 'not created'):
            self.dispatch({'op': owner._OP_REGISTER_SESSION_ROOT})
        self.assertEqual(self.dispatch({'op': owner._OP_REGISTER_SESSION_ROOT, 'session_root': '/x'}, journal)[1],
                         {'ok': True})
        self.assertEqual(self.dispatch({'op': 'bogus'})[:2], (False, {'ok': False, 'error': 'unknown_op'}))
        done, reply, _ = self.dispatch({'op': 'teardown'})
        self.assertEqual((done, reply['result']['cleanup_verified']), (True, True))
        info = {'pod_id': 'p'}
        with patch.object(owner._OwnershipJournal, 'create_under_lock', return_value=info):
            done, reply, state = self.dispatch({'op': 'create', 'run_id': RUN_ID, 'instance': INSTANCE,
                                                'level': 's0:c1,c2', 'agent_image_id': IMAGE, 'sandbox_dir': '/s',
                                                'lock_helper': '/h', 'state_dir': '/d'})
        self.assertEqual((reply['result'], type(state['journal'])), (info, owner._OwnershipJournal))
        for msg, message in (({'run_id': 'x', 'instance': INSTANCE, 'level': 's0:c1,c2', 'agent_image_id': IMAGE},
                              'invalid run_id'),
                             ({'run_id': RUN_ID, 'instance': INSTANCE, 'level': 'x', 'agent_image_id': IMAGE},
                              'invalid SELinux level')):
            with self.subTest(message=message), self.assertRaisesRegex(owner.CleanupOwnerError, message):
                owner._build_journal_from_msg({**msg, 'sandbox_dir': '/s'})

    def run_loop(self, messages):
        sock, peer = socket.socketpair()
        life_r, life_w = os.pipe()
        replies = []

        def drive():
            try:
                with peer:
                    peer.settimeout(5)
                    for message in messages:
                        peer.sendall(json.dumps(message).encode() + b'\n')
                        replies.append(json.loads(peer.recv(65536).split(b'\n')[0]))
            finally:
                # Closing the lifeline ends the owner loop even if the driver fails.
                os.close(life_w)

        driver = threading.Thread(target=drive, daemon=True)
        driver.start()
        self.addCleanup(driver.join, 5)
        previous = signal.getsignal(signal.SIGINT)
        self.addCleanup(signal.signal, signal.SIGINT, previous)
        self.assertEqual(owner._owner_loop(sock.detach(), life_r), 0)
        driver.join(5)
        return replies

    def test_the_owner_loop_reports_errors_and_tears_down_a_partial_create(self):
        create = {'op': 'create', 'run_id': RUN_ID, 'instance': INSTANCE, 'level': 's0:c1,c2',
                  'agent_image_id': IMAGE, 'sandbox_dir': '/s', 'lock_helper': '/absent', 'state_dir': '/d'}
        with patch.object(owner._OwnershipJournal, 'teardown') as teardown:
            replies = self.run_loop([{'op': 'bogus'}, {'op': owner._OP_PREPARE_SLOT, 'slot_key': 's'}, create])
        self.assertEqual([reply['ok'] for reply in replies], [False, False, False])
        self.assertEqual(replies[0]['error'], 'unknown_op')
        teardown.assert_called_once_with()


class _Peer:
    """Answer each client RPC line with the next scripted reply."""

    def __init__(self, test, *replies):
        self.client, self.server = socket.socketpair()
        test.addCleanup(self.server.close)
        self.received = []

        def serve():
            with self.server:
                for reply in replies:
                    line = b''
                    while not line.endswith(b'\n'):
                        chunk = self.server.recv(4096)
                        if not chunk:
                            return
                        line += chunk
                    self.received.append(json.loads(line))
                    if reply is not None:
                        self.server.sendall(reply)

        self.thread = threading.Thread(target=serve, daemon=True)
        self.thread.start()
        test.addCleanup(self.thread.join, 5)
        # Cleanups run last-in first-out: closing the client first ends a server still waiting to read.
        test.addCleanup(self.client.close)


class DetachedClientTests(unittest.TestCase):
    def client(self, *replies):
        peer = _Peer(self, *replies)
        client = owner.DetachedShellCleanupOwner()
        client._sock = peer.client
        return client, peer

    def test_every_operation_is_one_rpc(self):
        ok = b'{"ok": true, "result": {"done": 1}}\n'
        client, peer = self.client(*([ok] * 7))
        self.assertEqual(client.create(spec=_spec(Path('/j')), lock_helper=Path('/h'), state_dir=Path('/d')),
                         {'done': 1})
        client.register_session_root('/r')
        client.prepare_slot('s', container_name='c')
        client.begin_slot_create('s', container_name='c')
        client.finish_slot_create('s', 'c' * 64)
        client.mark_lease_released('s')
        self.assertEqual(client.teardown(), {'done': 1})
        peer.thread.join(5)
        self.assertEqual([msg['op'] for msg in peer.received],
                         ['create', 'register_session_root', 'prepare_slot', 'begin_slot_create',
                          'finish_slot_create', 'mark_lease_released', 'teardown'])
        self.assertIsNone(client._sock)

    def test_rpc_failures(self):
        with self.assertRaisesRegex(owner.CleanupOwnerError, 'not started'):
            owner.DetachedShellCleanupOwner()._rpc({'op': 'x'})
        client, _ = self.client(b'{"ok": false, "error": "no"}\n')
        with self.assertRaisesRegex(owner.CleanupOwnerError, '^no$'):
            client._rpc({'op': 'x'})
        client, _ = self.client(b'x' * 100)
        with patch.object(owner, '_MAX_CMD_BYTES', 50), self.assertRaisesRegex(owner.CleanupOwnerError, 'exceeds'):
            client._rpc({'op': 'x'})
        client, _ = self.client(None)
        with self.assertRaisesRegex(owner.CleanupOwnerError, 'disconnected'):
            client._rpc({'op': 'x'})

    def test_closing_an_unstarted_client_is_a_no_op(self):
        client = owner.DetachedShellCleanupOwner()
        client.close()
        self.assertIsNone(client._proc)

    def test_start_spawns_the_owner_and_cleans_up_on_failure(self):
        proc = Mock()
        client = owner.DetachedShellCleanupOwner(helper_module=Path('/m.py'))
        with patch.object(owner.subprocess, 'Popen', return_value=proc) as popen:
            client.start()
        self.assertEqual(popen.call_args.args[0][2:4], ['/m.py', '--owner'])
        client.close()
        proc.wait.assert_called_once_with(timeout=10)
        before = set(os.listdir('/proc/self/fd'))
        with patch.object(owner.subprocess, 'Popen', side_effect=OSError('no python')), self.assertRaises(OSError):
            owner.DetachedShellCleanupOwner().start()
        self.assertEqual(set(os.listdir('/proc/self/fd')), before)

    def test_the_entry_point_runs_only_the_owner_command(self):
        with patch.object(sys, 'argv', ['shell_cleanup_owner.py']), self.assertRaises(SystemExit) as caught:
            runpy.run_path(owner.__file__, run_name='__main__')
        self.assertEqual(caught.exception.code, 2)
        sock, peer = socket.socketpair()
        peer.close()
        life_r, life_w = os.pipe()
        os.close(life_w)
        previous = signal.getsignal(signal.SIGINT)
        self.addCleanup(signal.signal, signal.SIGINT, previous)
        with patch.object(sys, 'argv', ['shell_cleanup_owner.py', '--owner', str(sock.detach()), str(life_r)]), \
                self.assertRaises(SystemExit) as caught:
            runpy.run_path(owner.__file__, run_name='__main__')
        self.assertEqual(caught.exception.code, 0)


if __name__ == '__main__':
    unittest.main()
