"""Offline retirement tests with synthetic waitid and cgroup2 evidence."""

from contextlib import ExitStack
import os
import signal
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from peer_acquisition_quiescence import QuiescenceError
import peer_guest_retire as retirement
from peer_guest_spawn import RoleCustody
from peer_guest_supervisor import RoleCgroup


_PID = 123
_PIDFD = 50
_KILLFD = 51
_EVENTSFD = 52
_GROUP = RoleCgroup(20, 100, 1000)
_DEADLINE = 2


def _exit(*, pid=_PID, code=os.CLD_EXITED, status=0):
    return SimpleNamespace(si_pid=pid, si_code=code, si_status=status)


def _info(inode, mode):
    return SimpleNamespace(st_dev=_GROUP.dev, st_ino=inode, st_mode=mode, st_nlink=1)


class GuestRetireTests(unittest.TestCase):
    def setUp(self):
        patches = ExitStack()
        self.addCleanup(patches.close)
        self.patch = lambda name, **options: patches.enter_context(
            patch(f"peer_guest_retire.{name}", **options)
        )
        syscalls = SimpleNamespace(**vars(os))
        for module in ("peer_guest_retire", "peer_guest_spawn", "peer_acquisition_quiescence"):
            patches.enter_context(patch(f"{module}.os", syscalls))
        self.custody = RoleCustody()
        self.custody._pid = _PID
        self.custody._used = True
        self.custody._released = True
        self.now = 1.0
        self.events = []
        self.waitid = self.patch("os.waitid", side_effect=self._wait)
        self.empty = self.patch("require_empty_cgroup", side_effect=self._empty)
        self.patch("time.monotonic", side_effect=lambda: self.now)
        self.sleep = self.patch("time.sleep", side_effect=self._sleep)
        self.pidfd_open = self.patch("os.pidfd_open", return_value=_PIDFD)
        self.pidfd_signal = self.patch("signal.pidfd_send_signal")
        self.close = self.patch("os.close")
        self.patch("os.kill", side_effect=AssertionError("numeric kill is out of scope"))

    def _wait(self, identifier, pid, flags):
        self.events.append(("wait", identifier, pid, flags))
        return _exit()

    def _empty(self, fd, dev, inode):
        self.events.append(("empty", fd, dev, inode))

    def _sleep(self, delay):
        self.now += delay

    def _retire(self, force=False):
        return retirement.retire_role(self.custody, _GROUP, _DEADLINE, force=force)

    def _force_fixture(self, *, kill_result=2, event_bytes=None, bad_kill_identity=False):
        files = {"cgroup.kill": _info(2000, stat.S_IFREG | 0o200),
                 "cgroup.events": _info(2001, stat.S_IFREG | 0o400)}
        by_fd = {_GROUP.fd: _info(_GROUP.ino, stat.S_IFDIR | 0o700),
                 _KILLFD: files["cgroup.kill"], _EVENTSFD: files["cgroup.events"]}
        if bad_kill_identity:
            by_fd[_KILLFD] = _info(9000, stat.S_IFREG | 0o200)

        def stat_leaf(name, *, dir_fd, follow_symlinks):
            self.assertEqual((dir_fd, follow_symlinks), (_GROUP.fd, False))
            return files[name]

        def open_leaf(name, flags, *, dir_fd):
            self.assertEqual(dir_fd, _GROUP.fd)
            self.assertEqual(flags & (os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK),
                             os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
            if name == "cgroup.kill":
                self.assertEqual(flags & os.O_ACCMODE, os.O_WRONLY)
                return _KILLFD
            self.assertEqual(name, "cgroup.events")
            self.assertEqual(flags & os.O_ACCMODE, os.O_RDONLY)
            return _EVENTSFD

        def write(fd, raw):
            self.assertEqual((fd, raw), (_KILLFD, b"1\n"))
            self.events.append(("kill group",))
            return kill_result

        def read(fd, size, offset):
            self.assertEqual(fd, _EVENTSFD)
            block = next(blocks)
            self.assertLessEqual(len(block), size)
            self.assertLessEqual(offset, size)
            return block

        if event_bytes is None:
            event_bytes = [b"populated 0\nfrozen 0\n", b""]
        blocks = iter(event_bytes)
        self.patch("os.stat", side_effect=stat_leaf)
        self.patch("os.fstat", side_effect=lambda fd: by_fd[fd])
        self.patch("os.open", side_effect=open_leaf)
        self.patch("os.pread", side_effect=read)
        return self.patch("os.write", side_effect=write)

    def test_normal_requires_prior_exit_and_empty_cgroup_before_exact_reap(self):
        self.assertIsNone(self._retire())
        self.assertEqual(self.events, [
            ("wait", os.P_PID, _PID, os.WEXITED | os.WNOHANG | os.WNOWAIT),
            ("empty", _GROUP.fd, _GROUP.dev, _GROUP.ino),
            ("wait", os.P_PID, _PID, os.WEXITED | os.WNOHANG),
            ("empty", _GROUP.fd, _GROUP.dev, _GROUP.ino),
        ])
        self.assertIsNone(self.custody._pid)
        self.pidfd_open.assert_not_called()
        with self.assertRaisesRegex(retirement.RoleRetireError, "fresh"):
            self._retire(force=True)

    def test_normal_does_not_consume_live_nonzero_or_foreign_wait_status(self):
        for status in (None, _exit(status=1), _exit(pid=_PID + 1)):
            with self.subTest(status=status):
                self.custody = RoleCustody()
                self.custody._pid = _PID
                self.waitid.reset_mock()
                self.waitid.side_effect = None
                self.waitid.return_value = status
                with self.assertRaises(retirement.RoleRetireError):
                    self._retire()
                self.waitid.assert_called_once_with(os.P_PID, _PID,
                                                    os.WEXITED | os.WNOHANG | os.WNOWAIT)
        self.empty.assert_not_called()

    def test_normal_busy_cgroup_prevents_reap(self):
        self.empty.side_effect = QuiescenceError("synthetic populated cgroup")
        with self.assertRaises(retirement.RoleRetireError):
            self._retire()
        self.waitid.assert_called_once()
        self.assertEqual(self.custody._pid, _PID)

    def test_reap_requires_same_pid_code_and_status(self):
        for final in (None, _exit(pid=_PID + 1), _exit(status=1),
                      _exit(code=os.CLD_KILLED, status=int(signal.SIGKILL))):
            with self.subTest(final=final):
                self.custody = RoleCustody()
                self.custody._pid = _PID
                self.empty.reset_mock()
                self.waitid.side_effect = [_exit(), final]
                with self.assertRaises(retirement.RoleRetireError):
                    self._retire()
                self.empty.assert_called_once()
                self.assertTrue(self.custody._lost)
                self.assertEqual(self.custody._pid, _PID)

    def test_post_reap_uncertainty_prevents_success_and_retry(self):
        self.empty.side_effect = [None, QuiescenceError("uncertain post-reap state")]
        with self.assertRaises(retirement.RoleRetireError):
            self._retire()
        self.assertIsNone(self.custody._pid)
        with self.assertRaisesRegex(retirement.RoleRetireError, "fresh"):
            self._retire(force=True)

    def test_force_before_placement_signals_exact_live_pidfd_and_kills_group_once(self):
        self.custody._released = False
        killed = _exit(code=os.CLD_KILLED, status=int(signal.SIGKILL))
        self.waitid.side_effect = [None, None, None, killed, killed]
        write = self._force_fixture(event_bytes=[
            b"populated 1\nfrozen 0\n", b"", b"populated 0\nfrozen 0\n", b"",
        ])
        try:
            raise KeyboardInterrupt
        except KeyboardInterrupt:
            self.assertIsNone(self._retire(force=True))
        self.pidfd_open.assert_called_once_with(_PID, 0)
        self.pidfd_signal.assert_called_once_with(_PIDFD, signal.SIGKILL)
        write.assert_called_once()
        self.sleep.assert_called_once()
        self.assertEqual(self.empty.call_count, 2)
        self.assertIsNone(self.custody._pid)
        self.assertEqual([call.args[0] for call in self.close.call_args_list],
                         [_PIDFD, _KILLFD, _EVENTSFD, _EVENTSFD])

    def test_uncertain_writer_still_attempts_force_and_reap_but_never_succeeds(self):
        self.custody._release_writer = 60
        write = self._force_fixture()
        with self.assertRaisesRegex(retirement.RoleRetireError, "uncertain"):
            self._retire(force=True)
        self.pidfd_open.assert_not_called()
        write.assert_called_once()
        self.assertIsNone(self.custody._pid)
        self.assertTrue(self.custody.release_writer_uncertain)

    def test_no_child_can_retire_only_once_via_exact_group(self):
        self.custody = RoleCustody()
        write = self._force_fixture()
        self.assertIsNone(self._retire(force=True))
        with self.assertRaisesRegex(retirement.RoleRetireError, "fresh"):
            self._retire(force=True)
        write.assert_called_once()
        self.waitid.assert_not_called()

    def test_pidfd_close_error_is_not_treated_as_signal_esrch(self):
        killed = _exit(code=os.CLD_KILLED, status=int(signal.SIGKILL))
        self.waitid.side_effect = lambda *_: None if self.waitid.call_count <= 2 else killed
        write = self._force_fixture()
        self.close.side_effect = [ProcessLookupError(), None, None]
        with self.assertRaisesRegex(retirement.RoleRetireError, "uncertain"):
            self._retire(force=True)
        write.assert_called_once()
        self.assertIsNone(self.custody._pid)

    def test_final_live_wait_crossing_deadline_does_not_signal(self):
        def still_live(*_args):
            if self.waitid.call_count == 2:
                self.now = _DEADLINE
            return None

        self.waitid.side_effect = still_live
        write = self._force_fixture()
        with self.assertRaisesRegex(retirement.RoleRetireError, "deadline"):
            self._retire(force=True)
        self.pidfd_open.assert_called_once_with(_PID, 0)
        self.pidfd_signal.assert_not_called()
        self.close.assert_called_once_with(_PIDFD)
        write.assert_not_called()

    def test_wrong_live_wait_identity_cannot_signal_but_force_still_clears_group(self):
        self.waitid.side_effect = [_exit(pid=_PID + 1)]
        write = self._force_fixture()
        with self.assertRaisesRegex(retirement.RoleRetireError, "uncertain"):
            self._retire(force=True)
        self.pidfd_open.assert_not_called()
        write.assert_called_once()
        self.assertTrue(self.custody._lost)

    def test_unconfirmed_cgroup_write_or_leaf_refuses_success(self):
        for wrong_identity in (False, True):
            with self.subTest(wrong_identity=wrong_identity):
                self.custody = RoleCustody()
                write = self._force_fixture(kill_result=1, bad_kill_identity=wrong_identity)
                with self.assertRaisesRegex(retirement.RoleRetireError, "uncertain"):
                    self._retire(force=True)
                self.assertEqual(write.call_count, 0 if wrong_identity else 1)

    def test_busy_group_recensus_is_bounded_without_reissuing_force(self):
        self.custody = RoleCustody()
        self.now = _DEADLINE - 0.02
        write = self._force_fixture(event_bytes=[b"populated 1\n", b""])
        with self.assertRaisesRegex(retirement.RoleRetireError, "deadline"):
            self._retire(force=True)
        write.assert_called_once()
        self.empty.assert_not_called()

    def test_expired_cleanup_attempt_is_terminal_before_any_force(self):
        self.now = _DEADLINE
        write = self._force_fixture()
        with self.assertRaisesRegex(retirement.RoleRetireError, "deadline"):
            self._retire(force=True)
        self.now = 1
        with self.assertRaisesRegex(retirement.RoleRetireError, "fresh"):
            self._retire(force=True)
        self.waitid.assert_not_called()
        write.assert_not_called()


if __name__ == "__main__":
    unittest.main()
