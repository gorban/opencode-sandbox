"""Offline nft transport tests with mocked children and anonymous local pipes."""

from contextlib import ExitStack, nullcontext
import fcntl
import hashlib
import os
import signal
import selectors
import stat
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from peer_guest_firewall import NetNamespace, NftResult, _LIST_POLICY, _LIST_TABLES
import peer_guest_nft as nft
from test_peer_acquisition_plan import _load, _raw, _record


_BINARY_BYTES = b"synthetic nft executable"
_BINARY = nft.NftBinary("/usr/bin/nft", 40, 41, hashlib.sha256(_BINARY_BYTES).hexdigest())
_NS = NetNamespace(81, 82)
_NS_FD = 83
_DEADLINE = 5
_CLEANUP_DEADLINE = 8
_PID = 505


def _info(dev, ino, mode, *, uid=0, size=1):
    return SimpleNamespace(st_dev=dev, st_ino=ino, st_mode=mode, st_nlink=1, st_uid=uid,
                           st_size=size, st_atime_ns=0, st_mtime_ns=0, st_ctime_ns=0)


class NftPinsTests(unittest.TestCase):
    def _binary_syscalls(self, *, ancestor=None, file_info=None, data=_BINARY_BYTES):
        ordinary = _info(_BINARY.dev, _BINARY.ino, stat.S_IFREG | 0o755, size=len(_BINARY_BYTES))
        directory = _info(40, 1, stat.S_IFDIR | 0o755)
        infos = {
            10: directory, 11: directory if ancestor is None else ancestor,
            12: directory, 13: ordinary if file_info is None else file_info,
        }
        syscalls = SimpleNamespace(
            open=Mock(side_effect=(10, 11, 12, 13)), close=Mock(),
            fstat=Mock(side_effect=infos.__getitem__), stat=Mock(return_value=ordinary),
            pread=Mock(side_effect=lambda _fd, limit, offset: data[offset:offset + limit]),
        )
        return syscalls

    def test_root_ancestry_and_final_leaf_are_opened_descriptor_relative(self):
        calls = self._binary_syscalls()
        with (patch.object(nft, "os", calls),
              patch.object(nft.time, "monotonic", return_value=1)):
            nft._verify_binary(_BINARY, _DEADLINE)
        self.assertEqual([(call.args[0], call.kwargs.get("dir_fd")) for call in calls.open.call_args_list],
                         [("/", None), ("usr", 10), ("bin", 11), ("nft", 12)])
        self.assertTrue(all(call.args[1] & os.O_NOFOLLOW for call in calls.open.call_args_list))
        calls.stat.assert_called_once_with("nft", dir_fd=12, follow_symlinks=False)
        self.assertEqual([call.args[0] for call in calls.close.call_args_list], [13, 12, 11, 10])

    def test_untrusted_ancestor_wrong_inode_or_digest_fail(self):
        variants = (
            {"ancestor": _info(40, 2, stat.S_IFDIR | 0o775)},
            {"ancestor": _info(40, 2, stat.S_IFDIR | 0o755, uid=5)},
            {"file_info": _info(40, 50, stat.S_IFREG | 0o755)},
            {"data": b"x" * len(_BINARY_BYTES)},
        )
        for variant in variants:
            with self.subTest(variant=tuple(variant)):
                calls = self._binary_syscalls(**variant)
                with (
                    patch.object(nft, "os", calls),
                    patch.object(nft.time, "monotonic", return_value=1),
                    self.assertRaises(nft.GuestNftError),
                ):
                    nft._verify_binary(_BINARY, _DEADLINE)
                self.assertEqual(calls.open.call_count, calls.close.call_count)

    def test_namespace_checks_held_and_running_task_independently(self):
        pinned = _info(_NS.dev, _NS.ino, stat.S_IFREG | 0o444)
        wrong = _info(_NS.dev, _NS.ino + 1, stat.S_IFREG | 0o444)
        for current in (pinned, wrong):
            with self.subTest(inode=current.st_ino):
                calls = SimpleNamespace(fstat=Mock(return_value=pinned), stat=Mock(return_value=current))
                with (patch.object(nft, "os", calls),
                      patch.object(nft.time, "monotonic", return_value=1)):
                    if current is pinned:
                        nft._verify_namespace(_NS_FD, _NS, _DEADLINE)
                    else:
                        with self.assertRaisesRegex(nft.GuestNftError, "namespace"):
                            nft._verify_namespace(_NS_FD, _NS, _DEADLINE)
                calls.fstat.assert_called_once_with(_NS_FD)
                calls.stat.assert_called_once_with("/proc/thread-self/ns/net")


class NftRunTests(unittest.TestCase):
    def setUp(self):
        self.scopes = ExitStack()
        self.addCleanup(self.scopes.close)
        self.plan = _load(_raw(_record()))
        self.stopped = False
        self.nft = nft.GuestNft(
            _BINARY, self.plan, _NS_FD, _NS, deadline=_DEADLINE, cleanup_deadline=_CLEANUP_DEADLINE,
            stop_requested=lambda: self.stopped,
        )
        self.batch = self.nft._batch
        self.flow = []
        self.scopes.enter_context(patch.object(nft.os, "getresuid", return_value=(0, 0, 0)))
        self.scopes.enter_context(patch.object(nft.threading, "active_count", return_value=1))
        self.scopes.enter_context(patch.object(nft.threading, "get_native_id", return_value=os.getpid()))
        self.scopes.enter_context(patch.object(nft.time, "monotonic", return_value=1))
        self.binary = self.scopes.enter_context(patch.object(nft, "_verify_binary",
                                                             side_effect=lambda *a: self.flow.append("binary")))
        self.namespace = self.scopes.enter_context(patch.object(nft, "_verify_namespace",
                                                                side_effect=lambda *a: self.flow.append("ns")))
        self.launch = self.scopes.enter_context(patch.object(nft.subprocess, "Popen"))
        self.waitid = self.scopes.enter_context(patch.object(nft.os, "waitid", return_value=
                                                            SimpleNamespace(si_pid=_PID, si_code=os.CLD_EXITED,
                                                                            si_status=0)))
        self.kill = self.scopes.enter_context(patch.object(nft.os, "killpg"))

    def process(self, stdout=b"", stderr=b""):
        streams = []
        for data in (stdout, stderr):
            reader, writer = os.pipe()
            streams.append(self.scopes.enter_context(os.fdopen(reader, "rb", buffering=0)))
            try:
                os.write(writer, data)
            finally:
                os.close(writer)
        process = SimpleNamespace(pid=_PID, stdout=streams[0], stderr=streams[1], returncode=None)

        def wait(*, timeout):
            self.assertGreater(timeout, 0)
            self.flow.append("reap")
            process.returncode = 0
            return 0

        def launch(*_args, **_kwargs):
            self.flow.append("launch")
            return process

        process.wait = Mock(side_effect=wait)
        self.launch.side_effect = launch
        return process

    def test_closed_nft_invocation_and_checks_bracket_child_reap(self):
        process = self.process(b'{"nftables":[]}')
        result = self.nft.run(_LIST_TABLES, None, _DEADLINE)
        self.assertEqual(result, NftResult(_NS, 0, b'{"nftables":[]}', b""))
        self.assertEqual(self.flow, ["binary", "ns", "launch", "reap", "binary", "ns"])
        self.launch.assert_called_once_with(
            ("/usr/bin/nft", *_LIST_TABLES), cwd="/", env={"PATH": "/usr/bin", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True,
            start_new_session=True, bufsize=0, umask=0o077,
        )
        self.kill.assert_called_once_with(_PID, signal.SIGKILL)
        self.assertTrue(process.stdout.closed and process.stderr.closed)
        self.assertFalse(self.nft.pending)

    def test_only_exact_closed_invocation_patterns_are_allowed(self):
        for args, payload in (
            (("flush", "ruleset"), None), (_LIST_POLICY, b"other"), (_LIST_TABLES + ("-f",), None),
            (nft._INSTALL, self.batch + b"flush ruleset\n"), (nft._INSTALL, None),
            (nft._DELETE + ("001",), None), (nft._DELETE + ("18446744073709551616",), None),
            (("delete", "table", "inet", "oc_peer_acquisition"), None),
        ):
            with self.subTest(args=args), self.assertRaisesRegex(nft.GuestNftError, "command"):
                self.nft.run(args, payload, _DEADLINE)
        self.launch.assert_not_called()

    def test_install_hands_off_exact_sealed_batch(self):
        self.process()
        fd = 714
        seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
        with (
            patch.object(nft.os, "memfd_create", return_value=fd),
            patch.object(nft.os, "write", return_value=len(self.batch)) as write,
            patch.object(nft.os, "lseek", return_value=0) as seek,
            patch.object(nft.fcntl, "fcntl", side_effect=(0, seals)) as seal,
            patch.object(nft, "_close_fd") as close,
        ):
            self.assertEqual(self.nft.run(nft._INSTALL, self.batch, _DEADLINE), NftResult(_NS, 0, b"", b""))
        write.assert_called_once_with(fd, self.batch)
        seek.assert_called_once_with(fd, 0, os.SEEK_SET)
        self.assertEqual([call.args for call in seal.call_args_list],
                         [(fd, fcntl.F_ADD_SEALS, seals), (fd, fcntl.F_GET_SEALS)])
        self.assertEqual(self.launch.call_args.kwargs["stdin"], fd)
        close.assert_called_once_with(fd)

    def test_readonly_full_ruleset_and_exact_delete_handle(self):
        for args, stdout, deadline in ((nft._LIST_RULESET, b"opaque ruleset", _DEADLINE),
                                      (nft._DELETE + ("18446744073709551615",), b"", _CLEANUP_DEADLINE)):
            with self.subTest(args=args):
                self.process(stdout)
                self.assertEqual(self.nft.run(args, None, deadline).stdout, stdout)
                self.assertEqual(self.launch.call_args.args[0], (_BINARY.path, *args))

    def test_bounded_output_refuses_mutation_stdout_or_command_diagnostics(self):
        for stdout, stderr in ((b"x", b""), (b"", b"synthetic private nft diagnostic")):
            with self.subTest(stdout=bool(stdout)):
                process = self.process(stdout, stderr)
                with self.assertRaisesRegex(nft.GuestNftError, "cap|diagnostics"):
                    self.nft.run(nft._DELETE + ("1",), None, _CLEANUP_DEADLINE)
                process.wait.assert_called_once()
                self.assertTrue(process.stdout.closed and process.stderr.closed)

    def test_post_reap_namespace_or_binary_mismatch_prevents_success(self):
        for pin in (self.namespace, self.binary):
            with self.subTest(pin=pin):
                self.flow.clear()
                self.process()
                prev = pin.side_effect
                pin.side_effect = [None, nft.GuestNftError("identity changed")]
                with self.assertRaisesRegex(nft.GuestNftError, "identity changed"):
                    self.nft.run(_LIST_TABLES, None, _DEADLINE)
                pin.side_effect = prev
                self.assertFalse(self.nft.pending)

    def test_invalid_wait_identity_withholds_signal_reap_and_output(self):
        process = self.process()
        self.waitid.return_value.si_pid = _PID + 1
        with self.assertRaisesRegex(nft.GuestNftError, "could not be confirmed"):
            self.nft.run(_LIST_TABLES, None, _DEADLINE)
        self.kill.assert_not_called()
        process.wait.assert_not_called()
        self.assertTrue(process.stdout.closed and process.stderr.closed)
        self.assertTrue(self.nft.pending)

    def test_deadline_and_nonroot_prevents_exec(self):
        with self.assertRaisesRegex(nft.GuestNftError, "deadline"):
            self.nft.run(_LIST_TABLES, None, 1)
        with (patch.object(nft.os, "getresuid", return_value=(0, 0, 1)),
              self.assertRaisesRegex(nft.GuestNftError, "sole-parent root")):
            self.nft.run(_LIST_TABLES, None, _DEADLINE)
        self.launch.assert_not_called()

    def test_first_control_survives_retirement_and_postcheck_failures(self):
        original = KeyboardInterrupt()
        process = self.process()
        self.namespace.side_effect = [None, SystemExit(31)]
        self.kill.side_effect = PermissionError()
        with (patch.object(nft, "_capture", side_effect=original),
              self.assertRaises(KeyboardInterrupt) as observed):
            self.nft.run(_LIST_TABLES, None, _DEADLINE)
        self.assertIs(observed.exception, original)
        self.assertTrue(process.stdout.closed and process.stderr.closed)
        self.assertTrue(self.nft.pending)

    def test_operation_stop_before_or_late_in_preflight_withholds_launch(self):
        for stopped_at in ("before", "preflight", "mask"):
            with self.subTest(stopped_at=stopped_at):
                self.launch.reset_mock()
                self.process()
                self.stopped = stopped_at == "before"

                def preflight(*_args, stopped_at=stopped_at):
                    if stopped_at == "preflight":
                        self.stopped = True

                pending = {signal.SIGTERM} if stopped_at == "mask" else set()
                with (
                    patch.object(nft, "_verify_namespace", side_effect=preflight),
                    patch.object(nft.signal, "sigpending", return_value=pending),
                    self.assertRaisesRegex(nft.GuestNftError, "stop"),
                ):
                    self.nft.run(_LIST_POLICY, None, _DEADLINE)
                self.launch.assert_not_called()
                self.assertFalse(self.nft.pending)

    def test_latched_stop_during_bounded_drain_refuses_output_but_retires_child(self):
        process = self.process(b"synthetic stdout")
        select = selectors.PollSelector.select

        def during_poll(selector, timeout):
            self.assertLessEqual(timeout, 0.1)
            ready = select(selector, 0)
            self.stopped = True
            return ready

        with (
            patch.object(selectors.PollSelector, "select", during_poll),
            self.assertRaisesRegex(nft.GuestNftError, "stop"),
        ):
            self.nft.run(_LIST_POLICY, None, _DEADLINE)
        self.kill.assert_called_once_with(_PID, signal.SIGKILL)
        process.wait.assert_called_once()
        self.assertTrue(process.stdout.closed and process.stderr.closed)
        self.assertFalse(self.nft.pending)

    def test_active_stop_after_child_reap_withholds_receipt(self):
        process = self.process(b"synthetic stdout")
        original = process.wait.side_effect

        def retire(*, timeout):
            status = original(timeout=timeout)
            self.stopped = True
            return status

        process.wait.side_effect = retire
        with self.assertRaisesRegex(nft.GuestNftError, "stop"):
            self.nft.run(_LIST_POLICY, None, _DEADLINE)
        self.assertTrue(process.stdout.closed and process.stderr.closed)
        self.assertFalse(self.nft.pending)

    def test_deadline_pins_separate_active_from_cleanup_commands(self):
        for args, payload, deadline in (
            (nft._INSTALL, self.batch, _CLEANUP_DEADLINE),
            (nft._DELETE + ("1",), None, _DEADLINE),
            (_LIST_POLICY, None, _CLEANUP_DEADLINE + 1),
        ):
            with self.subTest(args=args, deadline=deadline):
                self.launch.reset_mock()
                self.process()
                with (patch.object(nft, "_batch_input", return_value=nullcontext(subprocess.DEVNULL)),
                      self.assertRaisesRegex(nft.GuestNftError, "command|deadline")):
                    self.nft.run(args, payload, deadline)
                self.launch.assert_not_called()

    def test_cleanup_readback_and_exact_handle_delete_continue_despite_latched_stop(self):
        self.stopped = True
        for args, stdout in (
            (_LIST_POLICY, b"owned table"), (_LIST_TABLES, b"listed tables"),
            (nft._LIST_RULESET, b"restored baseline"),
            (nft._DELETE + ("17",), b""),
        ):
            with self.subTest(args=args):
                process = self.process(stdout)
                self.assertEqual(self.nft.run(args, None, _CLEANUP_DEADLINE).stdout, stdout)
                self.assertTrue(process.stdout.closed and process.stderr.closed)


if __name__ == "__main__":
    unittest.main()
