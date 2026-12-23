from contextlib import ExitStack, contextmanager
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from evidence import Unqualified
import owner
from owner import FinalHostRecord, GuestAttempt, GuestSeal, HostResult
from test_evidence import BINDING, DIGEST


REQUEST = b"local synthetic inference request"
REQUEST_DIGEST = hashlib.sha256(REQUEST).hexdigest()
PROMPT = b"synthetic ACP fixture frame\n"


class OwnerTests(unittest.TestCase):
    def setUp(self):
        scratch = self.enterContext(tempfile.TemporaryDirectory())
        self.guest_path = Path(scratch) / "guest.db"
        self.host_path = Path(scratch) / "host.db"
        self.seal = GuestSeal(BINDING, DIGEST)
        self.final = FinalHostRecord(BINDING, DIGEST)

    def guest(self, *, fresh=True, deadline=None):
        if deadline is None:
            deadline = time.monotonic() + 15
        return GuestAttempt(self.guest_path, BINDING, deadline, fresh=fresh)

    def host(self, *, fresh=True):
        return HostResult(self.host_path, BINDING, fresh=fresh)

    def write_prompt(self, guest):
        reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self.addCleanup(os.close, writer)
        self.addCleanup(os.close, reader)
        guest.write_prompt(writer, PROMPT)
        self.assertEqual(os.read(reader, 4096), PROMPT)

    def sockets(self):
        writer, fake = socket.socketpair()
        self.addCleanup(writer.close)
        self.addCleanup(fake.close)
        writer.setblocking(False)
        fake.settimeout(3)
        return writer, fake

    def assert_no_dispatch(self, guest):
        writer, fake = self.sockets()
        with self.assertRaises(Unqualified):
            guest.dispatch_once(writer, REQUEST)
        self.assertEqual(fake.recv(4096), b"")

    def test_exactly_one_physical_attempt_after_prompt(self):
        guest = self.guest()
        self.write_prompt(guest)
        writer, fake = self.sockets()
        self.assertEqual(guest.dispatch_once(writer, REQUEST), REQUEST_DIGEST)
        self.assertEqual(fake.recv(4096), REQUEST)
        self.assertEqual(fake.recv(4096), b"")
        self.assertEqual(guest.spent_digest(), REQUEST_DIGEST)
        self.assert_no_dispatch(guest)
        self.assert_no_dispatch(self.guest(fresh=False))

    def test_early_dispatch_consumes_no_inference(self):
        guest = self.guest()
        self.assert_no_dispatch(guest)
        self.assertIsNone(guest.spent_digest())

    def test_stop_after_prompt_blocks_inference(self):
        guest = self.guest()
        self.write_prompt(guest)
        guest.stop()
        self.assert_no_dispatch(guest)
        self.assertIsNone(guest.spent_digest())

    def after_first_transaction(self, guest, action):
        transaction = guest._journal.transaction
        acted = False

        def act_after_commit(exc_type, _exc, _traceback):
            nonlocal acted
            if exc_type is None and not acted:
                action()
                acted = True

        @contextmanager
        def transaction_with_action():
            with ExitStack() as stack:
                # LIFO order commits the reservation before the next action.
                stack.push(act_after_commit)
                yield stack.enter_context(transaction())

        return patch.object(guest._journal, "transaction", transaction_with_action)

    def test_reopened_guest_stop_after_reservation_blocks_prompt_bytes(self):
        guest = self.guest()
        stopper = self.guest(fresh=False)
        reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self.addCleanup(os.close, reader)
        self.addCleanup(os.close, writer)
        with (
            self.after_first_transaction(guest, stopper.stop),
            self.assertRaisesRegex(Unqualified, "fixture prompt write state unavailable"),
        ):
            guest.write_prompt(writer, PROMPT)
        with self.assertRaises(BlockingIOError):
            os.read(reader, 4096)
        self.assert_no_dispatch(guest)

    def test_expired_before_prompt(self):
        guest = self.guest(deadline=time.monotonic() - 1)
        reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self.addCleanup(os.close, reader)
        self.addCleanup(os.close, writer)
        with self.assertRaisesRegex(Unqualified, "deadline"):
            guest.write_prompt(writer, PROMPT)
        with self.assertRaises(BlockingIOError):
            os.read(reader, 4096)
        self.assert_no_dispatch(guest)

    def test_interrupted_prompt_has_one_syscall_and_no_bytes(self):
        self.assert_interrupted_write("prompt", 1)

    def test_interrupted_inference_has_one_syscall_and_no_bytes(self):
        self.assert_interrupted_write("inference", 2)

    def test_signal_notification_orders_controller_revocation_after_fenced_write(self):
        for stage in ("prompt", "inference"):
            with self.subTest(stage=stage):
                result = subprocess.run(
                    [
                        sys.executable, "-B", "-c",
                        "import sys; from test_owner import signal_ordering_probe; "
                        "signal_ordering_probe(*sys.argv[1:])",
                        stage, str(self.guest_path.with_name(stage + ".db")),
                    ],
                    cwd=Path(__file__).resolve().parent,
                    capture_output=True, text=True, timeout=12,
                )
                self.assertEqual(result.returncode, 0, result.stderr)

    def assert_interrupted_write(self, stage, write_number):
        strace = shutil.which("strace")
        if strace is None:
            self.skipTest("Linux strace is required to count interrupted writes")
        trace = subprocess.run(
            [
                strace, "-qq", "-e", "trace=write",
                "-e", f"inject=write:error=EINTR:signal=SIGUSR1:when={write_number}",
                sys.executable, "-B", "-c",
                "import sys; from test_owner import interrupted_write_probe; "
                "interrupted_write_probe(*sys.argv[1:])",
                stage, str(self.guest_path),
            ],
            cwd=Path(__file__).resolve().parent,
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(trace.returncode, 0, trace.stderr)
        report = json.loads(trace.stdout)
        writes = [
            line for line in trace.stderr.splitlines()
            if line.startswith(f"write({report['fd']},")
        ]
        self.assertEqual(len(writes), 1, trace.stderr)
        self.assertIn("EINTR", writes[0])
        self.assertIn("(INJECTED)", writes[0])
        self.assertEqual(report["received"], "")
        self.assertTrue(report["guard_blocked_signal"])
        self.assertTrue(report["signal_returned"])
        self.assertTrue(report["signal_mask_restored"])
        self.assertEqual(report["failure"], "fixture write interrupted")
        self.assertEqual(report["replay_failure"], "guest write authority is closed")
        if stage == "prompt":
            self.assertEqual(report["prompt_state"], "reserved")
            self.assertIsNone(report["spent_digest"])
        else:
            self.assertEqual(report["prompt_state"], "written")
            self.assertEqual(report["spent_digest"], REQUEST_DIGEST)

    def test_lineage_revoked_after_reservation_holds_spent_attempt(self):
        guest = self.guest()
        revoker = self.guest(fresh=False)
        self.write_prompt(guest)
        writer, fake = self.sockets()
        with (
            self.after_first_transaction(guest, revoker.revoke_lineage),
            self.assertRaisesRegex(Unqualified, "fixture inference reservation read-back failed"),
        ):
            guest.dispatch_once(writer, REQUEST)
        self.assertEqual(fake.recv(4096), b"")
        self.assertEqual(revoker.spent_digest(), REQUEST_DIGEST)
        self.assert_no_dispatch(revoker)

    def test_inheritable_writer_refused_before_spending(self):
        guest = self.guest()
        self.write_prompt(guest)
        writer, fake = self.sockets()
        writer.set_inheritable(True)
        with self.assertRaisesRegex(Unqualified, "unexpected fixture writer"):
            guest.dispatch_once(writer, REQUEST)
        self.assertEqual(fake.recv(4096), b"")
        self.assertIsNone(guest.spent_digest())

    def test_partial_send_closed_without_remainder(self):
        guest = self.guest()
        self.write_prompt(guest)
        writer, fake = self.sockets()
        writer.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        request = b"x" * 65536
        with self.assertRaisesRegex(Unqualified, "partial fixture inference write"):
            guest.dispatch_once(writer, request)
        observed = fake.recv(65536)
        self.assertTrue(0 < len(observed) < len(request))
        self.assertEqual(observed, request[:len(observed)])
        self.assertEqual(fake.recv(65536), b"")
        self.assertEqual(guest.spent_digest(), hashlib.sha256(request).hexdigest())
        self.assert_no_dispatch(self.guest(fresh=False))

    def test_hard_owner_death_before_first_physical_byte(self):
        self.assert_owner_death_at_write(0)

    def test_hard_owner_death_after_partial_physical_write(self):
        self.assert_owner_death_at_write(7)

    def assert_owner_death_at_write(self, physical_bytes):
        writer, fake = self.sockets()
        ready, notify = os.pipe2(os.O_CLOEXEC)
        pid = os.fork()
        if pid == 0:
            try:
                os.close(ready)
                fake.close()
                real_write = owner._LIBC_WRITE

                def stop_at_physical_write(fd, body, size):
                    if fd == writer.fileno():
                        if physical_bytes:
                            count = real_write(fd, body, physical_bytes)
                            if count != physical_bytes:
                                raise AssertionError("could not inject a partial physical write")
                        os.write(notify, b"!")
                        signal.pause()
                        raise AssertionError("owner should have been killed")
                    return real_write(fd, body, size)

                guest = self.guest()
                self.write_prompt(guest)
                with patch("owner._LIBC_WRITE", side_effect=stop_at_physical_write):
                    guest.dispatch_once(writer, REQUEST)
            finally:
                os._exit(14)
        writer.close()
        os.close(notify)
        try:
            self.assertEqual(select.select([ready], [], [], 3)[0], [ready])
            self.assertEqual(os.read(ready, 1), b"!")
        finally:
            os.close(ready)
            os.kill(pid, signal.SIGKILL)
            _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), -signal.SIGKILL)
        if physical_bytes:
            self.assertEqual(fake.recv(physical_bytes, socket.MSG_WAITALL), REQUEST[:physical_bytes])
        self.assertEqual(fake.recv(4096), b"")
        recovered = self.guest(fresh=False)
        self.assertEqual(recovered.spent_digest(), REQUEST_DIGEST)
        self.assert_no_dispatch(recovered)

    def test_host_stop_before_release_survives_replay_and_restart(self):
        host = self.host()
        host.stop()
        self.assertFalse(host.publish(self.seal, self.final))
        restarted = self.host(fresh=False)
        self.assertFalse(restarted.publish(self.seal, self.final))
        self.assertIsNone(restarted.result())

    def test_host_release_wins_before_stop_exactly_once(self):
        host = self.host()
        self.assertTrue(host.publish(self.seal, self.final))
        self.assertFalse(host.publish(self.seal, self.final))
        restarted = self.host(fresh=False)
        self.assertFalse(restarted.publish(self.seal, self.final))
        restarted.stop()
        self.assertFalse(self.host(fresh=False).publish(self.seal, self.final))
        self.assertEqual(restarted.result(), "ok")

    def test_host_stop_commits_while_sqlite_reader_holds_shared_lock(self):
        host = self.host()
        reader = sqlite3.connect(self.host_path, isolation_level=None)
        self.addCleanup(reader.close)
        reader.execute("BEGIN")
        self.assertEqual(reader.execute("SELECT result FROM state").fetchone(), (None,))
        try:
            host.stop()
        finally:
            reader.rollback()
        reopened = self.host(fresh=False)
        self.assertFalse(reopened.publish(self.seal, self.final))
        self.assertIsNone(reopened.result())

    def test_uncertain_stop_sync_keeps_reopened_result_held(self):
        host = self.host()
        real_sync = os.fsync

        def fail_directory_sync(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError("injected stop directory sync failure")
            return real_sync(fd)

        with patch("owner.os.fsync", side_effect=fail_directory_sync), self.assertRaises(Unqualified):
            host.stop()
        reopened = self.host(fresh=False)
        self.assertFalse(reopened.publish(self.seal, self.final))
        self.assertIsNone(reopened.result())

    def test_reopened_host_honors_earlier_sqlite_stop_record(self):
        self.host()
        journal = sqlite3.connect(self.host_path)
        self.addCleanup(journal.close)
        with journal:
            journal.execute("UPDATE state SET stopped = 1")
        self.assertFalse(self.host(fresh=False).publish(self.seal, self.final))

    def test_host_refuses_substituted_records_and_missing_journal(self):
        host = self.host()
        for final in (
            replace(self.final, binding=replace(BINDING, source="other")),
            replace(self.final, settlement_digest="b" * 64),
        ):
            with self.assertRaises(Unqualified):
                host.publish(self.seal, final)
            self.assertIsNone(host.result())
        self.host_path.unlink()
        with self.assertRaises(Unqualified):
            self.host(fresh=False)
        self.assertFalse(self.host_path.exists())


def interrupted_write_probe(stage, journal_path):
    """Run one fixture in the tracee and report the recipient and journal state."""
    with ExitStack() as stack:
        path = Path(journal_path)
        signal_returned = False
        guard_blocked_signal = False

        def observe_guard():
            nonlocal guard_blocked_signal
            guard()
            guard_blocked_signal = signal.SIGUSR1 in signal.pthread_sigmask(signal.SIG_BLOCK, set())

        def note_interrupt(_signum, _frame):
            nonlocal signal_returned
            signal_returned = True

        guest = GuestAttempt(path, BINDING, time.monotonic() + 15, fresh=True)
        reopened = GuestAttempt(path, BINDING, time.monotonic() + 15, fresh=False)
        guard = guest._guard
        reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        stack.callback(os.close, reader)
        stack.callback(os.close, writer)
        fd = writer
        if stage == "inference":
            guest.write_prompt(writer, PROMPT)
            sender, recipient = socket.socketpair()
            stack.enter_context(sender)
            stack.enter_context(recipient)
            sender.setblocking(False)
            recipient.settimeout(3)
            fd = sender.fileno()

        previous_handler = signal.signal(signal.SIGUSR1, note_interrupt)
        stack.callback(signal.signal, signal.SIGUSR1, previous_handler)
        stack.enter_context(patch.object(guest, "_guard", observe_guard))
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR2})
        stack.callback(signal.pthread_sigmask, signal.SIG_SETMASK, previous_mask)
        initial_mask = previous_mask | {signal.SIGUSR2}
        failure = None
        try:
            if stage == "inference":
                guest.dispatch_once(sender, REQUEST)
            else:
                guest.write_prompt(writer, PROMPT)
        except Unqualified as exc:
            failure = str(exc)

        if stage == "inference":
            received = recipient.recv(4096)
        else:
            try:
                received = os.read(reader, 4096)
            except BlockingIOError:
                received = b""
        replay_failure = None
        try:
            guest.write_prompt(writer, PROMPT)
        except Unqualified as exc:
            replay_failure = str(exc)
        db = sqlite3.connect(path)
        stack.callback(db.close)
        prompt_state, = db.execute("SELECT prompt FROM state").fetchone()
        print(json.dumps({
            "fd": fd,
            "failure": failure,
            "guard_blocked_signal": guard_blocked_signal,
            "received": received.hex(),
            "prompt_state": prompt_state,
            "replay_failure": replay_failure,
            "signal_returned": signal_returned,
            "signal_mask_restored": initial_mask == signal.pthread_sigmask(signal.SIG_BLOCK, set()),
            "spent_digest": reopened.spent_digest(),
        }))


def signal_ordering_probe(stage, journal_path):
    """Deliver a real signal through an unmasked helper after the final guard."""
    guest = GuestAttempt(Path(journal_path), BINDING, time.monotonic() + 15, fresh=True)
    ready = threading.Event()
    handle_notice = threading.Event()
    attempting = threading.Event()
    revoked = threading.Event()
    notice_received = False
    rejected_reentry = None
    libc_write = owner._LIBC_WRITE

    def controller_work():
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGUSR1})
        ready.set()
        if handle_notice.wait(3):
            attempting.set()
            guest.revoke_lineage()
            revoked.set()

    def note_signal(_signum, _frame):
        nonlocal notice_received, rejected_reentry
        assert signal.SIGUSR1 in signal.pthread_sigmask(signal.SIG_BLOCK, set())
        notice_received = True
        try:
            guest.stop()
        except Unqualified as exc:
            rejected_reentry = str(exc)

    def notify_before_write(fd, data, size):
        signal.pthread_kill(controller.ident, signal.SIGUSR1)
        limit = time.monotonic() + 3
        while not notice_received and time.monotonic() < limit:
            time.sleep(0.001)
        assert notice_received, "Python handler did not run on the masked owner"
        assert rejected_reentry == "guest owner operation cannot be reentered"
        handle_notice.set()
        assert attempting.wait(3)
        assert not revoked.is_set(), "revocation settled with the write fence still held"
        return libc_write(fd, data, size)

    with ExitStack() as stack:
        reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        stack.callback(os.close, reader)
        stack.callback(os.close, writer)
        if stage == "inference":
            guest.write_prompt(writer, PROMPT)
            sender, recipient = socket.socketpair()
            stack.enter_context(sender)
            stack.enter_context(recipient)
            sender.setblocking(False)
            recipient.settimeout(3)

        previous_handler = signal.signal(signal.SIGUSR1, note_signal)
        stack.callback(signal.signal, signal.SIGUSR1, previous_handler)
        controller = threading.Thread(target=controller_work, daemon=True)
        controller.start()
        stack.callback(controller.join, 3)
        assert ready.wait(3)
        with patch("owner._LIBC_WRITE", side_effect=notify_before_write):
            if stage == "prompt":
                guest.write_prompt(writer, PROMPT)
                assert os.read(reader, 4096) == PROMPT
            else:
                assert guest.dispatch_once(sender, REQUEST) == REQUEST_DIGEST
                assert recipient.recv(4096) == REQUEST
        assert revoked.wait(3), "controller did not settle the lineage revocation"

        db = sqlite3.connect(journal_path)
        stack.callback(db.close)
        assert db.execute("SELECT stopped FROM state").fetchone() == (1,)
