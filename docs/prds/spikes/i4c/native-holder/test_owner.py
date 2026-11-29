from contextlib import contextmanager
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import select
import signal
import socket
import sqlite3
import stat
import tempfile
import time
import unittest
from unittest.mock import patch

from evidence import Unqualified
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

    def guest(self, *, fresh=True, deadline=None, lineage=lambda: None):
        if deadline is None:
            deadline = time.monotonic() + 15
        return GuestAttempt(self.guest_path, BINDING, deadline, lineage, fresh=fresh)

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

    def test_reopened_guest_stop_after_reservation_blocks_prompt_bytes(self):
        guest = self.guest()
        stopper = self.guest(fresh=False)
        transaction = guest._journal.transaction
        stopped = False

        @contextmanager
        def stop_after_reservation():
            nonlocal stopped
            with transaction() as db:
                yield db
            if not stopped:
                stopper.stop()
                stopped = True

        reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self.addCleanup(os.close, reader)
        self.addCleanup(os.close, writer)
        with patch.object(guest._journal, "transaction", stop_after_reservation):
            with self.assertRaises(Unqualified):
                guest.write_prompt(writer, PROMPT)
        self.assertTrue(stopped)
        with self.assertRaises(BlockingIOError):
            os.read(reader, 4096)
        self.assert_no_dispatch(guest)

    def test_expired_before_prompt(self):
        guest = self.guest(deadline=time.monotonic() - 1)
        reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(reader, "rb") as read_file, os.fdopen(writer, "wb") as write_file:
            with self.assertRaisesRegex(Unqualified, "deadline"):
                guest.write_prompt(write_file.fileno(), PROMPT)
            with self.assertRaises(BlockingIOError):
                os.read(read_file.fileno(), 4096)
        self.assert_no_dispatch(guest)

    def test_lineage_recheck_after_reservation_holds_spent_attempt(self):
        lineage_calls = 0

        def lineage():
            nonlocal lineage_calls
            lineage_calls += 1
            if lineage_calls == 4:
                raise Unqualified("replaced credential generation")

        guest = self.guest(lineage=lineage)
        self.write_prompt(guest)
        self.assert_no_dispatch(guest)
        self.assertEqual(guest.spent_digest(), REQUEST_DIGEST)
        self.assert_no_dispatch(self.guest(fresh=False))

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
                real_write = os.write

                def stop_at_physical_write(fd, body):
                    if fd == writer.fileno():
                        if physical_bytes:
                            count = real_write(fd, body[:physical_bytes])
                            if count != physical_bytes:
                                raise AssertionError("could not inject a partial physical write")
                        real_write(notify, b"!")
                        signal.pause()
                        raise AssertionError("owner should have been killed")
                    return real_write(fd, body)

                guest = self.guest()
                self.write_prompt(guest)
                with patch("owner.os.write", side_effect=stop_at_physical_write):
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

        with patch("owner.os.fsync", side_effect=fail_directory_sync):
            with self.assertRaises(Unqualified):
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
