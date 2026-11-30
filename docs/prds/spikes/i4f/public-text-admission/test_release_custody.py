"""Exercise actual flock and pidfd evidence with no launcher or provider."""

import fcntl
import hashlib
import os
from pathlib import Path
import select
import stat
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

from release_custody import CustodyRefused, scratch_release
from release_transport import ReleaseTransportError, Stage, receive_frame


@unittest.skipUnless(sys.platform == "linux", "requires Linux flock fdinfo and pidfds")
class ReleaseCustodyTests(unittest.TestCase):
    def _accept_created(self, fixture):
        fixture.created.send(fixture.frame(Stage.CREATED))
        fixture.accept_created()

    def _prepare_release(self, fixture):
        self._accept_created(fixture)
        fixture.shell_release()
        fixture.close_owner_guard()

    def _assert_retained(self, fixture):
        self.assertEqual(fixture.activations, 0)
        self.assertEqual(fixture.receipt.read_bytes(), fixture.payload)

    def _assert_old_control_accepts(self, fixture):
        # Exact prior #179 behaviour, independent of the fixture's owner receiver.
        frame = fixture.frame(Stage.RELEASED)
        reader, writer = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            self.assertEqual(os.write(writer, frame), len(frame))
        finally:
            os.close(writer)
        self.assertEqual(
            receive_frame(reader, Stage.RELEASED, fixture.generation, fixture.digest,
                          deadline=fixture.deadline, checkpoint=lambda: True),
            frame,
        )

    def test_releases_real_locks_in_order_then_activates_exactly_once(self):
        with scratch_release() as fixture:
            root = fixture.root
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(fixture.receipt.stat().st_mode), 0o600)
            self.assertEqual(hashlib.sha256(fixture.receipt.read_bytes()).hexdigest().encode(), fixture.digest)
            self.assertFalse(fixture.probe("worktree"))
            self.assertFalse(fixture.probe("lifecycle"))
            finish_helper = fixture.finish_helper

            def observe_wait(role):
                if role == "lifecycle":
                    self.assertTrue(fixture.helpers["worktree"].exit_ok())
                    self.assertTrue(fixture.probe("worktree"))
                    self.assertTrue(fixture.helpers["lifecycle"].live())
                    self.assertIsNotNone(fixture.helpers["lifecycle"].control.writer)
                finish_helper(role)

            self._accept_created(fixture)
            with patch.object(fixture, "finish_helper", side_effect=observe_wait):
                fixture.shell_release()
            self.assertFalse(fixture.probe("lifecycle"))
            fixture.close_owner_guard()
            self.assertTrue(fixture.probe("lifecycle"))
            fixture.accept_release()
            self.assertEqual(fixture.exit_order, ["worktree", "lifecycle"])
            self.assertEqual(fixture.activations, 1)
            self.assertEqual(fixture.receipt.read_bytes(), fixture.payload)
            with self.assertRaisesRegex(CustodyRefused, "already decided"):
                fixture.accept_release()
            self.assertEqual(fixture.activations, 1)
        self.assertFalse(root.exists())

    def _leave_only_selected_holder(self, fixture, held):
        if held != "owner":
            fixture.close_owner_guard()
        for role in ("worktree", "lifecycle"):
            if role != held:
                fixture.finish_helper(role)
                self.assertTrue(fixture.helpers[role].exit_ok())

    def test_exact_early_release_cannot_bypass_each_independent_holder(self):
        for held in ("worktree", "lifecycle", "owner"):
            with self.subTest(held=held), scratch_release() as fixture:
                self._accept_created(fixture)
                self._leave_only_selected_holder(fixture, held)
                busy = "lifecycle" if held == "owner" else held
                free = "lifecycle" if busy == "worktree" else "worktree"
                self.assertFalse(fixture.probe(busy))
                self.assertTrue(fixture.probe(free))
                self._assert_old_control_accepts(fixture)
                fixture.released.send(fixture.frame(Stage.RELEASED))
                reason = "owner still holds lifecycle" if held == "owner" else "helper exit unverified"
                with self.assertRaisesRegex(CustodyRefused, reason):
                    fixture.accept_release()
                self._assert_retained(fixture)
                if held == "owner":
                    fixture.close_owner_guard()
                else:
                    fixture.finish_helper(held)
                self.assertTrue(fixture.probe(busy))
                with self.assertRaisesRegex(CustodyRefused, "already decided"):
                    fixture.accept_release()

    def test_unsuccessful_helper_exit_refuses_even_after_locks_are_free(self):
        with scratch_release(helper_status=7) as fixture:
            self._accept_created(fixture)
            with self.assertRaisesRegex(CustodyRefused, "helper exit failed"):
                fixture.shell_release()
            self.assertEqual(fixture.helpers["worktree"].process.returncode, 7)
            self.assertTrue(fixture.helpers["lifecycle"].live())
            fixture.finish_helper("lifecycle")
            fixture.close_owner_guard()
            self.assertTrue(fixture.probe("worktree"))
            self.assertTrue(fixture.probe("lifecycle"))
            fixture.released.send(fixture.frame(Stage.RELEASED))
            with self.assertRaisesRegex(CustodyRefused, "helper exit unverified"):
                fixture.accept_release()
            self._assert_retained(fixture)

    def test_auto_reaped_failed_helper_cannot_supply_exit_evidence(self):
        # SIGCHLD disposition belongs to this regression process alone.
        result = subprocess.run(
            [sys.executable, "-B", "-c", """
import signal
from release_custody import CustodyRefused, scratch_release
from release_transport import Stage

signal.signal(signal.SIGCHLD, signal.SIG_IGN)
with scratch_release(helper_status=7) as fixture:
    fixture.created.send(fixture.frame(Stage.CREATED))
    fixture.accept_created()
    try:
        fixture.shell_release()
    except CustodyRefused as error:
        assert str(error) == "helper exit unverified", error
    else:
        fixture.close_owner_guard()
        fixture.accept_release()
        raise AssertionError(f"Auto-reaped failed helper allowed {fixture.activations} activation")
    assert fixture.activations == 0
    assert fixture.receipt.read_bytes() == fixture.payload
"""],
            cwd=Path(__file__).resolve().parent, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_lifecycle_control_closed_early_cannot_be_recorded_as_ordered(self):
        with scratch_release() as fixture:
            self._accept_created(fixture)
            lifecycle = fixture.helpers["lifecycle"]
            worktree = fixture.helpers["worktree"]
            lifecycle.control.close_writer()
            exited = select.poll()
            exited.register(lifecycle.pidfd, select.POLLIN)
            self.assertTrue(exited.poll(1000))
            evidence = os.waitid(os.P_PIDFD, lifecycle.pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            self.assertIsNotNone(evidence)
            self.assertEqual((evidence.si_pid, evidence.si_code, evidence.si_status),
                             (lifecycle.process.pid, os.CLD_EXITED, 0))
            self.assertTrue(worktree.live())
            try:
                fixture.shell_release()
            except CustodyRefused as error:
                self.assertEqual(str(error), "helper control not live and owned")
            else:
                fixture.close_owner_guard()
                fixture.accept_release()
                self.fail(f"Early lifecycle EOF allowed {fixture.activations} activation")
            self.assertTrue(worktree.live())
            self.assertEqual(fixture.exit_order, [])
            self._assert_retained(fixture)

    def test_correct_release_after_reversed_helper_exits_is_refused(self):
        with scratch_release() as fixture:
            self._accept_created(fixture)
            fixture.finish_helper("lifecycle")
            fixture.finish_helper("worktree")
            fixture.close_owner_guard()
            fixture.released.send(fixture.frame(Stage.RELEASED))
            with self.assertRaisesRegex(CustodyRefused, "exit order changed"):
                fixture.accept_release()
            self._assert_retained(fixture)

    def test_lost_created_acknowledgment_keeps_transferred_custody(self):
        with scratch_release() as fixture:
            fixture.created.close_writer()
            with self.assertRaises(ReleaseTransportError):
                fixture.accept_created()
            with self.assertRaisesRegex(CustodyRefused, "CREATED absent"):
                fixture.shell_release()
            self.assertEqual(fixture.exit_order, [])
            self._assert_retained(fixture)

    def test_release_from_different_custody_is_refused_after_clean_exit(self):
        with scratch_release() as fixture:
            self._accept_created(fixture)
            fixture.finish_helper("worktree")
            fixture.finish_helper("lifecycle")
            fixture.close_owner_guard()
            substitute = b"1" if fixture.digest.startswith(b"0") else b"0"
            frame = fixture.frame(Stage.RELEASED).replace(fixture.digest, substitute + fixture.digest[1:])
            fixture.released.send(frame)
            with self.assertRaises(ReleaseTransportError):
                fixture.accept_release()
            self._assert_retained(fixture)

    def test_parent_death_refuses_buffered_created_and_buffered_release(self):
        for stage in (Stage.CREATED, Stage.RELEASED):
            with self.subTest(stage=stage), scratch_release(separate_parent=True) as fixture:
                if stage is Stage.RELEASED:
                    self._prepare_release(fixture)
                else:
                    fixture.created.send(fixture.frame(Stage.CREATED))
                fixture.parent.finish(fixture.deadline)
                self.assertTrue(fixture.parent.exit_ok())
                receive = fixture.accept_created if stage is Stage.CREATED else fixture.accept_release
                with self.assertRaises(ReleaseTransportError):
                    receive()
                self._assert_retained(fixture)

    def test_ordinary_cancellation_precedes_a_buffered_exact_release(self):
        for payload in (b"", b"unexpected"):
            with self.subTest(payload=payload), scratch_release() as fixture:
                self._prepare_release(fixture)
                fixture.ordinary.send(payload)
                with self.assertRaises(ReleaseTransportError):
                    fixture.accept_release()
                self._assert_retained(fixture)

    def test_cancellation_after_final_receipt_read_prevents_activation(self):
        with scratch_release() as fixture:
            self._prepare_release(fixture)
            verify_receipt = fixture._verify_receipt

            def read_then_cancel():
                readback = verify_receipt()
                fixture.ordinary.close_writer()
                return readback

            with (
                patch.object(fixture, "_verify_receipt", side_effect=read_then_cancel),
                self.assertRaisesRegex(CustodyRefused, "activation no longer current"),
            ):
                fixture.accept_release()
            self._assert_retained(fixture)

    def test_missing_release_times_out_with_a_helper_still_held(self):
        with scratch_release() as fixture:
            self._accept_created(fixture)
            fixture.finish_helper("worktree")
            fixture.close_owner_guard()
            started = time.monotonic()
            fixture.deadline = started + 0.05
            with self.assertRaises(ReleaseTransportError):
                fixture.accept_release()
            self.assertLess(time.monotonic() - started, 2.0)
            self.assertTrue(fixture.helpers["lifecycle"].live())
            self.assertFalse(fixture.probe("lifecycle"))
            self._assert_retained(fixture)
        self.assertEqual(fixture.helpers["lifecycle"].process.returncode, 0)
        self.assertFalse(fixture.root.exists())

    def test_release_at_deadline_keeps_custody(self):
        with scratch_release() as fixture:
            self._prepare_release(fixture)
            with (
                patch("release_transport.time.monotonic", return_value=fixture.deadline),
                self.assertRaises(ReleaseTransportError),
            ):
                fixture.accept_release()
            self._assert_retained(fixture)

    def test_custody_drift_and_same_bytes_inode_replacement_refuse(self):
        for replace in (False, True):
            with self.subTest(replace=replace), scratch_release() as fixture:
                self._prepare_release(fixture)
                if replace:
                    substitute = fixture.root / "substitute"
                    substitute.write_bytes(fixture.payload)
                    substitute.chmod(0o600)
                    substitute.replace(fixture.receipt)
                    expected = fixture.payload
                else:
                    expected = b"changed custody\n"
                    fixture.receipt.write_bytes(expected)
                with self.assertRaisesRegex(CustodyRefused, "custody.*changed"):
                    fixture.accept_release()
                self.assertEqual(fixture.activations, 0)
                self.assertEqual(fixture.receipt.read_bytes(), expected)

    def test_free_pidfds_do_not_substitute_for_free_scratch_locks(self):
        with scratch_release() as fixture:
            self._prepare_release(fixture)
            with fixture.paths["lifecycle"].open("rb") as extra:
                fcntl.flock(extra.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
                self.assertFalse(fixture.probe("lifecycle"))
                with self.assertRaisesRegex(CustodyRefused, "scratch lock still held"):
                    fixture.accept_release()
            self.assertTrue(fixture.probe("lifecycle"))
            self._assert_retained(fixture)

    def test_exclusive_probe_rejects_a_replaced_inode(self):
        with scratch_release() as fixture:
            self._prepare_release(fixture)
            path = fixture.paths["worktree"]
            substitute = fixture.root / "substitute.lock"
            substitute.touch(mode=0o600)
            substitute.replace(path)
            with self.assertRaisesRegex(CustodyRefused, "scratch lock inode changed"):
                fixture.accept_release()
            self._assert_retained(fixture)


if __name__ == "__main__":
    unittest.main()
