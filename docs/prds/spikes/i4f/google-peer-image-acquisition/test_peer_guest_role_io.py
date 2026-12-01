"""Offline tests against anonymous local pipes only."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
import fcntl
import hashlib
import json
import os
import selectors
import signal
from threading import Event
import time
import traceback
import unittest
from unittest.mock import patch

from peer_acquisition_plan import _MAX_PLAN_SIZE
from peer_guest_role_io import RoleIO, RoleIOError, _STDERR_LIMIT
from peer_origin_server import ServeOutcome
from peer_proxy_records import ProxyRecordExpectation
from test_peer_acquisition_plan import _load, _raw, _record


def _write_all(fd, raw):
    pending = memoryview(raw)
    while pending:
        step = os.write(fd, pending)
        if step <= 0:
            raise AssertionError("synthetic pipe stalled")
        pending = pending[step:]


def _read_all(fd):
    data = bytearray()
    while part := os.read(fd, 4096):
        data.extend(part)
    return bytes(data)


class PipeEnds:
    def __init__(self):
        self.child_stdin, self.parent_stdin = os.pipe()
        self.parent_stdout, self.child_stdout = os.pipe()
        self.parent_stderr, self.child_stderr = os.pipe()

    def close(self, name):
        fd = getattr(self, name)
        if fd is not None:
            setattr(self, name, None)
            os.close(fd)


@contextmanager
def _pipes():
    ends = PipeEnds()
    try:
        yield ends
    finally:
        for name in vars(ends):
            ends.close(name)


@contextmanager
def _role(ends, *, deadline=None, stop_requested=None):
    if deadline is None:
        deadline = time.monotonic() + 3
    role = RoleIO(stdin_fd=ends.parent_stdin, stdout_fd=ends.parent_stdout,
                  stderr_fd=ends.parent_stderr, deadline=deadline, stop_requested=stop_requested)
    ends.parent_stdin = ends.parent_stdout = ends.parent_stderr = None
    with role:
        yield role


def _frame(fields):
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


class RoleIOTests(unittest.TestCase):
    def setUp(self):
        self.raw = _raw(_record())
        self.plan = _load(self.raw)
        self.expected = ProxyRecordExpectation.from_plan(self.plan, "deny-03", "deny")
        self.envelope = {
            "schema": "google-peer-proxy-process-v1", "event": "ready",
            "generation": self.expected.generation, "purpose": self.expected.purpose,
            "plan_sha256": self.plan.sha256,
        }
        self.ready = _frame(self.envelope | {
            "address": self.expected.address, "port": self.expected.port,
            "proxy_uid": self.expected.proxy_uid,
        })
        self.outcome = _frame(self.envelope | {
            "event": "outcome",
            "outcome": {
                "accepted": 1, "authorized_clean": 0, "policy_denied": 1,
                "operational_failure": 0, "endpoint_rejected": 0, "parent_stopped": 0,
            },
        })

    def _send_plan(self, role):
        role.send_plan(self.raw, self.plan.sha256)

    def test_exact_plan_bytes_and_eof_even_beyond_one_pipe_buffer(self):
        raw = b"x" * _MAX_PLAN_SIZE
        pin = hashlib.sha256(raw).hexdigest()
        with _pipes() as ends:
            parent_input = ends.parent_stdin
            with ThreadPoolExecutor(max_workers=1) as worker:
                with _role(ends) as role:
                    child = worker.submit(_read_all, ends.child_stdin)
                    role.send_plan(raw, pin)
                    self.assertEqual(child.result(timeout=2), raw)
                    with self.assertRaises(OSError):
                        os.fstat(parent_input)

    def test_wrong_plan_hash_or_size_closes_input_and_cannot_retry(self):
        for raw, pin in ((self.raw, "a" * 64), (b"x" * (_MAX_PLAN_SIZE + 1), "b" * 64)):
            with self.subTest(size=len(raw)), _pipes() as ends, _role(ends) as role:
                with self.assertRaisesRegex(RoleIOError, "payload"):
                    role.send_plan(raw, pin)
                self.assertEqual(os.read(ends.child_stdin, 1), b"")
                with self.assertRaisesRegex(RoleIOError, "Unexpected"):
                    self._send_plan(role)

    def test_constructor_requires_distinct_owned_pipe_directions(self):
        with _pipes() as ends:
            duplicate = os.dup(ends.parent_stdout)
            try:
                with self.assertRaisesRegex(RoleIOError, "Aliased"):
                    RoleIO(stdin_fd=ends.parent_stdin, stdout_fd=ends.parent_stdout,
                           stderr_fd=duplicate, deadline=time.monotonic() + 1)
                os.fstat(duplicate)
            finally:
                os.close(duplicate)
            with self.assertRaisesRegex(RoleIOError, "direction"):
                RoleIO(stdin_fd=ends.child_stdin, stdout_fd=ends.parent_stdout,
                       stderr_fd=ends.parent_stderr, deadline=time.monotonic() + 1)
            os.fstat(ends.child_stdin)

    def test_coalesced_proxy_frames_bind_expected_generation_and_eof(self):
        with _pipes() as ends, _role(ends) as role:
            self._send_plan(role)
            os.write(ends.child_stdout, self.ready + self.outcome)
            os.write(ends.child_stderr, b"private fixture diagnostics")
            ends.close("child_stdout")
            ends.close("child_stderr")
            role.read_proxy_ready(self.expected)
            self.assertEqual(role.read_proxy_outcome(), ServeOutcome(1, policy_denied=1))
            with self.assertRaisesRegex(RoleIOError, "Unexpected"):
                role.read_proxy_outcome()

    def test_frame_body_may_arrive_in_separate_reads(self):
        with _pipes() as ends, ThreadPoolExecutor(max_workers=1) as worker:
            stdout = ends.parent_stdout
            first_read = Event()
            original_read = os.read

            def observed_read(fd, size):
                block = original_read(fd, size)
                if fd == stdout and block == self.ready[:9]:
                    first_read.set()
                return block

            with _role(ends) as role, patch("peer_guest_role_io.os.read", side_effect=observed_read):
                self._send_plan(role)
                os.write(ends.child_stdout, self.ready[:9])
                partial = worker.submit(role.read_proxy_ready, self.expected)
                self.assertTrue(first_read.wait(timeout=2))
                os.write(ends.child_stdout, self.ready[9:])
                partial.result(timeout=2)
                os.write(ends.child_stdout, self.outcome)
                ends.close("child_stdout")
                ends.close("child_stderr")
                self.assertEqual(role.read_proxy_outcome(), ServeOutcome(1, policy_denied=1))

    def test_requires_ready_before_outcome_and_stops_after_bad_order(self):
        with _pipes() as ends, _role(ends) as role:
            self._send_plan(role)
            with self.assertRaisesRegex(RoleIOError, "Unexpected"):
                role.read_proxy_outcome()
            with self.assertRaisesRegex(RoleIOError, "Unexpected"):
                role.read_proxy_ready(self.expected)

    def test_wrong_generation_early_eof_and_oversized_proxy_line(self):
        for raw, expected in (
            (self.ready, replace(self.expected, generation="different")),
            (self.ready[:-1], self.expected),
            (b"x" * 512 + b"\n", self.expected),
            (self.outcome, self.expected),
        ):
            with self.subTest(size=len(raw)), _pipes() as ends, _role(ends) as role:
                self._send_plan(role)
                os.write(ends.child_stdout, raw)
                ends.close("child_stdout")
                with self.assertRaises(RoleIOError):
                    role.read_proxy_ready(expected)

    def test_terminal_frame_requires_no_trailing_stdout_and_both_eofs(self):
        for extra in (b"x", self.outcome):
            with self.subTest(size=len(extra)), _pipes() as ends, _role(ends) as role:
                self._send_plan(role)
                os.write(ends.child_stdout, self.ready + self.outcome + extra)
                ends.close("child_stdout")
                ends.close("child_stderr")
                role.read_proxy_ready(self.expected)
                with self.assertRaisesRegex(RoleIOError, "stdout"):
                    role.read_proxy_outcome()
        with _pipes() as ends, _role(ends, deadline=time.monotonic() + 0.05) as role:
            self._send_plan(role)
            os.write(ends.child_stdout, self.ready + self.outcome)
            ends.close("child_stdout")
            role.read_proxy_ready(self.expected)
            with self.assertRaisesRegex(RoleIOError, "deadline"):
                role.read_proxy_outcome()

    def test_output_active_before_plan_eof_prevents_plan_delivery(self):
        with _pipes() as ends, _role(ends) as role:
            os.write(ends.child_stdout, b"unexpected early output")
            with self.assertRaisesRegex(RoleIOError, "before plan EOF"):
                self._send_plan(role)
            self.assertEqual(os.read(ends.child_stdin, 1), b"")

    def test_final_stdout_sample_rejects_data_observed_after_last_write(self):
        with _pipes() as ends:
            stdin = ends.parent_stdin
            original_write = os.write

            def write(fd, raw):
                count = original_write(fd, raw)
                if fd == stdin:
                    original_write(ends.child_stdout, b"synthetic early output")
                return count

            with _role(ends) as role, patch("peer_guest_role_io.os.write", side_effect=write):
                with self.assertRaisesRegex(RoleIOError, "before plan EOF"):
                    self._send_plan(role)
                self.assertEqual(_read_all(ends.child_stdin), self.raw)

    def test_close_masks_detach_to_close_and_preserves_active_interrupt(self):
        with _pipes() as ends:
            owned = (ends.parent_stdin, ends.parent_stdout, ends.parent_stderr)
            original_close = os.close
            original = KeyboardInterrupt("original operator control")
            masked, retired, transitions = False, [], []

            def mask(operation, signals):
                nonlocal masked
                transitions.append(operation)
                if operation == signal.SIG_BLOCK:
                    self.assertEqual(set(signals), {signal.SIGINT, signal.SIGTERM})
                    masked = True
                    return {signal.SIGUSR1}
                self.assertEqual(signals, {signal.SIGUSR1})
                masked = False
                self.assertEqual([fd for fd, _blocked in retired], list(owned))
                raise SystemExit("synthetic control delivered on mask restore")

            def close(fd):
                retired.append((fd, masked))
                original_close(fd)
                if fd == owned[0]:
                    raise OSError("synthetic error after descriptor retirement")

            with _role(ends) as role:
                with (
                    patch("signal.pthread_sigmask", side_effect=mask),
                    patch("peer_guest_role_io.os.close", side_effect=close),
                    self.assertRaises(KeyboardInterrupt) as observed,
                ):
                    with role:
                        raise original
            self.assertIs(observed.exception, original)
            self.assertEqual(transitions, [signal.SIG_BLOCK, signal.SIG_SETMASK])
            self.assertEqual(retired, [(fd, True) for fd in owned])
            for fd in owned:
                with self.assertRaises(OSError):
                    os.fstat(fd)

    def test_send_abort_retires_only_stdin_before_restoring_signals(self):
        with _pipes() as ends:
            stdin, stdout, stderr = ends.parent_stdin, ends.parent_stdout, ends.parent_stderr
            original = KeyboardInterrupt("operator stopped the write")

            def mask(operation, signals):
                if operation == signal.SIG_BLOCK:
                    self.assertEqual(set(signals), {signal.SIGINT, signal.SIGTERM})
                    return set()
                with self.assertRaises(OSError):
                    os.fstat(stdin)
                os.fstat(stdout)
                os.fstat(stderr)
                raise SystemExit("synthetic control delivered after stdin close")

            with _role(ends) as role:
                with (
                    patch.object(role, "_poll", side_effect=original),
                    patch("signal.pthread_sigmask", side_effect=mask) as signal_mask,
                    self.assertRaises(KeyboardInterrupt) as observed,
                ):
                    self._send_plan(role)
                self.assertEqual(signal_mask.call_count, 2)
                self.assertEqual(os.read(ends.child_stdin, 1), b"")
            self.assertIs(observed.exception, original)

    def test_ambient_control_cannot_hide_plan_input_close_failure(self):
        for control in (KeyboardInterrupt, SystemExit):
            with self.subTest(control=control.__name__), _pipes() as ends:
                stdin = ends.parent_stdin
                with _role(ends) as role:
                    try:
                        raise control
                    except (KeyboardInterrupt, SystemExit):
                        with (
                            patch("signal.pthread_sigmask", side_effect=OSError("mask failed")),
                            self.assertRaisesRegex(RoleIOError, "Could not close"),
                        ):
                            self._send_plan(role)
                    os.fstat(stdin)
                    with self.assertRaisesRegex(RoleIOError, "Unexpected"):
                        self._send_plan(role)
                with self.assertRaises(OSError):
                    os.fstat(stdin)

    def test_command_stdout_exact_bytes_require_eof_and_limit(self):
        for size in (0, 3, 4):
            with self.subTest(size=size), _pipes() as ends, _role(ends) as role:
                self._send_plan(role)
                raw = bytes(range(size))
                os.write(ends.child_stdout, raw)
                ends.close("child_stdout")
                ends.close("child_stderr")
                if size <= 3:
                    self.assertEqual(role.read_command_stdout(stdout_limit=3), raw)
                else:
                    with self.assertRaisesRegex(RoleIOError, "stdout"):
                        role.read_command_stdout(stdout_limit=3)

    def test_original_deadline_applies_after_ready_even_with_outcome_buffered(self):
        with (
            _pipes() as ends,
            _role(ends, deadline=100) as role,
            patch("peer_guest_role_io.time.monotonic", return_value=99) as clock,
        ):
            self._send_plan(role)
            os.write(ends.child_stdout, self.ready + self.outcome)
            ends.close("child_stdout")
            ends.close("child_stderr")
            role.read_proxy_ready(self.expected)
            clock.return_value = 100
            with self.assertRaisesRegex(RoleIOError, "deadline"):
                role.read_proxy_outcome()

    def test_stderr_byte_cap_discards_data_and_never_leaks_contents(self):
        private = b"This must not leave the private stderr pipe."
        stderr = (private * ((_STDERR_LIMIT // len(private)) + 1))[:_STDERR_LIMIT + 1]
        with _pipes() as ends, ThreadPoolExecutor(max_workers=1) as worker, _role(ends) as role:
            self._send_plan(role)
            ends.close("child_stdout")
            pending = worker.submit(_write_all, ends.child_stderr, stderr)
            try:
                role.read_command_stdout(stdout_limit=0)
            except RoleIOError as error:
                self.assertEqual(str(error), "Role stderr exceeded its byte limit")
                local_values = [
                    value for frame, _ in traceback.walk_tb(error.__traceback__)
                    if frame.f_globals.get("__name__") == "peer_guest_role_io"
                    for value in frame.f_locals.values()
                ]
                self.assertFalse(any(isinstance(value, bytes) and value for value in local_values))
            else:
                self.fail("Expected the private stderr byte cap to fail closed")
            pending.result(timeout=2)

    def test_write_deadline_closes_stdin_without_delivering_to_a_full_pipe(self):
        with _pipes() as ends:
            capacity = fcntl.fcntl(ends.parent_stdin, fcntl.F_GETPIPE_SZ)
            prefilled = b"x" * capacity
            _write_all(ends.parent_stdin, prefilled)
            with _role(ends, deadline=time.monotonic() + 0.05) as role:
                with self.assertRaisesRegex(RoleIOError, "deadline"):
                    self._send_plan(role)
                self.assertEqual(_read_all(ends.child_stdin), prefilled)

    def test_empty_poll_chunks_do_not_consume_the_absolute_deadline(self):
        original_select = selectors.PollSelector.select
        durations = []

        def poll(selector, timeout):
            durations.append(timeout)
            if len(durations) <= 2:
                return []
            return original_select(selector, 0)

        with (
            _pipes() as ends,
            _role(ends) as role,
            patch.object(selectors.PollSelector, "select", poll),
        ):
            self._send_plan(role)
            self.assertEqual(_read_all(ends.child_stdin), self.raw)
            self.assertEqual(len(durations), 3)
            self.assertTrue(all(0 < duration <= 0.1 for duration in durations))

    def test_stop_observed_after_poll_prevents_write_and_still_closes_all_pipes(self):
        stopped = Event()
        original_select = selectors.PollSelector.select

        def poll(selector, _timeout):
            ready = original_select(selector, 0)
            stopped.set()
            return ready

        with _pipes() as ends:
            owned = (ends.parent_stdin, ends.parent_stdout, ends.parent_stderr)
            with (_role(ends, stop_requested=stopped.is_set) as role,
                  patch.object(selectors.PollSelector, "select", poll)):
                with self.assertRaisesRegex(RoleIOError, "stop requested"):
                    self._send_plan(role)
                self.assertEqual(os.read(ends.child_stdin, 1), b"")
            for fd in owned:
                with self.assertRaises(OSError):
                    os.fstat(fd)

    def test_cancellation_prevents_acceptance_of_buffered_proxy_output(self):
        stopped = Event()
        with _pipes() as ends, _role(ends, stop_requested=stopped.is_set) as role:
            self._send_plan(role)
            os.write(ends.child_stdout, self.ready + self.outcome)
            ends.close("child_stdout")
            ends.close("child_stderr")
            role.read_proxy_ready(self.expected)
            stopped.set()
            with self.assertRaisesRegex(RoleIOError, "stop requested"):
                role.read_proxy_outcome()


if __name__ == "__main__":
    unittest.main()
