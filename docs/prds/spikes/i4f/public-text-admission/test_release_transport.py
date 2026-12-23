"""Offline receipt controls using local anonymous pipes and deterministic I/O."""

from contextlib import contextmanager, suppress
import errno
import fcntl
import os
import select
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import release_transport as transport


_GENERATION = b"a" * 32
_DIGEST = b"b" * 64
_CREATED = b"CREATED " + _GENERATION + b" " + _DIGEST + b"\n"
_RELEASED = b"RELEASED " + _GENERATION + b" " + _DIGEST + b"\n"
_REFUSAL = "Sealed receipt transport refused."
_CHILD_WAIT = 5
_PIDFD_UNAVAILABLE = "pidfd_open is unavailable"
_CREATED_CHILD = """\
import os
import select
import sys

writer = int(sys.argv[1])
frame = bytes.fromhex(sys.argv[2])
if os.write(writer, frame) != len(frame):
    sys.exit(1)
os.close(writer)
# Remain alive while the parent holds the separate control writer.
ready, _, _ = select.select([0], [], [], 10)
sys.exit(0 if ready and os.read(0, 1) == b"" else 1)
"""


@contextmanager
def _pipe(flags=os.O_CLOEXEC | os.O_NONBLOCK):
    reader, writer = os.pipe2(flags)
    try:
        yield reader, writer
    finally:
        for fd in (reader, writer):
            with suppress(OSError):
                os.close(fd)


def _current():
    return True


def _receive(reader, stage=transport.Stage.RELEASED, *, deadline=None, checkpoint=_current):
    if deadline is None:
        deadline = time.monotonic() + 1
    return transport.receive_frame(
        reader, stage, _GENERATION, _DIGEST, deadline=deadline, checkpoint=checkpoint,
    )


@contextmanager
def _mock_io(events, reads):
    with (
        patch.object(transport.select, "poll") as factory,
        patch.object(transport.os, "read", side_effect=reads) as read,
    ):
        poller = factory.return_value
        poller.poll.side_effect = events
        yield poller, read


class ReleaseTransportTests(unittest.TestCase):
    def assert_closed(self, fd):
        with self.assertRaises(OSError) as closed:
            os.fstat(fd)
        self.assertEqual(closed.exception.errno, errno.EBADF)

    def assert_refused(self, operation, *args, **kwargs):
        with self.assertRaises(transport.ReleaseTransportError) as error:
            operation(*args, **kwargs)
        self.assertEqual(str(error.exception), _REFUSAL)

    def test_frame_encoding_uses_exact_ascii_fields(self):
        for stage, expected, size in (
            (transport.Stage.CREATED, _CREATED, 106),
            (transport.Stage.RELEASED, _RELEASED, 107),
        ):
            with self.subTest(stage=stage):
                self.assertEqual(transport.encode_frame(stage, _GENERATION, _DIGEST), expected)
                self.assertEqual(len(expected), size)
        for args in (
            (b"CREATED", _GENERATION, _DIGEST),
            (transport.Stage.CREATED, _GENERATION.decode(), _DIGEST),
            (transport.Stage.CREATED, _GENERATION[:-1], _DIGEST),
            (transport.Stage.CREATED, _GENERATION.upper(), _DIGEST),
            (transport.Stage.CREATED, _GENERATION, bytearray(_DIGEST)),
            (transport.Stage.CREATED, _GENERATION, b"g" + _DIGEST[1:]),
            (transport.Stage.CREATED, _GENERATION, _DIGEST + b"\n"),
        ):
            with self.subTest(args=args):
                self.assert_refused(transport.encode_frame, *args)

    def test_buffered_data_and_hup_produce_the_exact_frame(self):
        for stage, frame in ((transport.Stage.CREATED, _CREATED), (transport.Stage.RELEASED, _RELEASED)):
            with self.subTest(stage=stage), _pipe() as (reader, writer):
                self.assertEqual(os.write(writer, frame), len(frame))
                os.close(writer)
                peer = os.dup(reader)
                try:
                    original = fcntl.fcntl(peer, fcntl.F_GETFL)
                    with (
                        patch.object(transport.fcntl, "fcntl", wraps=fcntl.fcntl) as flags,
                        patch.object(transport.os, "set_blocking") as set_blocking,
                    ):
                        self.assertEqual(_receive(reader, stage), frame)
                    flags.assert_called_once_with(reader, fcntl.F_GETFL)
                    set_blocking.assert_not_called()
                    self.assertEqual(fcntl.fcntl(peer, fcntl.F_GETFL), original)
                    self.assert_closed(reader)
                finally:
                    os.close(peer)

    def test_noncanonical_and_extra_bytes_are_refused(self):
        alternatives = (
            b"", b"CREATED\n", _CREATED, _RELEASED[:-1],
            _RELEASED[:-1] + b"\r\n", _RELEASED + b"\0", _RELEASED + _RELEASED,
            _RELEASED.upper(), _RELEASED + b"x" * 4096,
            _RELEASED.replace(_GENERATION, b"c" * 32),
            _RELEASED.replace(_DIGEST, b"c" * 64),
        )
        for case, frame in enumerate(alternatives):
            with self.subTest(case=case), _pipe() as (reader, writer):
                if frame:
                    self.assertEqual(os.write(writer, frame), len(frame))
                os.close(writer)
                self.assert_refused(_receive, reader)
                self.assert_closed(reader)

    def test_split_reads_and_hup_keep_the_exact_total_read_cap(self):
        with _pipe() as (reader, _):
            events = [[(reader, select.POLLHUP)]] * 3
            with _mock_io(events, [_RELEASED[:7], _RELEASED[7:], b""]) as (_, read):
                self.assertEqual(_receive(reader), _RELEASED)
            self.assertEqual([args[1] for args, _ in read.call_args_list], [108, 101, 1])
            self.assert_closed(reader)

    def test_delayed_extra_byte_is_not_a_second_frame(self):
        with _pipe() as (reader, _):
            ready = [(reader, select.POLLIN)]
            with _mock_io([ready, [], ready], [_RELEASED, _RELEASED[:1]]) as (_, read):
                self.assert_refused(_receive, reader)
            self.assertEqual([args[1] for args, _ in read.call_args_list], [108, 1])
            self.assert_closed(reader)

    def test_refuses_nonpipe_blocking_pipe_and_pipe_writer(self):
        with tempfile.TemporaryFile() as file:
            reader = os.dup(file.fileno())
            self.assert_refused(_receive, reader)
            self.assert_closed(reader)
        with _pipe(os.O_CLOEXEC) as (reader, _):
            self.assert_refused(_receive, reader)
            self.assert_closed(reader)
        with _pipe() as (_, writer):
            self.assert_refused(_receive, writer)
            self.assert_closed(writer)

    def test_refuses_poll_error_and_invalid_descriptor_events_without_reading(self):
        for mask in (select.POLLERR | select.POLLIN, select.POLLNVAL):
            with self.subTest(mask=mask), _pipe() as (reader, _):
                with _mock_io([[(reader, mask)]], []) as (_, read):
                    self.assert_refused(_receive, reader)
                read.assert_not_called()
                self.assert_closed(reader)

    def test_retry_rechecks_cancellation_and_remaining_deadline(self):
        with _pipe() as (reader, _):
            ready = [(reader, select.POLLIN)]
            events = [InterruptedError(errno.EINTR, "poll interrupted"), ready, ready, ready, ready]
            reads = [
                BlockingIOError(errno.EAGAIN, "try again"),
                InterruptedError(errno.EINTR, "read interrupted"),
                _RELEASED,
                b"",
            ]
            checkpoint = Mock(return_value=True)
            with _mock_io(events, reads) as (_, read):
                self.assertEqual(_receive(reader, checkpoint=checkpoint), _RELEASED)
            self.assertEqual([args[1] for args, _ in read.call_args_list], [108, 108, 108, 1])
            self.assertEqual(checkpoint.call_count, 10)
        for transient in (BlockingIOError(errno.EAGAIN), InterruptedError(errno.EINTR)):
            with self.subTest(transient=type(transient)), _pipe() as (reader, _):
                ready = [(reader, select.POLLIN)]
                with _mock_io([ready], [transient]) as (poller, read):
                    checkpoint = Mock(side_effect=[True, True, False])
                    self.assert_refused(_receive, reader, checkpoint=checkpoint)
                self.assertEqual(poller.poll.call_count, 1)
                self.assertEqual(read.call_count, 1)
                self.assert_closed(reader)

    def test_cancellation_wins_before_wait_at_readiness_and_after_eof(self):
        for case, verdicts in enumerate(([False], [True, False], [True, True, True, True, False])):
            with self.subTest(case=case), _pipe() as (reader, _):
                ready = [(reader, select.POLLIN)]
                with _mock_io([ready, ready], [_CREATED, b""]) as (poller, read):
                    checkpoint = Mock(side_effect=verdicts)
                    self.assert_refused(_receive, reader, transport.Stage.CREATED, checkpoint=checkpoint)
                self.assertEqual(poller.poll.call_count, (0, 1, 2)[case])
                self.assertEqual(read.call_count, (0, 0, 2)[case])
                self.assert_closed(reader)

    def test_buffered_created_cannot_substitute_child_liveness(self):
        with _pipe() as (reader, writer):
            os.write(writer, _CREATED)
            os.close(writer)
            checkpoint = Mock(return_value=False)
            self.assert_refused(_receive, reader, transport.Stage.CREATED, checkpoint=checkpoint)
            checkpoint.assert_called_once()
            self.assert_closed(reader)

    @contextmanager
    def buffered_created_child(self):
        if not hasattr(os, "pidfd_open"):
            self.skipTest(_PIDFD_UNAVAILABLE)
        with _pipe() as (reader, writer):
            child = subprocess.Popen(
                [sys.executable, "-IB", "-c", _CREATED_CHILD, str(writer), _CREATED.hex()],
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                pass_fds=(writer,), env={},
            )
            try:
                try:
                    pidfd = os.pidfd_open(child.pid)
                except OSError as error:
                    if error.errno == errno.ENOSYS:
                        self.skipTest(_PIDFD_UNAVAILABLE)
                    raise
                try:
                    os.close(writer)
                    receipt = select.poll()
                    receipt.register(reader, select.POLLHUP)
                    self.assertEqual(receipt.poll(_CHILD_WAIT * 1000), [(reader, select.POLLHUP)])
                    receipt.modify(reader, select.POLLIN)
                    self.assertEqual(receipt.poll(0), [(reader, select.POLLIN | select.POLLHUP)])

                    child_exit = select.poll()
                    child_exit.register(pidfd, select.POLLIN)

                    def child_current():
                        return not child_exit.poll(0)

                    yield reader, child, child_current
                finally:
                    os.close(pidfd)
            finally:
                child.stdin.close()
                if child.returncode is None:
                    with suppress(ProcessLookupError):
                        child.kill()
                    child.wait(timeout=_CHILD_WAIT)

    def test_buffered_created_with_eof_accepts_while_pinned_child_is_alive(self):
        with self.buffered_created_child() as (reader, child, child_current):
            self.assertTrue(child_current())
            self.assertEqual(_receive(reader, transport.Stage.CREATED, checkpoint=child_current), _CREATED)
            self.assertTrue(child_current())
            self.assert_closed(reader)
            child.stdin.close()
            self.assertEqual(child.wait(timeout=_CHILD_WAIT), 0)

    def test_buffered_created_with_eof_refuses_after_pinned_child_exits(self):
        with self.buffered_created_child() as (reader, child, child_current):
            self.assertTrue(child_current())
            child.stdin.close()
            self.assertEqual(child.wait(timeout=_CHILD_WAIT), 0)
            self.assertFalse(child_current())
            self.assert_refused(_receive, reader, transport.Stage.CREATED, checkpoint=child_current)
            self.assert_closed(reader)

    def test_request_cancellation_leaves_its_endpoint_open_and_data_unchanged(self):
        for cancel_by_eof in (False, True):
            with self.subTest(cancel_by_eof=cancel_by_eof), _pipe() as (reader, writer), _pipe() as request:
                request_reader, request_writer = request
                os.write(writer, _RELEASED)
                os.close(writer)
                if cancel_by_eof:
                    os.close(request_writer)
                else:
                    os.write(request_writer, b"cancel")
                mock = Mock(side_effect=lambda fd=request_reader: not select.select([fd], [], [], 0)[0])
                self.assert_refused(_receive, reader, checkpoint=mock)
                self.assert_closed(reader)
                self.assertEqual(os.read(request_reader, 6), b"" if cancel_by_eof else b"cancel")

    def test_missing_frame_partial_frame_and_missing_eof_share_absolute_deadline(self):
        for chunk in (None, _RELEASED[:6], _RELEASED):
            with self.subTest(chunk=chunk), _pipe() as (reader, _):
                ready = [(reader, select.POLLIN)]
                timeline = [0.0, 0.01, 0.025] if chunk is not None else [0.0]
                events = [ready, []] if chunk is not None else [[]]
                reads = [chunk] if chunk is not None else []
                with (
                    _mock_io(events, reads) as (poller, _),
                    patch.object(transport.time, "monotonic", side_effect=[*timeline, 0.035]),
                ):
                    self.assert_refused(_receive, reader, deadline=0.030)
                self.assertEqual(poller.poll.call_args.args[0], 4 if chunk is not None else 30)
                self.assert_closed(reader)

    def test_poll_interval_is_bounded_under_a_longer_deadline(self):
        with _pipe() as (reader, _):
            with (
                _mock_io([[]], []) as (poller, read),
                patch.object(transport.time, "monotonic", side_effect=[0, 5]),
            ):
                self.assert_refused(_receive, reader, deadline=5)
            poller.poll.assert_called_once_with(100)
            read.assert_not_called()
            self.assert_closed(reader)

    def test_eof_at_or_after_deadline_is_refused(self):
        for finished_at in (0.030, 0.031):
            with self.subTest(finished_at=finished_at), _pipe() as (reader, _):
                ready = [(reader, select.POLLHUP)]
                with (
                    _mock_io([ready, ready], [_RELEASED, b""]),
                    patch.object(transport.time, "monotonic", side_effect=[0.001, 0.002, 0.003, 0.004, finished_at]),
                ):
                    self.assert_refused(_receive, reader, deadline=0.030)
                self.assert_closed(reader)

    def test_bad_clock_deadline_or_checkpoint_refuses_without_detail(self):
        for sample, deadline in ((OSError("private clock detail"), 3), (float("nan"), 3), (0, float("inf")), (0, 6)):
            with self.subTest(deadline=deadline), _pipe() as (reader, _):
                with patch.object(transport.time, "monotonic", side_effect=[sample]):
                    self.assert_refused(_receive, reader, deadline=deadline)
                self.assert_closed(reader)
        for outcome in (OSError("private checkpoint detail"), 1, False):
            with self.subTest(outcome=outcome), _pipe() as (reader, _):
                checkpoint = Mock(side_effect=[outcome])
                self.assert_refused(_receive, reader, checkpoint=checkpoint)
                self.assert_closed(reader)

    def test_invalid_expected_fields_still_consume_valid_reader(self):
        with _pipe() as (reader, _):
            deadline = time.monotonic() + 1
            self.assert_refused(
                transport.receive_frame, reader, transport.Stage.CREATED, b"short", _DIGEST,
                deadline=deadline, checkpoint=_current,
            )
            self.assert_closed(reader)


if __name__ == "__main__":
    unittest.main()
