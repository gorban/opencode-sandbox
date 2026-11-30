"""Offline fixture transport for exact sealed custody receipt frames."""

import fcntl
import os
import re
import select
import stat
import time
from collections.abc import Callable
from enum import Enum

_REFUSAL = "Sealed receipt transport refused."
_MAX_WINDOW = 5.0
_POLL_INTERVAL = 0.1
_MAX_FD = (1 << 31) - 1
_GENERATION = re.compile(rb"[0-9a-f]{32}")
_DIGEST = re.compile(rb"[0-9a-f]{64}")


class ReleaseTransportError(ValueError):
    """Only the fixed refusal is exposed to the caller."""

    def __init__(self):
        super().__init__(_REFUSAL)


class Stage(Enum):
    CREATED = b"CREATED"
    RELEASED = b"RELEASED"


def encode_frame(stage: Stage, generation: bytes, receipt_digest: bytes) -> bytes:
    if (
        type(stage) is not Stage
        or type(generation) is not bytes
        or _GENERATION.fullmatch(generation) is None
        or type(receipt_digest) is not bytes
        or _DIGEST.fullmatch(receipt_digest) is None
    ):
        raise ReleaseTransportError()
    return b" ".join((stage.value, generation, receipt_digest)) + b"\n"


def _validate_reader(reader: int) -> None:
    if not stat.S_ISFIFO(os.fstat(reader).st_mode):
        raise ReleaseTransportError()
    flags = fcntl.fcntl(reader, fcntl.F_GETFL)
    if (flags & os.O_ACCMODE) != os.O_RDONLY or not (flags & os.O_NONBLOCK) or flags & os.O_PATH:
        raise ReleaseTransportError()


def _remaining(deadline: float, checkpoint: Callable[[], bool]) -> float:
    try:
        current = checkpoint()
        remaining = deadline - time.monotonic()
    except Exception:
        raise ReleaseTransportError() from None
    if current is not True or not 0 < remaining <= _MAX_WINDOW:
        raise ReleaseTransportError()
    return remaining


def _read_ready(poller, reader: int, cap: int, deadline: float, checkpoint: Callable[[], bool]) -> bytes | None:
    remaining = _remaining(deadline, checkpoint)
    try:
        # Poll in whole milliseconds without extending the remaining budget.
        events = poller.poll(int(1000 * min(remaining, _POLL_INTERVAL)))
        if not events:
            return None
        _remaining(deadline, checkpoint)
        [(observed, mask)] = events
        if observed != reader or mask & (select.POLLERR | select.POLLNVAL):
            raise ReleaseTransportError()
        if not mask & (select.POLLIN | select.POLLHUP):
            raise ReleaseTransportError()
        # HUP can arrive with queued bytes. Only a zero-byte read establishes EOF.
        return os.read(reader, cap)
    except (BlockingIOError, InterruptedError):
        return None


def _receive(reader: int, expected: bytes, deadline: float, checkpoint: Callable[[], bool]) -> bytes:
    poller = select.poll()
    poller.register(reader, select.POLLIN)
    received = b""
    while True:
        chunk = _read_ready(poller, reader, len(expected) + 1 - len(received), deadline, checkpoint)
        if chunk is None:
            continue
        if not chunk:
            _remaining(deadline, checkpoint)
            if received == expected:
                return received
            raise ReleaseTransportError()
        received += chunk
        if not expected.startswith(received):
            raise ReleaseTransportError()


def receive_frame(
    reader: int,
    stage: Stage,
    generation: bytes,
    receipt_digest: bytes,
    *,
    deadline: float,
    checkpoint: Callable[[], bool],
) -> bytes:
    """Consume an exclusively owned pipe reader. The caller's checkpoint must return true while current.

    The caller establishes pipe identity and supplies the absolute monotonic deadline, up to five seconds away.
    The returned bytes attest only that the exact frame was received before EOF.
    """
    if type(reader) is not int or not 0 <= reader <= _MAX_FD:
        raise ReleaseTransportError()
    try:
        try:
            expected = encode_frame(stage, generation, receipt_digest)
            if type(deadline) not in (int, float):
                raise ReleaseTransportError()
            _validate_reader(reader)
            return _receive(reader, expected, deadline, checkpoint)
        finally:
            os.close(reader)
    except ReleaseTransportError:
        raise
    except (OSError, OverflowError, ValueError):
        raise ReleaseTransportError() from None
