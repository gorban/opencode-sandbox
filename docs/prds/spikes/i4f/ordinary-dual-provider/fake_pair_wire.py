"""Capture one synthetic HTTP frame from the owned, original worker endpoint."""

from dataclasses import dataclass, field
import selectors
import socket
import time

from capture import CaptureError, read_request


_READ_BUDGET = 4.0
_CANCEL_INTERVAL = 0.05


class WireRefused(CaptureError):
    """Fixed diagnostic for a refused capture."""


@dataclass(frozen=True)
class CapturedFrame:
    """Controller-private source bytes with the body's half-open stream range."""

    head: bytes = field(repr=False)
    body: bytes = field(repr=False)

    @property
    def body_range(self):
        return len(self.head), len(self.head) + len(self.body)


def _readable(endpoint, timeout):
    with selectors.DefaultSelector() as selector:
        selector.register(endpoint, selectors.EVENT_READ)
        return bool(selector.select(timeout))


class _ReadOnlyEndpoint:
    """Adapt the stock framer's timeout operations without changing the socket."""

    def __init__(self, endpoint, wait_readable, clock, cancelled):
        self._endpoint = endpoint
        self._wait_readable = wait_readable
        self._clock = clock
        self._cancelled = cancelled
        self._deadline = clock() + _READ_BUDGET

    def remaining(self):
        if self._cancelled():
            raise WireRefused("capture cancelled")
        remaining = self._deadline - self._clock()
        if remaining <= 0:
            raise WireRefused("capture deadline exceeded")
        return remaining

    def settimeout(self, timeout):
        self._deadline = min(self._deadline, self._clock() + timeout)

    def setblocking(self, blocking):
        if blocking:
            raise WireRefused("capture blocking mode refused")

    def recv(self, limit, flags=0):
        if flags == socket.MSG_PEEK:
            return self._peek(limit)
        while True:
            remaining = self.remaining()
            try:
                ready = self._wait_readable(self._endpoint, min(remaining, _CANCEL_INTERVAL))
                self.remaining()
                if ready:
                    data = self._endpoint.recv(limit)
                    self.remaining()
                    return data
            except (InterruptedError, BlockingIOError):
                continue

    def _peek(self, limit):
        while True:
            self.remaining()
            try:
                data = self._endpoint.recv(limit, socket.MSG_PEEK)
            except InterruptedError:
                continue
            except BlockingIOError:
                data = b""
            self.remaining()
            return data


def capture_frame(endpoint, *, cancelled, clock=time.monotonic, wait_readable=_readable):
    """Consume an original nonblocking endpoint from the scoped #133 caller."""
    try:
        try:
            reader = _ReadOnlyEndpoint(endpoint, wait_readable, clock, cancelled)
            reader.remaining()
            if endpoint.gettimeout() != 0:
                raise WireRefused("capture endpoint must be nonblocking")
            _, _, _, headers, _, head, body = read_request(reader)
            if headers.get("content-length") in (None, b"0"):
                raise WireRefused("capture requires positive content length")
        finally:
            endpoint.close()
        reader.remaining()
    except OSError:
        # The exception can contain endpoint details supplied by an adapter.
        pass
    else:
        return CapturedFrame(head, body)
    raise WireRefused("capture endpoint I/O refused")
