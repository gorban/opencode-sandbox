"""Test-only Claude owner, worker proposal surface, and fake upstream."""

from collections.abc import Callable
from dataclasses import asdict, dataclass, fields
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import stat
import subprocess
import sys
from threading import Lock
import time

from oc_claude.native_dispatch import OfflineAuthorization, identity, pipe_identity, private
from oc_claude.native_text import HolderRefused, native_user_frame, require


PROMPT = b"Reply with exactly: ok"
MESSAGE = "166ce0f9-f118-4e61-9f53-e041a71dd1c3"
RESULT_MARKER = b"private-fake-peer-marker"
DIAGNOSTIC_MARKER = b"private-holder-diagnostic-marker"
PENDING = b"pending"
REFUSED = b"refused"
MAX_INPUT = 32
MAX_OUTPUT = 2

# This child only echoes its input frame for independent observation.
_CHILD = """
import os
import sys
import time

mode = sys.argv[1]
os.write(2, b'private-holder-diagnostic-marker')
line = sys.stdin.buffer.readline(4096)
if line:
    os.write(1, line)
sys.stdin.buffer.read(1)
if mode == "hold":
    time.sleep(30)
sys.exit(9 if mode == "nonzero" else 0)
"""


@dataclass(frozen=True)
class Route:
    instance: str = "claude/test"
    model: str = "fixture-claude"
    placement: str = "full"
    incarnation: int = 1
    epoch: int = 1
    account: str = "fixture-account"
    generation: int = 1
    auth: str = "fixture-first-party"
    billing: str = "subscription"
    destination: str = "fixture-shared-destination"

    def proposal(self):
        return self.instance, self.model, self.placement, self.incarnation, self.epoch


@dataclass(frozen=True)
class Operation:
    route: Route
    kind: str = "inference"
    prompt: bytes = PROMPT
    tools: tuple = ()
    reserve_input: int = MAX_INPUT
    reserve_output: int = MAX_OUTPUT
    reserve_paid: int = 0


@dataclass(frozen=True)
class Receipt:
    request_id: str
    route: Route
    input_units: int = 7
    output_units: int = 2
    paid_units: int = 0
    output: bytes = b"ok"
    private_marker: bytes = RESULT_MARKER


@dataclass(frozen=True)
class Worker:
    propose: Callable[[bytes, tuple, bytes], bytes]


@dataclass(frozen=True)
class _Request:
    request_id: str
    route: Route
    deadline: int
    deliver: Callable[[bytes], None]

    def binding(self):
        return _encode({"route": asdict(self.route), "request_id": self.request_id,
                        "prompt_sha256": hashlib.sha256(PROMPT).hexdigest(),
                        "deadline": self.deadline, "input": MAX_INPUT, "output": MAX_OUTPUT, "paid": 0})


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def _matches(expected, value):
    if type(value) is not type(expected):
        return False
    if type(expected) in (Route, Operation, Receipt):
        return all(_matches(getattr(expected, item.name), getattr(value, item.name)) for item in fields(expected))
    if type(expected) is tuple:
        return len(expected) == len(value) and all(_matches(left, right) for left, right in zip(expected, value))
    return expected == value


_RESERVATION = _encode({"input": MAX_INPUT, "output": MAX_OUTPUT, "paid": 0})


def _read_record(directory, name, expected):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(private(info, stat.S_ISREG, 0o600) and info.st_nlink == 1)
        require(stream.read(len(expected) + 1) == expected)


def _reserve(directory):
    fd = os.open("reservation", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as stream:
        stream.write(_RESERVATION)
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(directory)
    _read_record(directory, "reservation", _RESERVATION)


class _Holder:
    def __init__(self, mode):
        self.mode = mode
        self.child = None
        self.pidfd = None
        self.returncode = None
        self.diagnostics = b""

    def start(self):
        self.child = subprocess.Popen(
            (sys.executable, "-IB", "-c", _CHILD, self.mode),
            cwd="/", env={}, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.pidfd = os.pidfd_open(self.child.pid)
        os.set_blocking(self.child.stdin.fileno(), False)

    def observe(self, frame, deadline):
        fd = self.child.stdout.fileno()
        os.set_blocking(fd, False)
        received = b""
        while len(received) < len(frame):
            remaining = deadline - time.monotonic()
            require(remaining > 0 and select.select([fd], [], [], remaining)[0])
            chunk = os.read(fd, len(frame) + 1 - len(received))
            require(chunk)
            received += chunk
        require(received == frame)

    def retire(self):
        if self.child is None:
            return
        try:
            self.child.stdin.close()
            try:
                self.returncode = self.child.wait(timeout=1)
            except subprocess.TimeoutExpired:
                self._kill()
                try:
                    self.returncode = self.child.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    raise RuntimeError("Offline fixture holder retirement could not be verified") from None
            self.diagnostics = self.child.stderr.read(4097)
        finally:
            self.child.stdout.close()
            self.child.stderr.close()

    def _kill(self):
        try:
            if self.pidfd is None:
                # A failed pidfd open still leaves an unreaped child owned by this Popen.
                self.child.kill()
            else:
                signal.pidfd_send_signal(self.pidfd, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def close(self):
        if self.pidfd is not None:
            os.close(self.pidfd)


class _Peer:
    def __init__(self, request, result):
        self.request = request
        self.result = result(Receipt(request.request_id, request.route))
        self.auth = 0
        self.attempts = 0
        self.accepted = None

    def authenticate(self, destination):
        require(_matches(self.request.route.destination, destination))
        self.auth += 1

    def infer(self, operation, permitted):
        self.attempts += 1
        require(permitted() and self.accepted is None and _matches(Operation(self.request.route), operation))
        self.accepted = self.result
        return self.accepted


class OfflineUpstream:
    """Control the synthetic launch from a test-owned workstation handle."""

    def __init__(self, root: Path, request_id: str, deliver, *, grant=b"worker-grant",
                 route=Route(), peer_result=lambda receipt: receipt):
        self.root = root
        self.route = route
        self._request = _Request(request_id, self.route, 5, deliver)
        public_route = self.route.proposal()

        def propose(candidate, route, _untrusted_text):
            return PENDING if _matches(grant, candidate) and _matches(public_route, route) else REFUSED

        self.worker = Worker(propose)
        self._fence = Lock()
        self._peer = _Peer(self._request, peer_result)
        self._owns = True
        self._stopped = False
        self._now = 0
        self._armed = False
        self._claimed = False
        self._peer_permit = False
        self._publication = True
        self.broker_attempts = 0
        self.settlements = 0
        self.publications = 0
        self.events = []
        self.status = None
        self.private_diagnostic = b""

    @property
    def journal(self):
        return self.root / self._request.request_id

    @property
    def accepted(self):
        return self._peer.accepted

    def authenticate(self):
        with self._fence:
            self._peer.authenticate(self.route.destination)

    def probe_peer(self):
        with self._fence:
            self._peer.infer(Operation(self.route), self._permit_peer)

    def peer_counts(self):
        return self._peer.auth, self._peer.attempts, int(self._peer.accepted is not None)

    def stop(self):
        with self._fence:
            self._stopped = True

    def lose_owner(self):
        with self._fence:
            self._owns = False

    def advance(self, seconds):
        with self._fence:
            self._now += seconds

    def change_route(self, route):
        with self._fence:
            self.route = route

    def _current(self):
        return (self._owns and not self._stopped and self._now < self._request.deadline
                and _matches(self._request.route, self.route))

    def _permit_peer(self):
        permitted = self._current() and self._armed and self._claimed and self._peer_permit
        self._peer_permit = False
        return permitted

    def _infer(self, operation):
        with self._fence:
            require(self._current() and self._armed and self._claimed and not self.broker_attempts)
            require(_matches(Operation(self._request.route), operation))
            self.broker_attempts += 1
            self._peer_permit = True
            return self._peer.infer(operation, self._permit_peer)

    def _send(self, authorization, holder, deadline):
        frame = native_user_frame(MESSAGE)
        stdin = holder.child.stdin.fileno()
        owner_fd = os.pidfd_open(os.getpid())
        try:
            authorization.send(
                frame, owner_fd=owner_fd, holder_fd=holder.pidfd,
                stdin_fd=stdin, stdin_identity=pipe_identity(stdin, os.O_WRONLY),
                check_binding=self._sample_current, stopped=self._sample_stopped,
            )
        finally:
            os.close(owner_fd)
        holder.observe(frame, deadline)

    def _sample_current(self):
        with self._fence:
            return self._current()

    def _sample_stopped(self):
        return not self._sample_current()

    def _collect(self, authorization, holder, operation, deadline, barrier, reply):
        try:
            _reserve(authorization.directory)
            holder.start()
            barrier("before_claim")
            self._send(authorization, holder, deadline)
            with self._fence:
                require(self._current())
                self._claimed = True
                self._armed = True
            barrier("before_inference")
            self._verify_dispatch_records(authorization)
            received = self._infer(operation)
            barrier("after_inference")
            return reply(received)
        finally:
            with self._fence:
                self._armed = False
            holder.retire()
            self.status = holder.returncode
            self.private_diagnostic = holder.diagnostics

    def _verify_dispatch_records(self, authorization):
        directory = authorization.directory
        require(authorization.claim is not None)
        require(identity(os.stat(self.journal, follow_symlinks=False)) == identity(os.fstat(directory)))
        _read_record(directory, "binding", self._request.binding())
        _read_record(directory, "reservation", _RESERVATION)
        _read_record(directory, "possibly-sent", authorization.claim)

    def _valid_receipt(self, receipt):
        return (type(receipt) is Receipt and _matches(self._request.request_id, receipt.request_id)
                and _matches(self._request.route, receipt.route)
                and _matches(b"ok", receipt.output) and _matches(RESULT_MARKER, receipt.private_marker)
                and type(receipt.input_units) is int and 0 <= receipt.input_units <= MAX_INPUT
                and type(receipt.output_units) is int and 0 <= receipt.output_units <= MAX_OUTPUT
                and _matches(0, receipt.paid_units))

    def _settle(self, authorization, holder, received, retirement_verified):
        require(holder.returncode == 0 and holder.diagnostics == DIAGNOSTIC_MARKER)
        require(self._valid_receipt(received) and self._valid_receipt(self._peer.accepted))
        require(_matches(self._peer.accepted, received))
        self._verify_dispatch_records(authorization)
        usage = {"input": received.input_units, "output": received.output_units, "paid": received.paid_units}
        authorization.settle(
            usage, holder_fd=holder.pidfd, retirement_verified=retirement_verified, stopped=self._sample_stopped,
        )
        expected = _encode({
            "source": "synthetic",
            "claim_sha256": hashlib.sha256(authorization.claim).hexdigest(),
            "reply_sha256": hashlib.sha256(b"ok").hexdigest(),
            "usage": usage,
        })
        _read_record(authorization.directory, "settled", expected)
        self.settlements += 1
        return expected

    def _publish(self):
        with self._fence:
            require(self._current() and self._publication)
            self._publication = False
            self._request.deliver(b"ok")
            self.publications += 1

    def activate(self, operation, *, barrier=lambda _stage: None, reply=lambda receipt: receipt,
                 mode="normal", retirement_verified=lambda: True):
        holder = _Holder(mode)
        deadline = time.monotonic() + 10
        try:
            require(self._sample_current())
            with OfflineAuthorization(self.root, self._request.request_id, self._request.binding(),
                                      deadline) as authorization:
                received = self._collect(authorization, holder, operation, deadline, barrier, reply)
                expected = self._settle(authorization, holder, received, retirement_verified)
                barrier("after_settlement")
                self._verify_dispatch_records(authorization)
                _read_record(authorization.directory, "settled", expected)
                self._publish()
        except (HolderRefused, OSError):
            self.events.append("refused")
            return False
        finally:
            holder.close()
        self.events.append("complete")
        return True
