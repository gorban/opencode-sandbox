"""Original-worker delivery for the local attended Google text fixture.

The shared launcher has no attended-fence or strict-relay integration yet. This
transport requires an explicitly pinned local relay and owner checkpoint.
"""

from array import array
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
import hmac
import os
import select
import socket
import struct
import threading
import time

from oc_openai.session_protocol import StreamAborted
from oc_openai.session_relay import MAX_HEADER, _parse_content_length
from .text_protocol import MAX_HTTP_BODY


_MODE = b"OC-GOOGLE-WORKER\x01"
_SOCKET_ID = struct.Struct("!QH")
_PEERCRED = struct.Struct("=iii")
_SO_COOKIE = getattr(socket, "SO_COOKIE", 57)  # Linux UAPI
_MAC_SIZE = 32
_FRAME_SIZE = len(_MODE) + _SOCKET_ID.size + _MAC_SIZE
_MAX_RESPONSE = 64 * 1024
_POLL_MS = 50
_HARD_CLOSE = select.POLLHUP | select.POLLERR | select.POLLNVAL


def _require(condition, code):
    if not condition:
        raise StreamAborted(code)


def unix_peer(sock):
    return _PEERCRED.unpack(sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _PEERCRED.size))


def _tcp_identity(sock, port):
    local, remote = sock.getsockname(), sock.getpeername()
    _require(
        sock.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN) == socket.AF_INET
        and sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM
        and sock.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL) == socket.IPPROTO_TCP
        and not sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
        and local == ("127.0.0.1", port) and remote[0] == "127.0.0.1",
        "google_worker_identity",
    )
    cookie, = struct.unpack("=Q", sock.getsockopt(socket.SOL_SOCKET, _SO_COOKIE, 8))
    return cookie, remote[1]


def _mac(proof, active_record, frame):
    return hmac.digest(proof, frame + active_record, "sha256")


def transfer_worker(control, worker, *, owner_peer, proof, lease, port):
    """Transfer one accepted socket, consuming the relay's copy without shutdown."""
    try:
        _require(unix_peer(control) == owner_peer, "google_owner_peer")
        frame = _MODE + _SOCKET_ID.pack(*_tcp_identity(worker, port))
        frame += _mac(proof, lease.active_record, frame)
        rights = (socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [worker.fileno()]))
        control.setblocking(False)
        with lease.fence():
            _require(lease.active(), "google_worker_expired")
            _require(control.sendmsg([frame], [rights], socket.MSG_NOSIGNAL) == len(frame), "google_worker_handoff")
    finally:
        # shutdown() would also affect the retained owner copy.
        worker.close()
        control.close()


def _collect_rights(ancillary, descriptors):
    malformed = False
    for level, kind, payload in ancillary:
        size = len(payload) - len(payload) % descriptors.itemsize
        if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
            descriptors.frombytes(payload[:size])
            malformed |= size != len(payload) or len(payload) != descriptors.itemsize
        else:
            malformed = True
    return malformed


def _receive_frame(control, deadline, checkpoint):
    frame = bytearray()
    descriptors = array("i")
    try:
        while len(frame) <= _FRAME_SIZE:
            _wait(control, select.POLLIN, deadline, checkpoint)
            try:
                data, ancillary, flags, _ = control.recvmsg(
                    _FRAME_SIZE + 1 - len(frame), socket.CMSG_SPACE(descriptors.itemsize * 2),
                    socket.MSG_CMSG_CLOEXEC,
                )
            except BlockingIOError:
                continue
            malformed = bool(flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
            malformed |= _collect_rights(ancillary, descriptors)
            _require(not malformed and len(descriptors) <= 1 and (not ancillary or not frame),
                     "google_worker_rights")
            if not data:
                break
            frame.extend(data)
        _require(len(frame) == _FRAME_SIZE and len(descriptors) == 1, "google_worker_handoff")
        worker = socket.socket(fileno=descriptors[0])
        descriptors.pop()
        return bytes(frame), worker
    finally:
        for descriptor in descriptors:
            os.close(descriptor)


def receive_worker(control, *, relay_peer, proof, lease, port, deadline, checkpoint):
    _require(unix_peer(control) == relay_peer, "google_relay_peer")
    control.setblocking(False)
    frame, worker = _receive_frame(control, deadline, checkpoint)
    try:
        content, tag = frame[:-_MAC_SIZE], frame[-_MAC_SIZE:]
        _require(content.startswith(_MODE) and hmac.compare_digest(tag, _mac(proof, lease.active_record, content)),
                 "google_worker_proof")
        identity = _SOCKET_ID.unpack(content[len(_MODE):])
        _require(_tcp_identity(worker, port) == identity, "google_worker_identity")
        worker.setblocking(False)
        return OriginalWorker(worker, port, identity)
    except BaseException:
        worker.close()
        raise


def _wait(peer, event, deadline, checkpoint):
    poller = select.poll()
    poller.register(peer, event)
    while True:
        checkpoint()
        remaining_ms = int(1000 * (deadline - time.monotonic()))
        _require(remaining_ms > 0, "google_worker_deadline")
        if poller.poll(min(remaining_ms, _POLL_MS)):
            return


class LocalAttendedAuthority:
    """Owner-local fence, including a lock-free sticky latch for a signal handler.

    The owner checkpoint must check the pinned parent, original pipe and TTY.
    Software stops must commit through stop(). Kernel TTY loss may race a send
    after its last check. A pending signal is checked again during settlement.
    """

    def __init__(self, owner_current):
        self._owner_current = owner_current
        self._lock = threading.RLock()
        self._stop_pending = False
        self._stopped = False

    def latch_pending_stop(self):
        self._stop_pending = True

    def stop(self):
        with self.fence():
            self._stopped = True

    @contextmanager
    def fence(self):
        with self._lock:
            yield

    def checkpoint(self):
        if self._stopped or self._stop_pending:
            return False
        try:
            current = self._owner_current() is True
        except Exception:
            return False
        return current and not self._stopped and not self._stop_pending


@dataclass(frozen=True, slots=True)
class SubmittedResponse:
    worker_cookie: int
    worker_peer_port: int
    byte_count: int
    sha256: str


class OriginalWorker:
    """Retained accepted TCP socket. Only positive send() results are evidence."""

    def __init__(self, peer, port, identity):
        self._peer = peer
        self._port = port
        self._identity = identity

    def identity_record(self):
        cookie, peer_port = self._identity
        return {"worker_cookie": cookie, "worker_peer_port": peer_port}

    def close(self):
        self._peer.close()

    def _require_identity(self):
        _require(_tcp_identity(self._peer, self._port) == self._identity, "google_worker_identity")

    def checkpoint(self):
        self._require_identity()
        poller = select.poll()
        poller.register(self._peer, 0)
        _require(not any(mask & _HARD_CLOSE for _, mask in poller.poll(0)), "google_worker_closed")

    def read_request(self, deadline, checkpoint):
        request = bytearray()
        total = None
        while total is None or len(request) < total:
            _wait(self._peer, select.POLLIN, deadline, checkpoint)
            limit = total if total is not None else MAX_HEADER
            try:
                packet = self._peer.recv(limit - len(request))
            except BlockingIOError:
                continue
            _require(packet, "google_worker_request_eof")
            request.extend(packet)
            end = request.find(b"\r\n\r\n")
            if total is None and end >= 0:
                length = _parse_content_length(bytes(request[:end]))
                _require(length <= MAX_HTTP_BODY, "google_worker_request_size")
                total = end + 4 + length
            _require(total is not None or len(request) < limit, "google_worker_request_size")
        _require(len(request) == total, "google_worker_request_trailing")
        return bytes(request)

    def _send(self, view):
        return self._peer.send(view, socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)

    def submit(self, response, *, deadline, fence, checkpoint):
        _require(0 < len(response) <= _MAX_RESPONSE, "google_worker_response_size")
        view = memoryview(response)
        digest = sha256()
        written = 0
        while written < len(view):
            _wait(self._peer, select.POLLOUT, deadline, checkpoint)
            with fence():
                self.checkpoint()
                checkpoint()
                _require(time.monotonic() < deadline, "google_worker_deadline")
                try:
                    count = self._send(view[written:])
                except BlockingIOError:
                    continue
                _require(0 < count <= len(view) - written, "google_worker_response_write")
                digest.update(view[written:written + count])
                written += count
        return SubmittedResponse(*self._identity, written, digest.hexdigest())

    def verify_submitted_socket(self):
        # A client can close immediately after consuming the terminal chunk.
        # The retained local endpoint identity must still match at settlement.
        self._require_identity()
