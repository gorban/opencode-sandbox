"""Transfer one accepted worker TCP stream to its workstation owner on Linux."""

from array import array
from dataclasses import dataclass
import hmac
import json
import os
import secrets
import socket
import struct
import time

_PEERCRED = struct.Struct("3i")
_CHALLENGE_BYTES = 32
_FRAME_BYTES = 32
_CLOSE_RECEIPT = b"C"


class WorkerHandoffError(ValueError):
    """The worker connection could not be safely handed to its workstation owner."""


@dataclass(frozen=True)
class WorkerHandoffBinding:
    """Host-verified route and exact incarnations for a private relay socket."""

    scoped_id: str
    worker_incarnation: str
    relay_incarnation: str
    listening_port: int


def _frame(key: bytes, challenge: bytes, binding: WorkerHandoffBinding, peer: tuple[str, int]) -> bytes:
    context = json.dumps(
        (binding.scoped_id, binding.worker_incarnation, binding.relay_incarnation, binding.listening_port, peer),
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("ascii")
    return hmac.digest(key, b"oc-sandbox:worker-fd:v1\x00" + challenge + context, "sha256")


def _configure_control(control: socket.socket, key: bytes) -> None:
    if (
        type(key) is not bytes or len(key) != 32
        or control.family != socket.AF_UNIX or control.type != socket.SOCK_SEQPACKET
    ):
        raise WorkerHandoffError("worker_handoff_control")


def _bound_timeout(control: socket.socket, deadline: float) -> None:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Worker descriptor handoff expired")
    control.settimeout(remaining)


def _receive_record(control: socket.socket, payload_size: int, fd_count: int, deadline: float):
    """Return one framed packet and transfer ownership of its descriptor, if any."""
    fds = array("i")
    _bound_timeout(control, deadline)
    payload, ancillary, flags, _ = control.recvmsg(
        payload_size,
        socket.CMSG_SPACE(2 * fds.itemsize),
        socket.MSG_CMSG_CLOEXEC,
    )
    try:
        for level, kind, data in ancillary:
            if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                fds.frombytes(data[:len(data) - len(data) % fds.itemsize])
        if (
            flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            or len(payload) != payload_size
            or len(ancillary) != fd_count
            or len(fds) != fd_count
        ):
            raise WorkerHandoffError("worker_handoff_ancillary")
        return payload, fds.pop() if fd_count else None
    finally:
        for fd in fds:
            os.close(fd)


def _validate_worker(client: socket.socket, port: int) -> tuple[str, int]:
    if (
        client.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN) != socket.AF_INET
        or client.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM
        or client.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL) != socket.IPPROTO_TCP
        or client.getsockname() != ("127.0.0.1", port)
    ):
        raise WorkerHandoffError("worker_handoff_socket")
    peer = client.getpeername()
    if peer[0] != "127.0.0.1":
        raise WorkerHandoffError("worker_handoff_peer")
    return peer


def send_original_worker(
    control: socket.socket,
    client: socket.socket,
    binding: WorkerHandoffBinding,
    key: bytes,
    *,
    deadline: float,
) -> None:
    """Consume the relay's sole accepted socket without reading it or shutting it down."""
    with client:
        _configure_control(control, key)
        challenge, _ = _receive_record(control, _CHALLENGE_BYTES, 0, deadline)
        peer = _validate_worker(client, binding.listening_port)
        proof = _frame(key, challenge, binding, peer)
        rights = (socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [client.fileno()]))
        _bound_timeout(control, deadline)
        if control.sendmsg([proof], [rights]) != len(proof):
            raise WorkerHandoffError("worker_handoff_incomplete")
    # The relay closed its only copy. A shutdown would also affect the owner's copy.
    _bound_timeout(control, deadline)
    if control.send(_CLOSE_RECEIPT) != len(_CLOSE_RECEIPT):
        raise WorkerHandoffError("worker_handoff_incomplete")


def receive_original_worker(
    control: socket.socket,
    binding: WorkerHandoffBinding,
    key: bytes,
    *,
    relay_credentials: tuple[int, int, int],
    deadline: float,
) -> socket.socket:
    """Validate one authenticated descriptor from the recorded, trusted relay process."""
    _configure_control(control, key)
    credentials = control.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _PEERCRED.size)
    if _PEERCRED.unpack(credentials) != relay_credentials:
        raise WorkerHandoffError("worker_handoff_relay_identity")
    challenge = secrets.token_bytes(_CHALLENGE_BYTES)
    _bound_timeout(control, deadline)
    if control.send(challenge) != len(challenge):
        raise WorkerHandoffError("worker_handoff_incomplete")
    proof, fd = _receive_record(control, _FRAME_BYTES, 1, deadline)
    try:
        client = socket.socket(fileno=fd)
    except BaseException:
        os.close(fd)
        raise
    try:
        peer = _validate_worker(client, binding.listening_port)
        if not hmac.compare_digest(proof, _frame(key, challenge, binding, peer)):
            raise WorkerHandoffError("worker_handoff_proof")
        receipt, _ = _receive_record(control, len(_CLOSE_RECEIPT), 0, deadline)
        if receipt != _CLOSE_RECEIPT:
            raise WorkerHandoffError("worker_handoff_unclean_transfer")
        client.setblocking(False)
        return client
    except BaseException:
        client.close()
        raise
