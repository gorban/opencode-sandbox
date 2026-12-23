"""One physical text prompt through an explicitly synthetic ACP peer."""

from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass
import fcntl
import json
import os
import secrets
import socket
import stat
import time

from oc_openai.connection import ConnectionError
from oc_openai.session_protocol import (
    ReasoningVault, SessionStreamProjector, StreamAborted, encode_chunk, sse_response_headers,
)

from .text_delivery import SubmittedResponse
from .text_protocol import MAX_ACP_REPLY, collect_reply, lower_text_request, prompt_packet, response_events

_REPLY_SECONDS = 5
_POLL_SECONDS = .1
_PROMPT_TOKEN_LIMIT = 1024


@dataclass(frozen=True, slots=True)
class GoogleTextBinding:
    scoped_id: str
    model: str
    incarnation: str
    profile_generation: str
    selection_epoch: str
    config_digest: str
    placement: str = "sandbox"
    auth_mode: str = "subscription"


def _verify_receipt_directory(parent, directory, identity):
    info = os.fstat(parent)
    if (not os.path.samestat(info, identity) or not os.path.samestat(info, directory.lstat())
            or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700):
        raise OSError("untrusted Google fixture receipt directory")


def _receipt_bytes(record):
    return json.dumps(record, sort_keys=True).encode("ascii") + b"\n"


def _stage_receipt(parent, pending, record):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    with os.fdopen(os.open(pending, flags, 0o600, dir_fd=parent), "wb") as stream:
        stream.write(_receipt_bytes(record))
        stream.flush()
        os.fsync(stream.fileno())
        return os.fstat(stream.fileno())


def _rollback_receipt(parent, filename, pending, staged):
    with suppress(OSError):
        current = os.stat(filename, dir_fd=parent, follow_symlinks=False)
        if not os.path.samestat(current, staged):
            return
        try:
            os.link(filename, pending, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
        except FileExistsError:
            pass
        else:
            # Re-establish the reservation before removing the only committed name.
            os.fsync(parent)
        os.unlink(filename, dir_fd=parent)
        os.fsync(parent)


def _verify_receipt(parent, name, record):
    expected = _receipt_bytes(record)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(name, flags, dir_fd=parent), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600 or stream.read(len(expected) + 1) != expected):
            raise OSError("Google fixture receipt readback failed")
    try:
        os.stat(name + ".pending", dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise OSError("Google fixture receipt still reserved")


def _install_receipt(parent, directory, identity, filename, pending, staged, record, checkpoint):
    os.link(pending, filename, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
    try:
        os.fsync(parent)
        _verify_receipt_directory(parent, directory, identity)
        os.unlink(pending, dir_fd=parent)
        os.fsync(parent)
        _verify_receipt_directory(parent, directory, identity)
        _verify_receipt(parent, filename, record)
        if checkpoint is not None:
            checkpoint()
    except (ConnectionError, OSError, StreamAborted):
        _rollback_receipt(parent, filename, pending, staged)
        raise


def _publish(directory, identity, filename, record, *, checkpoint=None):
    """Settle receipt publication and cleanup, retaining the reservation on uncertainty.

    A final/pending pair is unsettled. Only a successful return authorizes
    in-memory settlement. Either name blocks a retry of the same receipt.
    """
    parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        # Serialize the existence check through cleanup on the pinned directory inode.
        fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _verify_receipt_directory(parent, directory, identity)
        try:
            os.stat(filename, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise FileExistsError("Google fixture receipt already exists")

        # A retry cannot reuse a stage even if the final name was never installed.
        pending = filename + ".pending"
        staged = _stage_receipt(parent, pending, record)
        os.fsync(parent)
        _verify_receipt_directory(parent, directory, identity)
        _install_receipt(parent, directory, identity, filename, pending, staged, record, checkpoint)
    finally:
        os.close(parent)


def _read(peer, size, deadline, must_be_active):
    while True:
        must_be_active()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        peer.settimeout(min(_POLL_SECONDS, remaining))
        try:
            return peer.recv(size)
        except TimeoutError:
            continue
    raise StreamAborted("google_acp_deadline")


def _require_private_peer(peer):
    if (type(peer) is not socket.socket or peer.family != socket.AF_UNIX or peer.type != socket.SOCK_STREAM
            or peer.getsockname() != "" or peer.getpeername() != ""):
        raise StreamAborted("invalid_google_fixture_transport")


class ClosedGoogleConnection:
    """Keep unselected slots available for discovery without acquiring an ACP peer."""

    def __init__(self, binding, current):
        self._binding = binding
        self._current = current

    def require_active(self, binding):
        if binding is not self._binding or self._current(binding) is not True:
            raise ConnectionError("connection_retired")


class SyntheticGoogleTurn(ClosedGoogleConnection):
    """Spend one turn and publish evidence tied to the original worker socket."""

    def __init__(self, binding, current, approved, job, policy, receipt_identity):
        super().__init__(binding, current)
        self._approved = approved
        self._job = job
        self._policy = policy
        self._receipt_identity = receipt_identity
        self.spent = False
        self._receipt = None
        self._claim = None

    def require_active(self, binding):
        super().require_active(binding)
        try:
            approved = self._approved(binding) is True
        except Exception:
            approved = False
        if not approved:
            raise ConnectionError("connection_retired")

    def _claim_send(self, worker):
        if self.spent:
            raise ConnectionError("connection_retired")
        self.spent = True
        self._claim = {
            "version": 2, "state": "may_have_sent", "instance": self._binding.scoped_id,
            "model": self._binding.model, "incarnation": self._binding.incarnation,
            "placement": self._binding.placement, "auth_mode": self._binding.auth_mode,
            "profile_generation": self._binding.profile_generation,
            "selection_epoch": self._binding.selection_epoch, "config_digest": self._binding.config_digest,
            "nonce": secrets.token_hex(16), "lease_generation": self._job.generation,
            **worker.identity_record(),
        }
        _publish(self._policy.receipt_dir, self._receipt_identity, "google-acp-claim.json", self._claim)

    def response(self, worker, raw_body, *, upstream_fence, deadline, checkpoint):
        prompt = lower_text_request(
            raw_body, model=self._binding.model, instructions_digest=self._policy.instructions_digest,
            output_limit=self._policy.output_limit,
        )
        deadline = min(deadline, time.monotonic() + _REPLY_SECONDS)
        checkpoint()
        with self._policy.open_peer(self._binding) as peer:
            _require_private_peer(peer)
            self._send(peer, worker, prompt, upstream_fence, deadline, checkpoint)
            packet = self._read_reply(peer, deadline, checkpoint)
            reply = collect_reply(
                packet, session_id=self._job.incarnation, prompt_limit=_PROMPT_TOKEN_LIMIT,
                output_limit=self._policy.output_limit,
            )
        return self._encode_reply(reply)

    def _send(self, peer, worker, prompt, fence, deadline, checkpoint):
        packet = prompt_packet(self._job.incarnation, prompt)
        peer.setblocking(False)
        with fence():
            worker.checkpoint()
            checkpoint()
            self._claim_send(worker)
            worker.checkpoint()
            checkpoint()
            if time.monotonic() >= deadline:
                raise StreamAborted("google_acp_deadline")
            if peer.send(packet) != len(packet):
                raise StreamAborted("google_acp_write_uncertain")

    def _read_reply(self, peer, deadline, checkpoint):
        packet = bytearray()
        while len(packet) <= MAX_ACP_REPLY:
            part = _read(peer, MAX_ACP_REPLY + 1 - len(packet), deadline, checkpoint)
            if not part:
                return packet
            packet.extend(part)
        raise StreamAborted("google_acp_reply_invalid")

    def _encode_reply(self, reply):
        projector = SessionStreamProjector(
            model=self._binding.model, local_response_id="resp_local_1", vault=ReasoningVault(),
        )
        frames = [sse_response_headers()]
        for event in response_events(reply, self._binding.model):
            frames.extend(map(encode_chunk, projector.feed(event)))
        frames.extend(map(encode_chunk, projector.finalize()))
        expected = (reply.input_tokens, reply.output_tokens, reply.input_tokens + reply.output_tokens)
        if (projector.completed_assistant_text != reply.text or projector.streamed_assistant_text != reply.text
                or projector.tool_calls != 0 or projector.usage != expected):
            raise StreamAborted("google_text_handoff_invalid")
        frames.append(b"0\r\n\r\n")
        return b"".join(frames), expected

    def settle(self, submitted: SubmittedResponse, usage, checkpoint):
        worker = {"worker_cookie": submitted.worker_cookie, "worker_peer_port": submitted.worker_peer_port}
        if any(self._claim[key] != value for key, value in worker.items()):
            raise StreamAborted("google_text_handoff_invalid")
        receipt = {
            "version": 2, "incarnation": self._binding.incarnation, "state": "submitted",
            "nonce": self._claim["nonce"], "lease_generation": self._job.generation,
            "usage": list(usage), "tools": 0, **asdict(submitted),
        }
        _publish(
            self._policy.receipt_dir, self._receipt_identity, "google-acp-handoff.json", receipt,
            checkpoint=checkpoint,
        )
        self._receipt = receipt

    def release_permitted(self):
        if not self.spent:
            return True
        if self._receipt is None:
            return False
        directory = self._policy.receipt_dir
        try:
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                _verify_receipt_directory(fd, directory, self._receipt_identity)
                _verify_receipt(fd, "google-acp-claim.json", self._claim)
                _verify_receipt(fd, "google-acp-handoff.json", self._receipt)
                _verify_receipt_directory(fd, directory, self._receipt_identity)
            finally:
                os.close(fd)
        except OSError:
            return False
        return True
