"""Acquire an ordinary launch from the authenticated installed issuer."""

from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
import ctypes
from enum import Enum, auto
import errno
from hashlib import sha256
import json
import os
import select
import socket
import stat
from struct import Struct, pack
from threading import Condition, Event, Lock, Thread, current_thread
import time
from typing import Protocol

from .ordinary_entry_codec import (
    OrdinaryEntryRefused,
    _reject_number,
    _unique_object,
    decode_ordinary_launch_intent,
    encode_ordinary_launch_intent,
    parse_ordinary_launch_args,
)
from .ordinary_entry_transport import _Iovec, _MessageHeader, _layout_matches, _native_calls
from .ordinary_installed_client import OrdinaryInstalledClientRefused, _InstalledEntryScope, _invocation_digest
from .ordinary_parent_entry import _EntryApproval, _EntryTransferReceipt
from .prepared_route import _digest, _opaque_id


_BOOTSTRAP_REQUEST_MAX = 1024
_BOOTSTRAP_GRANT_MAX = 4096
_CONTROL_RECORD_MAX = 2048
_U64_MAX = 2**64 - 1
_MAX_LEASE_NS = 2_000_000_000
_CALLBACK_NS = 500_000_000
_ACQUISITION_NS = 5_000_000_000
_NO_FENCE = "0" * 64
_DOMAIN_PREFIX = b"oc-sandbox ordinary "
_INT_MAX = 2**31 - 1
_NS_PER_MS = 1_000_000
_POLL_ERROR = select.POLLHUP | select.POLLERR | select.POLLNVAL
_POLL_INTEREST = select.POLLIN | select.POLLOUT
_CMSG_HEADER = Struct("@Nii")
_CMSG_ALIGNMENT = ctypes.sizeof(ctypes.c_size_t)
_NATIVE_FD = Struct("@i")
_MAX_RECEIVED_FDS = 4
_CONTROL_SPACE = socket.CMSG_SPACE(_MAX_RECEIVED_FDS * _NATIVE_FD.size)
_ISSUER_ENDPOINT = "/run/oc-sandbox/issuer.sock"
_ISSUER_NAME = "issuer.sock"
_ISSUER_DIRECTORIES = ("/", "run", "oc-sandbox")
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_ISSUER_PATH_FLAGS = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
_AT_FDCWD = -100
_AT_EMPTY_PATH = 0x1000
_AT_SYMLINK_NOFOLLOW = 0x100
_STATX_MNT_ID = 0x1000
_PEER_CREDENTIALS = Struct("@iII")
_SO_PEERSEC = 31  # Linux SOL_SOCKET, including Python builds that omit the symbol.
_PROC_READ_MAX = 4096
_PROC_SUPER_MAGIC = 0x9FA0

_LINEAGE = (
    "request_nonce", "request_sha256", "grant_sha256", "attempt_id",
    "approval_sha256", "issuer_identity_sha256", "currentness_epoch", "resume_epoch",
)
_CONTROL = ("version", "kind", "phase", *_LINEAGE)
_CHALLENGE = (*_CONTROL, "challenge_nonce", "expected_state_sequence", "sent_boottime_ns")
_REPLY = (*_CONTROL, "challenge_nonce", "state_sequence", "evaluated_boottime_ns", "lease_deadline_boottime_ns")
_FENCE = (
    *_LINEAGE, "challenge_nonce", "state_sequence", "evaluated_boottime_ns", "lease_deadline_boottime_ns",
    "send_fence_id", "data_socket_device", "data_socket_inode", "invocation_sha256", "intent_sha256",
)
_TRANSFER_RECEIPT = (*_LINEAGE, "send_fence_sha256", "receipt_attempt_id", "receipt_approval_sha256")
_DEVICE_FIELDS = {"data_socket_device", "client_endpoint_device", "issuer_data_peer_device"}
_POSITIVE_INTEGER_FIELDS = {
    "deadline_boottime_ns", "data_socket_inode", "state_sequence", "lease_deadline_boottime_ns",
    "expected_state_sequence", "sent_boottime_ns", "evaluated_boottime_ns", "consumed_at_boottime_ns",
    "client_endpoint_inode", "issuer_data_peer_inode", "stopped_boottime_ns",
}
_NONCE_FIELDS = {"request_nonce", "challenge_nonce"}
_STOP_REASONS = {
    "approval_revoked", "foreground_lost", "seat_lost", "workspace_lost", "continuity_lost",
    "deadline", "issuer_shutdown", "data_uncertain",
}


@dataclass(frozen=True, slots=True)
class _WireLayout:
    fields: tuple[str, ...]
    commitment: str
    domain: bytes
    limit: int
    labels: tuple[tuple[str, str], ...] = ()
    commit_version: bool = True


_BOOTSTRAP_REQUEST = _WireLayout(
    ("version", "request_nonce", "intent_record"),
    "request_sha256", b"bootstrap request", _BOOTSTRAP_REQUEST_MAX, commit_version=False,
)
_BOOTSTRAP_GRANT = _WireLayout(
    (
        "version", "request_nonce", "request_sha256", "attempt_id", "approval_sha256", "intent_record",
        "workspace_id", "seat_id", "foreground_generation", "boot_id", "resume_epoch", "invocation_sha256",
        "deadline_boottime_ns", "data_socket_device", "data_socket_inode", "issuer_identity_sha256",
        "frontend_action_sha256", "workspace_sha256", "continuity_sha256", "currentness_epoch",
        "state_sequence", "lease_deadline_boottime_ns",
    ),
    "grant_sha256", b"bootstrap grant", _BOOTSTRAP_GRANT_MAX,
)
_PRE_CHALLENGE = _WireLayout(
    _CHALLENGE, "challenge_sha256", b"currentness challenge", _CONTROL_RECORD_MAX,
    (("kind", "challenge"), ("phase", "pre_transfer")),
)
_POST_CHALLENGE = _WireLayout(
    (*_CHALLENGE, "consumed_send_fence_sha256", "transfer_receipt_sha256"),
    "challenge_sha256", b"currentness challenge", _CONTROL_RECORD_MAX,
    (("kind", "challenge"), ("phase", "post_transfer")),
)
_CURRENT = _WireLayout(
    (*_REPLY, "send_fence_id", "send_fence_sha256"),
    "reply_sha256", b"currentness reply", _CONTROL_RECORD_MAX,
    (("kind", "current"), ("phase", "pre_transfer")),
)
_CONSUMED = _WireLayout(
    (
        *_REPLY, "consumed_send_fence_sha256", "consumed_at_boottime_ns", "client_endpoint_device",
        "client_endpoint_inode", "issuer_data_peer_device", "issuer_data_peer_inode", "accepted_request_sha256",
        "transfer_receipt_sha256",
    ),
    "confirmation_sha256", b"consumed entry fence", _CONTROL_RECORD_MAX,
    (("kind", "consumed"), ("phase", "post_transfer")),
)
_STOP = _WireLayout(
    (*_CONTROL, "state_sequence", "stopped_boottime_ns", "reason_code", "retired_send_fence_sha256"),
    "stop_sha256", b"entry stop", _CONTROL_RECORD_MAX,
    (("kind", "stop"), ("phase", "async_stop")),
)


def _valid_intent(value: object) -> bool:
    if type(value) is not str or not value.isascii():
        return False
    try:
        decode_ordinary_launch_intent(value.encode("ascii"))
    except OrdinaryEntryRefused:
        return False
    return True


def _valid_wire_field(name: str, value: object) -> bool:
    if name == "version":
        return type(value) is int and value == 1
    if name in _DEVICE_FIELDS:
        return type(value) is int and 0 <= value <= _U64_MAX
    if name in _POSITIVE_INTEGER_FIELDS:
        return type(value) is int and 0 < value <= _U64_MAX
    if name in _NONCE_FIELDS or name.endswith("_sha256"):
        return _digest(value)
    if name == "intent_record":
        return _valid_intent(value)
    if name == "reason_code":
        return type(value) is str and value in _STOP_REASONS
    return _opaque_id(value)


def _commitment(domain: bytes, fields: tuple[str, ...], record: dict[str, str | int]) -> str:
    digest = sha256(_DOMAIN_PREFIX + domain + b" v1\0")
    for name in fields:
        value = record[name]
        if type(value) is int:
            digest.update(pack(">Q", value))
        elif name.endswith("_sha256"):
            digest.update(bytes.fromhex(value))
        else:
            field = value.encode("ascii")
            digest.update(pack(">I", len(field)))
            digest.update(field)
    return digest.hexdigest()


def _encode_wire(layout: _WireLayout, fields: dict[str, str | int]) -> bytes | None:
    if tuple(fields) != layout.fields or any(fields[name] != value for name, value in layout.labels):
        return None
    if not all(_valid_wire_field(name, value) for name, value in fields.items()):
        return None
    committed_fields = layout.fields if layout.commit_version else layout.fields[1:]
    record = {**fields, layout.commitment: _commitment(layout.domain, committed_fields, fields)}
    raw = json.dumps(record, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    return raw if len(raw) <= layout.limit else None


def _decode_wire(layout: _WireLayout, raw: bytes) -> dict[str, str | int] | None:
    if type(raw) is not bytes or not 0 < len(raw) <= layout.limit or not raw.isascii():
        return None
    try:
        record = json.loads(raw.decode("ascii"), object_pairs_hook=_unique_object,
                            parse_constant=_reject_number, parse_float=_reject_number)
    except (OrdinaryEntryRefused, RecursionError, ValueError):
        return None
    if type(record) is not dict or tuple(record) != (*layout.fields, layout.commitment):
        return None
    fields = {name: record[name] for name in layout.fields}
    return record if _encode_wire(layout, fields) == raw else None


def _same_lineage(grant: dict, record: dict) -> bool:
    return all(record[name] == grant[name] for name in _LINEAGE)


def _matches_challenge(grant: dict, challenge: dict, reply: dict, observed_at: int, cutoff: int) -> bool:
    return (
        _same_lineage(grant, challenge) and _same_lineage(grant, reply)
        and reply["phase"] == challenge["phase"]
        and reply["challenge_nonce"] == challenge["challenge_nonce"]
        and reply["state_sequence"] == challenge["expected_state_sequence"]
        and challenge["sent_boottime_ns"] <= reply["evaluated_boottime_ns"] <= observed_at < cutoff
    )


def _expected_fence(grant: dict, current: dict) -> str:
    intent = grant["intent_record"].encode("ascii")
    return _commitment(b"first data fence", _FENCE, {
        **grant, **current, "intent_sha256": sha256(intent).hexdigest(),
    })


def _valid_current(grant: dict, challenge: dict, current: dict, observed_at: int, cutoff: int) -> bool:
    lease = current["lease_deadline_boottime_ns"]
    return (
        _matches_challenge(grant, challenge, current, observed_at, cutoff)
        and current["state_sequence"] == grant["state_sequence"] + 1 < _U64_MAX
        and observed_at < lease <= min(
            grant["deadline_boottime_ns"], grant["lease_deadline_boottime_ns"],
            current["evaluated_boottime_ns"] + _MAX_LEASE_NS,
        )
        and current["send_fence_sha256"] == _expected_fence(grant, current)
    )


def _transfer_commitment(grant: dict, current: dict, receipt: _EntryTransferReceipt) -> str | None:
    if type(receipt) is not _EntryTransferReceipt or (
        receipt.attempt_id, receipt.approval_sha256,
    ) != (grant["attempt_id"], grant["approval_sha256"]):
        return None
    return _commitment(b"entry transfer receipt", _TRANSFER_RECEIPT, {
        **grant, "send_fence_sha256": current["send_fence_sha256"],
        "receipt_attempt_id": receipt.attempt_id, "receipt_approval_sha256": receipt.approval_sha256,
    })


def _valid_consumed(
    grant: dict, current: dict, challenge: dict, consumed: dict,
    *, endpoint: tuple[int, int], observed_at: int, cutoff: int,
) -> bool:
    lease = current["lease_deadline_boottime_ns"]
    return (
        _matches_challenge(grant, challenge, consumed, observed_at, cutoff)
        and consumed["challenge_nonce"] != current["challenge_nonce"]
        and consumed["state_sequence"] == current["state_sequence"] + 1
        and current["evaluated_boottime_ns"] < consumed["consumed_at_boottime_ns"] <= consumed["evaluated_boottime_ns"]
        and observed_at < lease == consumed["lease_deadline_boottime_ns"]
        and (consumed["client_endpoint_device"], consumed["client_endpoint_inode"])
        == endpoint == (grant["data_socket_device"], grant["data_socket_inode"])
        and (consumed["issuer_data_peer_device"], consumed["issuer_data_peer_inode"]) != endpoint
        and consumed["accepted_request_sha256"] == sha256(grant["intent_record"].encode("ascii")).hexdigest()
        and consumed["consumed_send_fence_sha256"]
        == challenge["consumed_send_fence_sha256"] == current["send_fence_sha256"]
        and consumed["transfer_receipt_sha256"] == challenge["transfer_receipt_sha256"]
    )


class _ControlPhase(Enum):
    READY = auto()
    PRE_CHALLENGING = auto()
    FENCE_ARMED = auto()
    PARENT_CALLBACK_RETURNED = auto()
    TRANSFER_RETURNED = auto()
    POST_CHALLENGING = auto()
    CONFIRMED = auto()
    STOPPED = auto()
    QUARANTINED = auto()


class _CurrentnessState:
    """One grant's transitions, serialized by the owning bridge condition."""

    __slots__ = (
        "stop", "phase", "_approval", "_grant", "_endpoint", "_deadline", "_observed_at",
        "_issuer_at", "_sequence", "_challenge", "_cutoff", "_current", "_receipt", "_confirmed_reported",
    )

    def __init__(self, approval: _EntryApproval, grant: dict, acquisition_cutoff: int, observed_at: int):
        self.stop = Event()
        self.phase = _ControlPhase.READY
        self._approval = approval
        self._grant = grant.copy()
        self._endpoint = (grant["data_socket_device"], grant["data_socket_inode"])
        self._deadline = min(acquisition_cutoff, grant["deadline_boottime_ns"], grant["lease_deadline_boottime_ns"])
        self._observed_at = observed_at
        self._issuer_at = 0
        self._sequence = grant["state_sequence"]
        self._challenge = None
        self._cutoff = 0
        self._current = None
        self._receipt = None
        self._confirmed_reported = False

    def __repr__(self) -> str:
        return "_CurrentnessState(<redacted>)"

    def refuse(self) -> None:
        if self.phase is not _ControlPhase.STOPPED:
            self.phase = _ControlPhase.QUARANTINED
        self.stop.set()

    def _lease_deadline(self) -> int:
        if self._current is None:
            return self._deadline
        return min(self._deadline, self._current["lease_deadline_boottime_ns"])

    def _live(self, observed_at: int) -> bool:
        if (
            self.phase in (_ControlPhase.STOPPED, _ControlPhase.QUARANTINED) or self.stop.is_set()
            or type(observed_at) is not int or not 0 < self._observed_at <= observed_at < self._lease_deadline()
        ):
            self.refuse()
            return False
        self._observed_at = observed_at
        return True

    def _challenge_packet(
        self, layout: _WireLayout, phase: _ControlPhase, nonce: str, sent_at: int,
        additions: dict[str, str],
    ) -> bytes | None:
        challenge = {
            "version": 1, **dict(layout.labels),
            **{name: self._grant[name] for name in _LINEAGE},
            "challenge_nonce": nonce, "expected_state_sequence": self._sequence + 1,
            "sent_boottime_ns": sent_at, **additions,
        }
        raw = _encode_wire(layout, challenge)
        if raw is None:
            self.refuse()
            return None
        self._challenge = challenge
        self._cutoff = min(self._lease_deadline(), sent_at + _CALLBACK_NS)
        self.phase = phase
        return raw

    def begin_pre(self, approval: _EntryApproval, nonce: str, sent_at: int) -> bytes | None:
        if self.phase is not _ControlPhase.READY or approval is not self._approval or not self._live(sent_at):
            self.refuse()
            return None
        return self._challenge_packet(_PRE_CHALLENGE, _ControlPhase.PRE_CHALLENGING, nonce, sent_at, {})

    def begin_post(
        self, approval: _EntryApproval, receipt: _EntryTransferReceipt, nonce: str, sent_at: int,
    ) -> bytes | None:
        if (
            self.phase is not _ControlPhase.PARENT_CALLBACK_RETURNED or approval is not self._approval
            or not self._live(sent_at) or nonce == self._current["challenge_nonce"]
        ):
            self.refuse()
            return None
        commitment = _transfer_commitment(self._grant, self._current, receipt)
        if commitment is None:
            self.refuse()
            return None
        self._receipt = receipt
        self.phase = _ControlPhase.TRANSFER_RETURNED
        return self._challenge_packet(_POST_CHALLENGE, _ControlPhase.POST_CHALLENGING, nonce, sent_at, {
            "consumed_send_fence_sha256": self._current["send_fence_sha256"],
            "transfer_receipt_sha256": commitment,
        })

    def _matches_retired_fence(self, candidate: str) -> bool:
        if self._current is None or self.phase is _ControlPhase.CONFIRMED:
            return candidate == _NO_FENCE
        fence = self._current["send_fence_sha256"]
        if self.phase in (_ControlPhase.PRE_CHALLENGING, _ControlPhase.FENCE_ARMED):
            return candidate == fence
        # The creator may have sent a record before the issuer committed STOP.
        return candidate in (fence, _NO_FENCE)

    def _accept_stop(self, stopped: dict, observed_at: int) -> None:
        if (
            not _same_lineage(self._grant, stopped) or stopped["state_sequence"] != self._sequence + 1
            or not self._issuer_at <= stopped["stopped_boottime_ns"] <= observed_at
            or not self._matches_retired_fence(stopped["retired_send_fence_sha256"])
        ):
            self.refuse()
            return
        self.phase = _ControlPhase.STOPPED
        self.stop.set()

    def _stage_current(self, raw: bytes, observed_at: int) -> bool:
        current = _decode_wire(_CURRENT, raw)
        if (
            current is None or current["lease_deadline_boottime_ns"] > self._deadline
            or not _valid_current(self._grant, self._challenge, current, observed_at, self._cutoff)
        ):
            return False
        self._current = current
        self._record_reply(current)
        return True

    def _record_reply(self, reply: dict) -> None:
        self._issuer_at = reply["evaluated_boottime_ns"]
        self._sequence = reply["state_sequence"]
        self._challenge = None

    def _accept_consumed(self, raw: bytes, observed_at: int) -> bool:
        consumed = _decode_wire(_CONSUMED, raw)
        if consumed is None or not _valid_consumed(
            self._grant, self._current, self._challenge, consumed,
            endpoint=self._endpoint, observed_at=observed_at, cutoff=self._cutoff,
        ):
            return False
        self._record_reply(consumed)
        self.phase = _ControlPhase.CONFIRMED
        return True

    def accept_packet(self, raw: bytes, observed_at: int) -> None:
        """Consume a control record delivered by the sole monitor reader."""
        if not self._live(observed_at):
            return
        stopped = _decode_wire(_STOP, raw)
        if stopped is not None:
            self._accept_stop(stopped, observed_at)
        elif self.phase is _ControlPhase.PRE_CHALLENGING and self._current is None:
            if not self._stage_current(raw, observed_at):
                self.refuse()
        elif self.phase is _ControlPhase.POST_CHALLENGING:
            if not self._accept_consumed(raw, observed_at):
                self.refuse()
        else:
            self.refuse()

    def publish_armed(self, observed_at: int) -> bool:
        """Publish a staged fence after the monitor has proved a quiet control socket."""
        if (
            self.phase is not _ControlPhase.PRE_CHALLENGING or self._current is None
            or observed_at >= self._cutoff or not self._live(observed_at)
        ):
            self.refuse()
            return False
        self.phase = _ControlPhase.FENCE_ARMED
        return True

    def finish_pre(self, endpoint: tuple[int, int], observed_at: int) -> bool:
        if (
            self.phase is not _ControlPhase.FENCE_ARMED or endpoint != self._endpoint
            or observed_at >= self._cutoff or not self._live(observed_at)
        ):
            self.refuse()
            return False
        self.phase = _ControlPhase.PARENT_CALLBACK_RETURNED
        return True

    def finish_post(self, receipt: _EntryTransferReceipt, endpoint: tuple[int, int], observed_at: int) -> bool:
        if (
            self.phase is not _ControlPhase.CONFIRMED or receipt is not self._receipt
            or self._confirmed_reported or endpoint != self._endpoint
            or observed_at >= self._cutoff or not self._live(observed_at)
        ):
            self.refuse()
            return False
        self._confirmed_reported = True
        return True


class _PollFd(ctypes.Structure):
    _fields_ = [("fd", ctypes.c_int), ("events", ctypes.c_short), ("returned", ctypes.c_short)]


class _Statx(ctypes.Structure):
    _fields_ = [
        ("mask", ctypes.c_uint32), ("before_mount", ctypes.c_ubyte * 140),
        ("mount_id", ctypes.c_uint64), ("remainder", ctypes.c_ubyte * 104),
    ]


class _UnixAddress(ctypes.Structure):
    _fields_ = [("family", ctypes.c_ushort), ("path", ctypes.c_char * 108)]


class _ReceiveCustody:
    """A sticky state owned by the short-lived installed acquisition."""

    __slots__ = ("_pending", "_quarantined", "record", "pending_connection")

    def __init__(self):
        self._pending = False
        self._quarantined = False
        self.record: _ReceivedRecord | None = None
        self.pending_connection: socket.socket | None = None

    @property
    def quarantined(self) -> bool:
        return self._quarantined or self._pending

    @property
    def failed(self) -> bool:
        return self._quarantined

    def arm(self, record: "_ReceivedRecord | None" = None) -> bool:
        if self.quarantined or self.record is not record:
            return False
        self._pending = True
        return True

    def settled(self) -> None:
        self._pending = False

    def quarantine(self) -> None:
        self._quarantined = True


def _collect_rights(control: bytes, exposed: list[int]) -> bool | None:
    """Enumerate every exposed right before any body interpretation."""
    offset = 0
    supported = True
    rights_count = 0
    while offset < len(control):
        remaining = len(control) - offset
        if remaining < _CMSG_HEADER.size:
            return None
        length, level, kind = _CMSG_HEADER.unpack_from(control, offset)
        if not _CMSG_HEADER.size <= length <= remaining:
            return None
        if (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
            rights_count += 1
            body = control[offset + _CMSG_HEADER.size:offset + length]
            if len(body) % _NATIVE_FD.size:
                return None
            exposed.extend(fd for (fd,) in _NATIVE_FD.iter_unpack(body))
        else:
            supported = False
        aligned = (length + _CMSG_ALIGNMENT - 1) & -_CMSG_ALIGNMENT
        offset += min(aligned, remaining)
    return supported and rights_count <= 1


def _close_raw(fd: int, custody: _ReceiveCustody, *, verify_owner: Callable[[], None] | None = None) -> None:
    if verify_owner is not None:
        verify_owner()
    if _close_once(fd, custody):
        if verify_owner is not None:
            verify_owner()
        _verify_closed_fd(fd, custody)


def _verify_closed_fd(fd: int, custody: _ReceiveCustody) -> None:
    try:
        if _closed_fd(fd):
            return
    except BaseException:
        custody.quarantine()
        raise
    custody.quarantine()


def _closed_fd(fd: int) -> bool:
    if not _native_fd(fd):
        return False
    try:
        os.fstat(fd)
    except OSError as error:
        return error.errno == errno.EBADF
    return False


def _close_once(fd: int, custody: _ReceiveCustody) -> bool:
    try:
        os.close(fd)
    except OSError:
        custody.quarantine()
        return False
    except BaseException:
        custody.quarantine()
        raise
    return True


def _retire_exposed(exposed: list[int], protected: frozenset[int], custody: _ReceiveCustody) -> None:
    examined: set[int] = set()
    for fd in exposed:
        if not 0 <= fd <= _INT_MAX or fd in protected or fd in examined:
            custody.quarantine()
        else:
            examined.add(fd)
            _close_raw(fd, custody)


class _ReceivedRecord:
    """A complete native record holding at most one known, unadopted descriptor."""

    __slots__ = ("payload", "_raw_fd", "_custody")

    def __init__(self, payload: bytes, raw_fd: int | None, custody: _ReceiveCustody):
        self.payload = payload
        self._raw_fd = raw_fd
        self._custody = custody

    def __repr__(self) -> str:
        return "_ReceivedRecord(<redacted>)"

    def close_unclaimed(self) -> None:
        try:
            fd, self._raw_fd = self._raw_fd, None
            if fd is not None:
                _close_raw(fd, self._custody)
        except BaseException:
            self._custody.quarantine()
            raise
        finally:
            if self._custody.record is self:
                self._custody.record = None

    def adopt(self) -> socket.socket | None:
        fd = self._raw_fd
        if fd is None or not self._custody.arm(self):
            return None
        try:
            connection = socket.socket(fileno=fd)
            self._custody.pending_connection = connection
            self._raw_fd = None
            self._custody.record = None
            self._custody.settled()
        except OSError:
            self._custody.settled()
            self.close_unclaimed()
            return None
        except BaseException as interruption:
            # A Python interruption can land after wrapper construction but before assignment.
            self._raw_fd = None
            self._custody.quarantine()
            interruption.__suppress_context__ = True
            raise
        try:
            # Keep the existing native nonblocking mode and synchronize the Python wrapper.
            connection.setblocking(False)
            if _socket_endpoint(connection):
                return connection
        except OSError:
            pass
        except BaseException as interruption:
            self._custody.quarantine()
            with suppress(BaseException):
                _close_adopted(connection, fd, self._custody)
            interruption.__suppress_context__ = True
            raise
        _close_adopted(connection, fd, self._custody)
        return None


def _socket_endpoint(connection: socket.socket) -> bool:
    fd = connection.fileno()
    if (
        not 0 <= fd <= _INT_MAX or connection.gettimeout() != 0
        or os.get_blocking(fd) or os.get_inheritable(fd)
        or connection.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN) != socket.AF_UNIX
        or connection.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_SEQPACKET
        or connection.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL) != 0
        or connection.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)
    ):
        return False
    connection.getpeername()
    return True


def _close_adopted(connection: socket.socket, fd: int | None, custody: _ReceiveCustody,
                   *, verify_owner: Callable[[], None] | None = None) -> None:
    try:
        if not _native_fd(fd) or connection.fileno() != fd:
            custody.quarantine()
            return
        if verify_owner is not None:
            verify_owner()
        connection.close()
    except OSError:
        custody.quarantine()
        return
    except BaseException:
        custody.quarantine()
        raise
    if verify_owner is not None:
        verify_owner()
    if connection.fileno() == -1:
        _verify_closed_fd(fd, custody)
    else:
        custody.quarantine()


def _valid_received_fd(fd: int, protected: frozenset[int]) -> bool:
    if os.get_inheritable(fd) or os.get_blocking(fd):
        return False
    info = os.fstat(fd)
    return stat.S_ISSOCK(info.st_mode) and not any(os.path.samestat(info, os.fstat(owner)) for owner in protected)


def _native_fd(fd: object) -> bool:
    return type(fd) is int and 0 <= fd <= _INT_MAX


class _ControlNative:
    """Linux I/O primitives that make exactly one kernel call per operation."""

    __slots__ = ("_send", "_recvmsg", "_poll", "_eventfd", "_read", "_write", "_statx", "_connect", "_fstatfs")

    def __init__(self):
        self._send, self._recvmsg = _native_calls()
        if not _layout_matches(_PollFd, 8, (0, 4, 6)) or (_CMSG_HEADER.size, _CONTROL_SPACE) != (16, 32):
            raise OSError("ordinary control ABI refused")
        if not _layout_matches(_Statx, 256, (0, 4, 144, 152)) or not _layout_matches(_UnixAddress, 110, (0, 2)):
            raise OSError("ordinary issuer path ABI refused")
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        poll = libc.poll
        poll.argtypes = (ctypes.POINTER(_PollFd), ctypes.c_ulong, ctypes.c_int)
        poll.restype = ctypes.c_int
        self._poll = poll
        eventfd = libc.eventfd
        eventfd.argtypes = (ctypes.c_uint, ctypes.c_int)
        eventfd.restype = ctypes.c_int
        self._eventfd = eventfd
        self._read, self._write = libc.read, libc.write
        for operation in (self._read, self._write):
            operation.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t)
            operation.restype = ctypes.c_ssize_t
        self._statx = libc.statx
        self._statx.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.POINTER(_Statx))
        self._statx.restype = ctypes.c_int
        self._connect = libc.connect
        self._connect.argtypes = (ctypes.c_int, ctypes.POINTER(_UnixAddress), ctypes.c_uint)
        self._connect.restype = ctypes.c_int
        self._fstatfs = libc.fstatfs
        self._fstatfs.argtypes = (ctypes.c_int, ctypes.c_void_p)
        self._fstatfs.restype = ctypes.c_int

    def send_record(self, fd: int, raw: bytes) -> bool:
        if not _native_fd(fd) or type(raw) is not bytes or not 0 < len(raw) <= _CONTROL_RECORD_MAX:
            return False
        result = self._send(fd, raw, len(raw), socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
        return result == len(raw)

    def poll_once(self, watched: tuple[tuple[int, int], ...], timeout_ms: int) -> tuple[int, ...] | None:
        """Return aligned readiness flags, or refusal on malformed or uncertain native output."""
        if type(timeout_ms) is not int or not 0 <= timeout_ms <= _INT_MAX or not 0 < len(watched) <= 3:
            return None
        if any(
            not _native_fd(fd)
            or type(events) is not int or not events or events & ~_POLL_INTEREST
            for fd, events in watched
        ) or len({fd for fd, _ in watched}) != len(watched):
            return None
        entries = (_PollFd * len(watched))(*(_PollFd(fd, events, 0) for fd, events in watched))
        result = self._poll(entries, len(entries), timeout_ms)
        flags = tuple(item.returned for item in entries)
        if result != sum(bool(value) for value in flags):
            return None
        if any(value & ~(events | _POLL_ERROR) for (_, events), value in zip(watched, flags, strict=True)):
            return None
        return flags

    def open_wake(self) -> int | None:
        fd = self._eventfd(0, os.EFD_NONBLOCK | os.EFD_CLOEXEC)
        return fd if _native_fd(fd) else None

    def wake_once(self, fd: int) -> bool:
        if not _native_fd(fd):
            return False
        value = ctypes.c_uint64(1)
        return self._write(fd, ctypes.byref(value), ctypes.sizeof(value)) == ctypes.sizeof(value)

    def drain_wake(self, fd: int) -> bool:
        if not _native_fd(fd):
            return False
        value = ctypes.c_uint64()
        return self._read(fd, ctypes.byref(value), ctypes.sizeof(value)) == ctypes.sizeof(value) and value.value == 1

    def mount_id(self, fd: int, name: str = "") -> int | None:
        result = _Statx()
        flags = _AT_SYMLINK_NOFOLLOW if name else _AT_EMPTY_PATH
        if self._statx(fd, os.fsencode(name), flags, _STATX_MNT_ID, ctypes.byref(result)) != 0:
            return None
        return result.mount_id if result.mask & _STATX_MNT_ID and result.mount_id else None

    def is_procfs(self, fd: int) -> bool:
        # The x86-64 glibc structure begins with the filesystem type (a native long).
        fields = (ctypes.c_long * 32)()
        return self._fstatfs(fd, ctypes.byref(fields)) == 0 and fields[0] == _PROC_SUPER_MAGIC

    def connect_issuer(self, connection: socket.socket, deadline: int) -> bool:
        if _remaining_poll_ms(_boottime(), deadline) is None:
            return False
        path = _ISSUER_ENDPOINT.encode("ascii")
        address = _UnixAddress(socket.AF_UNIX, path)
        fd = connection.fileno()
        result = self._connect(fd, ctypes.byref(address), _UnixAddress.path.offset + len(path) + 1)
        if result != 0:
            if ctypes.get_errno() != errno.EINPROGRESS:
                return False
            remaining = _remaining_poll_ms(_boottime(), deadline)
            if remaining is None or self.poll_once(((fd, select.POLLOUT),), remaining) != (select.POLLOUT,):
                return False
            if connection.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) != 0:
                return False
        return _remaining_poll_ms(_boottime(), deadline) is not None and connection.getpeername() == _ISSUER_ENDPOINT

    def receive_record(
        self, fd: int, custody: _ReceiveCustody, known_fds: frozenset[int], *, grant: bool,
    ) -> _ReceivedRecord | None:
        if not _native_fd(fd) or custody.quarantined:
            return None
        limit = _BOOTSTRAP_GRANT_MAX if grant else _CONTROL_RECORD_MAX
        payload = ctypes.create_string_buffer(limit + 1)
        control = ctypes.create_string_buffer(_CONTROL_SPACE)
        iov = _Iovec(ctypes.addressof(payload), len(payload))
        header = _MessageHeader(
            iov=ctypes.pointer(iov), iov_length=1, control=ctypes.addressof(control), control_length=len(control),
        )
        protected = known_fds | {0, 1, 2, fd}
        exposed: list[int] = []
        if not custody.arm():
            return None
        try:
            record = self._read_armed(fd, custody, protected, grant, payload, control, header, exposed)
        except OSError:
            record = None
        except BaseException as interruption:
            custody.quarantine()
            with suppress(BaseException):
                if custody.record is not None:
                    exposed.clear()
                    custody.record.close_unclaimed()
                _retire_exposed(exposed, protected, custody)
            interruption.__suppress_context__ = True
            raise
        _retire_exposed(exposed, protected, custody)
        if custody.quarantined:
            custody.quarantine()
        return record

    def _read_armed(self, fd, custody, protected, grant, payload, control, header, exposed):
        flags = socket.MSG_DONTWAIT | socket.MSG_CMSG_CLOEXEC
        count = self._recvmsg(fd, ctypes.byref(header), flags)
        if count == -1:
            custody.settled()
            return None
        if count < 0 or header.control_length > len(control):
            return None
        ancillary = _collect_rights(control.raw[:header.control_length], exposed)
        if ancillary is None or any(not 0 <= fd <= _INT_MAX or fd in protected for fd in exposed):
            return None
        if len(set(exposed)) != len(exposed):
            return None
        allowed = socket.MSG_CMSG_CLOEXEC | socket.MSG_EOR
        custody.settled()
        if not ancillary or header.flags & ~allowed or header.name or header.name_length or not 0 < count < len(payload):
            return None
        if len(exposed) != int(grant):
            return None
        received_fd = exposed[0] if grant else None
        if received_fd is not None and not _valid_received_fd(received_fd, protected):
            return None
        record = _ReceivedRecord(payload.raw[:count], received_fd, custody)
        if grant:
            custody.record = record
        exposed.clear()
        return record


def _boottime() -> int:
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def _remaining_poll_ms(observed_at: int, deadline: int) -> int | None:
    if not 0 < observed_at < deadline <= _U64_MAX:
        return None
    return min(_INT_MAX, (deadline - observed_at + _NS_PER_MS - 1) // _NS_PER_MS)


@dataclass(frozen=True, slots=True, repr=False)
class _FilesystemPin:
    device: int
    inode: int
    mount_id: int
    mode: int
    uid: int
    gid: int

    def matches(self, info: os.stat_result, mount_id: int | None) -> bool:
        return (
            (info.st_dev, info.st_ino, mount_id, info.st_mode, info.st_uid, info.st_gid)
            == (self.device, self.inode, self.mount_id, self.mode, self.uid, self.gid)
        )


@dataclass(frozen=True, slots=True, repr=False)
class _IssuerPathPolicy:
    directories: tuple[_FilesystemPin, _FilesystemPin, _FilesystemPin]
    endpoint: _FilesystemPin
    excluded_identities: frozenset[tuple[int, int]]


def _protected_path(pin: _FilesystemPin, kind: int, excluded: frozenset[tuple[int, int]]) -> bool:
    return (
        pin.uid == 0 and stat.S_IFMT(pin.mode) == kind and pin.mode & 0o022 == 0
        and (pin.device, pin.inode) not in excluded
    )


def _open_owned_path(
    name: str, flags: int, parent: int | None, owned: list[int], custody: _ReceiveCustody,
) -> bool:
    if not custody.arm():
        return False
    try:
        owned.append(os.open(name, flags, dir_fd=parent))
    except OSError:
        custody.settled()
        return False
    custody.settled()
    return True


def _hold_issuer_path(
    native: _ControlNative, policy: _IssuerPathPolicy, owned: list[int], custody: _ReceiveCustody,
) -> bool:
    parent = None
    for name, pin in zip(_ISSUER_DIRECTORIES, policy.directories, strict=True):
        if not _protected_path(pin, stat.S_IFDIR, policy.excluded_identities):
            return False
        if not _open_owned_path(name, _DIRECTORY_FLAGS, parent, owned, custody):
            return False
        parent = owned[-1]
        if not pin.matches(os.fstat(parent), native.mount_id(parent)):
            return False
    return (
        _protected_path(policy.endpoint, stat.S_IFSOCK, policy.excluded_identities)
        and _open_owned_path(_ISSUER_NAME, _ISSUER_PATH_FLAGS, parent, owned, custody)
        and _issuer_path_current(native, policy, owned)
    )


def _issuer_path_current(native: _ControlNative, policy: _IssuerPathPolicy, owned: list[int]) -> bool:
    parent = _AT_FDCWD
    pins = (*policy.directories, policy.endpoint)
    for name, fd, pin in zip((*_ISSUER_DIRECTORIES, _ISSUER_NAME), owned, pins, strict=True):
        anchored = os.fstat(fd)
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if not pin.matches(anchored, native.mount_id(fd)) or not pin.matches(named, native.mount_id(parent, name)):
            return False
        if name == _ISSUER_NAME and (anchored.st_nlink != 1 or named.st_nlink != 1):
            return False
        parent = fd
    return True


def _open_issuer_socket(custody: _ReceiveCustody) -> socket.socket | None:
    if not custody.arm():
        return None
    try:
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC)
    except OSError:
        custody.settled()
        return None
    custody.pending_connection = connection
    custody.settled()
    return connection


def _close_path_handles(owned: list[int], custody: _ReceiveCustody) -> None:
    while owned:
        _close_raw(owned.pop(), custody)


def _connect_protected_issuer(
    native: _ControlNative, policy: _IssuerPathPolicy, custody: _ReceiveCustody, deadline: int,
) -> socket.socket | None:
    owned: list[int] = []
    connection = None
    connection_fd = None
    accepted = False
    try:
        if _hold_issuer_path(native, policy, owned, custody):
            connection = _open_issuer_socket(custody)
            if connection is not None:
                connection_fd = connection.fileno()
                connection.setblocking(False)
                accepted = native.connect_issuer(connection, deadline) and _issuer_path_current(native, policy, owned)
        _close_path_handles(owned, custody)
    except OSError:
        accepted = False
        _close_path_handles(owned, custody)
    except BaseException as interruption:
        custody.quarantine()
        with suppress(BaseException):
            _close_path_handles(owned, custody)
        with suppress(BaseException):
            if connection is not None:
                _close_adopted(connection, connection_fd, custody)
        interruption.__suppress_context__ = True
        raise
    if accepted and not custody.quarantined:
        return connection
    if connection is not None:
        _close_adopted(connection, connection_fd, custody)
    return None


@dataclass(frozen=True, slots=True, repr=False)
class _DescriptorPin:
    number: int
    device: int
    inode: int
    mode: int

    @classmethod
    def capture(cls, fd: int) -> "_DescriptorPin":
        if not _native_fd(fd) or fd < 3 or os.get_inheritable(fd):
            raise OrdinaryInstalledClientRefused() from None
        info = os.fstat(fd)
        return cls(fd, info.st_dev, info.st_ino, info.st_mode)

    def live(self) -> bool:
        try:
            return self == self.capture(self.number)
        except (OSError, OrdinaryInstalledClientRefused):
            return False


@dataclass(frozen=True, slots=True, repr=False)
class _IssuerExpectation:
    path: _IssuerPathPolicy
    proc: _FilesystemPin
    executable: _FilesystemPin
    pid_namespace: tuple[int, int]
    user_namespace: tuple[int, int]
    uid: int
    gid: int
    policy_sha256: str
    issuer_identity_sha256: str
    peer_security: bytes | None


class _PidfdState(Enum):
    PENDING = 0
    FAILED = 1
    INSTALLED = 2


@dataclass(frozen=True, slots=True, repr=False)
class _NativePeerPidfdReceipt:
    state: _PidfdState
    fd: int
    returned_size: int


class _NativePeerPidfd(Protocol):
    def __call__(self, connected_fd: int, /) -> _NativePeerPidfdReceipt: ...


def _peer_credentials(connection: socket.socket, expectation: _IssuerExpectation) -> tuple[int, int, int] | None:
    raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _PEER_CREDENTIALS.size)
    if len(raw) != _PEER_CREDENTIALS.size:
        return None
    pid, uid, gid = _PEER_CREDENTIALS.unpack(raw)
    if not 0 < pid <= _INT_MAX or (uid, gid) != (expectation.uid, expectation.gid):
        return None
    if expectation.peer_security is not None:
        label = connection.getsockopt(socket.SOL_SOCKET, _SO_PEERSEC, 4096)
        if label != expectation.peer_security:
            return None
    return pid, uid, gid


def _acquire_peer_pidfd(
    connect_fd: int, native_pidfd: _NativePeerPidfd, protected: frozenset[int], custody: _ReceiveCustody,
) -> _DescriptorPin | None:
    if not custody.arm():
        return None
    try:
        receipt = native_pidfd(connect_fd)
    except Exception:
        custody.quarantine()
        return None
    except BaseException as interruption:
        custody.quarantine()
        interruption.__suppress_context__ = True
        raise
    if type(receipt) is not _NativePeerPidfdReceipt or type(receipt.returned_size) is not int:
        custody.quarantine()
        return None
    if receipt.state is _PidfdState.FAILED and type(receipt.fd) is int and receipt.fd == -1 and receipt.returned_size == 0:
        custody.settled()
        return None
    if receipt.state is not _PidfdState.INSTALLED or not _native_fd(receipt.fd) or receipt.fd in protected:
        custody.quarantine()
        return None
    return _pin_installed_peer_fd(receipt, custody)


def _pin_installed_peer_fd(receipt: _NativePeerPidfdReceipt, custody: _ReceiveCustody) -> _DescriptorPin | None:
    pin = None
    try:
        if receipt.returned_size == _NATIVE_FD.size:
            pin = _DescriptorPin.capture(receipt.fd)
    except (OSError, OrdinaryInstalledClientRefused):
        pass
    except BaseException as interruption:
        with suppress(BaseException):
            _close_raw(receipt.fd, custody)
        custody.quarantine()
        interruption.__suppress_context__ = True
        raise
    if pin is None:
        _close_raw(receipt.fd, custody)
    custody.settled()
    return pin


def _pid_lines(raw: bytes, pid: int) -> bool:
    expected = str(pid).encode("ascii")
    for key in (b"Pid:", b"NSpid:"):
        fields = [line[len(key):].split() for line in raw.splitlines() if line.startswith(key)]
        if fields != [[expected]]:
            return False
    return True


def _namespace_matches(process: int, name: str, identity: tuple[int, int]) -> bool:
    info = os.stat(name, dir_fd=process)
    return (info.st_dev, info.st_ino) == identity


def _proc_bytes(parent: int, name: str, owned: list[int], custody: _ReceiveCustody) -> bytes:
    if not _open_owned_path(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, parent, owned, custody):
        return b""
    fd = owned[-1]
    raw = os.read(fd, _PROC_READ_MAX + 1)
    return raw if 0 < len(raw) <= _PROC_READ_MAX and not os.read(fd, 1) else b""


def _issuer_process_matches(
    native: _ControlNative, expectation: _IssuerExpectation, pid: int, pidfd: _DescriptorPin,
    owned: list[int], custody: _ReceiveCustody,
) -> bool:
    excluded = expectation.path.excluded_identities
    if not stat.S_ISDIR(expectation.proc.mode) or expectation.proc.mode & 0o022:
        return False
    if not _protected_path(expectation.executable, stat.S_IFREG, excluded):
        return False
    if not _open_owned_path("/proc", _DIRECTORY_FLAGS, None, owned, custody):
        return False
    proc = owned[-1]
    if not expectation.proc.matches(os.fstat(proc), native.mount_id(proc)) or not native.is_procfs(proc):
        return False
    self_pid = os.getpid()
    if not _open_owned_path(str(self_pid), _DIRECTORY_FLAGS, proc, owned, custody):
        return False
    current = owned[-1]
    if not _proc_identity_matches(current, self_pid, expectation, owned, custody):
        return False
    if not _open_owned_path("fdinfo", _DIRECTORY_FLAGS, current, owned, custody):
        return False
    if not _pid_lines(_proc_bytes(owned[-1], str(pidfd.number), owned, custody), pid):
        return False
    if not _open_owned_path(str(pid), _DIRECTORY_FLAGS, proc, owned, custody):
        return False
    peer = owned[-1]
    if not _proc_identity_matches(peer, pid, expectation, owned, custody):
        return False
    # This one kernel-owned procfs link intentionally resolves to the running executable.
    if not _open_owned_path("exe", os.O_PATH | os.O_CLOEXEC, peer, owned, custody):
        return False
    executable = owned[-1]
    return expectation.executable.matches(os.fstat(executable), native.mount_id(executable))


def _proc_identity_matches(
    process: int, pid: int, expectation: _IssuerExpectation, owned: list[int], custody: _ReceiveCustody,
) -> bool:
    return (
        _pid_lines(_proc_bytes(process, "status", owned, custody), pid)
        and _namespace_matches(process, "ns/pid", expectation.pid_namespace)
        and _namespace_matches(process, "ns/user", expectation.user_namespace)
    )


@dataclass(frozen=True, slots=True, repr=False)
class _VerifiedIssuerPeer:
    socket_pin: _DescriptorPin
    process_pin: _DescriptorPin
    credentials: tuple[int, int, int]
    issuer_identity_sha256: str
    policy_sha256: str


def _verify_bound_peer(
    native: _ControlNative, connection: socket.socket, socket_pin: _DescriptorPin, pidfd: _DescriptorPin,
    credentials: tuple[int, int, int], expectation: _IssuerExpectation, custody: _ReceiveCustody,
) -> bool:
    owned: list[int] = []
    verified = False
    try:
        watched = ((pidfd.number, select.POLLIN),)
        verified = (
            pidfd.live() and native.poll_once(watched, 0) == (0,)
            and _issuer_process_matches(native, expectation, credentials[0], pidfd, owned, custody)
            and _pinned_socket(connection, socket_pin) and _peer_credentials(connection, expectation) == credentials
            and pidfd.live() and native.poll_once(watched, 0) == (0,)
        )
    except OSError:
        verified = False
    except BaseException as interruption:
        with suppress(BaseException):
            _close_path_handles(owned, custody)
        interruption.__suppress_context__ = True
        raise
    _close_path_handles(owned, custody)
    return verified and not custody.quarantined


def _authenticate_issuer_peer(
    native: _ControlNative, connection: socket.socket, native_pidfd: _NativePeerPidfd,
    expectation: _IssuerExpectation, protected: frozenset[int], custody: _ReceiveCustody,
) -> _VerifiedIssuerPeer | None:
    try:
        socket_pin = _DescriptorPin.capture(connection.fileno())
        if not _pinned_socket(connection, socket_pin):
            return None
        credentials = _peer_credentials(connection, expectation)
    except (OSError, OrdinaryInstalledClientRefused):
        return None
    if credentials is None or not _digest(expectation.issuer_identity_sha256) or not _digest(expectation.policy_sha256):
        return None
    pidfd = _acquire_peer_pidfd(socket_pin.number, native_pidfd, protected | {0, 1, 2, socket_pin.number}, custody)
    if pidfd is None:
        return None
    try:
        if _verify_bound_peer(native, connection, socket_pin, pidfd, credentials, expectation, custody):
            return _VerifiedIssuerPeer(socket_pin, pidfd, credentials, expectation.issuer_identity_sha256, expectation.policy_sha256)
    except BaseException as interruption:
        with suppress(BaseException):
            _close_raw(pidfd.number, custody)
        interruption.__suppress_context__ = True
        raise
    _close_raw(pidfd.number, custody)
    return None


def _bootstrap_request(argv: tuple[str, ...]) -> bytes | None:
    nonce = os.getrandom(32, 0)
    if len(nonce) != 32:
        return None
    intent = encode_ordinary_launch_intent(parse_ordinary_launch_args(argv))
    return _encode_wire(_BOOTSTRAP_REQUEST, {
        "version": 1, "request_nonce": nonce.hex(), "intent_record": intent.decode("ascii"),
    })


def _grant_matches_request(request: dict, grant: dict, issuer: _VerifiedIssuerPeer, now: int, deadline: int) -> bool:
    return (
        all(grant[name] == request[name] for name in ("request_nonce", "request_sha256", "intent_record"))
        and grant["issuer_identity_sha256"] == issuer.issuer_identity_sha256
        and now < deadline and now < grant["lease_deadline_boottime_ns"] <= grant["deadline_boottime_ns"]
        and grant["state_sequence"] < _U64_MAX - 1
    )


def _current_bound_peer(
    native: _ControlNative, connection: socket.socket, peer: _VerifiedIssuerPeer,
    expectation: _IssuerExpectation, custody: _ReceiveCustody,
) -> bool:
    if custody.failed or (peer.policy_sha256, peer.issuer_identity_sha256) != (
        expectation.policy_sha256, expectation.issuer_identity_sha256,
    ):
        return False
    # Process inspection owns its temporary descriptors independently of any received grant.
    inspection = _ReceiveCustody()
    try:
        return _verify_bound_peer(
            native, connection, peer.socket_pin, peer.process_pin, peer.credentials, expectation, inspection,
        )
    finally:
        if inspection.quarantined:
            custody.quarantine()


def _request_issuer_grant(
    native: _ControlNative, connection: socket.socket, peer: _VerifiedIssuerPeer, expectation: _IssuerExpectation,
    request_wire: bytes, custody: _ReceiveCustody, deadline: int,
) -> tuple[dict, _ReceivedRecord] | None:
    request = _decode_wire(_BOOTSTRAP_REQUEST, request_wire)
    if request is None or not _current_bound_peer(native, connection, peer, expectation, custody):
        return None
    fd, pidfd = peer.socket_pin.number, peer.process_pin.number
    if _remaining_poll_ms(_boottime(), deadline) is None or not native.send_record(fd, request_wire):
        return None
    watched = ((fd, select.POLLIN), (pidfd, select.POLLIN))
    remaining = _remaining_poll_ms(_boottime(), deadline)
    if remaining is None or native.poll_once(watched, remaining) != (select.POLLIN, 0):
        return None
    record = native.receive_record(fd, custody, frozenset({pidfd}), grant=True)
    if record is None:
        return None
    return _validate_bootstrap_grant(native, connection, peer, expectation, request, record, custody, watched, deadline)


def _validate_bootstrap_grant(
    native: _ControlNative, connection: socket.socket, peer: _VerifiedIssuerPeer, expectation: _IssuerExpectation,
    request: dict, record: _ReceivedRecord, custody: _ReceiveCustody,
    watched: tuple[tuple[int, int], ...], deadline: int,
) -> tuple[dict, _ReceivedRecord] | None:
    try:
        grant = _decode_wire(_BOOTSTRAP_GRANT, record.payload)
        if (
            grant is not None and _current_bound_peer(native, connection, peer, expectation, custody)
            and native.poll_once(watched, 0) == (0, 0)
            and _grant_matches_request(request, grant, peer, _boottime(), deadline)
        ):
            return grant, record
    except BaseException as interruption:
        with suppress(BaseException):
            record.close_unclaimed()
        interruption.__suppress_context__ = True
        raise
    record.close_unclaimed()
    return None


def _data_scope(
    grant: dict, data: socket.socket, data_pin: _DescriptorPin, stop: Event,
) -> _InstalledEntryScope | None:
    if (data_pin.device, data_pin.inode) != (grant["data_socket_device"], grant["data_socket_inode"]):
        return None
    intent_bytes = grant["intent_record"].encode("ascii")
    approval = _EntryApproval(
        decode_ordinary_launch_intent(intent_bytes), grant["attempt_id"], grant["approval_sha256"],
        grant["deadline_boottime_ns"], data_pin.device, data_pin.inode,
    )
    scope = _InstalledEntryScope(
        data, approval, approval.attempt_id, stop, grant["workspace_id"], grant["seat_id"],
        grant["foreground_generation"], grant["boot_id"], grant["resume_epoch"], grant["invocation_sha256"],
    )
    return scope if scope.invocation_sha256 == _invocation_digest(scope, intent_bytes) else None


@dataclass(frozen=True, slots=True, repr=False)
class _ControlResources:
    control: socket.socket
    data: socket.socket
    control_identity: _VerifiedIssuerPeer
    data_identity: _VerifiedIssuerPeer
    expectation: _IssuerExpectation
    wake: _DescriptorPin

    def __post_init__(self):
        if (
            len(self.numbers()) != 5 or self.control_identity.credentials != self.data_identity.credentials
            or self.control_identity.issuer_identity_sha256 != self.data_identity.issuer_identity_sha256
            or self.control_identity.policy_sha256 != self.data_identity.policy_sha256
        ):
            raise OrdinaryInstalledClientRefused() from None

    @property
    def control_pin(self) -> _DescriptorPin:
        return self.control_identity.socket_pin

    @property
    def data_pin(self) -> _DescriptorPin:
        return self.data_identity.socket_pin

    @property
    def control_peer(self) -> _DescriptorPin:
        return self.control_identity.process_pin

    @property
    def data_peer(self) -> _DescriptorPin:
        return self.data_identity.process_pin

    def numbers(self) -> frozenset[int]:
        return frozenset(pin.number for pin in (self.control_pin, self.data_pin, self.control_peer, self.data_peer, self.wake))


def _pinned_socket(connection: socket.socket, pin: _DescriptorPin) -> bool:
    try:
        return connection.fileno() == pin.number and pin.live() and _socket_endpoint(connection)
    except OSError:
        return False


class _DataDisposition(Enum):
    LIVE = auto()
    SOCKET_CLOSED = auto()
    VOID = auto()
    UNKNOWN = auto()


class _RemoteEntryCurrentness:
    """Only the monitor reads control; only the creator sends challenges or retires custody."""

    __slots__ = (
        "_native", "_resources", "_custody", "_state", "_condition", "_pid", "_creator",
        "_monitor", "_started", "_active", "_closing", "_close_deadline", "_closed",
        "_start_uncertain", "_interruption", "_inspection", "_guarded_data", "_data_disposition",
        "_retiring_data", "_normal_retirement", "_data_exported",
    )

    def __init__(self, native: _ControlNative, resources: _ControlResources,
                 custody: _ReceiveCustody, state: _CurrentnessState, *, guarded_data: bool = False):
        self._native, self._resources, self._custody, self._state = native, resources, custody, state
        self._condition = Condition()
        # Competing procfs opens must not reuse a descriptor before close readback.
        self._inspection = Lock()
        self._guarded_data = guarded_data
        self._data_disposition = _DataDisposition.LIVE
        self._retiring_data = self._normal_retirement = self._data_exported = False
        self._pid, self._creator = os.getpid(), current_thread()
        self._started = self._active = self._closing = self._closed = False
        self._start_uncertain = False
        self._interruption: BaseException | None = None
        self._close_deadline = 0
        self._monitor = Thread(target=self._monitor_main, name="ordinary-issuer-control", daemon=False)

    def __repr__(self) -> str:
        return "_RemoteEntryCurrentness(<redacted>)"

    @property
    def stop(self) -> Event:
        self._require_creator()
        return self._state.stop

    def _is_creator(self) -> bool:
        return os.getpid() == self._pid and current_thread() is self._creator

    def _require_creator(self) -> None:
        if not self._is_creator():
            raise OrdinaryInstalledClientRefused() from None

    def _endpoint(self) -> tuple[int, int] | None:
        self._require_creator()
        resources = self._resources
        if self._data_disposition is not _DataDisposition.LIVE or not resources.wake.live():
            return None
        with self._inspection:
            if not self._control_current() or not _current_bound_peer(
                self._native, resources.data, resources.data_identity, resources.expectation, self._custody,
            ):
                return None
        return resources.data_pin.device, resources.data_pin.inode

    def _owns_data(self, connection: socket.socket) -> bool:
        return self._is_creator() and self._guarded_data and connection is self._resources.data

    def check_connection(self, connection: socket.socket, approval: _EntryApproval, /) -> bool:
        # Local custody can return from the sender even after the issuer has stopped.
        return (
            self._owns_data(connection) and approval is self._state._approval and not self._closing
            and not self._retiring_data and self._data_disposition is _DataDisposition.LIVE
            and _pinned_socket(connection, self._resources.data_pin)
        )

    def socket_closed(self, connection: socket.socket, /) -> bool:
        return (
            self._owns_data(connection)
            and self._data_disposition in (_DataDisposition.SOCKET_CLOSED, _DataDisposition.VOID)
            and connection.fileno() == -1
        )

    def normally_retired(self, connection: socket.socket, /) -> bool:
        if not self.socket_closed(connection) or self._data_disposition is not _DataDisposition.VOID:
            return False
        with self._condition:
            return (
                self._normal_retirement and not self._state.stop.is_set()
                and self._state._observed_at <= _boottime() < self._state._lease_deadline()
            )

    def change_sender(self, connection: socket.socket, approval: _EntryApproval, /, *, exported: bool) -> bool:
        if self._data_exported is exported or not self.check_connection(connection, approval):
            return False
        self._require_creator()
        self._data_exported = exported
        return True

    def close_sender(self, connection: socket.socket, /) -> bool:
        return self._owns_data(connection) and self._data_exported and self._close_data(None)

    def close_parent(self, connection: socket.socket, approval: _EntryApproval,
                     receipt: _EntryTransferReceipt | None, exited_normally: bool, /) -> bool:
        if not self._owns_data(connection) or approval is not self._state._approval or self._data_exported:
            return False
        return self._close_data(receipt if exited_normally else None)

    def _lose_data_custody(self) -> bool:
        self._data_disposition = _DataDisposition.UNKNOWN
        self._custody.quarantine()
        with self._condition:
            self._refuse()
        return False

    def _close_data(self, normal_receipt: _EntryTransferReceipt | None) -> bool:
        if self._retiring_data or self._closing or self._data_disposition is not _DataDisposition.LIVE:
            return False
        self._retiring_data = True
        try:
            deadline = _boottime() + _CALLBACK_NS
            if not self._inspection.acquire(timeout=_CALLBACK_NS / 1_000_000_000):
                return self._lose_data_custody()
            try:
                if not self._is_creator():
                    return False
                if _remaining_poll_ms(_boottime(), deadline) is None:
                    return self._lose_data_custody()
                return self._finish_data_close(normal_receipt)
            finally:
                self._inspection.release()
        except BaseException as interruption:
            with suppress(BaseException):
                if self._is_creator():
                    self._lose_data_custody()
            interruption.__suppress_context__ = True
            raise
        finally:
            if self._is_creator():
                self._retiring_data = False

    def _normal_close_current(self, receipt: _EntryTransferReceipt) -> bool:
        with self._condition:
            return (
                self._state.phase is _ControlPhase.CONFIRMED and self._state._confirmed_reported
                and receipt is self._state._receipt and self._state._live(_boottime())
            )

    def _close_data_socket(self) -> bool:
        resources = self._resources
        if not _pinned_socket(resources.data, resources.data_pin):
            return self._lose_data_custody()
        self._require_creator()
        _close_adopted(resources.data, resources.data_pin.number, self._custody, verify_owner=self._require_creator)
        self._require_creator()
        if self._custody.quarantined:
            return self._lose_data_custody()
        self._data_disposition = _DataDisposition.SOCKET_CLOSED
        return True

    def _close_data_peer(self) -> bool:
        self._retire_pin(self._resources.data_peer)
        self._require_creator()
        if self._custody.quarantined:
            return self._lose_data_custody()
        self._data_disposition = _DataDisposition.VOID
        return True

    def _finish_data_close(self, normal_receipt: _EntryTransferReceipt | None) -> bool:
        if self._custody.quarantined:
            return self._lose_data_custody()
        if not self._close_data_socket():
            return False
        if normal_receipt is None or not self._normal_close_current(normal_receipt):
            return True
        if not self._close_data_peer():
            return False
        self._normal_retirement = self._normal_close_current(normal_receipt)
        return True

    def _protected_numbers(self) -> frozenset[int]:
        resources = self._resources
        live = {resources.control_pin.number, resources.control_peer.number, resources.wake.number}
        if self._data_disposition is _DataDisposition.LIVE:
            live.add(resources.data_pin.number)
        if self._data_disposition in (_DataDisposition.LIVE, _DataDisposition.SOCKET_CLOSED):
            live.add(resources.data_peer.number)
        return frozenset(live)

    def _control_current(self) -> bool:
        resources = self._resources
        return _current_bound_peer(
            self._native, resources.control, resources.control_identity, resources.expectation, self._custody,
        )

    def start(self) -> bool:
        self._require_creator()
        if self._monitor.ident is not None or self._start_uncertain or self._closing or self._endpoint() is None:
            return False
        self._start_uncertain = True
        try:
            self._monitor.start()
        except Exception:
            self._custody.quarantine()
            return False
        except BaseException as interruption:
            self._custody.quarantine()
            interruption.__suppress_context__ = True
            raise
        self._require_creator()
        self._start_uncertain = False
        with self._condition:
            return self._await(lambda: self._started, self._state._lease_deadline())

    def _await(self, finished, deadline: int) -> bool:
        while not self._state.stop.is_set():
            remaining = _remaining_poll_ms(_boottime(), deadline)
            if remaining is None:
                return False
            if finished():
                return True
            self._condition.wait(remaining / 1000)
        return False

    def _refuse(self) -> None:
        self._state.refuse()
        self._condition.notify_all()

    def _watch(self) -> tuple[tuple[int, int], ...]:
        resources = self._resources
        return tuple((pin.number, select.POLLIN) for pin in (resources.control_pin, resources.control_peer, resources.wake))

    def _monitor_pins_live(self) -> bool:
        if not self._is_monitor() or not self._resources.wake.live():
            return False
        with self._inspection:
            return self._control_current()

    def _is_monitor(self) -> bool:
        return os.getpid() == self._pid and current_thread() is self._monitor

    def _monitor_deadline(self) -> int:
        if self._closing:
            return self._close_deadline
        deadline = self._state._lease_deadline()
        if self._state.phase in (_ControlPhase.PRE_CHALLENGING, _ControlPhase.POST_CHALLENGING):
            return min(deadline, self._state._cutoff)
        return deadline

    def _monitor_step(self) -> bool:
        with self._condition:
            if self._state.stop.is_set() and not self._closing:
                return False
            deadline = self._monitor_deadline()
        if not self._monitor_pins_live():
            return False
        timeout_ms = _remaining_poll_ms(_boottime(), deadline)
        if timeout_ms is None:
            return False
        ready = self._native.poll_once(self._watch(), timeout_ms)
        if ready is None or not self._monitor_pins_live():
            return False
        return self._handle_ready(ready)

    def _handle_ready(self, ready: tuple[int, ...]) -> bool:
        control, peer, wake = ready
        if wake:
            if wake != select.POLLIN or not self._native.drain_wake(self._resources.wake.number):
                self._custody.quarantine()
            return False
        if peer or control != select.POLLIN:
            return False
        with self._condition:
            if self._closing:
                return True
        return self._monitor_record()

    def _monitor_record(self) -> bool:
        if not self._is_monitor():
            return False
        with self._inspection:
            if not self._is_monitor() or self._data_disposition is _DataDisposition.UNKNOWN:
                return False
            packet = self._native.receive_record(
                self._resources.control_pin.number, self._custody, self._protected_numbers(), grant=False,
            )
        if packet is None or not self._monitor_pins_live():
            return False
        with self._condition:
            self._state.accept_packet(packet.payload, _boottime())
            staged = self._state.phase is _ControlPhase.PRE_CHALLENGING and self._state._current is not None
            self._condition.notify_all()
        if not staged:
            return True
        quiet = self._native.poll_once(self._watch(), 0)
        if quiet is None:
            return False
        if any(quiet):
            return self._handle_ready(quiet)
        with self._condition:
            if self._closing:
                return True
            published = self._state.publish_armed(_boottime())
            self._condition.notify_all()
        return published

    def _monitor_main(self) -> None:
        # The creator consumes the exact interruption recorded by the monitor body.
        with suppress(BaseException):
            self._monitor_body()

    def _monitor_body(self) -> None:
        if not self._is_monitor():
            return
        try:
            if not self._monitor_pins_live():
                return
            with self._condition:
                self._started = True
                self._condition.notify_all()
            while True:
                if not self._monitor_step():
                    break
        except Exception:
            if self._is_monitor():
                self._custody.quarantine()
        except BaseException as interruption:
            if self._is_monitor():
                self._custody.quarantine()
                with self._condition:
                    self._interruption = interruption
            raise
        finally:
            if self._is_monitor():
                with self._condition:
                    if not self._closing:
                        self._refuse()
                    self._condition.notify_all()

    def _begin_challenge(self, approval: _EntryApproval, receipt: _EntryTransferReceipt | None) -> bytes | None:
        nonce = os.getrandom(32, 0)
        if len(nonce) != 32 or self._endpoint() is None:
            return None
        self._require_creator()
        with self._condition:
            if receipt is None:
                return self._state.begin_pre(approval, nonce.hex(), _boottime())
            return self._state.begin_post(approval, receipt, nonce.hex(), _boottime())

    def _exchange(self, approval: _EntryApproval, receipt: _EntryTransferReceipt | None) -> bool:
        raw = self._begin_challenge(approval, receipt)
        if raw is None or not self._native.send_record(self._resources.control_pin.number, raw):
            return False
        self._require_creator()
        phase = _ControlPhase.FENCE_ARMED if receipt is None else _ControlPhase.CONFIRMED
        with self._condition:
            if not self._await(lambda: self._state.phase is phase, self._state._cutoff):
                return False
        endpoint = self._endpoint()
        if endpoint is None:
            return False
        if receipt is None and self._native.poll_once(self._watch(), 0) != (0, 0, 0):
            return False
        self._require_creator()
        with self._condition:
            if receipt is None:
                return self._state.finish_pre(endpoint, _boottime())
            return self._state.finish_post(receipt, endpoint, _boottime())

    def _run(self, approval: _EntryApproval, receipt: _EntryTransferReceipt | None) -> None:
        self._require_creator()
        with self._condition:
            self._raise_monitor_interruption()
            if self._active or not self._started or self._closing or self._state.stop.is_set():
                self._refuse()
                raise OrdinaryInstalledClientRefused() from None
            self._active = True
        accepted = False
        try:
            accepted = self._exchange(approval, receipt)
        except Exception:
            accepted = False
        except BaseException as interruption:
            interruption.__suppress_context__ = True
            raise
        finally:
            if self._is_creator():
                with self._condition:
                    self._active = False
                    if not accepted:
                        self._refuse()
        self._require_creator()
        if not accepted:
            with self._condition:
                self._raise_monitor_interruption()
            raise OrdinaryInstalledClientRefused() from None

    def _raise_monitor_interruption(self) -> None:
        interruption, self._interruption = self._interruption, None
        if interruption is not None:
            raise interruption from None

    def require_current(self, approval: _EntryApproval, /) -> None:
        self._run(approval, None)

    def confirm_transfer(self, approval: _EntryApproval, receipt: _EntryTransferReceipt, /) -> None:
        self._require_creator()
        if type(receipt) is not _EntryTransferReceipt:
            with self._condition:
                self._refuse()
            raise OrdinaryInstalledClientRefused() from None
        self._run(approval, receipt)

    def _retire_control(self) -> None:
        resources = self._resources
        if _pinned_socket(resources.control, resources.control_pin):
            self._require_creator()
            _close_adopted(resources.control, resources.control_pin.number, self._custody,
                           verify_owner=self._require_creator)
        else:
            self._custody.quarantine()
        for pin in (resources.control_peer, resources.wake):
            self._retire_pin(pin)
        if self._guarded_data:
            return
        if resources.data.fileno() != -1 or not _closed_fd(resources.data_pin.number):
            self._custody.quarantine()
            return
        self._retire_pin(resources.data_peer)

    def _retire_pin(self, pin: _DescriptorPin) -> None:
        if pin.live():
            _close_raw(pin.number, self._custody, verify_owner=self._require_creator)
        else:
            self._custody.quarantine()

    def _quiesce_reader(self) -> bool:
        if self._start_uncertain:
            return False
        if self._monitor.ident is not None:
            self._wake_and_join()
        self._require_creator()
        if self._monitor.is_alive():
            self._custody.quarantine()
            return False
        return True

    def _finish_guarded_data(self, bootstrap_failed: bool) -> None:
        if self._custody.quarantined or self._data_disposition is _DataDisposition.UNKNOWN:
            self._lose_data_custody()
            return
        if self._data_disposition is _DataDisposition.LIVE:
            if not bootstrap_failed or self._data_exported:
                self._lose_data_custody()
                return
            if not self._close_data_socket():
                return
        if self._data_disposition is _DataDisposition.SOCKET_CLOSED:
            self._close_data_peer()

    def close(self, *, bootstrap_failed: bool = False) -> bool:
        self._require_creator()
        with self._condition:
            if self._active or self._retiring_data:
                self._refuse()
                return False
            if self._closing:
                return self._closed and not self._custody.quarantined
            self._closing = True
            self._close_deadline = _boottime() + _CALLBACK_NS
            self._state.stop.set()
            self._condition.notify_all()
        try:
            if not self._quiesce_reader():
                return False
            if self._guarded_data:
                self._finish_guarded_data(bootstrap_failed)
            self._retire_control()
            self._require_creator()
            self._closed = True
        except BaseException as interruption:
            if self._is_creator():
                self._custody.quarantine()
            interruption.__suppress_context__ = True
            raise
        with self._condition:
            self._raise_monitor_interruption()
        if not self._custody.quarantined:
            _release_process_owner(self)
        return not self._custody.quarantined

    def _wake_and_join(self) -> None:
        wake = self._resources.wake
        try:
            if not wake.live() or not self._native.wake_once(wake.number):
                self._custody.quarantine()
        except BaseException:
            with suppress(BaseException):
                self._join_monitor()
            raise
        self._join_monitor()

    def _join_monitor(self) -> None:
        remaining = _remaining_poll_ms(_boottime(), self._close_deadline) or 0
        self._monitor.join(remaining / 1000)


@dataclass(frozen=True, slots=True, repr=False)
class _BootstrapHandoff:
    connection: socket.socket
    approval: _EntryApproval
    expected_attempt_id: str
    stop: Event
    workspace_id: str
    seat_id: str
    foreground_generation: str
    boot_id: str
    resume_epoch: str
    invocation_sha256: str
    currentness: _RemoteEntryCurrentness

    def __repr__(self) -> str:
        return "_BootstrapHandoff(<redacted>)"

    def entry_scope(self) -> _InstalledEntryScope:
        if self.stop is not self.currentness.stop:
            raise OrdinaryInstalledClientRefused() from None
        return _InstalledEntryScope(
            self.connection, self.approval, self.expected_attempt_id, self.stop, self.workspace_id,
            self.seat_id, self.foreground_generation, self.boot_id, self.resume_epoch, self.invocation_sha256,
            data_retirement=self.currentness,
        )


@dataclass(slots=True, repr=False)
class _BootstrapOwned:
    control: socket.socket | None = None
    data: socket.socket | None = None
    control_peer: _VerifiedIssuerPeer | None = None
    data_peer: _VerifiedIssuerPeer | None = None
    wake: _DescriptorPin | None = None
    bridge: _RemoteEntryCurrentness | None = None
    control_fd: int | None = None
    data_fd: int | None = None
    custody: _ReceiveCustody | None = None

    def retire(self, custody: _ReceiveCustody) -> None:
        if self.bridge is not None:
            if not self.bridge.close(bootstrap_failed=True):
                custody.quarantine()
            return
        if custody.record is not None:
            custody.record.close_unclaimed()
        if self.data is not None:
            _retire_bootstrap_socket(self.data, self.data_fd, self.data_peer, custody)
        if self.control is not None:
            _retire_bootstrap_socket(self.control, self.control_fd, self.control_peer, custody)
        for peer in (self.control_peer, self.data_peer):
            if peer is not None:
                _retire_bootstrap_pin(peer.process_pin, custody)
        if self.wake is not None:
            _retire_bootstrap_pin(self.wake, custody)
        if not custody.quarantined:
            _release_process_owner(self)


def _retire_bootstrap_socket(
    connection: socket.socket, fd: int | None, peer: _VerifiedIssuerPeer | None, custody: _ReceiveCustody,
) -> None:
    if peer is not None and not _pinned_socket(connection, peer.socket_pin):
        custody.quarantine()
        return
    _close_adopted(connection, fd, custody)


def _retire_bootstrap_pin(pin: _DescriptorPin, custody: _ReceiveCustody) -> None:
    if pin.live():
        _close_raw(pin.number, custody)
    else:
        custody.quarantine()


def _bootstrap_wake(native: _ControlNative, protected: frozenset[int], custody: _ReceiveCustody) -> _DescriptorPin | None:
    if not custody.arm():
        return None
    fd = native.open_wake()
    if fd is None:
        custody.settled()
        return None
    if fd in protected or fd < 3:
        custody.quarantine()
        return None
    try:
        if not os.get_blocking(fd):
            pin = _DescriptorPin.capture(fd)
            custody.settled()
            return pin
    except (OSError, OrdinaryInstalledClientRefused):
        pass
    except BaseException as interruption:
        with suppress(BaseException):
            _close_raw(fd, custody)
        custody.quarantine()
        interruption.__suppress_context__ = True
        raise
    _close_raw(fd, custody)
    custody.settled()
    return None


_PROCESS_PID = os.getpid()
_PROCESS_LOCK = Lock()
_PROCESS_USED = False
_PROCESS_OWNED: _BootstrapOwned | None = None


def _release_process_owner(owner: _BootstrapOwned | _RemoteEntryCurrentness) -> None:
    global _PROCESS_OWNED
    if os.getpid() != _PROCESS_PID:
        return
    with _PROCESS_LOCK:
        retained = _PROCESS_OWNED
        if retained is not None and (owner is retained or owner is retained.bridge):
            _PROCESS_OWNED = None


class _InstalledAcquisition:
    """One protected constructor supplies the policy and definitive native peer acquisition."""

    __slots__ = ("_expectation", "_native_pidfd", "_custody", "_pid", "_creator", "_active")

    def __init__(self, expectation: _IssuerExpectation, native_pidfd: _NativePeerPidfd, /):
        if type(expectation) is not _IssuerExpectation or not callable(native_pidfd):
            raise OrdinaryInstalledClientRefused() from None
        self._expectation, self._native_pidfd = expectation, native_pidfd
        self._custody = _ReceiveCustody()
        self._pid, self._creator = os.getpid(), current_thread()
        self._active = False

    def __repr__(self) -> str:
        return "_InstalledAcquisition(<redacted>)"

    def _is_creator(self) -> bool:
        return os.getpid() == self._pid == _PROCESS_PID and current_thread() is self._creator

    def _claim(self) -> _BootstrapOwned:
        global _PROCESS_USED, _PROCESS_OWNED
        if not self._is_creator():
            raise OrdinaryInstalledClientRefused() from None
        if self._active:
            self._custody.quarantine()
            raise OrdinaryInstalledClientRefused() from None
        with _PROCESS_LOCK:
            if _PROCESS_USED or _PROCESS_OWNED is not None or self._custody.quarantined:
                raise OrdinaryInstalledClientRefused() from None
            _PROCESS_USED = True
            _PROCESS_OWNED = owned = _BootstrapOwned(custody=self._custody)
            self._active = True
            return owned

    def acquire(self, argv: tuple[str, ...], /) -> _BootstrapHandoff:
        owned = self._claim()
        try:
            handoff = self._assemble(argv, owned)
        except Exception:
            handoff = None
        except BaseException as interruption:
            if self._is_creator():
                self._custody.quarantine()
                with suppress(BaseException):
                    owned.retire(self._custody)
                self._active = False
            interruption.__suppress_context__ = True
            raise
        if not self._is_creator():
            raise OrdinaryInstalledClientRefused() from None
        self._active = False
        if handoff is not None and not self._custody.failed:
            return handoff
        owned.retire(self._custody)
        raise OrdinaryInstalledClientRefused() from None

    def _assemble(self, argv: tuple[str, ...], owned: _BootstrapOwned) -> _BootstrapHandoff | None:
        now = _boottime()
        if not 0 < now <= _U64_MAX - _ACQUISITION_NS:
            return None
        deadline = now + _ACQUISITION_NS
        request = _bootstrap_request(argv)
        if request is None:
            return None
        native = _ControlNative()
        owned.control = _connect_protected_issuer(native, self._expectation.path, self._custody, deadline)
        if owned.control is None:
            return None
        self._custody.pending_connection = None
        owned.control_fd = owned.control.fileno()
        owned.control_peer = self._authenticate(native, owned.control, frozenset())
        if owned.control_peer is None:
            return None
        delivered = _request_issuer_grant(
            native, owned.control, owned.control_peer, self._expectation, request, self._custody, deadline,
        )
        if delivered is None:
            return None
        grant, record = delivered
        owned.data_fd = record._raw_fd
        owned.data = record.adopt()
        if owned.data is None:
            return None
        self._custody.pending_connection = None
        return self._prepare_handoff(native, owned, grant, deadline)

    def _authenticate(self, native: _ControlNative, connection: socket.socket, protected: frozenset[int]):
        if not self._is_creator() or self._custody.quarantined:
            return None
        return _authenticate_issuer_peer(
            native, connection, self._native_pidfd, self._expectation, protected, self._custody,
        )

    def _prepare_handoff(self, native: _ControlNative, owned: _BootstrapOwned, grant: dict, deadline: int):
        control_peer = owned.control_peer
        protected = frozenset({control_peer.socket_pin.number, control_peer.process_pin.number})
        owned.data_peer = self._authenticate(native, owned.data, protected)
        if owned.data_peer is None or not self._is_creator() or self._custody.quarantined:
            return None
        data_pin, data_pidfd = owned.data_peer.socket_pin, owned.data_peer.process_pin
        watched = ((data_pin.number, select.POLLIN), (data_pidfd.number, select.POLLIN))
        if native.poll_once(watched, 0) != (0, 0):
            return None
        scope = _data_scope(grant, owned.data, data_pin, Event())
        if scope is None:
            return None
        owned.wake = _bootstrap_wake(native, protected | {data_pin.number, data_pidfd.number}, self._custody)
        if owned.wake is None:
            return None
        resources = _ControlResources(
            owned.control, owned.data, control_peer, owned.data_peer, self._expectation, owned.wake,
        )
        state = _CurrentnessState(scope.approval, grant, deadline, _boottime())
        owned.bridge = _RemoteEntryCurrentness(native, resources, self._custody, state, guarded_data=True)
        if not owned.bridge.start():
            return None
        return _BootstrapHandoff(
            scope.connection, scope.approval, scope.expected_attempt_id, owned.bridge.stop, scope.workspace_id,
            scope.seat_id, scope.foreground_generation, scope.boot_id, scope.resume_epoch, scope.invocation_sha256,
            owned.bridge,
        )
