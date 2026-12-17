"""Acquire an ordinary launch from the authenticated installed issuer."""

from _thread import LockType
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, fields as dataclass_fields
import ctypes
from enum import Enum, auto
import errno
import fcntl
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
    _MAX_WORDS,
    _reject_number,
    _unique_object,
    decode_ordinary_launch_intent,
    encode_ordinary_launch_intent,
    parse_ordinary_launch_args,
)
from .ordinary_entry_transport import (
    OrdinaryEntryTransportRefused, _Iovec, _MessageHeader, _layout_matches, _native_calls, receive_ordinary_request,
)
from .ordinary_installed_client import (
    OrdinaryInstalledClientCloseUncertain,
    OrdinaryInstalledClientRefused,
    OrdinaryInstalledClientTerminalUncertain,
    _TerminalCompletion,
    _terminal_digest,
    _InstalledEntryScope,
    _invocation_digest,
    _invocation_fields_digest,
)
from .ordinary_parent_entry import _EntryApproval, _EntryTransferReceipt
from .prepared_route import _digest, _opaque_id


_BOOTSTRAP_REQUEST_MAX = 1024
_BOOTSTRAP_GRANT_MAX = 4096
_CONTROL_RECORD_MAX = 2048
_U64_MAX = 2**64 - 1
_MAX_LEASE_NS = 2_000_000_000
_CALLBACK_NS = 500_000_000
_QUIET_RESERVE_NS = 50_000_000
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
_PIDFS_MAGIC = 0x50494446
# PIDFD_THREAD shares the O_EXCL bit in the pidfd file status flags.
_PIDFD_THREAD = os.O_EXCL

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
_DEVICE_FIELDS = {
    "data_socket_device", "client_endpoint_device", "issuer_data_peer_device", "server_socket_device",
    "child_pidfs_device",
}
_POSITIVE_INTEGER_FIELDS = {
    "deadline_boottime_ns", "data_socket_inode", "state_sequence", "lease_deadline_boottime_ns",
    "expected_state_sequence", "sent_boottime_ns", "evaluated_boottime_ns", "consumed_at_boottime_ns",
    "client_endpoint_inode", "issuer_data_peer_inode", "stopped_boottime_ns",
    "observed_boottime_ns", "active_cutoff_boottime_ns",
    # Manager RPC records. Each name is used by no earlier layout.
    "rpc_sequence", "association_ordinal", "submitted_boottime_ns", "authority_expiry_boottime_ns",
    "matched_boottime_ns", "arm_expiry_boottime_ns", "policy_version", "spent_boottime_ns",
    "spend_until_boottime_ns", "received_boottime_ns", "server_socket_inode",
    # Manager RPC creation records (B3a).
    "child_pidfs_inode", "released_boottime_ns",
}
_NONCE_FIELDS = {"request_nonce", "challenge_nonce", "association_nonce"}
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


def _valid_request(value: object) -> bool:
    if type(value) is not str or not value.isascii():
        return False
    return _decode_wire(_BOOTSTRAP_REQUEST, value.encode("ascii")) is not None


def _valid_wire_field(name: str, value: object) -> bool:
    if name == "version":
        return type(value) is int and value == 1
    if name in _DEVICE_FIELDS:
        return type(value) is int and 0 <= value <= _U64_MAX
    if name == "terminal_kind":
        return type(value) is str and value in ("completed", "refused")
    if name in _POSITIVE_INTEGER_FIELDS:
        return type(value) is int and 0 < value <= _U64_MAX
    if name in _NONCE_FIELDS or name.endswith("_sha256"):
        return _digest(value)
    if name == "intent_record":
        return _valid_intent(value)
    if name == "bootstrap_request":
        # One whole canonical request, nested like the intent record.
        return _valid_request(value)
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


@dataclass(frozen=True, slots=True, repr=False, kw_only=True)
class _IssuerBootstrapBinding:
    """Issuer-retained facts from one independently approved command action."""

    request_wire: bytes
    request_nonce: str
    approval: _EntryApproval
    expected_attempt_id: str
    workspace_id: str
    seat_id: str
    foreground_generation: str
    boot_id: str
    resume_epoch: str
    currentness_epoch: str
    issuer_identity_sha256: str
    frontend_action_sha256: str
    workspace_sha256: str
    continuity_sha256: str
    grant_sha256: str
    state_sequence: int
    lease_deadline_boottime_ns: int
    issued_boottime_ns: int
    cutoff_boottime_ns: int


def _issuer_bootstrap_live(binding: _IssuerBootstrapBinding, observed: int) -> bool:
    issued = binding.issued_boottime_ns
    cutoff = binding.cutoff_boottime_ns
    lease = binding.lease_deadline_boottime_ns
    deadline = binding.approval.deadline_boottime_ns
    return (
        all(type(value) is int and 0 < value <= _U64_MAX for value in (issued, observed, cutoff, lease, deadline))
        and issued <= observed < min(cutoff, lease) and lease <= deadline
        and type(binding.state_sequence) is int and 0 < binding.state_sequence < _U64_MAX - 1
    )


def _retained_grant_matches(binding: _IssuerBootstrapBinding, grant: dict, intent: bytes) -> bool:
    approval = binding.approval
    scope_ids = (
        binding.workspace_id, binding.seat_id, binding.foreground_generation, binding.boot_id, binding.resume_epoch,
    )
    expected = {
        "attempt_id": binding.expected_attempt_id,
        "approval_sha256": approval.approval_sha256,
        "workspace_id": binding.workspace_id,
        "seat_id": binding.seat_id,
        "foreground_generation": binding.foreground_generation,
        "boot_id": binding.boot_id,
        "resume_epoch": binding.resume_epoch,
        "deadline_boottime_ns": approval.deadline_boottime_ns,
        "data_socket_device": approval.device,
        "data_socket_inode": approval.inode,
        "issuer_identity_sha256": binding.issuer_identity_sha256,
        "frontend_action_sha256": binding.frontend_action_sha256,
        "workspace_sha256": binding.workspace_sha256,
        "continuity_sha256": binding.continuity_sha256,
        "currentness_epoch": binding.currentness_epoch,
        "state_sequence": binding.state_sequence,
        "lease_deadline_boottime_ns": binding.lease_deadline_boottime_ns,
        "grant_sha256": binding.grant_sha256,
    }
    return (
        all(_valid_wire_field(name, value) and grant[name] == value for name, value in expected.items())
        and _opaque_id(approval.attempt_id) and approval.attempt_id == binding.expected_attempt_id
        and grant["invocation_sha256"] == _invocation_fields_digest(
            intent, binding.expected_attempt_id, approval.approval_sha256, scope_ids,
        )
    )


def _issuer_bootstrap_matches(
    binding: _IssuerBootstrapBinding, request_wire: bytes, grant_wire: bytes, observed_boottime_ns: int,
) -> bool:
    """Compare only. The protected issuer separately owns authentication, freshness and consumption."""
    if type(binding) is not _IssuerBootstrapBinding or not all(
        hasattr(binding, key) for key in _IssuerBootstrapBinding.__slots__
    ):
        return False
    approval = binding.approval
    if type(approval) is not _EntryApproval or not all(hasattr(approval, key) for key in _EntryApproval.__slots__):
        return False
    if not _issuer_bootstrap_live(binding, observed_boottime_ns):
        return False
    request = _decode_wire(_BOOTSTRAP_REQUEST, request_wire)
    grant = _decode_wire(_BOOTSTRAP_GRANT, grant_wire)
    if request is None or grant is None:
        return False
    if type(binding.request_wire) is not bytes or request_wire != binding.request_wire:
        return False
    try:
        intent = encode_ordinary_launch_intent(approval.intent)
    except OrdinaryEntryRefused:
        return False
    return (
        _digest(binding.request_nonce) and binding.request_nonce == request["request_nonce"]
        and intent == request["intent_record"].encode("ascii")
        and all(grant[key] == request[key] for key in ("request_nonce", "request_sha256", "intent_record"))
        and _retained_grant_matches(binding, grant, intent)
    )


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
        "_issuer_at", "_sequence", "_challenge", "_cutoff", "_current", "_receipt",
        "_confirmed_reported", "_confirmation",
    )

    def __init__(self, approval: _EntryApproval, grant: dict, acquisition_cutoff: int, observed_at: int):
        self.stop = Event()
        self.phase = _ControlPhase.READY
        self._approval = approval
        self._grant = grant.copy()
        self._endpoint = (grant["data_socket_device"], grant["data_socket_inode"])
        self._deadline = min(_positive_ns(acquisition_cutoff), _positive_ns(grant["deadline_boottime_ns"]),
                             _positive_ns(grant["lease_deadline_boottime_ns"]))
        self._observed_at = _positive_ns(observed_at)
        self._issuer_at = 0
        self._sequence = grant["state_sequence"]
        self._challenge = None
        self._cutoff = 0
        self._current = None
        self._receipt = None
        self._confirmed_reported = False
        self._confirmation = None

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
        if raw is None or sent_at > _U64_MAX - _CALLBACK_NS:
            self.refuse()
            return None
        self._challenge = challenge
        # Each original step/callback deadline holds through creator adoption: a later step only narrows it.
        self._cutoff = min(self._lease_deadline(), sent_at + _CALLBACK_NS, self._cutoff or _U64_MAX)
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
            or not self._live(sent_at) or sent_at >= self._cutoff or nonce == self._current["challenge_nonce"]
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
        self._confirmation = _ConsumedEvidence(
            sha256(raw).hexdigest(), consumed["confirmation_sha256"], self._receipt, self._endpoint,
            self._challenge["challenge_nonce"], consumed["state_sequence"], consumed["consumed_send_fence_sha256"],
            self._challenge["sent_boottime_ns"], consumed["consumed_at_boottime_ns"],
            consumed["evaluated_boottime_ns"], observed_at,
            (consumed["issuer_data_peer_device"], consumed["issuer_data_peer_inode"]),
            consumed["transfer_receipt_sha256"],
        )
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

    def unadopted_fd(self) -> int | None:
        """Read-only: the still-unadopted descriptor number, if any. No arm, transfer or close."""
        return self._raw_fd

    def adopt_pidfd(self, sink) -> bool:
        """Move one received pidfd into its sink.

        A normal exit leaves exactly one holder. An interruption quarantines the custody, and a
        nested interruption inside its handler may leave both holders naming the same number.
        The caller's disposal then closes that number once.
        """
        fd = self._raw_fd
        if fd is None or sink.pidfd is not None or not self._custody.arm(self):
            return False
        try:
            sink.pidfd = fd
            self._raw_fd = None
            self._custody.record = None
            self._custody.settled()
        except BaseException as interruption:
            self._custody.quarantine()
            if self._raw_fd is not None:
                sink.pidfd = None
            interruption.__suppress_context__ = True
            raise
        return True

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


def _filesystem_magic(fd: int) -> int | None:
    # The x86-64 glibc structure begins with the filesystem type (a native long).
    fstatfs = ctypes.CDLL("libc.so.6", use_errno=True).fstatfs
    fstatfs.argtypes = (ctypes.c_int, ctypes.c_void_p)
    fstatfs.restype = ctypes.c_int
    fields = (ctypes.c_long * 32)()
    return fields[0] if fstatfs(fd, ctypes.byref(fields)) == 0 else None


def _status_flags(fd: int) -> int:
    return fcntl.fcntl(fd, fcntl.F_GETFL)


def _valid_received_pidfd(fd: int, protected: frozenset[int]) -> bool:
    """One process pidfd: not inheritable, on pidfs, not PIDFD_THREAD, not a protected alias."""
    if os.get_inheritable(fd) or _filesystem_magic(fd) != _PIDFS_MAGIC or _status_flags(fd) & _PIDFD_THREAD:
        return False
    info = os.fstat(fd)
    return not any(os.path.samestat(info, os.fstat(owner)) for owner in protected)


def _native_fd(fd: object) -> bool:
    return type(fd) is int and 0 <= fd <= _INT_MAX


class _ControlNative:
    """Linux I/O primitives that make exactly one kernel call per operation."""

    __slots__ = (
        "_send", "_recvmsg", "_poll", "_eventfd", "_read", "_write", "_statx", "_connect", "_fstatfs", "_sendmsg",
    )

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
        self._sendmsg = libc.sendmsg
        self._sendmsg.argtypes = (ctypes.c_int, ctypes.POINTER(_MessageHeader), ctypes.c_int)
        self._sendmsg.restype = ctypes.c_ssize_t

    def send_record(self, fd: int, raw: bytes) -> bool:
        if not _native_fd(fd) or type(raw) is not bytes or not 0 < len(raw) <= _CONTROL_RECORD_MAX:
            return False
        result = self._send(fd, raw, len(raw), socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
        return result == len(raw)

    def send_record_with_right(self, fd: int, raw: bytes, right_fd: int) -> bool:
        """One sendmsg carrying exactly one SCM_RIGHTS descriptor. Only the full length succeeds."""
        if (
            not _native_fd(fd) or not _native_fd(right_fd) or right_fd == fd
            or type(raw) is not bytes or not 0 < len(raw) <= _CONTROL_RECORD_MAX
        ):
            return False
        payload = ctypes.create_string_buffer(raw, len(raw))
        control = ctypes.create_string_buffer(socket.CMSG_SPACE(_NATIVE_FD.size))
        _CMSG_HEADER.pack_into(control, 0, socket.CMSG_LEN(_NATIVE_FD.size), socket.SOL_SOCKET, socket.SCM_RIGHTS)
        _NATIVE_FD.pack_into(control, _CMSG_HEADER.size, right_fd)
        iov = _Iovec(ctypes.addressof(payload), len(raw))
        header = _MessageHeader(
            iov=ctypes.pointer(iov), iov_length=1, control=ctypes.addressof(control), control_length=len(control),
        )
        result = self._sendmsg(fd, ctypes.byref(header), socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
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
        size = self._read(fd, ctypes.byref(value), ctypes.sizeof(value))
        return size == ctypes.sizeof(value) and 0 < value.value < _U64_MAX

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

    def receive_pidfd_record(
        self, fd: int, custody: _ReceiveCustody, known_fds: frozenset[int],
    ) -> _ReceivedRecord | None:
        """receive_record's rules, accepting zero or one right, which must be a process pidfd."""
        if not _native_fd(fd) or custody.quarantined:
            return None
        payload = ctypes.create_string_buffer(_CONTROL_RECORD_MAX + 1)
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
            record = self._read_pidfd_armed(fd, custody, protected, payload, control, header, exposed)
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

    def _read_pidfd_armed(self, fd, custody, protected, payload, control, header, exposed):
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
        if len(exposed) > 1:
            return None
        received_fd = exposed[0] if exposed else None
        if received_fd is not None and not _valid_received_pidfd(received_fd, protected):
            return None
        record = _ReceivedRecord(payload.raw[:count], received_fd, custody)
        if received_fd is not None:
            custody.record = record
        exposed.clear()
        return record


def _boottime() -> int:
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def _remaining_poll_ms(observed_at: int, deadline: int) -> int | None:
    if type(observed_at) is not int or type(deadline) is not int or not 0 < observed_at < deadline <= _U64_MAX:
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
    except BaseException as error:
        _recover_peer_receipt(native_pidfd, protected, custody, error)
        if isinstance(error, Exception):
            return None
        error.__cause__ = None  # What `raise error from None` set
        error.__suppress_context__ = True
        raise
    return _claim_peer_receipt(receipt, protected, custody)


def _recover_peer_receipt(holder, protected, custody, primary):
    # E6 relinquishes a receipt once, on normal return OR this synchronous unwind. An interruption here is raised only
    # behind an ordinary primary failure; an interrupted primary outranks it and is re-raised by the caller.
    from .ordinary_issuer_peer import _BoundPeerfd

    try:
        if type(holder) is not _BoundPeerfd:
            custody.quarantine()
        else:
            pin = _claim_peer_receipt(holder._take_receipt(), protected, custody)
            if pin is not None:
                _retire_bootstrap_pin(pin, custody)
    except BaseException as secondary:
        custody.quarantine()
        if isinstance(primary, Exception) and not isinstance(secondary, Exception):
            secondary.__context__ = primary  # The deferred re-raise ran in the primary's handler.
            secondary.__cause__ = None  # What `raise secondary from None` set
            secondary.__suppress_context__ = True
            raise


def _claim_peer_receipt(receipt, protected, custody):
    if type(receipt) is not _NativePeerPidfdReceipt or type(receipt.returned_size) is not int:
        custody.quarantine()
        return None
    if receipt.state is _PidfdState.FAILED and type(receipt.fd) is int and receipt.fd == -1 and receipt.returned_size == 0:
        custody.settled()
        return None
    if (receipt.state is not _PidfdState.INSTALLED or not _native_fd(receipt.fd)
            or receipt.fd < 3 or receipt.fd in protected):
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


def _issuer_check(condition: bool) -> None:
    if condition is not True:
        raise OrdinaryInstalledClientRefused()


def _issuer_integer(value: int, *, minimum: int = 1) -> bytes:
    _issuer_check(type(value) is int and minimum <= value <= _U64_MAX)
    return pack(">Q", value)


def _issuer_hash(value: str) -> bytes:
    _issuer_check(_digest(value))
    return bytes.fromhex(value)


def _issuer_frame(raw: bytes) -> bytes:
    return pack(">I", len(raw)) + raw


def _issuer_id(value: str) -> bytes:
    _issuer_check(_opaque_id(value))
    return _issuer_frame(value.encode("ascii"))


class _ActionOrigin(Enum):
    INDEPENDENT = b"oc-sandbox ordinary frontend action v1\0"
    ENROLLED_DESKTOP = b"oc-sandbox ordinary enrolled desktop action v1\0"


_OriginPolicy = tuple[_ActionOrigin, str]


@dataclass(frozen=True, slots=True, repr=False, kw_only=True)
class _MatchedCommand:
    """Private registration after the issuer has matched its supervised peer."""

    origin: _ActionOrigin
    issuer_identity_sha256: str
    issuer_generation: int
    event_ordinal: int
    operator_id: str
    session_id: str
    seat_id: str
    foreground_generation: str
    boot_id: str
    resume_epoch: str
    currentness_epoch: str
    workspace_id: str
    workspace_sha256: str
    effective_policy_sha256: str
    continuity_sha256: str
    render_sha256: str
    input_epoch_sha256: str
    peer_sha256: str
    connection_sha256: str
    intent_record: bytes
    submitted_ns: int
    authority_expiry_ns: int
    matched_ns: int

    def deadline(self, duration: int) -> int:
        _issuer_integer(self.submitted_ns)
        _issuer_integer(self.authority_expiry_ns)
        _issuer_check(self.submitted_ns < self.authority_expiry_ns)
        _issuer_check(self.submitted_ns <= _U64_MAX - duration)
        return min(self.submitted_ns + duration, self.authority_expiry_ns)

    def checked_policy(self, policy: _OriginPolicy) -> _OriginPolicy:
        _issuer_check(type(policy) is tuple and len(policy) == 2)
        origin, digest = policy
        _issuer_check(origin is _ActionOrigin.INDEPENDENT or origin is _ActionOrigin.ENROLLED_DESKTOP)
        _issuer_check(origin is self.origin)
        _issuer_check(_digest(digest) and _digest(self.effective_policy_sha256))
        _issuer_check(digest == self.effective_policy_sha256)
        return policy

    def bind(self, raw: bytes, request: dict, policy: _OriginPolicy) -> str:
        origin, _ = self.checked_policy(policy)
        _issuer_check(type(self.intent_record) is bytes and self.intent_record == request["intent_record"].encode("ascii"))
        return sha256(b"".join((
            origin.value,
            _issuer_hash(self.issuer_identity_sha256),
            _issuer_integer(self.issuer_generation), _issuer_integer(self.event_ordinal),
            _issuer_id(self.operator_id), _issuer_id(self.session_id), _issuer_id(self.seat_id),
            _issuer_id(self.foreground_generation), _issuer_id(self.boot_id), _issuer_id(self.resume_epoch),
            _issuer_id(self.currentness_epoch), _issuer_id(self.workspace_id),
            _issuer_hash(self.workspace_sha256), _issuer_hash(self.effective_policy_sha256),
            _issuer_hash(self.continuity_sha256), _issuer_hash(self.render_sha256),
            _issuer_hash(self.input_epoch_sha256), _issuer_hash(self.peer_sha256),
            _issuer_hash(self.connection_sha256), _issuer_frame(self.intent_record), _issuer_frame(raw),
            _issuer_hash(request["request_sha256"]), _issuer_hash(request["request_nonce"]),
            _issuer_integer(self.submitted_ns), _issuer_integer(self.authority_expiry_ns),
            _issuer_integer(self.deadline(_ACQUISITION_NS)),
        ))).hexdigest()


@dataclass(frozen=True, slots=True, repr=False)
class _IssuerPair:
    """Both ends of the freshly allocated data channel under exclusive issuer custody."""

    attempt_id: str
    client: socket.socket
    retained: socket.socket
    client_pin: _DescriptorPin
    retained_pin: _DescriptorPin

    @classmethod
    def capture(cls, attempt: str, client: socket.socket, retained: socket.socket) -> "_IssuerPair":
        return cls(attempt, client, retained,
                   _DescriptorPin.capture(client.fileno()), _DescriptorPin.capture(retained.fileno()))

    @staticmethod
    def _quiet(endpoint: socket.socket, pin: _DescriptorPin) -> None:
        _issuer_check(type(endpoint) is socket.socket and _pinned_socket(endpoint, pin))
        credentials = endpoint.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _PEER_CREDENTIALS.size)
        _issuer_check(credentials == _PEER_CREDENTIALS.pack(os.getpid(), os.getuid(), os.getgid()))
        reader = select.poll()
        reader.register(pin.number, select.POLLIN | _POLL_ERROR | select.POLLRDHUP)
        _issuer_check(not reader.poll(0))

    def verify_retained(self) -> None:
        self._quiet(self.retained, self.retained_pin)

    def verify(self, control: _DescriptorPin) -> None:
        pins = (self.client_pin, self.retained_pin, control)
        _issuer_check(all(type(pin) is _DescriptorPin for pin in pins))
        _issuer_check(len({(pin.device, pin.inode) for pin in pins}) == 3)
        _issuer_check(len({pin.number for pin in pins}) == 3)
        self._quiet(self.client, self.client_pin)
        self.verify_retained()

    def approve(self, command: _MatchedCommand, action: str) -> _EntryApproval:
        deadline = command.deadline(285_000_000_000)
        device, inode = self.client_pin.device, self.client_pin.inode
        digest = sha256(b"".join((
            b"oc-sandbox ordinary entry approval v1\0",
            _issuer_hash(action), _issuer_hash(command.effective_policy_sha256),
            _issuer_hash(command.workspace_sha256), _issuer_hash(command.continuity_sha256),
            _issuer_id(self.attempt_id), _issuer_integer(deadline),
            _issuer_integer(device, minimum=0), _issuer_integer(inode),
        ))).hexdigest()
        return _EntryApproval(
            decode_ordinary_launch_intent(command.intent_record), self.attempt_id, digest, deadline, device, inode,
        )


def _issue_bootstrap(
    command: _MatchedCommand, raw: bytes, request: dict, pair: _IssuerPair, issued: int,
    policy: _OriginPolicy, action: str,
) -> tuple[_IssuerBootstrapBinding, bytes]:
    _issuer_check(command.bind(raw, request, policy) == action)
    approval = pair.approve(command, action)
    cutoff = command.deadline(_ACQUISITION_NS)
    _issuer_check(issued <= _U64_MAX - _MAX_LEASE_NS)
    lease = min(cutoff, issued + _MAX_LEASE_NS, approval.deadline_boottime_ns)
    scope = (command.workspace_id, command.seat_id, command.foreground_generation, command.boot_id, command.resume_epoch)
    invocation = _invocation_fields_digest(command.intent_record, pair.attempt_id, approval.approval_sha256, scope)
    fields = {
        "version": 1,
        "request_nonce": request["request_nonce"],
        "request_sha256": request["request_sha256"],
        "attempt_id": pair.attempt_id,
        "approval_sha256": approval.approval_sha256,
        "intent_record": request["intent_record"],
        "workspace_id": command.workspace_id,
        "seat_id": command.seat_id,
        "foreground_generation": command.foreground_generation,
        "boot_id": command.boot_id,
        "resume_epoch": command.resume_epoch,
        "invocation_sha256": invocation,
        "deadline_boottime_ns": approval.deadline_boottime_ns,
        "data_socket_device": approval.device,
        "data_socket_inode": approval.inode,
        "issuer_identity_sha256": command.issuer_identity_sha256,
        "frontend_action_sha256": action,
        "workspace_sha256": command.workspace_sha256,
        "continuity_sha256": command.continuity_sha256,
        "currentness_epoch": command.currentness_epoch,
        "state_sequence": 1,
        "lease_deadline_boottime_ns": lease,
    }
    wire = _encode_wire(_BOOTSTRAP_GRANT, fields)
    _issuer_check(type(wire) is bytes)
    binding = _IssuerBootstrapBinding(
        request_wire=raw, request_nonce=request["request_nonce"], approval=approval,
        expected_attempt_id=pair.attempt_id, workspace_id=command.workspace_id, seat_id=command.seat_id,
        foreground_generation=command.foreground_generation, boot_id=command.boot_id, resume_epoch=command.resume_epoch,
        currentness_epoch=command.currentness_epoch, issuer_identity_sha256=command.issuer_identity_sha256,
        frontend_action_sha256=action, workspace_sha256=command.workspace_sha256,
        continuity_sha256=command.continuity_sha256,
        grant_sha256=_commitment(_BOOTSTRAP_GRANT.domain, _BOOTSTRAP_GRANT.fields, fields),
        state_sequence=1, lease_deadline_boottime_ns=lease, issued_boottime_ns=issued, cutoff_boottime_ns=cutoff,
    )
    return binding, wire


class _IssuerDisposition(Enum):
    UNSENT = auto()
    PAIR_UNCERTAIN = auto()
    UNCERTAIN = auto()
    SENT_CUSTODY_UNCERTAIN = auto()
    SENT = auto()
    PUBLISH_UNCERTAIN = auto()
    PUBLISHED = auto()


class _IssuerAuthority(Protocol):
    """Protected per-connection ledger. No methods are supplied by the connecting peer.

    For enrolled ingress, consume reads _ActionConfirmation once outside
    the fence, then verifies that record and samples the shared cursor
    under the fence immediately before the consume commit.
    consume and allocate each revalidate atomically. The fence serializes
    permission, revocation and adoption. No blocking operation under it.
    abort latches denial, owns STOP and affirmative retirement, and keeps
    uncertain reservations quarantined even if cleanup is interrupted.
    A pending pair is for reconciliation only, never a second close.
    Once adopted, only UNSENT or UNCERTAIN permits abort to close the
    client object. Reconcile publication against the ledger before STOP.
    """

    # Independently retained. Bounded and nonblocking even while the caller holds the fence.
    def origin_policy(self) -> _OriginPolicy: ...
    def current(self, command: _MatchedCommand) -> bool: ...
    def consume(self, command: _MatchedCommand, raw: bytes, action: str, cutoff: int) -> bool: ...
    def allocate(self, command: _MatchedCommand, cutoff: int) -> str: ...
    def adopt(self, pair: _IssuerPair) -> bool: ...
    def authorize(self, binding: _IssuerBootstrapBinding, pair: _IssuerPair) -> bool: ...
    def publish(self, binding: _IssuerBootstrapBinding, pair: _IssuerPair) -> bool: ...
    def abort(self, state: _IssuerDisposition, pending: tuple[socket.socket, socket.socket] | None) -> None: ...


class _IssuerCleanup:
    """Defer the first interruption until every cleanup action has been attempted."""

    def __init__(self, note=None):
        self.failed = False
        self.interrupted: BaseException | None = None
        self._note = note  # R5: offers its first interruption, when caught, to an owner's chronological record

    def __enter__(self):
        return self

    def __exit__(self, _kind, error, _traceback) -> bool:
        if error is None:
            return False
        self.failed = True
        if self.interrupted is None and not isinstance(error, Exception):
            self.interrupted = error
            if self._note is not None:
                self._note(error)
        return True


_AUTHORITY_METHODS = ("origin_policy", "current", "consume", "allocate", "adopt", "authorize", "publish", "abort")


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _InvocationCell:
    """Opaque, preassigned identity. Authority remains with the protected ledger."""


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _CreationHandle:
    """Identity of a retained supervised creation record."""


def _record(value, expected):
    _issuer_check(type(value) is expected)
    _issuer_check(all(hasattr(value, field.name) for field in dataclass_fields(expected)))


@dataclass(frozen=True, slots=True, repr=False, kw_only=True)
class _InvocationSnapshot:
    cell: _InvocationCell
    origin: _ActionOrigin
    issuer_identity_sha256: str
    issuer_generation: int
    event_ordinal: int
    operator_id: str
    session_id: str
    seat_id: str
    foreground_generation: str
    boot_id: str
    resume_epoch: str
    currentness_epoch: str
    workspace_id: str
    workspace_sha256: str
    effective_policy_sha256: str
    continuity_sha256: str
    submitted_ns: int
    authority_expiry_ns: int

    def validate(self, cell, submitted):
        _issuer_check(self.cell is cell and self.origin is _ActionOrigin.ENROLLED_DESKTOP)
        for value in (self.issuer_generation, self.event_ordinal, self.submitted_ns, self.authority_expiry_ns):
            _issuer_integer(value)
        _issuer_check(submitted == self.submitted_ns < self.authority_expiry_ns)
        for value in (self.operator_id, self.session_id, self.seat_id, self.foreground_generation,
                      self.boot_id, self.resume_epoch, self.currentness_epoch, self.workspace_id):
            _issuer_id(value)
        for value in (self.issuer_identity_sha256, self.workspace_sha256,
                      self.effective_policy_sha256, self.continuity_sha256):
            _issuer_hash(value)


@dataclass(frozen=True, slots=True, repr=False)
class _InvocationDisplay:
    snapshot: _InvocationSnapshot
    intent_record: bytes
    render_sha256: str
    input_epoch_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class _InvocationSeal:
    snapshot: _InvocationSnapshot
    display: _InvocationDisplay


@dataclass(frozen=True, slots=True, repr=False)
class _HeldChild:
    seal: _InvocationSeal
    creation_handle: _CreationHandle


@dataclass(frozen=True, slots=True, repr=False)
class _RegistrationAck:
    cell: _InvocationCell
    issuer_generation: int
    event_ordinal: int
    seal: _InvocationSeal
    child: _HeldChild
    creation_handle: _CreationHandle

    def verify(self, child):
        snapshot = child.seal.snapshot
        _issuer_integer(self.issuer_generation)
        _issuer_integer(self.event_ordinal)
        _issuer_check(self.cell is snapshot.cell and self.seal is child.seal and self.child is child)
        _issuer_check(self.creation_handle is child.creation_handle)
        _issuer_check(self.issuer_generation == snapshot.issuer_generation and self.event_ordinal == snapshot.event_ordinal)


@dataclass(frozen=True, slots=True, repr=False)
class _RegisteredMatch:
    cell: _InvocationCell
    child: _HeldChild
    control: socket.socket
    pin: _DescriptorPin
    peer_sha256: str
    connection_sha256: str
    matched_ns: int

    def verify(self, child):
        _issuer_check(self.cell is child.seal.snapshot.cell and self.child is child)
        _issuer_hash(self.peer_sha256)
        _issuer_hash(self.connection_sha256)
        _record(self.pin, _DescriptorPin)
        _issuer_check(type(self.control) is socket.socket and _pinned_socket(self.control, self.pin))

    def quiet(self, child):
        self.verify(child)
        poller = select.poll()
        poller.register(self.pin.number, select.POLLIN | _POLL_ERROR | select.POLLRDHUP)
        _issuer_check(not poller.poll(0))

    def command(self, seal):
        snapshot, display = seal.snapshot, seal.display
        return _MatchedCommand(
            origin=snapshot.origin, issuer_identity_sha256=snapshot.issuer_identity_sha256,
            issuer_generation=snapshot.issuer_generation, event_ordinal=snapshot.event_ordinal,
            operator_id=snapshot.operator_id, session_id=snapshot.session_id, seat_id=snapshot.seat_id,
            foreground_generation=snapshot.foreground_generation, boot_id=snapshot.boot_id,
            resume_epoch=snapshot.resume_epoch, currentness_epoch=snapshot.currentness_epoch,
            workspace_id=snapshot.workspace_id, workspace_sha256=snapshot.workspace_sha256,
            effective_policy_sha256=snapshot.effective_policy_sha256, continuity_sha256=snapshot.continuity_sha256,
            render_sha256=display.render_sha256, input_epoch_sha256=display.input_epoch_sha256,
            intent_record=display.intent_record, peer_sha256=self.peer_sha256, connection_sha256=self.connection_sha256,
            submitted_ns=snapshot.submitted_ns, authority_expiry_ns=snapshot.authority_expiry_ns, matched_ns=self.matched_ns,
        )


@dataclass(frozen=True, slots=True, repr=False)
class _ActionConfirmation:
    seal: _InvocationSeal
    child: _HeldChild
    match: _RegisteredMatch
    raw: bytes
    request_sha256: str
    request_nonce: str
    action: str

    @classmethod
    def read(cls, association, seal, child, match, raw, action, cursor):
        """Called once by ledger.consume before it acquires the commit fence."""
        cursor.sample()
        proof = association.confirm(seal, child, match, raw, action, cursor.limit)
        cursor.sample()
        _record(proof, cls)
        return proof

    def verify(self, seal, child, match, raw, action):
        """Ledger-side check under the consume fence, after the private readback."""
        _record(self, _ActionConfirmation)
        _issuer_check(self.seal is seal and self.child is child and self.match is match)
        _issuer_check(type(self.raw) is bytes and self.raw == raw)
        request = _decode_wire(_BOOTSTRAP_REQUEST, raw)
        _issuer_check(request is not None and request["intent_record"].encode("ascii") == seal.display.intent_record)
        _issuer_check(_digest(self.request_sha256) and self.request_sha256 == request["request_sha256"])
        _issuer_check(_digest(self.request_nonce) and self.request_nonce == request["request_nonce"])
        _issuer_check(_digest(self.action) and self.action == action)
        match.quiet(child)


_MATCH_WINDOW_NS = 250_000_000


class _IngressClock:
    """A single BOOTTIME floor, including the ledger's consume observations."""

    def __init__(self, submitted):
        _issuer_integer(submitted)
        _issuer_check(submitted <= _U64_MAX - 285_000_000_000)
        self._submitted = self._last = submitted
        self._limit = submitted + _ACQUISITION_NS
        self._cutoff = self._matched = None
        self._consumed = False
        self._denied = False

    @property
    def last(self):
        return self._last

    @property
    def limit(self):
        return self._limit

    def deny(self):
        self._denied = True

    def sample(self, floor=0, limit=_U64_MAX):
        now = _boottime()
        _issuer_check(not self._denied and type(now) is int)
        _issuer_check(max(floor, self._last) <= now < min(limit, self._limit))
        self._last = now
        return now

    def constrain(self, expiry):
        _issuer_integer(expiry)
        _issuer_check(self._cutoff is None and self._last < expiry)
        self._cutoff = self._limit = min(self._limit, expiry)

    def matched(self, first):
        _issuer_integer(first)
        _issuer_check(self._cutoff is not None and self._matched is None)
        _issuer_check(self._last <= first < self._limit and first <= _U64_MAX - _MATCH_WINDOW_NS)
        self._last = self._matched = first
        self._limit = min(self._limit, first + _MATCH_WINDOW_NS)

    def check_handoff(self, command):
        _issuer_check(self._submitted == command.submitted_ns and self._matched == command.matched_ns)
        _issuer_check(self._cutoff == command.deadline(_ACQUISITION_NS) and not self._consumed)
        _issuer_check(not self._denied and command.matched_ns <= self._last < self._limit)

    def consumed(self, command):
        self.check_handoff(command)
        self._consumed = True
        self._limit = self._cutoff


class _EnrolledController:
    """One protected invocation. External ports retain physical evidence and custody."""

    def __init__(self, association, supervisor, ingress, ledger, fence, cell, submitted_ns):
        _issuer_check(type(cell) is _InvocationCell and type(fence) is LockType)
        self._clock = _IngressClock(submitted_ns)
        self._creator, self._pid = current_thread(), os.getpid()
        self._used = self._active = self._denied = False
        self._pending_denial = False
        self._accepted = False
        self._transfer = self._registration = None
        self._cell, self._submitted, self._fence = cell, submitted_ns, fence
        self._association, self._supervisor, self._ingress, self._ledger = association, supervisor, ingress, ledger
        self._policy = None
        for port, methods in (
            (association, ("acknowledge", "confirm")),
            (supervisor, ("create_held", "release_exec")),
            (ingress, ("take_registered", "read_once", "reconcile")),
            (ledger, ("bound", "begin", "cell_current", "deny", "seal", "arm", "match", "attach",
                      "finish_invocation", *_AUTHORITY_METHODS)),
        ):
            _issuer_check(all(callable(getattr(port, method, None)) for method in methods))
        _issuer_check(ledger.bound(cell, association, supervisor, ingress, fence, submitted_ns))

    def _owner(self):
        _issuer_check(self._pid == os.getpid() and self._creator is current_thread())

    def _guard(self):
        self._owner()
        _issuer_check(self._active and not self._denied)
        _issuer_check(self._ledger.cell_current(self._cell))
        policy = self._ledger.origin_policy()
        _issuer_check(type(policy) is tuple and len(policy) == 2)
        _issuer_check(policy[0] is _ActionOrigin.ENROLLED_DESKTOP and _digest(policy[1]))
        _issuer_check(policy == self._policy and not self._denied)
        self._clock.sample()

    def _call(self, operation, *args):
        self._guard()
        result = operation(*args)
        self._guard()
        return result

    def _begin(self):
        with self._fence:
            self._clock.sample()
            snapshot = self._ledger.begin(self._cell, self._submitted, self._clock)
            _record(snapshot, _InvocationSnapshot)
            snapshot.validate(self._cell, self._submitted)
            self._clock.constrain(snapshot.authority_expiry_ns)
            self._policy = (snapshot.origin, snapshot.effective_policy_sha256)
            self._guard()
        return snapshot

    def _present(self, argv):
        snapshot = self._begin()
        intent = encode_ordinary_launch_intent(parse_ordinary_launch_args(argv))
        display = self._call(self._association.acknowledge, snapshot, intent, self._clock.limit)
        _record(display, _InvocationDisplay)
        _issuer_check(display.snapshot is snapshot)
        _issuer_check(type(display.intent_record) is bytes and display.intent_record == intent)
        _issuer_hash(display.render_sha256)
        _issuer_hash(display.input_epoch_sha256)
        with self._fence:
            seal = self._call(self._ledger.seal, self._cell, snapshot, display, intent)
        _record(seal, _InvocationSeal)
        _issuer_check(seal.snapshot is snapshot and seal.display is display)
        return seal

    def _start(self, seal, argv):
        child = self._call(self._supervisor.create_held, self._cell, seal, argv, self._clock.limit)
        _record(child, _HeldChild)
        _issuer_check(child.seal is seal and type(child.creation_handle) is _CreationHandle)
        with self._fence:
            ack = self._call(self._ledger.arm, self._cell, child)
        _record(ack, _RegistrationAck)
        ack.verify(child)
        _issuer_check(self._call(self._supervisor.release_exec, child, ack, self._clock.limit))
        return child

    def _read(self, child):
        self._guard()
        match = self._ingress.take_registered(self._cell, child, self._clock.limit)
        _record(match, _RegisteredMatch)
        self._clock.matched(match.matched_ns)
        self._guard()
        match.verify(child)
        with self._fence:
            _issuer_check(self._call(self._ledger.match, self._cell, child, match, self._clock.limit))
        raw = self._call(self._ingress.read_once, match, self._clock.limit)
        request = _decode_wire(_BOOTSTRAP_REQUEST, raw)
        _issuer_check(request is not None and request["intent_record"].encode("ascii") == child.seal.display.intent_record)
        match.quiet(child)
        return match, raw

    def _invoke(self, argv):
        _issuer_check(type(argv) is tuple and len(argv) <= _MAX_WORDS and all(type(word) is str for word in argv))
        seal = self._present(argv)
        child = self._start(seal, argv)
        match, raw = self._read(child)
        self._registration = match
        command = match.command(seal)
        _issuer_check(self._call(self._ledger.attach, self._cell, match, command, raw))
        continuation = _IssuerContinuation(command, match.control, match.pin, self._ledger, self._fence)
        self._guard()
        continuation._inherit_ingress(command, self._clock)
        continuation.run(raw)

    def _deny(self, *, reentry=False):
        if not self._denied:
            self._denied = True
            self._clock.deny()
            self._pending_denial = reentry
            _issuer_check(self._ledger.deny(self._cell))
            self._pending_denial = False

    def _confirm_denial(self, cleanup):
        # A recursive attempt may lose the sticky denial acknowledgement even during cleanup.
        if self._pending_denial:
            self._pending_denial = False
            with cleanup:
                _issuer_check(self._ledger.deny(self._cell))

    def _reject_transfer(self, cleanup):
        # Drain before denying the shared clock. A delivered grant may still
        # have a valid STOP interval even when the handoff itself failed.
        with cleanup:
            self._transfer._shutdown()
        with cleanup:
            self._deny()

    def _finish(self, success):
        cleanup = _IssuerCleanup()
        transfer = self._transfer
        try:
            if not success and transfer is not None:
                self._reject_transfer(cleanup)
            elif not success:
                with cleanup:
                    self._deny()
            self._confirm_denial(cleanup)
            with cleanup:
                _issuer_check(self._ingress.reconcile(self._cell))
            self._confirm_denial(cleanup)
            if transfer is not None and not transfer._ready():
                self._reject_transfer(cleanup)
            with cleanup:
                _issuer_check(self._ledger.finish_invocation(self._cell))
            self._confirm_denial(cleanup)
            accepted = success and not cleanup.failed and not self._denied
            if transfer is None:
                self._accepted = accepted
            elif not transfer._handoff(accepted):
                self._reject_transfer(cleanup)
        finally:
            self._active = False
        return cleanup

    def run(self, argv):
        self._owner()
        if self._used:
            if self._active:
                self._deny(reentry=True)
            raise OrdinaryInstalledClientRefused()
        success = False
        try:
            self._used = self._active = True
            self._invoke(argv)
            success = True
        except BaseException as primary:
            if not isinstance(primary, Exception):
                self._finish(False)
                raise
        # Run cleanup outside the ordinary failure handler to avoid leaking its context.
        cleanup = self._finish(success)
        if cleanup.interrupted is not None:
            raise cleanup.interrupted from None
        _issuer_check(success and not cleanup.failed and not self._denied)


class _IssuerContinuation:
    """One matched registration. The ledger owns every reservation through settlement."""

    def __init__(self, command: _MatchedCommand, control: socket.socket, control_pin: _DescriptorPin,
                 authority: _IssuerAuthority, fence: Lock):
        _issuer_check(type(command) is _MatchedCommand and type(control_pin) is _DescriptorPin)
        _issuer_check(type(control) is socket.socket and type(fence) is LockType)
        for record in (command, control_pin):
            _issuer_check(all(hasattr(record, field.name) for field in dataclass_fields(record)))
        for name in _AUTHORITY_METHODS:
            _issuer_check(callable(getattr(authority, name, None)))
        self._policy = command.checked_policy(authority.origin_policy())
        self._pending: tuple[socket.socket, socket.socket] | None = None
        self._command = command
        self._control = control
        self._pin = control_pin
        self._authority = authority
        self._fence = fence
        self._creator = current_thread()
        self._pid = os.getpid()
        self._used = False
        self._denied = False
        self._state = _IssuerDisposition.UNSENT
        self._last = command.matched_ns
        self._ingress_clock: _IngressClock | None = None

    def _inherit_ingress(self, command, cursor):
        _issuer_check(self._pid == os.getpid() and self._creator is current_thread())
        _issuer_check(not self._used and self._ingress_clock is None and command is self._command)
        _issuer_check(type(cursor) is _IngressClock and command.origin is _ActionOrigin.ENROLLED_DESKTOP)
        cursor.check_handoff(command)
        self._ingress_clock, self._last = cursor, cursor.last

    def _sample(self, limit: int) -> int:
        if self._ingress_clock is not None:
            self._last = self._ingress_clock.sample(self._last, limit)
            return self._last
        now = _boottime()
        _issuer_check(type(now) is int and self._last <= now < limit)
        self._last = now
        return now

    def _current(self) -> None:
        _issuer_check(_pinned_socket(self._control, self._pin))
        _issuer_check(not self._denied)
        _issuer_check(self._authority.current(self._command))
        _issuer_check(self._command.checked_policy(self._authority.origin_policy()) == self._policy)
        _issuer_check(not self._denied)

    def _consume(self, raw: bytes, cutoff: int) -> tuple[dict, str]:
        command = self._command
        command.deadline(285_000_000_000)
        _issuer_integer(command.matched_ns)
        _issuer_check(command.submitted_ns <= command.matched_ns <= _U64_MAX - _MATCH_WINDOW_NS)
        self._sample(min(command.matched_ns + _MATCH_WINDOW_NS, cutoff))
        request = _decode_wire(_BOOTSTRAP_REQUEST, raw)
        _issuer_check(request is not None)
        self._current()
        action = command.bind(raw, request, self._policy)
        self._sample(cutoff)
        _issuer_check(self._authority.consume(command, raw, action, cutoff))
        if self._ingress_clock is not None:
            self._ingress_clock.consumed(command)
        return request, action

    def _verify_terms(
        self, binding: _IssuerBootstrapBinding, pair: _IssuerPair, raw: bytes, request: dict,
        policy: _OriginPolicy, action: str,
    ) -> None:
        command = self._command
        issued = binding.issued_boottime_ns
        cutoff = command.deadline(_ACQUISITION_NS)
        _issuer_check(command.bind(raw, request, policy) == action)
        _issuer_check(binding.frontend_action_sha256 == action)
        approval = pair.approve(command, action)
        _issuer_check(approval == binding.approval and binding.state_sequence == 1)
        _issuer_check(command.matched_ns <= issued <= self._last and binding.cutoff_boottime_ns == cutoff)
        _issuer_check(binding.lease_deadline_boottime_ns == min(
            cutoff, issued + _MAX_LEASE_NS, approval.deadline_boottime_ns,
        ))

    def _reserve_pair(self, cutoff: int) -> _IssuerPair:
        self._current()
        self._sample(cutoff)
        attempt = self._authority.allocate(self._command, cutoff)
        _issuer_check(_opaque_id(attempt))
        self._current()
        self._pending = socket.socketpair(
            socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC,
        )
        pair = _IssuerPair.capture(attempt, *self._pending)
        pair.verify(self._pin)
        return pair

    def _authorize(self, raw: bytes, request: dict, pair: _IssuerPair, cutoff: int, action: str):
        self._current()
        binding, wire = _issue_bootstrap(self._command, raw, request, pair, self._sample(cutoff), self._policy, action)
        send = _prepare_issuer_grant(self._pin.number, wire, pair.client_pin.number)
        with self._fence:
            self._current()
            pair.verify(self._pin)
            self._sample(binding.lease_deadline_boottime_ns)
            # Adoption precedes ALLOCATED -> SENDING. An ambiguous handoff
            # is always a no-send and must be reconciled by the ledger.
            self._state = _IssuerDisposition.PAIR_UNCERTAIN
            _issuer_check(self._authority.adopt(pair))
            self._pending = None
            self._state = _IssuerDisposition.UNSENT
            self._current()
            pair.verify(self._pin)
            self._verify_terms(binding, pair, raw, request, self._policy, action)
            now = self._sample(binding.lease_deadline_boottime_ns)
            _issuer_check(_issuer_bootstrap_matches(binding, raw, wire, now))
            _issuer_check(self._authority.authorize(binding, pair))
        return binding, len(wire), send

    def _send(self, binding: _IssuerBootstrapBinding, pair: _IssuerPair, size: int, send: Callable[[], int]) -> None:
        self._current()
        pair.verify(self._pin)
        self._sample(binding.lease_deadline_boottime_ns)
        self._state = _IssuerDisposition.UNCERTAIN
        sent = send()
        _issuer_check(type(sent) is int and sent == size)
        self._state = _IssuerDisposition.SENT_CUSTODY_UNCERTAIN
        # We own the only local copy. Its number may already refer to a
        # different thread's open file immediately after a successful close.
        pair.client.close()
        _issuer_check(pair.client.fileno() == -1)
        self._state = _IssuerDisposition.SENT
        with self._fence:
            self._current()
            pair.verify_retained()
            self._sample(binding.lease_deadline_boottime_ns)
            self._state = _IssuerDisposition.PUBLISH_UNCERTAIN
            _issuer_check(self._authority.publish(binding, pair))
            self._state = _IssuerDisposition.PUBLISHED
            _issuer_check(not self._denied)

    def _abort(self) -> BaseException | None:
        """Finish both closes and report custody before propagating an interruption."""
        self._denied = True
        cleanup = _IssuerCleanup()
        if self._pending is not None and self._state is _IssuerDisposition.UNSENT:
            for endpoint in self._pending:
                with cleanup:
                    endpoint.close()
                    _issuer_check(endpoint.fileno() == -1)
                if cleanup.failed:
                    self._state = _IssuerDisposition.PAIR_UNCERTAIN
            if not cleanup.failed:
                self._pending = None
        with cleanup:
            self._authority.abort(self._state, self._pending)
        return cleanup.interrupted

    def run(self, raw: bytes) -> None:
        """Accept the single bounded record from protected ingress, never a second attempt."""
        _issuer_check(self._pid == os.getpid() and self._creator is current_thread())
        if self._used:
            self._denied = True
            raise OrdinaryInstalledClientRefused()
        try:
            self._used = True
            cutoff = self._command.deadline(_ACQUISITION_NS)
            request, action = self._consume(raw, cutoff)
            pair = self._reserve_pair(cutoff)
            binding, size, send = self._authorize(raw, request, pair, cutoff, action)
            self._send(binding, pair, size, send)
        except BaseException as primary:
            if not isinstance(primary, Exception):
                self._abort()
                raise
        else:
            return
        # Leave the ordinary failure handler before cleanup so a new
        # interruption does not retain that failure as private context.
        interrupted = self._abort()
        if interrupted is not None:
            raise interrupted from None
        raise OrdinaryInstalledClientRefused() from None


def _prepare_issuer_grant(control: int, wire: bytes, client: int) -> Callable[[], int]:
    """Send one R5 record with one right, without automatic EINTR retry."""
    _issuer_check(_native_fd(control) and _native_fd(client) and min(control, client) >= 3 and control != client)
    _issuer_check(_decode_wire(_BOOTSTRAP_GRANT, wire) is not None)
    _issuer_check((_CMSG_HEADER.size, _NATIVE_FD.size, socket.CMSG_LEN(4), socket.CMSG_SPACE(4)) == (16, 4, 20, 24))
    _native_calls()
    sendmsg = ctypes.CDLL("libc.so.6", use_errno=True).sendmsg
    sendmsg.argtypes = (ctypes.c_int, ctypes.POINTER(_MessageHeader), ctypes.c_int)
    sendmsg.restype = ctypes.c_ssize_t
    payload = ctypes.create_string_buffer(wire)
    vector = _Iovec(ctypes.addressof(payload), len(wire))
    ancillary = ctypes.create_string_buffer(socket.CMSG_SPACE(_NATIVE_FD.size))
    _CMSG_HEADER.pack_into(ancillary, 0, socket.CMSG_LEN(_NATIVE_FD.size), socket.SOL_SOCKET, socket.SCM_RIGHTS)
    _NATIVE_FD.pack_into(ancillary, _CMSG_HEADER.size, client)
    header = _MessageHeader(
        iov=ctypes.pointer(vector), iov_length=1, control=ctypes.addressof(ancillary),
        control_length=ctypes.sizeof(ancillary),
    )

    def send_once() -> int:
        # Keep the original vector and buffers alive through the native call.
        with_buffers = (payload, vector, ancillary)
        try:
            return sendmsg(control, ctypes.byref(header), socket.MSG_DONTWAIT | socket.MSG_NOSIGNAL)
        finally:
            del with_buffers

    return send_once


class _DataDisposition(Enum):
    LIVE = auto()
    SOCKET_CLOSED = auto()
    VOID = auto()
    UNKNOWN = auto()


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _StagedTransfer:
    """Original objects retained by the ledger, including the now historical client pin."""

    binding: _IssuerBootstrapBinding
    pair: _IssuerPair
    wire: bytes
    client_pin: _DescriptorPin
    retained_pin: _DescriptorPin
    retained: socket.socket

    def verify(self, raw, now):
        pair = self.pair
        _issuer_check(pair.client_pin is self.client_pin and pair.retained_pin is self.retained_pin)
        _issuer_check(pair.retained is self.retained and _pinned_socket(self.retained, self.retained_pin))
        _issuer_check(pair.client.fileno() == -1 and pair.attempt_id == self.binding.expected_attempt_id)
        _issuer_check(_issuer_bootstrap_matches(self.binding, raw, self.wire, now))


def _exchange_packet(layout, values):
    fields = {name: values[name] for name in layout.fields}
    wire = _encode_wire(layout, fields)
    _issuer_check(type(wire) is bytes)
    return wire


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _PendingForeground:
    """Evidence of a definite CONSUMED send only. Both retirement proofs are still outstanding."""

    registration: _RegisteredMatch
    transfer: _StagedTransfer
    wire: bytes
    raw_sha256: str
    confirmation_sha256: str
    sequence: int
    fence: str
    presend_ns: int
    sent_ns: int
    short_end_ns: int


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _ReadyInputs:
    """Independent ledger comparisons only. Neither field authorizes an effect."""

    pending: _PendingForeground
    scope_sha256: str
    client_retirement_sha256: str


class _IssuerExchange:
    """One ledger-owned R5 exchange. No discovery or caller-visible success receipt.

    The authorizing ledger constructs this under the controller fence before
    sending the grant. Its exchange_current snapshot must independently bind
    this holder, command, pair, registration, recipient, generation, continuity
    and clock domain. The committed form also requires the finished handoff.
    Snapshot and fence allocation ports are bounded, nonblocking operations.
    The external supervisor retains STOP authority and all settlement duties.
    """

    def __init__(self, controller, match, command, raw, binding, pair, *, unsent_only=False):
        _issuer_check(type(controller) is _EnrolledController)
        controller._owner()
        _issuer_check(controller._active and controller._transfer is None and controller._fence.locked())
        _record(match, _RegisteredMatch)
        _record(command, _MatchedCommand)
        _record(binding, _IssuerBootstrapBinding)
        _record(pair, _IssuerPair)
        _record(binding.approval, _EntryApproval)
        _record(match.child, _HeldChild)
        _record(match.child.creation_handle, _CreationHandle)
        _record(match.child.seal, _InvocationSeal)
        _record(match.child.seal.snapshot, _InvocationSnapshot)
        _record(match.child.seal.display, _InvocationDisplay)
        _issuer_check(match is controller._registration)
        self._controller, self._cell = controller, controller._cell
        self._ledger, self._fence = controller._ledger, controller._fence
        self._clock, self._policy = controller._clock, controller._policy
        self._creator, self._pid = current_thread(), os.getpid()
        self._child, self._match, self._command, self._raw = match.child, match, command, raw
        self._creation = self._child.creation_handle
        self._pin, self._control = match.pin, match.control
        self._registered = controller._ingress.registered
        self._held = controller._supervisor.held
        self._current_attempt = self._ledger.exchange_current
        self._lookup = self._ledger.fetch_retirement
        self._ready_inputs = self._ledger.foreground_inputs
        self._stop = self._ledger.stop_exchange
        self._allocate = self._ledger.allocate_fence
        _issuer_check(all(callable(port) for port in (
            self._registered, self._held, self._current_attempt, self._lookup, self._ready_inputs, self._stop, self._allocate,
        )))
        _issuer_check(match.cell is self._cell and match.command(self._child.seal) == command)
        match.quiet(self._child)
        pair.verify(self._pin)
        request = _decode_wire(_BOOTSTRAP_REQUEST, raw)
        _issuer_check(request is not None)
        expected, wire = _issue_bootstrap(
            command, raw, request, pair, binding.issued_boottime_ns, self._policy, binding.frontend_action_sha256,
        )
        _issuer_check(_issuer_bootstrap_matches(binding, raw, wire, self._clock.sample()))
        _issuer_check(binding == expected and command.matched_ns <= binding.issued_boottime_ns)
        self._transfer = _StagedTransfer(binding, pair, wire, pair.client_pin, pair.retained_pin, pair.retained)
        self._grant = _decode_wire(_BOOTSTRAP_GRANT, wire)
        self._lease = binding.lease_deadline_boottime_ns
        self._limit = min(self._lease, binding.cutoff_boottime_ns, self._clock.limit)
        # An issuer without handoff authority may retain an unsent exchange
        # for shutdown only. Never initialize a native transport in that case.
        _issuer_check(type(unsent_only) is bool)
        self._native = None if unsent_only else _ControlNative()
        self._custody = _ReceiveCustody()
        self._staged = self._used = self._denied = False
        self._reader = Lock()
        self._decision = Lock()
        self._stopped = self._write_uncertain = False
        self._settlement_pending = False
        self._loan = _DataDisposition.LIVE
        self._sequence, self._outbox = 1, []
        self._report_until = self._limit
        self._ready_started = False
        self._current = self._consumption = self._pending_foreground = None
        controller._transfer = self

    def _process(self):
        _issuer_check(self._pid == self._controller._pid == os.getpid())

    def _owner(self):
        self._process()
        _issuer_check(self._creator is current_thread())
        self._controller._owner()

    def _ready(self):
        return self._staged and not self._denied

    def _handoff(self, accepted):
        # Serialize only the decision with the supervisor latch. Never call
        # a port or acquire the ledger fence while holding this lock.
        with self._decision:
            self._controller._accepted = accepted and self._ready()
            if self._controller._accepted:
                self._controller._active = False
            return self._controller._accepted

    def _live(self):
        self._owner()
        _issuer_check(self._controller._clock is self._clock and self._controller._ledger is self._ledger)
        _issuer_check(not self._denied and not self._controller._denied)
        _issuer_check(self._controller._transfer is self and self._controller._fence is self._fence)
        _issuer_check(self._controller._registration is self._match and self._controller._cell is self._cell)

    def _snapshot(self, port, *args):
        self._live()
        result = port(*args)
        self._live()
        return result

    def _check(self, *, committed=True):
        _issuer_check(self._snapshot(self._current_attempt, self, self._transfer, committed))
        _issuer_check(self._snapshot(self._ledger.current, self._command))
        policy = self._snapshot(self._ledger.origin_policy)
        _issuer_check(self._command.checked_policy(policy) == self._policy)
        _issuer_check(self._snapshot(self._registered, self._cell, self._match))
        _issuer_check(self._snapshot(self._held, self._child, self._creation))
        _issuer_check(self._match.control is self._control and self._match.pin is self._pin)
        self._match.verify(self._child)
        now = self._clock.sample(limit=self._limit)
        self._transfer.verify(self._raw, now)
        self._live()
        return self._clock.sample(limit=self._limit)

    def _enter(self):
        self._owner()
        # Never acquire the nonrecursive fence from a reentrant callback.
        if not self._reader.acquire(False):
            self._denied = True
            raise OrdinaryInstalledClientRefused()
        if self._used or self._denied:
            self._reader.release()
            self.stop()
            raise OrdinaryInstalledClientRefused()

    def stage(self, binding, pair):
        """Ledger.publish only, under the original fence. No release to a reader yet."""
        self._owner()
        if self._native is None or self._staged or not self._controller._active:
            self._denied = True
            raise OrdinaryInstalledClientRefused()
        self._enter()
        try:
            _issuer_check(self._fence.locked())
            _issuer_check(binding is self._transfer.binding and pair is self._transfer.pair)
            self._check(committed=False)
            pair.verify_retained()
            self._live()
            self._staged = True
            return True
        finally:
            if not self._staged:
                self._denied = True
            self._reader.release()

    def _wait(self, *, data):
        watched = ((self._pin.number, select.POLLIN), (self._transfer.retained_pin.number, select.POLLIN))
        # Keep the reader responsive to a supervisor latch even on idle sockets.
        while True:
            with self._fence:
                start = self._check()
            remaining = _remaining_poll_ms(start, self._limit)
            ready = self._native.poll_once(watched, min(remaining, 10))
            if ready != (0, 0):
                break
            with self._fence:
                _issuer_check(self._check() > start)
        with self._fence:
            self._check()
            if data:
                _issuer_check(ready in ((0, select.POLLIN), (select.POLLIN, select.POLLIN)))
            else:
                _issuer_check(ready == (select.POLLIN, 0))
                self._transfer.pair.verify_retained()

    def _challenge(self, layout, earliest):
        self._wait(data=False)
        known = frozenset((self._pin.number, self._transfer.retained_pin.number))
        self._live()
        packet = self._native.receive_record(self._pin.number, self._custody, known, grant=False)
        with self._fence:
            observed = self._check()
            _issuer_check(type(packet) is _ReceivedRecord and not self._custody.quarantined)
            challenge = _decode_wire(layout, packet.payload)
            _issuer_check(challenge is not None and _same_lineage(self._grant, challenge))
            _issuer_check(challenge["expected_state_sequence"] == self._sequence + 1)
            sent = challenge["sent_boottime_ns"]
            _issuer_check(earliest <= sent <= observed and sent <= _U64_MAX - _CALLBACK_NS)
            # As on the client, later callbacks may only shorten the original window.
            self._limit = min(self._limit, sent + _CALLBACK_NS)
            self._quiet()
            self._clock.sample(limit=self._limit)
            return challenge

    def _quiet(self):
        self._match.quiet(self._child)
        self._transfer.pair.verify_retained()

    def _reply(self, layout, challenge):
        now = self._check()
        self._quiet()
        return {
            **challenge, **dict(layout.labels), "state_sequence": self._sequence + 1,
            "evaluated_boottime_ns": now, "lease_deadline_boottime_ns": self._lease,
        }

    def _arm(self):
        challenge = self._challenge(_PRE_CHALLENGE, self._transfer.binding.issued_boottime_ns)
        with self._fence:
            self._check()
            fence_id = self._snapshot(self._allocate, self._cell)
            _issuer_check(_opaque_id(fence_id))
            current = self._reply(_CURRENT, challenge)
            current["send_fence_id"] = fence_id
            current["send_fence_sha256"] = _expected_fence(self._grant, current)
            wire = _exchange_packet(_CURRENT, current)
            reply = _decode_wire(_CURRENT, wire)
            _issuer_check(_valid_current(self._grant, challenge, reply, self._check(), self._limit))
            self._quiet()
            self._current = reply
            self._enqueue(wire, self._limit)
        self._flush()
        self._live()

    def _receive(self):
        endpoint = self._transfer.retained
        # Before the decoder takes ownership a refusal leaves the wrapper live.
        # After that boundary any lost return must quarantine it.
        with self._fence:
            self._check()
            self._loan = _DataDisposition.UNKNOWN
        try:
            returned, intent = receive_ordinary_request(
                endpoint, deadline_boottime_ns=self._current["lease_deadline_boottime_ns"],
            )
        except OrdinaryEntryTransportRefused:
            if endpoint.fileno() == -1:
                self._loan = _DataDisposition.SOCKET_CLOSED
            raise
        _issuer_check(returned is endpoint and _pinned_socket(endpoint, self._transfer.retained_pin))
        self._loan = _DataDisposition.LIVE
        self._live()
        return encode_ordinary_launch_intent(intent)

    def _consume(self):
        self._wait(data=True)
        raw = self._receive()
        with self._fence:
            _issuer_check(raw == self._command.intent_record == self._grant["intent_record"].encode("ascii"))
            attempt = self._transfer
            _issuer_check(raw == encode_ordinary_launch_intent(attempt.binding.approval.intent))
            self._check()
            attempt.pair.verify_retained()
            record = {
                "consumed_send_fence_sha256": self._current["send_fence_sha256"],
                "accepted_request_sha256": sha256(raw).hexdigest(),
                "client_endpoint_device": attempt.client_pin.device, "client_endpoint_inode": attempt.client_pin.inode,
                "issuer_data_peer_device": attempt.retained_pin.device, "issuer_data_peer_inode": attempt.retained_pin.inode,
            }
            # STOP can win during peer verification. Commit under both locks
            # without calling a ledger port or touching either socket.
            with self._decision:
                self._live()
                consumed = self._clock.sample(limit=self._limit)
                _issuer_check(consumed > self._current["evaluated_boottime_ns"])
                record["consumed_at_boottime_ns"] = consumed
                self._consumption = record

    def _confirm(self):
        challenge = self._challenge(_POST_CHALLENGE, self._current["evaluated_boottime_ns"])
        with self._fence:
            transfer = self._transfer
            approval = transfer.binding.approval
            receipt = _EntryTransferReceipt(approval.attempt_id, approval.approval_sha256)
            expected = _transfer_commitment(self._grant, self._current, receipt)
            _issuer_check(challenge["transfer_receipt_sha256"] == expected)
            reply = self._reply(_CONSUMED, challenge)
            reply.update(self._consumption)
            wire = _exchange_packet(_CONSUMED, reply)
            consumed = _decode_wire(_CONSUMED, wire)
            _issuer_check(_valid_consumed(
                self._grant, self._current, challenge, consumed,
                endpoint=(approval.device, approval.inode), observed_at=self._check(), cutoff=self._limit,
            ))
            self._quiet()
            self._enqueue(wire, self._limit)
        cutoff = self._limit
        delivered, presend, sent = self._flush()
        with self._fence:
            _issuer_check(delivered is wire)
            self._check()
            # A client can retire both peers immediately upon CONSUMED.
            # Bind the actual send under the original reader, without another quiet probe.
            pending = _PendingForeground(
                self._match, transfer, wire, sha256(wire).hexdigest(), consumed["confirmation_sha256"],
                consumed["state_sequence"], consumed["consumed_send_fence_sha256"], presend, sent, cutoff,
            )
            self._retain_pending(pending)
            return pending

    @property
    def _confirmation(self):
        pending = self._pending_foreground
        return None if pending is None else pending.wire

    def _retain_pending(self, pending):
        with self._decision:
            self._live()
            _issuer_check(self._reader.locked() and self._fence.locked())
            _issuer_check(self._pending_foreground is None)
            _issuer_check(not self._outbox and not self._write_uncertain)
            _issuer_check(self._controller._accepted and not self._controller._active)
            _issuer_check(pending.registration is self._match and pending.transfer is self._transfer)
            _issuer_check(pending.sequence == self._sequence <= _U64_MAX - 4)
            _issuer_check(pending.fence == self._current["send_fence_sha256"])
            _issuer_check(self._loan is _DataDisposition.LIVE and not self._custody.quarantined)
            self._clock.sample(floor=pending.sent_ns, limit=pending.short_end_ns)
            self._live()
            self._pending_foreground = pending

    def _enqueue(self, wire, limit):
        with self._decision:
            _issuer_check(self._stopped or not self._denied)
            self._sequence += 1
            self._outbox.append((wire, limit))

    def _flush(self):
        # Only the owner drains. Keep the head until both checks acknowledge
        # the single send. A failed send permanently blocks the entire tail.
        self._owner()
        last = None
        while self._outbox:
            with self._fence:
                _issuer_check(not self._write_uncertain)
                wire, limit = self._outbox[0]
                self._match.verify(self._child)
                if not self._stopped:
                    self._quiet()
                self._owner()
                presend = self._clock.sample(limit=limit)
                self._owner()
                self._write_uncertain = True
            sent = self._native.send_record(self._pin.number, wire)
            with self._fence:
                _issuer_check(sent)
                self._match.verify(self._child)
                last = wire, presend, self._clock.sample(limit=limit)
                self._outbox.pop(0)
                self._write_uncertain = False
        return last

    def _retire(self, reason):
        self._owner()
        with self._fence:
            delivered = self._staged or self._controller._accepted
            self._staged = False
            self._pending_foreground = None
            self._limit = self._lease
            if self._outbox or not delivered:
                return
            armed = self._sequence == 2 and self._consumption is None
            retired = self._current["send_fence_sha256"] if armed else _NO_FENCE
            self._enqueue(_exchange_packet(_STOP, {
                **self._grant, **dict(_STOP.labels), "reason_code": reason,
                "state_sequence": self._sequence + 1, "stopped_boottime_ns": self._clock.sample(limit=self._lease),
                "retired_send_fence_sha256": retired,
            }), self._lease)
        self._flush()

    def _fail(self, reason):
        self._owner()
        self._denied = True
        self._stopped = self._settlement_pending = True
        cleanup = _IssuerCleanup()
        with cleanup:
            self._retire(reason)
        with cleanup:
            self._owner()
            _issuer_check(self._stop(self._cell, self, self._loan, self._custody))
            self._settlement_pending = False
        return cleanup.interrupted

    def stop(self):
        """Signal outside the fence. Only the owner drains, including after idle STOP."""
        self._process()
        with self._decision:
            self._denied = True
        if self._creator is current_thread() and not self._controller._active:
            self._shutdown()

    def _shutdown(self):
        self._owner()
        if self._stopped or not self._reader.acquire(False):
            return
        try:
            self._settle_stop()
        finally:
            self._reader.release()

    def _settle_stop(self):
        interrupted = self._fail("issuer_shutdown")
        if interrupted is not None:
            raise interrupted from None

    def _pending_time(self, pending):
        self._live()
        _issuer_check(self._reader.locked() and self._fence.locked() and self._used and self._staged)
        _issuer_check(self._controller._accepted and not self._controller._active)
        _issuer_check(type(pending) is _PendingForeground and self._pending_foreground is pending)
        _issuer_check(pending.registration is self._match and pending.transfer is self._transfer)
        _issuer_check(pending.sequence == self._sequence and pending.fence == self._current["send_fence_sha256"])
        _issuer_check(self._loan is _DataDisposition.LIVE and not self._custody.quarantined)
        _issuer_check(not self._write_uncertain and not self._outbox and self._limit == pending.short_end_ns)
        return self._clock.sample(floor=pending.sent_ns, limit=min(pending.short_end_ns, self._report_until))

    def _ready_time(self, pending):
        self._pending_time(pending)
        self._check()
        return self._pending_time(pending)

    def _wait_ready(self, pending):
        # The client may already have retired its data peer. Only control is a
        # request channel. Poll outside the fence, retaining the original reader.
        watched = ((self._pin.number, select.POLLIN),)
        while True:
            with self._fence:
                start = self._ready_time(pending)
            remaining = _remaining_poll_ms(start, pending.short_end_ns)
            events = self._native.poll_once(watched, min(10, remaining))
            with self._fence:
                now = self._ready_time(pending)
                if events == (select.POLLIN,):
                    return
                _issuer_check(events == (0,) and now > start)

    def _compare_ready(self, pending, raw, observed):
        # Never derive either expected digest from the peer's packet.
        inputs = self._snapshot(self._ready_inputs, self, pending)
        self._ready_time(pending)
        _issuer_check(type(inputs) is _ReadyInputs and inputs.pending is pending)
        _issuer_check(_decode_wire(_BOOTSTRAP_GRANT, pending.transfer.wire) == self._grant)
        common = {key: self._grant[key] for key in (*_LINEAGE, "boot_id", "invocation_sha256")}
        common.update(foreground_scope_sha256=_nonzero_hash(inputs.scope_sha256),
                      confirmation_sha256=pending.confirmation_sha256)
        consumed = _decode_wire(_CONSUMED, pending.wire)
        _issuer_check(consumed is not None and pending.raw_sha256 == sha256(pending.wire).hexdigest())
        _issuer_check(consumed["confirmation_sha256"] == pending.confirmation_sha256)
        _issuer_foreground_request(
            _READY, raw, common=common, sequence=pending.sequence, previous=pending.confirmation_sha256,
            earliest=consumed["evaluated_boottime_ns"], observed=observed,
            client_retirement=inputs.client_retirement_sha256, candidate=None,
        )

    def _foreground_once(self, pending):
        with self._fence:
            self._pending_time(pending)
            _issuer_check(not self._ready_started)
            self._ready_started = True
        self._wait_ready(pending)
        known = frozenset((self._pin.number, pending.transfer.retained_pin.number))
        self._live()
        packet = self._native.receive_record(self._pin.number, self._custody, known, grant=False)
        with self._fence:
            observed = self._pending_time(pending)
            _issuer_check(type(packet) is _ReceivedRecord and packet._custody is self._custody and packet._raw_fd is None)
            self._ready_time(pending)
            self._match.quiet(self._child)
        # One lookup by the original reader, outside the fence. The peer
        # cannot choose a key or move the first READY observation forward.
        self._snapshot(self._lookup, self, pending, observed)
        with self._fence:
            self._ready_time(pending)
            self._match.quiet(self._child)
            self._compare_ready(pending, packet.payload, observed)
            self._ready_time(pending)
            self._match.quiet(self._child)
            self._pending_time(pending)
            # A matching request is provisional. Issuer retirement and active
            # policy bounds are still absent. Retain custody for STOP settlement.
            raise OrdinaryInstalledClientRefused()

    def _exchange_once(self):
        _issuer_check(self._staged and self._controller._accepted)
        self._arm()
        self._consume()
        pending = self._confirm()
        self._live()
        return pending

    def serve(self):
        self._owner()
        if self._controller._active:
            self._denied = True
            raise OrdinaryInstalledClientRefused()
        self._enter()
        try:
            self._used = True
            self._run_guarded()
        finally:
            self._release_reader()

    def _release_reader(self):
        with self._decision:
            if self._stopped or not self._denied:
                self._reader.release()
                return
        try:
            self._settle_stop()
            raise OrdinaryInstalledClientRefused()
        finally:
            self._reader.release()

    def _run_guarded(self):
        try:
            self._foreground_once(self._exchange_once())
        except BaseException as error:
            if not isinstance(error, Exception):
                self._fail("data_uncertain")
                raise
        else:
            return
        interrupted = self._fail("data_uncertain")
        if interrupted is not None:
            raise interrupted from None
        raise OrdinaryInstalledClientRefused() from None


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _ConsumedEvidence:
    raw_sha256: str
    confirmation_sha256: str
    receipt: _EntryTransferReceipt
    endpoint: tuple[int, int]
    challenge: str
    sequence: int
    fence: str
    sent_ns: int
    consumed_ns: int
    evaluated_ns: int
    received_ns: int
    issuer_endpoint: tuple[int, int]
    transfer_receipt_sha256: str


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _CreatorRetirement:
    """The creator's own guarded normal close: owner evidence only, never authority by itself.

    grant_fields are the accepted grant's values in _BOOTSTRAP_GRANT order, then its verified commitment. cutoff_ns
    is the creator's earliest pre-adoption limit at credit. Nothing here was timed by the child."""

    confirmation: _ConsumedEvidence
    grant_fields: tuple
    cutoff_ns: int


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _ForegroundAdoption:
    adopted_ns: int
    short_cutoff_ns: int
    active_cutoff_ns: int


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _TerminalAdoption:
    confirmed_ns: int
    cleanup_cutoff_ns: int


@dataclass(frozen=True, slots=True, eq=False, repr=False)
class _EntrySettlement:
    data: _DataDisposition
    final_writer: bool
    final_read: bool
    orderly_ack: bool
    joined: bool
    wake_quiescent: bool
    unbound: bool
    control_closed: bool
    control_peer_closed: bool
    wake_closed: bool
    cancelled: bool
    final_ns: int | None


def _check_settlement(result, started):
    _issuer_check(type(result) is _EntrySettlement and result.data is _DataDisposition.VOID)
    _issuer_check(result.control_closed is result.control_peer_closed is result.wake_closed is True)
    _issuer_check(type(started) is bool and result.joined is started)
    _issuer_check(type(result.unbound) is bool and result.wake_quiescent is result.unbound)
    flags = result.final_writer, result.final_read, result.orderly_ack, result.cancelled
    _issuer_check(all(type(flag) is bool for flag in flags))
    _issuer_check(not result.orderly_ack or (started and result.final_writer and result.final_read))
    if result.final_ns is not None:
        _positive_ns(result.final_ns)


def _raise_first_interruption(*errors):
    for error in errors:
        if error is not None and not isinstance(error, Exception):
            raise error from None


def _positive_ns(value):
    _issuer_check(type(value) is int and 0 < value <= _U64_MAX)
    return value


def _bounded_end(start, allowance, *limits):
    end = _positive_ns(_positive_ns(start) + _positive_ns(allowance))
    return min(end, *map(_positive_ns, limits))


def _nonzero_hash(value):
    _issuer_check(_digest(value) and value != _NO_FENCE)
    return value


def _generation_pins(expectation):
    path = expectation.path
    for pin, kind in zip((*path.directories, path.endpoint, expectation.proc, expectation.executable),
                         (stat.S_IFDIR,) * 3 + (stat.S_IFSOCK, stat.S_IFDIR, stat.S_IFREG), strict=True):
        _issuer_check(type(pin) is _FilesystemPin and _protected_path(pin, kind, path.excluded_identities))
        _issuer_integer(pin.device, minimum=0)
        _issuer_integer(pin.inode)
        _issuer_integer(pin.mount_id)
        _issuer_check(type(pin.mode) is int and 0 <= pin.mode < 2**32)
        for value in (pin.uid, pin.gid):
            _issuer_check(type(value) is int and 0 <= value < 2**32 - 1)
    for namespace in (expectation.pid_namespace, expectation.user_namespace):
        _issuer_check(type(namespace) is tuple and len(namespace) == 2)
        _issuer_integer(namespace[0], minimum=0)
        _issuer_integer(namespace[1])
    for value in (expectation.uid, expectation.gid):
        _issuer_check(type(value) is int and 0 < value < 2**32 - 1)


def _fixed_generation(expectation, boot, epoch):
    """Render the only admissible G3 record from independently pinned values."""
    _generation_pins(expectation)
    _issuer_check(type(boot) is str and tuple(map(len, boot.split("-"))) == (8, 4, 4, 4, 12))
    _issuer_check(all(char in "0123456789abcdef" for char in boot.replace("-", "")))

    def pin(value):
        return [value.device, value.inode, value.mount_id, value.mode, value.uid, value.gid]

    path = expectation.path
    root, run, service = path.directories
    record = {
        "version": 1, "boot_id": boot, "service_epoch": _nonzero_hash(epoch),
        "policy_sha256": _nonzero_hash(expectation.policy_sha256),
        "issuer_identity_sha256": _nonzero_hash(expectation.issuer_identity_sha256),
        "root": pin(root), "run": pin(run), "service_dir": pin(service), "endpoint": pin(path.endpoint),
        "proc": pin(expectation.proc), "executable": pin(expectation.executable),
        "pid_namespace": expectation.pid_namespace, "user_namespace": expectation.user_namespace,
        "uid": expectation.uid, "gid": expectation.gid, "peer_security_hex": expectation.peer_security.hex(),
    }
    return json.dumps(record, separators=(",", ":")).encode("ascii")


def _check_generation(owner):
    version, expectation = owner.version, owner.expectation
    _issuer_check(version is not None)
    _issuer_check(type(expectation) is _IssuerExpectation)
    _issuer_check(type(expectation.peer_security) is bytes and bool(expectation.peer_security))
    _issuer_check(owner.current() is True)
    raw = owner.read_generation()
    _issuer_check(owner.current() is True and type(raw) is bytes and 0 < len(raw) <= 4096)
    _issuer_check(owner.version is version and owner.expectation is expectation)
    _issuer_check(sha256(raw).hexdigest() == _nonzero_hash(owner.generation_sha256))
    _issuer_check(raw == _fixed_generation(expectation, owner.boot_id, owner.service_epoch))
    return expectation


def _independent_registration(words):
    # U2 has no qualified child-facing manager binding. No file, peer or argv can supply it.
    raise OrdinaryInstalledClientRefused()


def _installed_acquisition(words, new_peerfd, bind_wake, unbind_wake, latched, /):
    ports = new_peerfd, bind_wake, unbind_wake, latched
    _issuer_check(all(map(callable, ports)) and len(set(map(id, ports))) == 4)
    _issuer_check(type(words) is tuple and all(type(word) is str for word in words))
    try:
        parse_ordinary_launch_args(words)
        _clear_latch(latched)
        owner = _independent_registration(words)
        binding = _InstalledBinding(words, owner, *ports)
        expectation = _check_generation(owner)
        binding.current()
        return _InstalledAcquisition(expectation, binding.peer, binding=binding)
    except Exception:
        raise OrdinaryInstalledClientRefused() from None


def _latch(port):
    value = port()
    _issuer_check(type(value) is int and value in (0, 2, 15))
    return value


def _clear_latch(port):
    _issuer_check(_latch(port) == 0)


class _InstalledBinding:
    """Per-invocation ports. The bootstrap owner transfers this same object to the reader."""

    def __init__(self, words, owner, new_peerfd, bind_wake, unbind_wake, latched):
        self.words, self.owner, self.version = words, owner, owner.version
        self.expectation = owner.expectation
        self.new_peerfd, self.bind_wake = new_peerfd, bind_wake
        self.unbind_wake, self.latched = unbind_wake, latched
        self.wake = None
        self.attempted = self.bound = self.detaching = False
        self.holders = []
        self.floor = 0
        self.latch_lost = False

    def sample_latch(self):
        try:
            return _latch(self.latched)
        except BaseException:
            self.latch_lost = True
            raise

    def current(self):
        _issuer_check(self.sample_latch() == 0)
        _issuer_check(self.owner.current() is True and self.owner.version is self.version)
        _issuer_check(self.owner.expectation is self.expectation)

    def check(self, deadline):
        self.current()
        now = _positive_ns(_boottime())
        _issuer_check(self.floor <= now < _positive_ns(deadline))
        self.floor = now
        return now

    def peer(self):
        from .ordinary_issuer_peer import _BoundPeerfd

        _issuer_check(len(self.holders) < 2)
        holder = self.new_peerfd()
        _issuer_check(type(holder) is _BoundPeerfd and all(holder is not prior for prior in self.holders))
        self.holders.append(holder)
        return holder

    def bind(self, wake, deadline):
        _issuer_check(not self.attempted and not self.detaching and wake.live())
        self.check(deadline)
        self.wake, self.attempted = wake, True
        result = self.bind_wake(wake.number)
        _issuer_check(type(result) is int and result == 0)
        self.bound = True
        self.check(deadline)

    def detach(self, wake, deadline):
        _issuer_check(not self.detaching and (not self.attempted or self.wake is wake))
        self.detaching = True
        result = self.unbind_wake(_positive_ns(deadline))
        _issuer_check(type(result) is int and result == 0)
        return self.bound


_FOREGROUND = (*_CONTROL, "boot_id", "invocation_sha256", "foreground_scope_sha256",
               "confirmation_sha256", "state_sequence", "observed_boottime_ns", "previous_sha256")
_CANDIDATE = "candidate_sha256"
_RETIREMENT = "foreground_retirement_sha256"


def _role(kind, *extra):
    return _WireLayout(
        (*_FOREGROUND, *extra), kind + "_sha256", b"foreground " + kind.replace("_", " ").encode("ascii"),
        _CONTROL_RECORD_MAX, (("kind", kind), ("phase", "foreground")),
    )


_READY = _role("ready", "client_data_retirement_sha256")
_COMMIT = _role("commit", _CANDIDATE, "issuer_data_retirement_sha256", "active_cutoff_boottime_ns")
_ACCEPT = _role("accept", _CANDIDATE)
_OFFER = _role("active_offer", _CANDIDATE)
_ACK = _role("active_ack", _CANDIDATE)
_ACTIVATED = _role("activated", _CANDIDATE, "activation_acceptance_sha256")
_FOREGROUND_STOP = _role("stop", _CANDIDATE, "reason_code", "retired_send_fence_sha256", _RETIREMENT)
_TERMINAL = _role("terminal", _CANDIDATE, "terminal_kind", "terminal_evidence_sha256", _RETIREMENT)


# The issuer's half of the six foreground roles. Each call is a pure wire check: no state, socket, clock,
# callback or approval. The owner passes its exact retained values and keeps every order and authority decision.
_ISSUER_FOREGROUND_COMMON = frozenset((*_LINEAGE, "boot_id", "invocation_sha256", "foreground_scope_sha256",
                                       "confirmation_sha256"))
_ISSUER_FOREGROUND_ROLES = ((_READY, _COMMIT), (_ACCEPT, _OFFER), (_ACK, _ACTIVATED))
_ISSUER_FOREGROUND_EXTRAS = ("issuer_data_retirement_sha256", "active_cutoff_boottime_ns",
                             "activation_acceptance_sha256")


def _issuer_foreground_common(common, sequence):
    _issuer_check(type(common) is dict and common.keys() == _ISSUER_FOREGROUND_COMMON)
    _issuer_integer(sequence)
    _issuer_check(sequence < _U64_MAX)  # The reply takes the next sequence.


def _issuer_foreground_matches(record, common, sequence, candidate):
    """The checks that hold for a received request and again for the retained request before a reply."""
    _issuer_check(all(record[name] == value for name, value in common.items()))
    _issuer_check(record["state_sequence"] == sequence)
    _issuer_check(all(value != _NO_FENCE for name, value in record.items() if name.endswith("_sha256")))
    if _CANDIDATE in record:
        _issuer_check(record[_CANDIDATE] == _nonzero_hash(candidate))


def _issuer_foreground_request(layout, raw, *, common, sequence, previous, earliest, observed, client_retirement,
                               candidate):
    """Return the exact canonical client record for `layout`, or refuse."""
    _issuer_check(any(layout is request for request, _ in _ISSUER_FOREGROUND_ROLES))
    _issuer_foreground_common(common, sequence)
    _issuer_integer(earliest)
    _issuer_integer(observed)
    # READY precedes COMMIT, so it carries the client's retirement and has no candidate yet.
    ready = layout is _READY
    _issuer_check((candidate is None) is ready and (client_retirement is None) is not ready)
    expected = {"client_data_retirement_sha256": _nonzero_hash(client_retirement)} if ready else {}
    record = _decode_wire(layout, raw)
    _issuer_check(record is not None)
    _issuer_foreground_matches(record, common, sequence, candidate)
    _issuer_check(record["previous_sha256"] == previous)
    _issuer_check(earliest <= record["observed_boottime_ns"] <= observed)
    _issuer_check(all(record[name] == value for name, value in expected.items()))
    return record


def _issuer_foreground_extras(layout, observed, values):
    wanted = tuple(name for name in _ISSUER_FOREGROUND_EXTRAS if name in layout.fields)
    _issuer_check(all((value is not None) is (name in wanted) for name, value in values.items()))
    for name in wanted:
        if name.endswith("_sha256"):
            _nonzero_hash(values[name])
        else:
            # The client refuses a cutoff at or before the reply's own stamp.
            _issuer_integer(values[name])
            _issuer_check(values[name] > observed)
    return {name: values[name] for name in wanted}


def _issuer_foreground_reply(layout, request, *, common, sequence, observed, candidate, issuer_retirement=None,
                             active_cutoff=None, activation_acceptance=None):
    """Return the canonical issuer reply to the exact retained request, or refuse."""
    paired = next((request_layout for request_layout, reply in _ISSUER_FOREGROUND_ROLES if reply is layout), None)
    _issuer_check(paired is not None)
    _issuer_foreground_common(common, sequence)
    _issuer_integer(observed)
    _nonzero_hash(candidate)
    _issuer_check(type(request) is dict and tuple(request) == (*paired.fields, paired.commitment))
    canonical = _encode_wire(paired, {name: request[name] for name in paired.fields})
    _issuer_check(canonical is not None and _decode_wire(paired, canonical) == request)
    _issuer_foreground_matches(request, common, sequence, candidate)
    _issuer_check(request["observed_boottime_ns"] <= observed)
    extras = _issuer_foreground_extras(layout, observed, {
        "issuer_data_retirement_sha256": issuer_retirement, "active_cutoff_boottime_ns": active_cutoff,
        "activation_acceptance_sha256": activation_acceptance,
    })
    return _exchange_packet(layout, {
        **common, **dict(layout.labels), "version": 1, "state_sequence": sequence + 1,
        "observed_boottime_ns": observed, "previous_sha256": request[paired.commitment], _CANDIDATE: candidate,
        **extras,
    })


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _ForegroundScope:
    version: object
    control: _VerifiedIssuerPeer
    confirmation: _ConsumedEvidence
    scope_sha256: str
    client_retirement_sha256: str
    active_end_ns: int
    active_max_ns: int
    quiet_ns: int
    cleanup_ns: int
    custody_end_ns: int
    shutdown_ns: int


@dataclass(frozen=True, slots=True, repr=False, eq=False)
class _TerminalSeal:
    scope: _ForegroundScope
    activation: _ForegroundAdoption
    candidate_sha256: str
    activated_sha256: str
    finalizer: object
    completion: _TerminalCompletion
    evidence_sha256: str
    retirement_sha256: str


_G4_ACTIVE_MAX_NS = 1_800_000_000_000
_G4_QUIET_NS = 125_000_000


def _foreground_terms(result, cutoff):
    # The owner's answer, checked before any use. Caps and ordering are the client's own checks; the owner
    # still resolves the protected limits independently.
    _issuer_check(type(result) is tuple and len(result) == 8)
    scope_sha256, retirement_sha256, *limits = result
    _nonzero_hash(scope_sha256)
    _nonzero_hash(retirement_sha256)
    active_end, active_max, quiet, cleanup, custody_end, shutdown = map(_positive_ns, limits)
    _issuer_check(active_max <= _G4_ACTIVE_MAX_NS and quiet <= _G4_QUIET_NS and cleanup <= _CALLBACK_NS)
    _issuer_check(cutoff < active_end <= min(custody_end, shutdown))
    return result


def _retained_foreground(binding, resources, confirmation, retirement):
    # The creator reports only its own close; the independently authenticated owner corroborates it and answers
    # once. Nothing is derived from a packet or from local socket disposal.
    _issuer_check(type(retirement) is _CreatorRetirement and retirement.confirmation is confirmation)
    cutoff = _positive_ns(retirement.cutoff_ns)
    owner, version, control = binding.owner, binding.version, resources.control_identity
    report = getattr(owner, "foreground_scope", None)
    # No status I/O once S has passed; an owner without the corroboration interface is no independent registration.
    before = _positive_ns(_boottime())
    _issuer_check(owner.version is version and callable(report) and confirmation.received_ns <= before < cutoff)
    result = report(confirmation, retirement, cutoff)
    _issuer_check(binding.owner is owner and binding.version is version and owner.version is version)
    _issuer_check(resources.control_identity is control)
    terms = _foreground_terms(result, cutoff)
    _issuer_check(before <= _positive_ns(_boottime()) < cutoff)
    return _ForegroundScope(version, control, confirmation, *terms)


class _ForegroundExchange:
    """One in-flight request. The reader cursor can precede the creator's decision."""

    def __init__(self, state, resources, binding, scope):
        consumed = state._confirmation
        _issuer_check(type(scope) is _ForegroundScope and type(consumed) is _ConsumedEvidence)
        _issuer_check(scope.version is binding.version and scope.control is resources.control_identity)
        _issuer_check(scope.confirmation is consumed and consumed.receipt is state._receipt)
        _issuer_check(consumed.sequence <= _U64_MAX - 4 and consumed.endpoint == state._endpoint)
        _issuer_check(consumed.fence == state._current["send_fence_sha256"])
        # S keeps every original limit through creator adoption, including the confirmed step's callback cutoff.
        self.short = min(_positive_ns(state._lease_deadline()), _positive_ns(state._approval.deadline_boottime_ns),
                         _positive_ns(state._cutoff))
        self.scope, self.state = scope, state
        self.quiet = min(_positive_ns(scope.quiet_ns), 250 * _NS_PER_MS)
        self.cleanup = min(_positive_ns(scope.cleanup_ns), _CALLBACK_NS)
        self.custody_end = min(_positive_ns(scope.custody_end_ns), _positive_ns(scope.shutdown_ns))
        self.common = {key: state._grant[key] for key in (*_LINEAGE, "boot_id", "invocation_sha256")}
        self.common.update(foreground_scope_sha256=_nonzero_hash(scope.scope_sha256),
                           confirmation_sha256=_nonzero_hash(consumed.confirmation_sha256))
        self.issuer_digest = consumed.confirmation_sha256
        self.sequence = consumed.sequence
        self.candidate = self.active_end = self.adoption = self.terminal = None
        self.expected = self.staged = self.seal = self.completion = None
        self.sent_ns = self.received_ns = 0
        self.previous = None

    def deadline(self):
        if self.terminal is not None:
            return self.terminal.cleanup_cutoff_ns
        return min(self.custody_end, self.active_end if self.adoption is not None else self.short)

    def sample(self, read_end=None):
        now = _positive_ns(_boottime())
        end = self.deadline() if read_end is None else min(self.deadline(), read_end)
        _issuer_check(self.state._observed_at <= now < end and not self.state.stop.is_set())
        self.state._observed_at = now
        return now

    def reserve(self, outgoing, incoming):
        _issuer_check(self.expected is None and self.staged is None)
        self.sent_ns = self.sample()
        extra = ({"client_data_retirement_sha256": _nonzero_hash(self.scope.client_retirement_sha256)}
                 if outgoing is _READY else {_CANDIDATE: _nonzero_hash(self.candidate)})
        raw = _exchange_packet(outgoing, {
            **self.common, **dict(outgoing.labels), "version": 1, "previous_sha256": self.issuer_digest,
            "state_sequence": self.sequence, "observed_boottime_ns": self.sent_ns, **extra,
        })
        self.previous = _decode_wire(outgoing, raw)[outgoing.commitment]
        self.expected = incoming
        return raw

    def _validate(self, layout, raw, now, previous):
        record = _decode_wire(layout, raw)
        _issuer_check(record is not None and all(record[k] == v for k, v in self.common.items()))
        _issuer_check(record["state_sequence"] == self.sequence + 1 and record["previous_sha256"] == previous)
        _issuer_check(self.state._issuer_at <= record["observed_boottime_ns"] <= now)
        _issuer_check(all(v != _NO_FENCE for k, v in record.items()
                          if k.endswith("_sha256") and k != "retired_send_fence_sha256"))
        if self.candidate is not None:
            _issuer_check(record[_CANDIDATE] == self.candidate)
        return record

    def stage(self, raw, read_end=None):
        now = self.sample(read_end)
        if self.candidate is None and _decode_wire(_STOP, raw) is not None:
            self.state.accept_packet(raw, now)
            return
        if self.candidate is not None and _decode_wire(_FOREGROUND_STOP, raw) is not None:
            stopped = self._validate(_FOREGROUND_STOP, raw, now, self.issuer_digest)
            _issuer_check(stopped["retired_send_fence_sha256"] == _NO_FENCE)
            self.state.phase = _ControlPhase.STOPPED
            self.state.stop.set()
            return
        layout = self.expected
        _issuer_check(layout is not None and self.staged is None)
        record = self._validate(layout, raw, now, self.previous)
        stamp = record["observed_boottime_ns"]
        _issuer_check(self.sent_ns <= stamp)
        if layout is _COMMIT:
            end = _bounded_end(stamp, self.scope.active_max_ns, self.scope.active_end_ns)
            _issuer_check(self.short < record["active_cutoff_boottime_ns"] <= end)
            self.candidate = record[_CANDIDATE]
        self.state._issuer_at = stamp
        self.received_ns, self.staged = now, record
        self.issuer_digest = record[layout.commitment]
        self.sequence += 1

    def accept(self, record):
        _issuer_check(record is self.staged and self.expected is not None)
        now = self.sample()
        _issuer_check(self.received_ns <= now)
        if self.expected is _COMMIT:
            self.active_end = record["active_cutoff_boottime_ns"]
        if self.expected is _ACTIVATED:
            self.adoption = _ForegroundAdoption(now, self.short, self.active_end)
        self.expected = self.staged = None

    def await_terminal(self):
        _issuer_check(self.adoption is not None and self.expected is None)
        self.previous = self.issuer_digest
        self.expected, self.sent_ns = _TERMINAL, self.adoption.adopted_ns

    def observe(self, seal):
        record = self.staged
        _issuer_check(self.expected is _TERMINAL and record is not None and self.completion is None)
        _issuer_check(type(seal) is _TerminalSeal and seal.scope is self.scope and seal.activation is self.adoption)
        _issuer_check(seal.candidate_sha256 == self.candidate and seal.activated_sha256 == self.previous)
        _issuer_check(seal.evidence_sha256 == record["terminal_evidence_sha256"])
        _issuer_check(seal.retirement_sha256 == record[_RETIREMENT] and seal.finalizer is not None)
        result = seal.completion
        _issuer_check(type(result) is _TerminalCompletion and type(result.status) is str)
        _issuer_check(result.status == record["terminal_kind"] and _opaque_id(result.completion_id))
        keys = ("attempt_id", "approval_sha256", "invocation_sha256", "workspace_id", "seat_id",
                "foreground_generation", "boot_id", "resume_epoch")
        _issuer_check(all(type(getattr(result, key)) is str and getattr(result, key) == self.state._grant[key]
                          for key in keys))
        completed = _positive_ns(result.completed_at_boottime_ns)
        _issuer_check(self.adoption.adopted_ns < completed <= record["observed_boottime_ns"] <= self.sample())
        _issuer_check(_nonzero_hash(result.terminal_commitment) == _terminal_digest(result))
        self.seal, self.completion = seal, result
        return result

    def confirm(self, completion, floor):
        _issuer_check(self.terminal is None and self.completion is completion and self.seal is not None)
        now = self.sample()
        _issuer_check(completion.completed_at_boottime_ns <= _positive_ns(floor) <= now)
        cutoff = _bounded_end(now, self.cleanup, self.custody_end)
        _issuer_check(now < cutoff)
        self.terminal = _TerminalAdoption(now, cutoff)
        return self.terminal


class _RemoteEntryCurrentness:
    """Only the monitor reads control; only the creator sends challenges or retires custody."""

    __slots__ = (
        "_native", "_resources", "_custody", "_state", "_condition", "_pid", "_creator",
        "_monitor", "_started", "_active", "_closing", "_close_deadline", "_closed",
        "_start_uncertain", "_interruption", "_first_interruption", "_inspection", "_guarded_data", "_data_disposition",
        "_retiring_data", "_normal_retirement", "_data_exported", "_retired_receipt",
        "_binding", "_foreground", "_parent_begun", "_settling", "_start_attempted", "_returned",
        "_phase_wake", "_orderly", "_ack", "_cancel", "_latch_unknown", "_read_end", "_cleanup_end",
        "_record", "_clock_floor", "_creator_retirement",
    )

    def __init__(self, native: _ControlNative, resources: _ControlResources,
                 custody: _ReceiveCustody, state: _CurrentnessState, *, guarded_data: bool = False, binding=None):
        self._native, self._resources, self._custody, self._state = native, resources, custody, state
        self._condition = Condition()
        # Competing procfs opens must not reuse a descriptor before close readback.
        self._inspection = Lock()
        self._binding = binding
        self._foreground = self._retired_receipt = self._creator_retirement = None
        self._orderly = self._ack = self._cancel = self._latch_unknown = False
        # Notifications published and not yet consumed: one eventfd read can drain several.
        self._phase_wake = 0
        self._read_end = None  # Monitor-only: the absolute end of the current quiet read.
        self._cleanup_end = 0  # The first cleanup's absolute end, frozen once.
        self._clock_floor = 0  # Creator-only: the cleanup clock's lower bound; None once a sample was lost
        self._parent_begun = self._settling = self._start_attempted = self._returned = False
        self._guarded_data = guarded_data
        self._data_disposition = _DataDisposition.LIVE
        self._retiring_data = self._normal_retirement = self._data_exported = False
        self._pid, self._creator = os.getpid(), current_thread()
        self._started = self._active = self._closing = self._closed = False
        self._start_uncertain = False
        self._interruption: BaseException | None = None
        self._first_interruption: BaseException | None = None  # Written once; never replaced or cleared
        # R5: guards only the write-once first record, so recording never waits behind the condition.
        self._record = Lock()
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
        if self._retiring_data or self._data_disposition is not _DataDisposition.LIVE or not resources.wake.live():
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
                self._normal_retirement and self._retired_receipt is self._state._receipt
                and self._state._live(_boottime())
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
        if self._data_disposition is not _DataDisposition.VOID:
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
            # The local cleanup window starts once, here, before any eligibility or condition work can block: waiting
            # for the condition consumes it and never restarts it. R15: an entry before the retained observation, or
            # outside the clock's range, is a lost window like any later regressed sample.
            entry = self._observed_sample()
            if entry is None:
                return self._lose_data_custody()
            end = entry + _CALLBACK_NS
            # R16: currentness starts the close's monotonic chain from the checked entry, never from zero: a regressed
            # currentness sample withholds normal retirement for this close, and the socket close stays safe disposal.
            eligible = normal_receipt is not None and self._normal_close_current(normal_receipt, entry)
            with self._condition:
                if normal_receipt is None:
                    end = self._freeze_cleanup(end)
                # The wait and every eligibility check keep the earliest retained cutoff before adoption. The local
                # close window stays: a late close is still safe disposal, only never a normal retirement.
                limit = self._pre_adoption_limit() if self._foreground is None else self._state._lease_deadline()
            # A fresh clock after the condition wait: what is left of the original window, never a stale remainder.
            # R11: a sample before the entry or the retained observation sizes no wait; it is a lost window.
            now = self._observed_sample(entry)
            if now is None:
                return self._lose_data_custody()
            timeout = max(0, min(end, limit) - now) / 1_000_000_000
            if not self._inspection.acquire(timeout=timeout):
                return self._lose_data_custody()
            try:
                if not self._is_creator():
                    return False
                # Only the clock is read under inspection: the condition was snapshotted before and is rechecked after
                # release, so no wait or callback can hold inspection and make this cutoff check stale.
                closed, now, decided = self._inspected_close(eligible, end, limit, now)
            finally:
                self._inspection.release()
            self._credit_normal_close(eligible and decided, closed, normal_receipt, now, limit)
            if not closed:
                return self._lose_data_custody()
            return closed
        except BaseException as interruption:
            self._close_data_interrupted(interruption)
            interruption.__suppress_context__ = True
            raise
        finally:
            if self._is_creator():
                self._retiring_data = False

    def _close_data_interrupted(self, interruption):
        # Called only from _close_data's handler, while `interruption` is the exception being handled.
        if self._is_creator():
            # R9: recorded at catch time, before the disposal below can wait on the condition while the reader
            # records a later interruption. Ordinary Exceptions are not recorded.
            self._note_first(interruption)
        with suppress(BaseException):
            if self._is_creator():
                self._lose_data_custody()
        if self._is_creator() and not isinstance(interruption, Exception):
            _raise_first_interruption(self._first_interruption)

    def _credit_normal_close(self, eligible, closed, receipt, now, limit):
        # The time check follows the currentness check and its condition wait. R11: never from a regressed sample.
        # R12: each decision is at or after the last accepted sample of this close; a lost one credits nothing.
        # R15: after inspection is released, the last sample this close accepted is published as the retained
        # observation, so no later step accepts one before it, even when the decision regressed and credits nothing.
        # The later sample, its publication and the credit are all under the condition that reads them.
        with self._condition:
            self._state._observed_at = max(self._state._observed_at, now)
            if eligible and closed and self._normal_close_current(receipt, now):
                later = self._observed_sample(now)
                if later is not None:
                    self._state._observed_at = later
                    # Staged by the first credit only: a consumed report right is never restaged.
                    first = later < limit and not self._normal_retirement
                    retirement = self._creator_record(receipt, limit) if first else None
                    if retirement is not None:
                        self._normal_retirement = True
                        self._retired_receipt = receipt
                        self._creator_retirement = retirement

    def _creator_record(self, receipt, cutoff):
        # Called under the condition at the guarded close's first credit, which precedes adoption, so cutoff is the
        # close's _pre_adoption_limit. Only the retained accepted grant and the exact accepted CONSUMED evidence
        # enter it; a record that cannot be formed credits nothing.
        state = self._state
        confirmation, grant = state._confirmation, state._grant
        if type(confirmation) is not _ConsumedEvidence or confirmation.receipt is not receipt:
            return None
        current = state._current or {}
        if confirmation.endpoint != state._endpoint or confirmation.fence != current.get("send_fence_sha256"):
            return None
        fields = {name: grant[name] for name in _BOOTSTRAP_GRANT.fields}
        if _commitment(_BOOTSTRAP_GRANT.domain, _BOOTSTRAP_GRANT.fields, fields) != grant["grant_sha256"]:
            return None
        return _CreatorRetirement(confirmation, (*fields.values(), grant["grant_sha256"]), cutoff)

    def _freeze_cleanup(self, end):
        with self._condition:
            # Frozen at the first cleanup: a later one can only shorten it, never restart or extend it.
            self._cleanup_end = min(self._cleanup_end or end, _positive_ns(end))
            return self._cleanup_end

    def _inspected_close(self, eligible, end, limit, floor):
        # Publish unsafe custody before the reader can take another descriptor snapshot. R12: returns the last accepted
        # sample with the outcome; it stays local, so inspection never waits to publish it. R15: a regressed decision
        # keeps the sample accepted before it, and reports separately that it decided nothing.
        closed = decided = False
        try:
            now = self._observed_sample(floor)
            if _remaining_poll_ms(now, end) is not None:
                closed, decision = self._finish_data_close(eligible, limit, now)
                decided, now = decision is not None, decision or now
            return closed, now or floor, decided
        finally:
            if not closed and self._is_creator() and self._data_disposition is not _DataDisposition.VOID:
                self._data_disposition = _DataDisposition.UNKNOWN
                self._custody.quarantine()

    def _normal_close_current(self, receipt: _EntryTransferReceipt, floor=0) -> bool:
        with self._condition:
            now = _boottime()
            return (
                self._state.phase is _ControlPhase.CONFIRMED and self._state._confirmed_reported
                and receipt is self._state._receipt and type(now) is int and now >= floor and self._state._live(now)
            )

    def _close_data_socket(self) -> bool:
        resources = self._resources
        if not _pinned_socket(resources.data, resources.data_pin):
            return False
        self._require_creator()
        _close_adopted(resources.data, resources.data_pin.number, self._custody, verify_owner=self._require_creator)
        self._require_creator()
        if self._custody.quarantined:
            return False
        self._data_disposition = _DataDisposition.SOCKET_CLOSED
        return True

    def _close_data_peer(self) -> bool:
        self._retire_pin(self._resources.data_peer)
        self._require_creator()
        if self._custody.quarantined:
            return False
        self._data_disposition = _DataDisposition.VOID
        return True

    def _finish_data_close(self, eligible: bool, limit: int, floor: int) -> tuple[bool, int | None]:
        if self._custody.quarantined or not self._close_data_socket():
            return False, floor
        if not eligible:
            return True, floor
        # A late peer retirement is never performed from the earlier eligibility snapshot: past the retained limit the
        # socket close alone is the safe local disposal. R12: so is a decision sample before the accepted one.
        now = self._observed_sample(floor)
        if now is None or now >= limit:
            return True, now
        return self._close_data_peer(), now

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
        if self._binding is not None:
            self._state._observed_at = self._binding.check(self._state._lease_deadline())
            _issuer_check(self._binding.bound and self._binding.wake is self._resources.wake)
        self._start_attempted = self._start_uncertain = True
        try:
            self._monitor.start()
        except Exception:
            self._custody.quarantine()
            return False
        except BaseException as interruption:
            self._custody.quarantine()
            self._note_first(interruption)  # R9: at catch time; the reader may already be running
            interruption.__suppress_context__ = True
            raise
        self._require_creator()
        self._start_uncertain = False
        with self._condition:
            return self._await(lambda: self._started, self._state._lease_deadline())

    def _await(self, finished, deadline: int) -> bool:
        while not self._state.stop.is_set():
            # R11: creator-only, under the condition: a regressed sample ends the wait instead of lengthening it.
            remaining = _remaining_poll_ms(self._creator_observation(), deadline)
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
        if self._foreground is not None:
            return self._foreground.deadline()
        return self._pre_adoption_limit()

    def _pre_adoption_limit(self) -> int:
        # Before foreground adoption every wait keeps the earliest of lease, approval and each original step's
        # callback cutoff. A finished step is not a reset: its cutoff still holds through creator adoption.
        limit = min(self._state._lease_deadline(), _positive_ns(self._state._approval.deadline_boottime_ns))
        if self._state._cutoff:
            limit = min(limit, _positive_ns(self._state._cutoff))
        return limit

    def _monitor_step(self) -> bool:
        window = self._monitor_window()
        if window is None:
            return False
        floor, deadline, read_end = window
        if not self._monitor_pins_live():
            return False
        if self._binding is not None and not self._closing:
            self._binding.current()
        if read_end is not None:
            with self._condition:
                if self._state.stop.is_set():
                    return False
                # Pre-poll checks that reach the read end are late.
                _issuer_check(self._foreground.sample(read_end) >= floor)
        # R11: one final sample sizes both the timeout and the reserve window. R12: taken under the condition and
        # retained as the observation, so no decision after the poll can accept an earlier time.
        with self._condition:
            now = self._observed_sample(floor)
            timeout_ms = _remaining_poll_ms(now, deadline)
            if timeout_ms is None:
                return False
            self._state._observed_at = now
        if read_end is not None:
            # The read's end stays the strict post-poll bound; poll a local reserve inside what remains of it so
            # that a healthy timeout returns before it: 20% of the remaining window, at most 50 ms, floored to ms.
            window = read_end - now
            timeout_ms = max(0, window - min(window // 5, _QUIET_RESERVE_NS)) // _NS_PER_MS
        ready = self._native.poll_once(self._watch(), timeout_ms)
        if ready is None or not self._monitor_pins_live():
            return False
        return self._handle_ready(ready)

    def _monitor_window(self) -> tuple[int, int, int | None] | None:
        # The step's opening, under one condition hold: its floor, deadline and quiet read end, or None to end the step.
        with self._condition:
            if self._state.stop.is_set() and not self._closing:
                return None
            deadline = self._monitor_deadline()
            read_end = None
            # R11: each sample sizing this step's wait is at or after the retained observation and the step's earlier
            # samples. A regressed one ends the step as an expiry would: no observation, and no wait.
            floor = 0
            if self._foreground is not None and not self._closing:
                # The quiet read starts before the first observation that can block, so no check extends it.
                floor = self._observed_sample()
                if floor is None:
                    return None
                deadline = read_end = _bounded_end(floor, self._foreground.quiet, deadline)
            self._read_end = read_end
            floor = self._observed_sample(floor)
            if _remaining_poll_ms(floor, deadline) is None:
                return None  # Already expired: no observation, and no wait.
            return floor, deadline, read_end

    def _handle_ready(self, ready: tuple[int, ...]) -> bool:
        control, peer, wake = ready
        if self._binding is not None:
            return self._installed_ready(control, peer, wake)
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
            if self._foreground is not None:
                self._foreground.stage(packet.payload, self._read_end)
                self._condition.notify_all()
                return not self._state.stop.is_set()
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
        except OrdinaryInstalledClientRefused:
            if self._is_monitor():
                with self._condition:
                    self._refuse()
        except Exception:
            if self._is_monitor():
                self._custody.quarantine()
        except BaseException as interruption:
            if self._is_monitor():
                self._custody.quarantine()
                self._note_interruption(interruption)
            raise
        finally:
            if self._is_monitor():
                self._monitor_exit()

    def _monitor_exit(self) -> None:
        with self._condition:
            if not self._closing or (self._orderly and not self._ack):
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
            if self._binding is not None:
                _issuer_check(self._parent_begun)
                self._live_binding()
            result = self._exchange(approval, receipt)
            if self._binding is not None:
                self._live_binding()
            accepted = result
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

    def _note_interruption(self, interruption: BaseException) -> None:
        # R4: the first control interruption survives by identity; a later one never replaces it. The record of
        # the first is separate from the monitor's hand-off slot, so nothing that refills that slot can reorder it.
        # R6: it is written before the condition wait, so a creator holding the condition cannot record later first.
        self._note_first(interruption)
        with self._condition:
            if self._interruption is None:
                self._interruption = interruption

    def _note_first(self, interruption: BaseException | None) -> None:
        # R5: one chronological record across the monitor and every creator cleanup path. Each path offers its
        # interruption when it is caught, so an earlier record is never displaced by a later one.
        if interruption is None or isinstance(interruption, Exception):
            return
        with self._record:
            if self._first_interruption is None:
                self._first_interruption = interruption

    def _raise_caught(self, cleanup: _IssuerCleanup) -> None:
        # R6: an interruption caught by this call is raised as the chronological first record, never dropped.
        if cleanup.interrupted is not None:
            _raise_first_interruption(self._first_interruption, cleanup.interrupted)

    def _raise_monitor_interruption(self) -> None:
        interruption, self._interruption = self._interruption, None
        if interruption is not None:
            # R8: a hand-off never displaces an earlier chronological record.
            _raise_first_interruption(self._first_interruption, interruption)

    def require_current(self, approval: _EntryApproval, /) -> None:
        self._run(approval, None)

    def confirm_transfer(self, approval: _EntryApproval, receipt: _EntryTransferReceipt, /) -> None:
        self._require_creator()
        if type(receipt) is not _EntryTransferReceipt:
            with self._condition:
                self._refuse()
            raise OrdinaryInstalledClientRefused() from None
        self._run(approval, receipt)

    def _live_binding(self):
        self._require_creator()
        _issuer_check(self._binding is not None and not self._custody.quarantined)
        self._binding.current()
        self._require_creator()
        _issuer_check(not self._state.stop.is_set() and not self._closing)

    def begin_parent(self):
        self._require_creator()
        begun, self._parent_begun = self._parent_begun, True
        try:
            _issuer_check(not begun and not self._active and self._started and self._guarded_data)
            self._live_binding()
            with self._condition:
                _issuer_check(self._state.phase is _ControlPhase.READY and self._state._live(_boottime()))
        except BaseException:
            if self._is_creator():
                with self._condition:
                    self._refuse()
            raise

    def _advance(self, operation, *args):
        self._require_creator()
        with self._condition:
            self._raise_monitor_interruption()
            if self._active or self._closing or not self._parent_begun or not self._normal_retirement:
                self._refuse()
                raise OrdinaryInstalledClientRefused()
            self._active = True
        try:
            self._live_binding()
            _issuer_check(self._data_disposition is _DataDisposition.VOID)
            result = operation(*args)
            self._live_binding()
            return result
        except BaseException:
            if self._is_creator():
                with self._condition:
                    self._refuse()
            raise
        finally:
            if self._is_creator():
                with self._condition:
                    self._active = False

    def _check_receipt(self, receipt, invocation):
        _issuer_check(type(receipt) is _EntryTransferReceipt and receipt is self._state._receipt)
        _issuer_check(_digest(invocation) and invocation == self._state._grant["invocation_sha256"])
        _issuer_check(self._state._confirmed_reported and self._state.phase is _ControlPhase.CONFIRMED)

    def _check_control(self):
        self._live_binding()
        with self._condition:
            deadline = self._monitor_deadline()
            # R10: a regressed sample cannot lengthen the inspection wait. R11: an accepted one is an observation.
            remaining = _positive_ns(deadline) - _positive_ns(self._creator_observation())
        _issuer_check(remaining > 0 and self._inspection.acquire(timeout=min(remaining, _CALLBACK_NS) / 1e9))
        try:
            self._require_creator()
            _issuer_check(self._control_current() and self._resources.wake.live())
        finally:
            self._inspection.release()
        self._live_binding()

    def _reply(self, outgoing, incoming):
        phase = self._foreground
        self._check_control()
        with self._condition:
            raw = phase.reserve(outgoing, incoming)
        self._live_binding()
        _issuer_check(self._native.send_record(self._resources.control_pin.number, raw) is True)
        self._live_binding()
        with self._condition:
            phase.sample()
            _issuer_check(self._await(lambda: phase.staged is not None, phase.deadline()))
            record = phase.staged
        _issuer_check(self._binding.owner.corroborate(phase.scope, raw, record.copy()) is True)
        self._check_control()
        with self._condition:
            self._decision_current()
            phase.accept(record)

    def _decision_current(self):
        # The last currentness check sampled the latch before its owner call; commit only on a fresh clear one.
        binding = self._binding
        _issuer_check(not self._cancelled() and not self._state.stop.is_set())
        _issuer_check(binding.owner.version is binding.version and binding.owner.expectation is binding.expectation)

    def _notify_phase(self):
        with self._condition:
            self._phase_wake += 1
        self._require_creator()
        _issuer_check(self._resources.wake.live() and self._native.wake_once(self._resources.wake.number) is True)

    def adopt_foreground(self, receipt, /, *, invocation_sha256):
        return self._advance(self._adopt, receipt, invocation_sha256)

    def _adopt(self, receipt, invocation):
        self._check_receipt(receipt, invocation)
        _issuer_check(self._foreground is None and self._retired_receipt is receipt)
        with self._condition:
            # The single report right: taken once here and never restored, whatever the owner answers.
            retirement, self._creator_retirement = self._creator_retirement, None
        confirmation = self._state._confirmation
        _issuer_check(type(retirement) is _CreatorRetirement and retirement.confirmation is confirmation)
        _issuer_check(type(confirmation) is _ConsumedEvidence and confirmation.receipt is receipt)
        scope = _retained_foreground(self._binding, self._resources, confirmation, retirement)
        self._check_control()
        with self._condition:
            phase = _ForegroundExchange(self._state, self._resources, self._binding, scope)
            phase.sample()
            self._foreground = phase
        for outgoing, incoming in ((_READY, _COMMIT), (_ACCEPT, _OFFER), (_ACK, _ACTIVATED)):
            self._reply(outgoing, incoming)
        self._notify_phase()
        with self._condition:
            activation = phase.issuer_digest
        _issuer_check(self._binding.owner.adopted(scope, phase.adoption, activation) is True)
        self._live_binding()
        with self._condition:
            phase.sample()
            phase.await_terminal()
        return phase.adoption

    def observe_terminal(self, receipt, /, *, invocation_sha256):
        return self._advance(self._observe, receipt, invocation_sha256)

    def _observe(self, receipt, invocation):
        self._check_receipt(receipt, invocation)
        phase = self._foreground
        with self._condition:
            _issuer_check(phase is not None and phase.adoption is not None and phase.completion is None)
            _issuer_check(self._await(lambda: phase.staged is not None, phase.deadline()))
            phase.sample()
        seal = self._binding.owner.terminal_seal(phase.scope, phase.adoption)
        self._check_control()
        with self._condition:
            return phase.observe(seal)

    def confirm_terminal(self, completion, /, *, observed_floor_ns):
        return self._advance(self._confirm, completion, observed_floor_ns)

    def _confirm(self, completion, observed):
        phase = self._foreground
        _issuer_check(phase is not None and phase.completion is completion and phase.seal is not None)
        _issuer_check(phase.terminal is None and self._binding.owner.terminal_seal(
            phase.scope, phase.adoption,
        ) is phase.seal)
        self._check_control()
        # The E5 join requires the original finalizer evidence at the decision itself, so it is read again after
        # the last currentness check. The owner call stays outside the condition.
        _issuer_check(self._binding.owner.terminal_seal(phase.scope, phase.adoption) is phase.seal)
        with self._condition:
            self._decision_current()
            adoption = phase.confirm(completion, observed)
        self._notify_phase()
        return adoption

    def _closing_ready(self, control, wake):
        # Called only from _installed_ready, under the condition, once shutdown has begun.
        # A record this step validated and staged is the TERMINAL the creator confirmed before shutdown
        # began (a later record cannot stage over it); it still owes the orderly acknowledgement.
        phase = self._foreground
        confirmed = bool(control) and phase is not None and phase.terminal is not None
        if wake and self._orderly and (confirmed or not control):
            phase.sample()
            self._ack = True
            return False
        # A quiet poll that began before shutdown keeps waiting, within the close cutoff, for the wake.
        return self._orderly and (confirmed or not (wake or control))

    def _installed_ready(self, control, peer, wake):
        binding = self._binding
        if wake and (wake != select.POLLIN or not self._resources.wake.live()
                     or self._native.drain_wake(self._resources.wake.number) is not True):
            self._custody.quarantine()
            return False
        cancelled = self._cancelled()
        if control & select.POLLIN and not self._monitor_record():
            return False
        if peer or control not in (0, select.POLLIN):
            return False
        if not cancelled:
            binding.current()
            cancelled = self._cancelled()
        with self._condition:
            if cancelled or self._state.stop.is_set():
                return False
            if self._closing:
                return self._closing_ready(control, wake)
            if wake:
                _issuer_check(self._phase_wake > 0)
                self._phase_wake -= 1
            if self._foreground is not None:
                self._foreground.sample(self._read_end)
            else:
                _issuer_check(self._state._live(_boottime()))
            return True

    def _cancelled(self):
        try:
            status = self._binding.sample_latch()
        except BaseException:
            self._latch_unknown = True
            raise
        if status:
            self._cancel = True
            self._state.stop.set()
        return self._cancel

    def _cleanup_cutoff(self, start):
        # R5: the window runs from the settlement's entry sample, taken before any condition wait, so contention
        # consumes it and never restarts it. The monitor advances the observation under the condition, so the
        # monotonic check takes a fresh sample under it too.
        # R10: both samples become the clock's lower bound for the join and final samples. The frozen terminal
        # cutoff takes no fresh sample, so its entry sample is the bound. R11: the entry was already checked against
        # the bound kept so far, and a bound lost before or at entry stays lost: neither is reset here.
        with self._condition:
            phase = self._foreground
            if phase is not None and phase.terminal is not None:
                return phase.terminal.cleanup_cutoff_ns
            floor = self._clock_bound()
            now = _positive_ns(_boottime())
            _issuer_check(_positive_ns(start) <= now and now >= self._state._observed_at)
            self._clock_accept(floor, now)
            if phase is not None:
                return _bounded_end(start, phase.cleanup, phase.deadline())
            limit = self._monitor_deadline()
            if self._cleanup_end:
                limit = min(limit, self._cleanup_end)  # Never restart the first cleanup's 500 ms ceiling.
            return _bounded_end(start, _CALLBACK_NS, limit)

    def _clock_bound(self):
        # R10: read before the next sample, so a monitor observation published after it cannot race it. The bound
        # stays lost until the sample is accepted, so a missing or regressed sample admits no later one.
        floor, self._clock_floor = self._clock_floor, None
        return None if floor is None else max(floor, self._state._observed_at)

    def _clock_accept(self, floor, now):
        if floor is None or type(now) is not int or not 0 < floor <= now <= _U64_MAX:
            return None
        self._clock_floor = now
        return now

    def _entry_sample(self):
        # R11: a cleanup entry is checked against the bound kept so far. A regressed entry keeps its own (shorter)
        # window and disposal, but loses the bound, so it grants no join wait and no final sample.
        floor = self._clock_bound()
        start = _boottime()
        self._clock_accept(floor, start)
        return start

    def _observed_sample(self, floor=0):
        # R11: for wait sizing on any thread: the retained observation is read before the sample, so an
        # observation published after it cannot race it. A regressed or invalid sample is None and sizes no wait.
        floor = max(floor, self._state._observed_at)
        now = _boottime()
        return now if type(now) is int and 0 < floor <= now <= _U64_MAX else None

    def _creator_observation(self):
        # R11, creator under the condition: an accepted sample is published as the retained observation, so every
        # later foreground step (reserve, accept, adopt, observe, confirm) is bounded by it too.
        now = self._clock_accept(self._clock_bound(), _boottime())
        if now is not None:
            self._state._observed_at = now
        return now

    def _boundary(self):
        phase = self._foreground
        if not phase or not phase.terminal or self._state.stop.is_set() or self._custody.quarantined:
            return False, False
        self._check_control()
        proof = self._binding.owner.final_boundary(phase.seal)
        _issuer_check(type(proof) is tuple and len(proof) == 2)
        writer, reader = proof
        self._live_binding()
        with self._condition:
            floor = self._clock_bound()
            _issuer_check(self._clock_accept(floor, phase.sample()) is not None)
        return writer is True, reader is True

    def _start_shutdown(self, orderly):
        self._require_creator()
        with self._condition:
            self._closing = True
            self._orderly = orderly and not self._state.stop.is_set()
            if not self._orderly:
                self._state.stop.set()
            self._condition.notify_all()

    def _dispose(self, errors):
        # A lost start or join cannot exclude concurrent access to any descriptor.
        quiescent = joined = False
        with errors:
            quiescent = self._quiesce_reader() is True
            joined = quiescent and self._started
        self._require_creator()
        if not quiescent or joined is not self._start_attempted or (self._returned and not joined):
            self._custody.quarantine()
            return False, False
        with errors:
            self._finish_guarded_data()
        self._require_creator()
        unbound = False
        with errors:
            unbound = self._binding.detach(self._resources.wake, self._close_deadline)
            self._require_creator()
            self._retire_pin(self._resources.wake)
        with errors:
            self._require_creator()
            self._close_control()
        with errors:
            self._require_creator()
            self._retire_pin(self._resources.control_peer)
        self._require_creator()
        if errors.failed or self._data_disposition is not _DataDisposition.VOID:
            self._custody.quarantine()
        return joined, unbound

    def _check_final_boundary(self, checks):
        if self._binding is None:
            return
        with checks:
            self._cancelled()
        phase = self._foreground
        if phase is not None and phase.terminal is not None:
            with checks:
                self._binding.current()
                _issuer_check(self._binding.owner.terminal_seal(phase.scope, phase.adoption) is phase.seal)
                self._binding.current()
                _issuer_check(self._ack and not self._state.stop.is_set())

    def _final_sample(self):
        floor = self._clock_bound()
        now = self._clock_accept(floor, _boottime())
        _issuer_check(now is not None and now < self._close_deadline)
        return now

    def settle_entry(self):
        self._require_creator()
        # R5: the settlement's cleanup window starts here, before the first condition wait. R6: the sample is inside
        # the cleanup trap, so an interruption there is recorded when caught and deferred, and a missing sample
        # leaves an expired window (or the frozen terminal cutoff), never a fresh one.
        # R7: the whole entry after creator authentication is inside the handling below, its blocking condition step
        # included, so an interruption anywhere reaches the chronological record and fails closed. Only a busy
        # refusal keeps the original unquarantined refusal.
        checks = _IssuerCleanup(self._note_first)
        busy = False
        try:
            start = 0
            with checks:
                start = self._entry_sample()
            with self._condition:
                busy = self._settling or self._closing or self._active or self._retiring_data
                if busy:
                    self._refuse()
                else:
                    self._settling = True
            if busy:
                self._raise_caught(checks)
                raise OrdinaryInstalledClientCloseUncertain()
            result = self._settle(start, checks)
            _check_settlement(result, self._start_attempted)
            _issuer_check(self._closed and not self._custody.quarantined)
            return result
        except BaseException as error:
            if self._is_creator() and not busy:
                self._hold_interrupted_entry()
            if self._is_creator() and not isinstance(error, Exception):
                self._note_first(error)
                _raise_first_interruption(self._first_interruption, error)
            self._raise_caught(checks)  # R8: an ordinary failure never drops an interruption this call caught
            if isinstance(error, (OrdinaryInstalledClientCloseUncertain, OrdinaryInstalledClientTerminalUncertain)):
                raise
            raise OrdinaryInstalledClientCloseUncertain() from None

    def _hold_interrupted_entry(self):
        self._settling = True  # Creator-only: an interrupted entry is never retried with a fresh window.
        if not self._closed:
            self._custody.quarantine()

    def _settle(self, start, checks):
        # An interruption handed off before settlement precedes anything settlement catches.
        self._note_first(self._interruption)
        disposal = _IssuerCleanup(self._note_first)
        writer = reader = joined = unbound = False
        final = None
        self._close_deadline = 1  # An invalid sample cannot extend the original budget.
        with checks:
            self._close_deadline = self._cleanup_cutoff(start)
        if self._binding is not None:
            with checks:
                self._cancelled()
                writer, reader = self._boundary()
        self._start_shutdown(writer and reader and not checks.failed)
        if self._binding is None:
            # No installed wake writer exists on a standalone bootstrap.
            with disposal:
                _issuer_check(self._quiesce_reader())
                self._finish_guarded_data()
                self._retire_control()
                joined = self._started
        else:
            with disposal:
                joined, unbound = self._dispose(disposal)
        self._require_creator()
        if disposal.failed or self._data_disposition is not _DataDisposition.VOID:
            self._custody.quarantine()
        if not self._custody.quarantined:
            self._closed = True
            _release_process_owner(self)
        self._check_final_boundary(checks)
        with checks:
            final = self._final_sample()
        self._require_creator()
        _raise_first_interruption(self._first_interruption, self._interruption, disposal.interrupted,
                                  checks.interrupted)
        if self._custody.quarantined:
            raise OrdinaryInstalledClientCloseUncertain()
        if (self._latch_unknown or (self._binding is not None and self._binding.latch_lost)
                or (checks.failed and self._foreground and self._foreground.terminal)):
            raise OrdinaryInstalledClientTerminalUncertain()
        return _EntrySettlement(self._data_disposition, writer, reader, self._ack, joined,
                                unbound, unbound, True, True, True, self._cancel, final)

    def _close_control(self):
        resources = self._resources
        _issuer_check(_pinned_socket(resources.control, resources.control_pin))
        self._require_creator()
        _close_adopted(resources.control, resources.control_pin.number, self._custody,
                       verify_owner=self._require_creator)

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
        elif self._start_attempted:
            return False
        self._require_creator()
        if self._monitor.is_alive() is not False:
            self._custody.quarantine()
            return False
        return True

    def _finish_guarded_data(self) -> None:
        if self._data_disposition is _DataDisposition.VOID:
            return
        if self._data_disposition is _DataDisposition.LIVE:
            if self._parent_begun or self._data_exported or self._custody.quarantined:
                self._lose_data_custody()
                return
            if not self._close_data_socket():
                self._lose_data_custody()
                return
        if self._data_disposition is not _DataDisposition.SOCKET_CLOSED or not self._close_data_peer():
            self._lose_data_custody()

    def close(self) -> bool:
        # Standalone control users have no installed bind, creator settlement or terminal authority.
        _issuer_check(self._binding is None)
        self._require_creator()
        # R5: the close window starts before the condition wait, which consumes it. R6: an interruption at the sample
        # is recorded when caught and raised only after the close below, which then has an expired window.
        sample = _IssuerCleanup(self._note_first)
        start = 0
        with sample:
            start = self._entry_sample()
        try:
            closed = self._close(start)
        except Exception:
            self._raise_caught(sample)
            raise
        self._raise_caught(sample)
        return closed

    def _close(self, start) -> bool:
        # R7: the blocking condition step is inside the handling below, so an interruption there is recorded,
        # quarantines the unknown custody and marks the entry used.
        try:
            with self._condition:
                if self._active or self._retiring_data:
                    self._refuse()
                    return False
                if self._closing:
                    return self._closed and not self._custody.quarantined
                if self._settling:  # A lost cleanup entry is never retried with a fresh window.
                    self._refuse()
                    return False
                # R8: the same cutoff as settlement: the earliest retained pre-adoption limit, the frozen first cleanup
                # end and the monotonic check. A missing or invalid sample never extends the original budget.
                deadline = 1
                with suppress(Exception):
                    deadline = self._cleanup_cutoff(start)
                self._closing = True
                self._close_deadline = deadline
                self._state.stop.set()
                self._condition.notify_all()
            if not self._quiesce_reader():
                return False
            if self._guarded_data:
                self._parent_begun = True
                self._finish_guarded_data()
            self._retire_control()
            self._require_creator()
            self._closed = True
            # R8: the final hand-off and release stay inside the handling, so a later interruption there still yields
            # to the chronological record and never quarantines custody that is already closed.
            with self._condition:
                self._raise_monitor_interruption()
            if not self._custody.quarantined:
                _release_process_owner(self)
        except BaseException as interruption:
            if self._is_creator():
                self._hold_interrupted_entry()
                self._note_first(interruption)
                if not isinstance(interruption, Exception):
                    _raise_first_interruption(self._first_interruption)
            interruption.__suppress_context__ = True
            raise
        return not self._custody.quarantined

    def _wake_and_join(self) -> None:
        wake = self._resources.wake
        try:
            if not wake.live() or not self._native.wake_once(wake.number):
                self._custody.quarantine()
        except BaseException as error:
            if not isinstance(error, Exception):
                self._note_first(error)  # R8: ahead of the fallback join, with no condition wait or hand-off slot
            try:
                self._join_monitor()
            except BaseException as joined:
                _raise_first_interruption(error)  # The wake's interruption outranks the join's failure
                if not isinstance(joined, Exception):
                    joined.__cause__ = None  # What `raise joined from None` set
                    joined.__suppress_context__ = True
                    raise
            raise
        self._join_monitor()

    def _join_monitor(self) -> None:
        # R10: a regressed or missing sample grants no further wait, and the final sample then fails.
        floor = self._clock_bound()
        remaining = _remaining_poll_ms(self._clock_accept(floor, _boottime()), self._close_deadline) or 0
        joined = self._monitor.join(remaining / 1000)
        if self._binding is not None:
            _issuer_check(joined is None)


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
    binding: _InstalledBinding | None = None
    deadline: int = 0
    retiring: bool = False

    def retire(self, custody: _ReceiveCustody) -> None:
        if self.retiring:
            custody.quarantine()
            raise OrdinaryInstalledClientCloseUncertain()
        self.retiring = True
        if self.bridge is not None:
            self._settle_bridge(custody)
            return
        if self.binding is None:
            self._retire_resources(custody)
            return
        errors = _IssuerCleanup()
        if self.wake is not None:
            deadline = 1
            with errors:
                now = _positive_ns(_boottime())
                _issuer_check(now >= self.binding.floor)
                deadline = _bounded_end(now, _CALLBACK_NS, self.deadline)
            with errors:
                self.binding.detach(self.wake, deadline)
                _retire_bootstrap_pin(self.wake, custody)
            if errors.failed:
                custody.quarantine()
        with errors:
            self._retire_resources(custody)
        if errors.failed:
            custody.quarantine()
        _raise_first_interruption(errors.interrupted)
        if custody.quarantined:
            raise OrdinaryInstalledClientCloseUncertain()

    def _settle_bridge(self, custody):
        try:
            result = self.bridge.settle_entry()
            _check_settlement(result, self.bridge._start_attempted)
        except BaseException as error:
            if type(self.bridge) is not _RemoteEntryCurrentness or self.bridge._closed is not True:
                custody.quarantine()
            _raise_first_interruption(error)
            if not custody.quarantined and isinstance(error, OrdinaryInstalledClientTerminalUncertain):
                raise
            raise OrdinaryInstalledClientCloseUncertain() from None

    def _retire_resources(self, custody):
        errors = _IssuerCleanup()
        if custody.record is not None:
            with errors:
                custody.record.close_unclaimed()
        if self.data is not None:
            with errors:
                _retire_bootstrap_socket(self.data, self.data_fd, self.data_peer, custody)
        if self.control is not None:
            with errors:
                _retire_bootstrap_socket(self.control, self.control_fd, self.control_peer, custody)
        for peer in (self.control_peer, self.data_peer):
            if peer is not None:
                with errors:
                    _retire_bootstrap_pin(peer.process_pin, custody)
        if self.wake is not None and self.binding is None:
            with errors:
                _retire_bootstrap_pin(self.wake, custody)
        if errors.failed:
            custody.quarantine()
        if not custody.quarantined:
            _release_process_owner(self)
        _raise_first_interruption(errors.interrupted)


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

    __slots__ = ("_expectation", "_native_pidfd", "_custody", "_pid", "_creator", "_active", "_binding")

    def __init__(self, expectation: _IssuerExpectation, native_pidfd: _NativePeerPidfd, /, *, binding=None):
        self._binding = binding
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
            _PROCESS_OWNED = owned = _BootstrapOwned(custody=self._custody, binding=self._binding)
            self._active = True
            return owned

    def _check_candidate(self, owned, candidate) -> None:
        _issuer_check(self._is_creator() and type(candidate) is _BootstrapHandoff and not self._custody.quarantined)
        _issuer_check(type(owned.bridge) is _RemoteEntryCurrentness and candidate.currentness is owned.bridge)
        _issuer_check(owned.bridge._binding is self._binding and owned.bridge._custody is self._custody)

    def _retire_unreturned(self, owned, primary) -> BaseException | None:
        # The failure, if any, is returned as acquire's cleanup error rather than raised, unless it is an interruption
        # with nothing ahead of it (R5): no chronological bridge record and no interrupted primary failure.
        try:
            owned.retire(self._custody)
        except BaseException as error:
            if not isinstance(error, Exception) and self._nothing_ahead(owned, primary):
                self._active = False
                error.__cause__ = None  # What `raise error from None` set
                error.__suppress_context__ = True
                raise
            return error
        return None

    @staticmethod
    def _nothing_ahead(owned, primary) -> bool:
        record = owned.bridge._first_interruption if type(owned.bridge) is _RemoteEntryCurrentness else None
        return all(item is None or isinstance(item, Exception) for item in (record, primary))

    def acquire(self, argv: tuple[str, ...], /) -> _BootstrapHandoff:
        owned = self._claim()
        primary = cleanup = handoff = None
        try:
            if self._binding is not None:
                _issuer_check(argv is self._binding.words and self._binding.owner.expectation is self._expectation)
                self._binding.current()
            candidate = self._assemble(argv, owned)
            self._check_candidate(owned, candidate)
            self._final_checkpoint(owned)
            owned.bridge._returned = True
            handoff = candidate
        except BaseException as error:
            if not self._is_creator() and (
                not isinstance(error, Exception) or isinstance(error, OrdinaryInstalledClientCloseUncertain)
            ):
                # A foreign unwind retires nothing and reads no bridge record, so this failure is due at once.
                error.__cause__ = None  # What `raise primary from None` set
                error.__suppress_context__ = True
                raise
            primary = error
            if type(owned.bridge) is _RemoteEntryCurrentness and self._is_creator():
                owned.bridge._note_first(error)  # Behind anything its monitor recorded first
        finally:
            if self._is_creator():
                if handoff is None:
                    cleanup = self._retire_unreturned(owned, primary)
                self._active = False
        if handoff is None:
            self._raise_unreturned(owned, primary, cleanup)
        _issuer_check(self._is_creator() and handoff is not None)
        return handoff

    def _raise_unreturned(self, owned, primary, cleanup) -> None:
        # R5: a failed acquire reports its bridge's chronological first interruption ahead of the primary failure.
        record = (owned.bridge._first_interruption if self._is_creator()
                  and type(owned.bridge) is _RemoteEntryCurrentness else None)
        _raise_first_interruption(record, primary, cleanup)
        if isinstance(primary, OrdinaryInstalledClientCloseUncertain):
            raise primary from None
        if cleanup is not None and not isinstance(cleanup, OrdinaryInstalledClientTerminalUncertain):
            self._custody.quarantine()
            raise OrdinaryInstalledClientCloseUncertain() from None

    def _final_checkpoint(self, owned):
        # R16: the final checkpoint and the handed-off bridge keep one clock. R17: the owner checks run first, outside
        # the bridge's condition; the sample is then taken, checked against both the checkpoint floor and the bridge's
        # latest observation, and published to both under that condition, so nothing published in between (an owner
        # callback or the bridge's monitor) can be newer than the accepted checkpoint.
        if self._binding is not None:
            bridge, binding = owned.bridge, self._binding
            _issuer_check(self._is_creator() and not self._custody.quarantined)
            binding.current()
            _issuer_check(self._is_creator() and not self._custody.quarantined)
            with bridge._condition:
                now = _positive_ns(_boottime())
                _issuer_check(max(binding.floor, bridge._state._observed_at) <= now < _positive_ns(owned.deadline))
                binding.floor = bridge._state._observed_at = now

    def _checkpoint(self, deadline):
        if self._binding is not None:
            _issuer_check(self._is_creator() and not self._custody.quarantined)
            self._binding.check(deadline)
            _issuer_check(self._is_creator() and not self._custody.quarantined)

    def _assemble(self, argv: tuple[str, ...], owned: _BootstrapOwned) -> _BootstrapHandoff | None:
        now = _boottime()
        if type(now) is not int or not 0 < now <= _U64_MAX - _ACQUISITION_NS:
            return None
        owned.deadline = deadline = now + _ACQUISITION_NS
        if self._binding is not None:
            self._binding.floor = now
        self._checkpoint(deadline)
        request = _bootstrap_request(argv)
        if request is None:
            return None
        native = _ControlNative()
        self._checkpoint(deadline)
        owned.control = _connect_protected_issuer(native, self._expectation.path, self._custody, deadline)
        if owned.control is None:
            return None
        self._custody.pending_connection = None
        owned.control_fd = owned.control.fileno()
        self._checkpoint(deadline)
        owned.control_peer = self._authenticate(native, owned.control, frozenset())
        if owned.control_peer is None:
            return None
        self._checkpoint(deadline)
        delivered = _request_issuer_grant(
            native, owned.control, owned.control_peer, self._expectation, request, self._custody, deadline,
        )
        if delivered is None:
            return None
        grant, record = delivered
        if self._binding is not None:
            owned.deadline = min(deadline, _positive_ns(grant["deadline_boottime_ns"]),
                                 _positive_ns(grant["lease_deadline_boottime_ns"]))
        self._checkpoint(owned.deadline)
        owned.data_fd = record._raw_fd
        owned.data = record.adopt()
        if owned.data is None:
            return None
        self._custody.pending_connection = None
        self._checkpoint(owned.deadline)
        return self._prepare_handoff(native, owned, grant, owned.deadline)

    def _authenticate(self, native: _ControlNative, connection: socket.socket, protected: frozenset[int]):
        if not self._is_creator() or self._custody.quarantined:
            return None
        holder = self._native_pidfd if self._binding is None else self._binding.peer()
        return _authenticate_issuer_peer(
            native, connection, holder, self._expectation, protected, self._custody,
        )

    def _prepare_handoff(self, native: _ControlNative, owned: _BootstrapOwned, grant: dict, deadline: int):
        control_peer = owned.control_peer
        protected = frozenset({control_peer.socket_pin.number, control_peer.process_pin.number})
        owned.data_peer = self._authenticate(native, owned.data, protected)
        if owned.data_peer is None or not self._is_creator() or self._custody.quarantined:
            return None
        self._checkpoint(deadline)
        data_pin, data_pidfd = owned.data_peer.socket_pin, owned.data_peer.process_pin
        watched = ((data_pin.number, select.POLLIN), (data_pidfd.number, select.POLLIN))
        if native.poll_once(watched, 0) != (0, 0):
            return None
        scope = _data_scope(grant, owned.data, data_pin, Event())
        if scope is None:
            return None
        self._checkpoint(deadline)
        owned.wake = _bootstrap_wake(native, protected | {data_pin.number, data_pidfd.number}, self._custody)
        if owned.wake is None:
            return None
        if self._binding is not None:
            self._binding.bind(owned.wake, deadline)
        resources = _ControlResources(
            owned.control, owned.data, control_peer, owned.data_peer, self._expectation, owned.wake,
        )
        initial = _boottime() if self._binding is None else self._binding.check(deadline)
        state = _CurrentnessState(scope.approval, grant, deadline, initial)
        owned.bridge = _RemoteEntryCurrentness(native, resources, self._custody, state, guarded_data=True,
                                               binding=self._binding)
        if not owned.bridge.start():
            return None
        return _BootstrapHandoff(
            scope.connection, scope.approval, scope.expected_attempt_id, owned.bridge.stop, scope.workspace_id,
            scope.seat_id, scope.foreground_generation, scope.boot_id, scope.resume_epoch, scope.invocation_sha256,
            owned.bridge,
        )
