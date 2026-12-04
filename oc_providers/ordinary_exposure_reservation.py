"""Append one unresolved debit under a pre-held canonical exposure authority."""

from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from enum import Enum
import fcntl
import json
import os
from os import getpid
import stat
from threading import current_thread
from typing import Protocol

from .exposure_accounting import OutstandingDebit, PoolBinding, PoolSnapshot, _MAX_ROWS, _valid_binding, project_exposure
from .ordinary_composer import _BootMoment, _time_in_scope, _valid_moment
from .prepared_route import PreparedRouteBinding, _digest, _opaque_id
from .standing_policy_fs import Measure, ObjectIdentity
from .standing_policy_records import ExposureLimits, PolicyError, canonical, digest, number

_REFUSAL = "ordinary_exposure_reservation_refused"
_MAX_BYTES = 128 * 1024
_JOURNAL = "ordinary-exposure-reservations-v1.jsonl"
_LOCK = "exposure.lock"


def _require(condition: bool) -> None:
    if not condition:
        raise PolicyError(_REFUSAL) from None


class _Redacted:
    __slots__ = ()

    def __repr__(self) -> str:
        return f"{type(self).__name__}(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class ReservationIntent(_Redacted):
    route: PreparedRouteBinding
    pool: PoolBinding
    operation: str
    owner: str
    generation: str
    cohort: str
    grant_commitment: str
    submission_commitment: str
    retirement_commitment: str
    custody_commitment: str
    worker_body_sha256: str
    worker_transfer_commitment: str
    attempts: int
    reserved_usage: int


@dataclass(frozen=True, slots=True, repr=False)
class FinalProviderWrite(_Redacted):
    packet: bytes
    packet_sha256: str
    packet_size: int
    egress_evidence: str
    endpoint_commitment: str


@dataclass(frozen=True, slots=True, repr=False)
class RecordedReservation(_Redacted):
    operation: str
    pool: PoolBinding
    file_sha256: str
    frame_sha256: str
    commit_id: str
    provider_application_request_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class _HeldFiles(_Redacted):
    directory: int
    append_fd: int
    read_fd: int
    lock_fd: int
    owner_uid: int
    root: ObjectIdentity
    journal: ObjectIdentity
    lock: ObjectIdentity


@dataclass(frozen=True, slots=True, repr=False)
class _ApprovedWire(_Redacted):
    packet_sha256: str
    packet_size: int
    egress_evidence: str
    endpoint_commitment: str
    tool_free: bool


@dataclass(frozen=True, slots=True, repr=False)
class _BaseHead(_Redacted):
    commit_id: str
    pool: PoolBinding
    file_sha256: str
    cohort: str


@dataclass(frozen=True, slots=True, repr=False)
class _Proposal(_Redacted):
    base: _BaseHead
    pool: PoolBinding
    file_sha256: str
    frame_sha256: str
    operation: str
    generation: str
    owner_commitment: str
    grant_commitment: str
    submission_commitment: str


class _Phase(Enum):
    PREPARED_BLOCKING = "prepared_blocking"
    RECORDED_UNRESOLVED = "recorded_unresolved"


@dataclass(frozen=True, slots=True, repr=False)
class _WitnessHead(_Redacted):
    phase: _Phase
    proposal: _Proposal
    commit_id: str


class _Continuity(Protocol):
    """Operations on an independently held, durable, single-attempt witness.

    Prepare atomically checks the original head and scopes the protected
    submission, grant and owning generation to one unresolved operation. Both
    operations leave durable state or quarantine on an uncertain return.
    """

    def readback(self) -> _BaseHead | _WitnessHead: ...

    def prepare(self, proposal: _Proposal) -> _WitnessHead: ...

    def complete(self, prepared: _WitnessHead) -> _WitnessHead: ...


@dataclass(frozen=True, slots=True, repr=False)
class _Authority(_Redacted):
    intent: ReservationIntent
    wire: _ApprovedWire
    files: _HeldFiles
    ancestry: str
    snapshot: PoolSnapshot
    limits: ExposureLimits
    rule_limits: tuple[ExposureLimits, ...]
    prior: _BaseHead
    cutoff: _BootMoment


@dataclass(frozen=True, slots=True, repr=False)
class _Current(_Redacted):
    authority: _Authority
    moment: _BootMoment
    stopped: bool


class HeldExposureAppend(_Redacted):
    """Private capability borrowed from the existing authority/lease owner.

    The supplied callback independently verifies the retained guard order,
    exact owner, exclusive generation, mounted ancestry and continued egress
    control. Descriptor measurements alone do not attest the canonical guard.
    The owner keeps these lifetimes held through the final return and retires
    the generation in its own boundary. This leaf closes only its one-use edge.
    """

    __slots__ = ("_authority", "_current", "_measure", "_continuity", "_pid", "_thread", "_used", "_reentered", "_last")

    def __new__(cls):
        raise PolicyError(_REFUSAL) from None

    @staticmethod
    def _from_owner(
        authority: _Authority, *, require_current: Callable[[_Authority], _Current],
        measure: Measure, continuity: _Continuity,
    ) -> "HeldExposureAppend":
        _require(type(authority) is _Authority and callable(require_current) and callable(measure))
        held = object.__new__(HeldExposureAppend)
        held._authority = authority
        held._current = require_current
        held._measure = measure
        held._continuity = continuity
        held._pid, held._thread = getpid(), current_thread()
        held._used = False
        held._reentered = False
        held._last = 0
        return held

    def _sample(self) -> None:
        _require(getpid() == self._pid and current_thread() is self._thread)
        observed = self._current(self._authority)
        _require(getpid() == self._pid and current_thread() is self._thread
                 and not self._reentered and type(observed) is _Current and observed.authority is self._authority
                 and observed.stopped is False)
        sampled = _time_in_scope(observed.moment, self._authority.cutoff)
        _require(self._last <= sampled)
        self._last = sampled


def _file_stat(held: HeldExposureAppend, fd: int, expected: ObjectIdentity) -> os.stat_result:
    identity = held._measure(fd)
    _require(getpid() == held._pid and current_thread() is held._thread)
    info = os.fstat(fd)
    _require(not held._reentered and type(identity) is ObjectIdentity)
    identity.__post_init__()
    _require(identity == expected
             and (info.st_dev, info.st_ino) == (expected.device, expected.inode)
             and (fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC) != 0
             and info.st_uid == held._authority.files.owner_uid)
    return info


def _regular(info: os.stat_result, uid: int) -> None:
    _require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
             and info.st_nlink == 1 and info.st_uid == uid)


def _named_file(
    held: HeldExposureAppend, name: str, fd: int, identity: ObjectIdentity,
) -> os.stat_result:
    files = held._authority.files
    bound = _file_stat(held, fd, identity)
    named = os.stat(name, dir_fd=files.directory, follow_symlinks=False)
    _regular(bound, files.owner_uid)
    _regular(named, files.owner_uid)
    _require(os.path.samestat(bound, named))
    return bound


def _check_files(held: HeldExposureAppend) -> int:
    files = held._authority.files
    root = _file_stat(held, files.directory, files.root)
    _require(stat.S_ISDIR(root.st_mode) and stat.S_IMODE(root.st_mode) == 0o700)
    _named_file(held, _LOCK, files.lock_fd, files.lock)
    writer = _named_file(held, _JOURNAL, files.append_fd, files.journal)
    reader = _file_stat(held, files.read_fd, files.journal)
    _regular(reader, files.owner_uid)
    _require(os.path.samestat(writer, reader))
    mask = os.O_ACCMODE | os.O_APPEND | os.O_PATH
    _require((fcntl.fcntl(files.lock_fd, fcntl.F_GETFL) & os.O_PATH) == 0
             and (fcntl.fcntl(files.append_fd, fcntl.F_GETFL) & mask) == (os.O_WRONLY | os.O_APPEND)
             and (fcntl.fcntl(files.read_fd, fcntl.F_GETFL) & mask) == os.O_RDONLY)
    _require(writer.st_size == reader.st_size <= _MAX_BYTES)
    return reader.st_size


def _verify_bytes(held: HeldExposureAppend, expected: bytes) -> bytes:
    size = _check_files(held)
    _require(size == len(expected))
    raw = os.pread(held._authority.files.read_fd, _MAX_BYTES + 1, 0)
    _require(raw == expected and _check_files(held) == size)
    held._sample()
    return raw


def _snapshot_record(snapshot: PoolSnapshot, limits: ExposureLimits) -> dict:
    binding = snapshot.binding
    return {
        "pool": {"scope": binding.scope, "units": binding.units, "window": binding.window,
                 "epoch": binding.epoch, "revision": binding.revision},
        "limits": asdict(limits),
        "settled": [{**asdict(row), "outcome": row.outcome.value}
                    for row in sorted(snapshot.settled, key=lambda debit: debit.operation)],
        "outstanding": [asdict(row) for row in sorted(snapshot.outstanding, key=lambda debit: debit.operation)],
        "held": snapshot.held,
    }


def _commitment(domain: str, value: object) -> str:
    return digest(domain.encode("ascii") + b"\0" + canonical(value))


def _pool_digest(record: dict) -> str:
    return _commitment("ordinary-exposure-pool-snapshot-v1", record)


def _base_projection(authority: _Authority, intent: ReservationIntent) -> bytes:
    snapshot = authority.snapshot
    limits = authority.limits
    available = project_exposure(limits, expected=intent.pool, rule_limits=authority.rule_limits, snapshot=snapshot)
    _require(available.permits(limits, intent.reserved_usage, intent.attempts)
             and intent.attempts <= limits.upstream_attempts and intent.reserved_usage <= limits.delegated_units
             and len(snapshot.settled) + len(snapshot.outstanding) < _MAX_ROWS
             and number(intent.pool.revision + 1, 0))
    record = _snapshot_record(snapshot, limits)
    prior = authority.prior
    _check_base(prior)
    _require(prior.pool == intent.pool and prior.cohort == intent.cohort
             and _pool_digest(record) == intent.pool.snapshot_digest)
    base = canonical({"version": 1, "kind": "base", "cohort": intent.cohort, **record})
    _require(type(prior.file_sha256) is str and digest(base) == prior.file_sha256)
    return base


def _validate_files(files: _HeldFiles) -> None:
    _require(type(files) is _HeldFiles and type(files.owner_uid) is int and files.owner_uid == os.geteuid())
    fds = (files.directory, files.append_fd, files.read_fd, files.lock_fd)
    _require(all(type(fd) is int and fd >= 0 for fd in fds) and len(set(fds)) == len(fds))
    identities = (files.root, files.journal, files.lock)
    for identity in identities:
        _require(type(identity) is ObjectIdentity)
        identity.__post_init__()
    _require(len({(identity.device, identity.inode) for identity in identities}) == len(identities))


def _validate_intent(intent: ReservationIntent) -> None:
    _require(type(intent) is ReservationIntent and type(intent.route) is PreparedRouteBinding
             and _valid_binding(intent.pool))
    intent.route.__post_init__()
    _require(number(intent.attempts) and intent.attempts == 1 and number(intent.reserved_usage)
             and all(_opaque_id(value) for value in (intent.owner, intent.generation, intent.cohort))
             and all(_digest(value) for value in (
                 intent.operation, intent.grant_commitment, intent.submission_commitment,
                 intent.retirement_commitment, intent.custody_commitment,
                 intent.worker_body_sha256, intent.worker_transfer_commitment,
             )))


def _validate_inputs(authority: _Authority, intent: ReservationIntent, wire: FinalProviderWrite) -> None:
    _validate_intent(intent)
    _validate_intent(authority.intent)
    _require(intent == authority.intent and _valid_moment(authority.cutoff) and _digest(authority.ancestry))
    _validate_files(authority.files)
    approved = authority.wire
    _require(type(wire) is FinalProviderWrite and type(wire.packet) is bytes
             and type(wire.packet_size) is int and 1 <= wire.packet_size == len(wire.packet) <= _MAX_BYTES
             and _digest(wire.packet_sha256) and _digest(wire.endpoint_commitment) and _opaque_id(wire.egress_evidence)
             and type(approved) is _ApprovedWire and approved.tool_free is True and type(approved.packet_size) is int
             and _digest(approved.packet_sha256) and _digest(approved.endpoint_commitment)
             and _opaque_id(approved.egress_evidence)
             and (wire.packet_sha256, wire.packet_size, wire.egress_evidence, wire.endpoint_commitment)
             == (approved.packet_sha256, approved.packet_size, approved.egress_evidence, approved.endpoint_commitment)
             and digest(wire.packet) == approved.packet_sha256)


@dataclass(frozen=True, slots=True, repr=False)
class _Append(_Redacted):
    base: bytes
    frame: bytes
    contents: bytes
    proposal: _Proposal
    snapshot: PoolSnapshot


def _candidate(authority: _Authority, intent: ReservationIntent, wire: FinalProviderWrite) -> _Append:
    base = _base_projection(authority, intent)
    prior = authority.prior
    pool = intent.pool
    next_pool = PoolBinding(
        scope=pool.scope, units=pool.units, window=pool.window,
        epoch=pool.epoch, revision=pool.revision + 1,
        snapshot_digest=pool.snapshot_digest,
    )
    debit = OutstandingDebit(intent.operation, next_pool.epoch, intent.attempts, intent.reserved_usage, True)
    snapshot = PoolSnapshot(next_pool, authority.snapshot.settled,
                            authority.snapshot.outstanding + (debit,), authority.snapshot.held)
    next_pool = PoolBinding(
        scope=next_pool.scope, units=next_pool.units, window=next_pool.window,
        epoch=next_pool.epoch, revision=next_pool.revision,
        snapshot_digest=_pool_digest(_snapshot_record(snapshot, authority.limits)),
    )
    snapshot = PoolSnapshot(next_pool, snapshot.settled, snapshot.outstanding, snapshot.held)
    # The shared projector also rejects a replay across either partition.
    project_exposure(authority.limits, expected=next_pool, rule_limits=authority.rule_limits, snapshot=snapshot)
    owner = _commitment("ordinary-exposure-owner-v1", [intent.owner, intent.generation, intent.submission_commitment])
    frame = canonical({
        "version": 1,
        "kind": "possible_send",
        "cohort": intent.cohort,
        "operation": intent.operation,
        "generation": intent.generation,
        "owner_commitment": owner,
        "prior_revision": intent.pool.revision,
        "next_revision": next_pool.revision,
        "prior_file_sha256": prior.file_sha256,
        "route_commitment": _commitment("ordinary-exposure-route-v1", [asdict(intent.route), intent.submission_commitment]),
        "grant_commitment": intent.grant_commitment,
        "custody_commitment": _commitment("ordinary-exposure-custody-v1",
                                          [intent.retirement_commitment, intent.custody_commitment]),
        "worker_body_sha256": intent.worker_body_sha256,
        "worker_transfer_commitment": intent.worker_transfer_commitment,
        "provider_application_request_sha256": wire.packet_sha256,
        "provider_request_bytes": wire.packet_size,
        "endpoint_commitment": wire.endpoint_commitment,
        "final_evidence_commitment": _commitment("ordinary-exposure-final-evidence-v1", wire.egress_evidence),
        "attempts": intent.attempts,
        "reserved_usage": intent.reserved_usage,
    })
    _require(len(base) + len(frame) <= _MAX_BYTES)
    contents = base + frame
    proposal = _Proposal(prior, next_pool, digest(contents), digest(frame), intent.operation, intent.generation,
                         owner, intent.grant_commitment, intent.submission_commitment)
    return _Append(base, frame, contents, proposal, snapshot)


def _check_base(head: _BaseHead) -> None:
    _require(type(head) is _BaseHead and _valid_binding(head.pool)
             and _digest(head.commit_id) and _digest(head.file_sha256) and _opaque_id(head.cohort))


def _check_head(head: _WitnessHead) -> None:
    _require(type(head) is _WitnessHead and type(head.phase) is _Phase and _digest(head.commit_id))
    proposal = head.proposal
    _require(type(proposal) is _Proposal and _valid_binding(proposal.pool)
             and _opaque_id(proposal.generation)
             and all(_digest(value) for value in (
                 proposal.file_sha256, proposal.frame_sha256, proposal.operation, proposal.owner_commitment,
                 proposal.grant_commitment, proposal.submission_commitment,
             )))
    _check_base(proposal.base)


def _confirm(held: HeldExposureAppend, acknowledged: _BaseHead | _WitnessHead) -> None:
    observed = held._continuity.readback()
    held._sample()
    if type(acknowledged) is _BaseHead:
        _check_base(observed)
    else:
        _check_head(observed)
    _require(observed == acknowledged)


def _confirmed_phase(
    held: HeldExposureAppend, reply: _WitnessHead, phase: _Phase, proposal: _Proposal, previous_id: str,
) -> _WitnessHead:
    held._sample()
    _check_head(reply)
    _require(reply.phase is phase and reply.proposal == proposal
             and reply.commit_id not in (previous_id, proposal.base.commit_id))
    _confirm(held, reply)
    return reply


def _verify_append(held: HeldExposureAppend, candidate: _Append) -> None:
    raw = _verify_bytes(held, candidate.contents)
    # Only the already validated canonical frame is decoded. Exact byte matching
    # rejects duplicate keys, alternate encodings and partial/extra frames.
    frame_bytes = raw[len(candidate.base):]
    frame = json.loads(frame_bytes)
    proposal = candidate.proposal
    prior = held._authority.snapshot
    binding = replace(prior.binding, revision=frame["next_revision"])
    debit = OutstandingDebit(frame["operation"], binding.epoch, frame["attempts"], frame["reserved_usage"], True)
    view = PoolSnapshot(binding, prior.settled, prior.outstanding + (debit,), prior.held)
    binding = replace(binding, snapshot_digest=_pool_digest(_snapshot_record(view, held._authority.limits)))
    _require(digest(raw) == proposal.file_sha256 and digest(frame_bytes) == proposal.frame_sha256
             and replace(view, binding=binding) == candidate.snapshot)
    held._sample()


def record_possible_send(
    held: HeldExposureAppend, intent: ReservationIntent, wire: FinalProviderWrite,
) -> RecordedReservation:
    """Record exactly one unresolved reservation and return inert readback evidence."""
    try:
        # Calls from another process or thread cannot consume or latch the owner's attempt.
        _require(type(held) is HeldExposureAppend and getpid() == held._pid and current_thread() is held._thread)
        if held._used:
            held._reentered = True
            raise PolicyError(_REFUSAL) from None
        # Burn the local capability before entering any supplied callback.
        held._used = True
        _validate_inputs(held._authority, intent, wire)
        held._sample()
        candidate = _candidate(held._authority, intent, wire)
        proposal = candidate.proposal
        _confirm(held, proposal.base)
        _verify_bytes(held, candidate.base)

        prepared = _confirmed_phase(held, held._continuity.prepare(proposal), _Phase.PREPARED_BLOCKING,
                                    proposal, proposal.base.commit_id)
        _verify_bytes(held, candidate.base)
        fd = held._authority.files.append_fd
        _require(getpid() == held._pid and current_thread() is held._thread)
        _require(os.write(fd, candidate.frame) == len(candidate.frame))
        _require(getpid() == held._pid and current_thread() is held._thread)
        held._sample()
        os.fsync(fd)
        _require(getpid() == held._pid and current_thread() is held._thread)
        held._sample()
        _verify_append(held, candidate)

        recorded = _confirmed_phase(held, held._continuity.complete(prepared), _Phase.RECORDED_UNRESOLVED,
                                    proposal, prepared.commit_id)
        _verify_append(held, candidate)
        return RecordedReservation(intent.operation, proposal.pool, proposal.file_sha256, proposal.frame_sha256,
                                   recorded.commit_id, wire.packet_sha256)
    except Exception:
        # Borrowed descriptors belong to the caller. Do not run fallible
        # cleanup here or intercept the original KeyboardInterrupt/SystemExit.
        raise PolicyError(_REFUSAL) from None
