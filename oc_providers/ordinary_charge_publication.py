"""Coordinate one charged publication through existing owner-supplied ports."""

from collections.abc import Callable
from dataclasses import asdict, dataclass
from enum import Enum
from os import O_ACCMODE, O_APPEND, O_PATH, O_RDONLY, getpid
from stat import S_IFDIR, S_IFREG
from threading import Thread, current_thread

from . import ordinary_exposure_reservation as reservation
from .contracts import ProviderIntegrityError
from .exposure_accounting import PoolBinding, _valid_binding
from .ordinary_charged_candidate import _ChargedCandidate, _same_window
from .ordinary_composer import _BootMoment, _time_in_scope, _valid_moment
from .ordinary_first_dispatch import _FirstWriteReceipt
from .prepared_route import PreparedRouteBinding, _digest, _opaque_id
from .standing_policy_fs import ObjectIdentity
from .standing_policy_records import digest, number

_REFUSAL = "ordinary_charge_publication_refused"
_ACTIVE = reservation._JOURNAL
_STAGE = "ordinary-exposure-next-v1.jsonl"
_NAMES = (reservation._LOCK, _ACTIVE, _STAGE)
_MAX_BYTES = reservation._MAX_BYTES
_Redacted = reservation._Redacted
_SPENT_DOMAIN = "ordinary-exposure-spent-checkpoint-v1"


@dataclass(frozen=True, slots=True, repr=False)
class _SpentCheckpoint(_Redacted):
    predecessor_sequence: int
    sequence: int
    seal: str
    reservation_commit: str
    predecessor_commit: str


@dataclass(frozen=True, slots=True, repr=False)
class _FilePin(_Redacted):
    identity: ObjectIdentity
    size: int
    sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class _Transition(_Redacted):
    receipt: _FirstWriteReceipt
    prior: reservation._WitnessHead
    before: PoolBinding
    after: PoolBinding
    terminal_attribution: str
    terminal_charge: str
    directory: ObjectIdentity
    lock: ObjectIdentity
    old: _FilePin
    new: _FilePin
    spent: _SpentCheckpoint


@dataclass(frozen=True, slots=True, repr=False)
class _Descriptors(_Redacted):
    directory: int
    lock: int
    old: int
    new: int


@dataclass(frozen=True, slots=True, repr=False)
class _Lease(_Redacted):
    invocation: str
    generation: str
    pid: int
    thread: Thread
    owner_uid: int
    cutoff: _BootMoment


@dataclass(frozen=True, slots=True, repr=False)
class _Live(_Redacted):
    lease: _Lease
    moment: _BootMoment
    current: bool


@dataclass(frozen=True, slots=True, repr=False)
class _DescriptorReadback(_Redacted):
    fd: int
    identity: ObjectIdentity
    uid: int
    mode: int
    links: int
    flags: int
    cloexec: bool


@dataclass(frozen=True, slots=True, repr=False)
class _PairReadback(_Redacted):
    lease: _Lease
    directory: _DescriptorReadback
    lock: _DescriptorReadback
    old: _DescriptorReadback
    new: _DescriptorReadback
    named_lock: ObjectIdentity
    active: ObjectIdentity
    stage: ObjectIdentity
    no_follow: bool
    old_bytes: bytes
    new_bytes: bytes


@dataclass(frozen=True, slots=True, repr=False)
class _HistoryReadback(_Redacted):
    """Independent authority evidence for the same held inspection."""

    lease: _Lease
    prior: reservation._WitnessHead
    receipt: _FirstWriteReceipt
    spent_predecessor_sequence: int
    spent: _SpentCheckpoint
    terminal_attribution: str
    terminal_charge: str


class _Phase(Enum):
    PREPARED = "prepared"
    ARMED = "exchange_armed"
    COMMITTED = "committed"
    QUARANTINED = "quarantined"


@dataclass(frozen=True, slots=True, repr=False)
class _Step(_Redacted):
    phase: _Phase
    inspection: str | None
    commit: str


@dataclass(frozen=True, slots=True, repr=False)
class _WitnessRecord(_Redacted):
    transition: _Transition
    history: tuple[_Step, ...]


_WitnessState = reservation._WitnessHead | _WitnessRecord


@dataclass(frozen=True, slots=True, repr=False)
class _Ports(_Redacted):
    current: Callable[[_Lease], _Live]
    read_witness: Callable[[], _WitnessState]
    advance: Callable[[_WitnessState, _WitnessRecord], bool]
    inspect_pair: Callable[[_Descriptors, tuple[str, str, str], int], _PairReadback]
    read_history: Callable[[_Lease], _HistoryReadback]
    sync: Callable[[int], bool]
    exchange: Callable[[_Descriptors, str, str], bool]


@dataclass(frozen=True, slots=True, repr=False)
class _PublicationEvidence(_Redacted):
    operation: str
    terminal_charge: str
    after: PoolBinding
    witness_commit: str
    active: ObjectIdentity
    retained: ObjectIdentity


@dataclass(frozen=True, slots=True, repr=False)
class _PublicationRun(_Redacted):
    attempt: "_PublicationAttempt"
    lease: _Lease
    fds: _Descriptors
    initial: _WitnessState
    committed: _WitnessRecord
    evidence: _PublicationEvidence


class _Contradiction(Exception):
    """An exact authorized observation conflicted with the bound transition."""


def _require(condition: bool) -> None:
    if not condition:
        raise ProviderIntegrityError(_REFUSAL) from None


def _identities(values: tuple[ObjectIdentity, ...]) -> bool:
    for identity in values:
        _require(type(identity) is ObjectIdentity)
        identity.__post_init__()
    return True


def _validate_spent(spent: _SpentCheckpoint, prior: reservation._WitnessHead) -> None:
    _require(type(spent) is _SpentCheckpoint and number(spent.predecessor_sequence, 0)
             and number(spent.sequence) and spent.sequence == spent.predecessor_sequence + 1
             and all(_digest(value) for value in (spent.seal, spent.reservation_commit, spent.predecessor_commit)))
    base = prior.proposal.base
    pool = prior.proposal.pool
    _require((spent.reservation_commit, spent.predecessor_commit) == (prior.commit_id, base.commit_id))
    # This checks content binding only. The separate history port authenticates the predecessor and current seal.
    expected = reservation._commitment(_SPENT_DOMAIN, [
        1, pool.scope, base.cohort, pool.units, pool.window, pool.epoch,
        spent.predecessor_sequence, spent.sequence, spent.predecessor_commit, spent.reservation_commit,
    ])
    _require(spent.seal == expected)


def _validate_receipt(receipt: _FirstWriteReceipt) -> None:
    _require(type(receipt) is _FirstWriteReceipt)
    recorded = receipt.recorded_reservation
    _require(type(recorded) is reservation.RecordedReservation and _valid_binding(recorded.pool)
             and _valid_moment(receipt.accepted_at))
    _require(type(receipt.binding) is PreparedRouteBinding)
    PreparedRouteBinding.__post_init__(receipt.binding)
    _require(receipt.binding.auth_mode == "subscription" and receipt.binding.registration.provider in ("google", "claude"))
    _require(all(_opaque_id(value) for value in (receipt.owner_instance, receipt.holder, receipt.attempt)))
    _require(all(_digest(value) for value in (
        receipt.operation, receipt.durable_spend_receipt, receipt.first_write_receipt,
        receipt.provider_application_sha256, receipt.grant_commitment, receipt.endpoint_commitment,
        receipt.original_worker_transfer_commitment, recorded.operation, recorded.commit_id,
        recorded.file_sha256, recorded.frame_sha256, recorded.provider_application_request_sha256,
        receipt.native_return_sha256,
    )))
    _require((recorded.operation, recorded.commit_id, recorded.provider_application_request_sha256)
             == (receipt.operation, receipt.durable_spend_receipt, receipt.provider_application_sha256))


def _validate_origin(transition: _Transition, candidate: _ChargedCandidate) -> None:
    receipt, prior = transition.receipt, transition.prior
    _validate_receipt(receipt)
    reservation._check_head(prior)
    _require(prior.phase is reservation._Phase.RECORDED_UNRESOLVED)
    recorded, proposal = receipt.recorded_reservation, prior.proposal
    _require((proposal.generation, proposal.grant_commitment)
             == (receipt.binding.registration.generation, receipt.grant_commitment))
    _require(proposal.owner_commitment == reservation._commitment(
        "ordinary-exposure-owner-v1", [receipt.owner_instance, proposal.generation, proposal.submission_commitment],
    ))
    base = proposal.base
    _require(_same_window(base.pool, proposal.pool) and proposal.pool.revision == base.pool.revision + 1
             and base.pool.snapshot_digest != proposal.pool.snapshot_digest and base.file_sha256 != proposal.file_sha256)
    _require((recorded.operation, recorded.commit_id, recorded.pool, recorded.file_sha256, recorded.frame_sha256)
             == (proposal.operation, prior.commit_id, proposal.pool, proposal.file_sha256, proposal.frame_sha256))
    _require((candidate.operation, candidate.prior_reservation_commit, candidate.prior_file_sha256,
              candidate.prior_frame_sha256, candidate.before)
             == (recorded.operation, recorded.commit_id, recorded.file_sha256, recorded.frame_sha256, recorded.pool))
    _validate_spent(transition.spent, prior)


def _purpose_digests(transition: _Transition) -> tuple[str, ...]:
    receipt = transition.receipt
    return (
        transition.prior.proposal.base.commit_id, transition.prior.commit_id, transition.spent.seal,
        transition.terminal_attribution, transition.terminal_charge, receipt.operation,
        receipt.original_worker_transfer_commitment,
    )


def _remaining_digests(transition: _Transition) -> tuple[str, ...]:
    receipt, proposal = transition.receipt, transition.prior.proposal
    route = receipt.binding
    optional = () if route.exposure_digest is None else (route.exposure_digest,)
    return (
        receipt.first_write_receipt, receipt.provider_application_sha256, receipt.grant_commitment,
        receipt.endpoint_commitment, proposal.owner_commitment, proposal.submission_commitment,
        proposal.base.file_sha256, proposal.base.pool.snapshot_digest,
        proposal.frame_sha256, transition.before.snapshot_digest, transition.after.snapshot_digest,
        transition.old.sha256, transition.new.sha256, route.config_digest, route.placement_digest, *optional,
        receipt.native_return_sha256,
    )


def _validate_digests(transition: _Transition) -> None:
    roles, other = _purpose_digests(transition), _remaining_digests(transition)
    _require(all(_digest(value) for value in (*roles, *other)))
    distinct = set(roles)
    _require(len(distinct) == len(roles) and distinct.isdisjoint(other))
    base = transition.prior.proposal.base
    _require(transition.after.snapshot_digest not in (transition.before.snapshot_digest, base.pool.snapshot_digest)
             and transition.new.sha256 not in (transition.old.sha256, base.file_sha256))


def _validate_transition(transition: _Transition, candidate: _ChargedCandidate) -> None:
    _require(type(transition) is _Transition and type(candidate) is _ChargedCandidate)
    _validate_origin(transition, candidate)
    _require(_valid_binding(transition.before) and _valid_binding(transition.after)
             and _valid_binding(candidate.before) and _valid_binding(candidate.after))
    _require((transition.before, transition.after) == (candidate.before, candidate.after)
             and _same_window(transition.before, transition.after)
             and transition.after.revision == transition.before.revision + 1)
    _require(type(transition.old) is _FilePin and type(transition.new) is _FilePin)
    pins = (transition.directory, transition.lock, transition.old.identity, transition.new.identity)
    _require(_identities(pins) and len({(pin.device, pin.inode) for pin in pins}) == len(pins)
             and len({pin.mount for pin in pins}) == 1)
    _require(number(transition.old.size) and transition.old.size <= _MAX_BYTES
             and number(transition.new.size) and transition.new.size <= _MAX_BYTES)
    _require(type(candidate.base) is bytes and len(candidate.base) == transition.new.size
             and digest(candidate.base) == transition.new.sha256 == candidate.base_sha256
             and transition.old.sha256 == candidate.prior_file_sha256
             and transition.terminal_charge == candidate.terminal_charge_commitment)
    _validate_digests(transition)


def _step_commit(transition: _Transition, phase: _Phase, inspection: str | None, previous: str) -> str:
    record = asdict(transition)
    record["prior"]["phase"] = transition.prior.phase.value
    # The v1 charge commitment predates the in-memory native reply binding.
    del record["receipt"]["native_return_sha256"]
    return reservation._commitment(
        "ordinary-exposure-publication-phase-v1", [previous, record, phase.value, inspection],
    )


_PHASE_EDGES = {
    (None, False): frozenset({(_Phase.PREPARED, False)}),
    (_Phase.PREPARED, False): frozenset({(_Phase.PREPARED, True)}),
    (_Phase.PREPARED, True): frozenset({(_Phase.ARMED, False), (_Phase.QUARANTINED, False)}),
    (_Phase.ARMED, False): frozenset({(_Phase.ARMED, True)}),
    (_Phase.ARMED, True): frozenset({(_Phase.COMMITTED, False), (_Phase.QUARANTINED, False)}),
}


def _validate_record(record: _WitnessRecord, transition: _Transition, candidate: _ChargedCandidate) -> None:
    _require(type(record) is _WitnessRecord and type(record.history) is tuple and 1 <= len(record.history) <= 5)
    _validate_transition(record.transition, candidate)
    _require(record.transition == transition)
    previous = transition.prior.commit_id
    seen = {*_purpose_digests(transition), *_remaining_digests(transition)}
    phase_edge = (None, False)
    for step in record.history:
        _require(type(step) is _Step and type(step.phase) is _Phase
                 and (step.inspection is None or _opaque_id(step.inspection)))
        next_edge = (step.phase, step.inspection is not None)
        _require(next_edge in _PHASE_EDGES.get(phase_edge, ()))
        _require(_digest(step.commit) and step.commit not in seen
                 and step.commit == _step_commit(transition, step.phase, step.inspection, previous))
        seen.add(step.commit)
        previous, phase_edge = step.commit, next_edge


def _readback_identities(pair: _PairReadback) -> tuple[ObjectIdentity, ...]:
    _require(pair.no_follow is True)
    descriptors = (pair.directory, pair.lock, pair.old, pair.new)
    for value in descriptors:
        _require(type(value) is _DescriptorReadback)
        _require(all(number(part, 0) for part in (value.fd, value.uid, value.mode, value.links, value.flags))
                 and type(value.cloexec) is bool)
    pins = tuple(value.identity for value in descriptors)
    _require(_identities((*pins, pair.named_lock, pair.active, pair.stage)))
    _require(type(pair.old_bytes) is bytes and len(pair.old_bytes) <= _MAX_BYTES + 1
             and type(pair.new_bytes) is bytes and len(pair.new_bytes) <= _MAX_BYTES + 1)
    return pins


def _validate_history(observed: _HistoryReadback) -> None:
    reservation._check_head(observed.prior)
    _validate_receipt(observed.receipt)
    _validate_spent(observed.spent, observed.prior)
    _require(number(observed.spent_predecessor_sequence, 0)
             and observed.spent_predecessor_sequence == observed.spent.predecessor_sequence
             and _digest(observed.terminal_attribution) and _digest(observed.terminal_charge))


def _descriptor_matches(pair: _PairReadback, fds: _Descriptors, uid: int) -> bool:
    actual = (pair.directory, pair.lock, pair.old, pair.new)
    expected = (fds.directory, fds.lock, fds.old, fds.new)
    return (
        all(value.fd == fd and value.uid == uid and value.cloexec and not value.flags & O_PATH
            for value, fd in zip(actual, expected, strict=True))
        and pair.directory.mode == S_IFDIR | 0o700
        and all(value.mode == S_IFREG | 0o600 and value.links == 1 for value in actual[1:])
        and all(value.flags & (O_ACCMODE | O_APPEND) == O_RDONLY for value in actual[2:])
    )


def _last_frame_digest(data: bytes) -> str | None:
    parts = data.rsplit(b"\n", 2)
    if len(parts) != 3 or parts[-1] or not parts[0] or not parts[1]:
        return None
    return digest(parts[-2] + b"\n")


class _PublicationAttempt:
    """One synchronous use of a protected publication lease.

    The currentness port only observes the protected lease. The history and
    witness ports belong to independently authenticated continuity and
    attribution owners. Filesystem evidence never stands in for their readback.
    """

    __slots__ = ("_transition", "_candidate", "_lease", "_fds", "_ports", "_pid", "_thread",
                 "_used", "_poisoned", "_last")

    def __init__(self, transition: _Transition, candidate: _ChargedCandidate,
                 lease: _Lease, fds: _Descriptors, ports: _Ports, /):
        self._transition, self._candidate = transition, candidate
        self._lease, self._fds, self._ports = lease, fds, ports
        self._pid, self._thread = getpid(), current_thread()
        self._used = self._poisoned = False
        self._last = 0

    def _actor(self) -> None:
        lease = self._lease
        _require(type(lease) is _Lease and number(lease.pid) and lease.pid == self._pid == getpid()
                 and lease.thread is self._thread is current_thread() and not self._poisoned)

    def _burn(self) -> None:
        self._actor()
        if self._used:
            self._poisoned = True
            raise ProviderIntegrityError(_REFUSAL) from None
        self._used = True
        lease, ports, fds = self._lease, self._ports, self._fds
        _require(_opaque_id(lease.invocation) and _opaque_id(lease.generation)
                 and number(lease.owner_uid, 0) and _valid_moment(lease.cutoff))
        _require(type(ports) is _Ports and all(callable(port) for port in (
            ports.current, ports.read_witness, ports.advance, ports.inspect_pair, ports.read_history,
            ports.sync, ports.exchange,
        )))
        _require(type(fds) is _Descriptors)
        handles = (fds.directory, fds.lock, fds.old, fds.new)
        _require(all(number(value, 0) for value in handles) and len(set(handles)) == len(handles))
        _validate_transition(self._transition, self._candidate)

    def _current(self) -> None:
        self._actor()
        live = self._ports.current(self._lease)
        self._actor()
        _require(type(live) is _Live and live.lease is self._lease and live.current is True)
        now = _time_in_scope(live.moment, self._lease.cutoff)
        _require(self._last <= now)
        self._last = now

    def _call(self, port, *args):
        self._current()
        try:
            result = port(*args)
        except Exception:
            self._current()
            raise
        self._current()
        return result

    def _read(self) -> _WitnessState:
        observed = self._call(self._ports.read_witness)
        if type(observed) is reservation._WitnessHead:
            reservation._check_head(observed)
            _require(observed == self._transition.prior)
        else:
            _validate_record(observed, self._transition, self._candidate)
        return observed

    def _advance(self, expected: _WitnessState, phase: _Phase, inspection: str | None = None) -> _WitnessRecord:
        history = expected.history if type(expected) is _WitnessRecord else ()
        previous = history[-1].commit if history else self._transition.prior.commit_id
        step = _Step(phase, inspection, _step_commit(self._transition, phase, inspection, previous))
        proposed = _WitnessRecord(self._transition, (*history, step))
        _validate_record(proposed, self._transition, self._candidate)
        self._current()
        try:
            result = self._ports.advance(expected, proposed)
        except Exception:
            result = None
        self._current()
        observed = self._read()
        _require(result is True and observed == proposed)
        return observed

    def _pair(self, *, exchanged: bool) -> None:
        pair = self._call(self._ports.inspect_pair, self._fds, _NAMES, _MAX_BYTES + 1)
        _require(type(pair) is _PairReadback and pair.lease is self._lease)
        try:
            actual = _readback_identities(pair)
        except Exception:
            raise _Contradiction() from None
        t = self._transition
        expected = (t.directory, t.lock, t.old.identity, t.new.identity)
        active, stage = (t.new.identity, t.old.identity) if exchanged else (t.old.identity, t.new.identity)
        if (actual != expected or not _descriptor_matches(pair, self._fds, self._lease.owner_uid)
                or (pair.named_lock, pair.active, pair.stage) != (t.lock, active, stage)
                or len(pair.old_bytes) != t.old.size or digest(pair.old_bytes) != t.old.sha256
                or _last_frame_digest(pair.old_bytes) != t.receipt.recorded_reservation.frame_sha256
                or pair.new_bytes != self._candidate.base):
            raise _Contradiction() from None

    def _history(self) -> None:
        observed = self._call(self._ports.read_history, self._lease)
        _require(type(observed) is _HistoryReadback and observed.lease is self._lease)
        try:
            _validate_history(observed)
        except Exception:
            raise _Contradiction() from None
        t = self._transition
        if (observed.prior, observed.receipt, observed.spent, observed.terminal_attribution, observed.terminal_charge) != (
            t.prior, t.receipt, t.spent, t.terminal_attribution, t.terminal_charge,
        ):
            raise _Contradiction() from None

    def _observe(self, *, exchanged: bool) -> None:
        self._pair(exchanged=exchanged)
        self._history()

    def _sync_pair(self, *, exchanged: bool) -> None:
        _require(self._call(self._ports.sync, self._fds.new) is True)
        _require(self._call(self._ports.sync, self._fds.directory) is True)
        self._observe(exchanged=exchanged)

    def _prepare(self, prior: reservation._WitnessHead) -> _WitnessRecord:
        self._observe(exchanged=False)
        self._sync_pair(exchanged=False)
        _require(self._read() == prior)
        return self._advance(prior, _Phase.PREPARED)

    def _inspect(self, record: _WitnessRecord, *, exchanged: bool, sync: bool) -> _WitnessRecord:
        step = record.history[-1]
        _require(step.inspection is None)
        marked = self._advance(record, step.phase, self._lease.invocation)
        try:
            self._observe(exchanged=exchanged)
            if sync:
                self._sync_pair(exchanged=exchanged)
        except _Contradiction:
            _require(self._read() == marked)
            self._advance(marked, _Phase.QUARANTINED)
            raise
        _require(self._read() == marked)
        return marked

    def _arm_and_exchange(self, prepared: _WitnessRecord, *, recovery: bool) -> _WitnessRecord:
        checked = self._inspect(prepared, exchanged=False, sync=recovery)
        armed = self._advance(checked, _Phase.ARMED)
        _require(self._call(self._ports.exchange, self._fds, _ACTIVE, _STAGE) is True)
        return armed

    def _resume(self, state: _WitnessState) -> _WitnessRecord:
        if type(state) is reservation._WitnessHead:
            state = self._arm_and_exchange(self._prepare(state), recovery=False)
        elif state.history[-1].phase is _Phase.PREPARED:
            state = self._arm_and_exchange(state, recovery=True)
        if state.history[-1].phase is _Phase.COMMITTED:
            self._observe(exchanged=True)
            _require(self._read() == state)
            return state
        _require(state.history[-1].phase is _Phase.ARMED)
        checked = self._inspect(state, exchanged=True, sync=True)
        return self._advance(checked, _Phase.COMMITTED)

    def _execute(self) -> _PublicationRun:
        try:
            self._burn()
            lease, fds = self._lease, self._fds
            initial = self._read()
            committed = self._resume(initial)
            t = self._transition
            evidence = _PublicationEvidence(
                t.receipt.operation, t.terminal_charge, t.after, committed.history[-1].commit,
                t.new.identity, t.old.identity,
            )
            return _PublicationRun(self, lease, fds, initial, committed, evidence)
        except Exception:
            raise ProviderIntegrityError(_REFUSAL) from None

    def run(self) -> _PublicationEvidence:
        """Return publication evidence after definitive independent confirmation."""
        return self._execute().evidence


class _PublicationWindow(_Redacted):
    """Retain one accounting run within the delivery owner's completion call."""

    __slots__ = ("_receipt", "_pid", "_thread", "_used", "_closed", "_run")

    def __init__(self, receipt: _FirstWriteReceipt, /):
        _require(type(receipt) is _FirstWriteReceipt)
        self._receipt = receipt
        self._pid, self._thread = getpid(), current_thread()
        self._used = self._closed = False
        self._run: _PublicationRun | None = None

    def _actor(self) -> None:
        _require(self._pid == getpid() and self._thread is current_thread())

    def publish(self, attempt: _PublicationAttempt, /) -> _PublicationEvidence:
        self._actor()
        if self._used or self._closed:
            self._closed = True
            self._run = None
            raise ProviderIntegrityError(_REFUSAL) from None
        self._used = True
        _require(type(attempt) is _PublicationAttempt)
        transition = getattr(attempt, "_transition", None)
        _require(type(transition) is _Transition and getattr(transition, "receipt", None) is self._receipt)
        run = _PublicationAttempt._execute(attempt)
        self._actor()
        _require(not self._closed and run.committed.transition is transition is attempt._transition
                 and run.lease is attempt._lease and run.fds is attempt._fds)
        self._run = run
        return run.evidence

    def close(self) -> None:
        self._actor()
        if self._closed:
            # Completion ports cannot seal the owner's window prematurely and
            # leave a usable run behind when the owner seals it in finally.
            self._run = None
        self._closed = True

    def confirmed(self) -> _PublicationRun:
        self._actor()
        run = self._run
        _require(self._closed and run is not None and type(run.initial) is reservation._WitnessHead)
        return run
