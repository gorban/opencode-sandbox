"""Project one authenticated ordinary pool snapshot into discovery headroom."""

from dataclasses import dataclass, field, fields
from enum import Enum

from .contracts import MAX_PROVIDER_SLOTS
from .standing_approval import _DIGEST
from .standing_policy_records import ExposureLimits, ExposureObservation, PolicyError, _matches, number, require

_REFUSAL = "policy_invalid_exposure_snapshot"
_MAX_ROWS = 4_096


class SettlementOutcome(Enum):
    VERIFIED_CHARGED = "verified_charged"
    VERIFIED_NO_SEND = "verified_no_send"


@dataclass(frozen=True, slots=True)
class PoolBinding:
    """Identity of a concrete attested window and complete ledger revision."""

    scope: str = field(repr=False)
    units: str
    window: str
    epoch: int
    revision: int
    snapshot_digest: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class SettledDebit:
    """A terminal debit retaining the operation's original reservation bounds."""

    operation: str = field(repr=False)
    epoch: int
    reserved_attempts: int
    reserved_usage: int
    attempts: int
    usage: int
    outcome: SettlementOutcome


@dataclass(frozen=True, slots=True)
class OutstandingDebit:
    """A still-active claim, including accepted work awaiting settlement."""

    operation: str = field(repr=False)
    epoch: int
    attempts: int
    reserved_usage: int
    unresolved: bool


@dataclass(frozen=True, slots=True)
class PoolSnapshot:
    """Complete normalized view, including independently established pool holds."""

    binding: PoolBinding
    settled: tuple[SettledDebit, ...] = field(repr=False)
    outstanding: tuple[OutstandingDebit, ...] = field(repr=False)
    held: bool


def _complete(value: object, dto: type) -> bool:
    return type(value) is dto and all(hasattr(value, item.name) for item in fields(dto))


def _valid_limits(limits: ExposureLimits) -> bool:
    if not _complete(limits, ExposureLimits):
        return False
    try:
        ExposureLimits.__post_init__(limits)
    except PolicyError:
        return False
    return True


def _valid_binding(binding: PoolBinding) -> bool:
    return (
        _complete(binding, PoolBinding)
        and all(type(token) is str for token in (binding.scope, binding.units, binding.window))
        and number(binding.epoch)
        and number(binding.revision, 0)
        and _matches(_DIGEST, binding.snapshot_digest)
    )


def _validate_envelope(
    canonical_limits: ExposureLimits, expected: PoolBinding, rule_limits: tuple[ExposureLimits, ...],
    snapshot: PoolSnapshot,
) -> None:
    require(_valid_limits(canonical_limits) and _valid_binding(expected), _REFUSAL)
    require(type(rule_limits) is tuple and 1 <= len(rule_limits) <= MAX_PROVIDER_SLOTS, _REFUSAL)
    require(all(_valid_limits(rule) for rule in rule_limits), _REFUSAL)
    require(all(rule == canonical_limits for rule in rule_limits), _REFUSAL)
    require(
        (canonical_limits.scope, canonical_limits.units, canonical_limits.window)
        == (expected.scope, expected.units, expected.window),
        _REFUSAL,
    )
    require(
        _complete(snapshot, PoolSnapshot)
        and _valid_binding(snapshot.binding)
        and snapshot.binding == expected
        and type(snapshot.settled) is tuple
        and type(snapshot.outstanding) is tuple
        and len(snapshot.settled) + len(snapshot.outstanding) <= _MAX_ROWS
        and type(snapshot.held) is bool,
        _REFUSAL,
    )


def _claim_operation(operation: str, seen: set[str]) -> None:
    require(_matches(_DIGEST, operation) and operation not in seen, _REFUSAL)
    seen.add(operation)


def _valid_settled(debit: SettledDebit, epoch: int) -> bool:
    return (
        _complete(debit, SettledDebit)
        and number(debit.epoch) and debit.epoch == epoch
        and number(debit.reserved_attempts) and number(debit.reserved_usage)
        and number(debit.attempts, 0) and number(debit.usage, 0)
    )


def _settled_totals(
    rows: tuple[SettledDebit, ...], epoch: int, seen: set[str],
) -> tuple[int, int]:
    attempts = usage = 0
    for debit in rows:
        require(_valid_settled(debit, epoch), _REFUSAL)
        _claim_operation(debit.operation, seen)
        if debit.outcome is SettlementOutcome.VERIFIED_CHARGED:
            require(debit.attempts == debit.reserved_attempts and debit.usage <= debit.reserved_usage, _REFUSAL)
        else:
            require(debit.outcome is SettlementOutcome.VERIFIED_NO_SEND and debit.attempts == debit.usage == 0, _REFUSAL)
        attempts += debit.attempts
        usage += debit.usage
    return attempts, usage


def _outstanding_totals(
    rows: tuple[OutstandingDebit, ...], epoch: int, seen: set[str],
) -> tuple[int, int, bool]:
    attempts = usage = 0
    held = False
    for debit in rows:
        require(
            _complete(debit, OutstandingDebit)
            and number(debit.epoch) and debit.epoch <= epoch
            and number(debit.attempts) and number(debit.reserved_usage)
            and type(debit.unresolved) is bool,
            _REFUSAL,
        )
        _claim_operation(debit.operation, seen)
        if debit.epoch == epoch:
            attempts += debit.attempts
            usage += debit.reserved_usage
        held = held or debit.unresolved or debit.epoch < epoch
    return attempts, usage, held


def project_exposure(
    canonical_limits: ExposureLimits, *, expected: PoolBinding, rule_limits: tuple[ExposureLimits, ...],
    snapshot: PoolSnapshot,
) -> ExposureObservation:
    """Return shared headroom from already authenticated, complete and current inputs.

    The owner establishes continuity, canonical mapping, the full ordinary rule
    cohort and settlement provenance. The owner keeps unresolved attribution
    held, including earlier terminal debits that may affect this window.
    """
    _validate_envelope(canonical_limits, expected, rule_limits, snapshot)
    seen: set[str] = set()
    settled_attempts, settled_usage = _settled_totals(snapshot.settled, expected.epoch, seen)
    active_attempts, active_usage, active_hold = _outstanding_totals(snapshot.outstanding, expected.epoch, seen)
    requests_remaining = canonical_limits.requests - settled_attempts - active_attempts
    concurrency_remaining = canonical_limits.concurrency - len(snapshot.outstanding)
    usage_remaining = canonical_limits.usage - settled_usage - active_usage
    if snapshot.held or active_hold or min(requests_remaining, concurrency_remaining, usage_remaining) < 0:
        return ExposureObservation(canonical_limits, True, 0, 0, 0)
    return ExposureObservation(canonical_limits, False, requests_remaining, concurrency_remaining, usage_remaining)
