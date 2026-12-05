"""Build inert canonical base bytes for one independently attributed charge."""

from dataclasses import asdict, dataclass, replace

from . import ordinary_exposure_reservation as reservation
from .contracts import ProviderIntegrityError
from .exposure_accounting import PoolBinding, PoolSnapshot, SettledDebit, SettlementOutcome, _valid_binding, project_exposure
from .ordinary_composer import _valid_moment
from .ordinary_first_dispatch import _FirstWriteReceipt
from .prepared_route import PreparedRouteBinding, _digest, _opaque_id
from .standing_policy_records import ExposureLimits, canonical, digest, number

_REFUSAL = "ordinary_charged_candidate_refused"
_CHARGE_DOMAIN = "ordinary-exposure-terminal-charge-v1"


@dataclass(frozen=True, slots=True, repr=False)
class _ActiveJournalReadback(reservation._Redacted):
    pool: PoolBinding
    cohort: str
    file_sha256: str
    frame_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class _HeldCharge(reservation._Redacted):
    receipt: _FirstWriteReceipt
    recorded: reservation.RecordedReservation
    intent: reservation.ReservationIntent
    witness: reservation._WitnessHead
    journal: _ActiveJournalReadback
    snapshot: PoolSnapshot
    limits: ExposureLimits
    rule_limits: tuple[ExposureLimits, ...]
    usage_observer: str
    terminal_association: str
    charge_units: str


@dataclass(frozen=True, slots=True, repr=False)
class _ChargeScope(reservation._Redacted):
    route: PreparedRouteBinding
    owner: str
    holder: str
    attempt: str
    endpoint_commitment: str
    worker_transfer_commitment: str
    first_write_receipt: str
    application_request_sha256: str
    operation: str
    reservation_commit: str
    pool: PoolBinding
    file_sha256: str
    frame_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class _ChargedUsage(reservation._Redacted):
    scope: _ChargeScope
    observer: str
    terminal_association: str
    units: str
    attempts: int
    usage: int
    terminal_evidence_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class _ChargedCandidate(reservation._Redacted):
    operation: str
    prior_reservation_commit: str
    prior_file_sha256: str
    prior_frame_sha256: str
    before: PoolBinding
    after: PoolBinding
    terminal_charge_commitment: str
    base: bytes
    base_sha256: str


def _require(condition: bool) -> None:
    if not condition:
        raise ProviderIntegrityError(_REFUSAL) from None


def _validate_scope(scope: _ChargeScope) -> None:
    _require(type(scope) is _ChargeScope and type(scope.route) is PreparedRouteBinding)
    PreparedRouteBinding.__post_init__(scope.route)
    _require(_valid_binding(scope.pool) and all(_opaque_id(value) for value in (
        scope.owner, scope.holder, scope.attempt,
    )))
    _require(all(_digest(value) for value in (
        scope.endpoint_commitment, scope.worker_transfer_commitment, scope.first_write_receipt,
        scope.application_request_sha256, scope.operation, scope.reservation_commit,
        scope.file_sha256, scope.frame_sha256,
    )))


def _scope_for_receipt(held: _HeldCharge) -> _ChargeScope:
    receipt, recorded = held.receipt, held.recorded
    _require(type(receipt) is _FirstWriteReceipt and type(recorded) is reservation.RecordedReservation
             and receipt.recorded_reservation is recorded)
    scope = _ChargeScope(
        receipt.binding, receipt.owner_instance, receipt.holder, receipt.attempt, receipt.endpoint_commitment,
        receipt.original_worker_transfer_commitment, receipt.first_write_receipt, receipt.provider_application_sha256,
        receipt.operation, receipt.durable_spend_receipt, recorded.pool, recorded.file_sha256, recorded.frame_sha256,
    )
    _validate_scope(scope)
    _require(all(_digest(value) for value in (
        recorded.operation, recorded.commit_id, recorded.provider_application_request_sha256,
        receipt.grant_commitment,
    )) and _valid_moment(receipt.accepted_at))
    _require((recorded.operation, recorded.commit_id, recorded.provider_application_request_sha256)
             == (scope.operation, scope.reservation_commit, scope.application_request_sha256))
    return scope


def _same_window(prior: PoolBinding, current: PoolBinding) -> bool:
    return (prior.scope, prior.units, prior.window, prior.epoch) == (
        current.scope, current.units, current.window, current.epoch,
    )


def _validate_witness(held: _HeldCharge, scope: _ChargeScope) -> None:
    witness, journal = held.witness, held.journal
    reservation._check_head(witness)
    _require(witness.phase is reservation._Phase.RECORDED_UNRESOLVED and type(journal) is _ActiveJournalReadback)
    proposal = witness.proposal
    _require(_valid_binding(journal.pool) and _opaque_id(journal.cohort)
             and _digest(journal.file_sha256) and _digest(journal.frame_sha256))
    _require((proposal.pool, proposal.operation, proposal.file_sha256, proposal.frame_sha256, witness.commit_id)
             == (scope.pool, scope.operation, scope.file_sha256, scope.frame_sha256, scope.reservation_commit))
    _require((journal.pool, journal.cohort, journal.file_sha256, journal.frame_sha256)
             == (scope.pool, proposal.base.cohort, scope.file_sha256, scope.frame_sha256))
    base = proposal.base
    _require(_same_window(base.pool, proposal.pool) and proposal.pool.revision == base.pool.revision + 1
             and base.pool.snapshot_digest != proposal.pool.snapshot_digest
             and base.file_sha256 != proposal.file_sha256 and base.commit_id != witness.commit_id)


def _validate_intent(held: _HeldCharge, scope: _ChargeScope) -> None:
    intent, proposal = held.intent, held.witness.proposal
    reservation._validate_intent(intent)
    _require(intent.route == scope.route and intent.operation == scope.operation and intent.owner == scope.owner
             and intent.pool == proposal.base.pool and intent.cohort == proposal.base.cohort)
    _require(intent.route.auth_mode == "subscription" and intent.route.registration.provider in ("google", "claude")
             and intent.generation == intent.route.registration.generation)
    _require(intent.grant_commitment == held.receipt.grant_commitment == proposal.grant_commitment
             and intent.generation == proposal.generation and intent.submission_commitment == proposal.submission_commitment
             and intent.worker_transfer_commitment == scope.worker_transfer_commitment)
    _require(reservation._commitment(
        "ordinary-exposure-owner-v1", [intent.owner, intent.generation, intent.submission_commitment],
    ) == proposal.owner_commitment)


def _validate_commitment_domains(held: _HeldCharge, scope: _ChargeScope, usage: _ChargedUsage) -> None:
    intent, proposal = held.intent, held.witness.proposal
    origin_digests = {
        scope.reservation_commit, scope.first_write_receipt, scope.application_request_sha256,
        scope.endpoint_commitment, intent.grant_commitment, intent.submission_commitment, proposal.owner_commitment,
        intent.retirement_commitment, intent.custody_commitment, intent.worker_body_sha256,
        scope.file_sha256, scope.frame_sha256, proposal.base.file_sha256, proposal.base.commit_id,
        proposal.base.pool.snapshot_digest, scope.pool.snapshot_digest,
    }
    segregated = {scope.operation, scope.worker_transfer_commitment, usage.terminal_evidence_sha256}
    _require(len(segregated) == 3 and segregated.isdisjoint(origin_digests))
    route = scope.route
    _require(usage.terminal_evidence_sha256 not in (
        route.config_digest, route.placement_digest, route.exposure_digest,
    ))


def _validate_usage(held: _HeldCharge, scope: _ChargeScope, usage: _ChargedUsage) -> None:
    _require(type(usage) is _ChargedUsage)
    _validate_scope(usage.scope)
    _require(usage.scope == scope and all(_opaque_id(value) for value in (
        held.usage_observer, held.terminal_association, usage.observer, usage.terminal_association,
    )))
    _require((usage.observer, usage.terminal_association) == (held.usage_observer, held.terminal_association))
    _require(type(usage.units) is str and type(held.charge_units) is str
             and usage.units == held.charge_units == scope.pool.units)
    _require(number(usage.attempts) and usage.attempts == held.intent.attempts
             and number(usage.usage, 0) and usage.usage <= held.intent.reserved_usage
             and _digest(usage.terminal_evidence_sha256))
    _validate_commitment_domains(held, scope, usage)


def _charged_snapshot(held: _HeldCharge, scope: _ChargeScope, usage: _ChargedUsage) -> PoolSnapshot:
    snapshot, intent = held.snapshot, held.intent
    project_exposure(held.limits, expected=scope.pool, rule_limits=held.rule_limits, snapshot=snapshot)
    _require(reservation._pool_digest(reservation._snapshot_record(snapshot, held.limits)) == scope.pool.snapshot_digest)
    matching = tuple(row for row in snapshot.outstanding if row.operation == scope.operation)
    _require(len(matching) == 1 and number(scope.pool.revision + 1, 0))
    row = matching[0]
    _require(row.unresolved is True and (row.epoch, row.attempts, row.reserved_usage)
             == (scope.pool.epoch, intent.attempts, intent.reserved_usage))
    debit = SettledDebit(
        row.operation, row.epoch, intent.attempts, intent.reserved_usage, usage.attempts, usage.usage,
        SettlementOutcome.VERIFIED_CHARGED,
    )
    return PoolSnapshot(
        binding=replace(scope.pool, revision=scope.pool.revision + 1),
        settled=snapshot.settled + (debit,),
        outstanding=tuple(candidate for candidate in snapshot.outstanding if candidate is not row),
        held=snapshot.held,
    )


def _build_charged_candidate(held: _HeldCharge, usage: _ChargedUsage, /) -> _ChargedCandidate:
    """Build bytes for later owner review, without creating a head or granting any effect."""
    try:
        _require(type(held) is _HeldCharge)
        scope = _scope_for_receipt(held)
        _validate_witness(held, scope)
        _validate_intent(held, scope)
        _validate_usage(held, scope, usage)
        snapshot = _charged_snapshot(held, scope, usage)
        record = reservation._snapshot_record(snapshot, held.limits)
        binding = snapshot.binding
        after = PoolBinding(
            scope=binding.scope, units=binding.units, window=binding.window,
            epoch=binding.epoch, revision=binding.revision,
            snapshot_digest=reservation._pool_digest(record),
        )
        successor = PoolSnapshot(
            binding=after, settled=snapshot.settled, outstanding=snapshot.outstanding, held=snapshot.held,
        )
        project_exposure(held.limits, expected=after, rule_limits=held.rule_limits, snapshot=successor)
        base = canonical({"version": 1, "kind": "base", "cohort": held.intent.cohort, **record})
        _require(len(base) <= reservation._MAX_BYTES)
        charge = reservation._commitment(_CHARGE_DOMAIN, [
            asdict(scope), usage.observer, usage.terminal_association, usage.units, usage.attempts,
            usage.usage, usage.terminal_evidence_sha256,
        ])
        return _ChargedCandidate(
            scope.operation, scope.reservation_commit, scope.file_sha256, scope.frame_sha256, scope.pool,
            after, charge, base, digest(base),
        )
    except Exception:
        raise ProviderIntegrityError(_REFUSAL) from None
