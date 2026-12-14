"""Compare the two independently held observations of an ordinary text reply."""

from dataclasses import dataclass
from hashlib import sha256

from .contracts import ProviderIntegrityError
from .exposure_accounting import _valid_binding
from .ordinary_active_turn import _AcceptedSpend, _TurnKey, _validate_accepted
from .ordinary_composer import _BootMoment, _time_in_scope, _valid_moment
from .ordinary_exposure_reservation import RecordedReservation
from .ordinary_first_dispatch import _FirstWriteReceipt, _native_return_commitment
from .prepared_route import PreparedRouteBinding, _digest, _opaque_id
from .standing_policy_records import number

_REFUSAL = "ordinary_text_result_refused"
_MAX_TEXT_BYTES = 4096


@dataclass(frozen=True, slots=True, repr=False)
class _ResultScope:
    binding: PreparedRouteBinding
    owner: str
    holder: str
    attempt: str
    operation: str
    reservation_commit: str
    first_write_receipt: str
    application_request_sha256: str
    worker_transfer_commitment: str
    endpoint_commitment: str


@dataclass(frozen=True, slots=True, repr=False)
class _UsagePolicy:
    units: str
    max_input: int
    max_output: int
    require_total: bool


@dataclass(frozen=True, slots=True, repr=False)
class _HeldTextResultOrigin:
    receipt: _FirstWriteReceipt
    recorded_reservation: RecordedReservation
    accepted: _AcceptedSpend
    worker_transfer_commitment: str
    cutoff: _BootMoment
    application_observer: str
    response_association: str
    native_observer: str
    holder_session: str
    prompt_correlation: str
    usage_policy: _UsagePolicy
    native_packet_sha256: str

    def __repr__(self) -> str:
        return "_HeldTextResultOrigin(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _TextUsage:
    units: str
    input_count: int
    output_count: int
    total_count: int | None


@dataclass(frozen=True, slots=True, repr=False)
class _TerminalResult:
    terminal_id: str
    transcript_sha256: str
    terminal_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class _ObservedTextResult:
    scope: _ResultScope
    observer: str
    terminal: _TerminalResult
    observed_at: _BootMoment
    complete: bool
    inference_count: int
    tool_callbacks: int
    tool_attempts: int
    tool_executions: int
    tool_declarations: int
    tool_external_effects: int
    text: bytes
    usage: _TextUsage


@dataclass(frozen=True, slots=True, repr=False)
class _ApplicationTextResult:
    response_association: str
    observed: _ObservedTextResult


@dataclass(frozen=True, slots=True, repr=False)
class _NativeTextResult:
    holder_session: str
    prompt_correlation: str
    observed: _ObservedTextResult
    native_packet_sha256: str

    def __repr__(self) -> str:
        return "_NativeTextResult(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _MatchedTextResult:
    receipt: _FirstWriteReceipt
    response_association: str
    application_terminal: _TerminalResult
    holder_session: str
    prompt_correlation: str
    native_terminal: _TerminalResult
    text_size: int
    text_sha256: str
    usage: _TextUsage

    def __repr__(self) -> str:
        return "_MatchedTextResult(<redacted>)"


def _require(condition: bool) -> None:
    if not condition:
        raise ProviderIntegrityError(_REFUSAL) from None


def _validate_reservation(origin: _HeldTextResultOrigin) -> None:
    receipt, recorded = origin.receipt, origin.recorded_reservation
    _require(type(recorded) is RecordedReservation and recorded is receipt.recorded_reservation)
    _require(_valid_binding(recorded.pool) and number(recorded.pool.revision))
    digests = (recorded.file_sha256, recorded.frame_sha256, recorded.commit_id, recorded.pool.snapshot_digest)
    _require(all(_digest(value) for value in digests) and len(set(digests)) == len(digests))
    _require(_digest(recorded.operation) and _digest(recorded.provider_application_request_sha256))
    _require((recorded.operation, recorded.commit_id, recorded.provider_application_request_sha256) == (
        receipt.operation, receipt.durable_spend_receipt, receipt.provider_application_sha256,
    ))


def _validate_scope(scope: _ResultScope) -> None:
    _require(type(scope) is _ResultScope and type(scope.binding) is PreparedRouteBinding)
    scope.binding.__post_init__()
    _require(all(_opaque_id(value) for value in (scope.owner, scope.holder, scope.attempt)))
    _require(all(_digest(value) for value in (
        scope.operation, scope.reservation_commit, scope.first_write_receipt, scope.application_request_sha256,
        scope.worker_transfer_commitment, scope.endpoint_commitment,
    )))


def _scope_for_origin(origin: _HeldTextResultOrigin) -> _ResultScope:
    _require(type(origin) is _HeldTextResultOrigin and type(origin.receipt) is _FirstWriteReceipt)
    receipt = origin.receipt
    scope = _ResultScope(
        receipt.binding, receipt.owner_instance, receipt.holder, receipt.attempt, receipt.operation,
        receipt.durable_spend_receipt, receipt.first_write_receipt, receipt.provider_application_sha256,
        receipt.original_worker_transfer_commitment, receipt.endpoint_commitment,
    )
    _validate_scope(scope)
    _validate_reservation(origin)
    _require(_digest(origin.worker_transfer_commitment)
             and scope.worker_transfer_commitment == origin.worker_transfer_commitment)
    key = _TurnKey(scope.binding, scope.owner, scope.holder, scope.attempt,
                   receipt.grant_commitment, scope.endpoint_commitment)
    expected = _AcceptedSpend(key, scope.reservation_commit, scope.first_write_receipt,
                              scope.application_request_sha256, receipt.accepted_at)
    _validate_accepted(expected)
    _validate_accepted(origin.accepted)
    _require(expected == origin.accepted)
    return scope


def _validate_policy(origin: _HeldTextResultOrigin) -> None:
    policy = origin.usage_policy
    _require(type(policy) is _UsagePolicy and _opaque_id(policy.units)
             and number(policy.max_input) and number(policy.max_output)
             and type(policy.require_total) is bool)
    _require(all(_opaque_id(value) for value in (
        origin.application_observer, origin.response_association, origin.native_observer,
        origin.holder_session, origin.prompt_correlation,
    )) and origin.application_observer != origin.native_observer)


def _validate_usage(usage: _TextUsage, policy: _UsagePolicy) -> None:
    _require(type(usage) is _TextUsage and _opaque_id(usage.units) and usage.units == policy.units)
    _require(number(usage.input_count) and usage.input_count <= policy.max_input
             and number(usage.output_count) and usage.output_count <= policy.max_output)
    if policy.require_total or usage.total_count is not None:
        _require(number(usage.total_count) and usage.total_count == usage.input_count + usage.output_count)


def _validate_observation(
    observed: _ObservedTextResult, scope: _ResultScope, observer: str, policy: _UsagePolicy,
) -> str:
    _require(type(observed) is _ObservedTextResult)
    _validate_scope(observed.scope)
    _require(observed.scope == scope and _opaque_id(observed.observer) and observed.observer == observer)
    terminal = observed.terminal
    _require(type(terminal) is _TerminalResult and _opaque_id(terminal.terminal_id)
             and _digest(terminal.transcript_sha256) and _digest(terminal.terminal_sha256))
    _require(observed.complete is True and type(observed.inference_count) is int and observed.inference_count == 1)
    _require(all(type(count) is int and count == 0 for count in (
        observed.tool_callbacks, observed.tool_attempts, observed.tool_executions,
        observed.tool_declarations, observed.tool_external_effects,
    )))
    _require(type(observed.text) is bytes and 1 <= len(observed.text) <= _MAX_TEXT_BYTES)
    _validate_usage(observed.usage, policy)
    return observed.text.decode("utf-8", errors="strict")


def _validate_result_identities(
    origin: _HeldTextResultOrigin, scope: _ResultScope, application: _TerminalResult, native: _TerminalResult,
) -> None:
    recorded = origin.recorded_reservation
    origin_digests = (
        scope.application_request_sha256, scope.worker_transfer_commitment, scope.operation,
        scope.reservation_commit, scope.first_write_receipt, scope.endpoint_commitment,
        origin.receipt.grant_commitment, recorded.file_sha256, recorded.frame_sha256, recorded.pool.snapshot_digest,
        origin.native_packet_sha256, origin.receipt.native_return_sha256,
    )
    _require(all(origin_digests.count(value) == 1 for value in (
        scope.operation, scope.worker_transfer_commitment,
        origin.native_packet_sha256, origin.receipt.native_return_sha256,
    )))
    # One observer may report a single record as both its transcript and terminal.
    application_digests = {application.transcript_sha256, application.terminal_sha256}
    native_digests = {native.transcript_sha256, native.terminal_sha256}
    _require(application.terminal_id != native.terminal_id and application_digests.isdisjoint(native_digests))
    binding = scope.binding
    binding_digests = (binding.config_digest, binding.placement_digest, binding.exposure_digest)
    _require(application_digests.union(native_digests).isdisjoint(origin_digests + binding_digests))


def _match_initial_text_result(
    origin: _HeldTextResultOrigin, application: _ApplicationTextResult, native: _NativeTextResult,
    now: _BootMoment, /,
) -> _MatchedTextResult:
    """Return agreement evidence. Comparison has no effects or authority."""
    try:
        scope = _scope_for_origin(origin)
        _validate_policy(origin)
        _require(type(application) is _ApplicationTextResult and _opaque_id(application.response_association)
                 and application.response_association == origin.response_association)
        _require(type(native) is _NativeTextResult and _opaque_id(native.holder_session)
                 and _opaque_id(native.prompt_correlation)
                 and native.holder_session == origin.holder_session
                 and native.prompt_correlation == origin.prompt_correlation)
        _require(_digest(origin.native_packet_sha256) and _digest(native.native_packet_sha256)
                 and origin.native_packet_sha256 == native.native_packet_sha256
                 and _digest(origin.receipt.native_return_sha256))
        app, holder = application.observed, native.observed
        policy, cutoff = origin.usage_policy, origin.cutoff
        # Strict UTF-8 is one-to-one, so equality without normalization preserves byte identity.
        texts_agree = (
            _validate_observation(app, scope, origin.application_observer, policy)
            == _validate_observation(holder, scope, origin.native_observer, policy)
        )
        _validate_result_identities(origin, scope, app.terminal, holder.terminal)
        _require(_native_return_commitment(
            scope.binding.registration.provider, scope.holder, scope.attempt, scope.operation,
            scope.worker_transfer_commitment, native.holder_session, native.prompt_correlation,
            native.native_packet_sha256,
        ) == origin.receipt.native_return_sha256)
        _require(_valid_moment(cutoff))
        accepted_at = _time_in_scope(origin.receipt.accepted_at, cutoff)
        observed_now = _time_in_scope(now, cutoff)
        _require(all(
            accepted_at <= _time_in_scope(result.observed_at, cutoff) <= observed_now for result in (app, holder)
        ))
        _require(texts_agree and app.usage == holder.usage)
    except Exception:
        raise ProviderIntegrityError(_REFUSAL) from None
    return _MatchedTextResult(
        origin.receipt, application.response_association, app.terminal,
        native.holder_session, native.prompt_correlation, holder.terminal,
        len(app.text), sha256(app.text).hexdigest(), app.usage,
    )
