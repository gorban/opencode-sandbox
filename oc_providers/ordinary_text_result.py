"""Compare the two independently held observations of an ordinary text reply."""

from dataclasses import dataclass
from hashlib import sha256

from oc_claude import text_protocol as claude_text
from oc_google import text_protocol as google_text

from . import ordinary_first_dispatch as dispatch
from . import ordinary_first_request as request
from . import ordinary_generation_switch as switch
from .catalog import DiscoveryUiMode
from .contracts import ProviderIntegrityError
from .exposure_accounting import _valid_binding
from .ordinary_active_turn import _AcceptedSpend, _TurnKey, _validate_accepted
from .ordinary_composer import _BootMoment, _time_in_scope, _valid_moment
from .ordinary_exposure_reservation import RecordedReservation
from .ordinary_first_dispatch import _FirstWriteReceipt
from .prepared_route import PreparedRouteBinding, _digest, _opaque_id
from .standing_policy_records import number

_REFUSAL = "ordinary_text_result_refused"
_MAX_TEXT_BYTES = 4096
_MAX_NATIVE_RECORDS = 17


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
class _NativeCapture:
    scope: _ResultScope
    observer: str
    holder_session: str
    prompt_correlation: str
    native_packet_sha256: str
    terminal_id: str
    observed_at: _BootMoment
    complete: bool
    inference_count: int
    tool_callbacks: int
    tool_attempts: int
    tool_executions: int
    tool_declarations: int
    tool_external_effects: int
    transcript: bytes

    def __repr__(self) -> str:
        return "_NativeCapture(<redacted>)"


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
    PreparedRouteBinding.__post_init__(scope.binding)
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


def _origin_result_digests(origin: _HeldTextResultOrigin, scope: _ResultScope) -> tuple[str | None, ...]:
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
    binding = scope.binding
    return (*origin_digests, binding.config_digest, binding.placement_digest, binding.exposure_digest)


def _validate_result_identities(
    origin: _HeldTextResultOrigin, scope: _ResultScope, application: _TerminalResult, native: _TerminalResult,
    predecessor_digests: tuple[str, ...] = (),
) -> None:
    origin_digests = _origin_result_digests(origin, scope)
    # One observer may report a single record as both its transcript and terminal.
    application_digests = {application.transcript_sha256, application.terminal_sha256}
    native_digests = {native.transcript_sha256, native.terminal_sha256}
    _require(application.terminal_id != native.terminal_id and application_digests.isdisjoint(native_digests))
    _require(application_digests.union(native_digests).isdisjoint(origin_digests + predecessor_digests))


def _check_cutoffs(cutoff: _BootMoment, switch_cutoff: _BootMoment) -> None:
    _require(_valid_moment(cutoff) and _valid_moment(switch_cutoff))
    _require((cutoff.domain, cutoff.boot_id, cutoff.resume_epoch)
             == (switch_cutoff.domain, switch_cutoff.boot_id, switch_cutoff.resume_epoch)
             and cutoff.nanoseconds <= switch_cutoff.nanoseconds)


def _scoped_time(moment: _BootMoment, cutoff: _BootMoment, switch_cutoff: _BootMoment | None) -> int:
    if switch_cutoff is not None:
        _time_in_scope(moment, switch_cutoff)
    return _time_in_scope(moment, cutoff)


def _validate_native_capture(
    origin: _HeldTextResultOrigin, captured: _NativeCapture, scope: _ResultScope,
) -> None:
    _require(type(captured) is _NativeCapture)
    _validate_scope(captured.scope)
    _require(all(_opaque_id(value) for value in (
        captured.observer, captured.holder_session, captured.prompt_correlation, captured.terminal_id,
    )))
    _require(captured.scope == scope and captured.observer == origin.native_observer
             and captured.holder_session == origin.holder_session
             and captured.prompt_correlation == origin.prompt_correlation)
    _require(_digest(captured.native_packet_sha256) and _digest(origin.native_packet_sha256)
             and captured.native_packet_sha256 == origin.native_packet_sha256)
    _require(captured.complete is True and type(captured.inference_count) is int and captured.inference_count == 1)
    _require(all(type(count) is int and count == 0 for count in (
        captured.tool_callbacks, captured.tool_attempts, captured.tool_executions,
        captured.tool_declarations, captured.tool_external_effects,
    )))
    policy = origin.usage_policy
    _require(policy.units == "tokens" and policy.require_total is (scope.binding.registration.provider == "google"))


def _validate_native_return(
    origin: _HeldTextResultOrigin, scope: _ResultScope, *, replacement: bool,
) -> None:
    _require(_digest(origin.receipt.native_return_sha256))
    commitment = dispatch._replacement_native_return_commitment if replacement else dispatch._native_return_commitment
    # Both domains validate the exact provider-specific session and correlation grammar.
    _require(commitment(
        scope.binding.registration.provider, scope.holder, scope.attempt, scope.operation,
        scope.worker_transfer_commitment, origin.holder_session, origin.prompt_correlation,
        origin.native_packet_sha256,
    ) == origin.receipt.native_return_sha256)


def _native_frames(packet: bytes, *, google: bool) -> tuple[bytes, ...]:
    limit = google_text.MAX_ACP_REPLY if google else _MAX_NATIVE_RECORDS * claude_text._FRAME_BYTES
    _require(type(packet) is bytes and 0 < len(packet) <= limit)
    _require(packet.endswith(b"\n") and b"\r" not in packet and 2 <= packet.count(b"\n") <= _MAX_NATIVE_RECORDS)
    records = packet[:-1].split(b"\n")
    _require(all(records))
    frames = tuple(record + b"\n" for record in records)
    if not google:
        _require(all(len(frame) <= claude_text._FRAME_BYTES for frame in frames))
    return frames


def _decode_native_text(
    captured: _NativeCapture, origin: _HeldTextResultOrigin, frames: tuple[bytes, ...], terminal_sha256: str,
    *, google: bool, fixed: bool,
) -> tuple[bytes, _TextUsage]:
    policy = origin.usage_policy
    if google:
        reply = google_text.collect_reply(
            captured.transcript, session_id=origin.holder_session,
            prompt_limit=policy.max_input, output_limit=policy.max_output,
        )
        total = reply.input_tokens + reply.output_tokens
    else:
        reply = claude_text.read_native_turn(
            frames, session=origin.holder_session, challenge=origin.prompt_correlation,
            model=origin.receipt.binding.model, max_input=policy.max_input, max_output=policy.max_output,
        )
        _require(reply.terminal_digest == terminal_sha256)
        total = None
    if fixed:
        _require(reply.text == "ok")
    return reply.text.encode("utf-8", errors="strict"), _TextUsage(
        policy.units, reply.input_tokens, reply.output_tokens, total,
    )


def _decode_native(
    origin: _HeldTextResultOrigin, captured: _NativeCapture, now: _BootMoment,
    switch_cutoff: _BootMoment | None, *, replacement: bool, fixed: bool,
) -> _NativeTextResult:
    try:
        scope = _scope_for_origin(origin)
        _validate_policy(origin)
        _validate_native_capture(origin, captured, scope)
        cutoff = origin.cutoff
        if replacement:
            _check_cutoffs(cutoff, switch_cutoff)
        else:
            _require(_valid_moment(cutoff))
        accepted_at = _scoped_time(origin.receipt.accepted_at, cutoff, switch_cutoff)
        observed_at = _scoped_time(captured.observed_at, cutoff, switch_cutoff)
        _require(accepted_at <= observed_at <= _scoped_time(now, cutoff, switch_cutoff))
        _validate_native_return(origin, scope, replacement=replacement)

        google = scope.binding.registration.provider == "google"
        _require(fixed or google)
        frames = _native_frames(captured.transcript, google=google)
        transcript_sha256 = sha256(captured.transcript).hexdigest()
        terminal_sha256 = sha256(frames[-1]).hexdigest()
        _require(transcript_sha256 != terminal_sha256 and {transcript_sha256, terminal_sha256}.isdisjoint(
            _origin_result_digests(origin, scope),
        ))
        text, usage = _decode_native_text(captured, origin, frames, terminal_sha256, google=google, fixed=fixed)
        terminal = _TerminalResult(captured.terminal_id, transcript_sha256, terminal_sha256)
        observed = _ObservedTextResult(
            captured.scope, captured.observer, terminal, captured.observed_at, captured.complete,
            captured.inference_count, captured.tool_callbacks, captured.tool_attempts, captured.tool_executions,
            captured.tool_declarations, captured.tool_external_effects, text, usage,
        )
        _validate_observation(observed, scope, origin.native_observer, origin.usage_policy)
        return _NativeTextResult(
            captured.holder_session, captured.prompt_correlation, observed, captured.native_packet_sha256,
        )
    except Exception:
        # Leave the decoder exception behind before raising the fixed refusal.
        pass
    raise ProviderIntegrityError(_REFUSAL) from None


def _decode_initial_fixed_native(
    origin: _HeldTextResultOrigin, captured: _NativeCapture, now: _BootMoment, /,
) -> _NativeTextResult:
    """Project an initial native reply for the independent result matcher."""
    return _decode_native(origin, captured, now, None, replacement=False, fixed=True)


def _decode_replacement_fixed_native(
    origin: _HeldTextResultOrigin, captured: _NativeCapture, now: _BootMoment, switch_cutoff: _BootMoment, /,
) -> _NativeTextResult:
    """Project a replacement native reply for the independent result matcher."""
    return _decode_native(origin, captured, now, switch_cutoff, replacement=True, fixed=True)


def _decode_initial_google_native(
    origin: _HeldTextResultOrigin, captured: _NativeCapture, now: _BootMoment, /,
) -> _NativeTextResult:
    """Project one bounded Google answer for the independent initial matcher."""
    return _decode_native(origin, captured, now, None, replacement=False, fixed=False)


def _decode_replacement_google_native(
    origin: _HeldTextResultOrigin, captured: _NativeCapture, now: _BootMoment, switch_cutoff: _BootMoment, /,
) -> _NativeTextResult:
    """Project one bounded Google answer for the independent replacement matcher."""
    return _decode_native(origin, captured, now, switch_cutoff, replacement=True, fixed=False)


def _validate_replacement_lineage(
    provenance: dispatch._ReplacementProvenance, lease: dispatch._SuccessorLease, cutoff: _BootMoment,
    *, selection=None,
) -> None:
    _require(type(provenance) is dispatch._ReplacementProvenance and type(lease) is dispatch._SuccessorLease)
    release, pins = provenance.release, provenance.switch_pins
    _require(type(release) is switch._Release and type(pins) is switch._SwitchPins
             and lease.release is release and release.pins is pins)
    _require(all(_opaque_id(value) for value in (
        provenance.handoff_id, provenance.owner_instance, provenance.attempt, provenance.foreground,
        provenance.workspace, provenance.transaction, lease.handoff_id, lease.owner_instance, lease.attempt,
        release.transaction,
    )))
    _require(_digest(lease.operation) and _digest(lease.canonical_scope) and _valid_binding(lease.prior_pool))
    switch._check_pins(pins)
    _require(release.transaction == provenance.transaction
             and (lease.handoff_id, lease.owner_instance, lease.attempt)
             == (provenance.handoff_id, provenance.owner_instance, provenance.attempt)
             and (provenance.foreground, provenance.workspace, provenance.attempt)
             == (pins.foreground, pins.workspace, pins.attempt))
    request._validate_selection(release.selection)
    _require(release.selection.context.placement.ui_mode is DiscoveryUiMode.FULL)
    if selection is not None:
        _require(release.selection == selection)
    switch._check_successor(pins, release.successor, release.selection)
    switch._check_scope(release.scopes, release.successor, pins.hold_authority)
    _require(lease.canonical_scope in release.scopes.canonical_scopes)
    _check_cutoffs(cutoff, pins.cutoff)
    started = _scoped_time(provenance.switch_started_at, cutoff, pins.cutoff)
    received = _scoped_time(provenance.release_received_at, cutoff, pins.cutoff)
    _require(started <= received)


def _validate_replacement_permit(
    permit: dispatch._SuccessorPermit, binding: PreparedRouteBinding, release: switch._Release,
) -> None:
    _require(type(permit) is dispatch._SuccessorPermit and type(permit.lease) is dispatch._SuccessorLease)
    _require(all(_opaque_id(value) for value in (
        permit.prior_native_session, permit.holder, permit.native_session,
        permit.transfer_id, permit.credential_generation,
    )))
    _require(all(_digest(value) for value in (
        permit.prior_operation, permit.prior_transfer_commitment, permit.transfer_commitment,
        permit.grant_commitment, permit.endpoint_commitment, permit.empty_generation_sha256,
    )))
    dispatch._validate_successor_bindings(permit, binding, release)
    dispatch._validate_successor_native_ids(binding.registration.provider, permit)
    if permit.prior_binding.registration.provider == "claude":
        _require(dispatch._CLAUDE_NATIVE_ID.fullmatch(permit.prior_native_session) is not None)
    _require(permit.prior_operation != permit.lease.operation
             and permit.prior_transfer_commitment != permit.transfer_commitment
             and permit.prior_native_session != permit.native_session)


def _validate_replacement_return(
    receipt: _FirstWriteReceipt, permit: dispatch._SuccessorPermit, correlation: str, packet: str,
) -> None:
    lease = permit.lease
    prior, recorded = lease.prior_pool, receipt.recorded_reservation
    _require(type(recorded) is RecordedReservation and _valid_binding(recorded.pool)
             and _digest(receipt.native_return_sha256) and _digest(packet))
    current = recorded.pool
    _require((current.scope, current.units, current.window, current.epoch, current.revision)
             == (prior.scope, prior.units, prior.window, prior.epoch, prior.revision + 1))
    _require((receipt.owner_instance, receipt.attempt, receipt.operation, receipt.holder,
              receipt.endpoint_commitment, receipt.grant_commitment, receipt.original_worker_transfer_commitment,
              receipt.binding.registration.generation)
             == (lease.owner_instance, lease.attempt, lease.operation, permit.holder, permit.endpoint_commitment,
                 permit.grant_commitment, permit.transfer_commitment, permit.credential_generation))
    provider = receipt.binding.registration.provider
    _require(_opaque_id(correlation) and correlation == ("3" if provider == "google" else permit.native_challenge))
    _require(dispatch._replacement_native_return_commitment(
        provider, receipt.holder, receipt.attempt, receipt.operation, permit.transfer_commitment,
        permit.native_session, correlation, packet,
    ) == receipt.native_return_sha256)


def _match_text_result(
    origin: _HeldTextResultOrigin, application: _ApplicationTextResult, native: _NativeTextResult,
    now: _BootMoment, scope: _ResultScope, *, switch_cutoff: _BootMoment | None = None,
    predecessor_digests: tuple[str, ...] = (),
) -> _MatchedTextResult:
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
    _validate_result_identities(origin, scope, app.terminal, holder.terminal, predecessor_digests)
    _require(_valid_moment(cutoff))
    accepted_at = _scoped_time(origin.receipt.accepted_at, cutoff, switch_cutoff)
    observed_now = _scoped_time(now, cutoff, switch_cutoff)
    _require(all(
        accepted_at <= _scoped_time(value.observed_at, cutoff, switch_cutoff) <= observed_now
        for value in (app, holder)
    ))
    _require(texts_agree and app.usage == holder.usage)
    return _MatchedTextResult(
        origin.receipt, application.response_association, app.terminal, native.holder_session,
        native.prompt_correlation, holder.terminal, len(app.text), sha256(app.text).hexdigest(), app.usage,
    )


def _match_initial_text_result(
    origin: _HeldTextResultOrigin, application: _ApplicationTextResult, native: _NativeTextResult,
    now: _BootMoment, /,
) -> _MatchedTextResult:
    """Return agreement evidence. Comparison has no effects or authority."""
    try:
        scope = _scope_for_origin(origin)
        _require(_digest(origin.receipt.native_return_sha256))
        _require(dispatch._native_return_commitment(
            scope.binding.registration.provider, scope.holder, scope.attempt, scope.operation,
            scope.worker_transfer_commitment, origin.holder_session, origin.prompt_correlation,
            origin.native_packet_sha256,
        ) == origin.receipt.native_return_sha256)
        return _match_text_result(origin, application, native, now, scope)
    except Exception:
        raise ProviderIntegrityError(_REFUSAL) from None


def _match_replacement_text_result(
    origin: _HeldTextResultOrigin, application: _ApplicationTextResult, native: _NativeTextResult,
    now: _BootMoment, written: dispatch._SuccessorWriteReceipt, permit: dispatch._SuccessorPermit,
    provenance: dispatch._ReplacementProvenance, /,
) -> _MatchedTextResult:
    """Compare observations of the exact replacement write retained by this invocation."""
    try:
        scope = _scope_for_origin(origin)
        _require(type(written) is dispatch._SuccessorWriteReceipt
                 and type(permit) is dispatch._SuccessorPermit
                 and written.receipt is origin.receipt and written.permit is permit
                 and written.provenance is provenance)
        lease = permit.lease
        _validate_replacement_lineage(provenance, lease, origin.cutoff)
        _validate_replacement_permit(permit, scope.binding, provenance.release)
        _require(scope.binding == provenance.release.successor.binding
                 and _opaque_id(origin.holder_session) and origin.holder_session == permit.native_session)
        _validate_replacement_return(origin.receipt, permit, origin.prompt_correlation, origin.native_packet_sha256)
        # The writer validates transfer_id and empty-generation association against the prepared worker.
        return _match_text_result(
            origin, application, native, now, scope, switch_cutoff=provenance.switch_pins.cutoff,
            predecessor_digests=(permit.prior_operation, permit.prior_transfer_commitment,
                                 lease.canonical_scope, permit.empty_generation_sha256),
        )
    except Exception:
        raise ProviderIntegrityError(_REFUSAL) from None
