"""Verify inert first-Read capture evidence for an approved stock worker."""

from collections.abc import Callable
from dataclasses import dataclass, fields, replace
from hashlib import sha256
import json

from oc_claude.text_protocol import _WIRE_BYTES as _CLAUDE_WIRE_BYTES
from oc_google.text_protocol import MAX_HTTP_BODY, _REQUEST_KEYS, _STOCK_SESSION, _stock_controls
from oc_google.tool_continuation import _user_prompt, _wire
from oc_openai.connection_state import reject_constant, unique_fields
from oc_openai.session_protocol import MAX_INTERACTIVE_HEADER, ReasoningVault, parse_worker_request

from . import ordinary_gemini_tool_ingress as gemini_ingress
from .catalog import ResolvedLaunchPlan
from .contracts import (
    MAX_PROVIDER_SLOTS, ExcludedInstance, InstancePreflight, PickerRow, ProviderIntegrityError, ReadinessState,
)
from .ordinary_composer import (
    _FORBIDDEN, _BootMoment, _Submission, _check_submission_route, _time_in_scope, _valid_moment,
)
from .ordinary_discovery_config import _MAX_EXCLUSIONS, _MAX_ROWS
from .ordinary_first_request import (
    ApprovedFirstWorkerTurn,
    _validate_submission,
    _validate_target,
    _wire_digest,
)
from .ordinary_selected_route import PreparedSelectionApproval, _validate_approval, _validate_plan
from .prepared_route import (
    _READ_JSON_LIMIT,
    PreparedRouteBinding,
    PreparedRouteProjection,
    _checked_read_config_bytes,
    _digest,
    _opaque_id,
    _project_prepared_worker_read_config,
    _ReadConfigCandidate,
    _ReadPolicyPins,
    _ReadQualification,
    _validate_read_binding,
    _validate_read_qualification,
    project_prepared_route,
)

_REFUSAL = "ordinary_first_read_capture_refused"
_PHASE = "CLOSED"
_SEPARATOR = b"\r\n\r\n"
_MAX_SIGNED = (1 << 63) - 1
_MAX_DEPTH = 16
_MAX_NODES = 4_096
_READ_PARAMETERS = {"type": "object"}
_READ_TOOL = {"type": "function", "name": "read", "parameters": _READ_PARAMETERS}
_READ_WIRE = _wire(_READ_TOOL)
_READ_PARAMETERS_SHA256 = sha256(_wire(_READ_PARAMETERS)).hexdigest()
_READ_TOOLS_SHA256 = sha256(_wire([_READ_TOOL])).hexdigest()
_ROLE_DOMAIN = b"oc-sandbox:ordinary-first-read:v1\0"
_ROLES = (
    "calibration-body", "original-http-frame", "original-http-body", "approved-whole-declaration",
    "read-policy", "worker-config", "google-projected-body",
)


class _Redacted:
    __slots__ = ()

    def __repr__(self) -> str:
        return self._representation


@dataclass(frozen=True, slots=True, repr=False)
class _TransferKey(_Redacted):
    _representation = "_TransferKey(<redacted>)"

    request_id: str
    event_id: str
    transfer_id: str
    attachment_id: str
    frame_id: str
    producer_id: str
    observation_id: str


@dataclass(frozen=True, slots=True, repr=False)
class _CaptureIntent(_Redacted):
    _representation = "_CaptureIntent(<redacted>)"

    submission: _Submission
    approved: ApprovedFirstWorkerTurn
    owner: str
    attempt: str
    worker: str
    key: _TransferKey
    stock_session: str


@dataclass(frozen=True, slots=True, repr=False)
class _ToolSpec(_Redacted):
    _representation = "_ToolSpec(<redacted>)"

    declaration: bytes
    parameters_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class _GeminiInputs(_Redacted):
    _representation = "_GeminiInputs(<redacted>)"

    scope: gemini_ingress._Scope
    manifest: gemini_ingress._Manifest
    expected: gemini_ingress._ExpectedTransfer
    observed: gemini_ingress._ObservedTransfer
    observation_at: _BootMoment | None = None


@dataclass(frozen=True, slots=True, repr=False)
class _CapturePolicy(_Redacted):
    _representation = "_CapturePolicy(<redacted>)"

    pins: _ReadPolicyPins
    qualification: _ReadQualification
    candidate: _ReadConfigCandidate
    tool: _ToolSpec
    baseline: bytes
    projection: PreparedRouteProjection
    port: int
    worker_token: str
    gemini: _GeminiInputs | None = None


@dataclass(frozen=True, slots=True, repr=False)
class _FrameReadback(_Redacted):
    _representation = "_FrameReadback(<redacted>)"

    key: _TransferKey
    binding: PreparedRouteBinding
    owner: str
    attempt: str
    worker: str
    frame_size: int
    frame_sha256: str
    body_start: int
    body_size: int
    body_sha256: str
    started: _BootMoment
    completed: _BootMoment
    closed: _BootMoment
    phase: str


@dataclass(frozen=True, slots=True, repr=False)
class _CaptureCurrent(_Redacted):
    _representation = "_CaptureCurrent(<redacted>)"

    request_id: str
    event_id: str
    transfer_id: str
    binding: PreparedRouteBinding
    owner: str
    attempt: str
    worker: str
    current: bool
    stopped: bool
    at: _BootMoment


@dataclass(frozen=True, slots=True, repr=False)
class _VerifiedReadCapture(_Redacted):
    _representation = "_VerifiedReadCapture(<redacted>)"

    key: _TransferKey
    binding: PreparedRouteBinding
    owner: str
    attempt: str
    worker: str
    phase: str
    digests: tuple[tuple[str, str], ...]
    commitments: tuple[tuple[str, str], ...]
    prompt_sha256: str
    stock_session: str
    frame_size: int
    body_start: int
    body_size: int
    closed: _BootMoment
    cutoff: _BootMoment


@dataclass(frozen=True, slots=True, repr=False)
class _RetainedReadCapture(_Redacted):
    _representation = "_RetainedReadCapture(<redacted>)"

    receipt: _VerifiedReadCapture
    projection: gemini_ingress._Projection | None


def _require(condition: bool) -> None:
    if not condition:
        raise ValueError(_REFUSAL)


def _validate_key(key: _TransferKey) -> None:
    _require(type(key) is _TransferKey and all(_opaque_id(getattr(key, field.name)) for field in fields(_TransferKey)))


def _operation_ids(record: _CaptureIntent | _FrameReadback | _CaptureCurrent) -> tuple[str, str, str]:
    return record.owner, record.attempt, record.worker


def _validate_operation(record, binding: PreparedRouteBinding, intent: _CaptureIntent) -> None:
    _validate_read_binding(record.binding)
    ids = _operation_ids(record)
    _require(all(map(_opaque_id, ids)) and ids == _operation_ids(intent) and record.binding == binding)


def _request_ids(record: _TransferKey | _CaptureCurrent) -> tuple[str, str, str]:
    return record.request_id, record.event_id, record.transfer_id


def _moment(value: _BootMoment, cutoff: _BootMoment) -> int:
    timestamp = _time_in_scope(value, cutoff)
    _require(timestamp <= _MAX_SIGNED)
    return timestamp


def _validate_submission_time(submission: _Submission) -> int:
    _check_submission_route(submission)
    cutoff = submission.pins.cutoff
    _require(_valid_moment(cutoff) and cutoff.nanoseconds <= _MAX_SIGNED)
    _moment(submission.displayed_at, cutoff)
    _moment(submission.draft_displayed_at, cutoff)
    return _moment(submission.submitted_at, cutoff)


def _validate_plan_metadata(plan: ResolvedLaunchPlan) -> None:
    for excluded in plan.excluded:
        _require(type(excluded) is ExcludedInstance
                 and all(type(getattr(excluded, item.name)) is str for item in fields(ExcludedInstance)))
    for item in plan.admitted:
        _validate_preflight_metadata(item)


def _validate_preflight_metadata(item) -> None:
    _require(type(item.spec.enabled) is bool and type(item.readiness) is ReadinessState)
    optional = (item.spec.credential_ref, item.spec.cli_path, item.spec.default_model)
    _require(all(value is None or type(value) is str for value in optional))
    if item.exposure_hold is not None:
        hold = item.exposure_hold
        _require(type(hold.file_count) is int and hold.file_count >= 0
                 and type(hold.unsettled_count) is int and hold.unsettled_count >= 0 and _digest(hold.digest))


def _snapshot_plan(plan: ResolvedLaunchPlan, approved: ApprovedFirstWorkerTurn) -> ResolvedLaunchPlan:
    _require(type(plan) is ResolvedLaunchPlan)
    _require(type(plan.admitted) is tuple and len(plan.admitted) <= MAX_PROVIDER_SLOTS)
    _require(type(plan.excluded) is tuple and len(plan.excluded) <= _MAX_EXCLUSIONS)
    _require(type(plan.acknowledged_digests) is dict and len(plan.acknowledged_digests) <= MAX_PROVIDER_SLOTS)
    _require(all(type(item) is InstancePreflight and type(item.models) is tuple and len(item.models) <= _MAX_ROWS
                 for item in plan.admitted))
    snapshot = ResolvedLaunchPlan(
        admitted=plan.admitted,
        excluded=plan.excluded,
        acknowledged_digests=plan.acknowledged_digests.copy(),
        initial_provider_id=plan.initial_provider_id,
        initial_model=plan.initial_model,
        ui_mode=plan.ui_mode,
        ui_source=plan.ui_source,
    )
    _validate_plan(snapshot, approved.selection)
    _validate_plan_metadata(snapshot)
    return snapshot


def _approved_route(intent: _CaptureIntent) -> tuple[PreparedRouteBinding, ResolvedLaunchPlan]:
    _require(type(intent) is _CaptureIntent and type(intent.submission) is _Submission)
    _require(type(intent.approved) is ApprovedFirstWorkerTurn
             and type(intent.approved.approval) is PreparedSelectionApproval)
    _validate_key(intent.key)
    _require(all(map(_opaque_id, _operation_ids(intent))))
    _require(type(intent.stock_session) is str and _STOCK_SESSION.fullmatch(intent.stock_session) is not None)
    approved = intent.approved
    _validate_submission(intent.submission, approved)
    _validate_target(approved.target)
    approval = approved.approval
    _validate_approval(approval, approved.selection)
    binding = approval.binding
    _validate_read_binding(binding)
    _require(binding.placement_digest != approved.selection.context.placement_digest)
    _require(_opaque_id(approved.transfer_id) and _request_ids(intent.key)
             == (approval.request_id, approval.event_id, approved.transfer_id))
    return binding, _snapshot_plan(approval.plan, approved)


def _frame_body(raw: bytes, observed: _FrameReadback, binding: PreparedRouteBinding) -> bytes:
    provider = binding.registration.provider
    _wire_digest(raw, provider=provider, observed_digest=observed.frame_sha256)
    head, separator, body = raw.partition(_SEPARATOR)
    _require(bool(separator) and 0 < len(head) <= MAX_INTERACTIVE_HEADER)
    body_limit = MAX_HTTP_BODY if provider == "google" else _CLAUDE_WIRE_BYTES - len(head) - len(separator)
    _require(0 < len(body) <= body_limit)
    lengths = (observed.frame_size, observed.body_start, observed.body_size)
    _require(all(type(size) is int for size in lengths))
    _require(lengths == (len(raw), len(head) + len(separator), len(body)))
    _require(_digest(observed.body_sha256) and sha256(body).hexdigest() == observed.body_sha256)
    return body


def _validate_closure(observed: _FrameReadback, submission: _Submission) -> int:
    submitted = _validate_submission_time(submission)
    cutoff = submission.pins.cutoff
    started, completed, closed = (
        _moment(sample, cutoff) for sample in (observed.started, observed.completed, observed.closed)
    )
    _require(type(observed.phase) is str and observed.phase == _PHASE)
    _require(submitted <= started <= completed <= closed)
    return closed


def _matches_discovery(rows: tuple[PickerRow, ...], expected: tuple[PickerRow, ...]) -> bool:
    if type(rows) is not tuple or len(rows) != len(expected) or len(rows) > _MAX_ROWS:
        return False
    for row in rows:
        _require(type(row) is PickerRow and all(type(getattr(row, item.name)) is str for item in fields(PickerRow)))
    return rows == expected


def _checked_projection(policy: _CapturePolicy, intent: _CaptureIntent, binding: PreparedRouteBinding,
                        plan: ResolvedLaunchPlan) -> PreparedRouteProjection:
    target = intent.approved.target
    _require(type(policy.port) is int and policy.port == target.port)
    _require(type(policy.worker_token) is str and policy.worker_token == target.worker_token)
    held = policy.projection
    _require(type(held) is PreparedRouteProjection)
    expected = project_prepared_route(plan, binding)
    _require(_matches_discovery(held.discovery, expected.discovery))
    held_plan = _snapshot_plan(held.worker_plan, intent.approved)
    _require(len(held_plan.admitted) == 1 and not held_plan.excluded)
    item, = held_plan.admitted
    approved_item, = expected.worker_plan.admitted
    # Opaque handles are owned by their producer. Comparing them must never invoke caller equality.
    _require(item.handle is approved_item.handle)
    held_metadata = replace(held_plan, admitted=(replace(item, handle=None),))
    expected_metadata = replace(expected.worker_plan, admitted=(replace(approved_item, handle=None),))
    _require(held_metadata == expected_metadata)
    return expected


def _validate_candidate(policy: _CapturePolicy, intent: _CaptureIntent, binding: PreparedRouteBinding,
                        plan: ResolvedLaunchPlan) -> None:
    pins = policy.pins
    _validate_read_qualification(binding, pins, policy.qualification)
    _require(pins.owner == intent.owner)
    projection = _checked_projection(policy, intent, binding, plan)
    candidate = policy.candidate
    _require(type(candidate) is _ReadConfigCandidate)
    _require(type(candidate.config_bytes) is bytes and 0 < len(candidate.config_bytes) <= _READ_JSON_LIMIT)
    commitments = (candidate.config_commitment, candidate.policy_commitment,
                   candidate.manifest_commitment, candidate.binding_commitment)
    _require(all(map(_digest, commitments)) and candidate.manifest_commitment == pins.manifest_commitment)
    baseline = policy.baseline
    _require(type(baseline) is bytes and 0 < len(baseline) <= _READ_JSON_LIMIT)
    _check_raw_depth(baseline)
    decoded = json.loads(baseline.decode("utf-8"), object_pairs_hook=unique_fields, parse_constant=reject_constant)
    _require(_checked_read_config_bytes(decoded) == baseline)
    rebuilt = _project_prepared_worker_read_config(
        binding, projection, decoded, {binding.scoped_id: policy.port},
        {binding.scoped_id: policy.worker_token}, pins, policy.qualification,
    )
    _require(candidate == rebuilt)


def _validate_tool(policy: _CapturePolicy) -> str:
    tool = policy.tool
    _require(type(tool) is _ToolSpec and type(tool.declaration) is bytes and tool.declaration == _READ_WIRE)
    _require(_digest(tool.parameters_sha256) and tool.parameters_sha256 == _READ_PARAMETERS_SHA256)
    _require(policy.qualification.hops[0].declarations[0].schema_sha256 == tool.parameters_sha256)
    return sha256(tool.declaration).hexdigest()


def _transfer_key(scope: gemini_ingress._Scope,
                  transfer: gemini_ingress._ExpectedTransfer | gemini_ingress._ObservedTransfer) -> _TransferKey:
    return _TransferKey(scope.request_id, scope.event_id, transfer.transfer_id, transfer.attachment_id,
                        transfer.frame_id, transfer.producer_id, transfer.observation_id)


def _validate_gemini_transfer(inputs: _GeminiInputs, observed: _FrameReadback) -> None:
    phase = gemini_ingress._INITIAL
    scope, expected, receipt = inputs.scope, inputs.expected, inputs.observed
    _require(type(expected) is gemini_ingress._ExpectedTransfer)
    gemini_ingress._validate_transfer(expected, scope, phase)
    gemini_ingress._validate_observed(receipt, scope, phase)
    _require(_transfer_key(scope, expected) == observed.key == _transfer_key(scope, receipt))
    _require((receipt.frame_sha256, receipt.frame_length, receipt.body_sha256, receipt.body_start, receipt.body_length)
             == (observed.frame_sha256, observed.frame_size, observed.body_sha256, observed.body_start,
                 observed.body_size))


def _validate_gemini(inputs: _GeminiInputs, policy: _CapturePolicy, intent: _CaptureIntent,
                      observed: _FrameReadback, declaration: str) -> int:
    _require(type(inputs) is _GeminiInputs)
    scope, manifest = inputs.scope, inputs.manifest
    gemini_ingress._validate_scope(scope)
    gemini_ingress._validate_manifest(manifest, scope)
    cutoff = intent.submission.pins.cutoff
    _require(scope.route == observed.binding and scope.cutoff == cutoff)
    _require(scope.approved_prompt_sha256 == intent.approved.prompt_sha256)
    _require((scope.owner, scope.attempt, scope.worker) == _operation_ids(intent))
    _require(scope.build_sha256 == policy.pins.binary_sha256)
    turn = scope.turn_binding
    target = intent.approved.target
    _require((turn.instructions_digest, turn.output_limit, turn.stock_session, turn.initial_tools_digest)
             == (target.instructions_digest, target.output_limit, intent.stock_session, _READ_TOOLS_SHA256))
    _require(len(manifest.initial.declarations) == 1 and manifest.approved_read_sha256 == declaration)
    _validate_gemini_transfer(inputs, observed)
    retained = observed.completed if inputs.observation_at is None else inputs.observation_at
    sample = _moment(retained, cutoff)
    _require(inputs.observed.at == retained and observed.completed.nanoseconds <= sample)
    return sample


def _read_current(clock: Callable[[], _CaptureCurrent], intent: _CaptureIntent,
                  binding: PreparedRouteBinding, floor: int) -> int:
    current = clock()
    _require(type(current) is _CaptureCurrent and current.current is True and current.stopped is False)
    _validate_operation(current, binding, intent)
    ids = _request_ids(current)
    _require(all(map(_opaque_id, ids)) and ids == _request_ids(intent.key))
    timestamp = _moment(current.at, intent.submission.pins.cutoff)
    _require(floor <= timestamp)
    return timestamp


def _json_integer(token: str) -> int:
    _require(len(token) <= 20)
    value = int(token)
    _require(-_MAX_SIGNED - 1 <= value <= _MAX_SIGNED)
    return value


def _check_raw_depth(raw: bytes) -> None:
    # Guard the standard parser's recursion before passing it a bounded raw snapshot.
    depth = 0
    quoted = escaped = False
    for byte in raw:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 92:  # backslash
                escaped = True
            elif byte == 34:  # double quote
                quoted = False
        elif byte == 34:
            quoted = True
        elif byte in (91, 123):  # [ {
            depth += 1
            _require(depth <= _MAX_DEPTH)
        elif byte in (93, 125):  # ] }
            depth -= 1
            _require(depth >= 0)


def _invalid_code_point(point: int) -> bool:
    return point in _FORBIDDEN or 0xD800 <= point <= 0xDFFF


def _json_children(value):
    if type(value) is dict:
        return (*value.keys(), *value.values())
    if type(value) is list:
        return value
    if type(value) is str:
        _require(not any(_invalid_code_point(ord(char)) for char in value))
    else:
        _require(type(value) in (int, bool))
    return ()


def _decode_body(raw: bytes) -> dict:
    _check_raw_depth(raw)
    body = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields, parse_int=_json_integer,
                      parse_float=reject_constant, parse_constant=reject_constant)
    _require(type(body) is dict)
    pending = [body]
    remaining = _MAX_NODES
    while pending:
        children = _json_children(pending.pop())
        remaining -= 1
        _require(len(pending) + len(children) <= remaining)
        pending.extend(children)
    return body


def _validate_body(raw: bytes, body_bytes: bytes, intent: _CaptureIntent,
                   binding: PreparedRouteBinding, tool: _ToolSpec) -> None:
    body = _decode_body(body_bytes)
    target = intent.approved.target
    _require(body.keys() == _REQUEST_KEYS | {"tools"})
    _require(_stock_controls(body, binding.model, target.instructions_digest, target.output_limit))
    _require(bool(body["instructions"]) and body["prompt_cache_key"] == intent.stock_session)
    _require(body["tools"] == [_READ_TOOL])
    declaration, = body["tools"]
    _require(_wire(declaration) == tool.declaration)
    _require(sha256(_wire(declaration["parameters"])).hexdigest() == tool.parameters_sha256)
    _require(_user_prompt(body["input"]).encode("utf-8") == intent.submission.draft.prompt)
    parsed = parse_worker_request(
        raw, expected_token=target.worker_token, allowed_models=frozenset({binding.model}),
        vault=ReasoningVault(), expected_port=target.port,
    )
    _require(parsed.route == "responses" and parsed.model == binding.model)
    _require(parsed.allowed_tools == frozenset({"read"}))


def _role_commitment(role: str, digest: str) -> str:
    _require(type(role) is str and role in _ROLES and _digest(digest))
    return sha256(_ROLE_DOMAIN + role.encode("ascii") + b"\0" + bytes.fromhex(digest)).hexdigest()


def _receipt(intent: _CaptureIntent, policy: _CapturePolicy, observed: _FrameReadback,
             declaration: str, projected: str | None) -> _VerifiedReadCapture:
    candidate = policy.candidate
    digests = (
        policy.qualification.hops[0].body_sha256, observed.frame_sha256, observed.body_sha256,
        declaration, candidate.policy_commitment, candidate.config_commitment,
    )
    if projected is not None:
        digests += (projected,)
    roles = tuple(zip(_ROLES[:len(digests)], digests, strict=True))
    commitments = tuple((role, _role_commitment(role, digest)) for role, digest in roles)
    _require(len({value for _, value in commitments}) == len(roles))
    return _VerifiedReadCapture(
        intent.key, observed.binding, intent.owner, intent.attempt, intent.worker, observed.phase, roles, commitments,
        intent.approved.prompt_sha256, intent.stock_session, observed.frame_size, observed.body_start,
        observed.body_size, observed.closed, intent.submission.pins.cutoff,
    )


def _verify(raw: bytes, intent: _CaptureIntent, policy: _CapturePolicy,
            observed: _FrameReadback, clock: Callable[[], _CaptureCurrent]) -> _RetainedReadCapture:
    _require(type(observed) is _FrameReadback and type(policy) is _CapturePolicy and callable(clock))
    _validate_key(observed.key)
    binding, plan = _approved_route(intent)
    _require(observed.key == intent.key)
    _validate_operation(observed, binding, intent)
    closed = _validate_closure(observed, intent.submission)
    body = _frame_body(raw, observed, binding)
    _validate_candidate(policy, intent, binding, plan)
    declaration = _validate_tool(policy)

    inputs = policy.gemini
    google = binding.registration.provider == "google"
    _require(google == (inputs is not None))
    observed_at = closed if inputs is None else _validate_gemini(inputs, policy, intent, observed, declaration)
    preparse = _read_current(clock, intent, binding, max(closed, observed_at))
    _validate_body(raw, body, intent, binding, policy.tool)
    projection = None
    projected_digest = None
    try:
        if inputs is not None:
            projection = gemini_ingress.project_initial(
                body, scope=inputs.scope, manifest=inputs.manifest, transfer=inputs.expected, observed=inputs.observed,
            )
            _require(type(projection) is gemini_ingress._Projection
                     and projection.scope is inputs.scope and projection.manifest is inputs.manifest
                     and projection.observed is inputs.observed
                     and type(projection.phase) is str and projection.phase == "initial"
                     and _digest(projection.projected_sha256))
            projected_digest = projection.projected_sha256
        receipt = _receipt(intent, policy, observed, declaration, projected_digest)
        _read_current(clock, intent, binding, preparse)
        return _RetainedReadCapture(receipt, projection)
    finally:
        # A callback may retain its exception and the verifier frame it passed through.
        del projection


def _verify_retained_read_capture(
    raw: bytes, *, intent: _CaptureIntent, policy: _CapturePolicy,
    observed: _FrameReadback, clock: Callable[[], _CaptureCurrent],
) -> _RetainedReadCapture:
    """Return the closed capture and private projection for the original capture owner."""
    try:
        return _verify(raw, intent, policy, observed, clock)
    except Exception:
        # Leave the handler before constructing the refusal to drop the private context.
        pass
    raise ProviderIntegrityError(_REFUSAL) from None


def verify_first_read_capture(raw: bytes, *, intent: _CaptureIntent, policy: _CapturePolicy,
                              observed: _FrameReadback, clock: Callable[[], _CaptureCurrent]) -> _VerifiedReadCapture:
    """Compare a single closed transfer using an independently scoped, two-read clock port."""
    return _verify_retained_read_capture(raw, intent=intent, policy=policy, observed=observed, clock=clock).receipt
