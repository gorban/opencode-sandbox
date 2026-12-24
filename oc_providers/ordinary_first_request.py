"""Match an owned first worker request to an approved ordinary text turn."""

from dataclasses import dataclass
from hashlib import sha256

from oc_claude.text_protocol import _WIRE_BYTES, lower_stock_request
from oc_google.text_protocol import MAX_HTTP_BODY, lower_text_request
from oc_openai.session_protocol import MAX_INTERACTIVE_HEADER, ReasoningVault, parse_worker_request

from .catalog import DiscoveryRow, LaunchRefusedError
from .contracts import RELAY_PORT_MAX, RELAY_PORT_MIN, ProviderIntegrityError
from .ordinary_composer import (
    _DraftRender, _Submission, _check_pins, _check_submission_route, _literal, _time_in_scope,
)
from .ordinary_discovery_config import _check_row, _valid_model_target
from .ordinary_selected_route import (
    OrdinarySelection,
    PreparedSelectionApproval,
    _validate_approval,
    _validate_context,
    _validate_plan,
)
from .prepared_route import PreparedRouteBinding, _digest, _opaque_id, project_prepared_route

_REFUSAL = "ordinary_first_request_refused"
_HTTP_SEPARATOR = b"\r\n\r\n"


@dataclass(frozen=True, slots=True, repr=False)
class FirstWorkerTextTarget:
    port: int
    worker_token: str
    instructions_digest: str
    output_limit: int

    def __repr__(self) -> str:
        return "FirstWorkerTextTarget(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class ApprovedFirstWorkerTurn:
    approval: PreparedSelectionApproval
    selection: OrdinarySelection
    row: DiscoveryRow
    prompt_sha256: str
    transfer_id: str
    target: FirstWorkerTextTarget

    def __repr__(self) -> str:
        return "ApprovedFirstWorkerTurn(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class ObservedFirstWorkerRequest:
    request_id: str
    event_id: str
    binding: PreparedRouteBinding
    transfer_id: str
    request_sha256: str

    def __repr__(self) -> str:
        return "ObservedFirstWorkerRequest(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class VerifiedFirstWorkerRequest:
    request_id: str
    event_id: str
    binding: PreparedRouteBinding
    transfer_id: str
    request_sha256: str
    prompt_sha256: str

    def __repr__(self) -> str:
        return "VerifiedFirstWorkerRequest(<redacted>)"


def _require(condition: bool) -> None:
    if not condition:
        raise ValueError(_REFUSAL)


def _validate_selection(selection: OrdinarySelection) -> None:
    _require(type(selection) is OrdinarySelection)
    _validate_context(selection.context)
    _require(_opaque_id(selection.event_id) and _valid_model_target(selection.target))


def _validate_submission(submission: _Submission, approved: ApprovedFirstWorkerTurn) -> None:
    pins = submission.pins
    _check_pins(pins)
    displayed = _time_in_scope(submission.displayed_at, pins.cutoff)
    rendered = _time_in_scope(submission.draft_displayed_at, pins.cutoff)
    submitted = _time_in_scope(submission.submitted_at, pins.cutoff)
    _require(displayed < rendered < submitted)
    _require(type(submission.render_generation) is int
             and submission.render_generation > pins.initial_render_generation)
    draft = submission.draft
    _require(type(draft) is _DraftRender and type(draft.revision) is int and draft.revision >= 1)
    _require(bool(_literal(draft.prompt).strip()))
    _require(_digest(approved.prompt_sha256) and _digest(draft.digest))
    _require(sha256(draft.prompt).hexdigest() == draft.digest == approved.prompt_sha256)

    _validate_selection(submission.selection)
    _validate_selection(approved.selection)
    _check_row(submission.row)
    _check_row(approved.row)
    _require(submission.selection == approved.selection and submission.row == approved.row)
    _check_submission_route(submission)
    _require(approved.row.target == approved.selection.target)


def _validate_turn(approved: ApprovedFirstWorkerTurn, observed: ObservedFirstWorkerRequest) -> PreparedRouteBinding:
    approval = approved.approval
    selection = approved.selection
    _require(type(approval) is PreparedSelectionApproval)
    _validate_approval(approval, selection)
    binding = approval.binding
    _require(binding.placement_digest != selection.context.placement_digest)
    _require(binding.registration.provider in ("google", "claude") and binding.auth_mode == "subscription")
    _validate_plan(approval.plan, selection)
    project_prepared_route(approval.plan, binding)

    _require(type(observed.binding) is PreparedRouteBinding)
    PreparedRouteBinding.__post_init__(observed.binding)
    _require(observed.binding == binding)
    _require(_opaque_id(observed.request_id) and observed.request_id == approval.request_id
             and _opaque_id(observed.event_id) and observed.event_id == approval.event_id)
    _require(_opaque_id(approved.transfer_id) and _opaque_id(observed.transfer_id)
             and observed.transfer_id == approved.transfer_id)
    return binding


def _validate_target(target: FirstWorkerTextTarget) -> None:
    _require(type(target) is FirstWorkerTextTarget)
    _require(type(target.port) is int and RELAY_PORT_MIN <= target.port <= RELAY_PORT_MAX)
    _require(_opaque_id(target.worker_token) and _digest(target.instructions_digest)
             and type(target.output_limit) is int and target.output_limit > 0)


def _wire_digest(raw: bytes, *, provider: str, observed_digest: str) -> str:
    limit = _WIRE_BYTES
    if provider == "google":
        limit = MAX_INTERACTIVE_HEADER + len(_HTTP_SEPARATOR) + MAX_HTTP_BODY
    _require(type(raw) is bytes and 0 < len(raw) <= limit and _digest(observed_digest))
    request_sha256 = sha256(raw).hexdigest()
    _require(request_sha256 == observed_digest)
    return request_sha256


def _decode_prompt(raw: bytes, binding: PreparedRouteBinding, target: FirstWorkerTextTarget) -> str:
    if binding.registration.provider == "claude":
        return lower_stock_request(
            raw, token=target.worker_token, port=target.port, model=binding.model,
            instructions_digest=target.instructions_digest, stock_output_limit=target.output_limit,
        )
    head, separator, body = raw.partition(_HTTP_SEPARATOR)
    _require(bool(separator) and len(head) <= MAX_INTERACTIVE_HEADER and len(body) <= MAX_HTTP_BODY)
    request = parse_worker_request(
        raw, expected_token=target.worker_token, allowed_models=frozenset({binding.model}),
        vault=ReasoningVault(), expected_port=target.port,
    )
    _require(request.route == "responses" and not request.allowed_tools)
    return lower_text_request(
        request.raw_body, model=binding.model, instructions_digest=target.instructions_digest,
        output_limit=target.output_limit,
    )


def verify_ordinary_first_request(
    raw: bytes,
    *,
    submission: _Submission,
    approved: ApprovedFirstWorkerTurn,
    observed: ObservedFirstWorkerRequest,
) -> VerifiedFirstWorkerRequest:
    """Compare immutable owner evidence without taking a submission or authorizing a write."""
    try:
        _require(type(submission) is _Submission and type(approved) is ApprovedFirstWorkerTurn
                 and type(observed) is ObservedFirstWorkerRequest)
        _validate_submission(submission, approved)
        binding = _validate_turn(approved, observed)
        target = approved.target
        _validate_target(target)
        digest = _wire_digest(raw, provider=binding.registration.provider, observed_digest=observed.request_sha256)
        text = _decode_prompt(raw, binding, target)
        _require(text.encode("utf-8") == submission.draft.prompt)
        return VerifiedFirstWorkerRequest(
            observed.request_id, observed.event_id, binding, observed.transfer_id, digest, approved.prompt_sha256,
        )
    except (AttributeError, LaunchRefusedError, ProviderIntegrityError, RecursionError, ValueError):
        raise ProviderIntegrityError(_REFUSAL) from None
