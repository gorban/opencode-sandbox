"""Verify and project two already authenticated synthetic Gemini request bodies."""

from dataclasses import dataclass, fields
import json

from oc_google.text_protocol import MAX_HTTP_BODY, _REQUEST_KEYS
from oc_google.text_turn import GoogleTextBinding
from oc_google.tool_continuation import (
    Evidence, EvidenceKind, TurnBinding, _digest, _model_body, _user_prompt, _validate_tool_binding, _wire,
)
from oc_openai.connection_state import reject_constant, unique_fields
from oc_openai.session_protocol import MAX_INTERACTIVE_HEADER

from .contracts import ProviderIntegrityError
from .ordinary_composer import _BootMoment, _time_in_scope, _valid_moment
from .prepared_route import PreparedRouteBinding, _digest as _is_digest, _opaque_id

_REFUSAL = "ordinary_gemini_tool_ingress_refused"
_INITIAL = "initial"
_SUCCESSOR = "successor"
_ABSENT = "absent"
_EMPTY = "empty"
_PRESENT = "present"
_TOOLS = "tools"
_READ = "read"
_FUNCTION = "function"
_STOCK_PLACEMENT = "sandbox"
_MAX_DECLARATIONS = 64
_MAX_DELIVERY_BYTES = 65_536
_MAX_DEPTH = 16
_MAX_NODES = 4_096
_MAX_SIGNED = (1 << 63) - 1
_EMPTY_TOOLS_SHA256 = _digest(_wire([]))
_MANIFEST_DOMAIN = b"oc-sandbox:ordinary-gemini-tools-manifest:v1\0"


class _Redacted:
    __slots__ = ()

    def __repr__(self) -> str:
        return self._representation


@dataclass(frozen=True, slots=True, repr=False)
class _Scope(_Redacted):
    _representation = "_Scope(<redacted>)"

    route: PreparedRouteBinding
    request_id: str
    event_id: str
    approved_prompt_sha256: str
    owner: str
    attempt: str
    worker: str
    build_sha256: str
    manifest_sha256: str
    turn_binding: TurnBinding
    cutoff: _BootMoment


@dataclass(frozen=True, slots=True, repr=False)
class _Declaration(_Redacted):
    _representation = "_Declaration(<redacted>)"

    name: str
    kind: str
    digest: str


@dataclass(frozen=True, slots=True, repr=False)
class _HopManifest(_Redacted):
    _representation = "_HopManifest(<redacted>)"

    phase: str
    shape: str
    declarations: tuple[_Declaration, ...]


@dataclass(frozen=True, slots=True, repr=False)
class _Manifest(_Redacted):
    _representation = "_Manifest(<redacted>)"

    build_sha256: str
    config_sha256: str
    initial: _HopManifest
    successor: _HopManifest
    approved_read_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class _ExpectedTransfer(_Redacted):
    _representation = "_ExpectedTransfer(<redacted>)"

    phase: str
    scope: _Scope
    transfer_id: str
    attachment_id: str
    frame_id: str
    producer_id: str
    observation_id: str


@dataclass(frozen=True, slots=True, repr=False)
class _ObservedTransfer(_Redacted):
    _representation = "_ObservedTransfer(<redacted>)"

    phase: str
    scope: _Scope
    transfer_id: str
    attachment_id: str
    frame_id: str
    producer_id: str
    observation_id: str
    frame_sha256: str
    frame_length: int
    body_sha256: str
    body_start: int
    body_length: int
    body_complete: bool
    at: _BootMoment


@dataclass(frozen=True, slots=True, repr=False)
class _Projection(_Redacted):
    _representation = "_Projection(<redacted>)"

    scope: _Scope
    observed: _ObservedTransfer
    phase: str
    projected_body: bytes
    projected_sha256: str
    manifest: _Manifest


@dataclass(frozen=True, slots=True, repr=False)
class _DeliveryCommitment(_Redacted):
    _representation = "_DeliveryCommitment(<redacted>)"

    transfer_id: str
    attachment_id: str
    ticket: str
    payload_length: int
    payload_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class _ObservedToolSubmission(_Redacted):
    _representation = "_ObservedToolSubmission(<redacted>)"

    scope: _Scope
    producer_id: str
    observation_id: str
    transfer_id: str
    attachment_id: str
    frame_id: str
    frame_sha256: str
    body_sha256: str
    projected_sha256: str
    delivery_sha256: str
    delivery_length: int
    complete: bool
    uncertain: bool
    evidence: Evidence
    accepted_at: _BootMoment


@dataclass(frozen=True, slots=True, repr=False)
class _AcceptedInitial(_Redacted):
    _representation = "_AcceptedInitial(<redacted>)"

    initial: _Projection
    delivery: _DeliveryCommitment
    observed: _ObservedToolSubmission
    producer_id: str
    observation_id: str


def _require(condition):
    if not condition:
        raise ProviderIntegrityError(_REFUSAL) from None


def _record(value, expected):
    _require(type(value) is expected and all(hasattr(value, field.name) for field in fields(expected)))


def _ids(*values):
    _require(all(_opaque_id(value) for value in values))


def _digests(*values):
    _require(all(_is_digest(value) for value in values))


def _integer(value, lower, upper):
    _require(type(value) is int and lower <= value <= upper)


def _match_text(value, expected):
    _require(type(value) is str and value == expected)


def _validate_moment(value):
    _record(value, _BootMoment)
    _require(_valid_moment(value) and value.nanoseconds <= _MAX_SIGNED)


def _in_scope(value, scope):
    _validate_moment(value)
    return _time_in_scope(value, scope.cutoff)


def _validate_text_route(text_route, approved):
    _record(text_route, GoogleTextBinding)
    _ids(text_route.incarnation, text_route.profile_generation, text_route.selection_epoch)
    _digests(text_route.config_digest)
    _match_text(text_route.scoped_id, approved.scoped_id)
    _match_text(text_route.model, approved.model)
    _match_text(text_route.auth_mode, approved.auth_mode)
    _match_text(text_route.placement, _STOCK_PLACEMENT)
    _require((text_route.incarnation, text_route.profile_generation,
              text_route.selection_epoch, text_route.config_digest)
             == (approved.worker_incarnation, approved.registration.generation,
                 approved.registration.selection_epoch, approved.config_digest))


def _validate_codec(binding, scope):
    _record(binding, TurnBinding)
    _validate_text_route(binding.route, scope.route)
    _ids(binding.worker, binding.acp_endpoint, binding.mcp_endpoint, binding.acp_session, binding.stock_session)
    _require(binding.worker == scope.worker and binding.acp_endpoint != binding.mcp_endpoint)
    _require(type(binding.deadline) in (float, int) and 0 < binding.deadline < float("inf"))
    _require(type(binding.output_limit) is int and binding.output_limit > 0)
    _digests(binding.instructions_digest, binding.initial_tools_digest, binding.successor_tools_digest)
    _require(binding.successor_tools_digest == _EMPTY_TOOLS_SHA256)
    _validate_tool_binding(binding)


def _validate_scope(scope):
    _record(scope, _Scope)
    _record(scope.route, PreparedRouteBinding)
    scope.route.__post_init__()
    _require(scope.route.registration.provider == "google" and scope.route.auth_mode == "subscription")
    _ids(scope.route.route_policy, scope.request_id, scope.event_id, scope.owner, scope.attempt, scope.worker)
    _digests(scope.approved_prompt_sha256, scope.build_sha256, scope.manifest_sha256)
    _validate_moment(scope.cutoff)
    _validate_codec(scope.turn_binding, scope)


def _validate_hop(hop, phase):
    _record(hop, _HopManifest)
    _match_text(hop.phase, phase)
    _require(type(hop.shape) is str and hop.shape in (_ABSENT, _EMPTY, _PRESENT))
    declarations = hop.declarations
    _require(type(declarations) is tuple and len(declarations) <= _MAX_DECLARATIONS)
    _require(bool(declarations) == (hop.shape == _PRESENT))
    names = set()
    for item in declarations:
        _record(item, _Declaration)
        _ids(item.name)
        _match_text(item.kind, _FUNCTION)
        _digests(item.digest)
        _require(item.name not in names)
        names.add(item.name)


def _hop_value(hop):
    return [hop.phase, hop.shape, [[item.name, item.kind, item.digest] for item in hop.declarations]]


def _manifest_digest(manifest):
    value = [1, manifest.build_sha256, manifest.config_sha256, manifest.approved_read_sha256,
             _hop_value(manifest.initial), _hop_value(manifest.successor)]
    return _digest(_MANIFEST_DOMAIN + _wire(value))


def _validate_manifest(manifest, scope):
    _record(manifest, _Manifest)
    _digests(manifest.build_sha256, manifest.config_sha256, manifest.approved_read_sha256)
    _require((manifest.build_sha256, manifest.config_sha256) == (scope.build_sha256, scope.route.config_digest))
    _validate_hop(manifest.initial, _INITIAL)
    _validate_hop(manifest.successor, _SUCCESSOR)
    reads = [item.digest for item in manifest.initial.declarations if item.name == _READ]
    _require(manifest.initial.shape == _PRESENT and reads == [manifest.approved_read_sha256])
    _require(_manifest_digest(manifest) == scope.manifest_sha256)


def _transfer_ids(transfer):
    return transfer.transfer_id, transfer.attachment_id, transfer.frame_id, transfer.observation_id


def _validate_transfer(transfer, scope, phase):
    _require(transfer.scope is scope)
    _match_text(transfer.phase, phase)
    _ids(transfer.producer_id, *_transfer_ids(transfer))


def _validate_observed(observed, scope, phase):
    _record(observed, _ObservedTransfer)
    _validate_transfer(observed, scope, phase)
    _digests(observed.frame_sha256, observed.body_sha256)
    _integer(observed.body_start, 5, MAX_INTERACTIVE_HEADER + 4)
    _integer(observed.body_length, 1, MAX_HTTP_BODY)
    _require(type(observed.frame_length) is int and observed.frame_length == observed.body_start + observed.body_length)
    _require(observed.body_complete is True)
    _in_scope(observed.at, scope)


def _check_ingress(raw, scope, manifest, transfer, observed, phase):
    _validate_scope(scope)
    _validate_manifest(manifest, scope)
    _record(transfer, _ExpectedTransfer)
    _validate_transfer(transfer, scope, phase)
    _validate_observed(observed, scope, phase)
    _require((transfer.producer_id, _transfer_ids(transfer)) == (observed.producer_id, _transfer_ids(observed)))
    _require(type(raw) is bytes and len(raw) == observed.body_length)
    _require(_digest(raw) == observed.body_sha256)


def _parse_int(token):
    _require(len(token) <= 20)
    value = int(token)
    _integer(value, -_MAX_SIGNED - 1, _MAX_SIGNED)
    return value


def _validate_nodes(body):
    pending = [(body, 1)]
    visited = 0
    while pending:
        value, depth = pending.pop()
        visited += 1
        _require(visited <= _MAX_NODES)
        if type(value) is dict:
            _require(depth <= _MAX_DEPTH)
            pending.extend((item, depth + 1) for item in value.values())
            pending.extend((key, depth + 1) for key in value)
        elif type(value) is list:
            _require(depth <= _MAX_DEPTH)
            pending.extend((item, depth + 1) for item in value)
        elif type(value) is str:
            value.encode("utf-8")


def _decode(raw):
    body = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields,
                      parse_int=_parse_int, parse_float=reject_constant, parse_constant=reject_constant)
    _require(type(body) is dict)
    _validate_nodes(body)
    return body


def _validate_declared_tool(tool, expected):
    _require(type(tool) is dict)
    _match_text(tool.get("name"), expected.name)
    _match_text(tool.get("type"), expected.kind)
    _require(_digest(_wire(tool)) == expected.digest)


def _original_tools(body, hop):
    if hop.shape == _ABSENT:
        _require(body.keys() == _REQUEST_KEYS)
        return []
    _require(body.keys() == _REQUEST_KEYS | {_TOOLS})
    tools = body[_TOOLS]
    _require(type(tools) is list and len(tools) == len(hop.declarations))
    for tool, expected in zip(tools, hop.declarations, strict=True):
        _validate_declared_tool(tool, expected)
    return tools


def _validate_projected_initial(raw, scope):
    binding = scope.turn_binding
    body = _model_body(raw, binding, binding.initial_tools_digest)
    _require(len(body[_TOOLS]) == 1)
    prompt = _user_prompt(body["input"])
    _require(_digest(prompt.encode("utf-8")) == scope.approved_prompt_sha256)
    return body


def _project(raw, scope, hop, manifest, observed):
    body = _decode(raw)
    tools = _original_tools(body, hop)
    initial = hop.phase == _INITIAL
    body[_TOOLS] = [tool for tool in tools if tool["name"] == _READ] if initial else []
    projected = _wire(body)
    _require(len(projected) <= MAX_HTTP_BODY)
    if initial:
        _validate_projected_initial(projected, scope)
    else:
        _model_body(projected, scope.turn_binding, scope.turn_binding.successor_tools_digest)
    return _Projection(scope, observed, hop.phase, projected, _digest(projected), manifest)


def _validate_retained(initial, scope, manifest):
    _record(initial, _Projection)
    _require(initial.scope is scope and initial.manifest is manifest)
    _match_text(initial.phase, _INITIAL)
    _validate_observed(initial.observed, scope, _INITIAL)
    _digests(initial.projected_sha256)
    raw = initial.projected_body
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_HTTP_BODY)
    _require(_digest(raw) == initial.projected_sha256)
    body = _validate_projected_initial(raw, scope)
    _require(_wire(body) == raw)
    _require(_digest(_wire(body[_TOOLS][0])) == manifest.approved_read_sha256)


def _validate_delivery(delivery, observed):
    _record(delivery, _DeliveryCommitment)
    _record(observed.evidence, Evidence)
    _ids(delivery.transfer_id, delivery.attachment_id)
    _digests(delivery.ticket, delivery.payload_sha256, observed.evidence.ticket, observed.delivery_sha256)
    _integer(delivery.payload_length, 1, _MAX_DELIVERY_BYTES)
    _integer(observed.delivery_length, 1, _MAX_DELIVERY_BYTES)
    _require((delivery.transfer_id, delivery.attachment_id) == (observed.transfer_id, observed.attachment_id))
    _require(observed.complete is True and observed.uncertain is False)
    _require(observed.evidence.kind is EvidenceKind.TOOL_SUBMITTED and observed.evidence.ticket == delivery.ticket)
    _require((delivery.payload_sha256, delivery.payload_length) == (observed.delivery_sha256, observed.delivery_length))


def _validate_submission(accepted, initial, observed):
    submission = accepted.observed
    first = initial.observed
    scope = initial.scope
    _record(submission, _ObservedToolSubmission)
    _require(submission.scope is scope)
    _ids(accepted.producer_id, accepted.observation_id, submission.producer_id, submission.observation_id,
         submission.transfer_id, submission.attachment_id, submission.frame_id)
    _digests(submission.frame_sha256, submission.body_sha256, submission.projected_sha256)
    _require((submission.producer_id, submission.observation_id) == (accepted.producer_id, accepted.observation_id))
    _require((submission.transfer_id, submission.attachment_id, submission.frame_id)
             == (first.transfer_id, first.attachment_id, first.frame_id))
    _require((submission.frame_sha256, submission.body_sha256, submission.projected_sha256)
             == (first.frame_sha256, first.body_sha256, initial.projected_sha256))
    _validate_delivery(accepted.delivery, submission)
    _require(submission.observation_id not in (first.observation_id, observed.observation_id))
    accepted_at = _in_scope(submission.accepted_at, scope)
    _require(first.at.nanoseconds < accepted_at < observed.at.nanoseconds)


def project_initial(raw, *, scope, manifest, transfer, observed):
    """Return the approved initial body without acquiring any dispatch authority."""
    try:
        _check_ingress(raw, scope, manifest, transfer, observed, _INITIAL)
        return _project(raw, scope, manifest.initial, manifest, observed)
    except (AttributeError, ProviderIntegrityError, RecursionError, TypeError, ValueError):
        raise ProviderIntegrityError(_REFUSAL) from None


def project_successor(raw, *, scope, manifest, transfer, observed, initial, accepted):
    """Project a successor only after independent complete-delivery evidence."""
    try:
        _check_ingress(raw, scope, manifest, transfer, observed, _SUCCESSOR)
        _validate_retained(initial, scope, manifest)
        _record(accepted, _AcceptedInitial)
        _require(accepted.initial is initial)
        _require(all(first != second for first, second in zip(_transfer_ids(initial.observed),
                                                             _transfer_ids(observed), strict=True)))
        _validate_submission(accepted, initial, observed)
        return _project(raw, scope, manifest.successor, manifest, observed)
    except (AttributeError, ProviderIntegrityError, RecursionError, TypeError, ValueError):
        raise ProviderIntegrityError(_REFUSAL) from None
