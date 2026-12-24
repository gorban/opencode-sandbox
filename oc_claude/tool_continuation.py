"""Correlate one synthetic stock Claude read before any accounting or delivery."""

from contextlib import contextmanager
from dataclasses import dataclass, fields
from enum import Enum, auto
from hashlib import sha256
import json
from os import getpid
from threading import current_thread
from unicodedata import category

from oc_providers.contracts import ActiveBinding
from oc_providers.ordinary_composer import _BootMoment, _valid_moment
from oc_providers.prepared_route import PreparedRouteBinding, _digest, _opaque_id

from .agent_text_envelope import AgentTextRefused, _decode


_READ = "read"
_NATIVE_READ = "mcp__opencode__read"
_MARKER = "marker.txt"
_ARGUMENTS_SHA256 = sha256(b'{"path":"marker.txt"}').hexdigest()
_REQUEST_LIMIT = 4096
_RESPONSE_LIMIT = 8192
_RESULT_TEXT_LIMIT = 4096
_MAX_RPC_ID = (1 << 31) - 1
_MAX_TIME = (1 << 63) - 1
_RESPONSE = "response"


class ClaudeReadContinuationRefused(ValueError):
    """Fixed refusal without observation or wire data."""

    def __init__(self):
        super().__init__("Claude read continuation refused.")


class _Record:
    __slots__ = ()

    def __repr__(self):
        return self._representation


class _ToolUseRole(Enum):
    PRE_TOOL_USE = auto()
    ASSISTANT_TOOL_USE = auto()


class _Phase(Enum):
    EMPTY = auto()
    PENDING = auto()
    CONSUMED = auto()
    CLOSED = auto()
    QUARANTINED = auto()


_TERMINAL = (_Phase.CONSUMED, _Phase.CLOSED, _Phase.QUARANTINED)


@dataclass(frozen=True, slots=True, repr=False)
class _ReadScope(_Record):
    _representation = "_ReadScope(<redacted>)"

    route: PreparedRouteBinding
    owner: str
    attempt: str
    native_lifetime: str
    native_conversation: str
    stock_conversation: str
    native_endpoint: str
    stock_endpoint: str
    cutoff: _BootMoment


@dataclass(frozen=True, slots=True, repr=False)
class _InitialUser(_Record):
    _representation = "_InitialUser(<redacted>)"

    scope: _ReadScope
    observer: str
    observation: str
    wire_sha256: str
    at: _BootMoment


@dataclass(frozen=True, slots=True, repr=False)
class _ReadPins(_Record):
    """The file and workspace pins are opaque identities, separate from the marker path."""

    _representation = "_ReadPins(<redacted>)"

    scope: _ReadScope
    initial: _InitialUser
    inventory_sha256: str
    initial_observer: str
    native_observer: str
    stock_observer: str
    effect_observer: str
    workspace: str
    file: str
    file_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class _ToolUse(_Record):
    _representation = "_ToolUse(<redacted>)"

    scope: _ReadScope
    observer: str
    observation: str
    role: _ToolUseRole
    name: str
    tool_use_id: str
    arguments_sha256: str
    at: _BootMoment


@dataclass(frozen=True, slots=True, repr=False)
class _NativeRead(_Record):
    _representation = "_NativeRead(<redacted>)"

    scope: _ReadScope
    observer: str
    observation: str
    initial: _InitialUser
    inventory_sha256: str
    wire_sha256: str
    outer_id: str
    inner_id: int
    pre_tool_use: _ToolUse
    assistant_tool_use: _ToolUse
    at: _BootMoment


@dataclass(frozen=True, slots=True, repr=False)
class _OfferCorrelation(_Record):
    _representation = "_OfferCorrelation(<redacted>)"

    scope: _ReadScope
    initial_observation: str
    native_observation: str
    native_tool_use_id: str
    outer_id: str
    inner_id: int
    offer_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class _StockDelivery(_Record):
    _representation = "_StockDelivery(<redacted>)"

    scope: _ReadScope
    observer: str
    observation: str
    offer_sha256: str
    name: str
    tool_use_id: str
    operation: str
    arguments_sha256: str
    complete: bool
    at: _BootMoment


@dataclass(frozen=True, slots=True, repr=False)
class _ReadEffect(_Record):
    _representation = "_ReadEffect(<redacted>)"

    scope: _ReadScope
    observer: str
    observation: str
    offer_sha256: str
    delivery_observation: str
    operation: str
    name: str
    requested_path: str
    resolved_workspace: str
    resolved_file: str
    file_sha256: str
    rendered_text_sha256: str
    sandbox_only: bool
    denied_effects: int
    extra_effects: int
    completed: bool
    started_at: _BootMoment
    at: _BootMoment


@dataclass(frozen=True, slots=True, repr=False)
class _StockResult(_Record):
    _representation = "_StockResult(<redacted>)"

    scope: _ReadScope
    observer: str
    observation: str
    offer_sha256: str
    delivery_observation: str
    effect_observation: str
    operation: str
    wire_sha256: str
    at: _BootMoment


@dataclass(frozen=True, slots=True, repr=False)
class _PreAccountingReadCorrelation(_Record):
    _representation = "_PreAccountingReadCorrelation(<redacted>)"

    offer: _OfferCorrelation
    operation: str
    delivery_observation: str
    effect_observation: str
    result_observation: str
    response_sha256: str
    rendered_text_sha256: str


@dataclass(frozen=True, slots=True, repr=False)
class _Pending(_Record):
    _representation = "_Pending(<redacted>)"

    offer: _OfferCorrelation
    observations: tuple[str, ...]
    at: int


def _require(condition):
    if not condition:
        raise ClaudeReadContinuationRefused() from None


def _record(value, expected):
    _require(type(value) is expected)
    _require(all(hasattr(value, field.name) for field in fields(expected)))


def _identities(*values):
    _require(all(_opaque_id(value) for value in values))


def _digests(*values):
    _require(all(_digest(value) for value in values))


def _match_string(value, expected):
    _require(type(value) is str and value == expected)


def _distinct(*observations):
    _require(len(set(observations)) == len(observations))


def _moment(value):
    _record(value, _BootMoment)
    _require(_valid_moment(value) and value.nanoseconds <= _MAX_TIME)


def _time(value, scope):
    _moment(value)
    cutoff = scope.cutoff
    _require((value.domain, value.boot_id, value.resume_epoch)
             == (cutoff.domain, cutoff.boot_id, cutoff.resume_epoch))
    _require(value.nanoseconds < cutoff.nanoseconds)
    return value.nanoseconds


def _observation(value, scope, observer):
    _require(value.scope is scope)
    _identities(value.observer, value.observation)
    _require(value.observer == observer)
    return _time(value.at, scope)


def _validate_pins(pins):
    _record(pins, _ReadPins)
    scope = pins.scope
    _record(scope, _ReadScope)
    route = scope.route
    _record(route, PreparedRouteBinding)
    _record(route.registration, ActiveBinding)
    route.__post_init__()
    _require(route.registration.provider == "claude" and route.auth_mode == "subscription")
    _identities(route.route_policy, scope.owner, scope.attempt, scope.native_lifetime, scope.native_conversation,
                scope.stock_conversation, scope.native_endpoint, scope.stock_endpoint)
    _moment(scope.cutoff)
    _identities(pins.initial_observer, pins.native_observer, pins.stock_observer, pins.effect_observer,
                pins.workspace, pins.file)
    _record(pins.initial, _InitialUser)
    _observation(pins.initial, scope, pins.initial_observer)
    _digests(pins.initial.wire_sha256, pins.inventory_sha256, pins.file_sha256)


def _rpc_id(value):
    _require(type(value) is int and 1 <= value <= _MAX_RPC_ID)


def _tool_use(value, pins, role):
    _record(value, _ToolUse)
    at = _observation(value, pins.scope, pins.native_observer)
    _require(value.role is role)
    _match_string(value.name, _NATIVE_READ)
    _identities(value.tool_use_id)
    _digests(value.arguments_sha256)
    _require(value.arguments_sha256 == _ARGUMENTS_SHA256)
    return at


def _native_read(pins, receipt):
    _record(receipt, _NativeRead)
    at = _observation(receipt, pins.scope, pins.native_observer)
    _require(receipt.initial is pins.initial)
    _digests(receipt.inventory_sha256, receipt.wire_sha256)
    _require(receipt.inventory_sha256 == pins.inventory_sha256)
    _identities(receipt.outer_id)
    _rpc_id(receipt.inner_id)
    pre = _tool_use(receipt.pre_tool_use, pins, _ToolUseRole.PRE_TOOL_USE)
    assistant = _tool_use(receipt.assistant_tool_use, pins, _ToolUseRole.ASSISTANT_TOOL_USE)
    initial = pins.initial.at.nanoseconds
    _require(initial < pre < at and initial < assistant < at)
    _require(receipt.pre_tool_use.tool_use_id == receipt.assistant_tool_use.tool_use_id)
    observations = (pins.initial.observation, receipt.pre_tool_use.observation,
                    receipt.assistant_tool_use.observation, receipt.observation)
    _distinct(*observations)
    return observations, at


def _offer_digest(pins, receipt):
    scope, initial = pins.scope, pins.initial
    route, cutoff = scope.route, scope.cutoff
    registration = route.registration
    pre, assistant = receipt.pre_tool_use, receipt.assistant_tool_use
    values = [
        2, registration.provider, registration.registration_id, registration.generation, registration.label,
        registration.selection_epoch, route.auth_mode, route.model, route.route_policy, route.worker_incarnation,
        route.turn, route.config_digest, route.placement_digest, route.exposure_digest, scope.owner, scope.attempt,
        scope.native_lifetime, scope.native_conversation, scope.stock_conversation, scope.native_endpoint,
        scope.stock_endpoint, cutoff.domain, cutoff.boot_id, cutoff.resume_epoch, cutoff.nanoseconds,
        pins.initial_observer, pins.native_observer, pins.stock_observer, pins.effect_observer, pins.workspace,
        pins.file, pins.file_sha256, initial.observation, initial.wire_sha256, initial.at.nanoseconds,
        pins.inventory_sha256, receipt.observation, receipt.wire_sha256, receipt.at.nanoseconds, pre.observation,
        pre.at.nanoseconds, assistant.observation, assistant.at.nanoseconds, pre.name, pre.tool_use_id,
        pre.arguments_sha256, receipt.outer_id, receipt.inner_id,
    ]
    encoded = json.dumps(values, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return sha256(b"oc-sandbox:claude-read-offer:v2\0" + encoded).hexdigest()


def _wire(raw, limit, expected):
    _require(type(raw) is bytes and 0 < len(raw) <= limit)
    _require(raw.startswith(b"{") and raw.endswith(b"}\n") and b"\r" not in raw and b"\n" not in raw[:-1])
    _require(sha256(raw).hexdigest() == expected)
    try:
        return _decode(raw[:-1])
    except AgentTextRefused:
        raise ClaudeReadContinuationRefused() from None


def _object(value, *keys):
    _require(type(value) is dict and value.keys() == set(keys))
    return value


def _wire_rpc(value, expected):
    _match_string(value["jsonrpc"], "2.0")
    _rpc_id(value["id"])
    _require(value["id"] == expected)


def _read_request(raw, receipt):
    outer = _object(_wire(raw, _REQUEST_LIMIT, receipt.wire_sha256), "type", "request_id", "request")
    _match_string(outer["type"], "control_request")
    _match_string(outer["request_id"], receipt.outer_id)
    request = _object(outer["request"], "subtype", "server_name", "message")
    _match_string(request["subtype"], "mcp_message")
    _match_string(request["server_name"], "opencode")
    rpc = _object(request["message"], "jsonrpc", "id", "method", "params")
    _wire_rpc(rpc, receipt.inner_id)
    _match_string(rpc["method"], "tools/call")
    params = _object(rpc["params"], "name", "arguments")
    _match_string(params["name"], _READ)
    _match_string(_object(params["arguments"], "path")["path"], _MARKER)


def _read_response(raw, result, offer):
    outer = _object(_wire(raw, _RESPONSE_LIMIT, result.wire_sha256), "type", _RESPONSE)
    _match_string(outer["type"], "control_response")
    response = _object(outer[_RESPONSE], "subtype", "request_id", _RESPONSE)
    _match_string(response["subtype"], "success")
    _match_string(response["request_id"], offer.outer_id)
    inner = _object(response[_RESPONSE], "mcp_response")
    rpc = _object(inner["mcp_response"], "jsonrpc", "id", "result")
    _wire_rpc(rpc, offer.inner_id)
    body = _object(rpc["result"], "content", "isError")
    _require(body["isError"] is False)
    content = body["content"]
    _require(type(content) is list and len(content) == 1)
    block = _object(content[0], "type", "text")
    _match_string(block["type"], "text")
    value = block["text"]
    _require(type(value) is str)
    decoded = value.encode("utf-8")
    _require(len(decoded) <= _RESULT_TEXT_LIMIT)
    _require(all(category(char) != "Cc" or char in "\n\t" for char in value))
    return sha256(decoded).hexdigest()


def _delivery(pins, offer, delivery):
    _record(delivery, _StockDelivery)
    at = _observation(delivery, pins.scope, pins.stock_observer)
    _digests(delivery.offer_sha256, delivery.arguments_sha256)
    _identities(delivery.operation, delivery.tool_use_id)
    _match_string(delivery.name, _READ)
    _require(delivery.complete is True)
    _require((delivery.offer_sha256, delivery.tool_use_id, delivery.arguments_sha256)
             == (offer.offer_sha256, offer.native_tool_use_id, _ARGUMENTS_SHA256))
    return at


def _effect(pins, offer, delivery, effect):
    _record(effect, _ReadEffect)
    finished = _observation(effect, pins.scope, pins.effect_observer)
    started = _time(effect.started_at, pins.scope)
    _digests(effect.offer_sha256, effect.file_sha256, effect.rendered_text_sha256)
    _identities(effect.delivery_observation, effect.operation, effect.resolved_workspace, effect.resolved_file)
    _match_string(effect.name, _READ)
    _match_string(effect.requested_path, _MARKER)
    _require((effect.offer_sha256, effect.delivery_observation, effect.operation)
             == (offer.offer_sha256, delivery.observation, delivery.operation))
    _require((effect.resolved_workspace, effect.resolved_file, effect.file_sha256)
             == (pins.workspace, pins.file, pins.file_sha256))
    _require(effect.sandbox_only is True and effect.completed is True)
    _require(type(effect.denied_effects) is int and type(effect.extra_effects) is int)
    _require(effect.denied_effects == effect.extra_effects == 0)
    return started, finished


def _result(pins, offer, delivery, effect, result):
    _record(result, _StockResult)
    at = _observation(result, pins.scope, pins.stock_observer)
    _digests(result.offer_sha256, result.wire_sha256)
    _identities(result.delivery_observation, result.effect_observation, result.operation)
    _require((result.offer_sha256, result.delivery_observation, result.effect_observation, result.operation)
             == (offer.offer_sha256, delivery.observation, effect.observation, delivery.operation))
    return at


class _ClaudeReadContinuation:
    """One owner-affine correlation for already observed fixture events."""

    __slots__ = ("_pins", "_pid", "_thread", "_phase", "_pending", "_in_flight", "_poisoned")

    def __init__(self, pins: _ReadPins, /):
        try:
            _validate_pins(pins)
        except Exception:
            raise ClaudeReadContinuationRefused() from None
        self._pins = pins
        self._pid = getpid()
        self._thread = current_thread()
        self._phase = _Phase.EMPTY
        self._pending = None
        self._in_flight = False
        self._poisoned = False

    def __repr__(self):
        return "_ClaudeReadContinuation(<redacted>)"

    def _quarantine(self):
        self._poisoned = True
        self._pending = None
        self._phase = _Phase.QUARANTINED

    def _publish(self, phase, pending=None):
        _require(not self._poisoned)
        self._pending = pending
        self._phase = phase

    @contextmanager
    def _operation(self):
        _require(self._pid == getpid() and self._thread is current_thread())
        if self._in_flight:
            self._quarantine()
            raise ClaudeReadContinuationRefused() from None
        already_poisoned = self._poisoned
        try:
            self._in_flight = True
            yield
            _require(already_poisoned or not self._poisoned)
        except Exception:
            if self._poisoned:
                self._quarantine()
            elif self._phase not in _TERMINAL:
                self._pending = None
                self._phase = _Phase.CLOSED
            raise ClaudeReadContinuationRefused() from None
        except BaseException:
            self._quarantine()
            raise
        finally:
            self._in_flight = False

    def observe_read(self, raw: bytes, receipt: _NativeRead, /) -> _OfferCorrelation:
        with self._operation():
            _require(self._phase is _Phase.EMPTY)
            pins = self._pins
            observations, at = _native_read(pins, receipt)
            _read_request(raw, receipt)
            offer = _OfferCorrelation(pins.scope, pins.initial.observation, receipt.observation,
                                      receipt.pre_tool_use.tool_use_id, receipt.outer_id, receipt.inner_id,
                                      _offer_digest(pins, receipt))
            self._publish(_Phase.PENDING, _Pending(offer, observations, at))
        _require(self._phase is _Phase.PENDING)
        return offer

    def accept_result(self, raw: bytes, delivery: _StockDelivery, effect: _ReadEffect, result: _StockResult,
                      /) -> _PreAccountingReadCorrelation:
        with self._operation():
            _require(self._phase is _Phase.PENDING)
            pins, pending = self._pins, self._pending
            offer = pending.offer
            delivered = _delivery(pins, offer, delivery)
            started, finished = _effect(pins, offer, delivery, effect)
            observed = _result(pins, offer, delivery, effect, result)
            _require(pending.at < delivered < started <= finished < observed)
            _distinct(*pending.observations, delivery.observation, effect.observation, result.observation)
            rendered_digest = _read_response(raw, result, offer)
            _require(rendered_digest == effect.rendered_text_sha256)
            correlation = _PreAccountingReadCorrelation(offer, delivery.operation, delivery.observation,
                                                         effect.observation, result.observation,
                                                         result.wire_sha256, rendered_digest)
            self._publish(_Phase.CONSUMED)
        _require(self._phase is _Phase.CONSUMED)
        return correlation

    def stop(self, /) -> None:
        with self._operation():
            if self._phase not in _TERMINAL:
                self._publish(_Phase.CLOSED)
