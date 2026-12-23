"""Inert sequencing of synthetic Full no-forward evidence."""

from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
import json
import re

from oc_providers.catalog import DiscoverySuggestionStatus, LaunchRefusedError, project_ordinary_discovery
from oc_providers.contracts import ProviderIntegrityError
from submit_witness import ClockScope, FlowObservation, RealtimeInterval, UUID

from fake_pair_guest import HeldSnapshot
from fake_pair_probe import (
    CAPTURE_PORT, CAPTURE_SENTINEL, CATALOG, CustodyReadback, DestinationAttempt, Frame, GenerationPins,
    GuardPin, GuardReadback, NoForwardEvidence, PickerRefused, PreparedCapture, Route,
    RunPins, ScopedLedger, ScriptedIngress, StockExit, StockFlow, StockIdentity, SubmitEvidence,
    TransportIdentity, UserStream, _strictly_ascending, _verify_custody,
    _verify_ledger, _verify_prepared, capture_config, complete_scripted_capture,
    discovery_config, open_scripted_owner,
)


_CASE_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_IDENTITY = re.compile(r"[A-Za-z0-9_.:-]{1,96}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_DISPLAY_EPOCH = re.compile(rb"[0-9a-f]{32}")
_MAX_RECORD = 64 * 1024
_MAX_DEPTH = 8
_MAX_INT = 2**63 - 1
_MAX_LITERAL = 512


class ControllerState(Enum):
    NEW = "new"
    DISCOVERY_HELD = "discovery_held"
    DISPLAYED = "displayed"
    SUBMITTED = "submitted"
    DISCOVERY_RETIRED = "discovery_retired"
    PREPARED_HELD = "prepared_held"
    CAPTURED = "captured"
    RETIRED = "retired"
    QUARANTINED = "quarantined"


class ControllerRefused(ValueError):
    """Only fixed controller error codes cross the evidence boundary."""


def _require(condition):
    if not condition:
        raise ControllerRefused("invalid_observation")


def _matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def _route_record(route):
    _require(type(route) is Route and all(type(value) is str for value in
             (route.provider_id, route.model_id, route.label, route.provider_name)))
    return {
        "provider_id": route.provider_id, "model_id": route.model_id,
        "label": route.label, "provider_name": route.provider_name,
    }


def _guard_record(guard):
    _require(type(guard) is GuardPin and type(guard.role) is str and guard.role in ("lifecycle", "worktree")
             and _matches(_IDENTITY, guard.inode) and _matches(_IDENTITY, guard.holder))
    return {"role": guard.role, "inode": guard.inode, "holder": guard.holder}


def _scope_record(scope):
    _require(type(scope) is ClockScope and type(scope.generation) is UUID and type(scope.boot_id) is UUID
             and _matches(_IDENTITY, scope.time_namespace))
    return {"generation": scope.generation.hex, "boot_id": scope.boot_id.hex,
            "time_namespace": scope.time_namespace}


def _stock_record(stock):
    _require(type(stock) is StockIdentity and all(type(value) is int and 0 < value <= _MAX_INT
             for value in (stock.pid, stock.start, stock.epoch))
             and _matches(_IDENTITY, stock.terminal) and _matches(_IDENTITY, stock.namespace))
    return {
        "pid": stock.pid, "start": stock.start, "epoch": stock.epoch,
        "terminal": stock.terminal, "namespace": stock.namespace,
        "scope": _scope_record(stock.scope),
    }


def _generation_record(generation, resources):
    _require(type(generation) is GenerationPins and type(generation.resource_ids) is tuple
             and len(generation.resource_ids) == resources
             and all(_matches(_DIGEST, value) for value in generation.resource_ids)
             and len(set(generation.resource_ids)) == resources
             and _matches(_DIGEST, generation.custody_sha256)
             and type(generation.guards) is tuple and len(generation.guards) == 2
             and _matches(_IDENTITY, generation.observer)
             and _matches(_DIGEST, generation.worker_incarnation))
    _require(generation.relay_incarnation is None if resources == 2
             else _matches(_DIGEST, generation.relay_incarnation))
    guards = [_guard_record(guard) for guard in generation.guards]
    _require({guard["role"] for guard in guards} == {"lifecycle", "worktree"}
             and len({guard["inode"] for guard in guards}) == 2)
    return {
        "stock": _stock_record(generation.stock), "resource_ids": generation.resource_ids,
        "custody_sha256": generation.custody_sha256,
        "guards": guards,
        "observer": generation.observer, "worker_incarnation": generation.worker_incarnation,
        "relay_incarnation": generation.relay_incarnation,
    }


def _bounded_json(raw):
    _require(type(raw) is bytes and 0 < len(raw) <= _MAX_RECORD and raw.isascii())
    depth = 0
    quoted = escaped = False
    for byte in raw:
        if quoted:
            if escaped:
                escaped = False
            elif byte == 92:  # backslash
                escaped = True
            elif byte == 34:  # quote
                quoted = False
        elif byte == 34:
            quoted = True
        elif byte in b"{[":
            depth += 1
            _require(depth <= _MAX_DEPTH)
        elif byte in b"}]":
            depth -= 1
            _require(depth >= 0)
    _require(depth == 0 and not quoted)


def _json_object(pairs):
    result = dict(pairs)
    _require(len(result) == len(pairs))
    return result


def _json_integer(value):
    _require(len(value) <= 19)
    return int(value)


def _reject_number(_value):
    _require(False)


@dataclass(frozen=True, repr=False)
class CasePlanV1:
    """Private synthetic case pins with one canonical, bounded encoding."""

    case_id: str
    mode: str
    catalog: tuple[Route, ...]
    catalog_sha256: str
    route: Route
    display_epoch: bytes
    discovery_config_sha256: str
    prepared_config_sha256: str
    run_pins: RunPins
    max_literal_bytes: int = _MAX_LITERAL

    def _record(self):
        _require(type(self) is CasePlanV1 and _matches(_CASE_ID, self.case_id)
                 and type(self.mode) is str and self.mode == "full"
                 and type(self.catalog) is tuple and len(self.catalog) == len(CATALOG)
                 and type(self.display_epoch) is bytes and _DISPLAY_EPOCH.fullmatch(self.display_epoch)
                 and type(self.max_literal_bytes) is int and self.max_literal_bytes == _MAX_LITERAL
                 and type(self.run_pins) is RunPins
                 and all(_matches(_DIGEST, value) for value in
                         (self.catalog_sha256, self.discovery_config_sha256, self.prepared_config_sha256)))
        catalog = [_route_record(route) for route in self.catalog]
        selected = _route_record(self.route)
        _require(self.catalog == CATALOG and self.route in CATALOG
                 and sha256(_canonical(catalog)).hexdigest() == self.catalog_sha256
                 and sha256(discovery_config()[0]).hexdigest() == self.discovery_config_sha256
                 and sha256(capture_config(self.route)).hexdigest() == self.prepared_config_sha256)
        discovery = _generation_record(self.run_pins.discovery, 2)
        prepared = _generation_record(self.run_pins.prepared, 3)
        _require(set(discovery["resource_ids"]).isdisjoint(prepared["resource_ids"])
                 and discovery["custody_sha256"] != prepared["custody_sha256"])
        return {
            "version": 1, "case_id": self.case_id, "mode": self.mode, "catalog": catalog,
            "catalog_sha256": self.catalog_sha256, "route": selected, "display_epoch": self.display_epoch.decode("ascii"),
            "discovery_config_sha256": self.discovery_config_sha256,
            "prepared_config_sha256": self.prepared_config_sha256,
            "max_literal_bytes": self.max_literal_bytes,
            "run_pins": {"discovery": discovery, "prepared": prepared},
        }

    def to_json(self):
        try:
            raw = _canonical(self._record())
        except (AttributeError, TypeError, ValueError):
            raise ControllerRefused("invalid_case_plan") from None
        if len(raw) > _MAX_RECORD:
            raise ControllerRefused("invalid_case_plan")
        return raw

    @classmethod
    def from_json(cls, raw, *, run_pins):
        """Read only against independently supplied generation pins."""
        try:
            _require(cls is CasePlanV1)
            _bounded_json(raw)
            record = json.loads(raw, object_pairs_hook=_json_object, parse_int=_json_integer,
                                parse_float=_reject_number, parse_constant=_reject_number)
            _require(type(record) is dict and type(record.get("display_epoch")) is str)
            route = next((route for route in CATALOG if _route_record(route) == record.get("route")), None)
            plan = cls(record["case_id"], record["mode"], CATALOG, record["catalog_sha256"], route,
                       record["display_epoch"].encode("ascii"), record["discovery_config_sha256"],
                       record["prepared_config_sha256"], run_pins, record["max_literal_bytes"])
            _require(plan.to_json() == raw)
        except (KeyError, TypeError, ValueError):
            raise ControllerRefused("invalid_case_plan") from None
        return plan

    @classmethod
    def for_route(cls, case_id, route, display_epoch, run_pins):
        """Pin the existing fixture's exact catalog and two phase configs."""
        try:
            _route_record(route)
            _require(cls is CasePlanV1 and route in CATALOG)
            plan = cls(case_id, "full", CATALOG,
                       sha256(_canonical([_route_record(item) for item in CATALOG])).hexdigest(),
                       route, display_epoch, sha256(discovery_config()[0]).hexdigest(),
                       sha256(capture_config(route)).hexdigest(), run_pins)
            plan.to_json()
        except (AttributeError, TypeError, ValueError):
            raise ControllerRefused("invalid_case_plan") from None
        return plan


def _verify_picker_frames(frames):
    _require(type(frames) is tuple and len(frames) == 4)
    baseline, before, after, browsed = frames
    _require(type(baseline) is tuple and type(browsed) is tuple)
    _require(all(type(frame) is Frame and type(frame.screen) is str
                 for frame in (*baseline, before, after, *browsed)))


def _transport_shape(transport):
    _require(type(transport) is TransportIdentity and _matches(_IDENTITY, transport.namespace))
    for endpoint in (transport.local, transport.remote):
        _require(type(endpoint) is tuple and len(endpoint) == 2
                 and type(endpoint[0]) is str and endpoint[0] == "127.0.0.1"
                 and type(endpoint[1]) is int)
    _require(transport.local[1] == CAPTURE_PORT and 1 <= transport.remote[1] <= 65535)


def _interval_shape(interval):
    _require(type(interval) is RealtimeInterval and type(interval.earliest_ns) is int
             and type(interval.latest_ns) is int)


def _retirement_shape(custody, ledger, resources):
    # Guard and resource comparisons in the witness must operate on their exact DTO shapes.
    _require(type(custody) is CustodyReadback and type(custody.remaining_resource_ids) is tuple
             and type(custody.guard_releases) is tuple and len(custody.guard_releases) == 2)
    _generation_record(custody.pins, resources)
    for release in custody.guard_releases:
        _require(type(release) is GuardReadback)
        _guard_record(release.identity)
    _require(type(ledger) is ScopedLedger and type(ledger.attempts) is tuple)
    _generation_record(ledger.pins, resources)
    for attempt in ledger.attempts:
        _require(type(attempt) is DestinationAttempt)
        _stock_record(attempt.stock)
        _transport_shape(attempt.transport)
        _interval_shape(attempt.connect)
        if attempt.first_syn is not None:
            _interval_shape(attempt.first_syn)
        _require(attempt.flow_token is None or type(attempt.flow_token) is str)


def _flow_shapes(timing, ingress, binding_type):
    _require(type(ingress) is ScriptedIngress and type(ingress.flow_token) is str)
    binding = ingress.binding
    _require(type(binding) is binding_type and _matches(_IDENTITY, binding.scoped_id)
             and _matches(_DIGEST, binding.worker_incarnation) and _matches(_DIGEST, binding.relay_incarnation)
             and type(binding.listening_port) is int)
    _generation_record(ingress.pins, 3)
    _transport_shape(ingress.transport)
    _require(type(timing) is SubmitEvidence and _matches(_IDENTITY, timing.observer)
             and type(timing.exit) is StockExit and type(timing.pending) is tuple and type(timing.later) is tuple)
    _stock_record(timing.exit.stock)
    for flow in (*timing.pending, *timing.later):
        _require(type(flow) is StockFlow and type(flow.timing) is FlowObservation
                 and type(flow.timing.token) is str)
        _stock_record(flow.stock)
        _transport_shape(flow.transport)
        _scope_record(flow.timing.scope)
        _interval_shape(flow.timing.connect)
        _interval_shape(flow.timing.first_syn)
        stream = flow.first_user
        if stream is not None:
            _require(type(stream) is UserStream and type(stream.body_start) is int and type(stream.body_end) is int
                     and _matches(_DIGEST, stream.body_sha256) and _matches(_DIGEST, stream.stream_sha256))


class FullFakePairController:
    """Run one inert case. No transition can launch a successor or forward a capture."""

    def __init__(self, plan, *, expected_flow_token):
        if type(plan) is not CasePlanV1:
            raise ControllerRefused("invalid_case_plan")
        plan.to_json()
        expected_scope = plan.run_pins.prepared.stock.scope
        if (not _matches(_IDENTITY, expected_flow_token) or CAPTURE_SENTINEL in expected_flow_token
                or CAPTURE_SENTINEL in expected_scope.time_namespace):
            raise ControllerRefused("invalid_identity_pin")
        self._plan = plan
        self._expected_flow_token = expected_flow_token
        self._state = ControllerState.NEW
        self._failure = None
        self._discovery = None
        self._owner = None
        self._displayed_ns = self._last_input_ns = None
        self._submission = None
        self._retirement = None
        self._prepared = None
        self._binding_type = None
        self._receipt = None

    @property
    def state(self):
        return self._state

    def _stop(self, code):
        if self._state is ControllerState.QUARANTINED:
            raise ControllerRefused(self._failure) from None
        if self._state is not ControllerState.RETIRED:
            if self._owner is not None:
                self._owner.cancel()
            self._submission = self._prepared = self._binding_type = self._receipt = None
            self._failure = code
            self._state = ControllerState.QUARANTINED
        raise ControllerRefused(code) from None

    def _expect(self, *states):
        if self._state not in states:
            self._stop("unexpected_phase")

    def _verify_held(self, snapshot, phase, pins, config_sha256):
        _require(type(snapshot) is HeldSnapshot and type(snapshot.case) is str and snapshot.case == self._plan.case_id
                 and type(snapshot.phase) is str and snapshot.phase == phase
                 and type(snapshot.epoch) is int and snapshot.epoch == pins.stock.epoch
                 and _matches(_DIGEST, snapshot.config_sha256) and snapshot.config_sha256 == config_sha256
                 and _matches(_DIGEST, snapshot.custody_sha256) and snapshot.custody_sha256 == pins.custody_sha256
                 and _matches(_DIGEST, snapshot.source_sha256) and _matches(_DIGEST, snapshot.image_sha256)
                 and type(snapshot.image_id) is str and snapshot.image_id.startswith("sha256:")
                 and _matches(_DIGEST, snapshot.image_id.removeprefix("sha256:")))

    def hold_discovery(self, snapshot):
        self._expect(ControllerState.NEW)
        try:
            self._verify_held(snapshot, "discovery", self._plan.run_pins.discovery,
                              self._plan.discovery_config_sha256)
        except (AttributeError, ValueError):
            self._stop("discovery_held_refused")
        self._discovery = snapshot
        self._state = ControllerState.DISCOVERY_HELD

    def display(self, frames, *, config, context, policy, observations, endpoint, displayed_ns):
        self._expect(ControllerState.DISCOVERY_HELD)
        try:
            _require(not issubclass(type(endpoint), (str, bytes, bytearray, memoryview)))
            _verify_picker_frames(frames)
            catalog = project_ordinary_discovery(config=config, context=context, policy=policy,
                                                 observations=observations)
            _require(catalog.suggestion_status in (DiscoverySuggestionStatus.ABSENT, DiscoverySuggestionStatus.SELECTED))
            stock = self._plan.run_pins.discovery.stock
            self._owner = open_scripted_owner(
                catalog, frames, pid=stock.pid, epoch=stock.epoch, scope=stock.scope,
                display_epoch=self._plan.display_epoch, endpoint=endpoint, displayed_ns=displayed_ns,
            )
            _require(self._owner.display.route == self._plan.route)
        except (AttributeError, LaunchRefusedError, ProviderIntegrityError, TypeError, ValueError):
            self._stop("display_refused")
        self._displayed_ns = self._last_input_ns = displayed_ns
        self._state = ControllerState.DISPLAYED
        return self._owner.display

    def frame(self, endpoint, received_ns, frame):
        self._expect(ControllerState.DISPLAYED)
        try:
            submission = self._owner.frame(endpoint, received_ns, frame)
        except PickerRefused:
            self._stop("input_refused")
        self._last_input_ns = received_ns
        if submission is not None:
            self._submission = submission
            self._state = ControllerState.SUBMITTED

    def _verify_discovery_retirement(self, custody, ledger):
        pins = self._plan.run_pins.discovery
        _retirement_shape(custody, ledger, 2)
        _verify_custody(pins, custody, resources=2)
        _verify_ledger(pins, ledger)
        _require(not ledger.attempts)

    def retire_discovery(self, custody: CustodyReadback, ledger: ScopedLedger):
        self._expect(ControllerState.SUBMITTED)
        try:
            self._verify_discovery_retirement(custody, ledger)
            _require(_strictly_ascending(custody.stock_started_ns, self._submission.displayed_ns,
                                         self._submission.submitted_ns, custody.stock_closed_ns))
        except (AttributeError, TypeError, ValueError):
            self._stop("discovery_retirement_refused")
        self._retirement = (custody, ledger)
        self._state = ControllerState.DISCOVERY_RETIRED

    def cancel(self, *, custody: CustodyReadback | None = None, ledger: ScopedLedger | None = None):
        self._expect(ControllerState.NEW, ControllerState.DISCOVERY_HELD, ControllerState.DISPLAYED)
        try:
            if self._state is ControllerState.NEW:
                _require(custody is None and ledger is None)
            else:
                self._verify_discovery_retirement(custody, ledger)
                if self._state is ControllerState.DISPLAYED:
                    _require(custody.stock_started_ns < self._displayed_ns <= self._last_input_ns
                             < custody.stock_closed_ns)
        except (AttributeError, TypeError, ValueError):
            self._stop("discovery_retirement_refused")
        if self._owner is not None:
            self._owner.cancel()
        self._state = ControllerState.RETIRED

    def hold_prepared(self, snapshot, prepared: PreparedCapture):
        self._expect(ControllerState.DISCOVERY_RETIRED)
        try:
            pins = self._plan.run_pins
            self._verify_held(snapshot, "prepared", pins.prepared, self._plan.prepared_config_sha256)
            _require((snapshot.source_sha256, snapshot.image_sha256, snapshot.image_id)
                     == (self._discovery.source_sha256, self._discovery.image_sha256, self._discovery.image_id)
                     and type(prepared) is PreparedCapture
                     and _matches(_DIGEST, prepared.config_sha256)
                     and _matches(_DIGEST, prepared.worker_incarnation)
                     and _matches(_DIGEST, prepared.relay_incarnation)
                     and type(prepared.current_frame) is Frame and type(prepared.current_frame.screen) is str
                     and type(prepared.current_frame.pid) is int and type(prepared.current_frame.epoch) is int)
            _stock_record(prepared.stock)
            _require(prepared.stock == pins.prepared.stock)
            retired = prepared.discovery_retired
            _require(type(retired) is tuple and len(retired) == 3
                     and type(retired[0]) is int and type(retired[1]) is int)
            _scope_record(retired[2])
            binding = _verify_prepared(self._submission, prepared, pins)
        except (AttributeError, TypeError, ValueError):
            self._stop("prepared_held_refused")
        self._prepared = prepared
        self._binding_type = type(binding)
        self._state = ControllerState.PREPARED_HELD

    def capture(self, timing: SubmitEvidence, ingress: ScriptedIngress, observed: NoForwardEvidence, *,
                monitor_complete: bool, stream_closed: bool):
        # These two synthetic observations supplement the existing clock and stream digest checks.
        self._expect(ControllerState.PREPARED_HELD)
        try:
            _require(type(observed) is NoForwardEvidence)
            _retirement_shape(observed.discovery, observed.discovery_ledger, 2)
            _retirement_shape(observed.prepared, observed.prepared_ledger, 3)
            _flow_shapes(timing, ingress, self._binding_type)
            receipt = complete_scripted_capture(self._owner, self._submission, self._prepared, timing,
                                                ingress, observed, pins=self._plan.run_pins)
            _require(monitor_complete is True and stream_closed is True
                     and (observed.discovery, observed.discovery_ledger) == self._retirement
                     and type(receipt.flow_token) is str and receipt.flow_token == self._expected_flow_token
                     and receipt.clock_scope == self._plan.run_pins.prepared.stock.scope)
        except (AttributeError, TypeError, ValueError):
            self._stop("capture_refused")
        self._owner.cancel()
        self._submission = self._prepared = self._binding_type = None
        self._receipt = receipt
        self._state = ControllerState.CAPTURED

    def retire(self):
        """Publish the existing composed receipt after its cleanup evidence has verified."""
        self._expect(ControllerState.CAPTURED)
        receipt = self._receipt
        self._receipt = None
        self._state = ControllerState.RETIRED
        return receipt
