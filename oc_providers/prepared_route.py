"""Workstation authority for one prepared turn of a named provider route."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass, field, replace
from hashlib import sha256
import json
import math
from pathlib import Path
import re
import secrets
from threading import Event, Lock
import time
from typing import Literal, Protocol, TypeVar

from .catalog import (
    ResolvedLaunchPlan,
    _PKG_OPENAI_RESPONSES,
    build_multi_provider_opencode_config,
    project_picker_rows,
    validate_opencode_config,
)
from .contracts import (
    AUTH_MODES,
    PROVIDERS,
    RELAY_PORT_MAX,
    RELAY_PORT_MIN,
    ActiveBinding,
    AuthMode,
    ExposureHoldSummary,
    InstancePreflight,
    PickerRow,
    ProviderIntegrityError,
    ProviderInstanceSpec,
    ProviderSessionAdapter,
    ReadinessState,
    RequestBudgetProtocol,
    SlotHandle,
    is_valid_instance_label,
    is_valid_model_slug,
    scoped_provider_id,
)

_HEX_DIGEST = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_OPAQUE_ID = re.compile(r"[A-Za-z0-9_-]{1,128}\Z", re.ASCII)
_Result = TypeVar("_Result")


def _digest(value: object) -> bool:
    return type(value) is str and _HEX_DIGEST.fullmatch(value) is not None


def _opaque_id(value: object) -> bool:
    return type(value) is str and _OPAQUE_ID.fullmatch(value) is not None


@dataclass(frozen=True)
class PreparedRouteGrantRef:
    """Opaque reference used to locate the host-owned grant."""

    value: str = field(repr=False)


class PreparedTurnProviderSessionAdapter(ProviderSessionAdapter, Protocol):
    """Adapter extension for a single host-authorized worker turn."""

    requires_prepared_grant: Literal[True]

    def open_slot(
        self,
        preflight: InstancePreflight,
        *,
        slot_index: int,
        slot_root: Path,
        port: int,
        worker_token: str,
        acknowledged_exposure_digest: str | None,
        on_revoke: Callable[[int], None],
        prepared_grant: PreparedRouteGrantRef | None = None,
        request_budget: RequestBudgetProtocol | None = None,
    ) -> AbstractContextManager[SlotHandle]:
        """Require a valid prepared reference before acquiring the holder."""
        ...


@dataclass(frozen=True)
class PreparedRouteBinding:
    """Exact workstation approval identity of the only authorized turn."""

    registration: ActiveBinding = field(repr=False)
    auth_mode: AuthMode
    model: str
    route_policy: str
    worker_incarnation: str
    turn: str
    config_digest: str
    placement_digest: str
    exposure_digest: str | None

    def __post_init__(self) -> None:
        registration = self.registration
        if (
            type(registration) is not ActiveBinding
            or type(registration.provider) is not str
            or registration.provider not in PROVIDERS
            or not is_valid_instance_label(registration.label)
            or not _opaque_id(registration.registration_id)
            or not _opaque_id(registration.generation)
            or not _opaque_id(registration.selection_epoch)
            or type(self.auth_mode) is not str
            or self.auth_mode not in AUTH_MODES
            or not is_valid_model_slug(self.model)
            or type(self.route_policy) is not str
            or not _opaque_id(self.worker_incarnation)
            or not _opaque_id(self.turn)
            or not _digest(self.config_digest)
            or not _digest(self.placement_digest)
            or (self.exposure_digest is not None and not _digest(self.exposure_digest))
        ):
            raise ProviderIntegrityError("invalid_prepared_route_binding")

    @property
    def scoped_id(self) -> str:
        return scoped_provider_id(self.registration.provider, self.registration.label)


@dataclass(frozen=True)
class PreparedRouteProjection:
    """Worker plan with one executable model, and redacted host discovery rows."""

    worker_plan: ResolvedLaunchPlan
    discovery: tuple[PickerRow, ...]


def _require_available_route(item: InstancePreflight, binding: PreparedRouteBinding) -> None:
    if (
        item.spec.scoped_id != binding.scoped_id
        or item.readiness is not ReadinessState.READY
        or item.spec.enabled is not True
        or item.spec.auth_mode != binding.auth_mode
        or type(item.route_policy) is not str
        or item.route_policy != binding.route_policy
        or binding.model not in item.models
    ):
        raise ProviderIntegrityError("prepared_route_unavailable")
    hold = item.exposure_hold
    if hold is None:
        if binding.exposure_digest is not None:
            raise ProviderIntegrityError("prepared_route_exposure_mismatch")
    elif type(hold) is not ExposureHoldSummary or not _digest(hold.digest) or hold.digest != binding.exposure_digest:
        raise ProviderIntegrityError("prepared_route_exposure_mismatch")


def project_prepared_route(plan: ResolvedLaunchPlan, binding: PreparedRouteBinding) -> PreparedRouteProjection:
    """Reduce a previously approved catalog before assigning ports or worker bearers."""
    scoped_id = binding.scoped_id
    matching = tuple(item for item in plan.admitted if item.spec.scoped_id == scoped_id)
    if len(matching) != 1 or binding.model != plan.initial_model or scoped_id != plan.initial_provider_id:
        raise ProviderIntegrityError("prepared_route_selection_mismatch")
    active = matching[0]
    _require_available_route(active, binding)
    acknowledged = {}
    if active.exposure_hold is not None:
        scope = active.exposure_hold.scope_id
        if plan.acknowledged_digests.get(scope) != binding.exposure_digest:
            raise ProviderIntegrityError("prepared_route_exposure_mismatch")
        acknowledged[scope] = active.exposure_hold.digest
    discovery = tuple(
        row for row in project_picker_rows(plan.admitted)
        if (row.scoped_provider_id, row.upstream_model_id) != (scoped_id, binding.model)
    )
    worker_plan = replace(
        plan,
        admitted=(replace(active, models=(binding.model,)),),
        excluded=(),
        acknowledged_digests=acknowledged,
    )
    return PreparedRouteProjection(worker_plan=worker_plan, discovery=discovery)


def build_prepared_worker_config(
    projection: PreparedRouteProjection,
    adapters: Mapping[str, ProviderSessionAdapter],
    ports: Mapping[str, int],
    tokens: Mapping[str, str],
) -> dict:
    """Configure the executable row with the existing zero-tool stock controls."""
    plan = projection.worker_plan
    payload = build_multi_provider_opencode_config(
        plan=plan, adapters=adapters, slot_ports=ports, slot_tokens=tokens,
    )
    model = payload["providers"][plan.initial_provider_id]["models"][plan.initial_model]
    model["capabilities"] = {"tools": False, "input": ["text"], "output": ["text"]}
    payload["snapshots"] = False
    payload["permissions"] = [{"action": "*", "resource": "*", "effect": "deny"}]
    payload["plugins"] = ["-opencode.tool.*"]
    payload.pop("mcp")
    validate_opencode_config(payload, plan=plan, slot_ports=ports, slot_tokens=tokens, proof_hardened=True)
    return payload


_READ_REFUSED = "prepared_worker_read_projection_refused"
_READ_MARKER = "marker.txt"
_READ_MARKER_CONTENT = b"only-local-read-marker-26b2dd07\n"
_READ_MARKER_DOMAIN = b"oc-sandbox:prepared-worker-read-marker:v1\0"
_READ_BINARY = "9e0cb0e096666f955c3f72d1b517fd2cb5cca65c2876e1012492d955fc974a7b"
_READ_IMAGE_CONFIG = "edc96b3f8ef46d2309577c259167813fc943edd6e344db08848e48ec3ed4f278"
_READ_PLUGIN = ("-opencode.tool.*", "-opencode.tools", "-opencode.tools.*", "opencode.tool.read")
_READ_BASELINE_DOMAIN = b"oc-sandbox:prepared-worker-read-baseline:v1\0"
_READ_BINDING_DOMAIN = b"oc-sandbox:prepared-worker-read-binding:v1\0"
_READ_POLICY_DOMAIN = b"oc-sandbox:prepared-worker-read-policy:v1\0"
_READ_MANIFEST_DOMAIN = b"oc-sandbox:prepared-worker-read-manifest:v1\0"
_READ_CONFIG_DOMAIN = b"oc-sandbox:prepared-worker-read-config:v1\0"
_READ_JSON_LIMIT = 65_536
_READ_JSON_DEPTH = 16
_READ_JSON_VALUES = 1024
_CAPABILITIES = "capabilities"
_TEXT_MODALITY = "text"
_PERMISSIONS = "permissions"
_PLUGINS = "plugins"


@dataclass(frozen=True, slots=True, repr=False)
class _ReadMarker:
    path: str
    content: bytes
    commitment: str

    def __repr__(self) -> str:
        return "_ReadMarker(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _ReadPolicyPins:
    binding: PreparedRouteBinding
    owner: str
    ui_mode: str
    workspace_commitment: str
    marker: _ReadMarker
    binary_sha256: str
    image_config_sha256: str
    package: str
    effect_policy_commitment: str
    baseline_commitment: str
    manifest_commitment: str

    def __repr__(self) -> str:
        return "_ReadPolicyPins(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _ReadDeclaration:
    name: str
    kind: str
    schema_sha256: str

    def __repr__(self) -> str:
        return "_ReadDeclaration(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _ReadHop:
    phase: str
    shape: str
    declarations: tuple[_ReadDeclaration, ...]
    body_sha256: str

    def __repr__(self) -> str:
        return "_ReadHop(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _ReadQualification:
    pins: _ReadPolicyPins
    hops: tuple[_ReadHop, ...]

    def __repr__(self) -> str:
        return "_ReadQualification(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _ReadConfigCandidate:
    config_bytes: bytes
    config_commitment: str
    policy_commitment: str
    manifest_commitment: str
    binding_commitment: str

    def __repr__(self) -> str:
        return "_ReadConfigCandidate(<redacted>)"


def _require_read(condition: bool) -> None:
    if not condition:
        raise ProviderIntegrityError(_READ_REFUSED)


def _read_json_bytes(payload) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def _read_commitment(domain: bytes, value) -> str:
    return sha256(domain + _read_json_bytes(value)).hexdigest()


def _read_json_children(value, seen):
    _require_read(id(value) not in seen)
    seen.add(id(value))
    if type(value) is list:
        return value, 0
    _require_read(all(type(key) is str for key in value))
    return value.values(), sum(map(len, value))


def _read_scalar_size(value) -> int:
    if type(value) is str:
        return len(value)
    if type(value) is int:
        _require_read(value.bit_length() <= 64)
    else:
        _require_read(type(value) is bool or value is None)
    return 0


def _checked_read_config_bytes(payload: dict) -> bytes:
    _require_read(type(payload) is dict)
    pending = [(payload, 0)]
    seen: set[int] = set()
    count = characters = 0
    while pending:
        value, depth = pending.pop()
        _require_read(depth <= _READ_JSON_DEPTH)
        count += 1
        if type(value) is dict or type(value) is list:
            _require_read(count + len(pending) + len(value) <= _READ_JSON_VALUES)
            children, key_characters = _read_json_children(value, seen)
            characters += key_characters
            pending.extend((child, depth + 1) for child in children)
        else:
            characters += _read_scalar_size(value)
        _require_read(characters <= _READ_JSON_LIMIT)
    encoded = _read_json_bytes(payload)
    _require_read(len(encoded) <= _READ_JSON_LIMIT)
    return encoded


def _validate_read_binding(binding: PreparedRouteBinding) -> None:
    _require_read(type(binding) is PreparedRouteBinding)
    binding.__post_init__()
    _require_read(binding.registration.provider in ("google", "claude")
                  and binding.auth_mode == "subscription" and _opaque_id(binding.route_policy))


def _read_binding_commitment(binding: PreparedRouteBinding) -> str:
    registration = binding.registration
    return _read_commitment(_READ_BINDING_DOMAIN, (
        registration.provider, registration.label, registration.registration_id,
        registration.generation, registration.selection_epoch, binding.auth_mode, binding.model,
        binding.route_policy, binding.worker_incarnation, binding.turn, binding.config_digest,
        binding.placement_digest, binding.exposure_digest,
    ))


def _read_policy_digests(pins: _ReadPolicyPins) -> tuple[str, ...]:
    return (
        pins.workspace_commitment, pins.marker.commitment, pins.binary_sha256, pins.image_config_sha256,
        pins.effect_policy_commitment, pins.baseline_commitment, pins.manifest_commitment,
    )


def _validate_read_marker(marker: _ReadMarker) -> None:
    _require_read(type(marker) is _ReadMarker)
    _require_read(type(marker.path) is str and marker.path == _READ_MARKER)
    # The exact measured ASCII sequence fixes the 32-byte bound and its single final LF.
    _require_read(type(marker.content) is bytes and marker.content == _READ_MARKER_CONTENT)
    _require_read(_digest(marker.commitment))
    value = _READ_MARKER_DOMAIN + marker.path.encode("ascii") + b"\0" + marker.content
    _require_read(sha256(value).hexdigest() == marker.commitment)


def _validate_read_pins(pins: _ReadPolicyPins) -> None:
    _require_read(type(pins) is _ReadPolicyPins)
    _validate_read_binding(pins.binding)
    _require_read(_opaque_id(pins.owner) and type(pins.ui_mode) is str and pins.ui_mode == "full")
    _validate_read_marker(pins.marker)
    _require_read(type(pins.package) is str and pins.package == _PKG_OPENAI_RESPONSES)
    _require_read(all(map(_digest, _read_policy_digests(pins))))
    _require_read(pins.binary_sha256 == _READ_BINARY and pins.image_config_sha256 == _READ_IMAGE_CONFIG)


def _read_hop_fields(hop: _ReadHop, phase: str):
    _require_read(type(hop) is _ReadHop and type(hop.phase) is str and hop.phase == phase)
    _require_read(type(hop.shape) is str and hop.shape == "present" and _digest(hop.body_sha256))
    _require_read(type(hop.declarations) is tuple and len(hop.declarations) == 1)
    declaration = hop.declarations[0]
    _require_read(type(declaration) is _ReadDeclaration and _digest(declaration.schema_sha256))
    _require_read(type(declaration.name) is str and declaration.name == "read"
                  and type(declaration.kind) is str and declaration.kind == "function")
    return hop.phase, hop.shape, ((declaration.name, declaration.kind, declaration.schema_sha256),), hop.body_sha256


def _validate_read_qualification(binding, expected, qualification) -> None:
    _validate_read_pins(expected)
    _require_read(expected.binding == binding and type(qualification) is _ReadQualification)
    _validate_read_pins(qualification.pins)
    _require_read(qualification.pins == expected and type(qualification.hops) is tuple
                  and len(qualification.hops) == 2)
    hops = tuple(
        _read_hop_fields(hop, phase)
        for hop, phase in zip(qualification.hops, ("initial", "continuation"), strict=True)
    )
    manifest = _read_commitment(_READ_MANIFEST_DOMAIN, (
        expected.binary_sha256, expected.image_config_sha256, expected.package, hops,
    ))
    _require_read(manifest == expected.manifest_commitment)


def _require_read_slot(mapping, scoped_id):
    _require_read(type(mapping) is dict and len(mapping) == 1)
    key = next(iter(mapping))
    _require_read(type(key) is str and key == scoped_id)
    return mapping[key]


def _validate_read_plan(projection, binding, ports, tokens):
    _require_read(type(projection) is PreparedRouteProjection and type(projection.discovery) is tuple)
    plan = projection.worker_plan
    _require_read(type(plan) is ResolvedLaunchPlan and type(plan.admitted) is tuple and len(plan.admitted) == 1)
    _require_read(type(plan.excluded) is tuple and not plan.excluded and type(plan.ui_mode) is str
                  and plan.ui_mode == "full")
    _require_read(type(plan.initial_provider_id) is str and plan.initial_provider_id == binding.scoped_id
                  and type(plan.initial_model) is str and plan.initial_model == binding.model)
    item = plan.admitted[0]
    _require_read(type(item) is InstancePreflight and type(item.spec) is ProviderInstanceSpec)
    _require_read(type(item.models) is tuple and len(item.models) == 1
                  and type(item.models[0]) is str and item.models[0] == binding.model)
    spec = item.spec
    _require_read(type(spec.kind) is str and type(spec.label) is str and type(spec.auth_mode) is str)
    _require_available_route(item, binding)
    _validate_read_exposure(plan, item)
    port = _require_read_slot(ports, binding.scoped_id)
    token = _require_read_slot(tokens, binding.scoped_id)
    _require_read(type(port) is int and RELAY_PORT_MIN <= port <= RELAY_PORT_MAX)
    _require_read(type(token) is str and bool(token))
    return plan


def _validate_read_exposure(plan: ResolvedLaunchPlan, item: InstancePreflight) -> None:
    acknowledged = plan.acknowledged_digests
    _require_read(type(acknowledged) is dict)
    hold = item.exposure_hold
    if hold is None:
        _require_read(not acknowledged)
    else:
        _require_read(_opaque_id(hold.scope_id))
        digest = _require_read_slot(acknowledged, hold.scope_id)
        _require_read(_digest(digest) and digest == hold.digest)


def _read_capabilities(payload: dict, binding: PreparedRouteBinding) -> dict:
    return payload["providers"][binding.scoped_id]["models"][binding.model][_CAPABILITIES]


def _validate_read_baseline(payload, pins, plan, ports, tokens) -> bytes:
    encoded = _checked_read_config_bytes(payload)
    _require_read(sha256(_READ_BASELINE_DOMAIN + encoded).hexdigest() == pins.baseline_commitment)
    snapshot = json.loads(encoded)
    validate_opencode_config(snapshot, plan=plan, slot_ports=ports, slot_tokens=tokens, proof_hardened=True)
    binding = pins.binding
    _require_read(snapshot["providers"][binding.scoped_id]["package"] == pins.package)
    caps = _read_capabilities(snapshot, binding)
    _require_read(caps["input"] == [_TEXT_MODALITY] and caps["output"] == [_TEXT_MODALITY])
    return encoded


def _read_allow_rule() -> dict[str, str]:
    return {"action": "read", "resource": _READ_MARKER, "effect": "allow"}


def _read_candidate_bytes(baseline: bytes, binding: PreparedRouteBinding) -> bytes:
    candidate = json.loads(baseline)
    capabilities = _read_capabilities(candidate, binding)
    permissions = candidate[_PERMISSIONS]
    original_plugins = candidate[_PLUGINS]
    capabilities["tools"] = True
    candidate[_PERMISSIONS] = [*permissions, _read_allow_rule()]
    candidate[_PLUGINS] = list(_READ_PLUGIN)
    encoded = _checked_read_config_bytes(candidate)

    # Validate the three changes before comparing all remaining bytes against the original.
    _require_read(capabilities == {"tools": True, "input": [_TEXT_MODALITY], "output": [_TEXT_MODALITY]})
    _require_read(candidate[_PERMISSIONS] == [*permissions, _read_allow_rule()]
                  and candidate[_PLUGINS] == list(_READ_PLUGIN))
    capabilities["tools"] = False
    candidate[_PERMISSIONS] = permissions
    candidate[_PLUGINS] = original_plugins
    _require_read(_checked_read_config_bytes(candidate) == baseline)
    return encoded


def _make_read_candidate(baseline: bytes, pins: _ReadPolicyPins) -> _ReadConfigCandidate:
    candidate = _read_candidate_bytes(baseline, pins.binding)
    binding_commitment = _read_binding_commitment(pins.binding)
    policy_commitment = _read_commitment(_READ_POLICY_DOMAIN, (
        binding_commitment, pins.owner, pins.ui_mode, pins.marker.path, pins.package, _read_policy_digests(pins),
    ))
    config_commitment = sha256(_READ_CONFIG_DOMAIN + candidate).hexdigest()
    distinct = (*_read_policy_digests(pins), pins.binding.config_digest, pins.binding.placement_digest,
                binding_commitment, policy_commitment, config_commitment)
    if pins.binding.exposure_digest is not None:
        distinct += (pins.binding.exposure_digest,)
    _require_read(len(set(distinct)) == len(distinct))
    return _ReadConfigCandidate(candidate, config_commitment, policy_commitment,
                                pins.manifest_commitment, binding_commitment)


def _project_prepared_worker_read_config(
    binding: PreparedRouteBinding,
    projection: PreparedRouteProjection,
    baseline: dict,
    ports: dict[str, int],
    tokens: dict[str, str],
    expected: _ReadPolicyPins,
    qualification: _ReadQualification,
) -> _ReadConfigCandidate:
    """Compare independently held fixture evidence and return private read-only config bytes."""
    try:
        _validate_read_binding(binding)
        _validate_read_qualification(binding, expected, qualification)
        plan = _validate_read_plan(projection, binding, ports, tokens)
        encoded = _validate_read_baseline(baseline, expected, plan, ports, tokens)
        return _make_read_candidate(encoded, expected)
    except Exception:
        # Leave the handler before constructing the public error to drop its private context.
        pass
    raise ProviderIntegrityError(_READ_REFUSED) from None


class PreparedRouteGrant:
    """Host-owned one-use grant. A provider receives only the opaque reference.

    The owner uses the same fence for software revocation and supplies a current
    binding check that fails if the foreground, placement, or route is unavailable.
    Callbacks run under the fence and must not acquire it again.
    """

    def __init__(
        self,
        binding: PreparedRouteBinding,
        *,
        fence: Lock,
        pending_stop: Event,
        current_binding: Callable[[], PreparedRouteBinding],
        deadline: float,
    ) -> None:
        if type(binding) is not PreparedRouteBinding or not math.isfinite(deadline) or deadline <= time.monotonic():
            raise ProviderIntegrityError("invalid_prepared_route_grant")
        self._deadline = deadline
        self._binding = binding
        self._fence = fence
        self._pending_stop = pending_stop
        self._current_binding = current_binding
        self._ref = PreparedRouteGrantRef(secrets.token_urlsafe(32))
        self._spent = False

    @property
    def reference(self) -> PreparedRouteGrantRef:
        return self._ref

    def require_config_digest(self, digest: str | None) -> None:
        """Match this grant to the config independently loaded by the admission owner."""
        with self._fence:
            if type(digest) is not str or digest != self._binding.config_digest:
                self._spent = True
                raise ProviderIntegrityError("prepared_route_config_mismatch")
            self._require_prepared_locked(self._ref, self._binding)

    def project_launch(self, plan: ResolvedLaunchPlan) -> PreparedRouteProjection:
        """Recheck the host grant and give the broker its single executable route."""
        with self._fence:
            self._require_prepared_locked(self._ref, self._binding)
            return project_prepared_route(plan, self._binding)

    def for_open_slot(self, preflight: InstancePreflight) -> PreparedRouteGrantRef:
        """Give only the exact selected route a reference at the slot boundary."""
        with self._fence:
            self._require_prepared_locked(self._ref, self._binding)
            _require_available_route(preflight, self._binding)
            if preflight.models != (self._binding.model,):
                raise ProviderIntegrityError("prepared_route_selection_mismatch")
            return self._ref

    def _require_current_locked(self) -> None:
        current = None
        if not self._pending_stop.is_set() and time.monotonic() < self._deadline:
            try:
                current = self._current_binding()
            except Exception:
                # Unavailable verification retires the grant without disclosing verifier details.
                pass
            except BaseException:
                self._spent = True
                raise
        if (type(current) is not PreparedRouteBinding or current != self._binding
                or time.monotonic() >= self._deadline or self._pending_stop.is_set()):
            self._spent = True
            raise ProviderIntegrityError("prepared_route_refused")

    def _require_prepared_locked(self, ref: PreparedRouteGrantRef, binding: PreparedRouteBinding) -> None:
        if (
            self._spent
            or type(ref) is not PreparedRouteGrantRef
            or not _opaque_id(ref.value)
            or not secrets.compare_digest(self._ref.value, ref.value)
            or type(binding) is not PreparedRouteBinding
            or binding != self._binding
        ):
            raise ProviderIntegrityError("prepared_route_refused")
        self._require_current_locked()

    def require_prepared(self, ref: PreparedRouteGrantRef, binding: PreparedRouteBinding) -> None:
        """Recheck launcher authority before a provider slot or native holder starts."""
        with self._fence:
            self._require_prepared_locked(ref, binding)

    def dispatch_once(
        self,
        ref: PreparedRouteGrantRef,
        binding: PreparedRouteBinding,
        request_digest: str,
        *,
        record_possibly_sent: Callable[[PreparedRouteBinding, str], None],
        write: Callable[[], _Result],
    ) -> _Result:
        """Persist the attempt before one nonblocking physical upstream write under the fence."""
        if not _digest(request_digest):
            raise ProviderIntegrityError("prepared_route_request_digest")
        with self._fence:
            self._require_prepared_locked(ref, binding)
            self._spent = True
            record_possibly_sent(binding, request_digest)
            self._require_current_locked()
            return write()

    def retire(self) -> None:
        """Seal the reference against future dispatch under the workstation fence."""
        with self._fence:
            self._spent = True
