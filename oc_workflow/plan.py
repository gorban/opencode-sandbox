"""Pure Wave 1 workflow plan compiler, synthetic route containment, and lock integrity verifier."""

from collections.abc import Mapping
import copy
from dataclasses import dataclass
import hashlib
import hmac
import json
import re
from typing import Any, Literal

from oc_workflow.canonical import (
    PLAN_DIGEST_DOMAIN,
    SPEC_DIGEST_DOMAIN,
    canonical_json_bytes,
    domain_sha256,
    validate_hex_sha256,
    validate_run_parameters_wave1,
)
from oc_workflow.errors import (
    ERR_PLAN_DIGEST_MISMATCH,
    ERR_SNAPSHOT_INTEGRITY_FAILED,
    ERR_WAVE1_LIVE_ROUTE_FORBIDDEN,
    ERR_WAVE1_SUPERVISION_UNSUPPORTED,
    WorkflowPolicyError,
    WorkflowSchemaError,
    WorkflowStoreError,
)
from oc_workflow.ports import (
    EffectiveTargetScope,
    LaneCaps,
    RouteKindLiteral,
    SEMANTICS_VERSION_WAVE1,
)
from oc_workflow.schema import StateSpecWave1, WorkflowSpecWave1

SYNTHETIC_ROUTE_PREFIX = "synthetic:"
ALLOWED_LANE_CAPABILITIES = frozenset({"ship_lane_implementor", "ship_lane_reviewer"})
_MODEL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")

LOCK_BODY_SHARED_KEYS: tuple[str, ...] = (
    "workflow_id",
    "spec_digest",
    "semantics_version",
    "autonomy",
    "route_kind",
    "excerpt_disclosure",
    "skill_sha256",
    "reachable_effects",
    "limits",
    "resolved_routes",
)
LOCK_TOP_LEVEL_KEYS: frozenset[str] = frozenset(LOCK_BODY_SHARED_KEYS) | frozenset(
    {"plan_body", "workflow_plan_digest", "workflow_rev", "source_provenance"}
)
_ROLE_CAPABILITIES: tuple[tuple[Literal["implementor", "reviewer"], str], ...] = (
    ("implementor", "ship_lane_implementor"),
    ("reviewer", "ship_lane_reviewer"),
)


@dataclass(frozen=True, slots=True)
class ModelCatalogEntry:
    route: str
    route_kind: RouteKindLiteral
    provider_id: str
    model_id: str
    capabilities: frozenset[str]
    requires_credentials: bool
    egress_allowed: bool
    max_call_cost_microusd: int

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "capabilities": sorted(self.capabilities),
            "egress_allowed": self.egress_allowed,
            "max_call_cost_microusd": self.max_call_cost_microusd,
            "model_id": self.model_id,
            "provider_id": self.provider_id,
            "requires_credentials": self.requires_credentials,
            "route": self.route,
            "route_kind": self.route_kind,
        }


@dataclass(frozen=True, slots=True)
class PinnedLaneRouteBinding:
    state_name: str
    role: Literal["implementor", "reviewer"]
    route: str
    route_kind: RouteKindLiteral
    provider_id: str
    model_id: str
    capabilities: tuple[str, ...]

    @property
    def route_id(self) -> str:
        return f"{self.state_name}:{self.role}"

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "capabilities": sorted(self.capabilities),
            "model_id": self.model_id,
            "provider_id": self.provider_id,
            "role": self.role,
            "route": self.route,
            "route_id": self.route_id,
            "route_kind": self.route_kind,
            "state_name": self.state_name,
        }


def _validate_catalog_entry(entry: ModelCatalogEntry) -> None:
    if type(entry.requires_credentials) is not bool or type(entry.egress_allowed) is not bool:
        raise WorkflowPolicyError(
            "SYNTHETIC_CONTAINMENT_VIOLATION", "Catalog flags must be strict bool"
        )
    if type(entry.max_call_cost_microusd) is not int:
        raise WorkflowPolicyError(
            "SYNTHETIC_CONTAINMENT_VIOLATION", "max_call_cost_microusd must be strict int"
        )
    if entry.route_kind != "synthetic":
        raise WorkflowPolicyError(
            ERR_WAVE1_LIVE_ROUTE_FORBIDDEN,
            f"Wave 1 rejects non-synthetic route_kind={entry.route_kind!r} for {entry.route!r}",
        )
    if type(entry.model_id) is not str or _MODEL_ID_RE.fullmatch(entry.model_id) is None:
        raise WorkflowSchemaError("INVALID_SYNTHETIC_MODEL_ID", f"Bad model_id {entry.model_id!r}")
    expected_route = f"{SYNTHETIC_ROUTE_PREFIX}{entry.model_id}"
    if entry.provider_id != "synthetic" or entry.route != expected_route:
        raise WorkflowSchemaError(
            "INVALID_SYNTHETIC_ROUTE_ID",
            f"Expected synthetic provider and route {expected_route!r}, got {entry.route!r}",
        )
    if not entry.capabilities or not entry.capabilities.issubset(ALLOWED_LANE_CAPABILITIES):
        raise WorkflowSchemaError(
            "INVALID_LANE_CAPABILITIES",
            f"Unsupported capabilities {sorted(entry.capabilities)!r}",
        )
    if entry.requires_credentials or entry.egress_allowed or entry.max_call_cost_microusd != 0:
        raise WorkflowPolicyError(
            "SYNTHETIC_CONTAINMENT_VIOLATION",
            f"Synthetic route {entry.route!r} must have zero credentials, egress, and cost",
        )


class SyntheticModelCatalog:
    """Host-only Wave 1 catalog admitting strictly synthetic:* routes with zero creds/egress."""

    def __init__(self, entries: tuple[ModelCatalogEntry, ...]) -> None:
        self._by_route: dict[str, ModelCatalogEntry] = {}
        for entry in entries:
            _validate_catalog_entry(entry)
            if entry.route in self._by_route:
                raise WorkflowSchemaError(
                    "DUPLICATE_CATALOG_ROUTE", f"Duplicate catalog route {entry.route!r}"
                )
            self._by_route[entry.route] = entry

    def admit_lane_route(
        self,
        *,
        declared_route_kind: str,
        route: str,
        required_capability: str | None = None,
    ) -> ModelCatalogEntry:
        if declared_route_kind != "synthetic":
            raise WorkflowPolicyError(
                ERR_WAVE1_LIVE_ROUTE_FORBIDDEN,
                f"Wave 1 rejects declared_route_kind={declared_route_kind!r}",
            )
        entry = self._by_route.get(route)
        if entry is None:
            raise WorkflowSchemaError("UNKNOWN_SYNTHETIC_ROUTE", f"Unknown route {route!r}")
        if (
            entry.route_kind != "synthetic"
            or entry.requires_credentials
            or entry.egress_allowed
            or entry.max_call_cost_microusd != 0
        ):
            raise WorkflowPolicyError(
                "SYNTHETIC_TO_LIVE_SUBSTITUTION_DENIED",
                f"Route {route!r} violates synthetic containment",
            )
        if required_capability is not None and required_capability not in entry.capabilities:
            raise WorkflowSchemaError(
                "MISSING_ROUTE_CAPABILITY",
                f"Route {route!r} lacks required capability {required_capability!r}",
            )
        return entry

    def lookup_decisions(self, route: str, model: str) -> ModelCatalogEntry:
        del route, model
        raise WorkflowPolicyError(
            ERR_WAVE1_SUPERVISION_UNSUPPORTED, "Supervision decisions routes are unsupported in Wave 1"
        )

    def lookup_blind_profile(self, model_profile: str) -> ModelCatalogEntry:
        del model_profile
        raise WorkflowPolicyError(
            ERR_WAVE1_SUPERVISION_UNSUPPORTED, "Blind check profiles are unsupported in Wave 1"
        )


@dataclass(frozen=True, slots=True)
class CompiledWorkflowPlan:
    spec: WorkflowSpecWave1
    workflow_rev: int
    source_provenance: str
    semantics_version: str
    route_kind: RouteKindLiteral
    excerpt_disclosure: Literal["none"]
    skill_id: str
    skill_bytes: bytes
    skill_sha256: str
    resolved_routes: dict[str, PinnedLaneRouteBinding]
    effective_scope: EffectiveTargetScope
    lane_caps: LaneCaps
    reachable_effects: frozenset[str]
    limits_snapshot: dict[str, Any]
    plan_body: dict[str, Any]
    workflow_plan_digest: str

    @property
    def workflow_id(self) -> str:
        return self.spec.id

    @property
    def spec_digest(self) -> str:
        return self.spec.spec_digest

    @property
    def initial_state(self) -> StateSpecWave1:
        return self.spec.initial_state

    def to_lock_dict(self) -> dict[str, Any]:
        resolved_canonical = _canonicalize_resolved_routes(self.resolved_routes)
        return {
            "autonomy": self.spec.autonomy,
            "excerpt_disclosure": self.excerpt_disclosure,
            "limits": copy.deepcopy(self.limits_snapshot),
            "plan_body": copy.deepcopy(self.plan_body),
            "reachable_effects": sorted(self.reachable_effects),
            "resolved_routes": resolved_canonical,
            "route_kind": self.route_kind,
            "semantics_version": self.semantics_version,
            "skill_sha256": self.skill_sha256,
            "source_provenance": self.source_provenance,
            "spec_digest": self.spec.spec_digest,
            "workflow_id": self.spec.id,
            "workflow_plan_digest": self.workflow_plan_digest,
            "workflow_rev": self.workflow_rev,
        }


def _canonicalize_resolved_routes(
    resolved_routes: Mapping[str, PinnedLaneRouteBinding],
) -> dict[str, dict[str, Any]]:
    return {
        route_id: resolved_routes[route_id].to_canonical_dict()
        for route_id in sorted(resolved_routes)
    }


def _validate_binding_capabilities(
    binding: PinnedLaneRouteBinding,
    *,
    required_capability: str,
) -> None:
    if not isinstance(binding.capabilities, tuple) or not binding.capabilities:
        raise WorkflowSchemaError(
            "INVALID_LANE_CAPABILITIES",
            f"Binding {binding.route_id!r} must declare non-empty capabilities",
        )
    caps_set = set(binding.capabilities)
    if any(type(c) is not str for c in binding.capabilities) or not caps_set.issubset(
        ALLOWED_LANE_CAPABILITIES
    ):
        raise WorkflowSchemaError(
            "INVALID_LANE_CAPABILITIES",
            f"Binding {binding.route_id!r} has unsupported capabilities",
        )
    if required_capability not in caps_set:
        raise WorkflowSchemaError(
            "MISSING_ROUTE_CAPABILITY",
            f"Binding {binding.route_id!r} lacks required capability {required_capability!r}",
        )


def _validate_pinned_binding(
    binding: object,
    *,
    expected_state: str,
    expected_role: Literal["implementor", "reviewer"],
    expected_route: str,
    required_capability: str,
) -> PinnedLaneRouteBinding:
    if not isinstance(binding, PinnedLaneRouteBinding):
        raise WorkflowSchemaError(
            "INVALID_PINNED_ROUTE",
            f"Expected PinnedLaneRouteBinding for {expected_state}:{expected_role}",
        )
    if binding.route_kind != "synthetic":
        raise WorkflowPolicyError(
            ERR_WAVE1_LIVE_ROUTE_FORBIDDEN,
            f"Pinned binding {binding.route_id!r} has route_kind={binding.route_kind!r}",
        )
    if binding.provider_id != "synthetic":
        raise WorkflowPolicyError(
            "SYNTHETIC_CONTAINMENT_VIOLATION",
            f"Pinned binding {binding.route_id!r} must use synthetic provider",
        )
    if type(binding.model_id) is not str or _MODEL_ID_RE.fullmatch(binding.model_id) is None:
        raise WorkflowSchemaError(
            "INVALID_SYNTHETIC_MODEL_ID", f"Bad model_id {binding.model_id!r}"
        )
    if binding.route != f"{SYNTHETIC_ROUTE_PREFIX}{binding.model_id}":
        raise WorkflowSchemaError(
            "INVALID_SYNTHETIC_ROUTE_ID",
            f"Binding route {binding.route!r} does not match model_id {binding.model_id!r}",
        )
    if (
        binding.state_name != expected_state
        or binding.role != expected_role
        or binding.route != expected_route
    ):
        raise WorkflowSchemaError(
            "PINNED_ROUTE_MISMATCH",
            f"Binding {binding.route_id!r} does not match state/role/route",
        )
    _validate_binding_capabilities(binding, required_capability=required_capability)
    return binding


def _resolve_routes_from_catalog(
    spec: WorkflowSpecWave1,
    catalog: SyntheticModelCatalog,
) -> dict[str, PinnedLaneRouteBinding]:
    resolved: dict[str, PinnedLaneRouteBinding] = {}
    for state in spec.states:
        if state.shape != "ship_lane":
            continue
        declared_kind = state.route_kind or ""
        for role, capability in _ROLE_CAPABILITIES:
            route = state.implementor_route if role == "implementor" else state.reviewer_route
            if route is None:
                raise WorkflowSchemaError("MISSING_LANE_ROUTE", f"Missing {role} route on {state.name}")
            entry = catalog.admit_lane_route(
                declared_route_kind=declared_kind,
                route=route,
                required_capability=capability,
            )
            binding = PinnedLaneRouteBinding(
                state_name=state.name,
                role=role,
                route=entry.route,
                route_kind="synthetic",
                provider_id=entry.provider_id,
                model_id=entry.model_id,
                capabilities=tuple(sorted(entry.capabilities)),
            )
            resolved[binding.route_id] = binding
    return resolved


def _resolve_state_routes_from_mapping(
    state: StateSpecWave1,
    bindings: Mapping[str, PinnedLaneRouteBinding],
) -> dict[str, PinnedLaneRouteBinding]:
    if state.route_kind != "synthetic":
        raise WorkflowPolicyError(
            ERR_WAVE1_LIVE_ROUTE_FORBIDDEN,
            f"State {state.name!r} has non-synthetic route_kind={state.route_kind!r}",
        )
    resolved: dict[str, PinnedLaneRouteBinding] = {}
    for role, capability in _ROLE_CAPABILITIES:
        route_id = f"{state.name}:{role}"
        if route_id not in bindings:
            raise WorkflowSchemaError("MISSING_PINNED_ROUTE", f"Missing binding for {route_id!r}")
        expected_route = state.implementor_route if role == "implementor" else state.reviewer_route
        if expected_route is None:
            raise WorkflowSchemaError("MISSING_LANE_ROUTE", f"Missing {role} route on {state.name}")
        resolved[route_id] = _validate_pinned_binding(
            bindings[route_id],
            expected_state=state.name,
            expected_role=role,
            expected_route=expected_route,
            required_capability=capability,
        )
    return resolved


def _resolve_routes_from_mapping(
    spec: WorkflowSpecWave1,
    bindings: Mapping[str, PinnedLaneRouteBinding],
) -> dict[str, PinnedLaneRouteBinding]:
    resolved: dict[str, PinnedLaneRouteBinding] = {}
    for state in spec.states:
        if state.shape != "ship_lane":
            continue
        resolved.update(_resolve_state_routes_from_mapping(state, bindings))
    return resolved


def _compute_lane_caps(spec: WorkflowSpecWave1) -> LaneCaps:
    ship_states = [s for s in spec.states if s.shape == "ship_lane"]
    if not ship_states:
        return LaneCaps(max_turns=0, max_review_rounds=0, max_spawns=0)
    return LaneCaps(
        max_turns=max(s.max_turns or 0 for s in ship_states),
        max_review_rounds=max(s.max_review_rounds or 0 for s in ship_states),
        max_spawns=max(s.max_spawns or 0 for s in ship_states),
    )


def _build_plan_body(
    *,
    spec: WorkflowSpecWave1,
    skill_sha256: str,
    resolved_routes: Mapping[str, PinnedLaneRouteBinding],
    lane_caps: LaneCaps,
    limits_snapshot: Mapping[str, Any],
) -> dict[str, Any]:
    surface = (
        spec.dashboard_default_surface.to_canonical_dict()
        if spec.dashboard_default_surface is not None
        else None
    )
    return {
        "autonomy": spec.autonomy,
        "dashboard_default_surface": surface,
        "excerpt_disclosure": "none",
        "lane_caps": lane_caps.to_canonical_dict(),
        "limits": dict(limits_snapshot),
        "reachable_effects": sorted(spec.reachable_effects),
        "resolved_routes": _canonicalize_resolved_routes(resolved_routes),
        "route_kind": "synthetic",
        "scope": spec.scope.to_canonical_dict(),
        "semantics_version": SEMANTICS_VERSION_WAVE1,
        "skill_id": spec.orchestrator_skill,
        "skill_namespace": spec.skill_namespace,
        "skill_sha256": skill_sha256,
        "skill_slug": spec.skill_slug,
        "spec_digest": spec.spec_digest,
        "states": [s.to_canonical_dict() for s in spec.states],
        "transitions": [t.to_canonical_dict() for t in spec.transitions],
        "workflow_id": spec.id,
    }


def compile_workflow_plan_wave1(
    spec: WorkflowSpecWave1,
    *,
    skill_bytes: bytes,
    model_catalog: SyntheticModelCatalog | Mapping[str, PinnedLaneRouteBinding],
    run_parameters: Mapping[str, Any] | None = None,
    route_kind: RouteKindLiteral = "synthetic",
) -> CompiledWorkflowPlan:
    """Purely compile a validated Wave 1 WorkflowSpecWave1 into an immutable lock plan."""
    if route_kind != "synthetic":
        raise WorkflowPolicyError(
            ERR_WAVE1_LIVE_ROUTE_FORBIDDEN,
            f"Wave 1 compiler rejects route_kind={route_kind!r}",
        )
    if type(skill_bytes) is not bytes or not skill_bytes:
        raise WorkflowSchemaError("INVALID_SKILL_BYTES", "skill_bytes must be non-empty bytes")
    if run_parameters is not None:
        validate_run_parameters_wave1(run_parameters)

    if isinstance(model_catalog, SyntheticModelCatalog):
        resolved_routes = _resolve_routes_from_catalog(spec, model_catalog)
    elif isinstance(model_catalog, Mapping):
        resolved_routes = _resolve_routes_from_mapping(spec, model_catalog)
    else:
        raise WorkflowSchemaError(
            "INVALID_MODEL_CATALOG", "model_catalog must be SyntheticModelCatalog or mapping"
        )

    skill_sha256 = hashlib.sha256(skill_bytes).hexdigest()
    lane_caps = _compute_lane_caps(spec)
    limits_snapshot = spec.limits.to_canonical_dict()
    plan_body = _build_plan_body(
        spec=spec,
        skill_sha256=skill_sha256,
        resolved_routes=resolved_routes,
        lane_caps=lane_caps,
        limits_snapshot=limits_snapshot,
    )
    workflow_plan_digest = domain_sha256(PLAN_DIGEST_DOMAIN, plan_body)
    plan = CompiledWorkflowPlan(
        spec=spec,
        workflow_rev=1,
        source_provenance="built-in",
        semantics_version=SEMANTICS_VERSION_WAVE1,
        route_kind="synthetic",
        excerpt_disclosure="none",
        skill_id=spec.orchestrator_skill,
        skill_bytes=skill_bytes,
        skill_sha256=skill_sha256,
        resolved_routes=resolved_routes,
        effective_scope=spec.scope,
        lane_caps=lane_caps,
        reachable_effects=spec.reachable_effects,
        limits_snapshot=limits_snapshot,
        plan_body=plan_body,
        workflow_plan_digest=workflow_plan_digest,
    )
    assert_plan_integrity(plan)
    return plan


def _assert_plan_routes_synthetic(plan: CompiledWorkflowPlan) -> None:
    for state in plan.spec.states:
        if state.shape == "ship_lane" and state.route_kind != "synthetic":
            raise WorkflowStoreError(ERR_SNAPSHOT_INTEGRITY_FAILED, "Spec ship_lane route_kind mismatch")
    for route_id, binding in plan.resolved_routes.items():
        if (
            binding.route_kind != "synthetic"
            or binding.provider_id != "synthetic"
            or binding.route_id != route_id
        ):
            raise WorkflowStoreError(ERR_SNAPSHOT_INTEGRITY_FAILED, "Plan route containment mismatch")


def assert_plan_integrity(plan: CompiledWorkflowPlan) -> None:
    """Recompute spec, skill, and plan digests from live plan fields before persistence."""
    if (
        plan.route_kind != "synthetic"
        or plan.semantics_version != SEMANTICS_VERSION_WAVE1
        or plan.excerpt_disclosure != "none"
    ):
        raise WorkflowStoreError(ERR_SNAPSHOT_INTEGRITY_FAILED, "Plan containment mismatch")
    _assert_plan_routes_synthetic(plan)

    expected_lane_caps = _compute_lane_caps(plan.spec)
    if (
        plan.lane_caps != expected_lane_caps
        or plan.reachable_effects != plan.spec.reachable_effects
        or plan.effective_scope != plan.spec.scope
    ):
        raise WorkflowStoreError(ERR_SNAPSHOT_INTEGRITY_FAILED, "Plan derived fields mismatch")

    recomputed_spec = domain_sha256(SPEC_DIGEST_DOMAIN, plan.spec.to_canonical_dict())
    recomputed_skill = hashlib.sha256(plan.skill_bytes).hexdigest()
    expected_body = _build_plan_body(
        spec=plan.spec,
        skill_sha256=recomputed_skill,
        resolved_routes=plan.resolved_routes,
        lane_caps=expected_lane_caps,
        limits_snapshot=plan.spec.limits.to_canonical_dict(),
    )
    recomputed_plan = domain_sha256(PLAN_DIGEST_DOMAIN, expected_body)
    if (recomputed_spec, recomputed_skill, recomputed_plan) != (
        plan.spec_digest,
        plan.skill_sha256,
        plan.workflow_plan_digest,
    ):
        raise WorkflowStoreError(ERR_PLAN_DIGEST_MISMATCH, "Recomputed plan digests do not match")
    lock_dict = plan.to_lock_dict()
    if canonical_json_bytes(lock_dict["plan_body"]) != canonical_json_bytes(expected_body):
        raise WorkflowStoreError(ERR_SNAPSHOT_INTEGRITY_FAILED, "plan_body parity mismatch")
    if not _check_shared_key_parity(lock_dict, expected_body):
        raise WorkflowStoreError(ERR_SNAPSHOT_INTEGRITY_FAILED, "Lock top-level parity mismatch")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key: {key}")
        obj[key] = value
    return obj


def _parse_lock_dict(plan_json_or_dict: str | bytes | Mapping[str, Any]) -> dict[str, Any] | None:
    if isinstance(plan_json_or_dict, Mapping):
        return dict(plan_json_or_dict)
    if isinstance(plan_json_or_dict, (str, bytes)):
        try:
            text = (
                plan_json_or_dict.decode("utf-8")
                if isinstance(plan_json_or_dict, bytes)
                else plan_json_or_dict
            )
            parsed = json.loads(
                text,
                parse_constant=_reject_json_constant,
                object_pairs_hook=_reject_duplicate_json_keys,
            )
        except ValueError:
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Disallowed JSON constant: {token}")


def _check_shared_key_parity(lock: Mapping[str, Any], body: Mapping[str, Any]) -> bool:
    for key in LOCK_BODY_SHARED_KEYS:
        if key not in lock or key not in body:
            return False
        try:
            if canonical_json_bytes(lock[key]) != canonical_json_bytes(body[key]):
                return False
        except (TypeError, ValueError):
            return False
    return True


def _check_resolved_routes_shape(routes: object, expected_route_kind: str) -> bool:
    if not isinstance(routes, dict):
        return False
    for route_id, entry in routes.items():
        if type(route_id) is not str or not isinstance(entry, dict):
            return False
        if entry.get("route_id") != route_id or entry.get("route_kind") != expected_route_kind:
            return False
        if expected_route_kind == "synthetic" and entry.get("provider_id") != "synthetic":
            return False
    return True


def _check_top_level_envelope(lock: Mapping[str, Any]) -> bool:
    if set(lock.keys()) != LOCK_TOP_LEVEL_KEYS:
        return False
    workflow_rev = lock.get("workflow_rev")
    if type(workflow_rev) is not int or workflow_rev != 1:
        return False
    if lock.get("source_provenance") != "built-in":
        return False
    try:
        validate_hex_sha256(lock.get("skill_sha256"), label="skill_sha256")
    except WorkflowSchemaError:
        return False
    return True


def _ascii_digest_matches(actual: object, expected: object) -> bool:
    return (
        isinstance(actual, str)
        and type(actual) is str
        and isinstance(expected, str)
        and type(expected) is str
        and actual.isascii()
        and expected.isascii()
        and hmac.compare_digest(actual, expected)
    )


def _check_expected_pins(
    lock: Mapping[str, Any],
    *,
    expected_plan_digest: str,
    expected_spec_digest: str,
    expected_workflow_id: str,
    expected_route_kind: str,
    expected_semantics_version: str,
    expected_skill_sha256: str | None,
    expected_autonomy: str | None,
) -> bool:
    if not _ascii_digest_matches(lock.get("workflow_plan_digest"), expected_plan_digest):
        return False
    if not _ascii_digest_matches(lock.get("spec_digest"), expected_spec_digest):
        return False
    if (
        lock.get("workflow_id") != expected_workflow_id
        or lock.get("route_kind") != expected_route_kind
        or lock.get("semantics_version") != expected_semantics_version
        or lock.get("excerpt_disclosure") != "none"
    ):
        return False
    if expected_skill_sha256 is not None and not _ascii_digest_matches(
        lock.get("skill_sha256"), expected_skill_sha256
    ):
        return False
    if expected_autonomy is not None and lock.get("autonomy") != expected_autonomy:
        return False
    return True


def _verified_lock(
    plan_json_or_dict: str | bytes | Mapping[str, Any],
    *,
    expected_plan_digest: str,
    expected_spec_digest: str,
    expected_workflow_id: str,
    expected_route_kind: str,
    expected_semantics_version: str,
    expected_skill_sha256: str | None,
    expected_autonomy: str | None,
) -> dict[str, Any] | None:
    """Return the parsed lock only if every integrity check passes."""
    try:
        validate_hex_sha256(expected_plan_digest, label="expected_plan_digest")
        validate_hex_sha256(expected_spec_digest, label="expected_spec_digest")
        if expected_skill_sha256 is not None:
            validate_hex_sha256(expected_skill_sha256, label="expected_skill_sha256")
    except WorkflowSchemaError:
        return None

    lock = _parse_lock_dict(plan_json_or_dict)
    if lock is None or not _check_top_level_envelope(lock):
        return None
    plan_body = lock.get("plan_body")
    if not isinstance(plan_body, dict):
        return None
    try:
        recomputed = domain_sha256(PLAN_DIGEST_DOMAIN, plan_body)
    except (TypeError, ValueError):
        return None
    if not hmac.compare_digest(recomputed, expected_plan_digest):
        return None
    if not _check_shared_key_parity(lock, plan_body):
        return None
    if not _check_expected_pins(
        lock,
        expected_plan_digest=expected_plan_digest,
        expected_spec_digest=expected_spec_digest,
        expected_workflow_id=expected_workflow_id,
        expected_route_kind=expected_route_kind,
        expected_semantics_version=expected_semantics_version,
        expected_skill_sha256=expected_skill_sha256,
        expected_autonomy=expected_autonomy,
    ):
        return None
    if not _check_resolved_routes_shape(lock["resolved_routes"], expected_route_kind):
        return None
    return lock


def verify_snapshot_integrity(
    plan_json_or_dict: str | bytes | Mapping[str, Any],
    *,
    expected_plan_digest: str,
    expected_spec_digest: str,
    expected_workflow_id: str,
    expected_route_kind: str,
    expected_semantics_version: str,
    expected_skill_sha256: str | None = None,
    expected_autonomy: str | None = None,
) -> bool:
    """Verify workflow_plan_digest recomputation and full top-level/plan_body/run parity."""
    return _verified_lock(
        plan_json_or_dict,
        expected_plan_digest=expected_plan_digest,
        expected_spec_digest=expected_spec_digest,
        expected_workflow_id=expected_workflow_id,
        expected_route_kind=expected_route_kind,
        expected_semantics_version=expected_semantics_version,
        expected_skill_sha256=expected_skill_sha256,
        expected_autonomy=expected_autonomy,
    ) is not None


def require_snapshot_integrity(
    plan_json_or_dict: str | bytes | Mapping[str, Any],
    *,
    expected_plan_digest: str,
    expected_spec_digest: str,
    expected_workflow_id: str,
    expected_route_kind: str,
    expected_semantics_version: str,
    expected_skill_sha256: str | None = None,
    expected_autonomy: str | None = None,
) -> dict[str, Any]:
    """Verify snapshot integrity and return parsed lock dict or raise WorkflowStoreError."""
    lock = _verified_lock(
        plan_json_or_dict,
        expected_plan_digest=expected_plan_digest,
        expected_spec_digest=expected_spec_digest,
        expected_workflow_id=expected_workflow_id,
        expected_route_kind=expected_route_kind,
        expected_semantics_version=expected_semantics_version,
        expected_skill_sha256=expected_skill_sha256,
        expected_autonomy=expected_autonomy,
    )
    if lock is None:
        raise WorkflowStoreError(
            ERR_SNAPSHOT_INTEGRITY_FAILED,
            f"Snapshot integrity check failed for {expected_workflow_id!r}",
        )
    return lock
