"""Wave 2A supervision workflow@1 TOML parser, coupled route-pool validator, and pure compiler."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import re
import tomllib
from typing import Any, Literal, Protocol

from oc_workflow.canonical import (
    BUILTIN_ID_RE,
    PLAN_DIGEST_DOMAIN,
    SAFE_IDENT_RE,
    SPEC_DIGEST_DOMAIN,
    USER_ID_RE,
    canonical_json_bytes,
    canonical_json_str,
    check_no_control_or_bidi,
    domain_sha256,
    require_strict_bool,
    require_strict_int,
    validate_hex_sha256,
    validate_opaque_id,
)
from oc_workflow.errors import (
    ERR_CANARY_POLICY_MISMATCH,
    ERR_CHOICE_CLASS_INVALID,
    ERR_EXCERPT_DISCLOSURE_FORBIDDEN,
    ERR_ROUTE_POOL_INVALID,
    ERR_SCHEMA_DEPRECATED_KEY,
    WorkflowPolicyError,
    WorkflowSchemaError,
)
from oc_workflow.ports import (
    EffectiveTargetScope,
    LaneCaps,
    OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS,
    OBSERVE_ONLY_ALLOWED_EFFECTS,
    OwnerRoleLiteral,
    SEMANTICS_VERSION_WAVE2_SUPERVISION,
    WorkflowRunLeaseRequest,
)

ROUTE_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{1,31}:[a-z0-9][a-z0-9._-]{0,63}$")
CHOICE_LABEL_RE = re.compile(r"^[a-z][a-z0-9_]{1,47}$")
REASONING_EFFORT_ORDER: tuple[str, ...] = ("none", "low", "medium", "high", "max")
_REASONING_INDEX: Mapping[str, int] = {name: i for i, name in enumerate(REASONING_EFFORT_ORDER)}

ActionClass = Literal["none", "check", "escalate"]
CatalogCapability = Literal["decisions", "tool_calling"]
EgressKind = Literal["local_offline", "live_upstream"]
ExcerptMode = Literal["none", "error_excerpt"]
ExcerptSource = Literal["broker_error_body", "safe_run_stderr"]
ExcerptUse = Literal["live", "replay"]
RoutePoolRole = Literal[
    "health_watch_system1",
    "health_verifier",
    "orchestrator",
    "stage",
    "subagent",
]
RouteSelectionPolicy = Literal["host_auto_fallback", "orchestrator_pick_from_pool"]

VALID_ACTION_CLASSES = frozenset({"none", "check", "escalate"})
VALID_EXCERPT_MODES = frozenset({"none", "error_excerpt"})
VALID_EXCERPT_SOURCES = frozenset({"broker_error_body", "safe_run_stderr"})
VALID_EXCERPT_USES = frozenset({"live", "replay"})
VALID_DECISION_TYPES = frozenset({"choice", "noul", "score"})
VALID_FRAMING_TEMPLATES = frozenset(
    {
        "system1_lane_health_v1",
        "blind_lane_health_v1",
    }
)
BLIND_TOOL_TO_ACTION_CLASS: Mapping[str, ActionClass] = {
    "health_record_ok": "none",
    "health_nudge_lane": "check",
    "health_escalate_human": "escalate",
    "health_wake_orchestrator": "escalate",
}

SUPERVISION_RUN_PARAMS_SCHEMA = "supervision_run_parameters@1"
RUBRIC_DIGEST_DOMAIN = "oc-workflow:supervision-rubric:v1:"
ROUTE_POOLS_DIGEST_DOMAIN = "oc-workflow:supervision-route-pools:v1:"
SUPERVISION_POLICY_DIGEST_DOMAIN = "oc-workflow:supervision-policy:v1:"
SUPERVISION_PARAMS_DIGEST_DOMAIN = "oc-workflow:supervision-run-params:v1:"

METERED_AUTO_RESUME_WARNING = (
    "WARNING: Auto-resume on same-boot daemon restart is enabled for this metered "
    "observe_only supervisor and may resume paid LLM calls up to remaining spend caps "
    "and lease TTL."
)

_TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "kind",
        "id",
        "mode",
        "description",
        "autonomy",
        "orchestrator_skill",
        "scope",
        "limits",
        "restart",
        "supervision",
    }
)
_DEPRECATED_TOP_LEVEL_KEYS = frozenset({"survives_restart"})
_SCOPE_KEYS = frozenset({"target_selector", "bound_targets", "allow_remote_workers"})
_RESTART_KEYS = frozenset({"auto_resume_metered_observe_only"})
_LIMITS_KEYS = frozenset(
    {
        "tick_interval_s",
        "throttle_period_s",
        "wake_grace_after_host_sleep_s",
        "max_open_inbox_items",
        "max_decisions_calls_per_hour",
        "max_decisions_spend_microusd",
        "fleet_max_concurrent_checks",
        "fleet_max_checks_per_hour",
        "fleet_audit_checks_per_hour",
        "max_blind_check_spend_microusd",
    }
)
_SUPERVISION_KEYS = frozenset({"excerpt_disclosure", "tier0", "system1", "blind_check"})
_DISCLOSURE_KEYS = frozenset({"mode", "sources", "allowed_routes", "permitted_uses", "max_bytes"})
_TIER0_KEYS = frozenset(
    {
        "ambiguous_stall_s",
        "hard_stall_s",
        "max_busy_stall_s",
        "max_stage_wall_s",
        "consecutive_errors_k",
        "repeated_tool_call_k",
        "ambiguous_ping_pong_k",
        "max_workspace_deferrals_per_incident",
        "max_class_a_resets_without_stage_advance",
        "cgroup_cpu_idle_threshold_ms_per_s",
        "workspace_probe_min_interval_s",
    }
)
_SYSTEM1_KEYS = frozenset(
    {
        "decision_type",
        "rubric",
        "choices",
        "healthy_choice",
        "choice_class",
        "framing_template_id",
        "max_output_tokens",
        "canary_enabled",
        "route_pool",
    }
)
_DEPRECATED_SYSTEM1_KEYS = frozenset({"abstain_default", "excerpt_disclosure"})
_BLIND_CHECK_KEYS = frozenset(
    {
        "framing_template_id",
        "max_output_tokens",
        "allowed_categories",
        "allowed_reason_codes",
        "allowed_template_ids",
        "scheduled_audit_interval_s",
        "near_threshold_enabled",
        "near_threshold_max_share",
        "near_threshold_score_min",
        "near_threshold_lane_cooldown_s",
        "route_pool",
    }
)
_ROUTE_POOL_KEYS = frozenset({"selection_policy", "entries"})
_ROUTE_ENTRY_KEYS = frozenset({"route_id", "reasoning_effort", "max_reasoning_effort"})
_RUN_PARAM_KEYS = frozenset(
    {
        "schema",
        "target_selector",
        "bound_targets",
        "allow_remote_workers",
        "auto_resume_metered_observe_only",
    }
)
_SKILL_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


@dataclass(frozen=True, slots=True)
class ModelCatalogEntry:
    route_id: str
    capability: CatalogCapability
    egress_kind: EgressKind
    provider_egress_tier: str
    supported_reasoning_efforts: frozenset[str]
    input_token_microusd_per_1k: int = 0
    output_token_microusd_per_1k: int = 0
    estimated_unit_cost_microusd: int = 0


class SupervisionModelCatalogPort(Protocol):
    def get_route(self, route_id: str) -> ModelCatalogEntry | None: ...


class InMemorySupervisionModelCatalog:
    """Host-owned immutable ModelCatalog adapter validating mutually exclusive capabilities."""

    def __init__(self, entries: Sequence[ModelCatalogEntry]) -> None:
        by_id: dict[str, ModelCatalogEntry] = {}
        for entry in entries:
            validate_route_id(entry.route_id)
            if entry.capability not in ("decisions", "tool_calling"):
                raise WorkflowSchemaError(
                    ERR_ROUTE_POOL_INVALID, f"Invalid catalog capability: {entry.capability!r}"
                )
            if entry.egress_kind not in ("local_offline", "live_upstream"):
                raise WorkflowSchemaError(
                    ERR_ROUTE_POOL_INVALID, f"Invalid egress_kind: {entry.egress_kind!r}"
                )
            if not entry.supported_reasoning_efforts or not entry.supported_reasoning_efforts.issubset(
                _REASONING_INDEX
            ):
                raise WorkflowSchemaError(
                    ERR_ROUTE_POOL_INVALID,
                    f"Invalid supported_reasoning_efforts for {entry.route_id!r}",
                )
            require_strict_int(
                entry.estimated_unit_cost_microusd, label="estimated_unit_cost_microusd", min_value=0
            )
            if entry.egress_kind == "local_offline" and entry.estimated_unit_cost_microusd != 0:
                raise WorkflowSchemaError(
                    ERR_ROUTE_POOL_INVALID,
                    f"local_offline route {entry.route_id!r} must have 0 unit cost",
                )
            if entry.route_id in by_id:
                raise WorkflowSchemaError(
                    ERR_ROUTE_POOL_INVALID, f"Duplicate catalog route_id {entry.route_id!r}"
                )
            by_id[entry.route_id] = entry
        self._entries = by_id

    def get_route(self, route_id: str) -> ModelCatalogEntry | None:
        return self._entries.get(route_id)


def build_wave2a_offline_catalog() -> InMemorySupervisionModelCatalog:
    """Default $0 offline catalog for CI, air-gapped hosts, and builtin/firstmate-supervisor."""
    return InMemorySupervisionModelCatalog(
        (
            ModelCatalogEntry(
                route_id="decisions:local-rules-v1",
                capability="decisions",
                egress_kind="local_offline",
                provider_egress_tier="local_offline",
                supported_reasoning_efforts=frozenset({"none"}),
                estimated_unit_cost_microusd=0,
            ),
            ModelCatalogEntry(
                route_id="synthetic:blind-verifier-v1",
                capability="tool_calling",
                egress_kind="local_offline",
                provider_egress_tier="local_offline",
                supported_reasoning_efforts=frozenset({"none", "low"}),
                estimated_unit_cost_microusd=0,
            ),
        )
    )


@dataclass(frozen=True, slots=True)
class RoutePoolEntry:
    route_id: str
    reasoning_effort: str
    max_reasoning_effort: str
    priority: int

    def to_canonical_dict(self, catalog_entry: ModelCatalogEntry | None = None) -> dict[str, Any]:
        out: dict[str, Any] = {
            "max_reasoning_effort": self.max_reasoning_effort,
            "priority": self.priority,
            "reasoning_effort": self.reasoning_effort,
            "route_id": self.route_id,
        }
        if catalog_entry is not None:
            out["egress_kind"] = catalog_entry.egress_kind
            out["estimated_unit_cost_microusd"] = catalog_entry.estimated_unit_cost_microusd
            out["provider_egress_tier"] = catalog_entry.provider_egress_tier
        return out


@dataclass(frozen=True, slots=True)
class RoleRoutePool:
    role: RoutePoolRole
    selection_policy: RouteSelectionPolicy
    entries: tuple[RoutePoolEntry, ...]

    def to_canonical_dict(
        self, catalog: SupervisionModelCatalogPort | None = None
    ) -> dict[str, Any]:
        return {
            "entries": [
                entry.to_canonical_dict(
                    catalog.get_route(entry.route_id) if catalog is not None else None
                )
                for entry in self.entries
            ],
            "role": self.role,
            "selection_policy": self.selection_policy,
        }


@dataclass(frozen=True, slots=True)
class ExcerptDisclosurePolicy:
    mode: ExcerptMode
    sources: tuple[ExcerptSource, ...]
    allowed_routes: tuple[str, ...]
    permitted_uses: tuple[ExcerptUse, ...]
    max_bytes: int

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "allowed_routes": list(self.allowed_routes),
            "max_bytes": self.max_bytes,
            "mode": self.mode,
            "permitted_uses": list(self.permitted_uses),
            "sources": list(self.sources),
        }


@dataclass(frozen=True, slots=True)
class Tier0Thresholds:
    ambiguous_stall_s: int = 300
    hard_stall_s: int = 1800
    max_busy_stall_s: int = 3600
    max_stage_wall_s: int = 14400
    consecutive_errors_k: int = 5
    repeated_tool_call_k: int = 5
    ambiguous_ping_pong_k: int = 4
    max_workspace_deferrals_per_incident: int = 2
    max_class_a_resets_without_stage_advance: int = 3
    cgroup_cpu_idle_threshold_ms_per_s: float = 50.0
    workspace_probe_min_interval_s: int = 300

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "ambiguous_ping_pong_k": self.ambiguous_ping_pong_k,
            "ambiguous_stall_s": self.ambiguous_stall_s,
            "cgroup_cpu_idle_threshold_ms_per_s": self.cgroup_cpu_idle_threshold_ms_per_s,
            "consecutive_errors_k": self.consecutive_errors_k,
            "hard_stall_s": self.hard_stall_s,
            "max_busy_stall_s": self.max_busy_stall_s,
            "max_class_a_resets_without_stage_advance": self.max_class_a_resets_without_stage_advance,
            "max_stage_wall_s": self.max_stage_wall_s,
            "max_workspace_deferrals_per_incident": self.max_workspace_deferrals_per_incident,
            "repeated_tool_call_k": self.repeated_tool_call_k,
            "workspace_probe_min_interval_s": self.workspace_probe_min_interval_s,
        }


@dataclass(frozen=True, slots=True)
class System1Spec:
    decision_type: str
    rubric: str
    choices: tuple[str, ...]
    healthy_choice: str
    choice_class: Mapping[str, ActionClass]
    framing_template_id: str
    max_output_tokens: int
    canary_enabled: bool
    route_pool: RoleRoutePool

    def to_rubric_dict(self) -> dict[str, Any]:
        return {
            "canary_enabled": self.canary_enabled,
            "choice_class": {k: self.choice_class[k] for k in sorted(self.choice_class)},
            "choices": list(self.choices),
            "decision_type": self.decision_type,
            "framing_template_id": self.framing_template_id,
            "healthy_choice": self.healthy_choice,
            "max_output_tokens": self.max_output_tokens,
            "rubric": self.rubric,
        }


@dataclass(frozen=True, slots=True)
class BlindCheckSpec:
    framing_template_id: str
    max_output_tokens: int
    allowed_categories: tuple[str, ...]
    allowed_reason_codes: tuple[str, ...]
    allowed_template_ids: tuple[str, ...]
    scheduled_audit_interval_s: int
    near_threshold_enabled: bool
    near_threshold_max_share: float
    near_threshold_score_min: float
    near_threshold_lane_cooldown_s: int
    route_pool: RoleRoutePool

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "allowed_categories": list(self.allowed_categories),
            "allowed_reason_codes": list(self.allowed_reason_codes),
            "allowed_template_ids": list(self.allowed_template_ids),
            "framing_template_id": self.framing_template_id,
            "max_output_tokens": self.max_output_tokens,
            "near_threshold_enabled": self.near_threshold_enabled,
            "near_threshold_lane_cooldown_s": self.near_threshold_lane_cooldown_s,
            "near_threshold_max_share": self.near_threshold_max_share,
            "near_threshold_score_min": self.near_threshold_score_min,
            "scheduled_audit_interval_s": self.scheduled_audit_interval_s,
        }


@dataclass(frozen=True, slots=True)
class SupervisionLimits:
    tick_interval_s: int = 30
    throttle_period_s: int = 300
    wake_grace_after_host_sleep_s: int = 120
    max_open_inbox_items: int = 16
    max_decisions_calls_per_hour: int = 120
    max_decisions_spend_microusd: int = 0
    fleet_max_concurrent_checks: int = 4
    fleet_max_checks_per_hour: int = 24
    fleet_audit_checks_per_hour: int = 8
    max_blind_check_spend_microusd: int = 0

    def to_canonical_dict(self) -> dict[str, int]:
        return {
            "fleet_audit_checks_per_hour": self.fleet_audit_checks_per_hour,
            "fleet_max_checks_per_hour": self.fleet_max_checks_per_hour,
            "fleet_max_concurrent_checks": self.fleet_max_concurrent_checks,
            "max_blind_check_spend_microusd": self.max_blind_check_spend_microusd,
            "max_decisions_calls_per_hour": self.max_decisions_calls_per_hour,
            "max_decisions_spend_microusd": self.max_decisions_spend_microusd,
            "max_open_inbox_items": self.max_open_inbox_items,
            "throttle_period_s": self.throttle_period_s,
            "tick_interval_s": self.tick_interval_s,
            "wake_grace_after_host_sleep_s": self.wake_grace_after_host_sleep_s,
        }


@dataclass(frozen=True, slots=True)
class SupervisionRestartPolicy:
    auto_resume_metered_observe_only: bool = False

    def to_canonical_dict(self) -> dict[str, bool]:
        return {"auto_resume_metered_observe_only": self.auto_resume_metered_observe_only}


@dataclass(frozen=True, slots=True)
class ParsedSupervisionSpec:
    workflow_id: str
    description: str
    autonomy: Literal["observe_only"]
    orchestrator_skill: str
    scope: EffectiveTargetScope
    limits: SupervisionLimits
    restart_policy: SupervisionRestartPolicy
    excerpt_disclosure: ExcerptDisclosurePolicy
    tier0: Tier0Thresholds
    system1: System1Spec
    blind_check: BlindCheckSpec
    spec_digest: str


@dataclass(frozen=True, slots=True)
class CompiledSupervisionPlan:
    spec: ParsedSupervisionSpec
    workflow_id: str
    semantics_version: str
    spec_digest: str
    candidate_rubric_digest: str
    route_pools_digest: str
    supervision_policy_digest: str
    workflow_plan_digest: str
    limits_digest: str
    skill_sha256: str
    is_metered: bool
    route_kind: Literal["synthetic", "live"]
    reachable_effects: frozenset[str]
    display_summary: str
    min_decisions_unit_cost_microusd: int = 0
    min_blind_check_unit_cost_microusd: int = 0

    @property
    def display_summary_sha256(self) -> str:
        return hashlib.sha256(self.display_summary.encode("utf-8")).hexdigest()

    def to_plan_body(self) -> dict[str, Any]:
        return {
            "autonomy": self.spec.autonomy,
            "auto_resume_metered_observe_only": (
                self.spec.restart_policy.auto_resume_metered_observe_only
            ),
            "excerpt_disclosure": self.spec.excerpt_disclosure.mode,
            "is_metered": self.is_metered,
            "limits": self.spec.limits.to_canonical_dict(),
            "limits_digest": self.limits_digest,
            "min_blind_check_unit_cost_microusd": self.min_blind_check_unit_cost_microusd,
            "min_decisions_unit_cost_microusd": self.min_decisions_unit_cost_microusd,
            "reachable_effects": sorted(self.reachable_effects),
            "route_kind": self.route_kind,
            "scope": self.spec.scope.to_canonical_dict(),
            "semantics_version": self.semantics_version,
            "skill_sha256": self.skill_sha256,
            "spec_digest": self.spec_digest,
            "supervision_policy_digest": self.supervision_policy_digest,
            "workflow_id": self.workflow_id,
        }

    def to_lock_dict(self) -> dict[str, Any]:
        return {
            "autonomy": self.spec.autonomy,
            "candidate_rubric_digest": self.candidate_rubric_digest,
            "excerpt_disclosure": self.spec.excerpt_disclosure.mode,
            "is_metered": self.is_metered,
            "limits_digest": self.limits_digest,
            "plan_body": self.to_plan_body(),
            "route_kind": self.route_kind,
            "route_pools_digest": self.route_pools_digest,
            "semantics_version": self.semantics_version,
            "skill_sha256": self.skill_sha256,
            "spec_digest": self.spec_digest,
            "supervision_policy_digest": self.supervision_policy_digest,
            "workflow_id": self.workflow_id,
            "workflow_plan_digest": self.workflow_plan_digest,
        }

    def build_lease_request(
        self,
        *,
        run_id: str,
        instance_name: str,
        owner_principal: str,
        owner_role: OwnerRoleLiteral,
        requested_ttl_us: int,
        target_scope: EffectiveTargetScope | None = None,
    ) -> WorkflowRunLeaseRequest:
        validate_opaque_id(run_id, label="run_id")
        scope = (
            self.spec.scope
            if target_scope is None
            else _validate_target_scope_override(self.spec.scope, target_scope)
        )
        params = validate_supervision_run_parameters(
            {
                "schema": SUPERVISION_RUN_PARAMS_SCHEMA,
                "target_selector": scope.target_selector,
                "bound_targets": list(scope.bound_targets),
                "allow_remote_workers": scope.allow_remote_workers,
                "auto_resume_metered_observe_only": (
                    self.spec.restart_policy.auto_resume_metered_observe_only
                ),
            }
        )
        return WorkflowRunLeaseRequest(
            run_id=run_id,
            workflow_id=self.workflow_id,
            spec_digest=self.spec_digest,
            workflow_plan_digest=self.workflow_plan_digest,
            semantics_version=self.semantics_version,
            route_kind=self.route_kind,
            instance_name=instance_name,
            owner_principal=owner_principal,
            owner_role=owner_role,
            autonomy=self.spec.autonomy,
            requested_target_scope=scope,
            run_parameters_digest=compute_supervision_run_parameters_digest(params),
            reachable_effects=self.reachable_effects,
            lane_caps=LaneCaps(max_turns=0, max_review_rounds=0, max_spawns=0),
            max_decisions_spend_microusd=self.spec.limits.max_decisions_spend_microusd,
            max_blind_check_spend_microusd=self.spec.limits.max_blind_check_spend_microusd,
            requested_ttl_us=requested_ttl_us,
            limits_digest=self.limits_digest,
            max_decisions_calls_per_hour=self.spec.limits.max_decisions_calls_per_hour,
            supervision_params=params,
            candidate_rubric_digest=self.candidate_rubric_digest,
            route_pools_digest=self.route_pools_digest,
            supervision_policy_digest=self.supervision_policy_digest,
            excerpt_disclosure_mode=self.spec.excerpt_disclosure.mode,
            auto_resume_metered_observe_only=(
                self.spec.restart_policy.auto_resume_metered_observe_only
            ),
            is_metered=self.is_metered,
            display_summary=self.display_summary,
        )


_ERR_SCOPE_ELEVATION_FORBIDDEN = "SCOPE_ELEVATION_FORBIDDEN"
_MAX_BOUND_TARGETS = 64
_MAX_DISPLAY_SUMMARY_BYTES = 8192


def _validate_canonical_bound_targets(
    selector: str, bound_raw: object, *, err_code: str
) -> list[str]:
    if not isinstance(bound_raw, list) or any(type(x) is not str or not x for x in bound_raw):
        raise WorkflowSchemaError(err_code, "bound_targets must be list[str]")
    if len(bound_raw) > _MAX_BOUND_TARGETS or bound_raw != sorted(set(bound_raw)):
        raise WorkflowSchemaError(
            err_code, f"bound_targets must be sorted unique list of at most {_MAX_BOUND_TARGETS} targets"
        )
    for target in bound_raw:
        validate_opaque_id(target, label="bound_target")
    if selector == "launched_targets" and bound_raw:
        raise WorkflowSchemaError(
            err_code, "bound_targets must be empty when selector=launched_targets"
        )
    if selector == "bound_targets" and not bound_raw:
        raise WorkflowSchemaError(
            err_code, "bound_targets must be non-empty when selector=bound_targets"
        )
    return list(bound_raw)


def _validate_target_scope_override(
    plan_scope: EffectiveTargetScope, override: EffectiveTargetScope
) -> EffectiveTargetScope:
    _validate_canonical_bound_targets(
        override.target_selector, list(override.bound_targets), err_code="INVALID_SCOPE"
    )
    if override.allow_remote_workers and not plan_scope.allow_remote_workers:
        raise WorkflowPolicyError(
            _ERR_SCOPE_ELEVATION_FORBIDDEN,
            "target_scope cannot enable allow_remote_workers when plan forbids remote workers",
        )
    if plan_scope.target_selector == "bound_targets":
        if override.target_selector != "bound_targets":
            raise WorkflowPolicyError(
                _ERR_SCOPE_ELEVATION_FORBIDDEN,
                "target_scope cannot widen bound_targets to launched_targets",
            )
        extra = sorted(set(override.bound_targets) - set(plan_scope.bound_targets))
        if extra:
            raise WorkflowPolicyError(
                _ERR_SCOPE_ELEVATION_FORBIDDEN,
                f"target_scope widens bound_targets outside compiled plan: {', '.join(extra)}",
            )
    return override


def _validate_skill_relpath(skill: str) -> str:
    if "\\" in skill or skill.startswith("/") or skill.endswith("/"):
        raise WorkflowSchemaError("INVALID_SCHEMA", f"Invalid orchestrator_skill path: {skill!r}")
    segments = skill.split("/")
    if not (1 <= len(segments) <= 8):
        raise WorkflowSchemaError("INVALID_SCHEMA", f"Invalid orchestrator_skill depth: {skill!r}")
    for seg in segments:
        if seg in ("", ".", "..") or _SKILL_SEGMENT_RE.fullmatch(seg) is None:
            raise WorkflowSchemaError(
                "INVALID_SCHEMA", f"Invalid orchestrator_skill segment {seg!r} in {skill!r}"
            )
    return skill


def validate_route_id(route_id: object, *, label: str = "route_id") -> str:
    if type(route_id) is not str or ROUTE_ID_RE.fullmatch(route_id) is None:
        raise WorkflowSchemaError(
            ERR_ROUTE_POOL_INVALID,
            f"Invalid {label}: {route_id!r} (must match {ROUTE_ID_RE.pattern})",
        )
    return route_id


def validate_supervision_run_parameters(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Validate closed supervision_run_parameters@1 schema."""
    if not isinstance(raw, Mapping) or set(raw.keys()) != _RUN_PARAM_KEYS:
        raise WorkflowSchemaError(
            "INVALID_RUN_PARAMETERS",
            "Supervision run parameters must match closed supervision_run_parameters@1 keys",
        )
    if raw["schema"] != SUPERVISION_RUN_PARAMS_SCHEMA:
        raise WorkflowSchemaError(
            "INVALID_RUN_PARAMETERS",
            f"Unsupported supervision run parameter schema: {raw['schema']!r}",
        )
    selector = raw["target_selector"]
    if selector not in ("launched_targets", "bound_targets"):
        raise WorkflowSchemaError(
            "INVALID_RUN_PARAMETERS", f"Invalid target_selector: {selector!r}"
        )
    bound_list = _validate_canonical_bound_targets(
        selector, raw["bound_targets"], err_code="INVALID_RUN_PARAMETERS"
    )
    allow_remote = require_strict_bool(
        raw["allow_remote_workers"], label="allow_remote_workers"
    )
    auto_resume = require_strict_bool(
        raw["auto_resume_metered_observe_only"], label="auto_resume_metered_observe_only"
    )
    return {
        "allow_remote_workers": allow_remote,
        "auto_resume_metered_observe_only": auto_resume,
        "bound_targets": bound_list,
        "schema": SUPERVISION_RUN_PARAMS_SCHEMA,
        "target_selector": selector,
    }


def compute_supervision_run_parameters_digest(params: Mapping[str, Any]) -> str:
    validated = validate_supervision_run_parameters(params)
    return domain_sha256(SUPERVISION_PARAMS_DIGEST_DOMAIN, validated)


def _check_closed_keys(
    table: Mapping[str, Any],
    *,
    allowed: frozenset[str],
    deprecated: frozenset[str] = frozenset(),
    section: str,
) -> None:
    keys = set(table.keys())
    dep = sorted(keys & deprecated)
    if dep:
        raise WorkflowSchemaError(
            ERR_SCHEMA_DEPRECATED_KEY,
            f"Deprecated/removed key(s) in {section}: {', '.join(dep)}",
        )
    extra = sorted(keys - allowed)
    if extra:
        raise WorkflowSchemaError(
            "UNKNOWN_SCHEMA_KEY",
            f"Unknown key(s) in {section}: {', '.join(extra)}",
        )


def _require_str(value: object, *, label: str, max_bytes: int = 2048, allow_newlines: bool = False) -> str:
    if type(value) is not str or not value.strip():
        raise WorkflowSchemaError("INVALID_STRING", f"{label} must be a non-empty str")
    if len(value.encode("utf-8")) > max_bytes:
        raise WorkflowSchemaError("STRING_TOO_LARGE", f"{label} exceeds {max_bytes} UTF-8 bytes")
    check_no_control_or_bidi(value, label=label, allow_newlines=allow_newlines)
    return value


def _require_ident_tuple(
    raw: object, *, label: str, min_items: int = 0, max_items: int = 32
) -> tuple[str, ...]:
    if not isinstance(raw, list):
        raise WorkflowSchemaError("INVALID_LIST", f"{label} must be a list of identifiers")
    if not (min_items <= len(raw) <= max_items):
        raise WorkflowSchemaError(
            "INVALID_LIST_LENGTH", f"{label} length {len(raw)} outside [{min_items}, {max_items}]"
        )
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if type(item) is not str or CHOICE_LABEL_RE.fullmatch(item) is None:
            raise WorkflowSchemaError("INVALID_IDENT", f"Invalid identifier in {label}: {item!r}")
        if item in seen:
            raise WorkflowSchemaError("DUPLICATE_IDENT", f"Duplicate identifier in {label}: {item!r}")
        seen.add(item)
        out.append(item)
    return tuple(out)


def _require_strict_float(value: object, *, label: str, min_value: float, max_value: float) -> float:
    if type(value) is bool or not isinstance(value, (int, float)):
        raise WorkflowSchemaError("INVALID_FLOAT", f"{label} must be a finite number")
    val = float(value)
    if not math.isfinite(val) or val < min_value or val > max_value:
        raise WorkflowSchemaError(
            "INVALID_FLOAT_RANGE", f"{label} ({val}) must be in [{min_value}, {max_value}]"
        )
    return val


def _parse_route_pool_entry(
    item: object,
    *,
    idx: int,
    role: RoutePoolRole,
    policy: RouteSelectionPolicy,
    seen_routes: set[str],
) -> RoutePoolEntry:
    if not isinstance(item, Mapping):
        raise WorkflowSchemaError(ERR_ROUTE_POOL_INVALID, f"{role} entry #{idx} must be a table")
    _check_closed_keys(item, allowed=_ROUTE_ENTRY_KEYS, section=f"{role}.route_pool.entries[{idx}]")
    route_id = validate_route_id(item.get("route_id"), label=f"{role}.entries[{idx}].route_id")
    if route_id in seen_routes:
        raise WorkflowSchemaError(ERR_ROUTE_POOL_INVALID, f"Duplicate route_id {route_id!r} in {role}")
    seen_routes.add(route_id)
    effort = item.get("reasoning_effort", "none")
    max_effort = item.get("max_reasoning_effort", effort)
    if type(effort) is not str or effort not in _REASONING_INDEX:
        raise WorkflowSchemaError(ERR_ROUTE_POOL_INVALID, f"Invalid reasoning_effort {effort!r}")
    if type(max_effort) is not str or max_effort not in _REASONING_INDEX:
        raise WorkflowSchemaError(ERR_ROUTE_POOL_INVALID, f"Invalid max_reasoning_effort {max_effort!r}")
    if _REASONING_INDEX[effort] > _REASONING_INDEX[max_effort]:
        raise WorkflowSchemaError(
            ERR_ROUTE_POOL_INVALID,
            f"reasoning_effort ({effort!r}) exceeds max_reasoning_effort ({max_effort!r})",
        )
    if policy == "host_auto_fallback" and effort != max_effort:
        raise WorkflowSchemaError(
            ERR_ROUTE_POOL_INVALID,
            f"host_auto_fallback entry {route_id!r} requires reasoning_effort == max_reasoning_effort",
        )
    return RoutePoolEntry(
        route_id=route_id, reasoning_effort=effort, max_reasoning_effort=max_effort, priority=idx
    )


def _parse_route_pool(raw: object, *, role: RoutePoolRole) -> RoleRoutePool:
    if not isinstance(raw, Mapping):
        raise WorkflowSchemaError(ERR_ROUTE_POOL_INVALID, f"{role}.route_pool must be a table")
    _check_closed_keys(raw, allowed=_ROUTE_POOL_KEYS, section=f"{role}.route_pool")
    policy = raw.get("selection_policy", "host_auto_fallback")
    if policy not in ("host_auto_fallback", "orchestrator_pick_from_pool"):
        raise WorkflowSchemaError(ERR_ROUTE_POOL_INVALID, f"Invalid selection_policy: {policy!r}")
    if role in ("health_watch_system1", "health_verifier") and policy != "host_auto_fallback":
        raise WorkflowPolicyError(
            ERR_ROUTE_POOL_INVALID,
            f"{role} must use host_auto_fallback (never orchestrator_pick_from_pool)",
        )
    raw_entries = raw.get("entries")
    if type(raw_entries) is not list or not (1 <= len(raw_entries) <= 8):
        raise WorkflowSchemaError(
            ERR_ROUTE_POOL_INVALID, f"{role}.route_pool.entries must contain 1..8 entries"
        )
    seen_routes: set[str] = set()
    entries = tuple(
        _parse_route_pool_entry(
            item, idx=idx, role=role, policy=policy, seen_routes=seen_routes
        )
        for idx, item in enumerate(raw_entries)
    )
    return RoleRoutePool(role=role, selection_policy=policy, entries=entries)


def _parse_error_excerpt_disclosure(
    *,
    sources_raw: list[Any],
    routes_raw: list[Any],
    uses_raw: list[Any],
    max_bytes: int,
    configured_routes: frozenset[str],
) -> ExcerptDisclosurePolicy:
    if not sources_raw or not routes_raw or not uses_raw or max_bytes < 1:
        raise WorkflowSchemaError(
            ERR_EXCERPT_DISCLOSURE_FORBIDDEN,
            "excerpt_disclosure.mode='error_excerpt' requires non-empty sources, allowed_routes, permitted_uses, and max_bytes in 1..512",
        )
    if any(type(s) is not str or s not in VALID_EXCERPT_SOURCES for s in sources_raw):
        raise WorkflowSchemaError(ERR_EXCERPT_DISCLOSURE_FORBIDDEN, "Invalid excerpt_disclosure.sources")
    if any(type(u) is not str or u not in VALID_EXCERPT_USES for u in uses_raw):
        raise WorkflowSchemaError(
            ERR_EXCERPT_DISCLOSURE_FORBIDDEN, "Invalid excerpt_disclosure.permitted_uses"
        )
    validated_routes = tuple(sorted({validate_route_id(r, label="allowed_routes") for r in routes_raw}))
    unknown_routes = sorted(set(validated_routes) - configured_routes)
    if unknown_routes:
        raise WorkflowSchemaError(
            ERR_EXCERPT_DISCLOSURE_FORBIDDEN,
            f"excerpt_disclosure.allowed_routes not in configured supervision routes: {', '.join(unknown_routes)}",
        )
    return ExcerptDisclosurePolicy(
        mode="error_excerpt",
        sources=tuple(sorted(set(sources_raw))),  # type: ignore[arg-type]
        allowed_routes=validated_routes,
        permitted_uses=tuple(sorted(set(uses_raw))),  # type: ignore[arg-type]
        max_bytes=max_bytes,
    )


def _parse_excerpt_disclosure(
    raw: object, *, configured_routes: frozenset[str]
) -> ExcerptDisclosurePolicy:
    if raw is None:
        return ExcerptDisclosurePolicy(
            mode="none", sources=(), allowed_routes=(), permitted_uses=(), max_bytes=0
        )
    if not isinstance(raw, Mapping):
        raise WorkflowSchemaError("INVALID_SCHEMA", "[supervision.excerpt_disclosure] must be a table")
    _check_closed_keys(raw, allowed=_DISCLOSURE_KEYS, section="supervision.excerpt_disclosure")
    mode = raw.get("mode", "none")
    if mode not in VALID_EXCERPT_MODES:
        raise WorkflowSchemaError("INVALID_SCHEMA", f"Invalid excerpt_disclosure.mode: {mode!r}")
    sources_raw = raw.get("sources", [])
    routes_raw = raw.get("allowed_routes", [])
    uses_raw = raw.get("permitted_uses", [])
    max_bytes = require_strict_int(
        raw.get("max_bytes", 0), label="excerpt_disclosure.max_bytes", min_value=0, max_value=512
    )
    if type(sources_raw) is not list or type(routes_raw) is not list or type(uses_raw) is not list:
        raise WorkflowSchemaError("INVALID_SCHEMA", "excerpt_disclosure lists must be arrays")
    if mode == "none":
        if sources_raw or routes_raw or uses_raw or max_bytes != 0:
            raise WorkflowSchemaError(
                ERR_EXCERPT_DISCLOSURE_FORBIDDEN,
                "excerpt_disclosure.mode='none' requires empty sources/allowed_routes/permitted_uses and max_bytes=0",
            )
        return ExcerptDisclosurePolicy(
            mode="none", sources=(), allowed_routes=(), permitted_uses=(), max_bytes=0
        )
    return _parse_error_excerpt_disclosure(
        sources_raw=sources_raw,
        routes_raw=routes_raw,
        uses_raw=uses_raw,
        max_bytes=max_bytes,
        configured_routes=configured_routes,
    )


def _parse_tier0(raw: object) -> Tier0Thresholds:
    if raw is None:
        return Tier0Thresholds()
    if not isinstance(raw, Mapping):
        raise WorkflowSchemaError("INVALID_SCHEMA", "[supervision.tier0] must be a table")
    _check_closed_keys(raw, allowed=_TIER0_KEYS, section="supervision.tier0")
    ambiguous_stall_s = require_strict_int(
        raw.get("ambiguous_stall_s", 300), label="tier0.ambiguous_stall_s", min_value=10, max_value=86400
    )
    hard_stall_s = require_strict_int(
        raw.get("hard_stall_s", 1800), label="tier0.hard_stall_s", min_value=30, max_value=86400
    )
    max_busy_stall_s = require_strict_int(
        raw.get("max_busy_stall_s", 3600), label="tier0.max_busy_stall_s", min_value=30, max_value=86400
    )
    max_stage_wall_s = require_strict_int(
        raw.get("max_stage_wall_s", 14400), label="tier0.max_stage_wall_s", min_value=600, max_value=86400
    )
    if ambiguous_stall_s >= hard_stall_s:
        raise WorkflowSchemaError("INVALID_TIER0", "ambiguous_stall_s must be < hard_stall_s")
    if max_busy_stall_s < hard_stall_s:
        raise WorkflowSchemaError("INVALID_TIER0", "max_busy_stall_s must be >= hard_stall_s")
    return Tier0Thresholds(
        ambiguous_stall_s=ambiguous_stall_s,
        hard_stall_s=hard_stall_s,
        max_busy_stall_s=max_busy_stall_s,
        max_stage_wall_s=max_stage_wall_s,
        consecutive_errors_k=require_strict_int(
            raw.get("consecutive_errors_k", 5), label="tier0.consecutive_errors_k", min_value=2, max_value=50
        ),
        repeated_tool_call_k=require_strict_int(
            raw.get("repeated_tool_call_k", 5), label="tier0.repeated_tool_call_k", min_value=2, max_value=50
        ),
        ambiguous_ping_pong_k=require_strict_int(
            raw.get("ambiguous_ping_pong_k", 4), label="tier0.ambiguous_ping_pong_k", min_value=2, max_value=50
        ),
        max_workspace_deferrals_per_incident=require_strict_int(
            raw.get("max_workspace_deferrals_per_incident", 2),
            label="tier0.max_workspace_deferrals_per_incident",
            min_value=0,
            max_value=3,
        ),
        max_class_a_resets_without_stage_advance=require_strict_int(
            raw.get("max_class_a_resets_without_stage_advance", 3),
            label="tier0.max_class_a_resets_without_stage_advance",
            min_value=1,
            max_value=10,
        ),
        cgroup_cpu_idle_threshold_ms_per_s=_require_strict_float(
            raw.get("cgroup_cpu_idle_threshold_ms_per_s", 50.0),
            label="tier0.cgroup_cpu_idle_threshold_ms_per_s",
            min_value=0.0,
            max_value=10000.0,
        ),
        workspace_probe_min_interval_s=require_strict_int(
            raw.get("workspace_probe_min_interval_s", 300),
            label="tier0.workspace_probe_min_interval_s",
            min_value=30,
            max_value=3600,
        ),
    )


def _parse_choice_class(
    raw_choice_class: object, *, choices: tuple[str, ...], healthy_choice: str
) -> dict[str, ActionClass]:
    if not isinstance(raw_choice_class, Mapping) or set(raw_choice_class.keys()) != set(choices):
        raise WorkflowSchemaError(
            ERR_CHOICE_CLASS_INVALID,
            "system1.choice_class must cover every choice label with no extra or missing keys",
        )
    choice_class: dict[str, ActionClass] = {}
    for label, cls_val in raw_choice_class.items():
        if type(cls_val) is not str or cls_val not in VALID_ACTION_CLASSES:
            raise WorkflowSchemaError(
                ERR_CHOICE_CLASS_INVALID, f"Invalid choice_class[{label!r}] = {cls_val!r}"
            )
        if label == healthy_choice and cls_val != "none":
            raise WorkflowSchemaError(
                ERR_CHOICE_CLASS_INVALID, "choice_class[healthy_choice] must be 'none'"
            )
        if label != healthy_choice and cls_val == "none":
            raise WorkflowSchemaError(
                ERR_CHOICE_CLASS_INVALID,
                f"Only healthy_choice ({healthy_choice!r}) may map to 'none'; got {label!r}",
            )
        choice_class[label] = cls_val  # type: ignore[assignment]
    return choice_class


def _parse_system1(raw: object) -> System1Spec:
    if not isinstance(raw, Mapping):
        raise WorkflowSchemaError("INVALID_SCHEMA", "[supervision.system1] is required")
    _check_closed_keys(
        raw,
        allowed=_SYSTEM1_KEYS,
        deprecated=_DEPRECATED_SYSTEM1_KEYS,
        section="supervision.system1",
    )
    decision_type = raw.get("decision_type", "choice")
    if decision_type not in VALID_DECISION_TYPES:
        raise WorkflowSchemaError("INVALID_SCHEMA", f"Invalid decision_type: {decision_type!r}")
    rubric = _require_str(raw.get("rubric"), label="system1.rubric", max_bytes=4096, allow_newlines=True)
    choices = _require_ident_tuple(raw.get("choices"), label="system1.choices", min_items=2, max_items=12)
    healthy_choice = raw.get("healthy_choice")
    if type(healthy_choice) is not str or healthy_choice not in choices:
        raise WorkflowSchemaError(
            ERR_CHOICE_CLASS_INVALID, "system1.healthy_choice must be a member of system1.choices"
        )
    choice_class = _parse_choice_class(
        raw.get("choice_class"), choices=choices, healthy_choice=healthy_choice
    )
    framing = raw.get("framing_template_id", "system1_lane_health_v1")
    if framing not in VALID_FRAMING_TEMPLATES:
        raise WorkflowSchemaError("INVALID_SCHEMA", f"Invalid framing_template_id: {framing!r}")
    max_output_tokens = require_strict_int(
        raw.get("max_output_tokens", 0), label="system1.max_output_tokens", min_value=0, max_value=64
    )
    canary_enabled = require_strict_bool(raw.get("canary_enabled", False), label="system1.canary_enabled")
    pool = _parse_route_pool(raw.get("route_pool"), role="health_watch_system1")
    return System1Spec(
        decision_type=decision_type,
        rubric=rubric,
        choices=choices,
        healthy_choice=healthy_choice,
        choice_class=choice_class,
        framing_template_id=framing,
        max_output_tokens=max_output_tokens,
        canary_enabled=canary_enabled,
        route_pool=pool,
    )


def _parse_blind_check(raw: object) -> BlindCheckSpec:
    if not isinstance(raw, Mapping):
        raise WorkflowSchemaError("INVALID_SCHEMA", "[supervision.blind_check] is required")
    _check_closed_keys(raw, allowed=_BLIND_CHECK_KEYS, section="supervision.blind_check")
    framing = raw.get("framing_template_id", "blind_lane_health_v1")
    if framing not in VALID_FRAMING_TEMPLATES:
        raise WorkflowSchemaError("INVALID_SCHEMA", f"Invalid blind_check framing: {framing!r}")
    max_output_tokens = require_strict_int(
        raw.get("max_output_tokens", 128), label="blind_check.max_output_tokens", min_value=16, max_value=256
    )
    categories = _require_ident_tuple(
        raw.get("allowed_categories"), label="blind_check.allowed_categories", min_items=1, max_items=16
    )
    reason_codes = _require_ident_tuple(
        raw.get("allowed_reason_codes"), label="blind_check.allowed_reason_codes", min_items=1, max_items=16
    )
    template_ids = _require_ident_tuple(
        raw.get("allowed_template_ids", []), label="blind_check.allowed_template_ids", min_items=0, max_items=16
    )
    interval_s = require_strict_int(
        raw.get("scheduled_audit_interval_s", 900),
        label="blind_check.scheduled_audit_interval_s",
        min_value=60,
        max_value=86400,
    )
    nt_enabled = require_strict_bool(
        raw.get("near_threshold_enabled", True), label="blind_check.near_threshold_enabled"
    )
    nt_share = _require_strict_float(
        raw.get("near_threshold_max_share", 0.25),
        label="blind_check.near_threshold_max_share",
        min_value=0.0,
        max_value=0.25,
    )
    nt_score_min = _require_strict_float(
        raw.get("near_threshold_score_min", 0.35),
        label="blind_check.near_threshold_score_min",
        min_value=0.0,
        max_value=1.0,
    )
    nt_cooldown = require_strict_int(
        raw.get("near_threshold_lane_cooldown_s", 900),
        label="blind_check.near_threshold_lane_cooldown_s",
        min_value=60,
        max_value=86400,
    )
    pool = _parse_route_pool(raw.get("route_pool"), role="health_verifier")
    return BlindCheckSpec(
        framing_template_id=framing,
        max_output_tokens=max_output_tokens,
        allowed_categories=categories,
        allowed_reason_codes=reason_codes,
        allowed_template_ids=template_ids,
        scheduled_audit_interval_s=interval_s,
        near_threshold_enabled=nt_enabled,
        near_threshold_max_share=nt_share,
        near_threshold_score_min=nt_score_min,
        near_threshold_lane_cooldown_s=nt_cooldown,
        route_pool=pool,
    )


def _parse_limits(raw: object) -> SupervisionLimits:
    if raw is None:
        return SupervisionLimits()
    if not isinstance(raw, Mapping):
        raise WorkflowSchemaError("INVALID_SCHEMA", "[limits] must be a table")
    _check_closed_keys(raw, allowed=_LIMITS_KEYS, section="limits")
    fleet_max = require_strict_int(
        raw.get("fleet_max_checks_per_hour", 24),
        label="limits.fleet_max_checks_per_hour",
        min_value=4,
        max_value=10000,
    )
    audit_checks = require_strict_int(
        raw.get("fleet_audit_checks_per_hour", max(1, math.ceil(0.25 * fleet_max))),
        label="limits.fleet_audit_checks_per_hour",
        min_value=1,
        max_value=10000,
    )
    min_audit = math.ceil(0.25 * fleet_max)
    max_audit = math.floor(0.50 * fleet_max)
    if audit_checks < min_audit or audit_checks > max_audit:
        raise WorkflowSchemaError(
            "INVALID_AUDIT_BUDGET",
            f"fleet_audit_checks_per_hour ({audit_checks}) must be in [{min_audit}, {max_audit}] for fleet_max_checks_per_hour={fleet_max}",
        )
    return SupervisionLimits(
        tick_interval_s=require_strict_int(
            raw.get("tick_interval_s", 30), label="limits.tick_interval_s", min_value=5, max_value=3600
        ),
        throttle_period_s=require_strict_int(
            raw.get("throttle_period_s", 300), label="limits.throttle_period_s", min_value=30, max_value=86400
        ),
        wake_grace_after_host_sleep_s=require_strict_int(
            raw.get("wake_grace_after_host_sleep_s", 120),
            label="limits.wake_grace_after_host_sleep_s",
            min_value=0,
            max_value=3600,
        ),
        max_open_inbox_items=require_strict_int(
            raw.get("max_open_inbox_items", 16),
            label="limits.max_open_inbox_items",
            min_value=1,
            max_value=256,
        ),
        max_decisions_calls_per_hour=require_strict_int(
            raw.get("max_decisions_calls_per_hour", 120),
            label="limits.max_decisions_calls_per_hour",
            min_value=1,
            max_value=100000,
        ),
        max_decisions_spend_microusd=require_strict_int(
            raw.get("max_decisions_spend_microusd", 0),
            label="limits.max_decisions_spend_microusd",
            min_value=0,
        ),
        fleet_max_concurrent_checks=require_strict_int(
            raw.get("fleet_max_concurrent_checks", 4),
            label="limits.fleet_max_concurrent_checks",
            min_value=1,
            max_value=64,
        ),
        fleet_max_checks_per_hour=fleet_max,
        fleet_audit_checks_per_hour=audit_checks,
        max_blind_check_spend_microusd=require_strict_int(
            raw.get("max_blind_check_spend_microusd", 0),
            label="limits.max_blind_check_spend_microusd",
            min_value=0,
        ),
    )


def _parse_scope(raw: object) -> EffectiveTargetScope:
    if raw is None:
        return EffectiveTargetScope(target_selector="launched_targets", bound_targets=(), allow_remote_workers=False)
    if not isinstance(raw, Mapping):
        raise WorkflowSchemaError("INVALID_SCHEMA", "[scope] must be a table")
    _check_closed_keys(raw, allowed=_SCOPE_KEYS, section="scope")
    selector = raw.get("target_selector", "launched_targets")
    if selector not in ("launched_targets", "bound_targets"):
        raise WorkflowSchemaError("INVALID_SCHEMA", f"Unsupported scope.target_selector: {selector!r}")
    bound_list = _validate_canonical_bound_targets(
        selector, raw.get("bound_targets", []), err_code="INVALID_SCHEMA"
    )
    allow_remote = require_strict_bool(
        raw.get("allow_remote_workers", False), label="scope.allow_remote_workers"
    )
    return EffectiveTargetScope(
        target_selector=selector,
        bound_targets=tuple(bound_list),
        allow_remote_workers=allow_remote,
    )


def parse_and_validate_supervision_toml(
    toml_text: str,
    *,
    workflow_id: str,
    is_builtin: bool = False,
) -> ParsedSupervisionSpec:
    """Parse and strictly validate a Wave 2A mode='supervision' workflow@1 TOML spec."""
    try:
        raw = tomllib.loads(toml_text)
    except Exception as exc:
        raise WorkflowSchemaError("INVALID_TOML", f"Failed to parse supervision TOML: {exc}") from exc
    _check_closed_keys(
        raw,
        allowed=_TOP_LEVEL_KEYS,
        deprecated=_DEPRECATED_TOP_LEVEL_KEYS,
        section="top-level",
    )
    if raw.get("schema_version") != "workflow@1" or raw.get("kind") != "workflow":
        raise WorkflowSchemaError("INVALID_SCHEMA", "Expected schema_version='workflow@1' and kind='workflow'")
    id_re = BUILTIN_ID_RE if is_builtin else USER_ID_RE
    declared_id = raw.get("id")
    if declared_id != workflow_id or id_re.fullmatch(workflow_id) is None:
        raise WorkflowSchemaError("INVALID_WORKFLOW_ID", f"Invalid or mismatched workflow id: {declared_id!r}")
    if raw.get("mode") != "supervision":
        raise WorkflowSchemaError("INVALID_MODE", f"Expected mode='supervision', got {raw.get('mode')!r}")
    autonomy = raw.get("autonomy")
    if autonomy != "observe_only":
        raise WorkflowPolicyError(
            "WAVE2A_OBSERVE_ONLY_REQUIRED",
            f"Wave 2A supervision permits autonomy='observe_only' only; got {autonomy!r}",
        )
    description = _require_str(raw.get("description"), label="description", max_bytes=1024)
    skill = _validate_skill_relpath(
        _require_str(raw.get("orchestrator_skill"), label="orchestrator_skill", max_bytes=256)
    )
    scope = _parse_scope(raw.get("scope"))
    limits = _parse_limits(raw.get("limits"))
    raw_restart = raw.get("restart", {})
    if not isinstance(raw_restart, Mapping):
        raise WorkflowSchemaError("INVALID_SCHEMA", "[restart] must be a table")
    _check_closed_keys(raw_restart, allowed=_RESTART_KEYS, section="restart")
    restart_policy = SupervisionRestartPolicy(
        auto_resume_metered_observe_only=require_strict_bool(
            raw_restart.get("auto_resume_metered_observe_only", False),
            label="restart.auto_resume_metered_observe_only",
        )
    )
    raw_sup = raw.get("supervision")
    if not isinstance(raw_sup, Mapping):
        raise WorkflowSchemaError("INVALID_SCHEMA", "[supervision] table is required")
    _check_closed_keys(raw_sup, allowed=_SUPERVISION_KEYS, section="supervision")
    system1 = _parse_system1(raw_sup.get("system1"))
    blind_check = _parse_blind_check(raw_sup.get("blind_check"))
    configured_routes = frozenset(
        [e.route_id for e in system1.route_pool.entries]
        + [e.route_id for e in blind_check.route_pool.entries]
    )
    disclosure = _parse_excerpt_disclosure(
        raw_sup.get("excerpt_disclosure"), configured_routes=configured_routes
    )
    if disclosure.mode == "none" and system1.canary_enabled:
        raise WorkflowSchemaError(
            ERR_CANARY_POLICY_MISMATCH,
            "system1.canary_enabled must be false when excerpt_disclosure.mode == 'none'",
        )
    if disclosure.mode != "none" and not system1.canary_enabled:
        raise WorkflowSchemaError(
            ERR_CANARY_POLICY_MISMATCH,
            "system1.canary_enabled must be true when excerpt_disclosure.mode != 'none'",
        )
    tier0 = _parse_tier0(raw_sup.get("tier0"))
    canonical_spec = {
        "autonomy": autonomy,
        "blind_check": blind_check.to_canonical_dict(),
        "blind_check_pool": blind_check.route_pool.to_canonical_dict(),
        "description": description,
        "excerpt_disclosure": disclosure.to_canonical_dict(),
        "limits": limits.to_canonical_dict(),
        "mode": "supervision",
        "orchestrator_skill": skill,
        "restart": restart_policy.to_canonical_dict(),
        "scope": scope.to_canonical_dict(),
        "system1": system1.to_rubric_dict(),
        "system1_pool": system1.route_pool.to_canonical_dict(),
        "tier0": tier0.to_canonical_dict(),
        "workflow_id": workflow_id,
    }
    return ParsedSupervisionSpec(
        workflow_id=workflow_id,
        description=description,
        autonomy="observe_only",
        orchestrator_skill=skill,
        scope=scope,
        limits=limits,
        restart_policy=restart_policy,
        excerpt_disclosure=disclosure,
        tier0=tier0,
        system1=system1,
        blind_check=blind_check,
        spec_digest=domain_sha256(SPEC_DIGEST_DOMAIN, canonical_spec),
    )


def _validate_pool_against_catalog(
    pool: RoleRoutePool,
    *,
    required_capability: CatalogCapability,
    catalog: SupervisionModelCatalogPort,
) -> list[ModelCatalogEntry]:
    resolved: list[ModelCatalogEntry] = []
    for entry in pool.entries:
        cat = catalog.get_route(entry.route_id)
        if cat is None:
            raise WorkflowPolicyError(
                ERR_ROUTE_POOL_INVALID,
                f"Route {entry.route_id!r} in {pool.role} not found in host ModelCatalog",
            )
        if cat.capability != required_capability:
            raise WorkflowPolicyError(
                ERR_ROUTE_POOL_INVALID,
                f"Route {entry.route_id!r} capability {cat.capability!r} != required {required_capability!r}",
            )
        if (
            entry.reasoning_effort not in cat.supported_reasoning_efforts
            or entry.max_reasoning_effort not in cat.supported_reasoning_efforts
        ):
            raise WorkflowPolicyError(
                ERR_ROUTE_POOL_INVALID,
                f"Route {entry.route_id!r} does not support reasoning effort {entry.reasoning_effort!r}/{entry.max_reasoning_effort!r}",
            )
        resolved.append(cat)
    return resolved


def compute_token_cost_microusd(
    catalog_entry: ModelCatalogEntry, *, input_tokens: int, output_tokens: int
) -> int:
    """Compute host-side micro-USD spend from token counts and catalog pricing."""
    in_cost = math.ceil((max(0, input_tokens) * catalog_entry.input_token_microusd_per_1k) / 1000)
    out_cost = math.ceil((max(0, output_tokens) * catalog_entry.output_token_microusd_per_1k) / 1000)
    return max(0, in_cost + out_cost)


def _worst_case_metrics_placeholder() -> dict[str, Any]:
    return {
        "broker_status_429_5m": 999999,
        "broker_status_5xx_5m": 999999,
        "captured_boottime_us": 9999999999999999,
        "captured_monotonic_us": 9999999999999999,
        "captured_wall_us": 9999999999999999,
        "cgroup_cpu_delta_ms_per_s": 9999.999,
        "cgroup_rss_bytes": 999999999999,
        "class_a_resets_this_stage": 999,
        "consecutive_broker_errors": 999999,
        "host_verified_progress_seq": 999999,
        "human_input_lease_active": False,
        "incarnation_id": "i" * 64,
        "lane_key": "l" * 64,
        "last_broker_error_class": "transport_timeout",
        "last_transport_frame_age_s": 999999,
        "max_repeated_failing_tool_count": 999999,
        "ping_pong_rounds": 999999,
        "provider_route": "p" * 64,
        "quota_5h_pct": 100.0,
        "quota_7d_pct": 100.0,
        "remote_worker": "w" * 64,
        "sse_bytes_per_s": 999999.99,
        "stage_elapsed_monotonic_s": 999999,
        "stall_seconds": 999999,
        "ttft_p95_ms": 999999,
        "workspace_diff_files_changed": 999999,
        "workspace_head_sha": "a" * 40,
        "workspace_tree_oid": "b" * 40,
    }


def _compiled_system1_worst_case_bytes(spec: ParsedSupervisionSpec, route_id: str) -> int:
    choices = list(spec.system1.choices)
    include_canary = spec.excerpt_disclosure.mode == "error_excerpt" and route_id in spec.excerpt_disclosure.allowed_routes
    if include_canary:
        choices.append("classifier_injection_suspected")
    body: dict[str, Any] = {
        "choices": choices,
        "decision_type": spec.system1.decision_type,
        "framing_template_id": spec.system1.framing_template_id,
        "include_canary": include_canary,
        "max_output_tokens": spec.system1.max_output_tokens,
        "policy": "decisions-typed",
        "reasoning_effort": "medium",
        "route_id": route_id,
        "rubric": spec.system1.rubric,
        "store": False,
        "tools": [],
        "trusted_metrics": _worst_case_metrics_placeholder(),
    }
    if include_canary:
        nonce = "0" * 32
        body["framed_excerpt"] = (
            f'<oc-untrusted-data nonce="{nonce}">\n'
            f"{'x' * spec.excerpt_disclosure.max_bytes}\n"
            f'</oc-untrusted-data nonce="{nonce}">'
        )
    return len(canonical_json_bytes(body))


def _compiled_blind_check_worst_case_bytes(spec: ParsedSupervisionSpec, route_id: str) -> int:
    bc = spec.blind_check
    tools = [
        {"name": "health_record_ok", "parameters": {"additionalProperties": False, "properties": {}}},
        {
            "name": "health_nudge_lane",
            "parameters": {
                "additionalProperties": False,
                "properties": {"template_id": {"enum": list(bc.allowed_template_ids)}},
                "required": ["template_id"],
            },
        },
        {
            "name": "health_escalate_human",
            "parameters": {
                "additionalProperties": False,
                "properties": {"category": {"enum": list(bc.allowed_categories)}},
                "required": ["category"],
            },
        },
        {
            "name": "health_wake_orchestrator",
            "parameters": {
                "additionalProperties": False,
                "properties": {"reason_code": {"enum": list(bc.allowed_reason_codes)}},
                "required": ["reason_code"],
            },
        },
    ]
    body = {
        "framing_template_id": bc.framing_template_id,
        "max_output_tokens": bc.max_output_tokens,
        "parallel_tool_calls": False,
        "policy": "blind-check-typed",
        "prompt": "Routine Lane Health Check",
        "reasoning_effort": "medium",
        "route_id": route_id,
        "store": False,
        "tool_choice": "required",
        "tools": tools,
        "trusted_metrics": _worst_case_metrics_placeholder(),
    }
    return len(canonical_json_bytes(body))


def _render_supervision_display_summary(
    spec: ParsedSupervisionSpec,
    *,
    route_kind: Literal["synthetic", "live"],
    is_metered: bool,
) -> str:
    s1_routes = ", ".join(
        f"{e.route_id}:{e.reasoning_effort}(max={e.max_reasoning_effort})"
        for e in spec.system1.route_pool.entries
    )
    bc_routes = ", ".join(
        f"{e.route_id}:{e.reasoning_effort}(max={e.max_reasoning_effort})"
        for e in spec.blind_check.route_pool.entries
    )
    lines = [
        (
            f"workflow={spec.workflow_id} mode=supervision autonomy={spec.autonomy} "
            f"route_kind={route_kind} is_metered={'true' if is_metered else 'false'}"
        ),
        (
            f"limits: decisions_calls_per_hour={spec.limits.max_decisions_calls_per_hour} "
            f"decisions_spend_microusd={spec.limits.max_decisions_spend_microusd} "
            f"fleet_checks_per_hour={spec.limits.fleet_max_checks_per_hour} "
            f"audit_checks_per_hour={spec.limits.fleet_audit_checks_per_hour} "
            f"blind_spend_microusd={spec.limits.max_blind_check_spend_microusd}"
        ),
        (
            f"excerpt_disclosure: mode={spec.excerpt_disclosure.mode} "
            f"routes={canonical_json_str(list(spec.excerpt_disclosure.allowed_routes))} "
            f"sources={canonical_json_str(list(spec.excerpt_disclosure.sources))} "
            f"uses={canonical_json_str(list(spec.excerpt_disclosure.permitted_uses))} "
            f"max_bytes={spec.excerpt_disclosure.max_bytes}"
        ),
        f"system1_pool: {s1_routes}",
        f"blind_check_pool: {bc_routes}",
        (
            f"system1_policy: decision_type={spec.system1.decision_type} "
            f"healthy_choice={spec.system1.healthy_choice} abstain_policy=fail_closed_abstain "
            f"canary={'true' if spec.system1.canary_enabled else 'false'} "
            f"framing={spec.system1.framing_template_id} "
            f"max_output_tokens={spec.system1.max_output_tokens}"
        ),
        (
            "system1_choices: "
            f"{canonical_json_str({k: spec.system1.choice_class[k] for k in sorted(spec.system1.choice_class)})}"
        ),
    ]
    if is_metered and spec.restart_policy.auto_resume_metered_observe_only:
        lines.append(METERED_AUTO_RESUME_WARNING)
    lines.append(f"rubric_json={json.dumps(spec.system1.rubric, ensure_ascii=False)}")
    summary = "\n".join(lines)
    if "\t" in summary or len(summary.encode("utf-8")) > _MAX_DISPLAY_SUMMARY_BYTES:
        raise WorkflowSchemaError(
            "INVALID_DISPLAY_SUMMARY",
            f"Compiled supervision display_summary exceeds {_MAX_DISPLAY_SUMMARY_BYTES} bytes or contains forbidden tab",
        )
    check_no_control_or_bidi(summary, label="display_summary", allow_newlines=True)
    return summary


def compile_supervision_plan(
    spec: ParsedSupervisionSpec,
    *,
    model_catalog: SupervisionModelCatalogPort,
    skill_bytes: bytes,
) -> CompiledSupervisionPlan:
    """Pure, side-effect-free compiler binding route pools, rubric, and disclosure into plan digest."""
    s1_catalog = _validate_pool_against_catalog(
        spec.system1.route_pool, required_capability="decisions", catalog=model_catalog
    )
    bc_catalog = _validate_pool_against_catalog(
        spec.blind_check.route_pool, required_capability="tool_calling", catalog=model_catalog
    )
    has_live_s1 = any(c.egress_kind != "local_offline" for c in s1_catalog)
    has_live_bc = any(c.egress_kind != "local_offline" for c in bc_catalog)
    live_s1_worst = [
        compute_token_cost_microusd(
            c,
            input_tokens=_compiled_system1_worst_case_bytes(spec, c.route_id),
            output_tokens=spec.system1.max_output_tokens,
        )
        for c in s1_catalog
        if c.egress_kind != "local_offline"
    ]
    live_bc_worst = [
        compute_token_cost_microusd(
            c,
            input_tokens=_compiled_blind_check_worst_case_bytes(spec, c.route_id),
            output_tokens=spec.blind_check.max_output_tokens,
        )
        for c in bc_catalog
        if c.egress_kind != "local_offline"
    ]
    min_s1_worst = min(live_s1_worst) if live_s1_worst else 0
    min_bc_worst = min(live_bc_worst) if live_bc_worst else 0
    if has_live_s1 and (
        spec.limits.max_decisions_spend_microusd == 0
        or spec.limits.max_decisions_spend_microusd < min_s1_worst
    ):
        raise WorkflowPolicyError(
            "INVALID_SPEND_CAP",
            f"Live decisions route requires max_decisions_spend_microusd >= {max(1, min_s1_worst)}",
        )
    if has_live_bc and (
        spec.limits.max_blind_check_spend_microusd == 0
        or spec.limits.max_blind_check_spend_microusd < min_bc_worst
    ):
        raise WorkflowPolicyError(
            "INVALID_SPEND_CAP",
            f"Live blind_check route requires max_blind_check_spend_microusd >= {max(1, min_bc_worst)}",
        )
    min_decisions_unit_cost = (
        min(
            max(
                1,
                c.estimated_unit_cost_microusd,
                compute_token_cost_microusd(
                    c,
                    input_tokens=_compiled_system1_worst_case_bytes(spec, c.route_id),
                    output_tokens=spec.system1.max_output_tokens,
                ),
            )
            for c in s1_catalog
            if c.egress_kind != "local_offline"
        )
        if has_live_s1
        else 0
    )
    min_blind_check_unit_cost = (
        min(
            max(
                1,
                c.estimated_unit_cost_microusd,
                compute_token_cost_microusd(
                    c,
                    input_tokens=_compiled_blind_check_worst_case_bytes(spec, c.route_id),
                    output_tokens=spec.blind_check.max_output_tokens,
                ),
            )
            for c in bc_catalog
            if c.egress_kind != "local_offline"
        )
        if has_live_bc
        else 0
    )
    is_metered = (
        spec.limits.max_decisions_spend_microusd > 0
        or spec.limits.max_blind_check_spend_microusd > 0
        or has_live_s1
        or has_live_bc
    )
    effects: set[str] = set(OBSERVE_ONLY_ALLOWED_EFFECTS)
    effects.add("call_decisions_model" if has_live_s1 else "call_local_decisions_offline")
    effects.add("call_blind_check_model" if has_live_bc else "call_local_synthetic_verifier")
    if not is_metered and not set(effects) <= OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS:
        raise WorkflowPolicyError(
            "OBSERVE_ONLY_EFFECT_FORBIDDEN",
            "Non-metered supervision plan may only use OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS",
        )

    skill_sha256 = hashlib.sha256(skill_bytes).hexdigest()
    candidate_rubric_digest = domain_sha256(RUBRIC_DIGEST_DOMAIN, spec.system1.to_rubric_dict())
    route_pools_digest = domain_sha256(
        ROUTE_POOLS_DIGEST_DOMAIN,
        {
            "health_verifier": spec.blind_check.route_pool.to_canonical_dict(model_catalog),
            "health_watch_system1": spec.system1.route_pool.to_canonical_dict(model_catalog),
        },
    )
    supervision_policy_digest = domain_sha256(
        SUPERVISION_POLICY_DIGEST_DOMAIN,
        {
            "blind_check": spec.blind_check.to_canonical_dict(),
            "candidate_rubric_digest": candidate_rubric_digest,
            "excerpt_disclosure": spec.excerpt_disclosure.to_canonical_dict(),
            "restart_policy": spec.restart_policy.to_canonical_dict(),
            "route_pools_digest": route_pools_digest,
            "tier0": spec.tier0.to_canonical_dict(),
        },
    )
    limits_digest = domain_sha256(
        "oc-workflow:supervision-limits:v1:", spec.limits.to_canonical_dict()
    )
    route_kind: Literal["synthetic", "live"] = "live" if (has_live_s1 or has_live_bc) else "synthetic"
    plan_body = {
        "autonomy": spec.autonomy,
        "auto_resume_metered_observe_only": (
            spec.restart_policy.auto_resume_metered_observe_only
        ),
        "excerpt_disclosure": spec.excerpt_disclosure.mode,
        "is_metered": is_metered,
        "limits": spec.limits.to_canonical_dict(),
        "limits_digest": limits_digest,
        "min_blind_check_unit_cost_microusd": min_blind_check_unit_cost,
        "min_decisions_unit_cost_microusd": min_decisions_unit_cost,
        "reachable_effects": sorted(effects),
        "route_kind": route_kind,
        "scope": spec.scope.to_canonical_dict(),
        "semantics_version": SEMANTICS_VERSION_WAVE2_SUPERVISION,
        "skill_sha256": skill_sha256,
        "spec_digest": spec.spec_digest,
        "supervision_policy_digest": supervision_policy_digest,
        "workflow_id": spec.workflow_id,
    }
    plan_digest = domain_sha256(PLAN_DIGEST_DOMAIN, plan_body)
    display_summary = _render_supervision_display_summary(
        spec, route_kind=route_kind, is_metered=is_metered
    )
    return CompiledSupervisionPlan(
        spec=spec,
        workflow_id=spec.workflow_id,
        semantics_version=SEMANTICS_VERSION_WAVE2_SUPERVISION,
        spec_digest=spec.spec_digest,
        candidate_rubric_digest=candidate_rubric_digest,
        route_pools_digest=route_pools_digest,
        supervision_policy_digest=supervision_policy_digest,
        workflow_plan_digest=plan_digest,
        limits_digest=limits_digest,
        skill_sha256=skill_sha256,
        is_metered=is_metered,
        route_kind=route_kind,
        reachable_effects=frozenset(effects),
        display_summary=display_summary,
        min_decisions_unit_cost_microusd=min_decisions_unit_cost,
        min_blind_check_unit_cost_microusd=min_blind_check_unit_cost,
    )


_SUPERVISION_LOCK_KEYS = frozenset(
    {
        "autonomy",
        "candidate_rubric_digest",
        "excerpt_disclosure",
        "is_metered",
        "limits_digest",
        "plan_body",
        "route_kind",
        "route_pools_digest",
        "semantics_version",
        "skill_sha256",
        "spec_digest",
        "supervision_policy_digest",
        "workflow_id",
        "workflow_plan_digest",
    }
)
_SUPERVISION_SHARED_KEYS = (
    "autonomy",
    "excerpt_disclosure",
    "is_metered",
    "limits_digest",
    "route_kind",
    "semantics_version",
    "skill_sha256",
    "spec_digest",
    "supervision_policy_digest",
    "workflow_id",
)


def _reject_dup_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key: {k}")
        out[k] = v
    return out


def _reject_bad_constant(token: str) -> Any:
    raise ValueError(f"Disallowed JSON constant: {token}")


def _parse_supervision_lock_dict(
    plan_json_or_dict: str | bytes | Mapping[str, Any],
) -> dict[str, Any] | None:
    if isinstance(plan_json_or_dict, Mapping):
        return dict(plan_json_or_dict)
    if not isinstance(plan_json_or_dict, (str, bytes)):
        return None
    try:
        text = (
            plan_json_or_dict.decode("utf-8")
            if isinstance(plan_json_or_dict, bytes)
            else plan_json_or_dict
        )
        parsed = json.loads(
            text,
            parse_constant=_reject_bad_constant,
            object_pairs_hook=_reject_dup_json_keys,
        )
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _supervision_lock_parity_ok(lock: Mapping[str, Any], plan_body: Mapping[str, Any]) -> bool:
    for key in _SUPERVISION_SHARED_KEYS:
        if key not in plan_body or canonical_json_bytes(lock[key]) != canonical_json_bytes(
            plan_body[key]
        ):
            return False
    return True


def _supervision_lock_pins_ok(
    lock: Mapping[str, Any],
    *,
    expected_plan_digest: str,
    expected_spec_digest: str,
    expected_workflow_id: str,
    expected_route_kind: str,
    expected_semantics_version: str,
    expected_autonomy: str | None,
) -> bool:
    if not (
        isinstance(lock.get("workflow_plan_digest"), str)
        and hmac.compare_digest(str(lock["workflow_plan_digest"]), expected_plan_digest)
        and isinstance(lock.get("spec_digest"), str)
        and hmac.compare_digest(str(lock["spec_digest"]), expected_spec_digest)
        and lock.get("workflow_id") == expected_workflow_id
        and lock.get("route_kind") == expected_route_kind
        and lock.get("semantics_version") == expected_semantics_version
    ):
        return False
    if expected_autonomy is not None and lock.get("autonomy") != expected_autonomy:
        return False
    return lock.get("excerpt_disclosure") in VALID_EXCERPT_MODES


def verify_supervision_snapshot_integrity(
    plan_json_or_dict: str | bytes | Mapping[str, Any],
    *,
    expected_plan_digest: str,
    expected_spec_digest: str,
    expected_workflow_id: str,
    expected_route_kind: str,
    expected_semantics_version: str,
    expected_autonomy: str | None = None,
) -> bool:
    """Cryptographically verify Wave 2A supervision workflow_spec_snapshots.plan_json."""
    try:
        validate_hex_sha256(expected_plan_digest, label="expected_plan_digest")
        validate_hex_sha256(expected_spec_digest, label="expected_spec_digest")
    except WorkflowSchemaError:
        return False
    if expected_semantics_version != SEMANTICS_VERSION_WAVE2_SUPERVISION:
        return False
    lock = _parse_supervision_lock_dict(plan_json_or_dict)
    if lock is None or set(lock.keys()) != _SUPERVISION_LOCK_KEYS:
        return False
    plan_body = lock.get("plan_body")
    if not isinstance(plan_body, dict):
        return False
    try:
        recomputed = domain_sha256(PLAN_DIGEST_DOMAIN, plan_body)
    except (TypeError, ValueError):
        return False
    if not hmac.compare_digest(recomputed, expected_plan_digest):
        return False
    if not _supervision_lock_parity_ok(lock, plan_body):
        return False
    return _supervision_lock_pins_ok(
        lock,
        expected_plan_digest=expected_plan_digest,
        expected_spec_digest=expected_spec_digest,
        expected_workflow_id=expected_workflow_id,
        expected_route_kind=expected_route_kind,
        expected_semantics_version=expected_semantics_version,
        expected_autonomy=expected_autonomy,
    )
