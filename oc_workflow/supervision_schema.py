"""Wave 2A supervision workflow@1 TOML parser, coupled route-pool validator, and pure compiler."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import re
import tomllib
from types import MappingProxyType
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
    OBSERVE_ONLY_ALLOWED_EFFECTS,
    OrchestratorTarget,
    OwnerRoleLiteral,
    SEMANTICS_VERSION_WAVE2_SUPERVISION,
    SEMANTICS_VERSION_WAVE3_SUPERVISION,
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
ExcerptUse = Literal["live", "replay", "orchestrator_wake"]
SupervisionAutonomy = Literal["observe_only", "nudge_bounded", "orchestrator_signal"]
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
VALID_EXCERPT_USES = frozenset({"live", "replay", "orchestrator_wake"})
VALID_SUPERVISION_AUTONOMIES = frozenset({"observe_only", "nudge_bounded", "orchestrator_signal"})
VALID_ORCHESTRATOR_SIGNALS = frozenset(
    {
        "wake_lane_stalled",
        "wake_broker_fault",
        "wake_workspace_churn",
        "wake_canary_security",
        "wake_classifier_drift",
    }
)
VALID_DECISION_TYPES = frozenset({"choice", "noul", "score"})
TEMPLATE_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$", re.ASCII)
_FORBIDDEN_TEMPLATE_SUBSTR_RE = re.compile(r"</?oc-", re.IGNORECASE)
_ORCH_ADDR_RE = re.compile(r"^[a-z][a-z0-9._:@/-]{1,127}$", re.ASCII)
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
TEMPLATES_DIGEST_DOMAIN = "oc-workflow:supervision-templates:v1:"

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
        "templates",
    }
)
_DEPRECATED_TOP_LEVEL_KEYS = frozenset({"survives_restart", "durable_auto_resume"})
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
        "max_nudges_per_target_per_hour",
        "min_nudge_interval_s",
        "max_total_nudges_per_run",
        "max_nudges_per_incident",
        "defer_nudge_during_human_lease",
        "human_lease_release_grace_s",
        "max_human_lease_suspend_s",
        "max_orchestrator_wakes_per_hour",
        "max_total_orchestrator_wakes_per_run",
        "min_orchestrator_wake_interval_s",
    }
)
_SUPERVISION_KEYS = frozenset(
    {
        "excerpt_disclosure",
        "tier0",
        "system1",
        "blind_check",
        "orchestrator_signals",
        "calibration",
    }
)
_ORCHESTRATOR_SIGNALS_KEYS = frozenset({"allowed_orchestrator_signals"})
_CALIBRATION_KEYS = frozenset(
    {
        "min_calibration_samples",
        "fp_drift_warn_threshold",
        "fn_drift_warn_count_24h",
        "fn_hat_rate_warn_threshold",
        "fn_hat_warn_count_24h",
        "drift_alert_cooldown_s",
    }
)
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
class CalibrationDriftConfig:
    min_calibration_samples: int = 10
    fp_drift_warn_threshold: float = 0.25
    fn_drift_warn_count_24h: int = 2
    fn_hat_rate_warn_threshold: float = 0.20
    fn_hat_warn_count_24h: float = 4.0
    drift_alert_cooldown_s: int = 3600

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "drift_alert_cooldown_s": self.drift_alert_cooldown_s,
            "fn_drift_warn_count_24h": self.fn_drift_warn_count_24h,
            "fn_hat_rate_warn_threshold": self.fn_hat_rate_warn_threshold,
            "fn_hat_warn_count_24h": self.fn_hat_warn_count_24h,
            "fp_drift_warn_threshold": self.fp_drift_warn_threshold,
            "min_calibration_samples": self.min_calibration_samples,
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
    max_nudges_per_target_per_hour: int = 0
    min_nudge_interval_s: int = 0
    max_total_nudges_per_run: int = 0
    max_nudges_per_incident: int = 0
    defer_nudge_during_human_lease: bool = False
    human_lease_release_grace_s: int = 0
    max_human_lease_suspend_s: int = 3600
    max_orchestrator_wakes_per_hour: int = 0
    max_total_orchestrator_wakes_per_run: int = 0
    min_orchestrator_wake_interval_s: int = 0

    def to_canonical_dict(self, *, include_wave3: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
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
        if include_wave3:
            out.update(
                {
                    "defer_nudge_during_human_lease": self.defer_nudge_during_human_lease,
                    "human_lease_release_grace_s": self.human_lease_release_grace_s,
                    "max_human_lease_suspend_s": self.max_human_lease_suspend_s,
                    "max_nudges_per_incident": self.max_nudges_per_incident,
                    "max_nudges_per_target_per_hour": self.max_nudges_per_target_per_hour,
                    "max_orchestrator_wakes_per_hour": self.max_orchestrator_wakes_per_hour,
                    "max_total_nudges_per_run": self.max_total_nudges_per_run,
                    "max_total_orchestrator_wakes_per_run": self.max_total_orchestrator_wakes_per_run,
                    "min_nudge_interval_s": self.min_nudge_interval_s,
                    "min_orchestrator_wake_interval_s": self.min_orchestrator_wake_interval_s,
                }
            )
        return out

    def to_nudge_caps_dict(self) -> dict[str, Any]:
        return {
            "defer_during_human_lease": self.defer_nudge_during_human_lease,
            "human_lease_release_grace_s": self.human_lease_release_grace_s,
            "max_per_incident": self.max_nudges_per_incident,
            "max_per_target_per_hour": self.max_nudges_per_target_per_hour,
            "max_total": self.max_total_nudges_per_run,
            "min_interval_s": self.min_nudge_interval_s,
        }

    def to_orchestrator_wake_caps_dict(self) -> dict[str, int]:
        return {
            "max_per_hour": self.max_orchestrator_wakes_per_hour,
            "max_total": self.max_total_orchestrator_wakes_per_run,
            "min_interval_s": self.min_orchestrator_wake_interval_s,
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
    autonomy: SupervisionAutonomy
    orchestrator_skill: str
    scope: EffectiveTargetScope
    limits: SupervisionLimits
    restart_policy: SupervisionRestartPolicy
    excerpt_disclosure: ExcerptDisclosurePolicy
    tier0: Tier0Thresholds
    system1: System1Spec
    blind_check: BlindCheckSpec
    spec_digest: str
    templates: Mapping[str, str] = MappingProxyType({})
    allowed_orchestrator_signals: tuple[str, ...] = ()
    calibration: CalibrationDriftConfig = CalibrationDriftConfig()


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
    templates_digest: str = ""

    @property
    def display_summary_sha256(self) -> str:
        return hashlib.sha256(self.display_summary.encode("utf-8")).hexdigest()

    def render_display_summary(
        self, *, orchestrator_target: OrchestratorTarget | None = None
    ) -> str:
        """Deterministically re-render the host Tier-A display summary from self.spec."""
        return _render_supervision_display_summary(
            self.spec,
            is_metered=self.is_metered,
            route_kind=self.route_kind,
            templates_digest=self.templates_digest,
            orchestrator_target=orchestrator_target,
        )

    def to_plan_body(self) -> dict[str, Any]:
        is_wave3 = self.semantics_version == SEMANTICS_VERSION_WAVE3_SUPERVISION
        body: dict[str, Any] = {
            "autonomy": self.spec.autonomy,
            "auto_resume_metered_observe_only": (
                self.spec.restart_policy.auto_resume_metered_observe_only
            ),
            "excerpt_disclosure": self.spec.excerpt_disclosure.mode,
            "is_metered": self.is_metered,
            "limits": self.spec.limits.to_canonical_dict(include_wave3=is_wave3),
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
        if is_wave3:
            body["allowed_orchestrator_signals"] = list(self.spec.allowed_orchestrator_signals)
            body["calibration"] = self.spec.calibration.to_canonical_dict()
            body["templates_digest"] = self.templates_digest
        return body

    def to_lock_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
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
        if self.semantics_version == SEMANTICS_VERSION_WAVE3_SUPERVISION:
            out["templates_digest"] = self.templates_digest
        return out

    def build_lease_request(
        self,
        *,
        run_id: str,
        instance_name: str,
        owner_principal: str,
        owner_role: OwnerRoleLiteral,
        requested_ttl_us: int,
        target_scope: EffectiveTargetScope | None = None,
        orchestrator_target: OrchestratorTarget | None = None,
    ) -> WorkflowRunLeaseRequest:
        validate_opaque_id(run_id, label="run_id")
        scope = (
            self.spec.scope
            if target_scope is None
            else _validate_target_scope_override(self.spec.scope, target_scope)
        )
        validated_orch = _validate_orchestrator_target_for_autonomy(
            self.spec.autonomy, orchestrator_target
        )
        raw_params: dict[str, Any] = {
            "schema": SUPERVISION_RUN_PARAMS_SCHEMA,
            "target_selector": scope.target_selector,
            "bound_targets": list(scope.bound_targets),
            "allow_remote_workers": scope.allow_remote_workers,
            "auto_resume_metered_observe_only": (
                self.spec.restart_policy.auto_resume_metered_observe_only
            ),
        }
        if validated_orch is not None:
            raw_params["orchestrator_target"] = validated_orch.to_canonical_dict()
        params = validate_supervision_run_parameters(raw_params)
        is_wave3 = self.semantics_version == SEMANTICS_VERSION_WAVE3_SUPERVISION
        nudge_caps_json = (
            canonical_json_str(self.spec.limits.to_nudge_caps_dict())
            if is_wave3
            else '{"max_total":0}'
        )
        wake_caps_json = (
            canonical_json_str(self.spec.limits.to_orchestrator_wake_caps_dict())
            if is_wave3
            else '{"max_per_hour":0,"max_total":0,"min_interval_s":0}'
        )
        summary = (
            self.render_display_summary(orchestrator_target=validated_orch)
            if is_wave3
            else self.display_summary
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
            allowed_orchestrator_signals=frozenset(self.spec.allowed_orchestrator_signals),
            nudge_caps_json=nudge_caps_json,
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
            display_summary=summary,
            templates_digest=self.templates_digest if is_wave3 else None,
            orchestrator_wake_caps_json=wake_caps_json,
            orchestrator_target=validated_orch,
            orchestrator_wake_excerpt_disclosure=(
                "orchestrator_wake" in self.spec.excerpt_disclosure.permitted_uses
            ),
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


def _validate_orchestrator_target_dict(raw: object) -> dict[str, str]:
    if not isinstance(raw, Mapping) or set(raw.keys()) != {
        "orchestrator_addr",
        "orchestrator_incarnation_id",
    }:
        raise WorkflowSchemaError(
            "INVALID_ORCHESTRATOR_TARGET",
            "orchestrator_target must have exact keys orchestrator_addr and orchestrator_incarnation_id",
        )
    addr = raw["orchestrator_addr"]
    if type(addr) is not str or _ORCH_ADDR_RE.fullmatch(addr) is None:
        raise WorkflowSchemaError(
            "INVALID_ORCHESTRATOR_TARGET", f"Invalid orchestrator_addr: {addr!r}"
        )
    inc = validate_opaque_id(
        raw["orchestrator_incarnation_id"], label="orchestrator_incarnation_id"
    )
    return {"orchestrator_addr": addr, "orchestrator_incarnation_id": inc}


def _validate_orchestrator_target_for_autonomy(
    autonomy: SupervisionAutonomy, target: OrchestratorTarget | None
) -> OrchestratorTarget | None:
    if autonomy != "orchestrator_signal":
        if target is not None:
            raise WorkflowPolicyError(
                "UNEXPECTED_ORCHESTRATOR_TARGET",
                f"orchestrator_target is forbidden when autonomy={autonomy!r}",
            )
        return None
    if target is None:
        raise WorkflowPolicyError(
            "MISSING_ORCHESTRATOR_TARGET",
            "autonomy='orchestrator_signal' requires a pinned orchestrator_target",
        )
    d = _validate_orchestrator_target_dict(target.to_canonical_dict())
    return OrchestratorTarget(
        orchestrator_addr=d["orchestrator_addr"],
        orchestrator_incarnation_id=d["orchestrator_incarnation_id"],
    )


def validate_supervision_run_parameters(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Validate closed supervision_run_parameters@1 schema (optional Wave 3A orchestrator_target)."""
    if not isinstance(raw, Mapping):
        raise WorkflowSchemaError(
            "INVALID_RUN_PARAMETERS",
            "Supervision run parameters must match closed supervision_run_parameters@1 keys",
        )
    keys = set(raw.keys())
    if keys != _RUN_PARAM_KEYS and keys != (_RUN_PARAM_KEYS | {"orchestrator_target"}):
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
    out: dict[str, Any] = {
        "allow_remote_workers": allow_remote,
        "auto_resume_metered_observe_only": auto_resume,
        "bound_targets": bound_list,
        "schema": SUPERVISION_RUN_PARAMS_SCHEMA,
        "target_selector": selector,
    }
    if "orchestrator_target" in raw:
        out["orchestrator_target"] = _validate_orchestrator_target_dict(raw["orchestrator_target"])
    return out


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
    autonomy: SupervisionAutonomy,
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
    if "orchestrator_wake" in uses_raw and autonomy != "orchestrator_signal":
        raise WorkflowPolicyError(
            ERR_EXCERPT_DISCLOSURE_FORBIDDEN,
            "excerpt_disclosure permitted_uses='orchestrator_wake' is only allowed with autonomy='orchestrator_signal'",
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
    raw: object,
    *,
    configured_routes: frozenset[str],
    autonomy: SupervisionAutonomy = "observe_only",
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
        autonomy=autonomy,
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


def _parse_wave3_nudge_limits(
    raw: Mapping[str, Any], *, autonomy: SupervisionAutonomy
) -> tuple[int, int, int, int, bool, int, int]:
    max_total = require_strict_int(
        raw.get("max_total_nudges_per_run", 0), label="limits.max_total_nudges_per_run", min_value=0, max_value=200
    )
    max_per_hour = require_strict_int(
        raw.get("max_nudges_per_target_per_hour", 0),
        label="limits.max_nudges_per_target_per_hour",
        min_value=0,
        max_value=12,
    )
    min_interval = require_strict_int(
        raw.get("min_nudge_interval_s", 0), label="limits.min_nudge_interval_s", min_value=0, max_value=3600
    )
    max_per_incident = require_strict_int(
        raw.get("max_nudges_per_incident", 3 if max_total > 0 else 0),
        label="limits.max_nudges_per_incident",
        min_value=0,
        max_value=6,
    )
    defer_human = require_strict_bool(
        raw.get("defer_nudge_during_human_lease", max_total > 0),
        label="limits.defer_nudge_during_human_lease",
    )
    default_grace = 0 if autonomy == "observe_only" else 60
    release_grace = require_strict_int(
        raw.get("human_lease_release_grace_s", default_grace),
        label="limits.human_lease_release_grace_s",
        min_value=0,
        max_value=600,
    )
    max_suspend = require_strict_int(
        raw.get("max_human_lease_suspend_s", 3600),
        label="limits.max_human_lease_suspend_s",
        min_value=300,
        max_value=14400,
    )
    _validate_wave3_nudge_limit_invariants(
        autonomy=autonomy,
        max_total=max_total,
        max_per_hour=max_per_hour,
        min_interval=min_interval,
        max_per_incident=max_per_incident,
        defer_human=defer_human,
        release_grace=release_grace,
    )
    return (
        max_per_hour,
        min_interval,
        max_total,
        max_per_incident,
        defer_human,
        release_grace,
        max_suspend,
    )


def _validate_wave3_nudge_limit_invariants(
    *,
    autonomy: SupervisionAutonomy,
    max_total: int,
    max_per_hour: int,
    min_interval: int,
    max_per_incident: int,
    defer_human: bool,
    release_grace: int,
) -> None:
    if autonomy == "observe_only":
        if any((max_total, max_per_hour, min_interval, max_per_incident, release_grace)) or defer_human:
            raise WorkflowSchemaError(
                "INVALID_LIMITS", "observe_only supervision forbids non-zero nudge/grace limits"
            )
        return
    if release_grace < 30:
        raise WorkflowSchemaError(
            "INVALID_LIMITS", "human_lease_release_grace_s must be in 30..600 for Wave 3A supervision"
        )
    if autonomy == "nudge_bounded" and max_total < 1:
        raise WorkflowSchemaError(
            "INVALID_LIMITS", "nudge_bounded requires max_total_nudges_per_run >= 1"
        )
    if max_total == 0:
        if any((max_per_hour, min_interval, max_per_incident)) or defer_human:
            raise WorkflowSchemaError(
                "INVALID_LIMITS", "Disabled nudging requires all nudge limits to be 0/false"
            )
        return
    if not (1 <= max_per_hour <= 12 and 60 <= min_interval <= 3600 and 1 <= max_per_incident <= 6):
        raise WorkflowSchemaError(
            "INVALID_LIMITS",
            "Enabled nudging requires max_nudges_per_target_per_hour in 1..12, min_nudge_interval_s in 60..3600, max_nudges_per_incident in 1..6",
        )
    if not defer_human:
        raise WorkflowPolicyError(
            "HUMAN_LEASE_DEFERRAL_REQUIRED",
            "defer_nudge_during_human_lease must be true when nudging is enabled",
        )


def _parse_wave3_wake_limits(
    raw: Mapping[str, Any], *, autonomy: SupervisionAutonomy
) -> tuple[int, int, int]:
    max_per_hour = require_strict_int(
        raw.get("max_orchestrator_wakes_per_hour", 0),
        label="limits.max_orchestrator_wakes_per_hour",
        min_value=0,
        max_value=30,
    )
    max_total = require_strict_int(
        raw.get("max_total_orchestrator_wakes_per_run", 0),
        label="limits.max_total_orchestrator_wakes_per_run",
        min_value=0,
        max_value=100,
    )
    min_interval = require_strict_int(
        raw.get("min_orchestrator_wake_interval_s", 0),
        label="limits.min_orchestrator_wake_interval_s",
        min_value=0,
        max_value=3600,
    )
    if autonomy != "orchestrator_signal":
        if any((max_per_hour, max_total, min_interval)):
            raise WorkflowSchemaError(
                "INVALID_LIMITS",
                "orchestrator wake limits are allowed only when autonomy='orchestrator_signal'",
            )
        return 0, 0, 0
    if not (1 <= max_per_hour <= 30 and 1 <= max_total <= 100 and 60 <= min_interval <= 3600):
        raise WorkflowSchemaError(
            "INVALID_LIMITS",
            "orchestrator_signal requires max_orchestrator_wakes_per_hour in 1..30, max_total_orchestrator_wakes_per_run in 1..100, min_orchestrator_wake_interval_s in 60..3600",
        )
    return max_per_hour, max_total, min_interval


def _parse_limits(
    raw: object, *, autonomy: SupervisionAutonomy = "observe_only"
) -> SupervisionLimits:
    if raw is None and autonomy == "observe_only":
        return SupervisionLimits()
    if raw is None:
        raw_map: Mapping[str, Any] = {}
    elif isinstance(raw, Mapping):
        raw_map = raw
    else:
        raise WorkflowSchemaError("INVALID_SCHEMA", "[limits] must be a table")
    _check_closed_keys(raw_map, allowed=_LIMITS_KEYS, section="limits")
    fleet_max = require_strict_int(
        raw_map.get("fleet_max_checks_per_hour", 24),
        label="limits.fleet_max_checks_per_hour",
        min_value=4,
        max_value=10000,
    )
    audit_checks = require_strict_int(
        raw_map.get("fleet_audit_checks_per_hour", max(1, math.ceil(0.25 * fleet_max))),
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
    (
        nudge_per_hr,
        nudge_interval,
        nudge_total,
        nudge_incident,
        defer_human,
        release_grace,
        max_suspend,
    ) = _parse_wave3_nudge_limits(raw_map, autonomy=autonomy)
    wake_per_hr, wake_total, wake_interval = _parse_wave3_wake_limits(
        raw_map, autonomy=autonomy
    )
    return SupervisionLimits(
        tick_interval_s=require_strict_int(
            raw_map.get("tick_interval_s", 30), label="limits.tick_interval_s", min_value=5, max_value=3600
        ),
        throttle_period_s=require_strict_int(
            raw_map.get("throttle_period_s", 300),
            label="limits.throttle_period_s",
            min_value=30,
            max_value=86400,
        ),
        wake_grace_after_host_sleep_s=require_strict_int(
            raw_map.get("wake_grace_after_host_sleep_s", 120),
            label="limits.wake_grace_after_host_sleep_s",
            min_value=0,
            max_value=3600,
        ),
        max_open_inbox_items=require_strict_int(
            raw_map.get("max_open_inbox_items", 16),
            label="limits.max_open_inbox_items",
            min_value=1,
            max_value=256,
        ),
        max_decisions_calls_per_hour=require_strict_int(
            raw_map.get("max_decisions_calls_per_hour", 120),
            label="limits.max_decisions_calls_per_hour",
            min_value=1,
            max_value=100000,
        ),
        max_decisions_spend_microusd=require_strict_int(
            raw_map.get("max_decisions_spend_microusd", 0),
            label="limits.max_decisions_spend_microusd",
            min_value=0,
        ),
        fleet_max_concurrent_checks=require_strict_int(
            raw_map.get("fleet_max_concurrent_checks", 4),
            label="limits.fleet_max_concurrent_checks",
            min_value=1,
            max_value=64,
        ),
        fleet_max_checks_per_hour=fleet_max,
        fleet_audit_checks_per_hour=audit_checks,
        max_blind_check_spend_microusd=require_strict_int(
            raw_map.get("max_blind_check_spend_microusd", 0),
            label="limits.max_blind_check_spend_microusd",
            min_value=0,
        ),
        max_nudges_per_target_per_hour=nudge_per_hr,
        min_nudge_interval_s=nudge_interval,
        max_total_nudges_per_run=nudge_total,
        max_nudges_per_incident=nudge_incident,
        defer_nudge_during_human_lease=defer_human,
        human_lease_release_grace_s=release_grace,
        max_human_lease_suspend_s=max_suspend,
        max_orchestrator_wakes_per_hour=wake_per_hr,
        max_total_orchestrator_wakes_per_run=wake_total,
        min_orchestrator_wake_interval_s=wake_interval,
    )


def _validate_template_text(key: str, val: object) -> str:
    if not isinstance(val, str) or type(val) is not str or not (1 <= len(val.encode("utf-8")) <= 1024):
        raise WorkflowSchemaError(
            "INVALID_TEMPLATE", f"templates.{key} must be a non-empty str <= 1024 bytes"
        )
    text: str = val
    if text != text.strip() or any(not (0x20 <= ord(ch) <= 0x7E) for ch in text):
        raise WorkflowSchemaError(
            "INVALID_TEMPLATE",
            f"templates.{key} must be printable ASCII (0x20..0x7E) without leading/trailing whitespace",
        )
    if "{" in text or "}" in text or text.startswith("[") or _FORBIDDEN_TEMPLATE_SUBSTR_RE.search(text):
        raise WorkflowSchemaError(
            "INVALID_TEMPLATE",
            f"templates.{key} must not contain braces, leading '[', or '<oc-'/'</oc-' substrings",
        )
    return text


def _parse_templates(
    raw: object,
    *,
    autonomy: SupervisionAutonomy,
    max_total_nudges_per_run: int,
    allowed_template_ids: tuple[str, ...],
) -> dict[str, str]:
    if raw is None:
        templates_raw: Mapping[str, Any] = {}
    elif isinstance(raw, Mapping):
        templates_raw = raw
    else:
        raise WorkflowSchemaError("INVALID_TEMPLATE", "[templates] must be a table")
    if len(templates_raw) > 16:
        raise WorkflowSchemaError("INVALID_TEMPLATE", "[templates] exceeds max 16 entries")
    cleaned: dict[str, str] = {}
    for k, v in templates_raw.items():
        if type(k) is not str or TEMPLATE_KEY_RE.fullmatch(k) is None:
            raise WorkflowSchemaError("INVALID_TEMPLATE", f"Invalid template key: {k!r}")
        cleaned[k] = _validate_template_text(k, v)
    if autonomy == "observe_only" or max_total_nudges_per_run == 0:
        if cleaned:
            raise WorkflowSchemaError(
                "INVALID_TEMPLATE", "[templates] must be empty when nudging is disabled"
            )
        return {}
    if not allowed_template_ids or set(cleaned.keys()) != set(allowed_template_ids):
        raise WorkflowSchemaError(
            "INVALID_TEMPLATE",
            "[templates] keys must exactly match non-empty blind_check.allowed_template_ids",
        )
    return {k: cleaned[k] for k in sorted(cleaned)}


def _parse_orchestrator_signals(
    raw: object,
    *,
    autonomy: SupervisionAutonomy,
    allowed_reason_codes: tuple[str, ...],
) -> tuple[str, ...]:
    if raw is None:
        signals_raw: list[Any] = []
    elif isinstance(raw, Mapping):
        _check_closed_keys(raw, allowed=_ORCHESTRATOR_SIGNALS_KEYS, section="supervision.orchestrator_signals")
        val = raw.get("allowed_orchestrator_signals", [])
        if type(val) is not list:
            raise WorkflowSchemaError("INVALID_SCHEMA", "allowed_orchestrator_signals must be a list")
        signals_raw = val
    else:
        raise WorkflowSchemaError("INVALID_SCHEMA", "[supervision.orchestrator_signals] must be a table")
    if autonomy != "orchestrator_signal":
        if signals_raw:
            raise WorkflowSchemaError(
                "INVALID_SCHEMA",
                "allowed_orchestrator_signals is only allowed when autonomy='orchestrator_signal'",
            )
        return ()
    if not signals_raw or any(type(s) is not str or s not in VALID_ORCHESTRATOR_SIGNALS for s in signals_raw):
        raise WorkflowSchemaError(
            "INVALID_SCHEMA",
            "orchestrator_signal requires non-empty allowed_orchestrator_signals from closed vocabulary",
        )
    signals = tuple(sorted(set(signals_raw)))
    if not set(allowed_reason_codes).issubset(signals):
        raise WorkflowSchemaError(
            "INVALID_SCHEMA",
            "blind_check.allowed_reason_codes must be a subset of allowed_orchestrator_signals",
        )
    return signals


def _parse_calibration_config(raw: object) -> CalibrationDriftConfig:
    if raw is None:
        return CalibrationDriftConfig()
    if not isinstance(raw, Mapping):
        raise WorkflowSchemaError("INVALID_SCHEMA", "[supervision.calibration] must be a table")
    _check_closed_keys(raw, allowed=_CALIBRATION_KEYS, section="supervision.calibration")
    return CalibrationDriftConfig(
        min_calibration_samples=require_strict_int(
            raw.get("min_calibration_samples", 10),
            label="calibration.min_calibration_samples",
            min_value=5,
            max_value=500,
        ),
        fp_drift_warn_threshold=_require_strict_float(
            raw.get("fp_drift_warn_threshold", 0.25),
            label="calibration.fp_drift_warn_threshold",
            min_value=0.05,
            max_value=0.95,
        ),
        fn_drift_warn_count_24h=require_strict_int(
            raw.get("fn_drift_warn_count_24h", 2),
            label="calibration.fn_drift_warn_count_24h",
            min_value=1,
            max_value=50,
        ),
        fn_hat_rate_warn_threshold=_require_strict_float(
            raw.get("fn_hat_rate_warn_threshold", 0.20),
            label="calibration.fn_hat_rate_warn_threshold",
            min_value=0.05,
            max_value=0.95,
        ),
        fn_hat_warn_count_24h=_require_strict_float(
            raw.get("fn_hat_warn_count_24h", 4.0),
            label="calibration.fn_hat_warn_count_24h",
            min_value=1.0,
            max_value=100.0,
        ),
        drift_alert_cooldown_s=require_strict_int(
            raw.get("drift_alert_cooldown_s", 3600),
            label="calibration.drift_alert_cooldown_s",
            min_value=300,
            max_value=86400,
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


def _parse_restart_policy(raw_restart: Any, *, autonomy: SupervisionAutonomy) -> SupervisionRestartPolicy:
    if not isinstance(raw_restart, Mapping):
        raise WorkflowSchemaError("INVALID_SCHEMA", "[restart] must be a table")
    _check_closed_keys(raw_restart, allowed=_RESTART_KEYS, section="restart")
    policy = SupervisionRestartPolicy(
        auto_resume_metered_observe_only=require_strict_bool(
            raw_restart.get("auto_resume_metered_observe_only", False),
            label="restart.auto_resume_metered_observe_only",
        )
    )
    if autonomy != "observe_only" and policy.auto_resume_metered_observe_only:
        raise WorkflowPolicyError(
            "AUTO_RESUME_FORBIDDEN",
            f"autonomy={autonomy!r} must set restart.auto_resume_metered_observe_only=false",
        )
    return policy


def _validate_canary_disclosure_parity(
    disclosure: ExcerptDisclosurePolicy,
    system1: System1Spec,
) -> None:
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
    if autonomy not in VALID_SUPERVISION_AUTONOMIES:
        raise WorkflowPolicyError(
            "INVALID_AUTONOMY",
            f"Unsupported supervision autonomy: {autonomy!r}",
        )
    autonomy_lit: SupervisionAutonomy = autonomy  # type: ignore[assignment]
    description = _require_str(raw.get("description"), label="description", max_bytes=1024)
    skill = _validate_skill_relpath(
        _require_str(raw.get("orchestrator_skill"), label="orchestrator_skill", max_bytes=256)
    )
    scope = _parse_scope(raw.get("scope"))
    limits = _parse_limits(raw.get("limits"), autonomy=autonomy_lit)
    restart_policy = _parse_restart_policy(raw.get("restart", {}), autonomy=autonomy_lit)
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
        raw_sup.get("excerpt_disclosure"),
        configured_routes=configured_routes,
        autonomy=autonomy_lit,
    )
    _validate_canary_disclosure_parity(disclosure, system1)
    tier0 = _parse_tier0(raw_sup.get("tier0"))
    templates = _parse_templates(
        raw.get("templates"),
        autonomy=autonomy_lit,
        max_total_nudges_per_run=limits.max_total_nudges_per_run,
        allowed_template_ids=blind_check.allowed_template_ids,
    )
    orch_signals = _parse_orchestrator_signals(
        raw_sup.get("orchestrator_signals"),
        autonomy=autonomy_lit,
        allowed_reason_codes=blind_check.allowed_reason_codes,
    )
    calibration = _parse_calibration_config(raw_sup.get("calibration"))
    is_wave3 = autonomy_lit != "observe_only"
    canonical_spec: dict[str, Any] = {
        "autonomy": autonomy_lit,
        "blind_check": blind_check.to_canonical_dict(),
        "blind_check_pool": blind_check.route_pool.to_canonical_dict(),
        "description": description,
        "excerpt_disclosure": disclosure.to_canonical_dict(),
        "limits": limits.to_canonical_dict(include_wave3=is_wave3),
        "mode": "supervision",
        "orchestrator_skill": skill,
        "restart": restart_policy.to_canonical_dict(),
        "scope": scope.to_canonical_dict(),
        "system1": system1.to_rubric_dict(),
        "system1_pool": system1.route_pool.to_canonical_dict(),
        "tier0": tier0.to_canonical_dict(),
        "workflow_id": workflow_id,
    }
    if is_wave3:
        canonical_spec["allowed_orchestrator_signals"] = list(orch_signals)
        canonical_spec["calibration"] = calibration.to_canonical_dict()
        canonical_spec["templates"] = templates
    elif "calibration" in raw_sup:
        canonical_spec["calibration"] = calibration.to_canonical_dict()
    return ParsedSupervisionSpec(
        workflow_id=workflow_id,
        description=description,
        autonomy=autonomy_lit,
        orchestrator_skill=skill,
        scope=scope,
        limits=limits,
        restart_policy=restart_policy,
        excerpt_disclosure=disclosure,
        tier0=tier0,
        system1=system1,
        blind_check=blind_check,
        spec_digest=domain_sha256(SPEC_DIGEST_DOMAIN, canonical_spec),
        templates=templates,
        allowed_orchestrator_signals=orch_signals,
        calibration=calibration,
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


def build_blind_check_tools(bc: BlindCheckSpec) -> list[dict[str, Any]]:
    """Build the closed 4-tool schema list shared by compile-time bounds and blind-check dispatch."""
    return [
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


def _compiled_blind_check_worst_case_bytes(spec: ParsedSupervisionSpec, route_id: str) -> int:
    bc = spec.blind_check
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
        "tools": build_blind_check_tools(bc),
        "trusted_metrics": _worst_case_metrics_placeholder(),
    }
    return len(canonical_json_bytes(body))


def _render_supervision_display_summary(
    spec: ParsedSupervisionSpec,
    *,
    route_kind: Literal["synthetic", "live"],
    is_metered: bool,
    templates_digest: str = "",
    orchestrator_target: OrchestratorTarget | None = None,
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
    if spec.autonomy != "observe_only":
        _append_wave3_display_lines(
            lines,
            spec,
            templates_digest=templates_digest,
            orchestrator_target=orchestrator_target,
        )
    elif is_metered and spec.restart_policy.auto_resume_metered_observe_only:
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


def _append_wave3_display_lines(
    lines: list[str],
    spec: ParsedSupervisionSpec,
    *,
    templates_digest: str,
    orchestrator_target: OrchestratorTarget | None,
) -> None:
    lim = spec.limits
    orch_wake_disclosed = "orchestrator_wake" in spec.excerpt_disclosure.permitted_uses
    lines.append(
        (
            f"nudge_caps: max_total={lim.max_total_nudges_per_run} "
            f"max_per_target_per_hour={lim.max_nudges_per_target_per_hour} "
            f"min_interval_s={lim.min_nudge_interval_s} "
            f"max_per_incident={lim.max_nudges_per_incident} "
            f"defer_during_human_lease={'true' if lim.defer_nudge_during_human_lease else 'false'} "
            f"human_lease_release_grace_s={lim.human_lease_release_grace_s}"
        )
    )
    lines.append(
        (
            f"orchestrator_wake: max_total={lim.max_total_orchestrator_wakes_per_run} "
            f"max_per_hour={lim.max_orchestrator_wakes_per_hour} "
            f"min_interval_s={lim.min_orchestrator_wake_interval_s} "
            f"signals={canonical_json_str(list(spec.allowed_orchestrator_signals))} "
            f"excerpt_disclosure={'true' if orch_wake_disclosed else 'false'}"
        )
    )
    target_str = (
        f"{orchestrator_target.orchestrator_addr}@{orchestrator_target.orchestrator_incarnation_id}"
        if orchestrator_target is not None
        else "none"
    )
    lines.append(
        f"wave3_pins: orchestrator_target={target_str} templates_digest={templates_digest} "
        "auto_resume=false"
    )


def _min_live_route_unit_cost(
    catalog_entries: Sequence[ModelCatalogEntry],
    *,
    worst_case_bytes_fn: Callable[[str], int],
    max_output_tokens: int,
) -> int:
    costs = [
        max(
            1,
            c.estimated_unit_cost_microusd,
            compute_token_cost_microusd(
                c,
                input_tokens=worst_case_bytes_fn(c.route_id),
                output_tokens=max_output_tokens,
            ),
        )
        for c in catalog_entries
        if c.egress_kind != "local_offline"
    ]
    return min(costs) if costs else 0


def _compute_compiled_effects(
    spec: ParsedSupervisionSpec,
    *,
    has_live_s1: bool,
    has_live_bc: bool,
) -> tuple[set[str], str]:
    effects: set[str] = set(OBSERVE_ONLY_ALLOWED_EFFECTS)
    effects.add("call_decisions_model" if has_live_s1 else "call_local_decisions_offline")
    effects.add("call_blind_check_model" if has_live_bc else "call_local_synthetic_verifier")
    is_wave3 = spec.autonomy != "observe_only"
    if is_wave3 and spec.limits.max_total_nudges_per_run > 0:
        effects.add("nudge_lane")
    if spec.autonomy == "orchestrator_signal":
        effects.add("wake_orchestrator")
    semantics_version = (
        SEMANTICS_VERSION_WAVE3_SUPERVISION if is_wave3 else SEMANTICS_VERSION_WAVE2_SUPERVISION
    )
    return effects, semantics_version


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
    min_decisions_unit_cost = _min_live_route_unit_cost(
        s1_catalog,
        worst_case_bytes_fn=lambda rid: _compiled_system1_worst_case_bytes(spec, rid),
        max_output_tokens=spec.system1.max_output_tokens,
    )
    min_blind_check_unit_cost = _min_live_route_unit_cost(
        bc_catalog,
        worst_case_bytes_fn=lambda rid: _compiled_blind_check_worst_case_bytes(spec, rid),
        max_output_tokens=spec.blind_check.max_output_tokens,
    )
    if has_live_s1 and spec.limits.max_decisions_spend_microusd < min_decisions_unit_cost:
        raise WorkflowPolicyError(
            "INVALID_SPEND_CAP",
            f"Live decisions route requires max_decisions_spend_microusd >= {min_decisions_unit_cost}",
        )
    if has_live_bc and spec.limits.max_blind_check_spend_microusd < min_blind_check_unit_cost:
        raise WorkflowPolicyError(
            "INVALID_SPEND_CAP",
            f"Live blind_check route requires max_blind_check_spend_microusd >= {min_blind_check_unit_cost}",
        )
    is_metered = (
        spec.limits.max_decisions_spend_microusd > 0
        or spec.limits.max_blind_check_spend_microusd > 0
        or has_live_s1
        or has_live_bc
    )
    is_wave3 = spec.autonomy != "observe_only"
    effects, semantics_version = _compute_compiled_effects(
        spec, has_live_s1=has_live_s1, has_live_bc=has_live_bc
    )

    skill_sha256 = hashlib.sha256(skill_bytes).hexdigest()
    candidate_rubric_digest = domain_sha256(RUBRIC_DIGEST_DOMAIN, spec.system1.to_rubric_dict())
    templates_dict = dict(sorted(spec.templates.items())) if spec.templates else {}
    templates_digest = domain_sha256(TEMPLATES_DIGEST_DOMAIN, templates_dict)
    route_pools_digest = domain_sha256(
        ROUTE_POOLS_DIGEST_DOMAIN,
        {
            "health_verifier": spec.blind_check.route_pool.to_canonical_dict(model_catalog),
            "health_watch_system1": spec.system1.route_pool.to_canonical_dict(model_catalog),
        },
    )
    policy_payload: dict[str, Any] = {
        "blind_check": spec.blind_check.to_canonical_dict(),
        "candidate_rubric_digest": candidate_rubric_digest,
        "excerpt_disclosure": spec.excerpt_disclosure.to_canonical_dict(),
        "restart_policy": spec.restart_policy.to_canonical_dict(),
        "route_pools_digest": route_pools_digest,
        "tier0": spec.tier0.to_canonical_dict(),
    }
    if is_wave3:
        policy_payload["allowed_orchestrator_signals"] = list(spec.allowed_orchestrator_signals)
        policy_payload["calibration"] = spec.calibration.to_canonical_dict()
        policy_payload["templates_digest"] = templates_digest
    supervision_policy_digest = domain_sha256(SUPERVISION_POLICY_DIGEST_DOMAIN, policy_payload)
    limits_digest = domain_sha256(
        "oc-workflow:supervision-limits:v1:",
        spec.limits.to_canonical_dict(include_wave3=is_wave3),
    )
    route_kind: Literal["synthetic", "live"] = "live" if (has_live_s1 or has_live_bc) else "synthetic"
    plan_body: dict[str, Any] = {
        "autonomy": spec.autonomy,
        "auto_resume_metered_observe_only": (
            spec.restart_policy.auto_resume_metered_observe_only
        ),
        "excerpt_disclosure": spec.excerpt_disclosure.mode,
        "is_metered": is_metered,
        "limits": spec.limits.to_canonical_dict(include_wave3=is_wave3),
        "limits_digest": limits_digest,
        "min_blind_check_unit_cost_microusd": min_blind_check_unit_cost,
        "min_decisions_unit_cost_microusd": min_decisions_unit_cost,
        "reachable_effects": sorted(effects),
        "route_kind": route_kind,
        "scope": spec.scope.to_canonical_dict(),
        "semantics_version": semantics_version,
        "skill_sha256": skill_sha256,
        "spec_digest": spec.spec_digest,
        "supervision_policy_digest": supervision_policy_digest,
        "workflow_id": spec.workflow_id,
    }
    if is_wave3:
        plan_body["allowed_orchestrator_signals"] = list(spec.allowed_orchestrator_signals)
        plan_body["calibration"] = spec.calibration.to_canonical_dict()
        plan_body["templates_digest"] = templates_digest
    plan_digest = domain_sha256(PLAN_DIGEST_DOMAIN, plan_body)
    display_summary = _render_supervision_display_summary(
        spec,
        route_kind=route_kind,
        is_metered=is_metered,
        templates_digest=templates_digest,
    )
    return CompiledSupervisionPlan(
        spec=spec,
        workflow_id=spec.workflow_id,
        semantics_version=semantics_version,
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
        templates_digest=templates_digest,
    )


def get_templates_read_model(plan: CompiledSupervisionPlan) -> dict[str, Any]:
    """Host-trusted read model exposing complete static template text verified against templates_digest."""
    templates = dict(sorted(plan.spec.templates.items())) if plan.spec.templates else {}
    computed = domain_sha256(TEMPLATES_DIGEST_DOMAIN, templates)
    return {
        "workflow_id": plan.workflow_id,
        "templates": templates,
        "templates_digest": computed,
    }


def extract_outbound_rubric_params(plan_or_spec: CompiledSupervisionPlan | ParsedSupervisionSpec) -> dict[str, Any]:
    """Return the closed 8-key outbound System-1 rubric parameters covered by candidate_rubric_digest."""
    spec = plan_or_spec.spec if isinstance(plan_or_spec, CompiledSupervisionPlan) else plan_or_spec
    return spec.system1.to_rubric_dict()


def compute_rubric_digest_from_outbound_params(params: Mapping[str, Any]) -> str:
    """Compute candidate_rubric_digest from exact closed 8-key outbound System-1 rubric parameters."""
    return domain_sha256(RUBRIC_DIGEST_DOMAIN, dict(params))


def compute_supervision_security_delta(
    old_plan: CompiledSupervisionPlan, new_plan: CompiledSupervisionPlan
) -> tuple[str, ...]:
    """Compute sorted Tier-A security_delta trigger names between two compiled supervision plans."""
    deltas: list[str] = []
    if not hmac.compare_digest(old_plan.templates_digest, new_plan.templates_digest):
        deltas.append("workflow_template_changed")
    if not hmac.compare_digest(old_plan.candidate_rubric_digest, new_plan.candidate_rubric_digest):
        deltas.append("workflow_rubric_or_predicate_changed")
    if (
        old_plan.spec.excerpt_disclosure.to_canonical_dict()
        != new_plan.spec.excerpt_disclosure.to_canonical_dict()
    ):
        deltas.append("workflow_excerpt_disclosure_changed")
    return tuple(sorted(deltas))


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
    if expected_semantics_version not in (
        SEMANTICS_VERSION_WAVE2_SUPERVISION,
        SEMANTICS_VERSION_WAVE3_SUPERVISION,
    ):
        return False
    expected_keys = (
        _SUPERVISION_LOCK_KEYS | {"templates_digest"}
        if expected_semantics_version == SEMANTICS_VERSION_WAVE3_SUPERVISION
        else _SUPERVISION_LOCK_KEYS
    )
    lock = _parse_supervision_lock_dict(plan_json_or_dict)
    if lock is None or set(lock.keys()) != expected_keys:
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
