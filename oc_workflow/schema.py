"""Closed Wave 1 workflow@1 TOML schema parser, graph validator, and spec digest."""

from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
import math
import tomllib
from typing import Any, Literal

from oc_workflow.canonical import (
    BUILTIN_ID_RE,
    FIELD_RE,
    SAFE_IDENT_RE,
    SPEC_DIGEST_DOMAIN,
    USER_ID_RE,
    check_no_control_or_bidi,
    domain_sha256,
    require_strict_bool,
    require_strict_int,
)
from oc_workflow.errors import (
    ERR_GATE_MISSING_NON_APPROVING_ACTION,
    ERR_OBSERVE_ONLY_EFFECT_FORBIDDEN,
    ERR_WAVE1_CONSTRUCT_UNSUPPORTED,
    ERR_WAVE1_LIVE_ROUTE_FORBIDDEN,
    ERR_WAVE1_MODE_UNSUPPORTED,
    ERR_WAVE1_N2_LIMIT_FORBIDDEN,
    ERR_WAVE1_PREDICATE_FORBIDDEN,
    ERR_WAVE1_STATE_SHAPE_UNSUPPORTED,
    ERR_WAVE1_SUPERVISION_UNSUPPORTED,
    ERR_WAVE1_SURFACE_UNSUPPORTED,
    ERR_WAVE1_USER_WORKFLOW_UNSUPPORTED,
    WorkflowPolicyError,
    WorkflowSchemaError,
)
from oc_workflow.ports import (
    ALLOWED_WAVE1_COLUMNS,
    ALLOWED_WAVE1_METRICS,
    AutonomyMode,
    EffectiveTargetScope,
    MAX_STATES_PER_WORKFLOW,
    OBSERVE_ONLY_ALLOWED_EFFECTS,
    RouteKindLiteral,
)

MAX_TRANSITIONS_PER_WORKFLOW = 64
MIN_TICK_INTERVAL_S = 10
MAX_TICK_INTERVAL_S = 3600
MAX_DESCRIPTION_BYTES = 1024
MAX_SURFACE_TITLE_BYTES = 200
MAX_WIDGETS_PER_SURFACE = 16

TARGET_SELECTOR_ORDER: Mapping[str, int] = {
    "launched_targets": 0,
    "bound_targets": 1,
    "project_scope": 2,
    "all_running_sandboxes": 3,
}

ALLOWED_WAVE1_AUTONOMY = frozenset({"observe_only", "nudge_bounded", "orchestrator_signal"})
ALLOWED_WAVE1_SHAPES = frozenset({"deterministic", "ship_lane", "human_gate_async"})
ALLOWED_WAVE1_WIDGET_TYPES = frozenset(
    {
        "status_card",
        "metric_kpi",
        "kv_table",
        "lane_health_matrix",
        "timeline_log",
        "checklist_progress",
        "sparkline_series",
    }
)
ALLOWED_TERMINAL_ACTIONS = frozenset(
    {"terminal_complete", "terminal_reject", "terminal_fail", "terminal_cancel"}
)
ALLOWED_VERIFY_PROFILES = frozenset({"pytest_unit"})
ALLOWED_GATE_ACTIONS = frozenset({"approve", "request_changes", "reject"})
APPROVING_GATE_ACTIONS = frozenset({"approve", "mark_reviewed"})
NON_APPROVING_GATE_ACTIONS = frozenset({"request_changes", "reject"})
ALLOWED_GATE_TIMEOUT_POLICIES = frozenset({"escalate", "fail", "cancel"})

DETERMINISTIC_WHEN_VALUES = frozenset({"verify_passed", "verify_failed", "verify_probe_error"})
SHIP_LANE_WHEN_VALUES = frozenset(
    {"lane_completed", "lane_turn_limit", "lane_spawn_limit", "lane_error"}
)
GATE_ACTION_TO_WHEN: Mapping[str, str] = {
    "approve": "gate_approve",
    "request_changes": "gate_request_changes",
    "reject": "gate_reject",
}

N2_ZERO_INT_LIMIT_FIELDS = frozenset(
    {
        "max_decisions_calls_per_hour",
        "fleet_max_concurrent_checks",
        "fleet_max_checks_per_hour",
        "fleet_audit_checks_per_hour",
        "max_nudges_per_target_per_hour",
        "max_total_nudges_per_run",
    }
)
N2_ZERO_SPEND_LIMIT_FIELDS = frozenset(
    {
        "max_decisions_spend_usd",
        "max_blind_check_spend_usd",
    }
)
N2_ZERO_LIMIT_FIELDS = N2_ZERO_INT_LIMIT_FIELDS | N2_ZERO_SPEND_LIMIT_FIELDS

_TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "kind",
        "id",
        "mode",
        "description",
        "autonomy",
        "orchestrator_skill",
        "survives_restart",
        "scope",
        "limits",
        "supervision",
        "templates",
        "dashboard",
        "states",
        "transitions",
        "timers",
        "signal_handlers",
    }
)
_SCOPE_KEYS = frozenset({"target_selector", "bound_targets", "allow_remote_workers"})
_LIMITS_KEYS = (
    frozenset(
        {
            "tick_interval_s",
            "throttle_period_s",
            "min_nudge_interval_s",
            "max_open_inbox_items",
            "defer_nudge_during_human_lease",
            "wake_grace_after_host_sleep_s",
        }
    )
    | N2_ZERO_LIMIT_FIELDS
)
_DASHBOARD_KEYS = frozenset({"default_surface"})
_SURFACE_KEYS = frozenset({"title", "priority", "widgets"})
_WIDGET_KEYS = frozenset({"id", "type", "metrics", "columns", "chips"})
_DETERMINISTIC_KEYS = frozenset(
    {
        "name",
        "shape",
        "initial",
        "terminal",
        "effects",
        "action",
        "verify_profile",
        "timeout_s",
        "memory_mb",
        "pids_limit",
    }
)
_DETERMINISTIC_NON_TERMINAL_ONLY_KEYS = frozenset(
    {"verify_profile", "timeout_s", "memory_mb", "pids_limit"}
)
_SHIP_LANE_KEYS = frozenset(
    {
        "name",
        "shape",
        "initial",
        "terminal",
        "effects",
        "sandbox_profile",
        "implementor_route",
        "reviewer_route",
        "route_kind",
        "max_turns",
        "max_review_rounds",
        "max_spawns",
    }
)
_HUMAN_GATE_KEYS = frozenset(
    {
        "name",
        "shape",
        "initial",
        "terminal",
        "effects",
        "ttl_s",
        "on_timeout",
        "actions",
        "require_commit_pin",
    }
)
_TRANSITION_KEYS = frozenset({"src", "dst", "when", "max_iterations", "on_exhausted_dst"})


@dataclass(frozen=True, slots=True)
class LimitsSpecWave1:
    tick_interval_s: int = 15
    throttle_period_s: int = 60
    min_nudge_interval_s: int = 0
    max_open_inbox_items: int = 4
    defer_nudge_during_human_lease: bool = True
    wake_grace_after_host_sleep_s: int = 120
    max_decisions_calls_per_hour: int = 0
    max_decisions_spend_microusd: int = 0
    max_blind_check_spend_microusd: int = 0
    fleet_max_concurrent_checks: int = 0
    fleet_max_checks_per_hour: int = 0
    fleet_audit_checks_per_hour: int = 0
    max_nudges_per_target_per_hour: int = 0
    max_total_nudges_per_run: int = 0

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "defer_nudge_during_human_lease": self.defer_nudge_during_human_lease,
            "fleet_audit_checks_per_hour": self.fleet_audit_checks_per_hour,
            "fleet_max_checks_per_hour": self.fleet_max_checks_per_hour,
            "fleet_max_concurrent_checks": self.fleet_max_concurrent_checks,
            "max_blind_check_spend_microusd": self.max_blind_check_spend_microusd,
            "max_decisions_calls_per_hour": self.max_decisions_calls_per_hour,
            "max_decisions_spend_microusd": self.max_decisions_spend_microusd,
            "max_nudges_per_target_per_hour": self.max_nudges_per_target_per_hour,
            "max_open_inbox_items": self.max_open_inbox_items,
            "max_total_nudges_per_run": self.max_total_nudges_per_run,
            "min_nudge_interval_s": self.min_nudge_interval_s,
            "throttle_period_s": self.throttle_period_s,
            "tick_interval_s": self.tick_interval_s,
            "wake_grace_after_host_sleep_s": self.wake_grace_after_host_sleep_s,
        }


@dataclass(frozen=True, slots=True)
class WidgetSpecWave1:
    id: str
    widget_type: str
    metrics: tuple[str, ...] = ()
    columns: tuple[str, ...] = ()

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "columns": list(self.columns),
            "id": self.id,
            "metrics": list(self.metrics),
            "type": self.widget_type,
        }


@dataclass(frozen=True, slots=True)
class DashboardSurfaceSpecWave1:
    title: str
    priority: int
    widgets: tuple[WidgetSpecWave1, ...]

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "priority": self.priority,
            "title": self.title,
            "widgets": [w.to_canonical_dict() for w in self.widgets],
        }


@dataclass(frozen=True, slots=True)
class StateSpecWave1:
    name: str
    shape: Literal["deterministic", "ship_lane", "human_gate_async"]
    initial: bool
    terminal: bool
    effects: tuple[str, ...]
    action: str | None = None
    verify_profile: str | None = None
    timeout_s: int | None = None
    memory_mb: int | None = None
    pids_limit: int | None = None
    sandbox_profile: str | None = None
    implementor_route: str | None = None
    reviewer_route: str | None = None
    route_kind: RouteKindLiteral | None = None
    max_turns: int | None = None
    max_review_rounds: int | None = None
    max_spawns: int | None = None
    ttl_s: int | None = None
    on_timeout: Literal["escalate", "fail", "cancel"] | None = None
    actions: tuple[str, ...] = ()
    require_commit_pin: bool | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        base: dict[str, Any] = {
            "effects": list(self.effects),
            "initial": self.initial,
            "name": self.name,
            "shape": self.shape,
            "terminal": self.terminal,
        }
        if self.shape == "deterministic":
            base["action"] = self.action
            if not self.terminal:
                base["memory_mb"] = self.memory_mb
                base["pids_limit"] = self.pids_limit
                base["timeout_s"] = self.timeout_s
                base["verify_profile"] = self.verify_profile
            return base
        if self.shape == "ship_lane":
            base.update(
                {
                    "implementor_route": self.implementor_route,
                    "max_review_rounds": self.max_review_rounds,
                    "max_spawns": self.max_spawns,
                    "max_turns": self.max_turns,
                    "reviewer_route": self.reviewer_route,
                    "route_kind": self.route_kind,
                    "sandbox_profile": self.sandbox_profile,
                }
            )
            return base
        base.update(
            {
                "actions": list(self.actions),
                "on_timeout": self.on_timeout,
                "require_commit_pin": self.require_commit_pin,
                "ttl_s": self.ttl_s,
            }
        )
        return base


@dataclass(frozen=True, slots=True)
class TransitionSpecWave1:
    src: str
    dst: str
    when: str
    max_iterations: int | None = None
    on_exhausted_dst: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "dst": self.dst,
            "src": self.src,
            "when": self.when,
        }
        if self.max_iterations is not None:
            result["max_iterations"] = self.max_iterations
            result["on_exhausted_dst"] = self.on_exhausted_dst
        return result


@dataclass(frozen=True, slots=True)
class WorkflowSpecWave1:
    schema_version: str
    kind: str
    id: str
    id_namespace: str
    id_slug: str
    mode: Literal["statechart"]
    description: str
    autonomy: AutonomyMode
    orchestrator_skill: str
    skill_namespace: str
    skill_slug: str
    survives_restart: bool
    excerpt_disclosure: Literal["none"]
    scope: EffectiveTargetScope
    limits: LimitsSpecWave1
    dashboard_default_surface: DashboardSurfaceSpecWave1 | None
    states: tuple[StateSpecWave1, ...]
    transitions: tuple[TransitionSpecWave1, ...]
    reachable_effects: frozenset[str]
    spec_digest: str

    @property
    def skill_id(self) -> str:
        return self.orchestrator_skill

    @property
    def initial_state(self) -> StateSpecWave1:
        for state in self.states:
            if state.initial:
                return state
        raise WorkflowSchemaError("MISSING_INITIAL_STATE", "No initial state declared")

    @property
    def state_map(self) -> dict[str, StateSpecWave1]:
        return {state.name: state for state in self.states}

    def to_canonical_dict(self) -> dict[str, Any]:
        surface = (
            self.dashboard_default_surface.to_canonical_dict()
            if self.dashboard_default_surface is not None
            else None
        )
        return {
            "autonomy": self.autonomy,
            "dashboard_default_surface": surface,
            "description": self.description,
            "excerpt_disclosure": self.excerpt_disclosure,
            "id": self.id,
            "kind": self.kind,
            "limits": self.limits.to_canonical_dict(),
            "mode": self.mode,
            "orchestrator_skill": self.orchestrator_skill,
            "schema_version": self.schema_version,
            "scope": self.scope.to_canonical_dict(),
            "states": [s.to_canonical_dict() for s in self.states],
            "survives_restart": self.survives_restart,
            "transitions": [t.to_canonical_dict() for t in self.transitions],
        }


def _reject_unknown_keys(table: Mapping[str, Any], allowed: frozenset[str], label: str) -> None:
    extra = sorted(str(k) for k in set(table.keys()) - allowed)
    if extra:
        raise WorkflowSchemaError("UNKNOWN_KEY", f"{label} contains unknown keys: {extra}")


def _require_mapping(value: object, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise WorkflowSchemaError("INVALID_TABLE", f"{label} must be a table")
    return value


def _require_ident(value: object, *, pattern: Any, label: str) -> str:
    if type(value) is not str or pattern.fullmatch(value) is None:
        raise WorkflowSchemaError("INVALID_IDENTIFIER", f"Invalid {label}: {value!r}")
    return value


def _validate_builtin_origin(workflow_id: str, is_builtin: bool) -> tuple[str, str]:
    if type(is_builtin) is not bool or not is_builtin:
        raise WorkflowPolicyError(
            ERR_WAVE1_USER_WORKFLOW_UNSUPPORTED,
            f"Wave 1 only supports builtin/* workflows (got is_builtin={is_builtin!r} for {workflow_id!r})",
        )
    if type(workflow_id) is not str or BUILTIN_ID_RE.fullmatch(workflow_id) is None:
        raise WorkflowPolicyError(
            ERR_WAVE1_USER_WORKFLOW_UNSUPPORTED,
            f"Wave 1 requires builtin/<slug> workflow_id (got {workflow_id!r})",
        )
    namespace, slug = workflow_id.split("/", 1)
    return namespace, slug


_WORKFLOW_SCHEMA_VERSION = "workflow@1"


def _validate_schema_version_and_kind(raw: Mapping[str, Any]) -> tuple[str, str]:
    sv = raw.get("schema_version")
    kind = raw.get("kind")
    if sv == _WORKFLOW_SCHEMA_VERSION and kind in (None, _WORKFLOW_SCHEMA_VERSION):
        return _WORKFLOW_SCHEMA_VERSION, _WORKFLOW_SCHEMA_VERSION
    if type(sv) is int and sv == 1 and kind == _WORKFLOW_SCHEMA_VERSION:
        return _WORKFLOW_SCHEMA_VERSION, _WORKFLOW_SCHEMA_VERSION
    raise WorkflowSchemaError(
        "INVALID_SCHEMA_VERSION",
        f"Expected schema_version={_WORKFLOW_SCHEMA_VERSION!r} "
        f"(or schema_version=1 with kind={_WORKFLOW_SCHEMA_VERSION!r}), got {sv!r}/{kind!r}",
    )


def _validate_declared_id(raw: Mapping[str, Any], workflow_id: str) -> None:
    declared_id = raw.get("id")
    if declared_id is None:
        return
    if type(declared_id) is not str:
        raise WorkflowSchemaError("INVALID_WORKFLOW_ID", "id must be a string")
    if USER_ID_RE.fullmatch(declared_id) is not None or not BUILTIN_ID_RE.fullmatch(declared_id):
        raise WorkflowPolicyError(
            ERR_WAVE1_USER_WORKFLOW_UNSUPPORTED,
            f"Wave 1 rejects non-builtin id {declared_id!r}",
        )
    if declared_id != workflow_id:
        raise WorkflowSchemaError(
            "WORKFLOW_ID_MISMATCH",
            f"Declared id {declared_id!r} does not match workflow_id {workflow_id!r}",
        )


def _reject_forbidden_top_level_constructs(raw: Mapping[str, Any]) -> None:
    if "supervision" in raw:
        raise WorkflowPolicyError(
            ERR_WAVE1_SUPERVISION_UNSUPPORTED,
            "[supervision] table is forbidden in Wave 1",
        )
    for key in ("templates", "timers", "signal_handlers"):
        if key in raw:
            raise WorkflowPolicyError(
                ERR_WAVE1_CONSTRUCT_UNSUPPORTED,
                f"Top-level '{key}' construct is forbidden in Wave 1",
            )


def _parse_orchestrator_skill(raw: Mapping[str, Any]) -> tuple[str, str, str]:
    skill_id = raw.get("orchestrator_skill")
    if type(skill_id) is not str or BUILTIN_ID_RE.fullmatch(skill_id) is None:
        raise WorkflowSchemaError(
            "INVALID_ORCHESTRATOR_SKILL",
            f"orchestrator_skill must match builtin/<slug>, got {skill_id!r}",
        )
    ns, slug = skill_id.split("/", 1)
    return skill_id, ns, slug


def _parse_scope(raw_scope: object) -> EffectiveTargetScope:
    table = _require_mapping(raw_scope, "[scope]")
    _reject_unknown_keys(table, _SCOPE_KEYS, "[scope]")
    selector = table.get("target_selector")
    if selector not in ("launched_targets", "bound_targets"):
        raise WorkflowPolicyError(
            "WAVE1_SCOPE_UNSUPPORTED",
            f"target_selector {selector!r} is unsupported in Wave 1",
        )
    allow_remote = require_strict_bool(
        table.get("allow_remote_workers", False),
        label="scope.allow_remote_workers",
    )
    if allow_remote:
        raise WorkflowPolicyError(
            "WAVE1_REMOTE_WORKERS_FORBIDDEN",
            "allow_remote_workers=true is forbidden in Wave 1",
        )
    bound = _parse_bound_targets(table.get("bound_targets"))
    if selector == "bound_targets" and not bound:
        raise WorkflowSchemaError("EMPTY_BOUND_TARGETS", "bound_targets must be non-empty")
    if selector != "bound_targets" and bound:
        raise WorkflowSchemaError(
            "UNEXPECTED_BOUND_TARGETS",
            "bound_targets must be empty when target_selector != 'bound_targets'",
        )
    return EffectiveTargetScope(
        target_selector=selector,
        bound_targets=bound,
        allow_remote_workers=False,
    )


def _parse_bound_targets(raw_targets: object) -> tuple[str, ...]:
    if raw_targets is None:
        return ()
    if not isinstance(raw_targets, list):
        raise WorkflowSchemaError("INVALID_BOUND_TARGETS", "bound_targets must be a list")
    seen: set[str] = set()
    targets: list[str] = []
    for item in raw_targets:
        ident = _require_ident(item, pattern=SAFE_IDENT_RE, label="scope.bound_targets[]")
        if ident in seen:
            raise WorkflowSchemaError("DUPLICATE_BOUND_TARGET", f"Duplicate target {ident!r}")
        seen.add(ident)
        targets.append(ident)
    return tuple(targets)


def _check_n2_zero_int_field(table: Mapping[str, Any], field: str) -> None:
    if field not in table:
        return
    val = table[field]
    if type(val) is not int or val != 0:
        raise WorkflowPolicyError(
            ERR_WAVE1_N2_LIMIT_FORBIDDEN,
            f"limits.{field} must be integer 0 in Wave 1 (got {val!r})",
        )


def _check_n2_zero_spend_field(table: Mapping[str, Any], field: str) -> None:
    if field not in table:
        return
    val = table[field]
    is_zero_int = type(val) is int and val == 0
    is_zero_float = type(val) is float and math.isfinite(val) and not val
    if not (is_zero_int or is_zero_float):
        raise WorkflowPolicyError(
            ERR_WAVE1_N2_LIMIT_FORBIDDEN,
            f"limits.{field} must be 0 in Wave 1 (got {val!r})",
        )


def _check_n2_zero_limits(table: Mapping[str, Any]) -> None:
    for field in N2_ZERO_INT_LIMIT_FIELDS:
        _check_n2_zero_int_field(table, field)
    for field in N2_ZERO_SPEND_LIMIT_FIELDS:
        _check_n2_zero_spend_field(table, field)


def _parse_limits(raw_limits: object) -> LimitsSpecWave1:
    if raw_limits is None:
        return LimitsSpecWave1()
    table = _require_mapping(raw_limits, "[limits]")
    _reject_unknown_keys(table, _LIMITS_KEYS, "[limits]")
    _check_n2_zero_limits(table)
    return LimitsSpecWave1(
        tick_interval_s=require_strict_int(
            table.get("tick_interval_s", 15),
            label="limits.tick_interval_s",
            min_value=MIN_TICK_INTERVAL_S,
            max_value=MAX_TICK_INTERVAL_S,
        ),
        throttle_period_s=require_strict_int(
            table.get("throttle_period_s", 60),
            label="limits.throttle_period_s",
            min_value=0,
            max_value=86400,
        ),
        min_nudge_interval_s=require_strict_int(
            table.get("min_nudge_interval_s", 0),
            label="limits.min_nudge_interval_s",
            min_value=0,
            max_value=86400,
        ),
        max_open_inbox_items=require_strict_int(
            table.get("max_open_inbox_items", 4),
            label="limits.max_open_inbox_items",
            min_value=1,
            max_value=64,
        ),
        defer_nudge_during_human_lease=require_strict_bool(
            table.get("defer_nudge_during_human_lease", True),
            label="limits.defer_nudge_during_human_lease",
        ),
        wake_grace_after_host_sleep_s=require_strict_int(
            table.get("wake_grace_after_host_sleep_s", 120),
            label="limits.wake_grace_after_host_sleep_s",
            min_value=0,
            max_value=3600,
        ),
    )


def _parse_widget_allowlist(
    raw_items: object,
    *,
    allowed: frozenset[str],
    label: str,
) -> tuple[str, ...]:
    if raw_items is None:
        return ()
    if not isinstance(raw_items, list):
        raise WorkflowSchemaError("INVALID_WIDGET_LIST", f"{label} must be a list")
    seen: set[str] = set()
    items: list[str] = []
    for entry in raw_items:
        if type(entry) is not str or entry not in allowed:
            raise WorkflowPolicyError(
                ERR_WAVE1_SURFACE_UNSUPPORTED,
                f"Unsupported Wave 1 {label} entry: {entry!r}",
            )
        if entry in seen:
            raise WorkflowSchemaError("DUPLICATE_WIDGET_ENTRY", f"Duplicate {label} {entry!r}")
        seen.add(entry)
        items.append(entry)
    return tuple(items)


def _parse_widget(raw_widget: object, seen_ids: set[str]) -> WidgetSpecWave1:
    table = _require_mapping(raw_widget, "dashboard widget")
    _reject_unknown_keys(table, _WIDGET_KEYS, "dashboard widget")
    if "chips" in table or table.get("type") == "action_chips":
        raise WorkflowPolicyError(
            ERR_WAVE1_SURFACE_UNSUPPORTED,
            "action_chips widgets are forbidden in Wave 1",
        )
    widget_id = _require_ident(table.get("id"), pattern=FIELD_RE, label="widget.id")
    if widget_id in seen_ids:
        raise WorkflowSchemaError("DUPLICATE_WIDGET_ID", f"Duplicate widget id {widget_id!r}")
    seen_ids.add(widget_id)
    widget_type = table.get("type")
    if type(widget_type) is not str or widget_type not in ALLOWED_WAVE1_WIDGET_TYPES:
        raise WorkflowPolicyError(
            ERR_WAVE1_SURFACE_UNSUPPORTED,
            f"Unsupported Wave 1 widget type: {widget_type!r}",
        )
    metrics = _parse_widget_allowlist(
        table.get("metrics"), allowed=ALLOWED_WAVE1_METRICS, label="widget.metrics"
    )
    columns = _parse_widget_allowlist(
        table.get("columns"), allowed=ALLOWED_WAVE1_COLUMNS, label="widget.columns"
    )
    return WidgetSpecWave1(
        id=widget_id,
        widget_type=widget_type,
        metrics=metrics,
        columns=columns,
    )


def _parse_dashboard(raw_dashboard: object) -> DashboardSurfaceSpecWave1 | None:
    if raw_dashboard is None:
        return None
    dash = _require_mapping(raw_dashboard, "[dashboard]")
    _reject_unknown_keys(dash, _DASHBOARD_KEYS, "[dashboard]")
    if "default_surface" not in dash:
        return None
    surface = _require_mapping(dash["default_surface"], "[dashboard.default_surface]")
    _reject_unknown_keys(surface, _SURFACE_KEYS, "[dashboard.default_surface]")
    title = check_no_control_or_bidi(
        surface.get("title", ""), label="dashboard.default_surface.title", allow_newlines=False
    )
    if not title.strip() or len(title.encode("utf-8")) > MAX_SURFACE_TITLE_BYTES:
        raise WorkflowSchemaError("INVALID_SURFACE_TITLE", "Surface title empty or > 200 bytes")
    priority = require_strict_int(
        surface.get("priority", 10),
        label="dashboard.default_surface.priority",
        min_value=0,
        max_value=100,
    )
    raw_widgets = surface.get("widgets", [])
    if not isinstance(raw_widgets, list) or len(raw_widgets) > MAX_WIDGETS_PER_SURFACE:
        raise WorkflowSchemaError("INVALID_WIDGETS", "widgets must be a list of <= 16 entries")
    seen_ids: set[str] = set()
    widgets = tuple(_parse_widget(w, seen_ids) for w in raw_widgets)
    return DashboardSurfaceSpecWave1(title=title, priority=priority, widgets=widgets)


def _validate_state_effects(
    raw_effects: object,
    *,
    allowed: frozenset[str],
    state_name: str,
) -> tuple[str, ...]:
    if raw_effects is None:
        return tuple(sorted(allowed))
    if not isinstance(raw_effects, list):
        raise WorkflowSchemaError("INVALID_EFFECTS", f"state {state_name!r} effects must be a list")
    seen: set[str] = set()
    for eff in raw_effects:
        if type(eff) is not str or eff not in allowed:
            raise WorkflowSchemaError(
                "INVALID_STATE_EFFECT",
                f"state {state_name!r} effect {eff!r} not in allowed {sorted(allowed)}",
            )
        if eff in seen:
            raise WorkflowSchemaError(
                "DUPLICATE_STATE_EFFECT", f"state {state_name!r} duplicate effect {eff!r}"
            )
        seen.add(eff)
    return tuple(sorted(allowed))


def _parse_deterministic_state(
    table: Mapping[str, Any],
    *,
    name: str,
    initial: bool,
    terminal: bool,
) -> StateSpecWave1:
    if "verify_argv" in table:
        raise WorkflowSchemaError(
            "VERIFY_ARGV_FORBIDDEN", f"state {name!r}: verify_argv is forbidden in Wave 1"
        )
    _reject_unknown_keys(table, _DETERMINISTIC_KEYS, f"state {name!r}")
    action = table.get("action")
    if terminal:
        if type(action) is not str or action not in ALLOWED_TERMINAL_ACTIONS:
            raise WorkflowSchemaError(
                "INVALID_TERMINAL_ACTION",
                f"terminal state {name!r} invalid action {action!r}",
            )
        forbidden = sorted(_DETERMINISTIC_NON_TERMINAL_ONLY_KEYS & set(table.keys()))
        if forbidden:
            raise WorkflowSchemaError(
                "TERMINAL_STATE_FORBIDDEN_KEYS",
                f"terminal state {name!r} forbids keys {forbidden}",
            )
        effects = _validate_state_effects(
            table.get("effects"), allowed=frozenset({action}), state_name=name
        )
        return StateSpecWave1(
            name=name,
            shape="deterministic",
            initial=initial,
            terminal=True,
            effects=effects,
            action=action,
        )
    if action != "safe_run_verify":
        raise WorkflowSchemaError(
            "INVALID_DETERMINISTIC_ACTION",
            f"non-terminal deterministic state {name!r} requires action='safe_run_verify'",
        )
    verify_profile = table.get("verify_profile")
    if type(verify_profile) is not str or verify_profile not in ALLOWED_VERIFY_PROFILES:
        raise WorkflowSchemaError(
            "INVALID_VERIFY_PROFILE",
            f"state {name!r} invalid verify_profile {verify_profile!r}",
        )
    effects = _validate_state_effects(
        table.get("effects"), allowed=frozenset({"run_safe_verify"}), state_name=name
    )
    return StateSpecWave1(
        name=name,
        shape="deterministic",
        initial=initial,
        terminal=False,
        effects=effects,
        action="safe_run_verify",
        verify_profile=verify_profile,
        timeout_s=require_strict_int(
            table.get("timeout_s", 120),
            label=f"state.{name}.timeout_s",
            min_value=10,
            max_value=600,
        ),
        memory_mb=require_strict_int(
            table.get("memory_mb", 1024),
            label=f"state.{name}.memory_mb",
            min_value=64,
            max_value=4096,
        ),
        pids_limit=require_strict_int(
            table.get("pids_limit", 128),
            label=f"state.{name}.pids_limit",
            min_value=16,
            max_value=512,
        ),
    )


def _parse_ship_lane_state(
    table: Mapping[str, Any],
    *,
    name: str,
    initial: bool,
    terminal: bool,
) -> StateSpecWave1:
    _reject_unknown_keys(table, _SHIP_LANE_KEYS, f"state {name!r}")
    if terminal:
        raise WorkflowSchemaError(
            "INVALID_TERMINAL_SHAPE", f"ship_lane state {name!r} cannot be terminal"
        )
    sandbox_profile = _require_ident(
        table.get("sandbox_profile"),
        pattern=BUILTIN_ID_RE,
        label=f"state.{name}.sandbox_profile",
    )
    implementor_route = _require_ident(
        table.get("implementor_route"),
        pattern=SAFE_IDENT_RE,
        label=f"state.{name}.implementor_route",
    )
    reviewer_route = _require_ident(
        table.get("reviewer_route"),
        pattern=SAFE_IDENT_RE,
        label=f"state.{name}.reviewer_route",
    )
    route_kind = table.get("route_kind")
    if route_kind == "live":
        raise WorkflowPolicyError(
            ERR_WAVE1_LIVE_ROUTE_FORBIDDEN,
            f"state {name!r}: route_kind='live' is forbidden in Wave 1",
        )
    if route_kind != "synthetic":
        raise WorkflowSchemaError(
            "INVALID_ROUTE_KIND",
            f"state {name!r}: route_kind must be 'synthetic', got {route_kind!r}",
        )
    effects = _validate_state_effects(
        table.get("effects"),
        allowed=frozenset({"spawn_lane", "acquire_lane_lease"}),
        state_name=name,
    )
    return StateSpecWave1(
        name=name,
        shape="ship_lane",
        initial=initial,
        terminal=False,
        effects=effects,
        sandbox_profile=sandbox_profile,
        implementor_route=implementor_route,
        reviewer_route=reviewer_route,
        route_kind="synthetic",
        max_turns=require_strict_int(
            table.get("max_turns"),
            label=f"state.{name}.max_turns",
            min_value=1,
            max_value=64,
        ),
        max_review_rounds=require_strict_int(
            table.get("max_review_rounds"),
            label=f"state.{name}.max_review_rounds",
            min_value=1,
            max_value=8,
        ),
        max_spawns=require_strict_int(
            table.get("max_spawns"),
            label=f"state.{name}.max_spawns",
            min_value=1,
            max_value=16,
        ),
    )


def _parse_gate_actions(raw_actions: object, state_name: str) -> tuple[str, ...]:
    if not isinstance(raw_actions, list) or not raw_actions:
        raise WorkflowSchemaError(
            "INVALID_GATE_ACTIONS",
            f"state {state_name!r}: actions must be a non-empty list",
        )
    seen: set[str] = set()
    actions: list[str] = []
    for action in raw_actions:
        if type(action) is not str or action not in ALLOWED_GATE_ACTIONS:
            raise WorkflowSchemaError(
                "INVALID_GATE_ACTIONS",
                f"state {state_name!r}: invalid action {action!r}",
            )
        if action in seen:
            raise WorkflowSchemaError(
                "DUPLICATE_GATE_ACTION",
                f"state {state_name!r}: duplicate action {action!r}",
            )
        seen.add(action)
        actions.append(action)
    return tuple(actions)


def _parse_human_gate_state(
    table: Mapping[str, Any],
    *,
    name: str,
    initial: bool,
    terminal: bool,
) -> StateSpecWave1:
    _reject_unknown_keys(table, _HUMAN_GATE_KEYS, f"state {name!r}")
    if terminal:
        raise WorkflowSchemaError(
            "INVALID_TERMINAL_SHAPE", f"human_gate_async state {name!r} cannot be terminal"
        )
    ttl_s = require_strict_int(
        table.get("ttl_s"),
        label=f"state.{name}.ttl_s",
        min_value=60,
        max_value=604800,
    )
    on_timeout = table.get("on_timeout")
    if type(on_timeout) is not str or on_timeout not in ALLOWED_GATE_TIMEOUT_POLICIES:
        raise WorkflowSchemaError(
            "INVALID_GATE_TIMEOUT",
            f"state {name!r}: invalid on_timeout {on_timeout!r}",
        )
    actions = _parse_gate_actions(table.get("actions"), name)
    require_commit_pin = require_strict_bool(
        table.get("require_commit_pin"),
        label=f"state.{name}.require_commit_pin",
    )
    if require_commit_pin and "reject" not in actions:
        raise WorkflowSchemaError(
            ERR_GATE_MISSING_NON_APPROVING_ACTION,
            f"state {name!r}: require_commit_pin=true (code_review) requires 'reject' action (ruling 6.6)",
        )
    effects = _validate_state_effects(
        table.get("effects"), allowed=frozenset({"post_human_gate"}), state_name=name
    )
    return StateSpecWave1(
        name=name,
        shape="human_gate_async",
        initial=initial,
        terminal=False,
        effects=effects,
        ttl_s=ttl_s,
        on_timeout=on_timeout,
        actions=actions,
        require_commit_pin=require_commit_pin,
    )


def _parse_single_state(raw_state: object, seen_names: set[str]) -> StateSpecWave1:
    table = _require_mapping(raw_state, "[[states]] entry")
    if "factory_id" in table:
        raise WorkflowPolicyError(
            ERR_WAVE1_CONSTRUCT_UNSUPPORTED,
            "factory_id is forbidden in Wave 1",
        )
    name = _require_ident(table.get("name"), pattern=FIELD_RE, label="state.name")
    if name in seen_names:
        raise WorkflowSchemaError("DUPLICATE_STATE", f"Duplicate state name {name!r}")
    seen_names.add(name)
    shape = table.get("shape")
    if type(shape) is not str or shape not in ALLOWED_WAVE1_SHAPES:
        raise WorkflowPolicyError(
            ERR_WAVE1_STATE_SHAPE_UNSUPPORTED,
            f"State {name!r} shape {shape!r} is unsupported in Wave 1",
        )
    initial = require_strict_bool(table.get("initial", False), label=f"state.{name}.initial")
    terminal = require_strict_bool(table.get("terminal", False), label=f"state.{name}.terminal")
    if initial and terminal:
        raise WorkflowSchemaError(
            "INITIAL_CANNOT_BE_TERMINAL",
            f"State {name!r} cannot be both initial and terminal",
        )
    if shape == "deterministic":
        return _parse_deterministic_state(table, name=name, initial=initial, terminal=terminal)
    if shape == "ship_lane":
        return _parse_ship_lane_state(table, name=name, initial=initial, terminal=terminal)
    return _parse_human_gate_state(table, name=name, initial=initial, terminal=terminal)


def _parse_states(raw_states: object) -> tuple[StateSpecWave1, ...]:
    if not isinstance(raw_states, list) or not raw_states:
        raise WorkflowSchemaError("MISSING_STATES", "[[states]] must be a non-empty list")
    if len(raw_states) > MAX_STATES_PER_WORKFLOW:
        raise WorkflowSchemaError(
            "TOO_MANY_STATES", f"At most {MAX_STATES_PER_WORKFLOW} states permitted"
        )
    seen_names: set[str] = set()
    states = tuple(_parse_single_state(item, seen_names) for item in raw_states)
    initial_count = sum(1 for s in states if s.initial)
    terminal_count = sum(1 for s in states if s.terminal)
    if initial_count != 1:
        raise WorkflowSchemaError(
            "INVALID_INITIAL_COUNT", f"Exactly 1 initial state required (found {initial_count})"
        )
    if terminal_count < 1:
        raise WorkflowSchemaError("MISSING_TERMINAL_STATE", "At least 1 terminal state required")
    return states


def _allowed_when_for_state(state: StateSpecWave1) -> frozenset[str]:
    if state.shape == "deterministic":
        return DETERMINISTIC_WHEN_VALUES
    if state.shape == "ship_lane":
        return SHIP_LANE_WHEN_VALUES
    allowed = {GATE_ACTION_TO_WHEN[a] for a in state.actions}
    if state.on_timeout in ("fail", "escalate"):
        allowed.add("gate_timeout_fail")
    if state.on_timeout == "cancel":
        allowed.add("gate_timeout_cancel")
    if state.on_timeout == "escalate":
        allowed.add("gate_timeout_escalate")
    return frozenset(allowed)


def _required_when_for_state(state: StateSpecWave1) -> frozenset[str]:
    if state.shape == "deterministic":
        return DETERMINISTIC_WHEN_VALUES
    if state.shape == "ship_lane":
        return SHIP_LANE_WHEN_VALUES
    required = {GATE_ACTION_TO_WHEN[a] for a in state.actions}
    if state.on_timeout in ("fail", "escalate"):
        required.add("gate_timeout_fail")
    elif state.on_timeout == "cancel":
        required.add("gate_timeout_cancel")
    return frozenset(required)


def _parse_single_transition(
    raw_tr: object,
    *,
    state_map: Mapping[str, StateSpecWave1],
    seen_pairs: set[tuple[str, str]],
) -> TransitionSpecWave1:
    table = _require_mapping(raw_tr, "[[transitions]] entry")
    if "predicate" in table or "effects" in table:
        raise WorkflowPolicyError(
            ERR_WAVE1_PREDICATE_FORBIDDEN,
            "Transition predicate and effects are forbidden in Wave 1",
        )
    _reject_unknown_keys(table, _TRANSITION_KEYS, "[[transitions]] entry")
    src = table.get("src")
    dst = table.get("dst")
    when = table.get("when")
    if type(src) is not str or src not in state_map:
        raise WorkflowSchemaError("UNKNOWN_TRANSITION_SRC", f"Unknown transition src {src!r}")
    if type(dst) is not str or dst not in state_map:
        raise WorkflowSchemaError("UNKNOWN_TRANSITION_DST", f"Unknown transition dst {dst!r}")
    src_state = state_map[src]
    if src_state.terminal:
        raise WorkflowSchemaError(
            "TERMINAL_OUTGOING_TRANSITION",
            f"Terminal state {src!r} cannot have outgoing transitions",
        )
    allowed_when = _allowed_when_for_state(src_state)
    if type(when) is not str or when not in allowed_when:
        raise WorkflowSchemaError(
            "INVALID_TRANSITION_WHEN",
            f"Transition from {src!r} has disallowed when={when!r}",
        )
    if when == "gate_timeout_escalate" and dst != src:
        raise WorkflowSchemaError(
            "INVALID_ESCALATE_DST",
            f"gate_timeout_escalate on {src!r} must target itself (got {dst!r})",
        )
    pair = (src, when)
    if pair in seen_pairs:
        raise WorkflowSchemaError(
            "DUPLICATE_TRANSITION_WHEN",
            f"Duplicate transition for (src={src!r}, when={when!r})",
        )
    seen_pairs.add(pair)
    max_iter, on_exhausted = _parse_back_edge_bounds(table, state_map=state_map, src=src, when=when)
    return TransitionSpecWave1(
        src=src,
        dst=dst,
        when=when,
        max_iterations=max_iter,
        on_exhausted_dst=on_exhausted,
    )


def _parse_back_edge_bounds(
    table: Mapping[str, Any],
    *,
    state_map: Mapping[str, StateSpecWave1],
    src: str,
    when: str,
) -> tuple[int | None, str | None]:
    has_iter = "max_iterations" in table
    has_exh = "on_exhausted_dst" in table
    if not has_iter and not has_exh:
        return None, None
    if has_iter != has_exh:
        raise WorkflowSchemaError(
            "INCOMPLETE_BACK_EDGE",
            f"Transition ({src!r}, {when!r}) must declare both max_iterations and on_exhausted_dst",
        )
    if when == "gate_timeout_escalate":
        raise WorkflowSchemaError(
            "INVALID_ESCALATE_BOUNDS",
            f"gate_timeout_escalate on {src!r} must not declare max_iterations",
        )
    max_iter = require_strict_int(
        table["max_iterations"],
        label=f"transition({src},{when}).max_iterations",
        min_value=1,
        max_value=10,
    )
    on_exhausted = table["on_exhausted_dst"]
    if type(on_exhausted) is not str or on_exhausted not in state_map:
        raise WorkflowSchemaError(
            "UNKNOWN_ON_EXHAUSTED_DST",
            f"Unknown on_exhausted_dst {on_exhausted!r} on ({src!r}, {when!r})",
        )
    return max_iter, on_exhausted


def _parse_transitions(
    raw_transitions: object,
    state_map: Mapping[str, StateSpecWave1],
) -> tuple[TransitionSpecWave1, ...]:
    if not isinstance(raw_transitions, list) or not raw_transitions:
        raise WorkflowSchemaError("MISSING_TRANSITIONS", "[[transitions]] must be a non-empty list")
    if len(raw_transitions) > MAX_TRANSITIONS_PER_WORKFLOW:
        raise WorkflowSchemaError(
            "TOO_MANY_TRANSITIONS",
            f"At most {MAX_TRANSITIONS_PER_WORKFLOW} transitions permitted",
        )
    seen_pairs: set[tuple[str, str]] = set()
    return tuple(
        _parse_single_transition(item, state_map=state_map, seen_pairs=seen_pairs)
        for item in raw_transitions
    )


def _assert_total_when_coverage(
    states: tuple[StateSpecWave1, ...],
    transitions: tuple[TransitionSpecWave1, ...],
) -> None:
    declared: dict[str, set[str]] = {s.name: set() for s in states}
    for tr in transitions:
        declared[tr.src].add(tr.when)
    for state in states:
        if state.terminal:
            continue
        missing = sorted(_required_when_for_state(state) - declared[state.name])
        if missing:
            raise WorkflowSchemaError(
                "INCOMPLETE_WHEN_COVERAGE",
                f"State {state.name!r} missing required transitions for when={missing}",
            )


def _assert_code_review_gate_reject_terminals(
    states: tuple[StateSpecWave1, ...],
    state_map: Mapping[str, StateSpecWave1],
    transitions: tuple[TransitionSpecWave1, ...],
) -> None:
    """Enforce ruling 6.6: every code_review gate's gate_reject targets a terminal_reject state."""
    reject_targets: dict[str, TransitionSpecWave1] = {
        tr.src: tr for tr in transitions if tr.when == "gate_reject"
    }
    for state in states:
        if state.shape != "human_gate_async" or not state.require_commit_pin:
            continue
        tr = reject_targets.get(state.name)
        if tr is None or tr.max_iterations is not None:
            raise WorkflowSchemaError(
                ERR_GATE_MISSING_NON_APPROVING_ACTION,
                f"state {state.name!r}: code_review gate requires direct gate_reject transition (ruling 6.6)",
            )
        dst = state_map[tr.dst]
        if not dst.terminal or dst.action != "terminal_reject":
            raise WorkflowSchemaError(
                ERR_GATE_MISSING_NON_APPROVING_ACTION,
                f"state {state.name!r}: gate_reject must target a terminal_reject state (got {dst.name!r})",
            )


def _bfs_reachable(start_nodes: set[str], adjacency: Mapping[str, set[str]]) -> set[str]:
    visited = set(start_nodes)
    queue: deque[str] = deque(sorted(start_nodes))
    while queue:
        node = queue.popleft()
        for nxt in adjacency.get(node, ()):
            if nxt not in visited:
                visited.add(nxt)
                queue.append(nxt)
    return visited


def _validate_reachability(
    states: tuple[StateSpecWave1, ...],
    transitions: tuple[TransitionSpecWave1, ...],
) -> set[str]:
    initial_name = next(s.name for s in states if s.initial)
    terminals = {s.name for s in states if s.terminal}
    all_names = {s.name for s in states}
    fwd: dict[str, set[str]] = {name: set() for name in all_names}
    rev: dict[str, set[str]] = {name: set() for name in all_names}
    for tr in transitions:
        fwd[tr.src].add(tr.dst)
        rev[tr.dst].add(tr.src)
        if tr.on_exhausted_dst is not None:
            fwd[tr.src].add(tr.on_exhausted_dst)
            rev[tr.on_exhausted_dst].add(tr.src)
    reachable = _bfs_reachable({initial_name}, fwd)
    unreachable = sorted(all_names - reachable)
    if unreachable:
        raise WorkflowSchemaError("UNREACHABLE_STATES", f"Unreachable states: {unreachable}")
    can_terminate = _bfs_reachable(terminals, rev)
    dead_ends = sorted(reachable - can_terminate)
    if dead_ends:
        raise WorkflowSchemaError("DEAD_END_STATES", f"Non-terminal dead-end states: {dead_ends}")
    return reachable


def _build_dag_adjacency(
    states: tuple[StateSpecWave1, ...],
    transitions: tuple[TransitionSpecWave1, ...],
) -> dict[str, set[str]]:
    dag_adj: dict[str, set[str]] = {s.name: set() for s in states}
    for tr in transitions:
        if tr.max_iterations is not None:
            if tr.on_exhausted_dst is not None:
                dag_adj[tr.src].add(tr.on_exhausted_dst)
            continue
        if tr.when == "gate_timeout_escalate" and tr.dst == tr.src:
            continue
        dag_adj[tr.src].add(tr.dst)
    return dag_adj


def _assert_dag_acyclic_kahn(
    states: tuple[StateSpecWave1, ...],
    dag_adj: Mapping[str, set[str]],
) -> None:
    in_degree: dict[str, int] = {s.name: 0 for s in states}
    for targets in dag_adj.values():
        for dst in targets:
            in_degree[dst] += 1
    queue: deque[str] = deque(sorted(name for name, deg in in_degree.items() if deg == 0))
    visited_count = 0
    while queue:
        node = queue.popleft()
        visited_count += 1
        for dst in sorted(dag_adj[node]):
            in_degree[dst] -= 1
            if in_degree[dst] == 0:
                queue.append(dst)
    if visited_count != len(states):
        raise WorkflowSchemaError(
            "UNBOUNDED_CYCLE",
            "Graph contains a cycle without max_iterations or an on_exhausted_dst cycle",
        )


def _count_reaching_back_edge_iterations(
    state_name: str,
    back_edges: list[TransitionSpecWave1],
    reach_cache: Mapping[str, set[str]],
) -> int:
    total = 0
    for tr in back_edges:
        if tr.max_iterations is not None and state_name in reach_cache[tr.dst]:
            total += tr.max_iterations
    return total


def _assert_spawn_headroom(
    states: tuple[StateSpecWave1, ...],
    transitions: tuple[TransitionSpecWave1, ...],
    dag_adj: Mapping[str, set[str]],
) -> None:
    back_edges = [tr for tr in transitions if tr.max_iterations is not None]
    reach_cache = {tr.dst: _bfs_reachable({tr.dst}, dag_adj) for tr in back_edges}
    for state in states:
        if state.shape != "ship_lane":
            continue
        required_spawns = 1 + _count_reaching_back_edge_iterations(
            state.name, back_edges, reach_cache
        )
        if state.max_spawns is None or state.max_spawns < required_spawns:
            raise WorkflowSchemaError(
                "INSUFFICIENT_SPAWN_HEADROOM",
                f"ship_lane {state.name!r} max_spawns={state.max_spawns} < required {required_spawns}",
            )


def _compute_reachable_effects(
    states: tuple[StateSpecWave1, ...],
    reachable_names: set[str],
) -> frozenset[str]:
    effects: set[str] = set()
    for state in states:
        if state.name in reachable_names:
            effects.update(state.effects)
    return frozenset(effects)


def _validate_policy_compatibility(
    *,
    autonomy: AutonomyMode,
    scope: EffectiveTargetScope,
    reachable_effects: frozenset[str],
) -> None:
    if autonomy == "observe_only" and not reachable_effects.issubset(OBSERVE_ONLY_ALLOWED_EFFECTS):
        raise WorkflowPolicyError(
            ERR_OBSERVE_ONLY_EFFECT_FORBIDDEN,
            f"observe_only workflow cannot declare effects {sorted(reachable_effects)}",
        )
    if scope.target_selector == "launched_targets":
        if autonomy == "observe_only":
            raise WorkflowPolicyError(
                ERR_OBSERVE_ONLY_EFFECT_FORBIDDEN,
                "launched_targets is forbidden for observe_only workflows",
            )
        if "spawn_lane" not in reachable_effects:
            raise WorkflowSchemaError(
                "LAUNCHED_TARGETS_WITHOUT_SPAWN_LANE",
                "launched_targets requires at least one reachable ship_lane state",
            )


def parse_and_validate_workflow_toml_wave1(
    toml_text: str,
    *,
    workflow_id: str,
    is_builtin: bool,
) -> WorkflowSpecWave1:
    """Parse and validate a closed Wave 1 workflow@1 TOML spec fail-closed."""
    id_namespace, id_slug = _validate_builtin_origin(workflow_id, is_builtin)
    if type(toml_text) is not str:
        raise WorkflowSchemaError("INVALID_TOML", "toml_text must be str")
    try:
        raw = tomllib.loads(toml_text)
    except tomllib.TOMLDecodeError as exc:
        raise WorkflowSchemaError("INVALID_TOML", f"Failed to parse TOML: {exc}") from exc

    _reject_unknown_keys(raw, _TOP_LEVEL_KEYS, "workflow top-level")
    _reject_forbidden_top_level_constructs(raw)
    schema_version, kind = _validate_schema_version_and_kind(raw)
    _validate_declared_id(raw, workflow_id)

    mode = raw.get("mode")
    if mode != "statechart":
        raise WorkflowPolicyError(
            ERR_WAVE1_MODE_UNSUPPORTED,
            f"Wave 1 only supports mode='statechart', got {mode!r}",
        )
    autonomy = raw.get("autonomy")
    if type(autonomy) is not str or autonomy not in ALLOWED_WAVE1_AUTONOMY:
        raise WorkflowSchemaError("INVALID_AUTONOMY", f"Invalid autonomy {autonomy!r}")

    description = check_no_control_or_bidi(
        raw.get("description", ""), label="description", allow_newlines=False
    )
    if len(description.encode("utf-8")) > MAX_DESCRIPTION_BYTES:
        raise WorkflowSchemaError("INVALID_DESCRIPTION", "description exceeds 1024 bytes")

    skill_id, skill_ns, skill_slug = _parse_orchestrator_skill(raw)
    survives_restart = require_strict_bool(
        raw.get("survives_restart", True), label="survives_restart"
    )
    scope = _parse_scope(raw.get("scope"))
    limits = _parse_limits(raw.get("limits"))
    dashboard_surface = _parse_dashboard(raw.get("dashboard"))

    states = _parse_states(raw.get("states"))
    state_map = {s.name: s for s in states}
    transitions = _parse_transitions(raw.get("transitions"), state_map)

    _assert_total_when_coverage(states, transitions)
    _assert_code_review_gate_reject_terminals(states, state_map, transitions)
    reachable_names = _validate_reachability(states, transitions)
    dag_adj = _build_dag_adjacency(states, transitions)
    _assert_dag_acyclic_kahn(states, dag_adj)
    _assert_spawn_headroom(states, transitions, dag_adj)

    reachable_effects = _compute_reachable_effects(states, reachable_names)
    _validate_policy_compatibility(
        autonomy=autonomy,
        scope=scope,
        reachable_effects=reachable_effects,
    )

    provisional = WorkflowSpecWave1(
        schema_version=schema_version,
        kind=kind,
        id=workflow_id,
        id_namespace=id_namespace,
        id_slug=id_slug,
        mode="statechart",
        description=description,
        autonomy=autonomy,
        orchestrator_skill=skill_id,
        skill_namespace=skill_ns,
        skill_slug=skill_slug,
        survives_restart=survives_restart,
        excerpt_disclosure="none",
        scope=scope,
        limits=limits,
        dashboard_default_surface=dashboard_surface,
        states=states,
        transitions=transitions,
        reachable_effects=reachable_effects,
        spec_digest="",
    )
    spec_digest = domain_sha256(SPEC_DIGEST_DOMAIN, provisional.to_canonical_dict())
    return WorkflowSpecWave1(
        schema_version=provisional.schema_version,
        kind=provisional.kind,
        id=provisional.id,
        id_namespace=provisional.id_namespace,
        id_slug=provisional.id_slug,
        mode=provisional.mode,
        description=provisional.description,
        autonomy=provisional.autonomy,
        orchestrator_skill=provisional.orchestrator_skill,
        skill_namespace=provisional.skill_namespace,
        skill_slug=provisional.skill_slug,
        survives_restart=provisional.survives_restart,
        excerpt_disclosure=provisional.excerpt_disclosure,
        scope=provisional.scope,
        limits=provisional.limits,
        dashboard_default_surface=provisional.dashboard_default_surface,
        states=provisional.states,
        transitions=provisional.transitions,
        reachable_effects=provisional.reachable_effects,
        spec_digest=spec_digest,
    )
