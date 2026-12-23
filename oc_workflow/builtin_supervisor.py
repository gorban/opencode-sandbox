"""Built-in $0 offline FirstMate supervisor workflow definition (builtin/firstmate-supervisor)."""

import hashlib

from oc_workflow.supervision_schema import (
    CompiledSupervisionPlan,
    SupervisionModelCatalogPort,
    build_wave2a_offline_catalog,
    compile_supervision_plan,
    parse_and_validate_supervision_toml,
)

BUILTIN_FIRSTMATE_SUPERVISOR_ID = "builtin/firstmate-supervisor"
BUILTIN_FIRSTMATE_SUPERVISOR_SKILL_ID = "builtin/firstmate-supervisor/SKILL.md"

BUILTIN_FIRSTMATE_SUPERVISOR_TOML = """\
schema_version = "workflow@1"
kind = "workflow"
id = "builtin/firstmate-supervisor"
mode = "supervision"
description = "Built-in $0 offline observe-only FirstMate lane health supervisor"
autonomy = "observe_only"
orchestrator_skill = "builtin/firstmate-supervisor/SKILL.md"

[scope]
target_selector = "launched_targets"
bound_targets = []
allow_remote_workers = false

[restart]
auto_resume_metered_observe_only = false

[limits]
tick_interval_s = 30
throttle_period_s = 300
wake_grace_after_host_sleep_s = 120
max_open_inbox_items = 16
max_decisions_calls_per_hour = 120
max_decisions_spend_microusd = 0
fleet_max_concurrent_checks = 4
fleet_max_checks_per_hour = 24
fleet_audit_checks_per_hour = 6
max_blind_check_spend_microusd = 0

[supervision.excerpt_disclosure]
mode = "none"
sources = []
allowed_routes = []
permitted_uses = []
max_bytes = 0

[supervision.tier0]
ambiguous_stall_s = 300
hard_stall_s = 1800
max_busy_stall_s = 3600
max_stage_wall_s = 14400
consecutive_errors_k = 5
repeated_tool_call_k = 5
ambiguous_ping_pong_k = 4
max_workspace_deferrals_per_incident = 2
max_class_a_resets_without_stage_advance = 3
cgroup_cpu_idle_threshold_ms_per_s = 50.0
workspace_probe_min_interval_s = 300

[supervision.system1]
decision_type = "choice"
rubric = "Classify trusted host lane telemetry as healthy, suspected_stall, or escalate_fault."
choices = ["healthy", "suspected_stall", "escalate_fault"]
healthy_choice = "healthy"
framing_template_id = "system1_lane_health_v1"
max_output_tokens = 0
canary_enabled = false

[supervision.system1.choice_class]
healthy = "none"
suspected_stall = "check"
escalate_fault = "escalate"

[supervision.system1.route_pool]
selection_policy = "host_auto_fallback"

[[supervision.system1.route_pool.entries]]
route_id = "decisions:local-rules-v1"
reasoning_effort = "none"
max_reasoning_effort = "none"

[supervision.blind_check]
framing_template_id = "blind_lane_health_v1"
max_output_tokens = 128
allowed_categories = ["lane_stalled", "broker_fault_loop", "workspace_churn_loop", "canary_security"]
allowed_reason_codes = ["lane_stalled", "correlated_fault", "manual_review"]
allowed_template_ids = ["status_ping"]
scheduled_audit_interval_s = 900
near_threshold_enabled = true
near_threshold_max_share = 0.25
near_threshold_score_min = 0.35
near_threshold_lane_cooldown_s = 900

[supervision.blind_check.route_pool]
selection_policy = "host_auto_fallback"

[[supervision.blind_check.route_pool.entries]]
route_id = "synthetic:blind-verifier-v1"
reasoning_effort = "none"
max_reasoning_effort = "none"
"""

BUILTIN_FIRSTMATE_SUPERVISOR_SKILL_MD = """\
# Built-in FirstMate Supervisor (Observe-Only, Offline $0 Default)

Monitors managed lane telemetry from host-authoritative counters and raises
deduplicated Tier-B advisories and escalations without nudging or mutating lanes.
"""

BUILTIN_FIRSTMATE_SUPERVISOR_SHA256 = hashlib.sha256(
    BUILTIN_FIRSTMATE_SUPERVISOR_TOML.encode("utf-8")
).hexdigest()
BUILTIN_FIRSTMATE_SUPERVISOR_SKILL_SHA256 = hashlib.sha256(
    BUILTIN_FIRSTMATE_SUPERVISOR_SKILL_MD.encode("utf-8")
).hexdigest()


def compile_builtin_firstmate_supervisor(
    model_catalog: SupervisionModelCatalogPort | None = None,
) -> CompiledSupervisionPlan:
    """Parse and compile the built-in $0 offline FirstMate supervisor."""
    spec = parse_and_validate_supervision_toml(
        BUILTIN_FIRSTMATE_SUPERVISOR_TOML,
        workflow_id=BUILTIN_FIRSTMATE_SUPERVISOR_ID,
        is_builtin=True,
    )
    catalog = build_wave2a_offline_catalog() if model_catalog is None else model_catalog
    return compile_supervision_plan(
        spec,
        model_catalog=catalog,
        skill_bytes=BUILTIN_FIRSTMATE_SUPERVISOR_SKILL_MD.encode("utf-8"),
    )
