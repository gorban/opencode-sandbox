"""Unit and adversarial tests for Wave 1 workflow@1 schema, plan compiler, and lock integrity."""

import copy
from dataclasses import replace
import json
import sqlite3
import unittest

from oc_workflow.canonical import (
    PLAN_DIGEST_DOMAIN,
    RUN_PARAMS_DIGEST_DOMAIN,
    SPEC_DIGEST_DOMAIN,
    canonical_json_str,
    canonical_run_parameters,
    compute_run_parameters_digest,
    domain_sha256,
)
from oc_workflow.errors import (
    ERR_GATE_MISSING_NON_APPROVING_ACTION,
    ERR_OBSERVE_ONLY_EFFECT_FORBIDDEN,
    ERR_OPERATOR_RECONFIRM_REQUIRED,
    ERR_SNAPSHOT_INTEGRITY_FAILED,
    ERR_UNSUPPORTED_ROLE,
    ERR_WAVE1_CONSTRUCT_UNSUPPORTED,
    ERR_WAVE1_LIVE_ROUTE_FORBIDDEN,
    ERR_WAVE1_MODE_UNSUPPORTED,
    ERR_WAVE1_N2_LIMIT_FORBIDDEN,
    ERR_WAVE1_PREDICATE_FORBIDDEN,
    ERR_WAVE1_STATE_SHAPE_UNSUPPORTED,
    ERR_WAVE1_SUPERVISION_UNSUPPORTED,
    ERR_WAVE1_SURFACE_UNSUPPORTED,
    ERR_WAVE1_USER_WORKFLOW_UNSUPPORTED,
    WorkflowAuthError,
    WorkflowLeaseError,
    WorkflowPolicyError,
    WorkflowSchemaError,
    WorkflowStoreError,
)
from oc_workflow import plan as plan_module
from oc_workflow.plan import (
    LOCK_BODY_SHARED_KEYS,
    ModelCatalogEntry,
    PinnedLaneRouteBinding,
    SyntheticModelCatalog,
    assert_plan_integrity,
    compile_workflow_plan_wave1,
    require_snapshot_integrity,
    verify_snapshot_integrity,
)
from oc_workflow.ports import (
    EffectiveTargetScope,
    InMemoryWorkflowLeasePort,
    LaneCaps,
    OperatorDisplayConfirmation,
    Principal,
    ResumedGrantSpec,
    Role,
    SEMANTICS_VERSION_WAVE1,
    VALID_PRINCIPAL_CHANNELS,
    WorkflowRunLeaseRequest,
)
from oc_workflow.schema import (
    N2_ZERO_LIMIT_FIELDS,
    parse_and_validate_workflow_toml_wave1,
)

PRD_PIPELINE_TOML = """
schema_version = 1
kind = "workflow@1"
id = "builtin/prd-delivery-pipeline"
mode = "statechart"
description = "Minimal Wave 1 crew pipeline."
autonomy = "nudge_bounded"
orchestrator_skill = "builtin/prd-delivery-pipeline-guide"
survives_restart = true

[scope]
target_selector = "launched_targets"
allow_remote_workers = false

[limits]
tick_interval_s = 15
max_open_inbox_items = 4
defer_nudge_during_human_lease = true
wake_grace_after_host_sleep_s = 120
max_decisions_calls_per_hour = 0
max_decisions_spend_usd = 0
max_blind_check_spend_usd = 0
fleet_max_concurrent_checks = 0
fleet_max_checks_per_hour = 0
fleet_audit_checks_per_hour = 0
max_nudges_per_target_per_hour = 0
max_total_nudges_per_run = 0

[[states]]
name = "implement_and_review"
shape = "ship_lane"
initial = true
terminal = false
effects = ["spawn_lane", "acquire_lane_lease"]
sandbox_profile = "builtin/dev-worker-synthetic"
route_kind = "synthetic"
implementor_route = "synthetic:local-crew-v1"
reviewer_route = "synthetic:local-crew-v1"
max_turns = 12
max_review_rounds = 2
max_spawns = 4

[[states]]
name = "safe_run_verify"
shape = "deterministic"
initial = false
terminal = false
action = "safe_run_verify"
effects = ["run_safe_verify"]
verify_profile = "pytest_unit"
timeout_s = 120
memory_mb = 512
pids_limit = 128

[[states]]
name = "prd_human_review"
shape = "human_gate_async"
initial = false
terminal = false
effects = ["post_human_gate"]
ttl_s = 86400
on_timeout = "fail"
actions = ["approve", "request_changes", "reject"]
require_commit_pin = true

[[states]]
name = "completed"
shape = "deterministic"
initial = false
terminal = true
action = "terminal_complete"
effects = ["terminal_complete"]

[[states]]
name = "rejected"
shape = "deterministic"
initial = false
terminal = true
action = "terminal_reject"
effects = ["terminal_reject"]

[[states]]
name = "failed"
shape = "deterministic"
initial = false
terminal = true
action = "terminal_fail"
effects = ["terminal_fail"]

[[transitions]]
src = "implement_and_review"
dst = "safe_run_verify"
when = "lane_completed"

[[transitions]]
src = "implement_and_review"
dst = "failed"
when = "lane_error"

[[transitions]]
src = "implement_and_review"
dst = "failed"
when = "lane_turn_limit"

[[transitions]]
src = "implement_and_review"
dst = "failed"
when = "lane_spawn_limit"

[[transitions]]
src = "safe_run_verify"
dst = "prd_human_review"
when = "verify_passed"

[[transitions]]
src = "safe_run_verify"
dst = "implement_and_review"
when = "verify_failed"
max_iterations = 1
on_exhausted_dst = "failed"

[[transitions]]
src = "safe_run_verify"
dst = "failed"
when = "verify_probe_error"

[[transitions]]
src = "prd_human_review"
dst = "completed"
when = "gate_approve"

[[transitions]]
src = "prd_human_review"
dst = "implement_and_review"
when = "gate_request_changes"
max_iterations = 2
on_exhausted_dst = "failed"

[[transitions]]
src = "prd_human_review"
dst = "rejected"
when = "gate_reject"

[[transitions]]
src = "prd_human_review"
dst = "failed"
when = "gate_timeout_fail"

[dashboard.default_surface]
title = "PRD Delivery Pipeline (Minimal Wave 1)"
priority = 10

[[dashboard.default_surface.widgets]]
id = "pipeline_summary"
type = "status_card"
metrics = [
  "workflow.run_status",
  "workflow.current_stage",
  "workflow.iteration_count",
  "workflow.open_human_gates",
  "workflow.route_kind",
]

[[dashboard.default_surface.widgets]]
id = "lane_status"
type = "kv_table"
columns = ["lane_key", "stage_name", "lane_seq", "verify_outcome", "gate_status"]

[[dashboard.default_surface.widgets]]
id = "step_timeline"
type = "timeline_log"
columns = ["step_id", "stage_name", "outcome", "updated_at"]
"""

VALID_RUN_PARAMS = {
    "instance_name": "prd-run-01",
    "repo_id": "oc-sandbox",
    "base_commit_sha": "a" * 40,
    "task_title": "Implement Wave 1 schema",
    "task_brief_md": "Build schema and plan compiler.",
}

SKILL_BYTES = b"# PRD Delivery Pipeline Guide\nDeterministic synthetic Wave 1 workflow.\n"


def _make_catalog() -> SyntheticModelCatalog:
    return SyntheticModelCatalog(
        (
            ModelCatalogEntry(
                route="synthetic:local-crew-v1",
                route_kind="synthetic",
                provider_id="synthetic",
                model_id="local-crew-v1",
                capabilities=frozenset({"ship_lane_implementor", "ship_lane_reviewer"}),
                requires_credentials=False,
                egress_allowed=False,
                max_call_cost_microusd=0,
            ),
        )
    )


class TestWave1SchemaAndPlan(unittest.TestCase):
    def test_t1_1_valid_prd_pipeline_and_string_schema_version(self) -> None:
        spec = parse_and_validate_workflow_toml_wave1(
            PRD_PIPELINE_TOML,
            workflow_id="builtin/prd-delivery-pipeline",
            is_builtin=True,
        )
        self.assertEqual(spec.schema_version, "workflow@1")
        self.assertEqual(spec.excerpt_disclosure, "none")
        self.assertEqual(
            spec.reachable_effects,
            frozenset(
                {
                    "acquire_lane_lease",
                    "post_human_gate",
                    "run_safe_verify",
                    "spawn_lane",
                    "terminal_complete",
                    "terminal_fail",
                    "terminal_reject",
                }
            ),
        )
        self.assertNotIn("nudge_sandbox", spec.reachable_effects)
        self.assertEqual(
            spec.spec_digest, domain_sha256(SPEC_DIGEST_DOMAIN, spec.to_canonical_dict())
        )

        # Also accept schema_version = "workflow@1" directly (with or without kind)
        alt_toml = PRD_PIPELINE_TOML.replace(
            'schema_version = 1\nkind = "workflow@1"', 'schema_version = "workflow@1"'
        )
        alt_spec = parse_and_validate_workflow_toml_wave1(
            alt_toml,
            workflow_id="builtin/prd-delivery-pipeline",
            is_builtin=True,
        )
        self.assertEqual(alt_spec.spec_digest, spec.spec_digest)

        plan = compile_workflow_plan_wave1(
            spec,
            skill_bytes=SKILL_BYTES,
            model_catalog=_make_catalog(),
            run_parameters=VALID_RUN_PARAMS,
        )
        self.assertEqual(plan.semantics_version, SEMANTICS_VERSION_WAVE1)
        self.assertEqual(plan.route_kind, "synthetic")
        self.assertEqual(plan.skill_id, "builtin/prd-delivery-pipeline-guide")
        self.assertEqual(
            sorted(plan.resolved_routes.keys()),
            ["implement_and_review:implementor", "implement_and_review:reviewer"],
        )
        self.assertEqual(plan.lane_caps.max_turns, 12)
        self.assertEqual(plan.lane_caps.max_review_rounds, 2)
        self.assertEqual(plan.lane_caps.max_spawns, 4)

        lock_dict = plan.to_lock_dict()
        self.assertEqual(
            domain_sha256(PLAN_DIGEST_DOMAIN, lock_dict["plan_body"]),
            plan.workflow_plan_digest,
        )

        # Updated skill bytes yields same spec_digest but distinct workflow_plan_digest
        plan_v2 = compile_workflow_plan_wave1(
            spec,
            skill_bytes=SKILL_BYTES + b"\nUpdated.\n",
            model_catalog=_make_catalog(),
        )
        self.assertEqual(plan_v2.spec_digest, plan.spec_digest)
        self.assertNotEqual(plan_v2.skill_sha256, plan.skill_sha256)
        self.assertNotEqual(plan_v2.workflow_plan_digest, plan.workflow_plan_digest)

    def test_t1_2_reject_user_origin_and_top_level_wave2_constructs(self) -> None:
        with self.assertRaises(WorkflowPolicyError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                PRD_PIPELINE_TOML,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=False,
            )
        self.assertEqual(ctx.exception.code, ERR_WAVE1_USER_WORKFLOW_UNSUPPORTED)

        with self.assertRaises(WorkflowPolicyError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                PRD_PIPELINE_TOML,
                workflow_id="user/my-custom-flow",
                is_builtin=True,
            )
        self.assertEqual(ctx.exception.code, ERR_WAVE1_USER_WORKFLOW_UNSUPPORTED)

        # Bad schema_version
        for bad_sv in ('schema_version = 2', 'schema_version = "workflow@2"', 'schema_version = true'):
            bad_sv_toml = PRD_PIPELINE_TOML.replace("schema_version = 1", bad_sv)
            with self.assertRaises(WorkflowSchemaError):
                parse_and_validate_workflow_toml_wave1(
                    bad_sv_toml,
                    workflow_id="builtin/prd-delivery-pipeline",
                    is_builtin=True,
                )

        # Unknown top-level key
        extra_toml = 'extra_field = "nope"\n' + PRD_PIPELINE_TOML
        with self.assertRaises(WorkflowSchemaError):
            parse_and_validate_workflow_toml_wave1(
                extra_toml,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )

        # Unsupported mode
        bad_mode_toml = PRD_PIPELINE_TOML.replace('mode = "statechart"', 'mode = "fleet_supervisor"')
        with self.assertRaises(WorkflowPolicyError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                bad_mode_toml,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )
        self.assertEqual(ctx.exception.code, ERR_WAVE1_MODE_UNSUPPORTED)

        # Supervision table forbidden
        sup_toml = PRD_PIPELINE_TOML + "\n[supervision]\nmode = 'none'\n"
        with self.assertRaises(WorkflowPolicyError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                sup_toml,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )
        self.assertEqual(ctx.exception.code, ERR_WAVE1_SUPERVISION_UNSUPPORTED)

        # Forbidden constructs: templates, timers, signal_handlers, factory_id
        for construct in (
            "\n[templates]\ngreet = 'hi'\n",
            "\n[[timers]]\nname = 't1'\ninterval_s = 60\n",
            "\n[[signal_handlers]]\nsignal = 's1'\n",
        ):
            construct_toml = PRD_PIPELINE_TOML + construct
            with self.assertRaises(WorkflowPolicyError) as ctx:
                parse_and_validate_workflow_toml_wave1(
                    construct_toml,
                    workflow_id="builtin/prd-delivery-pipeline",
                    is_builtin=True,
                )
            self.assertEqual(ctx.exception.code, ERR_WAVE1_CONSTRUCT_UNSUPPORTED)

        factory_toml = PRD_PIPELINE_TOML.replace(
            'name = "safe_run_verify"',
            'name = "safe_run_verify"\nfactory_id = "builtin/f1"',
        )
        with self.assertRaises(WorkflowPolicyError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                factory_toml,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )
        self.assertEqual(ctx.exception.code, ERR_WAVE1_CONSTRUCT_UNSUPPORTED)

    def test_t1_2_reject_every_n2_limit_field_and_surface_and_state_shape(self) -> None:
        for field in sorted(N2_ZERO_LIMIT_FIELDS):
            with self.subTest(n2_field=field):
                bad_toml = PRD_PIPELINE_TOML.replace(f"{field} = 0", f"{field} = 1")
                with self.assertRaises(WorkflowPolicyError) as ctx:
                    parse_and_validate_workflow_toml_wave1(
                        bad_toml,
                        workflow_id="builtin/prd-delivery-pipeline",
                        is_builtin=True,
                    )
                self.assertEqual(ctx.exception.code, ERR_WAVE1_N2_LIMIT_FORBIDDEN)

        # Bool False for int N2 limit must also be rejected
        bool_limit_toml = PRD_PIPELINE_TOML.replace(
            "max_total_nudges_per_run = 0", "max_total_nudges_per_run = false"
        )
        with self.assertRaises(WorkflowPolicyError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                bool_limit_toml,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )
        self.assertEqual(ctx.exception.code, ERR_WAVE1_N2_LIMIT_FORBIDDEN)

        # Disallowed dashboard metric, column, and action_chips
        for snippet in (
            PRD_PIPELINE_TOML.replace('"workflow.route_kind"', '"fleet.spend_usd"'),
            PRD_PIPELINE_TOML.replace('"updated_at"', '"nudge_count"'),
            PRD_PIPELINE_TOML.replace('type = "status_card"', 'type = "action_chips"'),
        ):
            with self.assertRaises(WorkflowPolicyError) as ctx:
                parse_and_validate_workflow_toml_wave1(
                    snippet,
                    workflow_id="builtin/prd-delivery-pipeline",
                    is_builtin=True,
                )
            self.assertEqual(ctx.exception.code, ERR_WAVE1_SURFACE_UNSUPPORTED)

        # Disallowed state shape
        bad_shape_toml = PRD_PIPELINE_TOML.replace('shape = "ship_lane"', 'shape = "scout_lane"')
        with self.assertRaises(WorkflowPolicyError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                bad_shape_toml,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )
        self.assertEqual(ctx.exception.code, ERR_WAVE1_STATE_SHAPE_UNSUPPORTED)

        # verify_argv forbidden
        verify_argv_toml = PRD_PIPELINE_TOML.replace(
            'verify_profile = "pytest_unit"',
            'verify_profile = "pytest_unit"\nverify_argv = ["pytest"]',
        )
        with self.assertRaises(WorkflowSchemaError):
            parse_and_validate_workflow_toml_wave1(
                verify_argv_toml,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )

        # Predicate and transition-level effects forbidden
        for tr_extra in ('predicate = "true"', 'effects = ["spawn_lane"]'):
            bad_tr_toml = PRD_PIPELINE_TOML.replace(
                'when = "lane_completed"',
                f'when = "lane_completed"\n{tr_extra}',
            )
            with self.assertRaises(WorkflowPolicyError) as ctx:
                parse_and_validate_workflow_toml_wave1(
                    bad_tr_toml,
                    workflow_id="builtin/prd-delivery-pipeline",
                    is_builtin=True,
                )
            self.assertEqual(ctx.exception.code, ERR_WAVE1_PREDICATE_FORBIDDEN)

    def test_t1_3_synthetic_containment_and_run_parameters_digest(self) -> None:
        # Live route in TOML rejected
        live_toml = PRD_PIPELINE_TOML.replace('route_kind = "synthetic"', 'route_kind = "live"')
        with self.assertRaises(WorkflowPolicyError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                live_toml,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )
        self.assertEqual(ctx.exception.code, ERR_WAVE1_LIVE_ROUTE_FORBIDDEN)

        spec = parse_and_validate_workflow_toml_wave1(
            PRD_PIPELINE_TOML,
            workflow_id="builtin/prd-delivery-pipeline",
            is_builtin=True,
        )
        catalog = _make_catalog()
        # Live route_kind passed to compiler rejected
        with self.assertRaises(WorkflowPolicyError) as ctx:
            compile_workflow_plan_wave1(
                spec,
                skill_bytes=SKILL_BYTES,
                model_catalog=catalog,
                route_kind="live",
            )
        self.assertEqual(ctx.exception.code, ERR_WAVE1_LIVE_ROUTE_FORBIDDEN)

        # Catalog containment checks
        live_entry = ModelCatalogEntry(
            route="synthetic:local-crew-v1",
            route_kind="live",
            provider_id="synthetic",
            model_id="local-crew-v1",
            capabilities=frozenset({"ship_lane_implementor"}),
            requires_credentials=False,
            egress_allowed=False,
            max_call_cost_microusd=0,
        )
        with self.assertRaises(WorkflowPolicyError) as ctx:
            SyntheticModelCatalog((live_entry,))
        self.assertEqual(ctx.exception.code, ERR_WAVE1_LIVE_ROUTE_FORBIDDEN)

        for bad_kwargs in (
            {"requires_credentials": True},
            {"egress_allowed": True},
            {"max_call_cost_microusd": 1},
        ):
            entry_kwargs = {
                "route": "synthetic:local-crew-v1",
                "route_kind": "synthetic",
                "provider_id": "synthetic",
                "model_id": "local-crew-v1",
                "capabilities": frozenset({"ship_lane_implementor"}),
                "requires_credentials": False,
                "egress_allowed": False,
                "max_call_cost_microusd": 0,
            }
            entry_kwargs.update(bad_kwargs)
            bad_entry = ModelCatalogEntry(**entry_kwargs)
            with self.assertRaises(WorkflowPolicyError):
                SyntheticModelCatalog((bad_entry,))

        # Hostile run_parameters override rejected
        bad_params = dict(VALID_RUN_PARAMS, route_kind="live")
        with self.assertRaises(WorkflowSchemaError):
            compile_workflow_plan_wave1(
                spec,
                skill_bytes=SKILL_BYTES,
                model_catalog=catalog,
                run_parameters=bad_params,
            )

        # Unified run_parameters_digest domain "oc-wf-params-v1:"
        self.assertEqual(RUN_PARAMS_DIGEST_DOMAIN, "oc-wf-params-v1:")
        self.assertEqual(
            compute_run_parameters_digest(VALID_RUN_PARAMS),
            domain_sha256("oc-wf-params-v1:", canonical_run_parameters(VALID_RUN_PARAMS)),
        )

    def test_t1_4_graph_cycle_headroom_and_gate_invariants(self) -> None:
        # GATE_MISSING_NON_APPROVING_ACTION
        approve_only = PRD_PIPELINE_TOML.replace(
            'actions = ["approve", "request_changes", "reject"]',
            'actions = ["approve"]',
        )
        with self.assertRaises(WorkflowSchemaError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                approve_only,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )
        self.assertEqual(ctx.exception.code, ERR_GATE_MISSING_NON_APPROVING_ACTION)

        # Cycle without max_iterations rejected by Kahn's DAG check
        unbounded_cycle = PRD_PIPELINE_TOML.replace(
            'max_iterations = 1\non_exhausted_dst = "failed"',
            "",
        )
        with self.assertRaises(WorkflowSchemaError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                unbounded_cycle,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )
        self.assertEqual(ctx.exception.code, "UNBOUNDED_CYCLE")

        # on_exhausted_dst forming a cycle back to src rejected
        bad_exhausted = PRD_PIPELINE_TOML.replace(
            'on_exhausted_dst = "failed"',
            'on_exhausted_dst = "implement_and_review"',
            1,
        )
        with self.assertRaises(WorkflowSchemaError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                bad_exhausted,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )
        self.assertEqual(ctx.exception.code, "UNBOUNDED_CYCLE")

        # Spawn headroom violation: max_spawns=3 < 1 + 1 + 2 = 4
        low_spawns = PRD_PIPELINE_TOML.replace("max_spawns = 4", "max_spawns = 3")
        with self.assertRaises(WorkflowSchemaError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                low_spawns,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )
        self.assertEqual(ctx.exception.code, "INSUFFICIENT_SPAWN_HEADROOM")

        # Unreachable state rejected
        orphan_state = (
            PRD_PIPELINE_TOML
            + '\n[[states]]\nname = "orphan"\nshape = "deterministic"\n'
            + 'initial = false\nterminal = true\naction = "terminal_cancel"\n'
        )
        with self.assertRaises(WorkflowSchemaError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                orphan_state,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )
        self.assertEqual(ctx.exception.code, "UNREACHABLE_STATES")

        # Duplicate (src, when) rejected
        dup_tr = (
            PRD_PIPELINE_TOML
            + '\n[[transitions]]\nsrc = "implement_and_review"\ndst = "failed"\nwhen = "lane_error"\n'
        )
        with self.assertRaises(WorkflowSchemaError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                dup_tr,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )
        self.assertEqual(ctx.exception.code, "DUPLICATE_TRANSITION_WHEN")

    def test_t1_5_t1_6_t1_8_scope_observe_only_and_escalate_gate(self) -> None:
        # Scope rejections
        for bad_scope in (
            'target_selector = "project_scope"',
            'target_selector = "all_running_sandboxes"',
            "allow_remote_workers = true",
        ):
            bad_scope_toml = PRD_PIPELINE_TOML.replace(
                'target_selector = "launched_targets"'
                if "target_selector" in bad_scope
                else "allow_remote_workers = false",
                bad_scope,
            )
            with self.assertRaises(WorkflowPolicyError):
                parse_and_validate_workflow_toml_wave1(
                    bad_scope_toml,
                    workflow_id="builtin/prd-delivery-pipeline",
                    is_builtin=True,
                )

        # Non-empty bound_targets with launched_targets rejected
        unexpected_bound_toml = PRD_PIPELINE_TOML.replace(
            'target_selector = "launched_targets"',
            'target_selector = "launched_targets"\nbound_targets = ["sb-1"]',
        )
        with self.assertRaises(WorkflowSchemaError):
            parse_and_validate_workflow_toml_wave1(
                unexpected_bound_toml,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )

        # Empty bound_targets with target_selector = "bound_targets" rejected
        empty_bound_toml = PRD_PIPELINE_TOML.replace(
            'target_selector = "launched_targets"',
            'target_selector = "bound_targets"',
        )
        with self.assertRaises(WorkflowSchemaError):
            parse_and_validate_workflow_toml_wave1(
                empty_bound_toml,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )

        # observe_only with ship_lane rejected
        observe_toml = PRD_PIPELINE_TOML.replace(
            'autonomy = "nudge_bounded"', 'autonomy = "observe_only"'
        )
        with self.assertRaises(WorkflowPolicyError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                observe_toml,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )
        self.assertEqual(ctx.exception.code, ERR_OBSERVE_ONLY_EFFECT_FORBIDDEN)

        # on_timeout = "escalate" with self-loop gate_timeout_escalate + gate_timeout_fail passes
        escalate_toml = PRD_PIPELINE_TOML.replace(
            'on_timeout = "fail"', 'on_timeout = "escalate"'
        ) + (
            '\n[[transitions]]\nsrc = "prd_human_review"\n'
            'dst = "prd_human_review"\nwhen = "gate_timeout_escalate"\n'
        )
        esc_spec = parse_and_validate_workflow_toml_wave1(
            escalate_toml,
            workflow_id="builtin/prd-delivery-pipeline",
            is_builtin=True,
        )
        self.assertEqual(esc_spec.state_map["prd_human_review"].on_timeout, "escalate")

        # Cross-state gate_timeout_escalate rejected
        bad_escalate_toml = PRD_PIPELINE_TOML.replace(
            'on_timeout = "fail"', 'on_timeout = "escalate"'
        ) + (
            '\n[[transitions]]\nsrc = "prd_human_review"\n'
            'dst = "failed"\nwhen = "gate_timeout_escalate"\n'
        )
        with self.assertRaises(WorkflowSchemaError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                bad_escalate_toml,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )
        self.assertEqual(ctx.exception.code, "INVALID_ESCALATE_DST")

    def test_verify_snapshot_integrity_full_tamper_matrix(self) -> None:
        spec = parse_and_validate_workflow_toml_wave1(
            PRD_PIPELINE_TOML,
            workflow_id="builtin/prd-delivery-pipeline",
            is_builtin=True,
        )
        plan = compile_workflow_plan_wave1(
            spec,
            skill_bytes=SKILL_BYTES,
            model_catalog=_make_catalog(),
            run_parameters=VALID_RUN_PARAMS,
        )
        lock_dict = plan.to_lock_dict()
        lock_json = canonical_json_str(lock_dict)
        verify_kwargs = {
            "expected_plan_digest": plan.workflow_plan_digest,
            "expected_spec_digest": plan.spec_digest,
            "expected_workflow_id": plan.workflow_id,
            "expected_route_kind": "synthetic",
            "expected_semantics_version": SEMANTICS_VERSION_WAVE1,
            "expected_skill_sha256": plan.skill_sha256,
            "expected_autonomy": "nudge_bounded",
        }

        self.assertTrue(verify_snapshot_integrity(lock_dict, **verify_kwargs))
        self.assertTrue(verify_snapshot_integrity(lock_json, **verify_kwargs))
        self.assertTrue(verify_snapshot_integrity(lock_json.encode("utf-8"), **verify_kwargs))

        # Tamper EVERY shared top-level key while leaving plan_body untouched
        tamper_values = {
            "workflow_id": "builtin/other-workflow",
            "spec_digest": "f" * 64,
            "semantics_version": "wave2-statechart-v1",
            "autonomy": "observe_only",
            "route_kind": "live",
            "excerpt_disclosure": "opt_in",
            "skill_sha256": "e" * 64,
            "reachable_effects": ["spawn_lane"],
            "limits": {"tick_interval_s": 999},
            "resolved_routes": {},
        }
        self.assertEqual(set(tamper_values.keys()), set(LOCK_BODY_SHARED_KEYS))
        for key, bad_val in tamper_values.items():
            with self.subTest(tampered_top_level_key=key):
                tampered = copy.deepcopy(lock_dict)
                tampered[key] = bad_val
                self.assertFalse(verify_snapshot_integrity(tampered, **verify_kwargs))
                with self.assertRaises(WorkflowStoreError) as ctx:
                    require_snapshot_integrity(tampered, **verify_kwargs)
                self.assertEqual(ctx.exception.code, ERR_SNAPSHOT_INTEGRITY_FAILED)

        # Tamper workflow_plan_digest top-level field (including non-ASCII input)
        tampered_pd = copy.deepcopy(lock_dict)
        tampered_pd["workflow_plan_digest"] = "0" * 64
        self.assertFalse(verify_snapshot_integrity(tampered_pd, **verify_kwargs))

        non_ascii_pd = copy.deepcopy(lock_dict)
        non_ascii_pd["workflow_plan_digest"] = "é" * 64
        self.assertFalse(verify_snapshot_integrity(non_ascii_pd, **verify_kwargs))

        # Tamper plan_body directly
        tampered_body = copy.deepcopy(lock_dict)
        tampered_body["plan_body"]["skill_slug"] = "tampered-slug"
        self.assertFalse(verify_snapshot_integrity(tampered_body, **verify_kwargs))

        # Tamper expected_* arguments (run-row mismatch)
        for exp_key, bad_exp in (
            ("expected_workflow_id", "builtin/other-workflow"),
            ("expected_spec_digest", "b" * 64),
            ("expected_plan_digest", "c" * 64),
            ("expected_route_kind", "live"),
            ("expected_semantics_version", "wave0"),
            ("expected_skill_sha256", "d" * 64),
            ("expected_autonomy", "observe_only"),
        ):
            with self.subTest(mismatched_expected=exp_key):
                bad_kwargs = dict(verify_kwargs)
                bad_kwargs[exp_key] = bad_exp
                self.assertFalse(verify_snapshot_integrity(lock_dict, **bad_kwargs))

        # Verify PinnedLaneRouteBinding mapping path works cleanly
        plan_from_map = compile_workflow_plan_wave1(
            spec,
            skill_bytes=SKILL_BYTES,
            model_catalog={
                "implement_and_review:implementor": PinnedLaneRouteBinding(
                    state_name="implement_and_review",
                    role="implementor",
                    route="synthetic:local-crew-v1",
                    route_kind="synthetic",
                    provider_id="synthetic",
                    model_id="local-crew-v1",
                    capabilities=("ship_lane_implementor", "ship_lane_reviewer"),
                ),
                "implement_and_review:reviewer": PinnedLaneRouteBinding(
                    state_name="implement_and_review",
                    role="reviewer",
                    route="synthetic:local-crew-v1",
                    route_kind="synthetic",
                    provider_id="synthetic",
                    model_id="local-crew-v1",
                    capabilities=("ship_lane_implementor", "ship_lane_reviewer"),
                ),
            },
        )
        self.assertEqual(plan_from_map.workflow_plan_digest, plan.workflow_plan_digest)

    def test_review_regressions_p1_p2_p3(self) -> None:
        spec = parse_and_validate_workflow_toml_wave1(
            PRD_PIPELINE_TOML,
            workflow_id="builtin/prd-delivery-pipeline",
            is_builtin=True,
        )
        plan = compile_workflow_plan_wave1(
            spec,
            skill_bytes=SKILL_BYTES,
            model_catalog=_make_catalog(),
            run_parameters=VALID_RUN_PARAMS,
        )
        valid_bindings = {
            "implement_and_review:implementor": PinnedLaneRouteBinding(
                state_name="implement_and_review",
                role="implementor",
                route="synthetic:local-crew-v1",
                route_kind="synthetic",
                provider_id="synthetic",
                model_id="local-crew-v1",
                capabilities=("ship_lane_implementor",),
            ),
            "implement_and_review:reviewer": PinnedLaneRouteBinding(
                state_name="implement_and_review",
                role="reviewer",
                route="synthetic:local-crew-v1",
                route_kind="synthetic",
                provider_id="synthetic",
                model_id="local-crew-v1",
                capabilities=("ship_lane_reviewer",),
            ),
        }

        # P1-1: Mapping path rejects ship_lane state with route_kind="live"
        live_states = tuple(
            replace(s, route_kind="live") if s.shape == "ship_lane" else s for s in spec.states
        )
        live_spec = replace(spec, states=live_states)
        with self.assertRaises(WorkflowPolicyError) as ctx:
            compile_workflow_plan_wave1(
                live_spec,
                skill_bytes=SKILL_BYTES,
                model_catalog=valid_bindings,
            )
        self.assertEqual(ctx.exception.code, ERR_WAVE1_LIVE_ROUTE_FORBIDDEN)

        verify_kwargs = {
            "expected_plan_digest": plan.workflow_plan_digest,
            "expected_spec_digest": plan.spec_digest,
            "expected_workflow_id": plan.workflow_id,
            "expected_route_kind": "synthetic",
            "expected_semantics_version": SEMANTICS_VERSION_WAVE1,
            "expected_skill_sha256": plan.skill_sha256,
        }

        # P1-2: Invalid UTF-8 bytes & duplicate JSON keys fail closed (False)
        self.assertFalse(verify_snapshot_integrity(b"\xff\xfe", **verify_kwargs))
        dup_json = '{"workflow_id":"builtin/evil",' + canonical_json_str(plan.to_lock_dict())[1:]
        self.assertFalse(verify_snapshot_integrity(dup_json, **verify_kwargs))

        # P1-3: Extra top-level keys, tampered/missing workflow_rev/source_provenance, bad provider_id
        lock_dict = plan.to_lock_dict()
        extra_key_lock = copy.deepcopy(lock_dict)
        extra_key_lock["injected_key"] = "live"
        self.assertFalse(verify_snapshot_integrity(extra_key_lock, **verify_kwargs))

        for field, bad_val in (("workflow_rev", 999), ("workflow_rev", True), ("source_provenance", "user")):
            tampered = copy.deepcopy(lock_dict)
            tampered[field] = bad_val
            self.assertFalse(verify_snapshot_integrity(tampered, **verify_kwargs))

        missing_rev = copy.deepcopy(lock_dict)
        del missing_rev["workflow_rev"]
        self.assertFalse(verify_snapshot_integrity(missing_rev, **verify_kwargs))

        bad_prov_lock = copy.deepcopy(lock_dict)
        bad_prov_lock["plan_body"]["resolved_routes"]["implement_and_review:implementor"]["provider_id"] = "openai"
        bad_prov_lock["resolved_routes"]["implement_and_review:implementor"]["provider_id"] = "openai"
        re_digest = domain_sha256(PLAN_DIGEST_DOMAIN, bad_prov_lock["plan_body"])
        bad_prov_lock["workflow_plan_digest"] = re_digest
        self.assertFalse(
            verify_snapshot_integrity(
                bad_prov_lock,
                expected_plan_digest=re_digest,
                expected_spec_digest=plan.spec_digest,
                expected_workflow_id=plan.workflow_id,
                expected_route_kind="synthetic",
                expected_semantics_version=SEMANTICS_VERSION_WAVE1,
            )
        )

        # P2-4: Mapping-supplied binding enforces type, model_id, route prefix, and role capabilities
        for bad_binding in (
            "not-a-binding",
            PinnedLaneRouteBinding(
                state_name="implement_and_review",
                role="implementor",
                route="synthetic:local-crew-v1",
                route_kind="synthetic",
                provider_id="synthetic",
                model_id="../evil",
                capabilities=("ship_lane_implementor",),
            ),
            PinnedLaneRouteBinding(
                state_name="implement_and_review",
                role="implementor",
                route="synthetic:local-crew-v1",
                route_kind="synthetic",
                provider_id="synthetic",
                model_id="local-crew-v1",
                capabilities=("ship_lane_reviewer",),
            ),
            PinnedLaneRouteBinding(
                state_name="implement_and_review",
                role="implementor",
                route="synthetic:local-crew-v1",
                route_kind="synthetic",
                provider_id="synthetic",
                model_id="local-crew-v1",
                capabilities=(),
            ),
        ):
            bad_map = dict(valid_bindings)
            bad_map["implement_and_review:implementor"] = bad_binding  # type: ignore[assignment]
            with self.assertRaises(WorkflowSchemaError):
                compile_workflow_plan_wave1(
                    spec,
                    skill_bytes=SKILL_BYTES,
                    model_catalog=bad_map,
                )

        # P2-5: assert_plan_integrity catches mutated limits_snapshot / lane_caps
        corrupted_plan = copy.deepcopy(plan)
        corrupted_plan.limits_snapshot["tick_interval_s"] = 99999
        with self.assertRaises(WorkflowStoreError) as ctx:
            assert_plan_integrity(corrupted_plan)
        self.assertEqual(ctx.exception.code, ERR_SNAPSHOT_INTEGRITY_FAILED)

        # P3-8: Mutating returned to_lock_dict() does not mutate plan.plan_body or limits_snapshot
        returned = plan.to_lock_dict()
        returned["plan_body"]["workflow_id"] = "builtin/mutated"
        returned["limits"]["tick_interval_s"] = 99999
        self.assertEqual(plan.plan_body["workflow_id"], "builtin/prd-delivery-pipeline")
        self.assertEqual(plan.limits_snapshot["tick_interval_s"], 15)

        # P2-6: Huge TOML int / float / NaN / Inf / negative N2 spend limits fail closed (no OverflowError)
        for bad_spend in ("0.0001", "-1", "nan", "inf", "1" + "0" * 400):
            with self.subTest(bad_spend=bad_spend):
                bad_spend_toml = PRD_PIPELINE_TOML.replace(
                    "max_decisions_spend_usd = 0",
                    f"max_decisions_spend_usd = {bad_spend}",
                )
                with self.assertRaises(WorkflowPolicyError) as ctx:
                    parse_and_validate_workflow_toml_wave1(
                        bad_spend_toml,
                        workflow_id="builtin/prd-delivery-pipeline",
                        is_builtin=True,
                    )
                self.assertEqual(ctx.exception.code, ERR_WAVE1_N2_LIMIT_FORBIDDEN)

        # P3-7: Truthy non-bool is_builtin rejected
        for bad_builtin in (1, "true", "false"):
            with self.assertRaises(WorkflowPolicyError) as ctx:
                parse_and_validate_workflow_toml_wave1(
                    PRD_PIPELINE_TOML,
                    workflow_id="builtin/prd-delivery-pipeline",
                    is_builtin=bad_builtin,  # type: ignore[arg-type]
                )
            self.assertEqual(ctx.exception.code, ERR_WAVE1_USER_WORKFLOW_UNSUPPORTED)

    def test_review_regressions_graph_and_lifecycle_edges(self) -> None:
        # 0 initial states
        zero_init_toml = PRD_PIPELINE_TOML.replace("initial = true", "initial = false")
        with self.assertRaises(WorkflowSchemaError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                zero_init_toml,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )
        self.assertEqual(ctx.exception.code, "INVALID_INITIAL_COUNT")

        # 2 initial states
        two_init_toml = PRD_PIPELINE_TOML.replace(
            'name = "safe_run_verify"\nshape = "deterministic"\ninitial = false',
            'name = "safe_run_verify"\nshape = "deterministic"\ninitial = true',
        )
        with self.assertRaises(WorkflowSchemaError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                two_init_toml,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )
        self.assertEqual(ctx.exception.code, "INVALID_INITIAL_COUNT")

        # initial=true and terminal=true on same state
        init_term_toml = PRD_PIPELINE_TOML.replace(
            'name = "completed"\nshape = "deterministic"\ninitial = false\nterminal = true',
            'name = "completed"\nshape = "deterministic"\ninitial = true\nterminal = true',
        )
        with self.assertRaises(WorkflowSchemaError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                init_term_toml,
                workflow_id="builtin/prd-delivery-pipeline",
                is_builtin=True,
            )
        self.assertEqual(ctx.exception.code, "INITIAL_CANNOT_BE_TERMINAL")

        # 0 terminal states
        no_terminal_toml = """
schema_version = "workflow@1"
id = "builtin/no-term"
mode = "statechart"
autonomy = "nudge_bounded"
orchestrator_skill = "builtin/guide"

[scope]
target_selector = "bound_targets"
bound_targets = ["sb-1"]

[[states]]
name = "s1"
shape = "deterministic"
initial = true
terminal = false
action = "safe_run_verify"
verify_profile = "pytest_unit"

[[transitions]]
src = "s1"
dst = "s1"
when = "verify_passed"
"""
        with self.assertRaises(WorkflowSchemaError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                no_terminal_toml, workflow_id="builtin/no-term", is_builtin=True
            )
        self.assertEqual(ctx.exception.code, "MISSING_TERMINAL_STATE")

        # Terminal state with outgoing transition
        term_out = (
            PRD_PIPELINE_TOML
            + '\n[[transitions]]\nsrc = "completed"\ndst = "failed"\nwhen = "verify_passed"\n'
        )
        with self.assertRaises(WorkflowSchemaError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                term_out, workflow_id="builtin/prd-delivery-pipeline", is_builtin=True
            )
        self.assertEqual(ctx.exception.code, "TERMINAL_OUTGOING_TRANSITION")

        # on_timeout = "escalate" missing gate_timeout_fail
        esc_missing_fail = PRD_PIPELINE_TOML.replace(
            'on_timeout = "fail"', 'on_timeout = "escalate"'
        ).replace(
            '[[transitions]]\nsrc = "prd_human_review"\ndst = "failed"\nwhen = "gate_timeout_fail"',
            '[[transitions]]\nsrc = "prd_human_review"\ndst = "prd_human_review"\nwhen = "gate_timeout_escalate"',
        )
        with self.assertRaises(WorkflowSchemaError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                esc_missing_fail, workflow_id="builtin/prd-delivery-pipeline", is_builtin=True
            )
        self.assertEqual(ctx.exception.code, "INCOMPLETE_WHEN_COVERAGE")

        # Indirect back-edge spawn headroom: gate back-edge targets pre_check -> implement_and_review
        indirect_toml = """
schema_version = "workflow@1"
id = "builtin/indirect-headroom"
mode = "statechart"
autonomy = "nudge_bounded"
orchestrator_skill = "builtin/guide"

[scope]
target_selector = "launched_targets"

[[states]]
name = "pre_check"
shape = "deterministic"
initial = true
terminal = false
action = "safe_run_verify"
verify_profile = "pytest_unit"

[[states]]
name = "implement"
shape = "ship_lane"
initial = false
terminal = false
sandbox_profile = "builtin/dev-worker"
route_kind = "synthetic"
implementor_route = "synthetic:local-crew-v1"
reviewer_route = "synthetic:local-crew-v1"
max_turns = 8
max_review_rounds = 1
max_spawns = 2

[[states]]
name = "review_gate"
shape = "human_gate_async"
initial = false
terminal = false
ttl_s = 3600
on_timeout = "fail"
actions = ["approve", "request_changes", "reject"]
require_commit_pin = true

[[states]]
name = "done"
shape = "deterministic"
initial = false
terminal = true
action = "terminal_complete"

[[states]]
name = "rejected"
shape = "deterministic"
initial = false
terminal = true
action = "terminal_reject"

[[states]]
name = "failed"
shape = "deterministic"
initial = false
terminal = true
action = "terminal_fail"

[[transitions]]
src = "pre_check"
dst = "implement"
when = "verify_passed"

[[transitions]]
src = "pre_check"
dst = "failed"
when = "verify_failed"

[[transitions]]
src = "pre_check"
dst = "failed"
when = "verify_probe_error"

[[transitions]]
src = "implement"
dst = "review_gate"
when = "lane_completed"

[[transitions]]
src = "implement"
dst = "failed"
when = "lane_error"

[[transitions]]
src = "implement"
dst = "failed"
when = "lane_turn_limit"

[[transitions]]
src = "implement"
dst = "failed"
when = "lane_spawn_limit"

[[transitions]]
src = "review_gate"
dst = "done"
when = "gate_approve"

[[transitions]]
src = "review_gate"
dst = "pre_check"
when = "gate_request_changes"
max_iterations = 2
on_exhausted_dst = "failed"

[[transitions]]
src = "review_gate"
dst = "rejected"
when = "gate_reject"

[[transitions]]
src = "review_gate"
dst = "failed"
when = "gate_timeout_fail"
"""
        # max_spawns=2 < 1 + 2 = 3 (indirect back-edge via pre_check -> implement)
        with self.assertRaises(WorkflowSchemaError) as ctx:
            parse_and_validate_workflow_toml_wave1(
                indirect_toml, workflow_id="builtin/indirect-headroom", is_builtin=True
            )
        self.assertEqual(ctx.exception.code, "INSUFFICIENT_SPAWN_HEADROOM")

        # Raising max_spawns=3 passes
        ok_indirect = parse_and_validate_workflow_toml_wave1(
            indirect_toml.replace("max_spawns = 2", "max_spawns = 3"),
            workflow_id="builtin/indirect-headroom",
            is_builtin=True,
        )
        self.assertEqual(ok_indirect.state_map["implement"].max_spawns, 3)


def _dict_row_factory(cursor: sqlite3.Cursor, row: tuple[object, ...]) -> dict[str, object]:
    return {col[0]: row[idx] for idx, col in enumerate(cursor.description)}


class TestLeasePortSecurityAndResumedGrantSpec(unittest.TestCase):
    def setUp(self) -> None:
        self.incarnation = "a" * 64
        self.port = InMemoryWorkflowLeasePort(self.incarnation)
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute(
            "CREATE TABLE workflow_generation_seq (id INTEGER PRIMARY KEY, next_generation INTEGER NOT NULL)"
        )
        self.limits_digest = "d" * 64
        self.req = WorkflowRunLeaseRequest(
            workflow_id="builtin/prd-delivery-pipeline",
            spec_digest="1" * 64,
            workflow_plan_digest="2" * 64,
            semantics_version=SEMANTICS_VERSION_WAVE1,
            route_kind="synthetic",
            instance_name="prd-run-01",
            owner_principal="op-local-1",
            owner_role="operator",
            autonomy="nudge_bounded",
            requested_target_scope=EffectiveTargetScope(target_selector="launched_targets"),
            run_parameters_digest="3" * 64,
            reachable_effects=frozenset({"spawn_lane", "acquire_lane_lease"}),
            lane_caps=LaneCaps(max_turns=12, max_review_rounds=2, max_spawns=4),
            max_decisions_spend_microusd=0,
            max_blind_check_spend_microusd=0,
            requested_ttl_us=300_000_000,
            limits_digest=self.limits_digest,
        )
        self.valid_conf = OperatorDisplayConfirmation(
            workflow_plan_digest=self.req.workflow_plan_digest,
            spec_digest=self.req.spec_digest,
            reachable_effects=self.req.reachable_effects,
            route_kind=self.req.route_kind,
            run_parameters_digest=self.req.run_parameters_digest,
            limits_digest=self.limits_digest,
            confirmed_by="op-local-1",
            confirmed_at_us=1_760_000_000_000_000,
        )

    def tearDown(self) -> None:
        self.conn.close()

    def test_s2_principal_channel_defaults_closed_and_enforced(self) -> None:
        self.assertEqual(
            VALID_PRINCIPAL_CHANNELS,
            frozenset({"local_cli_attended", "dashboard_http", "orchestrator_mcp", "host_internal"}),
        )
        default_op = Principal(role=Role.OPERATOR, identifier="op-local-1")
        self.assertEqual(default_op.channel, "dashboard_http")

        for forbidden_channel in ("dashboard_http", "orchestrator_mcp", "host_internal"):
            actor = Principal(
                role=Role.OPERATOR,
                identifier="op-local-1",
                channel=forbidden_channel,  # type: ignore[arg-type]
            )
            with self.assertRaises(WorkflowAuthError) as ctx:
                self.port.mint_operator_lease(
                    self.conn,
                    actor,
                    self.req,
                    display_confirmation=self.valid_conf,
                    now_us=1_760_000_000_000_000,
                )
            self.assertEqual(ctx.exception.code, "UNSUPPORTED_CHANNEL")

        non_op = Principal(
            role=Role.ORCHESTRATOR,
            identifier="orch-1",
            channel="local_cli_attended",
        )
        with self.assertRaises(WorkflowAuthError) as ctx:
            self.port.mint_operator_lease(
                self.conn,
                non_op,
                self.req,
                display_confirmation=self.valid_conf,
                now_us=1_760_000_000_000_000,
            )
        self.assertEqual(ctx.exception.code, ERR_UNSUPPORTED_ROLE)

    def test_s2_display_confirmation_validation_and_success_with_dict_row_factory(self) -> None:
        attended_op = Principal(
            role=Role.OPERATOR,
            identifier="op-local-1",
            channel="local_cli_attended",
        )

        # Forged / non-hex limits_digest rejected
        bad_hex_conf = replace(self.valid_conf, limits_digest="not-a-sha256")
        with self.assertRaises(WorkflowSchemaError):
            self.port.mint_operator_lease(
                self.conn,
                attended_op,
                self.req,
                display_confirmation=bad_hex_conf,
                now_us=1_760_000_000_000_000,
            )

        # Mismatched limits_digest against req.limits_digest rejected
        mismatched_limits_conf = replace(self.valid_conf, limits_digest="e" * 64)
        with self.assertRaises(WorkflowAuthError) as ctx:
            self.port.mint_operator_lease(
                self.conn,
                attended_op,
                self.req,
                display_confirmation=mismatched_limits_conf,
                now_us=1_760_000_000_000_000,
            )
        self.assertEqual(ctx.exception.code, ERR_OPERATOR_RECONFIRM_REQUIRED)

        # Wrong confirmed_by rejected
        wrong_actor_conf = replace(self.valid_conf, confirmed_by="op-other-2")
        with self.assertRaises(WorkflowAuthError) as ctx:
            self.port.mint_operator_lease(
                self.conn,
                attended_op,
                self.req,
                display_confirmation=wrong_actor_conf,
                now_us=1_760_000_000_000_000,
            )
        self.assertEqual(ctx.exception.code, ERR_OPERATOR_RECONFIRM_REQUIRED)

        # Negative confirmed_at_us rejected
        neg_time_conf = replace(self.valid_conf, confirmed_at_us=-1)
        with self.assertRaises(WorkflowSchemaError):
            self.port.mint_operator_lease(
                self.conn,
                attended_op,
                self.req,
                display_confirmation=neg_time_conf,
                now_us=1_760_000_000_000_000,
            )

        # Non-OperatorDisplayConfirmation rejected
        with self.assertRaises(WorkflowAuthError) as ctx:
            self.port.mint_operator_lease(
                self.conn,
                attended_op,
                self.req,
                display_confirmation=None,  # type: ignore[arg-type]
                now_us=1_760_000_000_000_000,
            )
        self.assertEqual(ctx.exception.code, ERR_OPERATOR_RECONFIRM_REQUIRED)

        # Valid local_cli_attended mint succeeds with default tuple row_factory
        grant1 = self.port.mint_operator_lease(
            self.conn,
            attended_op,
            self.req,
            display_confirmation=self.valid_conf,
            now_us=1_760_000_000_000_000,
        )
        self.assertEqual(grant1.grant_generation, 1)
        self.assertEqual(grant1.daemon_incarnation, self.incarnation)

        # Also works seamlessly with dict row_factory
        self.conn.row_factory = _dict_row_factory
        grant2 = self.port.mint_operator_lease(
            self.conn,
            attended_op,
            self.req,
            display_confirmation=self.valid_conf,
            now_us=1_760_000_000_000_000,
        )
        self.assertEqual(grant2.grant_generation, 2)

    def test_s2_actor_identifier_validated_across_lease_methods(self) -> None:
        bad_actor = Principal(
            role=Role.OPERATOR,
            identifier="bad/id with spaces",
            channel="local_cli_attended",
        )
        with self.assertRaises(WorkflowSchemaError):
            self.port.propose_run_lease(
                bad_actor,
                self.req,
                expected_workflow_plan_digest=self.req.workflow_plan_digest,
            )
        with self.assertRaises(WorkflowSchemaError):
            self.port.mint_operator_lease(
                self.conn,
                bad_actor,
                self.req,
                display_confirmation=self.valid_conf,
                now_us=1_760_000_000_000_000,
            )
        with self.assertRaises(WorkflowSchemaError):
            self.port.mint_auto_observer_lease(
                self.conn,
                bad_actor,
                self.req,
                1_760_000_000_000_000,
            )
        with self.assertRaises(WorkflowSchemaError):
            self.port.revoke_lease(bad_actor, "wfrun_missing", "test")

    def test_g4_resumed_grant_spec_preserves_sub_caps_and_remote_workers(self) -> None:
        scope = EffectiveTargetScope(
            target_selector="bound_targets",
            bound_targets=("sb-1",),
            allow_remote_workers=True,
        )
        spec = ResumedGrantSpec(
            run_id="wfrun_resumed_1",
            workflow_id="builtin/prd-delivery-pipeline",
            spec_digest="1" * 64,
            workflow_plan_digest="2" * 64,
            semantics_version=SEMANTICS_VERSION_WAVE1,
            route_kind="synthetic",
            instance_name="prd-run-01",
            run_parameters_digest="3" * 64,
            grant_generation=7,
            owner_principal="op-local-1",
            owner_role="operator",
            autonomy="nudge_bounded",
            effective_target_scope=scope,
            lane_caps=LaneCaps(max_turns=12, max_review_rounds=2, max_spawns=4),
            issued_at_us=1_760_000_000_000_000,
            expires_at_us=1_760_000_300_000_000,
            nudge_caps_json='{"max_total":3}',
            decisions_caps_json='{"max_spend_microusd":0}',
            blind_check_caps_json='{"max_spend_microusd":500}',
        )
        grant = self.port.record_resumed_grant(spec)
        self.assertEqual(grant.run_id, "wfrun_resumed_1")
        self.assertEqual(grant.grant_generation, 7)
        self.assertTrue(grant.effective_target_scope.allow_remote_workers)
        self.assertEqual(grant.effective_target_scope.bound_targets, ("sb-1",))
        self.assertEqual(grant.nudge_caps_json, '{"max_total":3}')
        self.assertEqual(grant.decisions_caps_json, '{"max_spend_microusd":0}')
        self.assertEqual(grant.blind_check_caps_json, '{"max_spend_microusd":500}')
        self.assertEqual(self.port.get_grant("wfrun_resumed_1"), grant)

    def test_s2_non_ascii_digests_fail_closed_without_type_error(self) -> None:
        attended_op = Principal(
            role=Role.OPERATOR,
            identifier="op-local-1",
            channel="local_cli_attended",
        )
        non_ascii_digest = "é" * 64

        # propose_run_lease with non-ASCII req.workflow_plan_digest raises WorkflowLeaseError
        non_ascii_req = replace(self.req, workflow_plan_digest=non_ascii_digest)
        with self.assertRaises(WorkflowLeaseError) as ctx:
            self.port.propose_run_lease(
                attended_op,
                non_ascii_req,
                expected_workflow_plan_digest=self.req.workflow_plan_digest,
            )
        self.assertEqual(ctx.exception.code, "PLAN_DIGEST_MISMATCH")

        # _verify_display_confirmation with non-ASCII workflow_plan_digest raises WorkflowAuthError
        non_ascii_conf = replace(self.valid_conf, workflow_plan_digest=non_ascii_digest)
        with self.assertRaises(WorkflowAuthError) as auth_ctx:
            self.port.mint_operator_lease(
                self.conn,
                attended_op,
                self.req,
                display_confirmation=non_ascii_conf,
                now_us=1_760_000_000_000_000,
            )
        self.assertEqual(auth_ctx.exception.code, ERR_OPERATOR_RECONFIRM_REQUIRED)

        # verify_active_lease with non-ASCII expected_plan_digest raises WorkflowLeaseError
        grant = self.port.mint_operator_lease(
            self.conn,
            attended_op,
            self.req,
            display_confirmation=self.valid_conf,
            now_us=1_760_000_000_000_000,
        )
        with self.assertRaises(WorkflowLeaseError) as lease_ctx:
            self.port.verify_active_lease(
                self.conn,
                run_id=grant.run_id,
                grant_generation=grant.grant_generation,
                expected_plan_digest=non_ascii_digest,
                expected_spec_digest=grant.spec_digest,
                expected_route_kind=grant.route_kind,
                expected_semantics_version=grant.semantics_version,
                expected_instance_name=grant.instance_name,
                expected_run_parameters_digest=grant.run_parameters_digest,
                now_us=1_760_000_000_000_000,
            )
        self.assertEqual(lease_ctx.exception.code, "LEASE_PIN_MISMATCH")


class PlanRefusalTests(unittest.TestCase):
    """Catalog, binding, compile and lock refusals that the pipeline tests do not reach."""

    ENTRY = {
        "route": "synthetic:local-crew-v1", "route_kind": "synthetic", "provider_id": "synthetic",
        "model_id": "local-crew-v1", "capabilities": frozenset({"ship_lane_implementor", "ship_lane_reviewer"}),
        "requires_credentials": False, "egress_allowed": False, "max_call_cost_microusd": 0,
    }

    def setUp(self) -> None:
        self.spec = parse_and_validate_workflow_toml_wave1(
            PRD_PIPELINE_TOML, workflow_id="builtin/prd-delivery-pipeline", is_builtin=True,
        )
        self.plan = compile_workflow_plan_wave1(
            self.spec, skill_bytes=SKILL_BYTES, model_catalog=_make_catalog(), run_parameters=VALID_RUN_PARAMS,
        )

    def binding(self, **changes):
        values = {"state_name": "implement_and_review", "role": "implementor", "route": "synthetic:local-crew-v1",
                  "route_kind": "synthetic", "provider_id": "synthetic", "model_id": "local-crew-v1",
                  "capabilities": ("ship_lane_implementor", "ship_lane_reviewer")}
        values.update(changes)
        return PinnedLaneRouteBinding(**values)

    def test_catalog_entries_must_be_strictly_typed_synthetic_routes(self) -> None:
        self.assertEqual(ModelCatalogEntry(**self.ENTRY).to_canonical_dict()["route"], "synthetic:local-crew-v1")
        for changes, error in (
            ({"requires_credentials": 0}, WorkflowPolicyError),
            ({"max_call_cost_microusd": 0.0}, WorkflowPolicyError),
            ({"model_id": "Bad Model"}, WorkflowSchemaError),
            ({"provider_id": "openai"}, WorkflowSchemaError),
            ({"capabilities": frozenset()}, WorkflowSchemaError),
        ):
            with self.subTest(changes=changes), self.assertRaises(error):
                SyntheticModelCatalog((ModelCatalogEntry(**{**self.ENTRY, **changes}),))
        with self.assertRaises(WorkflowSchemaError):
            SyntheticModelCatalog((ModelCatalogEntry(**self.ENTRY), ModelCatalogEntry(**self.ENTRY)))

    def test_catalog_admits_only_declared_synthetic_known_routes(self) -> None:
        catalog = _make_catalog()
        with self.assertRaises(WorkflowPolicyError):
            catalog.admit_lane_route(declared_route_kind="live", route="synthetic:local-crew-v1")
        with self.assertRaises(WorkflowSchemaError):
            catalog.admit_lane_route(declared_route_kind="synthetic", route="synthetic:unknown")
        catalog._by_route["synthetic:local-crew-v1"] = ModelCatalogEntry(**{**self.ENTRY, "egress_allowed": True})
        with self.assertRaises(WorkflowPolicyError):
            catalog.admit_lane_route(declared_route_kind="synthetic", route="synthetic:local-crew-v1")
        for lookup in (lambda: catalog.lookup_decisions("r", "m"), lambda: catalog.lookup_blind_profile("p")):
            with self.assertRaises(WorkflowPolicyError):
                lookup()

    def test_pinned_bindings_must_match_their_state_route_and_capabilities(self) -> None:
        validate = plan_module._validate_pinned_binding
        expected = {"expected_state": "implement_and_review", "expected_role": "implementor",
                    "expected_route": "synthetic:local-crew-v1", "required_capability": "ship_lane_implementor"}
        self.assertEqual(validate(self.binding(), **expected), self.binding())
        for changes, error in (
            ({"route_kind": "live"}, WorkflowPolicyError),
            ({"provider_id": "openai"}, WorkflowPolicyError),
            ({"route": "synthetic:other-model"}, WorkflowSchemaError),
            ({"state_name": "other_state"}, WorkflowSchemaError),
            ({"capabilities": ("ship_lane_implementor", 7)}, WorkflowSchemaError),
        ):
            with self.subTest(changes=changes), self.assertRaises(error):
                validate(self.binding(**changes), **expected)

    def test_route_resolution_needs_every_lane_route_and_binding(self) -> None:
        state = next(state for state in self.spec.states if state.shape == "ship_lane")
        without_route = replace(self.spec, states=tuple(
            replace(item, implementor_route=None) if item is state else item for item in self.spec.states))
        with self.assertRaises(WorkflowSchemaError):
            plan_module._resolve_routes_from_catalog(without_route, _make_catalog())
        with self.assertRaises(WorkflowSchemaError):
            plan_module._resolve_state_routes_from_mapping(state, {})
        bindings = {f"{state.name}:implementor": self.binding(), f"{state.name}:reviewer": self.binding(role="reviewer")}
        with self.assertRaises(WorkflowSchemaError):
            plan_module._resolve_state_routes_from_mapping(replace(state, implementor_route=None), bindings)

    def test_compile_needs_skill_bytes_and_a_known_catalog_type(self) -> None:
        for skill_bytes, catalog in ((b"", _make_catalog()), (SKILL_BYTES, ("not", "a", "catalog"))):
            with self.subTest(catalog=type(catalog).__name__), self.assertRaises(WorkflowSchemaError):
                compile_workflow_plan_wave1(self.spec, skill_bytes=skill_bytes, model_catalog=catalog)

    def test_plan_integrity_refuses_each_tampered_field(self) -> None:
        state = next(state for state in self.spec.states if state.shape == "ship_lane")
        live_spec = replace(self.spec, states=tuple(
            replace(item, route_kind="live") if item is state else item for item in self.spec.states))
        route_id = next(iter(self.plan.resolved_routes))
        moved = {**self.plan.resolved_routes, route_id: replace(self.plan.resolved_routes[route_id], route_kind="live")}
        for name, changes, error in (
            ("plan route kind", {"route_kind": "live"}, ERR_SNAPSHOT_INTEGRITY_FAILED),
            ("spec lane route kind", {"spec": live_spec}, ERR_SNAPSHOT_INTEGRITY_FAILED),
            ("resolved route kind", {"resolved_routes": moved}, ERR_SNAPSHOT_INTEGRITY_FAILED),
            ("lane caps", {"lane_caps": LaneCaps(max_turns=1, max_review_rounds=1, max_spawns=1)},
             ERR_SNAPSHOT_INTEGRITY_FAILED),
            ("plan digest", {"workflow_plan_digest": "0" * 64}, "PLAN_DIGEST_MISMATCH"),
            ("stored plan body", {"plan_body": {**self.plan.plan_body, "extra": 1}}, ERR_SNAPSHOT_INTEGRITY_FAILED),
        ):
            with self.subTest(name), self.assertRaises(WorkflowStoreError) as raised:
                assert_plan_integrity(replace(self.plan, **changes))
            self.assertEqual(raised.exception.code, error)

    def test_lock_helpers_refuse_malformed_shapes(self) -> None:
        self.assertIsNone(plan_module._parse_lock_dict(7))
        self.assertIsNone(plan_module._parse_lock_dict('{"a": NaN}'))
        lock = self.plan.to_lock_dict()
        key = next(iter(LOCK_BODY_SHARED_KEYS))
        self.assertFalse(plan_module._check_shared_key_parity({}, lock["plan_body"]))
        self.assertFalse(plan_module._check_shared_key_parity({**lock, key: object()}, lock["plan_body"]))
        for routes in ([], {7: {}}, {"a:implementor": {"route_id": "other", "route_kind": "synthetic"}}):
            with self.subTest(routes=routes):
                self.assertFalse(plan_module._check_resolved_routes_shape(routes, "synthetic"))

    def test_snapshot_verification_refuses_bad_expectations_and_bodies(self) -> None:
        lock = self.plan.to_lock_dict()
        expected = {"expected_plan_digest": self.plan.workflow_plan_digest, "expected_spec_digest": self.plan.spec_digest,
                    "expected_workflow_id": self.plan.workflow_id, "expected_route_kind": "synthetic",
                    "expected_semantics_version": self.plan.semantics_version}
        self.assertTrue(verify_snapshot_integrity(lock, **expected))
        self.assertFalse(verify_snapshot_integrity(lock, **{**expected, "expected_skill_sha256": "short"}))
        self.assertFalse(verify_snapshot_integrity({**lock, "skill_sha256": "short"}, **expected))
        self.assertFalse(verify_snapshot_integrity({**lock, "plan_body": []}, **expected))
        self.assertFalse(verify_snapshot_integrity({**lock, "plan_body": {"x": object()}}, **expected))
        with self.assertRaises(WorkflowStoreError):
            require_snapshot_integrity({**lock, "plan_body": []}, **expected)


if __name__ == "__main__":
    unittest.main()
