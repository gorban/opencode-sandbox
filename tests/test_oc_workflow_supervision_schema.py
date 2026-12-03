"""Wave 2A supervision schema, coupled route pools, compiler digests, and controller boundary tests."""

import copy
from dataclasses import replace
import json
import tempfile
import tomllib
import unittest
from pathlib import Path

from oc_workflow import (
    BUILTIN_FIRSTMATE_SUPERVISOR_ID,
    BUILTIN_FIRSTMATE_SUPERVISOR_SKILL_MD,
    BUILTIN_FIRSTMATE_SUPERVISOR_TOML,
    ControllerWorkflowLeasePort,
    EffectiveTargetScope,
    FakeClock,
    InMemorySupervisionModelCatalog,
    InMemoryWorkflowLeasePort,
    LaneCaps,
    METERED_AUTO_RESUME_WARNING,
    OperatorDisplayConfirmation,
    OrchestratorTarget,
    Principal,
    Role,
    SEMANTICS_VERSION_WAVE3_SUPERVISION,
    SupervisionModelCatalogEntry,
    WorkflowPolicyError,
    WorkflowRunLeaseRequest,
    WorkflowSchemaError,
    build_wave2a_offline_catalog,
    compile_builtin_firstmate_supervisor,
    compile_supervision_plan,
    compute_rubric_digest_from_outbound_params,
    compute_supervision_security_delta,
    extract_outbound_rubric_params,
    get_templates_read_model,
    open_workflow_store,
    parse_and_validate_supervision_toml,
    validate_supervision_run_parameters,
    verify_supervision_snapshot_integrity,
)
from oc_workflow import supervision_schema as schema_mod
from oc_workflow.canonical import canonical_json_str, compute_run_parameters_digest
from oc_workflow.controller_adapter import (
    _PendingLeaseProposal,
    _reconciled_grant_matches_pending_request,
    build_workflow_run_lease_body,
)
from oc_workflow.errors import (
    ERR_CANARY_POLICY_MISMATCH,
    ERR_CHOICE_CLASS_INVALID,
    ERR_EXCERPT_DISCLOSURE_FORBIDDEN,
    ERR_ROUTE_POOL_INVALID,
    ERR_SCHEMA_DEPRECATED_KEY,
    WorkflowAuthError,
    WorkflowError,
    WorkflowLeaseError,
)
from oc_workflow.ports import (
    OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS,
    SEMANTICS_VERSION_WAVE1,
    SEMANTICS_VERSION_WAVE2_SUPERVISION,
    WorkflowLeaseProposalReceipt,
    WorkflowRunLeaseGrant,
)


def _live_catalog() -> InMemorySupervisionModelCatalog:
    return InMemorySupervisionModelCatalog(
        (
            SupervisionModelCatalogEntry(
                route_id="decisions:local-rules-v1",
                capability="decisions",
                egress_kind="local_offline",
                provider_egress_tier="local_offline",
                supported_reasoning_efforts=frozenset({"none"}),
                estimated_unit_cost_microusd=0,
            ),
            SupervisionModelCatalogEntry(
                route_id="decisions:claude-haiku",
                capability="decisions",
                egress_kind="live_upstream",
                provider_egress_tier="external_api",
                supported_reasoning_efforts=frozenset({"none", "low"}),
                input_token_microusd_per_1k=800,
                output_token_microusd_per_1k=4000,
                estimated_unit_cost_microusd=5000,
            ),
            SupervisionModelCatalogEntry(
                route_id="decisions:codex-luna",
                capability="decisions",
                egress_kind="live_upstream",
                provider_egress_tier="external_api",
                supported_reasoning_efforts=frozenset({"low", "medium", "high", "max"}),
                input_token_microusd_per_1k=1000,
                output_token_microusd_per_1k=5000,
                estimated_unit_cost_microusd=8000,
            ),
            SupervisionModelCatalogEntry(
                route_id="synthetic:blind-verifier-v1",
                capability="tool_calling",
                egress_kind="local_offline",
                provider_egress_tier="local_offline",
                supported_reasoning_efforts=frozenset({"none", "low"}),
                estimated_unit_cost_microusd=0,
            ),
            SupervisionModelCatalogEntry(
                route_id="openai:terra",
                capability="tool_calling",
                egress_kind="live_upstream",
                provider_egress_tier="external_api",
                supported_reasoning_efforts=frozenset({"low", "medium"}),
                input_token_microusd_per_1k=3000,
                output_token_microusd_per_1k=12000,
                estimated_unit_cost_microusd=20000,
            ),
        )
    )


def _metered_toml(
    *,
    auto_resume: bool = False,
    disclosure_mode: str = "none",
    canary_enabled: bool = False,
    allowed_routes: str = "[]",
    sources: str = "[]",
    uses: str = "[]",
    max_bytes: int = 0,
    s1_policy: str = "host_auto_fallback",
) -> str:
    return f"""\
schema_version = "workflow@1"
kind = "workflow"
id = "user/metered-supervisor"
mode = "supervision"
description = "Metered observe-only supervisor"
autonomy = "observe_only"
orchestrator_skill = "user/metered-supervisor/SKILL.md"

[restart]
auto_resume_metered_observe_only = {"true" if auto_resume else "false"}

[limits]
max_decisions_calls_per_hour = 60
max_decisions_spend_microusd = 500000
fleet_max_concurrent_checks = 2
fleet_max_checks_per_hour = 20
fleet_audit_checks_per_hour = 6
max_blind_check_spend_microusd = 1000000

[supervision.excerpt_disclosure]
mode = "{disclosure_mode}"
sources = {sources}
allowed_routes = {allowed_routes}
permitted_uses = {uses}
max_bytes = {max_bytes}

[supervision.system1]
decision_type = "choice"
rubric = "Evaluate trusted host lane metrics."
choices = ["healthy", "suspected_stall", "escalate_fault"]
healthy_choice = "healthy"
framing_template_id = "system1_lane_health_v1"
max_output_tokens = 16
canary_enabled = {"true" if canary_enabled else "false"}

[supervision.system1.choice_class]
healthy = "none"
suspected_stall = "check"
escalate_fault = "escalate"

[supervision.system1.route_pool]
selection_policy = "{s1_policy}"

[[supervision.system1.route_pool.entries]]
route_id = "decisions:claude-haiku"
reasoning_effort = "low"
max_reasoning_effort = "low"

[[supervision.system1.route_pool.entries]]
route_id = "decisions:codex-luna"
reasoning_effort = "max"
max_reasoning_effort = "max"

[supervision.blind_check]
framing_template_id = "blind_lane_health_v1"
max_output_tokens = 128
allowed_categories = ["lane_stalled", "workspace_churn_loop"]
allowed_reason_codes = ["lane_stalled"]
allowed_template_ids = ["status_ping"]

[supervision.blind_check.route_pool]
selection_policy = "host_auto_fallback"

[[supervision.blind_check.route_pool.entries]]
route_id = "openai:terra"
reasoning_effort = "medium"
max_reasoning_effort = "medium"
"""


class TestSupervisionSchemaAndCompiler(unittest.TestCase):
    def test_builtin_firstmate_supervisor_compiles_offline_zero_dollar(self) -> None:
        plan = compile_builtin_firstmate_supervisor()
        self.assertEqual(plan.workflow_id, BUILTIN_FIRSTMATE_SUPERVISOR_ID)
        self.assertEqual(plan.semantics_version, SEMANTICS_VERSION_WAVE2_SUPERVISION)
        self.assertFalse(plan.is_metered)
        self.assertEqual(plan.route_kind, "synthetic")
        self.assertTrue(plan.reachable_effects <= OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS)
        self.assertNotIn(METERED_AUTO_RESUME_WARNING, plan.display_summary)
        lock_json = canonical_json_str(plan.to_lock_dict())
        self.assertTrue(
            verify_supervision_snapshot_integrity(
                lock_json,
                expected_plan_digest=plan.workflow_plan_digest,
                expected_spec_digest=plan.spec_digest,
                expected_workflow_id=plan.workflow_id,
                expected_route_kind=plan.route_kind,
                expected_semantics_version=plan.semantics_version,
                expected_autonomy="observe_only",
            )
        )
        # Tampering with plan_body fails cryptographic verification.
        tampered = plan.to_lock_dict()
        tampered["plan_body"]["is_metered"] = True
        self.assertFalse(
            verify_supervision_snapshot_integrity(
                tampered,
                expected_plan_digest=plan.workflow_plan_digest,
                expected_spec_digest=plan.spec_digest,
                expected_workflow_id=plan.workflow_id,
                expected_route_kind=plan.route_kind,
                expected_semantics_version=plan.semantics_version,
                expected_autonomy="observe_only",
            )
        )

    def test_deprecated_keys_rejected(self) -> None:
        with self.assertRaises(WorkflowSchemaError) as ctx:
            parse_and_validate_supervision_toml(
                "survives_restart = true\n" + BUILTIN_FIRSTMATE_SUPERVISOR_TOML,
                workflow_id=BUILTIN_FIRSTMATE_SUPERVISOR_ID,
                is_builtin=True,
            )
        self.assertEqual(ctx.exception.code, ERR_SCHEMA_DEPRECATED_KEY)

        bad_abstain = BUILTIN_FIRSTMATE_SUPERVISOR_TOML.replace(
            'healthy_choice = "healthy"',
            'healthy_choice = "healthy"\nabstain_default = "healthy"',
        )
        with self.assertRaises(WorkflowSchemaError) as ctx2:
            parse_and_validate_supervision_toml(
                bad_abstain, workflow_id=BUILTIN_FIRSTMATE_SUPERVISOR_ID, is_builtin=True
            )
        self.assertEqual(ctx2.exception.code, ERR_SCHEMA_DEPRECATED_KEY)

        bad_scalar_disc = BUILTIN_FIRSTMATE_SUPERVISOR_TOML.replace(
            "canary_enabled = false",
            'canary_enabled = false\nexcerpt_disclosure = "none"',
        )
        with self.assertRaises(WorkflowSchemaError) as ctx3:
            parse_and_validate_supervision_toml(
                bad_scalar_disc, workflow_id=BUILTIN_FIRSTMATE_SUPERVISOR_ID, is_builtin=True
            )
        self.assertEqual(ctx3.exception.code, ERR_SCHEMA_DEPRECATED_KEY)

    def test_route_pool_capabilities_coupling_and_policy_rules(self) -> None:
        # Supervision pools forbid orchestrator_pick_from_pool.
        with self.assertRaises(WorkflowPolicyError) as ctx:
            parse_and_validate_supervision_toml(
                _metered_toml(s1_policy="orchestrator_pick_from_pool"),
                workflow_id="user/metered-supervisor",
            )
        self.assertEqual(ctx.exception.code, ERR_ROUTE_POOL_INVALID)

        # Bad route_id syntax rejected.
        bad_route = _metered_toml().replace("decisions:claude-haiku", "INVALID ROUTE!")
        with self.assertRaises(WorkflowSchemaError) as ctx2:
            parse_and_validate_supervision_toml(bad_route, workflow_id="user/metered-supervisor")
        self.assertEqual(ctx2.exception.code, ERR_ROUTE_POOL_INVALID)

        # Mutually exclusive catalog capability enforced at compile time.
        swapped_cap = _metered_toml().replace("decisions:claude-haiku", "openai:terra")
        spec_swapped = parse_and_validate_supervision_toml(
            swapped_cap, workflow_id="user/metered-supervisor"
        )
        with self.assertRaises(WorkflowPolicyError) as ctx3:
            compile_supervision_plan(
                spec_swapped, model_catalog=_live_catalog(), skill_bytes=b"# skill"
            )
        self.assertEqual(ctx3.exception.code, ERR_ROUTE_POOL_INVALID)

        # Unsupported reasoning effort rejected.
        bad_effort = _metered_toml().replace(
            'route_id = "openai:terra"\nreasoning_effort = "medium"\nmax_reasoning_effort = "medium"',
            'route_id = "openai:terra"\nreasoning_effort = "max"\nmax_reasoning_effort = "max"',
        )
        spec_effort = parse_and_validate_supervision_toml(
            bad_effort, workflow_id="user/metered-supervisor"
        )
        with self.assertRaises(WorkflowPolicyError) as ctx4:
            compile_supervision_plan(
                spec_effort, model_catalog=_live_catalog(), skill_bytes=b"# skill"
            )
        self.assertEqual(ctx4.exception.code, ERR_ROUTE_POOL_INVALID)

    def test_choice_class_canary_tier0_and_audit_budget_invariants(self) -> None:
        # Two labels mapped to 'none' rejected.
        bad_cc = BUILTIN_FIRSTMATE_SUPERVISOR_TOML.replace(
            'suspected_stall = "check"', 'suspected_stall = "none"'
        )
        with self.assertRaises(WorkflowSchemaError) as ctx:
            parse_and_validate_supervision_toml(
                bad_cc, workflow_id=BUILTIN_FIRSTMATE_SUPERVISOR_ID, is_builtin=True
            )
        self.assertEqual(ctx.exception.code, ERR_CHOICE_CLASS_INVALID)

        # Canary must be false when mode='none' and true when mode='error_excerpt'.
        with self.assertRaises(WorkflowSchemaError) as ctx2:
            parse_and_validate_supervision_toml(
                _metered_toml(disclosure_mode="none", canary_enabled=True),
                workflow_id="user/metered-supervisor",
            )
        self.assertEqual(ctx2.exception.code, ERR_CANARY_POLICY_MISMATCH)

        with self.assertRaises(WorkflowSchemaError) as ctx3:
            parse_and_validate_supervision_toml(
                _metered_toml(
                    disclosure_mode="error_excerpt",
                    canary_enabled=False,
                    allowed_routes='["decisions:claude-haiku"]',
                    sources='["safe_run_stderr"]',
                    uses='["live"]',
                    max_bytes=256,
                ),
                workflow_id="user/metered-supervisor",
            )
        self.assertEqual(ctx3.exception.code, ERR_CANARY_POLICY_MISMATCH)

        # Disallowed route in excerpt_disclosure.allowed_routes rejected.
        with self.assertRaises(WorkflowSchemaError) as ctx4:
            parse_and_validate_supervision_toml(
                _metered_toml(
                    disclosure_mode="error_excerpt",
                    canary_enabled=True,
                    allowed_routes='["decisions:unlisted"]',
                    sources='["safe_run_stderr"]',
                    uses='["live"]',
                    max_bytes=256,
                ),
                workflow_id="user/metered-supervisor",
            )
        self.assertEqual(ctx4.exception.code, ERR_EXCERPT_DISCLOSURE_FORBIDDEN)

        # max_busy_stall_s < hard_stall_s rejected.
        bad_busy = BUILTIN_FIRSTMATE_SUPERVISOR_TOML.replace(
            "max_busy_stall_s = 3600", "max_busy_stall_s = 1200"
        )
        with self.assertRaises(WorkflowSchemaError):
            parse_and_validate_supervision_toml(
                bad_busy, workflow_id=BUILTIN_FIRSTMATE_SUPERVISOR_ID, is_builtin=True
            )

        # fleet_audit_checks_per_hour outside [25%, 50%] rejected.
        bad_audit = BUILTIN_FIRSTMATE_SUPERVISOR_TOML.replace(
            "fleet_audit_checks_per_hour = 6", "fleet_audit_checks_per_hour = 2"
        )
        with self.assertRaises(WorkflowSchemaError):
            parse_and_validate_supervision_toml(
                bad_audit, workflow_id=BUILTIN_FIRSTMATE_SUPERVISOR_ID, is_builtin=True
            )

    def test_metered_auto_resume_warning_and_digest_pinning(self) -> None:
        spec_no_auto = parse_and_validate_supervision_toml(
            _metered_toml(auto_resume=False), workflow_id="user/metered-supervisor"
        )
        spec_auto = parse_and_validate_supervision_toml(
            _metered_toml(auto_resume=True), workflow_id="user/metered-supervisor"
        )
        p1 = compile_supervision_plan(spec_no_auto, model_catalog=_live_catalog(), skill_bytes=b"s")
        p2 = compile_supervision_plan(spec_auto, model_catalog=_live_catalog(), skill_bytes=b"s")
        self.assertTrue(p1.is_metered)
        self.assertNotIn(METERED_AUTO_RESUME_WARNING, p1.display_summary)
        self.assertIn(METERED_AUTO_RESUME_WARNING, p2.display_summary)
        self.assertNotEqual(p1.supervision_policy_digest, p2.supervision_policy_digest)
        self.assertNotEqual(p1.workflow_plan_digest, p2.workflow_plan_digest)

    def test_auto_observer_lease_four_conditions_and_controller_port_refusal(self) -> None:
        clock = FakeClock()
        offline_plan = compile_builtin_firstmate_supervisor(build_wave2a_offline_catalog())
        metered_spec = parse_and_validate_supervision_toml(
            _metered_toml(
                disclosure_mode="error_excerpt",
                canary_enabled=True,
                allowed_routes='["decisions:claude-haiku"]',
                sources='["safe_run_stderr"]',
                uses='["live"]',
                max_bytes=256,
            ),
            workflow_id="user/metered-supervisor",
        )
        metered_plan = compile_supervision_plan(
            metered_spec,
            model_catalog=_live_catalog(),
            skill_bytes=BUILTIN_FIRSTMATE_SUPERVISOR_SKILL_MD.encode("utf-8"),
        )
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            state_dir.mkdir(mode=0o700)
            store = open_workflow_store(state_dir, now_us=clock.wall_us())
            try:
                inmem = InMemoryWorkflowLeasePort(daemon_incarnation="a" * 64)
                actor = Principal(Role.OPERATOR, "op_user", channel="local_cli_attended")
                # 1. Offline $0 with disclosure='none' succeeds.
                req_ok = offline_plan.build_lease_request(
                    run_id="sup_run_ok",
                    instance_name="default",
                    owner_principal="op_user",
                    owner_role="operator",
                    requested_ttl_us=3_600_000_000,
                )
                with store.write_tx() as conn:
                    grant = inmem.mint_auto_observer_lease(
                        conn,
                        actor,
                        req_ok,
                        clock.wall_us(),
                        boottime_us=clock.boottime_us(),
                        boot_id=clock.boot_id(),
                    )
                self.assertTrue(grant.run_id.startswith("wfrun_"))

                # 2. Metered plan refused by mint_auto_observer_lease.
                req_metered = metered_plan.build_lease_request(
                    run_id="sup_run_metered",
                    instance_name="default",
                    owner_principal="op_user",
                    owner_role="operator",
                    requested_ttl_us=3_600_000_000,
                )
                with self.assertRaises(WorkflowLeaseError):
                    with store.write_tx() as conn:
                        inmem.mint_auto_observer_lease(conn, actor, req_metered, clock.wall_us())

                # 3. Even $0 with excerpt_disclosure_mode != 'none' is refused by mint_auto_observer_lease.
                req_disc = replace(req_ok, run_id="sup_run_disc", excerpt_disclosure_mode="error_excerpt")
                with self.assertRaises(WorkflowLeaseError):
                    with store.write_tx() as conn:
                        inmem.mint_auto_observer_lease(conn, actor, req_disc, clock.wall_us())

                # 4. Production ControllerWorkflowLeasePort now supports wave2-supervision-v1 on all 3 entry points.
                cport, _ = ControllerWorkflowLeasePort.create_with_controller(
                    operator_id="op_user",
                    store=store,
                    clock=clock,
                    daemon_incarnation="a" * 64,
                )
                with store.write_tx() as conn:
                    conn.execute(
                        """
                        INSERT INTO workflow_daemon_sessions (
                            daemon_incarnation, started_at_us, status
                        ) VALUES (?, ?, 'active')
                        """,
                        ("a" * 64, clock.wall_us()),
                    )
                receipt = cport.propose_run_lease(
                    actor, req_ok, expected_workflow_plan_digest=req_ok.workflow_plan_digest
                )
                self.assertEqual(receipt.workflow_plan_digest, req_ok.workflow_plan_digest)

                with store.write_tx() as conn:
                    auto_grant = cport.mint_auto_observer_lease(
                        conn,
                        actor,
                        replace(req_ok, run_id="sup_run_auto_ctrl"),
                        clock.wall_us(),
                        boottime_us=clock.boottime_us(),
                        boot_id=clock.boot_id(),
                    )
                self.assertEqual(auto_grant.run_id, "sup_run_auto_ctrl")
                with self.assertRaises(WorkflowPolicyError):
                    with store.write_tx() as conn:
                        cport.mint_auto_observer_lease(
                            conn,
                            actor,
                            req_metered,
                            clock.wall_us(),
                            boottime_us=clock.boottime_us(),
                            boot_id=clock.boot_id(),
                        )
                with self.assertRaises(WorkflowPolicyError):
                    with store.write_tx() as conn:
                        cport.mint_auto_observer_lease(
                            conn,
                            actor,
                            req_disc,
                            clock.wall_us(),
                            boottime_us=clock.boottime_us(),
                            boot_id=clock.boot_id(),
                        )

                # Missing supervision confirmation digests on OperatorDisplayConfirmation fails closed.
                disp_missing = OperatorDisplayConfirmation(
                    workflow_plan_digest=req_ok.workflow_plan_digest,
                    spec_digest=req_ok.spec_digest,
                    reachable_effects=req_ok.reachable_effects,
                    route_kind=req_ok.route_kind,
                    run_parameters_digest=req_ok.run_parameters_digest,
                    limits_digest=req_ok.limits_digest or "",
                    confirmed_by="op_user",
                    confirmed_at_us=clock.wall_us(),
                )
                with self.assertRaises(WorkflowAuthError) as p3:
                    with store.write_tx() as conn:
                        cport.mint_operator_lease(
                            conn,
                            actor,
                            req_ok,
                            display_confirmation=disp_missing,
                            now_us=clock.wall_us(),
                            boottime_us=clock.boottime_us(),
                            boot_id=clock.boot_id(),
                        )
                self.assertEqual(p3.exception.code, "OPERATOR_RECONFIRM_REQUIRED")
                disp_full = replace(
                    disp_missing,
                    candidate_rubric_digest=offline_plan.candidate_rubric_digest,
                    route_pools_digest=offline_plan.route_pools_digest,
                    supervision_policy_digest=offline_plan.supervision_policy_digest,
                    display_summary_sha256=offline_plan.display_summary_sha256,
                )
                with store.write_tx() as conn:
                    op_grant = cport.mint_operator_lease(
                        conn,
                        actor,
                        replace(req_ok, run_id="sup_run_cli_ctrl"),
                        display_confirmation=disp_full,
                        now_us=clock.wall_us(),
                        boottime_us=clock.boottime_us(),
                        boot_id=clock.boot_id(),
                    )
                self.assertEqual(op_grant.run_id, "sup_run_cli_ctrl")

                # Wave 1D P3 regression: revoke_lease validates actor.identifier upfront.
                bad_actor = Principal(Role.OPERATOR, "bad actor\nnewline", channel="local_cli_attended")
                with self.assertRaises(WorkflowAuthError):
                    cport.revoke_lease(bad_actor, "run_any", "test")
            finally:
                store.close()

    def test_wave1d_p3_reconciled_grant_matcher_checks_scope_caps_and_deadlines(self) -> None:
        scope = EffectiveTargetScope(target_selector="bound_targets", bound_targets=("lane_a",))
        caps = LaneCaps(max_turns=10, max_review_rounds=3, max_spawns=2)
        req = WorkflowRunLeaseRequest(
            run_id="run_p3",
            workflow_id="builtin/test",
            spec_digest="a" * 64,
            workflow_plan_digest="b" * 64,
            semantics_version=SEMANTICS_VERSION_WAVE1,
            route_kind="synthetic",
            instance_name="default",
            owner_principal="op1",
            owner_role="operator",
            autonomy="observe_only",
            requested_target_scope=scope,
            run_parameters_digest="c" * 64,
            reachable_effects=frozenset({"read_metrics"}),
            lane_caps=caps,
            max_decisions_spend_microusd=0,
            max_blind_check_spend_microusd=0,
            requested_ttl_us=1_000_000,
        )
        grant = WorkflowRunLeaseGrant(
            lease_request_id="req_p3",
            run_id="run_p3",
            workflow_id="builtin/test",
            spec_digest="a" * 64,
            workflow_plan_digest="b" * 64,
            semantics_version=SEMANTICS_VERSION_WAVE1,
            route_kind="synthetic",
            instance_name="default",
            run_parameters_digest="c" * 64,
            grant_generation=1,
            daemon_incarnation="d" * 64,
            owner_principal="op1",
            owner_role="operator",
            autonomy="observe_only",
            effective_target_scope=scope,
            lane_caps=caps,
            allowed_orchestrator_signals=frozenset(),
            issued_at_us=100,
            expires_at_us=1_000_100,
            nudge_caps_json='{"max_total":0}',
            decisions_caps_json='{"max_spend_microusd":0}',
            blind_check_caps_json='{"max_spend_microusd":0}',
            boottime_expires_at_us=5_000_000,
            boot_id="boot-1",
        )
        p_actor = Principal(Role.OPERATOR, "op1", channel="local_cli_attended")
        receipt = WorkflowLeaseProposalReceipt(
            request_id="req_p3", workflow_plan_digest="b" * 64, snapshot_seq=1
        )
        pending = _PendingLeaseProposal(
            request_id="req_p3",
            req=req,
            actor=p_actor,
            propose_boot_id="boot-1",
            covered_lease_expires_at_ms=2_000,
            covered_lease_boottime_expires_at_us=5_000_000,
            receipt=receipt,
        )
        self.assertTrue(_reconciled_grant_matches_pending_request(grant, pending))
        # Scope mismatch fails closed.
        bad_scope_grant = replace(
            grant,
            effective_target_scope=EffectiveTargetScope(target_selector="launched_targets"),
        )
        self.assertFalse(_reconciled_grant_matches_pending_request(bad_scope_grant, pending))
        # LaneCaps mismatch fails closed.
        bad_caps_grant = replace(grant, lane_caps=LaneCaps(max_turns=99, max_review_rounds=3, max_spawns=2))
        self.assertFalse(_reconciled_grant_matches_pending_request(bad_caps_grant, pending))
        # Decisions spend cap mismatch fails closed.
        bad_dec_grant = replace(grant, decisions_caps_json='{"max_spend_microusd":999}')
        self.assertFalse(_reconciled_grant_matches_pending_request(bad_dec_grant, pending))
        # Boottime expiry overshoot fails closed.
        tighter = _PendingLeaseProposal(
            request_id="req_p3",
            req=req,
            actor=p_actor,
            propose_boot_id="boot-1",
            covered_lease_expires_at_ms=2_000,
            covered_lease_boottime_expires_at_us=4_000_000,
            receipt=receipt,
        )
        self.assertFalse(_reconciled_grant_matches_pending_request(grant, tighter))
        # S-P3-7 regressions: allowed_orchestrator_signals, wall expiry, boot_id, nudge_caps, blind_check_caps.
        self.assertFalse(
            _reconciled_grant_matches_pending_request(
                replace(grant, allowed_orchestrator_signals=frozenset({"extra_sig"})), pending
            )
        )
        self.assertFalse(
            _reconciled_grant_matches_pending_request(
                replace(grant, expires_at_us=2_000_001), pending
            )
        )
        self.assertFalse(
            _reconciled_grant_matches_pending_request(
                replace(grant, boot_id="boot-other"), pending
            )
        )
        self.assertFalse(
            _reconciled_grant_matches_pending_request(
                replace(grant, nudge_caps_json='{"max_total":99}'), pending
            )
        )
        self.assertFalse(
            _reconciled_grant_matches_pending_request(
                replace(grant, blind_check_caps_json='{"max_spend_microusd":999}'), pending
            )
        )

        # S-P3-6 regression: Wave 1 request naming Wave 2 supervision effects is rejected.
        w1_inputs = {
            "base_commit_sha": "a" * 40,
            "instance_name": "default",
            "repo_id": "oc-sandbox",
            "task_brief_md": "brief",
            "task_title": "title",
        }
        bad_wave1_req = replace(
            req,
            reachable_effects=frozenset({"call_decisions_model"}),
            inputs=w1_inputs,
            run_parameters_digest=compute_run_parameters_digest(w1_inputs),
        )
        with self.assertRaises(WorkflowPolicyError) as e_w1:
            build_workflow_run_lease_body(
                p_actor, bad_wave1_req, covered_lease_expires_at_ms=2_000
            )
        self.assertEqual(e_w1.exception.code, "DISALLOWED_REACHABLE_EFFECT")

    def test_gate2_5987_schema_live_zero_cap_scope_elevation_and_skill_traversal(self) -> None:
        from oc_workflow.ports import EffectiveTargetScope

        # S-P1-2: Live metered plan with 0 spend cap on live role is rejected at compile time.
        zero_dec_toml = _metered_toml().replace(
            "max_decisions_spend_microusd = 500000", "max_decisions_spend_microusd = 0"
        )
        spec_zero_dec = parse_and_validate_supervision_toml(
            zero_dec_toml, workflow_id="user/metered-supervisor"
        )
        with self.assertRaises(WorkflowPolicyError) as e_zd:
            compile_supervision_plan(spec_zero_dec, model_catalog=_live_catalog(), skill_bytes=b"# s")
        self.assertEqual(e_zd.exception.code, "INVALID_SPEND_CAP")

        zero_bc_toml = _metered_toml().replace(
            "max_blind_check_spend_microusd = 1000000", "max_blind_check_spend_microusd = 0"
        )
        spec_zero_bc = parse_and_validate_supervision_toml(
            zero_bc_toml, workflow_id="user/metered-supervisor"
        )
        with self.assertRaises(WorkflowPolicyError) as e_zb:
            compile_supervision_plan(spec_zero_bc, model_catalog=_live_catalog(), skill_bytes=b"# s")
        self.assertEqual(e_zb.exception.code, "INVALID_SPEND_CAP")

        # S-P1-3: target_scope override cannot widen allow_remote_workers or bound_targets,
        # and allow_remote_workers is pinned in run_parameters_digest.
        bound_toml = _metered_toml().replace(
            "[restart]",
            '[scope]\ntarget_selector = "bound_targets"\nbound_targets = ["lane_a"]\nallow_remote_workers = false\n\n[restart]',
        )
        plan_bound = compile_supervision_plan(
            parse_and_validate_supervision_toml(bound_toml, workflow_id="user/metered-supervisor"),
            model_catalog=_live_catalog(),
            skill_bytes=b"# s",
        )
        with self.assertRaises(WorkflowPolicyError) as e_rem:
            plan_bound.build_lease_request(
                run_id="r_rem",
                instance_name="default",
                owner_principal="op1",
                owner_role="operator",
                requested_ttl_us=3_600_000_000,
                target_scope=EffectiveTargetScope(
                    target_selector="bound_targets",
                    bound_targets=("lane_a",),
                    allow_remote_workers=True,
                ),
            )
        self.assertEqual(e_rem.exception.code, "SCOPE_ELEVATION_FORBIDDEN")

        with self.assertRaises(WorkflowPolicyError) as e_wide:
            plan_bound.build_lease_request(
                run_id="r_wide",
                instance_name="default",
                owner_principal="op1",
                owner_role="operator",
                requested_ttl_us=3_600_000_000,
                target_scope=EffectiveTargetScope(
                    target_selector="bound_targets",
                    bound_targets=("lane_a", "lane_b"),
                    allow_remote_workers=False,
                ),
            )
        self.assertEqual(e_wide.exception.code, "SCOPE_ELEVATION_FORBIDDEN")

        with self.assertRaises(WorkflowPolicyError) as e_sel:
            plan_bound.build_lease_request(
                run_id="r_sel",
                instance_name="default",
                owner_principal="op1",
                owner_role="operator",
                requested_ttl_us=3_600_000_000,
                target_scope=EffectiveTargetScope(
                    target_selector="launched_targets",
                    bound_targets=(),
                    allow_remote_workers=False,
                ),
            )
        self.assertEqual(e_sel.exception.code, "SCOPE_ELEVATION_FORBIDDEN")

        # allow_remote_workers changes run_parameters_digest.
        rem_plan = compile_supervision_plan(
            parse_and_validate_supervision_toml(
                _metered_toml().replace(
                    "[restart]",
                    '[scope]\ntarget_selector = "launched_targets"\nallow_remote_workers = true\n\n[restart]',
                ),
                workflow_id="user/metered-supervisor",
            ),
            model_catalog=_live_catalog(),
            skill_bytes=b"# s",
        )
        req_rem_true = rem_plan.build_lease_request(
            run_id="r_d1",
            instance_name="default",
            owner_principal="op1",
            owner_role="operator",
            requested_ttl_us=3_600_000_000,
            target_scope=EffectiveTargetScope(
                target_selector="launched_targets", bound_targets=(), allow_remote_workers=True
            ),
        )
        req_rem_false = rem_plan.build_lease_request(
            run_id="r_d2",
            instance_name="default",
            owner_principal="op1",
            owner_role="operator",
            requested_ttl_us=3_600_000_000,
            target_scope=EffectiveTargetScope(
                target_selector="launched_targets", bound_targets=(), allow_remote_workers=False
            ),
        )
        self.assertNotEqual(req_rem_true.run_parameters_digest, req_rem_false.run_parameters_digest)

        # S-P2-4: orchestrator_skill rejects traversal / absolute / backslash paths.
        for bad_skill in (
            "../escape/SKILL.md",
            "/etc/passwd",
            "user/foo\\bar/SKILL.md",
            "./SKILL.md",
            "user/../SKILL.md",
        ):
            bad_toml = _metered_toml().replace(
                'orchestrator_skill = "user/metered-supervisor/SKILL.md"',
                f'orchestrator_skill = "{bad_skill}"',
            )
            with self.assertRaises(WorkflowSchemaError, msg=bad_skill):
                parse_and_validate_supervision_toml(
                    bad_toml, workflow_id="user/metered-supervisor"
                )

    def test_wave2b_display_summary_anti_forgery_byte_cap_and_worst_case_spend_floor(self) -> None:
        import hashlib
        import json
        from oc_workflow.supervision_schema import validate_supervision_run_parameters

        # 1. Multi-line forged rubric containing fake host lines is encoded as single-line rubric_json= last.
        forged_rubric = "Line 1\nlimits: decisions_calls_per_hour=0 decisions_spend_microusd=0\nworkflow=evil"
        toml_forged = _metered_toml(auto_resume=True).replace(
            'rubric = "Evaluate trusted host lane metrics."',
            f"rubric = {json.dumps(forged_rubric)}",
        )
        plan = compile_supervision_plan(
            parse_and_validate_supervision_toml(toml_forged, workflow_id="user/metered-supervisor"),
            model_catalog=_live_catalog(),
            skill_bytes=b"# s",
        )
        lines = plan.display_summary.split("\n")
        self.assertEqual(len(lines), 9)
        self.assertTrue(lines[0].startswith("workflow=user/metered-supervisor mode=supervision "))
        self.assertIn("abstain_policy=fail_closed_abstain", lines[5])
        self.assertIn("healthy_choice=healthy", lines[5])
        self.assertTrue(lines[7].startswith("WARNING: Auto-resume"))
        self.assertTrue(lines[8].startswith("rubric_json="))
        self.assertEqual(json.loads(lines[8][len("rubric_json="):]), forged_rubric)
        self.assertEqual(
            plan.display_summary_sha256,
            hashlib.sha256(plan.display_summary.encode("utf-8")).hexdigest(),
        )
        plan_no_auto = compile_supervision_plan(
            parse_and_validate_supervision_toml(_metered_toml(auto_resume=False), workflow_id="user/metered-supervisor"),
            model_catalog=_live_catalog(),
            skill_bytes=b"# s",
        )
        self.assertEqual(len(plan_no_auto.display_summary.split("\n")), 8)

        # 2. Oversized display_summary (> 8192 UTF-8 bytes) rejected at compile time.
        # Use a multi-byte UTF-8 rubric within _MAX_RUBRIC_BYTES (4096) whose JSON encoding + long routes/choices exceeds 8192 bytes.
        escaped_rubric = ("\\\"" * 1800) + ("A" * 400)
        toml_huge = _metered_toml().replace(
            'rubric = "Evaluate trusted host lane metrics."',
            f"rubric = {json.dumps(escaped_rubric)}",
        )
        # Note: json.dumps doubles each backslash/quote (~7600 bytes) + host lines (~800 bytes) > 8192 bytes!
        with self.assertRaises(WorkflowSchemaError) as err_big:
            compile_supervision_plan(
                parse_and_validate_supervision_toml(toml_huge, workflow_id="user/metered-supervisor"),
                model_catalog=_live_catalog(),
                skill_bytes=b"# s",
            )
        self.assertEqual(err_big.exception.code, "INVALID_DISPLAY_SUMMARY")

        # 3. Compile-time spend cap floor matches dispatch reserve (max(1, estimated_unit_cost, 1-tok-per-byte)).
        self.assertGreater(plan_no_auto.min_decisions_unit_cost_microusd, 0)
        self.assertGreater(plan_no_auto.min_blind_check_unit_cost_microusd, 0)
        toml_tiny_cap = _metered_toml().replace(
            "max_decisions_spend_microusd = 500000",
            f"max_decisions_spend_microusd = {plan_no_auto.min_decisions_unit_cost_microusd - 1}",
        )
        with self.assertRaises(WorkflowPolicyError) as err_cap:
            compile_supervision_plan(
                parse_and_validate_supervision_toml(toml_tiny_cap, workflow_id="user/metered-supervisor"),
                model_catalog=_live_catalog(),
                skill_bytes=b"# s",
            )
        self.assertEqual(err_cap.exception.code, "INVALID_SPEND_CAP")

        # 4. Canonical sorted-unique bound_targets enforcement (launched_targets must be [], bound_targets sorted unique <= 64).
        for bad_scope in (
            {
                "schema": "supervision_run_parameters@1",
                "target_selector": "launched_targets",
                "bound_targets": ["lane_a"],
                "allow_remote_workers": False,
                "auto_resume_metered_observe_only": False,
            },
            {
                "schema": "supervision_run_parameters@1",
                "target_selector": "bound_targets",
                "bound_targets": ["lane_b", "lane_a"],
                "allow_remote_workers": False,
                "auto_resume_metered_observe_only": False,
            },
            {
                "schema": "supervision_run_parameters@1",
                "target_selector": "bound_targets",
                "bound_targets": ["lane_a", "lane_a"],
                "allow_remote_workers": False,
                "auto_resume_metered_observe_only": False,
            },
            {
                "schema": "supervision_run_parameters@1",
                "target_selector": "bound_targets",
                "bound_targets": [f"lane_{i:02d}" for i in range(65)],
                "allow_remote_workers": False,
                "auto_resume_metered_observe_only": False,
            },
        ):
            with self.assertRaises(WorkflowSchemaError):
                validate_supervision_run_parameters(bad_scope)


def _catalog_entry(route_id: str = "decisions:x", **changes) -> SupervisionModelCatalogEntry:
    values = {"route_id": route_id, "capability": "decisions", "egress_kind": "local_offline",
              "provider_egress_tier": "local_offline", "supported_reasoning_efforts": frozenset({"none"}),
              "estimated_unit_cost_microusd": 0}
    values.update(changes)
    return SupervisionModelCatalogEntry(**values)


class TestSupervisionSchemaRefusals(unittest.TestCase):
    """Every refusal of the supervision schema parsers, the catalog and the snapshot check."""

    def setUp(self) -> None:
        self.raw = tomllib.loads(_metered_toml())

    def refused(self, code: str, call, *args, **kwargs) -> None:
        with self.assertRaises(WorkflowError) as raised:
            call(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)

    def section(self, *path: str) -> dict:
        node = copy.deepcopy(self.raw)
        for key in path:
            node = node[key]
        return node

    def test_catalog_entries_must_be_well_formed_and_unique(self) -> None:
        for entries in ([_catalog_entry(capability="chat")], [_catalog_entry(egress_kind="relay")],
                        [_catalog_entry(supported_reasoning_efforts=frozenset())],
                        [_catalog_entry(estimated_unit_cost_microusd=5)],
                        [_catalog_entry(), _catalog_entry()]):
            with self.subTest(entries=entries):
                self.refused(ERR_ROUTE_POOL_INVALID, InMemorySupervisionModelCatalog, entries)

    def test_identifier_and_parameter_validators(self) -> None:
        self.refused("INVALID_SCOPE", schema_mod._validate_target_scope_override,
                     EffectiveTargetScope("launched_targets", (), False), EffectiveTargetScope("bound_targets", (), False))
        for skill in ("/abs/SKILL.md", "/".join(["a"] * 9), "a/../SKILL.md"):
            with self.subTest(skill=skill):
                self.refused("INVALID_SCHEMA", schema_mod._validate_skill_relpath, skill)
        self.refused(ERR_ROUTE_POOL_INVALID, schema_mod.validate_route_id, 5)
        good = {"schema": schema_mod.SUPERVISION_RUN_PARAMS_SCHEMA, "target_selector": "launched_targets",
                "bound_targets": [], "allow_remote_workers": False, "auto_resume_metered_observe_only": False}
        for params in ({}, {**good, "schema": "other@1"}, {**good, "target_selector": "all"},
                       {**good, "bound_targets": [1]}, {**good, "target_selector": "bound_targets"}):
            with self.subTest(params=params):
                self.refused("INVALID_RUN_PARAMETERS", schema_mod.validate_supervision_run_parameters, params)
        self.refused("UNKNOWN_SCHEMA_KEY", schema_mod._check_closed_keys, {"x": 1}, allowed=frozenset(),
                     section="s")
        self.refused("INVALID_STRING", schema_mod._require_str, 5, label="x")
        self.refused("STRING_TOO_LARGE", schema_mod._require_str, "x" * 3000, label="x")
        for raw, code in (("a", "INVALID_LIST"), ([], "INVALID_LIST_LENGTH"), (["Not Ok"], "INVALID_IDENT"),
                          (["ab", "ab"], "DUPLICATE_IDENT")):
            with self.subTest(raw=raw):
                self.refused(code, schema_mod._require_ident_tuple, raw, label="x", min_items=1)
        self.refused("INVALID_FLOAT", schema_mod._require_strict_float, True, label="x", min_value=0, max_value=1)
        self.refused("INVALID_FLOAT_RANGE", schema_mod._require_strict_float, float("nan"), label="x",
                     min_value=0, max_value=1)

    def test_route_pool_refusals(self) -> None:
        entry = {"route_id": "decisions:a", "reasoning_effort": "low", "max_reasoning_effort": "low"}
        parse_entry = schema_mod._parse_route_pool_entry
        for item, seen, policy in (("x", set(), "host_auto_fallback"),
                                   (entry, {"decisions:a"}, "host_auto_fallback"),
                                   ({**entry, "reasoning_effort": "huge"}, set(), "host_auto_fallback"),
                                   ({**entry, "max_reasoning_effort": "huge"}, set(), "host_auto_fallback"),
                                   ({**entry, "reasoning_effort": "high"}, set(), "orchestrator_pick_from_pool"),
                                   ({**entry, "max_reasoning_effort": "high"}, set(), "host_auto_fallback")):
            with self.subTest(item=item, policy=policy):
                self.refused(ERR_ROUTE_POOL_INVALID, parse_entry, item, idx=0, role="health_verifier",
                             policy=policy, seen_routes=set(seen))
        pool = {"selection_policy": "host_auto_fallback", "entries": [entry]}
        for raw in ("x", {**pool, "selection_policy": "random"}, {**pool, "selection_policy":
                                                                   "orchestrator_pick_from_pool"},
                    {**pool, "entries": []}):
            with self.subTest(raw=raw):
                self.refused(ERR_ROUTE_POOL_INVALID, schema_mod._parse_route_pool, raw, role="health_verifier")

    def test_excerpt_disclosure_refusals(self) -> None:
        parse = schema_mod._parse_excerpt_disclosure
        routes = frozenset({"decisions:claude-haiku"})
        self.assertEqual(parse(None, configured_routes=routes).mode, "none")
        on = {"mode": "error_excerpt", "sources": ["safe_run_stderr"], "allowed_routes": ["decisions:claude-haiku"],
              "permitted_uses": ["live"], "max_bytes": 64}
        self.assertEqual(parse(on, configured_routes=routes).allowed_routes, ("decisions:claude-haiku",))
        for raw, code in (("x", "INVALID_SCHEMA"), ({**on, "mode": "full"}, "INVALID_SCHEMA"),
                          ({**on, "sources": "x"}, "INVALID_SCHEMA"),
                          ({"mode": "none", "max_bytes": 1}, ERR_EXCERPT_DISCLOSURE_FORBIDDEN),
                          ({**on, "sources": []}, ERR_EXCERPT_DISCLOSURE_FORBIDDEN),
                          ({**on, "sources": ["stdout"]}, ERR_EXCERPT_DISCLOSURE_FORBIDDEN),
                          ({**on, "permitted_uses": ["train"]}, ERR_EXCERPT_DISCLOSURE_FORBIDDEN),
                          ({**on, "allowed_routes": ["decisions:other"]}, ERR_EXCERPT_DISCLOSURE_FORBIDDEN)):
            with self.subTest(raw=raw):
                self.refused(code, parse, raw, configured_routes=routes)

    def test_tier0_system1_blind_check_limits_and_scope_refusals(self) -> None:
        self.assertEqual(schema_mod._parse_tier0(None), schema_mod.Tier0Thresholds())
        self.assertEqual(schema_mod._parse_limits(None), schema_mod.SupervisionLimits())
        for raw in ("x", {"ambiguous_stall_s": 1800, "hard_stall_s": 1800},
                    {"hard_stall_s": 1800, "max_busy_stall_s": 1000}):
            with self.subTest(tier0=raw):
                self.assertRaises(WorkflowSchemaError, schema_mod._parse_tier0, raw)
        choices = ("healthy", "stall")
        for raw in ({"healthy": "none"}, {"healthy": "none", "stall": "panic"}, {"healthy": "check", "stall": "check"},
                    {"healthy": "none", "stall": "none"}):
            with self.subTest(choice_class=raw):
                self.refused(ERR_CHOICE_CLASS_INVALID, schema_mod._parse_choice_class, raw, choices=choices,
                             healthy_choice="healthy")
        system1 = self.section("supervision", "system1")
        for raw, code in (("x", "INVALID_SCHEMA"), ({**system1, "decision_type": "vote"}, "INVALID_SCHEMA"),
                          ({**system1, "healthy_choice": "fine"}, ERR_CHOICE_CLASS_INVALID),
                          ({**system1, "framing_template_id": "free_text"}, "INVALID_SCHEMA")):
            with self.subTest(system1=raw):
                self.refused(code, schema_mod._parse_system1, raw)
        blind = self.section("supervision", "blind_check")
        for raw in ("x", {**blind, "framing_template_id": "free_text"}):
            with self.subTest(blind=raw):
                self.refused("INVALID_SCHEMA", schema_mod._parse_blind_check, raw)
        self.refused("INVALID_SCHEMA", schema_mod._parse_limits, "x")
        self.refused("INVALID_AUDIT_BUDGET", schema_mod._parse_limits,
                     {"fleet_max_checks_per_hour": 20, "fleet_audit_checks_per_hour": 11})
        for raw in ("x", {"target_selector": "all"}, {"bound_targets": [1]}, {"target_selector": "bound_targets"}):
            with self.subTest(scope=raw):
                self.refused("INVALID_SCHEMA", schema_mod._parse_scope, raw)

    def test_top_level_document_refusals(self) -> None:
        good = _metered_toml()
        restart = "[restart]\nauto_resume_metered_observe_only = false\n"
        self.assertIn(restart, good)
        head = good.split("\n[restart]", 1)[0]
        for text, code in (("= broken", "INVALID_TOML"),
                           (good.replace('kind = "workflow"', 'kind = "job"'), "INVALID_SCHEMA"),
                           (good.replace('id = "user/metered-supervisor"', 'id = "user/other"'), "INVALID_WORKFLOW_ID"),
                           (good.replace('mode = "supervision"', 'mode = "pipeline"'), "INVALID_MODE"),
                           (good.replace('autonomy = "observe_only"', 'autonomy = "full_auto"'),
                            "INVALID_AUTONOMY"),
                           ("restart = 5\n" + good.replace(restart, ""), "INVALID_SCHEMA"),
                           (head + "\nsupervision = 5\n", "INVALID_SCHEMA"),
                           (good.replace("canary_enabled = false", "canary_enabled = true"),
                            ERR_CANARY_POLICY_MISMATCH),
                           (_metered_toml(disclosure_mode="error_excerpt", sources='["safe_run_stderr"]',
                                          allowed_routes='["decisions:claude-haiku"]', uses='["live"]',
                                          max_bytes=64), ERR_CANARY_POLICY_MISMATCH)):
            with self.subTest(text=text[:40]):
                self.refused(code, parse_and_validate_supervision_toml, text, workflow_id="user/metered-supervisor")

    def test_route_pools_must_match_the_catalog_and_live_routes_need_spend_caps(self) -> None:
        spec = parse_and_validate_supervision_toml(_metered_toml(), workflow_id="user/metered-supervisor")
        live = _live_catalog()
        haiku = live.get_route("decisions:claude-haiku")
        for catalog in (InMemorySupervisionModelCatalog(()),
                        InMemorySupervisionModelCatalog((replace(haiku, capability="tool_calling"),)),
                        InMemorySupervisionModelCatalog((replace(haiku, supported_reasoning_efforts=frozenset({"none"})),))):
            with self.subTest(catalog=catalog):
                self.refused(ERR_ROUTE_POOL_INVALID, schema_mod._validate_pool_against_catalog,
                             spec.system1.route_pool, required_capability="decisions", catalog=catalog)
        for field in ("max_decisions_spend_microusd", "max_blind_check_spend_microusd"):
            with self.subTest(field=field):
                unfunded = replace(spec, limits=replace(spec.limits, **{field: 0}))
                self.refused("INVALID_SPEND_CAP", compile_supervision_plan, unfunded, model_catalog=live,
                             skill_bytes=b"# s")

    def test_snapshot_integrity_refuses_every_mismatch(self) -> None:
        plan = compile_builtin_firstmate_supervisor()
        lock = plan.to_lock_dict()
        pins = {"expected_plan_digest": plan.workflow_plan_digest, "expected_spec_digest": plan.spec_digest,
                "expected_workflow_id": plan.workflow_id, "expected_route_kind": plan.route_kind,
                "expected_semantics_version": SEMANTICS_VERSION_WAVE2_SUPERVISION}
        verify = verify_supervision_snapshot_integrity
        self.assertTrue(verify(lock, **pins))
        self.assertTrue(verify(json.dumps(lock).encode(), **pins, expected_autonomy="observe_only"))
        text = json.dumps(lock)
        body = lock["plan_body"]
        for candidate, changes in (
                (lock, {"expected_plan_digest": "nothex"}),
                (lock, {"expected_semantics_version": SEMANTICS_VERSION_WAVE1}),
                (None, {}), (b"\xff", {}), ("[]", {}), ("{" + text[1:-1] + ', "autonomy": "x"}', {}),
                (text.replace("false", "NaN", 1), {}),
                ({**lock, "extra": 1}, {}),
                ({**lock, "plan_body": []}, {}),
                ({**lock, "plan_body": {**body, "bad": {1, 2}}}, {}),
                ({**lock, "plan_body": {**body, "extra": 1}}, {}),
                (lock, {"expected_spec_digest": "0" * 64}),
                (lock, {"expected_autonomy": "nudge_bounded"}),
                ({**lock, "excerpt_disclosure": "full"}, {})):
            with self.subTest(candidate=str(candidate)[:40], changes=changes):
                self.assertFalse(verify(candidate, **{**pins, **changes}))
        drifted = {**lock, "is_metered": True}
        self.assertFalse(verify(drifted, **pins))

    def test_wave3a_nudge_bounded_orchestrator_signal_templates_deltas_and_refusals(self) -> None:
        nudge_toml = """
schema_version = "workflow@1"
id = "user/w3-nudge"
kind = "workflow"
mode = "supervision"
autonomy = "nudge_bounded"
description = "Wave 3A nudge-bounded supervisor"
orchestrator_skill = "skills/w3.md"

[scope]
target_selector = "bound_targets"
bound_targets = ["lane-a", "lane-b"]
allow_remote_workers = false

[limits]
tick_interval_s = 30
throttle_period_s = 300
wake_grace_after_host_sleep_s = 120
max_open_inbox_items = 16
max_decisions_calls_per_hour = 60
max_decisions_spend_microusd = 0
fleet_max_concurrent_checks = 4
fleet_max_checks_per_hour = 24
fleet_audit_checks_per_hour = 6
max_blind_check_spend_microusd = 0
max_nudges_per_target_per_hour = 2
min_nudge_interval_s = 300
max_total_nudges_per_run = 10
max_nudges_per_incident = 2
defer_nudge_during_human_lease = true
human_lease_release_grace_s = 120
max_human_lease_suspend_s = 1800

[restart]
auto_resume_metered_observe_only = false

[templates]
nudge_recheck = "Please verify failing tests before continuing."

[supervision.system1]
decision_type = "choice"
rubric = "Evaluate lane health metrics."
choices = ["healthy", "stalled"]
healthy_choice = "healthy"
framing_template_id = "system1_lane_health_v1"
max_output_tokens = 16
canary_enabled = false

[supervision.system1.choice_class]
healthy = "none"
stalled = "check"

[[supervision.system1.route_pool.entries]]
route_id = "decisions:local-rules-v1"
reasoning_effort = "none"

[supervision.blind_check]
framing_template_id = "blind_lane_health_v1"
allowed_template_ids = ["nudge_recheck"]
allowed_reason_codes = ["wake_lane_stalled"]
allowed_categories = ["lane_stalled"]
max_output_tokens = 128

[[supervision.blind_check.route_pool.entries]]
route_id = "synthetic:blind-verifier-v1"
reasoning_effort = "none"

[supervision.excerpt_disclosure]
mode = "none"

[supervision.tier0]

[supervision.calibration]
min_calibration_samples = 10
fp_drift_warn_threshold = 0.25
fn_drift_warn_count_24h = 2
fn_hat_rate_warn_threshold = 0.20
fn_hat_warn_count_24h = 4.0
drift_alert_cooldown_s = 3600
"""
        offline_cat = build_wave2a_offline_catalog()
        spec_nudge = parse_and_validate_supervision_toml(nudge_toml, workflow_id="user/w3-nudge")
        plan_nudge = compile_supervision_plan(spec_nudge, model_catalog=offline_cat, skill_bytes=b"# w3")
        self.assertEqual(plan_nudge.semantics_version, SEMANTICS_VERSION_WAVE3_SUPERVISION)
        self.assertIn("nudge_lane", plan_nudge.reachable_effects)
        self.assertNotIn("wake_orchestrator", plan_nudge.reachable_effects)

        # Read model + outbound rubric extraction + digest parity
        rm = get_templates_read_model(plan_nudge)
        self.assertEqual(rm["templates_digest"], plan_nudge.templates_digest)
        self.assertEqual(rm["templates"], {"nudge_recheck": "Please verify failing tests before continuing."})
        ob_from_plan = extract_outbound_rubric_params(plan_nudge)
        ob_from_spec = extract_outbound_rubric_params(spec_nudge)
        self.assertEqual(ob_from_plan, ob_from_spec)
        self.assertEqual(
            compute_rubric_digest_from_outbound_params(ob_from_plan),
            plan_nudge.candidate_rubric_digest,
        )

        # Lock dict & snapshot integrity verification for wave3-supervision-v1
        lock_nudge = plan_nudge.to_lock_dict()
        self.assertEqual(lock_nudge["templates_digest"], plan_nudge.templates_digest)
        self.assertTrue(
            verify_supervision_snapshot_integrity(
                lock_nudge,
                expected_plan_digest=plan_nudge.workflow_plan_digest,
                expected_spec_digest=plan_nudge.spec_digest,
                expected_workflow_id=plan_nudge.workflow_id,
                expected_route_kind=plan_nudge.route_kind,
                expected_semantics_version=SEMANTICS_VERSION_WAVE3_SUPERVISION,
                expected_autonomy="nudge_bounded",
            )
        )
        # Subset scope override without widening succeeds; orchestrator_target rejected on nudge_bounded
        req_nudge = plan_nudge.build_lease_request(
            run_id="w3_run_1",
            instance_name="default",
            owner_principal="op1",
            owner_role="operator",
            requested_ttl_us=60_000_000,
            target_scope=EffectiveTargetScope(target_selector="bound_targets", bound_targets=("lane-a",)),
        )
        self.assertIn("nudge_caps:", req_nudge.display_summary)
        self.refused(
            "UNEXPECTED_ORCHESTRATOR_TARGET",
            plan_nudge.build_lease_request,
            run_id="w3_run_bad_ot",
            instance_name="default",
            owner_principal="op1",
            owner_role="operator",
            requested_ttl_us=60_000_000,
            orchestrator_target=OrchestratorTarget("orch:main", "inc_1"),
        )

        # orchestrator_signal spec (with nudging disabled & orchestrator_wake excerpt disclosure)
        wake_toml = nudge_toml.replace('id = "user/w3-nudge"', 'id = "user/w3-wake"')
        wake_toml = wake_toml.replace('autonomy = "nudge_bounded"', 'autonomy = "orchestrator_signal"')
        wake_toml = wake_toml.replace("max_nudges_per_target_per_hour = 2", "max_nudges_per_target_per_hour = 0")
        wake_toml = wake_toml.replace("min_nudge_interval_s = 300", "min_nudge_interval_s = 0")
        wake_toml = wake_toml.replace("max_total_nudges_per_run = 10", "max_total_nudges_per_run = 0")
        wake_toml = wake_toml.replace("max_nudges_per_incident = 2", "max_nudges_per_incident = 0")
        wake_toml = wake_toml.replace(
            "defer_nudge_during_human_lease = true",
            "defer_nudge_during_human_lease = false\nmax_orchestrator_wakes_per_hour = 4\nmax_total_orchestrator_wakes_per_run = 12\nmin_orchestrator_wake_interval_s = 300",
        )
        wake_toml = wake_toml.replace(
            '[templates]\nnudge_recheck = "Please verify failing tests before continuing."\n',
            "",
        )
        wake_toml = wake_toml.replace("canary_enabled = false", "canary_enabled = true")
        wake_toml = wake_toml.replace(
            '[supervision.excerpt_disclosure]\nmode = "none"',
            '[supervision.excerpt_disclosure]\nmode = "error_excerpt"\nsources = ["broker_error_body"]\nallowed_routes = ["decisions:local-rules-v1"]\npermitted_uses = ["live", "replay", "orchestrator_wake"]\nmax_bytes = 256\n\n[supervision.orchestrator_signals]\nallowed_orchestrator_signals = ["wake_lane_stalled", "wake_broker_fault"]',
        )
        spec_wake = parse_and_validate_supervision_toml(wake_toml, workflow_id="user/w3-wake")
        plan_wake = compile_supervision_plan(spec_wake, model_catalog=offline_cat, skill_bytes=b"# w3")
        self.assertIn("wake_orchestrator", plan_wake.reachable_effects)
        self.assertNotIn("nudge_lane", plan_wake.reachable_effects)
        self.refused(
            "MISSING_ORCHESTRATOR_TARGET",
            plan_wake.build_lease_request,
            run_id="w3_wake_missing",
            instance_name="default",
            owner_principal="op1",
            owner_role="operator",
            requested_ttl_us=60_000_000,
        )
        req_wake = plan_wake.build_lease_request(
            run_id="w3_wake_1",
            instance_name="default",
            owner_principal="op1",
            owner_role="operator",
            requested_ttl_us=60_000_000,
            orchestrator_target=OrchestratorTarget("orch:main", "inc_orch_1"),
        )
        self.assertIn("orch:main@inc_orch_1", req_wake.display_summary)

        # Security delta triggers (template, rubric, excerpt_disclosure)
        self.assertEqual(compute_supervision_security_delta(plan_nudge, plan_nudge), ())
        plan_nudge_changed_tpl = compile_supervision_plan(
            parse_and_validate_supervision_toml(
                nudge_toml.replace("Please verify failing tests", "Please re-run tests"),
                workflow_id="user/w3-nudge",
            ),
            model_catalog=offline_cat,
            skill_bytes=b"# w3",
        )
        self.assertEqual(
            compute_supervision_security_delta(plan_nudge, plan_nudge_changed_tpl),
            ("workflow_template_changed",),
        )
        plan_nudge_changed_rubric = compile_supervision_plan(
            parse_and_validate_supervision_toml(
                nudge_toml.replace("Evaluate lane health metrics.", "Evaluate lane stall risk."),
                workflow_id="user/w3-nudge",
            ),
            model_catalog=offline_cat,
            skill_bytes=b"# w3",
        )
        self.assertEqual(
            compute_supervision_security_delta(plan_nudge, plan_nudge_changed_rubric),
            ("workflow_rubric_or_predicate_changed",),
        )
        self.assertIn(
            "workflow_excerpt_disclosure_changed",
            compute_supervision_security_delta(plan_nudge, plan_wake),
        )
        # observe_only with explicit [supervision.calibration] changes spec_digest
        obs_base = parse_and_validate_supervision_toml(_metered_toml(), workflow_id="user/metered-supervisor")
        obs_cal = parse_and_validate_supervision_toml(
            _metered_toml() + "\n[supervision.calibration]\nmin_calibration_samples = 15\n",
            workflow_id="user/metered-supervisor",
        )
        self.assertNotEqual(obs_base.spec_digest, obs_cal.spec_digest)

        # Direct helper refusals: orchestrator_target dict & run_parameters validation
        self.refused("INVALID_RUN_PARAMETERS", validate_supervision_run_parameters, "not-a-dict")
        self.refused(
            "INVALID_ORCHESTRATOR_TARGET",
            validate_supervision_run_parameters,
            {
                "schema": "supervision_run_parameters@1",
                "target_selector": "launched_targets",
                "bound_targets": [],
                "allow_remote_workers": False,
                "auto_resume_metered_observe_only": False,
                "orchestrator_target": "not-dict",
            },
        )
        self.refused(
            "INVALID_ORCHESTRATOR_TARGET",
            validate_supervision_run_parameters,
            {
                "schema": "supervision_run_parameters@1",
                "target_selector": "launched_targets",
                "bound_targets": [],
                "allow_remote_workers": False,
                "auto_resume_metered_observe_only": False,
                "orchestrator_target": {"orchestrator_addr": "bad addr!", "orchestrator_incarnation_id": "inc_1"},
            },
        )

        # Comprehensive Wave 3A TOML validation refusals (limits, templates, signals, disclosure, calibration, restart)
        too_many_tpls = "\n".join(f't{i} = "Template {i}."' for i in range(17))
        bad_tomls = [
            # observe_only with non-zero nudge/wake limits or templates or signals
            (
                _metered_toml().replace("[limits]\n", "[limits]\nmax_total_nudges_per_run = 1\n"),
                "user/metered-supervisor",
                "INVALID_LIMITS",
            ),
            (
                _metered_toml().replace("[limits]\n", "[limits]\nmax_total_orchestrator_wakes_per_run = 1\n"),
                "user/metered-supervisor",
                "INVALID_LIMITS",
            ),
            (
                _metered_toml() + '\n[templates]\na = "hello"\n',
                "user/metered-supervisor",
                "INVALID_TEMPLATE",
            ),
            (
                _metered_toml() + '\n[supervision.orchestrator_signals]\nallowed_orchestrator_signals = ["wake_lane_stalled"]\n',
                "user/metered-supervisor",
                "INVALID_SCHEMA",
            ),
            # Wave 3A restart auto_resume forbidden
            (
                nudge_toml.replace("auto_resume_metered_observe_only = false", "auto_resume_metered_observe_only = true"),
                "user/w3-nudge",
                "AUTO_RESUME_FORBIDDEN",
            ),
            # Wave 3A missing [limits] table defaults to 0 -> fails release_grace < 30
            (
                nudge_toml[: nudge_toml.index("[limits]")] + nudge_toml[nudge_toml.index("[restart]") :],
                "user/w3-nudge",
                "INVALID_LIMITS",
            ),
            # Nudge limit invariants
            (nudge_toml.replace("human_lease_release_grace_s = 120", "human_lease_release_grace_s = 10"), "user/w3-nudge", "INVALID_LIMITS"),
            (nudge_toml.replace("max_total_nudges_per_run = 10", "max_total_nudges_per_run = 0"), "user/w3-nudge", "INVALID_LIMITS"),
            (nudge_toml.replace("max_nudges_per_target_per_hour = 2", "max_nudges_per_target_per_hour = 0"), "user/w3-nudge", "INVALID_LIMITS"),
            (nudge_toml.replace("defer_nudge_during_human_lease = true", "defer_nudge_during_human_lease = false"), "user/w3-nudge", "HUMAN_LEASE_DEFERRAL_REQUIRED"),
            (wake_toml.replace("max_nudges_per_target_per_hour = 0", "max_nudges_per_target_per_hour = 1"), "user/w3-wake", "INVALID_LIMITS"),
            (wake_toml.replace("max_total_orchestrator_wakes_per_run = 12", "max_total_orchestrator_wakes_per_run = 0"), "user/w3-wake", "INVALID_LIMITS"),
            # Template validations
            (
                "templates = 5\n"
                + nudge_toml.replace('[templates]\nnudge_recheck = "Please verify failing tests before continuing."\n', ""),
                "user/w3-nudge",
                "INVALID_TEMPLATE",
            ),
            (nudge_toml.replace('nudge_recheck = "Please verify failing tests before continuing."', too_many_tpls), "user/w3-nudge", "INVALID_TEMPLATE"),
            (nudge_toml.replace('nudge_recheck = "Please verify failing tests before continuing."', '"Bad Key!" = "Hello"'), "user/w3-nudge", "INVALID_TEMPLATE"),
            (nudge_toml.replace('"Please verify failing tests before continuing."', '""'), "user/w3-nudge", "INVALID_TEMPLATE"),
            (nudge_toml.replace('"Please verify failing tests before continuing."', '" leading space"'), "user/w3-nudge", "INVALID_TEMPLATE"),
            (nudge_toml.replace('"Please verify failing tests before continuing."', '"Has {placeholder}"'), "user/w3-nudge", "INVALID_TEMPLATE"),
            (nudge_toml.replace('"Please verify failing tests before continuing."', '"[Bracketed]"'), "user/w3-nudge", "INVALID_TEMPLATE"),
            (nudge_toml.replace('"Please verify failing tests before continuing."', '"Inject <oc-tag>"'), "user/w3-nudge", "INVALID_TEMPLATE"),
            (nudge_toml.replace('allowed_template_ids = ["nudge_recheck"]', 'allowed_template_ids = ["other_id"]'), "user/w3-nudge", "INVALID_TEMPLATE"),
            # orchestrator_signals validations
            (
                wake_toml.replace(
                    '[supervision.orchestrator_signals]\nallowed_orchestrator_signals = ["wake_lane_stalled", "wake_broker_fault"]',
                    "[supervision]\norchestrator_signals = 5",
                ),
                "user/w3-wake",
                "INVALID_SCHEMA",
            ),
            (wake_toml.replace('allowed_orchestrator_signals = ["wake_lane_stalled", "wake_broker_fault"]', 'allowed_orchestrator_signals = "not-list"'), "user/w3-wake", "INVALID_SCHEMA"),
            (wake_toml.replace('allowed_orchestrator_signals = ["wake_lane_stalled", "wake_broker_fault"]', 'allowed_orchestrator_signals = []'), "user/w3-wake", "INVALID_SCHEMA"),
            (wake_toml.replace('allowed_orchestrator_signals = ["wake_lane_stalled", "wake_broker_fault"]', 'allowed_orchestrator_signals = ["wake_broker_fault"]'), "user/w3-wake", "INVALID_SCHEMA"),
            # orchestrator_wake excerpt use forbidden outside orchestrator_signal
            (
                nudge_toml.replace("canary_enabled = false", "canary_enabled = true").replace(
                    '[supervision.excerpt_disclosure]\nmode = "none"',
                    '[supervision.excerpt_disclosure]\nmode = "error_excerpt"\nsources = ["broker_error_body"]\nallowed_routes = ["decisions:local-rules-v1"]\npermitted_uses = ["orchestrator_wake"]\nmax_bytes = 64',
                ),
                "user/w3-nudge",
                ERR_EXCERPT_DISCLOSURE_FORBIDDEN,
            ),
            # calibration table invalid type
            (
                nudge_toml[: nudge_toml.index("[supervision.calibration]")] + "[supervision]\ncalibration = 5\n",
                "user/w3-nudge",
                "INVALID_SCHEMA",
            ),
        ]
        for idx, (text, wf_id, code) in enumerate(bad_tomls):
            with self.subTest(case=idx, code=code):
                self.refused(code, parse_and_validate_supervision_toml, text, workflow_id=wf_id)


if __name__ == "__main__":
    unittest.main()
