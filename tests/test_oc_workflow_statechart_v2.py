"""Tests for Wave 2C statechart contracts, provenance, scout/parallel merge, route pools, and controller adapter."""

from __future__ import annotations

from dataclasses import replace
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

import oc_controller
from oc_workflow.builtin_pipeline import (
    BUILTIN_PRD_DELIVERY_PIPELINE_V2_ID,
    BUILTIN_PRD_DELIVERY_PIPELINE_V2_SHA256,
    BUILTIN_PRD_DELIVERY_PIPELINE_V2_TOML,
    compile_builtin_prd_delivery_pipeline_v2,
)
from oc_workflow.canonical import compute_run_parameters_digest, domain_sha256
from oc_workflow.controller_adapter import (
    ControllerWorkflowLeasePort,
    build_workflow_resume_batch_body,
    build_workflow_run_lease_body,
    make_wave2_statechart_admit_fn,
)
from oc_workflow.errors import (
    WorkflowAuthError,
    WorkflowDegradedError,
    WorkflowPolicyError,
    WorkflowSchemaError,
)
from oc_workflow.ports import (
    EffectiveTargetScope,
    LaneCaps,
    OperatorDisplayConfirmation,
    Principal,
    Role,
    SEMANTICS_VERSION_WAVE2_STATECHART,
    WAVE2_STATECHART_ALLOWED_EFFECTS,
    WorkflowResumeBatchCard,
    WorkflowResumeBatchEntry,
    compute_resume_batch_card_digest,
)
from oc_workflow.queue import WorkflowBlocker, WorkflowQueueService
from oc_workflow.restart import WorkflowRestartController
from oc_workflow.statechart_v2 import (
    InMemoryStageRouteCatalog,
    ParallelBranchOutcome,
    StageFieldSpec,
    StageRouteCatalogEntry,
    StageRoutePool,
    StageRouteSelector,
    build_lane_launch_spec,
    build_wave2c_offline_catalog,
    compile_wave2_statechart_plan,
    compute_wave2_statechart_security_delta,
    gate_resolver_note_provenance,
    invalidate_downstream_stage_outputs_in_tx,
    merge_parallel_branches_deterministic,
    parse_and_validate_wave2_statechart_toml,
    parse_bound_target_worker,
    read_stage_outputs_in_tx,
    record_stage_output_in_tx,
    render_statechart_display_summary,
    resolve_stage_bindings,
    validate_bound_runtime_value,
    validate_worker_target_name,
)
from oc_workflow.store import open_workflow_store
from oc_workflow.supervision_policy import InMemoryQuotaLedger
from oc_workflow.supervision_schema import RoutePoolEntry


def _op(pid: str = "op-1") -> Principal:
    return Principal(
        role=Role.OPERATOR,
        identifier=pid,
        session_id="sess_1",
        channel="local_cli_attended",
    )


def _git(cwd: Path, *args: str) -> str:
    env = {
        "GIT_AUTHOR_NAME": "test",
        "GIT_AUTHOR_EMAIL": "t@local",
        "GIT_AUTHOR_DATE": "1700000000 +0000",
        "GIT_COMMITTER_NAME": "test",
        "GIT_COMMITTER_EMAIL": "t@local",
        "GIT_COMMITTER_DATE": "1700000000 +0000",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "PATH": "/usr/bin:/bin",
    }
    res = subprocess.run(
        ["git", *args], cwd=str(cwd), env=env, capture_output=True, text=True, check=True
    )
    return res.stdout.strip()


def _minimal_live_toml(*, policy: str = "host_auto_fallback") -> str:
    return f"""\
schema = "workflow@1"
workflow_id = "user/live-delivery"
workflow_rev = 1
description = "Live stagechart with coupled pools"
mode = "statechart"
autonomy = "nudge_bounded"
initial_state = "scout"

[scope]
target_selector = "launched_targets"
bound_targets = []
allow_remote_workers = false

[limits]
max_turns_per_run = 10
max_review_rounds_per_run = 2
max_spawns_per_run = 6

[templates]
safe_note = "Repo {{repo_id}} base {{base_commit_sha}}"

[states.scout]
kind = "scout_lane"
description = "Explore code"
max_turns = 2
max_subagent_spawns = 1
template_ref = "safe_note"

[states.scout.inputs.repo_id]
value_type = "ref_id"

[states.scout.inputs.brief]
value_type = "str"
max_bytes = 4096

[states.scout.bindings]
repo_id = "run_inputs.repo_id"
brief = "run_inputs.task_brief_md"

[states.scout.outputs.notes]
value_type = "str"
max_bytes = 512

[states.scout.route_pool]
selection_policy = "{policy}"

[[states.scout.route_pool.entries]]
route_id = "live:luna"
reasoning_effort = "high"
max_reasoning_effort = "high"

[[states.scout.route_pool.entries]]
route_id = "live:terra"
reasoning_effort = "medium"
max_reasoning_effort = "medium"

[states.scout.subagent_pools.search]
selection_policy = "{policy}"

[[states.scout.subagent_pools.search.entries]]
route_id = "live:sub-fast"
reasoning_effort = "low"
max_reasoning_effort = "low"

[states.scout.transitions]
ok = "verify"

[states.verify]
kind = "deterministic"
verify_profile = "pytest_unit"
when_guards = ["run_inputs.base_commit_sha"]

[states.verify.inputs.base_commit_sha]
value_type = "git_oid"

[states.verify.bindings]
base_commit_sha = "run_inputs.base_commit_sha"

[states.verify.outputs.exit_code]
value_type = "int"
min_value = 0
max_value = 255

[states.verify.outputs.passed]
value_type = "bool"

[states.verify.outputs.verdict]
value_type = "enum"
enum_values = ["passed", "failed"]

[states.verify.outputs.failure_excerpt]
value_type = "str"
max_bytes = 512

[states.verify.outputs.touched_ref]
value_type = "ref_id"
workspace_read = true

[states.verify.outputs.host_tag]
value_type = "ref_id"
workspace_read = false

[states.verify.transitions]
passed = "done"

[states.done]
kind = "terminal"
terminal_outcome = "complete"
"""


def _live_catalog(*, luna_cost: int = 500, terra_cost: int = 200) -> InMemoryStageRouteCatalog:
    return InMemoryStageRouteCatalog(
        (
            StageRouteCatalogEntry(
                route_id="live:luna",
                capability="scout_lane",
                egress_kind="live_upstream",
                provider_egress_tier="paid_api",
                supported_reasoning_efforts=frozenset({"low", "medium", "high"}),
                estimated_unit_cost_microusd=luna_cost,
            ),
            StageRouteCatalogEntry(
                route_id="live:terra",
                capability="scout_lane",
                egress_kind="live_upstream",
                provider_egress_tier="paid_api",
                supported_reasoning_efforts=frozenset({"low", "medium"}),
                estimated_unit_cost_microusd=terra_cost,
            ),
            StageRouteCatalogEntry(
                route_id="live:sub-fast",
                capability="subagent",
                egress_kind="live_upstream",
                provider_egress_tier="paid_api",
                supported_reasoning_efforts=frozenset({"low"}),
                estimated_unit_cost_microusd=50,
            ),
        )
    )


class TestWave2CStatechart(unittest.TestCase):
    def test_builtin_v2_compile_pin_display_and_security_delta(self) -> None:
        self.assertEqual(
            BUILTIN_PRD_DELIVERY_PIPELINE_V2_SHA256,
            hashlib.sha256(BUILTIN_PRD_DELIVERY_PIPELINE_V2_TOML.encode("utf-8")).hexdigest(),
        )
        plan = compile_builtin_prd_delivery_pipeline_v2()
        self.assertEqual(plan.workflow_id, BUILTIN_PRD_DELIVERY_PIPELINE_V2_ID)
        self.assertEqual(plan.semantics_version, SEMANTICS_VERSION_WAVE2_STATECHART)
        self.assertEqual(plan.route_kind, "synthetic")
        self.assertEqual(plan.parallel_max_branches, 2)
        self.assertEqual(plan.max_subagent_spawns_total, 1)
        self.assertIn("spawn_scout_lane", plan.reachable_effects)
        self.assertTrue(plan.reachable_effects <= WAVE2_STATECHART_ALLOWED_EFFECTS)
        self.assertEqual(
            plan.output_provenances["stages.parallel_build.merged_commit_sha"], "host_verified"
        )
        self.assertEqual(
            plan.output_provenances["parallel.parallel_build.implement.impl_summary"], "worker_derived"
        )

        # Verify display summary passes controller validation directly
        params = {
            "base_commit_sha": "1" * 40,
            "instance_name": "default",
            "repo_id": "demo-repo",
            "task_brief_md": "Ship v2",
            "task_title": "V2",
        }
        req = plan.build_lease_request(
            run_id="sc2_run_1",
            instance_name="default",
            owner_principal="op-1",
            owner_role="operator",
            inputs=params,
            run_parameters_digest=compute_run_parameters_digest(params),
        )
        body = build_workflow_run_lease_body(_op(), req, covered_lease_expires_at_ms=1_750_003_600_000)
        self.assertEqual(len(body), 26)
        oc_controller._validate_wave2_statechart_run_lease_body(body)

        # Security delta triggers on contract/pool/effects/autonomy/scope changes
        cat1 = _live_catalog(luna_cost=500)
        cat2 = _live_catalog(luna_cost=900)
        p1 = compile_wave2_statechart_plan(_minimal_live_toml(), catalog=cat1)
        p2 = compile_wave2_statechart_plan(_minimal_live_toml(), catalog=cat2)
        self.assertEqual(
            compute_wave2_statechart_security_delta(p1, p2),
            ("workflow_route_pool_changed",),
        )
        p3 = compile_wave2_statechart_plan(
            _minimal_live_toml().replace("max_bytes = 512", "max_bytes = 256"),
            catalog=cat1,
        )
        self.assertIn("workflow_stage_contract_changed", compute_wave2_statechart_security_delta(p1, p3))

        p_mod = replace(
            p1,
            reachable_effects=p1.reachable_effects | {"post_advisory_inbox"},
            autonomy="orchestrator_signal",
            scope=EffectiveTargetScope("bound_targets", ("lane-a",), False),
        )
        deltas = compute_wave2_statechart_security_delta(p1, p_mod)
        self.assertIn("workflow_reachable_effects_changed", deltas)
        self.assertIn("workflow_autonomy_changed", deltas)
        self.assertIn("workflow_scope_changed", deltas)

    def test_chooser_provenance_verify_str_ref_id_guards_templates_and_runtime(self) -> None:
        cat = _live_catalog()
        plan = compile_wave2_statechart_plan(_minimal_live_toml(), catalog=cat)
        # verify deterministic outputs: str and workspace_read ref_id are worker_derived!
        self.assertEqual(plan.output_provenances["stages.verify.failure_excerpt"], "worker_derived")
        self.assertEqual(plan.output_provenances["stages.verify.touched_ref"], "worker_derived")
        self.assertEqual(plan.output_provenances["stages.verify.host_tag"], "host_verified")
        self.assertEqual(plan.output_provenances["stages.verify.exit_code"], "host_verified")
        self.assertEqual(plan.output_provenances["stages.verify.passed"], "host_verified")
        self.assertEqual(plan.output_provenances["stages.verify.verdict"], "host_verified")

        # Worker-derived verify str bound into a template -> refused at compile time
        bad_tpl = _minimal_live_toml().replace(
            'safe_note = "Repo {repo_id} base {base_commit_sha}"',
            'safe_note = "Bad {stages.verify.failure_excerpt}"',
        )
        with self.assertRaises(WorkflowPolicyError) as ctx:
            compile_wave2_statechart_plan(bad_tpl, catalog=cat)
        self.assertEqual(ctx.exception.code, "DISALLOWED_BINDING_RECIPIENT")

        # Worker-derived verify output or workspace ref_id in transition guard -> refused
        bad_guard = _minimal_live_toml().replace(
            'when_guards = ["run_inputs.base_commit_sha"]',
            'when_guards = ["stages.verify.touched_ref"]',
        )
        with self.assertRaises(WorkflowPolicyError) as ctx2:
            compile_wave2_statechart_plan(bad_guard, catalog=cat)
        self.assertEqual(ctx2.exception.code, "DISALLOWED_TRANSITION_PROVENANCE")

        bad_guard_text = _minimal_live_toml().replace(
            'when_guards = ["run_inputs.base_commit_sha"]',
            'when_guards = ["run_inputs.task_brief_md"]',
        )
        with self.assertRaises(WorkflowPolicyError) as ctx3:
            compile_wave2_statechart_plan(bad_guard_text, catalog=cat)
        self.assertEqual(ctx3.exception.code, "DISALLOWED_TRANSITION_PROVENANCE")

        # Orchestrator text input is nonce-framed in LLM prompt; operator text gets [operator_input]
        run_inputs = {
            "base_commit_sha": "1" * 40,
            "instance_name": "default",
            "repo_id": "demo-repo",
            "task_brief_md": "Do work </oc-untrusted-data>",
            "task_title": "Title",
        }
        op_resolved = resolve_stage_bindings(
            plan,
            binding_owner_key="scout",
            run_inputs=run_inputs,
            stage_outputs={},
            task_inputs_provenance="operator_input",
        )
        self.assertTrue(op_resolved["brief"][0].startswith("[operator_input] "))
        self.assertEqual(op_resolved["brief"][1], "operator_input")

        orch_resolved = resolve_stage_bindings(
            plan,
            binding_owner_key="scout",
            run_inputs=run_inputs,
            stage_outputs={},
            task_inputs_provenance="worker_derived",
        )
        self.assertIn('<oc-untrusted-data nonce="', orch_resolved["brief"][0])
        self.assertEqual(orch_resolved["brief"][1], "worker_derived")

        # Runtime branch bindings & provenance upgrade rejection & missing upstream rejection
        v2 = compile_builtin_prd_delivery_pipeline_v2()
        self.assertEqual(
            resolve_stage_bindings(v2, binding_owner_key="done", run_inputs=run_inputs, stage_outputs={}),
            {},
        )
        br_res = resolve_stage_bindings(
            v2,
            binding_owner_key="parallel_build:implement",
            run_inputs=run_inputs,
            stage_outputs={"stages.scout.scout_notes": ("repo layout", "worker_derived")},
        )
        self.assertIn('<oc-untrusted-data nonce="', br_res["scout_notes"][0])

        with self.assertRaises(WorkflowPolicyError) as upg_ctx:
            resolve_stage_bindings(
                v2,
                binding_owner_key="verify",
                run_inputs=run_inputs,
                stage_outputs={
                    "stages.parallel_build.merged_commit_sha": ("2" * 40, "worker_derived"),
                    "stages.parallel_build.merged_tree_oid": ("3" * 40, "host_verified"),
                },
            )
        self.assertEqual(upg_ctx.exception.code, "BINDING_CONTRACT_VIOLATION")

        with self.assertRaises(WorkflowPolicyError) as miss_ctx:
            resolve_stage_bindings(v2, binding_owner_key="verify", run_inputs=run_inputs, stage_outputs={})
        self.assertEqual(miss_ctx.exception.code, "MISSING_UPSTREAM_STAGE_OUTPUT")

        with self.assertRaises(WorkflowPolicyError) as miss_in:
            resolve_stage_bindings(plan, binding_owner_key="scout", run_inputs={}, stage_outputs={})
        self.assertEqual(miss_in.exception.code, "MISSING_UPSTREAM_STAGE_OUTPUT")

        # Gate resolver note provenance
        self.assertEqual(gate_resolver_note_provenance("OPERATOR_ONLY"), "operator_input")
        self.assertEqual(gate_resolver_note_provenance("HOST_INTERNAL"), "authored_inert")

    def test_validate_bound_runtime_value_all_types_and_errors(self) -> None:
        self.assertEqual(validate_bound_runtime_value("hi", StageFieldSpec("s", "str", max_bytes=8)), "hi")
        self.assertEqual(validate_bound_runtime_value(5, StageFieldSpec("i", "int", min_value=0, max_value=10)), 5)
        self.assertIs(validate_bound_runtime_value(True, StageFieldSpec("b", "bool")), True)
        self.assertEqual(validate_bound_runtime_value("ok", StageFieldSpec("e", "enum", enum_values=("ok",))), "ok")
        self.assertEqual(validate_bound_runtime_value("a" * 64, StageFieldSpec("h", "sha256")), "a" * 64)
        self.assertEqual(validate_bound_runtime_value("b" * 40, StageFieldSpec("g", "git_oid")), "b" * 40)
        self.assertEqual(validate_bound_runtime_value("ref_1", StageFieldSpec("r", "ref_id")), "ref_1")

        bad_cases = [
            (123, StageFieldSpec("s", "str", max_bytes=8)),
            ("x" * 20, StageFieldSpec("s", "str", max_bytes=8)),
            (True, StageFieldSpec("i", "int", min_value=0, max_value=10)),
            (99, StageFieldSpec("i", "int", min_value=0, max_value=10)),
            (1, StageFieldSpec("b", "bool")),
            ("nope", StageFieldSpec("e", "enum", enum_values=("ok",))),
            ("not-sha", StageFieldSpec("h", "sha256")),
            ("not-oid", StageFieldSpec("g", "git_oid")),
            ("bad ref!", StageFieldSpec("r", "ref_id")),
        ]
        for val, fspec in bad_cases:
            with self.assertRaises(WorkflowPolicyError):
                validate_bound_runtime_value(val, fspec)

    def test_sqlite_stage_outputs_and_loop_invalidation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oc-wf-out-") as td:
            sd = Path(td) / "state"
            sd.mkdir(mode=0o700)
            store = open_workflow_store(sd, now_us=10)
            try:
                from tests.test_oc_workflow_queue import _insert_dummy_run_in_tx

                with store.write_tx() as conn:
                    _insert_dummy_run_in_tx(conn, run_id="r_loop", instance_name="loop-1")
                    record_stage_output_in_tx(
                        conn,
                        run_id="r_loop",
                        lane_key="main",
                        stage_id="scout",
                        output_key="notes",
                        attempt_epoch=1,
                        value="v1",
                        provenance="worker_derived",
                        recorded_at_us=100,
                    )
                    record_stage_output_in_tx(
                        conn,
                        run_id="r_loop",
                        lane_key="main",
                        stage_id="parallel_build.implement",
                        output_key="impl_summary",
                        attempt_epoch=1,
                        value="done",
                        provenance="worker_derived",
                        recorded_at_us=101,
                    )
                    with self.assertRaises(WorkflowPolicyError):
                        record_stage_output_in_tx(
                            conn,
                            run_id="r_loop",
                            lane_key="main",
                            stage_id="scout",
                            output_key="notes",
                            attempt_epoch=2,
                            value="v2",
                            provenance="bogus",  # type: ignore[arg-type]
                            recorded_at_us=102,
                        )
                    outputs = read_stage_outputs_in_tx(conn, run_id="r_loop", lane_key="main")
                    self.assertEqual(outputs["stages.scout.notes"], ("v1", "worker_derived"))
                    self.assertEqual(
                        outputs["parallel.parallel_build.implement.impl_summary"],
                        ("done", "worker_derived"),
                    )
                    self.assertEqual(
                        invalidate_downstream_stage_outputs_in_tx(
                            conn, run_id="r_loop", lane_key="main", stage_ids=[]
                        ),
                        0,
                    )
                    deleted = invalidate_downstream_stage_outputs_in_tx(
                        conn,
                        run_id="r_loop",
                        lane_key="main",
                        stage_ids=["parallel_build.implement"],
                    )
                    self.assertEqual(deleted, 1)
                    after = read_stage_outputs_in_tx(conn, run_id="r_loop", lane_key="main")
                    self.assertNotIn("parallel.parallel_build.implement.impl_summary", after)
            finally:
                store.close()

    def test_scout_launch_spec_and_host_isolated_deterministic_parallel_merge(self) -> None:
        v2 = compile_builtin_prd_delivery_pipeline_v2()
        scout_spec = build_lane_launch_spec(run_id="r1", stage=v2.stages["scout"])
        self.assertTrue(scout_spec.read_only_workspace)
        self.assertFalse(scout_spec.allow_git_push)
        self.assertEqual(scout_spec.network_egress, "none")

        impl_spec = build_lane_launch_spec(
            run_id="r1", stage=v2.stages["parallel_build"], branch=v2.stages["parallel_build"].branches[0]
        )
        self.assertFalse(impl_spec.read_only_workspace)
        self.assertFalse(impl_spec.allow_git_push)
        self.assertEqual(impl_spec.network_egress, "broker_only")
        self.assertEqual(impl_spec.worktree_relpath, "worktree/r1/parallel_build/implement")

        with self.assertRaises(WorkflowPolicyError):
            build_lane_launch_spec(run_id="r1", stage=v2.stages["verify"])

        # Real git deterministic isolated merge + hostile .git/config immunity + conflict refusal
        with tempfile.TemporaryDirectory(prefix="oc-wf-git-") as td:
            root = Path(td)
            base_repo = root / "base"
            base_repo.mkdir()
            _git(base_repo, "init", "-q")
            (base_repo / "README.md").write_text("base\n", encoding="utf-8")
            _git(base_repo, "add", "README.md")
            _git(base_repo, "commit", "-q", "-m", "init")
            base_sha = _git(base_repo, "rev-parse", "HEAD")

            # Branch 1 (implement) edits impl.py + plants hostile merge driver in its own .git/config
            b1 = root / "b1"
            _git(root, "clone", "-q", str(base_repo), str(b1))
            sentinel = root / "pwned.txt"
            _git(b1, "config", "merge.evil.driver", f"touch {sentinel}")
            (b1 / "impl.py").write_text("VALUE = 1\n", encoding="utf-8")
            _git(b1, "add", "impl.py")
            _git(b1, "commit", "-q", "-m", "impl")
            b1_sha = _git(b1, "rev-parse", "HEAD")

            # Branch 2 (test_author) edits test_impl.py
            b2 = root / "b2"
            _git(root, "clone", "-q", str(base_repo), str(b2))
            (b2 / "test_impl.py").write_text("assert True\n", encoding="utf-8")
            _git(b2, "add", "test_impl.py")
            _git(b2, "commit", "-q", "-m", "tests")
            b2_sha = _git(b2, "rev-parse", "HEAD")

            outcomes = [
                ParallelBranchOutcome("test_author", "ship_lane", "succeeded", b2_sha, b2),
                ParallelBranchOutcome("implement", "ship_lane", "succeeded", b1_sha, b1),
            ]
            m1 = merge_parallel_branches_deterministic(
                base_repo_dir=base_repo,
                base_commit_sha=base_sha,
                outcomes=outcomes,
                join_policy="all_succeeded",
            )
            m2 = merge_parallel_branches_deterministic(
                base_repo_dir=base_repo,
                base_commit_sha=base_sha,
                outcomes=list(reversed(outcomes)),
                join_policy="all_succeeded",
            )
            self.assertEqual(m1, m2)
            self.assertEqual(m1.merged_branch_ids, ("implement", "test_author"))
            self.assertFalse(sentinel.exists())

            # Scout-only parallel stage preserves base commit/tree cleanly
            scout_only = merge_parallel_branches_deterministic(
                base_repo_dir=base_repo,
                base_commit_sha=base_sha,
                outcomes=[ParallelBranchOutcome("s1", "scout_lane", "succeeded")],
                join_policy="all_succeeded",
            )
            self.assertEqual(scout_only.merged_commit_sha, base_sha)

            # Conflict fails closed
            b3 = root / "b3"
            _git(root, "clone", "-q", str(base_repo), str(b3))
            (b3 / "impl.py").write_text("VALUE = 999\n", encoding="utf-8")
            _git(b3, "add", "impl.py")
            _git(b3, "commit", "-q", "-m", "conflict")
            b3_sha = _git(b3, "rev-parse", "HEAD")
            with self.assertRaises(WorkflowPolicyError) as cctx:
                merge_parallel_branches_deterministic(
                    base_repo_dir=base_repo,
                    base_commit_sha=base_sha,
                    outcomes=[
                        ParallelBranchOutcome("implement", "ship_lane", "succeeded", b1_sha, b1),
                        ParallelBranchOutcome("other", "ship_lane", "succeeded", b3_sha, b3),
                    ],
                    join_policy="all_succeeded",
                )
            self.assertEqual(cctx.exception.code, "PARALLEL_BRANCH_MERGE_CONFLICT")

            # Failed and cancelled branches refuse merge
            with self.assertRaises(WorkflowPolicyError) as fctx:
                merge_parallel_branches_deterministic(
                    base_repo_dir=base_repo,
                    base_commit_sha=base_sha,
                    outcomes=[
                        ParallelBranchOutcome("implement", "ship_lane", "failed"),
                        ParallelBranchOutcome("test_author", "ship_lane", "cancelled"),
                    ],
                    join_policy="fail_fast",
                )
            self.assertEqual(fctx.exception.code, "PARALLEL_BRANCH_FAILED")

            with self.assertRaises(WorkflowPolicyError) as canc_ctx:
                merge_parallel_branches_deterministic(
                    base_repo_dir=base_repo,
                    base_commit_sha=base_sha,
                    outcomes=[ParallelBranchOutcome("test_author", "ship_lane", "cancelled")],
                    join_policy="fail_fast",
                )
            self.assertEqual(canc_ctx.exception.code, "PARALLEL_BRANCH_CANCELLED")

            # Missing repo/commit fails closed
            with self.assertRaises(WorkflowPolicyError):
                merge_parallel_branches_deterministic(
                    base_repo_dir=base_repo,
                    base_commit_sha=base_sha,
                    outcomes=[ParallelBranchOutcome("implement", "ship_lane", "succeeded")],
                    join_policy="all_succeeded",
                )

    def test_route_pool_selection_policy_refusal_quota_reserve_settle_and_events(self) -> None:
        cat = _live_catalog(luna_cost=500, terra_cost=200)
        # orchestrator_pick_from_pool is refused fail-closed at compile time until operator decides
        with self.assertRaises(WorkflowSchemaError) as pctx:
            compile_wave2_statechart_plan(
                _minimal_live_toml(policy="orchestrator_pick_from_pool"), catalog=cat
            )
        self.assertEqual(pctx.exception.code, "UNSUPPORTED_SELECTION_POLICY")

        plan = compile_wave2_statechart_plan(_minimal_live_toml(), catalog=cat)
        # for_production refuses missing QuotaLedger on live plans
        with self.assertRaises(WorkflowPolicyError) as lctx:
            StageRouteSelector.for_production(plan=plan, catalog=cat, quota_ledger=None)
        self.assertEqual(lctx.exception.code, "MISSING_QUOTA_LEDGER")

        with tempfile.TemporaryDirectory(prefix="oc-wf-sel-") as td:
            sd = Path(td) / "state"
            sd.mkdir(mode=0o700)
            store = open_workflow_store(sd, now_us=10)
            try:
                from tests.test_oc_workflow_queue import _insert_dummy_run_in_tx

                with store.write_tx() as conn:
                    _insert_dummy_run_in_tx(conn, run_id="r_sel", instance_name="sel-1")

                ledger = InMemoryQuotaLedger(
                    route_budgets_microusd={"live:luna": 800, "live:terra": 600, "live:sub-fast": 200}
                )
                selector = StageRouteSelector.for_production(
                    plan=plan, catalog=cat, quota_ledger=ledger, store=store
                )

                # Reserve 2 turns -> luna needs 1000 (>800), automatically falls over to terra (400 <= 600)!
                sel = selector.select_stage_or_subagent_route(
                    run_id="r_sel",
                    stage_id="scout",
                    slot_id="scout",
                    reserve_units=2,
                    idempotency_key="k1",
                    now_us=100,
                )
                self.assertEqual(sel.route_id, "live:terra")
                self.assertEqual(sel.reserved_microusd, 400)

                # Settle with overage -> emits workflow.route_spend_overage event
                self.assertTrue(
                    selector.settle_route_reservation(
                        run_id="r_sel",
                        reservation=sel,
                        actual_cost_microusd=450,
                        now_us=150,
                    )
                )

                # Second 2-turn pick exhausts both luna (800 < 1000) and terra (150 < 400) -> ROUTE_QUOTA_EXHAUSTED
                with self.assertRaises(WorkflowPolicyError) as qctx:
                    selector.select_stage_or_subagent_route(
                        run_id="r_sel",
                        stage_id="scout",
                        slot_id="scout",
                        reserve_units=2,
                        idempotency_key="k2",
                        now_us=200,
                    )
                self.assertEqual(qctx.exception.code, "ROUTE_QUOTA_EXHAUSTED")

                # Subagent pick works once, second hits max_subagent_spawns=1
                sub_sel = selector.select_stage_or_subagent_route(
                    run_id="r_sel",
                    stage_id="scout",
                    slot_id="scout:subagent:search",
                    subagent_id="search",
                    reserve_units=1,
                    idempotency_key="k_sub_1",
                    now_us=210,
                )
                self.assertEqual(sub_sel.route_id, "live:sub-fast")
                self.assertFalse(
                    selector.settle_route_reservation(
                        run_id="r_sel", reservation=sub_sel, actual_cost_microusd=50, now_us=220
                    )
                )
                with self.assertRaises(WorkflowPolicyError) as cap_ctx:
                    selector.select_stage_or_subagent_route(
                        run_id="r_sel",
                        stage_id="scout",
                        slot_id="scout:subagent:search",
                        subagent_id="search",
                        reserve_units=1,
                        idempotency_key="k_sub_2",
                    )
                self.assertEqual(cap_ctx.exception.code, "SUBAGENT_SPAWN_CAP_EXCEEDED")

                # Undeclared subagent and cross-stage slot borrowing fail closed
                with self.assertRaises(WorkflowPolicyError) as u_sub:
                    selector.select_stage_or_subagent_route(
                        run_id="r_sel",
                        stage_id="scout",
                        slot_id="scout:subagent:unknown",
                        subagent_id="unknown",
                        reserve_units=1,
                        idempotency_key="k_u",
                    )
                self.assertEqual(u_sub.exception.code, "SUBAGENT_POOL_FORBIDDEN")

                with self.assertRaises(WorkflowPolicyError) as mis_ctx:
                    selector.select_stage_or_subagent_route(
                        run_id="r_sel",
                        stage_id="verify",
                        slot_id="scout",
                        reserve_units=1,
                        idempotency_key="k_m",
                    )
                self.assertEqual(mis_ctx.exception.code, "ROUTE_SLOT_MISMATCH")

                # Synthetic offline plan works with quota_ledger=None and parallel branch subagent cap
                v2 = compile_builtin_prd_delivery_pipeline_v2()
                off_sel = StageRouteSelector.for_production(
                    plan=v2, catalog=build_wave2c_offline_catalog(), quota_ledger=None
                )
                off_pick = off_sel.select_stage_or_subagent_route(
                    run_id="r_sel",
                    stage_id="parallel_build",
                    branch_id="implement",
                    subagent_id="code_search",
                    slot_id="parallel_build:implement:subagent:code_search",
                    reserve_units=1,
                    idempotency_key="k_off",
                )
                self.assertEqual(off_pick.reserved_microusd, 0)
                self.assertFalse(
                    off_sel.settle_route_reservation(
                        run_id="r_sel", reservation=off_pick, actual_cost_microusd=0
                    )
                )

                # Stored tampered pool policy refused at runtime (S-P3-7)
                tampered_pool = replace(
                    v2.route_pools["scout"], selection_policy="orchestrator_pick_from_pool"  # type: ignore[arg-type]
                )
                tampered_plan = replace(v2, route_pools={**v2.route_pools, "scout": tampered_pool})
                tampered_sel = StageRouteSelector(
                    plan=tampered_plan, catalog=build_wave2c_offline_catalog(), quota_ledger=None
                )
                with self.assertRaises(WorkflowPolicyError) as t_ctx:
                    tampered_sel.select_stage_or_subagent_route(
                        run_id="r_sel", stage_id="scout", slot_id="scout", reserve_units=1, idempotency_key="kt"
                    )
                self.assertEqual(t_ctx.exception.code, "UNSUPPORTED_SELECTION_POLICY")

                # Missing quota ledger in non-production selector on live route fails closed
                raw_live_sel = StageRouteSelector(plan=plan, catalog=cat, quota_ledger=None)
                with self.assertRaises(WorkflowPolicyError) as ml_ctx:
                    raw_live_sel.select_stage_or_subagent_route(
                        run_id="r_sel", stage_id="scout", slot_id="scout", reserve_units=1, idempotency_key="kml"
                    )
                self.assertEqual(ml_ctx.exception.code, "MISSING_QUOTA_LEDGER")

                # Verify workflow.route_selected and workflow.route_spend_overage events persisted
                ev_types = [
                    r["event_type"]
                    for r in store.conn.execute("SELECT event_type FROM workflow_event_log").fetchall()
                ]
                self.assertIn("workflow.route_selected", ev_types)
                self.assertIn("workflow.route_spend_overage", ev_types)
            finally:
                store.close()

    def test_controller_adapter_wave2_statechart_end_to_end_and_rejections(self) -> None:
        from oc_workflow.ports import FakeClock

        with tempfile.TemporaryDirectory(prefix="oc-wf-ctrl2c-") as td:
            state_dir = Path(td) / "state"
            state_dir.mkdir(mode=0o700)
            clock = FakeClock(start_us=1_750_000_000_000_000, start_boottime_us=1_000_000_000)
            store = open_workflow_store(state_dir, now_us=clock.wall_us())
            try:
                port, ctrl = ControllerWorkflowLeasePort.create_with_controller(
                    operator_id="op-1",
                    store=store,
                    clock=clock,
                    daemon_incarnation="a" * 64,
                )
                with store.write_tx() as conn:
                    conn.execute(
                        "INSERT INTO workflow_daemon_sessions VALUES (?, 'active', ?, NULL)",
                        (port.daemon_incarnation, clock.wall_us()),
                    )
                plan = compile_builtin_prd_delivery_pipeline_v2()
                params = {
                    "base_commit_sha": "1" * 40,
                    "instance_name": "inst-2c",
                    "repo_id": "demo-repo",
                    "task_brief_md": "Deliver Wave 2C",
                    "task_title": "Wave 2C",
                }
                params_digest = compute_run_parameters_digest(params)
                req = plan.build_lease_request(
                    run_id="run_2c_1",
                    instance_name="inst-2c",
                    owner_principal="op-1",
                    owner_role="operator",
                    inputs=params,
                    run_parameters_digest=params_digest,
                )

                # mint_auto_observer_lease MUST reject wave2-statechart-v1
                obs_req = replace(req, autonomy="observe_only")
                with store.write_tx() as conn:
                    with self.assertRaises(WorkflowSchemaError):
                        port.mint_auto_observer_lease(conn, _op(), obs_req, now_us=clock.wall_us())

                # mint_operator_lease requires matching display_summary_sha256, digests, worker, provenance
                limits_digest = domain_sha256("test:limits:", plan.limits.to_canonical_dict())
                req_with_lim = replace(req, limits_digest=limits_digest)
                summary_sha = hashlib.sha256(req.display_summary.encode("utf-8")).hexdigest()
                good_conf = OperatorDisplayConfirmation(
                    workflow_plan_digest=plan.workflow_plan_digest,
                    spec_digest=plan.spec_digest,
                    reachable_effects=plan.reachable_effects,
                    route_kind=plan.route_kind,
                    run_parameters_digest=params_digest,
                    limits_digest=limits_digest,
                    confirmed_by="op-1",
                    confirmed_at_us=clock.wall_us(),
                    route_pools_digest=plan.route_pools_digest,
                    stage_contracts_digest=plan.stage_contracts_digest,
                    worker_target="workstation",
                    task_inputs_provenance="operator_input",
                    display_summary_sha256=summary_sha,
                )
                with store.write_tx() as conn:
                    with self.assertRaises(WorkflowAuthError):
                        port.mint_operator_lease(
                            conn,
                            _op(),
                            req_with_lim,
                            display_confirmation=replace(good_conf, worker_target="gpu-box-1"),
                            now_us=clock.wall_us(),
                        )
                    minted = port.mint_operator_lease(
                        conn,
                        _op(),
                        req_with_lim,
                        display_confirmation=good_conf,
                        now_us=clock.wall_us(),
                        boottime_us=clock.boottime_us(),
                        boot_id=clock.boot_id(),
                    )
                self.assertEqual(minted.semantics_version, SEMANTICS_VERSION_WAVE2_STATECHART)

                # Flow A: propose_run_lease + decide_and_invoke_run_lease via make_wave2_statechart_admit_fn
                req2 = plan.build_lease_request(
                    run_id="run_2c_flow_a",
                    instance_name="inst-2c-a",
                    owner_principal="op-1",
                    owner_role="operator",
                    inputs={**params, "instance_name": "inst-2c-a"},
                    run_parameters_digest=compute_run_parameters_digest(
                        {**params, "instance_name": "inst-2c-a"}
                    ),
                )
                admit_fn = make_wave2_statechart_admit_fn(
                    store,
                    actor=_op(),
                    plan=plan,
                    inputs={**params, "instance_name": "inst-2c-a"},
                    autonomy=plan.autonomy,
                    worker_target="workstation",
                    task_inputs_provenance="operator_input",
                    daemon_incarnation=port.daemon_incarnation,
                )
                receipt = port.propose_run_lease(
                    _op(), req2, expected_workflow_plan_digest=plan.workflow_plan_digest
                )
                ctrl_op = oc_controller.Principal(oc_controller.Role.OPERATOR, "op-1")
                view = ctrl.view(ctrl_op, receipt.request_id)
                status, grant = port.decide_and_invoke_run_lease(
                    _op(),
                    request_id=receipt.request_id,
                    revision=view.payload.revision,
                    digest=view.digest,
                    decision=oc_controller.Decision.APPROVE,
                    admit_fn=admit_fn,
                )
                self.assertEqual(status.state, oc_controller.State.SUCCEEDED)
                self.assertIsNotNone(grant)
                # Reservation was created for workstation
                res_row = store.conn.execute(
                    "SELECT worker_target, reserved_lanes FROM workflow_worker_reservations WHERE run_id = ?",
                    ("run_2c_flow_a",),
                ).fetchone()
                self.assertEqual((res_row["worker_target"], res_row["reserved_lanes"]), ("workstation", 2))

                # restart._extract_reachable_effects_in_tx reads plan_body for wave2-statechart-v1
                from oc_workflow.staging import WorkflowStagingManager

                staging_dir = Path(td) / "staging"
                staging_dir.mkdir(mode=0o700)
                rc = WorkflowRestartController(
                    store=store,
                    staging=WorkflowStagingManager(staging_dir),
                    lease_port=port,
                    clock=clock,
                )
                with store.read_conn() as conn:
                    run_row = conn.execute(
                        "SELECT * FROM workflow_runs WHERE run_id = ?", ("run_2c_flow_a",)
                    ).fetchone()
                    extracted = rc._extract_reachable_effects_in_tx(conn, run_row)
                self.assertEqual(set(extracted), set(plan.reachable_effects))

                # Resume batch body supports wave2-statechart-v1 18-key entry and rejects disallowed effects
                res_entry = WorkflowResumeBatchEntry(
                    run_id="run_2c_flow_a",
                    workflow_id=plan.workflow_id,
                    instance_name="inst-2c-a",
                    spec_digest=plan.spec_digest,
                    workflow_plan_digest=plan.workflow_plan_digest,
                    route_kind=plan.route_kind,
                    semantics_version=SEMANTICS_VERSION_WAVE2_STATECHART,
                    reachable_effects=tuple(sorted(plan.reachable_effects)),
                    started_by_role="operator",
                    autonomy=plan.autonomy,
                    remaining_limits_json='{"remaining":{"max_turns":10}}',
                    reserved_grant_generation=2,
                    fresh_lease_expires_at_us=clock.wall_us() + 3_600_000_000,
                    target_scope=plan.scope,
                    allowed_orchestrator_signals=(),
                    state_version=2,
                    last_event_seq=1,
                    head_hash="e" * 64,
                )
                card = WorkflowResumeBatchCard(
                    card_id="card_2c_1",
                    card_digest=compute_resume_batch_card_digest(
                        card_id="card_2c_1",
                        daemon_incarnation=port.daemon_incarnation,
                        operator_session_id="sess_1",
                        card_expires_at_us=clock.wall_us() + 600_000_000,
                        eligible_entries=(res_entry,),
                        excluded_runs_with_reasons=(),
                    ),
                    daemon_incarnation=port.daemon_incarnation,
                    operator_session_id="sess_1",
                    card_expires_at_us=clock.wall_us() + 600_000_000,
                    eligible_entries=(res_entry,),
                    excluded_runs_with_reasons=(),
                )
                res_body = build_workflow_resume_batch_body(card)
                self.assertEqual(
                    res_body["eligible_entries"][0]["semantics_version"],
                    SEMANTICS_VERSION_WAVE2_STATECHART,
                )
                bad_res_entry = replace(res_entry, reachable_effects=("call_decisions_model",))
                bad_card = replace(
                    card,
                    eligible_entries=(bad_res_entry,),
                    card_digest=compute_resume_batch_card_digest(
                        card_id="card_2c_1",
                        daemon_incarnation=port.daemon_incarnation,
                        operator_session_id="sess_1",
                        card_expires_at_us=clock.wall_us() + 600_000_000,
                        eligible_entries=(bad_res_entry,),
                        excluded_runs_with_reasons=(),
                    ),
                )
                with self.assertRaises(WorkflowPolicyError):
                    build_workflow_resume_batch_body(bad_card)

                # Blocked queue entry blocks direct Flow A admission
                qsvc = WorkflowQueueService(store)
                qsvc.enqueue(
                    _op(),
                    workflow_id=plan.workflow_id,
                    workflow_plan_digest=plan.workflow_plan_digest,
                    spec_digest=plan.spec_digest,
                    run_parameters={**params, "instance_name": "inst-2c-blk"},
                    target_scope=plan.scope,
                    blockers=(
                        WorkflowBlocker("b1", "manual", "Blocked", "op-1", "operator"),
                    ),
                )
                blk_admit = make_wave2_statechart_admit_fn(
                    store,
                    actor=_op(),
                    plan=plan,
                    inputs={**params, "instance_name": "inst-2c-blk"},
                    autonomy=plan.autonomy,
                    daemon_incarnation=port.daemon_incarnation,
                )
                blk_req = plan.build_lease_request(
                    run_id="run_2c_blk",
                    instance_name="inst-2c-blk",
                    owner_principal="op-1",
                    owner_role="operator",
                    inputs={**params, "instance_name": "inst-2c-blk"},
                    run_parameters_digest=compute_run_parameters_digest(
                        {**params, "instance_name": "inst-2c-blk"}
                    ),
                )
                with self.assertRaises(WorkflowPolicyError) as bctx:
                    blk_admit(
                        request_id="req_blk",
                        req=blk_req,
                        issued_at_us=clock.wall_us(),
                        grant_expires_at_us=clock.wall_us() + 1_000_000,
                        grant_boottime_expires_at_us=clock.boottime_us() + 1_000_000,
                        boot_id=clock.boot_id(),
                    )
                self.assertEqual(bctx.exception.code, "WORKFLOW_QUEUE_ENTRY_BLOCKED")

                # Mismatched admit request fails closed
                with self.assertRaises(WorkflowPolicyError) as mctx:
                    blk_admit(
                        request_id="req_mis",
                        req=replace(blk_req, worker_target="gpu-box-1"),
                        issued_at_us=clock.wall_us(),
                        grant_expires_at_us=clock.wall_us() + 1_000_000,
                        grant_boottime_expires_at_us=clock.boottime_us() + 1_000_000,
                        boot_id=clock.boot_id(),
                    )
                self.assertEqual(mctx.exception.code, "ADMIT_REQUEST_MISMATCH")

                # Degraded store halts wave2-statechart admission
                (state_dir / ".coord_degraded").write_text("degraded", encoding="utf-8")
                with self.assertRaises(WorkflowDegradedError):
                    blk_admit(
                        request_id="req_deg",
                        req=blk_req,
                        issued_at_us=clock.wall_us(),
                        grant_expires_at_us=clock.wall_us() + 1_000_000,
                        grant_boottime_expires_at_us=clock.boottime_us() + 1_000_000,
                        boot_id=clock.boot_id(),
                    )
            finally:
                store.close()

    def test_schema_and_validation_edge_errors(self) -> None:
        # Worker target and bound target validation errors
        self.assertEqual(validate_worker_target_name("workstation"), "workstation")
        self.assertEqual(parse_bound_target_worker("lane-a"), "workstation")
        self.assertEqual(parse_bound_target_worker("gpu-1 / lane-a"), "gpu-1")
        for bad_wt in (123, "local", "peer", "BAD_UPPER", "a" * 33):
            with self.assertRaises(WorkflowSchemaError):
                validate_worker_target_name(bad_wt)
        for bad_bt in (123, "lane@remote", "local / lane-a", "BAD / lane"):
            with self.assertRaises(WorkflowSchemaError):
                parse_bound_target_worker(bad_bt)

        # Catalog validation errors (valid route prefix 'live:r1' so checks reach capability/egress/etc.)
        for bad_cat_entries in (
            (StageRouteCatalogEntry("live:r1", "bad_cap", "local_offline", "local", frozenset({"low"})),),  # type: ignore[arg-type]
            (StageRouteCatalogEntry("live:r1", "code_lane", "bad_eg", "local", frozenset({"low"})),),  # type: ignore[arg-type]
            (StageRouteCatalogEntry("live:r1", "code_lane", "local_offline", "local", frozenset()),),
            (StageRouteCatalogEntry("live:r1", "code_lane", "local_offline", "local", frozenset({"low"}), 10),),
            (
                StageRouteCatalogEntry("live:r1", "code_lane", "local_offline", "local", frozenset({"low"})),
                StageRouteCatalogEntry("live:r1", "code_lane", "local_offline", "local", frozenset({"low"})),
            ),
        ):
            with self.assertRaises(WorkflowSchemaError):
                InMemoryStageRouteCatalog(bad_cat_entries)

        # Display summary validation errors
        v2 = compile_builtin_prd_delivery_pipeline_v2()
        with self.assertRaises(WorkflowSchemaError):
            render_statechart_display_summary(
                v2,
                worker_target="workstation",
                task_inputs_provenance="host_verified",  # type: ignore[arg-type]
                target_scope=v2.scope,
                lease_ttl_s=60,
            )

        # TOML parse errors
        for bad_toml in ("", "not = [toml", 'schema = "wrong"'):
            with self.assertRaises(WorkflowSchemaError):
                parse_and_validate_wave2_statechart_toml(bad_toml)

    def test_controller_adapter_wave2_statechart_error_branches_and_reconcile_meta(self) -> None:
        from oc_workflow.controller_adapter import _wave2_statechart_reconcile_meta_matches

        plan = compile_builtin_prd_delivery_pipeline_v2()
        params = {
            "base_commit_sha": "1" * 40,
            "instance_name": "inst-err",
            "repo_id": "demo-repo",
            "task_brief_md": "Brief",
            "task_title": "Title",
        }
        req = plan.build_lease_request(
            run_id="r_err_1",
            instance_name="inst-err",
            owner_principal="op-1",
            owner_role="operator",
            inputs=params,
            run_parameters_digest=compute_run_parameters_digest(params),
        )
        for bad_req, exc_cls in (
            (replace(req, inputs=None), WorkflowSchemaError),
            (replace(req, run_parameters_digest="0" * 64), WorkflowPolicyError),
            (replace(req, instance_name="other-inst"), WorkflowPolicyError),
            (replace(req, task_inputs_provenance="host_verified"), WorkflowSchemaError),  # type: ignore[arg-type]
            (replace(req, reachable_effects=frozenset({"call_decisions_model"})), WorkflowPolicyError),
            (
                replace(
                    req,
                    autonomy="observe_only",
                    reachable_effects=frozenset({"read_metrics", "spawn_scout_lane"}),
                ),
                WorkflowPolicyError,
            ),
            (replace(req, display_summary=""), WorkflowPolicyError),
            (replace(req, display_summary="tampered\nsummary"), WorkflowPolicyError),
        ):
            with self.assertRaises(exc_cls):
                build_workflow_run_lease_body(_op(), bad_req, covered_lease_expires_at_ms=1000)

        # _wave2_statechart_reconcile_meta_matches true & false branches
        summary_sha = hashlib.sha256(req.display_summary.encode("utf-8")).hexdigest()
        good_meta = {
            "display_summary_sha256": summary_sha,
            "route_pools_digest": plan.route_pools_digest,
            "stage_contracts_digest": plan.stage_contracts_digest,
            "task_inputs_provenance": "operator_input",
            "worker_target": "workstation",
        }
        self.assertTrue(_wave2_statechart_reconcile_meta_matches(req, good_meta, "workstation"))
        self.assertFalse(_wave2_statechart_reconcile_meta_matches(req, "not-a-dict", "workstation"))
        self.assertFalse(_wave2_statechart_reconcile_meta_matches(req, good_meta, "gpu-box-1"))
        self.assertFalse(
            _wave2_statechart_reconcile_meta_matches(
                req, {**good_meta, "route_pools_digest": "0" * 64}, "workstation"
            )
        )

    def test_statechart_v2_comprehensive_parser_compiler_snapshot_and_git_error_branches(self) -> None:
        from unittest.mock import patch

        from oc_workflow import statechart_v2 as sv2

        # Direct parser helper negative branches
        for fn_call in (
            lambda: sv2._parse_field_spec("f", "bad"),
            lambda: sv2._parse_field_spec("f", {"value_type": "nope"}),
            lambda: sv2._parse_field_spec("f", {"value_type": "int", "max_bytes": 10}),
            lambda: sv2._parse_field_spec("f", {"value_type": "str", "max_bytes": 10, "min_value": 1}),
            lambda: sv2._parse_field_spec("f", {"value_type": "int", "min_value": 5, "max_value": 1}),
            lambda: sv2._parse_field_spec("f", {"value_type": "int", "enum_values": ["a"]}),
            lambda: sv2._parse_field_spec("f", {"value_type": "enum", "enum_values": []}),
            lambda: sv2._parse_field_spec("f", {"value_type": "enum", "enum_values": ["a", "a"]}),
            lambda: sv2._parse_fields_map("bad", label="inputs"),
            lambda: sv2._parse_bindings_map("bad", label="bindings"),
            lambda: sv2._parse_stage_route_pool("bad", stage_id="s", branch_id=None, subagent_id=None),
            lambda: sv2._parse_stage_route_pool({"entries": []}, stage_id="s", branch_id=None, subagent_id=None),
            lambda: sv2._parse_stage_route_pool({"entries": ["bad"]}, stage_id="s", branch_id=None, subagent_id=None),
            lambda: sv2._parse_stage_route_pool(
                {"entries": [{"route_id": "synthetic:a", "reasoning_effort": "low"}, {"route_id": "synthetic:a", "reasoning_effort": "low"}]},
                stage_id="s",
                branch_id=None,
                subagent_id=None,
            ),
            lambda: sv2._parse_stage_route_pool(
                {"entries": [{"route_id": "synthetic:a", "reasoning_effort": "bad"}]},
                stage_id="s",
                branch_id=None,
                subagent_id=None,
            ),
            lambda: sv2._parse_stage_route_pool(
                {"entries": [{"route_id": "synthetic:a", "reasoning_effort": "low", "max_reasoning_effort": "bad"}]},
                stage_id="s",
                branch_id=None,
                subagent_id=None,
            ),
            lambda: sv2._parse_stage_route_pool(
                {"entries": [{"route_id": "synthetic:a", "reasoning_effort": "low", "max_reasoning_effort": "high"}]},
                stage_id="s",
                branch_id=None,
                subagent_id=None,
            ),
            lambda: sv2._parse_subagent_pools({}, 1, stage_id="s", branch_id=None),
            lambda: sv2._parse_parallel_branch("s", "bad"),
            lambda: sv2._parse_parallel_branch("s", {"branch_id": "BAD!"}),
            lambda: sv2._parse_parallel_branch("s", {"branch_id": "b1", "kind": "deterministic"}),
            lambda: sv2._parse_transitions({"ok": "done"}, stage_id="done", kind="terminal"),
            lambda: sv2._parse_transitions({}, stage_id="s", kind="deterministic"),
            lambda: sv2._parse_transitions({"BAD!": "done"}, stage_id="s", kind="deterministic"),
            lambda: sv2._parse_transitions({"ok": "BAD!"}, stage_id="s", kind="deterministic"),
            lambda: sv2._parse_string_list("bad", label="when_guards"),
            lambda: sv2._parse_stage_v2("BAD!", {}),
            lambda: sv2._parse_stage_v2("s", {"kind": "unknown"}),
            lambda: sv2._parse_stage_v2("s", {"kind": "deterministic", "verify_profile": "evil", "transitions": {"ok": "done"}}),
            lambda: sv2._parse_stage_v2("s", {"kind": "terminal", "terminal_outcome": "evil"}),
            lambda: sv2._parse_parallel_stage_fields("s", {"branches": []}),
            lambda: sv2._parse_parallel_stage_fields(
                "s",
                {
                    "branches": [
                        {"branch_id": "b1", "kind": "scout_lane", "max_turns": 1, "route_pool": {"entries": [{"route_id": "synthetic:scout-v2", "reasoning_effort": "low"}]}},
                        {"branch_id": "b1", "kind": "scout_lane", "max_turns": 1, "route_pool": {"entries": [{"route_id": "synthetic:scout-v2", "reasoning_effort": "low"}]}},
                    ]
                },
            ),
            lambda: sv2._parse_parallel_stage_fields(
                "s",
                {
                    "join_policy": "quorum",
                    "branches": [
                        {"branch_id": "b1", "kind": "scout_lane", "max_turns": 1, "route_pool": {"entries": [{"route_id": "synthetic:scout-v2", "reasoning_effort": "low"}]}},
                        {"branch_id": "b2", "kind": "scout_lane", "max_turns": 1, "route_pool": {"entries": [{"route_id": "synthetic:scout-v2", "reasoning_effort": "low"}]}},
                    ],
                },
            ),
            lambda: sv2._parse_scope_v2("bad"),
            lambda: sv2._parse_scope_v2({"target_selector": "bad"}),
            lambda: sv2._parse_scope_v2({"target_selector": "bound_targets", "bound_targets": "bad"}),
            lambda: sv2._parse_scope_v2({"target_selector": "bound_targets", "bound_targets": ["gpu-1 / lane-a"], "allow_remote_workers": False}),
            lambda: sv2._parse_scope_v2({"target_selector": "launched_targets", "bound_targets": ["lane-a"], "allow_remote_workers": False}),
            lambda: sv2._parse_limits_v2("bad"),
        ):
            with self.assertRaises(WorkflowSchemaError):
                fn_call()

        # Valid bound_targets scope parse (local + remote)
        sc = sv2._parse_scope_v2({"target_selector": "bound_targets", "bound_targets": ["lane-a"], "allow_remote_workers": False})
        self.assertEqual(sc.bound_targets, ("lane-a",))

        # Top-level parse error branches
        base_toml = _minimal_live_toml()
        for bad_toml in (
            base_toml.replace('workflow_id = "user/live-delivery"', 'workflow_id = "BAD"'),
            base_toml.replace('autonomy = "nudge_bounded"', 'autonomy = "bad"'),
            'schema = "workflow@1"\nworkflow_id = "user/bad-tpl"\nworkflow_rev = 1\nmode = "statechart"\nautonomy = "observe_only"\ninitial_state = "done"\ntemplates = 123\n[scope]\ntarget_selector = "launched_targets"\n[limits]\nmax_turns_per_run = 1\nmax_review_rounds_per_run = 0\nmax_spawns_per_run = 1\n[states.done]\nkind = "terminal"\nterminal_outcome = "complete"\n',
            base_toml.replace('initial_state = "scout"', 'initial_state = "missing"'),
            'schema = "workflow@1"\nworkflow_id = "user/empty"\nworkflow_rev = 1\nmode = "statechart"\nautonomy = "observe_only"\ninitial_state = "a"\n[scope]\ntarget_selector = "launched_targets"\n[limits]\nmax_turns_per_run = 1\nmax_review_rounds_per_run = 0\nmax_spawns_per_run = 1\n[states]\n',
        ):
            with self.assertRaises(WorkflowSchemaError):
                parse_and_validate_wave2_statechart_toml(bad_toml)

        # Provenance helper coverage across human_gate_async, parallel_lanes, terminal
        self.assertEqual(sv2._output_provenance_for_stage("human_gate_async", StageFieldSpec("n", "str", max_bytes=8)), "operator_input")
        self.assertEqual(sv2._output_provenance_for_stage("human_gate_async", StageFieldSpec("d", "enum", enum_values=("ok",))), "host_verified")
        self.assertEqual(sv2._output_provenance_for_stage("parallel_lanes", StageFieldSpec("g", "git_oid")), "host_verified")
        self.assertEqual(sv2._output_provenance_for_stage("parallel_lanes", StageFieldSpec("s", "str", max_bytes=8)), "worker_derived")
        self.assertEqual(sv2._output_provenance_for_stage("terminal", StageFieldSpec("t", "str", max_bytes=8)), "authored_inert")

        # Reachability, binding source/compatibility/recipient/guard/template/cap errors
        cat = _live_catalog()
        with self.assertRaises(WorkflowSchemaError):
            compile_wave2_statechart_plan(base_toml.replace('passed = "done"', 'passed = "ghost"'), catalog=cat)
        with self.assertRaises(WorkflowSchemaError):
            sv2._resolve_source_field("run_inputs.unknown", "scout", reachable_from={}, output_registry={})
        with self.assertRaises(WorkflowSchemaError):
            sv2._resolve_source_field("badref", "scout", reachable_from={}, output_registry={})
        with self.assertRaises(WorkflowSchemaError):
            sv2._resolve_source_field("stages.scout.missing", "verify", reachable_from={"scout": {"verify"}}, output_registry={})
        with self.assertRaises(WorkflowSchemaError):
            sv2._resolve_source_field(
                "stages.verify.passed",
                "verify",
                reachable_from={"verify": set()},
                output_registry={"stages.verify.passed": (StageFieldSpec("passed", "bool"), "host_verified")},
            )
        with self.assertRaises(WorkflowSchemaError):
            sv2._check_field_type_compatibility(StageFieldSpec("a", "int"), StageFieldSpec("a", "bool"), label="x")
        with self.assertRaises(WorkflowSchemaError):
            sv2._check_field_type_compatibility(StageFieldSpec("a", "str", max_bytes=16), StageFieldSpec("a", "str", max_bytes=8), label="x")
        with self.assertRaises(WorkflowSchemaError):
            sv2._check_field_type_compatibility(StageFieldSpec("a", "int", min_value=0, max_value=10), StageFieldSpec("a", "int", min_value=2, max_value=10), label="x")
        with self.assertRaises(WorkflowSchemaError):
            sv2._check_field_type_compatibility(StageFieldSpec("a", "enum", enum_values=("a", "b")), StageFieldSpec("a", "enum", enum_values=("a",)), label="x")
        sv2._check_field_type_compatibility(StageFieldSpec("a", "int", min_value=2, max_value=8), StageFieldSpec("a", "int", min_value=0, max_value=10), label="x")
        sv2._check_field_type_compatibility(StageFieldSpec("a", "enum", enum_values=("a",)), StageFieldSpec("a", "enum", enum_values=("a", "b")), label="x")

        # Recipient matrix error branches
        with self.assertRaises(WorkflowPolicyError):
            sv2._enforce_recipient_matrix(recipient_kind="deterministic", input_key="bad_key", provenance="host_verified")
        with self.assertRaises(WorkflowPolicyError):
            sv2._enforce_recipient_matrix(recipient_kind="human_gate_async", input_key="expected_commit_sha", provenance="worker_derived")
        with self.assertRaises(WorkflowPolicyError):
            sv2._enforce_recipient_matrix(recipient_kind="human_gate_async", input_key="undeclared_ev", provenance="host_verified")
        with self.assertRaises(WorkflowPolicyError):
            sv2._enforce_recipient_matrix(recipient_kind="terminal", input_key="x", provenance="host_verified")

        # Guard/template/binding mismatch errors + valid output guard & template ref
        with self.assertRaises(WorkflowSchemaError):
            compile_wave2_statechart_plan(
                base_toml.replace('when_guards = ["run_inputs.base_commit_sha"]', 'when_guards = ["stages.nope.x"]'),
                catalog=cat,
            )
        with self.assertRaises(WorkflowSchemaError):
            compile_wave2_statechart_plan(
                base_toml.replace('template_ref = "safe_note"', 'template_ref = "missing_tpl"'),
                catalog=cat,
            )
        with self.assertRaises(WorkflowSchemaError):
            compile_wave2_statechart_plan(
                base_toml.replace('brief = "run_inputs.task_brief_md"', ""),
                catalog=cat,
            )
        # Valid host_verified stage output in guard & template
        ok_guard_tpl = base_toml.replace(
            'when_guards = ["run_inputs.base_commit_sha"]',
            'when_guards = ["stages.verify.passed"]',
        ).replace(
            'safe_note = "Repo {repo_id} base {base_commit_sha}"',
            'safe_note = "Repo {repo_id} tag {stages.verify.host_tag}"',
        )
        compile_wave2_statechart_plan(ok_guard_tpl, catalog=cat)

        # Catalog validation & cap overflow branches during compile
        with self.assertRaises(WorkflowSchemaError):
            compile_wave2_statechart_plan(base_toml, catalog=build_wave2c_offline_catalog())
        wrong_cap_cat = InMemoryStageRouteCatalog(
            (
                StageRouteCatalogEntry("live:luna", "code_lane", "live_upstream", "paid", frozenset({"high"}), 100),
                StageRouteCatalogEntry("live:terra", "scout_lane", "live_upstream", "paid", frozenset({"medium"}), 100),
                StageRouteCatalogEntry("live:sub-fast", "subagent", "live_upstream", "paid", frozenset({"low"}), 50),
            )
        )
        with self.assertRaises(WorkflowSchemaError):
            compile_wave2_statechart_plan(base_toml, catalog=wrong_cap_cat)
        bad_eff_cat = InMemoryStageRouteCatalog(
            (
                StageRouteCatalogEntry("live:luna", "scout_lane", "live_upstream", "paid", frozenset({"low"}), 100),
                StageRouteCatalogEntry("live:terra", "scout_lane", "live_upstream", "paid", frozenset({"medium"}), 100),
                StageRouteCatalogEntry("live:sub-fast", "subagent", "live_upstream", "paid", frozenset({"low"}), 50),
            )
        )
        with self.assertRaises(WorkflowSchemaError):
            compile_wave2_statechart_plan(base_toml, catalog=bad_eff_cat)

        with self.assertRaises(WorkflowPolicyError):
            compile_wave2_statechart_plan(base_toml.replace('autonomy = "nudge_bounded"', 'autonomy = "observe_only"'), catalog=cat)
        with self.assertRaises(WorkflowPolicyError):
            compile_wave2_statechart_plan(base_toml.replace("max_turns = 2", "max_turns = 20"), catalog=cat)
        with self.assertRaises(WorkflowPolicyError):
            compile_wave2_statechart_plan(
                base_toml.replace("max_spawns_per_run = 6", "max_spawns_per_run = 1").replace("max_subagent_spawns = 1", "max_subagent_spawns = 2"),
                catalog=cat,
            )

        # Parallel stage cap overflow + scout-only parallel stage (has_ship=False) + non-framed host_verified branch binding
        v2_toml = BUILTIN_PRD_DELIVERY_PIPELINE_V2_TOML
        with self.assertRaises(WorkflowPolicyError):
            compile_wave2_statechart_plan(v2_toml.replace("max_turns_per_run = 32", "max_turns_per_run = 10"))
        with self.assertRaises(WorkflowPolicyError):
            compile_wave2_statechart_plan(v2_toml.replace("max_spawns_per_run = 8", "max_spawns_per_run = 2"))

        scout_par_toml = """\
schema = "workflow@1"
workflow_id = "user/scout-par"
workflow_rev = 1
mode = "statechart"
autonomy = "nudge_bounded"
initial_state = "par"
[scope]
target_selector = "launched_targets"
[limits]
max_turns_per_run = 8
max_review_rounds_per_run = 0
max_spawns_per_run = 4
[states.par]
kind = "parallel_lanes"
[[states.par.branches]]
branch_id = "s1"
kind = "scout_lane"
max_turns = 2
[states.par.branches.inputs.repo]
value_type = "ref_id"
[states.par.branches.bindings]
repo = "run_inputs.repo_id"
[states.par.branches.route_pool]
selection_policy = "host_auto_fallback"
[[states.par.branches.route_pool.entries]]
route_id = "synthetic:scout-v2"
reasoning_effort = "low"
max_reasoning_effort = "low"
[[states.par.branches]]
branch_id = "s2"
kind = "scout_lane"
max_turns = 2
[states.par.branches.route_pool]
selection_policy = "host_auto_fallback"
[[states.par.branches.route_pool.entries]]
route_id = "synthetic:scout-v2"
reasoning_effort = "low"
max_reasoning_effort = "low"
[states.par.transitions]
ok = "done"
[states.done]
kind = "terminal"
terminal_outcome = "complete"
"""
        compile_wave2_statechart_plan(scout_par_toml)

        # verify_wave2_statechart_snapshot_integrity negative & dict branches
        v2 = compile_builtin_prd_delivery_pipeline_v2()
        lock = {
            "plan_body": dict(v2.plan_body),
            "route_pools_digest": v2.route_pools_digest,
            "semantics_version": v2.semantics_version,
            "spec_digest": v2.spec_digest,
            "stage_contracts_digest": v2.stage_contracts_digest,
            "workflow_id": v2.workflow_id,
            "workflow_plan_digest": v2.workflow_plan_digest,
        }
        kwargs = dict(
            expected_plan_digest=v2.workflow_plan_digest,
            expected_spec_digest=v2.spec_digest,
            expected_workflow_id=v2.workflow_id,
            expected_route_kind=v2.route_kind,
            expected_semantics_version=v2.semantics_version,
            expected_autonomy=v2.autonomy,
        )
        self.assertTrue(sv2.verify_wave2_statechart_snapshot_integrity(lock, **kwargs))
        self.assertFalse(sv2.verify_wave2_statechart_snapshot_integrity("{bad", **kwargs))
        self.assertFalse(sv2.verify_wave2_statechart_snapshot_integrity("[]", **kwargs))
        self.assertFalse(sv2.verify_wave2_statechart_snapshot_integrity(123, **kwargs))  # type: ignore[arg-type]
        self.assertFalse(sv2.verify_wave2_statechart_snapshot_integrity({"plan_body": "no"}, **kwargs))

        # StageRouteSelector skips route missing from catalog
        empty_cat = InMemoryStageRouteCatalog(())
        sel_empty = StageRouteSelector(plan=v2, catalog=empty_cat, quota_ledger=None)
        with self.assertRaises(WorkflowPolicyError) as empty_ctx:
            sel_empty.select_stage_or_subagent_route(
                run_id="r", stage_id="scout", slot_id="scout", reserve_units=1, idempotency_key="k"
            )
        self.assertEqual(empty_ctx.exception.code, "ROUTE_QUOTA_EXHAUSTED")

        # Git helper failure branches via mock _run_clean_git
        ok_cp = subprocess.CompletedProcess(["git"], 0, stdout="1" * 40, stderr="")
        fail_cp = subprocess.CompletedProcess(["git"], 1, stdout="", stderr="err")
        with patch.object(sv2, "_run_clean_git", return_value=fail_cp):
            with self.assertRaises(WorkflowPolicyError):
                merge_parallel_branches_deterministic(
                    base_repo_dir=Path("/tmp"),
                    base_commit_sha="1" * 40,
                    outcomes=[ParallelBranchOutcome("s1", "scout_lane", "succeeded")],
                    join_policy="all_succeeded",
                )
            with self.assertRaises(WorkflowPolicyError):
                sv2._fetch_verified_commit_into_host_repo(
                    Path("/tmp"), source_repo=Path("/tmp"), expected_sha="1" * 40, label="b"
                )
            with self.assertRaises(WorkflowPolicyError):
                sv2._execute_isolated_host_merge(
                    base_repo_dir=Path("/tmp"),
                    base_sha="1" * 40,
                    ship_branches=[ParallelBranchOutcome("b1", "ship_lane", "succeeded", "2" * 40, Path("/tmp"))],
                )
        with patch.object(sv2, "_run_clean_git", side_effect=[ok_cp, fail_cp]):
            with self.assertRaises(WorkflowPolicyError):
                sv2._fetch_verified_commit_into_host_repo(
                    Path("/tmp"), source_repo=Path("/tmp"), expected_sha="1" * 40, label="b"
                )
        with patch.object(sv2, "_run_clean_git", side_effect=[ok_cp, ok_cp, ok_cp, fail_cp]):
            with self.assertRaises(WorkflowPolicyError):
                sv2._execute_isolated_host_merge(
                    base_repo_dir=Path("/tmp"),
                    base_sha="1" * 40,
                    ship_branches=[ParallelBranchOutcome("b1", "ship_lane", "succeeded", "2" * 40, Path("/tmp"))],
                )


if __name__ == "__main__":
    unittest.main()
