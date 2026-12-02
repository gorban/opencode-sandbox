"""Tests for oc_workflow.diagram host-generated tables and allowlisted Mermaid flowchart."""

from __future__ import annotations

import unittest

from oc_workflow.builtin_pipeline import (
    compile_builtin_prd_delivery_pipeline,
    compile_builtin_prd_delivery_pipeline_v2,
)
from oc_workflow.diagram import (
    MAX_MERMAID_BYTES,
    _format_node_line,
    render_workflow_view,
    sanitize_mermaid_authored_text,
    verify_mermaid_line_grammar,
)
from oc_workflow.errors import WorkflowPolicyError, WorkflowSchemaError
from oc_workflow.statechart_v2 import compile_wave2_statechart_plan


class TestWorkflowDiagram(unittest.TestCase):
    def test_render_wave2_builtin_pipeline_deterministic_tables_and_grammar(self) -> None:
        plan = compile_builtin_prd_delivery_pipeline_v2()
        view1 = render_workflow_view(plan)
        view2 = render_workflow_view(plan)
        self.assertEqual(view1, view2)
        self.assertEqual(view1.workflow_id, "builtin/prd-delivery-pipeline-v2")
        self.assertEqual(view1.semantics_version, "wave2-statechart-v1")
        self.assertEqual(
            view1.renderer_security_config,
            {"htmlLabels": False, "securityLevel": "strict"},
        )
        self.assertTrue(view1.stages_table)
        self.assertTrue(view1.bindings_table)
        self.assertTrue(view1.pools_table)
        verify_mermaid_line_grammar(view1.mermaid_flowchart)
        self.assertNotIn("%%", view1.mermaid_flowchart)
        self.assertNotIn("<", view1.mermaid_flowchart)
        self.assertIn("authored_inert:", view1.mermaid_flowchart)
        self.assertIn("branch=implement", view1.mermaid_flowchart)
        self.assertIn("branch=test_author", view1.mermaid_flowchart)

    def test_render_wave1_builtin_pipeline(self) -> None:
        plan = compile_builtin_prd_delivery_pipeline()
        view = render_workflow_view(plan)
        self.assertEqual(view.semantics_version, "wave1-statechart-v1")
        self.assertTrue(view.stages_table)
        self.assertEqual(view.bindings_table, ())
        self.assertEqual(view.pools_table, ())
        verify_mermaid_line_grammar(view.mermaid_flowchart)

    def test_render_single_ship_lane_and_scout_parallel_branch(self) -> None:
        toml_text = """\
schema = "workflow@1"
workflow_id = "user/diag-shapes"
workflow_rev = 1
mode = "statechart"
autonomy = "nudge_bounded"
initial_state = "ship"

[scope]
target_selector = "launched_targets"
bound_targets = []
allow_remote_workers = false

[limits]
max_turns_per_run = 16
max_review_rounds_per_run = 1
max_spawns_per_run = 4

[states.ship]
kind = "ship_lane"
max_turns = 4

[states.ship.route_pool]
selection_policy = "host_auto_fallback"

[[states.ship.route_pool.entries]]
route_id = "synthetic:code-lane-v2"
reasoning_effort = "low"
max_reasoning_effort = "low"

[states.ship.transitions]
ok = "par"

[states.par]
kind = "parallel_lanes"

[[states.par.branches]]
branch_id = "a"
kind = "scout_lane"
max_turns = 2

[states.par.branches.route_pool]
selection_policy = "host_auto_fallback"

[[states.par.branches.route_pool.entries]]
route_id = "synthetic:scout-v2"
reasoning_effort = "low"
max_reasoning_effort = "low"

[[states.par.branches]]
branch_id = "b"
kind = "ship_lane"
max_turns = 2

[states.par.branches.route_pool]
selection_policy = "host_auto_fallback"

[[states.par.branches.route_pool.entries]]
route_id = "synthetic:code-lane-v2"
reasoning_effort = "low"
max_reasoning_effort = "low"

[states.par.transitions]
ok = "done"

[states.done]
kind = "terminal"
terminal_outcome = "complete"
"""
        plan = compile_wave2_statechart_plan(toml_text)
        view = render_workflow_view(plan)
        verify_mermaid_line_grammar(view.mermaid_flowchart)
        by_id = {r.stage_id: r for r in view.stages_table}
        self.assertEqual(by_id["ship"].effects, ("acquire_lane_lease", "spawn_lane"))
        self.assertEqual(
            by_id["par"].effects,
            ("acquire_lane_lease", "spawn_lane", "spawn_scout_lane"),
        )

    def test_mermaid_injection_neutralization_and_rejections(self) -> None:
        hostile = (
            'click s0 href "javascript:alert(1)" %%{init:{"theme":"dark"}}%% '
            '<script>&lt;img&gt;:::evil #39; \\"quoted\\" `tick`\nsecond line'
        )
        cleaned = sanitize_mermaid_authored_text(hostile)
        for bad in ("%%", "<", ">", '"', "'", "\\", "&", "#", ";", ":", "`", "\n"):
            self.assertNotIn(bad, cleaned)
        self.assertLessEqual(len(cleaned), 96)

        long_clean = sanitize_mermaid_authored_text("a" * 200, max_bytes=32)
        self.assertEqual(len(long_clean), 32)

        for bad_input in (123, "bidi\u202eoverride", "lone\ud800surrogate", "ctrl\x07bell"):
            with self.assertRaises(WorkflowPolicyError) as ctx:
                sanitize_mermaid_authored_text(bad_input)  # type: ignore[arg-type]
            self.assertEqual(ctx.exception.code, "FORBIDDEN_DIAGRAM_CHAR")

        with self.assertRaises(WorkflowPolicyError):
            _format_node_line("s0", "bad<badge>", "")

    def test_verify_mermaid_line_grammar_rejects_violations(self) -> None:
        for bad in (
            "flowchart TD\n  %%{init:{}}%%",
            "flowchart TD\n  s0[\"<b>html</b>\"]",
            "graph LR\n  s0[\"ok\"]",
            'flowchart TD\n  click s0 "https://evil.example"',
        ):
            with self.assertRaises(WorkflowPolicyError) as ctx:
                verify_mermaid_line_grammar(bad)
            self.assertEqual(ctx.exception.code, "DIAGRAM_GRAMMAR_VIOLATION")

    def test_diagram_size_limit_refuses_fail_closed_and_bad_plan_type(self) -> None:
        from unittest.mock import patch

        plan = compile_builtin_prd_delivery_pipeline_v2()
        with patch("oc_workflow.diagram.MAX_MERMAID_BYTES", 32):
            with self.assertRaises(WorkflowPolicyError) as ctx:
                render_workflow_view(plan)
            self.assertEqual(ctx.exception.code, "DIAGRAM_SIZE_LIMIT_EXCEEDED")

        with self.assertRaises(WorkflowSchemaError) as ctx2:
            render_workflow_view("not-a-plan")  # type: ignore[arg-type]
        self.assertEqual(ctx2.exception.code, "UNSUPPORTED_PLAN_TYPE")
        self.assertEqual(MAX_MERMAID_BYTES, 32_768)


if __name__ == "__main__":
    unittest.main()
