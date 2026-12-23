"""Host-generated workflow stage/binding/pool tables and allowlisted Mermaid flowchart view."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

from oc_workflow.canonical import check_no_control_or_bidi
from oc_workflow.errors import WorkflowPolicyError, WorkflowSchemaError
from oc_workflow.plan import CompiledWorkflowPlan
from oc_workflow.statechart_v2 import CompiledWave2StatechartPlan, StageSpecV2

MAX_MERMAID_BYTES = 32_768
MAX_AUTHORED_LABEL_BYTES = 96

_ALLOWED_AUTHORED_RE = re.compile(r"[^A-Za-z0-9 ._/+,-]+", re.ASCII)
_COLLAPSE_WS_RE = re.compile(r" {2,}", re.ASCII)
_HOST_TOKEN_RE = re.compile(r"^[A-Za-z0-9._,:=/ -]+$", re.ASCII)

_GRAMMAR_HEADER = "flowchart TD"
_GRAMMAR_NODE_RE = re.compile(
    r'^ {2}(s\d+(?:_b\d+)?)\["([A-Za-z0-9._,= -]+(?: / authored_inert: [A-Za-z0-9 ._/+,-]*)?)"\]$',
    re.ASCII,
)
_GRAMMAR_EDGE_RE = re.compile(
    r"^ {2}(s\d+(?:_b\d+)?) -->\|([a-z0-9_]+)\| (s\d+(?:_b\d+)?)$",
    re.ASCII,
)


@dataclass(frozen=True, slots=True)
class StageViewRow:
    stage_id: str
    kind: str
    effects: tuple[str, ...]
    route_pool_summary: str
    inputs: tuple[str, ...]
    outputs: tuple[str, ...]
    transitions: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class BindingViewRow:
    consumer_stage: str
    input_key: str
    source_ref: str
    value_type: str
    provenance: str
    max_bytes: int | None
    nonce_framed: bool


@dataclass(frozen=True, slots=True)
class PoolViewRow:
    slot_id: str
    stage_id: str
    selection_policy: str
    entries: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class WorkflowRenderedView:
    workflow_id: str
    semantics_version: str
    workflow_plan_digest: str
    stages_table: tuple[StageViewRow, ...]
    bindings_table: tuple[BindingViewRow, ...]
    pools_table: tuple[PoolViewRow, ...]
    mermaid_flowchart: str
    renderer_security_config: dict[str, Any]


def sanitize_mermaid_authored_text(raw: str, *, max_bytes: int = MAX_AUTHORED_LABEL_BYTES) -> str:
    """Validate pre-UTF-8 control/bidi cleanliness and scrub authored text to strict ASCII allowlist."""
    if type(raw) is not str:
        raise WorkflowPolicyError("FORBIDDEN_DIAGRAM_CHAR", "Authored label must be a string")
    try:
        check_no_control_or_bidi(raw, label="diagram_authored_label", allow_newlines=True)
    except WorkflowSchemaError as exc:
        raise WorkflowPolicyError("FORBIDDEN_DIAGRAM_CHAR", str(exc)) from exc
    flattened = raw.replace("\n", " ")
    scrubbed = _ALLOWED_AUTHORED_RE.sub(" ", flattened)
    collapsed = _COLLAPSE_WS_RE.sub(" ", scrubbed).strip()
    if len(collapsed) > max_bytes:
        collapsed = collapsed[:max_bytes].rstrip()
    return collapsed


def verify_mermaid_line_grammar(mermaid_text: str) -> None:
    """Assert every line matches the closed 3-production host Mermaid grammar with zero %% or HTML."""
    if "%%" in mermaid_text or "<" in mermaid_text:
        raise WorkflowPolicyError(
            "DIAGRAM_GRAMMAR_VIOLATION", "Mermaid output contains forbidden directive or HTML token"
        )
    lines = mermaid_text.split("\n")
    if not lines or lines[0] != _GRAMMAR_HEADER:
        raise WorkflowPolicyError("DIAGRAM_GRAMMAR_VIOLATION", "Missing flowchart TD header")
    for line in lines[1:]:
        if _GRAMMAR_NODE_RE.fullmatch(line) is None and _GRAMMAR_EDGE_RE.fullmatch(line) is None:
            raise WorkflowPolicyError(
                "DIAGRAM_GRAMMAR_VIOLATION", f"Mermaid line violates closed grammar: {line!r}"
            )


def _format_node_line(node_id: str, host_part: str, authored_text: str) -> str:
    if _HOST_TOKEN_RE.fullmatch(host_part) is None:
        raise WorkflowPolicyError("DIAGRAM_GRAMMAR_VIOLATION", f"Invalid host badge {host_part!r}")
    sanitized = sanitize_mermaid_authored_text(authored_text) if authored_text else ""
    if sanitized:
        return f'  {node_id}["{host_part} / authored_inert: {sanitized}"]'
    return f'  {node_id}["{host_part}"]'


def _stage_effects_v2(stage: StageSpecV2) -> tuple[str, ...]:
    effs: list[str]
    if stage.kind == "deterministic":
        effs = ["run_safe_verify"]
    elif stage.kind == "scout_lane":
        effs = ["acquire_lane_lease", "spawn_scout_lane"]
    elif stage.kind == "ship_lane":
        effs = ["acquire_lane_lease", "spawn_lane"]
    elif stage.kind == "parallel_lanes":
        eff_set = {"acquire_lane_lease"}
        for br in stage.branches:
            eff_set.add("spawn_scout_lane" if br.kind == "scout_lane" else "spawn_lane")
        effs = sorted(eff_set)
    elif stage.kind == "human_gate_async":
        effs = ["post_human_gate"]
    else:
        effs = [f"terminal_{stage.terminal_outcome}"]
    return tuple(effs)


def _pool_summary_for_stage(stage: StageSpecV2) -> str:
    if stage.route_pool is not None:
        return stage.route_pool.slot_id
    if stage.branches:
        return ",".join(br.route_pool.slot_id for br in stage.branches)
    return "none"


def _finalize_mermaid(mermaid_lines: list[str]) -> str:
    mermaid_text = "\n".join(mermaid_lines)
    if len(mermaid_text.encode("utf-8")) > MAX_MERMAID_BYTES:
        raise WorkflowPolicyError(
            "DIAGRAM_SIZE_LIMIT_EXCEEDED",
            f"Rendered Mermaid diagram exceeds {MAX_MERMAID_BYTES} bytes",
        )
    verify_mermaid_line_grammar(mermaid_text)
    return mermaid_text


def _render_wave2_plan(plan: CompiledWave2StatechartPlan) -> WorkflowRenderedView:
    ordered_ids = sorted(plan.stages.keys())
    node_ids = {sid: f"s{idx}" for idx, sid in enumerate(ordered_ids)}

    stages_rows: list[StageViewRow] = []
    mermaid_lines: list[str] = [_GRAMMAR_HEADER]

    for sid in ordered_ids:
        stage = plan.stages[sid]
        effs = _stage_effects_v2(stage)
        pool_summary = _pool_summary_for_stage(stage)
        stages_rows.append(
            StageViewRow(
                stage_id=sid,
                kind=stage.kind,
                effects=effs,
                route_pool_summary=pool_summary,
                inputs=tuple(sorted(stage.inputs.keys())),
                outputs=tuple(sorted(stage.outputs.keys())),
                transitions=tuple(sorted(stage.transitions.items())),
            )
        )
        host_badge = f"stage={sid} kind={stage.kind} effects={','.join(effs)}"
        mermaid_lines.append(_format_node_line(node_ids[sid], host_badge, stage.description))
        for b_idx, br in enumerate(stage.branches):
            b_node = f"{node_ids[sid]}_b{b_idx}"
            b_badge = f"branch={br.branch_id} kind={br.kind} max_turns={br.max_turns}"
            mermaid_lines.append(_format_node_line(b_node, b_badge, ""))
            mermaid_lines.append(f"  {node_ids[sid]} -->|branch| {b_node}")

    for sid in ordered_ids:
        stage = plan.stages[sid]
        for outcome, dst in sorted(stage.transitions.items()):
            mermaid_lines.append(f"  {node_ids[sid]} -->|{outcome}| {node_ids[dst]}")

    bindings_rows: list[BindingViewRow] = [
        BindingViewRow(
            consumer_stage=owner_key,
            input_key=b.input_key,
            source_ref=b.source_ref,
            value_type=b.value_type,
            provenance=b.provenance,
            max_bytes=b.max_bytes,
            nonce_framed=b.nonce_framed,
        )
        for owner_key, blist in sorted(plan.resolved_bindings.items())
        for b in blist
    ]

    pools_rows: list[PoolViewRow] = [
        PoolViewRow(
            slot_id=slot_id,
            stage_id=pool.stage_id,
            selection_policy=pool.selection_policy,
            entries=tuple(f"{e.route_id}@{e.max_reasoning_effort}" for e in pool.entries),
        )
        for slot_id, pool in sorted(plan.route_pools.items())
    ]

    mermaid_text = _finalize_mermaid(mermaid_lines)
    return WorkflowRenderedView(
        workflow_id=plan.workflow_id,
        semantics_version=plan.semantics_version,
        workflow_plan_digest=plan.workflow_plan_digest,
        stages_table=tuple(stages_rows),
        bindings_table=tuple(bindings_rows),
        pools_table=tuple(pools_rows),
        mermaid_flowchart=mermaid_text,
        renderer_security_config={"htmlLabels": False, "securityLevel": "strict"},
    )


def _render_wave1_plan(plan: CompiledWorkflowPlan) -> WorkflowRenderedView:
    state_map = plan.spec.state_map
    ordered_ids = sorted(state_map.keys())
    node_ids = {sid: f"s{idx}" for idx, sid in enumerate(ordered_ids)}
    trans_by_src: dict[str, list[tuple[str, str]]] = {sid: [] for sid in ordered_ids}
    for idx, tr in enumerate(plan.spec.transitions):
        trans_by_src[tr.src].append((f"edge_{idx}", tr.dst))
        if tr.on_exhausted_dst is not None:
            trans_by_src[tr.src].append((f"exhausted_{idx}", tr.on_exhausted_dst))

    stages_rows: list[StageViewRow] = []
    mermaid_lines: list[str] = [_GRAMMAR_HEADER]

    for sid in ordered_ids:
        st = state_map[sid]
        effs = tuple(sorted(st.effects))
        transitions = tuple(trans_by_src[sid])
        stages_rows.append(
            StageViewRow(
                stage_id=sid,
                kind=st.shape,
                effects=effs,
                route_pool_summary="wave1_pinned",
                inputs=(),
                outputs=(),
                transitions=transitions,
            )
        )
        host_badge = f"stage={sid} kind={st.shape}"
        mermaid_lines.append(_format_node_line(node_ids[sid], host_badge, ""))

    for sid in ordered_ids:
        for edge_label, dst in trans_by_src[sid]:
            mermaid_lines.append(f"  {node_ids[sid]} -->|{edge_label}| {node_ids[dst]}")

    mermaid_text = _finalize_mermaid(mermaid_lines)
    return WorkflowRenderedView(
        workflow_id=plan.workflow_id,
        semantics_version=plan.semantics_version,
        workflow_plan_digest=plan.workflow_plan_digest,
        stages_table=tuple(stages_rows),
        bindings_table=(),
        pools_table=(),
        mermaid_flowchart=mermaid_text,
        renderer_security_config={"htmlLabels": False, "securityLevel": "strict"},
    )


def render_workflow_view(
    plan: CompiledWave2StatechartPlan | CompiledWorkflowPlan,
) -> WorkflowRenderedView:
    """Deterministically generate host tables and allowlisted Mermaid flowchart from a compiled plan."""
    if isinstance(plan, CompiledWave2StatechartPlan):
        return _render_wave2_plan(plan)
    if isinstance(plan, CompiledWorkflowPlan):
        return _render_wave1_plan(plan)
    raise WorkflowSchemaError("UNSUPPORTED_PLAN_TYPE", f"Unsupported plan type: {type(plan).__name__}")
