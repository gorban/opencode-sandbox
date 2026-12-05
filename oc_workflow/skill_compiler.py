"""Pure deterministic host compiler for read-only workflow SKILL.md and plan-data.json artifacts."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import re
from typing import Any, Literal, cast

from oc_workflow.canonical import (
    PLAN_DIGEST_DOMAIN,
    canonical_json_bytes,
    check_no_control_or_bidi,
    domain_sha256,
    require_strict_bool,
    require_strict_int,
    validate_hex_sha256,
)
from oc_workflow.diagram import WorkflowRenderedView, render_workflow_view, verify_mermaid_line_grammar
from oc_workflow.errors import (
    ERR_FORBIDDEN_SKILL_CHAR,
    ERR_PLAN_DIGEST_MISMATCH,
    ERR_PROVENANCE_NAMESPACE_MISMATCH,
    ERR_SKILL_CANONICAL_MISMATCH,
    ERR_SKILL_GRAMMAR_VIOLATION,
    ERR_SKILL_INVARIANT_VIOLATION,
    ERR_SKILL_LINE_LIMIT_EXCEEDED,
    ERR_SKILL_SIZE_LIMIT_EXCEEDED,
    WorkflowPolicyError,
    WorkflowSchemaError,
    WorkflowStoreError,
)
from oc_workflow.plan import CompiledWorkflowPlan, assert_plan_integrity
from oc_workflow.statechart_v2 import (
    STAGE_CONTRACTS_DIGEST_DOMAIN,
    STATECHART_ROUTE_POOLS_DIGEST_DOMAIN,
    CompiledWave2StatechartPlan,
    StageRouteCatalogPort,
    build_wave2c_offline_catalog,
)

SKILL_COMPILER_VERSION = "wf-skill-v2"
SKILL_DIGEST_DOMAIN = "oc-workflow:compiled-skill:v2:"
SKILL_APPROVAL_BINDING_DOMAIN = "oc-workflow:skill-approval-binding:v1:"
PLAN_DATA_DIGEST_DOMAIN = "oc-workflow:plan-data:v1:"

MAX_COMPILED_SKILL_BYTES = 65_536
MAX_COMPILED_SKILL_LINES = 1_200
MAX_PLAN_DATA_BYTES = 32_768
WORKFLOW_SKILL_DIR_PREFIX = "wf-"

_PROVENANCE_BUILT_IN = "built-in"

SkillSourceProvenance = Literal[
    "built-in",
    "operator-authored",
    "operator-edited",
    "proposed-by-o",
]
ALLOWED_SKILL_SOURCE_PROVENANCES: frozenset[str] = frozenset(
    {_PROVENANCE_BUILT_IN, "operator-authored", "operator-edited", "proposed-by-o"}
)

_UTF8 = "utf-8"
_NONE_TOKEN = "none"
_WAVE1_NA_TOKEN = "n/a (wave1)"
_WAVE1_SEMANTICS = "wave1-statechart-v1"
_WAVE2_SEMANTICS = "wave2-statechart-v1"
_FRONTMATTER_DELIM = "---"
_MERMAID_OPEN = "```mermaid"
_MERMAID_CLOSE = "```"
_MERMAID_HEADER = "flowchart TD"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$", re.ASCII)

_K_WORKFLOW_ID = "workflow_id"
_K_WORKFLOW_REV = "workflow_rev"
_K_SEMANTICS_VERSION = "semantics_version"
_K_ROUTE_KIND = "route_kind"
_K_AUTONOMY = "autonomy"
_K_SOURCE_PROVENANCE = "source_provenance"
_K_WORKFLOW_PLAN_DIGEST = "workflow_plan_digest"
_K_SPEC_DIGEST = "spec_digest"
_K_STAGE_CONTRACTS_DIGEST = "stage_contracts_digest"
_K_ROUTE_POOLS_DIGEST = "route_pools_digest"
_K_SURVIVES_RESTART = "survives_restart"
_K_ORCHESTRATOR_SKILL = "orchestrator_skill"
_K_WORKFLOW_DESCRIPTION = "workflow_description"
_K_PLAN_DATA_SHA256 = "plan_data_sha256"
_K_PLAN_DIGEST = "plan_digest"
_K_SKILL_SHA256 = "skill_sha256"
_BOOL_TRUE = "true"
_BOOL_FALSE = "false"

_WORKFLOW_ID_SPLIT_RE = re.compile(r"^(builtin|user)/([a-z0-9][a-z0-9-]{0,63})$", re.ASCII)
_SKILL_SLUG_RE = re.compile(r"^wf-(?:builtin|user)-[a-z0-9][a-z0-9-]{0,63}$", re.ASCII)
_COMPILER_VERSION_RE = re.compile(r"^wf-skill-v[1-9][0-9]{0,7}$", re.ASCII)
_HTML_TAG_RE = re.compile(r"<[/!?a-zA-Z]")
_ACTIVE_URI_RE = re.compile(r"(?:javascript|vbscript|data)\s*:", re.IGNORECASE)

_MERMAID_STAGE_NODE_RE = re.compile(
    r'^ {2}s\d+\["stage=[a-z][a-z0-9_]{0,63} '
    r"kind=(?:deterministic|ship_lane|scout_lane|parallel_lanes|human_gate_async|terminal)"
    r'(?: effects=[a-z][a-z0-9_]*(?:,[a-z][a-z0-9_]*)*)?"\]$',
    re.ASCII,
)
_MERMAID_BRANCH_NODE_RE = re.compile(
    r'^ {2}s\d+_b\d+\["branch=[a-z][a-z0-9_]{0,63} '
    r'kind=(?:ship_lane|scout_lane) max_turns=[1-9]\d*"\]$',
    re.ASCII,
)
_MERMAID_EDGE_RE = re.compile(
    r"^ {2}(s\d+(?:_b\d+)?) -->\|([a-z0-9_]+)\| (s\d+(?:_b\d+)?)$",
    re.ASCII,
)

_H1_PREFIX = "# Workflow Skill: `"
_BANNER_LINE = (
    "> Host-compiled read-only skill (`wf-skill-v2`). Contains closed-grammar host contract "
    "tokens only; human descriptions live in separate read-only `plan-data.json`. "
    "All runtime authority is enforced by the host (`WorkflowEngine`, `oc_controller`, MCP policy gate)."
)
_SEC1_HEADING = "## 1. Plan Identity & Trust Pins"
_SEC1_HEADER = "| Field | Host-Verified Value |"
_SEC1_SEP = "|---|---|"
_SEC2_HEADING = "## 2. Parallel Lanes, Scout Lane & Execution Caps"
_SEC3_HEADING = "## 3. Coupled Route Pools & Host-Clamped Selection Guardrails"
_SEC3_HEADER_V2 = "| Slot ID | Stage | Policy | Approved `(route_id@max_reasoning_effort)` Pool |"
_SEC3_HEADER_V1 = "| Route ID | State | Role | Pinned Synthetic Route |"
_SEC3_SEP = "|---|---|---|---|"
_SEC4_HEADING = "## 4. Tier B Human Inbox vs Tier A Approval Inbox Separation"
_SEC5_HEADING = "## 5. Host-Generated Workflow View (`oc_workflow/diagram.py`)"
_SEC5_1_HEADING = "### 5.1 Stages"
_SEC5_1_HEADER = "| Stage | Kind | Effects | Route Pool | Inputs | Outputs | Transitions |"
_SEC5_1_SEP = "|---|---|---|---|---|---|---|"
_SEC5_2_HEADING = "### 5.2 Typed Stage Bindings"
_SEC5_2_HEADER = "| Consumer Stage | Input Key | Source Ref | Type | Provenance | Max Bytes | Nonce Framed |"
_SEC5_2_SEP = "|---|---|---|---|---|---|---|"
_SEC5_3_HEADING = '### 5.3 Host-Only Allowlisted Mermaid Diagram (`securityLevel: "strict"`, `htmlLabels: false`)'
_SEC6_HEADING = "## 6. Declarative `oc-ui@1` Overlay Contract Guidance"

_SEC2_PARALLEL_SUBBULLETS: tuple[str, ...] = (
    "  - Each branch executes in its own isolated git worktree checked out from `base_commit_sha` "
    "with its own exclusive `workflow_lane_leases` row.",
    "  - On join, the host runs a containerized fail-closed deterministic merge producing "
    "`host_verified` `(merged_commit_sha, merged_tree_oid)` before `verify` and `review_gate`.",
)

_SEC3_POLICY_V2_BULLETS: tuple[str, ...] = (
    "- **Active selection policy:** `host_auto_fallback` (host-only quota-aware selection with "
    "mandatory `QuotaLedger` reservation/settlement and `workflow.route_selected` audit logging).",
    "- **Host clamp for `orchestrator_pick_from_pool` (when enabled by a future approved plan):** "
    "`-o` may only propose a `(route_id, reasoning_effort)` entry already present in the "
    "workflow-approved pool list within `max_reasoning_effort`; the host enforces `ModelCatalog` + "
    "`QuotaLedger` + slot binding, and any change to the pool list or default requires a Tier-A "
    "human approval (`workflow_route_pool_changed`). Sandboxed workers never pick routes directly.",
)

_SEC3_POLICY_V1_BULLET = (
    "- **Wave 1 synthetic containment:** Implementor and reviewer routes are pinned strictly to "
    "`synthetic:*` with zero upstream credentials, zero external egress, and `$0` spend."
)

_SEC4_STATIC_LINES: tuple[str, ...] = (
    "- **Tier A (`Approval Inbox` / `oc_controller`):** Blocking cryptographic grants ONLY "
    "(`WorkflowRunLease`, Option A batched restart resume, config/pool revisions, "
    "`CalibrationReplayGrant`). Tier B has **strictly zero** Tier-A grant-minting authority.",
    "  - Host-posted `human_gate_async` pins immutable `host_verified` "
    "`(expected_commit_sha, expected_tree_oid, expected_verify_digest)` from the host spool; "
    "diffs `<= 256 KiB` require full `16 KiB` page coverage before approve; diffs `> 256 KiB` "
    "mark `content_too_large` with no approving action.",
    "  - `-o` advisory posts (`inbox_post`, when exposed) create `lane_paused = 0` items with "
    "closed actions `ack | dismiss | reply_note` only and can never collide with or lift host-owned gates.",
    "- **Restart & degraded-store:** Option A restart boots active non-`observe_only` runs into "
    "`paused` (`lease_reconfirm_required`) until the operator approves the batched Tier-A resume card. "
    "Any `.coord_degraded` / unclean-shutdown seal halts all ticks, resumes, and gate clicks until "
    "`confirm_recovery()`.",
)

_SEC6_STATIC_LINES: tuple[str, ...] = (
    "- **Immutable `[Deterministic Workflow]` surfaces:** Host-compiled from `workflow@1`; `-o` cannot modify them.",
    "- **`[Orchestrator Overlay]` surfaces:** Bounded to at most `8` overlays per workflow run and "
    "`<= 32 KiB` per `state_json`, using ONLY the closed 8-component catalog (`status_card`, "
    "`metric_kpi`, `kv_table`, `lane_health_matrix`, `timeline_log`, `checklist_progress`, "
    "`sparkline_series`, `action_chips`).",
    "- **Action chips split:** `[Orchestrator Overlay]` surfaces permit strictly read-only "
    "navigation chips (`open_thread`, `open_pty_observe`, `open_diff`, `open_inbox_item`) — "
    "zero state-mutating or approval actions.",
    "- **Inert rendering:** Rendered via inert Markdown AST under `default-src 'none'; script-src 'self'`; "
    "raw HTML, active URI schemes (`javascript`, `vbscript`, `data`), and external images are forbidden.",
)

_SEC1_ROW_RE = re.compile(r"^\| `([a-z][a-z0-9_]+)` \| `([A-Za-z0-9._:/ ()-]+)` \|$", re.ASCII)
_SEC1_FIELD_PATTERNS: dict[str, re.Pattern[str]] = {
    _K_WORKFLOW_ID: _WORKFLOW_ID_SPLIT_RE,
    _K_WORKFLOW_REV: re.compile(r"^[1-9][0-9]*$", re.ASCII),
    _K_SEMANTICS_VERSION: re.compile(r"^(?:wave1-statechart-v1|wave2-statechart-v1)$", re.ASCII),
    _K_ROUTE_KIND: re.compile(r"^(?:synthetic|live)$", re.ASCII),
    _K_AUTONOMY: re.compile(r"^(?:observe_only|nudge_bounded|orchestrator_signal)$", re.ASCII),
    _K_SOURCE_PROVENANCE: re.compile(
        r"^(?:built-in|operator-authored|operator-edited|proposed-by-o)$", re.ASCII
    ),
    _K_WORKFLOW_PLAN_DIGEST: _HEX64_RE,
    _K_SPEC_DIGEST: _HEX64_RE,
    _K_STAGE_CONTRACTS_DIGEST: re.compile(r"^(?:[0-9a-f]{64}|n/a \(wave1\))$", re.ASCII),
    _K_ROUTE_POOLS_DIGEST: re.compile(r"^(?:[0-9a-f]{64}|n/a \(wave1\))$", re.ASCII),
    _K_PLAN_DATA_SHA256: _HEX64_RE,
    _K_SURVIVES_RESTART: re.compile(r"^(?:true|false)$", re.ASCII),
}

_SEC2_V2_CAPS_RE = re.compile(
    r"^- \*\*Run-wide cumulative caps:\*\* `max_turns_per_run = \d+`, "
    r"`max_review_rounds_per_run = \d+`, `max_spawns_per_run = \d+`, "
    r"`parallel_max_branches = \d+`, `max_subagent_spawns_total = \d+`, "
    r"`worst_case_spend_microusd = \d+`\.$",
    re.ASCII,
)
_SEC2_V2_SCOUT_RE = re.compile(
    r"^- \*\*Read-only `scout_lane` stages:\*\* "
    r"(?:`none`\.|`[a-z][a-z0-9_]{0,63}` \(`max_turns = \d+`\)"
    r"(?:, `[a-z][a-z0-9_]{0,63}` \(`max_turns = \d+`\))* "
    r"— enforced `:ro` base-ref mount, `allow_git_push = false`, `network_egress = \"none\"`; "
    r"all outputs are tagged `worker_derived`\.)",
    re.ASCII,
)
_SEC2_V2_PARALLEL_RE = re.compile(
    r"^- \*\*Isolated `parallel_lanes` stages:\*\* "
    r"(?:`none`\.|`[a-z][a-z0-9_]{0,63}` \(`join_policy = (?:all_succeeded|fail_fast)`, "
    r"branches: `[a-z][a-z0-9_]{0,63}` \[`(?:ship_lane|scout_lane)`, `max_turns = \d+`, "
    r"`max_subagent_spawns = \d+`\](?:, `[a-z][a-z0-9_]{0,63}` \[`(?:ship_lane|scout_lane)`, "
    r"`max_turns = \d+`, `max_subagent_spawns = \d+`\])*\)(?:; `[a-z][a-z0-9_]{0,63}` "
    r"\(`join_policy = (?:all_succeeded|fail_fast)`, branches: `[a-z][a-z0-9_]{0,63}` "
    r"\[`(?:ship_lane|scout_lane)`, `max_turns = \d+`, `max_subagent_spawns = \d+`\]"
    r"(?:, `[a-z][a-z0-9_]{0,63}` \[`(?:ship_lane|scout_lane)`, `max_turns = \d+`, "
    r"`max_subagent_spawns = \d+`\])*\))*\.)",
    re.ASCII,
)
_SEC2_V1_CAPS_RE = re.compile(
    r"^- \*\*Wave 1 lane caps:\*\* `max_turns = \d+`, `max_review_rounds = \d+`, `max_spawns = \d+`\.$",
    re.ASCII,
)
_SEC2_V1_SHIP_RE = re.compile(
    r"^- \*\*Wave 1 `ship_lane` stages:\*\* "
    r"(?:`none`|`[a-z][a-z0-9_]{0,63}`(?:, `[a-z][a-z0-9_]{0,63}`)*) "
    r"\(`scout_lane` and `parallel_lanes` are absent in Wave 1\)\.$",
    re.ASCII,
)

_SEC3_V2_ROW_RE = re.compile(
    r"^\| `([A-Za-z0-9][A-Za-z0-9_.:-]{0,127})` \| `([a-z][a-z0-9_]{0,63})` \| `(host_auto_fallback)` \| "
    r"`([a-z0-9:._@,-]+)` \|$",
    re.ASCII,
)
_SEC3_V1_ROW_RE = re.compile(
    r"^\| `([a-z][a-z0-9_]{0,63}:(?:implementor|reviewer))` \| `([a-z][a-z0-9_]{0,63})` \| "
    r"`(implementor|reviewer)` \| `(synthetic:[a-z0-9][a-z0-9._-]{0,63})` \|$",
    re.ASCII,
)
_SEC4_TIER_B_RE = re.compile(
    r"^- \*\*Tier B \(`Human Inbox` / `human_inbox_items`\):\*\* Non-blocking asynchronous "
    r"operator gates \(`(?:none|[a-z][a-z0-9_]{0,63}(?:`, `[a-z][a-z0-9_]{0,63})*)`, "
    r"`OPERATOR_ONLY` awakeable\) and advisory notices\.$",
    re.ASCII,
)
_SEC5_1_ROW_RE = re.compile(
    r"^\| `([a-z][a-z0-9_]{0,63})` \| "
    r"`(deterministic|ship_lane|scout_lane|parallel_lanes|human_gate_async|terminal)` \| "
    r"`(none|[a-z0-9_,]+)` \| `(none|wave1_pinned|[A-Za-z0-9_.:,-]+)` \| "
    r"`(none|[A-Za-z0-9._,-]+)` \| `(none|[A-Za-z0-9._,-]+)` \| `(none|[a-z0-9_,>-]+)` \|$",
    re.ASCII,
)
_SEC5_2_ROW_RE = re.compile(
    r"^\| `([a-z0-9_:]+)` \| `([A-Za-z0-9._-]+)` \| `([A-Za-z0-9._-]+)` \| "
    r"`(str|int|bool|enum|sha256|git_oid|ref_id)` \| "
    r"`(host_verified|operator_input|authored_inert|worker_derived)` \| "
    r"`(none|[0-9]+)` \| `(true|false)` \|$",
    re.ASCII,
)


@dataclass(frozen=True, slots=True)
class SkillRenderOptions:
    include_mermaid_diagram: bool = True
    include_oc_ui_guidance: bool = True
    include_route_pool_guidance: bool = True
    include_inbox_separation_guidance: bool = True
    max_bytes: int = MAX_COMPILED_SKILL_BYTES
    max_lines: int = MAX_COMPILED_SKILL_LINES

    def __post_init__(self) -> None:
        require_strict_bool(self.include_mermaid_diagram, label="include_mermaid_diagram")
        require_strict_bool(self.include_oc_ui_guidance, label="include_oc_ui_guidance")
        require_strict_bool(self.include_route_pool_guidance, label="include_route_pool_guidance")
        require_strict_bool(
            self.include_inbox_separation_guidance, label="include_inbox_separation_guidance"
        )
        require_strict_int(self.max_bytes, label="max_bytes", min_value=1)
        require_strict_int(self.max_lines, label="max_lines", min_value=8)

    @property
    def is_canonical_default(self) -> bool:
        return self == SkillRenderOptions()


@dataclass(frozen=True, slots=True)
class CompiledWorkflowSkill:
    workflow_id: str
    workflow_rev: int
    semantics_version: str
    skill_slug: str
    staging_dirname: str
    compiler_version: str
    source_provenance: SkillSourceProvenance
    canonical_options: bool
    plan_digest: str
    skill_bytes: bytes
    skill_sha256: str
    skill_domain_digest: str
    approval_binding_digest: str
    plan_data_bytes: bytes
    plan_data_sha256: str
    line_count: int
    byte_length: int


def derive_workflow_skill_slug(workflow_id: str) -> str:
    """Derive namespace-preserving 'wf-builtin-<slug>' or 'wf-user-<slug>' from workflow_id."""
    if type(workflow_id) is not str:
        raise WorkflowSchemaError("INVALID_WORKFLOW_ID", "workflow_id must be a string")
    match = _WORKFLOW_ID_SPLIT_RE.fullmatch(workflow_id)
    if match is None:
        raise WorkflowSchemaError("INVALID_WORKFLOW_ID", f"Invalid workflow_id: {workflow_id!r}")
    slug = f"{WORKFLOW_SKILL_DIR_PREFIX}{match.group(1)}-{match.group(2)}"
    return slug


def validate_skill_source_provenance(
    workflow_id: str,
    source_provenance: object,
) -> SkillSourceProvenance:
    """Enforce runtime membership in ALLOWED_SKILL_SOURCE_PROVENANCES and builtin/* parity."""
    derive_workflow_skill_slug(workflow_id)
    if type(source_provenance) is not str or source_provenance not in ALLOWED_SKILL_SOURCE_PROVENANCES:
        raise WorkflowSchemaError(
            "INVALID_SOURCE_PROVENANCE",
            f"Unsupported source_provenance: {source_provenance!r}",
        )
    is_builtin_wf = workflow_id.startswith("builtin/")
    is_builtin_prov = source_provenance == _PROVENANCE_BUILT_IN
    if is_builtin_wf != is_builtin_prov:
        raise WorkflowPolicyError(
            ERR_PROVENANCE_NAMESPACE_MISMATCH,
            f"source_provenance={source_provenance!r} disagrees with workflow_id={workflow_id!r}",
        )
    return cast(SkillSourceProvenance, source_provenance)


def compute_skill_approval_binding_digest(
    *,
    plan_digest: str,
    skill_sha256: str,
    skill_compiler_version: str,
    source_provenance: SkillSourceProvenance,
) -> str:
    """Compute domain-separated SHA-256 binding exact compiled skill bytes to operator approval."""
    validate_hex_sha256(plan_digest, label=_K_PLAN_DIGEST)
    validate_hex_sha256(skill_sha256, label=_K_SKILL_SHA256)
    if (
        type(skill_compiler_version) is not str
        or _COMPILER_VERSION_RE.fullmatch(skill_compiler_version) is None
    ):
        raise WorkflowSchemaError(
            "INVALID_COMPILER_VERSION",
            f"Invalid skill_compiler_version: {skill_compiler_version!r}",
        )
    if type(source_provenance) is not str or source_provenance not in ALLOWED_SKILL_SOURCE_PROVENANCES:
        raise WorkflowSchemaError(
            "INVALID_SOURCE_PROVENANCE",
            f"Unsupported source_provenance: {source_provenance!r}",
        )
    return domain_sha256(
        SKILL_APPROVAL_BINDING_DOMAIN,
        {
            _K_PLAN_DIGEST: plan_digest,
            "skill_compiler_version": skill_compiler_version,
            _K_SKILL_SHA256: skill_sha256,
            _K_SOURCE_PROVENANCE: source_provenance,
        },
    )


def _check_description_clean(raw: str, *, label: str) -> str:
    try:
        return check_no_control_or_bidi(raw, label=label, allow_newlines=True)
    except WorkflowSchemaError as exc:
        raise WorkflowPolicyError(ERR_FORBIDDEN_SKILL_CHAR, str(exc)) from exc


def _collect_single_stage_pools(st: Any, pools: dict[str, Any]) -> int:
    if st.route_pool is None:
        raise WorkflowPolicyError(
            ERR_PLAN_DIGEST_MISMATCH,
            f"Stage {st.stage_id!r} missing required route_pool",
        )
    pools[st.route_pool.slot_id] = st.route_pool
    for sp in st.subagent_pools.values():
        pools[sp.slot_id] = sp
    return int(st.max_subagent_spawns)


def _collect_parallel_stage_pools(st: Any, pools: dict[str, Any]) -> tuple[int, int]:
    sub_total = 0
    for br in st.branches:
        pools[br.route_pool.slot_id] = br.route_pool
        for sp in br.subagent_pools.values():
            pools[sp.slot_id] = sp
        sub_total += int(br.max_subagent_spawns)
    return len(st.branches), sub_total


def _collect_wave2_stage_pools_and_caps(
    plan: CompiledWave2StatechartPlan,
) -> tuple[dict[str, Any], int, int]:
    pools: dict[str, Any] = {}
    parallel_max = 0
    sub_total = 0
    for st in plan.stages.values():
        if st.kind in ("ship_lane", "scout_lane"):
            sub_total += _collect_single_stage_pools(st, pools)
        elif st.kind == "parallel_lanes":
            branch_count, br_sub = _collect_parallel_stage_pools(st, pools)
            parallel_max = max(parallel_max, branch_count)
            sub_total += br_sub
    return pools, parallel_max, sub_total


def _recompute_wave2_stage_contracts_digest(plan: CompiledWave2StatechartPlan) -> str:
    contracts_canonical = {
        "bindings": {
            k: [b.to_canonical_dict() for b in v]
            for k, v in sorted(plan.resolved_bindings.items())
        },
        "stages": {
            sid: {
                "inputs": {k: f.to_canonical_dict() for k, f in sorted(st.inputs.items())},
                "kind": st.kind,
                "outputs": {k: f.to_canonical_dict() for k, f in sorted(st.outputs.items())},
                "when_guards": list(st.when_guards),
            }
            for sid, st in sorted(plan.stages.items())
        },
    }
    return domain_sha256(STAGE_CONTRACTS_DIGEST_DOMAIN, contracts_canonical)


def _verify_wave2_route_pools_digest(
    plan: CompiledWave2StatechartPlan,
    *,
    catalog: StageRouteCatalogPort | None,
) -> None:
    active_catalog = catalog if catalog is not None else build_wave2c_offline_catalog()
    for pool in plan.route_pools.values():
        for entry in pool.entries:
            if active_catalog.get_route(entry.route_id) is None:
                raise WorkflowPolicyError(
                    ERR_PLAN_DIGEST_MISMATCH,
                    f"Route {entry.route_id!r} in plan.route_pools is absent from active route catalog",
                )
    pools_canonical = {
        slot_id: pool.to_canonical_dict(active_catalog)
        for slot_id, pool in sorted(plan.route_pools.items())
    }
    recomputed_pools = domain_sha256(STATECHART_ROUTE_POOLS_DIGEST_DOMAIN, pools_canonical)
    if not hmac.compare_digest(recomputed_pools, plan.route_pools_digest):
        raise WorkflowPolicyError(
            ERR_PLAN_DIGEST_MISMATCH,
            "Compiled Wave 2 plan route_pools disagree with route_pools_digest",
        )


def _assert_wave2_plan_integrity(
    plan: CompiledWave2StatechartPlan,
    *,
    catalog: StageRouteCatalogPort | None = None,
) -> None:
    """Verify all rendered/binding Wave 2 plan fields match their recomputed constituent digests."""
    recomputed_contracts = _recompute_wave2_stage_contracts_digest(plan)
    if not hmac.compare_digest(recomputed_contracts, plan.stage_contracts_digest):
        raise WorkflowPolicyError(
            ERR_PLAN_DIGEST_MISMATCH,
            "Compiled Wave 2 plan stages/bindings disagree with stage_contracts_digest",
        )
    expected_pools, expected_parallel_max, expected_sub_total = _collect_wave2_stage_pools_and_caps(plan)
    if (
        dict(plan.route_pools) != expected_pools
        or plan.parallel_max_branches != expected_parallel_max
        or plan.max_subagent_spawns_total != expected_sub_total
    ):
        raise WorkflowPolicyError(
            ERR_PLAN_DIGEST_MISMATCH,
            "Compiled Wave 2 plan route_pools or cap fields disagree with stages",
        )
    _verify_wave2_route_pools_digest(plan, catalog=catalog)
    expected_body: dict[str, Any] = {
        _K_AUTONOMY: plan.autonomy,
        "description": plan.description,
        "initial_state": plan.initial_state,
        "limits": plan.limits.to_canonical_dict(),
        "parallel_max_branches": plan.parallel_max_branches,
        "reachable_effects": sorted(plan.reachable_effects),
        _K_ROUTE_KIND: plan.route_kind,
        _K_ROUTE_POOLS_DIGEST: plan.route_pools_digest,
        "scope": plan.scope.to_canonical_dict(),
        _K_SEMANTICS_VERSION: plan.semantics_version,
        _K_SPEC_DIGEST: plan.spec_digest,
        _K_STAGE_CONTRACTS_DIGEST: recomputed_contracts,
        _K_SURVIVES_RESTART: plan.survives_restart,
        _K_WORKFLOW_ID: plan.workflow_id,
        _K_WORKFLOW_REV: plan.workflow_rev,
        "worst_case_spend_microusd": plan.worst_case_spend_microusd,
    }
    if _K_ORCHESTRATOR_SKILL in plan.plan_body:
        expected_body[_K_ORCHESTRATOR_SKILL] = plan.plan_body[_K_ORCHESTRATOR_SKILL]
    try:
        body_matches = canonical_json_bytes(dict(plan.plan_body)) == canonical_json_bytes(expected_body)
        recomputed_digest = domain_sha256(PLAN_DIGEST_DOMAIN, expected_body)
    except (TypeError, ValueError) as exc:
        raise WorkflowPolicyError(ERR_PLAN_DIGEST_MISMATCH, f"Non-canonical plan_body: {exc}") from exc
    if not body_matches or not hmac.compare_digest(recomputed_digest, plan.workflow_plan_digest):
        raise WorkflowPolicyError(
            ERR_PLAN_DIGEST_MISMATCH,
            "Compiled Wave 2 plan fields or plan_body disagree with workflow_plan_digest",
        )


def build_plan_data_artifact(
    plan: CompiledWave2StatechartPlan | CompiledWorkflowPlan,
    *,
    source_provenance: SkillSourceProvenance,
    catalog: StageRouteCatalogPort | None = None,
) -> tuple[bytes, str]:
    """Build separate read-only canonical JSON artifact holding human/authored descriptions."""
    if isinstance(plan, CompiledWave2StatechartPlan):
        _assert_wave2_plan_integrity(plan, catalog=catalog)
        provenance = validate_skill_source_provenance(plan.workflow_id, source_provenance)
        wf_desc = _check_description_clean(plan.description, label=_K_WORKFLOW_DESCRIPTION)
        stage_descs = {
            sid: _check_description_clean(plan.stages[sid].description, label=f"stage.{sid}.description")
            for sid in sorted(plan.stages)
        }
    elif isinstance(plan, CompiledWorkflowPlan):
        try:
            assert_plan_integrity(plan)
        except WorkflowStoreError as exc:
            raise WorkflowPolicyError(ERR_PLAN_DIGEST_MISMATCH, str(exc)) from exc
        provenance = validate_skill_source_provenance(plan.workflow_id, source_provenance)
        wf_desc = _check_description_clean(plan.spec.description, label=_K_WORKFLOW_DESCRIPTION)
        stage_descs = {}
    else:
        raise WorkflowSchemaError(
            "UNSUPPORTED_PLAN_TYPE", f"Unsupported plan type: {type(plan).__name__}"
        )

    payload: dict[str, Any] = {
        "schema": "oc-workflow-plan-data@1",
        _K_SEMANTICS_VERSION: plan.semantics_version,
        _K_SOURCE_PROVENANCE: provenance,
        "stage_descriptions": stage_descs,
        _K_WORKFLOW_DESCRIPTION: wf_desc,
        _K_WORKFLOW_ID: plan.workflow_id,
        _K_WORKFLOW_PLAN_DIGEST: plan.workflow_plan_digest,
        _K_WORKFLOW_REV: plan.workflow_rev,
    }

    raw = canonical_json_bytes(payload)
    if len(raw) > MAX_PLAN_DATA_BYTES:
        raise WorkflowPolicyError(
            ERR_SKILL_SIZE_LIMIT_EXCEEDED,
            f"plan-data.json size {len(raw)} exceeds {MAX_PLAN_DATA_BYTES} bytes",
        )
    return raw, hashlib.sha256(raw).hexdigest()


def _render_host_only_mermaid_v2(
    plan: CompiledWave2StatechartPlan,
    view: WorkflowRenderedView,
) -> list[str]:
    ordered_ids = [row.stage_id for row in view.stages_table]
    node_ids = {sid: f"s{idx}" for idx, sid in enumerate(ordered_ids)}
    lines: list[str] = [_MERMAID_HEADER]
    for row in view.stages_table:
        sid = row.stage_id
        stage = plan.stages[sid]
        eff_csv = ",".join(row.effects)
        badge = f"stage={sid} kind={row.kind} effects={eff_csv}" if eff_csv else f"stage={sid} kind={row.kind}"
        lines.append(f'  {node_ids[sid]}["{badge}"]')
        for b_idx, br in enumerate(stage.branches):
            b_node = f"{node_ids[sid]}_b{b_idx}"
            lines.append(f'  {b_node}["branch={br.branch_id} kind={br.kind} max_turns={br.max_turns}"]')
            lines.append(f"  {node_ids[sid]} -->|branch| {b_node}")
    for row in view.stages_table:
        for outcome, dst in row.transitions:
            lines.append(f"  {node_ids[row.stage_id]} -->|{outcome}| {node_ids[dst]}")
    verify_mermaid_line_grammar("\n".join(lines))
    return lines


def _render_host_only_mermaid_v1(view: WorkflowRenderedView) -> list[str]:
    ordered_ids = [row.stage_id for row in view.stages_table]
    node_ids = {sid: f"s{idx}" for idx, sid in enumerate(ordered_ids)}
    lines: list[str] = [_MERMAID_HEADER]
    for row in view.stages_table:
        badge = f"stage={row.stage_id} kind={row.kind}"
        lines.append(f'  {node_ids[row.stage_id]}["{badge}"]')
    for row in view.stages_table:
        for edge_label, dst in row.transitions:
            lines.append(f"  {node_ids[row.stage_id]} -->|{edge_label}| {node_ids[dst]}")
    verify_mermaid_line_grammar("\n".join(lines))
    return lines


def _render_section1(
    plan: CompiledWave2StatechartPlan | CompiledWorkflowPlan,
    *,
    source_provenance: SkillSourceProvenance,
    plan_data_sha256: str,
) -> list[str]:
    if isinstance(plan, CompiledWave2StatechartPlan):
        autonomy = plan.autonomy
        survives = _BOOL_TRUE if plan.survives_restart else _BOOL_FALSE
        contracts_digest = plan.stage_contracts_digest
        pools_digest = plan.route_pools_digest
    else:
        autonomy = plan.spec.autonomy
        survives = _BOOL_TRUE if plan.spec.survives_restart else _BOOL_FALSE
        contracts_digest = _WAVE1_NA_TOKEN
        pools_digest = _WAVE1_NA_TOKEN

    rows = (
        (_K_WORKFLOW_ID, plan.workflow_id),
        (_K_WORKFLOW_REV, str(plan.workflow_rev)),
        (_K_SEMANTICS_VERSION, plan.semantics_version),
        (_K_ROUTE_KIND, plan.route_kind),
        (_K_AUTONOMY, autonomy),
        (_K_SOURCE_PROVENANCE, source_provenance),
        (_K_WORKFLOW_PLAN_DIGEST, plan.workflow_plan_digest),
        (_K_SPEC_DIGEST, plan.spec_digest),
        (_K_STAGE_CONTRACTS_DIGEST, contracts_digest),
        (_K_ROUTE_POOLS_DIGEST, pools_digest),
        (_K_PLAN_DATA_SHA256, plan_data_sha256),
        (_K_SURVIVES_RESTART, survives),
    )
    out = [_SEC1_HEADING, "", _SEC1_HEADER, _SEC1_SEP]
    for key, val in rows:
        out.append(f"| `{key}` | `{val}` |")
    return out


def _render_section2_v2(plan: CompiledWave2StatechartPlan) -> list[str]:
    lim = plan.limits
    lines = [
        _SEC2_HEADING,
        "",
        (
            f"- **Run-wide cumulative caps:** `max_turns_per_run = {lim.max_turns_per_run}`, "
            f"`max_review_rounds_per_run = {lim.max_review_rounds_per_run}`, "
            f"`max_spawns_per_run = {lim.max_spawns_per_run}`, "
            f"`parallel_max_branches = {plan.parallel_max_branches}`, "
            f"`max_subagent_spawns_total = {plan.max_subagent_spawns_total}`, "
            f"`worst_case_spend_microusd = {plan.worst_case_spend_microusd}`."
        ),
    ]
    scouts = [plan.stages[sid] for sid in sorted(plan.stages) if plan.stages[sid].kind == "scout_lane"]
    if scouts:
        scout_items = ", ".join(f"`{st.stage_id}` (`max_turns = {st.max_turns}`)" for st in scouts)
        lines.append(
            f"- **Read-only `scout_lane` stages:** {scout_items} — enforced `:ro` base-ref mount, "
            '`allow_git_push = false`, `network_egress = "none"`; all outputs are tagged `worker_derived`.'
        )
    else:
        lines.append("- **Read-only `scout_lane` stages:** `none`.")

    parallels = [
        plan.stages[sid] for sid in sorted(plan.stages) if plan.stages[sid].kind == "parallel_lanes"
    ]
    if parallels:
        p_parts: list[str] = []
        for st in parallels:
            b_parts = ", ".join(
                f"`{br.branch_id}` [`{br.kind}`, `max_turns = {br.max_turns}`, "
                f"`max_subagent_spawns = {br.max_subagent_spawns}`]"
                for br in st.branches
            )
            p_parts.append(f"`{st.stage_id}` (`join_policy = {st.join_policy}`, branches: {b_parts})")
        lines.append(f"- **Isolated `parallel_lanes` stages:** {'; '.join(p_parts)}.")
        lines.extend(_SEC2_PARALLEL_SUBBULLETS)
    else:
        lines.append("- **Isolated `parallel_lanes` stages:** `none`.")
    return lines


def _render_section2_v1(plan: CompiledWorkflowPlan) -> list[str]:
    caps = plan.lane_caps
    ships = sorted(st.name for st in plan.spec.states if st.shape == "ship_lane")
    ship_str = ", ".join(f"`{sid}`" for sid in ships) if ships else "`none`"
    return [
        _SEC2_HEADING,
        "",
        (
            f"- **Wave 1 lane caps:** `max_turns = {caps.max_turns}`, "
            f"`max_review_rounds = {caps.max_review_rounds}`, `max_spawns = {caps.max_spawns}`."
        ),
        f"- **Wave 1 `ship_lane` stages:** {ship_str} (`scout_lane` and `parallel_lanes` are absent in Wave 1).",
    ]


def _render_section3(
    plan: CompiledWave2StatechartPlan | CompiledWorkflowPlan,
    view: WorkflowRenderedView,
) -> list[str]:
    if isinstance(plan, CompiledWave2StatechartPlan):
        lines = [_SEC3_HEADING, "", _SEC3_HEADER_V2, _SEC3_SEP]
        for row in view.pools_table:
            entries_csv = ",".join(row.entries)
            lines.append(
                f"| `{row.slot_id}` | `{row.stage_id}` | `{row.selection_policy}` | `{entries_csv}` |"
            )
        lines.append("")
        lines.extend(_SEC3_POLICY_V2_BULLETS)
        return lines

    lines = [_SEC3_HEADING, "", _SEC3_HEADER_V1, _SEC3_SEP]
    for route_id in sorted(plan.resolved_routes):
        binding = plan.resolved_routes[route_id]
        lines.append(
            f"| `{binding.route_id}` | `{binding.state_name}` | `{binding.role}` | `{binding.route}` |"
        )
    lines.append("")
    lines.append(_SEC3_POLICY_V1_BULLET)
    return lines


def _render_section4(plan: CompiledWave2StatechartPlan | CompiledWorkflowPlan) -> list[str]:
    if isinstance(plan, CompiledWave2StatechartPlan):
        gates = sorted(
            sid for sid, st in plan.stages.items() if st.kind == "human_gate_async"
        )
    else:
        gates = sorted(st.name for st in plan.spec.states if st.shape == "human_gate_async")
    gate_csv = "`, `".join(gates) if gates else _NONE_TOKEN
    return [
        _SEC4_HEADING,
        "",
        _SEC4_STATIC_LINES[0],
        (
            f"- **Tier B (`Human Inbox` / `human_inbox_items`):** Non-blocking asynchronous "
            f"operator gates (`{gate_csv}`, `OPERATOR_ONLY` awakeable) and advisory notices."
        ),
        _SEC4_STATIC_LINES[1],
        _SEC4_STATIC_LINES[2],
        _SEC4_STATIC_LINES[3],
    ]


def _format_stage_row(row: Any) -> str:
    effs = ",".join(row.effects) if row.effects else _NONE_TOKEN
    ins = ",".join(row.inputs) if row.inputs else _NONE_TOKEN
    outs = ",".join(row.outputs) if row.outputs else _NONE_TOKEN
    trans = ",".join(f"{k}->{v}" for k, v in row.transitions) if row.transitions else _NONE_TOKEN
    return (
        f"| `{row.stage_id}` | `{row.kind}` | `{effs}` | `{row.route_pool_summary}` | "
        f"`{ins}` | `{outs}` | `{trans}` |"
    )


def _format_binding_row(brow: Any) -> str:
    max_b = _NONE_TOKEN if brow.max_bytes is None else str(brow.max_bytes)
    nf = _BOOL_TRUE if brow.nonce_framed else _BOOL_FALSE
    return (
        f"| `{brow.consumer_stage}` | `{brow.input_key}` | `{brow.source_ref}` | "
        f"`{brow.value_type}` | `{brow.provenance}` | `{max_b}` | `{nf}` |"
    )


def _render_section5(
    plan: CompiledWave2StatechartPlan | CompiledWorkflowPlan,
    view: WorkflowRenderedView,
    *,
    include_mermaid: bool,
) -> list[str]:
    lines = [_SEC5_HEADING, "", _SEC5_1_HEADING, "", _SEC5_1_HEADER, _SEC5_1_SEP]
    lines.extend(_format_stage_row(row) for row in view.stages_table)
    lines.extend(["", _SEC5_2_HEADING, "", _SEC5_2_HEADER, _SEC5_2_SEP])
    lines.extend(_format_binding_row(brow) for brow in view.bindings_table)
    if include_mermaid:
        mermaid_lines = (
            _render_host_only_mermaid_v2(plan, view)
            if isinstance(plan, CompiledWave2StatechartPlan)
            else _render_host_only_mermaid_v1(view)
        )
        lines.extend(["", _SEC5_3_HEADING, "", _MERMAID_OPEN, *mermaid_lines, _MERMAID_CLOSE])
    return lines


def _render_section6() -> list[str]:
    return [_SEC6_HEADING, "", *_SEC6_STATIC_LINES]


def _validate_frontmatter_and_banner(
    lines: list[str],
    *,
    expected_workflow_id: str,
    expected_plan_digest: str,
) -> None:
    if len(lines) < 11:
        raise WorkflowPolicyError(ERR_SKILL_GRAMMAR_VIOLATION, "Compiled SKILL.md is truncated")
    expected_slug = derive_workflow_skill_slug(expected_workflow_id)
    expected_prefix = [
        _FRONTMATTER_DELIM,
        f'name: "{expected_slug}"',
        f'description: "Host-compiled workflow contract for {expected_workflow_id}"',
        f'workflow_id: "{expected_workflow_id}"',
        f'workflow_plan_digest: "{expected_plan_digest}"',
        f'compiler_version: "{SKILL_COMPILER_VERSION}"',
        _FRONTMATTER_DELIM,
        "",
        f"{_H1_PREFIX}{expected_workflow_id}`",
        "",
        _BANNER_LINE,
    ]
    if lines[:11] != expected_prefix:
        raise WorkflowPolicyError(
            ERR_SKILL_GRAMMAR_VIOLATION,
            "Compiled SKILL.md frontmatter or host banner violates closed grammar",
        )


def _check_sec1_expected_pins(
    values: dict[str, str],
    *,
    expected_semantics_version: str | None,
    expected_source_provenance: str | None,
    expected_plan_data_sha256: str | None,
) -> None:
    for field, expected in (
        (_K_SEMANTICS_VERSION, expected_semantics_version),
        (_K_SOURCE_PROVENANCE, expected_source_provenance),
        (_K_PLAN_DATA_SHA256, expected_plan_data_sha256),
    ):
        if expected is not None and not hmac.compare_digest(values[field], expected):
            raise WorkflowPolicyError(
                ERR_SKILL_GRAMMAR_VIOLATION,
                f"Section 1 {field} disagrees with expected_{field}",
            )


def _validate_sec1_cross_fields(
    values: dict[str, str],
    *,
    expected_workflow_id: str,
    expected_plan_digest: str,
    expected_semantics_version: str | None,
    expected_source_provenance: str | None,
    expected_plan_data_sha256: str | None,
) -> str:
    if values[_K_WORKFLOW_ID] != expected_workflow_id or not hmac.compare_digest(
        values[_K_WORKFLOW_PLAN_DIGEST], expected_plan_digest
    ):
        raise WorkflowPolicyError(
            ERR_SKILL_GRAMMAR_VIOLATION,
            "Section 1 identity fields disagree with expected workflow_id or plan_digest",
        )
    validate_skill_source_provenance(expected_workflow_id, values[_K_SOURCE_PROVENANCE])
    sem = values[_K_SEMANTICS_VERSION]
    if sem == _WAVE1_SEMANTICS:
        if (
            values[_K_ROUTE_KIND] != "synthetic"
            or values[_K_STAGE_CONTRACTS_DIGEST] != _WAVE1_NA_TOKEN
            or values[_K_ROUTE_POOLS_DIGEST] != _WAVE1_NA_TOKEN
        ):
            raise WorkflowPolicyError(
                ERR_SKILL_GRAMMAR_VIOLATION,
                "Section 1 Wave 1 fields must use synthetic route_kind and n/a (wave1) digests",
            )
    elif (
        _HEX64_RE.fullmatch(values[_K_STAGE_CONTRACTS_DIGEST]) is None
        or _HEX64_RE.fullmatch(values[_K_ROUTE_POOLS_DIGEST]) is None
    ):
        raise WorkflowPolicyError(
            ERR_SKILL_GRAMMAR_VIOLATION,
            "Section 1 Wave 2 fields require 64-hex stage_contracts_digest and route_pools_digest",
        )
    _check_sec1_expected_pins(
        values,
        expected_semantics_version=expected_semantics_version,
        expected_source_provenance=expected_source_provenance,
        expected_plan_data_sha256=expected_plan_data_sha256,
    )
    return sem


def _validate_sec1_block(
    body_lines: list[str],
    *,
    expected_workflow_id: str,
    expected_plan_digest: str,
    expected_semantics_version: str | None = None,
    expected_source_provenance: str | None = None,
    expected_plan_data_sha256: str | None = None,
) -> str:
    if len(body_lines) < 3 or body_lines[0] != _SEC1_HEADER or body_lines[1] != _SEC1_SEP:
        raise WorkflowPolicyError(ERR_SKILL_GRAMMAR_VIOLATION, "Section 1 missing table header/separator")
    values: dict[str, str] = {}
    for ln in body_lines[2:]:
        match = _SEC1_ROW_RE.fullmatch(ln)
        if match is None:
            raise WorkflowPolicyError(ERR_SKILL_GRAMMAR_VIOLATION, f"Invalid Section 1 row: {ln!r}")
        key, val = match.group(1), match.group(2)
        pat = _SEC1_FIELD_PATTERNS.get(key)
        if pat is None or key in values or pat.fullmatch(val) is None:
            raise WorkflowPolicyError(
                ERR_SKILL_GRAMMAR_VIOLATION, f"Invalid or duplicate Section 1 field {key!r}"
            )
        values[key] = val
    if set(values) != set(_SEC1_FIELD_PATTERNS):
        raise WorkflowPolicyError(
            ERR_SKILL_GRAMMAR_VIOLATION, "Section 1 missing required trust-pin fields"
        )
    return _validate_sec1_cross_fields(
        values,
        expected_workflow_id=expected_workflow_id,
        expected_plan_digest=expected_plan_digest,
        expected_semantics_version=expected_semantics_version,
        expected_source_provenance=expected_source_provenance,
        expected_plan_data_sha256=expected_plan_data_sha256,
    )


def _validate_sec2_block(body_lines: list[str], *, semantics_version: str) -> None:
    if semantics_version == _WAVE1_SEMANTICS:
        if (
            len(body_lines) != 2
            or _SEC2_V1_CAPS_RE.fullmatch(body_lines[0]) is None
            or _SEC2_V1_SHIP_RE.fullmatch(body_lines[1]) is None
        ):
            raise WorkflowPolicyError(
                ERR_SKILL_GRAMMAR_VIOLATION, "Section 2 violates Wave 1 closed structure"
            )
        return
    if (
        len(body_lines) < 3
        or _SEC2_V2_CAPS_RE.fullmatch(body_lines[0]) is None
        or _SEC2_V2_SCOUT_RE.fullmatch(body_lines[1]) is None
        or _SEC2_V2_PARALLEL_RE.fullmatch(body_lines[2]) is None
    ):
        raise WorkflowPolicyError(
            ERR_SKILL_GRAMMAR_VIOLATION, "Section 2 violates Wave 2 closed structure"
        )
    expected_tail = [] if body_lines[2].endswith("`none`.") else list(_SEC2_PARALLEL_SUBBULLETS)
    if body_lines[3:] != expected_tail:
        raise WorkflowPolicyError(
            ERR_SKILL_GRAMMAR_VIOLATION, "Section 2 parallel sub-bullets disagree with parallel_lanes"
        )


def _extract_sec3_rows(body_lines: list[str], *, semantics_version: str) -> tuple[list[str], re.Pattern[str]]:
    if semantics_version == _WAVE2_SEMANTICS:
        if body_lines[0] != _SEC3_HEADER_V2:
            raise WorkflowPolicyError(
                ERR_SKILL_GRAMMAR_VIOLATION, f"Invalid Wave 2 Section 3 header: {body_lines[0]!r}"
            )
        if len(body_lines) < 4 or body_lines[-2:] != list(_SEC3_POLICY_V2_BULLETS):
            raise WorkflowPolicyError(ERR_SKILL_GRAMMAR_VIOLATION, "Section 3 missing Wave 2 policy bullets")
        return body_lines[2:-2], _SEC3_V2_ROW_RE
    if body_lines[0] != _SEC3_HEADER_V1:
        raise WorkflowPolicyError(
            ERR_SKILL_GRAMMAR_VIOLATION, f"Invalid Wave 1 Section 3 header: {body_lines[0]!r}"
        )
    if body_lines[-1] != _SEC3_POLICY_V1_BULLET:
        raise WorkflowPolicyError(ERR_SKILL_GRAMMAR_VIOLATION, "Section 3 missing Wave 1 policy bullet")
    return body_lines[2:-1], _SEC3_V1_ROW_RE


def _validate_sec3_block(body_lines: list[str], *, semantics_version: str) -> None:
    if len(body_lines) < 3 or body_lines[1] != _SEC3_SEP:
        raise WorkflowPolicyError(ERR_SKILL_GRAMMAR_VIOLATION, "Section 3 missing table header/separator")
    rows, row_re = _extract_sec3_rows(body_lines, semantics_version=semantics_version)
    for ln in rows:
        if row_re.fullmatch(ln) is None:
            raise WorkflowPolicyError(ERR_SKILL_GRAMMAR_VIOLATION, f"Invalid Section 3 row: {ln!r}")


def _validate_sec4_block(body_lines: list[str]) -> None:
    if (
        len(body_lines) != 5
        or body_lines[0] != _SEC4_STATIC_LINES[0]
        or _SEC4_TIER_B_RE.fullmatch(body_lines[1]) is None
        or body_lines[2:] != list(_SEC4_STATIC_LINES[1:])
    ):
        raise WorkflowPolicyError(ERR_SKILL_GRAMMAR_VIOLATION, "Section 4 violates closed static template")


def _validate_sec5_block(body_lines: list[str]) -> None:
    if body_lines:
        raise WorkflowPolicyError(ERR_SKILL_GRAMMAR_VIOLATION, "Section 5 must not contain direct body lines")


def _validate_mermaid_block(mermaid_lines: list[str]) -> None:
    if not mermaid_lines or mermaid_lines[0] != _MERMAID_HEADER:
        raise WorkflowPolicyError(ERR_SKILL_GRAMMAR_VIOLATION, "Mermaid block missing flowchart TD header")
    verify_mermaid_line_grammar("\n".join(mermaid_lines))
    for ln in mermaid_lines[1:]:
        if (
            _MERMAID_STAGE_NODE_RE.fullmatch(ln) is None
            and _MERMAID_BRANCH_NODE_RE.fullmatch(ln) is None
            and _MERMAID_EDGE_RE.fullmatch(ln) is None
        ):
            raise WorkflowPolicyError(
                ERR_SKILL_GRAMMAR_VIOLATION,
                f"Mermaid line violates structured host-only grammar: {ln!r}",
            )


def _validate_sec5_1_block(body_lines: list[str]) -> None:
    if len(body_lines) < 3 or body_lines[0] != _SEC5_1_HEADER or body_lines[1] != _SEC5_1_SEP:
        raise WorkflowPolicyError(ERR_SKILL_GRAMMAR_VIOLATION, "Section 5.1 missing table header/separator")
    for ln in body_lines[2:]:
        if _SEC5_1_ROW_RE.fullmatch(ln) is None:
            raise WorkflowPolicyError(ERR_SKILL_GRAMMAR_VIOLATION, f"Invalid Section 5.1 row: {ln!r}")


def _validate_sec5_2_block(body_lines: list[str]) -> None:
    if len(body_lines) < 2 or body_lines[0] != _SEC5_2_HEADER or body_lines[1] != _SEC5_2_SEP:
        raise WorkflowPolicyError(ERR_SKILL_GRAMMAR_VIOLATION, "Section 5.2 missing table header/separator")
    for ln in body_lines[2:]:
        if _SEC5_2_ROW_RE.fullmatch(ln) is None:
            raise WorkflowPolicyError(ERR_SKILL_GRAMMAR_VIOLATION, f"Invalid Section 5.2 row: {ln!r}")


def _validate_sec5_3_block(body_lines: list[str]) -> None:
    if len(body_lines) < 3 or body_lines[0] != _MERMAID_OPEN or body_lines[-1] != _MERMAID_CLOSE:
        raise WorkflowPolicyError(ERR_SKILL_GRAMMAR_VIOLATION, "Section 5.3 must be a single closed mermaid fence")
    _validate_mermaid_block(body_lines[1:-1])


def _validate_sec6_block(body_lines: list[str]) -> None:
    if body_lines != list(_SEC6_STATIC_LINES):
        raise WorkflowPolicyError(ERR_SKILL_GRAMMAR_VIOLATION, "Section 6 violates closed static template")


_SECTION_BLOCK_VALIDATORS: dict[str, Any] = {
    _SEC4_HEADING: _validate_sec4_block,
    _SEC5_HEADING: _validate_sec5_block,
    _SEC5_1_HEADING: _validate_sec5_1_block,
    _SEC5_2_HEADING: _validate_sec5_2_block,
    _SEC5_3_HEADING: _validate_sec5_3_block,
    _SEC6_HEADING: _validate_sec6_block,
}

_ALLOWED_HEADINGS: frozenset[str] = frozenset(
    {
        _SEC1_HEADING,
        _SEC2_HEADING,
        _SEC3_HEADING,
        _SEC4_HEADING,
        _SEC5_HEADING,
        _SEC5_1_HEADING,
        _SEC5_2_HEADING,
        _SEC5_3_HEADING,
        _SEC6_HEADING,
    }
)


def _split_body_sections(lines: list[str]) -> list[tuple[str, list[str]]]:
    sections: list[tuple[str, list[str]]] = []
    current_lines: list[str] | None = None
    for ln in lines[11:]:
        if not ln:
            continue
        if ln in _ALLOWED_HEADINGS:
            current_lines = []
            sections.append((ln, current_lines))
        else:
            if current_lines is None:
                raise WorkflowPolicyError(
                    ERR_SKILL_GRAMMAR_VIOLATION, f"Unexpected body line before Section 1: {ln!r}"
                )
            current_lines.append(ln)
    return sections


def _expected_section_headings(
    *,
    expect_route_pool_guidance: bool,
    expect_inbox_separation_guidance: bool,
    expect_mermaid_fence: bool,
    expect_oc_ui_guidance: bool,
) -> list[str]:
    expected = [_SEC1_HEADING, _SEC2_HEADING]
    if expect_route_pool_guidance:
        expected.append(_SEC3_HEADING)
    if expect_inbox_separation_guidance:
        expected.append(_SEC4_HEADING)
    expected.extend([_SEC5_HEADING, _SEC5_1_HEADING, _SEC5_2_HEADING])
    if expect_mermaid_fence:
        expected.append(_SEC5_3_HEADING)
    if expect_oc_ui_guidance:
        expected.append(_SEC6_HEADING)
    return expected


def _walk_and_validate_body(
    lines: list[str],
    *,
    expected_workflow_id: str,
    expected_plan_digest: str,
    expected_semantics_version: str | None,
    expected_source_provenance: str | None,
    expected_plan_data_sha256: str | None,
    expect_mermaid_fence: bool,
    options: SkillRenderOptions | None,
) -> None:
    sections = _split_body_sections(lines)
    expected = _expected_section_headings(
        expect_route_pool_guidance=True if options is None else options.include_route_pool_guidance,
        expect_inbox_separation_guidance=(
            True if options is None else options.include_inbox_separation_guidance
        ),
        expect_mermaid_fence=expect_mermaid_fence,
        expect_oc_ui_guidance=True if options is None else options.include_oc_ui_guidance,
    )
    if [heading for heading, _ in sections] != expected:
        raise WorkflowPolicyError(
            ERR_SKILL_GRAMMAR_VIOLATION,
            "Compiled SKILL.md section headings are missing, duplicated, or out of order",
        )
    _, sec1_lines = sections[0]
    semantics_version = _validate_sec1_block(
        sec1_lines,
        expected_workflow_id=expected_workflow_id,
        expected_plan_digest=expected_plan_digest,
        expected_semantics_version=expected_semantics_version,
        expected_source_provenance=expected_source_provenance,
        expected_plan_data_sha256=expected_plan_data_sha256,
    )
    for heading, body_lines in sections[1:]:
        if heading == _SEC2_HEADING:
            _validate_sec2_block(body_lines, semantics_version=semantics_version)
        elif heading == _SEC3_HEADING:
            _validate_sec3_block(body_lines, semantics_version=semantics_version)
        else:
            _SECTION_BLOCK_VALIDATORS[heading](body_lines)


def verify_compiled_skill_invariants(
    skill_bytes: bytes,
    *,
    expected_workflow_id: str,
    expected_plan_digest: str,
    expect_mermaid_fence: bool = True,
    expected_canonical_bytes: bytes | None = None,
    expected_semantics_version: str | None = None,
    expected_source_provenance: str | None = None,
    expected_plan_data_sha256: str | None = None,
    options: SkillRenderOptions | None = None,
    max_bytes: int = MAX_COMPILED_SKILL_BYTES,
    max_lines: int = MAX_COMPILED_SKILL_LINES,
) -> None:
    """Post-compile fail-closed closed-grammar line validator + exact canonical rerender checker."""
    validate_hex_sha256(expected_plan_digest, label="expected_plan_digest")
    require_strict_int(max_bytes, label="max_bytes", min_value=1)
    require_strict_int(max_lines, label="max_lines", min_value=8)
    if type(skill_bytes) is not bytes or not skill_bytes:
        raise WorkflowPolicyError(ERR_SKILL_INVARIANT_VIOLATION, "skill_bytes must be non-empty bytes")
    if len(skill_bytes) > max_bytes:
        raise WorkflowPolicyError(
            ERR_SKILL_SIZE_LIMIT_EXCEEDED,
            f"Compiled SKILL.md size {len(skill_bytes)} exceeds {max_bytes} bytes",
        )
    if skill_bytes.startswith(b"\xef\xbb\xbf") or b"\r" in skill_bytes or not skill_bytes.endswith(b"\n"):
        raise WorkflowPolicyError(
            ERR_SKILL_INVARIANT_VIOLATION, "Compiled SKILL.md must be LF-only UTF-8 without BOM"
        )
    try:
        text = skill_bytes.decode(_UTF8)
        check_no_control_or_bidi(text, label="compiled_skill", allow_newlines=True)
    except (UnicodeDecodeError, WorkflowSchemaError) as exc:
        raise WorkflowPolicyError(ERR_SKILL_INVARIANT_VIOLATION, str(exc)) from exc

    lines = text.splitlines()
    if len(lines) > max_lines:
        raise WorkflowPolicyError(
            ERR_SKILL_LINE_LIMIT_EXCEEDED,
            f"Compiled SKILL.md line count {len(lines)} exceeds {max_lines}",
        )
    if "~~~" in text or _HTML_TAG_RE.search(text) is not None or _ACTIVE_URI_RE.search(text) is not None:
        raise WorkflowPolicyError(
            ERR_SKILL_INVARIANT_VIOLATION, "Compiled SKILL.md contains forbidden fence, HTML, or URI"
        )
    if "authored_inert:" in text:
        raise WorkflowPolicyError(
            ERR_SKILL_INVARIANT_VIOLATION, "Compiled SKILL.md must not contain authored_inert prose"
        )
    _validate_frontmatter_and_banner(
        lines,
        expected_workflow_id=expected_workflow_id,
        expected_plan_digest=expected_plan_digest,
    )
    _walk_and_validate_body(
        lines,
        expected_workflow_id=expected_workflow_id,
        expected_plan_digest=expected_plan_digest,
        expected_semantics_version=expected_semantics_version,
        expected_source_provenance=expected_source_provenance,
        expected_plan_data_sha256=expected_plan_data_sha256,
        expect_mermaid_fence=expect_mermaid_fence,
        options=options,
    )

    if expected_canonical_bytes is not None:
        if type(expected_canonical_bytes) is not bytes or not hmac.compare_digest(
            skill_bytes, expected_canonical_bytes
        ):
            raise WorkflowPolicyError(
                ERR_SKILL_CANONICAL_MISMATCH,
                "Compiled SKILL.md bytes do not match exact canonical rerender",
            )


def compile_workflow_skill(
    plan: CompiledWave2StatechartPlan | CompiledWorkflowPlan,
    *,
    source_provenance: SkillSourceProvenance,
    options: SkillRenderOptions | None = None,
    catalog: StageRouteCatalogPort | None = None,
) -> CompiledWorkflowSkill:
    """Pure, deterministic, side-effect-free host compiler producing :ro SKILL.md + plan-data.json."""
    active_opts = SkillRenderOptions() if options is None else options
    if not isinstance(active_opts, SkillRenderOptions):
        raise WorkflowSchemaError("INVALID_RENDER_OPTIONS", "options must be SkillRenderOptions")

    plan_data_bytes, plan_data_sha256 = build_plan_data_artifact(
        plan, source_provenance=source_provenance, catalog=catalog
    )
    provenance = validate_skill_source_provenance(plan.workflow_id, source_provenance)
    skill_slug = derive_workflow_skill_slug(plan.workflow_id)
    view = render_workflow_view(plan)

    sections: list[list[str]] = [
        [
            _FRONTMATTER_DELIM,
            f'name: "{skill_slug}"',
            f'description: "Host-compiled workflow contract for {plan.workflow_id}"',
            f'workflow_id: "{plan.workflow_id}"',
            f'workflow_plan_digest: "{plan.workflow_plan_digest}"',
            f'compiler_version: "{SKILL_COMPILER_VERSION}"',
            _FRONTMATTER_DELIM,
        ],
        [f"{_H1_PREFIX}{plan.workflow_id}`"],
        [_BANNER_LINE],
        _render_section1(plan, source_provenance=provenance, plan_data_sha256=plan_data_sha256),
        (
            _render_section2_v2(plan)
            if isinstance(plan, CompiledWave2StatechartPlan)
            else _render_section2_v1(plan)
        ),
    ]
    if active_opts.include_route_pool_guidance:
        sections.append(_render_section3(plan, view))
    if active_opts.include_inbox_separation_guidance:
        sections.append(_render_section4(plan))
    sections.append(_render_section5(plan, view, include_mermaid=active_opts.include_mermaid_diagram))
    if active_opts.include_oc_ui_guidance:
        sections.append(_render_section6())

    rendered_text = "\n\n".join("\n".join(sec) for sec in sections) + "\n"
    skill_bytes = rendered_text.encode(_UTF8)
    verify_compiled_skill_invariants(
        skill_bytes,
        expected_workflow_id=plan.workflow_id,
        expected_plan_digest=plan.workflow_plan_digest,
        expect_mermaid_fence=active_opts.include_mermaid_diagram,
        expected_canonical_bytes=skill_bytes,
        expected_semantics_version=plan.semantics_version,
        expected_source_provenance=provenance,
        expected_plan_data_sha256=plan_data_sha256,
        options=active_opts,
        max_bytes=active_opts.max_bytes,
        max_lines=active_opts.max_lines,
    )
    skill_sha256 = hashlib.sha256(skill_bytes).hexdigest()
    staging_dirname = (
        f"{WORKFLOW_SKILL_DIR_PREFIX}{plan.workflow_plan_digest}-{skill_sha256[:16]}"
        if isinstance(plan, CompiledWave2StatechartPlan)
        else f"{WORKFLOW_SKILL_DIR_PREFIX}{plan.workflow_plan_digest}"
    )
    skill_domain_digest = domain_sha256(
        SKILL_DIGEST_DOMAIN,
        {
            "canonical_options": active_opts.is_canonical_default,
            "compiler_version": SKILL_COMPILER_VERSION,
            _K_PLAN_DATA_SHA256: plan_data_sha256,
            _K_PLAN_DIGEST: plan.workflow_plan_digest,
            _K_SKILL_SHA256: skill_sha256,
            _K_SOURCE_PROVENANCE: provenance,
        },
    )
    approval_binding_digest = compute_skill_approval_binding_digest(
        plan_digest=plan.workflow_plan_digest,
        skill_sha256=skill_sha256,
        skill_compiler_version=SKILL_COMPILER_VERSION,
        source_provenance=provenance,
    )
    return CompiledWorkflowSkill(
        workflow_id=plan.workflow_id,
        workflow_rev=plan.workflow_rev,
        semantics_version=plan.semantics_version,
        skill_slug=skill_slug,
        staging_dirname=staging_dirname,
        compiler_version=SKILL_COMPILER_VERSION,
        source_provenance=provenance,
        canonical_options=active_opts.is_canonical_default,
        plan_digest=plan.workflow_plan_digest,
        skill_bytes=skill_bytes,
        skill_sha256=skill_sha256,
        skill_domain_digest=skill_domain_digest,
        approval_binding_digest=approval_binding_digest,
        plan_data_bytes=plan_data_bytes,
        plan_data_sha256=plan_data_sha256,
        line_count=len(rendered_text.splitlines()),
        byte_length=len(skill_bytes),
    )
