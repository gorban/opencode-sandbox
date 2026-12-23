# PRD N Wave 2C — Gate 1 Design & Security Walkthrough

- **Status:** Gate 1 design review (precedes Wave 2C implementation PR)
- **Parent PRDs:** [prd_n.md](../../prd_n.md), [prd_n1.md](../../prd_n1.md), [prd_n3.md](../../prd_n3.md)
- **Predecessors (merged on `main`):**
  - Wave 1A–1C (`#118`, `#126`, `#215`) — `oc_workflow/` Wave 1 statechart kernel, `builtin/prd-delivery-pipeline`, hardened probe, Human Inbox, and Option A batched restart controller.
  - Wave 1D (`#242`, [WAVE1D_GATE1_WALKTHROUGH.md](WAVE1D_GATE1_WALKTHROUGH.md)) — `oc_controller.py` `format_version = 2` covered bodies, DP-47 `CLOCK_BOOTTIME` dual-clock expiry, and `ControllerWorkflowLeasePort`.
  - Wave 2A (`#251`, `80162757`, [WAVE2A_GATE1_WALKTHROUGH.md](WAVE2A_GATE1_WALKTHROUGH.md)) — observe-only supervision runtime, coupled `(route_id, reasoning_effort)` pools, and host metrics plane.
  - Wave 2B (`#263`, `44c60666`, [WAVE2B_GATE1_WALKTHROUGH.md](WAVE2B_GATE1_WALKTHROUGH.md)) — production `oc_controller.py` supervision covered bodies, `ControllerWorkflowLeasePort` supervision wiring, anti-forgery Tier-A display binding, and supervision runtime hardening.

---

## 1. Scope & Untouched Seams

### 1.1 Wave 2C deliverables

Wave 2C completes the remaining Wave 2 `prd_n1.md` backend items inside `oc_workflow/` and `oc_controller.py` while keeping every Wave 1 (`semantics_version = "wave1-statechart-v1"`) and Wave 2 supervision (`"wave2-supervision-v1"`) contract 100% backward-compatible:

1. **Typed stage input/output contracts & default-deny provenance bindings (`oc_workflow/schema.py`, `oc_workflow/plan.py`, `oc_workflow/engine.py`):**
   - Introduce `semantics_version = "wave2-statechart-v1"` for statecharts declaring typed stage contracts, explicit inter-stage bindings, `scout_lane`, `parallel_lanes`, or coupled stage/subagent route pools (Wave 1 TOML files continue compiling unchanged as `"wave1-statechart-v1"`).
   - Enforce closed value types (`str`, `int`, `bool`, `enum`, `sha256`, `ref_id`), explicit byte/range bounds (`max_bytes <= 4096`), non-upgradeable origin-and-chooser provenance tags (`host_verified`, `operator_input`, `authored_inert`, `worker_derived`), loop/retry output-epoch invalidation, and a strict 4-column default-deny recipient matrix.
   - Commit every stage contract and binding into `stage_contracts_digest` and `workflow_plan_digest`, and emit a `workflow_stage_contract_changed` security delta trigger whenever any contract, binding source, recipient, or provenance constraint changes between plans.
2. **Host-generated workflow diagram & stage/binding tables (`oc_workflow/diagram.py`):**
   - Implement Option A (TOML as the single stored source of truth) with pure deterministic `render_workflow_view(plan)` generating structured stage/binding/pool tables and a Mermaid `flowchart TD` diagram directly from the compiled plan.
   - Enforce a strict printable-ASCII character allowlist inside double-quoted Mermaid labels, a closed 3-production host line grammar, authored text placed strictly last after `authored_inert: `, zero `%%` or HTML sequences anywhere in the output, and fail-closed refusal above the `32768`-byte ceiling (never truncating stages).
3. **Read-only `scout_lane`, bounded `parallel_lanes` with isolated worktrees + deterministic merge, coupled stage/subagent route pools & full built-in delivery pipeline (`oc_workflow/schema.py`, `oc_workflow/plan.py`, `oc_workflow/engine.py`, `oc_workflow/builtin_pipeline.py`):**
   - Add `scout_lane` (strictly read-only research lane enforced via `:ro` base-ref mount, zero push credentials, and `network_egress = "none"`) and `parallel_lanes` (bounded fan-out of `2..4` named branches, one isolated git worktree per branch, deterministic host-run fail-closed merge producing an immutable `host_verified` `(merged_commit_sha, merged_tree_oid)` before `verify` and `human_gate_async`, `fail_fast` sibling fencing, and run-wide cumulative cap enforcement).
   - Support coupled `(route_id, reasoning_effort, max_reasoning_effort)` route pools on non-deterministic stages (`ship_lane`, `scout_lane`, `parallel_lanes` branches) and host-brokered per-stage `subagent_pools` (with explicit `max_subagent_spawns` counted against `lane_caps.max_spawns` and worker lane reservations), using host-only quota-aware selection (`selection_policy = "host_auto_fallback"` — the only settled Wave 2C mode; `orchestrator_pick_from_pool` remains `(decision needed)` in [prd_n1.md](../../prd_n1.md) and is rejected fail-closed in Wave 2C), mandatory `QuotaLedger` reservation + settlement on live routes, stage-bound slot verification, catalog egress/cost digest pinning, and durable `workflow.route_selected` event logging.
   - Ship `builtin/prd-delivery-pipeline-v2` exercising `scout_lane -> parallel_lanes(implement, test_author) -> deterministic_merge -> verify -> human_gate_async` while keeping Wave 1 `builtin/prd-delivery-pipeline` intact.
4. **Host-authoritative Workflow Queue, Closed Worker Registry, Per-Worker Concurrency Limits & Blocker Annotations (`oc_workflow/store.py`, `oc_workflow/queue.py`):**
   - Add backward-compatible SQLite STRICT tables (`workflow_run_queue`, `workflow_worker_concurrency_limits`, `workflow_worker_reservations`) via additive migration in `oc_workflow/store.py`.
   - Restrict `worker_target` to a closed host-configured set (`"workstation"` plus `Role.OPERATOR`-registered `prd_m2` RFC-1123 remote workers), enforce single-formula active-run and reserved-lane ceilings across both queued dispatches and direct starts, release reservations on all four terminal statuses (`completed | failed | cancelled | revoked`), and cap `-o` queue priority (`<= 100`) and queue share (`<= 64/128`).
   - Support structured blocker annotations (`WorkflowBlocker`) recording `created_by` and `created_by_role` plus explicit `external_system` / `external_key` placeholders for future Jira/GitHub/Linear integration; any entry with `>= 1` unresolved blocker is strictly `status = "blocked"` with `can_approve_and_start = False`, fails closed (`WORKFLOW_QUEUE_ENTRY_BLOCKED`) on promotion, dispatch, or direct `start_run` for that `instance_name`, and forbids `-o` from resolving operator-placed or `external_ref` blockers.
5. **`oc_controller.py` & `ControllerWorkflowLeasePort` support for `semantics_version = "wave2-statechart-v1"`:**
   - Extend `oc_controller._validate_run_lease_body` to admit `"wave2-statechart-v1"` via a closed **25-key** schema (the 20 Wave 1 keys + `route_pools_digest` + `stage_contracts_digest` + `worker_target` + `display_summary` + `display_summary_sha256`), applying full Wave 2B anti-forgery display binding and ASCII-only cross-checking.
   - Extend `_validate_resume_entry` to dispatch explicitly on `entry["semantics_version"]` for the 18-key resume schema so `"wave2-supervision-v1"` keeps all supervision-only invariants while `"wave2-statechart-v1"` enforces `_WAVE2_STATECHART_ALLOWED_EFFECTS` (and rejects supervision effects).
   - Reject `"wave2-statechart-v1"` on `mint_auto_observer_lease` (statechart runs always require operator approval), enforce `OperatorDisplayConfirmation` parity for `display_summary_sha256`, `route_pools_digest`, `stage_contracts_digest`, and `worker_target` on `mint_operator_lease`, and directly check all four fields in `make_engine_admit_fn` and `_reconciled_grant_matches_pending_request`.
   - Maintain **100% statement and branch coverage** across all 24 `oc_workflow/` files (adding `diagram.py` and `queue.py` and registering new test suites in `tools/ci/core_coverage.py`) and **100% of all new/modified statements and branches in `oc_controller.py`**.

### 1.2 Explicit non-goals & untouched seams

- **Untouched host/provider/UI files:** `oc-sandbox`, `oc-bridge.py`, `oc_claude/`, `oc_openai/`, `oc_google/`, `oc_providers/`, `oc_orchestrator/`, and `apps/dashboard/` are **not** modified in Wave 2C.
- **No external Jira/GitHub API polling yet:** Blocker annotations carry closed structured `external_system` / `external_key` fields so the queue schema and UI projection account for blocked-by semantics now; live external tracker sync stays deferred until external integration lanes land.
- **No `-o` or worker-direct route picking in Wave 2C:** Host selection (`host_auto_fallback`) is the only settled and active pool selection mode in Wave 2C. Allowing `-o` to pick from a pinned pool (`orchestrator_pick_from_pool`) remains `(decision needed)` in [prd_n1.md](../../prd_n1.md) and is rejected fail-closed until the operator chooses it. Sandboxed workers never directly select routes or spawn unbounded subagents; all subagent spawns are strictly host-brokered and capped against `max_subagent_spawns`, `lane_caps.max_spawns`, and worker lane reservations.
- **No authored deterministic code execution:** Wave 2C adds typed stage contracts and bindings over closed built-in host actions only. Authored deterministic step runtimes remain Wave 3 (gated by their own spike and operator decision in [prd_n1.md](../../prd_n1.md#authored-deterministic-steps-roadmap-not-a-foundation)).
- **No live `nudge_bounded` or `CalibrationReplayGrant` yet:** Live nudging, orchestrator incident-dossier wakes, and calibration replay remain Wave 3A ([prd_n2.md](../../prd_n2.md)).

---

## 2. Typed Stage Contracts & Default-Deny Provenance Bindings

### 2.1 Value types, bounds & origin-and-chooser provenance

Every stage in a `"wave2-statechart-v1"` workflow may declare closed `inputs` and `outputs` schemas plus explicit `bindings` mapping each declared input key to a single typed source:

- **Closed `value_type` enum:** `"str"`, `"int"`, `"bool"`, `"enum"`, `"sha256"`, `"ref_id"`.
  - `"str"`: UTF-8 byte cap `1 <= max_bytes <= 4096` (required), validated pre-UTF-8 with `check_no_control_or_bidi(..., allow_newlines=True)` so lone surrogates fail closed as `WorkflowSchemaError` / `WorkflowPolicyError`.
  - `"int"`: strict `int` (not `bool`), bounded to JS/JSON-safe range `-(2**53 - 1) <= value <= (2**53 - 1)` with optional tighter `min_value` / `max_value` bounds.
  - `"bool"`: strict `bool`.
  - `"enum"`: closed non-empty tuple of `<= 32` opaque string literals (`validate_opaque_id`).
  - `"sha256"`: strict 64-hex lowercase SHA-256.
  - `"ref_id"`: strict `_OPAQUE_ID` (`<= 128` ASCII chars).
- **Non-upgradeable provenance assigned by who chose the bytes (not merely the emitting stage):**
  - `host_verified`: assigned **exclusively** to closed non-string types (`bool`, `enum`, `int`, `sha256`, `ref_id`) whose value is computed or validated directly by host code:
    - Host-validated scalar run parameters: `run_inputs.instance_name`, `run_inputs.repo_id`, `run_inputs.base_commit_sha`.
    - Host-computed deterministic outputs: `verify` scalar verdict (`enum`), `exit_code` (`int`), host-computed `merged_commit_sha` / `merged_tree_oid` / `verify_digest` (`sha256`).
    - Host-computed human gate receipt pins: decision (`enum`), `expected_commit_sha` / `expected_tree_oid` / `expected_base_commit_sha` / `expected_verify_digest` / `expected_artifact_digest` (`sha256`), `expected_lane_seq` (`int`).
    - **Hard rule:** A `"str"` output of a `deterministic` stage that read a worker-written workspace (e.g., failure excerpt, file path, stdout/stderr summary) is **never** `host_verified` — the compiler assigns it `worker_derived` unconditionally.
  - `operator_input`: assigned to free-text authored by `Role.OPERATOR` at run submission or gate resolution (`run_inputs.task_title` and `run_inputs.task_brief_md` when `requested_by_role == "operator"`, and operator `human_gate_async` reviewer notes). When `requested_by_role == "orchestrator"`, `run_inputs.task_title` and `run_inputs.task_brief_md` are strictly downgraded at runtime and compile-time worst-case analysis to `worker_derived` (because `-o` reads worker output).
  - `authored_inert`: static literals declared in workflow TOML; rendered strictly as inert text and never expanded as templates or commands.
  - `worker_derived`: assigned to **every** output of any LLM stage (`ship_lane`, `scout_lane`, or `parallel_lanes` branch), every `"str"` output of a `deterministic` stage inspecting a worker-written workspace, and any `run_inputs.task_title` / `run_inputs.task_brief_md` supplied by `Role.ORCHESTRATOR`. Provenance can never be upgraded.
- **Binding source grammar & loop output-epoch invalidation:**
  - `run_inputs.<key>` (closed 5-field run parameters: `instance_name`, `repo_id`, `base_commit_sha` -> `host_verified`; `task_title`, `task_brief_md` -> `operator_input` when `requested_by_role == "operator"`, downgraded to `worker_derived` whenever `requested_by_role == "orchestrator"` or `owner_role == "orchestrator"`). Because both `operator_input` and `worker_derived` are forbidden in `deterministic` profiles, `human_gate_async` pins, `[templates]`, and transition `when` guards, compile-time recipient checking forbids `run_inputs.task_title` / `task_brief_md` on all four of those surfaces regardless of requester role, and runtime `resolve_stage_bindings` applies 128-bit random-nonce `<oc-untrusted-data>` framing whenever the live provenance is `worker_derived`.
  - `stages.<stage_id>.<output_key>` (must reference a producer stage strictly upstream of the consumer with no path from consumer back to producer, whose declared `outputs.<output_key>` matches `value_type`, `max_bytes <= consumer.max_bytes`, integer bounds within consumer bounds, and enum subset).
  - `parallel.<stage_id>.<branch_id>.<output_key>` (explicit branch output from a strictly upstream `parallel_lanes` stage; provenance = `worker_derived`; host merge outputs use `stages.<parallel_stage_id>.merged_commit_sha` and `stages.<parallel_stage_id>.merged_tree_oid`, tagged `host_verified`).
  - **Loop / retry output-epoch semantics:** Recorded stage outputs in SQLite are keyed by `(run_id, lane_key, stage_id, stage_attempt_epoch)`. Whenever a stage is re-entered on retry or loop transition, all outputs from downstream stages of the superseded attempt epoch are atomically invalidated in SQLite before the re-entered stage begins, and `resolve_stage_bindings(...)` fails closed (`MISSING_UPSTREAM_STAGE_OUTPUT`) if a referenced upstream output does not exist in the current active epoch.

### 2.2 Default-deny recipient matrix

Compile-time validation in `compile_workflow_plan()` rejects any binding or transition guard violating this matrix with `WorkflowPolicyError("DISALLOWED_BINDING_RECIPIENT", ...)` or `WorkflowPolicyError("DISALLOWED_TRANSITION_PROVENANCE", ...)`:

| Recipient Surface | `host_verified` | `operator_input` | `authored_inert` | `worker_derived` |
|---|---|---|---|---|
| `ship_lane` / `scout_lane` / `parallel_lanes` branch prompt inputs | Allowed (typed scalar) | Allowed (labelled `[operator_input]`, byte-capped) | Allowed (inert text) | Allowed **only** wrapped in 128-bit random-nonce `<oc-untrusted-data nonce="...">` breakout-escaped framing |
| `deterministic` (`run_safe_verify`) argv / verify profile | Allowed **only** for allowlisted scalar pins (`repo_id`, `base_commit_sha`, `merged_commit_sha`, `merged_tree_oid`) | **Forbidden** | **Forbidden** (`verify_profile` must come from `VERIFY_PROFILE_ALLOWLIST`) | **Forbidden** (fails closed at compile time) |
| `human_gate_async` pin fields (`expected_repo_id`, `expected_base_commit_sha`, `expected_commit_sha`, `expected_tree_oid`, `expected_verify_digest`, `expected_artifact_digest`, `expected_lane_seq`) | Allowed (strictly required) | **Forbidden** | **Forbidden** | **Forbidden** |
| `human_gate_async` inert evidence fields | Allowed | Allowed (labelled `[operator_input]`, `<= 4096` bytes, control/bidi-clean) | Allowed (labelled `[authored_inert]`) | Allowed **only** as byte-capped (`<= 4096` bytes), pre-UTF-8 `check_no_control_or_bidi`-clean, `[worker_derived]` provenance-labelled inert text (never populates pins or card headers) |
| `[templates]` / nudge text / Tier-A approval card host lines | Allowed only for host-validated scalars | **Forbidden** | Allowed only as static host template / final JSON-quoted authored line | **Forbidden** (fails closed at compile time) |
| Statechart transition `when` guards | Allowed | **Forbidden** | **Forbidden** | **Forbidden** (`DISALLOWED_TRANSITION_PROVENANCE` — worker output can never route around `verify` or `human_gate_async`) |

### 2.3 Plan digest pinning, security delta triggers & runtime fence

- `stage_contracts_digest = domain_sha256("oc-workflow:stage-contracts:v1:", canonical_contracts_and_bindings)` is computed at compile time and included inside `workflow_plan_digest` AND in the 25-key `oc_controller.py` Tier-A covered body.
- `compute_workflow_security_delta(old_plan, new_plan)` emits `"workflow_stage_contract_changed"` whenever `old_plan.stage_contracts_digest != new_plan.stage_contracts_digest` and `"workflow_route_pool_changed"` whenever `old_plan.route_pools_digest != new_plan.route_pools_digest`.
- At runtime in `WorkflowEngine`, `resolve_stage_bindings(...)` re-verifies every bound value against the approved plan's pinned schema (`value_type`, bounds, provenance, current attempt epoch) before staging inputs for a stage; any undeclared binding key, type/bound violation, stale epoch, or attempted provenance upgrade raises `WorkflowPolicyError("BINDING_CONTRACT_VIOLATION", ...)` fail-closed.

---

## 3. Host-Generated Workflow Diagram & Stage/Binding Tables (`oc_workflow/diagram.py`)

Per the operator's decision for **Option A (TOML as the single stored authoring form)**, `oc_workflow/diagram.py` provides pure side-effect-free `render_workflow_view(plan)` returning a frozen `WorkflowRenderedView`:

- `stages_table`: deterministic tuple of structured stage rows `(stage_id, kind, autonomy_effects, route_pool_summary, inputs, outputs, transitions)`.
- `bindings_table`: deterministic tuple of structured binding rows `(consumer_stage, input_key, source_ref, value_type, provenance, max_bytes, nonce_framed)`.
- `pools_table`: deterministic tuple of coupled route-pool rows `(slot_id, stage_id, selection_policy, entries)`.
- `mermaid_flowchart`: deterministic host-generated `flowchart TD` string enforcing:
  - **Closed 3-production host line grammar** (verified by a dedicated parser/grammar test):
    1. Line 1: exact literal `flowchart TD`
    2. Node lines: `  <node_id>["<host_section>"]` or `  <node_id>["<host_section> / authored_inert: <sanitized_authored>"]` where `<node_id>` matches `^s\d+(?:_b\d+)?$` (host-assigned sequential IDs — never raw authored identifiers).
    3. Edge lines: `  <src_node_id> -->|<edge_label>| <dst_node_id>` where `<edge_label>` is a closed host-owned transition outcome token (`^[a-z0-9_]+$`).
    - Zero `click`, `href`, `style`, `classDef`, `linkStyle`, `subgraph`, or `%%` directives anywhere in the output.
  - **Strict printable-ASCII allowlist for all label text (no denylist gaps):**
    - Pre-UTF-8 `check_no_control_or_bidi` validation rejects lone surrogates, C0/C1 control chars, and bidi overrides.
    - Every authored label segment is capped to `<= 96` UTF-8 bytes and scrubbed through a strict printable-ASCII allowlist `^[A-Za-z0-9 ._/+,-]*$` (explicitly stripping/replacing `"`, `'`, `\`, `&`, `#`, `;`, `:`, `|`, `@`, `<`, `>`, `[`, `]`, `(`, `)`, `{`, `}`, `%`, `` ` ``, `$`, and non-ASCII characters). Because neither `%`, `<`, `>`, `&`, `#`, `\`, nor `:` can appear in any authored segment, `%%` directives, HTML/entity decoding, backslash quote breakouts, and `:::` class attachments are structurally impossible.
    - Host-derived metadata (`stage_id`, `kind`, `effects`, `pool_slot`) ALWAYS appears first; authored text appears strictly last after the literal `authored_inert: ` separator so authored text can never impersonate a leading host badge.
  - **Renderer security contract:** Consumers MUST render with Mermaid `securityLevel: "strict"` and `htmlLabels: false` (no HTML tags are ever emitted by `diagram.py`).
  - **Fail-closed size ceiling:** If the rendered Mermaid flowchart exceeds `32768` UTF-8 bytes, `render_workflow_view(plan)` raises `WorkflowPolicyError("DIAGRAM_SIZE_LIMIT_EXCEEDED", ...)` rather than silently truncating trailing stages.

---

## 4. `scout_lane`, `parallel_lanes` & Coupled Stage/Subagent Route Pools

### 4.1 Read-only `scout_lane`

- Declared with `kind = "scout_lane"` in `workflow@1`.
- **Enforcement (not just a manifest flag):**
  - Compiled with `allow_workspace_write = False` and reachable effects strictly subset of `{"acquire_lane_lease", "spawn_scout_lane", "read_metrics", "update_health_projection"}` (never `spawn_lane`, never workspace mutation, never git commit/push, never `post_human_gate`).
  - At runtime, the lane launcher receives an immutable `LaneLaunchSpec(read_only_workspace=True, allow_git_push=False, network_egress="none")` enforced via a `:ro` bind mount of the pinned base commit worktree, zero push credentials, and `network_egress = "none"` (no outbound network; model traffic stays strictly host-brokered).
  - All `scout_lane` outputs are strictly tagged `worker_derived` and bounded by declared `outputs` contract.

### 4.2 Bounded `parallel_lanes` fan-out, worktree isolation & deterministic merge

- Declared with `kind = "parallel_lanes"` containing `2..4` named branches (`branches = [...]`, each a valid `ship_lane` or `scout_lane` definition with unique `branch_id`).
- `join_policy`: `"all_succeeded"` (default) or `"fail_fast"`.

#### 4.2.1 Workspace/worktree isolation & deterministic merge model
- **One isolated worktree per branch:** Every branch in `parallel_lanes` executes in its own isolated git worktree (`worktree/<run_id>/<stage_id>/<branch_id>`) checked out from the exact pinned `base_commit_sha`, on its own sandbox incarnation (`branch_sandbox_addr`, `branch_incarnation_id`), holding its own exclusive `workflow_lane_leases` row. Concurrent branches **never** share a mutable workspace.
- **Read-only vs. mutating branches:** `scout_lane` branches run `:ro` (see §4.1) and contribute zero filesystem mutations. For mutating `ship_lane` branches (`implement`, `test_author`, etc.):
  - Under `fail_fast`, the first branch failure immediately fences and cancels all running sibling branches (revoking their `workflow_lane_leases`, discarding their isolated worktrees, and ignoring any late outputs) and routes to `on_failure`. A cancelled branch contributes **nothing** to the merged tree.
  - Once all required branches succeed, the host executes a **deterministic, fail-closed merge** across all mutating branches in strictly sorted `branch_id` order (`git merge-tree --write-tree` / throwaway `safe_run` container with 3-way merge against `base_commit_sha`, zero hooks, zero untracked carryover):
    - Any merge conflict, overlapping incompatible edit, symlink escape, or non-zero exit fails closed (`PARALLEL_BRANCH_MERGE_CONFLICT`), discards the tentative merge, and routes to `on_failure`.
    - On clean merge, the host computes and records one immutable `(merged_commit_sha, merged_tree_oid)` tagged `host_verified` in the stage output record.
  - **What `verify` checks and `human_gate_async` pins:** Downstream `verify` (`deterministic` `safe_run`) runs strictly against that exact `host_verified` `(merged_commit_sha, merged_tree_oid)`, and downstream `human_gate_async` pins `expected_base_commit_sha = base_commit_sha`, `expected_commit_sha = merged_commit_sha`, `expected_tree_oid = merged_tree_oid`, and `expected_verify_digest` (all `host_verified`).

#### 4.2.2 Run-wide cap invariants
- Every branch declares `max_turns >= 1`, and at compile time `sum(branch.max_turns) <= limits.max_turns_per_run`, `len(branches) <= limits.max_spawns_per_run`, and `2 <= len(branches) <= MAX_PARALLEL_BRANCHES` (`4`).
- At runtime, `limits.max_turns_per_run` and `limits.max_spawns_per_run` are enforced **cumulatively across the entire run** (all `scout_lane`, `ship_lane`, `parallel_lanes` branches, retries, and host-brokered subagent spawns) via `workflow_runs.cumulative_usage_json`.
- Join outputs are keyed deterministically by sorted `branch_id` regardless of branch completion order.

### 4.3 Coupled per-stage & subagent route pools (Option 1 operator decision)

Per the operator's 2026-12-01 decision for **Option 1 (pinned coupled `(route_id, reasoning_effort, max_reasoning_effort)` route pools, quota-aware)**, any `ship_lane`, `scout_lane`, or `parallel_lanes` branch may declare:

- `route_pool`: coupled list of `1..8` `(route_id, reasoning_effort, max_reasoning_effort)` entries + `selection_policy = "host_auto_fallback"` (the **only** settled and accepted mode in Wave 2C; `orchestrator_pick_from_pool` remains `(decision needed)` in [prd_n1.md](../../prd_n1.md) and is rejected fail-closed at compile time until the operator chooses it).
- `subagent_pools`: optional closed map of `<= 4` named host-brokered subagent presets (`subagent_id -> CoupledRoutePool`) plus a mandatory explicit `max_subagent_spawns` (`0..4`, `>= 1` when `subagent_pools` is non-empty).
  - **Strict host-only selection boundary:** Neither sandboxed workers nor `-o` pick routes or spawn unbounded subagents in Wave 2C. The host selects strictly via `host_auto_fallback` over the declared `subagent_pools[subagent_id]`. Every subagent spawn consumes `1` spawn from `max_subagent_spawns`, `1` spawn from `lane_caps.max_spawns`, and requires a reserved lane slot inside `workflow_worker_reservations`.
- **Compile-time & catalog-pinning enforcement:**
  - Every `route_id` must exist in `ModelCatalog` with matching capability (`"code_lane"` / `"scout_lane"` / `"subagent"` or synthetic route for synthetic plans).
  - Every entry enforces `effort_rank(reasoning_effort) <= effort_rank(max_reasoning_effort)`, `reasoning_effort == max_reasoning_effort` under `"host_auto_fallback"`, and both efforts in `catalog_entry.supported_reasoning_efforts`. Any other `selection_policy` value (including `"orchestrator_pick_from_pool"`) fails closed at compile time with `WorkflowSchemaError("UNSUPPORTED_SELECTION_POLICY", ...)` until explicitly decided by the operator.
  - `route_pools_digest` canonically commits every slot's `(stage_id, branch_id, subagent_id, selection_policy)` and every entry's `(route_id, egress_kind, egress_tier, estimated_unit_cost_microusd, supported_reasoning_efforts, reasoning_effort, max_reasoning_effort)` from `ModelCatalog` (matching Wave 2A's `CoupledRoutePool.to_canonical_dict(model_catalog)`), so any catalog egress/cost change alters `route_pools_digest` and triggers `workflow_route_pool_changed`.
- **Runtime enforcement (`StageRouteSelector.for_production(quota_ledger=...)`):**
  - Production constructor (`for_production`) **refuses a missing `quota_ledger`** whenever any pool contains a live route (`MISSING_QUOTA_LEDGER`); point-in-time `has_headroom` checks are replaced with **atomic `reserve(route_id, estimated_unit_cost_microusd)` before launch + `settle(reservation_id, actual_cost_microusd)` on completion** so concurrent parallel branches can never race and overspend quota.
  - `select_stage_or_subagent_route(...)` requires `(run_id, stage_id, branch_id, subagent_id, slot_id)` and verifies `slot_id` belongs to **that exact currently executing `(stage_id, branch_id, subagent_id)`** (preventing cross-stage slot borrowing -> `ROUTE_SLOT_MISMATCH`), walks the slot's pinned pool in order under `"host_auto_fallback"`, reserves quota atomically for the first entry with available headroom (failing closed with `ROUTE_QUOTA_EXHAUSTED` if all entries lack headroom), verifies `effort` against `catalog_entry.supported_reasoning_efforts` and `entry.max_reasoning_effort` (`REASONING_EFFORT_EXCEEDS_CAP`), and fails closed on undeclared `subagent_id` (`SUBAGENT_POOL_FORBIDDEN`) or unpinned route (`ROUTE_NOT_IN_POOL`).
  - Every accepted route selection appends a durable `workflow.route_selected` event to `workflow_event_log` recording `(stage_id, branch_id, subagent_id, slot_id, route_id, reasoning_effort, selection_policy, reservation_id)`.

### 4.4 `builtin/prd-delivery-pipeline-v2`

- Shipped alongside Wave 1 `builtin/prd-delivery-pipeline` (untouched) as a frozen built-in TOML asset + SHA-256 pin demonstrating:
  - `scout` (`scout_lane`, `:ro` repo exploration) -> `parallel_build` (`parallel_lanes`: isolated-worktree `implement` + `test_author` `ship_lane` branches with coupled route pools, bounded `subagent_pools`, and deterministic host merge) -> `verify` (`deterministic` `safe_run` on `merged_commit_sha` / `merged_tree_oid`) -> `review_gate` (`human_gate_async` pinning `merged_commit_sha`, `merged_tree_oid`, `verify_digest`) -> `done` / `rejected`.

---

## 5. Workflow Queue, Closed Worker Registry, Concurrency & Blockers (`oc_workflow/queue.py`)

### 5.1 Additive SQLite STRICT schema (`oc_workflow/store.py`)

Added idempotently during `open_workflow_store` / migration (`CREATE TABLE IF NOT EXISTS ... STRICT`) without altering any existing Wave 1/2 table:

1. **`workflow_worker_concurrency_limits` (closed worker registry):**
   - `worker_target TEXT PRIMARY KEY` — validated against `prd_m2`'s 1..32-char RFC-1123 `Remote` grammar (`^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?\Z`, excluding `{"local", "peer"}`).
   - `max_concurrent_runs INTEGER NOT NULL CHECK (max_concurrent_runs >= 1 AND max_concurrent_runs <= 16)`
   - `max_concurrent_lanes INTEGER NOT NULL CHECK (max_concurrent_lanes >= 1 AND max_concurrent_lanes <= 64)`
   - `updated_by TEXT NOT NULL`
   - `updated_at_us INTEGER NOT NULL`
   - **Closed worker set (no Sybil bypass):** `"workstation"` is seeded at store init with safe initial host defaults (`max_concurrent_runs = 2, max_concurrent_lanes = 4`, configurable by `Role.OPERATOR` via `set_worker_concurrency_limit`). Every remote worker MUST be explicitly pre-registered by `Role.OPERATOR` via `set_worker_concurrency_limit`. Any unregistered `worker_target` fails closed (`UNKNOWN_WORKER_TARGET`) at both `enqueue` and run admission.
2. **`workflow_run_queue`:**
   - `queue_id TEXT PRIMARY KEY`
   - `workflow_id TEXT NOT NULL`
   - `workflow_plan_digest TEXT NOT NULL CHECK (length(workflow_plan_digest) = 64)`
   - `spec_digest TEXT NOT NULL CHECK (length(spec_digest) = 64)`
   - `instance_name TEXT NOT NULL`
   - `worker_target TEXT NOT NULL REFERENCES workflow_worker_concurrency_limits(worker_target)`
   - `priority INTEGER NOT NULL DEFAULT 100 CHECK (priority >= 0 AND priority <= 1000)` (`Role.ORCHESTRATOR` restricted to `priority <= 100`; higher runs first, ties broken by `created_at_us ASC, queue_id ASC`)
   - `status TEXT NOT NULL CHECK (status IN ('queued', 'blocked', 'dispatched', 'cancelled'))`
   - `requested_by TEXT NOT NULL`
   - `requested_by_role TEXT NOT NULL CHECK (requested_by_role IN ('operator', 'orchestrator'))`
   - `run_parameters_json TEXT NOT NULL`
   - `run_parameters_digest TEXT NOT NULL CHECK (length(run_parameters_digest) = 64)`
   - `blockers_json TEXT NOT NULL DEFAULT '[]'`
   - `dispatched_run_id TEXT`
   - `created_at_us INTEGER NOT NULL CHECK (created_at_us >= 0)`
   - `updated_at_us INTEGER NOT NULL CHECK (updated_at_us >= 0)`
   - Unique partial index enforcing at most one active (`status IN ('queued', 'blocked')`) queue entry per `instance_name`.
   - Hard bounded queue size: `MAX_QUEUED_WORKFLOW_RUNS = 128` total, with `Role.ORCHESTRATOR` capped at `MAX_ORCHESTRATOR_QUEUED_RUNS = 64` so `-o` can never crowd out operator queue capacity (`QUEUE_CAPACITY_EXCEEDED`).
3. **`workflow_worker_reservations`:**
   - `run_id TEXT PRIMARY KEY REFERENCES workflow_runs(run_id)`
   - `worker_target TEXT NOT NULL REFERENCES workflow_worker_concurrency_limits(worker_target)`
   - `reserved_lanes INTEGER NOT NULL CHECK (reserved_lanes >= 0 AND reserved_lanes <= 64)`
   - `created_at_us INTEGER NOT NULL CHECK (created_at_us >= 0)`
   - Populated atomically from the **approved `WorkflowRunLease`'s `worker_target`** (never trusting an unapproved queue row) in the same SQLite transaction as run admission/dispatch:
     - Observe-only supervision runs reserve `reserved_lanes = 0` (counting `1` against `max_concurrent_runs`, `0` against `max_concurrent_lanes`).
     - Statechart runs reserve `peak_lanes = max(1, max_parallel_branches_with_subagents)` (`1..64`).
   - Released atomically in the same SQLite transaction whenever `workflow_runs.status` transitions to **any terminal status**: `completed | failed | cancelled | revoked`.

### 5.2 Blocker annotations (`WorkflowBlocker`)

- Closed dataclass / JSON object:
  - `blocker_id: str` (`_OPAQUE_ID`, unique per queue entry, max `16` blockers per entry)
  - `source: Literal["manual", "workflow_run", "external_ref"]`
  - `external_system: Literal["none", "jira", "github", "linear"] = "none"` (required non-`"none"` when `source == "external_ref"`, required `"none"` otherwise)
  - `external_key: str = ""` (optional bounded `<= 128`-char control/bidi-clean reference, e.g. `"PROJ-123"`, `"org/repo#45"`)
  - `summary: str` (non-empty `<= 256`-byte pre-UTF-8 control/bidi-clean inert text)
  - `created_by: str` (principal ID of creator)
  - `created_by_role: Literal["operator", "orchestrator"]`
  - `resolved: bool = False`
  - `resolved_by: str | None = None`
  - `resolved_at_us: int | None = None`
- **Fail-closed invariants:**
  - Enqueueing never mints a `WorkflowRunLease`, never starts execution, and never acquires lane leases; promotion/dispatch still requires normal Tier-A `WorkflowRunLease` approval AND re-verifies that `queue_entry.workflow_plan_digest == approved_plan.workflow_plan_digest` (failing closed with `STALE_QUEUE_PLAN_DIGEST` if the workflow changed after enqueue).
  - `QueueEntryView.can_approve_and_start` is strictly `False` whenever `status != "queued"` OR any blocker has `resolved is False` (so UI/CLI never presents `"Approve & Start Run"` on a blocked workflow).
  - Calling `claim_for_dispatch(...)` or `promote_to_run_lease(...)` on an entry with any unresolved blocker raises `WorkflowPolicyError("WORKFLOW_QUEUE_ENTRY_BLOCKED", ...)` inside the transaction.
  - Direct run admission (`start_run`) also checks `workflow_run_queue` inside the transaction and fails closed (`WORKFLOW_QUEUE_ENTRY_BLOCKED`) if an active `blocked` entry exists for the same `instance_name`.
  - Adding an unresolved blocker to a `queued` entry atomically transitions it to `blocked` (`workflow.queue_blocker_added`).
  - Resolving the final unresolved blocker atomically transitions `blocked -> queued` (`workflow.queue_blocker_resolved`) and **never** auto-starts a run.

### 5.3 Single-formula concurrency enforcement & authorization

- Inside one `BEGIN IMMEDIATE` SQLite transaction (`claim_next_dispatchable` / `assert_worker_capacity_in_tx`):
  1. Checks `.coord_degraded` halt gate (`DEGRADED_HALT_RECOVERY_REQUIRED`).
  2. Verifies `worker_target` exists in `workflow_worker_concurrency_limits` (`UNKNOWN_WORKER_TARGET`) and satisfies `target_scope`: `worker_target == "workstation"` whenever `allow_remote_workers is False`, and when `target_selector == "bound_targets"`, every entry in `bound_targets` maps to `worker_target` (unqualified targets map to `"workstation"`; `<sandbox>@<remote>` maps to `<remote>`).
  3. Counts global active runs (`workflow_runs WHERE status IN ('admitted_staging', 'running', 'paused')`, capped at `MAX_ACTIVE_WORKFLOW_RUNS = 16`).
  4. Uses **one non-double-counting formula** on `worker_target` joined with `workflow_runs WHERE status IN ('admitted_staging', 'running', 'paused')`:
     - `active_worker_runs = COUNT(r.run_id)` -> must satisfy `active_worker_runs + 1 <= limit.max_concurrent_runs`.
     - `active_worker_lanes = COALESCE(SUM(r.reserved_lanes), 0)` -> must satisfy `active_worker_lanes + incoming_reserved_lanes <= limit.max_concurrent_lanes`.
     - (Running lane leases are already accounted for inside `r.reserved_lanes` — never added a second time.)
  5. If either ceiling is reached, refuses fail-closed with `WorkflowPolicyError("WORKER_CONCURRENCY_LIMIT_REACHED", ...)`.
- **Role authorization (aligned to `Principal.principal_id`):**
  - `set_worker_concurrency_limit(...)`: strictly `Role.OPERATOR` (`WorkflowAuthError("UNSUPPORTED_ROLE", ...)` for any other role).
  - `enqueue(...)`: `Role.OPERATOR` or `Role.ORCHESTRATOR` (validates `actor.principal_id`, `worker_target`, `run_parameters_digest`, and enforces `priority <= 100` + `orchestrator_active_entries < 64` for `Role.ORCHESTRATOR`).
  - `add_blocker(...)` / `cancel(...)`: `Role.OPERATOR` may act on any entry; `Role.ORCHESTRATOR` may act ONLY on entries where `requested_by_role == "orchestrator"` and `requested_by == actor.principal_id` (`WorkflowAuthError("FORBIDDEN_NOT_OWNER", ...)`).
  - `resolve_blocker(...)`: `Role.OPERATOR` may resolve any blocker; `Role.ORCHESTRATOR` may resolve ONLY blockers where `blocker.created_by_role == "orchestrator"` AND `blocker.created_by == actor.principal_id` AND `blocker.source != "external_ref"` (on an entry owned by `actor.principal_id`). Any attempt by `-o` to resolve an operator-placed blocker or an `external_ref` blocker raises `WorkflowAuthError("FORBIDDEN_BLOCKER_RESOLVER", ...)`.

---

## 6. `oc_controller.py` & `ControllerWorkflowLeasePort` Contract (`wave2-statechart-v1`)

1. **Effect allowlist (`_WAVE2_STATECHART_ALLOWED_EFFECTS`):**
   - Exact 12-element set: `_WAVE1_ALLOWED_EFFECTS | {"spawn_scout_lane"}` (tested for exact equality between `oc_controller.py` and `oc_workflow/ports.py:WAVE2_STATECHART_ALLOWED_EFFECTS`).
   - Wave 1 bodies continue enforcing the exact 11-element `_WAVE1_ALLOWED_EFFECTS` (cannot smuggle `spawn_scout_lane` or supervision effects).
   - If `autonomy == "observe_only"` on `"wave2-statechart-v1"`, `reachable_effects` MUST remain a subset of `OBSERVE_ONLY_ALLOWED_EFFECTS` (excluding `spawn_scout_lane`, `spawn_lane`, `acquire_lane_lease`, and all mutating/gating effects).
2. **`TYPED_KIND_RUN_LEASE` (`semantics_version = "wave2-statechart-v1"`):**
   - Closed **25-key** schema `_WAVE2_STATECHART_RUN_LEASE_KEYS = _RUN_LEASE_KEYS | {"route_pools_digest", "stage_contracts_digest", "worker_target", "display_summary", "display_summary_sha256"}`.
   - `route_pools_digest` and `stage_contracts_digest`: strict 64-hex lowercase SHA-256 (`_DIGEST`).
   - `worker_target`: strict `prd_m2` 1..32-char RFC-1123 label (`^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?\Z`, excluding `{"local", "peer"}`). When `target_scope["allow_remote_workers"] is False`, `worker_target` MUST equal `"workstation"`; when `target_scope["target_selector"] == "bound_targets"`, every entry in `target_scope["bound_targets"]` must match `<sandbox>` (resolving to `"workstation"`) or `<sandbox>@<remote>` (resolving to `<remote>`, matching `worker_target`).
   - `display_summary` and `display_summary_sha256` (carrying Wave 2B's anti-forgery contract):
     - Pre-UTF-8 `_has_forbidden_display_char` + `<= _MAX_DISPLAY_SUMMARY_BYTES` (`8192`) + exact SHA-256 parity with `display_summary_sha256`.
     - Host-computed lines FIRST, cross-checked by ASCII-only regexes in `oc_controller.py` against the covered body's own values: `worker_target`, `route_pools_digest`, `stage_contracts_digest`, `lane_caps` (`max_turns`, `max_review_rounds`, `max_spawns`), pool slots (slot, policy, entries, max effort, max unit cost), parallel branch count / per-branch caps, and every binding carrying `worker_derived` text into a prompt.
     - Authored text LAST on a single JSON-quoted `authored_description: "..."` line.
   - `reachable_effects` must be sorted unique `<= 16` items and subset of `_WAVE2_STATECHART_ALLOWED_EFFECTS`.
   - All existing Wave 1 invariants (`inputs`, `lane_caps`, `nudge_caps`, `decisions_caps`, `blind_check_caps`, `target_scope`, `expires_at_ms`, `owner_role`, `requested_by`, actor-to-owner parity) apply unchanged.
3. **`TYPED_KIND_RESUME_BATCH` (explicit `semantics_version` dispatch on 18-key entries):**
   - `_validate_resume_entry` dispatches explicitly on `entry["semantics_version"]` whenever `keys == _RESUME_ENTRY_KEYS | {"semantics_version"}` (18 keys):
     - `"wave2-supervision-v1"`: retains **all** Wave 2B supervision-only invariants (`autonomy == "observe_only"`, zero lane/nudge caps, `_SUPERVISION_OFFLINE_EFFECTS` / `_SUPERVISION_METERED_EFFECTS`).
     - `"wave2-statechart-v1"`: enforces `set(reachable_effects) <= _WAVE2_STATECHART_ALLOWED_EFFECTS` (and `<= OBSERVE_ONLY_ALLOWED_EFFECTS` when `autonomy == "observe_only"`), strictly rejects all supervision effects (`call_decisions_model`, `call_blind_check_model`, `call_local_decisions_offline`, `call_local_synthetic_verifier`), and validates statechart `remaining_limits_json`.
     - Any other `semantics_version` raises `InvalidRequest()`.
   - `restart.py` re-verifies `workflow_plan_digest`, `route_pools_digest`, and `stage_contracts_digest` against the immutable `workflow_spec_snapshots` row before accepting a resume.
4. **`ControllerWorkflowLeasePort` & `OperatorDisplayConfirmation`:**
   - `mint_auto_observer_lease` **rejects** `"wave2-statechart-v1"` fail-closed (statechart leases always require operator approval via `propose_run_lease` / `mint_operator_lease`; auto-mint stays restricted to `"wave2-supervision-v1"` / Wave 1 `$0` `observe_only`).
   - `WorkflowRunLeaseRequest` and `OperatorDisplayConfirmation` carry optional `stage_contracts_digest`, `worker_target`, and `display_summary` / `display_summary_sha256` (reusing existing `route_pools_digest` and `display_summary_sha256` fields).
   - For `"wave2-statechart-v1"`:
     - `mint_operator_lease` requires and verifies `display_summary_sha256`, `route_pools_digest`, `stage_contracts_digest`, and `worker_target` on `OperatorDisplayConfirmation` in constant time AND validates `display_summary` directly via `oc_controller._validate_statechart_display_summary(...)`.
     - `make_engine_admit_fn` re-renders a fresh `render_statechart_display_summary(...)` and verifies `display_summary`, `display_summary_sha256`, `route_pools_digest`, `stage_contracts_digest`, and `worker_target` parity directly against `plan` and the request.
     - `_reconciled_grant_matches_pending_request` directly checks `route_pools_digest`, `stage_contracts_digest`, `worker_target`, and `display_summary_sha256` alongside `workflow_plan_digest`.

---

## 7. Threat Model & Gate 2 Verification Plan

1. **Provenance laundering & chooser bypass:**
   - Worker writes a file in workspace -> `verify` emits a `str` failure excerpt from it -> binding that `str` into `[templates]`, a transition `when` guard, a `human_gate_async` pin, or an unframed prompt is refused at compile time (`DISALLOWED_BINDING_RECIPIENT` / `DISALLOWED_TRANSITION_PROVENANCE`) and at runtime (`BINDING_CONTRACT_VIOLATION`).
   - Orchestrator-enqueued `run_inputs.task_title` / `task_brief_md` downgraded to `worker_derived` and refused on non-framed / template / pin surfaces.
   - Loop retry invalidates downstream stage outputs from superseded attempt epochs (`MISSING_UPSTREAM_STAGE_OUTPUT`).
   - `worker_derived` into LLM lanes verified wrapped with 128-bit random-nonce `<oc-untrusted-data nonce="...">` breakout escaping.
2. **Mermaid / UI diagram injection:**
   - Hostile stage names/descriptions containing `click`, `href`, `%%{init:...}%%`, `\"`, `&lt;script&gt;`, `:::evil`, `#39;`, `<script>`, bidi overrides (`U+202E`), lone surrogates (`\ud800`), and newlines -> rejected/scrubbed to strict printable-ASCII allowlist, matching the closed 3-production line grammar, zero `%%` or HTML anywhere, authored text strictly last after `authored_inert: `, and fail-closed `DIAGRAM_SIZE_LIMIT_EXCEEDED` above `32768` bytes.
3. **Route pool / reasoning effort / quota race escalation:**
   - Requesting `"orchestrator_pick_from_pool"` or any non-`"host_auto_fallback"` selection policy fails closed at compile time (`UNSUPPORTED_SELECTION_POLICY`); requesting an unpinned `route_id` (`ROUTE_NOT_IN_POOL`), borrowing a slot from another stage (`ROUTE_SLOT_MISMATCH`), exceeding `max_reasoning_effort` (`REASONING_EFFORT_EXCEEDS_CAP`), invoking an undeclared `subagent_id` (`SUBAGENT_POOL_FORBIDDEN`), missing `QuotaLedger` in `for_production` (`MISSING_QUOTA_LEDGER`), or concurrent parallel branches racing for remaining quota (atomic `reserve` prevents overspend) all fail closed.
   - Catalog change to `egress_kind` / `egress_tier` / `estimated_unit_cost_microusd` changes `route_pools_digest` and triggers `workflow_route_pool_changed`.
4. **Parallel write isolation, deterministic merge & `scout_lane` write escalation:**
   - Concurrent `ship_lane` branches isolated in distinct worktrees; deterministic merge conflict fails closed (`PARALLEL_BRANCH_MERGE_CONFLICT`); `fail_fast` sibling failure cancels siblings and contributes zero bytes; clean merge pins immutable `host_verified` `(merged_commit_sha, merged_tree_oid)` for `verify` and `human_gate_async`.
   - `sum(branch.max_turns) > max_turns_per_run`, `> 4` branches, `subagent_pools` exceeding `max_subagent_spawns` / `lane_caps.max_spawns`, and `scout_lane` requesting write/network/gate effects -> refused at compile time and runtime.
5. **Queue Sybil, worker overload, blocker ownership & stale-digest bypass:**
   - Unregistered `worker_target` (`UNKNOWN_WORKER_TARGET`), remote worker with `allow_remote_workers = False`, saturated workstation/remote concurrency caps (`WORKER_CONCURRENCY_LIMIT_REACHED`, single non-double-counting formula + reservation released on `completed | failed | cancelled | revoked`), blocked entry (`can_approve_and_start is False`, promotion & direct `start_run` both raise `WORKFLOW_QUEUE_ENTRY_BLOCKED`), `-o` attempting to resolve an operator-placed or `external_ref` blocker (`FORBIDDEN_BLOCKER_RESOLVER`), `-o` requesting `priority > 100` (`ORCHESTRATOR_PRIORITY_FORBIDDEN`) or `> 64` entries (`QUEUE_CAPACITY_EXCEEDED`), stale plan digest at promotion (`STALE_QUEUE_PLAN_DIGEST`), and `.coord_degraded` halt enforcement.
6. **Controller cross-mode smuggling & display binding:**
   - Wave 1 refuses `spawn_scout_lane`; Wave 2 statechart enforces closed 25-key body (`display_summary`, `display_summary_sha256`, `worker_target`, `route_pools_digest`, `stage_contracts_digest`), ASCII-only display summary verification, exact allowlist equality against `oc_workflow/ports.py`, explicit `semantics_version` dispatch on 18-key resume entries (rejecting supervision effects on statechart and lane caps on supervision), `mint_auto_observer_lease` rejection for `"wave2-statechart-v1"`, and direct digest/worker/display checks on `OperatorDisplayConfirmation`, `make_engine_admit_fn`, and reconciliation.
7. **Repo gates & coverage:**
   - **100% statement and branch coverage** across all 24 `oc_workflow/` files (including new `diagram.py` and `queue.py`, registered in `tools/ci/core_coverage.py`).
   - **100% statement and branch coverage** on all new/modified lines in `oc_controller.py`.
   - `tests/test_controller_core.py`, `tests/test_oc_workflow*.py`, `tests/test_ci.py`, `tools/ci/run.py quality`, `git diff --check`, real-Podman `tests/security.sh`, and clean hosted CI + SonarCloud Quality Gate (`0` new issues, `100.0%` coverage, `0.0%` duplication).
