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
   - Enforce closed value types (`str`, `int`, `bool`, `enum`, `sha256`, `ref_id`), explicit byte/range bounds (`max_bytes <= 4096`), non-upgradeable provenance tags (`host_verified`, `worker_derived`, `authored_inert`), and a strict default-deny recipient matrix.
   - Commit every stage contract and binding into `stage_contracts_digest` and `workflow_plan_digest`, and emit a `workflow_stage_contract_changed` security delta trigger whenever any contract, binding source, recipient, or provenance constraint changes between plans.
2. **Host-generated workflow diagram & stage/binding tables (`oc_workflow/diagram.py`):**
   - Implement Option A (TOML as the single stored source of truth) with pure deterministic `render_workflow_view(plan)` generating structured stage/binding/pool tables and a Mermaid `flowchart TD` diagram directly from the compiled plan.
   - Sanitize and provenance-label every authored label (`[authored_inert]`) so authored text can never inject Mermaid directives (`click`, `href`, `style`, `classDef`, `%%{init:...}%%`) or HTML/control/bidi characters.
3. **Read-only `scout_lane`, bounded `parallel_lanes`, coupled stage/subagent route pools & full built-in delivery pipeline (`oc_workflow/schema.py`, `oc_workflow/plan.py`, `oc_workflow/engine.py`, `oc_workflow/builtin_pipeline.py`):**
   - Add `scout_lane` (strictly read-only research/exploration lane with `allow_workspace_write = false` pinned in the compiled manifest) and `parallel_lanes` (bounded fan-out of `2..4` named branches, per-branch turn/spawn/route caps, deterministic `join_policy = "all_succeeded" | "fail_fast"`, aggregate cap enforcement).
   - Support coupled `(route_id, reasoning_effort, max_reasoning_effort)` route pools on non-deterministic stages (`ship_lane`, `scout_lane`, `parallel_lanes` branches) and bounded per-stage subagent tool presets (`subagent_pools`) with `selection_policy = "orchestrator_pick_from_pool" | "host_auto_fallback"`, host-clamped at runtime against `ModelCatalog` and `QuotaLedger`.
   - Ship `builtin/prd-delivery-pipeline-v2` exercising `scout_lane -> parallel_lanes(implement, test_author) -> verify -> human_gate_async` while keeping Wave 1 `builtin/prd-delivery-pipeline` intact.
4. **Host-authoritative Workflow Queue, Per-Worker Concurrency Limits & Blocker Annotations (`oc_workflow/store.py`, `oc_workflow/queue.py`):**
   - Add backward-compatible SQLite STRICT tables (`workflow_run_queue`, `workflow_worker_concurrency_limits`) via additive migration in `oc_workflow/store.py`.
   - Enforce per-worker concurrency ceilings (`workstation` and named remote workers) for both active runs and active lanes so `-o` cannot overload any host.
   - Support structured blocker annotations (`WorkflowBlocker`) with explicit `external_system` / `external_key` placeholders for future Jira/GitHub integration; any entry with `>= 1` unresolved blocker is strictly `status = "blocked"` with `can_approve_and_start = False` and fails closed (`WORKFLOW_QUEUE_ENTRY_BLOCKED`) on promotion or dispatch.
5. **`oc_controller.py` & `ControllerWorkflowLeasePort` support for `semantics_version = "wave2-statechart-v1"`:**
   - Extend `oc_controller._validate_run_lease_body` to admit `"wave2-statechart-v1"` via a closed **22-key** schema (the 20 Wave 1 keys + `route_pools_digest` + `stage_contracts_digest`) and extend `_validate_resume_entry` to admit 18-key `"wave2-statechart-v1"` entries inside `workflow_resume_batch`.
   - Wire `ControllerWorkflowLeasePort` (`propose_run_lease`, `mint_operator_lease`, `mint_auto_observer_lease`, `propose_resume_batch`, reconcile, `make_engine_admit_fn`) with full digest parity and actor-to-owner binding.
   - Maintain **100% statement and branch coverage** across all 24 `oc_workflow/` files (adding `diagram.py` and `queue.py` and registering new test suites in `tools/ci/core_coverage.py`) and **100% of all new/modified statements and branches in `oc_controller.py`**.

### 1.2 Explicit non-goals & untouched seams

- **Untouched host/provider/UI files:** `oc-sandbox`, `oc-bridge.py`, `oc_claude/`, `oc_openai/`, `oc_google/`, `oc_providers/`, `oc_orchestrator/`, and `apps/dashboard/` are **not** modified in Wave 2C.
- **No external Jira/GitHub API polling yet:** Blocker annotations carry closed structured `external_system` / `external_key` fields so the queue schema and UI projection account for blocked-by semantics now; live external tracker sync stays deferred until external integration lanes land.
- **No authored deterministic code execution:** Wave 2C adds typed stage contracts and bindings over closed built-in host actions only. Authored deterministic step runtimes remain Wave 3 (gated by their own spike and operator decision in [prd_n1.md](../../prd_n1.md#authored-deterministic-steps-roadmap-not-a-foundation)).
- **No live `nudge_bounded` or `CalibrationReplayGrant` yet:** Live nudging, orchestrator incident-dossier wakes, and calibration replay remain Wave 3A ([prd_n2.md](../../prd_n2.md)).

---

## 2. Typed Stage Contracts & Default-Deny Provenance Bindings

### 2.1 Value types, bounds & non-upgradeable provenance

Every stage in a `"wave2-statechart-v1"` workflow may declare closed `inputs` and `outputs` schemas plus explicit `bindings` mapping each declared input key to a single typed source:

- **Closed `value_type` enum:** `"str"`, `"int"`, `"bool"`, `"enum"`, `"sha256"`, `"ref_id"`.
  - `"str"`: UTF-8 byte cap `1 <= max_bytes <= 4096` (required), control/bidi-clean (`check_no_control_or_bidi(..., allow_newlines=True)` validated before UTF-8 encoding so lone surrogates fail closed).
  - `"int"`: strict `int` (not `bool`), bounded to JS/JSON-safe range `-(2**53 - 1) <= value <= (2**53 - 1)` with optional tighter `min_value` / `max_value` bounds.
  - `"bool"`: strict `bool`.
  - `"enum"`: closed non-empty tuple of `<= 32` opaque string literals (`validate_opaque_id`).
  - `"sha256"`: strict 64-hex lowercase SHA-256.
  - `"ref_id"`: strict `_OPAQUE_ID` (`<= 128` ASCII chars).
- **Non-upgradeable provenance lattice:**
  - `host_verified`: emitted strictly by host run parameters (`run_inputs.<field>`), host-verified probe/verify outputs (`<deterministic_stage>.<output>`), or immutable human gate receipt pins (`<human_gate_stage>.<output>`).
  - `worker_derived`: emitted by any LLM stage (`ship_lane`, `scout_lane`, or a `parallel_lanes` branch). Even if a `deterministic` stage inspects or summarizes a `worker_derived` value, any derived output inherits `worker_derived` — provenance can never be upgraded.
  - `authored_inert`: static literals declared in workflow TOML; rendered strictly as inert text and never expanded as templates or commands.
- **Binding source grammar:**
  - `run_inputs.<key>` (must exist in closed 5-field run parameters; provenance = `host_verified`).
  - `stages.<stage_id>.<output_key>` (must reference an upstream stage strictly reachable before the consumer stage with no path from consumer back to producer, whose declared `outputs.<output_key>` matches `value_type`, `max_bytes <= consumer.max_bytes`, integer bounds within consumer bounds, and enum subset; provenance = upstream stage's output provenance; runtime fails closed if producer has not yet emitted that output in the current run).
  - `parallel.<stage_id>.<branch_id>.<output_key>` (explicit branch output from a strictly upstream `parallel_lanes` stage; provenance = `worker_derived`).

### 2.2 Default-deny recipient matrix

Compile-time validation in `compile_workflow_plan()` rejects any binding that violates this matrix with `WorkflowPolicyError("DISALLOWED_BINDING_RECIPIENT", ...)`:

| Recipient Surface | `host_verified` | `authored_inert` | `worker_derived` |
|---|---|---|---|
| `ship_lane` / `scout_lane` / `parallel_lanes` branch prompt inputs | Allowed (typed scalar / framed block) | Allowed (inert text) | Allowed **only** wrapped in 128-bit random-nonce `<oc-untrusted-data nonce="...">` breakout-escaped framing |
| `deterministic` (`run_safe_verify`) argv / verify profile | Allowed **only** for allowlisted scalar pins (`base_commit_sha`, `repo_id`) | **Forbidden** (verify profile must come from `VERIFY_PROFILE_ALLOWLIST`) | **Forbidden** (fails closed at compile time) |
| `human_gate_async` display/pin metadata | Allowed (trusted pin fields) | Allowed (inert label) | Allowed **only** as inert, provenance-labelled evidence (never populates commit/tree/base pins) |
| `[templates]` / nudge text / Tier-A approval card text | Allowed only for host-validated scalars | Allowed only as static host template | **Forbidden** (fails closed at compile time) |

### 2.3 Plan digest pinning, security delta trigger & runtime fence

- `stage_contracts_digest = domain_sha256("oc-workflow:stage-contracts:v1:", canonical_contracts_and_bindings)` is computed at compile time and included inside `workflow_plan_digest` AND in the 22-key `oc_controller.py` Tier-A covered body.
- `compute_workflow_security_delta(old_plan, new_plan)` emits `"workflow_stage_contract_changed"` whenever `old_plan.stage_contracts_digest != new_plan.stage_contracts_digest` (and `"workflow_route_pool_changed"` whenever `route_pools_digest` changes).
- At runtime in `WorkflowEngine`, `resolve_stage_bindings(...)` validates every bound value against the approved plan's pinned schema (`value_type`, bounds, provenance) before staging inputs for a stage; any undeclared binding key, type/bound violation, or attempted provenance upgrade raises `WorkflowPolicyError("BINDING_CONTRACT_VIOLATION", ...)` fail-closed.

---

## 3. Host-Generated Workflow Diagram & Stage/Binding Tables (`oc_workflow/diagram.py`)

Per the operator's decision for **Option A (TOML as the single stored authoring form)**, `oc_workflow/diagram.py` provides pure side-effect-free `render_workflow_view(plan)` returning a frozen `WorkflowRenderedView`:

- `stages_table`: deterministic tuple of structured stage rows `(stage_id, kind, autonomy_effects, route_pool_summary, inputs, outputs, transitions)`.
- `bindings_table`: deterministic tuple of structured binding rows `(consumer_stage, input_key, source_ref, value_type, provenance, max_bytes, nonce_framed)`.
- `pools_table`: deterministic tuple of coupled route-pool rows `(slot_id, selection_policy, entries)`.
- `mermaid_flowchart`: deterministic host-generated `flowchart TD` string where:
  - Node IDs are host-generated opaque tokens (`s0`, `s1`, ..., `p0_b0`) — never raw authored identifiers interpolated into Mermaid syntax.
  - Every label is double-quoted (`s0["..."]`), capped to `<= 160` UTF-8 bytes, stripped/rejected of control/bidi characters, and strictly escaped (`"`, `[`, `]`, `(`, `)`, `{`, `}`, `<`, `>`, `;`, `#`, `` ` ``, `\n`, `%%`) so authored descriptions or stage names can never inject Mermaid `click` handlers, `href` links, `%%{init:...}%%` directives, or HTML/script tags.
  - Authored text segments carry an explicit `[authored_inert]` marker, while host-derived effect/provenance/pool badges come strictly from the compiled plan.
  - Rendered output is capped at `<= 32768` UTF-8 bytes and deterministic across runs (`render_workflow_view(plan) == render_workflow_view(plan)`).

---

## 4. `scout_lane`, `parallel_lanes` & Coupled Stage/Subagent Route Pools

### 4.1 Read-only `scout_lane`

- Declared with `kind = "scout_lane"` in `workflow@1`.
- Compiled with `allow_workspace_write = False` and reachable effects strictly subset of `{"acquire_lane_lease", "spawn_scout_lane", "read_metrics", "update_health_projection"}` (never workspace mutation, never git push/commit, never `post_human_gate`).
- Stage outputs are strictly tagged `worker_derived` and bounded by declared `outputs` contract.

### 4.2 Bounded `parallel_lanes` fan-out & join

- Declared with `kind = "parallel_lanes"` containing `2..4` named branches (`branches = [...]`, each a valid `ship_lane` or `scout_lane` definition with unique `branch_id`).
- `join_policy`: `"all_succeeded"` (default) or `"fail_fast"` (first branch failure fences/cancels sibling branches and routes to `on_failure`).
- **Hard cap invariants enforced at compile time and runtime:**
  - Each branch declares its own `max_turns` (`>= 1`), and `sum(branch.max_turns) <= limits.max_turns_per_run`.
  - `len(branches) <= limits.max_spawns_per_run` and `len(branches) <= MAX_PARALLEL_BRANCHES` (`4`).
  - At runtime, each branch acquires its own exclusive `workflow_lane_leases` row and counts against both global `MAX_ACTIVE_WORKFLOW_RUNS` and the target worker's `max_concurrent_lanes` ceiling in `WorkflowQueueService`.
  - Branch completion order never affects output ordering: join results are keyed deterministically by sorted `branch_id`.

### 4.3 Coupled per-stage & subagent route pools (`orchestrator_pick_from_pool`)

- Any `ship_lane`, `scout_lane`, or `parallel_lanes` branch may declare:
  - `route_pool`: coupled list of `1..8` `(route_id, reasoning_effort, max_reasoning_effort)` entries + `selection_policy` (`"orchestrator_pick_from_pool"` or `"host_auto_fallback"`).
  - `subagent_pools`: optional closed map of `<= 4` named subagent tool presets (`subagent_id -> CoupledRoutePool`) controlling which `(route_id, reasoning_effort)` combinations a stage or `-o` may select when spawning subagents.
- **Compile-time enforcement:**
  - Every `route_id` must exist in `ModelCatalog` with matching capability (`"code_lane"` / `"scout_lane"` / `"subagent"` or synthetic route for synthetic plans).
  - Every entry enforces `effort_rank(reasoning_effort) <= effort_rank(max_reasoning_effort)` and both efforts must be in `catalog_entry.supported_reasoning_efforts`.
  - For `selection_policy == "host_auto_fallback"`, `reasoning_effort == max_reasoning_effort` (matching Wave 2A).
  - For `selection_policy == "orchestrator_pick_from_pool"`, `-o` may pick any entry in the pinned pool and any effort `<= entry.max_reasoning_effort` (bounded by `catalog_entry.supported_reasoning_efforts`), enabling cost/quota-equivalent swapping (e.g., `Luna <= max` <-> `Terra <= medium` <-> `Sol <= low`).
  - All stage and subagent pools are canonically hashed into `route_pools_digest` (pinned in `workflow_plan_digest` AND in the `oc_controller.py` Tier-A body).
- **Runtime enforcement (`select_stage_or_subagent_route`):**
  - Verifies `(slot_id, route_id)` is an exact member of the approved plan's pinned pool (else `WorkflowPolicyError("ROUTE_NOT_IN_POOL", ...)`).
  - Verifies `requested_effort` is in `catalog_entry.supported_reasoning_efforts` AND `effort_rank(requested_effort) <= effort_rank(entry.max_reasoning_effort)` (else `WorkflowPolicyError("REASONING_EFFORT_EXCEEDS_CAP", ...)`).
  - Checks `QuotaLedger.has_headroom(route_id, estimated_unit_cost)` when a quota ledger is supplied (failing closed with `WorkflowPolicyError("ROUTE_QUOTA_EXHAUSTED", ...)` or failing over automatically under `"host_auto_fallback"`).
  - Any request for an undeclared `subagent_id` fails closed with `WorkflowPolicyError("SUBAGENT_POOL_FORBIDDEN", ...)`.

### 4.4 `builtin/prd-delivery-pipeline-v2`

- Shipped alongside Wave 1 `builtin/prd-delivery-pipeline` (untouched) as a frozen built-in TOML asset + SHA-256 pin demonstrating:
  - `scout` (`scout_lane`, read-only repo exploration) -> `parallel_build` (`parallel_lanes`: `implement` + `test_author` `ship_lane` branches with coupled route pools & subagent preset pool) -> `verify` (`deterministic` `safe_run`) -> `review_gate` (`human_gate_async`) -> `done` / `rejected`.

---

## 5. Workflow Queue, Per-Worker Concurrency & Blocker Annotations (`oc_workflow/queue.py`)

### 5.1 Additive SQLite STRICT schema (`oc_workflow/store.py`)

Added idempotently during `open_workflow_store` / migration (`CREATE TABLE IF NOT EXISTS ... STRICT`) without altering any existing Wave 1/2 table:

1. **`workflow_run_queue`:**
   - `queue_id TEXT PRIMARY KEY`
   - `workflow_id TEXT NOT NULL`
   - `workflow_plan_digest TEXT NOT NULL`
   - `spec_digest TEXT NOT NULL`
   - `instance_name TEXT NOT NULL`
   - `worker_target TEXT NOT NULL` (`"workstation"` or validated remote worker ID matching `_OPAQUE_ID`)
   - `priority INTEGER NOT NULL DEFAULT 100` (`0..1000`, higher runs first; ties broken deterministically by `created_at_us ASC, queue_id ASC`)
   - `status TEXT NOT NULL CHECK (status IN ('queued', 'blocked', 'dispatched', 'cancelled'))`
   - `requested_by TEXT NOT NULL`
   - `requested_by_role TEXT NOT NULL CHECK (requested_by_role IN ('operator', 'orchestrator'))`
   - `run_parameters_json TEXT NOT NULL`
   - `run_parameters_digest TEXT NOT NULL`
   - `blockers_json TEXT NOT NULL DEFAULT '[]'`
   - `dispatched_run_id TEXT`
   - `created_at_us INTEGER NOT NULL`
   - `updated_at_us INTEGER NOT NULL`
   - Unique partial index enforcing at most one active (`status IN ('queued', 'blocked')`) queue entry per `instance_name`.
   - Hard bounded queue size: `MAX_QUEUED_WORKFLOW_RUNS = 128` (refusing enqueue with `QUEUE_CAPACITY_EXCEEDED` once reached).
2. **`workflow_worker_concurrency_limits`:**
   - `worker_target TEXT PRIMARY KEY`
   - `max_concurrent_runs INTEGER NOT NULL CHECK (max_concurrent_runs >= 1 AND max_concurrent_runs <= 16)`
   - `max_concurrent_lanes INTEGER NOT NULL CHECK (max_concurrent_lanes >= 1 AND max_concurrent_lanes <= 64)`
   - `updated_by TEXT NOT NULL`
   - `updated_at_us INTEGER NOT NULL`
   - Default host fallback when a worker has no explicit override row: `max_concurrent_runs = 2`, `max_concurrent_lanes = 4`.
3. **`workflow_worker_reservations`:**
   - `run_id TEXT PRIMARY KEY`
   - `worker_target TEXT NOT NULL`
   - `reserved_lanes INTEGER NOT NULL CHECK (reserved_lanes >= 1 AND reserved_lanes <= 64)`
   - `created_at_us INTEGER NOT NULL`
   - Populated atomically in the same SQLite transaction as run admission/dispatch (for both queued dispatches and direct starts targeting a worker) and released atomically when a run transitions to `completed | failed | revoked`. Active counting joins `workflow_worker_reservations` against `workflow_runs WHERE status IN ('admitted_staging', 'running', 'paused')` so paused runs holding sandboxes/lane leases still count against the worker's capacity ceiling and direct starts cannot bypass the queue limits.

### 5.2 Blocker annotations (`WorkflowBlocker`)

- Closed dataclass / JSON object:
  - `blocker_id: str` (`_OPAQUE_ID`, unique per queue entry, max `16` blockers per entry)
  - `source: Literal["manual", "workflow_run", "external_ref"]`
  - `external_system: Literal["none", "jira", "github", "linear"] = "none"` (required non-`"none"` when `source == "external_ref"`, required `"none"` otherwise)
  - `external_key: str = ""` (optional bounded `<= 128`-char control/bidi-clean reference, e.g. `"PROJ-123"`, `"org/repo#45"`)
  - `summary: str` (non-empty `<= 256`-byte control/bidi-clean inert text)
  - `resolved: bool = False`
  - `resolved_by: str | None = None`
  - `resolved_at_us: int | None = None`
- **Fail-closed invariants:**
  - Enqueueing never mints a `WorkflowRunLease`, never starts execution, and never acquires lane leases; promotion/dispatch still requires normal Tier-A `WorkflowRunLease` approval.
  - `QueueEntryView.can_approve_and_start` is strictly `False` whenever `status != "queued"` OR any blocker has `resolved is False` (so UI/CLI never presents `"Approve & Start Run"` on a blocked workflow!).
  - Calling `claim_for_dispatch(...)` or `promote_to_run_lease(...)` on an entry with any unresolved blocker raises `WorkflowPolicyError("WORKFLOW_QUEUE_ENTRY_BLOCKED", ...)` inside the transaction.
  - Adding an unresolved blocker to a `queued` entry atomically transitions it to `blocked` (audited as `workflow.queue_blocker_added`).
  - Resolving the final unresolved blocker atomically transitions `blocked -> queued` (audited as `workflow.queue_blocker_resolved`) and **never** auto-starts a run — the entry simply becomes eligible for normal Tier-A approval & concurrency-checked dispatch.

### 5.3 Per-worker concurrency enforcement & authorization

- Inside one `BEGIN IMMEDIATE` SQLite transaction (`claim_next_dispatchable` / `assert_worker_capacity_in_tx`):
  1. Checks `.coord_degraded` halt gate (`DEGRADED_HALT_RECOVERY_REQUIRED`).
  2. Counts active runs globally (`status IN ('admitted_staging', 'running', 'paused')`, capped at `MAX_ACTIVE_WORKFLOW_RUNS = 16`).
  3. Counts active runs and reserved/leased lanes targeting `worker_target` (from `workflow_worker_reservations` joined with active/paused `workflow_runs`, plus active `workflow_lane_leases` and the incoming run's peak lane demand `max_parallel_branches` / `1`) against `max_concurrent_runs` and `max_concurrent_lanes`.
  4. If either ceiling is reached, refuses fail-closed with `WorkflowPolicyError("WORKER_CONCURRENCY_LIMIT_REACHED", ...)`.
- **Role authorization:**
  - `set_worker_concurrency_limit(...)`: strictly `Role.OPERATOR` (`Role.ORCHESTRATOR` or any other role raises `WorkflowAuthError("UNSUPPORTED_ROLE", ...)`).
  - `enqueue(...)`: `Role.OPERATOR` or `Role.ORCHESTRATOR` (validates `actor.identifier` and `run_parameters_digest`).
  - `add_blocker(...)` / `resolve_blocker(...)` / `cancel(...)`: `Role.OPERATOR` may mutate any entry; `Role.ORCHESTRATOR` may mutate ONLY entries where `requested_by_role == "orchestrator"` and `requested_by == actor.identifier` (else `WorkflowAuthError("FORBIDDEN_NOT_OWNER", ...)`).

---

## 6. `oc_controller.py` & `ControllerWorkflowLeasePort` Contract (`wave2-statechart-v1`)

1. **Effect allowlist (`_WAVE2_STATECHART_ALLOWED_EFFECTS`):**
   - Exact 12-element set: `_WAVE1_ALLOWED_EFFECTS | {"spawn_scout_lane"}` (tested for exact equality between `oc_controller.py` and `oc_workflow/ports.py:WAVE2_STATECHART_ALLOWED_EFFECTS`).
   - Wave 1 bodies continue enforcing the exact 11-element `_WAVE1_ALLOWED_EFFECTS` (cannot smuggle `spawn_scout_lane` or supervision effects).
   - If `autonomy == "observe_only"` on `"wave2-statechart-v1"`, `reachable_effects` MUST remain a subset of `OBSERVE_ONLY_ALLOWED_EFFECTS` (excluding `spawn_scout_lane`, `spawn_ship_lane`, `acquire_lane_lease`, and all mutating/gating effects), and `mint_auto_observer_lease` continues enforcing zero spend, `excerpt_disclosure == "none"`, and `OBSERVE_ONLY_ALLOWED_EFFECTS`.
2. **`TYPED_KIND_RUN_LEASE` (`semantics_version = "wave2-statechart-v1"`):**
   - Closed **22-key** schema `_WAVE2_STATECHART_RUN_LEASE_KEYS = _RUN_LEASE_KEYS | {"route_pools_digest", "stage_contracts_digest"}`.
   - Both new fields are validated as strict 64-hex lowercase SHA-256 digests (`_DIGEST`).
   - `reachable_effects` must be sorted unique `<= 16` items and subset of `_WAVE2_STATECHART_ALLOWED_EFFECTS`.
   - All existing Wave 1 invariants (`inputs`, `lane_caps`, `nudge_caps`, `decisions_caps`, `blind_check_caps`, `target_scope`, `expires_at_ms`, `owner_role`, `requested_by`, actor-to-owner parity) apply unchanged.
3. **`TYPED_KIND_RESUME_BATCH` (`semantics_version = "wave2-statechart-v1"`):**
   - Closed **18-key** entry (`_RESUME_ENTRY_KEYS | {"semantics_version"}`) with `semantics_version == "wave2-statechart-v1"` and `set(reachable_effects) <= _WAVE2_STATECHART_ALLOWED_EFFECTS` (matching Wave 2B's 18-key resume contract: `workflow_plan_digest` cryptographically commits both `route_pools_digest` and `stage_contracts_digest`, and `restart.py` re-verifies all three digests against the immutable `workflow_spec_snapshots` row before accepting a resume).
4. **`ControllerWorkflowLeasePort` & `OperatorDisplayConfirmation`:**
   - `WorkflowRunLeaseRequest` carries optional `stage_contracts_digest: str | None = None` (alongside existing `route_pools_digest`).
   - `OperatorDisplayConfirmation` carries optional `stage_contracts_digest: str | None = None` (and reuses `route_pools_digest`); for `"wave2-statechart-v1"`, both `route_pools_digest` and `stage_contracts_digest` are mandatory and verified in constant time on `mint_operator_lease`.
   - `make_engine_admit_fn` verifies `stage_contracts_digest` and `route_pools_digest` parity directly against `plan` for `"wave2-statechart-v1"`, while `_reconciled_grant_matches_pending_request` transitively pins them via `workflow_plan_digest`.

---

## 7. Threat Model & Gate 2 Verification Plan

1. **Provenance laundering / injection via bindings:** Tested by attempting to bind `worker_derived` stage outputs into `deterministic` verify profiles, `[templates]`, or `human_gate_async` commit pins -> refused at compile time (`DISALLOWED_BINDING_RECIPIENT`) and at runtime (`BINDING_CONTRACT_VIOLATION`); `worker_derived` into LLM lanes verified wrapped with 128-bit random-nonce `<oc-untrusted-data nonce="...">` breakout escaping.
2. **Mermaid / UI diagram injection:** Tested with hostile stage names/descriptions containing `click`, `href`, `%%{init:...}%%`, `<script>`, bidi overrides (`U+202E`), and newlines -> neutralized/rejected by `oc_workflow/diagram.py` with `[authored_inert]` provenance markers.
3. **Route pool / reasoning effort escalation:** Tested with `-o` selecting an unpinned `route_id`, requesting `max` effort on a `medium`-capped entry, or invoking an undeclared `subagent_id` -> refused fail-closed (`ROUTE_NOT_IN_POOL`, `REASONING_EFFORT_EXCEEDS_CAP`, `SUBAGENT_POOL_FORBIDDEN`).
4. **Parallel lane cap bypass & `scout_lane` write escalation:** Tested with `sum(branch.max_turns) > max_turns_per_run`, `> 4` branches, `len(branches) > max_spawns_per_run`, and `scout_lane` requesting write/gate effects -> refused at compile time and runtime.
5. **Queue blocker bypass & worker overload:** Tested with blocked entries (`can_approve_and_start is False`, promotion raises `WORKFLOW_QUEUE_ENTRY_BLOCKED`), saturated workstation/remote concurrency caps (`WORKER_CONCURRENCY_LIMIT_REACHED`), `-o` attempting to raise concurrency limits (`UNSUPPORTED_ROLE`), `-o` attempting to cancel/unblock another principal's queue entry (`FORBIDDEN_NOT_OWNER`), and `.coord_degraded` halt enforcement.
6. **Controller cross-mode smuggling:** Tested in `tests/test_controller_core.py` verifying Wave 1 refuses `spawn_scout_lane`, Wave 2 statechart enforces closed 22-key body + 18-key resume entry + exact allowlist equality against `oc_workflow/ports.py`.
7. **Repo gates & coverage:**
   - **100% statement and branch coverage** across all 24 `oc_workflow/` files (including new `diagram.py` and `queue.py`, registered in `tools/ci/core_coverage.py`).
   - **100% statement and branch coverage** on all new/modified lines in `oc_controller.py`.
   - `tests/test_controller_core.py`, `tests/test_oc_workflow*.py`, `tests/test_ci.py`, `tools/ci/run.py quality`, `git diff --check`, real-Podman `tests/security.sh`, and clean hosted CI + SonarCloud Quality Gate (`0` new issues, `100.0%` coverage, `0.0%` duplication).
