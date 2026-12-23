# PRD N Wave 2D — Gate 1 Design & Security Walkthrough

- **Status:** Gate 1 design review (precedes Wave 2D Gate 2 implementation PR)
- **Parent PRDs:** [prd_n.md](../../prd_n.md), [prd_n1.md](../../prd_n1.md), [prd_l3.md](../../prd_l3.md#workflow-integration-and-review) (merged at `cd97d7d3`)
- **Predecessors (merged on `main`):**
  - Wave 1A–1D (`#118`, `#126`, `#215`, `#242`, [WAVE1D_GATE1_WALKTHROUGH.md](WAVE1D_GATE1_WALKTHROUGH.md)) — `oc_workflow/` Wave 1 statechart kernel (`"wave1-statechart-v1"`), `oc_controller.py` `format_version = 2` covered bodies, DP-47 `CLOCK_BOOTTIME` dual-clock expiry, and `ControllerWorkflowLeasePort`.
  - Wave 2A–2B (`#251`, `#263`, [WAVE2A_GATE1_WALKTHROUGH.md](WAVE2A_GATE1_WALKTHROUGH.md), [WAVE2B_GATE1_WALKTHROUGH.md](WAVE2B_GATE1_WALKTHROUGH.md)) — observe-only supervision runtime (`"wave2-supervision-v1"`), anti-forgery Tier-A display binding, and `QuotaLedger` spend reservation/settlement.
  - Wave 2C (`#269`, `dae1c5ee`, [WAVE2C_GATE1_WALKTHROUGH.md](WAVE2C_GATE1_WALKTHROUGH.md)) + parallel-merge hardening (`#276`, `309efd2f`) — `oc_workflow/statechart_v2.py`, `oc_workflow/diagram.py`, `oc_workflow/queue.py`, `builtin/prd-delivery-pipeline-v2`, 26-key `"wave2-statechart-v1"` `oc_controller.py` / `ControllerWorkflowLeasePort` wiring, and operator approval of Option B (`orchestrator_pick_from_pool`, 2026-12-02).
  - Wave 3A (`#274`, `b267de28`, [WAVE3A_GATE1_WALKTHROUGH.md](WAVE3A_GATE1_WALKTHROUGH.md)) — live supervision nudging/wakes (`"wave3-supervision-v1"`), `CoordRole.WORKFLOW`, and Tier-A `CalibrationReplayGrant`.

---

## 1. Scope, Boundaries & Untouched Seams

### 1.1 Wave 2D deliverables

Wave 2D delivers three tightly coupled backend capabilities inside `oc_workflow/` and `oc_controller.py` while preserving backward-compatible artifact validation, status, and reconciliation for merged legacy contracts (`"wave1-statechart-v1"`, `"wave2-statechart-v1"`, `"wave2-supervision-v1"`, `"wave3-supervision-v1"`, `"wave3-calibration-replay-v1"`) with an explicit fail-closed grandfathering boundary for pre-existing 7-key `"wave2-statechart-v1"` snapshots (§2.1):

1. **Live `WorkflowEngine` statechart-v2 dispatch-loop integration (`oc_workflow/engine.py`, `oc_workflow/restart.py`, `oc_workflow/store.py`, `oc_workflow/staging.py`):**
   - Wire `StageRouteSelector`, `resolve_stage_bindings`, `record_stage_output_in_tx`, `invalidate_downstream_stage_outputs_in_tx`, `read_stage_outputs_in_tx`, `merge_parallel_branches_deterministic`, `render_workflow_view`, and `WorkflowQueueService` promotion directly into `WorkflowEngine` admission, tick/dispatch, result settlement, parallel join/merge, gate resolution, terminal cleanup, and crash/restart recovery.
   - Dispatch cleanly on `semantics_version` so `"wave1-statechart-v1"` keeps its exact Wave 1 execution path; newly admitted 8-key `"wave2-statechart-v1"` (carrying `"spec_toml"`) and `"wave2-statechart-v2"` runs execute the full statechart-v2 lifecycle with tamper-evident snapshot reconstruction, SQLite-backed durable quota accounting (`SqliteQuotaLedger` + boot reconciliation barrier, or host-side atomic dual-ceiling Tx 1/Tx 2 holds for any external `QuotaLedgerPort`), explicit reservation execution-lifecycle states, and single-transaction state + output + lease checks; and pre-existing legacy 7-key `"wave2-statechart-v1"` snapshots (lacking `"spec_toml"`) retain read-only validation, status inspection, and protected reconciliation/exit with new live dispatch held (§2.1).
2. **Operator-approved Option B (`orchestrator_pick_from_pool`, decided 2026-12-02):**
   - Enable `selection_policy = "orchestrator_pick_from_pool"` on `StageRoutePool` slots in `"wave2-statechart-v2"` workflows (`"wave2-statechart-v1"` remains strictly `"host_auto_fallback"`).
   - Provide a host-clamped on-the-fly route selection API (`submit_orchestrator_route_pick`) callable strictly by `Role.ORCHESTRATOR` (`CoordRole.ORCHESTRATOR`) over the trusted orchestrator MCP channel for runs it is authorized to steer; worker-direct (`Role.JOB`) and any non-`Role.ORCHESTRATOR` selection is unconditionally refused.
   - Validate candidate `(route_id, reasoning_effort)` strictly inside the workflow-approved coupled pool list and `max_reasoning_effort` ceiling, enforce `ModelCatalog` + mandatory durable `QuotaLedger` reservation/settlement, record a host-authoritative `workflow.route_selected` audit event bound to `(run_id, stage_id, step_id, attempt_no, spawn_seq, workflow_plan_digest, route_pools_digest)` with host-derived actor and host-stamped timestamp, and preserve the `host_auto_fallback` default whenever `-o` has not picked or when `-o`'s pick is unavailable or quota-exhausted.
3. **PRD L3 workflow-layer configuration overrides & named skill-set integration ([prd_l3.md#workflow-integration-and-review](../../prd_l3.md#workflow-integration-and-review), `cd97d7d3`):**
   - Introduce `SEMANTICS_VERSION_WAVE2_STATECHART_V2 = "wave2-statechart-v2"` with versioned canonical plan-digest inputs (`effective_config_digest` and `resolved_skill_sets_digest`) bound into `workflow_plan_digest`, the closed **28-key** `oc_controller.py` `workflow_run_lease` covered body, `OperatorDisplayConfirmation`, `make_wave2_statechart_admit_fn`, `workflow_runs.state_json` `state_meta` reconciliation, and `restart.py` resume re-verification.
   - Consume PRD L's effective-configuration resolver and skill-set catalog strictly through narrow host ports (`EffectiveConfigResolverPort`, `SkillSetCatalogPort`) without hardcoding L3's open `(decision needed)` scalar precedence choice, while enforcing L3's host policy floor, privacy/attribution defaults, canonical `(provider_id, model_id, model_version?, reasoning_effort?)` selectors reusing N1's pool vocabulary, strict exhaustive-coverage default + explicit opt-out preview, cross-layer conflict refusal, `dir_fd + O_NOFOLLOW` host-state custody + byte-exact SHA-256 pinning, secret-free MCP broker references, closed security-delta triggers, and PRD N's pinned-snapshot live-migration rule.

### 1.2 Shared ownership boundaries & explicit non-goals

- **Shared boundaries preserved:**
  - **PRD L** owns the common layered configuration contract, scalar precedence resolution, skill-set registry/folder composition rules, and conflict diagnostics (consumed by PRD N via `EffectiveConfigResolverPort` and `SkillSetCatalogPort`).
  - **PRD I4d** owns provider-specific controls, account-managed vs. local control verification, and provider child-environment wiring.
  - **PRD N** owns `workflow@1` schema, pure compilation, digest pinning, `WorkflowRunLease` admission/reconciliation/revocation, `WorkflowEngine` dispatch lifecycle, and `oc_controller.py` typed lease validation.
- **Untouched seams in Wave 2D:** `oc-sandbox`, `oc-bridge.py`, `apps/dashboard/**`, `tools/dashboard/**`, `docs/prds/prd_n3.md`, provider relays, and authored deterministic step runtimes (Wave 3) are not modified.
- **No silent hot-reload or conflict-resolution patches:** Per L3, cross-layer skill-set/config conflicts fail closed and direct the operator to fix source definitions out of band. Changes to a running workflow follow PRD N's unified rule (pinned to starting digests; live migration requires fresh Tier-A `WorkflowRunLease` at a full quiescent safe-point).

---

## 2. Live `WorkflowEngine` Statechart-v2 Dispatch-Loop Integration

### 2.1 Engine wiring, tamper-evident snapshot reconstruction & durable `SqliteQuotaLedger`

`WorkflowEngine.__init__` accepts optional Wave 2D collaborators (defaulting to `None` so every existing Wave 1 caller and test continues working unchanged):

- `route_catalog: StageRouteCatalogPort | None = None`
- `quota_ledger: QuotaLedgerPort | None = None`
- `queue_service: WorkflowQueueService | None = None`
- `merge_runner: MergeContainerRunner | None = None`
- `effective_config_resolver: EffectiveConfigResolverPort | None = None`
- `skill_set_catalog: SkillSetCatalogPort | None = None`
- `subtree_authorizer: OrchestratorSubtreeAuthorizerPort | None = None`

#### Durable `SqliteQuotaLedger` & Boot Reconciliation Barrier

`QuotaLedgerPort` (`oc_workflow/supervision_policy.py:91-97`) defines `has_headroom`, `reserve`, `settle`, and `release`; its Wave 2A/2C implementation `InMemoryQuotaLedger` (`supervision_policy.py:100`) keeps balances only in process memory and loses them on restart. To prevent post-restart quota over-admission and eliminate reserve-vs-audit split-brain (`statechart_v2.py:2304`):

1. **Production `SqliteQuotaLedger` (backed by `WorkflowStore` SQLite DB):**
   - Implements `QuotaLedgerPort` (`has_headroom`, `reserve`, `settle`, `release`) **plus** an additive `TransactionalQuotaLedgerPort` protocol exposing:
     - `reserve_in_tx(conn, *, run_id: str, route_id: str, max_cost_microusd: int, idempotency_key: str) -> QuotaReservation`
     - `settle_in_tx(conn, reservation_id: str, *, actual_cost_microusd: int) -> None`
     - `release_in_tx(conn, reservation_id: str) -> None`
     - `reconcile_on_boot_in_tx(conn, *, now_us: int) -> BootQuotaReconcileReport`
   - **Trusted `run_id` binding, budget-row seeding & dual-scope admission ceiling enforcement (inside ONE `BEGIN IMMEDIATE` tx):**
     - **Admission ceiling vs. observed actual spend:** Both `SqliteQuotaLedger` and the external host-side hold enforce hard **pre-launch admission ceilings** on admitted reservations (`<= limit_microusd` / `run_cap`, since providers meter actual usage post-hoc unless an independently enforceable pre-launch provider envelope is configured; cf. `statechart_v2.py:2325-2349, 2433`). When observed `actual_cost_microusd` exceeds `reserved_microusd`, host accounting immediately captures the full observed overage (`MAX(reserved_microusd, COALESCE(actual_cost_microusd, reserved_microusd))` across ALL non-pending active/uncertain states — including `'pending_settle'` AND `'retained_uncertain'` on deterministic conflict — and full `actual_cost_microusd` into `settled_microusd` upon settlement), blocking subsequent paid admissions AND pre-launch `'reserved_unstarted' -> 'dispatched_inflight'` transitions across both scopes whenever the overage exhausts remaining headroom.
     - **Explicit budget-row seeding & fail-closed missing-scope semantics:** Phase A run admission deterministically seeds `workflow_quota_budgets(budget_scope='run:<run_id>', limit_microusd=run_cap, settled_microusd=0, updated_at_us=issued_at_us)` inside its admission `BEGIN IMMEDIATE` tx (and Tx 1 / `reserve_in_tx` idempotently seeds `'run:<run_id>'` via `INSERT OR IGNORE` from the immutable pinned lease/snapshot `run_cap` for runs migrated from pre-Wave-2D DBs, never overwriting an existing `limit_microusd` or `settled_microusd`). Route ceilings (`'route:<route_id>'`) MUST be pre-configured in `workflow_quota_budgets` by host policy; any missing `'route:<route_id>'` row fails closed with `WorkflowPolicyError("MISSING_ROUTE_QUOTA_BUDGET", ...)` (never treated as unlimited). Every fenced settlement `UPDATE workflow_quota_budgets SET settled_microusd = settled_microusd + ?, updated_at_us = ? WHERE budget_scope = ?` MUST assert `cursor.rowcount == 1` (failing closed with `WorkflowPolicyError("MISSING_QUOTA_BUDGET_SCOPE", ...)` rather than silently dropping settled spend).
     - `reserve_in_tx` requires an explicit `run_id: str` and verifies/cross-binds it against the active `workflow_runs` row and `workflow_route_reservations.run_id` inside the same `BEGIN IMMEDIATE` transaction (never trusting a caller-supplied budget ceiling).
     - Enforces **both** ceilings on `workflow_quota_budgets` atomically before mutating either budget row:
       1. **Route ceiling (`budget_scope = f"route:{route_id}"`):** `settled_microusd + active_held_for_route + max_cost_microusd <= limit_microusd` (computed over `workflow_route_reservations WHERE route_id = ?`, summing `MAX(reserved_microusd, COALESCE(actual_cost_microusd, reserved_microusd))` across all non-pending active/uncertain states `('reserved_unstarted', 'dispatched_inflight', 'pending_settle', 'pending_release', 'retained_uncertain')` plus per-claim `MAX(reserved_microusd)` for `'pending_reserve'`, indexed by `idx_workflow_route_reservations_route_status`).
       2. **Run-wide ceiling (`budget_scope = f"run:{run_id}"`):** `settled_microusd + active_held_for_run + max_cost_microusd <= run_cap` (where `run_cap` is derived strictly from the run's immutable snapshot/lease budget cap, using the identical conservative active-hold formula).
     - If **either** ceiling would be exceeded, `reserve_in_tx` returns `QuotaReservation(admitted=False, reason="route_budget_exhausted" | "run_budget_exhausted")` with **zero DB mutation** (aligning with `oc_workflow/supervision_policy.py:84-97` so `StageRouteSelector` at `statechart_v2.py:2434-2455` can cleanly fall back to the next candidate route in the pool; if every pool entry returns `admitted=False`, `StageRouteSelector` raises `ROUTE_QUOTA_EXHAUSTED`). `settle_in_tx` and `release_in_tx` atomically update **both** `'route:<route_id>'` and `'run:<run_id>'` budget rows in the same transaction (`rowcount == 1` verified on both).
   - **Mandatory boot reconciliation admission barrier:** `SqliteQuotaLedger` maintains a `_boot_reconciled: bool = False` gate (lifted strictly AFTER `reconcile_on_boot_in_tx(conn)` commits inside `restart.py:reconcile_route_reservations_on_boot`). Any call to `reserve(...)` or `reserve_in_tx(...)` before reconciliation completes fails closed with `WorkflowPolicyError("QUOTA_LEDGER_NOT_RECONCILED", ...)`. `WorkflowEngine.for_production(...)` refuses a non-durable `InMemoryQuotaLedger` when `plan.route_kind == "live"` (`DURABLE_QUOTA_LEDGER_REQUIRED`).
   - **Atomic single-TX reservation:** With `SqliteQuotaLedger`, `reserve_in_tx(conn, run_id=..., ...)` + `workflow_route_reservations` insert (`status = 'reserved_unstarted'`, non-null `reservation_id`) + `workflow.route_selected` event + `audit_log` append + `workflow_steps` update all commit or roll back atomically in ONE `BEGIN IMMEDIATE` transaction — a failure in `audit_log.append()` or a subsequent parallel branch rolls back the entire transaction cleanly with zero orphaned quota slots.
2. **External / non-SQLite `QuotaLedgerPort` path (canonical slot-group claim + durable call frontier + host-side atomic dual-ceiling hold + 3-step commit boundary + replay-safe external contract + host-owned boot reconciler):**
   - `SqliteQuotaLedger` is the mandatory production default (`WorkflowEngine.for_production(...)` requires a durable ledger and refuses `InMemoryQuotaLedger` for live runs). Because the existing 4-method `QuotaLedgerPort.reserve(idempotency_key, route_id, max_cost_microusd)` (`oc_workflow/supervision_policy.py:91-97`) takes no `run_id`, an external ledger cannot enforce the lease's run-wide spend cap across different routes on its own. Any injected external `QuotaLedgerPort` is therefore **strictly gated by a durable canonical slot-group claim (`workflow_route_slot_claims`), durable per-candidate pre-call frontier (`remote_attempted_at_us`), and atomic host-side dual-ceiling hold in SQLite (`workflow_quota_budgets` + `workflow_route_reservations`)** before any external `reserve()` call is issued.
   - **External `QuotaLedgerPort` Replay-Safety, Linearizable Key-Closure & Conflict-Classification Contract (required on the existing 4-method port):**
     - `reserve(idempotency_key=K, route_id=R, max_cost_microusd=C)` MUST be **linearizable and irreversibly idempotent** on `idempotency_key=K`: (a) replaying with `K` and the identical scope/amount MUST return the existing `reservation_id` rather than double-charging, while replaying `K` with mismatched scope or amount MUST fail closed with `WorkflowQuotaConflictError(code="QUOTA_RESERVE_CONFLICT")`; and (b) **irreversible terminal key closure:** once the ledger returns a terminal refusal (`admitted=False`) OR completes `release(reservation_id)` / `settle(reservation_id, X)` for `K`, `K` MUST remain irreversibly closed / non-reopening across the entire unresolved sender lifetime — any delayed original `reserve(idempotency_key=K, ...)` arriving after cleanup/refusal MUST return the same closed/refused (or conflict) result and NEVER open a new reservation. **Up-front adapter admission gate:** any external non-SQLite `QuotaLedgerPort` injected for live Wave 2D execution MUST satisfy this linearizable irreversible-key-closure contract (`supports_irreversible_key_closure is True`); non-compliant external adapters are excluded up front at `WorkflowEngine` construction / `for_production(...)` (`WorkflowPolicyError("UNSUPPORTED_EXTERNAL_QUOTA_LEDGER_CONTRACT", ...)`), never admitted to live Wave 2D runs.
     - `release(reservation_id)` MUST be **idempotent / replay-safe**: re-calling `release(reservation_id)` on an already-released `reservation_id` MUST succeed cleanly as a no-op (zero double-crediting), and calling `release()` on an already-settled `reservation_id` MUST raise `WorkflowQuotaConflictError(code="QUOTA_RELEASE_CONFLICT")` (never un-settling spend).
     - `settle(reservation_id, actual_cost_microusd=X)` MUST be **idempotent / replay-safe**: re-calling `settle(reservation_id, actual_cost_microusd=X)` with the identical `X` on an already-settled `reservation_id` MUST succeed cleanly as a no-op (zero double-debiting), while a conflicting amount `Y != X` (or settling an already-released reservation) MUST raise `WorkflowQuotaConflictError(code="QUOTA_SETTLE_CONFLICT")`.
     - **Uniform error-class branching (dispatch/settlement, compensation, terminal disposition, and boot reconciler):**
       - **Possibly-sent `'pending_reserve'` replay (`remote_attempted_at_us IS NOT NULL` ONLY — never-submitted rows with `remote_attempted_at_us IS NULL` are retired directly in SQLite to `'released'` with ZERO external `reserve()` calls):**
         - Recovered `reservation_id` -> record `reservation_id`, clear `active_candidate_key`, transition to `'pending_release'` -> call `release(reservation_id)` outside lock (applying the `release()` rules below).
         - Refused (`admitted=False`, irreversibly closed on the linearizable external ledger so no delayed original caller can reopen `K`) -> transition to `'released'` (`reservation_id = NULL`) and clear `active_candidate_key`.
         - **Transient error on `reserve()` replay** -> keep `'pending_reserve'` (`reservation_id = NULL`, `remote_attempted_at_us IS NOT NULL`, `active_candidate_key` preserved) retaining its hold across restarts and enqueue background reconciliation (during boot recovery, keep `_boot_reconciled = False`, failing closed on all new admissions until resolved).
         - **Deterministic terminal conflict (`WorkflowQuotaConflictError`) or unrecoverable unknown outcome** -> fence to `'retained_uncertain'` (`reservation_id = NULL`), emit `workflow.quota_terminal_conflict`, and stop retrying.
       - **`release(reservation_id)`:** success (including idempotent already-released) -> `'released'` (transitioning `workflow_route_slot_claims.claim_status -> 'released'` once all rows for that `(slot_group, dispatch_nonce)` are `'released'`); **transient error** -> keep `'pending_release'` (retaining hold and claim across restarts, log `workflow.quota_release_deferred`, retry asynchronously); **`WorkflowQuotaConflictError("QUOTA_RELEASE_CONFLICT")`** -> fence to `'retained_uncertain'` (emit `workflow.quota_terminal_conflict`, stop retrying).
       - **`settle(reservation_id, X)`:** success (including idempotent identical `X`) -> fenced short tx transitions `'pending_settle' -> 'settled'` AND atomically increments `workflow_quota_budgets.settled_microusd += X` for **both** `'route:<route_id>'` and `'run:<run_id>'` (asserting `rowcount == 1` on both); **transient error** -> keep `'pending_settle'` (retaining `MAX(reserved_microusd, COALESCE(actual_cost_microusd, reserved_microusd))` hold across restarts, log `workflow.quota_settle_deferred`, retry asynchronously); **`WorkflowQuotaConflictError("QUOTA_SETTLE_CONFLICT")`** -> fence to `'retained_uncertain'` (preserving `actual_cost_microusd` so `MAX(reserved_microusd, COALESCE(actual_cost_microusd, reserved_microusd))` remains held through conflict, terminal disposition, and repeated restarts until independently reconciled with zero double-charge, emit `workflow.quota_terminal_conflict`, stop retrying).
   - **Canonical slot-group claim, durable pre-call frontier, ledger-authority binding & host-side atomic dual-ceiling hold (enforced in Tx 1, maintained across Step 2, and re-verified in Tx 2):**
     - Each candidate route attempt derives a distinct per-candidate `quota_idem_key = domain_sha256("oc-wf-quota-idem-v2:", {"run_id": run_id, "step_id": step_id, "slot_id": slot_id, "branch_id": branch_id, "subagent_id": subagent_id, "spawn_seq": spawn_seq, "dispatch_nonce": dispatch_nonce, "route_id": candidate_route_id, "reasoning_effort": candidate_reasoning_effort})` and stores `dispatch_nonce TEXT NOT NULL` and `ledger_authority_id TEXT NOT NULL` on `workflow_route_reservations` (§5).
     - **Immutable durable ledger-authority binding:** Every `workflow_route_reservations` row records `ledger_authority_id` (non-empty trimmed identifier; `"sqlite"` is strictly reserved for Path A `SqliteQuotaLedger`, and Path B external `QuotaLedgerPort` MUST supply a non-empty, non-whitespace-only authority identifier `!= "sqlite"`). Switching the injected `QuotaLedgerPort` across restart (or between Path A and Path B) while any unresolved reservation (`status NOT IN ('released', 'settled')`) exists MUST fail closed (`WorkflowPolicyError("QUOTA_LEDGER_AUTHORITY_MISMATCH", ...)`, keeping `_boot_reconciled = False`), never reinterpreting unresolved rows or releasing host holds against a different ledger.
     - **Single canonical group owner (`workflow_route_slot_claims`):** A partial unique index `idx_workflow_route_slot_claims_one_active ON workflow_route_slot_claims (run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq) WHERE claim_status != 'released'` enforces that AT MOST ONE active canonical claim (bound to ONE `dispatch_nonce`) can exist per slot group before remote call authorization. If a competing or retried scheduler targets the same `(run_id, lane_key, step_id, attempt_no)` while any active claim or unresolved `'pending_reserve'` row exists from a prior `dispatch_nonce`, Tx 1 **fails closed (`SLOT_RESERVATION_CLAIM_CONFLICT`)** with zero inserted candidate rows and zero remote calls.
     - **Exact dual-ceiling & conservative overage accounting:** Every host-side ceiling calculation in SQLite counts **both** durable settled spend (`workflow_quota_budgets.settled_microusd` for `'run:<run_id>'` and `'route:<route_id>'`, failing closed with `MISSING_ROUTE_QUOTA_BUDGET` if a candidate route lacks a configured `'route:<route_id>'` row) **and** all potentially active/uncertain reservations in `workflow_route_reservations`:
       - `active_non_pending`: **`SUM(MAX(reserved_microusd, COALESCE(actual_cost_microusd, reserved_microusd)))`** unconditionally across ALL non-pending active/uncertain rows (`status IN ('reserved_unstarted', 'dispatched_inflight', 'pending_settle', 'pending_release', 'retained_uncertain')`). Because `actual_cost_microusd` is preserved when `'pending_settle'` fences to `'retained_uncertain'` on deterministic conflict, the greater known observed spend remains durably held across `'pending_settle'`, `'retained_uncertain'`, terminal run disposition, and repeated restarts on BOTH `'route:<route_id>'` and `'run:<run_id>'` until independently reconciled (with zero double-charge when final reconciliation transitions `'retained_uncertain'` to `'settled'` and increments `settled_microusd` once).
       - `active_pending_hold` (per-claim mutually exclusive fallback accounting): group all `'pending_reserve'` rows by **`(run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq, dispatch_nonce)`** (including `dispatch_nonce`) and sum **`MAX(reserved_microusd)` per `(slot_group, dispatch_nonce)`** for `'run:<run_id>'` (and per `(slot_group, dispatch_nonce, route_id)` for `'route:<route_id>'`). Only mutually exclusive fallback candidates inside ONE canonical `dispatch_nonce` claim share a `MAX()` hold; distinct claims/nonces ALWAYS sum conservatively.
     - **Host-side 11-tuple replay parity:** If an existing `workflow_route_reservations` row already carries `quota_idem_key`, replay MUST match the identical 11-tuple scope, authority, and amount `(run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq, dispatch_nonce, ledger_authority_id, route_id, reasoning_effort, reserved_microusd)`; any mismatch fails closed deterministically with `WorkflowQuotaConflictError("QUOTA_RESERVE_CONFLICT")` (zero mutation, zero remote call).
     - **Hold persistence & fenced release/settlement:** The durable SQLite claim and hold committed in Tx 1 stay in force across all external `reserve()` calls and any crash/restart window. Headroom is freed ONLY under documented fenced SQLite transitions (bound to original claim, `dispatch_nonce`, `ledger_authority_id`, expected status, and active run/lease/step): (a) candidate refusal (`admitted=False`), atomic Step 2 sibling retirement on winner journal, or never-submitted (`remote_attempted_at_us IS NULL`) retirement -> `'released'` (`reservation_id = NULL`), (b) confirmed remote `release(reservation_id)` -> `'released'`, or (c) confirmed remote `settle(reservation_id, actual_cost_microusd)` -> `'settled'` with atomic `settled_microusd += actual_cost_microusd` (`rowcount == 1` verified) on both `'route:<route_id>'` and `'run:<run_id>'` rows in `workflow_quota_budgets`. Every `'pending_reserve'`, `'pending_release'`, `'pending_settle'`, `'dispatched_inflight'`, and `'retained_uncertain'` row continues holding its full conservative `MAX(reserved_microusd, COALESCE(actual_cost_microusd, reserved_microusd))` spend against both ceilings.
   - When a caller injects a non-transactional `QuotaLedgerPort`, `WorkflowEngine` executes a strict **3-step commit boundary** (never invoking external `reserve()` while holding an uncommitted SQLite write lock):
     1. **Tx 1 (`BEGIN IMMEDIATE` -> `COMMIT` BEFORE external call):** Verify active run/lease/epoch/step fences, verify zero active `workflow_route_slot_claims` or unresolved `'pending_reserve'` rows exist for `(run_id, lane_key, step_id, attempt_no)` from any prior `dispatch_nonce` (`SLOT_RESERVATION_CLAIM_CONFLICT`), ensure `'run:<run_id>'` is seeded in `workflow_quota_budgets` (`INSERT OR IGNORE` from immutable lease/snapshot `run_cap`), verify every candidate route has a configured `'route:<route_id>'` ceiling row (`MISSING_ROUTE_QUOTA_BUDGET`), enforce 11-tuple replay parity, filter out any candidate individually exceeding remaining route or run headroom, and check atomically that `settled_microusd + active_non_pending + existing_pending_hold + sum_over_new_claim_groups(MAX(reserved_microusd)) <= run_cap` (and the equivalent per-route ceiling for every single-route/candidate hold). If any slot group has zero eligible candidates or either combined worst-case ceiling would be exceeded, **fail closed in Tx 1** (`ROUTE_QUOTA_EXHAUSTED` with `run_budget_exhausted` | `route_budget_exhausted`) with **zero DB mutation and zero external `reserve()` calls**. Otherwise insert the canonical `workflow_route_slot_claims` row (`claim_status = 'claimed'`, `dispatch_nonce`, `pick_seq` bound to the exact live `workflow_route_picks.pick_seq` observed in Tx 1 or `NULL` if no pick existed, `active_candidate_key = NULL`, `winner_idem_key = NULL`) and the eligible `workflow_route_reservations` intent row(s) (`status = 'pending_reserve'`, `dispatch_nonce`, `ledger_authority_id`, `reservation_id = NULL`, `remote_attempted_at_us = NULL`), then **COMMIT** to hold the budget durably and release the SQLite write lock. Two concurrent dispatches on different routes sharing a run ceiling (or two schedulers racing on the same pending step with different nonces) are strictly serialized by `BEGIN IMMEDIATE`: only the first claim commits, and the second fails closed in Tx 1 before calling the external ledger.
     2. **External Call (OUTSIDE any SQLite tx, durable pre-call frontier + atomic winner-journal & sibling retirement):** For each branch/slot claim group in the Tx 1-filtered eligible groups:
        - **Pre-call durable frontier (BEFORE remote `reserve()` on candidate `i`):** Execute a short fenced `BEGIN IMMEDIATE` tx verifying `claim_status == 'claimed'`, `dispatch_nonce == <batch_nonce>`, `active_candidate_key IS NULL`, `winner_idem_key IS NULL`, and zero active siblings in that group, then atomically set `workflow_route_slot_claims.active_candidate_key = <key_i>` AND `workflow_route_reservations.remote_attempted_at_us = <wall_now>` for `<key_i>` and **COMMIT** before any remote I/O. (Invariant: at most ONE *unresolved* `'pending_reserve'` candidate per slot group has `remote_attempted_at_us IS NOT NULL` — matching `active_candidate_key` — at any instant; refused prior candidates retain their historical `remote_attempted_at_us` audit timestamp after moving to `'released'`.)
        - **Invoke `quota_ledger.reserve(idempotency_key=quota_idem_key, route_id=..., max_cost_microusd=...)` outside SQLite.**
        - **On refusal (`admitted=False`):** Short fenced `BEGIN IMMEDIATE` tx marks candidate `i` `'released'` (`reservation_id = NULL`, `actual_cost_microusd = 0`, preserving its historical `remote_attempted_at_us` timestamp) AND clears `workflow_route_slot_claims.active_candidate_key = NULL` (immediately shrinking that slot group's remaining `MAX` hold and unblocking the frontier for candidate `i+1`).
        - **On success (`admitted=True`) — ATOMIC winner journal + never-submitted sibling retirement (BEFORE invoking the next branch):** In ONE short fenced `BEGIN IMMEDIATE` tx, journal `reservation_id` (`status = 'reserved_unstarted'`), set `workflow_route_slot_claims.winner_idem_key = <key_i>` and `active_candidate_key = NULL`, **AND atomically retire all remaining never-submitted sibling fallback rows in that exact `(slot_group, dispatch_nonce)`** (`UPDATE workflow_route_reservations SET status = 'released', settled_at_us = ? WHERE run_id = ? AND lane_key = ? AND step_id = ? AND attempt_no = ? AND slot_id = ? AND spawn_seq = ? AND dispatch_nonce = ? AND quota_idem_key != ? AND status = 'pending_reserve' AND remote_attempted_at_us IS NULL AND reservation_id IS NULL`). Because unused siblings retire atomically with winner journaling, `active_non_pending + active_pending_hold` NEVER double-counts winner + skipped fallbacks and a mid-Step-2 crash NEVER leaves a skipped sibling in `'pending_reserve'`.
     3. **Tx 2 (`BEGIN IMMEDIATE` -> `COMMIT` AFTER external calls):** Re-verify active run/lease/epoch/step fences, canonical `workflow_route_slot_claims` ownership (`dispatch_nonce`, `winner_idem_key`), AND exact route-pick stability against `workflow_route_slot_claims.pick_seq` (if `pick_seq IS NULL`, assert zero live unconsumed picks exist for that slot; if `pick_seq IS NOT NULL`, consume strictly `WHERE ... AND pick_seq = ? AND consumed_at_us IS NULL AND invalidated_at_us IS NULL` asserting `rowcount == 1`), **FIRST defensively retire any residual never-submitted `'pending_reserve'` sibling rows (`remote_attempted_at_us IS NULL AND reservation_id IS NULL`)** (ordered strictly *before* budget verification so Tx 2 can never double-count or falsely deny an otherwise admissible single winner), **THEN** re-verify exact combined `'run:<run_id>'` and `'route:<route_id>'` ceilings for the acquired winners, transition `workflow_route_slot_claims.claim_status -> 'leased'`, append `workflow.route_selected` + `audit_log`, and advance `workflow_steps -> 'leased'`. On any `BaseException` during Tx 1, Step 2, or Step 3, `_compensate_external_reservations_non_lossy(store, quota_ledger, *, dispatch_nonce, ledger_authority_id, ...)` **resolves the full committed `(run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq)` authoritatively from SQLite by the pre-held `dispatch_nonce` (`WHERE dispatch_nonce = ?`, indexed by `idx_workflow_route_slot_claims_nonce`)** — working identically even under default global scheduling (`schedule_next_step_v2(run_id=None)`) when interrupted after Tx 1 commits before `tx1_result` returns `(run_id, step_id)`, and never relying solely on a process-local `external_acquired` list:
        - First check **exact durable same-nonce Tx 2 commit evidence** in a fenced `BEGIN IMMEDIATE` tx: ONLY `workflow_route_slot_claims.claim_status == 'leased'` (matching `dispatch_nonce` — written exclusively inside Tx 2's atomic commit) proves Tx 2 committed! Do NOT treat `workflow_steps.status != 'pending'` alone as proof of Tx 2 commit, because concurrent cancellation (`oc_workflow/store.py:2607-2614`) can transition a still-pending step to `'cancelled'`. If `claim_status == 'leased'`, compensation exits without releasing the leased winners (ownership belongs to the live step/launch lifecycle or same-process unlaunched-lease reaper below).
        - Otherwise (`claim_status == 'claimed'`, including when a concurrent cancellation moved the step to `'cancelled'`), verify `ledger_authority_id` matches the active ledger, and inside that fenced tx: (a) transition **every** committed `'reserved_unstarted'` row for that `dispatch_nonce` to `'pending_release'` (rows already moved to `'pending_release'`/`'released'`/`'retained_uncertain'` by an independently durable §2.3 terminal disposition are left untouched so there is zero ambiguous cleanup gap), (b) retire ALL never-submitted `'pending_reserve'` rows (`remote_attempted_at_us IS NULL AND reservation_id IS NULL`) directly to `'released'` with zero external `reserve()` calls, and (c) snapshot the AT MOST ONE unresolved possibly-sent row (`status == 'pending_reserve' AND remote_attempted_at_us IS NOT NULL` matching `active_candidate_key`) plus all `'pending_release'` winners. Outside the SQLite lock, call `quota_ledger.release(reservation_id)` on each `'pending_release'` winner and idempotent `quota_ledger.reserve(...)` on the unresolved possibly-sent row using the uniform transient-vs-conflict rules above, transitioning `claim_status -> 'released'` once all rows for that `(slot_group, dispatch_nonce)` are `'released'`.
     4. **Bounded same-process live recovery owner at BOTH outer transaction-to-caller boundaries (no daemon reboot required):**
        - **Outer recovery guard + `WorkflowEngine._reap_stale_dispatch_claims_and_unlaunched_leases()`** (executed under an outer `try` covering Tx 1 + Step 2 + Tx 2 using the pre-generated `dispatch_nonce`, AND on every `schedule_next_step_v2` / periodic supervisor sweep):
          - **Post-Tx-1 / pre-Step-2 interruption (`claim_status == 'claimed'` with no active in-process dispatch token for `dispatch_nonce`):** Resolves full committed identity via `idx_workflow_route_slot_claims_nonce` and retires any never-submitted claim (`remote_attempted_at_us IS NULL` on all rows) directly in SQLite (`'pending_reserve' -> 'released'`, `claim_status -> 'released'`, zero external calls) or drives the DB-derived compensator above if any winner/possibly-sent row exists.
          - **Post-Tx-2 / pre-return interruption (`claim_status == 'leased'` + `workflow_steps.status == 'leased'` + `workflow_route_reservations.status == 'reserved_unstarted'` with no active in-process launch handle for `dispatch_nonce` past the bounded unlaunched grace window):** Either delivers a launch handle whose execution enters the **exact same single-use durable CAS launch transition** as the normal launch path (`UPDATE workflow_route_reservations SET status = 'dispatched_inflight', dispatched_at_us = ? WHERE quota_idem_key = ? AND dispatch_nonce = ? AND status = 'reserved_unstarted'` asserting `rowcount == 1` across every reservation in the dispatch, alongside the pre-launch dual-ceiling overage recheck) OR fences and retires the unlaunched lease cleanly (`'reserved_unstarted' -> 'pending_release' -> 'released'`, updating the unlaunched step under the `(lease_epoch, attempt_no)` fence) — guaranteeing eventual clean retirement or strictly at-most-one launch in the same process without requiring another daemon boot.
   - **Host-owned boot / crash recovery (`restart.py:reconcile_route_reservations_on_boot`, Path B in Phase E):** First verifies `ledger_authority_id` on every unresolved row (`QUOTA_LEDGER_AUTHORITY_MISMATCH` fails closed with `_boot_reconciled = False`), then runs strictly outside SQLite write locks for every remote `reserve()` / `release()` / `settle()` call using short fenced per-row `BEGIN IMMEDIATE` updates. Never-submitted `'pending_reserve'` rows (`remote_attempted_at_us IS NULL`) are retired directly in SQLite to `'released'` with **zero** external `reserve()` calls; ONLY unresolved possibly-sent candidates (`status == 'pending_reserve' AND remote_attempted_at_us IS NOT NULL`) are replayed via idempotent `reserve()`. Every `'pending_settle' -> 'settled'` commit atomically increments `workflow_quota_budgets.settled_microusd` for both `'route:<route_id>'` and `'run:<run_id>'` (`rowcount == 1`). The admission barrier stays closed until zero `'pending_reserve'` rows remain, while any `'pending_release'`, `'pending_settle'`, or `'retained_uncertain'` rows remain conservatively counted using `MAX(reserved_microusd, COALESCE(actual_cost_microusd, reserved_microusd))` across repeated boots.

#### Tamper-evident snapshot persistence, reconstruction & legacy 7-key grandfathering boundary (`workflow_spec_snapshots.plan_json`)

- `"wave1-statechart-v1"` keeps `require_snapshot_integrity(...)` and its Wave 1 live execution path unchanged.
- `"wave2-statechart-v1"` keeps its exact existing `plan_body`, `workflow_plan_digest`, and 26-key lease body unchanged (zero legacy digest drift), with an explicit fail-closed grandfathering boundary between **newly admitted 8-key snapshots** and **pre-existing Wave 2C 7-key snapshots**:
  - **Newly admitted Wave 2D `"wave2-statechart-v1"` runs (8-key envelope):** `make_wave2_statechart_admit_fn` persists the extended **8-key** lock envelope (`7 Wave 2C keys + "spec_toml"`). `verify_wave2_statechart_snapshot_integrity(...)` constant-time verifies `hmac.compare_digest(domain_sha256(SPEC_DIGEST_DOMAIN, spec_toml), expected_spec_digest)` alongside the existing digests and reconstructs `CompiledWave2StatechartPlan` against the pinned snapshot digests; 8-key runs execute the full Wave 2D live dispatch loop and resume cleanly across restarts.
  - **Pre-existing legacy 7-key `"wave2-statechart-v1"` snapshots** (`oc_workflow/controller_adapter.py:1930-1940` — containing `plan_body`, `route_pools_digest`, `semantics_version`, `spec_digest`, `stage_contracts_digest`, `workflow_id`, `workflow_plan_digest`, with **no** `"spec_toml"`):
    - **Permitted (read-only artifact validation, status & protected exit):** `verify_wave2_statechart_snapshot_integrity(...)` in validation mode accepts the 7-key envelope so existing 26-key leases, `state_meta` reconciliation, read-only status/history inspection, and protected terminal exit (`stop_paused_run`, cancellation, or revocation applying §2.3 cleanup of worker reservations, lane leases, timers, awakeables, and route reservations) continue functioning cleanly with original digests and metadata preserved.
    - **Strictly refused (fail-closed — ZERO live dispatch or unverified resume):** Attempting live statechart-v2 tick/dispatch (`schedule_next_step_v2`) or ANY live Wave 2D resume/reactivation path on a 7-key snapshot fails closed (`LEGACY_SNAPSHOT_MISSING_SPEC_TOML`), holding new dispatch at zero and leaving original `workflow_spec_snapshots`, `spec_digest`, `workflow_plan_digest`, and `state_meta` strictly unchanged. Specifically, `oc_workflow/restart.py` keeps `_verify_run_snapshot_in_tx` (`restart.py:487`) and `_extract_reachable_effects_in_tx` (`restart.py:2561`) available for read-only artifact validation/status WITHOUT conferring live eligibility, and enforces an explicit live-eligibility helper `_is_live_wave2_snapshot_eligible(lock_dict)` across all four live resume/reactivation paths: (i) **automatic boot resume (`restart.py:1936–1979`)** never auto-resumes (even `$0 observe_only`) and pauses with dedicated non-auto-resumable reason `"legacy_snapshot_missing_spec_toml"`; (ii) **staged/batched resume-card eligibility & execution (`restart.py:2388`, `3025`)** excludes 7-key runs with `"legacy_snapshot_missing_spec_toml"` and refuses execution fail-closed; (iii) **direct operator resume (`restart.py:3511`)** refuses with `WorkflowPolicyError("LEGACY_SNAPSHOT_MISSING_SPEC_TOML", ...)`; and (iv) **reactivation via reconciliation** retains `"legacy_snapshot_missing_spec_toml"` when clearing `needs_reconcile` so reconciliation never reactivates a 7-key run to `'running'`.
    - **Required recovery / safe disposition for an existing 7-key run:**
      1. **Default safe disposition in Wave 2D (mandatory whenever original pinned evidence is unavailable):** Stop, cancel, or revoke the 7-key run through the protected reconciliation path (cleanly releasing worker/lane reservations and finalizing §2.3 disposition while preserving immutable audit history and original snapshot digests), then compile fresh and obtain a **fresh Tier-A `WorkflowRunLease`** creating a new run against a newly pinned 8-key `"wave2-statechart-v1"` (or `"wave2-statechart-v2"`) snapshot.
      2. **Strict provenance precondition for any explicit operator-authorized backfill/resume:** A legacy 7-key run MUST NEVER be migrated or resumed by substituting a current worktree spec or a new/mutated catalog. Any future operator-authorized backfill requires explicit Tier-A operator authorization supplying the exact provenance-bound original `spec_toml` bytes and pinned original inputs/catalog, cryptographically verified in constant time against every existing immutable hash (`spec_digest`, `workflow_plan_digest`, `route_pools_digest`, `stage_contracts_digest`, `plan_body`) before any snapshot migration or Tier-A resume lease is permitted. Whenever those evidence inputs are missing or mismatched, the host fails closed (`LEGACY_SNAPSHOT_MISSING_SPEC_TOML` / `ERR_SNAPSHOT_INTEGRITY_FAILED`) with original snapshot digests/metadata unchanged and **zero** new dispatch, leaving safe terminal stop/re-admission (path 1) as the required exit.
- `"wave2-statechart-v2"` requires a closed lock envelope containing `"spec_toml"`, `"resolved_effective_config"`, and `"resolved_skill_sets_manifest"` alongside the Wave 2C fields, AND commits the complete canonical graph (`stages` including `transitions`, `branches`, `verify_profile`, `max_turns`, `join_policy`, `terminal_outcome`, `evidence_inputs`, `when_guards`), `resolved_bindings`, `route_pools` (including pinned catalog egress/cost/efforts per entry), `effective_config_digest`, `resolved_skill_sets_digest`, `workflow_config_overrides`, `privacy_attribution_snapshot`, and `resolved_skill_sets` directly into `plan_body`.
- **Zero live-config / catalog-price drift on reconstruction:** For `"wave2-statechart-v2"`, `verify_wave2_statechart_snapshot_integrity(...)` checks closed envelope keys, re-hashes `spec_toml` (`SPEC_DIGEST_DOMAIN`), `resolved_effective_config` (`EFFECTIVE_CONFIG_DIGEST_DOMAIN`), `resolved_skill_sets_manifest` (`RESOLVED_SKILL_SETS_DIGEST_DOMAIN`), and `plan_body` (`PLAN_DIGEST_DOMAIN`), constant-time verifies every digest against `expected_*` AND `workflow_runs.state_json` `state_meta` (including at `restart.py:510`), and reconstructs `CompiledWave2StatechartPlan` **strictly from the pinned snapshot data** without re-resolving live workstation/provider config or mutable catalog prices.
- `render_run_workflow_view(run_id)` loads and verifies the snapshot from `workflow_spec_snapshots` and invokes pure `oc_workflow.diagram.render_workflow_view(plan)` so callers always derive stage/binding/pool tables and the allowlisted Mermaid flowchart directly from the pinned compiled plan.

### 2.2 End-to-end dispatch-loop pseudocode

#### Phase A — Queue Promotion, Blocker Refusal & Run Admission (`admit_from_queue_or_direct`)

```python
def admit_from_queue_or_direct(
    actor, plan, inputs, *, queue_id=None, worker_target="workstation",
    autonomy, requested_ttl_us, display_confirmation,
    sandbox_overrides=None, sandbox_skill_sets=(),
):
    assert_store_not_degraded()  # .coord_degraded / unclean-shutdown seal halts first
    # 1. If sandbox_overrides or sandbox_skill_sets are supplied for v2, re-resolve
    #    workstation -> provider -> workflow -> sandbox BEFORE Tier-A lease proposal
    #    so effective_config_digest & resolved_skill_sets_digest cover all 4 layers.
    # 2. Pure compile + fresh anti-forgery display_summary verification (zero disk writes).
    # 3. If queue_id is provided:
    #    - Verify queue entry exists, status == "queued", unresolved_blockers == ()
    #      (otherwise WorkflowPolicyError("WORKFLOW_QUEUE_ENTRY_BLOCKED")).
    #    - Verify queue_entry.workflow_plan_digest == plan.workflow_plan_digest
    #      (otherwise WorkflowPolicyError("STALE_QUEUE_PLAN_DIGEST")).
    #    - Derive task_inputs_provenance from queue_entry.requested_by_role
    #      ("operator_input" iff "operator", else "worker_derived").
    # 4. Single-tx Flow A admission (make_wave2_statechart_admit_fn):
    #    BEGIN IMMEDIATE
    #      a. Re-check .coord_degraded, daemon_session_active, run not revoked.
    #      b. assert_instance_not_blocked_in_tx(conn, instance_name, starting_role=...)
    #         -> blocks even direct starts if an active 'blocked' queue entry exists.
    #      c. Exact incoming_reserved_lanes formula (matching controller_adapter.py:1929):
    #         incoming_reserved_lanes = (
    #             0 if autonomy == "observe_only" else max(1, plan.parallel_max_branches)
    #         )
    #         (Host-brokered subagent spawns are additionally bounded by
    #          max_subagent_spawns, max_subagent_spawns_total, lane_caps.max_spawns,
    #          and worker max_concurrent_lanes.)
    #      d. If queue_id is provided:
    #           WorkflowQueueService._promote_entry_in_tx(...) -> checks blockers,
    #           plan_digest, single-formula worker capacity, transitions queue row
    #           'queued' -> 'dispatched' with dispatched_run_id = run_id.
    #         Else:
    #           assert_worker_capacity_in_tx(conn, worker_target, incoming_reserved_lanes)
    #      e. Allocate durable monotonic grant_generation, persist workflow_spec_snapshots
    #         (with pinned spec_toml and v2 L3 manifest), insert workflow_runs
    #         (status='admitted_staging', state_json carrying state_meta including
    #          effective_config_digest & resolved_skill_sets_digest), seed the immutable
    #         workflow_quota_budgets row ('run:<run_id>', limit_microusd=run_cap,
    #         settled_microusd=0, updated_at_us=issued_at_us), and call
    #         reserve_worker_capacity_in_tx(
    #             conn, run_id=grant.run_id, worker_target=worker_target,
    #             reserved_lanes=incoming_reserved_lanes,
    #             created_at_us=issued_at_us,
    #             exclude_run_id=grant.run_id,
    #         ) (exact kwarg created_at_us= per queue.py:377; exclude_run_id prevents
    #          double-counting the just-inserted workflow_runs row).
    #         NOTE: Do NOT insert workflow_lane_state or workflow_steps yet — keep
    #         'admitted_staging' free of premature lane/step rows (matching engine.py:1153-1165).
    #    COMMIT
    # 5. Materialize approved plan outside SQLite write lock via
    #    WorkflowStagingManager.materialize_and_verify(...) (see §4.3 staging contract):
    #    - Dispatches Wave 2 / v2 lock verification to verify_wave2_statechart_snapshot_integrity
    #      (allowing live/non-synthetic Wave 2 plans while preserving Wave 1 synthetic checks).
    #    - Re-verifies pinned skill-set files via dir_fd + O_RDONLY|O_NOFOLLOW|O_NONBLOCK +
    #      fstat + single-fd SHA-256 parity and stages into confined :ro layout with rollback
    #      cleanup on STALE_SKILL_SET_CONTENT or OSError.
    #    - On ANY materialization failure:
    #      _fail_admitted_staging(...) runs ONE BEGIN IMMEDIATE tx that transitions
    #      workflow_runs -> 'failed', deletes workflow_worker_reservations, AND calls
    #      requeue_staging_failed_entry_in_tx(conn, run_id=grant.run_id, reason=..., now_us=...)
    #      (strictly for runs that never left 'admitted_staging', restoring the queue row
    #      to 'blocked' if unresolved_blockers else 'queued' and clearing dispatched_run_id;
    #      if failure was STALE_SKILL_SET_CONTENT, the entry's stale plan_digest still fails
    #      closed until recompiled and re-approved).
    #      The exact same requeue_staging_failed_entry_in_tx helper is called inside
    #      restart.py:_fail_staging_runs_in_tx on crash recovery so a crash during
    #      admitted_staging never orphans a queue row in 'dispatched'.
    #      (WorkflowQueueService.requeue_dispatched_entry stays strict for runs that
    #      ever reached 'running'.)
    # 6. Phase 3 promote 'admitted_staging' -> 'running' in one BEGIN IMMEDIATE tx:
    #    - Transitions workflow_runs.status -> 'running' AND inserts initial
    #      workflow_lane_state + initial workflow_steps row for plan.initial_state
    #      (step_kind='await_human_gate' iff human_gate_async else 'execute';
    #      side_effecting=1 for ship_lane/scout_lane/parallel_lanes), matching
    #      engine.py:1153-1165.
```

#### Phase B — Step Lease, Binding Resolution & Atomic / Durable Route Reservation (`schedule_next_step_v2`)

```python
def schedule_next_step_v2(*, run_id=None):
    assert_store_not_degraded()
    assert boot_barrier_completed
    _, wall_now, boot_now, boot_id = read_clock_bracket(clock)  # 4-tuple return

    # Check ledger type BEFORE Tx 1 ("synthetic" plans are also handled atomically inside Tx 1).
    if isinstance(quota_ledger, TransactionalQuotaLedgerPort) or quota_ledger is None:
        # Production single-TX path (SqliteQuotaLedger or $0 synthetic):
        # Everything commits or rolls back atomically in ONE BEGIN IMMEDIATE tx.
        with store.write_tx() as conn:  # BEGIN IMMEDIATE
            # 1. Select candidate (run, lane, pending step) ordered deterministically.
            # 2. _verify_run_lease_in_tx(conn, run, now_us=wall_now, boottime_us=boot_now, boot_id=boot_id)
            #    - Verifies run.status == 'running', dual-clock (wall + CLOCK_BOOTTIME) expiry,
            #      not revoked, grant_generation matches active controller grant.
            #    - On expired lease: atomically revokes run + applies §2.3 terminal disposition.
            # 3. Reconstruct & verify CompiledWave2StatechartPlan from workflow_spec_snapshots.
            #    (Pre-existing legacy 7-key v1 snapshots without "spec_toml" fail closed here
            #     with LEGACY_SNAPSHOT_MISSING_SPEC_TOML, holding new dispatch at zero;
            #     if quota_ledger is None and plan.route_kind == "live": raise MISSING_QUOTA_LEDGER.)
            # 4. _verify_target_ownership_in_tx(conn, run, lane).
            # 5. Check cumulative run caps (cumulative_usage_json: turns, spawns, review_rounds)
            #    against lease_caps_json BEFORE leasing (dual-scope route:<id> + run:<id> spend
            #    ceilings are enforced atomically in step 8 via reserve_in_tx, or in Tx 1/Tx 2
            #    for external QuotaLedgerPort).
            # 6. Compute attempt_no = step.attempt_no + 1,
            #    lease_epoch = self.supervisor_epoch (MUST match supervisor_meta.current_epoch
            #    per engine.py:1542, 2121-2129; intra-epoch retries are fenced on
            #    (lease_epoch, attempt_no, grant_generation)),
            #    idempotency_key = _compute_idempotency_key(run_id, lane_key, step_id, attempt_no),
            #    dispatch_nonce = secrets.token_hex(12).
            #    If attempt_no > step.max_attempts: fail step & settle terminal/on_failure.
            # 7. Read active outputs in tx (read_stage_outputs_in_tx) & resolve typed bindings.
            # 8. Route selection & durable quota reservation for LLM stages (ship_lane, scout_lane,
            #    parallel_lanes branches):
            #      - Per-candidate unique QuotaLedger key (includes route_id so pool fallback
            #        to a second candidate never collides with the first candidate):
            #        quota_idem_key = domain_sha256("oc-wf-quota-idem-v2:", {..., "route_id": candidate_route_id})
            #      - Look up unconsumed workflow_route_picks row by
            #        (run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq=0)
            #        when pool.selection_policy == "orchestrator_pick_from_pool".
            #      - StageRouteSelector.select_stage_or_subagent_route_in_tx(conn, ...) calls
            #        quota_ledger.reserve_in_tx(
            #            conn, run_id=run_id, route_id=candidate_route_id,
            #            max_cost_microusd=..., idempotency_key=quota_idem_key,
            #        ) (enforcing BOTH route:<route_id> and run:<run_id> ceilings atomically;
            #        returns QuotaReservation(admitted=False, reason=...) with zero DB mutation
            #        on exhaustion so pool fallback tries the next entry),
            #        inserts workflow_route_reservations with status='reserved_unstarted'
            #        (non-null reservation_id; provider launch boundary NOT yet crossed),
            #        appends workflow.route_selected + audit_log, and consumes the pick row
            #        atomically inside this SAME BEGIN IMMEDIATE tx.
            #      - (Existing StageRouteSelector.select_stage_or_subagent_route stays intact
            #         and backward-compatible for Wave 2C callers.)
            # 9. For step_kind == 'execute': transition workflow_steps -> 'leased', insert
            #    step_idempotency_keys(outcome_status='leased', ...), build immutable
            #    LaneLaunchSpec(s), and return LeasedStepDispatchV2.
            #    (human_gate_async steps already have step_kind == 'await_human_gate' at insert
            #    and transition pending -> 'awaiting_gate' via the gate-posting path,
            #    strictly preserving store.py:575-576 CHECK constraints.)
        return dispatch

    # External non-SQLite QuotaLedgerPort path (strict 3-step commit boundary + canonical
    # slot-group claim + durable pre-call frontier + host-side atomic dual-ceiling hold, §2.1):
    # Step 1 (Tx 1 -> COMMIT BEFORE external call): verify active run/lease/epoch/step fences,
    # resolve bindings, and reject legacy 7-key snapshots lacking spec_toml. If
    # plan.route_kind == "synthetic", finish atomically in Tx 1 and return dispatch.
    # Otherwise, inside this SAME BEGIN IMMEDIATE tx:
    #   - Fail closed (SLOT_RESERVATION_CLAIM_CONFLICT) if any active workflow_route_slot_claims
    #     row or unresolved 'pending_reserve' row already exists for (run_id, lane_key, step_id,
    #     attempt_no) from a prior dispatch_nonce.
    #   - Idempotently seed 'run:<run_id>' in workflow_quota_budgets (INSERT OR IGNORE from
    #     immutable lease/snapshot run_cap) and fail closed (MISSING_ROUTE_QUOTA_BUDGET) if any
    #     candidate route lacks a configured 'route:<route_id>' ceiling row.
    #   - Enforce 11-tuple replay parity on any pre-existing quota_idem_key (mismatch ->
    #     WorkflowQuotaConflictError("QUOTA_RESERVE_CONFLICT")).
    #   - Compute durable settled spend (workflow_quota_budgets) + active_non_pending (summing
    #     MAX(reserved_microusd, COALESCE(actual_cost_microusd, reserved_microusd)) across ALL
    #     non-pending active/uncertain states including 'pending_settle' and 'retained_uncertain')
    #     + per-(slot_group, dispatch_nonce) MAX(reserved_microusd) holds for BOTH route:<route_id>
    #     and run:<run_id>.
    #   - Filter out any candidate individually exceeding route or run headroom; fail closed
    #     with ROUTE_QUOTA_EXHAUSTED (zero DB mutation, zero external reserve() call) if any
    #     slot group has no eligible candidates or combined claim-group MAX holds exceed run_cap
    #     (or single-route ceiling).
    #   - Insert canonical workflow_route_slot_claims (claim_status='claimed', dispatch_nonce,
    #     active_candidate_key=NULL, winner_idem_key=NULL) and eligible status='pending_reserve'
    #     rows (dispatch_nonce, ledger_authority_id, reservation_id=NULL,
    #     remote_attempted_at_us=NULL), then COMMIT.
    # Outer recovery guard spans Tx 1 + Step 2 + Tx 2 (and WorkflowEngine's bounded same-process
    # reaper _reap_stale_dispatch_claims_and_unlaunched_leases covers both outer boundaries:
    # post-Tx-1/pre-Step-2 orphan claims and post-Tx-2/pre-return unlaunched leases).
    dispatch_nonce = secrets.token_hex(12)
    try:
        with store.write_tx() as conn:  # BEGIN IMMEDIATE (Tx 1)
            tx1_result = _prepare_and_commit_pending_reserve_intents_in_tx(
                conn, dispatch_nonce=dispatch_nonce, ...
            )
            if tx1_result.synthetic_dispatch is not None:
                return tx1_result.synthetic_dispatch
            pending_intents = tx1_result.pending_intents

        # Step 2 (OUTSIDE any SQLite tx): for each claim group in Tx 1-filtered eligible groups:
        #   a. Pre-call durable frontier: short fenced BEGIN IMMEDIATE tx sets
        #      workflow_route_slot_claims.active_candidate_key = <key_i> AND
        #      workflow_route_reservations.remote_attempted_at_us = wall_now before remote I/O.
        #   b. Invoke quota_ledger.reserve(idempotency_key=..., route_id=..., max_cost_microusd=...).
        #   c. On refusal: short fenced tx marks candidate 'released' and clears
        #      active_candidate_key = NULL (shrinking slot MAX hold and advancing frontier).
        #   d. On success (BEFORE invoking the next branch): ONE short fenced BEGIN IMMEDIATE tx
        #      journals reservation_id (status='reserved_unstarted'), sets winner_idem_key=<key_i>
        #      & active_candidate_key=NULL, AND atomically retires all never-submitted sibling
        #      'pending_reserve' rows (remote_attempted_at_us IS NULL) in that exact
        #      (slot_group, dispatch_nonce) to status='released' (zero double-counting).
        external_acquired = _reserve_external_intents(
            store, quota_ledger, pending_intents, dispatch_nonce=dispatch_nonce
        )

        # Step 3 (Tx 2 -> COMMIT AFTER external calls): re-verify active run/lease/epoch/step
        # fences and canonical workflow_route_slot_claims ownership, FIRST defensively retire any
        # residual never-submitted 'pending_reserve' rows (remote_attempted_at_us IS NULL AND
        # reservation_id IS NULL) BEFORE running final budget verification (preventing any false
        # denial for an admissible single winner), THEN re-verify exact combined run:<run_id> and
        # route:<route_id> ceilings for acquired winners, set claim_status='leased', append
        # workflow.route_selected + audit_log, consume picks, and advance workflow_steps -> 'leased'.
        with store.write_tx() as conn:  # BEGIN IMMEDIATE (Tx 2)
            dispatch = _finalize_external_step_lease_in_tx(
                conn, external_acquired, dispatch_nonce=dispatch_nonce,
                unused_candidate_keys=..., now_us=wall_now,
            )
        return dispatch
    except BaseException:
        # Authoritative DB-derived non-lossy rollback for external non-SQLite QuotaLedgerPort:
        # Queries SQLite directly for (run_id, lane_key, step_id, attempt_no, dispatch_nonce)
        # rather than relying solely on process-local lists (so interruptions after Tx 1 commit,
        # after Step 2 winner-journal commit, or during concurrent cancellation all resolve cleanly):
        # 1. Check EXACT same-nonce Tx 2 commit evidence in a fenced BEGIN IMMEDIATE tx:
        #    ONLY workflow_route_slot_claims.claim_status == 'leased' proves Tx 2 committed
        #    (NEVER rely on workflow_steps.status != 'pending' alone, since store.py:2607-2614
        #    can cancel a pending step concurrently). If claim_status == 'leased', exit without
        #    releasing leased winners (same-process unlaunched-lease reaper owns post-Tx-2 cleanup).
        # 2. Otherwise (claim_status == 'claimed', even if step became 'cancelled'), verify
        #    ledger_authority_id matches active ledger, stage EVERY committed 'reserved_unstarted'
        #    row for this (..., dispatch_nonce) to 'pending_release' (preserving any rows already
        #    disposed by §2.3 terminal cleanup), retire ALL never-submitted 'pending_reserve' rows
        #    (remote_attempted_at_us IS NULL AND reservation_id IS NULL) directly to 'released'
        #    (zero external reserve() calls), and snapshot the AT MOST ONE unresolved possibly-sent
        #    row (status == 'pending_reserve' AND remote_attempted_at_us IS NOT NULL matching
        #    active_candidate_key).
        # 3. Outside SQLite: release() every 'pending_release' winner and replay idempotent
        #    reserve() ONLY on the unresolved possibly-sent row (linearizable non-reopening key
        #    closure on refusal; uniform transient-vs-conflict rules); set claim_status = 'released'
        #    once all rows in that (slot_group, dispatch_nonce) are 'released'.
        _compensate_external_reservations_non_lossy(
            store, quota_ledger,
            dispatch_nonce=dispatch_nonce,
            ledger_authority_id=ledger_authority_id,
            now_us=wall_now,
        )
        raise
```

> [!IMPORTANT]
> **Single-use durable launch boundary (`reserved_unstarted` -> `dispatched_inflight`) & pre-launch overage recheck:** Before invoking the sandbox/provider launcher for a leased stage or parallel branch (whether on the normal dispatch path or same-process unlaunched-lease recovery), `WorkflowEngine` executes the **exact same single-use fenced `BEGIN IMMEDIATE` CAS tx** that (1) re-verifies BOTH `'route:<route_id>'` and `'run:<run_id>'` ceilings using the `MAX(reserved_microusd, COALESCE(actual_cost_microusd, reserved_microusd))` active-hold formula (failing closed BEFORE launch and staging `'pending_release'` on the unstarted reservation if an intervening observed spend overage drove either scope over its ceiling), and (2) durably commits `UPDATE workflow_route_reservations SET status = 'dispatched_inflight', dispatched_at_us = ? WHERE quota_idem_key = ? AND dispatch_nonce = ? AND status = 'reserved_unstarted'` asserting `rowcount == 1` for every reservation in the dispatch (matching `prd_m1`'s durable first-write rule and guaranteeing at-most-one launch). Container launches, LLM turns, and `merge_parallel_branches_deterministic` execute strictly **outside** SQLite write locks and are fenced on return by `(run_id, step_id, lease_epoch, attempt_no, grant_generation)`.

#### Phase C — Parallel Fan-Out, `fail_fast` Sibling Fencing & Containerized Deterministic Merge

For `stage.kind == "parallel_lanes"`:
1. Each branch (`2..4` branches) runs in its own isolated worktree `worktree/<run_id>/<stage_id>/<branch_id>` checked out at `base_commit_sha`, with its own `LaneLaunchSpec`, its own durable `workflow_route_reservations` row (starting in `'reserved_unstarted'`, advancing to `'dispatched_inflight'` strictly before launch), and its own exclusive `workflow_lane_leases` row.
2. Under `join_policy == "fail_fast"`, the first branch failure immediately fences and cancels all sibling branches with **strict spend-safe reservation disposition** (never releasing uncertain in-flight provider spend):
   - **Confirmed unstarted sibling (`status == 'reserved_unstarted'` — never crossed launch boundary or rejected before spawn):** transition to `'pending_release'` -> `release()` (or `release_in_tx`) -> `'released'`.
   - **Sibling with confirmed provider usage telemetry (`actual_cost_microusd` measured):** transition to `'pending_settle'` (recording `actual_cost_microusd`) -> `settle()` -> `'settled'`.
   - **Running/cancelled sibling already in `status == 'dispatched_inflight'` without confirmed final usage telemetry:** transition to **`'retained_uncertain'`** (holding the full conservative `reserved_microusd` in the durable quota ledger, **NEVER** released) pending explicit operator reconciliation or late confirmed usage settlement.
   - Revoke sibling lane leases, discard sibling worktrees, ignore late branch results via the `(lease_epoch, attempt_no, grant_generation)` fence, and settle the stage with `outcome_code = "failed"`.
3. Once all required branches finish with `succeeded`:
   - `scout_lane` branches contribute typed `worker_derived` outputs only (zero filesystem mutations).
   - Mutating `ship_lane` branches are passed in sorted `branch_id` order to `merge_parallel_branches_deterministic(...)` (hardened in PR `#276`: `dir_fd + O_NOFOLLOW` copy, `--network=none` container merge with `transfer.fsckObjects=true` and `core.attributesFile=/dev/null`, host bare-repo `git merge-tree --write-tree` + `git commit-tree` identity verification, and locked per-merge ref delivery).
   - On `PARALLEL_BRANCH_MERGE_CONFLICT` or `PARALLEL_BRANCH_SCRATCH_RETIREMENT_INCOMPLETE`, the stage fails closed and routes to `on_failure` (never emitting `merged_commit_sha` or `merged_tree_oid`).
   - On clean merge, the host produces `host_verified` `merged_commit_sha` and `merged_tree_oid` for atomic settlement in Phase D.

#### Phase D — Single-Transaction Settlement, Two-Phase Quota Settlement & Loop/Retry Epoch Invalidation (`apply_step_result_v2`)

```python
def apply_step_result_v2(
    *, run_id, step_id, lease_epoch, attempt_no, grant_generation, outcome_code,
    stage_outputs_payload, branch_outputs_payload=None, merge_result=None,
    actual_costs_by_reservation=None, verify_evidence=None, failure_reason=None,
):
    assert_store_not_degraded()
    _, wall_now, boot_now, boot_id = read_clock_bracket(clock)  # 4-tuple return
    pending_external_settlements: list[tuple[str, int]] = []

    with store.write_tx() as conn:  # BEGIN IMMEDIATE
        # 1. _verify_result_fence_in_tx(conn, run_id, step_id, lease_epoch, grant_generation, ...)
        #    PLUS verify step.attempt_no == attempt_no (intra-epoch retry fence).
        # 2. Reconstruct & verify CompiledWave2StatechartPlan from workflow_spec_snapshots.
        # 3. Validate outcome_code against stage.transitions (fail closed on unknown outcome).
        # 4. If outcome_code == "succeeded":
        #    - For deterministic verify stage: validate VerifyEvidence against pinned commit/tree.
        #    - For parallel_lanes: persist each branch output + host-verified
        #      merged_commit_sha / merged_tree_oid via record_stage_output_in_tx.
        #    - For single-lane stages: persist declared outputs via record_stage_output_in_tx
        #      (provenance strictly derived from compiled plan, never from caller).
        # 5. Update cumulative_usage_json, update workflow_steps -> 'completed' / 'failed_terminal',
        #    and settle this step's workflow_route_reservations:
        #    - With SqliteQuotaLedger: settle_in_tx(conn, ...) + status='settled' atomically
        #      (or status='retained_uncertain' if dispatched_inflight lacks usage telemetry).
        #    - With external QuotaLedgerPort: transition to status='pending_settle' with
        #      durable actual_cost_microusd and append to pending_external_settlements.
        # 6. Look up dst_state = stage.transitions[outcome_code]:
        #    - LOOP / RETRY EPOCH INVALIDATION:
        #      If dst_state was previously executed in this lane (loop back-edge or retry),
        #      compute invalidated_ids = {dst_state} | reachable_from(plan, dst_state)
        #      (explicitly including dst_state itself) and call
        #      invalidate_downstream_stage_outputs_in_tx(conn, run_id=run_id, lane_key=lane_key,
        #      stage_ids=sorted(invalidated_ids)) PLUS invalidate any unconsumed
        #      workflow_route_picks for those stages in the SAME transaction.
        #    - If dst_state.kind == "terminal":
        #      _settle_terminal_run_in_tx(...) -> transitions workflow_runs.status to
        #      completed | failed | cancelled, applies §2.3 terminal reservation disposition,
        #      deletes workflow_worker_reservations, releases workflow_lane_leases &
        #      workflow_observer_subscriptions, invalidates open awakeables/timers/picks,
        #      and releases run lease.
        #    - Else:
        #      insert next pending workflow_steps row for dst_state (monotonic step_order + 1,
        #      unique step_id) and increment lane_seq.
    # 7. External QuotaLedgerPort Phase 2 (outside SQLite write lock):
    #    Drain pending_external_settlements -> settle_route_reservation(...) -> fenced short
    #    BEGIN IMMEDIATE tx transitions 'pending_settle' -> 'settled' AND atomically increments
    #    workflow_quota_budgets.settled_microusd += actual_cost_microusd for BOTH
    #    'route:<route_id>' and 'run:<run_id>' (asserting rowcount == 1 on both; while in
    #    'pending_settle', active holds already count MAX(reserved_microusd, actual_cost_microusd)
    #    so any overage immediately blocks further paid work across both scopes; on transient
    #    error: keep 'pending_settle' + log workflow.quota_settle_deferred for retry/boot drain;
    #    on WorkflowQuotaConflictError('QUOTA_SETTLE_CONFLICT'): fence to 'retained_uncertain'
    #    + emit workflow.quota_terminal_conflict and stop retrying).
```

### 2.3 Exhaustive Terminal Run Status × Reservation State Disposition Matrix

Every transition of `workflow_runs.status` to **any of the four terminal statuses** (`completed`, `failed`, `cancelled`, `revoked` — via `_settle_terminal_run_in_tx`, `revoke_run_in_tx`, `store_revoke_run_in_tx`, or `stop_paused_run`) atomically deletes `workflow_worker_reservations`, `workflow_lane_leases`, `workflow_observer_subscriptions`, cancels pending `workflow_timers` and unconsumed `workflow_route_picks`, invalidates open `workflow_awakeables`, AND disposes every outstanding `workflow_route_reservations` row for `run_id` according to this exact matrix:

| Current Reservation State | Run -> `completed` | Run -> `failed` | Run -> `cancelled` | Run -> `revoked` |
|---|---|---|---|---|
| `pending_reserve` | Never-submitted (`remote_attempted_at_us IS NULL`): retire directly in SQLite to `released` (`reservation_id = NULL`, zero external `reserve()` calls). Possibly-sent (`remote_attempted_at_us IS NOT NULL` only): replay idempotent `reserve(idempotency_key=quota_idem_key, ...)`: recovered -> record `reservation_id` -> `pending_release` -> `release()` (success -> `released`; transient error -> keep `pending_release`; `QUOTA_RELEASE_CONFLICT` -> `retained_uncertain` + `workflow.quota_terminal_conflict`); refused -> `released` (`reservation_id = NULL`); transient `reserve()` error -> keep `pending_reserve` (with `remote_attempted_at_us` preserved) & enqueue reconciliation; terminal conflict / unrecoverable unknown outcome -> `retained_uncertain` (`reservation_id = NULL`) + `workflow.quota_terminal_conflict` | Same never-submitted retirement / possibly-sent idempotent `reserve()` rules | Same never-submitted retirement / possibly-sent idempotent `reserve()` rules | Same never-submitted retirement / possibly-sent idempotent `reserve()` rules |
| `reserved_unstarted` *(never crossed launch boundary)* | `-> pending_release` -> `release()` -> `released` (or atomic `release_in_tx`) | `-> pending_release` -> `release()` -> `released` (or atomic `release_in_tx`) | `-> pending_release` -> `release()` -> `released` (or atomic `release_in_tx`) | `-> pending_release` -> `release()` -> `released` (or atomic `release_in_tx`) |
| `dispatched_inflight` *(crossed launch boundary)* | Confirmed telemetry: `-> pending_settle` -> `settle(actual)` -> `settled`; missing telemetry: `-> retained_uncertain` | Confirmed telemetry: `-> pending_settle` -> `settle(actual)` -> `settled`; missing telemetry: `-> retained_uncertain` | Confirmed telemetry: `-> pending_settle` -> `settle(actual)` -> `settled`; missing telemetry: `-> retained_uncertain` *(never frees unmeasured spend)* | Confirmed telemetry: `-> pending_settle` -> `settle(actual)` -> `settled`; missing telemetry: `-> retained_uncertain` *(fences future spend without forgiving uncertain in-flight spend)* |
| `pending_release` | Drain `release()` -> `released` *(transient error: stays `pending_release` for retry; `QUOTA_RELEASE_CONFLICT`: -> `retained_uncertain` + `workflow.quota_terminal_conflict`)* | Same (`released` / retry / `retained_uncertain` on conflict) | Same (`released` / retry / `retained_uncertain` on conflict) | Same (`released` / retry / `retained_uncertain` on conflict) |
| `pending_settle` | Drain `settle(actual)` -> `settled` *(transient error: stays `pending_settle` holding `MAX(reserved, actual)` for retry; `QUOTA_SETTLE_CONFLICT`: -> `retained_uncertain` preserving `actual_cost_microusd` + `workflow.quota_terminal_conflict`)* | Same (`settled` / retry / `retained_uncertain` preserving `actual_cost_microusd`) | Same (`settled` / retry / `retained_uncertain` preserving `actual_cost_microusd`) | Same (`settled` / retry / `retained_uncertain` preserving `actual_cost_microusd`) |
| `retained_uncertain` | Stays `retained_uncertain` *(holds `MAX(reserved_microusd, COALESCE(actual_cost_microusd, reserved_microusd))` on both scopes until operator reconcile, zero double-charge)* | Same (`MAX(reserved, actual)` held until reconcile) | Same (`MAX(reserved, actual)` held until reconcile) | Same (`MAX(reserved, actual)` held until reconcile) |

#### Phase E — Crash/Restart Recovery & Second-Restart Idempotency (`oc_workflow/restart.py`)

- `_fail_staging_runs_in_tx` (`restart.py:1801-1831`) fails any interrupted `'admitted_staging'` runs, deletes their `workflow_worker_reservations`, and invokes `requeue_staging_failed_entry_in_tx(...)` in the same transaction so no queue entry is stranded in `'dispatched'`.
- **Host-owned quota boot reconciler (`restart.py:reconcile_route_reservations_on_boot(store, quota_ledger, *, supervisor_epoch, ledger_authority_id)`):** Runs strictly BEFORE `WorkflowEngine` opens its admission barrier (`_boot_reconciled = True`), first enforcing **immutable ledger-authority binding** (if any unresolved `workflow_route_reservations` row with `status NOT IN ('released', 'settled')` carries a `ledger_authority_id` different from the active ledger — including switching between Path A `"sqlite"` and a Path B external ledger or between two different external ledgers — fail closed with `WorkflowPolicyError("QUOTA_LEDGER_AUTHORITY_MISMATCH", ...)` keeping `_boot_reconciled = False`, never reinterpreting unresolved rows or releasing host holds), then splitting cleanly into two explicit paths with **zero remote I/O inside any SQLite write lock**:
  - **Path A (`isinstance(quota_ledger, TransactionalQuotaLedgerPort)` — production `SqliteQuotaLedger`, `ledger_authority_id = "sqlite"`):** One `with store.write_tx() as conn:` calls `quota_ledger.reconcile_on_boot_in_tx(conn, now_us=wall_now)` (zero external I/O: verifies durable `workflow_quota_budgets` balances against active `workflow_route_reservations`, settles/releases `'pending_settle'`/`'pending_release'`/`'reserved_unstarted'` rows in-tx, and marks `'dispatched_inflight'` rows `'retained_uncertain'`). Lifts `_boot_reconciled = True` strictly AFTER the SQLite transaction commits.
  - **Path B (external non-SQLite `QuotaLedgerPort` — host-owned multi-step loop, ZERO remote calls inside any SQLite tx):**
    1. **Verify ledger authority, retire never-submitted intents first & snapshot actionable rows (short `BEGIN IMMEDIATE` tx, then close):** Confirm every unresolved row's `ledger_authority_id` matches the active external ledger (`QUOTA_LEDGER_AUTHORITY_MISMATCH` fails closed). Immediately retire every never-submitted `'pending_reserve'` row (`WHERE status = 'pending_reserve' AND remote_attempted_at_us IS NULL AND reservation_id IS NULL`) to `status = 'released', settled_at_us = wall_now` directly in SQLite (zero external `reserve()` calls!) and release any `workflow_route_slot_claims` whose candidate rows are now all `'released'`. Then query remaining actionable rows in `workflow_route_reservations` with `status IN ('pending_reserve', 'reserved_unstarted', 'dispatched_inflight', 'pending_release', 'pending_settle')`, snapshotting `(quota_idem_key, reservation_id, route_id, run_id, dispatch_nonce, ledger_authority_id, remote_attempted_at_us, reserved_microusd, actual_cost_microusd, status)`, and close the SQLite transaction completely BEFORE any remote call.
    2. **Remote replay / action (strictly OUTSIDE any SQLite lock):**
       - `'pending_reserve'` (`status == 'pending_reserve' AND remote_attempted_at_us IS NOT NULL` AND `reservation_id IS NULL` — at most ONE unresolved possibly-sent candidate per slot group): invoke idempotent `quota_ledger.reserve(route_id=..., max_cost_microusd=..., idempotency_key=quota_idem_key)` to determine outcome (`admitted` with `reservation_id`, `refused`, or `transient/unknown error`).
       - `'pending_release'` or `'reserved_unstarted'` (`reservation_id IS NOT NULL`): invoke replay-safe `quota_ledger.release(reservation_id)` (idempotent no-op if already released; `WorkflowQuotaConflictError("QUOTA_RELEASE_CONFLICT")` if already settled).
       - `'pending_settle'` (`reservation_id IS NOT NULL`): invoke replay-safe `quota_ledger.settle(reservation_id, actual_cost_microusd=...)` (idempotent no-op if already settled with identical amount; `WorkflowQuotaConflictError("QUOTA_SETTLE_CONFLICT")` on conflicting amount or already-released reservation).
    3. **Fenced per-row state update (short `BEGIN IMMEDIATE` tx checking `WHERE quota_idem_key = ? AND dispatch_nonce = ? AND ledger_authority_id = ? AND status = <expected_prior_status>` and current `supervisor_epoch`):**
       - `'pending_reserve'` (`remote_attempted_at_us IS NOT NULL`) recovered `reservation_id` -> update `status = 'pending_release', reservation_id = <recovered_id>`, clear `workflow_route_slot_claims.active_candidate_key = NULL` & **COMMIT** -> THEN invoke `quota_ledger.release(<recovered_id>)` OUTSIDE the SQLite lock -> final fenced short `BEGIN IMMEDIATE` update to `status = 'released'` (and `claim_status = 'released'` once all rows for that `(slot_group, dispatch_nonce)` are `'released'`; on transient error keeping `'pending_release'` + active claim across repeated boots + logging `workflow.quota_release_deferred`; on `QUOTA_RELEASE_CONFLICT` fencing to `'retained_uncertain'` + emitting `workflow.quota_terminal_conflict`).
       - `'pending_reserve'` refused -> fenced update `status = 'released'` (`reservation_id = NULL`, preserving historical `remote_attempted_at_us`), clear `active_candidate_key`, and update `claim_status = 'released'` if all rows for that `(slot_group, dispatch_nonce)` are `'released'`.
       - `'pending_reserve'` transient error on `reserve()` replay -> keep `'pending_reserve'` (`reservation_id = NULL`, `remote_attempted_at_us IS NOT NULL`, `active_candidate_key` preserved) retaining its hold across restarts and keep `_boot_reconciled = False` (fail closed on new admissions until resolved); deterministic terminal conflict (`WorkflowQuotaConflictError`) or unrecoverable unknown outcome -> fenced update `status = 'retained_uncertain'` (`reservation_id = NULL`) + emit `workflow.quota_terminal_conflict`.
       - `'dispatched_inflight'` -> fenced update `status = 'retained_uncertain'` (retaining full conservative `MAX(reserved_microusd, COALESCE(actual_cost_microusd, reserved_microusd))`).
       - `'pending_release'` / `'reserved_unstarted'`: confirmed released -> fenced update `status = 'released'` (releasing `claim_status` once all group rows are `'released'`); transient error -> transition/keep `'pending_release'` (retaining hold and active claim across repeated boots, never deleting/swallowing) and log `workflow.quota_release_deferred`; `WorkflowQuotaConflictError("QUOTA_RELEASE_CONFLICT")` -> fenced update `status = 'retained_uncertain'`, emit `workflow.quota_terminal_conflict`, and stop retrying.
       - `'pending_settle'`: confirmed settled -> fenced update `status = 'settled'` AND atomic `workflow_quota_budgets.settled_microusd += actual_cost_microusd` for both `'route:<route_id>'` and `'run:<run_id>'` (`rowcount == 1` asserted on both); transient error -> keep `'pending_settle'` (retaining `MAX(reserved_microusd, COALESCE(actual_cost_microusd, reserved_microusd))` hold across both scopes) and log `workflow.quota_settle_deferred`; `WorkflowQuotaConflictError("QUOTA_SETTLE_CONFLICT")` -> fenced update `status = 'retained_uncertain'` (preserving `actual_cost_microusd` so `MAX(reserved_microusd, actual_cost_microusd)` remains held across repeated restarts until independently reconciled without double-charging), emit `workflow.quota_terminal_conflict`, and stop retrying.
    4. **Deterministic admission-barrier lift rule (`_boot_reconciled = True`):** Inside a final short read-only verification tx, confirm `COUNT(*) FROM workflow_route_reservations WHERE status = 'pending_reserve' == 0`.
       - If ANY `'pending_reserve'` row remains OR any fenced SQLite update failed, keep `_boot_reconciled = False` (fail closed on all new admissions).
       - Once `'pending_reserve'` count is `0` and durable state is consistent, lift `_boot_reconciled = True` and schedule background retry for any remaining `'pending_release'` / `'pending_settle'` rows (conservative over-counting: un-released reservations, `MAX(reserved, actual)` pending settlements and retained-uncertain conflicts, and settled balances remain counted in host-side `'run:<run_id>'` and `'route:<route_id>'` ceilings and can never over-admit).
- Boot recovery marks every in-flight side-effecting step (`ship_lane`, `scout_lane`, `parallel_lanes`, or in-flight merge) as `uncertain_needs_reconcile`, pauses non-`observe_only` runs with `["lease_reconfirm_required"]` (plus `"needs_reconcile"` if any uncertain step exists), and suspends open `OPERATOR_ONLY` awakeable TTLs.
- **Durable subagent spawn caps (per-branch AND run-wide):** `StageRouteSelector` replaces its in-memory `_subagent_spawns_used` dictionary with two durable SQLite queries over `workflow_route_reservations` (`status NOT IN ('released', 'pending_release')`):
  1. Per-stage/per-branch cap: `WHERE run_id = ? AND lane_key = ? AND step_id = ? AND COALESCE(branch_id, '') = COALESCE(?, '') AND subagent_id IS NOT NULL` checked against `stage.max_subagent_spawns` / `branch.max_subagent_spawns`.
  2. Run-wide cap: `WHERE run_id = ? AND subagent_id IS NOT NULL` checked against `plan.max_subagent_spawns_total` (and `lane_caps.max_spawns`).
- Unconsumed `workflow_route_picks` bound to pre-restart `daemon_incarnation` or pre-restart `grant_generation` are invalidated at boot so a stale `-o` pick can never fire after restart.
- `restart.py` dispatches `"wave2-statechart-v2"` alongside `"wave2-statechart-v1"` at both snapshot verification (`restart.py:510`, verifying `effective_config_digest` and `resolved_skill_sets_digest` against `plan_body` and `state_meta`) and `_extract_reachable_effects_in_tx` (`restart.py:2561`), excluding any run with `digest_mismatch`. For pre-existing legacy 7-key `"wave2-statechart-v1"` snapshots lacking `"spec_toml"`, `_verify_run_snapshot_in_tx` (`restart.py:487`) and `_extract_reachable_effects_in_tx` (`restart.py:2561`) remain available for read-only validation/status without conferring live eligibility, while `_is_live_wave2_snapshot_eligible(lock_dict)` explicitly gates automatic boot resume (`restart.py:1936–1979`, pausing with `"legacy_snapshot_missing_spec_toml"` even for `$0 observe_only`), staged/batched resume-card eligibility & execution (`restart.py:2388`, `3025`), direct operator resume (`restart.py:3511`), and reconciliation reactivation (retaining `"legacy_snapshot_missing_spec_toml"` when clearing `needs_reconcile`, §2.1).
- **Second-restart idempotency:** Re-running boot recovery a second time before or after resume produces identical paused state, never duplicates `workflow_stage_outputs`, `workflow_worker_reservations`, or `workflow_quota_budgets` charges, and rejects any earlier resume batch card bound to the prior `daemon_incarnation`.

---

## 3. Operator-Approved Option B: `orchestrator_pick_from_pool`

Per the operator's 2026-12-02 decision ([prd_n1.md](../../prd_n1.md#wave-2c-open-items)), workflows compiled under `"wave2-statechart-v2"` may set `selection_policy = "orchestrator_pick_from_pool"` on any `route_pool` or `subagent_pools[id]` slot (default remains `"host_auto_fallback"`).

### 3.1 Schema & Compile-Time Rules

- `StageRoutePool.selection_policy`: `Literal["host_auto_fallback", "orchestrator_pick_from_pool"]`.
  - Under `"wave2-statechart-v1"`, only `"host_auto_fallback"` is accepted (backward-compatible).
  - Under `"wave2-statechart-v2"`, both `"host_auto_fallback"` and `"orchestrator_pick_from_pool"` are accepted.
- Per-entry effort bounds (`RoutePoolEntry`):
  - Under `"host_auto_fallback"`: `reasoning_effort == max_reasoning_effort` (unchanged).
  - Under `"orchestrator_pick_from_pool"`: `effort_rank(reasoning_effort) <= effort_rank(max_reasoning_effort)`, where `reasoning_effort` is the entry's pinned default effort and `max_reasoning_effort` is the hard ceiling. Both must be in `catalog_entry.supported_reasoning_efforts`.
- **Host clamp invariant:** The workflow TOML defines both the approved pool list (`entries[0..N-1]`) and the default (`entries[0]` with `entries[0].reasoning_effort`, falling back in order `0..N-1`). Changing the pool list, entry order/default, `max_reasoning_effort`, or `selection_policy` changes `route_pools_digest`, emits `workflow_route_pool_changed` (and `workflow_route_selection_policy_changed` if policy changed), and unconditionally requires Tier-A human approval via workflow change review.

### 3.2 Runtime API, Trusted Identity/Clock, Run/Step Fencing & Fallback Semantics

```python
MAX_OPEN_ROUTE_PICKS_PER_RUN = 64

@dataclass(frozen=True, slots=True)
class OrchestratorRoutePick:
    run_id: str
    lane_key: str
    step_id: str
    stage_id: str
    branch_id: str | None
    subagent_id: str | None
    slot_id: str
    attempt_no: int
    spawn_seq: int            # 0 for stage/branch slots; 1..max_subagent_spawns for subagent slots
    pick_seq: int             # monotonic >= 1 per slot attempt (allows fresh pick after invalidation)
    candidate_route_id: str
    candidate_reasoning_effort: str | None  # None -> use entry's default reasoning_effort
    picked_by: str            # host-derived authenticated principal only (never caller-supplied)
    picked_at_us: int         # host-clock stamped only (never caller-supplied)
    daemon_incarnation: str
    grant_generation: int
```

1. **Strict host-authenticated identity, host clock & ownership enforcement (`submit_orchestrator_route_pick`):**
   - **Never trust caller-supplied `actor` or `timestamp`:** `submit_orchestrator_route_pick()` accepts ONLY the host-authenticated session/caller principal (derived exclusively from the trusted orchestrator MCP transport + verified `Role.ORCHESTRATOR` + active lease `(run_id, grant_generation)` — never from a payload field) and stamps `picked_at_us` / `recorded_at_us` exclusively from the host clock (`_, wall_now, boot_now, boot_id = read_clock_bracket(self._clock)`).
   - Caller MUST hold `actor.role == Role.ORCHESTRATOR` (`ports.py:119-123` defines `OPERATOR`, `ORCHESTRATOR`, `JOB`; any `actor.role != Role.ORCHESTRATOR` including `Role.JOB` and `Role.OPERATOR` fails closed with `WorkflowAuthError("FORBIDDEN_ROUTE_SELECTOR_ROLE", ...)` and appends a security audit event).
   - Caller channel MUST be the trusted orchestrator MCP channel (`actor.channel == "orchestrator_mcp"`).
   - Run ownership & subtree authorization (fail-closed):
     - If `run.owner_role == "orchestrator"`: require `hmac.compare_digest(run.owner_principal, actor.identifier)`.
     - If `run.owner_role == "operator"`: permitted **only** when `self._subtree_authorizer` (`OrchestratorSubtreeAuthorizerPort`) is configured AND explicitly authorizes `(actor, run_id, run.effective_target_scope)` against the lease-pinned target scope; if `self._subtree_authorizer is None` or authorization fails, fail closed with `WorkflowAuthError("FORBIDDEN_NOT_OWNER", ...)`.
   - **Active run lease & step fencing (inside `BEGIN IMMEDIATE`):**
     - Call `_verify_run_lease_in_tx(conn, run, now_us=wall_now, boottime_us=boot_now, boot_id=boot_id)` — rejects paused, terminal, revoked, or expired-lease runs fail-closed.
     - Verify `workflow_steps` row `(run_id, step_id)` matches `(lane_key, state_name == stage_id)`, expected `status` (`'pending'` when `spawn_seq == 0` for upcoming stage/branch dispatch with `attempt_no == step.attempt_no + 1`, or `'leased'` when `spawn_seq >= 1` for a live subagent spawn with `attempt_no == step.attempt_no`), and `spawn_seq <= max_subagent_spawns`.
     - **Refuse picks against already-claimed slots:** Verify zero active `workflow_route_slot_claims` rows (`claim_status != 'released'`) exist for `(run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq)` — if an external dispatch claim is already in flight on that pending slot, fail closed with `WorkflowPolicyError("SLOT_ALREADY_CLAIMED_FOR_DISPATCH", ...)` so pick presence/absence stays strictly stable across Tx 1 -> Step 2 -> Tx 2.
     - Enforce **strict first-pick-wins duplicate rejection against live picks**: if any non-invalidated (`invalidated_at_us IS NULL`, open or consumed) row already exists for `(run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq)`, fail closed with `WorkflowPolicyError("DUPLICATE_ROUTE_PICK", ...)` (also enforced by SQLite partial unique index `idx_workflow_route_picks_one_live ... WHERE invalidated_at_us IS NULL`). When a prior pick for the same pending attempt was invalidated (e.g., by boot recovery or loop invalidation, `invalidated_at_us IS NOT NULL`), the historical invalidated row is preserved intact for auditability and a fresh authorized pick atomically allocates `pick_seq = COALESCE(MAX(pick_seq), 0) + 1` inside the same `BEGIN IMMEDIATE` transaction without colliding on the primary key.
     - Enforce open-pick cap: `COUNT(*) FROM workflow_route_picks WHERE run_id = ? AND consumed_at_us IS NULL AND invalidated_at_us IS NULL < MAX_OPEN_ROUTE_PICKS_PER_RUN` (`64`), else `WorkflowPolicyError("ROUTE_PICK_LIMIT_EXCEEDED", ...)`.
   - Slot policy check: `pool.selection_policy` MUST equal `"orchestrator_pick_from_pool"` -> otherwise fail closed with `WorkflowPolicyError("ORCHESTRATOR_PICK_NOT_ENABLED", ...)`.
2. **Host-clamped validation (at submission AND re-verified at dispatch inside `BEGIN IMMEDIATE`):**
   - `slot_id` MUST belong to `(stage_id, branch_id, subagent_id)` in the pinned `plan.route_pools` (`ROUTE_SLOT_MISMATCH` / `SUBAGENT_POOL_FORBIDDEN`).
   - `candidate_route_id` MUST exist in `pool.entries` -> otherwise **hard refusal** `WorkflowPolicyError("ROUTE_NOT_IN_POOL", ...)` (never silently ignored; audited in `audit_log`).
   - Effective effort `eff = candidate_reasoning_effort or entry.reasoning_effort` MUST satisfy `eff in _REASONING_INDEX`, `effort_rank(eff) <= effort_rank(entry.max_reasoning_effort)`, and `eff in catalog_entry.supported_reasoning_efforts` -> otherwise **hard refusal** `WorkflowPolicyError("REASONING_EFFORT_EXCEEDS_CAP", ...)`.
   - `catalog_entry.capability` MUST match `_expected_capability_for_pool(pool)`.
   - Persists one versioned collision-free row in `workflow_route_picks` keyed by `(run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq, pick_seq)` (with at most one live `invalidated_at_us IS NULL` row per `(run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq)`) bound to `(daemon_incarnation, grant_generation, workflow_plan_digest, route_pools_digest)`.
3. **Selection, mandatory durable `QuotaLedger` reservation & `host_auto_fallback` preservation:**
   - At step dispatch (or subagent spawn), `StageRouteSelector.select_stage_or_subagent_route_in_tx` checks for the single live unconsumed (`consumed_at_us IS NULL AND invalidated_at_us IS NULL`) `workflow_route_picks` row matching `(run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq, daemon_incarnation, grant_generation, workflow_plan_digest, route_pools_digest)` (on the external path, Tx 1 pins its exact `pick_seq` — or `NULL` if absent — onto `workflow_route_slot_claims` and Tx 2 consumes strictly that `pick_seq`).
   - **If a valid pick is present:** host re-verifies pool membership + effort ceiling + `ModelCatalog`, then reserves quota via `SqliteQuotaLedger.reserve_in_tx` (or pre-intent external `QuotaLedgerPort.reserve`) with the unique per-dispatch `quota_idem_key` (or offline `$0` reservation for `local_offline` routes).
     - If admitted -> selects the picked `(route_id, eff)` with `fallback_used = False`.
     - If `ModelCatalog` marks the picked `route_id` unavailable OR `QuotaLedger` declines (quota exhausted) -> falls back deterministically to `host_auto_fallback` walking the **remaining** entries in `pool.entries` in pinned priority order (`0..N-1`), **skipping the already-tried `picked.route_id`** (even if `-o` picked a custom effort `eff != entry.reasoning_effort`, because route quota and availability are per `route_id`, never re-attempting the failed `route_id` under the same `(slot_group, dispatch_nonce)`), using each fallback entry's default `entry.reasoning_effort` and setting `fallback_used = True`, `fallback_reason = "pick_quota_exhausted" | "pick_route_unavailable"`.
   - **If no pick is present:** host executes `host_auto_fallback` in pinned priority order (`0..N-1`) using each entry's default `entry.reasoning_effort` (`selected_by_role = "host"`, `fallback_used = False`).
   - If every entry in the pool fails quota reservation -> fails closed with `ROUTE_QUOTA_EXHAUSTED`.
4. **Host-authoritative `workflow.route_selected` audit event:**
   - Appended inside the dispatch transaction (`append_workflow_event_in_tx` + `append_audit_log_in_tx`) with exact binding fields (host-derived actor and host-stamped `wall_now`):
     `run_id`, `lane_key`, `step_id`, `stage_id`, `branch_id`, `subagent_id`, `slot_id`, `attempt_no`, `spawn_seq`, `workflow_plan_digest`, `route_pools_digest`, `selection_policy`, `selected_by_role` (`"orchestrator"` | `"host"`), `selected_by`, `requested_route_id`, `requested_reasoning_effort`, `route_id`, `reasoning_effort`, `fallback_used`, `fallback_reason`, `reservation_id`, `reserved_microusd`.

---

## 4. PRD L3 Integration (`workflow-integration-and-review`, `cd97d7d3`)

### 4.1 Semantics Version `"wave2-statechart-v2"` & Canonical Plan-Digest Inputs

- `SEMANTICS_VERSION_WAVE2_STATECHART_V2 = "wave2-statechart-v2"`.
- `CompiledWave2StatechartPlan.semantics_version` (`statechart_v2.py:514`) widens from `Literal["wave2-statechart-v1"]` to `Literal["wave2-statechart-v1", "wave2-statechart-v2"]`.
- Wave 1 TOML files continue compiling as `"wave1-statechart-v1"`; existing Wave 2C TOML files without `[config_overrides]`, `skill_sets`, or `orchestrator_pick_from_pool` continue compiling as `"wave2-statechart-v1"` (new Wave 2D admissions persist the 8-key snapshot with `"spec_toml"` while keeping the 26-key lease/digest contract unchanged; pre-existing legacy 7-key snapshots follow §2.1's grandfathering boundary).
- Any statechart declaring `[config_overrides]`, `skill_sets`, or `selection_policy = "orchestrator_pick_from_pool"` (or explicitly declaring `semantics_version = "wave2-statechart-v2"`) compiles as `"wave2-statechart-v2"`.
- New domain-separated canonical digests committed into `plan_body` and `workflow_plan_digest`:
  - `EFFECTIVE_CONFIG_DIGEST_DOMAIN = "oc-workflow:effective-config:v2:"`
  - `RESOLVED_SKILL_SETS_DIGEST_DOMAIN = "oc-workflow:resolved-skill-sets:v2:"`
  - `plan_body` for `"wave2-statechart-v2"` commits the full canonical stage graph (stages, transitions, branches, contracts, bindings, pools with pinned catalog attributes), `"effective_config_digest"`, `"resolved_skill_sets_digest"`, `"workflow_config_overrides"`, `"privacy_attribution_snapshot"`, and `"resolved_skill_sets"` (sorted canonical manifest of package identities, selectors, coverage status, and per-file SHA-256 hashes — zero secrets).

### 4.2 Workflow-Layer Configuration Overrides & Respecting L3's Open Precedence Choice

- Top-level optional `[config_overrides]` table in `workflow@1` TOML (closed allowlist of delegated non-secret scalar fields, bounded to `<= 32` keys, pre-UTF-8 control/bidi-clean).
- **No hardcoded scalar precedence:** Because `docs/prds/prd_l3.md` keeps the scalar precedence order `(decision needed)`, `compile_wave2_statechart_plan` delegates resolution to PRD L's **`EffectiveConfigResolverPort`**:

```python
ControlState = Literal["on", "off", "unsupported", "account_managed"]
NonessentialTrafficState = Literal["unset", "set", "unsupported", "account_managed"]

@dataclass(frozen=True, slots=True)
class PrivacyAttributionSnapshot:
    contribution_attribution: ControlState
    optional_telemetry: ControlState
    model_training_primary: ControlState    # L3 dual independent training controls
    model_training_secondary: ControlState  # (each off by default where supported)
    nonessential_traffic_env: NonessentialTrafficState  # declared & omitted/unset by default

class EffectiveConfigResolverPort(Protocol):
    def resolve_effective_config(
        self,
        *,
        workflow_id: str,
        workflow_overrides: Mapping[str, Any],
        provider_profile_refs: Sequence[str],
        sandbox_overrides: Mapping[str, Any] | None = None,
    ) -> ResolvedEffectiveConfig: ...
```

- **Compile-time vs. run-admission layer pinning:**
  - At **compile time** (`compile_wave2_statechart_plan`), L's ports resolve `workstation -> provider -> workflow` layers (`sandbox_overrides = None`, `sandbox_skill_sets = ()`) into `effective_config_digest` and `resolved_skill_sets_digest`.
  - At **run admission** (before Tier-A `WorkflowRunLease` proposal/display), if a run specifies sandbox-layer overrides or sandbox-layer skill sets, the host resolves all four layers (`workstation -> provider -> workflow -> sandbox`) and pins the resulting `effective_config_digest`, `resolved_skill_sets_digest`, and `workflow_plan_digest` into the Tier-A lease body, 10-line `display_summary`, and `workflow_spec_snapshots` BEFORE operator approval (zero unpinned post-approval sandbox overrides).
- **Hard invariants enforced by PRD N regardless of L3's chosen scalar precedence:**
  1. Only fields explicitly marked workflow-delegated by L's contract are accepted; undeclared or non-delegated keys fail closed (`DISALLOWED_WORKFLOW_CONFIG_OVERRIDE`).
  2. Any workflow or sandbox override that attempts to weaken a host or workflow policy floor (privacy/attribution defaults, secret exclusion, credential binding, provider entitlement, billing approval, lease/budget caps, or pinned plan identity) fails closed (`POLICY_FLOOR_VIOLATION`).
  3. **L3 initial product defaults** ([prd_l3.md#scope-and-precedence](../../prd_l3.md#scope-and-precedence)) are surfaced faithfully in `PrivacyAttributionSnapshot` and rendered in the Tier-A display summary with explicit `on | off | unsupported | account_managed` states (never misrepresenting an account-managed control as a local boolean, keeping dual independent training opt-out controls off by default, and keeping the provider nonessential-traffic child env var declared and unset/omitted rather than `"0"`).
  4. **Zero secrets anywhere:** Any key or value carrying a secret/credential token pattern or disallowed secret field fails closed (`SECRET_IN_CONFIG_FORBIDDEN`). Effective config readbacks, diffs, errors, and history expose only allowed presence or broker reference metadata.

### 4.3 Named Skill-Set References (`skill_sets`), Catalog-Enumeration Port & Staging Confinement

- Top-level optional `skill_sets = ["name-1", "name-2"]` in `workflow@1` TOML (`<= 16` unique `_OPAQUE_ID` names), resolved via PRD L's **`SkillSetCatalogPort`** alongside an additive **`EnumerableStageRouteCatalogPort`** extending `StageRouteCatalogPort` (`statechart_v2.py:258-259`):

```python
MAX_SKILL_SET_FILES = 128
MAX_SKILL_SET_TOTAL_BYTES = 1_048_576  # 1 MiB across all staged skill-set artifacts
ALLOWED_SKILL_SET_SOURCE_MODES = frozenset({0o400, 0o600})

class EnumerableStageRouteCatalogPort(StageRouteCatalogPort, Protocol):
    def list_routes_for_profiles(
        self, profile_refs: Sequence[str]
    ) -> tuple[StageRouteCatalogEntry, ...]: ...
    def is_complete_for_profiles(self, profile_refs: Sequence[str]) -> bool: ...

@dataclass(frozen=True, slots=True)
class CanonicalRouteSelector:
    provider_id: str                 # canonical provider ID (never display name)
    model_id: str                    # canonical model ID (never display name)
    model_version: str | None = None # None -> matches every version
    reasoning_effort: str | None = None  # None -> matches every supported effort

@dataclass(frozen=True, slots=True)
class ResolvedSkillSetArtifact:
    relpath: str                     # strictly confined relative path inside package
    artifact_kind: Literal["skill", "command", "sandbox_config", "mcp_declaration"]
    sha256: str                      # 64-hex SHA-256 of exact resolved bytes
    byte_len: int
    source_layer: Literal["workstation", "provider", "workflow", "sandbox"]
    source_set_name: str
    mcp_broker_refs: tuple[str, ...] = ()  # broker reference IDs only (zero raw secrets)
```

- **Canonical composite model identity & pool-bound clamp:**
  - `StageRouteCatalogEntry` carries backward-compatible optional canonical `provider_id: str`, `model_id: str`, and `model_version: str` so `CanonicalRouteSelector` matches strictly on `(provider_id, model_id)` (never display name — preventing cross-provider collisions when two providers share a display name), with optional narrowing by `model_version` (`None` = all versions) and `reasoning_effort` (`None` = all supported efforts for that route).
  - Folder mappings in a skill set **cannot expand** the workflow's approved `route_pool` or `max_reasoning_effort` bounds. Compilation filters active folder bindings strictly to routes and efforts already admitted in `plan.route_pools`.
- **Strict exhaustive-coverage default & explicit opt-out preview:**
  - For every mapped skill set referenced by the workflow, `compile_wave2_statechart_plan` checks `catalog.is_complete_for_profiles(profile_refs)` and enumerates `catalog.list_routes_for_profiles(profile_refs)` across all applicable reasoning variants and versions.
  - If the catalog does not implement enumeration or reports incomplete -> fails closed (`INCOMPLETE_MODEL_CATALOG`).
  - If `skill_set.exhaustive_coverage is True` (the default) and any `(provider_id, model_id, model_version, reasoning_effort)` in scope has zero matching selector -> fails closed (`SKILL_SET_UNCOVERED_ROUTES`) listing every uncovered tuple.
  - If the operator explicitly registered the set with `exhaustive_coverage = False` -> compilation records the exact sorted `(skill_set_name, profile_ref, provider_id, model_id, model_version, reasoning_effort)` `uncovered_routes` entries (each with explicit empty contribution) in `CompiledWave2StatechartPlan.skill_set_coverage_preview` AND renders the bounded verbatim per-(set, profile, route) list directly into Line 7 of the 10-line Tier-A `display_summary` (`<= MAX_PREVIEW_UNCOVERED_ROUTES = 16` canonical ASCII tuples `<skill_set_name>:<profile_ref>:<provider_id>/<model_id>@<model_version>#<reasoning_effort>=empty`; if `len(uncovered_routes) > 16`, compilation fails closed with `WorkflowPolicyError("TOO_MANY_UNCOVERED_ROUTES_FOR_TIER_A_PREVIEW", ...)` rather than truncating or hiding any uncovered set/profile/route tuple from Tier-A review). Any subsequent catalog change requires revalidation before applying.
- **Deterministic scope-order composition & cross-layer conflict refusal:**
  - Folders compose in L3 scope order: `workstation -> provider -> workflow -> sandbox`.
  - If two artifacts or settings conflict (same target artifact path/key with incompatible content, even across different layers), compilation refuses the entire candidate with `WorkflowPolicyError("SKILL_SET_CONFLICT", ...)` identifying both `(source_layer, source_set_name, relpath)` in a sanitized diagnostic and applying nothing.
- **Host-state custody, `WorkflowStagingManager` Wave 2/v2 lock dispatch, path confinement & rollback (`staging.py:672-725, 849-883`):**
  - **Lock-verifier dispatch:** `_verify_lock_json_digest` (`staging.py:680-725`) dispatches on `plan_body["semantics_version"]`:
    - `"wave1-statechart-v1"`: retains the exact Wave 1 checks (`route_kind == "synthetic"`, required `"skill_sha256"`, Wave 1 `verify_snapshot_integrity`).
    - `"wave2-statechart-v1"` / `"wave2-statechart-v2"`: dispatches to `verify_wave2_statechart_snapshot_integrity(...)`, permitting `route_kind in ("synthetic", "live")` and verifying all pinned Wave 2 / v2 digests without breaking Wave 1 synthetic checks.
  - **Source custody & zero path-reopen TOCTOU:** Every referenced folder and file is opened on the host via `assert_not_in_sandbox(...)` (`staging.py:222`), `open_trusted_dir_nofollow(...)` (`0o700`, private owner UID), and per-file `os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)` followed by `os.fstat(fd)` verifying `stat.S_ISREG(st.st_mode)`, `st.st_uid == os.getuid()`, `(st.st_mode & 0o777) in ALLOWED_SKILL_SET_SOURCE_MODES` (`{0o400, 0o600}`, zero group/other bits), and `st.st_nlink == 1`. Exact bytes read from that single `fd` and their SHA-256 digests are pinned at compile time and re-verified on a single `fd` at `WorkflowStagingManager.materialize_and_verify(...)` (`staging.py:849`, raising `MaterializationError("STALE_SKILL_SET_CONTENT")` on mismatch).
  - **Strict `relpath` confinement & bounds:** Every artifact `relpath` MUST pass `check_no_control_or_bidi(..., allow_newlines=False)`, reject leading `/`, backslashes `\`, NUL, `.` or `..` segments, and symlinks; total staged files MUST satisfy `<= MAX_SKILL_SET_FILES` (`128`) and total bytes `<= MAX_SKILL_SET_TOTAL_BYTES` (`1_048_576`).
  - **Anchored `:ro` staging & rollback cleanup:** Artifacts are staged under the run's confined staging subtree via `_ensure_subdir_nofollow` (`0o700` dirs), atomic temp-file write + `0o400` chmod + `os.replace`, followed by single-`fd` readback SHA-256 verification. On `STALE_SKILL_SET_CONTENT` or any `OSError`, all partially written temp/staged files under that run's skill-set staging subdir are unlinked/cleaned up before propagating `MaterializationError`.
- **Secret-bearing MCP declarations:**
  - `mcp_declaration` artifacts inside skill sets may reference credentials **only** via broker reference tokens (`broker_ref:<id>`) validated against host MCP policy. Any inline API key, bearer token, private key header, or raw credential env var fails closed at compile time with `WorkflowPolicyError("SECRET_IN_MCP_DECLARATION_FORBIDDEN", ...)` without echoing the secret value in the error message or audit log.

### 4.4 Closed Security-Delta Triggers (`compute_wave2_statechart_security_delta`)

Extended with five closed triggers alongside the five existing Wave 2C triggers (10 total for statechart-v2 change review, all rendered with JSON-escaped plain-text authored values):

| Trigger | Fires When |
|---|---|
| `workflow_stage_contract_changed` | `old.stage_contracts_digest != new.stage_contracts_digest` |
| `workflow_route_pool_changed` | `old.route_pools_digest != new.route_pools_digest` |
| `workflow_reachable_effects_changed` | `old.reachable_effects != new.reachable_effects` |
| `workflow_autonomy_changed` | `old.autonomy != new.autonomy` |
| `workflow_scope_changed` | `old.scope != new.scope` |
| `workflow_route_selection_policy_changed` | Any slot switches between `host_auto_fallback` and `orchestrator_pick_from_pool` |
| `workflow_config_override_changed` | `old.effective_config_digest != new.effective_config_digest` |
| `workflow_privacy_or_attribution_changed` | Any field in `privacy_attribution_snapshot` changes |
| `workflow_skill_set_changed` | `old.resolved_skill_sets_digest != new.resolved_skill_sets_digest` |
| `workflow_mcp_declaration_changed` | Set of resolved `mcp_declaration` artifact digests or `mcp_broker_refs` changes |

---

## 5. SQLite STRICT Schema Deltas & Migration (`oc_workflow/store.py`)

All 34 existing `WORKFLOW_STRICT_TABLES` plus `audit_log` remain backward-compatible with zero destructive migrations. Wave 2D adds **four** additive STRICT tables (bringing `WORKFLOW_STRICT_TABLES` to 38 tables), created idempotently in `open_workflow_store` **and** wired into `_collect_missing_wave1d_tables` / `_ensure_wave1d_schema_additions` (`store.py:1873-1922`) so existing Wave 2C/3A SQLite databases migrate cleanly on open:

```sql
CREATE TABLE IF NOT EXISTS workflow_route_picks (
    run_id                      TEXT NOT NULL REFERENCES workflow_runs(run_id),
    lane_key                    TEXT NOT NULL,
    step_id                     TEXT NOT NULL,
    attempt_no                  INTEGER NOT NULL CHECK (attempt_no >= 1),
    slot_id                     TEXT NOT NULL,
    spawn_seq                   INTEGER NOT NULL DEFAULT 0 CHECK (spawn_seq >= 0),
    pick_seq                    INTEGER NOT NULL DEFAULT 1 CHECK (pick_seq >= 1),
    stage_id                    TEXT NOT NULL,
    daemon_incarnation          TEXT NOT NULL CHECK (length(daemon_incarnation) = 64),
    grant_generation            INTEGER NOT NULL CHECK (grant_generation >= 1),
    workflow_plan_digest        TEXT NOT NULL CHECK (length(workflow_plan_digest) = 64),
    route_pools_digest          TEXT NOT NULL CHECK (length(route_pools_digest) = 64),
    candidate_route_id          TEXT NOT NULL,
    candidate_reasoning_effort  TEXT,
    picked_by                   TEXT NOT NULL,
    picked_at_us                INTEGER NOT NULL CHECK (picked_at_us >= 0),
    consumed_at_us              INTEGER CHECK (consumed_at_us IS NULL OR consumed_at_us >= 0),
    invalidated_at_us           INTEGER CHECK (invalidated_at_us IS NULL OR invalidated_at_us >= 0),
    invalidated_reason          TEXT,
    PRIMARY KEY (run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq, pick_seq),
    FOREIGN KEY (run_id, step_id) REFERENCES workflow_steps(run_id, step_id),
    CHECK (NOT (consumed_at_us IS NOT NULL AND invalidated_at_us IS NOT NULL))
) STRICT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_workflow_route_picks_one_live
    ON workflow_route_picks (run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq)
    WHERE invalidated_at_us IS NULL;

CREATE INDEX IF NOT EXISTS idx_workflow_route_picks_run_open
    ON workflow_route_picks (run_id, consumed_at_us, invalidated_at_us);

CREATE TABLE IF NOT EXISTS workflow_route_reservations (
    quota_idem_key              TEXT PRIMARY KEY,
    reservation_id              TEXT UNIQUE,
    run_id                      TEXT NOT NULL REFERENCES workflow_runs(run_id),
    lane_key                    TEXT NOT NULL,
    step_id                     TEXT NOT NULL,
    attempt_no                  INTEGER NOT NULL CHECK (attempt_no >= 1),
    slot_id                     TEXT NOT NULL,
    branch_id                   TEXT,
    subagent_id                 TEXT,
    spawn_seq                   INTEGER NOT NULL DEFAULT 0 CHECK (spawn_seq >= 0),
    dispatch_nonce              TEXT NOT NULL CHECK (length(trim(dispatch_nonce)) > 0),
    ledger_authority_id         TEXT NOT NULL DEFAULT 'sqlite' CHECK (length(trim(ledger_authority_id)) > 0),
    route_id                    TEXT NOT NULL,
    reasoning_effort            TEXT NOT NULL,
    reserved_microusd           INTEGER NOT NULL CHECK (reserved_microusd >= 0),
    status                      TEXT NOT NULL CHECK (status IN (
                                    'pending_reserve', 'reserved_unstarted',
                                    'dispatched_inflight', 'pending_settle', 'settled',
                                    'pending_release', 'released', 'retained_uncertain'
                                )),
    actual_cost_microusd        INTEGER CHECK (actual_cost_microusd IS NULL OR actual_cost_microusd >= 0),
    created_at_us               INTEGER NOT NULL CHECK (created_at_us >= 0),
    remote_attempted_at_us      INTEGER CHECK (remote_attempted_at_us IS NULL OR remote_attempted_at_us >= 0),
    dispatched_at_us            INTEGER CHECK (dispatched_at_us IS NULL OR dispatched_at_us >= 0),
    settled_at_us               INTEGER CHECK (settled_at_us IS NULL OR settled_at_us >= 0),
    FOREIGN KEY (run_id, step_id) REFERENCES workflow_steps(run_id, step_id),
    CHECK (status IN ('pending_reserve', 'released', 'retained_uncertain') OR reservation_id IS NOT NULL)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_workflow_route_reservations_run_step
    ON workflow_route_reservations (run_id, lane_key, step_id, status);

CREATE INDEX IF NOT EXISTS idx_workflow_route_reservations_route_status
    ON workflow_route_reservations (route_id, status);

CREATE INDEX IF NOT EXISTS idx_workflow_route_reservations_slot_group
    ON workflow_route_reservations (run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq, dispatch_nonce, status);

CREATE TABLE IF NOT EXISTS workflow_route_slot_claims (
    run_id                      TEXT NOT NULL REFERENCES workflow_runs(run_id),
    lane_key                    TEXT NOT NULL,
    step_id                     TEXT NOT NULL,
    attempt_no                  INTEGER NOT NULL CHECK (attempt_no >= 1),
    slot_id                     TEXT NOT NULL,
    spawn_seq                   INTEGER NOT NULL DEFAULT 0 CHECK (spawn_seq >= 0),
    dispatch_nonce              TEXT NOT NULL CHECK (length(trim(dispatch_nonce)) > 0),
    pick_seq                    INTEGER CHECK (pick_seq IS NULL OR pick_seq >= 1),
    active_candidate_key        TEXT UNIQUE REFERENCES workflow_route_reservations(quota_idem_key),
    winner_idem_key             TEXT UNIQUE REFERENCES workflow_route_reservations(quota_idem_key),
    claim_status                TEXT NOT NULL CHECK (claim_status IN ('claimed', 'leased', 'released')),
    created_at_us               INTEGER NOT NULL CHECK (created_at_us >= 0),
    updated_at_us               INTEGER NOT NULL CHECK (updated_at_us >= 0),
    PRIMARY KEY (run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq, dispatch_nonce),
    FOREIGN KEY (run_id, step_id) REFERENCES workflow_steps(run_id, step_id),
    CHECK (NOT (active_candidate_key IS NOT NULL AND winner_idem_key IS NOT NULL)),
    CHECK (claim_status != 'released' OR active_candidate_key IS NULL)
) STRICT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_workflow_route_slot_claims_one_active
    ON workflow_route_slot_claims (run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq)
    WHERE claim_status != 'released';

CREATE INDEX IF NOT EXISTS idx_workflow_route_slot_claims_nonce
    ON workflow_route_slot_claims (dispatch_nonce);

CREATE TABLE IF NOT EXISTS workflow_quota_budgets (
    budget_scope                TEXT PRIMARY KEY,  -- 'route:<route_id>' or 'run:<run_id>'
    limit_microusd              INTEGER NOT NULL CHECK (limit_microusd >= 0),
    settled_microusd            INTEGER NOT NULL DEFAULT 0 CHECK (settled_microusd >= 0),
    updated_at_us               INTEGER NOT NULL CHECK (updated_at_us >= 0)
) STRICT;
```

- Existing `workflow_stage_outputs`, `workflow_worker_concurrency_limits`, `workflow_run_queue`, `workflow_worker_reservations`, `workflow_steps`, and `step_idempotency_keys` tables require **zero** schema changes.

---

## 6. `oc_controller.py`, `ControllerWorkflowLeasePort` & `restart.py` Contract (`wave2-statechart-v2`)

### 6.1 Closed `workflow_run_lease` covered body key counts & backward compatibility

| `semantics_version` | Key Set Constant | Exact Key Count | Added Fields Over Previous Statechart Version | Status |
|---|---|---|---|---|
| `"wave1-statechart-v1"` | `_RUN_LEASE_KEYS` | **20** | Baseline Wave 1 fields | Preserved unchanged |
| `"wave2-statechart-v1"` | `_WAVE2_STATECHART_RUN_LEASE_KEYS` | **26** | + `route_pools_digest`, `stage_contracts_digest`, `worker_target`, `task_inputs_provenance`, `display_summary`, `display_summary_sha256` | Preserved unchanged |
| `"wave2-statechart-v2"` | `_WAVE2_STATECHART_V2_RUN_LEASE_KEYS` | **28** | + `effective_config_digest`, `resolved_skill_sets_digest` | **New in Wave 2D** |
| `"wave2-supervision-v1"` | `_SUPERVISION_RUN_LEASE_KEYS` | **26** | Supervision-only body | Preserved unchanged |
| `"wave3-supervision-v1"` | `_WAVE3_SUPERVISION_RUN_LEASE_KEYS` | **29** | Supervision Wave 3A body | Preserved unchanged |

### 6.2 `oc_controller.py` validation rules for `"wave2-statechart-v2"`

1. **Effect allowlist:** Reuses `_WAVE2_STATECHART_ALLOWED_EFFECTS` (exact 12-element set: `_WAVE1_ALLOWED_EFFECTS | {"spawn_scout_lane"}`). Observe-only statecharts remain restricted to `_WAVE2_STATECHART_OBSERVE_ONLY_EFFECTS` (3 elements).
2. **Covered body validation (`_validate_wave2_statechart_v2_run_lease_body`):**
   - Exact 28-key set check (`set(body.keys()) == _WAVE2_STATECHART_V2_RUN_LEASE_KEYS`).
   - Validates all 26 `"wave2-statechart-v1"` invariants (`is_resume_batch is False`, `resume_from_run_id is None`, `requested_by`, `owner_role`, `run_id`, `workflow_id`, `spec_digest`, `workflow_plan_digest`, `route_pools_digest`, `stage_contracts_digest`, `route_kind`, `autonomy`, `task_inputs_provenance`, `expires_at_ms`, `inputs`, `worker_target` against `target_scope`, `allowed_orchestrator_signals`, `reachable_effects`, caps).
   - Validates `effective_config_digest` and `resolved_skill_sets_digest` as strict 64-hex lowercase SHA-256 (`_DIGEST`).
   - **Clock TTL anti-forgery check (`oc_controller.py:1422, 2052-2056`):** `Controller.propose_typed` MUST run `_validate_statechart_ttl_against_clock(body, wall_ms)` for `sem in (_SEMANTICS_VERSION_WAVE2_STATECHART, _SEMANTICS_VERSION_WAVE2_STATECHART_V2)`, preserving the exact **Line 3 (`split("\n")[3]`)** `scope: ... lease_ttl_s=<uint>` index invariant so v2 leases cannot bypass clock-TTL verification.
   - **10-line host-first printable-ASCII `display_summary`** (validated by closed ASCII-only regexes in `oc_controller.py` + `display_summary_sha256` parity + fresh host re-rendering in `make_wave2_statechart_admit_fn` + constant-time `OperatorDisplayConfirmation` parity):
     - Lines 0–4: identical host-first header (`lines[0]`), digests (`lines[1]`), caps (`lines[2]`), scope + `lease_ttl_s` (`lines[3]`, preserving `oc_controller.py:1422`), and spend (`lines[4]`) lines as Wave 2C (cross-checked against body fields).
     - Line 5 (closed ASCII regex `_STATECHART_V2_POOLS_RE`, binding per-slot policy):
       `route_pools: slots=[<slot_id>[<host_auto_fallback|orchestrator_pick_from_pool>](<route_id>@<default>..<max>,...); ...]`
       where `<slot_id>`, `<policy>`, `<route_id>`, `<default>`, and `<max>` match strict ASCII token grammars (`none|low|medium|high|max`), showing the operator in Tier A exactly which slots permit `-o` picking vs. host-only fallback.
     - Line 6: `worker_derived_prompt_bindings: [...]` (identical `_STATECHART_BINDINGS_RE` as Wave 2C).
     - Line 7 (closed ASCII regex `_STATECHART_V2_CONFIG_SKILLS_RE`, cross-checked against body digests and exact per-(set, profile, route) uncovered-contribution preview):
       `config_and_skills: effective_config=<64-hex> resolved_skill_sets=<64-hex> skill_set_count=<uint> uncovered_routes=[<none|sorted skill_set_name:profile_ref:provider_id/model_id@version#effort=empty,...>]`
       requiring exact equality with `body["effective_config_digest"]` and `body["resolved_skill_sets_digest"]`, strictly sorted unique canonical ASCII `(set, profile, route)` entries (`<= MAX_PREVIEW_UNCOVERED_ROUTES = 16`, failing closed at compile/validation time if `> 16` rather than truncating), and explicit `=empty` contribution markers (with `none` when all routes are covered). Because every uncovered `(skill_set_name, profile_ref, provider_id, model_id, model_version, reasoning_effort)` entry is rendered verbatim in Line 7 and covered by `display_summary_sha256` + fresh host re-rendering in `make_wave2_statechart_admit_fn` + constant-time `OperatorDisplayConfirmation` parity, two plans with the same uncovered count — even for the exact same route under a swapped `skill_set_name` or `profile_ref` — always produce distinct Tier-A summaries and distinct confirmation hashes.
     - Line 8 (closed ASCII regex `_STATECHART_V2_PRIVACY_RE`, faithful L3 control states):
       `privacy_attribution: attribution=<on|off|unsupported|account_managed> telemetry=<off|on|unsupported|account_managed> training_primary=<off|on|unsupported|account_managed> training_secondary=<off|on|unsupported|account_managed> nonessential_traffic=<unset|set|unsupported|account_managed> mcp_refs=<uint>`
     - Line 9 (strictly LAST): `authored_description_json="<JSON-escaped string>"`.
3. **Resume batch entry dispatch (`_validate_wave2_resume_entry`, 18-key `_SUPERVISION_RESUME_ENTRY_KEYS`):**
   - Dispatches `sem in (_SEMANTICS_VERSION_WAVE2_STATECHART, _SEMANTICS_VERSION_WAVE2_STATECHART_V2)` through the statechart resume validator (`_validate_statechart_target_scope`, `_WAVE2_STATECHART_ALLOWED_EFFECTS`, observe-only subset check, `_validate_wave2_statechart_remaining_limits`).
   - `"wave1-statechart-v1"` (17-key), `"wave2-supervision-v1"` (18-key), and `"wave3-supervision-v1"` (18-key) resume entries remain untouched.
4. **Complete `ControllerWorkflowLeasePort` & `restart.py` dispatch sites for `"wave2-statechart-v2"`:**
   - `oc_workflow/ports.py`: add optional `effective_config_digest: str | None = None` and `resolved_skill_sets_digest: str | None = None` to `WorkflowRunLeaseRequest` and `OperatorDisplayConfirmation`.
   - `oc_workflow/statechart_v2.py`: widen `CompiledWave2StatechartPlan.semantics_version` (`statechart_v2.py:514`).
   - `oc_workflow/controller_adapter.py`:
     - `_build_wave2_statechart_run_lease_body` (`controller_adapter.py:659, 693`) & `build_workflow_run_lease_body` (`controller_adapter.py:724`): build 28-key body for `"wave2-statechart-v2"` using `req.semantics_version`.
     - `_resume_entry_to_body_dict` (`controller_adapter.py:849, 859`): preserve `entry.semantics_version` (`"wave2-statechart-v1"` or `"wave2-statechart-v2"`) on 18-key resume entries.
     - `_assert_wave2_statechart_admit_matches_request` (`controller_adapter.py:1842`) & `make_wave2_statechart_admit_fn` (`controller_adapter.py:1909, 2028-2036`): accept `req.semantics_version == plan.semantics_version` for both v1 and v2, verify `effective_config_digest`, `resolved_skill_sets_digest`, and fresh 10-line `display_summary` parity, and persist `effective_config_digest` + `resolved_skill_sets_digest` inside `workflow_runs.state_json` `state_meta`.
     - `_wave2_statechart_reconcile_meta_matches` (`controller_adapter.py:1350`): verify `effective_config_digest` and `resolved_skill_sets_digest` against persisted `state_meta` during reconciliation.
     - `propose_run_lease` (`controller_adapter.py:2425`): admit `"wave2-statechart-v2"` in the semantics allowlist.
     - `_verify_operator_display_confirmation` (`controller_adapter.py:3421`) & `mint_operator_lease` (`controller_adapter.py:3482`): require and constant-time verify `effective_config_digest`, `resolved_skill_sets_digest`, `display_summary_sha256`, `route_pools_digest`, `stage_contracts_digest`, `worker_target`, and `task_inputs_provenance`.
     - `mint_auto_observer_lease`: reject `"wave2-statechart-v2"` fail-closed (identical to `"wave2-statechart-v1"`).
   - `oc_workflow/restart.py`:
     - Snapshot verification (`restart.py:487, 510`): dispatch `"wave2-statechart-v2"` through `verify_wave2_statechart_snapshot_integrity(...)` checking `effective_config_digest` and `resolved_skill_sets_digest` against `plan_body` and `state_meta`, while keeping legacy 7-key validation read-only.
     - Explicit legacy 7-key live-eligibility gate (`_is_live_wave2_snapshot_eligible`): enforced across automatic boot resume (`restart.py:1936-1979`, pausing with `"legacy_snapshot_missing_spec_toml"` even for `$0 observe_only`), staged/batched resume-card eligibility & execution (`restart.py:2388, 3025`), direct operator resume (`restart.py:3511`), and reconciliation clearing `needs_reconcile` (retaining `"legacy_snapshot_missing_spec_toml"` so legacy 7-key runs never reactivate to `'running'`).
     - `_extract_reachable_effects_in_tx` (`restart.py:2561-2570`): include `"wave2-statechart-v2"` alongside `"wave2-statechart-v1"` so resume entries carry exact `reachable_effects` (and legacy 7-key read-only inspection continues working without conferring live eligibility).
     - `_fail_staging_runs_in_tx` (`restart.py:1801-1831`): invoke `requeue_staging_failed_entry_in_tx(...)` in the same tx.

---

## 7. Adversarial Threat Model & Failure Matrix

| # | Threat / Failure Scenario | Enforcement Point | Fail-Closed Outcome |
|---|---|---|---|
| **F1** | Sandboxed worker (`Role.JOB`) or any non-`Role.ORCHESTRATOR` caller attempts `submit_orchestrator_route_pick`, or caller tries to spoof `actor`/`timestamp` | `WorkflowEngine.submit_orchestrator_route_pick` (host-derived principal + host clock only) | `WorkflowAuthError("FORBIDDEN_ROUTE_SELECTOR_ROLE")` + audit entry; caller-supplied actor/timestamp ignored/rejected |
| **F2** | `-o` submits candidate `route_id` outside workflow-approved pool or `reasoning_effort` above `entry.max_reasoning_effort` | `submit_orchestrator_route_pick` & `StageRouteSelector` | Hard refusal `ROUTE_NOT_IN_POOL` / `REASONING_EFFORT_EXCEEDS_CAP` + audit entry (never silently downgraded) |
| **F3** | `-o` submits pick on a `host_auto_fallback` slot, wrong channel, unauthorized operator-owned run, paused/expired run, wrong step state, duplicate pick, or above 64 open picks | `submit_orchestrator_route_pick` + `_verify_run_lease_in_tx` + `OrchestratorSubtreeAuthorizerPort` | `ORCHESTRATOR_PICK_NOT_ENABLED` / `FORBIDDEN_NOT_OWNER` / `DUPLICATE_ROUTE_PICK` / `ROUTE_PICK_LIMIT_EXCEEDED` |
| **F4** | `-o`'s valid in-pool pick hits exhausted quota or unavailable route in `ModelCatalog` | `StageRouteSelector` | Automatic `host_auto_fallback` in pinned priority order (`fallback_used=True`, `fallback_reason` logged in `workflow.route_selected`); `ROUTE_QUOTA_EXHAUSTED` if entire pool exhausted |
| **F5** | Failure inside `select_route()` AFTER `quota_ledger.reserve()` (e.g., `audit_log.append()` raises), or `release()`/`settle()` raises during Phase B rollback or Phase D drain | Atomic `SqliteQuotaLedger.reserve_in_tx` OR pre-reservation `'pending_reserve'` + non-lossy compensation | Zero orphaned quota slots; transient `release()`/`settle()` errors keep `'pending_release'`/`'pending_settle'` (log `*_deferred`, retry asynchronously); `WorkflowQuotaConflictError` (`QUOTA_RELEASE_CONFLICT`/`QUOTA_SETTLE_CONFLICT`) fences to `'retained_uncertain'` + emits `workflow.quota_terminal_conflict` and stops retrying |
| **F6** | Daemon restart attempts new route reservation before quota state is reconstructed, or loses in-memory quota balances across restart | `SqliteQuotaLedger` + `workflow_quota_budgets` + `_boot_reconciled` admission barrier | `QUOTA_LEDGER_NOT_RECONCILED` until `reconcile_route_reservations_on_boot()` drains `'pending_reserve'` to `0` and verifies durable state (any `'pending_release'`/`'pending_settle'` retry failures remain conservatively retained and retry asynchronously) |
| **F7** | `fail_fast` cancellation or terminal `cancelled`/`revoked` run tries to free budget for a running sibling that already crossed provider launch boundary | Explicit `reserved_unstarted` vs `dispatched_inflight` lifecycle + §2.3 4-status disposition matrix | Only `reserved_unstarted` is released; `dispatched_inflight` without measured telemetry transitions to `'retained_uncertain'` (full reserved amount held) |
| **F8** | Stale `-o` route pick from prior loop iteration, prior daemon incarnation, or prior grant generation | `workflow_route_picks` versioned PK `(run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq, pick_seq)` + `idx_workflow_route_picks_one_live (WHERE invalidated_at_us IS NULL)` + boot invalidation | Stale pick ignored/invalidated while preserved for audit; fresh authorized pick for the same pending attempt allocates `pick_seq + 1` cleanly; loop iterations and multi-spawns never collide |
| **F9** | Loop/retry reads stale output from `dst_state` or downstream stage of superseded epoch | `invalidate_downstream_stage_outputs_in_tx` on `{dst_state} \| reachable_from(plan, dst_state)` | Superseded outputs & picks deleted atomically; missing upstream raises `MISSING_UPSTREAM_STAGE_OUTPUT` |
| **F10** | Direct `start_run` or queue promotion attempted on blocked `instance_name` | `assert_instance_not_blocked_in_tx` & `WorkflowQueueService` | `WORKFLOW_QUEUE_ENTRY_BLOCKED` inside `BEGIN IMMEDIATE` tx |
| **F11** | Parallel branch merge conflict, symlink escape, or `.gitattributes` `merge=union` attempt | `merge_parallel_branches_deterministic` | `PARALLEL_BRANCH_MERGE_CONFLICT`, worktrees discarded, stage routes to `on_failure`, zero `merged_commit_sha` emitted |
| **F12** | Workflow or sandbox config override attempts to weaken privacy/attribution defaults, set nonessential-traffic var to `"0"`, or raise spend/lease caps | `EffectiveConfigResolverPort` + compiler floor check | `POLICY_FLOOR_VIOLATION` / `DISALLOWED_WORKFLOW_CONFIG_OVERRIDE` |
| **F13** | Two providers share a model display name; mapped skill set targets provider A's model | `CanonicalRouteSelector(provider_id, model_id)` | Strict composite identity match — provider B never cross-matches |
| **F14** | New model added to catalog without matching selector in strict mapped skill set, or incomplete catalog | `EnumerableStageRouteCatalogPort` + `compile_wave2_statechart_plan` | `SKILL_SET_UNCOVERED_ROUTES` / `INCOMPLETE_MODEL_CATALOG` listing exact uncovered tuples |
| **F15** | Skill-set folder mapping references an unapproved route or higher reasoning effort | `compile_wave2_statechart_plan` | Pool and `max_reasoning_effort` remain strictly clamped to `route_pool`; unapproved routes never admitted |
| **F16** | Skill-set folder modified on disk between compile/preview and `WorkflowStagingManager.materialize_and_verify`, or hostile `relpath` (`..`, symlink, >128 files / >1 MiB) | `dir_fd + O_RDONLY\|O_NOFOLLOW\|O_NONBLOCK` + `fstat` (`{0o400, 0o600}`) + single-`fd` SHA-256 + staging rollback cleanup | `MaterializationError("STALE_SKILL_SET_CONTENT")` / `INVALID_SKILL_SET_PATH`; partial staged files unlinked, reservations released, queue entry atomically requeued via `requeue_staging_failed_entry_in_tx` |
| **F17** | Cross-layer conflict between workstation/provider/workflow/sandbox skill sets | `SkillSetCatalogPort` composition | `SKILL_SET_CONFLICT` with sanitized both-sources diagnostic; zero config applied |
| **F18** | Skill-set MCP declaration embeds raw API key / bearer token instead of broker reference | Compiler MCP validator | `SECRET_IN_MCP_DECLARATION_FORBIDDEN` with secret redacted from errors, diffs, and logs |
| **F19** | Tampered `workflow_spec_snapshots.plan_json` graph, `resolved_effective_config`, or `resolved_skill_sets_manifest` | `verify_wave2_statechart_snapshot_integrity` (re-hashing `spec_toml`, L3 manifests, and `plan_body` against `state_meta`) | `ERR_SNAPSHOT_INTEGRITY_FAILED` / `digest_mismatch` exclusion |
| **F20** | `.coord_degraded` set during tick, pick, promotion, or resume | `assert_store_not_degraded` in every entry point | `DEGRADED_HALT_RECOVERY_REQUIRED`; zero execution until `confirm_recovery()` |
| **F21** | Concurrent different-route dispatches, same-step two-nonce races, fallback/restart races, post-winner-commit interruptions, replay mismatches, missing budget scopes, ledger-authority swaps, or higher-actual settlement overages/conflicts on an external `QuotaLedgerPort` (which lacks `run_id`) attempting to exceed the lease's run-wide or route spend ceiling | Canonical `workflow_route_slot_claims` partial unique index (`WHERE claim_status != 'released'`), durable pre-call frontier (`remote_attempted_at_us`), atomic Step 2 winner-journal + sibling retirement, DB-derived compensation by `(..., dispatch_nonce)` distinguishing uncommitted vs. committed Tx 2, host-side SQLite Tx 1/Tx 2/launch-boundary dual-ceiling hold (`dispatch_nonce`-scoped `MAX`, 11-tuple replay parity, unconditional `MAX(reserved, actual)` across all non-pending active/uncertain states including `retained_uncertain`, immutable `ledger_authority_id`, seeded `'run:<run_id>'` + required `'route:<route_id>'` rows with `rowcount == 1`) | Competing nonce refused (`SLOT_RESERVATION_CLAIM_CONFLICT`); over-cap dispatch or pre-launch transition refused (`ROUTE_QUOTA_EXHAUSTED` / `run_budget_exhausted`) with zero external `reserve()` / launch; missing route scope refused (`MISSING_ROUTE_QUOTA_BUDGET`); mismatched replay fails closed (`QUOTA_RESERVE_CONFLICT`); ledger swap fails closed (`QUOTA_LEDGER_AUTHORITY_MISMATCH`); never-submitted siblings retire without remote replay; post-winner interruptions clean up from DB; observed overages stay held through `retained_uncertain` and repeated restarts without double-charging |
| **F22** | Pre-existing legacy 7-key `"wave2-statechart-v1"` snapshot (missing `"spec_toml"`) attempted on live Wave 2D dispatch, automatic/batched/direct/reconciliation resume, or unverified worktree/catalog substitution | `verify_wave2_statechart_snapshot_integrity`, `schedule_next_step_v2`, and `_is_live_wave2_snapshot_eligible` across `restart.py:1936-1979, 2388, 3025, 3511` + reconciliation (§2.1) | Live dispatch and all four resume/reactivation paths fail closed (`LEGACY_SNAPSHOT_MISSING_SPEC_TOML` / `"legacy_snapshot_missing_spec_toml"` / `ERR_SNAPSHOT_INTEGRITY_FAILED`) with original snapshot digests/metadata unchanged and zero new dispatch; operator retains read-only validation/status (`restart.py:487, 2561`) and protected stop/cancel/revoke + fresh Tier-A re-admission (or strict provenance-verified original-evidence backfill only) |

---

## 8. Gate 2 Implementation, Coverage & Acceptance Test Plan

### 8.1 Target files for Gate 2 implementation PR

- `oc_workflow/statechart_v2.py`: `"wave2-statechart-v2"` schema/compiler (`statechart_v2.py:514`), `orchestrator_pick_from_pool`, `EffectiveConfigResolverPort`, `SkillSetCatalogPort`, `EnumerableStageRouteCatalogPort`, `CanonicalRouteSelector`, exhaustive-coverage & conflict checks, MCP secret refusal, 10-line display summary, tamper-evident snapshot reconstruction (validation-only legacy 7-key grandfathering boundary + live 8-key v1 + full v2 without live config/price re-resolution), extended `compute_wave2_statechart_security_delta`, and `StageRouteSelector.select_stage_or_subagent_route_in_tx` (preserving `select_stage_or_subagent_route`).
- `oc_workflow/supervision_policy.py` & `oc_workflow/store.py`: `TransactionalQuotaLedgerPort`, SQLite-backed `SqliteQuotaLedger` with `_boot_reconciled` admission barrier, additive `workflow_route_picks`, `workflow_route_reservations` (with `dispatch_nonce`, `ledger_authority_id`, and `remote_attempted_at_us`), `workflow_route_slot_claims` (with `idx_workflow_route_slot_claims_one_active`), and `workflow_quota_budgets` STRICT tables + indexes (`WORKFLOW_STRICT_TABLES` = 38 tables), wired into `_collect_missing_wave1d_tables` / `_ensure_wave1d_schema_additions` (`store.py:1873-1922`), plus terminal/boot invalidation hooks.
- `oc_workflow/engine.py`: live statechart-v2 dispatch loop (`admit_from_queue_or_direct`, Phase 3 lane/step insertion matching `engine.py:1153-1165`, `schedule_next_step_v2` with unique `quota_idem_key`, `SqliteQuotaLedger.reserve_in_tx`, and non-lossy external rollback compensation, explicit `reserved_unstarted -> dispatched_inflight` launch boundary, `apply_step_result_v2`, §2.3 4-terminal-status reservation disposition, `submit_orchestrator_route_pick` with host-derived actor/clock + lease/step/first-pick-wins/cap fencing, `render_run_workflow_view`, parallel fan-out/`fail_fast`/merge integration, `{dst_state} | reachable_from` loop invalidation, terminal cleanup).
- `oc_workflow/queue.py`: `requeue_staging_failed_entry_in_tx(conn, *, run_id, reason, now_us)`.
- `oc_workflow/staging.py`: Wave 2 / v2 `_verify_lock_json_digest` dispatch (`staging.py:672-725`), strict `relpath` confinement + file/byte caps, `dir_fd + O_RDONLY|O_NOFOLLOW|O_NONBLOCK` + `fstat` (`{0o400, 0o600}`) + single-`fd` SHA-256 verification and partial-file rollback cleanup in `WorkflowStagingManager.materialize_and_verify` (`staging.py:849-883`).
- `oc_workflow/restart.py`: `"wave2-statechart-v2"` snapshot/digest re-verification (`restart.py:510`), `_extract_reachable_effects_in_tx` (`restart.py:2561`), explicit `_is_live_wave2_snapshot_eligible` live-eligibility gates across automatic boot resume (`1936-1979`), resume-card eligibility & execution (`2388`, `3025`), direct operator resume (`3511`), and reconciliation non-reactivation, `_fail_staging_runs_in_tx` queue requeue (`restart.py:1801-1831`), host-owned `reconcile_route_reservations_on_boot()` (Path A `SqliteQuotaLedger.reconcile_on_boot_in_tx` / Path B lock-free external replay of `remote_attempted_at_us IS NOT NULL` only + direct SQLite retirement of never-submitted rows + fenced per-row updates) before lifting admission barrier, boot drain of `'pending_reserve'`/`'pending_settle'`/`'pending_release'` + `'dispatched_inflight' -> 'retained_uncertain'`, and boot-time invalidation of pre-restart `workflow_route_picks`.
- `oc_workflow/ports.py` & `oc_workflow/controller_adapter.py`: optional `effective_config_digest` / `resolved_skill_sets_digest` on `WorkflowRunLeaseRequest` & `OperatorDisplayConfirmation`, `"wave2-statechart-v2"` dispatch at `controller_adapter.py:659, 693, 724, 849, 859, 1350, 1842, 1909, 2028-2036, 2425, 3421, 3482`, and `mint_auto_observer_lease` refusal.
- `oc_controller.py`: `_SEMANTICS_VERSION_WAVE2_STATECHART_V2`, 28-key `_WAVE2_STATECHART_V2_RUN_LEASE_KEYS`, 10-line display summary closed-grammar regex validation (preserving Line 3 TTL at `oc_controller.py:1422`), `propose_typed` clock-TTL validation (`oc_controller.py:2054`), and `"wave2-statechart-v2"` resume-entry dispatch.
- `tests/test_oc_workflow_wave2d_engine.py`, `tests/test_oc_workflow_wave2d_l3_skills.py`, `tests/test_controller_core.py`, `tools/ci/core_coverage.py`, `tests/test_ci.py`.

### 8.2 Mandatory acceptance tests (Gate 2)

1. **PRD L3 acceptance items ([prd_l3.md#workflow-integration-and-review](../../prd_l3.md#workflow-integration-and-review)):**
   - **New model in catalog & verbatim per-(set, profile, route) Tier-A uncovered-routes preview:** adding a new model to `EnumerableStageRouteCatalogPort` blocks strict mapped skill-set compilation (`SKILL_SET_UNCOVERED_ROUTES` naming the new route) unless matched explicitly or via wildcard; explicit opt-out (`exhaustive_coverage = False`) renders the exact sorted uncovered `(skill_set_name:profile_ref:provider_id/model_id@version#effort=empty)` entries verbatim into Line 7 of `display_summary` (`<= 16` items; `> 16` fails closed with `TOO_MANY_UNCOVERED_ROUTES_FOR_TIER_A_PREVIEW`). Negative parity tests: (a) two plans with the **same uncovered count** (`1`) but **different** uncovered route tuples, AND (b) two plans with the **same uncovered route and same count** (`1`) but **swapped `skill_set_name` or `profile_ref`**, both produce distinct Line 7 text and distinct `display_summary_sha256`, causing an `OperatorDisplayConfirmation` bound to plan A to fail closed against plan B.
   - **Omitted version and reasoning selectors:** selector omitting `model_version` matches every version; selector omitting `reasoning_effort` matches every supported reasoning effort without expanding the workflow's approved pool or `max_reasoning_effort`.
   - **Composite model identity:** two providers exposing identical display names with distinct `(provider_id, model_id)` never cross-match.
   - **Stale folder content & staging confinement:** mutating a pinned skill-set file on disk after compile/preview causes `WorkflowStagingManager.materialize_and_verify` to fail closed (`STALE_SKILL_SET_CONTENT`), cleaning up any partially staged files, rolling back staging, releasing reservations, and atomically requeuing the queue entry (which continues failing closed until recompiled/re-approved); hostile `relpath` (`..`, leading `/`, symlink, `>128` files or `>1 MiB`) fails closed.
   - **Secret-bearing MCP declaration:** raw credential in MCP declaration fails closed (`SECRET_IN_MCP_DECLARATION_FORBIDDEN`) with zero secret bytes in errors, diffs, or audit log; broker-referenced MCP declaration compiles, pins digest, and raises `workflow_mcp_declaration_changed` on change.
   - **Floor & conflict enforcement:** workflow/sandbox override weakening privacy/attribution defaults, setting nonessential-traffic var to `"0"`, or exceeding budget/lease caps fails closed (`POLICY_FLOOR_VIOLATION`); cross-layer skill-set conflict fails closed (`SKILL_SET_CONFLICT`) naming both sources in sanitized form; L3 scalar precedence comes strictly from `EffectiveConfigResolverPort`; account-managed/unsupported controls render faithfully in `display_summary`.
2. **Option B (`orchestrator_pick_from_pool`) acceptance items:**
   - `-o` valid in-pool pick with `effort <= max_reasoning_effort` succeeds, derives `picked_by` exclusively from authenticated caller and `picked_at_us` from host clock, reserves `SqliteQuotaLedger`, persists `workflow_route_reservations`, and records `workflow.route_selected` bound to `(run_id, step_id, stage_id, attempt_no, spawn_seq, workflow_plan_digest, route_pools_digest)`.
   - Worker (`Role.JOB`) or non-`Role.ORCHESTRATOR` pick rejected (`FORBIDDEN_ROUTE_SELECTOR_ROLE`); unauthorized operator-run pick rejected (`FORBIDDEN_NOT_OWNER`); paused/expired run, wrong step state, duplicate pick (`DUPLICATE_ROUTE_PICK`), and `>64` open picks (`ROUTE_PICK_LIMIT_EXCEEDED`) rejected fail-closed; out-of-pool route (`ROUTE_NOT_IN_POOL`), over-cap effort (`REASONING_EFFORT_EXCEEDS_CAP`), and `host_auto_fallback` slot (`ORCHESTRATOR_PICK_NOT_ENABLED`) rejected.
   - Exhausted/unavailable `-o` pick falls back deterministically to `host_auto_fallback` default and audits `fallback_used = True` + `fallback_reason`.
   - Loop iteration 2 and multiple subagent spawns on the same slot do not collide on `workflow_route_picks` PK; invalidating a pick on a pending step (e.g., via boot recovery) preserves the historical row (`invalidated_at_us IS NOT NULL`) and allows a fresh authorized pick on the **same pending attempt** (`pick_seq = 2`), while a second live pick without invalidation still fails closed (`DUPLICATE_ROUTE_PICK` via `idx_workflow_route_picks_one_live`); per-branch and run-wide durable subagent spawn caps survive restart.
   - Changing pool list, default, or `selection_policy` alters `route_pools_digest` and emits `workflow_route_pool_changed` / `workflow_route_selection_policy_changed`.
3. **Live `WorkflowEngine` statechart-v2 dispatch-loop, durable quota & terminal-disposition acceptance items:**
   - Full `builtin/prd-delivery-pipeline-v2` live engine run: queue promotion -> Phase 3 lane/step creation -> `scout_lane` (`:ro`, `network_egress="none"`) -> `parallel_lanes` fan-out -> containerized deterministic merge -> `verify` -> `human_gate_async` -> terminal cleanup.
   - **Pre-reservation durability, 3-step external recovery, mid-fan-out compensation & host-owned boot reconciler tests:**
     - (a) Failure inside `select_route()` AFTER `quota_ledger.reserve()` succeeds (e.g., `audit_log.append()` raises): `SqliteQuotaLedger` rolls back atomically with zero leaked quota; external `QuotaLedgerPort` transitions pre-persisted `'pending_reserve'` row to `'pending_release'` and releases without orphaning.
     - (b) `quota_ledger.release()` raises during Phase B rollback: transient error leaves row durably marked `'pending_release'` (never deleted or marked `'released'`), logs `workflow.quota_release_deferred`, and reconciles to `'released'` on subsequent retry/boot drain; `WorkflowQuotaConflictError("QUOTA_RELEASE_CONFLICT")` fences to `'retained_uncertain'` + emits `workflow.quota_terminal_conflict` and stops retrying.
     - (c) Crash after external `reserve()` succeeds but before Tx 2 commits (`status = 'pending_reserve'`, `reservation_id IS NULL`): host-owned `reconcile_route_reservations_on_boot()` replays idempotent `reserve(idempotency_key=row.quota_idem_key, ...)` strictly OUTSIDE any SQLite lock, recovers `reservation_id` via fenced update, transitions to `'pending_release'`, and releases cleanly (on transient `reserve()` replay error keeping `'pending_reserve'` with `_boot_reconciled = False` fail-closed; on terminal conflict / unrecoverable unknown outcome fencing to `'retained_uncertain'` + `workflow.quota_terminal_conflict`); admission barrier stays closed until `'pending_reserve'` count reaches `0`.
     - (d) Multi-branch fan-out where branch #1 succeeds and branch #2 raises: branch #1 (already committed `'reserved_unstarted'` in SQLite and located authoritatively by DB-derived compensation) is immediately staged `'pending_release'` and released (with transient vs `QUOTA_RELEASE_CONFLICT` branching), branch #2 (unresolved possibly-sent `'pending_reserve'` matching `active_candidate_key`) is recovered via idempotent `reserve()` replay (recovered -> release, refused -> `'released'`, transient error -> keep `'pending_reserve'` + enqueue reconciliation, terminal conflict -> `'retained_uncertain'`), and branch #3 (never-submitted `'pending_reserve'` with `remote_attempted_at_us IS NULL`) is immediately retired to `'released'` (`reservation_id = NULL`, zero remote calls) without waiting for restart; per-candidate `quota_idem_key` includes `route_id` so fallback to a second route never collides.
     - (e) First-candidate success followed immediately by restart: Step 2's winner-journal tx atomically retires every skipped never-submitted sibling fallback (`remote_attempted_at_us IS NULL`) to `status = 'released', reservation_id IS NULL` (and Tx 2 defensively retires any residual never-submitted candidates before final ceiling checks), and boot recovery performs ZERO `reserve()` replay calls on skipped or never-submitted fallback candidates.
     - (f) Replay-safe external terminal crash windows & conflict-vs-transient branching: (i) crash after remote `release(reservation_id)` succeeds before local SQLite `'released'` commit -> boot recovery replays `release()` idempotently with zero double-credit, while `release()` raising `WorkflowQuotaConflictError("QUOTA_RELEASE_CONFLICT")` on an already-settled reservation transitions via fenced update to `'retained_uncertain'` + `workflow.quota_terminal_conflict` (no infinite retry); (ii) crash after remote `settle(reservation_id, X)` succeeds before local SQLite `'settled'` commit -> boot recovery replays `settle(X)` idempotently with zero double-debit and atomically updates `workflow_quota_budgets.settled_microusd` for both `'route:<route_id>'` and `'run:<run_id>'`, while conflicting `settle(Y)` raising `WorkflowQuotaConflictError("QUOTA_SETTLE_CONFLICT")` transitions via fenced update to `'retained_uncertain'` + `workflow.quota_terminal_conflict` (no infinite retry); (iii) transient errors on `release()` / `settle()` remain `'pending_release'` / `'pending_settle'` for background retry.
     - (g) External `QuotaLedgerPort` host-side atomic per-run & per-route spend ceiling, claim-frontier & overage tests:
       - (i) **Concurrent different-route run-cap enforcement:** Two fixture routes each with ample local route headroom (`100` each) under a shared immutable run ceiling of `100`; two concurrent requests each asking for `60` on different routes with distinct `quota_idem_key` -> strictly ONE is admitted in Tx 1, and the second is refused fail-closed in Tx 1 (`ROUTE_QUOTA_EXHAUSTED` / `run_budget_exhausted`) with **zero** external `reserve()` call and zero DB mutation.
       - (ii) **Same-step / two-nonce race + separate eligible slot:** Two concurrent schedulers targeting the same pending `(run_id, lane_key, step_id, attempt_no, slot_id, spawn_seq)` with distinct `dispatch_nonce` values (`N1`, `N2`) alongside a separate eligible slot -> `workflow_route_slot_claims` admits strictly ONE canonical nonce claim (`N1`), the competing nonce (`N2`) fails closed in Tx 1 (`SLOT_RESERVATION_CLAIM_CONFLICT`) with zero inserted callable rows and zero remote calls, and distinct claims sum conservatively (`SUM` across nonces/slots, `MAX` strictly within one canonical `(slot_group, dispatch_nonce)` claim) so the separate eligible slot's totals are exact.
       - (iii) **Mutually exclusive fallback `[60, 40]`, atomic Step 2 sibling retirement, Tx 2 ordering, 11-tuple replay parity & budget-row seeding:** A single slot claim with fallback pool `[Route A (60), Route B (40)]` holds `MAX(60, 40) = 60` (not `100`) during Step 2 so a concurrent `40`-microusd sibling fits while a `50`-microusd sibling is refused; if Route A is refused externally, its historical `remote_attempted_at_us` timestamp is preserved while the slot hold shrinks to `40`; when Route A wins in Step 2, the same fenced tx journals `reservation_id` AND atomically retires skipped sibling `Route B` to `'released'` (zero winner+sibling double-counting, zero false denial at multi-branch Tx 2, and Tx 2's defensive retirement executes before final ceiling verification); 11-tuple replay mismatch fails closed (`QUOTA_RESERVE_CONFLICT`); missing `'route:<route_id>'` budget row fails closed (`MISSING_ROUTE_QUOTA_BUDGET`) and `'run:<run_id>'` is seeded at Phase A admission with `rowcount == 1` verified on settlement updates.
       - (iv) **Cancellation timing, post-winner-commit/pre-append interruption & restart controls across repeated boots:** (1) cancellation/crash before `remote_attempted_at_us` marker -> retires all never-submitted rows directly in SQLite (`'released'`) with **zero** external `reserve()` calls; (2) cancellation/crash after marker before remote call and after remote return before winner journaling -> replays ONLY the unresolved possibly-sent row matching `active_candidate_key` under original claim/nonce/status/run/lease/step fences; (3) handled interruption AFTER Step 2 commits `'reserved_unstarted'` winner `Route A` and BEFORE any local list append -> DB-derived compensation locates `Route A` by `(..., dispatch_nonce)`, distinguishes uncommitted Tx 2 (`claim_status == 'claimed'`) from committed Tx 2 (`claim_status == 'leased'`), stages `'pending_release'`, and releases cleanly in-process or durably across restarts; (4) crash after winner `Route A` is journaled (`'reserved_unstarted'`, sibling `Route B` already `'released'`) and before Tx 2, with transient `release()` failure on boot #1 followed by repeated boot #2 -> **zero** external `reserve()` calls on sibling `Route B` on either boot, winner stays `'pending_release'` preserving its hold and active claim across repeated boots until confirmed release, and no lost hold or false denial at Tx 2 for an otherwise admissible single winner.
       - (v) **Higher observed actual spend + transient settlement failure + deterministic conflict -> `'retained_uncertain'` + repeated boot + launch-boundary recheck across both scopes:** Offline test where reservation is `40` under a `100` ceiling, observed `actual_cost_microusd = 70` is durably persisted on `'pending_settle'` in Phase D, external `settle()` first fails transiently and then raises deterministic `QUOTA_SETTLE_CONFLICT` fencing to `'retained_uncertain'` (preserving `actual_cost_microusd = 70`) across repeated boots -> `MAX(40, 70) = 70` remains held through `'pending_settle'`, `'retained_uncertain'`, terminal run disposition, and repeated boots on BOTH `'route:<route_id>'` and `'run:<run_id>'`, refusing both a subsequent `40`-microusd admission (`70 + 40 = 110 > 100`, even from another run sharing the route!) and a pre-launch `'reserved_unstarted' -> 'dispatched_inflight'` transition that would exceed headroom, and reconciling the full `70` once into `workflow_quota_budgets.settled_microusd` (`rowcount == 1`) with zero double-charge upon independent resolution.
       - (vi) **Immutable durable `ledger_authority_id` across restarts:** Attempting to boot-reconcile or compensate unresolved reservations (`status NOT IN ('released', 'settled')`) after swapping the injected `QuotaLedgerPort` (or switching Path A <-> Path B) fails closed (`QUOTA_LEDGER_AUTHORITY_MISMATCH`, `_boot_reconciled = False`), leaving unresolved rows and host holds intact.
       - (vii) **Irreversible external key closure (with restored capacity), adapter admission gate, pick stability across external claim/Tx 2, concurrent pending-step cancellation & outer-boundary global-scheduling same-process recovery:** (1) inert continued-refusal test where cleanup replays `reserve(K)` -> terminal refusal (`admitted=False`), **otherwise sufficient quota capacity is then restored on the external ledger**, and a delayed original caller subsequently sends `reserve(K)` -> the closed key `K` remains irreversibly closed (zero reopened reservation despite restored capacity) and host accounting remains conservative; (2) injecting an external `QuotaLedgerPort` without linearizable irreversible key closure (`supports_irreversible_key_closure is not True`) fails closed up front (`UNSUPPORTED_EXTERNAL_QUOTA_LEDGER_CONTRACT`); (3) submitting a new `-o` route pick against an already-claimed pending slot fails closed (`SLOT_ALREADY_CLAIMED_FOR_DISPATCH`), Tx 2 verifies and consumes strictly `workflow_route_slot_claims.pick_seq`, and falling back from a failed custom-effort `-o` pick skips that failed `route_id` cleanly; (4) concurrent cancellation moving a still-pending step to `'cancelled'` (`oc_workflow/store.py:2607-2614`) while `claim_status == 'claimed'` -> compensator checks exact `claim_status == 'leased'` (not `step != 'pending'`), still cleans up `'reserved_unstarted'` winners unless already disposed by §2.3 terminal cleanup; (5) same-process interruption under default global scheduling (`run_id=None`) after Tx 1 commit before `tx1_result` returns and after Tx 2 commit before returning `LeasedStepDispatchV2` -> `_compensate_external_reservations_non_lossy` / `_reap_stale_dispatch_claims_and_unlaunched_leases` resolves the full committed identity via `idx_workflow_route_slot_claims_nonce` (`dispatch_nonce`), cleanly retires the no-call claim, and enforces the single-use durable CAS `'reserved_unstarted' -> 'dispatched_inflight'` launch transition (eventual clean retirement or strictly at-most-one launch without requiring another daemon boot).
   - **Durable `SqliteQuotaLedger`, dual-scope (`route:` + `run:`) caps & boot barrier tests:**
     - Calling `reserve()` / `reserve_in_tx()` before `reconcile_route_reservations_on_boot()` completes fails closed (`QUOTA_LEDGER_NOT_RECONCILED`); after restart, durable `workflow_quota_budgets` + `workflow_route_reservations` balances prevent post-restart over-admission.
     - (a) Route ceiling (`route:<route_id>`) hit while run ceiling (`run:<run_id>`) has headroom -> returns `QuotaReservation(admitted=False, reason="route_budget_exhausted")` atomically with zero mutation to either budget row (allowing pool fallback to the next candidate route).
     - (b) Run ceiling (`run:<run_id>`) hit while route ceiling (`route:<route_id>`) has headroom -> returns `QuotaReservation(admitted=False, reason="run_budget_exhausted")` atomically with zero mutation to either budget row.
     - (c) Concurrent multi-route dispatches under the same `run_id` serialized by `BEGIN IMMEDIATE` respect the combined run ceiling.
     - (d) `settle_in_tx` and `release_in_tx` atomically credit/adjust both `'route:<route_id>'` and `'run:<run_id>'` budget rows in the same transaction.
   - **`fail_fast` spend-safety test:** cancelling a parallel stage releases ONLY `reserved_unstarted` siblings, settles measured siblings, and transitions `dispatched_inflight` siblings without confirmed telemetry to `'retained_uncertain'` (never freeing uncertain spend).
   - **Exhaustive 4-terminal-status disposition tests:** exercise ALL FOUR terminal run statuses (`completed`, `failed`, `cancelled`, `revoked`) across `pending_reserve`, `reserved_unstarted`, `dispatched_inflight` (with and without telemetry), `pending_release`, `pending_settle`, and `retained_uncertain`, verifying exact SQLite + `QuotaLedger` transitions and `workflow_worker_reservations` / `workflow_lane_leases` cleanup.
   - Retry keeps `lease_epoch == supervisor_epoch` and fences stale `attempt_no`; loop back-edge invalidates `{dst_state} | reachable_from(plan, dst_state)` outputs and open picks atomically; blocked queue entry refuses both promotion and direct `start_run` (`WORKFLOW_QUEUE_ENTRY_BLOCKED`); crash in `admitted_staging` atomically fails run and requeues queue entry via `requeue_staging_failed_entry_in_tx`.
   - Crash/restart recovery verifies tampered `plan_json` / `resolved_effective_config` / `resolved_skill_sets_manifest` fails closed without live re-resolution, migrates existing Wave 2C/3A DBs via `_ensure_wave1d_schema_additions`, and enforces second-restart resume-card refusal.
   - **Backward compatibility vs. legacy 7-key execution boundary:**
     - `"wave1-statechart-v1"` (20-key) and newly admitted 8-key `"wave2-statechart-v1"` (26-key, carrying `"spec_toml"`) plans, leases, resume cards, and live execution continue passing unchanged alongside `"wave2-statechart-v2"` (28-key), including `propose_typed` clock-TTL validation (Line 3) and `restart.py` reachable-effects extraction.
     - Pre-existing legacy **7-key** `"wave2-statechart-v1"` snapshots (missing `"spec_toml"`, `oc_workflow/controller_adapter.py:1930-1940`): (a) artifact/schema validation (`restart.py:487`), `_extract_reachable_effects_in_tx` (`restart.py:2561`), 26-key lease/resume-card validation, read-only status inspection, and protected terminal exit (`stop_paused_run` / cancel / revoke cleanup) succeed cleanly while keeping original snapshot digests and metadata unchanged; (b) live Wave 2D dispatch (`schedule_next_step_v2`) AND all four live resume/reactivation paths fail closed with **zero** new dispatch and unchanged original digests/metadata: automatic boot resume (`restart.py:1936-1979`, paused with `"legacy_snapshot_missing_spec_toml"` even for `$0 observe_only`), staged/batched resume-card eligibility & execution (`restart.py:2388`, `3025`), direct operator resume (`restart.py:3511`, `LEGACY_SNAPSHOT_MISSING_SPEC_TOML`), and reconciliation clearing `needs_reconcile` (retaining `"legacy_snapshot_missing_spec_toml"`, never reactivating to `'running'`); (c) attempting to substitute a current worktree spec or mismatched/new catalog fails closed (`ERR_SNAPSHOT_INTEGRITY_FAILED`, zero new dispatch, original digests/metadata unchanged); and (d) stopping the legacy 7-key run through protected reconciliation and obtaining a fresh Tier-A `WorkflowRunLease` against a newly pinned 8-key `"wave2-statechart-v1"` (or `"wave2-statechart-v2"`) snapshot succeeds cleanly.

### 8.3 Quality & CI gates (Gate 2)

- **100.0% statement and branch coverage** across all `oc_workflow/` modules and all new/modified lines in `oc_controller.py` (registered in `tools/ci/core_coverage.py` and `tests/test_ci.py`).
- Zero static-analysis suppression comments, `0` new SonarCloud issues, `0.0%` duplication, clean `tools/ci/run.py quality`, clean `git diff --check`, and real-Podman `tests/security.sh`.
