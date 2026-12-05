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

Wave 2D delivers three tightly coupled backend capabilities inside `oc_workflow/` and `oc_controller.py` while keeping every merged legacy contract (`"wave1-statechart-v1"`, `"wave2-statechart-v1"`, `"wave2-supervision-v1"`, `"wave3-supervision-v1"`, `"wave3-calibration-replay-v1"`) 100% backward-compatible:

1. **Live `WorkflowEngine` statechart-v2 dispatch-loop integration (`oc_workflow/engine.py`, `oc_workflow/restart.py`, `oc_workflow/store.py`):**
   - Wire `StageRouteSelector`, `resolve_stage_bindings`, `record_stage_output_in_tx`, `invalidate_downstream_stage_outputs_in_tx`, `read_stage_outputs_in_tx`, `merge_parallel_branches_deterministic`, `render_workflow_view`, and `WorkflowQueueService` promotion directly into `WorkflowEngine` admission, tick/dispatch, result settlement, parallel join/merge, gate resolution, terminal cleanup, and crash/restart recovery.
   - Dispatch cleanly on `semantics_version` so `"wave1-statechart-v1"` keeps its exact Wave 1 execution path while `"wave2-statechart-v1"` and `"wave2-statechart-v2"` execute the full statechart-v2 lifecycle with single-transaction state + output + lease checks.
2. **Operator-approved Option B (`orchestrator_pick_from_pool`, decided 2026-12-02):**
   - Enable `selection_policy = "orchestrator_pick_from_pool"` on `StageRoutePool` slots in `"wave2-statechart-v2"` workflows (`"wave2-statechart-v1"` remains strictly `"host_auto_fallback"`).
   - Provide a host-clamped on-the-fly route selection API (`submit_orchestrator_route_pick`) callable strictly by `Role.ORCHESTRATOR` (`CoordRole.ORCHESTRATOR`) for runs it is authorized to steer; worker-direct (`Role.JOB`, `Role.WORKER_HOST`) selection is unconditionally refused.
   - Validate candidate `(route_id, reasoning_effort)` strictly inside the workflow-approved coupled pool list and `max_reasoning_effort` ceiling, enforce `ModelCatalog` + mandatory `QuotaLedger` reservation/settlement, record a host-authoritative `workflow.route_selected` audit event bound to `(run_id, stage_id, attempt_epoch, workflow_plan_digest, route_pools_digest)`, and preserve the `host_auto_fallback` default whenever `-o` has not picked or when `-o`'s pick is unavailable or quota-exhausted.
3. **PRD L3 workflow-layer configuration overrides & named skill-set integration ([prd_l3.md#workflow-integration-and-review](../../prd_l3.md#workflow-integration-and-review), `cd97d7d3`):**
   - Introduce `SEMANTICS_VERSION_WAVE2_STATECHART_V2 = "wave2-statechart-v2"` with versioned canonical plan-digest inputs (`effective_config_digest` and `resolved_skill_sets_digest`) bound into `workflow_plan_digest`, the closed **28-key** `oc_controller.py` `workflow_run_lease` covered body, `OperatorDisplayConfirmation`, `make_wave2_statechart_admit_fn`, and `restart.py` resume re-verification.
   - Consume PRD L's effective-configuration resolver and skill-set catalog strictly through narrow host ports (`EffectiveConfigResolverPort`, `SkillSetCatalogPort`) without hardcoding L3's open `(decision needed)` scalar precedence choice, while enforcing L3's host policy floor, privacy/attribution defaults, canonical `(provider_id, model_id, model_version?, reasoning_effort?)` selectors reusing N1's pool vocabulary, strict exhaustive-coverage default + explicit opt-out preview, cross-layer conflict refusal, host-state custody + byte-exact SHA-256 pinning, secret-free MCP broker references, closed security-delta triggers, and PRD N's pinned-snapshot live-migration rule.

### 1.2 Shared ownership boundaries & explicit non-goals

- **Shared boundaries preserved:**
  - **PRD L** owns the common layered configuration contract, scalar precedence resolution, skill-set registry/folder composition rules, and conflict diagnostics (consumed by PRD N via `EffectiveConfigResolverPort` and `SkillSetCatalogPort`).
  - **PRD I4d** owns provider-specific controls, account-managed vs. local control verification, and provider child-environment wiring.
  - **PRD N** owns `workflow@1` schema, pure compilation, digest pinning, `WorkflowRunLease` admission/reconciliation/revocation, `WorkflowEngine` dispatch lifecycle, and `oc_controller.py` typed lease validation.
- **Untouched seams in Wave 2D:** `oc-sandbox`, `oc-bridge.py`, `apps/dashboard/**`, `tools/dashboard/**`, `docs/prds/prd_n3.md`, provider relays, and authored deterministic step runtimes (Wave 3) are not modified.
- **No silent hot-reload or conflict-resolution patches:** Per L3, cross-layer skill-set/config conflicts fail closed and direct the operator to fix source definitions out of band. Changes to a running workflow follow PRD N's unified rule (pinned to starting digests; live migration requires fresh Tier-A `WorkflowRunLease` at a full quiescent safe-point).

---

## 2. Live `WorkflowEngine` Statechart-v2 Dispatch-Loop Integration

### 2.1 Engine wiring & `semantics_version` dispatch

`WorkflowEngine.__init__` accepts optional Wave 2D collaborators (defaulting to `None` so every existing Wave 1 caller and test continues working unchanged):

- `route_catalog: StageRouteCatalogPort | None = None`
- `quota_ledger: QuotaLedgerPort | None = None`
- `queue_service: WorkflowQueueService | None = None`
- `merge_runner: MergeContainerRunner | None = None`
- `effective_config_resolver: EffectiveConfigResolverPort | None = None`
- `skill_set_catalog: SkillSetCatalogPort | None = None`

For any run with `semantics_version in ("wave2-statechart-v1", "wave2-statechart-v2")`:
- Production startup (`WorkflowEngine.for_production(...)` or admitting a live `"wave2-statechart-*"` run) **fails closed** with `MISSING_QUOTA_LEDGER` if `plan.route_kind == "live"` and `quota_ledger is None`, or `MISSING_ROUTE_CATALOG` if `route_catalog is None`.
- Snapshot integrity verification in `_load_plan_body_in_tx` dispatches on `run["semantics_version"]`:
  - `"wave1-statechart-v1"` -> `require_snapshot_integrity(...)` (unchanged).
  - `"wave2-statechart-v1"` / `"wave2-statechart-v2"` -> `verify_wave2_statechart_snapshot_integrity(...)`, verifying `spec_digest`, `workflow_plan_digest`, `route_pools_digest`, `stage_contracts_digest`, and (for `"wave2-statechart-v2"`) `effective_config_digest` + `resolved_skill_sets_digest`.
- `render_run_workflow_view(run_id)` loads the verified snapshot from `workflow_spec_snapshots` and invokes pure `oc_workflow.diagram.render_workflow_view(plan)` so callers (CLI, dashboard adapter, change-review) always derive stage/binding/pool tables and the allowlisted Mermaid flowchart directly from the pinned compiled plan.

### 2.2 End-to-end dispatch-loop pseudocode

#### Phase A — Queue Promotion, Blocker Refusal & Run Admission (`admit_queued_or_direct_run`)

```python
def admit_from_queue_or_direct(
    actor, plan, inputs, *, queue_id=None, worker_target="workstation",
    autonomy, requested_ttl_us, display_confirmation,
):
    assert_store_not_degraded()  # .coord_degraded / unclean-shutdown seal halts first
    # 1. Pure compile + fresh anti-forgery display_summary verification (zero disk writes)
    # 2. If queue_id is provided:
    #    - Verify queue entry exists, status == "queued", unresolved_blockers == ()
    #      (otherwise WorkflowPolicyError("WORKFLOW_QUEUE_ENTRY_BLOCKED")).
    #    - Verify queue_entry.workflow_plan_digest == plan.workflow_plan_digest
    #      (otherwise WorkflowPolicyError("STALE_QUEUE_PLAN_DIGEST")).
    #    - Derive task_inputs_provenance from queue_entry.requested_by_role
    #      ("operator_input" iff "operator", else "worker_derived").
    # 3. Single-tx Flow A admission (make_wave2_statechart_admit_fn):
    #    BEGIN IMMEDIATE
    #      a. Re-check .coord_degraded, daemon_session_active, run not revoked.
    #      b. assert_instance_not_blocked_in_tx(conn, instance_name, starting_role=...)
    #         -> blocks even direct starts if an active 'blocked' queue entry exists!
    #      c. Compute incoming_reserved_lanes:
    #         0 if autonomy == "observe_only" else max(1, plan.parallel_max_branches)
    #         (including bounded subagent lane budget capped by lane_caps.max_spawns).
    #      d. If queue_id is provided:
    #           WorkflowQueueService._promote_entry_in_tx(...) -> checks blockers,
    #           plan_digest, single-formula worker capacity, transitions queue row
    #           'queued' -> 'dispatched' with dispatched_run_id = run_id.
    #         Else:
    #           assert_worker_capacity_in_tx(conn, worker_target, incoming_reserved_lanes)
    #      e. Allocate durable monotonic grant_generation, persist workflow_spec_snapshots,
    #         insert workflow_runs (status='admitted_staging'), reserve_worker_capacity_in_tx
    #         (inserts workflow_worker_reservations), insert initial workflow_lane_state +
    #         initial workflow_steps row for plan.initial_state.
    #    COMMIT
    # 4. Materialize approved plan outside SQLite write lock:
    #    - Re-verify pinned orchestrator_skill bytes + (v2) pinned skill-set file bytes
    #      against SHA-256 digests in plan (STALE_SKILL_SET_CONTENT fails closed).
    #    - On ANY materialization failure:
    #      _fail_admitted_staging(...) transitions run -> 'failed', deletes
    #      workflow_worker_reservations, and if queue_id was promoted calls
    #      requeue_dispatched_entry(...) so queue entry returns cleanly to 'queued'.
    # 5. Phase 3 promote 'admitted_staging' -> 'running' in one BEGIN IMMEDIATE tx.
```

#### Phase B — Step Lease, Binding Resolution & Route Selection (`schedule_next_step_v2`)

```python
def schedule_next_step_v2(*, run_id=None):
    assert_store_not_degraded()
    assert boot_barrier_completed
    wall_now, boot_now, boot_id = read_clock_bracket(clock)

    with store.write_tx() as conn:  # BEGIN IMMEDIATE
        # 1. Select candidate (run, lane, pending step) ordered deterministically.
        # 2. _verify_run_lease_in_tx(conn, run, now_us=wall_now, boottime_us=boot_now, boot_id=boot_id)
        #    - Verifies run.status == 'running', dual-clock (wall + CLOCK_BOOTTIME) expiry,
        #      not revoked, grant_generation matches active controller grant.
        #    - On expired lease: atomically revokes run + releases reservations/leases/awakeables.
        # 3. _load_plan_body_in_tx(conn, run) -> verifies snapshot digest integrity.
        # 4. _verify_target_ownership_in_tx(conn, run, lane) (exclusive lane_lease or observer sub).
        # 5. Check cumulative run caps (cumulative_usage_json: turns, spawns, review_rounds)
        #    against lease_caps_json BEFORE leasing.
        # 6. Compute attempt_no = step.attempt_no + 1, lease_epoch = step.lease_epoch + 1,
        #    idempotency_key = _compute_idempotency_key(run_id, lane_key, step_id, attempt_no).
        #    If attempt_no > step.max_attempts: fail step & settle terminal/on_failure.
        # 7. Read active outputs in tx:
        #      stage_outputs = read_stage_outputs_in_tx(conn, run_id=run_id, lane_key=lane_key)
        # 8. Resolve & verify typed bindings against pinned plan:
        #      - Single-lane stage (deterministic, ship_lane, scout_lane, human_gate_async):
        #        resolved_inputs = resolve_stage_bindings(
        #            plan, binding_owner_key=stage_id, run_inputs=run_params,
        #            stage_outputs=stage_outputs, task_inputs_provenance=run_task_prov,
        #        )
        #      - parallel_lanes stage:
        #        For each branch in sorted(stage.branches, key=lambda b: b.branch_id):
        #          resolved_branch_inputs[branch.branch_id] = resolve_stage_bindings(
        #              plan, binding_owner_key=f"{stage_id}:{branch.branch_id}", ...
        #          )
        #    (Any missing upstream output, type/bound mismatch, or provenance violation
        #     aborts the tx fail-closed with MISSING_UPSTREAM_STAGE_OUTPUT / BINDING_CONTRACT_VIOLATION.)
        # 9. Route selection & quota reservation for LLM stages (ship_lane, scout_lane,
        #    parallel_lanes branches):
        #      - Check workflow_route_picks for (run_id, lane_key, stage_id, attempt_no, slot_id)
        #        when pool.selection_policy == "orchestrator_pick_from_pool".
        #      - Invoke StageRouteSelector.select_stage_or_subagent_route_in_tx(
        #            conn, run_id=run_id, lane_key=lane_key, stage_id=stage_id,
        #            branch_id=branch_id, subagent_id=None, slot_id=slot_id,
        #            attempt_epoch=attempt_no, reserve_units=branch_or_stage.max_turns,
        #            idempotency_key=idempotency_key, pick=active_pick, now_us=wall_now,
        #        )
        #      - Writes durable workflow.route_selected event + consumes pick row in the SAME tx.
        #      - If all routes in pool lack quota headroom: fails closed with ROUTE_QUOTA_EXHAUSTED
        #        (rolling back step lease; caller may retry on next tick or escalate).
        # 10. Transition workflow_steps -> 'leased' (or 'awaiting_gate' for human_gate_async),
        #     record step_idempotency_keys (status='in_flight', side_effecting=1 for
        #     ship_lane/scout_lane/parallel_lanes), build immutable LaneLaunchSpec(s)
        #     (enforcing read_only_workspace=True, allow_git_push=False, network_egress="none"
        #     for scout_lane), and return LeasedStepDispatchV2.
```

> [!IMPORTANT]
> **No network/container I/O inside `BEGIN IMMEDIATE`:** `QuotaLedger.reserve` is an in-process / local-SQLite atomic ledger operation; container launches, LLM turns, and `merge_parallel_branches_deterministic` execute strictly **outside** the SQLite transaction using the returned `LeasedStepDispatchV2` token and are fenced on return by `(run_id, step_id, lease_epoch, grant_generation)`.

#### Phase C — Parallel Fan-Out, `fail_fast` Sibling Fencing & Containerized Deterministic Merge

For `stage.kind == "parallel_lanes"`:
1. Each branch (`2..4` branches) runs in its own isolated worktree `worktree/<run_id>/<stage_id>/<branch_id>` checked out at `base_commit_sha`, with its own `LaneLaunchSpec`, its own `SelectedRouteReservation`, and its own exclusive `workflow_lane_leases` row.
2. Under `join_policy == "fail_fast"`, the first branch failure immediately cancels/fences all running sibling branches (revoking sibling lane leases, settling/releasing unused sibling quota reservations, discarding sibling worktrees, ignoring late branch results via `lease_epoch` check) and settles the stage with `outcome_code = "failed"`.
3. Once all required branches finish with `succeeded`:
   - `scout_lane` branches contribute typed `worker_derived` outputs only (zero filesystem mutations).
   - Mutating `ship_lane` branches are passed in sorted `branch_id` order to `merge_parallel_branches_deterministic(...)` (hardened in PR `#276`: `dir_fd + O_NOFOLLOW` copy, `--network=none` container merge with `transfer.fsckObjects=true` and `core.attributesFile=/dev/null`, host bare-repo `git merge-tree --write-tree` + `git commit-tree` identity verification, and locked per-merge ref delivery).
   - On `PARALLEL_BRANCH_MERGE_CONFLICT` or `PARALLEL_BRANCH_SCRATCH_RETIREMENT_INCOMPLETE`, the stage fails closed and routes to `on_failure` (never emitting `merged_commit_sha` or `merged_tree_oid`).
   - On clean merge, the host produces `host_verified` `merged_commit_sha` and `merged_tree_oid` for atomic settlement in Phase D.

#### Phase D — Single-Transaction Settlement, Output Persistence & Loop/Retry Epoch Invalidation (`apply_step_result_v2`)

```python
def apply_step_result_v2(
    *, run_id, step_id, lease_epoch, grant_generation, outcome_code,
    stage_outputs_payload, branch_outputs_payload=None, merge_result=None,
    actual_costs_by_reservation=None, verify_evidence=None, failure_reason=None,
):
    assert_store_not_degraded()
    wall_now, boot_now, boot_id = read_clock_bracket(clock)

    with store.write_tx() as conn:  # BEGIN IMMEDIATE
        # 1. _verify_result_fence_in_tx(conn, run_id, step_id, lease_epoch, grant_generation, ...)
        #    - Rejects stale lease_epoch, stale grant_generation, revoked/paused/terminal run,
        #      expired dual-clock lease, or lost lane ownership BEFORE mutating anything.
        # 2. _load_plan_body_in_tx(conn, run) -> verify snapshot integrity.
        # 3. Validate outcome_code against stage.transitions (fail closed on unknown outcome).
        # 4. If outcome_code == "succeeded":
        #    - For deterministic verify stage: validate VerifyEvidence against pinned commit/tree.
        #    - For parallel_lanes: persist each branch output via record_stage_output_in_tx
        #      (stage_id=f"{stage.stage_id}.{branch_id}", attempt_epoch=step.attempt_no)
        #      AND persist host-verified merged_commit_sha / merged_tree_oid
        #      (stage_id=stage.stage_id, attempt_epoch=step.attempt_no).
        #    - For single-lane stages: persist each declared output via record_stage_output_in_tx
        #      (provenance strictly derived from compiled plan, never from caller).
        # 5. Update cumulative_usage_json (turns, spawns, review_rounds) and step status -> 'completed'
        #    (or 'failed_terminal' if terminal failure).
        # 6. Look up dst_state = stage.transitions[outcome_code]:
        #    - LOOP / RETRY EPOCH INVALIDATION:
        #      If dst_state was previously executed in this lane (i.e. a loop back-edge or retry),
        #      compute downstream_ids = reachable_from(plan, dst_state) and call
        #      invalidate_downstream_stage_outputs_in_tx(conn, run_id=run_id, lane_key=lane_key,
        #      stage_ids=downstream_ids) PLUS invalidate any unconsumed workflow_route_picks
        #      for those downstream stages in the SAME transaction!
        #    - If dst_state.kind == "terminal":
        #      _settle_terminal_run_in_tx(...) -> transitions workflow_runs.status to
        #      completed | failed | cancelled, deletes workflow_worker_reservations,
        #      releases workflow_lane_leases & workflow_observer_subscriptions,
        #      invalidates open awakeables/timers/picks, and releases run lease.
        #    - Else:
        #      insert next pending workflow_steps row for dst_state and increment lane_seq.
    # 7. Outside SQLite write lock: settle QuotaLedger reservations via
    #    StageRouteSelector.settle_route_reservation(...) (auditing any spend overage).
```

#### Phase E — Terminal Cleanup, Crash/Restart Recovery & Second-Restart Idempotency

- **Terminal cleanup invariant (all 4 terminal statuses):** Every transition to `completed | failed | cancelled | revoked` (via `_settle_terminal_run_in_tx`, `revoke_run_in_tx`, `store_revoke_run_in_tx`, or `stop_paused_run`) atomically deletes `workflow_worker_reservations`, `workflow_lane_leases`, `workflow_observer_subscriptions`, cancels pending `workflow_timers` and unconsumed `workflow_route_picks`, and invalidates open `workflow_awakeables` in the same SQLite transaction.
- **Crash/restart recovery (`oc_workflow/restart.py`):**
  - Boot recovery marks every in-flight side-effecting step (`ship_lane`, `scout_lane`, `parallel_lanes`, or in-flight merge) as `uncertain_needs_reconcile`, retains any active `QuotaLedger` spend reservations (never silently releasing spend or auto-retrying blindly), pauses non-`observe_only` runs with `["lease_reconfirm_required"]` (plus `"needs_reconcile"` if any uncertain step exists), and suspends open `OPERATOR_ONLY` awakeable TTLs.
  - Unconsumed `workflow_route_picks` bound to pre-restart `daemon_incarnation` or pre-restart `grant_generation` are invalidated at boot so a stale `-o` pick can never fire after restart.
  - `restart.py` re-verifies `workflow_plan_digest`, `route_pools_digest`, `stage_contracts_digest`, and (for `"wave2-statechart-v2"`) `effective_config_digest` + `resolved_skill_sets_digest` against `workflow_spec_snapshots` before admitting a run onto a batched resume card (`digest_mismatch` excludes the run).
  - **Second-restart idempotency:** Re-running boot recovery a second time before or after resume produces identical paused state, never duplicates `workflow_stage_outputs` or `workflow_worker_reservations`, and rejects any earlier resume batch card bound to the prior `daemon_incarnation`.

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

### 3.2 Runtime API, Authorization & Fallback Semantics

```python
@dataclass(frozen=True, slots=True)
class OrchestratorRoutePick:
    run_id: str
    lane_key: str
    stage_id: str
    branch_id: str | None
    subagent_id: str | None
    slot_id: str
    attempt_epoch: int
    candidate_route_id: str
    candidate_reasoning_effort: str | None  # None -> use entry's default reasoning_effort
    picked_by: str
    picked_at_us: int
    daemon_incarnation: str
    grant_generation: int
```

1. **Strict role & ownership enforcement (`submit_orchestrator_route_pick`):**
   - Caller MUST hold `actor.role == Role.ORCHESTRATOR` (`CoordRole.ORCHESTRATOR`). Any call from `Role.JOB` (sandboxed worker) or `Role.WORKER_HOST` fails closed with `WorkflowAuthError("FORBIDDEN_ROUTE_SELECTOR_ROLE", ...)` and appends a security audit event.
   - Caller MUST be authorized for `run_id`: either `run.owner_role == "orchestrator" and run.owner_principal == actor.identifier` OR `actor.identifier` is the bound orchestrator for `run_id` within its `SubtreeBudget` and the run's approved `WorkflowRunLease` enables `orchestrator_pick_from_pool` on `slot_id`. `-o` can never steer an unrelated run or a slot whose policy is `"host_auto_fallback"` (`ORCHESTRATOR_PICK_NOT_ENABLED`).
2. **Host-clamped validation (at submission AND re-verified at dispatch inside `BEGIN IMMEDIATE`):**
   - `slot_id` MUST belong to `(stage_id, branch_id, subagent_id)` in the pinned `plan.route_pools` (`ROUTE_SLOT_MISMATCH` / `SUBAGENT_POOL_FORBIDDEN`).
   - `candidate_route_id` MUST exist in `pool.entries` -> otherwise **hard refusal** `WorkflowPolicyError("ROUTE_NOT_IN_POOL", ...)` (never silently ignored; audited in `audit_log`).
   - Effective effort `eff = candidate_reasoning_effort or entry.reasoning_effort` MUST satisfy `eff in _REASONING_INDEX`, `effort_rank(eff) <= effort_rank(entry.max_reasoning_effort)`, and `eff in catalog_entry.supported_reasoning_efforts` -> otherwise **hard refusal** `WorkflowPolicyError("REASONING_EFFORT_EXCEEDS_CAP", ...)`.
   - `catalog_entry.capability` MUST match `_expected_capability_for_pool(pool)`.
   - Persists one epoch-bound row in `workflow_route_picks` keyed by `(run_id, lane_key, stage_id, attempt_epoch, slot_id)` bound to `(daemon_incarnation, grant_generation, workflow_plan_digest, route_pools_digest)`.
3. **Selection, mandatory `QuotaLedger` reservation & `host_auto_fallback` preservation:**
   - At step dispatch (or subagent spawn), `StageRouteSelector` checks for an unconsumed `workflow_route_picks` row matching `(run_id, lane_key, stage_id, attempt_epoch, slot_id, daemon_incarnation, grant_generation, workflow_plan_digest, route_pools_digest)`.
   - **If a valid pick is present:** host re-verifies pool membership + effort ceiling + `ModelCatalog`, then calls `QuotaLedger.reserve(...)` (or offline `$0` reservation for `local_offline` routes).
     - If admitted -> selects the picked `(route_id, eff)` with `fallback_used = False`.
     - If `ModelCatalog` marks the route unavailable OR `QuotaLedger.reserve` declines (quota exhausted) -> falls back deterministically to `host_auto_fallback` walking `pool.entries` in pinned priority order (`0..N-1`) using each entry's default `entry.reasoning_effort`, setting `fallback_used = True`, `fallback_reason = "pick_quota_exhausted" | "pick_route_unavailable"`.
   - **If no pick is present:** host executes `host_auto_fallback` in pinned priority order (`0..N-1`) using each entry's default `entry.reasoning_effort` (`selected_by_role = "host"`, `fallback_used = False`).
   - If every entry in the pool fails quota reservation -> fails closed with `ROUTE_QUOTA_EXHAUSTED`.
4. **Host-authoritative `workflow.route_selected` audit event:**
   - Appended inside the dispatch transaction (`append_workflow_event_in_tx` + `append_audit_log_in_tx`) with exact binding fields:
     `run_id`, `lane_key`, `stage_id`, `branch_id`, `subagent_id`, `slot_id`, `attempt_epoch`, `workflow_plan_digest`, `route_pools_digest`, `selection_policy`, `selected_by_role` (`"orchestrator"` | `"host"`), `selected_by`, `requested_route_id`, `requested_reasoning_effort`, `route_id`, `reasoning_effort`, `fallback_used`, `fallback_reason`, `reservation_id`, `reserved_microusd`.

---

## 4. PRD L3 Integration (`workflow-integration-and-review`, `cd97d7d3`)

### 4.1 Semantics Version `"wave2-statechart-v2"` & Canonical Plan-Digest Inputs

- `SEMANTICS_VERSION_WAVE2_STATECHART_V2 = "wave2-statechart-v2"`.
- Wave 1 TOML files continue compiling as `"wave1-statechart-v1"`; existing Wave 2C TOML files without `[config_overrides]`, `skill_sets`, or `orchestrator_pick_from_pool` continue compiling as `"wave2-statechart-v1"` (preserving every legacy plan, lease, and resume card).
- Any statechart declaring `[config_overrides]`, `skill_sets`, or `selection_policy = "orchestrator_pick_from_pool"` (or explicitly declaring `schema = "workflow@1"` with `semantics_version = "wave2-statechart-v2"`) compiles as `"wave2-statechart-v2"`.
- New domain-separated canonical digests committed into `plan_body` and `workflow_plan_digest`:
  - `EFFECTIVE_CONFIG_DIGEST_DOMAIN = "oc-workflow:effective-config:v2:"`
  - `RESOLVED_SKILL_SETS_DIGEST_DOMAIN = "oc-workflow:resolved-skill-sets:v2:"`
  - `plan_body` for `"wave2-statechart-v2"` adds `"effective_config_digest"`, `"resolved_skill_sets_digest"`, `"workflow_config_overrides"`, `"privacy_attribution_snapshot"`, and `"resolved_skill_sets"` (sorted canonical manifest of package identities, selectors, coverage status, and per-file SHA-256 hashes — zero secrets).

### 4.2 Workflow-Layer Configuration Overrides & Respecting L3's Open Precedence Choice

- Top-level optional `[config_overrides]` table in `workflow@1` TOML (closed allowlist of delegated non-secret scalar fields, bounded to `<= 32` keys, pre-UTF-8 control/bidi-clean).
- **No hardcoded scalar precedence:** Because `docs/prds/prd_l3.md` keeps the scalar precedence order `(decision needed)`, `compile_wave2_statechart_plan` delegates resolution to PRD L's **`EffectiveConfigResolverPort`**:

```python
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

- **Hard invariants enforced by PRD N regardless of L3's chosen scalar precedence:**
  1. Only fields explicitly marked workflow-delegated by L's contract are accepted; undeclared or non-delegated keys fail closed (`DISALLOWED_WORKFLOW_CONFIG_OVERRIDE`).
  2. Any workflow or sandbox override that attempts to weaken a host or workflow policy floor (privacy/attribution defaults, secret exclusion, credential binding, provider entitlement, billing approval, lease/budget caps, or pinned plan identity) fails closed (`POLICY_FLOOR_VIOLATION`).
  3. **L3 initial product defaults** ([prd_l3.md#scope-and-precedence](../../prd_l3.md#scope-and-precedence)) are surfaced explicitly in `ResolvedEffectiveConfig.privacy_attribution_snapshot` and rendered in the Tier-A display summary:
     - Contribution attribution: **on** by default.
     - Optional outbound provider/client telemetry: **off** by default.
     - Use of user data for model training: **off** by default (with dual independent training opt-out controls each off where both are available).
     - The provider nonessential-traffic child environment variable remains **declared and unset/omitted** from the default child environment (never emitted as `"0"`).
     - Unsupported or account-managed controls are explicitly tagged `"unsupported"` or `"account_managed"` (a local preference never claims to establish an account setting).
  4. **Zero secrets anywhere:** Any key or value carrying a secret/credential token pattern or disallowed secret field fails closed (`SECRET_IN_CONFIG_FORBIDDEN`). Effective config readbacks, diffs, errors, and history expose only allowed presence or broker reference metadata.

### 4.3 Named Skill-Set References (`skill_sets`)

- Top-level optional `skill_sets = ["name-1", "name-2"]` in `workflow@1` TOML (`<= 16` unique `_OPAQUE_ID` names), resolved via PRD L's **`SkillSetCatalogPort`**:

```python
@dataclass(frozen=True, slots=True)
class CanonicalRouteSelector:
    provider_id: str                 # canonical provider ID (never display name)
    model_id: str                    # canonical model ID (never display name)
    model_version: str | None = None # None -> matches every version
    reasoning_effort: str | None = None  # None -> matches every supported effort

@dataclass(frozen=True, slots=True)
class ResolvedSkillSetArtifact:
    relpath: str                     # normalized relative path inside package
    artifact_kind: Literal["skill", "command", "sandbox_config", "mcp_declaration"]
    sha256: str                      # 64-hex SHA-256 of exact resolved bytes
    byte_len: int
    source_layer: Literal["workstation", "provider", "workflow", "sandbox"]
    source_set_name: str
    mcp_broker_refs: tuple[str, ...] = ()  # broker reference IDs only (zero raw secrets)
```

- **Canonical composite model identity & pool-bound clamp:**
  - `StageRouteCatalogEntry` is extended (with backward-compatible optional fields) to carry canonical `provider_id: str`, `model_id: str`, and `model_version: str` so `CanonicalRouteSelector` matches strictly on `(provider_id, model_id)` (never display name — preventing cross-provider collisions when two providers share a model display name), with optional narrowing by `model_version` (`None` = all versions) and `reasoning_effort` (`None` = all supported efforts for that route).
  - Folder mappings in a skill set **cannot expand** the workflow's approved `route_pool` or `max_reasoning_effort` bounds. Compilation filters active folder bindings strictly to routes and efforts already admitted in `plan.route_pools`.
- **Strict exhaustive-coverage default & explicit opt-out preview:**
  - For every mapped skill set referenced by the workflow, `compile_wave2_statechart_plan` enumerates the full supported model catalog and applicable reasoning variants (including versions) for every provider profile in scope.
  - If the catalog is incomplete -> fails closed (`INCOMPLETE_MODEL_CATALOG`).
  - If `skill_set.exhaustive_coverage is True` (the default) and any `(provider_id, model_id, model_version, reasoning_effort)` in scope has zero matching selector -> fails closed (`SKILL_SET_UNCOVERED_ROUTES`) listing every uncovered tuple.
  - If the operator explicitly registered the set with `exhaustive_coverage = False` -> compilation succeeds and records the exact `uncovered_routes` list (with empty contribution) in `CompiledWave2StatechartPlan.skill_set_coverage_preview` and in the Tier-A display summary before approval. Any subsequent catalog change requires revalidation before applying.
- **Deterministic scope-order composition & cross-layer conflict refusal:**
  - Folders compose in L3 scope order: `workstation -> provider -> workflow -> sandbox`.
  - If two artifacts or settings conflict (same target artifact path/key with incompatible content, even across different layers), compilation refuses the entire candidate with `WorkflowPolicyError("SKILL_SET_CONFLICT", ...)` identifying both `(source_layer, source_set_name, relpath)` in a sanitized diagnostic and applying nothing.
- **Host-state custody, byte-exact pinning & stale-folder detection:**
  - Every referenced folder and file is read on the host under `oc_workflow/staging.py` custody rules: private owner UID, `0o700` dirs, `0o600` regular files, `O_NOFOLLOW` traversal, `st_nlink == 1`, and `check_not_in_sandbox()` rejecting any path resolving into sandbox home.
  - Exact resolved bytes and per-file SHA-256 digests are pinned in memory inside `CompiledWave2StatechartPlan` and committed into `resolved_skill_sets_digest`.
  - At `materialize_workflow_plan()` (after Tier-A approval), the host re-reads and re-hashes every pinned source file and verifies byte-for-byte SHA-256 parity before staging `:ro` compiled artifacts. If any folder content changed on disk between compile/preview and materialization, materialization fails closed with `MaterializationError("STALE_SKILL_SET_CONTENT", ...)`.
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

## 5. SQLite STRICT Schema Deltas (`oc_workflow/store.py`)

All 34 existing `WORKFLOW_STRICT_TABLES` plus `audit_log` remain backward-compatible with zero destructive migrations. Wave 2D adds **one** additive STRICT table (bringing `WORKFLOW_STRICT_TABLES` to 35 tables), created idempotently in `open_workflow_store`:

```sql
CREATE TABLE IF NOT EXISTS workflow_route_picks (
    run_id                      TEXT NOT NULL REFERENCES workflow_runs(run_id),
    lane_key                    TEXT NOT NULL,
    stage_id                    TEXT NOT NULL,
    attempt_epoch               INTEGER NOT NULL CHECK (attempt_epoch >= 1),
    slot_id                     TEXT NOT NULL,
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
    PRIMARY KEY (run_id, lane_key, stage_id, attempt_epoch, slot_id),
    CHECK (NOT (consumed_at_us IS NOT NULL AND invalidated_at_us IS NOT NULL))
) STRICT;

CREATE INDEX IF NOT EXISTS idx_workflow_route_picks_run_open
    ON workflow_route_picks (run_id, consumed_at_us, invalidated_at_us);
```

- Existing `workflow_stage_outputs`, `workflow_worker_concurrency_limits`, `workflow_run_queue`, and `workflow_worker_reservations` tables (shipped in Wave 2C) require **zero** schema changes.
- `workflow_spec_snapshots.plan_json` already stores the full canonical lock JSON (including `effective_config_digest` and `resolved_skill_sets_digest` for `"wave2-statechart-v2"`).

---

## 6. `oc_controller.py` & `ControllerWorkflowLeasePort` Contract (`wave2-statechart-v2`)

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
   - Validates the **10-line** printable-ASCII host-first `display_summary` (and `display_summary_sha256` parity + clock TTL tolerance):
     - Lines 0–4: identical host-first header, digests (`route_pools`, `stage_contracts`), caps, scope, and spend lines as Wave 2C (cross-checked against body fields).
     - Line 5: `route_pools: policies=[<sorted unique policies>] slots=[<slot(route@default..max,...)>; ...]` allowing `host_auto_fallback` and/or `orchestrator_pick_from_pool` (ASCII regex).
     - Line 6: `worker_derived_prompt_bindings: [...]` (identical to Wave 2C).
     - Line 7: `config_and_skills: effective_config=<64-hex> resolved_skill_sets=<64-hex> skill_set_count=<uint> uncovered_routes=<uint>` (cross-checked against `body["effective_config_digest"]` and `body["resolved_skill_sets_digest"]`).
     - Line 8: `privacy_attribution: attribution=(on|off) telemetry=(off|on) training=(off|on) mcp_refs=<uint>` (ASCII regex).
     - Line 9 (strictly LAST): `authored_description_json="<JSON-escaped string>"`.
3. **Resume batch entry dispatch (`_validate_wave2_resume_entry`, 18-key `_SUPERVISION_RESUME_ENTRY_KEYS`):**
   - Dispatches `sem in (_SEMANTICS_VERSION_WAVE2_STATECHART, _SEMANTICS_VERSION_WAVE2_STATECHART_V2)` through the statechart resume validator (`_validate_statechart_target_scope`, `_WAVE2_STATECHART_ALLOWED_EFFECTS`, observe-only subset check, `_validate_wave2_statechart_remaining_limits`).
   - `"wave1-statechart-v1"` (17-key), `"wave2-supervision-v1"` (18-key), and `"wave3-supervision-v1"` (18-key) resume entries remain untouched.
4. **`ControllerWorkflowLeasePort` & `OperatorDisplayConfirmation`:**
   - Add optional fields `effective_config_digest: str | None = None` and `resolved_skill_sets_digest: str | None = None` to `WorkflowRunLeaseRequest` and `OperatorDisplayConfirmation` (default `None` for legacy callers).
   - `mint_auto_observer_lease` **rejects** `"wave2-statechart-v2"` fail-closed (identical to `"wave2-statechart-v1"`).
   - `mint_operator_lease` requires and constant-time verifies `display_summary_sha256`, `route_pools_digest`, `stage_contracts_digest`, `effective_config_digest`, `resolved_skill_sets_digest`, `worker_target`, and `task_inputs_provenance` on `OperatorDisplayConfirmation`.
   - `make_wave2_statechart_admit_fn` and `_reconciled_grant_matches_pending_request` directly verify `effective_config_digest`, `resolved_skill_sets_digest`, and fresh 10-line `display_summary` parity for `"wave2-statechart-v2"`.

---

## 7. Adversarial Threat Model & Failure Matrix

| # | Threat / Failure Scenario | Enforcement Point | Fail-Closed Outcome |
|---|---|---|---|
| **F1** | Sandboxed worker (`Role.JOB`) or `Role.WORKER_HOST` attempts `submit_orchestrator_route_pick` | `WorkflowEngine.submit_orchestrator_route_pick` | `WorkflowAuthError("FORBIDDEN_ROUTE_SELECTOR_ROLE")` + audit entry; zero state change |
| **F2** | `-o` submits candidate `route_id` outside workflow-approved pool or `reasoning_effort` above `entry.max_reasoning_effort` | `submit_orchestrator_route_pick` & `StageRouteSelector` | Hard refusal `ROUTE_NOT_IN_POOL` / `REASONING_EFFORT_EXCEEDS_CAP` + audit entry (never silently downgraded) |
| **F3** | `-o` submits pick on a slot with `selection_policy = "host_auto_fallback"` or on another owner's run | `submit_orchestrator_route_pick` | `ORCHESTRATOR_PICK_NOT_ENABLED` / `FORBIDDEN_NOT_OWNER` |
| **F4** | `-o`'s valid in-pool pick hits exhausted quota or unavailable route in `ModelCatalog` | `StageRouteSelector` | Automatic `host_auto_fallback` in pinned priority order (`fallback_used=True`, `fallback_reason` logged in `workflow.route_selected`); `ROUTE_QUOTA_EXHAUSTED` if entire pool exhausted |
| **F5** | Stale `-o` route pick from epoch 1 or prior daemon incarnation / grant generation | `workflow_route_picks` PK + dispatch check + boot invalidation | Pick ignored/invalidated; epoch 2 uses fresh pick or `host_auto_fallback` |
| **F6** | Loop/retry reads stale downstream output from superseded attempt epoch | `invalidate_downstream_stage_outputs_in_tx` in settlement tx | Superseded outputs & picks deleted atomically; missing upstream raises `MISSING_UPSTREAM_STAGE_OUTPUT` |
| **F7** | Direct `start_run` or queue promotion attempted on blocked `instance_name` | `assert_instance_not_blocked_in_tx` & `WorkflowQueueService` | `WORKFLOW_QUEUE_ENTRY_BLOCKED` inside `BEGIN IMMEDIATE` tx |
| **F8** | Parallel branch merge conflict, symlink escape, or `.gitattributes` `merge=union` attempt | `merge_parallel_branches_deterministic` | `PARALLEL_BRANCH_MERGE_CONFLICT`, worktrees discarded, stage routes to `on_failure`, zero `merged_commit_sha` emitted |
| **F9** | Workflow or sandbox config override attempts to disable attribution, enable telemetry/training, set nonessential-traffic var to `"0"`, or raise spend/lease caps | `EffectiveConfigResolverPort` + compiler floor check | `POLICY_FLOOR_VIOLATION` / `DISALLOWED_WORKFLOW_CONFIG_OVERRIDE` |
| **F10** | Two providers share a model display name; mapped skill set targets provider A's model | `CanonicalRouteSelector(provider_id, model_id)` | Strict composite identity match — provider B never cross-matches |
| **F11** | New model added to catalog without matching selector in strict mapped skill set | `compile_wave2_statechart_plan` | `SKILL_SET_UNCOVERED_ROUTES` listing exact uncovered `(provider_id, model_id, model_version, reasoning_effort)` |
| **F12** | Skill-set folder mapping references an unapproved route or higher reasoning effort | `compile_wave2_statechart_plan` | Pool and `max_reasoning_effort` remain strictly clamped to `route_pool`; unapproved routes never admitted |
| **F13** | Skill-set folder modified on disk between compile/preview and `materialize_workflow_plan` | `materialize_workflow_plan` SHA-256 re-check | `MaterializationError("STALE_SKILL_SET_CONTENT")`; run fails staging, reservations released, queue entry requeued |
| **F14** | Cross-layer conflict between workstation/provider/workflow/sandbox skill sets | `SkillSetCatalogPort` composition | `SKILL_SET_CONFLICT` with sanitized both-sources diagnostic; zero config applied |
| **F15** | Skill-set MCP declaration embeds raw API key / bearer token instead of broker reference | Compiler MCP validator | `SECRET_IN_MCP_DECLARATION_FORBIDDEN` with secret redacted from errors, diffs, and logs |
| **F16** | Crash during materialization, in-flight parallel branch, or after resume approval | `WorkflowEngine` + `restart.py` | Staging rollback releases reservations; in-flight step -> `uncertain_needs_reconcile` retaining quota reservation; second restart rejects prior resume batch card |
| **F17** | `.coord_degraded` set during tick, pick, promotion, or resume | `assert_store_not_degraded` in every entry point | `DEGRADED_HALT_RECOVERY_REQUIRED`; zero execution until `confirm_recovery()` |

---

## 8. Gate 2 Implementation, Coverage & Acceptance Test Plan

### 8.1 Target files for Gate 2 implementation PR

- `oc_workflow/statechart_v2.py`: `"wave2-statechart-v2"` schema/compiler, `orchestrator_pick_from_pool`, `EffectiveConfigResolverPort` & `SkillSetCatalogPort` contracts, `CanonicalRouteSelector`, exhaustive-coverage & conflict checks, MCP secret refusal, 10-line display summary, extended `compute_wave2_statechart_security_delta`.
- `oc_workflow/engine.py`: live statechart-v2 dispatch loop (`admit_from_queue_or_direct`, `schedule_next_step_v2`, `apply_step_result_v2`, `submit_orchestrator_route_pick`, `render_run_workflow_view`, parallel fan-out/`fail_fast`/merge integration, loop epoch invalidation, terminal cleanup).
- `oc_workflow/store.py`: additive `workflow_route_picks` STRICT table + index (`WORKFLOW_STRICT_TABLES` = 35 tables) + terminal/boot invalidation hooks.
- `oc_workflow/restart.py`: `"wave2-statechart-v2"` snapshot/digest re-verification (`effective_config_digest`, `resolved_skill_sets_digest`) and boot-time invalidation of pre-restart `workflow_route_picks`.
- `oc_workflow/ports.py` & `oc_workflow/controller_adapter.py`: optional `effective_config_digest` / `resolved_skill_sets_digest` on `WorkflowRunLeaseRequest` & `OperatorDisplayConfirmation`, `"wave2-statechart-v2"` admission, reconciliation, and `mint_auto_observer_lease` refusal.
- `oc_controller.py`: `_SEMANTICS_VERSION_WAVE2_STATECHART_V2`, 28-key `_WAVE2_STATECHART_V2_RUN_LEASE_KEYS`, 10-line display summary validation, and `"wave2-statechart-v2"` resume-entry dispatch.
- `tests/test_oc_workflow_wave2d_engine.py`, `tests/test_oc_workflow_wave2d_l3_skills.py`, `tests/test_controller_core.py`, `tools/ci/core_coverage.py`, `tests/test_ci.py`.

### 8.2 Mandatory acceptance tests (Gate 2)

1. **PRD L3 acceptance items ([prd_l3.md#workflow-integration-and-review](../../prd_l3.md#workflow-integration-and-review)):**
   - **New model in catalog:** adding a new model to `ModelCatalog` blocks strict mapped skill-set compilation (`SKILL_SET_UNCOVERED_ROUTES` naming the new route) unless matched explicitly or via wildcard; explicit opt-out (`exhaustive_coverage = False`) previews uncovered routes and empty contribution in `display_summary`.
   - **Omitted version and reasoning selectors:** selector omitting `model_version` matches every version; selector omitting `reasoning_effort` matches every supported reasoning effort without expanding the workflow's approved pool or `max_reasoning_effort`.
   - **Composite model identity:** two providers exposing identical display names with distinct `(provider_id, model_id)` never cross-match.
   - **Stale folder content:** mutating a pinned skill-set file on disk after compile/preview causes `materialize_workflow_plan` to fail closed (`STALE_SKILL_SET_CONTENT`), rolling back staging and releasing reservations.
   - **Secret-bearing MCP declaration:** raw credential in MCP declaration fails closed (`SECRET_IN_MCP_DECLARATION_FORBIDDEN`) with zero secret bytes in errors, diffs, or audit log; broker-referenced MCP declaration compiles, pins digest, and raises `workflow_mcp_declaration_changed` on change.
   - **Floor & conflict enforcement:** workflow/sandbox override weakening privacy/attribution defaults, setting nonessential-traffic var to `"0"`, or exceeding budget/lease caps fails closed (`POLICY_FLOOR_VIOLATION`); cross-layer skill-set conflict fails closed (`SKILL_SET_CONFLICT`) naming both sources in sanitized form; L3 scalar precedence comes strictly from `EffectiveConfigResolverPort`.
2. **Option B (`orchestrator_pick_from_pool`) acceptance items:**
   - `-o` valid in-pool pick with `effort <= max_reasoning_effort` succeeds, reserves `QuotaLedger`, and records `workflow.route_selected` bound to `(run_id, stage_id, attempt_epoch, workflow_plan_digest, route_pools_digest)`.
   - Worker (`Role.JOB`) direct pick rejected (`FORBIDDEN_ROUTE_SELECTOR_ROLE`); out-of-pool route rejected (`ROUTE_NOT_IN_POOL`); over-cap effort rejected (`REASONING_EFFORT_EXCEEDS_CAP`); pick on `host_auto_fallback` slot rejected (`ORCHESTRATOR_PICK_NOT_ENABLED`).
   - Exhausted/unavailable `-o` pick falls back deterministically to `host_auto_fallback` default and audits `fallback_used = True` + `fallback_reason`.
   - Changing pool list, default, or `selection_policy` alters `route_pools_digest` and emits `workflow_route_pool_changed` / `workflow_route_selection_policy_changed`.
3. **Live `WorkflowEngine` statechart-v2 dispatch-loop acceptance items:**
   - Full `builtin/prd-delivery-pipeline-v2` live engine run: queue promotion -> `scout_lane` (`:ro`, `network_egress="none"`) -> `parallel_lanes` fan-out -> containerized deterministic merge -> `verify` -> `human_gate_async` -> terminal cleanup (`workflow_worker_reservations` and `workflow_lane_leases` released across `completed`, `failed`, `cancelled`, `revoked`).
   - Loop/retry epoch invalidation deletes superseded downstream `workflow_stage_outputs` and `workflow_route_picks` atomically; stale lease epoch / grant generation rejected fail-closed.
   - Blocked queue entry refuses both promotion and direct `start_run` (`WORKFLOW_QUEUE_ENTRY_BLOCKED`).
   - Crash/restart recovery marks in-flight side-effecting step `uncertain_needs_reconcile`, retains `QuotaLedger` reservation, invalidates pre-restart `workflow_route_picks`, and enforces second-restart resume-card refusal.
   - Backward compatibility: legacy `"wave1-statechart-v1"` (20-key) and `"wave2-statechart-v1"` (26-key) plans, leases, and resume cards continue passing unchanged alongside `"wave2-statechart-v2"` (28-key).

### 8.3 Quality & CI gates (Gate 2)

- **100.0% statement and branch coverage** across all `oc_workflow/` modules and all new/modified lines in `oc_controller.py` (registered in `tools/ci/core_coverage.py` and `tests/test_ci.py`).
- Zero static-analysis suppression comments, `0` new SonarCloud issues, `0.0%` duplication, clean `tools/ci/run.py quality`, clean `git diff --check`, and real-Podman `tests/security.sh`.
