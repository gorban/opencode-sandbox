# PRD N Wave 1D Gate 1 Walkthrough: `oc_controller.py` Tier-A Workflow Adapter & DP-47 `CLOCK_BOOTTIME` Expiry

Parent PRDs: [prd_n.md](../../prd_n.md), [prd_n1.md](../../prd_n1.md), [README.md](../../README.md#workstream-reservations).
Contract reference: [ui-contract WALKTHROUGH.md](../m/ui-contract/WALKTHROUGH.md) (DP-47, DP-49, DP-50, V12, V13).

This walkthrough satisfies [Implementation review gate 1](../../README.md#implementation-review-gates)
before coding Wave 1D under the 2026-11-28 maintainer exception (`oc_controller.py` + `oc_workflow/`,
leaving `oc-sandbox` and `oc-bridge.py` untouched).

---

## 1. Scope and trust boundaries

Wave 1A (`#118`), Wave 1B (`#126`), and Wave 1C (`#215`) shipped the `oc_workflow/` schema, plan
compiler, SQLite store, statechart engine, restart controller, workspace probe/spool GC, Tier-B
Human Inbox, and `oc.dashboard@1` wire adapter against `InMemoryWorkflowLeasePort`. (PR `#116` was
the Wave 0/1 Gate 1 design docs PR.)

Wave 1D closes the remaining Tier-A controller boundary required by DP-47 and V12:

1. **Dual-clock `CLOCK_BOOTTIME` expiry & durable boot identity (`oc_controller.py` and `oc_workflow/`):**
   - Requests and leases expire at the **earlier** of their monotonic `CLOCK_BOOTTIME` deadline
     and their wall-clock deadline (`expires_at_ms` / `expires_at_us`), returned together by a
     single invocation of the injected clock callback.
   - Neither `oc_controller.py` nor `oc_workflow/ports.py` may reference `time.monotonic`,
     `time.monotonic_ns`, or `CLOCK_MONOTONIC*` (verified by an AST test).
   - `SystemClock` in `oc_workflow/ports.py` is upgraded with `CLOCK_BOOTTIME` (`boottime_us()`),
     paired sampling (`read_pair_us()`), and host boot identity (`boot_id()` via
     `/proc/sys/kernel/random/boot_id`), and `TrustedClock = SystemClock` is exported in both
     `oc_workflow/ports.py` and `oc_workflow/__init__.py` so existing `SystemClock` callers and
     UI-contract V12 (`prdn-trustedclock-boottime`) align.
   - `workflow_runs` persists `lease_boot_id` and `lease_boottime_expires_at_us` (with idempotent
     Wave 1D schema migration) so restart checks (`oc_workflow/restart.py`) enforce dual-clock
     expiry and fail closed whenever boot identity or boottime liveness cannot be proved.
2. **`format_version = 2` covered `Payload` bodies (`oc_controller.py`):**
   - Extends `Payload` for `kind = "workflow_run_lease"` and `kind = "workflow_resume_batch"` with
     a covered wall-clock `expires_at_ms` (the approval **card** deadline) and a covered
     `body_digest` over the canonical closed kind-specific body (which carries the **lease's** own
     `expires_at_ms` separately from the approval card deadline).
   - Preserves `format_version = 1` byte-for-byte so all existing PRD I fixture tests
     (`tests/test_controller_core.py`) pass unchanged.
3. **Production `ControllerWorkflowLeasePort` (`oc_workflow/controller_adapter.py`):**
   - Implements every method of `WorkflowLeasePort` on top of `oc_controller.Controller` for both
     Flow A (`workflow_run_lease`) and Option A restart (`workflow_resume_batch`), including
     trusted actor translation, deadlock-free proposal dedup/settlement, atomic SQLite admission
     commit + controller `APPLY_ONCE` receipt/reconciliation, local-first `<1s` revocation fencing,
     and restart incarnation fencing.

Trust boundaries:
- **`oc_controller.Controller`** is the sole authority for Tier-A operator approval decisions
  (`propose_typed` -> `decide` -> `invoke` / `revoke`). It holds its own `Lock` and fresh per-start
  `incarnation` (32-hex `ControllerInstance`, never reused across restarts and distinct from daemon
  `daemon_incarnation`).
- **`WorkflowEngine` / `WorkflowRestartController`** remain the sole writers of `workflow_runs`,
  `workflow_lane_state`, and durable monotonic `grant_generation` in SQLite. No `workflow_runs`
  row is created during `propose_run_lease`; it appears only inside the single SQLite
  `BEGIN IMMEDIATE` commit executed when an approved lease is invoked.
- **No sandbox or `-o` input** can forge `operator` role, `requested_by`, `owner_role`,
  `expires_at_ms`, `body_digest`, or controller `incarnation`.
- **Approval card TTL vs lease TTL:** Approval card lifetimes (`card_ttl_ms <= Controller._lifetime`,
  enforced via `Payload.expires_at` / `Payload.expires_at_ms`) are strictly separate from workflow
  run lease lifetimes (`req.requested_ttl_us` / `body["expires_at_ms"]` /
  `entry.fresh_lease_expires_at_us`, enforced via `WorkflowLeasePort.verify_active_lease` and
  persisted on `workflow_runs`).

---

## 2. Open choices and proposed resolutions

### Choice 1 — How `Payload` binds the kind-specific body (DP-47)
- **Proposed (Option A — covered `body_digest`):**
  - `Payload` gains optional fields defaulting to `None`:
    `kind: str | None = None`, `expires_at_ms: int | None = None`, `body_digest: str | None = None`.
  - **`Payload.digest()` strict validation:**
    - Rejects any `format_version not in (1, 2)` with `ValueError`.
    - When `format_version == 1`: requires `kind is None and expires_at_ms is None and body_digest is None`
      (raises `ValueError` otherwise), and serializes ONLY the exact 14 legacy fields (byte-identical
      to today).
    - When `format_version == 2`: requires `kind in ("workflow_run_lease", "workflow_resume_batch")`,
      `type(expires_at_ms) is int and 0 < expires_at_ms <= _MAX_TICKS`, and
      `_matches(body_digest, _DIGEST, 64)` (raises `ValueError` otherwise), and serializes all 17
      fields (the 14 head fields plus `kind`, `expires_at_ms`, `body_digest`).
  - **Canonical JSON & `body_digest` (`oc_controller.py`):**
    - One pure host function `compute_controller_body_digest(kind, body)` hashes:
      `b"oc-ctrl-body-v1:" + _canonical_json_bytes({"body": body, "kind": kind})`.
    - `_canonical_json_bytes(obj)` recursively validates closed JSON types — accepting only `None`,
      `bool`, strict `int`, `str`, `list`, and `dict` with `str` keys, rejecting `float`, `bool`
      in integer fields, tuples, and arbitrary objects — and encodes with
      `json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")`
      (matching `Payload.digest()`'s ASCII-only encoding; `oc_workflow/canonical.py`'s
      `run_parameters_digest` remains `ensure_ascii=False` per V16(d)).
  - **Deep-copied `View.body`:**
    - `propose_typed()` validates and stores a `copy.deepcopy(canonical_body)` on `_Request`.
    - `Controller.view()` exposes `View.body` as a fresh `copy.deepcopy(request.body)` for
      `format_version == 2` (or `None` for `format_version == 1`), so a viewer mutating nested
      mappings/lists (`inputs`, `lane_caps`, `target_scope`, `eligible_entries`) cannot alter
      `_Request.body`.
- **Pros:** Keeps `Payload` flat and strictly typed; avoids nested-dict traversal in V12 fence/AST
  walks; preserves `format_version = 1` byte-identity.
- **Cons:** Card projectors read `view.body` alongside `view.payload` and re-verify
  `compute_controller_body_digest(view.payload.kind, view.body) == view.payload.body_digest`.

### Choice 2 — Backward-compatible paired clock on `Controller` (sampling order & skew)
- **Proposed:**
  - Define `default_boottime_wall_clock() -> tuple[int, int]` in `oc_controller.py`:
    ```python
    def default_boottime_wall_clock() -> tuple[int, int]:
        boottime_ms = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000
        wall_ms = time.time_ns() // 1_000_000
        return boottime_ms, wall_ms
    ```
  - **Sampling order and skew:** Linux has no single syscall returning both `CLOCK_BOOTTIME` and
    `CLOCK_REALTIME` atomically, so `default_boottime_wall_clock()` (and
    `SystemClock.read_pair_us()`) performs two OS clock reads in a fixed order: **`CLOCK_BOOTTIME`
    first, then `time.time_ns()`**. If the thread is preempted between the two reads:
    - During liveness checks (`_live` / `verify_active_lease`), `wall` is strictly `>=` the instant
      of `boottime`, so any inter-call skew can only fail **early** (`EXPIRED`), never late.
    - At admission (`propose_typed` / lease mint), floor division (`// 1_000_000` or `// 1_000`)
      and enforcing the earlier of both deadlines guarantee the displayed `expires_at_ms` is never
      later than the enforced deadline; any positive preemption gap between the two reads makes the
      `CLOCK_BOOTTIME` deadline slightly earlier than the wall deadline, which is strictly
      conservative (fail-early).
  - `Controller._now_pair() -> tuple[int, int | None]` invokes `self._clock()` **once** per
    evaluation and accepts either:
    - a 2-tuple `(ticks, wall_ms)` where `type(ticks) is int`, `type(wall_ms) is int` (strictly
      rejecting `bool`), `0 <= ticks <= _MAX_TICKS`, and `0 <= wall_ms <= _MAX_TICKS`, or
    - a legacy single strict `int` `ticks` (`0 <= ticks <= _MAX_TICKS`, returns `(ticks, None)`).
    - Any exception, wrong type (including `bool`), negative value, or value `> _MAX_TICKS` raises
      `Unavailable()`.
  - `format_version = 2` proposals (`propose_typed(...)`) **require** a `(ticks, wall_ms)` clock
    (fail closed with `Unavailable()` if `wall_ms is None`).
  - `_live(request)` calls `self._now_pair()` **once** (after resolving the pin) across `decide`,
    `invoke`, `view`, `status`, and `_complete_invocation`:
    ```python
    now_ticks, now_ms = self._now_pair()
    if now_ticks >= payload.expires_at:
        return Reason.EXPIRED
    if payload.expires_at_ms is not None:
        if now_ms is None or now_ms >= payload.expires_at_ms:
            return Reason.EXPIRED
    ```

### Choice 3 — Dual-clock lease expiry, durable boot identity & fail-closed wiring in `oc_workflow/`
- **Proposed:**
  - `ClockPort` keeps `wall_us() -> int` and adds:
    - `boottime_us() -> int`
    - `read_pair_us() -> tuple[int, int]` returning `(boottime_us, wall_us)` (sampling
      `CLOCK_BOOTTIME` first, then `time.time_ns()`)
    - `boot_id() -> str` returning the host boot UUID (from `/proc/sys/kernel/random/boot_id`,
      stripped ASCII non-empty string; fails closed if unreadable).
  - `SystemClock` in `oc_workflow/ports.py` implements all four methods using
    `time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000` (zero `time.monotonic` / `CLOCK_MONOTONIC*`).
    `TrustedClock = SystemClock` is exported in `oc_workflow/ports.py` and `oc_workflow/__init__.py`.
  - `FakeClock` adds `_boottime_us` and `_boot_id`, with `boottime_us()`, `read_pair_us()`,
    `boot_id()`, `advance_boottime_us(delta)`, `step_wall_us(delta)`, and
    `simulate_reboot(new_boot_id=..., reset_boottime_us=0)` (while `advance_us(delta)` advances
    both counters together) to inject wall-clock skew, backward wall jumps, suspend gaps, and host
    reboots.
  - **`WorkflowRunLeaseGrant` & `workflow_runs` persistence:**
    - `WorkflowRunLeaseGrant` adds `boottime_expires_at_us: int | None = None` and
      `boot_id: str | None = None` (always populated on every Wave 1D grant minted by
      `ControllerWorkflowLeasePort` and updated `InMemoryWorkflowLeasePort`).
    - `workflow_runs` adds two nullable-for-migration columns: `lease_boot_id TEXT` and
      `lease_boottime_expires_at_us INTEGER` (idempotent Wave 1D migration on `open_workflow_store`,
      populated on every new `_insert_admitted_run_in_tx` and updated on every
      `approve_resume_batch`).
  - **Fail-closed `verify_active_lease` wiring across all four callers:**
    - `WorkflowLeasePort.verify_active_lease` extends its signature with
      `boottime_us: int | None = None, boot_id: str | None = None`.
    - All four live callers — `oc_workflow/engine.py` (`1110`, `1326`), `oc_workflow/probe.py`
      (`790` / `838`, using `clock_port: ClockPort | None = None` defaulting to `TrustedClock()`
      when legacy `clock` is `None`), and `oc_workflow/restart.py` (`2562`) — call
      `read_pair_us()` + `boot_id()` and pass `now_us=wall_us`, `boottime_us=boottime_us`, and
      `boot_id=current_boot_id`.
    - In both `InMemoryWorkflowLeasePort.verify_active_lease` and
      `ControllerWorkflowLeasePort.verify_active_lease`: whenever
      `grant.boottime_expires_at_us is not None` or `grant.boot_id is not None`:
      - If `boottime_us is None` or `boot_id is None`, fail closed with
        `LeaseCheckUnavailableError("BOOTTIME_SAMPLE_REQUIRED", ...)`.
      - Validate `require_strict_int(boottime_us, label="boottime_us", min_value=0)` and
        constant-time `boot_id == grant.boot_id` (refusing with `LEASE_EXPIRED` /
        `BOOT_ID_MISMATCH` if the host rebooted).
      - Raise `WorkflowLeaseError("LEASE_EXPIRED", ...)` if `now_us >= grant.expires_at_us` OR
        `boottime_us >= grant.boottime_expires_at_us`.
  - **Fail-closed restart boot expiry (`oc_workflow/restart.py:1395`):**
    - `WorkflowRestartController.reconcile_on_boot` samples `(boot_boottime_us, boot_wall_us)` via
      `self.clock.read_pair_us()` and `current_boot_id = self.clock.boot_id()`.
    - In `_handle_single_boot_run_in_tx`:
      1. If `int(run["lease_expires_at_us"]) <= boot_wall_us`: revoke (`lease_expired_before_boot`).
      2. Read persisted `(stored_boot_id, stored_boottime_exp)` =
         `(run["lease_boot_id"], run["lease_boottime_expires_at_us"])`.
         - If `stored_boot_id is None` or `stored_boottime_exp is None` or
           `stored_boot_id != current_boot_id`: original boottime deadline **cannot be proved**
           (legacy row or host reboot where wall clock may have stepped backward) -> **fail closed**
           by revoking (`lease_boot_id_unprovable`), never auto-resuming and never offering the run
           as eligible on wall time alone.
         - If `boot_boottime_us >= int(stored_boottime_exp)`: **revoke immediately**
           (`lease_boottime_expired_before_boot`), even if wall clock stepped backward below
           `lease_expires_at_us`.
    - When `approve_resume_batch` resumes eligible same-boot runs, it samples
      `(resume_boot_us, resume_wall_us)` + `current_boot_id`, refuses if any entry's
      `fresh_lease_expires_at_us <= resume_wall_us`, computes
      `fresh_boottime_expires_at_us = resume_boot_us + (entry.fresh_lease_expires_at_us - resume_wall_us)`,
      and persists `(lease_expires_at_us, lease_boot_id, lease_boottime_expires_at_us)` on
      `workflow_runs` in the same `BEGIN IMMEDIATE` transaction.
    - Displayed wall-clock deadlines always use `expires_at_us // 1000` (floor division, never
      rounded up).

### Choice 4 — Covered body schemas (DP-47 & V12(3) field parity)
Every field of both covered bodies is closed (unknown/missing keys fail closed with `InvalidRequest`):

1. **`workflow_run_lease` covered body (DP-47 `ui-contract/WALKTHROUGH.md:328, 3348–3352`):**
   - **Schema `const`s (`format` omissions — refused if any value differs):**
     - `semantics_version`: `"wave1-statechart-v1"`
     - `is_resume_batch`: `False` (strict `bool`; `True` refused with `InvalidRequest`)
     - `resume_from_run_id`: `None` (non-`None` refused with `InvalidRequest`)
   - **Covered material fields (matching V12(3) `maps_from` & authenticated provenance):**
     - `requested_by`: `str` — authenticated principal identifier (`maps_from: owner_principal`,
       verified equal to `actor.identifier`; never read from untrusted request data)
     - `owner_role`: `"operator"` | `"orchestrator"` — derived exclusively from authenticated
       `actor.role` (and serves as the authenticated provenance label for `inputs`)
     - `inputs`: closed 5-field mapping `{instance_name, repo_id, base_commit_sha, task_title, task_brief_md}`
       validated by `validate_run_parameters_wave1` where canonical equality holds:
       `compute_run_parameters_digest(inputs) == req.run_parameters_digest` and
       `inputs["instance_name"] == req.instance_name` (`maps_from: run_parameters_digest, instance_name`;
       `WorkflowRunLeaseRequest` adds optional `inputs: Mapping[str, str] | None = None`,
       `allowed_orchestrator_signals: frozenset[str] = frozenset()`, and
       `nudge_caps_json: str = '{"max_nudges":0}'`, populated by
       `WorkflowEngine.handle_dashboard_workflow_start` and required by
       `ControllerWorkflowLeasePort.propose_run_lease`)
     - `run_id`: `str` (non-empty opaque ID)
     - `workflow_id`: `str`
     - `spec_digest`: 64-hex `str`
     - `workflow_plan_digest`: 64-hex `str`
     - `route_kind`: `"synthetic"` | `"live"`
     - `autonomy`: `"observe_only"` | `"nudge_bounded"` | `"orchestrator_signal"`
     - `target_scope`: canonical dict `{allow_remote_workers, bound_targets, target_selector}`
       (`maps_from: requested_target_scope`)
     - `allowed_orchestrator_signals`: sorted distinct `list[str]` (`[]` in Wave 1)
     - `reachable_effects`: sorted distinct `list[str]` (`len <= 16`, subset of `ALL_ALLOWED_EFFECTS`)
     - `lane_caps`: `{max_turns, max_review_rounds, max_spawns}` (strict non-negative ints)
     - `nudge_caps`: canonical closed dict (`{"max_nudges": 0}` in Wave 1)
     - `decisions_caps`: `{"max_spend_microusd": int}` (`maps_from: max_decisions_spend_microusd`)
     - `blind_check_caps`: `{"max_spend_microusd": int}` (`maps_from: max_blind_check_spend_microusd`)
     - `expires_at_ms`: strict positive `int` — the **lease's own** wall-clock deadline
       `(propose_wall_us + req.requested_ttl_us) // 1000` (`maps_from: requested_ttl_us`, strictly
       separate from the approval card's `Payload.expires_at_ms`)
     - *(No `grant_generation`: minted only at invoke after approval, per DP-47.)*

2. **`workflow_resume_batch` covered body (DP-47 `ui-contract/WALKTHROUGH.md:739–763, 3341–3354`):**
   - **Top-level fields:**
     - `card_id`: opaque `str`
     - `card_digest`: 64-hex `str` (must match `compute_resume_batch_card_digest(...)`)
     - `daemon_incarnation`: 64-hex `str` (V12 fence)
     - `operator_session_id`: opaque `str`
     - `card_expires_at_us`: strict positive `int` (displayed card deadline `card_expires_at_us // 1000`)
     - `eligible_entries`: `list` with `len <= MAX_BATCH_CARD_ACTIVE_RUNS` (`16`; refused if `> 16`),
       each entry carrying all `WorkflowResumeBatchEntry` fields plus DP-47 scope/signals:
       - `run_id`, `workflow_id`, `instance_name` (`OperatorIdent`), `spec_digest`,
         `workflow_plan_digest`, `route_kind`, `reachable_effects` (sorted distinct `list[str]`, `<= 16`),
         `started_by_role` (`maps_from` -> `owner_role`), `autonomy`,
         `remaining_limits_json` (`maps_from` -> `remaining_limits`),
         `reserved_grant_generation` (`maps_from` -> `grant_generation`),
         `fresh_lease_expires_at_us` (`maps_from` -> `expires_at_ms` via `// 1000`),
         `target_scope`, `allowed_orchestrator_signals`, and the three fenced fields
         `state_version`, `last_event_seq`, `head_hash`.
     - `excluded_runs_with_reasons`: `list` of `{run_id, workflow_id, exclusion_reasons, state_version}`
       (matching `ExcludedPausedRun`).

### Choice 5 — Actor translation, `WorkflowLeasePort` contract, commit/recovery boundary, lock order, and local-first revocation
- **Trusted actor translation (`oc_workflow.ports.Principal` -> `oc_controller.Principal`):**
  - `ControllerWorkflowLeasePort` is initialized with host-trusted controller bindings:
    `proposer_job: oc_controller.Principal` (registered `oc_controller.Role.JOB` channel for
    host-internal workflow proposals/invokes), `worker_enrollment: str`, and a registered
    `oc_controller.Proposal(Intent.APPLY_ONCE, alias="workflow_lease_engine", reference="ref_workflow_apply")`
    whose `target_revision` tracks `daemon_incarnation`.
  - Incoming `oc_workflow.ports.Principal` is never passed blindly to `Controller`:
    - `propose_run_lease`: requires `actor.role == Role.OPERATOR`, `actor.channel in ("dashboard_http", "local_cli_attended")`,
      and `actor.identifier == req.owner_principal` (fail closed `WorkflowAuthError` otherwise).
      Binds `requested_by = actor.identifier` and `owner_role = "operator"` in the covered body,
      then calls `controller.propose_typed(self._proposer_job, ...)`.
    - `decide_and_invoke_*` / `revoke_pending_proposal`: requires `actor.role == Role.OPERATOR`,
      translates to `oc_controller.Principal(oc_controller.Role.OPERATOR, actor.identifier)` so
      `Controller._operator(...)` enforces worker-operator ownership (`Denied` on mismatch), and
      invokes via `self._proposer_job` after `State.APPROVED`.
- **Fail-closed mapping for every `WorkflowLeasePort` method (`oc_workflow/ports.py:360`):**
  | Method | Allowed caller / channel | Behavior in `ControllerWorkflowLeasePort` |
  |---|---|---|
  | `propose_run_lease` | `OPERATOR` on `dashboard_http` or `local_cli_attended` | Validates closed body + `inputs`, enforces `_InFlightProposal` dedup, calls `controller.propose_typed(proposer_job, ..., kind="workflow_run_lease")`. Zero `workflow_runs` row. |
  | `mint_operator_lease` | `OPERATOR` on `local_cli_attended` only | Validates `OperatorDisplayConfirmation` digests, allocates durable `grant_generation` in `txn`, samples `(boottime_us, wall_us)` + `boot_id`, mints dual-clock `WorkflowRunLeaseGrant` (refuses `dashboard_http` with `WorkflowAuthError`). |
  | `mint_auto_observer_lease` | `OPERATOR` or `ORCHESTRATOR` with `autonomy == "observe_only"` and `reachable_effects <= OBSERVE_ONLY_ALLOWED_EFFECTS` | Allocates durable `grant_generation` in `txn`, mints dual-clock `WorkflowRunLeaseGrant` (fails closed on any mutating effect). |
  | `verify_active_lease` | Host engine / probe / restart (`engine.py`, `probe.py`, `restart.py`) | Checks local `_grants[run_id]` under `adapter._lock`: present, not revoked, `now_us < expires_at_us`, fail-closed `boottime_us < boottime_expires_at_us` + `boot_id == grant.boot_id`, `grant_generation`, `daemon_incarnation`, and all 6 pins. |
  | `revoke_lease` | `OPERATOR` (any run) or `ORCHESTRATOR` (own run only) | **Local-first fence** under `adapter._lock` (marks grant revoked + records `_revoked_run_ids` tombstone for `<1s` guarantee), then best-effort controller-side revoke outside `adapter._lock`. |
  | `release_run_lease_in_tx` | Host-internal terminal cleanup | Releases matching `(run_id, grant_generation)` directly under `adapter._lock` without calling `Controller.revoke`. |
  | `has_active_human_input_lease` | Host probe / dispatch | Delegates to injected checker; fails closed (`True`) if checker raises or is unavailable. |
  | `propose_resume_batch` / `decide_and_invoke_resume_batch` | `OPERATOR` (`dashboard_http` / `local_cli_attended`) | Proposes `workflow_resume_batch` via `propose_typed`; on `APPROVE`, invokes single-tx `WorkflowRestartController.approve_resume_batch` and registers dual-clock resumed grants. |
- **Atomic SQLite admission commit & DP-49/50 controller receipt / recovery boundary:**
  - `Controller.invoke()` keeps its exact `Status` return type and calls
    `FixtureAdapter.dispatch(attempt, payload)` under `Controller._lock`.
  - The single SQLite `BEGIN IMMEDIATE` transaction IS the durable effect and journal for
    `APPLY_ONCE`:
    - For `workflow_run_lease`: `dispatch` runs the single `BEGIN IMMEDIATE` admission transaction
      (checks active-run cap `<= 16`, active `instance_name` uniqueness, snapshot parity, allocates
      durable `grant_generation`, inserts `workflow_runs` carrying `lease_request_id = attempt.request_id`,
      `lease_boot_id`, and `lease_boottime_expires_at_us`, appends `run_admitted_staging` event +
      `audit_log`).
    - For `workflow_resume_batch`: `dispatch` runs `WorkflowRestartController.approve_resume_batch(...)`
      in one `BEGIN IMMEDIATE` transaction updating `workflow_resume_batch_cards`, `workflow_runs`
      (including fresh `lease_boot_id` and `lease_boottime_expires_at_us`), and audit/events.
    - **Definite refusal before commit** (cap exceeded, name taken, `CARD_SUPERSEDED`, expired
      lease): SQLite rolls back (zero rows created), adapter stores a `DEFINITE_FAILURE` receipt
      `(request_id -> error_code)`, settles `_pending_by_instance`, and returns
      `Outcome.DEFINITE_FAILURE` -> Controller clears `_fences` and sets `State.FAILED`.
    - **Commit succeeded:** Adapter stores the minted `WorkflowRunLeaseGrant` (or resumed grants)
      and a `SUCCEEDED` receipt keyed by `attempt.request_id` (checking `_revoked_run_ids` first so
      a concurrent local revocation is never resurrected!), settles `_pending_by_instance`, and
      returns `Outcome.SUCCEEDED` -> Controller clears `_fences` and sets `State.SUCCEEDED`. The
      caller (`decide_and_invoke_run_lease`) reads the settled receipt for `request_id` to return
      `(status, grant)`.
    - **Uncertain outcome (`Exception` or `Outcome.UNKNOWN`):** Controller transitions to
      `State.UNCERTAIN`, keeps `request.consumed = True`, and holds ONLY this request's
      `effect_key() == (Operation.APPLY, target, scope)` in `Controller._fences` (where `scope` is
      `f"workflow_run_lease:{run_id}"` or `f"workflow_resume_batch:{card_id}"`, so unrelated runs
      are never blocked). `_pending_by_instance[instance_name]` remains fenced while `UNCERTAIN` so
      no duplicate proposal can reuse `instance_name`.
    - **Deterministic `reconcile(attempt, payload)`:** Queries SQLite (`workflow_runs` by
      `lease_request_id = attempt.request_id`, or `workflow_resume_batch_cards` by `card_id`):
      row present -> rebuild receipt/grant, settle pending fence, return `Outcome.SUCCEEDED`;
      store healthy and row absent -> settle pending fence, return `Outcome.DEFINITE_FAILURE`;
      store degraded/unavailable -> return `Outcome.UNKNOWN`.
  - `propose_typed` enforces the exact same `proposal_budget` and
    `_reserved_events + _EVENTS_PER_REQUEST > _event_limit` -> `CapacityExceeded()` guards as
    `propose()`.
- **Strict lock ordering (no ABBA deadlock) & local-first `<1s` revocation:**
  - Global lock order is strictly **`Controller._lock` -> `ControllerWorkflowLeasePort._lock`**.
  - `ControllerWorkflowLeasePort` **NEVER** holds `adapter._lock` across any `Controller` call.
  - Concurrent `propose_run_lease` calls for the same `instance_name` use a short-locked
    `_InFlightProposal` sentinel swapped after `controller.propose_typed` returns (and rolled back
    on error).
  - **Local-first revocation:** `revoke_lease` NEVER calls `Controller.revoke` before fencing
    locally. Even if `Controller._lock` is stalled inside `dispatch()`, `revoke_lease` acquires
    only `adapter._lock`, immediately marks `_grants[run_id]` revoked and adds `run_id` to
    `_revoked_run_ids` (so `verify_active_lease` fails closed in `<1s` and a late-finishing
    `dispatch` cannot resurrect the grant), releases `adapter._lock`, and only afterward propagates
    pre-invoke controller revocation if a revocable controller request exists and `actor` is
    `OPERATOR`.

---

## 3. Pseudocode walkthrough

### 3.1 `Controller.propose_typed` (normal flow)
```text
propose_typed(actor, proposal, *, kind, body, ttl_ms):
  with self._lock:
    job = self._job(actor)                         # validates Role.JOB / registered channel
    validate proposal is Proposal(Intent.APPLY_ONCE, valid alias, valid reference)
    validate kind in ("workflow_run_lease", "workflow_resume_batch")
    validate ttl_ms is strict int, 0 < ttl_ms <= self._lifetime
    if self._admitted[job.subject] >= job.proposal_budget or
       self._reserved_events + _EVENTS_PER_REQUEST > self._event_limit:
      raise CapacityExceeded()
    reference = self._references.get(proposal.reference)
    if reference is None or reference.capability in self._withdrawn:
      raise InvalidRequest()
    binding = self._capabilities[reference.capability]
    operation, _, _ = _INTENTS[proposal.intent]    # Operation.APPLY
    pin = self._resolve(proposal.alias)
    if pin is None or binding.operation is not operation or binding.target != pin.target:
      raise InvalidRequest()
    canonical_body, scope = validate_and_copy_typed_body(kind, body)
      # closed schema check, const checks, deep copy, derives f"{kind}:{run_id|card_id}"
    body_digest = compute_controller_body_digest(kind, canonical_body)
    now_ticks, now_ms = self._now_pair()           # single callback read; rejects bool / <0 / >_MAX_TICKS
    if now_ms is None:
      raise Unavailable()
    expires_at = checked_add(now_ticks, ttl_ms)    # approval card boottime fence
    expires_at_ms = checked_add(now_ms, ttl_ms)    # approval card displayed wall deadline
    request_id = sha256(f"{self._incarnation}:{job.subject.channel}:{ordinal}")
    payload = Payload(
      format_version=2, incarnation=self._incarnation, request_id=request_id,
      revision=1, subject=job.subject,
      operator_session=self._operators[job.subject.worker_enrollment].identifier,
      intent=proposal.intent, operation=operation, alias=proposal.alias, pin=pin,
      scope=scope, reference=reference.identifier, capability=binding.identifier,
      expires_at=expires_at, kind=kind, expires_at_ms=expires_at_ms,
      body_digest=body_digest,
    )
    digest = payload.digest()
    store _Request(payload=payload, digest=digest, body=canonical_body, ...)
    self._admitted[job.subject] += 1
    self._reserved_events += _EVENTS_PER_REQUEST
    emit PENDING event and return Status
```

### 3.2 `Controller.decide` and `Controller.invoke` (dual-clock expiry & one-use)
```text
decide(actor, request_id, revision, digest, decision):
  with self._lock:
    request = self._request(request_id)
    self._operator(actor, request.payload.subject.worker_enrollment)
    verify revision == request.payload.revision and digest == request.digest
    require request.state is State.PENDING and request.revocation is None
    live = self._live(request)   # pin check -> single _now_pair() -> check BOTH expires_at and expires_at_ms
    if live in (Reason.EXPIRED, Reason.STALE):
      return self._transition(request, corresponding_state, live)
    if live is not Reason.READY:
      return self._status(request, live)
    record decision; transition to APPROVED or REJECTED
```

### 3.3 `ControllerWorkflowLeasePort` lifecycle (`oc_workflow/controller_adapter.py`)
```text
propose_run_lease(actor, req, *, expected_workflow_plan_digest, card_ttl_ms=None):
  1. Require actor.role == OPERATOR, channel in ("dashboard_http", "local_cli_attended"),
     actor.identifier == req.owner_principal.
     Validate digests, expected_workflow_plan_digest, semantics_version == SEMANTICS_VERSION_WAVE1,
     is_resume_batch is False, resume_from_run_id is None, and closed 5-field req.inputs where
     compute_run_parameters_digest(req.inputs) == req.run_parameters_digest and
     req.inputs["instance_name"] == req.instance_name.
  2. Snapshot existing entry under adapter._lock (if any), then RELEASE adapter._lock:
     - If an existing request_id is mapped for req.instance_name:
       - Call controller.status(self._proposer_job, existing_request_id) OUTSIDE adapter._lock.
       - If terminal (REJECTED/EXPIRED/STALE/SUCCEEDED/FAILED) or revoked:
         settle_proposal(existing_request_id) under adapter._lock.
       - Else if UNCERTAIN: raise WorkflowLeaseError("START_ALREADY_PENDING", ...).
       - Else if same op (req.run_id == prev.run_id) and identical actor/workflow/digests:
         return existing WorkflowLeaseProposalReceipt (idempotent replay).
       - Else: raise WorkflowLeaseError("START_ALREADY_PENDING", ...).
  3. Under adapter._lock, atomically insert _InFlightProposal sentinel for req.instance_name
     (refusing with START_ALREADY_PENDING if another thread raced in), then RELEASE adapter._lock.
  4. Sample (propose_boot_us, propose_wall_us) = clock.read_pair_us() (CLOCK_BOOTTIME first).
     Compute lease_expires_at_ms = (propose_wall_us + req.requested_ttl_us) // 1000 (floor).
     Build closed workflow_run_lease body (all DP-47 material fields + authenticated requested_by /
     owner_role + schema consts + expires_at_ms=lease_expires_at_ms).
     Choose approval card_ttl_ms (strict int, 0 < card_ttl_ms <= controller._lifetime).
  5. OUTSIDE adapter._lock, call controller.propose_typed(
       self._proposer_job, self._proposal_template, kind="workflow_run_lease",
       body=body, ttl_ms=card_ttl_ms
     ).
     - On exception: re-acquire adapter._lock, remove only our _InFlightProposal sentinel, re-raise.
     - On success: re-acquire adapter._lock, replace sentinel with _PendingLeaseProposal keyed by
       request_id and instance_name. Zero workflow_runs row is inserted.
  6. Return WorkflowLeaseProposalReceipt.

decide_and_invoke_run_lease(operator, request_id, revision, digest, decision, *, admit_fn):
  1. Validate operator.role == OPERATOR; translate to oc_controller.Principal(OPERATOR, operator.identifier).
  2. OUTSIDE adapter._lock, call controller.decide(ctrl_operator, request_id, revision, digest, decision).
  3. If REJECTED / EXPIRED / STALE: settle_proposal(request_id) under adapter._lock; return (status, None).
  4. If APPROVED: OUTSIDE adapter._lock, call controller.invoke(self._proposer_job, request_id).
     Inside FixtureAdapter.dispatch(attempt, payload) (called under Controller._lock):
       - NEVER read payload.expires_at, payload.incarnation, payload.pin.alias_generation,
         or payload.pin.revision (V12 fence rule). Look up pending record by attempt.request_id.
       - Sample (invoke_boot_us, invoke_wall_us) = clock.read_pair_us() and current_boot_id = clock.boot_id().
       - Compute grant_expires_at_us = min(
           invoke_wall_us + pending.req.requested_ttl_us,
           pending.covered_lease_expires_at_ms * 1000,
         ).
       - If invoke_wall_us >= grant_expires_at_us:
         record DEFINITE_FAILURE receipt, settle pending instance_name, return Outcome.DEFINITE_FAILURE.
       - Compute remaining_us = grant_expires_at_us - invoke_wall_us (> 0) and
         grant_boottime_expires_at_us = invoke_boot_us + remaining_us.
       - Execute admit_fn(request_id=attempt.request_id, grant_expires_at_us=...,
         grant_boottime_expires_at_us=..., boot_id=current_boot_id) in ONE SQLite BEGIN IMMEDIATE tx:
           - On definite policy/cap/name refusal: record DEFINITE_FAILURE receipt, settle pending,
             return Outcome.DEFINITE_FAILURE (SQLite rolled back, zero rows).
           - On commit success: acquire adapter._lock (strictly Controller._lock -> adapter._lock),
             check run_id not in _revoked_run_ids (if revoked concurrently, store grant with
             revoked=True), store _grants[run_id] and SUCCEEDED receipt, settle pending instance_name,
             release adapter._lock, return Outcome.SUCCEEDED.
  5. Read settled receipt for request_id under adapter._lock and return (status, receipt.grant).

revoke_lease(actor, run_id, reason):
  1. Validate actor (OPERATOR any run; ORCHESTRATOR own run only; else WorkflowAuthError).
  2. Acquire ONLY adapter._lock (NEVER waits on Controller._lock):
     - Add run_id to _revoked_run_ids tombstone set.
     - Mark _grants[run_id] = replace(grant, revoked=True).
     - Append WorkflowLeaseRevocation and snapshot any pending pre-invoke request_id.
     - Release adapter._lock.  # Local fence is now live (<1s guaranteed).
  3. OUTSIDE adapter._lock: if a pre-invoke pending request_id existed and actor.role == OPERATOR,
     propagate controller.revoke(ctrl_operator, request_id) best-effort.
```

---

## 4. Failure and recovery paths

1. **Clock failure / invalid sample:** `Controller._now_pair()` rejects exceptions, `bool`,
   negative ints, and ints `> _MAX_TICKS` with `Unavailable`; `_live()` returns
   `Reason.UNAVAILABLE`; no approval or dispatch succeeds.
2. **Independent wall-clock skew & backward wall jump across restart:**
   - Wall clock jumps past `expires_at_ms` while `CLOCK_BOOTTIME` is frozen -> `Reason.EXPIRED` /
     `LEASE_EXPIRED`.
   - `CLOCK_BOOTTIME` advances past `expires_at` / `boottime_expires_at_us` while wall clock is
     frozen -> `Reason.EXPIRED` / `LEASE_EXPIRED`.
   - Wall clock steps backward -> active requests, active leases, AND persisted runs checked at
     daemon restart (`restart.py:1395`) still expire at their `CLOCK_BOOTTIME` deadline.
   - Host reboot (`boot_id` changed) or missing persisted `lease_boot_id` /
     `lease_boottime_expires_at_us` -> restart fails closed (`lease_boot_id_unprovable`), never
     auto-resuming or resuming on unprovable wall time alone.
3. **Host suspend / sleep:** `CLOCK_BOOTTIME` advances across suspend; if wall clock moved with it,
   the request/lease expires at the earlier of the two deadlines; if wall clock did not move, it
   still expires at the `CLOCK_BOOTTIME` deadline.
4. **Missing `boottime_us` or `boot_id` on dual-clock grant:** `verify_active_lease` fails closed
   with `LeaseCheckUnavailableError("BOOTTIME_SAMPLE_REQUIRED")`.
5. **Controller restart inside one daemon life:** A new `Controller` gets a fresh 32-hex
   `incarnation`. Request IDs embed `incarnation`, so all IDs are disjoint and any `decide`/`invoke`
   naming a pre-restart `request_id` raises `Denied`.
6. **`UNCERTAIN` dispatch & SQLite recovery:** If `dispatch` raises or returns `Outcome.UNKNOWN`,
   `Controller` holds only that request's `(Operation.APPLY, target, scope)` fence and the adapter
   keeps `_pending_by_instance[instance_name]` fenced; `reconcile(attempt, payload)` queries SQLite
   by `lease_request_id` / `card_id` to settle `SUCCEEDED` (without double-admission),
   `DEFINITE_FAILURE`, or `UNKNOWN`.
7. **Stalled dispatch vs `<1s` revocation:** Because `revoke_lease` fences `_grants[run_id]` and
   `_revoked_run_ids` locally under `adapter._lock` before any controller call, a stalled
   `dispatch()` holding `Controller._lock` cannot block revocation or resurrect a revoked grant.
8. **Fence-read discipline (V12):** `Payload.incarnation`, `Payload.expires_at`,
   `Pin.alias_generation`, and `Pin.revision` are read only in `_live()`, `Payload.digest()`, and
   whole-record equality across `oc_controller.py` and `oc_workflow/controller_adapter.py`;
   `asdict`, `getattr`, `vars`, and `__dict__` over `Payload`/`Pin` appear nowhere except
   `Payload.digest()`.

---

## 5. Verification plan

1. **Dual-clock skew, suspend & restart matrix (`tests/test_oc_workflow_controller_adapter.py`):**
   - Tests all 5 DP-47 clock cases on `oc_controller.Controller`, `oc_workflow.ports.SystemClock` /
     `TrustedClock`, `ControllerWorkflowLeasePort`, and all 4 live `verify_active_lease` callers
     (`engine.py`, `probe.py`, `restart.py`).
   - Tests backward wall-clock step across same-boot daemon restart (revoked via persisted
     `lease_boottime_expires_at_us`), host reboot (`boot_id` changed -> `lease_boot_id_unprovable`),
     missing persisted boottime metadata (fail closed), missing `boottime_us` in `verify_active_lease`,
     and card TTL != lease TTL when lease TTL exceeds `Controller._lifetime`.
2. **AST static audits (V12):**
   - Assert `oc_controller.py` and `oc_workflow/ports.py` call `CLOCK_BOOTTIME` (`clock_gettime_ns`)
     and contain zero references to `time.monotonic`, `time.monotonic_ns`, or `CLOCK_MONOTONIC*`.
   - Assert `Payload.incarnation`, `Payload.expires_at`, `Pin.alias_generation`, and `Pin.revision`
     are read ONLY in `_live()`, `Payload.digest()`, and whole-record equality across
     `oc_controller.py` and `oc_workflow/controller_adapter.py`, and `asdict`/`getattr`/`vars`/`__dict__`
     over `Payload`/`Pin` appear only in `Payload.digest()`.
3. **V12 material-field twin, actor-translation & `format_version` tests:**
   - Mutating every material field (including `requested_by`, `owner_role`, each of the 5 `inputs`
     fields, `allowed_orchestrator_signals`, `nudge_caps`, `expires_at_ms`, `reachable_effects`,
     `lane_caps`, `target_scope`) in `workflow_run_lease` and `workflow_resume_batch` produces a
     distinct `body_digest` and `Payload.digest()`.
   - Rejects tampered `body_digest`, mismatched `inputs` vs `run_parameters_digest`, unknown/missing
     fields, non-const `semantics_version`/`is_resume_batch`/`resume_from_run_id`, invalid
     `format_version`, v1 payload with v2 fields, `View.body` nested mutation attempts, and
     unauthorized actor/channel translations.
4. **End-to-end Flow A, Option A resume, SQLite recovery & stalled-dispatch revocation tests:**
   - Propose -> zero `workflow_runs` row -> concurrent barrier same-`instance_name` ->
     `START_ALREADY_PENDING` (zero ABBA deadlock) -> reject/expire settles `instance_name` ->
     approve + invoke commits `workflow_runs` + mints dual-clock grant atomically -> `UNCERTAIN`
     dispatch fences only that `run_id`/`card_id` and blocks duplicate `instance_name` ->
     `_reconcile` settles from SQLite (both committed-present and definitely-absent cases) without
     double admission.
   - **Stalled-dispatch revocation test:** barrier stalls `dispatch()` while holding
     `Controller._lock`; another thread calls `revoke_lease()` and finishes immediately (`<100ms`),
     `verify_active_lease` fails closed immediately, and releasing the barrier does not resurrect
     the revoked grant.
   - Option A restart `WorkflowResumeBatchCard` -> controller `workflow_resume_batch` proposal ->
     approve + invoke resumes exact eligible set with persisted dual-clock deadlines; second
     approve fails `Conflict`; `> 16` eligible entries refused; held-apart drift fails
     `CARD_SUPERSEDED`; controller restart yields disjoint request IDs and `Denied` on old IDs.
5. **Regression gates:**
   - `tests/test_controller_core.py`, `tests/test_oc_workflow_*.py` (tmpfs + real Btrfs),
     `tests/test_ci*.py`, `tools/ci/run.py` registration, and real-Podman `tests/security.sh`.
