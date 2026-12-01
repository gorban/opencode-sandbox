# PRD N Wave 1D Gate 1 Walkthrough: `oc_controller.py` Tier-A Workflow Adapter & DP-47 `CLOCK_BOOTTIME` Expiry

Parent PRDs: [prd_n.md](../../prd_n.md), [prd_n1.md](../../prd_n1.md), [README.md](../../README.md#workstream-reservations).
Contract reference: [ui-contract WALKTHROUGH.md](../m/ui-contract/WALKTHROUGH.md) (DP-47, V12).

This walkthrough satisfies [Implementation review gate 1](../../README.md#implementation-review-gates)
before coding Wave 1D under the 2026-11-28 maintainer exception (`oc_controller.py` + `oc_workflow/`,
leaving `oc-sandbox` and `oc-bridge.py` untouched).

---

## 1. Scope and trust boundaries

Wave 1A (`#116`), Wave 1B (`#126`), and Wave 1C (`#215`) shipped the `oc_workflow/` schema, plan
compiler, SQLite store, statechart engine, restart controller, workspace probe/spool GC, Tier-B
Human Inbox, and `oc.dashboard@1` wire adapter against `InMemoryWorkflowLeasePort`.

Wave 1D closes the remaining Tier-A controller boundary required by DP-47 and V12:

1. **Dual-clock `CLOCK_BOOTTIME` expiry (`oc_controller.py` and `oc_workflow/ports.py`):**
   - Requests and leases expire at the **earlier** of their monotonic `CLOCK_BOOTTIME` deadline
     and their wall-clock deadline (`expires_at_ms` / `expires_at_us`), read from one clock call.
   - Neither `oc_controller.py` nor `oc_workflow/ports.py` may reference `time.monotonic`,
     `time.monotonic_ns`, or `CLOCK_MONOTONIC*` (verified by an AST test).
2. **`format_version = 2` covered `Payload` bodies (`oc_controller.py`):**
   - Extends `Payload` for `kind = "workflow_run_lease"` and `kind = "workflow_resume_batch"` with
     a covered wall-clock `expires_at_ms` and a covered `body_digest` over the canonical closed
     kind-specific body.
   - Preserves `format_version = 1` byte-for-byte so all existing PRD I fixture tests
     (`tests/test_controller_core.py`) pass unchanged.
3. **Production `ControllerWorkflowLeasePort` (`oc_workflow/controller_adapter.py`):**
   - Implements `WorkflowLeasePort` on top of `oc_controller.Controller` for both Flow A
     (`workflow_run_lease`) and Option A restart (`workflow_resume_batch`), including proposal
     dedup/settlement, `<1s` revocation propagation, and restart incarnation fencing.

Trust boundaries:
- **`oc_controller.Controller`** is the sole authority for Tier-A operator approval decisions
  (`propose` -> `decide` -> `invoke` / `revoke`). It holds its own `Lock` and fresh per-start
  `incarnation` (never reused across restarts and distinct from daemon `daemon_incarnation`).
- **`WorkflowEngine` / `WorkflowRestartController`** remain the sole writers of `workflow_runs`,
  `workflow_lane_state`, and durable monotonic `grant_generation` in SQLite. No `workflow_runs`
  row is created during `propose_run_lease`; it appears only when an approved lease is invoked.
- **No sandbox or `-o` input** can forge `operator` role, `expires_at_ms`, `body_digest`, or
  controller `incarnation`.

---

## 2. Open choices and proposed resolutions

### Choice 1 — How `Payload` binds the kind-specific body (DP-47)
- **Proposed (Option A — covered `body_digest`):**
  - `Payload` gains optional fields defaulting to `None`:
    `kind: str | None = None`, `expires_at_ms: int | None = None`, `body_digest: str | None = None`.
  - When `format_version == 1`, `kind`, `expires_at_ms`, and `body_digest` must all be `None`, and
    `Payload.digest()` serializes the exact 14 legacy fields (byte-identical to today).
  - When `format_version == 2`, `kind` must be in `("workflow_run_lease", "workflow_resume_batch")`,
    `expires_at_ms` must be a strict positive int (`0 < expires_at_ms <= _MAX_TICKS`), and
    `body_digest` must be the 64-hex SHA-256 of:
    `b"oc-ctrl-body-v1:" + canonical_json_bytes({"body": body, "kind": kind})`
    computed by one pure host function `compute_controller_body_digest(kind, body)`.
  - `Payload.digest()` for `format_version == 2` serializes all 17 fields (the 14 head fields plus
    `kind`, `expires_at_ms`, `body_digest`). The canonical body dict is stored immutably on
    `_Request` and exposed on `View.body` (read-only copy) so the card projector and self-check
    recompute `body_digest` from the displayed body before arming.
- **Pros:** Keeps `Payload` flat and strictly typed; prevents nested-dict traversal issues in
  fence/AST walks; preserves `format_version = 1` compatibility.
- **Cons:** Card projector reads `view.body` alongside `view.payload` and re-verifies
  `compute_controller_body_digest(view.payload.kind, view.body) == view.payload.body_digest`.

### Choice 2 — Backward-compatible dual clock on `Controller`
- **Proposed:**
  - Define `default_boottime_wall_clock() -> tuple[int, int]` in `oc_controller.py`:
    ```python
    def default_boottime_wall_clock() -> tuple[int, int]:
        boottime_ms = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000
        wall_ms = time.time_ns() // 1_000_000
        return boottime_ms, wall_ms
    ```
  - `Controller._now_pair() -> tuple[int, int | None]` accepts either:
    - a 2-tuple `(ticks, wall_ms)` of strict `int`s with `0 <= ticks <= _MAX_TICKS` and
      `0 <= wall_ms <= _MAX_TICKS`, or
    - a legacy single strict `int` `ticks` (returns `(ticks, None)`).
  - `format_version = 2` proposals (`propose_typed(...)`) **require** a `(ticks, wall_ms)` clock
    (fail closed with `Unavailable` if `wall_ms is None`).
  - `_live(request)` checks:
    ```python
    if now_ticks >= payload.expires_at:
        return Reason.EXPIRED
    if payload.expires_at_ms is not None:
        if now_ms is None or now_ms >= payload.expires_at_ms:
            return Reason.EXPIRED
    ```
- **Pros:** Existing `test_controller_core.py` single-int fake clocks keep working untouched; all
  `format_version = 2` paths strictly enforce both deadlines from one atomic clock sample.

### Choice 3 — Dual-clock lease expiry in `oc_workflow/ports.py`
- **Proposed:**
  - `ClockPort` keeps `wall_us() -> int` and adds `boottime_us() -> int`.
  - `TrustedClock` implements `boottime_us()` via `time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000`
    and `read_pair_us() -> tuple[int, int]` returning `(boottime_us, wall_us)`.
  - `FakeClock` adds an independent `_boottime_us` counter with `advance_boottime_us(delta)` and
    `step_wall_us(delta)` (while `advance_us(delta)` advances both together) so tests can inject
    independent wall-clock skew, backward wall jumps, and host-suspend gaps cleanly.
  - `WorkflowRunLeaseGrant` adds optional `boottime_expires_at_us: int | None = None`. When set,
    `verify_active_lease` expires the grant if `wall_us >= grant.expires_at_us` OR
    `boottime_us >= grant.boottime_expires_at_us`. Displayed wall-clock deadlines always use
    `expires_at_us // 1000` (floor division, never rounded up).

---

## 3. Pseudocode walkthrough

### 3.1 `Controller.propose_typed` (normal flow)
```text
propose_typed(actor, proposal, *, kind, body, ttl_ms):
  with self._lock:
    job = self._job(actor)                         # validates Role.JOB / registered channel
    validate kind in ("workflow_run_lease", "workflow_resume_batch")
    validate ttl_ms is strict int, 0 < ttl_ms <= self._lifetime
    validate body is closed mapping for kind (reject unknown/missing fields, non-str/bad types)
    canonical_body = copy_and_validate_body(kind, body)
    body_digest = compute_controller_body_digest(kind, canonical_body)
    now_ticks, now_ms = self._now_pair()
    if now_ms is None: raise Unavailable()
    expires_at = checked_add(now_ticks, ttl_ms)    # tick deadline (fence)
    expires_at_ms = checked_add(now_ms, ttl_ms)    # shown wall deadline
    pin = self._resolve(proposal.alias)            # fails closed if alias/capability invalid
    payload = Payload(
      format_version=2, incarnation=self._incarnation, request_id=fresh_id,
      revision=1, subject=job.subject, operator_session=...,
      intent=proposal.intent, operation=..., alias=proposal.alias, pin=pin,
      scope=..., reference=proposal.reference, capability=...,
      expires_at=expires_at, kind=kind, expires_at_ms=expires_at_ms,
      body_digest=body_digest,
    )
    digest = payload.digest()
    store _Request(payload=payload, digest=digest, body=canonical_body, ...)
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
propose_run_lease(actor, req, *, expected_workflow_plan_digest):
  1. Validate actor, digests, and req.workflow_plan_digest == expected_workflow_plan_digest.
  2. Check pending instance_name index under adapter lock:
     - If an active pending controller request exists for req.instance_name:
       - Re-check controller view state; if controller already expired/rejected/revoked it,
         settle_proposal() and continue.
       - Otherwise if same op (req.run_id == prev.run_id) and identical actor/workflow/digests:
         return existing WorkflowLeaseProposalReceipt (idempotent replay).
       - Else: raise WorkflowLeaseError("START_ALREADY_PENDING", ...).
  3. Build closed workflow_run_lease body covering every V12 material field:
     workflow_id, spec_digest, workflow_plan_digest, route_kind, instance_name,
     owner_principal, owner_role, autonomy, target_scope, run_parameters_digest,
     reachable_effects (sorted), lane_caps, max_decisions_spend_microusd,
     max_blind_check_spend_microusd, limits_digest, run_id.
  4. Call controller.propose_typed(..., kind="workflow_run_lease", body=body,
     ttl_ms=req.requested_ttl_us // 1000).
     No workflow_runs row is inserted.
  5. Index pending instance_name -> request_id and return WorkflowLeaseProposalReceipt.

decide_and_invoke_run_lease(operator, request_id, revision, digest, decision, ...):
  1. Call controller.decide(operator, request_id, revision, digest, decision).
  2. If REJECTED / EXPIRED / STALE: settle_proposal(request_id), return status (zero workflow_runs row).
  3. If APPROVED: call controller.invoke(job_actor, request_id) which dispatches grant minting
     recording BOTH expires_at_us (from payload.expires_at_ms * 1000) and
     boottime_expires_at_us (from payload.expires_at * 1000), settles pending instance_name,
     and returns the WorkflowRunLeaseGrant.

propose_resume_batch(actor, card) / approve_resume_batch_via_controller(...):
  1. Build closed workflow_resume_batch body covering card_id, card_digest, daemon_incarnation,
     operator_session_id, eligible_entries (with instance_name, route_kind, reachable_effects,
     and fences state_version/last_event_seq/head_hash), and excluded_runs_with_reasons.
  2. Call controller.propose_typed(..., kind="workflow_resume_batch", body=body,
     ttl_ms=remaining_card_ttl_ms).
  3. On operator APPROVE + invoke: verify card_digest/incarnation match, call
     WorkflowRestartController.approve_resume_batch(...), and record resumed grants with
     dual-clock (expires_at_us, boottime_expires_at_us).

revoke_run_lease_in_tx / release_run_lease_in_tx:
  - Immediately revoke the corresponding controller request_id (if active) and mark/remove the
    in-memory grant so verify_active_lease fails closed immediately (<1s).
```

---

## 4. Failure and recovery paths

1. **Clock failure / invalid sample:** `Controller._now_pair()` raises `Unavailable`; `_live()`
   returns `Reason.UNAVAILABLE`; no approval or dispatch succeeds.
2. **Independent wall-clock skew:** Wall clock jumps past `expires_at_ms` while `CLOCK_BOOTTIME` is
   frozen -> `Reason.EXPIRED`. `CLOCK_BOOTTIME` advances past `expires_at` while wall clock is
   frozen -> `Reason.EXPIRED`. Wall clock steps backward -> request still expires at `expires_at`
   and never outlives the earlier deadline.
3. **Host suspend / sleep:** `CLOCK_BOOTTIME` advances across suspend; if wall clock moved with it,
   the request expires at the earlier of the two deadlines; if wall clock did not move, it still
   expires at the `CLOCK_BOOTTIME` deadline.
4. **Controller restart inside one daemon life:** A new `Controller` gets a fresh 32-hex
   `incarnation`. Request IDs embed `incarnation`, so all IDs are disjoint and any `decide`/`invoke`
   naming a pre-restart `request_id` raises `Denied`.
5. **Stale pin / capability withdrawal / double-decide / double-invoke:** Handled by `Controller`'s
   existing `STALE`, `Conflict`, and one-shot `consumed` + `_fences` guards; `settle_proposal`
   ensures an expired, rejected, or stale start proposal does not permanently squat on
   `instance_name`.
6. **Fence-read discipline (V12):** `Payload.incarnation`, `Payload.expires_at`, `Pin.alias_generation`,
   and `Pin.revision` are read only in `_live()`, `Payload.digest()`, and whole-record equality;
   `asdict`, `getattr`, `vars`, and `__dict__` over `Payload`/`Pin` appear nowhere except
   `Payload.digest()`.

---

## 5. Verification plan

1. **Dual-clock skew & suspend matrix (`tests/test_oc_workflow_controller_adapter.py`):**
   - Tests all 5 DP-47 clock cases on both `oc_controller.Controller` and
     `oc_workflow.ports.TrustedClock` / `ControllerWorkflowLeasePort`.
2. **AST static audits (V12):**
   - Assert `oc_controller.py` and `oc_workflow/ports.py` call `CLOCK_BOOTTIME` (`clock_gettime_ns`)
     and contain zero references to `time.monotonic`, `time.monotonic_ns`, or `CLOCK_MONOTONIC*`.
   - Assert `asdict`/`getattr`/`vars`/`__dict__` over `Payload`/`Pin` appear only in
     `Payload.digest()`.
3. **V12 material-field twin tests:**
   - Mutating each material field in `workflow_run_lease` and `workflow_resume_batch` produces a
     distinct `body_digest` and `Payload.digest()`, and rejects tampered `body_digest` or stale
     `digest` on `decide`.
4. **End-to-end Flow A & Option A resume adapter tests:**
   - Propose -> zero `workflow_runs` row -> duplicate/different-brief `START_ALREADY_PENDING` ->
     reject/expire settles `instance_name` -> approve + invoke mints dual-clock grant -> revoke
     cascades `<1s` -> controller restart yields disjoint request IDs and `Denied` on old IDs.
   - Option A restart `WorkflowResumeBatchCard` -> controller `workflow_resume_batch` proposal ->
     approve + invoke resumes exact eligible set with dual-clock grants; second approve fails
     `Conflict`; held-apart drift fails `CARD_SUPERSEDED`.
5. **Regression gates:**
   - `tests/test_controller_core.py`, `tests/test_oc_workflow_*.py` (tmpfs + real Btrfs),
     `tests/test_ci*.py`, `tools/ci/run.py` registration, and real-Podman `tests/security.sh`.
