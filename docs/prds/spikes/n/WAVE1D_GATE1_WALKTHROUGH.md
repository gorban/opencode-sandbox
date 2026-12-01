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
   - `workflow_runs` persists `lease_boot_id` and `lease_boottime_expires_at_us`, and
     `workflow_resume_batch_cards` persists `card_boot_id`, `card_boottime_expires_at_us`, and
     per-entry pinned boottime deadlines (via idempotent Wave 1D schema migration) so every lease
     and card expiry check across `oc_workflow/restart.py`, `oc_workflow/inbox.py`,
     `oc_workflow/engine.py`, and `oc_workflow/probe.py` enforces dual-clock expiry and fails
     closed whenever boot identity or boottime liveness cannot be proved.
2. **`format_version = 2` covered `TypedPayload` bodies (`oc_controller.py`):**
   - Keeps the 14-field v1 `Payload` dataclass **unchanged** so `asdict(view.payload)` and
     `tests/test_controller_core.py` (`:229–240`) pass 100% unchanged.
   - Introduces `TypedPayload(Payload)` (`format_version = 2`) for `kind = "workflow_run_lease"`
     and `kind = "workflow_resume_batch"` carrying a covered wall-clock `expires_at_ms` (the
     approval **card** deadline) and a covered `body_digest` over the canonical closed
     kind-specific body (which carries the **lease's** own `expires_at_ms` separately from the
     approval card deadline).
3. **Production `ControllerWorkflowLeasePort` (`oc_workflow/controller_adapter.py`) & `WorkflowResumeBatchEntry` DP-47 parity:**
   - Implements every method of `WorkflowLeasePort` on top of `oc_controller.Controller` for both
     Flow A (`workflow_run_lease`) and Option A restart (`workflow_resume_batch`), including
     trusted actor translation, deadlock-free proposal dedup/settlement, atomic SQLite admission
     commit + controller `APPLY_ONCE` receipt/reconciliation, strictly local-only `<1s` revocation
     fencing, and restart incarnation fencing.
   - Extends `WorkflowResumeBatchEntry` (`ports.py`), `compute_resume_batch_card_digest`
     (`ports.py`), `_mint_and_store_batch_card_in_tx` / `_validate_batch_entry_in_tx`
     (`restart.py`), and `resume_batch_card_to_wire` (`dashboard_adapter.py`) with `target_scope`
     and `allowed_orchestrator_signals` so the digest, controller body, and wire view cover all
     DP-47 resume fields.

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
  enforced via `TypedPayload.expires_at` / `TypedPayload.expires_at_ms`) are strictly separate from
  workflow run lease lifetimes (`req.requested_ttl_us` / `body["expires_at_ms"]` /
  `entry.fresh_lease_expires_at_us`, enforced via `WorkflowLeasePort.verify_active_lease` and
  persisted on `workflow_runs`).

---

## 2. Open choices and proposed resolutions

### Choice 1 — Preserving v1 `Payload` & adding `TypedPayload(Payload)` (`format_version = 2`)
- **Proposed (Option A — subclass `TypedPayload(Payload)` with covered `body_digest`):**
  - Keep `Payload` (`@dataclass(frozen=True, slots=True)`, 14 fields, `format_version == 1`)
    **100% unchanged**, so `asdict(v1_payload)` retains the exact 14 keys and
    `tests/test_controller_core.py:229–240` passes without modification.
  - Define `@dataclass(frozen=True, slots=True) class TypedPayload(Payload):` adding the 3 v2
    fields:
    - `kind: str` (`"workflow_run_lease"` or `"workflow_resume_batch"`)
    - `expires_at_ms: int` (strict positive int `0 < expires_at_ms <= _MAX_TICKS`)
    - `body_digest: str` (64 lower-hex SHA-256)
  - **`Payload.digest()` strict validation (shared by `Payload` and `TypedPayload`):**
    - If `type(self) is Payload`: requires `self.format_version == 1` (raises `ValueError`
      otherwise), and serializes the exact 14 legacy fields via `asdict(self)` (byte-identical to
      today).
    - If `type(self) is TypedPayload`: requires `self.format_version == 2`,
      `self.kind in ("workflow_run_lease", "workflow_resume_batch")`,
      `type(self.expires_at_ms) is int and 0 < self.expires_at_ms <= _MAX_TICKS`, and
      `_matches(self.body_digest, _DIGEST, 64)` (raises `ValueError` otherwise), and serializes all
      17 fields via `asdict(self)`.
    - Any other subclass or `format_version` raises `ValueError`.
    - V12(3) oracle field coverage inspects both `dataclasses.fields(Payload)` and
      `dataclasses.fields(TypedPayload)`, and the AST fence audit enforces that
      `asdict`/`getattr`/`vars`/`__dict__` over `Payload`, `TypedPayload`, or `Pin` appear ONLY in
      `Payload.digest()`.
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
    - `View` adds `body: dict[str, Any] | None = None` (`tests/test_controller_core.py` never calls
      `asdict(view)`).
    - `propose_typed()` validates and stores `copy.deepcopy(canonical_body)` on `_Request`.
    - `Controller.view()` exposes `View.body` as a fresh `copy.deepcopy(request.body)` for
      `TypedPayload` (or `None` for v1 `Payload`), so a viewer mutating nested dicts/lists cannot
      alter `_Request.body`.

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
      later than the enforced deadline; any positive preemption gap makes the `CLOCK_BOOTTIME`
      deadline slightly earlier than the wall deadline (strictly fail-early).
  - `Controller._now_pair() -> tuple[int, int | None]` invokes `self._clock()` **once** per
    evaluation and accepts either:
    - a 2-tuple `(ticks, wall_ms)` where `type(ticks) is int`, `type(wall_ms) is int` (strictly
      rejecting `bool`), `0 <= ticks <= _MAX_TICKS`, and `0 <= wall_ms <= _MAX_TICKS`, or
    - a legacy single strict `int` `ticks` (`0 <= ticks <= _MAX_TICKS`, returns `(ticks, None)`).
    - Any exception, wrong type (including `bool`), negative value, or value `> _MAX_TICKS` raises
      `Unavailable()`.
  - `Controller._now()` delegates directly to `self._now_pair()[0]` so legacy v1 `propose()` and
    `_revocation_ticks()` work seamlessly on controllers configured with
    `default_boottime_wall_clock()`.
  - `format_version = 2` proposals (`propose_typed(...)`) **require** a `(ticks, wall_ms)` clock
    (fail closed with `Unavailable()` if `wall_ms is None`).
  - `_live(request)` calls `self._now_pair()` **once** (after resolving the pin) across `decide`,
    `invoke`, `view`, `status`, and `_complete_invocation`:
    ```python
    now_ticks, now_ms = self._now_pair()
    if now_ticks >= payload.expires_at:
        return Reason.EXPIRED
    if isinstance(payload, TypedPayload):
        if now_ms is None or now_ms >= payload.expires_at_ms:
            return Reason.EXPIRED
    ```

### Choice 3 — Dual-clock lease expiry, pinned boottime deadlines, durable boot identity & complete wall-gate coverage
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
    both counters together).
  - **No boottime inflation on backward wall jumps (pin boottime deadlines at propose/mint time):**
    - **`workflow_run_lease`:** `propose_run_lease` samples `(propose_boot_us, propose_wall_us)` +
      `propose_boot_id = clock.boot_id()`, computes
      `covered_lease_expires_at_ms = (propose_wall_us + req.requested_ttl_us) // 1000`, AND pins
      `covered_lease_boottime_expires_at_us = propose_boot_us + req.requested_ttl_us` +
      `propose_boot_id` on `_PendingLeaseProposal`. At invoke (`dispatch`), after sampling
      `(invoke_boot_us, invoke_wall_us)` + `current_boot_id`, it fails closed
      (`Outcome.DEFINITE_FAILURE`) if `current_boot_id != propose_boot_id`,
      `invoke_boot_us >= covered_lease_boottime_expires_at_us`, or
      `invoke_wall_us >= grant_expires_at_us`, and clamps:
      `grant_boottime_expires_at_us = min(covered_lease_boottime_expires_at_us, invoke_boot_us + remaining_us)`.
      Thus a backward wall jump between propose and invoke can never inflate the boottime deadline
      past `propose_boot_us + req.requested_ttl_us`.
    - **`workflow_resume_batch`:** `build_resume_batch_card` samples `(mint_boot_us, mint_wall_us)`
      + `card_boot_id = clock.boot_id()`, persists `card_boot_id` and
      `card_boottime_expires_at_us = mint_boot_us + self.card_ttl_us` on
      `workflow_resume_batch_cards`, AND pins per-entry `fresh_lease_boottime_expires_at_us`
      (`mint_boot_us + fresh_lease_ttl_us` when renewing, or the verified same-boot
      `int(run["lease_boottime_expires_at_us"])` when keeping the existing lease). In
      `approve_resume_batch`, after sampling `(resume_boot_us, resume_wall_us)` +
      `current_boot_id`, it fails closed on `current_boot_id != card_boot_id`,
      `resume_boot_us >= card_boottime_expires_at_us`, `resume_wall_us >= card_expires_at_us`,
      `resume_boot_us >= pinned_entry_boottime_exp`, or
      `resume_wall_us >= entry.fresh_lease_expires_at_us`, and clamps:
      `fresh_boottime_expires_at_us = min(pinned_entry_boottime_exp, resume_boot_us + (entry.fresh_lease_expires_at_us - resume_wall_us))`.
  - **Persistence & `ResumedGrantSpec` parity:**
    - `WorkflowRunLeaseGrant` and `ResumedGrantSpec` (`ports.py:199–246`) both carry
      `boottime_expires_at_us: int | None = None` and `boot_id: str | None = None`, and
      `_record_grant_if_supported` (`restart.py:923–980`, called on auto-resume,
      `approve_resume_batch:2039`, and `workflow_resume:2433`) propagates both fields into every
      resumed grant.
    - `workflow_runs` adds `lease_boot_id TEXT` and `lease_boottime_expires_at_us INTEGER`, and
      `workflow_resume_batch_cards` adds `card_boot_id TEXT`, `card_boottime_expires_at_us INTEGER`,
      and per-entry pinned boottime deadlines in `entries_boottime_json TEXT` (idempotent Wave 1D
      migration on `open_workflow_store`).
  - **Complete dual-clock enforcement across ALL lease/card gates:**
    - **Shared helper `_is_persisted_lease_expired(run_row, *, wall_us, boottime_us, boot_id)`:**
      returns expired (`lease_expired` / `lease_boottime_expired` / `lease_boot_id_unprovable`) if
      `int(run["lease_expires_at_us"]) <= wall_us`, OR `run["lease_boot_id"] is None`, OR
      `run["lease_boottime_expires_at_us"] is None`, OR `run["lease_boot_id"] != boot_id`, OR
      `boottime_us >= int(run["lease_boottime_expires_at_us"])`.
    - **Wired into EVERY wall-only gate in live code:**
      1. `oc_workflow/restart.py` `boot_workflow_engine` / `_run_boot_transaction` /
         `_handle_single_boot_run_in_tx` (`:1395`)
      2. `oc_workflow/restart.py` `sweep_expired_paused_runs` (`:1534–1544`)
      3. `oc_workflow/restart.py` `_paused_run_exclusion_reasons_in_tx` (`:1802`)
      4. `oc_workflow/restart.py` `_precheck_approve_batch` & `approve_resume_batch` card expiry
         (`:2009`, `:2077`, enforcing `card_boot_id` + `card_boottime_expires_at_us`)
      5. `oc_workflow/restart.py` `_find_expired_batch_runs_in_tx` (`:2112–2123`)
      6. `oc_workflow/restart.py` `_resolve_resume_generation_in_tx` (`:2605`)
      7. `oc_workflow/inbox.py` `HumanInboxService.post_gate_in_tx` (`:2665`, sampling
         `read_pair_us()` + `boot_id()` via `self.clock`)
    - **`WorkflowLeasePort.verify_active_lease` across all 4 live callers:**
      - Extends signature with `boottime_us: int | None = None, boot_id: str | None = None`.
      - All 4 live callers (`engine.py:1110, 1326`, `probe.py:790/838` with `clock_port: ClockPort | None = None`
        defaulting to `TrustedClock()` when legacy `clock` is `None`, and `restart.py:2562`) pass
        `now_us=wall_us`, `boottime_us=boottime_us`, and `boot_id=current_boot_id`.
      - **`ControllerWorkflowLeasePort.verify_active_lease` requires non-`None` `grant.boottime_expires_at_us`
        and `grant.boot_id` unconditionally** (refusing fail-closed with
        `LeaseCheckUnavailableError("BOOTTIME_SAMPLE_REQUIRED")` if either the grant or caller omits
        boottime/boot_id metadata), enforces constant-time `boot_id == grant.boot_id`, and refuses
        `WorkflowLeaseError("LEASE_EXPIRED")` if `now_us >= grant.expires_at_us` OR
        `boottime_us >= grant.boottime_expires_at_us`.
      - `InMemoryWorkflowLeasePort.verify_active_lease` enforces the same fail-closed check whenever
        `grant.boottime_expires_at_us is not None` or `grant.boot_id is not None`.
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
       `actor.role` (authenticated provenance label for `inputs`)
     - `inputs`: closed 5-field mapping `{instance_name, repo_id, base_commit_sha, task_title, task_brief_md}`
       validated by `validate_run_parameters_wave1` with canonical equality:
       `compute_run_parameters_digest(inputs) == req.run_parameters_digest` and
       `inputs["instance_name"] == req.instance_name` (`maps_from: run_parameters_digest, instance_name`;
       `WorkflowRunLeaseRequest` adds optional `inputs: Mapping[str, str] | None = None`,
       `allowed_orchestrator_signals: frozenset[str] = frozenset()`, and
       `nudge_caps_json: str = '{"max_total":0}'`, populated by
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
     - `nudge_caps`: canonical closed dict matching `oc_workflow/ports.py:686` and
       `oc_workflow/restart.py:305–308, 462` (`{"max_total": 0}` in Wave 1, plus optional
       `"max_per_target_per_hour"` when configured)
     - `decisions_caps`: `{"max_spend_microusd": int}` (`maps_from: max_decisions_spend_microusd`)
     - `blind_check_caps`: `{"max_spend_microusd": int}` (`maps_from: max_blind_check_spend_microusd`)
     - `expires_at_ms`: strict positive `int` — the **lease's own** wall-clock deadline
       `(propose_wall_us + req.requested_ttl_us) // 1000` (`maps_from: requested_ttl_us`, strictly
       separate from the approval card's `TypedPayload.expires_at_ms`)
     - *(No `grant_generation`: minted only at invoke after approval, per DP-47.)*

2. **`workflow_resume_batch` covered body (DP-47 `ui-contract/WALKTHROUGH.md:739–763, 3341–3354`):**
   - Wave 1D extends `WorkflowResumeBatchEntry` (`oc_workflow/ports.py:265–281`),
     `compute_resume_batch_card_digest` (`ports.py:302–320`), `_mint_and_store_batch_card_in_tx` /
     `_validate_batch_entry_in_tx` (`restart.py:1881–1911, 2216–2275`), and
     `resume_batch_card_to_wire` (`dashboard_adapter.py:288–307`) with `target_scope` (canonical
     dict) and `allowed_orchestrator_signals` (`tuple[str, ...]`) so `card_digest`, the controller
     covered body, and the dashboard wire projection agree byte-for-byte.
   - **Top-level fields:**
     - `card_id`: opaque `str`
     - `card_digest`: 64-hex `str` (must match `compute_resume_batch_card_digest(...)`)
     - `daemon_incarnation`: 64-hex `str` (V12 fence)
     - `operator_session_id`: opaque `str`
     - `card_expires_at_us`: strict positive `int` (displayed card deadline `card_expires_at_us // 1000`)
     - `eligible_entries`: `list` with `len <= MAX_BATCH_CARD_ACTIVE_RUNS` (`16`; refused if `> 16`),
       each entry carrying all 17 fields of the updated `WorkflowResumeBatchEntry`:
       `run_id`, `workflow_id`, `instance_name` (`OperatorIdent`), `spec_digest`,
       `workflow_plan_digest`, `route_kind`, `reachable_effects` (sorted distinct `list[str]`, `<= 16`),
       `started_by_role` (`maps_from` -> `owner_role`), `autonomy`,
       `remaining_limits_json` (`maps_from` -> `remaining_limits`),
       `reserved_grant_generation` (`maps_from` -> `grant_generation`),
       `fresh_lease_expires_at_us` (`maps_from` -> `expires_at_ms` via `// 1000`),
       `target_scope`, `allowed_orchestrator_signals`, and the three fenced fields
       `state_version`, `last_event_seq`, `head_hash`.
     - `excluded_runs_with_reasons`: `list` of `{run_id, workflow_id, exclusion_reasons, state_version}`
       (matching `ExcludedPausedRun`).

### Choice 5 — Actor translation, `WorkflowLeasePort` contract, commit/recovery boundary, lock order, and strictly local-only `<1s` revocation
- **Trusted actor translation & identifier boundary (`oc_workflow.ports.Principal` -> `oc_controller.Principal`):**
  - `ControllerWorkflowLeasePort` is initialized with host-trusted controller bindings:
    `proposer_job: oc_controller.Principal` (registered `oc_controller.Role.JOB` channel for
    host-internal workflow proposals/invokes), `worker_enrollment: str`, and a registered
    `oc_controller.Proposal(Intent.APPLY_ONCE, alias="workflow_lease_engine", reference="ref_workflow_apply")`
    whose `target_revision` tracks `daemon_incarnation`.
  - **Identifier grammar boundary (`oc_controller._ID` vs `OPAQUE_ID_RE`):** `oc_controller._ID`
    permits `^[A-Za-z0-9_-]{1,64}$` (`oc_controller.py:260`), which is a strict subset of
    `oc_workflow.canonical.OPAQUE_ID_RE` (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`). Before translating
    an `oc_workflow` `OPERATOR` into `oc_controller.Principal(oc_controller.Role.OPERATOR, actor.identifier)`,
    `ControllerWorkflowLeasePort` explicitly checks `^[A-Za-z0-9_-]{1,64}$` with zero lossy
    rewriting or truncation, failing closed with `WorkflowAuthError("INVALID_CONTROLLER_PRINCIPAL_ID", ...)`
    if the operator identifier contains `.` or exceeds 64 characters.
  - Incoming `oc_workflow.ports.Principal` is never passed blindly to `Controller`:
    - `propose_run_lease`: requires `actor.role == Role.OPERATOR`, `actor.channel in ("dashboard_http", "local_cli_attended")`,
      valid controller principal ID, and `actor.identifier == req.owner_principal` (fail closed
      `WorkflowAuthError` otherwise). Binds `requested_by = actor.identifier` and
      `owner_role = "operator"` in the covered body, then calls
      `controller.propose_typed(self._proposer_job, ...)`.
    - `decide_and_invoke_*` / `revoke_pending_proposal`: requires `actor.role == Role.OPERATOR` and
      valid controller principal ID, translates to
      `oc_controller.Principal(oc_controller.Role.OPERATOR, actor.identifier)` so
      `Controller._operator(...)` enforces worker-operator ownership (`Denied` on mismatch), and
      invokes via `self._proposer_job` after `State.APPROVED`.
- **Fail-closed mapping for every `WorkflowLeasePort` method (`oc_workflow/ports.py:360`):**
  | Method | Allowed caller / channel | Behavior in `ControllerWorkflowLeasePort` |
  |---|---|---|
  | `propose_run_lease` | `OPERATOR` on `dashboard_http` or `local_cli_attended` | Validates closed body + `inputs` + controller ID, pins `propose_boot_id` + `covered_lease_boottime_expires_at_us`, enforces `_InFlightProposal` dedup, calls `controller.propose_typed(proposer_job, ..., kind="workflow_run_lease")`. Zero `workflow_runs` row. |
  | `mint_operator_lease` | `OPERATOR` on `local_cli_attended` only | Validates `OperatorDisplayConfirmation` digests, allocates durable `grant_generation` in `txn`, samples `(boottime_us, wall_us)` + `boot_id`, mints dual-clock `WorkflowRunLeaseGrant` (refuses `dashboard_http` with `WorkflowAuthError`). |
  | `mint_auto_observer_lease` | `OPERATOR` or `ORCHESTRATOR` with `autonomy == "observe_only"` and `reachable_effects <= OBSERVE_ONLY_ALLOWED_EFFECTS` | Allocates durable `grant_generation` in `txn`, mints dual-clock `WorkflowRunLeaseGrant` (fails closed on any mutating effect). |
  | `verify_active_lease` | Host engine / probe / restart (`engine.py`, `probe.py`, `restart.py`) | Checks local `_grants[run_id]` under `adapter._lock`: present, not revoked, unconditionally non-`None` `boottime_expires_at_us` & `boot_id`, `now_us < expires_at_us`, `boottime_us < boottime_expires_at_us`, `boot_id == grant.boot_id`, `grant_generation`, `daemon_incarnation`, and all 6 pins. |
  | `revoke_lease` | `OPERATOR` (any run) or `ORCHESTRATOR` (own run only) | **Strictly local-only** under `adapter._lock` (zero `Controller._lock` calls): authorizes against active `_grants[run_id]` or pending proposal for `run_id` (`LEASE_NOT_FOUND` if neither exists), adds `run_id` to `_revoked_run_ids`, marks `_grants[run_id]` `revoked=True` if present, records `WorkflowLeaseRevocation`. Guaranteed `<1s` even during a stalled `dispatch()`. |
  | `revoke_pending_proposal` | `OPERATOR` | Explicit pre-invoke controller revocation path: records local revocation tombstone if `run_id` known, calls `controller.revoke(ctrl_operator, request_id)` outside `adapter._lock`, and settles pending `instance_name`. |
  | `release_run_lease_in_tx` | Host-internal terminal cleanup | Releases matching `(run_id, grant_generation)` directly under `adapter._lock` without calling `Controller.revoke`. |
  | `has_active_human_input_lease` | Host probe / dispatch | Delegates to injected checker; fails closed (`True`) if checker raises or is unavailable. |
  | `propose_resume_batch` / `decide_and_invoke_resume_batch` | `OPERATOR` (`dashboard_http` / `local_cli_attended`) | Proposes `workflow_resume_batch` via `propose_typed`; on `APPROVE`, invokes single-tx `WorkflowRestartController.approve_resume_batch` and registers dual-clock resumed grants. |
- **Atomic SQLite admission commit & DP-49/50 controller receipt / recovery boundary:**
  - `Controller.invoke()` keeps its exact `Status` return type and calls
    `FixtureAdapter.dispatch(attempt, payload)` under `Controller._lock`.
  - The single SQLite `BEGIN IMMEDIATE` transaction IS the durable effect and journal for
    `APPLY_ONCE`:
    - **Pre-admit revocation guard:** Before calling `admit_fn` (or `approve_resume_batch`),
      `dispatch` acquires `adapter._lock` briefly and checks whether `run_id` (or all target runs)
      is already in `_revoked_run_ids`. If revoked pre-commit, it records a `DEFINITE_FAILURE`
      receipt, settles `_pending_by_instance`, and returns `Outcome.DEFINITE_FAILURE` with **zero
      SQLite writes**.
    - **Single-tx commit:** Executes `admit_fn` (for `workflow_run_lease`: inserts `workflow_runs`
      carrying `lease_request_id = attempt.request_id`, `lease_boot_id`, and
      `lease_boottime_expires_at_us`) or `WorkflowRestartController.approve_resume_batch` (for
      `workflow_resume_batch`: sets `workflow_resume_batch_cards.consumed_at_us` and updates
      resumed runs' `lease_boot_id` + `lease_boottime_expires_at_us`).
    - **Definite refusal before commit** (cap exceeded, name taken, `CARD_SUPERSEDED`, expired
      lease/boottime, boot mismatch): SQLite rolls back (zero rows mutated), adapter stores a
      `DEFINITE_FAILURE` receipt, settles `_pending_by_instance`, and returns
      `Outcome.DEFINITE_FAILURE` -> Controller clears `_fences` and sets `State.FAILED`.
    - **Commit succeeded:** Adapter acquires `adapter._lock` (strictly `Controller._lock ->
      adapter._lock`) and re-checks `_revoked_run_ids`. If `run_id` was revoked concurrently while
      `admit_fn` ran, stores the grant with `revoked=True` (never active) and immediately marks the
      SQLite run `'revoked'` in a follow-up transaction so no un-revoked grant or run is
      resurrected. Otherwise stores the active grant + `SUCCEEDED` receipt, settles
      `_pending_by_instance`, and returns `Outcome.SUCCEEDED` -> Controller clears `_fences` and
      sets `State.SUCCEEDED`. The outer `decide_and_invoke_*` reads the settled receipt for
      `request_id` and returns `(status, grant_or_grants)`.
    - **Uncertain outcome (`Exception` or `Outcome.UNKNOWN`):** Controller transitions to
      `State.UNCERTAIN`, keeps `request.consumed = True`, and holds ONLY this request's
      `effect_key() == (Operation.APPLY, target, scope)` in `Controller._fences` (where `scope` is
      `f"workflow_run_lease:{run_id}"` or `f"workflow_resume_batch:{card_id}"`).
      `_pending_by_instance[instance_name]` remains fenced while `UNCERTAIN`.
    - **Deterministic `reconcile(attempt, payload)`:**
      - For `workflow_run_lease`: queries SQLite `workflow_runs` by `lease_request_id = attempt.request_id`.
        If row present -> check `status` and `_revoked_run_ids`: rebuild grant as `revoked=True` if
        SQLite `status` is terminal/`'revoked'` or `run_id in _revoked_run_ids` (never resurrecting
        an active grant!), settle pending fence, return `Outcome.SUCCEEDED`. If store is healthy
        and row absent -> settle pending fence, return `Outcome.DEFINITE_FAILURE`. If store
        degraded/unavailable -> return `Outcome.UNKNOWN`.
      - For `workflow_resume_batch`: queries `workflow_resume_batch_cards` matching
        `(card_id, daemon_incarnation, card_digest)` AND requires **`consumed_at_us IS NOT NULL`**
        (because `_mint_and_store_batch_card_in_tx` inserts the row at mint time with
        `consumed_at_us = NULL`!). If `consumed_at_us IS NOT NULL` -> check each resumed run's
        SQLite `status` and `_revoked_run_ids` (only rebuilding active grants for still-`'running'`,
        non-revoked runs!), settle fence, return `Outcome.SUCCEEDED`. If store is healthy and
        `consumed_at_us IS NULL` (or card row absent) -> settle fence, return
        `Outcome.DEFINITE_FAILURE`. If store degraded/unavailable -> return `Outcome.UNKNOWN`.
  - `propose_typed` enforces the exact same `proposal_budget` and
    `_reserved_events + _EVENTS_PER_REQUEST > _event_limit` -> `CapacityExceeded()` guards as
    `propose()`.
- **Strict lock ordering (no ABBA deadlock):**
  - Global lock order is strictly **`Controller._lock` -> `ControllerWorkflowLeasePort._lock`**.
  - `ControllerWorkflowLeasePort` **NEVER** holds `adapter._lock` across any `Controller` call.
  - Concurrent `propose_run_lease` calls for the same `instance_name` use a short-locked
    `_InFlightProposal` sentinel swapped after `controller.propose_typed` returns (and rolled back
    on error).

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
    payload = TypedPayload(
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
     actor.identifier matches ^[A-Za-z0-9_-]{1,64}$, actor.identifier == req.owner_principal.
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
  4. Sample (propose_boot_us, propose_wall_us) = clock.read_pair_us() (CLOCK_BOOTTIME first)
     and propose_boot_id = clock.boot_id().
     Compute covered_lease_expires_at_ms = (propose_wall_us + req.requested_ttl_us) // 1000 (floor)
     and pin covered_lease_boottime_expires_at_us = propose_boot_us + req.requested_ttl_us.
     Build closed workflow_run_lease body (all DP-47 material fields + authenticated requested_by /
     owner_role + schema consts + nudge_caps {"max_total": 0} + expires_at_ms=covered_lease_expires_at_ms).
     Choose approval card_ttl_ms (strict int, 0 < card_ttl_ms <= controller._lifetime).
  5. OUTSIDE adapter._lock, call controller.propose_typed(
       self._proposer_job, self._proposal_template, kind="workflow_run_lease",
       body=body, ttl_ms=card_ttl_ms
     ).
     - On exception: re-acquire adapter._lock, remove only our _InFlightProposal sentinel, re-raise.
     - On success: re-acquire adapter._lock, replace sentinel with _PendingLeaseProposal (storing
       request_id, req, propose_boot_id, covered_lease_expires_at_ms, covered_lease_boottime_expires_at_us).
       Zero workflow_runs row is inserted.
  6. Return WorkflowLeaseProposalReceipt.

decide_and_invoke_run_lease(operator, request_id, revision, digest, decision, *, admit_fn):
  1. Require operator.role == OPERATOR and operator.identifier matches ^[A-Za-z0-9_-]{1,64}$;
     translate to oc_controller.Principal(OPERATOR, operator.identifier).
  2. OUTSIDE adapter._lock, call controller.decide(ctrl_operator, request_id, revision, digest, decision).
  3. If REJECTED / EXPIRED / STALE: settle_proposal(request_id) under adapter._lock; return (status, None).
  4. If APPROVED: OUTSIDE adapter._lock, call controller.invoke(self._proposer_job, request_id).
     Inside FixtureAdapter.dispatch(attempt, payload) (called under Controller._lock):
       - NEVER read payload.expires_at, payload.incarnation, payload.pin.alias_generation,
         or payload.pin.revision (V12 fence rule). Look up pending record by attempt.request_id.
       - Pre-admit revocation check under adapter._lock: if pending.run_id in _revoked_run_ids,
         record DEFINITE_FAILURE receipt, settle pending instance_name, return Outcome.DEFINITE_FAILURE
         (ZERO SQLite writes).
       - Sample (invoke_boot_us, invoke_wall_us) = clock.read_pair_us() and current_boot_id = clock.boot_id().
       - Fail closed (DEFINITE_FAILURE) if current_boot_id != pending.propose_boot_id or
         invoke_boot_us >= pending.covered_lease_boottime_expires_at_us.
       - Compute grant_expires_at_us = min(
           invoke_wall_us + pending.req.requested_ttl_us,
           pending.covered_lease_expires_at_ms * 1000,
         ).
       - If invoke_wall_us >= grant_expires_at_us:
         record DEFINITE_FAILURE receipt, settle pending instance_name, return Outcome.DEFINITE_FAILURE.
       - Compute remaining_us = grant_expires_at_us - invoke_wall_us (> 0) and clamp
         grant_boottime_expires_at_us = min(
           pending.covered_lease_boottime_expires_at_us,
           invoke_boot_us + remaining_us,
         ).
       - Execute admit_fn(request_id=attempt.request_id, grant_expires_at_us=...,
         grant_boottime_expires_at_us=..., boot_id=current_boot_id) in ONE SQLite BEGIN IMMEDIATE tx:
           - On definite policy/cap/name refusal: record DEFINITE_FAILURE receipt, settle pending,
             return Outcome.DEFINITE_FAILURE (SQLite rolled back, zero rows).
           - On commit success: acquire adapter._lock (strictly Controller._lock -> adapter._lock):
               - Re-check pending.run_id in _revoked_run_ids:
                 if concurrently revoked, store grant with revoked=True and mark SQLite run revoked;
                 else store active _grants[run_id].
               - Record SUCCEEDED receipt, settle pending instance_name, release adapter._lock,
                 return Outcome.SUCCEEDED.
  5. Read settled receipt for request_id under adapter._lock and return (status, receipt.grant).

revoke_lease(actor, run_id, reason):
  1. Acquire ONLY adapter._lock (NEVER calls Controller; NEVER waits on Controller._lock):
     - Look up grant = _grants.get(run_id) and pending = _pending_by_run_id.get(run_id).
     - If both are None: raise WorkflowLeaseError("LEASE_NOT_FOUND", ...).
     - Authorize actor (OPERATOR any run; ORCHESTRATOR only if owner_role == "orchestrator" and
       owner_principal == actor.identifier on whichever record exists; else WorkflowAuthError).
     - Add run_id to _revoked_run_ids tombstone set.
     - If grant is not None: _grants[run_id] = replace(grant, revoked=True).
     - Append WorkflowLeaseRevocation (grant.grant_generation if grant else 0) and return.
     # Local fence is immediately live (<1s guaranteed even when Controller._lock is stalled).
```

---

## 4. Failure and recovery paths

1. **Clock failure / invalid sample:** `Controller._now_pair()` rejects exceptions, `bool`,
   negative ints, and ints `> _MAX_TICKS` with `Unavailable`; `_live()` returns
   `Reason.UNAVAILABLE`; no approval or dispatch succeeds.
2. **Independent wall-clock skew & backward wall jump across propose, restart, and resume:**
   - Wall clock jumps past `expires_at_ms` while `CLOCK_BOOTTIME` is frozen -> `Reason.EXPIRED` /
     `LEASE_EXPIRED`.
   - `CLOCK_BOOTTIME` advances past `expires_at` / `boottime_expires_at_us` while wall clock is
     frozen -> `Reason.EXPIRED` / `LEASE_EXPIRED`.
   - Wall clock steps backward between propose and invoke, or between `build_resume_batch_card` and
     `approve_resume_batch` -> clamped by pinned `covered_lease_boottime_expires_at_us` /
     `pinned_entry_boottime_exp`, so boottime deadlines can never inflate.
   - Wall clock steps backward across same-boot daemon restart -> revoked via persisted
     `lease_boottime_expires_at_us` across `boot_workflow_engine`, `sweep_expired_paused_runs`,
     `_paused_run_exclusion_reasons_in_tx`, `_find_expired_batch_runs_in_tx`,
     `_resolve_resume_generation_in_tx`, and `HumanInboxService.post_gate_in_tx`.
   - Host reboot (`boot_id` changed) or missing persisted `lease_boot_id` /
     `lease_boottime_expires_at_us` -> fails closed (`lease_boot_id_unprovable`), never
     auto-resuming or resuming on unprovable wall time alone.
3. **Host suspend / sleep:** `CLOCK_BOOTTIME` advances across suspend; if wall clock moved with it,
   the request/lease expires at the earlier of the two deadlines; if wall clock did not move, it
   still expires at the `CLOCK_BOOTTIME` deadline.
4. **Missing `boottime_us` or `boot_id` on dual-clock grant:** `ControllerWorkflowLeasePort.verify_active_lease`
   fails closed unconditionally with `LeaseCheckUnavailableError("BOOTTIME_SAMPLE_REQUIRED")`.
5. **Controller restart inside one daemon life:** A new `Controller` gets a fresh 32-hex
   `incarnation`. Request IDs embed `incarnation`, so all IDs are disjoint and any `decide`/`invoke`
   naming a pre-restart `request_id` raises `Denied`.
6. **`UNCERTAIN` dispatch & SQLite recovery:** If `dispatch` raises or returns `Outcome.UNKNOWN`,
   `Controller` holds only that request's `(Operation.APPLY, target, scope)` fence and the adapter
   keeps `_pending_by_instance[instance_name]` fenced; `reconcile(attempt, payload)` checks
   `workflow_runs` by `lease_request_id` (and `status` / `_revoked_run_ids`) or
   `workflow_resume_batch_cards` requiring `consumed_at_us IS NOT NULL` (never treating an
   unconsumed minted card row as `SUCCEEDED` and never resurrecting a revoked/terminal run).
7. **Stalled dispatch vs `<1s` revocation:** `revoke_lease` is strictly local-only under
   `adapter._lock` (zero `Controller._lock` calls); pre-admit `_revoked_run_ids` check aborts
   before SQLite writes, and post-commit re-check prevents resurrecting a concurrently revoked run.
8. **Fence-read discipline (V12):** `Payload.incarnation`, `Payload.expires_at`,
   `Pin.alias_generation`, and `Pin.revision` are read only in `_live()`, `Payload.digest()`, and
   whole-record equality across `oc_controller.py` and `oc_workflow/controller_adapter.py`;
   `asdict`, `getattr`, `vars`, and `__dict__` over `Payload`/`TypedPayload`/`Pin` appear nowhere
   except `Payload.digest()`.

---

## 5. Verification plan

1. **Dual-clock skew, suspend, no-inflation & restart matrix (`tests/test_oc_workflow_controller_adapter.py`):**
   - Tests all 5 DP-47 clock cases on `oc_controller.Controller`, `oc_workflow.ports.SystemClock` /
     `TrustedClock`, `ControllerWorkflowLeasePort`, and all 4 live `verify_active_lease` callers
     (`engine.py`, `probe.py`, `restart.py`).
   - Tests backward wall-clock jump between `propose_run_lease` and `invoke` AND between
     `build_resume_batch_card` and `approve_resume_batch` (verifying boottime deadlines never
     inflate past pinned TTL).
   - Tests backward wall-clock step across same-boot daemon restart (`boot_workflow_engine`,
     `sweep_expired_paused_runs`, `_paused_run_exclusion_reasons_in_tx`,
     `_find_expired_batch_runs_in_tx`, `_resolve_resume_generation_in_tx`, and
     `HumanInboxService.post_gate_in_tx`), host reboot (`boot_id` changed ->
     `lease_boot_id_unprovable`), missing persisted boottime metadata, missing `boottime_us`/`boot_id`
     in `verify_active_lease`, `ResumedGrantSpec` boottime propagation, and card TTL != lease TTL
     when lease TTL exceeds `Controller._lifetime`.
2. **AST static & V12(3) resume-path fence audits:**
   - Assert `oc_controller.py` and `oc_workflow/ports.py` call `CLOCK_BOOTTIME` (`clock_gettime_ns`)
     and contain zero references to `time.monotonic`, `time.monotonic_ns`, or `CLOCK_MONOTONIC*`.
   - Assert `Payload.incarnation`, `Payload.expires_at`, `Pin.alias_generation`, and `Pin.revision`
     are read ONLY in `_live()`, `Payload.digest()`, and whole-record equality across
     `oc_controller.py` and `oc_workflow/controller_adapter.py`, and `asdict`/`getattr`/`vars`/`__dict__`
     over `Payload`/`TypedPayload`/`Pin` appear only in `Payload.digest()`.
   - Run the V12(3) resume-path fence walk + `resume-fence-walk-mutant` (`prdn-resume-fence-walk`)
     against `oc_workflow/restart.py` (`build_resume_batch_card` and `approve_resume_batch`).
3. **V12 material-field twin, actor-translation & `format_version` tests:**
   - Mutating every material field (including `requested_by`, `owner_role`, each of the 5 `inputs`
     fields, `allowed_orchestrator_signals`, `nudge_caps`, `expires_at_ms`, `reachable_effects`,
     `lane_caps`, `target_scope`) in `workflow_run_lease` and `workflow_resume_batch` produces a
     distinct `body_digest` and `TypedPayload.digest()`.
   - Rejects tampered `body_digest`, mismatched `inputs` vs `run_parameters_digest`, unknown/missing
     fields, non-const `semantics_version`/`is_resume_batch`/`resume_from_run_id`, invalid
     `format_version`, `View.body` nested mutation attempts, and invalid controller principal IDs
     (`.` or `>64` chars) or unauthorized actor/channel translations.
   - Asserts v1 `Payload` (`asdict(view.payload)`) and `tests/test_controller_core.py` pass
     100% unchanged, and v1 `propose()` + `_revocation_ticks()` work with `default_boottime_wall_clock()`.
4. **End-to-end Flow A, Option A resume, SQLite recovery & stalled-dispatch revocation tests:**
   - Propose -> zero `workflow_runs` row -> concurrent barrier same-`instance_name` ->
     `START_ALREADY_PENDING` (zero ABBA deadlock) -> reject/expire settles `instance_name` ->
     approve + invoke commits `workflow_runs` + mints dual-clock grant atomically -> `UNCERTAIN`
     dispatch fences only that `run_id`/`card_id` and blocks duplicate `instance_name` ->
     `_reconcile` settles from SQLite (committed-present, definitely-absent, unconsumed minted
     `workflow_resume_batch_cards` row with `consumed_at_us IS NULL` -> `DEFINITE_FAILURE`, and
     revoked/terminal run never resurrected as active grant).
   - **Stalled-dispatch & pre-admit revocation tests:**
     - Barrier stalls `dispatch()` while holding `Controller._lock`; another thread calls
       `revoke_lease()` and returns immediately (`<100ms`, zero `Controller._lock` contention),
       `verify_active_lease` fails closed immediately, and releasing the barrier never resurrects
       an active grant or un-revoked SQLite run.
     - Revoking a pending proposal before `dispatch()` enters `admit_fn` returns
       `Outcome.DEFINITE_FAILURE` with zero `workflow_runs` rows inserted.
   - Option A restart `WorkflowResumeBatchCard` (including `target_scope` and
     `allowed_orchestrator_signals`) -> controller `workflow_resume_batch` proposal -> approve +
     invoke resumes exact eligible set with persisted dual-clock deadlines; second approve fails
     `Conflict`; `> 16` eligible entries refused; held-apart drift fails `CARD_SUPERSEDED`;
     controller restart yields disjoint request IDs and `Denied` on old IDs.
5. **Regression gates:**
   - `tests/test_controller_core.py` (unchanged), `tests/test_oc_workflow_*.py` (tmpfs + real Btrfs),
     `tests/test_ci*.py`, `tools/ci/run.py` registration, and real-Podman `tests/security.sh`.
