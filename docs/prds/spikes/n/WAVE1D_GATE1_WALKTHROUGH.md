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
     and their wall-clock deadline (`expires_at_ms` / `expires_at_us`), sampled via bracketed
     `CLOCK_BOOTTIME` reads (`boot_before -> wall -> boot_after`) inside a single clock-callback
     invocation so issuance uses `boot_before` (cannot inflate) and expiry enforcement uses
     `boot_after` (cannot miss an inter-read pause crossing the deadline).
   - Neither `oc_controller.py` nor `oc_workflow/ports.py` may reference `time.monotonic`,
     `time.monotonic_ns`, or `CLOCK_MONOTONIC*` (verified by an AST test).
   - `SystemClock` in `oc_workflow/ports.py` is upgraded with `CLOCK_BOOTTIME` (`boottime_us()`),
     bracketed and paired sampling (`read_bracket_us()`, `read_pair_us()`), and host boot identity
     (`boot_id()` via `/proc/sys/kernel/random/boot_id`), and `TrustedClock = SystemClock` is
     exported in both `oc_workflow/ports.py` and `oc_workflow/__init__.py` so existing
     `SystemClock` callers and UI-contract V12 (`prdn-trustedclock-boottime`) align.
   - `workflow_runs` persists `lease_boot_id` and `lease_boottime_expires_at_us`, and
     `workflow_resume_batch_cards` persists `card_boot_id`, `card_boottime_expires_at_us`,
     `entries_boottime_json`, and `consuming_request_id` (via idempotent Wave 1D schema migration)
     so every lease, card, and reconciliation check across `oc_workflow/restart.py`,
     `oc_workflow/inbox.py`, `oc_workflow/engine.py`, and `oc_workflow/probe.py` enforces
     dual-clock expiry and fails closed whenever boot identity or boottime liveness cannot be
     proved.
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
     commit + controller `APPLY_ONCE` receipt/reconciliation bound to `attempt.request_id`,
     crash-safe local-first `<1s` revocation fencing (with zero DB/controller I/O under
     `adapter._lock`), and restart incarnation fencing.
   - Extends `WorkflowResumeBatchEntry` (`ports.py`), `compute_resume_batch_card_digest`
     (`ports.py`), `_mint_and_store_batch_card_in_tx` / `_validate_batch_entry_in_tx`
     (`restart.py`), and `resume_batch_card_to_wire` (`dashboard_adapter.py`) with frozen
     `target_scope: EffectiveTargetScope` and `allowed_orchestrator_signals: tuple[str, ...]` so
     the digest, controller body, and wire view cover all DP-47 resume fields.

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

### Choice 2 — Bracketed `CLOCK_BOOTTIME` + wall clock on `Controller` (no stale first read)
- **Proposed:**
  - Linux has no single syscall returning both `CLOCK_BOOTTIME` and `CLOCK_REALTIME` atomically.
    If `CLOCK_BOOTTIME` were sampled only *before* `time.time_ns()`, a scheduler pause between the
    two reads combined with earlier skew or a backward wall-clock step could leave the first
    boottime read stale and let an expired approval pass.
  - Therefore, `oc_controller.py` defines **bracketed sampling** (`boot_before -> wall -> boot_after`):
    ```python
    def default_boottime_wall_bracket_clock() -> tuple[int, int, int]:
        boot_before_ms = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000
        wall_ms = time.time_ns() // 1_000_000
        boot_after_ms = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000
        return boot_before_ms, wall_ms, boot_after_ms

    def default_boottime_wall_clock() -> tuple[int, int]:
        _, wall_ms, boot_after_ms = default_boottime_wall_bracket_clock()
        return boot_after_ms, wall_ms
    ```
    - **Trailing `boot_after_ms` for expiry enforcement (`_live`):** `boot_after_ms` is always
      read **after** `wall_ms`. Any inter-read pause that crosses the boottime deadline makes
      `boot_after_ms >= payload.expires_at` -> strictly `Reason.EXPIRED`, even under a backward
      wall-clock step or prior skew.
    - **Leading `boot_before_ms` for deadline issuance (`propose`, `propose_typed`):** using
      `boot_before_ms` ensures an inter-read pause can never inflate an issued boottime deadline;
      `expires_at_ms` uses floor division (`// 1_000_000`).
    - `default_boottime_wall_clock()` preserves the V12 `(ticks, ms)` 2-tuple signature while
      returning the trailing `boot_after_ms` read after `wall_ms` (and production `Controller`
      instances default to `default_boottime_wall_bracket_clock` when constructed for Wave 1D).
  - `Controller._now_sample() -> tuple[int, int | None, int]` invokes `self._clock()` **once** per
    evaluation and accepts:
    - a 3-tuple `(boot_before_ms, wall_ms, boot_after_ms)` of strict `int`s with
      `0 <= boot_before_ms <= boot_after_ms <= _MAX_TICKS` and `0 <= wall_ms <= _MAX_TICKS`,
    - a 2-tuple `(ticks, wall_ms)` of strict `int`s with `0 <= ticks <= _MAX_TICKS` and
      `0 <= wall_ms <= _MAX_TICKS` (returns `(ticks, wall_ms, ticks)`, supporting DP-47 / V12
      injected 2-tuple test clocks), or
    - a legacy single strict `int` `ticks` (`0 <= ticks <= _MAX_TICKS`, returns `(ticks, None, ticks)`).
    - Any exception, wrong type (including `bool`), `boot_after < boot_before`, negative value, or
      value `> _MAX_TICKS` raises `Unavailable()`.
  - `Controller._now()` delegates to `self._now_sample()[0]` (leading tick for legacy v1 `propose()`
    and `_revocation_ticks()`) so v1 operations work seamlessly on paired/bracketed clocks.
  - `format_version = 2` proposals (`propose_typed(...)`) **require** `wall_ms is not None`
    (fail closed with `Unavailable()` otherwise) and compute `expires_at = boot_before_ms + ttl_ms`
    and `expires_at_ms = wall_ms + ttl_ms`.
  - `_live(request)` invokes `self._now_sample()` **once** (after resolving the pin) across
    `decide`, `invoke`, `view`, `status`, and `_complete_invocation`, enforcing the **last**
    (`boot_after_ms`) sample:
    ```python
    _, now_ms, now_boot_after = self._now_sample()
    if now_boot_after >= payload.expires_at:
        return Reason.EXPIRED
    if isinstance(payload, TypedPayload):
        if now_ms is None or now_ms >= payload.expires_at_ms:
            return Reason.EXPIRED
    ```

### Choice 3 — Dual-clock lease expiry, pinned boottime deadlines, durable boot identity & complete wall-gate coverage
- **Proposed:**
  - `ClockPort` keeps `wall_us() -> int` and adds:
    - `boottime_us() -> int`
    - `read_bracket_us() -> tuple[int, int, int]` returning `(boot_before_us, wall_us, boot_after_us)`
      (sampling `CLOCK_BOOTTIME` -> `time.time_ns()` -> `CLOCK_BOOTTIME`)
    - `read_pair_us() -> tuple[int, int]` returning `(boot_after_us, wall_us)` (delegating to
      `read_bracket_us()` so callers always receive the trailing boottime read after wall time)
    - `boot_id() -> str` returning the host boot UUID (from `/proc/sys/kernel/random/boot_id`,
      stripped ASCII non-empty string; fails closed if unreadable).
  - `SystemClock` in `oc_workflow/ports.py` implements all five methods using
    `time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000` (zero `time.monotonic` / `CLOCK_MONOTONIC*`).
    `TrustedClock = SystemClock` is exported in `oc_workflow/ports.py` and `oc_workflow/__init__.py`.
  - `FakeClock` adds `_boottime_us`, `_boot_id`, and an optional test hook `_inter_read_pause_us`
    (so tests can inject an exact pause between `wall_us` and `boot_after_us` crossing an expiry
    deadline!), alongside `boottime_us()`, `read_bracket_us()`, `read_pair_us()`, `boot_id()`,
    `advance_boottime_us(delta)`, `step_wall_us(delta)`, and
    `simulate_reboot(new_boot_id=..., reset_boottime_us=0)`.
  - **No boottime inflation on backward wall jumps (pin boottime deadlines at propose/mint time using `boot_before_us`):**
    - **`workflow_run_lease`:** `propose_run_lease` calls `clock.read_bracket_us()` ->
      `(propose_boot_before, propose_wall, _)` + `propose_boot_id = clock.boot_id()`, computes
      `covered_lease_expires_at_ms = (propose_wall + req.requested_ttl_us) // 1000`, AND pins
      `covered_lease_boottime_expires_at_us = propose_boot_before + req.requested_ttl_us` +
      `propose_boot_id` on `_PendingLeaseProposal`. At invoke (`dispatch`), it calls
      `clock.read_bracket_us()` -> `(invoke_boot_before, invoke_wall, invoke_boot_after)` +
      `current_boot_id`, fails closed (`Outcome.DEFINITE_FAILURE`) if
      `current_boot_id != propose_boot_id`,
      `invoke_boot_after >= covered_lease_boottime_expires_at_us`, or
      `invoke_wall >= grant_expires_at_us`, and clamps:
      `grant_boottime_expires_at_us = min(covered_lease_boottime_expires_at_us, invoke_boot_before + remaining_us)`.
    - **`workflow_resume_batch`:** `build_resume_batch_card` calls `clock.read_bracket_us()` ->
      `(mint_boot_before, mint_wall, _)` + `card_boot_id = clock.boot_id()`, persists
      `card_boot_id` and `card_boottime_expires_at_us = mint_boot_before + self.card_ttl_us` on
      `workflow_resume_batch_cards`, AND pins per-entry `fresh_lease_boottime_expires_at_us`
      (`mint_boot_before + fresh_lease_ttl_us` when renewing, or the verified same-boot
      `int(run["lease_boottime_expires_at_us"])` when keeping the existing lease). In
      `approve_resume_batch`, it calls `clock.read_bracket_us()` ->
      `(resume_boot_before, resume_wall, resume_boot_after)` + `current_boot_id`, fails closed on
      `current_boot_id != card_boot_id`, `resume_boot_after >= card_boottime_expires_at_us`,
      `resume_wall >= card_expires_at_us`, `resume_boot_after >= pinned_entry_boottime_exp`, or
      `resume_wall >= entry.fresh_lease_expires_at_us`, and clamps:
      `fresh_boottime_expires_at_us = min(pinned_entry_boottime_exp, resume_boot_before + (entry.fresh_lease_expires_at_us - resume_wall))`.
  - **Persistence & `ResumedGrantSpec` parity:**
    - `WorkflowRunLeaseGrant` and `ResumedGrantSpec` (`ports.py:199–246`) both carry
      `boottime_expires_at_us: int | None = None` and `boot_id: str | None = None`, and
      `_record_grant_if_supported` (`restart.py:923–980`, called on auto-resume,
      `approve_resume_batch:2039`, and `workflow_resume:2433`) propagates both fields into every
      resumed grant.
    - `workflow_runs` adds `lease_boot_id TEXT` and `lease_boottime_expires_at_us INTEGER`, and
      `workflow_resume_batch_cards` adds `card_boot_id TEXT`, `card_boottime_expires_at_us INTEGER`,
      `entries_boottime_json TEXT`, and `consuming_request_id TEXT` (idempotent Wave 1D migration
      on `open_workflow_store`), plus `workflow_lease_revocations` table for durable SQLite
      revocation records.
  - **Complete dual-clock enforcement across ALL lease/card gates (using trailing `boot_after_us`):**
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
         `self._clock.read_pair_us()` + `self._clock.boot_id()` or receiving `(boottime_us, boot_id)`
         from callers consistently)
    - **`WorkflowLeasePort.verify_active_lease` across all 4 live callers:**
      - Extends signature with `boottime_us: int | None = None, boot_id: str | None = None`.
      - All 4 live callers (`engine.py:1110, 1326`, `probe.py:790/838` with `clock_port: ClockPort | None = None`
        defaulting to `TrustedClock()` when legacy `clock` is `None`, and `restart.py:2562`) pass
        `(boottime_after_us, wall_us)` from `read_pair_us()` and `boot_id=current_boot_id`.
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
     `resume_batch_card_to_wire` (`dashboard_adapter.py:288–307`) with frozen
     `target_scope: EffectiveTargetScope` (keeping `WorkflowResumeBatchEntry` immutable/hashable
     while `asdict()` emits the canonical dict) and `allowed_orchestrator_signals: tuple[str, ...]`
     so `card_digest`, the controller covered body, and the dashboard wire projection agree
     byte-for-byte.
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

### Choice 5 — Actor translation, `WorkflowLeasePort` contract, request-bound commit/reconcile, lock order, and crash-safe local-first `<1s` revocation
- **Trusted actor translation & identifier boundary (`oc_workflow.ports.Principal` -> `oc_controller.Principal`):**
  - `ControllerWorkflowLeasePort` is initialized with host-trusted controller bindings:
    `proposer_job: oc_controller.Principal` (registered `oc_controller.Role.JOB` channel for
    host-internal workflow proposals/invokes), `worker_enrollment: str`, and a registered
    `oc_controller.Proposal(Intent.APPLY_ONCE, alias="workflow_lease_engine", reference="ref_workflow_apply")`
    whose `target_revision` tracks `daemon_incarnation`.
  - **Identifier grammar boundary (`oc_controller._ID` vs `OPAQUE_ID_RE`):** `oc_controller._ID`
    permits `^[A-Za-z0-9_-]{1,64}$` (`oc_controller.py:260`), a strict subset of `OPAQUE_ID_RE`.
    Before translating an `oc_workflow` `OPERATOR` into `oc_controller.Principal(Role.OPERATOR, actor.identifier)`,
    `ControllerWorkflowLeasePort` validates `^[A-Za-z0-9_-]{1,64}$` with zero lossy rewriting,
    failing closed with `WorkflowAuthError("INVALID_CONTROLLER_PRINCIPAL_ID", ...)`.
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
  | `mint_operator_lease` | `OPERATOR` on `local_cli_attended` only | Validates `OperatorDisplayConfirmation` digests, allocates durable `grant_generation` in `txn`, samples bracketed clock + `boot_id`, mints dual-clock `WorkflowRunLeaseGrant` (refuses `dashboard_http` with `WorkflowAuthError`). |
  | `mint_auto_observer_lease` | `OPERATOR` or `ORCHESTRATOR` with `autonomy == "observe_only"` and `reachable_effects <= OBSERVE_ONLY_ALLOWED_EFFECTS` | Allocates durable `grant_generation` in `txn`, mints dual-clock `WorkflowRunLeaseGrant` (fails closed on any mutating effect). |
  | `verify_active_lease` | Host engine / probe / restart (`engine.py`, `probe.py`, `restart.py`) | Checks local `_grants[run_id]` under `adapter._lock`: present, not revoked, not in `_revoked_run_ids`, unconditionally non-`None` `boottime_expires_at_us` & `boot_id`, `now_us < expires_at_us`, `boottime_us < boottime_expires_at_us`, `boot_id == grant.boot_id`, `grant_generation`, `daemon_incarnation`, and all 6 pins. |
  | `revoke_lease` | `OPERATOR` (any run) or `ORCHESTRATOR` (own run only) | **Tombstone-first durable ordering, zero lock-held DB/FS/controller I/O:** (1) under `adapter._lock`, authorize against active `_grants[run_id]` or pending proposal for `run_id` (`LEASE_NOT_FOUND` if neither) and **release `adapter._lock`**; (2) outside `adapter._lock`, atomically write durable tombstone `<store_dir>/.revocations/<run_id>.json` using `O_NOFOLLOW` primitives (`mkstemp` + `fsync` + `os.replace` + dir `fsync`; on write failure/stall-timeout, latch local fence, attempt `.coord_degraded`, and raise `WorkflowDegradedError`); (3) re-acquire `adapter._lock`, add `run_id` to `_revoked_run_ids`, re-read and mark `_grants[run_id]` `revoked=True` if present, append `WorkflowLeaseRevocation`, and release `adapter._lock`; (4) outside `adapter._lock`, best-effort short-timeout SQLite sync. |
  | `revoke_pending_proposal` | `OPERATOR` | Explicit pre-invoke controller revocation path: persists durable tombstone + local fence first if `run_id` known, calls `controller.revoke(ctrl_operator, request_id)` outside `adapter._lock`, and settles pending `instance_name`. |
  | `release_run_lease_in_tx` | Host-internal terminal cleanup | Releases matching `(run_id, grant_generation)` directly under `adapter._lock` without calling `Controller.revoke`. |
  | `has_active_human_input_lease` | Host probe / dispatch | Delegates to injected checker; fails closed (`True`) if checker raises or is unavailable. |
  | `propose_resume_batch` / `decide_and_invoke_resume_batch` | `OPERATOR` (`dashboard_http` / `local_cli_attended`) | Enforces one-request-per-card dedup (`_pending_resume_by_card_id`) via `_InFlightProposal`, proposes `workflow_resume_batch` via `propose_typed`; on `APPROVE`, invokes single-tx `WorkflowRestartController.approve_resume_batch(..., consuming_request_id=attempt.request_id)` and registers dual-clock resumed grants. |
- **Tombstone-first durable revocation ordering & fail-closed restart rule (zero DB/FS I/O inside `adapter._lock`):**
  - **Zero I/O under `adapter._lock`:** Neither `revoke_lease()` nor `dispatch()` EVER performs
    SQLite I/O, filesystem I/O, or `Controller` calls while holding `adapter._lock`. Thus a stalled
    SQLite writer or stalled `dispatch()` can never delay local revocation of any run (`<1s`
    guaranteed).
  - **Durable ordering point BEFORE the observable local fence (`<store_dir>/.revocations/<run_id>.json`, `0o600`):**
    - `revoke_lease()` authorizes the caller under `adapter._lock` and immediately releases
      `adapter._lock` **without** mutating `_revoked_run_ids` yet.
    - Outside `adapter._lock`, it persists the durable tombstone using `oc_workflow/staging.py`'s
      `O_NOFOLLOW` primitives (`open_trusted_dir_nofollow`, `write_file_atomic_nofollow`,
      `read_regular_nofollow`, `unlink_nofollow`) with strict `validate_opaque_id(run_id)`:
      1. **Step 2a (`mkstemp` + write + `fsync` + dir `fsync`):** creates `.tmp-<run_id>-*` on
         disk. Any crash after Step 2a and before Step 2b leaves `.tmp-*` inside `.revocations/`.
      2. **Step 2b (`os.replace` -> `<run_id>.json` + dir `fsync`):** atomically publishes the
         exact per-run durable tombstone.
    - **Only AFTER Step 2b commits durably on disk** does `revoke_lease()` re-acquire
      `adapter._lock`, add `run_id` to `_revoked_run_ids`, re-read `_grants.get(run_id)` (catching
      any concurrent `dispatch()` that committed during Step 2) and mark it `revoked=True`, record
      `WorkflowLeaseRevocation`, and release `adapter._lock`.
    - **Consequence — zero unbacked local-fence window:** It is impossible for a concurrent
      `dispatch()` to observe `run_id in _revoked_run_ids` (or for `revoke_lease()` to return
      success) before durable revocation evidence is ALREADY on disk!
    - **If Step 2 fails (I/O error / EROFS / disk full) or times out:** The failure handler still
      acquires `adapter._lock` to latch `_revoked_run_ids.add(run_id)` and `_grants[run_id].revoked=True`
      in memory, releases `adapter._lock`, attempts to write `.coord_degraded` (outside
      `adapter._lock`), and **raises `WorkflowDegradedError` / `WorkflowStoreError`** (never
      returning success silently). If a concurrent `dispatch()` observes `_revoked_run_ids` while
      no tombstone exists on disk (because Step 2 failed), `dispatch()` itself writes the durable
      tombstone or `.coord_degraded` outside `adapter._lock` before returning.
    - **Step 4 (best-effort SQLite sync):** Outside `adapter._lock`, `revoke_lease()` attempts a
      short-timeout SQLite `workflow_lease_revocations` / `workflow_runs` update (skipping cleanly
      if a stalled SQLite writer holds the write lock, leaving the durable tombstone on disk).
  - **Fail-closed restart rule (`boot_workflow_engine` / `_run_boot_transaction`):**
    - Before classifying any run at boot, `_run_boot_transaction` scans `<store_dir>/.revocations/`
      using `O_NOFOLLOW` primitives (and reads `workflow_lease_revocations`).
    - **If `.revocations/` is unreadable, contains a symlink/non-regular file, contains ANY
      leftover `.tmp-*` file from a mid-write crash, or contains ANY malformed/unparseable file:**
      revocation state is **unproved** -> **fail closed** by marking `.coord_degraded` and
      refusing boot/auto-resume/resume cards (treating NO run as active!).
    - For every valid durable tombstone `<run_id>.json`: `_run_boot_transaction` unconditionally
      marks that `workflow_runs` row `status = 'revoked'` (`reason = 'durable_revocation_tombstone_at_boot'`),
      even for `observe_only` runs (never auto-resuming or offering a resume card), records
      `workflow_lease_revocations` + `audit_log`, and unlinks `<run_id>.json` (`unlink_nofollow`)
      only *after* SQLite commits.
    - Both `admit_fn` and `reconcile` also check durable tombstones + `workflow_lease_revocations`
      so a crash between `revoke_lease` and `dispatch`/`reconcile` can never admit or resurrect a
      revoked run.
- **Atomic SQLite admission commit & request-bound `APPLY_ONCE` reconciliation:**
  - `Controller.invoke()` keeps its exact `Status` return type and calls
    `FixtureAdapter.dispatch(attempt, payload)` under `Controller._lock`.
  - The single SQLite `BEGIN IMMEDIATE` transaction IS the durable effect and journal for
    `APPLY_ONCE`:
    - **Pre-admit revocation guard:** Before calling `admit_fn` (or `approve_resume_batch`),
      `dispatch` checks `_revoked_run_ids` (under `adapter._lock`) AND durable tombstones (outside
      `adapter._lock`). If revoked pre-commit, it records a `DEFINITE_FAILURE` receipt, settles
      pending fences, and returns `Outcome.DEFINITE_FAILURE` with **zero SQLite writes**.
    - **Single-tx commit:**
      - `workflow_run_lease`: `admit_fn` inserts `workflow_runs` carrying
        `lease_request_id = attempt.request_id`, `lease_boot_id`, and
        `lease_boottime_expires_at_us`.
      - `workflow_resume_batch`: `WorkflowRestartController.approve_resume_batch(...,
        consuming_request_id=attempt.request_id)` atomically updates
        `workflow_resume_batch_cards SET consumed_at_us = ?, consuming_request_id = ?
        WHERE card_id = ? AND consumed_at_us IS NULL` and updates resumed runs'
        `lease_boot_id` + `lease_boottime_expires_at_us`.
    - **Definite refusal before commit** (cap exceeded, name taken, `CARD_SUPERSEDED`, expired
      lease/boottime, boot mismatch): SQLite rolls back (zero rows mutated), adapter stores a
      `DEFINITE_FAILURE` receipt, settles pending fences, and returns `Outcome.DEFINITE_FAILURE` ->
      Controller clears `_fences` and sets `State.FAILED`.
    - **Commit succeeded:** Adapter acquires `adapter._lock` (strictly `Controller._lock ->
      adapter._lock`; zero DB/FS I/O), checks `run_id in _revoked_run_ids`, stores grant
      (`revoked=True` if concurrently revoked, else active) + `SUCCEEDED` receipt, settles pending
      fences, and **RELEASES `adapter._lock` FIRST**.
      - Only **after releasing `adapter._lock`**: also checks `<store_dir>/.revocations/<run_id>.json`
        (catching Step 2b completed before Step 3); if concurrently revoked or tombstone present,
        re-marks `_grants[run_id]` `revoked=True` under `adapter._lock` (releasing lock immediately),
        ensures durable tombstone (or `.coord_degraded`) is on disk, and runs the best-effort
        follow-up SQLite revocation transaction (`UPDATE workflow_runs SET status = 'revoked'`).
        Because `revoke_lease()` persists the durable tombstone *before* setting `_revoked_run_ids`,
        no crash can lose a revocation observed by `dispatch()`.
      - Returns `Outcome.SUCCEEDED` -> Controller clears `_fences` and sets `State.SUCCEEDED`.
        Outer `decide_and_invoke_*` reads the settled receipt for `request_id` and returns
        `(status, grant_or_grants)`.
    - **Uncertain outcome (`Exception` or `Outcome.UNKNOWN`):** Controller transitions to
      `State.UNCERTAIN`, keeps `request.consumed = True`, and holds ONLY this request's
      `effect_key() == (Operation.APPLY, target, scope)` in `Controller._fences` (where `scope` is
      `f"workflow_run_lease:{run_id}"` or `f"workflow_resume_batch:{card_id}"`). Pending
      `instance_name` / `card_id` fences remain held while `UNCERTAIN`.
    - **Deterministic request-bound `reconcile(attempt, payload)`:**
      - For `workflow_run_lease`: queries SQLite `workflow_runs` by
        `lease_request_id = attempt.request_id`. Row present -> check `status`, `_revoked_run_ids`,
        and durable tombstones (never resurrecting an active grant for a revoked/terminal run),
        settle pending fence, return `Outcome.SUCCEEDED`. Store healthy and row absent -> settle
        pending fence, return `Outcome.DEFINITE_FAILURE`. Store degraded/unavailable -> return
        `Outcome.UNKNOWN`.
      - For `workflow_resume_batch`: queries `workflow_resume_batch_cards` matching
        `(card_id, daemon_incarnation, card_digest)` AND requires **`consumed_at_us IS NOT NULL`
        AND `hmac.compare_digest(consuming_request_id, attempt.request_id)`**! Only when that exact
        `attempt.request_id` consumed the card does `reconcile` verify each resumed run's SQLite
        `status` + `_revoked_run_ids` + tombstones, settle the fence, and return
        `Outcome.SUCCEEDED`. If store is healthy and `consumed_at_us IS NULL`, card row is absent,
        or `consuming_request_id != attempt.request_id` -> settle fence and return
        `Outcome.DEFINITE_FAILURE`. Store degraded/unavailable -> return `Outcome.UNKNOWN`.
  - `propose_typed` enforces the exact same `proposal_budget` and
    `_reserved_events + _EVENTS_PER_REQUEST > _event_limit` -> `CapacityExceeded()` guards as
    `propose()`.
- **Strict lock ordering (no ABBA deadlock):**
  - Global lock order is strictly **`Controller._lock` -> `ControllerWorkflowLeasePort._lock`**.
  - `ControllerWorkflowLeasePort` **NEVER** holds `adapter._lock` across any `Controller` call OR
    any SQLite / filesystem I/O.
  - Concurrent `propose_run_lease` (same `instance_name`) and `propose_resume_batch` (same
    `card_id`) calls serialize via short-locked `_InFlightProposal` sentinels swapped after
    `controller.propose_typed` returns (and rolled back on error).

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
    boot_before_ms, wall_ms, _ = self._now_sample() # leading boottime prevents issuance inflation
    if wall_ms is None:
      raise Unavailable()
    expires_at = checked_add(boot_before_ms, ttl_ms) # approval card boottime fence
    expires_at_ms = checked_add(wall_ms, ttl_ms)     # approval card displayed wall deadline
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
    live = self._live(request)   # pin check -> single _now_sample() -> trailing boot_after_ms & wall_ms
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
  4. Sample (propose_boot_before, propose_wall, _) = clock.read_bracket_us()
     and propose_boot_id = clock.boot_id().
     Compute covered_lease_expires_at_ms = (propose_wall + req.requested_ttl_us) // 1000 (floor)
     and pin covered_lease_boottime_expires_at_us = propose_boot_before + req.requested_ttl_us.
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
       - Pre-admit revocation check (memory under adapter._lock + durable tombstone outside lock):
         if pending.run_id is revoked, record DEFINITE_FAILURE receipt, settle pending instance_name,
         return Outcome.DEFINITE_FAILURE (ZERO SQLite writes).
       - Sample (invoke_boot_before, invoke_wall, invoke_boot_after) = clock.read_bracket_us()
         and current_boot_id = clock.boot_id().
       - Fail closed (DEFINITE_FAILURE) if current_boot_id != pending.propose_boot_id or
         invoke_boot_after >= pending.covered_lease_boottime_expires_at_us.
       - Compute grant_expires_at_us = min(
           invoke_wall + pending.req.requested_ttl_us,
           pending.covered_lease_expires_at_ms * 1000,
         ).
       - If invoke_wall >= grant_expires_at_us:
         record DEFINITE_FAILURE receipt, settle pending instance_name, return Outcome.DEFINITE_FAILURE.
       - Compute remaining_us = grant_expires_at_us - invoke_wall (> 0) and clamp
         grant_boottime_expires_at_us = min(
           pending.covered_lease_boottime_expires_at_us,
           invoke_boot_before + remaining_us,
         ).
       - Execute admit_fn(request_id=attempt.request_id, grant_expires_at_us=...,
         grant_boottime_expires_at_us=..., boot_id=current_boot_id) in ONE SQLite BEGIN IMMEDIATE tx:
           - On definite policy/cap/name refusal: record DEFINITE_FAILURE receipt, settle pending,
             return Outcome.DEFINITE_FAILURE (SQLite rolled back, zero rows).
           - On commit success:
               - Acquire adapter._lock (strictly Controller._lock -> adapter._lock; ZERO DB/FS I/O):
                   revoked_concurrently = pending.run_id in _revoked_run_ids
                   stored_grant = replace(grant, revoked=True) if revoked_concurrently else grant
                   _grants[run_id] = stored_grant
                   record SUCCEEDED receipt; settle pending instance_name
                 RELEASE adapter._lock.
               - OUTSIDE adapter._lock: also check durable tombstone on disk (catches Step 2b
                 completed before Step 3); if revoked_concurrently or tombstone present: ensure
                 grant is revoked=True under adapter._lock (releasing lock immediately), ensure
                 durable tombstone (or .coord_degraded) is persisted, and best-effort mark SQLite
                 run revoked.
               - Return Outcome.SUCCEEDED.
  5. Read settled receipt for request_id under adapter._lock and return (status, receipt.grant).

revoke_lease(actor, run_id, reason):
  1. Validate validate_opaque_id(run_id). Acquire ONLY adapter._lock (ZERO DB/FS/Controller I/O):
     - Look up grant = _grants.get(run_id) and pending = _pending_by_run_id.get(run_id).
     - If both are None: raise WorkflowLeaseError("LEASE_NOT_FOUND", ...).
     - Authorize actor (OPERATOR any run; ORCHESTRATOR only if owner_role == "orchestrator" and
       owner_principal == actor.identifier on whichever record exists; else WorkflowAuthError).
     RELEASE adapter._lock.   # Do NOT expose local fence before durable ordering point.
  2. OUTSIDE adapter._lock (DURABLE ORDERING POINT — O_NOFOLLOW primitives):
     - Step 2a: create .revocations/.tmp-<run_id>-*, write revocation record, fsync fd, dir fsync.
       (Crash between Step 2a and Step 2b leaves .tmp-* -> boot fails closed via .coord_degraded.)
     - Step 2b: os.replace -> .revocations/<run_id>.json, dir fsync.
       (Crash after Step 2b -> boot unconditionally revokes run_id, even observe_only.)
     - On persistence failure / timeout: acquire adapter._lock, latch _revoked_run_ids.add(run_id)
       and mark _grants[run_id] revoked=True if present, release adapter._lock, attempt to write
       .coord_degraded outside lock, and raise WorkflowDegradedError (never returning success).
  3. Re-acquire ONLY adapter._lock (ZERO DB/FS/Controller I/O):
     - Add run_id to _revoked_run_ids.
     - Re-read current_grant = _grants.get(run_id) (catches dispatch committed during Step 2);
       if current_grant is not None: _grants[run_id] = replace(current_grant, revoked=True).
     - Append WorkflowLeaseRevocation (current_grant.grant_generation if current_grant else 0).
     RELEASE adapter._lock.   # Local fence is live immediately with durable evidence already on disk.
  4. OUTSIDE adapter._lock:
     - Best-effort short-timeout SQLite workflow_lease_revocations / workflow_runs sync (returns
       immediately if SQLite write lock is held by a stalled writer, leaving tombstone on disk).
```

---

## 4. Failure and recovery paths

1. **Clock failure, invalid sample & inter-read pause:** `Controller._now_sample()` rejects
   exceptions, `bool`, `boot_after < boot_before`, negative ints, and ints `> _MAX_TICKS` with
   `Unavailable`; `_live()` uses trailing `boot_after_ms` (read after `wall_ms`), so an inter-read
   pause crossing the deadline always returns `Reason.EXPIRED` even with a backward wall-clock step.
2. **Independent wall-clock skew & backward wall jump across propose, restart, and resume:**
   - Wall clock jumps past `expires_at_ms` while `CLOCK_BOOTTIME` is frozen -> `Reason.EXPIRED` /
     `LEASE_EXPIRED`.
   - `CLOCK_BOOTTIME` advances past `expires_at` / `boottime_expires_at_us` while wall clock is
     frozen -> `Reason.EXPIRED` / `LEASE_EXPIRED`.
   - Wall clock steps backward between propose and invoke, or between `build_resume_batch_card` and
     `approve_resume_batch` -> clamped by leading-`boot_before_us` pinned deadlines, so boottime
     deadlines can never inflate.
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
6. **`UNCERTAIN` dispatch & request-bound SQLite recovery:** If `dispatch` raises or returns
   `Outcome.UNKNOWN`, `Controller` holds only that request's `(Operation.APPLY, target, scope)`
   fence and the adapter keeps pending `instance_name` / `card_id` fences held; `reconcile(attempt,
   payload)` checks `workflow_runs` by `lease_request_id = attempt.request_id` (plus `status` /
   `_revoked_run_ids` / durable tombstones) or `workflow_resume_batch_cards` requiring BOTH
   `consumed_at_us IS NOT NULL` AND `consuming_request_id == attempt.request_id` (returning
   `DEFINITE_FAILURE` if unconsumed or consumed by a different request, and never resurrecting a
   revoked/terminal run).
7. **Tombstone-first crash-safe revocation & stalled dispatch/writer:** `revoke_lease` performs
   zero DB, filesystem, or controller I/O under `adapter._lock` (cannot be delayed by a stalled
   `dispatch()` holding `Controller._lock` or a stalled SQLite writer). The durable `O_NOFOLLOW`
   tombstone (`<store_dir>/.revocations/<run_id>.json`) is persisted *before* exposing the local
   `_revoked_run_ids` fence, eliminating any crash window where `dispatch()` could observe an
   unbacked memory fence; a crash between `.tmp-*` creation and `os.replace` leaves `.tmp-*` on
   disk so boot fails closed (`.coord_degraded`, treating no run as active), and a persistence
   failure latches the local fence, attempts `.coord_degraded`, and raises `WorkflowDegradedError`.
8. **Fence-read discipline (V12):** `Payload.incarnation`, `Payload.expires_at`,
   `Pin.alias_generation`, and `Pin.revision` are read only in `_live()`, `Payload.digest()`, and
   whole-record equality across `oc_controller.py` and `oc_workflow/controller_adapter.py`;
   `asdict`, `getattr`, `vars`, and `__dict__` over `Payload`/`TypedPayload`/`Pin` appear nowhere
   except `Payload.digest()`.

---

## 5. Verification plan

1. **Dual-clock skew, inter-read pause, suspend, no-inflation & restart matrix (`tests/test_oc_workflow_controller_adapter.py`):**
   - Tests all 5 DP-47 clock cases on `oc_controller.Controller`, `oc_workflow.ports.SystemClock` /
     `TrustedClock`, `ControllerWorkflowLeasePort`, and all 4 live `verify_active_lease` callers
     (`engine.py`, `probe.py`, `restart.py`).
   - **Inter-read pause test:** injects a pause between `wall` and trailing `boot_after` crossing
     the deadline with backward wall-clock skew; asserts both `Controller._live()` and
     `ControllerWorkflowLeasePort.verify_active_lease()` expire strictly via `boot_after`.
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
     100% unchanged, and v1 `propose()` + `_revocation_ticks()` work with bracketed/paired clocks.
4. **End-to-end Flow A, Option A resume, request-bound SQLite recovery, crash-safe & stalled-writer revocation tests:**
   - Propose -> zero `workflow_runs` row -> concurrent barrier same-`instance_name` ->
     `START_ALREADY_PENDING` (zero ABBA deadlock) -> reject/expire settles `instance_name` ->
     approve + invoke commits `workflow_runs` + mints dual-clock grant atomically -> `UNCERTAIN`
     dispatch fences only that `run_id`/`card_id` and blocks duplicate `instance_name` ->
     `_reconcile` settles from SQLite (committed-present, definitely-absent, unconsumed minted
     `workflow_resume_batch_cards` row with `consumed_at_us IS NULL` -> `DEFINITE_FAILURE`,
     consumed card with a *different* `consuming_request_id` -> `DEFINITE_FAILURE`, matching
     `consuming_request_id` -> `SUCCEEDED`, and revoked/terminal run never resurrected as active
     grant); competing `propose_resume_batch` for the same `card_id` refused.
   - **Stalled-dispatch, stalled-SQLite-writer & crash-point revocation tests:**
     - Barrier stalls `dispatch()` while holding `Controller._lock`; another thread calls
       `revoke_lease()` and returns immediately (`<100ms`), `verify_active_lease` fails closed
       immediately, and releasing the barrier never resurrects an active grant or un-revoked SQLite
       run.
     - Stalled SQLite writer holds `BEGIN IMMEDIATE` on another connection while `revoke_lease()`
       runs for run A and run B; both return locally in `<100ms` (zero DB I/O under `adapter._lock`),
       write durable tombstones under `<store_dir>/.revocations/`, and fail `verify_active_lease`
       immediately.
     - **Crash point 1 (mid-tombstone crash between Step 2a `.tmp-*` creation and Step 2b
       `os.replace`, before any local fence):** leftover `.tmp-*` file inside
       `<store_dir>/.revocations/` -> fresh `WorkflowRestartController` boot treats revocation
       durability as unproved, marks `.coord_degraded`, and halts boot/auto-resume/resume cards
       (treating NO run as active).
     - **Crash point 2 (crash after Step 2b durable tombstone write, before Step 3 local fence or
       before follow-up SQLite revocation update, including concurrent `dispatch()` commit):**
       fresh `WorkflowRestartController` boot reads `<run_id>.json` and revokes the
       `workflow_runs` row permanently (including `observe_only` runs), never auto-resuming or
       offering a resume card.
     - **Crash point 3 (tombstone persistence failure / read-only `.revocations/`):**
       `revoke_lease()` latches `_revoked_run_ids` + `revoked=True` locally, attempts
       `.coord_degraded` (verified fail-closed on restart when writable), and raises
       `WorkflowDegradedError` (never returning success silently).
     - **Crash point 4 (corrupt, unreadable, or symlink `.revocations/` entry):** fresh boot fails
       closed (`O_NOFOLLOW`), marks `.coord_degraded`, and refuses auto-resume and resume cards.
     - Revoking a pending proposal before `dispatch()` enters `admit_fn` returns
       `Outcome.DEFINITE_FAILURE` with zero `workflow_runs` rows inserted.
   - Option A restart `WorkflowResumeBatchCard` (including frozen `EffectiveTargetScope`
     `target_scope` and `allowed_orchestrator_signals`) -> controller `workflow_resume_batch`
     proposal -> approve + invoke resumes exact eligible set with persisted dual-clock deadlines;
     second approve fails `Conflict`; `> 16` eligible entries refused; held-apart drift fails
     `CARD_SUPERSEDED`; controller restart yields disjoint request IDs and `Denied` on old IDs.
5. **Regression gates:**
   - `tests/test_controller_core.py` (unchanged), `tests/test_oc_workflow_*.py` (tmpfs + real Btrfs),
     `tests/test_ci*.py`, `tools/ci/run.py` registration, and real-Podman `tests/security.sh`.
