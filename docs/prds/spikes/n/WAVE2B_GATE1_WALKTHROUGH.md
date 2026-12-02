# PRD N Wave 2B — Gate 1 Design & Security Walkthrough

**Status:** Gate 1 design review (precedes Wave 2B implementation PR)  
**Parent PRDs:** [prd_n.md](../../prd_n.md), [prd_n1.md](../../prd_n1.md), [prd_n2.md](../../prd_n2.md), [prd_n3.md](../../prd_n3.md)  
**Predecessors (merged on `main`):**
- Wave 1D (`PR #242`, [WAVE1D_GATE1_WALKTHROUGH.md](WAVE1D_GATE1_WALKTHROUGH.md)) — `oc_controller.py` `format_version = 2` covered bodies + DP-47 `CLOCK_BOOTTIME` + `ControllerWorkflowLeasePort`.
- Wave 2A (`PR #251`, `80162757`, [WAVE2A_GATE1_WALKTHROUGH.md](WAVE2A_GATE1_WALKTHROUGH.md)) — observe-only supervision runtime, closed policy builders/parsers, throttler, metrics plane, and fail-closed `ERR_WAVE2B_CONTROLLER_REQUIRED` guard on `ControllerWorkflowLeasePort`.

---

## 1. Scope & Untouched Seams

### 1.1 Wave 2B deliverables

Wave 2B turns on production `oc_controller.Controller` lease governance for `semantics_version = "wave2-supervision-v1"` (observe-only fleet supervision), completes the remaining Wave 2A Tier-A display verification checkbox in [prd_n2.md](../../prd_n2.md#wave-2-gate-1-follow-ups), and closes the non-blocking P3 hardening items carried out of Wave 2A:

1. **`oc_controller.py` (`format_version = 2` supervision covered bodies):**
   - Extend `_validate_run_lease_body` to admit `semantics_version = "wave2-supervision-v1"` via a dedicated closed schema (`_SUPERVISION_RUN_LEASE_KEYS`) while keeping Wave 1 (`"wave1-statechart-v1"`, `_RUN_LEASE_KEYS`) 100% byte-for-byte backwards-compatible.
   - Extend `_validate_resume_entry` to admit paused `"wave2-supervision-v1"` entries alongside Wave 1 entries inside `workflow_resume_batch` covered bodies while keeping Wave 1 17-key resume entries 100% unchanged.
   - Enforce defense-in-depth cross-field invariants directly inside `oc_controller.py` (observe-only autonomy, zero lane/nudge caps, zero orchestrator signals, exact `target_scope` ↔ `supervision_params` parity, non-vacuous scope, `$0` offline vs. metered live effect/spend-cap consistency, and exact `display_summary` ↔ `display_summary_sha256` verification).
   - Maintain **100% line and branch coverage** for every added line/branch in `oc_controller.py` via `tests/test_controller_core.py` (enforced by `tools/ci/core_coverage.py`).
2. **`oc_workflow/ports.py`, `oc_workflow/supervision_schema.py`, `oc_workflow/restart.py`, `oc_workflow/controller_adapter.py` (production supervision lease wiring & Tier-A display binding):**
   - Carry `max_decisions_calls_per_hour` and validated `supervision_params` (`supervision_run_parameters@1`) on `WorkflowRunLeaseRequest`; carry optional supervision confirmation fields (`candidate_rubric_digest`, `route_pools_digest`, `supervision_policy_digest`, `display_summary_sha256`) on `OperatorDisplayConfirmation`; carry `semantics_version` on `WorkflowResumeBatchEntry`.
   - Remove the temporary Wave 2A `ERR_WAVE2B_CONTROLLER_REQUIRED` refusal from `ControllerWorkflowLeasePort` across all three admission entry points (`propose_run_lease`, `mint_operator_lease`, `mint_auto_observer_lease`) and enforce full supervision validation, Tier-A display parity, reconciliation field parity, and batched Tier-A resume parity.
   - Support end-to-end `admit_supervision_run`, `ensure_builtin_supervisor_running`, and `WorkflowRestartController` batched Tier-A resume over production `ControllerWorkflowLeasePort` backed by `oc_controller.Controller`.
   - Check off `"Tier-A display of System-1 parameters"` in `docs/prds/prd_n2.md` once implementation lands.
3. **Supervision runtime hardening (`oc_workflow/supervision_schema.py`, `oc_workflow/supervision_policy.py`, `oc_workflow/supervisor.py`, `oc_workflow/restart.py`):**
   - **Worst-case per-call spend reserve:** Compute a deterministic worst-case per-call cost from the compiled request ceiling (`max_input_tokens_bound` + `max_output_tokens`) and catalog token pricing; reserve `max(1, estimated_unit_cost_microusd, worst_case_unit_cost_microusd)` at dispatch, require live role spend caps to cover at least one worst-case call at compile time, and emit a `supervision_spend_cap_overage` audit entry if an upstream broker ever reports anomalous token usage above compiled ceilings.
   - **Budget exhaustion vs. quota-ledger outage & auto-recovery:** Distinguish lease/route budget exhaustion (`budget_exhausted`) from transient quota-ledger failures (`quota_ledger_error` / `quota_reservation_mismatch`) in Tier-B notices and audit logs; auto-resolve (`status = 'auto_resolved'`) an open `budget_exhausted` or `ledger_unavailable` Tier-B notice and reset the notification latch when a subsequent tick succeeds for that call kind.
   - **Out-of-scope lane audit visibility:** Emit a one-time deduplicated audit row (`supervision_lane_out_of_scope`) per skipped `(lane_key, incarnation_id)` so operators can distinguish "excluded by `effective_target_scope`" from "healthy".
   - **Restart vs. dispatch headroom parity:** Persist `min_decisions_unit_cost_microusd` and `min_blind_check_unit_cost_microusd` in `plan_body` and refuse metered same-boot auto-resume in `oc_workflow/restart.py` when `used + min_unit_cost > cap` (so a run with `used < cap` but insufficient headroom for even one call does not auto-resume into immediate exhaustion).
   - **Idempotent Tier-B upsert revision stability:** When `_upsert_tier_b_item` finds an open item with identical `content_digest` and `severity`, avoid bumping `item_revision` so concurrent `inbox.py` resolve checks are not spuriously invalidated every tick.
   - **Post-commit dedupe state hygiene:** Mutate in-memory `_dropped_inbox_dedupe_keys` only *after* `store.write_tx()` commits cleanly (never inside an uncommitted transaction block).
   - **Blind-check inbox-cap drop outcome:** Return distinct actions (`escalated_human_inbox_cap_dropped`, `escalated_workspace_churn_inbox_cap_dropped`, `downgraded_advisory_inbox_cap_dropped`) when `_upsert_tier_b_item` returns `None` instead of reporting success.
   - **Coverage discipline:** Maintain 100% line and branch coverage on all Wave 2B changes across both `oc_controller.py` and `oc_workflow/` so Wave 2B integrates cleanly with the `oc_workflow` 100% coverage gate.

### 1.2 Explicit non-goals & untouched seams

- **Untouched host/provider files:** `oc-sandbox`, `oc-bridge.py`, `oc_claude/`, `oc_openai/`, `oc_google/`, `oc_providers/`, and `oc_orchestrator/` are **not** modified in Wave 2B.
- **No live HTTP broker transport yet:** `oc_broker_http.py` exists only as a spike (`docs/prds/spikes/l/oc_broker_http.py`) and is not yet promoted onto `main`. Wave 2B keeps `DecisionsEvaluatorPort`, `BlindVerifierPort`, and `QuotaLedgerPort` as clean dependency-injected seams; live HTTP transport wiring follows once `oc_broker_http.py` lands under `prd_l`/`prd_m1`.
- **No `nudge_bounded` or `orchestrator_signal` execution:** Wave 2B remains strictly `autonomy = "observe_only"` in both `oc_controller.py` and `oc_workflow/`. Live nudging, orchestrator wakes, and `CalibrationReplayGrant` replay remain Wave 3.
- **No SvelteKit UI or MCP server changes:** Trusted Chrome UI views and `-o` MCP surfaces remain under N3 / Dashboard design.

---

## 2. `oc_controller.py` Covered Body Contract (`wave2-supervision-v1`)

### 2.1 `TYPED_KIND_RUN_LEASE` (`workflow_run_lease`)

`oc_controller._validate_run_lease_body(body)` dispatches strictly on `body.get("semantics_version")`:

- `"wave1-statechart-v1"`: **100% unchanged** 20-key `_RUN_LEASE_KEYS` validator (zero behavioral or digest change for Wave 1 runs).
- `"wave2-supervision-v1"`: validated by `_validate_supervision_run_lease_body(body)` against a closed **26-key** schema `_SUPERVISION_RUN_LEASE_KEYS`:

| Key | Type & Constraint |
|---|---|
| `semantics_version` | Exact literal `"wave2-supervision-v1"` |
| `is_resume_batch` | Exact literal `False` |
| `resume_from_run_id` | Exact literal `None` |
| `requested_by` | `_ID` (<= 64 chars) |
| `owner_role` | `"operator"` or `"orchestrator"` (must be `"operator"` for controller Tier-A `propose_run_lease`) |
| `run_id` | `_OPAQUE_ID` (<= 128 chars) |
| `workflow_id` | `_WORKFLOW_ID` (<= 72 chars) |
| `instance_name` | `_INSTANCE_NAME` (<= 63 chars) |
| `spec_digest` | 64-hex lowercase SHA-256 (`_DIGEST`) |
| `workflow_plan_digest` | 64-hex lowercase SHA-256 (`_DIGEST`) |
| `route_kind` | `"synthetic"` or `"live"` |
| `autonomy` | Exact literal `"observe_only"` (Wave 2B rejects `"nudge_bounded"` and `"orchestrator_signal"`) |
| `target_scope` | Closed 3-key `{allow_remote_workers: bool, bound_targets: list[str], target_selector: "launched_targets" \| "bound_targets"}`, non-vacuous |
| `allowed_orchestrator_signals` | Exact empty list `[]` (Wave 2B observe-only forbids orchestrator signals) |
| `reachable_effects` | Sorted unique `list[str]`, `<= 16` items, subset of `_SUPERVISION_ALLOWED_EFFECTS` |
| `lane_caps` | Closed 3-key `{max_turns: 0, max_review_rounds: 0, max_spawns: 0}` (strictly zero) |
| `nudge_caps` | Closed `{max_total: 0}` or `{max_total: 0, max_per_target_per_hour: 0}` (strictly zero) |
| `decisions_caps` | Closed 2-key `{max_spend_microusd: nonneg int, max_calls_per_hour: nonneg int}` |
| `blind_check_caps` | Closed 1-key `{max_spend_microusd: nonneg int}` |
| `expires_at_ms` | Positive int (`1 .. _MAX_TICKS`) |
| `supervision_params` | Closed 5-key `supervision_run_parameters@1` dict (`schema`, `target_selector`, `bound_targets`, `allow_remote_workers`, `auto_resume_metered_observe_only`) |
| `supervision_digests` | Closed 4-key dict of 64-hex SHA-256 digests (`candidate_rubric_digest`, `limits_digest`, `route_pools_digest`, `supervision_policy_digest`) |
| `excerpt_disclosure_mode` | `"none"` or `"error_excerpt"` |
| `is_metered` | Strict `bool` |
| `display_summary` | Non-empty `str`, `<= 8192` UTF-8 bytes, no NUL (`\x00`) or bidi override controls |
| `display_summary_sha256` | Exact 64-hex SHA-256 of `display_summary.encode("utf-8")` |

*(Total: 26 closed keys — every key verified by exact `set(body.keys()) == _SUPERVISION_RUN_LEASE_KEYS`; zero extra or missing keys allowed.)*

#### Defense-in-depth cross-field invariants enforced inside `oc_controller.py`

1. **Scope parity & non-vacuity:**
   - `supervision_params["schema"] == "supervision_run_parameters@1"`.
   - `supervision_params["target_selector"] == target_scope["target_selector"]`.
   - `supervision_params["bound_targets"] == target_scope["bound_targets"]` (each target non-empty `_OPAQUE_ID` <= 128 chars; non-empty list when `target_selector == "bound_targets"`, empty list when `target_selector == "launched_targets"`).
   - `supervision_params["allow_remote_workers"] == target_scope["allow_remote_workers"]`.
2. **Offline vs. metered consistency:**
   - Define `_SUPERVISION_OFFLINE_EFFECTS = frozenset({"read_metrics", "update_health_projection", "post_advisory_inbox", "call_local_decisions_offline", "call_local_synthetic_verifier"})` and `_SUPERVISION_METERED_EFFECTS = frozenset({"call_decisions_model", "call_blind_check_model"})`.
   - If `is_metered is False`:
     - `route_kind == "synthetic"`
     - `set(reachable_effects) <= _SUPERVISION_OFFLINE_EFFECTS`
     - `decisions_caps["max_spend_microusd"] == 0` and `blind_check_caps["max_spend_microusd"] == 0`
     - `supervision_params["auto_resume_metered_observe_only"] is False`
   - If `is_metered is True`:
     - `route_kind == "live"`
     - `set(reachable_effects) <= (_SUPERVISION_OFFLINE_EFFECTS | _SUPERVISION_METERED_EFFECTS)` and `bool(set(reachable_effects) & _SUPERVISION_METERED_EFFECTS)`
     - If `"call_decisions_model" in reachable_effects`: `decisions_caps["max_spend_microusd"] > 0` and `decisions_caps["max_calls_per_hour"] > 0`
     - If `"call_blind_check_model" in reachable_effects`: `blind_check_caps["max_spend_microusd"] > 0`
3. **Display summary cryptographic binding:**
   - `display_summary` must be non-empty, `<= 8192` UTF-8 bytes, contain no `\x00` or Unicode bidi override controls (`U+202A..U+202E`, `U+2066..U+2069`, `U+200E`, `U+200F`, `U+061C`).
   - `hashlib.sha256(display_summary.encode("utf-8")).hexdigest() == display_summary_sha256` (constant-time comparison).
   - If `supervision_params["auto_resume_metered_observe_only"] is True`: `display_summary` must contain the exact `METERED_AUTO_RESUME_WARNING` text (`"WARNING: Auto-resume on same-boot daemon restart is enabled for this metered observe_only supervisor and may resume paid LLM calls up to remaining spend caps and lease TTL."`), preventing any caller from minting an auto-resuming metered lease without displaying the maintainer-mandated cost warning.
4. **Scope key:** Remains `f"{TYPED_KIND_RUN_LEASE}:{body['run_id']}"`.

### 2.2 `TYPED_KIND_RESUME_BATCH` (`workflow_resume_batch`)

`_validate_resume_entry(entry)` accepts:
- **Wave 1 entry (unchanged):** exact 17-key `_RESUME_ENTRY_KEYS` (implicit `semantics_version = "wave1-statechart-v1"`).
- **Wave 2 supervision entry:** exact 18-key `_RESUME_ENTRY_KEYS | {"semantics_version"}` where:
  - `entry["semantics_version"] == "wave2-supervision-v1"`
  - `entry["autonomy"] == "observe_only"`
  - `entry["allowed_orchestrator_signals"] == []`
  - `set(entry["reachable_effects"]) <= (_SUPERVISION_OFFLINE_EFFECTS | _SUPERVISION_METERED_EFFECTS)`
  - `target_scope` is non-vacuous (`bound_targets` non-empty when `target_selector == "bound_targets"`).

Any other `semantics_version` value or extra key fails closed with `InvalidRequest()`.

---

## 3. `ControllerWorkflowLeasePort` & Tier-A Display Verification

### 3.1 Three production admission paths for `wave2-supervision-v1`

1. **`mint_auto_observer_lease` (host-internal `$0` offline auto-admit):**
   - Strictly enforces ALL four `$0` auto-observer invariants (matching `InMemoryWorkflowLeasePort`):
     - `req.autonomy == "observe_only"`
     - `req.is_metered is False` and `req.route_kind == "synthetic"`
     - `req.excerpt_disclosure_mode == "none"`
     - `req.reachable_effects <= OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS`
     - `req.max_decisions_spend_microusd == 0`, `req.max_blind_check_spend_microusd == 0`, `req.lane_caps == LaneCaps(0, 0, 0)`, `nudge_caps` all zero, `req.allowed_orchestrator_signals == frozenset()`, `req.auto_resume_metered_observe_only is False`.
   - Verifies `req.supervision_params` canonical digest matches `req.run_parameters_digest` and `req.supervision_params` matches `req.requested_target_scope`.
   - Mints inside `txn` with `boottime_us` + `boot_id` + `decisions_caps_json = {"max_calls_per_hour": req.max_decisions_calls_per_hour, "max_spend_microusd": 0}` and `blind_check_caps_json = {"max_spend_microusd": 0}`.
   - Enables `ensure_builtin_supervisor_running` against production `ControllerWorkflowLeasePort` (including fresh-run startup after host reboot once `boot_workflow_engine()` completes cleanly).

2. **`propose_run_lease` / `decide_and_invoke_run_lease` (Approval Inbox Tier-A flow):**
   - `build_workflow_run_lease_body` builds the exact 26-key supervision covered body when `req.semantics_version == SEMANTICS_VERSION_WAVE2_SUPERVISION`:
     - Validates `req.supervision_params` via `validate_supervision_run_parameters` and verifies `compute_supervision_run_parameters_digest(params) == req.run_parameters_digest`.
     - Verifies all 4 supervision digests (`candidate_rubric_digest`, `limits_digest`, `route_pools_digest`, `supervision_policy_digest`) are valid 64-hex SHA-256 strings.
     - Verifies `req.display_summary` is non-empty, bounded (`<= 8192` UTF-8 bytes), free of NUL/bidi controls, and pins `display_summary_sha256 = sha256(req.display_summary.encode("utf-8"))`.
     - Submits the covered body to `oc_controller.Controller.propose(TYPED_KIND_RUN_LEASE, body, ...)` so the controller's domain-separated `body_digest` covers every System-1 parameter (`decision_type`, `abstain_default`, `choice_class`, canary setting, rubric/choices via `candidate_rubric_digest` + `display_summary`), coupled route pools (`route_pools_digest`), supervision policy (`supervision_policy_digest`), caps (`limits_digest`, `decisions_caps`, `blind_check_caps`), and scope (`supervision_params`, `target_scope`).
   - `_grant_matches_pending_request` and `_reconciled_grant_matches_pending_request` verify exact `decisions_caps_json` (including `max_calls_per_hour` for supervision runs), `blind_check_caps_json`, `nudge_caps_json`, `lane_caps`, `effective_target_scope`, `allowed_orchestrator_signals`, `boot_id`, and expiry bounds.
   - `make_supervision_admit_fn` (analogous to Wave 1's `make_engine_admit_fn`) bridges `decide_and_invoke_run_lease` directly to `_persist_supervision_run_in_tx` inside a single `store.write_tx()`, enforcing the `admit_fn` closure parity checks (`_assert_admit_closure_matches_request`) and post-commit revocation fencing.

3. **`mint_operator_lease` (attended local CLI direct mint):**
   - Requires `actor.role == Role.OPERATOR` and `actor.channel == "local_cli_attended"`.
   - For `SEMANTICS_VERSION_WAVE2_SUPERVISION`, validates the full supervision request (same invariants as `build_workflow_run_lease_body`) AND verifies `OperatorDisplayConfirmation` in constant time against **every** pinned digest:
     - `workflow_plan_digest`, `spec_digest`, `limits_digest`, `run_parameters_digest`, `reachable_effects`, `route_kind`, `confirmed_by == actor.identifier`
     - `candidate_rubric_digest`, `route_pools_digest`, `supervision_policy_digest`, and `display_summary_sha256` (all four mandatory for supervision runs — `None` fails closed with `OPERATOR_RECONFIRM_REQUIRED`).
   - Also tightens Wave 1 `mint_operator_lease` to verify `reachable_effects`, `route_kind`, and `run_parameters_digest` on `OperatorDisplayConfirmation`.

### 3.2 Batched Tier-A resume (`propose_resume_batch` / `decide_and_invoke_resume_batch`)

- `WorkflowResumeBatchEntry` gains `semantics_version: str = SEMANTICS_VERSION_WAVE1`.
- `WorkflowRestartController` populates `semantics_version=str(run["semantics_version"])` when building `WorkflowResumeBatchCard` (so `card_digest` binds `semantics_version` for every eligible run).
- `controller_adapter._resume_entry_to_body_dict` dispatches on `entry.semantics_version`:
  - Wave 1: exact 17-key dict, `reachable_effects <= WAVE1_ALLOWED_EFFECTS`.
  - Wave 2 supervision: exact 18-key dict (including `"semantics_version": "wave2-supervision-v1"`), `autonomy == "observe_only"`, `allowed_orchestrator_signals == ()`, `reachable_effects <= OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS | SUPERVISION_METERED_EFFECTS`.
- `ControllerWorkflowLeasePort._grant_from_sql_row` preserves `max_calls_per_hour` inside `decisions_caps_json` for reconciled and resumed supervision grants.

---

## 4. Supervision Runtime Hardening Specifications

| Hardening Item | Root Cause | Wave 2B Design |
|---|---|---|
| Worst-case per-call spend reserve | Single live call reserves `estimated_unit_cost_microusd`, which can sit below worst-case compiled token cost | Compute `max_input_tokens_bound = ceil((1536 + len(rubric_utf8) + len(choices_utf8) + excerpt_max_bytes) / 2)` for System-1 and `ceil(2048 / 2)` for metrics-only blind checks (conservative 2 bytes/token upper bound), plus compiled `max_output_tokens`, yielding `worst_case_unit_cost = compute_host_catalog_cost(cat, HostUsageMetadata(max_input_tokens_bound, max_output_tokens))`. Reserve `effective_reserve = max(1, cat.estimated_unit_cost_microusd, worst_case_unit_cost)` at dispatch, require live role spend caps `>= min(effective_reserve)` at compile time (`INVALID_SPEND_CAP`), and emit `supervision_spend_cap_overage` if an upstream broker ever reports token counts above compiled ceilings. |
| Budget exhaustion vs. ledger outage & recovery | `_select_pool_route` conflated `quota_ledger.has_headroom` exceptions with budget exhaustion; notices never auto-resolved on recovery; `quota_ledger_error`/`quota_reservation_mismatch` stayed silent | Split `_select_pool_route` outcome into `("ok", entry, cat)`, `("budget_exhausted", None, None)`, and `("ledger_unavailable", None, None)`. Post distinct deduplicated Tier-B notices (`budget_exhausted:<call_kind>` with `kind="budget_exhausted"` vs. `ledger_unavailable:<call_kind>` with `kind="advisory", severity="high"`) and audit rows (`supervision_budget_exhausted` vs. `supervision_ledger_unavailable`). When a subsequent tick succeeds for `<call_kind>`, auto-resolve any open `budget_exhausted:<call_kind>` or `ledger_unavailable:<call_kind>` item (`status = 'auto_resolved'`), write a `supervision_budget_recovered` / `supervision_ledger_recovered` audit row, and clear the notification latch. |
| Out-of-scope lane audit visibility | Out-of-scope lanes produced zero audit visibility | Track `_audited_out_of_scope_lanes: set[tuple[str, str]]` in `ObserveOnlySupervisor`; emit one `supervision_lane_out_of_scope` audit row per `(lane_key, incarnation_id)` when excluded by `bound_targets` or `allow_remote_workers=False`. |
| Restart vs. dispatch headroom parity | Restart check `used >= cap` differed from dispatch `used + reserve > cap` | Persist `min_decisions_unit_cost_microusd` and `min_blind_check_unit_cost_microusd` in `plan_body` (minimum effective reserve among live entries in each pool, `0` if offline-only). `_metered_supervision_budget_ok` in `restart.py` refuses auto-resume if `used + min_unit_cost > cap` (falling back to `used >= cap` for legacy snapshots without the field). |
| Idempotent Tier-B upsert revision stability | `_upsert_tier_b_item` bumped `item_revision` even when `content_digest` and `severity` were unchanged | Compare existing `(content_digest, severity)` against incoming values; if identical, return `item_id` without incrementing `item_revision` or writing a no-op `UPDATE`. |
| Post-commit dedupe state hygiene | `_dropped_inbox_dedupe_keys` mutated inside `write_tx()` before commit | Capture drop/success outcome from `write_tx()` and update `self._dropped_inbox_dedupe_keys` strictly *after* the `with self._store.write_tx()` block commits cleanly. |
| Blind-check inbox-cap drop outcome | Blind-check escalation dropped by inbox cap still returned `"escalated_human"` | When `_upsert_tier_b_item` returns `None` in `_apply_observe_only_blind_action`, return `"escalated_human_inbox_cap_dropped"` / `"escalated_workspace_churn_inbox_cap_dropped"` / `"downgraded_advisory_inbox_cap_dropped"` respectively. |

---

## 5. Threat Model & Fail-Closed Guarantees

1. **Cross-mode smuggling (Wave 1 vs. Wave 2):** `oc_controller.py` validates exact closed key sets per `semantics_version`. A caller cannot submit Wave 1 `inputs` under `"wave2-supervision-v1"`, nor sneak `call_decisions_model` or `supervision_digests` under `"wave1-statechart-v1"`.
2. **Display-to-execution drift (Tier-A UI/CLI spoofing):** Both `propose_run_lease` (via `oc_controller.py` `display_summary` + `display_summary_sha256` + `supervision_digests`) and `mint_operator_lease` (via mandatory 4 supervision digests + `display_summary_sha256` on `OperatorDisplayConfirmation`) cryptographically bind what the operator saw (`decision_type`, `abstain_default`, `choice_class`, canary setting, rubric, choices, coupled route pools, caps, and auto-resume cost warning) to the minted lease.
3. **Metermode laundering on `$0` auto-observer path:** `ControllerWorkflowLeasePort.mint_auto_observer_lease` rejects any `is_metered=True`, `route_kind="live"`, `excerpt_disclosure_mode!="none"`, non-zero spend/lane/nudge cap, `auto_resume_metered_observe_only=True`, or effect outside `OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS`.
4. **Autonomy escalation (`nudge_bounded` / `orchestrator_signal`) before Wave 3:** Rejected directly inside `oc_controller.py` for both `workflow_run_lease` and `workflow_resume_batch` whenever `semantics_version == "wave2-supervision-v1"`.
5. **Reconciliation downgrade or lease-param tampering:** `_reconciled_grant_matches_pending_request` checks `decisions_caps_json` (including `max_calls_per_hour`), `blind_check_caps_json`, `nudge_caps_json`, `lane_caps`, `effective_target_scope`, `allowed_orchestrator_signals`, `boot_id`, and wall/boottime expiry bounds; any mismatch triggers immediate post-commit revocation (`_enforce_post_commit_revocation`).
6. **Zero `CLOCK_MONOTONIC` leakage into controller/lease paths:** All lease expiries and controller proposals continue to use `CLOCK_BOOTTIME` + `boot_id` exclusively; existing static source-audit test in `test_oc_workflow_controller_adapter.py` continues to enforce zero `CLOCK_MONOTONIC` in `oc_controller.py`, `oc_workflow/ports.py`, and `oc_workflow/controller_adapter.py`.

---

## 6. Verification & Coverage Plan (Gate 2 Criteria)

1. **`tests/test_controller_core.py`:** Exhaustive unit & adversarial tests for `_validate_supervision_run_lease_body` and supervision `_validate_resume_entry` covering every accepted form and every refusal branch (extra/missing keys, wrong autonomy, non-zero lane/nudge caps, non-empty signals, scope/params mismatch, vacuous scope, offline with live effects or non-zero caps, metered with zero cap or synthetic route, `display_summary` byte cap / control chars / sha256 mismatch / missing auto-resume warning, unknown `semantics_version`) achieving **100% line and branch coverage** on `oc_controller.py`.
2. **`tests/test_oc_workflow_controller_adapter.py` & `tests/test_oc_workflow_supervision_runtime.py`:**
   - End-to-end `propose_run_lease` -> `decide_and_invoke_run_lease` -> `ObserveOnlySupervisor.run_tick()` over production `ControllerWorkflowLeasePort` + `oc_controller.Controller`.
   - End-to-end `ensure_builtin_supervisor_running` over production `ControllerWorkflowLeasePort` (including post-reboot fresh run admission and refusal of metered/excerpt-disclosing plans on `mint_auto_observer_lease`).
   - Attended CLI `mint_operator_lease` confirming all 4 supervision digests + `display_summary_sha256` and rejecting every single-field tamper.
   - End-to-end paused metered supervision run -> `WorkflowRestartController.build_resume_batch_card` -> `ControllerWorkflowLeasePort.propose_resume_batch` / `decide_and_invoke_resume_batch` -> resumed `run_tick()`.
   - Reconcile mismatch on `decisions_caps` (`max_calls_per_hour`), `blind_check_caps`, and `effective_target_scope` triggering post-commit revocation.
   - Standalone regression tests for worst-case per-call spend reserve, ledger outage vs. budget exhaustion + auto-resolve recovery, out-of-scope lane audit visibility, restart/dispatch headroom parity, idempotent upsert revision stability, post-commit dedupe hygiene, and blind-check inbox-cap drop actions.
3. **Standard repo gates:** `tests/test_oc_workflow*.py`, `tests/test_controller_core.py`, `tests/test_ci.py`, `tools/ci/run.py quality`, `git diff --check`, real-Podman `tests/security.sh`, 100% coverage on `oc_controller.py` and Wave 2B changes, and clean hosted CI + SonarCloud Quality Gate (`0` new issues).
