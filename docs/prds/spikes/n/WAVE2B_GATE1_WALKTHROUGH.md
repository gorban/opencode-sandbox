# PRD N Wave 2B — Gate 1 Design & Security Walkthrough

- **Status:** Gate 1 design review (precedes Wave 2B implementation PR)
- **Parent PRDs:** [prd_n.md](../../prd_n.md), [prd_n1.md](../../prd_n1.md), [prd_n2.md](../../prd_n2.md), [prd_n3.md](../../prd_n3.md)
- **Predecessors (merged on `main`):**
  - Wave 1D (`PR #242`, [WAVE1D_GATE1_WALKTHROUGH.md](WAVE1D_GATE1_WALKTHROUGH.md)) — `oc_controller.py` `format_version = 2` covered bodies + DP-47 `CLOCK_BOOTTIME` + `ControllerWorkflowLeasePort`.
  - Wave 2A (`PR #251`, `80162757`, [WAVE2A_GATE1_WALKTHROUGH.md](WAVE2A_GATE1_WALKTHROUGH.md)) — observe-only supervision runtime, closed policy builders/parsers, throttler, metrics plane, and fail-closed `ERR_WAVE2B_CONTROLLER_REQUIRED` guard on `ControllerWorkflowLeasePort`.

---

## 1. Scope & Untouched Seams

### 1.1 Wave 2B deliverables

Wave 2B turns on production `oc_controller.Controller` lease governance for `semantics_version = "wave2-supervision-v1"` (observe-only fleet supervision), completes the remaining Wave 2A Tier-A display verification item in [prd_n2.md](../../prd_n2.md#wave-2-gate-1-follow-ups), and lands the supervision runtime hardening items tracked under [prd_n2.md](../../prd_n2.md#wave-2b-open-items):

1. **`oc_controller.py` (`format_version = 2` supervision covered bodies & defense-in-depth):**
   - Tighten Wave 1 (`"wave1-statechart-v1"`) validation inside `_validate_run_lease_body` and `_validate_resume_entry` by enforcing `_WAVE1_ALLOWED_EFFECTS` (matching `oc_workflow/ports.py:WAVE1_ALLOWED_EFFECTS`); every valid Wave 1 body and digest remains 100% unchanged, while invalid Wave 1 bodies smuggling supervision effects (e.g. `call_decisions_model`) are refused directly in `oc_controller.py`.
   - Extend `_validate_run_lease_body` to admit `semantics_version = "wave2-supervision-v1"` via a dedicated closed **26-key** schema (`_SUPERVISION_RUN_LEASE_KEYS`).
   - Extend `_validate_resume_entry` to admit paused `"wave2-supervision-v1"` entries (closed **18-key** schema) alongside Wave 1 17-key entries inside `workflow_resume_batch` covered bodies.
   - Enforce defense-in-depth cross-field invariants directly inside `oc_controller.py`: observe-only autonomy, `owner_role == "operator"` for controller proposals, zero lane/nudge caps, zero orchestrator signals, canonical sorted-unique `target_scope` ↔ `supervision_params` parity, `$0` offline vs. metered live effect/spend-cap symmetry, `remaining_limits_json` bounds & zero lane/nudge caps on resume, and full structural + cryptographic `display_summary` ↔ `display_summary_sha256` verification.
   - Maintain **100% line and branch coverage** for every added line/branch in `oc_controller.py` via `tests/test_controller_core.py` (enforced by `tools/ci/core_coverage.py`).
2. **`oc_workflow/ports.py`, `oc_workflow/supervision_schema.py`, `oc_workflow/restart.py`, `oc_workflow/controller_adapter.py` (production supervision lease wiring & Tier-A display binding):**
   - Carry `max_decisions_calls_per_hour` and validated `supervision_params` (`supervision_run_parameters@1`) on `WorkflowRunLeaseRequest`; carry optional supervision confirmation fields (`candidate_rubric_digest`, `route_pools_digest`, `supervision_policy_digest`, `display_summary_sha256`) on `OperatorDisplayConfirmation`; carry `semantics_version` on `WorkflowResumeBatchEntry`.
   - Harden `_render_supervision_display_summary` so all host-computed lines come first in a fixed prefix order, `healthy_choice` and `abstain_policy=fail_closed_abstain` are explicitly rendered (reconciling Wave 2A's deprecation of raw `abstain_default` against `prd_n2.md`), author-supplied `rubric` appears last as a single-line JSON-escaped string (`rubric_json=...`) that can never forge host lines, and `compile_supervision_plan()` enforces the exact same `<= 8192`-byte and control-character limit at compile time.
   - Align `validate_supervision_run_parameters` in `oc_workflow/supervision_schema.py` with `oc_controller.py` on canonical sorted-unique `bound_targets` (`<= 64` `_OPAQUE_ID` entries, strictly empty `[]` for `launched_targets`, non-empty for `bound_targets`).
   - Remove the temporary Wave 2A `ERR_WAVE2B_CONTROLLER_REQUIRED` refusal from `ControllerWorkflowLeasePort` across all three admission entry points (`propose_run_lease`, `mint_operator_lease`, `mint_auto_observer_lease`) and enforce full supervision validation, Tier-A display parity, reconciliation parity, and batched Tier-A resume parity.
   - Support end-to-end `admit_supervision_run`, `ensure_builtin_supervisor_running`, and `WorkflowRestartController` batched Tier-A resume over production `ControllerWorkflowLeasePort` backed by `oc_controller.Controller`.
   - Check off `"Tier-A display of System-1 parameters"` in `docs/prds/prd_n2.md` (documenting Wave 2A's replacement of raw `abstain_default` with `healthy_choice` + built-in fail-closed abstention) once implementation lands.
3. **Supervision runtime hardening (`oc_workflow/supervision_schema.py`, `oc_workflow/supervision_policy.py`, `oc_workflow/supervisor.py`, `oc_workflow/restart.py`):**
   - **1-token-per-byte worst-case per-call spend reserve:** Bound input tokens at **1 token per UTF-8 byte** over the exact serialized request bytes at dispatch (`len(serialized)`) + compiled `max_output_tokens`, enforce compiled worst-case floors at compile time (`INVALID_SPEND_CAP`), and emit a `supervision_spend_cap_overage` audit entry if an upstream broker ever reports anomalous token usage above compiled ceilings.
   - **Budget exhaustion vs. quota-ledger outage, operator-dismissal respect & auto-recovery:** Distinguish lease/route budget exhaustion (`budget_exhausted`) from transient quota-ledger failures (`quota_ledger_error` / `quota_reservation_mismatch`) in Tier-B notices and audit logs; never re-upsert a latched notice on subsequent ticks while still exhausted/unavailable (respecting operator acknowledgement/dismissal); auto-resolve (`status = 'auto_resolved'`) an open `budget_exhausted` or `ledger_unavailable` Tier-B notice and clear the latch when a subsequent tick succeeds for that call kind.
   - **Production `human_input_lease_checker` enforcement:** Provide `ObserveOnlySupervisor.for_production(...)` requiring an explicit non-`None` `human_input_lease_checker` (refusing `None` with `WorkflowPolicyError("HUMAN_LEASE_CHECKER_REQUIRED", ...)`) so production daemon wiring cannot silently default to "no human lease".
   - **Out-of-scope lane audit visibility:** Emit a one-time deduplicated audit row (`supervision_lane_out_of_scope`) per skipped `(lane_key, incarnation_id)` so operators can distinguish "excluded by `effective_target_scope`" from "healthy".
   - **Restart vs. dispatch headroom parity:** Persist `min_decisions_unit_cost_microusd` and `min_blind_check_unit_cost_microusd` in `plan_body` and refuse metered same-boot auto-resume in `oc_workflow/restart.py` when `used + min_unit_cost > cap`.
   - **Idempotent Tier-B upsert revision stability:** When `_upsert_tier_b_item` finds an open item with identical `content_digest` and `severity`, avoid bumping `item_revision`.
   - **Post-commit dedupe state hygiene:** Mutate in-memory `_dropped_inbox_dedupe_keys` only *after* `store.write_tx()` commits cleanly.
   - **Blind-check inbox-cap drop outcome:** Return distinct actions (`escalated_human_inbox_cap_dropped`, `escalated_workspace_churn_inbox_cap_dropped`, `downgraded_advisory_inbox_cap_dropped`) when `_upsert_tier_b_item` returns `None`.
   - **Coverage discipline:** Maintain 100% line and branch coverage on all Wave 2B changes across both `oc_controller.py` and `oc_workflow/`.

### 1.2 Explicit non-goals & untouched seams

- **Untouched host/provider files:** `oc-sandbox`, `oc-bridge.py`, `oc_claude/`, `oc_openai/`, `oc_google/`, `oc_providers/`, and `oc_orchestrator/` are **not** modified in Wave 2B.
- **No live HTTP broker transport yet:** `oc_broker_http.py` exists only as a spike (`docs/prds/spikes/l/oc_broker_http.py`) and is not yet promoted onto `main`. Wave 2B keeps `DecisionsEvaluatorPort`, `BlindVerifierPort`, and `QuotaLedgerPort` as clean dependency-injected seams; live HTTP transport wiring follows once `oc_broker_http.py` lands under `prd_l`/`prd_m1`.
- **No `nudge_bounded` or `orchestrator_signal` execution:** Wave 2B remains strictly `autonomy = "observe_only"` in both `oc_controller.py` and `oc_workflow/`. Live nudging, orchestrator wakes, and `CalibrationReplayGrant` replay remain Wave 3.
- **SvelteKit UI & `oc.dashboard@1` contract boundary:** Exposing the 26-key `workflow_run_lease` and 18-key `workflow_resume_batch` supervision fields to the SvelteKit Approval Inbox requires a coordinated `oc.dashboard@1` schema update with the Dashboard/UI contract lane. In Wave 2B, those covered bodies remain host-internal (`oc_controller.py`, `ControllerWorkflowLeasePort`, and attended CLI `OperatorDisplayConfirmation`), with zero edits to `apps/dashboard/`.

---

## 2. `oc_controller.py` Covered Body Contract

### 2.1 Effect Allowlists & Canonical Target Scope

Define explicit effect allowlists inside `oc_controller.py` (mirroring `oc_workflow/ports.py`):

- `_WAVE1_ALLOWED_EFFECTS`: exact 11-element set (`read_metrics`, `update_health_projection`, `post_advisory_inbox`, `run_safe_verify`, `spawn_lane`, `acquire_lane_lease`, `post_human_gate`, `terminal_complete`, `terminal_reject`, `terminal_fail`, `terminal_cancel`).
- `_SUPERVISION_OFFLINE_EFFECTS`: exact 5-element set (`read_metrics`, `update_health_projection`, `post_advisory_inbox`, `call_local_decisions_offline`, `call_local_synthetic_verifier`).
- `_SUPERVISION_METERED_EFFECTS`: exact 2-element set (`call_decisions_model`, `call_blind_check_model`).
- `_SUPERVISION_ALLOWED_EFFECTS = _SUPERVISION_OFFLINE_EFFECTS | _SUPERVISION_METERED_EFFECTS`.

Define strict canonical `target_scope` validation for Wave 2 supervision bodies (`_validate_supervision_target_scope`, also aligned in `oc_workflow/supervision_schema.py:validate_supervision_run_parameters`):

- Closed 3-key `{allow_remote_workers: bool, bound_targets: list[str], target_selector: "launched_targets" | "bound_targets"}`.
- `bound_targets`: sorted unique list (`bound == sorted(set(bound))`), length `<= 64`, every entry matches `_OPAQUE_ID` (`<= 128` chars).
- If `target_selector == "launched_targets"`: `bound_targets` MUST be `[]`.
- If `target_selector == "bound_targets"`: `bound_targets` MUST be non-empty (`1..64` entries).

### 2.2 `TYPED_KIND_RUN_LEASE` (`workflow_run_lease`)

`oc_controller._validate_run_lease_body(body)` dispatches strictly on `body.get("semantics_version")`:

- `"wave1-statechart-v1"`: 20-key `_RUN_LEASE_KEYS` validator, unchanged for every valid Wave 1 body, tightened to require `set(body["reachable_effects"]) <= _WAVE1_ALLOWED_EFFECTS`.
- `"wave2-supervision-v1"`: validated by `_validate_supervision_run_lease_body(body)` against a closed **26-key** schema `_SUPERVISION_RUN_LEASE_KEYS`:

| Key | Type & Constraint |
|---|---|
| `semantics_version` | Exact literal `"wave2-supervision-v1"` |
| `is_resume_batch` | Exact literal `False` |
| `resume_from_run_id` | Exact literal `None` |
| `requested_by` | `_ID` (<= 64 chars) |
| `owner_role` | Exact literal `"operator"` (controller Tier-A proposals are strictly operator-owned in Wave 2B; `$0` auto-observer runs use `mint_auto_observer_lease`) |
| `run_id` | `_OPAQUE_ID` (<= 128 chars) |
| `workflow_id` | `_WORKFLOW_ID` (<= 72 chars) |
| `instance_name` | `_INSTANCE_NAME` (<= 63 chars) |
| `spec_digest` | 64-hex lowercase SHA-256 (`_DIGEST`) |
| `workflow_plan_digest` | 64-hex lowercase SHA-256 (`_DIGEST`) |
| `route_kind` | `"synthetic"` or `"live"` |
| `autonomy` | Exact literal `"observe_only"` (Wave 2B rejects `"nudge_bounded"` and `"orchestrator_signal"`) |
| `target_scope` | Strict canonical supervision target scope (§2.1) |
| `allowed_orchestrator_signals` | Exact empty list `[]` |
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
| `display_summary` | Non-empty `str`, `<= 8192` UTF-8 bytes, strict control/bidi clean + canonical line structure (§2.3) |
| `display_summary_sha256` | Exact 64-hex SHA-256 of `display_summary.encode("utf-8")` |

*(Exact 26 closed keys — `set(body.keys()) == _SUPERVISION_RUN_LEASE_KEYS`; zero extra or missing keys allowed.)*

#### Defense-in-depth cross-field invariants enforced inside `oc_controller.py`

1. **Scope parity & canonical bounds:**
   - `supervision_params["schema"] == "supervision_run_parameters@1"`.
   - `supervision_params["target_selector"] == target_scope["target_selector"]`.
   - `supervision_params["bound_targets"] == target_scope["bound_targets"]`.
   - `supervision_params["allow_remote_workers"] == target_scope["allow_remote_workers"]`.
   - `type(supervision_params["auto_resume_metered_observe_only"]) is bool`.
2. **Offline vs. metered effect & cap symmetry:**
   - Let `effects = set(body["reachable_effects"])`, `dec_spend = decisions_caps["max_spend_microusd"]`, `dec_calls = decisions_caps["max_calls_per_hour"]`, `bc_spend = blind_check_caps["max_spend_microusd"]`.
   - If `is_metered is False`:
     - `route_kind == "synthetic"`
     - `effects <= _SUPERVISION_OFFLINE_EFFECTS`
     - `dec_spend == 0` and `bc_spend == 0`
     - `dec_calls > 0` iff `"call_local_decisions_offline" in effects` (else `dec_calls == 0`)
     - `supervision_params["auto_resume_metered_observe_only"] is False`
   - If `is_metered is True`:
     - `route_kind == "live"`
     - `effects <= _SUPERVISION_ALLOWED_EFFECTS` and `bool(effects & _SUPERVISION_METERED_EFFECTS)`
     - If `"call_decisions_model" in effects`: `dec_spend > 0` and `dec_calls > 0`.
     - Else (`"call_decisions_model" not in effects`): `dec_spend == 0`, and `dec_calls > 0` iff `"call_local_decisions_offline" in effects` (else `dec_calls == 0`).
     - If `"call_blind_check_model" in effects`: `bc_spend > 0`.
     - Else (`"call_blind_check_model" not in effects`): `bc_spend == 0`.
3. **Scope key:** Remains `f"{TYPED_KIND_RUN_LEASE}:{body['run_id']}"`.

### 2.3 Anti-Forgery `display_summary` Format & Controller Structural Check

To guarantee that author-controlled fields (specifically `rubric`) can never forge host-computed lines (such as `limits:` or `excerpt_disclosure=`) or visually spoof terminal/UI output:

1. **Character hygiene (identical to `oc_workflow/canonical.py:check_no_control_or_bidi(..., allow_newlines=True)`):**
   - Both `compile_supervision_plan()` and `oc_controller.py` reject:
     - All C0 controls (`U+0000..U+001F`) **except** LF (`\n`, `U+000A`) — explicitly banning `\x00`, `\x1b` (ANSI CSI/OSC), and `\r`.
     - DEL & C1 controls (`U+007F..U+009F`).
     - Unicode bidi overrides/isolates/marks (`U+061C`, `U+200E`, `U+200F`, `U+202A..U+202E`, `U+2066..U+2069`).
     - Zero-width characters (`U+200B..U+200D`, `U+FEFF`), line/paragraph separators (`U+2028`, `U+2029`), and lone surrogates (`U+D800..U+DFFF`).
   - Total length must satisfy `1 <= len(display_summary.encode("utf-8")) <= 8192` (enforced at both compile time and controller admission).
2. **Host-first fixed line layout (`_render_supervision_display_summary`):**
   All host-computed lines appear first in a fixed order, and author text appears strictly on the final line as a single-line JSON string (so embedded `\n` in `rubric` is rendered literally as `\n` and cannot begin a line):
   1. `workflow=<workflow_id> mode=supervision autonomy=observe_only route_kind=<route_kind> is_metered=<true|false>`
   2. `limits: decisions_calls_per_hour=<int> decisions_spend_microusd=<int> fleet_checks_per_hour=<int> audit_checks_per_hour=<int> blind_spend_microusd=<int>`
   3. `excerpt_disclosure: mode=<none|error_excerpt> routes=<json_list> sources=<json_list> uses=<json_list> max_bytes=<int>`
   4. `system1_pool: <comma-separated route_id:effort(max=max_effort)>`
   5. `blind_check_pool: <comma-separated route_id:effort(max=max_effort)>`
   6. `system1_policy: decision_type=<str> healthy_choice=<str> abstain_policy=fail_closed_abstain canary=<true|false> framing=<str> max_output_tokens=<int>`
   7. `system1_choices: <json_object mapping choice -> action_class>`
   8. *(Present iff `auto_resume_metered_observe_only is True`; forbidden when `False`)* Exact line: `WARNING: Auto-resume on same-boot daemon restart is enabled for this metered observe_only supervisor and may resume paid LLM calls up to remaining spend caps and lease TTL.`
   9. *(Strictly the final line)* `rubric_json=<single-line json.dumps(rubric, ensure_ascii=False)>`
3. **Controller structural + hash verification (`oc_controller._validate_supervision_display_summary`):**
   - Verifies strict character hygiene and `<= 8192` UTF-8 bytes.
   - Verifies `hmac.compare_digest(hashlib.sha256(display_summary.encode("utf-8")).hexdigest(), body["display_summary_sha256"])`.
   - Splits on `\n`, verifies exact line count (`8` when `auto_resume_metered_observe_only is False`, `9` when `True`) and exact ordered line prefixes (`workflow=`, `limits: `, `excerpt_disclosure: `, `system1_pool: `, `blind_check_pool: `, `system1_policy: `, `system1_choices: `, optional exact `METERED_AUTO_RESUME_WARNING` line, final `rubric_json=`).
   - Parses `workflow=`, `limits: `, and `excerpt_disclosure: ` values and asserts exact equality against the structured body fields (`workflow_id`, `route_kind`, `is_metered`, `decisions_caps["max_calls_per_hour"]`, `decisions_caps["max_spend_microusd"]`, `blind_check_caps["max_spend_microusd"]`, `excerpt_disclosure_mode`).
   - Parses the final `rubric_json=` payload via `json.loads(...)` and requires a `str` result (confirming author text occupies strictly that single JSON-escaped value).

### 2.4 `TYPED_KIND_RESUME_BATCH` (`workflow_resume_batch`)

`_validate_resume_entry(entry)` accepts:
- **Wave 1 entry:** exact 17-key `_RESUME_ENTRY_KEYS` (implicit `semantics_version = "wave1-statechart-v1"`), tightened to require `set(entry["reachable_effects"]) <= _WAVE1_ALLOWED_EFFECTS`.
- **Wave 2 supervision entry:** exact 18-key `_RESUME_ENTRY_KEYS | {"semantics_version"}` where:
  - `entry["semantics_version"] == "wave2-supervision-v1"`
  - `entry["autonomy"] == "observe_only"`
  - `entry["allowed_orchestrator_signals"] == []`
  - Strict canonical supervision `target_scope` (§2.1)
  - `route_kind` ↔ `reachable_effects` consistency:
    - If `route_kind == "synthetic"`: `set(entry["reachable_effects"]) <= _SUPERVISION_OFFLINE_EFFECTS`.
    - If `route_kind == "live"`: `set(entry["reachable_effects"]) <= _SUPERVISION_ALLOWED_EFFECTS` and `bool(set(entry["reachable_effects"]) & _SUPERVISION_METERED_EFFECTS)`.
  - `remaining_limits_json`: `len(raw.encode("utf-8")) <= 16384`, valid JSON object with a `"remaining"` mapping whose `max_turns == 0`, `max_review_rounds == 0`, `max_spawns == 0`, and (if present) `max_total_nudges_per_run == 0` and `max_nudges_per_target_per_hour == 0`.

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
   - Verifies `req.supervision_params` via `validate_supervision_run_parameters`, verifies `compute_supervision_run_parameters_digest(params) == req.run_parameters_digest`, and verifies `params` matches `req.requested_target_scope`.
   - Mints inside `txn` with `boottime_us` + `boot_id` + `decisions_caps_json = {"max_calls_per_hour": req.max_decisions_calls_per_hour, "max_spend_microusd": 0}` and `blind_check_caps_json = {"max_spend_microusd": 0}`.
   - Enables `ensure_builtin_supervisor_running` against production `ControllerWorkflowLeasePort` (including post-reboot fresh-run startup once `boot_workflow_engine()` completes cleanly).

2. **`propose_run_lease` / `decide_and_invoke_run_lease` (Approval Inbox Tier-A flow):**
   - `build_workflow_run_lease_body` builds the exact 26-key supervision covered body when `req.semantics_version == SEMANTICS_VERSION_WAVE2_SUPERVISION`:
     - Validates `req.supervision_params` via `validate_supervision_run_parameters` and verifies `compute_supervision_run_parameters_digest(params) == req.run_parameters_digest`.
     - Verifies all 4 supervision digests (`candidate_rubric_digest`, `limits_digest`, `route_pools_digest`, `supervision_policy_digest`) are valid 64-hex SHA-256 strings.
     - Computes `display_summary_sha256 = sha256(req.display_summary.encode("utf-8"))` and validates structure/hygiene.
     - Submits the covered body to `oc_controller.Controller.propose(TYPED_KIND_RUN_LEASE, body, ...)` so the controller's domain-separated `body_digest` covers every System-1 parameter (`decision_type`, `healthy_choice`, `abstain_policy=fail_closed_abstain`, `choice_class`, canary setting, rubric/choices via `candidate_rubric_digest` + `display_summary`), coupled route pools (`route_pools_digest`), supervision policy (`supervision_policy_digest`), caps (`limits_digest`, `decisions_caps`, `blind_check_caps`), and scope (`supervision_params`, `target_scope`).
   - **Direct vs. transitive reconciliation parity:**
     - `_grant_matches_pending_request` and `_reconciled_grant_matches_pending_request` directly compare `run_id`, `workflow_id`, `spec_digest`, `workflow_plan_digest`, `route_kind`, `semantics_version`, `instance_name`, `run_parameters_digest`, `owner_principal`, `owner_role`, `autonomy`, `effective_target_scope`, `allowed_orchestrator_signals`, `lane_caps`, `nudge_caps_json`, `decisions_caps_json` (including `max_calls_per_hour` for supervision), `blind_check_caps_json`, `boot_id`, and wall/boottime expiry bounds.
     - Fields not stored directly on `WorkflowRunLeaseGrant` (`reachable_effects`, `candidate_rubric_digest`, `limits_digest`, `route_pools_digest`, `supervision_policy_digest`, `excerpt_disclosure_mode`, `is_metered`, and `display_summary_sha256`) are **transitively pinned at reconcile via `workflow_plan_digest`**, because `CompiledSupervisionPlan.to_plan_body()` / `workflow_plan_digest` commits to every one of those fields (including `supervision_policy_digest`, which commits to `candidate_rubric_digest` and `route_pools_digest`, and `display_summary` is a pure deterministic function of the compiled plan); `supervision_params` is additionally pinned via `run_parameters_digest`. Any tamper in those fields yields a different `workflow_plan_digest` (or `run_parameters_digest`), causing `_reconciled_grant_matches_pending_request` to fail and trigger `_enforce_post_commit_revocation`.
   - `make_supervision_admit_fn` bridges `decide_and_invoke_run_lease` directly to `_persist_supervision_run_in_tx` inside a single `store.write_tx()`, enforcing `_assert_admit_closure_matches_request` and post-commit revocation fencing.

3. **`mint_operator_lease` (attended local CLI direct mint):**
   - Requires `actor.role == Role.OPERATOR` and `actor.channel == "local_cli_attended"`.
   - For `SEMANTICS_VERSION_WAVE2_SUPERVISION`, runs the full supervision validation (same invariants as `build_workflow_run_lease_body`) AND verifies `OperatorDisplayConfirmation` in constant time against **every** pinned digest:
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
| 1-token-per-byte worst-case per-call spend reserve | `estimated_unit_cost_microusd` or `ceil(bytes / 2)` can sit below actual token cost on dense JSON/punctuation/byte-fallback UTF-8 | Use a strict **1-token-per-UTF-8-byte** input upper bound. At **dispatch time** (`execute_decisions_call` / `execute_blind_check_call`), compute `worst_case_dispatch_cost = compute_host_catalog_cost(cat, HostUsageMetadata(input_tokens=len(serialized), output_tokens=max_output_tokens))` directly from the exact serialized payload bytes in hand and reserve `effective_reserve = max(1, cat.estimated_unit_cost_microusd, worst_case_dispatch_cost)`. At **compile time**, construct the canonical worst-case serialized byte ceiling for each role (System-1: static request + worst-case metrics + `CANARY_LABEL` + `(len(nonce_envelope) + excerpt_disclosure.max_bytes)` iff `mode == "error_excerpt"` else `0`; blind check: exact compiled 4-tool schema JSON with `allowed_template_ids`/`allowed_categories`/`allowed_reason_codes` + worst-case metrics), require live role spend caps `>= min(compiled_worst_case_cost)` (`INVALID_SPEND_CAP`), and audit `supervision_spend_cap_overage` if an upstream broker ever reports anomalous token counts above compiled ceilings. |
| Budget exhaustion vs. ledger outage, dismissal respect & auto-recovery | `_select_pool_route` conflated ledger exceptions with budget exhaustion; notices never auto-resolved on recovery; operator-dismissed notices re-posted every tick; `quota_ledger_error`/`quota_reservation_mismatch` stayed silent | Split `_select_pool_route` outcome into `("ok", entry, cat)`, `("budget_exhausted", None, None)`, and `("ledger_unavailable", None, None)`. Post distinct deduplicated notices (`budget_exhausted:<call_kind>` with `kind="budget_exhausted"` vs. `ledger_unavailable:<call_kind>` with `kind="advisory", severity="high"`) and audit rows (`supervision_budget_exhausted` vs. `supervision_ledger_unavailable`). Once latched in `_notified_budget_exhausted` / `_notified_ledger_unavailable`, do **not** re-upsert on later ticks while still exhausted/unavailable (so operator dismissal is respected). When a subsequent tick succeeds for `<call_kind>`, auto-resolve any open `budget_exhausted:<call_kind>` or `ledger_unavailable:<call_kind>` item (`status = 'auto_resolved'`), write a recovery audit row, and clear the latch. |
| Production `human_input_lease_checker` enforcement | `ObserveOnlySupervisor.__init__` defaulted `human_input_lease_checker=None` to `lambda _lane: False` | Add `ObserveOnlySupervisor.for_production(...)` requiring an explicit non-`None` `human_input_lease_checker` (raising `WorkflowPolicyError("HUMAN_LEASE_CHECKER_REQUIRED", ...)` if `None`), ensuring production daemon wiring cannot silently disable human-input lease suppression while keeping unit-test constructors clean. |
| Out-of-scope lane audit visibility | Out-of-scope lanes produced zero audit visibility | Track `_audited_out_of_scope_lanes: set[tuple[str, str]]` in `ObserveOnlySupervisor`; emit one `supervision_lane_out_of_scope` audit row per `(lane_key, incarnation_id)` when excluded by `bound_targets` or `allow_remote_workers=False` (updated only after `write_tx()` commits). |
| Restart vs. dispatch headroom parity | Restart check `used >= cap` differed from dispatch `used + reserve > cap` | Persist `min_decisions_unit_cost_microusd` and `min_blind_check_unit_cost_microusd` in `plan_body` (minimum compiled 1-token-per-byte reserve among live entries in each pool, `0` if offline-only). `_metered_supervision_budget_ok` in `restart.py` refuses auto-resume if `used + min_unit_cost > cap` (falling back to `used >= cap` for legacy snapshots without the field). |
| Idempotent Tier-B upsert revision stability | `_upsert_tier_b_item` bumped `item_revision` even when `content_digest` and `severity` were unchanged | Compare existing `(content_digest, severity)` against incoming values; if identical, return `item_id` without incrementing `item_revision` or executing a no-op `UPDATE`. |
| Post-commit dedupe state hygiene | `_dropped_inbox_dedupe_keys` mutated inside `write_tx()` before commit | Capture drop/success outcome from `write_tx()` and update `self._dropped_inbox_dedupe_keys` strictly *after* the `with self._store.write_tx()` block commits cleanly. |
| Blind-check inbox-cap drop outcome | Blind-check escalation dropped by inbox cap still returned `"escalated_human"` | When `_upsert_tier_b_item` returns `None` in `_apply_observe_only_blind_action`, return `"escalated_human_inbox_cap_dropped"` / `"escalated_workspace_churn_inbox_cap_dropped"` / `"downgraded_advisory_inbox_cap_dropped"` respectively. |

---

## 5. Threat Model & Fail-Closed Guarantees

1. **Cross-mode smuggling (Wave 1 vs. Wave 2):** `oc_controller.py` validates exact closed key sets AND explicit effect allowlists per `semantics_version` (`_WAVE1_ALLOWED_EFFECTS` for Wave 1; `_SUPERVISION_OFFLINE_EFFECTS` / `_SUPERVISION_METERED_EFFECTS` for Wave 2). A caller cannot submit Wave 1 `inputs` under `"wave2-supervision-v1"`, nor sneak `call_decisions_model` or `supervision_digests` under `"wave1-statechart-v1"`.
2. **Tier-A display spoofing & line forgery:** Host-computed lines precede author text, `rubric` is rendered strictly as a single-line `rubric_json=...` payload at the bottom, and `oc_controller.py` enforces full control/bidi/ANSI/CR hygiene, exact line prefixes, `limits:` / `excerpt_disclosure:` numeric & mode equality with the structured body, exact `METERED_AUTO_RESUME_WARNING` line presence/absence, and `display_summary_sha256` equality. Attended CLI `mint_operator_lease` additionally verifies all 4 supervision digests + `display_summary_sha256` on `OperatorDisplayConfirmation`.
3. **Metered laundering on `$0` auto-observer path:** `ControllerWorkflowLeasePort.mint_auto_observer_lease` rejects any `is_metered=True`, `route_kind="live"`, `excerpt_disclosure_mode!="none"`, non-zero spend/lane/nudge cap, `auto_resume_metered_observe_only=True`, or effect outside `OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS`.
4. **Autonomy escalation (`nudge_bounded` / `orchestrator_signal`) before Wave 3:** Rejected directly inside `oc_controller.py` for both `workflow_run_lease` and `workflow_resume_batch` whenever `semantics_version == "wave2-supervision-v1"`.
5. **Reconciliation downgrade or lease-param tampering:** `_reconciled_grant_matches_pending_request` checks direct grant fields (`decisions_caps_json` including `max_calls_per_hour`, `blind_check_caps_json`, `nudge_caps_json`, `lane_caps`, `effective_target_scope`, `allowed_orchestrator_signals`, `boot_id`, and wall/boottime expiry bounds) AND transitively pins `reachable_effects`, supervision digests, `excerpt_disclosure_mode`, `is_metered`, and `display_summary_sha256` via `workflow_plan_digest` (and `supervision_params` via `run_parameters_digest`). Any mismatch triggers immediate `_enforce_post_commit_revocation`.
6. **Zero `CLOCK_MONOTONIC` leakage into controller/lease paths:** All lease expiries and controller proposals continue to use `CLOCK_BOOTTIME` + `boot_id` exclusively; existing static source-audit test in `test_oc_workflow_controller_adapter.py` enforces zero `CLOCK_MONOTONIC` in `oc_controller.py`, `oc_workflow/ports.py`, and `oc_workflow/controller_adapter.py`.

---

## 6. Verification & Coverage Plan (Gate 2 Criteria)

1. **`tests/test_controller_core.py`:** Exhaustive unit & adversarial tests for Wave 1 `_WAVE1_ALLOWED_EFFECTS` refusal, `_validate_supervision_run_lease_body`, `_validate_supervision_display_summary`, and supervision `_validate_resume_entry` covering every accepted form and every refusal branch — including multi-line forged `rubric` injection, ANSI `\x1b` / `\r` / bidi control injection, `limits:` mismatch vs. `decisions_caps`, missing/spurious `METERED_AUTO_RESUME_WARNING`, `owner_role="orchestrator"`, non-empty `bound_targets` with `launched_targets`, duplicate/unsorted/`>64` `bound_targets`, mixed offline/live spend-cap asymmetry, oversized/non-zero-cap `remaining_limits_json`, and `"synthetic"` resume entry carrying metered effects — achieving **100% line and branch coverage** on `oc_controller.py`.
2. **`tests/test_oc_workflow_controller_adapter.py` & `tests/test_oc_workflow_supervision_runtime.py`:**
   - End-to-end `propose_run_lease` -> `decide_and_invoke_run_lease` -> `ObserveOnlySupervisor.run_tick()` over production `ControllerWorkflowLeasePort` + `oc_controller.Controller`.
   - End-to-end `ensure_builtin_supervisor_running` over production `ControllerWorkflowLeasePort` (including post-reboot fresh run admission and refusal of metered/excerpt-disclosing plans on `mint_auto_observer_lease`).
   - Attended CLI `mint_operator_lease` confirming all 4 supervision digests + `display_summary_sha256` and rejecting every single-field tamper.
   - Forged multi-line `rubric` test proving `_render_supervision_display_summary` encodes it as single-line `rubric_json=` after all host lines and passes controller validation without forging `limits:`; plus compile-time `> 8192`-byte `display_summary` rejection.
   - End-to-end paused metered supervision run -> `WorkflowRestartController.build_resume_batch_card` -> `ControllerWorkflowLeasePort.propose_resume_batch` / `decide_and_invoke_resume_batch` -> resumed `run_tick()`.
   - Reconcile mismatch tests: direct field mismatches (`decisions_caps` `max_calls_per_hour`, `blind_check_caps`, `effective_target_scope`) AND transitive `workflow_plan_digest` mismatch when a pending supervision request differs only in `reachable_effects`, supervision digests, `excerpt_disclosure_mode`, `is_metered`, or `display_summary_sha256`, verifying post-commit revocation.
   - Standalone regression tests for 1-token-per-byte worst-case spend reserve (dense punctuation excerpt + overage audit), ledger outage vs. budget exhaustion + operator-dismissal respect + auto-resolve recovery, `ObserveOnlySupervisor.for_production(...)` rejecting `human_input_lease_checker=None`, out-of-scope lane audit visibility, restart/dispatch headroom parity, idempotent upsert revision stability, post-commit dedupe hygiene, and blind-check inbox-cap drop actions.
3. **Standard repo gates:** `tests/test_oc_workflow*.py`, `tests/test_controller_core.py`, `tests/test_ci.py`, `tools/ci/run.py quality`, `git diff --check`, real-Podman `tests/security.sh`, 100% line & branch coverage on `oc_controller.py` and all Wave 2B changes, and clean hosted CI + SonarCloud Quality Gate (`0` new issues).
