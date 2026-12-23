# PRD N Wave 2A Gate 1 Walkthrough: Observe-Only Fleet Supervisor, Coupled Route Pools & Blind Verification

Parent: [prd_n2.md](../../prd_n2.md) · siblings: [prd_n.md](../../prd_n.md), [prd_n1.md](../../prd_n1.md), [prd_n3.md](../../prd_n3.md) · predecessor: [WAVE1D_GATE1_WALKTHROUGH.md](WAVE1D_GATE1_WALKTHROUGH.md)

This document is the pre-implementation Gate 1 design and security walkthrough for **PRD N Wave 2A** — the observe-only fleet supervisor backend inside `oc_workflow/`. It settles the two operator Wave 2A decisions recorded on 2026-12-01, resolves all eight N0 Wave 2 Gate 1 follow-ups from [prd_n2.md](../../prd_n2.md#wave-2-gate-1-follow-ups), and fixes the exact schemas, ports, fail-closed boundaries, SQLite DDL, and verification tests before any production Wave 2A code is written.

---

## 1. Scope and trust boundaries

### 1.1 Files owned by Wave 2A

Wave 2A stays strictly inside `oc_workflow/`, its test suite, CI registration, and PRD documentation (building on `main` after Wave 1D PR `#242` lands):

- `oc_workflow/metrics.py` — hard-separated `trusted_metrics` vs. `untrusted_claims` in-memory aggregator, canonical `MetricSnapshot`, lazy `WorkspaceProbe` scheduler (per-lane concurrency `1`), and `metrics_rollups` SQLite ring buffer (`1m` / `5m` / `1h`).
- `oc_workflow/supervision_schema.py` (+ additive hooks in `oc_workflow/schema.py`, `oc_workflow/plan.py`, `oc_workflow/ports.py`, `oc_workflow/errors.py`, `oc_workflow/canonical.py`) — `mode = "supervision"` (`SEMANTICS_VERSION_WAVE2_SUPERVISION = "wave2-supervision-v1"`), shared coupled `(route_id, reasoning_effort, max_reasoning_effort)` `RoutePoolEntry` primitive, canonical `[supervision.excerpt_disclosure]`, compiled `choice_class` map, `candidate_rubric_digest`, `supervision_policy_digest`, Tier-0 thresholds (including unconditional busy-spin and per-stage wall caps), closed `supervision_run_parameters@1` schema, and `WorkflowRunLeaseRequest` / `InMemoryWorkflowLeasePort` supervision contract.
- `oc_workflow/supervision_policy.py` — closed `"decisions-typed"` and `"blind-check-typed"` request builders and strict response parsers, explicit runtime disclosure/source/route/use gates, 128-bit random-nonce `<oc-untrusted-data>` framing + breakout escaping, final-payload `OverlapCanaryScanner` gate, host-side cost metering (never trusting model-reported cost), mandatory deterministic offline `LocalRulesV1Evaluator` (`decisions:local-rules-v1`), and deterministic synthetic blind verifier for CI/air-gapped hosts.
- `oc_workflow/throttler.py` — per-lane leading + single-trailing coalesced throttler, fleet-wide concurrency/hourly caps, non-starvable + capped audit slice, dynamic uniform audit interval widening + nominal/realized inclusion-rate tracking, `near_threshold` sub-capped stratum with per-lane cooldown/round-robin, sleep/wake gap detector (`CLOCK_BOOTTIME` vs. `CLOCK_MONOTONIC`), and `(provider_route, remote_worker, error_class)`-keyed correlated-fault coalescer.
- `oc_workflow/supervisor.py` — `ObserveOnlySupervisor` runtime: Tier-0 deterministic backstops, ambiguous-signal System-1 invocation gate, zero-authority System-1 dispatch (with metrics-only re-check before accepting any `none` verdict from an excerpt-bearing call), host-selected coupled route-pool failover via `QuotaLedgerPort`, crash-safe `supervision_dispatch_log` + `QuotaLedgerPort` reservation/settlement, metrics-only blind verifier dispatch, late-result lease/incarnation/`InputLease` re-verification, anti-spoofing freshness guard (strictly narrowed Class A host-authored progress vs. capped Class B workspace-churn deferral), `observe_only` tool enforcement + advisory downgrade, and exact paired `supervision_calibration_log` persistence.
- `oc_workflow/restart.py` + `oc_workflow/controller_adapter.py` (guard only) — additive Wave 2A restart hooks: `_has_uncertain_steps_in_tx` extended to check `supervision_dispatch_log` (`status IN ('in_flight', 'uncertain') OR settlement_status = 'pending'`), boot reconciliation for crash-abandoned `reserving` / `in_flight` / `pending` rows plus an explicit operator reconciliation action (`reconcile_supervision_dispatch`), `workflow_runs.survives_restart = 1` storage for `mode = "supervision"`, `$0` built-in supervisor fresh-run startup after host reboot, `auto_resume_metered_observe_only` same-boot gating, and explicit fail-closed refusal of `wave2-supervision-v1` across all three `ControllerWorkflowLeasePort` entry points until Wave 2B wires `oc_controller.py`.
- `oc_workflow/builtin_supervisor.py` — `builtin/firstmate-supervisor.toml` (observe-only, `$0` offline default) and its `:ro` `orchestrator_skill`.
- `oc_workflow/store.py` — additive `STRICT` schema migration adding `metrics_rollups`, `supervision_dispatch_log`, `supervision_calibration_log`, `supervision_throttler_state`, and `supervision_incident_deferrals` (zero breaking changes to Wave 1 tables or `human_inbox_items` constraints).
- `tests/test_oc_workflow_supervision_*.py`, `tests/test_ci.py`, `tools/ci/run.py`.

### 1.2 Explicit non-goals, Wave 1D dependency, and untouched seams

- **Untouched host/provider files:** `oc-sandbox`, `oc-bridge.py`, `oc_controller.py`, `oc_claude/`, `oc_openai/`, `oc_google/`, `oc_providers/`, and `oc_orchestrator/` are NOT modified in Wave 2A.
- **Prerequisite:** Wave 2A code branches from `main` after Wave 1D (PR `#242`) lands `CLOCK_BOOTTIME` + `boot_id` lease/restart primitives and `ALL_ALLOWED_EFFECTS` enforcement in `oc_workflow/`.
- **Exact Tier-A `ControllerWorkflowLeasePort` & `oc_controller.py` boundary (Wave 2A vs. Wave 2B):**
  - Wave 1D's `oc_controller.py` `workflow_run_lease` covered body (`WAVE1D_GATE1_WALKTHROUGH.md`) enforces `semantics_version == "wave1-statechart-v1"` and Wave 1 5-field `inputs`, and does not yet carry supervision covered fields (`candidate_rubric_digest`, `supervision_policy_digest`, coupled route pools, `excerpt_disclosure`, `auto_resume_metered_observe_only`).
  - Therefore, in Wave 2A:
    - `OBSERVE_ONLY_ALLOWED_EFFECTS` stays unchanged (Wave 1's 3-element set).
    - `InMemoryWorkflowLeasePort` implements the full supervision `WorkflowRunLeaseRequest` contract (`$0` auto-observer checks + metered Tier-A requirement) for Wave 2A runtime and adversarial tests.
    - Production `ControllerWorkflowLeasePort` explicitly **refuses** `semantics_version == "wave2-supervision-v1"` across **all three** admission entry points — `propose_run_lease`, `mint_auto_observer_lease`, AND `mint_operator_lease` (attended CLI) — with `WorkflowPolicyError("ERR_WAVE2B_CONTROLLER_REQUIRED", ...)` (verified by unit tests), so no supervision run can slip through `ControllerWorkflowLeasePort` with an unverified body before Wave 2B.
  - **Deferred to Wave 2B (separate follow-up PR touching `oc_controller.py` + `oc_workflow/controller_adapter.py`):** extending `oc_controller.py`'s `workflow_run_lease` v2 covered body to admit `semantics_version == "wave2-supervision-v1"` with explicit covered supervision fields, deterministic Tier-A `display_summary` rendering, and live HTTP adapter wiring to `prd_m1`'s `oc_broker_http.py`.
- **Other items deferred to Wave 2B / Wave 3:**
  - Live `health_nudge_lane` execution, live `health_wake_orchestrator` delivery, `calibration_examples_query`, `CalibrationReplayGrant`-gated `workflow_calibration_replay`, and Trusted Chrome calibration views (Wave 3).
  - Parallel/scout stages in `builtin/prd-delivery-pipeline` and per-stage / subagent `orchestrator_pick_from_pool` dispatch (Wave 2B — reusing the exact coupled `RoutePoolEntry` primitive defined in Wave 2A).

### 1.3 Trust boundaries

| Boundary | Rule |
|---|---|
| `trusted_metrics` vs. `untrusted_claims` | `MetricSnapshot` and Tier-0 guards accept **only** host-observed numeric/enum facts. Only strictly host-authored **Class A** progress advances `last_progress_monotonic_us` (resetting `stall_seconds`), suppresses `health_escalate_human`, or auto-resolves Tier-B items; agent-controlled commits, diff churn, added tests, and transport frames can NEVER reset stall timers or silence escalations. |
| System-1 zero authority | System-1 has **no** handle to `HumanInbox`, nudges, orchestrator wakes, or workflow state mutations. It returns a typed verdict that can only record a prediction and submit a trigger to `CoalescedThrottler`. |
| Host-only supervision route control | `health_watch_system1` and `health_verifier` route pools are **strictly host-selected** (`host_auto_fallback` only). Neither sandboxes nor `-o` can override supervision routes, reasoning effort, rubrics, or disclosure policy at runtime. |
| Excerpt disclosure & anti-suppression | External supervision calls default to `excerpt_disclosure.mode = "none"` (zero untrusted strings). In Wave 2A, **blind checks (`"blind-check-typed"`) are strictly metrics-only (never carry `error_excerpt`)**, so untrusted stderr can never induce a false `health_record_ok`. For System-1 (`"decisions-typed"`), opt-in `error_excerpt` uses explicit runtime (`if ...: raise WorkflowPolicyError`, never `assert`) checks on `excerpt_source`, `route_id`, and `use_kind`, forced injection canary when an excerpt is present, 128-bit random-nonce framing with breakout escaping, final-payload `OverlapCanaryScanner` scanning of the **exact final serialized bytes**, AND an **anti-suppression rule**: untrusted excerpts may only raise the action class — if an excerpt-bearing System-1 call returns `healthy_choice` (`action_class == "none"`), the host re-evaluates metrics-only (`excerpt = None`, `include_canary = False`) before accepting `none`. |
| Host-side spend metering & crash recovery | Spend is computed strictly by the **host** from broker/transport usage metadata multiplied by `ModelCatalogPort` pricing (never from model output), settling full `reserved_microusd` whenever host usage metadata is absent or on any `ABSTAIN` / transport error. Live-daemon transport or parser exceptions settle full reserved cost immediately (`status = 'settled_unknown_outcome'`, `settlement_status = 'settled'`); only rows still `status = 'in_flight'` after an unclean daemon crash enter `status = 'uncertain'` and block restart with `_REASON_NEEDS_RECONCILE` until explicitly reconciled. |

---

## 2. Settled operator decisions and resolution of all 8 N0 Gate 1 follow-ups

### Decision A — Explicit role-named coupled `(route_id, reasoning_effort)` route pools (settled 2026-12-01)

Operator direction:
- Separate lightweight reasoning tier for `health_verifier` (blind alert confirmation + timer-based FN audits), distinct from `health_watch_system1` (zero-authority health watch) and `-o` (full orchestrator).
- Explicit role-named model slots where each candidate entry **couples `(route_id, reasoning_effort)`** (for example `Luna` up to `max` <-> `Terra` up to `medium` <-> `Sol` up to `low` as cost-equivalent alternatives in one pool).

Concrete Wave 2A contract:

```python
ROUTE_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{1,31}:[a-z0-9][a-z0-9._-]{0,63}$")
REASONING_EFFORT_ORDER = ("none", "low", "medium", "high", "max")

@dataclass(frozen=True, slots=True)
class RoutePoolEntry:
    route_id: str                       # matches ROUTE_ID_RE, validated in ModelCatalogPort
    reasoning_effort: str               # exact effort for host_auto_fallback, or default effort
    max_reasoning_effort: str           # ceiling (>= reasoning_effort); clamped on every call
    priority: int                       # strictly increasing 0..N-1 in pool order

@dataclass(frozen=True, slots=True)
class RoleRoutePool:
    role: Literal[
        "health_watch_system1",
        "health_verifier",
        "orchestrator",                 # reserved for Wave 2B
        "stage",                        # reserved for Wave 2B
        "subagent",                     # reserved for Wave 2B
    ]
    selection_policy: Literal["host_auto_fallback", "orchestrator_pick_from_pool"]
    entries: tuple[RoutePoolEntry, ...] # 1..8 entries, unique route_id per pool
```

Invariants enforced by `compile_supervision_plan()`:
1. **Mutually exclusive catalog capabilities:** `ModelCatalogPort` assigns each `route_id` a single scalar `capability: Literal["decisions", "tool_calling"]` (mutually exclusive per `route_id`), an `egress_kind: Literal["local_offline", "live_upstream"]`, a `provider_egress_tier: str`, supported `reasoning_efforts: frozenset[str]`, and host pricing (`input_token_microusd_per_1k`, `output_token_microusd_per_1k`, `estimated_unit_cost_microusd`, all `0` for `local_offline`).
2. For `health_watch_system1`:
   - `selection_policy` MUST be `"host_auto_fallback"` (`"orchestrator_pick_from_pool"` is rejected at compile time).
   - Every entry's `route_id` MUST exist in `ModelCatalogPort` with `capability == "decisions"`, with both `reasoning_effort` and `max_reasoning_effort` in `supported_reasoning_efforts` and `reasoning_effort == max_reasoning_effort`.
3. For `health_verifier`:
   - `selection_policy` MUST be `"host_auto_fallback"` (never `-o`-chosen).
   - Every entry's `route_id` MUST exist in `ModelCatalogPort` with `capability == "tool_calling"`, with validated `reasoning_effort == max_reasoning_effort`.
4. **Digest & Tier-A binding:** The full ordered `entries` list (`route_id`, `reasoning_effort`, `max_reasoning_effort`, `egress_kind`, `provider_egress_tier`, `estimated_unit_cost_microusd`) for both pools is hashed into `route_pools_digest`, `supervision_policy_digest`, and `workflow_plan_digest`.
5. **Host failover selection & disclosure interaction:** At dispatch time, the host walks `entries` in priority order and selects the first entry whose `QuotaLedgerPort.has_headroom(route_id, reserved_microusd)` is `True` and whose route health status is not circuit-open. For System-1, if `excerpt_disclosure.mode == "error_excerpt"` and the selected fallback route is NOT in `excerpt_disclosure.allowed_routes`, the supervisor **deterministically strips the excerpt to metrics-only** (`effective_excerpt = None`, `effective_source = None`, `include_canary = False`, incrementing `excerpt_stripped_for_fallback_route` in `metrics_rollups`). If no entry has headroom, the call returns `VerdictKind.ABSTAIN(abstain_reason="quota_exhausted")` (with `route_id = None, reasoning_effort = None`) and falls back to Tier-0 deterministic backstops.
6. **Wave 2B forward compatibility:** `orchestrator_pick_from_pool` (for per-stage and subagent pools in Wave 2B) reuses the exact `RoleRoutePool` + `RoutePoolEntry` dataclass and host clamp `selected_effort <= entry.max_reasoning_effort`. Wave 2A rejects `orchestrator_pick_from_pool` in `mode = "supervision"` specs.

---

### Decision B + Follow-up 5 — Audit sampling strategy & ceiling against reverse starvation (Trap T3 & T11)

Operator direction: Option A (uniform periodic active-lane audit + optional tagged `near_threshold` separate stratum).

Mathematical & fairness specification in `oc_workflow/throttler.py`:

1. **Two non-overlapping fleet hourly budgets** (compiled from `[limits]`):
   - `fleet_max_checks_per_hour >= 4`
   - `fleet_audit_checks_per_hour`: MUST satisfy `ceil(0.25 * fleet_max_checks_per_hour) <= fleet_audit_checks_per_hour <= floor(0.50 * fleet_max_checks_per_hour)` (and `>= 1`).
   - Triggered checks draw from `fleet_triggered_budget = fleet_max_checks_per_hour - fleet_audit_checks_per_hour`.
   - Scheduled audits (`uniform_scheduled` + `near_threshold`) draw **exclusively** from `fleet_audit_checks_per_hour`.
2. **Explicit `near_threshold` sub-cap & uniform floor:**
   ```python
   near_threshold_max_per_hour = (
       math.floor(near_threshold_max_share * fleet_audit_checks_per_hour)
       if near_threshold_enabled
       else 0
   )
   near_threshold_reserved_cap = near_threshold_max_per_hour
   uniform_floor = max(1, fleet_audit_checks_per_hour - near_threshold_reserved_cap)
   ```
3. **Dynamic uniform interval widening & exact inclusion-rate denominators:**
   - Base interval `scheduled_audit_interval_s` (default `900`, bounds `[60, 86400]`).
   - Given `N_active >= 1` currently supervised active lanes:
     ```python
     min_interval_for_floor_s = math.ceil((n_active * 3600) / uniform_floor)
     effective_interval_s = max(scheduled_audit_interval_s, min_interval_for_floor_s)
     nominal_inclusion_rate = min(1.0, scheduled_audit_interval_s / effective_interval_s)
     ```
   - Each newly active lane receives a CSPRNG uniform phase offset in `[0, effective_interval_s)`.
   - **Interaction with `THROTTLED` lanes:** Active lanes currently in `THROTTLED` state **remain eligible** for `uniform_scheduled` audits, and executing a `uniform_scheduled` audit **does NOT reset or extend** the lane's `THROTTLED` window or clear `trailing_queued`.
   - **Unambiguous inclusion-rate accounting & zero-rate guard:** Over the rolling 1h window, `throttler.py` tracks `nominal_eligible_slots = sum_lanes(active_duration_in_window_s / scheduled_audit_interval_s)`, `widened_due_slots`, `executed_uniform_audits`, and `audit_cap_dropped_count`:
     - `realized_inclusion_rate = min(1.0, executed_uniform_audits / max(1.0, nominal_eligible_slots))`
     - `widened_slot_completion_rate = min(1.0, executed_uniform_audits / max(1, widened_due_slots))`
     - **Zero-rate guard:** When `realized_inclusion_rate == 0.0`, the inclusion-adjusted miss estimate `FN_hat` is explicitly `None` (`status = "insufficient_audit_coverage"`) — never dividing by `0.0`.
     - All three rates (`nominal_inclusion_rate`, `realized_inclusion_rate`, `widened_slot_completion_rate`) are persisted on every `supervision_calibration_log` row and `metrics_rollups` bucket.
4. **Separate `near_threshold` stratum (closed response score, trigger, cooldown & round-robin):**
   - The closed `"decisions-typed"` response schema includes an optional scalar `alert_score: float | None` (strictly finite `0.0 <= alert_score <= 1.0`, validated in `parse_decisions_typed_response`; `LocalRulesV1Evaluator` emits the deterministic ratio of its highest sub-threshold metric to the ambiguous threshold).
   - `alert_score` is explicitly **model-reported and advisory-only**: it **may ONLY add `near_threshold` audits** and can **NEVER** suppress an alert, authorize an action, or change `choice_class`.
   - Trigger predicate on an active lane when `near_threshold_enabled == True` and System-1 returned `healthy_choice` (`action_class == "none"`):
     - `alert_score is not None and alert_score >= near_threshold_score_min` (default `0.35`), OR
     - `stall_seconds >= math.floor(0.75 * tier0.ambiguous_stall_s)` (which still works cleanly when `alert_score is None`).
   - Enforces a per-lane cooldown (`near_threshold_lane_cooldown_s = 900`, `CLOCK_BOOTTIME`) and round-robin scheduling across eligible lanes, draws from `fleet_audit_checks_per_hour` ONLY when `uniform_scheduled` has zero due/overdue lanes on the current tick, and stamps `audit_stratum = "near_threshold"` in `supervision_calibration_log`.

---

### Follow-up 1 — Anti-spoofing freshness guard & strictly narrowed Class A progress (Trap T5)

Problem: A looping agent can manufacture trivial commits, diff churn, trivial added passing tests (`def test_n(): pass`), fail/pass test flips, or raw PR push churn to fake progress and indefinitely reset stall timers or suppress escalations.

Resolution: Strictly define **which progress class advances `last_progress_monotonic_us`**, narrow **Class A** to non-agent-forgeable host-authored transitions, and add an **unconditional per-stage ceiling that no Class A reset can extend**:

| Signal class | Concrete host-observed transitions | Advances `last_progress_monotonic_us` (resets `stall_seconds`)? | May suppress `health_nudge_lane`? | May suppress `health_escalate_human` / auto-resolve Tier-B? |
|---|---|---|---|---|
| **Class A: Strictly host-authored progress** | (1) Workflow stage advance through a host-evaluated gate, OR human-resolved Tier-B gate (`inbox_resolve` by operator); (2) A `safe_run` verification result **ONLY** when both the verification command and exact pinned test-ID set are pinned in `workflow_plan_digest`, and **ONLY** when the pinned failing-test set strictly shrinks (each pinned test ID counted **at most once per stage** — adding new passing tests or toggling a test fail->pass->fail NEVER advances Class A); (3) A PR/CI status signal **ONLY** for a closed terminal `SUCCESS` state of a pinned required check (counted at most once per `(pinned_check_id, stage)` — raw pushes or pending/status churn NEVER advance Class A). | **Yes — ONLY Class A advances `last_progress_monotonic_us`** (subject to `max_class_a_resets_without_stage_advance` cap below). | Yes (`freshness_suppressed_host_progress`) | Yes (`freshness_suppressed_host_progress`) |
| **Class B: Agent-influenced workspace delta** | Git `HEAD` SHA advance, tree OID change, diff-stat churn, unpinned test counts, or non-terminal PR pushes. | **NEVER.** | **At most `max_workspace_deferrals_per_incident` times** (default `2`, bounds `[0, 3]`) per `(run_id, lane_key, incident_id)` persisted in `supervision_incident_deferrals`. On deferral `> cap`, forced escalation trips. | **NEVER.** |
| **Class C: Transport / untrusted claims** | `last_transport_frame_at`, `turn_completed` prose, agent inbox notes, container CPU/RSS alone. | **NEVER.** | **NEVER.** | **NEVER.** |

- **Unconditional anti-gaming backstops (nothing agent-influenced can reset them):**
  1. **`tier0.max_stage_wall_s`** (default `14_400s`, bounds `[600, 86_400]`): monotonic wall budget spent in the current workflow stage (`stage_elapsed_monotonic_s`, reset **ONLY** on an actual workflow stage advance or operator gate resolution — NEVER by `safe_run` test transitions or CI checks). Exceeding `max_stage_wall_s` unconditionally fires Stage 0A `tier0_stage_budget_exceeded` (`kind = 'stuck_lane_escalation'`, `source_kind = 'supervision_escalation'`).
  2. **`tier0.max_class_a_resets_without_stage_advance`** (default `3`, bounds `[1, 10]`): caps how many pinned `safe_run` / pinned-CI Class A transitions may advance `host_verified_progress_seq` or `last_progress_monotonic_us` within a single stage without a workflow stage advance or human gate resolution. Once exhausted, further sub-stage transitions no longer reset `stall_seconds` or `incident_id` and escalate `workspace_churn_loop`.
- **`WorkspaceProbe` failure/timeout/in-flight fallback (`prd_n2.md:273-276`):** If lazy `WorkspaceProbe` fails, times out, or is already in-flight when `_evaluate_freshness` runs, workspace progress is treated as **unproved** — it NEVER suppresses `health_escalate_human` or Tier-B auto-resolve, and degrades any Wave 3 `health_nudge_lane` to a deduplicated Tier-B advisory (`kind = 'advisory'`, `source_kind = 'supervision_escalation'`).
- **Deterministic `incident_id` & forced-escalation class when the cap trips:**
  - `incident_id = domain_sha256("oc-workflow:supervision-incident:v1", {"run_id": run_id, "lane_key": lane_key, "incarnation_id": incarnation_id, "host_verified_progress_seq": host_verified_progress_seq})`.
  - When `deferral_count >= max_workspace_deferrals_per_incident` and the blind verifier still returns a non-OK action, the supervisor forces escalation to **`escalate`** (`health_escalate_human(category = "workspace_churn_loop")` in `observe_only` / `nudge_bounded`, or `health_wake_orchestrator(reason_code = "workspace_churn_loop")` in `orchestrator_signal`) and records `forced_escalated = 1`.
- **Point-in-time scoring separation (Trap T4):** Regardless of whether the freshness guard suppresses a live side effect, `supervision_calibration_log` scores `TP / FP / TN / FN / class_mismatch` strictly against the **frozen point-in-time snapshot `S_snapshot`**, with `freshness_suppressed` stored separately.

---

### Follow-up 2 — Compiled `choice_class` map and explicit `healthy_choice` vs. abstention split

1. **`abstain_default` is REMOVED from `[supervision.system1]`** (rejected at compile time with `ERR_SCHEMA_DEPRECATED_KEY`).
2. **`[supervision.system1]` requires explicit, digest-pinned fields:**
   - `choices`: non-empty tuple of 2..12 lowercase identifier strings (`^[a-z][a-z0-9_]{1,47}$`), unique.
   - `healthy_choice`: MUST be a member of `choices`.
   - `choice_class`: complete mapping covering **every** label in `choices` (no missing keys, no extra keys) to `ActionClass = Literal["none", "check", "escalate"]`, where **`healthy_choice` is the sole label mapped to `"none"`, and every other label maps to `"check"` or `"escalate"`**.
3. **Closed blind-verifier tool-to-class map (host constant, non-authorable):**
   ```python
   BLIND_TOOL_TO_ACTION_CLASS: Mapping[str, ActionClass] = {
       "health_record_ok": "none",
       "health_nudge_lane": "check",
       "health_escalate_human": "escalate",
       "health_wake_orchestrator": "escalate",
   }
   ```
4. **Explicit `VerdictKind` enum (`EVALUATED` vs. `ABSTAIN` vs. `CANARY_TRIPPED`):**
   - Any malformed response, unknown label, JSON parse error, timeout, HTTP `4xx`/`5xx`, exhausted quota/spend cap, or missing/invalid tool call produces `VerdictKind.ABSTAIN` (never coerced to `healthy_choice`, never scored as `TN` or `FP`).
   - When `CANARY_TRIPPED` occurs during a scheduled audit (`uniform_scheduled` or `near_threshold`), the audit row is persisted in `supervision_calibration_log` with `canary_tripped = 1` and `confusion_outcome = "abstained_unscored"` so injection attacks cannot poison calibration metrics, separately from the operational metrics-only re-evaluation.
5. **Exact confusion-matrix scoring function `score_confusion_outcome(run_origin, s1_verdict, blind_verdict)`:**
   - `run_origin == "triggered_trailing"` -> `"excluded_trailing"`
   - `s1_verdict.kind != EVALUATED` or `blind_verdict.kind != EVALUATED` -> `"abstained_unscored"`
   - Else comparing `s1_cls = choice_class[s1_verdict.label]` vs `b_cls = BLIND_TOOL_TO_ACTION_CLASS[blind_verdict.tool]`: `("none","none") -> "TN"`, `("none",!=none) -> "FN"`, `(!=none,"none") -> "FP"`, `(same != none) -> "TP"`, `(different != none) -> "class_mismatch"`.

---

### Follow-up 3 — `observe_only` tool scope, advisory fallback & Tier-A metering gate

1. **Autonomy-to-tool permission matrix:**
   - `observe_only` (Wave 2A): permits **only** `health_record_ok` and advisory Tier-B `health_escalate_human`.
   - `nudge_bounded` / `orchestrator_signal`: rejected at compile time in Wave 2A supervision mode (Wave 3).
2. **Closed 4-tool blind-check schema & deterministic advisory fallback:**
   - The blind verifier still receives all 4 closed tool schemas so calibration (`TP/FP/TN/FN/class_mismatch`) remains comparable across autonomy levels.
   - When the blind verifier invokes `health_nudge_lane(template_id)` or `health_wake_orchestrator(reason_code)` under `autonomy == "observe_only"`, the host refuses the disallowed side effect, increments `autonomy_downgrade_count`, and upserts a deduplicated Tier-B advisory (`kind = 'advisory'`, `source_kind = 'supervision_escalation'`).
3. **Strict `$0` vs. metered Tier-A lease rule (`ports.py`):**
   - `OBSERVE_ONLY_ALLOWED_EFFECTS` stays unchanged (`read_metrics`, `update_health_projection`, `post_advisory_inbox`).
   - Additive Wave 2A sets in `oc_workflow/ports.py`:
     - `OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS = OBSERVE_ONLY_ALLOWED_EFFECTS | frozenset({"call_local_decisions_offline", "call_local_synthetic_verifier"})`
     - `SUPERVISION_METERED_EFFECTS = frozenset({"call_decisions_model", "call_blind_check_model"})`
     - `ALL_ALLOWED_EFFECTS = WAVE1_STATECHART_EFFECTS | OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS | SUPERVISION_METERED_EFFECTS`
   - A compiled `mode = "supervision"` plan is **`is_metered = True`** if `max_decisions_spend_microusd > 0`, `max_blind_check_spend_microusd > 0`, OR any entry in `health_watch_system1` or `health_verifier` has `egress_kind != "local_offline"`.
   - **`InMemoryWorkflowLeasePort.mint_auto_observer_lease()` requires ALL four conditions:**
     1. `req.autonomy == "observe_only"`
     2. `req.is_metered is False`
     3. `req.excerpt_disclosure_mode == "none"` (matching `_satisfies_zero_dollar_observe_only_in_tx` in `oc_workflow/restart.py`)
     4. `req.reachable_effects <= OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS` (for `wave2-supervision-v1`) or `<= OBSERVE_ONLY_ALLOWED_EFFECTS` (for `wave1-statechart-v1`).
   - **Production `ControllerWorkflowLeasePort` in Wave 2A:** Refuses `semantics_version == "wave2-supervision-v1"` across **all three** admission entry points (`propose_run_lease`, `mint_auto_observer_lease`, AND `mint_operator_lease`) with `ERR_WAVE2B_CONTROLLER_REQUIRED` until Wave 2B extends `oc_controller.py`'s covered body schema.

---

### Follow-up 4 — Tier-0 model-free stall rules & System-1 invocation gate

Every supervision tick on an active lane runs in strict two-stage order on `trusted_metrics` only (using sleep-excluded `CLOCK_MONOTONIC` `stall_seconds` advanced ONLY by strictly narrowed Class A progress):

1. **Stage 0A — Hard Tier-0 deterministic backstop (always runs, zero model cost):**
   Fires immediately if ANY hard predicate holds (outside `wake_grace_after_host_sleep_s`):
   - **Unconditional per-stage wall ceiling:** `stage_elapsed_monotonic_s >= tier0.max_stage_wall_s` (reset ONLY on workflow stage advance or operator gate resolution; fires `tier0_stage_budget_exceeded`), OR
   - **Unconditional busy-spin cap:** `stall_seconds >= tier0.max_busy_stall_s` (`max_busy_stall_s >= hard_stall_s`; fires `tier0_busy_stall` regardless of CPU activity), OR
   - **Idle/unknown-CPU hard stall:** `stall_seconds >= tier0.hard_stall_s AND (cgroup_cpu_delta_ms_per_s is None OR cgroup_cpu_delta_ms_per_s < tier0.cgroup_cpu_idle_threshold_ms_per_s)` (missing cgroup fails closed at `hard_stall_s`; fires `tier0_hard_stall`), OR
   - **Consecutive broker errors:** `consecutive_broker_errors >= tier0.consecutive_errors_k` (fires `tier0_consecutive_errors`, subject to keyed correlated-fault coalescing in §3.3), OR
   - **Repeated failing tool call loop:** `max_repeated_failing_tool_count >= tier0.repeated_tool_call_k` (fires `tier0_tool_loop`).
   - Raises/updates a deduplicated Tier-B `human_inbox_items` row (`kind = 'stuck_lane_escalation'`, `source_kind = 'supervision_escalation'`). Survives System-1 abstention, canary trips, or exhausted spend.
2. **Stage 0B — Ambiguous Tier-0 gate (decides whether to invoke System-1):**
   Invokes System-1 on a tick **ONLY** when Hard Tier-0 did NOT fire AND at least one ambiguous signal holds (`ambiguous_stall_s <= stall_seconds < hard_stall_s`, `hard_stall_s <= stall_seconds < max_busy_stall_s` with active CPU, `2 <= consecutive_broker_errors < k`, `2 <= max_repeated_failing_tool_count < k`, or `ping_pong_rounds >= ambiguous_ping_pong_k`). Healthy ticks make zero System-1 calls (except when a scheduled uniform audit fires and shadow-scores System-1 once right before the blind check). Bounded by `limits.max_decisions_calls_per_hour` and `limits.max_decisions_spend_microusd`.

---

### Follow-up 6 — Tier-A display & cryptographic digest of System-1 and blind-check parameters

`compile_supervision_plan()` computes domain-separated SHA-256 digests folded into `workflow_plan_digest`:
1. **`candidate_rubric_digest`** (`oc-workflow:supervision-rubric:v1`): canonical JSON over `decision_type`, `healthy_choice`, `choices`, `choice_class`, `rubric`, `framing_template_id`, `max_output_tokens`, `canary_enabled`.
2. **`route_pools_digest`** (`oc-workflow:supervision-route-pools:v1`): canonical JSON over `health_watch_system1` and `health_verifier` `RoleRoutePool` entries (`route_id`, `reasoning_effort`, `max_reasoning_effort`, `priority`, `egress_kind`, `provider_egress_tier`, `estimated_unit_cost_microusd`).
3. **`supervision_policy_digest`** (`oc-workflow:supervision-policy:v1`): canonical JSON over `candidate_rubric_digest`, `route_pools_digest`, `blind_check`, `excerpt_disclosure`, `tier0`, and `restart_policy`.
4. **Closed `supervision_run_parameters@1` schema** (`run_parameters_digest`): `{"schema": "supervision_run_parameters@1", "target_selector": ..., "bound_targets": [...], "auto_resume_metered_observe_only": bool}`.
5. **Tier-A Approval Inbox `display_summary`:** Deterministically renders all System-1 / verifier parameters, coupled pools, disclosure policy, spend/call caps, and — if `auto_resume_metered_observe_only = true` — the explicit cost-resume warning.

---

### Follow-up 7 — `survives_restart` semantics, host reboot revocation & `restart.py` integration

1. **Remove `survives_restart` from `mode = "supervision"` TOML:** Any raw `survives_restart` key in `mode = "supervision"` TOML is rejected with `ERR_SCHEMA_DEPRECATED_KEY`.
2. **DB column mapping:** Admitted `mode = "supervision"` runs set DB column `workflow_runs.survives_restart = 1` so `_reconcile_live_run_in_tx` in `oc_workflow/restart.py` retains the run for restart evaluation (rather than immediately revoking it on same-boot restart) and governs same-boot restart strictly via `restart_policy`:
   - **`$0` strictly non-metered `observe_only` (`is_metered == False`, `excerpt_disclosure.mode == "none"`):** Auto-resumes on clean same-boot daemon restart (subject to `.coord_degraded`, valid lease, and zero blocking pause reasons).
   - **Metered `observe_only`:** Defaults to pause-for-batched-Tier-A-resume (`[restart].auto_resume_metered_observe_only = false`). When opted in (`true`), auto-resumes on **same-boot** daemon restarts ONLY when zero blocking pause reasons exist (`.coord_degraded` clean, lease unexpired and unrevoked, spend cap remaining, and `_has_uncertain_steps_in_tx` false).
   - **Host reboot behavior (exact Wave 1D alignment):** Across a host reboot, `boot_id` changes and Wave 1D `restart.py` **revokes** prior-boot runs (`lease_boot_id_unprovable`, terminal) — including both metered and `$0` supervisors! After a host reboot:
     - The `$0` built-in `builtin/firstmate-supervisor` (when enabled in daemon configuration) is started as a **fresh `$0` auto-observer run** under the new `boot_id` by `ensure_builtin_supervisor_running(actor=...)` after `boot_workflow_engine()` completes cleanly and `.coord_degraded` is absent. In Wave 2A, `ControllerWorkflowLeasePort` refuses all `wave2-supervision-v1` runs across all three admission entry points until Wave 2B, so `ensure_builtin_supervisor_running` operates against `InMemoryWorkflowLeasePort` in Wave 2A (with an explicit validated operator/orchestrator startup principal, e.g. `Principal(Role.OPERATOR, "host_daemon_startup", channel="host_internal")`).
     - Any metered supervisor requires a **fresh operator Tier-A start approval** after a host reboot (never auto-restarted across reboots).
   - **Boot-discovered crash `uncertain` rows & operator resolution (dedicated pause reason):** `_has_uncertain_steps_in_tx(conn, run_id)` checks BOTH `workflow_steps` AND `supervision_dispatch_log` (`status IN ('in_flight', 'uncertain') OR settlement_status = 'pending'`), and crash-abandoned supervision dispatches record their own distinct pause reason **`"supervision_dispatch_reconcile"`** (strictly separate from Wave 1D's `"needs_reconcile"` unclean-session / lost-revocation hold). On boot after an unclean crash:
     - Rows found `status = 'reserving'` (zero transmission possible) are released cleanly (`status = 'rejected_quota'`, `settlement_status = 'released'`).
     - Rows found `status IN ('settled', 'settled_unknown_outcome') AND settlement_status = 'pending'` are idempotently settled in `QuotaLedgerPort` at their stored `actual_cost_microusd` and marked `settlement_status = 'settled'` (and live ticks run periodic `retry_pending_settlements()` for transient ledger errors; if only `quota_ledger.settle(...)` fails in Step 6 after persisting `status = 'settled', settlement_status = 'pending'`, the valid parsed verdict is still returned while the pending settlement is retried on the next tick/boot).
     - Rows found `status = 'in_flight'` (crash during possible network transmission) transition to `status = 'uncertain'`, retain full `reserved_microusd`, add **`"supervision_dispatch_reconcile"`**, and **block auto-resume** (`paused` even if `auto_resume_metered_observe_only = true`).
     - **Explicit operator resolution action (`reconcile_supervision_dispatch(operator_session, run_id)`):** Settles every `status = 'uncertain'` row for `run_id` at full conservative `reserved_microusd` (`status = 'settled_unknown_outcome'`, `settlement_status = 'settled'`, `actual_cost_microusd = reserved_microusd`, `QuotaLedgerPort.settle(...)`), writes an `audit_log` entry, and clears **only `"supervision_dispatch_reconcile"`** (never lifting an independent Wave 1D `"needs_reconcile"` hold).

---

### Follow-up 8 — Schema naming, shared `route_id` grammar & canary-when-`none` rule

1. **Single canonical excerpt disclosure table:** `[supervision.excerpt_disclosure]` ONLY (`mode = "none" | "error_excerpt"`, `sources`, `allowed_routes`, `permitted_uses`, `max_bytes`). Scalar `[supervision.system1].excerpt_disclosure` is rejected with `ERR_SCHEMA_DEPRECATED_KEY`.
2. **Shared route-id grammar:** `ROUTE_ID_RE = r"^[a-z][a-z0-9_-]{1,31}:[a-z0-9][a-z0-9._-]{0,63}$"` across `ModelCatalogPort`, `[supervision.excerpt_disclosure].allowed_routes`, `[supervision.system1.route_pool]`, and `[supervision.blind_check.route_pool]`.
3. **Canary-when-`none` rule:**
   - `excerpt_disclosure.mode == "none"` -> `canary_enabled` MUST be `false` (compile error if `true`).
   - `excerpt_disclosure.mode == "error_excerpt"` -> `canary_enabled` MUST be `true` (compile error if `false`), and at runtime `include_canary` is `True` for `"decisions-typed"` **if and only if** `framed_excerpt is not None` (and in Wave 2A `"blind-check-typed"` NEVER carries `error_excerpt`).

---

## 3. Architecture, SQLite DDL & pseudocode walkthrough

### 3.1 Host metrics aggregator, lazy `WorkspaceProbe`, and additive `STRICT` SQLite DDL (`oc_workflow/metrics.py`, `oc_workflow/store.py`)

```python
@dataclass(frozen=True, slots=True)
class TrustedLaneMetrics:
    lane_key: str
    sandbox_addr: str
    incarnation_id: str
    provider_route: str                         # active lane LLM route (correlated-fault grouping)
    remote_worker: str                          # "local" or remote worker id
    captured_wall_us: int
    captured_boottime_us: int
    captured_monotonic_us: int                  # pauses during host suspend
    boot_id: str
    stall_seconds: int                          # CLOCK_MONOTONIC since last Class A progress (excludes sleep)
    stage_elapsed_monotonic_s: int              # CLOCK_MONOTONIC since last workflow stage advance / human gate
    last_transport_frame_age_s: int | None      # transport only; never progress
    consecutive_broker_errors: int
    last_broker_error_class: Literal["rate_limit_429", "upstream_5xx", "transport_timeout"] | None
    broker_status_429_5m: int
    broker_status_5xx_5m: int
    ttft_p95_ms: int | None
    sse_bytes_per_s: float
    quota_5h_pct: float | None
    quota_7d_pct: float | None
    max_repeated_failing_tool_count: int
    ping_pong_rounds: int
    cgroup_cpu_delta_ms_per_s: float | None     # None -> probe unavailable (fail-closed at hard_stall_s)
    cgroup_rss_bytes: int | None
    host_verified_progress_seq: int             # Class A monotonic counter (strictly narrowed)
    class_a_resets_this_stage: int              # capped by max_class_a_resets_without_stage_advance
    workspace_tree_oid: str | None              # Class B (lazy safe_run WorkspaceProbe only)
    workspace_head_sha: str | None              # Class B
    workspace_diff_files_changed: int | None    # Class B
    human_input_lease_active: bool
```

- **Sleep-excluded `stall_seconds` & `stage_elapsed_monotonic_s`:** Computed strictly from `CLOCK_MONOTONIC` (which pauses during host suspend on Linux). `last_progress_monotonic_us` is updated **ONLY** by Class A progress (up to `max_class_a_resets_without_stage_advance` per stage); `stage_started_monotonic_us` is updated **ONLY** by workflow stage advance or human gate resolution. Lease TTLs and throttler windows remain on `CLOCK_BOOTTIME`.
- **Additive `STRICT` SQLite tables in `oc_workflow/store.py` (zero modifications to Wave 1 tables):**
  1. `metrics_rollups`:
     ```sql
     CREATE TABLE IF NOT EXISTS metrics_rollups (
         run_id                      TEXT NOT NULL REFERENCES workflow_runs(run_id),
         lane_key                    TEXT NOT NULL,
         resolution_s                INTEGER NOT NULL CHECK (resolution_s IN (60, 300, 3600)),
         bucket_start_us             INTEGER NOT NULL,
         counters_json               TEXT NOT NULL,
         updated_at_us               INTEGER NOT NULL,
         PRIMARY KEY (run_id, lane_key, resolution_s, bucket_start_us)
     ) STRICT;
     ```
     Retention: `resolution_s = 60` pruned after `24h`; `300`/`3600` pruned after `30d`.
  2. `supervision_dispatch_log`:
     ```sql
     CREATE TABLE IF NOT EXISTS supervision_dispatch_log (
         dispatch_id                 TEXT PRIMARY KEY,
         run_id                      TEXT NOT NULL REFERENCES workflow_runs(run_id),
         lane_key                    TEXT NOT NULL,
         call_kind                   TEXT NOT NULL CHECK (call_kind IN ('system1', 'blind_check')),
         route_id                    TEXT NOT NULL,
         reasoning_effort            TEXT NOT NULL,
         status                      TEXT NOT NULL CHECK (status IN (
                                         'reserving', 'in_flight', 'settled',
                                         'settled_unknown_outcome', 'uncertain', 'rejected_quota'
                                     )),
         reservation_id              TEXT,
         reserved_microusd           INTEGER NOT NULL DEFAULT 0 CHECK (reserved_microusd >= 0),
         actual_cost_microusd        INTEGER CHECK (actual_cost_microusd IS NULL OR actual_cost_microusd >= 0),
         settlement_status           TEXT NOT NULL CHECK (settlement_status IN ('pending', 'settled', 'released')),
         boot_id                     TEXT NOT NULL,
         created_at_us               INTEGER NOT NULL,
         updated_at_us               INTEGER NOT NULL
     ) STRICT;
     ```
     Retention: `status IN ('settled', 'settled_unknown_outcome', 'rejected_quota') AND settlement_status IN ('settled', 'released')` pruned after `30d` or beyond `50_000` rows per run; rows with `status IN ('reserving', 'in_flight', 'uncertain')` or `settlement_status = 'pending'` are NEVER pruned.
  3. `supervision_calibration_log`:
     ```sql
     CREATE TABLE IF NOT EXISTS supervision_calibration_log (
         sample_id                    TEXT PRIMARY KEY,
         run_id                       TEXT NOT NULL REFERENCES workflow_runs(run_id),
         workflow_id                  TEXT NOT NULL,
         lane_key                     TEXT NOT NULL,
         sandbox_addr                 TEXT NOT NULL,
         incarnation_id               TEXT NOT NULL,
         snapshot_id                  TEXT NOT NULL,
         snapshot_sha256              TEXT NOT NULL,
         run_origin                   TEXT NOT NULL CHECK (run_origin IN (
                                          'triggered_leading', 'triggered_trailing',
                                          'scheduled_uniform', 'scheduled_near_threshold'
                                      )),
         audit_stratum                TEXT NOT NULL CHECK (audit_stratum IN (
                                          'triggered_leading', 'triggered_trailing',
                                          'uniform_scheduled', 'near_threshold'
                                      )),
         nominal_inclusion_rate       REAL NOT NULL CHECK (nominal_inclusion_rate > 0.0 AND nominal_inclusion_rate <= 1.0),
         realized_inclusion_rate      REAL NOT NULL CHECK (realized_inclusion_rate >= 0.0 AND realized_inclusion_rate <= 1.0),
         widened_slot_completion_rate REAL NOT NULL CHECK (widened_slot_completion_rate >= 0.0 AND widened_slot_completion_rate <= 1.0),
         system1_route_id             TEXT,
         system1_reasoning_effort     TEXT,
         system1_verdict_kind         TEXT CHECK (system1_verdict_kind IS NULL OR system1_verdict_kind IN (
                                          'evaluated', 'abstain', 'canary_tripped'
                                      )),
         system1_label                TEXT,
         system1_class                TEXT CHECK (system1_class IS NULL OR system1_class IN ('none', 'check', 'escalate')),
         canary_tripped               INTEGER NOT NULL DEFAULT 0 CHECK (canary_tripped IN (0, 1)),
         blind_route_id               TEXT,
         blind_reasoning_effort       TEXT,
         blind_verdict_kind           TEXT NOT NULL CHECK (blind_verdict_kind IN ('evaluated', 'abstain')),
         blind_tool                   TEXT,
         blind_class                  TEXT CHECK (blind_class IS NULL OR blind_class IN ('none', 'check', 'escalate')),
         confusion_outcome            TEXT NOT NULL CHECK (confusion_outcome IN (
                                          'TP', 'FP', 'TN', 'FN', 'class_mismatch',
                                          'excluded_trailing', 'abstained_unscored'
                                      )),
         freshness_suppressed         INTEGER NOT NULL DEFAULT 0 CHECK (freshness_suppressed IN (0, 1)),
         freshness_reason             TEXT,
         created_at_us                INTEGER NOT NULL,
         CHECK (
             (blind_verdict_kind = 'abstain')
             OR (blind_route_id IS NOT NULL AND blind_reasoning_effort IS NOT NULL)
         )
     ) STRICT;
     ```
     Retention: ring-bounded at `30d` and max `20_000` rows per run (oldest rows pruned first).
  4. `supervision_throttler_state`:
     ```sql
     CREATE TABLE IF NOT EXISTS supervision_throttler_state (
         run_id                      TEXT NOT NULL REFERENCES workflow_runs(run_id),
         lane_key                    TEXT NOT NULL,
         state                       TEXT NOT NULL CHECK (state IN ('idle', 'throttled')),
         window_end_boottime_us      INTEGER NOT NULL DEFAULT 0,
         boot_id                     TEXT NOT NULL,
         trailing_queued             INTEGER NOT NULL DEFAULT 0 CHECK (trailing_queued IN (0, 1)),
         suppressed_count            INTEGER NOT NULL DEFAULT 0 CHECK (suppressed_count >= 0),
         updated_at_us               INTEGER NOT NULL,
         PRIMARY KEY (run_id, lane_key)
     ) STRICT;
     ```
     Pruned when `run_id` reaches terminal state or on `boot_id` change.
  5. `supervision_incident_deferrals`:
     ```sql
     CREATE TABLE IF NOT EXISTS supervision_incident_deferrals (
         run_id                      TEXT NOT NULL REFERENCES workflow_runs(run_id),
         lane_key                    TEXT NOT NULL,
         incident_id                 TEXT NOT NULL,
         deferral_count              INTEGER NOT NULL DEFAULT 0 CHECK (deferral_count >= 0),
         forced_escalated            INTEGER NOT NULL DEFAULT 0 CHECK (forced_escalated IN (0, 1)),
         last_workspace_tree_oid     TEXT,
         updated_at_us               INTEGER NOT NULL,
         PRIMARY KEY (run_id, lane_key, incident_id)
     ) STRICT;
     ```
     Pruned when `run_id` reaches terminal state or beyond `1_000` inactive incidents per run.
  6. `supervision_lane_progress_state` (persists per-boot monotonic progress clocks, stage wall-budget clock, Class A reset counter, and already-counted pinned test/check IDs across clean same-boot daemon restarts; standalone lanes outside a statechart run scope their stage to the lane's current task/incarnation epoch, reset only on operator gate/inbox resolution or lane handoff):
     ```sql
     CREATE TABLE IF NOT EXISTS supervision_lane_progress_state (
         run_id                         TEXT NOT NULL REFERENCES workflow_runs(run_id),
         lane_key                       TEXT NOT NULL,
         incarnation_id                 TEXT NOT NULL,
         boot_id                        TEXT NOT NULL,
         last_progress_monotonic_us     INTEGER NOT NULL CHECK (last_progress_monotonic_us >= 0),
         stage_started_monotonic_us     INTEGER NOT NULL CHECK (stage_started_monotonic_us >= 0),
         host_verified_progress_seq     INTEGER NOT NULL DEFAULT 0 CHECK (host_verified_progress_seq >= 0),
         class_a_resets_this_stage      INTEGER NOT NULL DEFAULT 0 CHECK (class_a_resets_this_stage >= 0),
         counted_pinned_test_ids_json   TEXT NOT NULL DEFAULT '[]',
         counted_pinned_check_ids_json  TEXT NOT NULL DEFAULT '[]',
         updated_at_us                  INTEGER NOT NULL,
         PRIMARY KEY (run_id, lane_key)
     ) STRICT;
     ```
     Pruned when `run_id` reaches terminal state or on `boot_id` change; on a missing row within the same boot, initializes conservatively from `now_monotonic_us`. Actual host-metered cost in `compute_host_catalog_cost` records any overage above `reserved_microusd` verbatim in `actual_cost_microusd` and `quota_ledger.settle(...)` (never hiding overage).

### 3.2 Closed request/response policies, runtime disclosure gate & host-side spend settlement (`oc_workflow/supervision_policy.py`)

```python
def _prepare_framed_excerpt(
    *,
    plan: CompiledSupervisionPlan,
    call_kind: Literal["system1", "blind_check"],
    route_id: str,
    use_kind: Literal["live", "replay"],
    excerpt: str | None,
    excerpt_source: Literal["broker_error_body", "safe_run_stderr"] | None,
) -> str | None:
    if (excerpt is None) != (excerpt_source is None):
        raise WorkflowPolicyError(ERR_EXCERPT_DISCLOSURE_FORBIDDEN, "excerpt and excerpt_source must pair")
    if excerpt is None:
        return None
    if call_kind == "blind_check":
        raise WorkflowPolicyError(
            ERR_EXCERPT_DISCLOSURE_FORBIDDEN,
            "Wave 2A blind_check calls are strictly metrics-only and forbid excerpts",
        )
    if plan.excerpt_disclosure.mode == "none":
        raise WorkflowPolicyError(ERR_EXCERPT_DISCLOSURE_FORBIDDEN, "excerpt forbidden when mode=none")
    if excerpt_source not in plan.excerpt_disclosure.sources:
        raise WorkflowPolicyError(ERR_EXCERPT_DISCLOSURE_FORBIDDEN, "disallowed excerpt_source")
    if route_id not in plan.excerpt_disclosure.allowed_routes:
        raise WorkflowPolicyError(ERR_EXCERPT_DISCLOSURE_FORBIDDEN, "route not in allowed_routes")
    if use_kind not in plan.excerpt_disclosure.permitted_uses:
        raise WorkflowPolicyError(ERR_EXCERPT_DISCLOSURE_FORBIDDEN, "use_kind not in permitted_uses")
    return sanitize_and_nonce_frame_excerpt(excerpt, max_bytes=plan.excerpt_disclosure.max_bytes)
```

Crash-safe host-metered dispatch (identical structure for `execute_decisions_call` and `execute_blind_check_call`):

```python
# 1. Runtime disclosure gate (explicit exceptions, never assert)
framed_excerpt = _prepare_framed_excerpt(...)
include_canary = (call_kind == "system1") and (framed_excerpt is not None)

# 2. Build closed typed payload & canonical serialized bytes
payload = build_typed_payload(...)  # store=False, clamped reasoning_effort, closed tool schemas for blind-check
serialized = canonical_json_bytes(payload)

# 3. Final-payload OverlapCanaryScanner on exact serialized bytes BEFORE any reservation/transmission
if canary_scanner.scan_bytes(serialized).blocked:
    store.record_security_audit("supervision_excerpt_canary_blocked", ...)
    return abstain(abstain_reason="excerpt_canary_blocked")

# 4. Two-phase durable reservation + first-write dispatch record (local_offline skips quota reserve)
dispatch_id = new_dispatch_id()
reservation = None
if selected_catalog.egress_kind != "local_offline":
    store.record_supervision_dispatch_reserving(dispatch_id=dispatch_id, ...)
    reservation = quota_ledger.reserve(
        idempotency_key=dispatch_id, route_id=selected_entry.route_id,
        max_cost_microusd=reserved_microusd,
    )
    if not reservation.admitted:
        store.mark_supervision_dispatch(dispatch_id, status="rejected_quota", settlement_status="released")
        return abstain(abstain_reason="quota_exhausted")
    store.mark_supervision_dispatch_in_flight(
        dispatch_id=dispatch_id, reservation_id=reservation.reservation_id,
        reserved_microusd=reservation.reserved_microusd,
    )

# 5. Transmit + parse inside ONE post-send boundary so ANY transport or parser exception settles cleanly
try:
    transport_result = port.call(selected_entry.route_id, serialized)
    # transport_result carries (raw_body_bytes, host_usage: HostUsageMetadata | None)
    verdict = parse_typed_response(transport_result.raw_body_bytes, plan=plan)
except Exception as exc:
    # Live daemon: settle full reserved cost immediately so reservations never leak and same-boot restart stays clean
    if reservation is not None:
        store.mark_supervision_dispatch(
            dispatch_id,
            status="settled_unknown_outcome",
            settlement_status="pending",
            actual_cost_microusd=reservation.reserved_microusd,
        )
        quota_ledger.settle(reservation.reservation_id, actual_cost_microusd=reservation.reserved_microusd)
        store.mark_supervision_dispatch(
            dispatch_id,
            status="settled_unknown_outcome",
            settlement_status="settled",
            actual_cost_microusd=reservation.reserved_microusd,
        )
    reason = "transport_error" if is_transport_error(exc) else "malformed_response"
    return abstain(abstain_reason=reason)

# 6. Host-side metering ONLY (never from model output); missing usage OR ABSTAIN bills full reservation
if reservation is not None:
    if verdict.kind == VerdictKind.ABSTAIN or transport_result.host_usage is None:
        billed_cost = reservation.reserved_microusd
    else:
        billed_cost = compute_host_catalog_cost(selected_catalog, transport_result.host_usage)
    # Persist pending settlement BEFORE calling idempotent quota_ledger.settle(...)
    store.mark_supervision_dispatch(
        dispatch_id, status="settled", settlement_status="pending", actual_cost_microusd=billed_cost,
    )
    quota_ledger.settle(reservation.reservation_id, actual_cost_microusd=billed_cost)
    store.mark_supervision_dispatch(
        dispatch_id, status="settled", settlement_status="settled", actual_cost_microusd=billed_cost,
    )
return verdict
```

- **Excerpt anti-suppression & positive canary handling (`ObserveOnlySupervisor`):**
  1. **Anti-suppression rule:** If an excerpt-bearing System-1 call (`framed_excerpt is not None`) returns `healthy_choice` (`action_class == "none"`), the supervisor immediately re-evaluates the exact same `snapshot` metrics-only (`excerpt = None`, `excerpt_source = None`, `include_canary = False`) and uses the metrics-only verdict if it raises the action class above `"none"` — guaranteeing that prompt-injected stderr can never suppress an alert!
  2. **Positive `classifier_injection_suspected` canary:** Never maps to `healthy_choice`; logs high-severity `supervision_injection_canary_tripped` in `audit_log`; persists scheduled-audit rows as `canary_tripped = 1` / `"abstained_unscored"`; operationally re-evaluates metrics-only (`excerpt = None`, `include_canary = False`, zero recursion); and on `>= 2` hits within `3600s` enqueues a throttled metrics-only blind check + posts a deduplicated Tier-B security-anomaly notice (`kind = 'advisory'`, `source_kind = 'supervision_escalation'`).

### 3.3 Coalesced throttler, sleep/wake detector & correlated-fault coalescer (`oc_workflow/throttler.py`)

1. **Per-lane state machine (`IDLE` <-> `THROTTLED`):** `IDLE` + System-1 alert (`S1`) -> emit `triggered_leading(S1)` if `fleet_triggered_budget` & concurrency allow, enter `THROTTLED(window_end_boottime_us = now_boottime_us + T, trailing_queued=False)`; alerts during `THROTTLED` set `trailing_queued=True`; at `window_end`, emit ONE `triggered_trailing(S_now)` (bypassing System-1) if `trailing_queued`, else `IDLE`. Persisted with `boot_id` in `supervision_throttler_state`.
2. **Sleep/wake gap detector:** Detects `(now_boottime_us - prev_boottime_us) - (now_monotonic_us - prev_monotonic_us) >= 15_000_000` and enters `wake_grace_until_boottime_us = now_boottime_us + wake_grace_after_host_sleep_s * 1_000_000`; because `stall_seconds` uses `CLOCK_MONOTONIC`, host sleep never inflates `stall_seconds` after grace expires.
3. **Keyed correlated-fault coalescer:** Keyed strictly by `(provider_route, remote_worker, error_class)` (`error_class in {"rate_limit_429", "upstream_5xx", "transport_timeout"}`); trips when `>= max(2, math.ceil(0.5 * n_active_in_group))` active lanes in that group fail within `60s`; suppresses **ONLY** matching `tier0_consecutive_errors` advisories for that group (NEVER stalls, busy-spins, stage-wall ceilings, tool loops, workspace churn, injection anomalies, or other routes); clears ONLY on `>= 2` consecutive `200 OK` broker responses (or `1` `200 OK` on each of `>= 2` lanes) for `(provider_route, remote_worker)` OR `300s` (`CLOCK_MONOTONIC`) with zero new faults in that group.

### 3.4 Blind verifier dispatch, late-result re-verification & `observe_only` execution (`oc_workflow/supervisor.py`)

1. **Pre-dispatch & post-response re-verification:** Re-verify active `WorkflowRunLease`, `(sandbox_addr, incarnation_id)`, lane ownership, and `not human_input_lease_active` **before** dispatch AND **again immediately after** `execute_blind_check_call(...)` returns.
2. **Strictly metrics-only `"blind-check-typed"` in Wave 2A:** Always passes `excerpt = None, excerpt_source = None`, runs final-payload `OverlapCanaryScanner`, host-side metering, and strict 4-tool response parsing (`tool_choice = "required"`, `parallel_tool_calls = False`, `store = False`, bounded `max_output_tokens`, **exactly one** closed tool call, **zero** free text, compiled argument enum check; any violation -> `VerdictKind.ABSTAIN(malformed_blind_response)` billed at full `reserved_microusd`).
3. **Action dispatch under `autonomy == "observe_only"`:**
   - `human_input_lease_active == True` -> skip side effects (`freshness_suppressed = 1`, `freshness_reason = "human_input_lease"`), still persisting the point-in-time `supervision_calibration_log` row.
   - `health_record_ok()` -> no side effect.
   - `health_escalate_human(category)` -> suppressed ONLY by strictly narrowed Class A progress (`host_verified_progress_seq` advanced within `max_class_a_resets_without_stage_advance`); otherwise upserts deduplicated Tier-B `human_inbox_items` (`kind = 'stuck_lane_escalation'`, `source_kind = 'supervision_escalation'`).
   - `health_nudge_lane(template_id)` or `health_wake_orchestrator(reason_code)` -> refuses direct nudge/wake, logs `autonomy_downgrade`, and upserts deduplicated Tier-B advisory (`kind = 'advisory'`, `source_kind = 'supervision_escalation'`).

---

## 4. Failure and recovery paths

| Failure scenario | Fail-closed behavior |
|---|---|
| Host reboot (`boot_id` changes) | Wave 1D `restart.py` **revokes** prior-boot runs (`lease_boot_id_unprovable`, terminal) and discards old `supervision_throttler_state`; daemon startup launches a fresh `$0` `builtin/firstmate-supervisor` run under the new `boot_id` if enabled, while metered supervisors require a fresh operator Tier-A start approval. |
| Live-daemon transport timeout, HTTP error, or parser exception after `in_flight` | Immediately settles full `reserved_microusd` in `QuotaLedgerPort` and marks `status = 'settled_unknown_outcome', settlement_status = 'settled'`; returns `VerdictKind.ABSTAIN`, prunes normally under retention caps, and does NOT trap `auto_resume_metered_observe_only` on subsequent same-boot restarts. |
| Unclean daemon crash during `status = 'reserving'` | Zero transmission possible; boot recovery releases orphan reservation (`status = 'rejected_quota', settlement_status = 'released'`), zero `_REASON_NEEDS_RECONCILE`. |
| Unclean daemon crash during `status = 'in_flight'` | Boot recovery marks `status = 'uncertain'`, retains full `reserved_microusd`, adds `_REASON_NEEDS_RECONCILE`, and blocks auto-resume (`paused`) until operator calls `reconcile_supervision_dispatch(operator_session, run_id)` (settling full reserved cost and clearing `_REASON_NEEDS_RECONCILE`). |
| Unclean daemon crash during `status = 'settled', settlement_status = 'pending'` | Boot recovery idempotently settles stored `actual_cost_microusd` in `QuotaLedgerPort` and marks `settlement_status = 'settled'`. |
| Provider omits usage metadata or returns malformed response | Host bills full `reserved_microusd` (never trusts model output and never silently refunds to `$0`). |
| Prompt injection in `safe_run_stderr` | Blind checks never receive excerpts in Wave 2A; System-1 excerpt-bearing `none` verdicts are automatically re-evaluated metrics-only (excerpts can only raise action class); positive canary logs security audit, scores scheduled audit `canary_tripped = 1` / `"abstained_unscored"`, re-evaluates metrics-only, and escalates on repeated hits. |
| Agent adds trivial passing tests (`def test_n(): pass`), flips 1 test fail/pass, or spams PR pushes (Trap T5) | Strictly narrowed Class A ignores unpinned/new tests, repeated flips of the same test ID, and non-terminal pushes; `last_progress_monotonic_us` and `incident_id` do not reset; `max_stage_wall_s` and `max_class_a_resets_without_stage_advance` guarantee unconditional Tier-0 escalation. |
| Busy-spin sandbox (`while True: pass`) or missing cgroup telemetry | Missing cgroup (`None`) fails closed at `hard_stall_s`; busy-spin trips `max_busy_stall_s` and `max_stage_wall_s` unconditionally. |
| `OverlapCanaryScanner` hit on final serialized payload | Blocks transmission (`EXCERPT_CANARY_BLOCKED`) before reservation/dispatch, zero bytes sent, zero quota spent, logs security audit event. |
| All candidate routes exhaust `QuotaLedger` headroom | Returns `VerdictKind.ABSTAIN(quota_exhausted)` with `route_id = None, reasoning_effort = None`; persisted cleanly in nullable calibration columns; Tier-0 backstops remain active. |
| `realized_inclusion_rate == 0.0` | `FN_hat` is reported as `None` (`insufficient_audit_coverage`), never dividing by zero. |
| `ControllerWorkflowLeasePort` called with `wave2-supervision-v1` in Wave 2A | All three entry points (`propose_run_lease`, `mint_auto_observer_lease`, `mint_operator_lease`) refuse fail-closed with `ERR_WAVE2B_CONTROLLER_REQUIRED`. |

---

## 5. Verification plan

Every Wave 2A component ships with deterministic unit, property, and adversarial tests under `tests/test_oc_workflow_supervision_*.py` (registered in `tools/ci/run.py`):

1. **Schema, compiler & controller boundary (`test_oc_workflow_supervision_schema.py`):**
   - Rejects deprecated `abstain_default`, `survives_restart`, and scalar `[supervision.system1].excerpt_disclosure`.
   - Enforces `ROUTE_ID_RE`, mutually exclusive `ModelCatalogPort` capabilities (`"decisions"` vs. `"tool_calling"`), coupled `(route_id, reasoning_effort, max_reasoning_effort)`, `host_auto_fallback`-only on supervision pools, `choice_class` strict partition, canary-when-`none`, `max_busy_stall_s >= hard_stall_s`, `max_stage_wall_s`, `max_class_a_resets_without_stage_advance`, and `fleet_audit_checks_per_hour` bounds `[25%, 50%]`.
   - Proves `InMemoryWorkflowLeasePort.mint_auto_observer_lease()` requires all four conditions (including `excerpt_disclosure_mode == "none"`), AND proves production `ControllerWorkflowLeasePort` refuses `wave2-supervision-v1` on all three entry points (`propose_run_lease`, `mint_auto_observer_lease`, `mint_operator_lease`).
2. **Closed policies, anti-suppression, metering & canary defense (`test_oc_workflow_supervision_policy.py`):**
   - Runs under normal Python and `python3 -O` (`__debug__ == False`) to prove runtime `WorkflowPolicyError` checks are never stripped.
   - Proves `"blind-check-typed"` rejects any non-`None` excerpt in Wave 2A; proves System-1 excerpt-bearing `healthy_choice` (`"none"`) triggers mandatory metrics-only re-evaluation so injected stderr cannot suppress alerts.
   - Proves fallback onto a non-allowlisted route strips excerpts to metrics-only (`include_canary = False`); proves `OverlapCanaryScanner` blocks final serialized bytes with zero transmission/spend.
   - Proves host-side metering ignores model output, bills full `reserved_microusd` when host usage is absent or on `ABSTAIN`, and persists `settlement_status = 'pending'` before idempotent `quota_ledger.settle(...)`.
   - Proves positive `classifier_injection_suspected` canary logs `canary_tripped = 1` / `"abstained_unscored"` on scheduled audits and re-evaluates metrics-only without recursion.
3. **Throttler, audit fairness, sleep/wake & correlated faults (`test_oc_workflow_supervision_throttler.py`):**
   - Proves leading + single-trailing coalescing on `CLOCK_BOOTTIME`, `THROTTLED` lane eligibility for `uniform_scheduled` without window reset, bidirectional anti-starvation, `realized_inclusion_rate == 0.0 -> FN_hat is None`, and nullable `blind_route_id` / `blind_reasoning_effort` on quota-exhausted abstain rows.
   - Proves `near_threshold` closed `alert_score` (and `None` fallback to host-metric threshold) may only add audits, respects per-lane cooldown, round-robin, and `<= 0.25` sub-cap.
   - Proves `CLOCK_MONOTONIC` `stall_seconds` excludes host sleep, and `(provider_route, remote_worker, error_class)` correlated-fault coalescing never suppresses stalls, busy-spins, stage-wall ceilings, tool loops, workspace churn, or injection anomalies.
4. **Supervisor runtime, Trap T5 anti-spoofing, crash recovery & `restart.py` (`test_oc_workflow_supervision_runtime.py`):**
   - **Trap T5 test-gaming regression:** Proves adding trivial passing tests (`def test_n(): pass`), flipping a single test fail->pass->fail, and spamming PR pushes do NOT advance Class A, do NOT reset `stall_seconds` or `incident_id`, do NOT suppress `health_escalate_human`, and do NOT auto-resolve Tier-B items; proves `max_stage_wall_s` and `max_class_a_resets_without_stage_advance` fire unconditionally.
   - **Live transport timeout vs. crash recovery:** Proves a live transport timeout settles full `reserved_microusd` immediately (`status = 'settled_unknown_outcome', settlement_status = 'settled'`) and a subsequent same-boot restart with `auto_resume_metered_observe_only = true` auto-resumes cleanly; proves an unclean crash while `status = 'in_flight'` marks `uncertain`, blocks auto-resume with `_REASON_NEEDS_RECONCILE`, and unblocks cleanly after `reconcile_supervision_dispatch`.
   - **Host reboot behavior:** Proves host reboot (`boot_id` change) revokes prior-boot supervision runs (`lease_boot_id_unprovable`), daemon startup cleanly starts a fresh `$0` `builtin/firstmate-supervisor` run under the new `boot_id`, and metered supervisors do not auto-restart across reboots.
   - Proves `observe_only` writes valid Wave 1 `human_inbox_items` (`source_kind = 'supervision_escalation'`), downgrades `health_nudge_lane` / `health_wake_orchestrator` to Tier-B advisories, and runs `builtin/firstmate-supervisor.toml` end-to-end offline.
5. **Repo gates:** `bash -n`, `git diff --check`, `tools/ci/run.py quality`, full `tests/test_oc_workflow_*.py`, `tests/test_controller_core.py`, `tests/test_ci.py`, and real-Podman `tests/security.sh`.
