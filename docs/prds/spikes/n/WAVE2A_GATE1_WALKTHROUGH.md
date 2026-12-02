# PRD N Wave 2A Gate 1 Walkthrough: Observe-Only Fleet Supervisor, Coupled Route Pools & Blind Verification

Parent: [prd_n2.md](../../prd_n2.md) · siblings: [prd_n.md](../../prd_n.md), [prd_n1.md](../../prd_n1.md), [prd_n3.md](../../prd_n3.md) · predecessor: [WAVE1D_GATE1_WALKTHROUGH.md](WAVE1D_GATE1_WALKTHROUGH.md)

This document is the pre-implementation Gate 1 design and security walkthrough for **PRD N Wave 2A** — the observe-only fleet supervisor backend inside `oc_workflow/`. It settles the two operator Wave 2A decisions recorded on 2026-12-01, resolves all eight N0 Wave 2 Gate 1 follow-ups from [prd_n2.md](../../prd_n2.md#wave-2-gate-1-follow-ups), and fixes the exact schemas, ports, fail-closed boundaries, SQLite DDL, and verification tests before any production Wave 2A code is written.

---

## 1. Scope and trust boundaries

### 1.1 Files owned by Wave 2A

Wave 2A stays strictly inside `oc_workflow/`, its test suite, CI registration, and PRD documentation (building on `main` after PR `#242` merges Wave 1D):

- `oc_workflow/metrics.py` — hard-separated `trusted_metrics` vs. `untrusted_claims` in-memory aggregator, canonical `MetricSnapshot`, lazy `WorkspaceProbe` scheduler (per-lane concurrency `1`), and `metrics_rollups` SQLite ring buffer (`1m` / `5m` / `1h`).
- `oc_workflow/supervision_schema.py` (+ additive hooks in `oc_workflow/schema.py`, `oc_workflow/plan.py`, `oc_workflow/ports.py`, `oc_workflow/errors.py`, `oc_workflow/canonical.py`) — `mode = "supervision"` (`SEMANTICS_VERSION_WAVE2_SUPERVISION = "wave2-supervision-v1"`), shared coupled `(route_id, reasoning_effort, max_reasoning_effort)` `RoutePoolEntry` primitive, canonical `[supervision.excerpt_disclosure]`, compiled `choice_class` map, `candidate_rubric_digest`, `supervision_policy_digest`, Tier-0 thresholds, closed `supervision_run_parameters@1` schema, and `WorkflowRunLeaseRequest` / `InMemoryWorkflowLeasePort` supervision contract.
- `oc_workflow/supervision_policy.py` — closed `"decisions-typed"` and `"blind-check-typed"` request builders and strict response parsers, explicit runtime disclosure/source/route/use gates, 128-bit random-nonce `<oc-untrusted-data>` framing + breakout escaping, final-payload `OverlapCanaryScanner` gate, mandatory deterministic offline `LocalRulesV1Evaluator` (`decisions:local-rules-v1`), and deterministic synthetic blind verifier for CI/air-gapped hosts.
- `oc_workflow/throttler.py` — per-lane leading + single-trailing coalesced throttler, fleet-wide concurrency/hourly caps, non-starvable + capped audit slice, dynamic uniform audit interval widening + nominal/realized inclusion-rate tracking, `near_threshold` sub-capped stratum with per-lane cooldown/round-robin, sleep/wake gap detector (`CLOCK_BOOTTIME` vs. `CLOCK_MONOTONIC`), and `(provider_route, remote_worker, error_class)`-keyed correlated-fault coalescer.
- `oc_workflow/supervisor.py` — `ObserveOnlySupervisor` runtime: Tier-0 deterministic backstops (including unconditional busy-spin cap), ambiguous-signal System-1 invocation gate, zero-authority System-1 dispatch, host-selected coupled route-pool failover via `QuotaLedgerPort`, two-phase crash-safe `supervision_dispatch_log` + `QuotaLedgerPort` reservation/settlement, blind verifier dispatch, late-result lease/incarnation/`InputLease` re-verification, anti-spoofing freshness guard (Class A host-verified progress vs. capped Class B workspace-churn deferral), `observe_only` tool enforcement + advisory downgrade, and exact paired `supervision_calibration_log` persistence.
- `oc_workflow/restart.py` — additive Wave 2A restart hooks: `_has_uncertain_steps_in_tx` extended to check `supervision_dispatch_log` (`status IN ('in_flight', 'uncertain') OR settlement_status = 'pending'`), boot reconciliation for `reserving`/`in_flight`/`pending` dispatch rows, `workflow_runs.survives_restart = 1` storage for `mode = "supervision"`, and `auto_resume_metered_observe_only` same-boot gating (always pausing on `needs_reconcile`, `.coord_degraded`, revoked lease, or `boot_id` change).
- `oc_workflow/builtin_supervisor.py` — `builtin/firstmate-supervisor.toml` (observe-only, `$0` offline default) and its `:ro` `orchestrator_skill`.
- `oc_workflow/store.py` — additive `STRICT` schema migration adding `metrics_rollups`, `supervision_dispatch_log`, `supervision_calibration_log`, `supervision_throttler_state`, and `supervision_incident_deferrals` (zero breaking changes to Wave 1 tables or `human_inbox_items` constraints).
- `tests/test_oc_workflow_supervision_*.py`, `tests/test_ci.py`, `tools/ci/run.py`.

### 1.2 Explicit non-goals, Wave 1D dependency, and untouched seams

- **Untouched host/provider files:** `oc-sandbox`, `oc-bridge.py`, `oc_controller.py`, `oc_claude/`, `oc_openai/`, `oc_google/`, `oc_providers/`, and `oc_orchestrator/` are NOT modified in Wave 2A.
- **Prerequisite:** Wave 2A code branches from `main` after Wave 1D (`PR #242`, currently open / pending merge) lands `CLOCK_BOOTTIME` + `boot_id` lease/restart primitives in `oc_workflow/{ports,restart,controller_adapter}.py`.
- **Exact Tier-A `oc_controller.py` boundary (Wave 2A vs. Wave 2B):**
  - Wave 1D's `oc_controller.py` `workflow_run_lease` covered body (`WAVE1D_GATE1_WALKTHROUGH.md`) enforces `semantics_version == "wave1-statechart-v1"`, validates Wave 1 5-field `inputs`, restricts `reachable_effects` to Wave 1 effects, and does not yet carry supervision-specific covered fields (`candidate_rubric_digest`, `supervision_policy_digest`, coupled route pools, `excerpt_disclosure`, `auto_resume_metered_observe_only`).
  - Therefore, **Wave 2A intentionally scopes lease enforcement to `WorkflowLeasePort` / `InMemoryWorkflowLeasePort`** (enforcing the complete supervision `WorkflowRunLeaseRequest` contract, `$0` auto-observer restrictions, and metered Tier-A requirement in `oc_workflow/ports.py`) and keeps `oc_controller.py` untouched.
  - **Deferred to Wave 2B (separate follow-up PR touching `oc_controller.py` + `oc_workflow/controller_adapter.py`):** extending `oc_controller.py`'s `workflow_run_lease` v2 covered body to admit `semantics_version == "wave2-supervision-v1"` with explicit covered supervision fields (`candidate_rubric_digest`, `supervision_policy_digest`, outbound `rubric`/`choices`/`choice_class`, coupled `route_pool` entries, `excerpt_disclosure`, `auto_resume_metered_observe_only`) so `ControllerWorkflowLeasePort` deterministically renders and cryptographically authenticates the Tier-A `display_summary` before any live metered supervision run is wired to `prd_m1`'s `oc_broker_http.py`.
- **Other items deferred to Wave 2B / Wave 3:**
  - Live HTTP transport adapter wiring `DecisionsEvaluatorPort` / `BlindVerifierPort` to `prd_m1`'s `oc_broker_http.py`.
  - Live `health_nudge_lane` execution, live `health_wake_orchestrator` delivery, `calibration_examples_query`, `CalibrationReplayGrant`-gated `workflow_calibration_replay`, and Trusted Chrome calibration views (Wave 3).
  - Parallel/scout stages in `builtin/prd-delivery-pipeline` and per-stage / subagent `orchestrator_pick_from_pool` dispatch (Wave 2B — reusing the exact coupled `RoutePoolEntry` primitive defined in Wave 2A).

### 1.3 Trust boundaries

| Boundary | Rule |
|---|---|
| `trusted_metrics` vs. `untrusted_claims` | `MetricSnapshot` and Tier-0 guards accept **only** host-observed numeric/enum facts (broker HTTP status/latency/quota, hub handoff/transport timestamps, host cgroup/SSH probes, lazy containerized `safe_run` workspace probes). Agent self-reports and worker `turn_completed` prose stay in `untrusted_claims` and can never satisfy guards, reset stalls, suppress escalations, or auto-resolve Inbox items. |
| System-1 zero authority | System-1 has **no** handle to `HumanInbox`, nudges, orchestrator wakes, or workflow state mutations. It returns a typed verdict that can only record a prediction and submit a trigger to `CoalescedThrottler`. |
| Host-only supervision route control | `health_watch_system1` and `health_verifier` route pools are **strictly host-selected** (`host_auto_fallback` only). Neither sandboxes nor `-o` can override supervision routes, reasoning effort, rubrics, or disclosure policy at runtime. |
| Final-payload disclosure boundary | External supervision calls default to `excerpt_disclosure.mode = "none"` (structurally carrying zero untrusted strings). Opt-in `error_excerpt` enforces explicit runtime (`if ...: raise WorkflowPolicyError`, never `assert`) checks on `excerpt_source`, `route_id`, and `use_kind`, forced injection canary when an excerpt is actually transmitted, 128-bit random-nonce framing with breakout escaping, and `OverlapCanaryScanner` scanning of the **exact final serialized bytes** before transmission for **both** `"decisions-typed"` and `"blind-check-typed"`. |
| Fail-closed late results & crashes | Two-phase durable `supervision_dispatch_log` (`reserving -> in_flight -> settled`) + idempotent `QuotaLedgerPort` reservation occur before any metered call; crash after `in_flight` retains the reservation at full reserved cost, marks the row `uncertain`, and blocks auto-resume (`needs_reconcile`). Every late verifier result re-verifies active `WorkflowRunLease` (dual-clock `CLOCK_BOOTTIME` + wall + `boot_id` + revocation tombstone + shutdown gate), `(sandbox_addr, incarnation_id)`, lane ownership, and absence of human `InputLease` before acting. |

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
1. **Mutually exclusive catalog capabilities:** `ModelCatalogPort` assigns each `route_id` a single scalar `capability: Literal["decisions", "tool_calling"]` (mutually exclusive per `route_id`), an `egress_kind: Literal["local_offline", "live_upstream"]`, a `provider_egress_tier: str`, supported `reasoning_efforts: frozenset[str]`, and `estimated_unit_cost_microusd: int` (`0` for `local_offline`).
2. For `health_watch_system1`:
   - `selection_policy` MUST be `"host_auto_fallback"` (`"orchestrator_pick_from_pool"` is rejected at compile time).
   - Every entry's `route_id` MUST exist in `ModelCatalogPort` with `capability == "decisions"`, with both `reasoning_effort` and `max_reasoning_effort` in `supported_reasoning_efforts` and `reasoning_effort == max_reasoning_effort` (deterministic exact reasoning level per candidate route).
3. For `health_verifier`:
   - `selection_policy` MUST be `"host_auto_fallback"` (never `-o`-chosen, preventing supervisor downgrade or calibration drift).
   - Every entry's `route_id` MUST exist in `ModelCatalogPort` with `capability == "tool_calling"`, with validated `reasoning_effort == max_reasoning_effort`.
4. **Digest & Tier-A binding:** The full ordered `entries` list (`route_id`, `reasoning_effort`, `max_reasoning_effort`, `egress_kind`, `provider_egress_tier`, `estimated_unit_cost_microusd`) for both pools is hashed into `route_pools_digest`, `supervision_policy_digest`, and `workflow_plan_digest`.
5. **Host failover selection & disclosure interaction:** At dispatch time, the host walks `entries` in priority order and selects the first entry whose `QuotaLedgerPort.has_headroom(route_id, reserved_microusd)` is `True` and whose route health status is not circuit-open. If `excerpt_disclosure.mode == "error_excerpt"` and the selected fallback route is NOT in `excerpt_disclosure.allowed_routes`, the supervisor **deterministically strips the excerpt to metrics-only** (`effective_excerpt = None`, `effective_source = None`, `include_canary = False`, incrementing `excerpt_stripped_for_fallback_route` in `metrics_rollups`) rather than crashing or leaking text to an unapproved route. If no entry has headroom, the call returns `VerdictKind.ABSTAIN(abstain_reason="quota_exhausted")` and falls back to Tier-0 deterministic backstops.
6. **Wave 2B forward compatibility:** `orchestrator_pick_from_pool` (for per-stage and subagent pools in Wave 2B) reuses the exact `RoleRoutePool` + `RoutePoolEntry` dataclass and host clamp `selected_effort <= entry.max_reasoning_effort`. Wave 2A rejects `orchestrator_pick_from_pool` in `mode = "supervision"` specs.

---

### Decision B + Follow-up 5 — Audit sampling strategy & ceiling against reverse starvation (Trap T3 & T11)

Operator direction: Option A (uniform periodic active-lane audit + optional tagged `near_threshold` separate stratum).

Mathematical & fairness specification in `oc_workflow/throttler.py`:

1. **Two non-overlapping fleet hourly budgets** (compiled from `[limits]`):
   - `fleet_max_checks_per_hour >= 4`
   - `fleet_audit_checks_per_hour`: MUST satisfy `ceil(0.25 * fleet_max_checks_per_hour) <= fleet_audit_checks_per_hour <= floor(0.50 * fleet_max_checks_per_hour)` (and `>= 1`).
   - Triggered checks draw from `fleet_triggered_budget = fleet_max_checks_per_hour - fleet_audit_checks_per_hour`.
   - Scheduled audits (`uniform_scheduled` + `near_threshold`) draw **exclusively** from `fleet_audit_checks_per_hour`. Neither bucket can starve the other.
2. **Explicit `near_threshold` sub-cap & uniform floor:**
   ```python
   near_threshold_max_per_hour = (
       math.floor(near_threshold_max_share * fleet_audit_checks_per_hour)
       if near_threshold_enabled
       else 0
   )
   # near_threshold_max_share validated in [0.0, 0.25] at compile time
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
   - Each newly active lane receives a CSPRNG uniform phase offset in `[0, effective_interval_s)` so audits are uniformly distributed over `(lane, time)` rather than synchronized bursts.
   - **Interaction with `THROTTLED` lanes:** Active lanes currently in `THROTTLED` state **remain eligible** for `uniform_scheduled` audits (excluding them would bias the uniform stratum), and executing a `uniform_scheduled` audit **does NOT reset or extend** the lane's `THROTTLED` window or clear `trailing_queued`.
   - **Unambiguous inclusion-rate accounting:** Over the rolling 1h window, `throttler.py` tracks:
     - `nominal_eligible_slots`: sum over active lanes of `active_duration_in_window_s / scheduled_audit_interval_s` (slots that would have fired at the nominal cadence without widening or cap contention).
     - `widened_due_slots`: count of due `effective_interval_s` slots in the rolling 1h window.
     - `executed_uniform_audits`: count of completed `uniform_scheduled` blind audits in the rolling 1h window.
     - `audit_cap_dropped_count`: count of `widened_due_slots` skipped due to `fleet_max_concurrent_checks` or transient cap contention.
     - `realized_inclusion_rate = min(1.0, executed_uniform_audits / max(1.0, nominal_eligible_slots))` (for inclusion-adjusted `FN` estimation `FN_hat = FN / realized_inclusion_rate`), persisted alongside `nominal_inclusion_rate` and `widened_slot_completion_rate = executed_uniform_audits / max(1, widened_due_slots)` on every `supervision_calibration_log` row and `metrics_rollups` bucket.
4. **Separate `near_threshold` stratum (trigger, cooldown & round-robin):**
   - Trigger predicate on an active lane when `near_threshold_enabled == True` and System-1 returned `healthy_choice` (`action_class == "none"`):
     - System-1 returned an alert confidence score within the configured `near_threshold_margin` (default `score >= 0.35` on `[0.0, 1.0]`, or top-2 choice probability gap `<= 0.15`), OR
     - `stall_seconds >= math.floor(0.75 * tier0.ambiguous_stall_s)` while below the ambiguous gate.
   - Enforces a per-lane cooldown (`near_threshold_lane_cooldown_s = 900`, `CLOCK_BOOTTIME`) and round-robin scheduling across eligible lanes so no single lane can monopolize `near_threshold_max_per_hour`.
   - Draws from `fleet_audit_checks_per_hour` ONLY when `uniform_scheduled` has zero due/overdue lanes on the current tick, and is stamped `audit_stratum = "near_threshold"` in `supervision_calibration_log` (never mixed with `"uniform_scheduled"`).

---

### Follow-up 1 — Anti-spoofing freshness guard for workspace progress (Trap T5)

Problem: A looping agent can manufacture trivial commits or diff churn to fake progress and suppress supervision forever.

Resolution: Partition all post-snapshot progress signals into two strict trust classes evaluated inside `ObserveOnlySupervisor._evaluate_freshness(snapshot, current_state, action_tool)`:

| Signal class | Concrete host-observed transitions | May suppress `health_nudge_lane`? | May suppress `health_escalate_human` or `health_wake_orchestrator`? | May trigger Tier-B Inbox `auto_resolve`? |
|---|---|---|---|---|
| **Class A: Host-verified task progress** | (1) Containerized `safe_run` verification exit transition (`fail -> pass` or new passing test count verified by host), OR (2) Host-observed broker/PR/workflow state transition (workflow stage advance, PR/CI status change recorded by host adapter, resolved gate), tracked via monotonic `host_verified_progress_seq`. | Yes (`freshness_suppressed_host_progress`) | Yes (`freshness_suppressed_host_progress`) | Yes |
| **Class B: Agent-influenced workspace delta** | Git `HEAD` SHA advance, tree OID change, or diff-stat churn from lazy `WorkspaceProbe` without a Class A transition. | **At most `max_workspace_deferrals_per_incident` times** (default `2`, bounds `[0, 3]`) per `(run_id, lane_key, incident_id)` persisted in `supervision_incident_deferrals`. On deferral `> cap`, **forced escalation** trips. | **NEVER.** | **NEVER.** |
| **Class C: Transport / untrusted claims** | `last_transport_frame_at`, `turn_completed` prose, agent inbox notes, container CPU/RSS alone. | **NEVER.** | **NEVER.** | **NEVER.** |

- **`WorkspaceProbe` failure/timeout/in-flight fallback (`prd_n2.md:273-276`):** If lazy `WorkspaceProbe` fails, times out, or is already in-flight when `_evaluate_freshness` runs, workspace progress is treated as **unproved** — it NEVER suppresses `health_escalate_human` or Tier-B auto-resolve, and degrades any `health_nudge_lane` (Wave 3) to a deduplicated Tier-B advisory (`kind = 'advisory'`, `source_kind = 'supervision_escalation'`).
- **Deterministic `incident_id` & forced-escalation class when the cap trips:**
  - `incident_id = domain_sha256("oc-workflow:supervision-incident:v1", {"run_id": run_id, "lane_key": lane_key, "incarnation_id": incarnation_id, "host_verified_progress_seq": host_verified_progress_seq})`. It resets automatically ONLY when Class A `host_verified_progress_seq` advances or a new worker `incarnation_id` replaces the lane.
  - When `deferral_count >= max_workspace_deferrals_per_incident` and the blind verifier still returns a non-OK action (`health_nudge_lane` or `health_escalate_human`), the supervisor forces escalation to **`escalate`** (`health_escalate_human(category = "workspace_churn_loop")` in `observe_only` / `nudge_bounded`, or `health_wake_orchestrator(reason_code = "workspace_churn_loop")` in `orchestrator_signal`) and records `forced_escalated = 1`.
- **Wave 2A `observe_only` effect:** Because `observe_only` never executes `health_nudge_lane`, Class B workspace deltas can NEVER suppress any `observe_only` advisory escalation; the `supervision_incident_deferrals` table and cap state machine are implemented and unit-tested in Wave 2A so Wave 3 `nudge_bounded` inherits the proven anti-spoofing invariant unchanged.
- **Point-in-time scoring separation (Trap T4):** Regardless of whether the freshness guard suppresses a live side effect, `supervision_calibration_log` scores `TP / FP / TN / FN / class_mismatch` strictly against the **frozen point-in-time snapshot `S_snapshot`** that System-1 and the blind verifier evaluated, with `freshness_suppressed` stored as a separate boolean + reason column.

---

### Follow-up 2 — Compiled `choice_class` map and explicit `healthy_choice` vs. abstention split

Problem: Treating any label other than `abstain_default` as an alert conflates abstention with healthy progress and leaves `TP / FP / class_mismatch` undefined.

Resolution:
1. **`abstain_default` is REMOVED from `[supervision.system1]`** (rejected at compile time with `ERR_SCHEMA_DEPRECATED_KEY`).
2. **`[supervision.system1]` requires explicit, digest-pinned fields:**
   - `choices`: non-empty tuple of 2..12 lowercase identifier strings (`^[a-z][a-z0-9_]{1,47}$`), unique.
   - `healthy_choice`: MUST be a member of `choices` (e.g. `"healthy_progress"`).
   - `choice_class`: complete mapping covering **every** label in `choices` (no missing keys, no extra keys) to the closed action-class enum `ActionClass = Literal["none", "check", "escalate"]`, subject to the strict partition rule: **`healthy_choice` is the sole label mapped to `"none"`, and every other label in `choices` MUST map to `"check"` or `"escalate"`**.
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
   - Any malformed response, unknown label, JSON parse error, timeout, HTTP `4xx`/`5xx`, exhausted quota/spend cap, or missing/invalid tool call produces `VerdictKind.ABSTAIN` (with `label = None`, `action_class = None`, `abstain_reason = <closed enum>`).
   - `VerdictKind.ABSTAIN` and `VerdictKind.CANARY_TRIPPED` are **NEVER** coerced to `healthy_choice`, **NEVER** scored as `TN` or `FP`, and increment dedicated abstention/canary counters (`system1_abstentions`, `blind_abstentions`, `canary_trips`).
   - When `CANARY_TRIPPED` occurs during a scheduled audit (`uniform_scheduled` or `near_threshold`), the audit row is persisted in `supervision_calibration_log` with `canary_tripped = 1` and `confusion_outcome = "abstained_unscored"` so injection attacks cannot poison calibration metrics, separately from the operational metrics-only re-evaluation.
5. **Exact confusion-matrix scoring function `score_confusion_outcome(run_origin, s1_verdict, blind_verdict)`:**
   - If `run_origin == "triggered_trailing"` (System-1 bypassed): `"excluded_trailing"`.
   - If `s1_verdict.kind != EVALUATED` or `blind_verdict.kind != EVALUATED`: `"abstained_unscored"`.
   - Otherwise, let `s1_cls = choice_class[s1_verdict.label]` and `b_cls = BLIND_TOOL_TO_ACTION_CLASS[blind_verdict.tool]`:
     - `s1_cls == "none"` and `b_cls == "none"` -> `"TN"`
     - `s1_cls == "none"` and `b_cls != "none"` -> `"FN"`
     - `s1_cls != "none"` and `b_cls == "none"` -> `"FP"`
     - `s1_cls == b_cls` (both `"check"` or both `"escalate"`) -> `"TP"`
     - `s1_cls != "none"` and `b_cls != "none"` and `s1_cls != b_cls` -> `"class_mismatch"`

---

### Follow-up 3 — `observe_only` tool scope, advisory fallback & Tier-A metering gate

1. **Autonomy-to-tool permission matrix:**
   - `observe_only` (Wave 2A): permits **only** `health_record_ok` and advisory Tier-B `health_escalate_human`.
   - `nudge_bounded` (Wave 3; rejected at compile time in Wave 2A supervision mode): adds `health_nudge_lane`.
   - `orchestrator_signal` (Wave 3; rejected at compile time in Wave 2A supervision mode): adds `health_wake_orchestrator`.
2. **Closed 4-tool blind-check schema & deterministic advisory fallback:**
   - The blind verifier still receives all 4 closed tool schemas so its diagnostic judgment (`check` vs. `escalate` vs. `none`) remains comparable across autonomy levels and produces accurate `TP/FP/TN/FN/class_mismatch` calibration data.
   - When the blind verifier invokes `health_nudge_lane(template_id)` or `health_wake_orchestrator(reason_code)` under `autonomy == "observe_only"`:
     - The host **refuses** the disallowed side effect (zero nudge dispatched, zero `-o` wake dispatched).
     - The host executes a deterministic **advisory downgrade** to a deduplicated Tier-B `human_inbox_items` row (`kind = 'advisory'`, `source_kind = 'supervision_escalation'`, static host summary identifying the downgraded recommendation code + host metrics) and increments `autonomy_downgrade_count` in `metrics_rollups`.
3. **Strict `$0` vs. metered Tier-A lease rule (`ports.py`):**
   - Effect sets in `oc_workflow/ports.py`:
     - `OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS = OBSERVE_ONLY_ALLOWED_EFFECTS | frozenset({"call_local_decisions_offline", "call_local_synthetic_verifier"})`
     - `SUPERVISION_METERED_EFFECTS = frozenset({"call_decisions_model", "call_blind_check_model"})`
     - `ALL_ALLOWED_EFFECTS = WAVE1_STATECHART_EFFECTS | OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS | SUPERVISION_METERED_EFFECTS`
   - A compiled `mode = "supervision"` plan is **`is_metered = True`** if ANY of:
     - `max_decisions_spend_microusd > 0` OR `max_blind_check_spend_microusd > 0`, OR
     - ANY entry in `health_watch_system1.entries` has `egress_kind != "local_offline"`, OR
     - ANY entry in `health_verifier.entries` has `egress_kind != "local_offline"`.
   - **`mint_auto_observer_lease()` fail-closed conditions (ALL four required):**
     1. `req.autonomy == "observe_only"`
     2. `req.is_metered is False` (zero spend caps AND every candidate route has `egress_kind == "local_offline"`)
     3. `req.excerpt_disclosure_mode == "none"` (even a local-offline plan with `error_excerpt` MUST obtain explicit Tier-A approval, matching `restart.py:499-500`)
     4. `req.reachable_effects <= OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS` (never `"call_decisions_model"` or `"call_blind_check_model"`).
   - Any plan failing any of those four checks MUST obtain an operator Tier-A `WorkflowRunLease` (`propose_run_lease` + operator approval).

---

### Follow-up 4 — Tier-0 model-free stall rules & System-1 invocation gate

Coverage MUST survive System-1 abstention, canary trips, busy-spin loops, or exhausted decisions/blind-check budgets. Every supervision tick on an active lane runs in strict two-stage order on `trusted_metrics` only (using sleep-excluded `CLOCK_MONOTONIC` `stall_seconds`):

1. **Stage 0A — Hard Tier-0 deterministic backstop (always runs, zero model cost):**
   Fires immediately if ANY hard predicate holds (outside `wake_grace_after_host_sleep_s`):
   - **Unconditional busy-spin cap:** `stall_seconds >= tier0.max_busy_stall_s` (where `max_busy_stall_s >= hard_stall_s`, e.g. `3600s` vs `1800s`; fires **regardless of CPU activity** so `while True: pass` cannot evade Tier-0), OR
   - **Idle/unknown-CPU hard stall:** `stall_seconds >= tier0.hard_stall_s AND (cgroup_cpu_delta_ms_per_s is None OR cgroup_cpu_delta_ms_per_s < tier0.cgroup_cpu_idle_threshold_ms_per_s)` (missing cgroup telemetry fails closed at `hard_stall_s`), OR
   - **Consecutive broker errors:** `consecutive_broker_errors >= tier0.consecutive_errors_k` (e.g. `5` consecutive `429`/`5xx`/transport failures), OR
   - **Repeated failing tool call loop:** `max_repeated_failing_tool_count >= tier0.repeated_tool_call_k` (e.g. `5` identical `(tool_name, args_sha256)` failures in the rolling window).
   - **Action on Hard Tier-0 breach:** Raises/updates a deduplicated Tier-B `human_inbox_items` row (`kind = 'stuck_lane_escalation'`, `source_kind = 'supervision_escalation'`, category `"tier0_busy_stall" | "tier0_hard_stall" | "tier0_consecutive_errors" | "tier0_tool_loop"`) directly (subject to `(provider_route, remote_worker, error_class)` correlated-fault coalescing ONLY for `tier0_consecutive_errors`, see §3.3). Does NOT depend on System-1 or blind-check spend.
2. **Stage 0B — Ambiguous Tier-0 gate (decides whether to invoke System-1):**
   System-1 is invoked on a tick **ONLY** when Hard Tier-0 did NOT fire AND at least one **ambiguous signal** is present:
   - `tier0.ambiguous_stall_s <= stall_seconds < tier0.hard_stall_s` (e.g. `300s..1800s`), OR
   - `tier0.hard_stall_s <= stall_seconds < tier0.max_busy_stall_s` with active CPU (`cgroup_cpu_delta_ms_per_s is not None and cgroup_cpu_delta_ms_per_s >= threshold` — distinguishes a long active build from a busy loop), OR
   - `2 <= consecutive_broker_errors < tier0.consecutive_errors_k`, OR
   - `2 <= max_repeated_failing_tool_count < tier0.repeated_tool_call_k`, OR
   - `ping_pong_rounds >= tier0.ambiguous_ping_pong_k` (e.g. `4`).
   - On completely healthy ticks (zero ambiguous signals), **zero** System-1 calls are made (except when a scheduled uniform audit fires on that lane, which shadow-scores System-1 once right before the blind check to record the paired `(TN / FN)` row).
   - All System-1 calls are bounded by `limits.max_decisions_calls_per_hour` and `limits.max_decisions_spend_microusd`. If exhausted, System-1 returns `VerdictKind.ABSTAIN(abstain_reason="decisions_budget_exhausted")` and Tier-0 hard backstops remain active.

---

### Follow-up 6 — Tier-A display & cryptographic digest of System-1 and blind-check parameters

`compile_supervision_plan()` computes domain-separated SHA-256 digests folded into `workflow_plan_digest`:

1. **`candidate_rubric_digest`** (`domain = "oc-workflow:supervision-rubric:v1"`):
   Canonical JSON over `decision_type`, `healthy_choice`, `choices`, `choice_class`, `rubric`, `framing_template_id`, `max_output_tokens`, `canary_enabled`.
2. **`route_pools_digest`** (`domain = "oc-workflow:supervision-route-pools:v1"`):
   Canonical JSON over `health_watch_system1` and `health_verifier` `RoleRoutePool` entries (`route_id`, `reasoning_effort`, `max_reasoning_effort`, `priority`, `egress_kind`, `provider_egress_tier`, `estimated_unit_cost_microusd`).
3. **`supervision_policy_digest`** (`domain = "oc-workflow:supervision-policy:v1"`):
   Canonical JSON over `candidate_rubric_digest`, `route_pools_digest`, `blind_check` (`framing_template_id`, `max_output_tokens`, `allowed_categories`, `allowed_reason_codes`, `allowed_template_ids`, `scheduled_audit_interval_s`, `near_threshold_enabled`, `near_threshold_max_share`), `excerpt_disclosure` (`mode`, `sources`, `allowed_routes`, `permitted_uses`, `max_bytes`), `tier0` thresholds, and `restart_policy` (`auto_resume_metered_observe_only`).
4. **Closed `supervision_run_parameters@1` schema** (hashed into `run_parameters_digest`):
   `{"schema": "supervision_run_parameters@1", "target_selector": ..., "bound_targets": [...], "auto_resume_metered_observe_only": bool}` (strictly closed; unknown keys rejected).
5. **Tier-A Approval Inbox `display_summary`** (deterministic host-generated summary bound into `WorkflowRunLeaseRequest` in Wave 2A and into `oc_controller.py` covered body in Wave 2B):
   Renders `decision_type`, `healthy_choice`, `choice_class`, `canary_enabled`, `framing_template_id`, `max_output_tokens`, `candidate_rubric_digest`, full outbound `rubric` & `choices`, every coupled `(route_id, reasoning_effort)` in both pools, `excerpt_disclosure`, spend/call ceilings, and — if `auto_resume_metered_observe_only = true` — the prominent warning:
   `"WARNING: Auto-resume on same-boot daemon restart is enabled for this metered observe_only supervisor and may resume paid LLM calls up to remaining spend caps and lease TTL."`

---

### Follow-up 7 — `survives_restart` semantics and `restart.py` integration

Problem: The draft example in `prd_n1.md` used `survives_restart = true`, conflicting with the 2026-11-28 restart decision, while Wave 1 `restart.py:1386` revokes any DB row with `workflow_runs.survives_restart == 0`.

Resolution:
1. **Remove `survives_restart` from `mode = "supervision"` TOML:** Any raw `survives_restart` key in `mode = "supervision"` TOML is rejected with `ERR_SCHEMA_DEPRECATED_KEY` (and stays rejected in Wave 1 `statechart`).
2. **DB column mapping:** When admitting a `mode = "supervision"` run into `workflow_runs`, the host sets DB column `workflow_runs.survives_restart = 1` so `restart.py` retains the run for restart evaluation (never silently revoking it at boot) and governs auto-resume strictly via `restart_policy`:
   - **`$0` strictly non-metered `observe_only` (`is_metered == False`, `excerpt_disclosure.mode == "none"`, `reachable_effects <= OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS`):** Auto-resumes on clean restart (subject to `.coord_degraded` gate, valid lease, and zero blocking pause reasons).
   - **Metered `observe_only`:** Defaults to **pause-for-batched-Tier-A-resume** (`[restart].auto_resume_metered_observe_only = false`). When the operator explicitly opts in (`auto_resume_metered_observe_only = true` pinned in `workflow_plan_digest` and Tier-A approval):
     - **Same-boot daemon restarts only:** A host reboot changes `boot_id`, expiring the `CLOCK_BOOTTIME` lease fail-closed (`BOOT_ID_MISMATCH`) and requiring fresh operator approval after reboot.
     - **Uncertain paid-call fail-closed gate:** `_has_uncertain_steps_in_tx(conn, run_id)` in `oc_workflow/restart.py` checks BOTH `workflow_steps` AND `supervision_dispatch_log` (`status IN ('in_flight', 'uncertain') OR settlement_status = 'pending'`). Any uncertain supervision dispatch transitions to `status = 'uncertain'`, retains full `reserved_microusd` in `QuotaLedgerPort`, adds `_REASON_NEEDS_RECONCILE`, and **ALWAYS forces `paused`** (blocking auto-resume even when `auto_resume_metered_observe_only = true`).
     - Any `.coord_degraded` marker, revoked lease, expired `CLOCK_BOOTTIME` / wall TTL, or exhausted spend cap also fails closed.
   - **All non-`observe_only` modes (`nudge_bounded`, `orchestrator_signal`, `statechart`):** Always pause on restart in Wave 2.

---

### Follow-up 8 — Schema naming, shared `route_id` grammar & canary-when-`none` rule

1. **Single canonical excerpt disclosure table:** `[supervision.excerpt_disclosure]` ONLY:
   ```toml
   [supervision.excerpt_disclosure]
   mode = "none"                  # "none" (default) | "error_excerpt"
   sources = []                   # required non-empty subset of ["broker_error_body", "safe_run_stderr"] when mode != "none"; must be [] when mode == "none"
   allowed_routes = []            # required non-empty subset of configured supervision routes (ROUTE_ID_RE) when mode != "none"; must be [] when mode == "none"
   permitted_uses = []            # required non-empty subset of ["live", "replay"] when mode != "none"; must be [] when mode == "none"
   max_bytes = 0                  # must be 0 when mode == "none"; 1..512 when mode == "error_excerpt"
   ```
   Any scalar `[supervision.system1].excerpt_disclosure` is rejected with `ERR_SCHEMA_DEPRECATED_KEY`.
2. **Shared route-id grammar:** `ROUTE_ID_RE = r"^[a-z][a-z0-9_-]{1,31}:[a-z0-9][a-z0-9._-]{0,63}$"` enforced uniformly across `ModelCatalogPort`, `[supervision.excerpt_disclosure].allowed_routes`, `[supervision.system1.route_pool]`, and `[supervision.blind_check.route_pool]`.
3. **Canary-when-`none` rule:**
   - When `excerpt_disclosure.mode == "none"`: `canary_enabled` MUST be `false` (compile error if `true`).
   - When `excerpt_disclosure.mode == "error_excerpt"`: `canary_enabled` MUST be `true` (compile error if `false`), and at runtime `include_canary` is set to `True` **if and only if** an excerpt is actually present in the call (`framed_excerpt is not None`; metrics-only fallback calls and post-canary metrics-only re-evaluations pass `framed_excerpt = None` and `include_canary = False`).

---

## 3. Architecture, SQLite DDL & pseudocode walkthrough

### 3.1 Host metrics aggregator, lazy `WorkspaceProbe`, and additive `STRICT` SQLite DDL (`oc_workflow/metrics.py`, `oc_workflow/store.py`)

```python
@dataclass(frozen=True, slots=True)
class TrustedLaneMetrics:
    lane_key: str
    sandbox_addr: str
    incarnation_id: str
    provider_route: str                         # active lane LLM route (for correlated-fault grouping)
    remote_worker: str                          # "local" or remote worker id
    captured_wall_us: int
    captured_boottime_us: int
    captured_monotonic_us: int                  # pauses during host suspend
    boot_id: str
    stall_seconds: int                          # computed strictly from CLOCK_MONOTONIC (excludes host sleep)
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
    cgroup_cpu_delta_ms_per_s: float | None     # None -> cgroup probe unavailable (fail-closed at hard_stall_s)
    cgroup_rss_bytes: int | None
    host_verified_progress_seq: int             # Class A monotonic counter
    workspace_tree_oid: str | None              # Class B (lazy safe_run WorkspaceProbe only)
    workspace_head_sha: str | None              # Class B
    workspace_diff_files_changed: int | None    # Class B
    human_input_lease_active: bool
```

- **Sleep-excluded `stall_seconds`:** Computed strictly from `CLOCK_MONOTONIC` (`max(0, (now_monotonic_us - last_progress_monotonic_us) // 1_000_000)`), which pauses during host suspend on Linux so laptop sleep NEVER triggers a false `tier0_hard_stall` when `wake_grace_after_host_sleep_s` expires. Meanwhile, lease TTLs and throttler windows stay on `CLOCK_BOOTTIME` (which includes suspend) so leases cannot be extended across sleep/reboot.
- **Lazy `WorkspaceProbe` scheduling:** Invokes shared containerized `safe_run` probe (`--network=none`, `:ro`, hard timeout, memory/pids limits, per-lane concurrency `1`) ONLY on Tier-0 ambiguous/hard trigger, freshness check, or slow cadence (`workspace_probe_min_interval_s = 300s`).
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
     Retention: `resolution_s = 60` pruned after `24h`; `300`/`3600` pruned after `30d` during periodic flush.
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
                                         'reserving', 'in_flight', 'settled', 'uncertain', 'rejected_quota'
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
     Retention: `status IN ('settled', 'rejected_quota') AND settlement_status IN ('settled', 'released')` pruned after `30d` or beyond `50_000` rows per run; rows with `status IN ('reserving', 'in_flight', 'uncertain')` or `settlement_status = 'pending'` are NEVER pruned.
  3. `supervision_calibration_log`:
     ```sql
     CREATE TABLE IF NOT EXISTS supervision_calibration_log (
         sample_id                   TEXT PRIMARY KEY,
         run_id                      TEXT NOT NULL REFERENCES workflow_runs(run_id),
         workflow_id                 TEXT NOT NULL,
         lane_key                    TEXT NOT NULL,
         sandbox_addr                TEXT NOT NULL,
         incarnation_id              TEXT NOT NULL,
         snapshot_id                 TEXT NOT NULL,
         snapshot_sha256             TEXT NOT NULL,
         run_origin                  TEXT NOT NULL CHECK (run_origin IN (
                                         'triggered_leading', 'triggered_trailing',
                                         'scheduled_uniform', 'scheduled_near_threshold'
                                     )),
         audit_stratum               TEXT NOT NULL CHECK (audit_stratum IN (
                                         'triggered_leading', 'triggered_trailing',
                                         'uniform_scheduled', 'near_threshold'
                                     )),
         nominal_inclusion_rate      REAL NOT NULL CHECK (nominal_inclusion_rate > 0.0 AND nominal_inclusion_rate <= 1.0),
         realized_inclusion_rate     REAL NOT NULL CHECK (realized_inclusion_rate >= 0.0 AND realized_inclusion_rate <= 1.0),
         system1_route_id            TEXT,
         system1_reasoning_effort    TEXT,
         system1_verdict_kind        TEXT CHECK (system1_verdict_kind IS NULL OR system1_verdict_kind IN (
                                         'evaluated', 'abstain', 'canary_tripped'
                                     )),
         system1_label               TEXT,
         system1_class               TEXT CHECK (system1_class IS NULL OR system1_class IN ('none', 'check', 'escalate')),
         canary_tripped              INTEGER NOT NULL DEFAULT 0 CHECK (canary_tripped IN (0, 1)),
         blind_route_id              TEXT NOT NULL,
         blind_reasoning_effort      TEXT NOT NULL,
         blind_verdict_kind          TEXT NOT NULL CHECK (blind_verdict_kind IN ('evaluated', 'abstain')),
         blind_tool                  TEXT,
         blind_class                 TEXT CHECK (blind_class IS NULL OR blind_class IN ('none', 'check', 'escalate')),
         confusion_outcome           TEXT NOT NULL CHECK (confusion_outcome IN (
                                         'TP', 'FP', 'TN', 'FN', 'class_mismatch',
                                         'excluded_trailing', 'abstained_unscored'
                                     )),
         freshness_suppressed        INTEGER NOT NULL DEFAULT 0 CHECK (freshness_suppressed IN (0, 1)),
         freshness_reason            TEXT,
         created_at_us               INTEGER NOT NULL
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

### 3.2 Closed request/response policies, runtime disclosure gate & crash-safe spend (`oc_workflow/supervision_policy.py`)

Both `"decisions-typed"` and `"blind-check-typed"` share the exact same runtime excerpt-disclosure validator `_prepare_framed_excerpt(...)` (using explicit `if ...: raise WorkflowPolicyError(...)`, NEVER `assert`) and two-phase crash-safe metered dispatch protocol:

```python
def _prepare_framed_excerpt(
    *,
    plan: CompiledSupervisionPlan,
    route_id: str,
    use_kind: Literal["live", "replay"],
    excerpt: str | None,
    excerpt_source: Literal["broker_error_body", "safe_run_stderr"] | None,
) -> str | None:
    if (excerpt is None) != (excerpt_source is None):
        raise WorkflowPolicyError(ERR_EXCERPT_DISCLOSURE_FORBIDDEN, "excerpt and excerpt_source must pair")
    if excerpt is None:
        return None
    if plan.excerpt_disclosure.mode == "none":
        raise WorkflowPolicyError(ERR_EXCERPT_DISCLOSURE_FORBIDDEN, "excerpt forbidden when mode=none")
    if excerpt_source not in plan.excerpt_disclosure.sources:
        raise WorkflowPolicyError(ERR_EXCERPT_DISCLOSURE_FORBIDDEN, "disallowed excerpt_source")
    if route_id not in plan.excerpt_disclosure.allowed_routes:
        raise WorkflowPolicyError(ERR_EXCERPT_DISCLOSURE_FORBIDDEN, "route not in allowed_routes")
    if use_kind not in plan.excerpt_disclosure.permitted_uses:
        raise WorkflowPolicyError(ERR_EXCERPT_DISCLOSURE_FORBIDDEN, "use_kind not in permitted_uses")
    # Strips control/bidi chars, truncates to <= max_bytes UTF-8, escapes closing tags, wraps in 128-bit CSPRNG nonce
    return sanitize_and_nonce_frame_excerpt(excerpt, max_bytes=plan.excerpt_disclosure.max_bytes)
```

Two-phase crash-safe metered execution (identical structure for `execute_decisions_call` and `execute_blind_check_call`):

```python
# 1. Runtime disclosure gate (explicit exceptions, never assert)
framed_excerpt = _prepare_framed_excerpt(
    plan=plan, route_id=selected_entry.route_id, use_kind=use_kind,
    excerpt=excerpt, excerpt_source=excerpt_source,
)
# include_canary is True for decisions-typed ONLY when framed_excerpt is not None
include_canary = (call_kind == "system1") and (framed_excerpt is not None)

# 2. Build closed typed payload & canonical serialized bytes
payload = build_typed_payload(...)  # store=False, clamped reasoning_effort, closed tool schemas for blind-check
serialized = canonical_json_bytes(payload)

# 3. Final-payload OverlapCanaryScanner on exact serialized bytes BEFORE any reservation/transmission
if canary_scanner.scan_bytes(serialized).blocked:
    store.record_security_audit("supervision_excerpt_canary_blocked", ...)
    return abstain(abstain_reason="excerpt_canary_blocked")

# 4. Two-phase durable reservation + first-write dispatch record (zero-cost local_offline skips quota reserve)
dispatch_id = new_dispatch_id()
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

# 5. Transmit ONLY after status='in_flight' with reservation_id is durable
try:
    raw = port.call(selected_entry.route_id, serialized)
except Exception:
    # Possible transmission occurred: retain full reservation, mark uncertain
    if selected_catalog.egress_kind != "local_offline":
        store.mark_supervision_dispatch(dispatch_id, status="uncertain", settlement_status="pending")
    return abstain(abstain_reason="transport_error")

# 6. Strict typed parse; malformed response NEVER silently refunds spend to 0
verdict = parse_typed_response(raw, plan=plan)
if selected_catalog.egress_kind != "local_offline":
    billed_cost = (
        max(verdict.reported_cost_microusd or 0, reservation.reserved_microusd)
        if verdict.kind == VerdictKind.ABSTAIN
        else max(verdict.reported_cost_microusd or 0, 0)
    )
    quota_ledger.settle(reservation.reservation_id, actual_cost_microusd=billed_cost)
    store.mark_supervision_dispatch(
        dispatch_id, status="settled", settlement_status="settled", actual_cost_microusd=billed_cost,
    )
return verdict
```

- **Positive `classifier_injection_suspected` canary handling (`ObserveOnlySupervisor`):**
  1. Never maps to `healthy_choice`.
  2. Logs high-severity `supervision_injection_canary_tripped` in `audit_log`.
  3. If triggered during a scheduled audit, persists the audit row with `canary_tripped = 1` and `confusion_outcome = "abstained_unscored"`.
  4. Operationally re-evaluates the exact same `snapshot` with `excerpt = None, excerpt_source = None` (so `framed_excerpt = None` and `include_canary = False`, strictly preventing recursive canary loops).
  5. Tracks rolling canary hits per `(run_id, lane_key)`; on `>= 2` hits within `3600s`, enqueues a throttled metrics-only blind check AND posts a deduplicated Tier-B security-anomaly notice (`kind = 'advisory'`, `source_kind = 'supervision_escalation'`, `category = 'classifier_injection_suspected'`).

### 3.3 Coalesced throttler, sleep/wake detector & correlated-fault coalescer (`oc_workflow/throttler.py`)

1. **Per-lane state machine (`IDLE` <-> `THROTTLED`):**
   - `IDLE` + System-1 alert (`S1`) -> emit `CheckJob(origin="triggered_leading", snapshot=S1)` if `fleet_triggered_budget` & `fleet_max_concurrent_checks` allow; enter `THROTTLED(window_end_boottime_us = now_boottime_us + T, trailing_queued=False, suppressed_count=0)`.
   - `THROTTLED` + subsequent System-1 alerts before `window_end` -> set `trailing_queued = True`, increment `suppressed_count`, zero immediate blind checks.
   - At `now_boottime_us >= window_end`: if `trailing_queued`, capture fresh `S_now` and emit ONE `CheckJob(origin="triggered_trailing", snapshot=S_now)` (bypassing System-1) and start next `THROTTLED` window; else transition to `IDLE`.
   - Window deadlines use `CLOCK_BOOTTIME` microseconds and persist with `boot_id` in `supervision_throttler_state`.
2. **Sleep/wake gap detector:**
   - Compares `(now_boottime_us - prev_boottime_us) - (now_monotonic_us - prev_monotonic_us)`: when `sleep_gap_us >= 15_000_000`, enters `wake_grace_until_boottime_us = now_boottime_us + wake_grace_after_host_sleep_s * 1_000_000`, suppressing stall triggers and scheduled audits during grace (and because `stall_seconds` uses `CLOCK_MONOTONIC`, sleep time never inflates `stall_seconds` after grace ends).
3. **Keyed correlated-fault coalescer:**
   - Keyed strictly by `(provider_route, remote_worker, error_class)` where `error_class in {"rate_limit_429", "upstream_5xx", "transport_timeout"}`.
   - Trips when `>= max(2, math.ceil(0.5 * n_active_in_group))` distinct active lanes in that exact `(provider_route, remote_worker)` group record matching `error_class` broker faults within a `60s` sliding window.
   - **Narrow suppression scope:** Coalesces and suppresses **ONLY** matching `tier0_consecutive_errors` / upstream-fault advisories for that exact `(provider_route, remote_worker, error_class)` into one deduplicated fleet Tier-B advisory (`kind = 'advisory'`, `source_kind = 'supervision_escalation'`, `category = 'fleet_correlated_upstream_fault'`). NEVER suppresses `tier0_hard_stall`, `tier0_busy_stall`, `tier0_tool_loop`, `workspace_churn_loop`, `classifier_injection_suspected`, or escalations on any other `(provider_route, remote_worker)`.
   - **Health-recovery predicate:** Clears ONLY when `>= 2` consecutive `200 OK` broker responses (or `1` `200 OK` on each of `>= 2` distinct lanes in the group) are observed for `(provider_route, remote_worker)`, OR `300s` (`CLOCK_MONOTONIC`) elapse with zero new faults in that group.

### 3.4 Blind verifier dispatch, late-result re-verification & `observe_only` execution (`oc_workflow/supervisor.py`)

1. **Pre-dispatch & post-response re-verification:**
   - Re-verify active `WorkflowRunLease` (`lease_port.verify_active_lease(run_id)`), target `(sandbox_addr, incarnation_id)`, lane ownership, and `not human_input_lease_active` **before** dispatch AND **again immediately after** `execute_blind_check_call(...)` returns.
   - `execute_blind_check_call(...)` enforces the exact same runtime `_prepare_framed_excerpt(...)` gate (stripping excerpt to metrics-only if failover selected a route outside `allowed_routes`), final-payload `OverlapCanaryScanner`, two-phase `supervision_dispatch_log` + `QuotaLedgerPort` reservation/settlement, and strict `"blind-check-typed"` response validation (`tool_choice = "required"`, `parallel_tool_calls = False`, `store = False`, bounded `max_output_tokens`, **exactly one** valid tool call from the 4 closed tools, **zero** free text, compiled enum argument check; any violation -> `VerdictKind.ABSTAIN(abstain_reason="malformed_blind_response")` with full conservative cost retained).
2. **Action dispatch under `autonomy == "observe_only"`:**
   - If `human_input_lease_active` became `True` in-flight: skip side effects (`freshness_suppressed = 1`, `freshness_reason = "human_input_lease"`), still persisting the paired point-in-time `supervision_calibration_log` row.
   - `health_record_ok()` -> no side effect.
   - `health_escalate_human(category)` -> if Class A host-verified progress (`host_verified_progress_seq` advanced) occurred since `S_snapshot`, suppress side effect (`freshness_suppressed_host_progress`); otherwise upsert deduplicated Tier-B `human_inbox_items` row (`kind = 'stuck_lane_escalation'`, `source_kind = 'supervision_escalation'`, `auto_resolve_guard` bound strictly to Class A host-verified progress).
   - `health_nudge_lane(template_id)` or `health_wake_orchestrator(reason_code)` -> refuse direct nudge/wake, log `autonomy_downgrade`, and if no Class A progress occurred, upsert deduplicated Tier-B advisory (`kind = 'advisory'`, `source_kind = 'supervision_escalation'`, static host summary citing the downgraded code + host metrics).

---

## 4. Failure and recovery paths

| Failure scenario | Fail-closed behavior |
|---|---|
| Host reboot (`boot_id` changes) | `CLOCK_BOOTTIME` lease fails `BOOT_ID_MISMATCH`; `supervision_throttler_state` for old `boot_id` is discarded; metered `observe_only` pauses for fresh Tier-A approval even if `auto_resume_metered_observe_only = true`. |
| Crash during `status = 'reserving'` (before `evaluate`) | Zero transmission occurred; boot recovery idempotently releases any orphan reservation for `dispatch_id` and marks `status = 'rejected_quota', settlement_status = 'released'`. |
| Crash during `status = 'in_flight'` (after possible transmission) | Boot recovery marks `status = 'uncertain'`, retains `QuotaLedgerPort` reservation at full `reserved_microusd`, adds `_REASON_NEEDS_RECONCILE`, and **blocks auto-resume** (`paused` until operator review). |
| Crash after `evaluate` returned but before `settlement_status = 'settled'` | Boot recovery idempotently calls `QuotaLedgerPort.settle(...)` at conservative reserved/billed cost and transitions `settlement_status = 'settled'`; never leaks or silently refunds spend. |
| Malformed provider JSON, unknown label, free-text blind response, or multi-tool call | Emits `VerdictKind.ABSTAIN`, settles metered spend at conservative reserved cost (never `$0` refund), executes zero actions, scores `"abstained_unscored"`, leaves Tier-0 backstops active. |
| System-1 timeout, HTTP error, or exhausted decisions budget | Emits `VerdictKind.ABSTAIN`, logs abstention metric, leaves Tier-0 hard backstops (including unconditional `max_busy_stall_s` busy-spin cap) fully active. |
| Positive `classifier_injection_suspected` canary | Logs high-severity security audit event, persists scheduled-audit row as `canary_tripped = 1` / `"abstained_unscored"`, re-evaluates operationally with `excerpt = None` (`include_canary = False`, no recursion), and escalates on repeated hits. |
| `OverlapCanaryScanner` hit on final serialized payload (System-1 or blind check) | Blocks transmission (`EXCERPT_CANARY_BLOCKED`) before reservation/dispatch, zero bytes sent, zero quota spent, logs security audit event, falls back to `ABSTAIN` + Tier-0 backstop. |
| Failover selects a route outside `excerpt_disclosure.allowed_routes` | Deterministically strips excerpt to metrics-only (`effective_excerpt = None`, `include_canary = False`), logs `excerpt_stripped_for_fallback_route`, never leaks text or crashes. |
| All candidate routes in `route_pool` hit `QuotaLedger` ceiling | Returns `VerdictKind.ABSTAIN(quota_exhausted)`; never substitutes an unlisted route or exceeds `max_reasoning_effort`; Tier-0 backstops remain active. |
| Busy-spin sandbox (`while True: pass`) or missing cgroup telemetry | Missing cgroup (`None`) fails closed at `hard_stall_s`; active busy-spin trips unconditional `max_busy_stall_s` Stage 0A backstop regardless of CPU. |
| Lazy `WorkspaceProbe` fails, times out, or is already in-flight | Progress treated as unproved: never suppresses `health_escalate_human` or Tier-B auto-resolve; degrades Wave 3 `health_nudge_lane` to Tier-B advisory. |
| Loop of trivial git commits / diff churn (Trap T5) | Class B workspace delta never suppresses `health_escalate_human` or Tier-B auto-resolve; trips forced `workspace_churn_loop` escalation after `max_workspace_deferrals_per_incident` deferrals on deterministic `incident_id`. |
| Fleet-wide synchronized alert storm or large `N_active` (Trap T3 & Follow-up 5) | Disjoint triggered/audit budgets prevent bidirectional starvation; dynamic `effective_interval_s` widening + per-lane jitter preserves uniform stratum with nominal & realized inclusion-rate tracking; correlated upstream faults coalesce strictly by `(provider_route, remote_worker, error_class)` without suppressing stalls, tool loops, or security anomalies. |
| `.coord_degraded` or revoked lease on same-boot restart | Halts/pauses immediately before any auto-resume or supervision tick. |

---

## 5. Verification plan

Every Wave 2A component ships with deterministic unit, property, and adversarial tests under `tests/test_oc_workflow_supervision_*.py` (registered in `tools/ci/run.py`):

1. **Schema & compiler (`test_oc_workflow_supervision_schema.py`):**
   - Rejects deprecated `abstain_default`, `survives_restart`, and scalar `[supervision.system1].excerpt_disclosure`.
   - Enforces `ROUTE_ID_RE`, mutually exclusive `ModelCatalogPort` capabilities (`"decisions"` vs. `"tool_calling"`), coupled `(route_id, reasoning_effort, max_reasoning_effort)` validation, `host_auto_fallback`-only on supervision pools, `choice_class` strict partition (`healthy_choice` is the sole `"none"`), canary-when-`none` (`false` when `none`, forced `true` when `error_excerpt`), `max_busy_stall_s >= hard_stall_s`, and `fleet_audit_checks_per_hour` bounds `[25%, 50%]`.
   - Proves `candidate_rubric_digest`, `route_pools_digest`, `supervision_policy_digest`, and `workflow_plan_digest` change on any parameter mutation.
   - Proves `mint_auto_observer_lease()` rejects metered plans, live routes, `excerpt_disclosure.mode != "none"`, and metered effects (`call_decisions_model` / `call_blind_check_model`), and that `auto_resume_metered_observe_only = true` renders the explicit cost-resume warning in `display_summary`.
2. **Closed policies, disclosure & canary defense (`test_oc_workflow_supervision_policy.py`):**
   - Runs under both normal Python and `python3 -O` (`__debug__ == False`) to prove runtime `WorkflowPolicyError` checks on `mode`, `excerpt_source`, `allowed_routes`, and `permitted_uses` are never stripped!
   - Proves `mode = "none"` structurally forbids excerpts; `mode = "error_excerpt"` enforces `<= 512` bytes, source/route/use allowlists, control/bidi stripping, breakout-tag escaping inside 128-bit random-nonce tags, and final-payload `OverlapCanaryScanner` blocking with zero transmission for **both** `"decisions-typed"` and `"blind-check-typed"`.
   - Proves fallback onto a route outside `allowed_routes` deterministically strips to metrics-only (`include_canary = False`) without leaking or crashing.
   - Proves `"blind-check-typed"` rejects zero tool calls, multiple tool calls, free-text output, unknown tools, and out-of-enum arguments (all -> `VerdictKind.ABSTAIN` with conservative spend retained, never refunded to `$0`).
   - Proves positive `classifier_injection_suspected` canary NEVER maps to `healthy_choice`, logs scheduled-audit row as `canary_tripped = 1` / `"abstained_unscored"`, re-evaluates metrics-only without recursion, and escalates on repeated hits.
3. **Throttler, audit fairness, sleep/wake & correlated faults (`test_oc_workflow_supervision_throttler.py`):**
   - Proves leading + single-trailing coalescing on `CLOCK_BOOTTIME` (immune to wall-clock rollback/jump), and that `uniform_scheduled` still audits `THROTTLED` lanes without resetting their window or `trailing_queued`.
   - Proves bidirectional anti-starvation (50 noisy lanes cannot starve audits; `N_active = 100` widens `effective_interval_s` with accurate `nominal_inclusion_rate` and `realized_inclusion_rate` without stealing triggered budget).
   - Proves `near_threshold` respects trigger predicate, per-lane cooldown, round-robin fairness, `<= 0.25` sub-cap, and separate `"near_threshold"` stratum.
   - Proves `CLOCK_MONOTONIC` `stall_seconds` excludes host sleep so no stall storm occurs after `wake_grace_after_host_sleep_s` expires.
   - Proves correlated-fault coalescing keys strictly on `(provider_route, remote_worker, error_class)`, suppresses ONLY matching upstream-fault escalations in that group (never suppressing `tier0_tool_loop`, `tier0_hard_stall`, `tier0_busy_stall`, `workspace_churn_loop`, `classifier_injection_suspected`, or other routes), and clears ONLY on the health-recovery predicate.
4. **Supervisor runtime, anti-spoofing, crash recovery & `restart.py` (`test_oc_workflow_supervision_runtime.py`):**
   - Proves Tier-0 backstops fire on busy-spin (`max_busy_stall_s`), missing cgroup (`None` at `hard_stall_s`), consecutive errors, and tool loops even when System-1 abstains or budgets are exhausted; proves healthy ticks invoke zero System-1 calls.
   - Proves host-selected coupled route-pool failover respects `QuotaLedgerPort` headroom, never exceeds `max_reasoning_effort`, and abstains cleanly when exhausted.
   - Proves crash recovery across all three windows (`reserving` -> safe release; `in_flight` -> `uncertain`, retained reservation, `_REASON_NEEDS_RECONCILE` blocking auto-resume even with `auto_resume_metered_observe_only = true`; `settled` + `pending` -> idempotent settlement).
   - Proves late blind-check results fail closed on revoked lease, expired `CLOCK_BOOTTIME` / `boot_id` change, incarnation mismatch, or active human `InputLease`.
   - Proves Trap T5 anti-spoofing and `WorkspaceProbe` failure fallback: trivial commits/diff churn never suppress `health_escalate_human` or auto-resolve and trip forced `workspace_churn_loop` escalation; failed/timed-out/in-flight `WorkspaceProbe` treats progress as unproved; Class A host-verified progress suppresses side effects while preserving point-in-time `TP/FP/TN/FN/class_mismatch` rows (with `triggered_trailing` excluded).
   - Proves `observe_only` writes valid Wave 1 `human_inbox_items` rows (`source_kind = 'supervision_escalation'`, valid `kind` CHECK values) without SQLite integrity errors, downgrades `health_nudge_lane` / `health_wake_orchestrator` to Tier-B advisories, and runs `builtin/firstmate-supervisor.toml` end-to-end offline (`decisions:local-rules-v1` + synthetic verifier).
5. **Repo gates:** `bash -n`, `git diff --check`, `tools/ci/run.py quality`, full `tests/test_oc_workflow_*.py`, `tests/test_controller_core.py`, `tests/test_ci.py`, and real-Podman `tests/security.sh`.
