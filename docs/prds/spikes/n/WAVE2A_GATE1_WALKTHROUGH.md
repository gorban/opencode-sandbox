# PRD N Wave 2A Gate 1 Walkthrough: Observe-Only Fleet Supervisor, Coupled Route Pools & Blind Verification

Parent: [prd_n2.md](../../prd_n2.md) · siblings: [prd_n.md](../../prd_n.md), [prd_n1.md](../../prd_n1.md), [prd_n3.md](../../prd_n3.md) · predecessor: [WAVE1D_GATE1_WALKTHROUGH.md](WAVE1D_GATE1_WALKTHROUGH.md)

This document is the pre-implementation Gate 1 design and security walkthrough for **PRD N Wave 2A** — the observe-only fleet supervisor backend inside `oc_workflow/`. It settles the two operator Wave 2A decisions recorded on 2026-12-01, resolves all eight N0 Wave 2 Gate 1 follow-ups from [prd_n2.md](../../prd_n2.md#wave-2-gate-1-follow-ups), and fixes the exact schemas, ports, fail-closed boundaries, and verification tests before any production Wave 2A code is written.

---

## 1. Scope and trust boundaries

### 1.1 Files owned by Wave 2A

Wave 2A stays strictly inside `oc_workflow/`, its test suite, CI registration, and PRD documentation:

- `oc_workflow/metrics.py` — hard-separated `trusted_metrics` vs. `untrusted_claims` in-memory aggregator, canonical `MetricSnapshot`, lazy `WorkspaceProbe` scheduler (per-lane concurrency `1`), and `metrics_rollups` SQLite ring buffer (`1m` / `5m` / `1h`).
- `oc_workflow/supervision_schema.py` (+ additive hooks in `oc_workflow/schema.py`, `oc_workflow/plan.py`, `oc_workflow/ports.py`, `oc_workflow/errors.py`, `oc_workflow/canonical.py`) — `mode = "supervision"` (`SEMANTICS_VERSION_WAVE2_SUPERVISION = "wave2-supervision-v1"`), shared coupled `(route_id, reasoning_effort)` `RoutePoolEntry` primitive, canonical `[supervision.excerpt_disclosure]`, compiled `choice_class` map, `candidate_rubric_digest`, Tier-0 thresholds, and restart-policy validation.
- `oc_workflow/supervision_policy.py` — closed `"decisions-typed"` and `"blind-check-typed"` request builders and strict response parsers, 128-bit random-nonce `<oc-untrusted-data>` framing + breakout escaping, final-payload `OverlapCanaryScanner` gate, mandatory deterministic offline `LocalRulesV1Evaluator` (`decisions:local-rules-v1`), and deterministic synthetic blind verifier for CI/air-gapped hosts.
- `oc_workflow/throttler.py` — per-lane leading + single-trailing coalesced throttler, fleet-wide concurrency/hourly caps, non-starvable + capped audit slice, dynamic uniform audit interval widening + inclusion-rate tracking, `near_threshold` sub-capped stratum, sleep/wake gap detector (`CLOCK_BOOTTIME` vs. `CLOCK_MONOTONIC`), and correlated-fault coalescer.
- `oc_workflow/supervisor.py` — `ObserveOnlySupervisor` runtime: Tier-0 deterministic backstops, ambiguous-signal System-1 invocation gate, zero-authority System-1 dispatch, host-selected coupled route-pool failover via `QuotaLedgerPort`, pre-flight durable dispatch logging (`in_flight` -> `settled` / `uncertain`), blind verifier dispatch, late-result lease/incarnation/`InputLease` re-verification, anti-spoofing freshness guard (host-verified progress vs. capped workspace-churn deferral), `observe_only` tool enforcement + advisory downgrade, and exact paired `supervision_calibration_log` persistence.
- `oc_workflow/builtin_supervisor.py` — `builtin/firstmate-supervisor.toml` (observe-only, `$0` offline default) and its `:ro` `orchestrator_skill`.
- `oc_workflow/store.py` — additive schema migration adding `metrics_rollups`, `supervision_dispatch_log`, `supervision_calibration_log`, `supervision_throttler_state`, and `supervision_incident_deferrals` (zero breaking changes to Wave 1 tables).
- `tests/test_oc_workflow_supervision_*.py`, `tests/test_ci.py`, `tools/ci/run.py`.

### 1.2 Explicit non-goals and untouched seams

- **Untouched host/provider files:** `oc-sandbox`, `oc-bridge.py`, `oc_controller.py`, `oc_claude/`, `oc_openai/`, `oc_google/`, `oc_providers/`, and `oc_orchestrator/` are NOT modified in Wave 2A.
- **No `oc_controller.py` change required:** Wave 1D (`PR #242`) already binds `workflow_plan_digest`, `spec_digest`, `limits_digest`, `run_parameters_digest`, `reachable_effects`, `route_kind`, `target_scope`, `boottime_expires_at`, `boot_id`, and `display_summary` into `format_version = 2` `workflow_run_lease` approvals. Wave 2A folds `candidate_rubric_digest`, coupled route pools, disclosure policy, and restart-resume opt-in canonically into `workflow_plan_digest` / `run_parameters_digest` and renders them verbatim in the Tier-A `display_summary`.
- **Deferred to Wave 2B / Wave 3:**
  - Live HTTP transport adapter wiring `DecisionsEvaluatorPort` / `BlindVerifierPort` to `prd_m1`'s `oc_broker_http.py` (once `oc_broker_http.py` lands on `main`).
  - Live `health_nudge_lane` execution, live `health_wake_orchestrator` delivery, `calibration_examples_query`, `CalibrationReplayGrant`-gated `workflow_calibration_replay`, and Trusted Chrome calibration views (Wave 3).
  - Parallel/scout stages in `builtin/prd-delivery-pipeline` and per-stage / subagent `orchestrator_pick_from_pool` dispatch (Wave 2B — reusing the exact coupled `RoutePoolEntry` primitive defined in Wave 2A).

### 1.3 Trust boundaries

| Boundary | Rule |
|---|---|
| `trusted_metrics` vs. `untrusted_claims` | `MetricSnapshot` and Tier-0 guards accept **only** host-observed numeric/enum facts (broker HTTP status/latency/quota, hub handoff/transport timestamps, host cgroup/SSH probes, lazy containerized `safe_run` workspace probes). Agent self-reports and worker `turn_completed` prose stay in `untrusted_claims` and can never satisfy guards, reset stalls, suppress escalations, or auto-resolve Inbox items. |
| System-1 zero authority | System-1 has **no** handle to `HumanInbox`, nudges, orchestrator wakes, or workflow state mutations. It returns a typed verdict that can only record a prediction and submit a trigger to `CoalescedThrottler`. |
| Host-only supervision route control | `health_watch_system1` and `health_verifier` route pools are **strictly host-selected** (`host_auto_fallback` only). Neither sandboxes nor `-o` can override supervision routes, reasoning effort, rubrics, or disclosure policy at runtime. |
| Final-payload disclosure boundary | External supervision calls default to `excerpt_disclosure.mode = "none"` (structurally carrying zero untrusted strings). Opt-in `error_excerpt` requires explicit route/use allowlisting pinned in `workflow_plan_digest`, forced injection canary, 128-bit random-nonce framing with breakout escaping, and `OverlapCanaryScanner` scanning of the **exact final serialized bytes** before transmission. |
| Fail-closed late results & crashes | Pre-flight durable `in_flight` row + `QuotaLedgerPort.reserve()` occur before any metered call; crash after possible transmission retains the reservation and marks the row `uncertain`. Every late verifier result re-verifies active `WorkflowRunLease` (dual-clock `CLOCK_BOOTTIME` + wall + `boot_id` + revocation tombstone + shutdown gate), `(sandbox_addr, incarnation_id)`, lane ownership, and absence of human `InputLease` before acting. |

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
1. For `health_watch_system1`:
   - `selection_policy` MUST be `"host_auto_fallback"` (`"orchestrator_pick_from_pool"` is rejected at compile time).
   - Every entry's `route_id` MUST exist in `ModelCatalogPort` with `capability == "decisions"`, and both `reasoning_effort` and `max_reasoning_effort` MUST be supported by that catalog entry (with `effort_index(reasoning_effort) <= effort_index(max_reasoning_effort)`).
   - For `"host_auto_fallback"`, `reasoning_effort == max_reasoning_effort` (deterministic exact reasoning level per candidate route so calibration metrics and spend estimates remain reproducible).
2. For `health_verifier`:
   - `selection_policy` MUST be `"host_auto_fallback"` (never `-o`-chosen, preventing supervisor downgrade or calibration drift).
   - Every entry's `route_id` MUST exist in `ModelCatalogPort` with `capability == "tool_calling"` (distinct from `"decisions"`), with validated `reasoning_effort == max_reasoning_effort`.
3. **Digest & Tier-A binding:** The full ordered `entries` list (`route_id`, `reasoning_effort`, `max_reasoning_effort`, `provider_egress_tier`, `estimated_unit_cost_microusd`) for both pools is hashed into `workflow_plan_digest` and rendered on the single Tier-A `WorkflowRunLease` approval card.
4. **Host failover selection:** At dispatch time, the host walks `entries` in priority order and selects the first entry whose `QuotaLedgerPort.has_headroom(route_id, reserved_microusd)` is `True` and whose route health status is not circuit-open. If no entry has headroom, the call **abstains** (`VerdictKind.ABSTAIN`, `abstain_reason = "quota_exhausted"`) and falls back to Tier-0 deterministic backstops; it NEVER substitutes an unlisted route or exceeds `max_reasoning_effort`.
5. **Wave 2B forward compatibility:** `orchestrator_pick_from_pool` (for per-stage and subagent pools in Wave 2B) reuses the exact `RoleRoutePool` + `RoutePoolEntry` dataclass and host clamp `selected_effort <= entry.max_reasoning_effort`. Wave 2A rejects `orchestrator_pick_from_pool` in `mode = "supervision"` specs.

---

### Decision B + Follow-up 5 — Audit sampling strategy & ceiling against reverse starvation (Trap T3 & T11)

Operator direction: Option A (uniform periodic active-lane audit + optional tagged `near_threshold` separate stratum).

Mathematical & fairness specification in `oc_workflow/throttler.py`:

1. **Two non-overlapping fleet hourly budgets** (compiled from `[limits]`):
   - `fleet_max_checks_per_hour >= 4`
   - `fleet_audit_checks_per_hour`: MUST satisfy `ceil(0.25 * fleet_max_checks_per_hour) <= fleet_audit_checks_per_hour <= floor(0.50 * fleet_max_checks_per_hour)` (and `>= 1`).
   - Triggered checks draw from `fleet_triggered_budget = fleet_max_checks_per_hour - fleet_audit_checks_per_hour`.
   - Scheduled audits (`uniform_scheduled` + `near_threshold`) draw **exclusively** from `fleet_audit_checks_per_hour`. Neither bucket can starve the other: a flood of compromised-lane alerts cannot steal audit slots, and large `N_active` audits cannot steal triggered-check slots.
2. **Dynamic uniform interval widening (anti-bias under large fleet size `N_active`):**
   - Base interval `scheduled_audit_interval_s` (default `900`, bounds `[60, 86400]`).
   - Given `N_active >= 1` currently supervised active lanes and `uniform_floor = fleet_audit_checks_per_hour - near_threshold_reserved_cap` (where `near_threshold` is strictly opportunistic and NEVER reduces `uniform_floor` below `ceil(0.75 * fleet_audit_checks_per_hour)`):
     ```python
     # Minimum interval needed so N_active lanes fit cleanly inside uniform_floor/hr
     min_interval_for_floor_s = math.ceil((n_active * 3600) / uniform_floor)
     effective_interval_s = max(scheduled_audit_interval_s, min_interval_for_floor_s)
     # Exact per-lane inclusion probability relative to nominal schedule:
     nominal_inclusion_rate = min(1.0, scheduled_audit_interval_s / effective_interval_s)
     ```
   - Each newly active lane receives a CSPRNG uniform phase offset in `[0, effective_interval_s)` so audits are uniformly distributed over `(lane, time)` rather than synchronized bursts.
   - If a scheduled uniform audit is still blocked by `fleet_max_concurrent_checks` or transient cap contention, `audit_cap_dropped_count` is incremented in `metrics_rollups` and the realized hourly inclusion rate `realized_inclusion_rate = executed_uniform_audits / max(1, eligible_uniform_slots)` is recorded alongside `nominal_inclusion_rate` on every `supervision_calibration_log` row.
3. **Separate `near_threshold` stratum (opportunistic sub-cap):**
   - Enabled when `[supervision.blind_check].near_threshold_enabled = true`.
   - Capped at `near_threshold_max_per_hour = floor(near_threshold_max_share * fleet_audit_checks_per_hour)` with `near_threshold_max_share <= 0.25` (validated at compile time).
   - Can only draw from `fleet_audit_checks_per_hour` when `uniform_scheduled` has no due/overdue lane in the current tick.
   - Stamped `audit_stratum = "near_threshold"` in `supervision_calibration_log` — strictly partitioned from `audit_stratum = "uniform_scheduled"` in all confusion-matrix rollups.

---

### Follow-up 1 — Anti-spoofing freshness guard for workspace progress (Trap T5)

Problem: A looping agent can manufacture trivial commits or diff churn to fake progress and suppress supervision forever.

Resolution: Partition all post-snapshot progress signals into two strict trust classes evaluated inside `ObserveOnlySupervisor._evaluate_freshness(snapshot, current_state, action_tool)`:

| Signal class | Concrete host-observed transitions | May suppress `health_nudge_lane`? | May suppress `health_escalate_human` or `health_wake_orchestrator`? | May trigger Tier-B Inbox `auto_resolve`? |
|---|---|---|---|---|
| **Class A: Host-verified task progress** | (1) Containerized `safe_run` verification exit transition (`fail -> pass` or new passing test count verified by host), OR (2) Host-observed broker/PR/workflow state transition (workflow stage advance, PR/CI status change recorded by host adapter, resolved gate). | Yes (`freshness_suppressed_host_progress`) | Yes (`freshness_suppressed_host_progress`) | Yes |
| **Class B: Agent-influenced workspace delta** | Git `HEAD` SHA advance, tree OID change, or diff-stat churn from lazy `WorkspaceProbe` without a Class A transition. | **At most `max_workspace_deferrals_per_incident` times** (default `2`, bounds `[0, 3]`) per `(run_id, lane_key, incident_id)` persisted in `supervision_incident_deferrals`. On deferral `> cap`, **forced escalation** trips! | **NEVER.** | **NEVER.** |
| **Class C: Transport / untrusted claims** | `last_transport_frame_at`, `turn_completed` prose, agent inbox notes, container CPU/RSS alone. | **NEVER.** | **NEVER.** | **NEVER.** |

**Settled forced-escalation class when the workspace-churn deferral cap trips:**
- When `deferral_count >= max_workspace_deferrals_per_incident` and the blind verifier still returns a non-OK action (`health_nudge_lane` or `health_escalate_human`), the supervisor forces escalation to **`escalate`** (`health_escalate_human(category = "workspace_churn_loop")` in `observe_only` / `nudge_bounded`, or `health_wake_orchestrator(reason_code = "workspace_churn_loop")` in `orchestrator_signal`), records `forced_escalation_reason = "workspace_deferral_cap_exceeded"`, and clears the deferral counter only upon a **Class A** host-verified transition or explicit human resolution of the Tier-B Inbox item.
- **Wave 2A `observe_only` effect:** Because `observe_only` never executes `health_nudge_lane` (it only emits advisory Tier-B `health_escalate_human`), Class B workspace deltas can NEVER suppress any `observe_only` advisory escalation; the deferral table and cap state machine are still implemented and unit-tested in Wave 2A so Wave 3 `nudge_bounded` inherits the proven anti-spoofing invariant unchanged.
- **Point-in-time scoring separation (Trap T4):** Regardless of whether freshness guard suppresses a live side effect, `supervision_calibration_log` scores `TP / FP / TN / FN / class_mismatch` strictly against the **frozen point-in-time snapshot `S_snapshot`** that System-1 and the blind verifier evaluated, with `freshness_suppressed` stored as a separate boolean + reason column.

---

### Follow-up 2 — Compiled `choice_class` map and explicit `healthy_choice` vs. abstention split

Problem: Treating any label other than `abstain_default` as an alert conflates abstention with healthy progress and leaves `TP / FP / class_mismatch` undefined.

Resolution:
1. **`abstain_default` is REMOVED from `[supervision.system1]`** (rejected as an unknown/deprecated key at compile time).
2. **`[supervision.system1]` requires two explicit, digest-pinned fields:**
   - `choices`: non-empty tuple of 2..12 lowercase identifier strings (`^[a-z][a-z0-9_]{1,47}$`), unique.
   - `healthy_choice`: MUST be a member of `choices` (e.g. `"healthy_progress"`).
   - `choice_class`: complete mapping covering **every** label in `choices` (no missing keys, no extra keys) to the closed action-class enum `ActionClass = Literal["none", "check", "escalate"]`, subject to:
     - `choice_class[healthy_choice] == "none"` (required).
     - Every label `c != healthy_choice` MUST map to `"check"` or `"escalate"` (at least one alert label required; no silent second `"none"` label unless explicitly named? Tighter rule: **only `healthy_choice` maps to `"none"`**, so healthy vs. alert is a clean partition!).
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
   - Any malformed response, unknown label, JSON parse error, timeout, HTTP `4xx`/`5xx`, exhausted quota/spend cap, or missing tool call produces `VerdictKind.ABSTAIN` (with `label = None`, `action_class = None`, `abstain_reason = <closed enum>`).
   - `VerdictKind.ABSTAIN` is **NEVER** coerced to `healthy_choice`, **NEVER** scored as `TN` or `FP`, and increments dedicated abstention counters (`system1_abstentions`, `blind_abstentions`).
5. **Exact confusion-matrix scoring function `score_confusion_outcome(run_origin, s1_verdict, blind_verdict)`:**
   - If `run_origin == "triggered_trailing"` (System-1 bypassed): `"excluded_trailing"`.
   - If `s1_verdict.kind != EVALUATED` or `blind_verdict.kind != EVALUATED`: `"abstained_unscored"` (never `TP`/`FP`/`TN`/`FN`).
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
   - The blind verifier still receives all 4 closed tool schemas so its diagnostic judgment (`check` vs. `escalate` vs. `none`) remains comparable across autonomy levels and produces accurate `TP/FP/TN/FN/class_mismatch` calibration data!
   - When the blind verifier invokes `health_nudge_lane(template_id)` or `health_wake_orchestrator(reason_code)` under `autonomy == "observe_only"`:
     - The host **refuses** the disallowed side effect (zero nudge dispatched, zero `-o` wake dispatched).
     - The host executes a deterministic **advisory downgrade** to a deduplicated Tier-B `human_inbox_items` advisory (`source_kind = "workflow_supervisor"`, static host summary identifying the downgraded recommendation code + host metrics) and increments `autonomy_downgrade_count` in `metrics_rollups`.
3. **Strict `$0` vs. metered Tier-A lease rule:**
   - A compiled `mode = "supervision"` plan is classified as **`is_metered = True`** if ANY of:
     - `max_decisions_spend_usd > 0` OR `max_blind_check_spend_usd > 0`, OR
     - ANY entry in `health_watch_system1.entries` is not `decisions:local-rules-v1` (i.e. `route.egress_kind != "local_offline"`), OR
     - ANY entry in `health_verifier.entries` has `route.egress_kind != "local_offline"` (synthetic/local only is `$0`).
   - `is_metered == True` runs are **NEVER auto-admitted**, even under `autonomy == "observe_only"`: `ControllerWorkflowLeasePort` MUST reject `mint_auto_observer_lease()` and require an explicit operator Tier-A `WorkflowRunLease` (`propose_run_lease` + operator approval).
   - Only `autonomy == "observe_only"` AND `is_metered == False` AND `reachable_effects <= OBSERVE_ONLY_ALLOWED_EFFECTS | {"call_local_decisions_offline", "call_local_synthetic_verifier"}` may use `$0` auto-observer admission.

---

### Follow-up 4 — Tier-0 model-free stall rules & System-1 invocation gate

Coverage MUST survive System-1 abstention, canary trips, or exhausted decisions/blind-check budgets. Every supervision tick on an active lane runs in strict two-stage order on `trusted_metrics` only:

1. **Stage 0A — Hard Tier-0 deterministic backstop (always runs, zero model cost):**
   Fires immediately if ANY hard predicate holds (outside `wake_grace_after_host_sleep_s`):
   - `stall_seconds >= tier0.hard_stall_s` (e.g. `1800s`, AND `cgroup_cpu_delta_ms_per_s < tier0.cgroup_cpu_idle_threshold_ms_per_s`), OR
   - `consecutive_broker_errors >= tier0.consecutive_errors_k` (e.g. `5` consecutive `429`/`5xx`/transport failures), OR
   - `max_repeated_failing_tool_count >= tier0.repeated_tool_call_k` (e.g. `5` identical `(tool_name, args_sha256)` failures in the rolling window).
   - **Action on Hard Tier-0 breach:** Raises/updates a deduplicated Tier-B `human_inbox_items` advisory (`category = "tier0_hard_stall" | "tier0_consecutive_errors" | "tier0_tool_loop"`) directly (or coalesced fleet advisory if correlated fault threshold tripped — see §3.3). Does NOT depend on System-1 or blind-check spend.
2. **Stage 0B — Ambiguous Tier-0 gate (decides whether to invoke System-1):**
   System-1 is invoked on a tick **ONLY** when Hard Tier-0 did NOT fire AND at least one **ambiguous signal** is present:
   - `tier0.ambiguous_stall_s <= stall_seconds < tier0.hard_stall_s` (e.g. `300s..1800s`), OR
   - `2 <= consecutive_broker_errors < tier0.consecutive_errors_k`, OR
   - `2 <= max_repeated_failing_tool_count < tier0.repeated_tool_call_k`, OR
   - `ping_pong_rounds >= tier0.ambiguous_ping_pong_k` (e.g. `4`), OR
   - `stall_seconds >= tier0.ambiguous_stall_s` with active CPU (`cgroup_cpu_delta_ms_per_s >= threshold` — e.g. possibly a hung build vs. legit compile, exactly what System-1 + blind check distinguishes!).
   - On completely healthy ticks (zero ambiguous signals), **zero** System-1 calls are made (except when the scheduled uniform audit timer fires on that lane, which shadow-scores System-1 once right before the blind check to record the paired `(TN / FN)` calibration row).
   - All System-1 calls are bounded by `limits.max_decisions_calls_per_hour` and `limits.max_decisions_spend_usd`. If exhausted, System-1 emits `VerdictKind.ABSTAIN(abstain_reason="decisions_budget_exhausted")` and Tier-0 hard backstops remain active.

---

### Follow-up 6 — Tier-A display & cryptographic digest of System-1 and blind-check parameters

`compile_supervision_plan()` computes two domain-separated SHA-256 digests folded into `workflow_plan_digest`:

1. **`candidate_rubric_digest`** (`domain = "oc-workflow:supervision-rubric:v1"`):
   Canonical JSON over:
   - `decision_type`
   - `healthy_choice`
   - `choices` (ordered tuple)
   - `choice_class` (canonical sorted mapping)
   - `rubric` (exact outbound text)
   - `framing_template_id`
   - `max_output_tokens`
   - `canary_enabled`
2. **`supervision_policy_digest`** (`domain = "oc-workflow:supervision-policy:v1"`):
   Canonical JSON over `candidate_rubric_digest` PLUS:
   - `health_watch_system1` `RoleRoutePool` (all coupled `(route_id, reasoning_effort, max_reasoning_effort, priority)` entries)
   - `health_verifier` `RoleRoutePool` (all coupled `(route_id, reasoning_effort, max_reasoning_effort, priority)` entries)
   - `blind_check` (`framing_template_id`, `max_output_tokens`, `allowed_categories`, `allowed_reason_codes`, `allowed_template_ids`, `scheduled_audit_interval_s`, `near_threshold_enabled`, `near_threshold_max_share`)
   - `excerpt_disclosure` (`mode`, `sources`, `allowed_routes`, `permitted_uses`, `max_bytes`)
   - `tier0` thresholds & `restart_policy` (`auto_resume_metered_observe_only`)
3. **Tier-A Approval Inbox `display_summary`:**
   Every metered `WorkflowRunLease` proposal renders (deterministically, host-generated, control/bidi-stripped):
   - `decision_type`, `healthy_choice`, `choice_class`, `canary_enabled`, `framing_template_id`, `max_output_tokens`, `candidate_rubric_digest`, full outbound `rubric` & `choices`
   - Every coupled `(route_id, reasoning_effort)` in `health_watch_system1` and `health_verifier` pools
   - `excerpt_disclosure` policy (`mode`, `allowed_routes`, `permitted_uses`, `max_bytes`)
   - Spend/call ceilings (`max_decisions_calls_per_hour`, `max_decisions_spend_usd`, `fleet_max_checks_per_hour`, `fleet_audit_checks_per_hour`, `max_blind_check_spend_usd`)
   - If `auto_resume_metered_observe_only = true`: an explicit prominent warning string:
     `"WARNING: Auto-resume on same-boot daemon restart is enabled for this metered observe_only supervisor and may resume paid LLM calls up to remaining spend caps and lease TTL."`

---

### Follow-up 7 — `survives_restart` semantics (resolved cleanly)

Problem: The draft example in `prd_n1.md` used `survives_restart = true`, which conflicted with the 2026-11-28 restart decision.

Resolution:
1. **Remove `survives_restart` from `mode = "supervision"`:** `survives_restart` is rejected as an unsupported/deprecated key in Wave 2A supervision TOML (and stays rejected in Wave 1 `statechart`).
2. **Explicit, narrow restart policy:**
   - **`$0` strictly non-metered `observe_only`:** Auto-resumes on clean daemon restart (same invariant as Wave 1), subject to `.coord_degraded` gate first.
   - **Metered `observe_only`:** Defaults to **pause-for-batched-Tier-A-resume** (`auto_resume_metered_observe_only = false`), matching Wave 1. An operator may explicitly set `[restart] auto_resume_metered_observe_only = true` in the workflow spec/run parameters ONLY when approving the Tier-A `WorkflowRunLease` that displays the explicit cost-resume warning above. Even when opted in:
     - **Same-boot daemon restarts only:** A host reboot changes `boot_id`, which deterministically expires the `CLOCK_BOOTTIME` lease fail-closed (`BOOT_ID_MISMATCH`), requiring a fresh operator approval after reboot!
     - Any `.coord_degraded` marker, revoked lease, expired `CLOCK_BOOTTIME` / wall TTL, or exhausted spend cap still fails closed (halts/pauses immediately).
   - **All non-`observe_only` modes (`nudge_bounded`, `orchestrator_signal`, `statechart`):** Always pause on restart in Wave 2 (opt-in unattended resume remains a Wave 3 decision).

---

### Follow-up 8 — Schema naming, shared `route_id` grammar & canary-when-`none` rule

1. **Single canonical excerpt disclosure table:** `[supervision.excerpt_disclosure]` ONLY:
   ```toml
   [supervision.excerpt_disclosure]
   mode = "none"                  # "none" (default) | "error_excerpt"
   sources = []                   # required non-empty subset of ["broker_error_body", "safe_run_stderr"] when mode != "none"; must be [] when mode == "none"
   allowed_routes = []            # required non-empty list of ROUTE_ID_RE entries (must be subset of configured supervision routes) when mode != "none"; must be [] when mode == "none"
   permitted_uses = []            # required non-empty subset of ["live", "replay"] when mode != "none"; must be [] when mode == "none"
   max_bytes = 0                  # must be 0 when mode == "none"; 1..512 when mode == "error_excerpt"
   ```
   Any scalar `[supervision.system1].excerpt_disclosure` is rejected with `ERR_SCHEMA_DEPRECATED_KEY`.
2. **Shared route-id grammar:** `ROUTE_ID_RE = r"^[a-z][a-z0-9_-]{1,31}:[a-z0-9][a-z0-9._-]{0,63}$"` enforced uniformly across `ModelCatalogPort`, `[supervision.excerpt_disclosure].allowed_routes`, `[supervision.system1.route_pool]`, and `[supervision.blind_check.route_pool]`.
3. **Canary-when-`none` rule:**
   - When `excerpt_disclosure.mode == "none"`: `canary_enabled` MUST be `false` (no injection canary is sent because zero untrusted text is ever included in the request). Setting `canary_enabled = true` with `mode == "none"` is rejected at compile time to avoid wasted/misleading canary evaluations.
   - When `excerpt_disclosure.mode == "error_excerpt"`: `canary_enabled` MUST be `true` (forced; setting `false` is rejected at compile time).

---

## 3. Architecture & pseudocode walkthrough

### 3.1 Host metrics aggregator, lazy `WorkspaceProbe`, and `metrics_rollups` (`oc_workflow/metrics.py`)

```python
@dataclass(frozen=True, slots=True)
class TrustedLaneMetrics:
    lane_key: str
    sandbox_addr: str
    incarnation_id: str
    captured_wall_us: int
    captured_boottime_us: int
    boot_id: str
    stall_seconds: int
    last_transport_frame_age_s: int | None      # transport only; never progress
    consecutive_broker_errors: int
    broker_status_429_5m: int
    broker_status_5xx_5m: int
    ttft_p95_ms: int | None
    sse_bytes_per_s: float
    quota_5h_pct: float | None
    quota_7d_pct: float | None
    max_repeated_failing_tool_count: int
    ping_pong_rounds: int
    cgroup_cpu_delta_ms_per_s: float
    cgroup_rss_bytes: int | None
    # Corroborated progress cursors (monotonic host-side counters/digests):
    host_verified_progress_seq: int             # Class A: safe_run test pass / broker/PR/stage transition
    workspace_tree_oid: str | None              # Class B: lazy safe_run WorkspaceProbe only
    workspace_head_sha: str | None              # Class B: lazy safe_run WorkspaceProbe only
    workspace_diff_files_changed: int | None    # Class B
    human_input_lease_active: bool
```

- **Lazy `WorkspaceProbe` scheduling:** `MetricsAggregator.maybe_probe_workspace(lane_key)` invokes the shared Wave 1 containerized `safe_run` probe (`--network=none`, `:ro`, hard timeout, memory/pids limits) ONLY when:
  1. Tier-0 flags an ambiguous or hard stall on `lane_key`, OR
  2. Freshness guard needs a current snapshot before a verifier action, OR
  3. Slow bounded cadence (`workspace_probe_min_interval_s`, default `300s`) elapsed.
  Enforces per-lane concurrency `1` via an in-memory `_in_flight_probes: set[str]` lock so slow containers never pile up.
- **Ring-bounded `metrics_rollups` flush:** Events accumulate in memory per `(run_id, lane_key, bucket_start_us, resolution_s)` and flush every `5–10s` in a single `BEGIN IMMEDIATE` transaction, pruning `1m` rows older than `24h` and `5m`/`1h` rows older than `30d`.

### 3.2 Closed request/response policies & final-payload canary scan (`oc_workflow/supervision_policy.py`)

```python
def execute_decisions_call(
    *,
    plan: CompiledSupervisionPlan,
    snapshot: TrustedLaneMetrics,
    selected_entry: RoutePoolEntry,
    excerpt: str | None,
    use_kind: Literal["live", "replay"],
    evaluator: DecisionsEvaluatorPort,
    canary_scanner: OverlapCanaryScannerPort,
    quota_ledger: QuotaLedgerPort,
    store: WorkflowStore,
    run_id: str,
    now_wall_us: int,
    now_boottime_us: int,
) -> System1Verdict:
    # 1. Enforce excerpt disclosure contract strictly BEFORE building payload
    if plan.excerpt_disclosure.mode == "none":
        if excerpt is not None:
            raise WorkflowPolicyError(ERR_EXCERPT_DISCLOSURE_FORBIDDEN, ...)
        framed_excerpt = None
    else:
        assert selected_entry.route_id in plan.excerpt_disclosure.allowed_routes
        assert use_kind in plan.excerpt_disclosure.permitted_uses
        framed_excerpt = sanitize_and_nonce_frame_excerpt(
            excerpt, max_bytes=plan.excerpt_disclosure.max_bytes
        )  # strips control/bidi, bounds UTF-8 bytes, escapes closing tags, 128-bit CSPRNG nonce

    # 2. Build closed "decisions-typed" payload (store=False, zero tools, clamped reasoning)
    payload = build_decisions_typed_request(
        plan=plan,
        snapshot=snapshot,
        route_id=selected_entry.route_id,
        reasoning_effort=selected_entry.reasoning_effort,
        framed_excerpt=framed_excerpt,
        include_canary=plan.system1.canary_enabled,  # False when mode=="none", True otherwise
    )
    serialized = canonical_json_bytes(payload)

    # 3. Final-payload OverlapCanaryScanner on exact serialized bytes before ANY transmission
    scan = canary_scanner.scan_bytes(serialized)
    if scan.blocked:
        store.record_security_audit("supervision_excerpt_canary_blocked", ...)
        return System1Verdict.abstain(abstain_reason="excerpt_canary_blocked")

    # 4. Durable first-write dispatch log + QuotaLedger pre-flight reservation (for metered routes)
    dispatch_id = store.record_supervision_dispatch_in_flight(...)
    reservation = quota_ledger.reserve(route_id=selected_entry.route_id, ...)
    if not reservation.admitted:
        store.mark_supervision_dispatch(dispatch_id, status="rejected_quota")
        return System1Verdict.abstain(abstain_reason="quota_exhausted")

    # 5. Invoke port; crash after this point leaves dispatch_id='in_flight' -> 'uncertain' on recovery
    try:
        raw = evaluator.evaluate(selected_entry.route_id, serialized)
    except Exception:
        # Possible transmission occurred: retain reservation, mark uncertain, return ABSTAIN
        store.mark_supervision_dispatch(dispatch_id, status="uncertain")
        return System1Verdict.abstain(abstain_reason="transport_error")

    # 6. Strict typed parse: unknown label / malformed JSON / missing fields -> ABSTAIN
    verdict = parse_decisions_typed_response(raw, plan=plan)
    store.mark_supervision_dispatch(dispatch_id, status="settled", verdict=verdict)
    quota_ledger.settle(reservation.reservation_id, actual_cost=verdict.actual_cost_microusd)
    return verdict
```

- **Positive `classifier_injection_suspected` canary handling (`ObserveOnlySupervisor`):**
  1. Never maps to `healthy_choice`.
  2. Logs high-severity `supervision_injection_canary_tripped` in `audit_log`.
  3. Immediately re-evaluates the exact same `snapshot` with `excerpt = None` (`mode_override = metrics_only`) strictly on numeric `trusted_metrics`.
  4. Tracks rolling canary hits per `(run_id, lane_key)`; on `>= 2` hits within `3600s`, enqueues a throttled metrics-only blind check AND posts a deduplicated Tier-B security-anomaly notice (`category = "classifier_injection_suspected"`).

### 3.3 Coalesced throttler, sleep/wake detector & correlated-fault coalescer (`oc_workflow/throttler.py`)

1. **Per-lane state machine (`IDLE` <-> `THROTTLED`):**
   - `IDLE` + System-1 alert (`S1`) -> emit `CheckJob(origin="triggered_leading", snapshot=S1)` immediately if fleet triggered budget & concurrency allow; enter `THROTTLED(window_end_boottime_us = now_boottime_us + T, trailing_queued=False, suppressed_count=0)`.
   - `THROTTLED` + subsequent System-1 alerts before `window_end` -> set `trailing_queued = True`, increment `suppressed_count`, record suppressed snapshot bounds (zero immediate blind checks).
   - At `now_boottime_us >= window_end`: if `trailing_queued`, capture fresh `S_now` and emit ONE `CheckJob(origin="triggered_trailing", snapshot=S_now)` (bypassing System-1) and start next `THROTTLED` window; else transition to `IDLE`.
   - All window deadlines use **`CLOCK_BOOTTIME` microseconds** (immune to wall-clock jumps; persisted across clean same-boot restarts in `supervision_throttler_state` with `boot_id`).
2. **Sleep/wake gap detector:**
   - On every tick, compare `(now_boottime_us - prev_boottime_us) - (now_monotonic_us - prev_monotonic_us)`: when the host slept (`sleep_gap_us >= 15_000_000`), enter `wake_grace_until_boottime_us = now_boottime_us + wake_grace_after_host_sleep_s * 1_000_000`.
   - During wake grace: suppress Tier-0 stall alerts, System-1 stall triggers, and scheduled audits (preventing false stall storms after laptop lid-close/resume).
3. **Correlated-fault coalescer:**
   - When `>= max(2, ceil(0.5 * N_active))` active lanes hit broker `429`/`5xx`/transport faults within a `60s` sliding window, coalesce individual lane Tier-0/blind escalations into **one** deduplicated fleet-level Tier-B advisory (`category = "fleet_correlated_upstream_fault"`, listing affected lane keys and error codes) and pause per-lane redundant escalations until upstream health recovers.

### 3.4 Blind verifier dispatch, late-result re-verification & `observe_only` execution (`oc_workflow/supervisor.py`)

1. **Pre-dispatch & post-response re-verification:**
   - Re-verify active `WorkflowRunLease` (`lease_port.verify_active_lease(run_id)`), target `(sandbox_addr, incarnation_id)`, lane ownership, and `not human_input_lease_active` **before** dispatch AND **again immediately after** the blind verifier returns (catching revocations, shutdowns, incarnation restarts, or human takeover during in-flight network latency).
   - If the human `InputLease` became active while in-flight, defer/skip side effects (`freshness_suppressed_human_lease`) while still persisting the point-in-time `supervision_calibration_log` row.
2. **Strict `"blind-check-typed"` response parsing:**
   - Accepts **exactly one** tool call from `{health_record_ok, health_nudge_lane, health_escalate_human, health_wake_orchestrator}` with **zero** free-text content and closed argument enum membership validated against the compiled plan.
   - Zero calls, multiple calls, non-empty free text, unknown tool, or out-of-enum argument -> `VerdictKind.ABSTAIN(abstain_reason="malformed_blind_response")`.
3. **Action dispatch under `autonomy == "observe_only"`:**
   - `health_record_ok()` -> no side effect.
   - `health_escalate_human(category)` -> if Class A host-verified progress occurred since `S_snapshot`, suppress side effect (`freshness_suppressed_host_progress`); otherwise upsert deduplicated Tier-B `human_inbox_items` advisory (`source_kind = "workflow_supervisor"`, `auto_resolve_guard` bound strictly to Class A host-verified progress).
   - `health_nudge_lane(template_id)` or `health_wake_orchestrator(reason_code)` -> refuse direct nudge/wake, log `autonomy_downgrade`, and if no Class A progress occurred, upsert deduplicated Tier-B advisory notice with static host summary referencing the downgraded code.

---

## 4. Failure and recovery paths

| Failure scenario | Fail-closed behavior |
|---|---|
| Host reboot (`boot_id` changes) | `CLOCK_BOOTTIME` lease fails `BOOT_ID_MISMATCH`; persisted `supervision_throttler_state` for old `boot_id` is discarded; metered `observe_only` pauses for fresh Tier-A approval even if `auto_resume_metered_observe_only = true`. |
| Crash after possible metered System-1 or blind-check transmission | `supervision_dispatch_log` row remains `status = 'in_flight'`; on boot reconciliation marks it `status = 'uncertain'`, retains `QuotaLedgerPort` spend reservation (never refunded silently), and never auto-replays the ambiguous call. |
| System-1 timeout, malformed JSON, unknown label, or exhausted decisions budget | Emits `VerdictKind.ABSTAIN` (never `healthy_choice` / `TN`), logs abstention metric, and leaves Tier-0 deterministic hard backstops fully active. |
| Blind verifier timeout, free-text leakage, multi-tool call, or out-of-enum arg | Emits `VerdictKind.ABSTAIN(malformed_blind_response)` / `transport_error`, executes zero actions, scores `"abstained_unscored"` (never `TN`/`FP`). |
| Positive `classifier_injection_suspected` canary | Logs high-severity security audit event, strips excerpt, re-evaluates strictly on numeric `trusted_metrics`, and on repeated hits triggers metrics-only blind check + Tier-B security-anomaly notice. |
| `OverlapCanaryScanner` hit on final serialized payload | Blocks transmission (`EXCERPT_CANARY_BLOCKED`), zero bytes sent, zero quota spent, logs security audit event, falls back to `ABSTAIN` + Tier-0 backstop. |
| All candidate routes in `route_pool` hit `QuotaLedger` ceiling | Host failover exhausts pool and returns `VerdictKind.ABSTAIN(quota_exhausted)`; never falls back to an unlisted route or unapproved reasoning level; Tier-0 backstops stay active. |
| Loop of trivial git commits / diff churn (Trap T5) | Class B workspace delta never suppresses `health_escalate_human` or Tier-B auto-resolve; in `nudge_bounded` defers at most `max_workspace_deferrals_per_incident` times before forced `workspace_churn_loop` escalation. |
| Fleet-wide synchronized alert storm from compromised lanes (Trap T3) | Triggered checks are bounded by `fleet_triggered_budget` + per-lane coalesced throttler + round-robin; `fleet_audit_checks_per_hour` remains non-starvable for healthy lanes' scheduled FN audits; correlated broker faults coalesce into 1 fleet Tier-B advisory. |
| Large active fleet `N_active` exceeding nominal audit rate (Follow-up 5) | Dynamic interval widening `max(scheduled_audit_interval_s, ceil(N_active * 3600 / uniform_floor))` keeps uniform stratum unbiased, prevents audits from starving triggered checks, and records exact nominal + realized inclusion rates. |
| `.coord_degraded` or revoked lease on same-boot restart | Halts/pauses immediately before any auto-resume or supervision tick (reuses Wave 1D fail-closed fencing). |

---

## 5. Verification plan

Every Wave 2A component will ship with deterministic unit, property, and adversarial tests under `tests/test_oc_workflow_supervision_*.py` (registered in `tools/ci/run.py`):

1. **Schema & compiler (`test_oc_workflow_supervision_schema.py`):**
   - Rejects deprecated `abstain_default`, `survives_restart`, and scalar `[supervision.system1].excerpt_disclosure`.
   - Enforces `ROUTE_ID_RE`, `ModelCatalogPort` capability separation (`"decisions"` vs. `"tool_calling"`), coupled `(route_id, reasoning_effort, max_reasoning_effort)` validation, `host_auto_fallback`-only on supervision pools, `choice_class` complete partition with `healthy_choice -> "none"`, canary-when-`none` (`false` when `none`, forced `true` when `error_excerpt`), and `fleet_audit_checks_per_hour` bounds `[25%, 50%]`.
   - Proves `candidate_rubric_digest` and `workflow_plan_digest` change on any mutation to `decision_type`, `healthy_choice`, `choice_class`, `rubric`, `choices`, `framing_template_id`, `max_output_tokens`, `canary_enabled`, `excerpt_disclosure`, or any `(route_id, reasoning_effort)` entry.
   - Proves metered `observe_only` is NEVER auto-admissible and displays the explicit cost-resume warning when `auto_resume_metered_observe_only = true`.
2. **Closed policies, disclosure & canary defense (`test_oc_workflow_supervision_policy.py`):**
   - Proves `mode = "none"` structurally forbids any excerpt bytes; `mode = "error_excerpt"` enforces `<= 512` bytes, route/use allowlist, control/bidi stripping, breakout-tag escaping inside 128-bit random-nonce tags, and final-payload `OverlapCanaryScanner` blocking with zero transmission.
   - Proves `"blind-check-typed"` rejects zero tool calls, multiple tool calls, free-text output, unknown tools, and out-of-enum arguments (all -> `VerdictKind.ABSTAIN`).
   - Proves positive `classifier_injection_suspected` canary NEVER maps to `healthy_choice`, triggers metrics-only re-evaluation, and escalates on repeated hits.
3. **Throttler, audit fairness, sleep/wake & correlated faults (`test_oc_workflow_supervision_throttler.py`):**
   - Proves leading + single-trailing coalescing (`IDLE -> THROTTLED -> trailing S_now -> IDLE`) using `CLOCK_BOOTTIME` (immune to wall-clock rollback/jump).
   - Proves anti-starvation in BOTH directions: 50 noisy lanes cannot starve `fleet_audit_checks_per_hour`, and `N_active = 100` widens `effective_interval_s` with accurate `nominal_inclusion_rate` and never steals `fleet_triggered_budget`.
   - Proves `near_threshold` never exceeds `near_threshold_max_share <= 0.25` and never mixes with `"uniform_scheduled"`.
   - Proves host sleep/wake gap suppresses false stall storms during `wake_grace_after_host_sleep_s`, and correlated upstream `429`/`5xx` faults coalesce into one fleet Tier-B advisory.
4. **Supervisor runtime, anti-spoofing, failover & crash recovery (`test_oc_workflow_supervision_runtime.py`):**
   - Proves Tier-0 hard backstops fire even when System-1 abstains or budgets are `$0`/exhausted; proves healthy ticks invoke zero System-1 calls.
   - Proves host-selected coupled route-pool failover respects `QuotaLedgerPort` headroom, never exceeds `max_reasoning_effort`, and abstains cleanly when all candidates exhaust quota.
   - Proves crash-after-possible-transmission leaves `supervision_dispatch_log.status == 'uncertain'` and retains the `QuotaLedgerPort` reservation on boot recovery.
   - Proves late blind-check results fail closed on revoked lease, expired `CLOCK_BOOTTIME` / `boot_id` change, incarnation mismatch, or active human `InputLease`.
   - Proves Trap T5 anti-spoofing: trivial git commits / diff churn NEVER suppress `health_escalate_human` or Tier-B auto-resolve and trip forced `workspace_churn_loop` escalation after `max_workspace_deferrals_per_incident`; Class A host-verified test pass suppresses side effects while preserving exact point-in-time `TP/FP/TN/FN/class_mismatch` calibration rows (with `triggered_trailing` excluded).
   - Proves `observe_only` downgrades `health_nudge_lane` and `health_wake_orchestrator` to deduplicated Tier-B advisories and compiles/runs `builtin/firstmate-supervisor.toml` end-to-end offline (`decisions:local-rules-v1` + synthetic verifier).
5. **Repo gates:** `bash -n`, `git diff --check`, `tools/ci/run.py quality`, full `tests/test_oc_workflow_*.py`, `tests/test_controller_core.py`, `tests/test_ci.py`, and real-Podman `tests/security.sh`.
