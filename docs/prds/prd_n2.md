# prd_n2: Host metrics, zero-authority System-1 Decisions API, coalesced throttler, and blind verification

Parent: [prd_n](prd_n.md) · siblings:
[workflow@1 schema & statechart kernel](prd_n1.md),
[three-tier Human Inbox, oc-ui@1 surfaces & MCP/skills](prd_n3.md) ·
related:
[orchestrator health](prd_i1.md),
[host credential brokering](prd_l1.md),
[model telemetry & quotas](prd_m1.md),
[cross-model orchestration](prd_m2.md)

## Problem statement

Supervising a fleet of parallel coding sandboxes with a frontier LLM polling loop burns excessive
tokens and invites prompt-injection attacks if untrusted sandbox logs directly steer supervisory
actions. Conversely, pure static timeouts misclassify long builds (`cargo test`, `pytest`) as
stalls while missing subtle failure loops. We need **unspoofable host-observed metrics**, a
**zero-authority System-1 Decisions API pre-filter** (`gpt-6-luna` / `gemini-decision-1`), a
**leading+trailing coalesced throttler**, **blind real-model verification** on both triggered and
scheduled unalerted snapshots (`TP / FP / TN / FN`), and a **human-triggered calibration loop**.

## Wave 1 / N2 boundary

Added on 2026-11-28 for the [delivery order](prd_n.md#delivery-order). Nothing in this PRD is a
Wave 1 deliverable. The supervisor (metrics, classifier route, throttler, blind check) is Wave 2,
observe-only first. Bounded nudging on live routes, calibration and replay are Wave 3. The Wave 1
minimal kernel and Human Inbox must build and pass without any piece below:

- **`[supervision.*]` and decisions/blind caps are rejected in Wave 1.** For `mode = "statechart"`,
  the compiler rejects every `[supervision.*]` table and every `max_decisions_*` /
  `max_blind_check_*` limit ([prd_n1](prd_n1.md)). A Wave 1 `WorkflowRunLease` carries no
  decisions or blind-check caps. Wave 1 runs on the synthetic route with turn limits only. So
  neither open decision below (blind-check model tier, audit sampling) can reach a Wave 1 plan.
- **No Wave 1 dependency on `trusted_metrics`, `/decisions/*`, the throttler, `metrics_rollups`,
  `QuotaLedger` spend, or the `supervision_calibration_log`.** The Wave 1 `[Deterministic
  Workflow]` card uses only metric ids the Wave 1 kernel itself produces.
- **`WorkspaceProbe` is a shared Wave 1 primitive outside N2.** The hardened containerized
  `safe_run` workspace probe (`--network=none`, timeout, pids and memory limits, `:ro` mount,
  per-lane concurrency `1`, returns `HEAD`, tree OID and diff-stat) is needed by the Wave 1
  `deterministic` stage and the [prd_n3](prd_n3.md) gate-post snapshot. It is specified there and in
  [prd_n1](prd_n1.md), not here. This PRD owns only the **lazy scheduling policy** for
  supervision probes (§1) and consumes the primitive.
- **Shared module dependencies.** N2 reuses `oc_broker_http.py`, `ModelCatalog` and `QuotaLedger`
  ([prd_m1](prd_m1.md)), the `oc_hub` / `oc_coord_contract.py` nudge path
  ([prd_m2](prd_m2.md)), the `oc_daemon` registry ([prd_m3](prd_m3.md)), and the production
  `oc_schema` / `oc_store` / `oc_plan` port ([prd_l](prd_l.md)). None of them is on `main` today
  except as spikes; the maintainer selected root package `oc_workflow/` for PRD N on 2026-11-28,
  while shared `prd_l`/`prd_m` module homes remain coordinated under
  [prd_k](prd_k.md#later-runtime-layout).
- **Wave 2 metered `observe_only` restart warning (decided 2026-11-28):** Under the maintainer's
  least-surprise decision in [prd_n1](prd_n1.md#concrete-checkboxes-and-open-decisions), when
  Wave 2 enables an operator-leased metered `observe_only` fleet supervisor that auto-resumes on
  restart, enabling that feature/lease MUST prominently warn the operator that auto-resume can
  start long-running LLM calls incurring cost (bounded by remaining spend caps and unexpired
  `lease_expires_at`, subject to `.coord_degraded` halting first and Wave 2 Gate 1 review).
- **Wave 1 interface reservations** (so Wave 2 needs no migration): the Wave 1
  `human_inbox_items` schema carries a nullable `auto_resolve_guard` and a reserved host-internal
  `source_kind` for supervisor escalations ([prd_n3](prd_n3.md)).

## Design specification

### 1. Host-authoritative metrics plane (`trusted_metrics` vs. `untrusted_claims`)

Maintain a hard namespace boundary inside `oc_daemon` and `$STATE/registry.sqlite`:

1. **`trusted_metrics` (host-observed, feeds deterministic guards, classifiers, and `-o` MCP):**
   - **Broker & LLM Gateway (`oc_broker_http` + `QuotaLedger`):** exact HTTP statuses (`200`, `429`,
     `5xx`), TTFT, SSE byte/token rate, stream stall duration, rolling `5h` / `7d` account quota %,
     `PaidFallbackGrant` burn, `/mcp/*` per-tool latency/error counts, and normalized
     `(tool_name, args_sha256)` repetition counts (detects repeating the same failing tool call
     deterministically).
   - **Coordination Hub (`oc_hub`):** turn dispatch timestamps (`handed_off`), outbox queue depth,
     active `agent_wait` edges, inter-sandbox ping-pong round count, and **`last_transport_frame_at`**
     (recording solely *"the host received a stream frame / `turn_completed` from the worker"* as
     **transport activity only**—never as proof of task progress or self-recovery).
   - **Runtime / Cgroup / Worker Probes (`HostProvider.probe()`):** container CPU time delta, RSS,
     block I/O, worker RTT, available host RAM/disk (distinguishes active local compilation from a
     wedged idle container).
   - **Host-Verified Workspace Velocity (via lazy containerized `safe_run`, Trap T14):** git
     diff-stat delta, commit SHA & tree OID advances, and verified test exit transitions (never
     running host `git` or walking worktrees inside `~/opencode-sandbox`). To prevent
     container-launch thrash, `safe_run` workspace probes run **lazily / on-demand**—triggered only
     when Tier-0 broker/hub/cgroup metrics flag a candidate stall, during pre-action freshness
     checks, before commit-pinned Tier-B Human Inbox verification, or on a slow bounded cadence—with
     per-lane concurrency `1` and a hard execution timeout.
   - **Supervision & Calibration Metrics:** System-1 call count/latency/spend, throttled/coalesced
     trigger count, cap-dropped/delayed check counts, abstention counts, blind-check call
     count/spend, reference-verdict confusion counts (`TP`, `FP`, `TN`, `FN`, `class_mismatch`)
     broken out by explicit sample stratum, precision, inclusion-adjusted miss rate, and nudge
     outcomes.
2. **`untrusted_claims` (agent self-reported progress/notes & worker-supplied `turn_completed`
   content):** rendered only with untrusted provenance badges; **never** allowed to satisfy
   deterministic guards, declare self-recovery, reset stall timers, or auto-resolve escalations
   without corroborating host-verified task progress.

**Storage (`metrics_rollups`, Trap T14):** High-frequency events aggregate in memory inside
`oc_daemon` and flush every `5–10s` into ring-bounded SQLite buckets (`1m` resolution for 24h,
`5m` / `1h` rollups for 30d) to avoid SQLite WAL write amplification.

### 2. Host-internal `/decisions/*` & blind-check broker (`"decisions-typed"` & `"blind-check-typed"` policies)

Run a **dedicated host-internal `oc_daemon`-only supervision broker instance** reusing
`oc_broker_http.py`'s security primitives (`HostVaultMemory`, `BrokerLease`, DNS-pinned IP
validation, `follow_redirects=False`, `OverlapCanaryScanner`, error scrubbing, and `QuotaLedger`
durable pre-flight spend reservations, [prd_m1](prd_m1.md)):

- **Strict UDS isolation (never container-mounted):** This host-internal broker does **not** share
  the container-mounted per-job `HostHttpBrokerServer` UDS listeners (`/run/oc-broker/http.sock`),
  is never mounted into any sandbox or `-o` container, never accepts `ocjob_` or `-o` bearer tokens,
  and is gated exclusively by `WorkflowRunLease` (live checks) or `CalibrationReplayGrant`
  (human-triggered replay).
- **Provider adapters & `ModelCatalog` abstraction:** Model IDs such as `gpt-6-luna` and
  `gemini-decision-1` are illustrative host `ModelCatalog` entries (`capability == "decisions"`)
  rather than hardcoded constants; every adapter validates upstream responses against a strict
  typed schema:
  - `decisions:openai-luna` — OpenAI Decisions API adapter (e.g., `gpt-6-luna`)
  - `decisions:gemini-decision-1` — Google Gemini Decisions API adapter (e.g., `gemini-decision-1`)
  - `decisions:local-rules-v1` — mandatory deterministic offline fixture for CI and air-gapped hosts
- **Closed request construction (two closed body policies):** `"decisions-typed"` serves System-1
  only. `"blind-check-typed"` serves the blind verifier only (below). The two are separate because
  the blind check must emit a tool call, which `"decisions-typed"` forbids. Rubric provenance
  applies to `"decisions-typed"` (the blind check uses the host-static prompt and compiled tool
  schemas), while disclosure, canary-scan and spend rules in this list apply to both.
  - `"decisions-typed"`: `model` must exist in host `ModelCatalog` with
    `capability == "decisions"`.
  - **Rubric provenance & Tier-A outbound binding:** For **live** supervision, `rubric` and `choices`
    come strictly from immutable compiled `workflow_plan.lock.json` (never from untrusted sandbox
    text). For **human-triggered calibration replay** (`workflow_calibration_replay`), `-o` (or the
    operator) first prepares the candidate **locally offline** via pure side-effect-free
    `compile_workflow_plan()` (zero upstream calls) to produce the canonical outbound `rubric`,
    `choices`, and `candidate_rubric_digest = sha256(canonical_rubric_and_choices)` (or selects a
    host-approved immutable variant). **Approval Inbox (Tier A)** displays that exact outbound
    rubric/choices diff and cryptographically binds `candidate_rubric_digest` (and
    `candidate_spec_digest`) into the short-TTL `CalibrationReplayGrant` alongside the pinned
    `/decisions/*` route and model. No free-text `candidate_toml` may be supplied after approval:
    any change to the candidate rubric or choices invalidates the grant and requires fresh Tier-A
    authority before transmission (in addition to `OverlapCanaryScanner` on the exact final
    serialized payload).
  - **Metrics-only default & explicit excerpt disclosure rule (P2 disclosure invariant):**
    External supervision (`/decisions/*` and blind-check upstream calls) defaults strictly to
    **host-allowlisted numeric/enum metrics only** (`excerpt_disclosure = "none"`). Control-char
    stripping, nonce framing, `store: false`, and injection checks do **not** authorize disclosing
    confidential workspace text to a third-party provider. Including any
    `sanitized_last_error_excerpt` (`<= 512` bytes) requires an explicit opt-in
    `[supervision.excerpt_disclosure]` policy in `workflow@1` (gated in Tier-A `Approval Inbox` via
    `workflow_excerpt_disclosure_changed` and bound in `WorkflowRunLease` /
    `CalibrationReplayGrant`) that pins `(source, allowed_routes, permitted_uses = ["live" |
    "replay"])`; redaction, `OverlapCanaryScanner`, and disclosure enforcement run on the **exact
    final serialized payload** immediately before upstream transmission.
  - `"decisions-typed"` enforces zero-output-token single-pass evaluation (`noul` / `choice` /
    `score`), `store: false`, and zero provider-side tools.
  - **`"blind-check-typed"`** (Wave 2): the `model` or `model_profile` must exist in host
    `ModelCatalog` with a tool-calling capability (a separate capability check from
    `"decisions"`). The request carries exactly the 4 closed tool schemas of §4 and no others,
    `tool_choice = required`, `parallel_tool_calls = false`, `store: false`, a small bounded
    `max_output_tokens`, and no free-text output. The adapter accepts **exactly one** tool call and
    nothing else. Zero calls, several calls, an unknown tool, free text or a schema violation is
    malformed and is an abstention. Tool argument enums (`template_id`, `category`, `reason_code`)
    come from the compiled plan, never from sandbox text. Late results re-verify as in §4.
  - `"decisions-typed"` batches a **`noul("classifier_injection_suspected")`** self-defense canary
    into every call (when excerpt disclosure is enabled).
  - Applies `prd_m1`'s durable pre-flight spend reservation (`QuotaLedger`) + durable first-write
    step record before transmission; a crash after possible transmission retains the reservation
    and marks the call **`uncertain`**.
- **Fail-closed error vs. positive injection-canary handling:**
  - Any malformed payload, unknown enum label, timeout, or upstream HTTP error logs a degraded
    metric and counts as an **abstention**, which falls back to the Tier-0 deterministic backstops.
    An abstention is recorded in its own bucket. It is **never** scored as `TN` and **never**
    mapped to `"healthy_progress"`. In the current draft schema, `abstain_default` names only the
    label treated as "no alert" (not a verdict the model gave), pending the Wave 2 Gate 1 split
    into separate `healthy_choice` and abstention fields.
  - A **positive `classifier_injection_suspected` canary does NOT default to `"healthy_progress"`**
    (which would reward suppression attacks): instead, `oc_daemon` logs a high-severity security
    event, strips `sanitized_last_error_excerpt` and re-evaluates strictly on host-verified numeric
    metrics, and on repeated canary hits enqueues a throttled blind check plus a deduplicated
    Tier-B security-anomaly notice.

### 3. Zero-authority System-1 + leading/single-trailing coalesced throttler

**Hard security axiom:** System-1 models have **no direct execution authority**. They can only
record a prediction and submit a trigger to the per-lane throttler.

#### Per-lane coalesced throttler state machine (window `T = throttle_period_s`, e.g., `300s`)

```text
State: IDLE
  On System-1 alert #1 at t0 (frozen MetricSnapshot S1):
    -> Record System-1 prediction (snapshot_id=S1)
    -> Immediately dispatch Blind Real-Model Check(S1, origin="triggered_leading")
    -> Transition to THROTTLED(window_end = t0 + T, trailing_queued = false, suppressed_count = 0)

State: THROTTLED(window_end, trailing_queued, suppressed_count)
  On System-1 alerts #2..#N arriving before window_end:
    -> Do NOT dispatch immediately; do NOT queue additional System-1 runs for the boundary
    -> Set trailing_queued = true, suppressed_count += 1
    -> Record (S_suppressed_first, S_suppressed_last) in workflow_step_log for analytics

  At t == window_end:
    If trailing_queued == true:
      -> Capture fresh point-in-time snapshot S_now
      -> Dispatch ONE Blind Real-Model Check(S_now, origin="triggered_trailing")
         (bypasses System-1 classifier; represents coalesced alerts #2..#N)
      -> Transition to THROTTLED(window_end = t + T, trailing_queued = false, suppressed_count = 0)
         (alerts during Period 2 stay blocked but may set trailing_queued = true for Period 3)
    Else:
      -> Transition to IDLE
```

- **Fleet-wide outer cap + non-starvable audit floor (Trap T3):** Pair per-lane throttlers with a
  fleet-wide concurrency and hourly rate cap (`fleet_max_concurrent_checks`,
  `fleet_max_checks_per_hour`, round-robin across lanes) **plus** a dedicated non-starvable
  reserved audit slice (`fleet_audit_checks_per_hour`, e.g., `>= 25%` of the fleet hourly budget)
  so synchronized alerts from compromised sandboxes cannot starve scheduled unalerted `FN` audits
  on other active lanes.

### 4. Blind real-model verification, freshness guard & `TP / FP / TN / FN` confusion matrix

To eliminate confirmation bias / LLM sycophancy *and* defeat System-1 suppression prompt-injection
attacks:

- **Stateless, tool-restricted, blind context (Trap T2):** The real-model health check runs in a
  dedicated single-turn host-brokered context (never full `-o` with spawn/config tools). It
  receives **only** a generic *"Routine Lane Health Check"* prompt + the frozen `MetricSnapshot`
  (allowlisted host metrics only by default; any opted-in excerpt obeys the exact same
  `[supervision.excerpt_disclosure]` source/route/use policy, final-payload `OverlapCanaryScanner`
  scan, and 128-bit random-nonce `<oc-untrusted-data nonce="...">` breakout-escaped framing)—with
  **no indication** whether System-1 alerted or a routine schedule fired. Every call follows
  `prd_m1`'s durable pre-flight spend reservation + first-write record (retaining reservation and
  marking `uncertain` on crash after possible transmission), and any late tool result MUST
  re-verify active `WorkflowRunLease`, `(sandbox_addr, incarnation_id)`, lane ownership, and
  absence of human `InputLease` before acting.
- **Closed 4-tool surface:**
  1. `health_record_ok()`
  2. `health_nudge_lane(template_id)` *(closed enum of host-static templates only)*
  3. `health_escalate_human(category)` *(creates/updates deduplicated Tier-B Inbox item using static
     host summary + host metrics)*
  4. `health_wake_orchestrator(reason_code)` *(delivers a compact Host-Verified Incident Dossier to
     `-o` containing strictly host-verified numeric/enum metrics and closed `reason_code` in the
     trusted envelope; any optional untrusted excerpt is wrapped in 128-bit random-nonce
     `<oc-untrusted-data nonce="...">` framing)*
- **Dual execution paths:**
  1. **Triggered checks** (leading `S1` or trailing `S_now` from throttler).
  2. **Scheduled unalerted active-lane audits** (periodic timer on active lanes where System-1 did
     not alert; System-1 scores `S_audit` right before the blind check so every audit yields an
     exact paired `(system1_verdict, real_model_action)` record).

| Run Origin | System-1 Verdict | Blind Real-Model Tool Call | Confusion Outcome | Live Side Effect |
|---|---|---|---|---|
| Triggered Leading (`S1`) | Alert (`class X`) | Matching tool (`class X`) | `TP` | Execute *(if freshness guard passes)* |
| Triggered Leading (`S1`) | Alert (`class X`) | Different action tool (`class Y`) | `class_mismatch` (Action-Verified) | Execute `Y` *(if freshness guard passes)* |
| Triggered Leading (`S1`) | Alert (`class X`) | `health_record_ok` | `FP` (False Alert) | None |
| Triggered Trailing (`S_now`) | *(Bypassed — coalesced burst)* | Any tool | **Excluded from System-1 `TP/FP`** *(unless shadow-scored on `S_now`)* | Execute if action tool *(if freshness guard passes)* |
| Scheduled Audit (`S_audit`) | No Alert | `health_record_ok` | `TN` | None |
| Scheduled Audit (`S_audit`) | No Alert | Any action tool (`class Y`) | `FN` (Missed Alert) | **Execute `Y` directly from real-model alert** *(if freshness guard passes)* |

- **Point-in-time scoring vs. corroborated-progress freshness guard (Trap T4 & T5):**
  - `TP / FP` is always scored as agreement with the blind model's **reference verdict** (not
    assumed infallible ground truth) against the **exact frozen snapshot `S1`** System-1 evaluated.
    Because `triggered_trailing` evaluates fresh `S_now` without re-running System-1, it is kept in
    its own stratum and excluded from System-1 `TP/FP` metrics (unless System-1 also shadow-scores
    `S_now` without gating dispatch).
  - Before dispatching any nudge or Human Inbox escalation, `oc_daemon` runs a deterministic
    **freshness guard** that evaluates
    `suppress_if(progress_since_snapshot OR InputLease)`. The action is **suppressed** only when
    **independent, host-verified, task-bound progress** occurred since `S1` (new commit SHA or tree
    OID / diff-hash delta via lazy `safe_run`, verified test/check exit transition, host-observed
    broker/PR state transition, or verified workflow state advance), or an active human
    `InputLease` exists. In the table above, "if freshness guard passes" means no such progress
    and no lease: the action then executes. A worker-supplied `stream_event` or synthetic
    `turn_completed` frame with **no corroborating host-verified progress** records transport
    activity only—it **never** suppresses a verified action, resets an incident, or auto-resolves
    an escalation!
  - **Probe failure fails closed to visibility.** If the lazy `safe_run` probe times out or is
    unavailable, the guard cannot prove progress, so the action is neither silently suppressed nor
    silently executed as a nudge: it degrades to a deduplicated advisory Tier-B notice. The exact
    cap and escalation class for gameable workspace progress are an open Gate 1 item below.
- **Host-verified progress-hash reset (Trap T5):** Stall timers, per-incident nudge counts, and
  escalation auto-resolve reset **only** on independent host-verified task progress—never on agent
  chat text (`"Got it, continuing!"`) or uncorroborated `turn_completed` frames.
- **Sleep/suspend detection (Trap T6):** `oc_daemon` compares wall-clock vs. monotonic elapsed time
  (`wall_delta - monotonic_delta > 30s`). On host wake, supervision pauses for
  `wake_grace_after_host_sleep_s` (`120s`), re-probes worker/SSH liveness first, and excludes host
  sleep from stall/dwell metrics.
- **Correlated fleet-outage coalescing (Trap T8):** Tier 0 detects correlated failures across lanes
  sharing `(provider_route, remote_worker, error_class)` and emits **one** fleet-scoped Tier-B
  Human Inbox card instead of N per-lane escalations.

### 5. Human-triggered calibration and replay loop (Trap T12)

Paired verification records persist in `$STATE/registry.sqlite` (`supervision_calibration_log`,
bounded ring buffer, e.g., 30 days) with explicit `(run_id, target_addr, target_incarnation_id,
sample_stratum, inclusion_status)` metadata:

**Metrics navigation (target design, not production availability):** Add **Metrics** after
**Browser** in the existing current-view selector, with **Overview**, **System-1** and
**Workflow** views. Overview shows authorized host activity, usage, worker health, errors and
spend. System-1 provides the inspection and tuning path below. Workflow browses actual existing
run-bound surfaces by project and workflow, with a contextual return to the originating run.
Keep **Surface catalog** under design examples: a specimen is not a surface published by a real
run. Preserve host versus orchestrator provenance, run-specific read permissions and the limited
overlay navigation defined in [N3](prd_n3.md); changing views grants no additional access.

1. **Dashboard telemetry (reference verdicts + cap/abstention accounting):** The workflow's
   `[Host-generated]` card shows live raw counts against the blind model's **reference
   verdict** (`TP`, `FP`, `TN`, `FN`, `class_mismatch`) separated by **explicit sample stratum**
   (`triggered_leading`, `triggered_trailing`, `scheduled_audit_uniform`,
   `scheduled_audit_near_threshold`), alongside **actual inclusion rates, cap-dropped/delayed
   trigger counts, and abstention counts** (never assuming 100% triggered sampling when fleet caps
   drop or delay checks), precision (`TP / (TP + FP)`), inclusion-adjusted miss rate, and System-1
   vs. blind-check spend.
2. **Non-blocking drift alert:** Once `N >= min_calibration_samples` (default `10`) within the
   relevant stratum, if `FP_rate > fp_drift_warn_threshold` (`0.25`) or
   `FN_24h >= fn_drift_warn_count_24h` (`2`), `oc_daemon` posts a deduplicated **Tier-B Human
   Inbox** item: *"Classifier drift on `builtin/firstmate-supervisor` — [Request Calibration Replay
   in Approval Inbox]"*.
3. **Two-step Tier-A-gated calibration & tuning (zero Tier-B grant authority; rubric-bound replay):**
   Workflows never self-modify, and **Tier B has zero authority to mint paid replay grants**.
   Candidate preparation happens **locally offline first** (zero upstream calls): `-o` reads
   authorized samples via `calibration_examples_query` and prepares a candidate via pure
   `compile_workflow_plan()` (or selects a host-approved named variant) to derive the exact
   canonical outbound `rubric`, `choices`, and `candidate_rubric_digest` / `candidate_spec_digest`.
   Submitting a replay request (via the Tier-B button, `-o` proposal, or operator CLI) **only
   creates a Tier-A `oc_controller` proposal** for a short-TTL **`CalibrationReplayGrant`**:
   - Before issuing the grant, **Approval Inbox (Tier A)** explicitly displays the exact outbound
     candidate `rubric` & `choices` (with diff against the active rubric) and cryptographically
     binds `(requesting_principal, run_id, workflow_id, candidate_spec_digest,
     candidate_rubric_digest, authorized_sample_scope, approved_decisions_route, approved_model,
     excerpt_disclosure_policy, max_replay_samples, max_replay_calls, max_replay_spend_usd,
     expires_at)` with pre-flight reservation in `QuotaLedger`. **A later Tier-A approval of a
     config edit cannot retroactively authorize an earlier paid replay, and `-o` cannot supply
     unapproved free-text `candidate_toml` after grant issuance—any change to the candidate rubric
     or choices requires a fresh Tier-A grant before transmission.**
   - **Per-record authorization:** Every `calibration_examples_query(run_id, outcomes, strata,
     limit)` and `workflow_calibration_replay(grant_id, run_id, candidate_spec_digest, sample_ids)`
     call authorizes **every individual record, `sample_id`, and aggregate input** against the
     current caller, `run_id` ownership, caller's live `SubtreeBudget`, and target `(sandbox_addr,
     incarnation_id)` (never authorizing by `workflow_id` alone; cross-run or out-of-subtree
     `sample_ids` fail closed and unauthorized rows are excluded from aggregates).
   - `workflow_calibration_replay` loads the pinned candidate artifact for `candidate_spec_digest`,
     verifies that its compiled outbound `rubric` and `choices` match the grant's exact
     `candidate_rubric_digest` byte-for-byte, enforces exact route/model/disclosure pinning to the
     `CalibrationReplayGrant`, runs `OverlapCanaryScanner` on the exact final serialized payload
     before any upstream call, and returns a stratified **before vs. after reference-verdict
     scorecard** (including abstentions and cap-drop notes).
   - `-o` then submits `config_propose_revision(kind="workflow" | "sandbox-type", ...)` -> a
     **separate Tier-A `Approval Inbox`** grant displaying both `security_delta` (including
     `workflow_rubric_or_predicate_changed`, `workflow_template_changed`, and
     `workflow_excerpt_disclosure_changed`) and the stratified replay scorecard.
4. **System-1 inspection and `/btw` tuning surface (Wave 2/3, visual layout with
   [Dashboard design](prd_m3a1.md)):** Keep System-1 strictly non-authoritative under §2–4; an
   inspection view or conversation adds no execution authority. Select project, supervisor,
   revision, run, period and sample group. Show alert/no-alert predictions against the blind
   model's intervention/healthy **reference verdicts**, not assumed ground truth. Show
   `TP / FP / TN / FN`, class mismatches, recent audited examples and trends alongside sampling
   coverage, actual inclusion rates, delays, dropped checks, abstentions and comparative cost.
   Keep triggered leading, triggered trailing, uniform and near-threshold groups separate;
   display labels map to the existing runtime strata (`triggered_leading`, `triggered_trailing`,
   `uniform_scheduled`, `near_threshold`). Preserve §4's trailing/shadow-score exclusions.
   The `scheduled_audit_*` names in §5.1 describe the design's groups, not a claim that those
   spellings are current runtime wire values. Reconcile that contract at implementation review;
   this documentation change does not rename persisted strata or authorize a migration.

   **Rate labels and denominators:** The current
   [calibration read model](../../oc_workflow/calibration.py) calls `FP / (TP + FP)` `fp_rate`.
   Label it **False share among alerts**, including in drift notices; it is not the Type I
   false-positive rate. The inspection labels are:

   | Measure | Denominator and formula |
   | --- | --- |
   | False share among alerts | Predicted alerts: `FP / (TP + FP)` |
   | Precision | Predicted alerts: `TP / (TP + FP)` |
   | Type I false-positive rate | Healthy reference verdicts: `FP / (FP + TN)` |
   | Type II false-negative rate | Intervention reference verdicts: `FN / (FN + TP)` |
   | Recall | Intervention reference verdicts: `TP / (TP + FN)` |

   Use eligible paired records from the selected scope and compatible revision, period and
   sampling population; show each numerator, denominator and exclusions. Do not pool triggered
   alerts with selectively sampled unalerted audits to manufacture Type I/II rates or recall.
   A zero/missing denominator, incompatible groups or unavailable inputs yields **Unavailable**
   with a reason. Keep abstentions, unpaired trailing checks and class mismatches visible in
   their own categories. Inclusion-adjusted estimates such as `FN_hat` and `fn_hat_rate` are
   labelled separately with their sampling basis; the existing uniform-audit miss estimate is
   not the Type II denominator above. Distinguish measured cost, estimates and spend limits.

   **Read-only configuration and contextual discussion:** Show the effective prompt/rubric,
   source and revision, available signals and supplied weights, input metrics, output
   wording/class choices and trigger mapping. Missing settings remain explicitly unavailable;
   do not invent weights, enable unsupported weight controls or offer a custom metric editor.
   **Discuss with orchestrator** opens a scoped `/btw` side thread carrying the selected
   authorized evidence and configuration context, rather than an unrelated delivery example.
   Show the proposed classifier diff as a candidate. The conversation does not mutate the
   active revision or authorize paid calls. Follow §5.3's exact protected replay proposal,
   before/after scorecard and **separate** protected revision approval, including security
   changes. Rejection retains the candidate for editing; changed samples, scope, rubric or
   revision make the corresponding proposal stale and require the applicable fresh approval.

   **Contract and data gaps remain visible:** The current read model provides per-record
   authorized run/stratum queries, counts, precision, false share among alerts and uniform-audit
   adjusted estimates. It does not by itself establish the dashboard's project/supervisor/
   revision/period selectors, compatible Type I/II populations, trend/cost joins or `/btw`
   navigation. Track those UI/read-contract additions through the existing implementation
   gates; show unavailable data rather than treating omitted or unauthorized records as zero.
   Any clearly labelled synthetic supervisor demonstration stays separate from real fleet data.

### 6. Clean-room `firstmate` pattern extraction matrix

| `kunchenguid/firstmate` Primitive | Disposition | Native `oc-sandbox` Realization |
|---|---|---|
| `fm-classify-lib.sh` (incremental cursor folds, `absorb_class`, presentation-marker dedup) | **Port pattern (clean-room)** | Tier-0 SQLite `seq` cursor classifier fed strictly by host-observed broker/hub/cgroup/`safe_run` signals |
| `fm-inbox.sh` (`note --request-id`, `reply`, `receipts`, `ready`, `status`, `ask`) + `fm-captain-hold.sh` | **Port pattern (clean-room)** | Tier-B `human_inbox_items` SQLite store + MCP tools ([prd_n3](prd_n3.md)) |
| `fm-supervise-daemon.sh` + `fm-secondmate-nudge-lib.sh` (presence-gated cooldown escalation ladder) | **Port pattern (clean-room)** | Zero-authority System-1 + coalesced throttler + blind real-model verifier + `InputLease` deferral |
| `fm-bearings-snapshot.sh` (compact TOON fleet snapshot) & `fm-lane-vitals-lib.sh` | **Port pattern (clean-room)** | `fleet_bearings_snapshot(format="toon")` MCP tool for `-o` + `lane_health_matrix` widget |
| Ship vs. Scout task shapes & `AGENTS.md` triage playbooks | **Port pattern (curated skills)** | `ship_lane` / `scout_lane` workflow stages + `:ro` compiled `orchestrator_skill` |
| `bin/backends/*.sh`, `treehouse`, `crew_worktree_written_since`, worker-written `status.log`, `secondmate` remote homes, `no-mistakes` host git proxy | **Explicitly rejected** | Violate `AGENTS.md` host-git/worktree ban, `prd_i1` shell-less `-o`, `prd_l1` zero-secrets-in-sandbox, and `prd_i2a` remote worker isolation |

---

## Concrete checkboxes and open decisions

Wave tags follow the [delivery order](prd_n.md#delivery-order). Nothing here is Wave 1
([boundary](#wave-1--n2-boundary)).

Wave 2 (observe-only supervisor first):

- [ ] **(Wave 2)** Implement in-memory host metrics aggregator + `metrics_rollups` SQLite ring buffer
      (`oc_broker_http` `/llm/*` & `/mcp/*` tap, `oc_hub`, `QuotaLedger`, cgroup/SSH probes, and
      the shared `WorkspaceProbe` diff velocity on the lazy schedule of §1).
- [ ] **(Wave 2)** Add the `"decisions-typed"` body policy and
      `/decisions/<provider>/v1/evaluate` (`gpt-6-luna`, `gemini-decision-1`, offline
      `local-rules-v1`) to `oc_broker_http.py` with `QuotaLedger` pre-flight reservations and
      injection canary support, on the host-internal supervision broker.
- [ ] **(Wave 2)** Add the `"blind-check-typed"` closed body policy: `model` / `model_profile`
      with a tool-calling capability check in `ModelCatalog`, exactly the 4 closed tool schemas,
      `tool_choice = required`, `parallel_tool_calls = false`, exactly one tool call accepted,
      no free text, argument enums from the compiled plan, `store: false`, bounded
      `max_output_tokens`.
- [ ] **(Wave 2)** Implement per-lane leading+single-trailing coalesced throttler + fleet-wide
      outer cap + sleep/wake gap detector + correlated-fault coalescer.
- [ ] **(Wave 2)** Implement the stateless, 4-tool blind real-model verifier (metrics-only
      default + explicit opt-in excerpt disclosure policy + final-payload `OverlapCanaryScanner`),
      the `suppress_if(progress_since_snapshot OR InputLease)` freshness guard, and scheduled
      active-lane audits with stratum/inclusion-rate/cap-drop/abstention accounting (persisting
      paired audit rows in `supervision_calibration_log` and rollup counters in `metrics_rollups`).
- [ ] **(Wave 2)** Author `builtin/firstmate-supervisor.toml` (observe-only first) and its `:ro`
      `orchestrator_skill`.

Wave 3 (live nudging, calibration and replay; Gate 1 design in [WAVE3A_GATE1_WALKTHROUGH.md](spikes/n/WAVE3A_GATE1_WALKTHROUGH.md)):

- [ ] **(Wave 3)** Bounded nudging on live routes through the `health_nudge_lane` tool (and
      `orchestrator_signal` incident-dossier wakes through `health_wake_orchestrator`).
  - [x] Schema, controller, hub coordination, durable caps/grace, canary-scanned IncidentDossier
        (control-char stripping, tag neutralization, length clamping, and `OverlapCanaryScanner`),
        `HubWorkflowCoordinationAdapter`, local-first revocation wiring into `revoke_lease`,
        `revoke_pending_proposal`, and `WorkflowEngine.revoke_run_in_tx` (engine and lease-port
        paths only; restart paths remain part of the open daemon-wiring item below), and
        unit/integration suites *(branch `prd-n-wave3a`)*.
  - [ ] Live daemon process wiring: grant `workflow:<run_id>` hub edges at run startup and
        construct `ObserveOnlySupervisor.configure_wave3_live_actions(...)` with live
        `HubWorkflowCoordinationAdapter` and `OrchestratorSubtreeAuthorizerPort` before enabling
        live nudging/wakes in production.
- [x] **(Wave 3)** Calibration drift alerts (`FP`, `FN`, and uniform-stratum `FN_hat`),
      per-record `calibration_examples_query`, the System-1 stratified counts, false share among
      alerts, inclusion-adjusted miss estimates and rubric/signal/trigger inspection read model
      (UI view + `/btw` orchestrator fork stay with
      the dashboard lane), and the rubric-digest-bound `CalibrationReplayGrant`-gated
      `workflow_calibration_replay` with per-record authorization and controller-verified approval
      minting *(branch `prd-n-wave3a`; excerpt control uses control-char stripping, tag
      neutralization, length clamping, and `OverlapCanaryScanner` rather than regex secret
      redaction)*.
- [x] **Decided by the operator on 2026-12-01: Option A + explicit role-named coupled `(route_id, reasoning_effort)` route pools** (dedicated model tier for the blind real-model health check, Trap T2). `workflow@1` uses explicit role-named `route_pool` slots (`health_watch_system1`, `health_verifier`, and Wave 2B per-stage / subagent pools) where every candidate entry couples `(route_id, reasoning_effort, max_reasoning_effort)` (for example `Luna <= max` <-> `Terra <= medium` <-> `Sol <= low`), validated against `ModelCatalog`, pinned in `workflow_plan_digest`, displayed on the single Tier-A `WorkflowRunLease` card, and host-clamped on every call. Supervision pools (`health_watch_system1` and `health_verifier`) are strictly host-selected (`host_auto_fallback` via `QuotaLedger` headroom, never `-o`-chosen); `orchestrator_pick_from_pool` is reserved for Wave 2B stages and subagent presets. See [WAVE2A_GATE1_WALKTHROUGH.md](spikes/n/WAVE2A_GATE1_WALKTHROUGH.md).
  - **Option A (Chosen):** Allow `workflow@1` (`[supervision.blind_check].route_pool`) to
    pin a dedicated lightweight reasoning model/profile pool in `ModelCatalog` (separate from
    the heavy `-o` orchestrator model), while reserving full `-o` wakes strictly for escalations.
    - *Pros:* Keeps frequent scheduled unalerted audits (e.g., every 10–15 min per active lane)
      inexpensive and fast while maintaining strong tool-calling and prompt-injection resistance.
    - *Cons:* One extra `ModelCatalog` profile tier to configure/validate.
    - *Effort:* ~0.5 days (~1–1.5 days with coupled `(route_id, reasoning_effort)` pools).
  - **Option B (Not chosen):** Always run blind checks on the same frontier model configured for `-o`.
    - *Pros:* Zero extra profile configuration; highest possible judgment accuracy.
    - *Cons:* Higher token/quota burn on scheduled unalerted audits, forcing sparser audit intervals
      and slower `FN` detection.
    - *Effort:* ~0 days extra.
- [x] **Decided by the operator on 2026-12-02: Option A (Choice 4: uniform active-lane audits every 900 s by default, plus a separate `near_threshold` stratum capped at 25% of the audit budget; detailed in [WAVE2A_GATE1_WALKTHROUGH.md](spikes/n/WAVE2A_GATE1_WALKTHROUGH.md)).** Operator's words: *"Yes on Choice 4, but it should be a configurable, same with the distance for 'near_threshold' should be configurable, defaults are fine for now."*
  - [ ] Implementation requirement: make `scheduled_audit_interval_s` (default `900`) and the `near_threshold` alert-threshold distance configurable in the workflow/supervision config with validated ranges.
  - **Option A (Chosen):** Periodic active-lane audit (`scheduled_audit_interval_s` configurable,
    default `900`, uniform across active lanes with dynamic interval widening under
    `fleet_audit_checks_per_hour` and actual inclusion-rate, cap-drop, and abstention accounting)
    plus tagged `near_threshold` audits (configurable alert-threshold distance, capped at `<= 25%`
    of audit budget and kept in a separate `audit_stratum` so they do not mix with the
    uniform-stratum miss-rate metric).
    - *Pros:* Clean uniform-stratum reference-verdict miss-rate estimate AND faster discovery of
      borderline FNs.
    - *Cons:* Slightly more SQLite schema fields (`audit_stratum`, inclusion-rate columns).
    - *Effort:* ~0.5 days.
  - **Option B (Not chosen):** Fixed periodic active-lane audit only (no near-threshold stratum).
    - *Pros:* Simplest possible math and implementation.
    - *Cons:* Takes longer to collect borderline `FN` calibration examples.
    - *Effort:* ~0.25 days.

### Wave 2 Gate 1 follow-ups

Raised by the N0 reciprocal review on 2026-11-28. Each is addressed in
[WAVE2A_GATE1_WALKTHROUGH.md](spikes/n/WAVE2A_GATE1_WALKTHROUGH.md) for Wave 2A Gate 1 review
before any Wave 2A supervisor code is implemented. None blocks Wave 1.

- [x] **Spoofable workspace progress.** *(Implemented in PR #251: `oc_workflow/metrics.py`, `oc_workflow/supervisor.py`.)* A looping agent can fake workspace-derived deltas with
      trivial commits or diff churn, which would suppress supervision (Trap T5). Any
      workspace-derived delta is agent-controlled: workspace progress may at most defer nudges up
      to a per-incident cap before forced escalation (and settle the escalation class when the cap
      trips), while suppressing `health_escalate_human` or [prd_n3](prd_n3.md) auto-resolve
      requires host-run test transitions or broker/PR/workflow transitions.
- [x] **Compiled `choice_class` map.** *(Implemented in PR #251: `oc_workflow/supervision_schema.py`, `oc_workflow/supervision_policy.py`.)* `[supervision.system1]` needs a closed, digest-pinned map
      from each System-1 label to an action class (`none` / `check` / `escalate`), and a map from
      each blind tool to a class, so `TP` / `FP` / `class_mismatch` scoring is defined. Separate
      the `healthy_choice` label from `abstain_default`, so abstention is never scored as healthy.
      The spike currently treats any label other than `abstain_default` as an alert.
- [x] **`observe_only` tool scope and blind-check advisory fallback.** *(Implemented in PR #251: `oc_workflow/ports.py`, `oc_workflow/supervision_policy.py`, `oc_workflow/supervisor.py`, `oc_workflow/controller_adapter.py`.)* State which of the 4 tools
      each `autonomy` value enables: `observe_only` allows `health_record_ok` and an advisory
      Tier-B `health_escalate_human` only, `nudge_bounded` adds `health_nudge_lane`, and
      `orchestrator_signal` adds `health_wake_orchestrator`. An `observe_only` supervisor that
      spends on System-1 or the blind check needs an operator Tier-A lease and is never
      auto-admitted ([prd_n1](prd_n1.md)). When a nudge or wake is not allowed, the blind check
      falls back to an advisory Tier-B notice.
- [x] **Tier-0 stall rules and the System-1 invocation gate.** *(Implemented in PR #251: `oc_workflow/supervisor.py`, `oc_workflow/metrics.py`.)* Define the model-free ruleset the
      Tier-0 backstop applies (for example `stall_seconds > hard_stall_s` or
      `consecutive_errors >= k` raises a deduplicated Tier-B advisory), so coverage survives an
      abstention or exhausted decisions/blind spend. Define when a tick invokes System-1 (only on
      an ambiguous Tier-0 signal, not on every tick), bounded by `max_decisions_calls_per_hour`.
- [x] **Audit ceiling against reverse starvation.** *(Implemented in PR #251: `oc_workflow/throttler.py`.)* A cadence of `scheduled_audit_interval_s`
      across N active lanes needs `N * 3600 / interval` audits an hour, which exceeds
      `fleet_audit_checks_per_hour` once N is large, so the "uniform" stratum stops being uniform.
      Either sample uniformly over (lane, time) within the floor, or widen the interval to
      `max(interval, N * 3600 / floor)`, and cap audits so they cannot starve triggered checks
      either. Record the actual inclusion rate in both cases.
- [ ] **Tier-A display of System-1 parameters.** *(Host-side digest compilation, anti-forgery `display_summary` rendering, `oc_controller.py` structural/hash binding, and attended CLI `OperatorDisplayConfirmation` verification are complete on branch `prd-n-wave2b`, replacing raw `abstain_default` with `healthy_choice` + built-in `abstain_policy=fail_closed_abstain`. Rendering the 26-key supervision card in the SvelteKit Approval Inbox remains open pending the coordinated `oc.dashboard@1` contract update with the dashboard lane.)* The Approval Inbox shows `decision_type`,
      `healthy_choice` / `abstain_policy=fail_closed_abstain`, the `choice_class` map and the canary setting alongside the outbound
      rubric and choices, and `candidate_rubric_digest` (or `candidate_spec_digest` with both
      verified at replay) covers them, together with the framing template and
      `max_output_tokens`.
- [x] **`survives_restart` semantics.** *(Implemented in PR #251: `oc_workflow/supervision_schema.py`, `oc_workflow/restart.py`, `oc_workflow/supervisor.py`.)* The supervisor example in [prd_n1](prd_n1.md) sets
      `survives_restart = true`. Under the restart decision, every run that is not `$0`
      effect-allowlisted `observe_only` pauses until an operator approval. State what the flag
      means, or remove it.
- [x] **Schema naming.** *(Implemented in PR #251: `oc_workflow/supervision_schema.py`, `oc_workflow/supervision_policy.py`.)* Pick one location for the disclosure policy (the scalar
      `[supervision.system1].excerpt_disclosure` or the `[supervision.excerpt_disclosure]` table),
      and define the route-id grammar shared by `allowed_routes` and `model_profile`. State whether
      the injection canary is sent when `excerpt_disclosure = "none"`.

### Wave 2B open items

Tracked from [WAVE2B_GATE1_WALKTHROUGH.md](spikes/n/WAVE2B_GATE1_WALKTHROUGH.md) for the Wave 2B implementation PR (implemented on branch `prd-n-wave2b`):

- [x] **Production `oc_controller.py` supervision covered bodies & `ControllerWorkflowLeasePort` wiring:** admit `semantics_version = "wave2-supervision-v1"` in `workflow_run_lease` (26-key schema with anti-forgery `display_summary` structural check) and `workflow_resume_batch` (18-key supervision entry), enforce `_WAVE1_ALLOWED_EFFECTS` inside `oc_controller.py`, and wire all three `ControllerWorkflowLeasePort` admission entry points + reconcile + batched Tier-A resume.
- [x] **1-token-per-byte worst-case per-call spend reserve & overage audit:** reserve `max(1, estimated_unit_cost_microusd, worst_case_dispatch_cost)` from exact serialized request bytes at dispatch, enforce compiled worst-case cap floors, and audit upstream token overages.
- [x] **Budget exhaustion vs. quota-ledger outage, dismissal respect & auto-recovery:** separate `budget_exhausted` and `ledger_unavailable` notices/audits, respect operator dismissal while latched, and auto-resolve + clear latch on recovery.
- [x] **Production `human_input_lease_checker` enforcement:** add `ObserveOnlySupervisor.for_production(...)` rejecting `human_input_lease_checker=None`.
- [x] **Supervision observability, headroom parity & upsert hygiene:** emit one-time `supervision_lane_out_of_scope` audit rows, align restart vs. dispatch headroom via compiled `min_*_unit_cost_microusd`, preserve `item_revision` on unchanged Tier-B upserts, update drop-dedupe state strictly post-commit, and return distinct inbox-cap-dropped actions on dropped blind-check escalations.
