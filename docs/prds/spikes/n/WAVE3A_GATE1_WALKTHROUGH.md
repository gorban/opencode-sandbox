# PRD N Wave 3A — Gate 1 Design & Security Walkthrough

- **Parent PRDs:** [prd_n.md](../../prd_n.md), [prd_n1.md](../../prd_n1.md), [prd_n2.md](../../prd_n2.md), [prd_n3.md](../../prd_n3.md)
- **Preceding Waves on `main`:** Wave 1A (`#118`), Wave 1B (`#126`), Wave 1C (`#215`), Wave 1D (`#242`), Wave 2A (`#251`), Wave 2B (`#263`), Wave 2C (`#269`, `dae1c5ee`)
- **Purpose:** Pre-implementation Gate 1 pseudocode walkthrough, schema/controller contracts, trust boundaries, failure/recovery paths, and Gate 2 verification plan for **PRD N Wave 3A** (live bounded nudging, orchestrator incident-dossier wakes, `FP` / `FN` / Horvitz-Thompson `FN_hat` drift alerts, per-record `calibration_examples_query`, and Tier-A `CalibrationReplayGrant`-gated `workflow_calibration_replay`).
- **Rule:** Review and clear Gate 1 (independent security and general reviews) before writing Wave 3A production code.

---

## 1. Scope & Untouched Seams

### 1.1 Wave 3A deliverables

1. **Coordinated `oc_hub` / `oc_coord_contract` / `oc_registry` / projection extensions (`docs/prds/spikes/m/`):**
   - `docs/prds/spikes/m/oc_address.py`: add `"nudge"` and `"incident_dossier"` to closed `VALID_MSG_KINDS`.
   - `docs/prds/spikes/m/oc_coord_contract.py`: add `CoordRole.WORKFLOW = "workflow"` mapped in `ROLE_TO_TRUST_CLASS` to `TrustClass.SYSTEM_ALERT`, `ProvenanceBadge.WORKFLOW = "Workflow"`, `WORKFLOW_MSG_KINDS = frozenset({"nudge", "incident_dossier"})`, role-bound `validate_role_msg_kind(src_role, msg_kind)` (`CoordRole.WORKFLOW` may send **only** `WORKFLOW_MSG_KINDS` and never `"cancel"` or `"prompt"`; no non-`WORKFLOW` role may send `WORKFLOW_MSG_KINDS`), `CoordPrincipal` invariants for `CoordRole.WORKFLOW` (`sandbox_addr is None`, `incarnation_id is None`, `canonical_sender == f"workflow:{self.actor_id}"`), and display-only `format_workflow_provenance_badge(workflow_id)` returning `"[Workflow: <workflow_id>]"`.
   - `docs/prds/spikes/m/oc_registry.py`: derive dispatch receipt badges from `(trust_class, src_role)` so `(TrustClass.SYSTEM_ALERT, CoordRole.WORKFLOW)` stamps `ProvenanceBadge.WORKFLOW` (distinct from `"Sandbox-Local / Unverified"`), tighten `_validate_envelope_for_send` to exact equality `envelope.trust_class is ROLE_TO_TRUST_CLASS[envelope.src_role]` plus `validate_role_msg_kind(envelope.src_role, envelope.msg_kind)`, keep the enum value `ProvenanceBadge.WORKFLOW.value` in the receipt `badge` column, and record `workflow_id` separately.
   - `docs/prds/spikes/m/oc_hub.py`: support authenticated `CoordRole.WORKFLOW` callers (`canonical_sender = f"workflow:{run_id}"`, `trust_class = TrustClass.SYSTEM_ALERT`) dispatching over fenced `RoutingEdge`s via `oc_hub.send()` (`thread_id = "main"` default), enforcing `validate_role_msg_kind` and edge-level `allowed_msg_kinds`.
   - `docs/prds/spikes/m/projection/oc_projection.py` and `docs/prds/spikes/m/projection/oc_projection_decode.py`: register `ProvenanceBadge.WORKFLOW.value` in `_HOST_BADGES` with authority rank `0` (strictly below `ORCHESTRATOR` and `OPERATOR`) and `untrusted = True`, verifying receipts against `(TrustClass.SYSTEM_ALERT, CoordRole.WORKFLOW)` so genuine workflow nudges are visually and cryptographically distinguishable from lane-injected `"Sandbox-Local / Unverified"` text.
2. **Supervision schema & policy v3 (`semantics_version = "wave3-supervision-v1"` in `oc_workflow/supervision_schema.py`, `oc_workflow/supervision_policy.py`):**
   - Preserve `wave2-supervision-v1` and existing `builtin/firstmate-supervisor` (`autonomy = "observe_only"`, including its closed blind-check `allowed_template_ids` / `allowed_reason_codes` enums) 100% unchanged.
   - Admit `autonomy = "nudge_bounded"` and `autonomy = "orchestrator_signal"` under `semantics_version = "wave3-supervision-v1"`.
   - Add validated printable-ASCII `[templates]` host-static nudge templates (zero `{...}` interpolation, no leading `[`, no `<oc-`/`</oc-`, digest-pinned in `templates_digest`, triggering `workflow_template_changed` on diff), bounded nudge/wake `[limits]` (including `max_nudges_per_incident` and `max_human_lease_suspend_s`), mandatory `defer_nudge_during_human_lease = true`, `human_lease_release_grace_s`, `allowed_orchestrator_signals`, `orchestrator_target` binding for `orchestrator_signal`, separate `"orchestrator_wake"` excerpt disclosure permission, and `[supervision.calibration]` drift thresholds.
3. **Live `nudge_bounded` & `orchestrator_signal` supervision actions (`oc_workflow/supervision_actions.py`, `oc_workflow/supervisor.py`, `oc_workflow/ports.py`, `oc_workflow/store.py`, `oc_workflow/restart.py`):**
   - Live `health_nudge_lane(template_id)` via `WorkflowNudgePort` with a concrete `HubWorkflowCoordinationAdapter` backed by `oc_hub.send()` (principal-derived `CoordRole.WORKFLOW` / `TrustClass.SYSTEM_ALERT` / `ProvenanceBadge.WORKFLOW` — never caller-supplied on the port request), mandatory corroborated-progress freshness guard (`suppress_if(progress_since_snapshot OR InputLease)`, workspace deferral cap, probe-failure Tier-B degradation), three-state `HumanLeaseCheckResult` (`active` / `inactive` / `unavailable`) with durable monotonic `CLOCK_BOOTTIME` + `boot_id` release grace and continuous-suspension ceiling, in-TX revocation + `grant_generation` + dual-clock verification, post-reserve human-lease & revocation re-check, durable first-write SQLite nudge reservation (`supervision_nudge_events` with `boot_id`, hourly/interval caps counted per `sandbox_addr`, incident caps keyed by host `compute_incident_id`), and synchronous local revocation fencing (local edge/outbox cancel first, then durable revocation/tombstone, closing admission and raising Tier-B `incomplete_revocation` on any failure).
   - Live `health_wake_orchestrator(reason_code)` via `OrchestratorSignalPort` (also hub-backed) bound to a lease-pinned `orchestrator_target` (`orchestrator_addr`, `orchestrator_incarnation_id`), verifying live recipient incarnation and target lane membership in that orchestrator's live `SubtreeBudget` at dispatch (falling back to Tier-B notice on mismatch), running the corroborated-progress freshness guard, honoring both active human `InputLease` and release grace, checking `_canary_suppressed_incarnations`, delivering a bounded `IncidentDossier` (`<= 8192` bytes, strictly host-verified numeric/enum trusted envelope, optional excerpt gated strictly by `"orchestrator_wake" in permitted_uses`, control/bidi-stripped, opening + closing `<oc-untrusted-data>` tag neutralized with nonce collision regeneration, scanned by final-payload `OverlapCanaryScanner` with `dossier_sha256` over the exact final post-scan bytes), and durable first-write wake reservation (`supervision_orchestrator_wakes` with `boot_id`).
   - Strict restart pause for all non-`observe_only` runs (`lease_reconfirm_required`, never auto-resumed; `auto_resume_metered_observe_only = false` enforced at compile, admission, and restart), wired with `oc_workflow/restart.py` remaining-cap accounting (`max_total_nudges_per_run`, `max_total_orchestrator_wakes_per_run`, `max_decisions_spend_microusd`, `max_blind_check_spend_microusd`).
4. **Calibration drift alerts, per-record `calibration_examples_query`, and Tier-A `CalibrationReplayGrant` replay (`oc_workflow/calibration.py`, `oc_workflow/store.py`, `oc_workflow/controller_adapter.py`, `oc_controller.py`, `oc_workflow/restart.py`):**
   - Deterministic `FP` (on `triggered_leading`) and `FN` / Horvitz-Thompson inclusion-weighted `FN_hat` & `FN_hat_rate` (on `uniform_scheduled`, strictly isolating `near_threshold`) drift detection with durable SQLite cooldown emitting deduplicated Tier-B `classifier_drift_alert` advisories (`lane_paused = 0`, zero grant authority).
   - Hash-verified frozen snapshot payload storage (`snapshot_payload_json` matching `snapshot_sha256`) plus hash-verified raw redacted replay excerpt (`replay_excerpt_json` + `replay_excerpt_sha256`) on `supervision_calibration_log` (failing closed on pre-Wave-3A `NULL` snapshots).
   - Host-derived `CalibrationCallerContext`, per-record authorized `calibration_examples_query` (canary-scanning any returned excerpt under the run's disclosure policy), and read-only stratified calibration inspection scorecard (`compute_calibration_scorecard`) enforcing `(caller, run_id, SubtreeBudget, target_incarnation)` on every row and aggregate input.
   - Offline-first candidate compilation (`prepare_calibration_replay_candidate`, zero upstream calls) persisted to host-trusted `calibration_replay_candidates`, paired with a new Tier-A `oc_controller.py` typed kind `calibration_replay_grant` (`semantics_version = "wave3-calibration-replay-v1"`, single-use enforced in BOTH `oc_controller.py` and SQLite, short TTL `<= 3600s` clock-verified at both submission and approval, `display_summary_sha256` + controller-recomputed `candidate_rubric_digest` from exact covered `outbound_rubric_params`, proposer identity/role binding, full 5-key `excerpt_disclosure` bounded by the active run's lease policy, and exact `authorized_sample_scope` binding).
   - `execute_calibration_replay` enforcing per-record authorization on every `sample_id`, non-revoked run status, `caller_role == grant.owner_role`, exact byte-for-byte `candidate_rubric_digest` & `replay_excerpt_sha256` verification, route/model/disclosure re-verification, explicit zero-oracle request construction, Wave 2A `_maybe_recheck_metrics_only` anti-suppression parity, `OverlapCanaryScanner` on exact final serialized bytes (even when `mode == "none"`), `max_replay_calls` and `spend_used` (`completed` settled + `in_flight`/`uncertain` worst-case reserved) enforcement, `try/finally` terminal cleanup, and startup `reconcile_interrupted_replay_grants(...)` crash recovery in `oc_workflow/restart.py`.

### 1.2 Explicit non-goals & untouched seams

- **Untouched seams:** `oc-sandbox`, `oc-bridge.py`, `oc_claude/`, `oc_openai/`, `oc_google/`, `oc_providers/`, `oc_orchestrator/`, and `apps/dashboard/` are not modified in Wave 3A. (Coordinated spike M changes are strictly limited to the five files in §1.1 item 1 and their tests.)
- **SvelteKit UI views & `/btw` fork UI (deferred):** Dashboard Approval Inbox rendering for `wave3-supervision-v1` / `calibration_replay_grant`, Calibration Inspection charts, and `/btw` orchestrator fork controls stay with the coordinated `apps/dashboard/` UI workstream; Wave 3A provides the complete host-side read models (including full untruncated template and candidate rubric read models keyed by digest), anti-forgery `display_summary` builders, and controller contracts.
- **Opt-in `durable_auto_resume` for non-`observe_only` runs (deferred):** Remains `(decision needed)` in [prd_n1.md](../../prd_n1.md); rejected fail-closed if supplied in Wave 3A.
- **End-to-end `<1s` revocation across live remote transports (target):** Wave 3A proves synchronous local revocation fencing and queued outbox cancellation; `<1s` wall-clock latency across live remote transports remains a separate qualification target per [prd_n.md](../../prd_n.md) and [prd_m2.md](../../prd_m2.md).
- **Wave 2C live engine merge-dispatch backlog (separate from Wave 3A):** Open Wave 2C Gate 2 parallel-merge hardening follow-ups are tracked as a blocking sub-checkbox under live `WorkflowEngine` statechart-v2 dispatch-loop integration in [prd_n1.md](../../prd_n1.md) and are outside Wave 3A supervision scope.

---

## 2. Coordinated `oc_hub` / `oc_coord_contract` / `oc_registry` / Projection Extensions

1. **`docs/prds/spikes/m/oc_address.py`:**
   - Extend `VALID_MSG_KINDS` with `"nudge"` and `"incident_dossier"`.
2. **`docs/prds/spikes/m/oc_coord_contract.py`:**
   ```python
   class CoordRole(str, Enum):
       OPERATOR = "operator"
       ORCHESTRATOR = "orchestrator"
       JOB = "job"
       EXTERNAL_PEER = "external_peer"
       WORKFLOW = "workflow"

   class ProvenanceBadge(str, Enum):
       OPERATOR = "Operator"
       ORCHESTRATOR = "Orchestrator -o"
       PEER = "Peer"
       TUI_INPUT = "TUI Input · In-Sandbox"
       SANDBOX_LOCAL_UNVERIFIED = "Sandbox-Local / Unverified"
       WORKFLOW = "Workflow"

   ROLE_TO_TRUST_CLASS[CoordRole.WORKFLOW] = TrustClass.SYSTEM_ALERT
   WORKFLOW_MSG_KINDS: frozenset[str] = frozenset({"nudge", "incident_dossier"})
   # Hard invariant: WORKFLOW_MSG_KINDS.isdisjoint(CONTROL_PRIORITY_KINDS)

   def validate_role_msg_kind(src_role: CoordRole, msg_kind: str) -> str:
       kind = validate_msg_kind(msg_kind)
       if src_role is CoordRole.WORKFLOW:
           if kind not in WORKFLOW_MSG_KINDS:
               raise CoordPolicyError(f"workflow role may send only workflow msg_kinds: {kind!r}")
       elif kind in WORKFLOW_MSG_KINDS:
           raise CoordPolicyError(f"role {src_role.value!r} may not send workflow msg_kind: {kind!r}")
       return kind
   ```
   - `CoordPrincipal` invariants for `CoordRole.WORKFLOW`:
     - `sandbox_addr is None` and `incarnation_id is None` (enforced in `CoordPrincipal.__post_init__`),
     - `actor_id` validated via `validate_opaque_token`,
     - `canonical_sender` returns `f"workflow:{self.actor_id}"`.
   - `format_workflow_provenance_badge(workflow_id: str) -> str`: validates `^(?:builtin|user)/[a-z0-9][a-z0-9-]{0,63}$` (`re.ASCII`, zero control/bidi chars) and returns display label `f"[Workflow: {workflow_id}]"`. Never stored in the enum-typed receipt `badge` column.
3. **`docs/prds/spikes/m/oc_registry.py`:**
   - Derive receipt badge from `(trust_class, src_role)` via `_resolve_dispatch_badge(trust_class, src_role)`: `(TrustClass.SYSTEM_ALERT, CoordRole.WORKFLOW) -> ProvenanceBadge.WORKFLOW`. Keep `ProvenanceBadge.WORKFLOW.value` (`"Workflow"`) in the receipt `badge` column so `consume_dispatch_receipt` (`ProvenanceBadge(row["badge"])`) validates cleanly, and keep `workflow_id` in its own metadata column.
   - Replace the rank check in `_validate_envelope_for_send` with exact role-to-class equality (`if envelope.trust_class is not ROLE_TO_TRUST_CLASS[envelope.src_role]: raise CoordPolicyError("trust_class_mismatch_for_role")`) AND enforce `validate_role_msg_kind(envelope.src_role, envelope.msg_kind)`. This eliminates the `_TRUST_RANK` tie between `UNTRUSTED_PEER_DATA` and `SYSTEM_ALERT`, blocks `JOB`/`EXTERNAL_PEER`/`ORCHESTRATOR` from sending `SYSTEM_ALERT` or `"nudge"`/`"incident_dossier"`, and blocks `WORKFLOW` from ever sending `"cancel"` or `"prompt"`.
4. **`docs/prds/spikes/m/oc_hub.py` & `HubWorkflowCoordinationAdapter`:**
   - Every live nudge and orchestrator incident-dossier wake flows through `oc_hub.send()` over a fenced `RoutingEdge` (`src_actor = f"workflow:{run_id}"`, `allowed_msg_kinds = ("nudge",)` or `("incident_dossier",)`, explicit `dst_thread_id`, default `"main"`).
   - `WorkflowNudgeRequest` and `OrchestratorWakeRequest` carry **no** caller-supplied `src_role`, `trust_class`, or `provenance_badge`; `HubWorkflowCoordinationAdapter` derives all three exclusively from the authenticated host `CoordPrincipal(role=CoordRole.WORKFLOW, actor_id=run_id)` and `workflow_id`.
5. **`docs/prds/spikes/m/projection/oc_projection.py` & `oc_projection_decode.py`:**
   - Add `ProvenanceBadge.WORKFLOW.value` (`"Workflow"`) to `_HOST_BADGES` (NOT `_TRUSTED_BADGES`) with `_BADGE_AUTHORITY_RANK[ProvenanceBadge.WORKFLOW.value] = 0` (matching `_TRUST_AUTHORITY_RANK[TrustClass.SYSTEM_ALERT.value] = 0`, strictly below `ORCHESTRATOR = 2` and `OPERATOR = 3`, `untrusted = True`).
   - `_verify_host_stream_provenance` verifies the write-ahead receipt `(badge == "Workflow", trust_class == "SYSTEM_ALERT", src_role == "workflow")` so real workflow nudges project as verified `"Workflow"` while lane-injected text without a matching receipt remains `"Sandbox-Local / Unverified"`.

---

## 3. Supervision Schema v3 (`wave3-supervision-v1`) & Security Delta

### 3.1 Strict Autonomy Matrix & Fail-Closed Compilation

| Autonomy | `semantics_version` | Allowed Blind Actions | Auto-Admissible (`-o`)? | Restart Behavior |
|---|---|---|---|---|
| `observe_only` | `wave2-supervision-v1` | `health_record_ok`, `health_escalate_human` | Only when `$0` offline + no excerpts + `launched_targets` | Auto-resume if `$0` offline (or opted-in metered warning) after `.coord_degraded` clears |
| `nudge_bounded` | `wave3-supervision-v1` | Above + `health_nudge_lane` | **Never** (requires `Role.OPERATOR` Tier-A `WorkflowRunLease`) | **Always pauses** (`lease_reconfirm_required`) for batched Tier-A resume |
| `orchestrator_signal` | `wave3-supervision-v1` | Above + `health_wake_orchestrator` (+ `health_nudge_lane` only if `max_total_nudges_per_run > 0`) | **Never** (requires `Role.OPERATOR` Tier-A `WorkflowRunLease`) | **Always pauses** (`lease_reconfirm_required`) for batched Tier-A resume |

### 3.2 Closed TOML Additions & Hard Invariants

1. **`[templates]` (host-static printable-ASCII nudge templates):**
   - Keys: `^[a-z][a-z0-9_]{0,63}$` (ASCII), max `16` templates.
   - Values: non-empty `str`, `1..1024` bytes, **strictly printable ASCII `0x20..0x7E`** (no non-ASCII, no control/newline/tab/bidi characters), **forbidding `{` and `}`** (zero interpolation), **forbidding leading `[`** (prevents `[Operator] ...` or `[Workflow: ...]` prefix spoofing), and **forbidding case-insensitive substrings `<oc-` and `</oc-`** (prevents framing-tag confusion).
   - Coupling invariant (preserving 100% Wave 2A backward compatibility with `builtin/firstmate-supervisor`):
     - `observe_only`: `[templates]` MUST be omitted/empty. Closed `allowed_template_ids` and `allowed_reason_codes` enums in `[supervision.blind_check]` remain allowed (as used by `builtin_supervisor.py` so the blind-check tool schema stays blind while `observe_only` downgrades those tools to Tier-B advisories).
     - `nudge_bounded`: `max_total_nudges_per_run >= 1`, `allowed_template_ids` non-empty, and `set(templates.keys()) == set(allowed_template_ids)` (exact bijection).
     - `orchestrator_signal`: if `max_total_nudges_per_run > 0`, same exact bijection; if `max_total_nudges_per_run == 0`, `[templates]` must be empty (closed `allowed_template_ids` may remain for blind-check schema blindness and downgrades to Tier-B advisory).
   - Digest & full-text approval binding: `templates_digest = domain_sha256("oc-workflow:supervision-templates:v1:", canonical_json_str(sorted_templates_dict))`. Folded into `supervision_policy_digest` and `workflow_plan_digest`. The Tier-A Approval Inbox card renders the **complete** static template text from a host-trusted read model (`get_templates_read_model(plan)`) whose computed digest equals `templates_digest` (never approving template text blind by opaque hash alone).
   - Security delta: `compute_supervision_security_delta(old_plan, new_plan)` emits `"workflow_template_changed"` on `templates_digest` change, `"workflow_rubric_or_predicate_changed"` on `rubric_digest` change, and `"workflow_excerpt_disclosure_changed"` on any change to `[supervision.excerpt_disclosure]` (including `"orchestrator_wake"` in `permitted_uses`).

2. **Nudge, Human-Lease & Orchestrator Wake `[limits]` (strict `int` / `bool`, never `bool` as `int`):**
   - `max_nudges_per_target_per_hour`: `0` when nudging disabled; `1..12` when enabled.
   - `min_nudge_interval_s`: `0` when nudging disabled; `60..3600` when enabled.
   - `max_total_nudges_per_run`: `0` when nudging disabled; `1..200` when enabled.
   - `max_nudges_per_incident`: `0` when nudging disabled; `1..6` (default `3`) when enabled.
   - `defer_nudge_during_human_lease`: must be `True` when nudging enabled (Wave 3A fails closed if `False` — Trap T9).
   - `human_lease_release_grace_s`: `0` for `observe_only`; `30..600` (default `60`) for `nudge_bounded` and `orchestrator_signal`.
   - `max_human_lease_suspend_s`: `300..14400` (default `3600`) — ceiling on continuous per-lane human-lease suspension before raising a deduplicated Tier-B visibility advisory (`human_lease_prolonged_suspend`).
   - `max_orchestrator_wakes_per_hour`: `0` when `autonomy != "orchestrator_signal"`; `1..30` when enabled.
   - `max_total_orchestrator_wakes_per_run`: `0` when `autonomy != "orchestrator_signal"`; `1..100` when enabled.
   - `min_orchestrator_wake_interval_s`: `0` when `autonomy != "orchestrator_signal"`; `60..3600` when enabled.

3. **`[supervision.orchestrator_signals]` & `orchestrator_target` binding:**
   - Closed signal vocabulary:
     `VALID_ORCHESTRATOR_SIGNALS = frozenset({"wake_lane_stalled", "wake_broker_fault", "wake_workspace_churn", "wake_canary_security", "wake_classifier_drift"})`.
   - When `autonomy == "orchestrator_signal"`:
     - `allowed_orchestrator_signals` is a non-empty sorted subset of `VALID_ORCHESTRATOR_SIGNALS`, and `blind_check.allowed_reason_codes` must be a non-empty subset of `allowed_orchestrator_signals`.
     - Run parameters (`supervision_run_parameters@1`) and the Tier-A `WorkflowRunLease` MUST bind an explicit `orchestrator_target = {"orchestrator_addr": <validated orchestrator address>, "orchestrator_incarnation_id": <validated opaque incarnation id>}` naming the single authorized orchestrator recipient.
   - When `autonomy != "orchestrator_signal"`: `allowed_orchestrator_signals` must be `[]` and `orchestrator_target` must be `None`.

4. **Excerpt disclosure (`ExcerptUse`):**
   - `VALID_EXCERPT_USES = frozenset({"live", "replay", "orchestrator_wake"})`.
   - `"live"` authorizes decisions/blind-check routes listed in `allowed_routes` ONLY.
   - `"orchestrator_wake"` is an explicit opt-in switch (default off) required to include an optional nonce-framed excerpt in an `IncidentDossier` sent to the bound `orchestrator_target`.
   - `"replay"` authorizes capturing a hash-bound redacted raw excerpt on calibration rows and replaying it under an equal-or-narrower `CalibrationReplayGrant`.

5. **`[supervision.calibration]` (optional table, safe defaults):**
   - `min_calibration_samples`: strict int `5..500` (default `10`).
   - `fp_drift_warn_threshold`: finite float `0.05 <= x <= 0.95` (default `0.25`).
   - `fn_drift_warn_count_24h`: strict int `1..50` (default `2`) — early-warning raw count threshold (fires even when `N_uniform < min_calibration_samples`, see §5.1).
   - `fn_hat_rate_warn_threshold`: finite float `0.05 <= x <= 0.95` (default `0.20`) — threshold on Horvitz-Thompson inclusion-weighted miss rate once `N_uniform >= min_calibration_samples`.
   - `fn_hat_warn_count_24h`: finite float `1.0 <= x <= 100.0` (default `4.0`) — threshold on Horvitz-Thompson inclusion-adjusted 24h missed-alert count once `N_uniform >= min_calibration_samples`.
   - `drift_alert_cooldown_s`: strict int `300..86400` (default `3600`).

6. **Restart & Deprecated Flags:**
   - For `autonomy in {"nudge_bounded", "orchestrator_signal"}`: `[restart].auto_resume_metered_observe_only` MUST be `False`; any unknown key (including `durable_auto_resume`) is rejected fail-closed (`WorkflowSchemaError`).

---

## 4. Live `nudge_bounded` & `orchestrator_signal` Runtime Flow

### 4.1 Additive STRICT SQLite Tables, Registration & Retention (`oc_workflow/store.py`)

All five new STRICT tables are registered in `WORKFLOW_STRICT_TABLES` (`oc_workflow/store.py`) and created additively (`CREATE TABLE IF NOT EXISTS ... STRICT`) to preserve full backward compatibility with Wave 1/2 databases:

1. **`supervision_calibration_log` additive columns (idempotent `ALTER TABLE` on existing DBs):**
   - `snapshot_payload_json TEXT` — canonical JSON of strictly allowlisted host numeric/enum fields from `TrustedLaneMetrics.to_canonical_metrics_dict()` (verified to hash to `snapshot_sha256` before replay; legacy pre-Wave-3A rows with `NULL` fail closed with `WorkflowPolicyError("REPLAY_SNAPSHOT_PAYLOAD_MISSING")` at both proposal and replay).
   - `replay_excerpt_json TEXT` — nullable canonical JSON `{"source": ..., "text": ...}` storing strictly raw redacted source text (never pre-framed `<oc-untrusted-data>` XML), populated **only** when `[supervision.excerpt_disclosure]` had `mode == "error_excerpt"` AND `"replay" in permitted_uses` at capture time.
   - `replay_excerpt_sha256 TEXT` — nullable 64-hex SHA-256 of canonical `replay_excerpt_json` (`CHECK ((replay_excerpt_json IS NULL) = (replay_excerpt_sha256 IS NULL))`), verified in constant time before any replay or query disclosure.
2. **`supervision_nudge_events` (STRICT):**
   - `nudge_id TEXT PRIMARY KEY`, `run_id TEXT NOT NULL REFERENCES workflow_runs(run_id)`, `workflow_id TEXT NOT NULL`, `lane_key TEXT NOT NULL`, `sandbox_addr TEXT NOT NULL`, `incarnation_id TEXT NOT NULL`, `incident_id TEXT NOT NULL`, `template_id TEXT NOT NULL`, `thread_id TEXT NOT NULL`, `status TEXT NOT NULL CHECK (status IN ('reserved', 'sent', 'failed', 'uncertain', 'cancelled_before_send'))`, `grant_generation INTEGER NOT NULL`, `boot_id TEXT NOT NULL`, `created_at_us INTEGER NOT NULL`, `created_boot_us INTEGER NOT NULL`, `error_code TEXT`.
   - Indexed on `(run_id, created_at_us)` and `(run_id, sandbox_addr, boot_id, created_boot_us)`.
   - **Cap-window boot-safety rule:** Hourly (`max_nudges_per_target_per_hour`) and interval (`min_nudge_interval_s`) caps are counted per **`sandbox_addr`** (never reset when a lane restarts with a new `incarnation_id`). Rows with `boot_id == current_boot_id` compare elapsed monotonic `now_boot_us - created_boot_us`; rows from a prior `boot_id` fall back conservatively to `max(0, now_wall_us - created_at_us)` wall-clock elapsed time.
   - **Incident key definition:** `incident_id = compute_incident_id(run_id, lane_key, last_class_a_progress_digest)` (from `oc_workflow/supervisor.py`). An incident begins on the first stalled check after a verified Class A progress state and resets **only** when independent host-verified Class A progress advances `last_class_a_progress_digest`.
   - **Retention:** Bounded to at most `2000` rows per run (preserving all rows within the trailing 24h cap window).
3. **`supervision_orchestrator_wakes` (STRICT):**
   - `wake_id TEXT PRIMARY KEY`, `run_id TEXT NOT NULL REFERENCES workflow_runs(run_id)`, `workflow_id TEXT NOT NULL`, `recipient_orchestrator_addr TEXT NOT NULL`, `recipient_orchestrator_incarnation_id TEXT NOT NULL`, `reason_code TEXT NOT NULL`, `lane_key TEXT NOT NULL`, `sandbox_addr TEXT NOT NULL`, `incarnation_id TEXT NOT NULL`, `snapshot_id TEXT NOT NULL`, `snapshot_sha256 TEXT NOT NULL`, `dossier_sha256 TEXT NOT NULL`, `excerpt_included INTEGER NOT NULL CHECK (excerpt_included IN (0, 1))`, `thread_id TEXT NOT NULL`, `status TEXT NOT NULL CHECK (status IN ('reserved', 'sent', 'failed', 'uncertain', 'cancelled_before_send'))`, `grant_generation INTEGER NOT NULL`, `boot_id TEXT NOT NULL`, `created_at_us INTEGER NOT NULL`, `created_boot_us INTEGER NOT NULL`, `error_code TEXT`.
   - Indexed on `(run_id, created_at_us)` and `(run_id, boot_id, created_boot_us)`. Retention: max `2000` rows per run (preserving trailing 24h cap window).
4. **`calibration_replay_candidates` (STRICT):**
   - `candidate_spec_digest TEXT NOT NULL`, `candidate_rubric_digest TEXT NOT NULL`, `workflow_id TEXT NOT NULL`, `compiled_candidate_json TEXT NOT NULL`, `created_by TEXT NOT NULL`, `created_at_us INTEGER NOT NULL`, `PRIMARY KEY (candidate_spec_digest, candidate_rubric_digest)`.
   - Retention: prune unreferenced rows older than 30 days beyond `256` total cached candidates (never pruning any candidate referenced by an `active` or `executing` grant).
5. **`calibration_replay_grants` (STRICT):**
   - `grant_id TEXT PRIMARY KEY`, `controller_request_id TEXT NOT NULL UNIQUE`, `grant_generation INTEGER NOT NULL`, `daemon_incarnation TEXT NOT NULL`, `requesting_principal TEXT NOT NULL`, `owner_role TEXT NOT NULL CHECK (owner_role IN ('operator', 'orchestrator'))`, `run_id TEXT NOT NULL REFERENCES workflow_runs(run_id)`, `workflow_id TEXT NOT NULL`, `active_spec_digest TEXT NOT NULL`, `active_rubric_digest TEXT NOT NULL`, `candidate_spec_digest TEXT NOT NULL`, `candidate_rubric_digest TEXT NOT NULL`, `sample_set_digest TEXT NOT NULL`, `approved_sample_ids_json TEXT NOT NULL`, `approved_decisions_route TEXT NOT NULL`, `approved_model_effort TEXT NOT NULL`, `route_kind TEXT NOT NULL CHECK (route_kind IN ('synthetic', 'live'))`, `excerpt_disclosure_json TEXT NOT NULL`, `max_replay_samples INTEGER NOT NULL`, `max_replay_calls INTEGER NOT NULL`, `max_replay_spend_microusd INTEGER NOT NULL`, `expires_at_ms INTEGER NOT NULL`, `expires_at_boot_us INTEGER NOT NULL`, `status TEXT NOT NULL CHECK (status IN ('active', 'executing', 'completed', 'revoked', 'expired'))`, `created_at_us INTEGER NOT NULL`, `completed_at_us INTEGER`.
6. **`calibration_replay_calls` (STRICT):**
   - `call_id TEXT PRIMARY KEY`, `grant_id TEXT NOT NULL REFERENCES calibration_replay_grants(grant_id)`, `sample_id TEXT NOT NULL`, `call_phase TEXT NOT NULL CHECK (call_phase IN ('primary', 'metrics_only_recheck'))`, `route_id TEXT NOT NULL`, `reasoning_effort TEXT NOT NULL`, `reservation_id TEXT`, `reserved_microusd INTEGER NOT NULL`, `settled_microusd INTEGER NOT NULL`, `status TEXT NOT NULL CHECK (status IN ('in_flight', 'completed', 'abstain', 'uncertain', 'canary_blocked'))`, `candidate_verdict_kind TEXT`, `candidate_label TEXT`, `candidate_class TEXT`, `candidate_confusion_outcome TEXT`, `created_at_us INTEGER NOT NULL`, `UNIQUE (grant_id, sample_id, call_phase)`.

### 4.2 Three-State Human `InputLease` Auto-Suspend, Durable Grace & Suspension Ceiling (Trap T9)

Upgrade `ControllerWorkflowLeasePort` and `oc_workflow/ports.py` with an explicit three-state lease check (never collapsing checker unavailability into `"active"`):

```python
@dataclass(frozen=True, slots=True)
class HumanLeaseCheckResult:
    state: Literal["active", "inactive", "unavailable"]
    last_released_boot_us: int | None = None
    last_released_boot_id: str | None = None
    reason: str | None = None
```

- **Production requirement for `wave3-supervision-v1`:** Non-`observe_only` runs MUST be wired with a controller-backed three-state `check_human_input_lease(sandbox_addr, incarnation_id) -> HumanLeaseCheckResult` returning durable controller-tracked `last_released_boot_us` + `last_released_boot_id` (so a lease taken and released between two ticks — or across a same-boot daemon restart — still gets full release grace). Legacy bool-only checkers are rejected for `wave3-supervision-v1` (`WorkflowPolicyError`).
- **Behavior by state:**
  1. `state == "unavailable"` (including no checker configured or checker exception): **fail closed** — do NOT freeze stall timers silently and do NOT nudge/wake; emit a deduplicated Tier-B advisory `human_lease_check_unavailable` (`severity="high"`).
  2. `state == "active"`:
     - Freeze stall accrual for that lane while tracking `continuous_suspend_started_boot_us[lane]`.
     - If `now_boot_us - continuous_suspend_started_boot_us[lane] >= limits.max_human_lease_suspend_s * 1_000_000`: emit a deduplicated Tier-B visibility advisory `human_lease_prolonged_suspend` (still deferring nudges/wakes so the human is never interrupted, while ensuring a stuck lease never silently disables supervision without notice).
     - Defer nudges (`nudge_deferred_human_lease`) and orchestrator wakes (`wake_deferred_human_lease`) with **zero cap burn**.
  3. `state == "inactive"`:
     - Clear `continuous_suspend_started_boot_us[lane]`.
     - If `last_released_boot_us is not None` and `last_released_boot_id == current_boot_id` and `0 <= (now_boot_us - last_released_boot_us) < limits.human_lease_release_grace_s * 1_000_000`: defer BOTH nudges (`nudge_deferred_human_lease_grace`) AND orchestrator wakes (`wake_deferred_human_lease_grace`) with **zero cap burn** (preventing a 1-hop orchestrator prompt from reaching the human during grace).

### 4.3 Pseudocode: Live `health_nudge_lane(template_id)`

```python
def execute_bounded_nudge(supervisor, snapshot, template_id, *, incident_id, now_wall_us, now_boot_us, current_boot_id):
    # 1. Fail closed on degraded store or inactive/revoked lease
    lease = supervisor._verify_active_run_lease()
    if plan.spec.autonomy not in {"nudge_bounded", "orchestrator_signal"} or plan.spec.limits.max_total_nudges_per_run <= 0:
        return downgrade_to_tier_b_advisory(...)

    # 2. Target scope + pre-reserve three-state Human InputLease + release grace
    if not _lane_in_target_scope(snapshot, effective_scope):
        return ("nudge_refused_out_of_scope", None)
    hl = check_human_lease_three_state(snapshot, now_boot_us, current_boot_id)
    if hl == "unavailable":
        return emit_tier_b_advisory("human_lease_check_unavailable")
    if hl in {"active", "in_grace"}:
        return (f"nudge_deferred_{hl}", None)  # zero cap burn

    # 3. Corroborated-progress freshness guard (Trap T4 & T5) BEFORE reserving or sending!
    #    - Class A corroborated progress since S1 -> suppress cleanly ("nudge_suppressed_progress")
    #    - Class B workspace churn past deferral cap -> escalate to Tier-B human inbox ("escalated_workspace_churn")
    #    - Workspace probe failure / timeout -> degrade fail-closed to Tier-B advisory ("freshness_probe_degraded")
    freshness = supervisor._evaluate_freshness_guard(snapshot, now_wall_us=now_wall_us, now_boot_us=now_boot_us)
    if freshness.decision != "proceed":
        return handle_freshness_non_proceed(freshness)

    # 4. Validate closed host-static printable-ASCII template (never model-authored text)
    if template_id not in plan.spec.blind_check.allowed_template_ids or template_id not in plan.spec.templates:
        return ("nudge_refused_unknown_template", None)
    static_body = plan.spec.templates[template_id]

    # 5. Atomic durable first-write fence + cap check & reservation inside store.write_tx() (BEGIN IMMEDIATE)
    #    - Re-checks workflow_lease_revocations, workflow_runs.status == 'running',
    #      workflow_runs.grant_generation == lease.grant_generation, and dual-clock TTL inside TX!
    #    - Hourly & interval caps counted per sandbox_addr (boot_id-aware monotonic / conservative wall fallback)
    #    - Incident cap counted per host incident_id = compute_incident_id(run_id, lane_key, last_class_a_progress_digest)
    #    - Counts include status IN ('reserved', 'sent', 'uncertain') (excludes 'failed' and 'cancelled_before_send')
    with store.write_tx() as conn:
        assert_run_lease_active_in_tx(conn, run_id, lease.grant_generation, now_wall_us, now_boot_us)
        counts = query_nudge_counts_in_tx(conn, run_id, snapshot.sandbox_addr, incident_id, now_wall_us, now_boot_us, current_boot_id)
        if counts.total_for_run >= limits.max_total_nudges_per_run:
            return escalate_tier_b("nudge_run_cap_reached")
        if counts.addr_last_hour >= limits.max_nudges_per_target_per_hour:
            return escalate_tier_b("nudge_hourly_cap_reached")
        if counts.since_last_addr_us is not None and counts.since_last_addr_us < limits.min_nudge_interval_s * 1_000_000:
            return ("nudge_deferred_min_interval", None)
        if counts.for_incident >= limits.max_nudges_per_incident:
            return escalate_tier_b("nudge_incident_cap_escalated")
        nudge_id = mint_crypto_id("ndg")
        insert_nudge_event_in_tx(conn, nudge_id, ..., status="reserved", boot_id=current_boot_id)
        append_audit_log_in_tx(conn, event_type="supervision_nudge_reserved", ...)

    # 6. Post-reserve re-verification BEFORE port dispatch (closes race while waiting for write lock!)
    #    Re-verify active lease/revocation AND three-state Human InputLease.
    #    If revoked or lease now active/in_grace/unavailable -> mark 'cancelled_before_send' (no cap charge) and abort!
    if not reverify_lease_and_no_human_lease_post_reserve(snapshot, now_boot_us, current_boot_id):
        mark_nudge_status(nudge_id, status="cancelled_before_send", error_code="post_reserve_fenced")
        return ("nudge_cancelled_post_reserve", None)

    # 7. Dispatch via WorkflowNudgePort (backed by oc_hub.send(); adapter derives CoordRole.WORKFLOW,
    #    TrustClass.SYSTEM_ALERT, and ProvenanceBadge.WORKFLOW from the authenticated workflow principal)
    try:
        nudge_port.send_nudge(
            WorkflowNudgeRequest(
                nudge_id=nudge_id,
                run_id=run_id,
                workflow_id=plan.spec.workflow_id,
                target_addr=snapshot.sandbox_addr,
                target_incarnation_id=snapshot.incarnation_id,
                thread_id="main",
                template_id=template_id,
                body=static_body,
                grant_generation=lease.grant_generation,
            )
        )
    except DefiniteNudgeDeliveryFailure as exc:
        mark_nudge_status(nudge_id, status="failed", error_code=exc.code)
        return ("nudge_failed_definite", None)
    except Exception:
        mark_nudge_status(nudge_id, status="uncertain", error_code="transport_uncertain")
        return ("nudge_uncertain", None)

    mark_nudge_status(nudge_id, status="sent")
    return ("nudged_lane", nudge_id)
```

### 4.4 Pseudocode: Live `health_wake_orchestrator(reason_code)`

```python
def execute_orchestrator_wake(supervisor, snapshot, reason_code, *, incident_id, raw_excerpt, now_wall_us, now_boot_us, current_boot_id):
    # 1. Re-verify lease, autonomy == "orchestrator_signal", pinned orchestrator_target, and closed signal allowlist
    lease = supervisor._verify_active_run_lease()
    if plan.spec.autonomy != "orchestrator_signal" or lease.orchestrator_target is None:
        return downgrade_to_tier_b_advisory(...)
    if reason_code not in lease.allowed_orchestrator_signals or reason_code not in plan.spec.blind_check.allowed_reason_codes:
        return downgrade_to_tier_b_advisory("disallowed_orchestrator_signal")

    # 2. Verify target lane in run scope AND verify recipient orchestrator live incarnation + live SubtreeBudget!
    if not _lane_in_target_scope(snapshot, effective_scope):
        return ("wake_refused_out_of_scope", None)
    auth_ok = subtree_authorizer.verify_recipient_and_subtree(
        orchestrator_addr=lease.orchestrator_target.orchestrator_addr,
        orchestrator_incarnation_id=lease.orchestrator_target.orchestrator_incarnation_id,
        sandbox_addr=snapshot.sandbox_addr,
        incarnation_id=snapshot.incarnation_id,
    )
    if not auth_ok:
        return emit_tier_b_advisory("wake_refused_recipient_or_subtree")

    # 3. Three-state Human InputLease guard (honors BOTH active AND release grace!)
    hl = check_human_lease_three_state(snapshot, now_boot_us, current_boot_id)
    if hl == "unavailable":
        return emit_tier_b_advisory("human_lease_check_unavailable")
    if hl in {"active", "in_grace"}:
        return (f"wake_deferred_{hl}", None)

    # 4. Corroborated-progress freshness guard (Trap T4 & T5) BEFORE reserving or sending!
    freshness = supervisor._evaluate_freshness_guard(snapshot, now_wall_us=now_wall_us, now_boot_us=now_boot_us)
    if freshness.decision != "proceed":
        return handle_freshness_non_proceed(freshness)

    # 5. Build compact Host-Verified IncidentDossier (hard total size cap <= 8192 bytes):
    #    - Trusted envelope: strictly host-verified numeric/enum metrics + closed reason_code + recipient target
    #    - Optional excerpt: ONLY if:
    #        (a) excerpt_disclosure.mode == "error_excerpt" AND "orchestrator_wake" in permitted_uses
    #            (NEVER reusing "live"!),
    #        (b) source is allowlisted, AND
    #        (c) (snapshot.lane_key, snapshot.incarnation_id) NOT in self._canary_suppressed_incarnations!
    #    - Sanitization & framing matches frame_untrusted_peer_message: strip control/bidi chars
    #      (_BIDI_AND_CONTROL_RE), neutralize BOTH opening <oc-untrusted-data and closing </oc-untrusted-data
    #      tags (case-insensitive, optional whitespace), regenerate 128-bit nonce if it appears in the body.
    #    - Scan EXACT final serialized dossier JSON bytes with OverlapCanaryScanner (even when mode == "none").
    #      If canary hits -> add (lane_key, incarnation_id) to self._canary_suppressed_incarnations, strip excerpt,
    #      log security audit event, re-serialize metrics-only dossier and re-scan (fail closed if metrics-only hits).
    #    - Compute dossier_sha256 over the exact final post-scan bytes.
    dossier, dossier_bytes, dossier_sha256, excerpt_included = build_and_scan_incident_dossier(...)

    # 6. Atomic durable first-write fence + wake cap reservation in store.write_tx() (BEGIN IMMEDIATE, with boot_id)
    #    Re-checks workflow_lease_revocations, workflow_runs.status == 'running', grant_generation, dual-clock TTL!
    #    Checks max_total_orchestrator_wakes_per_run, max_orchestrator_wakes_per_hour,
    #    min_orchestrator_wake_interval_s (boot_id-aware monotonic / conservative wall fallback).
    #    If capped -> degrade cleanly to deduplicated Tier-B notice ("orchestrator_wake_cap_reached").

    # 7. Post-reserve re-verification BEFORE port dispatch (lease/revocation, recipient/subtree, human lease + grace).
    #    If fenced -> mark 'cancelled_before_send' (no cap charge) and abort!

    # 8. Dispatch via OrchestratorSignalPort (backed by oc_hub.send(); principal-derived CoordRole.WORKFLOW /
    #    TrustClass.SYSTEM_ALERT / ProvenanceBadge.WORKFLOW, msg_kind="incident_dossier", thread_id="main").
    #    Update status to 'sent' / 'failed' / 'uncertain'.
```

### 4.5 Revocation Ordering & Failure Handling (`prd_m2.md` Alignment)

Revoking a `wave3-supervision-v1` run follows `prd_m2.md`'s local-cancel-first ordering:

1. **Immediate in-memory admission/dispatch fence:** Mark the run locally fenced so no new supervisor dispatch can start.
2. **Local edge revocation & pending outbox cancellation FIRST:** Invoke `nudge_port.revoke_run_edges(run_id)` and `orchestrator_signal_port.revoke_run_signals(run_id)`, which revoke active `workflow:<run_id>` `RoutingEdge`s and cancel all pending queued outbox rows for the run. Record any port failure explicitly (`port_revoke_failed = True`).
3. **Durable DB revocation & tombstone persistence:** Execute `revoke_run_in_tx(...)` and persist the revocation tombstone.
4. **Incomplete revocation handling (fail closed):** If **either** port edge/outbox cancellation OR durable revocation/tombstone persistence fails:
   - Keep local admission and dispatch **permanently closed** (latched / `.coord_degraded` on unproved tombstone),
   - Append a tamper-evident `supervision_revocation_incomplete` audit entry, and
   - Emit a high-severity Tier-B `incomplete_revocation` notice so the operator sees the failure immediately rather than silently ignoring a port error.

---

## 5. Calibration Drift Alerts, Per-Record `calibration_examples_query` & Tier-A `CalibrationReplayGrant`

### 5.1 Deterministic `FP`, `FN`, and Horvitz-Thompson `FN_hat` / `FN_hat_rate` Drift Alerts

Evaluated from `supervision_calibration_log` over the rolling 24h window (`now_wall_us - 86_400_000_000`) for `run_id`, with **durable cooldown** enforced against SQLite (`human_inbox_items.updated_at_us` for the drift `dedupe_key` and `workflow_audit_log`, surviving daemon restarts):

1. **`FP` drift (strictly `audit_stratum == "triggered_leading"`):**
   - `tp = count(confusion_outcome == "TP")`, `fp = count(confusion_outcome == "FP")`.
   - Abstentions (`abstained_unscored`), `excluded_trailing`, and `class_mismatch` do **not** enter `N_fp = tp + fp` (reported separately in evidence).
   - Trigger: `N_fp >= cal.min_calibration_samples` AND `(fp / N_fp) > cal.fp_drift_warn_threshold`.
   - Action: emit deduplicated Tier-B `classifier_drift_alert` (`severity="normal"`, `lane_paused=0`, `dedupe_key=f"classifier_drift:fp:{run_id}"`, respecting durable `drift_alert_cooldown_s`).
2. **`FN` and Horvitz-Thompson `FN_hat` / `FN_hat_rate` drift (strictly `audit_stratum == "uniform_scheduled"`):**
   - `near_threshold` rows are **never** pooled into the uniform-stratum estimator (reported separately as `near_threshold_fn_24h`).
   - Scored uniform rows: `S = {row | audit_stratum == "uniform_scheduled" AND confusion_outcome IN ("TN", "FN")}`, `tn = count(TN)`, `fn_24h = count(FN)`, `N_uniform = tn + fn_24h`.
   - For rows with positive inclusion rate $p_i = \text{realized\_inclusion\_rate}_i > 0$, compute exact Horvitz-Thompson inverse-probability weights $w_i = 1 / p_i$ (using `compute_fn_hat(1, p_i)`):
     - Inclusion-adjusted 24h missed-alert count: $\widehat{\text{FN}} = \sum_{i \in \text{FN}, p_i > 0} 1 / p_i$ (`None` if any FN row has $p_i \le 0$ or no scored rows have $p_i > 0$).
     - Inclusion-weighted miss rate: $\widehat{\text{FNR}} = \frac{\sum_{i \in \text{FN}, p_i > 0} 1 / p_i}{\sum_{i \in S, p_i > 0} 1 / p_i}$ (`None` if denominator $\le 0$).
   - Trigger rules (explicit contract):
     - **Early raw-count trigger (intentional fail-loud safety before `min_calibration_samples`):** `fn_24h >= cal.fn_drift_warn_count_24h` fires immediately regardless of `N_uniform`, so early missed alerts are never delayed waiting for 10 audits.
     - **Inclusion-weighted triggers (gated by `N_uniform >= cal.min_calibration_samples`):** (`fn_hat_rate is not None` AND `fn_hat_rate > cal.fn_hat_rate_warn_threshold`) OR (`fn_hat is not None` AND `fn_hat >= cal.fn_hat_warn_count_24h`).
   - Action: emit deduplicated Tier-B `classifier_drift_alert` (`severity="normal"`, `lane_paused=0`, `dedupe_key=f"classifier_drift:fn:{run_id}"`, respecting durable `drift_alert_cooldown_s`), carrying `fn_24h`, `tn`, `fn_hat`, `fn_hat_rate`, `near_threshold_fn_24h`, `abstained_count`, and `cap_dropped_count`.
3. **Zero Tier-B grant authority:** Tier-B drift notices are strictly informational advisories (`lane_paused = 0`). Tier B can never mint a `CalibrationReplayGrant` or call `execute_calibration_replay`.

### 5.2 Host-Derived `CalibrationCallerContext` & Per-Record `calibration_examples_query`

```python
@dataclass(frozen=True, slots=True)
class CalibrationCallerContext:
    caller_role: Literal["operator", "orchestrator"]
    caller_principal: str
    allowed_run_ids: frozenset[str] | None = None
    subtree_targets: frozenset[tuple[str, str]] | None = None
    allow_excerpt_read: bool = False
```

- **Host-only construction invariant:** `CalibrationCallerContext` is constructed **exclusively** by host helper `build_calibration_caller_context(auth_session, store, subtree_registry)` from the authenticated host principal and live `SubtreeBudget` registry — **never** deserialized from untrusted request arguments.
  - Uses the exact existing `workflow_runs` columns (`owner_principal`, `owner_role`, `started_by`, `started_by_role`, plus lease-bound `orchestrator_target_addr`):
    - For an `operator` principal: `allowed_run_ids = None` (all existing runs permitted).
    - For an `orchestrator` principal: `subtree_targets` is populated directly from the live `SubtreeBudget` registry (fail-closed if `None`/unavailable), and `allowed_run_ids` is derived strictly by the host as the set of `run_id`s in `workflow_runs` where `(owner_role == "orchestrator" AND owner_principal == caller_principal)` OR `(orchestrator_target_addr == caller_principal)`.
- **Per-record authorization, canary scanning & zero oracle leakage:**
  - Never authorizes by `workflow_id` alone.
  - Every row in `supervision_calibration_log` is filtered by `(run_id, caller, subtree_targets)` **before** computing pagination cursors, `items`, or any aggregate metric in `compute_calibration_scorecard`. Unauthorized rows are omitted completely and never reflected in totals.
  - Bounded `limit` (`1..50`), deterministic keyset cursor `(created_at_us DESC, sample_id DESC)`, closed filters `outcomes` and `strata`.
  - Stored `replay_excerpt_json` is returned only when `allow_excerpt_read=True`, the run's disclosure policy allows `mode == "error_excerpt"` and `"replay" in permitted_uses`, `sha256(replay_excerpt_json) == replay_excerpt_sha256`, AND `OverlapCanaryScanner` passes on the excerpt (if canary hits -> strip excerpt, log security audit event, return `excerpt=None`); returned excerpts are wrapped in fresh 128-bit nonce `<oc-untrusted-data>` framing (opening + closing tags neutralized).

### 5.3 Offline Candidate Preparation + Tier-A `CalibrationReplayGrant` + `execute_calibration_replay`

1. **Step 1 — Local offline preparation (`prepare_calibration_replay_candidate`, ZERO upstream calls):**
   - Compiles `candidate_toml` locally via pure `compile_supervision_plan(...)` against `ModelCatalog`.
   - Computes `candidate_spec_digest` and `candidate_rubric_digest` covering all 8 outbound System-1 parameters (`decision_type`, `rubric`, `choices`, `healthy_choice`, `choice_class`, `framing_template_id`, `max_output_tokens`, `canary_enabled`).
   - Computes explicit boolean diff flags against `active_plan` (`rubric_changed`, `choices_changed`, `choice_class_changed`, `healthy_choice_changed`, `canary_changed`, `excerpt_disclosure_changed`).
   - Stores immutable canonical compiled candidate JSON in `calibration_replay_candidates` inside `store.write_tx()`.
2. **Step 2 — Tier-A `oc_controller.py` `calibration_replay_grant` proposal & minting:**
   - Rejects proposals against `revoked` runs (`WorkflowPolicyError("REPLAY_RUN_REVOKED")`; allowed on `running`, `paused`, and `completed` runs).
   - **Active-policy excerpt bound:** When `excerpt_disclosure.mode == "error_excerpt"`, checks BOTH the active run's lease-bound disclosure policy (`active_policy`) AND the candidate's policy: `active_policy.mode == "error_excerpt"`, `"replay" in active_policy.permitted_uses`, `candidate.sources <= active_policy.sources`, `candidate.max_bytes <= active_policy.max_bytes`, `approved_decisions_route in active_policy.allowed_routes`, AND `candidate.excerpt_disclosure` is equal or narrower.
   - Verifies per-record authorization on `run_id` and every requested `sample_id` (`1..200`, non-NULL hash-verified `snapshot_payload_json`, and hash-verified `replay_excerpt_json` when present) **up front**.
   - Submits a Tier-A `oc_controller` request (`kind = "calibration_replay_grant"`, `semantics_version = "wave3-calibration-replay-v1"`). `Controller.propose_typed(...)` checks `body["requesting_principal"] == actor.identifier`, `body["owner_role"] == actor.role.value`, and `1 <= expires_at_ms - wall_ms <= 3_600_000` (failing closed if `wall_ms is None`); `Controller.decide(Role.OPERATOR, ...)` re-checks `now_wall_ms < expires_at_ms`.
   - `oc_controller.py` itself recomputes `candidate_rubric_digest` from the covered `outbound_rubric_params` AND verifies `display_summary` + `display_summary_sha256` against the complete outbound parameters and diff flags (zero silent truncation, zero blind hash approval).
3. **Step 3 — `execute_calibration_replay(...)` (single-use in BOTH controller & SQLite, fail-closed, zero-oracle):**
   - Re-verifies `.coord_degraded` clear, `daemon_incarnation` match, run status NOT `'revoked'`, `run.workflow_id == grant.workflow_id`, active unrevoked grant in both `oc_controller` and `calibration_replay_grants`, dual-clock unexpired TTL, `caller.caller_role == grant.owner_role`, `caller.caller_principal == grant.requesting_principal`, `run_id`, and `candidate_spec_digest`.
   - Loads immutable compiled candidate from `calibration_replay_candidates` (NO free-text `candidate_toml` accepted!), asserts constant-time `candidate_rubric_digest` match, AND re-verifies that the loaded candidate's `excerpt_disclosure` still matches `grant.excerpt_disclosure` (all 5 keys), still includes `"replay"` in `permitted_uses`, and still includes `grant.approved_decisions_route` in `allowed_routes` when `mode == "error_excerpt"`.
   - Re-verifies per-record authorization, `snapshot_payload_json IS NOT NULL`, `sha256(snapshot_payload_json) == snapshot_sha256`, and (when present) `sha256(replay_excerpt_json) == replay_excerpt_sha256` on EVERY `sample_id` BEFORE claiming the grant or making any call.
   - Atomically claims single-use grant in **BOTH** `oc_controller` (`consume_calibration_replay_grant(grant_id)`) AND SQLite (`status: 'active' -> 'executing'`).
   - Wrapped in `try/finally` so any unhandled exception marks the grant terminal (`'revoked'`), transitions any dispatched-unsettled call to `'uncertain'`, and releases any un-dispatched reservation.
   - **Call-cap, spend-cap, anti-suppression parity, canary & zero-oracle invariants per sample:**
     - `max_replay_calls`: `== max_replay_samples` when `excerpt_disclosure.mode == "none"`; `== 2 * max_replay_samples` (bounded `<= 400`) when `excerpt_disclosure.mode == "error_excerpt"` to budget for Wave 2A's `_maybe_recheck_metrics_only` anti-suppression second call whenever an excerpt-bearing call returns `action_class == "none"`.
     - Check `calls_made >= grant.max_replay_calls` BEFORE every primary call and before every anti-suppression recheck call!
     - `spend_used` sums `settled_microusd` for `'completed'` rows PLUS `reserved_microusd` (worst case) for `'in_flight'` and `'uncertain'` rows. When `route_kind == "synthetic"`, verify `worst_cost == 0` (matching `max_replay_spend_microusd == 0`).
     - **Zero-oracle request invariant:** Serialized replay request JSON carries **strictly** allowlisted host numeric/enum metrics (plus freshly redacted, `max_bytes`-clamped, 128-bit nonce-framed `<oc-untrusted-data>` excerpt if replay-authorized) and **never** contains `blind_verdict_kind`, `blind_tool`, `blind_class`, `confusion_outcome`, `audit_stratum`, `system1_label`, or `system1_class`.
     - Runs `OverlapCanaryScanner` on exact final serialized bytes (even when `mode == "none"`!) BEFORE reserving spend or calling `decisions_broker`.
     - Reserves 1-token-per-byte worst-case cost in `QuotaLedger` + writes durable `'in_flight'` `calibration_replay_calls` row (`call_phase = 'primary'` or `'metrics_only_recheck'`) BEFORE calling `decisions_broker`.
4. **Step 4 — Startup crash recovery (`reconcile_interrupted_replay_grants` in `oc_workflow/restart.py`):**
   - Run on startup / recovery with `current_daemon_incarnation`:
     - Any `'active'` grant from a prior `daemon_incarnation` (or past `expires_at_ms`) transitions to `'expired'`.
     - Any `'executing'` grant from a prior `daemon_incarnation` transitions to `'revoked'` (preserving single-use so it can never be re-run), and any `'in_flight'` rows in `calibration_replay_calls` transition to `'uncertain'` while retaining their conservative `QuotaLedger` reservations.

---

## 6. `oc_controller.py` Contracts (`wave3-supervision-v1` & `wave3-calibration-replay-v1`)

### 6.1 `workflow_run_lease` for `semantics_version = "wave3-supervision-v1"`

- **Closed 28-key top-level covered body** (all 26 keys of `wave2-supervision-v1` + `orchestrator_wake_caps` + `orchestrator_target`):
  - `semantics_version`: `"wave3-supervision-v1"` (strictly rejects `autonomy == "observe_only"`; `wave2-supervision-v1` strictly rejects `"nudge_lane"` / `"wake_orchestrator"` and non-`observe_only` autonomies).
  - `autonomy`: `"nudge_bounded"` or `"orchestrator_signal"`.
  - `owner_role`: `"operator"`.
  - `supervision_params["auto_resume_metered_observe_only"]`: MUST be `False`.
  - `supervision_digests`: preserves all 4 Wave 2B keys verbatim (`candidate_rubric_digest`, `limits_digest`, `route_pools_digest`, `supervision_policy_digest`) + `templates_digest` (**5 closed 64-hex keys**).
  - `nudge_caps`: closed **6-key** dict (`max_total`, `max_per_target_per_hour`, `min_interval_s`, `max_per_incident`, `defer_during_human_lease`, `human_lease_release_grace_s`; strict ints + strict bool `defer_during_human_lease`, which MUST be `True` when `"nudge_lane"` in `reachable_effects`; count/interval keys all positive iff `"nudge_lane"` in `reachable_effects`, else all `0` while `human_lease_release_grace_s` remains `30..600` for `orchestrator_signal`).
  - `orchestrator_wake_caps`: closed **3-key** dict (`max_total`, `max_per_hour`, `min_interval_s`; all positive iff `"wake_orchestrator"` in `reachable_effects`, else all `0`).
  - `orchestrator_target`: `None` for `nudge_bounded`; closed 2-key dict `{"orchestrator_addr": validated_addr, "orchestrator_incarnation_id": opaque_id}` for `orchestrator_signal`.
  - `allowed_orchestrator_signals`: `[]` for `nudge_bounded`; non-empty sorted subset of `VALID_ORCHESTRATOR_SIGNALS` for `orchestrator_signal`.
  - `reachable_effects`: sorted subset of `_WAVE3_SUPERVISION_ALLOWED_EFFECTS` (`_SUPERVISION_ALLOWED_EFFECTS | {"nudge_lane", "wake_orchestrator"}`) with bidirectional exact symmetry against `autonomy`, `nudge_caps`, `orchestrator_wake_caps`, `orchestrator_target`, `allowed_orchestrator_signals`, `decisions_caps`, `blind_check_caps`, and `is_metered`.
  - `display_summary` & `display_summary_sha256`: host-generated printable-ASCII anti-forgery summary structurally verified by `oc_controller.py` to match every critical pin (including `max_per_incident`, `defer_during_human_lease=true`, `human_lease_release_grace_s`, `orchestrator_target`, `excerpt_disclosure_mode` + `"orchestrator_wake"` flag, `templates_digest`, `candidate_rubric_digest`, and `auto_resume=false`).
- **`workflow_resume_batch` entry for `semantics_version = "wave3-supervision-v1"`:**
  - Uses the existing 18-key `semantics_version`-dispatched resume entry structure (`_validate_wave2_resume_entry`), preserving Wave 2B's strict `== 0` nudge/wake check for `wave2-supervision-v1`.
  - `remaining_limits_json["remaining"]` uses the exact existing `restart.py` / `oc_controller.py` cap key names (`max_total_nudges_per_run`, `max_total_orchestrator_wakes_per_run`, `max_decisions_spend_microusd`, `max_blind_check_spend_microusd`, with `_CAP_USAGE_PAIRS` extended in `restart.py` for `orchestrator_wakes_used`), validating non-negative strict ints, `autonomy in {"nudge_bounded", "orchestrator_signal"}`, `started_by_role == "operator"`, `allowed_orchestrator_signals`, and `reachable_effects`.

### 6.2 New Typed Kind: `calibration_replay_grant` (`wave3-calibration-replay-v1`)

- Registered in `oc_controller._TYPED_KINDS` alongside `workflow_run_lease` and `workflow_resume_batch`, with controller-side single-use consumption (`consume_calibration_replay_grant`) and revocation fencing.
- Scope string: `f"calibration_replay_grant:{body['grant_id']}"`.
- **Closed 23-key covered body:**
  1. `semantics_version`: `"wave3-calibration-replay-v1"`
  2. `grant_id`: opaque ID (`^crg_[a-zA-Z0-9_-]{8,96}$`)
  3. `requesting_principal`: validated principal ID (bound by `Controller.propose_typed` to `actor.identifier`)
  4. `owner_role`: `"operator"` | `"orchestrator"` (bound by `Controller.propose_typed` to `actor.role.value`; approval is ALWAYS `Role.OPERATOR`)
  5. `run_id`: opaque run ID
  6. `workflow_id`: `_WORKFLOW_ID`
  7. `active_spec_digest`: 64-hex sha256
  8. `active_rubric_digest`: 64-hex sha256
  9. `candidate_spec_digest`: 64-hex sha256
  10. `candidate_rubric_digest`: 64-hex sha256 (recomputed and verified by `oc_controller.py` directly from `outbound_rubric_params`!)
  11. `outbound_rubric_params`: closed 8-key dict (`decision_type`, `rubric`, `choices`, `healthy_choice`, `choice_class`, `framing_template_id`, `max_output_tokens`, `canary_enabled`) — complete untruncated outbound System-1 parameters!
  12. `diff_flags`: closed 6-key boolean dict (`rubric_changed`, `choices_changed`, `choice_class_changed`, `healthy_choice_changed`, `canary_changed`, `excerpt_disclosure_changed`)
  13. `authorized_sample_scope`: closed 2-key dict `{"sample_ids": sorted unique opaque IDs (1..200), "sample_set_digest": 64-hex}` — `oc_controller.py` recomputes and verifies `sample_set_digest` against `sample_ids`.
  14. `approved_decisions_route`: validated `decisions:...` route ID
  15. `approved_model_effort`: closed enum `{"none", "low", "medium", "high", "max"}`
  16. `route_kind`: `"synthetic"` | `"live"`
  17. `excerpt_disclosure`: closed **5-key** dict `{"mode": "none"|"error_excerpt", "sources": [...], "allowed_routes": [...], "permitted_uses": [...], "max_bytes": int}` (when `mode == "error_excerpt"`, `"replay" in permitted_uses` and `approved_decisions_route in allowed_routes` are required in `oc_controller.py`).
  18. `max_replay_samples`: strict int `1..200`, `== len(authorized_sample_scope["sample_ids"])`
  19. `max_replay_calls`: strict int (`== max_replay_samples` when `excerpt_disclosure.mode == "none"`, `== 2 * max_replay_samples` when `excerpt_disclosure.mode == "error_excerpt"`)
  20. `max_replay_spend_microusd`: strict int (`0` iff `route_kind == "synthetic"`, `1..5_000_000` iff `route_kind == "live"`)
  21. `expires_at_ms`: strict positive int, clock-verified in `Controller.propose_typed` (`1 <= expires_at_ms - wall_ms <= 3_600_000`, failing closed if `wall_ms is None`) AND in `Controller.decide` (`now_wall_ms < expires_at_ms`)!
  22. `display_summary`: printable-ASCII (`_is_printable_ascii_lines`) anti-forgery summary structurally verified by `oc_controller.py` line-by-line against `grant_id`, `run_id`, `workflow_id`, `requesting_principal`, `active_rubric_digest`, `candidate_spec_digest`, `candidate_rubric_digest`, complete `outbound_rubric_params`, all 6 `diff_flags`, `excerpt_disclosure`, `sample_count`, `sample_set_digest`, `max_replay_calls`, `max_replay_spend_microusd`, and `expires_at_ms`.
  23. `display_summary_sha256`: 64-hex SHA-256 of `display_summary` (verified via `_extract_verified_display_summary`).

---

## 7. Threat Model & Gate 2 Verification Plan

| Threat / Trap | Control | Gate 2 Test Proof |
|---|---|---|
| **Nudge badge indistinguishable from lane-injected text / `JOB` forging `SYSTEM_ALERT` / `WORKFLOW` sending `cancel`** | `oc_registry` maps `(SYSTEM_ALERT, WORKFLOW)` -> `ProvenanceBadge.WORKFLOW`, enforces exact `trust_class is ROLE_TO_TRUST_CLASS[src_role]` and `validate_role_msg_kind`; `CoordPrincipal` validates `WORKFLOW`; `oc_projection_decode` verifies `"Workflow"` in `_HOST_BADGES` (`rank=0, untrusted=True`); `HubWorkflowCoordinationAdapter` derives principal fields on host | `test_coord_contract.py` + spike M registry/hub/projection tests prove: real nudge receipts & projects as `"Workflow"` while lane-injected text stays `"Sandbox-Local / Unverified"`; `JOB`+`SYSTEM_ALERT` rejected; `WORKFLOW`+`cancel` rejected; non-`WORKFLOW`+`nudge` rejected |
| **Prompt injection in nudge body / blind template approval** | `[templates]` restricted to printable ASCII `0x20..0x7E`, no `{`/`}`, no leading `[`, no `<oc-`/`</oc-`; blind check selects closed `template_id` enum (`<= 16`, a bounded low-bandwidth channel capped by nudge limits); Tier-A card serves complete template text verified against `templates_digest` | Schema rejects non-ASCII/`{var}`/leading `[`/`<oc-`; runtime refuses unknown `template_id`; diff triggers `workflow_template_changed`; read-model digest equality test proves full template text matches `templates_digest`; Wave 2A `builtin_supervisor.py` remains 100% compatible |
| **Interrupting human in TUI/shell/browser, freshness bypass, or silent checker failure (Trap T4, T5, T9)** | Mandatory `_evaluate_freshness_guard` on BOTH nudges and wakes (probe failure degrades to Tier-B advisory); three-state `HumanLeaseCheckResult` (`active`/`inactive`/`unavailable`), mandatory `defer_nudge_during_human_lease = true`, durable `human_lease_release_grace_s >= 30` on `CLOCK_BOOTTIME` applied to BOTH nudges and wakes, post-reserve re-check before send, continuous-suspension ceiling `max_human_lease_suspend_s` | Class A progress suppresses nudge/wake; probe failure degrades to Tier-B advisory; active lease and post-release grace defer both nudges and wakes with 0 cap burn; post-reserve race marks `cancelled_before_send` with 0 cap burn; `unavailable` fails closed with `human_lease_check_unavailable`; prolonged suspension emits `human_lease_prolonged_suspend` |
| **Lane restart or host reboot resetting nudge/wake caps** | Hourly & interval caps counted per `sandbox_addr` (ignoring incarnation churn); `boot_id` stored on `supervision_nudge_events` and `supervision_orchestrator_wakes` with conservative wall-clock fallback across reboots; incident cap keyed by `compute_incident_id`; in-TX revocation + generation + dual-clock check | Lane incarnation rotation does NOT reset hourly/interval caps; reboot (`boot_id` change) preserves conservative wall-clock cap enforcement; simulated transport timeout leaves `'uncertain'` charged; stale `grant_generation` refused inside TX |
| **Cross-subtree dossier leak or unauthorized excerpt disclosure to `-o`** | Lease binds `orchestrator_target` (`addr`, `incarnation_id`); live recipient + `SubtreeBudget` check at dispatch; separate `"orchestrator_wake"` disclosure switch (default off); `_canary_suppressed_incarnations` checked & updated; `<= 8192` byte cap; control/bidi strip + opening/closing `<oc-untrusted-data>` neutralization + nonce regeneration + final-payload `OverlapCanaryScanner`; `dossier_sha256` over post-scan bytes | Out-of-subtree lane or stale orchestrator incarnation sends nothing (Tier-B fallback); `"live"`-only disclosure yields metrics-only dossier; opening/closing tag & nonce collision escaped; canary hit strips excerpt, updates suppression set, and rescans |
| **Revocation race or failed port cancellation** | Local fence + edge/outbox cancel first, then durable revocation + tombstone; any port or DB failure keeps admission closed + emits Tier-B `incomplete_revocation` | Revocation between reservation commit and send cancels before delivery; pending queued outbox rows cancelled on revoke; simulated port failure keeps admission closed and emits `incomplete_revocation` |
| **Bidirectional controller effect-set drift & proposer spoofing** | `wave2-supervision-v1` rejects `nudge_lane`/`wake_orchestrator`/non-`observe_only`; `wave3-supervision-v1` rejects `autonomy = "observe_only"`; `Controller.propose_typed` binds `requesting_principal`/`owner_role` to `actor` and checks TTL against `wall_ms`; `oc_controller.py` recomputes `candidate_rubric_digest` from `outbound_rubric_params` and checks `display_summary_sha256` | `test_controller_core.py` proves both rejection directions, 28-key `wave3-supervision-v1`, 23-key `calibration_replay_grant`, proposer spoofing rejection, expired-before-approve rejection, and forged-summary / mismatched-rubric rejection |
| **Tier-B forging replay grant, post-approval rubric/excerpt tamper, requester widening excerpt policy, or replay oracle leak (Trap T12)** | Tier-B drift alert is advisory (`lane_paused = 0`); `calibration_replay_grant` requires `Role.OPERATOR` Tier-A approval, single-use in BOTH controller & SQLite, 5-key `excerpt_disclosure` bounded by active run's lease policy, pinned `calibration_replay_candidates`, `replay_excerpt_sha256`, zero-oracle request builder, Wave 2A `_maybe_recheck_metrics_only` parity, `max_replay_calls` & `spend_used` enforcement, `OverlapCanaryScanner` even when `mode == "none"`, `try/finally` + `reconcile_interrupted_replay_grants` | Second replay fails closed in controller & SQLite; revoked run rejected; legacy NULL snapshot rejected; candidate widening excerpt policy rejected; tampered rubric, `snapshot_payload_json`, or `replay_excerpt_json` fails closed; serialized replay request asserted free of verdict/stratum/label fields; anti-suppression recheck counts toward `max_replay_calls` and `spend_used`; crash mid-replay reconciled to `revoked` + `uncertain` |
| **Cross-run or out-of-subtree calibration leak** | Host-built `CalibrationCallerContext` (never from request args, using `workflow_runs.owner_principal`/`owner_role`); per-record `(caller, run_id, SubtreeBudget, target_incarnation)` check on query, scorecard, proposal, and replay; `caller_role == grant.owner_role`; canary scan on returned query excerpts | Out-of-subtree rows excluded from query AND scorecard totals (zero oracle); cross-role principal string collision rejected; canary hit strips query excerpt; out-of-subtree/cross-run `sample_id` fails closed on proposal and replay |
| **Silent restart auto-resume of mutating supervisor (Trap T13)** | `nudge_bounded` and `orchestrator_signal` always pause on restart (`lease_reconfirm_required`) for batched Tier-A resume using `restart.py` cap keys (`max_total_nudges_per_run`, `max_total_orchestrator_wakes_per_run`, spend caps); `auto_resume_metered_observe_only = true` rejected; prior-incarnation replay grants expired/reconciled; durable drift cooldown survives restart | Restart test proves pause + batched Tier-A resume with remaining nudge/wake caps, invalidation of prior-incarnation replay grants, and no duplicate drift alert across restart |

### Gate 2 Coverage & CI Target

- Keep all new `oc_workflow` tests inside existing `main`-registered suites (`test_oc_workflow_supervision_schema.py`, `test_oc_workflow_supervision_policy.py`, `test_oc_workflow_supervision_runtime.py`, `test_oc_workflow_controller_adapter.py`, `test_oc_workflow_restart.py`), controller tests in `tests/test_controller_core.py`, and spike M tests in `docs/prds/spikes/m/test_coord_contract.py`, `test_registry.py`, `test_hub.py`, and `projection/` tests.
- Register all new `oc_workflow/*.py` modules in `tools/ci/run.py` (`PYTHON_FILES`) and all 5 new STRICT tables in `WORKFLOW_STRICT_TABLES`.
- Maintain **100.0% statement and branch coverage** across every file in `oc_workflow/` and `oc_controller.py`, pass real-Podman `tests/security.sh`, and clear independent Security and General Gate 2 reviews plus hosted CI and SonarCloud before merge.
