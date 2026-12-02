# PRD N Wave 3A — Gate 1 Design & Security Walkthrough

- **Parent PRDs:** [prd_n.md](../../prd_n.md), [prd_n1.md](../../prd_n1.md), [prd_n2.md](../../prd_n2.md), [prd_n3.md](../../prd_n3.md)
- **Preceding Waves on `main`:** Wave 1A (`#118`), Wave 1B (`#126`), Wave 1C (`#215`), Wave 1D (`#242`), Wave 2A (`#251`), Wave 2B (`#263`), Wave 2C (`#269`, `dae1c5ee`)
- **Purpose:** Pre-implementation Gate 1 pseudocode walkthrough, schema/controller contracts, trust boundaries, failure/recovery paths, and Gate 2 verification plan for **PRD N Wave 3A** (live bounded nudging, orchestrator incident-dossier wakes, `FN_hat` / `FP` drift alerts, per-record `calibration_examples_query`, and Tier-A `CalibrationReplayGrant`-gated `workflow_calibration_replay`).
- **Rule:** Review and clear Gate 1 (independent security and general reviews) before writing Wave 3A production code.

---

## 1. Scope & Untouched Seams

### 1.1 Wave 3A deliverables

1. **Coordinated `oc_coord_contract.py` extensions (`docs/prds/spikes/m/oc_coord_contract.py`):**
   - Add `CoordRole.WORKFLOW = "workflow"` mapped in `ROLE_TO_TRUST_CLASS` to `TrustClass.SYSTEM_ALERT`.
   - Add `ProvenanceBadge.WORKFLOW = "Workflow"` and host-side `format_workflow_provenance_badge(workflow_id)` returning `"[Workflow: <workflow_id>]"` after strict ASCII workflow-ID validation (no control or bidi characters).
   - Enforce the non-control priority invariant: `msg_kind = "nudge"` and `msg_kind = "incident_dossier"` are valid coordination message kinds, strictly **excluded** from `CONTROL_PRIORITY_KINDS`, strictly below `OPERATOR_DIRECTIVE` and `cancel`, and never preempting `prd_m2`'s Control Priority Queue.
2. **Supervision schema & policy v3 (`semantics_version = "wave3-supervision-v1"` in `oc_workflow/supervision_schema.py`, `oc_workflow/supervision_policy.py`):**
   - Preserve `wave2-supervision-v1` unchanged for `autonomy = "observe_only"`.
   - Admit `autonomy = "nudge_bounded"` and `autonomy = "orchestrator_signal"` under `semantics_version = "wave3-supervision-v1"`.
   - Add validated `[templates]` host-static nudge templates (zero `{...}` interpolation, digest-pinned in `templates_digest`, triggering `workflow_template_changed` on diff), bounded nudge/wake `[limits]`, mandatory `defer_nudge_during_human_lease = true`, `human_lease_release_grace_s`, `allowed_orchestrator_signals`, and `[supervision.calibration]` drift thresholds (`min_calibration_samples`, `fp_drift_warn_threshold`, `fn_drift_warn_count_24h`, `fn_hat_drift_warn_threshold`, `drift_alert_cooldown_s`).
3. **Live `nudge_bounded` & `orchestrator_signal` supervision actions (`oc_workflow/supervision_actions.py`, `oc_workflow/supervisor.py`, `oc_workflow/ports.py`, `oc_workflow/store.py`, `oc_workflow/restart.py`):**
   - Live `health_nudge_lane(template_id)` execution via typed `WorkflowNudgePort` with `CoordRole.WORKFLOW` / `TrustClass.SYSTEM_ALERT` / `[Workflow: <workflow_id>]` badge, `InputLease` auto-suspend + monotonic release grace window (`CLOCK_BOOTTIME`), corroborated-progress freshness guard, durable first-write SQLite nudge reservation (`nudge_events`), and `<1s` revocation edge fencing.
   - Live `health_wake_orchestrator(reason_code)` execution via typed `OrchestratorSignalPort` delivering a bounded `IncidentDossier` (strictly host-verified numeric/enum trusted envelope, optional nonce-framed `<oc-untrusted-data nonce="...">` excerpt gated by `[supervision.excerpt_disclosure]` and final-payload `OverlapCanaryScanner`), durable first-write wake reservation (`orchestrator_wake_events`), and `<1s` revocation fencing.
   - Strict restart pause for all non-`observe_only` runs (`lease_reconfirm_required`, never auto-resumed; `auto_resume_metered_observe_only = false` enforced at compile, admission, and restart).
4. **Calibration drift alerts, per-record `calibration_examples_query`, and Tier-A `CalibrationReplayGrant` replay (`oc_workflow/calibration.py`, `oc_workflow/store.py`, `oc_workflow/controller_adapter.py`, `oc_controller.py`):**
   - Deterministic `FP` (on `triggered_leading`) and `FN` / `FN_hat` (on `uniform_scheduled`, using `compute_fn_hat` from `oc_workflow/throttler.py` and strictly isolating `near_threshold`) drift detection emitting deduplicated Tier-B `classifier_drift_alert` advisories (`lane_paused = 0`, zero grant authority).
   - Hash-verified frozen snapshot payload storage on `supervision_calibration_log` (`snapshot_payload_json` matching `snapshot_sha256`, plus optional replay-permitted redacted excerpt).
   - Per-record authorized `calibration_examples_query` and read-only stratified calibration inspection scorecard (`compute_calibration_scorecard`) enforcing `(caller, run_id, SubtreeBudget, target_incarnation)` on every row and aggregate input.
   - Offline-first candidate compilation (`prepare_calibration_replay_candidate`, zero upstream calls) persisted to host-trusted `calibration_replay_candidates`, paired with a new Tier-A `oc_controller.py` typed kind `calibration_replay_grant` (`semantics_version = "wave3-calibration-replay-v1"`, single-use, short TTL `<= 3600s`, dual-clock `CLOCK_BOOTTIME`, exact `candidate_rubric_digest` + `authorized_sample_scope` + `display_summary` structural verification).
   - `execute_calibration_replay` enforcing per-record authorization on every `sample_id`, exact byte-for-byte `candidate_rubric_digest` verification, route/model/disclosure pinning, final-payload `OverlapCanaryScanner`, 1-token-per-byte worst-case `QuotaLedger` durable pre-flight reservation + first-write `calibration_replay_calls` log, and returning a stratified before-vs-after reference-verdict scorecard.

### 1.2 Explicit non-goals & untouched seams

- **Untouched seams:** `oc-sandbox`, `oc-bridge.py`, `oc_claude/`, `oc_openai/`, `oc_google/`, `oc_providers/`, `oc_orchestrator/`, `apps/dashboard/`, and `docs/prds/spikes/m/oc_hub.py` are not modified in Wave 3A.
- **SvelteKit UI views & `/btw` fork UI (deferred):** Dashboard Approval Inbox rendering for `wave3-supervision-v1` / `calibration_replay_grant`, Calibration Inspection charts, and `/btw` orchestrator fork controls stay with the coordinated `apps/dashboard/` UI workstream; Wave 3A provides the complete host-side read models, anti-forgery `display_summary` builders, and controller contracts.
- **Opt-in `durable_auto_resume` for non-`observe_only` runs (deferred):** Remains `(decision needed)` in [prd_n1.md](../../prd_n1.md); rejected fail-closed if supplied in Wave 3A.
- **Wave 2C live engine merge-dispatch hardening backlog (separate from Wave 3A):** The five non-blocking P3 hardening items recorded during Wave 2C Gate 2 (`S-P3-8` lane-dir symlink TOCTOU, `S-P3-9b` host `merge-tree` content verification, `G-P3-3` no-op ship branch chain check, `S-P3-10` SELinux label hardening, `S-P3-11` absolute binary/closed-env/image-ID pinning, plus delivery-repo concurrent merge locking) remain tracked for the future live `WorkflowEngine` statechart-v2 merge-dispatch wiring PR and are outside Wave 3A supervision scope.

---

## 2. Coordinated `oc_coord_contract.py` Extensions

In `docs/prds/spikes/m/oc_coord_contract.py`:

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
```

- `format_workflow_provenance_badge(workflow_id: str) -> str`:
  - Rejects non-`str`, control/bidi characters, or any value failing `^(?:builtin|user)/[a-z0-9][a-z0-9-]{0,63}$` (`re.ASCII`).
  - Returns `f"[Workflow: {workflow_id}]"`.
- `is_control_priority_kind(msg_kind: str) -> bool`:
  - Validates `msg_kind` with `validate_msg_kind(msg_kind)` and returns `msg_kind in CONTROL_PRIORITY_KINDS` (`{"cancel"}` only).
  - Guarantees `CoordRole.WORKFLOW` messages (`"nudge"`, `"incident_dossier"`) NEVER enter or preempt the reserved Control Priority Queue and remain strictly subordinate to `TrustClass.OPERATOR_DIRECTIVE` and `"cancel"`.

---

## 3. Supervision Schema v3 (`wave3-supervision-v1`) & Security Delta

### 3.1 Strict Autonomy Matrix & Fail-Closed Compilation

| Autonomy | `semantics_version` | Allowed Blind Actions | Auto-Admissible (`-o`)? | Restart Behavior |
|---|---|---|---|---|
| `observe_only` | `wave2-supervision-v1` | `health_record_ok`, `health_escalate_human` | Only when `$0` offline + no excerpts + `launched_targets` | Auto-resume if `$0` offline (or opted-in metered warning) after `.coord_degraded` clears |
| `nudge_bounded` | `wave3-supervision-v1` | Above + `health_nudge_lane` | **Never** (requires `Role.OPERATOR` Tier-A `WorkflowRunLease`) | **Always pauses** (`lease_reconfirm_required`) for batched Tier-A resume |
| `orchestrator_signal` | `wave3-supervision-v1` | Above + `health_wake_orchestrator` (+ `health_nudge_lane` only if `max_total_nudges_per_run > 0`) | **Never** (requires `Role.OPERATOR` Tier-A `WorkflowRunLease`) | **Always pauses** (`lease_reconfirm_required`) for batched Tier-A resume |

### 3.2 Closed TOML Additions & Hard Invariants

1. **`[templates]` (host-static nudge templates):**
   - Keys: `^[a-z][a-z0-9_]{0,63}$` (ASCII), max `16` templates.
   - Values: non-empty `str`, `1..1024` UTF-8 bytes, no ASCII control chars (`< 0x20`, `0x7F`) except single spaces (no newlines/tabs/bidi/zero-width overrides), and **strictly forbidden `{` or `}` characters** (zero string formatting or variable interpolation; prevents any untrusted telemetry or sandbox string from ever being injected into a nudge body).
   - Coupling invariant:
     - When `autonomy == "observe_only"`: `[templates]` must be empty/omitted and `allowed_template_ids` must be `[]` (or rejected if non-empty with templates).
     - When `autonomy == "nudge_bounded"`: `max_total_nudges_per_run >= 1`, `allowed_template_ids` non-empty, and `set(templates.keys()) == set(allowed_template_ids)` (exact bijection — no unreferenced dead templates and no dangling template IDs).
     - When `autonomy == "orchestrator_signal"`: if `max_total_nudges_per_run > 0`, same exact bijection; if `max_total_nudges_per_run == 0`, `[templates]` and `allowed_template_ids` must both be empty (pure signal-only supervisor without nudging).
   - Digest: `templates_digest = domain_sha256("oc-workflow:supervision-templates:v1:", canonical_json_str(sorted_templates_dict))`. Folded into `supervision_policy_digest` and `workflow_plan_digest`.
   - Security delta: `compute_supervision_security_delta(old_plan, new_plan)` emits `"workflow_template_changed"` whenever `old.templates_digest != new.templates_digest`, `"workflow_rubric_or_predicate_changed"` whenever `old.rubric_digest != new.rubric_digest`, and `"workflow_excerpt_disclosure_changed"` whenever `old.excerpt_disclosure != new.excerpt_disclosure`.

2. **Nudge & Orchestrator Wake `[limits]` (strict `int` / `bool`, never `bool` as `int`):**
   - `max_nudges_per_target_per_hour`: `0` when nudging disabled; `1..12` when enabled.
   - `min_nudge_interval_s`: `0` when nudging disabled; `60..3600` when enabled.
   - `max_total_nudges_per_run`: `0` when nudging disabled; `1..200` when enabled.
   - `defer_nudge_during_human_lease`: must be `True` when nudging enabled (Wave 3A fails closed if `False` — Trap T9).
   - `human_lease_release_grace_s`: `0` when nudging disabled; `30..600` (default `60`) when enabled.
   - `max_orchestrator_wakes_per_hour`: `0` when `autonomy != "orchestrator_signal"`; `1..30` when `autonomy == "orchestrator_signal"`.
   - `max_total_orchestrator_wakes_per_run`: `0` when `autonomy != "orchestrator_signal"`; `1..100` when `autonomy == "orchestrator_signal"`.
   - `min_orchestrator_wake_interval_s`: `0` when `autonomy != "orchestrator_signal"`; `60..3600` when `autonomy == "orchestrator_signal"`.
   - `max_nudges_per_incident`: `0` when nudging disabled; `1..6` (default `3`) when enabled — caps repeated nudges on the same incident before forced Tier-B human escalation.

3. **`[supervision.orchestrator_signals]`:**
   - Closed signal vocabulary:
     `VALID_ORCHESTRATOR_SIGNALS = frozenset({"wake_lane_stalled", "wake_broker_fault", "wake_workspace_churn", "wake_canary_security", "wake_classifier_drift"})`.
   - When `autonomy == "orchestrator_signal"`: `allowed_orchestrator_signals` is a non-empty sorted subset of `VALID_ORCHESTRATOR_SIGNALS`, and `blind_check.allowed_reason_codes` must be a non-empty subset of `allowed_orchestrator_signals` (1-to-1 closed enum binding).
   - When `autonomy != "orchestrator_signal"`: `allowed_orchestrator_signals` must be empty `[]`.

4. **`[supervision.calibration]` (optional table, safe defaults):**
   - `min_calibration_samples`: strict int `5..500` (default `10`).
   - `fp_drift_warn_threshold`: finite float `0.05 <= x <= 0.95` (default `0.25`).
   - `fn_drift_warn_count_24h`: strict int `1..50` (default `2`).
   - `fn_hat_drift_warn_threshold`: finite float `0.05 <= x <= 0.95` (default `0.20`).
   - `drift_alert_cooldown_s`: strict int `300..86400` (default `3600`).

5. **Restart & Deprecated Flags:**
   - For `autonomy in {"nudge_bounded", "orchestrator_signal"}`: `[restart].auto_resume_metered_observe_only` MUST be `False`; any unknown key (including `durable_auto_resume`) is rejected fail-closed (`WorkflowSchemaError`).

---

## 4. Live `nudge_bounded` & `orchestrator_signal` Runtime Flow

### 4.1 Additive STRICT SQLite Tables (`oc_workflow/store.py`)

All new schema objects are additive (`CREATE TABLE IF NOT EXISTS ... STRICT`) and preserve full backward compatibility with Wave 1/2 databases:

1. **`supervision_calibration_log` additive columns (migrated idempotently via `ALTER TABLE` on existing DBs):**
   - `snapshot_payload_json TEXT` — canonical JSON of strictly allowlisted host numeric/enum fields from `TrustedLaneMetrics` (verified to hash to `snapshot_sha256` before replay).
   - `replay_excerpt_json TEXT` — nullable canonical JSON `{"source": ..., "text": ...}` populated **only** when `[supervision.excerpt_disclosure]` had `mode == "error_excerpt"` AND `"replay" in permitted_uses` at capture time (already redacted & scanned; re-scanned on exact final serialized replay payload before any transmission).
2. **`supervision_nudge_events` (STRICT):**
   - `nudge_id TEXT PRIMARY KEY`, `run_id TEXT NOT NULL REFERENCES workflow_runs(run_id)`, `workflow_id TEXT NOT NULL`, `lane_key TEXT NOT NULL`, `sandbox_addr TEXT NOT NULL`, `incarnation_id TEXT NOT NULL`, `incident_id TEXT NOT NULL`, `template_id TEXT NOT NULL`, `provenance_badge TEXT NOT NULL`, `status TEXT NOT NULL CHECK (status IN ('reserved', 'sent', 'failed', 'uncertain'))`, `grant_generation INTEGER NOT NULL`, `created_at_us INTEGER NOT NULL`, `created_boot_us INTEGER NOT NULL`, `error_code TEXT`.
   - Indexed on `(run_id, created_at_us)` and `(run_id, sandbox_addr, incarnation_id, created_boot_us)`.
3. **`supervision_orchestrator_wakes` (STRICT):**
   - `wake_id TEXT PRIMARY KEY`, `run_id TEXT NOT NULL REFERENCES workflow_runs(run_id)`, `workflow_id TEXT NOT NULL`, `reason_code TEXT NOT NULL`, `lane_key TEXT NOT NULL`, `sandbox_addr TEXT NOT NULL`, `incarnation_id TEXT NOT NULL`, `snapshot_id TEXT NOT NULL`, `snapshot_sha256 TEXT NOT NULL`, `dossier_sha256 TEXT NOT NULL`, `excerpt_included INTEGER NOT NULL CHECK (excerpt_included IN (0, 1))`, `status TEXT NOT NULL CHECK (status IN ('reserved', 'sent', 'failed', 'uncertain'))`, `grant_generation INTEGER NOT NULL`, `created_at_us INTEGER NOT NULL`, `created_boot_us INTEGER NOT NULL`, `error_code TEXT`.
4. **`calibration_replay_candidates` (STRICT):**
   - `candidate_spec_digest TEXT NOT NULL`, `candidate_rubric_digest TEXT NOT NULL`, `workflow_id TEXT NOT NULL`, `compiled_candidate_json TEXT NOT NULL`, `created_by TEXT NOT NULL`, `created_at_us INTEGER NOT NULL`, `PRIMARY KEY (candidate_spec_digest, candidate_rubric_digest)`.
5. **`calibration_replay_grants` (STRICT):**
   - `grant_id TEXT PRIMARY KEY`, `controller_request_id TEXT NOT NULL UNIQUE`, `grant_generation INTEGER NOT NULL`, `daemon_incarnation TEXT NOT NULL`, `requesting_principal TEXT NOT NULL`, `owner_role TEXT NOT NULL CHECK (owner_role IN ('operator', 'orchestrator'))`, `run_id TEXT NOT NULL REFERENCES workflow_runs(run_id)`, `workflow_id TEXT NOT NULL`, `candidate_spec_digest TEXT NOT NULL`, `candidate_rubric_digest TEXT NOT NULL`, `sample_set_digest TEXT NOT NULL`, `approved_sample_ids_json TEXT NOT NULL`, `approved_decisions_route TEXT NOT NULL`, `approved_model_effort TEXT NOT NULL`, `route_kind TEXT NOT NULL CHECK (route_kind IN ('synthetic', 'live'))`, `excerpt_disclosure_json TEXT NOT NULL`, `max_replay_samples INTEGER NOT NULL`, `max_replay_calls INTEGER NOT NULL`, `max_replay_spend_microusd INTEGER NOT NULL`, `expires_at_ms INTEGER NOT NULL`, `expires_at_boot_us INTEGER NOT NULL`, `status TEXT NOT NULL CHECK (status IN ('active', 'executing', 'completed', 'revoked', 'expired'))`, `created_at_us INTEGER NOT NULL`, `completed_at_us INTEGER`.
6. **`calibration_replay_calls` (STRICT):**
   - `call_id TEXT PRIMARY KEY`, `grant_id TEXT NOT NULL REFERENCES calibration_replay_grants(grant_id)`, `sample_id TEXT NOT NULL`, `route_id TEXT NOT NULL`, `reasoning_effort TEXT NOT NULL`, `reservation_id TEXT`, `reserved_microusd INTEGER NOT NULL`, `settled_microusd INTEGER NOT NULL`, `status TEXT NOT NULL CHECK (status IN ('in_flight', 'completed', 'abstain', 'uncertain', 'canary_blocked'))`, `candidate_verdict_kind TEXT`, `candidate_label TEXT`, `candidate_class TEXT`, `candidate_confusion_outcome TEXT`, `created_at_us INTEGER NOT NULL`, `UNIQUE (grant_id, sample_id)`.

### 4.2 Human `InputLease` Auto-Suspend & Grace Window (Trap T9)

Extend `HumanInputLeaseCheckerPort` in `oc_workflow/ports.py` with backward-compatible grace tracking:

```python
@dataclass(frozen=True, slots=True)
class HumanLeaseStatus:
    active: bool
    last_released_boot_us: int | None = None
```

- Existing implementations exposing only `has_active_human_input_lease(sandbox_addr, incarnation_id) -> bool` remain supported via a host-tracked per-lane release timestamp inside the supervisor (`_last_seen_human_lease_boot_us[(sandbox_addr, incarnation_id)]`):
  1. On every tick and immediately before any nudge/wake, query `human_input_lease_checker`. If the checker raises `LeaseCheckUnavailableError` (or any unexpected exception), **fail closed**: suppress nudge/wake and emit deduplicated Tier-B advisory `human_lease_check_unavailable`.
  2. While `active == True`:
     - Freeze stall accrual for that lane (record `human_lease_suspended = True` and update `_last_seen_human_lease_boot_us[lane] = now_boot_us`), so human interaction time is excluded from stall calculations.
     - Defer any nudge (`nudge_deferred_human_lease`) and defer any orchestrator wake (`wake_deferred_human_lease`) without burning nudge/wake caps.
  3. After release (`active == False`):
     - Compute `elapsed_since_release_us = now_boot_us - last_release_boot_us` (strictly monotonic `CLOCK_BOOTTIME`).
     - If `elapsed_since_release_us < human_lease_release_grace_s * 1_000_000`: defer nudge (`nudge_deferred_human_lease_grace`) without burning caps.

### 4.3 Pseudocode: Live `health_nudge_lane(template_id)`

```python
def execute_bounded_nudge(supervisor, snapshot, template_id, *, incident_id, now_wall_us, now_boot_us):
    # 1. Fail closed on degraded store or inactive/revoked lease
    lease = supervisor._verify_active_run_lease()  # checks .coord_degraded, dual-clock TTL, revocation, digest
    if plan.spec.autonomy not in {"nudge_bounded", "orchestrator_signal"}:
        return downgrade_to_tier_b_advisory(...)
    if plan.spec.limits.max_total_nudges_per_run <= 0:
        return downgrade_to_tier_b_advisory(...)

    # 2. Verify target still in EffectiveTargetScope & human InputLease + release grace
    if not _lane_in_target_scope(snapshot, effective_scope):
        return ("nudge_refused_out_of_scope", None)
    hl_status = check_human_input_lease_with_grace(snapshot, now_boot_us)
    if hl_status == "unavailable":
        return emit_tier_b_advisory("human_lease_check_unavailable")
    if hl_status in {"active", "in_grace"}:
        return (f"nudge_deferred_{hl_status}", None)  # zero cap burn

    # 3. Validate closed host-static template (never model-authored text)
    if template_id not in plan.spec.blind_check.allowed_template_ids:
        return ("nudge_refused_unknown_template", None)
    static_body = plan.spec.templates[template_id]
    badge = format_workflow_provenance_badge(plan.spec.workflow_id)  # "[Workflow: <id>]"

    # 4. Atomic durable first-write cap check & reservation inside store.write_tx()
    with store.write_tx() as conn:
        # Re-check run not revoked inside transaction
        assert_run_active_in_tx(conn, run_id)
        counts = query_nudge_counts_in_tx(conn, run_id, snapshot.sandbox_addr, snapshot.incarnation_id, incident_id, now_boot_us)
        # Counts include status IN ('reserved', 'sent', 'uncertain') so crashes never bypass caps!
        if counts.total_for_run >= limits.max_total_nudges_per_run:
            return escalate_tier_b("nudge_run_cap_reached")
        if counts.target_last_hour >= limits.max_nudges_per_target_per_hour:
            return escalate_tier_b("nudge_hourly_cap_reached")
        if counts.since_last_target_us is not None and counts.since_last_target_us < limits.min_nudge_interval_s * 1_000_000:
            return ("nudge_deferred_min_interval", None)
        if counts.for_incident >= limits.max_nudges_per_incident:
            return escalate_tier_b("nudge_incident_cap_escalated")
        nudge_id = mint_crypto_id("ndg")
        insert_nudge_event_in_tx(conn, nudge_id, ..., status="reserved", badge=badge)
        append_audit_log_in_tx(conn, event_type="supervision_nudge_reserved", ...)

    # 5. Dispatch through WorkflowNudgePort (CoordRole.WORKFLOW, TrustClass.SYSTEM_ALERT, msg_kind="nudge")
    try:
        result = nudge_port.send_nudge(
            WorkflowNudgeRequest(
                nudge_id=nudge_id,
                run_id=run_id,
                workflow_id=plan.spec.workflow_id,
                src_role=CoordRole.WORKFLOW,
                src_actor=f"workflow:{run_id}",
                trust_class=TrustClass.SYSTEM_ALERT,
                msg_kind="nudge",
                provenance_badge=badge,
                target_addr=snapshot.sandbox_addr,
                target_incarnation_id=snapshot.incarnation_id,
                template_id=template_id,
                body=static_body,
                grant_generation=lease.grant_generation,
            )
        )
    except DefiniteNudgeDeliveryFailure as exc:
        # Definite non-delivery (e.g. target stopped / incarnation rotated / edge revoked):
        mark_nudge_status(nudge_id, status="failed", error_code=exc.code)
        return ("nudge_failed_definite", None)
    except Exception:
        # Uncertain transport error: keep conservative 'uncertain' reservation so caps stay charged
        mark_nudge_status(nudge_id, status="uncertain", error_code="transport_uncertain")
        return ("nudge_uncertain", None)

    mark_nudge_status(nudge_id, status="sent")
    return ("nudged_lane", nudge_id)
```

### 4.4 Pseudocode: Live `health_wake_orchestrator(reason_code)`

```python
def execute_orchestrator_wake(supervisor, snapshot, reason_code, *, incident_id, raw_excerpt, now_wall_us, now_boot_us):
    # 1. Re-verify lease, autonomy == "orchestrator_signal", and closed signal allowlist
    lease = supervisor._verify_active_run_lease()
    if plan.spec.autonomy != "orchestrator_signal":
        return downgrade_to_tier_b_advisory(...)
    if reason_code not in lease.allowed_orchestrator_signals or reason_code not in plan.spec.blind_check.allowed_reason_codes:
        return downgrade_to_tier_b_advisory("disallowed_orchestrator_signal")

    # 2. Target scope + Human InputLease guard (defer waking -o while human drives lane)
    if not _lane_in_target_scope(snapshot, effective_scope):
        return ("wake_refused_out_of_scope", None)
    hl_status = check_human_input_lease_with_grace(snapshot, now_boot_us)
    if hl_status == "unavailable":
        return emit_tier_b_advisory("human_lease_check_unavailable")
    if hl_status == "active":
        return ("wake_deferred_human_lease", None)

    # 3. Build compact Host-Verified IncidentDossier
    #    - Trusted envelope: strictly host-verified numeric/enum metrics + closed reason_code
    #    - Optional excerpt: ONLY if excerpt_disclosure.mode == "error_excerpt" and "live" in permitted_uses
    #      and source allowlisted; redacted, <= max_bytes, breakout-escaped inside
    #      <oc-untrusted-data nonce="<128-bit hex>">...</oc-untrusted-data>
    #    - Run OverlapCanaryScanner on EXACT final serialized dossier JSON bytes!
    #      If canary hits -> strip excerpt, log security audit event, re-serialize metrics-only dossier
    #      and re-scan metrics-only dossier (fail closed if metrics-only somehow hits canary).
    dossier, dossier_bytes, excerpt_included = build_and_scan_incident_dossier(...)

    # 4. Atomic durable first-write wake cap reservation in store.write_tx()
    #    Checks max_total_orchestrator_wakes_per_run, max_orchestrator_wakes_per_hour,
    #    min_orchestrator_wake_interval_s (status IN ('reserved', 'sent', 'uncertain')).
    #    If capped -> degrade cleanly to deduplicated Tier-B notice ("orchestrator_wake_cap_reached").

    # 5. Dispatch via OrchestratorSignalPort (CoordRole.WORKFLOW, TrustClass.SYSTEM_ALERT,
    #    msg_kind="incident_dossier", provenance_badge="[Workflow: <workflow_id>]", non-control-priority)
    #    Update status to 'sent' / 'failed' / 'uncertain'.
```

### 4.5 `<1s` Revocation Cascade Wiring

When `ControllerWorkflowLeasePort.revoke_lease(run_id, ...)` or `revoke_run_in_tx(...)` revokes a `wave3-supervision-v1` run:
- Marks the run `revoked` and persists the revocation tombstone as in Wave 1D/2B.
- Calls `nudge_port.revoke_run_edges(run_id)` and `orchestrator_signal_port.revoke_run_signals(run_id)` (best-effort fail-logged if port raises, while the host DB/tombstone fence guarantees zero further dispatches even if a transport callback races).
- Any in-flight late blind-check or nudge callback re-verifying the lease sees the revocation tombstone immediately and drops the action without dispatching.

---

## 5. Calibration Drift Alerts, Per-Record `calibration_examples_query` & Tier-A `CalibrationReplayGrant`

### 5.1 Deterministic `FP` and `FN` / `FN_hat` Drift Alerts

Evaluated from `supervision_calibration_log` over the rolling 24h window (`now_wall_us - 86_400_000_000`) for `run_id`:

1. **`FP` drift (strictly `audit_stratum == "triggered_leading"`):**
   - `tp = count(confusion_outcome == "TP")`, `fp = count(confusion_outcome == "FP")`.
   - Abstentions (`abstained_unscored`), `excluded_trailing`, and `class_mismatch` do **not** enter `N_fp = tp + fp` (reported separately in evidence for operator visibility).
   - Trigger condition: `N_fp >= cal.min_calibration_samples` AND `(fp / N_fp) > cal.fp_drift_warn_threshold`.
   - Action: emit deduplicated Tier-B `classifier_drift_alert` (`severity="normal"`, `lane_paused=0`, `dedupe_key=f"classifier_drift:fp:{run_id}"`, respecting `drift_alert_cooldown_s`), with summary `"Classifier FP drift on <workflow_id> — [Request Calibration Replay in Approval Inbox]"`.
2. **`FN` & `FN_hat` drift (strictly `audit_stratum == "uniform_scheduled"`):**
   - `near_threshold` rows are **never** pooled into the uniform-stratum `FN_hat` estimator (they are reported in a separate `near_threshold_fn_24h` field).
   - `tn = count(confusion_outcome == "TN")`, `fn_24h = count(confusion_outcome == "FN")`, `N_uniform = tn + fn_24h`.
   - Compute stratum realized inclusion rate `r_realized` (sample mean of `realized_inclusion_rate` over scored uniform rows, clamped `[0.0, 1.0]`) and `fn_hat = compute_fn_hat(fn_24h, r_realized)` (returns `None` when `r_realized <= 0.0`).
   - Compute `fn_rate_hat = (fn_24h / N_uniform)` when `N_uniform >= cal.min_calibration_samples` (and `fn_hat` absolute count).
   - Trigger condition: `fn_24h >= cal.fn_drift_warn_count_24h` OR (`N_uniform >= cal.min_calibration_samples` AND `fn_rate_hat > cal.fn_hat_drift_warn_threshold`).
   - Action: emit deduplicated Tier-B `classifier_drift_alert` (`severity="normal"`, `lane_paused=0`, `dedupe_key=f"classifier_drift:fn:{run_id}"`, respecting `drift_alert_cooldown_s`), carrying raw `fn_24h`, `tn`, `realized_inclusion_rate`, `fn_hat`, `near_threshold_fn_24h`, `abstained_count`, and `cap_dropped_count`.
3. **Zero Tier-B grant authority:** Tier-B drift notices are strictly informational advisories (`lane_paused = 0`). Neither `inbox.py` nor Tier-B resolution can mint a `CalibrationReplayGrant` or call `workflow_calibration_replay`.

### 5.2 Per-Record Authorized `calibration_examples_query` & Calibration Scorecard

```python
@dataclass(frozen=True, slots=True)
class CalibrationCallerContext:
    caller_role: Literal["operator", "orchestrator"]
    caller_principal: str
    allowed_run_ids: frozenset[str] | None = None      # None = unrestricted for operator only
    subtree_targets: frozenset[tuple[str, str]] | None = None  # live (sandbox_addr, incarnation_id) SubtreeBudget
    allow_excerpt_read: bool = False
```

- **Authorization rules (never authorized by `workflow_id` alone):**
  1. Validate `run_id` exists in `workflow_runs`.
  2. If `caller_role == "operator"`: permitted for any existing `run_id` (and all its rows).
  3. If `caller_role == "orchestrator"`:
     - `subtree_targets` MUST be a non-`None` `frozenset` (fail closed if `None`!).
     - Caller MUST own `run_id` (`run_row["owner_role"] == "orchestrator"` and `run_row["requested_by"] == caller_principal`) OR `run_id` is explicitly in `allowed_run_ids`. Otherwise raise `WorkflowAuthError("CALIBRATION_RUN_UNAUTHORIZED")`.
     - Every individual row in `supervision_calibration_log` is authorized iff `(row["sandbox_addr"], row["incarnation_id"]) in subtree_targets`.
  4. **Zero oracle leakage in aggregates:** `compute_calibration_scorecard` and `calibration_examples_query` filter rows per-record **before** computing any counts, precision, `fp_rate`, `fn_hat`, or pagination cursors. Unauthorized rows are omitted completely and are not counted in totals.
  5. **Bounded pagination & safe excerpts:** `limit` clamped to `1..50` (invalid `<= 0` or `> 50` rejected with `WorkflowSchemaError`), keyset cursor `(created_at_us DESC, sample_id DESC)`, optional closed filters `outcomes` and `strata`. Stored `replay_excerpt_json` is returned only when `allow_excerpt_read=True` AND wrapped in fresh 128-bit nonce `<oc-untrusted-data nonce="...">` framing.

### 5.3 Offline Candidate Preparation + Tier-A `CalibrationReplayGrant` + `execute_calibration_replay`

1. **Step 1 — Local offline preparation (`prepare_calibration_replay_candidate`, ZERO upstream calls):**
   - Compiles `candidate_toml` locally via pure `compile_supervision_plan(...)` against `ModelCatalog`.
   - Computes `candidate_spec_digest` and `candidate_rubric_digest` covering all outbound System-1 parameters (`decision_type`, `rubric`, `choices`, `healthy_choice`, `choice_class`, `framing_template_id`, `max_output_tokens`, `canary_enabled`).
   - Computes structured diff against `active_plan` (`rubric_changed`, `choices_added/removed`, `choice_class_diff`, `healthy_choice_changed`, `canary_changed`, `excerpt_disclosure_changed`).
   - Stores immutable canonical compiled candidate JSON in `calibration_replay_candidates` inside `store.write_tx()`.
2. **Step 2 — Tier-A `oc_controller.py` `calibration_replay_grant` proposal & minting:**
   - Proposing a replay requires per-record authorization on `run_id` AND every requested `sample_id` **up front** (rejecting missing, cross-run, out-of-subtree, or hash-mismatched samples before even showing a Tier-A card!).
   - Verifies `approved_decisions_route` & `approved_model_effort` exist in `ModelCatalog` with `capability == "decisions"`, match candidate's `route_pool` / `route_kind`, and (when `excerpt_disclosure.mode == "error_excerpt"`) verify `"replay" in candidate.excerpt_disclosure.permitted_uses` AND `approved_decisions_route in candidate.excerpt_disclosure.allowed_routes`.
   - Submits a Tier-A `oc_controller` request (`kind = "calibration_replay_grant"`, `semantics_version = "wave3-calibration-replay-v1"`). Only `Role.OPERATOR` can approve it via `oc_controller.decide(...)`.
   - Upon approval, persists the active grant row in `calibration_replay_grants` bound to current `daemon_incarnation`, `grant_generation`, and dual-clock `expires_at_ms` + `expires_at_boot_us` (`TTL <= 3600s`).
3. **Step 3 — `execute_calibration_replay(...)` (single-use, fail-closed):**
   ```python
   def execute_calibration_replay(store, *, caller, grant_id, run_id, candidate_spec_digest, sample_ids, ...):
       # 1. Fail closed on .coord_degraded or daemon_incarnation mismatch
       assert_not_degraded()

       # 2. Verify grant in BOTH oc_controller and calibration_replay_grants:
       #    - status == 'active', not revoked, unexpired on BOTH wall_ms and CLOCK_BOOTTIME
       #    - grant.requesting_principal == caller.caller_principal
       #    - grant.run_id == run_id
       #    - constant-time grant.candidate_spec_digest == candidate_spec_digest
       grant = verify_active_replay_grant(...)

       # 3. Load immutable compiled candidate from calibration_replay_candidates (NO post-grant free-text TOML!)
       #    Recompute candidate_rubric_digest from stored candidate and assert constant-time equality with grant.candidate_rubric_digest.
       candidate = load_and_verify_pinned_candidate(store, candidate_spec_digest, grant.candidate_rubric_digest)

       # 4. Validate requested sample_ids (non-empty, unique, <= max_replay_samples, subset of grant.approved_sample_ids)
       #    Re-verify EVERY sample row in supervision_calibration_log:
       #    - belongs to run_id
       #    - passes caller per-record authorization (live SubtreeBudget!)
       #    - snapshot_payload_json is present and sha256(snapshot_payload_json) == row.snapshot_sha256
       #    Any unauthorized / missing / tampered sample -> FAIL CLOSED BEFORE claiming grant or making ANY call!
       samples = load_and_authorize_replay_samples(store, caller, run_id, sample_ids, grant)

       # 5. Atomic single-use claim: UPDATE calibration_replay_grants SET status='executing' WHERE grant_id=? AND status='active'
       claim_replay_grant_single_use(store, grant_id)

       # 6. Bounded replay loop (capped by max_replay_calls and max_replay_spend_microusd):
       for sample in samples:
           # Re-check revocation, .coord_degraded, and dual-clock TTL before EVERY call!
           recheck_replay_grant_live(grant_id)
           # Resolve excerpt strictly iff BOTH grant.excerpt_disclosure.mode == "error_excerpt"
           # AND sample.replay_excerpt_json is present and source allowlisted
           req = build_decisions_request(candidate, sample_metrics, excerpt=resolved_excerpt, ...)
           serialized = serialize_decisions_request(req)
           # Final-payload OverlapCanaryScanner scan BEFORE any spend or transmission!
           if canary_scanner.scan(serialized).hit:
               record_replay_call(grant_id, sample.sample_id, status="canary_blocked")
               continue
           # Durable pre-flight 1-token-per-byte worst-case reservation + first-write call row ('in_flight')
           worst_cost = compute_worst_case_decisions_cost(serialized, catalog_entry)
           if spend_used + worst_cost > grant.max_replay_spend_microusd:
               break  # budget cap respected cleanly
           res_id = reserve_quota_and_insert_call_in_tx(grant_id, sample.sample_id, worst_cost)
           # Call decisions_broker -> settle exact cost (or retain on uncertain / release on definite failure)
           # Score candidate verdict vs sample's existing blind reference verdict via score_confusion_outcome(...)

       # 7. Finalize grant status='completed', append tamper-evident audit log, return stratified before-vs-after scorecard
       #    Note: config edits remain strictly separate and require a new Tier-A config_propose_revision approval.
   ```

---

## 6. `oc_controller.py` Contracts (`wave3-supervision-v1` & `wave3-calibration-replay-v1`)

### 6.1 `workflow_run_lease` for `semantics_version = "wave3-supervision-v1"`

- **Closed 27-key top-level covered body** (all 26 keys of `wave2-supervision-v1` + `orchestrator_wake_caps`):
  - `semantics_version`: `"wave3-supervision-v1"`
  - `autonomy`: `"nudge_bounded"` or `"orchestrator_signal"`
  - `owner_role`: `"operator"` (only `Role.OPERATOR` can own/approve non-`observe_only` supervision in Wave 3A)
  - `supervision_params["auto_resume_metered_observe_only"]`: MUST be `False`
  - `supervision_digests`: closed 5-key dict (`rubric_digest`, `route_pools_digest`, `supervision_policy_digest`, `supervision_params_digest`, `templates_digest`, each 64-hex sha256)
  - `nudge_caps`: closed 4-key dict (`max_total`, `max_per_target_per_hour`, `min_interval_s`, `human_lease_release_grace_s`; strict ints, positive iff `"nudge_lane"` in `reachable_effects`, else all `0`)
  - `orchestrator_wake_caps`: closed 3-key dict (`max_total`, `max_per_hour`, `min_interval_s`; strict ints, positive iff `"wake_orchestrator"` in `reachable_effects`, else all `0`)
  - `allowed_orchestrator_signals`: `[]` for `nudge_bounded`; non-empty sorted subset of `VALID_ORCHESTRATOR_SIGNALS` for `orchestrator_signal`
  - `reachable_effects`: sorted subset of `_WAVE3_SUPERVISION_ALLOWED_EFFECTS` (`_SUPERVISION_ALLOWED_EFFECTS | {"nudge_lane", "wake_orchestrator"}`) with exact symmetry against `autonomy`, `nudge_caps`, `orchestrator_wake_caps`, `allowed_orchestrator_signals`, `decisions_caps`, `blind_check_caps`, and `is_metered`.
  - `display_summary`: host-generated printable-ASCII anti-forgery summary structurally verified by `oc_controller.py` to include exact `workflow_id`, `run_id`, `autonomy`, `route_kind`, `excerpt_disclosure_mode`, `nudge_caps`, `defer_nudge_during_human_lease=true`, `orchestrator_wake_caps`, `allowed_orchestrator_signals`, `templates_digest`, `rubric_digest`, `route_pools_digest`, `decisions_caps`, `blind_check_caps`, and `auto_resume=false`.
- **`workflow_resume_batch` entry for `semantics_version = "wave3-supervision-v1"`:**
  - Uses the existing 18-key `semantics_version`-dispatched resume entry structure.
  - `remaining_limits_json` requires strict non-negative ints for `nudges_remaining`, `orchestrator_wakes_remaining`, `decisions_spend_remaining_microusd`, and `blind_check_spend_remaining_microusd` (and `0` for statechart lane keys).

### 6.2 New Typed Kind: `calibration_replay_grant` (`wave3-calibration-replay-v1`)

- Registered in `oc_controller._TYPED_KINDS` alongside `workflow_run_lease` and `workflow_resume_batch`.
- Scope string: `f"calibration_replay_grant:{body['grant_id']}"`.
- **Closed 20-key covered body:**
  1. `semantics_version`: `"wave3-calibration-replay-v1"`
  2. `grant_id`: opaque ID (`^crg_[a-zA-Z0-9_-]{8,96}$`)
  3. `requesting_principal`: validated principal ID
  4. `owner_role`: `"operator"` | `"orchestrator"` (requester role; approval is ALWAYS `Role.OPERATOR`)
  5. `run_id`: opaque run ID
  6. `workflow_id`: `_WORKFLOW_ID`
  7. `active_spec_digest`: 64-hex sha256
  8. `active_rubric_digest`: 64-hex sha256
  9. `candidate_spec_digest`: 64-hex sha256
  10. `candidate_rubric_digest`: 64-hex sha256
  11. `authorized_sample_scope`: closed 2-key dict `{"sample_ids": sorted unique opaque IDs (1..200), "sample_set_digest": 64-hex}` — `oc_controller.py` recomputes and verifies `sample_set_digest` against `sample_ids`!
  12. `approved_decisions_route`: validated `decisions:...` route ID
  13. `approved_model_effort`: closed enum `{"none", "low", "medium", "high", "max"}`
  14. `route_kind`: `"synthetic"` | `"live"`
  15. `excerpt_disclosure`: closed 3-key dict `{"mode": "none"|"error_excerpt", "sources": sorted subset of {"broker_error_body", "safe_run_stderr"}, "max_bytes": int (0 when none, 1..512 when error_excerpt)}`
  16. `max_replay_samples`: strict int `1..200`, `== len(authorized_sample_scope["sample_ids"])`
  17. `max_replay_calls`: strict int `1..200`, `>= max_replay_samples`
  18. `max_replay_spend_microusd`: strict int (`0` iff `route_kind == "synthetic"`, `1..5_000_000` iff `route_kind == "live"`)
  19. `expires_at_ms`: strict positive int, clock-verified against `now_wall_ms` (`1 <= expires_at_ms - now_wall_ms <= 3_600_000`, max 1-hour short TTL!)
  20. `display_summary`: printable-ASCII anti-forgery summary structurally verified by `oc_controller.py` to match every critical grant pin (`grant_id`, `run_id`, `workflow_id`, `requesting_principal`, `active_rubric_digest`, `candidate_spec_digest`, `candidate_rubric_digest`, `approved_decisions_route`, `approved_model_effort`, `route_kind`, `excerpt_disclosure`, `sample_count`, `sample_set_digest`, `max_replay_calls`, `max_replay_spend_microusd`, `expires_at_ms`, and sanitized outbound rubric/choices summary).

---

## 7. Threat Model & Gate 2 Verification Plan

| Threat / Trap | Control | Gate 2 Test Proof |
|---|---|---|
| **Prompt injection in nudge body** | `[templates]` forbids `{`/`}` and control/bidi chars; blind check selects closed `template_id` enum only; `templates_digest` pinned in Tier-A lease | Schema rejects `{var}` / bidi / unreferenced template; runtime refuses unknown `template_id`; diff triggers `workflow_template_changed` |
| **Workflow nudge preempting operator `cancel`** | `CoordRole.WORKFLOW` -> `TrustClass.SYSTEM_ALERT`, `msg_kind = "nudge"` / `"incident_dossier"` excluded from `CONTROL_PRIORITY_KINDS`, stamped `[Workflow: <id>]` | `test_coord_contract.py` + `test_oc_workflow_supervision_runtime.py` prove non-control priority & badge validation |
| **Interrupting human in TUI/shell/browser (Trap T9)** | Mandatory `defer_nudge_during_human_lease = true`, `human_lease_release_grace_s >= 30` on `CLOCK_BOOTTIME`, fail-closed on checker error | Active lease defers nudge/wake with 0 cap burn; post-release grace defers; checker error fails closed to Tier-B advisory; stall timer frozen |
| **Crash mid-nudge/wake bypassing caps** | Durable first-write `'reserved'` row in `supervision_nudge_events` / `supervision_orchestrator_wakes` inside `store.write_tx()`; `'uncertain'` stays charged | Simulated transport timeout leaves `'uncertain'` counted against hourly/total/incident caps; definite failure frees/marks `'failed'` cleanly |
| **Exfiltration via incident dossier or replay excerpt** | Metrics-only default; excerpt requires `[supervision.excerpt_disclosure]` (`"live"` or `"replay"` in `permitted_uses`), nonce-framed `<oc-untrusted-data>` with breakout escaping, and `OverlapCanaryScanner` on exact final serialized bytes | Canary hit strips excerpt from dossier / blocks replay sample before upstream call; `"live"`-only excerpt refused in replay; closing tag `</oc-untrusted-data>` escaped |
| **Tier-B forging a paid replay grant (Trap T12)** | Tier-B drift alert is advisory (`lane_paused = 0`); `calibration_replay_grant` requires `Role.OPERATOR` Tier-A approval in `oc_controller.py`; single-use atomic claim; short TTL (`<= 3600s`) | Second replay attempt on same `grant_id` fails closed; expired / revoked / wrong-incarnation / forged-summary / tampered-rubric grant rejected |
| **Post-approval candidate rubric swap (Trap T12)** | Replay loads pinned compiled artifact from `calibration_replay_candidates` by `candidate_spec_digest` and verifies `candidate_rubric_digest` byte-for-byte; no free-text `candidate_toml` accepted | Mutating stored candidate rubric or swapping `candidate_spec_digest` fails closed before claiming grant or calling broker |
| **Cross-run or out-of-subtree calibration leak** | Per-record `(caller, run_id, SubtreeBudget, target_incarnation)` check on `calibration_examples_query`, scorecard aggregates, proposal, and replay | Out-of-subtree rows excluded from query AND scorecard counts (zero oracle); out-of-subtree or cross-run `sample_id` fails closed on proposal and replay |
| **Tampered replay snapshot payload** | `sha256(snapshot_payload_json) == snapshot_sha256` verified before replay | Modified `snapshot_payload_json` fails closed before grant claim or broker call |
| **Silent restart auto-resume of mutating supervisor (Trap T13)** | `nudge_bounded` and `orchestrator_signal` always pause on restart (`lease_reconfirm_required`) for batched Tier-A resume; `auto_resume_metered_observe_only = true` rejected; old-incarnation replay grants invalidated | Restart test proves pause + batched Tier-A resume with remaining nudge/wake caps and invalidation of prior-incarnation replay grants |

### Gate 2 Coverage & CI Target

- Keep all new `oc_workflow` tests inside existing `main`-registered suites (`test_oc_workflow_supervision_schema.py`, `test_oc_workflow_supervision_policy.py`, `test_oc_workflow_supervision_runtime.py`, `test_oc_workflow_controller_adapter.py`), controller tests in `tests/test_controller_core.py`, and coord-contract tests in `docs/prds/spikes/m/test_coord_contract.py`.
- Register any new `oc_workflow/*.py` modules in `tools/ci/run.py` (`PYTHON_FILES`).
- Maintain **100.0% statement and branch coverage** across every file in `oc_workflow/` and `oc_controller.py`, pass real-Podman `tests/security.sh`, and clear independent Security and General Gate 2 reviews plus hosted CI and SonarCloud before merge.
