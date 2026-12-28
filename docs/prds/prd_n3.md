# prd_n3: Three-tier Human Inbox, declarative `oc-ui@1` dashboard surfaces, and orchestrator MCP/skills

Parent: [prd_n](prd_n.md) · siblings:
[workflow@1 schema & statechart kernel](prd_n1.md),
[host metrics, System-1 Decisions API & blind verification](prd_n2.md) ·
related:
[orchestrator & dashboard](prd_i1.md),
[unified control plane & UI](prd_m3.md)

## Problem statement

Long-running workflows and autonomous supervision need two things in the workstation dashboard
([prd_m3](prd_m3.md)) without compromising Trusted Host Chrome:

1. A **non-blocking Human Inbox** for asynchronous human decisions—such as our PRD `Human review`
   gate, product questions (`captain_hold`), persistent stuck-lane escalations, and classifier drift
   notices—where agents keep working on independent lanes without blocking and without diluting
   cryptographic security approvals.
2. A safe way for **workflows** (deterministically) and the **Root Orchestrator (`-o`)** (via skills
   and MCP tools) to register and update dashboard status/health widgets without executing untrusted
   JavaScript, HTML, or iframe code inside Trusted Host Chrome.

## Design specification

### 1. Three-tier Human Inbox (strict separation from `oc_controller` Approvals)

Use the host-owned regions from [M3](prd_m3.md). Tier names below describe authority.
Product labels use the action, the inbox name and its accessible symbol.

```text
Workspace (Trusted Host Chrome)
 ├── Sidebar                  [Pinned Root Orchestrator and project tree]
 ├── Tier A: Approval Inbox   [RED / LOCK   · Blocking cryptographic oc_controller grants ONLY]
 ├── Tier B: Human Inbox      [AMBER / BLUE · Non-blocking PRD gates, holds, escalations, drift]
 ├── View selector            [Fleet, Workflows, Settings, Browser, Metrics and design views]
 ├── Tier C: Health Ribbon    [Inline auto-clearing telemetry & auto-nudge status pills]
 ├── Browser Wall (PiP, Optional)
 └── Account usage            [Separate bottom strip · 5h + 7d meters + Paid-Fallback lock]
```

| Tier | Backing Store & Authority | Blocks Agents? | Typical Items |
|---|---|---|---|
| **Tier A — `Approval Inbox`** | `oc_controller.view(operator, request_id)` (cryptographic `(request_id, revision, digest)` + `security_delta`) | **Yes** (requesting action waits) | Sandbox launch plans, `PaidFallbackGrant`, `WorkflowRunLease`, `CalibrationReplayGrant`, `config_propose_revision`, `InputLease` |
| **Tier B — `Human Inbox`** | `$STATE/registry.sqlite` (`human_inbox_items`); **strictly zero** grant-minting or approval authority (action buttons like `[Request Calibration Replay]` may at most submit a Tier-A `oc_controller` proposal) | **No** (siblings always keep running; host `WorkflowEngine` may set `lane_paused = 1` on a declared `human_gate_async` to pause *only* that single lane until its `OPERATOR_ONLY` awakeable is resolved) | PRD `Human review` gates, `captain_hold` design questions, persistent post-nudge stuck-lane escalations, classifier FP/FN drift alerts |
| **Tier C — Health Ribbon** | Live projection / ephemeral badges | **No** | Transient telemetry (`5h quota 88%`, `rev-1 auto-nudged 1/2`); auto-clears on recovery, never creates Inbox noise |

#### Human Inbox lifecycle, `firstmate` verb parity, & display-bound TOCTOU protection (Trap T7)
- **Durable SQLite schema (`human_inbox_items`) & partitioned deduplication:**
  `(item_id, item_revision, content_digest, kind, severity, owner_scope, lane_paused,
  awakeable_ref, status, source_kind, source_id, workflow_run_id, lane_key, step_id, target_addr,
  target_incarnation_id, thread_id, title, summary_md, evidence_json, actions_json, dedupe_key,
  expected_repo_id, expected_base_commit_sha, expected_commit_sha, expected_tree_oid,
  expected_artifact_digest, expected_lane_seq, snooze_until, resolution_decision, resolution_note,
  resolved_by, created_at, updated_at)`
  with a **partitioned partial unique index**
  `UNIQUE(owner_scope, source_kind, source_id, lane_paused, dedupe_key) WHERE status = 'open' AND dedupe_key IS NOT NULL`.
  Partitioning deduplication by ownership and scope (`owner_scope` binding run/project + target and
  separating host-owned `lane_paused = 1` operator gates from `-o` advisory `lane_paused = 0`
  posts) ensures an advisory post can **never** collide with, shadow, or suppress an operator gate.
  - **Host-stamped identity.** `owner_scope`, `source_kind` and `source_id` are stamped by
    `oc_daemon` from the authenticated principal, never taken from a request field. A `-o` post
    can only produce `source_kind = 'orchestrator_advisory'`, so it cannot squat the dedupe key of a
    host notice (budget-exhausted, drift, coalescer) or of an operator gate. A dedupe hit on a row
    of another `source_kind` is a denied write, never an update.
  - **Status vocabulary.** `open | resolved | superseded | expired | auto_resolved`. A snoozed item
    stays `status = 'open'` with `snooze_until` set, so snoozing cannot escape the partial unique
    index. The read projection spike
    ([inbox-read](spikes/n/inbox-read/WALKTHROUGH.md)) uses a standalone `inbox.sqlite` store,
    different table/status names, and a 6-field review pin; reconciling it with `$STATE/registry.sqlite`
    and the Wave 1 resolve contract is a Wave 1 Gate 1 item (see
    [Wave 1 boundary](#wave-1-boundary-for-the-human-inbox)).
  - Only the host `WorkflowEngine` may set `lane_paused = 1` and attach an `OPERATOR_ONLY`
    awakeable, backed by `CHECK (lane_paused = 0 OR source_kind = 'host_workflow_engine')`. `-o`'s
    `inbox_post` creates advisory (`lane_paused = 0`) items only.
  - **Single source of truth for the awakeable.** `workflow_awakeables`
    ([prd_n1 §4](prd_n1.md#4-durable-event-sourced-sqlite-kernel--single-owner-lane-leases-oc_registrypy))
    owns `awakeable_token_hash`. `awakeable_ref` on `human_inbox_items` is a foreign key to
    `workflow_awakeables` and does not duplicate the hash.
  - **`expected_lane_seq` is per lane.** `workflow_seq` / `expected_lane_seq` is maintained per
    `(run_id, lane_key)` and advances only on that lane's own transitions (never the run-level
    `last_event_seq`), so sibling-lane progress never supersedes an open gate.
- **Idempotent inbox verbs (ported cleanly from `fm-inbox.sh` + `fm-captain-hold.sh`):**
  - `note` (idempotent `request_id`, coalesced single wake), `reply` (sequence-stamped),
    `receipts` (bounded cursor view), `ready` (read-only readiness projection), `status`
    (zero-wake read), `ask` (isolated side question without derailing the active workflow),
    `captain_hold`, `snooze(until)`.
  - **`captain_hold` is restricted to host/operator control.** It pauses only the specified lane
    while sibling lanes continue, and exists only as a host-declared `human_gate_async` stage or
    an operator action in Trusted Host Chrome. `-o` and sandbox agents cannot create or lift a
    lane-pausing item.
  - **Closed advisory actions.** Items posted by `-o` carry only the closed advisory action enum
    `ack | dismiss | reply_note`. Any authored option text renders as labelled authored text (§4)
    and never defines a custom `action_id` or host action label.
- **Self-healing auto-resolve (corroborated progress only):** Items carrying an
  `auto_resolve_guard` (e.g., stuck-lane escalation) transition to `auto_resolved` **only** on
  independent host-verified task progress (never a worker-supplied `turn_completed` frame alone)—
  archived with full audit history so stale items never pile up. Auto-resolve is **forbidden** on
  `lane_paused = 1` / `OPERATOR_ONLY` items: only an operator `HumanDecisionReceipt` may consume a
  gate awakeable.
- **Display-bound TOCTOU pinning & immutable gate-post snapshot (Trap T7):**
  Every `human_inbox_items` update increments `item_revision` and recomputes `content_digest`
  (SHA-256 over canonical title, summary, evidence, and actions). Actionable review gates pin an
  immutable host snapshot taken at gate-post so click-time resolution performs zero container
  execution:
  1. **Snapshot at gate-post (outside any SQLite write transaction).** Before `WorkflowEngine`
     posts a `human_gate_async` item, a hardened `:ro` containerized probe (`tree_run`-like:
     `--network=none`, hard timeout, pids and memory limits, `:ro` sandbox mount,
     `GIT_NO_REPLACE_OBJECTS=1`, `--no-ext-diff --no-textconv`, no `refs/replace`/alternates/grafts,
     hooks and fsmonitor disabled, output parsed as untrusted hex-only identifiers) exports the
     pinned commit, tree, and base-relative diff into host-owned `0o400` `$STATE/inbox-spool/`
     (mounted `:ro` at `/run/oc-inbox/` when staged for a container) without ever running host `git`
     inside `~/opencode-sandbox`. The host hashes the immutable spool to compute
     `expected_artifact_digest`. **The diff displayed to the operator is generated strictly from
     that immutable spool, never from the live repository.** If the probe fails, no gate is posted
     and the step fails closed.
  2. **Display-bound click submission.** When the operator clicks **Approve / Resolve** in Trusted
     Host Chrome, the UI MUST submit **what the operator actually saw**:
     `(item_id, displayed_item_revision, action_id, expected_lane_seq, displayed_content_digest,
     expected_repo_id, expected_base_commit_sha, expected_commit_sha, expected_tree_oid,
     expected_artifact_digest, daemon_incarnation, session_generation)`.
  3. **Atomic verification in one `BEGIN IMMEDIATE` transaction (zero container exec at click time).**
     `oc_daemon` atomically verifies ALL of the following before consuming the `OPERATOR_ONLY`
     awakeable or committing `HumanDecisionReceipt`:
     - `daemon_incarnation` and `session_generation` match the live operator session;
     - The displayed card pins (`displayed_item_revision`, `displayed_content_digest`,
       `expected_lane_seq`) match the live `human_inbox_items` row;
     - The selected `action_id` belongs to the exact action list declared in that
       `displayed_item_revision`;
     - The submitted `(expected_repo_id, expected_base_commit_sha, expected_commit_sha,
       expected_tree_oid, expected_artifact_digest)` match the item row, and the immutable host
       spool still hashes to `expected_artifact_digest`;
     - For workflow-gated items, the live `workflow_runs` status is `'running'` (if paused, fail
       closed with `RUN_PAUSED`), the lane is **still positioned on the exact awaiting
       `(lane_key, step_id, expected_lane_seq)`**, and it **still owns the exact same live,
       unconsumed, unexpired (`consumed_at IS NULL AND now < expires_at`) `OPERATOR_ONLY` awakeable**
       bound to that inbox item (never satisfied by matching a stale inbox row after the lane has
       advanced, timed out, migrated, completed, or been revoked).
     If **any** check fails (`STALE_ITEM_REVISION`, `INVALID_ACTION_FOR_REVISION`,
     `STEP_SUPERSEDED`, `AWAKEABLE_EXPIRED`, `RUN_PAUSED`, `SESSION_FENCED`, or `TARGET_CHANGED`),
     the transaction rolls back and fails closed: **an unchanged card for a superseded, expired, or
     paused step MUST produce zero awakeable consumption, zero `HumanDecisionReceipt`, and zero
     forwarded `inbox_resolution` directive.** After rollback, rejected resolve attempts commit a
     separate non-receipt audit write (`inbox_resolve_rejected` with the failure code).
  4. **Downstream binds the immutable snapshot.** The verified `(commit_sha, tree_oid,
     artifact_digest)` and immutable spool reference are bound into the resumed workflow bindings so
     downstream steps operate exclusively on that pinned snapshot (never floating `HEAD`). If live
     `HEAD` advances after gate-post, the UI shows `"HEAD moved"` as an informational badge only;
     re-pinning occurs only when the engine posts a new gate.
  5. **Paused runs & supersession.** While a run is `paused` (Option A restart, degraded-store halt,
     host sleep), awakeable expiry and `on_timeout` are suspended, and on resume `expires_at` is
     extended by the paused duration (preserving remaining active TTL) so an overnight restart
     cannot immediately expire or fail open gates upon resume. Any lane advance, timeout, migration,
     completion, or revocation marks the bound inbox item `superseded` (or `expired`) in the same
     SQLite transaction that invalidates its awakeable.
- **Auditable decision receipts & strict provenance preservation on forwarding:** Resolving a
  Tier-B item writes an append-only `HumanDecisionReceipt(operator_session, item_id,
  verified_item_revision, verified_content_digest, workflow_run_id, lane_key, step_id,
  expected_lane_seq, awakeable_token_hash, spec_digest, verified_repo_id,
  verified_base_commit_sha, verified_sha, verified_tree_oid, verified_artifact_digest, action_id,
  resolution_note_digest, ts)` into `audit_log`, records a `human_inbox_resolved` projection event
  on `oc_daemon`, and atomically consumes any bound `OPERATOR_ONLY` `workflow_awakeables` token.
  - **Wave 1 forwarding boundary:** `inbox_resolution` forwarding via `oc_hub` is **absent in
    Wave 1** (resolution reaches `WorkflowEngine` solely via the consumed awakeable). Wave 2 adds
    forwarding alongside `-o` MCP tools, `CoordRole.WORKFLOW`, and `"inbox_resolution"` in
    `VALID_MSG_KINDS` (`oc_coord_contract.py` / `oc_address.py`).
  - **Wave 2 forwarding provenance:** When `-o` is subscribed in Wave 2, `oc_daemon` forwards the
    resolution via `oc_hub` (`msg_kind = "inbox_resolution"`). On forwarding, **only the
    authenticated `action_id` and operator-authored `resolution_note` carry `OPERATOR_DIRECTIVE`
    provenance**; any referenced advisory `summary_md` or `evidence_json` from the original item
    MUST stay quarantined inside 128-bit random-nonce `<oc-untrusted-data nonce="...">` blocks so
    untrusted text is never promoted to operator provenance.

#### Wave 1 boundary for the Human Inbox
- **Host producer, no `-o` tools:** `human_gate_async` posts the gate item and creates its
  `OPERATOR_ONLY` awakeable in the same SQLite transaction using an idempotent `dedupe_key` derived
  from `(run_id, lane_key, step_id, expected_lane_seq)`. The kernel and Inbox meet at one
  transactional interface (`post_gate` / `consume_gate`) with one owner for `registry.sqlite` DDL.
- **Operator consumer:** The typed resolve command lives in the shared UI contract
  ([Gap M3.6](prd_m3.md#concrete-gaps-and-checkboxes)), is denied on the agent-bridge channel
  ([prd_m3a2](prd_m3a2.md)), and carries the display-bound pin tuple and session/incarnation fences
  above.
- **Read projection:** Because the read-only spike's standalone `inbox.sqlite` admission rejects
  triggers, views, partial indexes, and non-core tables, the Wave 1 Gate 1 walkthrough reconciles
  it as an in-daemon reader over `registry.sqlite` reusing the spike's scrubbing, redaction,
  bounding, cursor, and pin helpers (with a dedicated inbox sequence counter bumped on inbox
  writes and pin versioning/mapping to `human_inbox_items`).

### 2. Declarative dashboard surfaces (`oc-ui@1`) — zero untrusted JS in Trusted Host Chrome

Instead of loading untrusted HTML/JS or per-card MCP App `ui://` iframes inside the operator chrome
(null-origin iframes stay strictly reserved for PTY and Browser Canvas per [prd_m3](prd_m3.md)),
`oc-ui@1` uses a constrained **A2UI-style declarative JSON projection** mapped onto a fixed
host-owned Svelte component catalog:

- **SQLite table (`dashboard_surfaces`):**
  `(workflow_run_id, surface_id, owner_kind, title, priority, spec_json, state_json, updated_at)`
  where `owner_kind IN ('workflow_default', 'orchestrator_overlay')` and `state_json <= 32 KiB`.
- **Closed Svelte component allowlist:**
  `status_card | metric_kpi | kv_table | lane_health_matrix | timeline_log | checklist_progress | sparkline_series | action_chips`
- **Strict `action_chips` split (prevents overlay clickjacking):**
  - On `owner_kind = "orchestrator_overlay"` surfaces: **strictly read-only navigation chips**
    (`open_thread`, `open_pty_observe`, `open_diff`, `open_inbox_item`)—zero state-mutating actions.
  - On immutable host-compiled `owner_kind = "workflow_default"` surfaces only: read-only navigation
    chips **plus** host-declared `workflow_signal` and `trigger_calibration_review` (which submits a
    Tier-A `oc_controller` proposal for a `CalibrationReplayGrant` and never mints grants directly)
    chips, always rendered with canonical host-derived action labels (never arbitrary `-o` text) and
    **never** `approve_controller_request` or `take_input_lease`.
- **Unforgeable provenance & strict Markdown AST:**
  These display labels preserve the existing `workflow_default` and `orchestrator_overlay`
  owner kinds and their respective permissions.
  - **`[Host-generated]`** surfaces compile directly from `workflow@1`, update from
    host-authoritative metrics with zero LLM tokens, and are **immutable** to `-o`. Because a
    workflow can be proposed by `-o`, the pill vouches only for the host-computed values and
    closed-enum action labels; authored surface titles and column labels still render as inert
    labelled text with the workflow's source label per [§4](#4-workflow-views-and-change-review).
  - **`[Orchestrator-authored]`** surfaces (max 8 per workflow run) are authored by `-o` via
    `dashboard_surface_upsert/patch`, rendered strictly via an inert Markdown AST with raw HTML
    disabled, `javascript:` / `data:` URLs rejected, and external `https:` image/media loads
    blocked (`img-src 'none'` / host-bundled local assets only) under Trusted Chrome's
    `default-src 'none'; script-src 'self'` CSP, and visually badged so `-o` can never spoof host
    telemetry or security approvals.

### 3. Orchestrator (`-o`) MCP tool surface & workflow skills

Exposed exclusively over `-o`'s private `0o700` UDS MCP socket (`SO_PEERCRED` + 256-bit incarnation
token + strict JSON + closed param allowlists; leaf sandboxes receive zero access):

| Namespace | MCP Tools | Guardrails |
|---|---|---|
| **Config (existing `prd_l`)** | `config_list/get/schema/diff/history/propose_revision(kind="workflow", ...)` | Human-gated via Tier-A `Approval Inbox` with 10 `SECURITY_DELTA_TRIGGERS`; `builtin/*` immutable. |
| **Workflow** | `workflow_plan_preview`, `workflow_start`, `workflow_status`, `workflow_signal`, `workflow_pause`, `workflow_resume`, `workflow_stop` | `observe_only` + `$0` spend auto-admits **only** when compiled reachable effects pass the observe-only allowlist (zero launches/patches/nudges/lane-pausing/factories), attaches strictly via a **nonexclusive observer subscription** (never acquiring or retaining `workflow_lane_leases`), and stays within `SubtreeBudget` and `max_active_workflow_runs` / rate limits; [scoped planning permission](prd_n1.md#scoped-planning-permission) is the only additional automatic start path and still requires a bound per-run lease. Other orchestrator starts and **every** live migration to a new digest require explicit Tier A review. `-o` may `pause`/`resume`/`stop`/`signal` **only** `-o`-owned runs (or allowlisted signals in `WorkflowRunLease`), never operator-owned supervisors. |
| **Metrics & Bearings** | `metrics_query`, `metrics_anomalies`, `fleet_bearings_snapshot(format="toon")` | Strictly read-only, enforcing per-record `(caller, run_id, SubtreeBudget, target_incarnation)` authorization on every row and aggregate input. TOON table emits **only** host-authoritative numeric/enum/validated-identifier fields (preventing TOON row spoofing); any opted-in untrusted snippets are emitted separately inside 128-bit random-nonce `<oc-untrusted-data nonce="...">` blocks. |
| **Human Inbox** | `inbox_post`, `inbox_list`, `inbox_get`, `inbox_note`, `inbox_receipts` | Per-record `(caller, run_id, SubtreeBudget, target_incarnation)` authorization on every read/write/note/receipt; rate-limited; partitioned `dedupe_key` prevents collision with operator gates; `<= 16 KiB`; `-o`'s `inbox_post` creates advisory (`lane_paused = 0`) items only. |
| **Dashboard** | `dashboard_surface_upsert`, `dashboard_surface_patch`, `dashboard_surface_delete` | Per-record `(caller, run_id, SubtreeBudget, target_incarnation)` authorization; restricted to `owner_kind="orchestrator_overlay"`, closed `oc-ui@1` catalog, read-only navigation `action_chips` only, max 8 overlays/run, `<= 32 KiB`; cannot modify `workflow_default` surfaces. |
| **Calibration** | `calibration_examples_query`, `workflow_calibration_propose_replay`, `workflow_calibration_replay` | Per-record `(caller, run_id, SubtreeBudget, target_incarnation)` authorization on every record, `sample_id`, and aggregate input (never `workflow_id` alone). Candidate preparation happens locally offline first via pure `compile_workflow_plan()`; `workflow_calibration_propose_replay` submits the exact outbound `rubric`/`choices` and `candidate_rubric_digest` to Tier A; `workflow_calibration_replay` requires that prior Tier-A `CalibrationReplayGrant`, verifies exact `candidate_rubric_digest` / `candidate_spec_digest`, route, model, and disclosure pinning (any candidate edit requires fresh Tier-A authority), and runs `OverlapCanaryScanner` on the final payload; tuning edits require a separate Tier-A `config_propose_revision` approval. |

**Compiled workflow `SKILL.md` (progressive disclosure):**
Each `workflow@1` references an `orchestrator_skill` staged `:ro` under `prd_l`'s existing
`orchestrator_skills` discovery tree at `/run/oc-config/skills/wf-<slug>/SKILL.md` (`O_NOFOLLOW`,
host-owned `0o700`/`0o600` source, 0 base tokens until invoked). The skill teaches `-o`:
1. Required `run_parameters` and how to invoke `workflow_plan_preview` / `workflow_start`.
2. How to read `fleet_bearings_snapshot(format="toon")` and `metrics_query` instead of polling raw
   threads.
3. Which `[Orchestrator-authored]` surface schema to maintain (e.g., milestone checklist or PR matrix)
   alongside the baked-in `[Host-generated]` health card.
4. How to post non-blocking advisory notices via `inbox_post` (`lane_paused = 0`) and monitor
   host-posted `human_gate_async` gates via `inbox_list` asynchronously while sibling lanes keep
   running.
5. How to run the human-triggered calibration/replay workflow when asked to tune classifier drift.

### 4. Workflow views and change review

Added on 2026-11-28, after the Gate 1 clearance recorded in [prd_n](prd_n.md); N0 reciprocal
review pass recorded on 2026-11-28 (visual/contract details still go through the Wave 0 design
supplement and [Gap M3.6](prd_m3.md#concrete-gaps-and-checkboxes) before UI build). Wave 1 views
cover the list, definition, and run views for built-in/operator workflows only and omit change
review and `-o`-proposed labels (Wave 2). The `oc-ui@1` surfaces in §2 show a run's status and
health. They do not show what a workflow is, where a run stands in it, or what a proposed change
would do. The locked dashboard design has only a specimen sheet of the eight surfaces
([prd_m3a1](prd_m3a1.md#design-supplement)).

All of these views are host-rendered Trusted Host Chrome. Host rendering establishes who drew a
view. It does not establish who wrote each string in it. A workflow can be proposed by `-o`, and
a run's log can carry sandbox output, so text an agent wrote reaches these views. Compiling or
approving a workflow does not turn its text into host text.

- **Host-derived, in the host's voice:** stage kind, effect names, security triggers, limits,
  digests, lease and approval state, and action labels. These come from closed enumerations and
  the compiled effect manifest, never from an authored field.
- **Authored or agent-originated, always inert and labelled:** as a general rule, **every string
  not drawn from a closed host enumeration or a host-computed number is authored-inert**—including
  workflow and stage names, `step_id`, `lane_key`, `instance_name`, descriptions, transition
  predicates and edge labels, `workflow_start` run parameters, `[dashboard.default_surface]`
  titles and column names, template ids and text, rubric text, `orchestrator_skill` slugs,
  step-log detail text, and every field of a proposed revision. Render these as escaped plain text
  in the bounded untrusted container, with a label naming the source: `built-in`,
  `operator-authored`, `operator-edited`, `proposed by -o`, `external peer`, or `sandbox output`.
  For workflows and revisions, the source label comes strictly from the config revision journal's
  `proposed_by_role` (plus `operator-edited` if modified by the operator), **never** from file
  location on disk (so approving a `-o`-proposed workflow into `$CONF_DIR/workflows/` never
  relabels it as `operator-authored`). They follow the anti-spoofing rules in
  [prd_m3a1](prd_m3a1.md#trusted-chrome-visual-language-anti-spoofing).
- **Kept distinct.** An authored label never stands in for an effect or approval label, and
  never takes the reserved glyphs, shapes or colours. In a diagram, the host draws each node's
  kind marker and the authored name sits beside it as labelled text.
- Add workflow names, stage/predicate/parameter strings, templates and log lines to the hostile
  fixtures, and check they cannot imitate a host label in the list, the diagram, the run view or
  the change review.

- **Workflow list & synchronized Fleet / Left-Nav filtering.** Available workflows and active
  runs, with owner (operator or `-o`), mode, autonomy level, status and lease state. Entering
  Workflows from the selector opens Definitions, the first tab. Runs comes second.
  View runs scopes the Runs tab to that workflow. Preserve explicit links into Runs.
  Keep direct links to a run, stage or revision. Put matching project queue rows below Runs.
  Give Fleet and the tree common Status, Workers, Projects and Workflows filters with an
  active count, readable scope summary and Clear. Filter state stays sticky and synchronized
  between left navigation and Fleet Overview. Viewing or editing a workflow automatically applies
  that workflow filter to left navigation so its sandboxes stay visible; the Orchestrator stays
  pinned, top-level project groupings remain visible, and hosts/remotes with no matching entries
  collapse out. Clicking a sandbox or thread displays its active workflow instance in detail with
  a direct link to the run view.
  Use a compact attributed inline workflow symbol and underlined name without a visible Open
  prefix; preserve its accessible action name and contextual return. Keep complete Attention
  icon-and-reason links separated by an 8 px gap, wrapping between complete groups.
- **Workflow definition (Option C — view-only diagram + disk file link + `/btw` staged edits).**
  A view-only diagram the host generates from the compiled plan
  ([prd_n1](prd_n1.md#authoring-surface-and-authored-deterministic-steps)): stages, lanes, gates
  and transitions. Each stage is marked as an LLM lane, a deterministic host action or a human
  gate. Beside it sit the reachable effects, the limits, the plan digest, and a clickable link
  opening the workflow file's host folder in the system file explorer for out-of-band editing.
  The host watches the file on disk and validates every save fail-closed, surfacing inline
  validation errors without activating an invalid definition. Use the nested
  [workflow editor](#editing-a-workflow-with-the-orchestrator) for in-app changes.
  Workflow controls and definition changes retain their separate approval requests.
- **Workflow run (Option A — diagram canvas + right-hand Node Inspector drawer).** The same
  diagram with the run's current position, per-lane state, and a right-hand Node Inspector drawer
  showing the selected stage's step log, status, and linked artifacts. Each lane links to its
  sandbox thread, each gate to its Human Inbox item or approval. `oc-ui@1` surfaces for the run
  appear here with their provenance pills. Let the operator close and reopen the inspector.
  Distinguish current position, inspected stage and keyboard focus. Return focus to the stage
  on dismissal. Keep a complete, expandable text view of transitions.
  Omit visible Inspect and Inspecting labels on stage nodes. Retain stage names and accessible
  names, pointer/hover/pressed feedback and a visibly selected inspector node. The current-stage
  double border and independent keyboard focus remain distinguishable, including on touch.
- **Start / Queue Run.** Use a dedicated [planning and draft page](prd_n4.md) with the
  protected approval in context. Let Request changes return feedback to the same planning
  thread. Retire the old request and require fresh review for changed inputs. Support multiple concurrent
  instances of the same workflow (each with its own `instance_name` and run parameters) while
  enforcing per-workstation and per-remote concurrency caps and orchestrator-managed queueing.
  An agent belongs to at most one owning workflow at a time. Separate agents on the same
  workstation or remote may run separate workflows. An orchestrator-of-orchestrators is deferred.
  The planning page, approval pane and queue show a `Blocked` state that disables
  `Approve & Start Run` while upstream blockers remain unresolved. Automated ingestion of
  external `blocked by` links (such as Jira) is deferred to a later PRD pass. Visual design for all views above stays with
  **Dashboard design** ([prd_m3a1](prd_m3a1.md#design-supplement)).
- **Change review (Wave 2 / [Gap M3.7](prd_m3.md#concrete-gaps-and-checkboxes)).** A proposed
  workflow revision arrives as a Tier A approval from `config_propose_revision`. Show what changed
  in the workflow's own terms: stages, transitions, effects, limits and templates added, removed or
  altered. Show the security triggers it raises
  ([prd_n1 §1](prd_n1.md#1-storage-mutability-and-oc_config_mcp-authoring-prd_l-parity)) and the
  diagram before and after, with changed elements marked by shape and label as well as colour.
  Render the diff, security triggers, and before/after diagrams strictly from the bound proposal
  digest (recomputing compiled effects and triggers on the host), with **no silent truncation** of
  authored templates, rubrics, or predicates (if any cannot be rendered in full, disable Approve).
  Approval enforces the `prd_l` base-revision/closure/compile-digest checks
  ([prd_l](prd_l.md#typed-host-config-mcp-surface-over-private-0o700-uds)) and binds to the exact
  revision and digest shown; approving a revision never migrates active runs, which stay pinned to
  their starting `spec_digest` until a separate Tier-A migration lease is approved
  ([prd_n1 §3](prd_n1.md#unified-rule-for-migration-restart--outstanding-effects-trap-t10--prd_m1-parity)).
  The shared flow for other configuration kinds is in
  [M3 §7](prd_m3.md#7-settings-proposed-changes-and-operator-only-secret-entry).

---

#### Editing a workflow with the orchestrator

- [ ] On Definitions, initially show multiple collapsed Extensions-style rows, with attributed
      name, effective revision and active count when supplied. Toggle from the whole summary in
      either state with one keyboard disclosure and announced expansion; independent controls
      do not toggle it. Expand in place for the description and aligned scope table, source
      version, usage and actions. Keep help and secondary evidence light. Identify the effective
      copy for the selected project. View opens the exact definition and revision named in that row. Keep a
      historical run’s pinned definition distinct from the copy used for new starts.
- [ ] Offer Edit global, Edit project copy or Copy to project and edit as applicable.
      For a new copy, select the destination and create a private working draft from the
      chosen source before editing. Show source and destination separately. The seed stays
      immutable. Publishing a new override or replacing a copy requires approval. Existing
      effective definitions stay active until then.
- [ ] Open **Workflows / Definitions / PRD delivery pipeline / Edit** as a nested page.
      Keep Start / Queue run on the definition page and out of Edit. Show the edit target,
      current revision and recipient above a dedicated `/btw` conversation. Use an authorized
      project orchestrator for its project or an authorized workstation orchestrator for
      the selected scope. Editing a workflow never starts a [planning workflow](prd_n4.md).
- [ ] Attach the target before every message as visible, read-only context supplied by the
      host. For example, **Edit PRD delivery pipeline · Project crew-demo · Base revision 4**.
      The operator edits only the request, such as “Ask for review again after a failed retry.”
      Bind the workflow identity, scope, base revision and current draft to the tool request
      independently of prompt text. Recheck permissions and target on every proposal.
      Text in a message cannot retarget the draft. Changing scope requires explicit selection
      and a separate edit context. If the base changes, stop and compare before continuing.
- [ ] Show the conversation and cumulative Before / After diff on the same page. Update the
      comparison below the conversation after each successful edit against the original base.
      Preserve the last valid diff on failure and explain which request failed. Include stages,
      transitions, prompts, effects, limits, grants and leases. On narrow screens preserve
      both views and return focus when moving between them. Elsewhere in Threads, show the
      same conversation with compact tool results and a link to the current comparison.
- [ ] Stage for approval defers review. Review and approve now opens the same bound change
      in the protected Approval Inbox pane. Follow the change review rules above. Every
      changed candidate invalidates the previous review. Cancel returns to the initiating
      definition or row without publishing. Approval updates the effective revision and
      notifies the main orchestrator. Further edits start from the newly approved base.
- [ ] Verify a new project copy, a Global edit, two follow-up requests, a failed edit,
      a conflicting external save, a stale approval and a successful resubmission. Check
      that an existing run keeps its original revision throughout.

#### Navigation and review outcomes

- [ ] Place breadcrumbs above the title to show the object hierarchy. Show **Return to**
      only for an actual detour, including a prefiltered primary view reached from another
      section. Ordinary top-level navigation and tab switches create no return link.
      In a sandbox’s Workflow tab, place one Open active step action beside the stage name.
      Return restores the originating sandbox or thread and tab. Breadcrumbs still lead up
      through the run, workflow and Definitions.
      Omit repeated Settings and tab breadcrumbs on primary Settings tabs; keep nested
      destinations and genuine detours. Align proportional breadcrumb links, separators,
      source labels and monospaced names, and align Health with its snapshot timestamp.
- [ ] Use a single contextual pane for stage inspection, evidence, lease approval and inbox
      content. A new explicit selection replaces unrelated content in either direction. On
      tab, project, thread, artifact or inbox changes, dismiss stale context and focus the new
      destination. Preserve unsent drafts by exact target, selected versus current stage,
      filters and scroll on a genuine return. Close or Escape restores the latest opener.
      Switching never approves, cancels or releases a persistent hold. Remask secret values
      before scope changes, including mobile panes.
- [ ] Give each project a right-aligned hammer named Edit project plus the project name.
      It opens Settings → Projects with that project expanded, focused and visible; it does
      not toggle the project folder. Return to that initiating control with its prior view
      and filters. Use whole-summary disclosures for project rows with independent copy,
      explorer and other controls. Link orchestrator names directly to their threads and
      keep pinned Root separate from safely confirmed removable project entries.
- [ ] Name a genuine Browser detour Return to Workspace Browser and restore its capture and
      position. Show a green play with Live, changing to a red square with Stop on hover or
      keyboard focus and offering a discoverable touch equivalent. Only explicit activation
      stops observation; preserve reconnect, provenance and checkpoint links.
- [ ] Keep the header lists distinct from scoped entry. From Fleet, a run row, thread or stage,
      select the exact request or gate. For several matches show a scoped list. For absent
      identifiers explain unavailable details. Restore the invoking row or message, filters,
      stage, expansion, scroll and focus. Include browser Back and keyboard dismissal.
- [ ] Show pending approvals first. **Show resolved** reveals separate read-only history with
      target, outcome, time and available receipt. Require review of the exact current inputs,
      effects and security changes. In a refreshed batch rebuild eligible and excluded runs,
      reasons, counts, heads and identity together. A superseded card cannot be re-enabled
      on the same stale evidence. Route a single paused gate to its own lease.
- [ ] Expand each Human Inbox item directly below its row. Show the requested action,
      author, warning severity, evidence summary and Full evidence link. Put base commit,
      commit, tree, digests and review pin in Full evidence. Keep the exact evidence available
      before deciding. Reply goes to the author. Open conversation goes to the blocked step.
      Explain a two-nudge advisory separately from a decision. Require all distinct evidence pages
      before a positive decision. For oversized evidence offer only allowed negative actions
      and explain how to request a smaller submission. An artifact link cannot unlock approval.
      A replacement revision resets viewed evidence. Show success only for the matching
      outcome and receipt. On a changed PR head return to verification. Keep pinned workflow
      evidence independent of unrelated live head movement.
- [ ] Show every queue entry on its run, a single-project eligible group on its project and
      a single eligible sandbox in that sandbox. Distinguish waiting for capacity, approval,
      human action and execution. Keep queued or blocked states out of running counts.

## Concrete checkboxes and open decisions

The order these are delivered in is in [prd_n](prd_n.md#delivery-order). The Human Inbox and the
minimal crew pipeline come first. Backend Gate 1 design for `dashboard_surfaces` (`oc-ui@1` store
and TOCTOU verification) and per-record-authorized `-o` MCP tools is documented in
[N3_SURFACES_MCP_GATE1_WALKTHROUGH.md](spikes/n/N3_SURFACES_MCP_GATE1_WALKTHROUGH.md) (default-deny
capability gates keep the project-scoped overlay decision below open).

- [ ] Build the [workflow list, definition and run views](#4-workflow-views-and-change-review)
      (Wave 1) and the change review (Wave 2), from the
      [design supplement](prd_m3a1.md#design-supplement).

- [ ] Add `dashboard_surfaces`, `dashboard_surface_seq`, `metrics_rollups_by_target`, and
      `human_inbox_notes` STRICT tables + surface TOCTOU verification in `oc_workflow/store.py` and
      `oc_workflow/surfaces.py` (building on `human_inbox_items` and `HumanDecisionReceipt` already
      landed in `oc_workflow/store.py` / `oc_workflow/inbox.py` in Wave 1B/1C; see
      [N3_SURFACES_MCP_GATE1_WALKTHROUGH.md](spikes/n/N3_SURFACES_MCP_GATE1_WALKTHROUGH.md)).
- [x] Wave 1C: item-local `gate_kind` and `audience_role` columns, the resolver-role mapping, separate
      stored and projected digests, the `inbox_resolve` classifier order, replacement identity
      with history and current-item indexes, and a compile-time rule that every `code_review` gate
      offers `reject`. Decided by the maintainer on 2026-11-29; see
      [Wave 1 walkthrough §3.6](spikes/n/WAVE1_GATE1_WALKTHROUGH.md#6-maintainer-rulings-2026-11-29-inbox-item-authority-digests--replacement-identity-wave-1c)
      (implemented in PR #215).
- [ ] Expose per-record-authorized `workflow_*`, `metrics_*`, `fleet_bearings_snapshot`, `inbox_*`,
      `dashboard_*`, and `calibration_*` MCP tools over `-o`'s private `0o700` UDS server via
      `oc_workflow/mcp_server.py` and `oc_workflow/mcp_tools.py` (`config_*` stays under [prd_l](prd_l.md);
      see [N3_SURFACES_MCP_GATE1_WALKTHROUGH.md](spikes/n/N3_SURFACES_MCP_GATE1_WALKTHROUGH.md)).
- [ ] Build Trusted Host Chrome views in the shell the
      [control-plane decision](prd_m.md#control-plane-decision) selects: the
      [M3b Tauri](prd_m3b.md) app if Tauri qualification passes, the
      [M3a loopback](prd_m3a.md) dashboard first if it fails. Either needs the shared frontend
      qualification first. The views are:
      `Tier B Human Inbox` drawer (strictly separate from `Tier A Approval Inbox`), `Tier C Health
      Ribbon`, `Workflows` panel, and closed `oc-ui@1` Svelte component catalog with provenance pills.
- [ ] **(open; not decided for a release)** Attended CLI `inbox list`, `inbox inspect` (including
      terminal-safe inspection of stored unverified pins on anomaly items), and `inbox decide`
      commands for Tier B human inbox items: no attended CLI inbox commands exist yet; design and
      release scoping remain open pending Gate 1 review. Until shipped, host and dashboard copy must
      not direct operators to an unavailable CLI command.
- [x] Author minimal `builtin/prd-delivery-pipeline.toml` + `SKILL.md` (Wave 1: single `ship_lane`,
      one `safe_run` verification step, and one non-blocking `human_gate_async` gate; implemented
      in `oc_workflow/builtin_pipeline.py`, PR #126).
- [ ] Extend `builtin/prd-delivery-pipeline.toml` + `SKILL.md` (Wave 2: parallel implementor /
      adversarial-reviewer lanes and scout lane).
- [ ] **(later PRD pass)** External issue-tracker
      `blocked by` ingestion (e.g., Jira) driving the `Blocked` queue state automatically, and
      orchestrator-of-orchestrators coordination.
- [ ] **(decision needed)** Should `-o` be allowed to register `[Orchestrator-authored]` dashboard
      surfaces *outside* an active workflow run (e.g., an ad-hoc project status card), or only bound
      to a `workflow_run_id`?
  - **Option A (Recommended):** Allow both workflow-bound overlays and a small bounded set (max 4)
    of project-scoped `-o` overlays under the exact same closed `oc-ui@1` catalog and
    `[Orchestrator-authored]` provenance badge.
    - *Pros:* Lets `-o` surface ad-hoc fleet/project trackers even when no formal `workflow@1` run
      is active.
    - *Cons:* Requires a project-level cleanup rule when all sandboxes in a project stop.
    - *Effort:* ~0.5 days extra.
  - **Option B:** Restrict `dashboard_surface_upsert` strictly to active `workflow_run_id`s.
    - *Pros:* Tighter lifecycle coupling (surfaces clean up automatically when workflow completes).
    - *Cons:* Less flexible for ad-hoc orchestrator sessions.
    - *Effort:* ~0 days extra.
