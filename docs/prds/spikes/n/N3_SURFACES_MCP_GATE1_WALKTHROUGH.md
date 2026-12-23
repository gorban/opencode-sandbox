# PRD N3 Backend Surfaces & Per-Record-Authorized MCP Tools — Gate 1 Design & Security Walkthrough

- **Status:** Gate 1 design review (precedes Gate 2 production implementation PR)
- **Parent PRDs:** [prd_n.md](../../prd_n.md), [prd_n2.md](../../prd_n2.md), [prd_n3.md](../../prd_n3.md), [prd_m3a2.md](../../prd_m3a2.md)
- **Predecessors (merged on `main`):**
  - Wave 1A–1C (`#118`, `#126`, `#215`) — `oc_workflow/` statechart kernel, `HumanInboxService` (`oc_workflow/inbox.py`), immutable spool pinning (`oc_workflow/spool.py`), `DashboardWireAdapter` (`oc_workflow/dashboard_adapter.py`), and Option A restart controller (`oc_workflow/restart.py`).
  - Wave 1D (`#242`, [WAVE1D_GATE1_WALKTHROUGH.md](WAVE1D_GATE1_WALKTHROUGH.md)) — `oc_controller.py` `format_version = 2` covered bodies and DP-47 `CLOCK_BOOTTIME` dual-clock expiry.
  - Wave 2A–2B (`#251`, `#263`, [WAVE2A_GATE1_WALKTHROUGH.md](WAVE2A_GATE1_WALKTHROUGH.md), [WAVE2B_GATE1_WALKTHROUGH.md](WAVE2B_GATE1_WALKTHROUGH.md)) — `HostMetricsAggregator` & `metrics_rollups` (`oc_workflow/metrics.py`), observe-only supervisor runtime, and production `oc_controller.py` supervision leases.
  - Wave 2C (`#269`, `#276`, [WAVE2C_GATE1_WALKTHROUGH.md](WAVE2C_GATE1_WALKTHROUGH.md)) — typed stage contracts, host-generated Mermaid diagram (`oc_workflow/diagram.py`), `scout_lane` / `parallel_lanes`, and SQLite workflow queue (`oc_workflow/queue.py`).
  - Wave 2D Gate 1 (`#364`, [WAVE2D_GATE1_WALKTHROUGH.md](WAVE2D_GATE1_WALKTHROUGH.md)) — live statechart-v2 dispatch-loop design, durable quota reservations, and Option B `orchestrator_pick_from_pool` (Gate 2 implementation composes additively with this walkthrough regardless of merge order).
  - Wave 3A (`#274`, [WAVE3A_GATE1_WALKTHROUGH.md](WAVE3A_GATE1_WALKTHROUGH.md)) — `CoordRole.WORKFLOW` hub dispatch, live `nudge_bounded` / `orchestrator_signal` supervision actions, `CalibrationCallerContext`, per-record `calibration_examples_query`, and Tier-A `CalibrationReplayGrant` replay (`oc_workflow/calibration.py`).
- **Rule:** Clear independent security review and general PR-style review on this Gate 1 walkthrough before writing any Gate 2 production code.

---

## 1. Scope, Open-Decision Boundary & Untouched Seams

### 1.1 Gate 2 Backend Deliverables (Covered by This Gate 1 Walkthrough)

This walkthrough specifies the backend storage, TOCTOU verification, wire projection seam, and per-record-authorized `-o` MCP tool contracts for [prd_n3.md](../../prd_n3.md) §2–§3:

1. **Additive STRICT SQLite tables & TOCTOU verification (`oc_workflow/store.py`, `oc_workflow/surfaces.py`, `oc_workflow/metrics.py`, `oc_workflow/inbox.py`):**
   - Add four STRICT SQLite tables (`dashboard_surface_seq`, `dashboard_surfaces`, `metrics_rollups_by_target`, `human_inbox_notes`) registered in `WORKFLOW_STRICT_TABLES` (`oc_workflow/store.py`) via idempotent additive migration (`_collect_missing_wave1d_tables` + post-create seed/indexes) with **zero new SQLite triggers** (preserving `detect_inbox_schema_mode` / `verify_sqlite_schema_hygiene`).
   - Store both host-generated `[Deterministic Workflow]` health cards (`owner_kind = 'workflow_default'`, zero LLM tokens, strictly immutable to `-o`) and bounded `[Orchestrator Overlay]` panels (`owner_kind = 'orchestrator_overlay'`, strictly max `8` per workflow run and max `4` per project when project-scoped overlays are explicitly enabled by host policy).
   - Enforce the closed `oc-ui@1` 8-component catalog (`status_card | metric_kpi | kv_table | lane_health_matrix | timeline_log | checklist_progress | sparkline_series | action_chips`) matching `apps/dashboard/src/lib/contract/schema/surface.schema.json` and `common.schema.json` byte-for-byte in structure, item/length bounds, `owner_kind` / `kind` tags, and read-only `action_chips` splitting.
   - Close `spec_json` completely (`additionalProperties = False`; never caller-supplied on overlays), enforce strict JSON schema validation, nesting depth cap (`<= 6`), payload size caps (`spec_json <= 8192` bytes, `state_json <= 32768` bytes), strict plain-text rejection of raw HTML/XML tags, entities, URI schemes, protocol-relative URLs, Markdown link/image embeds, framing tags, and prototype-pollution keys, scope-bound target resolution with uniform opaque refusal (`SURFACE_TARGET_FORBIDDEN`), and strict dual-CAS TOCTOU protection where creation requires both expected values absent (`None`, `None`) while existing-row `upsert`, `patch`, and `delete` require both `expected_revision` and `expected_content_digest` (rejecting partial pairs fail-closed).
   - Align cleanly with `human_inbox_items` (`oc_workflow/inbox.py` and `oc_workflow/spool.py`): `open_inbox_item` chips reference validated inbox IDs within both the surface's scope and the caller's `SubtreeBudget`, and `surfaces.py` never weakens or duplicates `human_inbox_items` or `workflow_awakeables` authority.
2. **Per-record-authorized host MCP UDS server & tool contracts (`oc_workflow/mcp_server.py`, `oc_workflow/mcp_tools.py`, `oc_workflow/inbox.py`, `oc_workflow/restart.py`):**
   - Implement both the production host-side private `0o700` UDS transport server (`oc_workflow/mcp_server.py`: `OrchestratorMcpUdsServer`, `bind_orchestrator_mcp_session`, and `McpCallerContextResolverPort` enforcing kernel `SO_PEERCRED`, per-incarnation 256-bit constant-time token verification, strict `Content-Length`/JSON-RPC 2.0 framing, live per-request `McpCallerContext` derivation, and clean teardown) and the closed, schema-validated MCP dispatcher (`oc_workflow/mcp_tools.py`) exposed exclusively to `-o` (`CoordRole.ORCHESTRATOR` / `Principal(role=Role.ORCHESTRATOR, channel="orchestrator_mcp")`; leaf sandboxes and untrusted callers fail closed unconditionally).
   - Provide closed request/response contracts for five namespaces:
     - `workflow_*`: `workflow_plan_preview`, `workflow_start`, `workflow_status`, `workflow_signal`, `workflow_pause`, `workflow_resume`, `workflow_stop`
     - `metrics_*` & bearings: `metrics_query`, `metrics_anomalies`, `fleet_bearings_snapshot`
     - `inbox_*`: `inbox_post`, `inbox_list`, `inbox_get`, `inbox_note`, `inbox_receipts`
     - `dashboard_*`: `dashboard_surface_upsert`, `dashboard_surface_patch`, `dashboard_surface_delete`, `dashboard_surface_list`
     - `calibration_*` (delegating directly to Wave 3A `oc_workflow/calibration.py`): `calibration_examples_query`, `workflow_calibration_propose_replay`, `workflow_calibration_replay`
   - Enforce host-derived per-record `(caller, run_id, project_id, SubtreeBudget, target_incarnation)` authorization on every row, write, and aggregate input (withholding run-wide unattributed aggregates such as `cumulative_usage` and host-generated `workflow_default` aggregate surfaces unless `caller.live_subtree_targets` covers every contributing target of the run); verified live `WorkflowRunLeaseGrant` checks for signals/resume; host-authoritative provenance on every metric/status field; zero secret/credential/env/private-path leakage; strict Tier A / Tier B / Tier C separation; and bounded pagination, payload caps, and per-caller rate limiting.
3. **Read-only wire projection seam (`oc_workflow/dashboard_adapter.py`):**
   - Add read-only `run_surfaces_page(...)` aligned 1:1 with `queries.schema.json` DP-05 (`query.run.surfaces` / `data_run_surfaces`: 1 surface per page with opaque string cursor) plus a separate `project_surfaces_page(...)` for project-scoped overlays when enabled, projecting `dashboard_surfaces` rows directly into `surface.schema.json` (`Authored` / `Withheld` wrappers from `common.schema.json`), with zero edits to `apps/dashboard/`.

### 1.2 Explicit Respect for Open Decision (`prd_n3.md#concrete-checkboxes-and-open-decisions`, line 386)

[prd_n3.md](../../prd_n3.md#concrete-checkboxes-and-open-decisions) (line 386) carries an open `(decision needed)` question on whether `-o` may register `[Orchestrator Overlay]` surfaces *outside* an active workflow run (Option A: allow up to 4 project-scoped overlays; Option B: restrict `dashboard_surface_upsert` strictly to active `workflow_run_id`s).

**Gate 1 resolution without pre-deciding:**
- The schema supports both `scope_kind = 'workflow_run'` (bound to `workflow_run_id`) and `scope_kind = 'project'` (bound to `project_id`, `workflow_run_id IS NULL`, strictly capped at `MAX_PROJECT_OVERLAYS_PER_PROJECT = 4`).
- `SurfaceService` accepts an immutable host-owned `SurfacePolicyConfig` whose defaults are **strictly default-deny**:
  ```python
  @dataclass(frozen=True, slots=True)
  class SurfacePolicyConfig:
      orchestrator_overlays_enabled: bool = False
      orchestrator_project_overlays_enabled: bool = False
  ```
- Until operator policy explicitly enables `orchestrator_overlays_enabled = True`, every `-o` overlay write (`dashboard_surface_upsert`, `dashboard_surface_patch`, `dashboard_surface_delete`) fails closed with `WorkflowPolicyError("ORCHESTRATOR_OVERLAYS_DISABLED", ...)`.
- Even when `orchestrator_overlays_enabled = True`, `scope_kind = "project"` writes remain **denied by default** (`WorkflowPolicyError("PROJECT_OVERLAYS_DISABLED", ...)`) until the operator resolves the open `(decision needed)` item in [prd_n3.md](../../prd_n3.md#concrete-checkboxes-and-open-decisions) (choosing Option A enables `orchestrator_project_overlays_enabled = True` with automatic project-stop cleanup; choosing Option B leaves it permanently `False`).
- Host-compiled `[Deterministic Workflow]` (`owner_kind = 'workflow_default'`) surfaces and read-only projections operate unconditionally regardless of the overlay capability flags.

### 1.3 Explicit Non-Goals & Untouched Seams

- **Zero edits to `apps/dashboard/**` or `tools/dashboard/**`:** `apps/dashboard/src/lib/contract/schema/surface.schema.json`, `common.schema.json`, and `queries.schema.json` are treated strictly as read-only contract references.
- **Zero edits to `oc_controller.py`, `oc-sandbox`, `oc-bridge.py`, `oc_providers/`, or offline synthetic proof modules in `oc_orchestrator/`:** No new `oc_controller` grant kinds are introduced; Tier-A proposals reuse existing `WorkflowRunLease` and `CalibrationReplayGrant` flows. On current `main`, `oc-orchestrate.py` only runs `--synthetic-check` and intentionally exits `live_route_unqualified` (exit 2) for live `-o` launches pending separate live-orchestrator qualification (PRD I / L / M). Gate 2 therefore delivers the complete production host UDS server, peer/token authentication, live `McpCallerContext` resolver, and teardown entrypoint in `oc_workflow/mcp_server.py` (with end-to-end `AF_UNIX` refusal tests in `tests/test_oc_workflow_mcp_server.py`) and specifies the exact 3-step live-launcher attachment contract (§3.1) for `oc-orchestrate.py` / `oc_orchestrator/` once live `-o` launch qualification opens.
- **No `config_*` MCP duplication:** `config_list/get/schema/diff/history/propose_revision` remain owned by `prd_l` (`oc_config_mcp.py`).
- **No Tier-A grant minting or Tier-B gate resolution via `-o` MCP:** `-o` cannot approve any Tier-A request, resolve any `OPERATOR_ONLY` Human Inbox item, create a `HumanDecisionReceipt`, set `lane_paused = 1`, or attach an awakeable.
- **No UI SDK DOM bridge (`prd_m3a2`):** The browser-side agent UI bridge stays separate under [prd_m3a2.md](../../prd_m3a2.md); `oc_workflow/mcp_server.py` and `oc_workflow/mcp_tools.py` serve strictly the host-side `-o` UDS MCP channel.

---

## 2. Additive STRICT SQLite Store & TOCTOU Verification

### 2.1 Additive STRICT SQLite DDL & Migration Hygiene (`oc_workflow/store.py`)

All four new STRICT tables are registered in `WORKFLOW_STRICT_TABLES` (`oc_workflow/store.py`) and created idempotently during both fresh initialization and existing-DB migration (`_collect_missing_wave1d_tables` + post-create seed/indexes) with `PRAGMA foreign_keys = ON`.

**Trigger hygiene invariant:** **ZERO new SQLite triggers** are created anywhere in `main.sqlite_master`, preserving `detect_inbox_schema_mode` and `verify_sqlite_schema_hygiene` (`oc_workflow/store.py`). Immutability of `workflow_default` rows against `-o` is enforced in `SurfaceService` plus read-time `content_digest` verification.

```sql
-- 1. Monotonic sequence counter for dashboard surface projections & invalidation cursors
--    Seeded on both fresh DB init AND migrated DBs inside _collect_missing_wave1d_tables post-create hook.
CREATE TABLE IF NOT EXISTS dashboard_surface_seq (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    last_seq    INTEGER NOT NULL DEFAULT 0 CHECK (last_seq >= 0)
) STRICT;

INSERT OR IGNORE INTO dashboard_surface_seq (id, last_seq) VALUES (1, 0);

-- 2. Declarative oc-ui@1 dashboard surfaces (workflow_default + bounded orchestrator_overlay)
CREATE TABLE IF NOT EXISTS dashboard_surfaces (
    surface_uid          TEXT PRIMARY KEY,
    scope_kind           TEXT NOT NULL CHECK (scope_kind IN ('workflow_run', 'project')),
    workflow_run_id      TEXT REFERENCES workflow_runs(run_id) ON DELETE RESTRICT,
    project_id           TEXT,
    surface_id           TEXT NOT NULL,
    owner_kind           TEXT NOT NULL CHECK (owner_kind IN ('workflow_default', 'orchestrator_overlay')),
    owner_principal      TEXT NOT NULL,
    source_label         TEXT NOT NULL CHECK (source_label IN (
                             'builtin',
                             'operator',
                             'orchestrator'
                         )),
    component_kind       TEXT NOT NULL CHECK (component_kind IN (
                             'status_card',
                             'metric_kpi',
                             'kv_table',
                             'lane_health_matrix',
                             'timeline_log',
                             'checklist_progress',
                             'sparkline_series',
                             'action_chips'
                         )),
    title                TEXT NOT NULL CHECK (length(CAST(title AS BLOB)) <= 800),
    priority             INTEGER NOT NULL CHECK (priority >= 0 AND priority <= 1000),
    surface_revision     INTEGER NOT NULL DEFAULT 1 CHECK (surface_revision >= 1),
    content_digest       TEXT NOT NULL CHECK (
                             length(content_digest) = 64
                             AND content_digest NOT GLOB '*[^0-9a-f]*'
                         ),
    spec_json            TEXT NOT NULL CHECK (length(CAST(spec_json AS BLOB)) <= 8192),
    state_json           TEXT NOT NULL CHECK (length(CAST(state_json AS BLOB)) <= 32768),
    surface_seq          INTEGER NOT NULL CHECK (surface_seq >= 1),
    created_at_us        INTEGER NOT NULL CHECK (created_at_us >= 0),
    updated_at_us        INTEGER NOT NULL CHECK (updated_at_us >= 0),
    -- Scope invariants: exactly one scope target is populated
    CHECK (
        (scope_kind = 'workflow_run' AND workflow_run_id IS NOT NULL AND project_id IS NULL)
        OR
        (scope_kind = 'project' AND workflow_run_id IS NULL AND project_id IS NOT NULL)
    ),
    -- workflow_default surfaces are always workflow_run-scoped and builtin/operator-sourced
    CHECK (owner_kind != 'workflow_default' OR (scope_kind = 'workflow_run' AND source_label IN ('builtin', 'operator'))),
    -- orchestrator_overlay surfaces are always orchestrator-sourced and capped at priority <= 500
    CHECK (owner_kind != 'orchestrator_overlay' OR (source_label = 'orchestrator' AND priority <= 500))
) STRICT;

-- Partitioned uniqueness: prevents -o overlays from colliding with or shadowing workflow_default surface_ids
CREATE UNIQUE INDEX IF NOT EXISTS idx_dashboard_surfaces_run_unique
    ON dashboard_surfaces (workflow_run_id, owner_kind, surface_id)
    WHERE scope_kind = 'workflow_run';

CREATE UNIQUE INDEX IF NOT EXISTS idx_dashboard_surfaces_project_unique
    ON dashboard_surfaces (project_id, owner_kind, surface_id)
    WHERE scope_kind = 'project';

-- Deterministic read ordering & count enforcement
CREATE INDEX IF NOT EXISTS idx_dashboard_surfaces_run_order
    ON dashboard_surfaces (workflow_run_id, owner_kind, priority DESC, surface_id ASC)
    WHERE scope_kind = 'workflow_run';

CREATE INDEX IF NOT EXISTS idx_dashboard_surfaces_project_order
    ON dashboard_surfaces (project_id, owner_kind, priority DESC, surface_id ASC)
    WHERE scope_kind = 'project';

CREATE INDEX IF NOT EXISTS idx_dashboard_surfaces_seq
    ON dashboard_surfaces (surface_seq ASC, surface_uid ASC);

-- 3. Self-contained per-target metrics rollups for metrics_query SubtreeBudget authorization
--    (prevents same-bucket incarnation blending/laundering and has zero FK conflict with metrics_rollups retention)
CREATE TABLE IF NOT EXISTS metrics_rollups_by_target (
    run_id               TEXT NOT NULL REFERENCES workflow_runs(run_id) ON DELETE RESTRICT,
    lane_key             TEXT NOT NULL,
    sandbox_addr         TEXT NOT NULL,
    incarnation_id       TEXT NOT NULL,
    resolution_s         INTEGER NOT NULL CHECK (resolution_s IN (60, 300, 3600)),
    bucket_start_us      INTEGER NOT NULL CHECK (bucket_start_us >= 0),
    counters_json        TEXT NOT NULL,
    updated_at_us        INTEGER NOT NULL CHECK (updated_at_us >= 0),
    PRIMARY KEY (run_id, lane_key, sandbox_addr, incarnation_id, resolution_s, bucket_start_us)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_metrics_rollups_by_target_lookup
    ON metrics_rollups_by_target (run_id, sandbox_addr, incarnation_id, resolution_s, bucket_start_us);

-- 4. Durable idempotent advisory notes on human_inbox_items (enforces unique (item_id, request_id))
CREATE TABLE IF NOT EXISTS human_inbox_notes (
    item_id              TEXT NOT NULL REFERENCES human_inbox_items(item_id) ON DELETE RESTRICT,
    request_id           TEXT NOT NULL,
    author_principal     TEXT NOT NULL,
    author_role          TEXT NOT NULL CHECK (author_role IN ('operator', 'orchestrator')),
    note_text            TEXT NOT NULL CHECK (length(CAST(note_text AS BLOB)) <= 2048),
    note_digest          TEXT NOT NULL CHECK (
                             length(note_digest) = 64
                             AND note_digest NOT GLOB '*[^0-9a-f]*'
                         ),
    created_at_us        INTEGER NOT NULL CHECK (created_at_us >= 0),
    PRIMARY KEY (item_id, request_id)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_human_inbox_notes_item_created
    ON human_inbox_notes (item_id, created_at_us ASC, request_id ASC);
```

**Design invariants enforced by DDL:**
- `surface_uid` is a host-minted deterministic primary key: `f"surf_{domain_sha256('oc-n3-surface-uid-v1:', {'scope_kind': ..., 'scope_id': ..., 'owner_kind': ..., 'surface_id': ...})[:32]}"`.
- Partitioned unique indexes include `owner_kind` so an `orchestrator_overlay` can **never** overwrite, squat, or shadow a `workflow_default` surface even if it picks the same `surface_id`.
- `CAST(... AS BLOB)` byte-length `CHECK` constraints, `owner_kind != 'orchestrator_overlay' OR priority <= 500`, and lowercase 64-hex `content_digest` `CHECK` constraints enforce core bounds at the SQLite layer in addition to Python validation.
- `metrics_rollups_by_target` is a self-contained per-target STRICT rollup table written and retention-pruned (`60s`/24h, `300s`/`3600s`/30d) atomically inside `HostMetricsAggregator.flush_rollups()` alongside `metrics_rollups`. Inside `oc_workflow/metrics.py`, `HostMetricsAggregator` maintains a dedicated target-keyed buffer `_pending_target_rollups[(lane_key, sandbox_addr, incarnation_id, res_s, bucket_us)]` populated inside `increment_rollup(...)` under `self._lock` from the active `_LaneRuntimeRecord` snapshot at increment time (never attributing unregistered lanes). Because `(sandbox_addr, incarnation_id)` is captured per increment and is part of the `PRIMARY KEY`, rotating a lane's incarnation mid-bucket (`300s`/`3600s`) keeps pre-rotation and post-rotation counters strictly isolated (zero counter blending/laundering), and retention pruning on `metrics_rollups` never encounters an `ON DELETE RESTRICT` failure. `metrics_query` reads strictly from `metrics_rollups_by_target` filtered by `(sandbox_addr, incarnation_id) IN caller.live_subtree_targets` (legacy unattributed `metrics_rollups` rows are never exposed to `-o`).

### 2.2 Closed `oc-ui@1` Component Catalog, Closed `spec_json` & Plain-Text Sanitization (`oc_workflow/surfaces.py`)

#### Closed `spec_json` schema (`additionalProperties = False`, validated on both write and read)
- **`orchestrator_overlay`:** `spec` is **NEVER accepted from `-o`** on `dashboard_surface_upsert` or `dashboard_surface_patch`. The host unconditionally stamps and verifies the exact closed 1-key object `{"schema_version": "oc-ui@1"}` (zero covert JSON channel).
- **`workflow_default`:** Host-compiled closed schema `{"schema_version": "oc-ui@1", "metric_ids": [...], "columns": [...]}` (`additionalProperties = False`), where `metric_ids` is a sorted list of allowlisted host metric IDs (`ALLOWED_WAVE1_METRICS` + host supervision metric IDs) and `columns` is a sorted subset of `ALLOWED_WAVE1_COLUMNS`.

#### Closed `state_json` component catalog (1:1 parity with `apps/dashboard/src/lib/contract/schema/surface.schema.json` and `common.schema.json`)

| `component_kind` | `state_json` Closed Fields (`additionalProperties = False`) | Exact `common.schema.json` / `surface.schema.json` Bounds | `workflow_default` Extra Rules | `orchestrator_overlay` Extra Rules |
|---|---|---|---|---|
| `status_card` | `status`, `detail` | `status` (`authored_name_*` on overlay: `<= 120` cp / `<= 480` B); `detail` (`authored_detail_*`: `<= 300` cp / `<= 1200` B) | `status` must be in closed `queries.schema.json#/$defs/run_status` enum (`running \| paused \| completed \| failed \| cancelled \| revoked`) | `status` & `detail` rendered as `Authored(source="orchestrator")` |
| `metric_kpi` | `label`, `value`, `of` | `label` (`authored_name_*`: `<= 120` cp / `<= 480` B); `value`, `of`: strict int `0..9_007_199_254_740_991` (`HostNum`) | Host-derived counters only | `label` rendered as `Authored(source="orchestrator")`; `value`/`of` strict `HostNum` |
| `kv_table` | `rows: [{key, value}]` | `<= 32` rows; each `key`/`value` (`authored_name_*`: `<= 120` cp / `<= 480` B) | Host-derived keys/values | All `key`/`value` rendered as `Authored(source="orchestrator")` |
| `lane_health_matrix` | `lanes: [{lane_ref, state}]` | `<= 16` lanes; `lane_ref`: `HostId`; `state` (`authored_name_*` on overlay: `<= 120` cp / `<= 480` B) | `state` must be in closed `queries.schema.json#/$defs/lane_state` enum (`ok \| stalled \| waiting`) | `lane_ref` must resolve inside BOTH caller's `SubtreeBudget` AND the surface's own `workflow_run_id` / `project_id` |
| `timeline_log` | `events: [{at, text}]` | `<= 64` events; `at`: `HostTime` (**epoch milliseconds**, strict int `0..9_007_199_254_740_991`); `text` (`authored_detail_*`: `<= 300` cp / `<= 1200` B) | Host event timestamps (`created_at_us // 1000`) & host summaries | `text` rendered as `Authored(source="orchestrator")`; `at` strict epoch ms |
| `checklist_progress` | `items: [{text, done}]` | `<= 32` items; `text` (`authored_name_*`: `<= 120` cp / `<= 480` B); `done`: strict `bool` | Host stage progress | `text` rendered as `Authored(source="orchestrator")` |
| `sparkline_series` | `label`, `values: [int]` | `label` (`authored_name_*`: `<= 120` cp / `<= 480` B); `<= 120` strict `HostNum` ints | Host rollup series | `label` rendered as `Authored(source="orchestrator")` |
| `action_chips` | `chips: [{chip_kind, target_id}]` | `<= 8` chips; `target_id`: `HostId` (`^[A-Za-z0-9_.:/@+-]{1,128}$`) | `chip_kind` in `{open_thread, open_pty_observe, open_diff, open_inbox_item, workflow_signal, trigger_calibration_review}`; **NEVER** `approve_controller_request` or `take_input_lease` | `chip_kind` strictly in `{open_thread, open_pty_observe, open_diff, open_inbox_item}` (read-only navigation ONLY; zero state-mutating actions; labels rendered solely by Trusted Chrome from `chip_kind`) |

**Hard recursive payload validator & strict plain-text rules (`validate_surface_payload`):**
1. **JSON structure & prototype-pollution defenses:**
   - Walk decoded JSON AST with hard depth cap `MAX_SURFACE_JSON_DEPTH = 6` and total node cap `MAX_SURFACE_JSON_NODES = 512` (`SURFACE_PAYLOAD_TOO_DEEP` / `SURFACE_PAYLOAD_TOO_COMPLEX`).
   - Reject any dict containing keys in `FORBIDDEN_PROTO_KEYS = frozenset({"__proto__", "constructor", "prototype"})` (`SURFACE_FORBIDDEN_KEY`).
   - Reject any unknown key at any object level (`additionalProperties = False` -> `SURFACE_UNKNOWN_KEY`).
   - Reject floats, `NaN`, `Infinity`, and `bool`-as-`int` for every numeric field (`require_strict_int(..., min_value=0, max_value=9_007_199_254_740_991)`).
2. **Strict plain-text rejection (not a partial tag denylist):**
   - Validate every string pre-UTF-8 with `check_no_control_or_bidi(val, label=..., allow_newlines=False)` and `not is_contract_blank(val)` for required labels/titles.
   - Reject ANY string matching ANY of the following patterns (`SURFACE_FORBIDDEN_CONTENT`):
     - Any raw HTML/XML tag opener: `<[/?!a-zA-Z]` (blocks `<script`, `<img`, `<svg`, `<object`, `<embed`, `<link`, `<a `, `<meta`, `<form`, `<math`, `<details`, comments, and closing tags uniformly);
     - Any HTML numeric/hex character entity: `&#(?:x[0-9a-fA-F]+|\d+);`;
     - Any URI scheme with authority (`[A-Za-z][A-Za-z0-9+.-]*://`) or dangerous non-authority scheme (`(?i)(?:javascript|vbscript|data|blob|file):`);
     - Any protocol-relative URL (`//`);
     - Any Markdown link or image embed (`!?\[[^\]]*\]\([^)]*\)`);
     - Any framing tag token (`(?i)</?oc-`).
   - Trusted Chrome renders every `Authored.text` strictly as escaped plain text (`textContent`, zero `{@html}` / `innerHTML`), giving defense-in-depth at both storage and rendering layers.
3. **Scope-bound `target_id` / `lane_ref` resolution & uniform opaque refusal (zero cross-scope IDOR, zero existence oracle):**
   - `SurfaceService` requires a host-provided `SurfaceTargetResolverPort` that resolves every `lane_health_matrix.lanes[].lane_ref` and `action_chips[].target_id` strictly within **BOTH** `caller.live_subtree_targets` **AND** the surface's own `(scope_kind, workflow_run_id | project_id)`:
     - `lane_ref`: must resolve to a live `(sandbox_addr, incarnation_id)` belonging to that exact `workflow_run_id` (or `project_id`) AND present in `caller.live_subtree_targets`.
     - `open_thread` / `open_pty_observe` / `open_diff`: `target_id` must resolve via host registry to a `(sandbox_addr, incarnation_id)` belonging to that exact `workflow_run_id` (or `project_id`) AND present in `caller.live_subtree_targets`.
     - `open_inbox_item`: `target_id` must resolve to a `human_inbox_items` row belonging to that exact `workflow_run_id` (or `project_id`), whose `(target_addr, target_incarnation_id)` (if non-null) is in `caller.live_subtree_targets`.
   - **Uniform opaque refusal:** Whether a target does not exist, belongs to another project/run, or is outside `SubtreeBudget`, `SurfaceService` returns the exact same opaque error `WorkflowAuthError("SURFACE_TARGET_FORBIDDEN", "Target not authorized for surface scope")` (eliminating target existence oracles).
   - **Read-time re-check:** During operator DP-05 wire projection (`DashboardWireAdapter` / `project_surface_to_oc_ui_v1`), if a previously valid overlay `lane_ref` or `action_chips[].target_id` has left the authorized scope, that individual entry is omitted from the projected array (never exposing stale cross-scope references). By contrast, `-o` MCP surface reads (`dashboard_surface_list` and `workflow_status(include_surfaces=True)`) fail closed by omitting the **entire** `orchestrator_overlay` surface whenever any referenced `lane_ref` or `chip.target_id` fails live `caller.live_subtree_targets` re-check (§3.1–§3.2).
4. **Hard count & size caps:**
   - `MAX_WORKFLOW_OVERLAYS_PER_RUN = 8` (per `prd_n3.md §2`).
   - `MAX_PROJECT_OVERLAYS_PER_PROJECT = 4` (per `prd_n3.md#concrete-checkboxes-and-open-decisions` Option A bound).
   - `MAX_WORKFLOW_DEFAULT_SURFACES_PER_RUN = 16`.
   - `MAX_SURFACE_SPEC_BYTES = 8192`; `MAX_SURFACE_STATE_BYTES = 32768`.
   - `title`: `1..200` codepoints, `<= 800` UTF-8 bytes (exact `common.schema.json#/$defs/authored_title_*` parity).
   - `surface_id`: `HostId` (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`).
   - `priority`: strict `int` in `0..1000` (`orchestrator_overlay` capped at `priority <= 500`, enforced in both Python and SQLite DDL `CHECK`).

### 2.3 Canonical Content Digest & Revision TOCTOU Verification

Every stored surface row carries `(surface_revision, content_digest)`:

```python
SURFACE_CONTENT_DIGEST_DOMAIN = "oc-n3-surface-content-v1:"
SURFACE_UID_DOMAIN = "oc-n3-surface-uid-v1:"

def compute_surface_content_digest(
    *,
    scope_kind: Literal["workflow_run", "project"],
    workflow_run_id: str | None,
    project_id: str | None,
    surface_id: str,
    owner_kind: Literal["workflow_default", "orchestrator_overlay"],
    source_label: Literal["builtin", "operator", "orchestrator"],
    component_kind: str,
    title: str,
    priority: int,
    spec_obj: Mapping[str, Any],
    state_obj: Mapping[str, Any],
) -> str:
    return domain_sha256(
        SURFACE_CONTENT_DIGEST_DOMAIN,
        {
            "component_kind": component_kind,
            "owner_kind": owner_kind,
            "priority": priority,
            "project_id": project_id,
            "scope_kind": scope_kind,
            "source_label": source_label,
            "spec": spec_obj,
            "state": state_obj,
            "surface_id": surface_id,
            "title": title,
            "workflow_run_id": workflow_run_id,
        },
    )
```

**TOCTOU verification & scope-before-lookup rules inside `store.write_tx()` (`BEGIN IMMEDIATE`):**
1. **Degraded-store gate & scope/lease authorization FIRST (zero cross-scope existence oracle):**
   - Every write checks `is_store_degraded()` (`.coord_degraded` predicate) and fails closed with `WorkflowDegradedError(ERR_STORE_DEGRADED_HALT, ...)`.
   - **Scope authorization strictly precedes any `surface_uid` lookup** so `SURFACE_NOT_FOUND` / `SURFACE_NOT_OWNER` can never leak surface existence across runs or projects:
     - For `scope_kind == "workflow_run"`: verify caller authorization on `workflow_run_id` via condition 1 (`owner_role == "orchestrator"` and `hmac.compare_digest(owner_principal, caller.principal.identifier)`) OR condition 2 (verified live `WorkflowRunLeaseGrant` bound to `caller`'s `(orchestrator_addr, orchestrator_incarnation_id)`), AND strictly require `workflow_runs.status == 'running'` plus a verified live, non-revoked, dual-clock-unexpired lease (`WorkflowLeasePort.verify_active_lease`). Overlay writes on `'admitted_staging'`, `'paused'`, expired, revoked, or terminal runs fail closed (`WORKFLOW_RUN_NOT_ACTIVE` / `WORKFLOW_LEASE_EXPIRED`).
     - For `scope_kind == "project"`: verify `project_id in caller.authorized_project_ids` (`MCP_PROJECT_FORBIDDEN`) and `policy.orchestrator_project_overlays_enabled is True` (`PROJECT_OVERLAYS_DISABLED`).
2. **Strict dual-CAS on `patch` and `delete` (mandatory, zero partial-pair bypass):**
   - `patch_orchestrator_overlay(...)` and `delete_orchestrator_overlay(...)` REQUIRE both `expected_revision: int` (`>= 1`) and `expected_content_digest: str` (64-char lowercase hex SHA-256). Any omitted or partial pair fails closed before DB mutation (`SURFACE_CAS_PARTIAL_PAIR` / `VALIDATION_ERROR`).
   - Inside `BEGIN IMMEDIATE` (strictly after step 1 scope + active-lease checks pass), read the live row by `surface_uid`:
     - If missing -> fail closed (`SURFACE_NOT_FOUND`).
     - If `row["owner_kind"] != "orchestrator_overlay"` -> fail closed (`SURFACE_IMMUTABLE_OWNER`).
     - If `not hmac.compare_digest(str(row["owner_principal"]), caller.principal.identifier)` -> fail closed (`SURFACE_NOT_OWNER`).
     - If `int(row["surface_revision"]) != expected_revision` -> fail closed (`SURFACE_REVISION_CONFLICT`).
     - If `not hmac.compare_digest(str(row["content_digest"]), expected_content_digest)` -> fail closed (`SURFACE_DIGEST_MISMATCH`).
   - On `patch_orchestrator_overlay`: apply strictly closed top-level updates (`title`, `priority`, `state` — `component_kind`, `owner_kind`, `scope_kind`, `workflow_run_id`, `project_id`, `surface_id`, and `spec_json` are immutable across patches), re-validate the entire merged payload against the closed `oc-ui@1` schema and `SurfaceTargetResolverPort`, and recompute `new_digest`:
     - If `hmac.compare_digest(new_digest, old_digest)` -> **no-op idempotent return** preserving `surface_revision` and `surface_seq`.
     - Otherwise -> increment `surface_revision = old_revision + 1`, bump `dashboard_surface_seq`, update row, and append an `audit_log` entry (`dashboard_surface_patched`).
3. **Strict dual-CAS + atomic capacity enforcement on `upsert_orchestrator_overlay` (zero silent overwrite):**
   - **Pre-transaction pair validation:** Reject any partial CAS pair (`(expected_revision is None) != (expected_content_digest is None)`) immediately with `WorkflowSchemaError("SURFACE_CAS_PARTIAL_PAIR", ...)` (`VALIDATION_ERROR`).
   - Strictly after step 1 scope + active-lease checks pass, inside `BEGIN IMMEDIATE` read the live row by `surface_uid`:
     - **Creation (`surface_uid` does not exist yet):** REQUIRES BOTH `expected_revision is None` AND `expected_content_digest is None` (if a non-null pair was supplied for a non-existent row, fail closed with `SURFACE_CAS_CONFLICT`). Verify `COUNT(*) < MAX_WORKFLOW_OVERLAYS_PER_RUN` (8) or `< MAX_PROJECT_OVERLAYS_PER_PROJECT` (4) **inside `BEGIN IMMEDIATE`** (race-free under concurrency) and `INSERT` with `surface_revision = 1` (if a concurrent create races on the primary/unique key, fail closed with `SURFACE_CAS_CONFLICT` rather than overwriting), bump `dashboard_surface_seq`, and audit (`dashboard_surface_created`).
     - **Existing-row update (`surface_uid` already exists):** MUST supply BOTH `expected_revision` (strict `int >= 1`) AND `expected_content_digest` (64-char lowercase hex SHA-256). Omitted `(None, None)` on an existing row fails closed with `SURFACE_CAS_CONFLICT` (`409` / `CONFLICT`). Verify `row["owner_kind"] == "orchestrator_overlay"` (`SURFACE_IMMUTABLE_OWNER`), ownership (`hmac.compare_digest(str(row["owner_principal"]), caller.principal.identifier)` -> `SURFACE_NOT_OWNER`), `int(row["surface_revision"]) == expected_revision` (`SURFACE_REVISION_CONFLICT`), AND `hmac.compare_digest(str(row["content_digest"]), expected_content_digest)` (`SURFACE_DIGEST_MISMATCH`) inside the same `BEGIN IMMEDIATE` transaction. If unchanged digest -> preserve `surface_revision`. Otherwise increment `surface_revision` and audit (`dashboard_surface_updated`).
4. **Integrity verification on read projection:**
   - On every read, re-validate `spec_json` + `state_json` against the closed schema, recompute `compute_surface_content_digest(...)`, and compare via `hmac.compare_digest` against `row["content_digest"]`.
   - If any row fails schema or digest verification (tampered SQLite row): **never project tampered text** — omit the row from paged listings (incrementing `surfaces_unprojectable` on internal diagnostics) and fail closed with `SURFACE_INTEGRITY_FAILED` (mapped to wire `ERR_INTERNAL` in `DashboardWireAdapter`).
5. **Lifecycle & project-stop cleanup:**
   - Overlay writes to non-running runs (`status != 'running'`) or runs without a verified live unexpired lease fail closed (`WORKFLOW_RUN_NOT_ACTIVE` / `WORKFLOW_LEASE_EXPIRED`).
   - When project-scoped overlays are enabled (Option A) and all sandboxes in `project_id` stop, `cleanup_stopped_project_overlays(project_id, actor=...)` atomically deletes `scope_kind = 'project' AND owner_kind = 'orchestrator_overlay'` rows for that `project_id` inside `write_tx()` with an `audit_log` entry.

### 2.4 Alignment with `human_inbox_items` (`oc_workflow/inbox.py` & `oc_workflow/spool.py`)

- `human_inbox_items` remains the single authoritative store for Tier-B Human Inbox items (`item_revision`, `content_digest`, `review_pin_v2_sha256`, `SpoolPinRecord`, `verify_spool_unchanged_in_tx`).
- `dashboard_surfaces` NEVER stores `awakeable_ref`, spool paths, or approval pins.
- When `HumanInboxService` resolves or supersedes a gate item, `SurfaceService.upsert_workflow_default_in_tx(conn, ...)` may update the host-owned `workflow_default` surface inside the same transaction (or on the next engine tick) using strictly host-computed counters (`open_human_gates`, `current_state`, `run_status`).
- Clicking an `open_inbox_item` chip in Trusted Chrome navigates strictly to the Tier-B Human Inbox drawer for `target_id` — it never triggers `inbox_resolve` or bypasses `EvidenceCoverageLedger` / display-bound TOCTOU verification.

### 2.5 Deterministic Wire Projection Mappings (`oc.dashboard@1` Parity)

To guarantee 100% validation parity with `apps/dashboard/src/lib/contract/schema/{common,surface,queries}.schema.json`:

1. **`run_status` (`queries.schema.json#/$defs/run_status`):** DB statuses `running | paused | completed | failed | cancelled | revoked` map 1:1. Because `queries.schema.json#/$defs/run_status` does not include `admitted_staging`, the host **MUST omit** the `workflow_default` `status_card` while `workflow_runs.status == 'admitted_staging'` (neither creating it in `SurfaceService.upsert_workflow_default_in_tx` nor projecting it in `DashboardWireAdapter.run_surfaces_page` / `dashboard_surface_list` / `workflow_status(include_surfaces=True)` — fail-closed omission if a staging run is queried). The `workflow_default` `status_card` is emitted only once the run transitions out of `admitted_staging` into one of the six contract enum states, keeping dashboard cards, `workflow_status` MCP, and mutation lifecycle gates strictly consistent without modifying `apps/dashboard/`.
2. **`lane_state` (`queries.schema.json#/$defs/lane_state`):** Deterministic host mapping from `TrustedLaneMetrics` + lane gate state onto `["ok", "stalled", "waiting"]`:
   - `human_input_lease_active` or awaiting `human_gate_async` -> `"waiting"`;
   - `stall_seconds >= stall_warn_s` or `consecutive_broker_errors >= error_warn_threshold` -> `"stalled"`;
   - otherwise -> `"ok"`.
3. **`HostTime` (`timeline_log.events[].at`):** Strictly **epoch milliseconds** (`timestamp_us // 1000`, `0..9_007_199_254_740_991`), never microseconds.
4. **`Authored` & `Withheld` (`*_w` union in `common.schema.json#/$defs/Authored` & `#/$defs/Withheld`):**
   - Every projected `Authored` wrapper emits `{"text": <validated plain text>, "source": <"builtin" | "operator" | "orchestrator">, "truncated": False}` (because backend validation enforces the exact `common.schema.json` codepoint/byte caps fail-closed at write time, projected authored strings are never silently truncated).
   - If an authored string on a `workflow_default` or `orchestrator_overlay` surface is withheld by read-time policy, project `{"placeholder": "WITHHELD", "reason_code": <withheld_reason>}` using strictly the closed 4-value `common.schema.json#/$defs/withheld_reason` enum: `"source_not_allowed"`, `"unrecorded_write_path"`, `"self_check_failed"`, or `"too_large"`.

### 2.6 Python Module Signatures (`oc_workflow/surfaces.py`)

```python
@dataclass(frozen=True, slots=True)
class SurfacePolicyConfig:
    orchestrator_overlays_enabled: bool = False
    orchestrator_project_overlays_enabled: bool = False

class SurfaceTargetResolverPort(Protocol):
    def is_lane_authorized_for_scope(
        self,
        *,
        scope_kind: Literal["workflow_run", "project"],
        scope_id: str,
        lane_ref: str,
        live_subtree_targets: frozenset[tuple[str, str]],
    ) -> bool: ...

    def is_chip_target_authorized_for_scope(
        self,
        *,
        scope_kind: Literal["workflow_run", "project"],
        scope_id: str,
        chip_kind: Literal["open_thread", "open_pty_observe", "open_diff", "open_inbox_item"],
        target_id: str,
        live_subtree_targets: frozenset[tuple[str, str]],
    ) -> bool: ...

@dataclass(frozen=True, slots=True)
class SurfaceRecord:
    surface_uid: str
    scope_kind: Literal["workflow_run", "project"]
    workflow_run_id: str | None
    project_id: str | None
    surface_id: str
    owner_kind: Literal["workflow_default", "orchestrator_overlay"]
    owner_principal: str
    source_label: Literal["builtin", "operator", "orchestrator"]
    component_kind: str
    title: str
    priority: int
    surface_revision: int
    content_digest: str
    spec: Mapping[str, Any]
    state: Mapping[str, Any]
    surface_seq: int
    created_at_us: int
    updated_at_us: int

@dataclass(frozen=True, slots=True)
class SurfaceWirePage:
    scope_id: str
    surface_count: int
    surface: dict[str, Any] | None
    next_cursor: str | None
    snapshot_seq: int
    surfaces_unprojectable: int

class SurfaceService:
    def __init__(
        self,
        store: WorkflowStore,
        *,
        clock: ClockPort,
        target_resolver: SurfaceTargetResolverPort,
        policy: SurfacePolicyConfig = SurfacePolicyConfig(),
        degraded_checker: Callable[[], bool] | None = None,
    ) -> None: ...

    def upsert_workflow_default_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        workflow_run_id: str,
        surface_id: str,
        source_label: Literal["builtin", "operator"],
        component_kind: str,
        title: str,
        priority: int,
        spec: Mapping[str, Any],
        state: Mapping[str, Any],
        now_us: int,
    ) -> SurfaceRecord: ...

    def upsert_orchestrator_overlay(
        self,
        caller: McpCallerContext,
        *,
        scope_kind: Literal["workflow_run", "project"],
        workflow_run_id: str | None,
        project_id: str | None,
        surface_id: str,
        component_kind: str,
        title: str,
        priority: int,
        state: Mapping[str, Any],
        expected_revision: int | None = None,
        expected_content_digest: str | None = None,
    ) -> SurfaceRecord: ...

    def patch_orchestrator_overlay(
        self,
        caller: McpCallerContext,
        *,
        scope_kind: Literal["workflow_run", "project"],
        workflow_run_id: str | None,
        project_id: str | None,
        surface_id: str,
        expected_revision: int,
        expected_content_digest: str,
        title: str | None = None,
        priority: int | None = None,
        state: Mapping[str, Any] | None = None,
    ) -> SurfaceRecord: ...

    def delete_orchestrator_overlay(
        self,
        caller: McpCallerContext,
        *,
        scope_kind: Literal["workflow_run", "project"],
        workflow_run_id: str | None,
        project_id: str | None,
        surface_id: str,
        expected_revision: int,
        expected_content_digest: str,
    ) -> dict[str, Any]: ...

    def page_run_surfaces_for_wire(
        self,
        actor: Principal,
        *,
        run_id: str,
        cursor: str | None = None,
    ) -> SurfaceWirePage: ...

    def page_project_surfaces_for_wire(
        self,
        actor: Principal,
        *,
        project_id: str,
        cursor: str | None = None,
    ) -> SurfaceWirePage: ...

    def project_surface_to_oc_ui_v1(
        self,
        record: SurfaceRecord,
        *,
        live_subtree_targets: frozenset[tuple[str, str]] | None = None,
    ) -> dict[str, Any]: ...

    def cleanup_stopped_project_overlays(self, project_id: str, *, actor: Principal) -> int: ...
```

---

## 3. Per-Record-Authorized Host MCP UDS Server & Tool Contracts (`oc_workflow/mcp_server.py`, `oc_workflow/mcp_tools.py`)

### 3.1 Production UDS Transport Bootstrap, Peer Auth & Host-Derived `McpCallerContext`

The `-o` MCP endpoint runs on `-o`'s private `0o700` host-owned Unix domain socket served by the new Gate 2 module **`oc_workflow/mcp_server.py`** (`OrchestratorMcpUdsServer`, `McpSessionBinding`, `McpCallerContextResolverPort`, and `bind_orchestrator_mcp_session`). Because `oc_workflow/ports.py`'s `orchestrator_mcp` is a channel literal (not a running listener), `docs/prds/spikes/l/oc_config_mcp.py` is a separate config-only spike, and `oc-orchestrate.py` currently exits `live_route_unqualified` (exit 2) for non-synthetic invocations pending live-orchestrator route qualification, Gate 2 implements the complete host transport server and defines the exact launcher attachment seam:

1. **Host socket creation & session custody (`OrchestratorMcpUdsServer.start()` / `bind_orchestrator_mcp_session`):**
   - Creates/validates `socket_dir` with explicit `mode=0o700` (NEVER mutating process-global `os.umask` inside a multithreaded server), reusing `oc_workflow/staging.py`'s `assert_not_in_sandbox` and `open_trusted_dir_nofollow` (preserving Fedora Atomic root-owned home-symlink handling via `_is_fedora_atomic_home_symlink`) and verifying `fstat` ownership (`st_uid == os.getuid()`) and `0o700` mode (refusing untrusted symlinks or non-owned directories fail-closed).
   - Binds `<socket_dir>/workflow-mcp.sock` (`AF_UNIX`, `SOCK_STREAM`) inside the already-`0o700` directory before `os.chmod(..., 0o600)`.
   - Mints a fresh per-incarnation 256-bit CSPRNG token (`secrets.token_hex(32)`) bound to `McpSessionBinding(orchestrator_principal, orchestrator_addr, orchestrator_incarnation_id, daemon_incarnation, expected_uid)` — enforcing `binding.expected_uid == os.getuid()` fail-closed in `OrchestratorMcpUdsServer.start()` so the `-o` container peer maps strictly to the host owner UID (`os.getuid()`, via either rootless Podman default `--user=0:0` per `oc_orchestrator/runtime.py:147` and `oc_orchestrator/claude.py:286-287` or `--userns=keep-id` with host UID; mapped subordinate UIDs `subuid != os.getuid()` are explicitly forbidden because they cannot traverse the host-owned `0o700` dir or open `0o600` socket/token files under Linux DAC) — and writes it atomically via `os.open(..., O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)` to `<socket_dir>/incarnation.token`. The token is NEVER placed in environment variables, CLI argv, `~/opencode-sandbox`, or any leaf sandbox mount.
2. **Per-connection transport authentication & strict framing (executed BEFORE invoking `McpToolDispatcher`):**
   - **Kernel `SO_PEERCRED`:** queries `getsockopt(SOL_SOCKET, SO_PEERCRED)` on every accepted connection and requires `peer_uid == binding.expected_uid` (closing immediately before reading a single byte on UID mismatch).
   - **Bounded concurrency & pre-parse rate limit:** enforces `MAX_CONCURRENT_CONNS = 8`, per-connection read timeout (`5.0s`), total timeout (`15.0s`), and early per-UID rate limiting prior to reading/parsing request bodies.
   - **Strict `Content-Length` framing & JSON-RPC 2.0 parsing (single request/response per connection):** enforces framing headers `Content-Length: <n>` (`<= MAX_MCP_REQUEST_BYTES = 32768` bytes) and `X-OC-Incarnation-Token: <64-hex>` (stripped from transport headers before JSON-RPC dispatch), rejects missing/invalid/duplicate headers and trailing/pipelined junk bytes, closes cleanly after one response frame (zero cross-request connection state), and parses strict JSON rejecting duplicate keys, `NaN`/`Infinity`, NUL bytes, unpaired surrogates, non-object roots, nesting depth `> 8`, and prototype-pollution keys (`__proto__`, `constructor`, `prototype`).
   - **Constant-time 256-bit incarnation-token check & forged-identity rejection:** verifies `hmac.compare_digest(header_incarnation_token, active_incarnation_token)` (failing closed with `MCP_AUTH_FAILED` / JSON-RPC `-32001` on missing, malformed, wrong, or rotated/revoked token), and rejects any client-supplied forged caller-identity keys (`principal`, `role`, `channel`, `coord_role`, `orchestrator_addr`, `orchestrator_incarnation_id`, `daemon_incarnation`, `authorized_project_ids`, `live_subtree_targets`, `allow_excerpt_read`) with `MCP_FORGED_IDENTITY_FIELD` (`-32602`).
3. **Live per-request `McpCallerContext` derivation (`McpCallerContextResolverPort`):**
   - On every authenticated request (never caching a stale static subtree snapshot across turns), `OrchestratorMcpUdsServer` calls `McpCallerContextResolverPort.resolve_live_caller(binding)` to construct a fresh immutable `McpCallerContext` strictly from host state (`Principal(Role.ORCHESTRATOR, binding.orchestrator_principal, channel="orchestrator_mcp")`, live `daemon_incarnation`, live `authorized_project_ids`, live `SubtreeBudget` `live_subtree_targets`, and host `allow_excerpt_read`), failing closed (`MCP_INCARNATION_MISMATCH` / `MCP_SESSION_CLOSED`) if the session or daemon incarnation rotated or closed, and passes `(caller, tool_name, params)` directly to `McpToolDispatcher.dispatch(...)`.
4. **Deterministic teardown (`OrchestratorMcpUdsServer.close()` / context manager):**
   - Stops accepting new connections, drains/closes active handler threads within bounded shutdown timeout, clears/revokes the in-memory `incarnation_token` (immediately invalidating any stale token), unlinks `workflow-mcp.sock` and `incarnation.token` under `O_NOFOLLOW` parent checks, and removes the ephemeral `0o700` session directory.
5. **Live `-o` launcher attachment contract (wired by `oc-orchestrate.py` / `oc_orchestrator/` once live `-o` launch qualification opens):**
   - (a) Before starting the `-o` container, the host launcher enters `bind_orchestrator_mcp_session(...)` with `expected_uid = os.getuid()` to create `<socket_dir>/workflow-mcp.sock` (`0o600`) and `<socket_dir>/incarnation.token` (`0o600`); (b) it runs the `-o` container strictly under a host-UID-mapped rootless Podman mode (default rootless `--user=0:0` or `--userns=keep-id` with host UID — mapped subordinate UIDs forbidden) and bind-mounts ONLY `workflow-mcp.sock` and `:ro` `incarnation.token` exclusively into `-o` at `/run/oc-workflow-mcp/` (zero mounts in leaf sandboxes, zero paths under `~/opencode-sandbox`), ensuring Linux DAC access and kernel `SO_PEERCRED` both resolve to host `os.getuid()`; and (c) it unconditionally calls `server.close()` in its `finally` / `oc_orchestrator/owner.py` owner-loss teardown path.

Every tool invocation receives an immutable `McpCallerContext` constructed **exclusively from host transport authentication and `McpCallerContextResolverPort`** (never from tool arguments):

```python
@dataclass(frozen=True, slots=True)
class McpCallerContext:
    principal: Principal  # MUST have role == Role.ORCHESTRATOR and channel == "orchestrator_mcp"
    coord_role: Literal["orchestrator"]
    orchestrator_addr: str
    orchestrator_incarnation_id: str
    daemon_incarnation: str
    authorized_project_ids: frozenset[str]
    live_subtree_targets: frozenset[tuple[str, str]]  # (sandbox_addr, incarnation_id) from SubtreeBudget
    allow_excerpt_read: bool = False
```

**Fail-closed admission checks executed BEFORE dispatching any tool (`McpToolDispatcher.dispatch`):**
1. **Role & channel gate:** `caller.principal.role is Role.ORCHESTRATOR`, `caller.principal.channel == "orchestrator_mcp"`, and `caller.coord_role == "orchestrator"`. Any `Role.JOB`, `Role.OPERATOR` on wrong channel, `EXTERNAL_PEER`, `WORKFLOW`, or missing `orchestrator_incarnation_id` fails closed with `MCP_ROLE_FORBIDDEN` (`WorkflowAuthError`).
2. **Daemon incarnation & transport liveness:** `hmac.compare_digest(caller.daemon_incarnation, live_daemon_incarnation)` and `validate_opaque_id(caller.orchestrator_incarnation_id)` (`MCP_INCARNATION_MISMATCH`).
3. **Request size & JSON depth gate:** Raw request payload `<= MAX_MCP_REQUEST_BYTES` (`32768` bytes), depth `<= 8`, zero NaN/Inf, zero prototype-pollution keys (`__proto__`, `constructor`, `prototype`), and closed tool name in `CLOSED_ORCHESTRATOR_MCP_TOOLS` (`MCP_UNKNOWN_TOOL`).
4. **Per-caller rate limiting:** Host-monotonic token bucket per `(caller.principal.identifier, tool_namespace)` (`write_ops <= 20/min`, `read_ops <= 120/min`, `inbox_post <= 10/min`, `surface_write <= 20/min`) failing closed with `MCP_RATE_LIMITED` + `retry_after_ms`.
5. **Degraded-store gate:** Every mutating tool (and every run-start/signal/inbox/surface write) checks `is_store_degraded()` and fails closed with `STORE_DEGRADED_HALT`.
6. **Per-record authorization helpers:**
   - **Run authorization (`authorize_run_for_mcp_caller`):**
     1. **Ownership:** `row["owner_role"] == "orchestrator"` AND `hmac.compare_digest(str(row["owner_principal"]), caller.principal.identifier)`.
     2. **Verified live lease binding (for read-only / allowlisted-signal tools on operator-owned runs bound to `-o`):** Query the live `WorkflowRunLeaseGrant` via `WorkflowLeasePort` (verifying `grant.grant_generation == row["grant_generation"]`, `grant.workflow_plan_digest == row["workflow_plan_digest"]`, non-revoked in `workflow_lease_revocations`, and unexpired under dual-clock `persisted_lease_expiry_reason` + `boot_id`), and verify `grant.orchestrator_target == OrchestratorTarget(caller.orchestrator_addr, caller.orchestrator_incarnation_id)`. Never authorize from unverified `run_parameters_json` alone.
     - **Mutating control tools (`workflow_pause`, `workflow_resume`, `workflow_stop`) require condition (1) strictly** — `-o` can NEVER pause, resume, or stop an operator-owned supervisor or another orchestrator's run.
   - **Target authorization (`authorize_target_for_mcp_caller`):** Every lane/sandbox record `(sandbox_addr, incarnation_id)` MUST be present in `caller.live_subtree_targets` (derived from live `SubtreeBudget`). Unauthorized records fail closed (`MCP_RECORD_FORBIDDEN`) and are **excluded BEFORE aggregation** in every rollup/snapshot/scorecard query.
   - **Run-wide aggregate & host-surface subtree-safety rule (`caller_covers_all_run_targets`):** Because `workflow_runs.cumulative_usage_json` and host-generated `workflow_default` run surfaces summarize run-wide state without per-target partitioning, any `-o` caller with a partial subtree MUST NEVER receive run-wide unattributed aggregates or run-wide `workflow_default` surfaces. Gate 2 defines `caller_covers_all_run_targets(conn, run_id, caller) -> bool` directly against the exact `oc_workflow/store.py` tables and `EffectiveTargetScope` schema (`oc_workflow/supervisor.py:168-198`):
     1. **Exact `effective_target_scope_json` semantics:** Parse `workflow_runs.effective_target_scope_json` strictly (`target_selector` in `{"launched_targets", "bound_targets"}`, `bound_targets: list[str]` of `lane_key` strings, `allow_remote_workers: bool`; fail closed `False` if malformed). If `allow_remote_workers` is `True`, return `False` (remote workers may contribute targets outside local `SubtreeBudget`). For `target_selector == "launched_targets"` (where `bound_targets == []`), require `row["owner_role"] == "orchestrator"` AND `hmac.compare_digest(str(row["owner_principal"]), caller.principal.identifier)`. For `target_selector == "bound_targets"`, require `bound_targets` to be non-empty and verify after step (2) that every bound `lane_key` resolves to at least one attributed `(addr, incarnation_id)` target and all such resolved targets belong to `caller.live_subtree_targets`.
     2. **Attributed target union across exact tables/columns:** Collect all concrete `(addr, incarnation_id)` pairs (and `lane_key -> set[(addr, incarnation_id)]` where present) across: `workflow_lane_state` (`WHERE run_id = ?`, columns `(target_addr, target_incarnation_id)` — fail closed `False` if any row has `NULL`/empty target or incarnation), `workflow_lane_leases` (`WHERE owner_workflow_run_id = ?`, columns `(sandbox_addr, incarnation_id)`), `workflow_observer_subscriptions` (`WHERE run_id = ?`, columns `(sandbox_addr, incarnation_id)`), `metrics_rollups_by_target` (`WHERE run_id = ?`, columns `(lane_key, sandbox_addr, incarnation_id)`), `supervision_calibration_log` (`WHERE run_id = ?`, columns `(lane_key, sandbox_addr, incarnation_id)`), `supervision_nudge_events` (`WHERE run_id = ?`, columns `(lane_key, sandbox_addr, incarnation_id)`), and `supervision_orchestrator_wakes` (`WHERE run_id = ?`, columns `(lane_key, sandbox_addr, incarnation_id)`).
     3. **Fail-closed unattributed-table guards:** (a) **`supervision_dispatch_log` (`WHERE run_id = ?`):** because `supervision_dispatch_log` carries only `lane_key` and no `(sandbox_addr, incarnation_id)` columns, return `False` whenever ANY `supervision_dispatch_log` row exists for `run_id` (preventing unattributed spend/dispatch leakage across rotated incarnations). (b) **Legacy `metrics_rollups` (`WHERE run_id = ?`):** return `False` whenever ANY `(run_id, lane_key, resolution_s, bucket_start_us)` row in `metrics_rollups` has no matching attributed row(s) in `metrics_rollups_by_target` covering its counters (preventing pre-migration unattributed rollup leakage).
     4. **Coverage verdict:** Return `True` **if and only if** steps (1)–(3) pass, the attributed target union is **non-empty**, AND `attributed_targets <= caller.live_subtree_targets`. When `False`, `workflow_status` withholds `cumulative_usage` (`None`, `cumulative_usage_withheld_reason = "partial_subtree_scope"`), and both `workflow_status(include_surfaces=True)` and `dashboard_surface_list` omit all `workflow_default` surfaces (and omit any `orchestrator_overlay` surface whose owner principal differs or where any referenced lane/chip target fails live `caller.live_subtree_targets` re-check).
   - **Project authorization (`authorize_project_for_mcp_caller`):** Any `project_id` MUST belong to `caller.authorized_project_ids` (`MCP_PROJECT_FORBIDDEN`).

### 3.2 Closed Tool Catalog & Exact Request / Response Contracts

#### A. Workflow Namespace (`workflow_*`)

| Tool | Request Parameters (closed, `additionalProperties=False`) | Response / Side-Effect Contract | Authority & Guardrails |
|---|---|---|---|
| `workflow_plan_preview` | `workflow_id`, `run_parameters` | Pure offline compilation dispatching by workflow mode to the exact existing compilers (`compile_workflow_plan_wave1` in `oc_workflow/plan.py`, `compile_wave2_statechart_plan` in `oc_workflow/statechart_v2.py`, or `compile_supervision_plan` in `oc_workflow/supervision_schema.py`; zero DB writes, zero upstream calls). Returns `{workflow_id, spec_digest, workflow_plan_digest, semantics_version, mode, autonomy, route_kind, reachable_effects, limits, auto_admissible, rendered_view, supervision_summary}` where `rendered_view` comes from `oc_workflow/diagram.py:render_workflow_view` for statechart plans and is `None` (with structured `supervision_summary`) for `fleet_supervisor` plans. | Read-only; rejects unknown/invalid `workflow_id`; `run_parameters.task_title` / `task_brief_md` tagged `worker_derived` for `-o`. |
| `workflow_start` | `workflow_id`, `expected_workflow_plan_digest`, `run_parameters`, `worker_target`, `requested_ttl_s`, `op_id` | **Idempotency (`op_id`):** Derives deterministic `run_id = derive_start_run_id(op_id)` (`oc_workflow/dashboard_adapter.py`). Duplicate `op_id` with identical `(workflow_id, expected_workflow_plan_digest, run_parameters_digest, worker_target)` returns an idempotent replay; duplicate `op_id` with mismatched parameters fails closed (`WORKFLOW_START_IDEMPOTENCY_CONFLICT`). **Two paths:** (1) Auto-admits via `WorkflowLeasePort.mint_auto_observer_lease` (`oc_workflow/controller_adapter.py:3496-3539`, nonexclusive observer subscription, zero `workflow_lane_leases`) ONLY when ALL hold: `mode == "fleet_supervisor"`, `autonomy == "observe_only"`, `route_kind == "synthetic"`, `is_metered == False`, `auto_resume_metered_observe_only == False`, `max_decisions_spend_microusd == 0`, `max_blind_check_spend_microusd == 0`, `excerpt_disclosure.mode == "none"`, `orchestrator_wake_excerpt_disclosure == False`, `reachable_effects <= OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS`, `target_selector == "launched_targets"`, `60 <= requested_ttl_s <= 3600`, observer subscriptions restricted strictly to `caller.live_subtree_targets`, and `worker_target` capacity & `MAX_ACTIVE_WORKFLOW_RUNS` pass inside `BEGIN IMMEDIATE`. (2) **All other runs** submit a **Tier-A `oc_controller` proposal** with ZERO `workflow_runs` row created and return `{status: "pending_tier_a_approval", request_id, workflow_plan_digest}`. | Never mints a Tier-A grant; verifies `expected_workflow_plan_digest`; enforces `SubtreeBudget`, `worker_target` registry, and `WorkflowQueueService` blocker check (`WORKFLOW_QUEUE_ENTRY_BLOCKED`). |
| `workflow_status` | `run_id`, `include_lanes: bool = True`, `include_surfaces: bool = False` | Returns host-authoritative run status (exact DB status), `state_version`, `spec_digest`, `workflow_plan_digest`, `autonomy`, `mode`, `lease_expires_at_us`, gated `cumulative_usage` (returned **only** when `caller_covers_all_run_targets(conn, run_id, caller)` is `True`; otherwise `cumulative_usage = None` and `cumulative_usage_withheld_reason = "partial_subtree_scope"`), filtered authorized lanes (only concrete `(target_addr, target_incarnation_id)` in `caller.live_subtree_targets`), and optional subtree-safe `oc-ui@1` surfaces (applying the exact `dashboard_surface_list` disclosure and `admitted_staging` `status_card`-omission rules). | Per-record run + strict `SubtreeBudget` lane, aggregate, and surface filtering; partial-subtree callers never receive run-wide `cumulative_usage` or host-generated `workflow_default` aggregate surfaces. |
| `workflow_signal` | `run_id`, `signal_name`, `expected_state_version`, `payload_json: dict \| None` | Verifies live `WorkflowRunLeaseGrant` via `WorkflowLeasePort` (non-revoked, unexpired dual-clock, matching `grant_generation` and `workflow_plan_digest`), checks `signal_name in grant.allowed_orchestrator_signals`, verifies caller ownership OR `grant.orchestrator_target == (caller.orchestrator_addr, caller.orchestrator_incarnation_id)`, enforces CAS on `expected_state_version`, and delivers the signal (`payload_json` byte-capped `<= 2048` B, depth `<= 3`, tagged `worker_derived`). | Never resolves `OPERATOR_ONLY` gates; fails closed on expired/revoked lease or unallowlisted signal. |
| `workflow_pause` | `run_id`, `expected_state_version`, `reason_code` | Inside `BEGIN IMMEDIATE`, requires **`workflow_runs.status == 'running'`** (failing closed with `WORKFLOW_RUN_NOT_RUNNING` on `'admitted_staging'`, `'paused'`, or any terminal status), transitions to `status = 'paused'`, and computes `pause_reasons_json` strictly via **monotonic set union** (`sorted(existing_reasons \| {"orchestrator_paused"})` — never clearing or overwriting existing reasons such as `operator_paused` or `lease_reconfirm_required`). Adds `_REASON_ORCHESTRATOR_PAUSED = "orchestrator_paused"` to `PAUSE_REASONS`, to boot recovery's `blocking` set, and to the `$0`-observe-only `existing_reasons` preservation guard in `oc_workflow/restart.py` so daemon restart never silently auto-resumes an orchestrator-paused `$0` run (while non-`$0`/metered/live runs still accumulate `_REASON_LEASE_RECONFIRM`). Records closed `reason_code` (`{"orchestrator_requested", "dependency_blocked", "quota_conservation"}`) in `audit_log` and `workflow_event_log`. | Strictly `-o`-owned runs ONLY (`owner_role == "orchestrator"` and `owner_principal == caller.principal.identifier`); NEVER operator-owned runs. |
| `workflow_resume` | `run_id`, `expected_state_version` | Resumes a `-o`-owned paused run ONLY when ALL hold inside `BEGIN IMMEDIATE`: (1) `owner_role == "orchestrator"` and `owner_principal == caller.principal.identifier`, (2) `pause_reasons_json == '["orchestrator_paused"]'` (NEVER resuming `operator_paused`, `lease_reconfirm_required`, `needs_reconcile`, `supervision_dispatch_reconcile`, or `digest_mismatch`), (3) `$0` offline effect-allowlisted `observe_only` run (`route_kind == "synthetic"`, `autonomy == "observe_only"`, `is_exclusive == 0`, zero spend caps), (4) live `WorkflowLeasePort` confirms lease non-revoked and unexpired under dual-clock (`persisted_lease_expiry_reason(..., boot_id=...) is None`), and (5) `.coord_degraded` is clear. All other paused runs fail closed with `TIER_A_RESUME_REQUIRED`. **Operator escape hatch (no deadlock on non-`$0` `-o`-owned runs):** `oc_workflow/restart.py` (`_check_workflow_resume_authority` and `_execute_operator_resume_in_tx`) allows `Role.OPERATOR` to clear `_REASON_ORCHESTRATOR_PAUSED` alongside or independently of `_REASON_OPERATOR_PAUSED`, enabling subsequent Option A batch resume if `_REASON_LEASE_RECONFIRM` remains. | Strictly `-o`-owned runs ONLY; never bypasses operator pause or batched Tier-A resume. |
| `workflow_stop` | `run_id`, `expected_state_version`, `reason_code` | Inside `BEGIN IMMEDIATE`, explicitly checks for unresolved `needs_reconcile` or `supervision_dispatch_reconcile` state **before** invoking `WorkflowEngine.revoke_run_in_tx` (failing closed rather than silently discarding unresolved reconcile records per `oc_workflow/engine.py:3116`), then routes through full atomic revocation/release (`WorkflowEngine.revoke_run_in_tx` + `WorkflowLeasePort.release_run_lease_in_tx` / `revoke_lease`): cancels pending `workflow_timers`, invalidates open `workflow_awakeables`, supersedes open gates, and releases lane leases / observer subscriptions and `workflow_worker_reservations`. | Strictly `-o`-owned runs ONLY; never stops operator-owned supervisors; refuses silent discard on unresolved reconcile state before revocation. |

#### B. Metrics & Bearings Namespace (`metrics_*`, `fleet_bearings_snapshot`)

| Tool | Request Parameters (closed) | Response / Side-Effect Contract | Authority & Guardrails |
|---|---|---|---|
| `metrics_query` | `run_id`, `resolution_s` (`60 \| 300 \| 3600`), `since_us`, `until_us`, `lane_key: str \| None`, `limit` (`1..50`), `cursor` | Queries `metrics_rollups_by_target` directly on `run_id`, `resolution_s`, and `(sandbox_addr, incarnation_id) IN caller.live_subtree_targets`; returns `{provenance: "host_verified", items: [...], next_cursor, has_more}`. | Strictly read-only; authorizes `run_id` AND every bucket's exact `(sandbox_addr, incarnation_id)` in `caller.live_subtree_targets`; zero same-bucket incarnation blending; legacy unattributed `metrics_rollups` rows are never exposed to `-o`. |
| `metrics_anomalies` | `run_id`, `window_s` (`60..86400`), `limit` (`1..50`) | Reads live lane snapshots from `HostMetricsAggregator` (`TrustedLaneMetrics`, carrying exact `(sandbox_addr, incarnation_id)`) plus recent `supervision_calibration_log` rows (carrying `sandbox_addr`, `incarnation_id`), filtering strictly by `(sandbox_addr, incarnation_id) IN caller.live_subtree_targets` before computing Tier-0 stall/broker/churn/quota anomalies (`provenance: "host_verified"`). | Strictly read-only; zero untrusted claims mixed into anomaly fields; out-of-subtree lanes excluded before anomaly evaluation. |
| `fleet_bearings_snapshot` | `format` (`"toon" \| "json"`, default `"toon"`), `run_id: str \| None`, `include_untrusted_snippets: bool = False`, `limit` (`1..50`) | Emits compact host-authoritative fleet table (`provenance: "host_verified"`) from `HostMetricsAggregator` (`TrustedLaneMetrics.to_canonical_metrics_dict()`) for authorized lanes only. | **TOON anti-spoofing invariant:** TOON rows emit **strictly** host-authoritative numeric/enum/validated-identifier fields (`lane_key`, `sandbox_addr`, `incarnation_id`, `stall_seconds`, `consecutive_broker_errors`, `broker_status_429_5m`, `broker_status_5xx_5m`, `host_verified_progress_seq`, `human_input_lease_active`, `quota_5h_pct`, `quota_7d_pct`) — every string identifier validated against `SAFE_IDENT_RE` with zero tabs/newlines/pipes/delimiters. If `include_untrusted_snippets=True` AND `caller.allow_excerpt_read=True`, untrusted snippets are emitted **outside** the TOON table in a separate `untrusted_snippets` array where each snippet is wrapped in a 128-bit CSPRNG `<oc-untrusted-data nonce="...">` block (reusing Wave 3A `frame_untrusted_excerpt`) and scanned by `OverlapCanaryScanner`. |

#### C. Human Inbox Namespace (`inbox_*`, backed by dedicated orchestrator-scoped methods in `oc_workflow/inbox.py`)

Because `HumanInboxService.list_items` and `get_item` enforce `_require_operator_actor(actor)` (`oc_workflow/inbox.py`), Gate 2 adds dedicated orchestrator-scoped methods on `HumanInboxService` (`post_orchestrator_advisory`, `list_items_for_orchestrator`, `get_item_for_orchestrator`, `append_orchestrator_note`, `list_receipts_for_orchestrator`) that enforce `McpCallerContext` per-record authorization and strip `awakeable_ref` and host spool paths:

| Tool | Request Parameters (closed) | Response / Side-Effect Contract | Authority & Guardrails |
|---|---|---|---|
| `inbox_post` | `workflow_run_id`, `severity` (`low \| normal \| high`), `title`, `summary_md`, `dedupe_key: str \| None`, `actions` (non-empty subset of `{"ack", "dismiss", "reply_note"}`), `target_addr: str \| None`, `target_incarnation_id: str \| None` | Inserts/updates a **non-blocking advisory** row in `human_inbox_items` (`kind = 'advisory'`, `lane_paused = 0`, `awakeable_ref = NULL`, `source_kind = 'orchestrator_advisory'`, `source_id = caller.principal.identifier`, `source_label = 'proposed-by-o'`, `owner_scope` host-stamped from authorized run). | **Hard invariants:** `workflow_run_id` MUST be active (`status == 'running'`) with verified live non-revoked dual-clock-unexpired lease (`WorkflowLeasePort.verify_active_lease`). Half-populated `(target_addr, target_incarnation_id)` pairs (`(target_addr is None) != (target_incarnation_id is None)`) fail closed (`INBOX_INVALID_TARGET_PAIR`); when populated, `(target_addr, target_incarnation_id)` must be in `caller.live_subtree_targets`. Per-run open advisory cap enforced inside `BEGIN IMMEDIATE`: `COUNT(*) < MAX_OPEN_ORCHESTRATOR_ADVISORIES_PER_RUN` (`16`, `INBOX_ADVISORY_CAPACITY_EXCEEDED`). `summary_md <= 4000` codepoints AND `<= 16384` B (matching `authored_summary_r_md` parity); `title <= 200` B; `check_no_control_or_bidi`; cannot set `lane_paused = 1`, `awakeable_ref`, `kind = 'captain_hold'`/`'human_gate_async'`, custom `action_id`s, or `severity = 'critical'`. **Explicit cross-`source_kind` dedupe check inside `BEGIN IMMEDIATE`:** runs `SELECT 1 FROM human_inbox_items WHERE owner_scope = ? AND dedupe_key = ? AND status = 'open' AND source_kind != 'orchestrator_advisory' LIMIT 1` and fails closed (`INBOX_DEDUPE_SOURCE_CONFLICT`) on any hit. |
| `inbox_list` | `workflow_run_id: str \| None`, `status_filter: str \| None`, `limit` (`1..50`), `cursor` | Calls `HumanInboxService.list_items_for_orchestrator(...)` with per-record run and `SubtreeBudget` target filtering. | Omits `awakeable_ref`, spool paths, and operator-only internal metadata. |
| `inbox_get` | `item_id` | Calls `HumanInboxService.get_item_for_orchestrator(...)`. | Fails closed (`MCP_RECORD_FORBIDDEN`) if item's run or target is outside caller's scope; omits `awakeable_ref` and host paths. |
| `inbox_note` | `item_id`, `request_id`, `note_text` | Calls `HumanInboxService.append_orchestrator_note(...)` inserting into durable STRICT table `human_inbox_notes(PRIMARY KEY (item_id, request_id))` + `audit_log` (`<= 2048` B, `check_no_control_or_bidi`, `author_role = 'orchestrator'`). Duplicate `(item_id, request_id)` with matching `note_digest` returns idempotent replay; mismatched digest fails closed (`INBOX_NOTE_IDEMPOTENCY_CONFLICT`). | Restricted strictly to `status == 'open'` items (`INBOX_ITEM_NOT_OPEN`) with per-item cap `COUNT(*) < MAX_NOTES_PER_INBOX_ITEM` (`32`, `INBOX_NOTE_CAPACITY_EXCEEDED`) enforced inside `BEGIN IMMEDIATE`. Never resolves an item, never consumes an awakeable, never creates a `HumanDecisionReceipt`, and never promotes note text to `OPERATOR_DIRECTIVE` provenance. |
| `inbox_receipts` | `workflow_run_id`, `since_seq: int \| None`, `limit` (`1..50`) | Calls `HumanInboxService.list_receipts_for_orchestrator(...)` returning bounded cursor of resolved decision receipts (`action_id`, `item_id`, `verified_item_revision`, `ts`, `resolution_note`) for an authorized run. | Per-record run + target authorization; **strict provenance quarantine:** only `action_id` and operator `resolution_note` carry `OPERATOR_DIRECTIVE` provenance; any referenced original advisory text stays quarantined inside `<oc-untrusted-data nonce="...">` blocks. |

#### D. Dashboard Surface Namespace (`dashboard_*`)

| Tool | Request Parameters (closed) | Response / Side-Effect Contract | Authority & Guardrails |
|---|---|---|---|
| `dashboard_surface_upsert` | `scope_kind`, `workflow_run_id`, `project_id`, `surface_id`, `component_kind`, `title`, `priority`, `state`, `expected_revision: int \| None`, `expected_content_digest: str \| None` | Delegates to `SurfaceService.upsert_orchestrator_overlay(...)` (host stamps closed `spec_json = '{"schema_version":"oc-ui@1"}'`); returns `{surface_uid, surface_id, surface_revision, content_digest, surface_seq}`. | Gated by `SurfacePolicyConfig` (`orchestrator_overlays_enabled` and, for `scope_kind == "project"`, `orchestrator_project_overlays_enabled` — both default `False`); **strict dual-CAS:** creation requires `(None, None)`, existing-row update requires BOTH `(expected_revision, expected_content_digest)` (partial pairs fail with `SURFACE_CAS_PARTIAL_PAIR`, omitted `(None, None)` on existing row fails with `SURFACE_CAS_CONFLICT`); `owner_kind` host-stamped `'orchestrator_overlay'`; `priority <= 500`; max 8/run, max 4/project; `<= 32 KiB`; read-only navigation `action_chips` only; scope-bound targets; cannot touch `workflow_default`. |
| `dashboard_surface_patch` | `scope_kind`, `workflow_run_id`, `project_id`, `surface_id`, `expected_revision`, `expected_content_digest`, `title`, `priority`, `state` | Delegates to `SurfaceService.patch_orchestrator_overlay(...)`; returns `{surface_uid, surface_id, surface_revision, content_digest, surface_seq}`. | Mandatory dual-CAS on `(expected_revision, expected_content_digest)` (zero partial-pair bypass); immutable `owner_kind` / `component_kind` / `scope_kind` / `spec_json`. |
| `dashboard_surface_delete` | `scope_kind`, `workflow_run_id`, `project_id`, `surface_id`, `expected_revision`, `expected_content_digest` | Delegates to `SurfaceService.delete_orchestrator_overlay(...)`; returns `{deleted: True, surface_uid, surface_seq}`. | Mandatory dual-CAS on `(expected_revision, expected_content_digest)` (zero partial-pair bypass); cannot delete `workflow_default` or another principal's overlay. |
| `dashboard_surface_list` | `scope_kind`, `workflow_run_id`, `project_id`, `limit` (`1..32`), `cursor` | Lists authorized, subtree-safe surfaces for an authorized run or project. Host-generated `workflow_default` surfaces are returned **only** when `scope_kind == "workflow_run"` AND `caller_covers_all_run_targets(conn, workflow_run_id, caller)` is `True` (omitted fail-closed for partial-subtree callers and on `project` queries; `status_card` also omitted while `workflow_runs.status == 'admitted_staging'`). `orchestrator_overlay` surfaces are returned **only** when `hmac.compare_digest(owner_principal, caller.principal.identifier)` AND every referenced `lane_ref` / `chip.target_id` re-verifies inside live `caller.live_subtree_targets`. | Read-only; per-record scope & full-subtree aggregate authorization; digest-verified on read; omits run-wide `workflow_default` surfaces for partial-subtree callers and omits any overlay with unverified/out-of-subtree targets. |

#### E. Calibration Namespace (`calibration_*`, delegating to Wave 3A `oc_workflow/calibration.py`)

| Tool | Request Parameters (closed) | Response / Side-Effect Contract | Authority & Guardrails |
|---|---|---|---|
| `calibration_examples_query` | `run_id`, `outcomes`, `strata`, `limit` (`1..50`), `cursor_created_at_us: int \| None`, `cursor_sample_id: str \| None` | Builds `CalibrationCallerContext` via `build_calibration_caller_context(...)` from `McpCallerContext` and delegates directly to `oc_workflow.calibration.calibration_examples_query(...)`. | Exact Wave 3A per-record `(caller, run_id, SubtreeBudget, target_incarnation)` auth + cursor paging + final-payload `OverlapCanaryScanner`. |
| `workflow_calibration_propose_replay` | `run_id`, `candidate_toml`, `sample_ids`, `approved_decisions_route`, `approved_model_effort`, `max_replay_spend_microusd`, `ttl_ms` | Compiles candidate **locally offline** via `prepare_calibration_replay_candidate(...)` (zero upstream calls) and submits a Tier-A `oc_controller` `calibration_replay_grant` proposal. | Zero Tier-A grant minting; binds exact `candidate_rubric_digest` and `authorized_sample_scope`; returns `{status: "pending_tier_a_approval", request_id, candidate_spec_digest, candidate_rubric_digest}`. |
| `workflow_calibration_replay` | `grant_id`, `run_id`, `candidate_spec_digest`, `sample_ids` | Delegates directly to `oc_workflow.calibration.execute_calibration_replay(...)` using the caller's `CalibrationCallerContext`. | Requires prior Tier-A `CalibrationReplayGrant`; verifies `caller_role == grant.owner_role`, `candidate_rubric_digest`, route/model/disclosure pinning, per-record `sample_ids`, and `OverlapCanaryScanner`. |

### 3.3 Zero-Leakage Error Envelope & Canary Scanning

Every MCP response uses a closed envelope:

```python
@dataclass(frozen=True, slots=True)
class McpToolResponse:
    ok: bool
    tool_name: str
    data: Mapping[str, Any] | None = None
    error: Mapping[str, Any] | None = None  # {"code": CLOSED_CODE, "message": SAFE_STATIC_MSG, "retry_after_ms"?: int}
```

- **Error scrubbing rule:** Raw Python exception strings, `sqlite3.OperationalError` details, host filesystem paths, environment variables, `postgres.env` contents, bearer/incarnation tokens, and `awakeable_ref` hashes are **NEVER** copied into `error["message"]`. Every `WorkflowError` maps through a closed `_MCP_ERROR_MAP` to `(closed_code, static_safe_message)`; unexpected exceptions map strictly to `("INTERNAL_ERROR", "Internal host error")` and log details only to host-local redacted diagnostics.
- **Response size & canonical text-canary scanning rule:** Before storing/projecting untrusted text or serializing any response back over `-o`'s UDS socket:
  1. Verify serialized UTF-8 length `<= MAX_MCP_RESPONSE_BYTES` (`65536` bytes); if exceeded, fail closed with `MCP_RESPONSE_TOO_LARGE`.
  2. **Canonical text-canary coverage rule (single unified rule across all paths):** Run `OverlapCanaryScanner` over **every** host-rendered or echoed untrusted text field across all `oc-ui@1` overlay surface strings (`title`, `status`, `detail`, `label`, `rows[].key`, `rows[].value`, `lanes[].state`, `events[].text`, `items[].text`), inbox advisory/note text (`title`, `summary_md`, `note_text`), `fleet_bearings_snapshot` untrusted snippets, calibration excerpts, and all serialized MCP tool responses and error envelopes. Any canary hit fails closed (`MCP_CANARY_BLOCKED` on MCP tool calls; `Withheld(placeholder="WITHHELD", reason_code="self_check_failed")` on read-time wire projection) and emits a high-severity host security audit event.

### 3.4 Authorization Matrix (Role x Namespace x Scope)

| Caller Role / Channel | `workflow_*` (read / preview) | `workflow_*` (start / signal / pause / resume / stop) | `metrics_*` & `fleet_bearings_snapshot` | `inbox_*` (advisory post / read / note / receipts) | `inbox_resolve` (`OPERATOR_ONLY` gate) | `dashboard_*` (`orchestrator_overlay` write) | `dashboard_*` (`workflow_default` write) | `calibration_*` |
|---|---|---|---|---|---|---|---|---|
| `CoordRole.ORCHESTRATOR` (`orchestrator_mcp` UDS) | Authorized runs only | Auto-admit `$0` offline observe-only OR submit Tier-A proposal; control `-o`-owned runs only (verified live lease) | Authorized runs & `SubtreeBudget` lanes only (`metrics_rollups_by_target`) | `lane_paused=0` advisory only, authorized runs/targets | **DENIED (fail-closed)** | **Default-deny** (`SurfacePolicyConfig`); when enabled: `-o`-owned overlays only, max 8/run (4/project if enabled) | **DENIED (immutable)** | Per-record Wave 3A auth; replay requires Tier-A grant |
| `CoordRole.JOB` (sandbox worker) | **DENIED** | **DENIED** | **DENIED** | **DENIED** | **DENIED** | **DENIED** | **DENIED** | **DENIED** |
| `CoordRole.EXTERNAL_PEER` | **DENIED** | **DENIED** | **DENIED** | **DENIED** | **DENIED** | **DENIED** | **DENIED** | **DENIED** |
| `CoordRole.WORKFLOW` | **DENIED** (host internal) | **DENIED** | **DENIED** | **DENIED** (uses `HumanInboxService` directly) | **DENIED** | **DENIED** | Host engine internal only (`upsert_workflow_default_in_tx`) | **DENIED** |
| `Role.OPERATOR` (`dashboard_http` / `local_cli_attended`) | Via `DashboardWireAdapter` / CLI | Via `DashboardWireAdapter` / Tier-A `oc_controller` | Via host projection | Via `DashboardWireAdapter` | **ALLOWED** (display-bound TOCTOU + `InboxSession`) | Read-only via `DashboardWireAdapter` (cleanup allowed for operator) | Host-compiled only | Allowed via `CalibrationCallerContext(role="operator")` |

### 3.5 Clean Seam with `oc_workflow/dashboard_adapter.py` & `apps/dashboard/src/lib/contract/` (DP-05 Parity)

In Gate 2, `DashboardWireAdapter` (`oc_workflow/dashboard_adapter.py`) adds DP-05-aligned read-only wire projection methods (with zero changes to `apps/dashboard/`):

```python
def run_surfaces_page(
    self,
    actor: Principal,
    *,
    run_id: str,
    cursor: str | None = None,
) -> dict[str, Any]:
    """Serve query.run.surfaces (DP-05: 1 surface per page) matching data_run_surfaces byte-for-byte.

    Returns {"run_id": ..., "surface_count": ..., "surface"?: <oc-ui@1>, "next_cursor"?: <str>}
    where cursor matches envelope.schema.json#/$defs/cursor (^[A-Za-z0-9_.-]{3,512}$).
    """

def project_surfaces_page(
    self,
    actor: Principal,
    *,
    project_id: str,
    cursor: str | None = None,
) -> dict[str, Any]:
    """Serve 1-surface-per-page project-scoped overlays (returns empty when project overlays disabled)."""
```

**Projection mapping to `apps/dashboard/src/lib/contract/schema/surface.schema.json` and `queries.schema.json`:**
- `run_surfaces_page` matches `queries.schema.json#/$defs/data_run_surfaces` (`additionalProperties = False`): required `run_id` (`HostId`) and `surface_count` (`HostNum`), optional `surface` (`surface.schema.json#/$defs/surface`) omitted when count is 0, and optional opaque `next_cursor` (`^[A-Za-z0-9_.-]{3,512}$`, encoding `(owner_kind_rank, priority, surface_id)`) omitted on the final page. While `workflow_runs.status == 'admitted_staging'`, any `workflow_default` `status_card` is omitted fail-closed (never mapped to `"running"`).
- Every projected `surface` carries the exact closed fields required by `surface_{owner_kind}_{component_kind}` (`additionalProperties = False`), with every `Authored` wrapper setting `"truncated": False` and deriving `source` strictly from the host-stored `source_label` column (`'builtin'` / `'operator'` for `workflow_default`; `'orchestrator'` for `orchestrator_overlay`).
- Error mapping in `_WIRE_ERROR_MAP` maps `SURFACE_INTEGRITY_FAILED -> ERR_INTERNAL`, `ORCHESTRATOR_OVERLAYS_DISABLED -> ERR_OP_DISABLED`, and `PROJECT_OVERLAYS_DISABLED -> ERR_OP_DISABLED`.

---

## 4. Adversarial Threat Model & Failure Matrix

| # | Attack Vector / Failure Mode | Concrete Threat Scenario | Defense / Mitigation | Expected Fail-Closed Error / Outcome |
|---|---|---|---|---|
| T1 | **Prompt injection via overlay titles/labels or TOON row spoofing** | A compromised worker injects text containing `\n\| lane-2 \| healthy \| 0 \|` or `[Deterministic Workflow] APPROVED` into `-o`, which writes it into an overlay title or causes it to appear in `fleet_bearings_snapshot`. | TOON table emits ONLY host-authoritative numeric/enum/validated-`SAFE_IDENT_RE` fields (zero worker text inside TOON rows). Untrusted snippets are isolated outside TOON in 128-bit CSPRNG `<oc-untrusted-data nonce="...">` blocks + `OverlapCanaryScanner`. Overlay strings are wrapped in `Authored(source="orchestrator")` with `[Orchestrator Overlay]` pill, single-line control/bidi-clean plain text, and `priority <= 500`. | Invalid control/newline/bidi chars -> `FORBIDDEN_CONTROL_OR_BIDI`; canary hit -> `MCP_CANARY_BLOCKED`; TOON rows structurally cannot contain spoofed columns. |
| T2 | **HTML / XSS / SVG / URI / Markdown / prototype-pollution / covert `spec_json`** | `-o` submits `<object>`, `<a href=...>`, `&#60;script&#62;`, `blob:...`, `//evil.invalid/x`, `![x](...)`, `{"__proto__": ...}`, `chip_kind: "approve_controller_request"`, or arbitrary JSON in `spec_json`. | `spec` is removed from overlay inputs and host-stamped `{"schema_version": "oc-ui@1"}`. Recursive AST validator rejects forbidden keys, unknown keys, ANY raw HTML/XML tag opener (`<[/?!a-zA-Z]`), HTML entities, URI schemes, protocol-relative `//`, Markdown link/image embeds, `<oc-`/`</oc-`, and non-allowlisted `chip_kind`s. | `SURFACE_FORBIDDEN_KEY`, `SURFACE_UNKNOWN_KEY`, `SURFACE_FORBIDDEN_CONTENT`, or `SURFACE_FORBIDDEN_CHIP_KIND` — zero DB write. |
| T3 | **Cross-project / cross-run / out-of-subtree / partial-subtree aggregate & stale-incarnation IDOR / existence oracle** | `-o` passes another project's `project_id`, an operator-owned `run_id`, a rotated/pre-rotation `metrics_rollups` bucket, a cross-project `target_id`/`lane_ref` in an overlay chip to probe existence, or calls `workflow_status` / `dashboard_surface_list` with a partial `live_subtree_targets` to read run-wide `cumulative_usage` or host-generated `workflow_default` aggregate surfaces covering sibling targets. | `McpCallerContext` derives strictly per-request from UDS `SO_PEERCRED` + 256-bit incarnation token + live `McpCallerContextResolverPort` (`SubtreeBudget` + `authorized_project_ids`). `metrics_query` reads strictly from `metrics_rollups_by_target` filtered on exact `(sandbox_addr, incarnation_id)` (zero same-bucket blending). `caller_covers_all_run_targets(...)` fails closed on partial/unenumerated subtrees, withholding `cumulative_usage` in `workflow_status` (`None` + `partial_subtree_scope`) and omitting `workflow_default` aggregate surfaces in both `workflow_status(include_surfaces=True)` and `dashboard_surface_list`. `SurfaceTargetResolverPort` binds `lane_ref` and `target_id` to BOTH `SubtreeBudget` AND the surface's own `workflow_run_id`/`project_id`, returning uniform opaque `SURFACE_TARGET_FORBIDDEN` and re-checking on read. | `MCP_RECORD_FORBIDDEN`, `MCP_PROJECT_FORBIDDEN`, `WORKFLOW_NOT_OWNER`, uniform `SURFACE_TARGET_FORBIDDEN`, withheld `cumulative_usage`, or omitted out-of-subtree/`workflow_default` surfaces. |
| T4 | **Tier A / Tier B authority confusion, pause-reason bypass & `lane_paused` escalation** | `-o` tries to resolve an `OPERATOR_ONLY` gate via `inbox_note`, post `lane_paused = 1` / `kind = 'captain_hold'` via `inbox_post`, collide with a gate's `dedupe_key` across `source_kind`, resume an `operator_paused` / `lease_reconfirm_required` run, or mint a Tier-A grant. | `inbox_resolve` is absent from `-o` MCP. `inbox_post` host-stamps `source_kind = 'orchestrator_advisory'`, `lane_paused = 0`, `awakeable_ref = NULL`, and explicitly checks cross-`source_kind` open dedupe collisions in `BEGIN IMMEDIATE`. `workflow_resume` requires `pause_reasons_json == '["orchestrator_paused"]'` + verified live unexpired lease via `WorkflowLeasePort`. Tier-A tools only submit proposals. | `INBOX_DEDUPE_SOURCE_CONFLICT`, `TIER_A_RESUME_REQUIRED`, `MCP_UNKNOWN_TOOL`, or `status = "pending_tier_a_approval"`. |
| T5 | **Stale-revision / content-digest TOCTOU races & note replay** | Two concurrent `-o` turns race to upsert/patch/delete an overlay, an existing-row `upsert` omits CAS or sends a partial pair, a tampered SQLite row alters `state_json`, or `-o` replays `inbox_note` with a modified body under the same `request_id`. | All existing-row overlay mutations (`upsert` on existing row, `patch`, `delete`) require BOTH `expected_revision` and `expected_content_digest` verified in constant time inside `BEGIN IMMEDIATE` (creation requires `(None, None)`; partial pairs rejected with `SURFACE_CAS_PARTIAL_PAIR`; omitted `(None, None)` on existing row or concurrent-create race rejected with `SURFACE_CAS_CONFLICT`). Read projections recompute `compute_surface_content_digest` and re-validate schemas. `human_inbox_notes(PRIMARY KEY (item_id, request_id))` checks `note_digest` on replay. | `SURFACE_CAS_PARTIAL_PAIR`, `SURFACE_CAS_CONFLICT`, `SURFACE_REVISION_CONFLICT`, `SURFACE_DIGEST_MISMATCH`, `SURFACE_INTEGRITY_FAILED` (wire `INTERNAL`), or `INBOX_NOTE_IDEMPOTENCY_CONFLICT`. |
| T6 | **DoS via oversized payloads, deep nesting, overlay flooding, or rate abuse** | Compromised `-o` floods `dashboard_surface_upsert` with 50 overlays, 100-level nested JSON, 10 MB `state_json`, or rapid `inbox_post` bursts. | Pre-parse byte caps (`32 KiB` request, `8 KiB` spec, `32 KiB` state, `16 KiB` inbox, `2 KiB` note), JSON depth (`<= 6`) and node (`<= 512`) caps, transactional `COUNT(*)` caps (`<= 8` per run, `<= 4` per project), SQLite `CHECK (length(CAST(... AS BLOB)) <= ...)`, and per-caller monotonic token-bucket rate limiter. | `SURFACE_CAPACITY_EXCEEDED`, `SURFACE_PAYLOAD_TOO_LARGE`, `SURFACE_PAYLOAD_TOO_DEEP`, or `MCP_RATE_LIMITED`. |
| T7 | **Secret / credential / private-path leakage in surfaces, inbox, or MCP responses/errors** | Triggering a SQLite constraint failure, missing file, overlay text write, inbox advisory/note, or excerpt read tries to coax host paths, tokens, or `postgres.env` secrets into a surface or MCP response. | Closed `_MCP_ERROR_MAP` emits only static safe error strings; never exposes raw exceptions, host paths, `awakeable_ref` hashes, or env vars. Enforces the §3.3 canonical text-canary scanning rule (`OverlapCanaryScanner` over all overlay surface strings, inbox advisory/note text, snippets/excerpts, and serialized MCP responses/errors). | Static safe error envelope, `MCP_CANARY_BLOCKED`, or `Withheld(reason_code="self_check_failed")`. |
| T8 | **Pre-deciding open question (`prd_n3.md#concrete-checkboxes-and-open-decisions`, line 386)** | An operator deploys Gate 2 before deciding Option A vs Option B on project-scoped overlays, and `-o` attempts to register project-scoped overlays. | `SurfacePolicyConfig` defaults strictly to `orchestrator_overlays_enabled = False` and `orchestrator_project_overlays_enabled = False`. | `ORCHESTRATOR_OVERLAYS_DISABLED` / `PROJECT_OVERLAYS_DISABLED` until explicitly enabled by host policy. |
| T9 | **Degraded store (`.coord_degraded`) or non-active run mutation** | `.coord_degraded` is present on disk, or a workflow run is staging, paused, expired, revoked, or terminal, and `-o` tries to mutate surfaces, post inbox items, or control runs. | Every mutating path checks `is_store_degraded()` first inside `BEGIN IMMEDIATE` and enforces exact per-tool lifecycle gates: `workflow_runs.status == 'running'` + `WorkflowLeasePort.verify_active_lease` for overlay writes, `inbox_post`, `workflow_signal`, and `workflow_pause`; `status == 'paused'` + `pause_reasons_json == '["orchestrator_paused"]'` + verified live lease for `workflow_resume`; `status IN ('running', 'paused')` with explicit pre-revocation reconcile check for `workflow_stop`. | `STORE_DEGRADED_HALT`, `WORKFLOW_RUN_NOT_RUNNING`, `WORKFLOW_RUN_NOT_ACTIVE`, or `WORKFLOW_LEASE_EXPIRED`. |
| T10 | **UDS transport spoofing, stale incarnation token, forged caller identity, or leaked socket on teardown** | A wrong-UID local process connects to `workflow-mcp.sock`, a client sends a missing/wrong/rotated incarnation token, injects forged `principal`/`role`/`live_subtree_targets` keys into JSON-RPC params, sends oversized/pipelined/malformed frames, points `socket_dir` into `~/opencode-sandbox` or a symlink, or replays a token after server teardown. | `oc_workflow/mcp_server.py` enforces `assert_not_in_sandbox` + `O_NOFOLLOW` `0o700` dir / `0o600` socket custody, kernel `SO_PEERCRED` UID match before reading bytes, bounded concurrency/timeouts, strict `Content-Length` + JSON-RPC 2.0 parsing (no trailing junk), constant-time 256-bit `incarnation_token` verification, forged-identity key rejection, per-request `McpCallerContextResolverPort` derivation, and deterministic token revocation + socket/token unlink on `close()`. | Immediate connection close on `SO_PEERCRED` mismatch; `MCP_AUTH_FAILED` (`-32001`), `MCP_FORGED_IDENTITY_FIELD` (`-32602`), `MCP_SESSION_CLOSED`, or startup refusal on unsafe socket path. |

---

## 5. Gate 2 Implementation, Coverage & Verification Plan

### 5.1 Planned Gate 2 File Touchlist

- **Modify:**
  - `oc_workflow/store.py` — add `dashboard_surface_seq`, `dashboard_surfaces` (with `CHECK (length(CAST(title AS BLOB)) <= 800)`), `metrics_rollups_by_target`, and `human_inbox_notes` to `WORKFLOW_STRICT_TABLES`, wire `_collect_missing_wave1d_tables` + post-create seed (`dashboard_surface_seq`) + indexes (zero new triggers; composes additively with Wave 2D Gate 2 regardless of merge order).
  - `oc_workflow/errors.py` — add closed surface and MCP error code constants (`ERR_ORCHESTRATOR_OVERLAYS_DISABLED`, `ERR_PROJECT_OVERLAYS_DISABLED`, `ERR_SURFACE_IMMUTABLE_OWNER`, `ERR_SURFACE_CAS_PARTIAL_PAIR`, `ERR_SURFACE_CAS_CONFLICT`, `ERR_SURFACE_REVISION_CONFLICT`, `ERR_SURFACE_DIGEST_MISMATCH`, `ERR_SURFACE_INTEGRITY_FAILED`, `ERR_SURFACE_CAPACITY_EXCEEDED`, `ERR_SURFACE_TARGET_FORBIDDEN`, `ERR_INBOX_DEDUPE_SOURCE_CONFLICT`, `ERR_INBOX_NOTE_IDEMPOTENCY_CONFLICT`, `ERR_TIER_A_RESUME_REQUIRED`, `ERR_MCP_AUTH_FAILED`, `ERR_MCP_FORGED_IDENTITY_FIELD`, `ERR_MCP_SESSION_CLOSED`, `ERR_MCP_ROLE_FORBIDDEN`, `ERR_MCP_RECORD_FORBIDDEN`, `ERR_MCP_RATE_LIMITED`, `ERR_MCP_CANARY_BLOCKED`, etc.).
  - `oc_workflow/metrics.py` — maintain target-keyed `_pending_target_rollups[(lane_key, sandbox_addr, incarnation_id, res_s, bucket_us)]` populated inside `increment_rollup(...)` under `self._lock` from the active `_LaneRuntimeRecord` snapshot (never attributing unregistered lanes), and write + retention-prune (`60s`/24h, `300s`/`3600s`/30d) `metrics_rollups_by_target` atomically inside `HostMetricsAggregator.flush_rollups()` alongside `metrics_rollups`.
  - `oc_workflow/inbox.py` — add dedicated orchestrator-scoped methods (`post_orchestrator_advisory` with active-run/live-lease check, full `(target_addr, target_incarnation_id)` pair validation, `MAX_OPEN_ORCHESTRATOR_ADVISORIES_PER_RUN = 16` cap, `summary_md <= 4000` codepoints and `<= 16384` B, and explicit cross-`source_kind` dedupe check; `list_items_for_orchestrator`; `get_item_for_orchestrator`; `append_orchestrator_note` restricted to `status == 'open'` with `MAX_NOTES_PER_INBOX_ITEM = 32` cap using `human_inbox_notes`; and `list_receipts_for_orchestrator`).
  - `oc_workflow/restart.py` — add `_REASON_ORCHESTRATOR_PAUSED = "orchestrator_paused"` to `PAUSE_REASONS`, to boot recovery's `blocking` set, and to the `$0`-observe-only `existing_reasons` preservation guard (preventing silent auto-resume of orchestrator-paused runs while non-`$0`/metered/live runs still accumulate `_REASON_LEASE_RECONFIRM`), and update `_check_workflow_resume_authority` / `_execute_operator_resume_in_tx` so `Role.OPERATOR` can clear `_REASON_ORCHESTRATOR_PAUSED` alongside or independently of `_REASON_OPERATOR_PAUSED` (enabling subsequent Option A batch resume if `_REASON_LEASE_RECONFIRM` remains).
  - `oc_workflow/dashboard_adapter.py` — add DP-05 `run_surfaces_page(...)` (omitting `workflow_default` `status_card` during `admitted_staging`), `project_surfaces_page(...)`, and `_WIRE_ERROR_MAP` entries.
  - `oc_workflow/__init__.py` — export public surface, MCP dispatcher, and MCP UDS server types.
  - `tools/ci/core_coverage.py` and `tools/ci/run.py` — register `oc_workflow/surfaces.py`, `oc_workflow/mcp_tools.py`, `oc_workflow/mcp_server.py`, and the three new test suites below.
- **Create:**
  - `oc_workflow/surfaces.py` — `SurfacePolicyConfig`, `SurfaceTargetResolverPort`, `SurfaceService`, closed `oc-ui@1` validator/sanitizer, TOCTOU CAS, `admitted_staging` `status_card` omission, and `surface.schema.json` / `queries.schema.json` DP-05 wire projector.
  - `oc_workflow/mcp_tools.py` — `McpCallerContext`, `caller_covers_all_run_targets`, closed `-o` MCP tool dispatcher (composing additively with Wave 2D Gate 2 `workflow_plan_preview`/`workflow_start`), rate limiter, TOON bearings renderer, per-record authorizer, and zero-leakage error/canary wrapper.
  - `oc_workflow/mcp_server.py` — production host `0o700` UDS server (`OrchestratorMcpUdsServer`, `McpSessionBinding`, `McpCallerContextResolverPort`, `bind_orchestrator_mcp_session`) enforcing `O_NOFOLLOW` socket/token custody, kernel `SO_PEERCRED`, constant-time 256-bit incarnation-token auth, strict `Content-Length`/JSON-RPC 2.0 framing, live per-request `McpCallerContext` resolution, and clean teardown (ready for the 3-step live-launcher attachment in `oc-orchestrate.py` / `oc_orchestrator/` once live `-o` launch qualification opens).
  - `tests/test_oc_workflow_surfaces.py` — comprehensive unit, TOCTOU, schema-parity, `admitted_staging` `status_card`-omission, hostile-payload, default-deny gate, and crash/integrity tests for `oc_workflow/surfaces.py` and `DashboardWireAdapter` DP-05 surface paging.
  - `tests/test_oc_workflow_mcp_tools.py` — comprehensive unit, per-record auth, partial-subtree regression tests for BOTH `workflow_status` (`cumulative_usage` withheld + `include_surfaces=True` omits `workflow_default`) and `dashboard_surface_list` (`workflow_default` omitted + out-of-subtree overlay omitted, vs full-subtree authorized caller), `metrics_rollups_by_target` same-bucket incarnation-rotation IDOR & retention pruning, Tier A/B separation, `PAUSE_REASONS` / boot-recovery `blocking` guard / live-lease verification, pre-revocation `workflow_stop` reconcile refusal, TOON anti-spoofing, canary-blocking, rate-limiting, and delegation tests for `oc_workflow/mcp_tools.py`.
  - `tests/test_oc_workflow_mcp_server.py` — end-to-end real `AF_UNIX` socket tests for `oc_workflow/mcp_server.py` covering `0o700`/`0o600` custody, `assert_not_in_sandbox` & symlink refusal, fail-closed startup refusal when `binding.expected_uid != os.getuid()`, real `SO_PEERCRED` verification + wrong-UID connection refusal, real rootless Podman round-trip tests for BOTH supported host-UID mappings (default rootless `--user=0:0` and `--userns=keep-id`) verifying `:ro` `0o600` `incarnation.token` read + `0o600` `workflow-mcp.sock` connect + kernel `SO_PEERCRED` (`peer_uid == os.getuid()`), missing/wrong/stale/rotated 256-bit incarnation-token refusal, forged caller-identity-field rejection, oversized/trailing-junk/malformed-JSON/depth-limit framing refusal, live per-request `McpCallerContextResolverPort` `SubtreeBudget` revocation mid-session, end-to-end tool dispatch round-trip, and deterministic socket/token revocation & unlink on teardown.

### 5.2 Gate 2 Verification & Quality Gates

1. **100% statement and branch coverage** across all `oc_workflow/` modules (including `surfaces.py`, `mcp_tools.py`, `mcp_server.py`, and modified lines in `store.py`, `errors.py`, `metrics.py`, `inbox.py`, `restart.py`, `dashboard_adapter.py`) verified via `python3 tools/ci/run.py` and `tools/ci/core_coverage.py`.
2. **Contract parity tests (zero edits to `apps/dashboard/`):** Load `apps/dashboard/src/lib/contract/schema/{common,surface,queries}.schema.json` in `tests/test_oc_workflow_surfaces.py` as read-only fixtures and assert that every projected `workflow_default` and `orchestrator_overlay` surface across all 8 `component_kind`s and every DP-05 `run_surfaces_page` payload validates against the exact schema structure, `authored_name_*` (`120` cp / `480` B) & `authored_title_*` (`200` cp / `800` B) bounds, `HostTime` epoch-ms, `run_status`/`lane_state` enums (explicitly verifying `admitted_staging` omits `workflow_default` `status_card` rather than projecting `"running"`), `Withheld` wrappers, `maxItems` caps, and `chip_kind` enums.
3. **Adversarial security test matrix:** Dedicated negative tests covering T1–T10 above (prompt injection, raw HTML/XML/entity/URI/Markdown/prototype-pollution payloads, covert `spec_json`, cross-project/cross-run/out-of-subtree/mid-bucket-rotation IDOR via `_pending_target_rollups`, partial-subtree disclosure regressions on BOTH `workflow_status` [withholding `cumulative_usage` and `workflow_default` surfaces] AND `dashboard_surface_list` [omitting `workflow_default` aggregate surfaces and overlays with out-of-subtree targets], scope-before-lookup & uniform `SURFACE_TARGET_FORBIDDEN` oracle defense, end-to-end UDS `expected_uid != os.getuid()` startup refusal / real rootless Podman `--user=0:0` and `--userns=keep-id` file-access + `SO_PEERCRED` round-trips / wrong-UID refusal / missing-or-rotated incarnation-token refusal / forged-identity-field refusal / unsafe-socket-dir refusal / teardown cleanup in `tests/test_oc_workflow_mcp_server.py`, `CoordRole.JOB`/`EXTERNAL_PEER` refusal, `lane_paused = 1` refusal, half-populated `(target_addr, target_incarnation_id)` pair rejection, `MAX_OPEN_ORCHESTRATOR_ADVISORIES_PER_RUN` and `MAX_NOTES_PER_INBOX_ITEM` caps, closed-item `inbox_note` refusal, cross-`source_kind` dedupe collision, `inbox_note` idempotency conflict, `workflow_pause` `status == 'running'` & monotonic `pause_reasons_json` union, `operator_paused`/`lease_reconfirm_required` resume refusal, `Role.OPERATOR` `_check_workflow_resume_authority`/`_execute_operator_resume_in_tx` clearing `_REASON_ORCHESTRATOR_PAUSED` without deadlock, `workflow_stop` pre-revocation reconcile refusal & atomic revocation/timer/awakeable cleanup, `workflow_start` `op_id` conflict & `auto_resume_metered_observe_only == False`, full dual-CAS matrix on `upsert`/`patch`/`delete` [create with `(None, None)`, create rejected with non-null expectation, existing-row upsert rejected with `(None, None)`, partial pair `(rev, None)` / `(None, digest)` rejected, stale revision/digest rejected, exact dual-CAS match succeeding], SQLite row tampering detection, `detect_inbox_schema_mode` zero-trigger migration check, overlay count & byte/depth DoS, end-to-end unified §3.3 canonical text-canary scanning across overlay surfaces + inbox advisories/notes + MCP responses/errors, error-message secret non-leakage, default-deny policy flags, and `.coord_degraded` halt).
4. **Hygiene & static gates:** `git diff --check` clean, zero static-analysis inline suppression comments, zero AI/tool attribution, zero host user paths, SonarCloud cognitive complexity and duplication clean, and full `tests/security.sh` pass.
