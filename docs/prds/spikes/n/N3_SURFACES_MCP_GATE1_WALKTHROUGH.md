# PRD N3 Backend Surfaces & Per-Record-Authorized MCP Tools — Gate 1 Design & Security Walkthrough

- **Status:** Gate 1 design review (precedes Gate 2 production implementation PR)
- **Parent PRDs:** [prd_n.md](../../prd_n.md), [prd_n2.md](../../prd_n2.md), [prd_n3.md](../../prd_n3.md), [prd_m3a2.md](../../prd_m3a2.md)
- **Predecessors (merged on `main`):**
  - Wave 1A–1C (`#118`, `#126`, `#215`) — `oc_workflow/` statechart kernel, `HumanInboxService` (`oc_workflow/inbox.py`), immutable spool pinning (`oc_workflow/spool.py`), `DashboardWireAdapter` (`oc_workflow/dashboard_adapter.py`), and Option A restart controller (`oc_workflow/restart.py`).
  - Wave 1D (`#242`, [WAVE1D_GATE1_WALKTHROUGH.md](WAVE1D_GATE1_WALKTHROUGH.md)) — `oc_controller.py` `format_version = 2` covered bodies and DP-47 `CLOCK_BOOTTIME` dual-clock expiry.
  - Wave 2A–2B (`#251`, `#263`, [WAVE2A_GATE1_WALKTHROUGH.md](WAVE2A_GATE1_WALKTHROUGH.md), [WAVE2B_GATE1_WALKTHROUGH.md](WAVE2B_GATE1_WALKTHROUGH.md)) — `HostMetricsAggregator` & `metrics_rollups` (`oc_workflow/metrics.py`), observe-only supervisor runtime, and production `oc_controller.py` supervision leases.
  - Wave 2C (`#269`, `#276`, [WAVE2C_GATE1_WALKTHROUGH.md](WAVE2C_GATE1_WALKTHROUGH.md)) — typed stage contracts, host-generated Mermaid diagram (`oc_workflow/diagram.py`), `scout_lane` / `parallel_lanes`, and SQLite workflow queue (`oc_workflow/queue.py`).
  - Wave 3A (`#274`, [WAVE3A_GATE1_WALKTHROUGH.md](WAVE3A_GATE1_WALKTHROUGH.md)) — `CoordRole.WORKFLOW` hub dispatch, live `nudge_bounded` / `orchestrator_signal` supervision actions, `CalibrationCallerContext`, per-record `calibration_examples_query`, and Tier-A `CalibrationReplayGrant` replay (`oc_workflow/calibration.py`).
- **Rule:** Clear independent security review and general PR-style review on this Gate 1 walkthrough before writing any Gate 2 production code.

---

## 1. Scope, Open-Decision Boundary & Untouched Seams

### 1.1 Gate 2 Backend Deliverables (Covered by This Gate 1 Walkthrough)

This walkthrough specifies the backend storage, TOCTOU verification, wire projection seam, and per-record-authorized `-o` MCP tool contracts for [prd_n3.md](../../prd_n3.md) §2–§3:

1. **Additive `dashboard_surfaces` STRICT SQLite store & TOCTOU verification (`oc_workflow/store.py`, `oc_workflow/surfaces.py`):**
   - Add two STRICT SQLite tables (`dashboard_surface_seq` and `dashboard_surfaces`) registered in `WORKFLOW_STRICT_TABLES` (`oc_workflow/store.py`) via idempotent additive migration without modifying any existing Wave 1–3A table.
   - Store both host-generated `[Deterministic Workflow]` health cards (`owner_kind = 'workflow_default'`, zero LLM tokens, strictly immutable to `-o`) and bounded `[Orchestrator Overlay]` panels (`owner_kind = 'orchestrator_overlay'`, strictly max `8` per workflow run and max `4` per project when project-scoped overlays are explicitly enabled by host policy).
   - Enforce the closed `oc-ui@1` 8-component catalog (`status_card | metric_kpi | kv_table | lane_health_matrix | timeline_log | checklist_progress | sparkline_series | action_chips`) matching `apps/dashboard/src/lib/contract/schema/surface.schema.json` byte-for-byte in structure, item bounds, `owner_kind` / `kind` tags, and read-only `action_chips` splitting.
   - Enforce strict JSON schema validation, nesting depth cap (`<= 6`), payload size caps (`spec_json <= 8192` bytes, `state_json <= 32768` bytes), zero untrusted JS/HTML/CSS/raw markup/event handlers/prototype-pollution keys, escaped plain-text string validation (`check_no_control_or_bidi` + `is_contract_blank`), and conditional revision + SHA-256 `content_digest` CAS TOCTOU protection on every mutation.
   - Align cleanly with `human_inbox_items` (`oc_workflow/inbox.py` and `oc_workflow/spool.py`): `open_inbox_item` chips reference validated inbox IDs within the caller's scope, and `surfaces.py` never weakens or duplicates `human_inbox_items` or `workflow_awakeables` authority.
2. **Per-record-authorized host MCP tool contracts (`oc_workflow/mcp_tools.py`):**
   - Implement a closed, schema-validated host MCP dispatcher exposed exclusively to `-o` (`CoordRole.ORCHESTRATOR` / `Principal(role=Role.ORCHESTRATOR, channel="orchestrator_mcp")`) over `-o`'s private `0o700` UDS socket (`SO_PEERCRED` + 256-bit incarnation token; leaf sandboxes and untrusted callers fail closed unconditionally).
   - Provide closed request/response contracts for five namespaces:
     - `workflow_*`: `workflow_plan_preview`, `workflow_start`, `workflow_status`, `workflow_signal`, `workflow_pause`, `workflow_resume`, `workflow_stop`
     - `metrics_*` & bearings: `metrics_query`, `metrics_anomalies`, `fleet_bearings_snapshot`
     - `inbox_*`: `inbox_post`, `inbox_list`, `inbox_get`, `inbox_note`, `inbox_receipts`
     - `dashboard_*`: `dashboard_surface_upsert`, `dashboard_surface_patch`, `dashboard_surface_delete`, `dashboard_surface_list`
     - `calibration_*` (delegating directly to Wave 3A `oc_workflow/calibration.py`): `calibration_examples_query`, `workflow_calibration_propose_replay`, `workflow_calibration_replay`
   - Enforce host-derived per-record `(caller, run_id, project_id, SubtreeBudget, target_incarnation)` authorization on every row, write, and aggregate input; host-authoritative provenance on every metric/status field; zero secret/credential/env/private-path leakage; strict Tier A / Tier B / Tier C separation; and bounded pagination, payload caps, and per-caller rate limiting.
3. **Read-only wire projection seam (`oc_workflow/dashboard_adapter.py`):**
   - Add read-only `surfaces_list(...)` and `surface_get(...)` methods to `DashboardWireAdapter` projecting `dashboard_surfaces` rows directly into the `oc.dashboard@1` wire format (`surface.schema.json` + `Authored` / `Withheld` provenance wrappers from `common.schema.json`), with zero edits to `apps/dashboard/`.

### 1.2 Explicit Respect for Open Decision (`prd_n3.md:379`)

[prd_n3.md](../../prd_n3.md) carries an open `(decision needed)` question on whether `-o` may register `[Orchestrator Overlay]` surfaces *outside* an active workflow run (Option A: allow up to 4 project-scoped overlays; Option B: restrict `dashboard_surface_upsert` strictly to active `workflow_run_id`s).

**Gate 1 resolution without pre-deciding:**
- The schema supports both `scope_kind = 'workflow_run'` (bound to `workflow_run_id`) and `scope_kind = 'project'` (bound to `project_id`, `workflow_run_id IS NULL`, strictly capped at `MAX_PROJECT_OVERLAYS = 4`).
- `SurfaceService` accepts an immutable host-owned `SurfacePolicyConfig` whose defaults are **strictly default-deny**:
  ```python
  @dataclass(frozen=True, slots=True)
  class SurfacePolicyConfig:
      orchestrator_overlays_enabled: bool = False
      orchestrator_project_overlays_enabled: bool = False
  ```
- Until operator policy explicitly enables `orchestrator_overlays_enabled = True`, every `-o` overlay write (`dashboard_surface_upsert`, `dashboard_surface_patch`, `dashboard_surface_delete`) fails closed with `WorkflowPolicyError("ORCHESTRATOR_OVERLAYS_DISABLED", ...)`.
- Even when `orchestrator_overlays_enabled = True`, `scope_kind = "project"` writes remain **denied by default** (`WorkflowPolicyError("PROJECT_OVERLAYS_DISABLED", ...)`) until the operator resolves `prd_n3.md:379` (choosing Option A enables `orchestrator_project_overlays_enabled = True` with automatic project-stop cleanup; choosing Option B leaves it permanently `False`).
- Host-compiled `[Deterministic Workflow]` (`owner_kind = 'workflow_default'`) surfaces and read-only projections operate unconditionally regardless of the overlay capability flags.

### 1.3 Explicit Non-Goals & Untouched Seams

- **Zero edits to `apps/dashboard/**` or `tools/dashboard/**`:** `apps/dashboard/src/lib/contract/schema/surface.schema.json` and `common.schema.json` are treated strictly as read-only contract references.
- **Zero edits to `oc_controller.py`, `oc-sandbox`, `oc-bridge.py`, `oc_providers/`, `oc_orchestrator/`:** No new `oc_controller` grant kinds are introduced; Tier-A proposals reuse existing `WorkflowRunLease` and `CalibrationReplayGrant` flows.
- **No `config_*` MCP duplication:** `config_list/get/schema/diff/history/propose_revision` remain owned by `prd_l` (`oc_config_mcp.py`).
- **No Tier-A grant minting or Tier-B gate resolution via `-o` MCP:** `-o` cannot approve any Tier-A request, resolve any `OPERATOR_ONLY` Human Inbox item, create a `HumanDecisionReceipt`, set `lane_paused = 1`, or attach an awakeable.
- **No UI SDK DOM bridge (`prd_m3a2`):** The browser-side agent UI bridge stays separate under [prd_m3a2.md](../../prd_m3a2.md); `oc_workflow/mcp_tools.py` serves strictly the host-side `-o` UDS MCP channel.

---

## 2. Additive `dashboard_surfaces` STRICT SQLite Store & TOCTOU Verification

### 2.1 Additive STRICT SQLite DDL (`oc_workflow/store.py`)

Both tables are registered in `WORKFLOW_STRICT_TABLES` (`oc_workflow/store.py`) and created idempotently during `open_workflow_store` migration (`CREATE TABLE IF NOT EXISTS ... STRICT`) with `PRAGMA foreign_keys = ON`.

```sql
-- 1. Monotonic sequence counter for dashboard surface projections & invalidation cursors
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
    title                TEXT NOT NULL,
    priority             INTEGER NOT NULL CHECK (priority >= 0 AND priority <= 1000),
    surface_revision     INTEGER NOT NULL DEFAULT 1 CHECK (surface_revision >= 1),
    content_digest       TEXT NOT NULL CHECK (length(content_digest) = 64),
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
    -- workflow_default surfaces are always workflow_run-scoped and host/builtin/operator-sourced
    CHECK (owner_kind != 'workflow_default' OR (scope_kind = 'workflow_run' AND source_label IN ('builtin', 'operator'))),
    -- orchestrator_overlay surfaces are always orchestrator-sourced
    CHECK (owner_kind != 'orchestrator_overlay' OR source_label = 'orchestrator')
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
```

**Design invariants enforced by DDL:**
- `surface_uid` is a host-minted deterministic primary key: `domain_sha256("oc-n3-surface-uid-v1:", {"scope_kind": ..., "scope_id": ..., "owner_kind": ..., "surface_id": ...})[:32]` prefixed with `"surf_"`.
- Partitioned unique indexes include `owner_kind` so an `orchestrator_overlay` can **never** overwrite, squat, or shadow a `workflow_default` surface even if it picks the same `surface_id`.
- `CAST(... AS BLOB)` byte-length `CHECK` constraints enforce UTF-8 byte caps at the SQLite layer in addition to Python validation (`spec_json <= 8192` bytes, `state_json <= 32768` bytes).
- `source_label` uses the exact `common.schema.json#/$defs/Authored.source` enum subset (`'builtin'`, `'operator'`, `'orchestrator'`), never allowing `'orchestrator'` to claim `'builtin'` or `'operator'` provenance.

### 2.2 Closed `oc-ui@1` Component Catalog & Schema Validation (`oc_workflow/surfaces.py`)

Every surface payload (`spec_json` + `state_json`) is validated against a closed, schema-strict catalog aligned 1:1 with `apps/dashboard/src/lib/contract/schema/surface.schema.json` and `common.schema.json`:

| `component_kind` | `state_json` Closed Fields (`additionalProperties = False`) | Item / Length Caps | `workflow_default` Extra Rules | `orchestrator_overlay` Extra Rules |
|---|---|---|---|---|
| `status_card` | `status`, `detail` | `status <= 128` cp / `512` B; `detail <= 300` cp / `1200` B | `status` must be in closed `run_status` enum | `status` & `detail` rendered as `Authored(source="orchestrator")` |
| `metric_kpi` | `label`, `value`, `of` | `label <= 128` cp / `512` B; `value`, `of`: strict int `0..2^53-1` | Host-derived counters only | `label` rendered as `Authored(source="orchestrator")`; `value`/`of` strict non-negative ints |
| `kv_table` | `rows: [{key, value}]` | `<= 32` rows; each `key`/`value <= 128` cp / `512` B | Host-derived keys/values | All `key`/`value` rendered as `Authored(source="orchestrator")` |
| `lane_health_matrix` | `lanes: [{lane_ref, state}]` | `<= 16` lanes; `lane_ref`: `HostId`; `state <= 128` cp / `512` B | `state` must be in closed `lane_state` enum | `lane_ref` must belong to caller's authorized `SubtreeBudget` |
| `timeline_log` | `events: [{at, text}]` | `<= 64` events; `at`: `HostTime` (`0..2^53-1`); `text <= 300` cp / `1200` B | Host event timestamps & host summaries | `text` rendered as `Authored(source="orchestrator")` |
| `checklist_progress` | `items: [{text, done}]` | `<= 32` items; `text <= 128` cp / `512` B; `done`: strict `bool` | Host stage progress | `text` rendered as `Authored(source="orchestrator")` |
| `sparkline_series` | `label`, `values: [int]` | `label <= 128` cp / `512` B; `<= 120` strict ints `0..2^53-1` | Host rollup series | `label` rendered as `Authored(source="orchestrator")` |
| `action_chips` | `chips: [{chip_kind, target_id}]` | `<= 8` chips; `target_id`: `HostId` | `chip_kind` in `{open_thread, open_pty_observe, open_diff, open_inbox_item, workflow_signal, trigger_calibration_review}`; **NEVER** `approve_controller_request` or `take_input_lease` | `chip_kind` strictly in `{open_thread, open_pty_observe, open_diff, open_inbox_item}` (read-only navigation ONLY; zero state-mutating actions; labels are NEVER accepted on the wire and are rendered solely by Trusted Chrome from `chip_kind`) |

**Hard recursive payload sanitizer & rejection rules (`validate_surface_payload`):**
1. **No raw markup / JS / CSS / URLs / prototype pollution:**
   - Walk the decoded JSON AST with a hard depth limit `MAX_SURFACE_JSON_DEPTH = 6` and total node count cap `MAX_SURFACE_JSON_NODES = 512` (`SURFACE_PAYLOAD_TOO_DEEP` / `SURFACE_PAYLOAD_TOO_COMPLEX`).
   - Reject any dict containing keys in `FORBIDDEN_PROTO_KEYS = frozenset({"__proto__", "constructor", "prototype"})` (`SURFACE_FORBIDDEN_KEY`).
   - Reject any unknown key at any object level (`additionalProperties = False` -> `SURFACE_UNKNOWN_KEY`).
   - Reject floats, `NaN`, `Infinity`, and `bool`-as-`int` for every numeric field (`require_strict_int(..., min_value=0, max_value=MAX_SAFE_JS_INT)` where `MAX_SAFE_JS_INT = 9_007_199_254_740_991`).
   - Validate every string pre-UTF-8 with `check_no_control_or_bidi(val, label=..., allow_newlines=False)` (single-line plain text; `detail` and `timeline_log.text` disallow raw HTML/script tags and control/bidi characters) and `not is_contract_blank(val)` for required labels/titles.
   - Reject any string containing forbidden markup/scheme sequences (case-insensitive check): `<script`, `</script`, `<iframe`, `<svg`, `<style`, `<img`, `javascript:`, `vbscript:`, `data:`, `file://`, `http://`, `https://`, or inline event handler attributes (`on[a-z]+\s*=`), and reject `<oc-` / `</oc-` framing tags (`SURFACE_FORBIDDEN_CONTENT`). Trusted Chrome also renders every `Authored.text` as escaped plain text (never `innerHTML` / `{@html}`), giving defense-in-depth at both storage and rendering layers.
   - For `action_chips`: validate `target_id` against `HostId` (`^[A-Za-z0-9_.:/@+-]{1,128}$`), and for `orchestrator_overlay` verify that `target_id` is authorized in the caller's scope (`open_thread` / `open_pty_observe` / `open_diff` -> target in caller's `SubtreeBudget`; `open_inbox_item` -> item exists and is readable by caller).
2. **Hard count & size caps:**
   - `MAX_WORKFLOW_OVERLAYS_PER_RUN = 8` (per `prd_n3.md §2`).
   - `MAX_PROJECT_OVERLAYS_PER_PROJECT = 4` (per `prd_n3.md:379` Option A bound).
   - `MAX_WORKFLOW_DEFAULT_SURFACES_PER_RUN = 16`.
   - `MAX_SURFACE_SPEC_BYTES = 8192`; `MAX_SURFACE_STATE_BYTES = 32768`.
   - `title`: `1..200` codepoints, `<= 512` UTF-8 bytes (`common.schema.json#/$defs/authored_title_*`).
   - `surface_id`: `HostId` (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`).
   - `priority`: strict `int` in `0..1000` (`orchestrator_overlay` capped at `priority <= 500` so overlays can never sort above host-critical `workflow_default` cards at `501..1000`).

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

**TOCTOU verification rules inside `store.write_tx()` (`BEGIN IMMEDIATE`):**
1. **Degraded-store gate first:** Every write checks `engine.is_store_degraded()` (`.coord_degraded` predicate) and fails closed with `WorkflowDegradedError(ERR_STORE_DEGRADED_HALT, ...)`.
2. **Conditional CAS on `patch` and `delete` (mandatory):**
   - `patch_overlay(...)` and `delete_overlay(...)` REQUIRE both `expected_revision: int` and `expected_content_digest: str` (64-hex SHA-256).
   - Inside `BEGIN IMMEDIATE`, read the live row by `surface_uid`:
     - If missing -> fail closed (`SURFACE_NOT_FOUND`).
     - If `row["owner_kind"] != "orchestrator_overlay"` -> fail closed (`SURFACE_IMMUTABLE_OWNER`).
     - If `row["owner_principal"] != caller.principal_id` -> fail closed (`SURFACE_NOT_OWNER`).
     - If `int(row["surface_revision"]) != expected_revision` -> fail closed (`SURFACE_REVISION_CONFLICT`).
     - If `not hmac.compare_digest(str(row["content_digest"]), expected_content_digest)` -> fail closed (`SURFACE_DIGEST_MISMATCH`).
   - On `patch_overlay`: apply strictly closed top-level field updates (`title`, `priority`, `state` — `component_kind`, `owner_kind`, `scope_kind`, `workflow_run_id`, `project_id`, and `surface_id` are immutable across patches), re-validate the entire merged payload against the closed `oc-ui@1` schema, recompute `new_digest`:
     - If `hmac.compare_digest(new_digest, old_digest)` -> **no-op idempotent return** preserving `surface_revision` and `surface_seq` (no spurious WAL churn).
     - Otherwise -> increment `surface_revision = old_revision + 1`, bump `dashboard_surface_seq`, update row, and append an `audit_log` entry (`dashboard_surface_patched`).
3. **Optional CAS + no-op preservation on `upsert_overlay`:**
   - If the target `(scope, 'orchestrator_overlay', surface_id)` does not exist: verify count `< MAX_WORKFLOW_OVERLAYS_PER_RUN` (8) or `< MAX_PROJECT_OVERLAYS_PER_PROJECT` (4) inside `BEGIN IMMEDIATE` (eliminating concurrent count-check races), insert with `surface_revision = 1`, bump `dashboard_surface_seq`, and audit (`dashboard_surface_created`).
   - If the row exists and `expected_revision` / `expected_content_digest` are supplied: verify both in constant time (failing closed on mismatch). If unchanged digest -> preserve `surface_revision`. Otherwise increment `surface_revision` and audit (`dashboard_surface_updated`).
4. **Integrity verification on read projection (`list_surfaces` / `get_surface`):**
   - On every read, recompute `compute_surface_content_digest(...)` from the stored row columns and compare via `hmac.compare_digest` against `row["content_digest"]`.
   - If a row fails schema re-validation or digest verification (tampered SQLite row): **never project tampered text** — omit the row from the normal list, increment `surfaces_unprojectable` in the response envelope (mirroring `HumanInboxService.list_items`'s `inbox_unprojectable` pattern), and fail closed with `SURFACE_INTEGRITY_FAILED` (mapped to wire `INTERNAL` in `DashboardWireAdapter`) on `get_surface`.
5. **Lifecycle & project-stop cleanup:**
   - When a workflow run reaches a terminal status (`completed | failed | cancelled | revoked`), its `workflow_default` surfaces remain read-only historical projections for the run view, while `orchestrator_overlay` writes to non-active runs (`status NOT IN ('admitted_staging', 'running', 'paused')`) are refused fail-closed (`WORKFLOW_RUN_NOT_ACTIVE`).
   - When project-scoped overlays are enabled (Option A) and all sandboxes in `project_id` stop, `cleanup_stopped_project_overlays(project_id)` atomically deletes `scope_kind = 'project' AND owner_kind = 'orchestrator_overlay'` rows for that `project_id` inside `write_tx()` with an `audit_log` entry.

### 2.4 Alignment with `human_inbox_items` (`oc_workflow/inbox.py` & `oc_workflow/spool.py`)

- `human_inbox_items` remains the single authoritative store for Tier-B Human Inbox items (`item_revision`, `content_digest`, `review_pin_v2_sha256`, `SpoolPinRecord`, `verify_spool_unchanged_in_tx`).
- `dashboard_surfaces` NEVER stores `awakeable_ref`, spool paths, or approval pins.
- When `HumanInboxService` resolves or supersedes a gate item, `SurfaceService.refresh_workflow_default_surfaces_in_tx(conn, run_id, ...)` may update the host-owned `workflow_default` surface inside the same transaction (or on the next engine tick) using strictly host-computed counters (`open_human_gates`, `current_state`, `run_status`).
- When an `action_chips` widget carries `chip_kind == "open_inbox_item"`, clicking it in Trusted Chrome navigates strictly to the Tier-B Human Inbox drawer for `target_id` — it never triggers `inbox_resolve` or bypasses `EvidenceCoverageLedger` / display-bound TOCTOU verification.

### 2.5 Python Module Signatures (`oc_workflow/surfaces.py`)

```python
@dataclass(frozen=True, slots=True)
class SurfacePolicyConfig:
    orchestrator_overlays_enabled: bool = False
    orchestrator_project_overlays_enabled: bool = False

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
class SurfaceListPage:
    items: tuple[dict[str, Any], ...]
    next_cursor: tuple[int, str] | None
    has_more: bool
    snapshot_seq: int
    surfaces_unprojectable: int

class SurfaceService:
    def __init__(
        self,
        store: WorkflowStore,
        *,
        clock: ClockPort,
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
        spec: Mapping[str, Any],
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

    def list_surfaces_for_wire(
        self,
        actor: Principal,
        *,
        scope_kind: Literal["workflow_run", "project"],
        scope_id: str,
        limit: int = 32,
        cursor: tuple[int, str] | None = None,
    ) -> SurfaceListPage: ...

    def project_surface_to_oc_ui_v1(self, record: SurfaceRecord) -> dict[str, Any]: ...

    def cleanup_stopped_project_overlays(self, project_id: str, *, actor: Principal) -> int: ...
```

---

## 3. Per-Record-Authorized Host MCP Tool Contracts (`oc_workflow/mcp_tools.py`)

### 3.1 Transport Binding & Host-Derived `McpCallerContext`

The `-o` MCP server runs strictly on `-o`'s private `0o700` host-owned UDS socket. Every JSON-RPC / tool invocation constructs an immutable `McpCallerContext` **exclusively from host transport authentication** (never from tool arguments):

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
4. **Per-caller rate limiting:** Host-monotonic token bucket per `(principal_id, tool_namespace)` (`write_ops <= 20/min`, `read_ops <= 120/min`, `inbox_post <= 10/min`, `surface_write <= 20/min`) failing closed with `MCP_RATE_LIMITED` + `retry_after_ms`.
5. **Degraded-store gate:** Every mutating tool (and every run-start/signal/inbox/surface write) checks `is_store_degraded()` and fails closed with `STORE_DEGRADED_HALT`.
6. **Per-record authorization helper (`authorize_run_for_mcp_caller`, `authorize_target_for_mcp_caller`, `authorize_project_for_mcp_caller`):**
   - **Run authorization:** A `workflow_runs` row is accessible to `-o` ONLY IF:
     1. `(row["owner_role"] == "orchestrator" and hmac.compare_digest(row["owner_principal"], caller.principal.identifier))`, OR
     2. For read-only / allowlisted-signal tools on a run explicitly bound to this orchestrator's `orchestrator_target`: `ot == (caller.orchestrator_addr, caller.orchestrator_incarnation_id)` (exact match including live incarnation).
     - **Mutating control tools (`workflow_pause`, `workflow_resume`, `workflow_stop`) require condition (1) strictly (`owner_role == "orchestrator"` and `owner_principal == caller.principal.identifier`)** — `-o` can NEVER pause, resume, or stop an operator-owned supervisor or another orchestrator's run.
   - **Target authorization:** Every lane/sandbox record `(sandbox_addr, incarnation_id)` MUST be present in `caller.live_subtree_targets` (derived from live `SubtreeBudget`). Unauthorized records are NEVER returned individually (fail closed `MCP_RECORD_FORBIDDEN`) and are **excluded BEFORE aggregation** in every rollup/snapshot/scorecard query.
   - **Project authorization:** Any `project_id` MUST belong to `caller.authorized_project_ids` (`MCP_PROJECT_FORBIDDEN`).

### 3.2 Closed Tool Catalog & Exact Request / Response Contracts

#### A. Workflow Namespace (`workflow_*`)

| Tool | Request Parameters (closed, `additionalProperties=False`) | Response / Side-Effect Contract | Authority & Guardrails |
|---|---|---|---|
| `workflow_plan_preview` | `workflow_id`, `run_parameters` | Pure offline `compile_workflow_plan()` (zero DB writes, zero upstream calls); returns `{workflow_id, spec_digest, workflow_plan_digest, semantics_version, mode, autonomy, route_kind, reachable_effects, limits, auto_admissible, rendered_view}` (`oc_workflow/diagram.py` tables + Mermaid) | Read-only; rejects unknown/invalid `workflow_id`; `run_parameters.task_title` / `task_brief_md` tagged `worker_derived` for `-o`. |
| `workflow_start` | `workflow_id`, `expected_workflow_plan_digest`, `run_parameters`, `worker_target`, `requested_ttl_s`, `op_id` | **Two paths:** (1) If `mode == "fleet_supervisor"` AND `autonomy == "observe_only"` AND `route_kind == "synthetic"` AND `$0` spend AND `reachable_effects <= OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS` AND `target_selector == "launched_targets"` AND `worker_target` capacity & `MAX_ACTIVE_WORKFLOW_RUNS` pass -> auto-admits via nonexclusive observer subscription (zero `workflow_lane_leases`). (2) **All other runs** (any statechart, any live route, any spend > `$0`, any `nudge_bounded`/`orchestrator_signal`) -> submits a **Tier-A `oc_controller` proposal** with ZERO `workflow_runs` row created and returns `{status: "pending_tier_a_approval", request_id, workflow_plan_digest}`. | Never mints a Tier-A grant; verifies `expected_workflow_plan_digest`; enforces `SubtreeBudget`, `worker_target` registry, and `WorkflowQueueService` blocker check (`WORKFLOW_QUEUE_ENTRY_BLOCKED`). |
| `workflow_status` | `run_id`, `include_lanes: bool = True`, `include_surfaces: bool = False` | Returns host-authoritative run status, `state_version`, `spec_digest`, `workflow_plan_digest`, `autonomy`, `mode`, `lease_expires_at_us`, `cumulative_usage`, filtered authorized lanes, and optional `oc-ui@1` surfaces. | Per-record run + `SubtreeBudget` lane filtering; unauthorized lanes excluded before return. |
| `workflow_signal` | `run_id`, `signal_name`, `expected_state_version`, `payload_json: dict \| None` | Delivers a closed allowlisted signal to an active run (`status == "running"`) if `signal_name` is in the lease's `allowed_orchestrator_signals`; `payload_json` (if any) is byte-capped (`<= 2048` B), depth-capped (`<= 3`), and tagged `worker_derived`. | Requires `-o` ownership OR lease-bound `orchestrator_target` + signal in `allowed_orchestrator_signals`; CAS on `expected_state_version`; never resolves `OPERATOR_ONLY` gates. |
| `workflow_pause` | `run_id`, `expected_state_version`, `reason_code` | Pauses a `-o`-owned active run (`reason_code` from closed enum `{"orchestrator_requested", "dependency_blocked", "quota_conservation"}`). | Strictly `-o`-owned runs ONLY (`owner_role == "orchestrator"` and `owner_principal == caller`); NEVER operator-owned runs. |
| `workflow_resume` | `run_id`, `expected_state_version` | Resumes a `-o`-owned paused run ONLY if it is `$0` offline effect-allowlisted `observe_only` with valid unexpired lease and `.coord_degraded` clear; all other paused runs fail closed with `TIER_A_RESUME_REQUIRED`. | Strictly `-o`-owned runs ONLY; never bypasses batched Tier-A resume for stateful/metered/live runs. |
| `workflow_stop` | `run_id`, `expected_state_version`, `reason_code` | Transitions a `-o`-owned run to `cancelled`, revokes its lane leases/observer subscriptions, releases `workflow_worker_reservations`, and supersedes open gates atomically in `write_tx()`. | Strictly `-o`-owned runs ONLY; never stops operator-owned supervisors. |

#### B. Metrics & Bearings Namespace (`metrics_*`, `fleet_bearings_snapshot`)

| Tool | Request Parameters (closed) | Response / Side-Effect Contract | Authority & Guardrails |
|---|---|---|---|
| `metrics_query` | `run_id`, `resolution_s` (`60 \| 300 \| 3600`), `since_us`, `until_us`, `lane_key: str \| None`, `limit` (`1..50`), `cursor` | Queries `metrics_rollups` joined with authorized lane records; returns `{provenance: "host_verified", items: [...], next_cursor, has_more}`. | Strictly read-only; authorizes `run_id` AND every `(sandbox_addr, incarnation_id)` in `caller.live_subtree_targets`; unauthorized rows excluded before any aggregate. |
| `metrics_anomalies` | `run_id`, `window_s` (`60..86400`), `limit` (`1..50`) | Returns host-computed active Tier-0 stall/broker/churn/quota anomalies for authorized lanes only, with `provenance: "host_verified"` on every record. | Strictly read-only; zero untrusted claims mixed into anomaly fields. |
| `fleet_bearings_snapshot` | `format` (`"toon" \| "json"`, default `"toon"`), `run_id: str \| None`, `include_untrusted_snippets: bool = False`, `limit` (`1..50`) | Emits compact host-authoritative fleet table (`provenance: "host_verified"`) from `HostMetricsAggregator` (`TrustedLaneMetrics.to_canonical_metrics_dict()`) for authorized lanes only. | **TOON anti-spoofing invariant:** TOON rows emit **strictly** host-authoritative numeric/enum/validated-identifier fields (`lane_key`, `sandbox_addr`, `incarnation_id`, `stall_seconds`, `consecutive_broker_errors`, `broker_status_429_5m`, `broker_status_5xx_5m`, `host_verified_progress_seq`, `human_input_lease_active`, `quota_5h_pct`, `quota_7d_pct`) — every string identifier validated against `SAFE_IDENT_RE` with zero tabs/newlines/pipes/delimiters. If `include_untrusted_snippets=True` AND `caller.allow_excerpt_read=True`, untrusted snippets are emitted **outside** the TOON table in a separate `untrusted_snippets` array where each snippet is wrapped in a 128-bit CSPRNG `<oc-untrusted-data nonce="...">` block (reusing Wave 3A `frame_untrusted_excerpt`) and scanned by `OverlapCanaryScanner`. |

#### C. Human Inbox Namespace (`inbox_*`)

| Tool | Request Parameters (closed) | Response / Side-Effect Contract | Authority & Guardrails |
|---|---|---|---|
| `inbox_post` | `workflow_run_id`, `severity` (`low \| normal \| high`), `title`, `summary_md`, `dedupe_key: str \| None`, `actions` (non-empty subset of `{"ack", "dismiss", "reply_note"}`), `target_addr: str \| None`, `target_incarnation_id: str \| None` | Inserts/updates a **non-blocking advisory** row in `human_inbox_items` (`kind = 'advisory'`, `lane_paused = 0`, `awakeable_ref = NULL`, `source_kind = 'orchestrator_advisory'`, `source_id = caller.principal.identifier`, `source_label = 'proposed-by-o'`, `owner_scope` host-stamped from authorized run). | **Hard invariants:** `summary_md <= 16384` bytes; `title <= 200` bytes; `check_no_control_or_bidi`; cannot set `lane_paused = 1`, cannot attach `awakeable_ref`, cannot set `kind = 'captain_hold'` or `'human_gate_async'`, cannot supply custom `action_id`s or `severity = 'critical'`. Partitioned `dedupe_key` collision with any non-`orchestrator_advisory` row fails closed (`INBOX_DEDUPE_SOURCE_CONFLICT`). Target `(target_addr, target_incarnation_id)` if given must be in `caller.live_subtree_targets`. |
| `inbox_list` | `workflow_run_id: str \| None`, `status_filter: str \| None`, `limit` (`1..50`), `cursor` | Lists authorized inbox items for runs owned/accessible by `-o` (reusing `HumanInboxService` scrubbing & cursor paging). | Per-record authorization on `workflow_run_id` and `(target_addr, target_incarnation_id)`; omits operator-only internal metadata; never exposes raw spool host paths or `awakeable_ref` token hashes. |
| `inbox_get` | `item_id` | Returns sanitized read projection of one authorized inbox item. | Fails closed (`MCP_RECORD_FORBIDDEN`) if item's run or target is outside caller's scope; never exposes `awakeable_ref` or host filesystem paths. |
| `inbox_note` | `item_id`, `request_id`, `note_text` | Appends an idempotent `(item_id, request_id)` advisory note (`<= 2048` bytes, `check_no_control_or_bidi`, provenance `"orchestrator"`) to an authorized open item (`audit_log` + `workflow_event_log`). | Never resolves an item, never consumes an awakeable, never creates a `HumanDecisionReceipt`, and never promotes note text to `OPERATOR_DIRECTIVE` provenance. |
| `inbox_receipts` | `workflow_run_id`, `since_seq: int \| None`, `limit` (`1..50`) | Returns bounded read-only cursor of resolved decision receipts (`action_id`, `item_id`, `verified_item_revision`, `ts`, `resolution_note`) for an authorized run. | Per-record run + target authorization; **strict provenance quarantine:** only `action_id` and operator `resolution_note` carry `OPERATOR_DIRECTIVE` provenance; any referenced original advisory text stays quarantined inside `<oc-untrusted-data nonce="...">` blocks. |

#### D. Dashboard Surface Namespace (`dashboard_*`)

| Tool | Request Parameters (closed) | Response / Side-Effect Contract | Authority & Guardrails |
|---|---|---|---|
| `dashboard_surface_upsert` | `scope_kind`, `workflow_run_id`, `project_id`, `surface_id`, `component_kind`, `title`, `priority`, `spec`, `state`, `expected_revision: int \| None`, `expected_content_digest: str \| None` | Delegates to `SurfaceService.upsert_orchestrator_overlay(...)`; returns `{surface_uid, surface_id, surface_revision, content_digest, surface_seq}`. | Gated by `SurfacePolicyConfig` (`orchestrator_overlays_enabled` and, for `scope_kind == "project"`, `orchestrator_project_overlays_enabled` — both default `False`); `owner_kind` host-stamped `'orchestrator_overlay'`; max 8/run, max 4/project; `<= 32 KiB`; read-only navigation `action_chips` only; cannot touch `workflow_default`. |
| `dashboard_surface_patch` | `scope_kind`, `workflow_run_id`, `project_id`, `surface_id`, `expected_revision`, `expected_content_digest`, `title`, `priority`, `state` | Delegates to `SurfaceService.patch_orchestrator_overlay(...)`; returns `{surface_uid, surface_id, surface_revision, content_digest, surface_seq}`. | Mandatory CAS on `(expected_revision, expected_content_digest)`; immutable `owner_kind` / `component_kind` / `scope_kind`. |
| `dashboard_surface_delete` | `scope_kind`, `workflow_run_id`, `project_id`, `surface_id`, `expected_revision`, `expected_content_digest` | Delegates to `SurfaceService.delete_orchestrator_overlay(...)`; returns `{deleted: True, surface_uid, surface_seq}`. | Mandatory CAS on `(expected_revision, expected_content_digest)`; cannot delete `workflow_default` or another principal's overlay. |
| `dashboard_surface_list` | `scope_kind`, `workflow_run_id`, `project_id`, `limit` (`1..32`), `cursor` | Lists authorized surfaces (both `workflow_default` and `orchestrator_overlay`) for an authorized run or project. | Read-only; per-record scope authorization; digest-verified on read. |

#### E. Calibration Namespace (`calibration_*`, delegating to Wave 3A `oc_workflow/calibration.py`)

| Tool | Request Parameters (closed) | Response / Side-Effect Contract | Authority & Guardrails |
|---|---|---|---|
| `calibration_examples_query` | `run_id`, `outcomes`, `strata`, `limit` (`1..50`) | Builds `CalibrationCallerContext` via `build_calibration_caller_context(...)` from `McpCallerContext` and delegates directly to `oc_workflow.calibration.calibration_examples_query(...)`. | Exact Wave 3A per-record `(caller, run_id, SubtreeBudget, target_incarnation)` auth + final-payload `OverlapCanaryScanner`. |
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
- **Response size & canary cap:** Before serializing any response back over `-o`'s UDS socket:
  1. Verify serialized UTF-8 length `<= MAX_MCP_RESPONSE_BYTES` (`65536` bytes); if exceeded, fail closed with `MCP_RESPONSE_TOO_LARGE` (prompting caller to narrow `limit` or cursor).
  2. Run `OverlapCanaryScanner` over any response containing untrusted snippets, notes, or calibration excerpts; on canary hit, fail closed with `MCP_CANARY_BLOCKED` and emit a high-severity host security audit event.

### 3.4 Authorization Matrix (Role x Namespace x Scope)

| Caller Role / Channel | `workflow_*` (read / preview) | `workflow_*` (start / signal / pause / resume / stop) | `metrics_*` & `fleet_bearings_snapshot` | `inbox_*` (advisory post / read / note / receipts) | `inbox_resolve` (`OPERATOR_ONLY` gate) | `dashboard_*` (`orchestrator_overlay` write) | `dashboard_*` (`workflow_default` write) | `calibration_*` |
|---|---|---|---|---|---|---|---|---|
| `CoordRole.ORCHESTRATOR` (`orchestrator_mcp` UDS) | Authorized runs only | Auto-admit `$0` offline observe-only OR submit Tier-A proposal; control `-o`-owned runs only | Authorized runs & `SubtreeBudget` lanes only | `lane_paused=0` advisory only, authorized runs/targets | **DENIED (fail-closed)** | **Default-deny** (`SurfacePolicyConfig`); when enabled: `-o`-owned overlays only, max 8/run (4/project if enabled) | **DENIED (immutable)** | Per-record Wave 3A auth; replay requires Tier-A grant |
| `CoordRole.JOB` (sandbox worker) | **DENIED** | **DENIED** | **DENIED** | **DENIED** | **DENIED** | **DENIED** | **DENIED** | **DENIED** |
| `CoordRole.EXTERNAL_PEER` | **DENIED** | **DENIED** | **DENIED** | **DENIED** | **DENIED** | **DENIED** | **DENIED** | **DENIED** |
| `CoordRole.WORKFLOW` | **DENIED** (host internal) | **DENIED** | **DENIED** | **DENIED** (uses `HumanInboxService` directly) | **DENIED** | **DENIED** | Host engine internal only (`upsert_workflow_default_in_tx`) | **DENIED** |
| `Role.OPERATOR` (`dashboard_http` / `local_cli_attended`) | Via `DashboardWireAdapter` / CLI | Via `DashboardWireAdapter` / Tier-A `oc_controller` | Via host projection | Via `DashboardWireAdapter` | **ALLOWED** (display-bound TOCTOU + `InboxSession`) | Read-only via `DashboardWireAdapter` (delete/cleanup allowed for operator) | Host-compiled only | Allowed via `CalibrationCallerContext(role="operator")` |

### 3.5 Clean Seam with `oc_workflow/dashboard_adapter.py` & `apps/dashboard/src/lib/contract/`

In Gate 2, `DashboardWireAdapter` (`oc_workflow/dashboard_adapter.py`) gains two read-only wire methods (with zero changes to `apps/dashboard/`):

```python
def surfaces_list(
    self,
    actor: Principal,
    *,
    scope_kind: Literal["workflow_run", "project"],
    scope_id: str,
    limit: int = 32,
    cursor: tuple[int, str] | None = None,
) -> dict[str, Any]:
    """Serve read-only oc-ui@1 surface list projected directly to surface.schema.json."""

def surface_get(
    self,
    actor: Principal,
    *,
    surface_uid: str,
) -> dict[str, Any]:
    """Serve single oc-ui@1 surface projected to surface.schema.json (INTERNAL on integrity error)."""
```

**Projection mapping to `apps/dashboard/src/lib/contract/schema/surface.schema.json`:**
- Every projected object emits the exact closed fields required by `surface_{owner_kind}_{component_kind}` (`additionalProperties = False`):
  - `surface_id` (`HostId`), `owner_kind` (`const`), `priority` (`HostNum`), `kind` (`const`), `title` (`Authored(text, source, truncated=False)`), plus the component-specific payload fields (`status`/`detail`, `label`/`value`/`of`, `rows`, `lanes`, `events`, `items`, `values`, `chips`).
- `source` on every `Authored` wrapper is derived strictly from the host-stored `source_label` column (`'builtin'` / `'operator'` for `workflow_default`; `'orchestrator'` for `orchestrator_overlay`).
- Error mapping in `_WIRE_ERROR_MAP` maps `SURFACE_INTEGRITY_FAILED -> ERR_INTERNAL`, `ORCHESTRATOR_OVERLAYS_DISABLED -> ERR_OP_DISABLED`, and `PROJECT_OVERLAYS_DISABLED -> ERR_OP_DISABLED`.

---

## 4. Adversarial Threat Model & Failure Matrix

| # | Attack Vector / Failure Mode | Concrete Threat Scenario | Defense / Mitigation | Expected Fail-Closed Error / Outcome |
|---|---|---|---|---|
| T1 | **Prompt injection via overlay titles/labels or TOON row spoofing** | A compromised worker injects text containing `\n\| lane-2 \| healthy \| 0 \|` or `[Deterministic Workflow] APPROVED` into `-o`, which writes it into an overlay title or causes it to appear in `fleet_bearings_snapshot`. | TOON table emits ONLY host-authoritative numeric/enum/validated-`SAFE_IDENT_RE` fields (zero worker text inside TOON rows). Untrusted snippets are isolated outside TOON in 128-bit CSPRNG `<oc-untrusted-data nonce="...">` blocks + `OverlapCanaryScanner`. Overlay strings are wrapped in `Authored(source="orchestrator")` with `[Orchestrator Overlay]` pill, single-line control/bidi-clean plain text, and `priority <= 500`. | Invalid control/newline/bidi chars -> `FORBIDDEN_CONTROL_OR_BIDI`; canary hit -> `MCP_CANARY_BLOCKED`; TOON rows structurally cannot contain spoofed columns. |
| T2 | **HTML / XSS / SVG / URL / prototype-pollution payloads in `oc-ui@1`** | `-o` submits `<img src=x onerror=alert(1)>`, `javascript:alert(1)`, `https://evil.invalid/track.png`, `{"__proto__": {"isAdmin": true}}`, or `chip_kind: "approve_controller_request"` in `dashboard_surface_upsert`. | Recursive AST validator rejects forbidden keys (`__proto__`, `constructor`, `prototype`), unknown keys (`additionalProperties=False`), markup/scheme tokens (`<script`, `<img`, `<svg`, `javascript:`, `data:`, `https:`, `on*=`), and non-allowlisted `chip_kind`s. `orchestrator_overlay` allows ONLY the 4 read-only navigation chips. | `SURFACE_FORBIDDEN_KEY`, `SURFACE_UNKNOWN_KEY`, `SURFACE_FORBIDDEN_CONTENT`, or `SURFACE_FORBIDDEN_CHIP_KIND` — zero DB write. |
| T3 | **Cross-project / cross-run / out-of-subtree IDOR & incarnation spoofing** | `-o` passes another project's `project_id`, an operator-owned `run_id`, or an out-of-subtree `(sandbox_addr, incarnation_id)` to `metrics_query`, `fleet_bearings_snapshot`, `inbox_get`, `dashboard_surface_upsert`, or `workflow_stop`. | `McpCallerContext` is constructed solely from host UDS `SO_PEERCRED` + live incarnation + live `SubtreeBudget` + `authorized_project_ids`. Every tool authorizes `run_id`, `project_id`, and every individual `(sandbox_addr, incarnation_id)` before read, aggregate, or write. | `MCP_RECORD_FORBIDDEN`, `MCP_PROJECT_FORBIDDEN`, or `WORKFLOW_NOT_OWNER`; unauthorized rows excluded before any aggregate. |
| T4 | **Tier A / Tier B authority confusion & `lane_paused` escalation** | `-o` tries to resolve an `OPERATOR_ONLY` gate via `inbox_note`, post `lane_paused = 1` / `kind = 'captain_hold'` via `inbox_post`, collide with a gate's `dedupe_key`, or mint a `WorkflowRunLease` / `CalibrationReplayGrant` via MCP. | `inbox_resolve` is absent from `-o` MCP. `inbox_post` host-stamps `source_kind = 'orchestrator_advisory'`, `lane_paused = 0`, `awakeable_ref = NULL`, `kind = 'advisory'`, and closed actions `{"ack", "dismiss", "reply_note"}` (also enforced by SQLite `CHECK` constraints). Dedupe collision with another `source_kind` fails closed. Tier-A tools only submit proposals. | `INBOX_DEDUPE_SOURCE_CONFLICT`, `MCP_UNKNOWN_TOOL`, or `status = "pending_tier_a_approval"` — zero grant minted, zero awakeable consumed. |
| T5 | **Stale-revision / content-digest TOCTOU races** | Two concurrent `-o` turns (or a stale cached view) race to patch or delete an overlay, or a tampered SQLite row alters `state_json` after `content_digest` was stored. | `patch` and `delete` require both `expected_revision` and `expected_content_digest` verified in constant time inside `BEGIN IMMEDIATE`. Read projections recompute `compute_surface_content_digest` on every row and exclude/fail-closed on mismatch. | `SURFACE_REVISION_CONFLICT`, `SURFACE_DIGEST_MISMATCH`, or `SURFACE_INTEGRITY_FAILED` (wire `INTERNAL`). |
| T6 | **DoS via oversized payloads, deep nesting, overlay flooding, or rate abuse** | Compromised `-o` floods `dashboard_surface_upsert` with 50 overlays, 100-level nested JSON, 10 MB `state_json`, or rapid `inbox_post` bursts. | Pre-parse byte cap (`32 KiB` request, `8 KiB` spec, `32 KiB` state, `16 KiB` inbox), JSON depth (`<= 6`) and node (`<= 512`) caps, transactional `COUNT(*)` caps (`<= 8` per run, `<= 4` per project), `SQLite CHECK (length(CAST(... AS BLOB)) <= ...)`, and per-caller monotonic token-bucket rate limiter. | `SURFACE_CAPACITY_EXCEEDED`, `SURFACE_PAYLOAD_TOO_LARGE`, `SURFACE_PAYLOAD_TOO_DEEP`, or `MCP_RATE_LIMITED`. |
| T7 | **Secret / credential / private-path leakage in MCP responses or errors** | Triggering a SQLite constraint failure, missing file, or excerpt read tries to coax host paths, tokens, or `postgres.env` secrets into an MCP response. | Closed `_MCP_ERROR_MAP` emits only static safe error strings; never exposes raw exceptions, host paths, `awakeable_ref` hashes, or env vars. `OverlapCanaryScanner` scans every text-bearing response before returning. | Static safe error envelope or `MCP_CANARY_BLOCKED`. |
| T8 | **Pre-deciding open question `prd_n3.md:379`** | An operator deploys Gate 2 before deciding Option A vs Option B on project-scoped overlays, and `-o` attempts to register project-scoped overlays. | `SurfacePolicyConfig` defaults strictly to `orchestrator_overlays_enabled = False` and `orchestrator_project_overlays_enabled = False`. | `ORCHESTRATOR_OVERLAYS_DISABLED` / `PROJECT_OVERLAYS_DISABLED` until explicitly enabled by host policy. |
| T9 | **Degraded store (`.coord_degraded`) or non-active run mutation** | `.coord_degraded` is present on disk, or a workflow run has already completed/revoked, and `-o` tries to mutate surfaces, post inbox items, or start/resume runs. | Every mutating path checks `is_store_degraded()` first and verifies `workflow_runs.status IN ('admitted_staging', 'running', 'paused')` inside `BEGIN IMMEDIATE`. | `STORE_DEGRADED_HALT` or `WORKFLOW_RUN_NOT_ACTIVE`. |

---

## 5. Gate 2 Implementation, Coverage & Verification Plan

### 5.1 Planned Gate 2 File Touchlist

- **Modify:**
  - `oc_workflow/store.py` — add `dashboard_surface_seq` and `dashboard_surfaces` to `WORKFLOW_STRICT_TABLES` and idempotent migration DDL.
  - `oc_workflow/errors.py` — add closed surface and MCP error code constants (`ERR_ORCHESTRATOR_OVERLAYS_DISABLED`, `ERR_PROJECT_OVERLAYS_DISABLED`, `ERR_SURFACE_IMMUTABLE_OWNER`, `ERR_SURFACE_REVISION_CONFLICT`, `ERR_SURFACE_DIGEST_MISMATCH`, `ERR_SURFACE_INTEGRITY_FAILED`, `ERR_SURFACE_CAPACITY_EXCEEDED`, `ERR_MCP_ROLE_FORBIDDEN`, `ERR_MCP_RECORD_FORBIDDEN`, `ERR_MCP_RATE_LIMITED`, `ERR_MCP_CANARY_BLOCKED`, etc.).
  - `oc_workflow/dashboard_adapter.py` — add read-only `surfaces_list(...)`, `surface_get(...)`, and `_WIRE_ERROR_MAP` entries.
  - `oc_workflow/__init__.py` — export public surface and MCP dispatcher types.
  - `tools/ci/core_coverage.py` and `tools/ci/run.py` — register `oc_workflow/surfaces.py`, `oc_workflow/mcp_tools.py`, and the two new test suites below.
- **Create:**
  - `oc_workflow/surfaces.py` — `SurfacePolicyConfig`, `SurfaceService`, closed `oc-ui@1` validator/sanitizer, TOCTOU CAS, and `surface.schema.json` wire projector.
  - `oc_workflow/mcp_tools.py` — `McpCallerContext`, closed `-o` MCP tool dispatcher, rate limiter, TOON bearings renderer, per-record authorizer, and zero-leakage error/canary wrapper.
  - `tests/test_oc_workflow_surfaces.py` — comprehensive unit, TOCTOU, schema-parity, hostile-payload, default-deny gate, and crash/integrity tests for `oc_workflow/surfaces.py` and `DashboardWireAdapter` surface reads.
  - `tests/test_oc_workflow_mcp_tools.py` — comprehensive unit, per-record auth, IDOR, Tier A/B separation, TOON anti-spoofing, canary-blocking, rate-limiting, and delegation tests for `oc_workflow/mcp_tools.py`.

### 5.2 Gate 2 Verification & Quality Gates

1. **100% statement and branch coverage** across all `oc_workflow/` modules (including `surfaces.py`, `mcp_tools.py`, and modified lines in `store.py`, `errors.py`, `dashboard_adapter.py`) verified via `python3 tools/ci/run.py` and `tools/ci/core_coverage.py`.
2. **Contract parity tests (zero edits to `apps/dashboard/`):** Load `apps/dashboard/src/lib/contract/schema/surface.schema.json` in `tests/test_oc_workflow_surfaces.py` as a read-only fixture and assert that every projected `workflow_default` and `orchestrator_overlay` surface across all 8 `component_kind`s validates against the exact schema structure, required keys, `const` tags, `maxItems` caps, and `chip_kind` enums.
3. **Adversarial security test matrix:** Dedicated negative tests covering T1–T9 above (prompt injection, XSS/SVG/URL/prototype pollution, cross-project/cross-run/out-of-subtree IDOR, `CoordRole.JOB` / `EXTERNAL_PEER` refusal, `lane_paused = 1` refusal, dedupe-key collision across `source_kind`, stale revision & digest CAS conflict, SQLite row tampering detection, overlay count & byte/depth DoS, canary block, error-message secret non-leakage, default-deny policy flags, and `.coord_degraded` halt).
4. **Hygiene & static gates:** `git diff --check` clean, zero static-analysis inline suppression comments, zero AI/tool attribution, zero host user paths, SonarCloud cognitive complexity and duplication clean, and full `tests/security.sh` pass.
