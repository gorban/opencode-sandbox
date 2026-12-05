"""Declarative oc-ui@1 dashboard surfaces store, validator, dual-CAS TOCTOU, and DP-05 wire projection."""

import base64
from collections.abc import Callable, Mapping
from dataclasses import dataclass
import hmac
import json
import re
import sqlite3
from typing import Any, Literal, Protocol

from oc_workflow.canonical import (
    SAFE_IDENT_RE,
    canonical_json_bytes,
    canonical_json_str,
    check_no_control_or_bidi,
    domain_sha256,
    is_contract_blank,
    require_strict_bool,
    require_strict_int,
    validate_hex_sha256,
    validate_opaque_id,
)
from oc_workflow.errors import (
    ERR_MCP_CANARY_BLOCKED,
    ERR_MCP_PROJECT_FORBIDDEN,
    ERR_MCP_RECORD_FORBIDDEN,
    ERR_ORCHESTRATOR_OVERLAYS_DISABLED,
    ERR_PROJECT_OVERLAYS_DISABLED,
    ERR_STORE_DEGRADED_HALT,
    ERR_SURFACE_CAS_CONFLICT,
    ERR_SURFACE_CAS_PARTIAL_PAIR,
    ERR_SURFACE_CAPACITY_EXCEEDED,
    ERR_SURFACE_DIGEST_MISMATCH,
    ERR_SURFACE_FORBIDDEN_CHIP_KIND,
    ERR_SURFACE_FORBIDDEN_CONTENT,
    ERR_SURFACE_FORBIDDEN_KEY,
    ERR_SURFACE_IMMUTABLE_OWNER,
    ERR_SURFACE_INTEGRITY_FAILED,
    ERR_SURFACE_NOT_FOUND,
    ERR_SURFACE_NOT_OWNER,
    ERR_SURFACE_PAYLOAD_TOO_COMPLEX,
    ERR_SURFACE_PAYLOAD_TOO_DEEP,
    ERR_SURFACE_PAYLOAD_TOO_LARGE,
    ERR_SURFACE_REVISION_CONFLICT,
    ERR_SURFACE_TARGET_FORBIDDEN,
    ERR_SURFACE_UNKNOWN_KEY,
    ERR_UNAUTHORIZED,
    ERR_WORKFLOW_LEASE_EXPIRED,
    ERR_WORKFLOW_RUN_NOT_ACTIVE,
    WorkflowAuthError,
    WorkflowDegradedError,
    WorkflowLeaseError,
    WorkflowPolicyError,
    WorkflowSchemaError,
    WorkflowStaleError,
)
from oc_workflow.inbox import principal_holds_audience
from oc_workflow.ports import (
    ALLOWED_WAVE1_COLUMNS,
    ALLOWED_WAVE1_METRICS,
    ClockPort,
    Principal,
    Role,
    WorkflowLeasePort,
    WorkflowRunLeaseGrant,
    read_clock_bracket,
)
from oc_workflow.store import WorkflowStore, append_audit_log_in_tx
from oc_workflow.supervision_policy import OverlapCanaryScannerPort

SURFACE_CONTENT_DIGEST_DOMAIN = "oc-n3-surface-content-v1:"
SURFACE_UID_DOMAIN = "oc-n3-surface-uid-v1:"
OC_UI_SCHEMA_VERSION = "oc-ui@1"

SCOPE_WORKFLOW_RUN: Literal["workflow_run"] = "workflow_run"
SCOPE_PROJECT: Literal["project"] = "project"
OWNER_WORKFLOW_DEFAULT: Literal["workflow_default"] = "workflow_default"
OWNER_ORCHESTRATOR_OVERLAY: Literal["orchestrator_overlay"] = "orchestrator_overlay"
SOURCE_BUILTIN: Literal["builtin"] = "builtin"
SOURCE_OPERATOR: Literal["operator"] = "operator"
SOURCE_ORCHESTRATOR: Literal["orchestrator"] = "orchestrator"

_KIND_STATUS_CARD = "status_card"
_KIND_METRIC_KPI = "metric_kpi"
_KIND_KV_TABLE = "kv_table"
_KIND_LANE_HEALTH_MATRIX = "lane_health_matrix"
_KIND_TIMELINE_LOG = "timeline_log"
_KIND_CHECKLIST_PROGRESS = "checklist_progress"
_KIND_SPARKLINE_SERIES = "sparkline_series"
_KIND_ACTION_CHIPS = "action_chips"

VALID_SCOPE_KINDS: frozenset[str] = frozenset({SCOPE_WORKFLOW_RUN, SCOPE_PROJECT})
VALID_OWNER_KINDS: frozenset[str] = frozenset({OWNER_WORKFLOW_DEFAULT, OWNER_ORCHESTRATOR_OVERLAY})
VALID_DEFAULT_SOURCES: frozenset[str] = frozenset({SOURCE_BUILTIN, SOURCE_OPERATOR})
VALID_ALL_SOURCES: frozenset[str] = VALID_DEFAULT_SOURCES | frozenset({SOURCE_ORCHESTRATOR})
VALID_COMPONENT_KINDS: frozenset[str] = frozenset(
    {
        _KIND_STATUS_CARD,
        _KIND_METRIC_KPI,
        _KIND_KV_TABLE,
        _KIND_LANE_HEALTH_MATRIX,
        _KIND_TIMELINE_LOG,
        _KIND_CHECKLIST_PROGRESS,
        _KIND_SPARKLINE_SERIES,
        _KIND_ACTION_CHIPS,
    }
)
OVERLAY_CHIP_KINDS: frozenset[str] = frozenset(
    {"open_thread", "open_pty_observe", "open_diff", "open_inbox_item"}
)
DEFAULT_CHIP_KINDS: frozenset[str] = OVERLAY_CHIP_KINDS | frozenset(
    {"workflow_signal", "trigger_calibration_review"}
)
WIRE_RUN_STATUSES: frozenset[str] = frozenset(
    {"running", "paused", "completed", "failed", "cancelled", "revoked"}
)
WIRE_LANE_STATES: frozenset[str] = frozenset({"ok", "stalled", "waiting"})
WITHHELD_REASONS: frozenset[str] = frozenset(
    {"source_not_allowed", "unrecorded_write_path", "self_check_failed", "too_large"}
)
ALLOWED_SURFACE_METRICS: frozenset[str] = ALLOWED_WAVE1_METRICS | frozenset(
    {
        "supervision.tp_count",
        "supervision.fp_count",
        "supervision.tn_count",
        "supervision.fn_count",
        "supervision.abstention_count",
    }
)
FORBIDDEN_PROTO_KEYS: frozenset[str] = frozenset({"__proto__", "constructor", "prototype"})

MAX_SAFE_JS_INT = 9_007_199_254_740_991
MAX_SURFACE_JSON_DEPTH = 6
MAX_SURFACE_JSON_NODES = 512
MAX_SURFACE_SPEC_BYTES = 8192
MAX_SURFACE_STATE_BYTES = 32768
MAX_WORKFLOW_OVERLAYS_PER_RUN = 8
MAX_PROJECT_OVERLAYS_PER_PROJECT = 4
MAX_WORKFLOW_DEFAULT_SURFACES_PER_RUN = 16
MAX_OVERLAY_PRIORITY = 500
MAX_SURFACE_PRIORITY = 1000

MAX_TITLE_CP = 200
MAX_TITLE_BYTES = 800
MAX_NAME_CP = 120
MAX_NAME_BYTES = 480
MAX_DETAIL_CP = 300
MAX_DETAIL_BYTES = 1200

HOST_ID_RE = re.compile(r"^[A-Za-z0-9_.:/@+-]{1,128}$", re.ASCII)
SURFACE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", re.ASCII)
_SURFACE_UID_RE = re.compile(r"^surf_[0-9a-f]{32}$", re.ASCII)
CURSOR_RE = re.compile(r"^[A-Za-z0-9_.-]{3,512}$", re.ASCII)
_FORBIDDEN_CONTENT_RE = re.compile(
    r"<[/?!a-zA-Z]"
    r"|&#(?:x[0-9a-fA-F]+|\d+);"
    r"|[A-Za-z][A-Za-z0-9+.-]*://"
    r"|(?:javascript|vbscript|data|blob|file)\s*:"
    r"|//"
    r"|!?\[[^\]]*\]\([^)]*\)"
    r"|</?oc-",
    re.IGNORECASE,
)

ERR_CURSOR_INVALID = "CURSOR_INVALID"
_ERR_INVALID_SPEC = "INVALID_SPEC"
_ERR_INVALID_SCOPE = "INVALID_SCOPE"
_ERR_MSG_TARGET_FORBIDDEN = "Target not authorized for surface scope"
_ERR_MSG_CANARY_BLOCKED = "Surface text blocked by security canary scanner"
_ERR_MSG_RUN_NOT_AUTHORIZED = "Workflow run not authorized"
_ERR_MSG_OPERATOR_REQUIRED = "Operator on allowed channel required"

_UTF8 = "utf-8"
_STATUS_RUNNING = "running"
_FIELD_SCHEMA_VERSION = "schema_version"
_FIELD_SURFACE_ID = "surface_id"
_FIELD_OWNER_KIND = "owner_kind"
_FIELD_OWNER_PRINCIPAL = "owner_principal"
_FIELD_SCOPE_KIND = "scope_kind"
_FIELD_SCOPE_ID = "scope_id"
_FIELD_PRIORITY = "priority"
_FIELD_TITLE = "title"
_FIELD_KIND = "kind"
_FIELD_STATUS = "status"
_FIELD_DETAIL = "detail"
_FIELD_LABEL = "label"
_FIELD_VALUE = "value"
_FIELD_VALUES = "values"
_FIELD_ROWS = "rows"
_FIELD_LANES = "lanes"
_FIELD_LANE_REF = "lane_ref"
_FIELD_STATE = "state"
_FIELD_EVENTS = "events"
_FIELD_ITEMS = "items"
_FIELD_TEXT = "text"
_FIELD_CHIPS = "chips"
_FIELD_CHIP_KIND = "chip_kind"
_FIELD_TARGET_ID = "target_id"
_FIELD_TARGET_ADDR = "target_addr"
_FIELD_TARGET_INC = "target_incarnation_id"
_CHIP_OPEN_INBOX_ITEM = "open_inbox_item"
_FIELD_CONTENT_DIGEST = "content_digest"
_FIELD_SURFACE_UID = "surface_uid"
_FIELD_WORKFLOW_RUN_ID = "workflow_run_id"
_FIELD_PROJECT_ID = "project_id"
_FIELD_METRIC_IDS = "metric_ids"
_FIELD_COLUMNS = "columns"
_AUDIENCE_OPERATOR_ONLY = "operator_only"
_SYSTEM_WORKFLOW_ENGINE = "system:workflow_engine"
_WITHHELD_SELF_CHECK = "self_check_failed"

_SQL_BUMP_SURFACE_SEQ = "UPDATE dashboard_surface_seq SET last_seq = last_seq + 1 WHERE id = 1"
_SQL_SELECT_SURFACE_BY_UID = "SELECT * FROM dashboard_surfaces WHERE surface_uid = ?"
_SQL_SELECT_RUN_SURFACES = """
    SELECT * FROM dashboard_surfaces
     WHERE scope_kind = 'workflow_run' AND workflow_run_id = ?
     ORDER BY CASE WHEN owner_kind = 'workflow_default' THEN 0 ELSE 1 END ASC,
              priority DESC,
              surface_id ASC
"""
_SQL_SELECT_PROJECT_SURFACES = """
    SELECT * FROM dashboard_surfaces
     WHERE scope_kind = 'project' AND project_id = ?
     ORDER BY CASE WHEN owner_kind = 'workflow_default' THEN 0 ELSE 1 END ASC,
              priority DESC,
              surface_id ASC
"""


@dataclass(frozen=True, slots=True)
class SurfacePolicyConfig:
    """Default-deny host capability gates for orchestrator overlay surfaces."""

    orchestrator_overlays_enabled: bool = False
    orchestrator_project_overlays_enabled: bool = False


@dataclass(frozen=True, slots=True)
class McpCallerContext:
    """Host-derived caller context for orchestrator MCP and overlay mutations."""

    principal: Principal
    coord_role: Literal["orchestrator"]
    orchestrator_addr: str
    orchestrator_incarnation_id: str
    daemon_incarnation: str
    authorized_project_ids: frozenset[str]
    live_subtree_targets: frozenset[tuple[str, str]]
    allow_excerpt_read: bool = False


class SurfaceTargetResolverPort(Protocol):
    """Host port resolving overlay lane_ref and action_chips targets within scope and SubtreeBudget."""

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
    """Immutable domain record for a persisted dashboard_surfaces row."""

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
    """DP-05 1-surface-per-page wire projection result."""

    scope_id: str
    surface_count: int
    surface: dict[str, Any] | None
    next_cursor: str | None
    snapshot_seq: int
    surfaces_unprojectable: int


@dataclass(frozen=True, slots=True)
class _OverlayWriteSpec:
    uid: str
    scope_kind: Literal["workflow_run", "project"]
    scope_id: str
    workflow_run_id: str | None
    project_id: str | None
    surface_id: str
    component_kind: str
    title: str
    priority: int
    spec: Mapping[str, Any]
    state: Mapping[str, Any]
    digest: str
    now_us: int


def compute_surface_uid(
    *,
    scope_kind: Literal["workflow_run", "project"],
    scope_id: str,
    owner_kind: Literal["workflow_default", "orchestrator_overlay"],
    surface_id: str,
) -> str:
    """Compute deterministic host-minted primary key for a dashboard surface."""
    digest = domain_sha256(
        SURFACE_UID_DOMAIN,
        {
            _FIELD_OWNER_KIND: owner_kind,
            _FIELD_SCOPE_ID: scope_id,
            _FIELD_SCOPE_KIND: scope_kind,
            _FIELD_SURFACE_ID: surface_id,
        },
    )
    return f"surf_{digest[:32]}"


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
    """Compute domain-separated SHA-256 content digest over canonical surface fields."""
    return domain_sha256(
        SURFACE_CONTENT_DIGEST_DOMAIN,
        {
            "component_kind": component_kind,
            _FIELD_OWNER_KIND: owner_kind,
            _FIELD_PRIORITY: priority,
            _FIELD_PROJECT_ID: project_id,
            _FIELD_SCOPE_KIND: scope_kind,
            "source_label": source_label,
            "spec": spec_obj,
            _FIELD_STATE: state_obj,
            _FIELD_SURFACE_ID: surface_id,
            _FIELD_TITLE: title,
            _FIELD_WORKFLOW_RUN_ID: workflow_run_id,
        },
    )


def map_run_status_for_wire(db_status: str) -> str:
    """Map internal workflow_runs.status onto closed queries.schema.json#/$defs/run_status."""
    if db_status == "admitted_staging":
        return _STATUS_RUNNING
    if db_status in WIRE_RUN_STATUSES:
        return db_status
    raise WorkflowSchemaError("INVALID_RUN_STATUS", f"Unsupported run status: {db_status!r}")


def map_lane_state_for_wire(
    *,
    human_input_lease_active: bool,
    awaiting_human_gate: bool,
    stall_seconds: int,
    consecutive_broker_errors: int,
    stall_warn_s: int = 300,
    error_warn_threshold: int = 3,
) -> Literal["ok", "stalled", "waiting"]:
    """Deterministically project host lane metrics onto queries.schema.json#/$defs/lane_state."""
    if human_input_lease_active or awaiting_human_gate:
        return "waiting"
    if stall_seconds >= stall_warn_s or consecutive_broker_errors >= error_warn_threshold:
        return "stalled"
    return "ok"


def make_authored_wire(
    text: str,
    source: Literal["builtin", "operator", "orchestrator"],
) -> dict[str, Any]:
    """Wrap validated plain text in common.schema.json#/$defs/Authored (truncated always False)."""
    return {_FIELD_TEXT: text, "source": source, "truncated": False}


def make_withheld_wire(reason_code: str) -> dict[str, str]:
    """Wrap withheld authored text in common.schema.json#/$defs/Withheld."""
    if reason_code not in WITHHELD_REASONS:
        raise WorkflowSchemaError("INVALID_WITHHELD_REASON", f"Invalid withheld reason: {reason_code!r}")
    return {"placeholder": "WITHHELD", "reason_code": reason_code}


def _validate_host_id(value: object, *, label: str) -> str:
    if type(value) is not str or HOST_ID_RE.fullmatch(value) is None:
        raise WorkflowSchemaError("INVALID_HOST_ID", f"Invalid {label}")
    return value


def _validate_surface_id(value: object) -> str:
    if type(value) is not str or SURFACE_ID_RE.fullmatch(value) is None:
        raise WorkflowSchemaError("INVALID_SURFACE_ID", "Invalid surface_id")
    return value


def _validate_plain_text(
    value: object,
    *,
    label: str,
    max_cp: int,
    max_bytes: int,
) -> str:
    text = check_no_control_or_bidi(value, label=label, allow_newlines=False)
    if is_contract_blank(text):
        raise WorkflowSchemaError("BLANK_TEXT", f"{label} cannot be blank")
    if len(text) > max_cp or len(text.encode(_UTF8)) > max_bytes:
        raise WorkflowSchemaError(ERR_SURFACE_PAYLOAD_TOO_LARGE, f"{label} exceeds length cap")
    if _FORBIDDEN_CONTENT_RE.search(text) is not None:
        raise WorkflowSchemaError(ERR_SURFACE_FORBIDDEN_CONTENT, f"{label} contains forbidden markup or URI")
    return text


def _check_mapping_structure(mapping: Mapping[Any, Any], depth: int, nodes: list[int]) -> None:
    for key, val in mapping.items():
        if type(key) is not str:
            raise WorkflowSchemaError(ERR_SURFACE_UNKNOWN_KEY, "Surface JSON keys must be strings")
        if key in FORBIDDEN_PROTO_KEYS:
            raise WorkflowSchemaError(ERR_SURFACE_FORBIDDEN_KEY, f"Forbidden key: {key}")
        _check_json_structure(val, depth=depth + 1, counter=nodes)


def _check_json_structure(obj: object, *, depth: int = 0, counter: list[int] | None = None) -> None:
    nodes = counter if counter is not None else [0]
    if depth > MAX_SURFACE_JSON_DEPTH:
        raise WorkflowSchemaError(ERR_SURFACE_PAYLOAD_TOO_DEEP, "Surface JSON exceeds depth cap")
    nodes[0] += 1
    if nodes[0] > MAX_SURFACE_JSON_NODES:
        raise WorkflowSchemaError(ERR_SURFACE_PAYLOAD_TOO_COMPLEX, "Surface JSON exceeds node cap")
    if isinstance(obj, Mapping):
        _check_mapping_structure(obj, depth, nodes)
    elif isinstance(obj, list):
        for item in obj:
            _check_json_structure(item, depth=depth + 1, counter=nodes)


def _require_exact_keys(mapping: object, expected: frozenset[str], *, label: str) -> Mapping[str, Any]:
    if not isinstance(mapping, Mapping):
        raise WorkflowSchemaError("INVALID_OBJECT", f"{label} must be an object")
    if set(mapping.keys()) != expected:
        raise WorkflowSchemaError(ERR_SURFACE_UNKNOWN_KEY, f"{label} keys must match {sorted(expected)}")
    return mapping


def _validate_spec_obj(
    spec_obj: object,
    *,
    owner_kind: Literal["workflow_default", "orchestrator_overlay"],
) -> dict[str, Any]:
    _check_json_structure(spec_obj)
    if isinstance(spec_obj, Mapping) and len(canonical_json_bytes(spec_obj)) > MAX_SURFACE_SPEC_BYTES:
        raise WorkflowSchemaError(ERR_SURFACE_PAYLOAD_TOO_LARGE, "spec_json exceeds 8192 bytes")
    if owner_kind == OWNER_ORCHESTRATOR_OVERLAY:
        spec = _require_exact_keys(spec_obj, frozenset({_FIELD_SCHEMA_VERSION}), label="spec")
        if spec[_FIELD_SCHEMA_VERSION] != OC_UI_SCHEMA_VERSION:
            raise WorkflowSchemaError(_ERR_INVALID_SPEC, "Overlay spec schema_version must be oc-ui@1")
        return {_FIELD_SCHEMA_VERSION: OC_UI_SCHEMA_VERSION}
    spec = _require_exact_keys(
        spec_obj,
        frozenset({_FIELD_SCHEMA_VERSION, _FIELD_METRIC_IDS, _FIELD_COLUMNS}),
        label="spec",
    )
    if spec[_FIELD_SCHEMA_VERSION] != OC_UI_SCHEMA_VERSION:
        raise WorkflowSchemaError(_ERR_INVALID_SPEC, "Default spec schema_version must be oc-ui@1")
    metric_ids = _validate_allowlisted_str_list(
        spec[_FIELD_METRIC_IDS], ALLOWED_SURFACE_METRICS, label=_FIELD_METRIC_IDS
    )
    columns = _validate_allowlisted_str_list(
        spec[_FIELD_COLUMNS], ALLOWED_WAVE1_COLUMNS, label=_FIELD_COLUMNS
    )
    return {
        _FIELD_SCHEMA_VERSION: OC_UI_SCHEMA_VERSION,
        _FIELD_METRIC_IDS: metric_ids,
        _FIELD_COLUMNS: columns,
    }


def _validate_allowlisted_str_list(
    raw: object, allowlist: frozenset[str], *, label: str
) -> list[str]:
    if not isinstance(raw, list):
        raise WorkflowSchemaError(_ERR_INVALID_SPEC, f"{label} must be a list")
    out: list[str] = []
    for entry in raw:
        if type(entry) is not str or entry not in allowlist:
            raise WorkflowSchemaError(_ERR_INVALID_SPEC, f"Unsupported {label} entry")
        out.append(entry)
    return sorted(set(out))


def _validate_status_card(state: Mapping[str, Any], *, owner_kind: str) -> dict[str, Any]:
    obj = _require_exact_keys(state, frozenset({_FIELD_STATUS, _FIELD_DETAIL}), label=_KIND_STATUS_CARD)
    if owner_kind == OWNER_WORKFLOW_DEFAULT:
        status = obj[_FIELD_STATUS]
        if type(status) is not str or status not in WIRE_RUN_STATUSES:
            raise WorkflowSchemaError("INVALID_RUN_STATUS", "Invalid workflow_default status_card status")
    else:
        status = _validate_plain_text(
            obj[_FIELD_STATUS], label=_FIELD_STATUS, max_cp=MAX_NAME_CP, max_bytes=MAX_NAME_BYTES
        )
    detail = _validate_plain_text(
        obj[_FIELD_DETAIL], label=_FIELD_DETAIL, max_cp=MAX_DETAIL_CP, max_bytes=MAX_DETAIL_BYTES
    )
    return {_FIELD_STATUS: status, _FIELD_DETAIL: detail}


def _validate_metric_kpi(state: Mapping[str, Any], *, owner_kind: str) -> dict[str, Any]:
    del owner_kind
    obj = _require_exact_keys(state, frozenset({_FIELD_LABEL, _FIELD_VALUE, "of"}), label=_KIND_METRIC_KPI)
    label = _validate_plain_text(
        obj[_FIELD_LABEL], label=_FIELD_LABEL, max_cp=MAX_NAME_CP, max_bytes=MAX_NAME_BYTES
    )
    val = require_strict_int(obj[_FIELD_VALUE], label=_FIELD_VALUE, min_value=0, max_value=MAX_SAFE_JS_INT)
    of_val = require_strict_int(obj["of"], label="of", min_value=0, max_value=MAX_SAFE_JS_INT)
    return {_FIELD_LABEL: label, _FIELD_VALUE: val, "of": of_val}


def _validate_kv_table(state: Mapping[str, Any], *, owner_kind: str) -> dict[str, Any]:
    del owner_kind
    obj = _require_exact_keys(state, frozenset({_FIELD_ROWS}), label=_KIND_KV_TABLE)
    raw_rows = obj[_FIELD_ROWS]
    if not isinstance(raw_rows, list) or len(raw_rows) > 32:
        raise WorkflowSchemaError("INVALID_ROWS", "kv_table rows must be a list of <= 32 items")
    rows: list[dict[str, str]] = []
    for raw_row in raw_rows:
        row = _require_exact_keys(raw_row, frozenset({"key", _FIELD_VALUE}), label="kv_table.row")
        rows.append(
            {
                "key": _validate_plain_text(
                    row["key"], label="row.key", max_cp=MAX_NAME_CP, max_bytes=MAX_NAME_BYTES
                ),
                _FIELD_VALUE: _validate_plain_text(
                    row[_FIELD_VALUE], label="row.value", max_cp=MAX_NAME_CP, max_bytes=MAX_NAME_BYTES
                ),
            }
        )
    return {_FIELD_ROWS: rows}


def _validate_lane_health_matrix(state: Mapping[str, Any], *, owner_kind: str) -> dict[str, Any]:
    obj = _require_exact_keys(state, frozenset({_FIELD_LANES}), label=_KIND_LANE_HEALTH_MATRIX)
    raw_lanes = obj[_FIELD_LANES]
    if not isinstance(raw_lanes, list) or len(raw_lanes) > 16:
        raise WorkflowSchemaError("INVALID_LANES", "lane_health_matrix lanes must be <= 16 items")
    lanes: list[dict[str, str]] = []
    for raw_lane in raw_lanes:
        lane = _require_exact_keys(raw_lane, frozenset({_FIELD_LANE_REF, _FIELD_STATE}), label="lane")
        lane_ref = _validate_host_id(lane[_FIELD_LANE_REF], label=_FIELD_LANE_REF)
        if owner_kind == OWNER_WORKFLOW_DEFAULT:
            lane_state = lane[_FIELD_STATE]
            if type(lane_state) is not str or lane_state not in WIRE_LANE_STATES:
                raise WorkflowSchemaError("INVALID_LANE_STATE", "Invalid workflow_default lane state")
        else:
            lane_state = _validate_plain_text(
                lane[_FIELD_STATE], label="lane.state", max_cp=MAX_NAME_CP, max_bytes=MAX_NAME_BYTES
            )
        lanes.append({_FIELD_LANE_REF: lane_ref, _FIELD_STATE: lane_state})
    return {_FIELD_LANES: lanes}


def _validate_timeline_log(state: Mapping[str, Any], *, owner_kind: str) -> dict[str, Any]:
    del owner_kind
    obj = _require_exact_keys(state, frozenset({_FIELD_EVENTS}), label=_KIND_TIMELINE_LOG)
    raw_events = obj[_FIELD_EVENTS]
    if not isinstance(raw_events, list) or len(raw_events) > 64:
        raise WorkflowSchemaError("INVALID_EVENTS", "timeline_log events must be <= 64 items")
    events: list[dict[str, Any]] = []
    for raw_event in raw_events:
        ev = _require_exact_keys(raw_event, frozenset({"at", _FIELD_TEXT}), label="timeline_log.event")
        at_ms = require_strict_int(ev["at"], label="event.at", min_value=0, max_value=MAX_SAFE_JS_INT)
        text = _validate_plain_text(
            ev[_FIELD_TEXT], label="event.text", max_cp=MAX_DETAIL_CP, max_bytes=MAX_DETAIL_BYTES
        )
        events.append({"at": at_ms, _FIELD_TEXT: text})
    return {_FIELD_EVENTS: events}


def _validate_checklist_progress(state: Mapping[str, Any], *, owner_kind: str) -> dict[str, Any]:
    del owner_kind
    obj = _require_exact_keys(state, frozenset({_FIELD_ITEMS}), label=_KIND_CHECKLIST_PROGRESS)
    raw_items = obj[_FIELD_ITEMS]
    if not isinstance(raw_items, list) or len(raw_items) > 32:
        raise WorkflowSchemaError("INVALID_ITEMS", "checklist_progress items must be <= 32 items")
    items: list[dict[str, Any]] = []
    for raw_item in raw_items:
        item = _require_exact_keys(raw_item, frozenset({_FIELD_TEXT, "done"}), label="checklist_progress.item")
        text = _validate_plain_text(
            item[_FIELD_TEXT], label="item.text", max_cp=MAX_NAME_CP, max_bytes=MAX_NAME_BYTES
        )
        done = require_strict_bool(item["done"], label="item.done")
        items.append({_FIELD_TEXT: text, "done": done})
    return {_FIELD_ITEMS: items}


def _validate_sparkline_series(state: Mapping[str, Any], *, owner_kind: str) -> dict[str, Any]:
    del owner_kind
    obj = _require_exact_keys(state, frozenset({_FIELD_LABEL, _FIELD_VALUES}), label=_KIND_SPARKLINE_SERIES)
    label = _validate_plain_text(
        obj[_FIELD_LABEL], label=_FIELD_LABEL, max_cp=MAX_NAME_CP, max_bytes=MAX_NAME_BYTES
    )
    raw_values = obj[_FIELD_VALUES]
    if not isinstance(raw_values, list) or len(raw_values) > 120:
        raise WorkflowSchemaError("INVALID_VALUES", "sparkline_series values must be <= 120 items")
    values = [
        require_strict_int(v, label="sparkline.value", min_value=0, max_value=MAX_SAFE_JS_INT)
        for v in raw_values
    ]
    return {_FIELD_LABEL: label, _FIELD_VALUES: values}


def _validate_action_chips(state: Mapping[str, Any], *, owner_kind: str) -> dict[str, Any]:
    obj = _require_exact_keys(state, frozenset({_FIELD_CHIPS}), label=_KIND_ACTION_CHIPS)
    raw_chips = obj[_FIELD_CHIPS]
    if not isinstance(raw_chips, list) or len(raw_chips) > 8:
        raise WorkflowSchemaError("INVALID_CHIPS", "action_chips chips must be <= 8 items")
    allowed = DEFAULT_CHIP_KINDS if owner_kind == OWNER_WORKFLOW_DEFAULT else OVERLAY_CHIP_KINDS
    chips: list[dict[str, str]] = []
    for raw_chip in raw_chips:
        chip = _require_exact_keys(raw_chip, frozenset({_FIELD_CHIP_KIND, _FIELD_TARGET_ID}), label="chip")
        chip_kind = chip[_FIELD_CHIP_KIND]
        if type(chip_kind) is not str or chip_kind not in allowed:
            raise WorkflowSchemaError(
                ERR_SURFACE_FORBIDDEN_CHIP_KIND,
                f"Disallowed chip_kind for {owner_kind}: {chip_kind!r}",
            )
        target_id = _validate_host_id(chip[_FIELD_TARGET_ID], label=_FIELD_TARGET_ID)
        chips.append({_FIELD_CHIP_KIND: chip_kind, _FIELD_TARGET_ID: target_id})
    return {_FIELD_CHIPS: chips}


_COMPONENT_VALIDATORS: Mapping[str, Callable[..., dict[str, Any]]] = {
    _KIND_STATUS_CARD: _validate_status_card,
    _KIND_METRIC_KPI: _validate_metric_kpi,
    _KIND_KV_TABLE: _validate_kv_table,
    _KIND_LANE_HEALTH_MATRIX: _validate_lane_health_matrix,
    _KIND_TIMELINE_LOG: _validate_timeline_log,
    _KIND_CHECKLIST_PROGRESS: _validate_checklist_progress,
    _KIND_SPARKLINE_SERIES: _validate_sparkline_series,
    _KIND_ACTION_CHIPS: _validate_action_chips,
}


def validate_surface_state(
    component_kind: str,
    state_obj: object,
    *,
    owner_kind: Literal["workflow_default", "orchestrator_overlay"],
) -> dict[str, Any]:
    """Validate and canonicalize surface state_json against the closed oc-ui@1 catalog."""
    if component_kind not in _COMPONENT_VALIDATORS:
        raise WorkflowSchemaError("INVALID_COMPONENT_KIND", f"Unknown component_kind: {component_kind!r}")
    _check_json_structure(state_obj)
    if not isinstance(state_obj, Mapping):
        raise WorkflowSchemaError("INVALID_STATE", "state must be a mapping")
    validated = _COMPONENT_VALIDATORS[component_kind](state_obj, owner_kind=owner_kind)
    if len(canonical_json_bytes(validated)) > MAX_SURFACE_STATE_BYTES:
        raise WorkflowSchemaError(ERR_SURFACE_PAYLOAD_TOO_LARGE, "state_json exceeds 32768 bytes")
    return validated


_TEXT_EXTRACTORS: Mapping[str, Callable[[Mapping[str, Any]], list[str]]] = {
    _KIND_STATUS_CARD: lambda st: [str(st[_FIELD_STATUS]), str(st[_FIELD_DETAIL])],
    _KIND_METRIC_KPI: lambda st: [str(st[_FIELD_LABEL])],
    _KIND_SPARKLINE_SERIES: lambda st: [str(st[_FIELD_LABEL])],
    _KIND_KV_TABLE: lambda st: [val for row in st[_FIELD_ROWS] for val in (str(row["key"]), str(row[_FIELD_VALUE]))],
    _KIND_LANE_HEALTH_MATRIX: lambda st: [str(lane[_FIELD_STATE]) for lane in st[_FIELD_LANES]],
    _KIND_TIMELINE_LOG: lambda st: [str(ev[_FIELD_TEXT]) for ev in st[_FIELD_EVENTS]],
    _KIND_CHECKLIST_PROGRESS: lambda st: [str(item[_FIELD_TEXT]) for item in st[_FIELD_ITEMS]],
}


def _extract_surface_text_strings(title: str, component_kind: str, state: Mapping[str, Any]) -> list[str]:
    extractor = _TEXT_EXTRACTORS.get(component_kind)
    return [title, *extractor(state)] if extractor is not None else [title]


def _encode_surface_cursor(owner_rank: int, priority: int, surface_id: str) -> str:
    payload = canonical_json_bytes({"o": owner_rank, "p": priority, "s": surface_id})
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def _decode_surface_cursor(cursor: str) -> tuple[int, int, str]:
    if type(cursor) is not str or CURSOR_RE.fullmatch(cursor) is None:
        raise WorkflowSchemaError(ERR_CURSOR_INVALID, "Invalid surface cursor format")
    pad = "=" * (-len(cursor) % 4)
    try:
        raw = json.loads(base64.urlsafe_b64decode(cursor + pad).decode(_UTF8))
        if not isinstance(raw, dict) or set(raw.keys()) != {"o", "p", "s"}:
            raise WorkflowSchemaError(ERR_CURSOR_INVALID, "Malformed surface cursor payload")
        owner_rank = require_strict_int(raw["o"], label="cursor.o", min_value=0, max_value=1)
        priority = require_strict_int(raw["p"], label="cursor.p", min_value=0, max_value=MAX_SURFACE_PRIORITY)
        surface_id = _validate_surface_id(raw["s"])
    except (ValueError, UnicodeDecodeError, WorkflowSchemaError) as exc:
        raise WorkflowSchemaError(ERR_CURSOR_INVALID, "Malformed surface cursor") from exc
    canonical = _encode_surface_cursor(owner_rank, priority, surface_id)
    if not hmac.compare_digest(canonical, cursor):
        raise WorkflowSchemaError(ERR_CURSOR_INVALID, "Non-canonical surface cursor")
    return owner_rank, priority, surface_id


def _validate_cas_pair(
    expected_revision: int | None,
    expected_content_digest: str | None,
    *,
    required: bool,
) -> tuple[int | None, str | None]:
    if (expected_revision is None) != (expected_content_digest is None):
        raise WorkflowSchemaError(
            ERR_SURFACE_CAS_PARTIAL_PAIR,
            "expected_revision and expected_content_digest must both be provided or both omitted",
        )
    if expected_revision is None:
        if required:
            raise WorkflowSchemaError(
                ERR_SURFACE_CAS_PARTIAL_PAIR,
                "expected_revision and expected_content_digest are required",
            )
        return None, None
    rev = require_strict_int(expected_revision, label="expected_revision", min_value=1)
    digest = validate_hex_sha256(expected_content_digest, label="expected_content_digest")
    return rev, digest


def _validate_scope_args(
    scope_kind: str,
    workflow_run_id: str | None,
    project_id: str | None,
) -> tuple[Literal["workflow_run", "project"], str]:
    if scope_kind == SCOPE_WORKFLOW_RUN:
        if workflow_run_id is None or project_id is not None:
            raise WorkflowSchemaError(_ERR_INVALID_SCOPE, "workflow_run scope requires workflow_run_id only")
        return SCOPE_WORKFLOW_RUN, validate_opaque_id(workflow_run_id, label=_FIELD_WORKFLOW_RUN_ID)
    if scope_kind == SCOPE_PROJECT:
        if project_id is None or workflow_run_id is not None:
            raise WorkflowSchemaError(_ERR_INVALID_SCOPE, "project scope requires project_id only")
        return SCOPE_PROJECT, validate_opaque_id(project_id, label=_FIELD_PROJECT_ID)
    raise WorkflowSchemaError(_ERR_INVALID_SCOPE, f"Unknown scope_kind: {scope_kind!r}")


def _parse_verified_enums(
    row: sqlite3.Row,
) -> tuple[
    Literal["workflow_run", "project"],
    Literal["workflow_default", "orchestrator_overlay"],
    Literal["builtin", "operator", "orchestrator"],
]:
    raw_scope = str(row[_FIELD_SCOPE_KIND])
    raw_owner = str(row[_FIELD_OWNER_KIND])
    raw_source = str(row["source_label"])
    if raw_scope not in VALID_SCOPE_KINDS or raw_owner not in VALID_OWNER_KINDS or raw_source not in VALID_ALL_SOURCES:
        raise WorkflowPolicyError(ERR_SURFACE_INTEGRITY_FAILED, "Stored surface has invalid enum metadata")
    scope_kind: Literal["workflow_run", "project"] = (
        SCOPE_WORKFLOW_RUN if raw_scope == SCOPE_WORKFLOW_RUN else SCOPE_PROJECT
    )
    owner_kind: Literal["workflow_default", "orchestrator_overlay"] = (
        OWNER_WORKFLOW_DEFAULT if raw_owner == OWNER_WORKFLOW_DEFAULT else OWNER_ORCHESTRATOR_OVERLAY
    )
    source_label: Literal["builtin", "operator", "orchestrator"] = (
        SOURCE_BUILTIN
        if raw_source == SOURCE_BUILTIN
        else (SOURCE_OPERATOR if raw_source == SOURCE_OPERATOR else SOURCE_ORCHESTRATOR)
    )
    return scope_kind, owner_kind, source_label


def _verify_row_pairing_invariants(
    *,
    scope_kind: Literal["workflow_run", "project"],
    owner_kind: Literal["workflow_default", "orchestrator_overlay"],
    source_label: Literal["builtin", "operator", "orchestrator"],
    wf_run_id: str | None,
    proj_id: str | None,
) -> str:
    if scope_kind == SCOPE_WORKFLOW_RUN:
        if wf_run_id is None or proj_id is not None:
            raise WorkflowPolicyError(ERR_SURFACE_INTEGRITY_FAILED, "Invalid workflow_run scope columns")
        scope_id = wf_run_id
    else:
        if wf_run_id is not None or proj_id is None:
            raise WorkflowPolicyError(ERR_SURFACE_INTEGRITY_FAILED, "Invalid project scope columns")
        scope_id = proj_id
    if owner_kind == OWNER_WORKFLOW_DEFAULT:
        if scope_kind != SCOPE_WORKFLOW_RUN or source_label not in VALID_DEFAULT_SOURCES:
            raise WorkflowPolicyError(ERR_SURFACE_INTEGRITY_FAILED, "Invalid workflow_default owner pairing")
    elif source_label != SOURCE_ORCHESTRATOR:
        raise WorkflowPolicyError(ERR_SURFACE_INTEGRITY_FAILED, "Invalid orchestrator_overlay owner pairing")
    return scope_id


def _target_in_live_subtree(
    target: tuple[str, str],
    live_subtree_targets: frozenset[tuple[str, str]],
) -> bool:
    sandbox_addr, incarnation_id = target
    try:
        validate_opaque_id(incarnation_id, label="incarnation_id")
    except WorkflowSchemaError:
        return False
    for live_addr, live_inc in live_subtree_targets:
        if live_addr == sandbox_addr and live_inc.isascii() and hmac.compare_digest(live_inc, incarnation_id):
            return True
    return False


class SqliteSurfaceTargetResolver:
    """Production SQLite + live-target-registry resolver for overlay lane_ref and action_chips."""

    def __init__(
        self,
        store: WorkflowStore,
        *,
        target_registry: (
            Callable[[Literal["workflow_run", "project"], str, str, str], tuple[str, str] | None] | None
        ) = None,
    ) -> None:
        self._store = store
        self._target_registry = target_registry

    def _lookup_lane_in_db(self, run_id: str, lane_ref: str) -> tuple[str, str] | None:
        with self._store.read_conn() as conn:
            row = conn.execute(
                """
                SELECT target_addr, target_incarnation_id
                  FROM workflow_lane_state
                 WHERE run_id = ? AND lane_key = ?
                   AND status IN ('active', 'lane_paused')
                """,
                (run_id, lane_ref),
            ).fetchone()
        if row is None or row[_FIELD_TARGET_ADDR] is None or row[_FIELD_TARGET_INC] is None:
            return None
        return str(row[_FIELD_TARGET_ADDR]), str(row[_FIELD_TARGET_INC])

    def is_lane_authorized_for_scope(
        self,
        *,
        scope_kind: Literal["workflow_run", "project"],
        scope_id: str,
        lane_ref: str,
        live_subtree_targets: frozenset[tuple[str, str]],
    ) -> bool:
        resolved: tuple[str, str] | None = None
        if scope_kind == SCOPE_WORKFLOW_RUN:
            resolved = self._lookup_lane_in_db(scope_id, lane_ref)
        elif self._target_registry is not None:
            resolved = self._target_registry(scope_kind, scope_id, _FIELD_LANE_REF, lane_ref)
        return resolved is not None and _target_in_live_subtree(resolved, live_subtree_targets)

    def _authorize_inbox_chip(
        self,
        *,
        scope_kind: Literal["workflow_run", "project"],
        scope_id: str,
        item_id: str,
        live_subtree_targets: frozenset[tuple[str, str]],
    ) -> bool:
        with self._store.read_conn() as conn:
            row = conn.execute(
                """
                SELECT workflow_run_id, owner_scope, target_addr, target_incarnation_id
                  FROM human_inbox_items
                 WHERE item_id = ?
                """,
                (item_id,),
            ).fetchone()
        if row is None:
            return False
        expected_scope = f"run:{scope_id}" if scope_kind == SCOPE_WORKFLOW_RUN else f"project:{scope_id}"
        if not hmac.compare_digest(str(row["owner_scope"]).encode(_UTF8), expected_scope.encode(_UTF8)):
            return False
        if scope_kind == SCOPE_WORKFLOW_RUN and (
            row[_FIELD_WORKFLOW_RUN_ID] is None or str(row[_FIELD_WORKFLOW_RUN_ID]) != scope_id
        ):
            return False
        t_addr = row[_FIELD_TARGET_ADDR]
        t_inc = row[_FIELD_TARGET_INC]
        if t_addr is None and t_inc is None:
            return True
        if t_addr is None or t_inc is None:
            return False
        return _target_in_live_subtree((str(t_addr), str(t_inc)), live_subtree_targets)

    def is_chip_target_authorized_for_scope(
        self,
        *,
        scope_kind: Literal["workflow_run", "project"],
        scope_id: str,
        chip_kind: Literal["open_thread", "open_pty_observe", "open_diff", "open_inbox_item"],
        target_id: str,
        live_subtree_targets: frozenset[tuple[str, str]],
    ) -> bool:
        if chip_kind == _CHIP_OPEN_INBOX_ITEM:
            return self._authorize_inbox_chip(
                scope_kind=scope_kind,
                scope_id=scope_id,
                item_id=target_id,
                live_subtree_targets=live_subtree_targets,
            )
        if self._target_registry is None:
            return False
        resolved = self._target_registry(scope_kind, scope_id, chip_kind, target_id)
        return resolved is not None and _target_in_live_subtree(resolved, live_subtree_targets)


def _row_to_verified_record(row: sqlite3.Row) -> SurfaceRecord:
    scope_kind, owner_kind, source_label = _parse_verified_enums(row)
    wf_run_id = str(row[_FIELD_WORKFLOW_RUN_ID]) if row[_FIELD_WORKFLOW_RUN_ID] is not None else None
    proj_id = str(row[_FIELD_PROJECT_ID]) if row[_FIELD_PROJECT_ID] is not None else None
    scope_id = _verify_row_pairing_invariants(
        scope_kind=scope_kind,
        owner_kind=owner_kind,
        source_label=source_label,
        wf_run_id=wf_run_id,
        proj_id=proj_id,
    )
    raw_spec = str(row["spec_json"])
    raw_state = str(row["state_json"])
    if len(raw_spec.encode(_UTF8)) > MAX_SURFACE_SPEC_BYTES or len(raw_state.encode(_UTF8)) > MAX_SURFACE_STATE_BYTES:
        raise WorkflowPolicyError(ERR_SURFACE_INTEGRITY_FAILED, "Stored surface JSON exceeds byte cap")
    max_prio = MAX_OVERLAY_PRIORITY if owner_kind == OWNER_ORCHESTRATOR_OVERLAY else MAX_SURFACE_PRIORITY
    try:
        validate_opaque_id(scope_id, label=_FIELD_SCOPE_ID)
        surface_id = _validate_surface_id(str(row[_FIELD_SURFACE_ID]))
        stored_uid = str(row[_FIELD_SURFACE_UID])
        if _SURFACE_UID_RE.fullmatch(stored_uid) is None:
            raise WorkflowSchemaError("INVALID_SURFACE_UID", "Invalid stored surface_uid")
        stored_digest = validate_hex_sha256(str(row[_FIELD_CONTENT_DIGEST]), label=_FIELD_CONTENT_DIGEST)
        owner_principal = str(row[_FIELD_OWNER_PRINCIPAL])
        if SAFE_IDENT_RE.fullmatch(owner_principal) is None:
            raise WorkflowSchemaError("INVALID_OWNER_PRINCIPAL", "Invalid stored owner_principal")
        component_kind = str(row["component_kind"])
        title = _validate_plain_text(
            str(row[_FIELD_TITLE]), label=_FIELD_TITLE, max_cp=MAX_TITLE_CP, max_bytes=MAX_TITLE_BYTES
        )
        priority = require_strict_int(
            int(row[_FIELD_PRIORITY]), label=_FIELD_PRIORITY, min_value=0, max_value=max_prio
        )
        spec_obj = _validate_spec_obj(json.loads(raw_spec), owner_kind=owner_kind)
        state_obj = validate_surface_state(component_kind, json.loads(raw_state), owner_kind=owner_kind)
    except (ValueError, TypeError, WorkflowSchemaError) as exc:
        raise WorkflowPolicyError(ERR_SURFACE_INTEGRITY_FAILED, "Stored surface failed schema validation") from exc
    expected_uid = compute_surface_uid(
        scope_kind=scope_kind,
        scope_id=scope_id,
        owner_kind=owner_kind,
        surface_id=surface_id,
    )
    if not hmac.compare_digest(expected_uid, stored_uid):
        raise WorkflowPolicyError(ERR_SURFACE_INTEGRITY_FAILED, "Stored surface_uid mismatch")
    expected_digest = compute_surface_content_digest(
        scope_kind=scope_kind,
        workflow_run_id=wf_run_id,
        project_id=proj_id,
        surface_id=surface_id,
        owner_kind=owner_kind,
        source_label=source_label,
        component_kind=component_kind,
        title=title,
        priority=priority,
        spec_obj=spec_obj,
        state_obj=state_obj,
    )
    if not hmac.compare_digest(expected_digest, stored_digest):
        raise WorkflowPolicyError(ERR_SURFACE_INTEGRITY_FAILED, "Stored surface content_digest mismatch")
    return SurfaceRecord(
        surface_uid=stored_uid,
        scope_kind=scope_kind,
        workflow_run_id=wf_run_id,
        project_id=proj_id,
        surface_id=surface_id,
        owner_kind=owner_kind,
        owner_principal=owner_principal,
        source_label=source_label,
        component_kind=component_kind,
        title=title,
        priority=priority,
        surface_revision=int(row["surface_revision"]),
        content_digest=stored_digest,
        spec=spec_obj,
        state=state_obj,
        surface_seq=int(row["surface_seq"]),
        created_at_us=int(row["created_at_us"]),
        updated_at_us=int(row["updated_at_us"]),
    )


class SurfaceService:
    """Host-authoritative service for oc-ui@1 dashboard_surfaces storage, CAS, and wire projection."""

    def __init__(
        self,
        store: WorkflowStore,
        *,
        clock: ClockPort,
        target_resolver: SurfaceTargetResolverPort,
        lease_port: WorkflowLeasePort | None = None,
        policy: SurfacePolicyConfig = SurfacePolicyConfig(),
        degraded_checker: Callable[[], bool] | None = None,
        canary_scanner: OverlapCanaryScannerPort | None = None,
        live_targets_provider: (
            Callable[[Literal["workflow_run", "project"], str], frozenset[tuple[str, str]]] | None
        ) = None,
    ) -> None:
        self._store = store
        self._clock = clock
        self._target_resolver = target_resolver
        self._lease_port = lease_port
        self._policy = policy
        self._degraded_checker = degraded_checker
        self._canary_scanner = canary_scanner
        self._live_targets_provider = live_targets_provider

    @classmethod
    def for_production(
        cls,
        store: WorkflowStore,
        *,
        clock: ClockPort,
        lease_port: WorkflowLeasePort,
        target_registry: (
            Callable[[Literal["workflow_run", "project"], str, str, str], tuple[str, str] | None] | None
        ) = None,
        live_targets_provider: (
            Callable[[Literal["workflow_run", "project"], str], frozenset[tuple[str, str]]] | None
        ) = None,
        policy: SurfacePolicyConfig = SurfacePolicyConfig(),
        degraded_checker: Callable[[], bool] | None = None,
        canary_scanner: OverlapCanaryScannerPort | None = None,
    ) -> "SurfaceService":
        """Construct a production SurfaceService wired with SqliteSurfaceTargetResolver."""
        resolver = SqliteSurfaceTargetResolver(store, target_registry=target_registry)
        return cls(
            store,
            clock=clock,
            target_resolver=resolver,
            lease_port=lease_port,
            policy=policy,
            degraded_checker=degraded_checker,
            canary_scanner=canary_scanner,
            live_targets_provider=live_targets_provider,
        )

    def _assert_not_degraded(self) -> None:
        if self._degraded_checker is not None and self._degraded_checker():
            raise WorkflowDegradedError(ERR_STORE_DEGRADED_HALT, "Store is in degraded halt")

    def _record_canary_audit(self, *, actor_id: str, target: str, phase: str) -> None:
        with self._store.write_tx() as conn:
            append_audit_log_in_tx(
                conn,
                actor=actor_id,
                action="surface_canary_blocked",
                target=target,
                outcome="blocked",
                detail={"phase": phase, "severity": "high"},
                now_us=self._clock.wall_us(),
            )

    def _has_canary_hit(self, title: str, component_kind: str, state: Mapping[str, Any]) -> bool:
        if self._canary_scanner is None:
            return False
        return any(
            self._canary_scanner.scan_bytes(text.encode(_UTF8)).blocked
            for text in _extract_surface_text_strings(title, component_kind, state)
        )

    def _scan_text_or_withhold(
        self,
        text: str,
        source: Literal["builtin", "operator", "orchestrator"],
        *,
        surface_uid: str,
    ) -> dict[str, Any]:
        if self._canary_scanner is not None and self._canary_scanner.scan_bytes(text.encode(_UTF8)).blocked:
            self._record_canary_audit(
                actor_id=_SYSTEM_WORKFLOW_ENGINE,
                target=surface_uid,
                phase="read_projection",
            )
            return make_withheld_wire(_WITHHELD_SELF_CHECK)
        return make_authored_wire(text, source)

    def _verify_overlay_targets(
        self,
        caller: McpCallerContext,
        *,
        scope_kind: Literal["workflow_run", "project"],
        scope_id: str,
        component_kind: str,
        state: Mapping[str, Any],
    ) -> None:
        if component_kind == _KIND_LANE_HEALTH_MATRIX:
            for lane in state[_FIELD_LANES]:
                if not self._target_resolver.is_lane_authorized_for_scope(
                    scope_kind=scope_kind,
                    scope_id=scope_id,
                    lane_ref=str(lane[_FIELD_LANE_REF]),
                    live_subtree_targets=caller.live_subtree_targets,
                ):
                    raise WorkflowAuthError(ERR_SURFACE_TARGET_FORBIDDEN, _ERR_MSG_TARGET_FORBIDDEN)
        elif component_kind == _KIND_ACTION_CHIPS:
            for chip in state[_FIELD_CHIPS]:
                if not self._target_resolver.is_chip_target_authorized_for_scope(
                    scope_kind=scope_kind,
                    scope_id=scope_id,
                    chip_kind=chip[_FIELD_CHIP_KIND],
                    target_id=str(chip[_FIELD_TARGET_ID]),
                    live_subtree_targets=caller.live_subtree_targets,
                ):
                    raise WorkflowAuthError(ERR_SURFACE_TARGET_FORBIDDEN, _ERR_MSG_TARGET_FORBIDDEN)

    def _authorize_overlay_caller_in_tx(
        self,
        conn: sqlite3.Connection,
        caller: McpCallerContext,
        *,
        scope_kind: Literal["workflow_run", "project"],
        scope_id: str,
    ) -> None:
        if (
            caller.principal.role is not Role.ORCHESTRATOR
            or caller.principal.channel != "orchestrator_mcp"
            or caller.coord_role != SOURCE_ORCHESTRATOR
            or SAFE_IDENT_RE.fullmatch(caller.principal.identifier) is None
        ):
            raise WorkflowAuthError(ERR_UNAUTHORIZED, "Orchestrator MCP caller required")
        if not self._policy.orchestrator_overlays_enabled:
            raise WorkflowPolicyError(
                ERR_ORCHESTRATOR_OVERLAYS_DISABLED,
                "Orchestrator overlay surfaces are disabled by host policy",
            )
        if scope_kind == SCOPE_PROJECT:
            if not self._policy.orchestrator_project_overlays_enabled:
                raise WorkflowPolicyError(
                    ERR_PROJECT_OVERLAYS_DISABLED,
                    "Project-scoped orchestrator overlays are disabled by host policy",
                )
            if scope_id not in caller.authorized_project_ids:
                raise WorkflowAuthError(ERR_MCP_PROJECT_FORBIDDEN, "Project not authorized for caller")
            return
        self._authorize_active_run_for_overlay_in_tx(conn, caller, scope_id)

    def _authorize_active_run_for_overlay_in_tx(
        self,
        conn: sqlite3.Connection,
        caller: McpCallerContext,
        run_id: str,
    ) -> None:
        row = conn.execute(
            """
            SELECT run_id, status, owner_role, owner_principal, grant_generation,
                   workflow_plan_digest, spec_digest, route_kind, semantics_version,
                   instance_name, run_parameters_digest
              FROM workflow_runs
             WHERE run_id = ?
            """,
            (run_id,),
        ).fetchone()
        if row is None:
            raise WorkflowAuthError(ERR_MCP_RECORD_FORBIDDEN, _ERR_MSG_RUN_NOT_AUTHORIZED)
        is_owner = str(row["owner_role"]) == SOURCE_ORCHESTRATOR and hmac.compare_digest(
            str(row[_FIELD_OWNER_PRINCIPAL]), caller.principal.identifier
        )
        try:
            grant = self._verify_live_lease_in_tx(conn, row)
        except WorkflowPolicyError:
            if not is_owner:
                raise WorkflowAuthError(ERR_MCP_RECORD_FORBIDDEN, _ERR_MSG_RUN_NOT_AUTHORIZED) from None
            raise
        if not is_owner:
            target = grant.orchestrator_target
            if (
                target is None
                or target.orchestrator_addr != caller.orchestrator_addr
                or not hmac.compare_digest(target.orchestrator_incarnation_id, caller.orchestrator_incarnation_id)
            ):
                raise WorkflowAuthError(ERR_MCP_RECORD_FORBIDDEN, _ERR_MSG_RUN_NOT_AUTHORIZED)
        if str(row[_FIELD_STATUS]) != _STATUS_RUNNING:
            raise WorkflowPolicyError(
                ERR_WORKFLOW_RUN_NOT_ACTIVE,
                "Overlay writes require an active running workflow",
            )

    def _verify_live_lease_in_tx(
        self,
        conn: sqlite3.Connection,
        row: sqlite3.Row,
    ) -> WorkflowRunLeaseGrant:
        if self._lease_port is None:
            raise WorkflowPolicyError(
                ERR_WORKFLOW_LEASE_EXPIRED,
                "WorkflowLeasePort required to verify active lease",
            )
        _, wall_us, boot_us, boot_id = read_clock_bracket(self._clock)
        try:
            return self._lease_port.verify_active_lease(
                conn,
                run_id=str(row["run_id"]),
                grant_generation=int(row["grant_generation"]),
                expected_plan_digest=str(row["workflow_plan_digest"]),
                expected_spec_digest=str(row["spec_digest"]),
                expected_route_kind=str(row["route_kind"]),
                expected_semantics_version=str(row["semantics_version"]),
                expected_instance_name=str(row["instance_name"]),
                expected_run_parameters_digest=str(row["run_parameters_digest"]),
                now_us=wall_us,
                boottime_us=boot_us,
                boot_id=boot_id,
            )
        except WorkflowLeaseError as exc:
            raise WorkflowPolicyError(ERR_WORKFLOW_LEASE_EXPIRED, exc.detail) from exc

    @staticmethod
    def _next_surface_seq_in_tx(conn: sqlite3.Connection) -> int:
        conn.execute(_SQL_BUMP_SURFACE_SEQ)
        seq_row = conn.execute("SELECT last_seq FROM dashboard_surface_seq WHERE id = 1").fetchone()
        if seq_row is None:
            raise WorkflowPolicyError(ERR_SURFACE_INTEGRITY_FAILED, "dashboard_surface_seq row 1 missing")
        return int(seq_row["last_seq"])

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
    ) -> SurfaceRecord:
        """Host-internal write for immutable [Deterministic Workflow] health surfaces."""
        run_id = validate_opaque_id(workflow_run_id, label=_FIELD_WORKFLOW_RUN_ID)
        sid = _validate_surface_id(surface_id)
        if source_label not in VALID_DEFAULT_SOURCES:
            raise WorkflowSchemaError("INVALID_SOURCE_LABEL", "workflow_default requires builtin or operator")
        ts_us = require_strict_int(now_us, label="now_us", min_value=0)
        clean_title = _validate_plain_text(title, label=_FIELD_TITLE, max_cp=MAX_TITLE_CP, max_bytes=MAX_TITLE_BYTES)
        prio = require_strict_int(priority, label=_FIELD_PRIORITY, min_value=0, max_value=MAX_SURFACE_PRIORITY)
        clean_spec = _validate_spec_obj(spec, owner_kind=OWNER_WORKFLOW_DEFAULT)
        clean_state = validate_surface_state(component_kind, state, owner_kind=OWNER_WORKFLOW_DEFAULT)
        digest = compute_surface_content_digest(
            scope_kind=SCOPE_WORKFLOW_RUN,
            workflow_run_id=run_id,
            project_id=None,
            surface_id=sid,
            owner_kind=OWNER_WORKFLOW_DEFAULT,
            source_label=source_label,
            component_kind=component_kind,
            title=clean_title,
            priority=prio,
            spec_obj=clean_spec,
            state_obj=clean_state,
        )
        uid = compute_surface_uid(
            scope_kind=SCOPE_WORKFLOW_RUN,
            scope_id=run_id,
            owner_kind=OWNER_WORKFLOW_DEFAULT,
            surface_id=sid,
        )
        existing = conn.execute(_SQL_SELECT_SURFACE_BY_UID, (uid,)).fetchone()
        if existing is not None:
            verified = _row_to_verified_record(existing)
            if hmac.compare_digest(verified.content_digest, digest):
                return verified
            new_rev = verified.surface_revision + 1
            new_seq = self._next_surface_seq_in_tx(conn)
            conn.execute(
                """
                UPDATE dashboard_surfaces
                   SET source_label = ?, component_kind = ?, title = ?, priority = ?,
                       surface_revision = ?, content_digest = ?, spec_json = ?, state_json = ?,
                       surface_seq = ?, updated_at_us = ?
                 WHERE surface_uid = ?
                """,
                (
                    source_label,
                    component_kind,
                    clean_title,
                    prio,
                    new_rev,
                    digest,
                    canonical_json_str(clean_spec),
                    canonical_json_str(clean_state),
                    new_seq,
                    ts_us,
                    uid,
                ),
            )
            created_at = verified.created_at_us
        else:
            cnt = conn.execute(
                """
                SELECT COUNT(*) AS c FROM dashboard_surfaces
                 WHERE scope_kind = 'workflow_run' AND workflow_run_id = ?
                   AND owner_kind = 'workflow_default'
                """,
                (run_id,),
            ).fetchone()
            if int(cnt["c"]) >= MAX_WORKFLOW_DEFAULT_SURFACES_PER_RUN:
                raise WorkflowPolicyError(
                    ERR_SURFACE_CAPACITY_EXCEEDED,
                    "workflow_default surface limit reached for run",
                )
            new_rev = 1
            new_seq = self._next_surface_seq_in_tx(conn)
            created_at = ts_us
            conn.execute(
                """
                INSERT INTO dashboard_surfaces (
                    surface_uid, scope_kind, workflow_run_id, project_id, surface_id,
                    owner_kind, owner_principal, source_label, component_kind, title,
                    priority, surface_revision, content_digest, spec_json, state_json,
                    surface_seq, created_at_us, updated_at_us
                ) VALUES (?, 'workflow_run', ?, NULL, ?, 'workflow_default', ?,
                          ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
                """,
                (
                    uid,
                    run_id,
                    sid,
                    _SYSTEM_WORKFLOW_ENGINE,
                    source_label,
                    component_kind,
                    clean_title,
                    prio,
                    digest,
                    canonical_json_str(clean_spec),
                    canonical_json_str(clean_state),
                    new_seq,
                    ts_us,
                    ts_us,
                ),
            )
        return SurfaceRecord(
            surface_uid=uid,
            scope_kind=SCOPE_WORKFLOW_RUN,
            workflow_run_id=run_id,
            project_id=None,
            surface_id=sid,
            owner_kind=OWNER_WORKFLOW_DEFAULT,
            owner_principal=_SYSTEM_WORKFLOW_ENGINE,
            source_label=source_label,
            component_kind=component_kind,
            title=clean_title,
            priority=prio,
            surface_revision=new_rev,
            content_digest=digest,
            spec=clean_spec,
            state=clean_state,
            surface_seq=new_seq,
            created_at_us=created_at,
            updated_at_us=ts_us,
        )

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
    ) -> SurfaceRecord:
        """Create or update an orchestrator_overlay surface with strict dual-CAS TOCTOU protection."""
        self._assert_not_degraded()
        exp_rev, exp_digest = _validate_cas_pair(expected_revision, expected_content_digest, required=False)
        norm_scope, scope_id = _validate_scope_args(scope_kind, workflow_run_id, project_id)
        sid = _validate_surface_id(surface_id)
        clean_title = _validate_plain_text(title, label=_FIELD_TITLE, max_cp=MAX_TITLE_CP, max_bytes=MAX_TITLE_BYTES)
        prio = require_strict_int(priority, label=_FIELD_PRIORITY, min_value=0, max_value=MAX_OVERLAY_PRIORITY)
        clean_spec = {_FIELD_SCHEMA_VERSION: OC_UI_SCHEMA_VERSION}
        clean_state = validate_surface_state(component_kind, state, owner_kind=OWNER_ORCHESTRATOR_OVERLAY)
        uid = compute_surface_uid(
            scope_kind=norm_scope,
            scope_id=scope_id,
            owner_kind=OWNER_ORCHESTRATOR_OVERLAY,
            surface_id=sid,
        )
        wf_id = scope_id if norm_scope == SCOPE_WORKFLOW_RUN else None
        proj_id = scope_id if norm_scope == SCOPE_PROJECT else None
        digest = compute_surface_content_digest(
            scope_kind=norm_scope,
            workflow_run_id=wf_id,
            project_id=proj_id,
            surface_id=sid,
            owner_kind=OWNER_ORCHESTRATOR_OVERLAY,
            source_label=SOURCE_ORCHESTRATOR,
            component_kind=component_kind,
            title=clean_title,
            priority=prio,
            spec_obj=clean_spec,
            state_obj=clean_state,
        )
        write_spec = _OverlayWriteSpec(
            uid=uid,
            scope_kind=norm_scope,
            scope_id=scope_id,
            workflow_run_id=wf_id,
            project_id=proj_id,
            surface_id=sid,
            component_kind=component_kind,
            title=clean_title,
            priority=prio,
            spec=clean_spec,
            state=clean_state,
            digest=digest,
            now_us=self._clock.wall_us(),
        )
        with self._store.write_tx() as conn:
            self._assert_not_degraded()
            self._authorize_overlay_caller_in_tx(conn, caller, scope_kind=norm_scope, scope_id=scope_id)
            if not self._has_canary_hit(clean_title, component_kind, clean_state):
                self._verify_overlay_targets(
                    caller,
                    scope_kind=norm_scope,
                    scope_id=scope_id,
                    component_kind=component_kind,
                    state=clean_state,
                )
                existing = conn.execute(_SQL_SELECT_SURFACE_BY_UID, (uid,)).fetchone()
                if existing is None:
                    return self._insert_overlay_in_tx(conn, caller, write_spec, exp_rev=exp_rev)
                return self._update_existing_overlay_in_tx(
                    conn,
                    caller,
                    existing,
                    write_spec,
                    exp_rev=exp_rev,
                    exp_digest=exp_digest,
                    audit_action="dashboard_surface_updated",
                )
        self._record_canary_audit(actor_id=caller.principal.identifier, target=uid, phase="upsert")
        raise WorkflowPolicyError(ERR_MCP_CANARY_BLOCKED, _ERR_MSG_CANARY_BLOCKED)

    def _insert_overlay_in_tx(
        self,
        conn: sqlite3.Connection,
        caller: McpCallerContext,
        spec: _OverlayWriteSpec,
        *,
        exp_rev: int | None,
    ) -> SurfaceRecord:
        if exp_rev is not None:
            raise WorkflowStaleError(
                ERR_SURFACE_CAS_CONFLICT,
                "Create requires expected_revision=None and expected_content_digest=None",
            )
        if spec.scope_kind == SCOPE_WORKFLOW_RUN:
            cnt = conn.execute(
                """
                SELECT COUNT(*) AS c FROM dashboard_surfaces
                 WHERE scope_kind = 'workflow_run' AND workflow_run_id = ?
                   AND owner_kind = 'orchestrator_overlay'
                """,
                (spec.scope_id,),
            ).fetchone()
            cap = MAX_WORKFLOW_OVERLAYS_PER_RUN
        else:
            cnt = conn.execute(
                """
                SELECT COUNT(*) AS c FROM dashboard_surfaces
                 WHERE scope_kind = 'project' AND project_id = ?
                   AND owner_kind = 'orchestrator_overlay'
                """,
                (spec.scope_id,),
            ).fetchone()
            cap = MAX_PROJECT_OVERLAYS_PER_PROJECT
        if int(cnt["c"]) >= cap:
            raise WorkflowPolicyError(ERR_SURFACE_CAPACITY_EXCEEDED, "Overlay surface cap reached")
        new_seq = self._next_surface_seq_in_tx(conn)
        try:
            conn.execute(
                """
                INSERT INTO dashboard_surfaces (
                    surface_uid, scope_kind, workflow_run_id, project_id, surface_id,
                    owner_kind, owner_principal, source_label, component_kind, title,
                    priority, surface_revision, content_digest, spec_json, state_json,
                    surface_seq, created_at_us, updated_at_us
                ) VALUES (?, ?, ?, ?, ?, 'orchestrator_overlay', ?, 'orchestrator',
                          ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
                """,
                (
                    spec.uid,
                    spec.scope_kind,
                    spec.workflow_run_id,
                    spec.project_id,
                    spec.surface_id,
                    caller.principal.identifier,
                    spec.component_kind,
                    spec.title,
                    spec.priority,
                    spec.digest,
                    canonical_json_str(spec.spec),
                    canonical_json_str(spec.state),
                    new_seq,
                    spec.now_us,
                    spec.now_us,
                ),
            )
        except sqlite3.IntegrityError as exc:
            raise WorkflowStaleError(ERR_SURFACE_CAS_CONFLICT, "Concurrent surface creation conflict") from exc
        append_audit_log_in_tx(
            conn,
            actor=caller.principal.identifier,
            action="dashboard_surface_created",
            target=spec.uid,
            outcome="ok",
            detail={
                _FIELD_SCOPE_KIND: spec.scope_kind,
                _FIELD_SCOPE_ID: spec.scope_id,
                _FIELD_SURFACE_ID: spec.surface_id,
                "revision": 1,
            },
            now_us=spec.now_us,
        )
        return SurfaceRecord(
            surface_uid=spec.uid,
            scope_kind=spec.scope_kind,
            workflow_run_id=spec.workflow_run_id,
            project_id=spec.project_id,
            surface_id=spec.surface_id,
            owner_kind=OWNER_ORCHESTRATOR_OVERLAY,
            owner_principal=caller.principal.identifier,
            source_label=SOURCE_ORCHESTRATOR,
            component_kind=spec.component_kind,
            title=spec.title,
            priority=spec.priority,
            surface_revision=1,
            content_digest=spec.digest,
            spec=spec.spec,
            state=spec.state,
            surface_seq=new_seq,
            created_at_us=spec.now_us,
            updated_at_us=spec.now_us,
        )

    def _assert_existing_overlay_cas(
        self,
        existing: sqlite3.Row,
        caller: McpCallerContext,
        *,
        exp_rev: int | None,
        exp_digest: str | None,
    ) -> SurfaceRecord:
        if exp_rev is None or exp_digest is None:
            raise WorkflowStaleError(
                ERR_SURFACE_CAS_CONFLICT,
                "Existing overlay mutation requires expected_revision and expected_content_digest",
            )
        if str(existing[_FIELD_OWNER_KIND]) != OWNER_ORCHESTRATOR_OVERLAY:
            raise WorkflowPolicyError(ERR_SURFACE_IMMUTABLE_OWNER, "Cannot mutate workflow_default surface")
        verified = _row_to_verified_record(existing)
        if not hmac.compare_digest(verified.owner_principal, caller.principal.identifier):
            raise WorkflowAuthError(ERR_SURFACE_NOT_OWNER, "Caller does not own target overlay surface")
        if verified.surface_revision != exp_rev:
            raise WorkflowStaleError(ERR_SURFACE_REVISION_CONFLICT, "Stale surface_revision")
        if not hmac.compare_digest(verified.content_digest, exp_digest):
            raise WorkflowStaleError(ERR_SURFACE_DIGEST_MISMATCH, "Stale surface content_digest")
        return verified

    def _update_existing_overlay_in_tx(
        self,
        conn: sqlite3.Connection,
        caller: McpCallerContext,
        existing: sqlite3.Row,
        spec: _OverlayWriteSpec,
        *,
        exp_rev: int | None,
        exp_digest: str | None,
        audit_action: str,
    ) -> SurfaceRecord:
        verified = self._assert_existing_overlay_cas(existing, caller, exp_rev=exp_rev, exp_digest=exp_digest)
        if hmac.compare_digest(verified.content_digest, spec.digest):
            return verified
        new_rev = verified.surface_revision + 1
        new_seq = self._next_surface_seq_in_tx(conn)
        conn.execute(
            """
            UPDATE dashboard_surfaces
               SET component_kind = ?, title = ?, priority = ?, surface_revision = ?,
                   content_digest = ?, spec_json = ?, state_json = ?,
                   surface_seq = ?, updated_at_us = ?
             WHERE surface_uid = ?
            """,
            (
                spec.component_kind,
                spec.title,
                spec.priority,
                new_rev,
                spec.digest,
                canonical_json_str(spec.spec),
                canonical_json_str(spec.state),
                new_seq,
                spec.now_us,
                spec.uid,
            ),
        )
        append_audit_log_in_tx(
            conn,
            actor=caller.principal.identifier,
            action=audit_action,
            target=spec.uid,
            outcome="ok",
            detail={_FIELD_SURFACE_ID: spec.surface_id, "revision": new_rev},
            now_us=spec.now_us,
        )
        updated = conn.execute(_SQL_SELECT_SURFACE_BY_UID, (spec.uid,)).fetchone()
        return _row_to_verified_record(updated)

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
    ) -> SurfaceRecord:
        """Patch an existing orchestrator_overlay surface with mandatory dual-CAS."""
        self._assert_not_degraded()
        exp_rev, exp_digest = _validate_cas_pair(expected_revision, expected_content_digest, required=True)
        norm_scope, scope_id = _validate_scope_args(scope_kind, workflow_run_id, project_id)
        sid = _validate_surface_id(surface_id)
        uid = compute_surface_uid(
            scope_kind=norm_scope,
            scope_id=scope_id,
            owner_kind=OWNER_ORCHESTRATOR_OVERLAY,
            surface_id=sid,
        )
        now_us = self._clock.wall_us()
        with self._store.write_tx() as conn:
            self._assert_not_degraded()
            self._authorize_overlay_caller_in_tx(conn, caller, scope_kind=norm_scope, scope_id=scope_id)
            existing = conn.execute(_SQL_SELECT_SURFACE_BY_UID, (uid,)).fetchone()
            if existing is None:
                raise WorkflowPolicyError(ERR_SURFACE_NOT_FOUND, "Overlay surface not found")
            verified = self._assert_existing_overlay_cas(existing, caller, exp_rev=exp_rev, exp_digest=exp_digest)
            merged_title = (
                _validate_plain_text(title, label=_FIELD_TITLE, max_cp=MAX_TITLE_CP, max_bytes=MAX_TITLE_BYTES)
                if title is not None
                else verified.title
            )
            merged_prio = (
                require_strict_int(priority, label=_FIELD_PRIORITY, min_value=0, max_value=MAX_OVERLAY_PRIORITY)
                if priority is not None
                else verified.priority
            )
            merged_state = (
                validate_surface_state(verified.component_kind, state, owner_kind=OWNER_ORCHESTRATOR_OVERLAY)
                if state is not None
                else verified.state
            )
            if not self._has_canary_hit(merged_title, verified.component_kind, merged_state):
                self._verify_overlay_targets(
                    caller,
                    scope_kind=norm_scope,
                    scope_id=scope_id,
                    component_kind=verified.component_kind,
                    state=merged_state,
                )
                clean_spec = {_FIELD_SCHEMA_VERSION: OC_UI_SCHEMA_VERSION}
                wf_id = scope_id if norm_scope == SCOPE_WORKFLOW_RUN else None
                proj_id = scope_id if norm_scope == SCOPE_PROJECT else None
                digest = compute_surface_content_digest(
                    scope_kind=norm_scope,
                    workflow_run_id=wf_id,
                    project_id=proj_id,
                    surface_id=sid,
                    owner_kind=OWNER_ORCHESTRATOR_OVERLAY,
                    source_label=SOURCE_ORCHESTRATOR,
                    component_kind=verified.component_kind,
                    title=merged_title,
                    priority=merged_prio,
                    spec_obj=clean_spec,
                    state_obj=merged_state,
                )
                write_spec = _OverlayWriteSpec(
                    uid=uid,
                    scope_kind=norm_scope,
                    scope_id=scope_id,
                    workflow_run_id=wf_id,
                    project_id=proj_id,
                    surface_id=sid,
                    component_kind=verified.component_kind,
                    title=merged_title,
                    priority=merged_prio,
                    spec=clean_spec,
                    state=merged_state,
                    digest=digest,
                    now_us=now_us,
                )
                return self._update_existing_overlay_in_tx(
                    conn,
                    caller,
                    existing,
                    write_spec,
                    exp_rev=exp_rev,
                    exp_digest=exp_digest,
                    audit_action="dashboard_surface_patched",
                )
        self._record_canary_audit(actor_id=caller.principal.identifier, target=uid, phase="patch")
        raise WorkflowPolicyError(ERR_MCP_CANARY_BLOCKED, _ERR_MSG_CANARY_BLOCKED)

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
    ) -> dict[str, Any]:
        """Delete an existing orchestrator_overlay surface with mandatory dual-CAS."""
        self._assert_not_degraded()
        exp_rev, exp_digest = _validate_cas_pair(expected_revision, expected_content_digest, required=True)
        norm_scope, scope_id = _validate_scope_args(scope_kind, workflow_run_id, project_id)
        sid = _validate_surface_id(surface_id)
        uid = compute_surface_uid(
            scope_kind=norm_scope,
            scope_id=scope_id,
            owner_kind=OWNER_ORCHESTRATOR_OVERLAY,
            surface_id=sid,
        )
        now_us = self._clock.wall_us()
        with self._store.write_tx() as conn:
            self._assert_not_degraded()
            self._authorize_overlay_caller_in_tx(conn, caller, scope_kind=norm_scope, scope_id=scope_id)
            existing = conn.execute(_SQL_SELECT_SURFACE_BY_UID, (uid,)).fetchone()
            if existing is None:
                raise WorkflowPolicyError(ERR_SURFACE_NOT_FOUND, "Overlay surface not found")
            self._assert_existing_overlay_cas(existing, caller, exp_rev=exp_rev, exp_digest=exp_digest)
            new_seq = self._next_surface_seq_in_tx(conn)
            conn.execute("DELETE FROM dashboard_surfaces WHERE surface_uid = ?", (uid,))
            append_audit_log_in_tx(
                conn,
                actor=caller.principal.identifier,
                action="dashboard_surface_deleted",
                target=uid,
                outcome="ok",
                detail={_FIELD_SCOPE_KIND: norm_scope, _FIELD_SCOPE_ID: scope_id, _FIELD_SURFACE_ID: sid},
                now_us=now_us,
            )
        return {"deleted": True, _FIELD_SURFACE_UID: uid, "surface_seq": new_seq}

    def cleanup_stopped_project_overlays(self, project_id: str, *, actor: Principal) -> int:
        """Operator-only cleanup of project-scoped orchestrator overlays when sandboxes stop."""
        self._assert_not_degraded()
        if not principal_holds_audience(actor, _AUDIENCE_OPERATOR_ONLY):
            raise WorkflowAuthError(ERR_UNAUTHORIZED, _ERR_MSG_OPERATOR_REQUIRED)
        pid = validate_opaque_id(project_id, label=_FIELD_PROJECT_ID)
        now_us = self._clock.wall_us()
        with self._store.write_tx() as conn:
            self._assert_not_degraded()
            cur = conn.execute(
                """
                DELETE FROM dashboard_surfaces
                 WHERE scope_kind = 'project' AND project_id = ?
                   AND owner_kind = 'orchestrator_overlay'
                """,
                (pid,),
            )
            deleted = int(cur.rowcount)
            if deleted > 0:
                self._next_surface_seq_in_tx(conn)
                append_audit_log_in_tx(
                    conn,
                    actor=actor.identifier,
                    action="dashboard_project_overlays_cleaned",
                    target=pid,
                    outcome="ok",
                    detail={"deleted_count": deleted},
                    now_us=now_us,
                )
        return deleted

    def project_surface_to_oc_ui_v1(
        self,
        record: SurfaceRecord,
        *,
        live_subtree_targets: frozenset[tuple[str, str]] | None = None,
    ) -> dict[str, Any]:
        """Project a verified SurfaceRecord into its exact surface.schema.json oc-ui@1 wire dict."""
        src = record.source_label
        base: dict[str, Any] = {
            _FIELD_SURFACE_ID: record.surface_id,
            _FIELD_OWNER_KIND: record.owner_kind,
            _FIELD_PRIORITY: record.priority,
            _FIELD_TITLE: self._scan_text_or_withhold(record.title, src, surface_uid=record.surface_uid),
            _FIELD_KIND: record.component_kind,
        }
        base.update(self._project_component_body(record, live_subtree_targets=live_subtree_targets))
        return base

    def _project_component_body(
        self,
        record: SurfaceRecord,
        *,
        live_subtree_targets: frozenset[tuple[str, str]] | None,
    ) -> dict[str, Any]:
        kind = record.component_kind
        src = record.source_label
        st = record.state
        uid = record.surface_uid
        if kind == _KIND_STATUS_CARD:
            status_val: Any = (
                str(st[_FIELD_STATUS])
                if record.owner_kind == OWNER_WORKFLOW_DEFAULT
                else self._scan_text_or_withhold(str(st[_FIELD_STATUS]), src, surface_uid=uid)
            )
            return {
                _FIELD_STATUS: status_val,
                _FIELD_DETAIL: self._scan_text_or_withhold(str(st[_FIELD_DETAIL]), src, surface_uid=uid),
            }
        if kind == _KIND_METRIC_KPI:
            return {
                _FIELD_LABEL: self._scan_text_or_withhold(str(st[_FIELD_LABEL]), src, surface_uid=uid),
                _FIELD_VALUE: int(st[_FIELD_VALUE]),
                "of": int(st["of"]),
            }
        if kind == _KIND_KV_TABLE:
            return {
                _FIELD_ROWS: [
                    {
                        "key": self._scan_text_or_withhold(str(r["key"]), src, surface_uid=uid),
                        _FIELD_VALUE: self._scan_text_or_withhold(str(r[_FIELD_VALUE]), src, surface_uid=uid),
                    }
                    for r in st[_FIELD_ROWS]
                ]
            }
        if kind == _KIND_LANE_HEALTH_MATRIX:
            return {_FIELD_LANES: self._project_lanes(record, live_subtree_targets=live_subtree_targets)}
        if kind == _KIND_TIMELINE_LOG:
            return {
                _FIELD_EVENTS: [
                    {
                        "at": int(ev["at"]),
                        _FIELD_TEXT: self._scan_text_or_withhold(str(ev[_FIELD_TEXT]), src, surface_uid=uid),
                    }
                    for ev in st[_FIELD_EVENTS]
                ]
            }
        if kind == _KIND_CHECKLIST_PROGRESS:
            return {
                _FIELD_ITEMS: [
                    {
                        _FIELD_TEXT: self._scan_text_or_withhold(str(it[_FIELD_TEXT]), src, surface_uid=uid),
                        "done": bool(it["done"]),
                    }
                    for it in st[_FIELD_ITEMS]
                ]
            }
        if kind == _KIND_SPARKLINE_SERIES:
            return {
                _FIELD_LABEL: self._scan_text_or_withhold(str(st[_FIELD_LABEL]), src, surface_uid=uid),
                _FIELD_VALUES: [int(v) for v in st[_FIELD_VALUES]],
            }
        return {_FIELD_CHIPS: self._project_chips(record, live_subtree_targets=live_subtree_targets)}

    def _resolve_effective_targets(
        self,
        record: SurfaceRecord,
        scope_id: str | None,
        live_subtree_targets: frozenset[tuple[str, str]] | None,
    ) -> frozenset[tuple[str, str]] | None:
        if live_subtree_targets is not None:
            return live_subtree_targets
        if scope_id is not None and self._live_targets_provider is not None:
            return self._live_targets_provider(record.scope_kind, scope_id)
        return None

    def _project_lanes(
        self,
        record: SurfaceRecord,
        *,
        live_subtree_targets: frozenset[tuple[str, str]] | None,
    ) -> list[dict[str, Any]]:
        scope_id = record.workflow_run_id if record.scope_kind == SCOPE_WORKFLOW_RUN else record.project_id
        effective_targets = (
            self._resolve_effective_targets(record, scope_id, live_subtree_targets)
            if record.owner_kind == OWNER_ORCHESTRATOR_OVERLAY
            else None
        )
        out: list[dict[str, Any]] = []
        for lane in record.state[_FIELD_LANES]:
            lane_ref = str(lane[_FIELD_LANE_REF])
            if record.owner_kind == OWNER_ORCHESTRATOR_OVERLAY:
                if (
                    effective_targets is None
                    or scope_id is None
                    or not self._target_resolver.is_lane_authorized_for_scope(
                        scope_kind=record.scope_kind,
                        scope_id=scope_id,
                        lane_ref=lane_ref,
                        live_subtree_targets=effective_targets,
                    )
                ):
                    continue
                state_val: Any = self._scan_text_or_withhold(
                    str(lane[_FIELD_STATE]), record.source_label, surface_uid=record.surface_uid
                )
            else:
                state_val = str(lane[_FIELD_STATE])
            out.append({_FIELD_LANE_REF: lane_ref, _FIELD_STATE: state_val})
        return out

    def _project_chips(
        self,
        record: SurfaceRecord,
        *,
        live_subtree_targets: frozenset[tuple[str, str]] | None,
    ) -> list[dict[str, str]]:
        scope_id = record.workflow_run_id if record.scope_kind == SCOPE_WORKFLOW_RUN else record.project_id
        effective_targets = (
            self._resolve_effective_targets(record, scope_id, live_subtree_targets)
            if record.owner_kind == OWNER_ORCHESTRATOR_OVERLAY
            else None
        )
        out: list[dict[str, str]] = []
        for chip in record.state[_FIELD_CHIPS]:
            chip_kind = chip[_FIELD_CHIP_KIND]
            target_id = str(chip[_FIELD_TARGET_ID])
            if record.owner_kind == OWNER_ORCHESTRATOR_OVERLAY and (
                effective_targets is None
                or scope_id is None
                or not self._target_resolver.is_chip_target_authorized_for_scope(
                    scope_kind=record.scope_kind,
                    scope_id=scope_id,
                    chip_kind=chip_kind,
                    target_id=target_id,
                    live_subtree_targets=effective_targets,
                )
            ):
                continue
            out.append({_FIELD_CHIP_KIND: str(chip_kind), _FIELD_TARGET_ID: target_id})
        return out

    @staticmethod
    def _surface_sort_key(rec: SurfaceRecord) -> tuple[int, int, str]:
        owner_rank = 0 if rec.owner_kind == OWNER_WORKFLOW_DEFAULT else 1
        return (owner_rank, -rec.priority, rec.surface_id)

    @staticmethod
    def _verify_scope_rows(rows: list[sqlite3.Row]) -> tuple[list[SurfaceRecord], int]:
        verified: list[SurfaceRecord] = []
        unprojectable = 0
        for row in rows:
            try:
                verified.append(_row_to_verified_record(row))
            except (WorkflowPolicyError, WorkflowSchemaError):
                unprojectable += 1
        return verified, unprojectable

    def _page_scope_surfaces(
        self,
        *,
        scope_kind: Literal["workflow_run", "project"],
        scope_id: str,
        cursor: str | None,
        live_subtree_targets: frozenset[tuple[str, str]] | None = None,
    ) -> SurfaceWirePage:
        decoded_cursor = _decode_surface_cursor(cursor) if cursor is not None else None
        select_sql = _SQL_SELECT_RUN_SURFACES if scope_kind == SCOPE_WORKFLOW_RUN else _SQL_SELECT_PROJECT_SURFACES
        with self._store.read_conn() as conn:
            seq_row = conn.execute("SELECT last_seq FROM dashboard_surface_seq WHERE id = 1").fetchone()
            snapshot_seq = int(seq_row["last_seq"]) if seq_row is not None else 0
            rows = conn.execute(select_sql, (scope_id,)).fetchall()
        verified, unprojectable = self._verify_scope_rows(rows)
        surface_count = len(verified)
        if decoded_cursor is not None:
            c_owner, c_prio, c_sid = decoded_cursor
            remaining = [rec for rec in verified if self._surface_sort_key(rec) > (c_owner, -c_prio, c_sid)]
        else:
            remaining = verified
        if not remaining:
            return SurfaceWirePage(
                scope_id=scope_id,
                surface_count=surface_count,
                surface=None,
                next_cursor=None,
                snapshot_seq=snapshot_seq,
                surfaces_unprojectable=unprojectable,
            )
        head = remaining[0]
        owner_rank = 0 if head.owner_kind == OWNER_WORKFLOW_DEFAULT else 1
        next_cur = (
            _encode_surface_cursor(owner_rank, head.priority, head.surface_id) if len(remaining) > 1 else None
        )
        return SurfaceWirePage(
            scope_id=scope_id,
            surface_count=surface_count,
            surface=self.project_surface_to_oc_ui_v1(head, live_subtree_targets=live_subtree_targets),
            next_cursor=next_cur,
            snapshot_seq=snapshot_seq,
            surfaces_unprojectable=unprojectable,
        )

    def page_run_surfaces_for_wire(
        self,
        actor: Principal,
        *,
        run_id: str,
        cursor: str | None = None,
        live_subtree_targets: frozenset[tuple[str, str]] | None = None,
    ) -> SurfaceWirePage:
        """Serve DP-05 1-surface-per-page projection for a workflow run."""
        if not principal_holds_audience(actor, _AUDIENCE_OPERATOR_ONLY):
            raise WorkflowAuthError(ERR_UNAUTHORIZED, _ERR_MSG_OPERATOR_REQUIRED)
        rid = validate_opaque_id(run_id, label="run_id")
        return self._page_scope_surfaces(
            scope_kind=SCOPE_WORKFLOW_RUN,
            scope_id=rid,
            cursor=cursor,
            live_subtree_targets=live_subtree_targets,
        )

    def page_project_surfaces_for_wire(
        self,
        actor: Principal,
        *,
        project_id: str,
        cursor: str | None = None,
        live_subtree_targets: frozenset[tuple[str, str]] | None = None,
    ) -> SurfaceWirePage:
        """Serve 1-surface-per-page projection for project-scoped overlays (empty when disabled)."""
        if not principal_holds_audience(actor, _AUDIENCE_OPERATOR_ONLY):
            raise WorkflowAuthError(ERR_UNAUTHORIZED, _ERR_MSG_OPERATOR_REQUIRED)
        pid = validate_opaque_id(project_id, label=_FIELD_PROJECT_ID)
        if not (
            self._policy.orchestrator_overlays_enabled
            and self._policy.orchestrator_project_overlays_enabled
        ):
            return SurfaceWirePage(
                scope_id=pid,
                surface_count=0,
                surface=None,
                next_cursor=None,
                snapshot_seq=0,
                surfaces_unprojectable=0,
            )
        return self._page_scope_surfaces(
            scope_kind=SCOPE_PROJECT,
            scope_id=pid,
            cursor=cursor,
            live_subtree_targets=live_subtree_targets,
        )


def build_surface_service(
    store: WorkflowStore,
    *,
    clock: ClockPort,
    lease_port: WorkflowLeasePort,
    target_registry: (
        Callable[[Literal["workflow_run", "project"], str, str, str], tuple[str, str] | None] | None
    ) = None,
    live_targets_provider: (
        Callable[[Literal["workflow_run", "project"], str], frozenset[tuple[str, str]]] | None
    ) = None,
    policy: SurfacePolicyConfig = SurfacePolicyConfig(),
    degraded_checker: Callable[[], bool] | None = None,
    canary_scanner: OverlapCanaryScannerPort | None = None,
) -> SurfaceService:
    """Host factory constructing a production SurfaceService backed by SqliteSurfaceTargetResolver."""
    return SurfaceService.for_production(
        store,
        clock=clock,
        lease_port=lease_port,
        target_registry=target_registry,
        live_targets_provider=live_targets_provider,
        policy=policy,
        degraded_checker=degraded_checker,
        canary_scanner=canary_scanner,
    )
