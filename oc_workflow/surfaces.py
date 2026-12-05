"""Declarative oc-ui@1 dashboard surfaces store, validator, dual-CAS TOCTOU, and DP-05 wire projection."""

from __future__ import annotations

import base64
from collections.abc import Callable, Mapping
from dataclasses import dataclass
import hmac
import json
import re
import sqlite3
from typing import Any, Literal, Protocol

from oc_workflow.canonical import (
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
from oc_workflow.ports import (
    ALLOWED_WAVE1_COLUMNS,
    ALLOWED_WAVE1_METRICS,
    ClockPort,
    OrchestratorTarget,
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

VALID_SCOPE_KINDS: frozenset[str] = frozenset({SCOPE_WORKFLOW_RUN, SCOPE_PROJECT})
VALID_OWNER_KINDS: frozenset[str] = frozenset({OWNER_WORKFLOW_DEFAULT, OWNER_ORCHESTRATOR_OVERLAY})
VALID_DEFAULT_SOURCES: frozenset[str] = frozenset({SOURCE_BUILTIN, SOURCE_OPERATOR})
VALID_COMPONENT_KINDS: frozenset[str] = frozenset(
    {
        "status_card",
        "metric_kpi",
        "kv_table",
        "lane_health_matrix",
        "timeline_log",
        "checklist_progress",
        "sparkline_series",
        "action_chips",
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
CURSOR_RE = re.compile(r"^[A-Za-z0-9_.-]{3,512}$", re.ASCII)
_FORBIDDEN_CONTENT_RE = re.compile(
    r"<[/?!a-zA-Z]"
    r"|&#(?:x[0-9a-fA-F]+|\d+);"
    r"|[A-Za-z][A-Za-z0-9+.-]*://"
    r"|(?:javascript|vbscript|data|blob|file):"
    r"|//"
    r"|!?\[[^\]]*\]\([^)]*\)"
    r"|</?oc-",
    re.IGNORECASE,
)

_ERR_MSG_TARGET_FORBIDDEN = "Target not authorized for surface scope"
_ERR_MSG_CANARY_BLOCKED = "Surface text blocked by security canary scanner"
_FIELD_SCHEMA_VERSION = "schema_version"
_FIELD_SURFACE_ID = "surface_id"
_FIELD_OWNER_KIND = "owner_kind"
_FIELD_PRIORITY = "priority"
_FIELD_TITLE = "title"
_FIELD_KIND = "kind"
_SQL_BUMP_SURFACE_SEQ = "UPDATE dashboard_surface_seq SET last_seq = last_seq + 1 WHERE id = 1"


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
            "owner_kind": owner_kind,
            "scope_id": scope_id,
            "scope_kind": scope_kind,
            "surface_id": surface_id,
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


def map_run_status_for_wire(db_status: str) -> str:
    """Map internal workflow_runs.status onto closed queries.schema.json#/$defs/run_status."""
    if db_status == "admitted_staging":
        return "running"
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
    return {"text": text, "source": source, "truncated": False}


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
    allow_blank: bool = False,
) -> str:
    text = check_no_control_or_bidi(value, label=label, allow_newlines=False)
    if not allow_blank and is_contract_blank(text):
        raise WorkflowSchemaError("BLANK_TEXT", f"{label} cannot be blank")
    if len(text) > max_cp or len(text.encode("utf-8")) > max_bytes:
        raise WorkflowSchemaError(ERR_SURFACE_PAYLOAD_TOO_LARGE, f"{label} exceeds length cap")
    if _FORBIDDEN_CONTENT_RE.search(text) is not None:
        raise WorkflowSchemaError(ERR_SURFACE_FORBIDDEN_CONTENT, f"{label} contains forbidden markup or URI")
    return text


def _check_json_structure(obj: object, *, depth: int = 0, counter: list[int] | None = None) -> None:
    nodes = counter if counter is not None else [0]
    if depth > MAX_SURFACE_JSON_DEPTH:
        raise WorkflowSchemaError(ERR_SURFACE_PAYLOAD_TOO_DEEP, "Surface JSON exceeds depth cap")
    nodes[0] += 1
    if nodes[0] > MAX_SURFACE_JSON_NODES:
        raise WorkflowSchemaError(ERR_SURFACE_PAYLOAD_TOO_COMPLEX, "Surface JSON exceeds node cap")
    if isinstance(obj, Mapping):
        for key, val in obj.items():
            if type(key) is not str:
                raise WorkflowSchemaError(ERR_SURFACE_UNKNOWN_KEY, "Surface JSON keys must be strings")
            if key in FORBIDDEN_PROTO_KEYS:
                raise WorkflowSchemaError(ERR_SURFACE_FORBIDDEN_KEY, f"Forbidden key: {key}")
            _check_json_structure(val, depth=depth + 1, counter=nodes)
    elif isinstance(obj, list):
        for item in obj:
            _check_json_structure(item, depth=depth + 1, counter=nodes)


def _require_exact_keys(mapping: object, expected: frozenset[str], *, label: str) -> Mapping[str, Any]:
    if not isinstance(mapping, Mapping):
        raise WorkflowSchemaError("INVALID_OBJECT", f"{label} must be an object")
    keys = set(mapping.keys())
    if keys != expected:
        raise WorkflowSchemaError(ERR_SURFACE_UNKNOWN_KEY, f"{label} keys must match {sorted(expected)}")
    return mapping


def _validate_spec_obj(
    spec_obj: object,
    *,
    owner_kind: Literal["workflow_default", "orchestrator_overlay"],
) -> dict[str, Any]:
    _check_json_structure(spec_obj)
    if owner_kind == OWNER_ORCHESTRATOR_OVERLAY:
        spec = _require_exact_keys(spec_obj, frozenset({_FIELD_SCHEMA_VERSION}), label="spec")
        if spec[_FIELD_SCHEMA_VERSION] != OC_UI_SCHEMA_VERSION:
            raise WorkflowSchemaError("INVALID_SPEC", "Overlay spec schema_version must be oc-ui@1")
        return {_FIELD_SCHEMA_VERSION: OC_UI_SCHEMA_VERSION}
    spec = _require_exact_keys(
        spec_obj,
        frozenset({_FIELD_SCHEMA_VERSION, "metric_ids", "columns"}),
        label="spec",
    )
    if spec[_FIELD_SCHEMA_VERSION] != OC_UI_SCHEMA_VERSION:
        raise WorkflowSchemaError("INVALID_SPEC", "Default spec schema_version must be oc-ui@1")
    metric_ids = _validate_allowlisted_str_list(spec["metric_ids"], ALLOWED_SURFACE_METRICS, label="metric_ids")
    columns = _validate_allowlisted_str_list(spec["columns"], ALLOWED_WAVE1_COLUMNS, label="columns")
    return {
        _FIELD_SCHEMA_VERSION: OC_UI_SCHEMA_VERSION,
        "metric_ids": metric_ids,
        "columns": columns,
    }


def _validate_allowlisted_str_list(
    raw: object, allowlist: frozenset[str], *, label: str
) -> list[str]:
    if not isinstance(raw, list):
        raise WorkflowSchemaError("INVALID_SPEC", f"{label} must be a list")
    out: list[str] = []
    for entry in raw:
        if type(entry) is not str or entry not in allowlist:
            raise WorkflowSchemaError("INVALID_SPEC", f"Unsupported {label} entry")
        out.append(entry)
    return sorted(set(out))


def _validate_status_card(
    state: Mapping[str, Any], *, owner_kind: str
) -> dict[str, Any]:
    obj = _require_exact_keys(state, frozenset({"status", "detail"}), label="status_card")
    if owner_kind == OWNER_WORKFLOW_DEFAULT:
        status = obj["status"]
        if type(status) is not str or status not in WIRE_RUN_STATUSES:
            raise WorkflowSchemaError("INVALID_RUN_STATUS", "Invalid workflow_default status_card status")
    else:
        status = _validate_plain_text(obj["status"], label="status", max_cp=MAX_NAME_CP, max_bytes=MAX_NAME_BYTES)
    detail = _validate_plain_text(obj["detail"], label="detail", max_cp=MAX_DETAIL_CP, max_bytes=MAX_DETAIL_BYTES)
    return {"status": status, "detail": detail}


def _validate_metric_kpi(state: Mapping[str, Any], *, owner_kind: str) -> dict[str, Any]:
    del owner_kind
    obj = _require_exact_keys(state, frozenset({"label", "value", "of"}), label="metric_kpi")
    label = _validate_plain_text(obj["label"], label="label", max_cp=MAX_NAME_CP, max_bytes=MAX_NAME_BYTES)
    val = require_strict_int(obj["value"], label="value", min_value=0, max_value=MAX_SAFE_JS_INT)
    of_val = require_strict_int(obj["of"], label="of", min_value=0, max_value=MAX_SAFE_JS_INT)
    return {"label": label, "value": val, "of": of_val}


def _validate_kv_table(state: Mapping[str, Any], *, owner_kind: str) -> dict[str, Any]:
    del owner_kind
    obj = _require_exact_keys(state, frozenset({"rows"}), label="kv_table")
    raw_rows = obj["rows"]
    if not isinstance(raw_rows, list) or len(raw_rows) > 32:
        raise WorkflowSchemaError("INVALID_ROWS", "kv_table rows must be a list of <= 32 items")
    rows: list[dict[str, str]] = []
    for raw_row in raw_rows:
        row = _require_exact_keys(raw_row, frozenset({"key", "value"}), label="kv_table.row")
        rows.append(
            {
                "key": _validate_plain_text(row["key"], label="row.key", max_cp=MAX_NAME_CP, max_bytes=MAX_NAME_BYTES),
                "value": _validate_plain_text(
                    row["value"], label="row.value", max_cp=MAX_NAME_CP, max_bytes=MAX_NAME_BYTES
                ),
            }
        )
    return {"rows": rows}


def _validate_lane_health_matrix(state: Mapping[str, Any], *, owner_kind: str) -> dict[str, Any]:
    obj = _require_exact_keys(state, frozenset({"lanes"}), label="lane_health_matrix")
    raw_lanes = obj["lanes"]
    if not isinstance(raw_lanes, list) or len(raw_lanes) > 16:
        raise WorkflowSchemaError("INVALID_LANES", "lane_health_matrix lanes must be <= 16 items")
    lanes: list[dict[str, str]] = []
    for raw_lane in raw_lanes:
        lane = _require_exact_keys(raw_lane, frozenset({"lane_ref", "state"}), label="lane")
        lane_ref = _validate_host_id(lane["lane_ref"], label="lane_ref")
        if owner_kind == OWNER_WORKFLOW_DEFAULT:
            lane_state = lane["state"]
            if type(lane_state) is not str or lane_state not in WIRE_LANE_STATES:
                raise WorkflowSchemaError("INVALID_LANE_STATE", "Invalid workflow_default lane state")
        else:
            lane_state = _validate_plain_text(
                lane["state"], label="lane.state", max_cp=MAX_NAME_CP, max_bytes=MAX_NAME_BYTES
            )
        lanes.append({"lane_ref": lane_ref, "state": lane_state})
    return {"lanes": lanes}


def _validate_timeline_log(state: Mapping[str, Any], *, owner_kind: str) -> dict[str, Any]:
    del owner_kind
    obj = _require_exact_keys(state, frozenset({"events"}), label="timeline_log")
    raw_events = obj["events"]
    if not isinstance(raw_events, list) or len(raw_events) > 64:
        raise WorkflowSchemaError("INVALID_EVENTS", "timeline_log events must be <= 64 items")
    events: list[dict[str, Any]] = []
    for raw_event in raw_events:
        ev = _require_exact_keys(raw_event, frozenset({"at", "text"}), label="timeline_log.event")
        at_ms = require_strict_int(ev["at"], label="event.at", min_value=0, max_value=MAX_SAFE_JS_INT)
        text = _validate_plain_text(ev["text"], label="event.text", max_cp=MAX_DETAIL_CP, max_bytes=MAX_DETAIL_BYTES)
        events.append({"at": at_ms, "text": text})
    return {"events": events}


def _validate_checklist_progress(state: Mapping[str, Any], *, owner_kind: str) -> dict[str, Any]:
    del owner_kind
    obj = _require_exact_keys(state, frozenset({"items"}), label="checklist_progress")
    raw_items = obj["items"]
    if not isinstance(raw_items, list) or len(raw_items) > 32:
        raise WorkflowSchemaError("INVALID_ITEMS", "checklist_progress items must be <= 32 items")
    items: list[dict[str, Any]] = []
    for raw_item in raw_items:
        item = _require_exact_keys(raw_item, frozenset({"text", "done"}), label="checklist_progress.item")
        text = _validate_plain_text(item["text"], label="item.text", max_cp=MAX_NAME_CP, max_bytes=MAX_NAME_BYTES)
        done = require_strict_bool(item["done"], label="item.done")
        items.append({"text": text, "done": done})
    return {"items": items}


def _validate_sparkline_series(state: Mapping[str, Any], *, owner_kind: str) -> dict[str, Any]:
    del owner_kind
    obj = _require_exact_keys(state, frozenset({"label", "values"}), label="sparkline_series")
    label = _validate_plain_text(obj["label"], label="label", max_cp=MAX_NAME_CP, max_bytes=MAX_NAME_BYTES)
    raw_values = obj["values"]
    if not isinstance(raw_values, list) or len(raw_values) > 120:
        raise WorkflowSchemaError("INVALID_VALUES", "sparkline_series values must be <= 120 items")
    values = [
        require_strict_int(v, label="sparkline.value", min_value=0, max_value=MAX_SAFE_JS_INT)
        for v in raw_values
    ]
    return {"label": label, "values": values}


def _validate_action_chips(state: Mapping[str, Any], *, owner_kind: str) -> dict[str, Any]:
    obj = _require_exact_keys(state, frozenset({"chips"}), label="action_chips")
    raw_chips = obj["chips"]
    if not isinstance(raw_chips, list) or len(raw_chips) > 8:
        raise WorkflowSchemaError("INVALID_CHIPS", "action_chips chips must be <= 8 items")
    allowed = DEFAULT_CHIP_KINDS if owner_kind == OWNER_WORKFLOW_DEFAULT else OVERLAY_CHIP_KINDS
    chips: list[dict[str, str]] = []
    for raw_chip in raw_chips:
        chip = _require_exact_keys(raw_chip, frozenset({"chip_kind", "target_id"}), label="chip")
        chip_kind = chip["chip_kind"]
        if type(chip_kind) is not str or chip_kind not in allowed:
            raise WorkflowSchemaError(
                ERR_SURFACE_FORBIDDEN_CHIP_KIND,
                f"Disallowed chip_kind for {owner_kind}: {chip_kind!r}",
            )
        target_id = _validate_host_id(chip["target_id"], label="target_id")
        chips.append({"chip_kind": chip_kind, "target_id": target_id})
    return {"chips": chips}


_COMPONENT_VALIDATORS: Mapping[str, Callable[..., dict[str, Any]]] = {
    "status_card": _validate_status_card,
    "metric_kpi": _validate_metric_kpi,
    "kv_table": _validate_kv_table,
    "lane_health_matrix": _validate_lane_health_matrix,
    "timeline_log": _validate_timeline_log,
    "checklist_progress": _validate_checklist_progress,
    "sparkline_series": _validate_sparkline_series,
    "action_chips": _validate_action_chips,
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


def _extract_surface_text_strings(title: str, component_kind: str, state: Mapping[str, Any]) -> list[str]:
    texts = [title]
    if component_kind == "status_card":
        texts.extend([str(state["status"]), str(state["detail"])])
    elif component_kind in ("metric_kpi", "sparkline_series"):
        texts.append(str(state["label"]))
    elif component_kind == "kv_table":
        for row in state["rows"]:
            texts.extend([str(row["key"]), str(row["value"])])
    elif component_kind == "lane_health_matrix":
        for lane in state["lanes"]:
            texts.append(str(lane["state"]))
    elif component_kind == "timeline_log":
        for ev in state["events"]:
            texts.append(str(ev["text"]))
    elif component_kind == "checklist_progress":
        for item in state["items"]:
            texts.append(str(item["text"]))
    return texts


def _scan_text_or_withhold(
    text: str,
    source: Literal["builtin", "operator", "orchestrator"],
    canary_scanner: OverlapCanaryScannerPort | None,
) -> dict[str, Any]:
    if canary_scanner is not None and canary_scanner.scan_bytes(text.encode("utf-8")).blocked:
        return make_withheld_wire("self_check_failed")
    return make_authored_wire(text, source)


def _encode_surface_cursor(owner_rank: int, priority: int, surface_id: str) -> str:
    payload = canonical_json_bytes({"o": owner_rank, "p": priority, "s": surface_id})
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def _decode_surface_cursor(cursor: str) -> tuple[int, int, str]:
    if type(cursor) is not str or CURSOR_RE.fullmatch(cursor) is None:
        raise WorkflowSchemaError("INVALID_CURSOR", "Invalid surface cursor format")
    pad = "=" * (-len(cursor) % 4)
    try:
        raw = json.loads(base64.urlsafe_b64decode(cursor + pad).decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise WorkflowSchemaError("INVALID_CURSOR", "Malformed surface cursor") from exc
    if not isinstance(raw, dict) or set(raw.keys()) != {"o", "p", "s"}:
        raise WorkflowSchemaError("INVALID_CURSOR", "Malformed surface cursor payload")
    owner_rank = require_strict_int(raw["o"], label="cursor.o", min_value=0, max_value=1)
    priority = require_strict_int(raw["p"], label="cursor.p", min_value=0, max_value=MAX_SURFACE_PRIORITY)
    surface_id = _validate_surface_id(raw["s"])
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
            raise WorkflowSchemaError("INVALID_SCOPE", "workflow_run scope requires workflow_run_id only")
        return SCOPE_WORKFLOW_RUN, validate_opaque_id(workflow_run_id, label="workflow_run_id")
    if scope_kind == SCOPE_PROJECT:
        if project_id is None or workflow_run_id is not None:
            raise WorkflowSchemaError("INVALID_SCOPE", "project scope requires project_id only")
        return SCOPE_PROJECT, validate_opaque_id(project_id, label="project_id")
    raise WorkflowSchemaError("INVALID_SCOPE", f"Unknown scope_kind: {scope_kind!r}")


def _row_to_verified_record(row: sqlite3.Row) -> SurfaceRecord:
    scope_kind: Literal["workflow_run", "project"] = (
        SCOPE_WORKFLOW_RUN if str(row["scope_kind"]) == SCOPE_WORKFLOW_RUN else SCOPE_PROJECT
    )
    owner_kind: Literal["workflow_default", "orchestrator_overlay"] = (
        OWNER_WORKFLOW_DEFAULT
        if str(row["owner_kind"]) == OWNER_WORKFLOW_DEFAULT
        else OWNER_ORCHESTRATOR_OVERLAY
    )
    raw_source = str(row["source_label"])
    source_label: Literal["builtin", "operator", "orchestrator"] = (
        SOURCE_BUILTIN
        if raw_source == SOURCE_BUILTIN
        else (SOURCE_OPERATOR if raw_source == SOURCE_OPERATOR else SOURCE_ORCHESTRATOR)
    )
    wf_run_id = str(row["workflow_run_id"]) if row["workflow_run_id"] is not None else None
    proj_id = str(row["project_id"]) if row["project_id"] is not None else None
    surface_id = _validate_surface_id(str(row["surface_id"]))
    component_kind = str(row["component_kind"])
    title = _validate_plain_text(str(row["title"]), label=_FIELD_TITLE, max_cp=MAX_TITLE_CP, max_bytes=MAX_TITLE_BYTES)
    priority = require_strict_int(int(row["priority"]), label=_FIELD_PRIORITY, min_value=0, max_value=MAX_SURFACE_PRIORITY)
    try:
        spec_obj = _validate_spec_obj(json.loads(str(row["spec_json"])), owner_kind=owner_kind)
        state_obj = validate_surface_state(component_kind, json.loads(str(row["state_json"])), owner_kind=owner_kind)
    except (ValueError, WorkflowSchemaError) as exc:
        raise WorkflowPolicyError(ERR_SURFACE_INTEGRITY_FAILED, "Stored surface failed schema validation") from exc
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
    stored_digest = str(row["content_digest"])
    if not hmac.compare_digest(expected_digest, stored_digest):
        raise WorkflowPolicyError(ERR_SURFACE_INTEGRITY_FAILED, "Stored surface content_digest mismatch")
    return SurfaceRecord(
        surface_uid=str(row["surface_uid"]),
        scope_kind=scope_kind,
        workflow_run_id=wf_run_id,
        project_id=proj_id,
        surface_id=surface_id,
        owner_kind=owner_kind,
        owner_principal=str(row["owner_principal"]),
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
    ) -> None:
        self._store = store
        self._clock = clock
        self._target_resolver = target_resolver
        self._lease_port = lease_port
        self._policy = policy
        self._degraded_checker = degraded_checker
        self._canary_scanner = canary_scanner

    def _assert_not_degraded(self) -> None:
        if self._degraded_checker is not None and self._degraded_checker():
            raise WorkflowDegradedError(ERR_STORE_DEGRADED_HALT, "Store is in degraded halt")

    def _scan_overlay_texts_on_write(
        self, title: str, component_kind: str, state: Mapping[str, Any]
    ) -> None:
        if self._canary_scanner is None:
            return
        for text in _extract_surface_text_strings(title, component_kind, state):
            if self._canary_scanner.scan_bytes(text.encode("utf-8")).blocked:
                raise WorkflowPolicyError(ERR_MCP_CANARY_BLOCKED, _ERR_MSG_CANARY_BLOCKED)

    def _verify_overlay_targets(
        self,
        caller: McpCallerContext,
        *,
        scope_kind: Literal["workflow_run", "project"],
        scope_id: str,
        component_kind: str,
        state: Mapping[str, Any],
    ) -> None:
        if component_kind == "lane_health_matrix":
            for lane in state["lanes"]:
                if not self._target_resolver.is_lane_authorized_for_scope(
                    scope_kind=scope_kind,
                    scope_id=scope_id,
                    lane_ref=str(lane["lane_ref"]),
                    live_subtree_targets=caller.live_subtree_targets,
                ):
                    raise WorkflowAuthError(ERR_SURFACE_TARGET_FORBIDDEN, _ERR_MSG_TARGET_FORBIDDEN)
        elif component_kind == "action_chips":
            for chip in state["chips"]:
                if not self._target_resolver.is_chip_target_authorized_for_scope(
                    scope_kind=scope_kind,
                    scope_id=scope_id,
                    chip_kind=chip["chip_kind"],
                    target_id=str(chip["target_id"]),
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
            or caller.coord_role != "orchestrator"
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
            raise WorkflowAuthError(ERR_MCP_RECORD_FORBIDDEN, "Workflow run not authorized")
        is_owner = str(row["owner_role"]) == "orchestrator" and hmac.compare_digest(
            str(row["owner_principal"]), caller.principal.identifier
        )
        grant = self._verify_live_lease_in_tx(conn, row)
        if not is_owner:
            target = grant.orchestrator_target
            expected = OrchestratorTarget(
                orchestrator_addr=caller.orchestrator_addr,
                orchestrator_incarnation_id=caller.orchestrator_incarnation_id,
            )
            if target != expected:
                raise WorkflowAuthError(ERR_MCP_RECORD_FORBIDDEN, "Workflow run not authorized")
        if str(row["status"]) != "running":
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
        run_id = validate_opaque_id(workflow_run_id, label="workflow_run_id")
        sid = _validate_surface_id(surface_id)
        if source_label not in VALID_DEFAULT_SOURCES:
            raise WorkflowSchemaError("INVALID_SOURCE_LABEL", "workflow_default requires builtin or operator")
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
        existing = conn.execute("SELECT * FROM dashboard_surfaces WHERE surface_uid = ?", (uid,)).fetchone()
        if existing is not None:
            if hmac.compare_digest(str(existing["content_digest"]), digest):
                return _row_to_verified_record(existing)
            new_rev = int(existing["surface_revision"]) + 1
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
                    component_kind,
                    clean_title,
                    prio,
                    new_rev,
                    digest,
                    canonical_json_str(clean_spec),
                    canonical_json_str(clean_state),
                    new_seq,
                    now_us,
                    uid,
                ),
            )
            created_at = int(existing["created_at_us"])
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
            created_at = now_us
            conn.execute(
                """
                INSERT INTO dashboard_surfaces (
                    surface_uid, scope_kind, workflow_run_id, project_id, surface_id,
                    owner_kind, owner_principal, source_label, component_kind, title,
                    priority, surface_revision, content_digest, spec_json, state_json,
                    surface_seq, created_at_us, updated_at_us
                ) VALUES (?, 'workflow_run', ?, NULL, ?, 'workflow_default', 'system:workflow_engine',
                          ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
                """,
                (
                    uid,
                    run_id,
                    sid,
                    source_label,
                    component_kind,
                    clean_title,
                    prio,
                    digest,
                    canonical_json_str(clean_spec),
                    canonical_json_str(clean_state),
                    new_seq,
                    now_us,
                    now_us,
                ),
            )
        return SurfaceRecord(
            surface_uid=uid,
            scope_kind=SCOPE_WORKFLOW_RUN,
            workflow_run_id=run_id,
            project_id=None,
            surface_id=sid,
            owner_kind=OWNER_WORKFLOW_DEFAULT,
            owner_principal="system:workflow_engine",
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
            updated_at_us=now_us,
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
        self._scan_overlay_texts_on_write(clean_title, component_kind, clean_state)
        self._verify_overlay_targets(
            caller,
            scope_kind=norm_scope,
            scope_id=scope_id,
            component_kind=component_kind,
            state=clean_state,
        )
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
        now_us = self._clock.wall_us()
        with self._store.write_tx() as conn:
            self._assert_not_degraded()
            self._authorize_overlay_caller_in_tx(conn, caller, scope_kind=norm_scope, scope_id=scope_id)
            existing = conn.execute("SELECT * FROM dashboard_surfaces WHERE surface_uid = ?", (uid,)).fetchone()
            if existing is None:
                return self._insert_overlay_in_tx(
                    conn,
                    caller=caller,
                    uid=uid,
                    scope_kind=norm_scope,
                    scope_id=scope_id,
                    wf_id=wf_id,
                    proj_id=proj_id,
                    sid=sid,
                    component_kind=component_kind,
                    title=clean_title,
                    priority=prio,
                    spec=clean_spec,
                    state=clean_state,
                    digest=digest,
                    exp_rev=exp_rev,
                    now_us=now_us,
                )
            return self._update_existing_overlay_in_tx(
                conn,
                caller=caller,
                existing=existing,
                component_kind=component_kind,
                title=clean_title,
                priority=prio,
                spec=clean_spec,
                state=clean_state,
                digest=digest,
                exp_rev=exp_rev,
                exp_digest=exp_digest,
                now_us=now_us,
                audit_action="dashboard_surface_updated",
            )

    def _insert_overlay_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        caller: McpCallerContext,
        uid: str,
        scope_kind: Literal["workflow_run", "project"],
        scope_id: str,
        wf_id: str | None,
        proj_id: str | None,
        sid: str,
        component_kind: str,
        title: str,
        priority: int,
        spec: Mapping[str, Any],
        state: Mapping[str, Any],
        digest: str,
        exp_rev: int | None,
        now_us: int,
    ) -> SurfaceRecord:
        if exp_rev is not None:
            raise WorkflowStaleError(
                ERR_SURFACE_CAS_CONFLICT,
                "Create requires expected_revision=None and expected_content_digest=None",
            )
        if scope_kind == SCOPE_WORKFLOW_RUN:
            cnt = conn.execute(
                """
                SELECT COUNT(*) AS c FROM dashboard_surfaces
                 WHERE scope_kind = 'workflow_run' AND workflow_run_id = ?
                   AND owner_kind = 'orchestrator_overlay'
                """,
                (scope_id,),
            ).fetchone()
            cap = MAX_WORKFLOW_OVERLAYS_PER_RUN
        else:
            cnt = conn.execute(
                """
                SELECT COUNT(*) AS c FROM dashboard_surfaces
                 WHERE scope_kind = 'project' AND project_id = ?
                   AND owner_kind = 'orchestrator_overlay'
                """,
                (scope_id,),
            ).fetchone()
            cap = MAX_PROJECT_OVERLAYS_PER_PROJECT
        if int(cnt["c"]) >= cap:
            raise WorkflowPolicyError(ERR_SURFACE_CAPACITY_EXCEEDED, "Overlay surface cap reached")
        new_seq = self._next_surface_seq_in_tx(conn)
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
                uid,
                scope_kind,
                wf_id,
                proj_id,
                sid,
                caller.principal.identifier,
                component_kind,
                title,
                priority,
                digest,
                canonical_json_str(spec),
                canonical_json_str(state),
                new_seq,
                now_us,
                now_us,
            ),
        )
        append_audit_log_in_tx(
            conn,
            actor=caller.principal.identifier,
            action="dashboard_surface_created",
            target=uid,
            outcome="ok",
            detail={"scope_kind": scope_kind, "scope_id": scope_id, "surface_id": sid, "revision": 1},
            now_us=now_us,
        )
        return SurfaceRecord(
            surface_uid=uid,
            scope_kind=scope_kind,
            workflow_run_id=wf_id,
            project_id=proj_id,
            surface_id=sid,
            owner_kind=OWNER_ORCHESTRATOR_OVERLAY,
            owner_principal=caller.principal.identifier,
            source_label=SOURCE_ORCHESTRATOR,
            component_kind=component_kind,
            title=title,
            priority=priority,
            surface_revision=1,
            content_digest=digest,
            spec=spec,
            state=state,
            surface_seq=new_seq,
            created_at_us=now_us,
            updated_at_us=now_us,
        )

    def _assert_existing_overlay_cas(
        self,
        existing: sqlite3.Row,
        caller: McpCallerContext,
        *,
        exp_rev: int | None,
        exp_digest: str | None,
    ) -> None:
        if exp_rev is None or exp_digest is None:
            raise WorkflowStaleError(
                ERR_SURFACE_CAS_CONFLICT,
                "Existing overlay mutation requires expected_revision and expected_content_digest",
            )
        if str(existing["owner_kind"]) != OWNER_ORCHESTRATOR_OVERLAY:
            raise WorkflowPolicyError(ERR_SURFACE_IMMUTABLE_OWNER, "Cannot mutate workflow_default surface")
        if not hmac.compare_digest(str(existing["owner_principal"]), caller.principal.identifier):
            raise WorkflowAuthError(ERR_SURFACE_NOT_OWNER, "Caller does not own target overlay surface")
        if int(existing["surface_revision"]) != exp_rev:
            raise WorkflowStaleError(ERR_SURFACE_REVISION_CONFLICT, "Stale surface_revision")
        if not hmac.compare_digest(str(existing["content_digest"]), exp_digest):
            raise WorkflowStaleError(ERR_SURFACE_DIGEST_MISMATCH, "Stale surface content_digest")

    def _update_existing_overlay_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        caller: McpCallerContext,
        existing: sqlite3.Row,
        component_kind: str,
        title: str,
        priority: int,
        spec: Mapping[str, Any],
        state: Mapping[str, Any],
        digest: str,
        exp_rev: int | None,
        exp_digest: str | None,
        now_us: int,
        audit_action: str,
    ) -> SurfaceRecord:
        self._assert_existing_overlay_cas(existing, caller, exp_rev=exp_rev, exp_digest=exp_digest)
        if hmac.compare_digest(str(existing["content_digest"]), digest):
            return _row_to_verified_record(existing)
        new_rev = int(existing["surface_revision"]) + 1
        new_seq = self._next_surface_seq_in_tx(conn)
        uid = str(existing["surface_uid"])
        conn.execute(
            """
            UPDATE dashboard_surfaces
               SET component_kind = ?, title = ?, priority = ?, surface_revision = ?,
                   content_digest = ?, spec_json = ?, state_json = ?,
                   surface_seq = ?, updated_at_us = ?
             WHERE surface_uid = ?
            """,
            (
                component_kind,
                title,
                priority,
                new_rev,
                digest,
                canonical_json_str(spec),
                canonical_json_str(state),
                new_seq,
                now_us,
                uid,
            ),
        )
        append_audit_log_in_tx(
            conn,
            actor=caller.principal.identifier,
            action=audit_action,
            target=uid,
            outcome="ok",
            detail={"surface_id": str(existing["surface_id"]), "revision": new_rev},
            now_us=now_us,
        )
        updated = conn.execute("SELECT * FROM dashboard_surfaces WHERE surface_uid = ?", (uid,)).fetchone()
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
            existing = conn.execute("SELECT * FROM dashboard_surfaces WHERE surface_uid = ?", (uid,)).fetchone()
            if existing is None:
                raise WorkflowPolicyError(ERR_SURFACE_NOT_FOUND, "Overlay surface not found")
            self._assert_existing_overlay_cas(existing, caller, exp_rev=exp_rev, exp_digest=exp_digest)
            comp_kind = str(existing["component_kind"])
            merged_title = (
                _validate_plain_text(title, label=_FIELD_TITLE, max_cp=MAX_TITLE_CP, max_bytes=MAX_TITLE_BYTES)
                if title is not None
                else str(existing["title"])
            )
            merged_prio = (
                require_strict_int(priority, label=_FIELD_PRIORITY, min_value=0, max_value=MAX_OVERLAY_PRIORITY)
                if priority is not None
                else int(existing["priority"])
            )
            merged_state = (
                validate_surface_state(comp_kind, state, owner_kind=OWNER_ORCHESTRATOR_OVERLAY)
                if state is not None
                else json.loads(str(existing["state_json"]))
            )
            self._scan_overlay_texts_on_write(merged_title, comp_kind, merged_state)
            self._verify_overlay_targets(
                caller,
                scope_kind=norm_scope,
                scope_id=scope_id,
                component_kind=comp_kind,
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
                component_kind=comp_kind,
                title=merged_title,
                priority=merged_prio,
                spec_obj=clean_spec,
                state_obj=merged_state,
            )
            return self._update_existing_overlay_in_tx(
                conn,
                caller=caller,
                existing=existing,
                component_kind=comp_kind,
                title=merged_title,
                priority=merged_prio,
                spec=clean_spec,
                state=merged_state,
                digest=digest,
                exp_rev=exp_rev,
                exp_digest=exp_digest,
                now_us=now_us,
                audit_action="dashboard_surface_patched",
            )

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
            existing = conn.execute("SELECT * FROM dashboard_surfaces WHERE surface_uid = ?", (uid,)).fetchone()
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
                detail={"scope_kind": norm_scope, "scope_id": scope_id, "surface_id": sid},
                now_us=now_us,
            )
        return {"deleted": True, "surface_uid": uid, "surface_seq": new_seq}

    def cleanup_stopped_project_overlays(self, project_id: str, *, actor: Principal) -> int:
        """Operator-only cleanup of project-scoped orchestrator overlays when sandboxes stop."""
        self._assert_not_degraded()
        if actor.role is not Role.OPERATOR:
            raise WorkflowAuthError(ERR_UNAUTHORIZED, "Operator role required for project overlay cleanup")
        pid = validate_opaque_id(project_id, label="project_id")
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
            _FIELD_TITLE: _scan_text_or_withhold(record.title, src, self._canary_scanner),
            _FIELD_KIND: record.component_kind,
        }
        body = self._project_component_body(record, live_subtree_targets=live_subtree_targets)
        base.update(body)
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
        if kind == "status_card":
            status_val: Any = (
                str(st["status"])
                if record.owner_kind == OWNER_WORKFLOW_DEFAULT
                else _scan_text_or_withhold(str(st["status"]), src, self._canary_scanner)
            )
            return {
                "status": status_val,
                "detail": _scan_text_or_withhold(str(st["detail"]), src, self._canary_scanner),
            }
        if kind == "metric_kpi":
            return {
                "label": _scan_text_or_withhold(str(st["label"]), src, self._canary_scanner),
                "value": int(st["value"]),
                "of": int(st["of"]),
            }
        if kind == "kv_table":
            return {
                "rows": [
                    {
                        "key": _scan_text_or_withhold(str(r["key"]), src, self._canary_scanner),
                        "value": _scan_text_or_withhold(str(r["value"]), src, self._canary_scanner),
                    }
                    for r in st["rows"]
                ]
            }
        if kind == "lane_health_matrix":
            return {"lanes": self._project_lanes(record, live_subtree_targets=live_subtree_targets)}
        if kind == "timeline_log":
            return {
                "events": [
                    {
                        "at": int(ev["at"]),
                        "text": _scan_text_or_withhold(str(ev["text"]), src, self._canary_scanner),
                    }
                    for ev in st["events"]
                ]
            }
        if kind == "checklist_progress":
            return {
                "items": [
                    {
                        "text": _scan_text_or_withhold(str(it["text"]), src, self._canary_scanner),
                        "done": bool(it["done"]),
                    }
                    for it in st["items"]
                ]
            }
        if kind == "sparkline_series":
            return {
                "label": _scan_text_or_withhold(str(st["label"]), src, self._canary_scanner),
                "values": [int(v) for v in st["values"]],
            }
        return {"chips": self._project_chips(record, live_subtree_targets=live_subtree_targets)}

    def _project_lanes(
        self,
        record: SurfaceRecord,
        *,
        live_subtree_targets: frozenset[tuple[str, str]] | None,
    ) -> list[dict[str, Any]]:
        scope_id = record.workflow_run_id if record.scope_kind == SCOPE_WORKFLOW_RUN else record.project_id
        out: list[dict[str, Any]] = []
        for lane in record.state["lanes"]:
            lane_ref = str(lane["lane_ref"])
            if (
                record.owner_kind == OWNER_ORCHESTRATOR_OVERLAY
                and live_subtree_targets is not None
                and scope_id is not None
                and not self._target_resolver.is_lane_authorized_for_scope(
                    scope_kind=record.scope_kind,
                    scope_id=scope_id,
                    lane_ref=lane_ref,
                    live_subtree_targets=live_subtree_targets,
                )
            ):
                continue
            state_val: Any = (
                str(lane["state"])
                if record.owner_kind == OWNER_WORKFLOW_DEFAULT
                else _scan_text_or_withhold(str(lane["state"]), record.source_label, self._canary_scanner)
            )
            out.append({"lane_ref": lane_ref, "state": state_val})
        return out

    def _project_chips(
        self,
        record: SurfaceRecord,
        *,
        live_subtree_targets: frozenset[tuple[str, str]] | None,
    ) -> list[dict[str, str]]:
        scope_id = record.workflow_run_id if record.scope_kind == SCOPE_WORKFLOW_RUN else record.project_id
        out: list[dict[str, str]] = []
        for chip in record.state["chips"]:
            chip_kind = chip["chip_kind"]
            target_id = str(chip["target_id"])
            if (
                record.owner_kind == OWNER_ORCHESTRATOR_OVERLAY
                and live_subtree_targets is not None
                and scope_id is not None
                and not self._target_resolver.is_chip_target_authorized_for_scope(
                    scope_kind=record.scope_kind,
                    scope_id=scope_id,
                    chip_kind=chip_kind,
                    target_id=target_id,
                    live_subtree_targets=live_subtree_targets,
                )
            ):
                continue
            out.append({"chip_kind": str(chip_kind), "target_id": target_id})
        return out

    def _page_scope_surfaces(
        self,
        *,
        scope_kind: Literal["workflow_run", "project"],
        scope_id: str,
        cursor: str | None,
        live_subtree_targets: frozenset[tuple[str, str]] | None = None,
    ) -> SurfaceWirePage:
        decoded_cursor = _decode_surface_cursor(cursor) if cursor is not None else None
        col = "workflow_run_id" if scope_kind == SCOPE_WORKFLOW_RUN else "project_id"
        with self._store.read_conn() as conn:
            seq_row = conn.execute("SELECT last_seq FROM dashboard_surface_seq WHERE id = 1").fetchone()
            snapshot_seq = int(seq_row["last_seq"]) if seq_row is not None else 0
            rows = conn.execute(
                f"""
                SELECT * FROM dashboard_surfaces
                 WHERE scope_kind = ? AND {col} = ?
                 ORDER BY CASE WHEN owner_kind = 'workflow_default' THEN 0 ELSE 1 END ASC,
                          priority DESC,
                          surface_id ASC
                """,
                (scope_kind, scope_id),
            ).fetchall()
        verified: list[SurfaceRecord] = []
        unprojectable = 0
        for row in rows:
            try:
                verified.append(_row_to_verified_record(row))
            except (WorkflowPolicyError, WorkflowSchemaError):
                unprojectable += 1
        surface_count = len(verified)
        if decoded_cursor is not None:
            c_owner, c_prio, c_sid = decoded_cursor
            remaining = [
                rec
                for rec in verified
                if (
                    0 if rec.owner_kind == OWNER_WORKFLOW_DEFAULT else 1,
                    -rec.priority,
                    rec.surface_id,
                )
                > (c_owner, -c_prio, c_sid)
            ]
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
        next_cur = (
            _encode_surface_cursor(
                0 if head.owner_kind == OWNER_WORKFLOW_DEFAULT else 1,
                head.priority,
                head.surface_id,
            )
            if len(remaining) > 1
            else None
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
        if actor.role is not Role.OPERATOR:
            raise WorkflowAuthError(ERR_UNAUTHORIZED, "Operator role required")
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
        if actor.role is not Role.OPERATOR:
            raise WorkflowAuthError(ERR_UNAUTHORIZED, "Operator role required")
        pid = validate_opaque_id(project_id, label="project_id")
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
