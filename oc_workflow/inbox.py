"""Tier-B Human Inbox store, EvidenceCoverageLedger, artifact paging, and display-bound resolve."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import json
import logging
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
from typing import Any, Literal

from oc_workflow.canonical import (
    ANOMALY_LEAF_DIGEST_DOMAIN,
    HOST_TIME_US_LIMIT_LABEL,
    MAX_HOST_TIME_US,
    RECEIPT_DIGEST_DOMAIN,
    REPO_ID_RE,
    REVIEW_PIN_V2_DOMAIN,
    REVIEW_PIN_V2_REQUIRED_KEYS,
    VALID_GATE_KINDS,
    canonical_json_bytes,
    canonical_json_str,
    check_no_control_or_bidi,
    compute_content_digest,
    compute_repinned_v2_if_valid_in_tx,
    compute_review_pin_v2_sha256,
    domain_sha256,
    filter_authored_text_tracked,
    first_forbidden_codepoint,
    has_forbidden_text,
    is_valid_host_time_us,
    map_allowed_resolver_role,
    require_host_time_us,
    require_strict_int,
    sanitise_authored_text,
    validate_daemon_incarnation,
    validate_hex_sha256,
    validate_opaque_id,
)
from oc_workflow.engine import StepTransitionResult, WorkflowEngine
from oc_workflow.errors import (
    ERR_AWAKEABLE_EXPIRED,
    ERR_CONTENT_TOO_LARGE_NO_ACTIONS,
    ERR_CONTENT_TOO_LARGE_NO_APPROVE,
    ERR_EMPTY_DIFF_NO_CHANGES,
    ERR_EVIDENCE_NOT_VIEWED,
    ERR_INTERNAL,
    ERR_INVALID_ACTION_FOR_REVISION,
    ERR_RUN_PAUSED,
    ERR_STALE_ITEM_REVISION,
    ERR_STEP_SUPERSEDED,
    ERR_TARGET_CHANGED,
    ERR_UNAUTHORIZED,
    GatePostError,
    InboxResolveError,
    WorkflowError,
    WorkflowSchemaError,
    WorkspaceProbeError,
)
from oc_workflow.plan import require_snapshot_integrity
from oc_workflow.ports import (
    ClockPort,
    Principal,
    Role,
    persisted_lease_expiry_reason,
    read_clock_bracket,
    read_host_wall_us,
)
from oc_workflow.schema import APPROVING_GATE_ACTIONS, NON_APPROVING_GATE_ACTIONS
from oc_workflow.spool import (
    EVIDENCE_PAGE_BYTES,
    MAX_APPROVABLE_PAGES,
    MAX_DASHBOARD_ARTIFACT_BYTES,
    MAX_PROBE_DIFF_BYTES,
    MAX_RESOLUTION_NOTE_BYTES,
    SpoolPinRecord,
    SpoolVerificationStamp,
    compute_spool_artifact_digest,
    open_gate_spool_fds,
    partition_utf8_pages,
    validate_gate_item_id,
    validate_git_oid,
    verify_spool_unchanged_in_tx,
)
from oc_workflow.store import (
    WorkflowStore,
    append_audit_log_in_tx,
    append_workflow_event_in_tx,
    detect_inbox_schema_mode,
    supersede_gate_in_tx,
)

GATE_DEDUPE_DOMAIN = "oc-inbox-gate-dedupe-v1:"

ANOMALY_REASONS: frozenset[str] = frozenset(
    {
        "tampered_storage_class",
        "malformed_pin_input",
        "review_pin_mismatch",
        "workflow_run_missing",
        "policy_digest_mismatch",
        "primary_artifact_missing",
        "ambiguous_primary_artifact",
        "artifact_digest_mismatch",
        "malformed_item_metadata",
    }
)
CLOSED_DB_INBOX_STATUSES: frozenset[str] = frozenset(
    {"resolved", "auto_resolved", "superseded", "expired"}
)
VALID_DB_INBOX_STATUSES: frozenset[str] = CLOSED_DB_INBOX_STATUSES | frozenset({"open"})
_PIN_COLUMNS: tuple[str, ...] = (
    "expected_repo_id",
    "expected_base_commit_sha",
    "expected_commit_sha",
    "expected_tree_oid",
    "expected_artifact_digest",
    "diff_digest",
    "spool_relpath",
)
_STEP_ONE_BASE_COLS = (
    "item_id, item_revision, content_digest, review_pin_v2_sha256, "
    "kind, severity, priority_rank, owner_scope, source_kind, source_id, source_label, "
    "lane_paused, awakeable_ref, status, "
    "workflow_run_id, lane_key, step_id, target_addr, target_incarnation_id, thread_id, "
    "title, summary_md, evidence_json, dedupe_key, "
    "expected_lane_seq, expected_repo_id, expected_base_commit_sha, "
    "expected_commit_sha, expected_tree_oid, diff_digest, expected_artifact_digest, "
    "spool_relpath, auto_resolve_guard, snooze_until_us, "
    "resolution_decision, resolution_note, resolved_by, "
    "created_at_us, updated_at_us"
)
_STEP_ONE_WAVE1C_COLS = (
    f"{_STEP_ONE_BASE_COLS}, gate_kind, audience_role, replacement_seq, supersedes_item_id"
)
_SQL_SELECT_ITEM_STEP_ONE_WAVE1C = (
    f"SELECT {_STEP_ONE_WAVE1C_COLS} FROM human_inbox_items WHERE item_id = ?"
)
_SQL_SELECT_ITEM_STEP_ONE_WAVE1B = (
    f"SELECT {_STEP_ONE_BASE_COLS} FROM human_inbox_items WHERE item_id = ?"
)
_SQL_SELECT_ACTIONS_JSON = "SELECT actions_json FROM human_inbox_items WHERE item_id = ?"
_MSG_INVALID_INBOX_SCHEMA = "Invalid inbox schema"
_STEP_ID_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}\.s[1-9]\d{0,9}$", re.ASCII)

VALID_GATE_ACTIONS: frozenset[str] = APPROVING_GATE_ACTIONS | NON_APPROVING_GATE_ACTIONS

WAVE1_HOST_GATE_ACTIONS: Mapping[str, Mapping[str, str]] = {
    "approve": {
        "action_id": "approve",
        "wire_kind": "mark_reviewed",
        "label": "Approve",
        "style": "primary",
    },
    "request_changes": {
        "action_id": "request_changes",
        "wire_kind": "request_changes",
        "label": "Request changes",
        "style": "secondary",
    },
    "reject": {
        "action_id": "reject",
        "wire_kind": "reject",
        "label": "Reject",
        "style": "danger",
    },
}

MAX_TITLE_BYTES = 200
MAX_SUMMARY_BYTES = 16 * 1024
MAX_EVIDENCE_BYTES = 32 * 1024
MAX_LIST_LIMIT = 100
MAX_SQLITE_INT64 = 9_223_372_036_854_775_807

ERR_SESSION_FENCED = "SESSION_FENCED"
ERR_INVALID_NOTE = "INVALID_RESOLUTION_NOTE"

_UTF8 = "utf-8"
_LOG = logging.getLogger(__name__)
_HOST_WORKFLOW_ENGINE = "host_workflow_engine"
_OPERATOR_ONLY = "OPERATOR_ONLY"
_ALLOWED_OPERATOR_CHANNELS = frozenset({"dashboard_http", "local_cli_attended"})
_VALID_ON_TIMEOUT = frozenset({"fail", "cancel", "escalate"})
_VALID_SEVERITIES = frozenset({"low", "normal", "high", "critical"})
_SQL_BUMP_INBOX_SEQ = "UPDATE human_inbox_seq SET last_seq = last_seq + 1 WHERE id = 1"
_SQL_SELECT_ITEM = "SELECT * FROM human_inbox_items WHERE item_id = ?"
_SQL_SELECT_ITEM_WITH_RUN = """
    SELECT i.*, r.workflow_plan_digest AS run_workflow_plan_digest,
           s.spec_digest AS run_spec_digest
      FROM human_inbox_items i
      LEFT JOIN workflow_runs r ON r.run_id = i.workflow_run_id
      LEFT JOIN workflow_spec_snapshots s ON s.workflow_plan_digest = r.workflow_plan_digest
     WHERE i.item_id = ?
"""
_BASE_DIFF_NAME = "base_diff.patch"
_TARGET_INBOX_ITEM_PREFIX = "inbox_item:"
_MSG_OWNER_SCOPE_REQUIRED = "owner_scope is required"
_MSG_ITEM_UNAUTHORIZED = "Item not found or unauthorized"
_EMPTY_JSON_ARRAY = "[]"
_REJECT_AUDIT_WINDOW_US = 60 * 1_000_000
_REJECT_AUDIT_MAX_PER_WINDOW = 8
_REJECT_AUDIT_MAX_PER_SESSION = 64
_REJECT_AUDIT_MAX_KEYS = 1024
_MAX_EVIDENCE_SANITIZE_DEPTH = 16
REDACTED_MARKER = "[REDACTED]"
ERR_CURSOR_SNAPSHOT_CHANGED = "CURSOR_SNAPSHOT_CHANGED"
_ERR_SPOOL_RELPATH_MISMATCH = "SPOOL_RELPATH_MISMATCH"
_INVALID_SESSION_AUDIT_ID = "<invalid_session>"
_COL_SPOOL_RELPATH = "spool_relpath"
_COL_EXPECTED_LANE_SEQ = "expected_lane_seq"
_COL_ITEM_ID = "item_id"
_COL_TARGET_ADDR = "target_addr"
_COL_TARGET_INCARNATION_ID = "target_incarnation_id"

_DB_TO_WIRE_STATUS: Mapping[str, str] = {
    "open": "pending",
    "resolved": "resolved",
    "superseded": "superseded",
    "expired": "expired",
    "auto_resolved": "resolved",
}
_WIRE_TO_DB_STATUS: Mapping[str, str] = {
    "pending": "open",
    "open": "open",
    "resolved": "resolved",
    "superseded": "superseded",
    "expired": "expired",
}

# Stage-1 linear-time stack FSM states for ECMA-48 / VT100 escape stripping.
_ST_ESC = 1
_ST_ESC_INT = 2
_ST_CSI = 3
_ST_OSC = 4
_ST_STR = 5
_ST_OSC_ESC = 6
_ST_STR_ESC = 7
_C1_INTRODUCERS: Mapping[int, int] = {
    0x1B: _ST_ESC,
    0x9B: _ST_CSI,
    0x9D: _ST_OSC,
    0x90: _ST_STR,
    0x98: _ST_STR,
    0x9E: _ST_STR,
    0x9F: _ST_STR,
}

_KEY_NORM_RE = re.compile(r"[^a-z\d]+")
_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "envvars",
    "authheader",
    "authorization",
    "proxyauthorization",
    "cookie",
    "setcookie",
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "privatekey",
    "apikey",
    "accesskey",
    "clientsecret",
    "bearer",
    "credential",
    "xapikey",
    "xauthtoken",
    "xgoogapikey",
    "awakeabletokenhash",
)

# Stage-2 enumerated credential-pattern redactors (ordered, linear-time).
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z\d ]{0,32}PRIVATE KEY-----[\s\S]*?"
    r"(?:-----END [A-Z\d ]{0,32}PRIVATE KEY-----|$)"
)
_URL_BASIC_AUTH_RE = re.compile(
    r"(?i)((?:https?|postgres(?:ql)?|redis|ftp|sftp)://)[^\s/@:]+:[^\s/@]*(@|$)"
)
_HEADER_QUOTED_RE = re.compile(
    r"(?i)(?<![a-z\d_.-])"
    r"((?:proxy[_-]?)?authorization|set[_-]?cookie|cookie|auth[_-]?header|x[_-]?api[_-]?key)"
    r"([\"']?\s*[:=]\s*)"
    r"(?:\"(?:\\[\s\S]|[^\"\\])*(?:\"|\\?$)|'(?:\\[\s\S]|[^'\\])*(?:'|\\?$))"
)
_HEADER_LINE_RE = re.compile(
    r"(?i)(?<![a-z\d_.-])"
    r"((?:proxy[_-]?)?authorization|set[_-]?cookie|cookie|auth[_-]?header|x[_-]?api[_-]?key)"
    r"([ \t]*[:=][ \t]*)[^\s][^\r\n]*"
)
_BEARER_BASIC_RE = re.compile(r"(?i)\b(?:bearer|basic)\s+[^\s\"',;}{]{4,}")
_TOKEN_PREFIX_AND_JWT_RE = re.compile(
    r"(?:"
    r"sk-ant-[A-Za-z\d_-]{8,}"
    r"|sk-[A-Za-z\d_-]{8,}"
    r"|gh[pous]_[A-Za-z\d]{8,}"
    r"|github_pat_[A-Za-z\d_]{8,}"
    r"|(?:AKIA|ASIA)[\dA-Z]{12,}"
    r"|AIza[\dA-Za-z_-]{12,}"
    r"|xox[bpoas]-[\dA-Za-z-]{8,}"
    r"|ocjob_[A-Za-z\d_-]{6,}"
    r"|ocpeer_[A-Za-z\d_-]{6,}"
    r"|eyJ[A-Za-z\d_-]{8,}\.eyJ[A-Za-z\d_-]{8,}"
    r"(?:\.(?:[A-Za-z\d_-]{8,}|[A-Za-z\d_-]*$)|$)"
    r")"
)
_KV_SECRET_RE = re.compile(
    r"(?i)"
    r"(password|passwd|pwd|api[_-]?key|access[_-]?key|access[_-]?token"
    r"|auth[_-]?token|auth[_-]?header|authorization|cookie|set[_-]?cookie"
    r"|credential|awakeable[_-]?token[_-]?hash|private[_-]?key"
    r"|client[_-]?secret|secret[_-]?key|secret|token)"
    r"([\"']?\s*[:=]\s*)"
    r"(?:\"(?:\\[\s\S]|[^\"\\])*(?:\"|\\?$)|'(?:\\[\s\S]|[^'\\])*(?:'|\\?$)|[^\s\"',;}{]+)"
)


def _replace_url_basic_auth(match: re.Match[str]) -> str:
    suffix = "@" if match.group(2) == "@" else ""
    return f"{match.group(1)}{REDACTED_MARKER}{suffix}"


def _replace_prefix_groups(match: re.Match[str]) -> str:
    return f"{match.group(1)}{match.group(2)}{REDACTED_MARKER}"


_REDACT_RULES: tuple[tuple[re.Pattern[str], Callable[[re.Match[str]], str]], ...] = (
    (_PEM_BLOCK_RE, lambda _m: REDACTED_MARKER),
    (_URL_BASIC_AUTH_RE, _replace_url_basic_auth),
    (_HEADER_QUOTED_RE, _replace_prefix_groups),
    (_HEADER_LINE_RE, _replace_prefix_groups),
    (_BEARER_BASIC_RE, lambda _m: REDACTED_MARKER),
    (_TOKEN_PREFIX_AND_JWT_RE, lambda _m: REDACTED_MARKER),
    (_KV_SECRET_RE, _replace_prefix_groups),
)


@dataclass(frozen=True, slots=True)
class InboxSession:
    """Authenticated operator session bound to the live daemon incarnation."""

    session_id: str
    principal_id: str
    daemon_incarnation: str
    session_generation: int
    session_audit_id: str = ""
    role: Role = Role.OPERATOR
    active: bool = True


@dataclass(frozen=True, slots=True)
class GatePostRequest:
    """Input payload for posting a Wave 1 human gate into human_inbox_items."""

    run_id: str
    lane_key: str
    step_id: str
    expected_lane_seq: int
    item_id: str
    title: str
    summary_md: str
    evidence: Mapping[str, Any]
    actions: tuple[str, ...]
    spool: SpoolPinRecord | None
    gate_ttl_us: int
    on_timeout: Literal["fail", "cancel", "escalate"] = "fail"
    owner_scope: str | None = None
    dedupe_key: str | None = None
    severity: Literal["low", "normal", "high", "critical"] = "high"
    priority_rank: int = 80
    gate_kind: Literal["code_review", "decision"] = "code_review"
    allowed_resolver_role: Literal["OPERATOR_ONLY", "HOST_INTERNAL"] = "OPERATOR_ONLY"
    replacement_seq: int = 0
    supersedes_item_id: str | None = None


@dataclass(frozen=True, slots=True)
class PostedGateItem:
    """Result returned after committing (or idempotently replaying) post_gate."""

    item_id: str
    item_revision: int
    awakeable_ref: str
    content_digest: str
    review_pin_v2_sha256: str
    actions: tuple[str, ...]
    content_too_large: bool
    total_pages: int
    idempotent_replay: bool
    invalidated_item_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class InboxArtifactPage:
    """Single <= 16 KiB UTF-8-boundary page served by inbox.artifact."""

    item_id: str
    item_revision: int
    blob_sha256: str
    artifact_digest: str
    page_index: int
    total_pages: int
    size_bytes: int
    has_more: bool
    next_cursor: int | None
    page_bytes: bytes
    page_text: str


@dataclass(frozen=True, slots=True)
class CodeReviewPinAssertion:
    """Closed 9-field code_review normal-path display binding (zero optional pins, zero seq alias)."""

    displayed_item_revision: int
    displayed_content_digest: str
    expected_lane_seq: int
    expected_repo_id: str
    expected_base_commit_sha: str
    expected_commit_sha: str
    expected_tree_oid: str
    expected_artifact_digest: str
    review_pin_v2_sha256: str


@dataclass(frozen=True, slots=True)
class DecisionPinAssertion:
    """Closed 3-field decision-gate display binding."""

    displayed_item_revision: int
    displayed_content_digest: str
    expected_lane_seq: int


@dataclass(frozen=True, slots=True)
class AnomalyPinAssertion:
    """Closed anomaly-leaf display binding (binds revision, projected anomaly digest, and tag)."""

    displayed_item_revision: int
    displayed_content_digest: str
    pin_state: Literal["anomaly"] = "anomaly"


@dataclass(frozen=True, slots=True)
class InboxResolveCommand:
    """Display-bound operator command submitted to resolve_item."""

    item_id: str
    owner_scope: str
    action_id: str
    pins: CodeReviewPinAssertion | DecisionPinAssertion | AnomalyPinAssertion
    note: str | None = None


@dataclass(frozen=True, slots=True)
class PinClassification:
    """Shared pin_state(conn, item_row) output for open code_review items."""

    pin_state: Literal["normal", "anomaly"]
    anomaly_reason: str | None
    recomputed_content_digest: str | None
    recomputed_pin_v2: str | None
    spec_digest: str | None
    workflow_plan_digest: str | None
    evidence_obj: dict[str, Any] | None
    actions_list: list[Any] | None


@dataclass(frozen=True, slots=True)
class GateSnapshotPin:
    """Verified immutable spool snapshot pins bound into a successful gate resolution."""

    repo_id: str
    base_commit_sha: str
    commit_sha: str
    tree_oid: str
    diff_digest: str
    artifact_digest: str
    spool_relpath: str


@dataclass(frozen=True, slots=True)
class HumanDecisionReceipt:
    """Cryptographically bound human decision receipt written to audit_log."""

    receipt_digest: str
    audit_entry_hash: str
    item_id: str
    verified_item_revision: int
    verified_content_digest: str
    verified_review_pin_v2_sha256: str | None
    workflow_run_id: str
    lane_key: str
    step_id: str
    expected_lane_seq: int
    awakeable_token_hash: str
    action_id: str
    operator_principal: str
    operator_session_audit_id: str
    resolution_note_digest: str | None
    decided_at_us: int
    pin_anomaly_recovery: bool = False
    verified_pins: Mapping[str, Any] | None = None
    observed_pins: Mapping[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class InboxResolveResult:
    """Result returned by resolve_item after atomic commit and ledger eviction."""

    item_id: str
    new_item_revision: int
    action_id: str
    receipt: HumanDecisionReceipt
    snapshot_pin: GateSnapshotPin | None
    transition: StepTransitionResult
    invalidated_item_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class InboxListResult:
    """Deterministic paginated inbox listing anchored on human_inbox_seq."""

    snapshot_seq: int
    items: tuple[dict[str, Any], ...]
    has_more: bool
    next_cursor: tuple[int, int, str] | None
    inbox_unprojectable: int = 0


@dataclass(slots=True)
class _CoverageEntry:
    fetched_pages: set[int]
    total_pages: int


@dataclass(frozen=True, slots=True)
class _SpoolPrecheck:
    gates_fd: int
    item_fd: int
    stamp: SpoolVerificationStamp | None
    error_code: str | None


@dataclass(frozen=True, slots=True)
class _PinVerifySpec:
    item: Mapping[str, Any]
    lane: Mapping[str, Any]
    awk: Mapping[str, Any]
    session: InboxSession
    cmd: InboxResolveCommand
    canonical_action: str
    recomputed_pin_v2: str
    evidence_obj: Mapping[str, Any]
    precheck: _SpoolPrecheck | None


@dataclass(frozen=True, slots=True)
class _ResolveCommitSpec:
    actor: Principal
    session: InboxSession
    item: Mapping[str, Any]
    run: Mapping[str, Any]
    cmd: InboxResolveCommand
    canonical_action: str
    target_lane_seq: int
    note_clean: str | None
    note_digest: str | None
    snapshot_pin: GateSnapshotPin | None
    observed_pins: Mapping[str, Any] | None
    anomaly_non_approving: bool
    decision_now_us: int


class _ResolveReject(Exception):
    def __init__(self, reason_code: str, detail_code: str) -> None:
        self.reason_code = reason_code
        self.detail_code = detail_code
        super().__init__(f"{reason_code}: {detail_code}")


def _safe_str_equal(left: object, right: object) -> bool:
    if type(left) is not str or type(right) is not str:
        return False
    return hmac.compare_digest(
        left.encode(_UTF8, "surrogatepass"),
        right.encode(_UTF8, "surrogatepass"),
    )


def _safe_nullable_str_equal(left: object, right: object) -> bool:
    if left is None and right is None:
        return True
    return _safe_str_equal(left, right)


def _canonical_spool_relpath(item_id: str) -> str:
    return f"gates/{item_id}"


def db_status_to_wire(db_status: str) -> str:
    """Translate internal SQLite inbox status to canonical oc.dashboard@1 wire status."""
    mapped = _DB_TO_WIRE_STATUS.get(db_status)
    if mapped is None:
        raise WorkflowSchemaError("INVALID_INBOX_STATUS", f"Unknown DB status: {db_status!r}")
    return mapped


def wire_status_to_db(wire_status: str) -> str:
    """Translate wire inbox status filter to internal SQLite status."""
    mapped = _WIRE_TO_DB_STATUS.get(wire_status)
    if mapped is None:
        raise WorkflowSchemaError("INVALID_INBOX_STATUS", f"Unknown wire status: {wire_status!r}")
    return mapped


def principal_holds_audience(actor: object, audience_role: object) -> bool:
    """Return True iff actor is authorized for contract audience_role (ruling 6.1)."""
    if (
        not isinstance(actor, Principal)
        or type(audience_role) is not str
        or audience_role != "operator_only"
    ):
        return False
    return actor.role == Role.OPERATOR and actor.channel in _ALLOWED_OPERATOR_CHANNELS


def compute_gate_dedupe_and_item_id(
    run_id: str,
    lane_key: str,
    step_id: str,
    expected_lane_seq: int,
    *,
    replacement_seq: int = 0,
) -> tuple[str, str]:
    """Derive deterministic dedupe_key and gate_<24-hex> item_id for a lane step (ruling 6.5)."""
    require_strict_int(expected_lane_seq, label="expected_lane_seq", min_value=1)
    require_strict_int(replacement_seq, label="replacement_seq", min_value=0)
    preimage: dict[str, Any] = {
        "expected_lane_seq": expected_lane_seq,
        "lane_key": lane_key,
        "run_id": run_id,
        "step_id": step_id,
    }
    if replacement_seq > 0:
        preimage["replacement_seq"] = replacement_seq
    dedupe_key = domain_sha256(GATE_DEDUPE_DOMAIN, preimage)
    return dedupe_key, f"gate_{dedupe_key[:24]}"


def compute_projected_anomaly_digest(
    *,
    item_id: str,
    item_revision: int,
    anomaly_reason: str,
    title: str,
    summary_md: str,
    severity: str,
    source_label: str,
    created_at_us: int,
    updated_at_us: int,
    actions: Sequence[Mapping[str, Any]],
) -> str:
    """Compute projected anomaly leaf digest under oc-n3-inbox-anomaly-leaf-v1: (ruling 6.3)."""
    payload = {
        "actions": [dict(a) for a in actions],
        "anomaly_reason": anomaly_reason,
        "created_at_us": created_at_us,
        "item_id": item_id,
        "item_revision": item_revision,
        "pin_state": "anomaly",
        "severity": severity,
        "source_label": source_label,
        "summary_md": summary_md,
        "title": title,
        "updated_at_us": updated_at_us,
    }
    return domain_sha256(ANOMALY_LEAF_DIGEST_DOMAIN, payload)


def validate_resolution_note(raw: object) -> str | None:
    """Fail-closed validation of operator resolution note (<= 2048 UTF-8 bytes, no truncation)."""
    if raw is None:
        return None
    if type(raw) is not str:
        raise InboxResolveError(ERR_INVALID_NOTE, "resolution note must be str or None")
    normalized = raw.replace("\r\n", "\n")
    if len(normalized) > MAX_RESOLUTION_NOTE_BYTES:
        raise InboxResolveError(
            ERR_INVALID_NOTE,
            f"resolution note exceeds {MAX_RESOLUTION_NOTE_BYTES} UTF-8 bytes",
        )
    bad = first_forbidden_codepoint(normalized, allow_newlines=True)
    if bad is not None:
        raise InboxResolveError(
            ERR_INVALID_NOTE,
            f"resolution note contains forbidden codepoint U+{bad:04X}",
        )
    if len(normalized.encode(_UTF8)) > MAX_RESOLUTION_NOTE_BYTES:
        raise InboxResolveError(
            ERR_INVALID_NOTE,
            f"resolution note exceeds {MAX_RESOLUTION_NOTE_BYTES} UTF-8 bytes",
        )
    return None if not normalized.strip() else normalized


def _is_ignored_escape_pad(code: int) -> bool:
    return (code < 0x20 and code not in (0x18, 0x1A, 0x1B)) or code == 0x7F


def _step_esc_dispatch(stack: list[int], code: int) -> bool:
    if _is_ignored_escape_pad(code):
        return True
    if code in (0x18, 0x1A):
        stack.pop()
        return True
    intro = _C1_INTRODUCERS.get(code)
    if intro is not None:
        stack.append(intro)
        return True
    if code == 0x5B:
        stack[-1] = _ST_CSI
        return True
    if code == 0x5D:
        stack[-1] = _ST_OSC
        return True
    if code in (0x50, 0x58, 0x5E, 0x5F):
        stack[-1] = _ST_STR
        return True
    if 0x20 <= code <= 0x2F:
        stack[-1] = _ST_ESC_INT
        return True
    stack.pop()
    return 0x30 <= code <= 0x7E


def _step_csi_or_interm(stack: list[int], state: int, code: int) -> bool:
    if _is_ignored_escape_pad(code):
        return True
    if code in (0x18, 0x1A):
        stack.pop()
        return True
    intro = _C1_INTRODUCERS.get(code)
    if intro is not None:
        stack.append(intro)
        return True
    cont_hi = 0x2F if state == _ST_ESC_INT else 0x3F
    final_lo = 0x30 if state == _ST_ESC_INT else 0x40
    if 0x20 <= code <= cont_hi:
        return True
    stack.pop()
    return final_lo <= code <= 0x7E


def _step_string_escape(stack: list[int], state: int, code: int) -> bool:
    if state in (_ST_OSC_ESC, _ST_STR_ESC):
        if _is_ignored_escape_pad(code) or code == 0x1B:
            return True
        if code in (0x5C, 0x18, 0x1A):
            stack.pop()
            return True
        stack[-1] = _ST_ESC
        return False
    if code in (0x9C, 0x18, 0x1A) or (state == _ST_OSC and code == 0x07):
        stack.pop()
        return True
    if code == 0x1B:
        stack[-1] = _ST_OSC_ESC if state == _ST_OSC else _ST_STR_ESC
    return True


def _advance_escape_stack(stack: list[int], code: int) -> bool:
    state = stack[-1]
    if state == _ST_ESC:
        return _step_esc_dispatch(stack, code)
    if state in (_ST_ESC_INT, _ST_CSI):
        return _step_csi_or_interm(stack, state, code)
    return _step_string_escape(stack, state, code)


def _strip_escape_sequences(text: str) -> str:
    """Linear-time stack FSM stripping 7-bit/8-bit, nested, padded, and split escapes."""
    out: list[str] = []
    stack: list[int] = []
    for ch in text:
        code = ord(ch)
        while stack:
            if _advance_escape_stack(stack, code):
                break
        else:
            intro = _C1_INTRODUCERS.get(code)
            if intro is not None:
                stack.append(intro)
            else:
                out.append(ch)
    return "".join(out)


def _scrub_multiline_text(text: str) -> str:
    """Stage-1 scrub stripping escapes then applying the shared multiline Unicode policy."""
    return sanitise_authored_text(
        _strip_escape_sequences(text), allow_newlines=True, replacement=""
    )


def _scrub_single_line_text(text: str) -> str:
    """Stage-1 single-line scrub collapsing whitespace then applying the shared Unicode policy."""
    no_esc = _strip_escape_sequences(text)
    collapsed = (
        no_esc.replace("\r\n", " ")
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("\t", " ")
    )
    return sanitise_authored_text(collapsed, allow_newlines=False, replacement="")


def _redact_sensitive_text(text: str) -> str:
    """Stage-2 linear-time credential pattern redaction."""
    current = text
    for pattern, repl_fn in _REDACT_RULES:
        current = pattern.sub(repl_fn, current)
    return current


def _is_sensitive_evidence_key(key: str) -> bool:
    norm = _KEY_NORM_RE.sub("", key.lower())
    return any(tok in norm for tok in _SENSITIVE_KEY_TOKENS)


def _sanitize_evidence_value(value: Any, depth: int = 0) -> Any:
    if depth >= _MAX_EVIDENCE_SANITIZE_DEPTH:
        return REDACTED_MARKER
    if value is None or isinstance(value, bool) or type(value) is int:
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return _redact_sensitive_text(_scrub_multiline_text(value))
    if isinstance(value, Mapping):
        return _sanitize_evidence_mapping(value, depth)
    if isinstance(value, (list, tuple)):
        return [_sanitize_evidence_value(elem, depth + 1) for elem in value]
    return REDACTED_MARKER


def _sanitize_evidence_mapping(mapping: Mapping[Any, Any], depth: int) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for raw_key, raw_val in mapping.items():
        if not isinstance(raw_key, str):
            continue
        clean_key = _scrub_single_line_text(raw_key).strip()
        if not clean_key:
            continue
        redacted_key = _redact_sensitive_text(clean_key)
        if _is_sensitive_evidence_key(clean_key) or redacted_key != clean_key:
            out[redacted_key] = REDACTED_MARKER
            continue
        out[clean_key] = _sanitize_evidence_value(raw_val, depth + 1)
    return out


def _step_strip_escape(stack: list[int], out: list[str], ch: str) -> None:
    code = ord(ch)
    while stack:
        if _advance_escape_stack(stack, code):
            return
    intro = _C1_INTRODUCERS.get(code)
    if intro is not None:
        stack.append(intro)
    else:
        out.append(ch)


def _scrub_multiline_tracked(text: str, page_start: int, page_end: int) -> tuple[str, int, int]:
    """Stage-1 scrub across full diff while tracking [page_start, page_end) slice bounds."""
    mid: list[str] = []
    stack: list[int] = []
    mid_start: int | None = None
    mid_end: int | None = None
    for idx, ch in enumerate(text):
        if idx == page_start:
            mid_start = len(mid)
        if idx == page_end:
            mid_end = len(mid)
        _step_strip_escape(stack, mid, ch)
    mid_len = len(mid)
    return filter_authored_text_tracked(
        "".join(mid),
        mid_len if mid_start is None else mid_start,
        mid_len if mid_end is None else mid_end,
        allow_newlines=True,
    )


def _track_verbatim_bound(
    pos: int, current: int | None, seg_start: int, seg_end: int, out_len: int
) -> int | None:
    if current is None and seg_start <= pos <= seg_end:
        return out_len + (pos - seg_start)
    return current


def _track_replaced_bound(
    pos: int,
    current: int | None,
    seg_start: int,
    seg_end: int,
    rep_start: int,
    rep_end: int,
    *,
    is_end: bool,
) -> int | None:
    if current is not None or not (seg_start <= pos <= seg_end):
        return current
    if is_end:
        return rep_start if pos == seg_start else rep_end
    return rep_start if pos < seg_end else rep_end


def _apply_redact_rule_tracked(
    text: str,
    lo: int,
    hi: int,
    pattern: re.Pattern[str],
    repl_fn: Callable[[re.Match[str]], str],
) -> tuple[str, int, int]:
    out: list[str] = []
    out_len = 0
    last = 0
    new_lo: int | None = None
    new_hi: int | None = None
    for match in pattern.finditer(text):
        m_start, m_end = match.span()
        if m_start > last:
            new_lo = _track_verbatim_bound(lo, new_lo, last, m_start, out_len)
            new_hi = _track_verbatim_bound(hi, new_hi, last, m_start, out_len)
            out.append(text[last:m_start])
            out_len += m_start - last
        rep = repl_fn(match)
        rep_start = out_len
        out.append(rep)
        out_len += len(rep)
        new_lo = _track_replaced_bound(lo, new_lo, m_start, m_end, rep_start, out_len, is_end=False)
        new_hi = _track_replaced_bound(hi, new_hi, m_start, m_end, rep_start, out_len, is_end=True)
        last = m_end
    if last < len(text):
        new_lo = _track_verbatim_bound(lo, new_lo, last, len(text), out_len)
        new_hi = _track_verbatim_bound(hi, new_hi, last, len(text), out_len)
        out.append(text[last:])
        out_len += len(text) - last
    resolved_lo = out_len if new_lo is None else new_lo
    resolved_hi = out_len if new_hi is None else new_hi
    return "".join(out), resolved_lo, max(resolved_lo, resolved_hi)


def _sanitize_artifact_page_text(pages: Sequence[bytes], cursor: int) -> str:
    """Apply Stage-1 + Stage-2 sanitization across page boundaries for pages[cursor]."""
    prefix_text = b"".join(pages[:cursor]).decode(_UTF8, errors="replace")
    current_text = pages[cursor].decode(_UTF8, errors="replace")
    suffix_text = b"".join(pages[cursor + 1 :]).decode(_UTF8, errors="replace")
    full_text = prefix_text + current_text + suffix_text
    page_start = len(prefix_text)
    page_end = page_start + len(current_text)
    scrubbed, lo, hi = _scrub_multiline_tracked(full_text, page_start, page_end)
    current = scrubbed
    for pattern, repl_fn in _REDACT_RULES:
        current, lo, hi = _apply_redact_rule_tracked(current, lo, hi, pattern, repl_fn)
    return sanitise_authored_text(current[lo:hi], allow_newlines=True, replacement="")


class EvidenceCoverageLedger:
    """Thread-safe in-memory ledger tracking fetched inbox.artifact pages per session."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._entries: dict[tuple[str, int, str, int, str], _CoverageEntry] = {}

    def record_page(
        self,
        *,
        session_id: str,
        session_generation: int,
        item_id: str,
        item_revision: int,
        artifact_digest: str,
        page_index: int,
        total_pages: int,
    ) -> None:
        validate_opaque_id(session_id, label="session_id")
        require_strict_int(session_generation, label="session_generation", min_value=0)
        validate_opaque_id(item_id, label="item_id")
        require_strict_int(item_revision, label="item_revision", min_value=1)
        validate_hex_sha256(artifact_digest, label="artifact_digest")
        require_strict_int(
            total_pages, label="total_pages", min_value=1, max_value=MAX_APPROVABLE_PAGES
        )
        require_strict_int(page_index, label="page_index", min_value=0, max_value=total_pages - 1)
        key = (session_id, session_generation, item_id, item_revision, artifact_digest)
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                self._entries[key] = _CoverageEntry(
                    fetched_pages={page_index}, total_pages=total_pages
                )
                return
            if entry.total_pages != total_pages:
                raise WorkflowSchemaError(
                    "EVIDENCE_TOTAL_PAGES_MISMATCH",
                    f"Ledger total_pages mismatch for {item_id}",
                )
            entry.fetched_pages.add(page_index)

    def has_full_coverage(
        self,
        *,
        session_id: str,
        session_generation: int,
        item_id: str,
        item_revision: int,
        artifact_digest: str,
        total_pages: int,
    ) -> bool:
        if type(total_pages) is not int or total_pages < 1 or total_pages > MAX_APPROVABLE_PAGES:
            return False
        key = (session_id, session_generation, item_id, item_revision, artifact_digest)
        with self._lock:
            entry = self._entries.get(key)
            if entry is None or entry.total_pages != total_pages:
                return False
            return len(entry.fetched_pages) == total_pages and entry.fetched_pages == set(
                range(total_pages)
            )

    def viewed_pages(
        self,
        *,
        session_id: str,
        session_generation: int,
        item_id: str,
        item_revision: int,
        artifact_digest: str,
    ) -> frozenset[int]:
        key = (session_id, session_generation, item_id, item_revision, artifact_digest)
        with self._lock:
            entry = self._entries.get(key)
            return frozenset(entry.fetched_pages) if entry is not None else frozenset()

    def evict_item(self, item_id: str) -> None:
        with self._lock:
            stale = [key for key in self._entries if key[2] == item_id]
            for key in stale:
                del self._entries[key]

    def evict_session(
        self, session_id: str, session_generation: int | None = None
    ) -> None:
        with self._lock:
            stale = [
                key
                for key in self._entries
                if key[0] == session_id
                and (session_generation is None or key[1] == session_generation)
            ]
            for key in stale:
                del self._entries[key]

    def evict_all(self) -> None:
        with self._lock:
            self._entries.clear()


class _RejectedAuditLimiter:
    """Bounded per-(session, item, reason) and per-session rate limiter for rejected audits."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[tuple[str, str, str], list[int]] = {}
        self._session_hits: dict[str, list[int]] = {}

    def _prune_table(self, table: dict[Any, list[int]], cutoff: int) -> None:
        if len(table) < _REJECT_AUDIT_MAX_KEYS:
            return
        expired = [k for k, vals in table.items() if not any(ts > cutoff for ts in vals)]
        for k in expired:
            del table[k]

    def allow(self, key: tuple[str, str, str], now_us: int) -> bool:
        session_key = key[0]
        cutoff = now_us - _REJECT_AUDIT_WINDOW_US
        with self._lock:
            self._prune_table(self._hits, cutoff)
            self._prune_table(self._session_hits, cutoff)
            if (key not in self._hits and len(self._hits) >= _REJECT_AUDIT_MAX_KEYS) or (
                session_key not in self._session_hits
                and len(self._session_hits) >= _REJECT_AUDIT_MAX_KEYS
            ):
                return False
            sess_timestamps = [ts for ts in self._session_hits.get(session_key, []) if ts > cutoff]
            if len(sess_timestamps) >= _REJECT_AUDIT_MAX_PER_SESSION:
                self._session_hits[session_key] = sess_timestamps
                return False
            timestamps = [ts for ts in self._hits.get(key, []) if ts > cutoff]
            if len(timestamps) >= _REJECT_AUDIT_MAX_PER_WINDOW:
                self._hits[key] = timestamps
                return False
            sess_timestamps.append(now_us)
            timestamps.append(now_us)
            self._session_hits[session_key] = sess_timestamps
            self._hits[key] = timestamps
            return True


def _require_operator_actor(actor: Principal) -> None:
    if (
        not isinstance(actor, Principal)
        or actor.role != Role.OPERATOR
        or actor.channel not in _ALLOWED_OPERATOR_CHANNELS
    ):
        raise InboxResolveError(ERR_UNAUTHORIZED, "Operator role on allowed channel required")
    validate_opaque_id(actor.identifier, label="actor.identifier")


def _safe_parse_json_object(raw: object) -> dict[str, Any] | None:
    if type(raw) is not str:
        return None
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _safe_parse_json_list(raw: object) -> list[Any] | None:
    if type(raw) is not str:
        return None
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None
    return parsed if isinstance(parsed, list) else None


def _extract_action_ids(actions_json: str) -> tuple[str, ...]:
    parsed = _safe_parse_json_list(actions_json)
    if parsed is None:
        return ()
    result: list[str] = []
    for entry in parsed:
        if isinstance(entry, Mapping) and type(entry.get("action_id")) is str:
            result.append(str(entry["action_id"]))
    return tuple(result)


def _compute_row_pin_v2(
    row: Mapping[str, Any],
    content_digest: str,
    evidence_obj: Mapping[str, Any],
    *,
    spec_digest: object = None,
    workflow_plan_digest: object = None,
) -> str:
    action_ids = list(_extract_action_ids(str(row["actions_json"])))
    resolved_spec = row.get("run_spec_digest") if spec_digest is None else spec_digest
    resolved_plan = (
        row.get("run_workflow_plan_digest")
        if workflow_plan_digest is None
        else workflow_plan_digest
    )
    return compute_review_pin_v2_sha256(
        {
            "actions": action_ids,
            "content_digest": content_digest,
            "diff_digest": row["diff_digest"],
            "expected_artifact_digest": row["expected_artifact_digest"],
            "expected_base_commit_sha": row["expected_base_commit_sha"],
            "expected_commit_sha": row["expected_commit_sha"],
            "expected_lane_seq": row["expected_lane_seq"],
            "expected_repo_id": row["expected_repo_id"],
            "expected_tree_oid": row["expected_tree_oid"],
            "item_id": row["item_id"],
            "item_revision": row["item_revision"],
            "lane_key": row["lane_key"],
            "run_id": row["workflow_run_id"],
            "spec_digest": resolved_spec,
            "step_id": row["step_id"],
            "target_addr": row["target_addr"],
            "target_incarnation_id": row["target_incarnation_id"],
            "total_pages": evidence_obj.get("total_pages"),
            "workflow_plan_digest": resolved_plan,
        }
    )


def _decision_row_has_pins(row: Mapping[str, Any]) -> bool:
    return any(row.get(col) is not None for col in _PIN_COLUMNS)


def _derive_row_gate_kind(
    row: Mapping[str, Any],
    *,
    schema_mode: Literal["wave1c", "wave1b"],
) -> str | None:
    """Derive gate_kind from step-one item row alone (zero workflow_runs reads)."""
    if schema_mode == "wave1b":
        if (
            str(row.get("kind")) == "human_gate_async"
            and str(row.get("source_kind")) == _HOST_WORKFLOW_ENGINE
            and int(row.get("lane_paused", 0)) == 1
        ):
            return "code_review"
        return None
    raw_kind = row.get("gate_kind")
    if type(raw_kind) is not str or raw_kind not in VALID_GATE_KINDS:
        return None
    return raw_kind


def read_item_step_one(
    conn: sqlite3.Connection,
    item_id: str,
    *,
    schema_mode: Literal["wave1c", "wave1b"] = "wave1c",
) -> dict[str, Any] | None:
    """Step-one item-only read omitting actions_json and joining zero other tables."""
    sql = (
        _SQL_SELECT_ITEM_STEP_ONE_WAVE1C
        if schema_mode == "wave1c"
        else _SQL_SELECT_ITEM_STEP_ONE_WAVE1B
    )
    row = conn.execute(sql, (item_id,)).fetchone()
    return dict(row) if row is not None else None


def _validate_stored_pin_inputs(row: Mapping[str, Any]) -> bool:
    repo_id = row.get("expected_repo_id")
    if type(repo_id) is not str or REPO_ID_RE.fullmatch(repo_id) is None:
        return False
    for col in ("expected_base_commit_sha", "expected_commit_sha", "expected_tree_oid"):
        val = row.get(col)
        if type(val) is not str:
            return False
        try:
            validate_git_oid(val, label=col)
        except WorkspaceProbeError:
            return False
    for col in ("diff_digest", "expected_artifact_digest"):
        val = row.get(col)
        if type(val) is not str:
            return False
        try:
            validate_hex_sha256(val, label=col)
        except WorkflowSchemaError:
            return False
    seq = row.get(_COL_EXPECTED_LANE_SEQ)
    return type(seq) is int and seq >= 1


def _anomaly_classification(
    reason: str,
    *,
    recomputed_content: str | None = None,
    recomputed_pin_v2: str | None = None,
    spec_digest: Any = None,
    plan_digest: Any = None,
    evidence_obj: dict[str, Any] | None = None,
    actions_list: list[Any] | None = None,
) -> PinClassification:
    return PinClassification(
        pin_state="anomaly",
        anomaly_reason=reason,
        recomputed_content_digest=recomputed_content,
        recomputed_pin_v2=recomputed_pin_v2,
        spec_digest=str(spec_digest) if type(spec_digest) is str else None,
        workflow_plan_digest=str(plan_digest) if type(plan_digest) is str else None,
        evidence_obj=evidence_obj,
        actions_list=actions_list,
    )


def classify_pin_state(
    conn: sqlite3.Connection,
    item_row: Mapping[str, Any],
) -> PinClassification:
    """Shared pin_state(conn, item_row) classifier for open code_review rows (ruling 6.4).

    Reads actions_json ONLY as opaque bytes for stored digest recomputation, and reads
    workflow_runs (run_id, workflow_id, workflow_plan_digest) + spec_digest (NEVER status).
    """
    item_id = str(item_row[_COL_ITEM_ID])
    act_row = conn.execute(_SQL_SELECT_ACTIONS_JSON, (item_id,)).fetchone()
    if act_row is None or type(act_row["actions_json"]) is not str:
        return _anomaly_classification("malformed_item_metadata")
    actions_json = str(act_row["actions_json"])
    parsed_actions = _safe_parse_json_list(actions_json)
    parsed_evidence = _safe_parse_json_object(item_row.get("evidence_json"))
    recomputed_content = compute_content_digest(
        str(item_row["title"]),
        str(item_row["summary_md"]),
        str(item_row["evidence_json"]),
        actions_json,
    )
    if parsed_evidence is None or parsed_actions is None:
        return _anomaly_classification(
            "malformed_item_metadata",
            recomputed_content=recomputed_content,
            evidence_obj=parsed_evidence,
            actions_list=parsed_actions,
        )
    if bool(parsed_evidence.get("pin_anomaly", False)):
        return _anomaly_classification(
            "review_pin_mismatch",
            recomputed_content=recomputed_content,
            evidence_obj=parsed_evidence,
            actions_list=parsed_actions,
        )
    run_id = item_row.get("workflow_run_id")
    run_row = (
        conn.execute(
            """
            SELECT r.run_id, r.workflow_id, r.workflow_plan_digest, s.spec_digest
              FROM workflow_runs r
              LEFT JOIN workflow_spec_snapshots s
                ON s.workflow_plan_digest = r.workflow_plan_digest
             WHERE r.run_id = ?
            """,
            (run_id,),
        ).fetchone()
        if type(run_id) is str
        else None
    )
    if run_row is None:
        return _anomaly_classification(
            "workflow_run_missing",
            recomputed_content=recomputed_content,
            evidence_obj=parsed_evidence,
            actions_list=parsed_actions,
        )
    return _classify_pin_v2_against_run(
        item_row,
        actions_json=actions_json,
        recomputed_content=recomputed_content,
        parsed_evidence=parsed_evidence,
        parsed_actions=parsed_actions,
        spec_digest=run_row["spec_digest"],
        plan_digest=run_row["workflow_plan_digest"],
    )


def _json_value_has_forbidden_text(value: Any, *, depth: int = 0) -> bool:
    """Return True if any string key or value in parsed JSON violates the Unicode policy."""
    if depth >= _MAX_EVIDENCE_SANITIZE_DEPTH:
        return True
    if type(value) is str:
        return has_forbidden_text(value, allow_newlines=True)
    if isinstance(value, Mapping):
        return any(
            (type(k) is str and has_forbidden_text(k, allow_newlines=False))
            or _json_value_has_forbidden_text(v, depth=depth + 1)
            for k, v in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(_json_value_has_forbidden_text(elem, depth=depth + 1) for elem in value)
    return False


def _stored_row_has_forbidden_text(
    row: Mapping[str, Any], parsed_evidence: Any, parsed_actions: Any
) -> bool:
    """Detect forbidden invisible/control/joiner chars in stored open approval row fields."""
    return (
        has_forbidden_text(str(row["title"]), allow_newlines=False)
        or has_forbidden_text(str(row["summary_md"]), allow_newlines=True)
        or has_forbidden_text(str(row.get("source_label", "")), allow_newlines=False)
        or _json_value_has_forbidden_text(parsed_evidence)
        or _json_value_has_forbidden_text(parsed_actions)
    )


def _classify_pin_v2_against_run(
    item_row: Mapping[str, Any],
    *,
    actions_json: str,
    recomputed_content: str,
    parsed_evidence: dict[str, Any],
    parsed_actions: list[Any],
    spec_digest: Any,
    plan_digest: Any,
) -> PinClassification:
    if not _validate_stored_pin_inputs(item_row) or _stored_row_has_forbidden_text(
        item_row, parsed_evidence, parsed_actions
    ):
        return _anomaly_classification(
            "malformed_pin_input",
            recomputed_content=recomputed_content,
            spec_digest=spec_digest,
            plan_digest=plan_digest,
            evidence_obj=parsed_evidence,
            actions_list=parsed_actions,
        )
    if not _safe_str_equal(recomputed_content, item_row.get("content_digest")):
        return _anomaly_classification(
            "review_pin_mismatch",
            recomputed_content=recomputed_content,
            spec_digest=spec_digest,
            plan_digest=plan_digest,
            evidence_obj=parsed_evidence,
            actions_list=parsed_actions,
        )
    row_with_actions = {**dict(item_row), "actions_json": actions_json}
    try:
        recomputed_pin_v2 = _compute_row_pin_v2(
            row_with_actions,
            recomputed_content,
            parsed_evidence,
            spec_digest=spec_digest,
            workflow_plan_digest=plan_digest,
        )
    except (WorkflowSchemaError, KeyError, TypeError):
        return _anomaly_classification(
            "malformed_pin_input",
            recomputed_content=recomputed_content,
            spec_digest=spec_digest,
            plan_digest=plan_digest,
            evidence_obj=parsed_evidence,
            actions_list=parsed_actions,
        )
    if not _safe_str_equal(recomputed_pin_v2, item_row.get("review_pin_v2_sha256")):
        return _anomaly_classification(
            "review_pin_mismatch",
            recomputed_content=recomputed_content,
            recomputed_pin_v2=recomputed_pin_v2,
            spec_digest=spec_digest,
            plan_digest=plan_digest,
            evidence_obj=parsed_evidence,
            actions_list=parsed_actions,
        )
    return PinClassification(
        pin_state="normal",
        anomaly_reason=None,
        recomputed_content_digest=recomputed_content,
        recomputed_pin_v2=recomputed_pin_v2,
        spec_digest=str(spec_digest) if type(spec_digest) is str else None,
        workflow_plan_digest=str(plan_digest) if type(plan_digest) is str else None,
        evidence_obj=parsed_evidence,
        actions_list=parsed_actions,
    )


def _is_gate_row(row: Mapping[str, Any]) -> bool:
    return (
        str(row.get("kind")) == "human_gate_async"
        or bool(row.get("lane_paused"))
        or row.get("gate_kind") is not None
        or row.get("audience_role") is not None
    )


def _row_is_authorized_for_actor(
    conn: sqlite3.Connection,
    row: Mapping[str, Any],
    actor: Principal,
    *,
    schema_mode: Literal["wave1c", "wave1b"],
) -> bool:
    """Enforce item-level audience authority fail-closed on both Wave 1C and Wave 1B."""
    if schema_mode == "wave1c":
        if _is_gate_row(row):
            return principal_holds_audience(actor, row.get("audience_role"))
        return principal_holds_audience(actor, "operator_only")
    if not principal_holds_audience(actor, "operator_only"):
        return False
    aw_ref = row.get("awakeable_ref")
    if aw_ref is None:
        return not _is_gate_row(row)
    if type(aw_ref) is not str:
        return False
    aw_row = conn.execute(
        "SELECT allowed_resolver_role FROM workflow_awakeables WHERE token_hash = ?",
        (aw_ref,),
    ).fetchone()
    if aw_row is None:
        return False
    return principal_holds_audience(
        actor, map_allowed_resolver_role(aw_row.get("allowed_resolver_role"))
    )


def _load_origin_bound_anomaly_gate_step(
    conn: sqlite3.Connection,
    item_row: Mapping[str, Any],
    *,
    schema_mode: Literal["wave1c", "wave1b"],
) -> tuple[str, str] | None:
    """Resolve (run_id, step_id) strictly via origin-bound live workflow_awakeables on Wave 1C."""
    if schema_mode != "wave1c":
        return None
    aw_ref = item_row.get("awakeable_ref")
    item_id = item_row.get("item_id")
    if type(aw_ref) is not str or type(item_id) is not str:
        return None
    aw = conn.execute(
        """
        SELECT run_id, step_id, item_id, allowed_resolver_role,
               consumed_at_us, invalidated_at_us
          FROM workflow_awakeables
         WHERE token_hash = ?
        """,
        (aw_ref,),
    ).fetchone()
    if (
        aw is None
        or not _safe_str_equal(aw.get("item_id"), item_id)
        or aw["consumed_at_us"] is not None
        or aw["invalidated_at_us"] is not None
        or map_allowed_resolver_role(aw.get("allowed_resolver_role")) != "operator_only"
    ):
        return None
    run_id = aw.get("run_id")
    step_id = aw.get("step_id")
    if type(run_id) is not str or type(step_id) is not str or _STEP_ID_RE.fullmatch(step_id) is None:
        return None
    return run_id, step_id


def derive_anomaly_actions(
    conn: sqlite3.Connection,
    item_row: Mapping[str, Any],
    *,
    workflow_plan_digest: str | None = None,
    schema_mode: Literal["wave1c", "wave1b"] = "wave1c",
) -> list[dict[str, Any]]:
    """Derive anomaly leaf actions[] strictly from the origin-bound awakeable's pinned plan & step."""
    del workflow_plan_digest  # Always derived from origin-bound aw.run_id, never tampered item_row.
    origin = _load_origin_bound_anomaly_gate_step(conn, item_row, schema_mode=schema_mode)
    if origin is None:
        return []
    run_id, step_id = origin
    run_row = conn.execute(
        """
        SELECT workflow_id, spec_digest, workflow_plan_digest, route_kind,
               semantics_version, autonomy
          FROM workflow_runs
         WHERE run_id = ?
        """,
        (run_id,),
    ).fetchone()
    if run_row is None:
        return []
    step_row = conn.execute(
        "SELECT state_name FROM workflow_steps WHERE run_id = ? AND step_id = ?",
        (run_id, step_id),
    ).fetchone()
    if step_row is None or type(step_row["state_name"]) is not str:
        return []
    snap = conn.execute(
        "SELECT plan_json FROM workflow_spec_snapshots WHERE workflow_plan_digest = ?",
        (str(run_row["workflow_plan_digest"]),),
    ).fetchone()
    if snap is None or type(snap["plan_json"]) is not str:
        return []
    try:
        lock = require_snapshot_integrity(
            str(snap["plan_json"]),
            expected_plan_digest=str(run_row["workflow_plan_digest"]),
            expected_spec_digest=str(run_row["spec_digest"]),
            expected_workflow_id=str(run_row["workflow_id"]),
            expected_route_kind=str(run_row["route_kind"]),
            expected_semantics_version=str(run_row["semantics_version"]),
            expected_autonomy=str(run_row["autonomy"]),
        )
    except WorkflowError:
        return []
    plan_body = lock.get("plan_body")
    if not isinstance(plan_body, Mapping):
        return []
    return _derive_reject_action_from_plan_body(plan_body, str(step_row["state_name"]))


def _derive_reject_action_from_plan_body(
    plan_body: Mapping[str, Any],
    state_name: str,
) -> list[dict[str, Any]]:
    states = {str(s.get("name")): s for s in plan_body.get("states", ()) if isinstance(s, Mapping)}
    state_dict = states.get(state_name)
    if (
        state_dict is None
        or str(state_dict.get("shape")) != "human_gate_async"
        or "reject" not in state_dict.get("actions", ())
    ):
        return []
    for tr in plan_body.get("transitions", ()):
        if (
            isinstance(tr, Mapping)
            and str(tr.get("src")) == state_name
            and str(tr.get("when")) == "gate_reject"
        ):
            dst_state = states.get(str(tr.get("dst")))
            if (
                dst_state is not None
                and bool(dst_state.get("terminal"))
                and str(dst_state.get("action")) == "terminal_reject"
            ):
                return [{"action_id": "reject", "kind": "reject", "label": None}]
    return []


def _project_sanitized_presentation(row: Mapping[str, Any]) -> tuple[str, str, str]:
    title = _redact_sensitive_text(_scrub_single_line_text(str(row["title"])))
    summary_md = _redact_sensitive_text(_scrub_multiline_text(str(row["summary_md"])))
    source_label = _redact_sensitive_text(_scrub_single_line_text(str(row["source_label"])))
    return title, summary_md, source_label


def _project_closed_code_review_row(
    row: Mapping[str, Any],
    *,
    wire_status: str,
    gate_kind: str,
) -> dict[str, Any]:
    title, summary_md, source_label = _project_sanitized_presentation(row)
    return {
        "item_id": str(row["item_id"]),
        "item_revision": int(row["item_revision"]),
        "status": wire_status,
        "db_status": str(row["status"]),
        "gate_kind": gate_kind,
        "pin_state": "closed",
        "kind": str(row["kind"]),
        "severity": str(row["severity"]),
        "priority_rank": int(row["priority_rank"]),
        "owner_scope": str(row["owner_scope"]),
        "source_kind": str(row["source_kind"]),
        "source_id": str(row["source_id"]),
        "source_label": source_label,
        "lane_paused": bool(row["lane_paused"]),
        "title": title,
        "summary_md": summary_md,
        "actions": [],
        "content_digest": str(row["content_digest"]),
        "pin_verified": False,
        "pin_anomaly": False,
        "anomaly_reason": None,
        "review_ready": False,
        "snooze_until_us": row["snooze_until_us"],
        "created_at_us": int(row["created_at_us"]),
        "updated_at_us": int(row["updated_at_us"]),
    }


def _project_anomaly_code_review_row(
    conn: sqlite3.Connection,
    row: Mapping[str, Any],
    cls: PinClassification,
    *,
    wire_status: str,
    schema_mode: Literal["wave1c", "wave1b"] = "wave1c",
) -> dict[str, Any]:
    title, summary_md, source_label = _project_sanitized_presentation(row)
    actions = derive_anomaly_actions(
        conn, row, workflow_plan_digest=cls.workflow_plan_digest, schema_mode=schema_mode
    )
    reason = cls.anomaly_reason or "review_pin_mismatch"
    created_at_us = int(row["created_at_us"])
    updated_at_us = int(row["updated_at_us"])
    projected_digest = compute_projected_anomaly_digest(
        item_id=str(row["item_id"]),
        item_revision=int(row["item_revision"]),
        anomaly_reason=reason,
        title=title,
        summary_md=summary_md,
        severity=str(row["severity"]),
        source_label=source_label,
        created_at_us=created_at_us,
        updated_at_us=updated_at_us,
        actions=actions,
    )
    return {
        "item_id": str(row["item_id"]),
        "item_revision": int(row["item_revision"]),
        "status": wire_status,
        "db_status": str(row["status"]),
        "gate_kind": "code_review",
        "pin_state": "anomaly",
        "kind": str(row["kind"]),
        "severity": str(row["severity"]),
        "priority_rank": int(row["priority_rank"]),
        "owner_scope": str(row["owner_scope"]),
        "source_kind": str(row["source_kind"]),
        "source_id": str(row["source_id"]),
        "source_label": source_label,
        "lane_paused": bool(row["lane_paused"]),
        "title": title,
        "summary_md": summary_md,
        "actions": actions,
        "content_digest": projected_digest,
        "pin_verified": False,
        "pin_anomaly": True,
        "anomaly_reason": reason,
        "review_ready": False,
        "recovery_line": (
            None
            if actions
            else (
                "No dashboard action is available. A gate timeout ends this wait "
                "only while the run is running and its plan can be loaded. "
                "Revoking a run by hand is not available yet."
            )
        ),
        "snooze_until_us": row["snooze_until_us"],
        "created_at_us": created_at_us,
        "updated_at_us": updated_at_us,
    }


def _project_normal_code_review_row(
    row: Mapping[str, Any],
    cls: PinClassification,
    *,
    wire_status: str,
) -> dict[str, Any]:
    title, summary_md, source_label = _project_sanitized_presentation(row)
    evidence_obj = cls.evidence_obj if cls.evidence_obj is not None else {}
    actions_list = cls.actions_list if cls.actions_list is not None else []
    content_too_large = bool(evidence_obj.get("content_too_large", False))
    review_ready = (
        wire_status == "pending"
        and not content_too_large
        and bool(evidence_obj.get("review_ready", True))
    )
    return {
        "item_id": str(row["item_id"]),
        "item_revision": int(row["item_revision"]),
        "status": wire_status,
        "db_status": str(row["status"]),
        "gate_kind": "code_review",
        "pin_state": "normal",
        "kind": str(row["kind"]),
        "severity": str(row["severity"]),
        "priority_rank": int(row["priority_rank"]),
        "owner_scope": str(row["owner_scope"]),
        "source_kind": str(row["source_kind"]),
        "source_id": str(row["source_id"]),
        "source_label": source_label,
        "lane_paused": bool(row["lane_paused"]),
        "workflow_run_id": row["workflow_run_id"],
        "lane_key": row["lane_key"],
        "step_id": row["step_id"],
        "spec_digest": cls.spec_digest,
        "workflow_plan_digest": cls.workflow_plan_digest,
        "target_addr": row["target_addr"],
        "target_incarnation_id": row["target_incarnation_id"],
        "title": title,
        "summary_md": summary_md,
        "evidence": _sanitize_evidence_value(evidence_obj),
        "actions": actions_list,
        "content_digest": str(row["content_digest"]),
        "review_pin_v2_sha256": str(row["review_pin_v2_sha256"]),
        "expected_lane_seq": row["expected_lane_seq"],
        "expected_repo_id": row["expected_repo_id"],
        "expected_base_commit_sha": row["expected_base_commit_sha"],
        "expected_commit_sha": row["expected_commit_sha"],
        "expected_tree_oid": row["expected_tree_oid"],
        "diff_digest": row["diff_digest"],
        "expected_artifact_digest": row["expected_artifact_digest"],
        "spool_relpath": row["spool_relpath"],
        "content_too_large": content_too_large,
        "pin_verified": True,
        "pin_anomaly": False,
        "anomaly_reason": None,
        "review_ready": review_ready,
        "snooze_until_us": row["snooze_until_us"],
        "created_at_us": int(row["created_at_us"]),
        "updated_at_us": int(row["updated_at_us"]),
    }


def _project_open_decision_or_advisory_actions(
    conn: sqlite3.Connection,
    row: Mapping[str, Any],
    *,
    gate_kind: str | None,
    parsed_evidence: dict[str, Any] | None,
    evidence_obj: dict[str, Any],
) -> list[Any]:
    if str(row["status"]) != "open":
        return []
    act_row = conn.execute(_SQL_SELECT_ACTIONS_JSON, (str(row["item_id"]),)).fetchone()
    parsed = _safe_parse_json_list(act_row["actions_json"]) if act_row is not None else None
    actions_list: list[Any] = parsed if parsed is not None else []
    if gate_kind == "decision" and (
        parsed_evidence is None
        or _stored_row_has_forbidden_text(row, evidence_obj, actions_list)
    ):
        has_reject = any(
            isinstance(a, Mapping) and a.get("action_id") == "reject" for a in actions_list
        )
        return [{"action_id": "reject", "kind": "reject", "label": None}] if has_reject else []
    if gate_kind is None and _json_value_has_forbidden_text(actions_list):
        return []
    return actions_list


def _project_decision_or_advisory_row(
    conn: sqlite3.Connection,
    row: Mapping[str, Any],
    *,
    wire_status: str,
    gate_kind: str | None,
) -> dict[str, Any] | None:
    if gate_kind == "decision" and _decision_row_has_pins(row):
        return None
    title, summary_md, source_label = _project_sanitized_presentation(row)
    parsed_evidence = _safe_parse_json_object(row.get("evidence_json"))
    evidence_obj = parsed_evidence if parsed_evidence is not None else {}
    actions_list = _project_open_decision_or_advisory_actions(
        conn,
        row,
        gate_kind=gate_kind,
        parsed_evidence=parsed_evidence,
        evidence_obj=evidence_obj,
    )
    return {
        "item_id": str(row["item_id"]),
        "item_revision": int(row["item_revision"]),
        "status": wire_status,
        "db_status": str(row["status"]),
        "gate_kind": gate_kind,
        "kind": str(row["kind"]),
        "severity": str(row["severity"]),
        "priority_rank": int(row["priority_rank"]),
        "owner_scope": str(row["owner_scope"]),
        "source_kind": str(row["source_kind"]),
        "source_id": str(row["source_id"]),
        "source_label": source_label,
        "lane_paused": bool(row["lane_paused"]),
        "workflow_run_id": row["workflow_run_id"],
        "lane_key": row["lane_key"],
        "step_id": row["step_id"],
        "expected_lane_seq": row["expected_lane_seq"],
        "title": title,
        "summary_md": summary_md,
        "evidence": _sanitize_evidence_value(evidence_obj),
        "actions": actions_list,
        "content_digest": str(row["content_digest"]),
        "snooze_until_us": row["snooze_until_us"],
        "created_at_us": int(row["created_at_us"]),
        "updated_at_us": int(row["updated_at_us"]),
    }


def _inbox_row_out_of_range_time_field(
    conn: sqlite3.Connection,
    row: Mapping[str, Any],
) -> str | None:
    for field in ("created_at_us", "updated_at_us"):
        if not is_valid_host_time_us(row.get(field)):
            return field
    snooze = row.get("snooze_until_us")
    if snooze is not None and not is_valid_host_time_us(snooze):
        return "snooze_until_us"
    if str(row.get("kind")) == "human_gate_async":
        awk_ref = row.get("awakeable_ref")
        if type(awk_ref) is str and awk_ref:
            awk = conn.execute(
                "SELECT expires_at_us FROM workflow_awakeables WHERE token_hash = ?",
                (awk_ref,),
            ).fetchone()
            if awk is not None and not is_valid_host_time_us(awk["expires_at_us"]):
                return "awakeable.expires_at_us"
    return None


def _host_time_us_limit_message(field: str) -> str:
    return f"{field} must be <= {MAX_HOST_TIME_US} ({HOST_TIME_US_LIMIT_LABEL})"


def project_inbox_row_in_conn(
    conn: sqlite3.Connection,
    row: Mapping[str, Any],
    *,
    schema_mode: Literal["wave1c", "wave1b"] = "wave1c",
) -> dict[str, Any] | None:
    """Project a step-one inbox row into its canonical 3-branch DTO, or None if unprojectable."""
    raw_status = row.get("status")
    if type(raw_status) is not str or raw_status not in VALID_DB_INBOX_STATUSES:
        return None
    wire_status = db_status_to_wire(raw_status)
    gate_kind = _derive_row_gate_kind(row, schema_mode=schema_mode)
    if str(row.get("kind")) == "human_gate_async" and gate_kind is None:
        return None
    if _inbox_row_out_of_range_time_field(conn, row) is not None:
        return None
    if gate_kind == "code_review":
        if raw_status in CLOSED_DB_INBOX_STATUSES:
            return _project_closed_code_review_row(
                row, wire_status=wire_status, gate_kind="code_review"
            )
        cls = classify_pin_state(conn, row)
        if cls.pin_state == "anomaly":
            return _project_anomaly_code_review_row(
                conn, row, cls, wire_status=wire_status, schema_mode=schema_mode
            )
        return _project_normal_code_review_row(row, cls, wire_status=wire_status)
    return _project_decision_or_advisory_row(
        conn, row, wire_status=wire_status, gate_kind=gate_kind
    )


def _close_fds(*fds: int) -> None:
    for fd in fds:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _close_spool_precheck(precheck: _SpoolPrecheck | None) -> None:
    if precheck is None:
        return
    _close_fds(precheck.item_fd, precheck.gates_fd)


def _validate_gate_post_spool(spool: SpoolPinRecord) -> bool:
    if type(spool.diff_size_bytes) is not int or spool.diff_size_bytes <= 0:
        raise GatePostError(ERR_EMPTY_DIFF_NO_CHANGES, "Spool diff_size_bytes must be > 0")
    if spool.diff_size_bytes > MAX_PROBE_DIFF_BYTES:
        raise GatePostError("PROBE_DIFF_TOO_LARGE", "Spool diff_size_bytes exceeds 4 MiB cap")
    if type(spool.total_pages) is not int or spool.total_pages < 1:
        raise GatePostError(ERR_EMPTY_DIFF_NO_CHANGES, "Spool total_pages must be >= 1")
    expected_too_large = (
        spool.diff_size_bytes > MAX_DASHBOARD_ARTIFACT_BYTES
        or spool.total_pages > MAX_APPROVABLE_PAGES
    )
    if spool.diff_too_large_for_dashboard is not expected_too_large:
        raise GatePostError(
            "SPOOL_DASHBOARD_SIZE_FLAG_MISMATCH",
            "Spool diff_too_large_for_dashboard disagrees with diff size or page count",
        )
    return expected_too_large


def _validate_gate_post_text_and_actions(req: GatePostRequest) -> None:
    if (
        not req.actions
        or len(set(req.actions)) != len(req.actions)
        or not set(req.actions).issubset(WAVE1_HOST_GATE_ACTIONS)
    ):
        raise GatePostError(
            "INVALID_GATE_ACTIONS", "Actions must be non-empty unique Wave 1 subset"
        )
    check_no_control_or_bidi(req.title, label="title", allow_newlines=False)
    check_no_control_or_bidi(req.summary_md, label="summary_md", allow_newlines=True)
    if (
        len(req.title.encode(_UTF8)) > MAX_TITLE_BYTES
        or len(req.summary_md.encode(_UTF8)) > MAX_SUMMARY_BYTES
    ):
        raise GatePostError("GATE_TEXT_EXCEEDS_BOUND", "Gate title or summary exceeds byte bound")
    if "pin_anomaly" in req.evidence:
        raise GatePostError("INVALID_GATE_EVIDENCE", "Caller evidence may not set pin_anomaly")


def _validate_gate_post_meta(req: GatePostRequest, now_us: int) -> None:
    require_host_time_us(now_us, label="now_us", min_value=0)
    require_strict_int(req.expected_lane_seq, label="expected_lane_seq", min_value=1)
    require_host_time_us(req.gate_ttl_us, label="gate_ttl_us", min_value=1)
    require_host_time_us(now_us + req.gate_ttl_us, label="expires_at_us", min_value=1)
    require_strict_int(req.priority_rank, label="priority_rank", min_value=0, max_value=100)
    require_strict_int(req.replacement_seq, label="replacement_seq", min_value=0)
    if (req.replacement_seq == 0) != (req.supersedes_item_id is None):
        raise GatePostError(
            "INVALID_REPLACEMENT_CHAIN",
            "replacement_seq > 0 requires supersedes_item_id and replacement_seq == 0 requires None",
        )
    if req.gate_kind not in VALID_GATE_KINDS:
        raise GatePostError("INVALID_GATE_KIND", f"Unsupported gate_kind: {req.gate_kind!r}")
    if map_allowed_resolver_role(req.allowed_resolver_role) is None:
        raise GatePostError(
            "INVALID_RESOLVER_ROLE",
            f"Unsupported allowed_resolver_role: {req.allowed_resolver_role!r}",
        )
    try:
        validate_gate_item_id(req.item_id)
    except WorkspaceProbeError as exc:
        raise GatePostError("INVALID_GATE_ITEM_ID", str(exc)) from exc
    if req.on_timeout not in _VALID_ON_TIMEOUT:
        raise GatePostError("INVALID_ON_TIMEOUT", f"Unsupported on_timeout: {req.on_timeout!r}")
    if req.severity not in _VALID_SEVERITIES:
        raise GatePostError("INVALID_SEVERITY", f"Unsupported severity: {req.severity!r}")


def _build_code_review_gate_evidence(req: GatePostRequest) -> tuple[bool, tuple[str, ...], str]:
    spool = req.spool
    if spool is None:
        raise GatePostError("CODE_REVIEW_REQUIRES_SPOOL", "code_review gate requires spool")
    content_too_large = _validate_gate_post_spool(spool)
    effective_actions = tuple(
        action
        for action in req.actions
        if not (content_too_large and action in APPROVING_GATE_ACTIONS)
    )
    if not effective_actions:
        raise GatePostError(
            ERR_CONTENT_TOO_LARGE_NO_ACTIONS,
            "Oversized gate has zero non-approving actions remaining",
        )
    expected_relpath = _canonical_spool_relpath(req.item_id)
    if not _safe_str_equal(spool.spool_relpath, expected_relpath):
        raise GatePostError(
            _ERR_SPOOL_RELPATH_MISMATCH,
            "Spool spool_relpath does not match canonical gates/<item_id>",
        )
    evidence_with_spool = {
        **dict(req.evidence),
        "content_too_large": content_too_large,
        "diff_digest": spool.diff_digest,
        "diff_size_bytes": spool.diff_size_bytes,
        "review_ready": not content_too_large,
        "spool_relpath": spool.spool_relpath,
        "total_pages": spool.total_pages,
    }
    evidence_json = canonical_json_str(evidence_with_spool)
    if len(evidence_json.encode(_UTF8)) > MAX_EVIDENCE_BYTES:
        raise GatePostError("GATE_EVIDENCE_EXCEEDS_BOUND", "Gate evidence exceeds 32 KiB bound")
    return content_too_large, effective_actions, evidence_json


def _validate_gate_post_request(req: GatePostRequest, now_us: int) -> tuple[bool, tuple[str, ...], str]:
    _validate_gate_post_meta(req, now_us)
    _validate_gate_post_text_and_actions(req)
    if req.gate_kind == "decision":
        if req.spool is not None:
            raise GatePostError("DECISION_GATE_FORBIDS_SPOOL", "decision gate must not carry spool")
        evidence_json = canonical_json_str({**dict(req.evidence), "review_ready": True})
        if len(evidence_json.encode(_UTF8)) > MAX_EVIDENCE_BYTES:
            raise GatePostError("GATE_EVIDENCE_EXCEEDS_BOUND", "Gate evidence exceeds 32 KiB bound")
        return False, req.actions, evidence_json
    return _build_code_review_gate_evidence(req)


def _validate_list_cursor(
    cursor: tuple[int, int, str] | None,
) -> tuple[int, int, str] | None:
    if cursor is None:
        return None
    if not isinstance(cursor, tuple) or len(cursor) != 3:
        raise WorkflowSchemaError(
            "INVALID_LIST_CURSOR",
            "cursor must be a 3-tuple (priority_rank, lane_seq, item_id)",
        )
    c_prio, c_seq, c_id = cursor
    require_strict_int(c_prio, label="cursor.priority_rank", min_value=0, max_value=100)
    require_strict_int(c_seq, label="cursor.lane_seq", min_value=0, max_value=MAX_SQLITE_INT64)
    validate_opaque_id(c_id, label="cursor.item_id")
    return (c_prio, c_seq, c_id)


def _build_list_items_query(
    owner_scope: str,
    db_status: str | None,
    parsed_cursor: tuple[int, int, str] | None,
    limit: int,
    *,
    actor: Principal,
    schema_mode: Literal["wave1c", "wave1b"] = "wave1c",
) -> tuple[str, tuple[Any, ...]]:
    """Build list query selecting step-one columns only (NEVER selecting actions_json)."""
    where_clauses = ["owner_scope = ?"]
    params: list[Any] = [owner_scope]
    if schema_mode == "wave1c":
        if principal_holds_audience(actor, "operator_only"):
            where_clauses.append(
                "("
                "(kind != 'human_gate_async' AND lane_paused = 0 "
                "AND gate_kind IS NULL AND audience_role IS NULL) "
                "OR audience_role = ?"
                ")"
            )
            params.append("operator_only")
        else:
            where_clauses.append("1 = 0")
    else:
        if principal_holds_audience(actor, "operator_only"):
            where_clauses.append(
                "("
                "(kind != 'human_gate_async' AND lane_paused = 0 AND awakeable_ref IS NULL) "
                "OR EXISTS ("
                "SELECT 1 FROM workflow_awakeables aw "
                "WHERE aw.token_hash = human_inbox_items.awakeable_ref "
                "AND aw.allowed_resolver_role = 'OPERATOR_ONLY'"
                ")"
                ")"
            )
        else:
            where_clauses.append("1 = 0")
    if db_status is not None:
        where_clauses.append("status = ?")
        params.append(db_status)
    if parsed_cursor is not None:
        c_prio, c_seq, c_id = parsed_cursor
        where_clauses.append(
            """(
                priority_rank < ?
                OR (
                    priority_rank = ?
                    AND (
                        COALESCE(expected_lane_seq, 9223372036854775807) > ?
                        OR (
                            COALESCE(expected_lane_seq, 9223372036854775807) = ?
                            AND item_id > ?
                        )
                    )
                )
            )"""
        )
        params.extend((c_prio, c_prio, c_seq, c_seq, c_id))
    params.append(limit + 1)
    cols = _STEP_ONE_WAVE1C_COLS if schema_mode == "wave1c" else _STEP_ONE_BASE_COLS
    sql = (
        f"SELECT {cols} "
        "  FROM human_inbox_items "
        f" WHERE {' AND '.join(where_clauses)} "
        " ORDER BY priority_rank DESC, "
        "          COALESCE(expected_lane_seq, 9223372036854775807) ASC, "
        "          item_id ASC "
        " LIMIT ?"
    )
    return sql, tuple(params)


def _validate_resolve_command(cmd: InboxResolveCommand) -> None:
    if not isinstance(cmd, InboxResolveCommand):
        raise InboxResolveError("INVALID_RESOLVE_COMMAND", "cmd must be InboxResolveCommand")
    validate_opaque_id(cmd.item_id, label="item_id")
    if type(cmd.owner_scope) is not str or not cmd.owner_scope.strip():
        raise InboxResolveError(ERR_UNAUTHORIZED, _MSG_OWNER_SCOPE_REQUIRED)
    if type(cmd.action_id) is not str or not cmd.action_id:
        raise InboxResolveError(ERR_INVALID_ACTION_FOR_REVISION, "action_id must be non-empty str")
    pins = cmd.pins
    if isinstance(pins, CodeReviewPinAssertion):
        require_strict_int(pins.displayed_item_revision, label="displayed_item_revision", min_value=1)
        require_strict_int(pins.expected_lane_seq, label="expected_lane_seq", min_value=1)
        str_pin_fields = (
            pins.displayed_content_digest,
            pins.expected_repo_id,
            pins.expected_base_commit_sha,
            pins.expected_commit_sha,
            pins.expected_tree_oid,
            pins.expected_artifact_digest,
            pins.review_pin_v2_sha256,
        )
        if any(type(val) is not str for val in str_pin_fields):
            raise InboxResolveError(ERR_TARGET_CHANGED, "Pin assertion fields must be strings")
        return
    if isinstance(pins, DecisionPinAssertion):
        require_strict_int(pins.displayed_item_revision, label="displayed_item_revision", min_value=1)
        require_strict_int(pins.expected_lane_seq, label="expected_lane_seq", min_value=1)
        if type(pins.displayed_content_digest) is not str:
            raise InboxResolveError(ERR_TARGET_CHANGED, "displayed_content_digest must be str")
        return
    if isinstance(pins, AnomalyPinAssertion):
        require_strict_int(pins.displayed_item_revision, label="displayed_item_revision", min_value=1)
        if type(pins.displayed_content_digest) is not str or pins.pin_state != "anomaly":
            raise InboxResolveError(ERR_TARGET_CHANGED, "Invalid anomaly assertion")
        return
    raise InboxResolveError(ERR_TARGET_CHANGED, "Unsupported resolve pin assertion type")


def _build_observed_pins(item: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "observed_artifact_digest": item["expected_artifact_digest"],
        "observed_base_commit_sha": item["expected_base_commit_sha"],
        "observed_commit_sha": item["expected_commit_sha"],
        "observed_diff_digest": item["diff_digest"],
        "observed_lane_seq": item["expected_lane_seq"],
        "observed_repo_id": item["expected_repo_id"],
        "observed_review_pin_v2_sha256": item["review_pin_v2_sha256"],
        "observed_target_addr": item["target_addr"],
        "observed_target_incarnation_id": item["target_incarnation_id"],
        "observed_tree_oid": item["expected_tree_oid"],
    }


@dataclass(frozen=True, slots=True)
class _ClassifiedResolveTarget:
    schema_mode: Literal["wave1c", "wave1b"]
    item: dict[str, Any]
    gate_kind: str
    is_anomaly: bool
    canonical_action: str
    classification: PinClassification | None


def _map_stateless_action(action_id: str, *, is_anomaly: bool) -> str:
    """Stateless fixed-table action-kind check (ruling 6.4 step 3; never reads actions_json)."""
    if action_id in APPROVING_GATE_ACTIONS:
        canonical = "approve"
    elif action_id == "request_changes":
        canonical = "request_changes"
    elif action_id == "reject":
        canonical = "reject"
    else:
        raise _ResolveReject(ERR_INVALID_ACTION_FOR_REVISION, "unknown_action_id")
    if is_anomaly and canonical != "reject":
        raise _ResolveReject(ERR_INVALID_ACTION_FOR_REVISION, "anomaly_accepts_reject_only")
    return canonical


def _check_closed_status_exit(item: Mapping[str, Any]) -> None:
    """Closed-status exit strictly BEFORE pin_state (zero workflow_runs reads)."""
    status = str(item["status"])
    if status == "open":
        return
    if status == "superseded":
        raise _ResolveReject(ERR_STEP_SUPERSEDED, "item_superseded")
    if status == "expired":
        raise _ResolveReject(ERR_AWAKEABLE_EXPIRED, "item_expired")
    raise _ResolveReject(ERR_STALE_ITEM_REVISION, f"item_status_{status}")


def _check_awakeable_rows_1_to_3_in_tx(
    conn: sqlite3.Connection,
    *,
    actor: Principal,
    item: Mapping[str, Any],
    schema_mode: Literal["wave1c", "wave1b"],
    is_anomaly: bool,
    decision_now_us: int,
) -> dict[str, Any]:
    """Ruling 6.7 rows 1-3: origin binding + audience (row 1), state (row 2), expiry (row 3)."""
    awakeable_ref = item.get("awakeable_ref")
    if type(awakeable_ref) is not str or not awakeable_ref:
        raise _ResolveReject(ERR_UNAUTHORIZED, "awakeable_ref_missing")
    awk = conn.execute(
        "SELECT * FROM workflow_awakeables WHERE token_hash = ?",
        (awakeable_ref,),
    ).fetchone()
    if awk is None:
        raise _ResolveReject(ERR_UNAUTHORIZED, "awakeable_missing")
    mapped_audience = map_allowed_resolver_role(awk.get("allowed_resolver_role"))
    if not principal_holds_audience(actor, mapped_audience):
        raise _ResolveReject(ERR_UNAUTHORIZED, "awakeable_audience_denied")
    if schema_mode == "wave1c" and not _safe_str_equal(awk.get("item_id"), item["item_id"]):
        raise _ResolveReject(ERR_UNAUTHORIZED, "awakeable_origin_mismatch")
    if not is_anomaly and (
        not _safe_str_equal(awk.get("run_id"), item.get("workflow_run_id"))
        or not _safe_str_equal(awk.get("lane_key"), item.get("lane_key"))
        or not _safe_str_equal(awk.get("step_id"), item.get("step_id"))
    ):
        raise _ResolveReject(ERR_UNAUTHORIZED, "awakeable_item_coordinate_mismatch")
    if awk["consumed_at_us"] is not None or awk["invalidated_at_us"] is not None:
        raise _ResolveReject(ERR_STEP_SUPERSEDED, "awakeable_inactive_or_invalidated")
    if decision_now_us >= int(awk["expires_at_us"]):
        raise _ResolveReject(ERR_AWAKEABLE_EXPIRED, "ttl_elapsed")
    return dict(awk)


def _check_rows_4_to_5_in_tx(conn: sqlite3.Connection, aw: Mapping[str, Any]) -> None:
    """Ruling 6.7 rows 4-5 for Section 1 pre-spool gating (run exists, run not paused)."""
    run = conn.execute(
        "SELECT status, pause_reasons_json FROM workflow_runs WHERE run_id = ?",
        (str(aw["run_id"]),),
    ).fetchone()
    if run is None:
        raise _ResolveReject(ERR_STEP_SUPERSEDED, "run_missing")
    if str(run["status"]) == "paused" or str(run["pause_reasons_json"]) != _EMPTY_JSON_ARRAY:
        raise _ResolveReject(ERR_RUN_PAUSED, "run_paused")


def _check_resolve_gate_kind_shape(
    item: Mapping[str, Any],
    cmd: InboxResolveCommand,
    *,
    schema_mode: Literal["wave1c", "wave1b"],
) -> str:
    gate_kind = _derive_row_gate_kind(item, schema_mode=schema_mode)
    if gate_kind is None:
        raise _ResolveReject(ERR_UNAUTHORIZED, "not_resolvable_gate")
    if gate_kind == "decision" and _decision_row_has_pins(item):
        raise _ResolveReject(ERR_UNAUTHORIZED, "decision_row_has_pins")
    expected_kind = "decision" if isinstance(cmd.pins, DecisionPinAssertion) else "code_review"
    if gate_kind != expected_kind:
        raise _ResolveReject(ERR_TARGET_CHANGED, "gate_kind_shape_mismatch")
    return gate_kind


def _classify_code_review_tag_in_tx(
    conn: sqlite3.Connection,
    item: Mapping[str, Any],
    cmd: InboxResolveCommand,
) -> tuple[PinClassification, bool]:
    classification = classify_pin_state(conn, item)
    frame_tag = "anomaly" if isinstance(cmd.pins, AnomalyPinAssertion) else "normal"
    if classification.pin_state != frame_tag:
        raise _ResolveReject(ERR_TARGET_CHANGED, "pin_state_tag_mismatch")
    return classification, classification.pin_state == "anomaly"


def _classify_and_authorize_in_tx(
    conn: sqlite3.Connection,
    *,
    actor: Principal,
    cmd: InboxResolveCommand,
) -> _ClassifiedResolveTarget:
    """Execute schema selector -> authority -> gate_kind -> closed exit -> pin_state -> action check."""
    schema_mode = detect_inbox_schema_mode(conn)
    if schema_mode == "invalid":
        raise _ResolveReject(ERR_INTERNAL, "invalid_inbox_schema")
    if schema_mode == "wave1b" and not principal_holds_audience(actor, "operator_only"):
        raise _ResolveReject(ERR_UNAUTHORIZED, "interim_operator_required")

    item = read_item_step_one(conn, cmd.item_id, schema_mode=schema_mode)
    if item is None or not _safe_str_equal(item["owner_scope"], cmd.owner_scope):
        raise _ResolveReject(ERR_UNAUTHORIZED, "item_missing_or_unauthorized")
    if schema_mode == "wave1c" and not principal_holds_audience(actor, item.get("audience_role")):
        raise _ResolveReject(ERR_UNAUTHORIZED, "item_audience_denied")

    gate_kind = _check_resolve_gate_kind_shape(item, cmd, schema_mode=schema_mode)
    _check_closed_status_exit(item)

    classification: PinClassification | None = None
    is_anomaly = False
    if gate_kind == "code_review":
        classification, is_anomaly = _classify_code_review_tag_in_tx(conn, item, cmd)

    canonical_action = _map_stateless_action(cmd.action_id, is_anomaly=is_anomaly)
    if schema_mode == "wave1b" and is_anomaly:
        raise _ResolveReject(ERR_UNAUTHORIZED, "interim_anomaly_reject_refused")

    return _ClassifiedResolveTarget(
        schema_mode=schema_mode,
        item=item,
        gate_kind=gate_kind,
        is_anomaly=is_anomaly,
        canonical_action=canonical_action,
        classification=classification,
    )


def _check_anomaly_click_binding_in_tx(
    conn: sqlite3.Connection,
    target: _ClassifiedResolveTarget,
    cmd: InboxResolveCommand,
    *,
    live_rev: int,
) -> str:
    cls = target.classification
    if cls is None or not isinstance(cmd.pins, AnomalyPinAssertion):
        raise _ResolveReject(ERR_TARGET_CHANGED, "invalid_anomaly_binding")
    item = target.item
    title, summary_md, source_label = _project_sanitized_presentation(item)
    actions = derive_anomaly_actions(
        conn, item, workflow_plan_digest=cls.workflow_plan_digest, schema_mode=target.schema_mode
    )
    reason = cls.anomaly_reason or "review_pin_mismatch"
    projected_digest = compute_projected_anomaly_digest(
        item_id=str(item["item_id"]),
        item_revision=live_rev,
        anomaly_reason=reason,
        title=title,
        summary_md=summary_md,
        severity=str(item["severity"]),
        source_label=source_label,
        created_at_us=int(item["created_at_us"]),
        updated_at_us=int(item["updated_at_us"]),
        actions=actions,
    )
    if cmd.pins.displayed_item_revision != live_rev or not _safe_str_equal(
        cmd.pins.displayed_content_digest, projected_digest
    ):
        raise _ResolveReject(ERR_STALE_ITEM_REVISION, "anomaly_revision_or_digest_mismatch")
    return projected_digest


def _check_decision_click_binding_in_tx(
    conn: sqlite3.Connection,
    item: Mapping[str, Any],
    cmd: InboxResolveCommand,
    *,
    live_rev: int,
) -> str:
    if not isinstance(cmd.pins, DecisionPinAssertion):
        raise _ResolveReject(ERR_TARGET_CHANGED, "invalid_decision_binding")
    act_row = conn.execute(_SQL_SELECT_ACTIONS_JSON, (str(item["item_id"]),)).fetchone()
    if act_row is None or type(act_row["actions_json"]) is not str:
        raise _ResolveReject(ERR_STALE_ITEM_REVISION, "actions_json_missing")
    recomputed_content = compute_content_digest(
        str(item["title"]),
        str(item["summary_md"]),
        str(item["evidence_json"]),
        str(act_row["actions_json"]),
    )
    if (
        cmd.pins.displayed_item_revision != live_rev
        or not _safe_str_equal(recomputed_content, item["content_digest"])
        or not _safe_str_equal(recomputed_content, cmd.pins.displayed_content_digest)
    ):
        raise _ResolveReject(ERR_STALE_ITEM_REVISION, "decision_revision_or_digest_mismatch")
    if (
        item[_COL_EXPECTED_LANE_SEQ] is None
        or int(item[_COL_EXPECTED_LANE_SEQ]) != cmd.pins.expected_lane_seq
    ):
        raise _ResolveReject(ERR_STEP_SUPERSEDED, "decision_lane_seq_mismatch")
    parsed_evidence = _safe_parse_json_object(item.get("evidence_json"))
    parsed_actions = _safe_parse_json_list(str(act_row["actions_json"]))
    if cmd.action_id != "reject" and (
        parsed_evidence is None
        or parsed_actions is None
        or _stored_row_has_forbidden_text(item, parsed_evidence, parsed_actions)
    ):
        raise _ResolveReject(
            ERR_INVALID_ACTION_FOR_REVISION, "decision_forbidden_unicode_reject_only"
        )
    return recomputed_content


def _check_code_review_click_binding_in_tx(
    target: _ClassifiedResolveTarget,
    cmd: InboxResolveCommand,
    *,
    live_rev: int,
) -> str:
    item = target.item
    cls = target.classification
    if (
        cls is None
        or not isinstance(cmd.pins, CodeReviewPinAssertion)
        or cls.recomputed_content_digest is None
    ):
        raise _ResolveReject(ERR_TARGET_CHANGED, "invalid_code_review_binding")
    if (
        cmd.pins.displayed_item_revision != live_rev
        or not _safe_str_equal(cmd.pins.displayed_content_digest, cls.recomputed_content_digest)
    ):
        raise _ResolveReject(ERR_STALE_ITEM_REVISION, "revision_or_content_mismatch")
    if (
        item[_COL_EXPECTED_LANE_SEQ] is None
        or int(item[_COL_EXPECTED_LANE_SEQ]) != cmd.pins.expected_lane_seq
    ):
        raise _ResolveReject(ERR_STEP_SUPERSEDED, "lane_seq_mismatch")
    pin_checks = (
        _safe_str_equal(cmd.pins.expected_repo_id, item["expected_repo_id"]),
        _safe_str_equal(cmd.pins.expected_base_commit_sha, item["expected_base_commit_sha"]),
        _safe_str_equal(cmd.pins.expected_commit_sha, item["expected_commit_sha"]),
        _safe_str_equal(cmd.pins.expected_tree_oid, item["expected_tree_oid"]),
        _safe_str_equal(cmd.pins.expected_artifact_digest, item["expected_artifact_digest"]),
        cls.recomputed_pin_v2 is not None
        and _safe_str_equal(cmd.pins.review_pin_v2_sha256, cls.recomputed_pin_v2),
    )
    if not all(pin_checks):
        raise _ResolveReject(ERR_TARGET_CHANGED, "echoed_pin_mismatch")
    return cls.recomputed_content_digest


def _check_click_binding_in_tx(
    conn: sqlite3.Connection,
    target: _ClassifiedResolveTarget,
    cmd: InboxResolveCommand,
) -> str:
    """Verify click's bound revision/digest/seq/pins (ruling 6.4 step 4). Returns verified digest."""
    live_rev = int(target.item["item_revision"])
    if target.is_anomaly:
        return _check_anomaly_click_binding_in_tx(conn, target, cmd, live_rev=live_rev)
    if target.gate_kind == "decision":
        return _check_decision_click_binding_in_tx(conn, target.item, cmd, live_rev=live_rev)
    return _check_code_review_click_binding_in_tx(target, cmd, live_rev=live_rev)


def _check_lane_pins_in_tx(
    lane: Mapping[str, Any],
    item: Mapping[str, Any],
    *,
    anomaly_non_approving: bool,
) -> None:
    if not (
        _safe_nullable_str_equal(lane[_COL_TARGET_ADDR], item[_COL_TARGET_ADDR])
        and _safe_nullable_str_equal(
            lane[_COL_TARGET_INCARNATION_ID], item[_COL_TARGET_INCARNATION_ID]
        )
    ):
        raise _ResolveReject(ERR_TARGET_CHANGED, "lane_target_drifted")
    if anomaly_non_approving:
        return
    pin_pairs = (
        (lane["pinned_repo_id"], item["expected_repo_id"]),
        (lane["pinned_base_commit_sha"], item["expected_base_commit_sha"]),
        (lane["pinned_commit_sha"], item["expected_commit_sha"]),
        (lane["pinned_tree_oid"], item["expected_tree_oid"]),
        (lane["pinned_artifact_digest"], item["expected_artifact_digest"]),
        (lane[_COL_SPOOL_RELPATH], item[_COL_SPOOL_RELPATH]),
    )
    if any(not _safe_str_equal(live_val, item_val) for live_val, item_val in pin_pairs):
        raise _ResolveReject(ERR_TARGET_CHANGED, "lane_pin_drifted")


def _verify_spool_relpath_in_tx(
    item: Mapping[str, Any],
    lane: Mapping[str, Any],
    evidence_obj: Mapping[str, Any],
) -> str:
    expected_relpath = _canonical_spool_relpath(str(item[_COL_ITEM_ID]))
    if not _safe_str_equal(item[_COL_SPOOL_RELPATH], expected_relpath):
        raise _ResolveReject(ERR_TARGET_CHANGED, "item_spool_relpath_mismatch")
    if not _safe_str_equal(evidence_obj.get(_COL_SPOOL_RELPATH), expected_relpath):
        raise _ResolveReject(ERR_TARGET_CHANGED, "evidence_spool_relpath_mismatch")
    if not _safe_str_equal(lane[_COL_SPOOL_RELPATH], expected_relpath):
        raise _ResolveReject(ERR_TARGET_CHANGED, "lane_spool_relpath_mismatch")
    return expected_relpath


def _verify_spool_manifest_in_tx(
    item: Mapping[str, Any],
    pins: CodeReviewPinAssertion,
    evidence_obj: Mapping[str, Any],
    stamp: SpoolVerificationStamp,
) -> None:
    manifest = stamp.manifest
    recorded_pages = evidence_obj.get("total_pages")
    checks = (
        _safe_str_equal(manifest.get("run_id"), item["workflow_run_id"]),
        _safe_str_equal(manifest.get(_COL_ITEM_ID), item[_COL_ITEM_ID]),
        _safe_str_equal(manifest.get("repo_id"), pins.expected_repo_id),
        _safe_str_equal(manifest.get("base_commit_sha"), pins.expected_base_commit_sha),
        _safe_str_equal(manifest.get("commit_sha"), pins.expected_commit_sha),
        _safe_str_equal(manifest.get("tree_oid"), pins.expected_tree_oid),
        _safe_str_equal(manifest.get("diff_digest"), item["diff_digest"]),
        _safe_str_equal(stamp.artifact_digest, pins.expected_artifact_digest),
        type(recorded_pages) is int and recorded_pages == stamp.total_pages,
    )
    if not all(checks):
        raise _ResolveReject(ERR_TARGET_CHANGED, "spool_manifest_mismatch")


def _verify_pins_and_spool_in_tx(
    *,
    item: Mapping[str, Any],
    lane: Mapping[str, Any],
    awk: Mapping[str, Any],
    cmd: InboxResolveCommand,
    recomputed_pin_v2: str,
    evidence_obj: Mapping[str, Any],
    precheck: _SpoolPrecheck | None,
    expected_uid: int,
) -> tuple[GateSnapshotPin, SpoolVerificationStamp]:
    pins = cmd.pins
    try:
        validate_hex_sha256(pins.expected_artifact_digest, label="expected_artifact_digest")
        validate_hex_sha256(pins.review_pin_v2_sha256, label="review_pin_v2_sha256")
    except WorkflowSchemaError as exc:
        raise _ResolveReject(ERR_TARGET_CHANGED, "pin_format_invalid") from exc
    if not _safe_str_equal(recomputed_pin_v2, item["review_pin_v2_sha256"]) or not _safe_str_equal(
        recomputed_pin_v2, pins.review_pin_v2_sha256
    ):
        raise _ResolveReject(ERR_TARGET_CHANGED, "review_pin_v2_mismatch")
    expected_relpath = _verify_spool_relpath_in_tx(item, lane, evidence_obj)
    triples = (
        (pins.expected_repo_id, item["expected_repo_id"], awk["expected_repo_id"]),
        (
            pins.expected_base_commit_sha,
            item["expected_base_commit_sha"],
            awk["expected_base_commit_sha"],
        ),
        (pins.expected_commit_sha, item["expected_commit_sha"], awk["expected_commit_sha"]),
        (pins.expected_tree_oid, item["expected_tree_oid"], awk["expected_tree_oid"]),
        (
            pins.expected_artifact_digest,
            item["expected_artifact_digest"],
            awk["expected_artifact_digest"],
        ),
    )
    if any(not (_safe_str_equal(a, b) and _safe_str_equal(a, c)) for a, b, c in triples):
        raise _ResolveReject(ERR_TARGET_CHANGED, "pin_tuple_mismatch")
    if precheck is None or precheck.stamp is None or precheck.error_code is not None:
        err = precheck.error_code if precheck and precheck.error_code else "spool_missing"
        raise _ResolveReject(ERR_TARGET_CHANGED, err)
    stamp = precheck.stamp
    _verify_spool_manifest_in_tx(item, pins, evidence_obj, stamp)
    try:
        verify_spool_unchanged_in_tx(
            precheck.gates_fd,
            str(item[_COL_ITEM_ID]),
            precheck.item_fd,
            stamp,
            expected_uid=expected_uid,
        )
    except WorkspaceProbeError as exc:
        raise _ResolveReject(ERR_TARGET_CHANGED, exc.code) from exc
    snapshot_pin = GateSnapshotPin(
        repo_id=pins.expected_repo_id,
        base_commit_sha=pins.expected_base_commit_sha,
        commit_sha=pins.expected_commit_sha,
        tree_oid=pins.expected_tree_oid,
        diff_digest=str(item["diff_digest"]),
        artifact_digest=pins.expected_artifact_digest,
        spool_relpath=expected_relpath,
    )
    return snapshot_pin, stamp


class HumanInboxService:
    """Host-owned Tier-B Human Inbox service for Wave 1 pinned review gates."""

    def __init__(
        self,
        *,
        store: WorkflowStore,
        engine: WorkflowEngine,
        clock: ClockPort,
        state_root: Path,
        daemon_incarnation: str,
        ledger: EvidenceCoverageLedger | None = None,
        expected_uid: int | None = None,
        session_validator: Callable[[Principal, InboxSession], bool] | None = None,
    ) -> None:
        self._store = store
        self._engine = engine
        self._clock = clock
        self._state_root = Path(state_root)
        self._daemon_incarnation = validate_daemon_incarnation(daemon_incarnation)
        self.ledger = ledger if ledger is not None else EvidenceCoverageLedger()
        self._expected_uid = os.geteuid() if expected_uid is None else expected_uid
        self._session_validator = session_validator
        self._decision_mutex = threading.RLock()
        self._reject_limiter = _RejectedAuditLimiter()
        self._retired_session_generations: dict[str, int] = {}
        self._retired_session_ids: set[str] = set()
        self._active_session_generations: dict[str, int] = {}
        self._logged_unprojectable_items: set[str] = set()

    @property
    def daemon_incarnation(self) -> str:
        return self._daemon_incarnation

    def set_daemon_incarnation(self, daemon_incarnation: str) -> None:
        validated = validate_daemon_incarnation(daemon_incarnation)
        with self._decision_mutex:
            self._daemon_incarnation = validated
            self._retired_session_generations.clear()
            self._retired_session_ids.clear()
            self._active_session_generations.clear()
            self.ledger.evict_all()

    def retire_session(
        self, session_id: str, session_generation: int | None = None
    ) -> None:
        """Permanently fence a retired session/generation and evict its coverage."""
        validate_opaque_id(session_id, label="session_id")
        if session_generation is not None:
            require_strict_int(session_generation, label="session_generation", min_value=0)
        with self._decision_mutex:
            if session_generation is None:
                self._retired_session_ids.add(session_id)
                self.ledger.evict_session(session_id, None)
            else:
                prev = self._retired_session_generations.get(session_id)
                self._retired_session_generations[session_id] = (
                    session_generation if prev is None else max(prev, session_generation)
                )
                self.ledger.evict_session(session_id, session_generation)

    def evict_session_coverage(
        self, session_id: str, session_generation: int | None = None
    ) -> None:
        """Mutex-guarded coverage-only eviction without retiring the session generation."""
        with self._decision_mutex:
            self.ledger.evict_session(session_id, session_generation)

    def _is_session_shape_valid(self, actor: Principal, session: InboxSession) -> bool:
        if not isinstance(session, InboxSession):
            return False
        if session.role != Role.OPERATOR or not session.active:
            return False
        if type(session.session_generation) is not int or session.session_generation < 0:
            return False
        try:
            validate_opaque_id(session.session_id, label="session_id")
        except WorkflowSchemaError:
            return False
        if not _safe_str_equal(session.daemon_incarnation, self._daemon_incarnation):
            return False
        if not _safe_str_equal(session.principal_id, actor.identifier):
            return False
        return actor.session_id is None or _safe_str_equal(actor.session_id, session.session_id)

    def _check_session_active(self, actor: Principal, session: InboxSession) -> bool:
        with self._decision_mutex:
            if not self._is_session_shape_valid(actor, session):
                return False
            if session.session_id in self._retired_session_ids:
                return False
            retired_gen = self._retired_session_generations.get(session.session_id)
            if retired_gen is not None and session.session_generation <= retired_gen:
                return False
            active_gen = self._active_session_generations.get(session.session_id)
            if active_gen is not None and session.session_generation < active_gen:
                return False
            if self._session_validator is not None:
                try:
                    if self._session_validator(actor, session) is not True:
                        return False
                except Exception:
                    return False
            self._active_session_generations[session.session_id] = (
                session.session_generation
                if active_gen is None
                else max(active_gen, session.session_generation)
            )
            return True

    def post_gate_in_tx(
        self,
        conn: sqlite3.Connection,
        req: GatePostRequest,
        *,
        now_us: int,
        boottime_us: int | None = None,
        boot_id: str | None = None,
    ) -> PostedGateItem:
        """Atomically insert workflow_awakeables + human_inbox_items and pause the lane."""
        self._engine.assert_store_not_degraded()
        if not conn.in_transaction:
            raise GatePostError("TRANSACTION_REQUIRED", "post_gate_in_tx requires an active tx")
        content_too_large, effective_actions, evidence_json = _validate_gate_post_request(
            req, now_us
        )
        eff_boottime = boottime_us
        eff_boot_id = boot_id
        if eff_boottime is None or eff_boot_id is None:
            _, _, eff_boottime, eff_boot_id = read_clock_bracket(self._clock)
        run = conn.execute(
            """
            SELECT r.status, r.pause_reasons_json, r.workflow_plan_digest,
                   r.lease_expires_at_us, r.lease_boot_id, r.lease_boottime_expires_at_us,
                   r.lease_caps_json,
                   s.spec_digest, s.source_provenance
              FROM workflow_runs r
              JOIN workflow_spec_snapshots s ON s.workflow_plan_digest = r.workflow_plan_digest
             WHERE r.run_id = ?
            """,
            (req.run_id,),
        ).fetchone()
        if (
            run is None
            or str(run["status"]) != "running"
            or str(run["pause_reasons_json"]) != _EMPTY_JSON_ARRAY
            or persisted_lease_expiry_reason(
                run,
                wall_us=now_us,
                boottime_us=eff_boottime,
                boot_id=eff_boot_id,
            )
            is not None
        ):
            raise GatePostError("RUN_NOT_RUNNING_OR_LEASE_EXPIRED", "Run cannot accept a new gate")
        lane = conn.execute(
            """
            SELECT active_step_id, lane_seq, status, awaiting_awakeable_ref,
                   target_addr, target_incarnation_id
              FROM workflow_lane_state
             WHERE run_id = ? AND lane_key = ?
            """,
            (req.run_id, req.lane_key),
        ).fetchone()
        if (
            lane is None
            or str(lane["active_step_id"]) != req.step_id
            or int(lane["lane_seq"]) != req.expected_lane_seq
        ):
            raise GatePostError("LANE_POSITION_MISMATCH", "Lane does not match gate step/seq")

        owner_scope = req.owner_scope or f"run:{req.run_id}"
        dedupe_key = req.dedupe_key
        if dedupe_key is None:
            dedupe_key, _ = compute_gate_dedupe_and_item_id(
                req.run_id,
                req.lane_key,
                req.step_id,
                req.expected_lane_seq,
                replacement_seq=req.replacement_seq,
            )
        replay = self._check_post_gate_replay_in_tx(
            conn,
            req=req,
            lane=lane,
            owner_scope=owner_scope,
            dedupe_key=dedupe_key,
            content_too_large=content_too_large,
        )
        if replay is not None:
            return replay

        return self._insert_fresh_gate_in_tx(
            conn,
            req=req,
            run=run,
            lane=lane,
            owner_scope=owner_scope,
            dedupe_key=dedupe_key,
            content_too_large=content_too_large,
            effective_actions=effective_actions,
            evidence_json=evidence_json,
            now_us=now_us,
        )

    def _check_post_gate_replay_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        req: GatePostRequest,
        lane: Mapping[str, Any],
        owner_scope: str,
        dedupe_key: str,
        content_too_large: bool,
    ) -> PostedGateItem | None:
        existing = conn.execute(
            """
            SELECT item_id, item_revision, awakeable_ref, content_digest,
                   review_pin_v2_sha256, actions_json, expected_artifact_digest
              FROM human_inbox_items
             WHERE owner_scope = ? AND source_kind = ? AND source_id = ?
               AND lane_paused = 1 AND dedupe_key = ? AND status = 'open'
            """,
            (owner_scope, _HOST_WORKFLOW_ENGINE, req.run_id, dedupe_key),
        ).fetchone()
        if existing is None:
            return None
        expected_artifact = req.spool.artifact_digest if req.spool is not None else None
        if (
            str(lane["status"]) != "lane_paused"
            or lane["awaiting_awakeable_ref"] != existing["awakeable_ref"]
            or not _safe_nullable_str_equal(existing["expected_artifact_digest"], expected_artifact)
        ):
            raise GatePostError("REPLAY_STATE_OR_DIGEST_DRIFT", "Open gate replay drifted")
        return PostedGateItem(
            item_id=str(existing["item_id"]),
            item_revision=int(existing["item_revision"]),
            awakeable_ref=str(existing["awakeable_ref"]),
            content_digest=str(existing["content_digest"]),
            review_pin_v2_sha256=str(existing["review_pin_v2_sha256"]),
            actions=_extract_action_ids(str(existing["actions_json"])),
            content_too_large=content_too_large,
            total_pages=req.spool.total_pages if req.spool is not None else 0,
            idempotent_replay=True,
            invalidated_item_ids=(),
        )

    @staticmethod
    def _insert_gate_awakeable_row_in_tx(
        conn: sqlite3.Connection,
        *,
        schema_mode: str,
        token_hash: str,
        req: GatePostRequest,
        now_us: int,
        expires_at_us: int,
    ) -> None:
        spool = req.spool
        base_params = (
            token_hash,
            req.run_id,
            req.lane_key,
            req.step_id,
            req.expected_lane_seq,
            req.allowed_resolver_role,
            spool.repo_id if spool is not None else None,
            spool.base_commit_sha if spool is not None else None,
            spool.commit_sha if spool is not None else None,
            spool.tree_oid if spool is not None else None,
            spool.artifact_digest if spool is not None else None,
            req.on_timeout,
            now_us,
            expires_at_us,
        )
        if schema_mode == "wave1c":
            conn.execute(
                """
                INSERT INTO workflow_awakeables (
                    token_hash, run_id, lane_key, step_id, expected_lane_seq, allowed_resolver_role,
                    expected_repo_id, expected_base_commit_sha, expected_commit_sha, expected_tree_oid,
                    expected_artifact_digest, on_timeout, created_at_us, expires_at_us,
                    escalated_at_us, paused_remaining_ttl_us, consumed_at_us, invalidated_at_us,
                    item_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, ?)
                """,
                (*base_params, req.item_id),
            )
            return
        conn.execute(
            """
            INSERT INTO workflow_awakeables (
                token_hash, run_id, lane_key, step_id, expected_lane_seq, allowed_resolver_role,
                expected_repo_id, expected_base_commit_sha, expected_commit_sha, expected_tree_oid,
                expected_artifact_digest, on_timeout, created_at_us, expires_at_us,
                escalated_at_us, paused_remaining_ttl_us, consumed_at_us, invalidated_at_us
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL)
            """,
            base_params,
        )

    @staticmethod
    def _compute_initial_gate_pin_v2(
        *,
        req: GatePostRequest,
        run: Mapping[str, Any],
        lane: Mapping[str, Any],
        effective_actions: tuple[str, ...],
        content_digest: str,
    ) -> str:
        spool = req.spool
        if req.gate_kind != "code_review" or spool is None:
            return ""
        return compute_review_pin_v2_sha256(
            {
                "actions": list(effective_actions),
                "content_digest": content_digest,
                "diff_digest": spool.diff_digest,
                "expected_artifact_digest": spool.artifact_digest,
                "expected_base_commit_sha": spool.base_commit_sha,
                "expected_commit_sha": spool.commit_sha,
                "expected_lane_seq": req.expected_lane_seq,
                "expected_repo_id": spool.repo_id,
                "expected_tree_oid": spool.tree_oid,
                "item_id": req.item_id,
                "item_revision": 1,
                "lane_key": req.lane_key,
                "run_id": req.run_id,
                "spec_digest": str(run["spec_digest"]),
                "step_id": req.step_id,
                "target_addr": lane["target_addr"],
                "target_incarnation_id": lane["target_incarnation_id"],
                "total_pages": spool.total_pages,
                "workflow_plan_digest": str(run["workflow_plan_digest"]),
            }
        )

    @staticmethod
    def _insert_gate_inbox_row_in_tx(
        conn: sqlite3.Connection,
        *,
        schema_mode: str,
        req: GatePostRequest,
        common_item_params: tuple[Any, ...],
        audience_role: str,
    ) -> None:
        if schema_mode == "wave1c":
            conn.execute(
                """
                INSERT INTO human_inbox_items (
                    item_id, item_revision, content_digest, review_pin_v2_sha256,
                    kind, severity, priority_rank,
                    owner_scope, source_kind, source_id, source_label,
                    lane_paused, awakeable_ref, status,
                    workflow_run_id, lane_key, step_id, target_addr, target_incarnation_id, thread_id,
                    title, summary_md, evidence_json, actions_json, dedupe_key,
                    expected_lane_seq, expected_repo_id, expected_base_commit_sha,
                    expected_commit_sha, expected_tree_oid, diff_digest, expected_artifact_digest,
                    spool_relpath, auto_resolve_guard, snooze_until_us, created_at_us, updated_at_us,
                    gate_kind, audience_role, replacement_seq, supersedes_item_id
                ) VALUES (
                    ?, 1, ?, ?,
                    'human_gate_async', ?, ?,
                    ?, ?, ?, ?,
                    1, ?, 'open',
                    ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, NULL, NULL, ?, ?,
                    ?, ?, ?, ?
                )
                """,
                (
                    *common_item_params,
                    req.gate_kind,
                    audience_role,
                    req.replacement_seq,
                    req.supersedes_item_id,
                ),
            )
            return
        conn.execute(
            """
            INSERT INTO human_inbox_items (
                item_id, item_revision, content_digest, review_pin_v2_sha256,
                kind, severity, priority_rank,
                owner_scope, source_kind, source_id, source_label,
                lane_paused, awakeable_ref, status,
                workflow_run_id, lane_key, step_id, target_addr, target_incarnation_id, thread_id,
                title, summary_md, evidence_json, actions_json, dedupe_key,
                expected_lane_seq, expected_repo_id, expected_base_commit_sha,
                expected_commit_sha, expected_tree_oid, diff_digest, expected_artifact_digest,
                spool_relpath, auto_resolve_guard, snooze_until_us, created_at_us, updated_at_us
            ) VALUES (
                ?, 1, ?, ?,
                'human_gate_async', ?, ?,
                ?, ?, ?, ?,
                1, ?, 'open',
                ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?,
                ?, ?, ?, ?,
                ?, NULL, NULL, ?, ?
            )
            """,
            common_item_params,
        )

    @staticmethod
    def _validate_replacement_lineage_in_tx(
        conn: sqlite3.Connection,
        *,
        req: GatePostRequest,
        schema_mode: Literal["wave1c", "wave1b"],
    ) -> None:
        if req.replacement_seq == 0:
            return
        if req.supersedes_item_id is None:
            raise GatePostError(
                "INVALID_REPLACEMENT_LINEAGE",
                "replacement_seq > 0 requires supersedes_item_id",
            )
        if schema_mode == "wave1c":
            prior = conn.execute(
                """
                SELECT workflow_run_id, lane_key, step_id, source_kind, status, replacement_seq
                  FROM human_inbox_items
                 WHERE item_id = ?
                """,
                (req.supersedes_item_id,),
            ).fetchone()
        else:
            prior = conn.execute(
                """
                SELECT workflow_run_id, lane_key, step_id, source_kind, status
                  FROM human_inbox_items
                 WHERE item_id = ?
                """,
                (req.supersedes_item_id,),
            ).fetchone()
        if (
            prior is None
            or str(prior["source_kind"]) != _HOST_WORKFLOW_ENGINE
            or str(prior["workflow_run_id"]) != req.run_id
            or str(prior["lane_key"]) != req.lane_key
            or str(prior["step_id"]) != req.step_id
            or str(prior["status"]) not in ("superseded", "expired")
        ):
            raise GatePostError(
                "INVALID_REPLACEMENT_LINEAGE",
                "supersedes_item_id must reference a superseded/expired gate on the same step",
            )
        if schema_mode == "wave1c" and int(prior["replacement_seq"]) != req.replacement_seq - 1:
            raise GatePostError(
                "INVALID_REPLACEMENT_LINEAGE",
                "replacement_seq must be prior replacement_seq + 1",
            )

    def _check_fresh_gate_preconditions_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        req: GatePostRequest,
        run: Mapping[str, Any],
        lane: Mapping[str, Any],
    ) -> tuple[Literal["wave1c", "wave1b"], str]:
        allowed_lane_statuses = ("active", "lane_paused") if req.replacement_seq > 0 else ("active",)
        if str(lane["status"]) not in allowed_lane_statuses or lane["awaiting_awakeable_ref"] is not None:
            raise GatePostError("LANE_NOT_ACTIVE", "Lane is not active for fresh gate posting")
        schema_mode = detect_inbox_schema_mode(conn)
        if schema_mode == "invalid":
            raise GatePostError(ERR_INTERNAL, _MSG_INVALID_INBOX_SCHEMA)
        self._validate_replacement_lineage_in_tx(conn, req=req, schema_mode=schema_mode)
        caps = json.loads(str(run["lease_caps_json"]))
        max_open = int(caps.get("max_open_inbox_items", 16))
        open_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM human_inbox_items WHERE workflow_run_id = ? AND status = 'open'",
            (req.run_id,),
        ).fetchone()
        if open_row is not None and int(open_row["cnt"]) >= max_open:
            raise GatePostError("MAX_OPEN_INBOX_ITEMS_EXCEEDED", "Open inbox item cap exceeded")
        audience_role = map_allowed_resolver_role(req.allowed_resolver_role)
        # _validate_gate_post_meta has already refused an unmapped allowed_resolver_role.
        assert audience_role is not None
        return schema_mode, audience_role

    @staticmethod
    def _update_lane_and_step_for_gate_in_tx(
        conn: sqlite3.Connection,
        *,
        req: GatePostRequest,
        token_hash: str,
        now_us: int,
    ) -> None:
        spool = req.spool
        lane_status_pred = (
            "status IN ('active', 'lane_paused')" if req.replacement_seq > 0 else "status = 'active'"
        )
        lane_cur = conn.execute(
            f"""
            UPDATE workflow_lane_state
               SET status = 'lane_paused',
                   awaiting_awakeable_ref = ?,
                   pinned_repo_id = ?,
                   pinned_base_commit_sha = ?,
                   pinned_commit_sha = ?,
                   pinned_tree_oid = ?,
                   pinned_artifact_digest = ?,
                   spool_relpath = ?,
                   updated_at_us = ?
             WHERE run_id = ? AND lane_key = ? AND lane_seq = ?
               AND {lane_status_pred}
               AND awaiting_awakeable_ref IS NULL
            """,
            (
                token_hash,
                spool.repo_id if spool is not None else None,
                spool.base_commit_sha if spool is not None else None,
                spool.commit_sha if spool is not None else None,
                spool.tree_oid if spool is not None else None,
                spool.artifact_digest if spool is not None else None,
                spool.spool_relpath if spool is not None else None,
                now_us,
                req.run_id,
                req.lane_key,
                req.expected_lane_seq,
            ),
        )
        if lane_cur.rowcount != 1:
            raise GatePostError("LANE_TRANSITION_CONFLICT", "Failed to pause lane for gate")
        step_cur = conn.execute(
            """
            UPDATE workflow_steps
               SET status = 'awaiting_gate',
                   updated_at_us = ?
             WHERE run_id = ? AND step_id = ? AND step_kind = 'await_human_gate'
               AND status IN ('pending', 'awaiting_gate')
            """,
            (now_us, req.run_id, req.step_id),
        )
        if step_cur.rowcount != 1:
            raise GatePostError("STEP_TRANSITION_CONFLICT", "Gate step not awaiting_gate/pending")

    def _insert_fresh_gate_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        req: GatePostRequest,
        run: Mapping[str, Any],
        lane: Mapping[str, Any],
        owner_scope: str,
        dedupe_key: str,
        content_too_large: bool,
        effective_actions: tuple[str, ...],
        evidence_json: str,
        now_us: int,
    ) -> PostedGateItem:
        schema_mode, audience_role = self._check_fresh_gate_preconditions_in_tx(
            conn, req=req, run=run, lane=lane
        )
        token_hash = hashlib.sha256(secrets.token_hex(32).encode("ascii")).hexdigest()
        expires_at_us = now_us + req.gate_ttl_us
        spool = req.spool
        self._insert_gate_awakeable_row_in_tx(
            conn,
            schema_mode=schema_mode,
            token_hash=token_hash,
            req=req,
            now_us=now_us,
            expires_at_us=expires_at_us,
        )
        declared_actions = [dict(WAVE1_HOST_GATE_ACTIONS[a]) for a in effective_actions]
        actions_json = canonical_json_str(declared_actions)
        content_digest = compute_content_digest(req.title, req.summary_md, evidence_json, actions_json)
        review_pin_v2 = self._compute_initial_gate_pin_v2(
            req=req,
            run=run,
            lane=lane,
            effective_actions=effective_actions,
            content_digest=content_digest,
        )
        spool_vals = (
            (
                spool.repo_id,
                spool.base_commit_sha,
                spool.commit_sha,
                spool.tree_oid,
                spool.diff_digest,
                spool.artifact_digest,
                spool.spool_relpath,
            )
            if spool is not None
            else (None, None, None, None, None, None, None)
        )
        common_item_params = (
            req.item_id,
            content_digest,
            review_pin_v2,
            req.severity,
            req.priority_rank,
            owner_scope,
            _HOST_WORKFLOW_ENGINE,
            req.run_id,
            str(run["source_provenance"]),
            token_hash,
            req.run_id,
            req.lane_key,
            req.step_id,
            lane["target_addr"],
            lane["target_incarnation_id"],
            req.evidence.get("thread_id"),
            req.title,
            req.summary_md,
            evidence_json,
            actions_json,
            dedupe_key,
            req.expected_lane_seq,
            *spool_vals,
            now_us,
            now_us,
        )
        self._insert_gate_inbox_row_in_tx(
            conn,
            schema_mode=schema_mode,
            req=req,
            common_item_params=common_item_params,
            audience_role=audience_role,
        )
        self._update_lane_and_step_for_gate_in_tx(
            conn, req=req, token_hash=token_hash, now_us=now_us
        )
        conn.execute(_SQL_BUMP_INBOX_SEQ)
        append_workflow_event_in_tx(
            conn,
            run_id=req.run_id,
            event_type="gate_posted",
            lane_key=req.lane_key,
            step_id=req.step_id,
            payload={
                "actions": list(effective_actions),
                "awakeable_ref": token_hash,
                "content_too_large": content_too_large,
                "gate_kind": req.gate_kind,
                "item_id": req.item_id,
                "replacement_seq": req.replacement_seq,
                "review_pin_v2_sha256": review_pin_v2,
            },
            now_us=now_us,
        )
        append_audit_log_in_tx(
            conn,
            actor="host:workflow_engine",
            action="human_inbox.gate_posted",
            target=f"{_TARGET_INBOX_ITEM_PREFIX}{req.item_id}",
            outcome="posted",
            detail={
                "awakeable_ref": token_hash,
                "content_too_large": content_too_large,
                "gate_kind": req.gate_kind,
                "item_id": req.item_id,
                "lane_key": req.lane_key,
                "replacement_seq": req.replacement_seq,
                "run_id": req.run_id,
                "step_id": req.step_id,
            },
            now_us=now_us,
        )
        return PostedGateItem(
            item_id=req.item_id,
            item_revision=1,
            awakeable_ref=token_hash,
            content_digest=content_digest,
            review_pin_v2_sha256=review_pin_v2,
            actions=effective_actions,
            content_too_large=content_too_large,
            total_pages=spool.total_pages if spool is not None else 0,
            idempotent_replay=False,
            invalidated_item_ids=(req.item_id,),
        )

    def post_gate(self, req: GatePostRequest) -> PostedGateItem:
        """Open BEGIN IMMEDIATE and post a pinned gate item."""
        self._engine.assert_store_not_degraded()
        with self._store.write_tx() as conn:
            now_us = read_host_wall_us(self._clock, label="now_us")
            return self.post_gate_in_tx(conn, req, now_us=now_us)

    def supersede_gate(
        self,
        *,
        run_id: str,
        new_status: Literal["superseded", "expired"] = "superseded",
        reason: str,
        awakeable_ref: str | None = None,
    ) -> tuple[str, ...]:
        """Supersede or expire open gates for a run and evict affected items from ledger."""
        self._engine.assert_store_not_degraded()
        with self._store.write_tx() as conn:
            self._engine.assert_store_not_degraded()
            affected = supersede_gate_in_tx(
                conn,
                run_id=run_id,
                new_status=new_status,
                reason=reason,
                now_us=read_host_wall_us(self._clock, label="now_us"),
                awakeable_ref=awakeable_ref,
            )
        with self._decision_mutex:
            for item_id in affected:
                self.ledger.evict_item(item_id)
        return tuple(affected)

    def _log_unprojectable_item_once(
        self,
        conn: sqlite3.Connection,
        raw_row: Mapping[str, Any],
    ) -> None:
        item_id = str(raw_row.get(_COL_ITEM_ID) or "<unknown>")
        with self._decision_mutex:
            if item_id in self._logged_unprojectable_items:
                return
            self._logged_unprojectable_items.add(item_id)
        bad_time = _inbox_row_out_of_range_time_field(conn, raw_row)
        reason = _host_time_us_limit_message(bad_time) if bad_time is not None else "unprojectable_row"
        _LOG.warning(
            "Skipping unprojectable inbox item item_id=%s workflow_run_id=%s reason=%s",
            item_id,
            raw_row.get("workflow_run_id"),
            reason,
        )

    def _project_list_page_rows(
        self,
        conn: sqlite3.Connection,
        page_rows: list[Mapping[str, Any]],
        actor: Principal,
        *,
        schema_mode: Literal["wave1c", "wave1b"],
    ) -> tuple[list[dict[str, Any]], int]:
        projected_list: list[dict[str, Any]] = []
        unprojectable_count = 0
        for raw_row in page_rows:
            if not _row_is_authorized_for_actor(conn, raw_row, actor, schema_mode=schema_mode):
                continue
            proj = project_inbox_row_in_conn(conn, raw_row, schema_mode=schema_mode)
            if proj is None:
                unprojectable_count += 1
                self._log_unprojectable_item_once(conn, raw_row)
                continue
            projected_list.append(proj)
        return projected_list, unprojectable_count

    @staticmethod
    def _compute_list_next_cursor(
        page_rows: list[Mapping[str, Any]],
        *,
        has_more: bool,
    ) -> tuple[int, int, str] | None:
        if not has_more or not page_rows:
            return None
        last_row = page_rows[-1]
        last_seq = (
            MAX_SQLITE_INT64
            if last_row[_COL_EXPECTED_LANE_SEQ] is None
            else int(last_row[_COL_EXPECTED_LANE_SEQ])
        )
        return (int(last_row["priority_rank"]), last_seq, str(last_row[_COL_ITEM_ID]))

    def list_items(
        self,
        actor: Principal,
        *,
        owner_scope: str,
        status_filter: str | None = None,
        limit: int = 50,
        cursor: tuple[int, int, str] | None = None,
        expected_inbox_seq: int | None = None,
    ) -> InboxListResult:
        """Return deterministic keyset-paginated inbox items anchored on human_inbox_seq."""
        _require_operator_actor(actor)
        if type(owner_scope) is not str or not owner_scope.strip():
            raise InboxResolveError(ERR_UNAUTHORIZED, _MSG_OWNER_SCOPE_REQUIRED)
        require_strict_int(limit, label="limit", min_value=1, max_value=MAX_LIST_LIMIT)
        if expected_inbox_seq is not None:
            require_strict_int(expected_inbox_seq, label="expected_inbox_seq", min_value=0)
        parsed_cursor = _validate_list_cursor(cursor)
        db_status = wire_status_to_db(status_filter) if status_filter is not None else None
        with self._store.read_conn() as conn:
            schema_mode = detect_inbox_schema_mode(conn)
            if schema_mode == "invalid":
                raise InboxResolveError(ERR_INTERNAL, _MSG_INVALID_INBOX_SCHEMA)
            seq_row = conn.execute("SELECT last_seq FROM human_inbox_seq WHERE id = 1").fetchone()
            snapshot_seq = int(seq_row["last_seq"]) if seq_row is not None else 0
            if expected_inbox_seq is not None and snapshot_seq != expected_inbox_seq:
                raise InboxResolveError(
                    ERR_CURSOR_SNAPSHOT_CHANGED,
                    "Inbox sequence changed since cursor snapshot",
                )
            sql, params = _build_list_items_query(
                owner_scope,
                db_status,
                parsed_cursor,
                limit,
                actor=actor,
                schema_mode=schema_mode,
            )
            rows = conn.execute(sql, params).fetchall()
            has_more = len(rows) > limit
            page_rows = rows[:limit]
            projected_list, unprojectable_count = self._project_list_page_rows(
                conn, page_rows, actor, schema_mode=schema_mode
            )
        next_cursor = self._compute_list_next_cursor(page_rows, has_more=has_more)
        return InboxListResult(
            snapshot_seq=snapshot_seq,
            items=tuple(projected_list),
            has_more=has_more,
            next_cursor=next_cursor,
            inbox_unprojectable=unprojectable_count,
        )

    def get_item(
        self,
        actor: Principal,
        *,
        owner_scope: str,
        item_id: str,
    ) -> dict[str, Any]:
        """Fetch a single inbox item scoped to owner_scope (missing/wrong scope -> UNAUTHORIZED)."""
        _require_operator_actor(actor)
        validate_opaque_id(item_id, label="item_id")
        if type(owner_scope) is not str or not owner_scope.strip():
            raise InboxResolveError(ERR_UNAUTHORIZED, _MSG_OWNER_SCOPE_REQUIRED)
        with self._store.read_conn() as conn:
            schema_mode = detect_inbox_schema_mode(conn)
            if schema_mode == "invalid":
                raise InboxResolveError(ERR_INTERNAL, _MSG_INVALID_INBOX_SCHEMA)
            row = read_item_step_one(conn, item_id, schema_mode=schema_mode)
            if row is None or not _safe_str_equal(row["owner_scope"], owner_scope):
                raise InboxResolveError(ERR_UNAUTHORIZED, _MSG_ITEM_UNAUTHORIZED)
            if not _row_is_authorized_for_actor(conn, row, actor, schema_mode=schema_mode):
                raise InboxResolveError(ERR_UNAUTHORIZED, _MSG_ITEM_UNAUTHORIZED)
            projected = project_inbox_row_in_conn(conn, row, schema_mode=schema_mode)
            bad_time_field = (
                _inbox_row_out_of_range_time_field(conn, row) if projected is None else None
            )
        if projected is None:
            if bad_time_field is not None:
                raise InboxResolveError(ERR_INTERNAL, _host_time_us_limit_message(bad_time_field))
            raise InboxResolveError(ERR_UNAUTHORIZED, _MSG_ITEM_UNAUTHORIZED)
        return projected

    def read_artifact_page(
        self,
        actor: Principal,
        session: InboxSession,
        *,
        owner_scope: str,
        item_id: str,
        blob_sha256: str,
        cursor: int = 0,
        item_revision: int | None = None,
    ) -> InboxArtifactPage:
        """Serve one <= 16 KiB UTF-8-boundary diff page and record coverage under mutex."""
        _require_operator_actor(actor)
        if not self._check_session_active(actor, session):
            raise InboxResolveError(ERR_SESSION_FENCED, "Session inactive or incarnation mismatch")
        self._engine.assert_store_not_degraded()
        validate_opaque_id(item_id, label="item_id")
        validate_hex_sha256(blob_sha256, label="blob_sha256")
        require_strict_int(cursor, label="cursor", min_value=0)
        if item_revision is not None:
            require_strict_int(item_revision, label="item_revision", min_value=1)

        item = self._load_open_item_for_artifact(
            actor=actor,
            owner_scope=owner_scope,
            item_id=item_id,
            blob_sha256=blob_sha256,
            expected_revision=item_revision,
        )
        evidence_obj = _safe_parse_json_object(item["evidence_json"])
        # The item was classified normal, which needs parseable evidence_json.
        assert evidence_obj is not None
        if bool(evidence_obj.get("content_too_large", False)):
            raise InboxResolveError(
                ERR_CONTENT_TOO_LARGE_NO_APPROVE,
                "Artifact exceeds dashboard approvable bound",
            )
        stamp = self._read_verified_spool_for_artifact(item, blob_sha256)
        pages = partition_utf8_pages(stamp.diff_bytes, EVIDENCE_PAGE_BYTES)
        total_pages = len(pages)
        recorded_pages = evidence_obj.get("total_pages")
        if type(recorded_pages) is not int or recorded_pages != total_pages:
            raise InboxResolveError(ERR_TARGET_CHANGED, "Spool page count disagrees with DB")
        if len(stamp.diff_bytes) > MAX_DASHBOARD_ARTIFACT_BYTES or total_pages > MAX_APPROVABLE_PAGES:
            raise InboxResolveError(
                ERR_CONTENT_TOO_LARGE_NO_APPROVE,
                "Artifact exceeds 256 KiB or 16-page bound",
            )
        if cursor >= total_pages:
            raise WorkflowSchemaError("INVALID_PAGE_CURSOR", f"Page {cursor} >= {total_pages}")

        page_bytes = pages[cursor]
        page_text = _sanitize_artifact_page_text(pages, cursor)
        self._record_artifact_page_under_mutex(
            actor=actor,
            session=session,
            item=item,
            page_index=cursor,
            total_pages=total_pages,
        )
        has_more = (cursor + 1) < total_pages
        return InboxArtifactPage(
            item_id=item_id,
            item_revision=int(item["item_revision"]),
            blob_sha256=blob_sha256,
            artifact_digest=stamp.artifact_digest,
            page_index=cursor,
            total_pages=total_pages,
            size_bytes=len(stamp.diff_bytes),
            has_more=has_more,
            next_cursor=(cursor + 1) if has_more else None,
            page_bytes=page_bytes,
            page_text=page_text,
        )

    def _load_open_item_for_artifact(
        self,
        *,
        actor: Principal,
        owner_scope: str,
        item_id: str,
        blob_sha256: str,
        expected_revision: int | None,
    ) -> dict[str, Any]:
        with self._store.read_conn() as conn:
            schema_mode = detect_inbox_schema_mode(conn)
            if schema_mode == "invalid":
                raise InboxResolveError(ERR_INTERNAL, _MSG_INVALID_INBOX_SCHEMA)
            row = read_item_step_one(conn, item_id, schema_mode=schema_mode)
            if row is None or not _safe_str_equal(row["owner_scope"], owner_scope):
                raise InboxResolveError(ERR_UNAUTHORIZED, _MSG_ITEM_UNAUTHORIZED)
            if not _row_is_authorized_for_actor(conn, row, actor, schema_mode=schema_mode):
                raise InboxResolveError(ERR_UNAUTHORIZED, _MSG_ITEM_UNAUTHORIZED)
            if _derive_row_gate_kind(row, schema_mode=schema_mode) != "code_review":
                raise InboxResolveError(ERR_UNAUTHORIZED, _MSG_ITEM_UNAUTHORIZED)
            status = str(row["status"])
            if status == "superseded":
                raise InboxResolveError(ERR_STEP_SUPERSEDED, "Item was superseded")
            if status == "expired":
                raise InboxResolveError(ERR_AWAKEABLE_EXPIRED, "Item expired")
            if status != "open":
                raise InboxResolveError(ERR_STALE_ITEM_REVISION, "Item is not open")
            if classify_pin_state(conn, row).pin_state != "normal":
                raise InboxResolveError(ERR_TARGET_CHANGED, "Item pin state is not normal")
        if expected_revision is not None and int(row["item_revision"]) != expected_revision:
            raise InboxResolveError(ERR_STALE_ITEM_REVISION, "item_revision mismatch")
        if not _safe_str_equal(blob_sha256, row["diff_digest"]):
            raise InboxResolveError(ERR_TARGET_CHANGED, "blob_sha256 does not match diff_digest")
        return dict(row)

    def _read_verified_spool_for_artifact(
        self,
        item: Mapping[str, Any],
        blob_sha256: str,
    ) -> SpoolVerificationStamp:
        run_id = item["workflow_run_id"]
        if type(run_id) is not str or not run_id:
            raise InboxResolveError(ERR_TARGET_CHANGED, "Item has no workflow_run_id")
        gates_fd = item_fd = -1
        try:
            gates_fd, item_fd = open_gate_spool_fds(
                self._state_root, run_id, str(item["item_id"]), expected_uid=self._expected_uid
            )
            stamp = compute_spool_artifact_digest(item_fd, expected_uid=self._expected_uid)
        except WorkspaceProbeError as exc:
            raise InboxResolveError(ERR_TARGET_CHANGED, exc.code) from exc
        finally:
            _close_fds(item_fd, gates_fd)
        if (
            not _safe_str_equal(stamp.manifest.get("run_id"), run_id)
            or not _safe_str_equal(stamp.manifest.get("item_id"), item["item_id"])
            or not _safe_str_equal(stamp.artifact_digest, item["expected_artifact_digest"])
            or not _safe_str_equal(stamp.manifest.get("diff_digest"), blob_sha256)
        ):
            raise InboxResolveError(ERR_TARGET_CHANGED, "Spool manifest or digest mismatch")
        return stamp

    def _record_artifact_page_under_mutex(
        self,
        *,
        actor: Principal,
        session: InboxSession,
        item: Mapping[str, Any],
        page_index: int,
        total_pages: int,
    ) -> None:
        item_id = str(item["item_id"])
        expected_rev = int(item["item_revision"])
        expected_digest = str(item["expected_artifact_digest"])
        with self._decision_mutex:
            self._engine.assert_store_not_degraded()
            if not self._check_session_active(actor, session):
                raise InboxResolveError(ERR_SESSION_FENCED, "Session retired during artifact read")
            with self._store.read_conn() as conn:
                live = conn.execute(
                    "SELECT status, item_revision, expected_artifact_digest "
                    "FROM human_inbox_items WHERE item_id = ?",
                    (item_id,),
                ).fetchone()
            if (
                live is None
                or str(live["status"]) != "open"
                or int(live["item_revision"]) != expected_rev
                or not _safe_str_equal(live["expected_artifact_digest"], expected_digest)
            ):
                raise InboxResolveError(ERR_STALE_ITEM_REVISION, "Item changed during artifact read")
            self.ledger.record_page(
                session_id=session.session_id,
                session_generation=session.session_generation,
                item_id=item_id,
                item_revision=expected_rev,
                artifact_digest=expected_digest,
                page_index=page_index,
                total_pages=total_pages,
            )

    def _section1_precheck_under_mutex(
        self,
        *,
        actor: Principal,
        session: InboxSession,
        cmd: InboxResolveCommand,
    ) -> tuple[bool, str | None, int]:
        """Section 1 under mutex: schema/authority/session/shape/closed/pin_state/action/rev/rows 1-5."""
        self._engine.assert_store_not_degraded()
        decision_now_us = read_host_wall_us(self._clock, label="decision_now_us")
        with self._store.read_conn() as conn:
            schema_mode = detect_inbox_schema_mode(conn)
            if schema_mode == "invalid":
                raise _ResolveReject(ERR_INTERNAL, "invalid_inbox_schema")
            if not principal_holds_audience(actor, "operator_only"):
                raise _ResolveReject(ERR_UNAUTHORIZED, "operator_role_or_channel_required")
            if not self._check_session_active(actor, session):
                raise _ResolveReject(ERR_SESSION_FENCED, "pre_txn_fence")
            target = _classify_and_authorize_in_tx(conn, actor=actor, cmd=cmd)
            bad_time_field = _inbox_row_out_of_range_time_field(conn, target.item)
            if bad_time_field is not None:
                raise _ResolveReject(ERR_INTERNAL, _host_time_us_limit_message(bad_time_field))
            if target.gate_kind != "code_review" or target.is_anomaly:
                return False, None, decision_now_us
            _check_click_binding_in_tx(conn, target, cmd)
            aw = _check_awakeable_rows_1_to_3_in_tx(
                conn,
                actor=actor,
                item=target.item,
                schema_mode=target.schema_mode,
                is_anomaly=False,
                decision_now_us=decision_now_us,
            )
            _check_rows_4_to_5_in_tx(conn, aw)
            run_id = target.item.get("workflow_run_id")
            return True, (str(run_id) if type(run_id) is str else None), decision_now_us

    def _hash_spool_outside_mutex(self, run_id: str | None, item_id: str) -> _SpoolPrecheck | None:
        if not run_id:
            return _SpoolPrecheck(gates_fd=-1, item_fd=-1, stamp=None, error_code="SPOOL_MISSING")
        gates_fd = item_fd = -1
        try:
            gates_fd, item_fd = open_gate_spool_fds(
                self._state_root,
                run_id,
                item_id,
                expected_uid=self._expected_uid,
            )
            stamp = compute_spool_artifact_digest(item_fd, expected_uid=self._expected_uid)
            return _SpoolPrecheck(
                gates_fd=gates_fd, item_fd=item_fd, stamp=stamp, error_code=None
            )
        except WorkspaceProbeError as exc:
            _close_fds(item_fd, gates_fd)
            return _SpoolPrecheck(gates_fd=-1, item_fd=-1, stamp=None, error_code=exc.code)
        except BaseException:
            _close_fds(item_fd, gates_fd)
            raise

    def _record_rejected_audit(
        self,
        *,
        actor: Principal,
        session: InboxSession,
        cmd: InboxResolveCommand,
        note_digest: str | None,
        reason_code: str,
        detail_code: str,
        now_us: int,
    ) -> None:
        if reason_code == ERR_INTERNAL or self._engine.is_store_degraded():
            return
        audit_session_id = (
            session.session_audit_id or session.session_id
            if isinstance(session, InboxSession)
            else _INVALID_SESSION_AUDIT_ID
        )
        actor_id = actor.identifier if isinstance(actor, Principal) else "<invalid_actor>"
        if not self._reject_limiter.allow((audit_session_id, cmd.item_id, reason_code), now_us):
            return
        with self._store.write_tx() as conn:
            if self._engine.is_store_degraded():
                return
            append_audit_log_in_tx(
                conn,
                actor=actor_id,
                action="inbox_resolve_rejected",
                target=f"{_TARGET_INBOX_ITEM_PREFIX}{cmd.item_id}",
                outcome=reason_code,
                detail={
                    "action_id": cmd.action_id,
                    "detail_code": detail_code,
                    "displayed_item_revision": cmd.pins.displayed_item_revision,
                    "item_id": cmd.item_id,
                    "operator_principal": actor_id,
                    "operator_session_audit_id": audit_session_id,
                    "reason_code": reason_code,
                    "resolution_note_digest": note_digest,
                },
                now_us=now_us,
            )

    def resolve_item(
        self,
        actor: Principal,
        session: InboxSession,
        cmd: InboxResolveCommand,
        *,
        on_commit_in_tx: Callable[[sqlite3.Connection, InboxResolveResult], None] | None = None,
    ) -> InboxResolveResult:
        """Atomically verify pins, spool, coverage, and commit display-bound gate resolution."""
        if not isinstance(actor, Principal):
            raise InboxResolveError(ERR_UNAUTHORIZED, "Principal required")
        validate_opaque_id(actor.identifier, label="actor.identifier")
        _validate_resolve_command(cmd)
        note_clean = validate_resolution_note(cmd.note)
        note_digest = hashlib.sha256(note_clean.encode(_UTF8)).hexdigest() if note_clean else None
        self._engine.assert_store_not_degraded()

        decision_now_us: int | None = None
        rejection: _ResolveReject | None = None
        result: InboxResolveResult | None = None
        precheck: _SpoolPrecheck | None = None
        needs_spool = False
        spool_run_id: str | None = None

        with self._decision_mutex:
            try:
                needs_spool, spool_run_id, decision_now_us = self._section1_precheck_under_mutex(
                    actor=actor, session=session, cmd=cmd
                )
                if not needs_spool:
                    with self._store.write_tx() as conn:
                        decision_now_us = read_host_wall_us(self._clock, label="decision_now_us")
                        result = self._resolve_item_in_tx(
                            conn,
                            actor=actor,
                            session=session,
                            cmd=cmd,
                            note_clean=note_clean,
                            note_digest=note_digest,
                            precheck=None,
                            decision_now_us=decision_now_us,
                            on_commit_in_tx=on_commit_in_tx,
                        )
                    self.ledger.evict_item(cmd.item_id)
            except _ResolveReject as rej:
                rejection = rej

        if rejection is None and needs_spool:
            precheck = self._hash_spool_outside_mutex(spool_run_id, cmd.item_id)
            try:
                with self._decision_mutex:
                    try:
                        if not self._check_session_active(actor, session):
                            raise _ResolveReject(ERR_SESSION_FENCED, "post_precheck_fence")
                        with self._store.write_tx() as conn:
                            decision_now_us = read_host_wall_us(self._clock, label="decision_now_us")
                            result = self._resolve_item_in_tx(
                                conn,
                                actor=actor,
                                session=session,
                                cmd=cmd,
                                note_clean=note_clean,
                                note_digest=note_digest,
                                precheck=precheck,
                                decision_now_us=decision_now_us,
                                on_commit_in_tx=on_commit_in_tx,
                            )
                        self.ledger.evict_item(cmd.item_id)
                    except _ResolveReject as rej:
                        rejection = rej
            finally:
                _close_spool_precheck(precheck)

        if rejection is not None:
            self._record_rejected_audit(
                actor=actor,
                session=session,
                cmd=cmd,
                note_digest=note_digest,
                reason_code=rejection.reason_code,
                detail_code=rejection.detail_code,
                now_us=(
                    decision_now_us
                    if decision_now_us is not None
                    else read_host_wall_us(self._clock, label="now_us")
                ),
            )
            raise InboxResolveError(rejection.reason_code, rejection.detail_code)
        if result is None:
            raise InboxResolveError("RESOLVE_INTERNAL_ERROR", "Missing resolve result")
        return result

    def _resolve_item_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        actor: Principal,
        session: InboxSession,
        cmd: InboxResolveCommand,
        note_clean: str | None,
        note_digest: str | None,
        precheck: _SpoolPrecheck | None,
        decision_now_us: int,
        on_commit_in_tx: Callable[[sqlite3.Connection, InboxResolveResult], None] | None = None,
    ) -> InboxResolveResult:
        self._engine.assert_store_not_degraded()
        if not self._check_session_active(actor, session):
            raise _ResolveReject(ERR_SESSION_FENCED, "in_txn_fence")
        target = _classify_and_authorize_in_tx(conn, actor=actor, cmd=cmd)
        bad_time_field = _inbox_row_out_of_range_time_field(conn, target.item)
        if bad_time_field is not None:
            raise _ResolveReject(ERR_INTERNAL, _host_time_us_limit_message(bad_time_field))
        verified_digest = _check_click_binding_in_tx(conn, target, cmd)

        # Ruling 6.7 rows 1-3 (awakeable origin, audience, state, expiry)
        awk = _check_awakeable_rows_1_to_3_in_tx(
            conn,
            actor=actor,
            item=target.item,
            schema_mode=target.schema_mode,
            is_anomaly=target.is_anomaly,
            decision_now_us=decision_now_us,
        )
        # Ruling 6.7 rows 4-8 (run exists, not paused, running, full lease, lane/step match)
        try:
            run, lane, step = self._engine.verify_gate_run_lease_and_lane_in_tx(
                conn,
                aw=awk,
                awakeable_token_hash=str(awk["token_hash"]),
                now_us=decision_now_us,
            )
        except WorkflowError as exc:
            raise _ResolveReject(exc.code, exc.detail or exc.code) from exc

        snapshot_pin: GateSnapshotPin | None = None
        observed_pins: dict[str, Any] | None = None
        if target.is_anomaly:
            observed_pins = _build_observed_pins(target.item)
        elif target.gate_kind == "code_review":
            _check_lane_pins_in_tx(lane, target.item, anomaly_non_approving=False)
            cls = target.classification
            # A normal code_review classification always carries the recomputed pin and evidence.
            assert cls is not None and cls.recomputed_pin_v2 is not None and cls.evidence_obj is not None
            snapshot_pin, observed_pins = self._verify_resolve_pins_and_coverage(
                _PinVerifySpec(
                    item=target.item,
                    lane=lane,
                    awk=awk,
                    session=session,
                    cmd=cmd,
                    canonical_action=target.canonical_action,
                    recomputed_pin_v2=cls.recomputed_pin_v2,
                    evidence_obj=cls.evidence_obj,
                    precheck=precheck,
                )
            )

        # Ruling 6.7 rows 9-10 + Ruling 6.8 (snapshot integrity, plan-derived gate_kind,
        # verified GateSnapshotPin for approving action on require_commit_pin, action/edge)
        try:
            self._engine.verify_gate_plan_and_state_in_tx(
                conn,
                run=run,
                step=step,
                action_id=target.canonical_action,
                expected_gate_kind=target.gate_kind,
                verified_snapshot_pin=(snapshot_pin is not None),
            )
        except WorkflowError as exc:
            raise _ResolveReject(exc.code, exc.detail or exc.code) from exc

        snap_row = conn.execute(
            "SELECT spec_digest FROM workflow_spec_snapshots WHERE workflow_plan_digest = ?",
            (str(run["workflow_plan_digest"]),),
        ).fetchone()
        # verify_gate_plan_and_state_in_tx has just loaded this snapshot's plan body.
        assert snap_row is not None
        run_with_spec = {**run, "spec_digest": str(snap_row["spec_digest"])}

        res = self._commit_resolved_gate_in_tx(
            conn,
            _ResolveCommitSpec(
                actor=actor,
                session=session,
                item=target.item,
                run=run_with_spec,
                cmd=cmd,
                canonical_action=target.canonical_action,
                target_lane_seq=int(awk[_COL_EXPECTED_LANE_SEQ]),
                note_clean=note_clean,
                note_digest=note_digest,
                snapshot_pin=snapshot_pin,
                observed_pins=observed_pins,
                anomaly_non_approving=target.is_anomaly,
                decision_now_us=decision_now_us,
            ),
            awk=awk,
            gate_kind=target.gate_kind,
            verified_content_digest=verified_digest,
        )
        if on_commit_in_tx is not None:
            on_commit_in_tx(conn, res)
        return res

    def _verify_resolve_pins_and_coverage(
        self,
        spec: _PinVerifySpec,
    ) -> tuple[GateSnapshotPin | None, dict[str, Any] | None]:
        snapshot_pin, stamp = _verify_pins_and_spool_in_tx(
            item=spec.item,
            lane=spec.lane,
            awk=spec.awk,
            cmd=spec.cmd,
            recomputed_pin_v2=spec.recomputed_pin_v2,
            evidence_obj=spec.evidence_obj,
            precheck=spec.precheck,
            expected_uid=self._expected_uid,
        )
        if spec.canonical_action in APPROVING_GATE_ACTIONS:
            # A verified spool stamp never has an empty diff (the manifest check refuses it).
            diff_size = stamp.file_stats[_BASE_DIFF_NAME][2]
            if (
                bool(spec.evidence_obj.get("content_too_large", False))
                or diff_size > MAX_DASHBOARD_ARTIFACT_BYTES
                or stamp.total_pages > MAX_APPROVABLE_PAGES
            ):
                raise _ResolveReject(
                    ERR_CONTENT_TOO_LARGE_NO_APPROVE, "spool_exceeds_approvable_bound"
                )
            if not self.ledger.has_full_coverage(
                session_id=spec.session.session_id,
                session_generation=spec.session.session_generation,
                item_id=str(spec.item["item_id"]),
                item_revision=int(spec.item["item_revision"]),
                artifact_digest=str(spec.item["expected_artifact_digest"]),
                total_pages=stamp.total_pages,
            ):
                raise _ResolveReject(ERR_EVIDENCE_NOT_VIEWED, "incomplete_evidence_pages")
        return snapshot_pin, None

    def _commit_resolved_gate_in_tx(
        self,
        conn: sqlite3.Connection,
        spec: _ResolveCommitSpec,
        *,
        awk: Mapping[str, Any],
        gate_kind: str,
        verified_content_digest: str,
    ) -> InboxResolveResult:
        item = spec.item
        cmd = spec.cmd
        aw_token_hash = str(awk["token_hash"])
        aw_run_id = str(awk["run_id"])
        aw_lane_key = str(awk["lane_key"])
        aw_step_id = str(awk["step_id"])
        aw_lane_seq = int(awk[_COL_EXPECTED_LANE_SEQ])

        awk_cur = conn.execute(
            """
            UPDATE workflow_awakeables
               SET consumed_at_us = ?
             WHERE token_hash = ?
               AND allowed_resolver_role = ?
               AND consumed_at_us IS NULL
               AND invalidated_at_us IS NULL
               AND expires_at_us > ?
            """,
            (spec.decision_now_us, aw_token_hash, str(awk["allowed_resolver_role"]), spec.decision_now_us),
        )
        if awk_cur.rowcount != 1:
            raise _ResolveReject(ERR_STEP_SUPERSEDED, "awakeable_race")

        old_rev = int(item["item_revision"])
        new_rev = old_rev + 1
        full_item_row = conn.execute(_SQL_SELECT_ITEM, (cmd.item_id,)).fetchone()
        new_pin = (
            compute_repinned_v2_if_valid_in_tx(conn, dict(full_item_row), new_item_revision=new_rev)
            if full_item_row is not None
            else str(item["review_pin_v2_sha256"])
        )
        item_cur = conn.execute(
            """
            UPDATE human_inbox_items
               SET status = 'resolved',
                   snooze_until_us = NULL,
                   item_revision = ?,
                   review_pin_v2_sha256 = ?,
                   resolution_decision = ?,
                   resolution_note = ?,
                   resolved_by = ?,
                   updated_at_us = ?
             WHERE item_id = ? AND item_revision = ? AND status = 'open'
            """,
            (
                new_rev,
                new_pin,
                spec.canonical_action,
                spec.note_clean,
                spec.actor.identifier,
                spec.decision_now_us,
                cmd.item_id,
                old_rev,
            ),
        )
        if item_cur.rowcount != 1:
            raise _ResolveReject(ERR_STALE_ITEM_REVISION, "concurrent_update")
        conn.execute(_SQL_BUMP_INBOX_SEQ)

        audit_session_id = spec.session.session_audit_id or spec.session.session_id
        verified_pins_dict: dict[str, Any] | None = None
        if spec.snapshot_pin is not None:
            verified_pins_dict = {
                "verified_artifact_digest": spec.snapshot_pin.artifact_digest,
                "verified_base_commit_sha": spec.snapshot_pin.base_commit_sha,
                "verified_commit_sha": spec.snapshot_pin.commit_sha,
                "verified_diff_digest": spec.snapshot_pin.diff_digest,
                "verified_repo_id": spec.snapshot_pin.repo_id,
                "verified_spool_relpath": spec.snapshot_pin.spool_relpath,
                "verified_tree_oid": spec.snapshot_pin.tree_oid,
            }
        verified_pin_v2: str | None = (
            None
            if spec.anomaly_non_approving or gate_kind != "code_review"
            else str(item["review_pin_v2_sha256"])
        )
        receipt_payload: dict[str, Any] = {
            "action_id": spec.canonical_action,
            "awakeable_token_hash": aw_token_hash,
            "decided_at_us": spec.decision_now_us,
            "expected_lane_seq": aw_lane_seq,
            "item_id": cmd.item_id,
            "lane_key": aw_lane_key,
            "operator_principal": spec.actor.identifier,
            "operator_session_audit_id": audit_session_id,
            "pin_anomaly_recovery": spec.anomaly_non_approving,
            "resolution_note_digest": spec.note_digest,
            "spec_digest": str(spec.run["spec_digest"]),
            "step_id": aw_step_id,
            "verified_content_digest": verified_content_digest,
            "verified_item_revision": old_rev,
            "verified_review_pin_v2_sha256": verified_pin_v2,
            "workflow_run_id": aw_run_id,
        }
        if verified_pins_dict is not None:
            receipt_payload.update(verified_pins_dict)
        if spec.observed_pins is not None:
            receipt_payload.update(dict(spec.observed_pins))
        receipt_digest = domain_sha256(RECEIPT_DIGEST_DOMAIN, receipt_payload)
        audit_detail = {**receipt_payload, "receipt_digest": receipt_digest}
        audit_entry_hash = append_audit_log_in_tx(
            conn,
            actor=spec.actor.identifier,
            action="HumanDecisionReceipt",
            target=f"{_TARGET_INBOX_ITEM_PREFIX}{cmd.item_id}",
            outcome=spec.canonical_action,
            detail=audit_detail,
            now_us=spec.decision_now_us,
        )
        append_workflow_event_in_tx(
            conn,
            run_id=aw_run_id,
            event_type="human_inbox_resolved",
            lane_key=aw_lane_key,
            step_id=aw_step_id,
            payload={
                "action_id": spec.canonical_action,
                "item_id": cmd.item_id,
                "pin_anomaly_recovery": spec.anomaly_non_approving,
                "receipt_digest": receipt_digest,
            },
            now_us=spec.decision_now_us,
        )
        transition = self._engine.consume_gate_in_tx(
            conn,
            run_id=aw_run_id,
            lane_key=aw_lane_key,
            step_id=aw_step_id,
            awakeable_token_hash=aw_token_hash,
            action_id=spec.canonical_action,
            now_us=spec.decision_now_us,
            receipt_digest=receipt_digest,
            expected_gate_kind=gate_kind,
            verified_snapshot_pin=(spec.snapshot_pin is not None),
        )
        receipt = HumanDecisionReceipt(
            receipt_digest=receipt_digest,
            audit_entry_hash=audit_entry_hash,
            item_id=cmd.item_id,
            verified_item_revision=old_rev,
            verified_content_digest=verified_content_digest,
            verified_review_pin_v2_sha256=verified_pin_v2,
            workflow_run_id=aw_run_id,
            lane_key=aw_lane_key,
            step_id=aw_step_id,
            expected_lane_seq=aw_lane_seq,
            awakeable_token_hash=aw_token_hash,
            action_id=spec.canonical_action,
            operator_principal=spec.actor.identifier,
            operator_session_audit_id=audit_session_id,
            resolution_note_digest=spec.note_digest,
            decided_at_us=spec.decision_now_us,
            pin_anomaly_recovery=spec.anomaly_non_approving,
            verified_pins=verified_pins_dict,
            observed_pins=dict(spec.observed_pins) if spec.observed_pins is not None else None,
        )
        return InboxResolveResult(
            item_id=cmd.item_id,
            new_item_revision=new_rev,
            action_id=spec.canonical_action,
            receipt=receipt,
            snapshot_pin=spec.snapshot_pin,
            transition=transition,
            invalidated_item_ids=(cmd.item_id,),
        )
