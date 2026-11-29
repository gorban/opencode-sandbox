"""Tier-B Human Inbox store, EvidenceCoverageLedger, artifact paging, and display-bound resolve."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
from typing import Any, Literal

from oc_workflow.canonical import (
    canonical_json_bytes,
    canonical_json_str,
    check_no_control_or_bidi,
    domain_sha256,
    require_strict_int,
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
    ERR_RUN_PAUSED,
    ERR_STALE_ITEM_REVISION,
    ERR_STEP_SUPERSEDED,
    ERR_TARGET_CHANGED,
    ERR_UNAUTHORIZED,
    GatePostError,
    InboxResolveError,
    WorkflowSchemaError,
    WorkspaceProbeError,
)
from oc_workflow.ports import ClockPort, Principal, Role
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
    verify_spool_unchanged_in_tx,
)
from oc_workflow.store import (
    WorkflowStore,
    append_audit_log_in_tx,
    append_workflow_event_in_tx,
    supersede_gate_in_tx,
)

REVIEW_PIN_V2_DOMAIN = "oc-n3-inbox-review-pin-v2:"
RECEIPT_DIGEST_DOMAIN = "oc-n3-human-decision-receipt-v1:"
GATE_DEDUPE_DOMAIN = "oc-inbox-gate-dedupe-v1:"

APPROVING_GATE_ACTIONS: frozenset[str] = frozenset({"approve", "mark_reviewed"})
NON_APPROVING_GATE_ACTIONS: frozenset[str] = frozenset({"request_changes", "reject"})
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
ERR_INVALID_ACTION_FOR_REVISION = "INVALID_ACTION_FOR_REVISION"
ERR_INVALID_NOTE = "INVALID_RESOLUTION_NOTE"

_UTF8 = "utf-8"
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

REVIEW_PIN_V2_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "run_id",
        "lane_key",
        "step_id",
        "spec_digest",
        "workflow_plan_digest",
        "item_id",
        "item_revision",
        "content_digest",
        "expected_lane_seq",
        "expected_repo_id",
        "expected_base_commit_sha",
        "expected_commit_sha",
        "expected_tree_oid",
        "diff_digest",
        "expected_artifact_digest",
        "total_pages",
        "target_addr",
        "target_incarnation_id",
        "actions",
    }
)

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
_ZERO_WIDTH_CODEPOINTS = frozenset({0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF})
_BIDI_RANGES = (
    (0x061C, 0x061C),
    (0x200E, 0x200F),
    (0x202A, 0x202E),
    (0x2066, 0x2069),
)
_BIDI_CODEPOINTS: frozenset[int] = frozenset(
    code for lo, hi in _BIDI_RANGES for code in range(lo, hi + 1)
)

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
    """Input payload for posting a pinned Wave 1 human gate into human_inbox_items."""

    run_id: str
    lane_key: str
    step_id: str
    expected_lane_seq: int
    item_id: str
    title: str
    summary_md: str
    evidence: Mapping[str, Any]
    actions: tuple[str, ...]
    spool: SpoolPinRecord
    gate_ttl_us: int
    on_timeout: Literal["fail", "cancel", "escalate"] = "fail"
    owner_scope: str | None = None
    dedupe_key: str | None = None
    severity: Literal["low", "normal", "high", "critical"] = "high"
    priority_rank: int = 80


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
    """Closed 9-field code_review display binding (zero optional pins, zero seq alias)."""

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
class InboxResolveCommand:
    """Display-bound operator command submitted to resolve_item."""

    item_id: str
    owner_scope: str
    action_id: str
    pins: CodeReviewPinAssertion
    note: str | None = None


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
    anomaly_non_approving: bool
    is_anomaly: bool
    recomputed_pin_v2: str | None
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


def compute_gate_dedupe_and_item_id(
    run_id: str,
    lane_key: str,
    step_id: str,
    expected_lane_seq: int,
) -> tuple[str, str]:
    """Derive deterministic dedupe_key and gate_<24-hex> item_id for a lane step."""
    require_strict_int(expected_lane_seq, label="expected_lane_seq", min_value=1)
    dedupe_key = domain_sha256(
        GATE_DEDUPE_DOMAIN,
        {
            "expected_lane_seq": expected_lane_seq,
            "lane_key": lane_key,
            "run_id": run_id,
            "step_id": step_id,
        },
    )
    return dedupe_key, f"gate_{dedupe_key[:24]}"


def compute_content_digest(
    title: str,
    summary_md: str,
    evidence: Mapping[str, Any] | str,
    actions: Sequence[Mapping[str, Any]] | str,
) -> str:
    """Compute canonical SHA-256 content_digest over displayed gate fields."""
    evidence_json = evidence if type(evidence) is str else canonical_json_str(dict(evidence))
    actions_json = actions if type(actions) is str else canonical_json_str(list(actions))
    payload = {
        "actions_json": actions_json,
        "evidence_json": evidence_json,
        "summary_md": summary_md,
        "title": title,
    }
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def compute_review_pin_v2_sha256(pin_payload: Mapping[str, Any]) -> str:
    """Compute domain-separated review_pin_v2_sha256 binding target & snapshot pins."""
    if not isinstance(pin_payload, Mapping):
        raise WorkflowSchemaError("INVALID_REVIEW_PIN", "pin_payload must be a mapping")
    if "expected_workflow_seq" in pin_payload:
        raise WorkflowSchemaError(
            "UNSUPPORTED_PIN_ALIAS",
            "expected_workflow_seq alias is forbidden; use expected_lane_seq",
        )
    keys = set(pin_payload.keys())
    missing = sorted(REVIEW_PIN_V2_REQUIRED_KEYS - keys)
    extra = sorted(keys - REVIEW_PIN_V2_REQUIRED_KEYS)
    if missing or extra:
        raise WorkflowSchemaError(
            "INVALID_REVIEW_PIN",
            f"pin_payload keys mismatch (missing={missing}, extra={extra})",
        )
    raw_actions = pin_payload["actions"]
    actions_list = list(raw_actions) if isinstance(raw_actions, (list, tuple)) else raw_actions
    normalized = {
        "actions": actions_list,
        "content_digest": pin_payload["content_digest"],
        "diff_digest": pin_payload["diff_digest"],
        "expected_artifact_digest": pin_payload["expected_artifact_digest"],
        "expected_base_commit_sha": pin_payload["expected_base_commit_sha"],
        "expected_commit_sha": pin_payload["expected_commit_sha"],
        "expected_lane_seq": pin_payload["expected_lane_seq"],
        "expected_repo_id": pin_payload["expected_repo_id"],
        "expected_tree_oid": pin_payload["expected_tree_oid"],
        "item_id": pin_payload["item_id"],
        "item_revision": pin_payload["item_revision"],
        "lane_key": pin_payload["lane_key"],
        "run_id": pin_payload["run_id"],
        "spec_digest": pin_payload["spec_digest"],
        "step_id": pin_payload["step_id"],
        "target_addr": pin_payload["target_addr"],
        "target_incarnation_id": pin_payload["target_incarnation_id"],
        "total_pages": pin_payload["total_pages"],
        "workflow_plan_digest": pin_payload["workflow_plan_digest"],
    }
    return domain_sha256(REVIEW_PIN_V2_DOMAIN, normalized)


def _is_forbidden_note_char(ch: str) -> bool:
    code = ord(ch)
    if 0xD800 <= code <= 0xDFFF or code == 0 or code == 0x7F or 0x80 <= code <= 0x9F:
        return True
    if code < 0x20 and ch not in ("\n", "\t"):
        return True
    if code in _ZERO_WIDTH_CODEPOINTS:
        return True
    return any(lo <= code <= hi for lo, hi in _BIDI_RANGES)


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
    for ch in normalized:
        if _is_forbidden_note_char(ch):
            raise InboxResolveError(
                ERR_INVALID_NOTE,
                f"resolution note contains forbidden codepoint U+{ord(ch):04X}",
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


def _is_forbidden_codepoint(code: int, *, allow_multiline: bool) -> bool:
    if (
        code in _BIDI_CODEPOINTS
        or code in _ZERO_WIDTH_CODEPOINTS
        or 0x7F <= code <= 0x9F
        or 0xD800 <= code <= 0xDFFF
    ):
        return True
    if code < 0x20:
        return not (allow_multiline and code in (0x09, 0x0A))
    return False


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
    """Stage-1 scrub preserving \\n and \\t while stripping escapes/control/C1/BiDi/ZW/surrogates."""
    no_esc = _strip_escape_sequences(text).replace("\r\n", "\n")
    return "".join(ch for ch in no_esc if not _is_forbidden_codepoint(ord(ch), allow_multiline=True))


def _scrub_single_line_text(text: str) -> str:
    """Stage-1 single-line scrub collapsing whitespace and stripping all control/C1/BiDi/ZW."""
    no_esc = _strip_escape_sequences(text)
    collapsed = (
        no_esc.replace("\r\n", " ")
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("\t", " ")
    )
    return "".join(
        ch for ch in collapsed if not _is_forbidden_codepoint(ord(ch), allow_multiline=False)
    )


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


def _step_scrub_char(stack: list[int], out: list[str], ch: str) -> None:
    code = ord(ch)
    while stack:
        if _advance_escape_stack(stack, code):
            return
    intro = _C1_INTRODUCERS.get(code)
    if intro is not None:
        stack.append(intro)
    elif not _is_forbidden_codepoint(code, allow_multiline=True):
        out.append(ch)


def _scrub_multiline_tracked(text: str, page_start: int, page_end: int) -> tuple[str, int, int]:
    """Stage-1 scrub across full diff while tracking [page_start, page_end) slice bounds."""
    out: list[str] = []
    stack: list[int] = []
    new_start: int | None = None
    new_end: int | None = None
    for idx, ch in enumerate(text):
        if idx == page_start:
            new_start = len(out)
        if idx == page_end:
            new_end = len(out)
        _step_scrub_char(stack, out, ch)
    final_len = len(out)
    return (
        "".join(out),
        final_len if new_start is None else new_start,
        final_len if new_end is None else new_end,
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
    return current[lo:hi]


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
            if key not in self._hits and len(self._hits) >= _REJECT_AUDIT_MAX_KEYS:
                return False
            if (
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


def _detect_row_pin_anomaly(
    row: Mapping[str, Any],
    recomputed_content: str,
    evidence_obj: Mapping[str, Any] | None,
    *,
    spec_digest: object = None,
    workflow_plan_digest: object = None,
) -> tuple[bool, str | None, str | None]:
    if evidence_obj is None:
        return True, "evidence_json_malformed", None
    if bool(evidence_obj.get("pin_anomaly", False)):
        return True, "marked_pin_anomaly", None
    try:
        recomputed_pin_v2 = _compute_row_pin_v2(
            row,
            recomputed_content,
            evidence_obj,
            spec_digest=spec_digest,
            workflow_plan_digest=workflow_plan_digest,
        )
    except (WorkflowSchemaError, KeyError, TypeError):
        return True, "pin_payload_malformed", None
    if not _safe_str_equal(recomputed_pin_v2, row["review_pin_v2_sha256"]):
        return True, "review_pin_v2_mismatch", recomputed_pin_v2
    return False, None, recomputed_pin_v2


def _project_inbox_row(row: Mapping[str, Any]) -> dict[str, Any]:
    parsed_evidence = _safe_parse_json_object(row["evidence_json"])
    parsed_actions = _safe_parse_json_list(row["actions_json"])
    malformed_meta = parsed_evidence is None or parsed_actions is None
    evidence_obj = parsed_evidence if parsed_evidence is not None else {}
    actions_list = parsed_actions if parsed_actions is not None else []
    recomputed_content = compute_content_digest(
        str(row["title"]),
        str(row["summary_md"]),
        str(row["evidence_json"]),
        str(row["actions_json"]),
    )
    content_ok = not malformed_meta and _safe_str_equal(recomputed_content, row["content_digest"])
    pin_anomaly, anomaly_reason, _ = _detect_row_pin_anomaly(
        row, recomputed_content, parsed_evidence
    )
    content_too_large = bool(evidence_obj.get("content_too_large", False))
    wire_status = db_status_to_wire(str(row["status"]))
    pin_verified = content_ok and not pin_anomaly
    review_ready = (
        wire_status == "pending"
        and pin_verified
        and not content_too_large
        and bool(evidence_obj.get("review_ready", True))
    )
    return {
        "item_id": str(row["item_id"]),
        "item_revision": int(row["item_revision"]),
        "status": wire_status,
        "db_status": str(row["status"]),
        "kind": str(row["kind"]),
        "severity": str(row["severity"]),
        "priority_rank": int(row["priority_rank"]),
        "owner_scope": str(row["owner_scope"]),
        "source_kind": str(row["source_kind"]),
        "source_id": str(row["source_id"]),
        "source_label": str(row["source_label"]),
        "lane_paused": bool(row["lane_paused"]),
        "workflow_run_id": row["workflow_run_id"],
        "lane_key": row["lane_key"],
        "step_id": row["step_id"],
        "target_addr": row["target_addr"],
        "target_incarnation_id": row["target_incarnation_id"],
        "title": _redact_sensitive_text(_scrub_single_line_text(str(row["title"]))),
        "summary_md": _redact_sensitive_text(_scrub_multiline_text(str(row["summary_md"]))),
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
        "pin_verified": pin_verified,
        "pin_anomaly": pin_anomaly,
        "anomaly_reason": anomaly_reason,
        "review_ready": review_ready,
        "snooze_until_us": row["snooze_until_us"],
        "created_at_us": int(row["created_at_us"]),
        "updated_at_us": int(row["updated_at_us"]),
    }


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


def _validate_gate_post_request(req: GatePostRequest, now_us: int) -> tuple[bool, tuple[str, ...], str]:
    require_strict_int(now_us, label="now_us", min_value=0)
    require_strict_int(req.expected_lane_seq, label="expected_lane_seq", min_value=1)
    require_strict_int(req.gate_ttl_us, label="gate_ttl_us", min_value=1)
    require_strict_int(req.priority_rank, label="priority_rank", min_value=0, max_value=100)
    try:
        validate_gate_item_id(req.item_id)
    except WorkspaceProbeError as exc:
        raise GatePostError("INVALID_GATE_ITEM_ID", str(exc)) from exc
    if req.on_timeout not in _VALID_ON_TIMEOUT:
        raise GatePostError("INVALID_ON_TIMEOUT", f"Unsupported on_timeout: {req.on_timeout!r}")
    if req.severity not in _VALID_SEVERITIES:
        raise GatePostError("INVALID_SEVERITY", f"Unsupported severity: {req.severity!r}")
    _validate_gate_post_text_and_actions(req)
    spool = req.spool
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
) -> tuple[str, tuple[Any, ...]]:
    where_clauses = ["i.owner_scope = ?"]
    params: list[Any] = [owner_scope]
    if db_status is not None:
        where_clauses.append("i.status = ?")
        params.append(db_status)
    if parsed_cursor is not None:
        c_prio, c_seq, c_id = parsed_cursor
        where_clauses.append(
            """(
                i.priority_rank < ?
                OR (
                    i.priority_rank = ?
                    AND (
                        COALESCE(i.expected_lane_seq, 9223372036854775807) > ?
                        OR (
                            COALESCE(i.expected_lane_seq, 9223372036854775807) = ?
                            AND i.item_id > ?
                        )
                    )
                )
            )"""
        )
        params.extend((c_prio, c_prio, c_seq, c_seq, c_id))
    params.append(limit + 1)
    sql = (
        "SELECT i.*, r.workflow_plan_digest AS run_workflow_plan_digest, "
        "       s.spec_digest AS run_spec_digest "
        "  FROM human_inbox_items i "
        "  LEFT JOIN workflow_runs r ON r.run_id = i.workflow_run_id "
        "  LEFT JOIN workflow_spec_snapshots s "
        "    ON s.workflow_plan_digest = r.workflow_plan_digest "
        f" WHERE {' AND '.join(where_clauses)} "
        " ORDER BY i.priority_rank DESC, "
        "          COALESCE(i.expected_lane_seq, 9223372036854775807) ASC, "
        "          i.item_id ASC "
        " LIMIT ?"
    )
    return sql, tuple(params)


def _resolve_target_lane_seq(
    item: Mapping[str, Any],
    cmd: InboxResolveCommand,
    *,
    anomaly_non_approving: bool,
) -> int:
    if not anomaly_non_approving:
        return cmd.pins.expected_lane_seq
    raw_seq = item[_COL_EXPECTED_LANE_SEQ]
    if type(raw_seq) is not int or raw_seq < 1:
        raise _ResolveReject(ERR_STEP_SUPERSEDED, "malformed_expected_lane_seq")
    return raw_seq


def _validate_resolve_command(cmd: InboxResolveCommand) -> None:
    if not isinstance(cmd, InboxResolveCommand):
        raise InboxResolveError("INVALID_RESOLVE_COMMAND", "cmd must be InboxResolveCommand")
    validate_opaque_id(cmd.item_id, label="item_id")
    if type(cmd.owner_scope) is not str or not cmd.owner_scope.strip():
        raise InboxResolveError(ERR_UNAUTHORIZED, _MSG_OWNER_SCOPE_REQUIRED)
    if type(cmd.action_id) is not str or not cmd.action_id:
        raise InboxResolveError(ERR_INVALID_ACTION_FOR_REVISION, "action_id must be non-empty str")
    pins = cmd.pins
    if not isinstance(pins, CodeReviewPinAssertion):
        raise InboxResolveError(ERR_TARGET_CHANGED, "pins must be CodeReviewPinAssertion")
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


def _check_run_eligible_in_tx(
    conn: sqlite3.Connection,
    run_id: str,
    decision_now_us: int,
) -> dict[str, Any]:
    run = conn.execute(
        """
        SELECT r.run_id, r.status, r.pause_reasons_json,
               r.workflow_plan_digest, r.lease_expires_at_us, s.spec_digest
          FROM workflow_runs r
          JOIN workflow_spec_snapshots s ON s.workflow_plan_digest = r.workflow_plan_digest
         WHERE r.run_id = ?
        """,
        (run_id,),
    ).fetchone()
    if run is None:
        raise _ResolveReject(ERR_STEP_SUPERSEDED, "run_missing")
    if str(run["status"]) == "paused" or str(run["pause_reasons_json"]) != _EMPTY_JSON_ARRAY:
        raise _ResolveReject(ERR_RUN_PAUSED, "run_paused")
    if str(run["status"]) != "running":
        raise _ResolveReject(ERR_STEP_SUPERSEDED, "run_not_running")
    if int(run["lease_expires_at_us"]) <= decision_now_us:
        raise _ResolveReject(ERR_STEP_SUPERSEDED, "lease_expired")
    return dict(run)


def _check_item_status_and_content(
    item: Mapping[str, Any],
    cmd: InboxResolveCommand,
) -> tuple[str, dict[str, Any], str]:
    status = str(item["status"])
    if status == "superseded":
        raise _ResolveReject(ERR_STEP_SUPERSEDED, "item_superseded")
    if status == "expired":
        raise _ResolveReject(ERR_AWAKEABLE_EXPIRED, "item_expired")
    recomputed_content = compute_content_digest(
        str(item["title"]),
        str(item["summary_md"]),
        str(item["evidence_json"]),
        str(item["actions_json"]),
    )
    if (
        status != "open"
        or int(item["item_revision"]) != cmd.pins.displayed_item_revision
        or not _safe_str_equal(recomputed_content, item["content_digest"])
        or not _safe_str_equal(recomputed_content, cmd.pins.displayed_content_digest)
    ):
        raise _ResolveReject(ERR_STALE_ITEM_REVISION, "revision_or_content_mismatch")
    evidence_obj = _safe_parse_json_object(item["evidence_json"])
    if evidence_obj is None:
        raise _ResolveReject(ERR_STALE_ITEM_REVISION, "evidence_json_malformed")
    if cmd.action_id in APPROVING_GATE_ACTIONS and bool(evidence_obj.get("content_too_large", False)):
        raise _ResolveReject(ERR_CONTENT_TOO_LARGE_NO_APPROVE, "artifact_exceeds_approvable_bound")
    canonical_action = "approve" if cmd.action_id == "mark_reviewed" else cmd.action_id
    allowed_ids = set(_extract_action_ids(str(item["actions_json"]))) & set(
        WAVE1_HOST_GATE_ACTIONS.keys()
    )
    if canonical_action not in allowed_ids:
        raise _ResolveReject(ERR_INVALID_ACTION_FOR_REVISION, "action_not_in_revision")
    return recomputed_content, evidence_obj, canonical_action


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


def _check_awakeable_in_tx(
    conn: sqlite3.Connection,
    item: Mapping[str, Any],
    *,
    expected_lane_seq: int,
    decision_now_us: int,
) -> dict[str, Any]:
    awk = conn.execute(
        "SELECT * FROM workflow_awakeables WHERE token_hash = ?",
        (str(item["awakeable_ref"]),),
    ).fetchone()
    if (
        awk is None
        or str(awk["allowed_resolver_role"]) != _OPERATOR_ONLY
        or awk["consumed_at_us"] is not None
        or awk["invalidated_at_us"] is not None
        or str(awk["run_id"]) != str(item["workflow_run_id"])
        or str(awk["lane_key"]) != str(item["lane_key"])
        or str(awk["step_id"]) != str(item["step_id"])
        or int(awk[_COL_EXPECTED_LANE_SEQ]) != expected_lane_seq
    ):
        raise _ResolveReject(ERR_STEP_SUPERSEDED, "awakeable_inactive_or_invalidated")
    if decision_now_us >= int(awk["expires_at_us"]):
        raise _ResolveReject(ERR_AWAKEABLE_EXPIRED, "ttl_elapsed")
    return dict(awk)


def _check_lane_and_awakeable_in_tx(
    conn: sqlite3.Connection,
    item: Mapping[str, Any],
    *,
    expected_lane_seq: int,
    decision_now_us: int,
    anomaly_non_approving: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    lane = conn.execute(
        """
        SELECT active_step_id, lane_seq, status, awaiting_awakeable_ref,
               target_addr, target_incarnation_id,
               pinned_repo_id, pinned_base_commit_sha, pinned_commit_sha,
               pinned_tree_oid, pinned_artifact_digest, spool_relpath
          FROM workflow_lane_state
         WHERE run_id = ? AND lane_key = ?
        """,
        (str(item["workflow_run_id"]), str(item["lane_key"])),
    ).fetchone()
    if (
        lane is None
        or str(lane["status"]) != "lane_paused"
        or str(lane["active_step_id"]) != str(item["step_id"])
        or int(lane["lane_seq"]) != expected_lane_seq
        or lane["awaiting_awakeable_ref"] != item["awakeable_ref"]
        or int(item[_COL_EXPECTED_LANE_SEQ]) != expected_lane_seq
    ):
        raise _ResolveReject(ERR_STEP_SUPERSEDED, "lane_position_mismatch")
    lane_dict = dict(lane)
    _check_lane_pins_in_tx(lane_dict, item, anomaly_non_approving=anomaly_non_approving)
    awk_dict = _check_awakeable_in_tx(
        conn, item, expected_lane_seq=expected_lane_seq, decision_now_us=decision_now_us
    )
    return lane_dict, awk_dict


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
    ) -> PostedGateItem:
        """Atomically insert workflow_awakeables + human_inbox_items and pause the lane."""
        self._engine.assert_store_not_degraded()
        if not conn.in_transaction:
            raise GatePostError("TRANSACTION_REQUIRED", "post_gate_in_tx requires an active tx")
        content_too_large, effective_actions, evidence_json = _validate_gate_post_request(
            req, now_us
        )
        run = conn.execute(
            """
            SELECT r.status, r.pause_reasons_json, r.workflow_plan_digest,
                   r.lease_expires_at_us, r.lease_caps_json,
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
            or int(run["lease_expires_at_us"]) <= now_us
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
                req.run_id, req.lane_key, req.step_id, req.expected_lane_seq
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
        if (
            str(lane["status"]) != "lane_paused"
            or lane["awaiting_awakeable_ref"] != existing["awakeable_ref"]
            or not _safe_str_equal(existing["expected_artifact_digest"], req.spool.artifact_digest)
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
            total_pages=req.spool.total_pages,
            idempotent_replay=True,
            invalidated_item_ids=(),
        )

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
        if str(lane["status"]) != "active" or lane["awaiting_awakeable_ref"] is not None:
            raise GatePostError("LANE_NOT_ACTIVE", "Lane is not active for fresh gate posting")
        caps = json.loads(str(run["lease_caps_json"]))
        max_open = int(caps.get("max_open_inbox_items", 16))
        open_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM human_inbox_items WHERE workflow_run_id = ? AND status = 'open'",
            (req.run_id,),
        ).fetchone()
        if open_row is not None and int(open_row["cnt"]) >= max_open:
            raise GatePostError("MAX_OPEN_INBOX_ITEMS_EXCEEDED", "Open inbox item cap exceeded")

        token_hash = hashlib.sha256(secrets.token_hex(32).encode("ascii")).hexdigest()
        expires_at_us = now_us + req.gate_ttl_us
        spool = req.spool
        conn.execute(
            """
            INSERT INTO workflow_awakeables (
                token_hash, run_id, lane_key, step_id, expected_lane_seq, allowed_resolver_role,
                expected_repo_id, expected_base_commit_sha, expected_commit_sha, expected_tree_oid,
                expected_artifact_digest, on_timeout, created_at_us, expires_at_us,
                escalated_at_us, paused_remaining_ttl_us, consumed_at_us, invalidated_at_us
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL)
            """,
            (
                token_hash,
                req.run_id,
                req.lane_key,
                req.step_id,
                req.expected_lane_seq,
                _OPERATOR_ONLY,
                spool.repo_id,
                spool.base_commit_sha,
                spool.commit_sha,
                spool.tree_oid,
                spool.artifact_digest,
                req.on_timeout,
                now_us,
                expires_at_us,
            ),
        )
        declared_actions = [dict(WAVE1_HOST_GATE_ACTIONS[a]) for a in effective_actions]
        actions_json = canonical_json_str(declared_actions)
        content_digest = compute_content_digest(req.title, req.summary_md, evidence_json, actions_json)
        review_pin_v2 = compute_review_pin_v2_sha256(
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
            (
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
                spool.repo_id,
                spool.base_commit_sha,
                spool.commit_sha,
                spool.tree_oid,
                spool.diff_digest,
                spool.artifact_digest,
                spool.spool_relpath,
                now_us,
                now_us,
            ),
        )
        lane_cur = conn.execute(
            """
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
             WHERE run_id = ? AND lane_key = ? AND lane_seq = ? AND status = 'active'
            """,
            (
                token_hash,
                spool.repo_id,
                spool.base_commit_sha,
                spool.commit_sha,
                spool.tree_oid,
                spool.artifact_digest,
                spool.spool_relpath,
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
                "item_id": req.item_id,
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
                "item_id": req.item_id,
                "lane_key": req.lane_key,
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
            total_pages=spool.total_pages,
            idempotent_replay=False,
            invalidated_item_ids=(req.item_id,),
        )

    def post_gate(self, req: GatePostRequest) -> PostedGateItem:
        """Open BEGIN IMMEDIATE and post a pinned gate item."""
        self._engine.assert_store_not_degraded()
        with self._store.write_tx() as conn:
            now_us = self._clock.wall_us()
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
                now_us=self._clock.wall_us(),
                awakeable_ref=awakeable_ref,
            )
        with self._decision_mutex:
            for item_id in affected:
                self.ledger.evict_item(item_id)
        return tuple(affected)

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
        sql, params = _build_list_items_query(owner_scope, db_status, parsed_cursor, limit)
        with self._store.read_conn() as conn:
            seq_row = conn.execute("SELECT last_seq FROM human_inbox_seq WHERE id = 1").fetchone()
            snapshot_seq = int(seq_row["last_seq"]) if seq_row is not None else 0
            if expected_inbox_seq is not None and snapshot_seq != expected_inbox_seq:
                raise InboxResolveError(
                    ERR_CURSOR_SNAPSHOT_CHANGED,
                    "Inbox sequence changed since cursor snapshot",
                )
            rows = conn.execute(sql, params).fetchall()
        has_more = len(rows) > limit
        page_rows = rows[:limit]
        projected = tuple(_project_inbox_row(r) for r in page_rows)
        next_cursor: tuple[int, int, str] | None = None
        if has_more and page_rows:
            last_row = page_rows[-1]
            last_seq = (
                MAX_SQLITE_INT64
                if last_row[_COL_EXPECTED_LANE_SEQ] is None
                else int(last_row[_COL_EXPECTED_LANE_SEQ])
            )
            next_cursor = (int(last_row["priority_rank"]), last_seq, str(last_row[_COL_ITEM_ID]))
        return InboxListResult(
            snapshot_seq=snapshot_seq,
            items=projected,
            has_more=has_more,
            next_cursor=next_cursor,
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
            row = conn.execute(_SQL_SELECT_ITEM_WITH_RUN, (item_id,)).fetchone()
        if row is None or not _safe_str_equal(row["owner_scope"], owner_scope):
            raise InboxResolveError(ERR_UNAUTHORIZED, _MSG_ITEM_UNAUTHORIZED)
        return _project_inbox_row(row)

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
            owner_scope=owner_scope,
            item_id=item_id,
            blob_sha256=blob_sha256,
            expected_revision=item_revision,
        )
        evidence_obj = _safe_parse_json_object(item["evidence_json"])
        if evidence_obj is None:
            raise InboxResolveError(ERR_TARGET_CHANGED, "Item evidence_json is malformed")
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
        owner_scope: str,
        item_id: str,
        blob_sha256: str,
        expected_revision: int | None,
    ) -> dict[str, Any]:
        with self._store.read_conn() as conn:
            row = conn.execute(_SQL_SELECT_ITEM, (item_id,)).fetchone()
        if row is None or not _safe_str_equal(row["owner_scope"], owner_scope):
            raise InboxResolveError(ERR_UNAUTHORIZED, _MSG_ITEM_UNAUTHORIZED)
        status = str(row["status"])
        if status == "superseded":
            raise InboxResolveError(ERR_STEP_SUPERSEDED, "Item was superseded")
        if status == "expired":
            raise InboxResolveError(ERR_AWAKEABLE_EXPIRED, "Item expired")
        if status != "open":
            raise InboxResolveError(ERR_STALE_ITEM_REVISION, "Item is not open")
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
                live = conn.execute(_SQL_SELECT_ITEM, (item_id,)).fetchone()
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

    def _precheck_spool_outside_tx(self, cmd: InboxResolveCommand) -> _SpoolPrecheck | None:
        with self._store.read_conn() as conn:
            row = conn.execute(_SQL_SELECT_ITEM_WITH_RUN, (cmd.item_id,)).fetchone()
        if row is None or not _safe_str_equal(row["owner_scope"], cmd.owner_scope):
            return None
        if row["workflow_run_id"] is None or row["spool_relpath"] is None:
            return None
        evidence_obj = _safe_parse_json_object(row["evidence_json"])
        recomputed_content = compute_content_digest(
            str(row["title"]),
            str(row["summary_md"]),
            str(row["evidence_json"]),
            str(row["actions_json"]),
        )
        is_anomaly, _, _ = _detect_row_pin_anomaly(row, recomputed_content, evidence_obj)
        if is_anomaly and cmd.action_id in NON_APPROVING_GATE_ACTIONS:
            return None
        gates_fd = item_fd = -1
        try:
            gates_fd, item_fd = open_gate_spool_fds(
                self._state_root,
                str(row["workflow_run_id"]),
                cmd.item_id,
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
        if self._engine.is_store_degraded():
            return
        audit_session_id = (
            session.session_audit_id or session.session_id
            if isinstance(session, InboxSession)
            else _INVALID_SESSION_AUDIT_ID
        )
        if not self._reject_limiter.allow((audit_session_id, cmd.item_id, reason_code), now_us):
            return
        with self._store.write_tx() as conn:
            if self._engine.is_store_degraded():
                return
            append_audit_log_in_tx(
                conn,
                actor=actor.identifier,
                action="inbox_resolve_rejected",
                target=f"{_TARGET_INBOX_ITEM_PREFIX}{cmd.item_id}",
                outcome=reason_code,
                detail={
                    "action_id": cmd.action_id,
                    "detail_code": detail_code,
                    "displayed_item_revision": cmd.pins.displayed_item_revision,
                    "item_id": cmd.item_id,
                    "operator_principal": actor.identifier,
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
    ) -> InboxResolveResult:
        """Atomically verify pins, spool, coverage, and commit display-bound gate resolution."""
        _require_operator_actor(actor)
        _validate_resolve_command(cmd)
        note_clean = validate_resolution_note(cmd.note)
        note_digest = hashlib.sha256(note_clean.encode(_UTF8)).hexdigest() if note_clean else None
        self._engine.assert_store_not_degraded()

        if not self._check_session_active(actor, session):
            self._record_rejected_audit(
                actor=actor,
                session=session,
                cmd=cmd,
                note_digest=note_digest,
                reason_code=ERR_SESSION_FENCED,
                detail_code="pre_txn_fence",
                now_us=self._clock.wall_us(),
            )
            raise InboxResolveError(ERR_SESSION_FENCED, "pre_txn_fence")

        precheck = self._precheck_spool_outside_tx(cmd)
        decision_now_us: int | None = None
        rejection: _ResolveReject | None = None
        result: InboxResolveResult | None = None
        try:
            with self._decision_mutex:
                try:
                    if not self._check_session_active(actor, session):
                        raise _ResolveReject(ERR_SESSION_FENCED, "post_precheck_fence")
                    with self._store.write_tx() as conn:
                        decision_now_us = self._clock.wall_us()
                        result = self._resolve_item_in_tx(
                            conn,
                            actor=actor,
                            session=session,
                            cmd=cmd,
                            note_clean=note_clean,
                            note_digest=note_digest,
                            precheck=precheck,
                            decision_now_us=decision_now_us,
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
                now_us=decision_now_us if decision_now_us is not None else self._clock.wall_us(),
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
    ) -> InboxResolveResult:
        self._engine.assert_store_not_degraded()
        if not self._check_session_active(actor, session):
            raise _ResolveReject(ERR_SESSION_FENCED, "in_txn_fence")
        item = conn.execute(_SQL_SELECT_ITEM, (cmd.item_id,)).fetchone()
        if item is None or not _safe_str_equal(item["owner_scope"], cmd.owner_scope):
            raise _ResolveReject(ERR_UNAUTHORIZED, "item_missing_or_unauthorized")
        if (
            int(item["lane_paused"]) != 1
            or str(item["source_kind"]) != _HOST_WORKFLOW_ENGINE
            or item["awakeable_ref"] is None
        ):
            raise _ResolveReject(ERR_STEP_SUPERSEDED, "not_host_workflow_gate")
        if str(item["status"]) == "resolved":
            raise _ResolveReject(ERR_STALE_ITEM_REVISION, "item_already_resolved")
        if str(item["status"]) == "expired":
            raise _ResolveReject(ERR_AWAKEABLE_EXPIRED, "item_expired")

        run = _check_run_eligible_in_tx(conn, str(item["workflow_run_id"]), decision_now_us)
        recomputed_content, evidence_obj, canonical_action = _check_item_status_and_content(
            item, cmd
        )
        is_anomaly, _, recomputed_pin_v2 = _detect_row_pin_anomaly(
            item,
            recomputed_content,
            evidence_obj,
            spec_digest=run["spec_digest"],
            workflow_plan_digest=run["workflow_plan_digest"],
        )
        anomaly_non_approving = is_anomaly and canonical_action in NON_APPROVING_GATE_ACTIONS
        target_lane_seq = _resolve_target_lane_seq(
            item, cmd, anomaly_non_approving=anomaly_non_approving
        )
        lane, awk = _check_lane_and_awakeable_in_tx(
            conn,
            item,
            expected_lane_seq=target_lane_seq,
            decision_now_us=decision_now_us,
            anomaly_non_approving=anomaly_non_approving,
        )
        snapshot_pin, observed_pins = self._verify_resolve_pins_and_coverage(
            _PinVerifySpec(
                item=item,
                lane=lane,
                awk=awk,
                session=session,
                cmd=cmd,
                canonical_action=canonical_action,
                anomaly_non_approving=anomaly_non_approving,
                is_anomaly=is_anomaly,
                recomputed_pin_v2=recomputed_pin_v2,
                evidence_obj=evidence_obj,
                precheck=precheck,
            )
        )
        return self._commit_resolved_gate_in_tx(
            conn,
            _ResolveCommitSpec(
                actor=actor,
                session=session,
                item=item,
                run=run,
                cmd=cmd,
                canonical_action=canonical_action,
                target_lane_seq=target_lane_seq,
                note_clean=note_clean,
                note_digest=note_digest,
                snapshot_pin=snapshot_pin,
                observed_pins=observed_pins,
                anomaly_non_approving=anomaly_non_approving,
                decision_now_us=decision_now_us,
            ),
        )

    def _verify_resolve_pins_and_coverage(
        self,
        spec: _PinVerifySpec,
    ) -> tuple[GateSnapshotPin | None, dict[str, Any] | None]:
        if spec.anomaly_non_approving:
            return None, _build_observed_pins(spec.item)
        if spec.is_anomaly or spec.recomputed_pin_v2 is None:
            raise _ResolveReject(ERR_TARGET_CHANGED, "pin_anomaly_blocks_action")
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
            diff_size = stamp.file_stats[_BASE_DIFF_NAME][2]
            if diff_size <= 0:
                raise _ResolveReject(ERR_TARGET_CHANGED, "empty_diff_no_changes")
            if diff_size > MAX_DASHBOARD_ARTIFACT_BYTES or stamp.total_pages > MAX_APPROVABLE_PAGES:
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
    ) -> InboxResolveResult:
        item = spec.item
        cmd = spec.cmd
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
            (spec.decision_now_us, str(item["awakeable_ref"]), _OPERATOR_ONLY, spec.decision_now_us),
        )
        if awk_cur.rowcount != 1:
            raise _ResolveReject(ERR_STEP_SUPERSEDED, "awakeable_race")
        item_cur = conn.execute(
            """
            UPDATE human_inbox_items
               SET status = 'resolved',
                   snooze_until_us = NULL,
                   item_revision = item_revision + 1,
                   resolution_decision = ?,
                   resolution_note = ?,
                   resolved_by = ?,
                   updated_at_us = ?
             WHERE item_id = ? AND item_revision = ? AND status = 'open'
            """,
            (
                spec.canonical_action,
                spec.note_clean,
                spec.actor.identifier,
                spec.decision_now_us,
                cmd.item_id,
                int(item["item_revision"]),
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
            None if spec.anomaly_non_approving else str(item["review_pin_v2_sha256"])
        )
        receipt_payload: dict[str, Any] = {
            "action_id": spec.canonical_action,
            "awakeable_token_hash": str(item["awakeable_ref"]),
            "decided_at_us": spec.decision_now_us,
            "expected_lane_seq": spec.target_lane_seq,
            "item_id": cmd.item_id,
            "lane_key": str(item["lane_key"]),
            "operator_principal": spec.actor.identifier,
            "operator_session_audit_id": audit_session_id,
            "pin_anomaly_recovery": spec.anomaly_non_approving,
            "resolution_note_digest": spec.note_digest,
            "spec_digest": str(spec.run["spec_digest"]),
            "step_id": str(item["step_id"]),
            "verified_content_digest": str(item["content_digest"]),
            "verified_item_revision": int(item["item_revision"]),
            "verified_review_pin_v2_sha256": verified_pin_v2,
            "workflow_run_id": str(item["workflow_run_id"]),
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
            run_id=str(item["workflow_run_id"]),
            event_type="human_inbox_resolved",
            lane_key=str(item["lane_key"]),
            step_id=str(item["step_id"]),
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
            run_id=str(item["workflow_run_id"]),
            lane_key=str(item["lane_key"]),
            step_id=str(item["step_id"]),
            awakeable_token_hash=str(item["awakeable_ref"]),
            action_id=spec.canonical_action,
            now_us=spec.decision_now_us,
            receipt_digest=receipt_digest,
        )
        receipt = HumanDecisionReceipt(
            receipt_digest=receipt_digest,
            audit_entry_hash=audit_entry_hash,
            item_id=cmd.item_id,
            verified_item_revision=int(item["item_revision"]),
            verified_content_digest=str(item["content_digest"]),
            verified_review_pin_v2_sha256=verified_pin_v2,
            workflow_run_id=str(item["workflow_run_id"]),
            lane_key=str(item["lane_key"]),
            step_id=str(item["step_id"]),
            expected_lane_seq=spec.target_lane_seq,
            awakeable_token_hash=str(item["awakeable_ref"]),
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
            new_item_revision=int(item["item_revision"]) + 1,
            action_id=spec.canonical_action,
            receipt=receipt,
            snapshot_pin=spec.snapshot_pin,
            transition=transition,
            invalidated_item_ids=(cmd.item_id,),
        )
