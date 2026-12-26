"""Canonical JSON serialization, domain-separated hashing, and strict input validation."""

from collections.abc import Mapping, Sequence
import hashlib
import hmac
import json
import math
import re
import sqlite3
from typing import Any

from oc_workflow.errors import WorkflowSchemaError

SPEC_DIGEST_DOMAIN = "oc-wf-spec-v1:"
PLAN_DIGEST_DOMAIN = "oc-wf-plan-v1:"
RUN_PARAMS_DIGEST_DOMAIN = "oc-wf-params-v1:"
RESUME_CARD_DIGEST_DOMAIN = "oc-wf-resume-batch-v1:"
WORKFLOW_EVENT_HASH_DOMAIN = "oc-wf-event-v1:"
INBOX_ARTIFACT_DIGEST_DOMAIN = "oc-inbox-artifact-v1:"
RECEIPT_DIGEST_DOMAIN = "oc-n3-human-decision-receipt-v1:"
REVIEW_PIN_V2_DOMAIN = "oc-n3-inbox-review-pin-v2:"
ANOMALY_LEAF_DIGEST_DOMAIN = "oc-n3-inbox-anomaly-leaf-v1:"
AUDIT_GENESIS_HASH = "0" * 64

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

FIELD_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
OPAQUE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
INSTANCE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
REPO_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
HEX_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
BUILTIN_ID_RE = re.compile(r"^builtin/[a-z0-9][a-z0-9-]{0,63}$")
USER_ID_RE = re.compile(r"^user/[a-z0-9][a-z0-9-]{0,63}$")

ALLOWED_RESOLVER_ROLE_TO_AUDIENCE: Mapping[str, str] = {
    "OPERATOR_ONLY": "operator_only",
    "HOST_INTERNAL": "host_internal",
}
VALID_GATE_KINDS: frozenset[str] = frozenset({"code_review", "decision"})
VALID_AUDIENCE_ROLES: frozenset[str] = frozenset({"operator_only", "host_internal"})

MAX_TASK_TITLE_BYTES = 200
MAX_TASK_BRIEF_BYTES = 8192
MAX_HOST_TIME_MS = 253_402_300_799_999
MAX_HOST_TIME_US = 253_402_300_799_999_999
HOST_TIME_MS_LIMIT_LABEL = "9999-12-31T23:59:59.999Z"
HOST_TIME_US_LIMIT_LABEL = "9999-12-31T23:59:59.999999Z"
WAVE1_RUN_PARAMETER_KEYS = frozenset(
    {"instance_name", "repo_id", "base_commit_sha", "task_title", "task_brief_md"}
)

# Contract §2.2 sanitise forbidden ranges (excluding contextual joiners U+200C, U+200D, U+FE0E, U+FE0F)
_FORBIDDEN_CODEPOINT_RANGES: tuple[tuple[int, int], ...] = tuple(
    sorted(
        (
            (0x007F, 0x009F),  # DEL + C1 controls
            (0x00AD, 0x00AD),  # soft hyphen
            (0x034F, 0x034F),  # combining grapheme joiner
            (0x061C, 0x061C),  # Arabic letter mark
            (0x115F, 0x1160),  # Hangul fillers
            (0x17B4, 0x17B5),  # Khmer vowel inherent Aq/Aa
            (0x180B, 0x180F),  # Mongolian FVS 1..4 + vowel separator
            (0x200B, 0x200B),  # zero-width space (200C/200D contextual)
            (0x200E, 0x200F),  # LRM / RLM
            (0x2028, 0x202E),  # line/para separators + BiDi embeddings/overrides
            (0x2060, 0x206F),  # word joiner, invisible ops, U+2065, BiDi isolates, deprecated format
            (0x2800, 0x2800),  # Braille pattern blank
            (0x3164, 0x3164),  # Hangul filler
            (0xD800, 0xDFFF),  # lone surrogates
            (0xFDD0, 0xFDEF),  # BMP noncharacters
            (0xFE00, 0xFE0D),  # variation selectors 1..14 (FE0E/FE0F contextual)
            (0xFEFF, 0xFEFF),  # BOM / ZWNBSP
            (0xFFA0, 0xFFA0),  # halfwidth Hangul filler
            (0xFFF0, 0xFFFB),  # specials / interlinear annotation controls
            (0x13430, 0x1343F),  # Egyptian hieroglyph format controls
            (0x1BCA0, 0x1BCA3),  # shorthand format controls
            (0x1D173, 0x1D17A),  # musical symbol format controls
            (0xE0000, 0xE0FFF),  # plane 14 default-ignorables (tags + IVS + unassigned)
            # Plane 0..16 noncharacters (U+nFFFE..U+nFFFF)
            *(((plane << 16) | 0xFFFE, (plane << 16) | 0xFFFF) for plane in range(17)),
        )
    )
)

# Contract §1.3 explicit blank whitespace set (never language .strip())
CONTRACT_BLANK_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x0009,
        0x000A,
        0x0020,
        0x00A0,
        0x1680,
        *range(0x2000, 0x200B),
        0x202F,
        0x205F,
        0x3000,
    }
)

_ZWJ_JOINERS: frozenset[int] = frozenset({0x200C, 0x200D})
_VS_SELECTORS: frozenset[int] = frozenset({0xFE0E, 0xFE0F})
_CONTEXTUAL_JOINERS: frozenset[int] = _ZWJ_JOINERS | _VS_SELECTORS
# Closed Unicode 17 RGI emoji bases permitted directly before the exact pair U+FE0F + U+200D.
_EMOJI_ZWJ_VS16_BASES: frozenset[int] = frozenset(
    {0x26D3, 0x26F9, 0x2764, 0x1F3CB, 0x1F3CC, 0x1F3F3, 0x1F441, 0x1F575}
)
_REPLACEMENT_CODEPOINT = 0xFFFD


def is_contract_blank(text: str) -> bool:
    """Return True iff text is empty or consists solely of contract §1.3 blank code points."""
    return len(text) == 0 or all(ord(ch) in CONTRACT_BLANK_CODEPOINTS for ch in text)


def _is_forbidden_codepoint(code: int, *, allow_newlines: bool) -> bool:
    if code < 0x20:
        return not (allow_newlines and code in (0x09, 0x0A))
    return any(lo <= code <= hi for lo, hi in _FORBIDDEN_CODEPOINT_RANGES)


def _is_disallowed_joiner_neighbor(code: int, *, allow_newlines: bool) -> bool:
    return (
        code <= 0x7F
        or code == _REPLACEMENT_CODEPOINT
        or code in CONTRACT_BLANK_CODEPOINTS
        or code in _CONTEXTUAL_JOINERS
        or _is_forbidden_codepoint(code, allow_newlines=allow_newlines)
    )


def _is_allowed_emoji_vs16_zwj_pair(
    codes: Sequence[int], idx: int, *, allow_newlines: bool
) -> bool:
    return (
        idx > 0
        and idx + 2 < len(codes)
        and codes[idx] == 0xFE0F
        and codes[idx + 1] == 0x200D
        and codes[idx - 1] in _EMOJI_ZWJ_VS16_BASES
        and not _is_disallowed_joiner_neighbor(codes[idx + 2], allow_newlines=allow_newlines)
    )


def _is_contextual_codepoint_allowed(
    codes: Sequence[int], idx: int, *, allow_newlines: bool
) -> bool:
    code = codes[idx]
    if code in _ZWJ_JOINERS:
        if idx > 0 and _is_allowed_emoji_vs16_zwj_pair(
            codes, idx - 1, allow_newlines=allow_newlines
        ):
            return True
        return (
            idx > 0
            and idx + 1 < len(codes)
            and not _is_disallowed_joiner_neighbor(codes[idx - 1], allow_newlines=allow_newlines)
            and not _is_disallowed_joiner_neighbor(codes[idx + 1], allow_newlines=allow_newlines)
        )
    if _is_allowed_emoji_vs16_zwj_pair(codes, idx, allow_newlines=allow_newlines):
        return True
    if idx == 0 or _is_disallowed_joiner_neighbor(codes[idx - 1], allow_newlines=allow_newlines):
        return False
    return idx + 1 >= len(codes) or codes[idx + 1] not in _CONTEXTUAL_JOINERS


def _is_forbidden_at(codes: Sequence[int], idx: int, *, allow_newlines: bool) -> bool:
    code = codes[idx]
    if _is_forbidden_codepoint(code, allow_newlines=allow_newlines):
        return True
    if code in _CONTEXTUAL_JOINERS:
        return not _is_contextual_codepoint_allowed(codes, idx, allow_newlines=allow_newlines)
    return False


def first_forbidden_codepoint(text: str, *, allow_newlines: bool = False) -> int | None:
    """Return the first disallowed code point in text (including contextual joiners), or None."""
    codes = [ord(ch) for ch in text]
    for idx, code in enumerate(codes):
        if _is_forbidden_at(codes, idx, allow_newlines=allow_newlines):
            return code
    return None


def has_forbidden_text(text: str, *, allow_newlines: bool = False) -> bool:
    """Return True if text violates the shared invisible/control/joiner policy."""
    return first_forbidden_codepoint(text, allow_newlines=allow_newlines) is not None


def sanitise_authored_text(
    text: str,
    *,
    allow_newlines: bool = False,
    replacement: str = "\ufffd",
) -> str:
    """Idempotently replace or strip disallowed code points and misplaced joiners/selectors."""
    source = text.replace("\r\n", "\n") if allow_newlines else text
    codes = [ord(ch) for ch in source]
    return "".join(
        replacement if _is_forbidden_at(codes, idx, allow_newlines=allow_newlines) else ch
        for idx, ch in enumerate(source)
    )


def filter_authored_text_tracked(
    text: str,
    page_start: int,
    page_end: int,
    *,
    allow_newlines: bool = True,
) -> tuple[str, int, int]:
    """Strip disallowed code points while tracking [page_start, page_end) slice bounds."""
    codes = [ord(ch) for ch in text]
    out: list[str] = []
    new_start: int | None = None
    new_end: int | None = None
    for idx, ch in enumerate(text):
        if idx == page_start:
            new_start = len(out)
        if idx == page_end:
            new_end = len(out)
        if not _is_forbidden_at(codes, idx, allow_newlines=allow_newlines):
            out.append(ch)
    final_len = len(out)
    return (
        "".join(out),
        final_len if new_start is None else new_start,
        final_len if new_end is None else new_end,
    )


def check_no_control_or_bidi(
    text: object,
    *,
    label: str = "text",
    allow_newlines: bool = False,
) -> str:
    """Reject non-strings, surrogates, NUL, BiDi controls, invisibles, and misplaced joiners."""
    if not isinstance(text, str) or type(text) is not str:
        raise WorkflowSchemaError("INVALID_TEXT_TYPE", f"{label} must be str")
    bad = first_forbidden_codepoint(text, allow_newlines=allow_newlines)
    if bad is not None:
        raise WorkflowSchemaError(
            "FORBIDDEN_CONTROL_OR_BIDI",
            f"{label} contains forbidden codepoint U+{bad:04X}",
        )
    return text


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize obj to deterministic UTF-8 canonical JSON rejecting NaN/Inf."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def canonical_json_str(obj: Any) -> str:
    """Serialize obj to deterministic UTF-8 canonical JSON text rejecting NaN/Inf."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def canonical_audit_json(obj: Any) -> str:
    """Serialize obj matching oc_schema.canonical_json for oc_registry audit_log compatibility."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def domain_sha256(domain: str, obj: Any) -> str:
    """Compute domain-separated SHA-256 hex digest over canonical JSON."""
    payload = domain.encode("utf-8") + canonical_json_bytes(obj)
    return hashlib.sha256(payload).hexdigest()


def compute_audit_hash(
    prev_hash: str,
    actor: str,
    action: str,
    target: str,
    outcome: str,
    detail_json: str,
    created_at: float,
) -> str:
    """Compute oc_registry._compute_audit_hash byte-for-byte for shared audit_log verification."""
    if not isinstance(created_at, (int, float)) or isinstance(created_at, bool):
        raise WorkflowSchemaError("INVALID_TIMESTAMP", "created_at must be a finite number")
    if not math.isfinite(float(created_at)):
        raise WorkflowSchemaError("INVALID_TIMESTAMP", "created_at must be finite")
    payload = canonical_audit_json(
        {
            "actor": actor,
            "action": action,
            "target": target,
            "outcome": outcome,
            "detail_json": detail_json,
            "created_at": created_at,
        }
    )
    return hashlib.sha256(f"{prev_hash}{payload}".encode("utf-8")).hexdigest()


def require_strict_int(
    value: object,
    *,
    label: str,
    min_value: int | None = None,
    max_value: int | None = None,
) -> int:
    """Require an exact int (rejecting bool) within optional inclusive bounds."""
    if isinstance(value, bool) or not isinstance(value, int) or type(value) is not int:
        raise WorkflowSchemaError("INVALID_INT", f"{label} must be an integer")
    if min_value is not None and value < min_value:
        raise WorkflowSchemaError("INT_OUT_OF_RANGE", f"{label} must be >= {min_value}")
    if max_value is not None and value > max_value:
        raise WorkflowSchemaError("INT_OUT_OF_RANGE", f"{label} must be <= {max_value}")
    return value


def require_host_time_ms(value: object, *, label: str, min_value: int = 0) -> int:
    """Require an epoch-millisecond int within [min_value, MAX_HOST_TIME_MS] (year 9999)."""
    parsed = require_strict_int(value, label=label, min_value=min_value)
    if parsed > MAX_HOST_TIME_MS:
        raise WorkflowSchemaError(
            "INT_OUT_OF_RANGE",
            f"{label} must be <= {MAX_HOST_TIME_MS} ({HOST_TIME_MS_LIMIT_LABEL})",
        )
    return parsed


def require_host_time_us(value: object, *, label: str, min_value: int = 0) -> int:
    """Require an epoch-microsecond int within [min_value, MAX_HOST_TIME_US] (year 9999)."""
    parsed = require_strict_int(value, label=label, min_value=min_value)
    if parsed > MAX_HOST_TIME_US:
        raise WorkflowSchemaError(
            "INT_OUT_OF_RANGE",
            f"{label} must be <= {MAX_HOST_TIME_US} ({HOST_TIME_US_LIMIT_LABEL})",
        )
    return parsed


def is_valid_host_time_us(value: Any, *, min_value: int = 0) -> bool:
    """Return True iff value is an exact int epoch-microsecond timestamp within year 9999."""
    return type(value) is int and min_value <= value <= MAX_HOST_TIME_US


def require_strict_bool(value: object, *, label: str) -> bool:
    """Require an exact bool."""
    if not isinstance(value, bool) or type(value) is not bool:
        raise WorkflowSchemaError("INVALID_BOOL", f"{label} must be a boolean")
    return value


def validate_opaque_id(value: object, *, label: str = "id") -> str:
    """Validate an opaque ASCII identifier."""
    if not isinstance(value, str) or type(value) is not str or OPAQUE_ID_RE.fullmatch(value) is None:
        raise WorkflowSchemaError("INVALID_OPAQUE_ID", f"Invalid {label}: {value!r}")
    return value


def validate_hex_sha256(value: object, *, label: str = "sha256") -> str:
    """Validate a 64-character lowercase hex SHA-256 digest."""
    if not isinstance(value, str) or type(value) is not str or HEX_SHA256_RE.fullmatch(value) is None:
        raise WorkflowSchemaError("INVALID_SHA256", f"Invalid {label}")
    return value


def validate_daemon_incarnation(value: object) -> str:
    """Validate a 256-bit CSPRNG 64-char lowercase hex daemon_incarnation token."""
    return validate_hex_sha256(value, label="daemon_incarnation")


def validate_git_sha40(value: object, *, label: str = "commit_sha") -> str:
    """Validate a 40-character lowercase hex Git commit SHA."""
    if not isinstance(value, str) or type(value) is not str or HEX_SHA40_RE.fullmatch(value) is None:
        raise WorkflowSchemaError("INVALID_COMMIT_SHA", f"Invalid {label}")
    return value


def validate_run_parameters_wave1(raw: object) -> dict[str, str]:
    """Validate the closed 5-field Wave 1 run_parameters mapping."""
    if not isinstance(raw, Mapping):
        raise WorkflowSchemaError("INVALID_RUN_PARAMETERS", "run_parameters must be a mapping")
    keys = set(raw.keys())
    extra = sorted(str(k) for k in keys - WAVE1_RUN_PARAMETER_KEYS)
    missing = sorted(WAVE1_RUN_PARAMETER_KEYS - keys)
    if extra or missing:
        raise WorkflowSchemaError(
            "INVALID_RUN_PARAMETERS",
            f"run_parameters keys mismatch (missing={missing}, extra={extra})",
        )
    instance_name = raw["instance_name"]
    if type(instance_name) is not str or INSTANCE_NAME_RE.fullmatch(instance_name) is None:
        raise WorkflowSchemaError("INVALID_RUN_PARAMETERS", "Invalid instance_name")
    repo_id = raw["repo_id"]
    if type(repo_id) is not str or REPO_ID_RE.fullmatch(repo_id) is None:
        raise WorkflowSchemaError("INVALID_RUN_PARAMETERS", "Invalid repo_id")
    base_commit_sha = validate_git_sha40(raw["base_commit_sha"], label="base_commit_sha")
    task_title = check_no_control_or_bidi(raw["task_title"], label="task_title", allow_newlines=False)
    if is_contract_blank(task_title) or len(task_title.encode("utf-8")) > MAX_TASK_TITLE_BYTES:
        raise WorkflowSchemaError("INVALID_RUN_PARAMETERS", "task_title empty or exceeds 200 bytes")
    task_brief_md = check_no_control_or_bidi(
        raw["task_brief_md"], label="task_brief_md", allow_newlines=True
    )
    if is_contract_blank(task_brief_md) or len(task_brief_md.encode("utf-8")) > MAX_TASK_BRIEF_BYTES:
        raise WorkflowSchemaError(
            "INVALID_RUN_PARAMETERS", "task_brief_md empty or exceeds 8192 bytes"
        )
    return {
        "instance_name": instance_name,
        "repo_id": repo_id,
        "base_commit_sha": base_commit_sha,
        "task_title": task_title,
        "task_brief_md": task_brief_md,
    }


def canonical_run_parameters(raw: Mapping[str, Any]) -> dict[str, str]:
    """Validate and return canonical Wave 1 run_parameters dict."""
    return validate_run_parameters_wave1(raw)


def compute_run_parameters_digest(raw: Mapping[str, Any]) -> str:
    """Compute unified domain-separated SHA-256 over canonical Wave 1 run_parameters."""
    return domain_sha256(RUN_PARAMS_DIGEST_DOMAIN, canonical_run_parameters(raw))


def map_allowed_resolver_role(raw: object) -> str | None:
    """Map stored uppercase workflow_awakeables.allowed_resolver_role 1:1 to contract audience_role.

    Single host helper (ruling 6.1): unknown, missing, or NULL returns None (fail-closed UNAUTHORIZED).
    """
    if type(raw) is not str:
        return None
    return ALLOWED_RESOLVER_ROLE_TO_AUDIENCE.get(raw)


def _const_str_equal(left: object, right: object) -> bool:
    if type(left) is not str or type(right) is not str:
        return False
    return hmac.compare_digest(
        left.encode("utf-8", "surrogatepass"),
        right.encode("utf-8", "surrogatepass"),
    )


def compute_content_digest(
    title: str,
    summary_md: str,
    evidence: Mapping[str, Any] | str,
    actions: Sequence[Mapping[str, Any]] | str,
) -> str:
    """Compute canonical SHA-256 content_digest over stored gate fields (ruling 6.3)."""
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
    normalized = {key: pin_payload[key] for key in REVIEW_PIN_V2_REQUIRED_KEYS}
    normalized["actions"] = actions_list
    return domain_sha256(REVIEW_PIN_V2_DOMAIN, normalized)


def _extract_action_ids_strict(actions_json: object) -> list[str] | None:
    if type(actions_json) is not str:
        return None
    try:
        parsed = json.loads(actions_json)
    except ValueError:
        return None
    if not isinstance(parsed, list):
        return None
    out: list[str] = []
    for entry in parsed:
        if not isinstance(entry, Mapping) or type(entry.get("action_id")) is not str:
            return None
        out.append(str(entry["action_id"]))
    return out


def _parse_json_dict_strict(raw: object) -> dict[str, Any] | None:
    if type(raw) is not str:
        return None
    try:
        parsed = json.loads(raw)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _build_pin_payload_for_row(
    row: Mapping[str, Any],
    *,
    item_revision: int,
    content_digest: str,
    actions: list[str],
    total_pages: Any,
    spec_digest: Any,
    workflow_plan_digest: Any,
) -> dict[str, Any]:
    return {
        "actions": actions,
        "content_digest": content_digest,
        "diff_digest": row["diff_digest"],
        "expected_artifact_digest": row["expected_artifact_digest"],
        "expected_base_commit_sha": row["expected_base_commit_sha"],
        "expected_commit_sha": row["expected_commit_sha"],
        "expected_lane_seq": row["expected_lane_seq"],
        "expected_repo_id": row["expected_repo_id"],
        "expected_tree_oid": row["expected_tree_oid"],
        "item_id": row["item_id"],
        "item_revision": item_revision,
        "lane_key": row["lane_key"],
        "run_id": row["workflow_run_id"],
        "spec_digest": spec_digest,
        "step_id": row["step_id"],
        "target_addr": row["target_addr"],
        "target_incarnation_id": row["target_incarnation_id"],
        "total_pages": total_pages,
        "workflow_plan_digest": workflow_plan_digest,
    }


def compute_repinned_v2_if_valid_in_tx(
    conn: sqlite3.Connection,
    row: Mapping[str, Any],
    *,
    new_item_revision: int,
) -> str:
    """Recompute review_pin_v2_sha256 for new_item_revision ONLY if old pin fully verifies.

    Leaves decision gates, non-gate advisories, and already-tampered code_review rows unchanged
    so a pre-existing pin or content tamper is never laundered across a revision increment.
    """
    existing_pin = str(row["review_pin_v2_sha256"])
    if row.get("gate_kind") != "code_review":
        return existing_pin
    evidence_obj = _parse_json_dict_strict(row.get("evidence_json"))
    action_ids = _extract_action_ids_strict(row.get("actions_json"))
    if evidence_obj is None or action_ids is None or bool(evidence_obj.get("pin_anomaly", False)):
        return existing_pin
    repo_id = row.get("expected_repo_id")
    if type(repo_id) is not str or REPO_ID_RE.fullmatch(repo_id) is None:
        return existing_pin
    recomputed_content = compute_content_digest(
        str(row["title"]),
        str(row["summary_md"]),
        str(row["evidence_json"]),
        str(row["actions_json"]),
    )
    if not _const_str_equal(recomputed_content, row.get("content_digest")):
        return existing_pin
    run_id = row.get("workflow_run_id")
    if type(run_id) is not str:
        return existing_pin
    run_row = conn.execute(
        """
        SELECT r.workflow_plan_digest, s.spec_digest
          FROM workflow_runs r
          JOIN workflow_spec_snapshots s ON s.workflow_plan_digest = r.workflow_plan_digest
         WHERE r.run_id = ?
        """,
        (run_id,),
    ).fetchone()
    if run_row is None:
        return existing_pin
    old_payload = _build_pin_payload_for_row(
        row,
        item_revision=int(row["item_revision"]),
        content_digest=recomputed_content,
        actions=action_ids,
        total_pages=evidence_obj.get("total_pages"),
        spec_digest=run_row["spec_digest"],
        workflow_plan_digest=run_row["workflow_plan_digest"],
    )
    try:
        old_pin = compute_review_pin_v2_sha256(old_payload)
    except (WorkflowSchemaError, KeyError, TypeError):
        return existing_pin
    if not _const_str_equal(old_pin, existing_pin):
        return existing_pin
    new_payload = {**old_payload, "item_revision": new_item_revision}
    return compute_review_pin_v2_sha256(new_payload)
