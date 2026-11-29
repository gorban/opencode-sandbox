"""Canonical JSON serialization, domain-separated hashing, and strict input validation."""

from collections.abc import Mapping
import hashlib
import json
import math
import re
from typing import Any

from oc_workflow.errors import WorkflowSchemaError

SPEC_DIGEST_DOMAIN = "oc-wf-spec-v1:"
PLAN_DIGEST_DOMAIN = "oc-wf-plan-v1:"
RUN_PARAMS_DIGEST_DOMAIN = "oc-wf-params-v1:"
RESUME_CARD_DIGEST_DOMAIN = "oc-wf-resume-batch-v1:"
WORKFLOW_EVENT_HASH_DOMAIN = "oc-wf-event-v1:"
INBOX_ARTIFACT_DIGEST_DOMAIN = "oc-inbox-artifact-v1:"
RECEIPT_DIGEST_DOMAIN = "oc-n3-human-decision-receipt-v1:"
AUDIT_GENESIS_HASH = "0" * 64

FIELD_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
SAFE_IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
OPAQUE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
INSTANCE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
REPO_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
HEX_SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
BUILTIN_ID_RE = re.compile(r"^builtin/[a-z0-9][a-z0-9-]{0,63}$")
USER_ID_RE = re.compile(r"^user/[a-z0-9][a-z0-9-]{0,63}$")

MAX_TASK_TITLE_BYTES = 200
MAX_TASK_BRIEF_BYTES = 8192
WAVE1_RUN_PARAMETER_KEYS = frozenset(
    {"instance_name", "repo_id", "base_commit_sha", "task_title", "task_brief_md"}
)

# Bidirectional override / isolate / directional formatting codepoints
_BIDI_RANGES = (
    (0x061C, 0x061C),
    (0x200E, 0x200F),
    (0x202A, 0x202E),
    (0x2066, 0x2069),
)


def _is_forbidden_control_or_bidi(ch: str, *, allow_newlines: bool) -> bool:
    code = ord(ch)
    if 0xD800 <= code <= 0xDFFF:
        return True
    if code == 0 or code == 0x7F or 0x80 <= code <= 0x9F:
        return True
    if code < 0x20:
        if allow_newlines and ch in ("\n", "\t"):
            return False
        return True
    return any(lo <= code <= hi for lo, hi in _BIDI_RANGES)


def check_no_control_or_bidi(
    text: object,
    *,
    label: str = "text",
    allow_newlines: bool = False,
) -> str:
    """Reject non-strings, surrogates, NUL, BiDi controls, and disallowed control chars."""
    if not isinstance(text, str) or type(text) is not str:
        raise WorkflowSchemaError("INVALID_TEXT_TYPE", f"{label} must be str")
    for ch in text:
        if _is_forbidden_control_or_bidi(ch, allow_newlines=allow_newlines):
            raise WorkflowSchemaError(
                "FORBIDDEN_CONTROL_OR_BIDI",
                f"{label} contains forbidden codepoint U+{ord(ch):04X}",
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
    if not task_title.strip() or len(task_title.encode("utf-8")) > MAX_TASK_TITLE_BYTES:
        raise WorkflowSchemaError("INVALID_RUN_PARAMETERS", "task_title empty or exceeds 200 bytes")
    task_brief_md = check_no_control_or_bidi(
        raw["task_brief_md"], label="task_brief_md", allow_newlines=True
    )
    if not task_brief_md.strip() or len(task_brief_md.encode("utf-8")) > MAX_TASK_BRIEF_BYTES:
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
