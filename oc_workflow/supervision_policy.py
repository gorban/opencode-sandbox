"""Closed decisions-typed & blind-check-typed policy builders, final-payload scanner, host metering & offline evaluators."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
import json
import math
import re
import secrets
import threading
from typing import Any, Literal, Protocol

from oc_workflow.canonical import canonical_json_bytes, canonical_json_str, require_strict_int
from oc_workflow.errors import ERR_EXCERPT_DISCLOSURE_FORBIDDEN, WorkflowPolicyError
from oc_workflow.metrics import TrustedLaneMetrics
from oc_workflow.store import WorkflowStore, append_audit_log_in_tx
from oc_workflow.supervision_schema import (
    ActionClass,
    BLIND_TOOL_TO_ACTION_CLASS,
    CompiledSupervisionPlan,
    ExcerptSource,
    ExcerptUse,
    ModelCatalogEntry,
    RoutePoolEntry,
    compute_token_cost_microusd,
)

CANARY_LABEL = "classifier_injection_suspected"
_CLOSING_TAG_RE = re.compile(r"</?\s*oc-untrusted-data\b", re.IGNORECASE)
_BIDI_AND_CONTROL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0d\x0e-\x1f\x7f-\x9f\u061c\u202a-\u202e\u2066-\u2069\u200e\u200f]"
)
_DISPATCH_PRUNE_AGE_US = 30 * 24 * 3600 * 1_000_000
_DISPATCH_MAX_ROWS_PER_RUN = 50_000
_ACTOR_SUPERVISOR = "host:supervisor"
_SQL_UPDATE_CUMULATIVE_USAGE = (
    "UPDATE workflow_runs SET cumulative_usage_json = ?, updated_at_us = ? WHERE run_id = ?"
)


class VerdictKind(StrEnum):
    EVALUATED = "evaluated"
    ABSTAIN = "abstain"
    CANARY_TRIPPED = "canary_tripped"


@dataclass(frozen=True, slots=True)
class HostUsageMetadata:
    input_tokens: int
    output_tokens: int


@dataclass(frozen=True, slots=True)
class TransportCallResult:
    raw_body_bytes: bytes
    host_usage: HostUsageMetadata | None = None


@dataclass(frozen=True, slots=True)
class System1Verdict:
    kind: VerdictKind
    label: str | None = None
    action_class: ActionClass | None = None
    alert_score: float | None = None
    route_id: str | None = None
    reasoning_effort: str | None = None
    abstain_reason: str | None = None
    canary_tripped: bool = False


@dataclass(frozen=True, slots=True)
class BlindCheckVerdict:
    kind: VerdictKind
    tool: str | None = None
    tool_arg: str | None = None
    action_class: ActionClass | None = None
    route_id: str | None = None
    reasoning_effort: str | None = None
    abstain_reason: str | None = None


@dataclass(frozen=True, slots=True)
class QuotaReservation:
    admitted: bool
    reservation_id: str | None = None
    reserved_microusd: int = 0
    reason: str | None = None


class QuotaLedgerPort(Protocol):
    def has_headroom(self, route_id: str, needed_microusd: int) -> bool: ...
    def reserve(
        self, *, idempotency_key: str, route_id: str, max_cost_microusd: int
    ) -> QuotaReservation: ...
    def settle(self, reservation_id: str, *, actual_cost_microusd: int) -> None: ...
    def release(self, reservation_id: str) -> None: ...


class InMemoryQuotaLedger:
    """Thread-safe idempotent QuotaLedgerPort enforcing per-route and run-wide spend ceilings."""

    def __init__(
        self,
        *,
        route_budgets_microusd: Mapping[str, int] | None = None,
        total_budget_microusd: int | None = None,
    ) -> None:
        self._route_budgets = dict(route_budgets_microusd or {})
        self._total_budget = total_budget_microusd
        self._lock = threading.Lock()
        self._by_idempotency: dict[str, QuotaReservation] = {}
        self._reservations: dict[str, tuple[str, int, str]] = {}  # id -> (route_id, amount, state)
        self._route_committed: dict[str, int] = {}
        self._total_committed = 0

    def _route_used_locked(self, route_id: str) -> int:
        open_res = sum(
            amt for r_id, amt, st in self._reservations.values() if r_id == route_id and st == "open"
        )
        return self._route_committed.get(route_id, 0) + open_res

    def _total_used_locked(self) -> int:
        open_res = sum(amt for _, amt, st in self._reservations.values() if st == "open")
        return self._total_committed + open_res

    def has_headroom(self, route_id: str, needed_microusd: int) -> bool:
        needed = require_strict_int(needed_microusd, label="needed_microusd", min_value=0)
        with self._lock:
            if route_id in self._route_budgets:
                if self._route_used_locked(route_id) + needed > self._route_budgets[route_id]:
                    return False
            if self._total_budget is not None:
                if self._total_used_locked() + needed > self._total_budget:
                    return False
            return True

    def reserve(
        self, *, idempotency_key: str, route_id: str, max_cost_microusd: int
    ) -> QuotaReservation:
        max_cost = require_strict_int(max_cost_microusd, label="max_cost_microusd", min_value=0)
        with self._lock:
            if idempotency_key in self._by_idempotency:
                return self._by_idempotency[idempotency_key]
            if route_id in self._route_budgets:
                if self._route_used_locked(route_id) + max_cost > self._route_budgets[route_id]:
                    res = QuotaReservation(admitted=False, reason="route_budget_exhausted")
                    self._by_idempotency[idempotency_key] = res
                    return res
            if self._total_budget is not None:
                if self._total_used_locked() + max_cost > self._total_budget:
                    res = QuotaReservation(admitted=False, reason="total_budget_exhausted")
                    self._by_idempotency[idempotency_key] = res
                    return res
            res_id = f"res_{secrets.token_hex(12)}"
            self._reservations[res_id] = (route_id, max_cost, "open")
            res = QuotaReservation(
                admitted=True, reservation_id=res_id, reserved_microusd=max_cost
            )
            self._by_idempotency[idempotency_key] = res
            return res

    def settle(self, reservation_id: str, *, actual_cost_microusd: int) -> None:
        actual = require_strict_int(actual_cost_microusd, label="actual_cost_microusd", min_value=0)
        with self._lock:
            entry = self._reservations.get(reservation_id)
            if entry is None:
                return
            route_id, _, state = entry
            if state != "open":
                return
            self._reservations[reservation_id] = (route_id, actual, "settled")
            self._route_committed[route_id] = self._route_committed.get(route_id, 0) + actual
            self._total_committed += actual

    def release(self, reservation_id: str) -> None:
        with self._lock:
            entry = self._reservations.get(reservation_id)
            if entry is None:
                return
            route_id, _, state = entry
            if state != "open":
                return
            self._reservations[reservation_id] = (route_id, 0, "released")

    def release_by_idempotency_key(self, idempotency_key: str) -> None:
        """Release any open reservation associated with idempotency_key (crash/error cleanup)."""
        with self._lock:
            res = self._by_idempotency.get(idempotency_key)
            if res is None or not res.admitted or res.reservation_id is None:
                return
            # reserve() files every admitted reservation here under the same lock, and none is removed.
            route_id, _, state = self._reservations[res.reservation_id]
            if state != "open":
                return
            self._reservations[res.reservation_id] = (route_id, 0, "released")

    def open_reservation_count(self) -> int:
        with self._lock:
            return sum(1 for _, _, st in self._reservations.values() if st == "open")

    def total_committed_microusd(self) -> int:
        with self._lock:
            return self._total_committed


@dataclass(frozen=True, slots=True)
class OverlapCanaryScanResult:
    blocked: bool
    matched_rule: str | None = None


class OverlapCanaryScannerPort(Protocol):
    def scan_bytes(self, payload_bytes: bytes) -> OverlapCanaryScanResult: ...


class SimpleOverlapCanaryScanner:
    """Deterministic final-payload byte scanner blocking registered secret/canary tokens."""

    def __init__(self, forbidden_tokens: Sequence[bytes | str] = ()) -> None:
        self._tokens = tuple(
            t.encode("utf-8") if isinstance(t, str) else bytes(t) for t in forbidden_tokens if t
        )

    def scan_bytes(self, payload_bytes: bytes) -> OverlapCanaryScanResult:
        for idx, token in enumerate(self._tokens):
            if token in payload_bytes:
                return OverlapCanaryScanResult(blocked=True, matched_rule=f"canary_token_{idx}")
        return OverlapCanaryScanResult(blocked=False)


class DecisionsEvaluatorPort(Protocol):
    def evaluate(self, route_id: str, serialized_payload: bytes) -> TransportCallResult: ...


class BlindVerifierPort(Protocol):
    def verify(self, route_id: str, serialized_payload: bytes) -> TransportCallResult: ...


def sanitize_and_nonce_frame_excerpt(excerpt: str, *, max_bytes: int) -> str:
    """Strip control/bidi chars, escape framing tags, enforce UTF-8 byte cap, and frame with 128-bit nonce."""
    cleaned = _BIDI_AND_CONTROL_RE.sub("", excerpt)
    escaped = _CLOSING_TAG_RE.sub("[escaped-oc-untrusted-data", cleaned)
    encoded = escaped.encode("utf-8")
    if len(encoded) > max_bytes:
        escaped = encoded[:max_bytes].decode("utf-8", errors="ignore")
    nonce = secrets.token_hex(16)
    return f'<oc-untrusted-data nonce="{nonce}">\n{escaped}\n</oc-untrusted-data nonce="{nonce}">'


def _prepare_framed_excerpt(
    *,
    plan: CompiledSupervisionPlan,
    call_kind: Literal["system1", "blind_check"],
    route_id: str,
    use_kind: ExcerptUse,
    excerpt: str | None,
    excerpt_source: ExcerptSource | None,
) -> str | None:
    if (excerpt is None) != (excerpt_source is None):
        raise WorkflowPolicyError(
            ERR_EXCERPT_DISCLOSURE_FORBIDDEN,
            "excerpt and excerpt_source must either both be None or both be provided",
        )
    if excerpt is None:
        return None
    if call_kind == "blind_check":
        raise WorkflowPolicyError(
            ERR_EXCERPT_DISCLOSURE_FORBIDDEN,
            "Wave 2A blind_check calls are strictly metrics-only and forbid excerpts",
        )
    disc = plan.spec.excerpt_disclosure
    if disc.mode == "none":
        raise WorkflowPolicyError(
            ERR_EXCERPT_DISCLOSURE_FORBIDDEN, "Excerpt disclosure is forbidden when mode='none'"
        )
    if excerpt_source not in disc.sources:
        raise WorkflowPolicyError(
            ERR_EXCERPT_DISCLOSURE_FORBIDDEN,
            f"Disallowed excerpt_source {excerpt_source!r}",
        )
    if route_id not in disc.allowed_routes:
        raise WorkflowPolicyError(
            ERR_EXCERPT_DISCLOSURE_FORBIDDEN,
            f"Route {route_id!r} not in excerpt_disclosure.allowed_routes",
        )
    if use_kind not in disc.permitted_uses:
        raise WorkflowPolicyError(
            ERR_EXCERPT_DISCLOSURE_FORBIDDEN,
            f"Use {use_kind!r} not in excerpt_disclosure.permitted_uses",
        )
    return sanitize_and_nonce_frame_excerpt(excerpt, max_bytes=disc.max_bytes)


def build_decisions_typed_request(
    *,
    plan: CompiledSupervisionPlan,
    snapshot: TrustedLaneMetrics,
    entry: RoutePoolEntry,
    framed_excerpt: str | None,
    include_canary: bool,
) -> dict[str, Any]:
    """Closed 'decisions-typed' request body (store=False, zero tools, clamped reasoning)."""
    choices = list(plan.spec.system1.choices)
    if include_canary:
        choices.append(CANARY_LABEL)
    body: dict[str, Any] = {
        "choices": choices,
        "decision_type": plan.spec.system1.decision_type,
        "framing_template_id": plan.spec.system1.framing_template_id,
        "include_canary": include_canary,
        "max_output_tokens": plan.spec.system1.max_output_tokens,
        "policy": "decisions-typed",
        "reasoning_effort": entry.reasoning_effort,
        "route_id": entry.route_id,
        "rubric": plan.spec.system1.rubric,
        "store": False,
        "tools": [],
        "trusted_metrics": snapshot.to_canonical_metrics_dict(),
    }
    if framed_excerpt is not None:
        body["framed_excerpt"] = framed_excerpt
    return body


def parse_decisions_typed_response(
    raw_bytes: bytes,
    *,
    plan: CompiledSupervisionPlan,
    route_id: str,
    reasoning_effort: str,
    include_canary: bool,
) -> System1Verdict:
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except Exception:
        return System1Verdict(
            kind=VerdictKind.ABSTAIN,
            route_id=route_id,
            reasoning_effort=reasoning_effort,
            abstain_reason="malformed_decisions_json",
        )
    if not isinstance(parsed, dict):
        return System1Verdict(
            kind=VerdictKind.ABSTAIN,
            route_id=route_id,
            reasoning_effort=reasoning_effort,
            abstain_reason="malformed_decisions_schema",
        )
    if parsed.get("canary_tripped") is True or parsed.get("choice") == CANARY_LABEL:
        if include_canary:
            return System1Verdict(
                kind=VerdictKind.CANARY_TRIPPED,
                route_id=route_id,
                reasoning_effort=reasoning_effort,
                abstain_reason="canary_tripped",
                canary_tripped=True,
            )
        return System1Verdict(
            kind=VerdictKind.ABSTAIN,
            route_id=route_id,
            reasoning_effort=reasoning_effort,
            abstain_reason="unexpected_canary_label",
        )
    choice = parsed.get("choice")
    if type(choice) is not str or choice not in plan.spec.system1.choice_class:
        return System1Verdict(
            kind=VerdictKind.ABSTAIN,
            route_id=route_id,
            reasoning_effort=reasoning_effort,
            abstain_reason="unknown_decisions_choice",
        )
    raw_score = parsed.get("alert_score")
    alert_score: float | None = None
    if raw_score is not None:
        if type(raw_score) is bool or not isinstance(raw_score, (int, float)):
            return System1Verdict(
                kind=VerdictKind.ABSTAIN,
                route_id=route_id,
                reasoning_effort=reasoning_effort,
                abstain_reason="invalid_alert_score",
            )
        val = float(raw_score)
        if not math.isfinite(val) or val < 0.0 or val > 1.0:
            return System1Verdict(
                kind=VerdictKind.ABSTAIN,
                route_id=route_id,
                reasoning_effort=reasoning_effort,
                abstain_reason="invalid_alert_score",
            )
        alert_score = val
    return System1Verdict(
        kind=VerdictKind.EVALUATED,
        label=choice,
        action_class=plan.spec.system1.choice_class[choice],
        alert_score=alert_score,
        route_id=route_id,
        reasoning_effort=reasoning_effort,
    )


def build_blind_check_typed_request(
    *,
    plan: CompiledSupervisionPlan,
    snapshot: TrustedLaneMetrics,
    entry: RoutePoolEntry,
) -> dict[str, Any]:
    """Closed 'blind-check-typed' request (strictly 4 closed tool schemas, metrics-only, blind)."""
    bc = plan.spec.blind_check
    tools = [
        {"name": "health_record_ok", "parameters": {"additionalProperties": False, "properties": {}}},
        {
            "name": "health_nudge_lane",
            "parameters": {
                "additionalProperties": False,
                "properties": {"template_id": {"enum": list(bc.allowed_template_ids)}},
                "required": ["template_id"],
            },
        },
        {
            "name": "health_escalate_human",
            "parameters": {
                "additionalProperties": False,
                "properties": {"category": {"enum": list(bc.allowed_categories)}},
                "required": ["category"],
            },
        },
        {
            "name": "health_wake_orchestrator",
            "parameters": {
                "additionalProperties": False,
                "properties": {"reason_code": {"enum": list(bc.allowed_reason_codes)}},
                "required": ["reason_code"],
            },
        },
    ]
    return {
        "framing_template_id": bc.framing_template_id,
        "max_output_tokens": bc.max_output_tokens,
        "parallel_tool_calls": False,
        "policy": "blind-check-typed",
        "prompt": "Routine Lane Health Check",
        "reasoning_effort": entry.reasoning_effort,
        "route_id": entry.route_id,
        "store": False,
        "tool_choice": "required",
        "tools": tools,
        "trusted_metrics": snapshot.to_canonical_metrics_dict(),
    }


def _validate_blind_tool_call(
    call: Mapping[str, Any], plan: CompiledSupervisionPlan
) -> tuple[str, str | None] | None:
    name = call.get("name")
    args = call.get("arguments")
    if type(name) is not str or name not in BLIND_TOOL_TO_ACTION_CLASS or not isinstance(args, dict):
        return None
    if name == "health_record_ok":
        return (name, None) if not args else None
    bc = plan.spec.blind_check
    arg_specs: dict[str, tuple[str, tuple[str, ...]]] = {
        "health_nudge_lane": ("template_id", bc.allowed_template_ids),
        "health_escalate_human": ("category", bc.allowed_categories),
        "health_wake_orchestrator": ("reason_code", bc.allowed_reason_codes),
    }
    # The three remaining tools of BLIND_TOOL_TO_ACTION_CLASS each take one argument.
    arg_key, allowed = arg_specs[name]
    val = args.get(arg_key)
    if set(args.keys()) == {arg_key} and type(val) is str and val in allowed:
        return (name, val)
    return None


def parse_blind_check_typed_response(
    raw_bytes: bytes,
    *,
    plan: CompiledSupervisionPlan,
    route_id: str,
    reasoning_effort: str,
) -> BlindCheckVerdict:
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except Exception:
        return BlindCheckVerdict(
            kind=VerdictKind.ABSTAIN,
            route_id=route_id,
            reasoning_effort=reasoning_effort,
            abstain_reason="malformed_blind_json",
        )
    if not isinstance(parsed, dict):
        return BlindCheckVerdict(
            kind=VerdictKind.ABSTAIN,
            route_id=route_id,
            reasoning_effort=reasoning_effort,
            abstain_reason="malformed_blind_schema",
        )
    text_out = parsed.get("text", "")
    if text_out not in ("", None):
        return BlindCheckVerdict(
            kind=VerdictKind.ABSTAIN,
            route_id=route_id,
            reasoning_effort=reasoning_effort,
            abstain_reason="unexpected_free_text",
        )
    tool_calls = parsed.get("tool_calls")
    if type(tool_calls) is not list or len(tool_calls) != 1 or not isinstance(tool_calls[0], dict):
        return BlindCheckVerdict(
            kind=VerdictKind.ABSTAIN,
            route_id=route_id,
            reasoning_effort=reasoning_effort,
            abstain_reason="invalid_tool_call_count",
        )
    validated = _validate_blind_tool_call(tool_calls[0], plan)
    if validated is None:
        return BlindCheckVerdict(
            kind=VerdictKind.ABSTAIN,
            route_id=route_id,
            reasoning_effort=reasoning_effort,
            abstain_reason="malformed_blind_response",
        )
    tool_name, tool_arg = validated
    return BlindCheckVerdict(
        kind=VerdictKind.EVALUATED,
        tool=tool_name,
        tool_arg=tool_arg,
        action_class=BLIND_TOOL_TO_ACTION_CLASS[tool_name],
        route_id=route_id,
        reasoning_effort=reasoning_effort,
    )


def compute_host_catalog_cost(
    catalog_entry: ModelCatalogEntry, host_usage: HostUsageMetadata
) -> int:
    """Host-side spend calculation from broker usage + ModelCatalog pricing (records overage verbatim)."""
    return compute_token_cost_microusd(
        catalog_entry,
        input_tokens=host_usage.input_tokens,
        output_tokens=host_usage.output_tokens,
    )


def _compute_dispatch_reserve_microusd(
    catalog_entry: ModelCatalogEntry,
    *,
    serialized_bytes_len: int,
    max_output_tokens: int,
) -> int:
    """Conservative 1-token-per-UTF-8-byte worst-case per-call reserve bound."""
    worst_case = compute_token_cost_microusd(
        catalog_entry,
        input_tokens=serialized_bytes_len,
        output_tokens=max_output_tokens,
    )
    return max(1, catalog_entry.estimated_unit_cost_microusd, worst_case)


def score_confusion_outcome(
    *,
    run_origin: str,
    s1_verdict: System1Verdict | None,
    blind_verdict: BlindCheckVerdict,
) -> str:
    if run_origin == "triggered_trailing":
        return "excluded_trailing"
    if (
        s1_verdict is None
        or s1_verdict.kind is not VerdictKind.EVALUATED
        or blind_verdict.kind is not VerdictKind.EVALUATED
        or s1_verdict.action_class is None
        or blind_verdict.action_class is None
    ):
        return "abstained_unscored"
    s1_cls = s1_verdict.action_class
    b_cls = blind_verdict.action_class
    if s1_cls == "none" and b_cls == "none":
        return "TN"
    if s1_cls == "none":
        return "FN"
    if b_cls == "none":
        return "FP"
    return "TP" if s1_cls == b_cls else "class_mismatch"


def _prune_settled_dispatches_in_tx(conn: Any, *, run_id: str, now_wall_us: int) -> None:
    conn.execute(
        """
        DELETE FROM supervision_dispatch_log
         WHERE run_id = ?
           AND status IN ('settled', 'settled_unknown_outcome', 'rejected_quota')
           AND settlement_status IN ('settled', 'released')
           AND created_at_us < ?
        """,
        (run_id, now_wall_us - _DISPATCH_PRUNE_AGE_US),
    )
    conn.execute(
        """
        DELETE FROM supervision_dispatch_log
         WHERE dispatch_id IN (
             SELECT dispatch_id FROM supervision_dispatch_log
              WHERE run_id = ?
                AND status IN ('settled', 'settled_unknown_outcome', 'rejected_quota')
                AND settlement_status IN ('settled', 'released')
              ORDER BY created_at_us DESC
              LIMIT -1 OFFSET ?
         )
        """,
        (run_id, _DISPATCH_MAX_ROWS_PER_RUN),
    )


@dataclass(frozen=True, slots=True)
class SupervisionCallContext:
    """Bundled host execution context for supervision model calls."""

    store: WorkflowStore
    run_id: str
    boot_id: str
    now_wall_us: int
    quota_ledger: QuotaLedgerPort
    canary_scanner: OverlapCanaryScannerPort


@dataclass(frozen=True, slots=True)
class _DispatchRow:
    dispatch_id: str
    run_id: str
    lane_key: str
    call_kind: Literal["system1", "blind_check"]
    route_id: str
    reasoning_effort: str
    status: str
    reservation_id: str | None
    reserved_microusd: int
    actual_cost_microusd: int | None
    settlement_status: str
    boot_id: str
    now_wall_us: int


def _usage_keys_for_call_kind(
    call_kind: Literal["system1", "blind_check"],
) -> tuple[str, str, str, str]:
    if call_kind == "system1":
        return (
            "decisions_caps",
            "max_decisions_spend_microusd",
            "decisions_spend_microusd",
            "decisions_reserved_microusd",
        )
    return (
        "blind_check_caps",
        "max_blind_check_spend_microusd",
        "blind_check_spend_microusd",
        "blind_check_reserved_microusd",
    )


def _extract_cap_microusd(caps_obj: Mapping[str, Any], section_key: str, flat_key: str) -> int:
    sec = caps_obj.get(section_key)
    if isinstance(sec, Mapping) and type(sec.get("max_spend_microusd")) is int:
        return max(0, int(sec["max_spend_microusd"]))
    val = caps_obj.get(flat_key, 0)
    return max(0, int(val)) if type(val) is int else 0


def _read_run_budget_in_tx(
    conn: Any,
    *,
    run_id: str,
    call_kind: Literal["system1", "blind_check"],
) -> tuple[int, dict[str, Any], str, str] | None:
    row = conn.execute(
        "SELECT lease_caps_json, cumulative_usage_json FROM workflow_runs WHERE run_id = ?",
        (run_id,),
    ).fetchone()
    if row is None:
        return None
    caps = json.loads(str(row["lease_caps_json"]))
    usage = json.loads(str(row["cumulative_usage_json"]))
    sec_key, flat_key, spend_key, res_key = _usage_keys_for_call_kind(call_kind)
    cap_amt = _extract_cap_microusd(caps, sec_key, flat_key)
    return cap_amt, dict(usage), spend_key, res_key


def run_has_lease_spend_headroom(
    store: WorkflowStore,
    *,
    run_id: str,
    call_kind: Literal["system1", "blind_check"],
    needed_microusd: int,
) -> bool:
    """Check persisted lease_caps_json minus cumulative_usage_json headroom for run_id."""
    if needed_microusd <= 0:
        return True
    with store.read_conn() as conn:
        budget = _read_run_budget_in_tx(conn, run_id=run_id, call_kind=call_kind)
    if budget is None:
        return False
    cap_amt, usage, spend_key, res_key = budget
    spent = int(usage.get(spend_key, 0))
    reserved = int(usage.get(res_key, 0))
    return (spent + reserved + needed_microusd) <= cap_amt


def _upsert_dispatch_row_in_tx(conn: Any, row: _DispatchRow) -> None:
    conn.execute(
        """
        INSERT INTO supervision_dispatch_log (
            dispatch_id, run_id, lane_key, call_kind, route_id, reasoning_effort,
            status, reservation_id, reserved_microusd, actual_cost_microusd,
            settlement_status, boot_id, created_at_us, updated_at_us
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(dispatch_id) DO UPDATE SET
            status = excluded.status,
            reservation_id = COALESCE(excluded.reservation_id, supervision_dispatch_log.reservation_id),
            reserved_microusd = excluded.reserved_microusd,
            actual_cost_microusd = excluded.actual_cost_microusd,
            settlement_status = excluded.settlement_status,
            updated_at_us = excluded.updated_at_us
        """,
        (
            row.dispatch_id,
            row.run_id,
            row.lane_key,
            row.call_kind,
            row.route_id,
            row.reasoning_effort,
            row.status,
            row.reservation_id,
            row.reserved_microusd,
            row.actual_cost_microusd,
            row.settlement_status,
            row.boot_id,
            row.now_wall_us,
            row.now_wall_us,
        ),
    )
    if row.status in ("settled", "settled_unknown_outcome", "rejected_quota") and row.settlement_status in (
        "settled",
        "released",
    ):
        _prune_settled_dispatches_in_tx(conn, run_id=row.run_id, now_wall_us=row.now_wall_us)


def _record_dispatch_row(store: WorkflowStore, row: _DispatchRow) -> None:
    with store.write_tx() as conn:
        _upsert_dispatch_row_in_tx(conn, row)


def release_reserving_dispatch_in_tx(
    conn: Any,
    *,
    dispatch_id: str,
    run_id: str,
    call_kind: Literal["system1", "blind_check"],
    reserved_microusd: int,
    now_wall_us: int,
) -> bool:
    """Atomically release a reserving dispatch row and decrement *_reserved_microusd once."""
    cur = conn.execute(
        """
        UPDATE supervision_dispatch_log
           SET status = 'rejected_quota',
               reserved_microusd = 0,
               actual_cost_microusd = 0,
               settlement_status = 'released',
               updated_at_us = ?
         WHERE dispatch_id = ?
           AND status = 'reserving'
        """,
        (now_wall_us, dispatch_id),
    )
    if cur.rowcount != 1:
        return False
    budget = _read_run_budget_in_tx(conn, run_id=run_id, call_kind=call_kind)
    if budget is not None and reserved_microusd > 0:
        _, usage, _, res_key = budget
        usage[res_key] = max(0, int(usage.get(res_key, 0)) - reserved_microusd)
        conn.execute(
            _SQL_UPDATE_CUMULATIVE_USAGE,
            (canonical_json_str(usage), now_wall_us, run_id),
        )
    _prune_settled_dispatches_in_tx(conn, run_id=run_id, now_wall_us=now_wall_us)
    return True


def commit_supervision_dispatch_settlement_in_tx(
    conn: Any,
    *,
    dispatch_id: str,
    run_id: str,
    call_kind: Literal["system1", "blind_check"],
    final_status: str,
    reserved_microusd: int,
    billed_cost: int,
    settlement_status: Literal["pending", "settled"],
    now_wall_us: int,
) -> bool:
    """Atomically settle an in_flight/uncertain dispatch row and update cumulative_usage_json once."""
    cur = conn.execute(
        """
        UPDATE supervision_dispatch_log
           SET status = ?,
               actual_cost_microusd = ?,
               settlement_status = ?,
               updated_at_us = ?
         WHERE dispatch_id = ?
           AND status IN ('in_flight', 'uncertain')
        """,
        (final_status, billed_cost, settlement_status, now_wall_us, dispatch_id),
    )
    if cur.rowcount != 1:
        return False
    budget = _read_run_budget_in_tx(conn, run_id=run_id, call_kind=call_kind)
    if budget is not None:
        _, usage, spend_key, res_key = budget
        usage[res_key] = max(0, int(usage.get(res_key, 0)) - reserved_microusd)
        usage[spend_key] = int(usage.get(spend_key, 0)) + billed_cost
        conn.execute(
            _SQL_UPDATE_CUMULATIVE_USAGE,
            (canonical_json_str(usage), now_wall_us, run_id),
        )
    if settlement_status == "settled":
        _prune_settled_dispatches_in_tx(conn, run_id=run_id, now_wall_us=now_wall_us)
    return True


def retry_pending_settlements(
    store: WorkflowStore,
    *,
    run_id: str,
    quota_ledger: QuotaLedgerPort,
    now_wall_us: int,
) -> int:
    """Idempotently retry settled/settled_unknown_outcome rows whose settlement_status is still pending."""
    with store.read_conn() as conn:
        rows = conn.execute(
            """
            SELECT dispatch_id, reservation_id, reserved_microusd, actual_cost_microusd
              FROM supervision_dispatch_log
             WHERE run_id = ?
               AND status IN ('settled', 'settled_unknown_outcome')
               AND settlement_status = 'pending'
            """,
            (run_id,),
        ).fetchall()
    repaired = 0
    for row in rows:
        res_id = row["reservation_id"]
        billed = (
            int(row["actual_cost_microusd"])
            if row["actual_cost_microusd"] is not None
            else int(row["reserved_microusd"])
        )
        try:
            if res_id is not None:
                quota_ledger.settle(str(res_id), actual_cost_microusd=billed)
        except Exception:
            continue
        with store.write_tx() as conn:
            conn.execute(
                """
                UPDATE supervision_dispatch_log
                   SET settlement_status = 'settled',
                       actual_cost_microusd = ?,
                       updated_at_us = ?
                 WHERE dispatch_id = ?
                """,
                (billed, now_wall_us, str(row["dispatch_id"])),
            )
            _prune_settled_dispatches_in_tx(conn, run_id=run_id, now_wall_us=now_wall_us)
        repaired += 1
    return repaired


def _settle_dispatch_pending_then_commit(
    ctx: SupervisionCallContext,
    *,
    dispatch_id: str,
    call_kind: Literal["system1", "blind_check"],
    reservation: QuotaReservation,
    final_status: str,
    billed_cost: int,
) -> None:
    with ctx.store.write_tx() as conn:
        commit_supervision_dispatch_settlement_in_tx(
            conn,
            dispatch_id=dispatch_id,
            run_id=ctx.run_id,
            call_kind=call_kind,
            final_status=final_status,
            reserved_microusd=reservation.reserved_microusd,
            billed_cost=billed_cost,
            settlement_status="pending",
            now_wall_us=ctx.now_wall_us,
        )
        if billed_cost > reservation.reserved_microusd:
            append_audit_log_in_tx(
                conn,
                actor=_ACTOR_SUPERVISOR,
                action="supervision_spend_cap_overage",
                target=f"{ctx.run_id}:{dispatch_id}",
                outcome="overage_recorded",
                detail={
                    "billed_microusd": billed_cost,
                    "call_kind": call_kind,
                    "overage_microusd": billed_cost - reservation.reserved_microusd,
                    "reserved_microusd": reservation.reserved_microusd,
                },
                now_us=ctx.now_wall_us,
            )
    try:
        if reservation.reservation_id is not None:
            ctx.quota_ledger.settle(reservation.reservation_id, actual_cost_microusd=billed_cost)
    except Exception:
        return
    with ctx.store.write_tx() as conn:
        conn.execute(
            """
            UPDATE supervision_dispatch_log
               SET settlement_status = 'settled',
                   updated_at_us = ?
             WHERE dispatch_id = ?
            """,
            (ctx.now_wall_us, dispatch_id),
        )
        _prune_settled_dispatches_in_tx(conn, run_id=ctx.run_id, now_wall_us=ctx.now_wall_us)


def _compute_billed_cost(
    *,
    catalog_entry: ModelCatalogEntry,
    reserved_microusd: int,
    verdict_kind: VerdictKind,
    host_usage: HostUsageMetadata | None,
) -> int:
    """Bill measured cost verbatim, and on abstain bill max(reserved, measured) so overages are never hidden."""
    measured = (
        compute_host_catalog_cost(catalog_entry, host_usage) if host_usage is not None else None
    )
    if verdict_kind is VerdictKind.ABSTAIN:
        return max(reserved_microusd, measured or 0)
    return measured if measured is not None else reserved_microusd


def _release_reserving_tx(
    ctx: SupervisionCallContext,
    *,
    dispatch_id: str,
    call_kind: Literal["system1", "blind_check"],
    reserved_amt: int,
) -> None:
    with ctx.store.write_tx() as conn:
        release_reserving_dispatch_in_tx(
            conn,
            dispatch_id=dispatch_id,
            run_id=ctx.run_id,
            call_kind=call_kind,
            reserved_microusd=reserved_amt,
            now_wall_us=ctx.now_wall_us,
        )


def _release_ledger_best_effort(
    quota_ledger: QuotaLedgerPort, *, dispatch_id: str, reservation_id: str | None = None
) -> None:
    try:
        if reservation_id is not None:
            quota_ledger.release(reservation_id)
            return
        release_by_key = getattr(quota_ledger, "release_by_idempotency_key", None)
        if callable(release_by_key):
            release_by_key(dispatch_id)
    except Exception:
        return


def _begin_metered_dispatch(
    ctx: SupervisionCallContext,
    *,
    catalog_entry: ModelCatalogEntry,
    entry: RoutePoolEntry,
    lane_key: str,
    call_kind: Literal["system1", "blind_check"],
    reserve_microusd: int | None = None,
) -> tuple[str, QuotaReservation | None, bool, str | None]:
    dispatch_id = f"supdisp_{secrets.token_hex(12)}"
    if catalog_entry.egress_kind == "local_offline":
        _record_dispatch_row(
            ctx.store,
            _DispatchRow(
                dispatch_id=dispatch_id,
                run_id=ctx.run_id,
                lane_key=lane_key,
                call_kind=call_kind,
                route_id=entry.route_id,
                reasoning_effort=entry.reasoning_effort,
                status="settled",
                reservation_id=None,
                reserved_microusd=0,
                actual_cost_microusd=0,
                settlement_status="settled",
                boot_id=ctx.boot_id,
                now_wall_us=ctx.now_wall_us,
            ),
        )
        return dispatch_id, None, True, None

    reserved_amt = (
        max(1, catalog_entry.estimated_unit_cost_microusd)
        if reserve_microusd is None
        else max(1, reserve_microusd)
    )
    with ctx.store.write_tx() as conn:
        budget = _read_run_budget_in_tx(conn, run_id=ctx.run_id, call_kind=call_kind)
        if budget is None:
            return dispatch_id, None, False, "unknown_run"
        cap_amt, usage, spend_key, res_key = budget
        if int(usage.get(spend_key, 0)) + int(usage.get(res_key, 0)) + reserved_amt > cap_amt:
            _upsert_dispatch_row_in_tx(
                conn,
                _DispatchRow(
                    dispatch_id=dispatch_id,
                    run_id=ctx.run_id,
                    lane_key=lane_key,
                    call_kind=call_kind,
                    route_id=entry.route_id,
                    reasoning_effort=entry.reasoning_effort,
                    status="rejected_quota",
                    reservation_id=None,
                    reserved_microusd=0,
                    actual_cost_microusd=0,
                    settlement_status="released",
                    boot_id=ctx.boot_id,
                    now_wall_us=ctx.now_wall_us,
                ),
            )
            return dispatch_id, None, False, "quota_exhausted"
        usage[res_key] = int(usage.get(res_key, 0)) + reserved_amt
        conn.execute(
            _SQL_UPDATE_CUMULATIVE_USAGE,
            (canonical_json_str(usage), ctx.now_wall_us, ctx.run_id),
        )
        _upsert_dispatch_row_in_tx(
            conn,
            _DispatchRow(
                dispatch_id=dispatch_id,
                run_id=ctx.run_id,
                lane_key=lane_key,
                call_kind=call_kind,
                route_id=entry.route_id,
                reasoning_effort=entry.reasoning_effort,
                status="reserving",
                reservation_id=None,
                reserved_microusd=reserved_amt,
                actual_cost_microusd=None,
                settlement_status="pending",
                boot_id=ctx.boot_id,
                now_wall_us=ctx.now_wall_us,
            ),
        )

    try:
        reservation = ctx.quota_ledger.reserve(
            idempotency_key=dispatch_id,
            route_id=entry.route_id,
            max_cost_microusd=reserved_amt,
        )
    except Exception:
        _release_ledger_best_effort(ctx.quota_ledger, dispatch_id=dispatch_id)
        _release_reserving_tx(
            ctx, dispatch_id=dispatch_id, call_kind=call_kind, reserved_amt=reserved_amt
        )
        return dispatch_id, None, False, "quota_ledger_error"

    if not reservation.admitted:
        _release_reserving_tx(
            ctx, dispatch_id=dispatch_id, call_kind=call_kind, reserved_amt=reserved_amt
        )
        return dispatch_id, None, False, "quota_exhausted"

    if reservation.reserved_microusd != reserved_amt:
        _release_ledger_best_effort(
            ctx.quota_ledger,
            dispatch_id=dispatch_id,
            reservation_id=reservation.reservation_id,
        )
        _release_reserving_tx(
            ctx, dispatch_id=dispatch_id, call_kind=call_kind, reserved_amt=reserved_amt
        )
        return dispatch_id, None, False, "quota_reservation_mismatch"

    _record_dispatch_row(
        ctx.store,
        _DispatchRow(
            dispatch_id=dispatch_id,
            run_id=ctx.run_id,
            lane_key=lane_key,
            call_kind=call_kind,
            route_id=entry.route_id,
            reasoning_effort=entry.reasoning_effort,
            status="in_flight",
            reservation_id=reservation.reservation_id,
            reserved_microusd=reservation.reserved_microusd,
            actual_cost_microusd=None,
            settlement_status="pending",
            boot_id=ctx.boot_id,
            now_wall_us=ctx.now_wall_us,
        ),
    )
    return dispatch_id, reservation, True, None


def execute_decisions_call(
    ctx: SupervisionCallContext,
    *,
    plan: CompiledSupervisionPlan,
    snapshot: TrustedLaneMetrics,
    entry: RoutePoolEntry,
    catalog_entry: ModelCatalogEntry,
    evaluator: DecisionsEvaluatorPort,
    excerpt: str | None = None,
    excerpt_source: ExcerptSource | None = None,
    use_kind: ExcerptUse = "live",
) -> System1Verdict:
    framed_excerpt = _prepare_framed_excerpt(
        plan=plan,
        call_kind="system1",
        route_id=entry.route_id,
        use_kind=use_kind,
        excerpt=excerpt,
        excerpt_source=excerpt_source,
    )
    include_canary = framed_excerpt is not None
    payload = build_decisions_typed_request(
        plan=plan,
        snapshot=snapshot,
        entry=entry,
        framed_excerpt=framed_excerpt,
        include_canary=include_canary,
    )
    serialized = canonical_json_bytes(payload)
    scan = ctx.canary_scanner.scan_bytes(serialized)
    if scan.blocked:
        with ctx.store.write_tx() as conn:
            append_audit_log_in_tx(
                conn,
                actor=_ACTOR_SUPERVISOR,
                action="supervision_excerpt_canary_blocked",
                target=f"{ctx.run_id}:{snapshot.lane_key}",
                outcome="blocked",
                detail={"route_id": entry.route_id, "rule": scan.matched_rule},
                now_us=ctx.now_wall_us,
            )
        return System1Verdict(
            kind=VerdictKind.ABSTAIN,
            route_id=entry.route_id,
            reasoning_effort=entry.reasoning_effort,
            abstain_reason="excerpt_canary_blocked",
        )
    reserve_microusd = (
        None
        if catalog_entry.egress_kind == "local_offline"
        else _compute_dispatch_reserve_microusd(
            catalog_entry,
            serialized_bytes_len=len(serialized),
            max_output_tokens=plan.spec.system1.max_output_tokens,
        )
    )
    dispatch_id, reservation, admitted, reject_reason = _begin_metered_dispatch(
        ctx,
        catalog_entry=catalog_entry,
        entry=entry,
        lane_key=snapshot.lane_key,
        call_kind="system1",
        reserve_microusd=reserve_microusd,
    )
    if not admitted:
        return System1Verdict(
            kind=VerdictKind.ABSTAIN,
            route_id=entry.route_id,
            reasoning_effort=entry.reasoning_effort,
            abstain_reason=reject_reason or "quota_exhausted",
        )
    try:
        transport_res = evaluator.evaluate(entry.route_id, serialized)
        verdict = parse_decisions_typed_response(
            transport_res.raw_body_bytes,
            plan=plan,
            route_id=entry.route_id,
            reasoning_effort=entry.reasoning_effort,
            include_canary=include_canary,
        )
    except Exception:
        if reservation is not None:
            _settle_dispatch_pending_then_commit(
                ctx,
                dispatch_id=dispatch_id,
                call_kind="system1",
                reservation=reservation,
                final_status="settled_unknown_outcome",
                billed_cost=reservation.reserved_microusd,
            )
        return System1Verdict(
            kind=VerdictKind.ABSTAIN,
            route_id=entry.route_id,
            reasoning_effort=entry.reasoning_effort,
            abstain_reason="transport_error",
        )
    if reservation is not None:
        billed = _compute_billed_cost(
            catalog_entry=catalog_entry,
            reserved_microusd=reservation.reserved_microusd,
            verdict_kind=verdict.kind,
            host_usage=transport_res.host_usage,
        )
        _settle_dispatch_pending_then_commit(
            ctx,
            dispatch_id=dispatch_id,
            call_kind="system1",
            reservation=reservation,
            final_status="settled",
            billed_cost=billed,
        )
    return verdict


def execute_blind_check_call(
    ctx: SupervisionCallContext,
    *,
    plan: CompiledSupervisionPlan,
    snapshot: TrustedLaneMetrics,
    entry: RoutePoolEntry,
    catalog_entry: ModelCatalogEntry,
    verifier: BlindVerifierPort,
    excerpt: str | None = None,
    excerpt_source: ExcerptSource | None = None,
    use_kind: ExcerptUse = "live",
) -> BlindCheckVerdict:
    # Wave 2A blind checks are strictly metrics-only; runtime gate raises WorkflowPolicyError on any excerpt.
    _prepare_framed_excerpt(
        plan=plan,
        call_kind="blind_check",
        route_id=entry.route_id,
        use_kind=use_kind,
        excerpt=excerpt,
        excerpt_source=excerpt_source,
    )
    payload = build_blind_check_typed_request(plan=plan, snapshot=snapshot, entry=entry)
    serialized = canonical_json_bytes(payload)
    scan = ctx.canary_scanner.scan_bytes(serialized)
    if scan.blocked:
        with ctx.store.write_tx() as conn:
            append_audit_log_in_tx(
                conn,
                actor=_ACTOR_SUPERVISOR,
                action="supervision_blind_canary_blocked",
                target=f"{ctx.run_id}:{snapshot.lane_key}",
                outcome="blocked",
                detail={"route_id": entry.route_id, "rule": scan.matched_rule},
                now_us=ctx.now_wall_us,
            )
        return BlindCheckVerdict(
            kind=VerdictKind.ABSTAIN,
            route_id=entry.route_id,
            reasoning_effort=entry.reasoning_effort,
            abstain_reason="excerpt_canary_blocked",
        )
    reserve_microusd = (
        None
        if catalog_entry.egress_kind == "local_offline"
        else _compute_dispatch_reserve_microusd(
            catalog_entry,
            serialized_bytes_len=len(serialized),
            max_output_tokens=plan.spec.blind_check.max_output_tokens,
        )
    )
    dispatch_id, reservation, admitted, reject_reason = _begin_metered_dispatch(
        ctx,
        catalog_entry=catalog_entry,
        entry=entry,
        lane_key=snapshot.lane_key,
        call_kind="blind_check",
        reserve_microusd=reserve_microusd,
    )
    if not admitted:
        return BlindCheckVerdict(
            kind=VerdictKind.ABSTAIN,
            route_id=entry.route_id,
            reasoning_effort=entry.reasoning_effort,
            abstain_reason=reject_reason or "quota_exhausted",
        )
    try:
        transport_res = verifier.verify(entry.route_id, serialized)
        verdict = parse_blind_check_typed_response(
            transport_res.raw_body_bytes,
            plan=plan,
            route_id=entry.route_id,
            reasoning_effort=entry.reasoning_effort,
        )
    except Exception:
        if reservation is not None:
            _settle_dispatch_pending_then_commit(
                ctx,
                dispatch_id=dispatch_id,
                call_kind="blind_check",
                reservation=reservation,
                final_status="settled_unknown_outcome",
                billed_cost=reservation.reserved_microusd,
            )
        return BlindCheckVerdict(
            kind=VerdictKind.ABSTAIN,
            route_id=entry.route_id,
            reasoning_effort=entry.reasoning_effort,
            abstain_reason="transport_error",
        )
    if reservation is not None:
        billed = _compute_billed_cost(
            catalog_entry=catalog_entry,
            reserved_microusd=reservation.reserved_microusd,
            verdict_kind=verdict.kind,
            host_usage=transport_res.host_usage,
        )
        _settle_dispatch_pending_then_commit(
            ctx,
            dispatch_id=dispatch_id,
            call_kind="blind_check",
            reservation=reservation,
            final_status="settled",
            billed_cost=billed,
        )
    return verdict


class LocalRulesV1Evaluator:
    """Mandatory $0 deterministic offline System-1 evaluator (decisions:local-rules-v1)."""

    def evaluate(self, route_id: str, serialized_payload: bytes) -> TransportCallResult:
        del route_id
        req = json.loads(serialized_payload.decode("utf-8"))
        metrics = req["trusted_metrics"]
        choices = list(req["choices"])
        stall_s = int(metrics.get("stall_seconds", 0))
        errs = int(metrics.get("consecutive_broker_errors", 0))
        repeats = int(metrics.get("max_repeated_failing_tool_count", 0))
        cpu = metrics.get("cgroup_cpu_delta_ms_per_s")
        ping_pong = int(metrics.get("ping_pong_rounds", 0))

        if (errs >= 3 or repeats >= 3) and "escalate_fault" in choices:
            out = {"choice": "escalate_fault", "alert_score": 0.92}
        elif (
            stall_s >= 600
            and (cpu is None or float(cpu) < 50.0)
            and "suspected_stall" in choices
        ):
            out = {"choice": "suspected_stall", "alert_score": 0.85}
        elif ping_pong >= 4 and "suspected_stall" in choices:
            out = {"choice": "suspected_stall", "alert_score": 0.78}
        else:
            ratio = min(0.99, max(stall_s / 600.0, errs / 3.0, repeats / 3.0))
            out = {"choice": choices[0], "alert_score": round(ratio, 3)}
        return TransportCallResult(raw_body_bytes=canonical_json_bytes(out), host_usage=None)


class SyntheticBlindVerifier:
    """Deterministic $0 offline blind verifier returning closed 4-tool calls for CI/air-gapped hosts."""

    def verify(self, route_id: str, serialized_payload: bytes) -> TransportCallResult:
        del route_id
        req = json.loads(serialized_payload.decode("utf-8"))
        metrics = req["trusted_metrics"]
        tools = {t["name"]: t for t in req["tools"]}
        cats = tools["health_escalate_human"]["parameters"]["properties"]["category"]["enum"]
        stall_s = int(metrics.get("stall_seconds", 0))
        errs = int(metrics.get("consecutive_broker_errors", 0))
        repeats = int(metrics.get("max_repeated_failing_tool_count", 0))
        cpu = metrics.get("cgroup_cpu_delta_ms_per_s")

        if errs >= 3 or repeats >= 3 or (stall_s >= 600 and (cpu is None or float(cpu) < 50.0)):
            cat = "lane_stalled" if "lane_stalled" in cats else cats[0]
            call = {"name": "health_escalate_human", "arguments": {"category": cat}}
        else:
            call = {"name": "health_record_ok", "arguments": {}}
        return TransportCallResult(
            raw_body_bytes=canonical_json_bytes({"text": "", "tool_calls": [call]}),
            host_usage=None,
        )
