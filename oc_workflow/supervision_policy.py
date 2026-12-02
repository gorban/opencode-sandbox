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

from oc_workflow.canonical import canonical_json_bytes, canonical_json_str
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
)

CANARY_LABEL = "classifier_injection_suspected"
_CLOSING_TAG_RE = re.compile(r"</?\s*oc-untrusted-data\b", re.IGNORECASE)
_BIDI_AND_CONTROL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\u200e\u200f]"
)
_DISPATCH_PRUNE_AGE_US = 30 * 24 * 3600 * 1_000_000
_DISPATCH_MAX_ROWS_PER_RUN = 50_000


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
        with self._lock:
            if route_id in self._route_budgets:
                if self._route_used_locked(route_id) + needed_microusd > self._route_budgets[route_id]:
                    return False
            if self._total_budget is not None:
                if self._total_used_locked() + needed_microusd > self._total_budget:
                    return False
            return True

    def reserve(
        self, *, idempotency_key: str, route_id: str, max_cost_microusd: int
    ) -> QuotaReservation:
        with self._lock:
            if idempotency_key in self._by_idempotency:
                return self._by_idempotency[idempotency_key]
            if route_id in self._route_budgets:
                if self._route_used_locked(route_id) + max_cost_microusd > self._route_budgets[route_id]:
                    res = QuotaReservation(admitted=False, reason="route_budget_exhausted")
                    self._by_idempotency[idempotency_key] = res
                    return res
            if self._total_budget is not None:
                if self._total_used_locked() + max_cost_microusd > self._total_budget:
                    res = QuotaReservation(admitted=False, reason="total_budget_exhausted")
                    self._by_idempotency[idempotency_key] = res
                    return res
            res_id = f"res_{secrets.token_hex(12)}"
            self._reservations[res_id] = (route_id, max_cost_microusd, "open")
            res = QuotaReservation(
                admitted=True, reservation_id=res_id, reserved_microusd=max_cost_microusd
            )
            self._by_idempotency[idempotency_key] = res
            return res

    def settle(self, reservation_id: str, *, actual_cost_microusd: int) -> None:
        with self._lock:
            entry = self._reservations.get(reservation_id)
            if entry is None:
                return
            route_id, _, state = entry
            if state == "settled":
                return
            self._reservations[reservation_id] = (route_id, actual_cost_microusd, "settled")
            self._route_committed[route_id] = self._route_committed.get(route_id, 0) + actual_cost_microusd
            self._total_committed += actual_cost_microusd

    def release(self, reservation_id: str) -> None:
        with self._lock:
            entry = self._reservations.get(reservation_id)
            if entry is None:
                return
            route_id, _, state = entry
            if state != "open":
                return
            self._reservations[reservation_id] = (route_id, 0, "released")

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
    """Strip control/bidi chars, bound UTF-8 byte length, escape closing tags, and frame with 128-bit nonce."""
    cleaned = _BIDI_AND_CONTROL_RE.sub("", excerpt)
    encoded = cleaned.encode("utf-8")
    if len(encoded) > max_bytes:
        cleaned = encoded[:max_bytes].decode("utf-8", errors="ignore")
    escaped = _CLOSING_TAG_RE.sub("[escaped-oc-untrusted-data", cleaned)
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
    spec_pair = arg_specs.get(name)
    if spec_pair is None:
        return None
    arg_key, allowed = spec_pair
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
    in_cost = math.ceil((max(0, host_usage.input_tokens) * catalog_entry.input_token_microusd_per_1k) / 1000)
    out_cost = math.ceil((max(0, host_usage.output_tokens) * catalog_entry.output_token_microusd_per_1k) / 1000)
    return max(0, in_cost + out_cost)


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


def _record_dispatch_row(
    store: WorkflowStore,
    *,
    dispatch_id: str,
    run_id: str,
    lane_key: str,
    call_kind: Literal["system1", "blind_check"],
    route_id: str,
    reasoning_effort: str,
    status: str,
    reservation_id: str | None,
    reserved_microusd: int,
    actual_cost_microusd: int | None,
    settlement_status: str,
    boot_id: str,
    now_wall_us: int,
) -> None:
    with store.write_tx() as conn:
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
                dispatch_id,
                run_id,
                lane_key,
                call_kind,
                route_id,
                reasoning_effort,
                status,
                reservation_id,
                reserved_microusd,
                actual_cost_microusd,
                settlement_status,
                boot_id,
                now_wall_us,
                now_wall_us,
            ),
        )
        if status in ("settled", "settled_unknown_outcome", "rejected_quota") and settlement_status in (
            "settled",
            "released",
        ):
            _prune_settled_dispatches_in_tx(conn, run_id=run_id, now_wall_us=now_wall_us)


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
    *,
    store: WorkflowStore,
    quota_ledger: QuotaLedgerPort,
    dispatch_id: str,
    run_id: str,
    lane_key: str,
    call_kind: Literal["system1", "blind_check"],
    entry: RoutePoolEntry,
    reservation: QuotaReservation,
    final_status: str,
    billed_cost: int,
    boot_id: str,
    now_wall_us: int,
) -> None:
    _record_dispatch_row(
        store,
        dispatch_id=dispatch_id,
        run_id=run_id,
        lane_key=lane_key,
        call_kind=call_kind,
        route_id=entry.route_id,
        reasoning_effort=entry.reasoning_effort,
        status=final_status,
        reservation_id=reservation.reservation_id,
        reserved_microusd=reservation.reserved_microusd,
        actual_cost_microusd=billed_cost,
        settlement_status="pending",
        boot_id=boot_id,
        now_wall_us=now_wall_us,
    )
    try:
        if reservation.reservation_id is not None:
            quota_ledger.settle(reservation.reservation_id, actual_cost_microusd=billed_cost)
    except Exception:
        return
    _record_dispatch_row(
        store,
        dispatch_id=dispatch_id,
        run_id=run_id,
        lane_key=lane_key,
        call_kind=call_kind,
        route_id=entry.route_id,
        reasoning_effort=entry.reasoning_effort,
        status=final_status,
        reservation_id=reservation.reservation_id,
        reserved_microusd=reservation.reserved_microusd,
        actual_cost_microusd=billed_cost,
        settlement_status="settled",
        boot_id=boot_id,
        now_wall_us=now_wall_us,
    )


def _begin_metered_dispatch(
    *,
    store: WorkflowStore,
    quota_ledger: QuotaLedgerPort,
    catalog_entry: ModelCatalogEntry,
    entry: RoutePoolEntry,
    run_id: str,
    lane_key: str,
    call_kind: Literal["system1", "blind_check"],
    boot_id: str,
    now_wall_us: int,
) -> tuple[str, QuotaReservation | None, bool]:
    dispatch_id = f"supdisp_{secrets.token_hex(12)}"
    if catalog_entry.egress_kind == "local_offline":
        return dispatch_id, None, True
    reserved_amt = max(1, catalog_entry.estimated_unit_cost_microusd)
    _record_dispatch_row(
        store,
        dispatch_id=dispatch_id,
        run_id=run_id,
        lane_key=lane_key,
        call_kind=call_kind,
        route_id=entry.route_id,
        reasoning_effort=entry.reasoning_effort,
        status="reserving",
        reservation_id=None,
        reserved_microusd=reserved_amt,
        actual_cost_microusd=None,
        settlement_status="pending",
        boot_id=boot_id,
        now_wall_us=now_wall_us,
    )
    reservation = quota_ledger.reserve(
        idempotency_key=dispatch_id,
        route_id=entry.route_id,
        max_cost_microusd=reserved_amt,
    )
    if not reservation.admitted:
        _record_dispatch_row(
            store,
            dispatch_id=dispatch_id,
            run_id=run_id,
            lane_key=lane_key,
            call_kind=call_kind,
            route_id=entry.route_id,
            reasoning_effort=entry.reasoning_effort,
            status="rejected_quota",
            reservation_id=None,
            reserved_microusd=0,
            actual_cost_microusd=0,
            settlement_status="released",
            boot_id=boot_id,
            now_wall_us=now_wall_us,
        )
        return dispatch_id, None, False
    _record_dispatch_row(
        store,
        dispatch_id=dispatch_id,
        run_id=run_id,
        lane_key=lane_key,
        call_kind=call_kind,
        route_id=entry.route_id,
        reasoning_effort=entry.reasoning_effort,
        status="in_flight",
        reservation_id=reservation.reservation_id,
        reserved_microusd=reservation.reserved_microusd,
        actual_cost_microusd=None,
        settlement_status="pending",
        boot_id=boot_id,
        now_wall_us=now_wall_us,
    )
    return dispatch_id, reservation, True


def execute_decisions_call(
    *,
    plan: CompiledSupervisionPlan,
    snapshot: TrustedLaneMetrics,
    entry: RoutePoolEntry,
    catalog_entry: ModelCatalogEntry,
    excerpt: str | None,
    excerpt_source: ExcerptSource | None,
    use_kind: ExcerptUse,
    evaluator: DecisionsEvaluatorPort,
    canary_scanner: OverlapCanaryScannerPort,
    quota_ledger: QuotaLedgerPort,
    store: WorkflowStore,
    run_id: str,
    boot_id: str,
    now_wall_us: int,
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
    scan = canary_scanner.scan_bytes(serialized)
    if scan.blocked:
        with store.write_tx() as conn:
            append_audit_log_in_tx(
                conn,
                actor="host:supervisor",
                action="supervision_excerpt_canary_blocked",
                target=f"{run_id}:{snapshot.lane_key}",
                outcome="blocked",
                detail={"route_id": entry.route_id, "rule": scan.matched_rule},
                now_us=now_wall_us,
            )
        return System1Verdict(
            kind=VerdictKind.ABSTAIN,
            route_id=entry.route_id,
            reasoning_effort=entry.reasoning_effort,
            abstain_reason="excerpt_canary_blocked",
        )
    dispatch_id, reservation, admitted = _begin_metered_dispatch(
        store=store,
        quota_ledger=quota_ledger,
        catalog_entry=catalog_entry,
        entry=entry,
        run_id=run_id,
        lane_key=snapshot.lane_key,
        call_kind="system1",
        boot_id=boot_id,
        now_wall_us=now_wall_us,
    )
    if not admitted:
        return System1Verdict(
            kind=VerdictKind.ABSTAIN,
            route_id=entry.route_id,
            reasoning_effort=entry.reasoning_effort,
            abstain_reason="quota_exhausted",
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
                store=store,
                quota_ledger=quota_ledger,
                dispatch_id=dispatch_id,
                run_id=run_id,
                lane_key=snapshot.lane_key,
                call_kind="system1",
                entry=entry,
                reservation=reservation,
                final_status="settled_unknown_outcome",
                billed_cost=reservation.reserved_microusd,
                boot_id=boot_id,
                now_wall_us=now_wall_us,
            )
        return System1Verdict(
            kind=VerdictKind.ABSTAIN,
            route_id=entry.route_id,
            reasoning_effort=entry.reasoning_effort,
            abstain_reason="transport_error",
        )
    if reservation is not None:
        if verdict.kind is VerdictKind.ABSTAIN or transport_res.host_usage is None:
            billed = reservation.reserved_microusd
        else:
            billed = compute_host_catalog_cost(catalog_entry, transport_res.host_usage)
        _settle_dispatch_pending_then_commit(
            store=store,
            quota_ledger=quota_ledger,
            dispatch_id=dispatch_id,
            run_id=run_id,
            lane_key=snapshot.lane_key,
            call_kind="system1",
            entry=entry,
            reservation=reservation,
            final_status="settled",
            billed_cost=billed,
            boot_id=boot_id,
            now_wall_us=now_wall_us,
        )
    return verdict


def execute_blind_check_call(
    *,
    plan: CompiledSupervisionPlan,
    snapshot: TrustedLaneMetrics,
    entry: RoutePoolEntry,
    catalog_entry: ModelCatalogEntry,
    excerpt: str | None,
    excerpt_source: ExcerptSource | None,
    use_kind: ExcerptUse,
    verifier: BlindVerifierPort,
    canary_scanner: OverlapCanaryScannerPort,
    quota_ledger: QuotaLedgerPort,
    store: WorkflowStore,
    run_id: str,
    boot_id: str,
    now_wall_us: int,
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
    scan = canary_scanner.scan_bytes(serialized)
    if scan.blocked:
        with store.write_tx() as conn:
            append_audit_log_in_tx(
                conn,
                actor="host:supervisor",
                action="supervision_blind_canary_blocked",
                target=f"{run_id}:{snapshot.lane_key}",
                outcome="blocked",
                detail={"route_id": entry.route_id, "rule": scan.matched_rule},
                now_us=now_wall_us,
            )
        return BlindCheckVerdict(
            kind=VerdictKind.ABSTAIN,
            route_id=entry.route_id,
            reasoning_effort=entry.reasoning_effort,
            abstain_reason="excerpt_canary_blocked",
        )
    dispatch_id, reservation, admitted = _begin_metered_dispatch(
        store=store,
        quota_ledger=quota_ledger,
        catalog_entry=catalog_entry,
        entry=entry,
        run_id=run_id,
        lane_key=snapshot.lane_key,
        call_kind="blind_check",
        boot_id=boot_id,
        now_wall_us=now_wall_us,
    )
    if not admitted:
        return BlindCheckVerdict(
            kind=VerdictKind.ABSTAIN,
            route_id=entry.route_id,
            reasoning_effort=entry.reasoning_effort,
            abstain_reason="quota_exhausted",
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
                store=store,
                quota_ledger=quota_ledger,
                dispatch_id=dispatch_id,
                run_id=run_id,
                lane_key=snapshot.lane_key,
                call_kind="blind_check",
                entry=entry,
                reservation=reservation,
                final_status="settled_unknown_outcome",
                billed_cost=reservation.reserved_microusd,
                boot_id=boot_id,
                now_wall_us=now_wall_us,
            )
        return BlindCheckVerdict(
            kind=VerdictKind.ABSTAIN,
            route_id=entry.route_id,
            reasoning_effort=entry.reasoning_effort,
            abstain_reason="transport_error",
        )
    if reservation is not None:
        if verdict.kind is VerdictKind.ABSTAIN or transport_res.host_usage is None:
            billed = reservation.reserved_microusd
        else:
            billed = compute_host_catalog_cost(catalog_entry, transport_res.host_usage)
        _settle_dispatch_pending_then_commit(
            store=store,
            quota_ledger=quota_ledger,
            dispatch_id=dispatch_id,
            run_id=run_id,
            lane_key=snapshot.lane_key,
            call_kind="blind_check",
            entry=entry,
            reservation=reservation,
            final_status="settled",
            billed_cost=billed,
            boot_id=boot_id,
            now_wall_us=now_wall_us,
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
