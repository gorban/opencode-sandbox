"""Offline approval policy for PRD I and Wave 1D typed workflow approvals."""
from collections.abc import Callable, Iterable
import copy
from dataclasses import asdict, dataclass, replace
from enum import StrEnum
from hashlib import sha256
import hmac
import json
import re
from threading import Lock
import time
from typing import Any, Protocol


class Role(StrEnum):
    OPERATOR = "operator"
    ORCHESTRATOR = "orchestrator"
    WORKER_HOST = "worker_host"
    JOB = "job"


class Intent(StrEnum):
    PROBE_GRANT = "probe_grant"
    APPLY_ONCE = "apply_once"


class Operation(StrEnum):
    PROBE = "probe"
    APPLY = "apply"


class Decision(StrEnum):
    APPROVE = "approve"
    REJECT = "reject"


class State(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    ELIGIBLE_RETRY = "eligible_retry"
    REJECTED = "rejected"
    STALE = "stale"
    EXPIRED = "expired"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    UNCERTAIN = "uncertain"


class Reason(StrEnum):
    APPROVAL_NEEDED = "approval_needed"
    APPROVED = "approved"
    REJECTED = "rejected"
    STALE = "stale"
    EXPIRED = "expired"
    REVOKED = "revoked"
    READY = "ready"
    RETRY = "retry"
    ATTEMPTS_EXHAUSTED = "attempts_exhausted"
    UNAVAILABLE = "unavailable"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    UNCERTAIN = "uncertain"


class Outcome(StrEnum):
    SUCCEEDED = "succeeded"
    DEFINITE_FAILURE = "definite_failure"
    TRANSIENT_FAILURE = "transient_failure"
    UNKNOWN = "unknown"


class ProbeResult(StrEnum):
    OK = "ok"


class Denied(Exception):
    """A principal, operation, or record is inaccessible."""


class InvalidRequest(Exception):
    """The request failed the closed schema or catalog checks."""


class Unavailable(Exception):
    """A trusted fixture lookup or clock sample could not be used."""


class Conflict(Exception):
    """The requested transition cannot be performed in the current state."""


class CapacityExceeded(Exception):
    """The subject's allocation for this incarnation has been exhausted."""


@dataclass(frozen=True, slots=True)
class Principal:
    role: Role
    identifier: str


@dataclass(frozen=True, slots=True)
class Subject:
    worker_enrollment: str
    job_incarnation: str
    channel: str


@dataclass(frozen=True, slots=True)
class Worker:
    enrollment: str
    operator: Principal


@dataclass(frozen=True, slots=True)
class Job:
    subject: Subject
    orchestrator: Principal
    proposal_budget: int


@dataclass(frozen=True, slots=True)
class Capability:
    identifier: str
    operation: Operation
    target: str


@dataclass(frozen=True, slots=True)
class Reference:
    identifier: str
    capability: str


@dataclass(frozen=True, slots=True)
class Proposal:
    intent: Intent
    alias: str
    reference: str


@dataclass(frozen=True, slots=True)
class Pin:
    target: str
    revision: str
    alias_generation: int


@dataclass(frozen=True, slots=True)
class Payload:
    format_version: int
    incarnation: str
    request_id: str
    revision: int
    subject: Subject
    operator_session: str
    intent: Intent
    operation: Operation
    alias: str
    pin: Pin
    scope: str
    reference: str
    capability: str
    expires_at: int

    def digest(self) -> str:
        if type(self) is Payload:
            if self.format_version != 1:
                raise ValueError("v1 Payload requires format_version == 1")
        elif type(self) is TypedPayload:
            if (
                self.format_version != 2
                or self.kind not in _TYPED_KINDS
                or type(self.expires_at_ms) is not int
                or self.expires_at_ms <= 0
                or not _matches(self.body_digest, _DIGEST, 64)
            ):
                raise ValueError("invalid v2 TypedPayload")
            if self.expires_at_ms > MAX_HOST_TIME_MS:
                raise ValueError(f"invalid v2 TypedPayload: {_MSG_HOST_TIME_MS_LIMIT}")
        else:
            raise ValueError("unsupported Payload subclass")
        encoded = json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))
        return sha256(encoded.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class TypedPayload(Payload):
    kind: str
    expires_at_ms: int
    body_digest: str


@dataclass(frozen=True, slots=True)
class Status:
    """Display controller progress and invocation availability.

    Use ``state`` for the primary progress or outcome label, ``revoked`` for a
    separate grant-revocation label, and ``eligible`` to enable invocation.
    ``reason`` can explain current eligibility in a status response or describe
    the transition recorded by an audit event.

    For example, a one-shot operation succeeds and its reply is lost. The operator
    revokes the grant, then reconciliation confirms the success. The current
    status has ``state/reason`` of ``succeeded/revoked`` and the settlement event
    has ``succeeded/succeeded``. Both have ``revoked=True`` and ``eligible=False``.
    Display "Succeeded · Grant revoked" and disable invocation.
    """

    request_id: str
    target: str
    state: State
    reason: Reason
    eligible: bool
    revoked: bool
    consumed: bool
    probe_result: ProbeResult | None = None


@dataclass(frozen=True, slots=True)
class View:
    payload: Payload
    digest: str
    status: Status
    body: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class Event:
    status: Status
    worker_enrollment: str
    job_incarnation: str


@dataclass(frozen=True, slots=True)
class _DecisionRecord:
    actor: Principal
    decision: Decision
    revision: int
    digest: str


@dataclass(frozen=True, slots=True)
class _Revocation:
    actor: Principal
    ticks: int | None


@dataclass(slots=True)
class _Request:
    payload: Payload
    digest: str
    state: State = State.PENDING
    reason: Reason = Reason.APPROVAL_NEEDED
    attempts: int = 0
    consumed: bool = False
    decision: _DecisionRecord | None = None
    revocation: _Revocation | None = None
    body: dict[str, Any] | None = None
    boottime_deadline_ms: int = 0

    def effect_key(self) -> tuple[Operation, str, str]:
        return self.payload.operation, self.payload.pin.target, self.payload.scope


@dataclass(frozen=True, slots=True)
class Attempt:
    request_id: str
    number: int


class FixtureAdapter(Protocol):
    """Synchronous fixture only. All calls run under the controller lock.

    dispatch checks the pinned revision as part of its synthetic effect. For
    APPLY, its journal is the effect: SUCCEEDED means applied and DEFINITE_FAILURE
    means terminal proof of absence. A missing journal entry is UNKNOWN.
    """

    def target_revision(self, target: str) -> str | None: ...

    def set_target_revision(self, target: str, revision: str | None) -> None: ...

    def dispatch(self, attempt: Attempt, payload: Payload) -> Outcome: ...

    def reconcile(self, attempt: Attempt, payload: Payload) -> Outcome: ...


_ID = re.compile(r"[a-zA-Z0-9_-]{1,64}", re.ASCII)
_OPAQUE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", re.ASCII)
_WORKFLOW_ID = re.compile(r"(?:builtin|user)/[a-z0-9][a-z0-9-]{0,63}", re.ASCII)
_INSTANCE_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}", re.ASCII)
_REPO_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}", re.ASCII)
_SHA40 = re.compile(r"[0-9a-f]{40}", re.ASCII)
_INCARNATION_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)
_REQUEST_ID = re.compile(r"[0-9a-f]{64}", re.ASCII)
_DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)
_MAX_TICKS = (1 << 63) - 1
MAX_HOST_TIME_MS = 253_402_300_799_999
MAX_HOST_TIME_US = 253_402_300_799_999_999
_MSG_HOST_TIME_MS_LIMIT = (
    f"timestamp exceeds year-9999 limit ({MAX_HOST_TIME_MS} ms, 9999-12-31T23:59:59.999Z)"
)
_MSG_HOST_TIME_US_LIMIT = (
    f"timestamp exceeds year-9999 limit ({MAX_HOST_TIME_US} us, 9999-12-31T23:59:59.999999Z)"
)
_MAX_PROPOSALS_PER_JOB = 1024
_PROBE_ATTEMPTS = 3
# Proposal, decision, each attempt's outcome, an expiry/stale transition,
# revocation, and reconciliation. Reserve this upper bound at admission.
_EVENTS_PER_REQUEST = 1 + 1 + _PROBE_ATTEMPTS + 1 + 1 + 1
_INTENTS = {
    Intent.PROBE_GRANT: (Operation.PROBE, "fixture:probe", _PROBE_ATTEMPTS),
    Intent.APPLY_ONCE: (Operation.APPLY, "fixture:apply", 1),
}
_DISPATCHABLE = (State.APPROVED, State.ELIGIBLE_RETRY)
_REVOCABLE = (State.PENDING, *_DISPATCHABLE, State.UNCERTAIN)

TYPED_KIND_RUN_LEASE = "workflow_run_lease"
TYPED_KIND_RESUME_BATCH = "workflow_resume_batch"
TYPED_KIND_CALIBRATION_REPLAY_GRANT = "calibration_replay_grant"
_TYPED_KINDS = frozenset(
    {TYPED_KIND_RUN_LEASE, TYPED_KIND_RESUME_BATCH, TYPED_KIND_CALIBRATION_REPLAY_GRANT}
)
_BODY_DIGEST_DOMAIN = b"oc-ctrl-body-v1:"
_RUBRIC_DIGEST_DOMAIN = b"oc-workflow:supervision-rubric:v1:"
_REPLAY_SAMPLES_DIGEST_DOMAIN = b"oc-workflow:replay-samples:v1:"
_SEMANTICS_VERSION_WAVE1 = "wave1-statechart-v1"
_SEMANTICS_VERSION_WAVE2_SUPERVISION = "wave2-supervision-v1"
_SEMANTICS_VERSION_WAVE2_STATECHART = "wave2-statechart-v1"
_SEMANTICS_VERSION_WAVE3_SUPERVISION = "wave3-supervision-v1"
_SEMANTICS_VERSION_WAVE3_CALIBRATION_REPLAY = "wave3-calibration-replay-v1"
_SUPERVISION_PARAMS_SCHEMA = "supervision_run_parameters@1"
_VALID_ROUTE_KINDS = frozenset({"synthetic", "live"})
_VALID_OWNER_ROLES = frozenset({"operator", "orchestrator"})
_VALID_AUTONOMY = frozenset({"observe_only", "nudge_bounded", "orchestrator_signal"})
_VALID_WAVE3_AUTONOMY = frozenset({"nudge_bounded", "orchestrator_signal"})
_VALID_ORCHESTRATOR_SIGNALS = frozenset(
    {
        "wake_lane_stalled",
        "wake_broker_fault",
        "wake_workspace_churn",
        "wake_canary_security",
        "wake_classifier_drift",
    }
)
_VALID_DECISION_TYPES = frozenset({"choice", "noul", "score"})
_VALID_ACTION_CLASSES = frozenset({"none", "check", "escalate"})
_VALID_FRAMING_TEMPLATES = frozenset({"system1_lane_health_v1", "blind_lane_health_v1"})
_VALID_REASONING_EFFORTS = frozenset({"none", "low", "medium", "high", "max"})
_VALID_EXCERPT_SOURCES = frozenset({"broker_error_body", "safe_run_stderr"})
_VALID_EXCERPT_USES = frozenset({"live", "replay", "orchestrator_wake"})
_REPLAY_GRANT_ID = re.compile(r"crg_[a-zA-Z0-9_-]{8,96}", re.ASCII)
_DECISIONS_ROUTE_ID = re.compile(r"decisions:[a-z0-9][a-z0-9._-]{0,63}", re.ASCII)
_ROUTE_ID_RE = re.compile(r"[a-z][a-z0-9_-]{1,31}:[a-z0-9][a-z0-9._-]{0,63}", re.ASCII)
_CHOICE_LABEL_RE = re.compile(r"[a-z][a-z0-9_]{1,47}", re.ASCII)
_ORCH_ADDR_RE = re.compile(r"[a-z][a-z0-9._:@/-]{1,127}", re.ASCII)
_MAX_REPLAY_TTL_MS = 3_600_000
_MAX_REPLAY_SAMPLES = 200
_MAX_REPLAY_SPEND_MICROUSD = 5_000_000
_VALID_TARGET_SELECTORS = frozenset({"launched_targets", "bound_targets"})
_VALID_EXCERPT_DISCLOSURE_MODES = frozenset({"none", "error_excerpt"})
_VALID_TASK_INPUTS_PROVENANCE = frozenset({"operator_input", "worker_derived"})
_RESERVED_WORKER_TARGETS = frozenset({"local", "peer"})
_RESERVED_REMOTE_WORKER_TARGETS = frozenset({"local", "peer", "workstation"})
_WORKER_TARGET = re.compile(r"[a-z\d](?:[a-z\d-]{0,30}[a-z\d])?", re.ASCII)
_BOUND_LOCAL_TARGET = re.compile(r"[a-z\d](?:[a-z\d-]{0,22}[a-z\d])?", re.ASCII)
_BOUND_REMOTE_TARGET = re.compile(
    r"([a-z\d](?:[a-z\d-]{0,30}[a-z\d])?) / ([a-z\d](?:[a-z\d-]{0,22}[a-z\d])?)",
    re.ASCII,
)
_WAVE2_STATECHART_OBSERVE_ONLY_EFFECTS = frozenset({
    "read_metrics", "update_health_projection", "post_advisory_inbox",
})
_WAVE1_ALLOWED_EFFECTS = frozenset({
    "read_metrics", "update_health_projection", "post_advisory_inbox",
    "run_safe_verify", "spawn_lane", "acquire_lane_lease", "post_human_gate",
    "terminal_complete", "terminal_reject", "terminal_fail", "terminal_cancel",
})
_WAVE2_STATECHART_ALLOWED_EFFECTS = _WAVE1_ALLOWED_EFFECTS | frozenset({"spawn_scout_lane"})
_SUPERVISION_OFFLINE_EFFECTS = frozenset({
    "read_metrics", "update_health_projection", "post_advisory_inbox",
    "call_local_decisions_offline", "call_local_synthetic_verifier",
})
_SUPERVISION_METERED_EFFECTS = frozenset({
    "call_decisions_model", "call_blind_check_model",
})
_SUPERVISION_ALLOWED_EFFECTS = _SUPERVISION_OFFLINE_EFFECTS | _SUPERVISION_METERED_EFFECTS
_WAVE3_SUPERVISION_ALLOWED_EFFECTS = _SUPERVISION_ALLOWED_EFFECTS | frozenset(
    {"nudge_lane", "wake_orchestrator"}
)
_MAX_REACHABLE_EFFECTS = 16
_MAX_BATCH_ENTRIES = 16
_MAX_BOUND_TARGETS = 64
_MAX_DISPLAY_SUMMARY_BYTES = 8192
_MAX_REMAINING_LIMITS_BYTES = 16384
_METERED_AUTO_RESUME_WARNING = (
    "WARNING: Auto-resume on same-boot daemon restart is enabled for this metered "
    "observe_only supervisor and may resume paid LLM calls up to remaining spend caps "
    "and lease TTL."
)
_DISPLAY_FORBIDDEN_SINGLETONS: tuple[int, ...] = (
    0x00AD, 0x034F, 0x061C, 0x200B, 0x2800, 0x3164, 0xFEFF, 0xFFA0,
)
_DISPLAY_FORBIDDEN_INTERVALS: tuple[tuple[int, int], ...] = (
    (0x007F, 0x009F), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F),
    (0x200E, 0x200F), (0x2028, 0x202E), (0x2060, 0x206F), (0xD800, 0xDFFF),
    (0xFDD0, 0xFDEF), (0xFE00, 0xFE0D), (0xFFF0, 0xFFFB), (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF),
)
_DISPLAY_FORBIDDEN_CODEPOINT_RANGES: tuple[tuple[int, int], ...] = tuple(
    sorted(
        (
            *((cp, cp) for cp in _DISPLAY_FORBIDDEN_SINGLETONS),
            *_DISPLAY_FORBIDDEN_INTERVALS,
            *(((plane << 16) | 0xFFFE, (plane << 16) | 0xFFFF) for plane in range(17)),
        )
    )
)
_DISPLAY_BLANK_CODEPOINTS: frozenset[int] = frozenset(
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
_DISPLAY_ZWJ_JOINERS: frozenset[int] = frozenset({0x200C, 0x200D})
_DISPLAY_VS_SELECTORS: frozenset[int] = frozenset({0xFE0E, 0xFE0F})
_DISPLAY_CONTEXTUAL_JOINERS: frozenset[int] = _DISPLAY_ZWJ_JOINERS | _DISPLAY_VS_SELECTORS
_DISPLAY_EMOJI_ZWJ_VS16_BASES: frozenset[int] = frozenset(
    {0x26D3, 0x26F9, 0x2764, 0x1F3CB, 0x1F3CC, 0x1F3F3, 0x1F441, 0x1F575}
)
_UINT16 = r"(?:0|[1-9]\d{0,15})"
_DISPLAY_LIMITS_RE = re.compile(
    rf"limits: decisions_calls_per_hour=({_UINT16}) decisions_spend_microusd=({_UINT16}) "
    rf"fleet_checks_per_hour={_UINT16} audit_checks_per_hour={_UINT16} blind_spend_microusd=({_UINT16})",
    re.ASCII,
)
_DISPLAY_DISCLOSURE_RE = re.compile(
    rf"excerpt_disclosure: mode=(none|error_excerpt) routes=\[[^\]\n]*\] sources=\[[^\]\n]*\] uses=\[[^\]\n]*\] max_bytes={_UINT16}",
    re.ASCII,
)
_STATECHART_CAPS_RE = re.compile(
    rf"caps: max_turns=({_UINT16}) max_review_rounds=({_UINT16}) max_spawns=({_UINT16}) "
    rf"parallel_max_branches=({_UINT16}) max_subagent_spawns=({_UINT16})",
    re.ASCII,
)
_STATECHART_SCOPE_RE = re.compile(
    rf"scope: selector=(launched_targets|bound_targets) allow_remote_workers=(true|false) "
    rf"bound_count=({_UINT16}) lease_ttl_s=({_UINT16})",
    re.ASCII,
)
_STATECHART_SPEND_RE = re.compile(
    rf"spend: worst_case_microusd=({_UINT16}) max_decisions_microusd=({_UINT16}) max_blind_check_microusd=({_UINT16})",
    re.ASCII,
)
_STATECHART_POOL_ENTRY_TOK = r"[a-z0-9][a-z0-9._:/-]{0,127}@(?:none|low|medium|high|max)"
_STATECHART_SLOT_TOK = (
    rf"[a-z0-9][a-z0-9_.:-]{{0,127}}\({_STATECHART_POOL_ENTRY_TOK}(?:,{_STATECHART_POOL_ENTRY_TOK})*\)"
)
_STATECHART_POOLS_RE = re.compile(
    rf"route_pools: policy=host_auto_fallback slots=\[(?:{_STATECHART_SLOT_TOK}(?:; {_STATECHART_SLOT_TOK})*)?\]",
    re.ASCII,
)
_STATECHART_BINDING_TOK = (
    r"[a-z][a-z0-9_]{0,63}(?::[a-z][a-z0-9_]{0,63})?\.[A-Za-z0-9][A-Za-z0-9._-]{0,63}<-"
    r"(?:run_inputs\.[a-z_]+|stages\.[a-z][a-z0-9_]{0,63}\.[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
    r"|parallel\.[a-z][a-z0-9_]{0,63}\.[a-z][a-z0-9_]{0,63}\.[A-Za-z0-9][A-Za-z0-9._-]{0,63})"
)
_STATECHART_BINDINGS_RE = re.compile(
    rf"worker_derived_prompt_bindings: \[(?:{_STATECHART_BINDING_TOK}(?:, {_STATECHART_BINDING_TOK})*)?\]",
    re.ASCII,
)
_STATECHART_TTL_TOLERANCE_MS = 60_000
_RUN_LEASE_KEYS = frozenset({
    "semantics_version", "is_resume_batch", "resume_from_run_id",
    "requested_by", "owner_role", "inputs", "run_id", "workflow_id",
    "spec_digest", "workflow_plan_digest", "route_kind", "autonomy",
    "target_scope", "allowed_orchestrator_signals", "reachable_effects",
    "lane_caps", "nudge_caps", "decisions_caps", "blind_check_caps",
    "expires_at_ms",
})
_WAVE2_STATECHART_RUN_LEASE_KEYS = _RUN_LEASE_KEYS | frozenset({
    "route_pools_digest", "stage_contracts_digest", "worker_target",
    "task_inputs_provenance", "display_summary", "display_summary_sha256",
})
_SUPERVISION_RUN_LEASE_KEYS = frozenset({
    "semantics_version", "is_resume_batch", "resume_from_run_id",
    "requested_by", "owner_role", "run_id", "workflow_id", "instance_name",
    "spec_digest", "workflow_plan_digest", "route_kind", "autonomy",
    "target_scope", "allowed_orchestrator_signals", "reachable_effects",
    "lane_caps", "nudge_caps", "decisions_caps", "blind_check_caps",
    "expires_at_ms", "supervision_params", "supervision_digests",
    "excerpt_disclosure_mode", "is_metered", "display_summary",
    "display_summary_sha256",
})
_SUPERVISION_PARAMS_KEYS = frozenset({
    "schema", "target_selector", "bound_targets",
    "allow_remote_workers", "auto_resume_metered_observe_only",
})
_SUPERVISION_DIGESTS_KEYS = frozenset({
    "candidate_rubric_digest", "limits_digest",
    "route_pools_digest", "supervision_policy_digest",
})
_WAVE3_SUPERVISION_RUN_LEASE_KEYS = _SUPERVISION_RUN_LEASE_KEYS | frozenset({
    "orchestrator_wake_caps", "orchestrator_target", "orchestrator_wake_excerpt_disclosure",
})
_WAVE3_SUPERVISION_DIGESTS_KEYS = _SUPERVISION_DIGESTS_KEYS | frozenset({"templates_digest"})
_WAVE3_NUDGE_CAPS_KEYS = frozenset({
    "max_total", "max_per_target_per_hour", "min_interval_s",
    "max_per_incident", "defer_during_human_lease", "human_lease_release_grace_s",
})
_WAVE3_WAKE_CAPS_KEYS = frozenset({"max_total", "max_per_hour", "min_interval_s"})
_ORCHESTRATOR_TARGET_KEYS = frozenset({"orchestrator_addr", "orchestrator_incarnation_id"})
_CALIBRATION_REPLAY_GRANT_KEYS = frozenset({
    "semantics_version", "grant_id", "requesting_principal", "owner_role",
    "run_id", "workflow_id", "active_spec_digest", "active_rubric_digest",
    "candidate_spec_digest", "candidate_rubric_digest", "outbound_rubric_params",
    "diff_flags", "authorized_sample_scope", "approved_decisions_route",
    "approved_model_effort", "route_kind", "excerpt_disclosure",
    "max_replay_samples", "max_replay_calls", "max_replay_spend_microusd",
    "expires_at_ms", "display_summary", "display_summary_sha256",
})
_OUTBOUND_RUBRIC_KEYS = frozenset({
    "decision_type", "rubric", "choices", "healthy_choice",
    "choice_class", "framing_template_id", "max_output_tokens", "canary_enabled",
})
_REPLAY_DIFF_FLAG_KEYS = frozenset({
    "rubric_changed", "choices_changed", "choice_class_changed",
    "healthy_choice_changed", "canary_changed", "excerpt_disclosure_changed",
})
_REPLAY_DISCLOSURE_KEYS = frozenset({
    "mode", "sources", "allowed_routes", "permitted_uses", "max_bytes",
})
_REPLAY_SAMPLE_SCOPE_KEYS = frozenset({"sample_ids", "sample_set_digest"})
_SUPERVISION_DECISIONS_CAPS_KEYS = frozenset({"max_spend_microusd", "max_calls_per_hour"})
_RUN_INPUTS_KEYS = frozenset({
    "instance_name", "repo_id", "base_commit_sha", "task_title", "task_brief_md",
})
_TARGET_SCOPE_KEYS = frozenset({"allow_remote_workers", "bound_targets", "target_selector"})
_LANE_CAPS_KEYS = frozenset({"max_turns", "max_review_rounds", "max_spawns"})
_SPEND_CAP_KEYS = frozenset({"max_spend_microusd"})
_NUDGE_CAPS_ALLOWED_KEYS = frozenset({"max_total", "max_per_target_per_hour"})
_RESUME_BATCH_KEYS = frozenset({
    "card_id", "card_digest", "daemon_incarnation", "operator_session_id",
    "card_expires_at_us", "eligible_entries", "excluded_runs_with_reasons",
})
_RESUME_ENTRY_KEYS = frozenset({
    "run_id", "workflow_id", "instance_name", "spec_digest",
    "workflow_plan_digest", "route_kind", "reachable_effects",
    "started_by_role", "autonomy", "remaining_limits_json",
    "reserved_grant_generation", "fresh_lease_expires_at_us",
    "target_scope", "allowed_orchestrator_signals",
    "state_version", "last_event_seq", "head_hash",
})
_SUPERVISION_RESUME_ENTRY_KEYS = _RESUME_ENTRY_KEYS | frozenset({"semantics_version"})
_SUPERVISION_RESUME_ZERO_KEYS = ("max_turns", "max_review_rounds", "max_spawns")
_SUPERVISION_RESUME_OPT_ZERO_KEYS = ("max_total_nudges_per_run", "max_nudges_per_target_per_hour")
_EXCLUDED_RUN_KEYS = frozenset({"run_id", "workflow_id", "exclusion_reasons", "state_version"})


def default_boottime_wall_bracket_clock() -> tuple[int, int, int]:
    """Sample CLOCK_BOOTTIME before and after wall time (milliseconds)."""
    boot_before_ms = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000
    wall_ms = time.time_ns() // 1_000_000
    boot_after_ms = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000
    return boot_before_ms, wall_ms, boot_after_ms


def default_boottime_wall_clock() -> tuple[int, int]:
    """Return (boottime_after_ms, wall_ms) with CLOCK_BOOTTIME sampled after wall time."""
    _, wall_ms, boot_after_ms = default_boottime_wall_bracket_clock()
    return boot_after_ms, wall_ms


def _valid_tick(value: object) -> bool:
    return type(value) is int and 0 <= value <= _MAX_TICKS


def _valid_pos_int(value: object) -> bool:
    return type(value) is int and 0 < value <= _MAX_TICKS


def _require_host_time_ms(value: Any, *, label: str) -> None:
    if type(value) is not int or value <= 0:
        raise InvalidRequest()
    if value > MAX_HOST_TIME_MS:
        raise InvalidRequest(f"{label}: {_MSG_HOST_TIME_MS_LIMIT}")


def _require_host_time_us(value: Any, *, label: str) -> None:
    if type(value) is not int or value <= 0:
        raise InvalidRequest()
    if value > MAX_HOST_TIME_US:
        raise InvalidRequest(f"{label}: {_MSG_HOST_TIME_US_LIMIT}")


def _check_wall_ms(wall_ms: int) -> None:
    if wall_ms > MAX_HOST_TIME_MS:
        raise Unavailable(f"wall_ms: {_MSG_HOST_TIME_MS_LIMIT}")


_MAX_JSON_DEPTH = 32


def _validate_json_value(value: Any, *, _depth: int = 0) -> None:
    if _depth > _MAX_JSON_DEPTH:
        raise InvalidRequest()
    if value is None or type(value) in (bool, int, str):
        return
    if type(value) is list:
        for item in value:
            _validate_json_value(item, _depth=_depth + 1)
        return
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise InvalidRequest()
            _validate_json_value(item, _depth=_depth + 1)
        return
    raise InvalidRequest()


def _valid_enum(value: Any, allowed: frozenset[str]) -> bool:
    return type(value) is str and value in allowed


def _canonical_json_bytes(obj: Any) -> bytes:
    _validate_json_value(obj)
    return json.dumps(
        obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def compute_controller_body_digest(kind: str, body: dict[str, Any]) -> str:
    """Compute domain-separated SHA-256 over a typed controller approval body."""
    if type(kind) is not str or kind not in _TYPED_KINDS or type(body) is not dict:
        raise InvalidRequest()
    return sha256(_BODY_DIGEST_DOMAIN + _canonical_json_bytes({"body": body, "kind": kind})).hexdigest()


def _valid_sorted_str_list(value: Any, *, max_len: int | None = None) -> bool:
    if type(value) is not list:
        return False
    if max_len is not None and len(value) > max_len:
        return False
    if not all(type(item) is str and bool(item) for item in value):
        return False
    return value == sorted(set(value))


def _validate_target_scope(scope: Any) -> None:
    if type(scope) is not dict or set(scope.keys()) != _TARGET_SCOPE_KEYS:
        raise InvalidRequest()
    if type(scope["allow_remote_workers"]) is not bool:
        raise InvalidRequest()
    selector = scope["target_selector"]
    bound = scope["bound_targets"]
    if type(selector) is not str or selector not in _VALID_TARGET_SELECTORS:
        raise InvalidRequest()
    if type(bound) is not list or not all(type(t) is str and bool(t) for t in bound):
        raise InvalidRequest()


def _validate_supervision_target_scope(scope: Any) -> None:
    _validate_target_scope(scope)
    bound = scope["bound_targets"]
    if (
        len(bound) > _MAX_BOUND_TARGETS
        or bound != sorted(set(bound))
        or not all(_matches(t, _OPAQUE_ID, 128) for t in bound)
    ):
        raise InvalidRequest()
    if scope["target_selector"] == "launched_targets" and bound:
        raise InvalidRequest()
    if scope["target_selector"] == "bound_targets" and not bound:
        raise InvalidRequest()


def _is_forbidden_display_codepoint(code: int) -> bool:
    if code < 0x20:
        return code != 0x0A
    return any(lo <= code <= hi for lo, hi in _DISPLAY_FORBIDDEN_CODEPOINT_RANGES)


def _is_disallowed_display_neighbor(code: int) -> bool:
    return (
        code <= 0x7F
        or code == 0xFFFD
        or code in _DISPLAY_BLANK_CODEPOINTS
        or code in _DISPLAY_CONTEXTUAL_JOINERS
        or _is_forbidden_display_codepoint(code)
    )


def _is_allowed_display_emoji_pair(codes: list[int], idx: int) -> bool:
    return (
        idx > 0
        and idx + 2 < len(codes)
        and codes[idx] == 0xFE0F
        and codes[idx + 1] == 0x200D
        and codes[idx - 1] in _DISPLAY_EMOJI_ZWJ_VS16_BASES
        and not _is_disallowed_display_neighbor(codes[idx + 2])
    )


def _is_display_contextual_allowed(codes: list[int], idx: int) -> bool:
    if codes[idx] in _DISPLAY_ZWJ_JOINERS:
        if idx > 0 and _is_allowed_display_emoji_pair(codes, idx - 1):
            return True
        return (
            idx > 0
            and idx + 1 < len(codes)
            and not _is_disallowed_display_neighbor(codes[idx - 1])
            and not _is_disallowed_display_neighbor(codes[idx + 1])
        )
    if _is_allowed_display_emoji_pair(codes, idx):
        return True
    if idx == 0 or _is_disallowed_display_neighbor(codes[idx - 1]):
        return False
    return idx + 1 >= len(codes) or codes[idx + 1] not in _DISPLAY_CONTEXTUAL_JOINERS


def _has_forbidden_display_char(text: str) -> bool:
    codes = [ord(ch) for ch in text]
    for idx, code in enumerate(codes):
        if _is_forbidden_display_codepoint(code):
            return True
        if code in _DISPLAY_CONTEXTUAL_JOINERS and not _is_display_contextual_allowed(codes, idx):
            return True
    return False


def _extract_verified_display_summary(body: dict[str, Any]) -> str:
    summary = body["display_summary"]
    digest = body["display_summary_sha256"]
    if (
        type(summary) is not str
        or not summary
        or _has_forbidden_display_char(summary)
        or len(summary.encode("utf-8")) > _MAX_DISPLAY_SUMMARY_BYTES
        or not _matches(digest, _DIGEST, 64)
    ):
        raise InvalidRequest()
    actual_digest = sha256(summary.encode("utf-8")).hexdigest()
    if not hmac.compare_digest(actual_digest, digest):
        raise InvalidRequest()
    return summary


def _parse_remaining_limits_dict(raw_json: str) -> dict[str, Any]:
    try:
        encoded = raw_json.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise InvalidRequest() from exc
    if len(encoded) > _MAX_REMAINING_LIMITS_BYTES:
        raise InvalidRequest()
    try:
        parsed = json.loads(raw_json)
    except ValueError as exc:
        raise InvalidRequest() from exc
    if type(parsed) is not dict:
        raise InvalidRequest()
    return parsed


def _validate_supervision_display_summary(body: dict[str, Any]) -> None:
    summary = _extract_verified_display_summary(body)
    auto_resume = body["supervision_params"]["auto_resume_metered_observe_only"]
    lines = summary.split("\n")
    expected_line_count = 9 if auto_resume else 8
    if len(lines) != expected_line_count:
        raise InvalidRequest()
    expected_header = (
        f"workflow={body['workflow_id']} mode=supervision autonomy=observe_only "
        f"route_kind={body['route_kind']} is_metered={'true' if body['is_metered'] else 'false'}"
    )
    if lines[0] != expected_header:
        raise InvalidRequest()
    _validate_supervision_display_lines(lines, body, auto_resume=auto_resume)


def _validate_supervision_display_lines(
    lines: list[str], body: dict[str, Any], *, auto_resume: bool
) -> None:
    lim_match = _DISPLAY_LIMITS_RE.fullmatch(lines[1])
    disc_match = _DISPLAY_DISCLOSURE_RE.fullmatch(lines[2])
    if (
        lim_match is None
        or int(lim_match.group(1)) != body["decisions_caps"]["max_calls_per_hour"]
        or int(lim_match.group(2)) != body["decisions_caps"]["max_spend_microusd"]
        or int(lim_match.group(3)) != body["blind_check_caps"]["max_spend_microusd"]
        or disc_match is None
        or disc_match.group(1) != body["excerpt_disclosure_mode"]
    ):
        raise InvalidRequest()
    if (
        not lines[3].startswith("system1_pool: ")
        or len(lines[3]) <= len("system1_pool: ")
        or not lines[4].startswith("blind_check_pool: ")
        or len(lines[4]) <= len("blind_check_pool: ")
        or not lines[5].startswith("system1_policy: ")
        or "abstain_policy=fail_closed_abstain" not in lines[5]
        or not lines[6].startswith("system1_choices: ")
    ):
        raise InvalidRequest()
    try:
        choices_obj = json.loads(lines[6][len("system1_choices: "):])
    except ValueError as exc:
        raise InvalidRequest() from exc
    if type(choices_obj) is not dict or not choices_obj:
        raise InvalidRequest()
    if auto_resume and lines[7] != _METERED_AUTO_RESUME_WARNING:
        raise InvalidRequest()
    rubric_line = lines[-1]
    if not rubric_line.startswith("rubric_json="):
        raise InvalidRequest()
    try:
        rubric_val = json.loads(rubric_line[len("rubric_json="):])
    except ValueError as exc:
        raise InvalidRequest() from exc
    if type(rubric_val) is not str:
        raise InvalidRequest()


def _validate_supervision_params_and_digests(body: dict[str, Any]) -> None:
    params = body["supervision_params"]
    scope = body["target_scope"]
    if (
        type(params) is not dict
        or set(params.keys()) != _SUPERVISION_PARAMS_KEYS
        or params["schema"] != _SUPERVISION_PARAMS_SCHEMA
        or type(params["auto_resume_metered_observe_only"]) is not bool
        or params["target_selector"] != scope["target_selector"]
        or params["bound_targets"] != scope["bound_targets"]
        or params["allow_remote_workers"] != scope["allow_remote_workers"]
    ):
        raise InvalidRequest()
    digests = body["supervision_digests"]
    if type(digests) is not dict or set(digests.keys()) != _SUPERVISION_DIGESTS_KEYS:
        raise InvalidRequest()
    if not all(_matches(digests[k], _DIGEST, 64) for k in _SUPERVISION_DIGESTS_KEYS):
        raise InvalidRequest()


def _validate_supervision_common_fields(body: dict[str, Any]) -> None:
    if (
        body["is_resume_batch"] is not False
        or body["resume_from_run_id"] is not None
        or body["owner_role"] != "operator"
        or type(body["is_metered"]) is not bool
        or not _matches(body["requested_by"], _ID, 64)
        or not _matches(body["run_id"], _OPAQUE_ID, 128)
        or not _matches(body["workflow_id"], _WORKFLOW_ID, 72)
        or not _matches(body["instance_name"], _INSTANCE_NAME, 63)
        or not _matches(body["spec_digest"], _DIGEST, 64)
        or not _matches(body["workflow_plan_digest"], _DIGEST, 64)
        or not _valid_enum(body["route_kind"], _VALID_ROUTE_KINDS)
        or not _valid_enum(body["excerpt_disclosure_mode"], _VALID_EXCERPT_DISCLOSURE_MODES)
        or not _valid_sorted_str_list(body["reachable_effects"], max_len=_MAX_REACHABLE_EFFECTS)
    ):
        raise InvalidRequest()
    _require_host_time_ms(body["expires_at_ms"], label="expires_at_ms")


def _validate_supervision_decisions_and_blind_caps(
    body: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    lane_caps = body["lane_caps"]
    if (
        type(lane_caps) is not dict
        or set(lane_caps.keys()) != _LANE_CAPS_KEYS
        or any(type(lane_caps[k]) is not int or lane_caps[k] != 0 for k in _LANE_CAPS_KEYS)
    ):
        raise InvalidRequest()
    dec = body["decisions_caps"]
    bc = body["blind_check_caps"]
    if (
        type(dec) is not dict
        or set(dec.keys()) != _SUPERVISION_DECISIONS_CAPS_KEYS
        or not _valid_tick(dec["max_spend_microusd"])
        or not _valid_tick(dec["max_calls_per_hour"])
        or type(bc) is not dict
        or set(bc.keys()) != _SPEND_CAP_KEYS
        or not _valid_tick(bc["max_spend_microusd"])
    ):
        raise InvalidRequest()
    return dec, bc


def _validate_supervision_caps_and_effects(body: dict[str, Any]) -> None:
    dec, bc = _validate_supervision_decisions_and_blind_caps(body)
    nudge_caps = body["nudge_caps"]
    if (
        type(nudge_caps) is not dict
        or "max_total" not in nudge_caps
        or not set(nudge_caps.keys()).issubset(_NUDGE_CAPS_ALLOWED_KEYS)
        or any(type(v) is not int or v != 0 for v in nudge_caps.values())
    ):
        raise InvalidRequest()
    effects = set(body["reachable_effects"])
    if not effects <= _SUPERVISION_ALLOWED_EFFECTS:
        raise InvalidRequest()
    _validate_supervision_metered_symmetry(body, effects, dec, bc)


def _validate_supervision_metered_symmetry(
    body: dict[str, Any],
    effects: set[str],
    dec: dict[str, Any],
    bc: dict[str, Any],
) -> None:
    is_metered = body["is_metered"]
    dec_spend = dec["max_spend_microusd"]
    dec_calls = dec["max_calls_per_hour"]
    bc_spend = bc["max_spend_microusd"]
    if not is_metered:
        if (
            body["route_kind"] != "synthetic"
            or not effects <= _SUPERVISION_OFFLINE_EFFECTS
            or dec_spend != 0
            or bc_spend != 0
            or body["supervision_params"]["auto_resume_metered_observe_only"] is not False
            or (dec_calls > 0) != ("call_local_decisions_offline" in effects)
        ):
            raise InvalidRequest()
        return
    if body["route_kind"] != "live" or not (effects & _SUPERVISION_METERED_EFFECTS):
        raise InvalidRequest()
    if "call_decisions_model" in effects:
        if dec_spend == 0 or dec_calls == 0:
            raise InvalidRequest()
    elif dec_spend != 0 or (dec_calls > 0) != ("call_local_decisions_offline" in effects):
        raise InvalidRequest()
    if ("call_blind_check_model" in effects) != (bc_spend > 0):
        raise InvalidRequest()


def _validate_supervision_run_lease_body(body: dict[str, Any]) -> str:
    if set(body.keys()) != _SUPERVISION_RUN_LEASE_KEYS:
        raise InvalidRequest()
    _validate_supervision_common_fields(body)
    if body["autonomy"] != "observe_only" or body["allowed_orchestrator_signals"] != []:
        raise InvalidRequest()
    _validate_supervision_target_scope(body["target_scope"])
    _validate_supervision_params_and_digests(body)
    _validate_supervision_caps_and_effects(body)
    _validate_supervision_display_summary(body)
    return f"{TYPED_KIND_RUN_LEASE}:{body['run_id']}"


def _validate_orchestrator_target_obj(target: Any) -> dict[str, str]:
    if type(target) is not dict or set(target.keys()) != _ORCHESTRATOR_TARGET_KEYS:
        raise InvalidRequest()
    if (
        not _matches(target["orchestrator_addr"], _ORCH_ADDR_RE, 128)
        or not _matches(target["orchestrator_incarnation_id"], _OPAQUE_ID, 128)
    ):
        raise InvalidRequest()
    return target


def _validate_wave3_supervision_params_and_digests(body: dict[str, Any]) -> None:
    params = body["supervision_params"]
    expected_keys = (
        _SUPERVISION_PARAMS_KEYS | {"orchestrator_target"}
        if body["autonomy"] == "orchestrator_signal"
        else _SUPERVISION_PARAMS_KEYS
    )
    if (
        type(params) is not dict
        or set(params.keys()) != expected_keys
        or params["schema"] != _SUPERVISION_PARAMS_SCHEMA
        or params["auto_resume_metered_observe_only"] is not False
    ):
        raise InvalidRequest()
    scope = body["target_scope"]
    if (
        params["target_selector"] != scope["target_selector"]
        or params["bound_targets"] != scope["bound_targets"]
        or params["allow_remote_workers"] is not scope["allow_remote_workers"]
    ):
        raise InvalidRequest()
    orch_target = body["orchestrator_target"]
    if body["autonomy"] == "orchestrator_signal":
        _validate_orchestrator_target_obj(orch_target)
        if params["orchestrator_target"] != orch_target:
            raise InvalidRequest()
    elif orch_target is not None:
        raise InvalidRequest()
    digests = body["supervision_digests"]
    if type(digests) is not dict or set(digests.keys()) != _WAVE3_SUPERVISION_DIGESTS_KEYS:
        raise InvalidRequest()
    if not all(_matches(digests[k], _DIGEST, 64) for k in _WAVE3_SUPERVISION_DIGESTS_KEYS):
        raise InvalidRequest()


def _validate_wave3_nudge_caps(nc: Any, autonomy: str, nudge_on: bool) -> None:
    if type(nc) is not dict or set(nc.keys()) != _WAVE3_NUDGE_CAPS_KEYS:
        raise InvalidRequest()
    if (
        type(nc["defer_during_human_lease"]) is not bool
        or not _valid_tick(nc["human_lease_release_grace_s"])
        or not (30 <= nc["human_lease_release_grace_s"] <= 600)
        or any(
            not _valid_tick(nc[k])
            for k in ("max_total", "max_per_target_per_hour", "min_interval_s", "max_per_incident")
        )
    ):
        raise InvalidRequest()
    if autonomy == "nudge_bounded" and not nudge_on:
        raise InvalidRequest()
    if nudge_on:
        if (
            not (1 <= nc["max_total"] <= 200)
            or not (1 <= nc["max_per_target_per_hour"] <= 12)
            or not (60 <= nc["min_interval_s"] <= 3600)
            or not (1 <= nc["max_per_incident"] <= 6)
            or nc["defer_during_human_lease"] is not True
        ):
            raise InvalidRequest()
        return
    if any(
        nc[k] != 0
        for k in ("max_total", "max_per_target_per_hour", "min_interval_s", "max_per_incident")
    ) or nc["defer_during_human_lease"] is not False:
        raise InvalidRequest()


def _validate_wave3_wake_caps(wc: Any, autonomy: str, wake_on: bool) -> None:
    if type(wc) is not dict or set(wc.keys()) != _WAVE3_WAKE_CAPS_KEYS:
        raise InvalidRequest()
    if any(not _valid_tick(wc[k]) for k in _WAVE3_WAKE_CAPS_KEYS):
        raise InvalidRequest()
    if wake_on != (autonomy == "orchestrator_signal"):
        raise InvalidRequest()
    if wake_on:
        if (
            not (1 <= wc["max_total"] <= 100)
            or not (1 <= wc["max_per_hour"] <= 30)
            or not (60 <= wc["min_interval_s"] <= 3600)
        ):
            raise InvalidRequest()
        return
    if any(wc[k] != 0 for k in _WAVE3_WAKE_CAPS_KEYS):
        raise InvalidRequest()


def _validate_wave3_nudge_and_wake_caps(body: dict[str, Any], effects: set[str]) -> None:
    _validate_wave3_nudge_caps(body["nudge_caps"], body["autonomy"], "nudge_lane" in effects)
    _validate_wave3_wake_caps(
        body["orchestrator_wake_caps"], body["autonomy"], "wake_orchestrator" in effects
    )


def _validate_wave3_supervision_display_summary(body: dict[str, Any]) -> None:
    summary = _extract_verified_display_summary(body)
    lines = summary.split("\n")
    if len(lines) != 11:
        raise InvalidRequest()
    expected_header = (
        f"workflow={body['workflow_id']} mode=supervision autonomy={body['autonomy']} "
        f"route_kind={body['route_kind']} is_metered={'true' if body['is_metered'] else 'false'}"
    )
    if lines[0] != expected_header:
        raise InvalidRequest()
    _validate_supervision_display_lines(lines, body, auto_resume=False)
    nc = body["nudge_caps"]
    wc = body["orchestrator_wake_caps"]
    expected_nudge = (
        f"nudge_caps: max_total={nc['max_total']} "
        f"max_per_target_per_hour={nc['max_per_target_per_hour']} "
        f"min_interval_s={nc['min_interval_s']} "
        f"max_per_incident={nc['max_per_incident']} "
        f"defer_during_human_lease={'true' if nc['defer_during_human_lease'] else 'false'} "
        f"human_lease_release_grace_s={nc['human_lease_release_grace_s']}"
    )
    sigs_json = json.dumps(body["allowed_orchestrator_signals"], separators=(",", ":"))
    wake_disc = "true" if body["orchestrator_wake_excerpt_disclosure"] else "false"
    expected_wake = (
        f"orchestrator_wake: max_total={wc['max_total']} "
        f"max_per_hour={wc['max_per_hour']} min_interval_s={wc['min_interval_s']} "
        f"signals={sigs_json} excerpt_disclosure={wake_disc}"
    )
    ot = body["orchestrator_target"]
    target_str = f"{ot['orchestrator_addr']}@{ot['orchestrator_incarnation_id']}" if ot else "none"
    expected_pins = (
        f"wave3_pins: orchestrator_target={target_str} "
        f"templates_digest={body['supervision_digests']['templates_digest']} auto_resume=false"
    )
    if lines[7] != expected_nudge or lines[8] != expected_wake or lines[9] != expected_pins:
        raise InvalidRequest()


def _validate_wave3_supervision_run_lease_body(body: dict[str, Any]) -> str:
    if set(body.keys()) != _WAVE3_SUPERVISION_RUN_LEASE_KEYS:
        raise InvalidRequest()
    _validate_supervision_common_fields(body)
    if (
        not _valid_enum(body["autonomy"], _VALID_WAVE3_AUTONOMY)
        or not _valid_sorted_str_list(body["allowed_orchestrator_signals"])
        or type(body["orchestrator_wake_excerpt_disclosure"]) is not bool
    ):
        raise InvalidRequest()
    sigs = body["allowed_orchestrator_signals"]
    if body["autonomy"] == "orchestrator_signal":
        if not sigs or not set(sigs) <= _VALID_ORCHESTRATOR_SIGNALS:
            raise InvalidRequest()
    elif sigs or body["orchestrator_wake_excerpt_disclosure"]:
        raise InvalidRequest()
    if body["excerpt_disclosure_mode"] == "none" and body["orchestrator_wake_excerpt_disclosure"]:
        raise InvalidRequest()
    _validate_supervision_target_scope(body["target_scope"])
    _validate_wave3_supervision_params_and_digests(body)
    dec, bc = _validate_supervision_decisions_and_blind_caps(body)
    effects = set(body["reachable_effects"])
    if not effects <= _WAVE3_SUPERVISION_ALLOWED_EFFECTS:
        raise InvalidRequest()
    _validate_wave3_nudge_and_wake_caps(body, effects)
    _validate_supervision_metered_symmetry(
        body, effects - {"nudge_lane", "wake_orchestrator"}, dec, bc
    )
    _validate_wave3_supervision_display_summary(body)
    return f"{TYPED_KIND_RUN_LEASE}:{body['run_id']}"


def _validate_wave3_supervision_remaining_limits(raw_json: str, effects: set[str]) -> None:
    parsed = _parse_remaining_limits_dict(raw_json)
    rem = parsed.get("remaining")
    if type(rem) is not dict:
        raise InvalidRequest()
    for key in _SUPERVISION_RESUME_ZERO_KEYS:
        if type(rem.get(key)) is not int or rem[key] != 0:
            raise InvalidRequest()
    nudge_rem = rem.get("max_total_nudges_per_run")
    wake_rem = rem.get("max_total_orchestrator_wakes_per_run")
    if (
        not _valid_tick(nudge_rem)
        or not _valid_tick(wake_rem)
        or ("nudge_lane" not in effects and nudge_rem != 0)
        or ("wake_orchestrator" not in effects and wake_rem != 0)
    ):
        raise InvalidRequest()
    for key in ("max_decisions_spend_microusd", "max_blind_check_spend_microusd"):
        if key in rem and not _valid_tick(rem[key]):
            raise InvalidRequest()


def _validate_outbound_rubric_params(params: Any, expected_digest: str) -> None:
    if type(params) is not dict or set(params.keys()) != _OUTBOUND_RUBRIC_KEYS:
        raise InvalidRequest()
    rubric = params["rubric"]
    choices = params["choices"]
    choice_class = params["choice_class"]
    if (
        not _valid_enum(params["decision_type"], _VALID_DECISION_TYPES)
        or type(rubric) is not str
        or not rubric.strip()
        or len(rubric.encode("utf-8")) > 4096
        or _has_forbidden_display_char(rubric)
        or type(choices) is not list
        or not (2 <= len(choices) <= 12)
        or len(set(choices)) != len(choices)
        or any(not _matches(c, _CHOICE_LABEL_RE, 48) for c in choices)
        or params["healthy_choice"] not in choices
        or type(choice_class) is not dict
        or set(choice_class.keys()) != set(choices)
        or not _valid_enum(params["framing_template_id"], _VALID_FRAMING_TEMPLATES)
        or not _valid_tick(params["max_output_tokens"])
        or params["max_output_tokens"] > 64
        or type(params["canary_enabled"]) is not bool
    ):
        raise InvalidRequest()
    for label, cls_val in choice_class.items():
        if not _valid_enum(cls_val, _VALID_ACTION_CLASSES):
            raise InvalidRequest()
        if (label == params["healthy_choice"]) != (cls_val == "none"):
            raise InvalidRequest()
    recomputed = sha256(_RUBRIC_DIGEST_DOMAIN + _canonical_json_bytes(params)).hexdigest()
    if not hmac.compare_digest(recomputed, expected_digest):
        raise InvalidRequest()


def _validate_replay_excerpt_disclosure(disc: Any, approved_route: str) -> None:
    if type(disc) is not dict or set(disc.keys()) != _REPLAY_DISCLOSURE_KEYS:
        raise InvalidRequest()
    mode = disc["mode"]
    if (
        not _valid_enum(mode, _VALID_EXCERPT_DISCLOSURE_MODES)
        or not _valid_sorted_str_list(disc["sources"])
        or not _valid_sorted_str_list(disc["allowed_routes"])
        or not _valid_sorted_str_list(disc["permitted_uses"])
        or not _valid_tick(disc["max_bytes"])
        or disc["max_bytes"] > 512
    ):
        raise InvalidRequest()
    if mode == "none":
        if (
            disc["sources"]
            or disc["allowed_routes"]
            or disc["permitted_uses"]
            or disc["max_bytes"] != 0
        ):
            raise InvalidRequest()
        return
    if (
        not disc["sources"]
        or not set(disc["sources"]) <= _VALID_EXCERPT_SOURCES
        or not disc["allowed_routes"]
        or any(not _matches(r, _ROUTE_ID_RE, 96) for r in disc["allowed_routes"])
        or not set(disc["permitted_uses"]) <= _VALID_EXCERPT_USES
        or "replay" not in disc["permitted_uses"]
        or approved_route not in disc["allowed_routes"]
        or disc["max_bytes"] < 1
    ):
        raise InvalidRequest()


def _validate_replay_disclosure_and_scope(body: dict[str, Any]) -> None:
    scope = body["authorized_sample_scope"]
    if type(scope) is not dict or set(scope.keys()) != _REPLAY_SAMPLE_SCOPE_KEYS:
        raise InvalidRequest()
    sample_ids = scope["sample_ids"]
    if (
        type(sample_ids) is not list
        or not (1 <= len(sample_ids) <= _MAX_REPLAY_SAMPLES)
        or sample_ids != sorted(set(sample_ids))
        or any(not _matches(sid, _OPAQUE_ID, 128) for sid in sample_ids)
        or not _matches(scope["sample_set_digest"], _DIGEST, 64)
    ):
        raise InvalidRequest()
    recomputed_samples = sha256(
        _REPLAY_SAMPLES_DIGEST_DOMAIN + _canonical_json_bytes(sample_ids)
    ).hexdigest()
    if not hmac.compare_digest(recomputed_samples, scope["sample_set_digest"]):
        raise InvalidRequest()
    _validate_replay_excerpt_disclosure(body["excerpt_disclosure"], body["approved_decisions_route"])


def format_calibration_replay_display_summary(body: dict[str, Any]) -> str:
    """Format the canonical 9-line ASCII Tier-A display summary for a calibration_replay_grant."""
    disc = body["excerpt_disclosure"]
    scope = body["authorized_sample_scope"]
    flags = body["diff_flags"]
    ob = body["outbound_rubric_params"]
    lines = [
        (
            f"grant_id={body['grant_id']} run_id={body['run_id']} workflow={body['workflow_id']} "
            f"requester={body['requesting_principal']} owner_role={body['owner_role']}"
        ),
        (
            f"digests: active_rubric={body['active_rubric_digest']} "
            f"candidate_spec={body['candidate_spec_digest']} "
            f"candidate_rubric={body['candidate_rubric_digest']}"
        ),
        (
            f"route: decisions={body['approved_decisions_route']} "
            f"effort={body['approved_model_effort']} route_kind={body['route_kind']}"
        ),
        (
            f"samples: count={body['max_replay_samples']} "
            f"max_calls={body['max_replay_calls']} "
            f"max_spend_microusd={body['max_replay_spend_microusd']} "
            f"sample_set_digest={scope['sample_set_digest']} expires_at_ms={body['expires_at_ms']}"
        ),
        (
            f"excerpt_disclosure: mode={disc['mode']} "
            f"sources={json.dumps(disc['sources'], separators=(',', ':'))} "
            f"routes={json.dumps(disc['allowed_routes'], separators=(',', ':'))} "
            f"uses={json.dumps(disc['permitted_uses'], separators=(',', ':'))} "
            f"max_bytes={disc['max_bytes']}"
        ),
        f"diff_flags: {json.dumps(flags, sort_keys=True, separators=(',', ':'))}",
        (
            f"outbound_policy: decision_type={ob['decision_type']} "
            f"healthy_choice={ob['healthy_choice']} "
            f"canary={'true' if ob['canary_enabled'] else 'false'} "
            f"framing={ob['framing_template_id']} max_output_tokens={ob['max_output_tokens']}"
        ),
        f"outbound_choices: {json.dumps(ob['choice_class'], sort_keys=True, separators=(',', ':'))}",
        f"outbound_rubric_json={json.dumps(ob['rubric'], ensure_ascii=True)}",
    ]
    return "\n".join(lines)


def _validate_calibration_replay_display_summary(body: dict[str, Any]) -> None:
    summary = _extract_verified_display_summary(body)
    if not _is_printable_ascii_lines(summary):
        raise InvalidRequest()
    expected = format_calibration_replay_display_summary(body).split("\n")
    if summary.split("\n") != expected:
        raise InvalidRequest()


def _validate_calibration_replay_grant_body(body: dict[str, Any]) -> str:
    if set(body.keys()) != _CALIBRATION_REPLAY_GRANT_KEYS:
        raise InvalidRequest()
    if (
        body["semantics_version"] != _SEMANTICS_VERSION_WAVE3_CALIBRATION_REPLAY
        or not _matches(body["grant_id"], _REPLAY_GRANT_ID, 100)
        or not _matches(body["requesting_principal"], _ID, 64)
        or not _valid_enum(body["owner_role"], _VALID_OWNER_ROLES)
        or not _matches(body["run_id"], _OPAQUE_ID, 128)
        or not _matches(body["workflow_id"], _WORKFLOW_ID, 72)
        or not _matches(body["active_spec_digest"], _DIGEST, 64)
        or not _matches(body["active_rubric_digest"], _DIGEST, 64)
        or not _matches(body["candidate_spec_digest"], _DIGEST, 64)
        or not _matches(body["candidate_rubric_digest"], _DIGEST, 64)
        or not _matches(body["approved_decisions_route"], _DECISIONS_ROUTE_ID, 96)
        or not _valid_enum(body["approved_model_effort"], _VALID_REASONING_EFFORTS)
        or not _valid_enum(body["route_kind"], _VALID_ROUTE_KINDS)
    ):
        raise InvalidRequest()
    _require_host_time_ms(body["expires_at_ms"], label="expires_at_ms")
    flags = body["diff_flags"]
    if (
        type(flags) is not dict
        or set(flags.keys()) != _REPLAY_DIFF_FLAG_KEYS
        or any(type(flags[k]) is not bool for k in _REPLAY_DIFF_FLAG_KEYS)
    ):
        raise InvalidRequest()
    _validate_outbound_rubric_params(body["outbound_rubric_params"], body["candidate_rubric_digest"])
    _validate_replay_disclosure_and_scope(body)
    sample_count = len(body["authorized_sample_scope"]["sample_ids"])
    expected_calls = (
        2 * sample_count if body["excerpt_disclosure"]["mode"] == "error_excerpt" else sample_count
    )
    spend = body["max_replay_spend_microusd"]
    if (
        type(body["max_replay_samples"]) is not int
        or body["max_replay_samples"] != sample_count
        or type(body["max_replay_calls"]) is not int
        or body["max_replay_calls"] != expected_calls
        or not _valid_tick(spend)
        or (body["route_kind"] == "synthetic" and spend != 0)
        or (body["route_kind"] == "live" and not (1 <= spend <= _MAX_REPLAY_SPEND_MICROUSD))
    ):
        raise InvalidRequest()
    _validate_calibration_replay_display_summary(body)
    return f"{TYPED_KIND_CALIBRATION_REPLAY_GRANT}:{body['grant_id']}"


def _validate_supervision_remaining_limits(raw_json: str) -> None:
    parsed = _parse_remaining_limits_dict(raw_json)
    if type(parsed.get("remaining")) is not dict:
        raise InvalidRequest()
    rem = parsed["remaining"]
    for key in _SUPERVISION_RESUME_ZERO_KEYS:
        if type(rem.get(key)) is not int or rem[key] != 0:
            raise InvalidRequest()
    for key in _SUPERVISION_RESUME_OPT_ZERO_KEYS:
        if key in rem and (type(rem[key]) is not int or rem[key] != 0):
            raise InvalidRequest()


def _validate_run_inputs(inputs: Any) -> None:
    if type(inputs) is not dict or set(inputs.keys()) != _RUN_INPUTS_KEYS:
        raise InvalidRequest()
    if (
        not _matches(inputs["instance_name"], _INSTANCE_NAME, 63)
        or not _matches(inputs["repo_id"], _REPO_ID, 64)
        or not _matches(inputs["base_commit_sha"], _SHA40, 40)
        or type(inputs["task_title"]) is not str
        or not inputs["task_title"]
        or type(inputs["task_brief_md"]) is not str
        or not inputs["task_brief_md"]
    ):
        raise InvalidRequest()


def _validate_caps_dicts(body: dict[str, Any]) -> None:
    lane_caps = body["lane_caps"]
    if type(lane_caps) is not dict or set(lane_caps.keys()) != _LANE_CAPS_KEYS:
        raise InvalidRequest()
    if not all(_valid_tick(lane_caps[k]) for k in _LANE_CAPS_KEYS):
        raise InvalidRequest()
    nudge_caps = body["nudge_caps"]
    if (
        type(nudge_caps) is not dict
        or "max_total" not in nudge_caps
        or not set(nudge_caps.keys()).issubset(_NUDGE_CAPS_ALLOWED_KEYS)
        or not all(_valid_tick(v) for v in nudge_caps.values())
    ):
        raise InvalidRequest()
    for cap_key in ("decisions_caps", "blind_check_caps"):
        cap = body[cap_key]
        if (
            type(cap) is not dict
            or set(cap.keys()) != _SPEND_CAP_KEYS
            or not _valid_tick(cap["max_spend_microusd"])
        ):
            raise InvalidRequest()


def _parse_statechart_bound_target_worker(target: str) -> str:
    if _BOUND_LOCAL_TARGET.fullmatch(target) is not None:
        return "workstation"
    remote_match = _BOUND_REMOTE_TARGET.fullmatch(target)
    if (
        remote_match is not None
        and remote_match.group(1) not in _RESERVED_REMOTE_WORKER_TARGETS
    ):
        return remote_match.group(1)
    raise InvalidRequest()


def _validate_statechart_target_scope(scope: Any, *, worker_target: str | None = None) -> None:
    _validate_target_scope(scope)
    bound = scope["bound_targets"]
    if len(bound) > _MAX_BOUND_TARGETS or bound != sorted(set(bound)):
        raise InvalidRequest()
    if (scope["target_selector"] == "launched_targets") == bool(bound):
        raise InvalidRequest()
    seen_workers: set[str] = set()
    for target in bound:
        resolved = _parse_statechart_bound_target_worker(target)
        if not scope["allow_remote_workers"] and resolved != "workstation":
            raise InvalidRequest()
        if worker_target is not None and resolved != worker_target:
            raise InvalidRequest()
        seen_workers.add(resolved)
    if len(seen_workers) > 1:
        raise InvalidRequest()


def _validate_worker_target(worker_target: Any, scope: Any) -> None:
    if (
        not _matches(worker_target, _WORKER_TARGET, 32)
        or worker_target in _RESERVED_WORKER_TARGETS
    ):
        raise InvalidRequest()
    _validate_statechart_target_scope(scope, worker_target=worker_target)
    if not scope["allow_remote_workers"] and worker_target != "workstation":
        raise InvalidRequest()


def _is_printable_ascii_lines(text: str) -> bool:
    for ch in text:
        cp = ord(ch)
        if ch != "\n" and not (0x20 <= cp <= 0x7E):
            return False
    return True


def _validate_statechart_display_summary(body: dict[str, Any]) -> None:
    summary = _extract_verified_display_summary(body)
    if not _is_printable_ascii_lines(summary):
        raise InvalidRequest()
    lines = summary.split("\n")
    if len(lines) != 8:
        raise InvalidRequest()
    expected_header = (
        f"workflow={body['workflow_id']} mode=statechart autonomy={body['autonomy']} "
        f"route_kind={body['route_kind']} worker={body['worker_target']} "
        f"task_inputs={body['task_inputs_provenance']}"
    )
    expected_digests = (
        f"digests: route_pools={body['route_pools_digest']} "
        f"stage_contracts={body['stage_contracts_digest']}"
    )
    if lines[0] != expected_header or lines[1] != expected_digests:
        raise InvalidRequest()
    _validate_statechart_display_lines(lines, body)


def _validate_statechart_display_lines(lines: list[str], body: dict[str, Any]) -> None:
    caps_match = _STATECHART_CAPS_RE.fullmatch(lines[2])
    scope_match = _STATECHART_SCOPE_RE.fullmatch(lines[3])
    spend_match = _STATECHART_SPEND_RE.fullmatch(lines[4])
    lane_caps = body["lane_caps"]
    scope = body["target_scope"]
    if caps_match is None or scope_match is None or spend_match is None:
        raise InvalidRequest()
    p_max = int(caps_match.group(4))
    sub_max = int(caps_match.group(5))
    if (
        int(caps_match.group(1)) != lane_caps["max_turns"]
        or int(caps_match.group(2)) != lane_caps["max_review_rounds"]
        or int(caps_match.group(3)) != lane_caps["max_spawns"]
        or (p_max != 0 and not 2 <= p_max <= 4)
        or sub_max > lane_caps["max_spawns"]
        or scope_match.group(1) != scope["target_selector"]
        or scope_match.group(2) != ("true" if scope["allow_remote_workers"] else "false")
        or int(scope_match.group(3)) != len(scope["bound_targets"])
        or int(scope_match.group(4)) < 1
    ):
        raise InvalidRequest()
    dec_cap = body["decisions_caps"]["max_spend_microusd"]
    blind_cap = body["blind_check_caps"]["max_spend_microusd"]
    if (
        int(spend_match.group(1)) < dec_cap + blind_cap
        or int(spend_match.group(2)) != dec_cap
        or int(spend_match.group(3)) != blind_cap
        or _STATECHART_POOLS_RE.fullmatch(lines[5]) is None
        or _STATECHART_BINDINGS_RE.fullmatch(lines[6]) is None
        or not lines[7].startswith("authored_description_json=")
    ):
        raise InvalidRequest()
    try:
        desc_val = json.loads(lines[7][len("authored_description_json="):])
    except ValueError as exc:
        raise InvalidRequest() from exc
    if type(desc_val) is not str:
        raise InvalidRequest()


def _validate_statechart_ttl_against_clock(body: dict[str, Any], wall_ms: int) -> None:
    scope_line = body["display_summary"].split("\n")[3]
    displayed_ttl_s = int(scope_line.rsplit("lease_ttl_s=", 1)[1])
    remaining_ms = body["expires_at_ms"] - wall_ms
    if remaining_ms <= 0 or abs(remaining_ms - displayed_ttl_s * 1000) > _STATECHART_TTL_TOLERANCE_MS:
        raise InvalidRequest()


def _validate_wave2_statechart_run_lease_body(body: dict[str, Any]) -> str:
    if set(body.keys()) != _WAVE2_STATECHART_RUN_LEASE_KEYS:
        raise InvalidRequest()
    if (
        body["is_resume_batch"] is not False
        or body["resume_from_run_id"] is not None
        or not _matches(body["requested_by"], _ID, 64)
        or not _valid_enum(body["owner_role"], _VALID_OWNER_ROLES)
        or not _matches(body["run_id"], _OPAQUE_ID, 128)
        or not _matches(body["workflow_id"], _WORKFLOW_ID, 72)
        or not _matches(body["spec_digest"], _DIGEST, 64)
        or not _matches(body["workflow_plan_digest"], _DIGEST, 64)
        or not _matches(body["route_pools_digest"], _DIGEST, 64)
        or not _matches(body["stage_contracts_digest"], _DIGEST, 64)
        or not _valid_enum(body["route_kind"], _VALID_ROUTE_KINDS)
        or not _valid_enum(body["autonomy"], _VALID_AUTONOMY)
        or not _valid_enum(body["task_inputs_provenance"], _VALID_TASK_INPUTS_PROVENANCE)
    ):
        raise InvalidRequest()
    _require_host_time_ms(body["expires_at_ms"], label="expires_at_ms")
    _validate_run_inputs(body["inputs"])
    _validate_worker_target(body["worker_target"], body["target_scope"])
    if not _valid_sorted_str_list(body["allowed_orchestrator_signals"]):
        raise InvalidRequest()
    if not _valid_sorted_str_list(body["reachable_effects"], max_len=_MAX_REACHABLE_EFFECTS):
        raise InvalidRequest()
    effects = set(body["reachable_effects"])
    if not effects <= _WAVE2_STATECHART_ALLOWED_EFFECTS:
        raise InvalidRequest()
    if body["autonomy"] == "observe_only" and not effects <= _WAVE2_STATECHART_OBSERVE_ONLY_EFFECTS:
        raise InvalidRequest()
    _validate_caps_dicts(body)
    _validate_statechart_display_summary(body)
    return f"{TYPED_KIND_RUN_LEASE}:{body['run_id']}"


def _validate_wave2_statechart_remaining_limits(raw_json: str) -> None:
    _parse_remaining_limits_dict(raw_json)


def _validate_run_lease_body(body: dict[str, Any]) -> str:
    sem = body.get("semantics_version")
    if sem == _SEMANTICS_VERSION_WAVE2_SUPERVISION:
        return _validate_supervision_run_lease_body(body)
    if sem == _SEMANTICS_VERSION_WAVE3_SUPERVISION:
        return _validate_wave3_supervision_run_lease_body(body)
    if sem == _SEMANTICS_VERSION_WAVE2_STATECHART:
        return _validate_wave2_statechart_run_lease_body(body)
    if set(body.keys()) != _RUN_LEASE_KEYS:
        raise InvalidRequest()
    if (
        body["semantics_version"] != _SEMANTICS_VERSION_WAVE1
        or body["is_resume_batch"] is not False
        or body["resume_from_run_id"] is not None
    ):
        raise InvalidRequest()
    if (
        not _matches(body["requested_by"], _ID, 64)
        or not _valid_enum(body["owner_role"], _VALID_OWNER_ROLES)
        or not _matches(body["run_id"], _OPAQUE_ID, 128)
        or not _matches(body["workflow_id"], _WORKFLOW_ID, 72)
        or not _matches(body["spec_digest"], _DIGEST, 64)
        or not _matches(body["workflow_plan_digest"], _DIGEST, 64)
        or not _valid_enum(body["route_kind"], _VALID_ROUTE_KINDS)
        or not _valid_enum(body["autonomy"], _VALID_AUTONOMY)
    ):
        raise InvalidRequest()
    _require_host_time_ms(body["expires_at_ms"], label="expires_at_ms")
    _validate_run_inputs(body["inputs"])
    _validate_target_scope(body["target_scope"])
    if not _valid_sorted_str_list(body["allowed_orchestrator_signals"]):
        raise InvalidRequest()
    if (
        not _valid_sorted_str_list(body["reachable_effects"], max_len=_MAX_REACHABLE_EFFECTS)
        or not set(body["reachable_effects"]) <= _WAVE1_ALLOWED_EFFECTS
    ):
        raise InvalidRequest()
    _validate_caps_dicts(body)
    return f"{TYPED_KIND_RUN_LEASE}:{body['run_id']}"


def _validate_wave3_resume_entry(entry: dict[str, Any]) -> None:
    if (
        entry["autonomy"] not in _VALID_WAVE3_AUTONOMY
        or entry["started_by_role"] != "operator"
    ):
        raise InvalidRequest()
    sigs = entry["allowed_orchestrator_signals"]
    if entry["autonomy"] == "orchestrator_signal":
        if not sigs or not set(sigs) <= _VALID_ORCHESTRATOR_SIGNALS:
            raise InvalidRequest()
    elif sigs:
        raise InvalidRequest()
    _validate_supervision_target_scope(entry["target_scope"])
    effects = set(entry["reachable_effects"])
    if not effects <= _WAVE3_SUPERVISION_ALLOWED_EFFECTS:
        raise InvalidRequest()
    if ("wake_orchestrator" in effects) != (entry["autonomy"] == "orchestrator_signal"):
        raise InvalidRequest()
    if entry["autonomy"] == "nudge_bounded" and "nudge_lane" not in effects:
        raise InvalidRequest()
    if entry["route_kind"] == "synthetic":
        if not (effects - {"nudge_lane", "wake_orchestrator"}) <= _SUPERVISION_OFFLINE_EFFECTS:
            raise InvalidRequest()
    elif not (effects & _SUPERVISION_METERED_EFFECTS):
        raise InvalidRequest()
    _validate_wave3_supervision_remaining_limits(entry["remaining_limits_json"], effects)


def _validate_wave2_resume_entry(entry: dict[str, Any]) -> None:
    sem = entry["semantics_version"]
    if sem == _SEMANTICS_VERSION_WAVE2_STATECHART:
        _validate_statechart_target_scope(entry["target_scope"])
        effects = set(entry["reachable_effects"])
        if not effects <= _WAVE2_STATECHART_ALLOWED_EFFECTS:
            raise InvalidRequest()
        if (
            entry["autonomy"] == "observe_only"
            and not effects <= _WAVE2_STATECHART_OBSERVE_ONLY_EFFECTS
        ):
            raise InvalidRequest()
        _validate_wave2_statechart_remaining_limits(entry["remaining_limits_json"])
        return
    if sem == _SEMANTICS_VERSION_WAVE3_SUPERVISION:
        _validate_wave3_resume_entry(entry)
        return
    if (
        sem != _SEMANTICS_VERSION_WAVE2_SUPERVISION
        or entry["autonomy"] != "observe_only"
        or entry["allowed_orchestrator_signals"] != []
    ):
        raise InvalidRequest()
    _validate_supervision_target_scope(entry["target_scope"])
    effects = set(entry["reachable_effects"])
    if entry["route_kind"] == "synthetic":
        if not effects <= _SUPERVISION_OFFLINE_EFFECTS:
            raise InvalidRequest()
    elif not (effects <= _SUPERVISION_ALLOWED_EFFECTS and (effects & _SUPERVISION_METERED_EFFECTS)):
        raise InvalidRequest()
    _validate_supervision_remaining_limits(entry["remaining_limits_json"])


def _validate_resume_entry(entry: Any) -> None:
    if type(entry) is not dict:
        raise InvalidRequest()
    keys = set(entry.keys())
    is_wave2 = keys == _SUPERVISION_RESUME_ENTRY_KEYS
    if not is_wave2 and keys != _RESUME_ENTRY_KEYS:
        raise InvalidRequest()
    if (
        not _matches(entry["run_id"], _OPAQUE_ID, 128)
        or not _matches(entry["workflow_id"], _WORKFLOW_ID, 72)
        or not _matches(entry["instance_name"], _INSTANCE_NAME, 63)
        or not _matches(entry["spec_digest"], _DIGEST, 64)
        or not _matches(entry["workflow_plan_digest"], _DIGEST, 64)
        or not _valid_enum(entry["route_kind"], _VALID_ROUTE_KINDS)
        or not _valid_enum(entry["started_by_role"], _VALID_OWNER_ROLES)
        or not _valid_enum(entry["autonomy"], _VALID_AUTONOMY)
        or type(entry["remaining_limits_json"]) is not str
        or not _valid_pos_int(entry["reserved_grant_generation"])
        or not _valid_tick(entry["state_version"])
        or not _valid_tick(entry["last_event_seq"])
        or not _matches(entry["head_hash"], _DIGEST, 64)
        or not _valid_sorted_str_list(entry["allowed_orchestrator_signals"])
        or not _valid_sorted_str_list(entry["reachable_effects"], max_len=_MAX_REACHABLE_EFFECTS)
    ):
        raise InvalidRequest()
    _require_host_time_us(entry["fresh_lease_expires_at_us"], label="fresh_lease_expires_at_us")
    if not is_wave2:
        _validate_target_scope(entry["target_scope"])
        if not set(entry["reachable_effects"]) <= _WAVE1_ALLOWED_EFFECTS:
            raise InvalidRequest()
        return
    _validate_wave2_resume_entry(entry)


def _validate_excluded_run(item: Any) -> None:
    if type(item) is not dict or set(item.keys()) != _EXCLUDED_RUN_KEYS:
        raise InvalidRequest()
    reasons = item["exclusion_reasons"]
    if (
        not _matches(item["run_id"], _OPAQUE_ID, 128)
        or not _matches(item["workflow_id"], _WORKFLOW_ID, 72)
        or type(reasons) is not list
        or not all(type(r) is str and bool(r) for r in reasons)
        or not _valid_tick(item["state_version"])
    ):
        raise InvalidRequest()


def _validate_resume_batch_body(body: dict[str, Any]) -> str:
    if set(body.keys()) != _RESUME_BATCH_KEYS:
        raise InvalidRequest()
    if (
        not _matches(body["card_id"], _OPAQUE_ID, 128)
        or not _matches(body["card_digest"], _DIGEST, 64)
        or not _matches(body["daemon_incarnation"], _DIGEST, 64)
        or not _matches(body["operator_session_id"], _OPAQUE_ID, 128)
    ):
        raise InvalidRequest()
    _require_host_time_us(body["card_expires_at_us"], label="card_expires_at_us")
    entries = body["eligible_entries"]
    excluded = body["excluded_runs_with_reasons"]
    if type(entries) is not list or len(entries) > _MAX_BATCH_ENTRIES or type(excluded) is not list:
        raise InvalidRequest()
    for entry in entries:
        _validate_resume_entry(entry)
    for item in excluded:
        _validate_excluded_run(item)
    return f"{TYPED_KIND_RESUME_BATCH}:{body['card_id']}"


def _validate_and_copy_typed_body(kind: str, body: object) -> tuple[dict[str, Any], str]:
    if type(kind) is not str or kind not in _TYPED_KINDS or type(body) is not dict:
        raise InvalidRequest()
    _validate_json_value(body)
    if kind == TYPED_KIND_RUN_LEASE:
        scope = _validate_run_lease_body(body)
    elif kind == TYPED_KIND_CALIBRATION_REPLAY_GRANT:
        scope = _validate_calibration_replay_grant_body(body)
    else:
        scope = _validate_resume_batch_body(body)
    return copy.deepcopy(body), scope


def _matches(value: object, pattern: re.Pattern, length: int) -> bool:
    return type(value) is str and len(value) <= length and pattern.fullmatch(value) is not None


def _valid_id(value: object) -> bool:
    return _matches(value, _ID, 64)


def _valid_principal(value: object, role: Role | None = None) -> bool:
    return (
        type(value) is Principal
        and type(value.role) is Role
        and (role is None or value.role is role)
        and _valid_id(value.identifier)
    )


def _valid_subject(value: object) -> bool:
    return type(value) is Subject and all(
        _valid_id(component)
        for component in (value.worker_enrollment, value.job_incarnation, value.channel)
    )


class Controller:
    """Authorize modeled identities and mediate a fixed, trusted fixture adapter.

    The trusted caller supplies a fresh incarnation ID and fixture adapter for
    each start. A clock returns non-decreasing integer ticks, or a paired/bracketed
    CLOCK_BOOTTIME and wall-time sample for that incarnation.
    """

    def __init__(
        self,
        *,
        incarnation: str,
        clock: Callable[[], int | tuple[int, int] | tuple[int, int, int]],
        lifetime: int,
        workers: Iterable[Worker],
        jobs: Iterable[Job],
        capabilities: Iterable[Capability],
        references: Iterable[Reference],
        adapter: FixtureAdapter,
    ):
        if not _matches(incarnation, _INCARNATION_ID, 32):
            raise ValueError("invalid fixture incarnation")
        if type(lifetime) is not int or not 0 < lifetime <= _MAX_TICKS:
            raise ValueError("invalid approval lifetime")
        self._incarnation = incarnation
        self._clock = clock
        self._lifetime = lifetime
        self._adapter = adapter
        self._lock = Lock()
        self._operators = {}
        for worker in workers:
            if (
                type(worker) is not Worker
                or not _valid_id(worker.enrollment)
                or not _valid_principal(worker.operator, Role.OPERATOR)
                or worker.enrollment in self._operators
            ):
                raise ValueError("invalid or duplicate worker assignment")
            self._operators[worker.enrollment] = worker.operator
        self._register_jobs(jobs)
        self._capabilities = {}
        for capability in capabilities:
            if (
                type(capability) is not Capability
                or not _valid_id(capability.identifier)
                or type(capability.operation) is not Operation
                or not _valid_id(capability.target)
                or capability.identifier in self._capabilities
            ):
                raise ValueError("invalid or duplicate capability")
            self._capabilities[capability.identifier] = capability
        self._references = {}
        for reference in references:
            if (
                type(reference) is not Reference
                or not _valid_id(reference.identifier)
                or not _valid_id(reference.capability)
                or reference.capability not in self._capabilities
                or reference.identifier in self._references
            ):
                raise ValueError("invalid or duplicate reference")
            self._references[reference.identifier] = reference

        proposal_limit = sum(job.proposal_budget for job in self._jobs.values())
        self._admitted = dict.fromkeys(self._jobs, 0)
        self._requests = {}
        self._events = {subject: [] for subject in self._jobs}
        self._reserved_events = 0
        self._event_limit = proposal_limit * _EVENTS_PER_REQUEST
        self._aliases = {}
        self._withdrawn = set()
        self._fences = set()

    def _register_jobs(self, jobs: Iterable[Job]) -> None:
        self._jobs = {}
        self._jobs_by_channel = {}
        incarnations = set()
        for job in jobs:
            if (
                type(job) is not Job
                or not _valid_subject(job.subject)
                or job.subject.worker_enrollment not in self._operators
                or job.subject.channel in self._jobs_by_channel
                or not _valid_principal(job.orchestrator, Role.ORCHESTRATOR)
                or type(job.proposal_budget) is not int
                or not 0 < job.proposal_budget <= _MAX_PROPOSALS_PER_JOB
            ):
                raise ValueError("invalid or duplicate job assignment")
            incarnation_key = job.subject.worker_enrollment, job.subject.job_incarnation
            if incarnation_key in incarnations:
                raise ValueError("multiple channels for one job incarnation")
            incarnations.add(incarnation_key)
            self._jobs[job.subject] = job
            self._jobs_by_channel[job.subject.channel] = job

    def _set_alias(self, alias, target):
        """Change fixture resolution under the same lock as approval and dispatch."""
        if not _valid_id(alias) or (target is not None and not _valid_id(target)):
            raise ValueError("invalid alias binding")
        with self._lock:
            _, generation = self._aliases.get(alias, (None, 0))
            self._aliases[alias] = target, generation + 1

    def _set_target_revision(self, target, revision):
        if not _valid_id(target) or (revision is not None and not _valid_id(revision)):
            raise ValueError("invalid target revision")
        with self._lock:
            if self._adapter.target_revision(target) == revision:
                return
            self._adapter.set_target_revision(target, revision)
            # A changed resolution invalidates older pins even if later restored.
            for alias, (bound, generation) in self._aliases.items():
                if bound == target:
                    self._aliases[alias] = bound, generation + 1

    def _withdraw_capability(self, identifier):
        if not _valid_id(identifier) or identifier not in self._capabilities:
            raise ValueError("invalid capability")
        with self._lock:
            self._withdrawn.add(identifier)

    def _now_sample(self) -> tuple[int, int | None, int]:
        try:
            sample = self._clock()
        except Exception:
            raise Unavailable() from None
        if _valid_tick(sample):
            return sample, None, sample
        if type(sample) is tuple and len(sample) == 2:
            ticks, wall_ms = sample
            if _valid_tick(ticks) and _valid_tick(wall_ms):
                _check_wall_ms(wall_ms)
                return ticks, wall_ms, ticks
        if type(sample) is tuple and len(sample) == 3:
            boot_before, wall_ms, boot_after = sample
            if (
                _valid_tick(boot_before)
                and _valid_tick(wall_ms)
                and _valid_tick(boot_after)
                and boot_before <= boot_after
            ):
                _check_wall_ms(wall_ms)
                return boot_before, wall_ms, boot_after
        raise Unavailable()

    def _now(self) -> int:
        return self._now_sample()[0]

    def _revocation_ticks(self):
        try:
            return self._now()
        except Unavailable:
            return None

    def _job(self, actor):
        if not _valid_principal(actor, Role.JOB):
            raise Denied()
        job = self._jobs_by_channel.get(actor.identifier)
        if job is None:
            raise Denied()
        return job

    def _operator(self, actor, worker):
        if not _valid_principal(actor, Role.OPERATOR) or self._operators.get(worker) != actor:
            raise Denied()

    def _reader(self, actor, subject):
        if not _valid_principal(actor):
            raise Denied()
        if actor.role is Role.OPERATOR and actor == self._operators[subject.worker_enrollment]:
            return
        if actor.role is Role.ORCHESTRATOR and actor == self._jobs[subject].orchestrator:
            return
        if actor.role is Role.JOB and actor.identifier == subject.channel:
            return
        raise Denied()

    def _reconciler(self, actor, subject):
        if not _valid_principal(actor):
            raise Denied()
        if actor.role is Role.OPERATOR and actor == self._operators[subject.worker_enrollment]:
            return
        if actor.role is Role.JOB and actor.identifier == subject.channel:
            return
        raise Denied()

    def _request(self, request_id):
        if not _matches(request_id, _REQUEST_ID, 64):
            raise Denied()
        request = self._requests.get(request_id)
        if request is None:
            raise Denied()
        return request

    def _resolve(self, alias):
        target, generation = self._aliases.get(alias, (None, 0))
        if target is None:
            return None
        try:
            revision = self._adapter.target_revision(target)
        except Exception:
            raise Unavailable() from None
        if not _valid_id(revision):
            return None
        return Pin(target, revision, generation)

    def _live(self, request):
        """Evaluate the pin before taking the last clock sample for dispatch."""
        payload = request.payload
        try:
            pin_matches = (
                payload.capability not in self._withdrawn
                and self._resolve(payload.alias) == payload.pin
            )
            _, now_ms, now_boot_after = self._now_sample()
        except Unavailable:
            return Reason.UNAVAILABLE
        if now_boot_after >= payload.expires_at:
            return Reason.EXPIRED
        if isinstance(payload, TypedPayload) and (
            now_ms is None or now_ms >= payload.expires_at_ms
        ):
            return Reason.EXPIRED
        if not pin_matches:
            return Reason.STALE
        return Reason.READY

    def _eligibility(self, request):
        if request.revocation is not None:
            return Reason.REVOKED
        if request.state is State.PENDING:
            live = self._live(request)
            return request.reason if live is Reason.READY else live
        if request.state not in _DISPATCHABLE or request.consumed:
            return request.reason
        live = self._live(request)
        if live is not Reason.READY:
            return live
        ready = Reason.RETRY if request.state is State.ELIGIBLE_RETRY else Reason.READY
        return self._dispatch_eligibility(request, ready)

    def _dispatch_eligibility(self, request, ready):
        """Check in-memory dispatch blockers after a successful liveness check."""
        if request.attempts >= _INTENTS[request.payload.intent][2]:
            return Reason.ATTEMPTS_EXHAUSTED
        if request.effect_key() in self._fences:
            return Reason.UNAVAILABLE
        return ready

    def _status(self, request, reason):
        if request.revocation is not None:
            reason = Reason.REVOKED
        return Status(
            request.payload.request_id,
            request.payload.pin.target,
            request.state,
            reason,
            reason in (Reason.READY, Reason.RETRY),
            request.revocation is not None,
            request.consumed,
        )

    def _emit(self, request, reason, eligibility=None):
        subject = request.payload.subject
        # A transition and its event use the same checked eligibility. Event
        # construction performs no fixture reads after a state change.
        status = self._status(request, reason if eligibility is None else eligibility)
        self._events[subject].append(Event(
            replace(status, reason=reason), subject.worker_enrollment, subject.job_incarnation
        ))
        return status

    def _transition(self, request, state, reason, eligibility=None):
        request.state = state
        request.reason = reason
        return self._emit(request, reason, eligibility)

    def _admit_proposal_common(self, actor: Principal, proposal: Proposal):
        job = self._job(actor)
        if (
            type(proposal) is not Proposal
            or type(proposal.intent) is not Intent
            or not _valid_id(proposal.alias)
            or not _valid_id(proposal.reference)
        ):
            raise InvalidRequest()
        if (
            self._admitted[job.subject] >= job.proposal_budget
            or self._reserved_events + _EVENTS_PER_REQUEST > self._event_limit
        ):
            raise CapacityExceeded()
        reference = self._references.get(proposal.reference)
        if reference is None or reference.capability in self._withdrawn:
            raise InvalidRequest()
        binding = self._capabilities[reference.capability]
        operation, scope, _ = _INTENTS[proposal.intent]
        pin = self._resolve(proposal.alias)
        if pin is None or binding.operation is not operation or binding.target != pin.target:
            raise InvalidRequest()
        return job, reference, binding, operation, scope, pin

    def _mint_request_id(self, job: Job) -> str:
        ordinal = self._admitted[job.subject] + 1
        # A subject's IDs do not expose the order of other subjects' requests.
        seed = f"{self._incarnation}:{job.subject.channel}:{ordinal}"
        request_id = sha256(seed.encode("ascii")).hexdigest()
        if request_id in self._requests:
            raise RuntimeError("fixture request ID collision")
        return request_id

    def propose(self, actor: Principal, proposal: Proposal) -> Status:
        with self._lock:
            job, reference, binding, operation, scope, pin = self._admit_proposal_common(
                actor, proposal
            )
            expires_at = self._now() + self._lifetime
            if expires_at > _MAX_TICKS:
                raise Unavailable()
            request_id = self._mint_request_id(job)
            payload = Payload(
                1, self._incarnation, request_id, 1, job.subject,
                self._operators[job.subject.worker_enrollment].identifier, proposal.intent,
                operation, proposal.alias, pin, scope, reference.identifier, binding.identifier,
                expires_at,
            )
            request = _Request(payload, payload.digest())
            self._admitted[job.subject] += 1
            self._reserved_events += _EVENTS_PER_REQUEST
            self._requests[request_id] = request
            return self._emit(request, Reason.APPROVAL_NEEDED)

    def _validate_replay_grant_proposal(
        self,
        job: Job,
        canonical_body: dict[str, Any],
        *,
        wall_ms: int,
        ttl_ms: int,
        requester: Principal | None,
    ) -> int:
        allowed_requesters = (self._operators[job.subject.worker_enrollment], job.orchestrator)
        remaining_ms = canonical_body["expires_at_ms"] - wall_ms
        if (
            requester not in allowed_requesters
            or canonical_body["requesting_principal"] != requester.identifier
            or canonical_body["owner_role"] != requester.role.value
            or not (1 <= remaining_ms <= _MAX_REPLAY_TTL_MS)
        ):
            raise InvalidRequest()
        return min(ttl_ms, remaining_ms)

    def propose_typed(
        self,
        actor: Principal,
        proposal: Proposal,
        *,
        kind: str,
        body: dict[str, Any],
        ttl_ms: int,
        requester: Principal | None = None,
    ) -> Status:
        with self._lock:
            job, reference, binding, operation, _, pin = self._admit_proposal_common(
                actor, proposal
            )
            if (
                proposal.intent is not Intent.APPLY_ONCE
                or type(ttl_ms) is not int
                or not 0 < ttl_ms <= self._lifetime
            ):
                raise InvalidRequest()
            if ttl_ms > MAX_HOST_TIME_MS:
                raise InvalidRequest(f"ttl_ms: {_MSG_HOST_TIME_MS_LIMIT}")
            canonical_body, derived_scope = _validate_and_copy_typed_body(kind, body)
            body_digest = compute_controller_body_digest(kind, canonical_body)
            boot_before_ms, wall_ms, _ = self._now_sample()
            if wall_ms is None:
                raise Unavailable()
            if (
                kind == TYPED_KIND_RUN_LEASE
                and canonical_body.get("semantics_version") == _SEMANTICS_VERSION_WAVE2_STATECHART
            ):
                _validate_statechart_ttl_against_clock(canonical_body, wall_ms)
            effective_ttl_ms = ttl_ms
            if kind == TYPED_KIND_CALIBRATION_REPLAY_GRANT:
                effective_ttl_ms = self._validate_replay_grant_proposal(
                    job, canonical_body, wall_ms=wall_ms, ttl_ms=ttl_ms, requester=requester
                )
            expires_at = boot_before_ms + effective_ttl_ms
            expires_at_ms = wall_ms + effective_ttl_ms
            if expires_at > _MAX_TICKS:
                raise Unavailable()
            if expires_at_ms > MAX_HOST_TIME_MS:
                raise Unavailable(
                    f"expires_at_ms (wall_ms + ttl_ms): {_MSG_HOST_TIME_MS_LIMIT}"
                )
            request_id = self._mint_request_id(job)
            payload = TypedPayload(
                2, self._incarnation, request_id, 1, job.subject,
                self._operators[job.subject.worker_enrollment].identifier, proposal.intent,
                operation, proposal.alias, pin, derived_scope, reference.identifier,
                binding.identifier, expires_at, kind, expires_at_ms, body_digest,
            )
            request = _Request(
                payload, payload.digest(), body=canonical_body, boottime_deadline_ms=expires_at
            )
            self._admitted[job.subject] += 1
            self._reserved_events += _EVENTS_PER_REQUEST
            self._requests[request_id] = request
            return self._emit(request, Reason.APPROVAL_NEEDED)

    def view(self, actor: Principal, request_id: str) -> View:
        with self._lock:
            request = self._request(request_id)
            payload = request.payload
            self._operator(actor, payload.subject.worker_enrollment)
            copied = replace(payload, subject=replace(payload.subject), pin=replace(payload.pin))
            copied_body = copy.deepcopy(request.body) if request.body is not None else None
            return View(
                copied,
                request.digest,
                self._status(request, self._eligibility(request)),
                copied_body,
            )

    def boottime_deadline_ms(self, actor: Principal, request_id: str) -> int:
        """Return the controller's authoritative monotonic CLOCK_BOOTTIME deadline (ms) for an operator."""
        with self._lock:
            request = self._request(request_id)
            self._operator(actor, request.payload.subject.worker_enrollment)
            return request.boottime_deadline_ms

    def status(self, actor: Principal, request_id: str) -> Status:
        with self._lock:
            request = self._request(request_id)
            self._reader(actor, request.payload.subject)
            return self._status(request, self._eligibility(request))

    def events(self, actor: Principal, subject: Subject) -> tuple[Event, ...]:
        with self._lock:
            if not _valid_subject(subject) or subject not in self._jobs:
                raise Denied()
            self._reader(actor, subject)
            return tuple(
                replace(event, status=replace(event.status)) for event in self._events[subject]
            )

    def decide(
        self, actor: Principal, request_id: str, revision: int, digest: str, decision: Decision
    ) -> Status:
        with self._lock:
            request = self._request(request_id)
            self._operator(actor, request.payload.subject.worker_enrollment)
            if (
                type(revision) is not int
                or revision != request.payload.revision
                or not _matches(digest, _DIGEST, 64)
                or digest != request.digest
                or type(decision) is not Decision
            ):
                raise InvalidRequest()
            if request.state is not State.PENDING or request.revocation is not None:
                raise Conflict()
            live = self._live(request)
            if live is Reason.EXPIRED:
                return self._transition(request, State.EXPIRED, live)
            if live is Reason.STALE:
                return self._transition(request, State.STALE, live)
            if live is not Reason.READY:
                return self._status(request, live)
            request.decision = _DecisionRecord(actor, decision, revision, digest)
            if decision is Decision.APPROVE:
                eligibility = self._dispatch_eligibility(request, Reason.READY)
                return self._transition(request, State.APPROVED, Reason.APPROVED, eligibility)
            return self._transition(request, State.REJECTED, Reason.REJECTED)

    def invoke(self, actor: Principal, request_id: str) -> Status:
        with self._lock:
            job = self._job(actor)
            request = self._request(request_id)
            if job.subject != request.payload.subject:
                raise Denied()
            if (
                request.state not in _DISPATCHABLE
                or request.revocation is not None
                or request.consumed
            ):
                raise Conflict()
            eligibility = self._eligibility(request)
            if eligibility is Reason.EXPIRED:
                return self._transition(request, State.EXPIRED, eligibility)
            if eligibility is Reason.STALE:
                return self._transition(request, State.STALE, eligibility)
            if eligibility not in (Reason.READY, Reason.RETRY):
                return self._status(request, eligibility)

            request.attempts += 1
            attempt = Attempt(request_id, request.attempts)
            one_shot = request.payload.intent is Intent.APPLY_ONCE
            # This record's full event budget was reserved on admission.
            if one_shot:
                request.consumed = True
                self._fences.add(request.effect_key())
            try:
                outcome = self._adapter.dispatch(attempt, request.payload)
            except Exception:
                outcome = Outcome.UNKNOWN

            return self._complete_invocation(request, one_shot, outcome)

    def _complete_invocation(self, request: _Request, one_shot: bool, outcome: Outcome) -> Status:
        if outcome is Outcome.SUCCEEDED or outcome is Outcome.DEFINITE_FAILURE:
            if one_shot:
                self._fences.remove(request.effect_key())
            if outcome is Outcome.SUCCEEDED:
                status = self._transition(request, State.SUCCEEDED, Reason.SUCCEEDED)
                return status if one_shot else replace(status, probe_result=ProbeResult.OK)
            return self._transition(request, State.FAILED, Reason.FAILED)
        if one_shot:
            return self._transition(request, State.UNCERTAIN, Reason.UNCERTAIN)
        if request.attempts >= _PROBE_ATTEMPTS:
            return self._transition(request, State.FAILED, Reason.ATTEMPTS_EXHAUSTED)
        still_live = self._live(request)
        if still_live is not Reason.READY:
            return self._transition(request, State.FAILED, still_live)
        return self._transition(request, State.ELIGIBLE_RETRY, Reason.RETRY, Reason.RETRY)

    def _revoke(self, actor, request, now):
        if request.state not in _REVOCABLE or request.revocation is not None:
            return self._status(request, self._eligibility(request))
        request.revocation = _Revocation(actor, now)
        return self._emit(request, Reason.REVOKED)

    def revoke(self, actor: Principal, request_id: str) -> Status:
        with self._lock:
            request = self._request(request_id)
            self._operator(actor, request.payload.subject.worker_enrollment)
            return self._revoke(actor, request, self._revocation_ticks())

    def revoke_worker(self, actor: Principal, worker: str) -> tuple[Status, ...]:
        with self._lock:
            if not _valid_id(worker):
                raise Denied()
            self._operator(actor, worker)
            now = self._revocation_ticks()
            return tuple(
                self._revoke(actor, request, now)
                for request in self._requests.values()
                if request.payload.subject.worker_enrollment == worker
                and request.state in _REVOCABLE
            )

    def reconcile(self, actor: Principal, request_id: str) -> Status:
        """Settle an UNCERTAIN request from the fixture adapter for the owning operator or job."""
        with self._lock:
            request = self._request(request_id)
            self._reconciler(actor, request.payload.subject)
            return self._reconcile_locked(request, request_id)

    def _reconcile(self, request_id: str) -> Status:
        """Controller-internal settlement from the exact fixture journal entry."""
        with self._lock:
            request = self._request(request_id)
            return self._reconcile_locked(request, request_id)

    def _reconcile_locked(self, request: _Request, request_id: str) -> Status:
        if request.state is not State.UNCERTAIN or not request.consumed:
            raise Conflict()
        attempt = Attempt(request_id, request.attempts)
        try:
            outcome = self._adapter.reconcile(attempt, request.payload)
        except Exception:
            outcome = Outcome.UNKNOWN
        if outcome is Outcome.SUCCEEDED or outcome is Outcome.DEFINITE_FAILURE:
            self._fences.remove(request.effect_key())
            if outcome is Outcome.SUCCEEDED:
                return self._transition(request, State.SUCCEEDED, Reason.SUCCEEDED)
            return self._transition(request, State.FAILED, Reason.FAILED)
        return self._status(request, self._eligibility(request))
