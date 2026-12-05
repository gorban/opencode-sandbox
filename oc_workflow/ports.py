"""Typed ports, constants, and frozen domain records for the Wave 1 workflow kernel."""

from collections.abc import Mapping
from dataclasses import asdict, dataclass, replace
from enum import StrEnum
import hashlib
import hmac
from pathlib import Path
import secrets
import sqlite3
import time
from typing import Any, Literal, Protocol, runtime_checkable

from oc_workflow.canonical import (
    RESUME_CARD_DIGEST_DOMAIN,
    canonical_json_str,
    domain_sha256,
    require_strict_int,
    validate_daemon_incarnation,
    validate_hex_sha256,
    validate_opaque_id,
)
from oc_workflow.errors import (
    ERR_OPERATOR_RECONFIRM_REQUIRED,
    ERR_UNSUPPORTED_ROLE,
    LeaseCheckUnavailableError,
    WorkflowAuthError,
    WorkflowLeaseError,
    WorkflowSchemaError,
)

SEMANTICS_VERSION_WAVE1 = "wave1-statechart-v1"
SEMANTICS_VERSION_WAVE2_SUPERVISION = "wave2-supervision-v1"
SEMANTICS_VERSION_WAVE2_STATECHART = "wave2-statechart-v1"
SEMANTICS_VERSION_WAVE3_SUPERVISION = "wave3-supervision-v1"
SEMANTICS_VERSION_WAVE3_CALIBRATION_REPLAY = "wave3-calibration-replay-v1"
MAX_ACTIVE_WORKFLOW_RUNS = 16
MAX_BATCH_CARD_ACTIVE_RUNS = 16
MAX_STEPS_PER_RUN = 64
MAX_STATES_PER_WORKFLOW = 32
DEFAULT_RESUME_CARD_TTL_US = 900 * 1_000_000
DEFAULT_WAKE_GRACE_US = 60 * 1_000_000

ALLOWED_WAVE1_METRICS = frozenset(
    {
        "workflow.run_status",
        "workflow.current_stage",
        "workflow.iteration_count",
        "workflow.open_human_gates",
        "workflow.route_kind",
    }
)
ALLOWED_WAVE1_COLUMNS = frozenset(
    {
        "lane_key",
        "current_state",
        "lane_seq",
        "status",
        "spawns_used",
        "last_outcome",
        "stage_name",
        "verify_outcome",
        "gate_status",
        "step_id",
        "outcome",
        "updated_at",
    }
)

OBSERVE_ONLY_ALLOWED_EFFECTS = frozenset(
    {
        "read_metrics",
        "update_health_projection",
        "post_advisory_inbox",
    }
)
OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS = OBSERVE_ONLY_ALLOWED_EFFECTS | frozenset(
    {
        "call_local_decisions_offline",
        "call_local_synthetic_verifier",
    }
)
SUPERVISION_METERED_EFFECTS = frozenset(
    {
        "call_decisions_model",
        "call_blind_check_model",
    }
)
OBSERVE_ONLY_TIER1_ALLOWED = OBSERVE_ONLY_ALLOWED_EFFECTS | SUPERVISION_METERED_EFFECTS
WAVE1_STATECHART_EFFECTS = frozenset(
    {
        "run_safe_verify",
        "spawn_lane",
        "acquire_lane_lease",
        "post_human_gate",
        "terminal_complete",
        "terminal_reject",
        "terminal_fail",
        "terminal_cancel",
    }
)
WAVE1_ALLOWED_EFFECTS = WAVE1_STATECHART_EFFECTS | OBSERVE_ONLY_ALLOWED_EFFECTS
WAVE2_STATECHART_ALLOWED_EFFECTS = WAVE1_ALLOWED_EFFECTS | frozenset({"spawn_scout_lane"})
ALL_ALLOWED_EFFECTS = (
    WAVE2_STATECHART_ALLOWED_EFFECTS
    | OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS
    | SUPERVISION_METERED_EFFECTS
)

AutonomyMode = Literal["observe_only", "nudge_bounded", "orchestrator_signal"]
OwnerRoleLiteral = Literal["operator", "orchestrator"]
RouteKindLiteral = Literal["synthetic", "live"]
PrincipalChannel = Literal["local_cli_attended", "dashboard_http", "orchestrator_mcp", "host_internal"]
VALID_PRINCIPAL_CHANNELS = frozenset(
    {"local_cli_attended", "dashboard_http", "orchestrator_mcp", "host_internal"}
)


class Role(StrEnum):
    OPERATOR = "operator"
    ORCHESTRATOR = "orchestrator"
    JOB = "job"


@dataclass(frozen=True, slots=True)
class Principal:
    role: Role
    identifier: str
    session_id: str | None = None
    channel: PrincipalChannel = "dashboard_http"


@dataclass(frozen=True, slots=True)
class OperatorSession:
    session_id: str
    principal_id: str
    role: Role = Role.OPERATOR

    def require_operator(self) -> None:
        if self.role != Role.OPERATOR:
            raise WorkflowAuthError(ERR_UNSUPPORTED_ROLE, "Operator role required")
        validate_opaque_id(self.session_id, label="operator_session_id")
        validate_opaque_id(self.principal_id, label="principal_id")


@dataclass(frozen=True, slots=True)
class OperatorDisplayConfirmation:
    """Explicit display-bound confirmation required for local_cli_attended direct mint."""

    workflow_plan_digest: str
    spec_digest: str
    reachable_effects: frozenset[str]
    route_kind: RouteKindLiteral
    run_parameters_digest: str
    limits_digest: str
    confirmed_by: str
    confirmed_at_us: int
    candidate_rubric_digest: str | None = None
    route_pools_digest: str | None = None
    supervision_policy_digest: str | None = None
    display_summary_sha256: str | None = None
    stage_contracts_digest: str | None = None
    worker_target: str | None = None
    task_inputs_provenance: Literal["operator_input", "worker_derived"] | None = None


@dataclass(frozen=True, slots=True)
class EffectiveTargetScope:
    target_selector: Literal["launched_targets", "bound_targets"]
    bound_targets: tuple[str, ...] = ()
    allow_remote_workers: bool = False

    def is_non_vacuous(self) -> bool:
        if self.target_selector == "launched_targets":
            return True
        return len(self.bound_targets) > 0

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "allow_remote_workers": self.allow_remote_workers,
            "bound_targets": list(self.bound_targets),
            "target_selector": self.target_selector,
        }


@dataclass(frozen=True, slots=True)
class LaneCaps:
    max_turns: int
    max_review_rounds: int
    max_spawns: int

    def to_canonical_dict(self) -> dict[str, int]:
        return {
            "max_review_rounds": self.max_review_rounds,
            "max_spawns": self.max_spawns,
            "max_turns": self.max_turns,
        }


@dataclass(frozen=True, slots=True)
class OrchestratorTarget:
    """Pinned orchestrator recipient bound into a wave3-supervision-v1 lease."""

    orchestrator_addr: str
    orchestrator_incarnation_id: str

    def to_canonical_dict(self) -> dict[str, str]:
        return {
            "orchestrator_addr": self.orchestrator_addr,
            "orchestrator_incarnation_id": self.orchestrator_incarnation_id,
        }


@dataclass(frozen=True, slots=True)
class HumanLeaseCheckResult:
    """Three-state human InputLease check result with durable monotonic release info."""

    state: Literal["active", "inactive", "unavailable"]
    last_released_boot_us: int | None = None
    last_released_boot_id: str | None = None
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class WorkflowNudgeRequest:
    """Host-built bounded nudge request (role/trust/badge derived by adapter, never caller)."""

    nudge_id: str
    run_id: str
    workflow_id: str
    target_addr: str
    target_incarnation_id: str
    thread_id: str
    template_id: str
    body: str
    grant_generation: int
    hub_edge_id: str | None = None
    hub_edge_generation: int | None = None


@dataclass(frozen=True, slots=True)
class OrchestratorWakeRequest:
    """Host-built incident-dossier wake request (role/trust/badge derived by adapter)."""

    wake_id: str
    run_id: str
    workflow_id: str
    recipient_orchestrator_addr: str
    recipient_orchestrator_incarnation_id: str
    thread_id: str
    reason_code: str
    dossier_json: str
    dossier_sha256: str
    grant_generation: int
    hub_edge_id: str | None = None
    hub_edge_generation: int | None = None


class DefiniteNudgeDeliveryFailure(RuntimeError):
    """Definite non-delivery of a workflow nudge (target dead, rotated, or edge revoked)."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code


class DefiniteWakeDeliveryFailure(RuntimeError):
    """Definite non-delivery of an orchestrator incident-dossier wake."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code


class WorkflowNudgePort(Protocol):
    def send_nudge(self, request: WorkflowNudgeRequest) -> str: ...

    def revoke_run_edges(self, run_id: str, reason: str = "workflow_lease_revoked") -> list[str]: ...


class OrchestratorSignalPort(Protocol):
    def deliver_incident_dossier(self, request: OrchestratorWakeRequest) -> str: ...

    def revoke_run_signals(
        self, run_id: str, reason: str = "workflow_lease_revoked"
    ) -> list[str]: ...


class OrchestratorSubtreeAuthorizerPort(Protocol):
    def verify_recipient_and_subtree(
        self,
        *,
        orchestrator_addr: str,
        orchestrator_incarnation_id: str,
        sandbox_addr: str,
        incarnation_id: str,
    ) -> bool: ...


@dataclass(frozen=True, slots=True)
class WorkflowRunLeaseRequest:
    workflow_id: str
    spec_digest: str
    workflow_plan_digest: str
    semantics_version: str
    route_kind: RouteKindLiteral
    instance_name: str
    owner_principal: str
    owner_role: OwnerRoleLiteral
    autonomy: AutonomyMode
    requested_target_scope: EffectiveTargetScope
    run_parameters_digest: str
    reachable_effects: frozenset[str]
    lane_caps: LaneCaps
    max_decisions_spend_microusd: int
    max_blind_check_spend_microusd: int
    requested_ttl_us: int
    is_resume_batch: bool = False
    resume_from_run_id: str | None = None
    limits_digest: str | None = None
    run_id: str | None = None
    inputs: Mapping[str, str] | None = None
    allowed_orchestrator_signals: frozenset[str] = frozenset()
    nudge_caps_json: str = '{"max_total":0}'
    max_decisions_calls_per_hour: int = 0
    supervision_params: Mapping[str, Any] | None = None
    candidate_rubric_digest: str | None = None
    route_pools_digest: str | None = None
    supervision_policy_digest: str | None = None
    excerpt_disclosure_mode: Literal["none", "error_excerpt"] = "none"
    auto_resume_metered_observe_only: bool = False
    is_metered: bool = False
    display_summary: str = ""
    stage_contracts_digest: str | None = None
    worker_target: str = "workstation"
    task_inputs_provenance: Literal["operator_input", "worker_derived"] = "worker_derived"
    templates_digest: str | None = None
    orchestrator_wake_caps_json: str = '{"max_per_hour":0,"max_total":0,"min_interval_s":0}'
    orchestrator_target: OrchestratorTarget | None = None
    orchestrator_wake_excerpt_disclosure: bool = False


@dataclass(frozen=True, slots=True)
class ResumedGrantSpec:
    run_id: str
    workflow_id: str
    spec_digest: str
    workflow_plan_digest: str
    semantics_version: str
    route_kind: RouteKindLiteral
    instance_name: str
    run_parameters_digest: str
    grant_generation: int
    owner_principal: str
    owner_role: OwnerRoleLiteral
    autonomy: AutonomyMode
    effective_target_scope: EffectiveTargetScope
    lane_caps: LaneCaps
    issued_at_us: int
    expires_at_us: int
    nudge_caps_json: str = "{}"
    decisions_caps_json: str = "{}"
    blind_check_caps_json: str = "{}"
    boottime_expires_at_us: int | None = None
    boot_id: str | None = None
    allowed_orchestrator_signals: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class WorkflowRunLeaseGrant:
    lease_request_id: str
    run_id: str
    workflow_id: str
    spec_digest: str
    workflow_plan_digest: str
    semantics_version: str
    route_kind: RouteKindLiteral
    instance_name: str
    run_parameters_digest: str
    grant_generation: int
    daemon_incarnation: str
    owner_principal: str
    owner_role: OwnerRoleLiteral
    autonomy: AutonomyMode
    effective_target_scope: EffectiveTargetScope
    allowed_orchestrator_signals: frozenset[str]
    lane_caps: LaneCaps
    nudge_caps_json: str
    decisions_caps_json: str
    blind_check_caps_json: str
    issued_at_us: int
    expires_at_us: int
    revoked: bool = False
    boottime_expires_at_us: int | None = None
    boot_id: str | None = None
    orchestrator_wake_caps_json: str = '{"max_per_hour":0,"max_total":0,"min_interval_s":0}'
    orchestrator_target: OrchestratorTarget | None = None
    templates_digest: str | None = None


@dataclass(frozen=True, slots=True)
class WorkflowLeaseRevocation:
    run_id: str
    grant_generation: int
    revoked_by: str
    reason: str
    revoked_at_us: int


@dataclass(frozen=True, slots=True)
class WorkflowLeaseProposalReceipt:
    request_id: str
    workflow_plan_digest: str
    snapshot_seq: int


@dataclass(frozen=True, slots=True)
class WorkflowResumeBatchEntry:
    run_id: str
    workflow_id: str
    spec_digest: str
    workflow_plan_digest: str
    started_by_role: OwnerRoleLiteral
    autonomy: AutonomyMode
    route_kind: RouteKindLiteral
    state_version: int
    last_event_seq: int
    head_hash: str
    remaining_limits_json: str
    reserved_grant_generation: int
    fresh_lease_expires_at_us: int
    instance_name: str = ""
    reachable_effects: tuple[str, ...] = ()
    target_scope: EffectiveTargetScope = EffectiveTargetScope(target_selector="launched_targets")
    allowed_orchestrator_signals: tuple[str, ...] = ()
    semantics_version: str = SEMANTICS_VERSION_WAVE1


@dataclass(frozen=True, slots=True)
class ExcludedPausedRun:
    run_id: str
    workflow_id: str
    exclusion_reasons: tuple[str, ...]
    state_version: int


@dataclass(frozen=True, slots=True)
class WorkflowResumeBatchCard:
    card_id: str
    daemon_incarnation: str
    operator_session_id: str
    card_expires_at_us: int
    eligible_entries: tuple[WorkflowResumeBatchEntry, ...]
    excluded_runs_with_reasons: tuple[ExcludedPausedRun, ...]
    card_digest: str


def compute_resume_batch_card_digest(
    *,
    card_id: str,
    daemon_incarnation: str,
    operator_session_id: str,
    card_expires_at_us: int,
    eligible_entries: tuple[WorkflowResumeBatchEntry, ...],
    excluded_runs_with_reasons: tuple[ExcludedPausedRun, ...],
) -> str:
    """Compute exact domain-separated card_digest over the displayed batch card."""
    canonical_body = {
        "card_id": card_id,
        "daemon_incarnation": daemon_incarnation,
        "operator_session_id": operator_session_id,
        "card_expires_at_us": card_expires_at_us,
        "eligible_entries": [asdict(entry) for entry in eligible_entries],
        "excluded_runs_with_reasons": [asdict(item) for item in excluded_runs_with_reasons],
    }
    return domain_sha256(RESUME_CARD_DIGEST_DOMAIN, canonical_body)


_BOOT_ID_PROC_PATH = Path("/proc/sys/kernel/random/boot_id")
_DEFAULT_FAKE_BOOT_ID = "00000000-0000-4000-8000-000000000001"


@runtime_checkable
class ClockPort(Protocol):
    def wall_us(self) -> int:
        """Return trusted UTC wall-clock microseconds."""
        ...

    def boottime_us(self) -> int:
        """Return CLOCK_BOOTTIME microseconds."""
        ...

    def read_bracket_us(self) -> tuple[int, int, int]:
        """Return (boot_before_us, wall_us, boot_after_us) from bracketed CLOCK_BOOTTIME reads."""
        ...

    def read_pair_us(self) -> tuple[int, int]:
        """Return (boot_after_us, wall_us) with CLOCK_BOOTTIME sampled after wall time."""
        ...

    def boot_id(self) -> str:
        """Return trusted host boot identifier."""
        ...


class SystemClock:
    """Trusted host clock backed by CLOCK_BOOTTIME, UTC wall time, and kernel boot_id."""

    def __init__(self, *, boot_id_path: Path = _BOOT_ID_PROC_PATH) -> None:
        self._boot_id_path = boot_id_path

    def wall_us(self) -> int:
        return time.time_ns() // 1_000

    def boottime_us(self) -> int:
        return time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000

    def read_bracket_us(self) -> tuple[int, int, int]:
        boot_before_us = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000
        wall_us = time.time_ns() // 1_000
        boot_after_us = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000
        return boot_before_us, wall_us, boot_after_us

    def read_pair_us(self) -> tuple[int, int]:
        _, wall_us, boot_after_us = self.read_bracket_us()
        return boot_after_us, wall_us

    def boot_id(self) -> str:
        try:
            raw = self._boot_id_path.read_text(encoding="ascii").strip()
        except (OSError, UnicodeDecodeError) as exc:
            raise LeaseCheckUnavailableError(
                "BOOT_ID_UNAVAILABLE", f"Failed reading kernel boot_id: {exc}"
            ) from exc
        if not raw or len(raw) > 128:
            raise LeaseCheckUnavailableError("BOOT_ID_UNAVAILABLE", "Invalid kernel boot_id")
        return raw


TrustedClock = SystemClock


class FakeClock:
    """Deterministic non-decreasing dual clock (CLOCK_BOOTTIME + wall) for offline tests."""

    def __init__(
        self,
        start_us: int = 1_760_000_000_000_000,
        *,
        start_boottime_us: int = 1_000_000_000,
        boot_id: str = _DEFAULT_FAKE_BOOT_ID,
    ) -> None:
        self._now_us = start_us
        self._boottime_us = start_boottime_us
        self._boot_id = boot_id
        self._inter_read_pause_us = 0

    def wall_us(self) -> int:
        return self._now_us

    def boottime_us(self) -> int:
        return self._boottime_us

    def read_bracket_us(self) -> tuple[int, int, int]:
        boot_before = self._boottime_us
        wall = self._now_us
        if self._inter_read_pause_us > 0:
            self._boottime_us += self._inter_read_pause_us
        boot_after = self._boottime_us
        return boot_before, wall, boot_after

    def read_pair_us(self) -> tuple[int, int]:
        _, wall, boot_after = self.read_bracket_us()
        return boot_after, wall

    def boot_id(self) -> str:
        return self._boot_id

    def advance_us(self, delta_us: int) -> int:
        if delta_us < 0:
            raise ValueError("FakeClock cannot move backwards")
        self._now_us += delta_us
        self._boottime_us += delta_us
        return self._now_us

    def advance_boottime_us(self, delta_us: int) -> int:
        if delta_us < 0:
            raise ValueError("FakeClock boottime cannot move backwards")
        self._boottime_us += delta_us
        return self._boottime_us

    def step_wall_us(self, delta_us: int) -> int:
        self._now_us += delta_us
        if self._now_us < 0:
            self._now_us = 0
        return self._now_us

    def set_inter_read_pause_us(self, pause_us: int) -> None:
        if pause_us < 0:
            raise ValueError("inter-read pause cannot be negative")
        self._inter_read_pause_us = pause_us

    def simulate_reboot(
        self,
        *,
        new_boot_id: str,
        reset_boottime_us: int = 0,
    ) -> None:
        if not new_boot_id or not new_boot_id.isascii():
            raise ValueError("new_boot_id must be non-empty ASCII")
        if reset_boottime_us < 0:
            raise ValueError("reset_boottime_us cannot be negative")
        self._boot_id = new_boot_id
        self._boottime_us = reset_boottime_us

    def set_us(self, value_us: int) -> int:
        self._now_us = value_us
        return self._now_us


def read_clock_bracket(clock: ClockPort) -> tuple[int, int, int, str]:
    """Sample (boot_before_us, wall_us, boot_after_us, boot_id) from ClockPort."""
    boot_before_us, wall_us, boot_after_us = clock.read_bracket_us()
    require_strict_int(boot_before_us, label="boot_before_us", min_value=0)
    require_strict_int(wall_us, label="wall_us", min_value=0)
    require_strict_int(boot_after_us, label="boot_after_us", min_value=0)
    if boot_after_us < boot_before_us:
        raise LeaseCheckUnavailableError(
            "CLOCK_SAMPLE_INVALID", "boot_after_us cannot precede boot_before_us"
        )
    current_boot_id = clock.boot_id()
    if type(current_boot_id) is not str or not current_boot_id or not current_boot_id.isascii():
        raise LeaseCheckUnavailableError("BOOT_ID_UNAVAILABLE", "Invalid boot_id sample")
    return boot_before_us, wall_us, boot_after_us, current_boot_id


def persisted_lease_expiry_reason(
    run_row: Mapping[str, Any],
    *,
    wall_us: int,
    boottime_us: int | None,
    boot_id: str | None,
    require_boottime: bool = False,
) -> str | None:
    """Return an expiry/unprovable reason string if a persisted run lease is expired, else None."""
    if int(run_row["lease_expires_at_us"]) <= wall_us:
        return "lease_expired"
    stored_boot_id = run_row.get("lease_boot_id")
    stored_boottime_exp = run_row.get("lease_boottime_expires_at_us")
    if stored_boot_id is None and stored_boottime_exp is None:
        return "lease_boot_id_unprovable" if require_boottime else None
    if (
        type(stored_boot_id) is not str
        or type(stored_boottime_exp) is not int
        or boottime_us is None
        or boot_id is None
        or not _digest_matches(stored_boot_id, boot_id)
    ):
        return "lease_boot_id_unprovable"
    if stored_boottime_exp <= boottime_us:
        return "lease_boottime_expired"
    return None


class DegradedStatePort(Protocol):
    @property
    def hub_is_degraded(self) -> bool:
        ...


class WorkflowLeasePort(Protocol):
    def propose_run_lease(
        self,
        actor: Principal,
        req: WorkflowRunLeaseRequest,
        *,
        expected_workflow_plan_digest: str,
    ) -> WorkflowLeaseProposalReceipt:
        ...

    def mint_operator_lease(
        self,
        txn: sqlite3.Connection,
        actor: Principal,
        req: WorkflowRunLeaseRequest,
        *,
        display_confirmation: OperatorDisplayConfirmation,
        now_us: int,
        boottime_us: int | None = None,
        boot_id: str | None = None,
    ) -> WorkflowRunLeaseGrant:
        ...

    def mint_auto_observer_lease(
        self,
        txn: sqlite3.Connection,
        actor: Principal,
        req: WorkflowRunLeaseRequest,
        now_us: int,
        *,
        boottime_us: int | None = None,
        boot_id: str | None = None,
    ) -> WorkflowRunLeaseGrant:
        ...

    def verify_active_lease(
        self,
        txn: sqlite3.Connection,
        *,
        run_id: str,
        grant_generation: int,
        expected_plan_digest: str,
        expected_spec_digest: str,
        expected_route_kind: str,
        expected_semantics_version: str,
        expected_instance_name: str,
        expected_run_parameters_digest: str,
        now_us: int,
        boottime_us: int | None = None,
        boot_id: str | None = None,
    ) -> WorkflowRunLeaseGrant:
        ...

    def revoke_lease(self, actor: Principal, run_id: str, reason: str) -> WorkflowLeaseRevocation:
        ...

    def release_run_lease_in_tx(
        self,
        txn: sqlite3.Connection,
        *,
        run_id: str,
        grant_generation: int,
        reason: str,
        now_us: int,
    ) -> None:
        ...

    def has_active_human_input_lease(self, sandbox_addr: str, incarnation_id: str) -> bool:
        ...


_LABEL_ACTOR_IDENTIFIER = "actor.identifier"


def _digest_matches(actual: object, expected: object) -> bool:
    return (
        isinstance(actual, str)
        and type(actual) is str
        and isinstance(expected, str)
        and type(expected) is str
        and actual.isascii()
        and expected.isascii()
        and hmac.compare_digest(actual, expected)
    )


def _allocate_single_generation_in_tx(txn: sqlite3.Connection) -> int:
    txn.execute(
        "INSERT OR IGNORE INTO workflow_generation_seq (id, next_generation) VALUES (1, 1)"
    )
    row = txn.execute(
        "UPDATE workflow_generation_seq SET next_generation = next_generation + 1 "
        "WHERE id = 1 RETURNING next_generation - 1 AS allocated"
    ).fetchone()
    if row is None:
        raise WorkflowLeaseError("GENERATION_SEQ_MISSING", "workflow_generation_seq missing row 1")
    return int(row["allocated"] if isinstance(row, Mapping) else row[0])


class InMemoryWorkflowLeasePort:
    """Reference non-blocking WorkflowLeasePort for host integration and offline tests.

    Allocates strictly monotonic grant_generation values from SQLite's
    workflow_generation_seq inside the caller's BEGIN IMMEDIATE transaction and
    keeps lease grants/proposals strictly local in memory with zero I/O.
    """

    def __init__(self, daemon_incarnation: str) -> None:
        self._daemon_incarnation = validate_daemon_incarnation(daemon_incarnation)
        self._snapshot_seq = 0
        self._proposals: dict[str, tuple[Principal, WorkflowRunLeaseRequest]] = {}
        self._pending_instance_proposals: dict[str, str] = {}
        self._grants: dict[str, WorkflowRunLeaseGrant] = {}
        self._revocations: list[WorkflowLeaseRevocation] = []
        self._human_input_leases: set[tuple[str, str]] = set()
        self._human_lease_releases: dict[tuple[str, str], tuple[int, str]] = {}
        self.human_input_lease_unavailable: bool = False

    @property
    def daemon_incarnation(self) -> str:
        return self._daemon_incarnation

    def set_daemon_incarnation(self, daemon_incarnation: str) -> None:
        self._daemon_incarnation = validate_daemon_incarnation(daemon_incarnation)

    def set_human_input_lease(self, sandbox_addr: str, incarnation_id: str, active: bool) -> None:
        key = (sandbox_addr, incarnation_id)
        if active:
            self._human_input_leases.add(key)
        else:
            self._human_input_leases.discard(key)

    @property
    def proposals(self) -> dict[str, tuple[Principal, WorkflowRunLeaseRequest]]:
        return dict(self._proposals)

    @property
    def revocations(self) -> tuple[WorkflowLeaseRevocation, ...]:
        return tuple(self._revocations)

    def get_grant(self, run_id: str) -> WorkflowRunLeaseGrant | None:
        return self._grants.get(run_id)

    def record_resumed_grant(self, spec: ResumedGrantSpec) -> WorkflowRunLeaseGrant:
        """Record a freshly re-confirmed or auto-resumed grant for the active incarnation."""
        grant = WorkflowRunLeaseGrant(
            lease_request_id=f"wfres_{secrets.token_hex(12)}",
            run_id=spec.run_id,
            workflow_id=spec.workflow_id,
            spec_digest=spec.spec_digest,
            workflow_plan_digest=spec.workflow_plan_digest,
            semantics_version=spec.semantics_version,
            route_kind=spec.route_kind,
            instance_name=spec.instance_name,
            run_parameters_digest=spec.run_parameters_digest,
            grant_generation=spec.grant_generation,
            daemon_incarnation=self._daemon_incarnation,
            owner_principal=spec.owner_principal,
            owner_role=spec.owner_role,
            autonomy=spec.autonomy,
            effective_target_scope=spec.effective_target_scope,
            allowed_orchestrator_signals=spec.allowed_orchestrator_signals,
            lane_caps=spec.lane_caps,
            nudge_caps_json=spec.nudge_caps_json,
            decisions_caps_json=spec.decisions_caps_json,
            blind_check_caps_json=spec.blind_check_caps_json,
            issued_at_us=spec.issued_at_us,
            expires_at_us=spec.expires_at_us,
            revoked=False,
            boottime_expires_at_us=spec.boottime_expires_at_us,
            boot_id=spec.boot_id,
        )
        self._grants[spec.run_id] = grant
        return grant

    def settle_proposal(self, request_id: str) -> None:
        """Mark a pending run-lease proposal decided/expired so its instance_name is released."""
        existing = self._proposals.pop(request_id, None)
        if existing is not None:
            _, req = existing
            if self._pending_instance_proposals.get(req.instance_name) == request_id:
                del self._pending_instance_proposals[req.instance_name]

    def has_pending_proposal_for_instance(self, instance_name: str) -> bool:
        return instance_name in self._pending_instance_proposals

    def propose_run_lease(
        self,
        actor: Principal,
        req: WorkflowRunLeaseRequest,
        *,
        expected_workflow_plan_digest: str,
    ) -> WorkflowLeaseProposalReceipt:
        validate_opaque_id(actor.identifier, label=_LABEL_ACTOR_IDENTIFIER)
        validate_hex_sha256(expected_workflow_plan_digest, label="expected_workflow_plan_digest")
        if not _digest_matches(req.workflow_plan_digest, expected_workflow_plan_digest):
            raise WorkflowLeaseError("PLAN_DIGEST_MISMATCH", "proposal digest mismatch")
        existing_req_id = self._pending_instance_proposals.get(req.instance_name)
        if existing_req_id is not None:
            existing_pair = self._proposals.get(existing_req_id)
            if existing_pair is not None:
                prev_actor, prev_req = existing_pair
                same_op = req.run_id == prev_req.run_id
                same_start = (
                    same_op
                    and prev_actor.identifier == actor.identifier
                    and prev_req.workflow_id == req.workflow_id
                    and _digest_matches(prev_req.workflow_plan_digest, req.workflow_plan_digest)
                    and _digest_matches(prev_req.run_parameters_digest, req.run_parameters_digest)
                )
                if same_start:
                    return WorkflowLeaseProposalReceipt(
                        request_id=existing_req_id,
                        workflow_plan_digest=prev_req.workflow_plan_digest,
                        snapshot_seq=self._snapshot_seq,
                    )
                raise WorkflowLeaseError(
                    "START_ALREADY_PENDING",
                    f"A start proposal is already pending for instance_name={req.instance_name!r}",
                )
        self._snapshot_seq += 1
        request_id = f"wfprop_{secrets.token_hex(16)}"
        self._proposals[request_id] = (actor, req)
        self._pending_instance_proposals[req.instance_name] = request_id
        return WorkflowLeaseProposalReceipt(
            request_id=request_id,
            workflow_plan_digest=req.workflow_plan_digest,
            snapshot_seq=self._snapshot_seq,
        )

    def mint_operator_lease(
        self,
        txn: sqlite3.Connection,
        actor: Principal,
        req: WorkflowRunLeaseRequest,
        *,
        display_confirmation: OperatorDisplayConfirmation,
        now_us: int,
        boottime_us: int | None = None,
        boot_id: str | None = None,
    ) -> WorkflowRunLeaseGrant:
        if actor.role != Role.OPERATOR:
            raise WorkflowAuthError(ERR_UNSUPPORTED_ROLE, "mint_operator_lease requires OPERATOR")
        validate_opaque_id(actor.identifier, label=_LABEL_ACTOR_IDENTIFIER)
        if actor.channel != "local_cli_attended":
            raise WorkflowAuthError(
                "UNSUPPORTED_CHANNEL",
                "Direct mint_operator_lease requires local_cli_attended channel",
            )
        self._verify_display_confirmation(actor, req, display_confirmation)
        pending_req_id = self._pending_instance_proposals.get(req.instance_name)
        if pending_req_id is not None:
            self.settle_proposal(pending_req_id)
        return self._mint_grant_in_tx(
            txn, req, now_us=now_us, boottime_us=boottime_us, boot_id=boot_id
        )

    def mint_auto_observer_lease(
        self,
        txn: sqlite3.Connection,
        actor: Principal,
        req: WorkflowRunLeaseRequest,
        now_us: int,
        *,
        boottime_us: int | None = None,
        boot_id: str | None = None,
    ) -> WorkflowRunLeaseGrant:
        if actor.role not in (Role.OPERATOR, Role.ORCHESTRATOR):
            raise WorkflowAuthError(ERR_UNSUPPORTED_ROLE, "unsupported auto-observer role")
        validate_opaque_id(actor.identifier, label=_LABEL_ACTOR_IDENTIFIER)
        if req.autonomy != "observe_only":
            raise WorkflowLeaseError("OBSERVE_ONLY_REQUIRED", "auto-observer requires observe_only")
        if req.is_metered:
            raise WorkflowLeaseError(
                "METERED_AUTO_ADMIT_FORBIDDEN",
                "metered supervision plans require explicit operator Tier-A approval",
            )
        if req.excerpt_disclosure_mode != "none":
            raise WorkflowLeaseError(
                "EXCERPT_DISCLOSURE_FORBIDDEN",
                "auto-observer requires excerpt_disclosure_mode == 'none'",
            )
        allowed_effects = (
            OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS
            if req.semantics_version == SEMANTICS_VERSION_WAVE2_SUPERVISION
            else OBSERVE_ONLY_ALLOWED_EFFECTS
        )
        if not req.reachable_effects <= allowed_effects:
            raise WorkflowLeaseError("OBSERVE_ONLY_EFFECT_FORBIDDEN", "disallowed auto-observer effect")
        if req.max_decisions_spend_microusd != 0 or req.max_blind_check_spend_microusd != 0:
            raise WorkflowLeaseError("ZERO_SPEND_REQUIRED", "auto-observer requires $0 spend caps")
        pending_req_id = self._pending_instance_proposals.get(req.instance_name)
        if pending_req_id is not None:
            self.settle_proposal(pending_req_id)
        return self._mint_grant_in_tx(
            txn, req, now_us=now_us, boottime_us=boottime_us, boot_id=boot_id
        )

    def _verify_display_confirmation(
        self,
        actor: Principal,
        req: WorkflowRunLeaseRequest,
        conf: OperatorDisplayConfirmation,
    ) -> None:
        if not isinstance(conf, OperatorDisplayConfirmation):
            raise WorkflowAuthError(
                ERR_OPERATOR_RECONFIRM_REQUIRED,
                "OperatorDisplayConfirmation is required",
            )
        validate_hex_sha256(conf.limits_digest, label="limits_digest")
        validate_opaque_id(conf.confirmed_by, label="confirmed_by")
        require_strict_int(conf.confirmed_at_us, label="confirmed_at_us", min_value=0)
        if req.limits_digest is not None and not _digest_matches(conf.limits_digest, req.limits_digest):
            raise WorkflowAuthError(
                ERR_OPERATOR_RECONFIRM_REQUIRED,
                "OperatorDisplayConfirmation limits_digest does not match request",
            )
        mismatches = (
            not _digest_matches(conf.workflow_plan_digest, req.workflow_plan_digest),
            not _digest_matches(conf.spec_digest, req.spec_digest),
            conf.reachable_effects != req.reachable_effects,
            conf.route_kind != req.route_kind,
            not _digest_matches(conf.run_parameters_digest, req.run_parameters_digest),
            not _digest_matches(conf.confirmed_by, actor.identifier),
        )
        if any(mismatches):
            raise WorkflowAuthError(
                ERR_OPERATOR_RECONFIRM_REQUIRED,
                "OperatorDisplayConfirmation does not match WorkflowRunLeaseRequest",
            )
        if req.semantics_version in (
            SEMANTICS_VERSION_WAVE2_SUPERVISION,
            SEMANTICS_VERSION_WAVE3_SUPERVISION,
        ):
            expected_summary_sha = hashlib.sha256(req.display_summary.encode("utf-8")).hexdigest()
            sup_pairs = (
                (conf.candidate_rubric_digest, req.candidate_rubric_digest),
                (conf.route_pools_digest, req.route_pools_digest),
                (conf.supervision_policy_digest, req.supervision_policy_digest),
                (conf.display_summary_sha256, expected_summary_sha),
            )
            if any(
                actual is None or expected is None or not _digest_matches(actual, expected)
                for actual, expected in sup_pairs
            ):
                raise WorkflowAuthError(
                    ERR_OPERATOR_RECONFIRM_REQUIRED,
                    "OperatorDisplayConfirmation supervision digests/display_summary do not match request",
                )

    def _mint_grant_in_tx(
        self,
        txn: sqlite3.Connection,
        req: WorkflowRunLeaseRequest,
        *,
        now_us: int,
        boottime_us: int | None = None,
        boot_id: str | None = None,
    ) -> WorkflowRunLeaseGrant:
        if req.requested_ttl_us <= 0:
            raise WorkflowSchemaError("INVALID_TTL", "requested_ttl_us must be > 0")
        boottime_expires: int | None = None
        if boottime_us is not None:
            require_strict_int(boottime_us, label="boottime_us", min_value=0)
            boottime_expires = boottime_us + req.requested_ttl_us
        gen = _allocate_single_generation_in_tx(txn)
        run_id = req.resume_from_run_id or f"wfrun_{secrets.token_hex(16)}"
        decisions_caps = (
            {
                "max_calls_per_hour": req.max_decisions_calls_per_hour,
                "max_spend_microusd": req.max_decisions_spend_microusd,
            }
            if req.semantics_version
            in (SEMANTICS_VERSION_WAVE2_SUPERVISION, SEMANTICS_VERSION_WAVE3_SUPERVISION)
            else {"max_spend_microusd": req.max_decisions_spend_microusd}
        )
        grant = WorkflowRunLeaseGrant(
            lease_request_id=f"wflr_{secrets.token_hex(12)}",
            run_id=run_id,
            workflow_id=req.workflow_id,
            spec_digest=req.spec_digest,
            workflow_plan_digest=req.workflow_plan_digest,
            semantics_version=req.semantics_version,
            route_kind=req.route_kind,
            instance_name=req.instance_name,
            run_parameters_digest=req.run_parameters_digest,
            grant_generation=gen,
            daemon_incarnation=self._daemon_incarnation,
            owner_principal=req.owner_principal,
            owner_role=req.owner_role,
            autonomy=req.autonomy,
            effective_target_scope=req.requested_target_scope,
            allowed_orchestrator_signals=req.allowed_orchestrator_signals,
            lane_caps=req.lane_caps,
            nudge_caps_json=req.nudge_caps_json,
            decisions_caps_json=canonical_json_str(decisions_caps),
            blind_check_caps_json=canonical_json_str(
                {"max_spend_microusd": req.max_blind_check_spend_microusd}
            ),
            issued_at_us=now_us,
            expires_at_us=now_us + req.requested_ttl_us,
            revoked=False,
            boottime_expires_at_us=boottime_expires,
            boot_id=boot_id,
            orchestrator_wake_caps_json=req.orchestrator_wake_caps_json,
            orchestrator_target=req.orchestrator_target,
            templates_digest=req.templates_digest,
        )
        self._grants[run_id] = grant
        return grant

    def _verify_dual_clock_grant(
        self,
        grant: WorkflowRunLeaseGrant,
        *,
        run_id: str,
        boottime_us: int | None,
        boot_id: str | None,
    ) -> None:
        if grant.boottime_expires_at_us is None and grant.boot_id is None:
            return
        if boottime_us is None or boot_id is None:
            raise LeaseCheckUnavailableError(
                "BOOTTIME_SAMPLE_REQUIRED",
                f"Dual-clock lease for {run_id} requires boottime_us and boot_id",
            )
        require_strict_int(boottime_us, label="boottime_us", min_value=0)
        if grant.boot_id is None or not _digest_matches(grant.boot_id, boot_id):
            raise WorkflowLeaseError("BOOT_ID_MISMATCH", f"Boot identity mismatch for {run_id}")
        if grant.boottime_expires_at_us is None or grant.boottime_expires_at_us <= boottime_us:
            raise WorkflowLeaseError("LEASE_EXPIRED", f"Lease boottime expired for {run_id}")

    def verify_active_lease(
        self,
        txn: sqlite3.Connection,
        *,
        run_id: str,
        grant_generation: int,
        expected_plan_digest: str,
        expected_spec_digest: str,
        expected_route_kind: str,
        expected_semantics_version: str,
        expected_instance_name: str,
        expected_run_parameters_digest: str,
        now_us: int,
        boottime_us: int | None = None,
        boot_id: str | None = None,
    ) -> WorkflowRunLeaseGrant:
        del txn
        grant = self._grants.get(run_id)
        if grant is None or grant.revoked:
            raise WorkflowLeaseError("LEASE_REVOKED_OR_MISSING", f"No active lease for {run_id}")
        if grant.expires_at_us <= now_us:
            raise WorkflowLeaseError("LEASE_EXPIRED", f"Lease expired for {run_id}")
        self._verify_dual_clock_grant(
            grant, run_id=run_id, boottime_us=boottime_us, boot_id=boot_id
        )
        if grant.grant_generation != grant_generation:
            raise WorkflowLeaseError("GRANT_GENERATION_MISMATCH", f"Stale generation for {run_id}")
        if not _digest_matches(grant.daemon_incarnation, self._daemon_incarnation):
            raise WorkflowLeaseError("DAEMON_INCARNATION_MISMATCH", "Incarnation mismatch")
        expected_pins = (
            _digest_matches(grant.workflow_plan_digest, expected_plan_digest),
            _digest_matches(grant.spec_digest, expected_spec_digest),
            grant.route_kind == expected_route_kind,
            grant.semantics_version == expected_semantics_version,
            grant.instance_name == expected_instance_name,
            _digest_matches(grant.run_parameters_digest, expected_run_parameters_digest),
        )
        if not all(expected_pins):
            raise WorkflowLeaseError("LEASE_PIN_MISMATCH", f"Pinned lease field mismatch for {run_id}")
        return grant

    def revoke_lease(self, actor: Principal, run_id: str, reason: str) -> WorkflowLeaseRevocation:
        validate_opaque_id(actor.identifier, label=_LABEL_ACTOR_IDENTIFIER)
        grant = self._grants.get(run_id)
        if grant is None:
            raise WorkflowLeaseError("LEASE_NOT_FOUND", f"Unknown lease {run_id}")
        if actor.role == Role.ORCHESTRATOR:
            if grant.owner_role != "orchestrator" or grant.owner_principal != actor.identifier:
                raise WorkflowAuthError("FORBIDDEN_REVOKE", "Orchestrator may only revoke own runs")
        elif actor.role != Role.OPERATOR:
            raise WorkflowAuthError(ERR_UNSUPPORTED_ROLE, "Unsupported role for revoke_lease")
        revoked_grant = replace(grant, revoked=True)
        self._grants[run_id] = revoked_grant
        rec = WorkflowLeaseRevocation(
            run_id=run_id,
            grant_generation=grant.grant_generation,
            revoked_by=actor.identifier,
            reason=reason,
            revoked_at_us=time.time_ns() // 1_000,
        )
        self._revocations.append(rec)
        return rec

    def release_run_lease_in_tx(
        self,
        txn: sqlite3.Connection,
        *,
        run_id: str,
        grant_generation: int,
        reason: str,
        now_us: int,
    ) -> None:
        txn.execute(
            "DELETE FROM workflow_lane_leases WHERE owner_workflow_run_id = ?", (run_id,)
        )
        txn.execute("DELETE FROM workflow_observer_subscriptions WHERE run_id = ?", (run_id,))
        grant = self._grants.get(run_id)
        if grant is not None and grant.grant_generation == grant_generation and not grant.revoked:
            self._grants[run_id] = replace(grant, revoked=True)
            self._revocations.append(
                WorkflowLeaseRevocation(
                    run_id=run_id,
                    grant_generation=grant_generation,
                    revoked_by="host:boot_or_staging_cleanup",
                    reason=reason,
                    revoked_at_us=now_us,
                )
            )

    def has_active_human_input_lease(self, sandbox_addr: str, incarnation_id: str) -> bool:
        if self.human_input_lease_unavailable:
            raise LeaseCheckUnavailableError(
                "INPUT_LEASE_CHECK_UNAVAILABLE", "Human input lease store unavailable"
            )
        return (sandbox_addr, incarnation_id) in self._human_input_leases

    def record_human_input_lease_release(
        self,
        sandbox_addr: str,
        incarnation_id: str,
        *,
        released_boot_us: int,
        boot_id: str,
    ) -> None:
        self._human_input_leases.discard((sandbox_addr, incarnation_id))
        self._human_lease_releases[(sandbox_addr, incarnation_id)] = (released_boot_us, boot_id)

    def check_human_input_lease(
        self, sandbox_addr: str, incarnation_id: str
    ) -> HumanLeaseCheckResult:
        if self.human_input_lease_unavailable:
            return HumanLeaseCheckResult(
                state="unavailable", reason="human_input_lease_store_unavailable"
            )
        if (sandbox_addr, incarnation_id) in self._human_input_leases:
            return HumanLeaseCheckResult(state="active")
        rel = self._human_lease_releases.get((sandbox_addr, incarnation_id))
        if rel is not None:
            return HumanLeaseCheckResult(
                state="inactive",
                last_released_boot_us=rel[0],
                last_released_boot_id=rel[1],
            )
        return HumanLeaseCheckResult(state="inactive")


@dataclass(frozen=True, slots=True)
class BootQuotaReconcileReport:
    """Summary returned by host-owned route-reservation boot reconciliation."""

    settled_count: int = 0
    released_count: int = 0
    retained_uncertain_count: int = 0
    deferred_release_count: int = 0
    deferred_settle_count: int = 0
    remaining_pending_reserve_count: int = 0
    barrier_lifted: bool = False


@dataclass(frozen=True, slots=True)
class ReservationFence:
    """Mandatory host-verified epoch/step/attempt/lease/slot/spawn fence for quota reservations."""

    supervisor_epoch: int
    step_id: str
    attempt_no: int
    lease_epoch: int
    lane_key: str
    slot_id: str
    reasoning_effort: str
    spawn_seq: int


@runtime_checkable
class TransactionalQuotaLedgerPort(Protocol):
    """Durable SQLite-backed quota ledger sharing WorkflowStore BEGIN IMMEDIATE txs."""

    @property
    def boot_reconciled(self) -> bool: ...

    def mark_boot_reconciled(self, reconciled: bool) -> None: ...

    def has_headroom(self, route_id: str, needed_microusd: int) -> bool: ...

    def reserve(
        self, *, idempotency_key: str, route_id: str, max_cost_microusd: int
    ) -> Any: ...

    def settle(self, reservation_id: str, *, actual_cost_microusd: int) -> None: ...

    def release(self, reservation_id: str) -> None: ...

    def reserve_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        run_id: str,
        route_id: str,
        max_cost_microusd: int,
        idempotency_key: str,
        fence: ReservationFence,
    ) -> Any: ...

    def settle_in_tx(
        self,
        conn: sqlite3.Connection,
        reservation_id: str,
        *,
        actual_cost_microusd: int,
        now_us: int,
    ) -> None: ...

    def release_in_tx(
        self,
        conn: sqlite3.Connection,
        reservation_id: str,
        *,
        now_us: int,
    ) -> None: ...

    def reconcile_on_boot_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        now_us: int,
    ) -> BootQuotaReconcileReport: ...


@runtime_checkable
class RunRoutePickAuthorizerPort(Protocol):
    """Host-authoritative subtree authorization check for operator-owned Option B route picks."""

    def is_authorized_for_run(
        self,
        *,
        actor: Principal,
        run_id: str,
        target_scope: EffectiveTargetScope,
    ) -> bool: ...
