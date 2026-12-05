"""Production Tier-A WorkflowLeasePort adapter backed by oc_controller.Controller."""

from dataclasses import dataclass, replace
import hashlib
import hmac
import inspect
import json
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from typing import Any, Callable, Mapping, Sequence

import oc_controller
from oc_workflow.canonical import (
    INSTANCE_NAME_RE,
    canonical_json_bytes,
    canonical_json_str,
    check_no_control_or_bidi,
    compute_run_parameters_digest,
    require_strict_int,
    validate_daemon_incarnation,
    validate_hex_sha256,
    validate_opaque_id,
    validate_run_parameters_wave1,
)
from oc_workflow.errors import (
    LeaseCheckUnavailableError,
    WorkflowAuthError,
    WorkflowDegradedError,
    WorkflowError,
    WorkflowLeaseError,
    WorkflowPolicyError,
    WorkflowSchemaError,
    WorkflowStaleError,
    WorkflowStoreError,
)
from oc_workflow.plan import CompiledWorkflowPlan, assert_plan_integrity
from oc_workflow.ports import (
    MAX_ACTIVE_WORKFLOW_RUNS,
    MAX_BATCH_CARD_ACTIVE_RUNS,
    OBSERVE_ONLY_ALLOWED_EFFECTS,
    OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS,
    SEMANTICS_VERSION_WAVE1,
    SEMANTICS_VERSION_WAVE2_STATECHART,
    SEMANTICS_VERSION_WAVE2_SUPERVISION,
    SEMANTICS_VERSION_WAVE3_SUPERVISION,
    SUPERVISION_METERED_EFFECTS,
    WAVE1_ALLOWED_EFFECTS,
    WAVE2_STATECHART_ALLOWED_EFFECTS,
    ClockPort,
    HumanLeaseCheckResult,
    EffectiveTargetScope,
    LaneCaps,
    OperatorDisplayConfirmation,
    OperatorSession,
    OwnerRoleLiteral,
    Principal,
    ResumedGrantSpec,
    Role,
    WorkflowLeasePort,
    WorkflowLeaseProposalReceipt,
    WorkflowLeaseRevocation,
    WorkflowResumeBatchCard,
    WorkflowResumeBatchEntry,
    WorkflowRunLeaseGrant,
    WorkflowRunLeaseRequest,
    compute_resume_batch_card_digest,
    read_clock_bracket,
)
from oc_workflow.supervision_schema import (
    CompiledSupervisionPlan,
    compute_supervision_run_parameters_digest,
    validate_supervision_run_parameters,
    verify_supervision_snapshot_integrity,
)
from oc_workflow.staging import (
    MAX_TOMBSTONE_BYTES,
    degraded_marker_present_or_unsafe,
    has_revocation_tombstone,
    mark_store_degraded_best_effort,
    scan_revocation_tombstones,
    unlink_revocation_tombstones,
    write_revocation_tombstone,
)
from oc_workflow.store import (
    WorkflowStore,
    allocate_generations_in_tx,
    append_audit_log_in_tx,
    append_workflow_event_in_tx,
)


def _validate_instance_name(value: object, *, label: str = "instance_name") -> str:
    if type(value) is not str or INSTANCE_NAME_RE.fullmatch(value) is None:
        raise WorkflowSchemaError("INVALID_INSTANCE_NAME", f"Invalid {label}: {value!r}")
    return value

REVOCATION_PERSIST_DEADLINE_MS = 250
DEFAULT_SHUTDOWN_DRAIN_TIMEOUT_MS = 1000
DEFAULT_SQLITE_REVOCATION_SYNC_TIMEOUT_MS = 25
DEFAULT_DEGRADED_MARKER_DEADLINE_MS = 100
MAX_REVOCATION_REASON_BYTES = 4096

DEFAULT_WORKFLOW_TARGET = "workflow_lease_engine"
DEFAULT_WORKFLOW_ALIAS = "workflow_lease_engine"
DEFAULT_WORKFLOW_CAPABILITY = "cap_workflow_apply"
DEFAULT_WORKFLOW_REFERENCE = "ref_workflow_apply"
DEFAULT_PROPOSER_CHANNEL = "workflow_proposer"
DEFAULT_WORKER_ENROLLMENT = "workflow_host"
DEFAULT_JOB_INCARNATION = "workflow_job_1"
DEFAULT_ORCHESTRATOR_ID = "workflow_orch"

ERR_DAEMON_SHUTTING_DOWN = "DAEMON_SHUTTING_DOWN"
ERR_INVALID_CONTROLLER_PRINCIPAL_ID = "INVALID_CONTROLLER_PRINCIPAL_ID"
ERR_BOOTTIME_SAMPLE_REQUIRED = "BOOTTIME_SAMPLE_REQUIRED"
ERR_REVOCATION_DURABILITY_UNPROVED = "REVOCATION_DURABILITY_UNPROVED"
ERR_START_ALREADY_PENDING = "START_ALREADY_PENDING"
ERR_RESUME_ALREADY_PENDING = "RESUME_ALREADY_PENDING"
ERR_LEASE_REVOKED_OR_MISSING = "LEASE_REVOKED_OR_MISSING"
ERR_LEASE_EXPIRED = "LEASE_EXPIRED"
ERR_LEASE_NOT_FOUND = "LEASE_NOT_FOUND"
ERR_LEASE_DAEMON_INCARNATION_MISMATCH = "LEASE_DAEMON_INCARNATION_MISMATCH"
ERR_LEASE_GENERATION_MISMATCH = "LEASE_GENERATION_MISMATCH"
ERR_LEASE_DIGEST_MISMATCH = "LEASE_DIGEST_MISMATCH"
ERR_LEASE_SCOPE_MISMATCH = "LEASE_SCOPE_MISMATCH"
_ERR_UNSUPPORTED_ROLE = "UNSUPPORTED_ROLE"
_ERR_UNSUPPORTED_CHANNEL = "UNSUPPORTED_CHANNEL"
_ERR_INVALID_NUDGE_CAPS = "INVALID_NUDGE_CAPS"
_MSG_DAEMON_SHUTTING_DOWN = "Daemon is shutting down"
_MSG_TOMBSTONE_EXISTS_PREFIX = "Durable revocation tombstone exists for "

_CONTROLLER_PRINCIPAL_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}", re.ASCII)
_TERMINAL_CONTROLLER_STATES = frozenset(
    {
        oc_controller.State.REJECTED,
        oc_controller.State.EXPIRED,
        oc_controller.State.STALE,
        oc_controller.State.SUCCEEDED,
        oc_controller.State.FAILED,
    }
)
_DEFINITE_REFUSAL_ERRORS = (
    WorkflowPolicyError,
    WorkflowStaleError,
    WorkflowLeaseError,
    WorkflowAuthError,
    WorkflowSchemaError,
    WorkflowDegradedError,
)
_CONTROLLER_PROPOSAL_ERRORS = (
    oc_controller.CapacityExceeded,
    oc_controller.Unavailable,
    oc_controller.InvalidRequest,
    oc_controller.Denied,
    oc_controller.Conflict,
)
_TERMINAL_OR_REVOKED_RUN_STATUSES = frozenset({"revoked", "completed", "failed", "cancelled"})
_ACTIVE_OR_PAUSED_RUN_STATUSES = frozenset({"admitted_staging", "running", "paused"})
_SHUTDOWN_TERMINAL_STATES = frozenset({"committed", "aborted"})
_SHUTDOWN_IN_PROGRESS_STATES = frozenset({"draining", "committing"})
_ALLOWED_PROPOSE_CHANNELS = frozenset({"dashboard_http", "local_cli_attended"})
_NUDGE_CAPS_KEYS = frozenset({"max_total", "max_per_target_per_hour"})


def _safe_str_equal(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def _boottime_now_ns() -> int:
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


_LABEL_ACTOR_IDENTIFIER = "actor.identifier"
_DEGRADED_MARKER = ".coord_degraded"
_SUPERVISION_ALLOWED_EFFECTS = OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS | SUPERVISION_METERED_EFFECTS
_MAX_DISPLAY_SUMMARY_BYTES = 8192
_ERR_INVALID_SUPERVISION_CAPS = "INVALID_SUPERVISION_CAPS"
_ERR_UNSUPPORTED_SEMANTICS_VERSION = "UNSUPPORTED_SEMANTICS_VERSION"
_ERR_DISALLOWED_REACHABLE_EFFECT = "DISALLOWED_REACHABLE_EFFECT"
_ERR_OPERATOR_RECONFIRM_REQUIRED = "OPERATOR_RECONFIRM_REQUIRED"


def _unsupported_semantics_error(version: object) -> WorkflowSchemaError:
    return WorkflowSchemaError(
        _ERR_UNSUPPORTED_SEMANTICS_VERSION,
        f"Unsupported semantics_version: {version!r}",
    )


def _expected_decisions_caps_json(req: WorkflowRunLeaseRequest) -> str:
    if req.semantics_version in (
        SEMANTICS_VERSION_WAVE2_SUPERVISION,
        SEMANTICS_VERSION_WAVE3_SUPERVISION,
    ):
        return canonical_json_str(
            {
                "max_calls_per_hour": req.max_decisions_calls_per_hour,
                "max_spend_microusd": req.max_decisions_spend_microusd,
            }
        )
    return canonical_json_str({"max_spend_microusd": req.max_decisions_spend_microusd})


def validate_controller_principal_id(identifier: str, *, label: str = _LABEL_ACTOR_IDENTIFIER) -> str:
    """Validate identifier against oc_controller._ID grammar without lossy rewriting."""
    if (
        type(identifier) is not str
        or len(identifier) > 64
        or _CONTROLLER_PRINCIPAL_ID_RE.fullmatch(identifier) is None
    ):
        raise WorkflowAuthError(
            ERR_INVALID_CONTROLLER_PRINCIPAL_ID,
            f"{label} must match ^[A-Za-z0-9_-]{{1,64}}$ for Tier-A controller mediation",
        )
    return identifier


def _translate_operator_principal(actor: Principal) -> oc_controller.Principal:
    if actor.role != Role.OPERATOR:
        raise WorkflowAuthError(
            _ERR_UNSUPPORTED_ROLE,
            "Tier-A controller decision or revocation requires OPERATOR role",
        )
    ident = validate_controller_principal_id(actor.identifier)
    return oc_controller.Principal(oc_controller.Role.OPERATOR, ident)


def _parse_nudge_caps(nudge_caps_json: str) -> dict[str, int]:
    if type(nudge_caps_json) is not str or not nudge_caps_json:
        raise WorkflowSchemaError(_ERR_INVALID_NUDGE_CAPS, "nudge_caps_json must be a non-empty JSON str")
    try:
        parsed = json.loads(nudge_caps_json)
    except json.JSONDecodeError as exc:
        raise WorkflowSchemaError(_ERR_INVALID_NUDGE_CAPS, f"Invalid nudge_caps_json: {exc}") from exc
    if not isinstance(parsed, dict) or "max_total" not in parsed:
        raise WorkflowSchemaError(_ERR_INVALID_NUDGE_CAPS, "nudge_caps must be a dict with max_total")
    if not set(parsed.keys()).issubset(_NUDGE_CAPS_KEYS):
        raise WorkflowSchemaError(_ERR_INVALID_NUDGE_CAPS, "Unknown key in nudge_caps")
    out: dict[str, int] = {}
    for key, val in parsed.items():
        require_strict_int(val, label=f"nudge_caps.{key}", min_value=0)
        out[key] = val
    return out


def _validate_supervision_metered_caps(
    req: WorkflowRunLeaseRequest,
    *,
    effect_set: frozenset[str],
) -> None:
    dec_spend = require_strict_int(
        req.max_decisions_spend_microusd, label="max_decisions_spend_microusd", min_value=0
    )
    dec_calls = require_strict_int(
        req.max_decisions_calls_per_hour, label="max_decisions_calls_per_hour", min_value=0
    )
    bc_spend = require_strict_int(
        req.max_blind_check_spend_microusd, label="max_blind_check_spend_microusd", min_value=0
    )
    has_local_dec = "call_local_decisions_offline" in effect_set
    if not req.is_metered:
        if (
            req.route_kind != "synthetic"
            or not effect_set.issubset(OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS)
            or dec_spend != 0
            or bc_spend != 0
            or req.auto_resume_metered_observe_only
            or (dec_calls > 0) != has_local_dec
        ):
            raise WorkflowPolicyError(
                _ERR_INVALID_SUPERVISION_CAPS,
                "Offline supervision request violates $0 synthetic route/effect/cap symmetry",
            )
        return
    if req.route_kind != "live" or not (effect_set & SUPERVISION_METERED_EFFECTS):
        raise WorkflowPolicyError(
            _ERR_INVALID_SUPERVISION_CAPS,
            "Metered supervision request requires route_kind='live' and at least one metered effect",
        )
    has_live_dec = "call_decisions_model" in effect_set
    has_live_bc = "call_blind_check_model" in effect_set
    dec_ok = (
        (dec_spend > 0 and dec_calls > 0)
        if has_live_dec
        else (dec_spend == 0 and (dec_calls > 0) == has_local_dec)
    )
    bc_ok = (bc_spend > 0) if has_live_bc else (bc_spend == 0)
    if not (dec_ok and bc_ok):
        raise WorkflowPolicyError(
            _ERR_INVALID_SUPERVISION_CAPS,
            "Metered supervision spend/call caps do not match reachable_effects",
        )


def _validate_supervision_digests_and_summary(
    req: WorkflowRunLeaseRequest,
    *,
    params: Mapping[str, Any],
) -> tuple[dict[str, str], str]:
    digests = {
        "candidate_rubric_digest": validate_hex_sha256(
            req.candidate_rubric_digest, label="candidate_rubric_digest"
        ),
        "limits_digest": validate_hex_sha256(req.limits_digest, label="limits_digest"),
        "route_pools_digest": validate_hex_sha256(
            req.route_pools_digest, label="route_pools_digest"
        ),
        "supervision_policy_digest": validate_hex_sha256(
            req.supervision_policy_digest, label="supervision_policy_digest"
        ),
    }
    if (
        type(req.display_summary) is not str
        or not req.display_summary
        or "\t" in req.display_summary
    ):
        raise WorkflowSchemaError(
            "INVALID_DISPLAY_SUMMARY",
            f"display_summary must be a non-empty tab-free str <= {_MAX_DISPLAY_SUMMARY_BYTES} UTF-8 bytes",
        )
    check_no_control_or_bidi(req.display_summary, label="display_summary", allow_newlines=True)
    summary_bytes = req.display_summary.encode("utf-8")
    if len(summary_bytes) > _MAX_DISPLAY_SUMMARY_BYTES:
        raise WorkflowSchemaError(
            "INVALID_DISPLAY_SUMMARY",
            f"display_summary exceeds {_MAX_DISPLAY_SUMMARY_BYTES} UTF-8 bytes",
        )
    summary_sha = hashlib.sha256(summary_bytes).hexdigest()
    summary_body: dict[str, Any] = {
        "blind_check_caps": {"max_spend_microusd": req.max_blind_check_spend_microusd},
        "decisions_caps": {
            "max_calls_per_hour": req.max_decisions_calls_per_hour,
            "max_spend_microusd": req.max_decisions_spend_microusd,
        },
        "display_summary": req.display_summary,
        "display_summary_sha256": summary_sha,
        "excerpt_disclosure_mode": req.excerpt_disclosure_mode,
        "is_metered": req.is_metered,
        "route_kind": req.route_kind,
        "supervision_params": dict(params),
        "workflow_id": req.workflow_id,
    }
    if req.semantics_version == SEMANTICS_VERSION_WAVE3_SUPERVISION:
        if req.templates_digest is None:
            raise WorkflowPolicyError(
                "MISSING_TEMPLATES_DIGEST", "wave3-supervision-v1 requires templates_digest"
            )
        digests["templates_digest"] = validate_hex_sha256(
            req.templates_digest, label="templates_digest"
        )
        summary_body.update(
            {
                "allowed_orchestrator_signals": sorted(req.allowed_orchestrator_signals),
                "autonomy": req.autonomy,
                "nudge_caps": json.loads(req.nudge_caps_json),
                "orchestrator_target": (
                    req.orchestrator_target.to_canonical_dict()
                    if req.orchestrator_target is not None
                    else None
                ),
                "orchestrator_wake_caps": json.loads(req.orchestrator_wake_caps_json),
                "orchestrator_wake_excerpt_disclosure": req.orchestrator_wake_excerpt_disclosure,
                "supervision_digests": digests,
            }
        )
        validator = oc_controller._validate_wave3_supervision_display_summary
    else:
        validator = oc_controller._validate_supervision_display_summary
    try:
        validator(summary_body)
    except oc_controller.InvalidRequest as exc:
        raise WorkflowPolicyError(
            "DISPLAY_SUMMARY_MISMATCH",
            "req.display_summary structure, header, limits, or disclosure does not match request fields",
        ) from exc
    return digests, summary_sha


def _validate_supervision_request_fields(
    req: WorkflowRunLeaseRequest,
) -> tuple[dict[str, Any], dict[str, int], list[str], dict[str, str], str]:
    if req.autonomy != "observe_only":
        raise WorkflowPolicyError(
            "OBSERVE_ONLY_REQUIRED",
            "Wave 2 supervision requires autonomy='observe_only'",
        )
    if req.allowed_orchestrator_signals:
        raise WorkflowPolicyError(
            "INVALID_ORCHESTRATOR_SIGNALS",
            "Wave 2 supervision forbids orchestrator signals",
        )
    if req.lane_caps != LaneCaps(max_turns=0, max_review_rounds=0, max_spawns=0):
        raise WorkflowPolicyError(
            _ERR_INVALID_SUPERVISION_CAPS,
            "Wave 2 supervision requires zero lane_caps",
        )
    nudge_caps = _parse_nudge_caps(req.nudge_caps_json)
    if any(v != 0 for v in nudge_caps.values()):
        raise WorkflowPolicyError(
            _ERR_INVALID_SUPERVISION_CAPS,
            "Wave 2 supervision requires zero nudge_caps",
        )
    if req.excerpt_disclosure_mode not in ("none", "error_excerpt"):
        raise WorkflowSchemaError(
            "INVALID_EXCERPT_MODE",
            f"Unsupported excerpt_disclosure_mode: {req.excerpt_disclosure_mode!r}",
        )
    if type(req.is_metered) is not bool or type(req.auto_resume_metered_observe_only) is not bool:
        raise WorkflowSchemaError(
            "INVALID_SUPERVISION_FLAGS",
            "is_metered and auto_resume_metered_observe_only must be bool",
        )
    if req.supervision_params is None:
        raise WorkflowSchemaError(
            "MISSING_SUPERVISION_PARAMS",
            "Supervision lease request requires validated supervision_params",
        )
    params = validate_supervision_run_parameters(req.supervision_params)
    computed_digest = compute_supervision_run_parameters_digest(params)
    if not _safe_str_equal(computed_digest, req.run_parameters_digest):
        raise WorkflowPolicyError(
            "RUN_PARAMETERS_DIGEST_MISMATCH",
            "req.supervision_params canonical digest does not match req.run_parameters_digest",
        )
    scope_dict = req.requested_target_scope.to_canonical_dict()
    if (
        params["target_selector"] != scope_dict["target_selector"]
        or params["bound_targets"] != scope_dict["bound_targets"]
        or params["allow_remote_workers"] != scope_dict["allow_remote_workers"]
        or params["auto_resume_metered_observe_only"] is not req.auto_resume_metered_observe_only
    ):
        raise WorkflowPolicyError(
            "SUPERVISION_PARAMS_SCOPE_MISMATCH",
            "req.supervision_params does not match requested_target_scope or auto_resume flag",
        )
    effects = sorted(set(req.reachable_effects))
    effect_set = frozenset(effects)
    unknown_effects = sorted(effect_set - _SUPERVISION_ALLOWED_EFFECTS)
    if unknown_effects:
        raise WorkflowPolicyError(
            _ERR_DISALLOWED_REACHABLE_EFFECT,
            f"Unknown supervision reachable_effects: {', '.join(unknown_effects)}",
        )
    _validate_supervision_metered_caps(req, effect_set=effect_set)
    digests, summary_sha = _validate_supervision_digests_and_summary(req, params=params)
    return params, nudge_caps, effects, digests, summary_sha


def _build_supervision_run_lease_body(
    actor: Principal,
    req: WorkflowRunLeaseRequest,
    *,
    covered_lease_expires_at_ms: int,
) -> dict[str, Any]:
    _validate_instance_name(req.instance_name, label="instance_name")
    params, nudge_caps, effects, digests, summary_sha = _validate_supervision_request_fields(req)
    return {
        "allowed_orchestrator_signals": [],
        "autonomy": "observe_only",
        "blind_check_caps": {"max_spend_microusd": req.max_blind_check_spend_microusd},
        "decisions_caps": {
            "max_calls_per_hour": req.max_decisions_calls_per_hour,
            "max_spend_microusd": req.max_decisions_spend_microusd,
        },
        "display_summary": req.display_summary,
        "display_summary_sha256": summary_sha,
        "excerpt_disclosure_mode": req.excerpt_disclosure_mode,
        "expires_at_ms": covered_lease_expires_at_ms,
        "instance_name": req.instance_name,
        "is_metered": req.is_metered,
        "is_resume_batch": False,
        "lane_caps": req.lane_caps.to_canonical_dict(),
        "nudge_caps": nudge_caps,
        "owner_role": "operator",
        "reachable_effects": effects,
        "requested_by": actor.identifier,
        "resume_from_run_id": None,
        "route_kind": req.route_kind,
        "run_id": req.run_id,
        "semantics_version": SEMANTICS_VERSION_WAVE2_SUPERVISION,
        "spec_digest": req.spec_digest,
        "supervision_digests": digests,
        "supervision_params": dict(params),
        "target_scope": req.requested_target_scope.to_canonical_dict(),
        "workflow_id": req.workflow_id,
        "workflow_plan_digest": req.workflow_plan_digest,
    }


_WAVE3_SUPERVISION_ALLOWED_EFFECTS = _SUPERVISION_ALLOWED_EFFECTS | frozenset(
    {"nudge_lane", "wake_orchestrator"}
)


def _build_wave3_supervision_run_lease_body(
    actor: Principal,
    req: WorkflowRunLeaseRequest,
    *,
    covered_lease_expires_at_ms: int,
) -> dict[str, Any]:
    _validate_instance_name(req.instance_name, label="instance_name")
    if req.autonomy not in ("nudge_bounded", "orchestrator_signal"):
        raise WorkflowPolicyError(
            "WAVE3_SUPERVISION_AUTONOMY_INVALID",
            f"wave3-supervision-v1 requires nudge_bounded or orchestrator_signal, got {req.autonomy!r}",
        )
    if req.auto_resume_metered_observe_only:
        raise WorkflowPolicyError(
            "AUTO_RESUME_FORBIDDEN",
            "wave3-supervision-v1 forbids auto_resume_metered_observe_only",
        )
    if req.supervision_params is None:
        raise WorkflowPolicyError("MISSING_SUPERVISION_PARAMS", "supervision_params required")
    params = validate_supervision_run_parameters(req.supervision_params)
    if not hmac.compare_digest(
        compute_supervision_run_parameters_digest(params), req.run_parameters_digest
    ):
        raise WorkflowPolicyError(
            "RUN_PARAMETERS_DIGEST_MISMATCH",
            "supervision_params digest does not match run_parameters_digest",
        )
    nudge_caps = json.loads(req.nudge_caps_json)
    wake_caps = json.loads(req.orchestrator_wake_caps_json)
    effects = sorted(set(req.reachable_effects))
    unknown_effects = sorted(set(effects) - _WAVE3_SUPERVISION_ALLOWED_EFFECTS)
    if unknown_effects:
        raise WorkflowPolicyError(
            _ERR_DISALLOWED_REACHABLE_EFFECT,
            f"Unknown wave3 supervision reachable_effects: {', '.join(unknown_effects)}",
        )
    digests, summary_sha = _validate_supervision_digests_and_summary(req, params=params)
    orch_target = (
        req.orchestrator_target.to_canonical_dict() if req.orchestrator_target is not None else None
    )
    return {
        "allowed_orchestrator_signals": sorted(req.allowed_orchestrator_signals),
        "autonomy": req.autonomy,
        "blind_check_caps": {"max_spend_microusd": req.max_blind_check_spend_microusd},
        "decisions_caps": {
            "max_calls_per_hour": req.max_decisions_calls_per_hour,
            "max_spend_microusd": req.max_decisions_spend_microusd,
        },
        "display_summary": req.display_summary,
        "display_summary_sha256": summary_sha,
        "excerpt_disclosure_mode": req.excerpt_disclosure_mode,
        "expires_at_ms": covered_lease_expires_at_ms,
        "instance_name": req.instance_name,
        "is_metered": req.is_metered,
        "is_resume_batch": False,
        "lane_caps": req.lane_caps.to_canonical_dict(),
        "nudge_caps": nudge_caps,
        "orchestrator_target": orch_target,
        "orchestrator_wake_caps": wake_caps,
        "orchestrator_wake_excerpt_disclosure": req.orchestrator_wake_excerpt_disclosure,
        "owner_role": "operator",
        "reachable_effects": effects,
        "requested_by": actor.identifier,
        "resume_from_run_id": None,
        "route_kind": req.route_kind,
        "run_id": req.run_id,
        "semantics_version": SEMANTICS_VERSION_WAVE3_SUPERVISION,
        "spec_digest": req.spec_digest,
        "supervision_digests": digests,
        "supervision_params": dict(params),
        "target_scope": req.requested_target_scope.to_canonical_dict(),
        "workflow_id": req.workflow_id,
        "workflow_plan_digest": req.workflow_plan_digest,
    }


def _validate_wave2_statechart_request_fields(
    req: WorkflowRunLeaseRequest,
) -> tuple[dict[str, str], dict[str, int], list[str], list[str], str, str, str]:
    """Validate Wave 2C statechart lease request fields and return canonical body components."""
    from oc_workflow.statechart_v2 import validate_worker_target_name

    if req.inputs is None:
        raise WorkflowSchemaError(
            "MISSING_RUN_INPUTS",
            "wave2-statechart-v1 lease request requires closed 5-field req.inputs",
        )
    params = validate_run_parameters_wave1(req.inputs)
    if not _safe_str_equal(compute_run_parameters_digest(params), req.run_parameters_digest):
        raise WorkflowPolicyError(
            "RUN_PARAMETERS_DIGEST_MISMATCH",
            "req.inputs canonical digest does not match req.run_parameters_digest",
        )
    if params["instance_name"] != req.instance_name:
        raise WorkflowPolicyError(
            "INSTANCE_NAME_MISMATCH",
            "req.inputs['instance_name'] does not match req.instance_name",
        )
    route_pools_digest = validate_hex_sha256(req.route_pools_digest, label="route_pools_digest")
    stage_contracts_digest = validate_hex_sha256(
        req.stage_contracts_digest, label="stage_contracts_digest"
    )
    worker_target = validate_worker_target_name(req.worker_target)
    if req.task_inputs_provenance not in ("operator_input", "worker_derived"):
        raise WorkflowSchemaError("INVALID_TASK_INPUTS_PROVENANCE", "Invalid task_inputs_provenance")
    nudge_caps = _parse_nudge_caps(req.nudge_caps_json)
    signals = sorted(set(req.allowed_orchestrator_signals))
    effects = sorted(set(req.reachable_effects))
    unknown_effects = sorted(set(effects) - WAVE2_STATECHART_ALLOWED_EFFECTS)
    if unknown_effects:
        raise WorkflowPolicyError(
            _ERR_DISALLOWED_REACHABLE_EFFECT,
            f"Unknown reachable_effects for {req.semantics_version}: {', '.join(unknown_effects)}",
        )
    if req.autonomy == "observe_only" and not set(effects).issubset(OBSERVE_ONLY_ALLOWED_EFFECTS):
        raise WorkflowPolicyError(
            _ERR_DISALLOWED_REACHABLE_EFFECT,
            "observe_only wave2-statechart-v1 request carries non-observe effects",
        )
    summary = req.display_summary
    if type(summary) is not str or not summary:
        raise WorkflowPolicyError(
            "MISSING_DISPLAY_SUMMARY",
            "wave2-statechart-v1 lease request requires host-rendered display_summary",
        )
    check_no_control_or_bidi(summary, label="display_summary", allow_newlines=True)
    summary_sha = hashlib.sha256(summary.encode("utf-8")).hexdigest()
    probe_body = {
        "autonomy": req.autonomy,
        "blind_check_caps": {"max_spend_microusd": req.max_blind_check_spend_microusd},
        "decisions_caps": {"max_spend_microusd": req.max_decisions_spend_microusd},
        "display_summary": summary,
        "display_summary_sha256": summary_sha,
        "lane_caps": req.lane_caps.to_canonical_dict(),
        "route_kind": req.route_kind,
        "route_pools_digest": route_pools_digest,
        "stage_contracts_digest": stage_contracts_digest,
        "target_scope": req.requested_target_scope.to_canonical_dict(),
        "task_inputs_provenance": req.task_inputs_provenance,
        "worker_target": worker_target,
        "workflow_id": req.workflow_id,
    }
    try:
        oc_controller._validate_worker_target(worker_target, probe_body["target_scope"])
        oc_controller._validate_statechart_display_summary(probe_body)
    except oc_controller.InvalidRequest as exc:
        raise WorkflowPolicyError(
            "INVALID_DISPLAY_SUMMARY",
            "display_summary or worker_target failed controller statechart validation",
        ) from exc
    return (
        params,
        nudge_caps,
        signals,
        effects,
        route_pools_digest,
        stage_contracts_digest,
        summary_sha,
    )


def _build_wave2_statechart_run_lease_body(
    actor: Principal,
    req: WorkflowRunLeaseRequest,
    *,
    covered_lease_expires_at_ms: int,
) -> dict[str, Any]:
    (
        params,
        nudge_caps,
        signals,
        effects,
        route_pools_digest,
        stage_contracts_digest,
        summary_sha,
    ) = _validate_wave2_statechart_request_fields(req)
    return {
        "allowed_orchestrator_signals": signals,
        "autonomy": req.autonomy,
        "blind_check_caps": {"max_spend_microusd": req.max_blind_check_spend_microusd},
        "decisions_caps": {"max_spend_microusd": req.max_decisions_spend_microusd},
        "display_summary": req.display_summary,
        "display_summary_sha256": summary_sha,
        "expires_at_ms": covered_lease_expires_at_ms,
        "inputs": dict(params),
        "is_resume_batch": False,
        "lane_caps": req.lane_caps.to_canonical_dict(),
        "nudge_caps": nudge_caps,
        "owner_role": req.owner_role,
        "reachable_effects": effects,
        "requested_by": actor.identifier,
        "resume_from_run_id": None,
        "route_kind": req.route_kind,
        "route_pools_digest": route_pools_digest,
        "run_id": req.run_id,
        "semantics_version": SEMANTICS_VERSION_WAVE2_STATECHART,
        "spec_digest": req.spec_digest,
        "stage_contracts_digest": stage_contracts_digest,
        "target_scope": req.requested_target_scope.to_canonical_dict(),
        "task_inputs_provenance": req.task_inputs_provenance,
        "worker_target": req.worker_target,
        "workflow_id": req.workflow_id,
        "workflow_plan_digest": req.workflow_plan_digest,
    }


def build_workflow_run_lease_body(
    actor: Principal,
    req: WorkflowRunLeaseRequest,
    *,
    covered_lease_expires_at_ms: int,
) -> dict[str, Any]:
    """Build and validate the closed DP-47 workflow_run_lease covered body."""
    if actor.role != Role.OPERATOR:
        raise WorkflowAuthError(_ERR_UNSUPPORTED_ROLE, "workflow_run_lease requires OPERATOR actor")
    require_strict_int(
        covered_lease_expires_at_ms, label="covered_lease_expires_at_ms", min_value=1
    )
    if req.semantics_version == SEMANTICS_VERSION_WAVE2_SUPERVISION:
        return _build_supervision_run_lease_body(
            actor, req, covered_lease_expires_at_ms=covered_lease_expires_at_ms
        )
    if req.semantics_version == SEMANTICS_VERSION_WAVE3_SUPERVISION:
        return _build_wave3_supervision_run_lease_body(
            actor, req, covered_lease_expires_at_ms=covered_lease_expires_at_ms
        )
    if req.semantics_version == SEMANTICS_VERSION_WAVE2_STATECHART:
        return _build_wave2_statechart_run_lease_body(
            actor, req, covered_lease_expires_at_ms=covered_lease_expires_at_ms
        )
    if req.semantics_version != SEMANTICS_VERSION_WAVE1:
        raise _unsupported_semantics_error(req.semantics_version)
    if req.inputs is None:
        raise WorkflowSchemaError(
            "MISSING_RUN_INPUTS",
            "ControllerWorkflowLeasePort.propose_run_lease requires closed 5-field req.inputs",
        )
    params = validate_run_parameters_wave1(req.inputs)
    computed_digest = compute_run_parameters_digest(params)
    if not _safe_str_equal(computed_digest, req.run_parameters_digest):
        raise WorkflowPolicyError(
            "RUN_PARAMETERS_DIGEST_MISMATCH",
            "req.inputs canonical digest does not match req.run_parameters_digest",
        )
    if params["instance_name"] != req.instance_name:
        raise WorkflowPolicyError(
            "INSTANCE_NAME_MISMATCH",
            "req.inputs['instance_name'] does not match req.instance_name",
        )
    nudge_caps = _parse_nudge_caps(req.nudge_caps_json)
    signals = sorted(set(req.allowed_orchestrator_signals))
    effects = sorted(set(req.reachable_effects))
    unknown_effects = sorted(set(effects) - WAVE1_ALLOWED_EFFECTS)
    if unknown_effects:
        raise WorkflowPolicyError(
            _ERR_DISALLOWED_REACHABLE_EFFECT,
            f"Unknown reachable_effects for {req.semantics_version}: {', '.join(unknown_effects)}",
        )
    return {
        "allowed_orchestrator_signals": signals,
        "autonomy": req.autonomy,
        "blind_check_caps": {"max_spend_microusd": req.max_blind_check_spend_microusd},
        "decisions_caps": {"max_spend_microusd": req.max_decisions_spend_microusd},
        "expires_at_ms": covered_lease_expires_at_ms,
        "inputs": dict(params),
        "is_resume_batch": False,
        "lane_caps": req.lane_caps.to_canonical_dict(),
        "nudge_caps": nudge_caps,
        "owner_role": "operator",
        "reachable_effects": effects,
        "requested_by": actor.identifier,
        "resume_from_run_id": None,
        "route_kind": req.route_kind,
        "run_id": req.run_id,
        "semantics_version": req.semantics_version,
        "spec_digest": req.spec_digest,
        "target_scope": req.requested_target_scope.to_canonical_dict(),
        "workflow_id": req.workflow_id,
        "workflow_plan_digest": req.workflow_plan_digest,
    }


def _validate_supervision_resume_entry(entry: WorkflowResumeBatchEntry) -> None:
    if entry.autonomy != "observe_only":
        raise WorkflowPolicyError(
            "OBSERVE_ONLY_REQUIRED",
            "Wave 2 supervision resume entry requires autonomy='observe_only'",
        )
    if entry.allowed_orchestrator_signals:
        raise WorkflowPolicyError(
            "INVALID_ORCHESTRATOR_SIGNALS",
            "Wave 2 supervision resume entry forbids orchestrator signals",
        )
    effect_set = frozenset(entry.reachable_effects)
    if entry.route_kind == "synthetic":
        if not effect_set.issubset(OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS):
            raise WorkflowPolicyError(
                _ERR_DISALLOWED_REACHABLE_EFFECT,
                "Synthetic supervision resume entry carries disallowed effects",
            )
        return
    if entry.route_kind == "live":
        if not effect_set.issubset(_SUPERVISION_ALLOWED_EFFECTS) or not (
            effect_set & SUPERVISION_METERED_EFFECTS
        ):
            raise WorkflowPolicyError(
                _ERR_DISALLOWED_REACHABLE_EFFECT,
                "Live supervision resume entry must carry valid metered supervision effects",
            )
        return
    raise WorkflowSchemaError(
        "INVALID_ROUTE_KIND",
        f"Unsupported supervision resume route_kind: {entry.route_kind!r}",
    )


def _resume_entry_to_body_dict(entry: WorkflowResumeBatchEntry) -> dict[str, Any]:
    base: dict[str, Any] = {
        "allowed_orchestrator_signals": list(entry.allowed_orchestrator_signals),
        "autonomy": entry.autonomy,
        "fresh_lease_expires_at_us": entry.fresh_lease_expires_at_us,
        "head_hash": entry.head_hash,
        "instance_name": entry.instance_name,
        "last_event_seq": entry.last_event_seq,
        "reachable_effects": list(entry.reachable_effects),
        "remaining_limits_json": entry.remaining_limits_json,
        "reserved_grant_generation": entry.reserved_grant_generation,
        "route_kind": entry.route_kind,
        "run_id": entry.run_id,
        "spec_digest": entry.spec_digest,
        "started_by_role": entry.started_by_role,
        "state_version": entry.state_version,
        "target_scope": entry.target_scope.to_canonical_dict(),
        "workflow_id": entry.workflow_id,
        "workflow_plan_digest": entry.workflow_plan_digest,
    }
    if entry.semantics_version == SEMANTICS_VERSION_WAVE2_SUPERVISION:
        _validate_supervision_resume_entry(entry)
        base["semantics_version"] = SEMANTICS_VERSION_WAVE2_SUPERVISION
        return base
    if entry.semantics_version == SEMANTICS_VERSION_WAVE3_SUPERVISION:
        unknown_effects = sorted(
            set(entry.reachable_effects) - _WAVE3_SUPERVISION_ALLOWED_EFFECTS
        )
        if unknown_effects or entry.autonomy not in ("nudge_bounded", "orchestrator_signal"):
            raise WorkflowPolicyError(
                _ERR_DISALLOWED_REACHABLE_EFFECT,
                "Invalid wave3-supervision-v1 resume entry autonomy or effects",
            )
        base["semantics_version"] = SEMANTICS_VERSION_WAVE3_SUPERVISION
        return base
    if entry.semantics_version == SEMANTICS_VERSION_WAVE2_STATECHART:
        unknown_effects = sorted(set(entry.reachable_effects) - WAVE2_STATECHART_ALLOWED_EFFECTS)
        if unknown_effects or (
            entry.autonomy == "observe_only"
            and not set(entry.reachable_effects).issubset(OBSERVE_ONLY_ALLOWED_EFFECTS)
        ):
            raise WorkflowPolicyError(
                _ERR_DISALLOWED_REACHABLE_EFFECT,
                "Disallowed resume reachable_effects for wave2-statechart-v1",
            )
        base["semantics_version"] = SEMANTICS_VERSION_WAVE2_STATECHART
        return base
    if entry.semantics_version != SEMANTICS_VERSION_WAVE1:
        raise WorkflowSchemaError(
            _ERR_UNSUPPORTED_SEMANTICS_VERSION,
            f"Unsupported resume semantics_version: {entry.semantics_version!r}",
        )
    unknown_effects = sorted(set(entry.reachable_effects) - WAVE1_ALLOWED_EFFECTS)
    if unknown_effects:
        raise WorkflowPolicyError(
            _ERR_DISALLOWED_REACHABLE_EFFECT,
            f"Unknown resume reachable_effects outside WAVE1_ALLOWED_EFFECTS: {', '.join(unknown_effects)}",
        )
    return base


def build_workflow_resume_batch_body(card: WorkflowResumeBatchCard) -> dict[str, Any]:
    """Build and validate the closed DP-47 workflow_resume_batch covered body."""
    if len(card.eligible_entries) > MAX_BATCH_CARD_ACTIVE_RUNS:
        raise WorkflowPolicyError(
            "BATCH_CARD_EXCEEDS_MAX_ENTRIES",
            f"Resume batch card has {len(card.eligible_entries)} entries > {MAX_BATCH_CARD_ACTIVE_RUNS}",
        )
    expected_digest = compute_resume_batch_card_digest(
        card_id=card.card_id,
        daemon_incarnation=card.daemon_incarnation,
        operator_session_id=card.operator_session_id,
        card_expires_at_us=card.card_expires_at_us,
        eligible_entries=card.eligible_entries,
        excluded_runs_with_reasons=card.excluded_runs_with_reasons,
    )
    if not _safe_str_equal(expected_digest, card.card_digest):
        raise WorkflowPolicyError(
            "CARD_DIGEST_MISMATCH",
            "WorkflowResumeBatchCard.card_digest does not match canonical digest",
        )
    return {
        "card_digest": card.card_digest,
        "card_expires_at_us": card.card_expires_at_us,
        "card_id": card.card_id,
        "daemon_incarnation": card.daemon_incarnation,
        "eligible_entries": [_resume_entry_to_body_dict(e) for e in card.eligible_entries],
        "excluded_runs_with_reasons": [
            {
                "exclusion_reasons": list(ex.exclusion_reasons),
                "run_id": ex.run_id,
                "state_version": ex.state_version,
                "workflow_id": ex.workflow_id,
            }
            for ex in card.excluded_runs_with_reasons
        ],
        "operator_session_id": card.operator_session_id,
    }


def _assert_daemon_session_active_in_tx(
    conn: sqlite3.Connection,
    daemon_incarnation: str,
) -> None:
    row = conn.execute(
        "SELECT status FROM workflow_daemon_sessions WHERE daemon_incarnation = ?",
        (daemon_incarnation,),
    ).fetchone()
    if row is None or str(row["status"]) != "active":
        raise WorkflowLeaseError(
            ERR_DAEMON_SHUTTING_DOWN,
            f"Daemon session {daemon_incarnation[:12]}... is not active in SQLite",
        )


def _assert_run_not_revoked_in_tx(
    conn: sqlite3.Connection,
    run_id: str,
) -> None:
    row = conn.execute(
        "SELECT 1 FROM workflow_lease_revocations WHERE run_id = ?",
        (run_id,),
    ).fetchone()
    if row is not None:
        raise WorkflowLeaseError(
            ERR_LEASE_REVOKED_OR_MISSING,
            f"Run {run_id!r} has a durable revocation record in workflow_lease_revocations",
        )


def _flush_tombstones_in_tx(
    conn: sqlite3.Connection,
    tombstones: Sequence[tuple[str, dict[str, Any]]],
    *,
    now_us: int,
) -> None:
    for _, record in tombstones:
        run_id = str(record["run_id"])
        revoked_by = str(record["revoked_by"])
        reason = str(record["reason"])
        revoked_at_us = int(record["revoked_at_us"])
        conn.execute(
            """
            UPDATE workflow_runs
               SET status = 'revoked',
                   state_version = state_version + 1,
                   updated_at_us = ?
             WHERE run_id = ?
               AND status IN ('admitted_staging', 'running', 'paused')
            """,
            (now_us, run_id),
        )
        conn.execute(
            "DELETE FROM workflow_worker_reservations WHERE run_id = ?",
            (run_id,),
        )
        conn.execute(
            """
            INSERT INTO workflow_lease_revocations (
                run_id, revoked_by, reason, revoked_at_us
            ) VALUES (?, ?, ?, ?)
            ON CONFLICT(run_id) DO NOTHING
            """,
            (run_id, revoked_by, reason, revoked_at_us),
        )
        append_audit_log_in_tx(
            conn,
            actor=revoked_by,
            action="workflow.lease_revoked_flushed",
            target=run_id,
            outcome="revoked",
            detail={"reason": reason, "revoked_at_us": revoked_at_us},
            now_us=now_us,
        )


def _run_bounded_io(
    fn: Callable[[], Any],
    *,
    deadline_ms: int,
) -> tuple[bool, BaseException | None]:
    done = threading.Event()
    completed = threading.Event()
    outcome: list[BaseException | None] = [None]

    def _worker() -> None:
        try:
            fn()
            completed.set()
        except Exception as exc:
            outcome[0] = exc
        finally:
            done.set()

    thread = threading.Thread(target=_worker, name="oc-workflow-bounded-io", daemon=True)
    thread.start()
    finished = done.wait(timeout=deadline_ms / 1000.0)
    if not finished:
        return False, TimeoutError(f"Bounded I/O exceeded {deadline_ms}ms deadline")
    if outcome[0] is not None:
        return False, outcome[0]
    if not completed.is_set():
        return False, RuntimeError("Bounded I/O worker aborted before completion")
    return True, None


def _best_effort_sqlite_revocation_sync(
    db_path: Path,
    *,
    run_id: str,
    revoked_by: str,
    reason: str,
    revoked_at_us: int,
    timeout_ms: int = DEFAULT_SQLITE_REVOCATION_SYNC_TIMEOUT_MS,
) -> bool:
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(
            str(db_path),
            timeout=timeout_ms / 1000.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.execute(f"PRAGMA busy_timeout = {int(timeout_ms)}")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            """
            UPDATE workflow_runs
               SET status = 'revoked',
                   state_version = state_version + 1,
                   updated_at_us = ?
             WHERE run_id = ?
               AND status IN ('admitted_staging', 'running', 'paused')
            """,
            (revoked_at_us, run_id),
        )
        conn.execute(
            "DELETE FROM workflow_worker_reservations WHERE run_id = ?",
            (run_id,),
        )
        conn.execute(
            """
            INSERT INTO workflow_lease_revocations (
                run_id, revoked_by, reason, revoked_at_us
            ) VALUES (?, ?, ?, ?)
            ON CONFLICT(run_id) DO NOTHING
            """,
            (run_id, revoked_by, reason, revoked_at_us),
        )
        conn.execute("COMMIT")
        return True
    except (sqlite3.Error, OSError):
        if conn is not None:
            try:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass


def _parse_effective_target_scope(scope_json: str) -> EffectiveTargetScope:
    parsed = json.loads(scope_json)
    return EffectiveTargetScope(
        target_selector=str(parsed["target_selector"]),
        bound_targets=tuple(str(t) for t in parsed["bound_targets"]),
        allow_remote_workers=bool(parsed["allow_remote_workers"]),
    )


def _grant_from_sql_row(
    row: Mapping[str, Any],
    *,
    daemon_incarnation: str,
    revoked: bool,
) -> WorkflowRunLeaseGrant:
    caps = json.loads(str(row["lease_caps_json"]))
    lane_caps_raw = caps["lane_caps"]
    lane_caps = LaneCaps(
        max_turns=int(lane_caps_raw["max_turns"]),
        max_review_rounds=int(lane_caps_raw["max_review_rounds"]),
        max_spawns=int(lane_caps_raw["max_spawns"]),
    )
    boot_id_raw = row["lease_boot_id"]
    boot_exp_raw = row["lease_boottime_expires_at_us"]
    return WorkflowRunLeaseGrant(
        run_id=str(row["run_id"]),
        workflow_id=str(row["workflow_id"]),
        spec_digest=str(row["spec_digest"]),
        workflow_plan_digest=str(row["workflow_plan_digest"]),
        route_kind=str(row["route_kind"]),
        semantics_version=str(row["semantics_version"]),
        instance_name=str(row["instance_name"]),
        run_parameters_digest=str(row["run_parameters_digest"]),
        lease_request_id=str(row["lease_request_id"]),
        grant_generation=int(row["grant_generation"]),
        daemon_incarnation=daemon_incarnation,
        issued_at_us=int(row["created_at_us"]),
        expires_at_us=int(row["lease_expires_at_us"]),
        owner_principal=str(row["owner_principal"]),
        owner_role=str(row["owner_role"]),
        autonomy=str(row["autonomy"]),
        effective_target_scope=_parse_effective_target_scope(
            str(row["effective_target_scope_json"])
        ),
        allowed_orchestrator_signals=frozenset(),
        lane_caps=lane_caps,
        nudge_caps_json=canonical_json_str(caps["nudge_caps"]),
        decisions_caps_json=canonical_json_str(caps["decisions_caps"]),
        blind_check_caps_json=canonical_json_str(caps["blind_check_caps"]),
        revoked=revoked,
        boottime_expires_at_us=int(boot_exp_raw) if boot_exp_raw is not None else None,
        boot_id=str(boot_id_raw) if boot_id_raw is not None else None,
    )


class _InFlightProposal:
    """Short-lived sentinel held in pending maps while propose_typed runs outside adapter._lock."""

    __slots__ = ("key",)

    def __init__(self, key: str) -> None:
        self.key = key


@dataclass(frozen=True)
class _PendingLeaseProposal:
    request_id: str
    req: WorkflowRunLeaseRequest
    actor: Principal
    propose_boot_id: str
    covered_lease_expires_at_ms: int
    covered_lease_boottime_expires_at_us: int
    receipt: WorkflowLeaseProposalReceipt
    admit_fn: Callable[..., WorkflowRunLeaseGrant] | None = None


def _validate_revocation_reason(
    reason: object,
    *,
    actor_identifier: str = "",
    run_id: str | None = None,
) -> str:
    if type(reason) is not str or not reason.strip():
        raise WorkflowSchemaError("INVALID_REASON", "revocation reason must be a non-empty str")
    try:
        encoded = reason.encode("utf-8")
        actor_bytes = actor_identifier.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise WorkflowSchemaError(
            "INVALID_REASON", "revocation reason and actor must be valid UTF-8"
        ) from exc
    if len(encoded) > MAX_REVOCATION_REASON_BYTES:
        raise WorkflowSchemaError(
            "INVALID_REASON",
            f"revocation reason exceeds {MAX_REVOCATION_REASON_BYTES} UTF-8 bytes",
        )
    if len(actor_bytes) > 256:
        raise WorkflowSchemaError(
            "INVALID_REASON",
            "revocation actor identifier exceeds 256 UTF-8 bytes",
        )
    try:
        check_no_control_or_bidi(reason, label="reason", allow_newlines=True)
    except WorkflowSchemaError as exc:
        raise WorkflowSchemaError("INVALID_REASON", str(exc)) from exc
    sample_payload = canonical_json_bytes(
        {
            "reason": reason,
            "revoked_at_us": (1 << 63) - 1,
            "revoked_by": actor_identifier,
            "run_id": run_id if run_id is not None else ("x" * 128),
        }
    )
    if len(sample_payload) > MAX_TOMBSTONE_BYTES:
        raise WorkflowSchemaError(
            "INVALID_REASON",
            f"serialized revocation tombstone ({len(sample_payload)} bytes) exceeds {MAX_TOMBSTONE_BYTES} bytes",
        )
    return reason


def _is_settled_controller_status(status: oc_controller.Status) -> bool:
    return (
        status.revoked
        or status.state in _TERMINAL_CONTROLLER_STATES
        or status.reason in (oc_controller.Reason.EXPIRED, oc_controller.Reason.STALE)
    )


def _translate_controller_proposal_error(exc: Exception) -> WorkflowError:
    if isinstance(exc, oc_controller.CapacityExceeded):
        return WorkflowLeaseError(
            "CONTROLLER_CAPACITY_EXCEEDED",
            "Controller proposal capacity or budget exceeded",
        )
    if isinstance(exc, oc_controller.Unavailable):
        return WorkflowLeaseError(
            "CONTROLLER_UNAVAILABLE",
            "Controller unavailable or clock read failed",
        )
    if isinstance(exc, oc_controller.InvalidRequest):
        return WorkflowSchemaError(
            "CONTROLLER_INVALID_REQUEST",
            "Controller rejected typed proposal request",
        )
    if isinstance(exc, oc_controller.Denied):
        return WorkflowAuthError(
            "CONTROLLER_DENIED",
            "Controller denied proposal request",
        )
    if isinstance(exc, oc_controller.Conflict):
        return WorkflowLeaseError(
            "CONTROLLER_CONFLICT",
            "Controller proposal conflict",
        )
    return WorkflowLeaseError("CONTROLLER_ERROR", str(exc))


def _checker_accepts_incarnation(checker: Callable[..., bool] | None) -> bool:
    if checker is None:
        return False
    try:
        sig = inspect.signature(checker)
    except (TypeError, ValueError):
        return True
    positional = 0
    for param in sig.parameters.values():
        if param.kind is inspect.Parameter.VAR_POSITIONAL:
            return True
        if param.kind in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        ):
            positional += 1
    return positional >= 2


def _assert_admit_closure_matches_request(
    *,
    req: WorkflowRunLeaseRequest,
    actor: Principal,
    plan: CompiledWorkflowPlan,
    params: Mapping[str, Any],
    params_digest: str,
    autonomy: str,
    survives_restart: bool,
) -> None:
    mismatches: list[str] = []
    if plan.workflow_id != req.workflow_id:
        mismatches.append("workflow_id")
    if not _safe_str_equal(plan.spec_digest, req.spec_digest):
        mismatches.append("spec_digest")
    if not _safe_str_equal(plan.workflow_plan_digest, req.workflow_plan_digest):
        mismatches.append("workflow_plan_digest")
    if plan.route_kind != req.route_kind:
        mismatches.append("route_kind")
    if plan.semantics_version != req.semantics_version:
        mismatches.append("semantics_version")
    if not _safe_str_equal(params_digest, req.run_parameters_digest):
        mismatches.append("run_parameters_digest")
    if params["instance_name"] != req.instance_name:
        mismatches.append("instance_name")
    if autonomy != req.autonomy:
        mismatches.append("autonomy")
    if actor.identifier != req.owner_principal:
        mismatches.append("owner_principal")
    if actor.role.value != req.owner_role:
        mismatches.append("owner_role")
    if bool(survives_restart) != bool(plan.spec.survives_restart):
        mismatches.append("survives_restart")
    if mismatches:
        raise WorkflowPolicyError(
            "APPROVED_BODY_MISMATCH",
            f"Admission parameters do not match approved lease request: {', '.join(mismatches)}",
        )


def _grant_matches_pending_request(
    grant: WorkflowRunLeaseGrant,
    *,
    request_id: str,
    req: WorkflowRunLeaseRequest,
    daemon_incarnation: str,
    invoke_wall: int,
    grant_exp_us: int,
    grant_boot_exp_us: int,
    current_boot_id: str,
) -> bool:
    expected_decisions = _expected_decisions_caps_json(req)
    expected_blind = canonical_json_str(
        {"max_spend_microusd": req.max_blind_check_spend_microusd}
    )
    return (
        grant.run_id == req.run_id
        and grant.workflow_id == req.workflow_id
        and _safe_str_equal(grant.spec_digest, req.spec_digest)
        and _safe_str_equal(grant.workflow_plan_digest, req.workflow_plan_digest)
        and grant.route_kind == req.route_kind
        and grant.semantics_version == req.semantics_version
        and grant.instance_name == req.instance_name
        and _safe_str_equal(grant.run_parameters_digest, req.run_parameters_digest)
        and grant.lease_request_id == request_id
        and grant.grant_generation >= 1
        and grant.daemon_incarnation == daemon_incarnation
        and grant.issued_at_us == invoke_wall
        and grant.revoked is False
        and grant.owner_principal == req.owner_principal
        and grant.owner_role == req.owner_role
        and grant.autonomy == req.autonomy
        and grant.effective_target_scope == req.requested_target_scope
        and grant.allowed_orchestrator_signals == req.allowed_orchestrator_signals
        and grant.lane_caps == req.lane_caps
        and grant.nudge_caps_json == req.nudge_caps_json
        and grant.decisions_caps_json == expected_decisions
        and grant.blind_check_caps_json == expected_blind
        and grant.expires_at_us == grant_exp_us
        and grant.boottime_expires_at_us == grant_boot_exp_us
        and grant.boot_id == current_boot_id
    )


def _wave2_statechart_reconcile_meta_matches(
    req: WorkflowRunLeaseRequest,
    state_meta: Any,
    persisted_worker: str | None,
    *,
    is_terminal: bool = False,
) -> bool:
    if req.semantics_version != SEMANTICS_VERSION_WAVE2_STATECHART:
        return True
    if not isinstance(state_meta, Mapping) or (
        not is_terminal and persisted_worker != req.worker_target
    ):
        return False
    expected_summary_sha = hashlib.sha256(req.display_summary.encode("utf-8")).hexdigest()
    return (
        _safe_str_equal(str(state_meta.get("route_pools_digest", "")), req.route_pools_digest or "")
        and _safe_str_equal(
            str(state_meta.get("stage_contracts_digest", "")), req.stage_contracts_digest or ""
        )
        and _safe_str_equal(str(state_meta.get("worker_target", "")), req.worker_target)
        and _safe_str_equal(
            str(state_meta.get("task_inputs_provenance", "")), req.task_inputs_provenance
        )
        and _safe_str_equal(
            str(state_meta.get("display_summary_sha256", "")), expected_summary_sha
        )
    )


def _reconciled_grant_matches_pending_request(
    grant: WorkflowRunLeaseGrant,
    pending: _PendingLeaseProposal,
) -> bool:
    req = pending.req
    expected_decisions = _expected_decisions_caps_json(req)
    expected_blind = canonical_json_str(
        {"max_spend_microusd": req.max_blind_check_spend_microusd}
    )
    expected_nudge = canonical_json_str(_parse_nudge_caps(req.nudge_caps_json))
    if grant.expires_at_us > pending.covered_lease_expires_at_ms * 1000:
        return False
    if (
        grant.boottime_expires_at_us is None
        or grant.boottime_expires_at_us > pending.covered_lease_boottime_expires_at_us
    ):
        return False
    if grant.boot_id is None or not _safe_str_equal(grant.boot_id, pending.propose_boot_id):
        return False
    return (
        grant.run_id == req.run_id
        and grant.workflow_id == req.workflow_id
        and _safe_str_equal(grant.spec_digest, req.spec_digest)
        and _safe_str_equal(grant.workflow_plan_digest, req.workflow_plan_digest)
        and grant.route_kind == req.route_kind
        and grant.semantics_version == req.semantics_version
        and grant.instance_name == req.instance_name
        and _safe_str_equal(grant.run_parameters_digest, req.run_parameters_digest)
        and grant.owner_principal == req.owner_principal
        and grant.owner_role == req.owner_role
        and grant.autonomy == req.autonomy
        and grant.effective_target_scope == req.requested_target_scope
        and grant.allowed_orchestrator_signals == req.allowed_orchestrator_signals
        and grant.lane_caps == req.lane_caps
        and grant.nudge_caps_json == expected_nudge
        and grant.decisions_caps_json == expected_decisions
        and grant.blind_check_caps_json == expected_blind
    )


@dataclass(frozen=True)
class _PendingResumeBatchProposal:
    request_id: str
    card: WorkflowResumeBatchCard
    actor: Principal
    receipt: WorkflowLeaseProposalReceipt


@dataclass(frozen=True)
class SettledDispatchReceipt:
    request_id: str
    outcome: oc_controller.Outcome
    grant: WorkflowRunLeaseGrant | None = None
    resumed_runs: tuple[Any, ...] = ()
    error_code: str | None = None
    error_message: str | None = None


@dataclass(frozen=True)
class _DispatchContext:
    kind: str
    admit_fn: Callable[..., WorkflowRunLeaseGrant] | None = None
    restart_controller: Any = None
    operator_session: OperatorSession | None = None


class WorkflowControllerFixtureAdapter:
    """FixtureAdapter bridging oc_controller.Controller to ControllerWorkflowLeasePort.

    Strictly observes V12(3) fence-read discipline: never inspects Payload.incarnation,
    Payload.expires_at, Pin.alias_generation, or Pin.revision.
    """

    def __init__(self, *, initial_revisions: Mapping[str, str | None] | None = None) -> None:
        self._revisions: dict[str, str | None] = dict(initial_revisions or {})
        self._port: ControllerWorkflowLeasePort | None = None

    def bind_port(self, port: "ControllerWorkflowLeasePort") -> None:
        self._port = port

    def target_revision(self, target: str) -> str | None:
        return self._revisions.get(target)

    def set_target_revision(self, target: str, revision: str | None) -> None:
        self._revisions[target] = revision

    def dispatch(
        self,
        attempt: oc_controller.Attempt,
        payload: oc_controller.Payload,
    ) -> oc_controller.Outcome:
        del payload
        if self._port is None:
            return oc_controller.Outcome.DEFINITE_FAILURE
        return self._port._dispatch_from_controller(attempt)

    def reconcile(
        self,
        attempt: oc_controller.Attempt,
        payload: oc_controller.Payload,
    ) -> oc_controller.Outcome:
        del payload
        if self._port is None:
            return oc_controller.Outcome.UNKNOWN
        return self._port._reconcile_from_controller(attempt)


def make_engine_admit_fn(
    engine: Any,
    *,
    actor: Principal,
    plan: CompiledWorkflowPlan,
    inputs: Mapping[str, Any],
    autonomy: str,
    survives_restart: bool | None = None,
    daemon_incarnation: str,
) -> Callable[..., WorkflowRunLeaseGrant]:
    """Create the single-tx Flow A SQLite admission callback for decide_and_invoke_run_lease."""
    from oc_workflow.engine import (
        _check_existing_snapshot_parity_in_tx,
        _insert_admitted_run_in_tx,
        _persist_spec_snapshot_in_tx,
    )

    assert_plan_integrity(plan)
    params = validate_run_parameters_wave1(inputs)
    params_digest = compute_run_parameters_digest(params)
    lock_json_str = canonical_json_str(plan.to_lock_dict())
    effective_survives_restart = (
        bool(plan.spec.survives_restart) if survives_restart is None else bool(survives_restart)
    )

    def _admit_fn(
        *,
        request_id: str,
        req: WorkflowRunLeaseRequest,
        issued_at_us: int,
        grant_expires_at_us: int,
        grant_boottime_expires_at_us: int,
        boot_id: str,
    ) -> WorkflowRunLeaseGrant:
        _assert_admit_closure_matches_request(
            req=req,
            actor=actor,
            plan=plan,
            params=params,
            params_digest=params_digest,
            autonomy=autonomy,
            survives_restart=effective_survives_restart,
        )
        with engine.store.write_tx() as conn:
            engine.assert_store_not_degraded()
            from oc_workflow.queue import assert_instance_not_blocked_in_tx

            assert_instance_not_blocked_in_tx(conn, req.instance_name)
            _assert_daemon_session_active_in_tx(conn, daemon_incarnation)
            _assert_run_not_revoked_in_tx(conn, req.run_id)
            active_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM workflow_runs
                 WHERE status IN ('admitted_staging', 'running', 'paused')
                """
            ).fetchone()
            active_count = int(active_row["cnt"]) if active_row is not None else 0
            if active_count >= MAX_ACTIVE_WORKFLOW_RUNS:
                raise WorkflowPolicyError(
                    "MAX_ACTIVE_RUNS_EXCEEDED",
                    f"Active workflow runs ({active_count}) reached cap {MAX_ACTIVE_WORKFLOW_RUNS}",
                )
            _check_existing_snapshot_parity_in_tx(conn, plan, lock_json_str)
            grant_generation = allocate_generations_in_tx(conn, count=1)[0]
            grant = WorkflowRunLeaseGrant(
                run_id=req.run_id,
                workflow_id=req.workflow_id,
                spec_digest=req.spec_digest,
                workflow_plan_digest=req.workflow_plan_digest,
                route_kind=req.route_kind,
                semantics_version=req.semantics_version,
                instance_name=req.instance_name,
                run_parameters_digest=req.run_parameters_digest,
                lease_request_id=request_id,
                grant_generation=grant_generation,
                daemon_incarnation=daemon_incarnation,
                issued_at_us=issued_at_us,
                expires_at_us=grant_expires_at_us,
                owner_principal=req.owner_principal,
                owner_role=req.owner_role,
                autonomy=autonomy,
                effective_target_scope=req.requested_target_scope,
                allowed_orchestrator_signals=req.allowed_orchestrator_signals,
                lane_caps=req.lane_caps,
                nudge_caps_json=req.nudge_caps_json,
                decisions_caps_json=canonical_json_str(
                    {"max_spend_microusd": req.max_decisions_spend_microusd}
                ),
                blind_check_caps_json=canonical_json_str(
                    {"max_spend_microusd": req.max_blind_check_spend_microusd}
                ),
                revoked=False,
                boottime_expires_at_us=grant_boottime_expires_at_us,
                boot_id=boot_id,
            )
            _persist_spec_snapshot_in_tx(conn, plan, lock_json_str, issued_at_us)
            _insert_admitted_run_in_tx(
                conn,
                plan=plan,
                grant=grant,
                actor=actor,
                params=params,
                params_digest=params_digest,
                autonomy=req.autonomy,
                survives_restart=effective_survives_restart,
                now_us=issued_at_us,
            )
            append_workflow_event_in_tx(
                conn,
                run_id=grant.run_id,
                event_type="run_admitted_staging",
                payload={
                    "grant_generation": grant.grant_generation,
                    "lease_request_id": request_id,
                    "workflow_plan_digest": plan.workflow_plan_digest,
                },
                now_us=issued_at_us,
            )
            append_audit_log_in_tx(
                conn,
                actor=actor.identifier,
                action="workflow.admitted_staging",
                target=grant.run_id,
                outcome="admitted_staging",
                detail={
                    "grant_generation": grant.grant_generation,
                    "lease_request_id": request_id,
                    "workflow_id": plan.workflow_id,
                    "workflow_plan_digest": plan.workflow_plan_digest,
                },
                now_us=issued_at_us,
            )
            return grant

    return _admit_fn


def _assert_supervision_admit_matches_request(
    *,
    req: WorkflowRunLeaseRequest,
    actor: Principal,
    plan: CompiledSupervisionPlan,
    scope: EffectiveTargetScope,
    params_digest: str,
) -> None:
    nudge_caps = _parse_nudge_caps(req.nudge_caps_json)
    expected_auto_resume = bool(
        plan.is_metered and plan.spec.restart_policy.auto_resume_metered_observe_only
    )
    checks = (
        ("workflow_id", plan.workflow_id == req.workflow_id),
        ("spec_digest", _safe_str_equal(plan.spec_digest, req.spec_digest)),
        (
            "workflow_plan_digest",
            _safe_str_equal(plan.workflow_plan_digest, req.workflow_plan_digest),
        ),
        ("route_kind", plan.route_kind == req.route_kind),
        ("semantics_version", plan.semantics_version == req.semantics_version),
        ("run_parameters_digest", _safe_str_equal(params_digest, req.run_parameters_digest)),
        ("target_scope", scope == req.requested_target_scope),
        ("autonomy", plan.spec.autonomy == req.autonomy),
        ("owner_principal", _safe_str_equal(actor.identifier, req.owner_principal)),
        ("owner_role", actor.role.value == req.owner_role),
        (
            "limits_digest",
            req.limits_digest is not None
            and _safe_str_equal(plan.limits_digest, req.limits_digest),
        ),
        (
            "candidate_rubric_digest",
            req.candidate_rubric_digest is not None
            and _safe_str_equal(plan.candidate_rubric_digest, req.candidate_rubric_digest),
        ),
        (
            "route_pools_digest",
            req.route_pools_digest is not None
            and _safe_str_equal(plan.route_pools_digest, req.route_pools_digest),
        ),
        (
            "supervision_policy_digest",
            req.supervision_policy_digest is not None
            and _safe_str_equal(plan.supervision_policy_digest, req.supervision_policy_digest),
        ),
        ("is_metered", plan.is_metered is req.is_metered),
        (
            "auto_resume_metered_observe_only",
            req.auto_resume_metered_observe_only is expected_auto_resume,
        ),
        (
            "excerpt_disclosure_mode",
            plan.spec.excerpt_disclosure.mode == req.excerpt_disclosure_mode,
        ),
        ("reachable_effects", frozenset(plan.reachable_effects) == frozenset(req.reachable_effects)),
        (
            "max_decisions_spend_microusd",
            req.max_decisions_spend_microusd == plan.spec.limits.max_decisions_spend_microusd,
        ),
        (
            "max_decisions_calls_per_hour",
            req.max_decisions_calls_per_hour == plan.spec.limits.max_decisions_calls_per_hour,
        ),
        (
            "max_blind_check_spend_microusd",
            req.max_blind_check_spend_microusd == plan.spec.limits.max_blind_check_spend_microusd,
        ),
        ("lane_caps", req.lane_caps == LaneCaps(max_turns=0, max_review_rounds=0, max_spawns=0)),
        ("nudge_caps", all(v == 0 for v in nudge_caps.values())),
        ("allowed_orchestrator_signals", not req.allowed_orchestrator_signals),
        ("display_summary", _safe_str_equal(plan.render_display_summary(), req.display_summary)),
    )
    mismatches = [name for name, ok in checks if not ok]
    if mismatches:
        raise WorkflowPolicyError(
            "APPROVED_BODY_MISMATCH",
            f"Supervision admission parameters do not match approved lease request: {', '.join(mismatches)}",
        )


def make_supervision_admit_fn(
    store: WorkflowStore,
    *,
    actor: Principal,
    plan: CompiledSupervisionPlan,
    target_scope: EffectiveTargetScope | None = None,
    daemon_incarnation: str,
) -> Callable[..., WorkflowRunLeaseGrant]:
    """Create the single-tx Flow A SQLite admission callback for wave2-supervision-v1 runs."""
    from oc_workflow.supervisor import _persist_supervision_run_in_tx

    if not verify_supervision_snapshot_integrity(
        plan.to_lock_dict(),
        expected_plan_digest=plan.workflow_plan_digest,
        expected_spec_digest=plan.spec_digest,
        expected_workflow_id=plan.workflow_id,
        expected_route_kind=plan.route_kind,
        expected_semantics_version=plan.semantics_version,
        expected_autonomy=plan.spec.autonomy,
    ) or not _safe_str_equal(plan.display_summary, plan.render_display_summary()):
        raise WorkflowPolicyError(
            "PLAN_INTEGRITY_FAILED",
            "CompiledSupervisionPlan failed cryptographic snapshot or display_summary integrity verification",
        )
    owner_role: OwnerRoleLiteral = "operator" if actor.role == Role.OPERATOR else "orchestrator"
    probe_req = plan.build_lease_request(
        run_id="probe_scope_check",
        instance_name="default",
        owner_principal=actor.identifier,
        owner_role=owner_role,
        requested_ttl_us=1,
        target_scope=target_scope,
    )
    effective_scope = probe_req.requested_target_scope
    params_digest = probe_req.run_parameters_digest

    def _admit_fn(
        *,
        request_id: str,
        req: WorkflowRunLeaseRequest,
        issued_at_us: int,
        grant_expires_at_us: int,
        grant_boottime_expires_at_us: int,
        boot_id: str,
    ) -> WorkflowRunLeaseGrant:
        _assert_supervision_admit_matches_request(
            req=req,
            actor=actor,
            plan=plan,
            scope=effective_scope,
            params_digest=params_digest,
        )
        nudge_caps = _parse_nudge_caps(req.nudge_caps_json)
        decisions_caps_json = _expected_decisions_caps_json(req)
        blind_caps_json = canonical_json_str(
            {"max_spend_microusd": req.max_blind_check_spend_microusd}
        )
        lease_caps = {
            "blind_check_caps": {"max_spend_microusd": req.max_blind_check_spend_microusd},
            "decisions_caps": {
                "max_calls_per_hour": req.max_decisions_calls_per_hour,
                "max_spend_microusd": req.max_decisions_spend_microusd,
            },
            "lane_caps": req.lane_caps.to_canonical_dict(),
            "nudge_caps": nudge_caps,
        }
        with store.write_tx() as conn:
            if degraded_marker_present_or_unsafe(store.state_dir, _DEGRADED_MARKER):
                raise WorkflowDegradedError("DEGRADED_HALT_RECOVERY_REQUIRED", "Store is degraded")
            _assert_daemon_session_active_in_tx(conn, daemon_incarnation)
            _assert_run_not_revoked_in_tx(conn, req.run_id)
            active_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM workflow_runs
                 WHERE status IN ('admitted_staging', 'running', 'paused')
                """
            ).fetchone()
            active_count = int(active_row["cnt"]) if active_row is not None else 0
            if active_count >= MAX_ACTIVE_WORKFLOW_RUNS:
                raise WorkflowPolicyError(
                    "MAX_ACTIVE_RUNS_EXCEEDED",
                    f"Active workflow runs ({active_count}) reached cap {MAX_ACTIVE_WORKFLOW_RUNS}",
                )
            grant_generation = allocate_generations_in_tx(conn, count=1)[0]
            grant = WorkflowRunLeaseGrant(
                run_id=req.run_id,
                workflow_id=req.workflow_id,
                spec_digest=req.spec_digest,
                workflow_plan_digest=req.workflow_plan_digest,
                route_kind=req.route_kind,
                semantics_version=req.semantics_version,
                instance_name=req.instance_name,
                run_parameters_digest=req.run_parameters_digest,
                lease_request_id=request_id,
                grant_generation=grant_generation,
                daemon_incarnation=daemon_incarnation,
                issued_at_us=issued_at_us,
                expires_at_us=grant_expires_at_us,
                owner_principal=req.owner_principal,
                owner_role=req.owner_role,
                autonomy=req.autonomy,
                effective_target_scope=effective_scope,
                allowed_orchestrator_signals=req.allowed_orchestrator_signals,
                lane_caps=req.lane_caps,
                nudge_caps_json=canonical_json_str(nudge_caps),
                decisions_caps_json=decisions_caps_json,
                blind_check_caps_json=blind_caps_json,
                revoked=False,
                boottime_expires_at_us=grant_boottime_expires_at_us,
                boot_id=boot_id,
            )
            _persist_supervision_run_in_tx(
                conn,
                plan=plan,
                grant=grant,
                lease_caps=lease_caps,
                scope=effective_scope,
                started_by=actor.identifier,
                started_by_role=owner_role,
                now_wall_us=issued_at_us,
            )
            return grant

    return _admit_fn


def _assert_wave2_statechart_admit_matches_request(
    *,
    req: WorkflowRunLeaseRequest,
    actor: Principal,
    plan: Any,
    params_digest: str,
    scope: EffectiveTargetScope,
    autonomy: str,
    worker_target: str,
    task_inputs_provenance: str,
) -> None:
    ttl_s = max(1, req.requested_ttl_us // 1_000_000)
    expected_summary = plan.render_display_summary(
        worker_target=worker_target,
        task_inputs_provenance=task_inputs_provenance,
        target_scope=scope,
        lease_ttl_s=ttl_s,
    )
    if (
        req.semantics_version != SEMANTICS_VERSION_WAVE2_STATECHART
        or req.workflow_id != plan.workflow_id
        or not _safe_str_equal(req.spec_digest, plan.spec_digest)
        or not _safe_str_equal(req.workflow_plan_digest, plan.workflow_plan_digest)
        or not _safe_str_equal(req.route_pools_digest or "", plan.route_pools_digest)
        or not _safe_str_equal(req.stage_contracts_digest or "", plan.stage_contracts_digest)
        or not _safe_str_equal(req.run_parameters_digest, params_digest)
        or req.worker_target != worker_target
        or req.task_inputs_provenance != task_inputs_provenance
        or req.autonomy != autonomy
        or req.route_kind != plan.route_kind
        or req.requested_target_scope != scope
        or frozenset(req.reachable_effects) != frozenset(plan.reachable_effects)
        or req.owner_principal != actor.identifier
        or not _safe_str_equal(req.display_summary, expected_summary)
    ):
        raise WorkflowPolicyError(
            "ADMIT_REQUEST_MISMATCH",
            "wave2-statechart-v1 admission request does not match compiled plan or fresh display_summary",
        )


def _check_wave2_statechart_admit_preconditions_in_tx(
    conn: sqlite3.Connection,
    *,
    state_dir: Path,
    daemon_incarnation: str,
    actor: Principal,
    req: WorkflowRunLeaseRequest,
    autonomy: str,
    worker_target: str,
    reserved_lanes: int,
) -> None:
    from oc_workflow.queue import assert_instance_not_blocked_in_tx, assert_worker_capacity_in_tx

    if degraded_marker_present_or_unsafe(state_dir, _DEGRADED_MARKER):
        raise WorkflowDegradedError("DEGRADED_HALT_RECOVERY_REQUIRED", "Store is degraded")
    _assert_daemon_session_active_in_tx(conn, daemon_incarnation)
    _assert_run_not_revoked_in_tx(conn, req.run_id)
    assert_instance_not_blocked_in_tx(
        conn,
        req.instance_name,
        starting_role="operator" if actor.role == Role.OPERATOR else "orchestrator",
    )
    if autonomy != "observe_only":
        dup_row = conn.execute(
            """
            SELECT run_id FROM workflow_runs
            WHERE instance_name = ?
              AND is_exclusive = 1
              AND status IN ('admitted_staging', 'running', 'paused')
            LIMIT 1
            """,
            (req.instance_name,),
        ).fetchone()
        if dup_row is not None:
            raise WorkflowPolicyError(
                "ACTIVE_INSTANCE_CONFLICT",
                f"Active exclusive workflow run ({dup_row['run_id']}) already exists for {req.instance_name!r}",
            )
    assert_worker_capacity_in_tx(
        conn,
        worker_target=worker_target,
        incoming_reserved_lanes=reserved_lanes,
    )


@dataclass(frozen=True, slots=True)
class Wave2AdmissionOptions:
    """Optional Wave 2 statechart admission bounds and route catalog."""

    max_route_spend_microusd: int | None = None
    route_catalog: Any | None = None


def _serialize_verified_wave2_route_pools(
    plan: Any, route_catalog: Any | None
) -> dict[str, Any]:
    from oc_workflow.canonical import domain_sha256
    from oc_workflow.statechart_v2 import (
        STATECHART_ROUTE_POOLS_DIGEST_DOMAIN,
        build_wave2c_offline_catalog,
    )

    active_catalog = route_catalog if route_catalog is not None else build_wave2c_offline_catalog()
    serialized: dict[str, Any] = {}
    for pool_key, pool in sorted(plan.route_pools.items()):
        for entry in pool.entries:
            if active_catalog.get_route(entry.route_id) is None:
                raise WorkflowPolicyError(
                    "ROUTE_POOLS_DIGEST_MISMATCH",
                    f"Route {entry.route_id!r} in plan pool {pool_key!r} is missing from admission catalog",
                )
        serialized[pool_key] = pool.to_canonical_dict(active_catalog)
    computed = domain_sha256(STATECHART_ROUTE_POOLS_DIGEST_DOMAIN, serialized)
    if not _safe_str_equal(computed, str(plan.route_pools_digest)):
        raise WorkflowPolicyError(
            "ROUTE_POOLS_DIGEST_MISMATCH",
            "Serialized admission route_pools do not match plan.route_pools_digest",
        )
    return serialized


def make_wave2_statechart_admit_fn(
    store: WorkflowStore,
    *,
    actor: Principal,
    plan: Any,
    inputs: Mapping[str, Any],
    autonomy: str,
    worker_target: str = "workstation",
    task_inputs_provenance: str = "worker_derived",
    target_scope: EffectiveTargetScope | None = None,
    survives_restart: bool | None = None,
    daemon_incarnation: str,
    options: Wave2AdmissionOptions | None = None,
) -> Callable[..., WorkflowRunLeaseGrant]:
    """Create the single-tx Flow A SQLite admission callback for wave2-statechart-v1 runs."""
    from oc_workflow.queue import reserve_worker_capacity_in_tx

    max_route_spend_microusd = options.max_route_spend_microusd if options is not None else None
    route_catalog = options.route_catalog if options is not None else None
    params = validate_run_parameters_wave1(inputs)
    params_digest = compute_run_parameters_digest(params)
    effective_scope = target_scope or plan.scope
    effective_survives = plan.survives_restart if survives_restart is None else bool(survives_restart)
    reserved_lanes = 0 if autonomy == "observe_only" else max(1, plan.parallel_max_branches)
    serialized_route_pools = _serialize_verified_wave2_route_pools(plan, route_catalog)
    lock_json_str = canonical_json_str(
        {
            "plan_body": dict(plan.plan_body),
            "route_pools": serialized_route_pools,
            "route_pools_digest": plan.route_pools_digest,
            "semantics_version": plan.semantics_version,
            "spec_digest": plan.spec_digest,
            "stage_contracts_digest": plan.stage_contracts_digest,
            "workflow_id": plan.workflow_id,
            "workflow_plan_digest": plan.workflow_plan_digest,
        }
    )

    def _admit_fn(
        *,
        request_id: str,
        req: WorkflowRunLeaseRequest,
        issued_at_us: int,
        grant_expires_at_us: int,
        grant_boottime_expires_at_us: int,
        boot_id: str,
    ) -> WorkflowRunLeaseGrant:
        _assert_wave2_statechart_admit_matches_request(
            req=req,
            actor=actor,
            plan=plan,
            params_digest=params_digest,
            scope=effective_scope,
            autonomy=autonomy,
            worker_target=worker_target,
            task_inputs_provenance=task_inputs_provenance,
        )
        nudge_caps = _parse_nudge_caps(req.nudge_caps_json)
        decisions_caps_json = canonical_json_str(
            {"max_spend_microusd": req.max_decisions_spend_microusd}
        )
        blind_caps_json = canonical_json_str(
            {"max_spend_microusd": req.max_blind_check_spend_microusd}
        )
        summary_sha = hashlib.sha256(req.display_summary.encode("utf-8")).hexdigest()
        with store.write_tx() as conn:
            _check_wave2_statechart_admit_preconditions_in_tx(
                conn,
                state_dir=store.state_dir,
                daemon_incarnation=daemon_incarnation,
                actor=actor,
                req=req,
                autonomy=autonomy,
                worker_target=worker_target,
                reserved_lanes=reserved_lanes,
            )
            grant_generation = allocate_generations_in_tx(conn, count=1)[0]
            grant = WorkflowRunLeaseGrant(
                run_id=req.run_id,
                workflow_id=req.workflow_id,
                spec_digest=req.spec_digest,
                workflow_plan_digest=req.workflow_plan_digest,
                route_kind=req.route_kind,
                semantics_version=req.semantics_version,
                instance_name=req.instance_name,
                run_parameters_digest=req.run_parameters_digest,
                lease_request_id=request_id,
                grant_generation=grant_generation,
                daemon_incarnation=daemon_incarnation,
                issued_at_us=issued_at_us,
                expires_at_us=grant_expires_at_us,
                owner_principal=req.owner_principal,
                owner_role=req.owner_role,
                autonomy=req.autonomy,
                effective_target_scope=effective_scope,
                allowed_orchestrator_signals=req.allowed_orchestrator_signals,
                lane_caps=req.lane_caps,
                nudge_caps_json=canonical_json_str(nudge_caps),
                decisions_caps_json=decisions_caps_json,
                blind_check_caps_json=blind_caps_json,
                revoked=False,
                boottime_expires_at_us=grant_boottime_expires_at_us,
                boot_id=boot_id,
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO workflow_spec_snapshots (
                    workflow_plan_digest, spec_digest, workflow_id,
                    workflow_rev, semantics_version, route_kind,
                    source_provenance, plan_json, created_at_us
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    plan.workflow_plan_digest,
                    plan.spec_digest,
                    plan.workflow_id,
                    plan.workflow_rev,
                    plan.semantics_version,
                    plan.route_kind,
                    "built-in" if plan.workflow_id.startswith("builtin/") else "operator-authored",
                    lock_json_str,
                    issued_at_us,
                ),
            )
            state_meta = canonical_json_str(
                {
                    "display_summary_sha256": summary_sha,
                    "route_pools_digest": plan.route_pools_digest,
                    "stage_contracts_digest": plan.stage_contracts_digest,
                    "task_inputs_provenance": task_inputs_provenance,
                    "worker_target": worker_target,
                }
            )
            from oc_workflow.quota_ledger import (
                compute_signed_lease_spend_ceiling,
                resolve_admitted_max_route_spend_microusd,
            )

            lease_caps_dict: dict[str, Any] = {
                "blind_check_caps": {"max_spend_microusd": req.max_blind_check_spend_microusd},
                "decisions_caps": {"max_spend_microusd": req.max_decisions_spend_microusd},
                "lane_caps": req.lane_caps.to_canonical_dict(),
                "nudge_caps": nudge_caps,
            }
            approved_ceiling = compute_signed_lease_spend_ceiling(
                route_kind=grant.route_kind,
                autonomy=grant.autonomy,
                lease_caps=lease_caps_dict,
                plan_worst_case_spend_microusd=plan.worst_case_spend_microusd,
            )
            resolved_route_spend = resolve_admitted_max_route_spend_microusd(
                explicit_cap=max_route_spend_microusd,
                lease_caps=lease_caps_dict,
                approved_ceiling=approved_ceiling,
            )
            lease_caps_dict["max_route_spend_microusd"] = resolved_route_spend
            lease_caps_json = canonical_json_str(lease_caps_dict)
            conn.execute(
                """
                INSERT INTO workflow_runs (
                    run_id, workflow_id, spec_digest, workflow_plan_digest,
                    instance_name, mode, route_kind, semantics_version,
                    status, pause_reasons_json, autonomy, is_exclusive,
                    state_version, state_json, run_parameters_json, run_parameters_digest,
                    lease_request_id, grant_generation, lease_expires_at_us,
                    lease_boot_id, lease_boottime_expires_at_us,
                    effective_target_scope_json, lease_caps_json, max_route_spend_microusd,
                    cumulative_usage_json,
                    owner_principal, owner_role, started_by, started_by_role,
                    survives_restart, last_event_seq, last_tick_at_us, paused_at_us,
                    created_at_us, updated_at_us
                ) VALUES (?, ?, ?, ?, ?, 'statechart', ?, ?, 'admitted_staging', '[]',
                          ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}',
                          ?, ?, ?, ?, ?, 0, NULL, NULL, ?, ?)
                """,
                (
                    grant.run_id,
                    grant.workflow_id,
                    grant.spec_digest,
                    grant.workflow_plan_digest,
                    grant.instance_name,
                    grant.route_kind,
                    grant.semantics_version,
                    grant.autonomy,
                    0 if grant.autonomy == "observe_only" else 1,
                    state_meta,
                    canonical_json_str(params),
                    params_digest,
                    request_id,
                    grant.grant_generation,
                    grant.expires_at_us,
                    grant.boot_id,
                    grant.boottime_expires_at_us,
                    canonical_json_str(effective_scope.to_canonical_dict()),
                    lease_caps_json,
                    resolved_route_spend,
                    grant.owner_principal,
                    grant.owner_role,
                    actor.identifier,
                    req.owner_role,
                    1 if effective_survives else 0,
                    issued_at_us,
                    issued_at_us,
                ),
            )
            reserve_worker_capacity_in_tx(
                conn,
                run_id=grant.run_id,
                worker_target=worker_target,
                reserved_lanes=reserved_lanes,
                created_at_us=issued_at_us,
                exclude_run_id=grant.run_id,
            )
            append_workflow_event_in_tx(
                conn,
                run_id=grant.run_id,
                event_type="run_admitted_staging",
                payload={
                    "grant_generation": grant.grant_generation,
                    "lease_request_id": request_id,
                    "route_pools_digest": plan.route_pools_digest,
                    "stage_contracts_digest": plan.stage_contracts_digest,
                    "worker_target": worker_target,
                    "workflow_plan_digest": plan.workflow_plan_digest,
                },
                now_us=issued_at_us,
            )
            return grant

    return _admit_fn


class ControllerWorkflowLeasePort(WorkflowLeasePort):
    """Production Tier-A WorkflowLeasePort backed by oc_controller.Controller."""

    requires_clean_shutdown_guard: bool = True

    def __init__(
        self,
        *,
        controller: oc_controller.Controller,
        fixture_adapter: WorkflowControllerFixtureAdapter,
        proposer_job: oc_controller.Principal,
        proposal_template: oc_controller.Proposal,
        store: WorkflowStore,
        clock: ClockPort,
        daemon_incarnation: str,
        default_card_ttl_ms: int = 300_000,
        revocation_persist_deadline_ms: int = REVOCATION_PERSIST_DEADLINE_MS,
        human_input_lease_checker: Callable[[str], bool] | None = None,
    ) -> None:
        self._controller = controller
        self._fixture_adapter = fixture_adapter
        self._proposer_job = proposer_job
        self._proposal_template = proposal_template
        self._store = store
        self._clock = clock
        self._daemon_incarnation = validate_daemon_incarnation(daemon_incarnation)
        self._default_card_ttl_ms = require_strict_int(
            default_card_ttl_ms, label="default_card_ttl_ms", min_value=1
        )
        self._revocation_persist_deadline_ms = require_strict_int(
            revocation_persist_deadline_ms,
            label="revocation_persist_deadline_ms",
            min_value=1,
        )
        self._human_input_lease_checker = human_input_lease_checker
        self._human_lease_checker_takes_incarnation = _checker_accepts_incarnation(
            human_input_lease_checker
        )
        self._human_lease_releases: dict[tuple[str, str], tuple[int, str]] = {}
        self._supervision_revocation_hooks: dict[str, tuple[Callable[..., None], bool]] = {}

        self._lock = threading.Lock()
        self._quiesce_cv = threading.Condition(self._lock)
        self._shutdown_state = "running"
        self._in_flight_admissions = 0
        self._in_flight_revocations = 0
        self._unproved_revocation_latched = False

        self._grants: dict[str, WorkflowRunLeaseGrant] = {}
        self._revoked_run_ids: set[str] = set()
        self._revocations: list[WorkflowLeaseRevocation] = []

        self._pending_start_by_instance: dict[str, str | _InFlightProposal] = {}
        self._pending_by_req_id: dict[str, _PendingLeaseProposal] = {}
        self._pending_by_run_id: dict[str, _PendingLeaseProposal] = {}

        self._pending_resume_by_card_id: dict[str, str | _InFlightProposal] = {}
        self._pending_resume_by_req_id: dict[str, _PendingResumeBatchProposal] = {}

        self._dispatch_contexts: dict[str, _DispatchContext] = {}
        self._dispatch_receipts: dict[str, SettledDispatchReceipt] = {}
        self._proposal_seq = 0

        # Optional deterministic test hooks (None in production)
        self._on_tombstone_write: Callable[[str, str, str, int], None] | None = None
        self._on_degraded_marker_write: Callable[[str], bool] | None = None
        self._on_shutdown_committing: Callable[[], None] | None = None
        self._on_shutdown_in_tx: Callable[[sqlite3.Connection], None] | None = None
        self._on_tombstone_unlink: Callable[[Sequence[str]], None] | None = None
        self._on_dispatch_before_commit: Callable[[str], None] | None = None
        self._on_dispatch_after_commit: Callable[[str], None] | None = None

        self._fixture_adapter.bind_port(self)

    @classmethod
    def create_with_controller(
        cls,
        *,
        operator_id: str,
        store: WorkflowStore,
        clock: ClockPort,
        daemon_incarnation: str,
        controller_incarnation: str | None = None,
        controller_lifetime_ms: int = 300_000,
        default_card_ttl_ms: int | None = None,
        proposal_budget: int = 256,
        revocation_persist_deadline_ms: int = REVOCATION_PERSIST_DEADLINE_MS,
        human_input_lease_checker: Callable[[str], bool] | None = None,
    ) -> tuple["ControllerWorkflowLeasePort", oc_controller.Controller]:
        """Construct a wired (ControllerWorkflowLeasePort, oc_controller.Controller) pair.

        Note: omitting human_input_lease_checker (None) fails closed (has_active_human_input_lease
        returns True); production callers driving live targeted lanes must supply a checker.
        """
        valid_op = validate_controller_principal_id(operator_id, label="operator_id")
        valid_inc = validate_daemon_incarnation(daemon_incarnation)
        ctrl_inc = (
            controller_incarnation
            if controller_incarnation is not None
            else secrets.token_hex(16)
        )
        card_ttl = (
            controller_lifetime_ms if default_card_ttl_ms is None else default_card_ttl_ms
        )
        fixture_adapter = WorkflowControllerFixtureAdapter(
            initial_revisions={DEFAULT_WORKFLOW_TARGET: valid_inc}
        )
        subject = oc_controller.Subject(
            DEFAULT_WORKER_ENROLLMENT,
            DEFAULT_JOB_INCARNATION,
            DEFAULT_PROPOSER_CHANNEL,
        )
        worker = oc_controller.Worker(
            DEFAULT_WORKER_ENROLLMENT,
            oc_controller.Principal(oc_controller.Role.OPERATOR, valid_op),
        )
        job = oc_controller.Job(
            subject,
            oc_controller.Principal(oc_controller.Role.ORCHESTRATOR, DEFAULT_ORCHESTRATOR_ID),
            proposal_budget=proposal_budget,
        )
        capability = oc_controller.Capability(
            DEFAULT_WORKFLOW_CAPABILITY,
            oc_controller.Operation.APPLY,
            DEFAULT_WORKFLOW_TARGET,
        )
        reference = oc_controller.Reference(
            DEFAULT_WORKFLOW_REFERENCE,
            DEFAULT_WORKFLOW_CAPABILITY,
        )

        def _controller_clock() -> tuple[int, int, int]:
            boot_before_us, wall_us, boot_after_us = clock.read_bracket_us()
            return boot_before_us // 1000, wall_us // 1000, boot_after_us // 1000

        controller = oc_controller.Controller(
            incarnation=ctrl_inc,
            clock=_controller_clock,
            lifetime=controller_lifetime_ms,
            workers=(worker,),
            jobs=(job,),
            capabilities=(capability,),
            references=(reference,),
            adapter=fixture_adapter,
        )
        controller._set_alias(DEFAULT_WORKFLOW_ALIAS, DEFAULT_WORKFLOW_TARGET)
        port = cls(
            controller=controller,
            fixture_adapter=fixture_adapter,
            proposer_job=oc_controller.Principal(
                oc_controller.Role.JOB, DEFAULT_PROPOSER_CHANNEL
            ),
            proposal_template=oc_controller.Proposal(
                oc_controller.Intent.APPLY_ONCE,
                DEFAULT_WORKFLOW_ALIAS,
                DEFAULT_WORKFLOW_REFERENCE,
            ),
            store=store,
            clock=clock,
            daemon_incarnation=valid_inc,
            default_card_ttl_ms=card_ttl,
            revocation_persist_deadline_ms=revocation_persist_deadline_ms,
            human_input_lease_checker=human_input_lease_checker,
        )
        return port, controller

    @property
    def daemon_incarnation(self) -> str:
        with self._lock:
            return self._daemon_incarnation

    @property
    def shutdown_state(self) -> str:
        with self._lock:
            return self._shutdown_state

    @property
    def unproved_revocation_latched(self) -> bool:
        with self._lock:
            return self._unproved_revocation_latched

    @property
    def revocations(self) -> tuple[WorkflowLeaseRevocation, ...]:
        with self._lock:
            return tuple(self._revocations)

    def set_daemon_incarnation(self, new_incarnation: str) -> None:
        validated = validate_daemon_incarnation(new_incarnation)
        with self._lock:
            self._daemon_incarnation = validated
        self._controller._set_target_revision(DEFAULT_WORKFLOW_TARGET, validated)

    def get_grant(self, run_id: str) -> WorkflowRunLeaseGrant | None:
        with self._lock:
            return self._grants.get(run_id)

    def is_run_revoked(self, run_id: str) -> bool:
        with self._lock:
            if run_id in self._revoked_run_ids:
                return True
            grant = self._grants.get(run_id)
            return grant is not None and grant.revoked

    def get_dispatch_receipt(self, request_id: str) -> SettledDispatchReceipt | None:
        with self._lock:
            return self._dispatch_receipts.get(request_id)

    def has_pending_proposal_for_instance(self, instance_name: str) -> bool:
        with self._lock:
            return instance_name in self._pending_start_by_instance

    def record_resumed_grant(self, spec: ResumedGrantSpec) -> WorkflowRunLeaseGrant:
        validate_opaque_id(spec.run_id, label="run_id")
        require_strict_int(spec.grant_generation, label="grant_generation", min_value=1)
        require_strict_int(spec.issued_at_us, label="issued_at_us", min_value=0)
        require_strict_int(spec.expires_at_us, label="expires_at_us", min_value=1)
        if spec.boottime_expires_at_us is None or spec.boot_id is None:
            raise LeaseCheckUnavailableError(
                ERR_BOOTTIME_SAMPLE_REQUIRED,
                "ControllerWorkflowLeasePort requires boottime_expires_at_us and boot_id on resumed grants",
            )
        require_strict_int(
            spec.boottime_expires_at_us, label="boottime_expires_at_us", min_value=1
        )
        with self._lock:
            is_revoked = spec.run_id in self._revoked_run_ids
            grant = WorkflowRunLeaseGrant(
                run_id=spec.run_id,
                workflow_id=spec.workflow_id,
                spec_digest=spec.spec_digest,
                workflow_plan_digest=spec.workflow_plan_digest,
                route_kind=spec.route_kind,
                semantics_version=spec.semantics_version,
                instance_name=spec.instance_name,
                run_parameters_digest=spec.run_parameters_digest,
                lease_request_id=f"resumed_{spec.run_id}_{spec.grant_generation}",
                grant_generation=spec.grant_generation,
                daemon_incarnation=self._daemon_incarnation,
                issued_at_us=spec.issued_at_us,
                expires_at_us=spec.expires_at_us,
                owner_principal=spec.owner_principal,
                owner_role=spec.owner_role,
                autonomy=spec.autonomy,
                effective_target_scope=spec.effective_target_scope,
                allowed_orchestrator_signals=spec.allowed_orchestrator_signals,
                lane_caps=spec.lane_caps,
                nudge_caps_json=spec.nudge_caps_json,
                decisions_caps_json=spec.decisions_caps_json,
                blind_check_caps_json=spec.blind_check_caps_json,
                revoked=is_revoked,
                boottime_expires_at_us=spec.boottime_expires_at_us,
                boot_id=spec.boot_id,
            )
            self._grants[spec.run_id] = grant
            return grant

    def settle_proposal(self, request_id: str) -> None:
        with self._lock:
            self._settle_proposal_locked(request_id)

    def _settle_proposal_locked(self, request_id: str) -> None:
        pending_lease = self._pending_by_req_id.pop(request_id, None)
        if pending_lease is not None:
            if self._pending_start_by_instance.get(pending_lease.req.instance_name) == request_id:
                del self._pending_start_by_instance[pending_lease.req.instance_name]
            if self._pending_by_run_id.get(pending_lease.req.run_id) is pending_lease:
                del self._pending_by_run_id[pending_lease.req.run_id]
        pending_resume = self._pending_resume_by_req_id.pop(request_id, None)
        if pending_resume is not None:
            if self._pending_resume_by_card_id.get(pending_resume.card.card_id) == request_id:
                del self._pending_resume_by_card_id[pending_resume.card.card_id]

    def _validate_propose_run_lease_inputs(
        self,
        actor: Principal,
        req: WorkflowRunLeaseRequest,
        expected_workflow_plan_digest: str,
    ) -> None:
        if actor.role != Role.OPERATOR:
            raise WorkflowAuthError(_ERR_UNSUPPORTED_ROLE, "propose_run_lease requires OPERATOR")
        if actor.channel not in _ALLOWED_PROPOSE_CHANNELS:
            raise WorkflowAuthError(
                _ERR_UNSUPPORTED_CHANNEL,
                "propose_run_lease requires dashboard_http or local_cli_attended channel",
            )
        validate_controller_principal_id(actor.identifier)
        if not _safe_str_equal(actor.identifier, req.owner_principal):
            raise WorkflowAuthError(
                "ACTOR_OWNER_MISMATCH",
                "actor.identifier must equal req.owner_principal",
            )
        if req.owner_role != "operator":
            raise WorkflowAuthError("OWNER_ROLE_MISMATCH", "owner_role must be 'operator'")
        validate_opaque_id(req.run_id, label="run_id")
        _validate_instance_name(req.instance_name, label="instance_name")
        validate_hex_sha256(req.spec_digest, label="spec_digest")
        validate_hex_sha256(req.workflow_plan_digest, label="workflow_plan_digest")
        validate_hex_sha256(req.run_parameters_digest, label="run_parameters_digest")
        validate_hex_sha256(expected_workflow_plan_digest, label="expected_workflow_plan_digest")
        if not _safe_str_equal(req.workflow_plan_digest, expected_workflow_plan_digest):
            raise WorkflowPolicyError(
                "PLAN_DIGEST_MISMATCH",
                "req.workflow_plan_digest does not match expected_workflow_plan_digest",
            )
        if req.semantics_version not in (
            SEMANTICS_VERSION_WAVE1,
            SEMANTICS_VERSION_WAVE2_SUPERVISION,
            SEMANTICS_VERSION_WAVE2_STATECHART,
            SEMANTICS_VERSION_WAVE3_SUPERVISION,
        ):
            raise _unsupported_semantics_error(req.semantics_version)
        require_strict_int(req.requested_ttl_us, label="requested_ttl_us", min_value=1)

    def _try_reconcile_uncertain(self, request_id: str) -> oc_controller.Status | None:
        try:
            reconciled = self._controller.reconcile(self._proposer_job, request_id)
        except Exception:
            return None
        if _is_settled_controller_status(reconciled):
            self.settle_proposal(request_id)
        return reconciled

    def reconcile_proposal(
        self,
        actor: Principal,
        request_id: str,
    ) -> oc_controller.Status:
        """Reconcile an UNCERTAIN controller request for the owning operator or host-internal job."""
        if actor.channel == "host_internal" and actor.role == Role.JOB:
            ctrl_actor = self._proposer_job
        else:
            ctrl_actor = _translate_operator_principal(actor)
        with self._lock:
            if self._shutdown_state != "running":
                raise WorkflowLeaseError(ERR_DAEMON_SHUTTING_DOWN, _MSG_DAEMON_SHUTTING_DOWN)
        try:
            status = self._controller.reconcile(ctrl_actor, request_id)
        except _CONTROLLER_PROPOSAL_ERRORS as exc:
            raise _translate_controller_proposal_error(exc) from exc
        if _is_settled_controller_status(status):
            self.settle_proposal(request_id)
        return status

    def _check_existing_start_proposal(
        self,
        actor: Principal,
        req: WorkflowRunLeaseRequest,
    ) -> WorkflowLeaseProposalReceipt | None:
        with self._lock:
            if self._shutdown_state != "running":
                raise WorkflowLeaseError(ERR_DAEMON_SHUTTING_DOWN, _MSG_DAEMON_SHUTTING_DOWN)
            existing_entry = self._pending_start_by_instance.get(req.instance_name)
            existing_rec = (
                self._pending_by_req_id.get(existing_entry)
                if isinstance(existing_entry, str)
                else None
            )
        if isinstance(existing_entry, _InFlightProposal):
            raise WorkflowLeaseError(
                ERR_START_ALREADY_PENDING,
                f"Start proposal already in flight for instance {req.instance_name!r}",
            )
        if not isinstance(existing_entry, str):
            return None
        try:
            ctrl_status = self._controller.status(self._proposer_job, existing_entry)
        except oc_controller.Denied:
            self.settle_proposal(existing_entry)
            return None
        if ctrl_status.state is oc_controller.State.UNCERTAIN:
            reconciled = self._try_reconcile_uncertain(existing_entry)
            if reconciled is not None and _is_settled_controller_status(reconciled):
                return None
            raise WorkflowLeaseError(
                ERR_START_ALREADY_PENDING,
                f"Start proposal {existing_entry} is UNCERTAIN for instance {req.instance_name!r}",
            )
        if _is_settled_controller_status(ctrl_status):
            self.settle_proposal(existing_entry)
            return None
        if existing_rec is not None and _is_identical_start_proposal(existing_rec, actor, req):
            return existing_rec.receipt
        raise WorkflowLeaseError(
            ERR_START_ALREADY_PENDING,
            f"Pending start proposal already exists for instance {req.instance_name!r}",
        )

    def propose_run_lease(
        self,
        actor: Principal,
        req: WorkflowRunLeaseRequest,
        *,
        expected_workflow_plan_digest: str,
        card_ttl_ms: int | None = None,
        admit_fn: Callable[..., WorkflowRunLeaseGrant] | None = None,
    ) -> WorkflowLeaseProposalReceipt:
        self._validate_propose_run_lease_inputs(actor, req, expected_workflow_plan_digest)
        ttl_ms = self._default_card_ttl_ms if card_ttl_ms is None else card_ttl_ms
        require_strict_int(ttl_ms, label="card_ttl_ms", min_value=1)

        replayed = self._check_existing_start_proposal(actor, req)
        if replayed is not None:
            return replayed

        sentinel = _InFlightProposal(req.instance_name)
        with self._lock:
            if self._shutdown_state != "running":
                raise WorkflowLeaseError(ERR_DAEMON_SHUTTING_DOWN, _MSG_DAEMON_SHUTTING_DOWN)
            if req.instance_name in self._pending_start_by_instance:
                raise WorkflowLeaseError(
                    ERR_START_ALREADY_PENDING,
                    f"Start proposal already pending for instance {req.instance_name!r}",
                )
            self._pending_start_by_instance[req.instance_name] = sentinel

        try:
            propose_boot_before, propose_wall, _, propose_boot_id = read_clock_bracket(self._clock)
            covered_lease_expires_at_ms = (propose_wall + req.requested_ttl_us) // 1000
            covered_lease_boottime_expires_at_us = propose_boot_before + req.requested_ttl_us
            body = build_workflow_run_lease_body(
                actor, req, covered_lease_expires_at_ms=covered_lease_expires_at_ms
            )
            try:
                status = self._controller.propose_typed(
                    self._proposer_job,
                    self._proposal_template,
                    kind=oc_controller.TYPED_KIND_RUN_LEASE,
                    body=body,
                    ttl_ms=ttl_ms,
                )
            except _CONTROLLER_PROPOSAL_ERRORS as exc:
                raise _translate_controller_proposal_error(exc) from exc
        except BaseException:
            with self._lock:
                if self._pending_start_by_instance.get(req.instance_name) is sentinel:
                    del self._pending_start_by_instance[req.instance_name]
            raise

        with self._lock:
            self._proposal_seq += 1
            receipt = WorkflowLeaseProposalReceipt(
                request_id=status.request_id,
                workflow_plan_digest=req.workflow_plan_digest,
                snapshot_seq=self._proposal_seq,
            )
            pending = _PendingLeaseProposal(
                request_id=status.request_id,
                req=req,
                actor=actor,
                propose_boot_id=propose_boot_id,
                covered_lease_expires_at_ms=covered_lease_expires_at_ms,
                covered_lease_boottime_expires_at_us=covered_lease_boottime_expires_at_us,
                receipt=receipt,
                admit_fn=admit_fn,
            )
            self._pending_start_by_instance[req.instance_name] = status.request_id
            self._pending_by_req_id[status.request_id] = pending
            self._pending_by_run_id[req.run_id] = pending
        return receipt

    def decide_and_invoke_run_lease(
        self,
        operator: Principal,
        *,
        request_id: str,
        revision: int,
        digest: str,
        decision: oc_controller.Decision,
        admit_fn: Callable[..., WorkflowRunLeaseGrant] | None = None,
    ) -> tuple[oc_controller.Status, WorkflowRunLeaseGrant | None]:
        ctrl_operator = _translate_operator_principal(operator)
        with self._lock:
            pending = self._pending_by_req_id.get(request_id)
        if (
            pending is not None
            and pending.admit_fn is not None
            and admit_fn is not None
            and admit_fn is not pending.admit_fn
        ):
            raise WorkflowPolicyError(
                "ADMIT_FN_MISMATCH",
                "Cannot override propose-time admit_fn at decide time",
            )
        effective_admit_fn = (
            pending.admit_fn if pending is not None and pending.admit_fn is not None else admit_fn
        )
        status = self._controller.decide(ctrl_operator, request_id, revision, digest, decision)
        if status.state in (
            oc_controller.State.REJECTED,
            oc_controller.State.EXPIRED,
            oc_controller.State.STALE,
        ):
            self.settle_proposal(request_id)
            return status, None
        if status.state is not oc_controller.State.APPROVED:
            return status, None

        ctx = _DispatchContext(
            kind=oc_controller.TYPED_KIND_RUN_LEASE, admit_fn=effective_admit_fn
        )
        with self._lock:
            self._dispatch_contexts[request_id] = ctx
        try:
            invoke_status = self._controller.invoke(self._proposer_job, request_id)
        finally:
            with self._lock:
                if self._dispatch_contexts.get(request_id) is ctx:
                    del self._dispatch_contexts[request_id]

        if _is_settled_controller_status(invoke_status):
            self.settle_proposal(request_id)
        receipt = self.get_dispatch_receipt(request_id)
        return invoke_status, (receipt.grant if receipt is not None else None)

    def _check_existing_resume_proposal(
        self,
        card: WorkflowResumeBatchCard,
    ) -> WorkflowLeaseProposalReceipt | None:
        with self._lock:
            if self._shutdown_state != "running":
                raise WorkflowLeaseError(ERR_DAEMON_SHUTTING_DOWN, _MSG_DAEMON_SHUTTING_DOWN)
            existing_entry = self._pending_resume_by_card_id.get(card.card_id)
            existing_rec = (
                self._pending_resume_by_req_id.get(existing_entry)
                if isinstance(existing_entry, str)
                else None
            )
        if isinstance(existing_entry, _InFlightProposal):
            raise WorkflowLeaseError(
                ERR_RESUME_ALREADY_PENDING,
                f"Resume proposal already in flight for card {card.card_id!r}",
            )
        if not isinstance(existing_entry, str):
            return None
        try:
            ctrl_status = self._controller.status(self._proposer_job, existing_entry)
        except oc_controller.Denied:
            self.settle_proposal(existing_entry)
            return None
        if ctrl_status.state is oc_controller.State.UNCERTAIN:
            reconciled = self._try_reconcile_uncertain(existing_entry)
            if reconciled is not None and _is_settled_controller_status(reconciled):
                return None
            raise WorkflowLeaseError(
                ERR_RESUME_ALREADY_PENDING,
                f"Resume proposal {existing_entry} is UNCERTAIN for card {card.card_id!r}",
            )
        if _is_settled_controller_status(ctrl_status):
            self.settle_proposal(existing_entry)
            return None
        if existing_rec is not None and _safe_str_equal(
            existing_rec.card.card_digest, card.card_digest
        ):
            return existing_rec.receipt
        raise WorkflowLeaseError(
            ERR_RESUME_ALREADY_PENDING,
            f"Resume proposal already pending for card {card.card_id!r}",
        )

    def propose_resume_batch(
        self,
        actor: Principal,
        card: WorkflowResumeBatchCard,
        *,
        card_ttl_ms: int | None = None,
    ) -> WorkflowLeaseProposalReceipt:
        if actor.role != Role.OPERATOR:
            raise WorkflowAuthError(_ERR_UNSUPPORTED_ROLE, "propose_resume_batch requires OPERATOR")
        if actor.channel not in _ALLOWED_PROPOSE_CHANNELS:
            raise WorkflowAuthError(
                _ERR_UNSUPPORTED_CHANNEL,
                "propose_resume_batch requires dashboard_http or local_cli_attended channel",
            )
        validate_controller_principal_id(actor.identifier)
        ttl_ms = self._default_card_ttl_ms if card_ttl_ms is None else card_ttl_ms
        require_strict_int(ttl_ms, label="card_ttl_ms", min_value=1)

        replayed = self._check_existing_resume_proposal(card)
        if replayed is not None:
            return replayed

        sentinel = _InFlightProposal(card.card_id)
        with self._lock:
            if self._shutdown_state != "running":
                raise WorkflowLeaseError(ERR_DAEMON_SHUTTING_DOWN, _MSG_DAEMON_SHUTTING_DOWN)
            if card.card_id in self._pending_resume_by_card_id:
                raise WorkflowLeaseError(
                    ERR_RESUME_ALREADY_PENDING,
                    f"Resume proposal already pending for card {card.card_id!r}",
                )
            self._pending_resume_by_card_id[card.card_id] = sentinel

        try:
            body = build_workflow_resume_batch_body(card)
            try:
                status = self._controller.propose_typed(
                    self._proposer_job,
                    self._proposal_template,
                    kind=oc_controller.TYPED_KIND_RESUME_BATCH,
                    body=body,
                    ttl_ms=ttl_ms,
                )
            except _CONTROLLER_PROPOSAL_ERRORS as exc:
                raise _translate_controller_proposal_error(exc) from exc
        except BaseException:
            with self._lock:
                if self._pending_resume_by_card_id.get(card.card_id) is sentinel:
                    del self._pending_resume_by_card_id[card.card_id]
            raise

        with self._lock:
            self._proposal_seq += 1
            receipt = WorkflowLeaseProposalReceipt(
                request_id=status.request_id,
                workflow_plan_digest=card.card_digest,
                snapshot_seq=self._proposal_seq,
            )
            pending = _PendingResumeBatchProposal(
                request_id=status.request_id,
                card=card,
                actor=actor,
                receipt=receipt,
            )
            self._pending_resume_by_card_id[card.card_id] = status.request_id
            self._pending_resume_by_req_id[status.request_id] = pending
        return receipt

    def decide_and_invoke_resume_batch(
        self,
        operator: Principal,
        *,
        request_id: str,
        revision: int,
        digest: str,
        decision: oc_controller.Decision,
        restart_controller: Any,
        operator_session: OperatorSession,
    ) -> tuple[oc_controller.Status, tuple[Any, ...]]:
        ctrl_operator = _translate_operator_principal(operator)
        status = self._controller.decide(ctrl_operator, request_id, revision, digest, decision)
        if status.state in (
            oc_controller.State.REJECTED,
            oc_controller.State.EXPIRED,
            oc_controller.State.STALE,
        ):
            self.settle_proposal(request_id)
            return status, ()
        if status.state is not oc_controller.State.APPROVED:
            return status, ()

        ctx = _DispatchContext(
            kind=oc_controller.TYPED_KIND_RESUME_BATCH,
            restart_controller=restart_controller,
            operator_session=operator_session,
        )
        with self._lock:
            self._dispatch_contexts[request_id] = ctx
        try:
            invoke_status = self._controller.invoke(self._proposer_job, request_id)
        finally:
            with self._lock:
                if self._dispatch_contexts.get(request_id) is ctx:
                    del self._dispatch_contexts[request_id]

        if _is_settled_controller_status(invoke_status):
            self.settle_proposal(request_id)
        receipt = self.get_dispatch_receipt(request_id)
        return invoke_status, (receipt.resumed_runs if receipt is not None else ())

    def _begin_admission_slot(
        self,
        *,
        run_id: str | None = None,
        run_ids: Sequence[str] = (),
    ) -> tuple[bool, str | None]:
        with self._lock:
            if self._shutdown_state != "running":
                return False, ERR_DAEMON_SHUTTING_DOWN
            if run_id is not None and run_id in self._revoked_run_ids:
                return False, ERR_LEASE_REVOKED_OR_MISSING
            if any(rid in self._revoked_run_ids for rid in run_ids):
                return False, ERR_LEASE_REVOKED_OR_MISSING
            self._in_flight_admissions += 1
            return True, None

    def _end_admission_slot(self) -> None:
        with self._lock:
            self._in_flight_admissions -= 1
            self._quiesce_cv.notify_all()

    def _record_definite_failure(
        self,
        request_id: str,
        *,
        error_code: str,
        error_message: str,
    ) -> oc_controller.Outcome:
        with self._lock:
            self._dispatch_receipts[request_id] = SettledDispatchReceipt(
                request_id=request_id,
                outcome=oc_controller.Outcome.DEFINITE_FAILURE,
                error_code=error_code,
                error_message=error_message,
            )
            self._settle_proposal_locked(request_id)
        return oc_controller.Outcome.DEFINITE_FAILURE

    def _dispatch_from_controller(
        self,
        attempt: oc_controller.Attempt,
    ) -> oc_controller.Outcome:
        req_id = attempt.request_id
        with self._lock:
            ctx = self._dispatch_contexts.get(req_id)
            pending_lease = self._pending_by_req_id.get(req_id)
            pending_resume = self._pending_resume_by_req_id.get(req_id)

        if ctx is None:
            return self._record_definite_failure(
                req_id,
                error_code="DISPATCH_CONTEXT_MISSING",
                error_message="No dispatch context registered for request_id",
            )
        if ctx.kind == oc_controller.TYPED_KIND_RUN_LEASE and pending_lease is not None:
            return self._dispatch_run_lease(req_id, pending_lease, ctx)
        if ctx.kind == oc_controller.TYPED_KIND_RESUME_BATCH and pending_resume is not None:
            return self._dispatch_resume_batch(req_id, pending_resume, ctx)
        if ctx.kind == oc_controller.TYPED_KIND_CALIBRATION_REPLAY_GRANT:
            return oc_controller.Outcome.SUCCEEDED
        return self._record_definite_failure(
            req_id,
            error_code="PENDING_PROPOSAL_MISSING",
            error_message="Pending proposal not found for request_id",
        )

    def _dispatch_run_lease(
        self,
        request_id: str,
        pending: _PendingLeaseProposal,
        ctx: _DispatchContext,
    ) -> oc_controller.Outcome:
        run_id = pending.req.run_id
        allowed, refuse_code = self._begin_admission_slot(run_id=run_id)
        if not allowed:
            return self._record_definite_failure(
                request_id,
                error_code=refuse_code or ERR_DAEMON_SHUTTING_DOWN,
                error_message="Run admission refused due to shutdown or revocation",
            )
        try:
            if self._on_dispatch_before_commit is not None:
                self._on_dispatch_before_commit(request_id)
            if has_revocation_tombstone(self._store.state_dir, run_id):
                return self._record_definite_failure(
                    request_id,
                    error_code=ERR_LEASE_REVOKED_OR_MISSING,
                    error_message=f"{_MSG_TOMBSTONE_EXISTS_PREFIX}{run_id!r}",
                )
            deadlines = self._compute_clamped_run_lease_deadlines(pending)
            if deadlines is None:
                return self._record_definite_failure(
                    request_id,
                    error_code=ERR_LEASE_EXPIRED,
                    error_message="Lease expired or host boot_id changed before invoke",
                )
            invoke_wall, grant_exp_us, grant_boot_exp_us, current_boot_id = deadlines
            return self._commit_and_register_run_lease(
                request_id=request_id,
                pending=pending,
                admit_fn=ctx.admit_fn,
                invoke_wall=invoke_wall,
                grant_exp_us=grant_exp_us,
                grant_boot_exp_us=grant_boot_exp_us,
                current_boot_id=current_boot_id,
            )
        finally:
            self._end_admission_slot()

    def _compute_clamped_run_lease_deadlines(
        self,
        pending: _PendingLeaseProposal,
    ) -> tuple[int, int, int, str] | None:
        invoke_boot_before, invoke_wall, invoke_boot_after, current_boot_id = read_clock_bracket(
            self._clock
        )
        if not _safe_str_equal(current_boot_id, pending.propose_boot_id):
            return None
        if invoke_boot_after >= pending.covered_lease_boottime_expires_at_us:
            return None
        grant_expires_at_us = min(
            invoke_wall + pending.req.requested_ttl_us,
            pending.covered_lease_expires_at_ms * 1000,
        )
        if invoke_wall >= grant_expires_at_us:
            return None
        remaining_us = grant_expires_at_us - invoke_wall
        grant_boottime_expires_at_us = min(
            pending.covered_lease_boottime_expires_at_us,
            invoke_boot_before + remaining_us,
        )
        if invoke_boot_after >= grant_boottime_expires_at_us:
            return None
        return invoke_wall, grant_expires_at_us, grant_boottime_expires_at_us, current_boot_id

    def _commit_and_register_run_lease(
        self,
        *,
        request_id: str,
        pending: _PendingLeaseProposal,
        admit_fn: Callable[..., WorkflowRunLeaseGrant] | None,
        invoke_wall: int,
        grant_exp_us: int,
        grant_boot_exp_us: int,
        current_boot_id: str,
    ) -> oc_controller.Outcome:
        if admit_fn is None:
            return self._record_definite_failure(
                request_id,
                error_code="ADMIT_FN_MISSING",
                error_message="Missing admit_fn callback",
            )
        try:
            grant = admit_fn(
                request_id=request_id,
                req=pending.req,
                issued_at_us=invoke_wall,
                grant_expires_at_us=grant_exp_us,
                grant_boottime_expires_at_us=grant_boot_exp_us,
                boot_id=current_boot_id,
            )
        except _DEFINITE_REFUSAL_ERRORS as exc:
            return self._record_definite_failure(
                request_id,
                error_code=exc.code,
                error_message=str(exc),
            )
        except Exception:
            return oc_controller.Outcome.UNKNOWN

        if not _grant_matches_pending_request(
            grant,
            request_id=request_id,
            req=pending.req,
            daemon_incarnation=self.daemon_incarnation,
            invoke_wall=invoke_wall,
            grant_exp_us=grant_exp_us,
            grant_boot_exp_us=grant_boot_exp_us,
            current_boot_id=current_boot_id,
        ):
            try:
                validate_opaque_id(grant.run_id, label="run_id")
                self._enforce_post_commit_revocation(grant.run_id, request_id)
            except Exception:
                pass
            return self._record_definite_failure(
                request_id,
                error_code="APPROVED_BODY_MISMATCH",
                error_message="Returned lease grant does not match approved request",
            )

        if self._on_dispatch_after_commit is not None:
            self._on_dispatch_after_commit(request_id)

        run_id = grant.run_id
        with self._lock:
            revoked_concurrently = run_id in self._revoked_run_ids
            stored_grant = replace(grant, revoked=True) if revoked_concurrently else grant
            self._grants[run_id] = stored_grant
            self._dispatch_receipts[request_id] = SettledDispatchReceipt(
                request_id=request_id,
                outcome=oc_controller.Outcome.SUCCEEDED,
                grant=stored_grant,
            )
            self._settle_proposal_locked(request_id)

        tombstone_present = has_revocation_tombstone(self._store.state_dir, run_id)
        if revoked_concurrently or tombstone_present:
            self._enforce_post_commit_revocation(run_id, request_id)
        return oc_controller.Outcome.SUCCEEDED

    def _enforce_post_commit_revocation(self, run_id: str, request_id: str) -> None:
        with self._lock:
            self._revoked_run_ids.add(run_id)
            cur = self._grants.get(run_id)
            if cur is not None and not cur.revoked:
                revoked_grant = replace(cur, revoked=True)
                self._grants[run_id] = revoked_grant
                prev_rec = self._dispatch_receipts.get(request_id)
                if prev_rec is not None:
                    self._dispatch_receipts[request_id] = replace(prev_rec, grant=revoked_grant)
        now_us = self._clock.wall_us()
        if not has_revocation_tombstone(self._store.state_dir, run_id):
            ok, _ = _run_bounded_io(
                lambda: write_revocation_tombstone(
                    self._store.state_dir,
                    run_id=run_id,
                    revoked_by="host:concurrent_dispatch_revocation",
                    reason="concurrent_revocation_post_commit",
                    revoked_at_us=now_us,
                ),
                deadline_ms=self._revocation_persist_deadline_ms,
            )
            if not ok:
                with self._lock:
                    self._unproved_revocation_latched = True
                self._best_effort_mark_degraded("post_commit_tombstone_write_failed")
        _best_effort_sqlite_revocation_sync(
            self._store.db_path,
            run_id=run_id,
            revoked_by="host:concurrent_dispatch_revocation",
            reason="concurrent_revocation_post_commit",
            revoked_at_us=now_us,
        )

    def _dispatch_resume_batch(
        self,
        request_id: str,
        pending: _PendingResumeBatchProposal,
        ctx: _DispatchContext,
    ) -> oc_controller.Outcome:
        selected_ids = tuple(entry.run_id for entry in pending.card.eligible_entries)
        allowed, refuse_code = self._begin_admission_slot(run_ids=selected_ids)
        if not allowed:
            return self._record_definite_failure(
                request_id,
                error_code=refuse_code or ERR_DAEMON_SHUTTING_DOWN,
                error_message="Resume batch refused due to shutdown or revocation",
            )
        try:
            if self._on_dispatch_before_commit is not None:
                self._on_dispatch_before_commit(request_id)
            if ctx.restart_controller is None or ctx.operator_session is None:
                return self._record_definite_failure(
                    request_id,
                    error_code="DISPATCH_CONTEXT_MISSING",
                    error_message="Missing restart_controller or operator_session",
                )
            for rid in selected_ids:
                if has_revocation_tombstone(self._store.state_dir, rid):
                    return self._record_definite_failure(
                        request_id,
                        error_code=ERR_LEASE_REVOKED_OR_MISSING,
                        error_message=f"{_MSG_TOMBSTONE_EXISTS_PREFIX}{rid!r}",
                    )
            try:
                resumed = ctx.restart_controller.approve_resume_batch(
                    ctx.operator_session,
                    card_id=pending.card.card_id,
                    card_digest=pending.card.card_digest,
                    selected_run_ids=selected_ids,
                    consuming_request_id=request_id,
                )
            except _DEFINITE_REFUSAL_ERRORS as exc:
                return self._record_definite_failure(
                    request_id,
                    error_code=exc.code,
                    error_message=str(exc),
                )
            except Exception:
                return oc_controller.Outcome.UNKNOWN

            if self._on_dispatch_after_commit is not None:
                self._on_dispatch_after_commit(request_id)

            resumed_tuple = tuple(resumed)
            with self._lock:
                self._dispatch_receipts[request_id] = SettledDispatchReceipt(
                    request_id=request_id,
                    outcome=oc_controller.Outcome.SUCCEEDED,
                    resumed_runs=resumed_tuple,
                )
                self._settle_proposal_locked(request_id)
                concurrently_revoked = {
                    item.run_id for item in resumed_tuple if item.run_id in self._revoked_run_ids
                }
            for receipt_item in resumed_tuple:
                if receipt_item.run_id in concurrently_revoked or has_revocation_tombstone(
                    self._store.state_dir, receipt_item.run_id
                ):
                    self._enforce_post_commit_revocation(receipt_item.run_id, request_id)
            return oc_controller.Outcome.SUCCEEDED
        finally:
            self._end_admission_slot()

    def _reconcile_from_controller(
        self,
        attempt: oc_controller.Attempt,
    ) -> oc_controller.Outcome:
        req_id = attempt.request_id
        if degraded_marker_present_or_unsafe(self._store.state_dir, _DEGRADED_MARKER):
            return oc_controller.Outcome.UNKNOWN
        with self._lock:
            pending_lease = self._pending_by_req_id.get(req_id)
            pending_resume = self._pending_resume_by_req_id.get(req_id)
        if pending_lease is not None:
            return self._reconcile_run_lease(req_id)
        if pending_resume is not None:
            return self._reconcile_resume_batch(req_id, pending_resume)
        return self._reconcile_unknown_kind(req_id)

    def _is_run_revoked_in_store_or_fs(
        self,
        conn: sqlite3.Connection,
        run_id: str,
        status: str,
    ) -> bool:
        if status in _TERMINAL_OR_REVOKED_RUN_STATUSES:
            return True
        rev_row = conn.execute(
            "SELECT 1 FROM workflow_lease_revocations WHERE run_id = ?",
            (run_id,),
        ).fetchone()
        if rev_row is not None:
            return True
        with self._lock:
            if run_id in self._revoked_run_ids:
                return True
        return has_revocation_tombstone(self._store.state_dir, run_id)

    def _reconcile_run_lease(self, request_id: str) -> oc_controller.Outcome:
        try:
            with self._store.read_conn() as conn:
                row = conn.execute(
                    "SELECT * FROM workflow_runs WHERE lease_request_id = ?",
                    (request_id,),
                ).fetchone()
                if row is None:
                    return self._record_definite_failure(
                        request_id,
                        error_code="RECONCILE_ABSENT",
                        error_message="No workflow_runs row found for lease_request_id",
                    )
                run_id = str(row["run_id"])
                run_status = str(row["status"])
                is_terminal = run_status in ("completed", "failed", "cancelled", "revoked")
                is_revoked = self._is_run_revoked_in_store_or_fs(conn, run_id, run_status)
                grant = _grant_from_sql_row(
                    row,
                    daemon_incarnation=self.daemon_incarnation,
                    revoked=is_revoked,
                )
                state_meta = json.loads(str(row["state_json"] or "{}"))
                res_row = conn.execute(
                    "SELECT worker_target FROM workflow_worker_reservations WHERE run_id = ?",
                    (run_id,),
                ).fetchone()
                persisted_worker = str(res_row["worker_target"]) if res_row is not None else None
        except (WorkflowStoreError, sqlite3.Error, OSError):
            return oc_controller.Outcome.UNKNOWN

        with self._lock:
            pending_lease = self._pending_by_req_id.get(request_id)
        body_mismatch = (
            pending_lease is not None
            and (
                not _reconciled_grant_matches_pending_request(grant, pending_lease)
                or not _wave2_statechart_reconcile_meta_matches(
                    pending_lease.req,
                    state_meta,
                    persisted_worker,
                    is_terminal=is_terminal,
                )
            )
        )
        if body_mismatch and not is_revoked:
            is_revoked = True
            grant = replace(grant, revoked=True)

        with self._lock:
            if is_revoked:
                self._revoked_run_ids.add(grant.run_id)
            self._grants[grant.run_id] = grant
            self._dispatch_receipts[request_id] = SettledDispatchReceipt(
                request_id=request_id,
                outcome=oc_controller.Outcome.SUCCEEDED,
                grant=grant,
            )
            self._settle_proposal_locked(request_id)
        if body_mismatch:
            self._enforce_post_commit_revocation(grant.run_id, request_id)
        return oc_controller.Outcome.SUCCEEDED

    def _reconcile_resume_batch(
        self,
        request_id: str,
        pending: _PendingResumeBatchProposal,
    ) -> oc_controller.Outcome:
        card = pending.card
        try:
            with self._store.read_conn() as conn:
                row = conn.execute(
                    """
                    SELECT card_id, daemon_incarnation, card_digest,
                           consumed_at_us, consuming_request_id
                      FROM workflow_resume_batch_cards
                     WHERE card_id = ?
                    """,
                    (card.card_id,),
                ).fetchone()
                if not _card_row_consumed_by_request(row, card=card, request_id=request_id):
                    return self._record_definite_failure(
                        request_id,
                        error_code="RECONCILE_CARD_NOT_CONSUMED_BY_REQUEST",
                        error_message="Batch card was not consumed by this request_id",
                    )
                grants = self._load_reconciled_batch_grants(conn, card)
        except (WorkflowStoreError, sqlite3.Error, OSError):
            return oc_controller.Outcome.UNKNOWN

        with self._lock:
            for grant in grants:
                if grant.revoked:
                    self._revoked_run_ids.add(grant.run_id)
                self._grants[grant.run_id] = grant
            self._dispatch_receipts[request_id] = SettledDispatchReceipt(
                request_id=request_id,
                outcome=oc_controller.Outcome.SUCCEEDED,
            )
            self._settle_proposal_locked(request_id)
        return oc_controller.Outcome.SUCCEEDED

    def _load_reconciled_batch_grants(
        self,
        conn: sqlite3.Connection,
        card: WorkflowResumeBatchCard,
    ) -> list[WorkflowRunLeaseGrant]:
        grants: list[WorkflowRunLeaseGrant] = []
        incarnation = self.daemon_incarnation
        for entry in card.eligible_entries:
            run_row = conn.execute(
                "SELECT * FROM workflow_runs WHERE run_id = ?",
                (entry.run_id,),
            ).fetchone()
            if run_row is None:
                continue
            status = str(run_row["status"])
            is_revoked = self._is_run_revoked_in_store_or_fs(conn, entry.run_id, status)
            grants.append(
                _grant_from_sql_row(
                    run_row,
                    daemon_incarnation=incarnation,
                    revoked=is_revoked or status not in _ACTIVE_OR_PAUSED_RUN_STATUSES,
                )
            )
        return grants

    def _reconcile_unknown_kind(self, request_id: str) -> oc_controller.Outcome:
        try:
            with self._store.read_conn() as conn:
                run_row = conn.execute(
                    "SELECT run_id FROM workflow_runs WHERE lease_request_id = ?",
                    (request_id,),
                ).fetchone()
                if run_row is not None:
                    return self._reconcile_run_lease(request_id)
                card_row = conn.execute(
                    """
                    SELECT card_id FROM workflow_resume_batch_cards
                     WHERE consuming_request_id = ? AND consumed_at_us IS NOT NULL
                    """,
                    (request_id,),
                ).fetchone()
                if card_row is not None:
                    return oc_controller.Outcome.SUCCEEDED
        except (WorkflowStoreError, sqlite3.Error, OSError):
            return oc_controller.Outcome.UNKNOWN
        return self._record_definite_failure(
            request_id,
            error_code="RECONCILE_ABSENT",
            error_message="No durable record matches request_id",
        )

    def _mint_lease_common(
        self,
        txn: sqlite3.Connection,
        req: WorkflowRunLeaseRequest,
        *,
        now_us: int,
        boottime_us: int | None,
        boot_id: str | None,
        lease_request_prefix: str,
    ) -> WorkflowRunLeaseGrant:
        if not txn.in_transaction:
            raise WorkflowStoreError(
                "TRANSACTION_REQUIRED",
                "Lease minting must run inside an active SQLite transaction",
            )
        if boottime_us is None or boot_id is None:
            raise LeaseCheckUnavailableError(
                ERR_BOOTTIME_SAMPLE_REQUIRED,
                "ControllerWorkflowLeasePort requires boottime_us and boot_id when minting leases",
            )
        require_strict_int(now_us, label="now_us", min_value=0)
        require_strict_int(boottime_us, label="boottime_us", min_value=0)
        require_strict_int(req.requested_ttl_us, label="requested_ttl_us", min_value=1)
        allowed, refuse_code = self._begin_admission_slot(run_id=req.run_id)
        if not allowed:
            raise WorkflowLeaseError(
                refuse_code or ERR_DAEMON_SHUTTING_DOWN,
                "Daemon is shutting down or run revoked",
            )
        try:
            incarnation = self.daemon_incarnation
            _assert_daemon_session_active_in_tx(txn, incarnation)
            _assert_run_not_revoked_in_tx(txn, req.run_id)
            if has_revocation_tombstone(self._store.state_dir, req.run_id):
                raise WorkflowLeaseError(
                    ERR_LEASE_REVOKED_OR_MISSING,
                    f"{_MSG_TOMBSTONE_EXISTS_PREFIX}{req.run_id!r}",
                )
            gen = allocate_generations_in_tx(txn, count=1)[0]
            grant = WorkflowRunLeaseGrant(
                run_id=req.run_id,
                workflow_id=req.workflow_id,
                spec_digest=req.spec_digest,
                workflow_plan_digest=req.workflow_plan_digest,
                route_kind=req.route_kind,
                semantics_version=req.semantics_version,
                instance_name=req.instance_name,
                run_parameters_digest=req.run_parameters_digest,
                lease_request_id=f"{lease_request_prefix}_{req.run_id}_{gen}",
                grant_generation=gen,
                daemon_incarnation=incarnation,
                issued_at_us=now_us,
                expires_at_us=now_us + req.requested_ttl_us,
                owner_principal=req.owner_principal,
                owner_role=req.owner_role,
                autonomy=req.autonomy,
                effective_target_scope=req.requested_target_scope,
                allowed_orchestrator_signals=req.allowed_orchestrator_signals,
                lane_caps=req.lane_caps,
                nudge_caps_json=req.nudge_caps_json,
                decisions_caps_json=_expected_decisions_caps_json(req),
                blind_check_caps_json=canonical_json_str(
                    {"max_spend_microusd": req.max_blind_check_spend_microusd}
                ),
                revoked=False,
                boottime_expires_at_us=boottime_us + req.requested_ttl_us,
                boot_id=boot_id,
                orchestrator_wake_caps_json=req.orchestrator_wake_caps_json,
                orchestrator_target=req.orchestrator_target,
                templates_digest=req.templates_digest,
            )
            with self._lock:
                if req.run_id in self._revoked_run_ids:
                    grant = replace(grant, revoked=True)
                self._grants[req.run_id] = grant
            return grant
        finally:
            self._end_admission_slot()

    def _verify_supervision_display_confirmation(
        self,
        req: WorkflowRunLeaseRequest,
        display_confirmation: OperatorDisplayConfirmation,
    ) -> None:
        if req.semantics_version == SEMANTICS_VERSION_WAVE2_SUPERVISION:
            _, _, _, digests, summary_sha = _validate_supervision_request_fields(req)
        else:
            if req.supervision_params is None:
                raise WorkflowPolicyError("MISSING_SUPERVISION_PARAMS", "supervision_params required")
            digests, summary_sha = _validate_supervision_digests_and_summary(
                req, params=validate_supervision_run_parameters(req.supervision_params)
            )
        sup_pairs = (
            (display_confirmation.candidate_rubric_digest, digests["candidate_rubric_digest"]),
            (display_confirmation.route_pools_digest, digests["route_pools_digest"]),
            (
                display_confirmation.supervision_policy_digest,
                digests["supervision_policy_digest"],
            ),
            (display_confirmation.display_summary_sha256, summary_sha),
        )
        if any(
            actual is None or not _safe_str_equal(actual, expected)
            for actual, expected in sup_pairs
        ):
            raise WorkflowAuthError(
                _ERR_OPERATOR_RECONFIRM_REQUIRED,
                "OperatorDisplayConfirmation supervision digests/display_summary do not match request",
            )

    def _verify_operator_display_confirmation(
        self,
        actor: Principal,
        req: WorkflowRunLeaseRequest,
        display_confirmation: OperatorDisplayConfirmation,
    ) -> None:
        base_ok = (
            _safe_str_equal(display_confirmation.workflow_plan_digest, req.workflow_plan_digest)
            and _safe_str_equal(display_confirmation.spec_digest, req.spec_digest)
            and req.limits_digest is not None
            and _safe_str_equal(display_confirmation.limits_digest, req.limits_digest)
            and _safe_str_equal(display_confirmation.run_parameters_digest, req.run_parameters_digest)
            and display_confirmation.route_kind == req.route_kind
            and frozenset(display_confirmation.reachable_effects) == frozenset(req.reachable_effects)
            and _safe_str_equal(display_confirmation.confirmed_by, actor.identifier)
        )
        if not base_ok:
            raise WorkflowAuthError(
                _ERR_OPERATOR_RECONFIRM_REQUIRED,
                "OperatorDisplayConfirmation digests do not match lease request",
            )
        if req.semantics_version == SEMANTICS_VERSION_WAVE2_STATECHART:
            _, _, _, _, pools_digest, contracts_digest, summary_sha = (
                _validate_wave2_statechart_request_fields(req)
            )
            sc_pairs = (
                (display_confirmation.route_pools_digest, pools_digest),
                (display_confirmation.stage_contracts_digest, contracts_digest),
                (display_confirmation.worker_target, req.worker_target),
                (display_confirmation.task_inputs_provenance, req.task_inputs_provenance),
                (display_confirmation.display_summary_sha256, summary_sha),
            )
            if any(
                actual is None or not _safe_str_equal(actual, expected)
                for actual, expected in sc_pairs
            ):
                raise WorkflowAuthError(
                    _ERR_OPERATOR_RECONFIRM_REQUIRED,
                    "OperatorDisplayConfirmation wave2-statechart fields do not match request",
                )
        if req.semantics_version in (
            SEMANTICS_VERSION_WAVE2_SUPERVISION,
            SEMANTICS_VERSION_WAVE3_SUPERVISION,
        ):
            self._verify_supervision_display_confirmation(req, display_confirmation)

    def _assert_actor_matches_owner(
        self, actor: Principal, req: WorkflowRunLeaseRequest
    ) -> None:
        if not _safe_str_equal(actor.identifier, req.owner_principal):
            raise WorkflowAuthError(
                "ACTOR_OWNER_MISMATCH",
                "actor.identifier must equal req.owner_principal",
            )
        if req.owner_role != actor.role.value:
            raise WorkflowAuthError(
                "OWNER_ROLE_MISMATCH",
                f"req.owner_role must equal actor role {actor.role.value!r}",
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
            raise WorkflowAuthError(_ERR_UNSUPPORTED_ROLE, "mint_operator_lease requires OPERATOR")
        if actor.channel != "local_cli_attended":
            raise WorkflowAuthError(
                _ERR_UNSUPPORTED_CHANNEL,
                "mint_operator_lease requires local_cli_attended channel",
            )
        self._assert_actor_matches_owner(actor, req)
        if req.semantics_version not in (
            SEMANTICS_VERSION_WAVE1,
            SEMANTICS_VERSION_WAVE2_SUPERVISION,
            SEMANTICS_VERSION_WAVE2_STATECHART,
            SEMANTICS_VERSION_WAVE3_SUPERVISION,
        ):
            raise _unsupported_semantics_error(req.semantics_version)
        self._verify_operator_display_confirmation(actor, req, display_confirmation)
        return self._mint_lease_common(
            txn,
            req,
            now_us=now_us,
            boottime_us=boottime_us,
            boot_id=boot_id,
            lease_request_prefix="cli_lease",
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
            raise WorkflowAuthError(
                _ERR_UNSUPPORTED_ROLE, "mint_auto_observer_lease requires OPERATOR or ORCHESTRATOR"
            )
        self._assert_actor_matches_owner(actor, req)
        if req.autonomy != "observe_only":
            raise WorkflowPolicyError(
                "OBSERVE_ONLY_REQUIRED", "Auto-observer lease requires autonomy='observe_only'"
            )
        if req.semantics_version == SEMANTICS_VERSION_WAVE2_SUPERVISION:
            if (
                req.is_metered
                or req.route_kind != "synthetic"
                or req.excerpt_disclosure_mode != "none"
                or req.auto_resume_metered_observe_only
                or req.max_decisions_spend_microusd != 0
                or req.max_blind_check_spend_microusd != 0
                or not set(req.reachable_effects).issubset(OBSERVE_ONLY_OFFLINE_ALLOWED_EFFECTS)
            ):
                raise WorkflowPolicyError(
                    "OBSERVE_ONLY_MUTATING_EFFECT",
                    "Supervision auto-observer lease requires $0 offline synthetic observe_only plan with mode='none'",
                )
            _validate_supervision_request_fields(req)
        elif req.semantics_version == SEMANTICS_VERSION_WAVE1:
            disallowed = set(req.reachable_effects) - set(OBSERVE_ONLY_ALLOWED_EFFECTS)
            if disallowed:
                raise WorkflowPolicyError(
                    "OBSERVE_ONLY_MUTATING_EFFECT",
                    f"Disallowed effects for auto-observer lease: {sorted(disallowed)}",
                )
        else:
            raise _unsupported_semantics_error(req.semantics_version)
        return self._mint_lease_common(
            txn,
            req,
            now_us=now_us,
            boottime_us=boottime_us,
            boot_id=boot_id,
            lease_request_prefix="obs_lease",
        )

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
        require_strict_int(grant_generation, label="grant_generation", min_value=1)
        require_strict_int(now_us, label="now_us", min_value=0)
        with self._lock:
            if self._shutdown_state != "running":
                raise WorkflowLeaseError(ERR_DAEMON_SHUTTING_DOWN, _MSG_DAEMON_SHUTTING_DOWN)
            grant = self._grants.get(run_id)
            revoked_set = run_id in self._revoked_run_ids
            live_incarnation = self._daemon_incarnation

        if grant is None or grant.revoked or revoked_set:
            raise WorkflowLeaseError(
                ERR_LEASE_REVOKED_OR_MISSING, f"Lease revoked or missing for run {run_id!r}"
            )
        if (
            boottime_us is None
            or boot_id is None
            or grant.boottime_expires_at_us is None
            or grant.boot_id is None
        ):
            raise LeaseCheckUnavailableError(
                ERR_BOOTTIME_SAMPLE_REQUIRED,
                f"Dual-clock boottime_us and boot_id are required to verify lease for {run_id!r}",
            )
        require_strict_int(boottime_us, label="boottime_us", min_value=0)
        if not _safe_str_equal(grant.daemon_incarnation, live_incarnation):
            raise WorkflowLeaseError(
                ERR_LEASE_DAEMON_INCARNATION_MISMATCH,
                f"Lease daemon_incarnation mismatch for {run_id!r}",
            )
        if grant.grant_generation != grant_generation:
            raise WorkflowLeaseError(
                ERR_LEASE_GENERATION_MISMATCH,
                f"Lease grant_generation mismatch for {run_id!r}",
            )
        if (
            now_us >= grant.expires_at_us
            or boottime_us >= grant.boottime_expires_at_us
            or not _safe_str_equal(grant.boot_id, boot_id)
        ):
            raise WorkflowLeaseError(ERR_LEASE_EXPIRED, f"Lease expired for run {run_id!r}")
        _verify_grant_pins(
            grant,
            expected_plan_digest=expected_plan_digest,
            expected_spec_digest=expected_spec_digest,
            expected_route_kind=expected_route_kind,
            expected_semantics_version=expected_semantics_version,
            expected_instance_name=expected_instance_name,
            expected_run_parameters_digest=expected_run_parameters_digest,
        )
        return grant

    def _authorize_revocation_locked(
        self,
        actor: Principal,
        run_id: str,
    ) -> None:
        grant = self._grants.get(run_id)
        pending = self._pending_by_run_id.get(run_id)
        if grant is None and pending is None:
            raise WorkflowLeaseError(ERR_LEASE_NOT_FOUND, f"No lease or proposal for {run_id!r}")
        if actor.role == Role.OPERATOR:
            return
        if actor.role != Role.ORCHESTRATOR:
            raise WorkflowAuthError(_ERR_UNSUPPORTED_ROLE, "Only OPERATOR or ORCHESTRATOR may revoke")
        owner_role = grant.owner_role if grant is not None else pending.req.owner_role
        owner_principal = (
            grant.owner_principal if grant is not None else pending.req.owner_principal
        )
        if owner_role != "orchestrator" or not _safe_str_equal(owner_principal, actor.identifier):
            raise WorkflowAuthError(
                "FORBIDDEN_NOT_OWNER",
                f"Orchestrator {actor.identifier!r} does not own run {run_id!r}",
            )

    def _best_effort_mark_degraded(self, reason: str) -> bool:
        if self._on_degraded_marker_write is not None:
            ok, _ = _run_bounded_io(
                lambda: self._on_degraded_marker_write(reason),
                deadline_ms=DEFAULT_DEGRADED_MARKER_DEADLINE_MS,
            )
            return ok
        ok, _ = _run_bounded_io(
            lambda: mark_store_degraded_best_effort(self._store.state_dir, reason=reason),
            deadline_ms=DEFAULT_DEGRADED_MARKER_DEADLINE_MS,
        )
        return ok

    def _persist_tombstone_bounded(
        self,
        *,
        run_id: str,
        revoked_by: str,
        reason: str,
        revoked_at_us: int,
    ) -> tuple[bool, BaseException | None]:
        def _do_write() -> None:
            if self._on_tombstone_write is not None:
                self._on_tombstone_write(run_id, revoked_by, reason, revoked_at_us)
                return
            write_revocation_tombstone(
                self._store.state_dir,
                run_id=run_id,
                revoked_by=revoked_by,
                reason=reason,
                revoked_at_us=revoked_at_us,
            )

        return _run_bounded_io(_do_write, deadline_ms=self._revocation_persist_deadline_ms)

    def _latch_unproved_revocation_and_raise(
        self,
        *,
        run_id: str,
        reason: str,
        err: BaseException | None,
    ) -> None:
        with self._lock:
            self._revoked_run_ids.add(run_id)
            cur = self._grants.get(run_id)
            if cur is not None:
                self._grants[run_id] = replace(cur, revoked=True)
            self._unproved_revocation_latched = True
        self._best_effort_mark_degraded(f"revocation_unproved:{run_id}:{reason}")
        raise WorkflowDegradedError(
            ERR_REVOCATION_DURABILITY_UNPROVED,
            f"Revocation tombstone durability unproved for {run_id!r}: {err}",
        )

    def _read_revocation_wall_us(self, *, run_id: str | None, reason: str) -> int:
        try:
            return self._clock.wall_us()
        except Exception as exc:
            if run_id is not None:
                self._latch_unproved_revocation_and_raise(run_id=run_id, reason=reason, err=exc)
            raise

    def revoke_lease(
        self,
        actor: Principal,
        run_id: str,
        reason: str,
    ) -> WorkflowLeaseRevocation:
        validate_opaque_id(run_id, label="run_id")
        if actor.role == Role.OPERATOR:
            validate_controller_principal_id(actor.identifier, label=_LABEL_ACTOR_IDENTIFIER)
        else:
            validate_opaque_id(actor.identifier, label="actor.identifier")
        _validate_revocation_reason(reason, actor_identifier=actor.identifier, run_id=run_id)

        with self._lock:
            if self._shutdown_state != "running":
                raise WorkflowLeaseError(ERR_DAEMON_SHUTTING_DOWN, _MSG_DAEMON_SHUTTING_DOWN)
            self._authorize_revocation_locked(actor, run_id)
            self._in_flight_revocations += 1

        try:
            self.notify_run_revoked_local_first(run_id, reason)
            revoked_at_us = self._read_revocation_wall_us(run_id=run_id, reason=reason)
            ok, err = self._persist_tombstone_bounded(
                run_id=run_id,
                revoked_by=actor.identifier,
                reason=reason,
                revoked_at_us=revoked_at_us,
            )
            if not ok:
                self._latch_unproved_revocation_and_raise(run_id=run_id, reason=reason, err=err)

            with self._lock:
                self._revoked_run_ids.add(run_id)
                current_grant = self._grants.get(run_id)
                gen = current_grant.grant_generation if current_grant is not None else 0
                if current_grant is not None:
                    self._grants[run_id] = replace(current_grant, revoked=True)
                record = WorkflowLeaseRevocation(
                    run_id=run_id,
                    grant_generation=gen,
                    revoked_by=actor.identifier,
                    reason=reason,
                    revoked_at_us=revoked_at_us,
                )
                self._revocations.append(record)
        finally:
            with self._lock:
                self._in_flight_revocations -= 1
                self._quiesce_cv.notify_all()

        _best_effort_sqlite_revocation_sync(
            self._store.db_path,
            run_id=run_id,
            revoked_by=actor.identifier,
            reason=reason,
            revoked_at_us=revoked_at_us,
        )
        return record

    def _persist_and_fence_pending_run(
        self,
        *,
        actor: Principal,
        run_id: str,
        reason: str,
        revoked_at_us: int,
    ) -> None:
        ok, err = self._persist_tombstone_bounded(
            run_id=run_id,
            revoked_by=actor.identifier,
            reason=reason,
            revoked_at_us=revoked_at_us,
        )
        if not ok:
            self._latch_unproved_revocation_and_raise(run_id=run_id, reason=reason, err=err)
        with self._lock:
            self._revoked_run_ids.add(run_id)
            cur = self._grants.get(run_id)
            if cur is not None:
                self._grants[run_id] = replace(cur, revoked=True)
            self._revocations.append(
                WorkflowLeaseRevocation(
                    run_id=run_id,
                    grant_generation=cur.grant_generation if cur is not None else 0,
                    revoked_by=actor.identifier,
                    reason=reason,
                    revoked_at_us=revoked_at_us,
                )
            )

    def revoke_pending_proposal(
        self,
        actor: Principal,
        request_id: str,
        *,
        reason: str,
    ) -> oc_controller.Status:
        _validate_revocation_reason(reason, actor_identifier=actor.identifier)
        ctrl_operator = _translate_operator_principal(actor)

        with self._lock:
            if self._shutdown_state != "running":
                raise WorkflowLeaseError(ERR_DAEMON_SHUTTING_DOWN, _MSG_DAEMON_SHUTTING_DOWN)

        # Enforce Controller operator ownership and request existence BEFORE any tombstone or memory mutation.
        self._controller.view(ctrl_operator, request_id)

        with self._lock:
            if self._shutdown_state != "running":
                raise WorkflowLeaseError(ERR_DAEMON_SHUTTING_DOWN, _MSG_DAEMON_SHUTTING_DOWN)
            pending_lease = self._pending_by_req_id.get(request_id)
            run_id = pending_lease.req.run_id if pending_lease is not None else None
            self._in_flight_revocations += 1

        try:
            if run_id is not None:
                self.notify_run_revoked_local_first(run_id, reason)
            revoked_at_us = self._read_revocation_wall_us(run_id=run_id, reason=reason)
            if run_id is not None:
                self._persist_and_fence_pending_run(
                    actor=actor,
                    run_id=run_id,
                    reason=reason,
                    revoked_at_us=revoked_at_us,
                )
            status = self._controller.revoke(ctrl_operator, request_id)
            self.settle_proposal(request_id)
            return status
        finally:
            with self._lock:
                self._in_flight_revocations -= 1
                self._quiesce_cv.notify_all()

    def release_run_lease_in_tx(
        self,
        txn: sqlite3.Connection,
        *,
        run_id: str,
        grant_generation: int,
        reason: str,
        now_us: int,
    ) -> None:
        del txn
        require_strict_int(grant_generation, label="grant_generation", min_value=1)
        require_strict_int(now_us, label="now_us", min_value=0)
        with self._lock:
            existing = self._grants.get(run_id)
            if existing is not None and existing.grant_generation == grant_generation:
                self._grants[run_id] = replace(existing, revoked=True)
                self._revocations.append(
                    WorkflowLeaseRevocation(
                        run_id=run_id,
                        grant_generation=grant_generation,
                        revoked_by="host:terminal_release",
                        reason=reason,
                        revoked_at_us=now_us,
                    )
                )

    def register_supervision_revocation_hook(
        self,
        run_id: str,
        hook: Callable[..., None],
        *,
        accepts_conn: bool = False,
    ) -> None:
        """Register a local-first supervision revocation hook invoked before DB/controller revoke."""
        validate_opaque_id(run_id, label="run_id")
        with self._lock:
            self._supervision_revocation_hooks[run_id] = (hook, accepts_conn)

    def notify_run_revoked_local_first(
        self, run_id: str, reason: str, *, conn: sqlite3.Connection | None = None
    ) -> str | None:
        """Invoke any registered local-first supervision hook without ever aborting revocation."""
        with self._lock:
            entry = self._supervision_revocation_hooks.get(run_id)
        if entry is None:
            return None
        hook, accepts_conn = entry
        try:
            if conn is not None and accepts_conn:
                hook(run_id, reason, conn)
            else:
                hook(run_id, reason)
        except Exception as exc:
            return f"revocation_hook_failed:{type(exc).__name__}"
        return None

    def has_active_human_input_lease(
        self,
        sandbox_addr: str,
        incarnation_id: str = "",
    ) -> bool:
        return self.check_human_input_lease(sandbox_addr, incarnation_id).state != "inactive"

    def record_human_input_lease_release(
        self,
        sandbox_addr: str,
        incarnation_id: str,
        *,
        released_boot_us: int,
        boot_id: str,
    ) -> None:
        target_key = f"{sandbox_addr}@{incarnation_id}" if incarnation_id else sandbox_addr
        now_wall_us = self._clock.wall_us()
        with self._lock:
            self._human_lease_releases[(sandbox_addr, incarnation_id)] = (
                released_boot_us,
                boot_id,
            )
        with self._store.write_tx() as conn:
            conn.execute(
                """
                INSERT INTO supervision_human_lease_releases (
                    target_addr, boot_id, released_boot_us, released_wall_us
                ) VALUES (?, ?, ?, ?)
                ON CONFLICT(target_addr, boot_id) DO UPDATE SET
                    released_boot_us = excluded.released_boot_us,
                    released_wall_us = excluded.released_wall_us
                """,
                (target_key, boot_id, released_boot_us, now_wall_us),
            )

    def _load_persisted_human_lease_release(
        self, sandbox_addr: str, incarnation_id: str
    ) -> tuple[int, str] | None:
        target_key = f"{sandbox_addr}@{incarnation_id}" if incarnation_id else sandbox_addr
        cur_boot_id = self._clock.boot_id()
        with self._store.read_conn() as conn:
            row = conn.execute(
                """
                SELECT released_boot_us, boot_id
                  FROM supervision_human_lease_releases
                 WHERE target_addr = ? AND boot_id = ?
                """,
                (target_key, cur_boot_id),
            ).fetchone()
        if row is None:
            return None
        return int(row["released_boot_us"]), str(row["boot_id"])

    def check_human_input_lease(
        self,
        sandbox_addr: str,
        incarnation_id: str = "",
    ) -> HumanLeaseCheckResult:
        """Three-state human InputLease check (never collapsing unavailable into active)."""
        if self._human_input_lease_checker is None:
            return HumanLeaseCheckResult(
                state="unavailable", reason="human_input_lease_checker_not_configured"
            )
        try:
            raw = (
                self._human_input_lease_checker(sandbox_addr, incarnation_id)
                if self._human_lease_checker_takes_incarnation
                else self._human_input_lease_checker(sandbox_addr)
            )
        except Exception:
            return HumanLeaseCheckResult(
                state="unavailable", reason="human_input_lease_checker_error"
            )
        if isinstance(raw, HumanLeaseCheckResult):
            return raw
        if bool(raw):
            return HumanLeaseCheckResult(state="active")
        with self._lock:
            rel = self._human_lease_releases.get((sandbox_addr, incarnation_id))
        if rel is None:
            rel = self._load_persisted_human_lease_release(sandbox_addr, incarnation_id)
        if rel is not None:
            return HumanLeaseCheckResult(
                state="inactive",
                last_released_boot_us=rel[0],
                last_released_boot_id=rel[1],
            )
        return HumanLeaseCheckResult(state="inactive")

    def propose_calibration_replay_grant(
        self,
        requester: Principal,
        body: dict[str, Any],
        *,
        ttl_ms: int,
    ) -> oc_controller.Status:
        """Propose a Tier-A calibration_replay_grant in oc_controller bound to requester."""
        ctrl_req = oc_controller.Principal(
            oc_controller.Role(requester.role.value), requester.identifier
        )
        status = self._controller.propose_typed(
            self._proposer_job,
            self._proposal_template,
            kind=oc_controller.TYPED_KIND_CALIBRATION_REPLAY_GRANT,
            body=body,
            ttl_ms=ttl_ms,
            requester=ctrl_req,
        )
        with self._lock:
            self._dispatch_contexts[status.request_id] = _DispatchContext(
                kind=oc_controller.TYPED_KIND_CALIBRATION_REPLAY_GRANT,
            )
        return status

    def approve_calibration_replay_grant(
        self,
        operator: Principal,
        *,
        request_id: str,
        revision: int,
        digest: str,
    ) -> oc_controller.Status:
        """Operator-only Tier-A approval that verifies and durably mints the calibration_replay_grant."""
        if operator.role != Role.OPERATOR:
            raise WorkflowAuthError(_ERR_UNSUPPORTED_ROLE, "Replay grant approval requires OPERATOR")
        ctrl_op = oc_controller.Principal(oc_controller.Role.OPERATOR, operator.identifier)
        status = self._controller.decide(
            ctrl_op,
            request_id,
            revision,
            digest,
            oc_controller.Decision.APPROVE,
        )
        if status.state is oc_controller.State.APPROVED:
            self._mint_approved_calibration_replay_grant(
                ctrl_op, request_id=request_id, expected_digest=digest
            )
        return status

    def _mint_approved_calibration_replay_grant(
        self,
        ctrl_op: oc_controller.Principal,
        *,
        request_id: str,
        expected_digest: str,
    ) -> None:
        from oc_workflow.calibration import persist_approved_calibration_replay_grant

        view = self._controller.view(ctrl_op, request_id)
        if (
            not isinstance(view.payload, oc_controller.TypedPayload)
            or view.payload.kind != oc_controller.TYPED_KIND_CALIBRATION_REPLAY_GRANT
            or view.digest != expected_digest
            or view.body is None
        ):
            raise WorkflowPolicyError(
                "REPLAY_GRANT_MINT_MISMATCH",
                "Approved controller request does not match calibration_replay_grant digest",
            )
        now_wall_us = self._clock.wall_us()
        now_boot_us = self._clock.boottime_us()
        clamped_exp_ms = int(view.payload.expires_at_ms)
        remaining_ms = min(
            oc_controller._MAX_REPLAY_TTL_MS,
            max(0, clamped_exp_ms - (now_wall_us // 1000)),
        )
        ctrl_boot_exp_us = self._controller.boottime_deadline_ms(ctrl_op, request_id) * 1000
        boottime_exp_us = min(ctrl_boot_exp_us, now_boot_us + remaining_ms * 1000)
        approved_body = dict(view.body)
        approved_body["expires_at_ms"] = clamped_exp_ms
        with self._store.write_tx() as conn:
            gen = allocate_generations_in_tx(conn, 1)[0]
        persist_approved_calibration_replay_grant(
            store=self._store,
            body=approved_body,
            controller_request_id=request_id,
            grant_generation=gen,
            daemon_incarnation=self.daemon_incarnation,
            expires_at_boot_us=boottime_exp_us,
            now_wall_us=now_wall_us,
        )

    def consume_calibration_replay_grant(self, request_id: str) -> oc_controller.Status:
        """Single-use controller-side consumption of an approved calibration_replay_grant."""
        return self._controller.invoke(self._proposer_job, request_id)

    def revoke_calibration_replay_grant(
        self,
        operator: Principal,
        *,
        request_id: str,
    ) -> oc_controller.Status:
        """Operator revocation of a pending or approved calibration_replay_grant (controller + SQLite)."""
        if operator.role != Role.OPERATOR:
            raise WorkflowAuthError(_ERR_UNSUPPORTED_ROLE, "Replay grant revocation requires OPERATOR")
        status = self._controller.revoke(
            oc_controller.Principal(oc_controller.Role.OPERATOR, operator.identifier),
            request_id,
        )
        with self._store.write_tx() as conn:
            conn.execute(
                """
                UPDATE calibration_replay_grants
                   SET status = 'revoked'
                 WHERE controller_request_id = ?
                   AND status IN ('active', 'executing')
                """,
                (request_id,),
            )
        return status

    def _enter_shutdown_draining_or_wait(self, *, drain_timeout_ms: int) -> bool | None:
        """Transition running->draining->committing, or wait if secondary caller.

        Returns:
            True/False if shutdown already settled/aborted, or None to proceed to Step 4 commit.
        """
        with self._lock:
            if self._shutdown_state in _SHUTDOWN_TERMINAL_STATES:
                return self._shutdown_state == "committed"
            if self._shutdown_state in _SHUTDOWN_IN_PROGRESS_STATES:
                while self._shutdown_state not in _SHUTDOWN_TERMINAL_STATES:
                    self._quiesce_cv.wait()
                return self._shutdown_state == "committed"

            self._shutdown_state = "draining"
            deadline_ns = _boottime_now_ns() + drain_timeout_ms * 1_000_000
            while self._in_flight_admissions > 0 or self._in_flight_revocations > 0:
                remaining_ns = deadline_ns - _boottime_now_ns()
                if remaining_ns <= 0:
                    break
                self._quiesce_cv.wait(timeout=remaining_ns / 1_000_000_000.0)

            if (
                self._unproved_revocation_latched
                or self._in_flight_admissions > 0
                or self._in_flight_revocations > 0
            ):
                self._shutdown_state = "aborted"
                self._quiesce_cv.notify_all()
                return False

            self._shutdown_state = "committing"
            return None

    def shutdown_cleanly(
        self,
        *,
        drain_timeout_ms: int = DEFAULT_SHUTDOWN_DRAIN_TIMEOUT_MS,
    ) -> bool:
        """Quiesce admissions/revocations, flush tombstones, and mark clean_shutdown in SQLite."""
        require_strict_int(drain_timeout_ms, label="drain_timeout_ms", min_value=0)
        settled = self._enter_shutdown_draining_or_wait(drain_timeout_ms=drain_timeout_ms)
        if settled is not None:
            return settled

        try:
            if self._on_shutdown_committing is not None:
                self._on_shutdown_committing()
            if degraded_marker_present_or_unsafe(self._store.state_dir, _DEGRADED_MARKER):
                raise WorkflowDegradedError(
                    "STORE_DEGRADED_HALT",
                    "Cannot mark clean_shutdown while .coord_degraded marker is present or unsafe",
                )
            tombstones = scan_revocation_tombstones(self._store.state_dir)
            incarnation = self.daemon_incarnation
            with self._store.write_tx() as conn:
                if self._on_shutdown_in_tx is not None:
                    self._on_shutdown_in_tx(conn)
                now_us = self._clock.wall_us()
                _flush_tombstones_in_tx(conn, tombstones, now_us=now_us)
                cur = conn.execute(
                    """
                    UPDATE workflow_daemon_sessions
                       SET status = 'clean_shutdown',
                           shutdown_at_us = ?
                     WHERE daemon_incarnation = ?
                       AND status = 'active'
                    """,
                    (now_us, incarnation),
                )
                if cur.rowcount != 1:
                    raise WorkflowStoreError(
                        "DAEMON_SESSION_NOT_ACTIVE",
                        f"Expected active workflow_daemon_sessions row for {incarnation[:12]}...",
                    )
        except Exception:
            with self._lock:
                self._shutdown_state = "aborted"
                self._quiesce_cv.notify_all()
            return False
        except BaseException:
            with self._lock:
                self._shutdown_state = "aborted"
                self._quiesce_cv.notify_all()
            raise

        with self._lock:
            self._shutdown_state = "committed"
            self._quiesce_cv.notify_all()

        filenames = [name for name, _ in tombstones]
        if filenames:
            try:
                if self._on_tombstone_unlink is not None:
                    self._on_tombstone_unlink(filenames)
                else:
                    unlink_revocation_tombstones(self._store.state_dir, filenames)
            except (WorkflowStoreError, OSError):
                pass
        return True


def _is_identical_start_proposal(
    existing: _PendingLeaseProposal,
    actor: Principal,
    req: WorkflowRunLeaseRequest,
) -> bool:
    return (
        _safe_str_equal(existing.actor.identifier, actor.identifier)
        and existing.actor.role == actor.role
        and existing.req.run_id == req.run_id
        and existing.req.workflow_id == req.workflow_id
        and _safe_str_equal(existing.req.spec_digest, req.spec_digest)
        and _safe_str_equal(existing.req.workflow_plan_digest, req.workflow_plan_digest)
        and _safe_str_equal(existing.req.run_parameters_digest, req.run_parameters_digest)
        and _safe_str_equal(existing.req.display_summary, req.display_summary)
    )


def _card_row_consumed_by_request(
    row: Mapping[str, Any] | None,
    *,
    card: WorkflowResumeBatchCard,
    request_id: str,
) -> bool:
    if row is None:
        return False
    if row["consumed_at_us"] is None or row["consuming_request_id"] is None:
        return False
    return (
        _safe_str_equal(str(row["daemon_incarnation"]), card.daemon_incarnation)
        and _safe_str_equal(str(row["card_digest"]), card.card_digest)
        and _safe_str_equal(str(row["consuming_request_id"]), request_id)
    )


def _verify_grant_pins(
    grant: WorkflowRunLeaseGrant,
    *,
    expected_plan_digest: str,
    expected_spec_digest: str,
    expected_route_kind: str,
    expected_semantics_version: str,
    expected_instance_name: str,
    expected_run_parameters_digest: str,
) -> None:
    if not (
        _safe_str_equal(grant.workflow_plan_digest, expected_plan_digest)
        and _safe_str_equal(grant.spec_digest, expected_spec_digest)
        and _safe_str_equal(grant.run_parameters_digest, expected_run_parameters_digest)
    ):
        raise WorkflowLeaseError(
            ERR_LEASE_DIGEST_MISMATCH,
            f"Lease digest pins mismatch for run {grant.run_id!r}",
        )
    if (
        grant.route_kind != expected_route_kind
        or grant.semantics_version != expected_semantics_version
        or grant.instance_name != expected_instance_name
    ):
        raise WorkflowLeaseError(
            ERR_LEASE_SCOPE_MISMATCH,
            f"Lease route/semantics/instance mismatch for run {grant.run_id!r}",
        )
