"""Typed exception hierarchy and canonical error codes for the Wave 1 workflow kernel."""


class WorkflowError(Exception):
    """Base error carrying a closed machine-readable error code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        message = f"{code}: {detail}" if detail else code
        super().__init__(message)


class WorkflowSchemaError(WorkflowError):
    """Raised when a workflow spec, parameter payload, or lock artifact fails schema checks."""


class WorkflowPolicyError(WorkflowError):
    """Raised when a Wave 1 policy or authority rule rejects an action fail-closed."""


class WorkflowAuthError(WorkflowError):
    """Raised when caller role, principal, session, or display confirmation fails checks."""


class WorkflowLeaseError(WorkflowError):
    """Raised when a Tier-A WorkflowRunLease is missing, expired, revoked, or mismatched."""


class WorkflowStoreError(WorkflowError):
    """Raised when the host SQLite store or staging directory violates integrity invariants."""


class WorkflowPostCommitError(WorkflowError):
    """Raised when a post-commit side effect fails after the SQLite transaction committed."""


class WorkflowStaleError(WorkflowError):
    """Raised when an incarnation, generation, state version, or digest is stale."""


class WorkflowDegradedError(WorkflowPolicyError):
    """Raised when the degraded-store predicate halts admission, dispatch, or resolution."""


class LeaseCheckUnavailableError(WorkflowLeaseError):
    """Raised fail-closed when local human InputLease state cannot be read."""


class WorkspaceProbeError(WorkflowError):
    """Raised when WorkspaceProbe fencing, clean-git verification, or spool publish fails closed."""


class MaterializationError(WorkflowStoreError):
    """Raised when built-in workflow/skill asset loading or step input staging fails closed."""


class InboxError(WorkflowError):
    """Base error for Tier-B Human Inbox posting, paging, and display-bound resolution."""


class GatePostError(InboxError):
    """Raised when post_gate refuses a gate posting fail-closed before mutating SQLite."""


class InboxResolveError(InboxError):
    """Raised when inbox_resolve rejects a resolution attempt with a closed reason code."""


# Wave 1 closed compile-time / admission error codes
ERR_WAVE1_USER_WORKFLOW_UNSUPPORTED = "WAVE1_USER_WORKFLOW_UNSUPPORTED"
ERR_WAVE1_MODE_UNSUPPORTED = "WAVE1_MODE_UNSUPPORTED"
ERR_WAVE1_SUPERVISION_UNSUPPORTED = "WAVE1_SUPERVISION_UNSUPPORTED"
ERR_WAVE1_N2_LIMIT_FORBIDDEN = "WAVE1_N2_LIMIT_FORBIDDEN"
ERR_WAVE1_CONSTRUCT_UNSUPPORTED = "WAVE1_CONSTRUCT_UNSUPPORTED"
ERR_WAVE1_SURFACE_UNSUPPORTED = "WAVE1_SURFACE_UNSUPPORTED"
ERR_WAVE1_STATE_SHAPE_UNSUPPORTED = "WAVE1_STATE_SHAPE_UNSUPPORTED"
ERR_WAVE1_PREDICATE_FORBIDDEN = "WAVE1_PREDICATE_FORBIDDEN"
ERR_WAVE1_LIVE_ROUTE_FORBIDDEN = "WAVE1_LIVE_ROUTE_FORBIDDEN"
ERR_GATE_MISSING_NON_APPROVING_ACTION = "GATE_MISSING_NON_APPROVING_ACTION"
ERR_MAX_ACTIVE_RUNS_EXCEEDED = "MAX_ACTIVE_RUNS_EXCEEDED"
ERR_STAGING_INCOMPLETE_ON_CRASH = "STAGING_INCOMPLETE_ON_CRASH"
ERR_PLAN_DIGEST_MISMATCH = "PLAN_DIGEST_MISMATCH"
ERR_SNAPSHOT_INTEGRITY_FAILED = "SNAPSHOT_INTEGRITY_FAILED"

# Restart, batch resume, authority & fencing error codes
ERR_STORE_DEGRADED_HALT = "STORE_DEGRADED_HALT"
ERR_DEGRADED_HALT_RECOVERY_REQUIRED = "DEGRADED_HALT_RECOVERY_REQUIRED"
ERR_DAEMON_INCARNATION_MISMATCH = "DAEMON_INCARNATION_MISMATCH"
ERR_CARD_NOT_FOUND_OR_PRIOR_INCARNATION = "CARD_NOT_FOUND_OR_PRIOR_INCARNATION"
ERR_BATCH_CARD_ALREADY_CONSUMED = "BATCH_CARD_ALREADY_CONSUMED"
ERR_BATCH_CARD_EXPIRED = "BATCH_CARD_EXPIRED"
ERR_CARD_SELECTION_MISMATCH = "CARD_SELECTION_MISMATCH"
ERR_STATE_VERSION_CHANGED_AFTER_DISPLAY = "STATE_VERSION_CHANGED_AFTER_DISPLAY"
ERR_PLAN_DIGEST_CHANGED_AFTER_DISPLAY = "PLAN_DIGEST_CHANGED_AFTER_DISPLAY"
ERR_LEASE_EXPIRED_REVOKE_REQUIRED = "LEASE_EXPIRED_REVOKE_REQUIRED"
ERR_STALE_GRANT_GENERATION_OR_LEASE = "STALE_GRANT_GENERATION_OR_LEASE"
ERR_STALE_SUPERVISOR_EPOCH = "STALE_SUPERVISOR_EPOCH"
ERR_OPERATOR_RECONFIRM_REQUIRED = "OPERATOR_RECONFIRM_REQUIRED"
ERR_RECONCILE_REQUIRED = "RECONCILE_REQUIRED"
ERR_UNSUPPORTED_ROLE = "UNSUPPORTED_ROLE"
ERR_RUN_PAUSED = "RUN_PAUSED"
ERR_AWAKEABLE_EXPIRED = "AWAKEABLE_EXPIRED"
ERR_MAX_BATCH_CARD_RUNS_EXCEEDED = "MAX_BATCH_CARD_RUNS_EXCEEDED"
ERR_OBSERVE_ONLY_EFFECT_FORBIDDEN = "OBSERVE_ONLY_EFFECT_FORBIDDEN"
ERR_HUMAN_INPUT_LEASE_ACTIVE = "HUMAN_INPUT_LEASE_ACTIVE"

# Wave 1B pipeline, WorkspaceProbe, and Human Inbox closed error codes
ERR_SYNTHETIC_TO_LIVE_SUBSTITUTION_DENIED = "SYNTHETIC_TO_LIVE_SUBSTITUTION_DENIED"
ERR_EMPTY_DIFF_NO_CHANGES = "EMPTY_DIFF_NO_CHANGES"
ERR_PROBE_DIFF_TOO_LARGE = "PROBE_DIFF_TOO_LARGE"
ERR_LANE_PROBE_FENCE_UNPROVABLE = "LANE_PROBE_FENCE_UNPROVABLE"
ERR_LANE_UNMANAGED_RESTART_POLICY = "LANE_UNMANAGED_RESTART_POLICY"
ERR_LANE_OWNERSHIP_MISMATCH = "LANE_OWNERSHIP_MISMATCH"
ERR_LANE_WORKTREE_BIND_MISMATCH = "LANE_WORKTREE_BIND_MISMATCH"
ERR_LANE_CONTAINER_STILL_ALIVE = "LANE_CONTAINER_STILL_ALIVE"
ERR_LANE_CONTAINER_CGROUP_NOT_QUIESCED = "LANE_CONTAINER_CGROUP_NOT_QUIESCED"
ERR_WORKTREE_PROBE_IN_PROGRESS = "WORKTREE_PROBE_IN_PROGRESS"
ERR_WORKTREE_REPLACEMENT_WRITER_DETECTED = "WORKTREE_REPLACEMENT_WRITER_DETECTED"
ERR_PROBE_LIFECYCLE_FENCE_BROKEN = "PROBE_LIFECYCLE_FENCE_BROKEN"
ERR_CONTENT_TOO_LARGE_NO_APPROVE = "CONTENT_TOO_LARGE_NO_APPROVE"
ERR_CONTENT_TOO_LARGE_NO_ACTIONS = "CONTENT_TOO_LARGE_NO_ACTIONS"
ERR_EVIDENCE_NOT_VIEWED = "EVIDENCE_NOT_VIEWED"
ERR_TARGET_CHANGED = "TARGET_CHANGED"
ERR_STALE_ITEM_REVISION = "STALE_ITEM_REVISION"
ERR_STEP_SUPERSEDED = "STEP_SUPERSEDED"

# Wave 2A observe-only supervision closed error codes
ERR_SCHEMA_DEPRECATED_KEY = "SCHEMA_DEPRECATED_KEY"
ERR_EXCERPT_DISCLOSURE_FORBIDDEN = "EXCERPT_DISCLOSURE_FORBIDDEN"
ERR_WAVE2B_CONTROLLER_REQUIRED = "WAVE2B_CONTROLLER_REQUIRED"
ERR_SUPERVISION_DISPATCH_RECONCILE = "SUPERVISION_DISPATCH_RECONCILE"
ERR_ROUTE_POOL_INVALID = "ROUTE_POOL_INVALID"
ERR_CHOICE_CLASS_INVALID = "CHOICE_CLASS_INVALID"
ERR_METERED_AUTO_ADMIT_FORBIDDEN = "METERED_AUTO_ADMIT_FORBIDDEN"
ERR_CANARY_POLICY_MISMATCH = "CANARY_POLICY_MISMATCH"
ERR_UNAUTHORIZED = "UNAUTHORIZED"
ERR_INVALID_ACTION_FOR_REVISION = "INVALID_ACTION_FOR_REVISION"
ERR_CARD_SUPERSEDED = "CARD_SUPERSEDED"
ERR_INTERNAL = "INTERNAL"
