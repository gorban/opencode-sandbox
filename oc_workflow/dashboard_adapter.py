"""Typed oc.dashboard@1 wire adapter over oc_workflow Wave 1C services."""

from collections.abc import Callable, Mapping
import sqlite3
from typing import Any

from oc_workflow.canonical import (
    INSTANCE_NAME_RE,
    MAX_TASK_BRIEF_BYTES,
    MAX_TASK_TITLE_BYTES,
    REPO_ID_RE,
    WAVE1_RUN_PARAMETER_KEYS,
    check_no_control_or_bidi,
    domain_sha256,
    is_contract_blank,
    validate_git_sha40,
    validate_hex_sha256,
    validate_opaque_id,
)
from oc_workflow.engine import WorkflowEngine
from oc_workflow.errors import (
    ERR_CARD_SUPERSEDED,
    ERR_DEGRADED_HALT_RECOVERY_REQUIRED,
    ERR_INTERNAL,
    ERR_MAX_ACTIVE_RUNS_EXCEEDED,
    ERR_MAX_BATCH_CARD_RUNS_EXCEEDED,
    ERR_ORCHESTRATOR_OVERLAYS_DISABLED,
    ERR_PLAN_DIGEST_MISMATCH,
    ERR_PROJECT_OVERLAYS_DISABLED,
    ERR_SNAPSHOT_INTEGRITY_FAILED,
    ERR_STORE_DEGRADED_HALT,
    ERR_SURFACE_INTEGRITY_FAILED,
    ERR_TARGET_CHANGED,
    ERR_UNAUTHORIZED,
    ERR_WAVE1_USER_WORKFLOW_UNSUPPORTED,
    WorkflowError,
    WorkflowSchemaError,
)
from oc_workflow.inbox import (
    AnomalyPinAssertion,
    CodeReviewPinAssertion,
    DecisionPinAssertion,
    ERR_SESSION_FENCED,
    HumanInboxService,
    InboxResolveCommand,
    InboxResolveResult,
    InboxSession,
    principal_holds_audience,
)
from oc_workflow.plan import CompiledWorkflowPlan
from oc_workflow.ports import (
    EffectiveTargetScope,
    LaneCaps,
    MAX_ACTIVE_WORKFLOW_RUNS,
    Principal,
    Role,
    WorkflowResumeBatchCard,
    WorkflowRunLeaseRequest,
)
from oc_workflow.restart import WorkflowRestartController
from oc_workflow.store import WorkflowStore
from oc_workflow.surfaces import SurfaceService, SurfaceWirePage

START_RUN_ID_DOMAIN = "oc-wf-start-run-id-v1:"
ERR_START_INPUTS_INVALID = "START_INPUTS_INVALID"
ERR_START_ALREADY_PENDING = "START_ALREADY_PENDING"
ERR_CAPACITY_EXCEEDED = "CAPACITY_EXCEEDED"
ERR_DIGEST_MISMATCH = "DIGEST_MISMATCH"
ERR_OP_DISABLED = "OP_DISABLED"
ERR_STORE_DEGRADED = "STORE_DEGRADED"
ERR_SESSION_RETIRED = "SESSION_RETIRED"
ERR_FRAME_INVALID = "FRAME_INVALID"

_WIRE_ERROR_MAP: Mapping[str, str] = {
    ERR_SNAPSHOT_INTEGRITY_FAILED: ERR_INTERNAL,
    ERR_SURFACE_INTEGRITY_FAILED: ERR_INTERNAL,
    ERR_STORE_DEGRADED_HALT: ERR_STORE_DEGRADED,
    ERR_DEGRADED_HALT_RECOVERY_REQUIRED: ERR_STORE_DEGRADED,
    ERR_MAX_ACTIVE_RUNS_EXCEEDED: ERR_CAPACITY_EXCEEDED,
    ERR_MAX_BATCH_CARD_RUNS_EXCEEDED: ERR_CAPACITY_EXCEEDED,
    ERR_PLAN_DIGEST_MISMATCH: ERR_DIGEST_MISMATCH,
    ERR_WAVE1_USER_WORKFLOW_UNSUPPORTED: ERR_OP_DISABLED,
    ERR_ORCHESTRATOR_OVERLAYS_DISABLED: ERR_OP_DISABLED,
    ERR_PROJECT_OVERLAYS_DISABLED: ERR_OP_DISABLED,
    ERR_SESSION_FENCED: ERR_SESSION_RETIRED,
    "INVALID_OPAQUE_ID": ERR_FRAME_INVALID,
}

_ACTIVE_RUN_STATUSES = ("admitted_staging", "running", "paused")
_DEFAULT_START_TTL_US = 3_600 * 1_000_000


class DashboardWireError(WorkflowError):
    """Error carrying a closed oc.dashboard@1 wire error code and optional field/reason."""

    def __init__(
        self,
        code: str,
        detail: str = "",
        *,
        field: str | None = None,
        reason: str | None = None,
        retry_after_ms: int | None = None,
    ) -> None:
        self.field = field
        self.reason = reason
        self.retry_after_ms = retry_after_ms
        super().__init__(code, detail)

    def to_wire_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"code": self.code}
        if self.retry_after_ms is not None:
            payload["retry_after_ms"] = self.retry_after_ms
        if self.code == ERR_START_INPUTS_INVALID and self.field is not None and self.reason is not None:
            payload["field"] = self.field
            payload["reason"] = self.reason
        return payload


def map_error_to_wire_code(code: str) -> str:
    """Translate an internal oc_workflow error code to its oc.dashboard@1 wire code."""
    return _WIRE_ERROR_MAP.get(code, code)


def derive_start_run_id(op_id: str) -> str:
    """Pure host function deriving a deterministic run_id from command.workflow.start op_id."""
    validate_opaque_id(op_id, label="op_id")
    digest = domain_sha256(START_RUN_ID_DOMAIN, {"op_id": op_id})
    return f"wfrun_{digest[:32]}"


_START_INPUT_MAX_CODEPOINTS: dict[str, int] = {
    "instance_name": 63,
    "repo_id": 64,
    "base_commit_sha": 40,
    "task_title": 200,
    "task_brief_md": 8192,
}


def _reject_start_input(field: str, reason: str) -> None:
    raise DashboardWireError(
        ERR_START_INPUTS_INVALID,
        f"Invalid workflow start input for {field}: {reason}",
        field=field,
        reason=reason,
    )


def _check_start_forbidden(field: str, value: str, *, allow_newlines: bool) -> None:
    try:
        check_no_control_or_bidi(value, label=field, allow_newlines=allow_newlines)
    except WorkflowSchemaError:
        _reject_start_input(field, "forbidden_char")


def _validate_start_text_field(
    field: str, value: str, *, allow_newlines: bool, max_bytes: int
) -> str:
    _check_start_forbidden(field, value, allow_newlines=allow_newlines)
    if is_contract_blank(value):
        _reject_start_input(field, "blank")
    if len(value.encode("utf-8")) > max_bytes:
        _reject_start_input(field, "too_long")
    return value


def validate_start_inputs_wire(raw: object) -> dict[str, str]:
    """Validate the closed 5-field command.workflow.start inputs per oc.dashboard@1 §1.3."""
    if not isinstance(raw, Mapping):
        raise DashboardWireError(ERR_FRAME_INVALID, "inputs must be a mapping")
    keys = set(raw.keys())
    if keys != WAVE1_RUN_PARAMETER_KEYS:
        raise DashboardWireError(ERR_FRAME_INVALID, "inputs keys do not match closed Wave 1 schema")
    for field_name, max_cp in _START_INPUT_MAX_CODEPOINTS.items():
        val = raw[field_name]
        if type(val) is not str:
            raise DashboardWireError(ERR_FRAME_INVALID, f"{field_name} must be a string")
        if len(val) > max_cp:
            raise DashboardWireError(ERR_FRAME_INVALID, f"{field_name} exceeds maxLength {max_cp}")

    instance_name = str(raw["instance_name"])
    _check_start_forbidden("instance_name", instance_name, allow_newlines=False)
    if INSTANCE_NAME_RE.fullmatch(instance_name) is None:
        _reject_start_input("instance_name", "pattern")

    repo_id = str(raw["repo_id"])
    _check_start_forbidden("repo_id", repo_id, allow_newlines=False)
    if REPO_ID_RE.fullmatch(repo_id) is None:
        _reject_start_input("repo_id", "pattern")

    base_commit_sha = str(raw["base_commit_sha"])
    _check_start_forbidden("base_commit_sha", base_commit_sha, allow_newlines=False)
    try:
        base_commit_sha = validate_git_sha40(base_commit_sha, label="base_commit_sha")
    except WorkflowSchemaError:
        _reject_start_input("base_commit_sha", "pattern")

    task_title = _validate_start_text_field(
        "task_title", str(raw["task_title"]), allow_newlines=False, max_bytes=MAX_TASK_TITLE_BYTES
    )
    task_brief_md = _validate_start_text_field(
        "task_brief_md",
        str(raw["task_brief_md"]),
        allow_newlines=True,
        max_bytes=MAX_TASK_BRIEF_BYTES,
    )

    return {
        "instance_name": instance_name,
        "repo_id": repo_id,
        "base_commit_sha": base_commit_sha,
        "task_title": task_title,
        "task_brief_md": task_brief_md,
    }


_RESOLVE_COMMON_KEYS: frozenset[str] = frozenset(
    {
        "item_id",
        "owner_scope",
        "action_id",
        "gate_kind",
        "note",
        "displayed_item_revision",
        "displayed_content_digest",
    }
)
_RESOLVE_DECISION_KEYS: frozenset[str] = _RESOLVE_COMMON_KEYS | frozenset({"expected_lane_seq"})
_RESOLVE_ANOMALY_KEYS: frozenset[str] = _RESOLVE_COMMON_KEYS | frozenset({"pin_state"})
_RESOLVE_NORMAL_KEYS: frozenset[str] = _RESOLVE_COMMON_KEYS | frozenset(
    {
        "pin_state",
        "expected_lane_seq",
        "expected_repo_id",
        "expected_base_commit_sha",
        "expected_commit_sha",
        "expected_tree_oid",
        "expected_artifact_digest",
        "review_pin_v2_sha256",
    }
)


def _reject_extra_frame_keys(frame: Mapping[str, Any], allowed: frozenset[str], label: str) -> None:
    extra = sorted(k for k in frame if k not in allowed)
    if extra:
        raise DashboardWireError(ERR_FRAME_INVALID, f"Unexpected key(s) for {label} frame: {extra}")


def _parse_resolve_pins_from_frame(
    frame: Mapping[str, Any],
) -> CodeReviewPinAssertion | DecisionPinAssertion | AnomalyPinAssertion:
    gate_kind = frame.get("gate_kind")
    if gate_kind == "decision":
        _reject_extra_frame_keys(frame, _RESOLVE_DECISION_KEYS, "decision")
        return DecisionPinAssertion(
            displayed_item_revision=frame.get("displayed_item_revision"),  # type: ignore[arg-type]
            displayed_content_digest=frame.get("displayed_content_digest"),  # type: ignore[arg-type]
            expected_lane_seq=frame.get("expected_lane_seq"),  # type: ignore[arg-type]
        )
    if gate_kind != "code_review":
        raise DashboardWireError(ERR_FRAME_INVALID, "gate_kind must be code_review or decision")

    pin_state = frame.get("pin_state")
    if pin_state == "anomaly":
        _reject_extra_frame_keys(frame, _RESOLVE_ANOMALY_KEYS, "code_review/anomaly")
        return AnomalyPinAssertion(
            displayed_item_revision=frame.get("displayed_item_revision"),  # type: ignore[arg-type]
            displayed_content_digest=frame.get("displayed_content_digest"),  # type: ignore[arg-type]
            pin_state="anomaly",
        )
    if pin_state == "normal":
        _reject_extra_frame_keys(frame, _RESOLVE_NORMAL_KEYS, "code_review/normal")
        return CodeReviewPinAssertion(
            displayed_item_revision=frame.get("displayed_item_revision"),  # type: ignore[arg-type]
            displayed_content_digest=frame.get("displayed_content_digest"),  # type: ignore[arg-type]
            expected_lane_seq=frame.get("expected_lane_seq"),  # type: ignore[arg-type]
            expected_repo_id=frame.get("expected_repo_id"),  # type: ignore[arg-type]
            expected_base_commit_sha=frame.get("expected_base_commit_sha"),  # type: ignore[arg-type]
            expected_commit_sha=frame.get("expected_commit_sha"),  # type: ignore[arg-type]
            expected_tree_oid=frame.get("expected_tree_oid"),  # type: ignore[arg-type]
            expected_artifact_digest=frame.get("expected_artifact_digest"),  # type: ignore[arg-type]
            review_pin_v2_sha256=frame.get("review_pin_v2_sha256"),  # type: ignore[arg-type]
        )
    raise DashboardWireError(ERR_FRAME_INVALID, "code_review pin_state must be normal or anomaly")


def resume_batch_card_to_wire(card: WorkflowResumeBatchCard) -> dict[str, Any]:
    """Project WorkflowResumeBatchCard into its canonical oc.dashboard@1 wire dict."""
    return {
        "card_digest": card.card_digest,
        "card_expires_at_us": card.card_expires_at_us,
        "card_id": card.card_id,
        "daemon_incarnation": card.daemon_incarnation,
        "eligible_entries": [
            {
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
            for entry in card.eligible_entries
        ],
        "excluded_runs_with_reasons": [
            {
                "exclusion_reasons": list(item.exclusion_reasons),
                "run_id": item.run_id,
                "state_version": item.state_version,
                "workflow_id": item.workflow_id,
            }
            for item in card.excluded_runs_with_reasons
        ],
        "operator_session_id": card.operator_session_id,
    }


class DashboardWireAdapter:
    """Typed oc.dashboard@1 wire boundary over HumanInboxService, WorkflowEngine, and Restart."""

    def __init__(
        self,
        *,
        store: WorkflowStore,
        engine: WorkflowEngine,
        inbox: HumanInboxService,
        restart: WorkflowRestartController | None = None,
        plans: Mapping[str, CompiledWorkflowPlan] | None = None,
        surfaces: SurfaceService | None = None,
    ) -> None:
        self._store = store
        self._engine = engine
        self._inbox = inbox
        self._restart = restart
        self._plans: dict[str, CompiledWorkflowPlan] = dict(plans) if plans is not None else {}
        self._surfaces = surfaces

    def register_plan(self, plan: CompiledWorkflowPlan) -> None:
        self._plans[plan.workflow_id] = plan

    def inbox_list(
        self,
        actor: Principal,
        *,
        owner_scope: str,
        status_filter: str | None = None,
        limit: int = 50,
        cursor: tuple[int, int, str] | None = None,
        expected_inbox_seq: int | None = None,
    ) -> dict[str, Any]:
        """Serve query.inbox.list with skipped unprojectable row count."""
        try:
            res = self._inbox.list_items(
                actor,
                owner_scope=owner_scope,
                status_filter=status_filter,
                limit=limit,
                cursor=cursor,
                expected_inbox_seq=expected_inbox_seq,
            )
        except WorkflowError as exc:
            raise DashboardWireError(map_error_to_wire_code(exc.code), exc.detail) from exc
        return {
            "has_more": res.has_more,
            "inbox_unprojectable": res.inbox_unprojectable,
            "items": list(res.items),
            "next_cursor": list(res.next_cursor) if res.next_cursor is not None else None,
            "snapshot_seq": res.snapshot_seq,
        }

    def inbox_get(
        self,
        actor: Principal,
        *,
        owner_scope: str,
        item_id: str,
    ) -> dict[str, Any]:
        """Serve query.inbox.get returning the 3-branch DTO or wire UNAUTHORIZED/INTERNAL."""
        try:
            return self._inbox.get_item(actor, owner_scope=owner_scope, item_id=item_id)
        except WorkflowError as exc:
            raise DashboardWireError(map_error_to_wire_code(exc.code), exc.detail) from exc

    def inbox_resolve(
        self,
        actor: Principal,
        session: InboxSession,
        frame: Mapping[str, Any],
        *,
        on_commit_in_tx: Callable[[sqlite3.Connection, InboxResolveResult], None] | None = None,
    ) -> dict[str, Any]:
        """Serve command.inbox.resolve mapping SNAPSHOT_INTEGRITY_FAILED -> INTERNAL."""
        if not isinstance(frame, Mapping):
            raise DashboardWireError(ERR_FRAME_INVALID, "frame must be a mapping")
        pins = _parse_resolve_pins_from_frame(frame)
        raw_action_id = frame.get("action_id")
        try:
            action_id = validate_opaque_id(raw_action_id, label="action_id")
        except WorkflowSchemaError as exc:
            raise DashboardWireError(ERR_FRAME_INVALID, exc.detail) from exc
        cmd = InboxResolveCommand(
            item_id=frame.get("item_id"),  # type: ignore[arg-type]
            owner_scope=frame.get("owner_scope"),  # type: ignore[arg-type]
            action_id=action_id,
            pins=pins,
            note=frame.get("note"),
        )
        try:
            res = self._inbox.resolve_item(
                actor, session, cmd, on_commit_in_tx=on_commit_in_tx
            )
        except WorkflowError as exc:
            raise DashboardWireError(map_error_to_wire_code(exc.code), exc.detail) from exc
        return {
            "action_id": res.action_id,
            "invalidates": [{"key": res.item_id, "topic": "human_inbox"}],
            "item_id": res.item_id,
            "item_revision": res.new_item_revision,
            "pin_anomaly_recovery": res.receipt.pin_anomaly_recovery,
            "receipt_digest": res.receipt.receipt_digest,
        }

    def workflow_start(
        self,
        actor: Principal,
        *,
        workflow_id: str,
        expected_workflow_plan_digest: str,
        inputs: Mapping[str, Any],
        op_id: str,
        requested_ttl_us: int = _DEFAULT_START_TTL_US,
    ) -> dict[str, Any]:
        """Serve command.workflow.start: propose a Tier-A lease with ZERO workflow_runs row."""
        if not principal_holds_audience(actor, "operator_only"):
            raise DashboardWireError(ERR_UNAUTHORIZED, "Operator on allowed channel required")
        if self._engine.is_store_degraded():
            raise DashboardWireError(ERR_STORE_DEGRADED, "Store is degraded")
        if type(workflow_id) is not str:
            raise DashboardWireError(ERR_UNAUTHORIZED, "Unknown workflow_id")
        if workflow_id.startswith("user/"):
            raise DashboardWireError(ERR_OP_DISABLED, "user/ workflows are disabled in Wave 1")
        plan = self._plans.get(workflow_id)
        if plan is None:
            raise DashboardWireError(ERR_UNAUTHORIZED, f"Unknown workflow_id: {workflow_id}")

        canonical_inputs = validate_start_inputs_wire(inputs)
        try:
            validate_hex_sha256(
                expected_workflow_plan_digest, label="expected_workflow_plan_digest"
            )
        except WorkflowSchemaError as exc:
            raise DashboardWireError(ERR_DIGEST_MISMATCH, exc.detail) from exc
        if expected_workflow_plan_digest != plan.workflow_plan_digest:
            raise DashboardWireError(ERR_DIGEST_MISMATCH, "Stale workflow_plan_digest")

        with self._store.read_conn() as conn:
            cnt_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM workflow_runs WHERE status IN (?, ?, ?)",
                _ACTIVE_RUN_STATUSES,
            ).fetchone()
            if cnt_row is not None and int(cnt_row["cnt"]) >= MAX_ACTIVE_WORKFLOW_RUNS:
                raise DashboardWireError(ERR_CAPACITY_EXCEEDED, "16 active runs cap reached")
            dup_row = conn.execute(
                "SELECT run_id FROM workflow_runs WHERE instance_name = ? AND status IN (?, ?, ?)",
                (canonical_inputs["instance_name"], *_ACTIVE_RUN_STATUSES),
            ).fetchone()
            if dup_row is not None:
                raise DashboardWireError(
                    ERR_START_ALREADY_PENDING,
                    f"instance_name {canonical_inputs['instance_name']!r} already has an active run",
                )

        try:
            run_id = derive_start_run_id(op_id)
        except WorkflowSchemaError as exc:
            raise DashboardWireError(ERR_FRAME_INVALID, exc.detail) from exc
        try:
            receipt = self._engine.handle_dashboard_workflow_start(
                actor,
                plan=plan,
                inputs=canonical_inputs,
                requested_ttl_us=requested_ttl_us,
                displayed_workflow_plan_digest=expected_workflow_plan_digest,
                run_id=run_id,
            )
        except WorkflowError as exc:
            raise DashboardWireError(map_error_to_wire_code(exc.code), exc.detail) from exc
        return {
            "data": {
                "invalidates": [{"key": receipt.request_id, "topic": "approvals"}],
                "request_id": receipt.request_id,
                "workflow_plan_digest": receipt.workflow_plan_digest,
            },
            "snapshot_seq": receipt.snapshot_seq,
        }

    def build_resume_batch_card_wire(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Build and serialize a WorkflowResumeBatchCard to wire format."""
        if self._restart is None:
            raise DashboardWireError(ERR_INTERNAL, "Restart supervisor not configured")
        try:
            card = self._restart.build_resume_batch_card(*args, **kwargs)
        except WorkflowError as exc:
            raise DashboardWireError(map_error_to_wire_code(exc.code), exc.detail) from exc
        return resume_batch_card_to_wire(card)

    def approve_resume_batch_wire(self, *args: Any, **kwargs: Any) -> list[dict[str, Any]]:
        """Approve a WorkflowResumeBatchCard with CARD_SUPERSEDED wire mapping."""
        if self._restart is None:
            raise DashboardWireError(ERR_INTERNAL, "Restart supervisor not configured")
        try:
            receipts = self._restart.approve_resume_batch(*args, **kwargs)
        except WorkflowError as exc:
            code = map_error_to_wire_code(exc.code)
            if code in (
                "STATE_VERSION_CHANGED_AFTER_DISPLAY",
                "PLAN_DIGEST_CHANGED_AFTER_DISPLAY",
            ):
                code = ERR_CARD_SUPERSEDED
            raise DashboardWireError(code, exc.detail) from exc
        return [
            {
                "card_id": r.card_id,
                "grant_generation": r.grant_generation,
                "lease_expires_at_us": r.lease_expires_at_us,
                "resumed_at_us": r.resumed_at_us,
                "run_id": r.run_id,
                "state_version": r.state_version,
            }
            for r in receipts
        ]

    @staticmethod
    def _surface_page_to_wire(page: SurfaceWirePage, *, id_field: str) -> dict[str, Any]:
        payload: dict[str, Any] = {
            id_field: page.scope_id,
            "surface_count": page.surface_count,
        }
        if page.surface is not None:
            payload["surface"] = page.surface
        if page.next_cursor is not None:
            payload["next_cursor"] = page.next_cursor
        return payload

    def run_surfaces_page(
        self,
        actor: Principal,
        *,
        run_id: str,
        cursor: str | None = None,
        live_subtree_targets: frozenset[tuple[str, str]] | None = None,
    ) -> dict[str, Any]:
        """Serve query.run.surfaces (DP-05: 1 surface per page) matching data_run_surfaces."""
        if self._surfaces is None:
            raise DashboardWireError(ERR_INTERNAL, "Surface service not configured")
        try:
            page = self._surfaces.page_run_surfaces_for_wire(
                actor,
                run_id=run_id,
                cursor=cursor,
                live_subtree_targets=live_subtree_targets,
            )
        except WorkflowError as exc:
            raise DashboardWireError(map_error_to_wire_code(exc.code), exc.detail) from exc
        return self._surface_page_to_wire(page, id_field="run_id")

    def project_surfaces_page(
        self,
        actor: Principal,
        *,
        project_id: str,
        cursor: str | None = None,
        live_subtree_targets: frozenset[tuple[str, str]] | None = None,
    ) -> dict[str, Any]:
        """Serve 1-surface-per-page project-scoped overlays (empty when project overlays disabled)."""
        if self._surfaces is None:
            raise DashboardWireError(ERR_INTERNAL, "Surface service not configured")
        try:
            page = self._surfaces.page_project_surfaces_for_wire(
                actor,
                project_id=project_id,
                cursor=cursor,
                live_subtree_targets=live_subtree_targets,
            )
        except WorkflowError as exc:
            raise DashboardWireError(map_error_to_wire_code(exc.code), exc.detail) from exc
        return self._surface_page_to_wire(page, id_field="project_id")
