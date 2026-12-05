"""Wave 2C statechart contracts, provenance bindings, scout/parallel lanes, and coupled route pools."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
import fcntl
import hmac
import json
import logging
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import signal
import stat
import string
import subprocess
import tempfile
import time
import tomllib
from typing import Any, Literal, Protocol
import uuid

from oc_workflow.canonical import (
    PLAN_DIGEST_DOMAIN,
    SPEC_DIGEST_DOMAIN,
    canonical_json_bytes,
    check_no_control_or_bidi,
    domain_sha256,
    require_strict_bool,
    require_strict_int,
    validate_git_sha40,
    validate_hex_sha256,
    validate_opaque_id,
)
from oc_workflow.errors import (
    ERR_NON_CANONICAL_SKILL_OPTIONS,
    ERR_PLAN_DIGEST_MISMATCH,
    ERR_UNSUPPORTED_ORCHESTRATOR_SKILL,
    WorkflowPolicyError,
    WorkflowSchemaError,
)
from oc_workflow.ports import (
    AutonomyMode,
    EffectiveTargetScope,
    LaneCaps,
    OBSERVE_ONLY_ALLOWED_EFFECTS,
    OwnerRoleLiteral,
    RouteKindLiteral,
    WorkflowRunLeaseRequest,
)
from oc_workflow.store import append_workflow_event_in_tx
from oc_workflow.supervision_policy import QuotaLedgerPort, sanitize_and_nonce_frame_excerpt
from oc_workflow.supervision_schema import (
    EgressKind,
    RoutePoolEntry,
    _REASONING_INDEX,
    _check_closed_keys,
    _require_str,
    validate_route_id,
)

SEMANTICS_VERSION_WAVE2_STATECHART = "wave2-statechart-v1"
STAGE_CONTRACTS_DIGEST_DOMAIN = "oc-workflow:stage-contracts:v1:"
STATECHART_ROUTE_POOLS_DIGEST_DOMAIN = "oc-workflow:statechart-route-pools:v1:"

WAVE2_LOCK_BODY_SHARED_KEYS: tuple[str, ...] = (
    "autonomy",
    "reachable_effects",
    "route_kind",
    "route_pools_digest",
    "semantics_version",
    "spec_digest",
    "stage_contracts_digest",
    "survives_restart",
    "workflow_id",
    "workflow_rev",
    "worst_case_spend_microusd",
)
WAVE2_SKILL_ENVELOPE_KEYS: frozenset[str] = frozenset(
    {
        "plan_data_sha256",
        "skill_compiler_version",
        "skill_domain_digest",
        "skill_sha256",
        "source_provenance",
    }
)
WAVE2_LOCK_TOP_LEVEL_KEYS: frozenset[str] = (
    frozenset(WAVE2_LOCK_BODY_SHARED_KEYS)
    | WAVE2_SKILL_ENVELOPE_KEYS
    | frozenset({"plan_body", "workflow_plan_digest"})
)
WAVE2_LEGACY_SNAPSHOT_KEYS: frozenset[str] = frozenset(
    {
        "plan_body",
        "route_pools_digest",
        "semantics_version",
        "spec_digest",
        "stage_contracts_digest",
        "workflow_id",
        "workflow_plan_digest",
    }
)
_BUILTIN_V2_PIPELINE_ID = "builtin/prd-delivery-pipeline-v2"
_BUILTIN_V2_SKILL_ID = "builtin/prd-delivery-pipeline-v2-guide"

ValueType = Literal["str", "int", "bool", "enum", "sha256", "git_oid", "ref_id"]
Provenance = Literal["host_verified", "operator_input", "authored_inert", "worker_derived"]
TaskInputsProvenance = Literal["operator_input", "worker_derived"]
StageKindV2 = Literal[
    "deterministic",
    "ship_lane",
    "scout_lane",
    "parallel_lanes",
    "human_gate_async",
    "terminal",
]
BranchKindV2 = Literal["ship_lane", "scout_lane"]
JoinPolicy = Literal["all_succeeded", "fail_fast"]
StageCapability = Literal["code_lane", "scout_lane", "subagent"]

VALID_VALUE_TYPES: frozenset[str] = frozenset(
    {"str", "int", "bool", "enum", "sha256", "git_oid", "ref_id"}
)
VALID_PROVENANCES: frozenset[str] = frozenset(
    {"host_verified", "operator_input", "authored_inert", "worker_derived"}
)
HOST_VERIFIED_SCALAR_TYPES: frozenset[str] = frozenset(
    {"bool", "enum", "int", "sha256", "git_oid", "ref_id"}
)
VALID_STAGE_CAPABILITIES: frozenset[str] = frozenset({"code_lane", "scout_lane", "subagent"})
VERIFY_PROFILE_ALLOWLIST: frozenset[str] = frozenset(
    {"synthetic_ok", "pytest_unit", "ruff_and_pytest", "security_core"}
)
HUMAN_GATE_HOST_PIN_FIELDS: frozenset[str] = frozenset(
    {
        "expected_repo_id",
        "expected_base_commit_sha",
        "expected_commit_sha",
        "expected_tree_oid",
        "expected_verify_digest",
        "expected_artifact_digest",
        "expected_lane_seq",
    }
)
DETERMINISTIC_HOST_PIN_INPUTS: frozenset[str] = frozenset(
    {"repo_id", "base_commit_sha", "merged_commit_sha", "merged_tree_oid"}
)
HOST_VERIFIED_RUN_INPUTS: frozenset[str] = frozenset(
    {"instance_name", "repo_id", "base_commit_sha"}
)
TEXT_RUN_INPUTS: frozenset[str] = frozenset({"task_title", "task_brief_md"})
ALL_RUN_INPUTS: frozenset[str] = HOST_VERIFIED_RUN_INPUTS | TEXT_RUN_INPUTS

MAX_STR_BINDING_BYTES = 4096
MAX_JS_SAFE_INT = (1 << 53) - 1
MIN_JS_SAFE_INT = -MAX_JS_SAFE_INT
MAX_ENUM_VALUES = 32
MAX_PARALLEL_BRANCHES = 4
MIN_PARALLEL_BRANCHES = 2
MAX_POOL_ENTRIES = 8
MAX_SUBAGENT_POOLS = 4
MAX_SUBAGENT_SPAWNS = 4
MAX_FIELDS_PER_CONTRACT = 16
MAX_STATES_V2 = 32
MAX_DESCRIPTION_BYTES = 512

_WORKFLOW_ID_RE = re.compile(r"^(?:builtin|user)/[a-z0-9][a-z0-9-]{0,63}$", re.ASCII)
_STATE_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$", re.ASCII)
_WORKER_TARGET_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$", re.ASCII)
_LOCAL_TARGET_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,22}[a-z0-9])?$", re.ASCII)
_REMOTE_TARGET_RE = re.compile(
    r"^([a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?) / ([a-z0-9](?:[a-z0-9-]{0,22}[a-z0-9])?)$",
    re.ASCII,
)
_RESERVED_WORKERS = frozenset({"local", "peer"})
_RESERVED_REMOTE_WORKERS = frozenset({"local", "peer", "workstation"})
_TEMPLATE_FIELD_RE = re.compile(r"^[A-Za-z0-9_.-]+$", re.ASCII)
_RUN_INPUTS_PREFIX = "run_inputs."

_TOP_KEYS = frozenset(
    {
        "schema",
        "workflow_id",
        "workflow_rev",
        "description",
        "mode",
        "autonomy",
        "initial_state",
        "survives_restart",
        "orchestrator_skill",
        "scope",
        "limits",
        "templates",
        "states",
    }
)
_SCOPE_KEYS = frozenset({"target_selector", "bound_targets", "allow_remote_workers"})
_LIMITS_KEYS = frozenset(
    {
        "max_turns_per_run",
        "max_review_rounds_per_run",
        "max_spawns_per_run",
        "max_decisions_spend_microusd",
        "max_blind_check_spend_microusd",
    }
)
_FIELD_SPEC_KEYS = frozenset(
    {"value_type", "max_bytes", "min_value", "max_value", "enum_values", "workspace_read"}
)
_POOL_KEYS = frozenset({"selection_policy", "entries"})
_POOL_ENTRY_KEYS = frozenset({"route_id", "reasoning_effort", "max_reasoning_effort"})
_BRANCH_KEYS = frozenset(
    {
        "branch_id",
        "kind",
        "max_turns",
        "route_pool",
        "subagent_pools",
        "max_subagent_spawns",
        "inputs",
        "outputs",
        "bindings",
    }
)
_STATE_COMMON_KEYS = frozenset(
    {
        "kind",
        "description",
        "inputs",
        "outputs",
        "bindings",
        "transitions",
        "when_guards",
        "verify_profile",
        "max_turns",
        "route_pool",
        "subagent_pools",
        "max_subagent_spawns",
        "branches",
        "join_policy",
        "terminal_outcome",
        "template_ref",
        "evidence_inputs",
    }
)

_ERR_INVALID_SCHEMA = "INVALID_STATECHART_V2_SCHEMA"
_ERR_INVALID_BINDING = "INVALID_STAGE_BINDING"
_ERR_DISALLOWED_RECIPIENT = "DISALLOWED_BINDING_RECIPIENT"
_ERR_DISALLOWED_GUARD = "DISALLOWED_TRANSITION_PROVENANCE"
_ERR_UNSUPPORTED_POLICY = "UNSUPPORTED_SELECTION_POLICY"
_ERR_ROUTE_POOL_INVALID = "ROUTE_POOL_INVALID"
_ERR_BINDING_VIOLATION = "BINDING_CONTRACT_VIOLATION"
_ERR_MISSING_UPSTREAM = "MISSING_UPSTREAM_STAGE_OUTPUT"
_ERR_MERGE_CONFLICT = "PARALLEL_BRANCH_MERGE_CONFLICT"
_ERR_SCRATCH_RETIREMENT_INCOMPLETE = "PARALLEL_BRANCH_SCRATCH_RETIREMENT_INCOMPLETE"


def validate_workflow_id(raw: object, *, label: str = "workflow_id") -> str:
    """Validate a workflow_id against the closed builtin/<slug> or user/<slug> grammar."""
    if type(raw) is not str:
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"{label} must be a string")
    check_no_control_or_bidi(raw, label=label)
    if _WORKFLOW_ID_RE.fullmatch(raw) is None:
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"Invalid {label} {raw!r}")
    return raw


def validate_worker_target_name(raw: object, *, label: str = "worker_target") -> str:
    """Validate a worker_target against the prd_m2 1..32-char RFC-1123 Remote grammar."""
    if type(raw) is not str:
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"{label} must be a string")
    check_no_control_or_bidi(raw, label=label)
    if _WORKER_TARGET_RE.fullmatch(raw) is None or raw in _RESERVED_WORKERS:
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"Invalid {label}: {raw!r}")
    return raw


def parse_bound_target_worker(target: object) -> str:
    """Resolve 'NAME' -> 'workstation' or 'REMOTE / NAME' -> REMOTE (oc_address.py grammar)."""
    if type(target) is not str:
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, "bound_target must be a string")
    check_no_control_or_bidi(target, label="bound_target")
    if _LOCAL_TARGET_RE.fullmatch(target) is not None:
        return "workstation"
    remote_match = _REMOTE_TARGET_RE.fullmatch(target)
    if remote_match is not None and remote_match.group(1) not in _RESERVED_REMOTE_WORKERS:
        return remote_match.group(1)
    raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"Invalid bound_target address: {target!r}")


@dataclass(frozen=True, slots=True)
class StageRouteCatalogEntry:
    route_id: str
    capability: StageCapability
    egress_kind: EgressKind
    provider_egress_tier: str
    supported_reasoning_efforts: frozenset[str]
    estimated_unit_cost_microusd: int = 0


class StageRouteCatalogPort(Protocol):
    def get_route(self, route_id: str) -> StageRouteCatalogEntry | None: ...


def _validate_catalog_entry(entry: StageRouteCatalogEntry) -> None:
    validate_route_id(entry.route_id)
    if entry.capability not in VALID_STAGE_CAPABILITIES:
        raise WorkflowSchemaError(
            _ERR_ROUTE_POOL_INVALID, f"Invalid stage capability: {entry.capability!r}"
        )
    if entry.egress_kind not in ("local_offline", "live_upstream"):
        raise WorkflowSchemaError(
            _ERR_ROUTE_POOL_INVALID, f"Invalid egress_kind: {entry.egress_kind!r}"
        )
    if not entry.supported_reasoning_efforts or not entry.supported_reasoning_efforts.issubset(
        _REASONING_INDEX
    ):
        raise WorkflowSchemaError(
            _ERR_ROUTE_POOL_INVALID, f"Invalid efforts for {entry.route_id!r}"
        )
    require_strict_int(
        entry.estimated_unit_cost_microusd,
        label="estimated_unit_cost_microusd",
        min_value=0,
    )
    if entry.egress_kind == "local_offline" and entry.estimated_unit_cost_microusd != 0:
        raise WorkflowSchemaError(
            _ERR_ROUTE_POOL_INVALID,
            f"local_offline route {entry.route_id!r} must have 0 unit cost",
        )
    if entry.egress_kind == "live_upstream" and entry.estimated_unit_cost_microusd <= 0:
        raise WorkflowSchemaError(
            _ERR_ROUTE_POOL_INVALID,
            f"live_upstream route {entry.route_id!r} must have positive unit cost",
        )


class InMemoryStageRouteCatalog:
    """Immutable host ModelCatalog for Wave 2C stage and subagent routes."""

    def __init__(self, entries: Sequence[StageRouteCatalogEntry]) -> None:
        by_id: dict[str, StageRouteCatalogEntry] = {}
        for entry in entries:
            _validate_catalog_entry(entry)
            if entry.route_id in by_id:
                raise WorkflowSchemaError(
                    _ERR_ROUTE_POOL_INVALID, f"Duplicate route_id {entry.route_id!r}"
                )
            by_id[entry.route_id] = entry
        self._entries = by_id

    def get_route(self, route_id: str) -> StageRouteCatalogEntry | None:
        return self._entries.get(route_id)


def build_wave2c_offline_catalog() -> InMemoryStageRouteCatalog:
    """Default $0 offline catalog for synthetic Wave 2C delivery pipelines and CI."""
    return InMemoryStageRouteCatalog(
        (
            StageRouteCatalogEntry(
                route_id="synthetic:scout-v2",
                capability="scout_lane",
                egress_kind="local_offline",
                provider_egress_tier="local_offline",
                supported_reasoning_efforts=frozenset({"none", "low", "medium"}),
                estimated_unit_cost_microusd=0,
            ),
            StageRouteCatalogEntry(
                route_id="synthetic:code-lane-v2",
                capability="code_lane",
                egress_kind="local_offline",
                provider_egress_tier="local_offline",
                supported_reasoning_efforts=frozenset({"none", "low", "medium", "high"}),
                estimated_unit_cost_microusd=0,
            ),
            StageRouteCatalogEntry(
                route_id="synthetic:subagent-v2",
                capability="subagent",
                egress_kind="local_offline",
                provider_egress_tier="local_offline",
                supported_reasoning_efforts=frozenset({"none", "low", "medium"}),
                estimated_unit_cost_microusd=0,
            ),
        )
    )


@dataclass(frozen=True, slots=True)
class StageFieldSpec:
    name: str
    value_type: ValueType
    max_bytes: int | None = None
    min_value: int | None = None
    max_value: int | None = None
    enum_values: tuple[str, ...] = ()
    workspace_read: bool = False

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "enum_values": list(self.enum_values),
            "max_bytes": self.max_bytes,
            "max_value": self.max_value,
            "min_value": self.min_value,
            "name": self.name,
            "value_type": self.value_type,
            "workspace_read": self.workspace_read,
        }


@dataclass(frozen=True, slots=True)
class StageBindingSpec:
    input_key: str
    source_ref: str
    value_type: ValueType
    provenance: Provenance
    max_bytes: int | None
    nonce_framed: bool

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "input_key": self.input_key,
            "max_bytes": self.max_bytes,
            "nonce_framed": self.nonce_framed,
            "provenance": self.provenance,
            "source_ref": self.source_ref,
            "value_type": self.value_type,
        }


@dataclass(frozen=True, slots=True)
class StageRoutePool:
    slot_id: str
    stage_id: str
    branch_id: str | None
    subagent_id: str | None
    selection_policy: Literal["host_auto_fallback"]
    entries: tuple[RoutePoolEntry, ...]

    def to_canonical_dict(self, catalog: StageRouteCatalogPort) -> dict[str, Any]:
        items: list[dict[str, Any]] = []
        for entry in self.entries:
            cat = catalog.get_route(entry.route_id)
            assert cat is not None
            items.append(
                {
                    "egress_kind": cat.egress_kind,
                    "estimated_unit_cost_microusd": cat.estimated_unit_cost_microusd,
                    "max_reasoning_effort": entry.max_reasoning_effort,
                    "priority": entry.priority,
                    "provider_egress_tier": cat.provider_egress_tier,
                    "reasoning_effort": entry.reasoning_effort,
                    "route_id": entry.route_id,
                    "supported_reasoning_efforts": sorted(cat.supported_reasoning_efforts),
                }
            )
        return {
            "branch_id": self.branch_id,
            "entries": items,
            "selection_policy": self.selection_policy,
            "slot_id": self.slot_id,
            "stage_id": self.stage_id,
            "subagent_id": self.subagent_id,
        }


@dataclass(frozen=True, slots=True)
class LaneLaunchSpec:
    """Immutable host-enforced launch envelope for scout_lane or ship_lane."""

    stage_id: str
    branch_id: str | None
    kind: BranchKindV2
    read_only_workspace: bool
    allow_git_push: bool
    network_egress: Literal["none", "broker_only"]
    worktree_relpath: str
    max_turns: int


@dataclass(frozen=True, slots=True)
class ParallelBranchSpec:
    branch_id: str
    kind: BranchKindV2
    max_turns: int
    route_pool: StageRoutePool
    subagent_pools: Mapping[str, StageRoutePool]
    max_subagent_spawns: int
    inputs: Mapping[str, StageFieldSpec]
    outputs: Mapping[str, StageFieldSpec]
    bindings: Mapping[str, str]


@dataclass(frozen=True, slots=True)
class StageSpecV2:
    stage_id: str
    kind: StageKindV2
    description: str
    inputs: Mapping[str, StageFieldSpec]
    outputs: Mapping[str, StageFieldSpec]
    bindings: Mapping[str, str]
    transitions: Mapping[str, str]
    when_guards: tuple[str, ...] = ()
    verify_profile: str | None = None
    max_turns: int = 0
    route_pool: StageRoutePool | None = None
    subagent_pools: Mapping[str, StageRoutePool] = field(default_factory=dict)
    max_subagent_spawns: int = 0
    branches: tuple[ParallelBranchSpec, ...] = ()
    join_policy: JoinPolicy = "all_succeeded"
    terminal_outcome: str | None = None
    template_ref: str | None = None
    evidence_inputs: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Wave2StatechartLimits:
    max_turns_per_run: int
    max_review_rounds_per_run: int
    max_spawns_per_run: int
    max_decisions_spend_microusd: int = 0
    max_blind_check_spend_microusd: int = 0

    def to_canonical_dict(self) -> dict[str, int]:
        return {
            "max_blind_check_spend_microusd": self.max_blind_check_spend_microusd,
            "max_decisions_spend_microusd": self.max_decisions_spend_microusd,
            "max_review_rounds_per_run": self.max_review_rounds_per_run,
            "max_spawns_per_run": self.max_spawns_per_run,
            "max_turns_per_run": self.max_turns_per_run,
        }


@dataclass(frozen=True, slots=True)
class ParsedWave2StatechartSpec:
    workflow_id: str
    workflow_rev: int
    description: str
    autonomy: AutonomyMode
    initial_state: str
    survives_restart: bool
    scope: EffectiveTargetScope
    limits: Wave2StatechartLimits
    templates: Mapping[str, str]
    states: Mapping[str, StageSpecV2]
    spec_digest: str
    orchestrator_skill: str | None = None


@dataclass(frozen=True, slots=True)
class CompiledWave2StatechartPlan:
    workflow_id: str
    workflow_rev: int
    description: str
    spec_digest: str
    workflow_plan_digest: str
    stage_contracts_digest: str
    route_pools_digest: str
    semantics_version: Literal["wave2-statechart-v1"]
    route_kind: RouteKindLiteral
    autonomy: AutonomyMode
    initial_state: str
    survives_restart: bool
    scope: EffectiveTargetScope
    limits: Wave2StatechartLimits
    reachable_effects: frozenset[str]
    stages: Mapping[str, StageSpecV2]
    resolved_bindings: Mapping[str, tuple[StageBindingSpec, ...]]
    route_pools: Mapping[str, StageRoutePool]
    output_provenances: Mapping[str, Provenance]
    output_fields: Mapping[str, StageFieldSpec]
    parallel_max_branches: int
    max_subagent_spawns_total: int
    worst_case_spend_microusd: int
    worker_derived_prompt_bindings: tuple[str, ...]
    plan_body: Mapping[str, Any]

    def to_lock_dict(self, *, skill: Any) -> dict[str, Any]:
        """Build the closed 18-key Wave 2 skill-bound lock envelope."""
        from oc_workflow.skill_compiler import (
            CompiledWorkflowSkill,
            validate_skill_source_provenance,
        )

        if not isinstance(skill, CompiledWorkflowSkill):
            raise WorkflowSchemaError("INVALID_COMPILED_SKILL", "skill must be CompiledWorkflowSkill")
        if not skill.canonical_options:
            raise WorkflowPolicyError(
                ERR_NON_CANONICAL_SKILL_OPTIONS,
                "Non-canonical SkillRenderOptions are forbidden in persisted locks",
            )
        if skill.workflow_id != self.workflow_id or not hmac.compare_digest(
            skill.plan_digest, self.workflow_plan_digest
        ):
            raise WorkflowPolicyError(
                "SKILL_PLAN_MISMATCH",
                "Compiled skill does not match this plan's workflow_id or workflow_plan_digest",
            )
        provenance = validate_skill_source_provenance(self.workflow_id, skill.source_provenance)
        return {
            "autonomy": self.autonomy,
            "plan_body": dict(self.plan_body),
            "plan_data_sha256": skill.plan_data_sha256,
            "reachable_effects": sorted(self.reachable_effects),
            "route_kind": self.route_kind,
            "route_pools_digest": self.route_pools_digest,
            "semantics_version": self.semantics_version,
            "skill_compiler_version": skill.compiler_version,
            "skill_domain_digest": skill.skill_domain_digest,
            "skill_sha256": skill.skill_sha256,
            "source_provenance": provenance,
            "spec_digest": self.spec_digest,
            "stage_contracts_digest": self.stage_contracts_digest,
            "survives_restart": self.survives_restart,
            "workflow_id": self.workflow_id,
            "workflow_plan_digest": self.workflow_plan_digest,
            "workflow_rev": self.workflow_rev,
            "worst_case_spend_microusd": self.worst_case_spend_microusd,
        }

    def render_display_summary(
        self,
        *,
        worker_target: str = "workstation",
        task_inputs_provenance: TaskInputsProvenance = "worker_derived",
        target_scope: EffectiveTargetScope | None = None,
        lease_ttl_s: int = 3600,
        compiled_skill: Any = None,
    ) -> str:
        return render_statechart_display_summary(
            self,
            worker_target=worker_target,
            task_inputs_provenance=task_inputs_provenance,
            target_scope=target_scope or self.scope,
            lease_ttl_s=lease_ttl_s,
            compiled_skill=compiled_skill,
        )

    def build_lease_request(
        self,
        *,
        run_id: str,
        instance_name: str,
        owner_principal: str,
        owner_role: OwnerRoleLiteral,
        inputs: Mapping[str, str],
        run_parameters_digest: str,
        worker_target: str = "workstation",
        task_inputs_provenance: TaskInputsProvenance = "worker_derived",
        requested_ttl_us: int = 3_600_000_000,
        target_scope: EffectiveTargetScope | None = None,
        allowed_orchestrator_signals: frozenset[str] = frozenset(),
        compiled_skill: Any = None,
    ) -> WorkflowRunLeaseRequest:
        effective_scope = target_scope or self.scope
        ttl_s = max(1, requested_ttl_us // 1_000_000)
        summary = self.render_display_summary(
            worker_target=worker_target,
            task_inputs_provenance=task_inputs_provenance,
            target_scope=effective_scope,
            lease_ttl_s=ttl_s,
            compiled_skill=compiled_skill,
        )
        return WorkflowRunLeaseRequest(
            workflow_id=self.workflow_id,
            spec_digest=self.spec_digest,
            workflow_plan_digest=self.workflow_plan_digest,
            semantics_version=self.semantics_version,
            route_kind=self.route_kind,
            instance_name=instance_name,
            owner_principal=owner_principal,
            owner_role=owner_role,
            autonomy=self.autonomy,
            requested_target_scope=effective_scope,
            run_parameters_digest=run_parameters_digest,
            reachable_effects=self.reachable_effects,
            lane_caps=LaneCaps(
                max_turns=self.limits.max_turns_per_run,
                max_review_rounds=self.limits.max_review_rounds_per_run,
                max_spawns=self.limits.max_spawns_per_run,
            ),
            max_decisions_spend_microusd=self.limits.max_decisions_spend_microusd,
            max_blind_check_spend_microusd=self.limits.max_blind_check_spend_microusd,
            requested_ttl_us=requested_ttl_us,
            run_id=run_id,
            inputs=dict(inputs),
            allowed_orchestrator_signals=allowed_orchestrator_signals,
            route_pools_digest=self.route_pools_digest,
            stage_contracts_digest=self.stage_contracts_digest,
            worker_target=worker_target,
            task_inputs_provenance=task_inputs_provenance,
            display_summary=summary,
        )


def _check_keys(table: Mapping[str, Any], allowed: frozenset[str], *, label: str) -> None:
    _check_closed_keys(table, allowed=allowed, section=label)


def _parse_field_spec(name: str, raw: object) -> StageFieldSpec:
    validate_opaque_id(name, label="field_name")
    if not isinstance(raw, Mapping):
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"Field {name!r} must be a table")
    _check_keys(raw, _FIELD_SPEC_KEYS, label=f"field.{name}")
    vtype = raw.get("value_type")
    if type(vtype) is not str or vtype not in VALID_VALUE_TYPES:
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"Invalid value_type for {name!r}")
    ws_read = require_strict_bool(raw.get("workspace_read", True), label=f"{name}.workspace_read")
    max_bytes = _parse_field_max_bytes(name, vtype, raw.get("max_bytes"))
    min_val, max_val = _parse_field_int_bounds(name, vtype, raw)
    enum_vals = _parse_field_enum_values(name, vtype, raw.get("enum_values"))
    return StageFieldSpec(
        name=name,
        value_type=vtype,  # type: ignore[arg-type]
        max_bytes=max_bytes,
        min_value=min_val,
        max_value=max_val,
        enum_values=enum_vals,
        workspace_read=ws_read,
    )


def _parse_field_max_bytes(name: str, vtype: str, raw: object) -> int | None:
    if vtype == "str":
        return require_strict_int(
            raw, label=f"{name}.max_bytes", min_value=1, max_value=MAX_STR_BINDING_BYTES
        )
    if raw is not None:
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"max_bytes only valid for str ({name!r})")
    return None


def _parse_field_int_bounds(
    name: str, vtype: str, raw: Mapping[str, Any]
) -> tuple[int | None, int | None]:
    raw_min = raw.get("min_value")
    raw_max = raw.get("max_value")
    if vtype != "int":
        if raw_min is not None or raw_max is not None:
            raise WorkflowSchemaError(
                _ERR_INVALID_SCHEMA, f"min_value/max_value only valid for int ({name!r})"
            )
        return None, None
    min_val = (
        require_strict_int(
            raw_min, label=f"{name}.min_value", min_value=MIN_JS_SAFE_INT, max_value=MAX_JS_SAFE_INT
        )
        if raw_min is not None
        else MIN_JS_SAFE_INT
    )
    max_val = (
        require_strict_int(
            raw_max, label=f"{name}.max_value", min_value=MIN_JS_SAFE_INT, max_value=MAX_JS_SAFE_INT
        )
        if raw_max is not None
        else MAX_JS_SAFE_INT
    )
    if min_val > max_val:
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"{name}.min_value exceeds max_value")
    return min_val, max_val


def _parse_field_enum_values(name: str, vtype: str, raw: object) -> tuple[str, ...]:
    if vtype != "enum":
        if raw is not None:
            raise WorkflowSchemaError(
                _ERR_INVALID_SCHEMA, f"enum_values only valid for enum ({name!r})"
            )
        return ()
    if not isinstance(raw, list) or not (1 <= len(raw) <= MAX_ENUM_VALUES):
        raise WorkflowSchemaError(
            _ERR_INVALID_SCHEMA, f"{name}.enum_values must be list of 1..{MAX_ENUM_VALUES}"
        )
    vals: list[str] = []
    seen: set[str] = set()
    for item in raw:
        token = validate_opaque_id(item, label=f"{name}.enum_values[]")
        if token in seen:
            raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"Duplicate enum value {token!r}")
        seen.add(token)
        vals.append(token)
    return tuple(vals)


def _parse_fields_map(raw: object, *, label: str) -> dict[str, StageFieldSpec]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping) or len(raw) > MAX_FIELDS_PER_CONTRACT:
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"{label} must be bounded table")
    return {k: _parse_field_spec(k, v) for k, v in sorted(raw.items())}


def _parse_bindings_map(raw: object, *, label: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping) or len(raw) > MAX_FIELDS_PER_CONTRACT:
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"{label} must be bounded table")
    out: dict[str, str] = {}
    for key, val in sorted(raw.items()):
        validate_opaque_id(key, label=f"{label}.key")
        out[key] = _require_str(val, label=f"{label}.{key}", max_bytes=256)
    return out


def _parse_single_pool_entry(
    item: object, *, idx: int, stage_id: str, seen_routes: set[str]
) -> RoutePoolEntry:
    if not isinstance(item, Mapping):
        raise WorkflowSchemaError(_ERR_ROUTE_POOL_INVALID, "route_pool entry must be table")
    _check_keys(item, _POOL_ENTRY_KEYS, label=f"{stage_id}.route_pool[{idx}]")
    rid = validate_route_id(item.get("route_id"))
    if rid in seen_routes:
        raise WorkflowSchemaError(_ERR_ROUTE_POOL_INVALID, f"Duplicate route_id {rid!r}")
    seen_routes.add(rid)
    eff = item.get("reasoning_effort")
    max_eff = item.get("max_reasoning_effort", eff)
    if type(eff) is not str or eff not in _REASONING_INDEX:
        raise WorkflowSchemaError(_ERR_ROUTE_POOL_INVALID, f"Invalid reasoning_effort {eff!r}")
    if type(max_eff) is not str or max_eff not in _REASONING_INDEX:
        raise WorkflowSchemaError(
            _ERR_ROUTE_POOL_INVALID, f"Invalid max_reasoning_effort {max_eff!r}"
        )
    if _REASONING_INDEX[eff] > _REASONING_INDEX[max_eff] or eff != max_eff:
        raise WorkflowSchemaError(
            _ERR_ROUTE_POOL_INVALID,
            "Under host_auto_fallback, reasoning_effort must equal max_reasoning_effort",
        )
    return RoutePoolEntry(
        route_id=rid,
        reasoning_effort=eff,
        max_reasoning_effort=max_eff,
        priority=idx,
    )


def _parse_stage_route_pool(
    raw: object,
    *,
    stage_id: str,
    branch_id: str | None,
    subagent_id: str | None,
) -> StageRoutePool:
    if not isinstance(raw, Mapping):
        raise WorkflowSchemaError(_ERR_ROUTE_POOL_INVALID, f"route_pool on {stage_id!r} required")
    _check_keys(raw, _POOL_KEYS, label=f"{stage_id}.route_pool")
    policy = raw.get("selection_policy", "host_auto_fallback")
    if policy != "host_auto_fallback":
        raise WorkflowSchemaError(
            _ERR_UNSUPPORTED_POLICY,
            f"Unsupported selection_policy {policy!r}: Wave 2C permits only 'host_auto_fallback'",
        )
    raw_entries = raw.get("entries")
    if not isinstance(raw_entries, list) or not (1 <= len(raw_entries) <= MAX_POOL_ENTRIES):
        raise WorkflowSchemaError(
            _ERR_ROUTE_POOL_INVALID, f"route_pool.entries must have 1..{MAX_POOL_ENTRIES} items"
        )
    seen_routes: set[str] = set()
    entries = tuple(
        _parse_single_pool_entry(item, idx=idx, stage_id=stage_id, seen_routes=seen_routes)
        for idx, item in enumerate(raw_entries)
    )
    slot_parts = [stage_id]
    if branch_id is not None:
        slot_parts.append(branch_id)
    if subagent_id is not None:
        slot_parts.append(f"subagent:{subagent_id}")
    return StageRoutePool(
        slot_id=":".join(slot_parts),
        stage_id=stage_id,
        branch_id=branch_id,
        subagent_id=subagent_id,
        selection_policy="host_auto_fallback",
        entries=entries,
    )


def _parse_subagent_pools(
    raw_pools: object,
    raw_max_spawns: object,
    *,
    stage_id: str,
    branch_id: str | None,
) -> tuple[dict[str, StageRoutePool], int]:
    if raw_pools is None:
        max_sp = require_strict_int(
            raw_max_spawns if raw_max_spawns is not None else 0,
            label=f"{stage_id}.max_subagent_spawns",
            min_value=0,
            max_value=0,
        )
        return {}, max_sp
    if not isinstance(raw_pools, Mapping) or not (1 <= len(raw_pools) <= MAX_SUBAGENT_POOLS):
        raise WorkflowSchemaError(
            _ERR_ROUTE_POOL_INVALID,
            f"subagent_pools must contain 1..{MAX_SUBAGENT_POOLS} named presets",
        )
    max_sp = require_strict_int(
        raw_max_spawns,
        label=f"{stage_id}.max_subagent_spawns",
        min_value=1,
        max_value=MAX_SUBAGENT_SPAWNS,
    )
    parsed: dict[str, StageRoutePool] = {}
    for sub_id, sub_raw in sorted(raw_pools.items()):
        validate_opaque_id(sub_id, label="subagent_id")
        parsed[sub_id] = _parse_stage_route_pool(
            sub_raw, stage_id=stage_id, branch_id=branch_id, subagent_id=sub_id
        )
    return parsed, max_sp


def _parse_parallel_branch(stage_id: str, raw: object) -> ParallelBranchSpec:
    if not isinstance(raw, Mapping):
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, "parallel branch must be table")
    _check_keys(raw, _BRANCH_KEYS, label=f"{stage_id}.branch")
    bid = raw.get("branch_id")
    if type(bid) is not str or _STATE_NAME_RE.fullmatch(bid) is None:
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"Invalid branch_id: {bid!r}")
    kind = raw.get("kind")
    if kind not in ("ship_lane", "scout_lane"):
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"Invalid branch kind: {kind!r}")
    max_turns = require_strict_int(
        raw.get("max_turns"), label=f"{stage_id}.{bid}.max_turns", min_value=1, max_value=256
    )
    pool = _parse_stage_route_pool(
        raw.get("route_pool"), stage_id=stage_id, branch_id=bid, subagent_id=None
    )
    sub_pools, max_sub = _parse_subagent_pools(
        raw.get("subagent_pools"),
        raw.get("max_subagent_spawns"),
        stage_id=stage_id,
        branch_id=bid,
    )
    return ParallelBranchSpec(
        branch_id=bid,
        kind=kind,
        max_turns=max_turns,
        route_pool=pool,
        subagent_pools=sub_pools,
        max_subagent_spawns=max_sub,
        inputs=_parse_fields_map(raw.get("inputs"), label=f"{stage_id}.{bid}.inputs"),
        outputs=_parse_fields_map(raw.get("outputs"), label=f"{stage_id}.{bid}.outputs"),
        bindings=_parse_bindings_map(raw.get("bindings"), label=f"{stage_id}.{bid}.bindings"),
    )


def _parse_transitions(raw: object, *, stage_id: str, kind: str) -> dict[str, str]:
    if kind == "terminal":
        if raw:
            raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"Terminal {stage_id!r} has transitions")
        return {}
    if not isinstance(raw, Mapping) or not raw:
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"Stage {stage_id!r} requires transitions")
    out: dict[str, str] = {}
    for outcome, target in sorted(raw.items()):
        if type(outcome) is not str or _STATE_NAME_RE.fullmatch(outcome) is None:
            raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"Invalid outcome {outcome!r}")
        if type(target) is not str or _STATE_NAME_RE.fullmatch(target) is None:
            raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"Invalid target {target!r}")
        out[outcome] = target
    return out


def _parse_string_list(raw: object, *, label: str, max_items: int = 16) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or len(raw) > max_items:
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"{label} must be bounded list")
    return tuple(_require_str(item, label=f"{label}[]", max_bytes=256) for item in raw)


def _parse_stage_v2(stage_id: str, raw: object) -> StageSpecV2:
    if _STATE_NAME_RE.fullmatch(stage_id) is None or not isinstance(raw, Mapping):
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"Invalid stage {stage_id!r}")
    _check_keys(raw, _STATE_COMMON_KEYS, label=f"states.{stage_id}")
    kind = raw.get("kind")
    if kind not in (
        "deterministic",
        "ship_lane",
        "scout_lane",
        "parallel_lanes",
        "human_gate_async",
        "terminal",
    ):
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"Unsupported stage kind {kind!r}")
    desc = _require_str(
        raw.get("description", ""),
        label=f"{stage_id}.description",
        max_bytes=MAX_DESCRIPTION_BYTES,
    ) if raw.get("description") else ""
    inputs = _parse_fields_map(raw.get("inputs"), label=f"{stage_id}.inputs")
    outputs = _parse_fields_map(raw.get("outputs"), label=f"{stage_id}.outputs")
    bindings = _parse_bindings_map(raw.get("bindings"), label=f"{stage_id}.bindings")
    transitions = _parse_transitions(raw.get("transitions"), stage_id=stage_id, kind=kind)
    guards = _parse_string_list(raw.get("when_guards"), label=f"{stage_id}.when_guards")
    ev_inputs = _parse_string_list(raw.get("evidence_inputs"), label=f"{stage_id}.evidence_inputs")
    return _build_stage_by_kind(
        stage_id=stage_id,
        kind=kind,
        raw=raw,
        desc=desc,
        inputs=inputs,
        outputs=outputs,
        bindings=bindings,
        transitions=transitions,
        guards=guards,
        ev_inputs=ev_inputs,
    )


def _build_stage_by_kind(
    *,
    stage_id: str,
    kind: StageKindV2,
    raw: Mapping[str, Any],
    desc: str,
    inputs: dict[str, StageFieldSpec],
    outputs: dict[str, StageFieldSpec],
    bindings: dict[str, str],
    transitions: dict[str, str],
    guards: tuple[str, ...],
    ev_inputs: tuple[str, ...],
) -> StageSpecV2:
    verify_profile: str | None = None
    max_turns = 0
    route_pool: StageRoutePool | None = None
    subagent_pools: dict[str, StageRoutePool] = {}
    max_subagent_spawns = 0
    branches: tuple[ParallelBranchSpec, ...] = ()
    join_policy: JoinPolicy = "all_succeeded"
    terminal_outcome: str | None = None
    template_ref: str | None = None

    if kind == "deterministic":
        vp = raw.get("verify_profile")
        if type(vp) is not str or vp not in VERIFY_PROFILE_ALLOWLIST:
            raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"Invalid verify_profile {vp!r}")
        verify_profile = vp
    elif kind in ("ship_lane", "scout_lane"):
        max_turns = require_strict_int(
            raw.get("max_turns"), label=f"{stage_id}.max_turns", min_value=1, max_value=256
        )
        route_pool = _parse_stage_route_pool(
            raw.get("route_pool"), stage_id=stage_id, branch_id=None, subagent_id=None
        )
        subagent_pools, max_subagent_spawns = _parse_subagent_pools(
            raw.get("subagent_pools"),
            raw.get("max_subagent_spawns"),
            stage_id=stage_id,
            branch_id=None,
        )
    elif kind == "parallel_lanes":
        if outputs:
            raise WorkflowSchemaError(
                _ERR_INVALID_SCHEMA,
                f"parallel_lanes stage {stage_id!r} cannot declare custom outputs",
            )
        branches, join_policy = _parse_parallel_stage_fields(stage_id, raw)
    elif kind == "terminal":
        to = raw.get("terminal_outcome")
        if to not in ("complete", "reject", "fail", "cancel"):
            raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"Invalid terminal_outcome {to!r}")
        terminal_outcome = to
    if raw.get("template_ref") is not None:
        template_ref = validate_opaque_id(raw.get("template_ref"), label=f"{stage_id}.template_ref")

    return StageSpecV2(
        stage_id=stage_id,
        kind=kind,
        description=desc,
        inputs=inputs,
        outputs=outputs,
        bindings=bindings,
        transitions=transitions,
        when_guards=guards,
        verify_profile=verify_profile,
        max_turns=max_turns,
        route_pool=route_pool,
        subagent_pools=subagent_pools,
        max_subagent_spawns=max_subagent_spawns,
        branches=branches,
        join_policy=join_policy,
        terminal_outcome=terminal_outcome,
        template_ref=template_ref,
        evidence_inputs=ev_inputs,
    )


def _parse_parallel_stage_fields(
    stage_id: str, raw: Mapping[str, Any]
) -> tuple[tuple[ParallelBranchSpec, ...], JoinPolicy]:
    raw_branches = raw.get("branches")
    if not isinstance(raw_branches, list) or not (
        MIN_PARALLEL_BRANCHES <= len(raw_branches) <= MAX_PARALLEL_BRANCHES
    ):
        raise WorkflowSchemaError(
            _ERR_INVALID_SCHEMA,
            f"parallel_lanes {stage_id!r} requires {MIN_PARALLEL_BRANCHES}..{MAX_PARALLEL_BRANCHES} branches",
        )
    parsed: list[ParallelBranchSpec] = []
    seen: set[str] = set()
    for item in raw_branches:
        br = _parse_parallel_branch(stage_id, item)
        if br.branch_id in seen:
            raise WorkflowSchemaError(
                _ERR_INVALID_SCHEMA, f"Duplicate branch_id {br.branch_id!r} in {stage_id!r}"
            )
        seen.add(br.branch_id)
        parsed.append(br)
    jp = raw.get("join_policy", "all_succeeded")
    if jp not in ("all_succeeded", "fail_fast"):
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"Invalid join_policy {jp!r}")
    return tuple(parsed), jp


def _parse_scope_v2(raw: object) -> EffectiveTargetScope:
    if not isinstance(raw, Mapping):
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, "scope table required")
    _check_keys(raw, _SCOPE_KEYS, label="scope")
    selector = raw.get("target_selector")
    if selector not in ("launched_targets", "bound_targets"):
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"Invalid target_selector {selector!r}")
    allow_remote = require_strict_bool(
        raw.get("allow_remote_workers", False), label="scope.allow_remote_workers"
    )
    raw_bound = raw.get("bound_targets", [])
    if not isinstance(raw_bound, list) or len(raw_bound) > 64:
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, "scope.bound_targets must be bounded list")
    bound: list[str] = []
    for item in raw_bound:
        worker = parse_bound_target_worker(item)
        if not allow_remote and worker != "workstation":
            raise WorkflowSchemaError(
                _ERR_INVALID_SCHEMA, "Remote bound_target requires allow_remote_workers=true"
            )
        bound.append(item)
    if (selector == "launched_targets") == bool(bound):
        raise WorkflowSchemaError(
            _ERR_INVALID_SCHEMA, "bound_targets must be non-empty iff target_selector=bound_targets"
        )
    return EffectiveTargetScope(
        target_selector=selector,
        bound_targets=tuple(sorted(set(bound))),
        allow_remote_workers=allow_remote,
    )


def _parse_limits_v2(raw: object) -> Wave2StatechartLimits:
    if not isinstance(raw, Mapping):
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, "limits table required")
    _check_keys(raw, _LIMITS_KEYS, label="limits")
    return Wave2StatechartLimits(
        max_turns_per_run=require_strict_int(
            raw.get("max_turns_per_run"), label="limits.max_turns_per_run", min_value=1, max_value=512
        ),
        max_review_rounds_per_run=require_strict_int(
            raw.get("max_review_rounds_per_run"),
            label="limits.max_review_rounds_per_run",
            min_value=0,
            max_value=64,
        ),
        max_spawns_per_run=require_strict_int(
            raw.get("max_spawns_per_run"),
            label="limits.max_spawns_per_run",
            min_value=1,
            max_value=64,
        ),
        max_decisions_spend_microusd=require_strict_int(
            raw.get("max_decisions_spend_microusd", 0),
            label="limits.max_decisions_spend_microusd",
            min_value=0,
        ),
        max_blind_check_spend_microusd=require_strict_int(
            raw.get("max_blind_check_spend_microusd", 0),
            label="limits.max_blind_check_spend_microusd",
            min_value=0,
        ),
    )


def _parse_orchestrator_skill_v2(raw_skill: object, wf_id: str) -> str | None:
    if raw_skill is None:
        return None
    if type(raw_skill) is not str:
        raise WorkflowSchemaError(
            ERR_UNSUPPORTED_ORCHESTRATOR_SKILL, "orchestrator_skill must be a string"
        )
    if raw_skill == "compiled":
        return raw_skill
    if raw_skill == _BUILTIN_V2_SKILL_ID and wf_id == _BUILTIN_V2_PIPELINE_ID:
        return raw_skill
    raise WorkflowSchemaError(
        ERR_UNSUPPORTED_ORCHESTRATOR_SKILL,
        f"Unsupported orchestrator_skill {raw_skill!r} for {wf_id!r}",
    )


def parse_and_validate_wave2_statechart_toml(toml_text: str) -> ParsedWave2StatechartSpec:
    """Parse and strictly validate a Wave 2C workflow@1 statechart TOML document."""
    if type(toml_text) is not str or not toml_text.strip():
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, "Workflow TOML must be non-empty str")
    check_no_control_or_bidi(toml_text, label="workflow_toml", allow_newlines=True)
    try:
        raw = tomllib.loads(toml_text)
    except tomllib.TOMLDecodeError as exc:
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"Invalid TOML: {exc}") from exc
    _check_keys(raw, _TOP_KEYS, label="workflow")
    if raw.get("schema") != "workflow@1" or raw.get("mode") != "statechart":
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, "Expected schema='workflow@1', mode='statechart'")
    wf_id = validate_workflow_id(raw.get("workflow_id"))
    wf_rev = require_strict_int(raw.get("workflow_rev"), label="workflow_rev", min_value=1)
    desc = (
        _require_str(raw.get("description"), label="description", max_bytes=MAX_DESCRIPTION_BYTES)
        if raw.get("description")
        else ""
    )
    autonomy = raw.get("autonomy")
    if autonomy not in ("observe_only", "nudge_bounded", "orchestrator_signal"):
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"Invalid autonomy {autonomy!r}")
    survives_restart = require_strict_bool(raw.get("survives_restart", True), label="survives_restart")
    orchestrator_skill = _parse_orchestrator_skill_v2(raw.get("orchestrator_skill"), wf_id)
    scope = _parse_scope_v2(raw.get("scope"))
    limits = _parse_limits_v2(raw.get("limits"))
    raw_templates = raw.get("templates", {})
    if not isinstance(raw_templates, Mapping) or len(raw_templates) > 16:
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, "templates must be bounded table")
    templates = {
        validate_opaque_id(k, label="template_id"): _require_str(
            v, label=f"templates.{k}", max_bytes=2048, allow_newlines=True
        )
        for k, v in sorted(raw_templates.items())
    }
    raw_states = raw.get("states")
    if not isinstance(raw_states, Mapping) or not (1 <= len(raw_states) <= MAX_STATES_V2):
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, "states table must have 1..32 stages")
    states = {sid: _parse_stage_v2(sid, sraw) for sid, sraw in sorted(raw_states.items())}
    initial = raw.get("initial_state")
    if type(initial) is not str or initial not in states:
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, f"Invalid initial_state {initial!r}")
    spec_digest = domain_sha256(SPEC_DIGEST_DOMAIN, toml_text)
    return ParsedWave2StatechartSpec(
        workflow_id=wf_id,
        workflow_rev=wf_rev,
        description=desc,
        autonomy=autonomy,
        initial_state=initial,
        survives_restart=survives_restart,
        scope=scope,
        limits=limits,
        templates=templates,
        states=states,
        spec_digest=spec_digest,
        orchestrator_skill=orchestrator_skill,
    )


def _compute_reachability(states: Mapping[str, StageSpecV2]) -> dict[str, set[str]]:
    """Compute transitive reachable set from every state (for upstream/cycle checks)."""
    for stage in states.values():
        for dst in stage.transitions.values():
            if dst not in states:
                raise WorkflowSchemaError(
                    _ERR_INVALID_SCHEMA, f"Unknown transition target {dst!r} from {stage.stage_id!r}"
                )
    reachable_from: dict[str, set[str]] = {}
    for sid in states:
        seen: set[str] = set()
        stack = list(states[sid].transitions.values())
        while stack:
            cur = stack.pop()
            if cur not in seen:
                seen.add(cur)
                stack.extend(states[cur].transitions.values())
        reachable_from[sid] = seen
    return reachable_from


def _assign_stage_output_provenances(
    states: Mapping[str, StageSpecV2]
) -> dict[str, tuple[StageFieldSpec, Provenance]]:
    """Assign origin-and-chooser provenance to every declared stage/branch output."""
    registry: dict[str, tuple[StageFieldSpec, Provenance]] = {}
    for sid, stage in sorted(states.items()):
        for out_key, fspec in sorted(stage.outputs.items()):
            prov = _output_provenance_for_stage(stage.kind, fspec)
            registry[f"stages.{sid}.{out_key}"] = (fspec, prov)
        if stage.kind == "parallel_lanes":
            _register_parallel_outputs(stage, registry)
    return registry


def _output_provenance_for_stage(kind: StageKindV2, fspec: StageFieldSpec) -> Provenance:
    if kind in ("ship_lane", "scout_lane"):
        return "worker_derived"
    if kind == "deterministic":
        if fspec.value_type == "str" or fspec.workspace_read:
            return "worker_derived"
        return "host_verified"
    if kind == "human_gate_async":
        if fspec.value_type == "str":
            return "operator_input"
        return "host_verified"
    return "authored_inert"


def _register_parallel_outputs(
    stage: StageSpecV2,
    registry: dict[str, tuple[StageFieldSpec, Provenance]],
) -> None:
    has_ship = any(b.kind == "ship_lane" for b in stage.branches)
    if has_ship:
        for oid_name in ("merged_commit_sha", "merged_tree_oid"):
            registry.setdefault(
                f"stages.{stage.stage_id}.{oid_name}",
                (StageFieldSpec(name=oid_name, value_type="git_oid"), "host_verified"),
            )
    for br in stage.branches:
        for out_key, fspec in sorted(br.outputs.items()):
            registry[f"parallel.{stage.stage_id}.{br.branch_id}.{out_key}"] = (
                fspec,
                "worker_derived",
            )


def _resolve_source_field(
    source_ref: str,
    consumer_stage_id: str,
    *,
    reachable_from: Mapping[str, set[str]],
    output_registry: Mapping[str, tuple[StageFieldSpec, Provenance]],
) -> tuple[StageFieldSpec, Provenance]:
    if source_ref.startswith(_RUN_INPUTS_PREFIX):
        key = source_ref[len(_RUN_INPUTS_PREFIX) :]
        if key not in ALL_RUN_INPUTS:
            raise WorkflowSchemaError(_ERR_INVALID_BINDING, f"Unknown run_input {source_ref!r}")
        if key == "base_commit_sha":
            return StageFieldSpec(name=key, value_type="git_oid"), "host_verified"
        if key in HOST_VERIFIED_RUN_INPUTS:
            return StageFieldSpec(name=key, value_type="ref_id"), "host_verified"
        # Conservatively analyze text run_inputs as worker_derived at compile time
        # (runtime refines to operator_input vs worker_derived via task_inputs_provenance).
        return (
            StageFieldSpec(name=key, value_type="str", max_bytes=MAX_STR_BINDING_BYTES),
            "worker_derived",
        )
    producer_id = _producer_stage_id_for_output_ref(source_ref)
    if producer_id is None:
        raise WorkflowSchemaError(_ERR_INVALID_BINDING, f"Invalid binding source {source_ref!r}")
    if source_ref not in output_registry:
        raise WorkflowSchemaError(_ERR_INVALID_BINDING, f"Undeclared output {source_ref!r}")
    if (
        producer_id == consumer_stage_id
        or consumer_stage_id not in reachable_from.get(producer_id, set())
        or producer_id in reachable_from.get(consumer_stage_id, set())
    ):
        raise WorkflowSchemaError(
            _ERR_INVALID_BINDING,
            f"Binding {source_ref!r} is not strictly upstream of {consumer_stage_id!r}",
        )
    return output_registry[source_ref]


def _check_field_type_compatibility(
    src: StageFieldSpec, dst: StageFieldSpec, *, label: str
) -> None:
    if src.value_type != dst.value_type:
        raise WorkflowSchemaError(
            _ERR_INVALID_BINDING,
            f"Type mismatch on {label}: {src.value_type} != {dst.value_type}",
        )
    if src.value_type == "str":
        if (src.max_bytes or MAX_STR_BINDING_BYTES) > (dst.max_bytes or 0):
            raise WorkflowSchemaError(
                _ERR_INVALID_BINDING, f"max_bytes overflow on {label}"
            )
    elif src.value_type == "int":
        if (src.min_value is not None and dst.min_value is not None and src.min_value < dst.min_value) or (
            src.max_value is not None and dst.max_value is not None and src.max_value > dst.max_value
        ):
            raise WorkflowSchemaError(_ERR_INVALID_BINDING, f"int bounds overflow on {label}")
    elif src.value_type == "enum" and not set(src.enum_values).issubset(set(dst.enum_values)):
        raise WorkflowSchemaError(_ERR_INVALID_BINDING, f"enum subset violation on {label}")


def _enforce_recipient_matrix(
    *,
    recipient_kind: StageKindV2 | BranchKindV2,
    input_key: str,
    provenance: Provenance,
    evidence_inputs: tuple[str, ...] = (),
) -> bool:
    """Enforce default-deny recipient matrix; return True if nonce framing is required."""
    if recipient_kind in ("ship_lane", "scout_lane"):
        return provenance == "worker_derived"
    if recipient_kind == "deterministic":
        if provenance != "host_verified" or input_key not in DETERMINISTIC_HOST_PIN_INPUTS:
            raise WorkflowPolicyError(
                _ERR_DISALLOWED_RECIPIENT,
                f"Deterministic stage forbids {provenance} binding into {input_key!r}",
            )
        return False
    if recipient_kind == "human_gate_async":
        if input_key in HUMAN_GATE_HOST_PIN_FIELDS:
            if provenance != "host_verified":
                raise WorkflowPolicyError(
                    _ERR_DISALLOWED_RECIPIENT,
                    f"human_gate_async pin {input_key!r} strictly requires host_verified",
                )
            return False
        if input_key not in evidence_inputs:
            raise WorkflowPolicyError(
                _ERR_DISALLOWED_RECIPIENT,
                f"human_gate_async input {input_key!r} must be a declared pin or evidence_input",
            )
        return False
    raise WorkflowPolicyError(
        _ERR_DISALLOWED_RECIPIENT,
        f"Stage kind {recipient_kind!r} does not accept bindings ({input_key!r})",
    )


def _record_resolved_owner_bindings(
    owner_key: str,
    bindings: tuple[StageBindingSpec, ...],
    resolved: dict[str, tuple[StageBindingSpec, ...]],
    worker_prompt_bindings: list[str],
) -> None:
    if not bindings:
        return
    resolved[owner_key] = bindings
    for b in bindings:
        if b.nonce_framed:
            worker_prompt_bindings.append(f"{owner_key}.{b.input_key}<-{b.source_ref}")


def _validate_stage_bindings_and_guards(
    spec: ParsedWave2StatechartSpec,
    reachable_from: Mapping[str, set[str]],
    output_registry: Mapping[str, tuple[StageFieldSpec, Provenance]],
) -> tuple[dict[str, tuple[StageBindingSpec, ...]], tuple[str, ...]]:
    for tpl_id, tpl_text in sorted(spec.templates.items()):
        _validate_template_placeholders(
            tpl_id,
            tpl_text,
            consumer_stage_id=None,
            reachable_from=reachable_from,
            output_registry=output_registry,
        )
    resolved: dict[str, tuple[StageBindingSpec, ...]] = {}
    worker_prompt_bindings: list[str] = []
    for sid, stage in sorted(spec.states.items()):
        _validate_stage_guards(stage, reachable_from, output_registry)
        _validate_stage_template(stage, spec, reachable_from, output_registry)
        stage_bindings = _resolve_binding_set(
            stage_id=sid,
            recipient_kind=stage.kind,
            inputs=stage.inputs,
            bindings=stage.bindings,
            evidence_inputs=stage.evidence_inputs,
            reachable_from=reachable_from,
            output_registry=output_registry,
        )
        _record_resolved_owner_bindings(sid, stage_bindings, resolved, worker_prompt_bindings)
        for br in stage.branches:
            br_bindings = _resolve_binding_set(
                stage_id=sid,
                recipient_kind=br.kind,
                inputs=br.inputs,
                bindings=br.bindings,
                evidence_inputs=(),
                reachable_from=reachable_from,
                output_registry=output_registry,
            )
            _record_resolved_owner_bindings(
                f"{sid}:{br.branch_id}", br_bindings, resolved, worker_prompt_bindings
            )
    return resolved, tuple(sorted(worker_prompt_bindings))


def _producer_stage_id_for_output_ref(source_ref: str) -> str | None:
    parts = source_ref.split(".")
    if len(parts) == 3 and parts[0] == "stages":
        return parts[1]
    if len(parts) == 4 and parts[0] == "parallel":
        return parts[1]
    return None


def _assert_upstream_reachable(
    source_ref: str,
    consumer_stage_id: str,
    reachable_from: Mapping[str, set[str]],
) -> None:
    producer_id = _producer_stage_id_for_output_ref(source_ref)
    if (
        producer_id is None
        or producer_id == consumer_stage_id
        or consumer_stage_id not in reachable_from.get(producer_id, set())
    ):
        raise WorkflowSchemaError(
            _ERR_INVALID_BINDING,
            f"Reference {source_ref!r} is not upstream-reachable from {consumer_stage_id!r}",
        )


def _validate_stage_guards(
    stage: StageSpecV2,
    reachable_from: Mapping[str, set[str]],
    output_registry: Mapping[str, tuple[StageFieldSpec, Provenance]],
) -> None:
    for guard_ref in stage.when_guards:
        if guard_ref.startswith(_RUN_INPUTS_PREFIX):
            key = guard_ref[len(_RUN_INPUTS_PREFIX) :]
            if key not in HOST_VERIFIED_RUN_INPUTS:
                raise WorkflowPolicyError(
                    _ERR_DISALLOWED_GUARD,
                    f"Transition guard forbids non-host_verified input {guard_ref!r}",
                )
        elif guard_ref in output_registry:
            _, prov = output_registry[guard_ref]
            if prov != "host_verified":
                raise WorkflowPolicyError(
                    _ERR_DISALLOWED_GUARD,
                    f"Transition guard forbids {prov} output {guard_ref!r}",
                )
            _assert_upstream_reachable(guard_ref, stage.stage_id, reachable_from)
        else:
            raise WorkflowSchemaError(
                _ERR_INVALID_BINDING, f"Unknown transition guard reference {guard_ref!r}"
            )


def _validate_one_template_field(
    tpl_id: str,
    field_name: str,
    format_spec: str | None,
    conversion: str | None,
    *,
    consumer_stage_id: str | None,
    reachable_from: Mapping[str, set[str]],
    output_registry: Mapping[str, tuple[StageFieldSpec, Provenance]],
) -> None:
    if (
        conversion is not None
        or format_spec != ""
        or _TEMPLATE_FIELD_RE.fullmatch(field_name) is None
    ):
        raise WorkflowPolicyError(
            _ERR_DISALLOWED_RECIPIENT,
            f"Template {tpl_id!r} forbids conversion, format spec, or complex placeholder {field_name!r}",
        )
    if field_name in HOST_VERIFIED_RUN_INPUTS or (
        field_name.startswith(_RUN_INPUTS_PREFIX)
        and field_name[len(_RUN_INPUTS_PREFIX) :] in HOST_VERIFIED_RUN_INPUTS
    ):
        return
    if field_name in output_registry and output_registry[field_name][1] == "host_verified":
        if consumer_stage_id is not None:
            _assert_upstream_reachable(field_name, consumer_stage_id, reachable_from)
        return
    raise WorkflowPolicyError(
        _ERR_DISALLOWED_RECIPIENT,
        f"Template {tpl_id!r} forbids non-host_verified placeholder {field_name!r}",
    )


def _validate_template_placeholders(
    tpl_id: str,
    tpl_text: str,
    *,
    consumer_stage_id: str | None,
    reachable_from: Mapping[str, set[str]],
    output_registry: Mapping[str, tuple[StageFieldSpec, Provenance]],
) -> None:
    try:
        parsed = list(string.Formatter().parse(tpl_text))
    except ValueError as exc:
        raise WorkflowSchemaError(
            _ERR_INVALID_SCHEMA, f"Malformed format syntax in template {tpl_id!r}"
        ) from exc
    for _, field_name, format_spec, conversion in parsed:
        if field_name is None:
            continue
        _validate_one_template_field(
            tpl_id,
            field_name,
            format_spec,
            conversion,
            consumer_stage_id=consumer_stage_id,
            reachable_from=reachable_from,
            output_registry=output_registry,
        )


def _validate_stage_template(
    stage: StageSpecV2,
    spec: ParsedWave2StatechartSpec,
    reachable_from: Mapping[str, set[str]],
    output_registry: Mapping[str, tuple[StageFieldSpec, Provenance]],
) -> None:
    if stage.template_ref is None:
        return
    if stage.template_ref not in spec.templates:
        raise WorkflowSchemaError(
            _ERR_INVALID_SCHEMA, f"Unknown template_ref {stage.template_ref!r}"
        )
    _validate_template_placeholders(
        stage.template_ref,
        spec.templates[stage.template_ref],
        consumer_stage_id=stage.stage_id,
        reachable_from=reachable_from,
        output_registry=output_registry,
    )


def _resolve_binding_set(
    *,
    stage_id: str,
    recipient_kind: StageKindV2 | BranchKindV2,
    inputs: Mapping[str, StageFieldSpec],
    bindings: Mapping[str, str],
    evidence_inputs: tuple[str, ...],
    reachable_from: Mapping[str, set[str]],
    output_registry: Mapping[str, tuple[StageFieldSpec, Provenance]],
) -> tuple[StageBindingSpec, ...]:
    if set(bindings.keys()) != set(inputs.keys()):
        raise WorkflowSchemaError(
            _ERR_INVALID_BINDING,
            f"Bindings on {stage_id!r} must exactly match declared inputs",
        )
    out: list[StageBindingSpec] = []
    for key in sorted(inputs.keys()):
        dst = inputs[key]
        src_ref = bindings[key]
        src, prov = _resolve_source_field(
            src_ref,
            stage_id,
            reachable_from=reachable_from,
            output_registry=output_registry,
        )
        _check_field_type_compatibility(src, dst, label=f"{stage_id}.{key}")
        nonce_framed = _enforce_recipient_matrix(
            recipient_kind=recipient_kind,
            input_key=key,
            provenance=prov,
            evidence_inputs=evidence_inputs,
        )
        out.append(
            StageBindingSpec(
                input_key=key,
                source_ref=src_ref,
                value_type=dst.value_type,
                provenance=prov,
                max_bytes=dst.max_bytes,
                nonce_framed=nonce_framed,
            )
        )
    return tuple(out)


def _validate_pool_and_collect(
    pool: StageRoutePool,
    *,
    expected_capability: StageCapability,
    catalog: StageRouteCatalogPort,
) -> tuple[bool, int]:
    """Validate one pool against catalog; return (has_live_route, max_unit_cost)."""
    has_live = False
    max_cost = 0
    for entry in pool.entries:
        cat = catalog.get_route(entry.route_id)
        if cat is None:
            raise WorkflowSchemaError(
                _ERR_ROUTE_POOL_INVALID, f"Unknown route_id {entry.route_id!r} in catalog"
            )
        if cat.capability != expected_capability:
            raise WorkflowSchemaError(
                _ERR_ROUTE_POOL_INVALID,
                f"Route {entry.route_id!r} capability {cat.capability!r} != {expected_capability!r}",
            )
        if entry.reasoning_effort not in cat.supported_reasoning_efforts:
            raise WorkflowSchemaError(
                _ERR_ROUTE_POOL_INVALID,
                f"Effort {entry.reasoning_effort!r} unsupported by {entry.route_id!r}",
            )
        if cat.egress_kind == "live_upstream":
            has_live = True
        max_cost = max(max_cost, cat.estimated_unit_cost_microusd)
    return has_live, max_cost


def _collect_effects_pools_and_caps(
    spec: ParsedWave2StatechartSpec,
    catalog: StageRouteCatalogPort,
) -> tuple[frozenset[str], dict[str, StageRoutePool], RouteKindLiteral, int, int, int]:
    effects: set[str] = {"read_metrics", "update_health_projection"}
    pools: dict[str, StageRoutePool] = {}
    has_live = False
    parallel_max = 0
    max_subagents = 0
    max_unit_cost = 0
    for stage in spec.states.values():
        s_live, s_cost, s_par, s_sub = _inspect_stage_effects_and_pools(
            stage, spec.limits, catalog, effects, pools
        )
        has_live = has_live or s_live
        max_unit_cost = max(max_unit_cost, s_cost)
        parallel_max = max(parallel_max, s_par)
        max_subagents = max(max_subagents, s_sub)
    if spec.autonomy == "observe_only" and not effects <= OBSERVE_ONLY_ALLOWED_EFFECTS:
        raise WorkflowPolicyError(
            "OBSERVE_ONLY_EFFECT_FORBIDDEN",
            "observe_only statechart may only declare OBSERVE_ONLY_ALLOWED_EFFECTS",
        )
    worst_case_spend = (
        max_unit_cost * spec.limits.max_turns_per_run
        + spec.limits.max_decisions_spend_microusd
        + spec.limits.max_blind_check_spend_microusd
    )
    route_kind: RouteKindLiteral = "live" if has_live else "synthetic"
    return (
        frozenset(effects),
        pools,
        route_kind,
        parallel_max,
        max_subagents,
        worst_case_spend,
    )


def _inspect_stage_effects_and_pools(
    stage: StageSpecV2,
    limits: Wave2StatechartLimits,
    catalog: StageRouteCatalogPort,
    effects: set[str],
    pools: dict[str, StageRoutePool],
) -> tuple[bool, int, int, int]:
    has_live = False
    max_cost = 0
    parallel_max = 0
    sub_total = 0
    if stage.kind == "deterministic":
        effects.add("run_safe_verify")
    elif stage.kind == "human_gate_async":
        effects.add("post_human_gate")
    elif stage.kind == "terminal":
        effects.add(f"terminal_{stage.terminal_outcome}")
    elif stage.kind in ("ship_lane", "scout_lane"):
        has_live, max_cost, sub_total = _inspect_single_lane_stage(
            stage, limits, catalog, effects, pools
        )
    else:
        has_live, max_cost, parallel_max, sub_total = _inspect_parallel_stage(
            stage, limits, catalog, effects, pools
        )
    return has_live, max_cost, parallel_max, sub_total


def _inspect_single_lane_stage(
    stage: StageSpecV2,
    limits: Wave2StatechartLimits,
    catalog: StageRouteCatalogPort,
    effects: set[str],
    pools: dict[str, StageRoutePool],
) -> tuple[bool, int, int]:
    if stage.max_turns > limits.max_turns_per_run:
        raise WorkflowPolicyError(
            "STAGE_EXCEEDS_RUN_TURN_CAP",
            f"Stage {stage.stage_id!r} max_turns exceeds max_turns_per_run",
        )
    if stage.max_subagent_spawns > limits.max_spawns_per_run:
        raise WorkflowPolicyError(
            "SUBAGENT_EXCEEDS_SPAWN_CAP",
            f"Stage {stage.stage_id!r} max_subagent_spawns exceeds max_spawns_per_run",
        )
    effects.add("acquire_lane_lease")
    effects.add("spawn_scout_lane" if stage.kind == "scout_lane" else "spawn_lane")
    cap: StageCapability = "scout_lane" if stage.kind == "scout_lane" else "code_lane"
    assert stage.route_pool is not None
    live, cost = _validate_pool_and_collect(stage.route_pool, expected_capability=cap, catalog=catalog)
    pools[stage.route_pool.slot_id] = stage.route_pool
    for sub_pool in stage.subagent_pools.values():
        s_live, s_cost = _validate_pool_and_collect(
            sub_pool, expected_capability="subagent", catalog=catalog
        )
        live = live or s_live
        cost = max(cost, s_cost)
        pools[sub_pool.slot_id] = sub_pool
    return live, cost, stage.max_subagent_spawns


def _inspect_parallel_stage(
    stage: StageSpecV2,
    limits: Wave2StatechartLimits,
    catalog: StageRouteCatalogPort,
    effects: set[str],
    pools: dict[str, StageRoutePool],
) -> tuple[bool, int, int, int]:
    total_turns = sum(br.max_turns for br in stage.branches)
    total_sub = sum(br.max_subagent_spawns for br in stage.branches)
    if total_turns > limits.max_turns_per_run:
        raise WorkflowPolicyError(
            "PARALLEL_EXCEEDS_RUN_TURN_CAP",
            f"parallel_lanes {stage.stage_id!r} sum(max_turns) exceeds max_turns_per_run",
        )
    if len(stage.branches) + total_sub > limits.max_spawns_per_run:
        raise WorkflowPolicyError(
            "PARALLEL_EXCEEDS_SPAWN_CAP",
            f"parallel_lanes {stage.stage_id!r} branch+subagent spawns exceed max_spawns_per_run",
        )
    effects.add("acquire_lane_lease")
    live = False
    cost = 0
    for br in stage.branches:
        effects.add("spawn_scout_lane" if br.kind == "scout_lane" else "spawn_lane")
        cap: StageCapability = "scout_lane" if br.kind == "scout_lane" else "code_lane"
        b_live, b_cost = _validate_pool_and_collect(
            br.route_pool, expected_capability=cap, catalog=catalog
        )
        live = live or b_live
        cost = max(cost, b_cost)
        pools[br.route_pool.slot_id] = br.route_pool
        for sub_pool in br.subagent_pools.values():
            s_live, s_cost = _validate_pool_and_collect(
                sub_pool, expected_capability="subagent", catalog=catalog
            )
            live = live or s_live
            cost = max(cost, s_cost)
            pools[sub_pool.slot_id] = sub_pool
    return live, cost, len(stage.branches), total_sub


def _canonical_parallel_branch_dict(br: ParallelBranchSpec) -> dict[str, Any]:
    return {
        "bindings": dict(sorted(br.bindings.items())),
        "branch_id": br.branch_id,
        "inputs": {k: f.to_canonical_dict() for k, f in sorted(br.inputs.items())},
        "kind": br.kind,
        "max_subagent_spawns": br.max_subagent_spawns,
        "max_turns": br.max_turns,
        "outputs": {k: f.to_canonical_dict() for k, f in sorted(br.outputs.items())},
        "route_pool_slot_id": br.route_pool.slot_id,
        "subagent_pool_slot_ids": sorted(sp.slot_id for sp in br.subagent_pools.values()),
    }


def _canonical_stage_contract_dict(st: StageSpecV2) -> dict[str, Any]:
    return {
        "bindings": dict(sorted(st.bindings.items())),
        "branches": [_canonical_parallel_branch_dict(br) for br in st.branches],
        "description": st.description,
        "evidence_inputs": list(st.evidence_inputs),
        "inputs": {k: f.to_canonical_dict() for k, f in sorted(st.inputs.items())},
        "join_policy": st.join_policy,
        "kind": st.kind,
        "max_subagent_spawns": st.max_subagent_spawns,
        "max_turns": st.max_turns,
        "outputs": {k: f.to_canonical_dict() for k, f in sorted(st.outputs.items())},
        "route_pool_slot_id": None if st.route_pool is None else st.route_pool.slot_id,
        "stage_id": st.stage_id,
        "subagent_pool_slot_ids": sorted(sp.slot_id for sp in st.subagent_pools.values()),
        "template_ref": st.template_ref,
        "terminal_outcome": st.terminal_outcome,
        "transitions": dict(sorted(st.transitions.items())),
        "verify_profile": st.verify_profile,
        "when_guards": list(st.when_guards),
    }


def compute_wave2_stage_contracts_digest(
    stages: Mapping[str, StageSpecV2],
    resolved_bindings: Mapping[str, tuple[StageBindingSpec, ...]],
) -> str:
    """Compute canonical domain-separated digest over 100% of Wave 2 stage and branch contracts."""
    contracts_canonical = {
        "bindings": {
            k: [b.to_canonical_dict() for b in v] for k, v in sorted(resolved_bindings.items())
        },
        "stages": {sid: _canonical_stage_contract_dict(st) for sid, st in sorted(stages.items())},
    }
    return domain_sha256(STAGE_CONTRACTS_DIGEST_DOMAIN, contracts_canonical)


def _ct_utf8_eq(actual: object, expected: str) -> bool:
    if type(actual) is not str:
        return False
    try:
        return hmac.compare_digest(actual.encode("utf-8"), expected.encode("utf-8"))
    except UnicodeEncodeError:
        return False


def verify_wave2_derived_plan_fields(plan: CompiledWave2StatechartPlan) -> None:
    """Verify stages/bindings match plan digests and derived output/prompt fields match stages & bindings."""
    expected_stage_digest = compute_wave2_stage_contracts_digest(plan.stages, plan.resolved_bindings)
    if not _ct_utf8_eq(plan.stage_contracts_digest, expected_stage_digest):
        raise WorkflowPolicyError(
            ERR_PLAN_DIGEST_MISMATCH,
            "Compiled Wave 2 plan stages/bindings disagree with stage_contracts_digest",
        )
    if not isinstance(plan.plan_body, Mapping) or not _ct_utf8_eq(
        plan.plan_body.get("stage_contracts_digest"), expected_stage_digest
    ):
        raise WorkflowPolicyError(
            ERR_PLAN_DIGEST_MISMATCH,
            "Compiled Wave 2 plan_body disagrees with stage_contracts_digest",
        )
    try:
        recomputed_plan_digest = domain_sha256(PLAN_DIGEST_DOMAIN, dict(plan.plan_body))
    except (TypeError, ValueError) as exc:
        raise WorkflowPolicyError(ERR_PLAN_DIGEST_MISMATCH, f"Non-canonical plan_body: {exc}") from exc
    if not _ct_utf8_eq(plan.workflow_plan_digest, recomputed_plan_digest):
        raise WorkflowPolicyError(
            ERR_PLAN_DIGEST_MISMATCH,
            "Compiled Wave 2 plan_body disagrees with workflow_plan_digest",
        )
    output_registry = _assign_stage_output_provenances(plan.stages)
    expected_output_provs = {k: v[1] for k, v in sorted(output_registry.items())}
    expected_output_fields = {k: v[0] for k, v in sorted(output_registry.items())}
    expected_prompt_bindings = tuple(
        sorted(
            f"{owner_key}.{b.input_key}<-{b.source_ref}"
            for owner_key, blist in plan.resolved_bindings.items()
            for b in blist
            if b.nonce_framed
        )
    )
    if (
        not isinstance(plan.output_fields, Mapping)
        or dict(plan.output_fields) != expected_output_fields
        or not isinstance(plan.output_provenances, Mapping)
        or dict(plan.output_provenances) != expected_output_provs
        or type(plan.worker_derived_prompt_bindings) is not tuple
        or plan.worker_derived_prompt_bindings != expected_prompt_bindings
    ):
        raise WorkflowPolicyError(
            ERR_PLAN_DIGEST_MISMATCH,
            "Compiled Wave 2 plan derived fields (output_fields, output_provenances, "
            "or worker_derived_prompt_bindings) disagree with stages or resolved_bindings",
        )


def compile_wave2_statechart_plan(
    toml_text: str,
    *,
    catalog: StageRouteCatalogPort | None = None,
) -> CompiledWave2StatechartPlan:
    """Pure, side-effect-free Wave 2C statechart compiler."""
    active_catalog = catalog if catalog is not None else build_wave2c_offline_catalog()
    spec = parse_and_validate_wave2_statechart_toml(toml_text)
    reachable_from = _compute_reachability(spec.states)
    output_registry = _assign_stage_output_provenances(spec.states)
    resolved_bindings, worker_prompt_bindings = _validate_stage_bindings_and_guards(
        spec, reachable_from, output_registry
    )
    (
        effects,
        pools,
        route_kind,
        parallel_max,
        max_subagents,
        worst_case_spend,
    ) = _collect_effects_pools_and_caps(spec, active_catalog)

    stage_contracts_digest = compute_wave2_stage_contracts_digest(spec.states, resolved_bindings)
    pools_canonical = {
        slot_id: pool.to_canonical_dict(active_catalog) for slot_id, pool in sorted(pools.items())
    }
    route_pools_digest = domain_sha256(STATECHART_ROUTE_POOLS_DIGEST_DOMAIN, pools_canonical)

    plan_body: dict[str, Any] = {
        "autonomy": spec.autonomy,
        "description": spec.description,
        "initial_state": spec.initial_state,
        "limits": spec.limits.to_canonical_dict(),
        "parallel_max_branches": parallel_max,
        "reachable_effects": sorted(effects),
        "route_kind": route_kind,
        "route_pools_digest": route_pools_digest,
        "scope": spec.scope.to_canonical_dict(),
        "semantics_version": SEMANTICS_VERSION_WAVE2_STATECHART,
        "spec_digest": spec.spec_digest,
        "stage_contracts_digest": stage_contracts_digest,
        "survives_restart": spec.survives_restart,
        "workflow_id": spec.workflow_id,
        "workflow_rev": spec.workflow_rev,
        "worst_case_spend_microusd": worst_case_spend,
    }
    if spec.orchestrator_skill is not None:
        plan_body["orchestrator_skill"] = spec.orchestrator_skill
    workflow_plan_digest = domain_sha256(PLAN_DIGEST_DOMAIN, plan_body)
    output_provs = {k: v[1] for k, v in sorted(output_registry.items())}
    output_fields = {k: v[0] for k, v in sorted(output_registry.items())}
    return CompiledWave2StatechartPlan(
        workflow_id=spec.workflow_id,
        workflow_rev=spec.workflow_rev,
        description=spec.description,
        spec_digest=spec.spec_digest,
        workflow_plan_digest=workflow_plan_digest,
        stage_contracts_digest=stage_contracts_digest,
        route_pools_digest=route_pools_digest,
        semantics_version=SEMANTICS_VERSION_WAVE2_STATECHART,
        route_kind=route_kind,
        autonomy=spec.autonomy,
        initial_state=spec.initial_state,
        survives_restart=spec.survives_restart,
        scope=spec.scope,
        limits=spec.limits,
        reachable_effects=effects,
        stages=spec.states,
        resolved_bindings=resolved_bindings,
        route_pools=pools,
        output_provenances=output_provs,
        output_fields=output_fields,
        parallel_max_branches=parallel_max,
        max_subagent_spawns_total=max_subagents,
        worst_case_spend_microusd=worst_case_spend,
        worker_derived_prompt_bindings=worker_prompt_bindings,
        plan_body=plan_body,
    )


def _ct_str_eq(left: object, right: object) -> bool:
    return (
        type(left) is str
        and type(right) is str
        and left.isascii()
        and right.isascii()
        and hmac.compare_digest(left, right)
    )


def _no_duplicate_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"Duplicate JSON object key: {key!r}")
        out[key] = value
    return out


def _reject_non_finite_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token!r}")


def _check_wave2_shared_parity(doc: Mapping[str, Any], body: Mapping[str, Any]) -> bool:
    for key in WAVE2_LOCK_BODY_SHARED_KEYS:
        if key not in doc or key not in body:
            return False
        try:
            if canonical_json_bytes(doc[key]) != canonical_json_bytes(body[key]):
                return False
        except (TypeError, ValueError):
            return False
    return True


def _verify_wave2_skill_envelope(
    doc: Mapping[str, Any],
    body: Mapping[str, Any],
    *,
    expected_plan_digest: str,
    expected_workflow_id: str,
    expected_skill_sha256: str | None,
    expected_source_provenance: str | None,
    expected_plan_data_sha256: str | None,
) -> bool:
    from oc_workflow.skill_compiler import (
        SKILL_COMPILER_VERSION,
        SKILL_DIGEST_DOMAIN,
        validate_skill_source_provenance,
    )

    if expected_skill_sha256 is None or set(doc.keys()) != WAVE2_LOCK_TOP_LEVEL_KEYS:
        return False
    if not _check_wave2_shared_parity(doc, body):
        return False
    if body.get("route_kind") not in ("synthetic", "live"):
        return False
    if not _ct_str_eq(doc.get("skill_compiler_version"), SKILL_COMPILER_VERSION):
        return False
    if not _ct_str_eq(doc.get("skill_sha256"), expected_skill_sha256):
        return False
    plan_data_sha = doc.get("plan_data_sha256")
    try:
        validate_hex_sha256(plan_data_sha, label="plan_data_sha256")
        provenance = validate_skill_source_provenance(
            expected_workflow_id, doc.get("source_provenance")
        )
    except (WorkflowSchemaError, WorkflowPolicyError):
        return False
    if expected_plan_data_sha256 is not None and not _ct_str_eq(
        plan_data_sha, expected_plan_data_sha256
    ):
        return False
    if expected_source_provenance is not None and not _ct_str_eq(
        provenance, expected_source_provenance
    ):
        return False
    expected_domain = domain_sha256(
        SKILL_DIGEST_DOMAIN,
        {
            "canonical_options": True,
            "compiler_version": SKILL_COMPILER_VERSION,
            "plan_data_sha256": plan_data_sha,
            "plan_digest": expected_plan_digest,
            "skill_sha256": expected_skill_sha256,
            "source_provenance": provenance,
        },
    )
    return _ct_str_eq(doc.get("skill_domain_digest"), expected_domain)


def verify_wave2_statechart_snapshot_integrity(
    plan_json_or_dict: str | Mapping[str, Any],
    *,
    expected_plan_digest: str,
    expected_spec_digest: str,
    expected_workflow_id: str,
    expected_route_kind: str,
    expected_semantics_version: str,
    expected_autonomy: str,
    expected_skill_sha256: str | None = None,
    expected_source_provenance: str | None = None,
    expected_plan_data_sha256: str | None = None,
    require_skill_envelope: bool = False,
) -> bool:
    """Cryptographically verify a persisted wave2-statechart-v1 snapshot or 18-key skill lock."""
    if isinstance(plan_json_or_dict, str):
        try:
            doc = json.loads(
                plan_json_or_dict,
                object_pairs_hook=_no_duplicate_object_pairs,
                parse_constant=_reject_non_finite_json_constant,
            )
        except ValueError:
            return False
    elif isinstance(plan_json_or_dict, Mapping):
        doc = plan_json_or_dict
    else:
        return False
    if not isinstance(doc, Mapping):
        return False
    body = doc.get("plan_body")
    if not isinstance(body, Mapping):
        return False
    try:
        computed = domain_sha256(PLAN_DIGEST_DOMAIN, dict(body))
    except (TypeError, ValueError):
        return False
    base_ok = (
        _ct_str_eq(computed, expected_plan_digest)
        and _ct_str_eq(doc.get("workflow_plan_digest"), expected_plan_digest)
        and _ct_str_eq(doc.get("spec_digest"), expected_spec_digest)
        and _ct_str_eq(body.get("spec_digest"), expected_spec_digest)
        and _ct_str_eq(doc.get("workflow_id"), expected_workflow_id)
        and _ct_str_eq(body.get("workflow_id"), expected_workflow_id)
        and _ct_str_eq(body.get("route_kind"), expected_route_kind)
        and _ct_str_eq(doc.get("semantics_version"), expected_semantics_version)
        and _ct_str_eq(body.get("semantics_version"), expected_semantics_version)
        and _ct_str_eq(body.get("autonomy"), expected_autonomy)
        and _ct_str_eq(doc.get("route_pools_digest"), body.get("route_pools_digest"))
        and _ct_str_eq(doc.get("stage_contracts_digest"), body.get("stage_contracts_digest"))
    )
    if not base_ok:
        return False
    has_skill_keys = bool(set(doc.keys()) & WAVE2_SKILL_ENVELOPE_KEYS)
    needs_skill = (
        require_skill_envelope
        or expected_skill_sha256 is not None
        or expected_source_provenance is not None
        or expected_plan_data_sha256 is not None
        or has_skill_keys
    )
    if needs_skill:
        return _verify_wave2_skill_envelope(
            doc,
            body,
            expected_plan_digest=expected_plan_digest,
            expected_workflow_id=expected_workflow_id,
            expected_skill_sha256=expected_skill_sha256,
            expected_source_provenance=expected_source_provenance,
            expected_plan_data_sha256=expected_plan_data_sha256,
        )
    return set(doc.keys()) == WAVE2_LEGACY_SNAPSHOT_KEYS


def compute_wave2_statechart_security_delta(
    old_plan: CompiledWave2StatechartPlan,
    new_plan: CompiledWave2StatechartPlan,
    *,
    old_skill_sha256: str | None = None,
    new_skill_sha256: str | None = None,
) -> tuple[str, ...]:
    """Compute security delta trigger names between two compiled Wave 2C plans."""
    triggers: list[str] = []
    if old_plan.stage_contracts_digest != new_plan.stage_contracts_digest:
        triggers.append("workflow_stage_contract_changed")
    if old_plan.route_pools_digest != new_plan.route_pools_digest:
        triggers.append("workflow_route_pool_changed")
    if old_plan.reachable_effects != new_plan.reachable_effects:
        triggers.append("workflow_reachable_effects_changed")
    if old_plan.autonomy != new_plan.autonomy:
        triggers.append("workflow_autonomy_changed")
    if old_plan.scope != new_plan.scope:
        triggers.append("workflow_scope_changed")
    if old_skill_sha256 != new_skill_sha256:
        triggers.append("workflow_skill_changed")
    return tuple(triggers)


def _format_skill_approval_line(plan: CompiledWave2StatechartPlan, compiled_skill: Any) -> str:
    from oc_workflow.skill_compiler import (
        CompiledWorkflowSkill,
        validate_skill_source_provenance,
    )

    if not isinstance(compiled_skill, CompiledWorkflowSkill):
        raise WorkflowSchemaError("INVALID_COMPILED_SKILL", "compiled_skill must be CompiledWorkflowSkill")
    if not compiled_skill.canonical_options:
        raise WorkflowPolicyError(
            ERR_NON_CANONICAL_SKILL_OPTIONS,
            "compiled_skill must use canonical default SkillRenderOptions",
        )
    if compiled_skill.workflow_id != plan.workflow_id or not hmac.compare_digest(
        compiled_skill.plan_digest, plan.workflow_plan_digest
    ):
        raise WorkflowPolicyError(
            "SKILL_PLAN_MISMATCH",
            "compiled_skill does not match plan workflow_id or workflow_plan_digest",
        )
    provenance = validate_skill_source_provenance(plan.workflow_id, compiled_skill.source_provenance)
    return (
        f"skill_approval_binding={compiled_skill.approval_binding_digest} "
        f"skill_sha256={compiled_skill.skill_sha256} "
        f"compiler={compiled_skill.compiler_version} "
        f"provenance={provenance}"
    )


def render_statechart_display_summary(
    plan: CompiledWave2StatechartPlan,
    *,
    worker_target: str,
    task_inputs_provenance: TaskInputsProvenance,
    target_scope: EffectiveTargetScope,
    lease_ttl_s: int,
    compiled_skill: Any = None,
) -> str:
    """Render the exact 8-line legacy or 9-line skill-bound host-first Tier-A display summary."""
    validate_worker_target_name(worker_target)
    if task_inputs_provenance not in ("operator_input", "worker_derived"):
        raise WorkflowSchemaError(_ERR_INVALID_SCHEMA, "Invalid task_inputs_provenance")
    require_strict_int(lease_ttl_s, label="lease_ttl_s", min_value=1)
    verify_wave2_derived_plan_fields(plan)
    slot_tokens = [
        f"{slot_id}({','.join(f'{e.route_id}@{e.max_reasoning_effort}' for e in pool.entries)})"
        for slot_id, pool in sorted(plan.route_pools.items())
    ]
    allow_rem = "true" if target_scope.allow_remote_workers else "false"
    lines = [
        (
            f"workflow={plan.workflow_id} mode=statechart autonomy={plan.autonomy} "
            f"route_kind={plan.route_kind} worker={worker_target} "
            f"task_inputs={task_inputs_provenance}"
        ),
        (
            f"digests: route_pools={plan.route_pools_digest} "
            f"stage_contracts={plan.stage_contracts_digest}"
        ),
        (
            f"caps: max_turns={plan.limits.max_turns_per_run} "
            f"max_review_rounds={plan.limits.max_review_rounds_per_run} "
            f"max_spawns={plan.limits.max_spawns_per_run} "
            f"parallel_max_branches={plan.parallel_max_branches} "
            f"max_subagent_spawns={plan.max_subagent_spawns_total}"
        ),
        (
            f"scope: selector={target_scope.target_selector} "
            f"allow_remote_workers={allow_rem} "
            f"bound_count={len(target_scope.bound_targets)} "
            f"lease_ttl_s={lease_ttl_s}"
        ),
        (
            f"spend: worst_case_microusd={plan.worst_case_spend_microusd} "
            f"max_decisions_microusd={plan.limits.max_decisions_spend_microusd} "
            f"max_blind_check_microusd={plan.limits.max_blind_check_spend_microusd}"
        ),
        f"route_pools: policy=host_auto_fallback slots=[{'; '.join(slot_tokens)}]",
        f"worker_derived_prompt_bindings: [{', '.join(plan.worker_derived_prompt_bindings)}]",
    ]
    if compiled_skill is not None:
        lines.append(_format_skill_approval_line(plan, compiled_skill))
    lines.append(f"authored_description_json={json.dumps(plan.description, ensure_ascii=True)}")
    return "\n".join(lines)


def build_lane_launch_spec(
    *,
    run_id: str,
    stage: StageSpecV2,
    branch: ParallelBranchSpec | None = None,
) -> LaneLaunchSpec:
    """Build host-enforced launch envelope guaranteeing scout_lane is strictly read-only."""
    validate_opaque_id(run_id, label="run_id")
    if branch is not None:
        kind: BranchKindV2 = branch.kind
        max_turns = branch.max_turns
        relpath = f"worktree/{run_id}/{stage.stage_id}/{branch.branch_id}"
        branch_id: str | None = branch.branch_id
    else:
        if stage.kind not in ("ship_lane", "scout_lane"):
            raise WorkflowPolicyError("INVALID_LANE_STAGE", f"Stage {stage.stage_id!r} is not a lane")
        kind = stage.kind
        max_turns = stage.max_turns
        relpath = f"worktree/{run_id}/{stage.stage_id}/main"
        branch_id = None
    is_scout = kind == "scout_lane"
    return LaneLaunchSpec(
        stage_id=stage.stage_id,
        branch_id=branch_id,
        kind=kind,
        read_only_workspace=is_scout,
        allow_git_push=False,
        network_egress="none" if is_scout else "broker_only",
        worktree_relpath=relpath,
        max_turns=max_turns,
    )


def _validate_id_runtime_value(value: object, spec: StageFieldSpec) -> str:
    validators = {
        "sha256": validate_hex_sha256,
        "git_oid": validate_git_sha40,
        "ref_id": validate_opaque_id,
    }
    try:
        return validators[spec.value_type](value, label=spec.name)
    except WorkflowSchemaError as exc:
        raise WorkflowPolicyError(_ERR_BINDING_VIOLATION, str(exc)) from exc


def _validate_str_runtime_value(value: object, spec: StageFieldSpec) -> str:
    if type(value) is not str:
        raise WorkflowPolicyError(_ERR_BINDING_VIOLATION, f"{spec.name} must be str")
    check_no_control_or_bidi(value, label=spec.name, allow_newlines=True)
    if len(value.encode("utf-8")) > (spec.max_bytes or MAX_STR_BINDING_BYTES):
        raise WorkflowPolicyError(_ERR_BINDING_VIOLATION, f"{spec.name} exceeds max_bytes")
    return value


def _validate_int_runtime_value(value: object, spec: StageFieldSpec) -> int:
    if type(value) is not int:
        raise WorkflowPolicyError(_ERR_BINDING_VIOLATION, f"{spec.name} must be strict int")
    if (spec.min_value is not None and value < spec.min_value) or (
        spec.max_value is not None and value > spec.max_value
    ):
        raise WorkflowPolicyError(_ERR_BINDING_VIOLATION, f"{spec.name} out of int bounds")
    return value


def validate_bound_runtime_value(value: object, spec: StageFieldSpec) -> Any:
    """Validate one runtime bound value against its pinned StageFieldSpec."""
    vtype = spec.value_type
    if vtype == "str":
        return _validate_str_runtime_value(value, spec)
    if vtype == "int":
        return _validate_int_runtime_value(value, spec)
    if vtype == "bool":
        if type(value) is not bool:
            raise WorkflowPolicyError(_ERR_BINDING_VIOLATION, f"{spec.name} must be strict bool")
        return value
    if vtype == "enum":
        if type(value) is not str or value not in spec.enum_values:
            raise WorkflowPolicyError(_ERR_BINDING_VIOLATION, f"{spec.name} not in enum")
        return value
    return _validate_id_runtime_value(value, spec)


def _verify_live_binding_provenance(binding: StageBindingSpec, live_prov: Provenance) -> None:
    if binding.source_ref.startswith(_RUN_INPUTS_PREFIX):
        if binding.provenance == "host_verified" and live_prov != "host_verified":
            raise WorkflowPolicyError(
                _ERR_BINDING_VIOLATION,
                f"Attempted provenance mismatch on {binding.source_ref!r}",
            )
        return
    if live_prov != binding.provenance:
        raise WorkflowPolicyError(
            _ERR_BINDING_VIOLATION,
            f"Runtime provenance {live_prov!r} does not match compiled provenance {binding.provenance!r} for {binding.source_ref!r}",
        )


def resolve_stage_bindings(
    plan: CompiledWave2StatechartPlan,
    *,
    binding_owner_key: str,
    run_inputs: Mapping[str, Any],
    stage_outputs: Mapping[str, tuple[Any, Provenance]],
    task_inputs_provenance: TaskInputsProvenance = "worker_derived",
) -> dict[str, tuple[Any, Provenance]]:
    """Resolve and validate every pinned input binding for a stage or parallel branch."""
    bindings = plan.resolved_bindings.get(binding_owner_key, ())
    if not bindings:
        return {}
    if ":" in binding_owner_key:
        sid, bid = binding_owner_key.split(":", 1)
        stage = plan.stages[sid]
        br = next(b for b in stage.branches if b.branch_id == bid)
        field_specs = br.inputs
        recipient_kind: StageKindV2 | BranchKindV2 = br.kind
        ev_inputs: tuple[str, ...] = ()
    else:
        stage = plan.stages[binding_owner_key]
        field_specs = stage.inputs
        recipient_kind = stage.kind
        ev_inputs = stage.evidence_inputs

    resolved: dict[str, tuple[Any, Provenance]] = {}
    for binding in bindings:
        fspec = field_specs[binding.input_key]
        raw_val, live_prov = _lookup_runtime_source(
            binding.source_ref,
            run_inputs=run_inputs,
            stage_outputs=stage_outputs,
            task_inputs_provenance=task_inputs_provenance,
        )
        _verify_live_binding_provenance(binding, live_prov)
        checked = validate_bound_runtime_value(raw_val, fspec)
        needs_frame = _enforce_recipient_matrix(
            recipient_kind=recipient_kind,
            input_key=binding.input_key,
            provenance=live_prov,
            evidence_inputs=ev_inputs,
        )
        if needs_frame:
            checked = sanitize_and_nonce_frame_excerpt(
                str(checked), max_bytes=fspec.max_bytes or MAX_STR_BINDING_BYTES
            )
        elif live_prov == "operator_input" and recipient_kind in ("ship_lane", "scout_lane"):
            checked = f"[operator_input] {checked}"
        resolved[binding.input_key] = (checked, live_prov)
    return resolved


def _lookup_runtime_source(
    source_ref: str,
    *,
    run_inputs: Mapping[str, Any],
    stage_outputs: Mapping[str, tuple[Any, Provenance]],
    task_inputs_provenance: TaskInputsProvenance,
) -> tuple[Any, Provenance]:
    if source_ref.startswith(_RUN_INPUTS_PREFIX):
        key = source_ref[len(_RUN_INPUTS_PREFIX) :]
        if key not in run_inputs:
            raise WorkflowPolicyError(_ERR_MISSING_UPSTREAM, f"Missing run_input {key!r}")
        prov: Provenance = (
            "host_verified" if key in HOST_VERIFIED_RUN_INPUTS else task_inputs_provenance
        )
        return run_inputs[key], prov
    if source_ref not in stage_outputs:
        raise WorkflowPolicyError(
            _ERR_MISSING_UPSTREAM, f"Upstream stage output {source_ref!r} not available"
        )
    return stage_outputs[source_ref]


def gate_resolver_note_provenance(resolver_role: Literal["OPERATOR_ONLY", "HOST_INTERNAL"]) -> Provenance:
    """Assign provenance to a human gate resolver note."""
    return "operator_input" if resolver_role == "OPERATOR_ONLY" else "authored_inert"


# ---------------------------------------------------------------------------
# SQLite epoch-scoped stage output persistence & loop invalidation
# ---------------------------------------------------------------------------


def record_stage_output_in_tx(
    conn: Any,
    *,
    plan: CompiledWave2StatechartPlan,
    run_id: str,
    lane_key: str,
    stage_id: str,
    output_key: str,
    attempt_epoch: int,
    value: Any,
    recorded_at_us: int,
) -> bool:
    """Persist one typed stage output scoped to attempt_epoch, deriving provenance from plan."""
    validate_opaque_id(run_id, label="run_id")
    validate_opaque_id(lane_key, label="lane_key")
    validate_opaque_id(stage_id, label="stage_id")
    validate_opaque_id(output_key, label="output_key")
    require_strict_int(attempt_epoch, label="attempt_epoch", min_value=1)
    require_strict_int(recorded_at_us, label="recorded_at_us", min_value=0)
    verify_wave2_derived_plan_fields(plan)
    registry_key = (
        f"parallel.{stage_id}.{output_key}" if "." in stage_id else f"stages.{stage_id}.{output_key}"
    )
    fspec = plan.output_fields.get(registry_key)
    provenance = plan.output_provenances.get(registry_key)
    if fspec is None or provenance is None:
        raise WorkflowPolicyError(
            _ERR_BINDING_VIOLATION,
            f"Undeclared stage output {registry_key!r} for plan {plan.workflow_id!r}",
        )
    checked_value = validate_bound_runtime_value(value, fspec)
    cur = conn.execute(
        """
        INSERT INTO workflow_stage_outputs (
            run_id, lane_key, stage_id, output_key, attempt_epoch,
            value_json, provenance, recorded_at_us
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(run_id, lane_key, stage_id, output_key) DO UPDATE SET
            attempt_epoch = excluded.attempt_epoch,
            value_json = excluded.value_json,
            provenance = excluded.provenance,
            recorded_at_us = excluded.recorded_at_us
        WHERE excluded.attempt_epoch >= workflow_stage_outputs.attempt_epoch
        """,
        (
            run_id,
            lane_key,
            stage_id,
            output_key,
            attempt_epoch,
            json.dumps(checked_value, separators=(",", ":"), sort_keys=True),
            provenance,
            recorded_at_us,
        ),
    )
    return int(cur.rowcount) > 0


def invalidate_downstream_stage_outputs_in_tx(
    conn: Any,
    *,
    run_id: str,
    lane_key: str,
    stage_ids: Sequence[str],
) -> int:
    """Atomically delete superseded downstream stage outputs (including parallel branch outputs)."""
    if not stage_ids:
        return 0
    total_deleted = 0
    for sid in stage_ids:
        prefix = f"{sid}."
        cur = conn.execute(
            """
            DELETE FROM workflow_stage_outputs
            WHERE run_id = ? AND lane_key = ?
              AND (stage_id = ? OR substr(stage_id, 1, ?) = ?)
            """,
            (run_id, lane_key, sid, len(prefix), prefix),
        )
        total_deleted += int(cur.rowcount)
    return total_deleted


def read_stage_outputs_in_tx(
    conn: Any,
    *,
    run_id: str,
    lane_key: str,
) -> dict[str, tuple[Any, Provenance]]:
    """Read all active stage outputs for a (run_id, lane_key) into binding source keys."""
    rows = conn.execute(
        """
        SELECT stage_id, output_key, value_json, provenance
        FROM workflow_stage_outputs
        WHERE run_id = ? AND lane_key = ?
        ORDER BY stage_id ASC, output_key ASC
        """,
        (run_id, lane_key),
    ).fetchall()
    out: dict[str, tuple[Any, Provenance]] = {}
    for row in rows:
        stage_id = str(row["stage_id"])
        output_key = str(row["output_key"])
        value_json = str(row["value_json"])
        prov: Provenance = row["provenance"]
        key = (
            f"parallel.{stage_id}.{output_key}"
            if "." in stage_id
            else f"stages.{stage_id}.{output_key}"
        )
        out[key] = (json.loads(value_json), prov)
    return out


# ---------------------------------------------------------------------------
# Host-only quota-aware StageRouteSelector (reserve/settle + event logging)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SelectedRouteReservation:
    slot_id: str
    stage_id: str
    branch_id: str | None
    subagent_id: str | None
    route_id: str
    reasoning_effort: str
    selection_policy: Literal["host_auto_fallback"]
    reservation_id: str
    reserved_microusd: int


class StageRouteSelector:
    """Host-authoritative quota-aware route selector for Wave 2C stages and subagents."""

    def __init__(
        self,
        *,
        plan: CompiledWave2StatechartPlan,
        catalog: StageRouteCatalogPort,
        quota_ledger: QuotaLedgerPort | None,
        store: Any | None = None,
    ) -> None:
        self._plan = plan
        self._catalog = catalog
        self._quota_ledger = quota_ledger
        self._store = store
        self._subagent_spawns_used: dict[str, int] = {}

    @classmethod
    def for_production(
        cls,
        *,
        plan: CompiledWave2StatechartPlan,
        catalog: StageRouteCatalogPort,
        quota_ledger: QuotaLedgerPort | None,
        store: Any | None = None,
    ) -> StageRouteSelector:
        """Production constructor refusing missing QuotaLedger when live routes exist."""
        if plan.route_kind == "live" and quota_ledger is None:
            raise WorkflowPolicyError(
                "MISSING_QUOTA_LEDGER",
                "Live Wave 2C statechart plan requires a non-None QuotaLedgerPort",
            )
        return cls(plan=plan, catalog=catalog, quota_ledger=quota_ledger, store=store)

    def select_stage_or_subagent_route(
        self,
        *,
        run_id: str,
        stage_id: str,
        slot_id: str,
        reserve_units: int,
        idempotency_key: str,
        branch_id: str | None = None,
        subagent_id: str | None = None,
        now_us: int = 0,
    ) -> SelectedRouteReservation:
        """Select first route with quota headroom via host_auto_fallback and reserve atomically."""
        require_strict_int(reserve_units, label="reserve_units", min_value=1, max_value=512)
        pool = self._lookup_bound_pool(
            stage_id=stage_id, branch_id=branch_id, subagent_id=subagent_id, slot_id=slot_id
        )
        if pool.selection_policy != "host_auto_fallback":
            raise WorkflowPolicyError(
                _ERR_UNSUPPORTED_POLICY,
                f"Stored plan slot {slot_id!r} uses unsupported policy {pool.selection_policy!r}",
            )
        expected_cap = self._expected_capability_for_pool(pool)
        subagent_cap_key = (
            self._check_subagent_spawn_cap(stage_id=stage_id, branch_id=branch_id)
            if subagent_id is not None
            else None
        )
        selected = self._reserve_first_available_entry(
            pool=pool,
            expected_capability=expected_cap,
            reserve_units=reserve_units,
            idempotency_key=idempotency_key,
        )
        if subagent_cap_key is not None:
            self._subagent_spawns_used[subagent_cap_key] = (
                self._subagent_spawns_used.get(subagent_cap_key, 0) + 1
            )
        self._append_route_selected_event(run_id=run_id, selected=selected, now_us=now_us)
        return selected

    def settle_route_reservation(
        self,
        *,
        run_id: str,
        reservation: SelectedRouteReservation,
        actual_cost_microusd: int,
        now_us: int = 0,
    ) -> bool:
        """Settle quota reservation and audit any spend overage."""
        require_strict_int(actual_cost_microusd, label="actual_cost_microusd", min_value=0)
        if self._quota_ledger is not None and not reservation.reservation_id.startswith("offline:"):
            self._quota_ledger.settle(
                reservation.reservation_id, actual_cost_microusd=actual_cost_microusd
            )
        overage = actual_cost_microusd > reservation.reserved_microusd
        if overage and self._store is not None:
            with self._store.write_tx() as conn:
                append_workflow_event_in_tx(
                    conn,
                    event_type="workflow.route_spend_overage",
                    run_id=run_id,
                    lane_key=reservation.branch_id or "main",
                    step_id=reservation.stage_id,
                    payload={
                        "actual_cost_microusd": actual_cost_microusd,
                        "reservation_id": reservation.reservation_id,
                        "reserved_microusd": reservation.reserved_microusd,
                        "route_id": reservation.route_id,
                        "slot_id": reservation.slot_id,
                    },
                    now_us=now_us,
                )
        return overage

    def _expected_capability_for_pool(self, pool: StageRoutePool) -> StageCapability:
        if pool.subagent_id is not None:
            return "subagent"
        stage = self._plan.stages[pool.stage_id]
        if pool.branch_id is not None:
            br = next(b for b in stage.branches if b.branch_id == pool.branch_id)
            return "scout_lane" if br.kind == "scout_lane" else "code_lane"
        return "scout_lane" if stage.kind == "scout_lane" else "code_lane"

    def _lookup_bound_pool(
        self,
        *,
        stage_id: str,
        branch_id: str | None,
        subagent_id: str | None,
        slot_id: str,
    ) -> StageRoutePool:
        if subagent_id is not None and slot_id not in self._plan.route_pools:
            raise WorkflowPolicyError(
                "SUBAGENT_POOL_FORBIDDEN", f"Undeclared subagent pool {slot_id!r}"
            )
        pool = self._plan.route_pools.get(slot_id)
        if pool is None or (
            pool.stage_id != stage_id
            or pool.branch_id != branch_id
            or pool.subagent_id != subagent_id
        ):
            raise WorkflowPolicyError(
                "ROUTE_SLOT_MISMATCH",
                f"Slot {slot_id!r} does not belong to ({stage_id!r}, {branch_id!r}, {subagent_id!r})",
            )
        return pool

    def _check_subagent_spawn_cap(self, *, stage_id: str, branch_id: str | None) -> str:
        stage = self._plan.stages[stage_id]
        if branch_id is not None:
            br = next(b for b in stage.branches if b.branch_id == branch_id)
            cap = br.max_subagent_spawns
            key = f"{stage_id}:{branch_id}"
        else:
            cap = stage.max_subagent_spawns
            key = stage_id
        used = self._subagent_spawns_used.get(key, 0)
        if used + 1 > cap:
            raise WorkflowPolicyError(
                "SUBAGENT_SPAWN_CAP_EXCEEDED",
                f"Subagent spawn cap ({cap}) exceeded on {key!r}",
            )
        return key

    def _reserve_first_available_entry(
        self,
        *,
        pool: StageRoutePool,
        expected_capability: StageCapability,
        reserve_units: int,
        idempotency_key: str,
    ) -> SelectedRouteReservation:
        for entry in pool.entries:
            cat = self._catalog.get_route(entry.route_id)
            if (
                cat is None
                or cat.capability != expected_capability
                or entry.reasoning_effort not in cat.supported_reasoning_efforts
            ):
                continue
            if cat.egress_kind == "local_offline":
                return SelectedRouteReservation(
                    slot_id=pool.slot_id,
                    stage_id=pool.stage_id,
                    branch_id=pool.branch_id,
                    subagent_id=pool.subagent_id,
                    route_id=entry.route_id,
                    reasoning_effort=entry.reasoning_effort,
                    selection_policy=pool.selection_policy,
                    reservation_id=f"offline:{idempotency_key}",
                    reserved_microusd=0,
                )
            if self._quota_ledger is None:
                raise WorkflowPolicyError(
                    "MISSING_QUOTA_LEDGER", "Live route requires QuotaLedgerPort"
                )
            needed = cat.estimated_unit_cost_microusd * reserve_units
            res = self._quota_ledger.reserve(
                idempotency_key=f"{idempotency_key}:{entry.route_id}",
                route_id=entry.route_id,
                max_cost_microusd=needed,
            )
            if not res.admitted or not res.reservation_id:
                continue
            return SelectedRouteReservation(
                slot_id=pool.slot_id,
                stage_id=pool.stage_id,
                branch_id=pool.branch_id,
                subagent_id=pool.subagent_id,
                route_id=entry.route_id,
                reasoning_effort=entry.reasoning_effort,
                selection_policy=pool.selection_policy,
                reservation_id=res.reservation_id,
                reserved_microusd=needed,
            )
        raise WorkflowPolicyError(
            "ROUTE_QUOTA_EXHAUSTED",
            f"No route in pool {pool.slot_id!r} has available quota headroom",
        )

    def _append_route_selected_event(
        self, *, run_id: str, selected: SelectedRouteReservation, now_us: int
    ) -> None:
        if self._store is None:
            return
        with self._store.write_tx() as conn:
            append_workflow_event_in_tx(
                conn,
                event_type="workflow.route_selected",
                run_id=run_id,
                lane_key=selected.branch_id or "main",
                step_id=selected.stage_id,
                payload={
                    "branch_id": selected.branch_id,
                    "reasoning_effort": selected.reasoning_effort,
                    "reservation_id": selected.reservation_id,
                    "reserved_microusd": selected.reserved_microusd,
                    "route_id": selected.route_id,
                    "selection_policy": selected.selection_policy,
                    "slot_id": selected.slot_id,
                    "stage_id": selected.stage_id,
                    "subagent_id": selected.subagent_id,
                },
                now_us=now_us,
            )


# ---------------------------------------------------------------------------
# Container-isolated deterministic parallel_lanes merge & persistent host delivery
# ---------------------------------------------------------------------------

DEFAULT_MERGE_CONTAINER_IMAGE = "localhost/oc-agent:latest"
DEFAULT_MERGE_TIMEOUT_S = 60
DEFAULT_MAX_MERGE_BUNDLE_BYTES = 32 * 1024 * 1024
MAX_GIT_PREFLIGHT_ENTRIES = 20_000
MAX_GIT_PREFLIGHT_DEPTH = 32
_DELIVERED_REF_RE = re.compile(r"^refs/oc-workflow/merges/[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}$", re.ASCII)
_PINNED_IMAGE_REF_RE = re.compile(
    r"^(?:[0-9a-f]{64}|sha256:[0-9a-f]{64}|[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,200}@sha256:[0-9a-f]{64})$",
    re.ASCII,
)
_HOST_DISTROBOX_EXEC = "/usr/bin/distrobox-host-exec"
_HOST_PODMAN = "/usr/bin/podman"
_PODMAN_ENV_PASSTHROUGH_KEYS: tuple[str, ...] = (
    "CONTAINER_ID",
    "DBUS_SESSION_BUS_ADDRESS",
    "HOME",
    "USER",
    "XDG_RUNTIME_DIR",
)
_GIT_END_OF_OPTIONS = "--end-of-options"
_MINIMAL_BARE_GIT_CONFIG = (
    "[core]\n"
    "\trepositoryformatversion = 0\n"
    "\tfilemode = true\n"
    "\tbare = true\n"
)

_HARDENED_GIT_CONFIG_ARGS: tuple[str, ...] = (
    "--no-replace-objects",
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.attributesFile=/dev/null",
    "-c", "core.fsmonitor=false",
    "-c", "core.symlinks=false",
    "-c", "core.autocrlf=false",
    "-c", "gc.auto=0",
    "-c", "transfer.fsckObjects=true",
    "-c", "fetch.fsckObjects=true",
)


@dataclass(frozen=True, slots=True)
class ParallelBranchOutcome:
    branch_id: str
    kind: BranchKindV2
    status: Literal["succeeded", "failed", "cancelled"]
    commit_sha: str | None = None
    repo_dir: Path | None = None


@dataclass(frozen=True, slots=True)
class ParallelMergeResult:
    merged_commit_sha: str
    merged_tree_oid: str
    merged_branch_ids: tuple[str, ...]
    cancelled_branch_ids: tuple[str, ...]
    delivered_ref: str
    delivery_repo_dir: Path


_DETERMINISTIC_GIT_ENV: dict[str, str] = {
    "GIT_AUTHOR_NAME": "oc-workflow",
    "GIT_AUTHOR_EMAIL": "host@local",
    "GIT_AUTHOR_DATE": "1970-01-01T00:00:00Z",
    "GIT_COMMITTER_NAME": "oc-workflow",
    "GIT_COMMITTER_EMAIL": "host@local",
    "GIT_COMMITTER_DATE": "1970-01-01T00:00:00Z",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_TERMINAL_PROMPT": "0",
    "LC_ALL": "C",
    "PATH": "/usr/bin:/bin",
}

_CONTAINER_MERGE_HELPER_PY = """import json, os, pathlib, signal, subprocess, sys

ENV = {
    "GIT_AUTHOR_NAME": "oc-workflow",
    "GIT_AUTHOR_EMAIL": "host@local",
    "GIT_AUTHOR_DATE": "1970-01-01T00:00:00Z",
    "GIT_COMMITTER_NAME": "oc-workflow",
    "GIT_COMMITTER_EMAIL": "host@local",
    "GIT_COMMITTER_DATE": "1970-01-01T00:00:00Z",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_TERMINAL_PROMPT": "0",
    "LC_ALL": "C",
    "PATH": "/usr/bin:/bin",
}
GIT_CFG = [
    "git",
    "--no-replace-objects",
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.attributesFile=/dev/null",
    "-c", "core.fsmonitor=false",
    "-c", "core.symlinks=false",
    "-c", "core.autocrlf=false",
    "-c", "gc.auto=0",
    "-c", "transfer.fsckObjects=true",
    "-c", "fetch.fsckObjects=true",
]

def run_git(cwd, args, timeout_s):
    proc = subprocess.Popen(
        GIT_CFG + list(args),
        cwd=str(cwd),
        env=ENV,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        out, err = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        proc.communicate()
        sys.stderr.write("git command timed out\\n")
        sys.exit(124)
    return proc.returncode, out, err

def fail(msg):
    sys.stderr.write(msg + "\\n")
    sys.exit(2)

def fetch_verified(scratch, source_dir, expected_sha, label, timeout_s):
    rc, _, _ = run_git(
        scratch,
        ["fetch", "--no-tags", "--no-recurse-submodules", "--end-of-options", source_dir, "HEAD"],
        timeout_s,
    )
    if rc != 0:
        fail("Failed to fetch " + label)
    rc, fh_out, _ = run_git(scratch, ["rev-parse", "--verify", "--end-of-options", "FETCH_HEAD"], timeout_s)
    if rc != 0 or fh_out.strip() != expected_sha:
        fail("FETCH_HEAD mismatch for " + label)
    rc, _, _ = run_git(scratch, ["cat-file", "-e", "--end-of-options", expected_sha + "^{commit}"], timeout_s)
    if rc != 0:
        fail("Pinned commit missing for " + label)

def main():
    manifest = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
    timeout_s = int(manifest["timeout_s"])
    scratch = pathlib.Path(manifest["work_dir"]) / "scratch.git"
    scratch.mkdir(mode=0o700, parents=True, exist_ok=True)
    rc, _, _ = run_git(scratch, ["init", "--bare", "-q"], timeout_s)
    if rc != 0:
        fail("Failed to init scratch repo")
    base_sha = manifest["base_sha"]
    fetch_verified(scratch, manifest["base_dir"], base_sha, "base", timeout_s)
    current_oid = base_sha
    merged_ids = []
    for br in manifest["branches"]:
        bid = br["branch_id"]
        bsha = br["commit_sha"]
        fetch_verified(scratch, br["repo_dir"], bsha, bid, timeout_s)
        rc, _, _ = run_git(
            scratch, ["merge-base", "--is-ancestor", "--end-of-options", base_sha, bsha], timeout_s
        )
        if rc != 0:
            fail("Branch does not descend from base: " + bid)
        rc_noop, _, _ = run_git(
            scratch, ["merge-base", "--is-ancestor", "--end-of-options", bsha, current_oid], timeout_s
        )
        if rc_noop != 0:
            rc, mt_out, _ = run_git(
                scratch,
                ["merge-tree", "--write-tree", "--no-messages", "--end-of-options", current_oid, bsha],
                timeout_s,
            )
            mt_lines = [ln.strip() for ln in mt_out.splitlines() if ln.strip()]
            if rc != 0 or not mt_lines:
                fail("Deterministic merge conflict on branch " + bid)
            rc, ct_out, _ = run_git(
                scratch,
                ["commit-tree", mt_lines[0], "-p", current_oid, "-p", bsha, "-m", "merge:" + bid],
                timeout_s,
            )
            if rc != 0:
                fail("Failed to create deterministic merge commit for " + bid)
            current_oid = ct_out.strip()
        merged_ids.append(bid)
    rc, tree_out, _ = run_git(
        scratch, ["rev-parse", "--verify", "--end-of-options", current_oid + "^{tree}"], timeout_s
    )
    if rc != 0:
        fail("Failed to resolve merged tree")
    rc, _, _ = run_git(scratch, ["update-ref", "refs/heads/merged", current_oid], timeout_s)
    if rc != 0:
        fail("Failed to pin merged ref")
    out_dir = pathlib.Path(manifest["out_dir"])
    bundle_path = out_dir / "merged.bundle"
    rc, _, _ = run_git(
        scratch, ["bundle", "create", "--end-of-options", str(bundle_path), "refs/heads/merged"], timeout_s
    )
    if rc != 0:
        fail("Failed to create merged bundle")
    (out_dir / "result.json").write_text(
        json.dumps(
            {
                "merged_branch_ids": merged_ids,
                "merged_commit_sha": current_oid,
                "merged_tree_oid": tree_out.strip(),
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

if __name__ == "__main__":
    main()
"""


class MergeContainerRunner(Protocol):
    """Port for running parallel branch merges inside an isolated network-none container."""

    def run_merge_container(
        self,
        *,
        base_repo_dir: Path,
        branch_repo_dirs: Sequence[Path],
        cfg_dir: Path,
        out_dir: Path,
        helper_script: str,
        timeout_s: int,
    ) -> subprocess.CompletedProcess[str]: ...


def _run_subprocess_bounded_pg(
    cmd: Sequence[str],
    *,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
    stdin_text: str | None = None,
    timeout_s: int,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.Popen(
        list(cmd),
        cwd=str(cwd) if cwd is not None else None,
        env=dict(env) if env is not None else None,
        stdin=subprocess.PIPE if stdin_text is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(input=stdin_text, timeout=timeout_s)
    except subprocess.TimeoutExpired as exc:
        with suppress(OSError):
            os.killpg(proc.pid, signal.SIGKILL)
        proc.communicate()
        raise WorkflowPolicyError(
            _ERR_MERGE_CONFLICT, f"Merge subprocess timed out after {timeout_s}s"
        ) from exc
    return subprocess.CompletedProcess(list(cmd), proc.returncode, stdout, stderr)


def _validate_pinned_image_ref(image: object) -> str:
    if type(image) is not str or _PINNED_IMAGE_REF_RE.fullmatch(image) is None:
        raise WorkflowPolicyError(
            "UNPINNED_CONTAINER_IMAGE",
            "Merge container image must be digest-pinned (sha256:<64-hex> or <repo>@sha256:<64-hex>)",
        )
    return image


def _build_clean_podman_env() -> dict[str, str]:
    env: dict[str, str] = {"LC_ALL": "C", "PATH": "/usr/bin:/bin"}
    for key in _PODMAN_ENV_PASSTHROUGH_KEYS:
        val = os.environ.get(key)
        if val:
            env[key] = val
    return env


def _build_host_podman_prefix() -> list[str]:
    base = [_HOST_PODMAN, "--remote=false", "--default-mounts-file=/dev/null"]
    if os.environ.get("CONTAINER_ID"):
        return [_HOST_DISTROBOX_EXEC, *base]
    return base


def resolve_pinned_merge_image(
    image_tag: str = DEFAULT_MERGE_CONTAINER_IMAGE,
    *,
    exec_fn: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    timeout_s: int = 15,
) -> str:
    """Resolve a local Podman image tag to its immutable sha256 image digest ID."""
    if type(image_tag) is not str or not image_tag or image_tag.startswith("-"):
        raise WorkflowPolicyError("UNPINNED_CONTAINER_IMAGE", f"Invalid image tag {image_tag!r}")
    runner = exec_fn or _run_subprocess_bounded_pg
    res = runner(
        [*_build_host_podman_prefix(), "image", "inspect", "--format", "{{.Id}}", "--", image_tag],
        env=_build_clean_podman_env(),
        timeout_s=timeout_s,
    )
    raw_id = (res.stdout or "").strip()
    if res.returncode != 0 or _PINNED_IMAGE_REF_RE.fullmatch(raw_id) is None:
        raise WorkflowPolicyError(
            "UNPINNED_CONTAINER_IMAGE", f"Failed to resolve pinned digest for {image_tag!r}"
        )
    return raw_id


class PodmanMergeContainerRunner:
    """Production runner executing untrusted repo merges in a throwaway --network=none Podman container."""

    def __init__(
        self,
        *,
        image: str,
        memory_mb: int = 512,
        tmpfs_mb: int = 256,
        pids_limit: int = 64,
        exec_fn: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    ) -> None:
        self._image = _validate_pinned_image_ref(image)
        self._memory_mb = require_strict_int(memory_mb, label="memory_mb", min_value=64, max_value=4096)
        self._tmpfs_mb = require_strict_int(tmpfs_mb, label="tmpfs_mb", min_value=16, max_value=1024)
        self._pids_limit = require_strict_int(pids_limit, label="pids_limit", min_value=16, max_value=256)
        self._exec_fn = exec_fn or _run_subprocess_bounded_pg

    def build_podman_prefix(self) -> list[str]:
        return _build_host_podman_prefix()

    @staticmethod
    def _bind_mount_args(src: Path, dst: str, *, rw: bool = False) -> list[str]:
        mode = "rw" if rw else "readonly"
        return [
            "--mount",
            f"type=bind,src={src},dst={dst},{mode},nosuid,nodev,noexec,relabel=private",
        ]

    def build_run_command(
        self,
        *,
        container_name: str,
        base_repo_dir: Path,
        branch_repo_dirs: Sequence[Path],
        cfg_dir: Path,
        out_dir: Path,
        timeout_s: int,
    ) -> list[str]:
        cmd = [
            *self.build_podman_prefix(),
            "run", "--rm", "-i", "--pull=never", "--network=none",
            "--http-proxy=false", "--log-driver=none", "--name", container_name,
            "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--read-only", "--read-only-tmpfs=false", "--image-volume=ignore",
            "--restart=no", f"--pids-limit={self._pids_limit}",
            "--ipc=private", "--pid=private", "--cgroupns=private",
            "--memory", f"{self._memory_mb}m", "--memory-swap", f"{self._memory_mb}m",
            f"--timeout={timeout_s}",
            "--tmpfs", f"/work:rw,nosuid,nodev,noexec,mode=0700,size={self._tmpfs_mb}m",
            *self._bind_mount_args(base_repo_dir, "/in/base"),
        ]
        for idx, bdir in enumerate(branch_repo_dirs):
            cmd.extend(self._bind_mount_args(bdir, f"/in/lane-{idx}"))
        cmd.extend(
            [
                *self._bind_mount_args(cfg_dir, "/in/cfg"),
                *self._bind_mount_args(out_dir, "/out", rw=True),
                "--entrypoint", "python3",
                self._image, "-I", "-", "/in/cfg/manifest.json",
            ]
        )
        return cmd

    def run_merge_container(
        self,
        *,
        base_repo_dir: Path,
        branch_repo_dirs: Sequence[Path],
        cfg_dir: Path,
        out_dir: Path,
        helper_script: str,
        timeout_s: int,
    ) -> subprocess.CompletedProcess[str]:
        container_name = f"oc-wf-merge-{uuid.uuid4().hex[:16]}"
        cmd = self.build_run_command(
            container_name=container_name,
            base_repo_dir=base_repo_dir,
            branch_repo_dirs=branch_repo_dirs,
            cfg_dir=cfg_dir,
            out_dir=out_dir,
            timeout_s=timeout_s,
        )
        clean_env = _build_clean_podman_env()
        try:
            return self._exec_fn(
                cmd, env=clean_env, stdin_text=helper_script, timeout_s=timeout_s + 10
            )
        except BaseException:
            try:
                self._exec_fn(
                    [*self.build_podman_prefix(), "rm", "-f", container_name],
                    env=clean_env,
                    timeout_s=10,
                )
            except (OSError, WorkflowPolicyError):
                pass
            raise


_ALLOWED_OS_ROOT_SYMLINK_TARGETS: Mapping[str, tuple[str, ...]] = {
    "home": ("var", "home"),
    "tmp": ("private", "tmp"),
    "var": ("private", "var"),
}
_COPY_CHUNK_BYTES = 65_536
_LOG = logging.getLogger(__name__)


def _account_home_dir() -> Path:
    try:
        return Path(pwd.getpwuid(os.getuid()).pw_dir)
    except KeyError:
        return Path(os.environ.get("HOME", "/"))


def _check_not_sandbox_or_state_path(
    resolved: Path, label: str, *, forbid_host_state: bool
) -> None:
    homes = [_account_home_dir()]
    env_home = os.environ.get("HOME", "")
    if env_home and Path(env_home).is_absolute():
        homes.append(Path(env_home))
    forbidden: list[Path] = [Path("/sandbox")]
    for home in homes:
        forbidden.append(home / "opencode-sandbox")
        if forbid_host_state:
            forbidden.extend(
                [
                    home / "code" / "opencode-sandbox",
                    home / ".local" / "bin",
                    home / ".local" / "share" / "oc-sandbox",
                    home / ".config" / "oc-sandbox",
                    home / ".config" / "systemd" / "user",
                ]
            )
    if forbid_host_state:
        for env_key in ("XDG_DATA_HOME", "XDG_CONFIG_HOME"):
            raw = os.environ.get(env_key, "")
            if raw and Path(raw).is_absolute():
                forbidden.append(Path(raw) / "oc-sandbox")
    for loc in forbidden:
        candidates = (loc, Path(os.path.realpath(loc)))
        if any(resolved.is_relative_to(c) for c in candidates):
            raise WorkflowPolicyError(
                _ERR_MERGE_CONFLICT, f"{label} must not reside inside sandbox or host state"
            )


def _check_safe_path_syntax(repo_dir: object, label: str) -> Path:
    if not isinstance(repo_dir, Path):
        raise WorkflowPolicyError(_ERR_MERGE_CONFLICT, f"{label} must be a Path")
    raw_str = str(repo_dir)
    if (
        not repo_dir.is_absolute()
        or raw_str.startswith("-")
        or ".." in repo_dir.parts
        or any(ch in raw_str for ch in ("\x00", "\n", "\r", ",", ":", '"'))
    ):
        raise WorkflowPolicyError(_ERR_MERGE_CONFLICT, f"Unsafe repository path for {label}")
    return repo_dir


def _open_allowed_root_symlink(part: str, label: str, exc: OSError) -> int:
    root_entry = Path("/") / part
    root_st = os.lstat(root_entry)
    rel_target = "/".join(_ALLOWED_OS_ROOT_SYMLINK_TARGETS[part])
    allowed_targets = (rel_target, f"/{rel_target}")
    if stat.S_ISLNK(root_st.st_mode) and root_st.st_uid == 0:
        link_target = os.readlink(root_entry)
        if link_target in allowed_targets:
            target_path = Path("/") / link_target.lstrip("/")
            return _open_dir_nofollow_from_root(target_path, label)
    raise WorkflowPolicyError(
        _ERR_MERGE_CONFLICT, f"Missing or unsafe directory for {label}"
    ) from exc


def _open_dir_nofollow_from_root(repo_dir: Path, label: str) -> int:
    """Open repo_dir step-by-step from '/' with O_NOFOLLOW (only allowing canonical OS root symlinks)."""
    parts = [p for p in repo_dir.parts if p != "/"]
    cur_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for idx, part in enumerate(parts):
            try:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
            except OSError as exc:
                if idx == 0 and part in _ALLOWED_OS_ROOT_SYMLINK_TARGETS:
                    nxt = _open_allowed_root_symlink(part, label, exc)
                else:
                    raise WorkflowPolicyError(
                        _ERR_MERGE_CONFLICT, f"Symlinked or missing directory forbidden for {label}"
                    ) from exc
            os.close(cur_fd)
            cur_fd = nxt
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def _validate_safe_host_mount_path(repo_dir: object, label: str) -> Path:
    validated = _check_safe_path_syntax(repo_dir, label)
    fd = _open_dir_nofollow_from_root(validated, label)
    os.close(fd)
    return validated


def _validate_host_owned_dir(
    path: Path,
    label: str,
    *,
    allow_sticky_root_target: bool = False,
    forbid_host_state: bool = False,
) -> Path:
    """Verify path and every ancestor are host/root-owned, not writable by others, and outside sandbox."""
    validated = _validate_safe_host_mount_path(path, label)
    my_uid = os.getuid()
    resolved = Path(os.path.realpath(validated))
    _check_not_sandbox_or_state_path(resolved, label, forbid_host_state=forbid_host_state)
    for anc in (*reversed(resolved.parents), resolved):
        st = os.lstat(anc)
        if st.st_uid not in (0, my_uid):
            raise WorkflowPolicyError(
                _ERR_MERGE_CONFLICT, f"{label} ancestor is not owned by host user or root"
            )
        is_sticky_root = st.st_uid == 0 and (st.st_mode & stat.S_ISVTX) != 0
        if (st.st_mode & 0o022) != 0 and not is_sticky_root:
            raise WorkflowPolicyError(
                _ERR_MERGE_CONFLICT, f"{label} ancestor must not be group/world-writable"
            )
    target_st = os.lstat(resolved)
    target_is_sticky_root = target_st.st_uid == 0 and (target_st.st_mode & stat.S_ISVTX) != 0
    if target_st.st_uid != my_uid and not (allow_sticky_root_target and target_is_sticky_root):
        raise WorkflowPolicyError(_ERR_MERGE_CONFLICT, f"{label} must be owned by the host user")
    return validated


@dataclass
class _CopyBudget:
    entries_left: int
    bytes_left: int

    def consume_entry(self, label: str) -> None:
        if self.entries_left <= 0:
            raise WorkflowPolicyError(
                _ERR_MERGE_CONFLICT, f"Git metadata entry limit exceeded for {label}"
            )
        self.entries_left -= 1

    def consume_bytes(self, n: int, label: str) -> None:
        if n > self.bytes_left:
            raise WorkflowPolicyError(
                _ERR_MERGE_CONFLICT, f"Git metadata byte limit exceeded for {label}"
            )
        self.bytes_left -= n


def _copy_regular_file_nofollow(
    src_dir_fd: int, name: str, dst_path: Path, label: str, budget: _CopyBudget
) -> None:
    budget.consume_entry(label)
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=src_dir_fd)
    except OSError as exc:
        raise WorkflowPolicyError(
            _ERR_MERGE_CONFLICT, f"Forbidden symlink or unreadable file under {label} .git"
        ) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise WorkflowPolicyError(
                _ERR_MERGE_CONFLICT, f"Forbidden special file under {label} .git"
            )
        budget.consume_bytes(st.st_size, label)
        total_read = 0
        src_f = os.fdopen(fd, "rb")
        fd = -1
        with src_f, dst_path.open("wb") as dst_f:
            while True:
                chunk = src_f.read(_COPY_CHUNK_BYTES)
                if not chunk:
                    break
                total_read += len(chunk)
                if total_read > st.st_size:
                    raise WorkflowPolicyError(
                        _ERR_MERGE_CONFLICT, f"File grew during snapshot copy under {label} .git"
                    )
                dst_f.write(chunk)
    finally:
        if fd >= 0:
            os.close(fd)


def _list_dir_entries_bounded(src_dir_fd: int, label: str, budget: _CopyBudget) -> list[str]:
    names: list[str] = []
    with os.scandir(src_dir_fd) as entries:
        for entry in entries:
            if len(names) >= budget.entries_left:
                raise WorkflowPolicyError(
                    _ERR_MERGE_CONFLICT, f"Git metadata entry limit exceeded for {label}"
                )
            names.append(entry.name)
    names.sort()
    return names


def _copy_dir_tree_nofollow(
    src_dir_fd: int, dst_dir: Path, label: str, budget: _CopyBudget, *, depth: int = 0
) -> None:
    if depth > MAX_GIT_PREFLIGHT_DEPTH:
        raise WorkflowPolicyError(
            _ERR_MERGE_CONFLICT, f"Git metadata directory depth limit exceeded for {label}"
        )
    dst_dir.mkdir(mode=0o700, exist_ok=True)
    for entry_name in _list_dir_entries_bounded(src_dir_fd, label, budget):
        try:
            st = os.lstat(entry_name, dir_fd=src_dir_fd)
        except OSError as exc:
            raise WorkflowPolicyError(
                _ERR_MERGE_CONFLICT, f"Failed to stat entry under {label} .git"
            ) from exc
        if stat.S_ISREG(st.st_mode):
            _copy_regular_file_nofollow(src_dir_fd, entry_name, dst_dir / entry_name, label, budget)
        elif stat.S_ISDIR(st.st_mode):
            budget.consume_entry(label)
            try:
                sub_fd = os.open(
                    entry_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=src_dir_fd
                )
            except OSError as exc:
                raise WorkflowPolicyError(
                    _ERR_MERGE_CONFLICT, f"Forbidden symlink or unreadable dir under {label} .git"
                ) from exc
            try:
                _copy_dir_tree_nofollow(sub_fd, dst_dir / entry_name, label, budget, depth=depth + 1)
            finally:
                os.close(sub_fd)
        else:
            raise WorkflowPolicyError(
                _ERR_MERGE_CONFLICT, f"Forbidden symlink or special file under {label} .git"
            )


def _fd_relpath_exists_nofollow(root_fd: int, rel: str) -> bool:
    parts = rel.split("/")
    cur = root_fd
    opened: list[int] = []
    try:
        for seg in parts[:-1]:
            try:
                nxt = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur)
            except OSError:
                return False
            opened.append(nxt)
            cur = nxt
        try:
            os.lstat(parts[-1], dir_fd=cur)
            return True
        except FileNotFoundError:
            return False
    finally:
        for fd in reversed(opened):
            os.close(fd)


def _check_no_git_indirection_fd(git_fd: int, label: str) -> None:
    for rel in ("commondir", "objects/info/alternates", "objects/info/http-alternates"):
        if _fd_relpath_exists_nofollow(git_fd, rel):
            raise WorkflowPolicyError(
                _ERR_MERGE_CONFLICT, f"Forbidden git indirection under {label}: {rel}"
            )


def _open_untrusted_git_dir_fd(
    repo_fd: int, label: str, *, allow_bare: bool
) -> tuple[int, bool]:
    try:
        st_dot = os.lstat(".git", dir_fd=repo_fd)
    except FileNotFoundError:
        if allow_bare:
            try:
                os.lstat("HEAD", dir_fd=repo_fd)
                os.lstat("objects", dir_fd=repo_fd)
                return repo_fd, False
            except FileNotFoundError:
                pass
        raise WorkflowPolicyError(
            _ERR_MERGE_CONFLICT, f"{label} is not a valid git repository directory"
        ) from None
    if not stat.S_ISDIR(st_dot.st_mode):
        raise WorkflowPolicyError(
            _ERR_MERGE_CONFLICT, f"{label} .git must be a real directory (not gitfile/symlink)"
        )
    try:
        git_fd = os.open(".git", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=repo_fd)
    except OSError as exc:
        raise WorkflowPolicyError(
            _ERR_MERGE_CONFLICT, f"{label} .git must be a real directory (not gitfile/symlink)"
        ) from exc
    return git_fd, True


def _snapshot_untrusted_git_repo_nofollow(
    repo_dir: object,
    dst_bare_dir: Path,
    label: str,
    *,
    allow_bare: bool = False,
    max_copy_bytes: int = DEFAULT_MAX_MERGE_BUNDLE_BYTES * 4,
) -> Path:
    """Sequentially copy untrusted git metadata via dir_fd + O_NOFOLLOW into a host-owned bare repo.

    Sequential copying does not establish atomic snapshot consistency; consistency is instead
    enforced fail-closed by file-growth checks during copy (`total_read > st.st_size`),
    `transfer.fsckObjects=true` object integrity checks, and pinned base/branch/tree verification
    in an isolated host bare repository.
    """
    validated = _check_safe_path_syntax(repo_dir, label)
    repo_fd = _open_dir_nofollow_from_root(validated, label)
    git_fd = -1
    close_git_fd = False
    try:
        git_fd, close_git_fd = _open_untrusted_git_dir_fd(repo_fd, label, allow_bare=allow_bare)
        _check_no_git_indirection_fd(git_fd, label)
        dst_bare_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        budget = _CopyBudget(entries_left=MAX_GIT_PREFLIGHT_ENTRIES, bytes_left=max_copy_bytes)
        _copy_regular_file_nofollow(git_fd, "HEAD", dst_bare_dir / "HEAD", label, budget)
        try:
            os.lstat("packed-refs", dir_fd=git_fd)
            has_packed = True
        except FileNotFoundError:
            has_packed = False
        if has_packed:
            _copy_regular_file_nofollow(
                git_fd, "packed-refs", dst_bare_dir / "packed-refs", label, budget
            )
        for subdir in ("objects", "refs"):
            try:
                sub_fd = os.open(subdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=git_fd)
            except OSError as exc:
                raise WorkflowPolicyError(
                    _ERR_MERGE_CONFLICT, f"{label} missing required .git/{subdir} directory"
                ) from exc
            try:
                _copy_dir_tree_nofollow(sub_fd, dst_bare_dir / subdir, label, budget)
            finally:
                os.close(sub_fd)
        for rel in ("objects/info/alternates", "objects/info/http-alternates"):
            if os.path.lexists(dst_bare_dir / rel):
                raise WorkflowPolicyError(
                    _ERR_MERGE_CONFLICT, f"Forbidden git indirection under {label}: {rel}"
                )
        (dst_bare_dir / "config").write_text(_MINIMAL_BARE_GIT_CONFIG, encoding="utf-8")
        return dst_bare_dir
    finally:
        if close_git_fd and git_fd >= 0:
            os.close(git_fd)
        os.close(repo_fd)


def _validate_host_delivery_repo(delivery_repo_dir: object) -> Path:
    validated = _validate_host_owned_dir(
        _check_safe_path_syntax(delivery_repo_dir, "delivery_repo_dir"), "delivery_repo_dir"
    )
    dot_git = validated / ".git"
    if os.path.lexists(dot_git) and stat.S_ISDIR(os.lstat(dot_git).st_mode):
        return validated
    head_p = validated / "HEAD"
    objs_p = validated / "objects"
    if (
        os.path.lexists(head_p)
        and stat.S_ISREG(os.lstat(head_p).st_mode)
        and os.path.lexists(objs_p)
        and stat.S_ISDIR(os.lstat(objs_p).st_mode)
    ):
        return validated
    raise WorkflowPolicyError(
        _ERR_MERGE_CONFLICT, "delivery_repo_dir must be a valid host-owned bare or non-bare git repo"
    )


def _open_delivery_lock_dir_fd(delivery_repo_dir: Path) -> int:
    repo_fd = _open_dir_nofollow_from_root(delivery_repo_dir, "delivery_repo_dir")
    try:
        os.lstat(".git", dir_fd=repo_fd)
        has_dot_git = True
    except FileNotFoundError:
        has_dot_git = False
    except OSError as exc:
        os.close(repo_fd)
        raise WorkflowPolicyError(
            _ERR_MERGE_CONFLICT, "Failed to stat delivery_repo_dir .git"
        ) from exc
    if not has_dot_git:
        return repo_fd
    try:
        return os.open(".git", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=repo_fd)
    except OSError as exc:
        raise WorkflowPolicyError(
            _ERR_MERGE_CONFLICT, "delivery_repo_dir .git must be a real directory"
        ) from exc
    finally:
        os.close(repo_fd)


@contextmanager
def _lock_delivery_repo(delivery_repo_dir: Path, *, timeout_s: int = DEFAULT_MERGE_TIMEOUT_S) -> Iterator[None]:
    lock_dir_fd = _open_delivery_lock_dir_fd(delivery_repo_dir)
    fd = -1
    try:
        try:
            fd = os.open(
                ".oc-workflow-delivery.lock",
                os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,
                0o600,
                dir_fd=lock_dir_fd,
            )
        except OSError as exc:
            raise WorkflowPolicyError(
                _ERR_MERGE_CONFLICT, "Failed to open delivery repository lock"
            ) from exc
        deadline = time.monotonic() + max(1, timeout_s)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise WorkflowPolicyError(
                        _ERR_MERGE_CONFLICT, "Timed out waiting for delivery repository lock"
                    ) from None
                time.sleep(0.05)
        yield
    finally:
        if fd >= 0:
            with suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
        os.close(lock_dir_fd)


def _run_host_delivery_git(
    delivery_repo_dir: Path, args: Sequence[str], *, timeout_s: int
) -> subprocess.CompletedProcess[str]:
    return _run_subprocess_bounded_pg(
        ["git", *_HARDENED_GIT_CONFIG_ARGS, *args],
        cwd=delivery_repo_dir,
        env=_DETERMINISTIC_GIT_ENV,
        timeout_s=timeout_s,
    )


def _read_regular_output_file(out_dir: Path, name: str, *, max_bytes: int) -> Path:
    candidate = out_dir / name
    try:
        st = os.lstat(candidate)
    except OSError as exc:
        raise WorkflowPolicyError(_ERR_MERGE_CONFLICT, f"Missing container merge output {name}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise WorkflowPolicyError(_ERR_MERGE_CONFLICT, f"Container merge output {name} is not a regular file")
    if st.st_size <= 0 or st.st_size > max_bytes:
        raise WorkflowPolicyError(
            _ERR_MERGE_CONFLICT, f"Container merge output {name} exceeds size limit ({max_bytes} bytes)"
        )
    return candidate


def _parse_container_merge_result(
    out_dir: Path,
    *,
    expected_branch_ids: Sequence[str],
) -> tuple[str, str, tuple[str, ...]]:
    result_path = _read_regular_output_file(out_dir, "result.json", max_bytes=65_536)
    try:
        doc = json.loads(result_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise WorkflowPolicyError(_ERR_MERGE_CONFLICT, "Invalid container merge result.json") from exc
    if not isinstance(doc, Mapping):
        raise WorkflowPolicyError(_ERR_MERGE_CONFLICT, "Malformed container merge result.json")
    head_sha = validate_git_sha40(doc.get("merged_commit_sha"), label="merged_commit_sha")
    tree_oid = validate_git_sha40(doc.get("merged_tree_oid"), label="merged_tree_oid")
    raw_ids = doc.get("merged_branch_ids")
    expected_list = list(expected_branch_ids)
    if (
        type(raw_ids) is not list
        or not all(type(item) is str for item in raw_ids)
        or raw_ids != expected_list
    ):
        raise WorkflowPolicyError(
            _ERR_MERGE_CONFLICT, "Container merge result merged_branch_ids mismatch"
        )
    return head_sha, tree_oid, tuple(expected_list)


def _verify_single_merge_step_tree(
    verify_repo_dir: Path,
    *,
    branch_id: str,
    commit_oid: str,
    parent1: str,
    parent2: str,
    timeout_s: int,
) -> None:
    mt_res = _run_host_delivery_git(
        verify_repo_dir,
        ["merge-tree", "--write-tree", "--no-messages", _GIT_END_OF_OPTIONS, parent1, parent2],
        timeout_s=timeout_s,
    )
    mt_lines = [ln.strip() for ln in mt_res.stdout.splitlines() if ln.strip()]
    if mt_res.returncode != 0 or not mt_lines:
        raise WorkflowPolicyError(
            _ERR_MERGE_CONFLICT,
            "Delivered merge commit tree does not match host-computed git merge-tree",
        )
    ct_res = _run_host_delivery_git(
        verify_repo_dir,
        ["commit-tree", mt_lines[0], "-p", parent1, "-p", parent2, "-m", f"merge:{branch_id}"],
        timeout_s=timeout_s,
    )
    if ct_res.returncode != 0 or ct_res.stdout.strip() != commit_oid:
        raise WorkflowPolicyError(
            _ERR_MERGE_CONFLICT,
            "Delivered merge commit does not match host-computed deterministic merge commit",
        )


def _is_git_ancestor(
    delivery_repo_dir: Path, ancestor: str, descendant: str, *, timeout_s: int
) -> bool:
    res = _run_host_delivery_git(
        delivery_repo_dir,
        ["merge-base", "--is-ancestor", _GIT_END_OF_OPTIONS, ancestor, descendant],
        timeout_s=timeout_s,
    )
    return res.returncode == 0


def _verify_expected_merge_step(
    verify_repo_dir: Path,
    *,
    branch_id: str,
    forward_lines: Sequence[str],
    step_idx: int,
    current_oid: str,
    expected_branch_sha: str,
    timeout_s: int,
) -> str:
    if step_idx >= len(forward_lines):
        raise WorkflowPolicyError(
            _ERR_MERGE_CONFLICT, "Delivered merge commit graph does not match expected branch count"
        )
    parts = forward_lines[step_idx].split()
    if len(parts) != 3 or parts[1] != current_oid or parts[2] != expected_branch_sha:
        raise WorkflowPolicyError(
            _ERR_MERGE_CONFLICT, "Delivered merge commit parents do not match deterministic merge chain"
        )
    _verify_single_merge_step_tree(
        verify_repo_dir,
        branch_id=branch_id,
        commit_oid=parts[0],
        parent1=current_oid,
        parent2=expected_branch_sha,
        timeout_s=timeout_s,
    )
    return parts[0]


def _verify_delivered_merge_chain_in_host_repo(
    verify_repo_dir: Path,
    *,
    head_sha: str,
    expected_base_sha: str,
    expected_branches: Sequence[tuple[str, str]],
    timeout_s: int,
) -> None:
    if not expected_branches:
        if head_sha != expected_base_sha:
            raise WorkflowPolicyError(
                _ERR_MERGE_CONFLICT, "Scout-only delivery commit does not match base_commit_sha"
            )
        return
    if not _is_git_ancestor(verify_repo_dir, expected_base_sha, head_sha, timeout_s=timeout_s):
        raise WorkflowPolicyError(
            _ERR_MERGE_CONFLICT, "Delivered merge chain base parent does not match base_commit_sha"
        )
    rev_res = _run_host_delivery_git(
        verify_repo_dir,
        [
            "rev-list", "--parents", "--first-parent",
            "-n", str(len(expected_branches) + 1),
            _GIT_END_OF_OPTIONS, f"{expected_base_sha}..{head_sha}",
        ],
        timeout_s=timeout_s,
    )
    if rev_res.returncode != 0:
        raise WorkflowPolicyError(
            _ERR_MERGE_CONFLICT, "Failed to inspect delivered merge commit graph"
        )
    lines = [ln.strip() for ln in rev_res.stdout.splitlines() if ln.strip()]
    if len(lines) > len(expected_branches):
        raise WorkflowPolicyError(
            _ERR_MERGE_CONFLICT, "Delivered merge commit graph has unexpected extra commits"
        )
    forward_lines = list(reversed(lines))
    step_idx = 0
    current_oid = expected_base_sha
    for branch_id, expected_branch_sha in expected_branches:
        if not _is_git_ancestor(
            verify_repo_dir, expected_base_sha, expected_branch_sha, timeout_s=timeout_s
        ):
            raise WorkflowPolicyError(
                _ERR_MERGE_CONFLICT, "Branch commit does not descend from base_commit_sha"
            )
        if _is_git_ancestor(
            verify_repo_dir, expected_branch_sha, current_oid, timeout_s=timeout_s
        ):
            continue
        current_oid = _verify_expected_merge_step(
            verify_repo_dir,
            branch_id=branch_id,
            forward_lines=forward_lines,
            step_idx=step_idx,
            current_oid=current_oid,
            expected_branch_sha=expected_branch_sha,
            timeout_s=timeout_s,
        )
        step_idx += 1
    if step_idx != len(forward_lines) or current_oid != head_sha:
        raise WorkflowPolicyError(
            _ERR_MERGE_CONFLICT, "Delivered merge commit graph does not match deterministic merge chain"
        )


def _init_clean_bare_verify_repo(verify_repo_dir: Path, *, timeout_s: int) -> None:
    verify_repo_dir.mkdir(mode=0o700, exist_ok=True)
    init_res = _run_host_delivery_git(verify_repo_dir, ["init", "--bare", "-q"], timeout_s=timeout_s)
    if init_res.returncode != 0:
        raise WorkflowPolicyError(_ERR_MERGE_CONFLICT, "Failed to initialize verification bare repo")
    (verify_repo_dir / "config").write_text(_MINIMAL_BARE_GIT_CONFIG, encoding="utf-8")


def _verify_bundle_in_clean_repo(
    *,
    verify_repo_dir: Path,
    bundle_path: Path,
    head_sha: str,
    tree_oid: str,
    expected_base_sha: str,
    expected_branches: Sequence[tuple[str, str]],
    timeout_s: int,
) -> None:
    _init_clean_bare_verify_repo(verify_repo_dir, timeout_s=timeout_s)
    fetch_res = _run_host_delivery_git(
        verify_repo_dir,
        [
            "fetch", "--no-tags", "--no-recurse-submodules", _GIT_END_OF_OPTIONS,
            str(bundle_path), "refs/heads/merged:refs/heads/merged",
        ],
        timeout_s=timeout_s,
    )
    if fetch_res.returncode != 0:
        raise WorkflowPolicyError(
            _ERR_MERGE_CONFLICT, "Failed to import verified bundle into staging verification repo"
        )
    verify_head = _run_host_delivery_git(
        verify_repo_dir, ["rev-parse", "--verify", _GIT_END_OF_OPTIONS, "refs/heads/merged"], timeout_s=timeout_s
    )
    verify_type = _run_host_delivery_git(
        verify_repo_dir, ["cat-file", "-t", _GIT_END_OF_OPTIONS, head_sha], timeout_s=timeout_s
    )
    verify_tree = _run_host_delivery_git(
        verify_repo_dir,
        ["rev-parse", "--verify", _GIT_END_OF_OPTIONS, f"{head_sha}^{{tree}}"],
        timeout_s=timeout_s,
    )
    if (
        verify_head.returncode != 0
        or verify_head.stdout.strip() != head_sha
        or verify_type.returncode != 0
        or verify_type.stdout.strip() != "commit"
        or verify_tree.returncode != 0
        or verify_tree.stdout.strip() != tree_oid
    ):
        raise WorkflowPolicyError(
            _ERR_MERGE_CONFLICT, "Delivered merge commit/tree verification failed in staging repo"
        )
    _verify_delivered_merge_chain_in_host_repo(
        verify_repo_dir,
        head_sha=head_sha,
        expected_base_sha=expected_base_sha,
        expected_branches=expected_branches,
        timeout_s=timeout_s,
    )


def _deliver_verified_bundle_to_host_repo(
    *,
    delivery_repo_dir: Path,
    out_dir: Path,
    delivered_ref_name: str | None,
    expected_base_sha: str,
    expected_branches: Sequence[tuple[str, str]],
    max_bundle_bytes: int,
    timeout_s: int,
    verify_repo_dir: Path | None = None,
) -> tuple[str, str, tuple[str, ...], str]:
    head_sha, tree_oid, merged_ids = _parse_container_merge_result(
        out_dir, expected_branch_ids=[bid for bid, _ in expected_branches]
    )
    bundle_path = _read_regular_output_file(out_dir, "merged.bundle", max_bytes=max_bundle_bytes)
    ref = delivered_ref_name or f"refs/oc-workflow/merges/{head_sha}"
    if _DELIVERED_REF_RE.fullmatch(ref) is None or ".." in ref:
        raise WorkflowPolicyError(_ERR_MERGE_CONFLICT, f"Invalid delivered_ref_name {ref!r}")
    owned_verify_tmp: Path | None = None
    if verify_repo_dir is None:
        owned_verify_tmp = Path(tempfile.mkdtemp(prefix=".oc-wf-verify-", dir=str(out_dir.parent)))
        os.chmod(owned_verify_tmp, 0o700)
        verify_dir = owned_verify_tmp
    else:
        verify_dir = verify_repo_dir
    staging_ref = f"refs/oc-workflow/_staging/{uuid.uuid4().hex}"
    try:
        _verify_bundle_in_clean_repo(
            verify_repo_dir=verify_dir,
            bundle_path=bundle_path,
            head_sha=head_sha,
            tree_oid=tree_oid,
            expected_base_sha=expected_base_sha,
            expected_branches=expected_branches,
            timeout_s=timeout_s,
        )
        with _lock_delivery_repo(delivery_repo_dir, timeout_s=timeout_s):
            try:
                import_res = _run_host_delivery_git(
                    delivery_repo_dir,
                    [
                        "fetch", "--no-tags", "--no-recurse-submodules", _GIT_END_OF_OPTIONS,
                        str(verify_dir), f"refs/heads/merged:{staging_ref}",
                    ],
                    timeout_s=timeout_s,
                )
                if import_res.returncode != 0:
                    raise WorkflowPolicyError(
                        _ERR_MERGE_CONFLICT, "Failed to import verified merge into delivery repo"
                    )
                staged_head = _run_host_delivery_git(
                    delivery_repo_dir,
                    ["rev-parse", "--verify", _GIT_END_OF_OPTIONS, staging_ref],
                    timeout_s=timeout_s,
                )
                if staged_head.returncode != 0 or staged_head.stdout.strip() != head_sha:
                    raise WorkflowPolicyError(
                        _ERR_MERGE_CONFLICT, "Staged delivery ref does not match verified commit"
                    )
                pub_res = _run_host_delivery_git(
                    delivery_repo_dir, ["update-ref", "--", ref, head_sha], timeout_s=timeout_s
                )
                if pub_res.returncode != 0:
                    raise WorkflowPolicyError(_ERR_MERGE_CONFLICT, f"Failed to publish verified ref {ref!r}")
                return head_sha, tree_oid, merged_ids, ref
            finally:
                with suppress(OSError, WorkflowPolicyError):
                    _run_host_delivery_git(
                        delivery_repo_dir, ["update-ref", "-d", "--", staging_ref], timeout_s=timeout_s
                    )
    finally:
        if owned_verify_tmp is not None:
            shutil.rmtree(owned_verify_tmp, ignore_errors=True)


def _chmod_dir_nofollow(name: str, *, dir_fd: int | None = None) -> None:
    """Atomically ensure a real non-symlink directory has 0o700 without following symlinks."""
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    path_fd = os.open(name, flags) if dir_fd is None else os.open(name, flags, dir_fd=dir_fd)
    try:
        st = os.fstat(path_fd)
        if (st.st_mode & 0o700) != 0o700:
            os.chmod(f"/proc/self/fd/{path_fd}", 0o700)
    finally:
        os.close(path_fd)


def _scan_and_unlink_dir_entries(
    cur_fd: int, *, visited: int, max_entries: int
) -> tuple[list[str], int]:
    """Unlock child subdirectories and unlink non-directory entries under cur_fd within max_entries."""
    subdirs: list[str] = []
    with os.scandir(cur_fd) as entries:
        for entry in entries:
            visited += 1
            if visited > max_entries:
                raise WorkflowPolicyError(
                    _ERR_SCRATCH_RETIREMENT_INCOMPLETE,
                    f"Scratch output cleanup entry limit exceeded ({max_entries})",
                )
            name = entry.name
            try:
                _chmod_dir_nofollow(name, dir_fd=cur_fd)
            except OSError:
                os.unlink(name, dir_fd=cur_fd)
                continue
            subdirs.append(name)
    return subdirs, visited


def _teardown_dir_tree_nofollow(
    root_fd: int, *, max_entries: int = MAX_GIT_PREFLIGHT_ENTRIES
) -> None:
    """Iteratively hoist and remove up to max_entries entries under root_fd in O(N) time and O(1) FDs."""
    hoist_prefix = f".oc_rm_{secrets.token_hex(16)}_"
    hoist_seq = 0
    subdirs, visited = _scan_and_unlink_dir_entries(root_fd, visited=0, max_entries=max_entries)
    pending: list[str] = list(subdirs)
    while pending:
        dir_name = pending.pop()
        cur_fd = os.open(dir_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
        try:
            child_dirs, visited = _scan_and_unlink_dir_entries(
                cur_fd, visited=visited, max_entries=max_entries
            )
            for child in child_dirs:
                hoist_name = f"{hoist_prefix}{hoist_seq}"
                hoist_seq += 1
                os.rename(child, hoist_name, src_dir_fd=cur_fd, dst_dir_fd=root_fd)
                pending.append(hoist_name)
        finally:
            os.close(cur_fd)
        os.rmdir(dir_name, dir_fd=root_fd)


def _cleanup_scratch_tree(
    scratch_root: Path,
    *,
    max_entries: int = MAX_GIT_PREFLIGHT_ENTRIES,
    raise_on_incomplete: bool = True,
) -> str | None:
    """Remove scratch_root with bounded descriptor-safe out/ teardown; report incomplete retirement."""
    out_dir = scratch_root / "out"
    failure_reason: str | None = None
    try:
        if os.path.lexists(out_dir) and stat.S_ISDIR(os.lstat(out_dir).st_mode):
            _chmod_dir_nofollow(str(out_dir))
            out_fd = os.open(out_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                _teardown_dir_tree_nofollow(out_fd, max_entries=max_entries)
            finally:
                os.close(out_fd)
            os.rmdir(out_dir)
    except (OSError, RecursionError, WorkflowPolicyError) as exc:
        failure_reason = str(exc)
    if failure_reason is None:
        try:
            shutil.rmtree(scratch_root, ignore_errors=False)
        except (OSError, RecursionError) as exc:
            failure_reason = str(exc)
    if failure_reason is not None:
        _LOG.warning("Incomplete scratch retirement for %s: %s", scratch_root, failure_reason)
        if raise_on_incomplete:
            raise WorkflowPolicyError(
                _ERR_SCRATCH_RETIREMENT_INCOMPLETE, f"Incomplete scratch retirement: {failure_reason}"
            )
        return failure_reason
    return None


def merge_parallel_branches_deterministic(
    *,
    base_repo_dir: Path,
    base_commit_sha: str,
    outcomes: Sequence[ParallelBranchOutcome],
    join_policy: JoinPolicy,
    delivery_repo_dir: Path,
    delivered_ref_name: str | None = None,
    container_runner: MergeContainerRunner | None = None,
    merge_image: str | None = None,
    scratch_parent: Path | None = None,
    timeout_s: int = DEFAULT_MERGE_TIMEOUT_S,
    max_bundle_bytes: int = DEFAULT_MAX_MERGE_BUNDLE_BYTES,
) -> ParallelMergeResult:
    """Deterministically merge succeeded ship_lane branches inside a --network=none container
    and deliver the verified commit bundle into a persistent host-owned repository.

    Untrusted source repositories are sequentially copied via dir_fd + O_NOFOLLOW into
    host-owned bare copies inside a private 0700 scratch root. Sequential copying does not
    establish atomic snapshot consistency; instead, fail-closed integrity is enforced via
    streaming entry/depth/byte bounds (MAX_GIT_PREFLIGHT_ENTRIES, MAX_GIT_PREFLIGHT_DEPTH,
    4 * max_bundle_bytes), rejection of `.git` gitfiles, `commondir`, `objects/info/alternates`,
    symlinks, FIFOs, and files growing during copy (`total_read > st.st_size`), container-side
    `transfer.fsckObjects=true`, and pinned base/branch/commit/tree verification in an isolated
    throwaway host bare repository via commit-parent chain walk plus host
    `git merge-tree --write-tree` and `git commit-tree` identity checks before importing into
    `delivery_repo_dir`. Both container and host bare merge steps run with
    `core.attributesFile=/dev/null` and without repository-defined merge drivers or `.gitattributes`
    merge rules (such as `merge=union`), so overlapping edits that would rely on custom merge
    attributes fail closed as deterministic merge conflicts.
    """
    base_sha = validate_git_sha40(base_commit_sha, label="base_commit_sha")
    require_strict_int(timeout_s, label="timeout_s", min_value=5, max_value=600)
    require_strict_int(max_bundle_bytes, label="max_bundle_bytes", min_value=1024, max_value=256 * 1024 * 1024)
    sorted_outcomes = sorted(outcomes, key=lambda o: o.branch_id)
    failed = [o.branch_id for o in sorted_outcomes if o.status == "failed"]
    cancelled = tuple(o.branch_id for o in sorted_outcomes if o.status == "cancelled")
    if failed:
        raise WorkflowPolicyError(
            "PARALLEL_BRANCH_FAILED",
            f"Parallel stage failed ({join_policy}): failed={failed}, cancelled={list(cancelled)}",
        )
    if cancelled:
        raise WorkflowPolicyError(
            "PARALLEL_BRANCH_CANCELLED",
            f"Cancelled branches cannot be merged: {list(cancelled)}",
        )
    validated_delivery = _validate_host_delivery_repo(delivery_repo_dir)
    scratch_base = (
        _validate_host_owned_dir(
            _check_safe_path_syntax(scratch_parent, "scratch_parent"),
            "scratch_parent",
            allow_sticky_root_target=True,
            forbid_host_state=True,
        )
        if scratch_parent is not None
        else _validate_host_owned_dir(
            validated_delivery.parent,
            "scratch_parent",
            allow_sticky_root_target=True,
            forbid_host_state=True,
        )
    )
    ship_branches = [o for o in sorted_outcomes if o.kind == "ship_lane"]
    scratch_root = Path(tempfile.mkdtemp(prefix=".oc-wf-merge-", dir=str(scratch_base)))
    os.chmod(scratch_root, 0o700)
    primary_failed = False
    try:
        inputs_dir = scratch_root / "inputs"
        inputs_dir.mkdir(mode=0o700)
        copy_limit = max_bundle_bytes * 4
        snap_base = _snapshot_untrusted_git_repo_nofollow(
            base_repo_dir,
            inputs_dir / "base.git",
            "base_repo_dir",
            allow_bare=True,
            max_copy_bytes=copy_limit,
        )
        branch_entries: list[dict[str, str]] = []
        branch_repo_dirs: list[Path] = []
        for idx, br in enumerate(ship_branches):
            if br.repo_dir is None or br.commit_sha is None:
                raise WorkflowPolicyError(
                    _ERR_MERGE_CONFLICT, f"Branch {br.branch_id!r} missing commit_sha/repo_dir"
                )
            bsha = validate_git_sha40(br.commit_sha, label=f"{br.branch_id}.commit_sha")
            bdir = _snapshot_untrusted_git_repo_nofollow(
                br.repo_dir,
                inputs_dir / f"lane-{idx}.git",
                f"branch.{br.branch_id}",
                max_copy_bytes=copy_limit,
            )
            branch_repo_dirs.append(bdir)
            branch_entries.append(
                {"branch_id": br.branch_id, "commit_sha": bsha, "repo_dir": f"/in/lane-{idx}"}
            )

        cfg_dir = scratch_root / "cfg"
        out_dir = scratch_root / "out"
        cfg_dir.mkdir(mode=0o700)
        out_dir.mkdir(mode=0o700)
        manifest = {
            "base_dir": "/in/base",
            "base_sha": base_sha,
            "branches": branch_entries,
            "out_dir": "/out",
            "timeout_s": timeout_s,
            "work_dir": "/work",
        }
        (cfg_dir / "manifest.json").write_text(
            json.dumps(manifest, sort_keys=True), encoding="utf-8"
        )
        runner: MergeContainerRunner = (
            container_runner
            if container_runner is not None
            else PodmanMergeContainerRunner(image=merge_image or "")
        )
        run_res = runner.run_merge_container(
            base_repo_dir=snap_base,
            branch_repo_dirs=branch_repo_dirs,
            cfg_dir=cfg_dir,
            out_dir=out_dir,
            helper_script=_CONTAINER_MERGE_HELPER_PY,
            timeout_s=timeout_s,
        )
        if run_res.returncode != 0:
            detail = (run_res.stderr or run_res.stdout or "container merge failed").strip().splitlines()
            raise WorkflowPolicyError(
                _ERR_MERGE_CONFLICT, detail[-1][:200] if detail else "container merge failed"
            )
        head_sha, tree_oid, merged_ids, delivered_ref = _deliver_verified_bundle_to_host_repo(
            delivery_repo_dir=validated_delivery,
            out_dir=out_dir,
            delivered_ref_name=delivered_ref_name,
            expected_base_sha=base_sha,
            expected_branches=[(br["branch_id"], br["commit_sha"]) for br in branch_entries],
            max_bundle_bytes=max_bundle_bytes,
            timeout_s=timeout_s,
            verify_repo_dir=scratch_root / "verify.git",
        )
        return ParallelMergeResult(
            merged_commit_sha=head_sha,
            merged_tree_oid=tree_oid,
            merged_branch_ids=merged_ids,
            cancelled_branch_ids=(),
            delivered_ref=delivered_ref,
            delivery_repo_dir=validated_delivery,
        )
    except BaseException:
        primary_failed = True
        raise
    finally:
        _cleanup_scratch_tree(scratch_root, raise_on_incomplete=not primary_failed)
