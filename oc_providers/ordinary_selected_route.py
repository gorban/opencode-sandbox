"""Check an explicit ordinary selection against an independently prepared route."""

from dataclasses import dataclass
from hashlib import sha256

from .catalog import (
    DiscoveryCatalog,
    DiscoveryPlacement,
    DiscoveryRow,
    DiscoveryTarget,
    DiscoveryUiMode,
    LaunchRefusedError,
    ResolvedLaunchPlan,
    _discovery_scope_valid,
    _validate_discovery_placement,
    _valid_discovery_digest,
)
from .contracts import (
    AUTH_MODES,
    ExcludedInstance,
    ExposureHoldSummary,
    InstancePreflight,
    ProviderInstanceSpec,
    ProviderIntegrityError,
    is_valid_model_slug,
    scoped_provider_id,
)
from .ordinary_discovery_config import (
    StockDiscoveryConfig,
    _MAX_BYTES,
    _check_row,
    _encode_config,
    _valid_model_target,
)
from .prepared_route import (
    PreparedRouteBinding,
    PreparedRouteProjection,
    _opaque_id,
    project_prepared_route,
)


@dataclass(frozen=True, slots=True, repr=False)
class OrdinarySelectionContext:
    request_id: str
    display_digest: str
    placement: DiscoveryPlacement
    placement_digest: str

    def __repr__(self) -> str:
        return "OrdinarySelectionContext(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class HeldOrdinaryDiscovery:
    context: OrdinarySelectionContext
    collected: StockDiscoveryConfig
    catalog: DiscoveryCatalog

    def __repr__(self) -> str:
        return "HeldOrdinaryDiscovery(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class OrdinarySelection:
    context: OrdinarySelectionContext
    event_id: str
    target: DiscoveryTarget

    def __repr__(self) -> str:
        return "OrdinarySelection(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _PickerProposal:
    scoped_provider_id: str
    model: str
    proposal_epoch: str
    event_id: str
    context: OrdinarySelectionContext

    def __repr__(self) -> str:
        return "_PickerProposal(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class _GesturePick:
    """Provisional picker gesture; only the composer's final Enter confirms the route."""

    held: HeldOrdinaryDiscovery
    row: DiscoveryRow
    proposal_epoch: str
    event_id: str

    def __repr__(self) -> str:
        return "_GesturePick(<redacted>)"


@dataclass(frozen=True, slots=True, repr=False)
class PreparedSelectionApproval:
    request_id: str
    event_id: str
    target: DiscoveryTarget
    prepared_placement_digest: str
    plan: ResolvedLaunchPlan
    binding: PreparedRouteBinding

    def __repr__(self) -> str:
        return "PreparedSelectionApproval(<redacted>)"


def _require(condition: bool) -> None:
    if not condition:
        raise ValueError("invalid selected route evidence")


def _validate_context(context: OrdinarySelectionContext) -> None:
    _require(type(context) is OrdinarySelectionContext)
    _require(_opaque_id(context.request_id) and _valid_discovery_digest(context.display_digest)
             and _valid_discovery_digest(context.placement_digest))
    _validate_discovery_placement(context.placement)


def _validate_display(collected: StockDiscoveryConfig, held: HeldOrdinaryDiscovery) -> None:
    _require(type(collected) is StockDiscoveryConfig and collected is held.collected
             and collected.catalog is held.catalog)
    raw = collected.config_bytes
    _require(type(raw) is bytes and len(raw) <= _MAX_BYTES)
    _require(sha256(raw).hexdigest() == held.context.display_digest)
    _require(_encode_config(held.catalog) == raw)


def _resolve_ordinary_row(
    collected: StockDiscoveryConfig,
    *,
    held: HeldOrdinaryDiscovery,
    selection: OrdinarySelection,
) -> DiscoveryRow:
    _require(type(held) is HeldOrdinaryDiscovery and type(selection) is OrdinarySelection)
    _validate_context(held.context)
    _validate_display(collected, held)
    _validate_context(selection.context)
    _require(selection.context == held.context and _opaque_id(selection.event_id)
             and _valid_model_target(selection.target))
    matching = tuple(row for row in held.catalog.rows if row.target == selection.target)
    _require(len(matching) == 1)
    row, = matching
    _check_row(row)
    return row


def _check_proposed_scope(proposal: _PickerProposal, proposal_epoch: str) -> None:
    scope = proposal.scoped_provider_id
    _require(type(scope) is str and len(scope) <= 40)
    kind, separator, label = scope.partition("--")
    _require(separator == "--" and _discovery_scope_valid(kind, label)
             and scope == scoped_provider_id(kind, label))
    _require(is_valid_model_slug(proposal.model)
             and _opaque_id(proposal_epoch) and _opaque_id(proposal.proposal_epoch)
             and _opaque_id(proposal.event_id))


def _bind_picker_proposal(
    collected: StockDiscoveryConfig,
    *,
    held: HeldOrdinaryDiscovery,
    proposal: _PickerProposal,
    pick: _GesturePick,
    proposal_epoch: str,
) -> OrdinarySelection:
    """Match a Full picker proposal to the owner's gesture pick.

    The pick records the gesture and the row the picker offered. It approves
    nothing: under enrolled-desktop origin it does not prove which row the user
    meant, which is confirmed only at the composer Enter on the displayed route.
    The resolver checks event ID syntax. The caller supplies the independently
    current event and epoch, holds the evidence stable, and uses the same
    epoch for the separate composer opening, where the owner consumes the event.
    """
    try:
        _require(type(proposal) is _PickerProposal and type(pick) is _GesturePick
                 and type(held) is HeldOrdinaryDiscovery)
        _validate_context(proposal.context)
        _validate_context(held.context)
        _require(proposal.context.placement.ui_mode is DiscoveryUiMode.FULL
                 and held.context.placement.ui_mode is DiscoveryUiMode.FULL)
        _check_proposed_scope(proposal, proposal_epoch)
        _require(pick.held is held and _opaque_id(pick.proposal_epoch)
                 and pick.proposal_epoch == proposal_epoch and _opaque_id(pick.event_id))
        _check_row(pick.row)
        selection = OrdinarySelection(held.context, pick.event_id, pick.row.target)
        row = _resolve_ordinary_row(collected, held=held, selection=selection)
        _require(row is pick.row and proposal.context == held.context
                 and proposal.proposal_epoch == proposal_epoch
                 and proposal.event_id == pick.event_id
                 and (proposal.scoped_provider_id, proposal.model) == (row.scoped_provider_id, row.target.model))
        return selection
    except (AttributeError, LaunchRefusedError, ProviderIntegrityError, TypeError, ValueError):
        raise ProviderIntegrityError("ordinary_picker_refused") from None


def _validate_approval(approval: PreparedSelectionApproval, selection: OrdinarySelection) -> None:
    _require(_opaque_id(approval.request_id) and approval.request_id == selection.context.request_id
             and _opaque_id(approval.event_id) and approval.event_id == selection.event_id)
    _require(_valid_model_target(approval.target) and approval.target == selection.target)
    binding = approval.binding
    _require(type(binding) is PreparedRouteBinding)
    PreparedRouteBinding.__post_init__(binding)
    _require(_valid_discovery_digest(approval.prepared_placement_digest)
             and binding.placement_digest == approval.prepared_placement_digest)
    target = selection.target
    _require((binding.registration.provider, binding.registration.label, binding.model)
             == (target.kind, target.label, target.model))


def _validate_preflight(row: InstancePreflight) -> None:
    _require(type(row) is InstancePreflight and type(row.spec) is ProviderInstanceSpec)
    _require(_discovery_scope_valid(row.spec.kind, row.spec.label)
             and type(row.spec.auth_mode) is str and row.spec.auth_mode in AUTH_MODES)
    _require(type(row.route_policy) is str and type(row.models) is tuple
             and all(is_valid_model_slug(model) for model in row.models))
    hold = row.exposure_hold
    _require(hold is None or (type(hold) is ExposureHoldSummary and type(hold.scope_id) is str))


def _validate_plan(plan: ResolvedLaunchPlan, selection: OrdinarySelection) -> None:
    _require(type(plan) is ResolvedLaunchPlan)
    _require(type(plan.admitted) is tuple and type(plan.excluded) is tuple
             and type(plan.acknowledged_digests) is dict)
    for row in plan.admitted:
        _validate_preflight(row)
    _require(all(type(row) is ExcludedInstance for row in plan.excluded))
    _require(all(type(scope) is str and _valid_discovery_digest(digest)
                 for scope, digest in plan.acknowledged_digests.items()))
    target = selection.target
    _require(type(plan.initial_provider_id) is str and type(plan.initial_model) is str
             and (plan.initial_provider_id, plan.initial_model)
             == (scoped_provider_id(target.kind, target.label), target.model))
    _require(type(plan.ui_mode) is str and plan.ui_mode == selection.context.placement.ui_mode.value
             and type(plan.ui_source) is str)


def project_ordinary_selected_route(
    collected: StockDiscoveryConfig,
    *,
    held: HeldOrdinaryDiscovery,
    selection: OrdinarySelection,
    approval: PreparedSelectionApproval,
) -> PreparedRouteProjection:
    """Return a private projection while the trusted owner holds these records stable.

    The owner verifies currentness and consumes the event. This comparison has
    no event state and leaves dispatch authorization with PreparedRouteGrant.
    """
    try:
        _require(type(approval) is PreparedSelectionApproval)
        _resolve_ordinary_row(collected, held=held, selection=selection)
        _validate_approval(approval, selection)
        _validate_plan(approval.plan, selection)
        return project_prepared_route(approval.plan, approval.binding)
    except (AttributeError, LaunchRefusedError, ProviderIntegrityError, ValueError):
        raise ProviderIntegrityError("ordinary_selected_route_refused") from None
