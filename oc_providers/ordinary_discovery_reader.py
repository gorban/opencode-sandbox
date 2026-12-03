"""Trusted host readback for an inert ordinary provider catalog."""

from contextlib import AbstractContextManager
from dataclasses import asdict, dataclass, field
import math
import time
from typing import Protocol

from .catalog import (
    DiscoveryCatalog, DiscoveryConfig, DiscoveryContext, DiscoveryInstance,
    DiscoveryObservation, DiscoveryPlacement, DiscoveryPolicy, DiscoveryPolicyState,
    DiscoveryReadiness, DiscoveryTarget, LaunchRefusedError, _require_discovery,
    _resolve_ordinary_observation_plan, _valid_discovery_digest, _validate_discovery_models,
    _validate_discovery_placement, _validate_discovery_target, parse_provider_filter,
    project_ordinary_discovery,
)
from .config import _parse_managed_provider_config_bytes
from .contracts import PersistedSelection, ProviderId, SelectionState
from .standing_policy import StandingPolicyStore
from .standing_policy_fs import ConfigSample, ObjectIdentity, ProtectedConfig, StoreIdentity
from .standing_policy_records import (
    Billing, ConfigEvidence, ConfigObservation, ConfigSeal, CredentialIdentity,
    ExposureLimits, ExposureObservation, Registration, RouteRule, canonical, digest, valid_scope,
)

_REFUSAL_MESSAGES = {
    "named_profile_set_unavailable": "Selected profile sets are unavailable for ordinary discovery.",
    "invalid_provider_filter": "Invalid provider narrowing for ordinary discovery.",
    "discovery_target_unavailable": "The narrowed provider is unavailable for ordinary discovery.",
    "no_discovery_rows": "No qualified subscription models are available for ordinary discovery.",
}
_UNAVAILABLE = "Ordinary provider discovery evidence could not be verified."


@dataclass(frozen=True)
class ProfileReadback:
    target: DiscoveryTarget
    placement: DiscoveryPlacement
    readiness: DiscoveryReadiness
    registration: Registration | None = field(repr=False)
    inventory: tuple[str, ...]


@dataclass(frozen=True)
class CanonicalScopeBinding:
    target: DiscoveryTarget
    placement: DiscoveryPlacement
    observation_id: str = field(repr=False)
    credential: CredentialIdentity = field(repr=False)
    billing_scope: str = field(repr=False)
    exposure_scope: str = field(repr=False)


class DiscoveryReadSession(Protocol):
    """Independent local readback for one placement and one verified lifetime.

    No method retains a source lock across calls. Methods refuse uncertainty
    and meet the deadline of the session. A scoped accessor verifies its
    attested mapping and producer epoch before opening scope data.
    """

    @property
    def policy_binding(self) -> StoreIdentity: ...

    @property
    def observation_id(self) -> str: ...

    def config_epoch(self) -> ConfigObservation:
        """Read the independently verified committed config epoch without beginning an observation."""
        ...

    def selection(self, kind: ProviderId) -> PersistedSelection: ...

    def local_profile(self, target: DiscoveryTarget) -> ProfileReadback: ...

    def canonical_scopes(self, target: DiscoveryTarget) -> CanonicalScopeBinding:
        """Resolve by target and session placement from the independent protected mapping."""
        ...

    def billing(self, scope: str) -> Billing: ...

    def exposure(self, scope: str) -> ExposureObservation:
        """Read the whole canonical scope, including shared and unresolved sibling holds."""
        ...

    def verify_unchanged(self) -> None:
        """Verify continuity from entry through both final store readbacks.

        Include config and policy transitions, selection, registration and model
        inventory, scope mapping, billing, and the whole canonical exposure scope.
        Refuse expiry, incoherence, or any transition even if values were restored.
        """
        ...


class DiscoveryReadAuthority(Protocol):
    """Host-supplied access to independently protected, local read-only sources."""

    def open_read(
        self, placement: DiscoveryPlacement, deadline: float,
    ) -> AbstractContextManager[DiscoveryReadSession]: ...


def _check_deadline(deadline: float) -> None:
    _require_discovery(type(deadline) is float and math.isfinite(deadline) and time.monotonic() < deadline)


def _request_kind(
    placement: DiscoveryPlacement, deadline: float, provider_filter: str, saved_row: DiscoveryTarget | None,
) -> ProviderId | None:
    _validate_discovery_placement(placement)
    _validate_discovery_target(saved_row)
    _check_deadline(deadline)
    _require_discovery(type(provider_filter) is str and len(provider_filter) <= 39)
    if not provider_filter:
        return None
    try:
        kind, label = parse_provider_filter(provider_filter)
    except LaunchRefusedError:
        pass
    else:
        return kind if label is None else None
    raise LaunchRefusedError("invalid_provider_filter", _REFUSAL_MESSAGES["invalid_provider_filter"])


def _validate_store_binding(binding: StoreIdentity) -> None:
    _require_discovery(type(binding) is StoreIdentity and type(binding.root) is ObjectIdentity
                       and type(binding.lock) is ObjectIdentity)


def _seal(epoch: ConfigObservation, evidence: ConfigEvidence) -> ConfigSeal:
    _require_discovery(type(epoch) is ConfigObservation and type(epoch.evidence) is ConfigEvidence
                       and _valid_discovery_digest(epoch.evidence.digest)
                       and _valid_discovery_digest(epoch.evidence.ancestry)
                       and epoch.evidence == evidence)
    return ConfigSeal(epoch.epoch, evidence.digest, evidence.ancestry)


def _discovery_config(sample: ConfigSample, seal: ConfigSeal, protected_config: ProtectedConfig) -> DiscoveryConfig:
    config, sets = _parse_managed_provider_config_bytes(sample.raw.data, sandbox=protected_config.sandbox)
    provider = config.launch.default_provider
    configured_default = DiscoveryTarget(*provider, config.launch.default_model) if provider else None
    return DiscoveryConfig(
        seal,
        tuple(DiscoveryInstance(item.kind, item.label, item.enabled, item.auth_mode) for item in config.instances),
        tuple(DiscoveryTarget(kind, label) for kind, label in config.provider_defaults.items()),
        configured_default,
        selected_set=sets.selected.name if sets.selected is not None else None,
    )


def _validate_profile(profile: ProfileReadback, target: DiscoveryTarget, placement: DiscoveryPlacement) -> None:
    _require_discovery(type(profile) is ProfileReadback)
    _validate_discovery_target(profile.target)
    _validate_discovery_placement(profile.placement)
    _require_discovery(profile.target == target and profile.placement == placement
                       and type(profile.readiness) is DiscoveryReadiness
                       and profile.readiness is not DiscoveryReadiness.UNCERTAIN)


def _validate_scope_binding(
    binding: CanonicalScopeBinding, registration: Registration, target: DiscoveryTarget,
    context: DiscoveryContext, rule: RouteRule | None,
) -> None:
    _require_discovery(type(binding) is CanonicalScopeBinding)
    _validate_discovery_target(binding.target)
    _validate_discovery_placement(binding.placement)
    _require_discovery(
        binding.target == target and binding.placement == context.placement
        and _valid_discovery_digest(binding.observation_id) and binding.observation_id == context.observation
        and type(binding.credential) is CredentialIdentity and binding.credential == registration.credential
        and valid_scope(binding.billing_scope) and binding.billing_scope == registration.billing_scope
        and valid_scope(binding.exposure_scope) and binding.exposure_scope == registration.exposure_scope,
    )
    if rule is not None:
        _require_discovery(
            binding.credential == rule.credential and binding.billing_scope == rule.billing.scope
            and binding.exposure_scope == rule.exposure.scope,
        )


def _precheck_profile(
    session: DiscoveryReadSession, target: DiscoveryTarget, context: DiscoveryContext, rule: RouteRule | None,
    deadline: float,
) -> tuple[ProfileReadback, CanonicalScopeBinding | None]:
    _check_deadline(deadline)
    profile = session.local_profile(target)
    _validate_profile(profile, target, context.placement)
    registration = profile.registration
    _validate_discovery_models(profile.inventory, tuple)
    if profile.readiness is not DiscoveryReadiness.QUALIFIED:
        _require_discovery(registration is None and not profile.inventory
                           and (profile.readiness is not DiscoveryReadiness.DISCONNECTED or rule is None))
        return profile, None
    _require_discovery(type(registration) is Registration and type(registration.credential) is CredentialIdentity
                       and type(registration.auth_mode) is str and registration.auth_mode == "subscription"
                       and valid_scope(registration.billing_scope) and valid_scope(registration.exposure_scope))
    _validate_discovery_models(registration.qualified_models, frozenset)
    _check_deadline(deadline)
    binding = session.canonical_scopes(target)
    _validate_scope_binding(binding, registration, target, context, rule)
    return profile, binding


def _precheck_batch(
    session: DiscoveryReadSession, config: DiscoveryConfig, context: DiscoveryContext,
    plan: tuple[tuple[DiscoveryTarget, RouteRule | None], ...], deadline: float,
) -> tuple[tuple[ProfileReadback, CanonicalScopeBinding | None], ...]:
    instances = {(item.kind, item.label): item for item in config.instances}
    checked = []
    for target, rule in plan:
        instance = instances[target.kind, target.label]
        if instance.enabled and instance.auth_mode == "subscription":
            checked.append(_precheck_profile(session, target, context, rule, deadline))
        else:
            checked.append((ProfileReadback(target, context.placement, DiscoveryReadiness.UNQUALIFIED, None, ()), None))
    return tuple(checked)


def _read_exposure(session: DiscoveryReadSession, scope: str, deadline: float) -> ExposureObservation:
    _check_deadline(deadline)
    exposure = session.exposure(scope)
    _require_discovery(type(exposure) is ExposureObservation and type(exposure.limits) is ExposureLimits
                       and exposure.limits.scope == scope)
    return exposure


def _read_billing(session: DiscoveryReadSession, scope: str, deadline: float) -> Billing:
    _check_deadline(deadline)
    billing = session.billing(scope)
    _require_discovery(type(billing) is Billing and billing.scope == scope)
    return billing


def _observe_scopes(
    session: DiscoveryReadSession, context: DiscoveryContext,
    checked: tuple[tuple[ProfileReadback, CanonicalScopeBinding | None], ...], deadline: float,
) -> tuple[DiscoveryObservation, ...]:
    bills = {}
    exposures = {}
    observations = []
    for profile, binding in checked:
        billing = exposure = None
        if binding is not None:
            billing_key, exposure_key = binding.billing_scope, binding.exposure_scope
            if billing_key not in bills:
                bills[billing_key] = _read_billing(session, billing_key, deadline)
            if exposure_key not in exposures:
                exposures[exposure_key] = _read_exposure(session, exposure_key, deadline)
            billing, exposure = bills[billing_key], exposures[exposure_key]
        observations.append(DiscoveryObservation(
            context, profile.target.kind, profile.target.label, profile.readiness,
            profile.registration, billing, exposure, profile.inventory,
        ))
    return tuple(observations)


def _known_refusal(error: LaunchRefusedError) -> LaunchRefusedError:
    return LaunchRefusedError(error.code, _REFUSAL_MESSAGES[error.code])


@dataclass(frozen=True)
class _DiscoveryRequest:
    placement: DiscoveryPlacement
    deadline: float
    provider_filter: str
    saved_row: DiscoveryTarget | None
    selection_kind: ProviderId | None


class OrdinaryDiscoveryReader:
    """Compose protected config, policy, and independent local observations."""

    def __init__(self, *, config: ProtectedConfig, policy: StandingPolicyStore, authority: DiscoveryReadAuthority):
        _require_discovery(type(config) is ProtectedConfig and type(policy) is StandingPolicyStore)
        self._config = config
        self._policy = policy
        self._authority = authority

    def read(
        self, *, placement: DiscoveryPlacement, deadline: float, provider_filter: str = "",
        saved_row: DiscoveryTarget | None = None,
    ) -> DiscoveryCatalog:
        selection_kind = _request_kind(placement, deadline, provider_filter, saved_row)
        request = _DiscoveryRequest(placement, deadline, provider_filter, saved_row, selection_kind)
        outcome = self._run_read(request)
        if isinstance(outcome, LaunchRefusedError):
            raise outcome
        return outcome

    def _run_read(self, request: _DiscoveryRequest) -> DiscoveryCatalog | LaunchRefusedError:
        outcome = None
        interruption = None
        try:
            with self._authority.open_read(request.placement, request.deadline) as session:
                try:
                    result = self._evaluate(session, request)
                    _check_deadline(request.deadline)
                    outcome = result
                except (KeyboardInterrupt, SystemExit) as error:
                    interruption = error
                    raise
            _check_deadline(request.deadline)
        except Exception:
            outcome = None
        if interruption is not None:
            raise interruption from None
        if outcome is None:
            raise LaunchRefusedError("ordinary_discovery_unavailable", _UNAVAILABLE)
        return outcome

    def _evaluate(
        self, session: DiscoveryReadSession, request: _DiscoveryRequest,
    ) -> DiscoveryCatalog | LaunchRefusedError:
        binding = session.policy_binding
        _validate_store_binding(binding)
        store = digest(canonical(["ordinary-discovery-policy-store-v1", asdict(binding)]))
        observation_id = session.observation_id
        _require_discovery(_valid_discovery_digest(observation_id))
        _check_deadline(request.deadline)
        epoch = session.config_epoch()
        _check_deadline(request.deadline)
        sample = self._config.read()
        seal = _seal(epoch, sample.evidence)
        config = _discovery_config(sample, seal, self._config)
        _check_deadline(request.deadline)
        snapshot = self._policy.snapshot(expected_binding=binding)
        head = snapshot.head.control
        context = DiscoveryContext(seal, store, head, observation_id, request.placement)
        policy = DiscoveryPolicy(store, head, DiscoveryPolicyState.TERMINAL, snapshot.rules)
        _check_deadline(request.deadline)
        # The catalog refuses selected sets before narrowing. Keep that outcome
        # provisional until the same final readbacks as an ordinary catalog.
        selection = self._read_selection(session, request.selection_kind) if config.selected_set is None else None
        result = self._project(session, request, config, context, policy, selection)
        _check_deadline(request.deadline)
        _require_discovery(self._policy.snapshot(expected_binding=binding) == snapshot)
        _check_deadline(request.deadline)
        evidence = self._config.recheck(sample)
        _check_deadline(request.deadline)
        _require_discovery(_seal(session.config_epoch(), evidence) == seal)
        _check_deadline(request.deadline)
        final_binding = session.policy_binding
        _validate_store_binding(final_binding)
        final_id = session.observation_id
        _require_discovery(final_binding == binding and _valid_discovery_digest(final_id)
                           and final_id == observation_id)
        _require_discovery(session.verify_unchanged() is None)
        return result

    @staticmethod
    def _read_selection(
        session: DiscoveryReadSession, kind: ProviderId | None,
    ) -> PersistedSelection | None:
        if kind is None:
            return None
        selection = session.selection(kind)
        _require_discovery(type(selection) is PersistedSelection and type(selection.state) is SelectionState
                           and (selection.label is None or type(selection.label) is str))
        return selection

    @staticmethod
    def _project(
        session: DiscoveryReadSession, request: _DiscoveryRequest, config: DiscoveryConfig,
        context: DiscoveryContext, policy: DiscoveryPolicy, selection: PersistedSelection | None,
    ) -> DiscoveryCatalog | LaunchRefusedError:
        try:
            plan = _resolve_ordinary_observation_plan(
                config=config, context=context, policy=policy, provider_filter=request.provider_filter,
                selection=selection,
            )
        except LaunchRefusedError as error:
            return _known_refusal(error)
        checked = _precheck_batch(session, config, context, plan, request.deadline)
        observations = _observe_scopes(session, context, checked, request.deadline)
        try:
            return project_ordinary_discovery(
                config=config, context=context, policy=policy, observations=observations,
                provider_filter=request.provider_filter, selection=selection, saved_row=request.saved_row,
            )
        except LaunchRefusedError as error:
            return _known_refusal(error)
