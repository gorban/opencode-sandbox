"""Synthetic Google ACP adapter for provider-selection and text fixtures.

The production registry keeps Google unqualified. This module accepts only
explicit workstation test inputs and an anonymous local peer supplied by tests.
"""

from collections.abc import Callable
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass, replace
import os
from pathlib import Path
import re
import secrets
import socket
import stat
from typing import cast

from oc_openai.proof_gate import ClosedProofSlotGate
from oc_openai.session_adapter import OpenAISessionAdapter, _SlotReleaseGate
from oc_openai.session_broker import SessionBroker, SessionPolicy, _SessionJob, _build_relay_args
from oc_providers.catalog import expected_provider_display_name
from oc_providers.contracts import (
    InstancePreflight,
    OrdinaryHoldSummary,
    PersistedSelection,
    ProviderId,
    ProviderInstanceSpec,
    ProviderIntegrityError,
    ReadinessState,
    RelayMountPaths,
    SelectionState,
    SlotHandle,
    is_valid_instance_label,
    is_valid_model_slug,
)
from oc_providers.prepared_route import PreparedRouteBinding

from .text_broker import LocalGoogleTextBroker
from .text_turn import ClosedGoogleConnection, GoogleTextBinding, SyntheticGoogleTurn


@dataclass(frozen=True, slots=True)
class SyntheticGoogleProfile:
    label: str
    generation: str
    selection_epoch: str
    models: tuple[str, ...]
    account_key: str | None = None


@dataclass(frozen=True, slots=True)
class SyntheticGooglePolicy:
    selected: tuple[str, str]
    config_digest: str
    instructions_digest: str
    output_limit: int
    receipt_dir: Path
    config_current: Callable[[], bool]
    profile_current: Callable[[SyntheticGoogleProfile], bool]
    launch_approved: Callable[[GoogleTextBinding], bool]
    open_peer: Callable[[GoogleTextBinding], AbstractContextManager[socket.socket]]
    attended_owner_current: Callable[[], bool] | None = None
    attended_relay_peer: tuple[int, int, int] | None = None
    ordinary_hold_store: object | None = None


class SyntheticGoogleTextAdapter:
    """Supply model metadata and an owner-approved, one-turn synthetic ACP slot."""

    kind: ProviderId = "google"

    def __init__(self, profiles, policy: SyntheticGooglePolicy):
        self._profiles = {profile.label: profile for profile in profiles}
        self._policy = policy
        self._receipt_identity = _receipt_identity(policy.receipt_dir)
        if (not _HEX_DIGEST.fullmatch(policy.config_digest) or not _HEX_DIGEST.fullmatch(policy.instructions_digest)
                or type(policy.output_limit) is not int or not 1 <= policy.output_limit <= 2048):
            raise ProviderIntegrityError("google_fixture_policy", "Invalid synthetic Google text policy.")
        if len(self._profiles) != len(profiles) or not all(map(_valid_profile, profiles)):
            raise ProviderIntegrityError("google_fixture_profile", "Invalid synthetic Google profile.")

    def is_qualified(self, auth_mode, placement):
        return auth_mode == "subscription" and placement == "sandbox"

    def active_label(self):
        return None

    def selection_state(self):
        return PersistedSelection(SelectionState.UNSET)

    def discover_instances(self):
        return tuple(ProviderInstanceSpec("google", profile.label, True, "subscription")
                     for profile in self._profiles.values())

    def preflight_instance(self, instance):
        profile = self._profiles.get(instance.label)
        if profile is None:
            return InstancePreflight(instance, ReadinessState.DISCONNECTED)
        if (not instance.enabled or instance.kind != self.kind
                or not self.is_qualified(instance.auth_mode, "sandbox")):
            return InstancePreflight(instance, ReadinessState.UNQUALIFIED)
        if self._policy.profile_current(profile) is not True:
            raise ProviderIntegrityError("google_fixture_profile", "Synthetic Google profile changed.")
        held = self._check_ordinary_hold(instance, profile)
        if held is not None:
            return held
        return InstancePreflight(
            instance, ReadinessState.READY, profile.models, route_policy="synthetic Google ACP", handle=profile,
        )

    def _check_ordinary_hold(
        self, instance: ProviderInstanceSpec, profile: SyntheticGoogleProfile,
    ) -> InstancePreflight | None:
        store = self._policy.ordinary_hold_store
        if store is None or profile.account_key is None:
            return None
        from oc_providers.ordinary_holds import OrdinaryHoldLockBusyError
        try:
            insp = store.inspect_account(profile.account_key)
        except OrdinaryHoldLockBusyError:
            return InstancePreflight(
                instance,
                ReadinessState.NEEDS_VERIFY,
                route_policy="hold_lock_busy: another hold check is in progress; try again",
            )
        if not insp.held:
            return None
        cmd = f"oc-sandbox google recover-hold {instance.label}" if insp.recoverable else ""
        return InstancePreflight(
            instance,
            ReadinessState.HELD,
            ordinary_hold=OrdinaryHoldSummary(
                provider="google", reason=insp.reason, digest=insp.digest,
                recovery_command=cmd, detail=insp.detail,
            ),
        )

    def provider_config_entry(self, preflight, *, port, worker_token, display_label=None):
        label = display_label or preflight.spec.label
        return {
            "name": expected_provider_display_name(preflight, label),
            "package": "@opencode/ai/providers/openai-compatible/responses",
            "settings": {"baseURL": f"http://127.0.0.1:{port}/v1", "apiKey": worker_token, "store": False},
            "models": {
                model: {
                    "name": f"{model} - {label}",
                    "capabilities": {"tools": False, "input": ["text"], "output": ["text"]},
                    "limit": {"context": 65536, "output": self._policy.output_limit},
                }
                for model in preflight.models
            },
        }

    def verify_prepared_fixture_preflight(self, projected, *, approved_binding, approved_full,
                                          require_owner_current) -> InstancePreflight:
        """Verify the fixture's derived singleton before the owner can allocate a slot."""
        try:
            _require_prepared_fixture(
                _prepared_fixture_binding(approved_binding) and _prepared_fixture_row(projected)
                and _prepared_fixture_row(approved_full) and callable(require_owner_current),
            )
            _require_prepared_fixture(require_owner_current(approved_binding, approved_full) is None)
            fresh = self.preflight_instance(approved_full.spec)
            _require_prepared_fixture(_prepared_fixture_row(fresh) and fresh == approved_full)
            _require_prepared_fixture(self._current(fresh.handle))
            _require_prepared_fixture(_prepared_fixture_matches(fresh, approved_binding, self._policy))
            expected = cast(InstancePreflight, replace(fresh, models=(approved_binding.model,)))
            _require_prepared_fixture(projected == expected)
            _require_prepared_fixture(require_owner_current(approved_binding, approved_full) is None)
        except Exception:
            raise _prepared_fixture_refused() from None
        return expected

    def open_slot(self, preflight, *, slot_index, slot_root, port, worker_token,
                  acknowledged_exposure_digest, on_revoke, request_budget=None):
        del request_budget
        return self._open_slot(
            preflight, slot_index, slot_root, port, worker_token, acknowledged_exposure_digest, on_revoke,
            discovery_only=False,
        )

    def open_discovery_slot(self, preflight, *, slot_index, slot_root, port, worker_token,
                            acknowledged_exposure_digest, on_revoke, request_budget=None):
        del request_budget
        return self._open_slot(
            preflight, slot_index, slot_root, port, worker_token, acknowledged_exposure_digest, on_revoke,
            discovery_only=True,
        )

    def _current(self, profile):
        try:
            return (self._policy.config_current() is True and self._policy.profile_current(profile) is True
                    and os.path.samestat(self._receipt_identity, _receipt_identity(self._policy.receipt_dir)))
        except Exception:
            return False

    def _broker(self, preflight, job, port, token, *, discovery_only, on_revoke):
        profile = preflight.handle
        scope = preflight.spec.scoped_id
        selected_scope, selected_model = self._policy.selected
        model = selected_model if selected_scope == scope else profile.models[0]
        if model not in profile.models:
            raise ProviderIntegrityError("google_fixture_model", "The approved synthetic Google model changed.")
        binding = GoogleTextBinding(
            scope, model, job.incarnation, profile.generation, profile.selection_epoch, self._policy.config_digest,
        )

        def current(_binding):
            return self._current(profile)

        turn = None
        broker_type = SessionBroker
        strict_options = {}
        if (not discovery_only and selected_scope == scope and self._policy.attended_owner_current is not None
                and self._policy.attended_relay_peer is not None):
            turn = SyntheticGoogleTurn(
                binding, current, self._policy.launch_approved, job, self._policy, self._receipt_identity,
            )
            broker_type = LocalGoogleTextBroker
            strict_options = {
                "owner_current": self._policy.attended_owner_current, "relay_peer": self._policy.attended_relay_peer,
            }
        broker = broker_type(
            socket_path=job.provider_socket, relay_proof=job.relay_proof, worker_token=token,
            lease=job.lease, connection=turn or ClosedGoogleConnection(binding, current), binding=binding,
            models=preflight.models, profile_label=profile.label, expected_port=port,
            policy=SessionPolicy(
                exposure_dir=self._policy.receipt_dir, is_selected=lambda: current(binding),
                proof_gate=None if turn is not None else ClosedProofSlotGate(scope), job_incarnation=job.incarnation,
                on_revoke=on_revoke,
            ),
            **strict_options,
        )
        return broker, turn

    @contextmanager
    def _open_slot(self, preflight, slot_index, slot_root, port, token, exposure, on_revoke, *, discovery_only):
        if (exposure is not None or preflight.readiness != ReadinessState.READY
                or self.preflight_instance(preflight.spec) != preflight or not self._current(preflight.handle)):
            raise ProviderIntegrityError("google_fixture_drift", "Synthetic Google slot authority changed.")

        job = _SessionJob(slot_root, "inc_" + secrets.token_hex(16))
        release = _SlotReleaseGate()
        broker = None
        turn = None
        try:
            job.prepare()
            broker, turn = self._broker(
                preflight, job, port, token, discovery_only=discovery_only, on_revoke=lambda: on_revoke(slot_index),
            )
            broker.start()
            yield _slot_handle(preflight, slot_index, port, job, broker, release)
        finally:
            _close_slot(job, broker, release, turn)


_HEX_DIGEST = re.compile(r"[0-9a-f]{64}")


def _prepared_fixture_refused():
    return ProviderIntegrityError("google_prepared_fixture_refused")


def _require_prepared_fixture(condition):
    if not condition:
        raise _prepared_fixture_refused()


def _text_tuple(value):
    return type(value) is tuple and all(type(item) is str for item in value)


def _prepared_fixture_binding(binding):
    return (type(binding) is PreparedRouteBinding and binding.registration.provider == "google"
            and binding.auth_mode == "subscription" and binding.exposure_digest is None)


def _prepared_fixture_spec(spec):
    return (type(spec) is ProviderInstanceSpec and type(spec.kind) is str and spec.kind == "google"
            and is_valid_instance_label(spec.label) and spec.enabled is True
            and type(spec.auth_mode) is str and spec.auth_mode == "subscription"
            and all(value is None or type(value) is str for value in (
                spec.credential_ref, spec.cli_path, spec.default_model,
            )))


def _prepared_fixture_profile(profile):
    return (type(profile) is SyntheticGoogleProfile and type(profile.generation) is str
            and type(profile.selection_epoch) is str and _text_tuple(profile.models) and _valid_profile(profile))


def _prepared_fixture_row(row):
    return (type(row) is InstancePreflight and _prepared_fixture_spec(row.spec)
            and row.readiness is ReadinessState.READY and _text_tuple(row.models)
            and row.exposure_hold is None and type(row.route_policy) is str and _prepared_fixture_profile(row.handle))


def _prepared_fixture_matches(fresh, binding, policy):
    selection = policy.selected
    if not _text_tuple(selection) or len(selection) != 2 or type(policy.config_digest) is not str:
        return False
    profile = fresh.handle
    registration = binding.registration
    return (
        (fresh.spec.scoped_id, profile.label, profile.generation, profile.selection_epoch, fresh.route_policy,
         policy.config_digest)
        == (binding.scoped_id, registration.label, registration.generation, registration.selection_epoch,
            binding.route_policy, binding.config_digest)
        and selection == (binding.scoped_id, binding.model) and binding.model in fresh.models
    )


def _receipt_identity(directory):
    info = directory.lstat()
    if (directory.resolve(strict=True) != directory or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700):
        raise ProviderIntegrityError("google_fixture_receipt_dir", "Synthetic Google attempt is not private.")
    return info


def _valid_profile(profile):
    return (is_valid_instance_label(profile.label) and bool(profile.generation) and bool(profile.selection_epoch)
            and bool(profile.models) and len(set(profile.models)) == len(profile.models)
            and all(is_valid_model_slug(model) for model in profile.models))


def _active_clients(broker):
    with broker._lock:
        return bool(broker._clients)


def _slot_handle(preflight, index, port, job, broker, release):
    route = preflight.spec.qualified_name

    def relay_args(spec):
        if isinstance(broker, LocalGoogleTextBroker):
            raise ProviderIntegrityError("google_attended_relay_unwired", "The strict Google relay is fixture-only.")
        return _build_relay_args(spec, job, slot_index=index, port=port, provider_label=route)

    def release_confirmed():
        if isinstance(broker, LocalGoogleTextBroker) and not broker._attended.checkpoint():
            release.deny_release()
            return False
        return release.is_release_confirmed()

    return SlotHandle(
        slot_index=index, scoped_id=preflight.spec.scoped_id, provider_label=route, port=port,
        job=job, broker=broker, lease=job.lease, build_relay_args=relay_args,
        mark_relay_created=release.mark_relay_created, confirm_relay_removed=release.confirm_relay_removed,
        authorize_lease_release=release.authorize_release, deny_lease_release=release.deny_release,
        bind_release_authority=release.bind_authority, lease_release_confirmed=release_confirmed,
        relay_paths=RelayMountPaths(job.source_dir, job.provider_socket, job.grant, job.proof_file),
        revoke_grant=job.revoke, close_broker=broker.close, activate_route=job.activate,
        route_state=lambda: OpenAISessionAdapter._job_route_state(job),
        is_revoked=broker._revoked.is_set, has_active_clients=lambda: _active_clients(broker),
    )


def _close_slot(job, broker, release, turn):
    try:
        try:
            if turn is not None:
                broker.begin_close()
            job.revoke()
        finally:
            if broker is not None:
                broker.close()
                if _active_clients(broker):
                    raise RuntimeError("Synthetic Google broker clients did not retire.")
    except BaseException:
        release.deny_release()
        raise
    if turn is None:
        if release.allows_release():
            release.record_outcome("removed")
        return
    broker.finish_release(turn, release)
