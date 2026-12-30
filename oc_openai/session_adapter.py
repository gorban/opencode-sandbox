"""OpenAI ChatGPT subscription adapter for the multi-provider sandbox launcher."""

from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import secrets
import threading
import time

from oc_providers.contracts import (
    ExposureHoldSummary,
    InstancePreflight,
    OrdinaryHoldSummary,
    PersistedSelection,
    ProviderId,
    ProviderInstanceSpec,
    ProviderIntegrityError,
    ReadinessState,
    RelayMountPaths,
    RequestBudgetProtocol,
    SelectionState,
    SlotHandle,
    SlotRouteState,
    is_valid_instance_label,
)
from oc_providers.ordinary_holds import (
    OrdinaryHoldError,
    OrdinaryHoldLockBusyError,
    OrdinaryHoldStore,
    derive_openai_account_key,
)
from .cli import PYJWT_INSTALL_CMD, Reason, RouteUnavailable, append_pyjwt_hint
from .connection import ConnectionError
from .exposure import ExposureError, ExposureLedger
from .live import make_backend
from .profiles import Profile, ProfileError
from .proof_gate import ClosedProofSlotGate
from .session_broker import (
    SessionBroker,
    SessionPolicy,
    _SessionJob,
    _build_relay_args,
    build_openai_provider_entry,
)

_ERR_PROFILE_INTEGRITY = "OpenAI profile registry failed integrity checks."
_ERR_STORE_INTEGRITY = "OpenAI credential store failed integrity checks."
_ERR_EXPOSURE_BUSY = "Another oc-sandbox command is using the OpenAI request records. Try again in a moment."
# Every running session reads these records several times a second, so a start can meet a held lock.
_EXPOSURE_WAIT_SECONDS = 2.0
_FALLBACK_LABEL = "<label>"
_EXPIRED_SIGNIN_TEMPLATE = "Your ChatGPT sign-in has expired. Sign in again: oc-sandbox openai connect {label}"

_INTEGRITY_REASONS = frozenset({
    Reason.EXPOSURE_UNAVAILABLE,
    Reason.PROFILE_CONFLICT,
    Reason.PROOF_FAILED,
    Reason.PROVIDER_DATA,
    Reason.PYJWT_REQUIRED,
    Reason.PLACEMENT,
})

_STORE_INTEGRITY_CODES = frozenset({
    "untrusted_connection_path",
    "untrusted_connection_file",
    "invalid_connection_state",
    "connection_storage_unavailable",
})

_CONNECT_CODES = frozenset({
    "sign_in_expired",
    "not_signed_in",
    "openai_reconnect_required",
    "openai_connection_required",
    "invalid_openai_identity",
    "route_scope",
    "chatgpt_plan_scope_missing",
    "chatgpt_auth_rejected",
    "invalid_openai_token_response",
    "openai_account_mismatch",
})

_NEEDS_VERIFY_TEMPLATES: dict[str, str] = {
    "sign_in_expired": _EXPIRED_SIGNIN_TEMPLATE,
    "not_signed_in": "Not signed in. Run: oc-sandbox openai connect {label}",
    "openai_reconnect_required": _EXPIRED_SIGNIN_TEMPLATE,
    "openai_connection_required": _EXPIRED_SIGNIN_TEMPLATE,
    "invalid_openai_identity": "Saved ChatGPT account identity is missing. Sign in again: oc-sandbox openai connect {label}",
    "route_scope": "Your ChatGPT sign-in lacks the required plan scope. Sign in again: oc-sandbox openai connect {label}",
    "chatgpt_plan_scope_missing": "Your ChatGPT sign-in lacks the required plan scope. Sign in again: oc-sandbox openai connect {label}",
    "chatgpt_auth_rejected": "ChatGPT rejected the saved sign-in. Sign in again: oc-sandbox openai connect {label}",
    "invalid_openai_token_response": "OpenAI returned an unusable sign-in token. Sign in again: oc-sandbox openai connect {label}",
    "openai_account_mismatch": "Saved ChatGPT account registration no longer matches. Sign in again: oc-sandbox openai connect {label}",
    "hold_lock_busy": "Another hold check is in progress; try again",
    "connection_storage_busy": "ChatGPT connection storage is busy; try again",
    "profile_busy": "Another ChatGPT request is in progress; try again",
    "profile_connect_busy": "A ChatGPT sign-in attempt is already active; try again",
    "managed_retirement": "A previous ChatGPT disconnection is still finishing; try again",
    "provider_network_error": "Could not reach OpenAI over the network; try again",
    "provider_tls_close_timeout": "Connection to OpenAI timed out; try again",
    "provider_send_uncertain": "Could not confirm the request to OpenAI; try again",
    "openai_operation_timed_out": "OpenAI did not answer in time; try again",
    "invalid_provider_http": "OpenAI returned an unreadable HTTP response; try again",
    "provider_transport": "Could not reach OpenAI over the network; try again",
    "openai_refresh_failed": "OpenAI could not renew the session right now; try again",
    "openai_refresh_deferred": "OpenAI token renewal is temporarily deferred; try again",
    "chatgpt_unavailable": "OpenAI is temporarily unavailable; try again",
    "chatgpt_route_unavailable": "OpenAI is temporarily unavailable; try again",
    "chatgpt_usage_limit": "OpenAI reported a ChatGPT plan usage limit; try again later",
    "provider_limit": "OpenAI reported a ChatGPT plan usage limit; try again later",
    "empty_model_catalog": "OpenAI returned no usable models; run oc-sandbox openai verify",
    "model_unavailable": "OpenAI did not list the required model; run oc-sandbox openai verify",
    "connection_changed": "The saved ChatGPT connection changed; run oc-sandbox openai verify",
    "connection_retired": "The saved ChatGPT connection changed; run oc-sandbox openai verify",
    "qualification": "The ChatGPT route is disabled pending qualification; run oc-sandbox openai verify",
    "chatgpt_plan_ineligible": "This ChatGPT account is not eligible for the route; run oc-sandbox openai verify",
    "chatgpt_access_refused": "OpenAI refused access to the model list; run oc-sandbox openai verify",
    "chatgpt_request_unsupported": "OpenAI did not accept the model list request; run oc-sandbox openai verify",
    "chatgpt_usage_unavailable": "OpenAI could not check ChatGPT plan access; run oc-sandbox openai verify",
    "provider_response_failed": "OpenAI did not return a usable model list; run oc-sandbox openai verify",
    "provider_rejected": "OpenAI rejected the model list request; run oc-sandbox openai verify",
    "invalid_openai_models": "OpenAI returned an unusable model list; run oc-sandbox openai verify",
    "invalid_provider_json": "OpenAI returned unreadable model data; run oc-sandbox openai verify",
    "provider_response_too_large": "OpenAI returned an oversized model list; run oc-sandbox openai verify",
}


def _needs_verify_detail(code: str, label: str) -> str:
    """Project a closed reason code into a static plain-English refusal with one next command."""
    if code in _NEEDS_VERIFY_TEMPLATES:
        safe_label = label if is_valid_instance_label(label) else _FALLBACK_LABEL
        detail = f"{code}: {_NEEDS_VERIFY_TEMPLATES[code].format(label=safe_label)}"
        return append_pyjwt_hint(detail) if code in _CONNECT_CODES else detail
    return "verification_required: ChatGPT registration could not be verified; run oc-sandbox openai verify"


@dataclass(frozen=True)
class _OpenAISlotTarget:
    profile: Profile
    conn: object
    binding: object


class _SlotReleaseGate:
    """Thread-safe durable lease release predicate bound to coordinator authority and sticky revocation."""

    def __init__(self, *, retains_slot_root: bool = False) -> None:
        self.retains_slot_root = retains_slot_root
        self._lock = threading.Lock()
        self._relay_created = False
        self._relay_removed = False
        self._release_authorized = False
        self._release_denied = False
        self._coordinated = False
        self._publish_claimed = False
        self._hold_cleared = False
        self._hold_settler: Callable[..., bool] | None = None
        self._authority: Callable[[], bool] | None = None
        self._outcome: str | None = None
        self._lease_publication_started = False

    @contextmanager
    def lease_publication(self):
        with self._lock:
            self._lease_publication_started = True
        yield True

    def slot_root_removal_confirmed(self) -> bool:
        with self._lock:
            if not self._lease_publication_started:
                return True
        return self.is_release_confirmed()

    def bind_hold_settler(self, settler: Callable[..., bool]) -> None:
        with self._lock:
            self._hold_settler = settler

    def mark_hold_settled(self) -> None:
        with self._lock:
            self._hold_cleared = True

    def is_coordinated(self) -> bool:
        with self._lock:
            return self._coordinated

    def mark_relay_created(self) -> None:
        with self._lock:
            self._relay_created = True
            self._relay_removed = False
            self._release_authorized = False

    def confirm_relay_removed(self) -> None:
        with self._lock:
            if not self._release_denied:
                self._relay_removed = True

    def authorize_release(self) -> None:
        with self._lock:
            if self._release_denied:
                return
            if not self._relay_created or self._relay_removed:
                self._release_authorized = True

    def deny_release(self) -> None:
        """Strictly non-blocking, zero-I/O sticky denial; pre-persisted hold remains durable on disk."""
        with self._lock:
            self._release_denied = True
            self._release_authorized = False
            self._relay_removed = False

    def bind_authority(self, predicate: Callable[[], bool]) -> None:
        if not callable(predicate):
            raise ProviderIntegrityError("invalid_slot_hook", "Release authority predicate must be callable.")
        with self._lock:
            if self._authority is not None:
                raise ProviderIntegrityError("duplicate_release_authority", "Release authority is already bound.")
            self._authority = predicate
            self._coordinated = True

    def record_outcome(self, outcome: str) -> None:
        with self._lock:
            self._outcome = outcome

    def claim_settlement_publish(self, *, require_outcome: bool = True, allow_absent: bool = False) -> bool:
        """Strict leaf lock: atomically claim one-shot publication authority (zero I/O, no callbacks)."""
        with self._lock:
            if self._release_denied or self._publish_claimed:
                return False
            allowed_outcomes = ("removed", "absent") if allow_absent else ("removed",)
            if require_outcome and self._outcome not in allowed_outcomes:
                return False
            if self._relay_created and not (self._relay_removed and self._release_authorized):
                return False
            self._publish_claimed = True
            return True

    def finalize_durable_release(
        self, *, authorizer: Callable[[Callable[[], bool]], bool] | None = None,
    ) -> bool:
        """Settle durable hold or verify clean absent release under coordinator/gate authorization."""
        with self._lock:
            if self._hold_cleared:
                return True
            if self._release_denied or self._outcome not in ("removed", "absent"):
                return False
            is_absent = self._outcome == "absent"
            settler = self._hold_settler
        leaf_claim = (
            (lambda: self.claim_settlement_publish(allow_absent=True))
            if is_absent
            else self.claim_settlement_publish
        )
        before_publish = (
            (lambda: authorizer(leaf_claim) is True)
            if authorizer is not None
            else leaf_claim
        )
        if settler is not None:
            if settler(before_publish=before_publish) is not True:
                return False
        elif before_publish() is not True:
            return False
        with self._lock:
            self._hold_cleared = True
            return True

    def is_release_confirmed(self) -> bool:
        with self._lock:
            if self._outcome not in ("removed", "absent"):
                return False
            if self._hold_cleared and self._publish_claimed:
                return True
            if self._release_denied:
                return False
            if self._coordinated and self._hold_settler is not None and not self._hold_cleared:
                return False
            return True

    def allows_release(self) -> bool:
        with self._lock:
            if self._release_denied:
                return False
            if self._relay_created and not (self._relay_removed and self._release_authorized):
                return False
            authority = self._authority
        if authority is None:
            return True
        try:
            return authority() is True
        except Exception:
            return False

    def __call__(self) -> bool:
        return self.allows_release()

    @contextmanager
    def commit_fence(self):
        """Re-check sticky denial immediately before the store replacement."""
        yield self.allows_release()


class OpenAISessionAdapter:
    """Host-only ProviderSessionAdapter for qualified ChatGPT subscription registrations."""

    kind: ProviderId = "openai"

    def __init__(self, backend=None, *, proof_gate=None):
        self._backend = backend
        self._proof_gate = proof_gate

    def _get_backend(self):
        if self._backend is None:
            self._backend = make_backend()
        return self._backend

    def is_qualified(self, auth_mode: str, placement: str) -> bool:
        return auth_mode == "subscription" and placement == "sandbox"

    def active_label(self) -> str | None:
        backend = self._get_backend()
        try:
            return backend.active_label()
        except ProfileError as exc:
            raise ProviderIntegrityError(exc.code, _ERR_PROFILE_INTEGRITY) from None

    def selection_state(self) -> PersistedSelection:
        backend = self._get_backend()
        try:
            view = backend.profiles.snapshot()
        except ProfileError as exc:
            raise ProviderIntegrityError(exc.code, _ERR_PROFILE_INTEGRITY) from None
        if view.active is not None and not view.active.retiring:
            return PersistedSelection(SelectionState.SELECTED, label=view.active.label)
        if view.saved or view.unpublished:
            return PersistedSelection(SelectionState.DISCONNECTED)
        return PersistedSelection(SelectionState.UNSET)

    @staticmethod
    def _is_retired_and_idle(backend, profile: Profile) -> bool:
        if not profile.retiring:
            return False
        try:
            conn = backend._connection(profile.directory)
            bound = profile.client_id is not None
            return conn.status() == "disconnected" and not conn.has_active_leases(
                expected_client=profile.client_id if bound else None,
                require_existing=bound,
            )
        except ConnectionError as exc:
            raise ProviderIntegrityError(exc.code, _ERR_STORE_INTEGRITY) from None

    def discover_instances(self) -> tuple[ProviderInstanceSpec, ...]:
        backend = self._get_backend()
        try:
            view = backend.profiles.snapshot()
        except ProfileError as exc:
            raise ProviderIntegrityError(exc.code, _ERR_PROFILE_INTEGRITY) from None

        seen_normalized: set[str] = set()
        discovered: list[ProviderInstanceSpec] = []
        for profile in (*view.saved, *view.unpublished):
            if self._is_retired_and_idle(backend, profile):
                continue
            if not is_valid_instance_label(profile.label):
                raise ProviderIntegrityError(
                    "invalid_saved_label",
                    f"Saved OpenAI registration '{profile.label}' does not match canonical I4d label syntax. "
                    f"Disconnect it with `oc-sandbox openai disconnect {profile.label}` and reconnect with a "
                    "lowercase alphanumeric/hyphen label.",
                )
            normalized = profile.label.lower().replace("_", "-")
            if normalized in seen_normalized:
                raise ProviderIntegrityError(
                    "colliding_saved_label",
                    f"Saved OpenAI registration '{profile.label}' collides with another label.",
                )
            seen_normalized.add(normalized)
            discovered.append(
                ProviderInstanceSpec(
                    kind="openai",
                    label=profile.label,
                    enabled=True,
                    auth_mode="subscription",
                )
            )
        return tuple(discovered)

    def _inspect_shared_exposure(self, backend, *, deadline=None, cancelled=None) -> ExposureHoldSummary | None:
        wait = _EXPOSURE_WAIT_SECONDS
        if deadline is not None:
            wait = min(wait, deadline - time.monotonic())
        try:
            hold = ExposureLedger(backend._state).inspect_hold(wait=wait, cancelled=cancelled)
        except ExposureError as exc:
            code = exc.args[0] if exc.args and type(exc.args[0]) is str else "exposure_store_unavailable"
            raise ProviderIntegrityError(
                code,
                _ERR_EXPOSURE_BUSY if code == "exposure_lock_busy"
                else f"OpenAI exposure ledger failed integrity checks ({code}).",
            ) from None
        if not hold.blocked:
            return None
        return ExposureHoldSummary(
            scope_id="openai",
            file_count=hold.file_count,
            unsettled_count=hold.unsettled_count,
            digest=hold.digest,
        )

    def _preflight_models(
        self, conn, binding, *, deadline=None, cancelled=None
    ) -> tuple[tuple[str, ...], dict[str, object] | None, str | None]:
        try:
            models, metadata = (
                conn.models_with_metadata(binding, deadline=deadline, cancelled=cancelled)
                if deadline is not None else conn.models_with_metadata(binding)
            )
        except ConnectionError as exc:
            if exc.code in _STORE_INTEGRITY_CODES:
                raise ProviderIntegrityError(exc.code, _ERR_STORE_INTEGRITY) from None
            return (), None, exc.code
        return (tuple(models), metadata, None) if models else ((), None, None)

    def preflight_instance(self, instance: ProviderInstanceSpec) -> InstancePreflight:
        return self.preflight_for_admission(instance)

    @staticmethod
    def same_admission_target(original: object, current: object) -> bool:
        if not isinstance(original, _OpenAISlotTarget) or not isinstance(current, _OpenAISlotTarget):
            return False
        first = original.profile
        second = current.profile
        return (first.label, first.directory, first.host_id, first.epoch, first.client_id, original.binding) == (
            second.label, second.directory, second.host_id, second.epoch, second.client_id, current.binding
        )

    def _resolve_account_key(self, conn, binding) -> str | None:
        subject_fn = getattr(conn, "account_subject", None)
        if not callable(subject_fn):
            return None
        subject = subject_fn(binding)
        return derive_openai_account_key(subject)

    def _inspect_ordinary_hold(
        self, backend, instance: ProviderInstanceSpec, account_key: str | None,
    ) -> InstancePreflight | None:
        if account_key is None:
            return None
        store = OrdinaryHoldStore(backend._state, "openai")
        try:
            insp = store.inspect_account(account_key)
        except OrdinaryHoldLockBusyError:
            return InstancePreflight(
                spec=instance,
                readiness=ReadinessState.NEEDS_VERIFY,
                route_policy=_needs_verify_detail("hold_lock_busy", instance.label),
            )
        if not insp.held:
            return None
        safe_label = instance.label if is_valid_instance_label(instance.label) else _FALLBACK_LABEL
        recovery_cmd = f"oc-sandbox openai recover-hold {safe_label}" if insp.recoverable else ""
        detail = insp.detail
        if insp.reason == "hold_store_untrusted":
            detail = (
                f"inspect permissions on {store.root} before launching — "
                "per-label recover-hold cannot repair the shared directory"
            )
        return InstancePreflight(
            spec=instance,
            readiness=ReadinessState.HELD,
            ordinary_hold=OrdinaryHoldSummary(
                provider="openai",
                reason=insp.reason,
                digest=insp.digest,
                recovery_command=recovery_cmd,
                detail=detail,
            ),
        )

    def _held_preflight_for_route_unavailable(
        self, backend, instance: ProviderInstanceSpec, exc: RouteUnavailable,
    ) -> InstancePreflight:
        resolve_fn = getattr(backend, "resolve_saved_account_key", None)
        if callable(resolve_fn):
            try:
                account_key, _ = resolve_fn(instance.label)
                held = self._inspect_ordinary_hold(backend, instance, account_key)
                if held is not None:
                    return held
            except (RouteUnavailable, ProfileError, ConnectionError, OrdinaryHoldError):
                pass
        if not exc.recoverable:
            raise ProviderIntegrityError(
                "ordinary_hold_untrusted",
                "OpenAI ordinary hold storage requires host inspection.",
            ) from None
        safe_label = instance.label if is_valid_instance_label(instance.label) else _FALLBACK_LABEL
        return InstancePreflight(
            spec=instance,
            readiness=ReadinessState.HELD,
            ordinary_hold=OrdinaryHoldSummary(
                provider="openai",
                reason="ordinary_hold",
                digest="",
                recovery_command=f"oc-sandbox openai recover-hold {safe_label}",
                detail="active ordinary hold",
            ),
        )

    def _preflight_from_route_unavailable(
        self, backend, instance: ProviderInstanceSpec, exc: RouteUnavailable,
    ) -> InstancePreflight:
        if exc.reason in _INTEGRITY_REASONS:
            if exc.reason is Reason.PYJWT_REQUIRED:
                raise ProviderIntegrityError(
                    exc.reason.value,
                    "Sign in requires PyJWT with crypto support in the workstation Python. "
                    f"Install it with: {PYJWT_INSTALL_CMD}",
                ) from None
            raise ProviderIntegrityError(exc.reason.value, f"OpenAI integrity check failed ({exc.reason.value}).") from None
        if exc.reason is Reason.ORDINARY_HOLD:
            return self._held_preflight_for_route_unavailable(backend, instance, exc)
        if exc.reason is Reason.PROFILE_NOT_FOUND:
            return InstancePreflight(spec=instance, readiness=ReadinessState.DISCONNECTED)
        if exc.reason is Reason.NOT_SIGNED_IN:
            return InstancePreflight(
                spec=instance,
                readiness=ReadinessState.DISCONNECTED,
                route_policy=_needs_verify_detail("not_signed_in", instance.label),
            )
        return InstancePreflight(
            spec=instance,
            readiness=ReadinessState.NEEDS_VERIFY,
            route_policy=_needs_verify_detail(exc.reason.value, instance.label),
        )

    def preflight_for_admission(
        self, instance: ProviderInstanceSpec, *, deadline=None, cancelled=None
    ) -> InstancePreflight:
        if instance.kind != "openai" or not self.is_qualified(instance.auth_mode, "sandbox"):
            return InstancePreflight(spec=instance, readiness=ReadinessState.UNQUALIFIED)

        backend = self._get_backend()
        try:
            profile, conn, binding = backend.profile_connection(instance.label)
        except ProfileError as exc:
            raise ProviderIntegrityError(exc.code, _ERR_PROFILE_INTEGRITY) from None
        except RouteUnavailable as exc:
            return self._preflight_from_route_unavailable(backend, instance, exc)

        try:
            account_key = self._resolve_account_key(conn, binding)
        except ConnectionError as exc:
            if exc.code in _STORE_INTEGRITY_CODES:
                raise ProviderIntegrityError(exc.code, _ERR_STORE_INTEGRITY) from None
            return InstancePreflight(
                spec=instance,
                readiness=ReadinessState.NEEDS_VERIFY,
                route_policy=_needs_verify_detail(exc.code, instance.label),
            )
        held_before = self._inspect_ordinary_hold(backend, instance, account_key)
        if held_before is not None:
            return held_before

        exposure_hold = self._inspect_shared_exposure(backend, deadline=deadline, cancelled=cancelled)
        models, model_metadata, model_error = self._preflight_models(
            conn, binding, deadline=deadline, cancelled=cancelled,
        )
        if not models:
            code = model_error if model_error is not None else "empty_model_catalog"
            return InstancePreflight(
                spec=instance,
                readiness=ReadinessState.NEEDS_VERIFY,
                route_policy=_needs_verify_detail(code, instance.label),
            )
        if deadline is not None:
            # A hold can change while authenticated model discovery is in flight.
            exposure_hold = self._inspect_shared_exposure(backend, deadline=deadline, cancelled=cancelled)
            held_after = self._inspect_ordinary_hold(backend, instance, account_key)
            if held_after is not None:
                return held_after
        return InstancePreflight(
            spec=instance,
            readiness=ReadinessState.READY,
            models=models,
            exposure_hold=exposure_hold,
            route_policy="subscription (no verified spending ceiling)",
            handle=_OpenAISlotTarget(profile=profile, conn=conn, binding=binding),
            model_metadata=model_metadata,
        )

    def provider_config_entry(
        self,
        preflight: InstancePreflight,
        *,
        port: int,
        worker_token: str,
        display_label: str | None = None,
    ) -> dict:
        return build_openai_provider_entry(
            label=display_label or preflight.spec.label,
            port=port,
            worker_token=worker_token,
            models=preflight.models,
            model_metadata=preflight.model_metadata,
        )

    def _select_slot_proof_gate(self, scoped_id: str, job: _SessionJob, *, discovery_only: bool):
        if self._proof_gate is None:
            return None
        if scoped_id != self._proof_gate.approval.scoped_provider_id:
            return ClosedProofSlotGate(
                scoped_id,
                on_refusal=self._proof_gate.record_closed_slot_refusal,
            )
        if discovery_only:
            return ClosedProofSlotGate(
                scoped_id,
                refusal_code="proof_gate_not_armed",
                on_refusal=self._proof_gate.record_closed_slot_refusal,
            )
        self._proof_gate.bind_incarnation(job.incarnation, job.generation)
        return self._proof_gate

    @staticmethod
    def _run_cleanup_step(
        step: Callable[[], None] | None,
        on_cleanup_error: Callable[[], None] | None,
    ) -> Exception | None:
        if step is None:
            return None
        try:
            step()
        except Exception as exc:
            if on_cleanup_error is not None:
                on_cleanup_error()
            return exc
        return None

    @staticmethod
    def _teardown_slot_resources(
        job: _SessionJob,
        broker: SessionBroker | None,
        lease_cm,
        *,
        on_cleanup_error: Callable[[], None] | None = None,
    ) -> None:
        cleanup_error = OpenAISessionAdapter._run_cleanup_step(job.revoke, on_cleanup_error)
        broker_err = OpenAISessionAdapter._run_cleanup_step(
            broker.close if broker is not None else None, on_cleanup_error,
        )
        cleanup_error = cleanup_error or broker_err
        if broker is not None:
            with broker._lock:
                still_active = bool(broker._clients)
            if still_active:
                cleanup_error = cleanup_error or RuntimeError("Slot broker still has active clients during teardown")
                if on_cleanup_error is not None:
                    on_cleanup_error()
        lease_err = OpenAISessionAdapter._run_cleanup_step(
            lambda: lease_cm.__exit__(None, None, None), None,
        )
        cleanup_error = cleanup_error or lease_err
        if cleanup_error is not None:
            raise cleanup_error

    @staticmethod
    def _open_slot_lease(backend, profile: Profile, binding, job: _SessionJob, release_gate: _SlotReleaseGate):
        if hasattr(backend, "profile_session_lease_with_result"):
            lease_cm = backend.profile_session_lease_with_result(
                profile,
                binding,
                job,
                release_gate=release_gate,
                on_release_result=release_gate.record_outcome,
            )
            return lease_cm, True
        lease_cm = backend.profile_session_lease(
            profile.label,
            profile.epoch,
            binding,
            job,
            directory=profile.directory,
            client_id=profile.client_id,
            release_gate=release_gate,
        )
        return lease_cm, False

    @staticmethod
    def _job_route_state(job: _SessionJob) -> SlotRouteState:
        lease_obj = job.lease
        if lease_obj is None:
            return "retired"
        status = lease_obj.status()
        if status == "pending":
            return "pending" if lease_obj.deadline_ns > time.monotonic_ns() else "retired"
        if status == "active":
            return "active" if lease_obj.active() else "retired"
        return "retired"

    def _resolve_slot_ordinary_hold(
        self, backend, target: _OpenAISlotTarget, *, discovery_only: bool, request_budget: object,
    ) -> tuple[OrdinaryHoldStore | None, str | None]:
        if discovery_only:
            return None, None
        try:
            account_key = self._resolve_account_key(target.conn, target.binding)
        except ConnectionError as exc:
            raise ProviderIntegrityError(exc.code, "OpenAI account identity could not be verified.") from None
        if account_key is None:
            if self._proof_gate is not None:
                return None, None
            raise ProviderIntegrityError("invalid_openai_identity", "OpenAI account identity is unavailable.")
        store = OrdinaryHoldStore(backend._state, "openai")
        try:
            insp = store.inspect_account(account_key)
        except OrdinaryHoldLockBusyError as exc:
            raise ProviderIntegrityError(exc.code, exc.message) from None
        if insp.held:
            raise ProviderIntegrityError(insp.reason, f"OpenAI account is held ({insp.reason}).")
        if self._proof_gate is not None:
            return None, None
        bind = getattr(request_budget, "bind_account_key", None)
        if callable(bind):
            bind(account_key)
        return store, account_key

    @contextmanager
    def _open_slot_phase(self, preflight: InstancePreflight, cfg: dict[str, object], *, discovery_only: bool):
        backend = self._get_backend()
        target = preflight.handle
        if not isinstance(target, _OpenAISlotTarget) or target.profile.client_id is None:
            raise ProviderIntegrityError("invalid_slot_handle", "Missing or unpublished OpenAI preflight handle.")
        profile = target.profile

        slot_index = int(cfg["slot_index"])
        slot_root = Path(cfg["slot_root"])
        port = int(cfg["port"])
        worker_token = str(cfg["worker_token"])
        acknowledged_exposure_digest = cfg["acknowledged_exposure_digest"]
        on_revoke = cfg["on_revoke"]
        request_budget = cfg.get("request_budget")
        if not discovery_only and self._proof_gate is None and request_budget is None:
            raise ProviderIntegrityError(
                "missing_request_budget",
                "Interactive OpenAI slot requires a launch request budget.",
            )
        ordinary_hold_store, account_key = self._resolve_slot_ordinary_hold(
            backend, target, discovery_only=discovery_only, request_budget=request_budget,
        )

        slot_root.mkdir(mode=0o700, exist_ok=True)
        job = _SessionJob(slot_root, "inc_" + secrets.token_hex(16))
        job.prepare(config_payload=None)
        slot_proof_gate = self._select_slot_proof_gate(
            preflight.spec.scoped_id, job, discovery_only=discovery_only,
        )
        observe_release = cfg.get("observe_release")
        release_gate = _SlotReleaseGate(retains_slot_root=observe_release is not None)
        if observe_release is not None:
            observe_release(release_gate.slot_root_removal_confirmed)
        lease_cm, has_release_result = self._open_slot_lease(
            backend, profile, target.binding, job, release_gate,
        )
        try:
            lease = lease_cm.__enter__()
        except BaseException:
            self._run_cleanup_step(job.revoke, None)
            raise
        broker: SessionBroker | None = None
        defer_turn_bind = (
            self._proof_gate is not None
            and not discovery_only
            and slot_proof_gate is self._proof_gate
        )
        try:
            broker = SessionBroker(
                socket_path=job.provider_socket,
                relay_proof=job.relay_proof,
                worker_token=worker_token,
                lease=job.lease,
                connection=target.conn,
                binding=target.binding,
                models=preflight.models,
                profile_label=profile.label,
                usage_dir=backend._state,
                expected_port=port,
                policy=SessionPolicy(
                    exposure_dir=backend._state,
                    acknowledged_exposure_digest=acknowledged_exposure_digest,
                    authorization=lambda: backend.profile_fence(
                        profile.label, profile.epoch, directory=profile.directory, client_id=profile.client_id,
                    ),
                    is_selected=lambda: backend.profile_valid(
                        profile.label, profile.epoch, directory=profile.directory, client_id=profile.client_id,
                    ),
                    on_revoke=lambda: on_revoke(slot_index),
                    proof_gate=slot_proof_gate,
                    job_incarnation=job.incarnation,
                    request_budget=request_budget,
                    ordinary_hold_store=ordinary_hold_store,
                    account_key=account_key,
                    hold_on_ambiguity=False,
                ),
            )
            broker.start()

            def build_relay_args(spec: dict) -> list[str]:
                return _build_relay_args(
                    spec,
                    job,
                    slot_index=slot_index,
                    port=port,
                    provider_label=preflight.spec.qualified_name,
                    relay_name_override=(
                        f"{spec['pod']}-relay-disc-{slot_index}" if discovery_only else None
                    ),
                    defer_bind=defer_turn_bind,
                )

            def has_active_clients() -> bool:
                with broker._lock:
                    return bool(broker._clients)

            yield SlotHandle(
                slot_index=slot_index,
                scoped_id=preflight.spec.scoped_id,
                provider_label=preflight.spec.qualified_name,
                port=port,
                job=job,
                broker=broker,
                lease=lease,
                build_relay_args=build_relay_args,
                mark_relay_created=release_gate.mark_relay_created,
                confirm_relay_removed=release_gate.confirm_relay_removed,
                authorize_lease_release=release_gate.authorize_release,
                deny_lease_release=release_gate.deny_release,
                bind_release_authority=release_gate.bind_authority,
                lease_release_confirmed=(
                    release_gate.is_release_confirmed
                    if (has_release_result or self._proof_gate is not None)
                    else None
                ),
                finalize_lease_release=(
                    release_gate.finalize_durable_release
                    if (has_release_result or self._proof_gate is not None)
                    else None
                ),
                relay_paths=RelayMountPaths(
                    source_dir=job.source_dir,
                    provider_socket=job.provider_socket,
                    grant_dir=job.grant,
                    proof_file=job.proof_file,
                ),
                revoke_grant=job.revoke,
                close_broker=broker.close,
                activate_route=job.activate,
                route_state=lambda: self._job_route_state(job),
                is_revoked=lambda: bool(broker._revoked.is_set()),
                has_active_clients=has_active_clients,
            )
        finally:
            self._teardown_slot_resources(
                job, broker, lease_cm, on_cleanup_error=release_gate.deny_release,
            )

    @contextmanager
    def open_slot(
        self,
        preflight: InstancePreflight,
        *,
        slot_index: int,
        slot_root: Path,
        port: int,
        worker_token: str,
        acknowledged_exposure_digest: str | None,
        on_revoke: Callable[[int], None],
        request_budget: RequestBudgetProtocol | None = None,
        observe_release: Callable[[Callable[[], bool]], None] | None = None,
    ):
        cfg = {
            "slot_index": slot_index,
            "slot_root": slot_root,
            "port": port,
            "worker_token": worker_token,
            "acknowledged_exposure_digest": acknowledged_exposure_digest,
            "on_revoke": on_revoke,
            "request_budget": request_budget,
            "observe_release": observe_release,
        }
        with self._open_slot_phase(preflight, cfg, discovery_only=False) as handle:
            yield handle

    @contextmanager
    def open_discovery_slot(
        self,
        preflight: InstancePreflight,
        *,
        slot_index: int,
        slot_root: Path,
        port: int,
        worker_token: str,
        acknowledged_exposure_digest: str | None,
        on_revoke: Callable[[int], None],
        request_budget: RequestBudgetProtocol | None = None,
    ):
        cfg = {
            "slot_index": slot_index,
            "slot_root": slot_root,
            "port": port,
            "worker_token": worker_token,
            "acknowledged_exposure_digest": acknowledged_exposure_digest,
            "on_revoke": on_revoke,
            "request_budget": request_budget,
        }
        with self._open_slot_phase(preflight, cfg, discovery_only=True) as handle:
            yield handle
