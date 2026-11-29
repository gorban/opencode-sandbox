"""Workstation authority for one prepared turn of a named provider route."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass, field, replace
import math
from pathlib import Path
import re
import secrets
from threading import Event, Lock
import time
from typing import Literal, Protocol, TypeVar

from .catalog import (
    ResolvedLaunchPlan,
    build_multi_provider_opencode_config,
    project_picker_rows,
    validate_opencode_config,
)
from .contracts import (
    AUTH_MODES,
    PROVIDERS,
    ActiveBinding,
    AuthMode,
    ExposureHoldSummary,
    InstancePreflight,
    PickerRow,
    ProviderIntegrityError,
    ProviderSessionAdapter,
    ReadinessState,
    SlotHandle,
    is_valid_instance_label,
    is_valid_model_slug,
    scoped_provider_id,
)

_HEX_DIGEST = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_OPAQUE_ID = re.compile(r"[A-Za-z0-9_-]{1,128}\Z", re.ASCII)
_Result = TypeVar("_Result")


def _digest(value: object) -> bool:
    return type(value) is str and _HEX_DIGEST.fullmatch(value) is not None


def _opaque_id(value: object) -> bool:
    return type(value) is str and _OPAQUE_ID.fullmatch(value) is not None


@dataclass(frozen=True)
class PreparedRouteGrantRef:
    """Opaque reference used to locate the host-owned grant."""

    value: str = field(repr=False)


class PreparedTurnProviderSessionAdapter(ProviderSessionAdapter, Protocol):
    """Adapter extension for a single host-authorized worker turn."""

    requires_prepared_grant: Literal[True]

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
        prepared_grant: PreparedRouteGrantRef | None = None,
    ) -> AbstractContextManager[SlotHandle]:
        """Require a valid prepared reference before acquiring the holder."""
        ...


@dataclass(frozen=True)
class PreparedRouteBinding:
    """Exact workstation approval identity of the only authorized turn."""

    registration: ActiveBinding = field(repr=False)
    auth_mode: AuthMode
    model: str
    route_policy: str
    worker_incarnation: str
    turn: str
    config_digest: str
    placement_digest: str
    exposure_digest: str | None

    def __post_init__(self) -> None:
        registration = self.registration
        if (
            type(registration) is not ActiveBinding
            or type(registration.provider) is not str
            or registration.provider not in PROVIDERS
            or not is_valid_instance_label(registration.label)
            or not _opaque_id(registration.registration_id)
            or not _opaque_id(registration.generation)
            or not _opaque_id(registration.selection_epoch)
            or type(self.auth_mode) is not str
            or self.auth_mode not in AUTH_MODES
            or not is_valid_model_slug(self.model)
            or type(self.route_policy) is not str
            or not _opaque_id(self.worker_incarnation)
            or not _opaque_id(self.turn)
            or not _digest(self.config_digest)
            or not _digest(self.placement_digest)
            or (self.exposure_digest is not None and not _digest(self.exposure_digest))
        ):
            raise ProviderIntegrityError("invalid_prepared_route_binding")

    @property
    def scoped_id(self) -> str:
        return scoped_provider_id(self.registration.provider, self.registration.label)


@dataclass(frozen=True)
class PreparedRouteProjection:
    """Worker plan with one executable model, and redacted host discovery rows."""

    worker_plan: ResolvedLaunchPlan
    discovery: tuple[PickerRow, ...]


def _require_available_route(item: InstancePreflight, binding: PreparedRouteBinding) -> None:
    if (
        item.spec.scoped_id != binding.scoped_id
        or item.readiness is not ReadinessState.READY
        or item.spec.enabled is not True
        or item.spec.auth_mode != binding.auth_mode
        or type(item.route_policy) is not str
        or item.route_policy != binding.route_policy
        or binding.model not in item.models
    ):
        raise ProviderIntegrityError("prepared_route_unavailable")
    hold = item.exposure_hold
    if hold is None:
        if binding.exposure_digest is not None:
            raise ProviderIntegrityError("prepared_route_exposure_mismatch")
    elif type(hold) is not ExposureHoldSummary or not _digest(hold.digest) or hold.digest != binding.exposure_digest:
        raise ProviderIntegrityError("prepared_route_exposure_mismatch")


def project_prepared_route(plan: ResolvedLaunchPlan, binding: PreparedRouteBinding) -> PreparedRouteProjection:
    """Reduce a previously approved catalog before assigning ports or worker bearers."""
    scoped_id = binding.scoped_id
    matching = tuple(item for item in plan.admitted if item.spec.scoped_id == scoped_id)
    if len(matching) != 1 or binding.model != plan.initial_model or scoped_id != plan.initial_provider_id:
        raise ProviderIntegrityError("prepared_route_selection_mismatch")
    active = matching[0]
    _require_available_route(active, binding)
    acknowledged = {}
    if active.exposure_hold is not None:
        scope = active.exposure_hold.scope_id
        if plan.acknowledged_digests.get(scope) != binding.exposure_digest:
            raise ProviderIntegrityError("prepared_route_exposure_mismatch")
        acknowledged[scope] = active.exposure_hold.digest
    discovery = tuple(
        row for row in project_picker_rows(plan.admitted)
        if (row.scoped_provider_id, row.upstream_model_id) != (scoped_id, binding.model)
    )
    worker_plan = replace(
        plan,
        admitted=(replace(active, models=(binding.model,)),),
        excluded=(),
        acknowledged_digests=acknowledged,
    )
    return PreparedRouteProjection(worker_plan=worker_plan, discovery=discovery)


def build_prepared_worker_config(
    projection: PreparedRouteProjection,
    adapters: Mapping[str, ProviderSessionAdapter],
    ports: Mapping[str, int],
    tokens: Mapping[str, str],
) -> dict:
    """Configure the executable row with the existing zero-tool stock controls."""
    plan = projection.worker_plan
    payload = build_multi_provider_opencode_config(
        plan=plan, adapters=adapters, slot_ports=ports, slot_tokens=tokens,
    )
    model = payload["providers"][plan.initial_provider_id]["models"][plan.initial_model]
    model["capabilities"] = {"tools": False, "input": ["text"], "output": ["text"]}
    payload["snapshots"] = False
    payload["permissions"] = [{"action": "*", "resource": "*", "effect": "deny"}]
    payload["plugins"] = ["-opencode.tool.*"]
    payload.pop("mcp")
    validate_opencode_config(payload, plan=plan, slot_ports=ports, slot_tokens=tokens, proof_hardened=True)
    return payload


class PreparedRouteGrant:
    """Host-owned one-use grant. A provider receives only the opaque reference.

    The owner uses the same fence for software revocation and supplies a current
    binding check that fails if the foreground, placement, or route is unavailable.
    Callbacks run under the fence and must not acquire it again.
    """

    def __init__(
        self,
        binding: PreparedRouteBinding,
        *,
        fence: Lock,
        pending_stop: Event,
        current_binding: Callable[[], PreparedRouteBinding],
        deadline: float,
    ) -> None:
        if type(binding) is not PreparedRouteBinding or not math.isfinite(deadline) or deadline <= time.monotonic():
            raise ProviderIntegrityError("invalid_prepared_route_grant")
        self._deadline = deadline
        self._binding = binding
        self._fence = fence
        self._pending_stop = pending_stop
        self._current_binding = current_binding
        self._ref = PreparedRouteGrantRef(secrets.token_urlsafe(32))
        self._spent = False

    @property
    def reference(self) -> PreparedRouteGrantRef:
        return self._ref

    def require_config_digest(self, digest: str | None) -> None:
        """Match this grant to the config independently loaded by the admission owner."""
        with self._fence:
            if type(digest) is not str or digest != self._binding.config_digest:
                self._spent = True
                raise ProviderIntegrityError("prepared_route_config_mismatch")
            self._require_prepared_locked(self._ref, self._binding)

    def project_launch(self, plan: ResolvedLaunchPlan) -> PreparedRouteProjection:
        """Recheck the host grant and give the broker its single executable route."""
        with self._fence:
            self._require_prepared_locked(self._ref, self._binding)
            return project_prepared_route(plan, self._binding)

    def for_open_slot(self, preflight: InstancePreflight) -> PreparedRouteGrantRef:
        """Give only the exact selected route a reference at the slot boundary."""
        with self._fence:
            self._require_prepared_locked(self._ref, self._binding)
            _require_available_route(preflight, self._binding)
            if preflight.models != (self._binding.model,):
                raise ProviderIntegrityError("prepared_route_selection_mismatch")
            return self._ref

    def _require_current_locked(self) -> None:
        current = None
        if not self._pending_stop.is_set() and time.monotonic() < self._deadline:
            try:
                current = self._current_binding()
            except Exception:
                # Unavailable verification retires the grant without disclosing verifier details.
                pass
            except BaseException:
                self._spent = True
                raise
        if (type(current) is not PreparedRouteBinding or current != self._binding
                or time.monotonic() >= self._deadline or self._pending_stop.is_set()):
            self._spent = True
            raise ProviderIntegrityError("prepared_route_refused")

    def _require_prepared_locked(self, ref: PreparedRouteGrantRef, binding: PreparedRouteBinding) -> None:
        if (
            self._spent
            or type(ref) is not PreparedRouteGrantRef
            or not _opaque_id(ref.value)
            or not secrets.compare_digest(self._ref.value, ref.value)
            or type(binding) is not PreparedRouteBinding
            or binding != self._binding
        ):
            raise ProviderIntegrityError("prepared_route_refused")
        self._require_current_locked()

    def require_prepared(self, ref: PreparedRouteGrantRef, binding: PreparedRouteBinding) -> None:
        """Recheck launcher authority before a provider slot or native holder starts."""
        with self._fence:
            self._require_prepared_locked(ref, binding)

    def dispatch_once(
        self,
        ref: PreparedRouteGrantRef,
        binding: PreparedRouteBinding,
        request_digest: str,
        *,
        record_possibly_sent: Callable[[PreparedRouteBinding, str], None],
        write: Callable[[], _Result],
    ) -> _Result:
        """Persist the attempt before one nonblocking physical upstream write under the fence."""
        if not _digest(request_digest):
            raise ProviderIntegrityError("prepared_route_request_digest")
        with self._fence:
            self._require_prepared_locked(ref, binding)
            self._spent = True
            record_possibly_sent(binding, request_digest)
            self._require_current_locked()
            return write()

    def retire(self) -> None:
        """Seal the reference against future dispatch under the workstation fence."""
        with self._fence:
            self._spent = True
