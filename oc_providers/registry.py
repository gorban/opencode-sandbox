"""Default workstation provider session adapter registry.

Production launches keep unqualified providers (Google, Claude) strictly closed and
excluded until their respective enrollment, transport, and live gates clear separately.
"""

from collections.abc import Callable
from contextlib import AbstractContextManager
import os
from pathlib import Path
import pwd

from .contracts import (
    InstancePreflight,
    PersistedSelection,
    ProviderId,
    ProviderInstanceSpec,
    ProviderIntegrityError,
    ProviderSessionAdapter,
    ReadinessState,
    RequestBudgetProtocol,
    SelectionState,
    SlotHandle,
)

_ERR_UNQUALIFIED = "route_unqualified"


class _RefusedSlotContext(AbstractContextManager[SlotHandle]):
    """Context manager that fails closed on entry for unqualified providers."""

    def __init__(self, kind: ProviderId):
        self._kind = kind

    def __enter__(self) -> SlotHandle:
        raise ProviderIntegrityError(
            _ERR_UNQUALIFIED,
            f"Provider '{self._kind}' is not qualified for sandbox launch.",
        )

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        del exc_type, exc_val, exc_tb
        return False


class UnqualifiedProviderAdapter:
    """Fail-closed placeholder adapter for providers not yet qualified for sandbox launch."""

    def __init__(self, kind: ProviderId):
        self.kind: ProviderId = kind

    def is_qualified(self, auth_mode: str, placement: str) -> bool:
        del auth_mode, placement
        return False

    def active_label(self) -> str | None:
        return None

    def selection_state(self) -> PersistedSelection:
        return PersistedSelection(SelectionState.UNSET)

    def discover_instances(self) -> tuple[ProviderInstanceSpec, ...]:
        return ()

    def preflight_instance(self, instance: ProviderInstanceSpec) -> InstancePreflight:
        return InstancePreflight(spec=instance, readiness=ReadinessState.UNQUALIFIED)

    def provider_config_entry(
        self,
        preflight: InstancePreflight,
        *,
        port: int,
        worker_token: str,
        display_label: str | None = None,
    ) -> dict:
        del preflight, port, worker_token, display_label
        raise ProviderIntegrityError(
            _ERR_UNQUALIFIED,
            f"Provider '{self.kind}' is not qualified for sandbox launch.",
        )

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
    ) -> AbstractContextManager[SlotHandle]:
        del preflight, slot_index, slot_root, port, worker_token, acknowledged_exposure_digest, on_revoke, request_budget
        return _RefusedSlotContext(self.kind)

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
    ) -> AbstractContextManager[SlotHandle]:
        return self.open_slot(
            preflight,
            slot_index=slot_index,
            slot_root=slot_root,
            port=port,
            worker_token=worker_token,
            acknowledged_exposure_digest=acknowledged_exposure_digest,
            on_revoke=on_revoke,
            request_budget=request_budget,
        )


def default_session_adapters(
    *,
    backend_factory: Callable[[], object],
    proof_gate=None,
    sandbox_root: Path | None = None,
) -> dict[str, ProviderSessionAdapter]:
    """Build the production multi-provider adapter map without importing provider packages at module import."""
    from oc_claude.t2c_session_adapter import ClaudeT2cSessionAdapter
    from oc_google.session_adapter import GoogleSessionAdapter
    from oc_openai.session_adapter import OpenAISessionAdapter

    resolved_sandbox = (
        Path(sandbox_root)
        if sandbox_root is not None
        else Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True) / "opencode-sandbox"
    )
    return {
        "openai": OpenAISessionAdapter(backend_factory(), proof_gate=proof_gate),
        "google": GoogleSessionAdapter(),
        "claude": ClaudeT2cSessionAdapter(mounted_homes=(resolved_sandbox,)),
    }
