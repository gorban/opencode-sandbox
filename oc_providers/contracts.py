"""Pure metadata-only contracts for workstation provider registration and readiness.

This module intentionally holds only canonical provider identifiers, redacted
readiness DTOs, and the narrow workstation auth/session protocols. It carries
no I/O, no credentials, and no provider-specific stream, lease, or safety logic.
"""

from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
import re
from typing import Literal, Protocol
import unicodedata

ProviderId = Literal["openai", "claude", "google"]
AuthMode = Literal["subscription", "api_key"]
ToolsMode = Literal["off", "on"]
UiMode = Literal["full", "mini"]
CliUiMode = Literal["default", "full", "mini"]
SlotRouteState = Literal["pending", "active", "retired"]

PROVIDERS: frozenset[str] = frozenset({"openai", "claude", "google"})
AUTH_MODES: frozenset[str] = frozenset({"subscription", "api_key"})
VALID_REASONING_EFFORTS: tuple[str, ...] = (
    "none", "minimal", "low", "medium", "high", "xhigh", "max",
)
MAX_PROVIDER_SLOTS = 16
RELAY_PORT_MIN = 8401
RELAY_PORT_MAX = RELAY_PORT_MIN + MAX_PROVIDER_SLOTS - 1

INSTANCE_LABEL_RE = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z", re.ASCII)
LEGACY_LABEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}\Z", re.ASCII)
MODEL_SLUG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z", re.ASCII)
# Model ids whose parts we can read; every other id is shown exactly as the provider sent it.
_WORDS = r"(?P<words>(?:-[a-z][a-z0-9]*)*)"
_MODEL_NAME_SHAPES: dict[str, tuple[tuple[str, re.Pattern[str]], ...]] = {
    "openai": (
        ("GPT-", re.compile(
            rf"gpt-(?P<version>\d+(?:\.\d+)*[a-z]?){_WORDS}(?:-(?P<date>\d{{4}}-\d{{2}}-\d{{2}}))?", re.ASCII)),
        ("", re.compile(rf"(?P<version>o\d+){_WORDS}(?:-(?P<date>\d{{4}}-\d{{2}}-\d{{2}}))?", re.ASCII)),
    ),
    "google": (("Gemini ", re.compile(rf"gemini-(?P<version>\d+(?:\.\d+)*){_WORDS}", re.ASCII)),),
}
_CLAUDE_MODEL_RE = re.compile(r"claude-([a-z]+)-(\d{1,2})(?:-(\d{1,2}))?(?:-(\d{4})(\d{2})(\d{2}))?", re.ASCII)
MAX_ROW_NAME = 128
_ANSI_STRIP_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[@-Z\\-_]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x9d[^\x07\x9c]*(?:\x07|\x9c)"
)
_DISALLOWED_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})

BrowserHandoff = Callable[[str, Callable[[], bool]], None]


def is_valid_instance_label(value: object) -> bool:
    """Validate canonical I4d instance labels (lowercase ASCII, single inner hyphens, <= 32 chars)."""
    return type(value) is str and len(value) <= 32 and INSTANCE_LABEL_RE.fullmatch(value) is not None


def is_valid_model_slug(value: object) -> bool:
    return type(value) is str and MODEL_SLUG_RE.fullmatch(value) is not None


def _claude_model_name(slug: str) -> str:
    match = _CLAUDE_MODEL_RE.fullmatch(slug)
    if match is None:
        return slug
    family, major, minor, *date = match.groups()
    version = major if minor is None else f"{major}.{minor}"
    dated = f" ({'-'.join(date)})" if date[0] else ""
    return f"Claude {family.capitalize()} {version}{dated}"


def format_model_name(kind: ProviderId, slug: str) -> str:
    """Return a readable model name and version, or the exact id when its shape is not known.

    The result never contains " - ", which separates the model from the config label in a picker row.
    """
    if kind == "claude":
        return _claude_model_name(slug)
    for prefix, shape in _MODEL_NAME_SHAPES[kind]:
        match = shape.fullmatch(slug)
        if match is not None:
            parts = match.groupdict()
            words = "".join(f" {word.capitalize()}" for word in parts["words"].split("-")[1:])
            dated = f" ({parts['date']})" if parts.get("date") else ""
            return f"{prefix}{parts['version']}{words}{dated}"
    return slug


def sanitize_display_text(value: object, *, max_len: int = 64) -> str:
    """Strip terminal escapes and control/bidi characters from host-displayed metadata.

    Display text carries zero routing authority.
    """
    if type(value) is not str:
        raise ValueError("display text must be a string")
    if type(max_len) is not int or max_len <= 0:
        raise ValueError("max_len must be a positive integer")
    stripped = _ANSI_STRIP_RE.sub("", value)
    filtered = "".join(
        ch for ch in stripped if unicodedata.category(ch) not in _DISALLOWED_UNICODE_CATEGORIES
    )
    normalized = " ".join(filtered.split())[:max_len].strip()
    if not normalized:
        raise ValueError("display text is empty after sanitization")
    return normalized


def scoped_provider_id(kind: ProviderId, label: str) -> str:
    """Return a collision-free OpenCode provider ID for one (kind, label) instance."""
    if kind not in PROVIDERS or not is_valid_instance_label(label):
        raise ValueError("invalid provider instance identifier")
    return f"{kind}--{label}"


@dataclass(frozen=True)
class ProviderDescriptor:
    """Declarative static capabilities for a supported provider kind."""

    kind: ProviderId
    supports_cli_path: bool
    supported_auth_modes: frozenset[str]


PROVIDER_DESCRIPTORS: dict[str, ProviderDescriptor] = {
    "openai": ProviderDescriptor(
        kind="openai",
        supports_cli_path=False,
        supported_auth_modes=frozenset({"subscription", "api_key"}),
    ),
    "claude": ProviderDescriptor(
        kind="claude",
        supports_cli_path=True,
        supported_auth_modes=frozenset({"subscription", "api_key"}),
    ),
    "google": ProviderDescriptor(
        kind="google",
        supports_cli_path=True,
        supported_auth_modes=frozenset({"subscription", "api_key"}),
    ),
}


class ReadinessState(str, Enum):
    """Closed, redacted local readiness classification for a provider route."""

    READY = "ready"
    DISCONNECTED = "disconnected"
    NEEDS_VERIFY = "needs_verify"
    RETIRING = "retiring"
    REVOCATION_UNCONFIRMED = "revocation_unconfirmed"
    HELD = "held"
    UNQUALIFIED = "unqualified"
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True)
class SavedProfile:
    """Redacted local registration summary (never contains tokens or account IDs)."""

    provider: ProviderId
    label: str
    connected: bool
    revocation_unconfirmed: bool = False
    published: bool = True
    readiness: ReadinessState = ReadinessState.DISCONNECTED
    hold_reason: str | None = None


@dataclass(frozen=True)
class ConnectionStatus:
    """Projected local registration state without network I/O or credential refresh."""

    provider: ProviderId
    saved: tuple[SavedProfile, ...]
    active: str | None


@dataclass(frozen=True)
class ActiveBinding:
    """Opaque metadata-only binding for the selected workstation registration."""

    provider: ProviderId
    registration_id: str
    generation: str
    label: str
    selection_epoch: str


@dataclass(frozen=True)
class VerifyResult:
    """Filtered output of an explicit, inference-free workstation readiness probe."""

    provider: ProviderId
    label: str
    readiness: ReadinessState
    models: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProviderInstanceSpec:
    """Trusted operator configuration for one named provider instance."""

    kind: ProviderId
    label: str
    enabled: bool
    auth_mode: AuthMode
    credential_ref: str | None = None
    cli_path: str | None = None
    default_model: str | None = None
    max_requests_per_instance: int | None = None
    max_concurrent_requests: int | None = None
    max_usage_tokens_per_instance: int | None = None
    tools: ToolsMode = "off"
    rolling_5h_tokens: int | None = None
    rolling_7d_tokens: int | None = None

    @property
    def qualified_name(self) -> str:
        return f"{self.kind}/{self.label}"

    @property
    def scoped_id(self) -> str:
        return scoped_provider_id(self.kind, self.label)


@dataclass(frozen=True)
class ExposureHoldSummary:
    """Redacted summary of a valid active exposure hold scoped to a ledger root."""

    scope_id: str
    file_count: int
    unsettled_count: int
    digest: str


@dataclass(frozen=True)
class OrdinaryHoldSummary:
    """Redacted summary of a non-acknowledgable durable ordinary hold."""

    provider: ProviderId
    reason: str
    digest: str
    recovery_command: str = ""
    detail: str = ""


class SelectionState(str, Enum):
    """Tri-state persisted selection status for a provider kind."""

    UNSET = "unset"
    SELECTED = "selected"
    DISCONNECTED = "disconnected"


@dataclass(frozen=True)
class PersistedSelection:
    """Distinguishes never-selected from explicitly disconnected persisted selection."""

    state: SelectionState
    label: str | None = None


@dataclass(frozen=True)
class InstancePreflight:
    """Redacted readiness and route-policy result for one candidate provider instance."""

    spec: ProviderInstanceSpec
    readiness: ReadinessState
    models: tuple[str, ...] = ()
    exposure_hold: ExposureHoldSummary | None = None
    ordinary_hold: OrdinaryHoldSummary | None = None
    route_policy: str = ""
    handle: object = None
    model_metadata: Mapping[str, object] | None = None


@dataclass(frozen=True)
class ExcludedInstance:
    """Benign exclusion recorded during default multi-provider preflight."""

    kind: ProviderId
    label: str
    reason: str
    detail: str


@dataclass(frozen=True)
class PickerRow:
    """Host-authoritative display projection for one admitted (instance, model) route."""

    scoped_provider_id: str
    kind: ProviderId
    label: str
    display_label: str
    upstream_model_id: str
    display_model: str
    auth_mode: AuthMode
    route_policy: str


@dataclass(frozen=True)
class RelayMountPaths:
    """Host filesystem paths mounted read-only into an isolated provider relay container."""

    source_dir: Path
    provider_socket: Path
    grant_dir: Path
    proof_file: Path


@dataclass(frozen=True)
class SlotHandle:
    """Live per-instance broker/relay handle returned by ProviderSessionAdapter.open_slot."""

    slot_index: int
    scoped_id: str
    provider_label: str
    port: int
    job: object
    broker: object
    lease: object
    build_relay_args: Callable[[dict], list[str]]
    mark_relay_created: Callable[[], None] | None = None
    confirm_relay_removed: Callable[[], None] | None = None
    authorize_lease_release: Callable[[], None] | None = None
    deny_lease_release: Callable[[], None] | None = None
    bind_release_authority: Callable[[Callable[[], bool]], None] | None = None
    lease_release_confirmed: Callable[[], bool] | None = None
    finalize_lease_release: Callable[..., bool] | None = None
    relay_paths: RelayMountPaths | None = None
    revoke_grant: Callable[[], None] | None = None
    close_broker: Callable[[], None] | None = None
    activate_route: Callable[[], None] | None = None
    route_state: Callable[[], SlotRouteState] | None = None
    is_revoked: Callable[[], bool] | None = None
    has_active_clients: Callable[[], bool] | None = None
    post_exit_notice: Callable[[], str | None] | None = None


class ProofApprovalProtocol(Protocol):
    """Provider-neutral approved tuple for a two-phase single-turn proof run."""

    scoped_provider_id: str
    approved_model: str
    ui_mode: str
    auth_mode: str
    providers_config_digest: str


class ProofGateProtocol(Protocol):
    """Provider-neutral proof gate contract shared by multi-provider cutover supervision."""

    approval: ProofApprovalProtocol

    def harden_opencode_config(self, config_payload: dict[str, object]) -> dict[str, object]:
        ...

    def verify_ready_for_arm(self) -> None:
        ...

    def arm(self, *, observed_row: str, observed_screen_digest: str) -> str:
        ...

    def mark_relay_verified(self, relay_id: str) -> None:
        ...


class ProviderIntegrityError(RuntimeError):
    """Fail-closed trust or storage integrity failure (never silently excluded)."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code


class ProviderAuthBackend(Protocol):
    """Narrow host-only registration and readiness contract shared by CLI and orchestrator."""

    def status(self) -> ConnectionStatus:
        """Project local saved registration state without network calls or token refresh."""
        ...

    def verify(self) -> VerifyResult:
        """Run an explicit, inference-free workstation readiness check."""
        ...

    def connect(self, label: str, *, handoff: BrowserHandoff | None = None) -> None:
        """Enroll an isolated provider registration from an attended foreground terminal."""
        ...

    def select(self, label: str) -> None:
        """Switch the active saved registration while idle."""
        ...

    def disconnect(self, label: str | None = None) -> bool:
        """Revoke local oc-sandbox authority first, then attempt provider-scoped cleanup."""
        ...

    def active_label(self) -> str | None:
        """Return the active registration label from local metadata only."""
        ...


class RequestBudgetProtocol(Protocol):
    """Provider-agnostic per-instance request, concurrency, and token budget contract."""

    scoped_id: str
    display_name: str

    def attempt(self, *, worst_case_units: int, attempts: int = 1) -> AbstractContextManager[dict[str, object]]:
        ...

    def check_claimable(self, *, worst_case_units: int, attempts: int = 1) -> None:
        ...

    def claim_before_write(
        self,
        state: dict[str, object],
        *,
        worst_case_input: int,
        worst_case_output: int,
        attempts: int = 1,
    ) -> object:
        ...

    def record_completed_usage(
        self,
        claim: object,
        *,
        actual_usage: tuple[int, int] | None,
        upstream_completed: bool,
    ) -> str:
        ...


class ProviderSessionAdapter(Protocol):
    """Provider-agnostic runtime adapter for default multi-provider sandbox sessions."""

    kind: ProviderId

    def is_qualified(self, auth_mode: str, placement: str) -> bool:
        """Return True iff (auth_mode, placement) has cleared qualification."""
        ...

    def active_label(self) -> str | None:
        """Return persisted active registration label from local metadata only."""
        ...

    def selection_state(self) -> PersistedSelection:
        """Return tri-state persisted selection (unset, selected, or disconnected)."""
        ...

    def discover_instances(self) -> tuple[ProviderInstanceSpec, ...]:
        """Discover saved workstation registrations when providers.toml is absent."""
        ...

    def preflight_instance(self, instance: ProviderInstanceSpec) -> InstancePreflight:
        """Preflight readiness, models, and exposure hold without inference."""
        ...

    def provider_config_entry(
        self,
        preflight: InstancePreflight,
        *,
        port: int,
        worker_token: str,
        display_label: str | None = None,
    ) -> dict:
        """Build the OpenCode `providers[scoped_id]` config dict for this admitted instance."""
        ...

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
        """Acquire per-instance lease and start isolated broker for this admitted slot."""
        ...


class TwoPhaseProofAdapter(ProviderSessionAdapter, Protocol):
    """Optional two-phase discovery-to-turn proof extension on ProviderSessionAdapter."""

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
        """Open a closed discovery-only slot retired before arming the turn route."""
        ...
