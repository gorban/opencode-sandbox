"""Multi-provider launch catalog, disclosure, explicit model selection, and config generation."""

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
import hmac
import inspect
import re
import time
from typing import Protocol

from . import claude_effort
from .config import (
    CLAUDE_ROLLING_5H_DEFAULT,
    CLAUDE_ROLLING_7D_DEFAULT,
    LaunchDefaults,
    MAX_PROFILE_SET_MODELS_PER_MEMBER,
    ProviderConfig,
)
from .launch_limits import CLAUDE_MAX_CONCURRENT_REQUESTS, resolve_effective_instance_limits
from .contracts import (
    AUTH_MODES,
    AuthMode,
    CliUiMode,
    ExcludedInstance,
    ExposureHoldSummary,
    InstancePreflight,
    MAX_PROVIDER_SLOTS,
    MAX_ROW_NAME,
    OrdinaryHoldSummary,
    PROVIDERS,
    PersistedSelection,
    PickerRow,
    ProviderId,
    ProviderInstanceSpec,
    ProviderIntegrityError,
    ProviderSessionAdapter,
    ReadinessState,
    SelectionState,
    UiMode,
    VALID_REASONING_EFFORTS,
    format_model_name,
    is_valid_instance_label,
    is_valid_model_slug,
    sanitize_display_text,
    scoped_provider_id,
)
from .standing_policy_records import (
    Billing,
    ChargeTerms,
    ConfigSeal,
    Control,
    CredentialIdentity,
    ExposureLimits,
    ExposureObservation,
    PolicyError,
    Registration,
    RouteRule,
    digest,
    encode_rules,
    number,
)

_CANCELLED = "Cancelled."
_ERR_INVALID_ENTRY = "invalid_provider_entry"
_KEY_SCHEMA = "$schema"
_OPENCODE_SCHEMA = "https://opencode.ai/config.json"
DIALOG_REPAIR_MOUNT = "/etc/opencode/claude-dialog-repair"
_PKG_OPENAI_RESPONSES = "@opencode/ai/providers/openai-compatible/responses"
_PKG_OPENAI_CHAT = "@opencode/ai/providers/openai-compatible/chat"
_INCLUDE_SLUG_RE = re.compile(r"[a-z0-9._-]{1,64}\Z", re.ASCII)
_MODALITIES = frozenset({"text", "image"})
_SETTINGS_ALLOWED_KEYS = frozenset({"baseURL", "apiKey", "store", "include"})
_ENTRY_KEYS = frozenset({"name", "package", "settings", "models"})
_MODEL_DEF_REQUIRED_KEYS = frozenset({"name", "capabilities", "limit"})
_MODEL_DEF_OPTIONAL_KEYS = frozenset({"variants"})
_MODEL_DEF_KEYS = _MODEL_DEF_REQUIRED_KEYS | _MODEL_DEF_OPTIONAL_KEYS
_CAPABILITY_REQUIRED_KEYS = frozenset({"tools", "input", "output"})
_CAPABILITY_OPTIONAL_KEYS = frozenset({"reasoning"})
_CAPABILITY_KEYS = _CAPABILITY_REQUIRED_KEYS | _CAPABILITY_OPTIONAL_KEYS
_LIMIT_REQUIRED_KEYS = frozenset({"context", "output"})
_LIMIT_OPTIONAL_KEYS = frozenset({"input"})
_LIMIT_KEYS = _LIMIT_REQUIRED_KEYS | _LIMIT_OPTIONAL_KEYS
_VALID_REASONING_EFFORT_SET = frozenset(VALID_REASONING_EFFORTS)
_NORMAL_TOP_KEYS = frozenset({_KEY_SCHEMA, "model", "update", "mcp", "providers", "policies"})
_HARDENED_TOP_KEYS = frozenset(
    {_KEY_SCHEMA, "model", "update", "providers", "policies", "snapshots", "permissions", "plugins"}
)
_HARDENED_PERMISSIONS = [{"action": "*", "resource": "*", "effect": "deny"}]
_HARDENED_PLUGINS = ["-opencode.tool.*"]
_CLAUDE_AGENT_PROVIDER = "claude-agent"
_PROVIDER_USE_ACTION = "provider.use"


def claude_opaque_model_id(scoped_id: str, slug: str, worker_token: str) -> str:
    """Derive the launch-scoped opaque model ID `oc-claude-<16hex>` for one Claude instance+model."""
    tag = hmac.digest(
        worker_token.encode("utf-8"),
        f"oc-claude-opaque-model:v1\0{scoped_id}\0{slug}".encode("utf-8"),
        "sha256",
    )[:8].hex()
    return f"oc-claude-{tag}"

APPROVED_OPENCODE_PACKAGES_BY_KIND: dict[str, frozenset[str]] = {
    "openai": frozenset({_PKG_OPENAI_RESPONSES}),
    "google": frozenset({_PKG_OPENAI_RESPONSES, _PKG_OPENAI_CHAT}),
    "claude": frozenset({_PKG_OPENAI_RESPONSES, _PKG_OPENAI_CHAT}),
}

PROVIDER_DISPLAY_PREFIX: dict[tuple[str, str], str] = {
    ("openai", "subscription"): "ChatGPT Subscription",
    ("google", "subscription"): "Google Subscription",
    ("claude", "subscription"): "Claude Subscription",
    ("openai", "api_key"): "OpenAI API",
    ("google", "api_key"): "Google API",
    ("claude", "api_key"): "Claude API",
}


def compute_display_labels(admitted: Sequence[InstancePreflight]) -> dict[str, str]:
    """Map each admitted scoped_id to a collision-disambiguated host display label."""
    counts = Counter(item.spec.label for item in admitted)
    return {
        item.spec.scoped_id: (
            item.spec.qualified_name if counts[item.spec.label] > 1 else item.spec.label
        )
        for item in admitted
    }


def expected_provider_display_name(item: InstancePreflight, display_label: str) -> str:
    """Build the exact host-authoritative OpenCode provider display name."""
    prefix = PROVIDER_DISPLAY_PREFIX.get((item.spec.kind, item.spec.auth_mode))
    if prefix is None:
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Unsupported provider display prefix for {item.spec.kind}.")
    return sanitize_display_text(f"{prefix} ({display_label})")


def _model_display_names(item: InstancePreflight) -> dict[str, str]:
    """Name each model of one instance; if two names would look alike, show all of them as exact ids."""
    for slug in item.models:
        if not is_valid_model_slug(slug):
            raise ProviderIntegrityError("invalid_model_slug", f"Invalid upstream model slug '{slug}'.")
    names = {slug: format_model_name(item.spec.kind, slug) for slug in item.models}
    if len({name.casefold() for name in names.values()}) != len(names):
        return {slug: slug for slug in names}
    return names


def model_row_names(item: InstancePreflight, display_label: str) -> dict[str, str]:
    """Build the exact picker text per model: model, version, then the label from the user's config."""
    rows = {slug: f"{name} - {display_label}" for slug, name in _model_display_names(item).items()}
    if any(row != sanitize_display_text(row, max_len=MAX_ROW_NAME) for row in rows.values()):
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Unusable model row name for '{item.spec.scoped_id}'.")
    return rows


def _with_row_names(entry: object, item: InstancePreflight, display_label: str) -> dict:
    """Return a copy of an adapter's entry with the host's row names, whatever names the adapter chose."""
    models = entry.get("models") if type(entry) is dict else None
    if type(models) is not dict or set(models) != set(item.models) or any(type(m) is not dict for m in models.values()):
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Provider model map mismatch for '{item.spec.scoped_id}'.")
    rows = model_row_names(item, display_label)
    return {**entry, "models": {slug: {**model, "name": rows[slug]} for slug, model in models.items()}}


def project_picker_rows(admitted: Sequence[InstancePreflight]) -> tuple[PickerRow, ...]:
    """Project host-authoritative display rows for admitted instances (projection prerequisite)."""
    display_labels = compute_display_labels(admitted)
    rows: list[PickerRow] = []
    for item in admitted:
        dlabel = display_labels[item.spec.scoped_id]
        policy = sanitize_display_text(item.route_policy, max_len=96) if item.route_policy else item.spec.auth_mode
        for slug, name in _model_display_names(item).items():
            rows.append(
                PickerRow(
                    scoped_provider_id=item.spec.scoped_id,
                    kind=item.spec.kind,
                    label=item.spec.label,
                    display_label=dlabel,
                    upstream_model_id=slug,
                    display_model=name,
                    auth_mode=item.spec.auth_mode,
                    route_policy=policy,
                )
            )
    rows.sort(key=lambda r: (r.display_model.casefold(), r.upstream_model_id, r.display_label, r.scoped_provider_id))
    return tuple(rows)


class LaunchRefusedError(RuntimeError):
    """Fail-closed launch refusal with a typed code and user-facing explanation."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class LaunchTerminal(Protocol):
    """Minimal attended terminal interface used by the multi-provider launch planner."""

    def attended(self) -> bool:
        ...

    def write(self, text: str) -> None:
        ...

    def error(self, text: str) -> None:
        ...

    def confirm(self, prompt: str) -> bool:
        ...

    def choose(self, prompt: str, options: Sequence[str]) -> int | None:
        ...


@dataclass(frozen=True)
class ResolvedLaunchPlan:
    """Confirmed, immutable multi-provider launch plan ready for broker/relay startup."""

    admitted: tuple[InstancePreflight, ...]
    excluded: tuple[ExcludedInstance, ...]
    acknowledged_digests: dict[str, str]
    initial_provider_id: str
    initial_model: str
    ui_mode: UiMode
    ui_source: str
    launch: LaunchDefaults = field(default_factory=LaunchDefaults)


def parse_provider_filter(raw: str) -> tuple[ProviderId, str | None]:
    """Parse optional --provider KIND or KIND/LABEL narrowing filter."""
    if not raw or type(raw) is not str:
        raise LaunchRefusedError("invalid_provider_filter", "Invalid --provider value.")
    if "/" not in raw:
        if raw not in PROVIDERS:
            raise LaunchRefusedError("unsupported_provider", f"Unsupported provider '{raw}'.")
        return raw, None  # type: ignore[return-value]
    if raw.count("/") > 1:
        raise LaunchRefusedError("invalid_provider_filter", f"Invalid --provider target '{raw}'.")
    kind, label = raw.split("/", 1)
    if kind not in PROVIDERS:
        raise LaunchRefusedError("unsupported_provider", f"Unsupported provider '{kind}'.")
    if not is_valid_instance_label(label):
        raise LaunchRefusedError("invalid_provider_filter", f"Invalid provider instance label '{label}'.")
    return kind, label  # type: ignore[return-value]


def resolve_ui_mode(cli_ui_mode: CliUiMode, config: ProviderConfig | None) -> tuple[UiMode, str]:
    """Resolve effective UI mode (full vs mini) and its provenance source."""
    if cli_ui_mode == "mini":
        return "mini", "--mini"
    if cli_ui_mode == "full":
        return "full", "--no-mini"
    if config is not None and config.launch.mini:
        return "mini", "providers.toml"
    return "full", "default"


def _resolve_default_narrowed_label(
    kind: ProviderId,
    config: ProviderConfig | None,
    adapter: ProviderSessionAdapter,
) -> str:
    selection = adapter.selection_state()
    if selection.state is SelectionState.SELECTED and selection.label is not None:
        return selection.label
    if selection.state is SelectionState.DISCONNECTED:
        raise LaunchRefusedError(
            "selection_disconnected",
            f"The active '{kind}' registration was disconnected. Select another with "
            f"`oc-sandbox {kind} select <label>` or pass `--provider {kind}/<label>`.",
        )
    if config is not None and kind in config.provider_defaults:
        return config.provider_defaults[kind]
    command = f"Run `oc-sandbox {kind} connect <label>` first."
    if kind == "claude":
        registered = adapter.discover_instances()
        if len(registered) == 1:
            # It is not ready, or it would be selected. Its check gives the reason.
            return registered[0].label
        command = (
            "Run `oc-sandbox claude connect <label> --install-root PATH` first, "
            "or name a connected one with `--provider claude/<label>`."
        )
    raise LaunchRefusedError("no_active_selection", f"No active '{kind}' registration selected. {command}")


def _resolve_narrowed_spec(
    kind: ProviderId,
    label: str | None,
    config: ProviderConfig | None,
    adapter: ProviderSessionAdapter | None,
) -> ProviderInstanceSpec:
    if adapter is None:
        raise LaunchRefusedError(
            "route_unqualified", f"Provider '{kind}' is not yet qualified for sandbox launch."
        )
    resolved_label = label if label is not None else _resolve_default_narrowed_label(kind, config, adapter)
    if config is not None:
        spec = config.get(kind, resolved_label)
        if spec is None:
            raise LaunchRefusedError(
                "instance_unknown",
                f"Provider instance '{kind}/{resolved_label}' is not declared in providers.toml.",
            )
        if not spec.enabled:
            raise LaunchRefusedError(
                "instance_disabled",
                f"Provider instance '{kind}/{resolved_label}' is disabled in providers.toml.",
            )
        return spec
    if not is_valid_instance_label(resolved_label):
        raise ProviderIntegrityError(
            "invalid_saved_label",
            f"Saved '{kind}' profile label '{resolved_label}' does not match canonical I4d naming.",
        )
    return ProviderInstanceSpec(kind=kind, label=resolved_label, enabled=True, auth_mode="subscription")


def _valid_models_tuple(models: object) -> bool:
    return (
        isinstance(models, tuple)
        and type(models) is tuple
        and bool(models)
        and all(is_valid_model_slug(slug) for slug in models)
        and len(set(models)) == len(models)
    )


def _format_ordinary_hold_detail(hold: OrdinaryHoldSummary | None) -> str:
    if hold is None:
        return "held"
    tag = f", hold {hold.digest[:12]}" if hold.digest and hold.digest != "corrupt" else ""
    if hold.recovery_command:
        return f"held ({hold.reason}{tag}; run `{hold.recovery_command}`)"
    if hold.detail:
        return f"held ({hold.reason}; {hold.detail})"
    return f"held ({hold.reason}{tag})"


def _not_ready_detail(checked: InstancePreflight) -> str:
    if checked.readiness in (ReadinessState.NEEDS_VERIFY, ReadinessState.DISCONNECTED) and checked.route_policy:
        return checked.route_policy
    if checked.readiness is ReadinessState.READY:
        return "empty_model_catalog: provider returned no valid models"
    return checked.readiness.value


def _preflight_narrowed(
    provider_filter: str,
    config: ProviderConfig | None,
    adapters: Mapping[str, ProviderSessionAdapter],
    preflight,
) -> tuple[list[InstancePreflight], list[ExcludedInstance]]:
    kind, label = parse_provider_filter(provider_filter)
    adapter = adapters.get(kind)
    spec = _resolve_narrowed_spec(kind, label, config, adapter)
    if adapter is None or adapter.is_qualified(spec.auth_mode, "sandbox") is not True:
        raise LaunchRefusedError(
            "route_unqualified",
            f"Provider instance '{spec.qualified_name}' ({spec.auth_mode}) is not qualified for sandbox launch.",
        )
    checked = preflight(adapter, spec)
    if checked.readiness is ReadinessState.HELD:
        detail = _format_ordinary_hold_detail(checked.ordinary_hold)
        raise LaunchRefusedError(
            "provider_held",
            f"Provider instance '{spec.qualified_name}' is {detail}.",
        )
    if checked.readiness is not ReadinessState.READY or not _valid_models_tuple(checked.models):
        raise LaunchRefusedError(
            f"provider_{checked.readiness.value}",
            f"Provider instance '{spec.qualified_name}' is not ready ({_not_ready_detail(checked)}).",
        )
    return [checked], []


def _collect_default_specs(
    config: ProviderConfig | None,
    adapters: Mapping[str, ProviderSessionAdapter],
) -> tuple[ProviderInstanceSpec, ...]:
    if config is not None:
        return config.instances
    discovered: list[ProviderInstanceSpec] = []
    for kind in sorted(adapters):
        adapter = adapters[kind]
        if adapter.is_qualified("subscription", "sandbox") is True:
            discovered.extend(adapter.discover_instances())
    return tuple(discovered)


def _preflight_default_catalog(
    config: ProviderConfig | None,
    adapters: Mapping[str, ProviderSessionAdapter],
    preflight,
) -> tuple[list[InstancePreflight], list[ExcludedInstance]]:
    ready: list[InstancePreflight] = []
    excluded: list[ExcludedInstance] = []
    for spec in _collect_default_specs(config, adapters):
        if not spec.enabled:
            excluded.append(ExcludedInstance(spec.kind, spec.label, "disabled", "disabled in providers.toml"))
            continue
        adapter = adapters.get(spec.kind)
        if adapter is None or adapter.is_qualified(spec.auth_mode, "sandbox") is not True:
            excluded.append(
                ExcludedInstance(
                    spec.kind,
                    spec.label,
                    "unqualified",
                    f"{spec.auth_mode} route is not yet qualified for sandbox launch",
                )
            )
            continue
        checked = preflight(adapter, spec)
        if checked.readiness is ReadinessState.READY and _valid_models_tuple(checked.models):
            ready.append(checked)
        elif checked.readiness is ReadinessState.HELD:
            excluded.append(
                ExcludedInstance(
                    spec.kind, spec.label, "held", _format_ordinary_hold_detail(checked.ordinary_hold),
                )
            )
        else:
            excluded.append(
                ExcludedInstance(spec.kind, spec.label, checked.readiness.value, _not_ready_detail(checked))
            )
    if len(ready) > MAX_PROVIDER_SLOTS:
        raise ProviderIntegrityError(
            "too_many_provider_instances",
            f"At most {MAX_PROVIDER_SLOTS} ready provider instances can run in one session.",
        )
    return ready, excluded


def _group_exposure_holds(
    candidates: Sequence[InstancePreflight],
) -> tuple[dict[str, list[InstancePreflight]], dict[str, ExposureHoldSummary]]:
    by_scope: dict[str, list[InstancePreflight]] = {}
    holds_by_scope: dict[str, ExposureHoldSummary] = {}
    for item in candidates:
        if item.exposure_hold is None:
            continue
        scope = item.exposure_hold.scope_id
        by_scope.setdefault(scope, []).append(item)
        existing = holds_by_scope.get(scope)
        if existing is not None and existing.digest != item.exposure_hold.digest:
            raise ProviderIntegrityError("exposure_hold_changed", "Inconsistent exposure hold snapshot.")
        holds_by_scope[scope] = item.exposure_hold
    return by_scope, holds_by_scope


def _resolve_exposure_holds(
    candidates: list[InstancePreflight],
    excluded: list[ExcludedInstance],
    terminal: LaunchTerminal,
    *,
    narrowed: bool,
) -> tuple[list[InstancePreflight], dict[str, str]]:
    by_scope, holds_by_scope = _group_exposure_holds(candidates)
    acknowledged: dict[str, str] = {}
    declined_scopes: set[str] = set()
    for scope, hold in holds_by_scope.items():
        affected = ", ".join(item.spec.qualified_name for item in by_scope[scope])
        terminal.write(
            f"Prior exposure hold for {affected} ({hold.file_count} receipt file(s), "
            f"{hold.unsettled_count} unsettled, snapshot {hold.digest[:12]}). "
            "Existing receipt files will remain untouched."
        )
        if terminal.confirm(f"Acknowledge prior exposure snapshot for {affected}?"):
            acknowledged[scope] = hold.digest
        elif narrowed:
            raise LaunchRefusedError("exposure_hold_declined", _CANCELLED)
        else:
            declined_scopes.add(scope)

    admitted: list[InstancePreflight] = []
    for item in candidates:
        if item.exposure_hold is not None and item.exposure_hold.scope_id in declined_scopes:
            excluded.append(
                ExcludedInstance(
                    item.spec.kind, item.spec.label, "exposure_hold_declined", "prior exposure hold not acknowledged"
                )
            )
            continue
        admitted.append(item)
    return admitted, acknowledged


CLAUDE_MODEL_REQUIRED = (
    "No Claude model is selected. Set default_model for this Claude account in "
    "~/.config/oc-sandbox/providers.toml, then start again."
)


def _claude_subscription_default(models: tuple[str, ...]) -> str:
    for preferred in ("claude-sonnet-5-6", "claude-sonnet-4-6"):
        if preferred in models:
            return preferred
    for family in ("claude-sonnet", "claude-haiku"):
        for model in models:
            if model == family or model.startswith(family + "-"):
                return model
    raise LaunchRefusedError("default_model_unavailable", CLAUDE_MODEL_REQUIRED)


def _select_model_for_instance(
    chosen: InstancePreflight, config: ProviderConfig | None
) -> str:
    if (
        config is not None
        and config.launch.default_provider == (chosen.spec.kind, chosen.spec.label)
        and config.launch.default_model is not None
    ):
        if config.launch.default_model in chosen.models:
            return config.launch.default_model
        raise LaunchRefusedError(
            "default_model_unavailable",
            f"Configured default model '{config.launch.default_model}' is unavailable on {chosen.spec.qualified_name}.",
        )
    if chosen.spec.default_model is not None:
        if chosen.spec.default_model in chosen.models:
            return chosen.spec.default_model
        raise LaunchRefusedError(
            "default_model_unavailable",
            f"Configured default model '{chosen.spec.default_model}' is unavailable on {chosen.spec.qualified_name}.",
        )
    if chosen.spec.kind == "claude" and chosen.spec.auth_mode == "subscription":
        return _claude_subscription_default(chosen.models)
    return chosen.models[0]


def _prompt_initial_instance(
    admitted: Sequence[InstancePreflight], terminal: LaunchTerminal, reason: str
) -> InstancePreflight:
    terminal.write(reason)
    labels = [
        f"{item.spec.qualified_name} ({item.spec.auth_mode}; {item.route_policy})"
        for item in admitted
    ]
    picked = terminal.choose("Select initial active provider instance for this session:", labels)
    if picked is None or not 0 <= picked < len(admitted):
        raise LaunchRefusedError("cancelled", _CANCELLED)
    return admitted[picked]


def _find_admitted_instance(
    admitted: Sequence[InstancePreflight], target: tuple[ProviderId, str]
) -> InstancePreflight | None:
    return next(
        (item for item in admitted if (item.spec.kind, item.spec.label) == target),
        None,
    )


def _find_single_kind_active(
    admitted: Sequence[InstancePreflight], adapters: Mapping[str, ProviderSessionAdapter]
) -> InstancePreflight | None:
    kinds = {item.spec.kind for item in admitted}
    if len(kinds) != 1:
        return None
    only_kind = next(iter(kinds))
    active = adapters[only_kind].active_label()
    if active is None:
        return None
    return _find_admitted_instance(admitted, (only_kind, active))


def _choose_initial_instance(
    admitted: Sequence[InstancePreflight],
    config: ProviderConfig | None,
    adapters: Mapping[str, ProviderSessionAdapter],
    terminal: LaunchTerminal,
    *,
    narrowed: bool,
) -> InstancePreflight:
    if narrowed:
        return admitted[0]
    default_target = config.launch.default_provider if config is not None else None
    if default_target is not None:
        matched = _find_admitted_instance(admitted, default_target)
        if matched is not None:
            return matched
        target_name = f"{default_target[0]}/{default_target[1]}"
        return _prompt_initial_instance(
            admitted, terminal, f"Configured default provider '{target_name}' is unavailable."
        )
    if len(admitted) == 1:
        return admitted[0]
    active_match = _find_single_kind_active(admitted, adapters)
    if active_match is not None:
        return active_match
    return _prompt_initial_instance(
        admitted, terminal, "Multiple provider instances are ready with no explicit default configured."
    )


def _format_model_preview(models: tuple[str, ...]) -> str:
    return ", ".join(models[:6]) + (f" (+{len(models) - 6} more)" if len(models) > 6 else "")


def _report_excluded(excluded: Sequence[ExcludedInstance], terminal: LaunchTerminal) -> None:
    for item in excluded:
        terminal.write(
            f"Excluded provider {item.kind}/{item.label}: {item.detail} (zero relay started)."
        )


def _require_compatible_route_authority(
    admitted: Sequence[InstancePreflight], initial_item: InstancePreflight,
    adapters: Mapping[str, ProviderSessionAdapter], *, single_turn: bool,
) -> None:
    routes = (initial_item,) if single_turn else admitted
    if any(
        (getattr(adapters[item.spec.kind], "requires_prepared_grant", False) is True) != single_turn
        for item in routes
    ):
        raise LaunchRefusedError(
            "prepared_slot_authority_mismatch",
            "The selected provider is unavailable under the current launch authority.",
        )


def _report_admitted_models(
    admitted: Sequence[InstancePreflight], initial_provider_id: str, initial_model: str,
    terminal: LaunchTerminal, *, single_turn: bool,
) -> None:
    display_labels = compute_display_labels(admitted)
    for item in admitted:
        preview = _format_model_preview(item.models)
        dlabel = display_labels[item.spec.scoped_id]
        availability = ""
        if single_turn:
            availability = " | host-only discovery"
            if item.spec.scoped_id == initial_provider_id:
                availability = f" | only {initial_model} available in the worker"
        terminal.write(
            f"Provider {dlabel} [{item.spec.scoped_id}]: "
            f"auth={item.spec.auth_mode}, policy={item.route_policy} (models: {preview}){availability}"
        )


def _write_claude_policy_disclosure(terminal: LaunchTerminal, item: InstancePreflight) -> None:
    cap_5h = item.spec.rolling_5h_tokens or CLAUDE_ROLLING_5H_DEFAULT
    cap_7d = item.spec.rolling_7d_tokens or CLAUDE_ROLLING_7D_DEFAULT
    att = getattr(item.handle, "billing_attestation", None)
    att_suffix = (
        f", extra_usage={att.mode} (expires {att.expiry_iso_date()})"
        if att is not None
        else ""
    )
    terminal.write(
        f"Claude policy for {item.spec.qualified_name}: tools={item.spec.tools}, "
        f"rolling caps {cap_5h:,} tokens/5h, {cap_7d:,} tokens/7d{att_suffix}."
    )
    if att is not None:
        if att.extra_usage_enabled:
            terminal.write(
                f"WARNING: Paid Extra Usage overage is enabled for {item.spec.qualified_name} "
                f"(operator-approved until {att.expiry_iso_date()}); usage beyond your subscription "
                "may incur pay-as-you-go charges."
            )
        elif att.needs_renewal_reminder(int(time.time())):
            terminal.write(
                f"Notice: Claude billing attestation for {item.spec.qualified_name} expires in fewer than 3 days "
                f"({att.expiry_iso_date()}); renew with `oc-sandbox claude attest-billing {item.spec.label}`."
            )
    terminal.write(
        f"Claude usage notice for {item.spec.qualified_name}: one OpenCode prompt can use additional Claude "
        "side-calls (title, summary, or compaction) and oc-sandbox cannot read Anthropic's Extra Usage toggle directly."
    )
    terminal.write(
        f"Claude email notice for {item.spec.qualified_name}: Claude Code includes your Anthropic account email "
        "in model context; oc-sandbox blocks exact outbound matches unless you send the address in this launch, "
        "which cannot prevent spelled-out, encoded, or partial leaks."
    )


def _write_launch_limits_disclosure(
    terminal: LaunchTerminal,
    launch_defaults: LaunchDefaults,
    admitted: Sequence[InstancePreflight],
) -> None:
    terminal.write(
        f"Per-launch limits (in-memory): up to {launch_defaults.max_requests_per_instance} req/instance "
        f"({launch_defaults.max_total_requests_per_launch} launch total), "
        f"{launch_defaults.max_concurrent_requests} concurrent/instance, "
        f"{launch_defaults.max_usage_tokens_per_instance:,} tokens/instance "
        f"({launch_defaults.max_total_usage_tokens_per_launch:,} launch total)."
    )
    default_tuple = (
        launch_defaults.max_requests_per_instance,
        launch_defaults.max_concurrent_requests,
        launch_defaults.max_usage_tokens_per_instance,
    )
    for item in admitted:
        eff_req, eff_conc, eff_tok = resolve_effective_instance_limits(launch_defaults, item.spec)
        raw_conc = (
            item.spec.max_concurrent_requests
            if item.spec.max_concurrent_requests is not None
            else launch_defaults.max_concurrent_requests
        )
        uncapped_conc = min(raw_conc, eff_req, launch_defaults.max_total_requests_per_launch)
        claude_capped = item.spec.kind == "claude" and uncapped_conc > CLAUDE_MAX_CONCURRENT_REQUESTS
        if (eff_req, eff_conc, eff_tok) != default_tuple or claude_capped:
            conc_text = (
                f"{eff_conc} concurrent (serialized for single-use token safety; "
                f"Claude ceiling is {CLAUDE_MAX_CONCURRENT_REQUESTS} live spawn)"
                if claude_capped
                else f"{eff_conc} concurrent"
            )
            terminal.write(
                f"Per-launch limits override for {item.spec.qualified_name}: "
                f"up to {eff_req} req, {conc_text}, {eff_tok:,} tokens."
            )
        if item.spec.kind == "claude":
            _write_claude_policy_disclosure(terminal, item)


def plan_interactive_launch(
    *,
    instance_name: str,
    cwd: str,
    provider_filter: str,
    cli_ui_mode: CliUiMode,
    config: ProviderConfig | None,
    adapters: Mapping[str, ProviderSessionAdapter],
    terminal: LaunchTerminal,
    workspace_description: str | None = None,
    preflight=None,
    single_turn: bool = False,
) -> ResolvedLaunchPlan:
    """Resolve candidates, disclose exclusions/holds/models, and confirm an interactive launch."""
    ui_mode, ui_source = resolve_ui_mode(cli_ui_mode, config)
    if preflight is None:
        preflight = lambda adapter, spec: adapter.preflight_instance(spec)
    narrowed = bool(provider_filter)
    if narrowed:
        candidates, excluded = _preflight_narrowed(provider_filter, config, adapters, preflight)
    else:
        candidates, excluded = _preflight_default_catalog(config, adapters, preflight)

    _report_excluded(excluded, terminal)
    if not candidates:
        if excluded:
            causes = "; ".join(f"{item.kind}/{item.label}: {item.detail}" for item in excluded)
            raise LaunchRefusedError(
                "no_admitted_providers",
                f"No provider instances are ready ({causes}).",
            )
        raise LaunchRefusedError(
            "no_admitted_providers",
            "No enabled, qualified provider instances are ready. Connect a provider "
            "(`oc-sandbox openai connect LABEL`, `oc-sandbox google connect LABEL` or "
            "`oc-sandbox claude connect LABEL --install-root PATH`) or enable one in ~/.config/oc-sandbox/providers.toml.",
        )

    admitted, acknowledged = _resolve_exposure_holds(candidates, excluded, terminal, narrowed=narrowed)
    if not admitted:
        raise LaunchRefusedError("no_admitted_providers", "No provider instances admitted for launch.")

    initial_item = _choose_initial_instance(admitted, config, adapters, terminal, narrowed=narrowed)
    initial_model = _select_model_for_instance(initial_item, config)
    initial_provider_id = initial_item.spec.scoped_id
    _require_compatible_route_authority(admitted, initial_item, adapters, single_turn=single_turn)
    _report_admitted_models(admitted, initial_provider_id, initial_model, terminal, single_turn=single_turn)
    ui_label = "OpenCode Mini" if ui_mode == "mini" else "OpenCode"
    workspace = workspace_description if workspace_description is not None else f"/sandbox/{cwd}"
    terminal.write(
        f"Initial active model: {initial_provider_id}/{initial_model} | "
        f"UI: {ui_label} ({ui_source}) | Workspace: {workspace}"
    )
    admitted_kinds = sorted({item.spec.kind for item in admitted})
    disconnect_hint = (
        f"Disconnect with `oc-sandbox {admitted_kinds[0]} disconnect [LABEL]` or exit OpenCode."
        if admitted_kinds == ["openai"]
        else "Disconnect the provider on the workstation or exit OpenCode."
    )
    approval_scope = (
        "Approval covers one text-only turn at the initial active model. "
        "Exit OpenCode and start a fresh launch to choose another model."
        if single_turn else "One approval covers multiple interactive turns and subagents in this session."
    )
    terminal.write(
        "No API-key fallback will be forwarded. Provider tokens stay on the workstation behind "
        f"isolated per-instance relays. {approval_scope} {disconnect_hint}"
    )
    launch_defaults = config.launch if config is not None else LaunchDefaults()
    _write_launch_limits_disclosure(terminal, launch_defaults, admitted)
    prompt = f"Start interactive {ui_label} session for instance '{instance_name}'?"
    if not terminal.confirm(prompt):
        raise LaunchRefusedError("cancelled", _CANCELLED)

    return ResolvedLaunchPlan(
        admitted=tuple(admitted),
        excluded=tuple(excluded),
        acknowledged_digests=acknowledged,
        initial_provider_id=initial_provider_id,
        initial_model=initial_model,
        ui_mode=ui_mode,
        ui_source=ui_source,
        launch=launch_defaults,
    )


def _validate_modalities(values: object) -> None:
    if (
        not isinstance(values, list)
        or type(values) is not list
        or not values
        or len(values) > len(_MODALITIES)
        or any(type(v) is not str or v not in _MODALITIES for v in values)
        or len(set(values)) != len(values)
    ):
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, "Invalid provider model modality declaration.")


def _validate_reasoning_capability(slug: str, reasoning: object) -> None:
    if (
        not isinstance(reasoning, dict)
        or type(reasoning) is not dict
        or set(reasoning) != {"supported", "effort"}
    ):
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Invalid reasoning capability for '{slug}'.")
    if type(reasoning["supported"]) is not bool:
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Invalid reasoning support flag for '{slug}'.")
    efforts = reasoning["effort"]
    if (
        type(efforts) is not list
        or not efforts
        or len(efforts) > len(VALID_REASONING_EFFORTS)
        or any(type(item) is not str or item not in _VALID_REASONING_EFFORT_SET for item in efforts)
        or len(set(efforts)) != len(efforts)
    ):
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Invalid reasoning effort list for '{slug}'.")


def _validate_model_variants(slug: str, variants: object, *, claude_efforts: tuple[str, ...] | None = None) -> None:
    if (
        not isinstance(variants, list)
        or type(variants) is not list
        or not variants
        or len(variants) > len(VALID_REASONING_EFFORTS)
    ):
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Invalid model variants for '{slug}'.")
    setting = "reasoningEffort" if claude_efforts is None else "effort"
    allowed_variants = _VALID_REASONING_EFFORT_SET if claude_efforts is None else claude_efforts
    seen: set[str] = set()
    for entry in variants:
        if type(entry) is not dict or set(entry) != {"id", "settings"}:
            raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Invalid model variant entry for '{slug}'.")
        vid = entry["id"]
        settings = entry["settings"]
        if (
            type(vid) is not str
            or vid not in allowed_variants
            or vid in seen
            or type(settings) is not dict
            or set(settings) != {setting}
            or settings[setting] != vid
        ):
            raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Invalid model variant setting for '{slug}'.")
        seen.add(vid)
    if claude_efforts is not None and tuple(variant["id"] for variant in variants) != claude_efforts:
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Claude effort variants mismatch for '{slug}'.")


def _validate_model_limits(slug: str, lim: object) -> None:
    if type(lim) is not dict or not _LIMIT_REQUIRED_KEYS <= set(lim) <= _LIMIT_KEYS:
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Invalid model limits for '{slug}'.")
    for key, bound in lim.items():
        if type(bound) is not int or not 1 <= bound <= 10_000_000:
            raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Invalid model {key} limit for '{slug}'.")
    if lim["output"] > lim["context"] or ("input" in lim and lim["input"] > lim["context"]):
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Invalid model limit relation for '{slug}'.")


def _validate_model_definition(
    slug: str, defn: object, *, row_name: str, proof_hardened: bool, claude_efforts: tuple[str, ...] | None = None,
) -> None:
    if (
        not isinstance(defn, dict)
        or type(defn) is not dict
        or not _MODEL_DEF_REQUIRED_KEYS <= set(defn) <= _MODEL_DEF_KEYS
    ):
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Unexpected model schema for '{slug}'.")
    if type(defn["name"]) is not str or defn["name"] != row_name:
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Model display name mismatch for '{slug}'.")
    caps = defn["capabilities"]
    if (
        type(caps) is not dict
        or not _CAPABILITY_REQUIRED_KEYS <= set(caps) <= _CAPABILITY_KEYS
        or type(caps["tools"]) is not bool
    ):
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Invalid model capabilities for '{slug}'.")
    if proof_hardened and caps["tools"] is not False:
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Hardened proof model '{slug}' must disable tools.")
    _validate_modalities(caps["input"])
    _validate_modalities(caps["output"])
    if "reasoning" in caps:
        if claude_efforts is not None:
            raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Claude model '{slug}' must use explicit effort variants.")
        _validate_reasoning_capability(slug, caps["reasoning"])
    _validate_model_limits(slug, defn["limit"])
    if "variants" in defn:
        _validate_model_variants(slug, defn["variants"], claude_efforts=claude_efforts)
    elif claude_efforts:
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Missing effort variants for Claude model '{slug}'.")


def _validate_provider_settings(settings: object, *, assigned_port: int, assigned_token: str) -> None:
    if type(settings) is not dict or not set(settings) <= _SETTINGS_ALLOWED_KEYS:
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, "Unexpected keys in provider settings.")
    if "baseURL" not in settings or "apiKey" not in settings:
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, "Provider settings missing baseURL or apiKey.")
    expected_url = f"http://127.0.0.1:{assigned_port}/v1"
    if type(settings["baseURL"]) is not str or settings["baseURL"] != expected_url:
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, "Provider baseURL does not match assigned loopback relay.")
    api_key = settings["apiKey"]
    if type(api_key) is not str or not api_key or not hmac.compare_digest(api_key, assigned_token):
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, "Provider apiKey does not match assigned worker token.")
    if "store" in settings and type(settings["store"]) is not bool:
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, "Provider store setting must be boolean.")
    if "include" in settings:
        inc = settings["include"]
        if (
            type(inc) is not list
            or len(inc) > 8
            or any(type(v) is not str or _INCLUDE_SLUG_RE.fullmatch(v) is None for v in inc)
        ):
            raise ProviderIntegrityError(_ERR_INVALID_ENTRY, "Invalid provider include setting.")


def _validate_provider_entry(
    entry: object,
    item: InstancePreflight,
    *,
    display_label: str,
    assigned_port: int,
    assigned_token: str,
    proof_hardened: bool,
) -> None:
    if not isinstance(entry, dict) or type(entry) is not dict or set(entry) != _ENTRY_KEYS:
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Unexpected provider entry schema for '{item.spec.scoped_id}'.")
    expected_name = expected_provider_display_name(item, display_label)
    if type(entry["name"]) is not str or entry["name"] != expected_name:
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Provider display name mismatch for '{item.spec.scoped_id}'.")
    allowed_pkgs = APPROVED_OPENCODE_PACKAGES_BY_KIND.get(item.spec.kind, frozenset())
    if type(entry["package"]) is not str or entry["package"] not in allowed_pkgs:
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Unapproved provider package for '{item.spec.scoped_id}'.")
    _validate_provider_settings(entry["settings"], assigned_port=assigned_port, assigned_token=assigned_token)
    models = entry["models"]
    if not isinstance(models, dict) or type(models) is not dict or set(models) != set(item.models):
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Provider model map mismatch for '{item.spec.scoped_id}'.")
    rows = model_row_names(item, display_label)
    for slug, defn in models.items():
        _validate_model_definition(slug, defn, row_name=rows[slug], proof_hardened=proof_hardened)


def _expected_policies(plan: ResolvedLaunchPlan, *, claude_agent_provider: bool = False) -> list[dict[str, str]]:
    policies: list[dict[str, str]] = [
        {"action": "integration.connect", "resource": "*", "effect": "deny"},
        {"action": _PROVIDER_USE_ACTION, "resource": "*", "effect": "deny"},
    ]
    claude_added = False
    for item in plan.admitted:
        if claude_agent_provider and item.spec.kind == "claude":
            if not claude_added:
                policies.append({"action": _PROVIDER_USE_ACTION, "resource": _CLAUDE_AGENT_PROVIDER, "effect": "allow"})
                claude_added = True
        else:
            policies.append({"action": _PROVIDER_USE_ACTION, "resource": item.spec.scoped_id, "effect": "allow"})
    return policies


def _expected_config_model(
    plan: ResolvedLaunchPlan, slot_tokens: Mapping[str, str], expected_model: str | None,
    *, claude_agent_provider: bool = False,
) -> str:
    if not claude_agent_provider:
        return expected_model or f"{plan.initial_provider_id}/{plan.initial_model}"
    claude_ids = {item.spec.scoped_id for item in plan.admitted if item.spec.kind == "claude"}
    if expected_model is not None:
        prefix, sep, slug = expected_model.partition("/")
        if sep and prefix in claude_ids:
            return f"{_CLAUDE_AGENT_PROVIDER}/{claude_opaque_model_id(prefix, slug, slot_tokens[prefix])}"
        return expected_model
    if plan.initial_provider_id in claude_ids:
        oid = claude_opaque_model_id(plan.initial_provider_id, plan.initial_model, slot_tokens[plan.initial_provider_id])
        return f"{_CLAUDE_AGENT_PROVIDER}/{oid}"
    return f"{plan.initial_provider_id}/{plan.initial_model}"


def _validate_claude_agent_entry(
    entry: object,
    claude_items: Sequence[InstancePreflight],
    *,
    display_labels: Mapping[str, str],
    slot_tokens: Mapping[str, str],
    proof_hardened: bool,
) -> None:
    if not isinstance(entry, dict) or type(entry) is not dict or set(entry) != {"models"}:
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, "Unexpected claude-agent provider entry schema.")
    models = entry["models"]
    expected_rows: dict[str, tuple[str, tuple[str, ...]]] = {}
    for item in claude_items:
        sid = item.spec.scoped_id
        rows = model_row_names(item, display_labels[sid])
        for slug, row_name in rows.items():
            expected_rows[claude_opaque_model_id(sid, slug, slot_tokens[sid])] = (
                row_name, claude_effort.CLAUDE_MODEL_EFFORTS.get(slug, ()),
            )
    if not isinstance(models, dict) or type(models) is not dict or set(models) != set(expected_rows):
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, "claude-agent model map mismatch.")
    for opaque_id, (row_name, efforts) in expected_rows.items():
        defn = models[opaque_id]
        _validate_model_definition(opaque_id, defn, row_name=row_name, proof_hardened=proof_hardened, claude_efforts=efforts)
        if defn["capabilities"]["input"] != ["text"] or defn["capabilities"]["output"] != ["text"]:
            raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Claude model '{opaque_id}' must advertise text-only modalities.")


def _validate_config_providers_block(
    providers: object,
    *,
    plan: ResolvedLaunchPlan,
    slot_ports: Mapping[str, int],
    slot_tokens: Mapping[str, str],
    proof_hardened: bool,
    claude_agent_provider: bool,
) -> None:
    claude_items = [item for item in plan.admitted if claude_agent_provider and item.spec.kind == "claude"]
    other_items = [item for item in plan.admitted if not (claude_agent_provider and item.spec.kind == "claude")]
    expected_ids = {item.spec.scoped_id for item in other_items}
    if claude_items:
        expected_ids.add(_CLAUDE_AGENT_PROVIDER)
    if not isinstance(providers, dict) or type(providers) is not dict or set(providers) != expected_ids:
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, "OpenCode config provider keys do not match admitted plan.")
    display_labels = compute_display_labels(plan.admitted)
    for item in other_items:
        sid = item.spec.scoped_id
        _validate_provider_entry(
            providers[sid],
            item,
            display_label=display_labels[sid],
            assigned_port=slot_ports[sid],
            assigned_token=slot_tokens[sid],
            proof_hardened=proof_hardened,
        )
    if claude_items:
        _validate_claude_agent_entry(
            providers[_CLAUDE_AGENT_PROVIDER],
            claude_items,
            display_labels=display_labels,
            slot_tokens=slot_tokens,
            proof_hardened=proof_hardened,
        )


def claude_dialog_repair_eligible(plan: ResolvedLaunchPlan, *, claude_agent_provider: bool) -> bool:
    """The dialog repair applies to the built-in Claude route in Full mode."""
    return plan.ui_mode == "full" and claude_agent_provider and any(item.spec.kind == "claude" for item in plan.admitted)


def validate_opencode_config(
    config_payload: object,
    *,
    plan: ResolvedLaunchPlan,
    slot_ports: Mapping[str, int],
    slot_tokens: Mapping[str, str],
    proof_hardened: bool = False,
    expected_model: str | None = None,
    claude_agent_provider: bool = False,
    claude_dialog_repair: bool = False,
) -> None:
    """Validate the full worker opencode.json payload before and after proof hardening."""
    if not isinstance(config_payload, dict) or type(config_payload) is not dict:
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, "OpenCode config payload must be a dict.")
    expected_keys = _HARDENED_TOP_KEYS if proof_hardened else _NORMAL_TOP_KEYS
    if claude_dialog_repair:
        if (proof_hardened or not claude_dialog_repair_eligible(plan, claude_agent_provider=claude_agent_provider)
                or config_payload.get("plugins") != [DIALOG_REPAIR_MOUNT]):
            raise ProviderIntegrityError(_ERR_INVALID_ENTRY, "Invalid Claude dialog repair config.")
        expected_keys = expected_keys | {"plugins"}
    if set(config_payload) != expected_keys:
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, "OpenCode config top-level keys do not match contract.")
    if config_payload[_KEY_SCHEMA] != _OPENCODE_SCHEMA or config_payload["update"] != "disable":
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, "OpenCode config schema or update policy mismatch.")
    target_model = _expected_config_model(
        plan, slot_tokens, expected_model, claude_agent_provider=claude_agent_provider,
    )
    if config_payload["model"] != target_model:
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, "OpenCode config initial model mismatch.")
    if config_payload["policies"] != _expected_policies(plan, claude_agent_provider=claude_agent_provider):
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, "OpenCode config policy list mismatch.")
    if proof_hardened and (
        config_payload["snapshots"] is not False
        or config_payload["permissions"] != _HARDENED_PERMISSIONS
        or config_payload["plugins"] != _HARDENED_PLUGINS
    ):
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, "Hardened OpenCode proof config failed invariants.")
    _validate_config_providers_block(
        config_payload["providers"],
        plan=plan,
        slot_ports=slot_ports,
        slot_tokens=slot_tokens,
        proof_hardened=proof_hardened,
        claude_agent_provider=claude_agent_provider,
    )


def _adapter_accepts_display_label(adapter: ProviderSessionAdapter) -> bool:
    try:
        params = inspect.signature(adapter.provider_config_entry).parameters
    except (TypeError, ValueError):
        return False
    return "display_label" in params or any(
        p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
    )


def snapshot_launch_selections(
    provider_filter: str, adapters: Mapping[str, ProviderSessionAdapter], config: ProviderConfig | None,
) -> dict:
    """Capture selections that can affect routing or the default model shown for approval.

    A provider without an enabled instance in the configuration takes no part, so its accounts are not read.
    """
    if provider_filter:
        kind, label = parse_provider_filter(provider_filter)
        return {kind: adapters[kind].selection_state()} if label is None and kind in adapters else {}
    kinds = adapters.keys() if config is None else {spec.kind for spec in config.instances if spec.enabled}
    return {kind: adapter.selection_state() for kind, adapter in adapters.items() if kind in kinds}


def preflight_admission_route(adapter, spec, *, deadline, cancelled):
    refresh = getattr(adapter, "preflight_for_admission", None)
    if refresh is not None:
        return refresh(spec, deadline=deadline, cancelled=cancelled)
    return adapter.preflight_instance(spec)


def revalidate_interactive_launch(
    plan: ResolvedLaunchPlan,
    adapters: Mapping[str, ProviderSessionAdapter],
    *,
    deadline: float,
    cancelled,
    checkpoint,
) -> None:
    """Check the routes the operator approved and keep their original handles."""
    for approved in plan.admitted:
        checkpoint()
        spec = approved.spec
        adapter = adapters[spec.kind]
        current = preflight_admission_route(adapter, spec, deadline=deadline, cancelled=cancelled)
        compare_handles = getattr(adapter, "same_admission_target", None)
        same_target = (
            compare_handles(approved.handle, current.handle)
            if compare_handles is not None else approved.handle == current.handle
        )
        if (
            adapter.is_qualified(spec.auth_mode, "sandbox") is not True
            or current.spec != spec
            or current.readiness is not ReadinessState.READY
            or current.models != approved.models
            or current.route_policy != approved.route_policy
            or current.exposure_hold != approved.exposure_hold
            or not same_target
        ):
            raise LaunchRefusedError(
                "launch_approval_drift",
                f"The approved route for {spec.qualified_name} changed during setup. Start a fresh launch.",
            )
    checkpoint()


CHROME_DEVTOOLS_MCP_COMMAND: tuple[str, ...] = (
    "/usr/local/bin/chrome-devtools-mcp",
    "--browserUrl",
    "http://127.0.0.1:9222",
)


def _with_claude_row_names(
    entry: object, item: InstancePreflight, display_label: str, worker_token: str,
) -> dict[str, dict]:
    if not isinstance(entry, dict) or type(entry) is not dict:
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Claude model map mismatch for '{item.spec.scoped_id}'.")
    models = entry.get("models")
    rows = model_row_names(item, display_label)
    expected = {claude_opaque_model_id(item.spec.scoped_id, slug, worker_token): row for slug, row in rows.items()}
    if not isinstance(models, dict) or type(models) is not dict or set(models) != set(expected) or any(type(m) is not dict for m in models.values()):
        raise ProviderIntegrityError(_ERR_INVALID_ENTRY, f"Claude model map mismatch for '{item.spec.scoped_id}'.")
    return {oid: {**models[oid], "name": row} for oid, row in expected.items()}


def build_multi_provider_opencode_config(
    *,
    plan: ResolvedLaunchPlan,
    adapters: Mapping[str, ProviderSessionAdapter],
    slot_ports: Mapping[str, int],
    slot_tokens: Mapping[str, str],
    claude_dialog_repair: bool = False,
) -> dict:
    """Build and strictly validate one read-only /etc/opencode/opencode.json for all admitted slots."""
    display_labels = compute_display_labels(plan.admitted)
    use_claude_agent = getattr(adapters.get("claude"), "uses_claude_agent_provider", False) is True
    providers_block: dict[str, dict] = {}
    claude_models: dict[str, dict] = {}
    for item in plan.admitted:
        scoped_id = item.spec.scoped_id
        adapter = adapters[item.spec.kind]
        dlabel = display_labels[scoped_id]
        if _adapter_accepts_display_label(adapter):
            entry = adapter.provider_config_entry(
                item,
                port=slot_ports[scoped_id],
                worker_token=slot_tokens[scoped_id],
                display_label=dlabel,
            )
        else:
            entry = adapter.provider_config_entry(
                item,
                port=slot_ports[scoped_id],
                worker_token=slot_tokens[scoped_id],
            )
        if use_claude_agent and item.spec.kind == "claude":
            claude_models.update(_with_claude_row_names(entry, item, dlabel, slot_tokens[scoped_id]))
        else:
            providers_block[scoped_id] = _with_row_names(entry, item, dlabel)
    if claude_models:
        providers_block[_CLAUDE_AGENT_PROVIDER] = {"models": claude_models}

    payload = {
        _KEY_SCHEMA: _OPENCODE_SCHEMA,
        "model": _expected_config_model(
            plan, slot_tokens, None, claude_agent_provider=use_claude_agent,
        ),
        "update": "disable",
        "mcp": {
            "chrome-devtools": {
                "type": "local",
                "command": list(CHROME_DEVTOOLS_MCP_COMMAND),
            }
        },
        "providers": providers_block,
        "policies": _expected_policies(plan, claude_agent_provider=use_claude_agent),
    }
    if claude_dialog_repair:
        payload["plugins"] = [DIALOG_REPAIR_MOUNT]
    validate_opencode_config(
        payload,
        plan=plan,
        slot_ports=slot_ports,
        slot_tokens=slot_tokens,
        proof_hardened=False,
        claude_agent_provider=use_claude_agent,
        claude_dialog_repair=claude_dialog_repair,
    )
    return payload


_MAX_DISCOVERY_INSTANCES = 64
_MAX_DISCOVERY_MODELS = MAX_PROFILE_SET_MODELS_PER_MEMBER
_DISCOVERY_DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)
# The 13-character "sandbox/full/" or "sandbox/mini/" prefix leaves 115 characters.
_DISCOVERY_TOPOLOGY = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,114}", re.ASCII)


class DiscoveryPolicyState(Enum):
    TERMINAL = "terminal"
    PENDING = "pending"
    UNCERTAIN = "uncertain"


class DiscoveryReadiness(Enum):
    QUALIFIED = "qualified"
    UNQUALIFIED = "unqualified"
    DISCONNECTED = "disconnected"
    UNCERTAIN = "uncertain"


class DiscoveryUiMode(Enum):
    FULL = "full"
    MINI = "mini"


@dataclass(frozen=True)
class DiscoveryPlacement:
    ui_mode: DiscoveryUiMode
    topology: str


@dataclass(frozen=True)
class DiscoveryTarget:
    kind: ProviderId
    label: str
    model: str | None = None


@dataclass(frozen=True)
class DiscoveryInstance:
    kind: ProviderId
    label: str
    enabled: bool
    auth_mode: AuthMode


@dataclass(frozen=True)
class DiscoveryConfig:
    seal: ConfigSeal = field(repr=False)
    instances: tuple[DiscoveryInstance, ...]
    provider_defaults: tuple[DiscoveryTarget, ...] = ()
    configured_default: DiscoveryTarget | None = None
    selected_set: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class DiscoveryContext:
    """Trusted synthetic identity of one evaluation for one exact placement."""

    config_seal: ConfigSeal = field(repr=False)
    policy_store: str = field(repr=False)
    policy_head: Control = field(repr=False)
    observation: str = field(repr=False)
    placement: DiscoveryPlacement


@dataclass(frozen=True)
class DiscoveryPolicy:
    store: str = field(repr=False)
    head: Control = field(repr=False)
    state: DiscoveryPolicyState
    rules: tuple[RouteRule, ...] = field(repr=False)


@dataclass(frozen=True)
class DiscoveryObservation:
    context: DiscoveryContext = field(repr=False)
    kind: ProviderId
    label: str
    readiness: DiscoveryReadiness
    registration: Registration | None = field(default=None, repr=False)
    billing: Billing | None = field(default=None, repr=False)
    exposure: ExposureObservation | None = field(default=None, repr=False)
    inventory: tuple[str, ...] = field(default=(), repr=False)


class DiscoveryExclusionReason(Enum):
    DISABLED = "disabled"
    API_KEY = "api_key"
    UNQUALIFIED = "unqualified"
    DISCONNECTED = "disconnected"
    UNAPPROVED = "unapproved"
    HELD = "held"
    EXHAUSTED = "exhausted"
    INVENTORY_EMPTY = "inventory_empty"


class DiscoveryBilling(Enum):
    NO_CHARGE = "no_charge_observed"
    KNOWN_CHARGE = "known_charge_accepted"
    UNKNOWN_RISK = "unknown_risk_accepted"


class DiscoverySuggestionStatus(Enum):
    ABSENT = "absent"
    INCOMPLETE = "incomplete"
    UNAVAILABLE = "unavailable"
    CONFLICT = "conflict"
    SELECTED = "selected"


@dataclass(frozen=True)
class DiscoveryRow:
    target: DiscoveryTarget
    scoped_provider_id: str
    display_label: str
    credit: DiscoveryBilling
    overage: DiscoveryBilling


@dataclass(frozen=True)
class DiscoveryExclusion:
    kind: ProviderId
    label: str
    reason: DiscoveryExclusionReason


@dataclass(frozen=True)
class DiscoveryCatalog:
    rows: tuple[DiscoveryRow, ...]
    exclusions: tuple[DiscoveryExclusion, ...]
    suggestion: DiscoveryTarget | None
    suggestion_status: DiscoverySuggestionStatus


def _require_discovery(condition: bool) -> None:
    if not condition:
        raise ProviderIntegrityError("invalid_discovery_evidence", "Ordinary provider discovery evidence could not be verified.")


def _discovery_scope_valid(kind: object, label: object) -> bool:
    return type(kind) is str and kind in PROVIDERS and is_valid_instance_label(label)


def _validate_discovery_target(target: DiscoveryTarget | None) -> None:
    _require_discovery(target is None or (
        type(target) is DiscoveryTarget and _discovery_scope_valid(target.kind, target.label)
        and (target.model is None or is_valid_model_slug(target.model))
    ))


def _valid_discovery_digest(value: object) -> bool:
    return type(value) is str and _DISCOVERY_DIGEST.fullmatch(value) is not None


def _discovery_instances(
    config: DiscoveryConfig,
    context: DiscoveryContext,
) -> dict[tuple[ProviderId, str], DiscoveryInstance]:
    _require_discovery(type(config) is DiscoveryConfig and type(config.seal) is ConfigSeal
                       and config.seal == context.config_seal)
    if config.selected_set is not None:
        _require_discovery(is_valid_instance_label(config.selected_set))
        raise LaunchRefusedError("named_profile_set_unavailable", "Selected profile sets are unavailable for ordinary discovery.")
    _require_discovery(type(config.instances) is tuple and len(config.instances) <= _MAX_DISCOVERY_INSTANCES)
    _validate_discovery_target(config.configured_default)
    instances = {}
    for item in config.instances:
        _require_discovery(type(item) is DiscoveryInstance and _discovery_scope_valid(item.kind, item.label)
                           and type(item.enabled) is bool and type(item.auth_mode) is str and item.auth_mode in AUTH_MODES)
        key = (item.kind, item.label)
        _require_discovery(key not in instances)
        instances[key] = item
    _require_discovery(sum(item.enabled for item in instances.values()) <= MAX_PROVIDER_SLOTS)
    configured = config.configured_default
    _require_discovery(configured is None or (configured.kind, configured.label) in instances)
    return instances


def _discovery_defaults(
    defaults: tuple[DiscoveryTarget, ...],
    instances: dict[tuple[ProviderId, str], DiscoveryInstance],
) -> dict[ProviderId, str]:
    _require_discovery(type(defaults) is tuple and len(defaults) <= len(PROVIDERS))
    labels = {}
    for target in defaults:
        _validate_discovery_target(target)
        _require_discovery(target is not None and target.model is None and target.kind not in labels
                           and (target.kind, target.label) in instances)
        labels[target.kind] = target.label
    return labels


def _narrow_discovery(
    instances: dict[tuple[ProviderId, str], DiscoveryInstance],
    defaults: dict[ProviderId, str],
    provider_filter: str,
    selection: PersistedSelection | None,
) -> dict[tuple[ProviderId, str], DiscoveryInstance]:
    _require_discovery(type(provider_filter) is str and len(provider_filter) <= 39)
    if not provider_filter:
        _require_discovery(selection is None)
        return instances
    try:
        kind, label = parse_provider_filter(provider_filter)
    except LaunchRefusedError:
        raise LaunchRefusedError("invalid_provider_filter", "Invalid provider narrowing for ordinary discovery.") from None
    if label is None:
        _require_discovery(type(selection) is PersistedSelection)
        if selection.state is SelectionState.SELECTED:
            _require_discovery(is_valid_instance_label(selection.label))
            label = selection.label
        else:
            _require_discovery(selection.state in (SelectionState.UNSET, SelectionState.DISCONNECTED)
                               and type(selection.state) is SelectionState and selection.label is None)
            if selection.state is SelectionState.UNSET:
                label = defaults.get(kind)
    else:
        _require_discovery(selection is None)
    key = (kind, label)
    if key not in instances:
        raise LaunchRefusedError("discovery_target_unavailable", "The narrowed provider is unavailable for ordinary discovery.")
    return {key: instances[key]}


def _validate_discovery_placement(placement: DiscoveryPlacement) -> None:
    _require_discovery(type(placement) is DiscoveryPlacement and type(placement.ui_mode) is DiscoveryUiMode
                       and type(placement.topology) is str
                       and _DISCOVERY_TOPOLOGY.fullmatch(placement.topology) is not None)


def _discovery_rules(
    policy: DiscoveryPolicy,
    context: DiscoveryContext,
    instances: dict[tuple[ProviderId, str], DiscoveryInstance],
) -> dict[tuple[ProviderId, str], RouteRule]:
    _require_discovery(type(context) is DiscoveryContext and type(context.config_seal) is ConfigSeal
                       and type(context.policy_head) is Control and _valid_discovery_digest(context.policy_store)
                       and _valid_discovery_digest(context.observation))
    placement = context.placement
    _validate_discovery_placement(placement)
    rule_placement = f"sandbox/{placement.ui_mode.value}/{placement.topology}"
    _require_discovery(type(policy) is DiscoveryPolicy and type(policy.head) is Control
                       and _valid_discovery_digest(policy.store) and policy.store == context.policy_store
                       and policy.head == context.policy_head and policy.state is DiscoveryPolicyState.TERMINAL
                       and type(policy.rules) is tuple and len(policy.rules) <= MAX_PROVIDER_SLOTS)
    try:
        payload_digest = digest(encode_rules(policy.rules))
    except PolicyError:
        raise ProviderIntegrityError("invalid_discovery_evidence", "Ordinary provider discovery policy is invalid.") from None
    _require_discovery(payload_digest == policy.head.payload_digest and policy.head.no_grants == (not policy.rules))
    ordinary = {
        (rule.kind, rule.label): rule for rule in policy.rules
        if rule.set_name is None and rule.declaration_digest is None and rule.placement == rule_placement
    }
    for key, rule in ordinary.items():
        instance = instances.get(key)
        _require_discovery(instance is not None and instance.enabled and instance.auth_mode == "subscription"
                           and rule.config == context.config_seal)
    return ordinary


def _validate_discovery_models(models: tuple[str, ...] | frozenset[str], container: type) -> None:
    _require_discovery(type(models) is container and len(models) <= _MAX_DISCOVERY_MODELS
                       and all(is_valid_model_slug(model) for model in models)
                       and len(set(models)) == len(models))


def _validate_discovery_observation(observed: DiscoveryObservation) -> None:
    registration, billing, exposure = observed.registration, observed.billing, observed.exposure
    _require_discovery(type(registration) is Registration and type(registration.credential) is CredentialIdentity
                       and type(registration.auth_mode) is str and registration.auth_mode == "subscription"
                       and type(billing) is Billing and type(exposure) is ExposureObservation
                       and type(exposure.limits) is ExposureLimits and type(exposure.held) is bool)
    _require_discovery(type(registration.billing_scope) is str and registration.billing_scope == billing.scope
                       and type(registration.exposure_scope) is str and registration.exposure_scope == exposure.limits.scope)
    _validate_discovery_models(registration.qualified_models, frozenset)
    _validate_discovery_models(observed.inventory, tuple)
    for remaining, limit in (
        (exposure.requests_remaining, exposure.limits.requests),
        (exposure.concurrency_remaining, exposure.limits.concurrency),
        (exposure.usage_remaining, exposure.limits.usage),
    ):
        _require_discovery(number(remaining, 0) and remaining <= limit)


def _discovery_observations(
    observations: tuple[DiscoveryObservation, ...],
    instances: dict[tuple[ProviderId, str], DiscoveryInstance],
    context: DiscoveryContext,
) -> dict[tuple[ProviderId, str], DiscoveryObservation]:
    _require_discovery(type(observations) is tuple and len(observations) == len(instances))
    by_scope = {}
    billing = {}
    exposure = {}
    for item in observations:
        _require_discovery(type(item) is DiscoveryObservation and type(item.context) is DiscoveryContext
                           and item.context == context and _discovery_scope_valid(item.kind, item.label)
                           and type(item.readiness) is DiscoveryReadiness and item.readiness is not DiscoveryReadiness.UNCERTAIN)
        key = (item.kind, item.label)
        _require_discovery(key in instances and key not in by_scope)
        by_scope[key] = item
        if item.readiness is DiscoveryReadiness.QUALIFIED:
            _validate_discovery_observation(item)
            scope = item.exposure.limits.scope
            _require_discovery(billing.setdefault(item.billing.scope, item.billing) == item.billing
                               and exposure.setdefault(scope, item.exposure) == item.exposure)
        else:
            _require_discovery(item.registration is None and item.billing is None and item.exposure is None
                               and type(item.inventory) is tuple and not item.inventory)
    return by_scope


def _validate_discovery_rule(
    rule: RouteRule,
    observed: DiscoveryObservation,
) -> None:
    registration = observed.registration
    billing = observed.billing
    _require_discovery(registration.credential == rule.credential
                       and registration.billing_scope == rule.billing.scope
                       and registration.exposure_scope == rule.exposure.scope
                       and all(model in registration.qualified_models for model in rule.models)
                       and observed.exposure.limits == rule.exposure)
    _require_discovery(billing == rule.billing and rule.consent.permits(rule.billing, billing))
    if rule.kind == "google":
        _require_discovery(billing.credit is not None and billing.overage is not None and not billing.overage.charges)


def _discovery_exclusion(
    spec: DiscoveryInstance,
    observed: DiscoveryObservation,
    rule: RouteRule | None,
) -> DiscoveryExclusionReason | None:
    if not spec.enabled or spec.auth_mode != "subscription":
        _require_discovery(rule is None and observed.readiness is DiscoveryReadiness.UNQUALIFIED)
        return DiscoveryExclusionReason.DISABLED if not spec.enabled else DiscoveryExclusionReason.API_KEY
    if observed.readiness is DiscoveryReadiness.DISCONNECTED:
        _require_discovery(rule is None)
        return DiscoveryExclusionReason.DISCONNECTED
    if observed.readiness is DiscoveryReadiness.UNQUALIFIED:
        return DiscoveryExclusionReason.UNQUALIFIED
    if rule is None:
        return DiscoveryExclusionReason.UNAPPROVED
    return None


def _billing_display(terms: ChargeTerms | None) -> DiscoveryBilling:
    if terms is None:
        return DiscoveryBilling.UNKNOWN_RISK
    return DiscoveryBilling.KNOWN_CHARGE if terms.charges else DiscoveryBilling.NO_CHARGE


def _ordinary_discovery_rows(
    instances: dict[tuple[ProviderId, str], DiscoveryInstance],
    observations: dict[tuple[ProviderId, str], DiscoveryObservation],
    rules: dict[tuple[ProviderId, str], RouteRule],
) -> tuple[tuple[DiscoveryRow, ...], tuple[DiscoveryExclusion, ...]]:
    eligible = {}
    exclusions = []
    label_counts: Counter[str] = Counter()
    for key, spec in sorted(instances.items()):
        observed, rule = observations[key], rules.get(key)
        reason = _discovery_exclusion(spec, observed, rule)
        if reason is None:
            _validate_discovery_rule(rule, observed)
            exposure = observed.exposure
            if exposure.held:
                reason = DiscoveryExclusionReason.HELD
            elif not exposure.permits(rule.exposure, rule.exposure.delegated_units, rule.exposure.upstream_attempts):
                reason = DiscoveryExclusionReason.EXHAUSTED
            else:
                models = tuple(model for model in rule.models if model in observed.inventory)
                if models:
                    eligible[key] = (observed.billing, models)
                    label_counts[spec.label] += 1
                else:
                    reason = DiscoveryExclusionReason.INVENTORY_EMPTY
        if reason is not None:
            exclusions.append(DiscoveryExclusion(*key, reason))

    return _render_discovery_rows(eligible, label_counts), tuple(exclusions)


def _render_discovery_rows(
    eligible: dict[tuple[ProviderId, str], tuple[Billing, tuple[str, ...]]],
    label_counts: Counter[str],
) -> tuple[DiscoveryRow, ...]:
    slug_kinds: dict[str, set[ProviderId]] = {}
    for (kind, _label), (_billing, models) in eligible.items():
        for model in models:
            slug_kinds.setdefault(model, set()).add(kind)

    rows = []
    for (kind, label), (billing, models) in eligible.items():
        for model in models:
            qualify_label = label_counts[label] > 1 or len(slug_kinds[model]) > 1
            display_scope = f"{kind}/{label}" if qualify_label else label
            rows.append(DiscoveryRow(
                DiscoveryTarget(kind, label, model), scoped_provider_id(kind, label),
                f"{model} - {display_scope}", _billing_display(billing.credit), _billing_display(billing.overage),
            ))
    rows.sort(key=lambda row: (row.target.model.casefold(), row.target.model, row.display_label, row.scoped_provider_id))
    return tuple(rows)


def _discovery_suggestion(
    rows: tuple[DiscoveryRow, ...],
    configured_default: DiscoveryTarget | None,
    saved_row: DiscoveryTarget | None,
) -> tuple[DiscoveryTarget | None, DiscoverySuggestionStatus]:
    sources = tuple(target for target in (configured_default, saved_row) if target is not None)
    if not sources:
        return None, DiscoverySuggestionStatus.ABSENT
    if any(target.model is None for target in sources):
        return None, DiscoverySuggestionStatus.INCOMPLETE
    retained = {row.target for row in rows}
    if any(target not in retained for target in sources):
        return None, DiscoverySuggestionStatus.UNAVAILABLE
    if len(set(sources)) > 1:
        return None, DiscoverySuggestionStatus.CONFLICT
    return sources[0], DiscoverySuggestionStatus.SELECTED


def _validated_discovery_inputs(
    config: DiscoveryConfig,
    context: DiscoveryContext,
    policy: DiscoveryPolicy,
) -> tuple[
    dict[tuple[ProviderId, str], DiscoveryInstance],
    dict[ProviderId, str],
    dict[tuple[ProviderId, str], RouteRule],
]:
    _require_discovery(type(context) is DiscoveryContext)
    instances = _discovery_instances(config, context)
    defaults = _discovery_defaults(config.provider_defaults, instances)
    rules = _discovery_rules(policy, context, instances)
    return instances, defaults, rules


def resolve_ordinary_observation_targets(
    *,
    config: DiscoveryConfig,
    context: DiscoveryContext,
    policy: DiscoveryPolicy,
    provider_filter: str = "",
    selection: PersistedSelection | None = None,
) -> tuple[DiscoveryTarget, ...]:
    """Return model-free scopes to observe for this evaluation in configured order.

    Each scope identifies required evidence only. Eligibility is evaluated by
    the projector using the same inputs and the corresponding observations.
    """
    plan = _resolve_ordinary_observation_plan(
        config=config, context=context, policy=policy, provider_filter=provider_filter, selection=selection,
    )
    return tuple(target for target, _ in plan)


def _resolve_ordinary_observation_plan(
    *,
    config: DiscoveryConfig,
    context: DiscoveryContext,
    policy: DiscoveryPolicy,
    provider_filter: str = "",
    selection: PersistedSelection | None = None,
) -> tuple[tuple[DiscoveryTarget, RouteRule | None], ...]:
    instances, defaults, rules = _validated_discovery_inputs(config, context, policy)
    narrowed = _narrow_discovery(instances, defaults, provider_filter, selection)
    return tuple((DiscoveryTarget(*key), rules.get(key)) for key in narrowed)


def project_ordinary_discovery(
    *,
    config: DiscoveryConfig,
    context: DiscoveryContext,
    policy: DiscoveryPolicy,
    observations: tuple[DiscoveryObservation, ...],
    provider_filter: str = "",
    selection: PersistedSelection | None = None,
    saved_row: DiscoveryTarget | None = None,
) -> DiscoveryCatalog:
    """Project an inert catalog from coherent synthetic evidence, with no I/O or dispatch authority."""
    instances, defaults, rules = _validated_discovery_inputs(config, context, policy)
    _validate_discovery_target(saved_row)
    narrowed = _narrow_discovery(instances, defaults, provider_filter, selection)
    by_scope = _discovery_observations(observations, narrowed, context)
    rows, exclusions = _ordinary_discovery_rows(narrowed, by_scope, rules)
    if not rows:
        if provider_filter:
            raise LaunchRefusedError("discovery_target_unavailable", "The narrowed provider is unavailable for ordinary discovery.")
        raise LaunchRefusedError("no_discovery_rows", "No qualified subscription models are available for ordinary discovery.")
    suggestion, status = _discovery_suggestion(rows, config.configured_default, saved_row)
    return DiscoveryCatalog(rows, exclusions, suggestion, status)
