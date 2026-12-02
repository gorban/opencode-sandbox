"""Project a protected discovery read to inert, keyless stock configuration."""

from collections.abc import Collection
from dataclasses import dataclass
import json
import math
from threading import Event
import time

from .catalog import (
    DiscoveryBilling,
    DiscoveryCatalog,
    DiscoveryExclusion,
    DiscoveryExclusionReason,
    DiscoveryPlacement,
    DiscoveryRow,
    DiscoverySuggestionStatus,
    DiscoveryTarget,
    LaunchRefusedError,
    _discovery_scope_valid,
)
from .config import MAX_PROFILE_SET_MODELS_PER_MEMBER
from .contracts import MAX_PROVIDER_SLOTS, is_valid_model_slug, scoped_provider_id
from .ordinary_discovery_reader import OrdinaryDiscoveryReader

_MAX_BYTES = 512 * 1024
_MAX_ROWS = MAX_PROVIDER_SLOTS * MAX_PROFILE_SET_MODELS_PER_MEMBER
_MAX_EXCLUSIONS = 64
_INERT_URL = "http://127.0.0.1:8421/v1"
_COMPATIBLE_PACKAGE = "@opencode/ai/providers/openai-compatible"
_BACKGROUND_AGENTS = ("build", "plan", "general", "explore", "title", "summary", "compaction")
_DENIED_ACTIONS = ("provider.use", "integration.connect", "mcp.use", "skill.use", "websearch.use")


@dataclass(frozen=True)
class StockDiscoveryConfig:
    """Keyless display input. The host owner separately verifies stock custody and egress."""

    config_bytes: bytes
    catalog: DiscoveryCatalog


def _check_window(deadline: float, cancelled: Event | None) -> None:
    if cancelled is not None and cancelled.is_set():
        raise LaunchRefusedError("stock_discovery_cancelled", "Stock discovery was cancelled.")
    if time.monotonic() >= deadline:
        raise LaunchRefusedError("stock_discovery_expired", "Stock discovery timed out.")


def _require_catalog(condition: bool) -> None:
    if not condition:
        raise LaunchRefusedError("invalid_stock_discovery_catalog", "Stock discovery configuration could not be built.")


def _valid_model_target(target: object) -> bool:
    return (
        type(target) is DiscoveryTarget
        and _discovery_scope_valid(target.kind, target.label)
        and is_valid_model_slug(target.model)
    )


def _check_row(row: DiscoveryRow) -> None:
    _require_catalog(type(row) is DiscoveryRow and _valid_model_target(row.target))
    target = row.target
    _require_catalog(
        type(row.scoped_provider_id) is str
        and row.scoped_provider_id == scoped_provider_id(target.kind, target.label)
        and type(row.display_label) is str
        and row.display_label in (
            f"{target.model} - {target.label}",
            f"{target.model} - {target.kind}/{target.label}",
        )
        and type(row.credit) is DiscoveryBilling
        and type(row.overage) is DiscoveryBilling
    )


def _group_rows(rows: tuple[DiscoveryRow, ...]) -> tuple[dict, set[DiscoveryTarget]]:
    providers = {}
    labels = set()
    targets = set()
    for row in rows:
        _check_row(row)
        target = row.target
        scope = row.scoped_provider_id
        _require_catalog(row.display_label not in labels and target not in targets)
        if scope not in providers:
            _require_catalog(len(providers) < MAX_PROVIDER_SLOTS)
            providers[scope] = {
                "name": f"{target.kind}/{target.label}",
                "package": _COMPATIBLE_PACKAGE,
                "settings": {"baseURL": _INERT_URL},
                "models": {},
            }
        models = providers[scope]["models"]
        _require_catalog(len(models) < MAX_PROFILE_SET_MODELS_PER_MEMBER)
        models[target.model] = {
            "name": row.display_label,
            "capabilities": {"tools": False, "input": ["text"], "output": ["text"]},
            "limit": {"context": 65536, "output": 2048},
        }
        labels.add(row.display_label)
        targets.add(target)
    return providers, targets


def _check_exclusions(exclusions: tuple[DiscoveryExclusion, ...], scopes: Collection[str]) -> None:
    seen = set()
    for exclusion in exclusions:
        _require_catalog(
            type(exclusion) is DiscoveryExclusion
            and _discovery_scope_valid(exclusion.kind, exclusion.label)
            and type(exclusion.reason) is DiscoveryExclusionReason
        )
        scope = scoped_provider_id(exclusion.kind, exclusion.label)
        _require_catalog(scope not in seen and scope not in scopes)
        seen.add(scope)
    _require_catalog(len(scopes) + len(seen) <= _MAX_EXCLUSIONS)


def _suggested_model(catalog: DiscoveryCatalog, targets: set[DiscoveryTarget]) -> str | None:
    suggestion = catalog.suggestion
    if catalog.suggestion_status is DiscoverySuggestionStatus.SELECTED:
        _require_catalog(_valid_model_target(suggestion) and suggestion in targets)
        return f"{scoped_provider_id(suggestion.kind, suggestion.label)}/{suggestion.model}"
    _require_catalog(suggestion is None)
    return None


def _encode_config(catalog: DiscoveryCatalog) -> bytes:
    _require_catalog(
        type(catalog) is DiscoveryCatalog
        and type(catalog.rows) is tuple
        and 1 <= len(catalog.rows) <= _MAX_ROWS
        and type(catalog.exclusions) is tuple
        and len(catalog.exclusions) <= _MAX_EXCLUSIONS
        and type(catalog.suggestion_status) is DiscoverySuggestionStatus
    )
    providers, targets = _group_rows(catalog.rows)
    _check_exclusions(catalog.exclusions, providers.keys())
    model = _suggested_model(catalog, targets)

    deny = [{"action": "*", "resource": "*", "effect": "deny"}]
    policies = [{"action": action, "resource": "*", "effect": "deny"} for action in _DENIED_ACTIONS]
    policies.extend({"action": "provider.use", "resource": scope, "effect": "allow"} for scope in sorted(providers))
    config = {
        "update": "disable",
        "share": "disabled",
        "snapshots": False,
        "defaultAgent": "discovery",
        "permissions": deny,
        "plugins": ["-opencode.tool.*"],
        "agents": {
            "discovery": {"mode": "primary", "permissions": deny},
            **{agent: {"disabled": True} for agent in _BACKGROUND_AGENTS},
        },
        "policies": policies,
        "providers": providers,
    }
    if model is not None:
        config["model"] = model
    encoded = json.dumps(config, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
    raw = (encoded + "\n").encode("ascii")
    _require_catalog(len(raw) <= _MAX_BYTES)
    return raw


def build_stock_discovery_config(
    reader: OrdinaryDiscoveryReader,
    *,
    placement: DiscoveryPlacement,
    deadline: float,
    provider_filter: str = "",
    saved_row: DiscoveryTarget | None = None,
    cancelled: Event | None = None,
) -> StockDiscoveryConfig:
    """Use one protected read to build in-memory display input.

    The owner supplies a request-local cancellation event and only sets it.
    """
    if not (
        type(reader) is OrdinaryDiscoveryReader
        and type(placement) is DiscoveryPlacement
        and type(deadline) is float
        and math.isfinite(deadline)
        and type(provider_filter) is str
        and (saved_row is None or type(saved_row) is DiscoveryTarget)
        and (cancelled is None or type(cancelled) is Event)
    ):
        raise LaunchRefusedError("invalid_stock_discovery_request", "Stock discovery request is invalid.")
    _check_window(deadline, cancelled)
    catalog = reader.read(placement=placement, deadline=deadline, provider_filter=provider_filter, saved_row=saved_row)
    _check_window(deadline, cancelled)
    raw = _encode_config(catalog)
    _check_window(deadline, cancelled)
    return StockDiscoveryConfig(raw, catalog)
