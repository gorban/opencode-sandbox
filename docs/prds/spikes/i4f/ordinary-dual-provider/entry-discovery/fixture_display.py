"""Closed, bounded fixture IPC for the private catalog and configuration."""

import json

from fixture_case import FixtureRefused
from oc_providers.catalog import (
    DiscoveryBilling, DiscoveryCatalog, DiscoveryExclusion, DiscoveryExclusionReason,
    DiscoveryRow, DiscoverySuggestionStatus, DiscoveryTarget,
)
from oc_providers.ordinary_discovery_config import StockDiscoveryConfig, _encode_config


MAX_RESULT = 1024 * 1024


def _target_fields(target):
    return (target.kind, target.label, target.model)


def encode_display(result):
    if type(result) is not StockDiscoveryConfig or _encode_config(result.catalog) != result.config_bytes:
        raise FixtureRefused()
    catalog = result.catalog
    raw = json.dumps(
        (
            result.config_bytes.decode("ascii"),
            tuple((*_target_fields(row.target), row.scoped_provider_id, row.display_label,
                   row.credit.value, row.overage.value) for row in catalog.rows),
            tuple((item.kind, item.label, item.reason.value) for item in catalog.exclusions),
            None if catalog.suggestion is None else _target_fields(catalog.suggestion),
            catalog.suggestion_status.value,
        ),
        ensure_ascii=True, separators=(",", ":"),
    ).encode("ascii")
    if len(raw) > MAX_RESULT:
        raise FixtureRefused()
    return raw


def _row(fields):
    kind, label, model, provider, display, credit, overage = fields
    return DiscoveryRow(
        DiscoveryTarget(kind, label, model), provider, display, DiscoveryBilling(credit), DiscoveryBilling(overage),
    )


def decode_display(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_RESULT or not raw.isascii():
        raise FixtureRefused()
    try:
        config, rows, exclusions, suggestion, status = json.loads(raw)
        catalog = DiscoveryCatalog(
            tuple(_row(item) for item in rows),
            tuple(DiscoveryExclusion(kind, label, DiscoveryExclusionReason(reason))
                  for kind, label, reason in exclusions),
            None if suggestion is None else DiscoveryTarget(*suggestion),
            DiscoverySuggestionStatus(status),
        )
        result = StockDiscoveryConfig(config.encode("ascii"), catalog)
        if encode_display(result) != raw:
            raise FixtureRefused()
    except Exception:
        raise FixtureRefused() from None
    return result
