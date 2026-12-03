"""Bounded, canonical records and observation contracts for standing policy v2."""

from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import re
from typing import Protocol

from .config import MAX_PROFILE_SET_MODELS_PER_MEMBER
from .contracts import MAX_PROVIDER_SLOTS, PROVIDERS, ProviderIntegrityError, is_valid_instance_label, is_valid_model_slug
from .standing_approval import _DIGEST, _LINEAGE


MAX_POLICY_BYTES = 128 * 1024
_MAX_NUMBER = (1 << 63) - 1
_TOKEN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}")


class PolicyError(ProviderIntegrityError):
    """Policy errors confer no outcome. Reconcile exact protected state after a failure."""


def require(condition: bool, code: str) -> None:
    if not condition:
        raise PolicyError(code)


def number(value: object, minimum: int = 1) -> bool:
    if type(value) is not int:
        return False
    return minimum <= int(value) <= _MAX_NUMBER


def _matches(pattern: re.Pattern[str], value: object) -> bool:
    return type(value) is str and pattern.fullmatch(value) is not None


def valid_scope(value: object) -> bool:
    return _matches(_LINEAGE, value)


def digest(data: bytes) -> str:
    return sha256(data).hexdigest()


def canonical(record: object) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"


@dataclass(frozen=True)
class Control:
    revision: int
    payload_digest: str
    no_grants: bool

    def __post_init__(self) -> None:
        require(number(self.revision, 0) and _matches(_DIGEST, self.payload_digest)
                and type(self.no_grants) is bool, "policy_invalid_control")

    def encode(self) -> bytes:
        return canonical({"version": 2, **asdict(self)})


@dataclass(frozen=True)
class ConfigSeal:
    epoch: int
    digest: str
    ancestry: str

    def __post_init__(self) -> None:
        require(number(self.epoch) and _matches(_DIGEST, self.digest) and _matches(_DIGEST, self.ancestry),
                "policy_invalid_config_seal")


@dataclass(frozen=True)
class CredentialIdentity:
    instance_id: str
    account_id: str
    lineage_id: str
    generation: int

    def __post_init__(self) -> None:
        require(all(_matches(_LINEAGE, value) for value in (self.instance_id, self.account_id, self.lineage_id))
                and number(self.generation), "policy_invalid_credential_identity")


@dataclass(frozen=True)
class ChargeTerms:
    terms_id: str
    charges: bool

    def __post_init__(self) -> None:
        require(_matches(_LINEAGE, self.terms_id) and type(self.charges) is bool, "policy_invalid_terms")


@dataclass(frozen=True)
class Billing:
    scope: str
    epoch: int
    credit: ChargeTerms | None
    overage: ChargeTerms | None

    def __post_init__(self) -> None:
        require(valid_scope(self.scope) and number(self.epoch)
                and all(term is None or type(term) is ChargeTerms for term in (self.credit, self.overage)),
                "policy_invalid_billing")


@dataclass(frozen=True)
class BillingConsent:
    known_credit: bool
    known_overage: bool
    unknown_credit: bool
    unknown_overage: bool

    def __post_init__(self) -> None:
        require(all(type(value) is bool for value in asdict(self).values()), "policy_invalid_billing_consent")

    def permits(self, approved: Billing, current: Billing) -> bool:
        return (
            _permits_terms(approved.credit, current.credit, self.known_credit, self.unknown_credit)
            and _permits_terms(approved.overage, current.overage, self.known_overage, self.unknown_overage)
        )


def _permits_terms(approved: ChargeTerms | None, current: ChargeTerms | None, known: bool, unknown: bool) -> bool:
    if current is None:
        return unknown
    return current == approved and (not current.charges or known)


@dataclass(frozen=True)
class ExposureLimits:
    """Local bounds, including native attempt multiplication, imply no upstream monetary cap."""

    scope: str
    units: str
    window: str
    requests: int
    concurrency: int
    usage: int
    delegated_units: int
    upstream_attempts: int

    def __post_init__(self) -> None:
        require(valid_scope(self.scope) and _matches(_TOKEN, self.units) and _matches(_TOKEN, self.window)
                and all(number(value) for value in (self.requests, self.concurrency, self.usage,
                                                     self.delegated_units, self.upstream_attempts))
                and self.upstream_attempts <= self.requests
                and self.delegated_units <= self.usage,
                "policy_invalid_exposure_limits")


@dataclass(frozen=True)
class RouteRule:
    config: ConfigSeal
    kind: str
    label: str
    credential: CredentialIdentity
    auth_mode: str
    placement: str
    models: tuple[str, ...]
    set_name: str | None
    declaration_digest: str | None
    billing: Billing
    consent: BillingConsent
    exposure: ExposureLimits

    def __post_init__(self) -> None:
        require(type(self.kind) is str and self.kind in PROVIDERS and is_valid_instance_label(self.label)
                and self.auth_mode == "subscription" and _matches(_TOKEN, self.placement)
                and type(self.models) is tuple and 1 <= len(self.models) <= MAX_PROFILE_SET_MODELS_PER_MEMBER
                and all(is_valid_model_slug(model) for model in self.models)
                and self.models == tuple(sorted(set(self.models))), "policy_invalid_route")
        require((self.set_name is None and self.declaration_digest is None)
                or (is_valid_instance_label(self.set_name) and _matches(_DIGEST, self.declaration_digest)),
                "policy_invalid_set_binding")
        require(type(self.config) is ConfigSeal and type(self.credential) is CredentialIdentity
                and type(self.billing) is Billing and type(self.consent) is BillingConsent
                and type(self.exposure) is ExposureLimits, "policy_invalid_rule")

    @property
    def key(self) -> str:
        # Kind, registration label, placement and named context select a rule.
        # Mutable authority (e.g. credential generation) is part of the rule.
        return digest(canonical([self.kind, self.label, self.placement, self.set_name]))


def encode_rules(rules: tuple[RouteRule, ...]) -> bytes:
    require(len(rules) <= MAX_PROVIDER_SLOTS and all(type(rule) is RouteRule for rule in rules),
            "policy_invalid_bundle")
    keys = tuple(rule.key for rule in rules)
    require(keys == tuple(sorted(set(keys))), "policy_invalid_bundle")
    encoded = canonical({"version": 2, "rules": [asdict(rule) for rule in rules]})
    require(len(encoded) <= MAX_POLICY_BYTES, "policy_invalid_bundle")
    return encoded


def _decode_billing(value: dict) -> Billing:
    return Billing(value["scope"], value["epoch"],
                   None if value["credit"] is None else ChargeTerms(**value["credit"]),
                   None if value["overage"] is None else ChargeTerms(**value["overage"]))


def _decode_rule(value: dict) -> RouteRule:
    return RouteRule(**{
        **value,
        "config": ConfigSeal(**value["config"]),
        "credential": CredentialIdentity(**value["credential"]),
        "models": tuple(value["models"]),
        "billing": _decode_billing(value["billing"]),
        "consent": BillingConsent(**value["consent"]),
        "exposure": ExposureLimits(**value["exposure"]),
    })


def decode_rules(raw: bytes) -> tuple[RouteRule, ...]:
    try:
        records = json.loads(raw)["rules"]
        require(type(records) is list and len(records) <= MAX_PROVIDER_SLOTS, "policy_corrupt_payload")
        rules = tuple(_decode_rule(record) for record in records)
        require(raw == encode_rules(rules), "policy_corrupt_payload")
        return rules
    except (KeyError, TypeError, ValueError, RecursionError):
        raise PolicyError("policy_corrupt_payload") from None


@dataclass(frozen=True)
class ConfigEvidence:
    digest: str
    ancestry: str


@dataclass(frozen=True)
class ConfigObservation:
    """A verified epoch, with absent evidence only for persistently stale config."""

    epoch: int
    evidence: ConfigEvidence | None

    def __post_init__(self) -> None:
        require(number(self.epoch) and (self.evidence is None or type(self.evidence) is ConfigEvidence),
                "policy_invalid_config_observation")

    def matches(self, seal: ConfigSeal) -> bool:
        return self.epoch == seal.epoch and self.evidence == ConfigEvidence(seal.digest, seal.ancestry)


class ConfigFence(Protocol):
    def observe(self, read: Callable[[], ConfigEvidence | None]) -> ConfigObservation:
        """Verify durable blocking intent before reading. Retain the fence through use."""
        ...


@dataclass(frozen=True)
class Registration:
    credential: CredentialIdentity
    auth_mode: str
    qualified_models: frozenset[str]
    billing_scope: str
    exposure_scope: str


@dataclass(frozen=True)
class ExposureObservation:
    limits: ExposureLimits
    held: bool
    requests_remaining: int
    concurrency_remaining: int
    usage_remaining: int

    def permits(self, limits: ExposureLimits, units: int, attempts: int) -> bool:
        return (self.limits == limits and self.held is False
                and number(self.requests_remaining, 0) and number(self.concurrency_remaining, 0)
                and number(self.usage_remaining, 0) and self.requests_remaining >= attempts
                and 1 <= self.concurrency_remaining <= limits.concurrency
                and units <= self.usage_remaining <= limits.usage and self.requests_remaining <= limits.requests)


class RouteFence(Protocol):
    def registration(self, kind: str, label: str, placement: str) -> Registration | None:
        """Supply an independently qualified active lineage with no reused IDs or retired generation."""
        ...

    def billing(self, scope: str) -> Billing:
        """Supply a verified monotonic epoch after any required durable observation begin."""
        ...

    def exposure(self, scope: str) -> ExposureObservation | None:
        """Observe the canonical ledger, including shared and unresolved holds."""
        ...


class Observations(Protocol):
    def config(self) -> AbstractContextManager[ConfigFence]: ...

    def routes(self, rules: tuple[RouteRule, ...]) -> AbstractContextManager[RouteFence]:
        """Acquire qualified local observation fences for the complete requested bundle."""
        ...
