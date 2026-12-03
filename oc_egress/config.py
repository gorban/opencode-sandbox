"""Immutable configuration and host-view snapshot types for oc_egress."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import math
import re
from typing import Any

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

DEFAULT_REGISTRIES_PORTS: frozenset[int] = frozenset({443})
MAX_SNAPSHOT_AGE_S: float = 10.0
HEARTBEAT_INTERVAL_S: float = 3.0
CONTROL_RPC_TIMEOUT_S: float = 2.0

VALID_MODES: frozenset[str] = frozenset({"none", "registries-only"})
VALID_TIERS: frozenset[str] = frozenset({"dashboard", "managed", "interactive"})
VALID_CACHE_MODES: frozenset[str] = frozenset({"disabled"})
VALID_RFC6052_PREFIX_LENS: frozenset[int] = frozenset({32, 40, 48, 56, 64, 96})

_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_V4_HALF_BOUNDARY = 1 << 31
_V6_HALF_BOUNDARY = 0x2800 << 112
_ERR_INVALID_PORT = "port must be an integer in 1..65535"


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _validate_port(port: int) -> int:
    if not _is_strict_int(port) or not (1 <= port <= 65535):
        raise ValueError(_ERR_INVALID_PORT)
    return port


def _validate_ports(ports: frozenset[int]) -> frozenset[int]:
    if not isinstance(ports, frozenset) or not ports:
        raise ValueError("ports must be a non-empty frozenset")
    for port in ports:
        _validate_port(port)
    return ports


def _is_ip_literal(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def normalize_hostname(raw: str) -> str | None:
    """Return a canonical lowercase DNS hostname, or None if invalid or an IP literal."""
    if not isinstance(raw, str) or not raw or len(raw) > 253:
        return None
    candidate = raw.lower()
    if candidate.endswith(".") or _is_ip_literal(candidate):
        return None
    labels = candidate.split(".")
    if any(not _DNS_LABEL_RE.match(label) for label in labels):
        return None
    if labels[-1].isdigit():
        return None
    return candidate


@dataclass(frozen=True)
class PolicyVerdict:
    """Outcome of classifying a candidate destination address."""

    allow: bool
    hard_fail: bool
    reason: str


@dataclass(frozen=True)
class IntranetPermit:
    """Time-bounded operator permit for an explicit intranet hostname and CIDR range."""

    hostname: str
    cidrs: tuple[IPNetwork, ...]
    ports: frozenset[int]
    expires_at: float

    def __post_init__(self) -> None:
        normalized = normalize_hostname(self.hostname)
        if normalized is None or normalized != self.hostname:
            raise ValueError("permit hostname must be a canonical lowercase DNS name")
        if not isinstance(self.cidrs, tuple) or not self.cidrs:
            raise ValueError("permit cidrs must be a non-empty tuple")
        for cidr in self.cidrs:
            if not isinstance(cidr, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                raise ValueError("permit cidr must be an IPv4Network or IPv6Network")
        _validate_ports(self.ports)
        if not _is_finite_number(self.expires_at):
            raise ValueError("expires_at must be a finite timestamp")

    def matches(self, hostname: str, ip: IPAddress, port: int, now: float) -> bool:
        """Return True iff permit is unexpired and matches hostname, port, and IP CIDR."""
        if now >= self.expires_at:
            return False
        if self.hostname != hostname or port not in self.ports:
            return False
        return any(ip.version == net.version and ip in net for net in self.cidrs)


@dataclass(frozen=True)
class StepAllowlist:
    """Per-step exact hostname and port allowlist for registries-only egress."""

    step_name: str
    hosts: frozenset[str]
    ports: frozenset[int] = DEFAULT_REGISTRIES_PORTS

    def __post_init__(self) -> None:
        if not isinstance(self.step_name, str) or not self.step_name.strip():
            raise ValueError("step_name must be a non-empty string")
        if not isinstance(self.hosts, frozenset) or not self.hosts:
            raise ValueError("hosts must be a non-empty frozenset")
        for host in self.hosts:
            normalized = normalize_hostname(host)
            if normalized is None or normalized != host:
                raise ValueError(f"invalid allowlist hostname: {host!r}")
        _validate_ports(self.ports)

    def allows(self, host: str, port: int) -> bool:
        """Return True iff exact canonical host and port are allowlisted."""
        return host in self.hosts and port in self.ports


@dataclass(frozen=True)
class RelayLimits:
    """Hard resource and timing limits enforced by the confined L7 relay."""

    max_concurrent_conns: int = 64
    max_request_line: int = 4096
    max_header_bytes: int = 16384
    max_header_count: int = 64
    head_timeout_s: float = 5.0
    upstream_timeout_s: float = 5.0
    idle_timeout_s: float = 60.0
    max_bytes_per_conn: int = 512 * 1024 * 1024
    refusal_floor_s: float = 0.025
    max_dns_answers: int = 32
    max_connect_attempts: int = 3
    max_client_hello_bytes: int = 16384

    def __post_init__(self) -> None:
        int_fields = (
            self.max_concurrent_conns,
            self.max_request_line,
            self.max_header_bytes,
            self.max_header_count,
            self.max_bytes_per_conn,
            self.max_dns_answers,
            self.max_connect_attempts,
            self.max_client_hello_bytes,
        )
        if any(not _is_strict_int(val) or val <= 0 for val in int_fields):
            raise ValueError("integer relay limits must be positive integers")
        float_fields = (self.head_timeout_s, self.upstream_timeout_s, self.idle_timeout_s)
        if any(not _is_finite_number(val) or val <= 0 for val in float_fields):
            raise ValueError("timeout limits must be positive finite numbers")
        if not _is_finite_number(self.refusal_floor_s) or self.refusal_floor_s < 0:
            raise ValueError("refusal_floor_s must be a non-negative finite number")


@dataclass(frozen=True)
class EgressPolicy:
    """Immutable host-compiled Slice 1 egress policy."""

    mode: str
    tier: str = "dashboard"
    allowlist: StepAllowlist | None = None
    intranet_permits: tuple[IntranetPermit, ...] = ()
    operator_deny_cidrs: tuple[IPNetwork, ...] = ()
    allow_http_get_upgrade: bool = False
    cache_mode: str = "disabled"
    max_snapshot_age_s: float = MAX_SNAPSHOT_AGE_S

    def __post_init__(self) -> None:
        if self.tier not in VALID_TIERS:
            raise ValueError(f"unsupported tier: {self.tier!r}")
        if self.mode not in VALID_MODES:
            raise ValueError(f"unsupported Slice 1 egress mode: {self.mode!r}")
        if self.cache_mode not in VALID_CACHE_MODES:
            raise ValueError(f"Slice 1 requires cache_mode='disabled', got {self.cache_mode!r}")
        if not isinstance(self.allow_http_get_upgrade, bool):
            raise ValueError("allow_http_get_upgrade must be a bool")
        if not _is_finite_number(self.max_snapshot_age_s) or self.max_snapshot_age_s <= 0:
            raise ValueError("max_snapshot_age_s must be positive")
        self._validate_mode_and_lists()

    def _validate_mode_and_lists(self) -> None:
        if self.mode == "none":
            if self.allowlist is not None or self.intranet_permits:
                raise ValueError("mode='none' cannot carry an allowlist or intranet permits")
        elif self.allowlist is None:
            raise ValueError("mode='registries-only' requires a StepAllowlist")
        for permit in self.intranet_permits:
            if not isinstance(permit, IntranetPermit):
                raise ValueError("intranet_permits must contain IntranetPermit instances")
        for cidr in self.operator_deny_cidrs:
            if not isinstance(cidr, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                raise ValueError("operator_deny_cidrs must contain IP network instances")

    def is_allowed_host_port(self, host: str, port: int) -> bool:
        """Return True iff host and port are permitted by Slice 1 allowlist."""
        if self.mode != "registries-only" or self.allowlist is None:
            return False
        return self.allowlist.allows(host, port)

    def matches_intranet_permit(self, hostname: str, ip: IPAddress, port: int, now: float) -> bool:
        """Return True iff an unexpired operator intranet permit covers this target."""
        return any(permit.matches(hostname, ip, port, now) for permit in self.intranet_permits)


_F_FAMILY = "family"
_F_RTYPE = "rtype"
_F_SCOPE = "scope"
_F_DST_LEN = "dst_len"
_F_TABLE = "table"
_F_GATEWAY = "gateway"
_F_OIF = "oif"
_F_ERROR = "error"
_ROUTE_KEYS: frozenset[str] = frozenset({
    _F_FAMILY,
    _F_RTYPE,
    _F_SCOPE,
    _F_DST_LEN,
    _F_TABLE,
    _F_GATEWAY,
    _F_OIF,
    _F_ERROR,
})

_F_CAPTURED_AT = "captured_at"
_F_HOST_IPS = "host_ips"
_F_PREFIXES = "host_and_onlink_prefixes"
_F_IPV6_NAT64 = "ipv6_only_nat64"
_F_PREF64S = "network_specific_pref64s"
_F_REF_V4_LOW = "ref_v4_low"
_F_REF_V4_HIGH = "ref_v4_high"
_F_REF_V6_LOW = "ref_v6_low"
_F_REF_V6_HIGH = "ref_v6_high"
_SNAPSHOT_KEYS: frozenset[str] = frozenset({
    _F_CAPTURED_AT,
    _F_HOST_IPS,
    _F_PREFIXES,
    _F_IPV6_NAT64,
    _F_PREF64S,
    _F_REF_V4_LOW,
    _F_REF_V4_HIGH,
    _F_REF_V6_LOW,
    _F_REF_V6_HIGH,
})


@dataclass(frozen=True)
class RouteLookupResult:
    """Kernel FIB route lookup result (RTM_GETROUTE with RTM_F_FIB_MATCH)."""

    family: int
    rtype: str
    scope: int
    dst_len: int
    table: int
    gateway: str | None
    oif: int | None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a strict closed-key JSON dictionary."""
        return {
            _F_FAMILY: self.family,
            _F_RTYPE: self.rtype,
            _F_SCOPE: self.scope,
            _F_DST_LEN: self.dst_len,
            _F_TABLE: self.table,
            _F_GATEWAY: self.gateway,
            _F_OIF: self.oif,
            _F_ERROR: self.error,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RouteLookupResult:
        """Deserialize from a closed-key JSON dictionary with strict type checks."""
        if not isinstance(data, dict) or set(data.keys()) != _ROUTE_KEYS:
            raise ValueError("invalid RouteLookupResult payload keys")
        family = data[_F_FAMILY]
        rtype = data[_F_RTYPE]
        scope = data[_F_SCOPE]
        dst_len = data[_F_DST_LEN]
        table = data[_F_TABLE]
        gateway = data[_F_GATEWAY]
        oif = data[_F_OIF]
        error = data[_F_ERROR]
        if family not in (4, 6) or not isinstance(rtype, str):
            raise ValueError("invalid route family or type")
        if not all(_is_strict_int(v) for v in (scope, dst_len, table)):
            raise ValueError("route scope, dst_len, and table must be ints")
        if gateway is not None and not isinstance(gateway, str):
            raise ValueError("route gateway must be str or None")
        if oif is not None and not _is_strict_int(oif):
            raise ValueError("route oif must be int or None")
        if error is not None and not isinstance(error, str):
            raise ValueError("route error must be str or None")
        return cls(
            family=family,
            rtype=rtype,
            scope=scope,
            dst_len=dst_len,
            table=table,
            gateway=gateway,
            oif=oif,
            error=error,
        )


def _deserialize_optional_route(value: Any) -> RouteLookupResult | None:
    if value is None:
        return None
    return RouteLookupResult.from_dict(value)


@dataclass(frozen=True)
class HostSnapshot:
    """Point-in-time snapshot of the real host's addresses, on-link prefixes, and default routes."""

    captured_at: float
    host_ips: frozenset[IPAddress]
    host_and_onlink_prefixes: tuple[IPNetwork, ...]
    ipv6_only_nat64: bool
    network_specific_pref64s: tuple[ipaddress.IPv6Network, ...]
    ref_v4_low: RouteLookupResult | None
    ref_v4_high: RouteLookupResult | None
    ref_v6_low: RouteLookupResult | None
    ref_v6_high: RouteLookupResult | None

    def is_stale(self, now: float, max_age_s: float) -> bool:
        """Return True iff snapshot age exceeds max_age_s or clock moved backwards."""
        age = now - self.captured_at
        return age < 0 or age > max_age_s

    def reference_route_for(self, ip: IPAddress) -> RouteLookupResult | None:
        """Select the half-space public reference route matching ip's family and half."""
        if ip.version == 4:
            return self.ref_v4_low if int(ip) < _V4_HALF_BOUNDARY else self.ref_v4_high
        return self.ref_v6_low if int(ip) < _V6_HALF_BOUNDARY else self.ref_v6_high

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a strict closed-key JSON dictionary."""
        return {
            _F_CAPTURED_AT: self.captured_at,
            _F_HOST_IPS: sorted(str(ip) for ip in self.host_ips),
            _F_PREFIXES: sorted(str(net) for net in self.host_and_onlink_prefixes),
            _F_IPV6_NAT64: self.ipv6_only_nat64,
            _F_PREF64S: sorted(str(net) for net in self.network_specific_pref64s),
            _F_REF_V4_LOW: None if self.ref_v4_low is None else self.ref_v4_low.to_dict(),
            _F_REF_V4_HIGH: None if self.ref_v4_high is None else self.ref_v4_high.to_dict(),
            _F_REF_V6_LOW: None if self.ref_v6_low is None else self.ref_v6_low.to_dict(),
            _F_REF_V6_HIGH: None if self.ref_v6_high is None else self.ref_v6_high.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> HostSnapshot:
        """Deserialize from a closed-key JSON dictionary with strict validation."""
        if not isinstance(data, dict) or set(data.keys()) != _SNAPSHOT_KEYS:
            raise ValueError("invalid HostSnapshot payload keys")
        captured_at = data[_F_CAPTURED_AT]
        if not _is_finite_number(captured_at):
            raise ValueError("captured_at must be a finite number")
        if not isinstance(data[_F_IPV6_NAT64], bool):
            raise ValueError("ipv6_only_nat64 must be a bool")
        host_ips_raw = data[_F_HOST_IPS]
        prefixes_raw = data[_F_PREFIXES]
        pref64_raw = data[_F_PREF64S]
        if not (isinstance(host_ips_raw, list) and isinstance(prefixes_raw, list) and isinstance(pref64_raw, list)):
            raise ValueError("snapshot address collections must be lists")
        host_ips = frozenset(ipaddress.ip_address(item) for item in host_ips_raw)
        prefixes = tuple(ipaddress.ip_network(item, strict=False) for item in prefixes_raw)
        pref64s = tuple(ipaddress.IPv6Network(item, strict=True) for item in pref64_raw)
        if any(net.prefixlen not in VALID_RFC6052_PREFIX_LENS for net in pref64s):
            raise ValueError("network_specific_pref64s entries must use RFC 6052 prefix lengths")
        return cls(
            captured_at=float(captured_at),
            host_ips=host_ips,
            host_and_onlink_prefixes=prefixes,
            ipv6_only_nat64=data[_F_IPV6_NAT64],
            network_specific_pref64s=pref64s,
            ref_v4_low=_deserialize_optional_route(data[_F_REF_V4_LOW]),
            ref_v4_high=_deserialize_optional_route(data[_F_REF_V4_HIGH]),
            ref_v6_low=_deserialize_optional_route(data[_F_REF_V6_LOW]),
            ref_v6_high=_deserialize_optional_route(data[_F_REF_V6_HIGH]),
        )
