"""Shared live host-route destination policy engine (PRD L1a Rules 3 & 4)."""

from __future__ import annotations

import ipaddress
import time
from typing import Protocol

from .config import (
    EgressPolicy,
    HostSnapshot,
    IPAddress,
    PolicyVerdict,
    RouteLookupResult,
)

RT_SCOPE_UNIVERSE = 0
_UNICAST_ROUTE_TYPE = "UNICAST"
_REASON_NON_OVERRIDABLE = "non_overridable_block"


def _v4net(a: int, b: int, c: int, d: int, prefix: int) -> ipaddress.IPv4Network:
    addr = (a << 24) | (b << 16) | (c << 8) | d
    return ipaddress.IPv4Network((addr, prefix), strict=True)


def _v6net(hi_words: tuple[int, ...], prefix: int) -> ipaddress.IPv6Network:
    value = 0
    for idx, word in enumerate(hi_words):
        value |= word << (112 - 16 * idx)
    return ipaddress.IPv6Network((value, prefix), strict=True)


# Rule 4.2 / prd_l1 Invariant 2: non-overridable blocks (never overridden by any permit)
NON_OVERRIDABLE_V4: tuple[ipaddress.IPv4Network, ...] = (
    _v4net(0, 0, 0, 0, 8),        # 0.0.0.0/8 (this host)
    _v4net(127, 0, 0, 0, 8),      # 127.0.0.0/8 (loopback)
    _v4net(169, 254, 0, 0, 16),   # 169.254.0.0/16 (link-local / cloud metadata)
    _v4net(224, 0, 0, 0, 4),      # 224.0.0.0/4 (multicast)
    _v4net(240, 0, 0, 0, 4),      # 240.0.0.0/4 (reserved + limited broadcast)
)

NON_OVERRIDABLE_V6: tuple[ipaddress.IPv6Network, ...] = (
    _v6net((0,), 128),                 # ::/128 (unspecified)
    ipaddress.IPv6Network((1, 128)),   # ::1/128 (loopback)
    _v6net((0xFE80,), 10),             # fe80::/10 (link-local)
    _v6net((0xFF00,), 8),              # ff00::/8 (multicast)
    _v6net((0,), 96),                  # ::/96 (deprecated IPv4-compatible)
    _v6net((0x2002,), 16),             # 2002::/16 (6to4)
    _v6net((0x2001, 0x0000), 32),      # 2001::/32 (Teredo)
    _v6net((0x0064, 0xFF9B, 0x0001), 48),  # 64:ff9b:1::/48 (local-use NAT64)
)

WELL_KNOWN_NAT64: ipaddress.IPv6Network = _v6net((0x0064, 0xFF9B), 96)

# Explicit IANA Special-Purpose exclusions supplementing ip.is_global and not ip.is_reserved
EXPLICIT_NON_GLOBAL_V4: tuple[ipaddress.IPv4Network, ...] = (
    _v4net(10, 0, 0, 0, 8),        # RFC 1918
    _v4net(100, 64, 0, 0, 10),     # RFC 6598 CGNAT
    _v4net(172, 16, 0, 0, 12),     # RFC 1918
    _v4net(192, 0, 0, 0, 24),      # IETF Protocol Assignments
    _v4net(192, 0, 2, 0, 24),      # TEST-NET-1
    _v4net(192, 88, 99, 0, 24),    # 6to4 Relay Anycast (deprecated)
    _v4net(192, 168, 0, 0, 16),    # RFC 1918
    _v4net(198, 18, 0, 0, 15),     # Benchmarking
    _v4net(198, 51, 100, 0, 24),   # TEST-NET-2
    _v4net(203, 0, 113, 0, 24),    # TEST-NET-3
)

EXPLICIT_NON_GLOBAL_V6: tuple[ipaddress.IPv6Network, ...] = (
    _v6net((0x0100,), 64),             # 100::/64 (Discard-Only)
    _v6net((0x2001, 0x0002), 48),      # 2001:2::/48 (Benchmarking)
    _v6net((0x2001, 0x0DB8), 32),      # 2001:db8::/32 (Documentation)
    _v6net((0x3FFF,), 20),             # 3fff::/20 (Documentation, RFC 9637)
    _v6net((0x5F00,), 16),             # 5f00::/16 (SRv6 SIDs, RFC 9602 — Python is_global quirk!)
    _v6net((0xFC00,), 7),              # fc00::/7 (Unique Local)
    _v6net((0xFEC0,), 10),             # fec0::/10 (Deprecated Site-Local)
)


class RouteChecker(Protocol):
    """Protocol for live per-destination FIB route lookups (Rule 4.3b)."""

    def check_route(self, ip: IPAddress) -> RouteLookupResult | None:
        """Query the real host FIB for the route selected for ip."""


def canonicalize_ip(raw_ip: str | IPAddress) -> IPAddress:
    """Parse an IP address and unwrap IPv4-mapped IPv6 (::ffff:0:0/96) to IPv4Address."""
    parsed = ipaddress.ip_address(raw_ip) if isinstance(raw_ip, str) else raw_ip
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        return parsed.ipv4_mapped
    return parsed


def is_non_overridable(ip: IPAddress) -> bool:
    """Return True iff ip falls in a non-overridable block (Rule 4.2)."""
    blocks = NON_OVERRIDABLE_V4 if ip.version == 4 else NON_OVERRIDABLE_V6
    return any(ip in net for net in blocks)


def is_iana_globally_reachable_unicast(ip: IPAddress) -> bool:
    """Return True iff ip is strictly globally reachable unicast per IANA registries."""
    if is_non_overridable(ip):
        return False
    if not (ip.is_global and not ip.is_reserved):
        return False
    exclusions = EXPLICIT_NON_GLOBAL_V4 if ip.version == 4 else EXPLICIT_NON_GLOBAL_V6
    return not any(ip in net for net in exclusions)


_RFC6052_SLICES: dict[int, tuple[tuple[int, int], ...]] = {
    96: ((12, 16),),
    64: ((9, 13),),
    56: ((7, 8), (9, 12)),
    48: ((6, 8), (9, 11)),
    40: ((5, 8), (9, 10)),
    32: ((4, 8),),
}


def extract_rfc6052_v4(ip: ipaddress.IPv6Address, prefix_len: int) -> ipaddress.IPv4Address:
    """Extract the embedded IPv4 address from an RFC 6052 Section 2.2 IPv6 address."""
    slices = _RFC6052_SLICES.get(prefix_len)
    if slices is None:
        raise ValueError(f"unsupported RFC 6052 prefix length: {prefix_len}")
    raw = ip.packed
    v4_bytes = b"".join(raw[start:end] for start, end in slices)
    return ipaddress.IPv4Address(v4_bytes)


def _in_networks(ip: IPAddress, networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]) -> bool:
    return any(ip.version == net.version and ip in net for net in networks)


def classify_address_only(
    raw_ip: str | IPAddress,
    snapshot: HostSnapshot,
    policy: EgressPolicy,
) -> PolicyVerdict:
    """Pure address/host/prefix/operator-deny/IANA check without FIB lookup or permits."""
    ip = canonicalize_ip(raw_ip)
    if is_non_overridable(ip):
        return PolicyVerdict(allow=False, hard_fail=True, reason=_REASON_NON_OVERRIDABLE)
    if ip in snapshot.host_ips:
        return PolicyVerdict(allow=False, hard_fail=True, reason="host_self_ip")
    if _in_networks(ip, policy.operator_deny_cidrs):
        return PolicyVerdict(allow=False, hard_fail=True, reason="operator_deny_cidr")
    if _in_networks(ip, snapshot.host_and_onlink_prefixes):
        return PolicyVerdict(allow=False, hard_fail=True, reason="host_or_onlink_prefix")
    if not is_iana_globally_reachable_unicast(ip):
        return PolicyVerdict(allow=False, hard_fail=True, reason="not_global_unicast")
    return PolicyVerdict(allow=True, hard_fail=False, reason="address_global_ok")


def is_valid_reference_route(ref: RouteLookupResult | None, family: int) -> bool:
    """Return True iff ref is a valid RT_SCOPE_UNIVERSE default/half-space reference route."""
    max_len = 1 if family == 4 else 4
    return (
        ref is not None
        and ref.error is None
        and ref.family == family
        and ref.rtype == _UNICAST_ROUTE_TYPE
        and ref.scope == RT_SCOPE_UNIVERSE
        and 0 <= ref.dst_len <= max_len
    )


def routes_match_strict(
    route: RouteLookupResult | None,
    ref: RouteLookupResult | None,
    family: int,
) -> bool:
    """Strict Rule 4.3b comparison against the host's public reference route."""
    if ref is None or not is_valid_reference_route(ref, family):
        return False
    return (
        route is not None
        and route.error is None
        and route.family == family
        and route.rtype == _UNICAST_ROUTE_TYPE
        and route.scope == RT_SCOPE_UNIVERSE
        and route.dst_len == ref.dst_len
        and (route.table, route.gateway, route.oif) == (ref.table, ref.gateway, ref.oif)
    )


def _is_nat64_embedded_non_overridable(ip: ipaddress.IPv6Address, snapshot: HostSnapshot) -> bool:
    """Return True iff ip is a NAT64 address embedding a non-overridable IPv4 block."""
    if ip in WELL_KNOWN_NAT64:
        return is_non_overridable(extract_rfc6052_v4(ip, 96))
    for pref64 in snapshot.network_specific_pref64s:
        if ip in pref64 and is_non_overridable(extract_rfc6052_v4(ip, pref64.prefixlen)):
            return True
    return False


def _check_nat64_embedded(
    ip: ipaddress.IPv6Address,
    snapshot: HostSnapshot,
    policy: EgressPolicy,
) -> tuple[bool, PolicyVerdict | None]:
    """Validate Rule 4.4 NAT64 addresses. Returns (skip_v6_iana, refusal_verdict)."""
    if ip in WELL_KNOWN_NAT64:
        if not snapshot.ipv6_only_nat64:
            return False, PolicyVerdict(allow=False, hard_fail=True, reason="nat64_wkp_disabled")
        embedded = extract_rfc6052_v4(ip, 96)
        if not classify_address_only(embedded, snapshot, policy).allow:
            return False, PolicyVerdict(allow=False, hard_fail=True, reason="nat64_wkp_embedded_denied")
        return True, None
    for pref64 in snapshot.network_specific_pref64s:
        if ip in pref64:
            embedded = extract_rfc6052_v4(ip, pref64.prefixlen)
            if not classify_address_only(embedded, snapshot, policy).allow:
                return False, PolicyVerdict(allow=False, hard_fail=True, reason="nat64_nsp_embedded_denied")
    return False, None


def _is_blocked_non_overridable(ip: IPAddress, snapshot: HostSnapshot) -> bool:
    if is_non_overridable(ip):
        return True
    if isinstance(ip, ipaddress.IPv6Address):
        return _is_nat64_embedded_non_overridable(ip, snapshot)
    return False


def classify_ip(
    raw_ip: str | IPAddress,
    snapshot: HostSnapshot | None,
    route_checker: RouteChecker,
    policy: EgressPolicy,
    hostname: str,
    port: int,
    now: float | None = None,
) -> PolicyVerdict:
    """Classify a single resolved IP against PRD L1a Rule 4 and live host FIB routes."""
    current = time.monotonic() if now is None else now
    if snapshot is None or snapshot.is_stale(current, policy.max_snapshot_age_s):
        return PolicyVerdict(allow=False, hard_fail=True, reason="stale_host_view")

    ip = canonicalize_ip(raw_ip)
    if _is_blocked_non_overridable(ip, snapshot):
        return PolicyVerdict(allow=False, hard_fail=True, reason=_REASON_NON_OVERRIDABLE)
    if ip in snapshot.host_ips:
        return PolicyVerdict(allow=False, hard_fail=True, reason="host_self_ip")
    if _in_networks(ip, policy.operator_deny_cidrs):
        return PolicyVerdict(allow=False, hard_fail=True, reason="operator_deny_cidr")
    if policy.matches_intranet_permit(hostname, ip, port, current):
        return PolicyVerdict(allow=True, hard_fail=False, reason="intranet_permit")
    if _in_networks(ip, snapshot.host_and_onlink_prefixes):
        return PolicyVerdict(allow=False, hard_fail=True, reason="host_or_onlink_prefix")

    skip_v6_iana = False
    if isinstance(ip, ipaddress.IPv6Address):
        skip_v6_iana, nat_refusal = _check_nat64_embedded(ip, snapshot, policy)
        if nat_refusal is not None:
            return nat_refusal

    if not skip_v6_iana and not is_iana_globally_reachable_unicast(ip):
        return PolicyVerdict(allow=False, hard_fail=True, reason="not_global_unicast")

    route = route_checker.check_route(ip)
    ref = snapshot.reference_route_for(ip)
    if not routes_match_strict(route, ref, ip.version):
        return PolicyVerdict(allow=False, hard_fail=False, reason="route_mismatch")

    return PolicyVerdict(allow=True, hard_fail=False, reason="allowed_public_default")


def filter_dns_answers(
    raw_ips: list[str | IPAddress],
    snapshot: HostSnapshot | None,
    route_checker: RouteChecker,
    policy: EgressPolicy,
    hostname: str,
    port: int,
    now: float | None = None,
    max_answers: int = 32,
) -> tuple[list[IPAddress], str | None]:
    """Rule 3 multi-answer aggregation: refuse over-limit sets; hard-fail denies all; route-only drops that answer."""
    if not raw_ips:
        return [], "dns_no_answers"
    if len(raw_ips) > max_answers:
        return [], "dns_too_many_answers"
    passing: list[IPAddress] = []
    seen: set[IPAddress] = set()
    last_soft_reason: str | None = None
    for raw_ip in raw_ips:
        verdict = classify_ip(raw_ip, snapshot, route_checker, policy, hostname, port, now=now)
        if not verdict.allow:
            if verdict.hard_fail:
                return [], verdict.reason
            last_soft_reason = verdict.reason
            continue
        canonical = canonicalize_ip(raw_ip)
        if canonical not in seen:
            seen.add(canonical)
            passing.append(canonical)
    if not passing:
        return [], last_soft_reason or "no_passing_answers"
    return passing, None
