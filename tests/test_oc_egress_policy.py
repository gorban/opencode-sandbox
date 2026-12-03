"""Unit and adversarial bypass tests for oc_egress.config and oc_egress.policy."""

from __future__ import annotations

import ipaddress
import unittest

import oc_egress
from oc_egress.config import (
    EgressPolicy,
    HostSnapshot,
    IntranetPermit,
    RelayLimits,
    RouteLookupResult,
    StepAllowlist,
    normalize_hostname,
)
from oc_egress.policy import (
    canonicalize_ip,
    classify_address_only,
    classify_ip,
    extract_rfc6052_v4,
    filter_dns_answers,
    is_iana_globally_reachable_unicast,
    is_non_overridable,
    is_valid_reference_route,
    routes_match_strict,
)


class _StubRouteChecker:
    def __init__(self, routes: dict[str, RouteLookupResult | None]) -> None:
        self.routes = routes
        self.calls: list[str] = []

    def check_route(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> RouteLookupResult | None:
        key = str(ip)
        self.calls.append(key)
        return self.routes.get(key)


def _route_v4(
    dst_len: int = 0,
    gateway: str | None = "192.0.2.1",
    oif: int | None = 2,
    table: int = 254,
    scope: int = 0,
    rtype: str = "UNICAST",
    error: str | None = None,
) -> RouteLookupResult:
    return RouteLookupResult(
        family=4,
        rtype=rtype,
        scope=scope,
        dst_len=dst_len,
        table=table,
        gateway=gateway,
        oif=oif,
        error=error,
    )


def _route_v6(
    dst_len: int = 0,
    gateway: str | None = "fe80::1",
    oif: int | None = 2,
    table: int = 254,
    scope: int = 0,
    rtype: str = "UNICAST",
    error: str | None = None,
) -> RouteLookupResult:
    return RouteLookupResult(
        family=6,
        rtype=rtype,
        scope=scope,
        dst_len=dst_len,
        table=table,
        gateway=gateway,
        oif=oif,
        error=error,
    )


def _make_snapshot(
    *,
    captured_at: float = 100.0,
    host_ips: tuple[str, ...] = ("192.168.1.50", "2001:db8:abcd::50", "2606:2800:220:1::99"),
    prefixes: tuple[str, ...] = ("192.168.1.0/24", "2606:2800:220:1::/64"),
    ipv6_only_nat64: bool = False,
    pref64s: tuple[str, ...] = (),
    ref_v4_low: RouteLookupResult | None = None,
    ref_v4_high: RouteLookupResult | None = None,
    ref_v6_low: RouteLookupResult | None = None,
    ref_v6_high: RouteLookupResult | None = None,
) -> HostSnapshot:
    return HostSnapshot(
        captured_at=captured_at,
        host_ips=frozenset(ipaddress.ip_address(x) for x in host_ips),
        host_and_onlink_prefixes=tuple(ipaddress.ip_network(x, strict=False) for x in prefixes),
        ipv6_only_nat64=ipv6_only_nat64,
        network_specific_pref64s=tuple(ipaddress.IPv6Network(x, strict=True) for x in pref64s),
        ref_v4_low=_route_v4() if ref_v4_low is None else ref_v4_low,
        ref_v4_high=_route_v4() if ref_v4_high is None else ref_v4_high,
        ref_v6_low=_route_v6() if ref_v6_low is None else ref_v6_low,
        ref_v6_high=_route_v6() if ref_v6_high is None else ref_v6_high,
    )


def _make_policy(**overrides: object) -> EgressPolicy:
    base: dict[str, object] = {
        "mode": "registries-only",
        "tier": "dashboard",
        "allowlist": StepAllowlist("resolve", frozenset({"registry.npmjs.org"})),
    }
    base.update(overrides)
    return EgressPolicy(**base)  # type: ignore[arg-type]


class ConfigValidationTests(unittest.TestCase):
    def test_exports_and_hostname_normalization(self) -> None:
        self.assertIn("classify_ip", oc_egress.__all__)
        self.assertEqual(normalize_hostname("Registry.NPMJS.Org"), "registry.npmjs.org")
        for bad in (
            "",
            123,
            "a" * 254,
            "example.com.",
            "127.0.0.1",
            "2001:db8::1",
            "-bad.example.com",
            "bad-.example.com",
            "bad..example.com",
            "bad_name.example.com",
            "foo.123",
        ):
            self.assertIsNone(normalize_hostname(bad))  # type: ignore[arg-type]

    def test_step_allowlist_and_permit_validation(self) -> None:
        allow = StepAllowlist("resolve", frozenset({"registry.npmjs.org"}), frozenset({443}))
        self.assertTrue(allow.allows("registry.npmjs.org", 443))
        self.assertFalse(allow.allows("registry.npmjs.org", 80))
        self.assertFalse(allow.allows("other.example", 443))

        with self.assertRaises(ValueError):
            StepAllowlist("  ", frozenset({"registry.npmjs.org"}))
        with self.assertRaises(ValueError):
            StepAllowlist("resolve", frozenset())
        with self.assertRaises(ValueError):
            StepAllowlist("resolve", frozenset({"UPPER.example"}))
        with self.assertRaises(ValueError):
            StepAllowlist("resolve", frozenset({"1.2.3.4"}))
        with self.assertRaises(ValueError):
            StepAllowlist("resolve", frozenset({"registry.npmjs.org"}), frozenset())
        with self.assertRaises(ValueError):
            StepAllowlist("resolve", frozenset({"registry.npmjs.org"}), frozenset({0}))
        with self.assertRaises(ValueError):
            StepAllowlist("resolve", frozenset({"registry.npmjs.org"}), frozenset({True}))  # type: ignore[arg-type]

        permit = IntranetPermit(
            hostname="git.corp.internal",
            cidrs=(ipaddress.ip_network("10.20.0.0/16"),),
            ports=frozenset({443}),
            expires_at=200.0,
        )
        self.assertTrue(permit.matches("git.corp.internal", ipaddress.ip_address("10.20.1.5"), 443, 150.0))
        self.assertFalse(permit.matches("git.corp.internal", ipaddress.ip_address("10.20.1.5"), 443, 200.0))
        self.assertFalse(permit.matches("other.corp.internal", ipaddress.ip_address("10.20.1.5"), 443, 150.0))
        self.assertFalse(permit.matches("git.corp.internal", ipaddress.ip_address("10.20.1.5"), 80, 150.0))
        self.assertFalse(permit.matches("git.corp.internal", ipaddress.ip_address("2001:db8::1"), 443, 150.0))

        with self.assertRaises(ValueError):
            IntranetPermit("BAD.HOST", (ipaddress.ip_network("10.0.0.0/8"),), frozenset({443}), 200.0)
        with self.assertRaises(ValueError):
            IntranetPermit("ok.host", (), frozenset({443}), 200.0)
        with self.assertRaises(ValueError):
            IntranetPermit("ok.host", ("10.0.0.0/8",), frozenset({443}), 200.0)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            IntranetPermit("ok.host", (ipaddress.ip_network("10.0.0.0/8"),), frozenset({443}), float("nan"))
        with self.assertRaises(ValueError):
            IntranetPermit("ok.host", (ipaddress.ip_network("10.0.0.0/8"),), frozenset({443}), True)  # type: ignore[arg-type]

    def test_relay_limits_and_egress_policy_validation(self) -> None:
        limits = RelayLimits(refusal_floor_s=0.0)
        self.assertEqual(limits.refusal_floor_s, 0.0)
        with self.assertRaises(ValueError):
            RelayLimits(max_concurrent_conns=0)
        with self.assertRaises(ValueError):
            RelayLimits(head_timeout_s=0.0)
        with self.assertRaises(ValueError):
            RelayLimits(refusal_floor_s=-0.1)

        none_pol = EgressPolicy(mode="none", tier="managed")
        self.assertFalse(none_pol.is_allowed_host_port("registry.npmjs.org", 443))

        with self.assertRaises(ValueError):
            EgressPolicy(mode="public-internet", tier="managed")
        with self.assertRaises(ValueError):
            EgressPolicy(mode="none", tier="unknown")
        with self.assertRaises(ValueError):
            EgressPolicy(mode="none", cache_mode="read-write")
        with self.assertRaises(ValueError):
            EgressPolicy(mode="none", allow_http_get_upgrade="yes")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            EgressPolicy(mode="none", max_snapshot_age_s=0.0)
        with self.assertRaises(ValueError):
            EgressPolicy(mode="none", allowlist=StepAllowlist("s", frozenset({"a.example"})))
        with self.assertRaises(ValueError):
            EgressPolicy(mode="registries-only", allowlist=None)
        with self.assertRaises(ValueError):
            EgressPolicy(
                mode="registries-only",
                allowlist=StepAllowlist("s", frozenset({"a.example"})),
                intranet_permits=("bad",),  # type: ignore[arg-type]
            )
        with self.assertRaises(ValueError):
            EgressPolicy(
                mode="registries-only",
                allowlist=StepAllowlist("s", frozenset({"a.example"})),
                operator_deny_cidrs=("1.2.3.0/24",),  # type: ignore[arg-type]
            )

    def test_route_and_snapshot_roundtrip_and_errors(self) -> None:
        snap = _make_snapshot(pref64s=("2001:db8:64::/96",))
        raw = snap.to_dict()
        restored = HostSnapshot.from_dict(raw)
        self.assertEqual(restored, snap)
        self.assertFalse(snap.is_stale(105.0, 10.0))
        self.assertTrue(snap.is_stale(111.0, 10.0))
        self.assertTrue(snap.is_stale(99.0, 10.0))

        snap_none_refs = HostSnapshot(
            captured_at=1.0,
            host_ips=frozenset(),
            host_and_onlink_prefixes=(),
            ipv6_only_nat64=False,
            network_specific_pref64s=(),
            ref_v4_low=None,
            ref_v4_high=None,
            ref_v6_low=None,
            ref_v6_high=None,
        )
        self.assertEqual(HostSnapshot.from_dict(snap_none_refs.to_dict()), snap_none_refs)

        with self.assertRaises(ValueError):
            RouteLookupResult.from_dict({})
        bad_route = _route_v4().to_dict()
        for key, val in (
            ("family", 5),
            ("scope", "0"),
            ("gateway", 123),
            ("oif", True),
            ("error", 99),
        ):
            mutated = dict(bad_route)
            mutated[key] = val
            with self.assertRaises(ValueError):
                RouteLookupResult.from_dict(mutated)

        with self.assertRaises(ValueError):
            HostSnapshot.from_dict({})
        for key, val in (
            ("captured_at", "bad"),
            ("ipv6_only_nat64", "no"),
            ("host_ips", "not-a-list"),
            ("network_specific_pref64s", ["2001:db8:64::/80"]),
        ):
            mutated = dict(raw)
            mutated[key] = val
            with self.assertRaises(ValueError):
                HostSnapshot.from_dict(mutated)


class PolicyBypassCorpusTests(unittest.TestCase):
    def test_canonicalize_and_non_overridable_and_iana_blocks(self) -> None:
        self.assertEqual(canonicalize_ip("::ffff:127.0.0.1"), ipaddress.IPv4Address("127.0.0.1"))
        self.assertEqual(canonicalize_ip(ipaddress.IPv6Address("2606:4700::1")), ipaddress.IPv6Address("2606:4700::1"))

        non_overridable_samples = (
            "0.0.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "ff02::1",
            "::1.2.3.4",
            "2002:0102:0304::1",
            "2001::1",
            "64:ff9b:1::1.2.3.4",
        )
        for sample in non_overridable_samples:
            ip = ipaddress.ip_address(sample)
            self.assertTrue(is_non_overridable(ip), sample)
            self.assertFalse(is_iana_globally_reachable_unicast(ip), sample)

        non_global_samples = (
            "10.0.0.1",
            "100.64.0.1",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "100::1",
            "2001:2::1",
            "2001:db8::1",
            "3fff::1",
            "5f00::1",  # RFC 9602 SRv6 Python is_global quirk!
            "fc00::1",
            "fd12::1",
            "fec0::1",
        )
        for sample in non_global_samples:
            ip = ipaddress.ip_address(sample)
            self.assertFalse(is_iana_globally_reachable_unicast(ip), sample)

        self.assertTrue(is_iana_globally_reachable_unicast(ipaddress.ip_address("1.1.1.1")))
        self.assertTrue(is_iana_globally_reachable_unicast(ipaddress.ip_address("2606:4700:4700::1111")))

    def test_extract_rfc6052_all_prefix_lengths(self) -> None:
        v4 = ipaddress.IPv4Address("198.51.100.7")
        packed_v4 = v4.packed
        # Build synthetic RFC 6052 addresses for /96, /64, /56, /48, /40, /32
        cases = {
            96: bytes.fromhex("0064ff9b0000000000000000") + packed_v4,
            64: bytes.fromhex("20010db80000000000") + packed_v4 + bytes(3),
            56: bytes.fromhex("20010db8000000") + packed_v4[:1] + b"\x00" + packed_v4[1:] + bytes(4),
            48: bytes.fromhex("20010db80000") + packed_v4[:2] + b"\x00" + packed_v4[2:] + bytes(5),
            40: bytes.fromhex("20010db800") + packed_v4[:3] + b"\x00" + packed_v4[3:] + bytes(6),
            32: bytes.fromhex("20010db8") + packed_v4 + bytes(8),
        }
        for plen, raw in cases.items():
            self.assertEqual(extract_rfc6052_v4(ipaddress.IPv6Address(raw), plen), v4)
        with self.assertRaises(ValueError):
            extract_rfc6052_v4(ipaddress.IPv6Address("64:ff9b::1.1.1.1"), 80)

    def test_classify_address_only_paths(self) -> None:
        snap = _make_snapshot(
            host_ips=("93.184.216.34",),
            prefixes=("93.184.216.0/24",),
        )
        policy = _make_policy(operator_deny_cidrs=(ipaddress.ip_network("8.8.8.0/24"),))
        self.assertEqual(classify_address_only("127.0.0.1", snap, policy).reason, "non_overridable_block")
        self.assertEqual(classify_address_only("93.184.216.34", snap, policy).reason, "host_self_ip")
        self.assertEqual(classify_address_only("8.8.8.8", snap, policy).reason, "operator_deny_cidr")
        self.assertEqual(classify_address_only("93.184.216.99", snap, policy).reason, "host_or_onlink_prefix")
        self.assertEqual(classify_address_only("10.1.2.3", snap, policy).reason, "not_global_unicast")
        self.assertTrue(classify_address_only("1.1.1.1", snap, policy).allow)

    def test_reference_route_and_strict_matching(self) -> None:
        # /0, /1 v4, /4 OpenVPN v6, and device-scoped wg0 (gateway=None, RT_SCOPE_UNIVERSE)
        ref_v4_split = _route_v4(dst_len=1, gateway=None, oif=5)
        self.assertTrue(is_valid_reference_route(ref_v4_split, 4))
        self.assertTrue(routes_match_strict(_route_v4(dst_len=1, gateway=None, oif=5), ref_v4_split, 4))
        self.assertFalse(routes_match_strict(_route_v4(dst_len=24, gateway=None, oif=5), ref_v4_split, 4))
        self.assertFalse(routes_match_strict(_route_v4(dst_len=1, gateway=None, oif=6), ref_v4_split, 4))
        self.assertFalse(routes_match_strict(_route_v4(dst_len=1, gateway=None, oif=5, scope=253), ref_v4_split, 4))
        self.assertFalse(routes_match_strict(None, ref_v4_split, 4))
        self.assertFalse(routes_match_strict(_route_v4(), None, 4))

        # Invalid hijacked reference route (/24) fails closed
        hijacked_ref = _route_v4(dst_len=24)
        self.assertFalse(is_valid_reference_route(hijacked_ref, 4))
        self.assertFalse(routes_match_strict(_route_v4(dst_len=24), hijacked_ref, 4))

        # OpenVPN IPv6 /4 split default
        ref_v6_split = _route_v6(dst_len=4, gateway=None, oif=7)
        self.assertTrue(is_valid_reference_route(ref_v6_split, 6))
        self.assertTrue(routes_match_strict(_route_v6(dst_len=4, gateway=None, oif=7), ref_v6_split, 6))
        self.assertFalse(is_valid_reference_route(_route_v6(dst_len=5), 6))

    def test_classify_ip_full_matrix_and_nat64_fib(self) -> None:
        snap = _make_snapshot(
            host_ips=("192.168.1.50", "2606:2800:220:1::99"),
            prefixes=("192.168.1.0/24", "2606:2800:220:1::/64"),
            ipv6_only_nat64=True,
            pref64s=(ipaddress.IPv6Network("2001:db8:64::/96").exploded,),
        )
        # Override pref64 with globally routable prefix so NSP test exercises both IPv6 + embedded v4
        snap = HostSnapshot(
            captured_at=100.0,
            host_ips=frozenset({ipaddress.ip_address("192.168.1.50"), ipaddress.ip_address("2606:2800:220:1::99")}),
            host_and_onlink_prefixes=(
                ipaddress.ip_network("192.168.1.0/24"),
                ipaddress.ip_network("2606:2800:220:1::/64"),
            ),
            ipv6_only_nat64=True,
            network_specific_pref64s=(ipaddress.IPv6Network("2606:4700:64::/96"),),
            ref_v4_low=_route_v4(),
            ref_v4_high=_route_v4(gateway="198.51.100.1", oif=3),
            ref_v6_low=_route_v6(),
            ref_v6_high=_route_v6(gateway="fe80::2", oif=4),
        )
        permit = IntranetPermit(
            hostname="git.corp.internal",
            cidrs=(
                ipaddress.ip_network("10.10.0.0/16"),
                ipaddress.ip_network("127.0.0.0/8"),
                ipaddress.ip_network("64:ff9b::/96"),
                ipaddress.ip_network("2606:4700:64::/96"),
            ),
            ports=frozenset({443}),
            expires_at=200.0,
        )
        policy = _make_policy(
            intranet_permits=(permit,),
            operator_deny_cidrs=(ipaddress.ip_network("8.8.8.0/24"),),
        )
        checker = _StubRouteChecker({
            "1.1.1.1": _route_v4(),
            "151.101.1.69": _route_v4(gateway="198.51.100.1", oif=3),
            "151.101.1.70": _route_v4(dst_len=24, gateway="10.99.0.1", oif=9),  # split-tunnel VPN!
            "64:ff9b::101:101": _route_v6(),
            "2606:4700:64::101:101": _route_v6(),
            "2801:1b8:10::c": _route_v6(gateway="fe80::2", oif=4),
        })

        # Stale / missing snapshot fails closed
        self.assertEqual(classify_ip("1.1.1.1", None, checker, policy, "registry.npmjs.org", 443, now=105.0).reason, "stale_host_view")
        self.assertEqual(classify_ip("1.1.1.1", snap, checker, policy, "registry.npmjs.org", 443, now=120.0).reason, "stale_host_view")

        # Non-overridable block NEVER overridden by intranet permit (including NAT64 embedded loopback/metadata!)
        self.assertEqual(classify_ip("127.0.0.1", snap, checker, policy, "git.corp.internal", 443, now=105.0).reason, "non_overridable_block")
        self.assertEqual(classify_ip("::ffff:127.0.0.1", snap, checker, policy, "git.corp.internal", 443, now=105.0).reason, "non_overridable_block")
        self.assertEqual(classify_ip("64:ff9b::127.0.0.1", snap, checker, policy, "git.corp.internal", 443, now=105.0).reason, "non_overridable_block")
        self.assertEqual(classify_ip("2606:4700:64::169.254.169.254", snap, checker, policy, "git.corp.internal", 443, now=105.0).reason, "non_overridable_block")
        # Host self IP + operator deny + intranet permit + on-link GUA neighbour
        self.assertEqual(classify_ip("2606:2800:220:1::99", snap, checker, policy, "registry.npmjs.org", 443, now=105.0).reason, "host_self_ip")
        self.assertEqual(classify_ip("8.8.8.8", snap, checker, policy, "registry.npmjs.org", 443, now=105.0).reason, "operator_deny_cidr")
        self.assertEqual(classify_ip("10.10.1.5", snap, checker, policy, "git.corp.internal", 443, now=105.0).reason, "intranet_permit")
        self.assertEqual(classify_ip("2606:2800:220:1::42", snap, checker, policy, "registry.npmjs.org", 443, now=105.0).reason, "host_or_onlink_prefix")
        self.assertEqual(classify_ip("5f00::1", snap, checker, policy, "registry.npmjs.org", 443, now=105.0).reason, "not_global_unicast")

        # NAT64 WKP: allowed ONLY on IPv6-only NAT64 host, runs IPv6 FIB check, NEVER IPv4 FIB check!
        checker.calls.clear()
        v_nat = classify_ip("64:ff9b::1.1.1.1", snap, checker, policy, "registry.npmjs.org", 443, now=105.0)
        self.assertTrue(v_nat.allow)
        self.assertEqual(checker.calls, ["64:ff9b::101:101"])
        self.assertEqual(classify_ip("64:ff9b::127.0.0.1", snap, checker, policy, "registry.npmjs.org", 443, now=105.0).reason, "non_overridable_block")
        self.assertEqual(classify_ip("64:ff9b::10.0.0.1", snap, checker, policy, "registry.npmjs.org", 443, now=105.0).reason, "nat64_wkp_embedded_denied")

        # NAT64 WKP disabled when ipv6_only_nat64=False
        snap_no_nat = _make_snapshot(ipv6_only_nat64=False)
        self.assertEqual(classify_ip("64:ff9b::1.1.1.1", snap_no_nat, checker, policy, "registry.npmjs.org", 443, now=105.0).reason, "nat64_wkp_disabled")

        # NAT64 NSP: denies embedded non-global, allows embedded global + IPv6 FIB match
        self.assertEqual(classify_ip("2606:4700:64::10.0.0.1", snap, checker, policy, "registry.npmjs.org", 443, now=105.0).reason, "nat64_nsp_embedded_denied")
        self.assertTrue(classify_ip("2606:4700:64::1.1.1.1", snap, checker, policy, "registry.npmjs.org", 443, now=105.0).allow)

        # High half-space v4 + v6 + split-tunnel VPN mismatch
        self.assertTrue(classify_ip("151.101.1.69", snap, checker, policy, "registry.npmjs.org", 443, now=105.0).allow)
        self.assertTrue(classify_ip("2801:1b8:10::c", snap, checker, policy, "registry.npmjs.org", 443, now=105.0).allow)
        v_vpn = classify_ip("151.101.1.70", snap, checker, policy, "registry.npmjs.org", 443, now=105.0)
        self.assertFalse(v_vpn.allow)
        self.assertFalse(v_vpn.hard_fail)
        self.assertEqual(v_vpn.reason, "route_mismatch")

        # Default clock path (now=None)
        snap_live = _make_snapshot(captured_at=1e12)
        self.assertEqual(classify_ip("1.1.1.1", snap_live, checker, policy, "registry.npmjs.org", 443).reason, "stale_host_view")

    def test_filter_dns_answers_rule3_aggregation(self) -> None:
        snap = _make_snapshot()
        policy = _make_policy()
        checker = _StubRouteChecker({
            "1.1.1.1": _route_v4(),
            "9.9.9.9": _route_v4(dst_len=24, gateway="10.0.0.1", oif=9),
        })

        # Empty answer set
        ips, err = filter_dns_answers([], snap, checker, policy, "registry.npmjs.org", 443, now=105.0)
        self.assertEqual(ips, [])
        self.assertEqual(err, "dns_no_answers")

        # Mixed with hard_fail (RFC1918) -> DENY ALL
        ips, err = filter_dns_answers(["1.1.1.1", "10.0.0.1"], snap, checker, policy, "registry.npmjs.org", 443, now=105.0)
        self.assertEqual(ips, [])
        self.assertEqual(err, "not_global_unicast")

        # Mixed with soft route_mismatch -> drops mismatched answer and keeps passing (deduped, OS order)
        ips, err = filter_dns_answers(
            ["9.9.9.9", "1.1.1.1", "::ffff:1.1.1.1"],
            snap,
            checker,
            policy,
            "registry.npmjs.org",
            443,
            now=105.0,
        )
        self.assertEqual(ips, [ipaddress.IPv4Address("1.1.1.1")])
        self.assertIsNone(err)

        # All answers route-mismatched -> empty + route_mismatch
        ips, err = filter_dns_answers(["9.9.9.9"], snap, checker, policy, "registry.npmjs.org", 443, now=105.0)
        self.assertEqual(ips, [])
        self.assertEqual(err, "route_mismatch")

        # Over-limit DNS answer set refused outright (never truncated to hide trailing forbidden IP!)
        over_limit = ["1.1.1.1"] * 32 + ["127.0.0.1"]
        ips, err = filter_dns_answers(over_limit, snap, checker, policy, "registry.npmjs.org", 443, now=105.0)
        self.assertEqual(ips, [])
        self.assertEqual(err, "dns_too_many_answers")


class SharedRule4ConformanceCorpusTests(unittest.TestCase):
    """Verify Python oc_egress.policy matches every vector in oc_egress/conformance/rule4_vectors.json."""

    def test_shared_rule4_json_conformance_vectors(self) -> None:
        import json
        from pathlib import Path

        corpus_path = Path(__file__).resolve().parents[1] / "oc_egress" / "conformance" / "rule4_vectors.json"
        corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
        self.assertEqual(corpus["schema_version"], 1)
        self.assertGreaterEqual(len(corpus["classify_ip_cases"]), 10)
        self.assertGreaterEqual(len(corpus["filter_dns_cases"]), 2)

        class _StaticRouteChecker:
            def __init__(self, route: RouteLookupResult | None) -> None:
                self._route = route

            def check_route(self, _ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> RouteLookupResult | None:
                return self._route

        class _MapRouteChecker:
            def __init__(self, mapping: dict[str, RouteLookupResult]) -> None:
                self._mapping = mapping

            def check_route(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> RouteLookupResult | None:
                return self._mapping.get(str(ip))

        for case in corpus["classify_ip_cases"]:
            with self.subTest(classify_case=case["name"]):
                snap = HostSnapshot.from_dict(case["snapshot"])
                route = None if case["route"] is None else RouteLookupResult.from_dict(case["route"])
                permits = tuple(
                    IntranetPermit(
                        hostname=p["hostname"],
                        cidrs=tuple(ipaddress.ip_network(c, strict=False) for c in p["cidrs"]),
                        ports=frozenset(p["ports"]),
                        expires_at=p["expires_at"],
                    )
                    for p in case["permits"]
                )
                operator_deny = tuple(
                    ipaddress.ip_network(c, strict=False) for c in case.get("operator_deny_cidrs", ())
                )
                policy = EgressPolicy(
                    mode="registries-only",
                    allowlist=StepAllowlist(
                        "conformance", frozenset({case["hostname"]}), frozenset({case["port"]})
                    ),
                    intranet_permits=permits,
                    operator_deny_cidrs=operator_deny,
                    max_snapshot_age_s=case.get("max_snapshot_age_s", 120.0),
                )
                verdict = classify_ip(
                    case["ip"],
                    snap,
                    _StaticRouteChecker(route),
                    policy,
                    hostname=case["hostname"],
                    port=case["port"],
                    now=case["now"],
                )
                self.assertEqual(verdict.allow, case["expected_allow"])
                self.assertEqual(verdict.hard_fail, case["expected_hard_fail"])
                self.assertEqual(verdict.reason, case["expected_reason"])

        for case in corpus["filter_dns_cases"]:
            with self.subTest(dns_case=case["name"]):
                snap = HostSnapshot.from_dict(case["snapshot"])
                route_map = {k: RouteLookupResult.from_dict(v) for k, v in case["routes"].items()}
                policy = EgressPolicy(
                    mode="registries-only",
                    allowlist=StepAllowlist(
                        "conformance", frozenset({case["hostname"]}), frozenset({case["port"]})
                    ),
                )
                ips, err = filter_dns_answers(
                    case["answers"],
                    snap,
                    _MapRouteChecker(route_map),
                    policy,
                    hostname=case["hostname"],
                    port=case["port"],
                    now=case["now"],
                )
                self.assertEqual([str(ip) for ip in ips], case["expected_ips"])
                self.assertEqual(err, case["expected_reason"])


if __name__ == "__main__":
    unittest.main()
