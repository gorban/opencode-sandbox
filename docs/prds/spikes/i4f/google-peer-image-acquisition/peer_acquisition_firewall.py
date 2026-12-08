"""Render the guest-only nftables output policy for one OCI acquisition.

The run package must independently verify the exact origin IP set against the
CONNECT map and the proxy listener against the endpoint pin. It must install
and verify the policy in the network namespace that emits the packets, check
that Podman and its helpers retain the pinned guest socket UIDs (including
across user namespaces), and exclude other users or inherited sockets using
those UIDs. The dedicated accounts, namespace configuration and rules must
remain under fixture custody until their processes and sockets are reaped.
The renderer has no access to that runtime evidence.
"""

import ipaddress


_MAX_UID = 2**32 - 2
_MAX_ORIGINS = 16 * 8
_GLOBAL_UNICAST_V6 = ipaddress.IPv6Network("2000::/3")
_LOOPBACK_V4 = "127.0.0.0/8"


def _numeric_address(pin: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if type(pin) is not str or not 1 <= len(pin) <= 39 or "%" in pin:
        raise ValueError("Invalid numeric address pin")
    try:
        address = ipaddress.ip_address(pin)
    except ValueError:
        raise ValueError("Invalid numeric address pin") from None
    if str(address) != pin:
        raise ValueError("Noncanonical numeric address pin")
    return address


def _public_origin(pin: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    address = _numeric_address(pin)
    if not address.is_global or address.is_multicast or address.is_reserved:
        raise ValueError("Nonpublic origin address")
    if isinstance(address, ipaddress.IPv6Address) and (
        address not in _GLOBAL_UNICAST_V6
        or address.sixtofour is not None
        or address.teredo is not None
    ):
        raise ValueError("Nonpublic origin address")
    return address


def render_firewall(
    *,
    acquisition_uid: int,
    proxy_uid: int,
    proxy_address: str,
    proxy_port: int,
    origin_addresses: tuple[str, ...],
) -> str:
    """Return a complete nft file for a fresh dedicated table."""
    if any(type(uid) is not int or not 1 <= uid <= _MAX_UID for uid in (acquisition_uid, proxy_uid)):
        raise ValueError("Invalid acquisition or proxy UID")
    if acquisition_uid == proxy_uid:
        raise ValueError("Acquisition and proxy UIDs must be distinct")
    if type(proxy_port) is not int or not 1024 <= proxy_port <= 65535:
        raise ValueError("Invalid unprivileged proxy port")
    proxy = _numeric_address(proxy_address)
    if not isinstance(proxy, ipaddress.IPv4Address) or not proxy.is_loopback:
        raise ValueError("Proxy address must be IPv4 loopback")
    if type(origin_addresses) is not tuple or not 1 <= len(origin_addresses) <= _MAX_ORIGINS:
        raise ValueError("Invalid origin address count")
    origins = [_public_origin(pin) for pin in origin_addresses]
    if len(set(origins)) != len(origins):
        raise ValueError("Repeated origin address")

    original_tcp = "ct direction original ct state { new, established }"
    rules = [
        f'meta skuid {acquisition_uid} oifname "lo" ip saddr {_LOOPBACK_V4} '
        f"ip daddr {proxy} tcp dport {proxy_port} {original_tcp} accept",
        f"ip daddr {proxy} tcp dport {proxy_port} drop",
        f"meta skuid {acquisition_uid} drop",
        f'meta skuid {proxy_uid} oifname "lo" ip saddr {proxy} '
        f"ip daddr {_LOOPBACK_V4} tcp sport {proxy_port} ct direction reply ct state established accept",
    ]
    for origin in sorted(origins, key=lambda address: (address.version, int(address))):
        family = "ip" if origin.version == 4 else "ip6"
        rules.append(f"meta skuid {proxy_uid} {family} daddr {origin} tcp dport 443 {original_tcp} accept")
    rules.append(f"meta skuid {proxy_uid} drop")

    return "\n".join([
        "table inet oc_peer_acquisition {",
        "    chain output {",
        "        type filter hook output priority filter; policy accept;",
        *(f"        {rule}" for rule in rules),
        "    }",
        "}",
        "",
    ])
