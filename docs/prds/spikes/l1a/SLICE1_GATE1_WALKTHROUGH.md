# Gate 1 Design Walkthrough — PRD L1a Slice 1 (`oc_egress/`: Shared Policy Engine, Placement 4-D Host-View IPC & `registries-only` L7 Relay)

- **PRD:** [prd_l1a.md](../../prd_l1a.md) · **Spike findings:** [README.md](README.md) · **Upstream blocker:** [Dashboard Wave 0](../../prd_m.md#wave-0-egress-relay)
- **Scope of Slice 1 (production package `oc_egress/`):**
  - Delivers the shared live host-route address policy engine, Placement 4-D host-view IPC + Linux netlink backend (with a clean `HostViewBackend` port for macOS `PF_ROUTE`), confined `registries-only` L7 HTTP `CONNECT` / TLS-SNI-verified relay (with optional explicit per-step plain-HTTP-to-HTTPS upgrade), untrusted sandbox loopback shim, socket-family seccomp profile generator, container/build launch helpers, and offline + real-Podman canary test suite.
  - **Untouched seams in Slice 1A:** Does **not** modify `oc-sandbox`, `oc-bridge.py`, `oc_controller.py`, or `tools/dashboard/box.py`. Integration into `tools/dashboard/box.py` lands cleanly in Slice 1B after PR #235 merges; Slice 2 adds the Option E `TUN` + `gVisor netstack` L3/L4 front-end for `interactive` agent pods over the exact same `oc_egress/` policy engine and host-view IPC.
- **Module Home & Coverage Target:** New root package `oc_egress/` (pure Python 3 stdlib, zero external runtime dependencies), registered in `tools/ci/run.py` and SonarCloud coverage with **100.0% statement and 100.0% branch coverage** (`coverage==7.11.0`, `COVERAGE_CORE=pytrace`), `0` Sonar violations, Cognitive Complexity `<= 15`, non-self params `<= 13`.

## 1. Locked Operator Decisions Reflected Here

| Decision | Selected Resolution | How Slice 1 Implements It |
|---|---|---|
| **1. Architecture** | **Option E** (Shared Live Policy Engine: Slice 1 L7 proxy for `registries-only`/`managed`; Slice 2 `TUN` + `gVisor netstack` for `interactive` pods) | Slice 1 builds the shared `oc_egress/policy.py` + `oc_egress/host_view.py` engine and the L7 `CONNECT`/SNI front-end (`oc_egress/relay.py` + `oc_egress/shim.py`). |
| **1a. Interim filter** | **I-C** (No throwaway interim `pasta` filter; ship permanent seccomp with Option E) | No `pasta`/`nftables` code; permanent socket-family seccomp generator in `oc_egress/seccomp.py`. |
| **4. Placement** | **4-A with automatic 4-D fallback** (Spike Probe 1 proved SELinux Enforcing blocks `container_t` using a passed host `netlink_route_socket` with `EACCES` -> **4-D activated**) | Confined relay container on `--network=pasta:-T,none,-U,none,--no-map-gw,--map-guest-addr,none` (`--read-only`, `--cap-drop=ALL`, `no-new-privileges`) with an isolated container-bound control UDS connected by the host-view helper. |
| **4b. Multi-uplink routes** | **Strict comparison first** (equivalence only if spike later proves safe) | Strict `(type == UNICAST, dst_len == 0, table, gateway, oif)` match against public reference pair per address family (`RTM_F_FIB_MATCH` + `RTA_UID`). |
| **5. Host-service permits** | **Allow** via dedicated per-permit forwarder | Relay never dials any host address; permit schema reserves host-service permits for dedicated forwarders (not wired into `registries-only`). |
| **9. `managed` tier** | **`none` default**; `registries-only` or `public-internet` by explicit operator grant | Policy model enforces `none` default and requires explicit allowlist/grant objects; `raw-container-mount` remains forbidden. |
| **10. `public-internet` ports** | **TCP 80/443 + UDP 443 + ICMP echo** default; others by permit | Policy engine enforces explicit per-policy allowed TCP ports (`{443}` default for `registries-only`, `{80, 443}` for HTTP-enabled steps). |
| **11. Permit model** | **Operator config first + trusted UI Approval Inbox** (Wave 1) | Slice 1 accepts immutable host-compiled `EgressPolicy` / `StepAllowlist` configs and lease-bound `<1s` revocation signals over the control UDS. |
| **12. Dashboard boxes** | **Per-step `registries-only` allowlist** | Each dashboard step passes an exact lowercase hostname+port allowlist (e.g., `resolve` gets npm registry only; `browsers` gets browser CDN only). |
| **13. Registry mirror/cache** | **One combined component with an opt-in caching mode** | `EgressPolicy.cache_mode` defaults to `"disabled"` (strictly stateless/read-only container in Slice 1); caching mode is rejected until its dedicated Gate 1 review under `prd_l` Tier 1. |

## 2. Trust Boundaries & Topology (Placement 4-D)

```mermaid
flowchart LR
    subgraph SB["Untrusted Sandbox / Build RUN (--network=none, MCS s0:cX,cY, Socket-Family Seccomp)"]
        TOOL["Tool / npm / podman build RUN\n(ifaces == ['lo'], no DNS, no route)"]
        SHIM["oc_egress/shim.py\n127.0.0.1:<port> -> /run/egress/relay.sock\n(untrusted, holds zero secrets/policy)"]
        TOOL -->|"HTTP_PROXY / HTTPS_PROXY"| SHIM
    end

    subgraph REL["Confined Relay Container (container_t:s0:cX,cY, RO root, --cap-drop=ALL, no host lo)"]
        RLY["oc_egress/relay.py\nStrict HTTP/1.1 + Per-Step Allowlist\n+ Rule 4 Policy + TLS Verify + ClientHello SNI Bind"]
        POL["oc_egress/policy.py\n(shared address-policy engine)"]
        RLY --> POL
    end

    subgraph HOST["Trusted Workstation Host (unconfined_t; zero secrets in relay)"]
        HV["oc_egress/host_view.py\nNETLINK_ROUTE (RTM_GETADDR + RTM_GETROUTE RTM_F_FIB_MATCH)\n+ Multicast Addr/Route Watcher + Lease Revoker"]
    end

    SHIM -->|"Bind-mounted /run/egress/relay.sock\n(relay :rw,Z | sandbox :ro, same MCS)"| RLY
    HV -->|"Host connects into /run/egress-ctrl/hostview.sock\n(mounted ONLY in relay :rw,Z, 0600, NEVER in sandbox)"| RLY
    RLY -->|"Pinned-IP Dial (IPV6_V6ONLY=1)\nPhase 1: Host-CA TLS Verify -> Phase 2: SNI-Bound Tunnel"| UP["Allowed Registry Host (443)"]
```

### Trust-Boundary Invariants

1. **Sandbox (`--network=none`) has zero route, zero DNS, zero non-IP sockets:**
   - Interfaces are strictly `["lo"]`.
   - Seccomp profile allows `socket`/`socketpair` ONLY for exact 64-bit `arg0 in {AF_UNIX(1), AF_INET(2), AF_INET6(10), AF_NETLINK(16)}` and denies `io_uring_setup`/`enter`/`register` and `keyctl`/`add_key`/`request_key` with `EPERM`.
   - Sandbox mounts ONLY the sandbox socket directory (`:ro`, never `:Z`) with the instance's MCS pair `s0:cX,cY`. Cross-instance sandboxes (`s0:cA,cB`) receive kernel SELinux `EACCES`.
   - Sandbox NEVER mounts the control socket directory (`/run/egress-ctrl`).
2. **Confined Relay Container cannot touch host loopback, host filesystem, or sibling instances:**
   - Runs `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--network=pasta:-T,none,-U,none,--no-map-gw,--map-guest-addr,none`, socket-family seccomp, and per-instance MCS `s0:cX,cY`.
   - Holds zero credentials/secrets and no raw `NETLINK_ROUTE` socket (Spike Probe 1 confirmed SELinux blocks it anyway).
   - Cannot reach host `127.0.0.1` services or other instances' published ports.
3. **Host-View Helper is authoritative and fail-closed:**
   - Runs on the trusted host (`unconfined_t` on Linux; native process on macOS) and connects *into* the relay's container-bound control socket (`0600`).
   - Serves live host interface addresses (`RTM_GETADDR`, including `IFA_F_TEMPORARY`/`IFA_F_DEPRECATED`), connected prefixes, NAT64 `PREF64` state, and synchronous per-IP `RTM_GETROUTE` (`RTM_F_FIB_MATCH` + `RTA_UID=os.getuid()`) lookups.
   - If the control socket drops, times out (`>2.0s`), returns malformed JSON, or the snapshot is older than `MAX_SNAPSHOT_AGE_S` (`10.0s`), the relay immediately refuses all new requests and closes active streams.
4. **Zero MITM + Zero Shared-CDN SNI Smuggling (`registries-only`):**
   - For `CONNECT host:443`:
     - **Phase 1 (Host-CA TLS Proof):** Relay connects to `(pinned_ip, 443)`, executes a full TLS handshake with `ssl.create_default_context()` (`check_hostname=True`, `server_hostname=host`), and closes the probe socket. Self-signed, expired, or hostname-mismatched certificates fail closed before a single sandbox byte is sent.
     - **Phase 2 (ClientHello SNI-Bound Pinned Tunnel):** Relay opens the pinned TCP socket to `(pinned_ip, 443)`, sends `HTTP/1.1 200 Connection Established\r\n\r\n`, reads the sandbox's initial TLS `ClientHello` record (bounded to `16 KiB` / `5.0s`), parses the TLS Server Name Indication (`SNI`, extension `0x0000`), and verifies `client_sni == host` (case-insensitive exact match, single `host_name` entry, no trailing garbage/smuggled second extension) **before** forwarding that `ClientHello` byte-for-byte upstream.
     - If `client_sni` is missing or != `host`, the relay closes both sockets without sending a single sandbox byte upstream! This closes the shared-CDN bypass (`CONNECT registry.npmjs.org:443` + `SNI: other-tenant.example`) with zero TLS MITM and zero sandbox CA certs.

## 3. Pseudocode Walkthrough

### 3.1 Module Layout (`oc_egress/`)

| File | Responsibility |
|---|---|
| `oc_egress/__init__.py` | Public API exports and constants. |
| `oc_egress/config.py` | Immutable dataclasses (`StepAllowlist`, `EgressPolicy`, `RelayLimits`, `HostSnapshot`, `RouteLookupResult`), strict validation (lowercase DNS hostnames, no IP literals in `registries-only`, `cache_mode == "disabled"` guard). |
| `oc_egress/policy.py` | Pure-function shared address-policy engine (Rule 4.1–4.5, NAT64 `64:ff9b::/96` & RFC 6052 `PREF64` unwrapping, `::ffff:0:0/96` canonicalization, IANA global-unicast classification, strict Rule 4.3b reference-route comparison, multi-answer aggregation). |
| `oc_egress/host_view.py` | `HostViewBackend` protocol + `LinuxNetlinkHostView` (`RTM_GETADDR`, `RTM_GETROUTE` with `RTM_F_FIB_MATCH` & `RTA_UID`, multicast change watcher for `RTMGRP_IPV4_IFADDR`/`IPV6_IFADDR`/`IPV4_ROUTE`/`IPV6_ROUTE`, RFC 7050 `ipv4only.arpa` NAT64 detection) + control-IPC client server loop. |
| `oc_egress/control_ipc.py` | Bounded newline-delimited JSON RPC framing (`max_line=65536`, strict closed keys, `2.0s` timeout, fail-closed staleness check, `revoke` push notification). |
| `oc_egress/tls_inspect.py` | Pure-stdlib TLS `ClientHello` record parser (validates TLS record header `0x16`, handshake type `0x01`, extracts exact SNI `host_name` list, rejects malformed/truncated/multi-SNI/non-ClientHello payloads) + Phase 1 pinned-IP TLS verifier. |
| `oc_egress/relay.py` | Confined L7 proxy server (strict HTTP/1.1 parser, `CONNECT` handler with Phase 1 + Phase 2 SNI-bound tunnel, optional explicit per-step `GET`/`HEAD` HTTP->HTTPS fetch upgrade, uniform Rule 10 refusal + timing floor, bounded connection/idle/byte caps, `ActiveStreamRegistry` `<1s` revocation, structured payload-free audit log). |
| `oc_egress/shim.py` | Minimal untrusted loopback TCP -> Unix socket byte forwarder (`127.0.0.1:<port>` -> `/run/egress/relay.sock`) with bounded connections and idle timeout. |
| `oc_egress/seccomp.py` | Derives socket-family seccomp profile from host `/usr/share/containers/seccomp.json` (regular-file `O_NOFOLLOW` read, schema validation matching `oc-sandbox`, exact 64-bit `SCMP_CMP_EQ` socket allowlist, `io_uring_*` + keyring `EPERM`). |
| `oc_egress/launcher.py` | Builds hardened Podman args for relay container, `--network=none` sandbox container (per-instance MCS `s0:cX,cY`), and `podman build --pull=never --network=ns:<SandboxKey>`, plus startup preflight runner and exact-ID teardown. |

### 3.2 Normal Flow (`handle_client_conn` in `oc_egress/relay.py`)

```text
function handle_client_conn(client_sock, relay_state):
    started_at = monotonic()
    if not relay_state.is_active():                    # revoked or host-view disconnected
        return send_uniform_refusal(client_sock, started_at, reason="relay_inactive")

    if not relay_state.acquire_conn_slot():            # max_concurrent_conns (default 64)
        return send_uniform_refusal(client_sock, started_at, reason="conn_limit")

    relay_state.streams.register(client_sock)
    try:
        req = parse_strict_http11_head(client_sock, max_line=4096, max_headers=16384, max_header_count=64)
            # Rejects: non-CRLF, obs-fold, ctl chars, duplicate Host, CL+TE, Upgrade,
            # unexpected HTTP version, or pipelined trailing bytes on CONNECT.
        if req.error:
            return send_uniform_refusal(client_sock, started_at, reason=req.error)

        if req.method == "CONNECT":
            return handle_connect(client_sock, req, relay_state, started_at)
        elif req.method in ("GET", "HEAD") and relay_state.policy.allow_http_get_upgrade:
            return handle_http_upgrade_fetch(client_sock, req, relay_state, started_at)
        else:
            return send_uniform_refusal(client_sock, started_at, reason="method_denied")
    finally:
        relay_state.streams.unregister_and_close(client_sock)
        relay_state.release_conn_slot()


function handle_connect(client_sock, req, relay_state, started_at):
    host, port = parse_strict_authority(req.target, req.host_header)
        # Rejects IP literals (v4/v6), uppercase normalized to lowercase, userinfo, path, query,
        # fragment, port outside 1..65535, Host header mismatch, or any CL/TE header.
    if host is None or not relay_state.policy.is_allowed_host_port(host, port):
        return send_uniform_refusal(client_sock, started_at, reason="host_or_port_denied")

    pinned_ip = resolve_and_classify_all(host, port, relay_state)
        # 1. Requires fresh HostSnapshot (age <= MAX_SNAPSHOT_AGE_S) from control IPC.
        # 2. Resolves all A/AAAA answers via getaddrinfo(host, port, SOCK_STREAM).
        # 3. For EVERY answer:
        #      - Run policy.classify_ip(ip, snapshot, route_rpc, policy, hostname=host, port=port)
        #      - If ANY answer fails static/host/on-link/NAT64/IANA/operator-deny -> DENY ALL!
        #      - If an answer fails ONLY Rule 4.3b route check (e.g. ENETUNREACH on v4-only host),
        #        drop that answer and continue checking remaining answers.
        # 4. If no passing answers remain -> return None.
    if pinned_ip is None:
        return send_uniform_refusal(client_sock, started_at, reason="address_or_route_denied")

    # Phase 1: Verify upstream TLS certificate & hostname against host trust store BEFORE any sandbox byte
    if not verify_upstream_tls(pinned_ip, port, server_hostname=host, timeout=5.0,
                               cafile=relay_state.cafile):
        return send_uniform_refusal(client_sock, started_at, reason="upstream_tls_failed")

    # Re-check lease & host-view freshness immediately before opening tunnel socket
    if not relay_state.is_active():
        return send_uniform_refusal(client_sock, started_at, reason="relay_inactive")

    # Open pinned TCP connection (IPV6_V6ONLY=1 for IPv6, TCP_NODELAY)
    up_sock = connect_pinned_ip(pinned_ip, port, timeout=5.0)
    if up_sock is None:
        return send_uniform_refusal(client_sock, started_at, reason="upstream_connect_failed")

    relay_state.streams.register(up_sock)
    try:
        # Signal tunnel ready, then read & validate sandbox TLS ClientHello SNI BEFORE forwarding
        client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        first_record = read_tls_client_hello_bounded(client_sock, max_bytes=16384, timeout=5.0)
        sni = extract_strict_sni(first_record)
        if sni is None or sni.lower() != host:
            relay_state.audit(host=host, port=port, verdict="deny", reason="sni_mismatch")
            return  # Closes both sockets; ZERO sandbox bytes forwarded to upstream!

        relay_state.audit(host=host, port=port, verdict="allow", reason="connect_sni_verified")
        up_sock.sendall(first_record)
        splice_bounded_bidirectional(
            client_sock, up_sock,
            idle_timeout=relay_state.limits.idle_timeout_s,
            max_bytes=relay_state.limits.max_bytes_per_conn,
            stop_event=relay_state.revoked_event,
        )
    finally:
        relay_state.streams.unregister_and_close(up_sock)
```

### 3.3 Shared Address-Policy Engine (`classify_ip` in `oc_egress/policy.py`)

```text
function classify_ip(raw_ip, snapshot, route_checker, policy, hostname, port):
    if snapshot is None or snapshot.is_stale(now(), policy.max_snapshot_age_s):
        return Verdict(ALLOW=False, hard_fail=True, reason="stale_host_view")

    ip = canonicalize_ip(raw_ip)                       # Unwraps ::ffff:0:0/96 -> IPv4Address
    if ip in NON_OVERRIDABLE_BLOCKS:
        # IPv4: 0/8, 127/8, 169.254/16, 224/4, 240/4
        # IPv6: ::/128, ::1/128, fe80::/10, ff00::/8, ::/96, 2002::/16, 2001::/32, 64:ff9b:1::/48
        return Verdict(ALLOW=False, hard_fail=True, reason="non_overridable_block")

    if ip in snapshot.host_ips:                        # Includes TEMPORARY & DEPRECATED SLAAC
        return Verdict(ALLOW=False, hard_fail=True, reason="host_self_ip")

    if any(ip in net for net in policy.operator_deny_cidrs):
        return Verdict(ALLOW=False, hard_fail=True, reason="operator_deny_cidr")

    # Operator intranet permits (never override non_overridable_blocks, host_self_ip, or operator_deny_cidrs)
    if policy.matches_intranet_permit(hostname, ip, port):
        return Verdict(ALLOW=True, hard_fail=False, reason="intranet_permit")

    if any(ip in prefix for prefix in snapshot.host_and_onlink_prefixes):
        return Verdict(ALLOW=False, hard_fail=True, reason="host_or_onlink_prefix")

    # Rule 4.4: NAT64 well-known (64:ff9b::/96) & discovered network-specific PREF64 (RFC 6052)
    if ip.version == 6:
        if ip in WELL_KNOWN_NAT64:
            if not snapshot.ipv6_only_nat64:
                return Verdict(ALLOW=False, hard_fail=True, reason="nat64_wkp_disabled")
            embedded_v4 = extract_rfc6052_v4(ip, prefix_len=96)
            return classify_ip(embedded_v4, snapshot, route_checker, policy, hostname, port)
        for pref64 in snapshot.network_specific_pref64s:
            if ip in pref64:
                embedded_v4 = extract_rfc6052_v4(ip, prefix_len=pref64.prefixlen)
                v4_verdict = classify_ip(embedded_v4, snapshot, route_checker, policy, hostname, port)
                if not v4_verdict.allow:
                    return Verdict(ALLOW=False, hard_fail=True, reason="nat64_nsp_embedded_denied")

    if not is_iana_globally_reachable_unicast(ip):
        return Verdict(ALLOW=False, hard_fail=True, reason="not_global_unicast")

    # Rule 4.3b: Strict kernel FIB lookup via host-view RPC (RTM_GETROUTE + RTM_F_FIB_MATCH + RTA_UID)
    route = route_checker.check_route(ip)
    if route is None or route.error:
        return Verdict(ALLOW=False, hard_fail=False, reason="route_unreachable")   # Rule 3 family-drop eligible
    ref = snapshot.reference_route_for(ip)             # Half-space reference (v4: <128/8 vs >=128/8; v6: <2800:: vs >=2800::)
    if ref is None or not routes_match_strict(route, ref):
        # Strict match: route.type == "UNICAST", route.has_gateway, route.dst_len == 0,
        # and (route.table, route.gateway, route.oif) == (ref.table, ref.gateway, ref.oif).
        return Verdict(ALLOW=False, hard_fail=False, reason="route_mismatch")

    return Verdict(ALLOW=True, hard_fail=False, reason="allowed_public_default")
```

### 3.4 Uniform Refusal (Rule 10)

```text
function send_uniform_refusal(client_sock, started_at, reason):
    relay_state.audit(verdict="deny", reason=reason)   # Trusted log ONLY (never sent to sandbox)
    # Pad response time to a small uniform floor (e.g., 25ms) so instant allowlist rejection
    # cannot be trivially distinguished from DNS NXDOMAIN / route refusal.
    remaining = relay_state.limits.refusal_floor_s - (monotonic() - started_at)
    if remaining > 0:
        sleep(remaining)
    client_sock.sendall(
        b"HTTP/1.1 403 Forbidden\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"Content-Length: 14\r\n"
        b"Connection: close\r\n\r\n"
        b"egress denied\n"
    )
```

### 3.5 Failure & Recovery Paths

| Failure Scenario | Behavior & Recovery |
|---|---|
| **Host-view helper crashes or control UDS disconnects** | Relay catches EOF / `BrokenPipeError` on control UDS -> sets `revoked_event`, closes every active stream in `<1s`, and refuses all new requests with uniform `403`. No fail-open possible. |
| **Host network / VPN / SLAAC changes mid-session** | Linux netlink multicast listener (`RTMGRP_IPV4_IFADDR`, `RTMGRP_IPV6_IFADDR`, `RTMGRP_IPV4_ROUTE`, `RTMGRP_IPV6_ROUTE`) triggers an immediate `HostSnapshot` refresh pushed over the control UDS AND re-checks every active tunnel's `pinned_ip`; any newly disallowed active tunnel is closed immediately (`<1s`). |
| **Host-view snapshot goes stale (`>10s` without heartbeat/refresh)** | `classify_ip()` fails closed with `stale_host_view`; relay refuses all new requests until a fresh snapshot arrives. |
| **Relay container crashes or is killed** | Sandbox's `/run/egress/relay.sock` returns `ECONNREFUSED`; sandbox has `--network=none` so zero traffic can escape. Launcher cleans up by exact container ID. |
| **Malformed/partial netlink dump or unreadable `/usr/share/containers/seccomp.json`** | Host-view / launcher refuses startup before creating the sandbox container. |
| **Lease or permit revoked (`oc_controller` / launcher `revoke`)** | Host sends `{"op": "revoke"}` over control UDS -> relay sets `revoked_event` and closes all active sockets in `<1s`, returning uniform `403` for any subsequent request. |
| **Client sends `CONNECT` to allowed host then sends mismatched TLS SNI or non-TLS bytes** | Phase 2 `extract_strict_sni` rejects -> both sockets closed before any sandbox byte is transmitted upstream. |
| **Upstream presents self-signed / expired / mismatched cert** | Phase 1 `verify_upstream_tls` fails -> uniform `403`, zero sandbox bytes sent. |
| **Sandbox process floods connections or bytes** | `max_concurrent_conns` (64), `max_bytes_per_conn` (default 512 MiB configurable per step), `idle_timeout_s` (60s), and `head_timeout_s` (5s) bound relay FDs and memory. |

## 4. Open Implementation Choices Proposed for Gate 1 Review

1. **ClientHello SNI binding in Phase 2 (`CONNECT`):** Recommended **ON by default** for `registries-only` (rejects missing SNI, non-TLS payloads, or SNI != `CONNECT` host before forwarding any sandbox byte). Trade-off: requires standard TLS ClientHello (compatible with Node/npm, Python/pip/uv, curl, git, Chromium, apt-https, Playwright); explicitly blocks non-TLS protocols smuggled over port 443.
2. **Phase 1 TLS probe caching TTL:** Should Phase 1 host-CA TLS verification run on **every `CONNECT`** (simplest, zero cache state, ~30–80ms per connection) or cache `(host, pinned_ip, port)` for a short bounded window (e.g., `60s`, invalidated on any host-view change)? **Proposed:** verify on **every `CONNECT`** first in Slice 1 (zero cache staleness or cert-revocation window; revisit only if `npm install` latency benchmarks prove a short per-instance cache is needed).
3. **Plain HTTP (`GET`/`HEAD`) handling for `registries-only`:** **Proposed:** disabled by default (`allow_http_get_upgrade = False`); when explicitly enabled for a step (e.g., an apt mirror requiring `http://`), accept only `GET`/`HEAD` with zero request body, upgrade to verified HTTPS or re-frame strictly (`Accept-Encoding: identity`, `follow_redirects=False`, strip hop-by-hop headers, single request per upstream connection).
4. **Uniform refusal timing floor:** **Proposed:** `25ms` minimum floor on denials in production (`0ms` injectable in deterministic unit tests via `RelayLimits(refusal_floor_s=0.0)`), keeping unit tests fast while masking allowlist-vs-DNS timing differences in production.
5. **Control-IPC heartbeat interval vs staleness bound:** **Proposed:** host-view helper pushes a heartbeat/refresh every `3.0s` (and immediately on any netlink event); relay fails closed if `age > 10.0s`.

## 5. Verification & Test Plan (Gate 2 Criteria)

1. **Pure-Python unit & adversarial tests (`tests/test_oc_egress_*.py`, 100.0% statement + 100.0% branch coverage on `oc_egress/`):**
   - `test_oc_egress_policy.py`: Full bypass corpus — IPv4/IPv6 loopback, RFC1918, ULA, CGNAT, link-local, cloud metadata (`169.254.169.254`), multicast, unspecified, `::/96`, 6to4 (`2002::/16`), Teredo (`2001::/32`), `64:ff9b:1::/48`, `::ffff:127.0.0.1` unwrap, `64:ff9b::127.0.0.1` & `64:ff9b::10.0.0.1` & `64:ff9b::1.1.1.1` (both IPv4-host and IPv6-only-NAT64 modes), RFC 6052 network-specific `PREF64` (`/32`, `/40`, `/48`, `/56`, `/64`, `/96`), host SLAAC `TEMPORARY`/`DEPRECATED` IPs, on-link global IPv6 `/64` neighbour, split-tunnel VPN (`dst_len > 0` or different table/gw/oif), destination-selected table with its own `/0`, mixed-answer DNS (1 public + 1 private -> refuse all; 1 passing IPv4 + 1 `ENETUNREACH` IPv6 -> dial passing IPv4), operator permits (cannot override host/loopback/metadata), operator deny CIDRs, stale snapshot fail-closed.
   - `test_oc_egress_relay.py`: Strict HTTP/1.1 framing corpus (`CL+TE`, duplicate `Host`, obs-fold, bare LF, oversized line/headers, `Upgrade`, pipelined bytes after `CONNECT`), `registries-only` exact host/port allowlist, IP-literal rejection, DNS rebinding (pinned dial), Phase 1 self-signed/mismatched cert rejection (using ephemeral synthetic test CA!), Phase 2 ClientHello SNI mismatch & non-TLS payload rejection (asserting **0 bytes** reached upstream!), uniform `403` refusal parity (denied host == denied IP == NXDOMAIN == route fail), `<1s` revocation tearing down an active streaming tunnel, control-IPC disconnect fail-closed, connection & byte limits, payload-free audit log check.
   - `test_oc_egress_host_view.py`: Synthetic netlink packet parser tests (`RTM_NEWADDR`, `IFA_F_TEMPORARY`/`DEPRECATED`, `RTM_NEWROUTE` + `RTM_F_FIB_MATCH`, `NLMSG_ERROR`, `NLMSG_DONE`, partial/corrupt packets fail-closed), control-IPC framing/timeout/oversize tests, active-flow revocation on simulated network change.
   - `test_oc_egress_seccomp_launcher.py`: Seccomp profile derivation (regular-file FIFO/symlink refusal, schema guards, exact 64-bit `SCMP_CMP_EQ` rules, `io_uring_*` + keyring `EPERM`), launcher argument builder (verifies `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, `--network=pasta:-T,none,-U,none,--no-map-gw,--map-guest-addr,none`, per-instance MCS `s0:cX,cY`, control socket NEVER mounted in sandbox, `--network=none` on sandbox, `podman build --pull=never --network=ns:` flags).
2. **Real-Podman SELinux integration & canary tests (gated cleanly with exact-ID cleanup & pre/post inventory check):**
   - Positive control: unconfined host hits synthetic loopback & host-interface canary listeners.
   - Negative controls from `--network=none` sandbox via `shim.py` -> confined relay container:
     - Allowed synthetic TLS host (with host-trusted test CA) succeeds end-to-end.
     - Mismatched SNI to allowed host closes with 0 bytes reaching upstream.
     - Self-signed cert on allowed host returns uniform `403`.
     - Host loopback, host interface IP, RFC1918, `169.254.169.254`, and non-allowlisted names all return identical `403`.
     - Cross-MCS sandbox container gets `EACCES` on relay socket.
     - Preflight confirms `ifaces == ["lo"]`, `AF_VSOCK` / high-bits / `AF_PACKET` / `io_uring_setup` denied.
     - Rootless `podman build --pull=never --network=ns:<SandboxKey>` succeeds for allowed host and fails closed for disallowed/direct targets.
3. **Standard repository gates:** `git diff --check`, `tests/security.sh` (real Podman), `tools/ci/run.py tests` + `quality`, `coverage==7.11.0` (`COVERAGE_CORE=pytrace`) 100.0% stmt + branch on `oc_egress/`, SonarCloud Quality Gate `OK`, and Gate 2 reciprocal Security + General reviews.
