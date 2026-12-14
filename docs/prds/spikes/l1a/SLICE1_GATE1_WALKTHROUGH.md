# Gate 1 Design Walkthrough (R4) — PRD L1a Slice 1 (`oc_egress/`: Shared Policy Engine, Placement 4-D Host-View IPC & `registries-only` L7 Relay)

- **PRD:** [prd_l1a.md](../../prd_l1a.md) · **Spike findings:** [README.md](README.md) · **Upstream blocker:** [Dashboard Wave 0](../../prd_m.md#wave-0-egress-relay)
- **Revision:** R4 (makes production implementation strictly contingent on recording the Part 1 decisions in `docs/prds/prd_l1a.md` and completing required implementation reviews, aligning all architecture/placement claims with `prd_l1a.md`'s current undecided status).
- **Preconditions before production coding (`oc_egress/` Slice 1):**
  1. The operator's Part 1 decisions (`1`, `1a`, `4`, `4b`, `5`, `9`–`13`) must be formally recorded and merged in `docs/prds/prd_l1a.md` (scheduled as a dedicated PRD reconciliation PR once PR #235 merges so PR #299 creates zero conflict with PR #235).
  2. This Gate 1 walkthrough must clear Security and General reciprocal reviews before any `oc_egress/` production code is written; Gate 2 reviews and full test/coverage/SonarCloud gates apply before merging any implementation PR.
- **Scope of Slice 1 (proposed production package `oc_egress/`, contingent on the preconditions above):**
  - Delivers the shared live host-route address policy engine, Placement 4-D symlink-safe control-UDS IPC + dual-socket Linux netlink backend (defining a `HostViewBackend` port for a future macOS `PF_ROUTE` backend; Linux-only qualification in Slice 1), confined `registries-only` L7 HTTP `CONNECT` / TLS-SNI-verified relay (with ECH rejection and optional explicit per-step HTTPS-only upgrade), untrusted sandbox loopback shim, socket-family seccomp profile generator, container/build launch helpers, and offline + real-Podman canary test suite.
  - **Untouched seams in Slice 1A:** Does **not** modify `oc-sandbox`, `oc-bridge.py`, `oc_controller.py`, or `tools/dashboard/box.py`. Integration into `tools/dashboard/box.py` lands cleanly in Slice 1B after PR #235 merges and the decision record is merged; any Slice 2 transparent L3/L4 front-end for `interactive` agent pods requires its own Gate 1 review after the decision record merges.
- **Module Home, CI & Coverage Registration Plan:**
  - New root package `oc_egress/` (pure Python 3 stdlib, zero external runtime dependencies), **100.0% statement and 100.0% branch coverage** (`coverage==7.11.0`, `COVERAGE_CORE=pytrace`), `0` Sonar violations, Cognitive Complexity `<= 15`, non-self params `<= 13`.
  - Exact Slice 1A CI/coverage files updated (coordinated with CI/coverage owners per `docs/prds/README.md`):
    1. `tools/ci/run.py` — register `oc_egress` test suites in `SUITES`, `oc_egress/*.py` in `PYTHON_FILES`, and `oc_egress` in `validate_scope()` `scopes`.
    2. `tests/test_ci.py` — update portable CI suite inventory expectations.
    3. `tools/ci/core_coverage.py` — register `PACKAGES["oc_egress"]` with its dedicated unit suites.
    4. `tools/ci/sonar-project.properties` (and `.sonarcloud.properties` parity check) — ensure `oc_egress/` is measured at `100.0%` coverage with zero exclusion entries.

## 1. Proposed Slice 1 Alignment & Pending `prd_l1a.md` Decision Record

`docs/prds/prd_l1a.md` is the authoritative source of record and currently marks all Part 1 decisions (`1`, `1a`, `4`, `4b`, `5`, `9`–`13`) as open `(decision needed)`. **No choice in the table below is recorded as decided yet, and no production `oc_egress/` implementation begins until those decisions are formally recorded in `docs/prds/prd_l1a.md` (after PR #235 merges) and Gate 1 clears.** Within those preconditions, Slice 1 stays strictly inside `prd_l1a.md`'s existing security ceilings and designs the shared `registries-only` foundation common to both `prd_l1a.md`'s Option A and the proposed Option E candidate:

| Decision in `prd_l1a.md` | Current PRD Status & Proposed Candidate (Undecided Until PRD PR Merges) | Proposed Slice 1 Boundary (Contingent on PRD Decision Record) |
|---|---|---|
| **1. Architecture** | Open in `prd_l1a.md`; proposed candidate: Option E (Slice 1 L7 proxy for `registries-only`/`managed`; Slice 2 `TUN` + userspace netstack for `interactive` pods). | Slice 1 builds ONLY the shared Rule 4 policy engine + `--network=none` L7 `registries-only` front-end (`oc_egress/`), common to both Option A and Option E. |
| **1a. Interim filter** | Open in `prd_l1a.md`; proposed candidate: skip throwaway interim `pasta` filter (`I-C`). | No `pasta`/`nftables` code in Slice 1; permanent socket-family seccomp generator in `oc_egress/seccomp.py`. |
| **4. Placement** | Open in `prd_l1a.md`; Spike Probe 1 demonstrated Placement 4-A fails under stock Fedora Silverblue SELinux Enforcing (`EACCES` on passed host `netlink_route_socket`), making Placement 4-D the viable Linux candidate. | Confined relay container on `--network=pasta:-T,none,-U,none,--no-map-gw,--map-guest-addr,none` (`--read-only`, `--cap-drop=ALL`, `no-new-privileges`) with an isolated container-bound control UDS authenticated via symlink-free `O_PATH` connect, mandatory positive `SO_PEERCRED` PID, and a per-launch nonce. |
| **4b. Multi-uplink routes** | Open in `prd_l1a.md`; proposed candidate: strict comparison first. | Strict reference-route comparison (`type == UNICAST`, `scope == RT_SCOPE_UNIVERSE`, `dst_len == ref.dst_len`, `(table, gateway, oif) == (ref.table, ref.gateway, ref.oif)`) with `RTM_F_FIB_MATCH` + `RTA_UID`. |
| **5. Host-service permits** | Open in `prd_l1a.md`; proposed candidate: dedicated per-permit forwarder. | Relay never dials any host address; host-service forwarders are out of Slice 1 scope. |
| **9. `managed` tier** | Open in `prd_l1a.md`; **recorded `prd_l1a.md:392` ceiling applies in Slice 1:** `none` by default, `registries-only` by explicit operator grant, **`public-internet` refused**. Any broader policy requires a dedicated `prd_l1a.md` amendment and separate security review before any code enables it. | Slice 1 enforces `none` default and `registries-only` grants only; `public-internet` and `raw-container-mount` remain forbidden in `managed`. |
| **10. `public-internet` ports** | Open in `prd_l1a.md`; proposed candidate: TCP 80/443 + UDP 443 + ICMP echo default. | Slice 1 implements `registries-only` TCP ports only (`{443}` default; explicit step allowlist only). |
| **11. Permit model** | Open in `prd_l1a.md`; proposed candidate: operator config first + trusted UI Approval Inbox (Wave 1). | Slice 1 accepts immutable host-compiled `EgressPolicy` / `StepAllowlist` configs and lease-bound `<1s` revocation signals over the control UDS. |
| **12. Dashboard boxes** | Open in `prd_l1a.md`; proposed candidate: per-step `registries-only` allowlist. | Each dashboard step passes an exact lowercase hostname+port allowlist (e.g., `resolve` gets npm registry only; `browsers` gets browser CDN only). |
| **13. Registry mirror/cache** | Open in `prd_l1a.md`; proposed candidate: combined component with opt-in caching mode. | `EgressPolicy.cache_mode` stays `"disabled"` (strictly stateless/read-only container in Slice 1); any caching mode is refused until its dedicated Gate 1 review under `prd_l` Tier 1. |

## 2. Trust Boundaries & Topology (Placement 4-D)

```mermaid
flowchart LR
    subgraph SB["Untrusted Sandbox / Build RUN (--network=none, MCS s0:cX,cY, Socket-Family Seccomp)"]
        TOOL["Tool / npm / podman build RUN\n(ifaces == ['lo'], no DNS, no route)"]
        SHIM["oc_egress/shim.py\n127.0.0.1:<port> -> /run/egress/relay.sock\n(untrusted, holds zero secrets/policy)"]
        TOOL -->|"HTTP_PROXY / HTTPS_PROXY"| SHIM
    end

    subgraph REL["Confined Relay Container (container_t:s0:cX,cY, RO root, --cap-drop=ALL, no host lo)"]
        RLY["oc_egress/relay.py\nStrict HTTP/1.1 + Per-Step Allowlist\n+ Rule 4 Policy + TLS Verify + ClientHello SNI/No-ECH Bind"]
        POL["oc_egress/policy.py\n(shared address-policy engine)"]
        RLY --> POL
    end

    subgraph HOST["Trusted Workstation Host (unconfined_t; zero secrets in relay)"]
        HV["oc_egress/host_view.py\nDual NETLINK_ROUTE sockets (req + mcast)\n+ O_PATH|O_NOFOLLOW + SO_PEERCRED + Launch Nonce"]
    end

    SHIM -->|"Bind-mounted /run/egress/relay.sock\n(relay :rw,Z | sandbox :ro, same MCS)"| RLY
    HV -->|"Host connects via /proc/self/fd/<O_PATH|O_NOFOLLOW>\ninto /run/egress-ctrl/hostview.sock (relay ONLY, 0600)"| RLY
    RLY -->|"Pinned-IP Dial (IPV6_V6ONLY=1)\nPhase 1: Host-CA TLSv1.2+ Verify -> Phase 2: SNI-Bound / No-ECH Tunnel"| UP["Allowed Registry Host (443)"]
```

### Trust-Boundary Invariants

1. **Sandbox (`--network=none`) has zero route, zero DNS, zero non-IP sockets:**
   - Interfaces are strictly `["lo"]`.
   - Seccomp profile (`oc_egress/seccomp.py`) validates `base["defaultAction"] == "SCMP_ACT_ERRNO"`, removes unconditional `socket`, `socketpair`, **and 32-bit `socketcall`**, allows `socket`/`socketpair` ONLY for exact 64-bit `SCMP_CMP_EQ` `arg0 in {AF_UNIX(1), AF_INET(2), AF_INET6(10)}` plus `socket()`-only exact 64-bit `arg0 == AF_NETLINK(16) AND arg2 == 0` (`NETLINK_ROUTE` only, closing both `NETLINK_AUDIT` protocol 9 and upper-32-bit `(1 << 32) | 9` smuggling), and explicitly denies `io_uring_setup`/`enter`/`register` and `keyctl`/`add_key`/`request_key` with `EPERM`.
   - Sandbox mounts ONLY the sandbox socket directory (`:ro`, never `:Z`) with the instance's MCS pair `s0:cX,cY`. Cross-instance sandboxes (`s0:cA,cB`) receive kernel SELinux `EACCES`.
   - Sandbox NEVER mounts the control socket directory (`/run/egress-ctrl`) or the relay's read-only nonce file.
2. **Confined Relay Container cannot touch host loopback, host filesystem, or sibling instances:**
   - Runs `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--network=pasta:-T,none,-U,none,--no-map-gw,--map-guest-addr,none`, socket-family seccomp, and per-instance MCS `s0:cX,cY`.
   - Holds zero credentials/secrets and no raw `NETLINK_ROUTE` socket (Spike Probe 1 confirmed SELinux blocks it anyway).
   - Cannot reach host `127.0.0.1` services or other instances' published ports.
3. **Symlink-Safe, Peer-Authenticated Control UDS (`SEC-P2-1`):**
   - Because `/run/egress-ctrl` is mounted `:rw,Z` into the relay container, a compromised relay could attempt to replace `hostview.sock` with a symlink to a host socket (e.g., Podman socket, `ssh-agent`, D-Bus, Wayland).
   - **Host side:** Opens the host-created `0o700` control directory with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, opens `hostview.sock` via `dir_fd` with `O_PATH | O_NOFOLLOW | O_CLOEXEC`, verifies `stat.S_ISSOCK(fstat(fd).st_mode)` and `fstat(fd).st_uid == os.getuid()`, connects strictly to `/proc/self/fd/<fd>`, and requires a strict positive `expected_relay_pid > 0` from `podman inspect --format '{{.State.Pid}}'` (failing closed if missing or `<= 0`), verifying `SO_PEERCRED` (`peer_uid == os.getuid()` AND `peer_pid == expected_relay_pid`).
   - **Relay side:** Reads a host-generated 256-bit per-launch `control_nonce` from a dedicated host directory mounted `:ro,Z` (carrying the relay's MCS label `s0:cX,cY`, file mode `0o400`, mounted ONLY into the relay container and NEVER into the sandbox), accepts **exactly one** connection on `hostview.sock`, immediately closes the listening socket, verifies `SO_PEERCRED` (`peer_uid == 0` in the container's rootless userns), and requires the first control frame to be `{"op": "hello", "nonce": "<hex>"}` verified with `hmac.compare_digest` before serving any proxy requests.
   - If the control socket drops, times out (`>2.0s`), returns malformed JSON, or the snapshot age exceeds `MAX_SNAPSHOT_AGE_S` (`10.0s`), the relay immediately refuses all new requests and closes active streams (`<1s`).
4. **Zero MITM + Zero Shared-CDN SNI/ECH Smuggling (`SEC-P2-2`):**
   - For `CONNECT host:443`:
     - **Phase 1 (Host-CA TLS Proof):** Relay connects to `(pinned_ip, 443)`, executes a full TLS handshake (`TLSv1.2+`, `CERT_REQUIRED`, `check_hostname=True`, `server_hostname=host`, no IP-SAN fallback) verified against the host CA trust store, and closes the probe socket. Self-signed, expired, or hostname-mismatched certificates fail closed immediately (no retry to alternate IPs on cert failure!) before a single sandbox byte is sent.
     - **Phase 2 (Strict Fragmented `ClientHello` SNI Binding + ECH Rejection):** Relay opens the pinned TCP socket to `(pinned_ip, 443)`, sends `HTTP/1.1 200 Connection Established\r\n\r\n`, reads consecutive 5-byte TLS handshake records (`content_type == 0x16`, legacy version `0x0301`/`0x0303`, reassembling fragmented PQ hybrid `ClientHello` records such as `X25519MLKEM768` up to `16 KiB` total within `5.0s`, rejecting any non-handshake record or trailing bytes inside/after the final record), parses the `ClientHello` completely with zero unparsed trailing bytes, rejects duplicate extension types, **explicitly rejects TLS 1.3 ECH extensions (`0xfe0d` `encrypted_client_hello` and `0xfe0e` `ech_outer_extensions`)**, and asserts `server_name` (`0x0000`) holds a single `host_name` entry matching `host` case-insensitively before forwarding the exact validated `ClientHello` record bytes upstream.

## 3. Pseudocode Walkthrough

### 3.1 Module Layout (`oc_egress/`)

| File | Responsibility |
|---|---|
| `oc_egress/__init__.py` | Public API exports and constants. |
| `oc_egress/config.py` | Immutable dataclasses (`StepAllowlist`, `EgressPolicy`, `RelayLimits`, `HostSnapshot`, `RouteLookupResult`), strict validation (lowercase DNS hostnames, no IP literals in `registries-only`, `cache_mode == "disabled"` guard). |
| `oc_egress/policy.py` | Pure-function shared address-policy engine (`classify_address_only` + `classify_ip`: Rule 4.1–4.5, NAT64 `64:ff9b::/96` & RFC 6052 `PREF64` unwrapping without skipping IPv6 FIB check, `::ffff:0:0/96` canonicalization, strict IANA global-unicast check excluding `5f00::/16` & `is_reserved`, strict Rule 4.3b `/0` + `/1` + `/4` + device-scoped reference comparison, multi-answer aggregation). |
| `oc_egress/host_view.py` | `HostViewBackend` protocol + `LinuxNetlinkHostView` using **two separate `NETLINK_ROUTE` sockets** (synchronous request socket `groups=0` validating `nlmsg_seq`/`nlmsg_pid`/`MSG_TRUNC`/`16 <= nl_len <= len(data)` + dedicated multicast watcher socket handling `ENOBUFS` with full refresh), extracting **both** `IFA_LOCAL` and `IFA_ADDRESS` plus `RTM_GETROUTE` `NLM_F_DUMP` on-link prefixes (`RT_SCOPE_LINK` / gateway-less `dst_len > 0`), RFC 7050 `ipv4only.arpa` NAT64 detection, and symlink-safe `O_PATH|O_NOFOLLOW` + `SO_PEERCRED` control-IPC client. |
| `oc_egress/control_ipc.py` | Bounded newline-delimited JSON RPC framing (`max_line=65536`, strict closed keys, `hello` nonce handshake via `hmac.compare_digest`, `2.0s` timeout, fail-closed staleness check, `revoke` push notification). |
| `oc_egress/tls_inspect.py` | Pure-stdlib fragmented TLS `ClientHello` parser (reassembles multi-record handshake payloads up to `16 KiB`, exact byte-consumption validation, duplicate extension rejection, TLS 1.3 ECH `0xfe0d`/`0xfe0e` rejection, exact single-SNI match, zero pipelined post-`ClientHello` bytes) + Phase 1 pinned-IP TLSv1.2+ verifier. |
| `oc_egress/relay.py` | Confined L7 proxy server (strict HTTP/1.1 parser, `CONNECT` handler with Phase 1 + Phase 2 SNI/no-ECH tunnel, optional explicit per-step `GET`/`HEAD` HTTPS-only upgrade to port 443, uniform Rule 10 refusal + post-slot `25ms` timing floor, bounded connection/idle/byte caps, `ActiveStreamRegistry` `<1s` revocation, structured payload-free audit log). |
| `oc_egress/shim.py` | Minimal untrusted loopback TCP -> Unix socket byte forwarder (`127.0.0.1:<port>` -> `/run/egress/relay.sock`) with bounded connections and idle timeout. |
| `oc_egress/seccomp.py` | Derives socket-family seccomp profile from host `/usr/share/containers/seccomp.json` (`O_NOFOLLOW` regular-file read, `defaultAction == "SCMP_ACT_ERRNO"` check, strips `socket`/`socketpair`/`socketcall`, allows exact 64-bit `AF_UNIX`/`AF_INET`/`AF_INET6` and `socket()`-only exact 64-bit `AF_NETLINK && arg2 == 0` (`NETLINK_ROUTE` only), denies `io_uring_*` and keyring calls with `EPERM`). |
| `oc_egress/launcher.py` | Builds hardened Podman args for relay container, `--network=none` sandbox container (per-instance MCS `s0:cX,cY`), and `podman build --pull=never --network=ns:<SandboxKey>`, plus startup preflight runner and exact-ID teardown. |

### 3.2 Normal Flow (`handle_client_conn` in `oc_egress/relay.py`)

```text
function handle_client_conn(client_sock, relay_state):
    if not relay_state.acquire_conn_slot():            # max_concurrent_conns (default 64)
        relay_state.audit(verdict="deny", reason="conn_limit")
        client_sock.close()                            # Close immediately; NEVER sleep before slot admission
        return

    started_at = monotonic()
    relay_state.streams.register(client_sock)
    try:
        if not relay_state.is_active():                # revoked, unauthenticated ctrl, or host-view EOF
            return send_uniform_refusal(client_sock, started_at, reason="relay_inactive")

        req = parse_strict_http11_head(client_sock, max_line=4096, max_headers=16384, max_header_count=64)
            # Rejects: non-CRLF, obs-fold, ctl chars, duplicate Host, CL+TE, Upgrade,
            # unexpected HTTP version, or pipelined trailing bytes on CONNECT.
        if req.error:
            return send_uniform_refusal(client_sock, started_at, reason=req.error)

        if req.method == "CONNECT":
            return handle_connect(client_sock, req, relay_state, started_at)
        elif req.method in ("GET", "HEAD") and relay_state.policy.allow_http_get_upgrade:
            return handle_https_only_upgrade_fetch(client_sock, req, relay_state, started_at)
            # Always upgrades to host-CA-verified HTTPS on port 443 (never plain HTTP upstream),
            # rejects request body / CL / TE, strips Authorization/Cookie/Proxy-Authorization/hop-by-hop,
            # follow_redirects=False (returns uniform 403 on 3xx).
        else:
            return send_uniform_refusal(client_sock, started_at, reason="method_denied")
    finally:
        relay_state.streams.unregister_and_close(client_sock)
        relay_state.release_conn_slot()


function handle_connect(client_sock, req, relay_state, started_at):
    host, port = parse_strict_authority(req.target, req.host_header)
        # Rejects IP literals (v4/v6), normalizes lowercase DNS name, rejects userinfo/path/query/fragment,
        # port outside 1..65535, Host header mismatch, or any CL/TE header.
    if host is None or not relay_state.policy.is_allowed_host_port(host, port):
        return send_uniform_refusal(client_sock, started_at, reason="host_or_port_denied")

    passing_ips = resolve_and_classify_all(host, port, relay_state, max_answers=32, timeout=5.0)
        # 1. Requires fresh HostSnapshot (age <= 10.0s) from authenticated control IPC.
        # 2. Resolves A/AAAA answers via getaddrinfo(host, port, SOCK_STREAM) (bounded to 32 answers).
        # 3. For EVERY answer:
        #      - Run policy.classify_ip(ip, snapshot, route_rpc, policy, hostname=host, port=port)
        #      - If ANY answer has hard_fail=True -> DENY ALL!
        #      - If an answer fails ONLY Rule 4.3b route check (hard_fail=False), drop it and keep checking.
        # 4. Preserves OS order of remaining passing IPs; returns [] if none remain.
    if not passing_ips:
        return send_uniform_refusal(client_sock, started_at, reason="address_or_route_denied")

    # Try up to 3 passing IPs on TCP connect timeout ONLY; fail closed immediately on TLS cert error
    selected_ip = None
    for candidate_ip in passing_ips[:3]:
        probe = verify_upstream_tls(candidate_ip, port, server_hostname=host, timeout=5.0,
                                    cafile=relay_state.cafile, min_version=TLSv1_2)
        if probe == "TLS_CERT_ERROR":
            return send_uniform_refusal(client_sock, started_at, reason="upstream_tls_cert_failed")
        if probe == "OK":
            selected_ip = candidate_ip
            break
    if selected_ip is None:
        return send_uniform_refusal(client_sock, started_at, reason="upstream_tls_unreachable")

    # Re-check lease & host-view freshness immediately before opening tunnel socket
    if not relay_state.is_active():
        return send_uniform_refusal(client_sock, started_at, reason="relay_inactive")

    up_sock = connect_pinned_ip(selected_ip, port, timeout=5.0)   # IPV6_V6ONLY=1 for IPv6
    if up_sock is None:
        return send_uniform_refusal(client_sock, started_at, reason="upstream_connect_failed")

    relay_state.streams.register(up_sock, pinned_ip=selected_ip)
    try:
        client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        hello_bytes, sni = read_and_validate_client_hello(
            client_sock, expected_host=host, max_bytes=16384, timeout=5.0
        )
            # Reassembles fragmented TLS 0x16 handshake records (PQ hybrid ClientHello),
            # validates exact handshake byte consumption, rejects duplicate extensions,
            # rejects TLS 1.3 ECH (0xfe0d, 0xfe0e), rejects missing/mismatched SNI,
            # rejects pipelined post-ClientHello records.
        if hello_bytes is None:
            relay_state.audit(host=host, port=port, verdict="deny", reason="client_hello_rejected")
            return  # Closes both sockets; ZERO sandbox bytes forwarded to upstream!

        relay_state.audit(host=host, port=port, verdict="allow", reason="connect_sni_verified")
        up_sock.sendall(hello_bytes)
        splice_bounded_bidirectional(
            client_sock, up_sock,
            idle_timeout=relay_state.limits.idle_timeout_s,
            max_bytes=relay_state.limits.max_bytes_per_conn,
            stop_event=relay_state.revoked_event,
        )
    finally:
        relay_state.streams.unregister_and_close(up_sock)
```

### 3.3 Shared Address-Policy Engine (`classify_address_only` & `classify_ip` in `oc_egress/policy.py`)

```text
function classify_address_only(raw_ip, snapshot, policy):
    # Pure address/host/prefix/operator-deny/IANA check (NO FIB lookup, NO intranet permit).
    # Reused directly for NAT64 embedded-IPv4 validation so IPv6-only NAT64 hosts never run IPv4 FIB lookups.
    ip = canonicalize_ip(raw_ip)                       # Unwraps ::ffff:0:0/96 -> IPv4Address
    if ip in NON_OVERRIDABLE_BLOCKS:
        # IPv4: 0/8, 127/8, 169.254/16, 224/4, 240/4
        # IPv6: ::/128, ::1/128, fe80::/10, ff00::/8, ::/96, 2002::/16, 2001::/32, 64:ff9b:1::/48
        return Verdict(allow=False, hard_fail=True, reason="non_overridable_block")
    if ip in snapshot.host_ips:                        # Includes BOTH IFA_LOCAL and IFA_ADDRESS (TEMPORARY/DEPRECATED)
        return Verdict(allow=False, hard_fail=True, reason="host_self_ip")
    if any(ip in net for net in policy.operator_deny_cidrs):
        return Verdict(allow=False, hard_fail=True, reason="operator_deny_cidr")
    if any(ip in prefix for prefix in snapshot.host_and_onlink_prefixes):
        # Includes both interface /prefixlen blocks AND RTM_GETROUTE NLM_F_DUMP RT_SCOPE_LINK / gateway-less prefixes
        return Verdict(allow=False, hard_fail=True, reason="host_or_onlink_prefix")
    if not is_iana_globally_reachable_unicast(ip):
        # Requires ip.is_global and not ip.is_reserved AND not in explicit IANA special-purpose exclusions
        # (including 5f00::/16 RFC 9602 SRv6, RFC1918, CGNAT 100.64/10, ULA fc00::/7, TEST-NETs,
        #  benchmarking 198.18/15 & 2001:2::/48, 192.0.0/24, 2001:db8::/32, 3fff::/20, 192.88.99/24).
        return Verdict(allow=False, hard_fail=True, reason="not_global_unicast")
    return Verdict(allow=True, hard_fail=False, reason="address_global_ok")


function is_valid_reference_route(ref, family):
    max_len = 1 if family == 4 else 4                  # Covers /0, /1 pairs, and OpenVPN IPv6 2000::/4 + 3000::/4
    return (
        ref is not None
        and ref.error is None
        and ref.type == "UNICAST"
        and ref.scope == RT_SCOPE_UNIVERSE             # 0
        and 0 <= ref.dst_len <= max_len
    )


function routes_match_strict(route, ref, family):
    if not is_valid_reference_route(ref, family):
        return False
    return (
        route is not None
        and route.error is None
        and route.type == "UNICAST"
        and route.scope == RT_SCOPE_UNIVERSE
        and route.dst_len == ref.dst_len
        and (route.table, route.gateway, route.oif) == (ref.table, ref.gateway, ref.oif)
        # Permits gateway is None ONLY when both route and ref are device-scoped RT_SCOPE_UNIVERSE defaults
        # (e.g. default dev wg0 / ppp0); rejects on-link RT_SCOPE_LINK routes.
    )


function classify_ip(raw_ip, snapshot, route_checker, policy, hostname, port):
    if snapshot is None or snapshot.is_stale(now(), policy.max_snapshot_age_s):
        return Verdict(allow=False, hard_fail=True, reason="stale_host_view")

    ip = canonicalize_ip(raw_ip)
    if ip in NON_OVERRIDABLE_BLOCKS:
        return Verdict(allow=False, hard_fail=True, reason="non_overridable_block")
    if ip in snapshot.host_ips:
        return Verdict(allow=False, hard_fail=True, reason="host_self_ip")
    if any(ip in net for net in policy.operator_deny_cidrs):
        return Verdict(allow=False, hard_fail=True, reason="operator_deny_cidr")

    # Direct operator intranet permit (never overrides non-overridable blocks, host_self_ip, or operator_deny_cidrs)
    if policy.matches_intranet_permit(hostname, ip, port):
        return Verdict(allow=True, hard_fail=False, reason="intranet_permit")

    if any(ip in prefix for prefix in snapshot.host_and_onlink_prefixes):
        return Verdict(allow=False, hard_fail=True, reason="host_or_onlink_prefix")

    # Rule 4.4: NAT64 well-known (64:ff9b::/96) & discovered network-specific PREF64 (RFC 6052)
    skip_v6_iana = False
    if ip.version == 6:
        if ip in WELL_KNOWN_NAT64:
            if not snapshot.ipv6_only_nat64:
                return Verdict(allow=False, hard_fail=True, reason="nat64_wkp_disabled")
            embedded_v4 = extract_rfc6052_v4(ip, prefix_len=96)
            v4_check = classify_address_only(embedded_v4, snapshot, policy)
            if not v4_check.allow:
                return Verdict(allow=False, hard_fail=True, reason="nat64_wkp_embedded_denied")
            skip_v6_iana = True                        # Narrow prd_l1 exception; STILL runs IPv6 FIB check below!
        else:
            for pref64 in snapshot.network_specific_pref64s:
                if ip in pref64:
                    embedded_v4 = extract_rfc6052_v4(ip, prefix_len=pref64.prefixlen)
                    v4_check = classify_address_only(embedded_v4, snapshot, policy)
                    if not v4_check.allow:
                        return Verdict(allow=False, hard_fail=True, reason="nat64_nsp_embedded_denied")

    if not skip_v6_iana and not is_iana_globally_reachable_unicast(ip):
        return Verdict(allow=False, hard_fail=True, reason="not_global_unicast")

    # Rule 4.3b: Always check the actual dialed IP (IPv4 or IPv6, including NAT64!) against the host FIB
    route = route_checker.check_route(ip)
    ref = snapshot.reference_route_for(ip)             # Half-space reference (v4: <128/8 vs >=128/8; v6: <2800:: vs >=2800::)
    if not routes_match_strict(route, ref, ip.version):
        return Verdict(allow=False, hard_fail=False, reason="route_mismatch")  # Rule 3 family-drop eligible

    return Verdict(allow=True, hard_fail=False, reason="allowed_public_default")
```

### 3.4 Uniform Refusal (Rule 10)

```text
function send_uniform_refusal(client_sock, started_at, reason):
    relay_state.audit(verdict="deny", reason=reason)   # Trusted log ONLY (never sent to sandbox)
    # Called ONLY after acquire_conn_slot() succeeded (excess conn_limit closes immediately without sleep).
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
| **Compromised relay swaps `hostview.sock` for a symlink** | Host opens control dir (`O_DIRECTORY\|O_NOFOLLOW`) and `hostview.sock` (`O_PATH\|O_NOFOLLOW`), rejects non-socket / wrong UID, connects only via `/proc/self/fd/<fd>`, and verifies `SO_PEERCRED` PID matches exact `podman inspect` relay PID. |
| **Host network / VPN / SLAAC changes mid-session (or multicast `ENOBUFS`)** | Dedicated netlink multicast watcher triggers immediate full `HostSnapshot` refresh (`IFA_LOCAL` + `IFA_ADDRESS` + `RTM_GETROUTE` on-link dump) pushed over control UDS AND re-checks every active tunnel's `pinned_ip`; any newly disallowed active tunnel is closed in `<1s`. |
| **Host-view snapshot goes stale (`>10s` without `3s` heartbeat/refresh)** | `classify_ip()` fails closed with `stale_host_view`; relay refuses all new requests until a fresh snapshot arrives. |
| **Relay container crashes or is killed** | Sandbox's `/run/egress/relay.sock` returns `ECONNREFUSED`; sandbox has `--network=none` so zero traffic can escape. Launcher cleans up by exact container ID. |
| **Malformed/partial netlink dump or unreadable `/usr/share/containers/seccomp.json`** | Host-view / launcher refuses startup before creating the sandbox container. |
| **Lease or permit revoked (`oc_controller` / launcher `revoke`)** | Host sends `{"op": "revoke"}` over control UDS -> relay sets `revoked_event` and closes all active sockets in `<1s`, returning uniform `403` for any subsequent request. |
| **Client sends `CONNECT` to allowed host then sends ECH (`0xfe0d`/`0xfe0e`), mismatched SNI, duplicate SNI, or non-TLS bytes** | Phase 2 `read_and_validate_client_hello` rejects -> both sockets closed before any sandbox byte is transmitted upstream. |
| **Upstream presents self-signed / expired / mismatched cert** | Phase 1 `verify_upstream_tls` returns `TLS_CERT_ERROR` -> immediate uniform `403` (zero fallback retries), zero sandbox bytes sent. |
| **Sandbox process floods connections or bytes** | Excess connections above `max_concurrent_conns` (64) close immediately without sleeping; admitted connections are bounded by `max_bytes_per_conn` (512 MiB configurable), `idle_timeout_s` (60s), and `head_timeout_s` (5s). |

## 4. Open Implementation Choices Proposed for Gate 1 Review

1. **Phase 2 `ClientHello` SNI binding + ECH rejection:** **ON by default** for `registries-only` (reassembles fragmented PQ hybrid `ClientHello` records up to `16 KiB`, rejects ECH `0xfe0d`/`0xfe0e`, duplicate extensions, missing/mismatched SNI, and pipelined post-`ClientHello` records before forwarding any sandbox byte).
2. **Phase 1 TLS probe policy:** Verify on **every `CONNECT`** in Slice 1 (`TLSv1.2+`, `CERT_REQUIRED`, `check_hostname=True`, no IP-SAN fallback); retry up to 3 passing IPs on TCP timeout only, fail closed immediately on TLS certificate errors.
3. **Plain HTTP `GET`/`HEAD` (`allow_http_get_upgrade`):** **Disabled by default (`False`)**; when explicitly enabled per step, upgrades strictly to **host-CA-verified HTTPS (port 443)** only (`follow_redirects=False`, zero request body, strips `Authorization`/`Cookie`/`Proxy-Authorization`/hop-by-hop headers) — zero plain-HTTP upstream forwarding in `registries-only`.
4. **Uniform refusal timing floor:** **`25ms` floor** in production (`0ms` injectable in deterministic unit tests), applied **strictly after** acquiring a connection slot (`conn_limit` closes immediately without sleep).
5. **Control-IPC heartbeat & staleness:** **`3.0s` heartbeat / `10.0s` fail-closed staleness** plus immediate multicast refresh on interface/route changes or `ENOBUFS`, and `<1s` teardown on EOF or `revoke`.

## 5. Verification & Test Plan (Gate 2 Criteria)

1. **Pure-Python unit & adversarial tests (`tests/test_oc_egress_*.py`, 100.0% statement + 100.0% branch coverage on `oc_egress/`):**
   - `test_oc_egress_policy.py`: Full bypass corpus — IPv4/IPv6 loopback, RFC1918, ULA, CGNAT, link-local, cloud metadata (`169.254.169.254`), multicast, unspecified, `::/96`, 6to4 (`2002::/16`), Teredo (`2001::/32`), `64:ff9b:1::/48`, **`5f00::/16` (RFC 9602 SRv6)**, `::ffff:127.0.0.1` unwrap, **`64:ff9b::1.1.1.1` on IPv6-only NAT64 host verifying IPv6 FIB check runs AND IPv4 FIB is NOT called**, `64:ff9b::127.0.0.1` & `64:ff9b::10.0.0.1` denied, RFC 6052 network-specific `PREF64` (`/32`..`/96`), host SLAAC `TEMPORARY`/`DEPRECATED` IPs + `IFA_ADDRESS` peer endpoints, `RTM_GETROUTE` on-link global IPv6 `/64` neighbour, `/1` IPv4 & `/4` OpenVPN IPv6 split defaults, device-scoped `default dev wg0` (`gateway=None`, `RT_SCOPE_UNIVERSE`), split-tunnel VPN (`dst_len != ref.dst_len` or different table/gw/oif), invalid/hijacked reference route fail-closed, mixed-answer DNS (hard-fail refuses all; Rule 4.3b-only failure drops answer and dials remaining passing IP), operator permits & operator deny CIDRs, stale snapshot fail-closed.
   - `test_oc_egress_relay.py`: Strict HTTP/1.1 framing corpus (`CL+TE`, duplicate `Host`, obs-fold, bare LF, oversized line/headers, `Upgrade`, pipelined bytes after `CONNECT`), `registries-only` exact host/port allowlist, IP-literal rejection, DNS rebinding (pinned dial), Phase 1 self-signed/mismatched cert rejection (immediate fail-closed without retry), Phase 2 **fragmented multi-record PQ `ClientHello` accepted**, **TLS 1.3 ECH `0xfe0d`/`0xfe0e` rejected**, duplicate SNI rejected, mismatched SNI & non-TLS & pipelined post-`ClientHello` rejected with **0 bytes** reaching upstream, HTTPS-only `GET`/`HEAD` upgrade stripping sensitive headers and blocking `3xx`, uniform `403` refusal parity, `conn_limit` immediate close without sleep, `<1s` revocation tearing down an active streaming tunnel, control-IPC disconnect fail-closed, payload-free audit log check.
   - `test_oc_egress_host_view.py`: Dual-socket netlink parser (`RTM_NEWADDR` recording both `IFA_LOCAL` & `IFA_ADDRESS`, `IFA_F_TEMPORARY`/`DEPRECATED`, `RTM_GETROUTE` `NLM_F_DUMP` on-link prefixes, `RTM_GETROUTE` `RTM_F_FIB_MATCH`, `nlmsg_seq`/`nlmsg_pid`/`MSG_TRUNC` validation, multicast `ENOBUFS` full-refresh recovery, partial/corrupt fail-closed), symlink-trap rejection on `O_PATH|O_NOFOLLOW` control-UDS connect, `SO_PEERCRED` mismatch rejection, `hello` nonce mismatch rejection, single-client listener close, active-flow revocation on simulated network change.
   - `test_oc_egress_seccomp_launcher.py`: Seccomp profile derivation (`O_NOFOLLOW` regular-file FIFO/symlink refusal, `defaultAction == "SCMP_ACT_ERRNO"` assertion, `socket`/`socketpair`/`socketcall` removal, exact 64-bit `SCMP_CMP_EQ` allowlist, **`NETLINK_AUDIT` protocol 9 and `(1 << 32) | 9` upper-32-bit smuggling denied**, `io_uring_*` + keyring `EPERM`), launcher argument builder (`--read-only`, `--cap-drop=ALL`, `no-new-privileges`, `--network=pasta:-T,none,-U,none,--no-map-gw,--map-guest-addr,none`, per-instance MCS `s0:cX,cY`, control socket & `:ro,Z` nonce dir NEVER mounted in sandbox, `--network=none` on sandbox, `podman build --pull=never --network=ns:` flags).
2. **Real-Podman SELinux integration & canary tests (Linux; macOS parity tracked separately; exact-ID cleanup & pre/post inventory check):**
   - Positive control: unconfined host hits synthetic loopback & host-interface canary listeners.
   - Negative controls from `--network=none` sandbox via `shim.py` -> confined relay container: allowed synthetic TLS host succeeds; ECH `0xfe0d` / mismatched SNI closes with 0 bytes upstream; self-signed cert returns uniform `403`; host loopback/interface/RFC1918/metadata/non-allowlisted names all return identical `403`; cross-MCS sandbox gets `EACCES`; symlinked `hostview.sock`, wrong peer PID, and non-positive PID rejected by host helper; preflight confirms `ifaces == ["lo"]`, `AF_VSOCK`/high-bits/`AF_PACKET`/`NETLINK_AUDIT`/high-bits/`socketpair(AF_VSOCK)`/`io_uring_setup` denied; rootless `podman build --pull=never --network=ns:<SandboxKey>` succeeds for allowed host and fails closed for disallowed/direct targets; application workload matrix (`apt`, `npm`, `node`, `git`, Chromium) qualified under the seccomp profile before claiming workload readiness.
3. **Standard repository gates:** `git diff --check`, `tests/security.sh` (real Podman), `tools/ci/run.py tests` + `quality`, `coverage==7.11.0` (`COVERAGE_CORE=pytrace`) 100.0% stmt + branch on `oc_egress/`, SonarCloud Quality Gate `OK`, and Gate 2 reciprocal Security + General reviews.
