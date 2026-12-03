# PRD L1a Slice 2 Gate 1 Walkthrough — Option E Confined `TUN` + Userspace L3/L4 Netstack Router

**Parent PRD:** [prd_l1a.md](../../prd_l1a.md)  
**Companion Slice 1 Walkthrough:** [SLICE1_GATE1_WALKTHROUGH.md](SLICE1_GATE1_WALKTHROUGH.md) (`#299`, `b3ac4354`; implemented in `oc_egress/`, `#305`, `5e6831d0`)  
**Empirical Linux Spike Probe:** [slice2_probe.py](slice2_probe.py) (verified on Fedora 45 Silverblue, SELinux Enforcing, rootless Podman)

---

## 1. Scope and Goal

Slice 1A (`oc_egress/`, PR `#305`, `5e6831d0`) delivered the shared Rule 4 live host-route policy engine, Placement 4-D netlink host-view and authenticated control-UDS IPC, confined `registries-only` L7 `CONNECT`/SNI+no-ECH relay, in-sandbox loopback UDS shim, socket-family seccomp generator, and hardened Podman launcher with authoritative `EgressLaunchState` custody.

Slice 2 adds the second Option E front-end for **interactive agent pods** (`oc-sandbox`) — replacing rootless `pasta` on agent pods with a `--network=none` pod attached to a `tun0` interface wired to a **confined Placement 4-D userspace L3/L4 `gVisor netstack` router** — while preserving:

- Decision 10 `public-internet` traffic (TCP 80 & 443, UDP 443 QUIC/HTTP3, ICMPv4/ICMPv6 Echo) and Decision 11 per-instance permits,
- Split/filtering DNS (`100.64.0.1:53` / `[fd00:c5a::1]:53`) with zero direct-to-external-DNS bypass,
- `-P` inbound publishing and PRD D (`127.0.1.N`) per-instance loopback forwarding for both `0.0.0.0`-bound and `127.0.0.1`-only apps without `pasta`,
- Nested `dind` (`-D`, `quay.io/podman/stable`) Compose bridge networks under socket-family seccomp,
- Socket-family seccomp across every pod member (agent, Chromium, Postgres, provider relays, `dind`, and router), and
- The auditable, operator-only contract for any future Slice 2+ `managed`-tier `public-internet` override grant (Decision 9).

---

## 2. Empirical Linux Spike Findings (Fedora 45 Silverblue, SELinux Enforcing)

Executed via [slice2_probe.py](slice2_probe.py) on the real rootless Podman host (SELinux Enforcing, cached images only, before/after Podman store inventory verified clean with zero drift):

| Probe | Target Question | Empirical Result | Architectural Implication |
|---|---|---|---|
| **S2-1a** | Can a `container_t` container with `--cap-add=NET_ADMIN --device=/dev/net/tun` open `/dev/net/tun` directly? | **Denied:** `EACCES` (`errno 13`) on `system_u:object_r:tun_tap_device_t:s0` | Neither the router nor an ephemeral `container_t` setup container can open `/dev/net/tun` under stock SELinux Enforcing. |
| **S2-1b** | Can host `unconfined_t` pass an open `tun0` FD into `container_t` via `SCM_RIGHTS`? | **Dropped:** `fds_received: 0`, `msg_ctrunc: true` | SELinux Enforcing strips `tun_tap_device_t` FDs crossing `SCM_RIGHTS` into `container_t`. |
| **S2-1c** | Does a thin host `unconfined_t` `podman unshare nsenter` dumb byte pump (`tun0 <-> AF_UNIX SOCK_SEQPACKET`) into a `--cap-drop=ALL` `container_t:s0:cX,cY` router work under SELinux Enforcing? | **Passed:** `tun_created: true`, `route_localnet_ok: true`, `ping_group_ok: true` (`0 65534`), cross-MCS `SOCK_SEQPACKET` connect returns **`EACCES` (`errno 13`)** | All untrusted packet parsing (`gVisor netstack`), DNS filtering, Rule 4 policy, and upstream dialing stay 100% inside the confined Placement 4-D `container_t:s0:cX,cY` router; host runs only a ~40-line zero-parsing byte pump. |
| **S2-2** | Do IPv4 TCP:443, IPv4 UDP:443 (QUIC), IPv4 DNS:53 + reply, unprivileged ICMP echo, and IPv6 UDP:443 traverse `--cap-drop=ALL` agent -> `tun0` -> `SOCK_SEQPACKET` -> router (and reply back)? | **All 5 passed:** `v4_tcp_443`, `v4_udp_443`, `v4_dns_53`, `v4_icmp_echo`, `v6_udp_443`, `dns_reply: "DNS-REPLY-OK"`; agent gets `ENOENT` on `/dev/net/tun` and `EPERM` (`rc=2`) on `ip route add` | Setting `net.ipv4.ping_group_range = "0 65534"` (rootless userns GID range; `2147483647` fails `EINVAL`) inside the pod netns enables unprivileged `SOCK_DGRAM` `IPPROTO_ICMP` echo with `--cap-drop=ALL`. |
| **S2-3** | Can a `--cap-drop=ALL`, `--read-only`, socket-family-seccomp trusted in-pod splicer reach an agent app bound exclusively to `127.0.0.1` without `pasta`? | **Passed:** `splicer_127_reply: "LOOPBACK-127-ONLY-OK"`, `loopback_127_served: true` | Replaces `pasta` `-t` and `nft` `REDIRECT` cleanly for both `-P` and PRD D `127.0.1.N` forwarding, for both `0.0.0.0` and `127.0.0.1`-only apps. |
| **S2-4** | Do nested Compose bridge networks inside `quay.io/podman/stable` (`-D`) work over `--network=none` + `tun0` under socket-family seccomp? | **Passed (3 empirical requirements discovered):** (1) mount read-only `/etc/resolv.conf` (`nameserver 100.64.0.1`) for `aardvark-dns`; (2) set `[containers] keyring = false` via `CONTAINERS_CONF_OVERRIDE` so `crun` does not require `keyctl`; (3) allow `NETLINK_NETFILTER=12` in a dedicated `dind` seccomp profile (`netavark`/`nft` fails `ENOSYS` with `NETLINK_ROUTE=0` alone). Result: **`DIND_BRIDGE_OK`**, **`nested_udp_seen: true`**, **`nested_payload_ok: true`** at the confined router! | Standard Compose bridge networks run unmodified and **automatically** egress through `tun0` -> `SOCK_SEQPACKET` -> confined router while `AF_VSOCK`, `AF_PACKET`, `NETLINK_AUDIT`, `socketcall`, `io_uring_*`, and `keyctl`/`add_key`/`request_key` stay denied on `dind` and every nested container it spawns. |
| **S2-5** | Do real cached workloads run cleanly under `oc_egress.seccomp.write_seccomp_profile()` (`0o600`)? | **5/5 passed (`rc=0`):** `python3` (`py-ok`), `node`/`npm` (`node-ok`, `11.19.1`), `golang` (`go1.27.4`, `go-ok`), `oc-agent`/`git` (`opencode v2.3.0`, `git-ok`), headless Chromium (`<h1>seccomp-ok</h1>` with `--user-data-dir=/tmp/chrome`) | Confirms zero seccomp regressions across all core sandbox runtimes. |
| **S2-6** | Podman store inventory clean before/after all probes? | **`true`** (zero leaked pods, containers, or images) | Cleanup by immutable container/pod ID holds across failure and success paths. |

---

## 3. Architecture and Trust Boundaries

```
+-------------------------------------------------------------------------------+
| HOST (unconfined_t, unprivileged user)                                        |
|                                                                               |
|  1. HostViewControlClient (Slice 1A oc_egress.host_view, reused verbatim)     |
|     - Dual NETLINK_ROUTE sockets (RTM_GETADDR/GETROUTE/FIB_MATCH + mcast)     |
|     - Connects via O_PATH|O_NOFOLLOW + SO_PEERCRED (exact PID+UID) + nonce    |
|       to /run/egress-ctrl/hostview.sock                                       |
|                                                                               |
|  2. Host TUN <-> SOCK_SEQPACKET Byte Pump (podman unshare nsenter -t INFRA -n)|
|     - Creates tun0 (100.64.0.2/30, fd00:c5a::2/126, MTU 1500)                 |
|     - Sets default routes (0.0.0.0/0, ::/0) + ping_group_range "0 65534"      |
|     - Connects via O_PATH|O_NOFOLLOW + SO_PEERCRED (exact router PID+UID)     |
|       + distinct 256-bit tun launch nonce to /run/egress-tun/tun.sock         |
|     - ZERO packet parsing on host: dumb bounded (<=1500 B) frame pump only    |
|                                                                               |
|  3. Host Inbound Forwarder (-P and PRD D 127.0.1.N, zero pasta)               |
|     - Binds allowlisted 127.0.0.1:<host_port> / 127.0.1.N:<port>              |
|     - Hard-denies sensitive pod ports (9222, 5432, provider/broker ports)     |
|     - Connects via O_PATH|O_NOFOLLOW + SO_PEERCRED (exact splicer PID+UID)    |
|       + distinct splice nonce to /run/egress-splice/splice.sock               |
+---------------+------------------------------+--------------------------------+
                |                              |
                | AF_UNIX SOCK_SEQPACKET       | AF_UNIX SOCK_STREAM
                | (per-inst MCS s0:cX,cY)      | (per-inst MCS s0:cX,cY)
                v                              v
+-------------------------------+    +------------------------------------------+
| CONFINED L3/L4 ROUTER         |    | AGENT POD (--network=none, MCS s0:cX,cY) |
| (Placement 4-D container_t)   |    |                                          |
| --read-only --cap-drop=ALL    |    |  Interfaces: lo + tun0 (NO pasta!)       |
| --security-opt=no-new-privs   |    |  /etc/resolv.conf (ro): 100.64.0.1       |
| --security-opt=label=s0:cX,cY |    |                                          |
| --security-opt=seccomp=<std>  |    |  - Agent (--cap-drop=ALL, seccomp=<std>) |
| --network=pasta:-T,none,-U,   |    |  - Chromium (--cap-drop=ALL, <std>)      |
|   none,--no-map-gw,           |    |  - Postgres (seccomp=<std>)              |
|   --map-guest-addr,none       |    |  - dind (-D, keyring=false, <dind>)      |
|                               |    |    + nested Compose bridge -> NAT -> tun0|
|  * Go gVisor netstack binary  |    |  - Trusted Loopback Splicer              |
|    (CGO_ENABLED=0, static)    |    |    (--cap-drop=ALL, --read-only, <std>,  |
|  * Rule 4 policy engine       |    |     sole holder of /run/egress-splice;   |
|  * Filtering DNS (100.64.0.1) |    |     connects ONLY to allowlisted         |
|  * TCP 80/443, UDP 443, ICMP  |    |     127.0.0.1:<pod_port>)                |
|  * Lease revocation <1s       |    |                                          |
+-------------------------------+    +------------------------------------------+
```

### Key Security Invariants

1. **Zero privilege escalation in the pod or router:**
   - Agent, Chromium, trusted loopback splicer, and the confined L3/L4 router ALL run with `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--security-opt=label=level:s0:cX,cY`, and the `0o600` socket-family seccomp profile.
   - Neither the agent pod nor the confined router container receives `/dev/net/tun` or `CAP_NET_ADMIN`.
   - `tun0` exists in the pod's `--network=none` netns purely because the host-side `podman unshare nsenter` process holds the TUN file descriptor open; if the host bridge exits or revokes, `tun0` disappears immediately (fail-closed kernel teardown).
2. **Zero untrusted packet parsing on the host:**
   - Unlike `pasta` (which parses untrusted Ethernet/IP/TCP/UDP/DHCP/NDP frames in `unconfined_t` on the host), the Slice 2 host byte pump performs **zero** packet inspection — it only reads bounded frames (`<= 1500` B) from `tun0` and sends them as discrete `SOCK_SEQPACKET` messages to the confined `container_t` router (and vice versa).
   - Non-blocking `tun_fd` and bounded socket buffers ensure a packet flood from a compromised agent drops frames cleanly rather than exhausting host memory or blocking the control channel.
3. **Authoritative launch custody (`EgressLaunchState` extension):**
   - Extend Slice 1A's `EgressLaunchState` with optional Slice 2 host directories (`tun_dir`, `splice_dir`, each `0700`, `realpath`-verified distinct and non-overlapping with `egress_dir`, `ctrl_dir`, `nonce_dir`, and `seccomp_profile`).
   - All of `egress_dir`, `ctrl_dir`, `nonce_dir`, `tun_dir`, `splice_dir`, and `seccomp_profile` are **intrinsically excluded** from untrusted sandbox/agent `extra_mounts` even when callers omit optional `protected_sources`.
   - `/run/egress-tun` is mounted **only** into the confined router container (`:rw,Z`); `/run/egress-splice` is mounted **only** into the trusted in-pod loopback splicer (`:rw,Z`, never into the agent, Chromium, Postgres, or `dind` containers).
   - Every host-to-container UDS connection (`hostview.sock`, `tun.sock`, `splice.sock`) uses `O_PATH|O_NOFOLLOW` + `fstat(S_ISSOCK)` + `SO_PEERCRED` (exact container PID and expected UID) + a distinct per-channel 256-bit hex launch nonce (`0400` in `nonce_dir`).

---

## 4. Detailed Component Design

### 4.1 Host-Side TUN-to-`SOCK_SEQPACKET` Byte Pump (`oc_egress/tun_bridge.py`)

- Launched by the host launcher after `podman pod start` yields a live `InfraContainerID` PID (`_pod_infra_pid > 0`), and after the confined router container is running with known `router_pid`.
- Runs inside `podman unshare /usr/bin/nsenter -t <infra_pid> -n -- <python3 -IB ...>` in its own process group (`start_new_session=True`) so teardown terminates the entire group cleanly.
- Sequence inside pod netns:
  1. Open `/dev/net/tun` (`O_RDWR | O_CLOEXEC`), `ioctl(TUNSETIFF, "tun0", IFF_TUN | IFF_NO_PI)`.
  2. Configure link & routes via absolute `/usr/bin/ip`:
     - `tun0` MTU `1500` UP, `100.64.0.2/30`, default route `via 100.64.0.1 dev tun0`.
     - IPv6 `fd00:c5a::2/126`, default route `via fd00:c5a::1 dev tun0` (when IPv6 enabled).
     - Write `0 65534\n` to `/proc/sys/net/ipv4/ping_group_range` (enabling unprivileged `SOCK_DGRAM` `IPPROTO_ICMP` echo).
  3. Connect to `tun_dir/tun.sock` (`AF_UNIX`, `SOCK_SEQPACKET`) using `connect_control_uds_safe` (`O_PATH|O_NOFOLLOW` + `S_ISSOCK` + `SO_PEERCRED` matching exact `router_pid` and expected UID).
  4. Send single auth frame `{"op":"tun_hello","nonce":"<64-hex>"}` and await `{"op":"tun_hello_ok"}` (fail closed on timeout/mismatch).
  5. Enter non-blocking `select` pump loop (max frame size `1500` B; drop oversized/backpressured frames rather than queuing unbounded memory; exit immediately on `SIGTERM` or `SOCK_SEQPACKET` EOF, closing `tun_fd` so kernel tears down `tun0` immediately).

### 4.2 Confined L3/L4 Router (`cmd/oc-egress-router/`, Go + `gvisor.dev/gvisor/pkg/tcpip`)

- **Language & Build:** Pure Go static binary (`CGO_ENABLED=0`) compiled reproducibly from pinned `go.mod`/`go.sum` using `gvisor.dev/gvisor/pkg/tcpip` (`stack`, `link/channel`, `network/ipv4`, `network/ipv6`, `transport/tcp`, `transport/udp`, `transport/icmp`).
  - Why Go + `gVisor netstack` inside the confined container: memory-safe userspace TCP/IPv4/IPv6/UDP/ICMP stack used in production by Tailscale/gVisor, zero raw-socket privilege required, clean `tcp.Forwarder` / `udp.Forwarder` hooks that intercept every new flow **before** accepting the handshake or opening an upstream socket, and clean `CGO_ENABLED=0` static binary runnable in a minimal `--read-only` container image.
- **Control Plane & Policy Parity:**
  - Connects to the **exact same** Slice 1A `HostViewControlClient` protocol over `/run/egress-ctrl/hostview.sock` (`hello`/`hello_ok`, `snapshot`, `route_query`/`route_result`, `revoke`) with relay-local monotonic snapshot expiry (`max_snapshot_age_s`, defaulting to `10s`) and `< 1s` revocation.
  - Implements the exact same Rule 4 classification algorithm as `oc_egress/policy.py` (canonicalize IPv4-mapped IPv6, non-overridable blocks, host self-IPs, host/on-link prefixes, operator deny CIDRs, RFC 6052 WKP `64:ff9b::/96` + NSP NAT64 embedded IPv4 checks, IANA globally reachable unicast including RFC 9602 `5f00::/16`, strict reference-route FIB matching via `route_query`, and time-bounded `IntranetPermit` matching) — verified against a **shared JSON conformance test vector corpus** executed by BOTH Python `oc_egress/policy.py` and Go `cmd/oc-egress-router` in CI so the two implementations can never drift!
- **Packet Ingress Validation (before injecting into `gVisor netstack`):**
  1. Reject frames `< 20` B (IPv4) or `< 40` B (IPv6) or `> 1500` B.
  2. Enforce strict source-IP anti-spoofing: IPv4 source MUST equal `100.64.0.2`; IPv6 source MUST equal `fd00:c5a::2` (nested `dind` containers are NAT'd to `100.64.0.2` by `netavark` before hitting `tun0`). Drop any spoofed source IP immediately.
  3. Reject IPv4 options (`IHL != 5`) and IPv6 routing extension headers (type `43`), and cap/drop untrusted IP fragmentation amplification (no unbounded fragment reassembly).
  4. Reject any destination matching pod link-local router IP (`100.64.0.1` / `fd00:c5a::1`) on any port other than `53` (filtering DNS).
- **L4 Flow Policies & Resource Caps:**
  - **TCP (`tcp.NewForwarder`):**
    - Allowed ports in `public-internet` mode: **`80`, `443`** (plus any active operator-granted `IntranetPermit` or explicit per-instance port permit).
    - Direct-to-port-53 TCP to `100.64.0.1:53` / `[fd00:c5a::1]:53` routes to the internal filtering DNS handler; port 53 to any external IP is **denied** (`RST`, prevents DNS filter bypass).
    - Before calling `r.CreateEndpoint()` and dialing upstream: verify relay is active (fresh snapshot, not revoked), check port allowlist, run Rule 4 (`classify_ip` + `route_query`), check concurrent TCP connection cap (default `256`).
    - On deny: immediately send TCP `RST` (never complete 3-way handshake, never open upstream socket) and emit a payload-free structured audit record.
    - On allow: dial upstream with `connect_pinned_ip` timeout (`5s`), re-verify Rule 4 post-connect (closing TOCTOU), register in active stream registry for `< 1s` revocation and live `snapshot` re-classification, and splice with idle timeout and per-connection byte/buffer bounds.
  - **UDP (`udp.NewForwarder`):**
    - `100.64.0.1:53` / `[fd00:c5a::1]:53` -> internal filtering DNS handler.
    - External UDP port `53` -> dropped (prevents DNS filter bypass).
    - Allowed external UDP ports in `public-internet` mode: **`443`** (QUIC/HTTP3, Decision 10) + any explicit UDP permit.
    - Before opening upstream connected UDP socket: verify relay active, verify Rule 4 (`classify_ip` + `route_query`), enforce active UDP session cap (default `128`) and per-session idle timeout (`30s`).
    - Connected upstream UDP socket ensures replies are accepted **only** from the exact verified `(pinned_ip, port)` tuple (zero open UDP reflection).
    - Registered in active stream registry so lease revocation or host network change closes all active UDP sockets within `< 1s`.
  - **ICMP Echo (IPv4 type `8` / IPv6 type `128`):**
    - Allowed in `public-internet` mode (Decision 10) subject to strict Rule 4 classification (`classify_ip` + `route_query`), strict per-instance rate limit (e.g. `10` echo/s, burst `20`), and bounded payload (`<= 128` B).
    - Upstream ping executed via unprivileged `SOCK_DGRAM` `IPPROTO_ICMP`/`IPPROTO_ICMPV6` inside the confined router (with `net.ipv4.ping_group_range = "0 65534"` on the router container; never `CAP_NET_RAW`), synthesizing only matching Echo Reply packets back into `tun0`.
    - All non-Echo ICMP types (redirects, source quench, router advertisements, arbitrary unreachable spoofing) are dropped.

### 4.3 Split / Filtering DNS (`100.64.0.1:53` & `[fd00:c5a::1]:53`)

- Pod containers (agent, Chromium, `dind`) mount a host-generated read-only `/etc/resolv.conf` containing `nameserver 100.64.0.1` (and `nameserver fd00:c5a::1` when IPv6 enabled).
- Confined router intercepts UDP/53 and TCP/53 addressed to `100.64.0.1` / `fd00:c5a::1`:
  1. Reject malformed DNS packets, `QR=1` (responses sent by sandbox), multiple questions (`QDCOUNT != 1`), `AXFR`/`IXFR`/`ANY` qtypes, and oversized queries (`> 512` B UDP / `> 4096` B TCP).
  2. Enforce QPS/concurrency caps and bounded upstream resolution timeout (`5s`).
  3. For `A`/`AAAA` queries: resolve upstream, apply **Rule 3 + Rule 4 aggregation** (`filter_dns_answers`: over-limit `> 32` answers refused; any hard-fail answer — loopback, RFC 1918, link-local, ULA, metadata, host self-IP, host on-link prefix, non-global NAT64 — **denies the entire response** returning `REFUSED`; soft split-tunnel route mismatch drops only that answer).
  4. If all answers are filtered out or denied -> return DNS `REFUSED` (`RCODE=5`) with zero leaked IPs and emit a payload-free audit record (`host`, `verdict=deny`, `reason`).
  5. For non-`A`/`AAAA` queries allowed in `public-internet` mode (`CNAME`, `SRV`, `HTTPS`, `SVCB`, `PTR` only for non-private targets; `TXT` denied by default unless explicitly permitted for a workflow, or noted as residual risk when `public-internet` is active): enforce bounded response size (`<= 4096` B) and strip any `ADDITIONAL` glue A/AAAA records that fail Rule 4!
  6. **Zero bypass:** Even if an agent hard-codes an IP address without calling DNS, the L3/L4 router enforces Rule 4 on every TCP/UDP/ICMP packet unconditionally.

### 4.4 Inbound `-P` Publishing & PRD D (`127.0.1.N`) Loopback Splicing (Zero `pasta`)

- **Why not `pasta` or `nft` `REDIRECT`:** Replacing `pasta` with `--network=none` + `tun0` removes `pasta` from the agent pod entirely. Probe S2-3 empirically proved that a tiny `--cap-drop=ALL`, `--read-only`, socket-family-seccomp **trusted loopback splicer container** inside the pod reaches `127.0.0.1`-only apps cleanly (`LOOPBACK-127-ONLY-OK`).
- **Dual-wall sensitive-port exclusion (matching `oc-sandbox` and `prd_d1.md`):**
  - Sensitive pod ports (`9222` Chromium DevTools, `5432` Postgres unless `-p` with auth, and provider/broker relay ports) are hard-denied in **both** the host forwarder AND the in-pod loopback splicer (loaded from read-only launch config, never agent-writable).
- **Wire protocol over `/run/egress-splice/splice.sock`:**
  - Host forwarder listens on each allowlisted `127.0.0.1:<host_port>` (for `-P`) and/or `127.0.1.N:<port>` (for PRD D, skipping excluded ports).
  - On each accepted host connection, host forwarder opens a fresh UDS connection via `O_PATH|O_NOFOLLOW` + `SO_PEERCRED` (exact splicer PID + UID), sends a single bounded header `{"nonce":"<64-hex>","port":<pod_port>}\n`, verifies `{"ok":true}\n`, and splices bidirectionally with bounded connection cap (`64`) and idle timeout.
  - Trusted in-pod splicer validates the constant-time nonce, verifies `port` is in its immutable launch allowlist and not in the excluded-port denylist, dials `127.0.0.1:<pod_port>` inside the pod netns, and splices.
  - Because `/run/egress-splice` is mounted **only** into the trusted splicer (never into the agent container, and protected by `EgressLaunchState`), a compromised agent cannot spoof host-forwarded traffic or alter the port allowlist.
- **PRD D (`prd_d1.md`) coordination:**
  - Preserves `--add-host <name>.oc-sandbox.internal:127.0.0.1` (and ensures other instances' names never resolve inside the pod).
  - Scopes any PRD D `CONTAINERS_CONF_OVERRIDE` strictly away from Slice 2's confined router container (and retires `pasta_options` on agent pods once migrated to Slice 2).

### 4.5 `dind` (`-D`) Compose Bridge Networking & Seccomp Profiles

- **Two seccomp profiles generated by `oc_egress/seccomp.py` (both mode `0o600`):**
  1. **Standard sandbox/router profile (`build_socket_family_seccomp`, shipped in Slice 1A):** allows `socket`/`socketpair` for `AF_UNIX`, `AF_INET`, `AF_INET6`; allows `socket` for `AF_NETLINK` + `NETLINK_ROUTE=0` only; explicitly denies (`EPERM`) `io_uring_*`, `keyctl`, `add_key`, `request_key`; default-denies `AF_VSOCK`, `AF_PACKET`, `NETLINK_AUDIT`, `NETLINK_NETFILTER`, `socketcall`, and high-32-bit protocol smuggling. Applied to: **agent, Chromium, Postgres, provider relays, loopback splicer, confined router, and managed boxes**.
  2. **`dind` sidecar profile (`build_dind_socket_family_seccomp`, Slice 2 addition):** identical to the standard profile plus **one** additional rule: `socket(AF_NETLINK, *, NETLINK_NETFILTER=12)` (`SCMP_CMP_EQ` on arg 0 and arg 2) required by `netavark`/`nft` to manage nested bridge NAT inside `dind`'s isolated userns. Keeps `AF_VSOCK`, `AF_PACKET`, `NETLINK_AUDIT`, `socketcall`, `io_uring_*`, and `keyctl`/`add_key`/`request_key` **ALL DENIED** on `dind` and inherited by every nested container `dind` launches.
- **Required `dind` container configuration (empirically proven in S2-4):**
  - Mount read-only `/etc/resolv.conf` (`nameserver 100.64.0.1`) so `aardvark-dns` starts cleanly and forwards all nested-container DNS through the confined router's filtering DNS.
  - Mount read-only `containers.conf` (`CONTAINERS_CONF_OVERRIDE`) containing `[containers]\nkeyring = false\n` so nested `crun` starts without calling `keyctl`.
  - Standard Compose bridge networks start unmodified and NAT all nested egress through the outer pod's `tun0` -> `SOCK_SEQPACKET` -> confined Placement 4-D router.

### 4.6 Future `managed`-Tier `public-internet` Override Grant Contract (Decision 9)

By default, `managed` boxes remain **`none`** (or per-step `registries-only` via Slice 1). If an operator explicitly grants a Slice 2+ `managed` box temporary `public-internet` egress, all five invariants are enforced in code:

1. **Operator-only grant:** Must originate from host-trusted operator config or explicit interactive operator approval (never parsed from sandbox files, workspace config, or agent/LLM tool arguments).
2. **Time-bounded TTL:** Every override carries an explicit monotonic/wall-clock `expires_at` (e.g. max 1 hour default); expiry triggers the exact same `< 1s` active-stream revocation as a control lease drop.
3. **Step/instance-scoped:** Scoped to one `(instance_id, step_name)` pair; never inherited by subsequent steps or sibling boxes.
4. **Unconditional Rule 4 invariant:** Host self-IPs, host/on-link prefixes, RFC 1918/CGNAT/ULA/link-local/metadata, split-tunnel VPN destinations, non-global NAT64, and non-overridable blocks remain **unconditionally denied**. Only the destination-domain allowlist relaxes to Decision 10 (`public-internet` TCP 80/443 + UDP 443 + ICMP echo).
5. **Audit and operator disclosure:** Every override grant is logged to the host audit stream and surfaces a clear banner noting that `managed`-tier data-exfiltration containment is relaxed for that step (matching `docs/prds/prd_l1.md`).

### 4.7 macOS `podman machine` Parity (Planned Qualification)

- Inside the macOS Podman Linux VM, the exact same confined Placement 4-D `SOCK_SEQPACKET` router container + VM-side `podman unshare nsenter` TUN byte pump run unchanged.
- The Mac-side host-view feed (`PF_ROUTE` + `getifaddrs` helper running on macOS) streams Mac host IPs, on-link prefixes, and reference-route queries across the VM boundary so Rule 4 evaluates the **union** of the Mac host's and the VM's interfaces/routes (blocking both VM-local and Mac-LAN/VPN targets, while `AF_VSOCK` stays denied inside every pod container).
- Full macOS qualification remains gated on a real macOS `podman machine` spike run before declaring macOS Slice 2 complete.

---

## 5. Planned Implementation Slices & Verification Gates

To keep every PR small, reviewable, and 100% covered:

1. **Slice 2A — Shared Policy Conformance Corpus + Go Confined L3/L4 Router (`cmd/oc-egress-router/`):**
   - Export canonical Rule 4 test vectors JSON shared between `tests/test_oc_egress_policy.py` and Go `cmd/oc-egress-router` tests.
   - Implement Go `gVisor netstack` router (`SOCK_SEQPACKET` link, Slice 1A control-UDS client + relay-local monotonic freshness, Rule 4 policy engine, TCP 80/443, UDP 443, rate-limited ICMP echo, split/filtering DNS on `100.64.0.1:53` / `[fd00:c5a::1]:53`, `< 1s` revocation, payload-free JSON audit).
   - Gate: `go test -race ./...` + conformance vector parity + Containerfile build (`CGO_ENABLED=0`) + dual Gate 2 review.
2. **Slice 2B — Python Host TUN Bridge, Trusted Loopback Splicer, `dind` Seccomp Profile, and `EgressLaunchState` Extension (`oc_egress/`):**
   - Add `oc_egress/tun_bridge.py`, `oc_egress/loopback_splicer.py`, `build_dind_socket_family_seccomp` in `oc_egress/seccomp.py`, and Slice 2 launcher helpers in `oc_egress/launcher.py`.
   - Gate: `100.0%` statement & branch coverage in `--network=none` CI + SonarCloud `OK` (`0` violations) + live Fedora Silverblue SELinux Enforcing verification + dual Gate 2 review.
3. **Slice 2C — `oc-sandbox` Agent Pod Migration + Canary Harness & `tests/parallel.sh` Qualification:**
   - Migrate `oc-sandbox` interactive agent pods from `--network=pasta` to `--network=none` + `tun0` + confined router + trusted loopback splicer + `dind` seccomp/resolv.conf/keyring=false (coordinated with PRD D lane).
   - Add `tests/parallel.sh` coverage for `-P`, PRD D forwarding (`0.0.0.0` and `127.0.0.1`-only apps), Chromium, Postgres, and `dind` Compose bridge networking, plus the positive/negative canary harness.
   - Gate: `tests/security.sh` + `tests/parallel.sh` + live SELinux Enforcing canary + dual Gate 2 review.

---

## 6. Residual Risk & Open Tradeoffs

- **`interactive` data exfiltration to public internet:** By design, `public-internet` allows TCP 80/443, UDP 443, and ICMP echo to globally reachable public hosts; Slice 2 prevents host/LAN/RFC1918/metadata/VPN reachability and credential-free local pivoting, not exfiltration of workspace data to public servers in `interactive` mode.
- **DNS covert channel in `public-internet`:** Restricting DNS qtypes and blocking external port 53 closes direct DNS tunneling to arbitrary resolvers, though `A`/`AAAA` queries for attacker-owned public domains remain possible in `interactive` mode (already strictly weaker than TCP 443 to those same domains).
- **`dind` (`-D`) `--privileged` inner boundary:** As documented in `prd_l1a.md`, `dind` runs privileged inside its own userns to launch nested containers; applying `build_dind_socket_family_seccomp` + `keyring=false` + outer `--network=none` + `tun0` ensures neither `dind` nor any nested container can open `AF_VSOCK`/`AF_PACKET`/`NETLINK_AUDIT`/`io_uring_*`/`keyctl` or bypass `tun0` egress filtering.
- **Host TUN byte pump crash/restart:** If the host byte pump crashes, `tun_fd` closes and `tun0` disappears (failing closed); automatic reconnect without recreating the pod is out of scope for Slice 2A/2B (instance restart recovers cleanly).
