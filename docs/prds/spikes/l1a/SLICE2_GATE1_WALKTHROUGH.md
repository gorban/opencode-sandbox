# PRD L1a Slice 2 Gate 1 Walkthrough — Option E Confined `TUN` + Userspace L3/L4 Netstack Router

- **Parent PRD:** [prd_l1a.md](../../prd_l1a.md)
- **Companion Slice 1 Walkthrough:** [SLICE1_GATE1_WALKTHROUGH.md](SLICE1_GATE1_WALKTHROUGH.md) (`#299`, `b3ac4354`; implemented in `oc_egress/`, `#305`, `5e6831d0`)
- **Empirical Linux Spike Probe:** [slice2_probe.py](slice2_probe.py) (verified on Fedora 45 Silverblue, SELinux Enforcing, rootless Podman)

---

## 1. Scope and Goal

Slice 1A (`oc_egress/`, PR `#305`, `5e6831d0`) delivered the shared Rule 4 live host-route policy engine, Placement 4-D netlink host-view and authenticated control-UDS IPC, confined `registries-only` L7 `CONNECT`/SNI+no-ECH relay, in-sandbox loopback UDS shim, socket-family seccomp generator, and hardened Podman launcher with authoritative `EgressLaunchState` custody.

Slice 2 adds the second Option E front-end for **interactive agent pods** (`oc-sandbox`) — replacing rootless `pasta` on agent pods with a `--network=none` pod attached to a `tun0` interface wired to a **confined Placement 4-D userspace L3/L4 `gVisor netstack` router** — while preserving:

- Decision 10 `public-internet` traffic (TCP 80 & 443, UDP 443 QUIC/HTTP3, ICMPv4/ICMPv6 Echo) and Decision 11 per-instance permits,
- Split/filtering DNS (`100.64.0.1:53` / `[fd00:c5a::1]:53`) satisfying `prd_l1a.md` Rule 10 (uniform refusal, zero split-horizon enumeration oracle, zero private-IP RDATA leaks, zero external port-53 bypass),
- `-P` inbound publishing and PRD D (`127.0.1.N`) per-instance loopback forwarding for both `0.0.0.0`-bound and `127.0.0.1`-only apps without `pasta`,
- Pod-local Postgres (`-p`, `127.0.0.1:5432`), Chromium (`oc_chromium.process`), and pod-local provider relays (`8401..8416`),
- Nested `dind` (`-D`, `quay.io/podman/stable`) Compose bridge networks under a dedicated `dind` socket-family seccomp profile,
- Socket-family seccomp across every pod member (agent, Chromium, Postgres, provider relays, loopback splicer, `dind`, and router), and
- The auditable, operator-only contract for any future Slice 2+ `managed`-tier `public-internet` override grant (Decision 9).

---

## 2. Empirical Linux Spike Findings (Fedora 45 Silverblue, SELinux Enforcing)

Executed via [slice2_probe.py](slice2_probe.py) on the real rootless Podman host (SELinux Enforcing, cached images only, `0o700` socket dirs, `0o600` sockets, isolated `dind-work` staging directory, before/after Podman store inventory verified clean with zero drift):

| Probe | Target Question | Empirical Result | Architectural Implication |
|---|---|---|---|
| **S2-1a** | Can a `container_t` container with `--cap-add=NET_ADMIN --device=/dev/net/tun` open `/dev/net/tun` directly? | **Denied:** `EACCES` (`errno 13`) on `system_u:object_r:tun_tap_device_t:s0` | Neither the router nor an ephemeral `container_t` setup container can open `/dev/net/tun` under stock SELinux Enforcing. |
| **S2-1b** | Can host `unconfined_t` pass an open `tun0` FD into `container_t` via `SCM_RIGHTS`? | **Dropped:** `fds_received: 0`, `msg_ctrunc: true` | SELinux Enforcing strips `tun_tap_device_t` FDs crossing `SCM_RIGHTS` into `container_t`. |
| **S2-1c** | Does a thin host `unconfined_t` `podman unshare nsenter` dumb byte pump (`tun0 <-> AF_UNIX SOCK_SEQPACKET`) into a `--cap-drop=ALL` `container_t` router with **distinct `router_mcs != pod_mcs`** work under SELinux Enforcing? | **Passed:** `tun_created: true`, `ping_group_ok: true` (`0 65534`), and a `pod_mcs` container trying to connect to the router's `router_mcs` `tun.sock` receives **`EACCES` (`errno 13`)** | All untrusted packet parsing (`gVisor netstack`), DNS filtering, Rule 4 policy, and upstream dialing stay 100% inside the confined Placement 4-D `container_t:router_mcs` router (kernel-MCS-isolated from the untrusted `pod_mcs` pod); host runs only a zero-parsing bounded byte pump. |
| **S2-2** | Do IPv4 TCP:443, IPv4 UDP:443 (QUIC), IPv4 DNS:53 + reply, unprivileged ICMPv4 & ICMPv6 echo, and IPv6 UDP:443 traverse `--cap-drop=ALL` agent -> `tun0` -> `SOCK_SEQPACKET` -> router, AND can the confined router open `SOCK_DGRAM` ICMPv4/ICMPv6 under `pasta` + `ping_group_range` + seccomp? | **All passed:** `v4_tcp_443`, `v4_udp_443`, `v4_dns_53`, `v4_icmp_echo`, `v6_udp_443`, `v6_icmp_echo`, `dns_reply: "DNS-REPLY-OK"`, `router_icmp_sockets: {v4_dgram_icmp: ok, v6_dgram_icmpv6: ok}`; agent gets `ENOENT` on `/dev/net/tun` and `EPERM` (`rc=2`) on `ip route add` | Setting `net.ipv4.ping_group_range = "0 65534"` (rootless userns GID range; `2147483647` fails `EINVAL`) inside the pod netns AND `--sysctl net.ipv4.ping_group_range="0 65534"` on the router container enables unprivileged ICMPv4/ICMPv6 without `CAP_NET_RAW`. End-to-end router-to-upstream `pasta` ICMPv4/ICMPv6 echo reply forwarding is verified as a Slice 2A live qualification check. |
| **S2-3** | Can a `--cap-drop=ALL`, `--read-only`, socket-family-seccomp trusted in-pod splicer reach an agent app bound exclusively to `127.0.0.1` inside the shared `--network=none` + `tun0` pod netns without `pasta` or `route_localnet=1`? | **Passed (pod-local reachability):** `splicer_127_reply: "LOOPBACK-127-ONLY-OK"`, `loopback_127_served: true` | Establishes pod-local `127.0.0.1`-only reachability from the confined in-pod splicer without `pasta` or `route_localnet=1` (`route_localnet=1` is never enabled on `tun0`). **Still open for Slice 2B/2C qualification:** host-side `-P` listener binding, PRD D `127.0.1.N` dynamic `/proc/<infra_pid>/net/tcp{,6}` binding/unbinding, and end-to-end host-to-pod `splice.sock` `SO_PEERCRED` + nonce splicing. |
| **S2-4** | Do nested Compose bridge networks inside `quay.io/podman/stable` (`-D`) work over `--network=none` + `tun0` under socket-family seccomp, AND are forbidden syscalls actually denied by the outer `dind` filter even inside a `--privileged --security-opt seccomp=unconfined` nested container? | **Passed (3 empirical requirements proven):** (1) read-only `/etc/resolv.conf` (`nameserver 100.64.0.1`) for `aardvark-dns`; (2) `[containers] keyring = false` via `CONTAINERS_CONF_OVERRIDE` so `crun` does not call `keyctl`; (3) dedicated `dind` seccomp profile adding only `NETLINK_NETFILTER=12` (`netavark`/`nft` fails `ENOSYS` with `NETLINK_ROUTE=0` alone). Result: **`nested_udp_seen: true`**, **`nested_payload_ok: true`** at the router, AND raw 64-bit `syscall()` probes inside a `--privileged --security-opt seccomp=unconfined` nested container confirmed the outer `seccomp-dind.json` filter denied **`af_vsock` (`ENOSYS`), `af_packet` (`ENOSYS`), `netlink_audit` (`ENOSYS`), `netlink_audit_high32` (`(1<<32)|9`, `ENOSYS`), `io_uring_setup` (`EPERM`), and `keyctl` (`EPERM`)** (`-1`). | Standard Compose bridge networks run unmodified and **automatically** egress through `tun0` -> `SOCK_SEQPACKET` -> confined router while forbidden socket families (including 64-bit high-word smuggling), `io_uring_*`, and keyring syscalls stay kernel-enforced by the outer `dind` seccomp filter even if an agent asks `dind` for a privileged unconfined nested container. |
| **S2-5** | Do real cached workloads run cleanly under `oc_egress.seccomp.write_seccomp_profile()` (`0o600`)? | **5/5 passed (`rc=0`):** `python3` (`py-ok`), `node`/`npm` (`node-ok`, `11.19.1`), `golang` (`go1.27.4`, `go-ok`), `oc-agent`/`git` (`opencode v2.3.0`, `git-ok`), headless Chromium (`<h1>seccomp-ok</h1>` with `--user-data-dir=/tmp/chrome`) | Confirms zero seccomp regressions across all core sandbox runtimes. |
| **S2-6** | Podman store inventory clean before/after all probes? | **`true`** (zero leaked pods, containers, or images) | Cleanup by immutable container/pod ID and named container tracking holds across failure and success paths. |

---

## 3. Architecture and Trust Boundaries

```
+-------------------------------------------------------------------------------+
| HOST (unconfined_t, unprivileged user)                                        |
|                                                                               |
|  1. HostViewControlClient (Slice 1A oc_egress.host_view, reused verbatim)     |
|     - Dual NETLINK_ROUTE sockets (RTM_GETADDR/GETROUTE/FIB_MATCH + mcast)     |
|     - Connects via O_PATH|O_NOFOLLOW + SO_PEERCRED (exact router PID+UID)     |
|       + control.nonce to /run/egress-ctrl/hostview.sock (0600, dir 0700)      |
|                                                                               |
|  2. Host TUN <-> SOCK_SEQPACKET Byte Pump (podman unshare nsenter -t INFRA -n)|
|     - Creates tun0 (100.64.0.2/30, fd00:c5a::2/126, MTU 1500; NO route_local) |
|     - Sets default routes (0.0.0.0/0, ::/0) + ping_group_range "0 65534"      |
|     - Connects via O_PATH|O_NOFOLLOW + SO_PEERCRED (exact router PID +        |
|       explicit expected mapped UID) + tun.nonce to /run/egress-tun/tun.sock   |
|     - ZERO packet parsing on host: MTU+1 (1501 B) reads + MSG_TRUNC drops     |
|                                                                               |
|  3. Host Inbound Forwarder (-P static + PRD D 127.0.1.N bounded watcher)      |
|     - Binds allowlisted 127.0.0.1:<host_port> and <=32 dynamic 127.0.1.N:*    |
|     - Hard-denies shared sensitive-port set (9222, 8401..8416, 5432 w/o -p,   |
|       broker/dind API ports)                                                  |
|     - Connects via O_PATH|O_NOFOLLOW + SO_PEERCRED (exact splicer PID+UID)    |
|       + splice.nonce to /run/egress-splice/splice.sock (0600, dir 0700)       |
+---------------+------------------------------+--------------------------------+
                |                              |
                | AF_UNIX SOCK_SEQPACKET       | AF_UNIX SOCK_STREAM
                | (router_mcs = s0:cR1,cR2)    | (pod_mcs = s0:cP1,cP2)
                v                              v
+-------------------------------+    +------------------------------------------+
| CONFINED L3/L4 ROUTER         |    | AGENT POD (--network=none, pod_mcs)      |
| (Placement 4-D container_t)   |    |                                          |
| --read-only --cap-drop=ALL    |    |  Interfaces: lo + tun0 (NO pasta!)       |
| --security-opt=no-new-privs   |    |  /etc/resolv.conf (ro): 100.64.0.1       |
| --security-opt=label=         |    |                                          |
|   level:<router_mcs>          |    |  - Agent (--cap-drop=ALL, seccomp=<std>) |
| --security-opt=seccomp=<std>  |    |  - Chromium (label=type:oc_chromium.proc,|
| --sysctl net.ipv4.            |    |    --cap-add=DAC_OVERRIDE, <std>)        |
|   ping_group_range="0 65534"  |    |  - Postgres (127.0.0.1:5432, <std>)      |
| --network=pasta:-T,none,-U,   |    |  - Provider relays (8401..8416, <std>)   |
|   none,--no-map-gw,           |    |  - dind (-D, keyring=false, <dind>)      |
|   --map-guest-addr,none       |    |    + nested Compose bridge -> NAT -> tun0|
|                               |    |  - Trusted Loopback Splicer              |
|  * Go gVisor netstack binary  |    |    (--cap-drop=ALL, --read-only, <std>,  |
|    (CGO_ENABLED=0, static)    |    |     sole holder of /run/egress-splice +  |
|  * Rule 4 policy engine       |    |     /run/egress-splice-nonce; connects   |
|  * Rule 10 Filtering DNS      |    |     ONLY to allowlisted 127.0.0.1:<port>)|
|  * TCP 80/443, UDP 443, ICMP  |    |                                          |
|  * Lease revocation <1s       |    |                                          |
+-------------------------------+    +------------------------------------------+
```

### Key Security Invariants

1. **Distinct SELinux MCS isolation between router and untrusted pod (`router_mcs != pod_mcs`):**
   - Unlike Slice 1A (where the sandbox connected directly to `egress.sock`), in Slice 2 **no untrusted pod container ever connects to any router socket** (`hostview.sock`, `tun.sock`).
   - Assigning a distinct MCS category pair (`router_mcs != pod_mcs`, verified non-equal) to the standalone confined router container enforces kernel SELinux MCS isolation between the router and the entire untrusted agent pod (empirically proven in S2-1c: `pod_mcs` receives `EACCES` on `tun.sock`).
2. **Zero privilege escalation in the pod or router:**
   - Agent, trusted loopback splicer, and confined L3/L4 router ALL run with `--cap-drop=ALL`, `--security-opt=no-new-privileges`, explicit MCS labels, and the `0o600` socket-family seccomp profile.
   - Live Chromium retains its existing Wayland/crashpad requirements from `oc-sandbox` (`--cap-add=DAC_OVERRIDE`, `--security-opt label=type:oc_chromium.process`) alongside the new `0o600` socket-family seccomp profile and `--network=none` + `tun0`.
   - Neither the agent pod nor the confined router container receives `/dev/net/tun` or `CAP_NET_ADMIN`.
   - `tun0` exists in the pod's `--network=none` netns solely while the host-side `podman unshare nsenter` process holds `tun_fd` open; if the host bridge exits or revokes, `tun0` disappears immediately (fail-closed kernel teardown).
3. **Zero untrusted packet parsing on the host:**
   - The Slice 2 host byte pump performs **zero** packet inspection — it only reads bounded frames (`MTU + 1` = `1501` B, dropping any `> 1500` B) from `tun0` and sends them as discrete `SOCK_SEQPACKET` messages to the confined `container_t` router (and vice versa).
   - `net.ipv4.conf.tun0.route_localnet = 1` is **explicitly forbidden** in production (never enabled on `tun0`).
4. **Authoritative launch custody (`EgressLaunchState` extension) and separate `splice_nonce_dir`:**
   - Extend Slice 1A's `EgressLaunchState` with Slice 2 host directories (`tun_dir`, `splice_dir`, `splice_nonce_dir`, each `0700`, `realpath`-verified distinct and pairwise non-overlapping with `egress_dir`, `ctrl_dir`, `nonce_dir`, and `seccomp_profile`), plus `router_mcs` distinct from `pod_mcs`.
   - **`nonce_dir`** (containing `control.nonce` and `tun.nonce`, mode `0400`) is mounted `:ro,Z` **solely** into the confined router container under `router_mcs`.
   - **`splice_nonce_dir`** (containing **only** `splice.nonce`, mode `0400`) is mounted `:ro,Z` **solely** into the trusted in-pod loopback splicer under `pod_mcs` — preventing exposure of router control/TUN nonces inside the agent pod and avoiding `:ro,Z` MCS relabel collisions between `router_mcs` and `pod_mcs`.
   - **`tun_dir`** is mounted `:rw,Z` solely into the confined router; **`splice_dir`** is mounted `:rw,Z` solely into the trusted loopback splicer (never into agent, Chromium, Postgres, or `dind`).
   - All of `egress_dir`, `ctrl_dir`, `nonce_dir`, `tun_dir`, `splice_dir`, `splice_nonce_dir`, and `seccomp_profile` are **intrinsically excluded** from sandbox/agent `extra_mounts` even when optional `protected_sources` is omitted.

---

## 4. Detailed Component Design

### 4.1 Host-Side TUN-to-`SOCK_SEQPACKET` Byte Pump (`oc_egress/tun_bridge.py`)

- Launched by the host launcher after `podman pod start` yields a live `InfraContainerID` PID (`_pod_infra_pid > 0`) and after the confined router container is running with known `router_pid`.
- Runs inside `podman unshare /usr/bin/nsenter -t <infra_pid> -n -- <python3 -IB ...>` in its own process group (`start_new_session=True`) so teardown terminates the entire group cleanly.
- **Parameterized `connect_uds_safe` contract:**
  - Extend Slice 1A's `connect_control_uds_safe` with explicit `sock_type: int` (`SOCK_STREAM` or `SOCK_SEQPACKET`) and explicit `expected_uid: int` (mandatory inside `podman unshare nsenter` where `os.getuid()` is `0`, mapped userns root, matching the router container's root-mapped UID `0` or explicit container mapped UID rather than host UID `1000`).
  - Always enforces `O_PATH | O_NOFOLLOW` + `fstat(S_ISSOCK)` + `SO_PEERCRED` matching exact `router_pid` and explicit `expected_uid`.
- **Server-side auth on `tun.sock` (inside confined router):**
  - Bound with mode `0600` inside `0700` `tun_dir`.
  - Accept-once listener (closes listening socket immediately upon accepting the host bridge, matching `RelayControlChannel`).
  - Verifies `SO_PEERCRED` peer UID matches expected host/mapped UID, enforces `5s` auth deadline, parses exact JSON frame `{"op":"tun_hello","nonce":"<64-hex>"}` (with duplicate-key rejection and strict key-set equality), verifies `tun.nonce` in constant time, and replies `{"op":"tun_hello_ok"}` before entering packet mode. Any auth mismatch or timeout fails closed and triggers router shutdown.
- **Bounded frame pump & backpressure semantics:**
  - Configures `tun0` MTU `1500` UP (`100.64.0.2/30` + `default via 100.64.0.1 dev tun0`; IPv6 `fd00:c5a::2/126` + `default via fd00:c5a::1 dev tun0`), writes `0 65534\n` to `/proc/sys/net/ipv4/ping_group_range`, and **never** writes `route_localnet=1`.
  - Reads **`MTU + 1` (`1501` B)** from `tun_fd` and uses **`recvmsg(1501)`** on `SOCK_SEQPACKET`: any packet with `len > 1500` or `MSG_TRUNC` is immediately dropped (preventing silent truncation if `dind` raises `tun0` MTU).
  - Explicitly distinguishes transient backpressure (`BlockingIOError`, `EAGAIN`, `EWOULDBLOCK`, `ENOBUFS` -> drop frame and increment drop counter) from permanent socket errors (`EPIPE`, `ECONNRESET`, EOF -> immediate fail-closed exit, closing `tun_fd` so kernel removes `tun0`).

### 4.2 Confined L3/L4 Router (`cmd/oc-egress-router/`, Go + `gvisor.dev/gvisor/pkg/tcpip`)

- **Language & Build:** Pure Go static binary (`CGO_ENABLED=0`) using `gvisor.dev/gvisor/pkg/tcpip` (`stack`, `link/channel`, `network/ipv4`, `network/ipv6`, `transport/tcp`, `transport/udp`, `transport/icmp`), running inside a `--read-only --cap-drop=ALL` container with `--sysctl net.ipv4.ping_group_range="0 65534"`.
- **Control Plane & Policy Parity:**
  - Reuses the exact Slice 1A `HostViewControlClient` protocol over `/run/egress-ctrl/hostview.sock` (`hello`/`hello_ok`, `snapshot`, `route_query`/`route_result`, `revoke`) with relay-local monotonic snapshot expiry (`max_snapshot_age_s = 10s`), off-thread snapshot reclassification, and `< 1s` revocation.
  - Implements the exact same Rule 4 classification algorithm as `oc_egress/policy.py`, verified in CI against a **shared JSON conformance test vector corpus** run by both Python `oc_egress/policy.py` and Go `cmd/oc-egress-router`.
- **Strict Packet Ingress Validation (before injecting into `gVisor netstack`):**
  1. Read `SOCK_SEQPACKET` with `recvmsg` buffer `1501` B; drop any frame with `MSG_TRUNC`, `len > 1500`, or `< 20` B (IPv4) / `< 40` B (IPv6).
  2. Enforce strict source-IP anti-spoofing: IPv4 source MUST equal `100.64.0.2`; IPv6 source MUST equal `fd00:c5a::2` (nested `dind` containers are NAT'd to `100.64.0.2` by `netavark` before hitting `tun0`). Drop spoofed sources immediately.
  3. **IPv4 strict header check:** require `IHL == 5` (zero IPv4 options) AND `(flags_frag & 0x3FFF) == 0` (drop **all** IPv4 fragments — both `MF` and non-zero fragment offset).
  4. **IPv6 strict Next-Header allowlist:** require `Next Header in {6 (TCP), 17 (UDP), 58 (ICMPv6)}` — **zero IPv6 extension headers allowed** (blocks Hop-by-Hop `0` / Destination Options `60` chaining ahead of Routing `43` or Fragment `44`, and eliminates IPv6 fragment reassembly surface completely).
  5. Drop any packet addressed to the router link IP (`100.64.0.1` / `fd00:c5a::1`) on any port other than `53` (TCP/UDP filtering DNS).
- **L4 Flow Policies, Pending-Dial Caps & Generation-Locked Revocation:**
  - **Bounded async dispatch (never stalling netstack or exhausting `hostview.sock`):**
    - Both `tcp.NewForwarder` and `udp.NewForwarder` enforce strict **in-flight pending concurrency caps** (`max_pending_dials = 64`, `max_pending_route_queries = 64`) in addition to established caps (`max_tcp_conns = 256`, `max_udp_flows = 128`). Saturation immediately emits TCP `RST` / drops UDP without spawning unbounded goroutines or flooding `hostview.sock`.
    - All upstream dials use a `context.Context` derived from the control channel's revocation context + `5s` dial timeout, cancelling in-flight dials in `< 1s` on revocation or snapshot expiry.
    - **Generation-locked post-connect registration:** after dialing upstream, the router acquires its stream-registry mutex, checks that the control channel is still active and matches the current `snapshot_gen` (re-running Rule 4 if a newer snapshot arrived during the dial), and atomically registers the socket — closing any concurrent-revocation TOCTOU window.
  - **TCP (`tcp.NewForwarder`):**
    - Allowed external ports in `public-internet` mode: **`80`, `443`** (plus active operator `IntranetPermit` / explicit port permits). External port `53` is denied (`RST`); `100.64.0.1:53` / `[fd00:c5a::1]:53` routes to internal filtering DNS.
    - Denied flows receive immediate TCP `RST` (never completing the 3-way handshake, never opening an upstream socket) + payload-free structured audit record.
  - **UDP (`udp.NewForwarder`):**
    - `100.64.0.1:53` / `[fd00:c5a::1]:53` -> internal filtering DNS. External UDP `53` -> dropped.
    - Allowed external UDP ports in `public-internet` mode: **`443`** (QUIC/HTTP3, Decision 10) + explicit UDP permits.
    - Upstream connected UDP socket accepts replies **only** from the exact verified `(pinned_ip, port)` tuple (zero open reflection), with `30s` idle timeout and `< 1s` revocation.
  - **ICMP Echo (IPv4 type `8` / IPv6 type `128`):**
    - Allowed in `public-internet` mode (Decision 10) subject to full Rule 4 classification (`classify_ip` + `route_query`), strict per-instance rate limit (`10` echo/s, burst `20`), and bounded payload (`<= 128` B).
    - Executed upstream via unprivileged `SOCK_DGRAM` `IPPROTO_ICMP`/`IPPROTO_ICMPV6` inside the confined router (`--sysctl net.ipv4.ping_group_range="0 65534"`, never `CAP_NET_RAW`), synthesizing only matching Echo Reply packets back into `tun0`. All non-Echo ICMP types are dropped.

### 4.3 Split / Filtering DNS (`100.64.0.1:53` & `[fd00:c5a::1]:53`) — Rule 10 Compliant

- Pod containers (agent, Chromium, `dind`) mount a host-generated read-only `/etc/resolv.conf` containing `nameserver 100.64.0.1` (and `nameserver fd00:c5a::1` when IPv6 enabled).
- Confined router binds upstream DNS strictly to its own read-only container `/etc/resolv.conf` (never sandbox-influenced), strips all sandbox EDNS0/ECS client options, and verifies exact `(TXID, QNAME, QTYPE, QCLASS)` on every upstream reply.
- **Query validation & qtype allowlist:**
  - Reject malformed queries, `QR=1`, `QDCOUNT != 1`, and oversized queries (`> 512` B UDP / `> 4096` B TCP). Enforce per-instance QPS (`30` q/s, burst `60`) and concurrency (`32` in-flight) caps + `5s` upstream deadline.
  - **Default allowed qtypes in `public-internet` mode:** `A` (1), `AAAA` (28), and `PTR` (12, ONLY when decoded `in-addr.arpa`/`ip6.arpa` IP passes full Rule 4 `classify_ip` + `route_query`!).
  - **Denied by default:** `HTTPS` (65) and `SVCB` (64) (prevents RFC 9460 `ipv4hint`/`ipv6hint` private-IP leakage inside `ANSWER` RDATA), `SRV` (33), `TXT` (16), `CNAME` direct queries (5), `SOA` (6), `NS` (2), `MX` (15), `ANY` (255), `AXFR`/`IXFR` — preventing internal service discovery (`_ldap._tcp`, `_kerberos._tcp`) and RDATA leaks. (If a future workflow requires `HTTPS`/`SVCB`, Gate 2 requires a dedicated strict RFC 9460 SvcParam parser that Rule-4-filters/strips `ipv4hint`/`ipv6hint` and target names.)
- **Response filtering & Rule 10 uniform refusal (anti-enumeration oracle):**
  - Strip **all** `AUTHORITY` (`SOA`/`NS`) and **all** `ADDITIONAL` records (preserving only a minimal EDNS0 OPT record when negotiated, zero glue A/AAAA).
  - For `A`/`AAAA` queries: follow/resolve terminal `A`/`AAAA` records and run **Rule 3 + Rule 4 aggregation** (`filter_dns_answers`: `> 32` answers refused; any hard-fail answer — loopback, RFC 1918, link-local, ULA, metadata, host self-IP, host on-link prefix, non-global NAT64 — **denies the entire response**; soft split-tunnel route mismatch drops only that answer). For passing `A`/`AAAA` queries, synthesize/return **only** the validated terminal `A`/`AAAA` records directly for `QNAME` (zero intermediate `CNAME` records in `ANSWER`, preventing internal alias leaks such as `app.example.com -> internal-lb.corp.local`). Never return a partial `CNAME` chain when terminal `A`/`AAAA` records are denied or empty.
  - **Rule 10 uniform refusal shape, `musl`/`glibc` `NODATA` compatibility, & timing floor:**
    - Any Rule-4 denial, denied qtype, over-limit answer set, OR upstream `NXDOMAIN` / `SERVFAIL` returns the **exact same minimal empty refusal response** (`RCODE=3 NXDOMAIN`, `ANCOUNT=0`, `NSCOUNT=0`, `ARCOUNT=0`, matching TXID/question only) with a constant post-slot refusal timing floor (matching Slice 1A's `refusal_floor_s`, default `25 ms`), preventing split-horizon internal hostname enumeration without triggering `musl` `EAI_AGAIN` or `glibc`/Go `REFUSED` retry stalls.
    - For upstream `NOERROR/NODATA` on `AAAA` (or `A`), perform a complementary Rule-4 check on the opposite address family (`A` or `AAAA`): if the name resolves to at least one Rule-4-passing public address in the complementary family, return clean empty `NOERROR/NODATA` (`ANCOUNT=0`, `NSCOUNT=0`, `ARCOUNT=0`) so IPv4-only and IPv6-only public domains resolve cleanly across `musl` (`alpine`), `glibc`, Go, Chromium, and `aardvark-dns`; otherwise (non-existent, internal, or Rule-4-denied) return the uniform `RCODE=3 NXDOMAIN` with the `25 ms` timing floor.
  - **Zero bypass:** Direct IP connections that bypass DNS still hit full Rule 4 in the L3/L4 router.

### 4.4 Inbound `-P` Publishing & PRD D (`127.0.1.N`) Loopback Splicing (Zero `pasta`)

- **Empirical scope vs open qualification:** Probe **S2-3** established **pod-local reachability** only (a `--cap-drop=ALL`, `--read-only`, socket-family-seccomp in-pod splicer reaching an agent app bound exclusively to `127.0.0.1` without `pasta` or `route_localnet=1`). End-to-end host-side `-P` forwarding, PRD D `127.0.1.N` dynamic `/proc/<infra_pid>/net/tcp{,6}` binding/unbinding, and host-to-pod `splice.sock` `SO_PEERCRED` + nonce splicing remain **open qualification gates** verified in Slice 2B/2C before retiring `pasta` on agent pods.
- **Shared sensitive-port denylist (enforced identically in BOTH host forwarder and in-pod splicer):**
  - Pinned in a shared constant set matching `oc-sandbox` (`9222` Chromium DevTools, `8401..8416` provider relays, `5432` Postgres unless `-p` with auth is enabled, plus any broker or `dind` API port).
- **Two clean host-binding modes over the same `/run/egress-splice/splice.sock` transport:**
  1. **Static `-P HOST:POD`:** Host forwarder binds each explicit `127.0.0.1:<host_port>`; the in-pod splicer validates `port` against its immutable launch allowlist (and denylist).
  2. **PRD D (`127.0.1.N`) dynamic auto-forwarding:** Because PRD D forwards arbitrary dev-server ports started *after* pod launch (and binding 64,510 ports up front exhausts `RLIMIT_NOFILE`), the host forwarder runs a **bounded pod-listener scanner** reading `/proc/<infra_pid>/net/tcp` + `/proc/<infra_pid>/net/tcp6` directly from the host (owned by the same UID, zero process forks — or piggybacking on the already-entered `tun_bridge.py` helper inside the pod netns reading `/proc/self/net/tcp{,6}`), dynamically binding `127.0.1.N:<port>` for active unprivileged (`1024..65535`) pod listeners NOT in the sensitive-port denylist, and unbinding sockets when the pod listener closes.
     - **Host FD-exhaustion DoS cap:** Dynamic host bindings are strictly capped at **`32` concurrently bound host sockets per instance** (`max_dynamic_ports = 32`); excess pod listeners are ignored and audited without leaking host FDs.
     - When PRD D auto-forwarding is enabled for an instance, the in-pod splicer enforces `port in 1024..65535 and port not in SENSITIVE_PORT_DENYLIST` (or `port in static_allowlist` when PRD D auto-forwarding is disabled).
- **Wire protocol, auth & resource limits on `/run/egress-splice/splice.sock`:**
  - Server socket mode `0600` inside `0700` `splice_dir` (mounted `:rw,Z` solely into the trusted in-pod splicer under `pod_mcs`).
  - Host connects via `connect_uds_safe(splice_dir, "splice.sock", expected_pid=splicer_pid, expected_uid=..., sock_type=SOCK_STREAM)`.
  - Splicer verifies `SO_PEERCRED` peer UID, enforces a `2s` header read timeout, parses exact-key JSON `{"nonce":"<64-hex>","port":<int>}\n` (with duplicate-key rejection and constant-time `splice.nonce` comparison from `/run/egress-splice-nonce/splice.nonce`), validates port policy, dials `127.0.0.1:<port>` inside the pod netns, replies `{"ok":true}\n`, and splices bidirectionally.
  - **Both** host forwarder and in-pod splicer enforce concurrent connection cap (`64`), header timeout (`2s`), and idle timeout (`60s`).
- **Pod-local Postgres, Chromium & provider-relay continuity:**
  - Pod Postgres (`-p`, `127.0.0.1:5432`) and pod-local provider relays (`8401..8416`) remain reachable over pod `lo` with zero changes to in-pod client URLs.
  - During Slice 2C migration, pod-local provider relays' upstream HTTPS calls route cleanly through `tun0` (TCP `443` under Rule 4 — blocking any host/LAN/RFC 1918 pivot even from a provider relay), or can migrate to standalone confined relay containers per `prd_l1`/`prd_i4a`.
  - Preserves PRD D's `--add-host <name>.oc-sandbox.internal:127.0.0.1` and retires `pasta_options` / `nft` `REDIRECT` on Slice 2 agent pods (while scoping any PRD D `CONTAINERS_CONF_OVERRIDE` strictly away from the confined router container).

### 4.5 `dind` (`-D`) Compose Bridge Networking & Seccomp Profiles

- **Two `0o600` seccomp profiles generated by `oc_egress/seccomp.py`:**
  1. **Standard sandbox/router profile (`build_socket_family_seccomp`, shipped in Slice 1A):** allows `socket`/`socketpair` for `AF_UNIX`, `AF_INET`, `AF_INET6`; allows `socket` for `AF_NETLINK` + `NETLINK_ROUTE=0` only; explicitly denies (`EPERM`) `io_uring_*`, `keyctl`, `add_key`, `request_key`; default-denies `AF_VSOCK`, `AF_PACKET`, `NETLINK_AUDIT`, `NETLINK_NETFILTER`, `socketcall`, and high-32-bit protocol smuggling. Applied to: **agent, Chromium, Postgres, provider relays, loopback splicer, confined router, and managed boxes**.
  2. **`dind` sidecar profile (`build_dind_socket_family_seccomp`, Slice 2 addition):** identical to the standard profile plus **one** additional rule: `socket(AF_NETLINK, *, NETLINK_NETFILTER=12)` (`SCMP_CMP_EQ` on arg 0 and arg 2) required by `netavark`/`nft` for nested bridge NAT. Empirically verified in S2-4 via raw 64-bit `syscall()` directly inside a `--privileged --security-opt seccomp=unconfined` nested Compose bridge container: outer `seccomp-dind.json` denied `AF_VSOCK` (`ENOSYS`), `AF_PACKET` (`ENOSYS`), `NETLINK_AUDIT` (`ENOSYS`), `(1<<32)|9` (`ENOSYS`), `io_uring_setup` (`EPERM`), and `keyctl` (`EPERM`).
- **Required `dind` container configuration (empirically proven in S2-4):**
  - Mount read-only `/etc/resolv.conf` (`nameserver 100.64.0.1`) so `aardvark-dns` starts cleanly and forwards nested DNS through the confined router's Rule 10 filtering DNS.
  - Mount read-only `containers.conf` (`CONTAINERS_CONF_OVERRIDE`) containing `[containers]\nkeyring = false\n` so nested `crun` starts without calling `keyctl`.
  - Mount ONLY `dind`-owned staging/workspace directories into `dind` (never any parent runtime directory containing `tun.sock`, `hostview.sock`, `splice.sock`, or `seccomp*.json`).

### 4.6 Future `managed`-Tier `public-internet` Override Grant Contract (Decision 9)

By default, `managed` boxes remain **`none`** (or per-step `registries-only` via Slice 1). Any Slice 2+ `managed` `public-internet` override MUST enforce all five invariants in code:

1. **Operator-only grant:** Must originate from host-trusted operator config or explicit interactive operator approval (never parsed from sandbox files, workspace config, or agent/LLM tool arguments).
2. **Time-bounded TTL:** Explicit `expires_at` (e.g. max 1 hour default); expiry triggers `< 1s` active-stream revocation.
3. **Step/instance-scoped:** Scoped to one `(instance_id, step_name)` pair; never inherited by subsequent steps or sibling boxes.
4. **Unconditional Rule 4 invariant:** Host self-IPs, host/on-link prefixes, RFC 1918/CGNAT/ULA/link-local/metadata, split-tunnel VPN destinations, non-global NAT64, and non-overridable blocks remain **unconditionally denied**. Only the destination-domain allowlist relaxes to Decision 10 (`public-internet` TCP 80/443 + UDP 443 + ICMP echo).
5. **Audit and operator disclosure:** Logged to host audit stream with a clear banner noting that `managed`-tier data-exfiltration containment is relaxed for that step (matching `docs/prds/prd_l1.md`).

### 4.7 macOS `podman machine` Parity (Planned Qualification)

- Inside the macOS Podman Linux VM, the confined Placement 4-D `SOCK_SEQPACKET` router container + VM-side `podman unshare nsenter` TUN byte pump run unchanged.
- The Mac-side host-view feed (`PF_ROUTE` + `getifaddrs` helper running on macOS) streams Mac host IPs, on-link prefixes, and reference-route queries across the VM boundary so Rule 4 evaluates the **union** of the Mac host's and the VM's interfaces/routes (blocking both VM-local and Mac-LAN/VPN targets, while `AF_VSOCK` stays denied inside every pod container).
- Full macOS qualification remains gated on a real macOS `podman machine` spike run before declaring macOS Slice 2 complete.

---

## 5. Planned Implementation Slices, Supply-Chain & CI Contract

1. **Slice 2A — Shared Policy Conformance Corpus + Go Confined L3/L4 Router (`cmd/oc-egress-router/`):**
   - Export canonical Rule 4 JSON conformance vectors shared between `tests/test_oc_egress_policy.py` and Go `cmd/oc-egress-router` tests.
   - Implement Go `gVisor netstack` router (`SOCK_SEQPACKET` link with `MTU+1`/`MSG_TRUNC`, Slice 1A control-UDS client + relay-local monotonic freshness, Rule 4 policy engine, TCP 80/443, UDP 443, rate-limited ICMPv4/ICMPv6 echo, Rule 10 filtering DNS, `< 1s` revocation, payload-free JSON audit).
   - **Go Supply-Chain & Offline CI Contract:**
     - Pin exact Go toolchain version and `gvisor.dev/gvisor` module version + checksums in `go.mod`/`go.sum`, with checked-in `vendor/` (or verified offline module vendor tarball) so `--network=none` CI runs `go test -mod=vendor -race ./...` completely offline without network access.
     - Pin router Containerfile builder and runtime base images by immutable `@sha256:...` digest, passing `tests/test_supply_chain_pins.py`.
     - Register Go unit + shared Rule 4 conformance tests as an isolated suite in `tools/ci/run.py` without altering K1-A Python coverage measurement or `tools/ci/sonar-project.properties`.
     - Include a live router-to-upstream `pasta` ICMPv4/ICMPv6 echo reply qualification check before Gate 2 sign-off.
2. **Slice 2B — Python Host TUN Bridge, Trusted Loopback Splicer, `dind` Seccomp Profile, and `EgressLaunchState` Extension (`oc_egress/`):**
   - Add `oc_egress/tun_bridge.py`, `oc_egress/loopback_splicer.py`, `build_dind_socket_family_seccomp` in `oc_egress/seccomp.py`, parameterized `sock_type`/`expected_uid` in `oc_egress/host_view.py`, and Slice 2 launcher/custody helpers (`router_mcs != pod_mcs`, `tun_dir`, `splice_dir`, `splice_nonce_dir`) in `oc_egress/launcher.py`.
   - Gate: `100.0%` statement & branch coverage in `--network=none` CI + SonarCloud `OK` (`0` violations) + live Fedora Silverblue SELinux Enforcing qualification (including host-side `-P` forwarding, PRD D `127.0.1.N` dynamic `/proc/<infra_pid>/net/tcp{,6}` binding/unbinding, and end-to-end host-to-pod `splice.sock` `SO_PEERCRED` + nonce splicing) + dual Gate 2 review.
3. **Slice 2C — `oc-sandbox` Agent Pod Migration + Canary Harness & `tests/parallel.sh` Qualification:**
   - Migrate `oc-sandbox` interactive agent pods from `--network=pasta` to `--network=none` + `tun0` + confined router + trusted loopback splicer + `dind` seccomp/`resolv.conf`/`keyring=false` (coordinated with PRD D lane).
   - Add `tests/parallel.sh` coverage for `-P`, PRD D dynamic forwarding (`0.0.0.0` and `127.0.0.1`-only apps), Chromium, Postgres, provider relays, and `dind` Compose bridge networking, plus the positive/negative canary harness.
   - Gate: `tests/security.sh` + `tests/parallel.sh` + live SELinux Enforcing canary + dual Gate 2 review.

---

## 6. Residual Risk & Open Tradeoffs

- **`interactive` data exfiltration to public internet:** By design, `public-internet` allows TCP 80/443, UDP 443, and ICMP echo to globally reachable public hosts; Slice 2 prevents host/LAN/RFC 1918/metadata/VPN reachability and local pivoting, not exfiltration of workspace data to public servers in `interactive` mode.
- **DNS covert channel in `public-internet`:** Restricting DNS qtypes to `A`/`AAAA`/Rule-4-verified `PTR` and blocking external port 53 closes direct DNS tunneling to arbitrary resolvers and eliminates `HTTPS`/`SVCB`/`SRV`/`TXT` RDATA leaks; `A`/`AAAA` queries for attacker-owned public domains remain possible in `interactive` mode (strictly weaker than TCP 443 to those same domains).
- **`dind` (`-D`) `--privileged` inner boundary:** `dind` runs privileged inside its own userns to launch nested containers; applying `build_dind_socket_family_seccomp` + `keyring=false` + outer `--network=none` + `tun0` + isolated staging mounts ensures neither `dind` nor any nested container can open `AF_VSOCK`/`AF_PACKET`/`NETLINK_AUDIT`/`io_uring_*`/`keyctl` or bypass `tun0` egress filtering.
- **Host TUN byte pump crash/restart:** If the host byte pump crashes, `tun_fd` closes and `tun0` disappears (failing closed); automatic reconnect without recreating the pod is out of scope for Slice 2A/2B (instance restart recovers cleanly).
