# PRD L1a Part 1 Feasibility Spike Findings

This directory holds the empirical feasibility probe (`probe.py`) and the Gate 1 design walkthrough
(`SLICE1_GATE1_WALKTHROUGH.md`) for [prd_l1a](../../prd_l1a.md) evaluating the proposed
**Option E** candidate architecture (Shared Live Host-Route Policy Engine: Slice 1 `--network=none`
+ L7 `CONNECT`/SNI-verified proxy for per-step `registries-only` dashboard boxes and `managed`
grants; Slice 2 confined host-side `TUN` + `gVisor netstack` L3/L4 router for transparent IPv4/IPv6
TCP+UDP/QUIC+ICMP agent pods). All Part 1 choices remain open in [prd_l1a](../../prd_l1a.md) until
recorded in a reviewed PRD update; production work is contingent on that decision record and the
required Gate 1/Gate 2 implementation reviews.

No production files (`oc-sandbox`, `oc-bridge.py`, `oc_controller.py`, `tools/dashboard/box.py`)
were modified by this spike.

## Measured Environment

- **OS / Kernel:** Fedora 45 Silverblue, Linux `7.3.3-ogc1.1.fc45.x86_64`
- **Container runtime:** rootless `podman 6.1.3`
- **SELinux:** `Enforcing`
- **Unprivileged ICMP:** `/proc/sys/net/ipv4/ping_group_range` = `0 2147483647`
- **TUN device:** `/dev/net/tun` mode `0666` (`crw-rw-rw-`)
- **Locally cached probe image:** `docker.io/library/python:3.14-bookworm` (zero network pulls)

## Empirical Probe Results (`python3 docs/prds/spikes/l1a/probe.py`)

All 6 probe groups passed with exact pre/post Podman inventory equality (`containers_delta: []`,
`images_delta: []`, `clean: true`):

| Probe | Question Tested | Measured Result | Architectural Outcome |
|---|---|---|---|
| **1a & 1b. Placement 4-A (`NETLINK_ROUTE` fd passing under SELinux Enforcing)** | Can a confined relay container (`container_t`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--network=pasta:-T,none,-U,none,--no-map-gw,--map-guest-addr,none`) execute `RTM_GETADDR` / `RTM_GETROUTE` on a host-opened `unconfined_t` `NETLINK_ROUTE` fd passed via `SCM_RIGHTS` (1a) or `--preserve-fds=1` (1b)? | Negative control passed: host `127.0.0.1` loopback unreachable (`ECONNREFUSED`, errno 111). Host `unconfined_t` connected cleanly into a container-bound UDS and passed the fd (`received_fds: 1`). **However, SELinux Enforcing denied `RTM_GETADDR` and `RTM_GETROUTE` on the passed `netlink_route_socket` with `EACCES` (errno 13) in BOTH 1a and 1b.** | **Rules out Placement 4-A on stock Fedora Silverblue SELinux Enforcing, making Placement 4-D (control-UDS IPC) the viable Linux candidate** (pending Decision 4 recording in `prd_l1a.md`) with zero custom SELinux policy modules and zero `label=disable`: the confined relay binds an isolated control UDS; the host-view helper (`unconfined_t`) connects in and serves live host-address snapshots and synchronous `check_route` RPCs. Bonus hardening: an exploited relay never holds a raw host netlink socket. |
| **1c & 1d. Placement 4-D Control-UDS RPC & Defensive Refusals** | Does host `unconfined_t` connecting via symlink-free `O_PATH\|O_NOFOLLOW` + `/proc/self/fd/<fd>` + mandatory positive `SO_PEERCRED` PID match cleanly serve `RTM_GETROUTE` (`RTM_F_FIB_MATCH`) RPCs, while refusing non-positive PID, symlink traps (`S_ISSOCK` rejection on `O_PATH\|O_NOFOLLOW` fd), and wrong peer PID? | **PASS (`rc: 0`, `verified_pid_positive: true`, `error: null`, all 3 defensive refusals `true`)**: public reference v4 returned `{type: UNICAST, dst_len: 0, has_gateway: true}`; `127.0.0.1` returned `{type: LOCAL, dst_len: 32, has_gateway: false}`. | Proves symlink-safe, peer-authenticated Placement 4-D control-IPC on **Linux (Fedora 45 Silverblue)**. Defines a clean `HostViewBackend` port for a future macOS `PF_ROUTE` helper; macOS parity remains unverified until qualified on macOS hardware. |
| **2. Cross-Container UDS under SELinux Enforcing** | Can a `--network=none` sandbox (`ifaces == ["lo"]`) connect to its own relay's UDS while another instance's sandbox is blocked by SELinux MCS isolation? | **PASS**: relay (`label=level:s0:c111,c222`, `:rw,Z`) + same-instance sandbox (`label=level:s0:c111,c222`, `:ro`) connected (`PONG`, `ifaces: ["lo"]`); different-instance sandbox (`label=level:s0:c333,c444`, `:ro`) denied with `EACCES` (errno 13). | Per-instance MCS pair + `:rw,Z` on relay only + `:ro` (never `:Z`) on sandbox enforces kernel-level cross-instance isolation without `label=disable` (measured on Linux). |
| **3. Socket-Family Seccomp Profile** | Does a profile derived from `/usr/share/containers/seccomp.json` (asserting `defaultAction == SCMP_ACT_ERRNO`, stripping `socket`/`socketpair`/`socketcall`, allowing exact 64-bit `SCMP_CMP_EQ` for `AF_UNIX`/`AF_INET`/`AF_INET6` and `socket()`-only `AF_NETLINK && arg2 == 0`, denying `io_uring_*` and keyring syscalls) block `AF_VSOCK` (incl. high bits), `AF_PACKET`, `NETLINK_AUDIT` (incl. high bits), `socketpair(AF_VSOCK)`, and `io_uring_setup`? | **PASS (14/14)**: `AF_VSOCK`, `AF_VSOCK\|(1<<32)`, `AF_PACKET`, `AF_PACKET\|(1<<32)`, `AF_INET\|(1<<32)`, `NETLINK_AUDIT` (protocol 9), `NETLINK_AUDIT\|(1<<32)`, and `socketpair(AF_VSOCK)` all denied (`ENOSYS`); `io_uring_setup` denied (`EPERM`); `AF_UNIX`, `socketpair(AF_UNIX)`, `AF_INET`, `AF_INET6`, `AF_NETLINK` (`NETLINK_ROUTE`, proto 0) all succeeded. *(Note: rely on `defaultAction: SCMP_ACT_ERRNO` rather than appending a trailing unconditional `SCMP_ACT_ERRNO` rule for `socket`/`socketpair`.)* | Direct syscall enforcement verified (14/14); production readiness remains open pending the application workload matrix (`apt`, `npm`, `node`, `git`, Chromium) required by `prd_l1a.md`. |
| **4. Rootless `podman build --network=ns:<path>`** | Can a rootless `podman build --pull=never` `RUN` step join a `--network=none` shim container's netns so `RUN` has only `lo` and routes allowed fetches through `127.0.0.1:<port>` while direct connects fail closed? | **PASS (`build_ns_rc: 0`)**: `BUILD_RUN_VERIFIED ['lo'] ALLOWED_OK 403 101` (`errno 101` = `ENETUNREACH` on direct `1.1.1.1:80`). *(Note: `--network=container:<name>` failed rootless with `cannot use networks as rootless`; `--network=ns:<SandboxKey>` succeeded cleanly.)* | Unblocks Wave 0 dashboard image builds on rootless Fedora Silverblue with zero workarounds. |
| **5. Host `RTM_GETROUTE` + `RTM_F_FIB_MATCH`** | Does `RTM_GETROUTE` with `RTM_F_FIB_MATCH` (`0x2000`) and `RTA_UID` return exact matched FIB prefix lengths alongside `(type, table, gateway, oif)`? | **PASS (`v4_fib_match_default_ok: true`)**: `127.0.0.1` & host self -> `LOCAL` (`dst_len: 32`); `::1` -> `LOCAL` (`dst_len: 128`); on-link LAN neighbour -> `UNICAST` (`dst_len: 24`, `scope: 253`, `has_gateway: false`); `1.1.1.1` & `9.9.9.9` -> identical `UNICAST` (`dst_len: 0`, `table: 254`, `oif: 3`, `has_gateway: true`); IPv6 on IPv4-only host -> `ENETUNREACH`. *(Without `RTM_F_FIB_MATCH`, single-lookup `RTM_GETROUTE` always echoes `dst_len: 32/128`!)* | Slice 1 host-view MUST set `RTM_F_FIB_MATCH` (`0x2000`) and compare `(type == UNICAST, dst_len == 0, table, gateway, oif)` strictly against reference routes (Decision 4b). |
| **6. Option E Slice 2 Preview (`podman unshare` + `TUN` + `--network=ns:`)** | Can an unprivileged helper inside `podman unshare -- unshare --net` open `/dev/net/tun`, configure synthetic IPv4+IPv6 routes, pass the `tun0` fd to the host via `SCM_RIGHTS`, and attach a `--cap-drop=ALL --read-only` Podman container via `--network=ns:<path>`? | **PASS (`podman_rc: 0`)**: container saw `ifaces: ["lo", "tun0"]`, and BOTH raw IPv4 and IPv6 UDP packets sent from inside the container arrived directly on the host process's `tun0` fd (`host_received_ip_versions: [4, 6]`). *(Note: creating the netns outside `podman unshare` fails `faccessat` permission checks; creating it inside `podman unshare` aligns userns ownership cleanly.)* | De-risks Option E Slice 2 (`TUN` + `gVisor netstack`) on Fedora Silverblue SELinux Enforcing with zero root and zero `nftables`. |

## Re-Running the Spike

```bash
python3 docs/prds/spikes/l1a/probe.py
```

Requires local `docker.io/library/python:3.14-bookworm` (no internet access required). Exits `0` only
if all 6 probe groups pass and the Podman container/image inventory is unchanged afterward.

## Remaining Non-Linux Items (Tracked Separately)

- macOS `podman machine` parity (`PF_ROUTE` / `getifaddrs` host-view helper, `podman build --network=ns:` through the macOS remote client, and Slice 2 macOS host-side TUN tunnel) will be qualified on macOS hardware before claiming macOS support.
- Multi-uplink / ECMP IPv6 route-comparison tests (Decision 4b) remain gated behind strict comparison by default until verified on an ECMP/dual-uplink fixture.
