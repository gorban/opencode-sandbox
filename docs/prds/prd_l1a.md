# prd_l1a: Common egress relay and credential broker

Parent: [prd_l1](prd_l1.md) · [Index](README.md) · related: [prd_l](prd_l.md),
[orchestrator fleet](prd_i.md), [credential broker](prd_i3.md), [host LLM broker](prd_i4a.md),
[per-instance DNS](prd_d.md), [local HTTPS](prd_e.md) ([CA](prd_e1.md),
[leaves](prd_e2.md)), [Postgres host access](prd_a.md),
[dashboard Wave 0](prd_m.md#wave-0-prove-and-decide)

Status: **Part 1 decisions recorded (`2026-12-03`); Linux Part 1 feasibility spike and Slice 1
Gate 1 walkthrough merged in `#299` (`b3ac4354`).** Part 2 (credential broker) decisions (`2`, `3`,
`14`–`19`) remain open (`(decision needed)`). Gate 1 and Gate 2 of the
[implementation review gates](README.md#implementation-review-gates) apply before each slice is
built or merged.

## Goal

One egress solution, designed once and used by both kinds of untrusted workload:

- the **opencode agent sandboxes** that `oc-sandbox` runs in pods, and
- the **dashboard tool boxes** (`tools/dashboard/box.py`, branch `dashboard-gates`, PR #235, not
  on `main` yet).

The operator's requirements, condensed:

1. The opencode agent needs **internet egress** (its model must be able to search and fetch
   online). It gets **no unapproved intranet or host access**. The operator controls the permits.
2. Dashboard boxes may later use a **narrower** egress, for example package registries only.
   Until the relay exists, PR #235 refuses every networked step.
3. **Credential brokering where the LLM never sees a credential** (Part 2). The sandbox holds
   placeholders. Protocol-aware proxies in the middle supply the real values. The sandbox trusts
   them through certificates installed automatically. This must also work for a source that is a
   local database in the instance's docker-in-docker sidecar, and for several sources with
   different names.

## Design goals and threat classes

Design goals:

- **G1.** Untrusted code has no direct route. It reaches the outside only through a trusted
  component that applies a policy chosen by the trusted side.
- **G2.** The control does not depend on listing what must not be reached wherever that can be
  avoided. Where it cannot (`public-internet`), the list is read live from the real host, not from
  a view that may differ from it (see rule 4).
- **G3.** One mechanism with the same behaviour on Linux, on the macOS Podman machine, and on
  IPv4-only, dual-stack and IPv6-only networks.
- **G4.** Real credentials stay on the trusted side, **and** the agent cannot set or learn one
  that works elsewhere (requirement R1 in Part 2).
- **G5.** Verification that fails when a reach exists, with positive controls, on hosts whose
  interfaces are not known in advance.

Threat classes the relay must handle (a design checklist, not a statement about any release):

1. The machine the sandbox runs on: loopback, every address any interface owns, services bound to
   all addresses, the host's own link-local and virtual-interface addresses.
2. The networks that machine sits on: on-link neighbours (including those with global IPv6
   addresses), gateways, local-network services, cloud metadata endpoints.
3. Names: DNS rebinding, split-horizon names, resolver paths, redirects to internal URLs.
4. Address forms that embed IPv4 (mapped, NAT64, 6to4, Teredo).
5. Channels that are not IP: other socket families (`AF_VSOCK`), multicast and broadcast,
   abstract and path Unix sockets.
6. Other tenants: other instances, and state shared in the relay.

Background, from upstream documentation: Podman's rootless network helper (pasta) translates a
container's traffic into ordinary host sockets and has no destination policy by design. Destination
control therefore has to come from somewhere else.

## Part 1: The egress relay

### Shape

```mermaid
flowchart LR
    subgraph U["Untrusted: network namespace holds only lo"]
        APP["Agent, tools, Chromium, nested containers"]
        SHIM["Shim on 127.0.0.1 (untrusted, holds nothing)"]
        APP -->|"proxy variables, logical names"| SHIM
    end
    subgraph E["Engine host: the workstation on Linux, the Podman machine VM on macOS"]
        REL["Egress relay: no secrets, one per instance"]
        FWD["Trusted forwarder (macOS VM only): carries sockets, holds nothing"]
    end
    subgraph W["Workstation (trusted)"]
        ADP["Credential adapters: hold secrets, parse protocols"]
        FEED["Host view: addresses, prefixes, routes (macOS feed; Linux reads it directly)"]
        ADDR["Shared address policy and pinned dial"]
    end
    SHIM -->|"Unix socket per instance"| REL
    SHIM -->|"Unix socket per source"| FWD
    SHIM -.->|"Unix socket per source (Linux)"| ADP
    FWD -->|"existing prd_l1 macOS channel"| ADP
    FEED --> REL
    REL --> ADDR
    ADP --> ADDR
    ADDR --> NET["Public internet, permitted targets"]
```

- The untrusted network namespace has **no interface but `lo`** (`--network none`). There is no
  route in any protocol or address family, so a program with `NET_ADMIN` inside it still has
  nothing to connect to.
- One Unix socket per instance and policy leads out to the relay. A small **shim** inside the
  sandbox exposes it as an HTTP proxy on `127.0.0.1:<port>`, so tools use the standard proxy
  variables. The shim is untrusted and holds nothing.
- **Policy comes from the socket, never from what the client says.** The launcher creates the
  socket for an instance with that instance's policy and permits.
- **One relay per instance**, so a compromised relay does not cross instance boundaries and holds
  no state for other instances.
- The relay holds no secrets and parses no application protocol beyond the proxy request.
  **Credential adapters (Part 2) stay where [prd_l1](prd_l1.md) puts them, on the trusted
  workstation.** On macOS only the secret-free relay and a trusted forwarder run in the VM. The
  forwarder carries each per-instance adapter socket over prd_l1's existing macOS channel
  (`ssh -R`, zero secrets on the macOS worker). That channel is trusted-side plumbing outside
  rule 4's path, which governs only what the sandbox asks the relay to dial.
- Relay and adapters dial upstream through **one shared address-policy library**, an extension of
  the one [prd_l1](prd_l1.md#non-negotiable-security-invariants-red-team-hardening) invariant 2
  requires (the `oc_broker_common` spike implementation). It keeps that library's non-overridable
  blocks, apart from the one narrow change in rule 4.

### Relay contract

1. **Destination.** `registries-only` accepts exact lower-case names from its list. An address
   literal of any spelling is a string not on the list. `public-internet` accepts names and
   literals, and applies rule 4 to whichever address is dialled.
2. **The relay resolves.** The sandbox has no resolver. A name that the policy refuses is never
   looked up.
3. **Every resolved answer is classified before any connection.** If **any** answer is outside the
   policy, the name is refused. The one exception: an answer refused **only** by the route check
   (rule 4.3b) is dropped, and the other answers (for example the other address family) are
   dialled. That is safe because the dial is pinned to an answer that passed every rule. If none
   remain, the name is refused.
4. **Address classes.** An address is dialled only if all of these hold:
   1. It is globally reachable unicast according to the IANA special-purpose registries.
   2. It is not in the library's **non-overridable** blocks: loopback, link-local, multicast,
      unspecified, `::/96`, 6to4 (`2002::/16`), Teredo (`2001::/32`), and the local-use NAT64
      prefix (`64:ff9b:1::/48`). No permit lifts these. IPv4-mapped addresses are unwrapped and
      classified as IPv4.
   3. **It is not an address of the real host, not inside the prefix of any host address, and not
      inside an on-link prefix.** The relay holds, for every interface of the real host in both
      families, every address (including SLAAC temporary and deprecated addresses, VPN and virtual
      interfaces), each address **with its prefix length** (so an off-link-advertised prefix that
      holds a host address is covered), and every **connected prefix**. A neighbour on the host's
      own network is refused even when its address is global. The set is read from the real host
      and refreshed on address and route change notifications, and re-read at connect time. On
      macOS it is the **union** of the VM's and the Mac's addresses, prefixes and routes. If the set
      is unavailable or older than a fixed bound, the relay refuses everything (fail closed).
   3b. **The kernel's route for this destination is the same as the route to the public
      internet.** The relay asks the real host's routing for the destination at connect time, so
      policy routing (`ip rule` tables used by WireGuard, corporate VPNs and split tunnels) is
      applied. On Linux that is a `RTM_GETROUTE` lookup that **models the real dial**: it sets
      `RTA_UID` to the uid the connection is made as (pasta's for a relay on its own network, the
      relay's own for host networking) and no mark, because uid-range rules and marks change the
      result. On macOS the Mac-side process answers the route-get equivalent for each destination,
      interface-scoped routes included; that adds a round trip and an availability dependency, and
      a missing or slow answer means refuse.
      "Default" is defined **by comparison, not by shape**. Per family, the relay looks up fixed
      public reference addresses through the same lookup, one in each half of the address space and
      outside any operator permit. A destination passes only if its selected route has the same
      **table, gateway and output interface** as the reference route for its half. This covers a
      `/0`, `/1` pairs, OpenVPN's IPv6 split prefixes and per-table defaults alike, and it refuses
      a table selected by destination (a policy rule that sends one prefix to a table that holds
      its own `/0`) and any more specific route. Routed intranet space is refused unless a permit
      covers it. A full-tunnel VPN, where the internet and the intranet share one route, is not
      detectable this way and stays a residual risk.
      **Failure mode (availability, not security).** The comparison fails closed. On a host with
      two uplinks, or several equal-cost IPv6 routers (ECMP), two lookups for ordinary internet
      destinations can select different gateways or interfaces, so a legitimate destination may be
      refused. macOS has no routing table comparable to Linux's; its route-get answer may not
      expose a table or gateway the same way. A refusal here never lets a destination through. It
      can only break the agent's internet on such hosts. Whether the relay may treat a host's own
      default uplinks as equivalent is **left open** until the spike shows it is safe (decision
      below).
   4. **NAT64.** The well-known prefix `64:ff9b::/96` is a deliberate, narrow exception to the
      library's blocks: allowed only on an IPv6-only host where NAT64 is detected, and only if the
      embedded IPv4 address passes this rule. A **network-specific** NAT64 prefix (discovered
      through RFC 7050 `ipv4only.arpa` or RFC 8781 PREF64, embedded address read at the offset its
      length defines, RFC 6052) is **not** an exception: an address under it must pass **all** of
      4.1 to 4.3b as an IPv6 address **and** the embedded-IPv4 check. Discovery never lifts the
      local-use (`64:ff9b:1::/48`), unique-local, on-link or host-address blocks, so a wrong or
      hostile announcement cannot make an otherwise refused IPv6 address dialable. If discovery
      fails on an IPv6-only host, synthesised addresses are refused. Recorded as a change to prd_l1
      invariant 2 (narrow, and for the well-known prefix only).
   5. Operator deny ranges, for networks that use public space internally, are applied last.
5. **Pinned dial.** The relay connects to the address it just classified, once, and does not
   resolve again.
6. **Authenticate the far end where the policy can.** For `registries-only`, the relay completes a
   TLS handshake with SNI set to the allowed name and verifies chain and name against the host trust
   store before forwarding any sandbox byte. For `public-internet` there is no per-name
   expectation, so rules 3 to 5 are the control, and Part 1's residual risk says what that leaves.
7. **Forms.** `CONNECT host:port` (a byte tunnel; the sandbox's own TLS runs through it), and for
   plain `http://` URLs an absolute-form request that the relay re-frames to the origin (one
   request per upstream connection, its own length computation, no forwarded `Transfer-Encoding`,
   no auth injection). For `registries-only`, an absolute-URI `GET`/`HEAD` can instead be upgraded
   to verified HTTPS by the relay. Redirects are never followed by the relay.
8. **Ports.** `registries-only` (Slice 1 L7 relay): TCP 443 (and TCP 80 only where the fetch form
   requires it; no UDP, ICMP, or unsolicited inbound). `public-internet` (Slice 2 L3/L4 `TUN` +
   userspace netstack router, Decision 10): TCP 80 & 443, UDP 443 (QUIC/HTTP3), and ICMP echo by
   default; any other port or protocol needs an operator permit; no unsolicited inbound.
9. **Limits, logs and lifetime.** Hard limits on request line, headers, connections, idle time
   and bytes. Every decision goes to the trusted log (instance, policy, name, reason class), never
   a payload. Connections register in the instance's lease (`oc_controller`) so revoking a lease
   or permit closes them in under a second.
10. **One refusal.** The sandbox receives the same refusal, in the same shape and with similar
    timing, whether a name was refused by address class, not permitted, or does not exist. Split-
    horizon DNS therefore cannot be used to enumerate internal names. The detail stays in the
    trusted log.

### Where the relay runs and what it can see

Rule 4.3 and 4.3b only work if the relay's view of the host is the real host's. A relay in a
container with its own network sees only its own namespace, not the real host's interfaces or
routes. The relay is also the component that parses hostile bytes, so it should not run as the
operator's own account with their home directory, registry credentials, SSH material and Podman
socket in reach.

| Placement | What an exploited relay reaches | Confinement | How rules 4.3 and 4.3b get the real host's view |
|---|---|---|---|
| **Linux: relay container on its own network, with a launcher-opened route socket (`4-A`, original default; blocked by stock SELinux Enforcing -> falls back to `4-D` below)** | everything its uplink can dial, which is **everything the host can reach except host loopback**: the LAN, VPN-routed and other routed intranet space, a cloud metadata address, and the host's resolver on port 53; also the host's **address, route and neighbour tables** through the passed netlink socket, which is a target list for an attacker. No host loopback and no host abstract sockets when given the second-layer options. Rules 3 to 5 still bind every honest dial | read-only root, `--cap-drop=ALL`, `no-new-privileges`, no mounts except its socket directory, the socket-family seccomp profile, `-T none -U none`, `--no-map-gw`, `--map-guest-addr none`, no host loopback | the launcher opens a `NETLINK_ROUTE` socket **in the host's namespace** and passes the descriptor to the relay over its socket directory (`SCM_RIGHTS`). Spike `#299` proved stock SELinux Enforcing (`container_t`) denies `RTM_GETADDR`/`RTM_GETROUTE` on the passed host socket with `EACCES`, activating the `4-D` fallback below on Linux |
| Linux: relay container with `--network host` | **every host loopback service** (a host database that trusts loopback, dev servers, a browser debugging port, any TCP container API), **every instance's published and forwarded ports**, and the host's abstract Unix sockets, plus the host's network identity | as above, and `AF_NETLINK` allowed | reads the real host directly |
| Linux: confined host process, one per instance | as `--network host`, and anything the unit's confinement leaves | a user unit or `bubblewrap`: no home (`ProtectHome`), own mount namespace and `PrivateTmp`, `ProtectSystem=strict`, Podman and agent sockets inaccessible, empty capability set, `NoNewPrivileges`, `RestrictAddressFamilies` (`AF_UNIX AF_INET AF_INET6 AF_NETLINK`), a syscall filter | reads it directly |
| **Linux: relay container on its own network with a launcher-fed control channel (`4-D`, active Linux placement via Decision 4 fallback)** | as the first row (and without exposing a raw host netlink socket to the relay) | as the first row | the host-side `HostViewBackend` connects into the relay's `0600` control UDS (verified by `O_DIRECTORY\|O_NOFOLLOW`, `O_PATH\|O_NOFOLLOW`, `S_ISSOCK`, owner UID, and `SO_PEERCRED` PID matching the relay container) and serves live snapshots, per-destination route lookups, and immediate revocation; stale or missing means fail-closed refuse (proven in `#299`) |
| macOS Podman machine: relay container inside the VM | as the first row, inside the VM | as the first row | the first row's descriptor gives the VM's view; the Mac-side process supplies the Mac's addresses and prefixes, and answers the per-destination route query. The relay takes the union and refuses if either side is missing |

If the `--network host` or host-process placement is chosen, add two guards: a connect-time check
that **no loopback destination is ever dialled** (rule 4.2 already implies it), and, where the
kernel supports it, a Landlock TCP-connect port rule limiting outbound connects to the policy's
ports. **Their limits:** the no-loopback guard is in-process code, so it catches relay bugs but not
a relay that has been exploited; Landlock TCP-connect rules (Linux 6.7 and later) filter by
**port** only, so on host networking they cannot stop a connect to a host-loopback service on 80,
443 or any other permitted port. They are defence in depth, not reach limits, and are not a
substitute for the first row. In all
placements the confinement limits what the relay can read and write, and rules 3 to 5 limit what
a client can ask it to dial.

### Policies

| Policy | Who uses it | Destinations | Notes |
|---|---|---|---|
| `none` | `managed` opencode sandboxes by default | nothing | Only the brokered channels of prd_l1 exist. |
| `registries-only` | dashboard boxes; `managed` sandboxes by explicit operator grant | exact names on a per-step list | Verified TLS before forwarding (TCP 443; TCP 80 only where the fetch form requires it). Shares its list and code with the Tier 1 registry mirror in [prd_l](prd_l.md#2-tier-zero-poisoning-application-package-caching). |
| `public-internet` | `interactive` opencode sandboxes (Slice 2); `managed` sandboxes **only** by explicit operator-approved override grant in Slice 2+ (after Slice 2 Gate 1 review; Slice 1 enforces `none` and `registries-only` only) | any name or literal whose every answer passes rule 4; default ports TCP 80 & 443, UDP 443 (QUIC/HTTP3), and ICMP echo (others by permit) | The agent can search and fetch. Any `managed` override follows the override grant contract below; `raw-container-mount` stays permanently forbidden. |
| operator permit (adds to any policy except `none`) | the operator, per instance | one of the two forms below | A grant in the [prd_i3](prd_i3.md#credential-access) sense: bound to instance, destination, scope and expiry, revocable in `<1s`, shown in the trusted UI. |

**`managed` `public-internet` override grant contract (Slice 2+):**

- **Slice 1 ceiling and Gate 1 precondition:** Slice 1 (`oc_egress/`) enforces `none` and `registries-only` only for `managed` sandboxes and rejects any `managed` `public-internet` configuration. Enabling a `managed` `public-internet` override is deferred to Slice 2+ and requires its own Slice 2 Gate 1 security review before implementation.
- **Approval:** Requires an explicit, per-instance Tier-A operator approval (never inherited from config defaults, never auto-approved, and never reused across runs). The approval prompt must prominently warn that enabling `public-internet` on a `managed` sandbox allows the agent to exfiltrate broker-read data out of band. `raw-container-mount` remains permanently forbidden even under an active override.
- **Scope:** Bound to the exact sandbox instance/job incarnation (instance ID, lease/job ID, container/netns identity) and the `public-internet` port/protocol policy (Rule 4 live host-route checks remain non-overridable: host loopback, host interface addresses, on-link prefixes, and non-default routes stay refused).
- **Expiry:** Mandatory bounded TTL chosen at approval time; expires automatically with zero grace period and cannot self-renew without a fresh operator approval.
- **Revocation (`<1s`):** Every active TCP/UDP flow opened under the override registers in the instance's `oc_controller` lease and the relay/router `ActiveStreamRegistry`; operator revocation, lease revocation, or override TTL expiry closes all active flows and refuses new ones in `<1s` (Rule 9).

Permit forms:

- **Intranet target:** a name, the address range its answers must fall in, ports and expiry. It
  may cover private and on-link space, since that is where intranet servers are. It never covers
  the non-overridable blocks or an address of the host itself.
- **Host service** (a dev server or database on the workstation; decided `2026-12-03`: dedicated
  per-permit forwarder, out of Slice 1 scope): the trusted
  side runs a **dedicated forward for that one permit** to one loopback port on the host. The
  sandbox sees a logical name on its own socket. The relay never dials a host address, so rule 4.3
  stays absolute. A service reached this way sees a connection from the host's loopback, so a
  service that trusts loopback must authenticate (the lesson of [prd_a](prd_a.md)).
  - The approval card says that **permitting a loopback port grants that service's full
    authority**, not a narrow capability.
  - Dangerous ports are refused by default and cannot be permitted without a separate, explicit
    override: a container or Podman API, a Chromium DevTools port, the ports `oc-sandbox` already
    refuses to publish, other instances' forwarded addresses, and the ports of the broker and relay
    sockets themselves.
  - The permit pins a port, not a process. If the approved service is down, another process may
    have bound the port. The forward checks the listener's owner at connect time where the OS
    exposes it, and refuses if that owner changed since approval.
  - On macOS the forward reaches the **Mac's** loopback through a trusted Mac-side process that
    dials `127.0.0.1:<port>` on the Mac and exposes it over prd_l1's existing channel, which the
    VM-side forwarder carries. The VM's own loopback is never the target.

A permit holds a name and the range its answers must fall in, so a changed DNS answer cannot turn
a permit into a path to somewhere else.

### The sandbox side

- **Slice 1 (`registries-only` / dashboard boxes): no resolver and no route.** The sandbox runs with
  `--network=none` plus the loopback shim to the relay UDS. Name lookups by tools that do not use
  the proxy fail at once, which is intended. Tool-by-tool matrix verification for registry/package
  clients (curl, git over HTTPS, npm, pip, uv, cargo, go, node, python, Java, `gh`, apt, Chromium)
  is tracked under Remaining Part 1 spikes below.
- **Slice 2 (`interactive` agent pods): transparent L3/L4 routing without `NET_ADMIN` in the
  sandbox.** Under Decision 1 (Option E), `interactive` pods attach to a confined host-side `TUN`
  + userspace netstack router (`--network=ns:`), so proxy-unaware tools, UDP/QUIC (port 443), and
  ICMP echo work without adding proxy env plumbing or `NET_ADMIN` inside the untrusted sandbox.
- **Chromium** takes the proxy through the managed policy file `oc-sandbox` already writes when
  running under `registries-only`, or routes transparently through the Slice 2 `TUN` netstack in
  `interactive` pods.
- **Non-HTTP tools** (git over SSH, a database client on a public host) go through `CONNECT` with
  a port permit in Slice 1, or directly via a port permit through the Slice 2 `TUN` router.

### docker-in-docker

The `-D` sidecar is **rootless Podman** (image `quay.io/podman/stable`) serving a
Docker-compatible API, not a Docker daemon. Its model with no uplink needs stating precisely:

- Only nested containers on `--network host` share the pod's namespace. They see the pod's
  loopback, the shim and the logical-name addresses.
- Nested containers on the default network, and every Compose bridge network, use the sidecar's
  own rootless networking, which needs an uplink to start. Without one they would not start. Even
  if they did, `127.0.0.1` inside them is their own loopback, so the shim and the logical names
  are unreachable. Pod `--add-host` entries do not reach nested `/etc/hosts`.
- The agent drives the sidecar's API and can ask for an unconfined nested container, so a seccomp
  profile for "nested containers" is not a control. The profile belongs on **the sidecar container
  itself**; everything it starts inherits that filter.
- The sidecar's own pulls and proxy settings use its environment and `containers.conf`, not
  Docker daemon settings.

Options for nested networking (decision and spike below): make `host` the nested default and
require Compose `network_mode: host`; or give nested containers `none` networks plus the shim; or
run an internal nested network with the shim and logical-name entries injected per container. The
Slice 2 spike covers Compose with a bridge network, and `tests/parallel.sh` gets the same case.

### Pod-network features that must keep working

The agent pod's network today supplies inbound publishing (`-P`), the per-instance forwarding of
[prd_d1](prd_d1.md), host Postgres access ([prd_a](prd_a.md)), Chromium's access to pod apps, and
the host LLM broker's port ([prd_i4a](prd_i4a.md)). Under Option E Slice 2 (`TUN` + userspace
netstack replacing `pasta`), the pod keeps all of them.

- **Inbound publishing (`-P`) and forwarding (Slice 2 spike).** Under Option E Slice 2, the
  host-side `TUN` + userspace netstack router handles `-P` inbound splicing and per-instance
  forwarding without `pasta` (candidates retained for comparison if needed: a host-side forwarder
  entering the pod's namespace, or a trusted container joining the pod's namespace).
- **The LLM broker and credential channels** move onto per-instance Unix sockets, as prd_l1
  already does for `managed`.

### Platforms and networks

| Case | How the design behaves | To prove |
|---|---|---|
| Linux, rootless Podman | Relay in its own container using Placement `4-D` (decided `2026-12-03` after `#299` proved stock SELinux Enforcing blocks `4-A` with `EACCES`). Adapters on the workstation. | Canary and preflight. Per-instance MCS SELinux UDS isolation (`#299` proven for Slice 1; Slice 2 `TUN` + netstack pending). |
| macOS Podman machine | Relay and trusted forwarder in the VM. **Adapters stay on the workstation** (prd_l1 zero-secrets-on-macOS-worker). Rule 4.3 and 4.3b use the union of the VM's and the Mac's view. | Canary listeners on the VM **and** the Mac. Sockets across the machine boundary. `AF_VSOCK` denied. The Mac-side feed. |
| IPv4-only, dual-stack | Sandbox unaffected. Relay classifies every answer and dials only passing ones. | Mixed-answer and split-horizon tests. |
| IPv6-only (DNS64/NAT64) | Sandbox unaffected. Rule 4.4 applies. | An IPv6-only run, with and without NAT64, and with a network-specific prefix. |

### Hardening

- **Socket families (seccomp)** for the workload, the shim and the dind sidecar container:
  `socket` and `socketpair` only for `AF_UNIX`, `AF_INET`, `AF_INET6` and `AF_NETLINK`, comparing
  the family with the upper 32 bits masked; deny `io_uring_setup` (it can create sockets without a
  `socket` call); native architecture only. This closes `AF_VSOCK`, which a network namespace does
  not scope.
- `--cap-drop` as today, `no-new-privileges`, no host namespaces, no Podman or Docker API socket
  from the host, no agent socket. The dind sidecar keeps its extra rights inside the empty
  namespace.
- The relay's confinement is the one in the placement table above. Adapters stay where prd_l1 puts them.

### Image builds (rootless `podman build`)

`podman build --network` configures only the `RUN` steps, and a rootless build cannot join a named
network for them. `FROM` and `ADD <url>` are fetched by the builder itself, outside the sandbox.

- **Trusted Containerfile** (the tool's own, digest-pinned bases): pull bases beforehand on the
  trusted side (`--pull=never` in the build), forbid `ADD <url>`, and give `RUN` steps the relay by
  joining a namespace that holds the shim (`--network ns:<path>`; spike, including through the
  macOS remote client). Fallback: prefetch with a trusted fetcher, then build with
  `--network none`.
- **Untrusted Containerfile:** run the builder itself inside the sandbox, so `FROM`, `ADD` and
  `RUN` all happen in the empty namespace. Screening `ADD` lines on the host is rejected as a
  control: variable expansion and continuations defeat it.
- PR #235 refuses image builds, dependency resolve and refresh-install until this exists.

### Verification

- **Preflight on every start (fails closed):** interfaces are exactly `{lo}` with no other route;
  `socket()` fails for `AF_VSOCK` (also with high bits set) and `AF_PACKET`; `io_uring_setup`
  fails; the mount table is the expected one; a refused name is refused and one allowed fetch
  succeeds.
- **Canary, at install, after upgrades and in CI on each platform.** Ground truth is recorded on
  the **real host**, not reported by the prober: listeners on the wildcard addresses in both
  families (TCP and UDP), an abstract Unix socket, and a vsock listener where allowed. Targets come
  from live state plus fixed special addresses and every spelling of each. Required targets include:
  - an address of the host on a **second interface**, and one on a VPN or virtual interface;
  - an address **added after the relay started**, and a SLAAC temporary or deprecated address;
  - a destination reached through a **static route**, a **policy-routed split tunnel** (a table
    selected by `ip rule`; must be refused), and a **VPN that installs a split default** (`/1`
    pairs; must still allow the internet) and one that also pushes a more specific intranet
    prefix (that prefix must be refused); a **policy-rule split tunnel whose own table holds a
    `/0`** (a destination-selected table; must be refused); **OpenVPN's IPv6 full-tunnel
    prefixes** (`::/3`, `2000::/4`, `3000::/4`, `fc00::/7`; the internet must still be allowed
    over both families, and a name with one refused answer must still dial the other); **a host with
    two default uplinks and one with several equal-cost IPv6 routers** (ordinary internet
    destinations must not be spuriously refused, or the refusal is recorded as the known
    availability limit); on macOS,
    interface-scoped routes and a split-default VPN, queried per destination;
  - an address inside the prefix of a host address that is not a connected route;
  - a **LAN neighbour's global IPv6 address** in the host's on-link prefix, and a neighbour's
    private address;
  - on macOS: the **Mac's** global addresses and the Mac's LAN prefixes, with the canary running on
    the Mac, not only in the VM;
  - names whose answers are mixed (one global, one refused), rebinding answers, and NAT64
    synthesised forms (well-known and network-specific) embedding private addresses.
  Every negative needs a **positive control** (the same probe from an unconfined position, and from
  a default-network container, must hit the canary, or the run is *inconclusive*, never *pass*).
  ICMP has no unprivileged ground truth, and the test output says so.
- **Relay tests with no containers:** a client wired straight to the relay socket, with the bypass
  corpus, poisoned DNS layer by layer, a self-signed certificate for an allowed name, limits, and
  **uniform refusal** (class, not permitted and NXDOMAIN cannot be told apart).
- **Real Podman** with the stubs and scratch homes that
  [AGENTS.md](../../AGENTS.md#safety-rules-learned-the-hard-way) requires. Exact-name cleanup only.

### Using the existing tiers

| Tier or consumer | Network | Relay policy | Credentials |
|---|---|---|---|
| opencode `interactive` ([prd_l1](prd_l1.md)) | Option E Slice 2: confined host-side `TUN` + userspace L3/L4 netstack router (`--network=ns:`, replacing `pasta`), per-instance control UDS | `public-internet` (TCP 80/443, UDP 443, ICMP echo default) plus operator permits | host-brokered (Path A, or the Part 2 option chosen) |
| opencode `managed` | `--network=none` and UDS as today (Slice 1); Slice 2 `TUN` only if an operator explicitly approves a `public-internet` override | `none` by default; `registries-only` by explicit operator grant; `public-internet` only by explicit operator-approved override grant in Slice 2+ after its own Gate 1 security review (Slice 1 enforces `none`/`registries-only` only) | host-brokered only; `raw-container-mount` stays permanently forbidden |
| dashboard box | Option E Slice 1: `--network=none`, loopback shim, per-instance UDS to confined Placement 4-D L7 relay | per-step `registries-only` allowlist (verified TLS SNI/cert + ECH rejection) | none |

What stays true from [prd_l1](prd_l1.md): in `interactive` the agent can still copy broker-read
data out over the internet, now through the relay.

### opencode agent pods: what they need, and an interim filter

Today's pods use Podman's default rootless networking (`--network pasta:--host-lo-to-ns-lo`), and
the [security notes](../security.md) describe the result: outbound is open, including the LAN, and
host services bound to all addresses are reachable. The operator's policy narrows that. The agent
keeps the internet. It loses the host and the intranet, except by permit. Every container in an
instance pod (the agent, Chromium, Postgres, the provider relays and the docker-in-docker sidecar)
shares the pod's network namespace, so one control at the pod covers all of them. The sidecar's
nested containers are covered only in host mode, until each other mode is proven (below). The OpenAI shell live end-to-end proof creates its pods with the same flags and needs the same
change. The managed worker and the orchestrator already run with `--network none` and are not
affected.

> **Status (`2026-12-03`):** Decision `1a` selected **`I-C`** (no throwaway interim `pasta`
> `nftables` filter; proceed directly to Option E Slice 1 and Slice 2, shipping the permanent
> socket-family seccomp profile with Option E). The `I-A` design and earlier `A`/`D` comparison
> table below are retained for historical design context only and will not be implemented.

**I-A, the interim filter, at the planning level** *(not selected — retained for design context only)*:

- **Order of start.** The launcher starts the pod's infra container alone, so the namespace exists,
  then applies an nftables table inside it, entering it the way [prd_d1](prd_d1.md) already
  applies and verifies its forwarding table. It reads the table back, and checks that pasta runs
  with `--map-guest-addr none`. Only then does it start or create any member: Chromium, Postgres,
  the docker-in-docker sidecar, a provider relay or the agent. A stopped pod (after a reboot or
  `pod stop`) follows the same order, never a direct member start.
- **Every start and attach path verifies first**, and refuses on a missing or different table:
  setup only (`-n`), a relaunch while the agent already runs, a shell attach (`-x`), and the
  managed hand-off, where the session broker, not the launcher, creates the agent and the relay
  containers in the prepared pod.
- **Existing pods.** The pod configuration label gets a new version, and it is compared on
  **every** launch, not only with `-r` or `-P` (as [prd_d1](prd_d1.md) also requires). A pod
  created before the filter is recreated, never reused with its old network options and name
  files.
- **A failed check while members run.** If the label is stale or the table does not verify while
  any member of that instance's pod is running (an agent from before the upgrade, a sidecar
  started by hand), the launcher first stops that pod's members, by exact container ID and only
  after checking the instance's owner labels. It then applies, verifies and starts again in the
  order above. If it cannot show that every member stopped, it **fences** the namespace instead,
  and the fence is durable:
  - **Tied to the exact pod.** The launcher writes an owner-only fence record in its state
    directory before acting. The record names the instance, the pod ID, the infra container ID,
    the namespace path, the exact IDs of the members that did not stop, and the pasta process it
    stops.
  - **Stopping pasta safely.** The launcher checks the pod's owner labels before it resolves the
    infra container's namespace. It pins the candidate process with a process file descriptor and
    re-checks, through that descriptor, that it is the same user's `pasta` executable bound to that
    namespace with the expected start time. Matching command-line text is never enough. It signals
    only through the descriptor. If the namespace is held by anything other than pasta, the fence
    is unverified.
  - **The fence works without the table.** pasta is the namespace's only path out. Stopping it
    cuts every route off the pod, and nothing re-creates it while the namespace lives, because a
    member restarted by hand rejoins the same namespace with no uplink.
  - **Re-checked on every launch and attach** for that instance while the record exists. While
    any recorded member still runs, every launch and attach is refused and the remaining
    containers are named. A verified fence clears only the egress hazard, never this refusal. A
    pasta process serving that namespace again, or a changed namespace while recorded members run,
    makes the fence unverified.
  - **Recovery** happens only after every recorded member is gone. The launcher then recreates the
    pod, applies and verifies the new policy in the order above, and only after that deletes the
    record and allows launches. A reboot ends the old members, so the next launch recovers the
    same way.
  - **Unverified containment.** If the fence cannot be established or later stops verifying, the
    refusal stays, and every launch warns that the instance may still have unfiltered egress and
    names the containers for the operator to stop.

  Tests cover a running pre-filter pod, a stale label, a member that will not stop (fenced, then
  recovered after it exits), a relaunch and an attach while fenced (both refused), a recycled
  process ID and a non-pasta holder (both unverified), and a fence that cannot be verified
  (refused with the warning).
- **Outbound policy, by destination, for every IP protocol** (not only TCP, UDP and ICMP):
  - accept loopback and replies to inbound connections;
  - accept Podman's DNS forward address, on TCP and UDP port 53 only;
  - accept the ICMPv6 neighbour and router discovery types that the pod's IPv6 default route needs,
    on link-local and link-scope multicast addresses only;
  - accept the operator's permit set;
  - refuse every address that is not globally reachable unicast: the IANA special-purpose
    registries, plus 6to4, Teredo, `::/96` and the NAT64 local-use prefix, as rule 4.2;
  - refuse the well-known NAT64 prefix `64:ff9b::/96`, which the registry marks globally reachable,
    wherever its embedded IPv4 address is not global (each refused IPv4 block mapped into it), or
    the whole prefix where the host has no NAT64;
  - refuse the host's own addresses and prefixes on every interface, from a complete snapshot
    taken at launch (both families, every interface, every address with its prefix length). If the
    snapshot cannot be read, is partial or does not parse, the launcher compiles no table and
    refuses to start. Fixture tests cover each of those cases;
  - accept everything else.

  The `forward` chain drops everything. The pod is created with `--map-guest-addr none`, so no
  address in the pod stands for the host.
- **Name files.** The pod's `/etc/hosts` does not inherit the host's own entries (Podman's
  `base_hosts_file`). Names that stand for the host (`host.containers.internal`, which a Podman
  machine maps to its host side) are not written. `resolv.conf` lists only the DNS forward address.
  Gate 1 settles the exact Podman options.
- **Socket families.** nftables cannot see `AF_VSOCK` or `AF_PACKET`, so I-A includes the
  socket-family seccomp profile (Hardening above) on **every** pod member: the agent, Chromium,
  Postgres, the provider relays and the docker-in-docker sidecar.
- **Nested containers.** Nested `--network host` containers run in the pod's own namespace, so
  the table applies to them directly. Nested containers on the sidecar's default network and on
  Compose bridge networks, and any other nested network helper, are **not** counted as covered.
  Each such mode is admitted only after evidence shows that its traffic crosses the pod's filter.
  Until then the sidecar's configuration refuses it, and only host mode is allowed.
- **No container in the pod can change the table.** None holds a network-administration right in
  the user namespace that owns the pod's namespace; the sidecar's nested containers get theirs only
  in a child namespace. The canary checks this from each container. Any later design that adds
  `NET_ADMIN` to a pod member, such as a transparent redirect (decision 8), breaks this and must
  answer it.
- **Namespace re-creation.** The table goes away when the pod's namespace is re-created
  ([prd_d1](prd_d1.md) row 23). Every member start goes through the order above, so nothing
  started by the launcher or the session broker runs without it. A member restarted by hand outside
  them runs unfiltered until the next start or attach verifies and re-applies.
- The same table would have been reused if decision 1 had picked option D, and is moot under
  Option E (and Option A).

Containers outside the instance pods that the launcher runs with a network are not agent code and
are tracked separately: the OpenCode updater's staging container and the short Chromium
profile-lock cleanup container. Each should get `--network=none` or its own narrow egress.

**Historical comparison — what the agent needs under the original draft choices (`I-A`, `A`, `D`):**
*(Superseded on `2026-12-03` by **Option E**, where Slice 1 serves `registries-only` boxes over
`--network=none` + L7 relay and Slice 2 serves `interactive` pods transparently over a confined
host-side `TUN` + userspace netstack with TCP 80/443, UDP 443/QUIC, ICMP echo, `-P`, and Compose
support.)*

| Need | Today | Interim filter (1a, I-A) | Relay, no-interface pod (1, A) | Relay, pasta kept, loopback-only filter (1, D) |
|---|---|---|---|---|
| Web search and fetch (OpenCode, Chromium) | direct | direct, public addresses only | proxy variables and Chromium policy, through the shim | as A |
| git over HTTPS | direct | direct | proxy variables | as A |
| git over SSH to a public host | direct | direct | `CONNECT` with a port-22 permit and an SSH `ProxyCommand` in the image | as A |
| HTTP/3 and other UDP to public hosts | direct | allowed | none; clients fall back to TCP | as A |
| Direct LLM API keys passed to OpenCode | direct | direct | through the relay (`public-internet`) | as A |
| Host-brokered provider relays (pod loopback, then a mounted Unix socket to the host broker) | Unix socket | unchanged | unchanged | unchanged |
| The pod's Postgres, Chromium DevTools and other pod-local services | pod loopback | unchanged | unchanged | unchanged |
| The host bridge (`.bridge/` files) | files | unchanged | unchanged | unchanged |
| `-P` publishing (inbound) | pasta | unchanged; replies match the inbound connection | decision 6 | unchanged |
| docker-in-docker image pulls and builds | direct | direct, public addresses only | proxy settings in the sidecar | as A |
| docker-in-docker nested containers, Compose bridge networks | nested rootless networking | host mode unchanged and filtered; default and bridge networks once shown to cross the filter, otherwise refused | decision 7 | they start, but reach the shim only with extra plumbing (decision 7); nested clients need the proxy settings |
| Name resolution | the host's resolver through Podman's DNS forward | unchanged; internal names still resolve, their addresses are refused | none in the sandbox; the relay resolves | as A |
| Operator permits | none needed | address or prefix, optional port; a name only as resolved at launch | names, addresses, ports, host services (decision 5) | as A |

**Limits of I-A** (why it is interim):

- It is an address-class filter with no names.
- It does not see:
  - routed intranet that uses public address space (split-tunnel VPN routes);
  - a LAN neighbour's global IPv6 address, unless the host's on-link prefixes are in its set;
  - host addresses that appear after launch;
  - a network-specific NAT64 prefix.

  Rules 4.3, 4.3b and 4.4 of the relay close those properly.
- DNS still goes through the host's resolver. On many hosts that is a local stub. The agent can
  still learn internal names and the addresses behind them, even though it cannot connect to them.
- It needs `nft` on the host and the namespace entry that prd_d1 uses.
- On a macOS Podman machine the launcher would read only the VM's interfaces, not the Mac's own
  addresses or its on-link IPv6 prefixes. A macOS worker needs the Mac's view added (as rule 4.3
  does for the relay) and its own qualification.

### Residual risk (Part 1)

- Container and runtime escapes defeat every boundary here. A VM is the answer and changes
  nothing in this design.
- `public-internet` is an address-classification control with no per-name certificate check.
  **"Global" does not mean "not the LAN."** Rules 4.3 and 4.3b refuse on-link prefixes, host
  prefixes and anything whose best route is not the default route. Known limits that remain: a
  prefix delegated to the LAN that the host reaches through the default gateway, a router that
  forwards a public address back to a host service (hairpin), a **full-tunnel VPN** (all traffic
  uses the default route, so intranet space behind it looks like the internet), and organisations
  that use public space internally. The operator deny list and the permit model answer these. They
  are not closed automatically.
- The tunnel form lets the sandbox speak any HTTP method to a registry and reach other tenants of
  its CDN. The fetch form removes this where a client can use it.
- The relay parses bytes from untrusted clients. It stays small, pinned, per instance and
  read-only. An exploited relay's reach depends on its placement (table above). With host
  networking it includes host loopback services and **every instance's published and forwarded
  ports**, which crosses instance boundaries despite one relay per instance. The recommended
  placement avoids that reach.

### Estimate for Part 1

Original baseline planning estimate (prior to the `2026-12-03` Option E + `I-C` decisions and `#299`
Linux feasibility spike) for one person who knows the code, including the first spike and before
review rounds: first spike 2 to 3 (relay, inbound, nested networking, builds, seccomp, tool
matrix); relay, shim, confinement and shared library 5 to 8; route-table checks (rule 4.3b) and
change tracking 2 to 3; canary harness 3 to 5; dashboard box migration 2 to 3. That is **14 to 22
working days for the dashboard slice on Linux**, which is **about 3 to 5 weeks of work, and about
4 to 7 calendar weeks once Gate 1 and Gate 2 reviews and the fix rounds they bring are counted**.
This is the one calendar figure other PRDs use. Add macOS (VM relay, Mac
feed, forwarder, host-service forward) 3 to 5; inbound 2 to 3; nested networking 3 to 5; agent-pod
migration with `tests/parallel.sh` coverage 5 to 8. Total about **27 to 43 working days, roughly 5
to 9 weeks**, before review calendar time.

## Part 2: The credential broker

### What [prd_l1](prd_l1.md) decided, and what the operator proposes

[Path A](prd_l1.md#architectural-decision-path-a-unified-zero-mitm-host-broker--protocol-adapters)
chose zero TLS interception: native base-URL configuration for HTTP clients, and per-protocol host
adapters for Postgres and SSH, with a disposable per-job secret as the only thing in the pod.
It **rejected** a placeholder-substituting MITM for the core, for two reasons: a placeholder
swapped anywhere in a request is a **reflection oracle** on allowed hosts, and rules keyed to
binary identity collapse in a shell. That rejection was reasoned. This PRD does not overturn it. It
records the operator's proposal fairly and asks for a decision.

**The operator's proposal (2026-12-01).** The agent configures a data source with names it chooses:
host `SQL_HOST`, user `SQL_USERNAME`, password `SQL_PASSWORD`. There can be several sources (for
example `SQL_AUTH_HOST` and `SQL_APP_HOST`). `SQL_HOST` may map to an external server (T-SQL,
Postgres, Mongo and so on) or to a database container in the instance's docker-in-docker sidecar.
A protocol-aware proxy terminates the connection and supplies the real values upstream, and the
sandbox trusts it through certificates installed automatically. The system generates one
certificate valid for every name, or one per name, special-cased per protocol. The LLM never sees a
real credential and still writes the placeholders.

### What Path A already does

Path A's adapters already run the typed-field model the proposal needs. The Postgres adapter
authenticates the pod leg with the job token, runs SCRAM upstream with the host-held role, and pins
the upstream user. HTTP `inbound_auth` verifies the job token, strips it, and injects the upstream
credential. Environment variable names can already be the operator's (`SQL_PASSWORD` holding the
job token), and the host can already be a name through `--add-host`. What the proposal adds is:
**TLS on the pod leg**, logical names with per-source certificates, a CA trusted in the sandbox,
**TDS and MongoDB adapters**, and, separately, **interception of real public host names** (the
"Path B" that prd_l1 deferred).

### Hard requirement R1: the agent cannot set or learn a usable upstream credential

For every brokered upstream identity, the agent must be unable to set, change, mint or learn a
credential that works outside the broker. "The LLM never sees a credential" does not hold if the
agent can create one. Each adapter meets R1 by at least one of the following, and is qualified
against it before it is enabled:

- **The identity has no right to change or create credentials, where the server has such a
  right to withhold.** MongoDB roles without `changeOwnPassword` or user-management actions. For
  HTTP, a wire policy that denies credential-minting routes (tokens, deploy keys, API keys, app
  passwords) by default and allows one only by an explicit grant. **Postgres has no privilege that
  stops a role changing its own password**, so a read-only role alone does not satisfy R1 there.
- **Any credential it could set is unusable except through the broker.** For Postgres and other
  password databases, in this order of preference:
  1. **Non-password upstream authentication:** a client certificate held by the broker, or IAM
     authentication (on RDS a role granted `rds_iam` cannot use password authentication), so there
     is no password to set or learn. **Precondition:** no `pg_hba` line may accept a password for
     that role from any address, because the role can still set a password and a broad
     `host all all ... scram-sha-256` line would make it usable. On a self-hosted server, state
     and check this condition.
  2. **A server-side password-check hook** that refuses changes, where the operator controls the
     server. Managed Postgres usually exposes no `pg_hba` and may not allow the hook.
  3. **Source-address binding** (a `hostssl` rule bound to the broker's address) **only where that
     address is used by nothing else**: not by another instance's relay on the same workstation,
     not by other users or processes on it, and not shared through a NAT with other devices. It
     is the weakest option, because it cannot be verified from the PRD's side and, since a
     changed password locks out the broker's own copy, it does not stop the agent breaking the
     broker's credential (an availability failure).

Add R1 to prd_l1's invariants. **Canary** (run for every adapter against a synthetic upstream): a
credential change attempted through the brokered session is refused or has no effect from outside
the broker; **no `pg_hba` line accepts a password for the role, and a self-set password does not
authenticate from any address**; **the broker's own credential still works afterwards**; and the
same attempt, and a use of any credential it set, from **another instance on the same host** (the
same source address) fails.

### The reflection oracle, concretely

If a proxy replaces the placeholder **wherever it appears** in the bytes the sandbox sends, the
agent can place the placeholder somewhere the upstream will hand it back:

- inside a SQL string (`SELECT '<placeholder>'`): the server returns it as a result row, an error
  message that quotes the statement, or a log table;
- in the body or a header of an HTTP request to an endpoint that echoes, stores or logs what it
  receives (debug and echo routes, error pages, webhook and paste-style endpoints);
- in any connection field the server exposes afterwards (application name, session options,
  client metadata).

Scrubbing responses does not repair this: the upstream can return the value re-encoded, split into
characters or as a side channel, so a scrubber must know every transformation. The control that
works is **never to substitute where the agent can steer the upstream to reflect it.**

### Mitigations that keep the operator's experience

These define option (b1) below. Option (c) drops them. They narrow the oracle to the
authentication path, and **a single parser slip reopens it**, so they depend on tests and review.

1. **Authenticate the sandbox leg with the whole expected value, then act on the typed fields
   yourself.** For HTTP, adopt prd_l1's `inbound_auth` word for word: the grant fixes the scheme
   and template; the adapter verifies that the **entire** client value equals the expected token
   form, strips it, and writes the upstream value itself. The agent cannot pick a scheme or a
   position, so a value such as a different scheme carrying the placeholder is rejected, not
   rewritten. The adapter re-frames every request: it computes the length itself, sends one
   request per upstream write, forwards no pipelined requests or `Transfer-Encoding`, and offers
   only HTTP/1.1 on the sandbox leg unless it parses HTTP/2 fully.
2. **Database protocols are terminate-and-re-authenticate**, not byte substitution. The adapter is
   a server to the client (checking the placeholder or job token) and a client upstream (with the
   host-held credential). The closed list of client-supplied fields it carries across is per
   protocol; every other field is dropped or set by the adapter.
3. **Destination binding.** A placeholder is valid only for the exact `(name, port, protocol)` of
   its grant, including after an upstream redirect.
4. **Typed parsing, fail closed.** An unknown field, duplicate field or framing disagreement ends
   the connection.
5. **Wire policy still applies.** HTTP routes keep Path A's method and path rules, header allowlist
   and `TRACE`/echo denial. Database sources keep separate least-privilege RO and RW roles. A
   credential the agent can **use** is as strong as the upstream role. Brokering hides the value,
   not the authority. R1 covers the authority to create one.
6. **Reflection canary.** Plant a synthetic secret, send the placeholder in every field of every
   adapter (including scheme switches and smuggling shapes for HTTP), and assert that no response,
   error, log or server-visible state contains the secret or a recognisable transformation.
7. **Identity is visible; secrets are hidden.** See "What an authorised session reveals" below.

### Per-protocol behaviour

All sandbox-side legs use TLS terminated by the adapter with a certificate for the logical name
(see names and certificates). Upstream legs use verify-full against the real server name, as Path
A requires, and never downgrade.

| Protocol | Sandbox leg | Fields carried across | Upstream | Protocol-specific care |
|---|---|---|---|---|
| HTTP(S), Path A routes | base URL and job token as in Path A | none: the adapter writes the upstream `Authorization` | HTTPS, verify-full, pinned dial | No interception. Interception of real public host names is option (b2). |
| Postgres | `SSLRequest` answered `S` (Path A answers `N`); direct TLS (`sslnegotiation=direct`, ALPN `postgresql`) handled; `GSSENCRequest` answered `N` | `user` check, SCRAM; no other startup parameter | TLS-only, verify-full, host-held role | The adapter terminates SCRAM, so it can offer `SCRAM-SHA-256-PLUS` bound to its own leaf (`tls-server-end-point`) and use PLUS upstream on its own. Clients with `channel_binding=require` work. Synthetic cancel keys and error scrubbing as in Path A. |
| SQL Server (TDS) | TDS 7.x wraps the TLS handshake in PRELOGIN packets and may drop to clear text after login; TDS 8 starts with TLS. The adapter forces encryption. | login user and password only | TLS, verify-full | Password obfuscation is a reversible encoding: decode to compare, re-encode upstream. Refuse the `ChangePassword` field, SSPI and the FEDAUTH feature extension (or handle Entra tokens upstream). Consume or rewrite routing redirects; Azure redirect targets use other ports (11000 to 11999), so the upstream permit must allow them. |
| MongoDB | TLS from the first byte | SCRAM terminate-and-re-authenticate | TLS, verify-full | Handle `speculativeAuthenticate` inside `hello` and `OP_COMPRESSED`. Refuse non-SCRAM mechanisms and any auth command after the handshake. Rewrite topology responses to logical names or require direct-connection mode. `mongodb+srv://` needs a resolver the sandbox lacks, so use host lists. |

HTTP and Postgres are the first slice. TDS and MongoDB each start with their own client-matrix
spike, because their clients (ODBC, JDBC, tedious, the MongoDB drivers) are not in the
[E1 matrix](prd_e1.md).

### What an authorised session reveals

An authorised session discloses more than the username. Postgres: `session_user`,
`current_user`, the `session_authorization` status, the server address, `current_database()` and
`version()`. SQL Server: `SUSER_SNAME()`, `ORIGINAL_LOGIN()`, `@@SERVERNAME`, the machine name and
the "Login failed for user" text. MongoDB: `connectionStatus` and the `hello` fields `me`,
`hosts` and `setName`. So **the real host, its address, the database name, the upstream user name
and the server version are discoverable by the agent. Only secrets (passwords, tokens, keys) are
hidden.** A logical name or an alias for the user hides nothing here. It only chooses which
upstream name the operator provisions. If those names matter, the operator provisions
non-sensitive ones.

### Names and certificates

- **A logical name is a valid DNS name inside the instance's suffix**, for example
  `sql-auth.feat-a.oc-sandbox.internal`, so name constraints can contain it. The operator's
  variable names (`SQL_HOST`, `SQL_AUTH_HOST`, `SQL_APP_HOST`) are environment or configuration
  keys. Their **values** are the logical names. A literal `SQL_HOST` as a host string is a probe
  (clients differ on underscores) and is not assumed.
- **Each source gets its own loopback address inside the sandbox** (for example `127.0.2.N`),
  added to the pod with `--add-host` ([prd_d](prd_d.md)). Two sources can both use port 5432, and
  the adapter picks the source and certificate by the **destination address**, with no dependence
  on SNI, which several database clients do not send. Nested containers need the entries too
  (docker-in-docker above).
- **Certificates.** One leaf per logical name (recommended), issued by the host and held **only by
  the adapter**, never in the pod. One leaf with every name as a SAN is the fallback. The profile
  follows [prd_e1](prd_e1.md): name constraints, IP identities excluded (variant E), CN absent or
  equal to the primary name.
- **One CA, constrained once.** Name constraints are fixed when a CA is created. The
  recommended CA is **per instance**, sandbox-only and never trusted by the host, constrained to
  that instance's subtree (`.feat-a.oc-sandbox.internal`). A source granted later needs only a new
  leaf, and **no trust refresh in running processes**. The CA private key never enters a sandbox.
  A client that enforces name constraints (all nine measured in E1) refuses every other
  certificate from it.
- **The app's own leaf is separate.** The [prd_e2](prd_e2.md) leaf covers `feat-a.<suffix>` and
  not `sql-app.feat-a.<suffix>`, so a local source needs a leaf under the instance CA, and an app
  that also serves HTTPS under its own name trusts two anchors (the prd_e CA and the instance CA).
  The alternative is to use the prd_e CA for everything (decision below).
- **Trust installation is automatic** for what the image and launcher control: the system store
  and the per-runtime variables (Node, Python and `requests`, Java, Go, libpq's root-cert setting,
  ODBC and driver options). The E1 matrix is extended to those runtimes and to TDS and MongoDB.
- **Local target in the docker-in-docker sidecar.** The logical name resolves to the pod's own
  loopback (host-network nested containers; see docker-in-docker), with no egress involved.
  Its credentials are `local-ephemeral` in the prd_l1 sense: random per pod and valid only there.
  Brokering them hides nothing the pod does not hold, so the recommended path is the same
  application configuration with real, disposable credentials. **This departs from the operator's
  wording "where egress allows that intranet target":** a target inside the pod needs no egress
  permit, and an intranet target outside the pod does.
- **Several sources** are separate grants, each with its own name, address, certificate,
  placeholder set, upstream, role and protocol, scoped to an instance ([prd_i3](prd_i3.md) rules).

### What the LLM sees

| Item | External server | Local docker-in-docker database | Public HTTP host (Path A route) |
|---|---|---|---|
| Host | logical name, resolving in the pod to the adapter | logical name, resolving to the pod-local container | the base URL on the adapter |
| User and password | placeholders under its own names; never the real values | the real disposable values (recommended path) | the job token, in the scheme the route fixes |
| TLS trust | the instance CA, installed automatically | the instance CA (or prd_e CA, by decision) | none needed (HTTP leg) |
| What it can discover | real host, database, user name, version (see above) | the same | what the upstream API returns |
| Real credential | host memory only; the agent cannot set one (R1) | pod-local, disposable | host memory only; no credential-minting routes (R1) |

### Options

**(a) Path A with the operator's names.** Path A as it stands, with the operator's variable names
holding the job token and a logical host name through `--add-host`. Near-zero extra cost.

- Pros: reviewed and cleared at Gate 2; no interception and no CA in the sandbox; smallest
  attack surface; the operator's names already work for the agent's configuration.
- Cons: the pod leg is clear text, so clients that insist on TLS (SQL Server, MongoDB, many managed
  Postgres settings) cannot connect; no TDS or MongoDB adapter; unmodified clients with hard-coded
  public hosts need base-URL or `GH_HOST`-style wrappers; the host name the agent writes is not
  validated by a certificate.
- Time: about 1 day for the names and documentation. Live transport qualification is already open
  in [prd_l1](prd_l1.md#open-implementation--qualification-checkboxes), about 3 to 5 days.

**(b1) Pod-leg TLS, logical names and database adapters, no interception.** Path A plus the
mitigations above: TLS on the pod leg, logical names, per-source certificates, a sandbox-only
instance CA, and TDS and MongoDB adapters. HTTP stays on Path A routes.

- Pros: the operator's experience with TLS-only clients and non-Postgres databases; real
  credentials never in the pod; nothing is replaced in bodies, queries or non-auth fields; a CA
  constrained to the instance's names; one trust anchor change that does not touch HTTP routes.
- Cons: adds a CA and certificates to the sandbox; each protocol adapter is real work with
  traps (routing redirects, topology, SCRAM, `speculativeAuthenticate`); the oracle is narrowed to
  the auth path, and a parser or field-list mistake reopens it, so Gate 1 and a reflection canary
  are mandatory; the sandbox needs automatic trust installation per runtime.
- Time: Postgres TLS, logical names and certificates 4 to 6 days; TDS 6 to 10 days after its
  spike; MongoDB 5 to 8 days after its spike; reflection and R1 canary suites 3 to 4 days. First
  slice (Postgres): about 1.5 to 2 weeks.

**(b2) Interception of named public HTTP hosts with a constrained CA** (the "Path B" that prd_l1
deferred). For unmodified CLIs with hard-coded hosts, `CONNECT` for a granted host is terminated
by an adapter that swaps in the real header.

- Pros: unmodified `gh`, `aws` and similar CLIs work; the placeholder is a token the agent can
  write by name.
- Cons: every granted host name must be in a CA's name constraints, and constraints are fixed at
  creation, so adding a host needs a new CA or a new bundle and a trust refresh in running
  processes; pinned clients break; the adapter parses the agent's encrypted HTTP; HTTP reflection
  routes on granted hosts are the oracle's home ground; reopens a deferred Path A decision.
- Time: 4 to 6 days, plus the trust-refresh design (2 to 3 days).

**(c) A general TLS interception proxy with substitution anywhere.**

- Pros: works with any unmodified client and any placeholder position; the simplest mental model.
- Cons: the reflection oracle on every allowed host and in every field; the sandbox trusts a CA
  that cannot be name-constrained to a short list; breaks pinned clients; parses all of the agent's
  encrypted traffic. Path A's rejection applies in full.
- Time: 1 to 2 weeks to build, plus a long review.

**Recommendation: (b1), staged (Postgres, then TDS and MongoDB behind their spikes); defer (b2)**
until a hard-coded-host CLI proves wrappers insufficient, as prd_l1 already says. Not (c). Path A
stays the core.

### Residual risk (Part 2)

- The agent can use any granted credential within the upstream role's authority. Least-privilege
  upstream roles and per-route wire policies stay mandatory. R1 closes creating a credential, not
  using one.
- In `interactive` the agent can send broker-read data out through the relay.
- A parser or field-list mistake in an adapter reopens the reflection oracle on the auth path.
- The agent discovers the upstream's identity details (above).
- A CA, once trusted, covers its names for the life of the instance. Rotation and revocation go
  with instance removal.

## Decisions and open items

### Part 1 operator decision record (`2026-12-03`)

Recorded directly from the operator on `2026-12-03` after the three-way architecture evaluation and
verified against the Linux feasibility spike (`#299`). Part 2 credential-broker decisions (`2`, `3`,
`14`–`19`) and the top-level **Human review** gate remain explicitly open.

| Decision | Recorded choice (`2026-12-03`) |
|---|---|
| `1` (Agent-pod egress architecture) | **Option E** — shared live host-route policy engine; Slice 1 `--network=none` + L7 relay for `registries-only`/`managed`, Slice 2 confined host-side `TUN` + userspace netstack for `interactive` pods |
| `1a` (Interim pod filter) | **`I-C`** — no throwaway interim `pasta` `nftables` filter; proceed directly to Option E (permanent socket-family seccomp ships with Option E) |
| `4` (Relay placement) | **`4-A` with automatic fallback to `4-D`** (`#299` proved stock SELinux Enforcing blocks `4-A` with `EACCES`, activating `4-D` on Linux; macOS planned as native confined host process) |
| `4b` (Multi-uplink route comparison) | **Strict comparison first** (`dst_len`, table, gateway, `oif`); multi-uplink equivalence only if a future spike proves it safe |
| `5` (Host-service permits) | **Allowed via dedicated per-permit forwarder** (relay itself never dials host loopback; out of Slice 1 scope) |
| `6`, `7`, `8` (`-P`, dind/Compose, transparent mode) | **Subsumed by Option E Slice 2** (`TUN` + userspace netstack router, gated on Slice 2 spike + Gate 1 review) |
| `9` (`managed` egress policy) | **`none` by default; `registries-only` by explicit grant; `public-internet` only by explicit operator-approved override grant in Slice 2+** (Slice 1 enforces `none`/`registries-only` only; `raw-container-mount` permanently forbidden) |
| `10` (`public-internet` default ports) | **TCP 80 & 443 + UDP 443 (QUIC/HTTP3) + ICMP echo** by default; other ports by operator permit |
| `11` (Permit management UX) | **Operator config first + agent-initiated permit requests approved in trusted UI** (Wave 1 Approval Inbox) |
| `12` (Dashboard boxes) | **Per-step `registries-only` allowlist** |
| `13` (Relay vs registry mirror) | **One combined component with an opt-in caching mode** (`cache_mode == "disabled"` strictly stateless/read-only in Slice 1) |

Ask the operator **one at a time**, in this order, for the remaining open items below. Each decision
gives options with pros, cons and a rough time, including cons of the recommended one.

- [x] **1. Agent-pod egress architecture — Decided `2026-12-03`: Option E (Shared Live Host-Route
      Policy Engine with two thin front-ends, staged).**
  - **A. Relay with a no-interface pod (original draft rec, staged).** Pros: complete by construction
    for the sandbox's own network, one mechanism on every platform, same design as the boxes. Cons:
    biggest change: `-P`, per-instance forwarding, nested Compose networks and proxy-unaware tools
    all need work or lose function; no UDP/QUIC or ICMP; more parts to run and review. Time: Part 1
    estimate above.
  - **B. Keep pasta, add a host firewall rule on pasta's sockets.** Pros: small code change, keeps
    `-P` and forwarding. Cons: needs root and persistent system configuration on every host;
    Linux only, incomplete for the macOS machine; a rootless tool cannot install or verify it;
    does not cover the LAN's global IPv6 neighbours without an address list. Time: 1 to 2 days of
    code plus per-host setup.
  - **C. Internal Podman network plus an egress proxy container.** Pros: idiomatic; no code in
    the pod. Cons: named networks and netavark in the trusted set; rootless builds cannot join
    them; inbound publishing and the nested sidecar interplay unclear. Time: 1-day spike, then 4 to
    6 days.
  - **D. Relay, with pasta kept for inbound and nested traffic, and a pod filter that admits only
    loopback and the shim** (the shape [prd_l1](prd_l1.md) already names for `managed`: pasta
    with a loopback forward plus an egress-denying table in the namespace). Pros: `-P`,
    per-instance forwarding keep today's mechanism, so decision 6 mostly falls away, and nested
    Compose networks still start; reuses the interim filter (decision 1a). Cons: the guarantee rests on a
    table that a namespace restart clears (covered for the agent by verify-before-launch, as in
    I-A), not on the absence of a route; pasta stays in the inbound path; nested containers on
    their own networks still need plumbing to reach the shim (most of decision 7 remains); macOS
    needs the same in the VM. Time: 1 extra spike day, then roughly the Part 1 estimate minus
    inbound (2 to 3) and part of nested networking (about 1 to 2).
  - **E. Shared Live Host-Route Policy Engine + two thin front-ends (selected, staged).**
    - *Slice 1 (`registries-only` / `managed`, unblocks Wave 0 first):* `--network=none` + loopback
      shim + Unix socket to the confined L7 `CONNECT`/SNI-verified proxy (with TLS 1.3 ECH
      rejection; drops raw UDP/ICMP/DNS so shared-CDN registries cannot be bypassed).
    - *Slice 2 (`interactive` agent pods, separate Gate 1 before code):* confined host-side `TUN` +
      memory-safe userspace L3/L4 netstack router (`podman unshare -- unshare --net` +
      `/dev/net/tun` + `--network=ns:`, replacing `pasta`) querying the exact same live host-route
      policy engine. Pros: full transparent IPv4 + IPv6 TCP+TLS, bounded UDP/QUIC (HTTP/3), and
      ICMP/ICMPv6 echo (`SOCK_DGRAM`) plus split/filtering DNS; fail-closed by construction (policy
      sits outside the pod netns with no `nftables` restart fragility or `pasta` fence); handles
      `-P` loopback splicing and `dind` Compose networks natively (subsuming decisions 6, 7, and 8).
      Cons: adds a confined userspace L3/L4 netstack component to pin and audit, requires strict
      UDP conntrack/FD bounds, and requires a native host-side gateway on macOS for macOS host/VPN
      visibility. Time: ~2 to 3 weeks for Slice 1 incl. reviews; +3 to 5 weeks for Slice 2 (Linux +
      macOS).
- [x] **1a. Interim filter for agent pods until the relay lands — Decided `2026-12-03`: I-C (no
      throwaway interim `pasta` `nftables` filter; go straight to Option E Slice 1; permanent
      socket-family seccomp ships with Option E).** See
  [opencode agent pods](#opencode-agent-pods-what-they-need-and-an-interim-filter).
  - **I-A. Pod filter applied and verified by the launcher, plus `--map-guest-addr none`
    and socket-family seccomp on every pod member.** Pros: refuses the host's
    addresses on every interface, private, link-local, unique-local, carrier-grade NAT, metadata,
    multicast and non-global NAT64 destinations for every IP protocol, and closes `AF_VSOCK`;
    keeps `-P`, Postgres, Chromium and docker-in-docker in host mode working; tools unchanged;
    the verify step reuses prd_d1's proven method. Cons: throwaway once Option E Slice 2 replaces
    `pasta`; no names; routed public-space intranet, IPv6 LAN neighbours outside the launch-time
    prefix set, later host addresses and network-specific NAT64 prefixes stay open until Slice 2;
    DNS still reaches the host's resolver; delays Slice 1 (`registries-only`). Time: 4 to 6 working
    days including stubbed and real-host tests, plus Gate 1 and Gate 2 rounds.
  - **I-B. pasta options only** (`--map-guest-addr none`, an outbound interface binding or
    IPv4-only). Pros: half a day to a day; no new mechanism. Cons: the LAN and routed intranet stay
    open, so it does not meet the policy; interface binding fails closed on some networks;
    IPv4-only drops the agent's IPv6 internet. Time: 0.5 to 1 day.
  - **I-C. No interim; go straight to Option E Slice 1 (selected).** Pros: no throwaway work and
    zero delay to Wave 0's `registries-only` slice. Cons: the interactive agent-pod LAN/intranet
    gap remains open until Option E Slice 2 lands, and the security notes keep stating the gap.
    Time: 0 days.
- [ ] (decision needed) **2. Credential broker option:** (a), (b1) (recommended) or (c), as above.
      Mirrored in [prd_i3](prd_i3.md#open-choices); decided here, check both together.
- [ ] (decision needed) **3. Interception of named public HTTP hosts (b2).** Defer until a
      hard-coded-host CLI needs it (recommended: no new CA surface now; cons: those CLIs need
      wrappers until then; time 0), build it with (b1) (cons: trust-refresh design and a second
      adapter family at once; 6 to 9 days), or never (cons: permanent wrapper burden; 0 days).
- [x] **4. Relay placement — Decided `2026-12-03`: 4-A with automatic fallback to 4-D triggered
      empirically on Linux (`#299`, `b3ac4354`).** Spike Probe 1 proved stock Fedora 45 Silverblue
      SELinux Enforcing denies `container_t` calling `RTM_GETADDR`/`RTM_GETROUTE` on a passed host
      `netlink_route_socket` (`EACCES` via both `SCM_RIGHTS` and `--preserve-fds=1`), while the
      host `unconfined_t` helper connects cleanly via `O_DIRECTORY|O_NOFOLLOW` +
      `O_PATH|O_NOFOLLOW` + `/proc/self/fd/<fd>` + mandatory positive `SO_PEERCRED` relay PID into
      an isolated container-bound control UDS (`0600`). Linux therefore uses **Placement 4-D**
      (confined relay container on its own `pasta` network with zero host-loopback reach +
      symlink-safe, peer-authenticated control-UDS IPC with a 256-bit launch nonce); macOS will use
      a confined native host process / `PF_ROUTE` helper once qualified on macOS hardware.
  - **A relay container on its own network, with a launcher-opened `NETLINK_ROUTE` socket from
    the host namespace passed to it (4-A — ruled out on stock Silverblue SELinux Enforcing by Spike
    Probe 1).**
  - **A relay container with `--network host` (4-C — not selected).**
  - **A confined host process per instance on Linux (4-B — not selected on Linux; native confined
    host process planned for macOS).**
  - **A relay container on its own network with a launcher-fed set and route-check RPC over an
    isolated control UDS (4-D — selected fallback on Linux).** Pros: zero host-loopback reach,
    zero custom SELinux policy modules, zero `label=disable`, and an exploited relay never holds a
    raw host netlink socket. Cons: requires fail-closed freshness (`10s` staleness bound, `3s`
    heartbeat) and immediate `<1s` active-stream teardown on control-UDS EOF.
- [x] **4b. Route comparison across a host's own default uplinks — Decided `2026-12-03`: strict
      comparison first.** Requires `type == UNICAST`, `scope == RT_SCOPE_UNIVERSE`,
      `dst_len == ref.dst_len` (with `RTM_F_FIB_MATCH` and `RTA_UID`, validating `ref.dst_len <= 1`
      IPv4 / `<= 4` IPv6 so `/0`, `/1`, `/4`, and device-scoped `RT_SCOPE_UNIVERSE` defaults work),
      and `(table, gateway, oif) == (ref.table, ref.gateway, ref.oif)`. Default-uplink equivalence
      remains deferred unless a future ECMP/multi-uplink spike proves it does not admit VPN or
      destination-selected tables.
- [x] **5. Host-service permits — Decided `2026-12-03`: allow named host services through a
      dedicated per-permit forwarder.** The egress relay itself never dials any host address (Rule
      4.3 stays absolute); dangerous ports remain refused by default, listener owner is verified
      where exposed by the OS, and approval cards warn that loopback access grants the target
      service's full authority. Out of Slice 1 scope.
- [x] **6. Inbound with no uplink — Subsumed `2026-12-03` by Option E (Decision 1).** Slice 1
      dashboard boxes have no inbound ports; Slice 2's confined `TUN` + userspace netstack router
      handles `-P` / `prd_d` / `prd_a` inbound loopback splicing natively (reviewed in Slice 2 Gate
      1).
- [x] **7. Nested networking in the dind sidecar — Subsumed `2026-12-03` by Option E (Decision 1).**
      Slice 1 dashboard boxes have no `dind`; Slice 2 gives the pod a synthetic IPv4+IPv6 `tun0`
      uplink so `dind` and Compose bridge networks route through the confined gateway (qualified in
      Slice 2 spike/Gate 1).
- [x] **8. Sandbox access form — Subsumed `2026-12-03` by Option E (Decision 1).** Slice 1
      `registries-only` boxes use proxy variables + untrusted loopback shim over `--network=none`;
      Slice 2 `interactive` agent pods get transparent L3/L4 routing via `TUN` + userspace netstack
      with zero untrusted-side `NET_ADMIN`.
- [x] **9. `managed` policy — Decided `2026-12-03`: `none` by default; `registries-only` by
      explicit operator grant; `public-internet` also allowed ONLY by explicit operator-approved
      override grant.** Approval for any `managed` `public-internet` override must surface an
      explicit warning that it opens an out-of-band data exfiltration path for broker-read data;
      `raw-container-mount` remains permanently forbidden in `managed`. **Slice 1 (`oc_egress/`)
      enforces `none` and `registries-only` only** — enabling a `managed` `public-internet`
      override requires Option E Slice 2 and its own Gate 1 security review first.
- [x] **10. `public-internet` ports — Decided `2026-12-03`: TCP 80 & 443 + UDP 443 (QUIC/HTTP3) +
      ICMP echo by default; all other ports (e.g., SSH 22, public DBs) via named operator port
      permits.** Slice 1 implements `registries-only` TCP ports only (`{443}` default; explicit
      per-step allowlist).
- [x] **11. Permit model — Decided `2026-12-03`: operator config first, plus agent-initiated permit
      requests approved in the trusted UI (`oc_controller` Approval Inbox in Wave 1).** Operator
      config/CLI permits work immediately with zero Wave 1 blocker; UI Approval Inbox wiring plugs
      in once Wave 1 lands.
- [x] **12. Dashboard boxes' policy — Decided `2026-12-03`: per-step `registries-only` allowlist.**
      Each Wave 0 box step receives only the exact lowercase hostnames and ports required by that
      step (verified TLS SNI/cert + ECH rejection), unblocking Wave 0 in Slice 1.
- [x] **13. Registry mirror and relay — Decided `2026-12-03`: one combined component with an opt-in
      caching mode** ([prd_l](prd_l.md#2-tier-zero-poisoning-application-package-caching) Tier 1).
      Slice 1 enforces `cache_mode == "disabled"` (strictly stateless/read-only relay container);
      enabling caching mode requires a dedicated Gate 1 review covering content-hash integrity,
      origin-keyed isolation, and mutable storage boundaries.
- [ ] (decision needed) **14. Placeholder form:** a per-job opaque token under the operator's
      names (recommended: the adapter still authenticates the pod leg; cons: the agent sees an
      opaque string, not its own word; 0.5 day), or the literal text of the name (cons: any process
      that can reach the listener can use it; 0 days).
- [ ] (decision needed) **15. Instance CA scope:** a sandbox-only per-instance CA constrained to
      the instance subtree (recommended: the host never trusts it, grants need no trust refresh;
      cons: a second anchor for apps that also use the prd_e CA; 2 to 3 days), or the prd_e CA
      (one anchor; cons: host browsers also trust it, so a broker leaf has host reach; 1 day).
      Mirrored in [prd_e](prd_e.md); decided here, check both together.
- [ ] (decision needed) **16. Certificate shape:** one leaf per logical name on a per-source
      loopback address (recommended: no SNI dependence, isolated keys; cons: more leaves to issue
      and renew; 1 day), or one multi-SAN leaf per instance (cons: reissue when sources change and
      SNI or address ambiguity; 1 day).
- [ ] (decision needed) **17. Local docker-in-docker sources:** direct on the pod loopback with
      disposable real credentials (recommended: no adapter, no egress; cons: the agent holds a
      disposable real password, a deliberate exception to "never sees a credential"; 0 days), or a
      trusted pod-joined adapter for uniform behaviour (cons: an adapter with secrets sharing the
      pod's namespace; 3 to 4 days). Confirm the clarification about egress permits.
- [ ] (decision needed) **18. Identity visibility:** accept that host, address, database, upstream
      user name and version are visible (recommended: it is true of any authorised session; cons:
      the operator's `SQL_HOST` and `SQL_USERNAME` are not secret from the agent; 0 days), or
      provision non-sensitive upstream names (cons: operator work per source; 0.5 to 1 day each).
      It does not hide anything it was not already.
- [ ] (decision needed) **19. R1 mechanism per upstream.** R1 itself is not optional. The
      mechanism is chosen per adapter, and **that choice returns to the operator** with the
      adapter's Gate 1 walkthrough, before the adapter is enabled. For Postgres:
  - **Client certificate or IAM authentication (recommended).** Pros: no password exists to set
    or learn; independent of source address. Cons: needs server support (certificate auth, or
    RDS/Cloud SQL IAM) and certificate or token management on the host; not available on every
    managed server. Time: 2 to 3 days.
  - **A server-side password-check hook.** Pros: simple where the operator owns the server.
    Cons: not available on managed Postgres; does not help non-Postgres upstreams. Time: 1 to 2
    days.
  - **Source-address binding.** Pros: no server code. Cons: only valid with an address nothing
    else uses; weakest; does not stop the agent locking out the broker's credential. Time: 1 day.
  - MongoDB: roles without `changeOwnPassword` (cons: roles must be provisioned; 1 day). HTTP: deny
    minting routes by default (cons: legitimate token workflows need an explicit grant; 0.5 day).
- [x] **Linux Part 1 feasibility spike** (`docs/prds/spikes/l1a/probe.py` and
      [findings](spikes/l1a/README.md), PR `#299`, `b3ac4354`; zero changes to `oc-sandbox`,
      `oc-bridge.py` or `box.py`): measured on Fedora 45 Silverblue (`Linux 7.3.3`, rootless
      `Podman 6.1.3`, SELinux Enforcing) — proved SELinux blocks `container_t` using a passed host
      `netlink_route_socket` (`EACCES`, triggering Placement 4-D), symlink-free `O_PATH|O_NOFOLLOW`
      + positive `SO_PEERCRED` PID control-UDS RPC + defensive refusals, per-instance MCS
      cross-container UDS isolation, 14/14 direct syscall socket-family seccomp checks (including
      `(1 << 32) | 9` `NETLINK_AUDIT` high-bit smuggling denial), rootless
      `podman build --pull=never --network=ns:<SandboxKey>`, `RTM_GETROUTE` + `RTM_F_FIB_MATCH`,
      and Slice 2 `podman unshare` TUN IPv4/IPv6 packet delivery.
- [ ] **Remaining Part 1 spikes & workload qualification:** macOS `podman machine` (`PF_ROUTE` /
      `getifaddrs` host-view helper, remote `podman build --network=ns:`, and Slice 2 macOS host
      TUN tunnel), multi-uplink & ECMP IPv6 route-comparison cases for Decision 4b, and Slice 2B/2C
      live host-side `-P` forwarding, PRD D `127.0.1.N` dynamic listener-watcher binding/unbinding,
      and end-to-end host-to-pod `splice.sock` auth/splicing qualification.
      *(Linux Slice 2 empirical probes completed `2026-12-03` in
      [slice2_probe.py](spikes/l1a/slice2_probe.py) with explicit pass/fail assertion gates and
      exception-safe inventory/custody verification: proved SELinux Enforcing blocks `container_t`
      direct `/dev/net/tun` open with `EACCES` and strips `tun_tap_device_t` over `SCM_RIGHTS`
      (`MSG_CTRUNC`), motivating a thin host-side `podman unshare nsenter` `tun0 <-> AF_UNIX
      SOCK_SEQPACKET` zero-parsing byte pump into a distinct-MCS (`router_mcs != pod_mcs`)
      confined Placement 4-D router; proved IPv4 TCP:443, UDP:443, DNS:53 + reply, unprivileged
      ICMPv4 & ICMPv6 echo (`ping_group_range=0 65534`), router-side `SOCK_DGRAM` ICMPv4/ICMPv6
      under `pasta` + seccomp, IPv6 UDP:443, pod-local `127.0.0.1`-only reachability from a
      trusted `--cap-drop=ALL` in-pod splicer without `route_localnet=1`, nested `dind` Compose
      bridge networking over `tun0` under a dedicated `dind` seccomp profile (+`NETLINK_NETFILTER=12`,
      `keyring=false`, read-only `/etc/resolv.conf`, directly confirming via raw 64-bit `syscall()`
      inside a `--privileged --security-opt seccomp=unconfined` nested container that the outer
      `dind` seccomp filter denies `AF_VSOCK` [`ENOSYS`], `AF_PACKET` [`ENOSYS`],
      `NETLINK_AUDIT` [`ENOSYS`], `(1<<32)|9` [`ENOSYS`], `io_uring_setup` [`EPERM`], and
      `keyctl` [`EPERM`]), and 5/5 real cached workloads (`python3`, `node`/`npm`, `golang`,
      `oc-agent`/`git`, headless Chromium) passing under the `0o600` socket-family seccomp profile
      with zero Podman store drift.)*
- [ ] **Spike (1 to 2 days)** for the credential broker: the E1 matrix extended to ODBC, JDBC,
      tedious and the MongoDB drivers for a logical name and a per-source loopback address;
      underscore and literal-name behaviour; a Chromium cross-protocol probe against an adapter
      listener.
- [x] **Slice 1 Gate 1 walkthrough** ([SLICE1_GATE1_WALKTHROUGH.md](spikes/l1a/SLICE1_GATE1_WALKTHROUGH.md),
      PR `#299`, `b3ac4354`, R4 SHA-256 `2036c7ed...`): Security and General reciprocal reviews
      cleared (`0` P1–P3) for `oc_egress/` (shared Rule 4 policy engine, Placement 4-D control-UDS
      IPC, `registries-only` L7 `CONNECT`/SNI+no-ECH relay, sandbox shim, and seccomp generator).
- [x] **Slice 2 Gate 1 walkthrough** ([SLICE2_GATE1_WALKTHROUGH.md](spikes/l1a/SLICE2_GATE1_WALKTHROUGH.md),
      PR `#311`, `53c9fe51`, R10 `SLICE2_GATE1_WALKTHROUGH.md` SHA-256 `86327997...`,
      `slice2_probe.py` SHA-256 `d79257e1...`): Security and General reciprocal reviews cleared
      (`0` P1–P3) for Option E confined `TUN <-> SOCK_SEQPACKET` + Placement 4-D userspace L3/L4
      `gVisor netstack` router, Rule 10 filtering DNS, `-P`/PRD D loopback splicing, `dind` Compose
      under `dind` seccomp, and `managed` `public-internet` override grant contract.
- [ ] **Gate 1 walkthrough** for each adapter, including its field list, parser and R1 mechanism,
      before code.
- [x] Amend [prd_l1](prd_l1.md) invariant 2 with the narrow `64:ff9b::/96` NAT64 rule (recorded in
      `#301`, `bdb49e33`).
- [ ] Add Part 2 hard requirement R1 to [prd_l1](prd_l1.md) in the PR that records Part 2 decisions
      (`2`, `3`, `14`–`19`).
- [x] Shared address-policy library, host view and relay and shim (Slice 1A `oc_egress/` landed in
      PR `#305`, `5e6831d0`; 100% statement & branch coverage, dual Gate 2 CLEAR `0/0/0`).
- [ ] Canary harness and preflight with positive controls, on Linux and the macOS machine
      (including an IPv6-only run and the required targets above).
- [x] Agent-pod canary against today's pod configuration (run 2026-12-01 on a Linux host and on a
      macOS Podman machine, with the operator's go-ahead), run only with the operator's go-ahead
      in a quiet window: one throwaway pod named for the test with `oc-sandbox`'s network flags, a
      self-terminating listener on the host's wildcard addresses as ground truth, a positive
      control from the host for every target, removal by exact pod ID, and a before-and-after
      inventory of the Podman store. Targets and results are held privately by the operator until
      the fix is on `main`. The same canary is the regression check for decision 1a.
- [x] ~~Interim pod filter, if decision 1a picks I-A~~ — **skipped (`2026-12-03`, Decision 1a chose
      I-C)**: no throwaway interim `pasta` `nftables` filter; proceeding directly to Option E Slice
      1 (`registries-only`) and Slice 2 (`TUN` + userspace netstack).
- [ ] Socket-family seccomp (`AF_VSOCK`, `AF_PACKET`, `NETLINK_AUDIT`, `socketcall`,
      `io_uring_setup` denied) on every pod member (the agent, Chromium, Postgres, the provider
      relays and the docker-in-docker sidecar), as in Hardening above (ships permanently with
      Option E; direct syscalls verified in `#299`, application workload matrix pending).
- [ ] opencode pod migration to the relay, with `tests/parallel.sh` coverage for `-P`, forwarding,
      Chromium and docker-in-docker (including Compose with a bridge network).
- [ ] Dashboard box migration to the relay, after PR #235 merges, as a separate feature PR. Restore
      the networked image-build, dependency-resolution and refresh-install paths removed from
      `dashboard-gates` at `8bec3f2d` through the relay, with positive and refusal tests. Until
      then, #235 refuses every networked step.
- [ ] Qualify the Slice 1 `registries-only` route for the token-free K1 TypeScript coverage job.
      If it is ready before the [K1 interim fetch](prd_k1.md#typescript-coverage-dependency-order)
      lands, K1 uses the relay directly. If the interim fetch lands first, this migration owns
      replacing it and removing its fetch-specific code, cache staging, and CI exception after the
      offline install and coverage proof pass through the relay. The
      [M Wave 0 dependency order](prd_m.md#wave-0-egress-relay) records the same decision.
- [ ] Credential adapters in the order the recommendation gives.
- [ ] Live host transport and SELinux qualification of the whole path, on Linux and macOS
      (merges with the open item in [prd_l1](prd_l1.md#open-implementation--qualification-checkboxes)).
      If K1 uses its temporary credential-free runner observation before live placement is
      qualified, [K1 coverage](prd_k1.md#typescript-coverage-dependency-order) owns removing the
      workflow once the replacement is reviewed or the attempt ends. After green protected main
      verifies the removal, K1 closes the exact workflow admission in a separate PR. The
      observation supplies host facts. The relay qualification records its own runtime and cleanup.

## Ordering and cross-links

0. Independent of the relay: the agent-pod canary ([prd_i](prd_i.md)) remains open; Decision `1a`
   selected `I-C` (`2026-12-03`), skipping any throwaway interim `pasta` `nftables` filter and
   shipping the permanent socket-family seccomp profile directly with Option E.
1. Linux Part 1 feasibility spike and Slice 1 Gate 1 walkthrough landed in `#299`; next is
   implementing Slice 1 (`oc_egress/` shared policy engine + confined `registries-only` L7 relay +
   socket-family seccomp), which unblocks everything networked in the dashboard: dependency resolve
   in [Wave 0](prd_m.md#wave-0-prove-and-decide) steps 2 and 4, refresh-install and image builds
   ([prd_m](prd_m.md), mirrored in [prd_n](prd_n.md)).
2. The opencode `interactive` sandbox network (and any `managed` `public-internet` override grant)
   moves onto Option E Slice 2 (`TUN` + userspace netstack) after its inbound (`-P`),
   nested-networking/Compose, and macOS spikes plus a separate Slice 2 Gate 1 review
   ([prd_i](prd_i.md)).
3. Names and certificates for the adapters follow [prd_d](prd_d.md) (instance names, `--add-host`)
   and [prd_e](prd_e.md) (CA, leaves, E1 profile).
4. Credential adapters follow Part 2 broker decisions (`2`, `3`, `14`–`19`), in the staged order
   above.
5. Each of [prd_l1](prd_l1.md), [prd_l](prd_l.md), [prd_i](prd_i.md), [prd_i3](prd_i3.md),
   [prd_d](prd_d.md), [prd_e](prd_e.md), [prd_m](prd_m.md) and [prd_n](prd_n.md) carries a checkbox
   or bullet pointing here, with its own position in this order.
