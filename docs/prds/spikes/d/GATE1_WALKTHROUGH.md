# PRD D Gate 1 Implementation Walkthrough — Per-Instance Loopback Address, Forwarding & Host DNS

Parent PRD: [prd_d.md](../../prd_d.md) · Children: [prd_d1.md](../../prd_d1.md), [prd_d2.md](../../prd_d2.md)

## Goal & Scope

Give every running `oc-sandbox` instance its own loopback IPv4 address (`127.0.1.N`, `N` in `2..254`) and DNS name (`oc-sandbox.internal` for the default instance, `<instance>.oc-sandbox.internal` for named instances) so the host and in-pod Chromium reach any app listening inside the pod (including `127.0.0.1`-bound dev servers) using the exact same URL, without `-P` mappings, without LAN exposure, and without exposing sensitive sidecar ports (`9222` DevTools, `5432` Postgres). Names disappear automatically when a pod stops or is killed.

### Clean PR Sequence (Zero Sonar Coverage Exclusions)

1. **PR-D0 (this PR, docs-only Gate 1 walkthrough):** `docs/prds/spikes/d/GATE1_WALKTHROUGH.md` and link from `docs/prds/prd_d.md`.
2. **PR-D1 (K1-A coverage pre-registration):** Register minimal passing placeholder suites `tests/test_oc_net.py` and `tests/test_oc_dns.py` in `tools/ci/core_coverage.py` (`PACKAGES['tools']`), `tools/ci/run.py`, and `tests/test_ci.py` (same K1-A pattern as PRD F `PR-F0`; wait for post-merge `main` SonarCloud push to complete green before opening PR-D2).
3. **PR-D2 (Per-instance loopback address, dual-layer pasta + nftables forwarding, `--add-host`, `-l` output, and `tests/parallel.sh` proof — PRD D1 + in-pod D2):**
   - `tools/oc_net.py`: pure-Python stdlib allocator, unified excluded-port builder, `CONTAINERS_CONF_OVERRIDE` writer, `nft` ruleset generator/comparator, and `/proc`-based `pasta` verifier (100.0% statement & branch coverage, CogC `<= 15`, 0 pragmas).
   - `oc-sandbox`: modular helpers (`pm_pod`, `allocate_instance_addr`, `ensure_netfilter`, `verify_pasta`, `--add-host`, `oc.addr` / `oc.podcfg` `v2`, `-l` `ADDRESS`/`NAME` columns, `-d` cleanup).
   - `tests/test_oc_net.py`, `tests/security.sh` (stubbed adversarial tests), `tests/parallel.sh` (real-host multi-pod acceptance), `tools/ci/run.py`, `tests/test_ci.py`, `README.md` / `docs/operations.md`, `docs/prds/prd_d*.md`.
4. **PR-D3 (Host DNS responder & `systemd-resolved` split-DNS routing — PRD D2):**
   - `tools/oc_dns.py`: pure-Python stdlib RFC 1035 loopback-only UDP+TCP responder (`127.0.0.1:15353`), installed to `~/.local/bin/oc-dns` and managed by hardened user systemd unit `oc-dns.service` (100.0% statement & branch coverage, CogC `<= 15`, 0 pragmas).
   - Dedicated per-link split-DNS routing via dummy link `oc-dns0` (`DefaultRoute=no`, `DNS=127.0.0.1:15353`, `Domains=~oc-sandbox.internal`), installed once via `pkexec`/`sudo` and cleanly removed on `-d -a`.
   - `tests/test_oc_dns.py`, `tests/security.sh`, `tests/parallel.sh` (host DNS lookup + in-pod Chromium + sibling non-self-redirect + `-d` and killed-pod disappearance), `tools/ci/run.py`, `tests/test_ci.py`, docs.
5. **Out of scope for PR-D2/PR-D3 (separate Gate 1 follow-up / paired with PRD E):** The narrow `CAP_NET_BIND_SERVICE` host forwarder for portless ports `80`/`443` on `127.0.1.0/24` (`prd_d1.md`).

### Seam Coordination & Open Decisions

- **PRD L1a Slice 1A/1B & Slice 2:** `CONTAINERS_CONF_OVERRIDE` is scoped strictly to agent-pod `podman` invocations (`pm_pod`) and never exported globally to `safe_run`, image builds, or L1a relay containers. `oc.addr`, `--add-host`, and the unified excluded-port list stay in clean modular helpers so future L1a Slice 2 (`--network=none` + trusted loopback splicer) can swap the forwarding transport without changing DNS, pod labels, or cross-instance isolation.
- **Concurrent `oc-sandbox` PRs:** Before editing `oc-sandbox` in PR-D2, verify current `origin/main` status (e.g. `managed-hardening`) and keep PRD D helpers cleanly separated.
- **Open user decision (`prd_d1.md`, host-service wildcard port conflicts):** `build_excluded_ports` is parameterized so both options work cleanly without structural changes:
  - *Option A (recommended):* mandatory `{5432, 9222}` plus a configurable default host-service exclusion set (e.g. `1716, 3389, 5355`) via trusted host config/env.
  - *Option B:* fixed `{5432, 9222}` only, with wildcard-bind conflict behavior documented.
  - Implementation of the default host-service list waits for the user's explicit choice before PR-D2 commits defaults.

---

## Core Design & Pseudocode

### A. `tools/oc_net.py` — Address Allocation, Exclusions, `pasta` Override & Dual-Layer Verification

Reuses `tools/host_tools.py` path-trust primitives (`sandbox_roots`, `validate_private_dir`, `persistent_flock`, `read_dir_bounded_regular`, `has_control_chars`, `unique_json_object`) so host-trusted network state (`$STATE/net/`) never resolves through lexical or resolved `~/opencode-sandbox` paths.

```text
ADDR_PREFIX = "127.0.1."
ADDR_MIN_HOST = 2       # never .0 (network), .1 (Debian hostname), .255 (broadcast)
ADDR_MAX_HOST = 254
MANDATORY_EXCLUDED_PORTS = frozenset({5432, 9222})
INSTANCE_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,29}[a-z0-9])?$")
POD_NAME_RE = re.compile(r"^oc(?:-[a-z0-9](?:[a-z0-9-]{0,29}[a-z0-9])?)?$")
DNS_SUFFIX = "oc-sandbox.internal"
ADDR_RECORD_VERSION = 1
ADDR_RECORD_FILE = "addrs.json"
ADDR_LOCK_FILE = "addr.lock"

validate_instance_hostname(instance_label: str) -> str:
  # instance_label is "default" or matches INSTANCE_NAME_RE
  if instance_label == "default":
    return DNS_SUFFIX
  require INSTANCE_NAME_RE.fullmatch(instance_label)
  return f"{instance_label}.{DNS_SUFFIX}"

parse_loopback_addr(addr: str) -> int:
  # Strict 127.0.1.N where N is decimal integer 2..254 with no leading zeros
  require re.fullmatch(r"127\.0\.1\.([2-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])", addr)
  return int(addr.rsplit(".", 1)[1])

build_excluded_ports(extra_ports: Sequence[int] = ()) -> tuple[int, ...]:
  ports = set(MANDATORY_EXCLUDED_PORTS)
  for p in extra_ports:
    require type(p) is int and 1 <= p <= 65535
    ports.add(p)
  return tuple(sorted(ports))

allocate_addr(net_state_dir: Path, pod_name: str, live_pods: Mapping[str, str | None], sandbox_home: Path, base_env: Mapping[str, str]) -> str:
  require POD_NAME_RE.fullmatch(pod_name)
  sb_roots = sandbox_roots(sandbox_home, base_env)
  net_dir = validate_private_dir(net_state_dir, sb_roots, create=True)
  with persistent_flock(net_dir / ADDR_LOCK_FILE):  # O_NOFOLLOW 0600, never unlinked
    records = load_and_validate_addr_records(net_dir)  # strict JSON + unique keys; corrupt file refused intact!
    # 1. Validate all live pod oc.addr labels; fail closed on collision or out-of-range live label
    live_by_addr: dict[str, str] = {}
    for lp_name, lp_addr in live_pods.items():
      require POD_NAME_RE.fullmatch(lp_name)
      if lp_addr is None or lp_addr == "":
        continue
      parse_loopback_addr(lp_addr)  # fail closed on malformed live pod label
      if lp_addr in live_by_addr and live_by_addr[lp_addr] != lp_name:
        raise NetConflictError(f"live pods {live_by_addr[lp_addr]} and {lp_name} share {lp_addr}")
      live_by_addr[lp_addr] = lp_name
    # 2. Reconcile records against live pods (keep live pods + current pod's existing reservation)
    reconciled: dict[str, str] = {}
    for lp_name, lp_addr in live_pods.items():
      if lp_addr:
        reconciled[lp_name] = lp_addr
    if pod_name not in reconciled and pod_name in records:
      cand = records[pod_name]
      if cand not in reconciled.values():
        reconciled[pod_name] = cand
    # 3. Allocate lowest free 127.0.1.N (2..254) if pod_name has none
    if pod_name not in reconciled:
      used = set(reconciled.values())
      for host_octet in range(ADDR_MIN_HOST, ADDR_MAX_HOST + 1):
        cand = f"{ADDR_PREFIX}{host_octet}"
        if cand not in used:
          reconciled[pod_name] = cand
          break
      else:
        raise NetCapacityError("all 253 loopback addresses in 127.0.1.2-254 are in use")
    atomic_write_addr_records(net_dir, reconciled)  # 0600 temp + fsync + os.replace + dir fsync
    return reconciled[pod_name]

release_addr(net_state_dir: Path, pod_name: str, sandbox_home: Path, base_env: Mapping[str, str]) -> None:
  # Under ADDR_LOCK_FILE: drop pod_name from addrs.json (if net_dir exists) and unlink pasta-<pod_name>.conf via dir_fd (O_NOFOLLOW check)
```

#### Pasta Override & Exact `/proc` Verification

```text
pasta_spec(addr: str, excluded_ports: tuple[int, ...]) -> str:
  parse_loopback_addr(addr)
  require MANDATORY_EXCLUDED_PORTS.issubset(excluded_ports)
  excl = "".join(f"~{p}," for p in excluded_ports)
  return f"{addr}/{excl}auto"

write_pasta_override(net_state_dir: Path, pod_name: str, addr: str, excluded_ports: tuple[int, ...], sandbox_home: Path, base_env: Mapping[str, str]) -> Path:
  require POD_NAME_RE.fullmatch(pod_name)
  spec = pasta_spec(addr, excluded_ports)
  net_dir = validate_private_dir(net_state_dir, sandbox_roots(sandbox_home, base_env), create=True)
  conf_path = net_dir / f"pasta-{pod_name}.conf"
  body = f'[network]\npasta_options = ["--host-lo-to-ns-lo", "-t", "{spec}"]\n'
  atomic_write_private(conf_path, body.encode("ascii"), mode=0o600)  # temp + fsync + replace + dir fsync
  return conf_path

verify_pasta_proc(sandbox_key: str, addr: str, excluded_ports: tuple[int, ...], proc_root: Path = Path("/proc"), euid: int | None = None) -> None:
  # Validate sandbox_key is clean absolute path under /run/user/<euid>/netns/ (no NUL/.. /control chars)
  uid = os.geteuid() if euid is None else euid
  require sandbox_key.startswith(f"/run/user/{uid}/netns/") and ".." not in Path(sandbox_key).parts
  want_spec = pasta_spec(addr, excluded_ports)
  matches: list[list[str]] = []
  for pid_entry in list_numeric_proc_pids(proc_root):
    if read_proc_euid(proc_root / pid_entry / "status") != uid:
      continue
    argv = read_proc_cmdline_argv(proc_root / pid_entry / "cmdline")  # split on NUL bytes
    if not argv or Path(argv[0]).name != "pasta":
      continue
    if has_flag_pair(argv, "--netns", sandbox_key):
      matches.append(argv)
  if len(matches) != 1:
    raise NetVerifyError(f"expected exactly 1 pasta process for {sandbox_key}, found {len(matches)}")
  argv = matches[0]
  if "--host-lo-to-ns-lo" not in argv:
    raise NetVerifyError("pasta missing --host-lo-to-ns-lo")
  t_specs = collect_flag_values(argv, "-t")
  if want_spec not in t_specs:
    raise NetVerifyError(f"pasta missing expected -t {want_spec} (got {t_specs!r})")
  for spec in t_specs:
    if spec == "none":
      raise NetVerifyError("pasta has -t none (forwarding disabled)")
    if spec != want_spec and not spec.startswith("127.0.0.1/"):
      raise NetVerifyError(f"pasta has unexpected non-loopback -t spec: {spec!r}")
```

#### Atomic `nft` Ruleset & Netns-Identity-Pinned Verification

```text
render_nft_rules(addr: str, excluded_ports: tuple[int, ...]) -> str:
  parse_loopback_addr(addr)
  require MANDATORY_EXCLUDED_PORTS.issubset(excluded_ports)
  port_set = ", ".join(str(p) for p in excluded_ports)
  return (
    "table ip oc_d1\n"
    "delete table ip oc_d1\n"
    "table ip oc_d1 {\n"
    "  chain nat_out {\n"
    "    type nat hook output priority dstnat; policy accept;\n"
    f"    ip daddr {addr} tcp dport != {{ {port_set} }} redirect\n"
    "  }\n"
    "  chain filter_out {\n"
    "    type filter hook output priority filter; policy accept;\n"
    f"    ip daddr {addr} tcp dport {{ {port_set} }} reject with tcp reset\n"
    f"    ip daddr 127.0.1.0/24 ip daddr != {addr} reject\n"
    "  }\n"
    "}\n"
  )
```

Why narrowing `nat_out` to `ip daddr 127.0.1.N` plus `ip daddr 127.0.1.0/24 ip daddr != 127.0.1.N reject` in `filter_out` is critical:
- Host traffic spliced by `pasta --host-lo-to-ns-lo` arrives inside pod `N` destined for `127.0.1.N`. For non-excluded TCP ports, `nat_out` (priority `dstnat`) redirects it to `127.0.0.1`, so `127.0.0.1`-only apps answer cleanly.
- Excluded ports (`5432`, `9222`, and any configured host-service exclusions) on `127.0.1.N` do NOT match `nat_out` and hit `filter_out` -> `reject with tcp reset` (independent second wall even if `pasta` exclusions were missing).
- Any in-pod connection to **another** instance's address `127.0.1.M` (`M != N`) does NOT match `nat_out` and hits `filter_out` -> `reject` (TCP and UDP). This eliminates the silent self-redirect identified in `prd_d1.md` row 25!
- In-pod traffic to `127.0.0.1` (including Chromium DevTools `9222` and Postgres `5432` for in-pod clients) matches neither rule and works normally.

**PID-reuse & netns-identity guard in `ensure_netfilter` (host side):**
1. Inspect infra container via `podman inspect` -> `INFRA_PID` (positive integer) and `SANDBOX_KEY` (`/run/user/<uid>/netns/...`).
2. Before running `nsenter`, verify `INFRA_PID` is owned by `euid` AND `stat -L /proc/<INFRA_PID>/ns/net` `(st_dev, st_ino)` equals `stat <SANDBOX_KEY>` `(st_dev, st_ino)`.
3. Apply `render_nft_rules(addr, excluded_ports)` atomically via:
   `host podman unshare nsenter -t "$INFRA_PID" -n sh -c 'printf "%s\n" "$1" | nft -f -' _ "$RULES"`
4. Re-verify `stat -L /proc/<INFRA_PID>/ns/net == stat <SANDBOX_KEY>`, then read back `nft -s list ruleset 2>&1 | cat` from the pod netns AND compare byte-for-byte against canonical output from a throwaway netns (`podman unshare unshare -n sh -c 'printf "%s\n" "$1" | nft -f - && nft -s list ruleset 2>&1 | cat' _ "$RULES"`).
5. Run `verify_pasta_proc(SANDBOX_KEY, addr, excluded_ports)`.
6. **Fail closed:** On ANY mismatch in steps 1–5, immediately stop the pod (`pm pod stop -t 5 "$POD"`) and exit non-zero before starting or attaching `oc-agent` or sidecars. Run `ensure_netfilter` + `verify_pasta` on **every** start and attach (including after `pod stop` + `start` or reboot, since the netfilter table is lost whenever a pod netns is recreated).

#### `oc-sandbox` Integration Points (PR-D2)

- `pm_pod`: helper that runs `host env CONTAINERS_CONF_OVERRIDE="$POD_PASTA_CONF" podman "$@"` ONLY for the current instance's pod create/start/run-in-pod commands; `pm` remains unchanged for unrelated commands (`safe_run`, builds, image inspect, etc.).
- `pod create`:
  - `--network pasta` (replaces `--network pasta:--host-lo-to-ns-lo`),
  - `--label "oc.addr=$INST_ADDR"`,
  - `--label "oc.podcfg=$want_podcfg"` where `want_podcfg="v2|addr=$INST_ADDR|excl=$EXCL_CSV|$(ports_label)"` (triggers safe recreate for legacy `v1` pods without `oc.addr` when agent/relays are stopped),
  - `--add-host "$INST_HOST:127.0.0.1"` (where `INST_HOST` is `oc-sandbox.internal` or `<INST>.oc-sandbox.internal`).
- `-l` output: adds `ADDRESS` (`127.0.1.N` or `-`) and `NAME` (`oc-sandbox.internal` / `<inst>.oc-sandbox.internal` or `-`) columns while preserving `PORTS` (`-P`), `WORKING DIR`, and `SIDECARS`.
- `-d` / `-d -i NAME`: calls `release_addr` to remove the instance's `addrs.json` entry and unlink `$STATE/net/pasta-<pod>.conf`.

---

### B. `tools/oc_dns.py` — Loopback-Only User DNS Responder & Split-DNS Routing (PR-D3)

#### Why Per-Link `oc-dns0` Instead of Global `/etc/systemd/resolved.conf.d/` `DNS=`

On Fedora Atomic / Bazzite (NetworkManager + `systemd-resolved` stub mode), active Ethernet/Wi-Fi links typically have `Default Route: yes` without `Domains=~.`. Putting `DNS=127.0.0.1:15353` in global `/etc/systemd/resolved.conf.d/50-oc-sandbox.conf` causes `systemd-resolved` to treat `127.0.0.1:15353` as a global default resolver for general internet queries as well, which would degrade or break normal host DNS.

Instead, we create a dedicated loopback-only dummy link **`oc-dns0`** with `DefaultRoute=no`:
- `/etc/systemd/system/oc-sandbox-dns-route.service`:
  ```ini
  [Unit]
  Description=Split-DNS routing link for oc-sandbox.internal
  BindsTo=systemd-resolved.service
  PartOf=systemd-resolved.service
  After=systemd-resolved.service

  [Service]
  Type=oneshot
  RemainAfterExit=yes
  ExecStart=/usr/bin/sh -eu -c 'ip link show oc-dns0 >/dev/null 2>&1 || ip link add oc-dns0 type dummy; ip link set oc-dns0 up; resolvectl dns oc-dns0 127.0.0.1:15353; resolvectl domain oc-dns0 ~oc-sandbox.internal; resolvectl default-route oc-dns0 no; resolvectl dnssec oc-dns0 no; resolvectl llmnr oc-dns0 no; resolvectl mdns oc-dns0 no'
  ExecStop=/usr/bin/sh -c 'ip link del oc-dns0 2>/dev/null || true'

  [Install]
  WantedBy=systemd-resolved.service multi-user.target
  ```
- `/etc/NetworkManager/conf.d/50-oc-sandbox-dns.conf` (installed when `/etc/NetworkManager/conf.d` exists):
  ```ini
  [keyfile]
  unmanaged-devices=interface-name:oc-dns0
  ```
- Installed once via `pkexec` / `sudo` with hash receipt `$STATE/dns/route-installed` (matching `oc_chromium.cil` hash-receipt pattern).
- Removed cleanly on `-d -a` via `pkexec` / `sudo` (`systemctl disable --now oc-sandbox-dns-route.service`, `rm -f /etc/systemd/system/oc-sandbox-dns-route.service /etc/NetworkManager/conf.d/50-oc-sandbox-dns.conf`, `systemctl daemon-reload`, reload NetworkManager if active); receipt is cleared ONLY on verified removal, retaining state and reporting incomplete cleanup on any failure (matching SELinux teardown safety).
- **SELinux verification note:** PR-D3 live acceptance will verify `systemd_resolved_t` can query `127.0.0.1:15353` (UDP/TCP) under SELinux enforcing; if Fedora policy blocks `unreserved_port_t` for `systemd_resolved_t`, PR-D3 will include the minimal audited CIL allow rule (or `semanage` / port selection) verified under enforcing SELinux.

#### User-Level Responder Service (`oc-dns.service` + `tools/oc_dns.py`)

Why a dedicated user unit `oc-dns.service` rather than `oc-bridge.service`: `oc-bridge.service` is `Type=oneshot` triggered by `oc-bridge.path` and exits after draining bridge requests. `oc-dns.service` is a long-running, minimal user service:
```ini
[Unit]
Description=Loopback DNS responder for oc-sandbox.internal
[Service]
Type=simple
Restart=on-failure
RestartSec=1
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ExecStart=%h/.local/bin/oc-dns
[Install]
WantedBy=default.target
```
- Installed to `~/.local/bin/oc-dns` (mode `0755`, via `atomic_host_file`, validated in `validate_host_paths` outside `~/opencode-sandbox`, same as `oc-bridge`).
- Stopped and removed by `-d` (without `-i`) along with `oc-bridge.service`/`oc-bridge.path`.

#### Wire Protocol & Pod Inventory Hardening (`tools/oc_dns.py`)

```text
DEFAULT_BIND_HOST = "127.0.0.1"
DEFAULT_BIND_PORT = 15353
MAX_DNS_PACKET = 512
PODMAN_BIN = "/usr/bin/podman"
PODMAN_TIMEOUT = 5.0
PODMAN_STDOUT_LIMIT = 1_048_576
CACHE_TTL = 1.0
MIN_REFRESH_INTERVAL = 0.2
MAX_TCP_WORKERS = 16
TCP_CLIENT_TIMEOUT = 2.0

validate_bind_address(host: str, port: int):
  require host == "127.0.0.1" and 1024 <= port <= 65535

parse_query(packet: bytes) -> DnsQuery | DnsError:
  require 12 <= len(packet) <= MAX_DNS_PACKET
  txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", packet[:12])
  if (flags >> 15) & 1 != 0:
    return IgnorePacket()            # QR=1 response: drop silently (zero amplification)
  opcode = (flags >> 11) & 0xF
  if opcode != 0:
    return ErrorReply(txid, flags, rcode=4)  # NOTIMP
  if qdcount != 1:
    return ErrorReply(txid, flags, rcode=1)  # FORMERR
  # Strict label-by-label QNAME parser: refuse compression pointers (>= 0xC0) in queries,
  # labels > 63 bytes, total wire name > 255 bytes, truncated packets, or trailing garbage
  # (optional single OPT RR allowed when arcount == 1, EDNS0 ignored cleanly without echoing bloat)
  qname, offset = decode_qname_strict(packet, 12)
  qtype, qclass = struct.unpack("!HH", packet[offset : offset + 4])
  if qclass != 1:  # IN
    return ErrorReply(txid, flags, rcode=5)  # REFUSED
  return DnsQuery(txid=txid, flags=flags, qname=qname, qtype=qtype, raw_question=packet[12 : offset + 4])

resolve_query(query: DnsQuery, inventory: PodInventory) -> bytes:
  norm = query.qname.lower().rstrip(".")
  if norm != DNS_SUFFIX and not norm.endswith("." + DNS_SUFFIX):
    return build_reply(query, rcode=5, authoritative=False)  # REFUSED, RA=0
  if norm == DNS_SUFFIX:
    inst = "default"
  else:
    sub = norm[: -(len(DNS_SUFFIX) + 1)]
    if "." in sub or not INSTANCE_NAME_RE.fullmatch(sub):
      return build_reply(query, rcode=3, authoritative=True, include_soa=True)  # NXDOMAIN
    inst = sub
  try:
    addr = inventory.lookup(inst)   # returns validated 127.0.1.N for Running pod only, else None
  except InventoryError:
    return build_reply(query, rcode=2, authoritative=False)  # SERVFAIL (never stale/forged data)
  if addr is None:
    return build_reply(query, rcode=3, authoritative=True, include_soa=True)  # NXDOMAIN (SOA TTL 1s)
  if query.qtype == 1:  # A
    return build_reply(query, rcode=0, authoritative=True, ipv4=addr, ttl=1)
  # Existing running instance, non-A query (e.g. AAAA, HTTPS, SVCB): NOERROR NODATA + SOA (RFC 1034)
  return build_reply(query, rcode=0, authoritative=True, include_soa=True)
```

**Live Pod Inventory Lookup (`PodInventory`):**
- Queries Podman via fixed argv `["/usr/bin/podman", "pod", "ls", "--filter", "label=oc.sandbox=1", "--format", "json"]` with scrubbed env, `stdin=DEVNULL`, `timeout=5.0`, bounded stdout (`<= 1 MiB`), and duplicate-key JSON rejection.
- Accepts ONLY pods where `Status.lower() == "running"`, `Labels["oc.sandbox"] == "1"`, `Labels["oc.instance"]` is `"default"` or matches `INSTANCE_NAME_RE`, and `Labels["oc.addr"]` passes `parse_loopback_addr`.
- Stopped, exited, dead, or killed pods immediately disappear from the active map (no persistent DNS state to go stale!).
- Short `1.0s` cache TTL; on cache miss for a valid in-zone name, triggers at most one refresh per `0.2s` (`MIN_REFRESH_INTERVAL`) so a local query burst cannot spin-loop Podman, while a newly started pod resolves within `<= 0.2s` and a killed pod disappears within `<= 1.0s`.
- Never reads any file inside `~/opencode-sandbox`.

---

## Trust Boundaries, Failure & Recovery Paths

- **Host-trusted vs sandbox-hostile:** `$STATE/net/addrs.json`, `$STATE/net/addr.lock`, `$STATE/net/pasta-<pod>.conf`, `~/.local/bin/oc-dns`, and systemd units are validated outside lexical and resolved `~/opencode-sandbox` paths (reusing `tools/host_tools.py` `trusted_walk` / `validate_private_dir` and `oc-sandbox`'s `validate_host_paths`). Corrupt `addrs.json` is refused and preserved byte-for-byte.
- **No fail-open forwarding:** `oc-sandbox` verifies BOTH layers (`verify_pasta_proc` + exact `nft -s list ruleset` comparison with netns-inode pinned `INFRA_PID`) on EVERY start and attach; any mismatch stops the pod and refuses to start/attach the agent. Sensitive sidecars (Chromium DevTools `9222`, Postgres `5432`) also maintain the third wall of binding `127.0.0.1` only.
- **No cross-instance self-redirect:** `table ip oc_d1` redirects ONLY `ip daddr 127.0.1.N` and rejects `ip daddr 127.0.1.0/24 ip daddr != 127.0.1.N` (both TCP and UDP).
- **No host DNS breakage or amplification:** Split-DNS routing binds to dedicated dummy link `oc-dns0` with `DefaultRoute=no` (never global `DNS=`). `oc-dns` binds strictly to `127.0.0.1:15353`, ignores `QR=1` packets, refuses out-of-zone queries (`REFUSED`, `RA=0`), caps packet length at `512` bytes, and bounds TCP worker concurrency.
- **Privileged teardown hygiene:** `-d -a` removes `oc-sandbox-dns-route.service` and `50-oc-sandbox-dns.conf`, verifies removal before clearing `$STATE/dns/route-installed`, and reports incomplete cleanup on failure without silently dropping state.
- **Documented limits (from `prd_d1.md`):** ports `>= 32768` are not auto-forwarded (use `-P`), `[::1]`-only listeners are not auto-forwarded, any local user on the host can reach forwarded `127.0.1.N` ports (app sees `127.0.0.1`), and `pasta` takes `~0.4–1.0s` to bind a newly opened pod listener.

---

## Test & Verification Plan

1. **PR-D1 (Registration PR):** Placeholder suites `tests/test_oc_net.py` and `tests/test_oc_dns.py` registered in `tools/ci/core_coverage.py` (`PACKAGES['tools']`), `tools/ci/run.py`, and `tests/test_ci.py`; verified green on PR and post-merge `main` SonarCloud.
2. **PR-D2 (Offline + Stubbed + Real-Host Acceptance):**
   - `tests/test_oc_net.py` (**100.0% statement & branch coverage** in pinned Python 3.12): allocation across `127.0.1.2..254`, persistence & live-pod reconciliation, stale-pod reclamation, live collision refusal, exhaustion refusal, corrupt `addrs.json` refusal preserving bytes, sandbox-path traversal refusal, unified excluded-port validation (mandatory `5432`/`9222`, invalid port refusal), `pasta` override atomic write & mode `0600`, `/proc` `pasta` argv verification (missing `--host-lo-to-ns-lo`, `-t none`, missing exclusion, unexpected wildcard `-t`, duplicate/missing process, foreign UID ignored), `nft` ruleset generation & exact comparison, `release_addr` cleanup.
   - `tests/security.sh` (stubbed): verifies `pm_pod` exports `CONTAINERS_CONF_OVERRIDE` only on agent-pod calls (not `safe_run`/builds), refuses start/attach on `pasta` or `nft` mismatch and stops pod, checks `oc.podcfg` `v2` recreate guard when agent/relay running, checks `-l` output formatting and `-d` cleanup.
   - `tests/parallel.sh` (real host via `python3 tests/parallel-isolated.py --run`): two concurrent pods with `127.0.0.1`-bound apps on the same internal port — each answers ONLY on its own `127.0.1.N` address; `9222` and `5432` refused on `127.0.1.N` (with positive control) while reachable in-pod on `127.0.0.1`; nothing answers on host LAN IP or `127.0.0.1`; sibling `127.0.1.M` connection inside pod A is rejected (no self-redirect); `pod stop` + `start` re-applies and verifies `nft` + `pasta`; deliberate ruleset mismatch is detected and refused; `127.0.0.1`-only Postgres/Chromium listener invariant checked; `-l` shows address and hostname.
3. **PR-D3 (DNS Responder + Host Split-DNS Acceptance):**
   - `tests/test_oc_dns.py` (**100.0% statement & branch coverage**): strict RFC 1035 parser (malformed/truncated packets, query compression pointer refusal, `QR=1` drop, `OPCODE!=0` `NOTIMP`, `QDCOUNT!=1` `FORMERR`, `QCLASS!=IN` `REFUSED`, EDNS0 OPT handling), zone matching (default `oc-sandbox.internal`, valid `<inst>.oc-sandbox.internal`, case insensitivity, multi-label `NXDOMAIN`, out-of-zone `REFUSED`), `A` answer `TTL=1`, `AAAA`/`HTTPS` `NOERROR` NODATA + SOA for existing instance, `NXDOMAIN` for stopped/absent instance, `SERVFAIL` on Podman timeout/error, cache TTL & `MIN_REFRESH_INTERVAL` rate limiting, non-loopback bind refusal, UDP + TCP round trips with bounded concurrency.
   - `tests/security.sh` (stubbed): `oc-dns` unit installation outside sandbox, `-d` user unit removal, `-d -a` privileged route teardown with failure state retention.
   - `tests/parallel.sh` (real host): two pods on the same internal port reached by `http://<inst>.oc-sandbox.internal:<port>` from BOTH host and each pod's Chromium; name resolves to `NXDOMAIN` after `-d` and after `podman pod kill` (stale pod cleanup).
4. **Merge Gates for every implementation PR:** `bash -n`, `shellcheck 0.9.0` (`tools/ci/toolchain.py`), `git diff --check`, 100.0% stmt+branch coverage (`tools/ci/core_coverage.py`), real-Podman `tests/security.sh`, real-host `tests/parallel-isolated.py --run`, hosted CI + CodeQL + SonarCloud `OK` (`0` violations, CogC `<= 15`), and reciprocal Security + General CLEAR from both independent reviewers.
