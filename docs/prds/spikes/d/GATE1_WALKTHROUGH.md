# PRD D Gate 1 Implementation Walkthrough — Per-Instance Loopback Address, Forwarding & Host DNS

Parent PRD: [prd_d.md](../../prd_d.md) · Children: [prd_d1.md](../../prd_d1.md), [prd_d2.md](../../prd_d2.md)

## Goal & Scope

Give every running `oc-sandbox` instance its own loopback IPv4 address (`127.0.1.N`, `N` in `2..254`) and DNS name (`oc-sandbox.internal` for the default instance, `<instance>.oc-sandbox.internal` for named instances) so the host and in-pod Chromium reach any app listening inside the pod (including `127.0.0.1`-bound dev servers) using the exact same URL, without `-P` mappings, without LAN exposure, and without exposing sensitive sidecar ports (`9222` DevTools, `5432` Postgres, and pod-local provider relays `8401..8416`). Names disappear automatically when a pod stops or is killed.

### Clean PR Sequence (Zero Sonar Coverage Exclusions)

1. **PR-D0 (this PR, docs-only Gate 1 walkthrough):** `docs/prds/spikes/d/GATE1_WALKTHROUGH.md` and link from `docs/prds/prd_d.md`.
2. **PR-D1 (K1-A coverage pre-registration):** Register minimal passing placeholder suites `tests/test_oc_net.py` and `tests/test_oc_dns.py` in `tools/ci/core_coverage.py` (`PACKAGES['tools']`), `tools/ci/run.py`, and `tests/test_ci.py` (same K1-A pattern as PRD F `PR-F0`; wait for post-merge `main` SonarCloud push to complete green before opening PR-D2).
3. **PR-D2 (Per-instance loopback address, dual-layer pasta + nftables forwarding, `--add-host`, `-l` output, and `tests/parallel.sh` proof — PRD D1 + in-pod D2):**
   - `tools/oc_net.py`: pure-Python stdlib allocator with durable lock/reservation lifecycle, unified excluded-port builder (`{5432, 9222, 8401..8416}` mandatory), `CONTAINERS_CONF_OVERRIDE` writer, single-process `pidfd`+`netns_fd` `nft` apply+readback verifier, and strict `/proc` `pasta` verifier (100.0% statement & branch coverage, CogC `<= 15`, 0 pragmas).
   - `oc-sandbox`: modular helpers (`pm_pod`, locked `allocate_addr` -> `write_pasta_override` -> `pod create`, pinned `pod start` -> `ensure_netfilter` + `verify_pasta` -> sidecars -> agent/managed handoff, `--add-host`, `oc.addr` / `oc.podcfg` `v2` migration even without `-P`, `-l` `ADDRESS`/`NAME` columns, `-d` cleanup).
   - `tests/test_oc_net.py`, `tests/security.sh` (stubbed adversarial + cold legacy `v1` migration tests), `tests/parallel.sh` (real-host multi-pod acceptance), `tools/ci/run.py`, `tests/test_ci.py`, `README.md` / `docs/operations.md`, `docs/prds/prd_d*.md`.
4. **PR-D3 (Host DNS responder & `systemd-resolved` split-DNS routing — PRD D2):**
   - `tools/oc_dns.py`: pure-Python stdlib RFC 1035 loopback-only UDP+TCP responder (`127.0.0.1:15353`), installed to `~/.local/bin/oc-dns` and socket-activated via hardened user units `oc-dns.socket` + `oc-dns.service` (100.0% statement & branch coverage, CogC `<= 15`, 0 pragmas).
   - Dedicated per-link split-DNS routing via dummy link `oc-dns0` (`DefaultRoute=no`, `DNS=127.0.0.1:15353`, `Domains=~oc-sandbox.internal`), installed once via `pkexec`/`sudo` after verifying listener socket ownership and pre-existing resource safety, and cleanly removed on `-d -a` with receipt-verified ownership checks.
   - `tests/test_oc_dns.py`, `tests/security.sh`, `tests/parallel.sh` (host DNS lookup + in-pod Chromium + sibling non-self-redirect + `-d` and killed-pod disappearance), `tools/ci/run.py`, `tests/test_ci.py`, docs.
5. **Out of scope for PR-D2/PR-D3 (separate Gate 1 follow-up / paired with PRD E):** The narrow `CAP_NET_BIND_SERVICE` host forwarder for portless ports `80`/`443` on `127.0.1.0/24` (`prd_d1.md`).

### Seam Coordination & Open Decisions

- **PRD L1a Slice 1A/1B & Slice 2:** `CONTAINERS_CONF_OVERRIDE` is scoped strictly to agent-pod `podman` invocations (`pm_pod`) and never exported globally to `safe_run`, image builds, or L1a relay containers. `oc.addr`, `--add-host`, and the unified excluded-port list stay in clean modular helpers so future L1a Slice 2 (`--network=none` + trusted loopback splicer) can swap the forwarding transport without changing DNS, pod labels, or cross-instance isolation.
- **Concurrent `oc-sandbox` PRs:** Before editing `oc-sandbox` in PR-D2, verify current `origin/main` status (e.g. `managed-hardening`) and keep PRD D helpers cleanly separated.
- **Open user decision (`prd_d1.md`, host-service wildcard port conflicts):** `build_excluded_ports` is parameterized so both options work cleanly without structural changes:
  - *Option A (recommended):* mandatory `{5432, 9222, 8401..8416}` plus a configurable default host-service exclusion set (e.g. `1716, 3389, 5355`) via trusted host config/env.
  - *Option B:* mandatory `{5432, 9222, 8401..8416}` only, with wildcard-bind conflict behavior documented.
  - Implementation of the default host-service list waits for the user's explicit choice before PR-D2 commits defaults.

---

## Core Design & Pseudocode

### A. `tools/oc_net.py` — Address Allocation, Exclusions, `pasta` Override & Dual-Layer Verification

Reuses `tools/host_tools.py` path-trust primitives (`sandbox_roots`, `validate_private_dir`, `persistent_flock`, `read_dir_bounded_regular`, `has_control_chars`, `unique_json_object`, `trusted_walk`) so host-trusted network state (`$STATE/net/`) never resolves through lexical or resolved `~/opencode-sandbox` paths.

#### Naming & Canonical Pod Bijection (Exact Parity with `oc-sandbox:57, 461-469`)

```text
ADDR_PREFIX = "127.0.1."
ADDR_MIN_HOST = 2       # never .0 (network), .1 (Debian hostname), .255 (broadcast)
ADDR_MAX_HOST = 254
# Aligned with oc-sandbox SENSITIVE_PORTS (9222, 8401..8416) + Postgres (5432) and
# oc_providers/contracts.py RELAY_PORT_MIN..RELAY_PORT_MAX (8401..8416).
MANDATORY_EXCLUDED_PORTS = frozenset({5432, 9222, *range(8401, 8417)})
RESERVED_NAMES = frozenset({
  "agent", "chromium", "chrome", "postgres", "pg",
  "dind", "home", "openai-relay", "openai-home", "relay",
})
# Exact match to oc-sandbox valid_instance(): <= 24 chars, a-z/0-9 with inner '-',
# excluding "default", RESERVED_NAMES, and ^relay(-[0-9]+)?$.
INSTANCE_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,22}[a-z0-9])?$")
RELAY_NAME_RE = re.compile(r"^relay(?:-[0-9]+)?$")
DNS_SUFFIX = "oc-sandbox.internal"
ADDR_RECORD_VERSION = 1
ADDR_RECORD_FILE = "addrs.json"
ADDR_LOCK_FILE = "addr.lock"

is_valid_named_instance(name: str) -> bool:
  return (
    name != "default"
    and bool(INSTANCE_NAME_RE.fullmatch(name))
    and name not in RESERVED_NAMES
    and not bool(RELAY_NAME_RE.fullmatch(name))
  )

validate_pod_and_instance(pod_name: str, instance_label: str) -> None:
  # Canonical bijection: "oc" <-> "default", "oc-<inst>" <-> "<inst>" (valid named instance)
  if instance_label == "default":
    require pod_name == "oc"
  else:
    require is_valid_named_instance(instance_label) and pod_name == f"oc-{instance_label}"

validate_instance_hostname(instance_label: str) -> str:
  if instance_label == "default":
    return DNS_SUFFIX
  require is_valid_named_instance(instance_label)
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
```

#### Durable Address Reservation Lifecycle & Cross-Launch Locking

To eliminate concurrent-launch TOCTOU races and protect both in-flight launches and stopped-but-restartable pods:
- `oc-sandbox` acquires a persistent exclusive `flock` on `$STATE/net/addr.lock` (`0600`, `O_NOFOLLOW`, never unlinked; held by a dedicated long-lived lock fd helper matching `oc-setup-lock.py`) **across the entire sequence `allocate_addr` -> `write_pasta_override` -> `pm_pod pod create` -> `commit_addr_bound`**.
- **Inside** `addr.lock`, `tools/oc_net.py` queries **ALL** existing `label=oc.sandbox=1` pods (**both Running AND Stopped** via `/usr/bin/podman pod ls --filter label=oc.sandbox=1 --format json` — failing closed on Podman error; never relying on an external pre-lock snapshot!).
- Each entry in `$STATE/net/addrs.json` (`version: 1`, `0600`, atomic temp + `fsync` + `os.replace` + dir `fsync`, strict schema + duplicate-key check via `unique_json_object`, corrupt file refused intact) carries durable lifecycle state:
  ```json
  {
    "version": 1,
    "entries": {
      "oc-feat-a": {
        "addr": "127.0.1.2",
        "state": "reserved",
        "owner_pid": 12345,
        "owner_starttime": 98765432
      }
    }
  }
  ```
- **Reclamation and allocation rules under `addr.lock`:**
  1. Validate every existing pod's `oc.sandbox=1`, canonical `(pod_name, oc.instance)`, and `oc.addr` (if present). Fail closed (`NetConflictError`) if two existing pods claim the same `oc.addr` or if any existing pod has an out-of-range `oc.addr`.
  2. **Preserve all existing pods (Running AND Stopped):** Every existing pod with a valid `oc.addr` keeps its address (`state: "bound"`).
  3. **Preserve live in-flight reservations:** Any `"reserved"` entry whose pod does not exist yet is preserved while its `(owner_pid, owner_starttime)` process is still alive (verified by reading `/proc/<owner_pid>/stat` starttime and UID == `euid`). Reclaim a `"reserved"` entry ONLY after verifying that BOTH the pod does not exist AND the reserving process `(owner_pid, owner_starttime)` is gone.
  4. **Reclaim orphaned `"bound"` entries only when owner pod is verified gone:** A `"bound"` entry is reclaimed ONLY when the successful `podman pod ls` inventory confirms that pod no longer exists (and no live `"reserved"` owner holds it).
  5. If `pod_name` already has a preserved `"bound"` or `"reserved"` entry, reuse it (updating `owner_pid`/`owner_starttime` if `"reserved"`). Otherwise allocate the lowest free `127.0.1.N` in `2..254` with `state: "reserved"` (or raise `NetCapacityError` if all 253 slots are occupied) and persist `addrs.json` atomically before returning.
  6. After `pm_pod pod create` succeeds (still holding `addr.lock`), `commit_addr_bound` promotes the entry from `"reserved"` -> `"bound"` and persists `addrs.json` atomically before releasing `addr.lock`. If `pod create` fails, `oc-sandbox` calls `abort_addr_reservation` under the lock (reclaiming `"reserved"` only if the pod is absent and `owner_pid`/`owner_starttime` matches).
  7. On `-d` / `-d -i`: after removing the pod, `release_addr` acquires `addr.lock`, verifies via `podman pod ls` that `pod_name` no longer exists (refusing to release an address whose pod still exists!), removes `pod_name` from `addrs.json`, and unlinks `pasta-<pod_name>.conf` inside `net_dir` via `dir_fd` (`O_NOFOLLOW` regular-file check).

#### Pasta Override & Strict `/proc` Verification

```text
coalesce_port_ranges(ports: tuple[int, ...]) -> list[str]:
  # (5432, 8401..8416, 9222) -> ["5432", "8401-8416", "9222"]
  # Verified supported by pasta --help: "Ranges can be reduced by excluding ports or ranges prefixed by '~'."

pasta_spec(addr: str, excluded_ports: tuple[int, ...]) -> str:
  parse_loopback_addr(addr)
  require MANDATORY_EXCLUDED_PORTS.issubset(excluded_ports)
  excl = "".join(f"~{item}," for item in coalesce_port_ranges(excluded_ports))
  return f"{addr}/{excl}auto"

write_pasta_override(net_state_dir: Path, pod_name: str, addr: str, excluded_ports: tuple[int, ...], sandbox_home: Path, base_env: Mapping[str, str]) -> Path:
  validate_pod_name(pod_name)
  spec = pasta_spec(addr, excluded_ports)
  net_dir = validate_private_dir(net_state_dir, sandbox_roots(sandbox_home, base_env), create=True)
  conf_path = net_dir / f"pasta-{pod_name}.conf"
  body = f'[network]\npasta_options = ["--host-lo-to-ns-lo", "-t", "{spec}"]\n'
  atomic_write_private(conf_path, body.encode("ascii"), mode=0o600)  # temp + fsync + replace + dir fsync
  return conf_path

verify_pasta_proc(
  sandbox_key: str,
  addr: str,
  excluded_ports: tuple[int, ...],
  expected_ports: Sequence[tuple[int, int]] = (),  # explicit validated -P (host_port, pod_port) pairs
  *,
  proc_root: Path = Path("/proc"),
  sb_roots: Sequence[Path] = (),
  euid: int | None = None,
) -> None:
  uid = os.geteuid() if euid is None else euid
  # Validate sandbox_key via trusted_walk under /run/user/<uid>/netns/
  require sandbox_key.startswith(f"/run/user/{uid}/netns/") and ".." not in Path(sandbox_key).parts
  want_spec = pasta_spec(addr, excluded_ports)
  want_t_set = {want_spec, *(f"127.0.0.1/{hp}-{hp}:{cp}-{cp}" for hp, cp in expected_ports)}
  matches: list[list[str]] = []
  for pid_entry in list_numeric_proc_pids(proc_root):
    if read_proc_euid(proc_root / pid_entry / "status") != uid:
      continue
    argv = read_proc_cmdline_argv(proc_root / pid_entry / "cmdline")  # NUL-separated argv
    if not argv or Path(argv[0]).name != "pasta":
      continue
    if not has_flag_pair(argv, "--netns", sandbox_key):
      continue
    # Verify /proc/<pid>/exe resolves to a trusted host pasta binary outside sandbox (root/euid, not 0o022)
    verify_trusted_pasta_exe(proc_root / pid_entry / "exe", sb_roots, uid)
    matches.append(argv)
  if len(matches) != 1:
    raise NetVerifyError(f"expected exactly 1 pasta process for {sandbox_key}, found {len(matches)}")
  argv = matches[0]
  for required_flag in ("--host-lo-to-ns-lo", "--no-map-gw"):
    if required_flag not in argv:
      raise NetVerifyError(f"pasta missing {required_flag}")
  if not has_flag_pair(argv, "-u", "none") or not has_flag_pair(argv, "-U", "none"):
    raise NetVerifyError("pasta must disable UDP forwarding (-u none -U none)")
  t_specs = collect_flag_values(argv, "-t")
  if set(t_specs) != want_t_set or len(t_specs) != len(want_t_set):
    raise NetVerifyError(f"pasta -t specs mismatch: got {t_specs!r}, expected {sorted(want_t_set)!r}")
```

*(PR-D2 will also include a real-host probe/test confirming `pasta` accepts the coalesced `~5432,~8401-8416,~9222,auto` exclusion spec with 18+ excluded ports and refuses connections on `5432`, `8401`, `8416`, and `9222`.)*

#### Atomic `nft` Ruleset & Single-Process Pinned-Netns Verification

```text
render_nft_rules(addr: str, excluded_ports: tuple[int, ...]) -> str:
  parse_loopback_addr(addr)
  require MANDATORY_EXCLUDED_PORTS.issubset(excluded_ports)
  port_set = ", ".join(coalesce_port_ranges(excluded_ports))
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
- Excluded ports (`5432`, `8401..8416`, `9222`, and any configured host-service exclusions) on `127.0.1.N` do NOT match `nat_out` and hit `filter_out` -> `reject with tcp reset` (independent second wall even if `pasta` exclusions were missing).
- Any in-pod connection to **another** instance's address `127.0.1.M` (`M != N`) does NOT match `nat_out` and hits `filter_out` -> `reject` (TCP and UDP), eliminating the silent self-redirect identified in `prd_d1.md` row 25.
- In-pod traffic to `127.0.0.1` (including Chromium DevTools `9222`, Postgres `5432`, and pod-local provider relays `8401..8416` for in-pod clients) matches neither rule and works normally.

**Single-process pinned-netns `ensure_netfilter` (zero multi-command PID-reuse TOCTOU):**
Invoked on the host via `"${H[@]}" podman unshare /usr/bin/python3 -I "$TOOLS_DIR/oc_net.py" ensure-netfilter ...` (always in the host PID/mount namespace, never mixing distrobox and host `/proc`):
1. Validate `sandbox_key` via `trusted_walk` under `/run/user/<euid>/netns/` (owned by `euid`, no symlinks).
2. Pin BOTH `pidfd = os.pidfd_open(infra_pid)` AND `netns_fd = os.open(sandbox_key, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)` in the same process.
3. Verify `read_proc_euid(f"/proc/{infra_pid}/status") == euid` AND `os.fstat(netns_fd)` `(st_dev, st_ino)` equals `os.stat(f"/proc/{infra_pid}/ns/net")` `(st_dev, st_ino)` (following the `ns/net` magic link).
4. Apply `rules = render_nft_rules(addr, excluded_ports)` atomically to the **pinned `netns_fd`** via:
   `subprocess.run(["/usr/bin/nsenter", f"--net=/proc/self/fd/{netns_fd}", "/usr/bin/nft", "-f", "-"], input=rules.encode("ascii"), pass_fds=(netns_fd,), capture_output=True, timeout=15)`
   **Require `returncode == 0`!**
5. Read back the ruleset from the **exact same pinned `netns_fd`** via:
   `subprocess.run(["/usr/bin/nsenter", f"--net=/proc/self/fd/{netns_fd}", "/usr/bin/nft", "-s", "list", "ruleset"], pass_fds=(netns_fd,), capture_output=True, timeout=15)`
   **Require `returncode == 0` and non-empty `stdout`!** (Separate `stdout`/`stderr` pipes — never merge `2>&1` or compare output of a failed command.)
6. Generate canonical expected output in a throwaway netns (`["/usr/bin/unshare", "-n", "/usr/bin/sh", "-eu", "-c", 'printf "%s\n" "$1" | /usr/bin/nft -f - && /usr/bin/nft -s list ruleset', "_", rules]`), **requiring `returncode == 0` and non-empty `stdout`**, and assert exact byte equality `got.stdout == want.stdout`.
7. Re-verify `pidfd` is still alive (`select.poll` does not report `POLLIN`) AND `os.stat(f"/proc/{infra_pid}/ns/net")` still matches `os.fstat(netns_fd)` `(st_dev, st_ino)`.
8. Run `verify_pasta_proc(sandbox_key, addr, excluded_ports, expected_ports, sb_roots=sb_roots)` in the same host process.
9. **Fail closed:** On ANY error or mismatch in steps 1–8, `oc-sandbox` immediately runs `pm pod stop -t 5 "$POD"` (best-effort) and exits non-zero before starting or attaching any sidecar, agent, or managed-mode handoff.

#### `oc-sandbox` Integration Points & Pinned Startup Ordering (PR-D2)

- Uses `"${H[@]}"` consistently (matching `oc-sandbox:509`: `pm() { "${H[@]}" podman "$@"; }`).
- `pm_pod()`: runs `"${H[@]}" env CONTAINERS_CONF_OVERRIDE="$POD_PASTA_CONF" podman "$@"` strictly for the current instance's pod lifecycle calls (`pod create`, `pod start`, `run --pod`, `start` of in-pod containers, `pod restart`). Plain `pm()` stays unchanged for `safe_run`, builds, image inspect, and non-pod commands.
- **Legacy `v1` pod migration & `oc.podcfg` recreate condition (`oc-sandbox:3003-3021`):**
  - `want_podcfg="v2|addr=$INST_ADDR|excl=$EXCL_CSV|$(ports_label)"`
  - Update the recreate condition so `have_podcfg != "$want_podcfg"` triggers `recreate` **even when `PORTS_SET == 0`** (cold legacy launch without `-P`, or excluded-port list change!), while keeping the existing running-agent (`cstate "$AGENT" == running`) and running-relay (`any_relay_running "$POD"`) refusal guards intact.
- **Pinned startup & attach order (all modes, including `-n`, interactive, and managed mode before `oc-openai-session.py` handoff):**
  1. Acquire `$STATE/net/addr.lock` (held across allocation + override write + `pod create` if needed):
     - `allocate_addr` -> `write_pasta_override` -> if pod absent or recreated: `pm_pod pod create --name "$POD" --label oc.sandbox=1 --label "oc.instance=$ILABEL" --label "oc.addr=$INST_ADDR" --label "oc.podcfg=$want_podcfg" --label "oc.ports=$(ports_label)" --add-host "$INST_HOST:127.0.0.1" --network pasta --sysctl net.ipv4.ip_unprivileged_port_start=0 "${podargs[@]}"` -> `commit_addr_bound` (or `abort_addr_reservation` on failure).
     - Release `addr.lock`.
  2. Explicitly start the pod with `pm_pod pod start "$POD"` (so `pasta` ALWAYS launches under `CONTAINERS_CONF_OVERRIDE` BEFORE any container starts!).
  3. Run `ensure_netfilter` + `verify_pasta_proc` (single host-side `podman unshare` helper); on failure, `pm pod stop -t 5 "$POD"` and `exit 1`.
  4. Only AFTER verification passes, start/attach Chromium, Postgres, `dind`, provider relays, agent, or managed-mode handoff (invoking in-pod `run`/`start` via `pm_pod`).
- `-l` output: adds `ADDRESS` (`127.0.1.N` or `-`) and `NAME` (`oc-sandbox.internal` / `<inst>.oc-sandbox.internal` or `-`) columns while preserving `PORTS` (`-P`), `WORKING DIR`, and `SIDECARS`.
- `-d` / `-d -i NAME`: after removing pod(s), calls `release_addr` (verifies pod absence under `addr.lock`, drops `addrs.json` entry, unlinks `$STATE/net/pasta-<pod>.conf`).

---

### B. `tools/oc_dns.py` — Socket-Activated Loopback DNS Responder & Ownership-Verified Split-DNS Routing (PR-D3)

#### 1. Unprivileged Socket Activation (`oc-dns.socket` + `oc-dns.service`) — Verified Listener Ownership Across Restarts

Why a dedicated socket-activated user service instead of `oc-bridge.service`: `oc-bridge.service` is `Type=oneshot` triggered by `oc-bridge.path`. Using systemd user socket activation (`oc-dns.socket` + `oc-dns.service`) keeps the responder unprivileged while reserving `127.0.0.1:15353` continuously across service restarts and idle periods:

- `~/.config/systemd/user/oc-dns.socket` (mode `0644`, via `atomic_host_file`, validated in `validate_host_paths`):
  ```ini
  [Unit]
  Description=Loopback DNS socket for oc-sandbox.internal
  [Socket]
  ListenDatagram=127.0.0.1:15353
  ListenStream=127.0.0.1:15353
  ReusePort=no
  [Install]
  WantedBy=sockets.target
  ```
- `~/.config/systemd/user/oc-dns.service` (mode `0644`):
  ```ini
  [Unit]
  Description=Loopback DNS responder for oc-sandbox.internal
  Requires=oc-dns.socket
  After=oc-dns.socket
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
- `~/.local/bin/oc-dns` (mode `0755`, installed via `atomic_host_file`, outside `~/opencode-sandbox`).
- `tools/oc_dns.py` adopts `SD_LISTEN_FDS` (verifying `SD_LISTEN_PID == os.getpid()`, `SD_LISTEN_FDS == 2`, `getsockname() == ("127.0.0.1", 15353)` for one `SOCK_DGRAM` and one `SOCK_STREAM` fd, `SO_REUSEPORT == 0`) when socket-activated, and supports explicit `127.0.0.1:<port>` bind for standalone unit tests (refusing any non-`127.0.0.1` host or port `< 1024`).
- **Pre-routing listener ownership verification (runs BEFORE installing or activating `oc-sandbox-dns-route.service`):**
  1. Enable and start user `oc-dns.socket` (`systemctl --user enable --now oc-dns.socket`) and require `systemctl --user is-active oc-dns.socket == active`.
  2. Read systemd user manager PID (`systemctl --user show --property=MainPID --value oc-dns.service` / user `systemd` PID) and verify via `/proc/net/udp`, `/proc/net/tcp`, and `/proc/<pid>/fd` socket inode matching that BOTH UDP and TCP listeners on `127.0.0.1:15353` are owned by `os.geteuid()` AND held exclusively by `systemd --user` (`oc-dns.socket`) / our `oc-dns.service` PID (refuse if any other process or foreign UID holds `127.0.0.1:15353`!).
  3. Send a loopback DNS self-check query to `127.0.0.1:15353` (UDP + TCP) confirming our responder answers as expected before configuring host split-DNS routing.
- **Lifecycle across `-d` vs `-d -a`:**
  - Plain `-d` (removes pods and host bridge, leaves privileged system config intact): keeps `oc-dns.socket` active so `127.0.0.1:15353` stays reserved by our unprivileged user systemd while `oc-sandbox-dns-route.service` is installed (returning `NXDOMAIN` for all names because no pods exist — zero unbound-port hijack window!).
  - Global purge `-d -a`: tears down privileged `oc-sandbox-dns-route.service` + `50-oc-sandbox-dns.conf` **FIRST**, verifies removal, and **ONLY THEN** stops/disables/removes `oc-dns.socket`, `oc-dns.service`, and `~/.local/bin/oc-dns`.

#### 2. Per-Link `oc-dns0` Split-DNS Routing with Pre-Install & Teardown Ownership Checks

Why per-link `oc-dns0` (`DefaultRoute=no`) instead of global `/etc/systemd/resolved.conf.d/` `DNS=`: On Fedora Atomic / Bazzite (NetworkManager + `systemd-resolved` stub mode), active physical links typically have `Default Route: yes` without `Domains=~.`. Setting global `DNS=127.0.0.1:15353` in `resolved.conf.d` would attract general internet DNS queries and degrade/break host DNS. A dedicated `oc-dns0` dummy link with `DefaultRoute=no` routes **only** `~oc-sandbox.internal` to `127.0.0.1:15353`.

- **Exact privileged artifacts (pinned absolute binaries, zero transient default-route window):**
  1. `/etc/NetworkManager/conf.d/50-oc-sandbox-dns.conf` (when `/etc/NetworkManager/conf.d` exists):
     ```ini
     # managed-by: oc-sandbox-dns
     [keyfile]
     unmanaged-devices=interface-name:oc-dns0
     ```
  2. `/etc/systemd/system/oc-sandbox-dns-route.service`:
     ```ini
     # managed-by: oc-sandbox-dns
     [Unit]
     Description=Split-DNS routing link for oc-sandbox.internal
     BindsTo=systemd-resolved.service
     PartOf=systemd-resolved.service
     After=systemd-resolved.service

     [Service]
     Type=oneshot
     RemainAfterExit=yes
     ExecStart=/usr/bin/sh -eu -c '
       if /usr/bin/ip link show dev oc-dns0 >/dev/null 2>&1; then
         kind=$(/usr/bin/ip -d link show dev oc-dns0)
         case "$kind" in
           *" dummy "*|*"dummy "*) ;;
           *) echo "refusing non-dummy existing interface oc-dns0" >&2; exit 1 ;;
         esac
         case "$kind" in
           *"alias oc-sandbox-dns"*) ;;
           *) echo "refusing unrecognized interface oc-dns0" >&2; exit 1 ;;
         esac
       else
         /usr/bin/ip link add name oc-dns0 type dummy
         /usr/bin/ip link set dev oc-dns0 alias oc-sandbox-dns
       fi
       /usr/bin/ip link set dev oc-dns0 up
       /usr/bin/resolvectl default-route oc-dns0 no
       /usr/bin/resolvectl dnssec oc-dns0 no
       /usr/bin/resolvectl llmnr oc-dns0 no
       /usr/bin/resolvectl mdns oc-dns0 no
       /usr/bin/resolvectl domain oc-dns0 ~oc-sandbox.internal
       /usr/bin/resolvectl dns oc-dns0 127.0.0.1:15353
     '
     ExecStop=/usr/bin/sh -eu -c '
       if /usr/bin/ip link show dev oc-dns0 >/dev/null 2>&1; then
         kind=$(/usr/bin/ip -d link show dev oc-dns0)
         case "$kind" in
           *" dummy "*"alias oc-sandbox-dns"*|*"alias oc-sandbox-dns"*" dummy "*)
             /usr/bin/ip link del dev oc-dns0 ;;
           *) echo "refusing to delete unrecognized interface oc-dns0" >&2; exit 1 ;;
         esac
       fi
     '

     [Install]
     WantedBy=systemd-resolved.service multi-user.target
     ```
- **Pre-install ownership & ordering checks:**
  - Store durable receipt `$STATE/dns/route-installed.json` (`0600`, atomic temp + `fsync` + `os.replace` + dir `fsync`, inside trusted private `0700` `$STATE/dns/`) recording `{ "version": 1, "unit_path": "...", "unit_sha256": "...", "nm_conf_path": "...|null", "nm_conf_sha256": "...|null", "link_name": "oc-dns0", "link_alias": "oc-sandbox-dns" }`.
  - Before installing or updating:
    1. Verify listener ownership of `127.0.0.1:15353` (UDP + TCP) first.
    2. For each target system path (`oc-sandbox-dns-route.service`, `50-oc-sandbox-dns.conf`): check `lstat` (refuse symlinks or non-regular files!). If a file already exists, require that its SHA-256 matches the recorded receipt in `$STATE/dns/route-installed.json` — **refuse** to overwrite any unrecognized pre-existing file!
    3. If `oc-dns0` already exists on the host, require `dummy` link kind AND `alias oc-sandbox-dns` — **refuse** to modify an unrecognized interface!
    4. Install `50-oc-sandbox-dns.conf` and **reload NetworkManager FIRST** (`systemctl reload NetworkManager` if active) BEFORE creating/starting `oc-sandbox-dns-route.service` (`systemctl daemon-reload && systemctl enable --now oc-sandbox-dns-route.service`).
    5. Verify `resolvectl status oc-dns0` shows `Default Route: no`, `DNS Domain: ~oc-sandbox.internal`, and `DNS Servers: 127.0.0.1:15353` before writing `$STATE/dns/route-installed.json`.
- **Receipt-verified teardown on `-d -a`:**
  1. Load and strictly validate `$STATE/dns/route-installed.json` (if absent, verify neither unit nor `oc-dns0` exists before skipping; refuse if corrupt).
  2. For each recorded system file that exists: verify `lstat` is a regular file (never a symlink) AND its SHA-256 matches the receipt; on mismatch, **refuse** to delete the modified file, retain the receipt, and report incomplete cleanup!
  3. If `oc-dns0` exists, verify `dummy` + `alias oc-sandbox-dns` before `systemctl disable --now oc-sandbox-dns-route.service`.
  4. Run privileged removal (`pkexec` / `sudo`), `systemctl daemon-reload`, reload NetworkManager if active.
  5. Independently verify `oc-sandbox-dns-route.service`, `50-oc-sandbox-dns.conf`, and `oc-dns0` are ALL absent BEFORE clearing `$STATE/dns/route-installed.json` and stopping/removing user `oc-dns.socket` + `oc-dns.service` + `~/.local/bin/oc-dns`. Retain receipt and fail with incomplete-cleanup diagnostic on any error or mismatch (matching SELinux teardown safety).
- **SELinux verification note:** PR-D3 live acceptance will verify `systemd_resolved_t` can query `127.0.0.1:15353` (UDP/TCP) under SELinux enforcing; if Fedora policy blocks `unreserved_port_t` for `systemd_resolved_t`, PR-D3 will include the minimal audited CIL allow rule verified under enforcing SELinux.

#### 3. Strict RFC 1035 / EDNS0 / TCP Framing & Fail-Closed Inventory (`tools/oc_dns.py`)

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
MAX_TCP_REQUESTS_PER_CONN = 4

build_header_error(txid: int, req_flags: int, rcode: int) -> bytes:
  # 12-byte zero-question reply (qdcount=0, ancount=0, nscount=0, arcount=0): zero amplification
  # QR=1, OPCODE copied, AA=0, TC=0, RD copied, RA=0, Z/AD/CD=0, RCODE=rcode
  resp_flags = 0x8000 | (req_flags & 0x7900) | (rcode & 0x000F)
  return struct.pack("!HHHHHH", txid, resp_flags, 0, 0, 0, 0)

parse_query(packet: bytes) -> DnsQuery | IgnorePacket | bytes:
  if len(packet) < 12 or len(packet) > MAX_DNS_PACKET:
    return IgnorePacket()
  txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", packet[:12])
  if (flags >> 15) & 1 != 0:
    return IgnorePacket()                         # QR=1 response: drop silently
  if ((flags >> 11) & 0xF) != 0:
    return build_header_error(txid, flags, 4)     # NOTIMP (12-byte, qdcount=0)
  if qdcount != 1 or ancount != 0 or nscount != 0 or arcount > 1:
    return build_header_error(txid, flags, 1)     # FORMERR (12-byte, qdcount=0)
  # Strict label-by-label QNAME decode: refuse compression pointers (>= 0xC0), labels > 63,
  # total wire name > 255, or truncation -> FORMERR
  qname, offset = decode_qname_strict(packet, 12)
  if offset + 4 > len(packet):
    return build_header_error(txid, flags, 1)     # FORMERR
  qtype, qclass = struct.unpack("!HH", packet[offset : offset + 4])
  end_q = offset + 4
  if arcount == 0:
    if end_q != len(packet):
      return build_header_error(txid, flags, 1)   # trailing garbage -> FORMERR
  else:
    # Strict single-OPT RR check: NAME == 0x00, TYPE == 41, exact RDLENGTH ending at len(packet)
    if not validate_single_opt_rr(packet, end_q):
      return build_header_error(txid, flags, 1)   # FORMERR
  if qclass != 1:                                 # IN only
    return build_reply(txid, flags, packet[12:end_q], rcode=5, authoritative=False)  # REFUSED
  return DnsQuery(txid=txid, flags=flags, qname=qname, qtype=qtype, raw_question=packet[12:end_q])

handle_tcp_client(conn):
  conn.settimeout(TCP_CLIENT_TIMEOUT)
  for _ in range(MAX_TCP_REQUESTS_PER_CONN):
    hdr = recv_exact(conn, 2)                     # EOF -> close cleanly
    frame_len = struct.unpack("!H", hdr)[0]
    if not (12 <= frame_len <= MAX_DNS_PACKET):
      return                                      # close immediately on oversized/undersized frame
    payload = recv_exact(conn, frame_len)
    reply = handle_packet(payload)
    if reply:
      conn.sendall(struct.pack("!H", len(reply)) + reply)

resolve_query(query: DnsQuery, inventory: PodInventory) -> bytes:
  # Always clears RA, TC, AD, CD; copies RD only.
  norm = query.qname.lower().rstrip(".")
  if norm != DNS_SUFFIX and not norm.endswith("." + DNS_SUFFIX):
    return build_reply(query, rcode=5, authoritative=False)  # REFUSED, RA=0
  if norm == DNS_SUFFIX:
    inst = "default"
  else:
    sub = norm[: -(len(DNS_SUFFIX) + 1)]
    # Exact oc-sandbox valid_instance() parity: "default.oc-sandbox.internal", reserved names,
    # relay names, >24 chars, and multi-label subdomains all return NXDOMAIN.
    if "." in sub or not is_valid_named_instance(sub):
      return build_reply(query, rcode=3, authoritative=True, include_soa=True)  # NXDOMAIN
    inst = sub
  try:
    addr = inventory.lookup(inst)
  except InventoryError:
    return build_reply(query, rcode=2, authoritative=False)  # SERVFAIL (never stale/ambiguous data)
  if addr is None:
    return build_reply(query, rcode=3, authoritative=True, include_soa=True)  # NXDOMAIN (SOA TTL 1s)
  if query.qtype == 1:                            # A
    return build_reply(query, rcode=0, authoritative=True, ipv4=addr, ttl=1)
  # Existing running instance, non-A query (AAAA, HTTPS, SVCB, etc.): NOERROR NODATA + SOA
  return build_reply(query, rcode=0, authoritative=True, include_soa=True)
```

**Fail-Closed Live Pod Inventory (`PodInventory`):**
- Queries Podman via fixed argv `["/usr/bin/podman", "pod", "ls", "--filter", "label=oc.sandbox=1", "--format", "json"]` with scrubbed env, `stdin=DEVNULL`, `timeout=5.0`, bounded stdout (`<= 1 MiB`), and duplicate-key JSON rejection.
- Inspects Running pods only (`Status.lower() == "running"` and `Labels["oc.sandbox"] == "1"`):
  - Requires canonical pod/instance match (`validate_pod_and_instance(pod_name, inst)` — `oc` <-> `default`, `oc-<inst>` <-> `<inst>`). Any Running `oc.sandbox=1` pod with a mismatched/invalid `oc.instance` or invalid `oc.addr` raises `InventoryError` (`SERVFAIL`).
  - **Refuses ambiguous inventory fail-closed:** If two Running pods claim the same `oc.instance` OR the same `oc.addr`, raises `InventoryError` (`SERVFAIL`) rather than letting last-writer-wins resolve an ambiguous name!
- Short `1.0s` cache TTL; on cache miss for a valid in-zone name, triggers at most one Podman refresh per `0.2s` (`MIN_REFRESH_INTERVAL`). Never reads any file inside `~/opencode-sandbox`.

---

## Trust Boundaries, Failure & Recovery Paths

- **Host-trusted vs sandbox-hostile:** `$STATE/net/addrs.json`, `$STATE/net/addr.lock`, `$STATE/net/pasta-<pod>.conf`, `$STATE/dns/route-installed.json`, `~/.local/bin/oc-dns`, and systemd units are validated outside lexical and resolved `~/opencode-sandbox` paths (reusing `tools/host_tools.py` `trusted_walk` / `validate_private_dir` and `oc-sandbox`'s `validate_host_paths`). Corrupt state files are refused and preserved byte-for-byte.
- **No fail-open forwarding (three independent walls):**
  1. `pasta` layer (`CONTAINERS_CONF_OVERRIDE` scoped via `pm_pod`) excludes `{5432, 9222, 8401..8416}` (+ optional configured host-service ports) and disables UDP (`-u none -U none`).
  2. `nft` layer (`table ip oc_d1`) redirects only `ip daddr 127.0.1.N` non-excluded TCP ports, rejects excluded ports on `127.0.1.N`, and rejects all sibling `127.0.1.0/24` (`!= 127.0.1.N`) traffic. Applied and verified in one host `podman unshare` process pinned by `pidfd` + `netns_fd`.
  3. Sidecars (Chromium DevTools `9222`, Postgres `5432`, provider relays `8401..8416`) bind `127.0.0.1` only.
  - Both layers are verified on EVERY start and attach; any mismatch stops the pod and refuses to continue.
- **Single-user workstation loopback trust boundary:** As noted in `prd_d1.md`, every forwarded port on `127.0.1.N` is reachable by any local user on the host (and apps see `127.0.0.1`). Similarly, unprivileged socket-activated `127.0.0.1:15353` assumes a single-user workstation trust model; `oc-dns.socket` holds `127.0.0.1:15353` continuously while `oc-sandbox-dns-route.service` is active and `-d -a` removes the route BEFORE releasing the socket, avoiding any unbound-port hijack window on the user's session.
- **No host DNS breakage or amplification:** Dedicated `oc-dns0` link sets `DefaultRoute=no`, `DNSSEC=no`, `LLMNR=no`, `MulticastDNS=no`, and `Domains=~oc-sandbox.internal` BEFORE `DNS=127.0.0.1:15353`, after reloading NetworkManager for unmanaged-device exclusion. `oc-dns` ignores `QR=1`, returns 12-byte zero-question `FORMERR`/`NOTIMP`, rejects out-of-zone queries (`REFUSED`, `RA=0`), caps packet size at `512` bytes, and bounds TCP workers & requests per connection.
- **Receipt-verified privileged setup & teardown:** Neither install nor `-d -a` overwrites or deletes symlinks, unrecognized system files, or an interface `oc-dns0` that is not `dummy` with `alias oc-sandbox-dns`; teardown retains `$STATE/dns/route-installed.json` and reports incomplete cleanup on any failure.
- **Documented limits (`prd_d1.md`):** ports `>= 32768` are not auto-forwarded (use `-P`), `[::1]`-only listeners are not auto-forwarded, and `pasta` takes `~0.4–1.0s` to bind a newly opened pod listener.

---

## Test & Verification Plan

1. **PR-D1 (Registration PR):** Placeholder suites `tests/test_oc_net.py` and `tests/test_oc_dns.py` registered in `tools/ci/core_coverage.py` (`PACKAGES['tools']`), `tools/ci/run.py`, and `tests/test_ci.py`; verified green on PR and post-merge `main` SonarCloud.
2. **PR-D2 (Offline + Stubbed + Real-Host Acceptance):**
   - `tests/test_oc_net.py` (**100.0% statement & branch coverage** in pinned Python 3.12):
     - Exact `valid_instance()` parity (`<= 24` chars, `"default"`, `RESERVED_NAMES`, `relay`/`relay-1` rejected) and canonical pod/instance bijection.
     - Allocation across `127.0.1.2..254`, durable `"reserved"` -> `"bound"` lifecycle under `addr.lock`, live-owner `(owner_pid, owner_starttime)` reservation preservation during concurrent starts, stopped-pod preservation, stale-pod and dead-reserver reclamation, live collision refusal, exhaustion refusal, corrupt `addrs.json` refusal preserving bytes, sandbox-path traversal refusal.
     - Mandatory exclusions `{5432, 9222, 8401..8416}` + coalesced range syntax `~5432,~8401-8416,~9222,auto`, invalid port refusal.
     - `pasta` override atomic `0600` write, strict `/proc` `verify_pasta_proc` (exact `set(t_specs)` with explicit `-P` mappings, `-u none`, `-U none`, `--no-map-gw`, `--host-lo-to-ns-lo`, `/proc/<pid>/exe` trust check, missing/duplicate/foreign-UID refusal).
     - Single-process `pidfd`+`netns_fd` `ensure_netfilter` (failing closed on `nft -f -` rc != 0, `nft -s list ruleset` rc != 0, empty stdout, throwaway netns mismatch, `pidfd` exit, or netns inode drift).
     - `release_addr` refusing to release while pod still exists, cleaning `addrs.json` + `pasta-<pod>.conf` once pod is gone.
   - `tests/security.sh` (stubbed): verifies `pm_pod` scopes `CONTAINERS_CONF_OVERRIDE` strictly to agent-pod calls (not `safe_run`/builds), pinned startup order (`pod start` -> `ensure_netfilter` + `verify_pasta` -> sidecars -> agent/managed handoff), fail-closed `pod stop` on mismatch, **cold legacy `v1` pod migration without `-P`** (recreated when stopped; refused when agent or relay is running), `-l` output formatting, and `-d` cleanup.
   - `tests/parallel.sh` (real host via `python3 tests/parallel-isolated.py --run`): two concurrent pods with `127.0.0.1`-bound apps on the same internal port — each answers ONLY on its own `127.0.1.N` address; `9222`, `5432`, `8401`, and `8416` refused on `127.0.1.N` (with positive control) while reachable in-pod on `127.0.0.1`; nothing answers on host LAN IP or `127.0.0.1`; sibling `127.0.1.M` connection inside pod A is rejected (no self-redirect); `pod stop` + `start` re-applies and verifies `nft` + `pasta` while keeping the pod's `127.0.1.N`; deliberate ruleset mismatch is detected and refused; `127.0.0.1`-only Postgres/Chromium listener invariant checked; `-l` shows address and hostname.
3. **PR-D3 (DNS Responder + Host Split-DNS Acceptance):**
   - `tests/test_oc_dns.py` (**100.0% statement & branch coverage**):
     - Strict RFC 1035 parser: malformed/truncated packets, `ancount`/`nscount != 0`, `arcount > 1`, trailing bytes, query compression pointers -> 12-byte zero-question `FORMERR`; `QR=1` silent drop; `OPCODE != 0` -> 12-byte `NOTIMP`; `QCLASS != IN` -> `REFUSED`; strict single-OPT validation (`NAME=0`, `TYPE=41`, exact `RDLENGTH`, zero trailing bytes, no OPT echo).
     - Exact `valid_instance()` zone matching (`oc-sandbox.internal` -> default; valid `<inst>.oc-sandbox.internal` case-insensitive; `default.oc-sandbox.internal`, reserved names, `relay-1`, >24 chars, multi-label subdomains -> `NXDOMAIN`; out-of-zone -> `REFUSED` with `RA=0`).
     - `A` answer `TTL=1`, `AAAA`/`HTTPS` `NOERROR` NODATA + SOA for running instance, `NXDOMAIN` for stopped/absent instance.
     - Fail-closed `PodInventory`: mismatched canonical `(pod_name, oc.instance)`, duplicate `oc.instance`, duplicate `oc.addr`, invalid `oc.addr`, or Podman error/timeout -> `SERVFAIL`.
     - Cache TTL + `MIN_REFRESH_INTERVAL` rate limiting; `SD_LISTEN_FDS` adoption & validation; non-loopback bind refusal; UDP + TCP framing (`12..512`, `MAX_TCP_REQUESTS_PER_CONN`, bounded concurrency).
   - `tests/security.sh` (stubbed): socket-activation unit install outside sandbox, listener-ownership pre-check refusing foreign holder of `127.0.0.1:15353`, pre-install refusal on unrecognized `oc-dns0` or modified system files, NetworkManager reload ordering, `-d` keeping `oc-dns.socket` reserved while route exists, and `-d -a` receipt-verified teardown removing route BEFORE releasing `oc-dns.socket` and retaining receipt on mismatch/failure.
   - `tests/parallel.sh` (real host): two pods on the same internal port reached by `http://<inst>.oc-sandbox.internal:<port>` from BOTH host and each pod's Chromium; `default.oc-sandbox.internal` returns `NXDOMAIN`; name disappears (`NXDOMAIN`) after `-d` and after `podman pod kill`.
4. **Merge Gates for every implementation PR:** `bash -n`, `shellcheck 0.9.0` (`tools/ci/toolchain.py`), `git diff --check`, 100.0% stmt+branch coverage (`tools/ci/core_coverage.py`), real-Podman `tests/security.sh`, real-host `tests/parallel-isolated.py --run`, hosted CI + CodeQL + SonarCloud `OK` (`0` violations, CogC `<= 15`), and reciprocal Security + General CLEAR from both independent reviewers.
