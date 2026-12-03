# PRD D Gate 1 Implementation Walkthrough — Per-Instance Loopback Address, Forwarding & Host DNS

Parent PRD: [prd_d.md](../../prd_d.md) · Children: [prd_d1.md](../../prd_d1.md), [prd_d2.md](../../prd_d2.md)

## Goal & Scope

Give every running `oc-sandbox` instance its own loopback IPv4 address (`127.0.1.N`, `N` in `2..254`) and DNS name (`oc-sandbox.internal` for the default instance, `<instance>.oc-sandbox.internal` for named instances) so the host and in-pod Chromium reach any app listening inside the pod (including `127.0.0.1`-bound dev servers) using the exact same URL, without `-P` mappings, without LAN exposure, and without exposing sensitive sidecar ports (`9222` DevTools, `5432` Postgres, and pod-local provider relays `8401..8416`). Names disappear automatically when a pod stops or is killed.

### Clean PR Sequence (Zero Sonar Coverage Exclusions)

1. **PR-D0 (this PR, docs-only Gate 1 walkthrough):** `docs/prds/spikes/d/GATE1_WALKTHROUGH.md`, link from `docs/prds/prd_d.md`, and host-port conflict decision in `docs/prds/prd_d1.md`.
2. **PR-D1 (K1-A coverage pre-registration):** Register minimal passing placeholder suites `tests/test_oc_net.py` and `tests/test_oc_dns.py` in `tools/ci/core_coverage.py` (`PACKAGES['tools']`), `tools/ci/run.py`, and `tests/test_ci.py` (same K1-A pattern as PRD F `PR-F0`; wait for post-merge `main` SonarCloud push to complete green before opening PR-D2).
3. **PR-D2 (Per-instance loopback address, dual-layer pasta + nftables forwarding, `--add-host`, `-l` output, and `tests/parallel.sh` proof — PRD D1 + in-pod D2):**
   - `tools/oc_net.py`: pure-Python stdlib allocator with durable lock/reservation lifecycle, unified excluded-port builder (`{5432, 9222, 8401..8416}` mandatory + configurable host-service defaults `{1716, 3389, 5355}`), `CONTAINERS_CONF_OVERRIDE` writer, host-userns strict `/proc` `pasta` verifier, and single-process `podman unshare` `pidfd`+`netns_fd` `nft` apply+readback verifier (100.0% statement & branch coverage, CogC `<= 15`, 0 pragmas).
   - `oc-sandbox`: modular helpers (`pm_pod`, host-invoked locked `allocate_addr` -> `write_pasta_override` -> `pod create`, infra-only start `pm_pod start "$INFRA_ID"` -> `ensure_netfilter` + `verify_pasta` -> sidecar guards/starts -> agent/managed handoff, `-x` attach verification, `--add-host`, `oc.addr` / `oc.podcfg` `v2` migration even without `-P`, `-l` `ADDRESS`/`NAME` columns, `-d` cleanup).
   - `tests/test_oc_net.py`, `tests/security.sh` (stubbed adversarial + cold legacy `v1` migration + infra-only start + `-x` attach tests), `tests/parallel.sh` (real-host multi-pod acceptance), `tools/ci/run.py`, `tests/test_ci.py`, `README.md` / `docs/operations.md`, `docs/prds/prd_d*.md`.
4. **PR-D3 (Host DNS responder & `systemd-resolved` split-DNS routing — PRD D2):**
   - `tools/oc_dns.py`: pure-Python stdlib RFC 1035 loopback-only UDP+TCP responder (`127.0.0.1:15353`), installed to `~/.local/bin/oc-dns` and socket-activated via `oc-dns.socket` + `oc-dns.service` (100.0% statement & branch coverage, CogC `<= 15`, 0 pragmas).
   - Dedicated per-link split-DNS routing via dummy link `oc-dns0` (`DefaultRoute=no`, `DNS=127.0.0.1:15353`, `Domains=~oc-sandbox.internal`), managed by `/usr/local/bin/oc-sandbox-dns-route` under `oc-sandbox-dns-route.service` (`BindsTo=systemd-resolved.service user@<UID>.service`, continuous listener-ownership monitoring, exact JSON `ip -j -d` checks), installed with a two-phase write-ahead pending receipt + staged verified rollback/recovery, and removed on `-d -a` with receipt-verified ownership checks.
   - `tests/test_oc_dns.py`, `tests/security.sh`, `tests/parallel.sh` (host DNS lookup + in-pod Chromium + sibling non-self-redirect + `-d` and killed-pod disappearance + user-manager loss/restart + staged install failure recovery), `tools/ci/run.py`, `tests/test_ci.py`, docs.
5. **Out of scope for PR-D2/PR-D3 (separate Gate 1 follow-up / paired with PRD E):** The narrow `CAP_NET_BIND_SERVICE` host forwarder for portless ports `80`/`443` on `127.0.1.0/24` (`prd_d1.md`).

### Seam Coordination & Recorded Decisions

- **PRD L1a Slice 1A/1B & Slice 2:** `CONTAINERS_CONF_OVERRIDE` is scoped strictly to agent-pod `podman` invocations (`pm_pod`) and never exported globally to `safe_run`, image builds, or L1a relay containers. `oc.addr`, `--add-host`, and the unified excluded-port list stay in clean modular helpers so future L1a Slice 2 (`--network=none` + trusted loopback splicer) can swap the forwarding transport without changing DNS, pod labels, or cross-instance isolation.
- **Concurrent `oc-sandbox` PRs:** Before editing `oc-sandbox` in PR-D2, verify current `origin/main` status (e.g. `managed-hardening`) and keep PRD D helpers cleanly separated.
- **Recorded decision (`prd_d1.md`, host-service wildcard port conflicts — Option A):** `MANDATORY_EXCLUDED_PORTS = frozenset({5432, 9222, *range(8401, 8417)})` are always excluded and cannot be overridden. `DEFAULT_HOST_SERVICE_EXCLUDED_PORTS = frozenset({1716, 3389, 5355})` are excluded by default to avoid wildcard-bound desktop daemon conflicts (KDE Connect, RDP, LLMNR) and may be overridden or cleared via trusted host config/env (`OC_HOST_EXCLUDED_PORTS`), which is unioned with `MANDATORY_EXCLUDED_PORTS` so mandatory ports can never be dropped.

---

## Core Design & Pseudocode

### A. `tools/oc_net.py` — Address Allocation, Exclusions, `pasta` Override & Dual-Layer Verification

Reuses `tools/host_tools.py` path-trust primitives (`sandbox_roots`, `validate_private_dir`, `persistent_flock`, `read_dir_bounded_regular`, `has_control_chars`, `unique_json_object`, `trusted_walk`) so host-trusted network state (`$STATE/net/`) never resolves through lexical or resolved `~/opencode-sandbox` paths.

All `tools/oc_net.py` CLI invocations from `oc-sandbox` (`allocate-addr`, `commit-addr`, `abort-addr`, `release-addr`, `write-pasta`, `verify-pasta`, `ensure-netfilter`) execute on the host via `"${H[@]}"` so `/proc/<pid>/stat`, `/proc/<pid>/exe`, `/run/user/<host_uid>/netns/`, and `podman` always share the host PID and mount namespaces (never mixing distrobox and host PID namespaces).

#### Naming & Canonical Pod Bijection (Exact Parity with `oc-sandbox:57, 461-469`)

```text
ADDR_PREFIX = "127.0.1."
ADDR_MIN_HOST = 2       # never .0 (network), .1 (Debian hostname), .255 (broadcast)
ADDR_MAX_HOST = 254
# Aligned with oc-sandbox SENSITIVE_PORTS (9222, 8401..8416) + Postgres (5432) and
# oc_providers/contracts.py RELAY_PORT_MIN..RELAY_PORT_MAX (8401..8416).
MANDATORY_EXCLUDED_PORTS = frozenset({5432, 9222, *range(8401, 8417)})
# Option A default host-service wildcard exclusions (configurable via trusted host config/env).
DEFAULT_HOST_SERVICE_EXCLUDED_PORTS = frozenset({1716, 3389, 5355})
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

build_excluded_ports(extra_ports: Sequence[int] = DEFAULT_HOST_SERVICE_EXCLUDED_PORTS) -> tuple[int, ...]:
  ports = set(MANDATORY_EXCLUDED_PORTS)
  for p in extra_ports:
    require type(p) is int and 1 <= p <= 65535
    ports.add(p)
  return tuple(sorted(ports))
```

#### Durable Address Reservation Lifecycle & Cross-Launch Locking

To eliminate concurrent-launch TOCTOU races and protect both in-flight launches and stopped-but-restartable pods:
- `oc-sandbox` acquires a persistent exclusive `flock` on `$STATE/net/addr.lock` (`0600`, `O_NOFOLLOW`, never unlinked; held by a dedicated host-side long-lived lock fd helper matching `oc-setup-lock.py`, invoked via `"${H[@]}"`) **across the entire sequence `allocate_addr` -> `write_pasta_override` -> `pm_pod pod create` -> `commit_addr_bound`**.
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
  1. Validate every existing pod's `oc.sandbox=1`, canonical `(pod_name, oc.instance)`, and `oc.addr` (when present; legacy `v1` pods without `oc.addr` are permitted during migration while any `v2|` pod missing `oc.addr` fails closed). Fail closed (`NetConflictError`) if two existing pods claim the same `oc.addr` or if any existing pod has an out-of-range `oc.addr`.
  2. **Preserve all existing pods (Running AND Stopped):** Every existing pod with a valid `oc.addr` keeps its address (`state: "bound"`).
  3. **Preserve live in-flight reservations:** Any `"reserved"` entry whose pod does not exist yet is preserved while its `(owner_pid, owner_starttime)` process is still alive in the host PID namespace (verified by reading `/proc/<owner_pid>/stat` starttime and `/proc/<owner_pid>/status` UID == `euid`). Reclaim a `"reserved"` entry ONLY after verifying that BOTH the pod does not exist AND the reserving process `(owner_pid, owner_starttime)` is gone.
  4. **Reclaim orphaned `"bound"` entries only when owner pod is verified gone:** A `"bound"` entry is reclaimed ONLY when the successful `podman pod ls` inventory confirms that pod no longer exists (and no live `"reserved"` owner holds it).
  5. **Conflict-safe reuse or allocation for `pod_name`:**
     - If `pod_name` already has a preserved `"bound"` entry (for an existing pod), reuse it.
     - If `pod_name` already has a preserved `"reserved"` entry owned by a **different** still-live `(owner_pid, owner_starttime)` process, **fail closed (`NetConflictError`)** rather than overwriting the other live launch's reservation. (Only reuse/refresh if `(owner_pid, owner_starttime)` matches the caller's own host-PID identity.)
     - Otherwise allocate the lowest free `127.0.1.N` in `2..254` with `state: "reserved"` (or raise `NetCapacityError` if all 253 slots are occupied) and persist `addrs.json` atomically before returning.
  6. After `pm_pod pod create` succeeds (still holding `addr.lock`), `commit_addr_bound` promotes the entry from `"reserved"` -> `"bound"` and persists `addrs.json` atomically before releasing `addr.lock`. If `pod create` fails, `oc-sandbox` calls `abort_addr_reservation` under the lock (reclaiming `"reserved"` only if the pod is absent and `(owner_pid, owner_starttime)` matches).
  7. On `-d` / `-d -i`: after removing the pod, `release_addr` acquires `addr.lock`, verifies via `podman pod ls` that `pod_name` no longer exists (refusing to release an address whose pod still exists!), removes `pod_name` from `addrs.json`, and unlinks `pasta-<pod_name>.conf` inside `net_dir` via `dir_fd` (`O_NOFOLLOW` regular-file check).

#### Pasta Override & Strict Host-Userns `/proc` Verification

```text
coalesce_port_ranges(ports: tuple[int, ...]) -> list[str]:
  # (1716, 3389, 5355, 5432, 8401..8416, 9222) -> ["1716", "3389", "5355", "5432", "8401-8416", "9222"]
  # Empirically verified on host pasta 0^20261002 and host nft.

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

parse_pasta_forwarding_flags(argv: Sequence[str]) -> PastaFlags:
  # Parses ALL short (-x VAL, -xVAL), long (--flag VAL, --flag=VAL) forms for:
  #   -t / --tcp-ports, -T / --tcp-ns, -u / --udp-ports, -U / --udp-ns, --netns
  # Also checks presence of --host-lo-to-ns-lo and --no-map-gw.
  # Fails closed (NetVerifyError) on:
  #   - missing value at end of argv for any value-taking forwarding/netns flag
  #   - "--" option terminator or unexpected clustered short option containing t/T/u/U (e.g. -qTauto)
  #   - duplicate --netns flags

verify_pasta_proc(
  sandbox_key: str,
  addr: str,
  excluded_ports: tuple[int, ...],
  expected_ports: Sequence[tuple[int, int]] = (),  # explicit validated -P (host_port, pod_port) pairs
  *,
  proc_root: Path = Path("/proc"),
  sb_roots: Sequence[Path] = (),
  euid: int | None = None,
) -> tuple[int, int]:
  # ALWAYS runs in the HOST user namespace (never inside podman unshare, where root maps to 65534)!
  uid = os.geteuid() if euid is None else euid
  # Validate sandbox_key via host-userns trusted_walk under /run/user/<uid>/netns/<single-name>
  # (every ancestor owned by 0 or uid, non-group/world writable, no symlinks).
  require_trusted_netns_path(sandbox_key, uid, sb_roots)
  want_spec = pasta_spec(addr, excluded_ports)
  want_t_set = {want_spec, *(f"127.0.0.1/{hp}-{hp}:{cp}-{cp}" for hp, cp in expected_ports)}
  matches: list[tuple[int, int, PastaFlags]] = []
  for pid_entry in list_numeric_proc_pids(proc_root):
    if read_proc_euid(proc_root / pid_entry / "status") != uid:
      continue
    argv = read_proc_cmdline_argv(proc_root / pid_entry / "cmdline")  # NUL-separated argv
    if not argv or Path(argv[0]).name != "pasta":
      continue
    flags = parse_pasta_forwarding_flags(argv)
    if flags.netns != [sandbox_key]:
      continue
    # Host-userns check: /proc/<pid>/exe must resolve to a root-owned non-writable binary
    # (/usr/bin/pasta or /usr/sbin/pasta), outside sandbox roots.
    verify_trusted_pasta_exe(proc_root / pid_entry / "exe", sb_roots)
    starttime = read_proc_starttime(proc_root / pid_entry / "stat")
    matches.append((int(pid_entry), starttime, flags))
  if len(matches) != 1:
    raise NetVerifyError(f"expected exactly 1 pasta process for {sandbox_key}, found {len(matches)}")
  pasta_pid, pasta_start, flags = matches[0]
  if not (flags.host_lo_to_ns_lo and flags.no_map_gw):
    raise NetVerifyError("pasta missing --host-lo-to-ns-lo or --no-map-gw")
  if flags.tcp_ns != ["none"]:
    raise NetVerifyError(f"pasta must disable pod-to-host TCP forwarding (-T none): got {flags.tcp_ns!r}")
  if flags.udp_ports != ["none"] or flags.udp_ns != ["none"]:
    raise NetVerifyError(f"pasta must disable UDP forwarding (-u none -U none): got {flags.udp_ports!r}/{flags.udp_ns!r}")
  if set(flags.tcp_ports) != want_t_set or len(flags.tcp_ports) != len(want_t_set):
    raise NetVerifyError(f"pasta -t specs mismatch: got {flags.tcp_ports!r}, expected {sorted(want_t_set)!r}")
  return (pasta_pid, pasta_start)
```

#### Atomic `nft` Ruleset & Split Host-Userns + Single-Process `podman unshare` Verification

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
- Excluded ports (`5432`, `8401..8416`, `9222`, and configured host-service exclusions) on `127.0.1.N` do NOT match `nat_out` and hit `filter_out` -> `reject with tcp reset` (independent second wall even if `pasta` exclusions were missing).
- Any in-pod connection to **another** instance's address `127.0.1.M` (`M != N`) does NOT match `nat_out` and hits `filter_out` -> `reject` (TCP and UDP), eliminating the silent self-redirect identified in `prd_d1.md` row 25.
- In-pod traffic to `127.0.0.1` (including Chromium DevTools `9222`, Postgres `5432`, and pod-local provider relays `8401..8416` for in-pod clients) matches neither rule and works normally.

**Why host-userns checks MUST stay outside `podman unshare`:** Inside `podman unshare`, `os.geteuid()` is `0` (mapped to `<host_uid>`) while host UID `0` is unmapped (`65534` `overflowuid`), so `/run/user/<euid>/netns` would check `/run/user/0/netns` and `/usr/bin/pasta` would report `st_uid == 65534` (indistinguishable from any unmapped foreign user). Therefore `verify_and_apply_pod_net` runs in the **host user namespace** (`"${H[@]}" /usr/bin/python3 -I "$TOOLS_DIR/oc_net.py" ensure-netfilter ...`) and delegates **only** the pinned `nft` apply + readback to a single `podman unshare` child:

1. **Phase 1 — Host user namespace (before `podman unshare`):**
   - Validate `sandbox_key` via host-userns `trusted_walk` under `/run/user/<host_euid>/netns/<single-name>` (ancestors owned by `0` or `host_euid`, non-group/world writable, no symlinks).
   - Verify `/proc/<infra_pid>/status` has `euid == host_euid`; record `infra_starttime = read_proc_starttime(infra_pid)` and `expected_netns_id = (st.st_dev, st.st_ino)` from `os.stat(sandbox_key)` matching `os.stat(f"/proc/{infra_pid}/ns/net")`.
   - Run `pasta_id = verify_pasta_proc(sandbox_key, addr, excluded_ports, expected_ports, sb_roots=sb_roots, euid=host_euid)` (full root-owned `/usr/bin/pasta` verification and strict `-t`/`-T`/`-u`/`-U`/`--no-map-gw`/`--host-lo-to-ns-lo` check).
2. **Phase 2 — Single `podman unshare` child (`["/usr/bin/podman", "unshare", "/usr/bin/python3", "-I", ..., "--unshare-apply", ...]`):**
   - Verify `os.geteuid() == 0` and parse `/proc/self/uid_map` first line `0 <mapped_host_uid> 1` to derive `host_uid` (refusing if `mapped_host_uid != expected_host_uid`).
   - Walk `/run/user/<host_uid>` -> `netns` -> `<leaf>` with `O_NOFOLLOW` directory fds, verifying `/run/user/<host_uid>` and `netns` are owned by inner UID `0` (which maps strictly to our `host_uid`, never `65534`!) and mode `0o700`.
   - Pin BOTH `pidfd = os.pidfd_open(infra_pid, 0)` (verifying `/proc/<infra_pid>/status` inner `euid == 0` and `starttime == expected_infra_starttime`) AND `netns_fd = os.open(leaf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC, dir_fd=netns_dir_fd)` (verifying `fstat(netns_fd)` `(st_dev, st_ino)` matches `expected_netns_id` AND `os.stat(f"/proc/{infra_pid}/ns/net")`).
   - Apply `rules = render_nft_rules(addr, excluded_ports)` atomically to the **pinned `netns_fd`** via:
     `subprocess.run(["/usr/bin/nsenter", f"--net=/proc/self/fd/{netns_fd}", "/usr/bin/nft", "-f", "-"], input=rules.encode("ascii"), pass_fds=(netns_fd,), capture_output=True, timeout=15)`
     **Require `returncode == 0`!**
   - Read back the ruleset from the **exact same pinned `netns_fd`** via:
     `subprocess.run(["/usr/bin/nsenter", f"--net=/proc/self/fd/{netns_fd}", "/usr/bin/nft", "-s", "list", "ruleset"], pass_fds=(netns_fd,), capture_output=True, timeout=15)`
     **Require `returncode == 0` and non-empty `stdout`!** (Separate `stdout`/`stderr` pipes — never merge `2>&1` or compare output of a failed command.)
   - Generate canonical expected output in a throwaway netns (`["/usr/bin/unshare", "-n", "/usr/bin/sh", "-eu", "-c", 'printf "%s\n" "$1" | /usr/bin/nft -f - && /usr/bin/nft -s list ruleset', "_", rules]`), **requiring `returncode == 0` and non-empty `stdout`**, and require exact byte equality `got.stdout == want.stdout`.
   - Re-verify `pidfd` is still alive (`select.poll` does not report `POLLIN`) AND `os.stat(f"/proc/{infra_pid}/ns/net")` still matches `expected_netns_id`.
3. **Phase 3 — Host user namespace post-check:**
   - Re-verify `verify_pasta_proc(...) == pasta_id` AND `read_proc_starttime(infra_pid) == infra_starttime` AND `os.stat(f"/proc/{infra_pid}/ns/net")` still matches `expected_netns_id` (confirming neither `pasta` nor `infra` restarted/swapped across Phase 2).
4. **Fail closed:** On ANY error or mismatch in Phases 1–3, `oc-sandbox` immediately runs `pm pod stop -t 5 "$POD"` (best-effort) and exits non-zero before starting or attaching any sidecar, agent, or managed-mode handoff.

#### `oc-sandbox` Integration Points & Infra-Only Startup Ordering (PR-D2)

- Uses `"${H[@]}"` consistently (matching `oc-sandbox:509`: `pm() { "${H[@]}" podman "$@"; }`).
- `pm_pod()`: runs `"${H[@]}" env CONTAINERS_CONF_OVERRIDE="$POD_PASTA_CONF" podman "$@"` strictly for the current instance's pod lifecycle calls (`pod create`, `start "$INFRA_ID"`, `run --pod`, `start` of in-pod containers, final interactive `exec` at `oc-sandbox:3271`, `pod restart`). Plain `pm()` stays unchanged for `safe_run`, builds, image inspect, and non-pod commands.
- **Legacy `v1` pod migration & `oc.podcfg` recreate condition (`oc-sandbox:3003-3021`):**
  - `want_podcfg="v2|addr=$INST_ADDR|excl=$EXCL_CSV|$(ports_label)"`
  - Update the recreate condition so `have_podcfg != "$want_podcfg"` triggers `recreate` **even when `PORTS_SET == 0`** (cold legacy launch without `-P`, or excluded-port list change!), while keeping the existing running-agent (`cstate "$AGENT" == running`) and running-relay (`any_relay_running "$POD"`) refusal guards intact.
- **Infra-only pinned startup & attach order (all modes: `-n`, interactive, managed mode before `oc-openai-session.py` handoff, and `-x` attach):**
  1. **Start/launch path:** Acquire `$STATE/net/addr.lock` via `"${H[@]}"` (held across allocation + override write + `pod create` if needed):
     - `allocate_addr` -> `write_pasta_override` -> if pod absent or recreated: `pm_pod pod create --name "$POD" --label oc.sandbox=1 --label "oc.instance=$ILABEL" --label "oc.addr=$INST_ADDR" --label "oc.podcfg=$want_podcfg" --label "oc.ports=$(ports_label)" --add-host "$INST_HOST:127.0.0.1" --network pasta --sysctl net.ipv4.ip_unprivileged_port_start=0 "${podargs[@]}"` -> `commit_addr_bound` (or `abort_addr_reservation` on failure).
     - Release `addr.lock`.
  2. **Start ONLY the infra container (never `pm_pod pod start "$POD"`!):**
     - Inspect `INFRA_ID=$(pm pod inspect --format '{{.InfraContainerID}}' "$POD")`.
     - If `$(cstate "$INFRA_ID") != running`: run `pm_pod start "$INFRA_ID"`!
     - Why this is essential: `podman pod start "$POD"` starts ALL attached containers in a stopped pod (`$CHROME`, `$PGC`, `$DINDC`, stopped `$AGENT`) BEFORE `ensure_netfilter` + `verify_pasta_proc` runs AND bypasses `oc-sandbox`'s stopped-pod sidecar guards (`$CHROME` image/Wayland/FIDO/SELinux config checks at `oc-sandbox:3075-3115`, `agent_pg_passfile` at `oc-sandbox:2856` when `-p` was not passed, and opt-in `$DINDC` when `-D` was not passed). Starting only `$INFRA_ID` brings up `pasta` and the pod netns cleanly without starting a single sidecar or agent container.
  3. **Verify before any container runs:** Run `ensure_netfilter` (Phases 1–3 above) against `$INFRA_ID`; on ANY failure, `pm pod stop -t 5 "$POD"` and `exit 1`.
  4. **Sidecars and agent/managed handoff:** Only AFTER verification passes, run the existing Chromium, Postgres, `dind`, provider relay, and agent/managed-mode steps (using `pm_pod` for in-pod container `run`/`start`, including `exec "${H[@]}" env CONTAINERS_CONF_OVERRIDE="$POD_PASTA_CONF" podman start -ai "$agent_id"` at `oc-sandbox:3271`).
  5. **`-x` attach path (`oc-sandbox:1316-1322`):** Before `exec "${H[@]}" podman exec ... "$AGENT" zsh`, read the pod's `oc.addr`, `oc.podcfg`, `oc.ports`, and `$INFRA_ID`, and run `ensure_netfilter` (Phases 1–3) fail-closed — if verification fails (or the pod lacks a valid `v2` `oc.addr`), stop the pod (`pm pod stop -t 5 "$POD"`) and refuse to attach!
- `-l` output: adds `ADDRESS` (`127.0.1.N` or `-`) and `NAME` (`oc-sandbox.internal` / `<inst>.oc-sandbox.internal` or `-`) columns while preserving `PORTS` (`-P`), `WORKING DIR`, and `SIDECARS`.
- `-d` / `-d -i NAME`: after removing pod(s), calls `release_addr` via `"${H[@]}"` (verifies pod absence under `addr.lock`, drops `addrs.json` entry, unlinks `$STATE/net/pasta-<pod>.conf`).

---

### B. `tools/oc_dns.py` — Socket-Activated Loopback DNS Responder & Ownership-Bound Split-DNS Routing (PR-D3)

#### 1. Unprivileged Socket Activation (`oc-dns.socket` + `oc-dns.service`)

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
- `~/.config/systemd/user/oc-dns.service` (mode `0644`, socket-activated only — no `[Install]` section so only `oc-dns.socket` is enabled):
  ```ini
  [Unit]
  Description=Loopback DNS responder for oc-sandbox.internal
  Requires=oc-dns.socket
  After=oc-dns.socket
  [Service]
  Type=simple
  Restart=on-failure
  RestartSec=1
  MemoryMax=128M
  TasksMax=64
  UMask=0077
  TimeoutStopSec=5
  ExecStart=/usr/bin/python3 -I %h/.local/bin/oc-dns
  ```
  *(Note: `PrivateTmp=yes` and `ProtectSystem=strict` are no-ops in unprivileged `systemd --user` without `PrivateUsers=true`, and enabling `PrivateUsers=true` or `NoNewPrivileges=yes` breaks cold-session rootless `podman pod ls` via read-only `/run/user/<uid>/libpod` and stripped `cap_setuid=ep` on `/usr/bin/newuidmap`. The directives above were empirically verified on host `systemd --user` running `/usr/bin/podman pod ls --filter label=oc.sandbox=1 --format json`.)*
- `~/.local/bin/oc-dns` (mode `0755`, installed via `atomic_host_file`, outside `~/opencode-sandbox`).
- `tools/oc_dns.py` adopts `SD_LISTEN_FDS` (verifying `SD_LISTEN_PID == os.getpid()`, `SD_LISTEN_FDS == 2`, `getsockname() == ("127.0.0.1", 15353)` for one `SOCK_DGRAM` and one `SOCK_STREAM` fd, `SO_REUSEPORT == 0`) when socket-activated, and supports explicit `127.0.0.1:<port>` bind for standalone unit tests (refusing any non-`127.0.0.1` host or port `< 1024`).
- **Pre-routing listener ownership verification (runs BEFORE starting privileged route install):**
  1. Enable and start user `oc-dns.socket` (`systemctl --user enable --now oc-dns.socket`) and require `systemctl --user is-active oc-dns.socket == active`.
  2. Read user manager PID (`systemctl show -p MainPID --value "user@$(id -u).service"`) and verify via `/proc/net/udp`, `/proc/net/tcp`, and `/proc/<pid>/fd` + `/proc/<pid>/cgroup` that there is **exactly 1** UDP socket and **exactly 1** TCP `LISTEN` socket on `127.0.0.1:15353` (and **0** wildcard `0.0.0.0:15353` sockets), both owned by `os.geteuid()`, and held exclusively by the user manager (`user@<uid>.service/init.scope`) / `oc-dns.service` (refuse if any other process or foreign UID holds `127.0.0.1:15353`!).
  3. Send a loopback DNS self-check query to `127.0.0.1:15353` (UDP + TCP), which triggers socket activation of `oc-dns.service`, verify the expected DNS reply, and then **re-read `oc-dns.service` `MainPID`** (`> 0`) and verify its `uid == os.geteuid()`, `/proc/<pid>/cgroup` (`oc-dns.service`), `/proc/<pid>/exe` (trusted `/usr/bin/python3*`), and `/proc/<pid>/cmdline` (invoking `~/.local/bin/oc-dns`).
- **Lifecycle across `-d` vs `-d -a`:**
  - Plain `-d` (removes pods and host bridge, leaves privileged system config intact): keeps `oc-dns.socket` active so `127.0.0.1:15353` stays reserved by our unprivileged user systemd while `oc-sandbox-dns-route.service` is active (returning `NXDOMAIN` for all names because no pods exist — zero unbound-port hijack window!).
  - Global purge `-d -a`: tears down privileged `oc-sandbox-dns-route.service`, `/usr/local/bin/oc-sandbox-dns-route`, and `50-oc-sandbox-dns.conf` **FIRST**, verifies complete removal, and **ONLY THEN** stops/disables/removes `oc-dns.socket`, `oc-dns.service`, and `~/.local/bin/oc-dns`.

#### 2. Ownership-Bound Per-Link `oc-dns0` Split-DNS Routing & Lifetime Coupling

Why per-link `oc-dns0` (`DefaultRoute=no`) instead of global `/etc/systemd/resolved.conf.d/` `DNS=`: On Fedora Atomic / Bazzite (NetworkManager + `systemd-resolved` stub mode), active physical links typically have `Default Route: yes` without `Domains=~.`. Setting global `DNS=127.0.0.1:15353` in `resolved.conf.d` would attract general internet DNS queries and degrade/break host DNS. A dedicated `oc-dns0` dummy link with `DefaultRoute=no` routes **only** `~oc-sandbox.internal` to `127.0.0.1:15353`.

Why the route MUST be bound to verified listener ownership and `user@<UID>.service` (never outliving its listener): A static `multi-user.target` `Type=oneshot` route would stay active before user login, after user logout, across `user@<UID>.service` loss/restart, or after `oc-dns.socket` stops — routing `~oc-sandbox.internal` to an unbound or hijacked `127.0.0.1:15353`.

- **Exact privileged artifacts (all root-owned, verified by SHA-256 in the transaction receipt):**
  1. `/etc/NetworkManager/conf.d/50-oc-sandbox-dns.conf` (`0644`, when `/etc/NetworkManager/conf.d` exists):
     ```ini
     # managed-by: oc-sandbox-dns
     [keyfile]
     unmanaged-devices=interface-name:oc-dns0
     ```
  2. `/usr/local/bin/oc-sandbox-dns-route` (`0755`, `root:root`, SELinux `bin_t`, pure-Python stdlib `/usr/bin/python3 -I` helper with two subcommands: `run` and `cleanup`):
     - **Exact JSON link validation (`verify_managed_link_json`):** invokes `/usr/bin/ip -j -d link show dev oc-dns0` (never shell substring `case` matching!) and requires exact JSON schema: `len(data) == 1`, `entry["ifname"] == "oc-dns0"`, `entry["linkinfo"]["info_kind"] == "dummy"`, and `entry["ifalias"] == "oc-sandbox-dns"`. Refuses to modify or delete any interface that fails this exact check!
     - **Verified listener ownership check (`verify_listener_ownership(owner_uid, bind_addr, bind_port, mgr_pid)`):**
       - Verifies `user@<owner_uid>.service` `MainPID == mgr_pid` (`> 1`), `/proc/<mgr_pid>/status` `euid == owner_uid`, `/proc/<mgr_pid>/cgroup` matches `user@<owner_uid>.service/init.scope`, and `/proc/<mgr_pid>/exe == /usr/lib/systemd/systemd`.
       - Scans `/proc/net/udp` and `/proc/net/tcp`: requires **exactly 1** UDP socket and **exactly 1** TCP `LISTEN` socket on `127.0.0.1:15353`, **0** wildcard `0.0.0.0:15353` sockets, and both socket inodes owned by `uid == owner_uid`.
       - Scans `/proc/<pid>/fd` across ALL system PIDs (as root, seeing every local user's processes): requires that `mgr_pid` holds both socket inodes (proving `systemd --user` owns `oc-dns.socket`), and every PID referencing either socket inode is EITHER `mgr_pid` OR a process with `euid == owner_uid` inside `user@<owner_uid>.service/.../oc-dns.service` cgroup whose `/proc/<pid>/exe` is a trusted `/usr/bin/python3*` binary and `/proc/<pid>/cmdline` invokes the owner's `oc-dns` entrypoint.
     - **`run` lifecycle:**
       1. Resolves `mgr_pid` for `user@<owner_uid>.service` and pins `mgr_pidfd = os.pidfd_open(mgr_pid, 0)`.
       2. Waits (bounded up to `10s`, **without creating `oc-dns0` yet**) until `verify_listener_ownership(...)` passes; exits non-zero without touching network links if verification never succeeds (e.g., `oc-dns.socket` disabled or foreign listener present).
       3. Checks if `oc-dns0` exists: if present, requires `verify_managed_link_json()` (refusing any unrecognized `oc-dns0`!); otherwise runs `/usr/bin/ip link add name oc-dns0 type dummy` + `/usr/bin/ip link set dev oc-dns0 alias oc-sandbox-dns`.
       4. Brings `oc-dns0` up and configures `/usr/bin/resolvectl` in strict order: `default-route oc-dns0 no`, `dnssec oc-dns0 no`, `llmnr oc-dns0 no`, `mdns oc-dns0 no`, `domain oc-dns0 ~oc-sandbox.internal`, and **last** `dns oc-dns0 127.0.0.1:15353`.
       5. Verifies `resolvectl status oc-dns0` matches all required fields, then sends `READY=1` to `$NOTIFY_SOCKET` (`AF_UNIX` `SOCK_DGRAM`).
       6. Enters continuous monitor loop (`select.poll` on `mgr_pidfd` + `SIGTERM`/`SIGINT` wakeup pipe, `0.5s` poll interval): on every wakeup/tick, checks `mgr_pidfd` liveness AND `verify_listener_ownership(...)`. The instant `user@<owner_uid>.service` exits, `oc-dns.socket` stops/closes, or any unverified PID/UID touches `127.0.0.1:15353`, immediately runs `cleanup` (JSON-verified `/usr/bin/ip link del dev oc-dns0`) and exits non-zero! (While `oc-dns.service` restarts normally under `oc-dns.socket`, `mgr_pid` keeps holding the exact same socket inodes so the route stays uninterrupted.)
     - **`cleanup` subcommand (`ExecStopPost`):** if `oc-dns0` exists, requires exact `verify_managed_link_json()` before running `/usr/bin/ip link del dev oc-dns0` (refusing to delete any unrecognized interface).
  3. `/etc/systemd/system/oc-sandbox-dns-route.service` (`0644`, `root:root`):
     ```ini
     # managed-by: oc-sandbox-dns
     [Unit]
     Description=Split-DNS routing link for oc-sandbox.internal
     BindsTo=systemd-resolved.service user@<UID>.service
     PartOf=systemd-resolved.service user@<UID>.service
     After=systemd-resolved.service user@<UID>.service

     [Service]
     Type=notify
     ExecStart=/usr/bin/python3 -I /usr/local/bin/oc-sandbox-dns-route run --owner-uid <UID> --bind-addr 127.0.0.1 --bind-port 15353
     ExecStopPost=/usr/bin/python3 -I /usr/local/bin/oc-sandbox-dns-route cleanup
     Restart=no
     TimeoutStartSec=15

     [Install]
     WantedBy=user@<UID>.service
     ```
     - **Boot before login:** NOT in `multi-user.target` — `oc-dns0` is absent until user `<UID>`'s manager starts and owns `127.0.0.1:15353`.
     - **User manager loss (`user@<UID>.service` stop/crash):** BOTH `BindsTo=user@<UID>.service` AND `mgr_pidfd` trigger immediate teardown of `oc-dns0`.
     - **User manager restart while route is active:** `BindsTo` tears down `oc-dns0` on stop; `WantedBy=user@<UID>.service` + `PartOf=user@<UID>.service` starts the unit again after the new `user@<UID>.service` starts, and `run` re-verifies exclusive `<UID>` listener ownership BEFORE recreating `oc-dns0` (leaving `oc-dns0` absent if `oc-dns.socket` did not come back up).
     - **`systemd-resolved.service` restart:** `PartOf=systemd-resolved.service` propagates restart to re-apply `resolvectl` settings on `oc-dns0` without pulling the route in at boot before login.

#### 3. Two-Phase Write-Ahead Privileged Transaction, Staged Rollback & Receipt-Verified Teardown

Matches PRD F's two-phase write-ahead ownership receipt contract (`tools/nss_trust.py`) so partial failures at ANY stage remain deterministically recoverable by both retry and `-d -a` without ever overwriting or deleting foreign system files:

- **Receipt path:** `$STATE/dns/route-installed.json` (`0600`, inside trusted private `0700` `$STATE/dns/`, atomic temp + `fsync` + `os.replace` + `dir_fd` `fsync`, parsed with `unique_json_object`, corrupt receipt refused intact).
- **Receipt schema:**
  ```json
  {
    "version": 1,
    "state": "pending | installed",
    "owner_uid": 1000,
    "bind_addr": "127.0.0.1",
    "bind_port": 15353,
    "link_name": "oc-dns0",
    "link_alias": "oc-sandbox-dns",
    "artifacts": {
      "nm_conf": { "path": "/etc/NetworkManager/conf.d/50-oc-sandbox-dns.conf", "sha256": "..." },
      "helper": { "path": "/usr/local/bin/oc-sandbox-dns-route", "sha256": "..." },
      "unit": { "path": "/etc/systemd/system/oc-sandbox-dns-route.service", "sha256": "..." }
    }
  }
  ```
  (`nm_conf` is `null` if `/etc/NetworkManager/conf.d` does not exist.)
- **Staged privileged install sequence:**
  1. Verify pre-routing listener ownership (UDP + TCP `127.0.0.1:15353` + post-activation `oc-dns.service` `MainPID`).
  2. Compute exact deterministic file bytes and SHA-256 digests for `nm_conf`, `helper`, and `unit`.
  3. **Pre-mutation check & recovery inspection:**
     - If an existing receipt is present (`"pending"` or `"installed"`): validate schema; for each target path that currently exists on disk, require `lstat` regular file (never symlink) AND SHA-256 matching either the existing receipt's recorded hash OR the target hash — refuse immediately on any unrecognized/tampered file!
     - If no receipt is present: require ALL target paths to be absent (refusing any pre-existing file or symlink!) AND require `oc-dns0` to be absent!
  4. **Write-ahead pending commit (BEFORE the first privileged system mutation):** Atomically write `$STATE/dns/route-installed.json` with `"state": "pending"` (temp + `fsync` + `os.replace` + `dir_fd` `fsync`).
  5. **Execute staged privileged install (`pkexec` / `sudo`, running a single self-contained privileged Python `-I` transaction script so rollback on stage failure needs no second auth prompt):**
     - **Stage 1:** Check `nm_conf` target (`O_NOFOLLOW`, absent or receipt-matched), write atomically (`0644`), reload NetworkManager (`systemctl reload NetworkManager` if active).
     - **Stage 2:** Check `helper` (`0755`) and `unit` (`0644`) targets (`O_NOFOLLOW`, absent or receipt-matched), write both atomically, run `systemctl daemon-reload`.
     - **Stage 3:** Run `systemctl enable --now oc-sandbox-dns-route.service`.
     - **Stage 4:** Independently verify `systemctl is-active oc-sandbox-dns-route.service == active`, exact JSON `ip -j -d link show dev oc-dns0` (`dummy` + `ifalias == oc-sandbox-dns`), and `resolvectl status oc-dns0` (`Default Route: no`, `DNS Domain: ~oc-sandbox.internal`, `DNS Servers: 127.0.0.1:15353`).
  6. **Failure & verified rollback at ANY stage (1, 2, 3, or 4, or abrupt mid-transaction kill):**
     - Inside the privileged transaction, any failure in Stages 1–4 triggers immediate **verified rollback** of applied stages: `systemctl disable --now oc-sandbox-dns-route.service` (if Stage 2/3 touched it), JSON-verified `oc-dns0` deletion if present, `lstat` + SHA-256 verified removal of only receipt-matched files created/updated in this transaction, `systemctl daemon-reload`, and NM reload if active.
     - Back on the host side after privileged failure (covering both in-transaction rollback and mid-flight crash/kill/cancelled auth): independently check all recorded artifact paths and `oc-dns0`:
       - If ALL recorded artifacts and `oc-dns0` are verified absent (clean rollback or pre-mutation abort): remove the `"pending"` receipt and surface the original error.
       - If ANY artifact or `oc-dns0` remains (rollback failed or process was killed mid-stage): **RETAIN** the `"pending"` receipt on disk and report incomplete rollback so either a subsequent install retry or `-d -a` can deterministically verify SHA-256 ownership and recover or clean up!
  7. **Commit on Stage 4 verification success:** Atomically promote `$STATE/dns/route-installed.json` from `"state": "pending"` to `"state": "installed"` (temp + `fsync` + `os.replace` + `dir_fd` `fsync`). If `dir_fd` `fsync` fails after `os.replace` has already committed `"installed"`, the on-disk state is `"installed"` (valid and recoverable); if `os.replace` itself fails before commit, `"pending"` remains safely recoverable by retry or `-d -a`.
- **Receipt-verified teardown on `-d -a`:**
  1. Load and strictly validate `$STATE/dns/route-installed.json` (accepting BOTH `"installed"` and `"pending"` receipts for partial-install cleanup; if absent, verify all target files and `oc-dns0` are absent before skipping; refuse if corrupt).
  2. For each recorded system artifact that exists: verify `lstat` is a regular file (never a symlink) AND its SHA-256 matches the receipt; on mismatch, **refuse** to delete the modified file, retain the receipt, and report incomplete cleanup!
  3. If `oc-dns0` exists, verify exact JSON `dummy` + `ifalias == "oc-sandbox-dns"` before `systemctl disable --now oc-sandbox-dns-route.service`.
  4. Run privileged removal (`pkexec` / `sudo`), `systemctl daemon-reload`, reload NetworkManager if active.
  5. Independently verify `oc-sandbox-dns-route.service`, `/usr/local/bin/oc-sandbox-dns-route`, `50-oc-sandbox-dns.conf`, and `oc-dns0` are ALL absent BEFORE removing `$STATE/dns/route-installed.json` and stopping/removing user `oc-dns.socket` + `oc-dns.service` + `~/.local/bin/oc-dns`. Retain receipt and fail with incomplete-cleanup diagnostic on any error or mismatch.
- **SELinux verification note:** PR-D3 live acceptance will verify `systemd_resolved_t` can query `127.0.0.1:15353` (UDP/TCP) and `init_t` can execute `/usr/local/bin/oc-sandbox-dns-route` (`bin_t`) under SELinux enforcing; if Fedora policy blocks `unreserved_port_t` for `systemd_resolved_t`, PR-D3 will include the minimal audited CIL allow rule verified under enforcing SELinux.

#### 4. Strict RFC 1035 / EDNS0 / TCP Framing & Fail-Closed Inventory (`tools/oc_dns.py`)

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
  - Requires canonical pod/instance match (`validate_pod_and_instance(pod_name, inst)` — `oc` <-> `default`, `oc-<inst>` <-> `<inst>`). Any Running `oc.sandbox=1` pod with an invalid or mismatched `oc.instance` raises `InventoryError` (`SERVFAIL`).
  - **Legacy running `v1` pods (explicit reconciliation):** If a Running `oc.sandbox=1` pod has valid canonical `(pod_name, oc.instance)`, `oc.podcfg` absent or starting with `v1|`, and **no** `oc.addr` label yet, skip it cleanly (so that legacy `v1` instance returns `NXDOMAIN` until recreated as `v2`, without taking down DNS for other running `v2` instances).
  - **Fail-closed on broken `v2` or ambiguous inventory:** If a Running `oc.sandbox=1` pod has `oc.podcfg` starting with `v2|` with a missing `oc.addr`, OR has a present but invalid/out-of-range `oc.addr`, OR if two Running pods claim the same `oc.instance` or the same `oc.addr`, raise `InventoryError` (`SERVFAIL`) rather than resolving ambiguous or malformed state!
- Short `1.0s` cache TTL; on cache miss for a valid in-zone name, triggers at most one Podman refresh per `0.2s` (`MIN_REFRESH_INTERVAL`). Never reads any file inside `~/opencode-sandbox`.

---

## Trust Boundaries, Failure & Recovery Paths

- **Host-trusted vs sandbox-hostile:** `$STATE/net/addrs.json`, `$STATE/net/addr.lock`, `$STATE/net/pasta-<pod>.conf`, `$STATE/dns/route-installed.json`, `~/.local/bin/oc-dns`, and systemd units are validated outside lexical and resolved `~/opencode-sandbox` paths (reusing `tools/host_tools.py` `trusted_walk` / `validate_private_dir` and `oc-sandbox`'s `validate_host_paths`). Corrupt state files are refused and preserved byte-for-byte.
- **No fail-open forwarding (three independent walls):**
  1. `pasta` layer (`CONTAINERS_CONF_OVERRIDE` scoped via `pm_pod`) excludes `{5432, 9222, 8401..8416}` + configurable host-service exclusions (`{1716, 3389, 5355}` by default), disables pod-to-host TCP (`-T none`) and UDP (`-u none -U none`), and sets `--no-map-gw --host-lo-to-ns-lo`.
  2. `nft` layer (`table ip oc_d1`) redirects only `ip daddr 127.0.1.N` non-excluded TCP ports, rejects excluded ports on `127.0.1.N`, and rejects all sibling `127.0.1.0/24` (`!= 127.0.1.N`) traffic. Applied and verified in one `podman unshare` child pinned by `pidfd` + `netns_fd`, bracketed by host-userns `pasta` & `sandbox_key` trust checks.
  3. Sidecars (Chromium DevTools `9222`, Postgres `5432`, provider relays `8401..8416`) bind `127.0.0.1` only.
  - Only `$INFRA_ID` starts before verification; both layers are verified on EVERY start and `-x` attach; any mismatch stops the pod and refuses to continue.
- **Route lifetime bound to verified listener ownership:** `oc-sandbox-dns-route.service` is NOT enabled at `multi-user.target`; it binds to `user@<UID>.service` and `systemd-resolved.service`, verifies exclusive `<UID>` + `user@<UID>.service` socket ownership before creating `oc-dns0`, and actively monitors `mgr_pidfd` + `/proc/net/{udp,tcp}` + `/proc/<pid>/fd` + cgroup so `oc-dns0` is immediately torn down if `user@<UID>.service` stops/restarts, `oc-dns.socket` stops, or any foreign process touches `127.0.0.1:15353`. Every forwarded port on `127.0.1.N` remains local-loopback reachable by local users (single-user workstation trust boundary noted in `prd_d1.md`).
- **No host DNS breakage or amplification:** Dedicated `oc-dns0` link sets `DefaultRoute=no`, `DNSSEC=no`, `LLMNR=no`, `MulticastDNS=no`, and `Domains=~oc-sandbox.internal` BEFORE `DNS=127.0.0.1:15353`, after reloading NetworkManager for unmanaged-device exclusion. `oc-dns` ignores `QR=1`, returns 12-byte zero-question `FORMERR`/`NOTIMP`, rejects out-of-zone queries (`REFUSED`, `RA=0`), caps packet size at `512` bytes, and bounds TCP workers & requests per connection.
- **Two-phase write-ahead privileged setup & receipt-verified teardown:** A `"pending"` receipt with exact SHA-256 digests is durably persisted before the first system mutation; failure at any stage runs verified rollback (retaining `"pending"` if any artifact remains so retry or `-d -a` recovers deterministically). Neither install nor `-d -a` overwrites or deletes symlinks, unrecognized system files, or an interface `oc-dns0` that fails exact JSON `dummy` + `ifalias == "oc-sandbox-dns"` verification.
- **Documented limits (`prd_d1.md`):** ports `>= 32768` are not auto-forwarded (use `-P`), `[::1]`-only listeners are not auto-forwarded, and `pasta` takes `~0.4–1.0s` to bind a newly opened pod listener.

---

## Test & Verification Plan

1. **PR-D1 (Registration PR):** Placeholder suites `tests/test_oc_net.py` and `tests/test_oc_dns.py` registered in `tools/ci/core_coverage.py` (`PACKAGES['tools']`), `tools/ci/run.py`, and `tests/test_ci.py`; verified green on PR and post-merge `main` SonarCloud.
2. **PR-D2 (Offline + Stubbed + Real-Host Acceptance):**
   - `tests/test_oc_net.py` (**100.0% statement & branch coverage** in pinned Python 3.12):
     - Exact `valid_instance()` parity (`<= 24` chars, `"default"`, `RESERVED_NAMES`, `relay`/`relay-1` rejected) and canonical pod/instance bijection.
     - Allocation across `127.0.1.2..254`, durable `"reserved"` -> `"bound"` lifecycle under `addr.lock`, live-owner `(owner_pid, owner_starttime)` reservation preservation AND fail-closed `NetConflictError` when a different live owner holds `pod_name`'s reservation, stopped-pod preservation, stale-pod and dead-reserver reclamation, live collision refusal, exhaustion refusal, corrupt `addrs.json` refusal preserving bytes, sandbox-path traversal refusal.
     - Mandatory exclusions `{5432, 9222, 8401..8416}` + Option A defaults `{1716, 3389, 5355}` + override/clear of host-service list without ever dropping mandatory ports + coalesced range syntax `~1716,~3389,~5355,~5432,~8401-8416,~9222,auto`, invalid port refusal.
     - `pasta` override atomic `0600` write; strict host-userns `/proc` `verify_pasta_proc` covering short/long/attached/clustered flags (`-t`/`--tcp-ports`, `-T`/`--tcp-ns`, `-u`/`--udp-ports`, `-U`/`--udp-ns`, `--netns`), rejecting missing/non-`none` `-T`/`-u`/`-U`, duplicate/extra `-t`, unexpected clusters, `--` trailing args, untrusted `/proc/<pid>/exe`, missing/duplicate/foreign-UID `pasta`.
     - Split host-userns + `podman unshare` `ensure_netfilter`: `/proc/self/uid_map` `0 -> host_uid` verification, inner-UID `0` `O_NOFOLLOW` `netns` walk, `pidfd`+`netns_fd` pinning, failing closed on `nft -f -` rc != 0, `nft -s list ruleset` rc != 0, empty stdout, throwaway netns mismatch, `pidfd` exit, netns inode drift, or Phase 3 post-check `pasta`/`infra` drift.
     - `release_addr` refusing to release while pod still exists, cleaning `addrs.json` + `pasta-<pod>.conf` once pod is gone.
   - `tests/security.sh` (stubbed): verifies `pm_pod` scopes `CONTAINERS_CONF_OVERRIDE` strictly to agent-pod calls (including final `exec` at `oc-sandbox:3271`, never `safe_run`/builds), infra-only start `pm_pod start "$INFRA_ID"` (verifying sidecars `$CHROME`/`$PGC`/`$DINDC` are NOT started before `ensure_netfilter` + `verify_pasta` or when `-p`/`-D` are omitted!), fail-closed `pod stop` on mismatch, `-x` attach verification refusing mismatch, **cold legacy `v1` pod migration without `-P`** (recreated when stopped; refused when agent or relay is running), host invocation via `"${H[@]}"`, `-l` output formatting, and `-d` cleanup.
   - `tests/parallel.sh` (real host via `python3 tests/parallel-isolated.py --run`): two concurrent pods with `127.0.0.1`-bound apps on the same internal port — each answers ONLY on its own `127.0.1.N` address; `9222`, `5432`, `8401`, and `8416` refused on `127.0.1.N` (with positive control) while reachable in-pod on `127.0.0.1`; nothing answers on host LAN IP or `127.0.0.1`; sibling `127.0.1.M` connection inside pod A is rejected (no self-redirect); `pod stop` + `start` re-applies and verifies `nft` + `pasta` while keeping the pod's `127.0.1.N`; deliberate ruleset mismatch is detected and refused (including on `-x` attach); `127.0.0.1`-only Postgres/Chromium listener invariant checked; `-l` shows address and hostname.
3. **PR-D3 (DNS Responder + Ownership-Bound Split-DNS Acceptance):**
   - `tests/test_oc_dns.py` (**100.0% statement & branch coverage**):
     - Strict RFC 1035 parser: malformed/truncated packets, `ancount`/`nscount != 0`, `arcount > 1`, trailing bytes, query compression pointers -> 12-byte zero-question `FORMERR`; `QR=1` silent drop; `OPCODE != 0` -> 12-byte `NOTIMP`; `QCLASS != IN` -> `REFUSED`; strict single-OPT validation (`NAME=0`, `TYPE=41`, exact `RDLENGTH`, zero trailing bytes, no OPT echo).
     - Exact `valid_instance()` zone matching (`oc-sandbox.internal` -> default; valid `<inst>.oc-sandbox.internal` case-insensitive; `default.oc-sandbox.internal`, reserved names, `relay-1`, >24 chars, multi-label subdomains -> `NXDOMAIN`; out-of-zone -> `REFUSED` with `RA=0`).
     - `A` answer `TTL=1`, `AAAA`/`HTTPS` `NOERROR` NODATA + SOA for running instance, `NXDOMAIN` for stopped/absent instance.
     - Fail-closed `PodInventory`: legacy running `v1` pod without `oc.addr` skipped cleanly (`NXDOMAIN`, does not break `v2` pods); `v2|` pod missing `oc.addr`, mismatched canonical `(pod_name, oc.instance)`, duplicate `oc.instance`, duplicate `oc.addr`, invalid `oc.addr`, or Podman error/timeout -> `SERVFAIL`.
     - Cache TTL + `MIN_REFRESH_INTERVAL` rate limiting; `SD_LISTEN_FDS` adoption & validation; non-loopback bind refusal; UDP + TCP framing (`12..512`, `MAX_TCP_REQUESTS_PER_CONN`, bounded concurrency).
     - Exact JSON `ip -j -d` verifier (rejecting prefix-spoofed alias `oc-sandbox-dns-other` and non-dummy interface whose alias contains `" dummy "` / `"alias oc-sandbox-dns"`).
     - Listener-ownership monitor (`oc-sandbox-dns-route`): tears down `oc-dns0` on **user-manager loss (`mgr_pidfd` exit)**, **user-manager restart while route is active** (refusing to recreate `oc-dns0` until new user manager owns `127.0.0.1:15353`), `oc-dns.socket` stop while user manager is still running, and foreign-UID / foreign-PID / wildcard socket holder; stays stable across `oc-dns.service` restarts while `mgr_pid` holds the socket.
     - Two-phase write-ahead privileged transaction: **failure injected at EVERY stage (Stage 1 NM conf/reload, Stage 2 helper/unit/daemon-reload, Stage 3 enable/start, Stage 4 `resolvectl`/active verify, plus mid-transaction crash)** with BOTH rollback-succeeds (pending receipt cleared after verified absence) AND rollback-fails (pending receipt retained, deterministic recovery on subsequent retry AND on `-d -a`, while still refusing any tampered/unrecognized file).
   - `tests/security.sh` (stubbed): socket-activation unit install outside sandbox (without no-op/conflicting `systemd --user` directives), pre-routing listener-ownership check + post-activation `oc-dns.service` `MainPID` verification, refusal on unrecognized `oc-dns0` or modified system files, NetworkManager reload ordering, `-d` keeping `oc-dns.socket` reserved while route exists, and `-d -a` receipt-verified teardown (for both `"installed"` and `"pending"` receipts) removing route BEFORE releasing `oc-dns.socket` and retaining receipt on mismatch/failure.
   - `tests/parallel.sh` (real host): two pods on the same internal port reached by `http://<inst>.oc-sandbox.internal:<port>` from BOTH host and each pod's Chromium; `default.oc-sandbox.internal` returns `NXDOMAIN`; name disappears (`NXDOMAIN`) after `-d` and after `podman pod kill`; route lifetime verified against listener stop/restart and user-manager loss/restart simulation.
4. **Merge Gates for every implementation PR:** `bash -n`, `shellcheck 0.9.0` (`tools/ci/toolchain.py`), `git diff --check`, 100.0% stmt+branch coverage (`tools/ci/core_coverage.py`), real-Podman `tests/security.sh`, real-host `python3 tests/parallel-isolated.py --run`, hosted CI + CodeQL + SonarCloud `OK` (`0` violations, CogC `<= 15`), and reciprocal Security + General CLEAR from both independent reviewers.
