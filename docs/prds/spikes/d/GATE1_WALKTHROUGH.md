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
   - `tools/oc_dns.py`: pure-Python stdlib RFC 1035 DNS responder installed to `~/.local/bin/oc-dns` and socket-activated over a private `0700`/`0600` user Unix socket (`%t/oc-sandbox/oc-dns.sock`) via `oc-dns.socket` + `oc-dns.service` (100.0% statement & branch coverage, CogC `<= 15`, 0 pragmas).
   - Dedicated per-link split-DNS routing via dummy link `oc-dns0` (`DefaultRoute=no`, `DNS=127.0.0.1:15353`, `Domains=~oc-sandbox.internal`), coupled to a system-owned `oc-sandbox-dns-route.socket` (`127.0.0.1:15353`, `ReusePort=no`, `StopWhenUnneeded=yes`) and `/usr/local/bin/oc-sandbox-dns-route` under `oc-sandbox-dns-route.service` (`Requires=`/`After=`/`BindsTo=oc-sandbox-dns-route.socket`, `BindsTo=systemd-resolved.service user@<UID>.service`, exact `ip -j -d` JSON validation, `SO_PEERCRED` + `cmdline`/cgroup verification, zero DNS parsing in root), so `oc-dns0` is guaranteed removed BEFORE `127.0.0.1:15353` is released. Installed with a two-phase write-ahead pending receipt preserving both `previous_artifacts` and `intended_artifacts` + staged verified rollback/recovery, and cleanly removed on `-d -a`.
   - `tests/test_oc_dns.py`, `tests/security.sh`, `tests/parallel.sh` (host DNS lookup + in-pod Chromium + sibling non-self-redirect + `-d` and killed-pod disappearance + stop/rebind ordering + user-manager loss/restart + staged fresh-install and upgrade interruption recovery), `tools/ci/run.py`, `tests/test_ci.py`, docs.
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
  # (/run/user/<uid> mode 0o700 owned by uid; netns owned by uid with (mode & 0o022) == 0; ancestors 0/uid, no symlinks).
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
   - Validate `sandbox_key` via host-userns `trusted_walk` under `/run/user/<host_euid>/netns/<single-name>` (ancestors owned by `0` or `host_euid`, `/run/user/<host_euid>` exact mode `0o700`, `netns` `(mode & 0o022) == 0`, no symlinks).
   - Verify `/proc/<infra_pid>/status` has `euid == host_euid`; record `infra_starttime = read_proc_starttime(infra_pid)` and `expected_netns_id = (st.st_dev, st.st_ino)` from `os.stat(sandbox_key)` matching `os.stat(f"/proc/{infra_pid}/ns/net")`.
   - Run `pasta_id = verify_pasta_proc(sandbox_key, addr, excluded_ports, expected_ports, sb_roots=sb_roots, euid=host_euid)` (full root-owned `/usr/bin/pasta` verification and strict `-t`/`-T`/`-u`/`-U`/`--no-map-gw`/`--host-lo-to-ns-lo` check).
2. **Phase 2 — Single `podman unshare` child (`["/usr/bin/podman", "unshare", "/usr/bin/python3", "-I", ..., "--unshare-apply", ...]`):**
   - Verify `os.geteuid() == 0` and parse `/proc/self/uid_map` first line `0 <mapped_host_uid> 1` to derive `host_uid` (refusing if `mapped_host_uid != expected_host_uid`).
   - Walk `/run/user/<host_uid>` -> `netns` -> `<leaf>` with `O_NOFOLLOW` directory fds, requiring `/run/user/<host_uid>` owned by inner UID `0` (mapped strictly to our `host_uid`, never `65534`) with exact mode `0o700`, and `netns` owned by inner UID `0` with `(mode & 0o022) == 0` (matching real Podman's `0o755` inside the `0o700` runtime dir!).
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

### B. `tools/oc_dns.py` — Private Unix Socket Responder & System-Reserved Split-DNS Route (PR-D3)

#### 1. Unprivileged User DNS Responder (`oc-dns.socket` + `oc-dns.service`)

Why split the unprivileged user responder from the system loopback port reservation:
- `oc-dns` MUST run unprivileged as `<UID>` inside `user@<UID>.service` so it can query rootless Podman (`podman pod ls`).
- If `systemd --user` owned the loopback port `127.0.0.1:15353` directly while a separate system unit owned `oc-dns0`, stopping `oc-dns.socket` or `user@<UID>.service` could release `127.0.0.1:15353` BEFORE `oc-dns0` was removed (creating an unbound-port race window).
- Instead, the unprivileged user responder listens ONLY on a **private `0700`/`0600` Unix domain socket** (`%t/oc-sandbox/oc-dns.sock` -> `/run/user/<UID>/oc-sandbox/oc-dns.sock`), while the system unit pair (`oc-sandbox-dns-route.socket` + `oc-sandbox-dns-route.service`) exclusively owns BOTH `127.0.0.1:15353` and `oc-dns0` with kernel/systemd-enforced teardown ordering (`oc-dns0` removed and verified absent BEFORE `127.0.0.1:15353` is released!).

User-level artifacts (all outside `~/opencode-sandbox`, validated in `validate_host_paths`):
- `~/.config/systemd/user/oc-dns.socket` (mode `0644`, via `atomic_host_file`):
  ```ini
  [Unit]
  Description=Private Unix DNS socket for oc-sandbox.internal
  [Socket]
  ListenStream=%t/oc-sandbox/oc-dns.sock
  DirectoryMode=0700
  SocketMode=0600
  RemoveOnStop=yes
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
- `tools/oc_dns.py` startup & socket handling:
  - When socket-activated (`SD_LISTEN_FDS`): verifies `SD_LISTEN_PID == os.getpid()`, `SD_LISTEN_FDS == 1`, `AF_UNIX` `SOCK_STREAM`, `getsockname()` equals `/run/user/<euid>/oc-sandbox/oc-dns.sock`, and immediately calls **`os.set_inheritable(fd, False)` (`FD_CLOEXEC`)** on the adopted listening fd (and on every accepted connection fd) so `podman pod ls` children never inherit the socket!
  - On each accepted Unix connection: verifies `SO_PEERCRED` `peer_uid in (0, os.geteuid())` (refusing any other UID), enforces `TCP_CLIENT_TIMEOUT` and `MAX_TCP_REQUESTS_PER_CONN`, reads `[2-byte big-endian length (12..512)][RFC 1035 payload]`, runs `handle_packet(payload)`, and writes `[2-byte length][reply]`.
  - Also supports explicit `127.0.0.1:<port>` UDP/TCP bind mode for standalone unit tests (refusing any non-`127.0.0.1` host or port `< 1024`).
- **Unprivileged pre-routing verification (runs BEFORE privileged route install — never touches non-dumpable `/proc/<mgr_pid>/fd`!):**
  1. Enable and start user `oc-dns.socket` (`systemctl --user enable --now oc-dns.socket`) and require `systemctl --user is-active oc-dns.socket == active`.
  2. Validate `/run/user/<euid>` (`0o700`, `st_uid == euid`), `/run/user/<euid>/oc-sandbox` (`0o700`, `st_uid == euid`, `O_NOFOLLOW`), and `oc-dns.sock` (`S_ISSOCK`, `0o600`, `st_uid == euid`, `lstat` non-symlink).
  3. Connect to `/run/user/<euid>/oc-sandbox/oc-dns.sock`, send a length-prefixed RFC 1035 self-check query (triggering socket activation of `oc-dns.service`), and verify the valid RFC 1035 reply.
  4. Inspect the activated (dumpable) `oc-dns.service` `MainPID` (`> 0`): verify `read_proc_euid == euid`, `/proc/<pid>/cgroup` matches `user@<euid>.service/.../oc-dns.service`, `/proc/<pid>/exe` resolves to a trusted root-owned `/usr/bin/python3*`, exact `/proc/<pid>/cmdline == ["/usr/bin/python3", "-I", f"{pw_dir}/.local/bin/oc-dns"]`, and `f"{pw_dir}/.local/bin/oc-dns"` is owned by `euid`, `(mode & 0o022) == 0`, and outside sandbox roots.
- **Lifecycle across `-d` vs `-d -a`:**
  - Plain `-d` (removes pods and host bridge, leaves privileged system config intact): keeps `oc-dns.socket` active while `oc-sandbox-dns-route.service` is installed (all names return `NXDOMAIN` because no pods exist; `127.0.0.1:15353` stays owned by `PID 1`).
  - Global purge `-d -a`: stops `oc-sandbox-dns-route.service` FIRST -> independently verifies `oc-dns0` is absent -> stops/disables `oc-sandbox-dns-route.socket` SECOND (releasing `127.0.0.1:15353` ONLY AFTER `oc-dns0` is verified absent!) -> removes verified privileged artifacts -> and ONLY THEN stops/disables/removes user `oc-dns.socket`, `oc-dns.service`, and `~/.local/bin/oc-dns`.

#### 2. System-Reserved `127.0.0.1:15353` & Route-Removed-Before-Release Split-DNS Coupling

Why per-link `oc-dns0` (`DefaultRoute=no`) instead of global `/etc/systemd/resolved.conf.d/` `DNS=`: On Fedora Atomic / Bazzite (NetworkManager + `systemd-resolved` stub mode), active physical links typically have `Default Route: yes` without `Domains=~.`. Setting global `DNS=127.0.0.1:15353` in `resolved.conf.d` would attract general internet DNS queries and degrade/break host DNS. A dedicated `oc-dns0` dummy link with `DefaultRoute=no` routes **only** `~oc-sandbox.internal` to `127.0.0.1:15353`.

- **Exact privileged artifacts (all root-owned, SHA-256 tracked in the write-ahead transaction receipt):**
  1. `/etc/NetworkManager/conf.d/50-oc-sandbox-dns.conf` (`0644`, `root:root`, when `/etc/NetworkManager/conf.d` exists):
     ```ini
     # managed-by: oc-sandbox-dns
     [keyfile]
     unmanaged-devices=interface-name:oc-dns0
     ```
  2. `/etc/systemd/system/oc-sandbox-dns-route.socket` (`0644`, `root:root`, no `[Install]` section — started exclusively via `oc-sandbox-dns-route.service`):
     ```ini
     # managed-by: oc-sandbox-dns
     [Unit]
     Description=Reserved loopback DNS port for oc-sandbox.internal
     BindsTo=user@<UID>.service
     PartOf=user@<UID>.service
     After=user@<UID>.service
     StopWhenUnneeded=yes

     [Socket]
     ListenDatagram=127.0.0.1:15353
     ListenStream=127.0.0.1:15353
     ReusePort=no
     ```
  3. `/etc/systemd/system/oc-sandbox-dns-route.service` (`0644`, `root:root`):
     ```ini
     # managed-by: oc-sandbox-dns
     [Unit]
     Description=Split-DNS routing link and loopback relay for oc-sandbox.internal
     Requires=oc-sandbox-dns-route.socket
     BindsTo=oc-sandbox-dns-route.socket systemd-resolved.service user@<UID>.service
     PartOf=systemd-resolved.service user@<UID>.service
     After=oc-sandbox-dns-route.socket systemd-resolved.service user@<UID>.service

     [Service]
     Type=notify
     ExecStart=/usr/bin/python3 -I /usr/local/bin/oc-sandbox-dns-route run --owner-uid <UID> --bind-addr 127.0.0.1 --bind-port 15353 --upstream-sock /run/user/<UID>/oc-sandbox/oc-dns.sock
     ExecStopPost=/usr/bin/python3 -I /usr/local/bin/oc-sandbox-dns-route cleanup
     Restart=no
     TimeoutStartSec=15

     [Install]
     WantedBy=user@<UID>.service
     ```
  4. `/usr/local/bin/oc-sandbox-dns-route` (`0755`, `root:root`, SELinux `bin_t`, pure-Python stdlib `/usr/bin/python3 -I` helper with `run` and `cleanup` subcommands):
     - **Zero DNS parsing as root:** Strictly relays bounded `12..512`-byte UDP datagrams and `2`-byte length-prefixed `12..512`-byte TCP frames (`MAX_TCP_WORKERS = 16`, `MAX_TCP_REQUESTS_PER_CONN = 4`, `1.0s` upstream timeout) to the verified user Unix socket (returning a 12-byte `SERVFAIL` header on UDP upstream failure or closing TCP cleanly). All RFC 1035 parsing and `podman` calls remain 100% unprivileged inside `oc-dns`.
     - **Exact JSON link validation (`verify_managed_link_json`):** invokes `/usr/bin/ip -j -d link show dev oc-dns0` (never shell substring `case` matching!) and requires exact JSON schema: `len(data) == 1`, `entry["ifname"] == "oc-dns0"`, `entry["linkinfo"]["info_kind"] == "dummy"`, and `entry["ifalias"] == "oc-sandbox-dns"`. Refuses to modify or delete any interface failing this exact check!
     - **Upstream Unix socket & peer verification (`verify_upstream_peer`):**
       - Walks `/run/user/<owner_uid>` (`0o700`, `uid == owner_uid`, `O_NOFOLLOW`) -> `oc-sandbox` (`0o700`, `uid == owner_uid`, `O_NOFOLLOW`) -> `oc-dns.sock` (`S_ISSOCK`, `0o600`, `uid == owner_uid`, `lstat` non-symlink).
       - Connects to `oc-dns.sock` and checks `SO_PEERCRED`: requires `peer_uid == owner_uid`, `peer_pid > 1`, `/proc/<peer_pid>/cgroup` matching `user@<owner_uid>.service/.../oc-dns.service`, `/proc/<peer_pid>/exe` matching trusted root-owned `/usr/bin/python3*`, exact `/proc/<peer_pid>/cmdline == ["/usr/bin/python3", "-I", f"{pw_dir}/.local/bin/oc-dns"]`, and `f"{pw_dir}/.local/bin/oc-dns"` owned by `owner_uid`, `(mode & 0o022) == 0`, outside sandbox roots.
     - **`run` strict lifecycle & teardown ordering:**
       1. Adopts `SD_LISTEN_FDS == 2` (one `SOCK_DGRAM`, one `SOCK_STREAM`, both bound to `127.0.0.1:15353`, `SO_REUSEPORT == 0`) from `oc-sandbox-dns-route.socket` and immediately calls **`os.set_inheritable(fd, False)` (`FD_CLOEXEC`)** on BOTH fds so `/usr/bin/ip` and `/usr/bin/resolvectl` children never inherit them!
       2. Resolves `user@<owner_uid>.service` `MainPID` (verifying `uid == owner_uid`, cgroup `user@<owner_uid>.service/init.scope`, `/proc/<mgr_pid>/exe == /usr/lib/systemd/systemd`) and pins `mgr_pidfd = os.pidfd_open(mgr_pid, 0)`.
       3. Waits (bounded up to `10s`, **without creating `oc-dns0` yet**) until `verify_upstream_peer(...)` and a length-prefixed self-check query succeed; exits non-zero without touching network links if verification never succeeds.
       4. Checks if `oc-dns0` exists: if present, requires `verify_managed_link_json()` (refusing any unrecognized `oc-dns0`!); otherwise creates `dummy` link `oc-dns0` with `alias oc-sandbox-dns`.
       5. Brings `oc-dns0` up and configures `/usr/bin/resolvectl` in strict order: `default-route oc-dns0 no`, `dnssec oc-dns0 no`, `llmnr oc-dns0 no`, `mdns oc-dns0 no`, `domain oc-dns0 ~oc-sandbox.internal`, and **last** `dns oc-dns0 127.0.0.1:15353`.
       6. Verifies `resolvectl status oc-dns0`, then sends `READY=1` to `$NOTIFY_SOCKET` (`AF_UNIX` `SOCK_DGRAM`).
       7. Serves UDP/TCP -> verified Unix socket relay while monitoring `mgr_pidfd`, `SIGTERM`/`SIGINT`, and `0.5s` upstream Unix-socket existence/ownership checks.
       8. **Route-removed-before-release shutdown:** On `SIGTERM`, `mgr_pidfd` exit, or upstream `oc-dns.sock` loss, **FIRST** runs `cleanup` (JSON-verified `/usr/bin/ip link del dev oc-dns0`) AND independently verifies `oc-dns0` is absent via `ip -j -d` **WHILE `127.0.0.1:15353` IS STILL HELD**, and **ONLY AFTER** `oc-dns0` is verified absent closes its descriptors and exits. Even on `SIGKILL`, `PID 1` continues holding `127.0.0.1:15353` in `oc-sandbox-dns-route.socket` while `ExecStopPost=cleanup` removes `oc-dns0` — and **ONLY AFTER** `oc-sandbox-dns-route.service` is completely inactive does `StopWhenUnneeded=yes` / reverse-`After=` allow `PID 1` to stop `oc-sandbox-dns-route.socket` and release `127.0.0.1:15353`!
     - **`cleanup` subcommand (`ExecStopPost`):** if `oc-dns0` exists, requires exact `verify_managed_link_json()` before `/usr/bin/ip link del dev oc-dns0` and verifies `oc-dns0` is absent afterward (refusing to delete any unrecognized interface).
- **Exact behavior across every stop, loss, restart, and rebind scenario:**
  - **Boot before login:** Neither unit is in `multi-user.target`; `oc-dns0` does not exist until user `<UID>` logs in (`WantedBy=user@<UID>.service`).
  - **Direct socket stop (`systemctl stop oc-sandbox-dns-route.socket`):** `BindsTo=oc-sandbox-dns-route.socket` + `After=oc-sandbox-dns-route.socket` forces systemd to stop `oc-sandbox-dns-route.service` (deleting & verifying `oc-dns0` is absent) **BEFORE** `PID 1` closes `127.0.0.1:15353`.
  - **User-manager loss (`user@<UID>.service` stop/crash):** `BindsTo=user@<UID>.service` + `After=oc-sandbox-dns-route.socket` + `mgr_pidfd` tear down and verify `oc-dns0` absent **BEFORE** `PID 1` stops `oc-sandbox-dns-route.socket` and releases `127.0.0.1:15353`.
  - **User-manager restart while route is active:** Stop phase removes `oc-dns0` FIRST -> releases `127.0.0.1:15353` SECOND. Start phase binds `127.0.0.1:15353` (`oc-sandbox-dns-route.socket`, `ReusePort=no`) FIRST -> verifies upstream `oc-dns.sock` (`SO_PEERCRED` + cgroup + cmdline) SECOND -> creates `oc-dns0` THIRD. If any foreign process grabbed `127.0.0.1:15353` during the restart gap, `oc-sandbox-dns-route.socket` fails to bind, `Requires=oc-sandbox-dns-route.socket` blocks service start, and `oc-dns0` is NEVER created!
  - **Manual stop and later restart of user `oc-dns.socket`:** When the user stops `oc-dns.socket`, `oc-sandbox-dns-route.service` removes `oc-dns0` (verified absent) FIRST while `PID 1` still holds `127.0.0.1:15353`, then exits (`Restart=no`) and `StopWhenUnneeded=yes` releases `oc-sandbox-dns-route.socket`. When the user later restarts `oc-dns.socket` and runs `oc-sandbox`, `oc-sandbox` detects `oc-sandbox-dns-route.service` is inactive and cleanly prompts/runs `systemctl start oc-sandbox-dns-route.service` to re-enable routing.
  - **`systemd-resolved.service` restart:** `PartOf=systemd-resolved.service` propagates restart to re-apply `resolvectl` settings on `oc-dns0` without pulling the route in at boot before login.

#### 3. Two-Phase Write-Ahead Privileged Transaction (Preserving Prior + Intended Ownership) & Receipt-Verified Teardown

Matches PRD F's two-phase write-ahead ownership receipt contract (`tools/nss_trust.py`) and preserves **BOTH** prior installed identities AND intended identities (plus per-artifact existence flags) so interrupted fresh installs, cancelled `pkexec` upgrades, and mid-stage upgrade crashes all recover deterministically without stranding retry or `-d -a` or touching foreign files:

- **Receipt path:** `$STATE/dns/route-installed.json` (`version: 2`, `0600`, inside trusted private `0700` `$STATE/dns/`, atomic temp + `fsync` + `os.replace` + `dir_fd` `fsync`, parsed with `unique_json_object`, corrupt receipt refused intact).
- **Receipt schemas:**
  - **Settled (`"state": "installed"`):**
    ```json
    {
      "version": 2,
      "state": "installed",
      "owner_uid": 1000,
      "bind_addr": "127.0.0.1",
      "bind_port": 15353,
      "link_name": "oc-dns0",
      "link_alias": "oc-sandbox-dns",
      "artifacts": {
        "nm_conf": { "path": "/etc/NetworkManager/conf.d/50-oc-sandbox-dns.conf", "sha256": "...", "existed": true },
        "helper":  { "path": "/usr/local/bin/oc-sandbox-dns-route", "sha256": "...", "existed": true },
        "socket":  { "path": "/etc/systemd/system/oc-sandbox-dns-route.socket", "sha256": "...", "existed": true },
        "unit":    { "path": "/etc/systemd/system/oc-sandbox-dns-route.service", "sha256": "...", "existed": true }
      }
    }
    ```
    *(When `/etc/NetworkManager/conf.d` does not exist, `"nm_conf"` is `{"path": null, "sha256": null, "existed": false}`.)*
  - **In-flight (`"state": "pending"`, persisted BEFORE the first privileged mutation):**
    ```json
    {
      "version": 2,
      "state": "pending",
      "operation": "install | update",
      "owner_uid": 1000,
      "bind_addr": "127.0.0.1",
      "bind_port": 15353,
      "link_name": "oc-dns0",
      "link_alias": "oc-sandbox-dns",
      "previous_artifacts": null | {
        "nm_conf": { "path": "...", "sha256": "...", "existed": true },
        "helper":  { "path": "...", "sha256": "...", "existed": true },
        "socket":  { "path": "...", "sha256": "...", "existed": true },
        "unit":    { "path": "...", "sha256": "...", "existed": true }
      },
      "intended_artifacts": {
        "nm_conf": { "path": "...", "sha256": "...", "existed_before": true },
        "helper":  { "path": "...", "sha256": "...", "existed_before": true },
        "socket":  { "path": "...", "sha256": "...", "existed_before": true },
        "unit":    { "path": "...", "sha256": "...", "existed_before": true }
      }
    }
    ```
- **Staged privileged install / update sequence:**
  1. Verify pre-routing user responder (`oc-dns.socket` + `oc-dns.sock` self-check + activated `oc-dns.service` `MainPID`).
  2. Compute exact deterministic file bytes and SHA-256 digests for `nm_conf`, `helper`, `socket`, and `unit`.
  3. **Pre-mutation validation & prior-state capture:**
     - **No existing receipt (`operation = "install"`):** `previous_artifacts = null`; require ALL target paths absent (`existed_before = false` for every artifact) and `oc-dns0` absent (refuse any pre-existing file, symlink, or link!).
     - **Existing `"installed"` receipt (`operation = "update"`):** `previous_artifacts = existing["artifacts"]`; for every artifact path, check `lstat` (refuse symlinks/non-regular files), verify any existing file matches `previous_artifacts[k].sha256`, and record exact `existed_before` booleans (refusing any tampered or unrecognized file!).
     - **Existing `"pending"` receipt (resuming after interrupted install or update):** preserve its original `operation` and original `previous_artifacts` (never discarding `previous_artifacts`!); for every artifact path that exists on disk, require regular non-symlink file matching **EITHER** `previous_artifacts[k].sha256` **OR** prior `intended_artifacts[k].sha256` (refusing any tampered/unrecognized file!).
  4. **Write-ahead pending commit (BEFORE the first privileged system mutation):** Atomically persist `$STATE/dns/route-installed.json` with `"state": "pending"`, `"operation"`, `"previous_artifacts"`, and `"intended_artifacts"` (temp + `fsync` + `os.replace` + `dir_fd` `fsync`).
  5. **Execute staged privileged transaction (`pkexec` / `sudo`, running a single self-contained privileged Python `-I` script so in-transaction rollback requires no second auth prompt):**
     - Before overwriting any existing artifact `k`, re-verify its `lstat` + SHA-256 against `previous_artifacts[k]` (or prior `intended_artifacts[k]` on retry) and snapshot its verified prior bytes in memory so rollback can restore exact prior bytes on update failure!
     - **Stage 1:** Write `nm_conf` atomically (`O_NOFOLLOW`, `0644`, if NM conf.d exists) + `systemctl reload NetworkManager` (if active).
     - **Stage 2:** Write `helper` (`0755`), `socket` (`0644`), and `unit` (`0644`) atomically (`O_NOFOLLOW`) + `systemctl daemon-reload`.
     - **Stage 3:** Enable and start/restart `oc-sandbox-dns-route.service` (`systemctl enable --now` on install; `systemctl enable` + `systemctl restart` on update so route + socket cleanly re-bind).
     - **Stage 4:** Independently verify `oc-sandbox-dns-route.service` is `active`, `oc-sandbox-dns-route.socket` is `active`, exact JSON `ip -j -d link show dev oc-dns0` (`dummy` + `ifalias == "oc-sandbox-dns"`), and `resolvectl status oc-dns0` (`Default Route: no`, `DNS Domain: ~oc-sandbox.internal`, `DNS Servers: 127.0.0.1:15353`).
  6. **Failure & verified rollback / recovery at ANY stage (cancelled `pkexec`, Stages 1–4, or abrupt mid-transaction kill):**
     - **Fresh install (`previous_artifacts == null`):** Rollback stops `oc-sandbox-dns-route.service` FIRST -> verifies `oc-dns0` absent -> stops/disables `oc-sandbox-dns-route.socket` SECOND -> removes only `intended_artifacts`-SHA-256-matched files -> `daemon-reload` + NM reload. Host post-check: if ALL recorded paths and `oc-dns0` are verified absent, delete the `"pending"` receipt and surface the error; if ANY artifact or `oc-dns0` remains, **RETAIN** the `"pending"` receipt so retry or `-d -a` recovers deterministically.
     - **Update from prior installed version (`previous_artifacts != null`):**
       - On Stage 1–4 failure, in-transaction rollback restores every modified artifact whose `existed_before == true` back to its exact verified `previous_artifacts[k]` bytes, deletes any newly added artifact where `existed_before == false` (verifying `intended_artifacts[k].sha256` first), runs `daemon-reload` + NM reload, and restores the prior service state.
       - Back on the host side (covering cancelled `pkexec` auth, in-transaction rollback, AND abrupt mid-stage kill):
         - If EVERY artifact on disk is independently verified to match `previous_artifacts` (`existed == true` -> regular non-symlink with exact `previous_artifacts[k].sha256`; `existed == false` -> absent): atomically **restore** `$STATE/dns/route-installed.json` back to `"state": "installed"` with `previous_artifacts` (NEVER deleting the receipt while the prior version remains installed!) and surface the update error.
         - Otherwise (partial mixed old+new state after crash or failed rollback): **RETAIN** the `"pending"` receipt with BOTH `previous_artifacts` AND `intended_artifacts` intact so BOTH a subsequent install/update retry AND `-d -a` recognize all owned old/new artifacts while still refusing any externally tampered file!
  7. **Commit on Stage 4 verification success:** Atomically promote `$STATE/dns/route-installed.json` from `"state": "pending"` to `"state": "installed"` with `artifacts` set from the committed `intended_artifacts` (`existed: true` for installed paths). If `dir_fd` `fsync` fails after `os.replace` has committed `"installed"`, the on-disk state is `"installed"` (valid); if `os.replace` fails before commit, `"pending"` (with both `previous_artifacts` + `intended_artifacts`) remains safely recoverable by retry or `-d -a`.
- **Receipt-verified teardown on `-d -a`:**
  1. Load and strictly validate `$STATE/dns/route-installed.json` (accepting BOTH `"installed"` and `"pending"` receipts; if absent, verify all target paths and `oc-dns0` are absent before skipping; refuse if corrupt).
  2. For every recorded artifact path (union of `artifacts` or `previous_artifacts` + `intended_artifacts`) that exists on disk: verify `lstat` is a regular file (never a symlink) AND its SHA-256 matches an owned hash in the receipt (`artifacts[k]` for `"installed"`, or `{previous_artifacts[k], intended_artifacts[k]}` for `"pending"`); on mismatch, **refuse** to delete the modified file, retain the receipt, and report incomplete cleanup!
  3. Run privileged teardown (`pkexec` / `sudo`) in strict route-before-release order:
     - Stop `oc-sandbox-dns-route.service` FIRST (with exact JSON `oc-dns0` check) and **independently verify `oc-dns0` is absent**!
     - ONLY AFTER `oc-dns0` is verified absent: disable & stop `oc-sandbox-dns-route.socket` (releasing `127.0.0.1:15353`), remove the verified system files, run `systemctl daemon-reload`, and reload NetworkManager if active.
  4. Independently verify `oc-sandbox-dns-route.service`, `oc-sandbox-dns-route.socket`, `/usr/local/bin/oc-sandbox-dns-route`, `50-oc-sandbox-dns.conf`, and `oc-dns0` are ALL absent BEFORE removing `$STATE/dns/route-installed.json` and stopping/removing user `oc-dns.socket`, `oc-dns.service`, and `~/.local/bin/oc-dns`. Retain receipt and fail with incomplete-cleanup diagnostic on any error or mismatch.
- **SELinux live acceptance verification note:** PR-D3 live acceptance will empirically verify under enforcing SELinux that (a) `systemd_resolved_t` can query `127.0.0.1:15353` (UDP/TCP), and (b) `init_t` executing `/usr/local/bin/oc-sandbox-dns-route` (`bin_t`) can connect to `/run/user/<UID>/oc-sandbox/oc-dns.sock` (`user_tmp_t`), inspect `SO_PEERCRED` peer `/proc/<peer_pid>/{cgroup,exe,cmdline}` and `user@<UID>.service` `MainPID` `/proc/<mgr_pid>/{cgroup,exe}`, and run `/usr/bin/ip` + `/usr/bin/resolvectl` with zero AVC denials (adding a minimal audited CIL policy module only if enforcing SELinux blocks any of these operations).

#### 4. Strict RFC 1035 / EDNS0 / Framing & Fail-Closed Inventory (`tools/oc_dns.py`)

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

handle_framed_stream(conn):
  # Used for both AF_UNIX (oc-dns.sock, after SO_PEERCRED check) and standalone TCP test mode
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
- **Route strictly removed BEFORE listener release (zero unbound-port window):** `PID 1` holds `127.0.0.1:15353` (`oc-sandbox-dns-route.socket`, `ReusePort=no`, `StopWhenUnneeded=yes`) from BEFORE `oc-dns0` is created until AFTER `oc-sandbox-dns-route.service` (`After=oc-sandbox-dns-route.socket`, `ExecStopPost=cleanup`) has deleted and verified `oc-dns0` is absent. Neither unit is in `multi-user.target`; both bind to `user@<UID>.service`, and the unprivileged user responder listens ONLY on private `0700`/`0600` `/run/user/<UID>/oc-sandbox/oc-dns.sock` verified via `SO_PEERCRED` + cgroup + exact `cmdline`. Every forwarded port on `127.0.1.N` remains local-loopback reachable by local users (single-user workstation trust boundary noted in `prd_d1.md`).
- **No host DNS breakage or amplification:** Dedicated `oc-dns0` link sets `DefaultRoute=no`, `DNSSEC=no`, `LLMNR=no`, `MulticastDNS=no`, and `Domains=~oc-sandbox.internal` BEFORE `DNS=127.0.0.1:15353`, after reloading NetworkManager for unmanaged-device exclusion. `oc-dns` ignores `QR=1`, returns 12-byte zero-question `FORMERR`/`NOTIMP`, rejects out-of-zone queries (`REFUSED`, `RA=0`), caps packet size at `512` bytes, and bounds workers & requests per connection; `oc-sandbox-dns-route` does zero DNS parsing as root.
- **Two-phase write-ahead privileged setup preserving prior + intended ownership:** A `"pending"` receipt recording BOTH `previous_artifacts` AND `intended_artifacts` (plus `existed` / `existed_before` flags) is durably persisted before the first system mutation; cancelled auth or rollback restores `"installed"` with `previous_artifacts` on updates (or clears `"pending"` on fresh install), while mid-stage crash / rollback failure retains `"pending"` so both retry and `-d -a` recover deterministically without overwriting or deleting unrecognized/tampered files or interfaces.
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
     - Split host-userns + `podman unshare` `ensure_netfilter`: `/proc/self/uid_map` `0 -> host_uid` verification, inner-UID `0` `O_NOFOLLOW` `netns` walk accepting `/run/user/<uid>` `0o700` + `netns` `0o755` (`(mode & 0o022) == 0`, rejecting `0o775`/`0o777`), `pidfd`+`netns_fd` pinning, failing closed on `nft -f -` rc != 0, `nft -s list ruleset` rc != 0, empty stdout, throwaway netns mismatch, `pidfd` exit, netns inode drift, or Phase 3 post-check `pasta`/`infra` drift.
     - `release_addr` refusing to release while pod still exists, cleaning `addrs.json` + `pasta-<pod>.conf` once pod is gone.
   - `tests/security.sh` (stubbed): verifies `pm_pod` scopes `CONTAINERS_CONF_OVERRIDE` strictly to agent-pod calls (including final `exec` at `oc-sandbox:3271`, never `safe_run`/builds), infra-only start `pm_pod start "$INFRA_ID"` (verifying sidecars `$CHROME`/`$PGC`/`$DINDC` are NOT started before `ensure_netfilter` + `verify_pasta` or when `-p`/`-D` are omitted!), fail-closed `pod stop` on mismatch, `-x` attach verification refusing mismatch, **cold legacy `v1` pod migration without `-P`** (recreated when stopped; refused when agent or relay is running), host invocation via `"${H[@]}"`, `-l` output formatting, and `-d` cleanup.
   - `tests/parallel.sh` (real host via `python3 tests/parallel-isolated.py --run`): two concurrent pods with `127.0.0.1`-bound apps on the same internal port — each answers ONLY on its own `127.0.1.N` address; `9222`, `5432`, `8401`, and `8416` refused on `127.0.1.N` (with positive control) while reachable in-pod on `127.0.0.1`; nothing answers on host LAN IP or `127.0.0.1`; sibling `127.0.1.M` connection inside pod A is rejected (no self-redirect); `pod stop` + `start` re-applies and verifies `nft` + `pasta` while keeping the pod's `127.0.1.N`; deliberate ruleset mismatch is detected and refused (including on `-x` attach); `127.0.0.1`-only Postgres/Chromium listener invariant checked; `-l` shows address and hostname.
3. **PR-D3 (DNS Responder + Route-Before-Release Split-DNS Acceptance):**
   - `tests/test_oc_dns.py` (**100.0% statement & branch coverage**):
     - Strict RFC 1035 parser: malformed/truncated packets, `ancount`/`nscount != 0`, `arcount > 1`, trailing bytes, query compression pointers -> 12-byte zero-question `FORMERR`; `QR=1` silent drop; `OPCODE != 0` -> 12-byte `NOTIMP`; `QCLASS != IN` -> `REFUSED`; strict single-OPT validation (`NAME=0`, `TYPE=41`, exact `RDLENGTH`, zero trailing bytes, no OPT echo).
     - Exact `valid_instance()` zone matching (`oc-sandbox.internal` -> default; valid `<inst>.oc-sandbox.internal` case-insensitive; `default.oc-sandbox.internal`, reserved names, `relay-1`, >24 chars, multi-label subdomains -> `NXDOMAIN`; out-of-zone -> `REFUSED` with `RA=0`).
     - `A` answer `TTL=1`, `AAAA`/`HTTPS` `NOERROR` NODATA + SOA for running instance, `NXDOMAIN` for stopped/absent instance.
     - Fail-closed `PodInventory`: legacy running `v1` pod without `oc.addr` skipped cleanly (`NXDOMAIN`, does not break `v2` pods); `v2|` pod missing `oc.addr`, mismatched canonical `(pod_name, oc.instance)`, duplicate `oc.instance`, duplicate `oc.addr`, invalid `oc.addr`, or Podman error/timeout -> `SERVFAIL`.
     - Cache TTL + `MIN_REFRESH_INTERVAL` rate limiting; `SD_LISTEN_FDS` adoption, `os.set_inheritable(fd, False)` (`FD_CLOEXEC`) enforcement on BOTH `oc_dns.py` and `oc-sandbox-dns-route`; `SO_PEERCRED` + exact `cmdline` + cgroup + script-path trust verification; non-loopback bind refusal; UDP/TCP/Unix framing (`12..512`, `MAX_TCP_REQUESTS_PER_CONN`, bounded concurrency).
     - Exact JSON `ip -j -d` verifier (rejecting prefix-spoofed alias `oc-sandbox-dns-other` and non-dummy interface whose alias contains `" dummy "` / `"alias oc-sandbox-dns"`).
     - **Controlled stop-and-rebind ordering & lifetime regressions (`oc-sandbox-dns-route`):**
       - Verifies `127.0.0.1:15353` remains reserved (`EADDRINUSE` on bind attempt) throughout stop/shutdown UNTIL AFTER `oc-dns0` is verified absent via `ip -j -d`.
       - Verifies that if a foreign process binds `127.0.0.1:15353` after teardown and before restart/rebind, `oc-sandbox-dns-route.socket` fails to bind and `oc-dns0` is NEVER created.
       - Verifies immediate `oc-dns0` teardown before port release on user-manager loss (`mgr_pidfd` exit), user-manager restart while route is active, `oc-dns.socket` stop while user manager is running, and upstream `SO_PEERCRED`/cgroup/cmdline mismatch.
     - **Two-phase write-ahead privileged transaction regressions (BOTH fresh install AND upgrade from an already-installed prior version):**
       - Fresh install: failure injected at cancelled `pkexec`, Stage 1, Stage 2, Stage 3, Stage 4, and mid-stage crash; tests BOTH rollback-succeeds (pending receipt cleared after verified absence) AND rollback-fails (pending receipt retained, retry and `-d -a` recover, tampered file refused).
       - **Upgrade from already-installed prior version (`previous_artifacts != null`):** interruption injected at **EVERY stage** (cancelled `pkexec`, Stage 1 NM conf/reload, Stage 2 helper/socket/unit/daemon-reload, Stage 3 enable/restart, Stage 4 verify, and mid-stage crash leaving mixed old+new files on disk); verifies (a) cancelled auth and clean rollback restore exact `previous_artifacts` bytes and restore `"state": "installed"` with `previous_artifacts`, (b) partial/unrolled-back crash retains `"state": "pending"` with BOTH `previous_artifacts` AND `intended_artifacts` + `existed_before` flags, (c) subsequent retry and `-d -a` both recover cleanly from mixed old+new files, and (d) any externally tampered file matching neither prior nor intended hash is refused intact.
   - `tests/security.sh` (stubbed): private Unix socket activation unit install outside sandbox (without no-op/conflicting `systemd --user` directives), unprivileged pre-routing self-check + activated `oc-dns.service` `MainPID` verification (never touching `/proc/<mgr_pid>/fd`), refusal on unrecognized `oc-dns0` or modified system files, NetworkManager reload ordering, `-d` keeping `oc-dns.socket` active while route exists, manual `oc-dns.socket` stop/restart route reactivation, and `-d -a` receipt-verified teardown (for both `"installed"` and `"pending"` receipts, fresh and upgrade) stopping service -> verifying `oc-dns0` absent -> stopping socket -> removing verified files -> clearing receipt -> stopping user units, retaining receipt on mismatch/failure.
   - `tests/parallel.sh` (real host): two pods on the same internal port reached by `http://<inst>.oc-sandbox.internal:<port>` from BOTH host and each pod's Chromium; `default.oc-sandbox.internal` returns `NXDOMAIN`; name disappears (`NXDOMAIN`) after `-d` and after `podman pod kill`; controlled stop/rebind ordering, user-manager loss/restart simulation, and SELinux enforcing AVC-free verification.
4. **Merge Gates for every implementation PR:** `bash -n`, `shellcheck 0.9.0` (`tools/ci/toolchain.py`), `git diff --check`, 100.0% stmt+branch coverage (`tools/ci/core_coverage.py`), real-Podman `tests/security.sh`, real-host `python3 tests/parallel-isolated.py --run`, hosted CI + CodeQL + SonarCloud `OK` (`0` violations, CogC `<= 15`), and reciprocal Security + General CLEAR from both independent reviewers.
