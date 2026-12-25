#!/usr/bin/env python3
"""Per-instance loopback address allocator, pasta override writer, and dual-layer netfilter verifier."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import select
import shlex
import stat
import subprocess
import sys
import tempfile
from typing import Any

def _check_tools_pycache(tools_dir: Path) -> None:
    cache_dir = tools_dir / "__pycache__"
    try:
        info = cache_dir.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(info.st_mode):
        print("oc-sandbox: refusing to start due to an unsafe cache path in tools.", file=sys.stderr)
        raise SystemExit(1)
    text = str(cache_dir)
    if (cache_dir.name != "__pycache__" or not cache_dir.is_absolute() or ".." in cache_dir.parts
            or any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in text)):
        print("oc-sandbox: refusing to start due to an unverified Python bytecode cache.", file=sys.stderr)
        raise SystemExit(1)
    print(
        f"oc-sandbox: refusing to start because an unverified Python bytecode cache exists: {text}\n"
        f"oc-sandbox: cached .pyc files are not verified against source and could run stale or modified code.\n"
        f"oc-sandbox: remove only that cache directory and retry: rm -r -- {shlex.quote(text)}",
        file=sys.stderr,
    )
    raise SystemExit(1)


_check_tools_pycache(Path(__file__).resolve().parent)

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from tools import host_tools  # noqa: E402


ADDR_PREFIX = "127.0.1."
ADDR_MIN_HOST = 2
ADDR_MAX_HOST = 254
MANDATORY_EXCLUDED_PORTS = frozenset({5432, 9222, *range(8401, 8417)})
FORBIDDEN_PUBLISHED_POD_PORTS = frozenset({9222, *range(8401, 8417)})
DEFAULT_HOST_SERVICE_EXCLUDED_PORTS = frozenset({1716, 3389, 5355})
RESERVED_NAMES = frozenset({
    "agent",
    "chromium",
    "chrome",
    "postgres",
    "pg",
    "dind",
    "home",
    "openai-relay",
    "openai-home",
    "relay",
})
INSTANCE_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,22}[a-z0-9])?$")
RELAY_NAME_RE = re.compile(r"^relay(?:-\d+)?$", re.ASCII)
LOOPBACK_ADDR_RE = re.compile(
    r"^127\.0\.1\.([2-9]|[1-9]\d|1\d{2}|2[0-4]\d|25[0-4])$",
    re.ASCII,
)
DNS_SUFFIX = "oc-sandbox.internal"
ADDR_RECORD_VERSION = 1
ADDR_RECORD_FILE = "addrs.json"
ADDR_LOCK_FILE = "addr.lock"
ADDR_RECORD_LIMIT = 262_144
PODMAN_STDOUT_LIMIT = 1_048_576
PODMAN_TIMEOUT = 10.0
NFT_TIMEOUT = 15.0

PODMAN_BIN = "/usr/bin/podman"
NSENTER_BIN = "/usr/bin/nsenter"
NFT_BIN = "/usr/bin/nft"
UNSHARE_BIN = "/usr/bin/unshare"
SH_BIN = "/usr/bin/sh"
PYTHON_BIN = "/usr/bin/python3"
TRUSTED_PASTA_EXES = frozenset({
    "/usr/bin/pasta",
    "/usr/bin/pasta.avx2",
    "/usr/sbin/pasta",
    "/usr/sbin/pasta.avx2",
})
TRUSTED_PASTA_NAMES = frozenset({"pasta", "pasta.avx2"})
PROC_ROOT = Path("/proc")
RUN_USER_ROOT = Path("/run/user")
NETNS_DIR_NAME = "netns"

STATE_BOUND = "bound"
STATE_RESERVED = "reserved"
LABEL_SANDBOX = "oc.sandbox"
LABEL_INSTANCE = "oc.instance"
LABEL_ADDR = "oc.addr"
LABEL_PODCFG = "oc.podcfg"
FLAG_HOST_LO = "--host-lo-to-ns-lo"
FLAG_NO_MAP_GW = "--no-map-gw"
FLAG_NETNS = "--netns"
FLAG_NONE = "none"
SHORT_BOOL_FLAGS = frozenset({"d", "q", "f", "4", "6"})
SHORT_VALUE_FLAGS = frozenset({
    "l", "I", "P", "m", "a", "n", "M", "g", "i", "o", "D", "S", "H",
})
SHORT_FWD_FLAGS = frozenset({"t", "T", "u", "U"})
LONG_BOOL_FLAGS = frozenset({
    "--debug",
    "--trace",
    "--quiet",
    "--foreground",
    "--dhcp-dns",
    "--dhcp-search",
    "--no-udp",
    "--no-icmp",
    "--no-dhcp",
    "--no-ndp",
    "--no-dhcpv6",
    "--no-ra",
    FLAG_NO_MAP_GW,
    "--chroot-fallback",
    "--ipv4-only",
    "--ipv6-only",
    FLAG_HOST_LO,
    "--no-netns-quit",
    "--no-pidns",
    "--config-net",
    "--no-copy-routes",
    "--no-copy-addrs",
})
LONG_VALUE_FLAGS = frozenset({
    "--stats",
    "--log-file",
    "--log-size",
    "--ns-ifname",
    "--pid",
    "--mtu",
    "--address",
    "--netmask",
    "--mac-addr",
    "--gateway",
    "--interface",
    "--outbound",
    "--outbound-if4",
    "--outbound-if6",
    "--dns",
    "--search",
    "--hostname",
    "--fqdn",
    "--dns-forward",
    "--dns-host",
    "--map-guest-addr",
    "--userns",
    "--ns-mac-addr",
})
LONG_FWD_FLAGS = {
    "--tcp-ports": "t",
    "--tcp-ns": "T",
    "--udp-ports": "u",
    "--udp-ns": "U",
    FLAG_NETNS: NETNS_DIR_NAME,
}
CLEAN_ENV_KEYS = ("HOME", "XDG_RUNTIME_DIR", "XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME")
_MSG_EXCL_LABEL = "excluded port"
_MSG_NS_NET = "net"
_KEY_STATE = "state"
_KEY_ENTRIES = "entries"
_KEY_VERSION = "version"
_KEY_OWNER_PID = "owner_pid"
_KEY_OWNER_STARTTIME = "owner_starttime"
_INST_DEFAULT = "default"
_ENC_UTF8 = "utf-8"
_ENC_ASCII = "ascii"
_PROC_STATUS = "status"
_ERR_REPLACE = "replace"


class NetError(RuntimeError):
    """Base error for per-instance loopback networking."""


class NetValidationError(NetError):
    """Invalid instance, pod, port, address, or state schema."""


class NetConflictError(NetError):
    """Conflicting live reservation, pod address, or lock state."""


class NetCapacityError(NetError):
    """All 253 loopback slots in 127.0.1.2..254 are occupied."""


class NetVerifyError(NetError):
    """Fail-closed pasta or netfilter verification error."""


@dataclass(frozen=True)
class PastaFlags:
    tcp_ports: tuple[str, ...]
    tcp_ns: tuple[str, ...]
    udp_ports: tuple[str, ...]
    udp_ns: tuple[str, ...]
    netns: tuple[str, ...]
    host_lo_to_ns_lo: bool
    no_map_gw: bool


@dataclass(frozen=True)
class PodRecord:
    name: str
    instance: str
    addr: str | None
    podcfg: str
    status: str


@dataclass(frozen=True)
class PastaCheckSpec:
    sandbox_key: str
    addr: str
    excluded_ports: tuple[int, ...]
    expected_ports: tuple[tuple[int, int], ...] = ()
    proc_root: Path = PROC_ROOT
    run_user_root: Path = RUN_USER_ROOT
    sb_roots: tuple[Path, ...] = ()
    euid: int | None = None
    trusted_exes: frozenset[str] = TRUSTED_PASTA_EXES
    exe_owner_uid: int = 0


@dataclass(frozen=True)
class NetfilterSpec:
    infra_pid: int
    sandbox_key: str
    addr: str
    excluded_ports: tuple[int, ...]
    expected_ports: tuple[tuple[int, int], ...] = ()
    sb_roots: tuple[Path, ...] = ()
    proc_root: Path = PROC_ROOT
    run_user_root: Path = RUN_USER_ROOT
    euid: int | None = None
    trusted_exes: frozenset[str] = TRUSTED_PASTA_EXES
    exe_owner_uid: int = 0


@dataclass(frozen=True)
class UnshareApplySpec:
    infra_pid: int
    expected_infra_starttime: int
    expected_host_uid: int
    sandbox_key: str
    expected_netns_dev: int
    expected_netns_ino: int
    addr: str
    excluded_ports: tuple[int, ...]
    proc_root: Path = PROC_ROOT
    run_user_root: Path = RUN_USER_ROOT
    inner_uid: int = 0


@dataclass(frozen=True)
class AllocContext:
    net_state_dir: Path
    pod_name: str
    instance_label: str
    sandbox_home: Path
    base_env: Mapping[str, str]
    owner_pid: int
    owner_starttime: int
    lock_holder_pid: int | None = None
    proc_root: Path = PROC_ROOT
    podman_bin: str = PODMAN_BIN


def is_valid_named_instance(name: str) -> bool:
    if not isinstance(name, str) or name == _INST_DEFAULT:
        return False
    if not INSTANCE_NAME_RE.fullmatch(name):
        return False
    return name not in RESERVED_NAMES and not bool(RELAY_NAME_RE.fullmatch(name))


def validate_pod_and_instance(pod_name: str, instance_label: str) -> None:
    if instance_label == _INST_DEFAULT:
        if pod_name != "oc":
            raise NetValidationError(f"default instance must use pod 'oc', got {pod_name!r}")
        return
    if not is_valid_named_instance(instance_label):
        raise NetValidationError(f"invalid instance name: {instance_label!r}")
    if pod_name != f"oc-{instance_label}":
        raise NetValidationError(
            f"pod {pod_name!r} does not match canonical instance {instance_label!r}"
        )


def validate_pod_name(pod_name: str) -> str:
    if pod_name == "oc":
        return _INST_DEFAULT
    if pod_name.startswith("oc-") and is_valid_named_instance(pod_name[3:]):
        return pod_name[3:]
    raise NetValidationError(f"invalid pod name: {pod_name!r}")


def validate_instance_hostname(instance_label: str) -> str:
    if instance_label == _INST_DEFAULT:
        return DNS_SUFFIX
    if not is_valid_named_instance(instance_label):
        raise NetValidationError(f"invalid instance name: {instance_label!r}")
    return f"{instance_label}.{DNS_SUFFIX}"


def parse_loopback_addr(addr: Any) -> int:
    if not isinstance(addr, str):
        raise NetValidationError(f"invalid loopback address: {addr!r}")
    match = LOOPBACK_ADDR_RE.fullmatch(addr)
    if not match:
        raise NetValidationError(f"loopback address out of range 127.0.1.2..254: {addr!r}")
    return int(match.group(1))


def _is_ascii_digits(value: str) -> bool:
    return bool(value) and value.isascii() and value.isdigit()


def _is_canonical_port_token(value: str) -> bool:
    return _is_ascii_digits(value) and not value.startswith("0")


def parse_port_int(value: Any, label: str = "port") -> int:
    if type(value) is not int or not (1 <= value <= 65535):
        raise NetValidationError(f"invalid {label}: {value!r}")
    return value


def parse_host_excluded_ports(raw: str | None) -> tuple[int, ...]:
    if raw is None:
        return tuple(sorted(DEFAULT_HOST_SERVICE_EXCLUDED_PORTS))
    stripped = raw.strip()
    if not stripped or stripped.lower() == FLAG_NONE:
        return ()
    parsed: set[int] = set()
    for token in stripped.split(","):
        item = token.strip()
        if not _is_canonical_port_token(item):
            raise NetValidationError(f"invalid host excluded port token: {item!r}")
        parsed.add(parse_port_int(int(item), _MSG_EXCL_LABEL))
    return tuple(sorted(parsed))


def parse_resolved_excluded_ports(raw: str) -> tuple[int, ...]:
    if not isinstance(raw, str) or not raw:
        raise NetValidationError("resolved excluded port list must be non-empty")
    parsed: set[int] = set()
    for token in raw.split(","):
        if not _is_canonical_port_token(token):
            raise NetValidationError(f"invalid resolved excluded port token: {token!r}")
        port = parse_port_int(int(token), _MSG_EXCL_LABEL)
        if port in parsed:
            raise NetValidationError(f"duplicate resolved excluded port: {port}")
        parsed.add(port)
    return tuple(_require_mandatory_excluded(sorted(parsed)))


def build_excluded_ports(
    extra_ports: Sequence[int] = DEFAULT_HOST_SERVICE_EXCLUDED_PORTS,
) -> tuple[int, ...]:
    ports = set(MANDATORY_EXCLUDED_PORTS)
    for port in extra_ports:
        ports.add(parse_port_int(port, _MSG_EXCL_LABEL))
    return tuple(sorted(ports))


def coalesce_port_ranges(ports: Sequence[int]) -> list[str]:
    if not ports:
        return []
    ordered = sorted({parse_port_int(p, _MSG_EXCL_LABEL) for p in ports})
    ranges: list[str] = []
    start = prev = ordered[0]
    for port in ordered[1:]:
        if port == prev + 1:
            prev = port
            continue
        ranges.append(f"{start}" if start == prev else f"{start}-{prev}")
        start = prev = port
    ranges.append(f"{start}" if start == prev else f"{start}-{prev}")
    return ranges


def _require_mandatory_excluded(excluded_ports: Sequence[int]) -> list[int]:
    excl_set = {parse_port_int(p, _MSG_EXCL_LABEL) for p in excluded_ports}
    if not MANDATORY_EXCLUDED_PORTS.issubset(excl_set):
        raise NetValidationError("excluded_ports must include all mandatory sensitive ports")
    return sorted(excl_set)


def pasta_spec(addr: str, excluded_ports: Sequence[int]) -> str:
    parse_loopback_addr(addr)
    ordered = _require_mandatory_excluded(excluded_ports)
    excl_items = "".join(f"~{item}," for item in coalesce_port_ranges(ordered))
    return f"{addr}/{excl_items}auto"


def render_nft_rules(addr: str, excluded_ports: Sequence[int]) -> str:
    parse_loopback_addr(addr)
    ordered = _require_mandatory_excluded(excluded_ports)
    port_set = ", ".join(coalesce_port_ranges(ordered))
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


def parse_expected_ports(specs: Sequence[str]) -> tuple[tuple[int, int], ...]:
    pairs: list[tuple[int, int]] = []
    for raw in specs:
        item = raw.strip()
        parts = item.split(":")
        if (
            len(parts) != 2
            or not _is_canonical_port_token(parts[0])
            or not _is_canonical_port_token(parts[1])
        ):
            raise NetValidationError(f"invalid expected port mapping: {raw!r}")
        hp = parse_port_int(int(parts[0]), "host port")
        cp = parse_port_int(int(parts[1]), "container port")
        if cp in FORBIDDEN_PUBLISHED_POD_PORTS:
            raise NetValidationError(f"refusing forbidden published pod port: {cp}")
        pairs.append((hp, cp))
    return tuple(pairs)


def parse_ports_csv(raw: str) -> tuple[tuple[int, int], ...]:
    if raw == "":
        return ()
    return parse_expected_ports(raw.split(","))


def _fsync_dir(directory: Path) -> None:
    dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def atomic_write_private(target: Path, payload: bytes, mode: int = 0o600) -> None:
    parent = target.parent
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    _fsync_dir(parent)


def _clean_host_env(base_env: Mapping[str, str]) -> dict[str, str]:
    env = {"PATH": "/usr/bin:/bin"}
    for key in CLEAN_ENV_KEYS:
        val = base_env.get(key)
        if val and not host_tools.has_control_chars(val):
            env[key] = val
    return env


def _parse_pod_labels(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        raise NetConflictError("podman pod ls returned non-object Labels")
    return {k: v for k, v in raw.items() if isinstance(k, str) and isinstance(v, str)}


def _parse_one_pod(item: Any) -> PodRecord | None:
    if not isinstance(item, dict):
        raise NetConflictError("podman pod ls returned non-object pod entry")
    labels = _parse_pod_labels(item.get("Labels", {}))
    if labels.get(LABEL_SANDBOX) != "1":
        return None
    name = item.get("Name")
    status = item.get("Status")
    if not isinstance(name, str) or not isinstance(status, str):
        raise NetConflictError("podman pod ls returned malformed Name/Status")
    inst = labels.get(LABEL_INSTANCE, "")
    try:
        validate_pod_and_instance(name, inst)
    except NetValidationError as exc:
        raise NetConflictError(str(exc)) from exc
    podcfg = labels.get(LABEL_PODCFG, "")
    raw_addr = labels.get(LABEL_ADDR)
    if not raw_addr:
        if podcfg.startswith("v2|"):
            raise NetConflictError(f"v2 pod {name!r} is missing required {LABEL_ADDR} label")
        return PodRecord(name=name, instance=inst, addr=None, podcfg=podcfg, status=status)
    try:
        parse_loopback_addr(raw_addr)
    except NetValidationError as exc:
        raise NetConflictError(f"pod {name!r} has invalid {LABEL_ADDR}: {raw_addr!r}") from exc
    return PodRecord(name=name, instance=inst, addr=raw_addr, podcfg=podcfg, status=status)


def _index_pods(parsed: list[Any]) -> dict[str, PodRecord]:
    pods: dict[str, PodRecord] = {}
    seen_addrs: dict[str, str] = {}
    for entry in parsed:
        rec = _parse_one_pod(entry)
        if rec is None:
            continue
        if rec.name in pods:
            raise NetConflictError(f"duplicate pod name in inventory: {rec.name!r}")
        if rec.addr is not None:
            if rec.addr in seen_addrs:
                raise NetConflictError(
                    f"duplicate address {rec.addr} claimed by {seen_addrs[rec.addr]!r} and {rec.name!r}"
                )
            seen_addrs[rec.addr] = rec.name
        pods[rec.name] = rec
    return pods


def query_sandbox_pods(
    base_env: Mapping[str, str],
    *,
    podman_bin: str = PODMAN_BIN,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
) -> dict[str, PodRecord]:
    argv = [podman_bin, "pod", "ls", "--filter", f"label={LABEL_SANDBOX}=1", "--format", "json"]
    try:
        res = runner(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=PODMAN_TIMEOUT,
            env=_clean_host_env(base_env),
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise NetConflictError(f"failed to query podman pods: {exc}") from exc
    if res.returncode != 0:
        err = res.stderr.decode(_ENC_UTF8, _ERR_REPLACE).strip()
        raise NetConflictError(f"podman pod ls failed (rc={res.returncode}): {err}")
    if len(res.stdout) > PODMAN_STDOUT_LIMIT:
        raise NetConflictError("podman pod ls output exceeded size limit")
    try:
        raw_text = res.stdout.decode(_ENC_UTF8, "strict")
    except UnicodeDecodeError as exc:
        raise NetConflictError(f"invalid podman pod ls UTF-8: {exc}") from exc
    if not raw_text.strip():
        return {}
    try:
        parsed = json.loads(raw_text, object_pairs_hook=host_tools.unique_json_object)
    except ValueError as exc:
        raise NetConflictError(f"invalid podman pod ls JSON: {exc}") from exc
    if not isinstance(parsed, list):
        raise NetConflictError("podman pod ls JSON must be a list")
    return _index_pods(parsed)


def read_proc_euid(status_path: Path) -> int:
    try:
        text = status_path.read_text(encoding=_ENC_ASCII)
    except (OSError, UnicodeDecodeError) as exc:
        raise NetVerifyError(f"cannot read {status_path}: {exc}") from exc
    for line in text.splitlines():
        if line.startswith("Uid:"):
            fields = line.split()
            if len(fields) >= 3 and _is_ascii_digits(fields[2]):
                return int(fields[2])
            break
    raise NetVerifyError(f"missing Uid line in {status_path}")


def read_proc_starttime(stat_path: Path) -> int:
    try:
        text = stat_path.read_text(encoding=_ENC_ASCII)
    except (OSError, UnicodeDecodeError) as exc:
        raise NetVerifyError(f"failed to read {stat_path}: {exc}") from exc
    _, sep, after = text.rpartition(") ")
    if not sep:
        raise NetVerifyError(f"malformed proc stat: {stat_path}")
    fields = after.split()
    if len(fields) < 20 or not _is_ascii_digits(fields[19]):
        raise NetVerifyError(f"missing starttime in {stat_path}")
    return int(fields[19])


def is_process_alive(
    pid: int,
    expected_starttime: int,
    expected_euid: int,
    *,
    proc_root: Path = PROC_ROOT,
) -> bool:
    if pid <= 1:
        return False
    proc_dir = proc_root / str(pid)
    try:
        return (
            read_proc_euid(proc_dir / _PROC_STATUS) == expected_euid
            and read_proc_starttime(proc_dir / "stat") == expected_starttime
        )
    except NetVerifyError:
        return False


def _has_flock_lock(info_text: str, inode: int, pid: int) -> bool:
    pid_str = str(pid)
    ino_str = str(inode)
    for line in info_text.splitlines():
        fields = line.split()
        if (
            len(fields) >= 8
            and fields[0] == "lock:"
            and fields[2:6] == ["FLOCK", "ADVISORY", "WRITE", pid_str]
            and fields[6].rsplit(":", 1)[-1] == ino_str
        ):
            return True
    return False


def _fd_matches_lock(proc_dir: Path, entry: os.DirEntry[str], lock_stat: os.stat_result, holder_pid: int) -> bool:
    if not _is_ascii_digits(entry.name):
        return False
    try:
        fd_stat = os.stat(entry.path)
        if (fd_stat.st_dev, fd_stat.st_ino) != (lock_stat.st_dev, lock_stat.st_ino):
            return False
        info_text = (proc_dir / "fdinfo" / entry.name).read_text(encoding=_ENC_ASCII)
        return _has_flock_lock(info_text, lock_stat.st_ino, holder_pid)
    except OSError:
        return False


def _check_lock_file_stat(lock_path: Path, uid: int) -> os.stat_result:
    try:
        lock_stat = os.lstat(lock_path)
    except OSError as exc:
        raise NetConflictError(f"addr.lock missing: {exc}") from exc
    if not stat.S_ISREG(lock_stat.st_mode) or lock_stat.st_uid != uid:
        raise NetConflictError("addr.lock has unsafe type or ownership")
    if stat.S_IMODE(lock_stat.st_mode) != 0o600 or lock_stat.st_nlink != 1:
        raise NetConflictError("addr.lock has unsafe mode or link count")
    return lock_stat


def verify_lock_holder(
    lock_path: Path,
    holder_pid: int,
    *,
    expected_starttime: int | None = None,
    proc_root: Path = PROC_ROOT,
    euid: int | None = None,
) -> None:
    uid = os.geteuid() if euid is None else euid
    if holder_pid <= 1:
        raise NetConflictError("invalid addr.lock holder pid")
    lock_stat = _check_lock_file_stat(lock_path, uid)
    proc_dir = proc_root / str(holder_pid)
    if read_proc_euid(proc_dir / _PROC_STATUS) != uid:
        raise NetConflictError("addr.lock holder has foreign euid")
    if expected_starttime is not None and read_proc_starttime(proc_dir / "stat") != expected_starttime:
        raise NetConflictError("addr.lock holder starttime mismatch")
    try:
        with os.scandir(proc_dir / "fd") as entries:
            for entry in entries:
                if _fd_matches_lock(proc_dir, entry, lock_stat, holder_pid):
                    return
    except OSError as exc:
        raise NetConflictError(f"cannot verify addr.lock holder: {exc}") from exc
    raise NetConflictError(f"pid {holder_pid} does not hold exclusive flock on {lock_path}")


def _validate_addr_entry(pod_name: str, raw: Any) -> dict[str, Any]:
    validate_pod_name(pod_name)
    if not isinstance(raw, dict):
        raise NetValidationError(f"invalid addrs.json entry for {pod_name!r}")
    if not set(raw.keys()).issubset({"addr", _KEY_STATE, _KEY_OWNER_PID, _KEY_OWNER_STARTTIME}):
        raise NetValidationError(f"unexpected keys in addrs.json entry for {pod_name!r}")
    addr = raw.get("addr")
    parse_loopback_addr(addr)
    state = raw.get(_KEY_STATE)
    if state == STATE_BOUND:
        return {"addr": addr, _KEY_STATE: STATE_BOUND}
    if state == STATE_RESERVED:
        pid = raw.get(_KEY_OWNER_PID)
        start = raw.get(_KEY_OWNER_STARTTIME)
        if type(pid) is not int or pid <= 1 or type(start) is not int or start < 0:
            raise NetValidationError(f"invalid reservation metadata for {pod_name!r}")
        return {
            "addr": addr,
            _KEY_STATE: STATE_RESERVED,
            _KEY_OWNER_PID: pid,
            _KEY_OWNER_STARTTIME: start,
        }
    raise NetValidationError(f"invalid state {state!r} for {pod_name!r}")


def load_addr_records(net_dir: Path) -> dict[str, dict[str, Any]]:
    dir_fd = os.open(net_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        try:
            raw = host_tools.read_dir_bounded_regular(
                dir_fd,
                ADDR_RECORD_FILE,
                limit=ADDR_RECORD_LIMIT,
                allowed_uids=(os.geteuid(),),
                forbidden_mode_mask=0o077,
            )
        except FileNotFoundError:
            return {}
    finally:
        os.close(dir_fd)
    try:
        parsed = json.loads(raw.decode(_ENC_UTF8), object_pairs_hook=host_tools.unique_json_object)
    except ValueError as exc:
        raise NetValidationError(f"corrupt {ADDR_RECORD_FILE}: {exc}") from exc
    if not isinstance(parsed, dict) or parsed.get(_KEY_VERSION) != ADDR_RECORD_VERSION:
        raise NetValidationError(f"unsupported {ADDR_RECORD_FILE} schema")
    entries = parsed.get(_KEY_ENTRIES)
    if not isinstance(entries, dict) or set(parsed.keys()) != {_KEY_VERSION, _KEY_ENTRIES}:
        raise NetValidationError(f"invalid {ADDR_RECORD_FILE} top-level keys")
    validated: dict[str, dict[str, Any]] = {}
    used_addrs: set[str] = set()
    for pod_name, entry in entries.items():
        clean = _validate_addr_entry(pod_name, entry)
        if clean["addr"] in used_addrs:
            raise NetConflictError(f"duplicate address {clean['addr']} in {ADDR_RECORD_FILE}")
        used_addrs.add(clean["addr"])
        validated[pod_name] = clean
    return validated


def save_addr_records(net_dir: Path, entries: Mapping[str, dict[str, Any]]) -> None:
    payload = (
        json.dumps(
            {_KEY_VERSION: ADDR_RECORD_VERSION, _KEY_ENTRIES: dict(sorted(entries.items()))},
            indent=2,
            sort_keys=True,
        )
        + "\n"
    ).encode(_ENC_UTF8)
    atomic_write_private(net_dir / ADDR_RECORD_FILE, payload, mode=0o600)


def _reconcile_entries(
    stored: Mapping[str, dict[str, Any]],
    pods: Mapping[str, PodRecord],
    euid: int,
    proc_root: Path,
) -> dict[str, dict[str, Any]]:
    preserved: dict[str, dict[str, Any]] = {}
    used_addrs: set[str] = set()
    for pod_name, pod in pods.items():
        if pod.addr is not None:
            preserved[pod_name] = {"addr": pod.addr, _KEY_STATE: STATE_BOUND}
            used_addrs.add(pod.addr)
    for pod_name, entry in stored.items():
        if pod_name in preserved or entry[_KEY_STATE] != STATE_RESERVED:
            continue
        if not is_process_alive(entry[_KEY_OWNER_PID], entry[_KEY_OWNER_STARTTIME], euid, proc_root=proc_root):
            continue
        if entry["addr"] in used_addrs:
            raise NetConflictError(
                f"live reservation for {pod_name!r} conflicts with existing pod address {entry['addr']}"
            )
        preserved[pod_name] = dict(entry)
        used_addrs.add(entry["addr"])
    return preserved


def _allocate_lowest_free(used_addrs: set[str]) -> str:
    for host_octet in range(ADDR_MIN_HOST, ADDR_MAX_HOST + 1):
        candidate = f"{ADDR_PREFIX}{host_octet}"
        if candidate not in used_addrs:
            return candidate
    raise NetCapacityError("no free loopback addresses in 127.0.1.2..254")


def _allocate_addr_unlocked(
    ctx: AllocContext,
    net_dir: Path,
    *,
    pod_query: Callable[..., dict[str, PodRecord]] = query_sandbox_pods,
) -> str:
    validate_pod_and_instance(ctx.pod_name, ctx.instance_label)
    if ctx.owner_pid <= 1 or ctx.owner_starttime < 0:
        raise NetValidationError("invalid owner process identity")
    euid = os.geteuid()
    pods = pod_query(ctx.base_env, podman_bin=ctx.podman_bin)
    stored = load_addr_records(net_dir)
    entries = _reconcile_entries(stored, pods, euid, ctx.proc_root)
    existing = entries.get(ctx.pod_name)
    if existing is not None:
        if existing[_KEY_STATE] == STATE_BOUND:
            save_addr_records(net_dir, entries)
            return existing["addr"]
        same_owner = (
            existing[_KEY_OWNER_PID] == ctx.owner_pid
            and existing[_KEY_OWNER_STARTTIME] == ctx.owner_starttime
        )
        if not same_owner:
            raise NetConflictError(
                f"pod {ctx.pod_name!r} already has a live reservation held by pid {existing['owner_pid']}"
            )
        save_addr_records(net_dir, entries)
        return existing["addr"]
    used_addrs = {item["addr"] for item in entries.values()}
    addr = _allocate_lowest_free(used_addrs)
    entries[ctx.pod_name] = {
        "addr": addr,
        _KEY_STATE: STATE_RESERVED,
        _KEY_OWNER_PID: ctx.owner_pid,
        _KEY_OWNER_STARTTIME: ctx.owner_starttime,
    }
    save_addr_records(net_dir, entries)
    return addr


def allocate_addr(
    ctx: AllocContext,
    *,
    pod_query: Callable[..., dict[str, PodRecord]] = query_sandbox_pods,
) -> str:
    sb_roots = host_tools.sandbox_roots(ctx.sandbox_home, ctx.base_env)
    net_dir = host_tools.validate_private_dir(ctx.net_state_dir, sb_roots, create=True)
    lock_path = net_dir / ADDR_LOCK_FILE
    if ctx.lock_holder_pid is not None:
        verify_lock_holder(
            lock_path,
            ctx.lock_holder_pid,
            expected_starttime=ctx.owner_starttime,
            proc_root=ctx.proc_root,
        )
        return _allocate_addr_unlocked(ctx, net_dir, pod_query=pod_query)
    with host_tools.persistent_flock(lock_path):
        return _allocate_addr_unlocked(ctx, net_dir, pod_query=pod_query)


def _commit_addr_unlocked(
    net_dir: Path,
    pod_name: str,
    addr: str,
    owner_pid: int,
    owner_starttime: int,
) -> None:
    validate_pod_name(pod_name)
    parse_loopback_addr(addr)
    entries = load_addr_records(net_dir)
    current = entries.get(pod_name)
    if current is None or current["addr"] != addr:
        raise NetConflictError(f"cannot commit unreserved address {addr} for {pod_name!r}")
    if current[_KEY_STATE] == STATE_RESERVED and (
        current[_KEY_OWNER_PID] != owner_pid or current[_KEY_OWNER_STARTTIME] != owner_starttime
    ):
        raise NetConflictError(f"reservation owner mismatch for {pod_name!r}")
    entries[pod_name] = {"addr": addr, _KEY_STATE: STATE_BOUND}
    save_addr_records(net_dir, entries)


def commit_addr_bound(ctx: AllocContext, addr: str) -> None:
    sb_roots = host_tools.sandbox_roots(ctx.sandbox_home, ctx.base_env)
    net_dir = host_tools.validate_private_dir(ctx.net_state_dir, sb_roots, create=False)
    lock_path = net_dir / ADDR_LOCK_FILE
    if ctx.lock_holder_pid is not None:
        verify_lock_holder(
            lock_path,
            ctx.lock_holder_pid,
            expected_starttime=ctx.owner_starttime,
            proc_root=ctx.proc_root,
        )
        _commit_addr_unlocked(net_dir, ctx.pod_name, addr, ctx.owner_pid, ctx.owner_starttime)
        return
    with host_tools.persistent_flock(lock_path):
        _commit_addr_unlocked(net_dir, ctx.pod_name, addr, ctx.owner_pid, ctx.owner_starttime)


def _abort_addr_unlocked(
    ctx: AllocContext,
    net_dir: Path,
    *,
    pod_query: Callable[..., dict[str, PodRecord]] = query_sandbox_pods,
) -> None:
    validate_pod_name(ctx.pod_name)
    pods = pod_query(ctx.base_env, podman_bin=ctx.podman_bin)
    if ctx.pod_name in pods:
        raise NetConflictError(f"cannot abort reservation while pod {ctx.pod_name!r} exists")
    entries = load_addr_records(net_dir)
    current = entries.get(ctx.pod_name)
    if (
        current is not None
        and current[_KEY_STATE] == STATE_RESERVED
        and current[_KEY_OWNER_PID] == ctx.owner_pid
        and current[_KEY_OWNER_STARTTIME] == ctx.owner_starttime
    ):
        del entries[ctx.pod_name]
        save_addr_records(net_dir, entries)


def abort_addr_reservation(
    ctx: AllocContext,
    *,
    pod_query: Callable[..., dict[str, PodRecord]] = query_sandbox_pods,
) -> None:
    sb_roots = host_tools.sandbox_roots(ctx.sandbox_home, ctx.base_env)
    net_dir = host_tools.validate_private_dir(ctx.net_state_dir, sb_roots, create=False)
    lock_path = net_dir / ADDR_LOCK_FILE
    if ctx.lock_holder_pid is not None:
        verify_lock_holder(
            lock_path,
            ctx.lock_holder_pid,
            expected_starttime=ctx.owner_starttime,
            proc_root=ctx.proc_root,
        )
        _abort_addr_unlocked(ctx, net_dir, pod_query=pod_query)
        return
    with host_tools.persistent_flock(lock_path):
        _abort_addr_unlocked(ctx, net_dir, pod_query=pod_query)


def _unlink_regular_in_dir(net_dir: Path, filename: str) -> None:
    dir_fd = os.open(net_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        try:
            st = os.stat(filename, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            raise NetConflictError(f"refusing to unlink non-regular or foreign file {filename!r}")
        os.unlink(filename, dir_fd=dir_fd)
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def release_addr(
    net_state_dir: Path,
    pod_name: str,
    sandbox_home: Path,
    base_env: Mapping[str, str],
    *,
    podman_bin: str = PODMAN_BIN,
    pod_query: Callable[..., dict[str, PodRecord]] = query_sandbox_pods,
) -> None:
    validate_pod_name(pod_name)
    sb_roots = host_tools.sandbox_roots(sandbox_home, base_env)
    if not net_state_dir.exists() and not net_state_dir.is_symlink():
        return
    net_dir = host_tools.validate_private_dir(net_state_dir, sb_roots, create=False)
    with host_tools.persistent_flock(net_dir / ADDR_LOCK_FILE):
        pods = pod_query(base_env, podman_bin=podman_bin)
        if pod_name in pods:
            raise NetConflictError(f"refusing to release address while pod {pod_name!r} still exists")
        entries = load_addr_records(net_dir)
        if pod_name in entries:
            del entries[pod_name]
            save_addr_records(net_dir, entries)
        _unlink_regular_in_dir(net_dir, f"pasta-{pod_name}.conf")


def write_pasta_override(
    net_state_dir: Path,
    pod_name: str,
    addr: str,
    excluded_ports: Sequence[int],
    sandbox_home: Path,
    base_env: Mapping[str, str],
) -> Path:
    validate_pod_name(pod_name)
    spec = pasta_spec(addr, excluded_ports)
    sb_roots = host_tools.sandbox_roots(sandbox_home, base_env)
    net_dir = host_tools.validate_private_dir(net_state_dir, sb_roots, create=True)
    conf_path = net_dir / f"pasta-{pod_name}.conf"
    body = f'[network]\npasta_options = ["{FLAG_HOST_LO}", "-t", "{spec}"]\n'
    atomic_write_private(conf_path, body.encode(_ENC_ASCII), mode=0o600)
    return conf_path


def _require_nonempty_flag_value(key: str, value: str) -> None:
    if not value:
        raise NetVerifyError(f"empty value for pasta flag {key!r}")


def _store_flag_value(buckets: dict[str, list[str]], key: str, value: str) -> None:
    _require_nonempty_flag_value(key, value)
    buckets[key].append(value)


def _consume_long_flag(
    argv: Sequence[str],
    index: int,
    buckets: dict[str, list[str]],
    booleans: set[str],
) -> int:
    token = argv[index]
    if token == "--":
        raise NetVerifyError("unexpected '--' option terminator in pasta argv")
    if "=" in token:
        flag, val = token.split("=", 1)
        if flag in LONG_FWD_FLAGS:
            _store_flag_value(buckets, LONG_FWD_FLAGS[flag], val)
            return index + 1
        if flag in LONG_VALUE_FLAGS:
            _require_nonempty_flag_value(flag, val)
            return index + 1
        raise NetVerifyError(f"disallowed or unrecognized pasta flag: {flag!r}")
    if token in LONG_BOOL_FLAGS:
        booleans.add(token)
        return index + 1
    if token in LONG_FWD_FLAGS:
        if index + 1 >= len(argv):
            raise NetVerifyError(f"missing value for pasta flag {token}")
        _store_flag_value(buckets, LONG_FWD_FLAGS[token], argv[index + 1])
        return index + 2
    if token in LONG_VALUE_FLAGS:
        if index + 1 >= len(argv):
            raise NetVerifyError(f"missing value for pasta flag {token}")
        return index + 2
    raise NetVerifyError(f"disallowed or unrecognized pasta flag: {token!r}")


def _consume_short_value(
    argv: Sequence[str],
    index: int,
    ch: str,
    rest: str,
    buckets: dict[str, list[str]] | None,
) -> int:
    if rest:
        if buckets is not None:
            _store_flag_value(buckets, ch, rest)
        return index + 1
    if index + 1 >= len(argv):
        raise NetVerifyError(f"missing value for pasta flag -{ch}")
    if buckets is not None:
        _store_flag_value(buckets, ch, argv[index + 1])
    return index + 2


def _consume_short_flag(
    argv: Sequence[str],
    index: int,
    buckets: dict[str, list[str]],
) -> int:
    token = argv[index]
    for pos in range(1, len(token)):
        ch = token[pos]
        if ch in SHORT_BOOL_FLAGS:
            continue
        rest = token[pos + 1 :]
        if ch in SHORT_FWD_FLAGS:
            return _consume_short_value(argv, index, ch, rest, buckets)
        if ch in SHORT_VALUE_FLAGS:
            return _consume_short_value(argv, index, ch, rest, None)
        raise NetVerifyError(f"disallowed or unrecognized short pasta flag: -{ch}")
    return index + 1


def parse_pasta_forwarding_flags(argv: Sequence[str]) -> PastaFlags:
    buckets: dict[str, list[str]] = {"t": [], "T": [], "u": [], "U": [], NETNS_DIR_NAME: []}
    booleans: set[str] = set()
    index = 1
    while index < len(argv):
        token = argv[index]
        if token.startswith("--"):
            index = _consume_long_flag(argv, index, buckets, booleans)
        elif token.startswith("-") and len(token) >= 2:
            index = _consume_short_flag(argv, index, buckets)
        else:
            raise NetVerifyError(f"unexpected positional argument in pasta argv: {token!r}")
    if len(buckets[NETNS_DIR_NAME]) > 1:
        raise NetVerifyError("duplicate --netns flag in pasta argv")
    return PastaFlags(
        tcp_ports=tuple(buckets["t"]),
        tcp_ns=tuple(buckets["T"]),
        udp_ports=tuple(buckets["u"]),
        udp_ns=tuple(buckets["U"]),
        netns=tuple(buckets[NETNS_DIR_NAME]),
        host_lo_to_ns_lo=FLAG_HOST_LO in booleans,
        no_map_gw=FLAG_NO_MAP_GW in booleans,
    )


def validate_host_netns_path(
    sandbox_key: str,
    uid: int,
    sb_roots: Sequence[Path],
    *,
    run_user_root: Path = RUN_USER_ROOT,
) -> tuple[Path, str]:
    if not isinstance(sandbox_key, str) or host_tools.has_control_chars(sandbox_key):
        raise NetVerifyError(f"invalid sandbox_key: {sandbox_key!r}")
    runtime_dir = run_user_root / str(uid)
    expected_dir = runtime_dir / NETNS_DIR_NAME
    key_path = Path(sandbox_key)
    if (
        not key_path.is_absolute()
        or ".." in key_path.parts
        or key_path == expected_dir
        or key_path.parent != expected_dir
    ):
        raise NetVerifyError(f"sandbox_key outside {expected_dir}: {sandbox_key!r}")
    try:
        walk = host_tools.trusted_walk(
            key_path, sb_roots, check_ancestor_modes=True, follow_final=False
        )
        if walk.leaf != key_path:
            raise NetVerifyError(f"sandbox_key path mismatch: {sandbox_key!r}")
        runtime_st = os.lstat(runtime_dir)
        netns_st = os.lstat(expected_dir)
    except (host_tools.HostToolsError, OSError) as exc:
        raise NetVerifyError(f"untrusted sandbox_key path: {exc}") from exc
    if (
        not stat.S_ISDIR(runtime_st.st_mode)
        or runtime_st.st_uid != uid
        or stat.S_IMODE(runtime_st.st_mode) != 0o700
    ):
        raise NetVerifyError(f"unsafe runtime dir mode/ownership for {runtime_dir}")
    if (
        not stat.S_ISDIR(netns_st.st_mode)
        or netns_st.st_uid != uid
        or (netns_st.st_mode & 0o022) != 0
    ):
        raise NetVerifyError(f"unsafe netns dir mode/ownership for {expected_dir}")
    return key_path, key_path.name


def verify_trusted_pasta_exe(
    exe_link: Path,
    sb_roots: Sequence[Path],
    trusted_exes: frozenset[str] = TRUSTED_PASTA_EXES,
    *,
    expected_owner_uid: int = 0,
) -> Path:
    try:
        target = Path(os.readlink(exe_link))
    except OSError as exc:
        raise NetVerifyError(f"failed to readlink {exe_link}: {exc}") from exc
    if str(target) not in trusted_exes:
        raise NetVerifyError(f"untrusted pasta executable: {target}")
    try:
        walk = host_tools.trusted_walk(
            target, sb_roots, check_ancestor_modes=True, follow_final=True
        )
        resolved = walk.leaf
        if resolved is None:
            raise NetVerifyError(f"missing pasta binary: {target}")
        info = os.stat(resolved)
    except (host_tools.HostToolsError, OSError) as exc:
        raise NetVerifyError(f"untrusted pasta binary path: {exc}") from exc
    if not stat.S_ISREG(info.st_mode):
        raise NetVerifyError(f"pasta binary is not a regular file: {target}")
    if info.st_uid != expected_owner_uid or (info.st_mode & 0o022) != 0:
        raise NetVerifyError(f"pasta binary has unsafe owner or permissions: {target}")
    return resolved


def _read_proc_cmdline(cmdline_path: Path) -> list[str]:
    try:
        raw = cmdline_path.read_bytes()
    except OSError:
        return []
    if not raw:
        return []
    parts = raw.rstrip(b"\x00").split(b"\x00")
    return [p.decode(_ENC_UTF8, "surrogateescape") for p in parts]


def _short_flag_consumes_next(token: str) -> tuple[bool, bool]:
    for pos in range(1, len(token)):
        ch = token[pos]
        if ch in SHORT_BOOL_FLAGS:
            continue
        if ch in SHORT_VALUE_FLAGS or ch in SHORT_FWD_FLAGS:
            return (pos + 1 >= len(token), False)
        return (False, True)
    return (False, False)


def _advance_non_netns_token(tok: str) -> tuple[int, bool]:
    if tok.startswith("--"):
        if "=" in tok or tok in LONG_BOOL_FLAGS:
            return (1, False)
        if tok in LONG_VALUE_FLAGS or tok in LONG_FWD_FLAGS:
            return (2, False)
        return (1, True)
    if tok.startswith("-") and len(tok) >= 2:
        consumes_next, unknown = _short_flag_consumes_next(tok)
        return (2 if consumes_next else 1, unknown)
    return (1, False)


def _is_target_netns_at(
    argv: Sequence[str], index: int, eq_token: str, sandbox_key: str
) -> bool:
    tok = argv[index]
    return tok == eq_token or (
        tok == FLAG_NETNS and index + 1 < len(argv) and argv[index + 1] == sandbox_key
    )


def _candidate_references_netns(argv: Sequence[str], sandbox_key: str) -> bool:
    eq_token = f"{FLAG_NETNS}={sandbox_key}"
    unknown_seen = False
    index = 1
    while index < len(argv):
        tok = argv[index]
        if tok == "--" and not unknown_seen:
            return False
        if _is_target_netns_at(argv, index, eq_token, sandbox_key):
            return True
        step, unknown = _advance_non_netns_token(tok)
        unknown_seen = unknown_seen or unknown
        index += step
    return False


def _match_pasta_candidate(
    proc_dir: Path,
    spec: PastaCheckSpec,
    uid: int,
) -> tuple[int, int, PastaFlags] | None:
    try:
        if read_proc_euid(proc_dir / _PROC_STATUS) != uid:
            return None
    except NetVerifyError:
        return None
    argv = _read_proc_cmdline(proc_dir / "cmdline")
    if not argv or Path(argv[0]).name not in TRUSTED_PASTA_NAMES:
        return None
    if not _candidate_references_netns(argv, spec.sandbox_key):
        return None
    flags = parse_pasta_forwarding_flags(argv)
    verify_trusted_pasta_exe(
        proc_dir / "exe",
        spec.sb_roots,
        spec.trusted_exes,
        expected_owner_uid=spec.exe_owner_uid,
    )
    starttime = read_proc_starttime(proc_dir / "stat")
    return (int(proc_dir.name), starttime, flags)


def verify_pasta_proc(spec: PastaCheckSpec) -> tuple[int, int]:
    uid = os.geteuid() if spec.euid is None else spec.euid
    validate_host_netns_path(
        spec.sandbox_key, uid, spec.sb_roots, run_user_root=spec.run_user_root
    )
    want_spec = pasta_spec(spec.addr, spec.excluded_ports)
    want_t_set = {
        want_spec,
        *(f"127.0.0.1/{hp}-{hp}:{cp}-{cp}" for hp, cp in spec.expected_ports),
    }
    matches: list[tuple[int, int, PastaFlags]] = []
    with os.scandir(spec.proc_root) as entries:
        for entry in entries:
            if not _is_ascii_digits(entry.name):
                continue
            found = _match_pasta_candidate(spec.proc_root / entry.name, spec, uid)
            if found is not None:
                matches.append(found)
    if len(matches) != 1:
        raise NetVerifyError(
            f"expected exactly 1 pasta process for {spec.sandbox_key}, found {len(matches)}"
        )
    pasta_pid, pasta_start, flags = matches[0]
    if not (flags.host_lo_to_ns_lo and flags.no_map_gw):
        raise NetVerifyError("pasta missing --host-lo-to-ns-lo or --no-map-gw")
    if flags.tcp_ns != (FLAG_NONE,):
        raise NetVerifyError(f"pasta must set -T none, got {flags.tcp_ns!r}")
    if flags.udp_ports != (FLAG_NONE,) or flags.udp_ns != (FLAG_NONE,):
        raise NetVerifyError(
            f"pasta must disable UDP (-u none -U none), got {flags.udp_ports!r}/{flags.udp_ns!r}"
        )
    if len(flags.tcp_ports) != len(want_t_set) or set(flags.tcp_ports) != want_t_set:
        raise NetVerifyError(
            f"pasta -t specs mismatch: got {flags.tcp_ports!r}, expected {sorted(want_t_set)!r}"
        )
    return (pasta_pid, pasta_start)


def parse_uid_map_host_uid(uid_map_path: Path) -> int:
    try:
        lines = uid_map_path.read_text(encoding=_ENC_ASCII).splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise NetVerifyError(f"cannot read uid_map: {exc}") from exc
    if not lines:
        raise NetVerifyError("empty uid_map")
    fields = lines[0].split()
    if len(fields) != 3 or fields[0] != "0" or fields[2] != "1" or not _is_ascii_digits(fields[1]):
        raise NetVerifyError(f"unexpected uid_map mapping: {lines[0]!r}")
    return int(fields[1])


def _open_unshare_netns_fd(
    host_uid: int,
    sandbox_key: str,
    expected_dev: int,
    expected_ino: int,
    *,
    run_user_root: Path = RUN_USER_ROOT,
    expected_inner_uid: int = 0,
) -> int:
    runtime_dir = run_user_root / str(host_uid)
    expected_dir = runtime_dir / NETNS_DIR_NAME
    key_path = Path(sandbox_key)
    if (
        not key_path.is_absolute()
        or ".." in key_path.parts
        or key_path == expected_dir
        or key_path.parent != expected_dir
    ):
        raise NetVerifyError(f"sandbox_key outside {expected_dir}: {sandbox_key!r}")
    try:
        rt_fd = os.open(runtime_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise NetVerifyError(f"cannot open runtime dir {runtime_dir}: {exc}") from exc
    try:
        rt_st = os.fstat(rt_fd)
        if rt_st.st_uid != expected_inner_uid or stat.S_IMODE(rt_st.st_mode) != 0o700:
            raise NetVerifyError("unsafe inner-userns runtime dir ownership/mode")
        try:
            netns_dir_fd = os.open(
                NETNS_DIR_NAME,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=rt_fd,
            )
        except OSError as exc:
            raise NetVerifyError(f"cannot open netns dir under {runtime_dir}: {exc}") from exc
        try:
            nd_st = os.fstat(netns_dir_fd)
            if nd_st.st_uid != expected_inner_uid or (nd_st.st_mode & 0o022) != 0:
                raise NetVerifyError("unsafe inner-userns netns dir ownership/mode")
            try:
                netns_fd = os.open(
                    key_path.name,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=netns_dir_fd,
                )
            except OSError as exc:
                raise NetVerifyError(f"cannot open pinned netns {sandbox_key}: {exc}") from exc
        finally:
            os.close(netns_dir_fd)
    finally:
        os.close(rt_fd)
    ns_st = os.fstat(netns_fd)
    if (ns_st.st_dev, ns_st.st_ino) != (expected_dev, expected_ino):
        os.close(netns_fd)
        raise NetVerifyError("pinned netns_fd identity does not match expected sandbox_key")
    return netns_fd


def _require_pidfd_alive(pidfd: int) -> None:
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    if poller.poll(0):
        raise NetVerifyError("pod infra process exited during netfilter verification")


def _run_checked_cmd(
    argv: Sequence[str],
    *,
    runner: Callable[..., subprocess.CompletedProcess[bytes]],
    stdin_bytes: bytes | None = None,
    pass_fds: tuple[int, ...] = (),
    require_stdout: bool = False,
) -> bytes:
    try:
        res = runner(
            list(argv),
            input=stdin_bytes,
            pass_fds=pass_fds,
            capture_output=True,
            timeout=NFT_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise NetVerifyError(f"failed to run {argv[0]}: {exc}") from exc
    if res.returncode != 0:
        err = res.stderr.decode(_ENC_UTF8, _ERR_REPLACE).strip()
        raise NetVerifyError(f"{argv[0]} exited {res.returncode}: {err}")
    if require_stdout and not res.stdout.strip():
        raise NetVerifyError(f"{argv[0]} produced empty stdout")
    return res.stdout


def _stat_netns_checked(ns_path: Path) -> tuple[int, int]:
    try:
        st = os.stat(ns_path)
    except OSError as exc:
        raise NetVerifyError(f"cannot stat {ns_path}: {exc}") from exc
    return (st.st_dev, st.st_ino)


def unshare_apply_and_verify(
    spec: UnshareApplySpec,
    *,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    pidfd_opener: Callable[[int, int], int] = os.pidfd_open,
    euid_getter: Callable[[], int] = os.geteuid,
) -> None:
    if euid_getter() != spec.inner_uid:
        raise NetVerifyError("unshare-apply must run inside podman unshare (inner euid 0)")
    mapped_host_uid = parse_uid_map_host_uid(spec.proc_root / "self" / "uid_map")
    if mapped_host_uid != spec.expected_host_uid:
        raise NetVerifyError(
            f"uid_map host uid mismatch: got {mapped_host_uid}, expected {spec.expected_host_uid}"
        )
    rules = render_nft_rules(spec.addr, spec.excluded_ports)
    infra_proc = spec.proc_root / str(spec.infra_pid)
    try:
        pidfd = pidfd_opener(spec.infra_pid, 0)
    except OSError as exc:
        raise NetVerifyError(f"cannot pin infra pid {spec.infra_pid}: {exc}") from exc
    netns_fd = -1
    try:
        if read_proc_euid(infra_proc / _PROC_STATUS) != spec.inner_uid:
            raise NetVerifyError("pod infra process is not owned by inner uid 0")
        if read_proc_starttime(infra_proc / "stat") != spec.expected_infra_starttime:
            raise NetVerifyError("pod infra process starttime drifted before netfilter apply")
        netns_fd = _open_unshare_netns_fd(
            mapped_host_uid,
            spec.sandbox_key,
            spec.expected_netns_dev,
            spec.expected_netns_ino,
            run_user_root=spec.run_user_root,
            expected_inner_uid=spec.inner_uid,
        )
        if _stat_netns_checked(infra_proc / "ns" / _MSG_NS_NET) != (
            spec.expected_netns_dev,
            spec.expected_netns_ino,
        ):
            raise NetVerifyError("infra process netns does not match pinned netns_fd")
        net_arg = f"--net=/proc/self/fd/{netns_fd}"
        _run_checked_cmd(
            [NSENTER_BIN, net_arg, NFT_BIN, "-f", "-"],
            runner=runner,
            stdin_bytes=rules.encode(_ENC_ASCII),
            pass_fds=(netns_fd,),
        )
        got = _run_checked_cmd(
            [NSENTER_BIN, net_arg, NFT_BIN, "-s", "list", "ruleset"],
            runner=runner,
            pass_fds=(netns_fd,),
            require_stdout=True,
        )
        want = _run_checked_cmd(
            [
                UNSHARE_BIN,
                "-n",
                SH_BIN,
                "-eu",
                "-c",
                f'printf "%s\\n" "$1" | {NFT_BIN} -f - && {NFT_BIN} -s list ruleset',
                "_",
                rules,
            ],
            runner=runner,
            require_stdout=True,
        )
        if got != want:
            raise NetVerifyError("pod netfilter ruleset readback mismatch")
        _require_pidfd_alive(pidfd)
        if _stat_netns_checked(infra_proc / "ns" / _MSG_NS_NET) != (
            spec.expected_netns_dev,
            spec.expected_netns_ino,
        ):
            raise NetVerifyError("infra process netns drifted during netfilter verification")
    finally:
        if netns_fd >= 0:
            os.close(netns_fd)
        os.close(pidfd)


def _check_infra_netns(
    proc_root: Path,
    infra_pid: int,
    host_euid: int,
) -> tuple[int, int, int]:
    infra_proc = proc_root / str(infra_pid)
    if read_proc_euid(infra_proc / _PROC_STATUS) != host_euid:
        raise NetVerifyError(f"infra pid {infra_pid} is not owned by uid {host_euid}")
    starttime = read_proc_starttime(infra_proc / "stat")
    ns_dev, ns_ino = _stat_netns_checked(infra_proc / "ns" / _MSG_NS_NET)
    return (starttime, ns_dev, ns_ino)


def ensure_netfilter(
    spec: NetfilterSpec,
    base_env: Mapping[str, str],
    *,
    podman_bin: str = PODMAN_BIN,
    script_path: Path | None = None,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
) -> None:
    host_euid = os.geteuid() if spec.euid is None else spec.euid
    pasta_spec_obj = PastaCheckSpec(
        sandbox_key=spec.sandbox_key,
        addr=spec.addr,
        excluded_ports=spec.excluded_ports,
        expected_ports=spec.expected_ports,
        proc_root=spec.proc_root,
        run_user_root=spec.run_user_root,
        sb_roots=spec.sb_roots,
        euid=host_euid,
        trusted_exes=spec.trusted_exes,
        exe_owner_uid=spec.exe_owner_uid,
    )
    pasta_id = verify_pasta_proc(pasta_spec_obj)
    infra_start, ns_dev, ns_ino = _check_infra_netns(
        spec.proc_root, spec.infra_pid, host_euid
    )
    self_script = str(Path(__file__).resolve() if script_path is None else script_path)
    excl_csv = ",".join(str(p) for p in spec.excluded_ports)
    argv = [
        podman_bin,
        "unshare",
        PYTHON_BIN,
        "-IB",
        self_script,
        "unshare-apply",
        str(spec.infra_pid),
        str(infra_start),
        str(host_euid),
        spec.sandbox_key,
        str(ns_dev),
        str(ns_ino),
        spec.addr,
        excl_csv,
    ]
    try:
        res = runner(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=NFT_TIMEOUT + 5.0,
            env=_clean_host_env(base_env),
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise NetVerifyError(f"podman unshare invocation failed: {exc}") from exc
    if res.returncode != 0:
        err = res.stderr.decode(_ENC_UTF8, _ERR_REPLACE).strip()
        raise NetVerifyError(f"podman unshare netfilter apply/verify failed: {err}")
    after_pasta_id = verify_pasta_proc(pasta_spec_obj)
    after_start, after_dev, after_ino = _check_infra_netns(
        spec.proc_root, spec.infra_pid, host_euid
    )
    if after_pasta_id != pasta_id or (after_start, after_dev, after_ino) != (
        infra_start,
        ns_dev,
        ns_ino,
    ):
        raise NetVerifyError("pod infra or pasta process changed during netfilter verification")


def hold_addr_lock(
    net_state_dir: Path,
    sandbox_home: Path,
    base_env: Mapping[str, str],
    *,
    parent_pid: int | None = None,
    proc_root: Path = PROC_ROOT,
    stdin_stream: Any = None,
) -> int:
    sb_roots = host_tools.sandbox_roots(sandbox_home, base_env)
    net_dir = host_tools.validate_private_dir(net_state_dir, sb_roots, create=True)
    lock_path = net_dir / ADDR_LOCK_FILE
    mypid = os.getpid()
    mystart = read_proc_starttime(proc_root / str(mypid) / "stat")
    stream = sys.stdin.buffer if stdin_stream is None else stdin_stream
    with host_tools.persistent_flock(lock_path):
        print(f"LOCKED {mypid} {mystart}", flush=True)
        while True:
            if parent_pid is not None and os.getppid() != parent_pid:
                break
            readable, _, _ = select.select([stream], [], [], 0.2)
            if readable and not stream.read(1):
                break
    return 0


def _cmd_excluded_ports(args: Sequence[str], env: Mapping[str, str]) -> int:
    if args:
        raise NetValidationError("excluded-ports takes no arguments")
    extra = parse_host_excluded_ports(env.get("OC_HOST_EXCLUDED_PORTS"))
    ports = build_excluded_ports(extra)
    print(",".join(str(p) for p in ports))
    return 0


def _cmd_hostname(args: Sequence[str]) -> int:
    if len(args) != 1:
        raise NetValidationError("hostname requires <instance_label>")
    print(validate_instance_hostname(args[0]))
    return 0


def _cmd_hold_lock(args: Sequence[str], env: Mapping[str, str]) -> int:
    if len(args) not in (2, 3):
        raise NetValidationError("hold-lock requires <net_state_dir> <sandbox_home> [parent_pid]")
    parent = int(args[2]) if len(args) == 3 else None
    return hold_addr_lock(Path(args[0]), Path(args[1]), env, parent_pid=parent)


def _cmd_allocate(args: Sequence[str], env: Mapping[str, str]) -> int:
    if len(args) != 7:
        raise NetValidationError(
            "allocate-addr requires <net_dir> <pod> <inst> <sb_home> <owner_pid> <owner_start> <lock_pid>"
        )
    lock_pid = None if args[6] == "-" else int(args[6])
    ctx = AllocContext(
        net_state_dir=Path(args[0]),
        pod_name=args[1],
        instance_label=args[2],
        sandbox_home=Path(args[3]),
        base_env=env,
        owner_pid=int(args[4]),
        owner_starttime=int(args[5]),
        lock_holder_pid=lock_pid,
    )
    print(allocate_addr(ctx))
    return 0


def _cmd_commit(args: Sequence[str], env: Mapping[str, str]) -> int:
    if len(args) != 8:
        raise NetValidationError(
            "commit-addr requires <net_dir> <pod> <inst> <sb_home> <addr> <owner_pid> <owner_start> <lock_pid>"
        )
    lock_pid = None if args[7] == "-" else int(args[7])
    ctx = AllocContext(
        net_state_dir=Path(args[0]),
        pod_name=args[1],
        instance_label=args[2],
        sandbox_home=Path(args[3]),
        base_env=env,
        owner_pid=int(args[5]),
        owner_starttime=int(args[6]),
        lock_holder_pid=lock_pid,
    )
    commit_addr_bound(ctx, args[4])
    return 0


def _cmd_abort(args: Sequence[str], env: Mapping[str, str]) -> int:
    if len(args) != 7:
        raise NetValidationError(
            "abort-addr requires <net_dir> <pod> <inst> <sb_home> <owner_pid> <owner_start> <lock_pid>"
        )
    lock_pid = None if args[6] == "-" else int(args[6])
    ctx = AllocContext(
        net_state_dir=Path(args[0]),
        pod_name=args[1],
        instance_label=args[2],
        sandbox_home=Path(args[3]),
        base_env=env,
        owner_pid=int(args[4]),
        owner_starttime=int(args[5]),
        lock_holder_pid=lock_pid,
    )
    abort_addr_reservation(ctx)
    return 0


def _cmd_release(args: Sequence[str], env: Mapping[str, str]) -> int:
    if len(args) != 3:
        raise NetValidationError("release-addr requires <net_dir> <pod> <sb_home>")
    release_addr(Path(args[0]), args[1], Path(args[2]), env)
    return 0


def _cmd_write_pasta(args: Sequence[str], env: Mapping[str, str]) -> int:
    if len(args) != 5:
        raise NetValidationError(
            "write-pasta requires <net_dir> <pod> <addr> <excl_csv> <sb_home>"
        )
    excl = parse_resolved_excluded_ports(args[3])
    path = write_pasta_override(Path(args[0]), args[1], args[2], excl, Path(args[4]), env)
    print(str(path))
    return 0


def _cmd_ensure_netfilter(args: Sequence[str], env: Mapping[str, str]) -> int:
    if len(args) != 6:
        raise NetValidationError(
            "ensure-netfilter requires <infra_pid> <sandbox_key> <addr> <excl_csv> <ports_csv> <sb_home>"
        )
    excl = parse_resolved_excluded_ports(args[3])
    expected_ports = parse_ports_csv(args[4])
    sb_roots = host_tools.sandbox_roots(Path(args[5]), env)
    spec = NetfilterSpec(
        infra_pid=int(args[0]),
        sandbox_key=args[1],
        addr=args[2],
        excluded_ports=excl,
        expected_ports=expected_ports,
        sb_roots=sb_roots,
    )
    ensure_netfilter(spec, env)
    return 0


def _cmd_unshare_apply(args: Sequence[str]) -> int:
    if len(args) != 8:
        raise NetValidationError("unshare-apply requires 8 arguments")
    excl = parse_resolved_excluded_ports(args[7])
    spec = UnshareApplySpec(
        infra_pid=int(args[0]),
        expected_infra_starttime=int(args[1]),
        expected_host_uid=int(args[2]),
        sandbox_key=args[3],
        expected_netns_dev=int(args[4]),
        expected_netns_ino=int(args[5]),
        addr=args[6],
        excluded_ports=excl,
    )
    unshare_apply_and_verify(spec)
    return 0


def main(argv: Sequence[str] | None = None, env: Mapping[str, str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    cur_env = os.environ if env is None else env
    if not args:
        print("usage: oc_net.py <subcommand> [args...]", file=sys.stderr)
        return 2
    cmd, rest = args[0], args[1:]
    try:
        dispatch: dict[str, Callable[[], int]] = {
            "excluded-ports": lambda: _cmd_excluded_ports(rest, cur_env),
            "hostname": lambda: _cmd_hostname(rest),
            "hold-lock": lambda: _cmd_hold_lock(rest, cur_env),
            "allocate-addr": lambda: _cmd_allocate(rest, cur_env),
            "commit-addr": lambda: _cmd_commit(rest, cur_env),
            "abort-addr": lambda: _cmd_abort(rest, cur_env),
            "release-addr": lambda: _cmd_release(rest, cur_env),
            "write-pasta": lambda: _cmd_write_pasta(rest, cur_env),
            "ensure-netfilter": lambda: _cmd_ensure_netfilter(rest, cur_env),
            "unshare-apply": lambda: _cmd_unshare_apply(rest),
        }
        handler = dispatch.get(cmd)
        if handler is None:
            raise NetValidationError(f"unknown subcommand: {cmd!r}")
        return handler()
    except (NetError, host_tools.HostToolsError, ValueError) as exc:
        print(f"oc_net: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
