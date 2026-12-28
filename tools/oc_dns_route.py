#!/usr/bin/env python3
"""Root-owned split-DNS link manager and fail-closed FDStore loopback relay (PRD D2)."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
import os
from pathlib import Path
import pwd
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from typing import Any

IP_BIN = "/usr/bin/ip"
RESOLVECTL_BIN = "/usr/bin/resolvectl"
SYSTEMCTL_BIN = "/usr/bin/systemctl"
PYTHON_BIN = "/usr/bin/python3"
SYSTEMD_EXE = "/usr/lib/systemd/systemd"
PROC_ROOT = Path("/proc")
RUN_USER_ROOT = Path("/run/user")

LINK_NAME = "oc-dns0"
LINK_ALIAS = "oc-sandbox-dns"
DNS_DOMAIN = "~oc-sandbox.internal"
UNIT_NAME = "oc-sandbox-dns-route.service"
FDNAME_UDP = "oc-dns-udp"
FDNAME_TCP = "oc-dns-tcp"
OC_DNS_DIR = "oc-sandbox"
OC_DNS_SOCK = "oc-dns.sock"

MAX_DNS_PACKET = 512
MIN_DNS_PACKET = 12
UPSTREAM_TIMEOUT = 3.5
CMD_TIMEOUT = 10.0
BARRIER_TIMEOUT = 5.0
STARTUP_WAIT_SEC = 10.0
POLL_INTERVAL_SEC = 0.5
MAX_UDP_WORKERS = 16
MAX_TCP_WORKERS = 16
MAX_TCP_REQUESTS_PER_CONN = 4
TCP_CLIENT_TIMEOUT = 2.0

_ENC_ASCII = "ascii"
_ENC_UTF8 = "utf-8"
_ERR_REPLACE = "replace"
_DIR_LOCAL = ".local"
_BIN_OC_DNS = "oc-dns"
_DEFAULT_BIND_ADDR = "127.0.0.1"
_PROC_STATUS = "status"
_USER_SVC_PREFIX = "user@"
_ERR_READ_PREFIX = "cannot read "
_SO_PEERCRED_FMT = "3i"
_SO_PEERCRED_SIZE = struct.calcsize(_SO_PEERCRED_FMT)
_CMSG_CRED_SPACE = socket.CMSG_SPACE(_SO_PEERCRED_SIZE)


class RouteError(RuntimeError):
    """Fail-closed split-DNS route or relay verification error."""


class UpstreamAuthError(RouteError):
    """Raised when upstream peer or responder authentication fails."""


@dataclass(frozen=True)
class RouteConfig:
    owner_uid: int
    bind_addr: str = _DEFAULT_BIND_ADDR
    bind_port: int = 15353
    upstream_sock: Path | None = None
    proc_root: Path = PROC_ROOT
    run_user_root: Path = RUN_USER_ROOT
    owner_home: Path | None = None
    notify_socket: str | None = None


@dataclass
class CachedResponder:
    pid: int
    starttime: int
    pidfd: int


def _run_cmd(
    argv: Sequence[str],
    *,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    timeout: float = CMD_TIMEOUT,
) -> subprocess.CompletedProcess[bytes]:
    try:
        return runner(
            list(argv),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RouteError(f"command {argv[0]} failed: {exc}") from exc


def inspect_link_json(
    link_name: str = LINK_NAME,
    *,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
) -> list[dict[str, Any]] | None:
    res = _run_cmd([IP_BIN, "-j", "-d", "link", "show", "dev", link_name], runner=runner)
    if res.returncode != 0:
        err = res.stderr.decode(_ENC_UTF8, _ERR_REPLACE)
        if "does not exist" in err.lower() or "cannot find device" in err.lower():
            return None
        raise RouteError(f"ip link show failed (rc={res.returncode}): {err.strip()}")
    try:
        parsed = json.loads(res.stdout.decode(_ENC_UTF8))
    except ValueError as exc:
        raise RouteError(f"invalid ip -j -d JSON: {exc}") from exc
    if not isinstance(parsed, list):
        raise RouteError("ip -j -d output must be a JSON list")
    return parsed


def verify_managed_link_json(
    data: list[dict[str, Any]],
    *,
    link_name: str = LINK_NAME,
    link_alias: str = LINK_ALIAS,
) -> None:
    if len(data) != 1 or not isinstance(data[0], dict):
        raise RouteError(f"expected single JSON link entry for {link_name}")
    entry = data[0]
    info = entry.get("linkinfo")
    kind = info.get("info_kind") if isinstance(info, dict) else None
    if entry.get("ifname") != link_name or kind != "dummy" or entry.get("ifalias") != link_alias:
        raise RouteError(
            f"refusing unrecognized interface {link_name!r} "
            f"(kind={kind!r}, alias={entry.get('ifalias')!r})"
        )


def ensure_link_absent(
    link_name: str = LINK_NAME,
    *,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
) -> None:
    data = inspect_link_json(link_name, runner=runner)
    if data is not None:
        raise RouteError(f"interface {link_name!r} still exists after cleanup")


def cleanup_link(
    *,
    link_name: str = LINK_NAME,
    link_alias: str = LINK_ALIAS,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
) -> None:
    data = inspect_link_json(link_name, runner=runner)
    if data is None:
        return
    verify_managed_link_json(data, link_name=link_name, link_alias=link_alias)
    res = _run_cmd([IP_BIN, "link", "del", "dev", link_name], runner=runner)
    if res.returncode != 0:
        err = res.stderr.decode(_ENC_UTF8, _ERR_REPLACE).strip()
        raise RouteError(f"failed to delete {link_name}: {err}")
    ensure_link_absent(link_name, runner=runner)


def _notify_addr(notify_socket: str) -> str | bytes:
    if notify_socket.startswith("@"):
        return b"\x00" + notify_socket[1:].encode(_ENC_UTF8)
    return notify_socket


def send_sd_notify(
    notify_socket: str | None,
    message: str,
    fds: Sequence[int] = (),
) -> None:
    if not notify_socket:
        return
    addr = _notify_addr(notify_socket)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        payload = message.encode(_ENC_UTF8)
        if fds:
            cmsg = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack(f"{len(fds)}i", *fds))]
            sock.sendmsg([payload], cmsg, 0, addr)
        else:
            sock.sendto(payload, addr)
    except OSError as exc:
        raise RouteError(f"NOTIFY_SOCKET send failed: {exc}") from exc
    finally:
        sock.close()


def send_sd_barrier(notify_socket: str | None, *, timeout: float = BARRIER_TIMEOUT) -> None:
    if not notify_socket:
        return
    r_fd, w_fd = os.pipe2(os.O_CLOEXEC)
    try:
        send_sd_notify(notify_socket, "BARRIER=1\n", [w_fd])
        os.close(w_fd)
        w_fd = -1
        poller = select.poll()
        poller.register(r_fd, select.POLLIN | select.POLLHUP)
        if not poller.poll(int(timeout * 1000)):
            raise RouteError("timed out waiting for systemd NOTIFY_SOCKET BARRIER=1")
    finally:
        if w_fd >= 0:
            os.close(w_fd)
        os.close(r_fd)


def release_fdstore_if_link_absent(
    notify_socket: str | None,
    *,
    link_name: str = LINK_NAME,
    link_alias: str = LINK_ALIAS,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
) -> None:
    cleanup_link(link_name=link_name, link_alias=link_alias, runner=runner)
    ensure_link_absent(link_name, runner=runner)
    send_sd_notify(notify_socket, f"FDSTOREREMOVE=1\nFDNAME={FDNAME_UDP}\n")
    send_sd_notify(notify_socket, f"FDSTOREREMOVE=1\nFDNAME={FDNAME_TCP}\n")
    send_sd_barrier(notify_socket)


def read_proc_euid(status_path: Path) -> int:
    try:
        text = status_path.read_text(encoding=_ENC_ASCII)
    except (OSError, UnicodeDecodeError) as exc:
        raise RouteError(f"{_ERR_READ_PREFIX}{status_path}: {exc}") from exc
    for line in text.splitlines():
        if line.startswith("Uid:"):
            fields = line.split()
            if len(fields) >= 3 and fields[2].isdigit():
                return int(fields[2])
            break
    raise RouteError(f"missing Uid line in {status_path}")


def read_proc_starttime(stat_path: Path) -> int:
    try:
        text = stat_path.read_text(encoding=_ENC_ASCII)
    except (OSError, UnicodeDecodeError) as exc:
        raise RouteError(f"{_ERR_READ_PREFIX}{stat_path}: {exc}") from exc
    _, sep, after = text.rpartition(") ")
    if not sep:
        raise RouteError(f"malformed proc stat: {stat_path}")
    fields = after.split()
    if len(fields) < 20 or not fields[19].isdigit():
        raise RouteError(f"missing starttime in {stat_path}")
    return int(fields[19])


def read_proc_cgroup(cgroup_path: Path) -> str:
    try:
        return cgroup_path.read_text(encoding=_ENC_UTF8).strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise RouteError(f"{_ERR_READ_PREFIX}{cgroup_path}: {exc}") from exc


def read_proc_cmdline(cmdline_path: Path) -> list[str]:
    try:
        raw = cmdline_path.read_bytes()
    except OSError as exc:
        raise RouteError(f"{_ERR_READ_PREFIX}{cmdline_path}: {exc}") from exc
    if not raw:
        raise RouteError(f"empty cmdline: {cmdline_path}")
    return [part.decode(_ENC_UTF8, "surrogateescape") for part in raw.rstrip(b"\x00").split(b"\x00")]


def resolve_owner_home(owner_uid: int, override: Path | None = None) -> Path:
    if override is not None:
        return override
    try:
        return Path(pwd.getpwuid(owner_uid).pw_dir)
    except KeyError as exc:
        raise RouteError(f"unknown owner uid {owner_uid}") from exc


def _check_ancestor_dir(cur: Path, owner_uid: int, private_owner: bool) -> bool:
    st = os.lstat(cur)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise UpstreamAuthError(f"unsafe oc-dns script ancestor: {cur}")
    mode = stat.S_IMODE(st.st_mode)
    if cur == Path("/tmp") and st.st_uid == 0 and (mode & stat.S_ISVTX):
        return private_owner
    if st.st_uid not in (0, owner_uid):
        raise UpstreamAuthError(f"unsafe oc-dns script ancestor owner: {cur}")
    if not private_owner and (mode & 0o022) != 0:
        raise UpstreamAuthError(f"unsafe oc-dns script ancestor permissions: {cur}")
    return private_owner or (st.st_uid == owner_uid and (mode & 0o077) == 0)


def _resolve_root_owned_path(path: Path) -> Path:
    if not path.is_absolute() or ".." in path.parts:
        raise UpstreamAuthError(f"invalid path: {path}")
    cur = Path("/")
    parts = path.parts[1:]
    last_idx = len(parts) - 1
    for idx, part in enumerate(parts):
        nxt = cur / part
        try:
            st = os.lstat(nxt)
        except OSError as exc:
            raise UpstreamAuthError(f"cannot stat path component {nxt}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            cur_st = os.lstat(cur)
            if idx == last_idx or st.st_uid != 0 or cur_st.st_uid != 0 or (cur_st.st_mode & 0o022) != 0:
                raise UpstreamAuthError(f"unsafe symlink in path: {nxt}")
            target = Path(os.readlink(nxt))
            cur = Path(os.path.normpath(str(target if target.is_absolute() else (cur / target))))
            continue
        cur = nxt
    return Path(os.path.normpath(str(cur)))


def _resolve_root_owned_home(owner_home: Path, owner_uid: int) -> Path:
    resolved = _resolve_root_owned_path(owner_home)
    private_owner = False
    anc = Path("/")
    for part in resolved.parts[1:]:
        anc = anc / part
        private_owner = _check_ancestor_dir(anc, owner_uid, private_owner)
    return resolved


def _verify_trusted_script(owner_home: Path, owner_uid: int, sandbox_home: Path) -> Path:
    real_home = _resolve_root_owned_home(owner_home, owner_uid)
    script_path = real_home / _DIR_LOCAL / "bin" / _BIN_OC_DNS
    sb_roots = (Path(os.path.abspath(str(sandbox_home))), Path(os.path.realpath(str(sandbox_home))))
    for sb_root in sb_roots:
        if script_path == sb_root or sb_root in script_path.parents:
            raise UpstreamAuthError(f"oc-dns script resolves inside sandbox: {script_path}")
    private_owner = False
    cur = Path("/")
    for part in script_path.parts[1:-1]:
        cur = cur / part
        private_owner = _check_ancestor_dir(cur, owner_uid, private_owner)
    leaf_st = os.lstat(script_path)
    if (
        stat.S_ISLNK(leaf_st.st_mode)
        or not stat.S_ISREG(leaf_st.st_mode)
        or leaf_st.st_uid != owner_uid
        or (leaf_st.st_mode & 0o022) != 0
    ):
        raise UpstreamAuthError(f"unsafe oc-dns script file: {script_path}")
    return real_home


def _verify_proc_exe_inode(
    pdir: Path,
    host_path: Path,
    *,
    expected_uid: int = 0,
    error_cls: type[RouteError] = UpstreamAuthError,
) -> None:
    try:
        proc_st = os.stat(pdir / "exe")
        host_st = os.stat(host_path)
    except OSError as exc:
        raise error_cls(f"cannot stat exe inode for {host_path}: {exc}") from exc
    for label, st in (("process", proc_st), ("host", host_st)):
        if not stat.S_ISREG(st.st_mode) or st.st_uid != expected_uid or (st.st_mode & 0o022) != 0:
            raise error_cls(f"unsafe {label} exe binary permissions: {host_path}")
    if (proc_st.st_dev, proc_st.st_ino) != (host_st.st_dev, host_st.st_ino):
        raise error_cls(f"process exe inode mismatch against host {host_path}")


def _verify_trusted_python_exe(pdir: Path, exe_path: Path, *, expected_uid: int = 0) -> None:
    name = exe_path.name
    if exe_path.parent != Path("/usr/bin") or not name.startswith("python3"):
        raise UpstreamAuthError(f"untrusted responder python executable: {exe_path}")
    _verify_proc_exe_inode(pdir, exe_path, expected_uid=expected_uid, error_cls=UpstreamAuthError)


def _pidfd_is_alive(pidfd: int) -> bool:
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    return not bool(poller.poll(0))


class ResponderCache:
    """Thread-safe holder for a verified responder pidfd (guards poll against close/reuse)."""

    def __init__(self, initial: CachedResponder) -> None:
        self._lock = threading.Lock()
        self._cur: CachedResponder | None = initial

    def matches_alive(self, sender_pid: int) -> CachedResponder | None:
        with self._lock:
            cur = self._cur
            if cur is not None and cur.pid == sender_pid and _pidfd_is_alive(cur.pidfd):
                return CachedResponder(pid=cur.pid, starttime=cur.starttime, pidfd=-1)
            return None

    def update(self, verified: CachedResponder) -> None:
        if verified.pidfd < 0:
            return
        with self._lock:
            prev = self._cur
            if prev is verified:
                return
            prev_alive = prev is not None and _pidfd_is_alive(prev.pidfd)
            if (
                prev is None
                or not _pidfd_is_alive(verified.pidfd)
                or (prev_alive and (prev.pid == verified.pid or verified.starttime < prev.starttime))
            ):
                os.close(verified.pidfd)
                return
            self._cur = verified
            os.close(prev.pidfd)

    def close(self) -> None:
        with self._lock:
            prev = self._cur
            self._cur = None
            if prev is not None:
                os.close(prev.pidfd)


def verify_user_manager(
    owner_uid: int,
    *,
    proc_root: Path = PROC_ROOT,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    pidfd_opener: Callable[[int, int], int] = os.pidfd_open,
    expected_exe: str = SYSTEMD_EXE,
    expected_exe_uid: int = 0,
) -> tuple[int, int]:
    user_unit = f"{_USER_SVC_PREFIX}{owner_uid}.service"
    res = _run_cmd(
        [SYSTEMCTL_BIN, "show", "-p", "MainPID", "--value", user_unit],
        runner=runner,
    )
    if res.returncode != 0:
        raise RouteError(f"cannot inspect {user_unit} MainPID")
    raw_pid = res.stdout.decode(_ENC_ASCII, _ERR_REPLACE).strip()
    if not raw_pid.isdigit() or int(raw_pid) <= 1:
        raise RouteError(f"{user_unit} has invalid MainPID: {raw_pid!r}")
    mgr_pid = int(raw_pid)
    pidfd = pidfd_opener(mgr_pid, 0)
    try:
        pdir = proc_root / str(mgr_pid)
        if read_proc_euid(pdir / _PROC_STATUS) != owner_uid:
            raise RouteError("user manager MainPID euid mismatch")
        cgroup = read_proc_cgroup(pdir / "cgroup")
        if f"{user_unit}/init.scope" not in cgroup:
            raise RouteError(f"user manager cgroup mismatch: {cgroup!r}")
        try:
            exe = os.readlink(pdir / "exe")
        except OSError as exc:
            raise RouteError(f"cannot read user manager exe: {exc}") from exc
        if exe != expected_exe:
            raise RouteError(f"unexpected user manager exe: {exe!r}")
        _verify_proc_exe_inode(pdir, Path(expected_exe), expected_uid=expected_exe_uid, error_cls=RouteError)
        if not _pidfd_is_alive(pidfd):
            raise RouteError("user manager exited during verification")
    except BaseException:
        os.close(pidfd)
        raise
    return mgr_pid, pidfd


def _lookup_cached_responder(
    cache: CachedResponder | ResponderCache | None,
    sender_pid: int,
) -> CachedResponder | None:
    if isinstance(cache, ResponderCache):
        return cache.matches_alive(sender_pid)
    if cache is not None and cache.pid == sender_pid and _pidfd_is_alive(cache.pidfd):
        return cache
    return None


def verify_responder_pid(
    sender_pid: int,
    sender_uid: int,
    cfg: RouteConfig,
    *,
    cache: CachedResponder | ResponderCache | None = None,
    pidfd_opener: Callable[[int, int], int] = os.pidfd_open,
    python_exe_uid: int = 0,
) -> CachedResponder:
    if sender_uid != cfg.owner_uid or sender_pid <= 1:
        raise UpstreamAuthError(f"untrusted responder credentials: pid={sender_pid} uid={sender_uid}")
    cached_hit = _lookup_cached_responder(cache, sender_pid)
    if cached_hit is not None:
        return cached_hit
    pdir = cfg.proc_root / str(sender_pid)
    try:
        pidfd = pidfd_opener(sender_pid, 0)
    except OSError as exc:
        raise UpstreamAuthError(f"cannot pin responder pid {sender_pid}: {exc}") from exc
    try:
        if read_proc_euid(pdir / _PROC_STATUS) != cfg.owner_uid:
            raise UpstreamAuthError("responder euid mismatch")
        starttime = read_proc_starttime(pdir / "stat")
        cgroup = read_proc_cgroup(pdir / "cgroup")
        user_prefix = f"{_USER_SVC_PREFIX}{cfg.owner_uid}.service/"
        if user_prefix not in cgroup or not cgroup.endswith("/oc-dns.service"):
            raise UpstreamAuthError(f"responder cgroup mismatch: {cgroup!r}")
        try:
            exe_target = Path(os.readlink(pdir / "exe"))
        except OSError as exc:
            raise UpstreamAuthError(f"cannot read responder exe: {exc}") from exc
        _verify_trusted_python_exe(pdir, exe_target, expected_uid=python_exe_uid)
        owner_home = resolve_owner_home(cfg.owner_uid, cfg.owner_home)
        real_home = _verify_trusted_script(owner_home, cfg.owner_uid, owner_home / "opencode-sandbox")
        expected_script = real_home / _DIR_LOCAL / "bin" / _BIN_OC_DNS
        cmdline = read_proc_cmdline(pdir / "cmdline")
        if len(cmdline) != 3 or cmdline[0] != PYTHON_BIN or cmdline[1] not in ("-IB", "-I"):
            raise UpstreamAuthError(f"responder cmdline mismatch: {cmdline!r}")
        if _resolve_root_owned_path(Path(cmdline[2])) != expected_script:
            raise UpstreamAuthError(f"responder cmdline mismatch: {cmdline!r}")
        if cmdline[1] == "-I":
            raise UpstreamAuthError(
                "responder is running with outdated -I flags; "
                "run 'systemctl --user restart oc-dns.service' and retry"
            )
        if not _pidfd_is_alive(pidfd):
            raise UpstreamAuthError("responder exited during verification")
    except BaseException:
        os.close(pidfd)
        raise
    fresh = CachedResponder(pid=sender_pid, starttime=starttime, pidfd=pidfd)
    if isinstance(cache, ResponderCache):
        cache.update(fresh)
        return CachedResponder(pid=sender_pid, starttime=starttime, pidfd=-1)
    return fresh


def open_pinned_upstream_sock_path_fd(
    owner_uid: int,
    *,
    run_user_root: Path = RUN_USER_ROOT,
) -> int:
    rt_dir = run_user_root / str(owner_uid)
    rt_fd = os.open(rt_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        rt_st = os.fstat(rt_fd)
        if rt_st.st_uid != owner_uid or stat.S_IMODE(rt_st.st_mode) != 0o700:
            raise UpstreamAuthError(f"unsafe runtime directory {rt_dir}")
        sub_fd = os.open(
            OC_DNS_DIR,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=rt_fd,
        )
        try:
            sub_st = os.fstat(sub_fd)
            if sub_st.st_uid != owner_uid or stat.S_IMODE(sub_st.st_mode) != 0o700:
                raise UpstreamAuthError(f"unsafe oc-dns socket directory under {rt_dir}")
            path_fd = os.open(
                OC_DNS_SOCK,
                os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=sub_fd,
            )
        finally:
            os.close(sub_fd)
    finally:
        os.close(rt_fd)
    sock_st = os.fstat(path_fd)
    if (
        not stat.S_ISSOCK(sock_st.st_mode)
        or sock_st.st_uid != owner_uid
        or stat.S_IMODE(sock_st.st_mode) != 0o600
    ):
        os.close(path_fd)
        raise UpstreamAuthError("unsafe upstream oc-dns.sock ownership or mode")
    return path_fd


def _extract_scm_cred(ancdata: Sequence[tuple[int, int, bytes]]) -> tuple[int, int, int]:
    for cmsg_level, cmsg_type, cmsg_data in ancdata:
        if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_CREDENTIALS:
            return struct.unpack(_SO_PEERCRED_FMT, cmsg_data[:_SO_PEERCRED_SIZE])
    raise UpstreamAuthError("missing SCM_CREDENTIALS on upstream chunk")


def _recv_exact_with_creds(
    sock: socket.socket,
    length: int,
    *,
    expected_uid: int,
    expected_pid: int | None = None,
) -> tuple[bytes, int, int]:
    buf = bytearray()
    seen_pid: int | None = expected_pid
    seen_uid: int | None = None
    while len(buf) < length:
        chunk, ancdata, _flags, _addr = sock.recvmsg(length - len(buf), _CMSG_CRED_SPACE)
        if not chunk:
            raise RouteError("upstream closed connection mid-frame")
        pid, uid, _gid = _extract_scm_cred(ancdata)
        if uid != expected_uid:
            raise UpstreamAuthError(f"upstream SCM_CREDENTIALS uid mismatch: {uid} != {expected_uid}")
        if seen_pid is not None and pid != seen_pid:
            raise UpstreamAuthError(f"upstream SCM_CREDENTIALS pid changed mid-reply: {pid} != {seen_pid}")
        seen_pid = pid
        seen_uid = uid
        buf.extend(chunk)
    if seen_pid is None or seen_uid is None:
        raise UpstreamAuthError("no SCM_CREDENTIALS observed on upstream reply")
    return bytes(buf), seen_pid, seen_uid


def connect_and_exchange_upstream(
    payload: bytes,
    cfg: RouteConfig,
    mgr_pid: int,
    *,
    cache: CachedResponder | ResponderCache | None = None,
    pidfd_opener: Callable[[int, int], int] = os.pidfd_open,
    python_exe_uid: int = 0,
    timeout: float = UPSTREAM_TIMEOUT,
) -> tuple[bytes | None, CachedResponder]:
    if not (MIN_DNS_PACKET <= len(payload) <= MAX_DNS_PACKET):
        raise RouteError("DNS relay payload out of bounds")
    path_fd = open_pinned_upstream_sock_path_fd(cfg.owner_uid, run_user_root=cfg.run_user_root)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect(f"/proc/self/fd/{path_fd}")
    except OSError as exc:
        sock.close()
        raise RouteError(f"failed to connect to pinned upstream socket: {exc}") from exc
    finally:
        os.close(path_fd)
    try:
        raw_cred = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, _SO_PEERCRED_SIZE)
        peer_pid, peer_uid, _peer_gid = struct.unpack(_SO_PEERCRED_FMT, raw_cred)
        if peer_uid != cfg.owner_uid or peer_pid != mgr_pid:
            raise UpstreamAuthError(
                f"upstream SO_PEERCRED mismatch: got ({peer_pid}, {peer_uid}), expected ({mgr_pid}, {cfg.owner_uid})"
            )
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        sock.sendall(struct.pack("!H", len(payload)) + payload)
        hdr, sender_pid, sender_uid = _recv_exact_with_creds(
            sock, 2, expected_uid=cfg.owner_uid
        )
        reply_len = struct.unpack("!H", hdr)[0]
        if reply_len == 0:
            verified = verify_responder_pid(
                sender_pid,
                sender_uid,
                cfg,
                cache=cache,
                pidfd_opener=pidfd_opener,
                python_exe_uid=python_exe_uid,
            )
            return None, verified
        if not (MIN_DNS_PACKET <= reply_len <= MAX_DNS_PACKET):
            raise RouteError(f"upstream reply length out of bounds: {reply_len}")
        body, body_pid, body_uid = _recv_exact_with_creds(
            sock, reply_len, expected_uid=cfg.owner_uid, expected_pid=sender_pid
        )
        verified = verify_responder_pid(
            body_pid,
            body_uid,
            cfg,
            cache=cache,
            pidfd_opener=pidfd_opener,
            python_exe_uid=python_exe_uid,
        )
        return body, verified
    finally:
        sock.close()


def build_udp_servfail_if_query(req: bytes) -> bytes | None:
    if len(req) < MIN_DNS_PACKET or (req[2] & 0x80) != 0:
        return None
    txid, req_flags = struct.unpack("!HH", req[:4])
    resp_flags = 0x8000 | (req_flags & 0x7900) | 2
    return struct.pack("!HHHHHH", txid, resp_flags, 0, 0, 0, 0)


def _validate_bound_socket(
    sock: socket.socket,
    bind_addr: str,
    bind_port: int,
    expected_type: int,
) -> None:
    if sock.family != socket.AF_INET or sock.type != expected_type:
        raise RouteError(f"unexpected inherited socket family/type: {sock.family}/{sock.type}")
    if sock.getsockname() != (bind_addr, bind_port):
        raise RouteError(f"socket bound to unexpected address {sock.getsockname()!r}")
    if sock.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT) != 0:
        raise RouteError("SO_REUSEPORT must be disabled on reserved DNS socket")
    os.set_inheritable(sock.fileno(), False)


def acquire_or_bind_sockets(
    bind_addr: str,
    bind_port: int,
    *,
    env: dict[str, str] | None = None,
) -> tuple[socket.socket, socket.socket, bool]:
    cur_env = os.environ if env is None else env
    raw_fds = cur_env.get("LISTEN_FDS", "")
    raw_pid = cur_env.get("LISTEN_PID", "")
    if raw_fds and raw_pid == str(os.getpid()):
        if raw_fds != "2":
            raise RouteError(f"expected 2 inherited fdstore sockets, got {raw_fds!r}")
        names = cur_env.get("LISTEN_FDNAMES", "").split(":")
        if names != [FDNAME_UDP, FDNAME_TCP]:
            raise RouteError(f"unexpected LISTEN_FDNAMES: {names!r}")
        udp = socket.socket(fileno=3)
        tcp = socket.socket(fileno=4)
        try:
            _validate_bound_socket(udp, bind_addr, bind_port, socket.SOCK_DGRAM)
            _validate_bound_socket(tcp, bind_addr, bind_port, socket.SOCK_STREAM)
            udp.setblocking(False)
            tcp.setblocking(False)
        except BaseException:
            udp.close()
            tcp.close()
            raise
        return udp, tcp, True
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        os.set_inheritable(udp.fileno(), False)
        os.set_inheritable(tcp.fileno(), False)
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 0)
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 0)
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        udp.bind((bind_addr, bind_port))
        tcp.bind((bind_addr, bind_port))
        tcp.listen(32)
        udp.setblocking(False)
        tcp.setblocking(False)
    except OSError as exc:
        udp.close()
        tcp.close()
        raise RouteError(f"failed to bind {bind_addr}:{bind_port}: {exc}") from exc
    return udp, tcp, False


def store_sockets_in_fdstore(
    udp: socket.socket,
    tcp: socket.socket,
    notify_socket: str | None,
    *,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
) -> None:
    if not notify_socket:
        raise RouteError("NOTIFY_SOCKET is required to reserve DNS sockets in PID 1 fdstore")
    send_sd_notify(notify_socket, f"FDSTORE=1\nFDPOLL=0\nFDNAME={FDNAME_UDP}\n", [udp.fileno()])
    send_sd_notify(notify_socket, f"FDSTORE=1\nFDPOLL=0\nFDNAME={FDNAME_TCP}\n", [tcp.fileno()])
    send_sd_barrier(notify_socket)
    res = _run_cmd(
        [SYSTEMCTL_BIN, "show", "-p", "NFileDescriptorStore", "--value", UNIT_NAME],
        runner=runner,
    )
    if res.returncode != 0 or res.stdout.decode(_ENC_ASCII, _ERR_REPLACE).strip() != "2":
        raise RouteError(
            f"failed to verify NFileDescriptorStore == 2 (rc={res.returncode}, out={res.stdout!r})"
        )


def configure_route_link(
    bind_addr: str,
    bind_port: int,
    *,
    link_name: str = LINK_NAME,
    link_alias: str = LINK_ALIAS,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
) -> None:
    existing = inspect_link_json(link_name, runner=runner)
    if existing is not None:
        verify_managed_link_json(existing, link_name=link_name, link_alias=link_alias)
    else:
        for cmd in (
            [IP_BIN, "link", "add", "name", link_name, "type", "dummy"],
            [IP_BIN, "link", "set", "dev", link_name, "alias", link_alias],
        ):
            res = _run_cmd(cmd, runner=runner)
            if res.returncode != 0:
                raise RouteError(f"ip link setup failed: {res.stderr.decode(_ENC_UTF8, _ERR_REPLACE).strip()}")
    target_dns = f"{bind_addr}:{bind_port}"
    cmds = (
        [IP_BIN, "link", "set", "dev", link_name, "up"],
        [RESOLVECTL_BIN, "default-route", link_name, "no"],
        [RESOLVECTL_BIN, "dnssec", link_name, "no"],
        [RESOLVECTL_BIN, "llmnr", link_name, "no"],
        [RESOLVECTL_BIN, "mdns", link_name, "no"],
        [RESOLVECTL_BIN, "domain", link_name, DNS_DOMAIN],
        [RESOLVECTL_BIN, "dns", link_name, target_dns],
    )
    for cmd in cmds:
        res = _run_cmd(cmd, runner=runner)
        if res.returncode != 0:
            raise RouteError(f"{cmd[0]} failed: {res.stderr.decode(_ENC_UTF8, _ERR_REPLACE).strip()}")
    status = _run_cmd([RESOLVECTL_BIN, "status", link_name], runner=runner)
    out = status.stdout.decode(_ENC_UTF8, _ERR_REPLACE)
    if (
        status.returncode != 0
        or "Default Route: no" not in out
        or DNS_DOMAIN not in out
        or target_dns not in out
    ):
        raise RouteError(f"resolvectl status verification failed for {link_name}")


def _build_selfcheck_query() -> bytes:
    # Standard A query for oc-sandbox.internal (RD=0, qdcount=1)
    qname = b"\x0aoc-sandbox\x08internal\x00"
    return struct.pack("!HHHHHH", 0x4242, 0x0000, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


def wait_for_verified_upstream(
    cfg: RouteConfig,
    mgr_pid: int,
    *,
    deadline_sec: float = STARTUP_WAIT_SEC,
    sleep_fn: Callable[[float], None] = time.sleep,
    exchange_fn: Callable[..., tuple[bytes | None, CachedResponder]] = connect_and_exchange_upstream,
) -> CachedResponder:
    query = _build_selfcheck_query()
    end = time.monotonic() + deadline_sec
    last_err: Exception | None = None
    while True:
        try:
            reply, verified = exchange_fn(query, cfg, mgr_pid)
            if reply is not None and len(reply) >= MIN_DNS_PACKET and reply[:2] == b"\x42\x42":
                return verified
            if verified.pidfd >= 0:
                os.close(verified.pidfd)
            last_err = RouteError("invalid self-check reply from oc-dns")
        except (OSError, RouteError) as exc:
            last_err = exc
        if time.monotonic() >= end:
            raise RouteError(f"upstream oc-dns verification timed out: {last_err}") from last_err
        sleep_fn(0.2)


def _recv_exact_stream(conn: socket.socket, length: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < length:
        chunk = conn.recv(length - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def handle_tcp_relay_client(
    conn: socket.socket,
    exchange: Callable[[bytes], bytes | None],
) -> None:
    try:
        conn.settimeout(TCP_CLIENT_TIMEOUT)
        for _ in range(MAX_TCP_REQUESTS_PER_CONN):
            hdr = _recv_exact_stream(conn, 2)
            if hdr is None:
                return
            frame_len = struct.unpack("!H", hdr)[0]
            if not (MIN_DNS_PACKET <= frame_len <= MAX_DNS_PACKET):
                return
            payload = _recv_exact_stream(conn, frame_len)
            if payload is None:
                return
            reply = exchange(payload)
            if reply is None:
                continue
            conn.sendall(struct.pack("!H", len(reply)) + reply)
    except (OSError, RouteError):
        return
    finally:
        conn.close()


def handle_udp_relay_datagram(
    udp: socket.socket,
    data: bytes,
    peer: tuple[str, int],
    exchange: Callable[[bytes], bytes | None],
) -> None:
    if not (MIN_DNS_PACKET <= len(data) <= MAX_DNS_PACKET):
        return
    try:
        reply = exchange(data)
    except UpstreamAuthError:
        return
    except RouteError:
        reply = build_udp_servfail_if_query(data)
    if reply is not None:
        try:
            udp.sendto(reply, peer)
        except OSError:
            return


def _check_upstream_socket_present(cfg: RouteConfig) -> bool:
    try:
        fd = open_pinned_upstream_sock_path_fd(cfg.owner_uid, run_user_root=cfg.run_user_root)
    except (OSError, RouteError):
        return False
    os.close(fd)
    return True


def _signal_stop_fd(stop_w: int) -> None:
    try:
        os.write(stop_w, b"x")
    except OSError:
        return


@dataclass(frozen=True)
class _RelayHandles:
    udp: socket.socket
    tcp: socket.socket
    mgr_pidfd: int
    stop_r: int
    stop_w: int


def _try_accept_udp(
    handles: _RelayHandles,
    udp_pool: ThreadPoolExecutor,
    udp_sem: threading.BoundedSemaphore,
    exchange: Callable[[bytes], bytes | None],
) -> None:
    try:
        raw, peer = handles.udp.recvfrom(MAX_DNS_PACKET + 1)
    except OSError:
        return
    if udp_sem.acquire(blocking=False):
        udp_pool.submit(_run_bounded_udp, handles.udp, raw, peer, exchange, udp_sem)


def _try_accept_tcp(
    handles: _RelayHandles,
    tcp_pool: ThreadPoolExecutor,
    tcp_sem: threading.BoundedSemaphore,
    exchange: Callable[[bytes], bytes | None],
) -> None:
    try:
        client, _peer = handles.tcp.accept()
    except OSError:
        return
    if tcp_sem.acquire(blocking=False):
        tcp_pool.submit(_run_bounded_tcp, client, exchange, tcp_sem)
    else:
        client.close()


def _dispatch_relay_events(
    fds: set[int],
    handles: _RelayHandles,
    udp_pool: ThreadPoolExecutor,
    tcp_pool: ThreadPoolExecutor,
    sems: tuple[threading.BoundedSemaphore, threading.BoundedSemaphore],
    exchange: Callable[[bytes], bytes | None],
) -> None:
    udp_sem, tcp_sem = sems
    if handles.udp.fileno() in fds:
        _try_accept_udp(handles, udp_pool, udp_sem, exchange)
    if handles.tcp.fileno() in fds:
        _try_accept_tcp(handles, tcp_pool, tcp_sem, exchange)


def _run_bounded_udp(
    udp: socket.socket,
    raw: bytes,
    peer: tuple[str, int],
    exchange: Callable[[bytes], bytes | None],
    sem: threading.BoundedSemaphore,
) -> None:
    try:
        handle_udp_relay_datagram(udp, raw, peer, exchange)
    finally:
        sem.release()


def _run_bounded_tcp(
    client: socket.socket,
    exchange: Callable[[bytes], bytes | None],
    sem: threading.BoundedSemaphore,
) -> None:
    try:
        handle_tcp_relay_client(client, exchange)
    finally:
        sem.release()


def _run_relay_loop(
    handles: _RelayHandles,
    cfg: RouteConfig,
    mgr_pid: int,
    initial_cache: CachedResponder,
) -> None:
    responder_cache = ResponderCache(initial_cache)

    def exchange(payload: bytes) -> bytes | None:
        try:
            reply, _verified = connect_and_exchange_upstream(payload, cfg, mgr_pid, cache=responder_cache)
        except UpstreamAuthError:
            _signal_stop_fd(handles.stop_w)
            raise
        return reply

    sems = (threading.BoundedSemaphore(MAX_UDP_WORKERS), threading.BoundedSemaphore(MAX_TCP_WORKERS))
    poller = select.poll()
    for fd in (handles.udp.fileno(), handles.tcp.fileno(), handles.mgr_pidfd, handles.stop_r):
        poller.register(fd, select.POLLIN)
    next_upstream_check = time.monotonic() + POLL_INTERVAL_SEC
    try:
        with (
            ThreadPoolExecutor(max_workers=MAX_UDP_WORKERS) as udp_pool,
            ThreadPoolExecutor(max_workers=MAX_TCP_WORKERS) as tcp_pool,
        ):
            while True:
                fds = {fd for fd, _ in poller.poll(int(POLL_INTERVAL_SEC * 1000))}
                if handles.mgr_pidfd in fds or handles.stop_r in fds:
                    break
                _dispatch_relay_events(fds, handles, udp_pool, tcp_pool, sems, exchange)
                now = time.monotonic()
                if now >= next_upstream_check:
                    next_upstream_check = now + POLL_INTERVAL_SEC
                    if not _check_upstream_socket_present(cfg):
                        break
    finally:
        responder_cache.close()


def run_service(
    cfg: RouteConfig,
    *,
    runner: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    pidfd_opener: Callable[[int, int], int] = os.pidfd_open,
) -> int:
    notify = os.environ.get("NOTIFY_SOCKET") if cfg.notify_socket is None else cfg.notify_socket
    udp, tcp, adopted = acquire_or_bind_sockets(cfg.bind_addr, cfg.bind_port)
    mgr_pidfd = -1
    stop_r, stop_w = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        if not adopted:
            store_sockets_in_fdstore(udp, tcp, notify, runner=runner)
        mgr_pid, mgr_pidfd = verify_user_manager(
            cfg.owner_uid,
            proc_root=cfg.proc_root,
            runner=runner,
            pidfd_opener=pidfd_opener,
        )
        cached = wait_for_verified_upstream(cfg, mgr_pid)
        try:
            configure_route_link(cfg.bind_addr, cfg.bind_port, runner=runner)
            send_sd_notify(notify, "READY=1\n")
        except BaseException:
            os.close(cached.pidfd)
            raise

        def _on_signal(_signum: int, _frame: Any) -> None:
            _signal_stop_fd(stop_w)

        signal.signal(signal.SIGTERM, _on_signal)
        signal.signal(signal.SIGINT, _on_signal)
        handles = _RelayHandles(udp=udp, tcp=tcp, mgr_pidfd=mgr_pidfd, stop_r=stop_r, stop_w=stop_w)
        _run_relay_loop(handles, cfg, mgr_pid, cached)
        cleanup_link(runner=runner)
        return 0
    finally:
        os.close(stop_r)
        os.close(stop_w)
        if mgr_pidfd >= 0:
            os.close(mgr_pidfd)
        udp.close()
        tcp.close()


_FLAG_UPSTREAM_SOCK = "--upstream-sock"


def _parse_kv_flags(args: Sequence[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    idx = 0
    while idx < len(args):
        flag = args[idx]
        if idx + 1 >= len(args):
            raise RouteError(f"missing value for {flag}")
        if flag not in {"--owner-uid", "--bind-addr", "--bind-port", _FLAG_UPSTREAM_SOCK}:
            raise RouteError(f"unknown option: {flag}")
        parsed[flag] = args[idx + 1]
        idx += 2
    return parsed


def _parse_run_args(args: Sequence[str]) -> RouteConfig:
    opts = _parse_kv_flags(args)
    raw_uid = opts.get("--owner-uid")
    bind_addr = opts.get("--bind-addr", _DEFAULT_BIND_ADDR)
    bind_port = int(opts.get("--bind-port", "15353"))
    if raw_uid is None:
        raise RouteError("invalid route configuration")
    owner_uid = int(raw_uid)
    if owner_uid <= 0 or bind_addr != _DEFAULT_BIND_ADDR or not (1024 <= bind_port <= 65535):
        raise RouteError("invalid route configuration")
    expected_sock = RUN_USER_ROOT / str(owner_uid) / OC_DNS_DIR / OC_DNS_SOCK
    if _FLAG_UPSTREAM_SOCK in opts and Path(opts[_FLAG_UPSTREAM_SOCK]) != expected_sock:
        raise RouteError(f"unexpected upstream socket path: {opts[_FLAG_UPSTREAM_SOCK]}")
    return RouteConfig(
        owner_uid=owner_uid,
        bind_addr=bind_addr,
        bind_port=bind_port,
        upstream_sock=expected_sock,
    )


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print("usage: oc-sandbox-dns-route <run|cleanup> [args...]", file=sys.stderr)
        return 2
    cmd, rest = args[0], args[1:]
    try:
        if cmd == "run":
            return run_service(_parse_run_args(rest))
        if cmd == "cleanup":
            if rest == ["--release-fdstore"]:
                release_fdstore_if_link_absent(os.environ.get("NOTIFY_SOCKET"))
                return 0
            if not rest:
                cleanup_link()
                return 0
            raise RouteError(f"unknown cleanup args: {rest!r}")
        raise RouteError(f"unknown subcommand: {cmd!r}")
    except (RouteError, OSError, ValueError) as exc:
        print(f"oc-sandbox-dns-route: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
