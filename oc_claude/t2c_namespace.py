"""Dedicated systemd-run + bwrap T2c holder namespace builder, config lock, and post-run scan (I1/I9/I10)."""

from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
import errno
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import struct
import subprocess
import time

from oc_providers.ordinary_holds import POST_RUN_ANOMALY_FINDING_KINDS

from .t2c_launch import (
    HOLDER_CONNECTION_CLOSE_HEADER,
    HOLDER_CUSTOM_HEADERS_ENV,
    HOST_BWRAP_PATH,
    T2cRefusal,
    _has_forbidden_control_chars,
    managed_settings_payload,
    validate_holder_mount_disjoint,
)


DEFAULT_RUNTIME_MAX_SEC = 7200
_UNIT_RE = re.compile(r"oc-claude-t2c-[0-9a-f]{24}\.service\Z", re.ASCII)
_HEX64_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_BIN_MOUNT = "/run/oc-claude-bin"
_CFG_MOUNT = "/run/oc-claude-cfg"
_SCRATCH_MOUNT = "/run/oc-holder-scratch"
_MANAGED_SETTINGS_MOUNT = "/etc/claude-code"
_PYTHON = "/usr/bin/python3"
_REFRESH_LOCK = "refresh.lock"
_DIR_HOST = "host"
_MSG_NS = "namespace"
_OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_OPEN_RO_NOFOLLOW = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_RUN_HOST_ROOT = Path("/run/host")
_OVERFLOW_NOBODY_UID = 65534
_PROFILE_LABEL_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}\Z", re.ASCII)
_REAL_CLI_MODE_NOTE_DIRS: frozenset[str] = frozenset({
    "plugins", "sessions", "dev-mods", "rm-guard", "seed-admin",
})
HOST_PYTHON_PATH = _PYTHON
PUBLIC_CA_DEST_PATHS: tuple[str, ...] = (
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
)
SYSTEM_PUBLIC_CA_PATHS: tuple[str, ...] = PUBLIC_CA_DEST_PATHS
_MAX_TRUSTED_SYMLINK_HOPS = 16
BWRAP_REQUIRED_SINGLETON_FLAGS: tuple[str, ...] = (
    "--unshare-all", "--unshare-user", "--disable-userns",
    "--new-session", "--die-with-parent", "--clearenv",
)
BWRAP_CAP_DROP_VALUE = "ALL"
BWRAP_PROC_MOUNT = "/proc"
BWRAP_DEV_MOUNT = "/dev"
BWRAP_ETC_MOUNT = "/etc"
BWRAP_USR_MOUNT = "/usr"
_LIB_MOUNT = "/lib"
_LIB64_MOUNT = "/lib64"
_LD_SO_CACHE_PATH = "/etc/ld.so.cache"
BWRAP_ALLOWED_SYMLINKS: frozenset[tuple[str, str]] = frozenset({
    ("usr/bin", "/bin"),
    ("usr/lib", _LIB_MOUNT),
    ("usr/lib64", _LIB64_MOUNT),
})
BWRAP_SYSTEM_RO_IDENTITY_DESTS: frozenset[str] = frozenset({BWRAP_USR_MOUNT, _LIB_MOUNT, _LIB64_MOUNT})
BWRAP_REQUIRED_RO_BIND_DESTS: frozenset[str] = frozenset({
    BWRAP_USR_MOUNT, BWRAP_ETC_MOUNT, _MANAGED_SETTINGS_MOUNT, _BIN_MOUNT,
})
BWRAP_REQUIRE_EGRESS_BRIDGE_FLAG = "--require-egress-bridge"
_CLAUDE_BACKUP_NAME_RE = re.compile(r"^\.claude\.json\.backup\.\d{1,20}\Z", re.ASCII)
_MAX_SCAN_DEPTH = 16
_MAX_SCAN_ENTRIES = 4096

_FORBIDDEN_HOLDER_ENV_EXACT = frozenset({
    "NODE_OPTIONS", "NODE_EXTRA_CA_CERTS", "NODE_TLS_REJECT_UNAUTHORIZED",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    "CLAUDE_CODE_SIMPLE", "CLAUDE_CODE_EFFORT_LEVEL", "MCP_TOOL_TIMEOUT",
    "GCONV_PATH", "HOSTALIASES",
})
_FORBIDDEN_HOLDER_ENV_PROXY_LOWER = frozenset({"http_proxy", "https_proxy", "all_proxy", "no_proxy"})
_FORBIDDEN_HOLDER_ENV_PREFIXES: tuple[str, ...] = (
    "ANTHROPIC_", "CLAUDE_CODE_USE_", "CLAUDE_CODE_OAUTH_", "LD_", "PYTHON",
)
_TMP_MOUNT = os.path.join("/", "tmp")
BWRAP_WRITABLE_BIND_DESTS: frozenset[str] = frozenset({_TMP_MOUNT, _CFG_MOUNT, _SCRATCH_MOUNT})
_PASSWD_HOME_FORBIDDEN_MOUNTS: tuple[str, ...] = (
    "/etc", "/usr", "/bin", _LIB_MOUNT, _LIB64_MOUNT, "/proc", "/dev", _TMP_MOUNT,
    _BIN_MOUNT, _CFG_MOUNT, _SCRATCH_MOUNT, _MANAGED_SETTINGS_MOUNT,
)

# Pre-exec trampoline: sets RLIMIT_CORE=0, verifies the post-mount tree digest inside the
# read-only /run/oc-claude-bin bind mount and verifies the pinned entrypoint via O_NOFOLLOW
# inside that open root fd before execv() to close I2 TOCTOU, sets PR_SET_DUMPABLE=0 on the
# trampoline itself (note: Linux fs/exec.c resets dumpable to 1 across execve() of a readable
# non-setuid binary under rootless same-UID; RLIMIT_CORE=0, namespaces, seccomp, and SELinux
# MCS survive execve()), and execs the verified pinned entrypoint.
_PRE_EXEC_TRAMPOLINE = """
import ctypes, hashlib, hmac, os, resource, socket, stat, struct, sys

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
os.umask(0o077)
try:
    ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)
except OSError:
    pass
argv = sys.argv[1:]
req_bridge = False
if argv and argv[0] == "--require-egress-bridge":
    req_bridge = True
    argv = argv[1:]
if len(argv) < 4:
    raise SystemExit(126)
root, expected, rel_entry, target_exe = argv[0], argv[1], argv[2], argv[3]
if req_bridge:
    def _listen_addrs(path):
        addrs = set()
        with open(path, "r", encoding="ascii") as fh:
            for line in fh.read().splitlines()[1:]:
                cols = line.split()
                if len(cols) >= 4 and cols[3].upper() == "0A":
                    addrs.add(cols[1].upper())
        return addrs
    expected_tcp = {f"{struct.unpack('=I', socket.inet_aton(ip))[0]:08X}:01BB" for ip in ("127.0.0.1", "127.0.0.2")}
    if _listen_addrs("/proc/net/tcp") != expected_tcp:
        raise SystemExit(126)
    if os.path.exists("/proc/net/tcp6") and _listen_addrs("/proc/net/tcp6"):
        raise SystemExit(126)
    with open("/proc/self/status", "r", encoding="ascii") as fh:
        status_lines = fh.read().splitlines()
    cap_eff = next((l.split(":", 1)[1].strip() for l in status_lines if l.startswith("CapEff:")), "")
    seccomp_mode = next((l.split(":", 1)[1].strip() for l in status_lines if l.startswith("Seccomp:")), "")
    if cap_eff != "0000000000000000" or seccomp_mode != "2":
        raise SystemExit(126)
    with open("/proc/net/dev", "r", encoding="ascii") as fh:
        ifaces = {l.split(":", 1)[0].strip() for l in fh.read().splitlines()[2:] if ":" in l}
    if ifaces != {"lo"}:
        raise SystemExit(126)
    with open("/proc/self/net/route", "r", encoding="ascii") as fh:
        routes = [l for l in fh.read().splitlines()[1:] if l.strip()]
    if routes:
        raise SystemExit(126)
if not rel_entry or rel_entry.startswith("/") or any(s in ("", ".", "..") for s in rel_entry.split("/")):
    raise SystemExit(126)
recs = []
def walk(dfd, pre):
    for n in sorted(os.listdir(dfd)):
        rel = f"{pre}/{n}" if pre else n
        st = os.lstat(n, dir_fd=dfd)
        if stat.S_ISDIR(st.st_mode):
            recs.append(f"D\\0{rel}")
            sfd = os.open(n, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
            try:
                walk(sfd, rel)
            finally:
                os.close(sfd)
        elif stat.S_ISREG(st.st_mode):
            ffd = os.open(n, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
            try:
                h = hashlib.sha256()
                while True:
                    c = os.read(ffd, 65536)
                    if not c:
                        break
                    h.update(c)
                ex = 1 if (stat.S_IMODE(os.fstat(ffd).st_mode) & 0o100) else 0
                recs.append(f"F\\0{rel}\\0{ex}\\0{h.hexdigest()}")
            finally:
                os.close(ffd)
        elif stat.S_ISLNK(st.st_mode):
            recs.append(f"L\\0{rel}\\0{os.readlink(n, dir_fd=dfd)}")
        else:
            raise SystemExit(126)
rfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
try:
    walk(rfd, "")
    dh = hashlib.sha256(b"oc-claude-pin-tree:v1\\n")
    for r in recs:
        dh.update(r.encode("utf-8") + b"\\n")
    if not hmac.compare_digest(dh.hexdigest(), expected):
        raise SystemExit(126)
    parts = rel_entry.split("/")
    cur_fd = rfd
    opened = []
    try:
        for seg in parts[:-1]:
            cur_fd = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=cur_fd)
            opened.append(cur_fd)
        efd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=cur_fd)
        opened.append(efd)
        est = os.fstat(efd)
        if not stat.S_ISREG(est.st_mode) or not (stat.S_IMODE(est.st_mode) & 0o100):
            raise SystemExit(126)
    finally:
        for fd in reversed(opened):
            os.close(fd)
finally:
    os.close(rfd)
real_root = os.path.realpath(root)
expected_exe = os.path.join(real_root, rel_entry)
if os.path.realpath(target_exe) != expected_exe or target_exe != os.path.join(root, rel_entry):
    raise SystemExit(126)
os.execv(target_exe, argv[3:])
"""
BWRAP_TRAMPOLINE_PREFIX: tuple[str, ...] = (_PYTHON, "-IBS", "-c", _PRE_EXEC_TRAMPOLINE)

_HOLDER_INTERNAL_MOUNTS: tuple[str, ...] = (
    _BIN_MOUNT,
    _CFG_MOUNT,
    _SCRATCH_MOUNT,
    _MANAGED_SETTINGS_MOUNT,
)


@dataclass(frozen=True, slots=True)
class T2cNamespacePlan:
    """Verified rootless systemd-run + bwrap launch plan for one Claude T2c holder spawn."""

    unit: str
    description: str
    argv: tuple[str, ...]
    workspace_dir: Path
    managed_settings_dir: Path
    etc_dir: Path
    scratch_dir: Path
    config_lock_path: Path
    post_execve_dumpable_note: str


@dataclass(frozen=True, slots=True)
class PostRunScan:
    """Post-run sentinel result separating hard anomalies from observational config notes."""

    anomalies: tuple[str, ...]
    config_notes: tuple[str, ...]


def reserve_t2c_unit() -> str:
    return f"oc-claude-t2c-{secrets.token_hex(12)}.service"


def _is_safe_relpath(relpath: str) -> bool:
    if type(relpath) is not str or not relpath or relpath.startswith("/") or relpath.endswith("/") or "\x00" in relpath:
        return False
    return not any(seg in ("", ".", "..") for seg in relpath.split("/"))


def _require_private_dir(path: Path, *, uid: int, field: str) -> None:
    if not isinstance(path, Path) or not path.is_absolute():
        raise T2cRefusal("untrusted_namespace_path", direction=_DIR_HOST, message_type=_MSG_NS, field=field, refusal_class="upstream")
    try:
        info = path.lstat()
    except OSError:
        raise T2cRefusal("missing_namespace_dir", direction=_DIR_HOST, message_type=_MSG_NS, field=field, refusal_class="upstream") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
        raise T2cRefusal("insecure_namespace_dir", direction=_DIR_HOST, message_type=_MSG_NS, field=field, refusal_class="upstream")


def _require_trusted_pinned_tree(path: Path, *, uid: int) -> None:
    if not isinstance(path, Path) or not path.is_absolute():
        raise T2cRefusal("invalid_pinned_tree_root", direction=_DIR_HOST, message_type=_MSG_NS, field="pinned_tree_root", refusal_class="upstream")
    try:
        info = path.lstat()
    except OSError:
        raise T2cRefusal("invalid_pinned_tree_root", direction=_DIR_HOST, message_type=_MSG_NS, field="pinned_tree_root", refusal_class="upstream") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or (stat.S_IMODE(info.st_mode) & 0o022):
        raise T2cRefusal("invalid_pinned_tree_root", direction=_DIR_HOST, message_type=_MSG_NS, field="pinned_tree_root", refusal_class="upstream")


def _mk_private(path: Path, *, uid: int) -> None:
    path.mkdir(mode=0o700)
    _require_private_dir(path, uid=uid, field=path.name)


def _write_private_file(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)


class _NonExecutableSystemFileError(Exception):
    """Internal signal distinguishing a non-executable trusted binary from a custody failure."""


def _is_valid_abs_norm_path(path: object, *, allow_root: bool) -> bool:
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        return False
    if not allow_root and path == "/":
        return False
    if _has_forbidden_control_chars(path, allow_ws=False):
        return False
    return os.path.normpath(path) == path


def _is_trusted_owner_and_mode(st: os.stat_result, *, allowed_uids: tuple[int, ...]) -> bool:
    return st.st_uid in allowed_uids and (stat.S_IMODE(st.st_mode) & 0o022) == 0


def _close_fd_stack(fd_stack: list[int]) -> None:
    while fd_stack:
        os.close(fd_stack.pop())


def _open_trusted_root_fd(
    root_dir: str,
    *,
    allowed_uids: tuple[int, ...],
    refusal_code: str,
    refusal_field: str,
) -> int:
    if not _is_valid_abs_norm_path(root_dir, allow_root=True):
        raise T2cRefusal(refusal_code, direction=_DIR_HOST, message_type=_MSG_NS, field=refusal_field, refusal_class="upstream")
    try:
        cur_fd = os.open("/", _OPEN_DIR)
    except OSError:
        raise T2cRefusal(refusal_code, direction=_DIR_HOST, message_type=_MSG_NS, field=refusal_field, refusal_class="upstream") from None
    try:
        if not _is_trusted_owner_and_mode(os.fstat(cur_fd), allowed_uids=allowed_uids):
            raise T2cRefusal(refusal_code, direction=_DIR_HOST, message_type=_MSG_NS, field=refusal_field, refusal_class="upstream")
        for seg in (p for p in root_dir.split("/") if p):
            nxt_fd = os.open(seg, _OPEN_DIR, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt_fd
            if not _is_trusted_owner_and_mode(os.fstat(cur_fd), allowed_uids=allowed_uids):
                raise T2cRefusal(refusal_code, direction=_DIR_HOST, message_type=_MSG_NS, field=refusal_field, refusal_class="upstream")
        return cur_fd
    except OSError:
        os.close(cur_fd)
        raise T2cRefusal(refusal_code, direction=_DIR_HOST, message_type=_MSG_NS, field=refusal_field, refusal_class="upstream") from None
    except BaseException:
        os.close(cur_fd)
        raise


def _follow_trusted_symlink(
    seg: str,
    *,
    cur_fd: int,
    fd_stack: list[int],
    path_stack: list[str],
    pending: list[str],
    hops: int,
    refusal_code: str,
    refusal_field: str,
) -> int:
    if hops >= _MAX_TRUSTED_SYMLINK_HOPS:
        raise T2cRefusal(refusal_code, direction=_DIR_HOST, message_type=_MSG_NS, field=refusal_field, refusal_class="upstream")
    try:
        target = os.readlink(seg, dir_fd=cur_fd)
    except OSError:
        raise T2cRefusal(refusal_code, direction=_DIR_HOST, message_type=_MSG_NS, field=refusal_field, refusal_class="upstream") from None
    if not target or _has_forbidden_control_chars(target, allow_ws=False):
        raise T2cRefusal(refusal_code, direction=_DIR_HOST, message_type=_MSG_NS, field=refusal_field, refusal_class="upstream")
    if target.endswith("/") and not pending:
        raise T2cRefusal(refusal_code, direction=_DIR_HOST, message_type=_MSG_NS, field=refusal_field, refusal_class="upstream")
    if target.startswith("/"):
        while len(fd_stack) > 1:
            os.close(fd_stack.pop())
        path_stack.clear()
    pending.extend(reversed([p for p in target.split("/") if p]))
    return hops + 1


def _step_intermediate_dir(
    seg: str,
    *,
    cur_fd: int,
    allowed_uids: tuple[int, ...],
    fd_stack: list[int],
    path_stack: list[str],
    refusal_code: str,
    refusal_field: str,
) -> None:
    try:
        nxt_fd = os.open(seg, _OPEN_DIR, dir_fd=cur_fd)
    except FileNotFoundError:
        raise
    except OSError:
        raise T2cRefusal(refusal_code, direction=_DIR_HOST, message_type=_MSG_NS, field=refusal_field, refusal_class="upstream") from None
    if not _is_trusted_owner_and_mode(os.fstat(nxt_fd), allowed_uids=allowed_uids):
        os.close(nxt_fd)
        raise T2cRefusal(refusal_code, direction=_DIR_HOST, message_type=_MSG_NS, field=refusal_field, refusal_class="upstream")
    fd_stack.append(nxt_fd)
    path_stack.append(seg)


def _verify_trusted_leaf_fd(
    seg: str,
    *,
    cur_fd: int,
    allowed_uids: tuple[int, ...],
    require_executable: bool,
    refusal_code: str,
    refusal_field: str,
) -> None:
    try:
        leaf_fd = os.open(seg, _OPEN_RO_NOFOLLOW, dir_fd=cur_fd)
    except FileNotFoundError:
        raise
    except OSError:
        raise T2cRefusal(refusal_code, direction=_DIR_HOST, message_type=_MSG_NS, field=refusal_field, refusal_class="upstream") from None
    try:
        st = os.fstat(leaf_fd)
    finally:
        os.close(leaf_fd)
    if not stat.S_ISREG(st.st_mode) or not _is_trusted_owner_and_mode(st, allowed_uids=allowed_uids):
        raise T2cRefusal(refusal_code, direction=_DIR_HOST, message_type=_MSG_NS, field=refusal_field, refusal_class="upstream")
    if require_executable and (stat.S_IMODE(st.st_mode) & 0o111) == 0:
        raise _NonExecutableSystemFileError(refusal_field)


def _lstat_at_dir_fd(seg: str, *, cur_fd: int, refusal_code: str, refusal_field: str) -> os.stat_result:
    try:
        return os.lstat(seg, dir_fd=cur_fd)
    except FileNotFoundError:
        raise
    except OSError:
        raise T2cRefusal(refusal_code, direction=_DIR_HOST, message_type=_MSG_NS, field=refusal_field, refusal_class="upstream") from None


def _pop_parent_dir(fd_stack: list[int], path_stack: list[str]) -> None:
    if len(fd_stack) > 1:
        os.close(fd_stack.pop())
        path_stack.pop()


def _walk_trusted_system_file(
    target_path: str,
    *,
    root_dir: str = "/",
    allow_nobody_uid: bool = False,
    require_executable: bool = False,
    allow_symlinks: bool = True,
    refusal_code: str,
    refusal_field: str,
) -> str:
    """Resolve target_path hop-by-hop strictly inside root_dir, verifying every ancestor, symlink, and leaf."""
    if not _is_valid_abs_norm_path(target_path, allow_root=False):
        raise T2cRefusal(refusal_code, direction=_DIR_HOST, message_type=_MSG_NS, field=refusal_field, refusal_class="upstream")
    allowed_uids = (0, _OVERFLOW_NOBODY_UID) if allow_nobody_uid else (0,)
    root_fd = _open_trusted_root_fd(root_dir, allowed_uids=allowed_uids, refusal_code=refusal_code, refusal_field=refusal_field)
    fd_stack: list[int] = [root_fd]
    path_stack: list[str] = []
    pending = [p for p in target_path.split("/") if p][::-1]
    hops = 0
    try:
        while pending:
            seg = pending.pop()
            if seg == ".":
                continue
            if seg == "..":
                _pop_parent_dir(fd_stack, path_stack)
                continue
            cur_fd = fd_stack[-1]
            lst = _lstat_at_dir_fd(seg, cur_fd=cur_fd, refusal_code=refusal_code, refusal_field=refusal_field)
            if stat.S_ISLNK(lst.st_mode):
                if not allow_symlinks or lst.st_uid not in allowed_uids:
                    raise T2cRefusal(refusal_code, direction=_DIR_HOST, message_type=_MSG_NS, field=refusal_field, refusal_class="upstream")
                hops = _follow_trusted_symlink(
                    seg, cur_fd=cur_fd, fd_stack=fd_stack, path_stack=path_stack,
                    pending=pending, hops=hops, refusal_code=refusal_code, refusal_field=refusal_field,
                )
                continue
            if pending:
                _step_intermediate_dir(
                    seg, cur_fd=cur_fd, allowed_uids=allowed_uids, fd_stack=fd_stack,
                    path_stack=path_stack, refusal_code=refusal_code, refusal_field=refusal_field,
                )
                continue
            _verify_trusted_leaf_fd(
                seg, cur_fd=cur_fd, allowed_uids=allowed_uids, require_executable=require_executable,
                refusal_code=refusal_code, refusal_field=refusal_field,
            )
            return "/" + "/".join((*path_stack, seg))
        raise T2cRefusal(refusal_code, direction=_DIR_HOST, message_type=_MSG_NS, field=refusal_field, refusal_class="upstream")
    finally:
        _close_fd_stack(fd_stack)


def resolve_trusted_public_ca_bundle(
    system_ca_paths: Sequence[str | Path] = SYSTEM_PUBLIC_CA_PATHS,
    *,
    root_dir: str | Path = "/",
    allow_nobody_uid: bool = False,
) -> str:
    """Resolve and verify the system public root CA bundle hop-by-hop inside root_dir (never custom/MITM CA).

    allow_nobody_uid=True is permitted ONLY for the early container-side check under /run/host.
    The authoritative real-host check in t2c_egress_bridge.py always enforces root_dir='/' and UID 0 only.
    """
    for candidate in system_ca_paths:
        try:
            return _walk_trusted_system_file(
                str(candidate),
                root_dir=str(root_dir),
                allow_nobody_uid=allow_nobody_uid,
                require_executable=False,
                allow_symlinks=True,
                refusal_code="untrusted_public_ca_bundle",
                refusal_field="public_ca_bundle",
            )
        except FileNotFoundError:
            continue
    raise T2cRefusal(
        "missing_public_ca_bundle",
        direction=_DIR_HOST,
        message_type=_MSG_NS,
        field="public_ca_bundle",
        refusal_class="upstream",
    )


def verify_trusted_python_binary(
    python_path: str = HOST_PYTHON_PATH,
    *,
    root_dir: str | Path = "/",
    allow_nobody_uid: bool = False,
) -> str:
    """Verify host /usr/bin/python3 and every parent directory hop-by-hop (root-owned, non-0o022, executable).

    Root-owned symlinks confined within root_dir (e.g. /usr/bin/python3 -> python3.15) are followed safely.
    """
    try:
        return _walk_trusted_system_file(
            python_path,
            root_dir=str(root_dir),
            allow_nobody_uid=allow_nobody_uid,
            require_executable=True,
            allow_symlinks=True,
            refusal_code="untrusted_python_binary",
            refusal_field="python3",
        )
    except (FileNotFoundError, _NonExecutableSystemFileError):
        raise T2cRefusal(
            "untrusted_python_binary",
            direction=_DIR_HOST,
            message_type=_MSG_NS,
            field="python3",
            refusal_class="upstream",
        ) from None


def public_ca_mount_args(resolved_ca_path: str) -> tuple[str, ...]:
    """Build read-only bwrap bind mounts mapping one verified host CA bundle to standard bundle paths."""
    return (
        "--ro-bind", resolved_ca_path, PUBLIC_CA_DEST_PATHS[0],
        "--ro-bind", resolved_ca_path, PUBLIC_CA_DEST_PATHS[1],
    )


def _verify_early_public_ca_bundle(
    run_host_root: Path = _RUN_HOST_ROOT,
    *,
    system_ca_paths: Sequence[str | Path] = SYSTEM_PUBLIC_CA_PATHS,
) -> str:
    """Early fail-fast host public CA check in prepare_t2c_namespace (never replaces real-host starter check)."""
    if _is_in_host_container(run_host_root):
        return resolve_trusted_public_ca_bundle(system_ca_paths, root_dir=run_host_root, allow_nobody_uid=True)
    return resolve_trusted_public_ca_bundle(system_ca_paths, root_dir="/", allow_nobody_uid=False)


def _stage_public_ca_mounts(
    system_ca_paths: Sequence[str | Path] = SYSTEM_PUBLIC_CA_PATHS,
    *,
    run_host_root: Path = _RUN_HOST_ROOT,
) -> tuple[str, ...]:
    """Early fail-fast public CA mount staging (re-resolved and verified authoritatively on the real host)."""
    return public_ca_mount_args(_verify_early_public_ca_bundle(run_host_root, system_ca_paths=system_ca_paths))


def _stage_namespace_dirs(
    runtime_root: Path, *, uid: int, gid: int, passwd_home: str, egress_bridge_required: bool = False,
) -> tuple[Path, Path, Path, Path]:
    etc_dir = runtime_root / "etc"
    managed_dir = runtime_root / "managed-settings"
    empty_dir = runtime_root / "empty"
    scratch_dir = runtime_root / "scratch"
    for subdir in (etc_dir, managed_dir, empty_dir, scratch_dir):
        _mk_private(subdir, uid=uid)
    for leaf in ("tmp", "runtime", "home"):
        _mk_private(scratch_dir / leaf, uid=uid)
    _write_private_file(
        etc_dir / "passwd",
        f"root:x:0:0:root:/root:/bin/false\nholder:x:{uid}:{gid}:holder:{passwd_home}:/bin/false\n",
    )
    _write_private_file(etc_dir / "group", f"root:x:0:\nholder:x:{gid}:\n")
    _write_private_file(etc_dir / "machine-id", secrets.token_hex(16) + "\n")
    (etc_dir / "claude-code").mkdir(mode=0o700)
    if egress_bridge_required:
        _write_private_file(
            etc_dir / "hosts",
            "127.0.0.1 api.anthropic.com\n127.0.0.2 platform.claude.com\n",
        )
        _write_private_file(etc_dir / "nsswitch.conf", "hosts: files\n")
        for rel_parent, fname in (("ssl/certs", "ca-certificates.crt"), ("pki/tls/certs", "ca-bundle.crt")):
            pdir = etc_dir / rel_parent
            pdir.mkdir(parents=True, mode=0o700, exist_ok=True)
            _write_private_file(pdir / fname, "")
    _write_private_file(
        managed_dir / "managed-settings.json",
        json.dumps(managed_settings_payload(), ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n",
    )
    return etc_dir, managed_dir, empty_dir, scratch_dir


def _validate_passwd_home(passwd_home: str, *, uid: int) -> None:
    if (
        type(passwd_home) is not str
        or not passwd_home.startswith("/")
        or ":" in passwd_home
        or any(ch.isspace() for ch in passwd_home)
        or _has_forbidden_control_chars(passwd_home, allow_ws=False)
        or any(seg in ("", ".", "..") for seg in passwd_home[1:].split("/"))
    ):
        raise T2cRefusal("invalid_passwd_home", direction=_DIR_HOST, message_type=_MSG_NS, field="passwd_home", refusal_class="upstream")
    validate_holder_mount_disjoint(passwd_home, (*_PASSWD_HOME_FORBIDDEN_MOUNTS, f"/run/user/{uid}"))


def validate_holder_env_for_bwrap(holder_env: Mapping[str, str]) -> None:
    """Single shared I1a/I8 holder environment validator used by both namespace and egress checks."""
    for key, val in holder_env.items():
        if (
            type(key) is not str or type(val) is not str or not key or "=" in key
            or "\x00" in key or "\x00" in val or _has_forbidden_control_chars(key, allow_ws=False)
        ):
            raise T2cRefusal("invalid_holder_env", direction=_DIR_HOST, message_type=_MSG_NS, field="holder_env", refusal_class="upstream")
        if key == HOLDER_CUSTOM_HEADERS_ENV and val == HOLDER_CONNECTION_CLOSE_HEADER:
            continue
        if (
            key in _FORBIDDEN_HOLDER_ENV_EXACT
            or key.lower() in _FORBIDDEN_HOLDER_ENV_PROXY_LOWER
            or key.startswith(_FORBIDDEN_HOLDER_ENV_PREFIXES)
        ):
            raise T2cRefusal("forbidden_holder_env", direction=_DIR_HOST, message_type=_MSG_NS, field=key, refusal_class="upstream")


_validate_holder_env_for_bwrap = validate_holder_env_for_bwrap


_BPF_LD_W_ABS = 0x20
_BPF_JMP_JEQ_K = 0x15
_BPF_JMP_JGE_K = 0x35
_BPF_JMP_JSET_K = 0x45
_BPF_RET_K = 0x06

_SECCOMP_RET_KILL_PROCESS = 0x80000000
_SECCOMP_RET_ERRNO = 0x00050000
_SECCOMP_RET_ALLOW = 0x7FFF0000

_AUDIT_ARCH_X86_64 = 0xC000003E
_AUDIT_ARCH_AARCH64 = 0xC00000B7
_X32_SYSCALL_BIT = 0x40000000

# CLONE_NEWTIME (0x80) | CLONE_NEWNS (0x20000) | CLONE_NEWCGROUP (0x2000000) | CLONE_NEWUTS (0x4000000)
# | CLONE_NEWIPC (0x8000000) | CLONE_NEWUSER (0x10000000) | CLONE_NEWPID (0x20000000) | CLONE_NEWNET (0x40000000)
_CLONE_NAMESPACE_MASK = 0x7E020080

_AF_UNIX = 1
_AF_INET = 2
_AF_INET6 = 10

# Linux ABI memfd seal constants (explicit integers for Python 3.12 + 3.15 compatibility).
_F_ADD_SEALS = 1033
_F_SEAL_ALL = 0x0001 | 0x0002 | 0x0004 | 0x0008

_SECCOMP_ARCH_TABLES: dict[str, dict[str, object]] = {
    "x86_64": {
        "audit_arch": _AUDIT_ARCH_X86_64,
        "reject_x32": True,
        "enosys": (248, 249, 250, 425, 426, 427, 435),
        "eperm": (
            101, 155, 161, 165, 166, 175, 176, 246, 272, 298,
            303, 304, 308, 310, 311, 312, 313, 320, 321, 323,
            428, 429, 430, 431, 432, 433, 438, 442, 447, 448,
        ),
        "clone": 56,
        "socket": 41,
        "socketpair": 53,
    },
    "aarch64": {
        "audit_arch": _AUDIT_ARCH_AARCH64,
        "reject_x32": False,
        "enosys": (217, 218, 219, 425, 426, 427, 435),
        "eperm": (
            39, 40, 41, 51, 97, 104, 105, 106, 117, 241,
            264, 265, 268, 270, 271, 272, 273, 280, 282, 294,
            428, 429, 430, 431, 432, 433, 438, 442, 447, 448,
        ),
        "clone": 220,
        "socket": 198,
        "socketpair": 199,
    },
}


def _assemble_cbpf(ops: Sequence[tuple[object, ...]]) -> bytes:
    """Two-pass assembler turning labelled cBPF ops into host-endian struct sock_filter bytes."""
    labels: dict[str, int] = {}
    insns: list[tuple[object, ...]] = []
    for op in ops:
        if op[0] == "label":
            labels[str(op[1])] = len(insns)
        else:
            insns.append(op)
    out = bytearray()
    for idx, op in enumerate(insns):
        kind = op[0]
        if kind in ("ld", "ret"):
            code = _BPF_LD_W_ABS if kind == "ld" else _BPF_RET_K
            out.extend(struct.pack("=HBBI", code, 0, 0, int(op[1])))
            continue
        code, val, jt_lbl, jf_lbl = int(op[1]), int(op[2]), op[3], op[4]
        jt = 0 if jt_lbl is None else (labels[str(jt_lbl)] - idx - 1)
        jf = 0 if jf_lbl is None else (labels[str(jf_lbl)] - idx - 1)
        out.extend(struct.pack("=HBBI", code, jt, jf, val))
    return bytes(out)


def build_t2c_holder_seccomp_bpf(*, machine: str | None = None) -> bytes:
    """Compile host-endian cBPF seccomp filter for the bwrap T2c holder (x86_64 and aarch64)."""
    arch = os.uname().machine if machine is None else machine
    table = _SECCOMP_ARCH_TABLES.get(arch)
    if table is None:
        raise T2cRefusal(
            "unsupported_seccomp_arch",
            direction=_DIR_HOST, message_type=_MSG_NS, field="machine", refusal_class="upstream",
        )
    ops: list[tuple[object, ...]] = [
        ("ld", 4),
        ("jmp", _BPF_JMP_JEQ_K, table["audit_arch"], None, "kill"),
        ("ld", 0),
    ]
    if table["reject_x32"]:
        ops.append(("jmp", _BPF_JMP_JGE_K, _X32_SYSCALL_BIT, "kill", None))
    ops.extend(("jmp", _BPF_JMP_JEQ_K, nr, "enosys", None) for nr in table["enosys"])  # type: ignore[union-attr]
    ops.extend(("jmp", _BPF_JMP_JEQ_K, nr, "eperm", None) for nr in table["eperm"])  # type: ignore[union-attr]
    ops.extend([
        ("jmp", _BPF_JMP_JEQ_K, table["clone"], "check_clone", None),
        ("jmp", _BPF_JMP_JEQ_K, table["socket"], "check_socket", None),
        ("jmp", _BPF_JMP_JEQ_K, table["socketpair"], "check_socketpair", None),
        ("ret", _SECCOMP_RET_ALLOW),
        ("label", "check_clone"),
        ("ld", 20),
        ("jmp", _BPF_JMP_JEQ_K, 0, None, "eperm"),
        ("ld", 16),
        ("jmp", _BPF_JMP_JSET_K, _CLONE_NAMESPACE_MASK, "eperm", "allow"),
        ("label", "check_socket"),
        ("ld", 20),
        ("jmp", _BPF_JMP_JEQ_K, 0, None, "eafnosupport"),
        ("ld", 16),
        ("jmp", _BPF_JMP_JEQ_K, _AF_UNIX, "allow", None),
        ("jmp", _BPF_JMP_JEQ_K, _AF_INET, "allow", None),
        ("jmp", _BPF_JMP_JEQ_K, _AF_INET6, "allow", "eafnosupport"),
        ("label", "check_socketpair"),
        ("ld", 20),
        ("jmp", _BPF_JMP_JEQ_K, 0, None, "eafnosupport"),
        ("ld", 16),
        ("jmp", _BPF_JMP_JEQ_K, _AF_UNIX, "allow", "eafnosupport"),
        ("label", "allow"),
        ("ret", _SECCOMP_RET_ALLOW),
        ("label", "enosys"),
        ("ret", _SECCOMP_RET_ERRNO | errno.ENOSYS),
        ("label", "eperm"),
        ("ret", _SECCOMP_RET_ERRNO | errno.EPERM),
        ("label", "eafnosupport"),
        ("ret", _SECCOMP_RET_ERRNO | errno.EAFNOSUPPORT),
        ("label", "kill"),
        ("ret", _SECCOMP_RET_KILL_PROCESS),
    ])
    return _assemble_cbpf(ops)


def create_sealed_seccomp_memfd(bpf_bytes: bytes) -> int:
    """Create a sealed, seekable memfd rewound to offset 0 for bwrap --seccomp <fd>."""
    fd = -1
    try:
        fd = os.memfd_create("oc-claude-seccomp", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        view = memoryview(bpf_bytes)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.lseek(fd, 0, os.SEEK_SET)
        fcntl.fcntl(fd, _F_ADD_SEALS, _F_SEAL_ALL)
        return fd
    except OSError:
        if fd >= 0:
            os.close(fd)
        raise T2cRefusal(
            "seccomp_memfd_failed",
            direction=_DIR_HOST, message_type=_MSG_NS, field="seccomp", refusal_class="upstream",
        ) from None


def _inspect_system_lib_link(
    root_fd: int, leaf: str, st: os.stat_result, *, allowed_uids: tuple[int, ...],
) -> list[str]:
    try:
        target = os.readlink(leaf, dir_fd=root_fd)
    except OSError:
        raise T2cRefusal("untrusted_system_mount", direction=_DIR_HOST, message_type=_MSG_NS, field=leaf, refusal_class="upstream") from None
    if st.st_uid not in allowed_uids or target not in (f"usr/{leaf}", f"/usr/{leaf}"):
        raise T2cRefusal("untrusted_system_mount", direction=_DIR_HOST, message_type=_MSG_NS, field=leaf, refusal_class="upstream")
    return ["--symlink", f"usr/{leaf}", f"/{leaf}"]


def _inspect_system_lib_dir(root_fd: int, leaf: str, *, allowed_uids: tuple[int, ...]) -> list[str]:
    try:
        dfd = os.open(leaf, _OPEN_DIR, dir_fd=root_fd)
    except OSError:
        raise T2cRefusal("untrusted_system_mount", direction=_DIR_HOST, message_type=_MSG_NS, field=leaf, refusal_class="upstream") from None
    try:
        dst = os.fstat(dfd)
    finally:
        os.close(dfd)
    if not _is_trusted_owner_and_mode(dst, allowed_uids=allowed_uids):
        raise T2cRefusal("untrusted_system_mount", direction=_DIR_HOST, message_type=_MSG_NS, field=leaf, refusal_class="upstream")
    return ["--ro-bind", f"/{leaf}", f"/{leaf}"]


def _inspect_system_lib_entry(root_fd: int, leaf: str, *, allowed_uids: tuple[int, ...]) -> tuple[str, ...]:
    mounts: list[str] = []
    try:
        st = os.lstat(leaf, dir_fd=root_fd)
    except FileNotFoundError:
        st = None
    except OSError:
        raise T2cRefusal("untrusted_system_mount", direction=_DIR_HOST, message_type=_MSG_NS, field=leaf, refusal_class="upstream") from None
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            mounts.extend(_inspect_system_lib_link(root_fd, leaf, st, allowed_uids=allowed_uids))
        elif stat.S_ISDIR(st.st_mode):
            mounts.extend(_inspect_system_lib_dir(root_fd, leaf, allowed_uids=allowed_uids))
        else:
            raise T2cRefusal("untrusted_system_mount", direction=_DIR_HOST, message_type=_MSG_NS, field=leaf, refusal_class="upstream")
    return tuple(mounts)


def _bwrap_readonly_root_mounts(*, sys_root: Path = Path("/"), include_ld_cache: bool = False) -> tuple[str, ...]:
    """Build minimal vetted read-only system mounts shared by holder and version-probe bwrap invocations."""
    allow_nobody = sys_root != Path("/")
    allowed_uids = (0, _OVERFLOW_NOBODY_UID) if allow_nobody else (0,)
    root_fd = _open_trusted_root_fd(
        str(sys_root), allowed_uids=allowed_uids, refusal_code="untrusted_system_mount", refusal_field="sys_root",
    )
    args: list[str] = ["--ro-bind", BWRAP_USR_MOUNT, BWRAP_USR_MOUNT, "--symlink", "usr/bin", "/bin"]
    try:
        for leaf in ("lib", "lib64"):
            args.extend(_inspect_system_lib_entry(root_fd, leaf, allowed_uids=allowed_uids))
    finally:
        os.close(root_fd)
    if include_ld_cache:
        try:
            _walk_trusted_system_file(
                _LD_SO_CACHE_PATH,
                root_dir=str(sys_root),
                allow_nobody_uid=allow_nobody,
                require_executable=False,
                allow_symlinks=False,
                refusal_code="untrusted_ld_so_cache",
                refusal_field="ld.so.cache",
            )
        except FileNotFoundError:
            pass
        else:
            args.extend(["--ro-bind", _LD_SO_CACHE_PATH, _LD_SO_CACHE_PATH])
    return tuple(args)


def _validate_namespace_inputs(
    *, pinned_tree_root: Path, pinned_tree_sha256: str, entrypoint_relpath: str, runtime_max_sec: int,
    holder_argv: Sequence[str], holder_env: Mapping[str, str], passwd_home: str, seccomp_fd: int | None, uid: int,
) -> None:
    _require_trusted_pinned_tree(pinned_tree_root, uid=uid)
    if type(pinned_tree_sha256) is not str or _HEX64_RE.fullmatch(pinned_tree_sha256) is None:
        raise T2cRefusal("invalid_pinned_tree_sha256", direction=_DIR_HOST, message_type=_MSG_NS, field="pinned_tree_sha256", refusal_class="upstream")
    if not _is_safe_relpath(entrypoint_relpath):
        raise T2cRefusal("invalid_pinned_entrypoint", direction=_DIR_HOST, message_type=_MSG_NS, field="entrypoint_relpath", refusal_class="upstream")
    if type(runtime_max_sec) is not int or not 1 <= runtime_max_sec <= DEFAULT_RUNTIME_MAX_SEC:
        raise T2cRefusal("invalid_runtime_max_sec", direction=_DIR_HOST, message_type=_MSG_NS, field="runtime_max_sec", refusal_class="upstream")
    expected_exe = f"{_BIN_MOUNT}/{entrypoint_relpath}"
    if not holder_argv or any(type(a) is not str or "\x00" in a for a in holder_argv) or holder_argv[0] != expected_exe:
        raise T2cRefusal("invalid_holder_argv", direction=_DIR_HOST, message_type=_MSG_NS, field="holder_argv", refusal_class="upstream")
    _validate_passwd_home(passwd_home, uid=uid)
    if seccomp_fd is not None and (type(seccomp_fd) is not int or seccomp_fd < 3):
        raise T2cRefusal("invalid_seccomp_fd", direction=_DIR_HOST, message_type=_MSG_NS, field="seccomp_fd", refusal_class="upstream")
    _validate_holder_env_for_bwrap(holder_env)


def _validate_derived_workspace_path(derived_workspace_path: str, *, passwd_home: str, uid: int) -> None:
    if (
        type(derived_workspace_path) is not str
        or not derived_workspace_path.startswith("/")
        or _has_forbidden_control_chars(derived_workspace_path, allow_ws=False)
        or any(seg in ("", ".", "..") for seg in derived_workspace_path[1:].split("/"))
    ):
        raise T2cRefusal("invalid_workspace_cwd", direction=_DIR_HOST, message_type=_MSG_NS, field="derived_workspace_path", refusal_class="upstream")
    validate_holder_mount_disjoint(derived_workspace_path, (*_PASSWD_HOME_FORBIDDEN_MOUNTS, passwd_home, f"/run/user/{uid}"))


def _is_in_host_container(run_host_root: Path = _RUN_HOST_ROOT) -> bool:
    """Mirror t2c_preflight container detection: True when /run/host is a real non-symlink directory."""
    try:
        fd = os.open(run_host_root, _OPEN_DIR)
    except OSError:
        return False
    os.close(fd)
    return True


def verify_trusted_bwrap_binary(
    bwrap_path: str = HOST_BWRAP_PATH,
    *,
    root_dir: str | Path = "/",
    allow_nobody_uid: bool = False,
) -> None:
    """Verify bwrap and every ancestor directory (including /) hop-by-hop (no symlinks, root-owned, non-0o022, executable).

    allow_nobody_uid=True is permitted ONLY for the early container-side check under /run/host,
    where rootless user namespaces map host root UID 0 to overflowuid 65534. The authoritative
    real-host check in t2c_egress_bridge.main() always enforces root_dir='/' and UID 0 only.
    """
    try:
        _walk_trusted_system_file(
            bwrap_path,
            root_dir=str(root_dir),
            allow_nobody_uid=allow_nobody_uid,
            require_executable=True,
            allow_symlinks=False,
            refusal_code="untrusted_bwrap_binary",
            refusal_field="bwrap",
        )
    except (FileNotFoundError, _NonExecutableSystemFileError):
        raise T2cRefusal(
            "untrusted_bwrap_binary",
            direction=_DIR_HOST,
            message_type=_MSG_NS,
            field="bwrap",
            refusal_class="upstream",
        ) from None


def _verify_early_bwrap_binary(run_host_root: Path = _RUN_HOST_ROOT) -> None:
    """Early fail-fast bwrap check in prepare_t2c_namespace (never replaces real-host starter verification)."""
    if _is_in_host_container(run_host_root):
        verify_trusted_bwrap_binary(HOST_BWRAP_PATH, root_dir=run_host_root, allow_nobody_uid=True)
    else:
        verify_trusted_bwrap_binary(HOST_BWRAP_PATH, root_dir="/", allow_nobody_uid=False)


def _verify_early_python_binary(run_host_root: Path = _RUN_HOST_ROOT) -> str:
    """Early caller-side pre-exec check for host /usr/bin/python3 before systemd-run spawns it."""
    if _is_in_host_container(run_host_root):
        return verify_trusted_python_binary(HOST_PYTHON_PATH, root_dir=run_host_root, allow_nobody_uid=True)
    return verify_trusted_python_binary(HOST_PYTHON_PATH, root_dir="/", allow_nobody_uid=False)


def prepare_t2c_namespace(
    runtime_root: Path,
    *,
    pinned_tree_root: Path,
    pinned_tree_sha256: str,
    entrypoint_relpath: str,
    claude_config_dir: Path,
    derived_workspace_path: str,
    holder_argv: Sequence[str],
    holder_env: Mapping[str, str],
    passwd_home: str,
    runtime_max_sec: int = DEFAULT_RUNTIME_MAX_SEC,
    unit: str | None = None,
    seccomp_fd: int | None = None,
    egress_bridge_required: bool = False,
) -> T2cNamespacePlan:
    """Build the exact rootless systemd-run --user + bwrap command for one Claude T2c child."""
    _verify_early_bwrap_binary()
    _verify_early_python_binary()
    uid, gid = os.getuid(), os.getgid()
    _require_private_dir(runtime_root, uid=uid, field="runtime_root")
    _require_private_dir(claude_config_dir, uid=uid, field="claude_config_dir")
    _validate_namespace_inputs(
        pinned_tree_root=pinned_tree_root, pinned_tree_sha256=pinned_tree_sha256,
        entrypoint_relpath=entrypoint_relpath, runtime_max_sec=runtime_max_sec,
        holder_argv=holder_argv, holder_env=holder_env, passwd_home=passwd_home,
        seccomp_fd=seccomp_fd, uid=uid,
    )
    _validate_derived_workspace_path(derived_workspace_path, passwd_home=passwd_home, uid=uid)
    chosen_unit = reserve_t2c_unit() if unit is None else unit
    if type(chosen_unit) is not str or _UNIT_RE.fullmatch(chosen_unit) is None:
        raise T2cRefusal("invalid_namespace_unit", direction=_DIR_HOST, message_type=_MSG_NS, field="unit", refusal_class="upstream")
    etc_dir, managed_dir, empty_dir, scratch_dir = _stage_namespace_dirs(
        runtime_root, uid=uid, gid=gid, passwd_home=passwd_home,
        egress_bridge_required=egress_bridge_required,
    )
    description = f"oc-sandbox claude-t2c {secrets.token_hex(8)}"
    setenv_args = tuple(arg for key, val in sorted(holder_env.items()) for arg in ("--setenv", key, val))
    seccomp_args = ("--seccomp", str(seccomp_fd)) if seccomp_fd is not None else ()
    ca_args = _stage_public_ca_mounts() if egress_bridge_required else ()
    trampoline_flags = (BWRAP_REQUIRE_EGRESS_BRIDGE_FLAG,) if egress_bridge_required else ()
    sys_root = _RUN_HOST_ROOT if _is_in_host_container() else Path("/")
    argv = (
        "/usr/bin/systemd-run", "--user", "--quiet", "--wait", "--pipe", "--collect",
        f"--unit={chosen_unit}", f"--description={description}",
        "--property=KillMode=control-group",
        f"--property=RuntimeMaxSec={runtime_max_sec}s",
        "--property=TimeoutStopSec=3s",
        "--property=NoNewPrivileges=yes",
        "--property=LimitCORE=0",
        "--property=UMask=0077",
        "--expand-environment=no",
        "--",
        HOST_BWRAP_PATH,
        *BWRAP_REQUIRED_SINGLETON_FLAGS[:-1],
        "--cap-drop", BWRAP_CAP_DROP_VALUE,
        BWRAP_REQUIRED_SINGLETON_FLAGS[-1], *setenv_args,
        *_bwrap_readonly_root_mounts(sys_root=sys_root),
        "--proc", BWRAP_PROC_MOUNT,
        "--dev", BWRAP_DEV_MOUNT,
        "--bind", str(scratch_dir / "tmp"), _TMP_MOUNT,
        "--ro-bind", str(etc_dir), BWRAP_ETC_MOUNT,
        *ca_args,
        "--ro-bind", str(managed_dir), _MANAGED_SETTINGS_MOUNT,
        "--ro-bind", str(pinned_tree_root), _BIN_MOUNT,
        "--bind", str(claude_config_dir), _CFG_MOUNT,
        "--ro-bind", str(empty_dir), derived_workspace_path,
        "--ro-bind", str(empty_dir), f"/run/user/{uid}",
        "--ro-bind", str(empty_dir), passwd_home,
        "--bind", str(scratch_dir), _SCRATCH_MOUNT,
        *seccomp_args,
        "--chdir", derived_workspace_path,
        "--",
        *BWRAP_TRAMPOLINE_PREFIX,
        *trampoline_flags,
        _BIN_MOUNT, pinned_tree_sha256, entrypoint_relpath,
        *holder_argv,
    )
    return T2cNamespacePlan(
        unit=chosen_unit,
        description=description,
        argv=argv,
        workspace_dir=empty_dir,
        managed_settings_dir=managed_dir,
        etc_dir=etc_dir,
        scratch_dir=scratch_dir,
        config_lock_path=claude_config_dir / _REFRESH_LOCK,
        post_execve_dumpable_note="rootless_same_uid_execve_resets_dumpable_rlimit_core_and_seccomp_enforced",
    )


_RUN_OPEN_SUFFIX = "run-open"
_OAUTH_REFRESH_LOCK_OWNER = ".oauth_refresh.lock.owner"
_OAUTH_REFRESH_LOCK = ".oauth_refresh.lock"
_CLAUDE_JSON_LOCK = ".claude.json.lock"
_CLAUDE_JSON_TMP_RE = re.compile(r"\.claude\.json\.tmp\.[1-9]\d{0,6}\.[0-9a-f]{4,32}\Z", re.ASCII)
_INBOX_SOCK_LEAF = "runtime"
_INBOX_SOCK_DIR = "cc-socks"
_INBOX_SOCK_NAME_RE = re.compile(r"[1-9]\d{0,6}\.sock\Z", re.ASCII)


def _untrusted_oauth_lock() -> T2cRefusal:
    return T2cRefusal(
        "untrusted_oauth_refresh_lock",
        direction=_DIR_HOST, message_type=_MSG_NS, field="oauth_refresh_lock", refusal_class="upstream",
    )


def _inspect_oauth_refresh_entry(cfg_fd: int, name: str, *, allow_dir: bool, uid: int) -> str | None:
    try:
        st = os.lstat(name, dir_fd=cfg_fd)
    except FileNotFoundError:
        return None
    except OSError:
        raise _untrusted_oauth_lock() from None
    if stat.S_ISREG(st.st_mode):
        if st.st_uid != uid or st.st_nlink != 1 or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            raise _untrusted_oauth_lock()
        return "reg"
    if allow_dir and stat.S_ISDIR(st.st_mode):
        try:
            lock_dfd = os.open(name, _OPEN_DIR, dir_fd=cfg_fd)
        except OSError:
            raise _untrusted_oauth_lock() from None
        try:
            lst = os.fstat(lock_dfd)
            if lst.st_uid != uid or (stat.S_IMODE(lst.st_mode) & 0o077) != 0 or os.listdir(lock_dfd):
                raise _untrusted_oauth_lock()
        finally:
            os.close(lock_dfd)
        return "dir"
    raise _untrusted_oauth_lock()


def _remove_verified_lock_entry(cfg_fd: int, name: str, kind: str | None, removed: list[str]) -> None:
    if kind == "dir":
        os.rmdir(name, dir_fd=cfg_fd)
        removed.append(name)
    elif kind == "reg":
        os.unlink(name, dir_fd=cfg_fd)
        removed.append(name)


def cleanup_stale_oauth_refresh_lock(config_dir: Path, *, uid: int | None = None) -> tuple[str, ...]:
    """Safely remove stale Claude CLI lock/temp entries under profile lock before launch."""
    expected_uid = os.getuid() if uid is None else uid
    try:
        cfg_fd = os.open(config_dir, _OPEN_DIR)
    except OSError:
        raise _untrusted_oauth_lock() from None
    try:
        cfg_st = os.fstat(cfg_fd)
        if cfg_st.st_uid != expected_uid or stat.S_IMODE(cfg_st.st_mode) != 0o700:
            raise _untrusted_oauth_lock()
        owner_kind = _inspect_oauth_refresh_entry(cfg_fd, _OAUTH_REFRESH_LOCK_OWNER, allow_dir=False, uid=expected_uid)
        lock_kind = _inspect_oauth_refresh_entry(cfg_fd, _OAUTH_REFRESH_LOCK, allow_dir=True, uid=expected_uid)
        json_lock_kind = _inspect_oauth_refresh_entry(cfg_fd, _CLAUDE_JSON_LOCK, allow_dir=True, uid=expected_uid)
        tmp_names = [
            name for name in sorted(os.listdir(cfg_fd))
            if _CLAUDE_JSON_TMP_RE.fullmatch(name) is not None
        ]
        for tmp_name in tmp_names:
            _inspect_oauth_refresh_entry(cfg_fd, tmp_name, allow_dir=False, uid=expected_uid)
        removed: list[str] = []
        try:
            _remove_verified_lock_entry(cfg_fd, _OAUTH_REFRESH_LOCK_OWNER, owner_kind, removed)
            _remove_verified_lock_entry(cfg_fd, _OAUTH_REFRESH_LOCK, lock_kind, removed)
            _remove_verified_lock_entry(cfg_fd, _CLAUDE_JSON_LOCK, json_lock_kind, removed)
            for tmp_name in tmp_names:
                os.unlink(tmp_name, dir_fd=cfg_fd)
                removed.append(tmp_name)
            if removed:
                os.fsync(cfg_fd)
        except OSError:
            raise _untrusted_oauth_lock() from None
        return tuple(removed)
    finally:
        os.close(cfg_fd)


def profile_refresh_lock_filename(label: str) -> str:
    """Return the validated per-profile lock filename stored in host-only state outside config_dir."""
    if type(label) is not str or _PROFILE_LABEL_RE.fullmatch(label) is None:
        raise T2cRefusal("untrusted_refresh_lock", direction=_DIR_HOST, message_type=_MSG_NS, field=_REFRESH_LOCK, refusal_class="upstream")
    return f"{label}.{_REFRESH_LOCK}"


def profile_run_open_marker_filename(label: str) -> str:
    """Return the validated per-profile write-ahead run-open marker filename stored beside the profile lock."""
    if type(label) is not str or _PROFILE_LABEL_RE.fullmatch(label) is None:
        raise T2cRefusal("untrusted_run_marker", direction=_DIR_HOST, message_type=_MSG_NS, field=_RUN_OPEN_SUFFIX, refusal_class="upstream")
    return f"{label}.{_RUN_OPEN_SUFFIX}"


def _open_verified_locks_dir_fd(locks_dir: Path, *, uid: int, refusal_code: str) -> int:
    try:
        dfd = os.open(locks_dir, _OPEN_DIR)
    except OSError:
        raise T2cRefusal(refusal_code, direction=_DIR_HOST, message_type=_MSG_NS, field=_RUN_OPEN_SUFFIX, refusal_class="upstream") from None
    info = os.fstat(dfd)
    if info.st_uid != uid or (stat.S_IMODE(info.st_mode) & 0o077):
        os.close(dfd)
        raise T2cRefusal(refusal_code, direction=_DIR_HOST, message_type=_MSG_NS, field=_RUN_OPEN_SUFFIX, refusal_class="upstream")
    return dfd


def _is_trusted_marker_stat(info: os.stat_result, *, uid: int) -> bool:
    return stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1 and (stat.S_IMODE(info.st_mode) & 0o077) == 0


def check_profile_run_open_marker(locks_dir: Path, label: str, *, uid: int | None = None) -> bool:
    """Check via dir_fd + O_NOFOLLOW whether <label>.run-open exists; fail closed on untrusted entries."""
    marker_name = profile_run_open_marker_filename(label)
    expected_uid = os.getuid() if uid is None else uid
    try:
        dfd = os.open(locks_dir, _OPEN_DIR)
    except FileNotFoundError:
        return False
    except OSError:
        raise T2cRefusal("untrusted_run_marker", direction=_DIR_HOST, message_type=_MSG_NS, field=_RUN_OPEN_SUFFIX, refusal_class="upstream") from None
    try:
        dir_info = os.fstat(dfd)
        if dir_info.st_uid != expected_uid or (stat.S_IMODE(dir_info.st_mode) & 0o077):
            raise T2cRefusal("untrusted_run_marker", direction=_DIR_HOST, message_type=_MSG_NS, field=_RUN_OPEN_SUFFIX, refusal_class="upstream")
        try:
            st = os.lstat(marker_name, dir_fd=dfd)
        except FileNotFoundError:
            return False
        except OSError:
            raise T2cRefusal("untrusted_run_marker", direction=_DIR_HOST, message_type=_MSG_NS, field=_RUN_OPEN_SUFFIX, refusal_class="upstream") from None
        if not _is_trusted_marker_stat(st, uid=expected_uid):
            raise T2cRefusal("untrusted_run_marker", direction=_DIR_HOST, message_type=_MSG_NS, field=_RUN_OPEN_SUFFIX, refusal_class="upstream")
        return True
    finally:
        os.close(dfd)


def create_profile_run_open_marker(
    locks_dir: Path,
    label: str,
    *,
    launch_id: str,
    uid: int | None = None,
    wall_clock: Callable[[], float] = time.time,
) -> Path:
    """Create 0600 O_EXCL O_NOFOLLOW <label>.run-open under locks_dir with file+dir fsync before spawn."""
    marker_name = profile_run_open_marker_filename(label)
    expected_uid = os.getuid() if uid is None else uid
    dfd = _open_verified_locks_dir_fd(locks_dir, uid=expected_uid, refusal_code="run_marker_write_failed")
    try:
        payload = (
            json.dumps({"created_at_unix": int(wall_clock()), "launch_id": launch_id}, sort_keys=True, separators=(",", ":"))
            + "\n"
        ).encode("ascii")
        try:
            mfd = os.open(marker_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
        except OSError:
            raise T2cRefusal("run_marker_write_failed", direction=_DIR_HOST, message_type=_MSG_NS, field=_RUN_OPEN_SUFFIX, refusal_class="upstream") from None
        try:
            view = memoryview(payload)
            while view:
                written = os.write(mfd, view)
                view = view[written:]
            os.fsync(mfd)
        except OSError:
            raise T2cRefusal("run_marker_write_failed", direction=_DIR_HOST, message_type=_MSG_NS, field=_RUN_OPEN_SUFFIX, refusal_class="upstream") from None
        finally:
            os.close(mfd)
        try:
            os.fsync(dfd)
        except OSError:
            raise T2cRefusal("run_marker_write_failed", direction=_DIR_HOST, message_type=_MSG_NS, field=_RUN_OPEN_SUFFIX, refusal_class="upstream") from None
        return locks_dir / marker_name
    finally:
        os.close(dfd)


def remove_profile_run_open_marker(locks_dir: Path, label: str, *, uid: int | None = None) -> bool:
    """Remove trusted <label>.run-open via dir_fd + fsync(dir_fd); return False on any failure or untrusted entry."""
    marker_name = profile_run_open_marker_filename(label)
    expected_uid = os.getuid() if uid is None else uid
    try:
        dfd = _open_verified_locks_dir_fd(locks_dir, uid=expected_uid, refusal_code="untrusted_run_marker")
    except T2cRefusal:
        return False
    try:
        try:
            st = os.lstat(marker_name, dir_fd=dfd)
        except FileNotFoundError:
            return True
        except OSError:
            return False
        if not _is_trusted_marker_stat(st, uid=expected_uid):
            return False
        try:
            os.unlink(marker_name, dir_fd=dfd)
            os.fsync(dfd)
        except OSError:
            return False
        return True
    finally:
        os.close(dfd)


def _open_trusted_lock_file(lock_dir: Path, lock_filename: str, *, uid: int, create_dir: bool) -> tuple[int, Path, os.stat_result]:
    if type(lock_filename) is not str or not lock_filename or "/" in lock_filename or "\x00" in lock_filename or lock_filename in (".", ".."):
        raise T2cRefusal("untrusted_refresh_lock", direction=_DIR_HOST, message_type=_MSG_NS, field=_REFRESH_LOCK, refusal_class="upstream")
    if create_dir:
        try:
            os.mkdir(lock_dir, 0o700)
        except FileExistsError:
            pass
        except OSError:
            raise T2cRefusal("untrusted_refresh_lock", direction=_DIR_HOST, message_type=_MSG_NS, field=_REFRESH_LOCK, refusal_class="upstream") from None
    _require_private_dir(lock_dir, uid=uid, field="refresh_lock_dir")
    lock_path = lock_dir / lock_filename
    try:
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError:
        raise T2cRefusal("untrusted_refresh_lock", direction=_DIR_HOST, message_type=_MSG_NS, field=_REFRESH_LOCK, refusal_class="upstream") from None
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or (stat.S_IMODE(info.st_mode) & 0o077):
        os.close(fd)
        raise T2cRefusal("untrusted_refresh_lock", direction=_DIR_HOST, message_type=_MSG_NS, field=_REFRESH_LOCK, refusal_class="upstream")
    return fd, lock_path, info


def _acquire_refresh_flock(
    fd: int,
    *,
    deadline: float,
    poll_interval_s: float,
    clock: Callable[[], float],
    sleep_fn: Callable[[float], None],
    is_aborted: Callable[[], bool] | None,
    abort_event=None,
) -> None:
    while True:
        if is_aborted is not None and is_aborted():
            raise T2cRefusal("spawn_aborted", direction=_DIR_HOST, message_type=_MSG_NS, field=_REFRESH_LOCK, refusal_class="limit")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            remaining = deadline - clock()
            if remaining <= 0.0:
                raise T2cRefusal(
                    "claude_profile_busy",
                    direction=_DIR_HOST, message_type=_MSG_NS, field=_REFRESH_LOCK, refusal_class="limit",
                ) from None
            wait_s = min(poll_interval_s, remaining)
            if abort_event is not None:
                abort_event.wait(wait_s)
            else:
                sleep_fn(wait_s)
    if is_aborted is not None and is_aborted():
        fcntl.flock(fd, fcntl.LOCK_UN)
        raise T2cRefusal("spawn_aborted", direction=_DIR_HOST, message_type=_MSG_NS, field=_REFRESH_LOCK, refusal_class="limit")


@contextmanager
def shared_config_refresh_lock(
    claude_config_dir: Path,
    *,
    lock_filename: str = _REFRESH_LOCK,
    timeout_s: float = 30.0,
    poll_interval_s: float = 0.05,
    clock: Callable[[], float] = time.monotonic,
    sleep_fn: Callable[[float], None] = time.sleep,
    deadline_monotonic: float | None = None,
    is_aborted: Callable[[], bool] | None = None,
    abort_event=None,
    create_dir: bool = False,
) -> Iterator[Path]:
    """Serialize live holder, connect, disconnect, and recover-hold access to one Claude profile."""
    uid = os.getuid()
    fd, lock_path, info = _open_trusted_lock_file(claude_config_dir, lock_filename, uid=uid, create_dir=create_dir)
    locked = False
    try:
        deadline = clock() + max(0.0, timeout_s) if deadline_monotonic is None else deadline_monotonic
        _acquire_refresh_flock(
            fd,
            deadline=deadline,
            poll_interval_s=poll_interval_s,
            clock=clock,
            sleep_fn=sleep_fn,
            is_aborted=is_aborted,
            abort_event=abort_event,
        )
        locked = True
        try:
            path_st = os.lstat(lock_path)
        except OSError:
            raise T2cRefusal("untrusted_refresh_lock", direction=_DIR_HOST, message_type=_MSG_NS, field=_REFRESH_LOCK, refusal_class="upstream") from None
        if not os.path.samestat(info, path_st):
            raise T2cRefusal("untrusted_refresh_lock", direction=_DIR_HOST, message_type=_MSG_NS, field=_REFRESH_LOCK, refusal_class="upstream")
        yield lock_path
    finally:
        if locked:
            fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


_SYSTEMCTL = "/usr/bin/systemctl"
_STOPPED_UNIT_STATES = ("inactive", "failed")
_CANONICAL_USER_RUNTIME_BASE = Path("/run/user")
_USER_RUNTIME_BASE = _CANONICAL_USER_RUNTIME_BASE


def _open_verified_base_dir(runtime_base: Path) -> int:
    base_str = str(runtime_base)
    if (
        not runtime_base.is_absolute()
        or "\x00" in base_str
        or "," in base_str
        or ";" in base_str
        or any(part in ("", ".", "..") for part in runtime_base.parts[1:])
    ):
        raise T2cRefusal(
            "untrusted_user_runtime_dir",
            direction=_DIR_HOST, message_type=_MSG_NS, field="runtime_dir", refusal_class="upstream",
        )
    require_root = runtime_base == _CANONICAL_USER_RUNTIME_BASE
    cur_fd = os.open("/", _OPEN_DIR)
    try:
        for part in runtime_base.parts[1:]:
            nxt_fd = os.open(part, _OPEN_DIR, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt_fd
            if require_root:
                ast = os.fstat(cur_fd)
                if ast.st_uid != 0 or (stat.S_IMODE(ast.st_mode) & 0o022):
                    raise T2cRefusal(
                        "untrusted_user_runtime_dir",
                        direction=_DIR_HOST, message_type=_MSG_NS, field="runtime_dir", refusal_class="upstream",
                    )
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _verify_user_runtime_dir(uid: int, runtime_base: Path) -> str:
    """Verify runtime_base/<uid> is a real 0700 directory owned by uid without following symlinks."""
    if type(uid) is not int or uid < 0:
        raise T2cRefusal(
            "untrusted_user_runtime_dir",
            direction=_DIR_HOST, message_type=_MSG_NS, field="runtime_dir", refusal_class="upstream",
        )
    try:
        base_fd = _open_verified_base_dir(runtime_base)
        try:
            leaf_fd = os.open(str(uid), _OPEN_DIR, dir_fd=base_fd)
        finally:
            os.close(base_fd)
        try:
            st = os.fstat(leaf_fd)
        finally:
            os.close(leaf_fd)
    except OSError:
        raise T2cRefusal(
            "untrusted_user_runtime_dir",
            direction=_DIR_HOST, message_type=_MSG_NS, field="runtime_dir", refusal_class="upstream",
        ) from None
    if st.st_uid != uid or stat.S_IMODE(st.st_mode) != 0o700:
        raise T2cRefusal(
            "untrusted_user_runtime_dir",
            direction=_DIR_HOST, message_type=_MSG_NS, field="runtime_dir", refusal_class="upstream",
        )
    return str(runtime_base / str(uid))


def systemd_user_bus_env(
    *,
    uid: int | None = None,
    runtime_base: Path | None = None,
) -> dict[str, str]:
    """Build a fixed systemd --user environment from os.getuid() and passwd home (never os.environ)."""
    resolved_uid = os.getuid() if uid is None else uid
    resolved_base = _USER_RUNTIME_BASE if runtime_base is None else runtime_base
    runtime_dir = _verify_user_runtime_dir(resolved_uid, resolved_base)
    try:
        pw_dir = pwd.getpwuid(resolved_uid).pw_dir
    except KeyError:
        raise T2cRefusal(
            "untrusted_user_runtime_dir",
            direction=_DIR_HOST, message_type=_MSG_NS, field="home", refusal_class="upstream",
        ) from None
    if (
        type(pw_dir) is not str
        or not pw_dir.startswith("/")
        or "\x00" in pw_dir
        or "," in pw_dir
        or ";" in pw_dir
        or _has_forbidden_control_chars(pw_dir, allow_ws=False)
    ):
        raise T2cRefusal(
            "untrusted_user_runtime_dir",
            direction=_DIR_HOST, message_type=_MSG_NS, field="home", refusal_class="upstream",
        )
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": pw_dir,
        "LANG": "C.UTF-8",
        "XDG_RUNTIME_DIR": runtime_dir,
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime_dir}/bus",
    }


def _query_unit_state(
    unit: str,
    *,
    run_fn: Callable[..., subprocess.CompletedProcess[bytes]],
    timeout_s: float,
    env: Mapping[str, str],
) -> str:
    proc = run_fn(
        [_SYSTEMCTL, "--user", "show", "--property=ActiveState", "--value", unit],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout_s, check=False, env=env,
    )
    if proc.returncode != 0:
        return "unknown"
    return proc.stdout.decode("utf-8", errors="replace").strip().lower()


def stop_t2c_unit(
    unit: str,
    *,
    run_fn: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    timeout_s: float = 5.0,
    poll_attempts: int = 5,
    poll_interval_s: float = 0.1,
    sleep_fn: Callable[[float], None] = time.sleep,
    runtime_base: Path | None = None,
) -> None:
    """Stop an exact systemd-run T2c holder unit and confirm inactive/failed state before slot release."""
    if type(unit) is not str or _UNIT_RE.fullmatch(unit) is None:
        raise T2cRefusal("invalid_namespace_unit", direction=_DIR_HOST, message_type=_MSG_NS, field="unit", refusal_class="upstream")
    bus_env = systemd_user_bus_env(runtime_base=runtime_base)
    try:
        run_fn(
            [_SYSTEMCTL, "--user", "stop", unit],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout_s, check=False, env=bus_env,
        )
        state = _query_unit_state(unit, run_fn=run_fn, timeout_s=timeout_s, env=bus_env)
        if state not in _STOPPED_UNIT_STATES:
            run_fn(
                [_SYSTEMCTL, "--user", "kill", "--kill-whom=all", "--signal=SIGKILL", unit],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout_s, check=False, env=bus_env,
            )
            state = _query_unit_state(unit, run_fn=run_fn, timeout_s=timeout_s, env=bus_env)
            for _ in range(poll_attempts):
                if state != "deactivating":
                    break
                sleep_fn(poll_interval_s)
                state = _query_unit_state(unit, run_fn=run_fn, timeout_s=timeout_s, env=bus_env)
    except (subprocess.TimeoutExpired, OSError):
        raise T2cRefusal("unit_stop_unconfirmed", direction=_DIR_HOST, message_type=_MSG_NS, field="unit", refusal_class="upstream") from None
    if state not in _STOPPED_UNIT_STATES:
        raise T2cRefusal("unit_stop_unconfirmed", direction=_DIR_HOST, message_type=_MSG_NS, field="unit", refusal_class="upstream")


def make_unit_stopper(
    unit: str,
    *,
    run_fn: Callable[..., subprocess.CompletedProcess[bytes]] = subprocess.run,
    timeout_s: float = 5.0,
    runtime_base: Path | None = None,
) -> Callable[[], None]:
    """Return a zero-arg stop callback bound to one verified T2c systemd unit."""
    if type(unit) is not str or _UNIT_RE.fullmatch(unit) is None:
        raise T2cRefusal("invalid_namespace_unit", direction=_DIR_HOST, message_type=_MSG_NS, field="unit", refusal_class="upstream")
    return lambda: stop_t2c_unit(unit, run_fn=run_fn, timeout_s=timeout_s, runtime_base=runtime_base)


@dataclass(slots=True)
class _ScratchScanCtx:
    leaf: str
    uid: int
    allow_known_inbox_socket: bool
    anomalies: list[str]
    config_notes: list[str]
    seen: list[int]
    known_sockets_seen: list[int]


def _is_owner_0700_dir(fd: int, *, uid: int) -> bool:
    st = os.fstat(fd)
    return st.st_uid == uid and stat.S_IMODE(st.st_mode) == 0o700


def _is_known_inbox_socket(
    st: os.stat_result,
    ctx: _ScratchScanCtx,
    *,
    rel: str,
    name: str,
    parent_dir_trusted: bool,
) -> bool:
    if not (
        ctx.allow_known_inbox_socket
        and parent_dir_trusted
        and ctx.leaf == _INBOX_SOCK_LEAF
        and rel == f"{_INBOX_SOCK_DIR}/{name}"
        and _INBOX_SOCK_NAME_RE.fullmatch(name) is not None
        and st.st_uid == ctx.uid
        and st.st_nlink == 1
        and (stat.S_IMODE(st.st_mode) & 0o077) == 0
        and ctx.known_sockets_seen[0] == 0
    ):
        return False
    ctx.known_sockets_seen[0] += 1
    return True


def _inspect_scan_entry(
    dir_fd: int,
    name: str,
    rel: str,
    ctx: _ScratchScanCtx,
    *,
    depth: int,
    parent_dir_trusted: bool,
) -> None:
    st = os.lstat(name, dir_fd=dir_fd)
    mode = st.st_mode
    if stat.S_ISDIR(mode):
        sub_fd = os.open(name, _OPEN_DIR, dir_fd=dir_fd)
        try:
            sub_trusted = parent_dir_trusted and _is_owner_0700_dir(sub_fd, uid=ctx.uid)
            _scan_dir_fd_recursive(
                sub_fd, rel, ctx, depth=depth + 1, parent_dir_trusted=sub_trusted,
            )
        finally:
            os.close(sub_fd)
        return
    if stat.S_ISSOCK(mode):
        if _is_known_inbox_socket(st, ctx, rel=rel, name=name, parent_dir_trusted=parent_dir_trusted):
            ctx.config_notes.append(f"known_inbox_socket:{ctx.leaf}/{rel}")
        else:
            ctx.anomalies.append(f"unexpected_socket:{ctx.leaf}/{rel}")
    elif stat.S_ISLNK(mode):
        ctx.anomalies.append(f"unexpected_symlink:{ctx.leaf}/{rel}")
    elif not stat.S_ISREG(mode):
        ctx.anomalies.append(f"unexpected_special:{ctx.leaf}/{rel}")


def _scan_dir_fd_recursive(
    dir_fd: int,
    rel_prefix: str,
    ctx: _ScratchScanCtx,
    *,
    depth: int,
    parent_dir_trusted: bool,
) -> None:
    if depth > _MAX_SCAN_DEPTH:
        ctx.anomalies.append(f"scan_depth_exceeded:{ctx.leaf}/{rel_prefix}")
        return
    for name in sorted(os.listdir(dir_fd)):
        ctx.seen[0] += 1
        if ctx.seen[0] > _MAX_SCAN_ENTRIES:
            ctx.anomalies.append(f"scan_entry_cap_exceeded:{ctx.leaf}")
            return
        rel = f"{rel_prefix}/{name}" if rel_prefix else name
        _inspect_scan_entry(dir_fd, name, rel, ctx, depth=depth, parent_dir_trusted=parent_dir_trusted)


def _scan_config_backups_dir(cfg_fd: int, *, uid: int, anomalies: list[str]) -> None:
    try:
        bk_fd = os.open("backups", _OPEN_DIR, dir_fd=cfg_fd)
    except OSError:
        anomalies.append("unexpected_config_backups")
        return
    try:
        bk_st = os.fstat(bk_fd)
        if bk_st.st_uid != uid or stat.S_IMODE(bk_st.st_mode) != 0o700:
            anomalies.append("unexpected_config_backups")
            return
        names = sorted(os.listdir(bk_fd))
        if len(names) > _MAX_SCAN_ENTRIES:
            anomalies.append("scan_entry_cap_exceeded:config/backups")
            return
        for bname in names:
            st = os.lstat(bname, dir_fd=bk_fd)
            if (
                _CLAUDE_BACKUP_NAME_RE.fullmatch(bname) is None
                or not stat.S_ISREG(st.st_mode)
                or st.st_uid != uid
                or st.st_nlink != 1
                or stat.S_IMODE(st.st_mode) != 0o600
            ):
                anomalies.append(f"unexpected_config_backup_entry:{bname}")
    finally:
        os.close(bk_fd)


def _record_config_wide_mode(
    rel: str, *, top_dir: str, anomalies: list[str], config_notes: list[str],
) -> None:
    if top_dir in _REAL_CLI_MODE_NOTE_DIRS:
        config_notes.append(f"config_wide_mode:{rel}")
    else:
        anomalies.append(f"unexpected_config_mode:{rel}")


def _scan_config_subdir_entry(
    dir_fd: int,
    name: str,
    rel: str,
    *,
    uid: int,
    top_dir: str,
    depth: int,
    seen: list[int],
    anomalies: list[str],
    config_notes: list[str],
) -> None:
    st = os.lstat(name, dir_fd=dir_fd)
    mode = st.st_mode
    if stat.S_ISDIR(mode):
        if st.st_uid != uid:
            anomalies.append(f"unexpected_config_entry:{rel}")
            return
        if (stat.S_IMODE(mode) & 0o077) != 0:
            _record_config_wide_mode(rel, top_dir=top_dir, anomalies=anomalies, config_notes=config_notes)
        try:
            sub_fd = os.open(name, _OPEN_DIR, dir_fd=dir_fd)
        except OSError:
            anomalies.append(f"unexpected_config_entry:{rel}")
            return
        try:
            _scan_config_subdir_recursive(
                sub_fd, rel, uid=uid, top_dir=top_dir, depth=depth + 1,
                seen=seen, anomalies=anomalies, config_notes=config_notes,
            )
        finally:
            os.close(sub_fd)
        return
    if not stat.S_ISREG(mode) or st.st_uid != uid or st.st_nlink != 1:
        anomalies.append(f"unexpected_config_entry:{rel}")
        return
    if (stat.S_IMODE(mode) & 0o077) != 0:
        _record_config_wide_mode(rel, top_dir=top_dir, anomalies=anomalies, config_notes=config_notes)


def _scan_config_subdir_recursive(
    dir_fd: int,
    rel_prefix: str,
    *,
    uid: int,
    top_dir: str,
    depth: int,
    seen: list[int],
    anomalies: list[str],
    config_notes: list[str],
) -> None:
    if depth > _MAX_SCAN_DEPTH:
        anomalies.append(f"scan_depth_exceeded:config/{rel_prefix}")
        return
    for name in sorted(os.listdir(dir_fd)):
        seen[0] += 1
        if seen[0] > _MAX_SCAN_ENTRIES:
            anomalies.append("scan_entry_cap_exceeded:config")
            return
        rel = f"{rel_prefix}/{name}"
        _scan_config_subdir_entry(
            dir_fd, name, rel, uid=uid, top_dir=top_dir, depth=depth,
            seen=seen, anomalies=anomalies, config_notes=config_notes,
        )


def _scan_oauth_refresh_config_entry(
    cfg_fd: int, name: str, *, uid: int, anomalies: list[str], config_notes: list[str],
) -> None:
    try:
        _inspect_oauth_refresh_entry(cfg_fd, name, allow_dir=(name == _OAUTH_REFRESH_LOCK), uid=uid)
    except T2cRefusal:
        anomalies.append(f"unexpected_config_entry:{name}")
    else:
        config_notes.append(f"config_entry:{name}")


def _scan_config_top_entry(
    cfg_fd: int,
    name: str,
    *,
    uid: int,
    allowed_config_files: frozenset[str],
    seen: list[int],
    anomalies: list[str],
    config_notes: list[str],
) -> None:
    st = os.lstat(name, dir_fd=cfg_fd)
    if name == _REFRESH_LOCK and name in allowed_config_files:
        # Legacy refresh.lock from pre-host-lock profiles is ignored (never trusted as the active lock
        # and never deleted here) as long as it remains a regular, single-link, owner-only file.
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != uid
            or st.st_nlink != 1
            or (stat.S_IMODE(st.st_mode) & 0o077) != 0
        ):
            anomalies.append(f"unexpected_config_entry:{name}")
        return
    if name in allowed_config_files:
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != uid
            or st.st_nlink != 1
            or (stat.S_IMODE(st.st_mode) & 0o077) != 0
        ):
            anomalies.append(f"unexpected_config_entry:{name}")
        return
    if name in (_OAUTH_REFRESH_LOCK_OWNER, _OAUTH_REFRESH_LOCK):
        _scan_oauth_refresh_config_entry(cfg_fd, name, uid=uid, anomalies=anomalies, config_notes=config_notes)
        return
    if stat.S_ISDIR(st.st_mode):
        config_notes.append(f"config_entry:{name}")
        _scan_config_subdir_entry(
            cfg_fd, name, name, uid=uid, top_dir=name, depth=0,
            seen=seen, anomalies=anomalies, config_notes=config_notes,
        )
        return
    if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_nlink != 1:
        anomalies.append(f"unexpected_config_entry:{name}")
        return
    config_notes.append(f"config_entry:{name}")


def _scan_config_dir(
    config_dir: Path, *, uid: int, allowed_config_files: frozenset[str],
    anomalies: list[str], config_notes: list[str],
) -> None:
    try:
        cfg_fd = os.open(config_dir, _OPEN_DIR)
    except OSError:
        anomalies.append("untrusted_config_dir")
        return
    try:
        cfg_st = os.fstat(cfg_fd)
        if cfg_st.st_uid != uid or stat.S_IMODE(cfg_st.st_mode) != 0o700:
            anomalies.append("untrusted_config_dir_mode")
        names = sorted(os.listdir(cfg_fd))
        if "backups" in names:
            _scan_config_backups_dir(cfg_fd, uid=uid, anomalies=anomalies)
        seen = [0]
        for name in names:
            if name == "backups":
                continue
            seen[0] += 1
            if seen[0] > _MAX_SCAN_ENTRIES:
                anomalies.append("scan_entry_cap_exceeded:config")
                return
            _scan_config_top_entry(
                cfg_fd, name, uid=uid, allowed_config_files=allowed_config_files,
                seen=seen, anomalies=anomalies, config_notes=config_notes,
            )
    finally:
        os.close(cfg_fd)


def classify_post_run_anomalies(anomalies: Sequence[str]) -> tuple[str, ...]:
    """Map raw scan anomalies strictly to closed-set diagnostic category tokens (never raw paths/contents)."""
    kinds = {
        token if (token := raw.split(":", 1)[0]) in POST_RUN_ANOMALY_FINDING_KINDS else "unknown_anomaly"
        for raw in anomalies
    }
    return tuple(sorted(kinds)) or ("unknown_anomaly",)


def _scan_scratch_dir(
    scratch_dir: Path,
    *,
    uid: int,
    allow_known_inbox_socket: bool,
    anomalies: list[str],
    config_notes: list[str],
) -> None:
    try:
        scratch_fd = os.open(scratch_dir, _OPEN_DIR)
    except OSError:
        anomalies.extend(f"missing_scratch_leaf:{leaf}" for leaf in ("tmp", "runtime", "home"))
        return
    try:
        scratch_trusted = _is_owner_0700_dir(scratch_fd, uid=uid)
        known_sockets_seen = [0]
        for leaf in ("tmp", "runtime", "home"):
            try:
                lfd = os.open(leaf, _OPEN_DIR, dir_fd=scratch_fd)
            except OSError:
                anomalies.append(f"missing_scratch_leaf:{leaf}")
                continue
            try:
                leaf_allow = (
                    allow_known_inbox_socket
                    and leaf == _INBOX_SOCK_LEAF
                    and scratch_trusted
                    and _is_owner_0700_dir(lfd, uid=uid)
                )
                ctx = _ScratchScanCtx(
                    leaf=leaf,
                    uid=uid,
                    allow_known_inbox_socket=leaf_allow,
                    anomalies=anomalies,
                    config_notes=config_notes,
                    seen=[0],
                    known_sockets_seen=known_sockets_seen,
                )
                _scan_dir_fd_recursive(lfd, "", ctx, depth=0, parent_dir_trusted=leaf_allow)
            finally:
                os.close(lfd)
    finally:
        os.close(scratch_fd)


def scan_post_run_state(
    *,
    workspace_dir: Path,
    scratch_dir: Path,
    config_dir: Path,
    allowed_config_files: frozenset[str] = frozenset({_REFRESH_LOCK, ".credentials.json", ".claude.json"}),
    allow_known_inbox_socket: bool = False,
) -> PostRunScan:
    """Post-run fd-relative O_NOFOLLOW sentinel scan (I10/I12). Never opens .credentials.json.

    Depth (_MAX_SCAN_DEPTH=16) or entry-count (_MAX_SCAN_ENTRIES=4096) overflow appends a hard
    scan_*_exceeded anomaly so the caller fails closed and latches a durable hold.
    """
    uid = os.getuid()
    anomalies: list[str] = []
    config_notes: list[str] = []
    try:
        wfd = os.open(workspace_dir, _OPEN_DIR)
    except OSError:
        anomalies.append("untrusted_workspace_dir")
    else:
        try:
            if os.listdir(wfd):
                anomalies.append("workspace_dir_non_empty")
        finally:
            os.close(wfd)
    _scan_scratch_dir(
        scratch_dir,
        uid=uid,
        allow_known_inbox_socket=allow_known_inbox_socket,
        anomalies=anomalies,
        config_notes=config_notes,
    )
    _scan_config_dir(
        config_dir, uid=uid, allowed_config_files=allowed_config_files,
        anomalies=anomalies, config_notes=config_notes,
    )
    return PostRunScan(anomalies=tuple(sorted(anomalies)), config_notes=tuple(sorted(config_notes)))
