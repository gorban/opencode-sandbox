"""Dedicated systemd-run + bwrap T2c holder namespace builder, config lock, and post-run scan (I1/I9/I10)."""

from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import subprocess
import time

from .t2c_launch import (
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
_PASSWD_HOME_FORBIDDEN_MOUNTS: tuple[str, ...] = (
    "/etc", "/usr", "/bin", "/lib", "/lib64", "/proc", "/dev", _TMP_MOUNT,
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
        cap_eff = next((l.split(":", 1)[1].strip() for l in fh if l.startswith("CapEff:")), "")
    if cap_eff != "0000000000000000":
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


def _stage_public_ca_mounts(system_ca_paths: Sequence[Path] = (
    Path("/etc/ssl/certs/ca-certificates.crt"),
    Path("/etc/pki/tls/certs/ca-bundle.crt"),
)) -> tuple[str, ...]:
    """Return read-only bwrap mounts for the public system root CA bundle when present (never custom/MITM CA)."""
    for candidate in system_ca_paths:
        try:
            resolved = candidate.resolve(strict=True)
            info = resolved.lstat()
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not (info.st_mode & 0o022):
            return (
                "--ro-bind", str(resolved), "/etc/ssl/certs/ca-certificates.crt",
                "--ro-bind", str(resolved), "/etc/pki/tls/certs/ca-bundle.crt",
            )
    return ()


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
        if (
            key in _FORBIDDEN_HOLDER_ENV_EXACT
            or key.lower() in _FORBIDDEN_HOLDER_ENV_PROXY_LOWER
            or key.startswith(_FORBIDDEN_HOLDER_ENV_PREFIXES)
        ):
            raise T2cRefusal("forbidden_holder_env", direction=_DIR_HOST, message_type=_MSG_NS, field=key, refusal_class="upstream")


_validate_holder_env_for_bwrap = validate_holder_env_for_bwrap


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
    allow_nobody_uid: bool = False,
) -> None:
    """Verify bwrap and every ancestor directory hop-by-hop (no symlinks, root-owned, non-0o022, executable).

    allow_nobody_uid=True is permitted ONLY for the early container-side check under /run/host,
    where rootless user namespaces map host root UID 0 to overflowuid 65534. The authoritative
    real-host check in t2c_egress_bridge.main() always enforces UID 0 only.
    """
    if (
        type(bwrap_path) is not str
        or not bwrap_path.startswith("/")
        or bwrap_path == "/"
        or _has_forbidden_control_chars(bwrap_path, allow_ws=False)
        or os.path.normpath(bwrap_path) != bwrap_path
    ):
        raise T2cRefusal("untrusted_bwrap_binary", direction=_DIR_HOST, message_type=_MSG_NS, field="bwrap", refusal_class="upstream")
    allowed_uids = (0, _OVERFLOW_NOBODY_UID) if allow_nobody_uid else (0,)
    parts = [p for p in bwrap_path.split("/") if p]
    parents, leaf = parts[:-1], parts[-1]
    try:
        dir_fd = os.open("/", _OPEN_DIR)
    except OSError:
        raise T2cRefusal("untrusted_bwrap_binary", direction=_DIR_HOST, message_type=_MSG_NS, field="bwrap", refusal_class="upstream") from None
    try:
        for seg in parents:
            next_fd = os.open(seg, _OPEN_DIR, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = next_fd
            dst = os.fstat(dir_fd)
            if dst.st_uid not in allowed_uids or (stat.S_IMODE(dst.st_mode) & 0o022) != 0:
                raise T2cRefusal("untrusted_bwrap_binary", direction=_DIR_HOST, message_type=_MSG_NS, field="bwrap", refusal_class="upstream")
        leaf_fd = os.open(leaf, _OPEN_RO_NOFOLLOW, dir_fd=dir_fd)
        try:
            st = os.fstat(leaf_fd)
        finally:
            os.close(leaf_fd)
    except OSError:
        raise T2cRefusal("untrusted_bwrap_binary", direction=_DIR_HOST, message_type=_MSG_NS, field="bwrap", refusal_class="upstream") from None
    finally:
        os.close(dir_fd)
    mode = stat.S_IMODE(st.st_mode)
    if not stat.S_ISREG(st.st_mode) or st.st_uid not in allowed_uids or (mode & 0o022) != 0 or (mode & 0o111) == 0:
        raise T2cRefusal("untrusted_bwrap_binary", direction=_DIR_HOST, message_type=_MSG_NS, field="bwrap", refusal_class="upstream")


def _verify_early_bwrap_binary(run_host_root: Path = _RUN_HOST_ROOT) -> None:
    """Early fail-fast bwrap check in prepare_t2c_namespace (never replaces real-host starter verification)."""
    if _is_in_host_container(run_host_root):
        # In a rootless container (e.g. devbox), host UID 0 under /run/host may map to overflowuid 65534.
        # Allow 65534 ONLY in this early container-side check; t2c_egress_bridge.main() on the real host
        # always enforces UID 0 only.
        verify_trusted_bwrap_binary(f"{run_host_root}{HOST_BWRAP_PATH}", allow_nobody_uid=True)
    else:
        verify_trusted_bwrap_binary(HOST_BWRAP_PATH, allow_nobody_uid=False)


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
    trampoline_flags = ("--require-egress-bridge",) if egress_bridge_required else ()
    argv = (
        "/usr/bin/systemd-run", "--user", "--quiet", "--wait", "--pipe", "--collect",
        f"--unit={chosen_unit}", f"--description={description}",
        "--property=KillMode=control-group",
        f"--property=RuntimeMaxSec={runtime_max_sec}s",
        "--property=TimeoutStopSec=3s",
        "--property=NoNewPrivileges=yes",
        "--property=LimitCORE=0",
        "--expand-environment=no",
        "--",
        HOST_BWRAP_PATH,
        "--unshare-all", "--unshare-user", "--disable-userns",
        "--cap-drop", "ALL", "--new-session", "--die-with-parent",
        "--clearenv", *setenv_args,
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/bin", "/bin",
        "--symlink", "usr/lib64", "/lib64",
        "--proc", "/proc",
        "--dev", "/dev",
        "--bind", str(scratch_dir / "tmp"), _TMP_MOUNT,
        "--ro-bind", str(etc_dir), "/etc",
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
        _PYTHON, "-IBS", "-c", _PRE_EXEC_TRAMPOLINE,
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


@contextmanager
def shared_config_refresh_lock(claude_config_dir: Path) -> Iterator[Path]:
    """Serialize single-use OAuth token refreshes across up to 4 concurrent holder processes."""
    uid = os.getuid()
    _require_private_dir(claude_config_dir, uid=uid, field="claude_config_dir")
    lock_path = claude_config_dir / _REFRESH_LOCK
    try:
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError:
        raise T2cRefusal("untrusted_refresh_lock", direction=_DIR_HOST, message_type=_MSG_NS, field=_REFRESH_LOCK, refusal_class="upstream") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid:
            raise T2cRefusal("untrusted_refresh_lock", direction=_DIR_HOST, message_type=_MSG_NS, field=_REFRESH_LOCK, refusal_class="upstream")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield lock_path
    finally:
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


def _inspect_scan_entry(
    dir_fd: int, name: str, leaf: str, rel: str, *, depth: int, seen: list[int], anomalies: list[str],
) -> None:
    mode = os.lstat(name, dir_fd=dir_fd).st_mode
    if stat.S_ISDIR(mode):
        sub_fd = os.open(name, _OPEN_DIR, dir_fd=dir_fd)
        try:
            _scan_dir_fd_recursive(sub_fd, leaf, rel, depth=depth + 1, seen=seen, anomalies=anomalies)
        finally:
            os.close(sub_fd)
        return
    if stat.S_ISSOCK(mode):
        anomalies.append(f"unexpected_socket:{leaf}/{rel}")
    elif stat.S_ISLNK(mode):
        anomalies.append(f"unexpected_symlink:{leaf}/{rel}")
    elif not stat.S_ISREG(mode):
        anomalies.append(f"unexpected_special:{leaf}/{rel}")


def _scan_dir_fd_recursive(
    dir_fd: int, leaf: str, rel_prefix: str, *, depth: int, seen: list[int], anomalies: list[str],
) -> None:
    if depth > _MAX_SCAN_DEPTH:
        anomalies.append(f"scan_depth_exceeded:{leaf}/{rel_prefix}")
        return
    for name in sorted(os.listdir(dir_fd)):
        seen[0] += 1
        if seen[0] > _MAX_SCAN_ENTRIES:
            anomalies.append(f"scan_entry_cap_exceeded:{leaf}")
            return
        rel = f"{rel_prefix}/{name}" if rel_prefix else name
        _inspect_scan_entry(dir_fd, name, leaf, rel, depth=depth, seen=seen, anomalies=anomalies)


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
        for name in sorted(os.listdir(cfg_fd)):
            st = os.lstat(name, dir_fd=cfg_fd)
            if name == "backups":
                _scan_config_backups_dir(cfg_fd, uid=uid, anomalies=anomalies)
                continue
            if name in allowed_config_files:
                if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_nlink != 1:
                    anomalies.append(f"unexpected_config_entry:{name}")
                continue
            if stat.S_ISLNK(st.st_mode) or stat.S_ISSOCK(st.st_mode) or (not stat.S_ISREG(st.st_mode) and not stat.S_ISDIR(st.st_mode)):
                anomalies.append(f"unexpected_config_entry:{name}")
            config_notes.append(f"config_entry:{name}")
    finally:
        os.close(cfg_fd)


def scan_post_run_state(
    *,
    workspace_dir: Path,
    scratch_dir: Path,
    config_dir: Path,
    allowed_config_files: frozenset[str] = frozenset({_REFRESH_LOCK, ".credentials.json", ".claude.json"}),
) -> PostRunScan:
    """Post-run fd-relative O_NOFOLLOW sentinel scan (I10/I12). Never opens .credentials.json."""
    anomalies: list[str] = []
    config_notes: list[str] = []
    if any(workspace_dir.iterdir()):
        anomalies.append("workspace_dir_non_empty")
    for leaf in ("tmp", "runtime", "home"):
        leaf_dir = scratch_dir / leaf
        try:
            lfd = os.open(leaf_dir, _OPEN_DIR)
        except OSError:
            anomalies.append(f"missing_scratch_leaf:{leaf}")
            continue
        try:
            _scan_dir_fd_recursive(lfd, leaf, "", depth=0, seen=[0], anomalies=anomalies)
        finally:
            os.close(lfd)
    _scan_config_dir(
        config_dir, uid=os.getuid(), allowed_config_files=allowed_config_files,
        anomalies=anomalies, config_notes=config_notes,
    )
    return PostRunScan(anomalies=tuple(sorted(anomalies)), config_notes=tuple(sorted(config_notes)))
