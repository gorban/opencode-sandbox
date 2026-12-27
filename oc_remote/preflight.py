"""Remote host preflight checks, StreamLocalForwarding nonce probe, and 0600 image ledger."""

import base64
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import select
import socket
import stat
import subprocess
import tempfile
import threading
import time
from typing import Protocol

from .bundle import (
    BUNDLE_DIRECTORY_RULES,
    BUNDLE_HOME_RULE,
    BUNDLE_PATH_ERROR,
    BUNDLE_PATH_FAILURES,
    RemoteBundle,
)
from .image_ledger import (
    ALLOWED_ROLES,
    IMAGE_STATUS_CLOCK_SKEW,
    IMAGE_STATUS_EXPIRED,
    IMAGE_STATUS_MISSING,
    IMAGE_STATUS_OK,
    IMAGE_STATUS_OUTDATED,
    MAX_IMAGE_AGE_SECONDS,
    MAX_LEDGER_BYTES,
    PreflightError,
    RemoteImageLedger,
    _DIR_OPEN_FLAGS,
    _REG_OPEN_FLAGS,
    _WRITE_OPEN_FLAGS,
    validate_hex64 as _validate_hex64,
)
from .ssh import REMOTE_PYTHON_MISSING, REMOTE_PYTHON_MISSING_REASON, last_remote_error_line, terminate_process_group

DEFAULT_MIN_FREE_BYTES = 4 * 1024 * 1024 * 1024
MAX_RUNTIME_ROOT_LEN = 45
MAX_REMOTE_SOCK_LEN = 95
MAX_LOCAL_SOCK_LEN = 107
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_SAFE_ABS_RE = re.compile(r"\A/[A-Za-z0-9._/-]+\Z", re.ASCII)
_RUNTIME_ROOT_RE = re.compile(r"\A(?:/run/user/\d+|/tmp/oc-rs-\d+)\Z", re.ASCII)
_CODE_RE = re.compile(r"\A[a-z0-9_]{1,64}\Z", re.ASCII)
_ANSI_RE = re.compile(r"\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~])")

_ERR_INVALID_DIGEST = "invalid_digest"
_ERR_INVALID_ROLE = "invalid_role"
_ERR_LEDGER_CORRUPT = "ledger_corrupt"
_ERR_PODMAN_MISSING = "podman_missing"
_ERR_GIT_MISSING = "git_missing"
_ERR_PROBE_FAILED = "remote_probe_failed"
_ERR_RUNTIME_ROOT = "runtime_root_unavailable"
_ERR_SELINUX = "selinux_not_enforcing"
_ERR_DISK_LOW = "disk_low"
_ERR_STREAMLOCAL = "streamlocal_forwarding_failed"
_KEY_IMAGE_ID = "image_id"
_KEY_BUILT_AT = "built_at_epoch"
_KEY_CTX_HASH = "build_context_hash"
_MSG_LEDGER_CAP = "ledger exceeds size cap"
_ENC_UTF8 = "utf-8"
_ENC_ASCII = "ascii"


@dataclass(frozen=True)
class PreflightResult:
    """Verified remote host capabilities, current trusted image IDs, and per-role status."""

    runtime_root: str
    podman_version: str
    selinux_enforcing: bool
    disk_free_bytes: int
    image_ids: dict[str, str]
    image_status: dict[str, str] = field(default_factory=dict)


class _ProfileLike(Protocol):
    @property
    def podman_bin(self) -> str: ...


class _RunResultLike(Protocol):
    @property
    def returncode(self) -> int: ...

    @property
    def stdout(self) -> bytes: ...

    @property
    def stderr(self) -> bytes: ...


class SshTransport(Protocol):
    """Structural SSH transport interface matching oc_remote.ssh.HardenedSshClient."""

    @property
    def profile(self) -> _ProfileLike: ...

    def run_exec(
        self,
        *,
        stdin_bytes: bytes,
        timeout_s: float = 30.0,
        max_stdout: int = 1_048_576,
        max_stderr: int = 65_536,
        check_running: Callable[[], None] | None = None,
    ) -> _RunResultLike: ...

    def start_reverse_tunnel(
        self,
        socket_forwards: Sequence[tuple[str, str]],
    ) -> subprocess.Popen[bytes]: ...


def _require(condition: bool, code: str, message: str, *, remediation: str = "") -> None:
    if not condition:
        raise PreflightError(code, message, remediation=remediation)


def _sanitize_ascii(value: object, *, max_len: int = 240) -> str:
    if not isinstance(value, str):
        return ""
    stripped = _ANSI_RE.sub(" ", value)
    cleaned = "".join(ch if 0x20 <= ord(ch) <= 0x7E else " " for ch in stripped)
    return " ".join(cleaned.split())[:max_len]


def _sanitize_code(value: object) -> str:
    if isinstance(value, str) and _CODE_RE.fullmatch(value):
        return value
    return _ERR_PROBE_FAILED


def _is_canonical_safe_abs(value: object) -> bool:
    if not isinstance(value, str) or not _SAFE_ABS_RE.fullmatch(value):
        return False
    parsed = PurePosixPath(value)
    return ".." not in parsed.parts and parsed.as_posix() == value


def format_remediation(code: str, *, is_rpm_ostree: bool = False) -> str:
    """Return actionable OS-aware remediation for a remote preflight failure code."""
    if code in BUNDLE_PATH_FAILURES:
        return BUNDLE_PATH_FAILURES[code][1]
    pkg_cmd = "rpm-ostree install" if is_rpm_ostree else "sudo dnf install -y"
    table = {
        "unsupported_os": "Use a direct Linux host running rootless Podman with SELinux Enforcing.",
        "python_version": f"Install Python 3.11+ on the remote host ({pkg_cmd} python3).",
        REMOTE_PYTHON_MISSING: "Install Python 3.11+ on the remote host, then retry preflight.",
        "pidfd_missing": "Upgrade the remote kernel and Python runtime so os.pidfd_open is available.",
        "libselinux_missing": f"Install libselinux on the remote host ({pkg_cmd} libselinux).",
        _ERR_PODMAN_MISSING: f"Install rootless Podman on the remote host ({pkg_cmd} podman).",
        _ERR_GIT_MISSING: f"Install git on the remote host ({pkg_cmd} git).",
        "podman_not_rootless": "Configure rootless Podman (subuid/subgid and podman system migrate).",
        "podman_selinux_disabled": "Enable SELinux in Podman containers.conf and keep SELinux Enforcing.",
        _ERR_SELINUX: "Set SELinux to Enforcing (/etc/selinux/config and sudo setenforce 1).",
        "setsockcreatecon_failed": "Verify stock SELinux container-selinux policy allows container_t sockets.",
        _ERR_RUNTIME_ROOT: 'Enable user lingering (loginctl enable-linger "$USER") so /run/user/$UID exists.',
        _ERR_DISK_LOW: "Free at least 4 GiB on the remote Podman image store and workspace filesystem.",
        _ERR_STREAMLOCAL: "Check the remote SSH log and Unix socket permissions, then retry preflight.",
        _ERR_LEDGER_CORRUPT: (
            "Inspect and fix or remove ~/.local/share/oc-sandbox-remote/image-ledger.json on the remote host, "
            "then re-run 'oc-sandbox --remote --build-images'."
        ),
    }
    return table.get(code, "Verify remote SSH, rootless Podman, and SELinux Enforcing prerequisites.")


_REMOTE_PREFLIGHT_SCRIPT = """\
import ctypes, json, os, pathlib, re, socket, stat, subprocess, sys, time
cfg = json.loads({cfg_json!r})
BUNDLE_HOME_RULE = {bundle_home_rule!r}
BUNDLE_DIRECTORY_RULES = {bundle_directory_rules!r}
BUNDLE_PATH_ERROR = {bundle_path_error!r}
HEX64 = re.compile(r"\\A[0-9a-f]{{64}}\\Z", re.ASCII)
DFLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
RFLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
is_ostree = os.path.exists("/run/ostree-booted")
def fail(code, detail):
    sys.stdout.write(json.dumps({{"ok": False, "code": code, "detail": detail, "is_rpm_ostree": is_ostree}}) + "\\n")
    raise SystemExit(1)

def check_dir(path, uid, exact_mode=None, mask=None, sticky=False, dfd=None):
    fd = os.open(path, DFLAGS, dir_fd=dfd)
    try:
        st = os.fstat(fd)
        ok = stat.S_ISDIR(st.st_mode) and st.st_uid == uid
        if exact_mode is not None:
            ok = ok and stat.S_IMODE(st.st_mode) == exact_mode
        if mask is not None:
            ok = ok and (stat.S_IMODE(st.st_mode) & mask) == 0
        if sticky:
            ok = ok and (st.st_mode & stat.S_ISVTX) != 0
        return ok
    finally:
        os.close(fd)

def check_root_ancestors(abs_path):
    parts = pathlib.PurePosixPath(abs_path).parts
    cur = os.sep
    for seg in parts[1:-1]:
        cur = os.path.join(cur, seg)
        try:
            lst = os.lstat(cur)
        except OSError as exc:
            fail("podman_missing", str(exc))
        if lst.st_uid != 0:
            fail("podman_missing", "podman binary ancestor is not root-owned")
        if stat.S_ISLNK(lst.st_mode):
            continue
        if not stat.S_ISDIR(lst.st_mode) or (stat.S_IMODE(lst.st_mode) & 0o022) != 0:
            fail("podman_missing", "podman binary ancestor directory is writable")

if not sys.platform.startswith("linux"):
    fail("unsupported_os", f"remote platform is {{sys.platform}}")
if sys.version_info < (3, 11):
    fail("python_version", f"remote python is {{sys.version.split()[0]}}")
if not hasattr(os, "pidfd_open"):
    fail("pidfd_missing", "os.pidfd_open unavailable")

try:
    selinux = ctypes.CDLL("libselinux.so.1")
    selinux.is_selinux_enabled.restype = ctypes.c_int
    selinux.security_getenforce.restype = ctypes.c_int
    selinux.setsockcreatecon.argtypes = [ctypes.c_char_p]
    selinux.setsockcreatecon.restype = ctypes.c_int
except (OSError, AttributeError) as exc:
    fail("libselinux_missing", str(exc))

if selinux.is_selinux_enabled() != 1 or selinux.security_getenforce() != 1:
    fail("selinux_not_enforcing", "libselinux reports SELinux is not Enforcing")

ruid = os.getuid()
home_dir = str(pathlib.Path.home())
run_user = f"/run/user/{{ruid}}"
runtime_root = None
try:
    if check_dir(run_user, ruid, exact_mode=0o700):
        runtime_root = run_user
except OSError:
    pass
if runtime_root is None:
    tdir = os.path.join(os.sep, "tmp")
    try:
        ok_tmp = check_dir(tdir, 0, sticky=True)
    except OSError:
        ok_tmp = False
    if not ok_tmp:
        fail("runtime_root_unavailable", "temporary base directory is not root-owned sticky")
    cand = os.path.join(tdir, f"oc-rs-{{ruid}}")
    try:
        os.mkdir(cand, 0o700)
    except FileExistsError:
        pass
    except OSError as exc:
        fail("runtime_root_unavailable", str(exc))
    try:
        ok_cand = check_dir(cand, ruid, exact_mode=0o700)
    except OSError:
        ok_cand = False
    if not ok_cand:
        fail("runtime_root_unavailable", "fallback runtime root is unsafe")
    runtime_root = cand
if len(runtime_root) > {max_rt_len}:
    fail("runtime_root_unavailable", f"runtime root exceeds {max_rt_len} bytes")

rt_fd = os.open(runtime_root, DFLAGS)
try:
    try:
        os.mkdir("oc-rs", 0o700, dir_fd=rt_fd)
    except FileExistsError:
        pass
    if not check_dir("oc-rs", ruid, exact_mode=0o700, dfd=rt_fd):
        fail("runtime_root_unavailable", "oc-rs subdir is unsafe")
finally:
    os.close(rt_fd)

sub_env = {{"PATH": "/usr/bin:/bin", "HOME": home_dir, "LC_ALL": "C"}}
if runtime_root == run_user:
    sub_env["XDG_RUNTIME_DIR"] = runtime_root

podman_bin = cfg["podman_bin"]
if not isinstance(podman_bin, str) or not podman_bin.startswith("/") or ".." in pathlib.PurePosixPath(podman_bin).parts:
    fail("podman_missing", "podman binary path must be canonical absolute")
check_root_ancestors(podman_bin)
resolved_podman = os.path.realpath(podman_bin)
check_root_ancestors(resolved_podman)
try:
    pfd = os.open(podman_bin, RFLAGS)
    try:
        st = os.fstat(pfd)
    finally:
        os.close(pfd)
except OSError as exc:
    fail("podman_missing", str(exc))
if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or (stat.S_IMODE(st.st_mode) & 0o022) != 0 or not os.access(podman_bin, os.X_OK):
    fail("podman_missing", "podman binary must be a root-owned non-group/world-writable regular executable")

try:
    info_raw = subprocess.check_output([podman_bin, "info", "--format", "json"], env=sub_env, stderr=subprocess.DEVNULL, timeout=15)
    info = json.loads(info_raw.decode("utf-8"))
except (OSError, subprocess.SubprocessError, ValueError) as exc:
    fail("podman_missing", f"podman info failed: {{exc}}")

sec = info.get("host", {{}}).get("security", {{}})
if sec.get("rootless") is not True:
    fail("podman_not_rootless", "podman is not rootless")
if sec.get("selinuxEnabled") is not True:
    fail("podman_selinux_disabled", "podman reports selinuxEnabled != true")

if selinux.setsockcreatecon(b"system_u:system_r:container_t:s0:c1,c2") != 0:
    fail("setsockcreatecon_failed", "setsockcreatecon rejected container_t:s0:c1,c2")
try:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC):
        pass
except OSError as exc:
    fail("setsockcreatecon_failed", str(exc))
finally:
    selinux.setsockcreatecon(None)

def nearest_existing(path_str):
    cur = path_str
    while cur and not os.path.exists(cur):
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return cur or os.sep

graph_root = nearest_existing(info.get("store", {{}}).get("graphRoot") or home_dir)
free_vals = []
for p in (graph_root, home_dir):
    sv = os.statvfs(p)
    free_vals.append(sv.f_bavail * sv.f_frsize)
free_bytes = min(free_vals)
if free_bytes < cfg["min_free_bytes"]:
    fail("disk_low", f"only {{free_bytes}} bytes free")

def open_bundle_path(path, rule, dfd=None):
    mask, owner_error, mode_error = rule
    try:
        fd = os.open(path, DFLAGS, dir_fd=dfd)
    except FileNotFoundError:
        if dfd is not None:
            return None
        fail(BUNDLE_PATH_ERROR, "unsafe remote bundle directory")
    except OSError:
        fail(BUNDLE_PATH_ERROR, "unsafe remote bundle directory")
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            fail(BUNDLE_PATH_ERROR, "unsafe remote bundle directory")
        if st.st_uid != os.geteuid():
            fail(owner_error, "remote bundle directory owner mismatch")
        if stat.S_IMODE(st.st_mode) & mask:
            fail(mode_error, "unsafe remote bundle directory mode")
        out, fd = fd, -1
        return out
    finally:
        if fd >= 0:
            os.close(fd)

def read_ledger_bytes():
    cur = open_bundle_path(home_dir, BUNDLE_HOME_RULE)
    try:
        for seg, rule in BUNDLE_DIRECTORY_RULES[:-1]:
            nxt = open_bundle_path(seg, rule, cur)
            if nxt is None:
                return None
            os.close(cur)
            cur = nxt
        bundles_name, bundles_rule = BUNDLE_DIRECTORY_RULES[-1]
        bundles_fd = open_bundle_path(bundles_name, bundles_rule, cur)
        if bundles_fd is not None:
            os.close(bundles_fd)
        try:
            lfd = os.open("image-ledger.json", RFLAGS, dir_fd=cur)
        except FileNotFoundError:
            return None
        except OSError as exc:
            fail("ledger_corrupt", str(exc))
        try:
            st_l = os.fstat(lfd)
            if not stat.S_ISREG(st_l.st_mode) or st_l.st_uid != ruid or st_l.st_nlink != 1 or stat.S_IMODE(st_l.st_mode) != 0o600 or st_l.st_size > {max_ledger}:
                fail("ledger_corrupt", "unsafe image-ledger.json custody")
            with os.fdopen(lfd, "rb") as h:
                lfd = -1
                data = h.read({max_ledger} + 1)
            if len(data) > {max_ledger}:
                fail("ledger_corrupt", "image-ledger.json exceeds size cap")
            return data
        finally:
            if lfd >= 0:
                os.close(lfd)
    finally:
        os.close(cur)

ledger_entries = {{}}
inspected_ids = {{}}
raw_ledger = read_ledger_bytes()
if raw_ledger is not None:
    try:
        entries = json.loads(raw_ledger.decode("utf-8"))
    except ValueError as exc:
        fail("ledger_corrupt", str(exc))
    if not isinstance(entries, dict):
        fail("ledger_corrupt", "ledger root must be a JSON object")
    for k, ent in entries.items():
        if not isinstance(k, str) or ":" not in k:
            fail("ledger_corrupt", "malformed ledger key")
        k_role, k_hash = k.split(":", 1)
        if k_role not in ("agent", "relay") or not HEX64.fullmatch(k_hash):
            fail("ledger_corrupt", "invalid ledger key")
        if not isinstance(ent, dict) or not isinstance(ent.get("image_id"), str) or not HEX64.fullmatch(ent["image_id"]) or type(ent.get("built_at_epoch")) is not int or ent["built_at_epoch"] < 0:
            fail("ledger_corrupt", "malformed image-ledger.json entry")
    ledger_entries = entries
    for role, ctx_hash in cfg["build_context_hashes"].items():
        ent = entries.get(f"{{role}}:{{ctx_hash}}")
        if ent is None:
            continue
        img_id = ent["image_id"]
        if img_id in inspected_ids:
            continue
        try:
            got = subprocess.check_output([podman_bin, "image", "inspect", "--format", "{{{{.Id}}}}", img_id], env=sub_env, stderr=subprocess.DEVNULL, timeout=10).decode("ascii").strip().removeprefix("sha256:")
        except (OSError, subprocess.SubprocessError, ValueError):
            got = ""
        inspected_ids[img_id] = got

version = str(info.get("version", {{}}).get("Version", "unknown"))
sys.stdout.write(json.dumps({{
    "ok": True,
    "runtime_root": runtime_root,
    "podman_version": version,
    "selinux_enforcing": True,
    "disk_free_bytes": free_bytes,
    "ledger_entries": ledger_entries,
    "inspected_ids": inspected_ids,
    "remote_now_epoch": int(time.time()),
    "is_rpm_ostree": is_ostree,
}}) + "\\n")
"""

_REMOTE_NONCE_PROBE_SCRIPT = """\
import errno, json, os, socket, stat, sys, time
cfg = json.loads({cfg_json!r})
sock_path = cfg["remote_sock"]
sock_dir = os.path.dirname(sock_path)
rt_dir = os.path.dirname(sock_dir)
sub_name = os.path.basename(sock_dir)
sock_name = os.path.basename(sock_path)
nonce = bytes.fromhex(cfg["nonce_hex"])
deadline = time.monotonic() + cfg["wait_s"]
ruid = os.getuid()
DFLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

def emit_fail(code):
    sys.stdout.write(json.dumps({{"ok": False, "code": code}}) + "\\n")
    raise SystemExit(1)

rfd = os.open(rt_dir, DFLAGS)
try:
    rst = os.fstat(rfd)
    if not stat.S_ISDIR(rst.st_mode) or rst.st_uid != ruid or (stat.S_IMODE(rst.st_mode) & 0o077) != 0:
        emit_fail("runtime_root_unavailable")
    dfd = os.open(sub_name, DFLAGS, dir_fd=rfd)
finally:
    os.close(rfd)

try:
    dst = os.fstat(dfd)
    if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != ruid or (stat.S_IMODE(dst.st_mode) & 0o077) != 0:
        emit_fail("runtime_root_unavailable")
    while time.monotonic() < deadline:
        try:
            st = os.lstat(sock_name, dir_fd=dfd)
        except FileNotFoundError:
            time.sleep(0.05)
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISSOCK(st.st_mode) or st.st_uid != ruid or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            emit_fail("streamlocal_forwarding_failed")
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC) as s:
                s.settimeout(3.0)
                s.connect(sock_path)
                s.sendall(nonce)
                buf = b""
                while len(buf) < len(nonce):
                    chunk = s.recv(len(nonce) - len(buf))
                    if not chunk:
                        break
                    buf += chunk
                sys.stdout.write(json.dumps({{"ok": buf == nonce, "echo_hex": buf.hex()}}) + "\\n")
                raise SystemExit(0 if buf == nonce else 1)
        except OSError as exc:
            if exc.errno in (errno.ECONNREFUSED, errno.ENOENT, errno.EAGAIN):
                time.sleep(0.05)
                continue
            emit_fail("streamlocal_forwarding_failed")
    emit_fail("streamlocal_forwarding_failed")
finally:
    try:
        os.unlink(sock_name, dir_fd=dfd)
    except OSError:
        pass
    os.close(dfd)
"""


def _wrap_single_line(source: str) -> bytes:
    encoded = base64.urlsafe_b64encode(source.encode(_ENC_UTF8)).decode(_ENC_ASCII)
    return f"import base64;exec(base64.urlsafe_b64decode(b'{encoded}'))\n".encode(_ENC_ASCII)


def _stop_process(proc: subprocess.Popen[bytes]) -> None:
    try:
        terminate_process_group(proc, grace_s=2.0)
    finally:
        for stream_name in ("stdin", "stdout", "stderr"):
            stream = getattr(proc, stream_name, None)
            if stream is not None:
                with suppress(OSError):
                    stream.close()


def _short_socket_tmp_base() -> str:
    candidate = tempfile.gettempdir()
    # Reserve space for "/oc-pf-XXXXXXXX/oc-rs/p.sock" (28 bytes).
    if len(candidate.encode(_ENC_UTF8)) + 30 <= MAX_LOCAL_SOCK_LEN:
        return candidate
    return os.path.join(os.sep, "tmp")


def _echo_nonce_once(
    server: socket.socket,
    nonce_len: int,
    stop_event: threading.Event,
) -> None:
    while not stop_event.is_set():
        readable, _, _ = select.select([server], [], [], 0.05)
        if not readable:
            continue
        with suppress(OSError):
            conn, _ = server.accept()
            with conn:
                conn.settimeout(3.0)
                data = b""
                while len(data) < nonce_len:
                    chunk = conn.recv(nonce_len - len(data))
                    if not chunk:
                        break
                    data += chunk
                if data:
                    conn.sendall(data)
        return


_TUNNEL_STDERR_TAIL_BYTES = 4096
_TUNNEL_STDERR_READ_BYTES = 64 * 1024
_TUNNEL_STDERR_EXIT_BYTES = 1024 * 1024
_TUNNEL_FAILURES = (
    (
        b"remote port forwarding failed for listen path",
        "Remote port forwarding failed for the Unix listen path",
        "For the SSH account, use AllowTcpForwarding remote and AllowStreamLocalForwarding remote. "
        "Existing yes or all values work. Set PermitListen none and PermitOpen none. "
        "Check DisableForwarding yes or key options restrict or no-port-forwarding.",
    ),
    (
        b"host key verification failed",
        "Host key verification failed",
        "Verify the server host key against the configured known_hosts pin.",
    ),
    (
        b"permission denied (publickey",
        "Public-key authentication was refused",
        "Check the key loaded in the SSH agent and the remote account's authorized keys.",
    ),
    (
        b"connection refused",
        "Connection refused",
        "Check that sshd is listening on the configured SSH address and port.",
    ),
    (
        b"connection timed out",
        "Connection timed out",
        "Check the network route and firewall for the configured SSH address and port.",
    ),
)


def _tunnel_failure(stderr_tail: bytearray, fallback: str) -> tuple[str, str]:
    # OpenSSH can print peer-controlled names, paths or banners.
    # Report only fixed text for the last recognized diagnostic.
    for line in reversed(stderr_tail.lower().splitlines()):
        for marker, reason, advice in _TUNNEL_FAILURES:
            if marker in line:
                return reason, advice
    return "The forwarding connection ended", fallback


def _require_tunnel_running(
    tunnel: subprocess.Popen[bytes], stderr_tail: bytearray, *, remediation: str,
) -> None:
    rc = tunnel.poll()
    # Keep draining while SSH is running so long banners cannot fill the
    # pipe. After exit, drain all pending output within a larger byte budget.
    if tunnel.stderr is not None:
        with suppress(OSError, ValueError):
            fd = tunnel.stderr.fileno()
            os.set_blocking(fd, False)
            remaining = _TUNNEL_STDERR_READ_BYTES if rc is None else _TUNNEL_STDERR_EXIT_BYTES
            while remaining:
                chunk = os.read(fd, min(remaining, _TUNNEL_STDERR_READ_BYTES))
                if not chunk:
                    break
                stderr_tail.extend(chunk)
                del stderr_tail[:-_TUNNEL_STDERR_TAIL_BYTES]
                remaining -= len(chunk)
            if rc is not None and not remaining and os.read(fd, 1):
                # A writer may still hold the pipe. The saved bytes are
                # incomplete, so use the generic exit diagnostic.
                stderr_tail.clear()
    if rc is None:
        return

    reason, advice = _tunnel_failure(stderr_tail, remediation)
    raise PreflightError(
        _ERR_STREAMLOCAL, f"SSH reverse tunnel exited with status {rc}. {reason}.", remediation=advice,
    )


def _run_streamlocal_probe(
    ssh: SshTransport,
    runtime_root: str,
    *,
    is_rpm_ostree: bool,
    timeout_s: float,
) -> None:
    nonce = secrets.token_bytes(16)
    remediation = format_remediation(_ERR_STREAMLOCAL, is_rpm_ostree=is_rpm_ostree)
    remote_sock = f"{runtime_root}/oc-rs/probe-{secrets.token_hex(6)}.sock"
    _require(
        len(remote_sock) <= MAX_REMOTE_SOCK_LEN,
        _ERR_RUNTIME_ROOT,
        "remote probe socket path exceeds 95 bytes",
        remediation=format_remediation(_ERR_RUNTIME_ROOT, is_rpm_ostree=is_rpm_ostree),
    )

    with tempfile.TemporaryDirectory(prefix="oc-pf-", dir=_short_socket_tmp_base()) as tmp_dir:
        os.chmod(tmp_dir, 0o700)
        sub_dir = Path(tmp_dir) / "oc-rs"
        sub_dir.mkdir(mode=0o700)
        local_sock = sub_dir / "p.sock"
        _require(
            len(str(local_sock).encode(_ENC_UTF8)) <= MAX_LOCAL_SOCK_LEN,
            _ERR_RUNTIME_ROOT,
            "local probe socket path exceeds AF_UNIX limit",
            remediation=format_remediation(_ERR_RUNTIME_ROOT, is_rpm_ostree=is_rpm_ostree),
        )
        stop_event = threading.Event()
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        try:
            server.bind(str(local_sock))
            os.chmod(local_sock, 0o600)
            server.listen(1)

            worker = threading.Thread(target=_echo_nonce_once, args=(server, len(nonce), stop_event), daemon=True)
            worker.start()
            try:
                tunnel = ssh.start_reverse_tunnel([(remote_sock, str(local_sock))])
                try:
                    stderr_tail = bytearray()

                    def check_tunnel() -> None:
                        _require_tunnel_running(tunnel, stderr_tail, remediation=remediation)

                    check_tunnel()
                    cfg_json = json.dumps(
                        {
                            "remote_sock": remote_sock,
                            "nonce_hex": nonce.hex(),
                            "wait_s": min(timeout_s, 5.0),
                        },
                        separators=(",", ":"),
                    )
                    probe_stdin = _wrap_single_line(_REMOTE_NONCE_PROBE_SCRIPT.format(cfg_json=cfg_json))
                    res = ssh.run_exec(stdin_bytes=probe_stdin, timeout_s=timeout_s, check_running=check_tunnel)
                    check_tunnel()
                finally:
                    _stop_process(tunnel)
            finally:
                stop_event.set()
                worker.join(timeout=2.0)
        finally:
            server.close()

    ok = False
    if res.returncode == 0:
        with suppress(ValueError):
            parsed = json.loads(res.stdout.decode(_ENC_UTF8))
            ok = isinstance(parsed, dict) and parsed.get("ok") is True and parsed.get("echo_hex") == nonce.hex()
    _require(
        ok,
        _ERR_STREAMLOCAL,
        "SSH reverse Unix socket nonce round-trip probe failed",
        remediation=remediation,
    )


def _extract_preflight_images(
    parsed: Mapping[str, object],
    *,
    build_context_hashes: Mapping[str, str],
    is_ostree: bool,
) -> tuple[dict[str, str], dict[str, str]]:
    if "ledger_entries" in parsed:
        raw_inspected = parsed.get("inspected_ids")
        remote_now = parsed.get("remote_now_epoch")
        if not isinstance(raw_inspected, dict) or any(
            not isinstance(k, str) or not isinstance(v, str) for k, v in raw_inspected.items()
        ):
            raise PreflightError(
                _ERR_LEDGER_CORRUPT,
                "invalid inspected_ids map",
                remediation=format_remediation(_ERR_LEDGER_CORRUPT, is_rpm_ostree=is_ostree),
            )
        if type(remote_now) is not int or remote_now < 0:
            raise PreflightError(
                _ERR_LEDGER_CORRUPT,
                "invalid remote_now_epoch",
                remediation=format_remediation(_ERR_LEDGER_CORRUPT, is_rpm_ostree=is_ostree),
            )
        try:
            return RemoteImageLedger.classify_entries(
                parsed["ledger_entries"],
                build_context_hashes=build_context_hashes,
                inspected_ids=raw_inspected,
                now=remote_now,
            )
        except PreflightError as exc:
            raise PreflightError(
                exc.code,
                exc.message,
                remediation=format_remediation(_ERR_LEDGER_CORRUPT, is_rpm_ostree=is_ostree),
            ) from None

    raw_ids = parsed.get("image_ids")
    if not isinstance(raw_ids, dict):
        raise PreflightError(
            _ERR_LEDGER_CORRUPT,
            "invalid image_ids map",
            remediation=format_remediation(_ERR_LEDGER_CORRUPT, is_rpm_ostree=is_ostree),
        )
    image_ids: dict[str, str] = {}
    for role, img_id in raw_ids.items():
        _require(
            role in ALLOWED_ROLES,
            _ERR_LEDGER_CORRUPT,
            f"unexpected image role: {_sanitize_ascii(role, max_len=32)}",
            remediation=format_remediation(_ERR_LEDGER_CORRUPT, is_rpm_ostree=is_ostree),
        )
        image_ids[role] = _validate_hex64(img_id, f"{role} {_KEY_IMAGE_ID}")
    image_status = {
        role: (IMAGE_STATUS_OK if role in image_ids else IMAGE_STATUS_MISSING)
        for role in sorted(ALLOWED_ROLES)
    }
    return image_ids, image_status


def _validate_preflight_payload(
    parsed: dict[str, object],
    *,
    build_context_hashes: Mapping[str, str],
    min_free_bytes: int,
    is_ostree: bool,
) -> tuple[str, str, int, dict[str, str], dict[str, str]]:
    runtime_root = parsed.get("runtime_root")
    if (
        not isinstance(runtime_root, str)
        or len(runtime_root) > MAX_RUNTIME_ROOT_LEN
        or not _RUNTIME_ROOT_RE.fullmatch(runtime_root)
    ):
        raise PreflightError(
            _ERR_RUNTIME_ROOT,
            "invalid remote runtime_root",
            remediation=format_remediation(_ERR_RUNTIME_ROOT, is_rpm_ostree=is_ostree),
        )

    podman_version = _sanitize_ascii(parsed.get("podman_version"), max_len=64)
    if not podman_version:
        raise PreflightError(
            _ERR_PODMAN_MISSING,
            "missing podman version",
            remediation=format_remediation(_ERR_PODMAN_MISSING, is_rpm_ostree=is_ostree),
        )

    _require(
        parsed.get("selinux_enforcing") is True,
        _ERR_SELINUX,
        "SELinux is not Enforcing",
        remediation=format_remediation(_ERR_SELINUX, is_rpm_ostree=is_ostree),
    )

    disk_free = parsed.get("disk_free_bytes")
    if type(disk_free) is not int or disk_free < min_free_bytes:
        raise PreflightError(
            _ERR_DISK_LOW,
            "insufficient remote disk space",
            remediation=format_remediation(_ERR_DISK_LOW, is_rpm_ostree=is_ostree),
        )

    image_ids, image_status = _extract_preflight_images(
        parsed,
        build_context_hashes=build_context_hashes,
        is_ostree=is_ostree,
    )
    return runtime_root, podman_version, disk_free, image_ids, image_status


def _preflight_script(cfg_json: str) -> str:
    return _REMOTE_PREFLIGHT_SCRIPT.format(
        cfg_json=cfg_json,
        max_rt_len=MAX_RUNTIME_ROOT_LEN,
        max_ledger=MAX_LEDGER_BYTES,
        bundle_home_rule=BUNDLE_HOME_RULE,
        bundle_directory_rules=BUNDLE_DIRECTORY_RULES,
        bundle_path_error=BUNDLE_PATH_ERROR,
    )


def run_remote_preflight(
    ssh: SshTransport,
    bundle: RemoteBundle,
    *,
    min_free_bytes: int = DEFAULT_MIN_FREE_BYTES,
    timeout_s: float = 30.0,
) -> PreflightResult:
    """Validate remote host OS, SELinux Enforcing, rootless Podman, disk, and StreamLocalForwarding."""
    _require(
        _is_canonical_safe_abs(ssh.profile.podman_bin),
        _ERR_PODMAN_MISSING,
        "podman_bin must be a canonical absolute path",
        remediation=format_remediation(_ERR_PODMAN_MISSING),
    )
    _require(
        type(min_free_bytes) is int and min_free_bytes >= 0,
        _ERR_DISK_LOW,
        "min_free_bytes must be a non-negative integer",
        remediation=format_remediation(_ERR_DISK_LOW),
    )
    cfg_json = json.dumps(
        {
            "podman_bin": ssh.profile.podman_bin,
            "min_free_bytes": min_free_bytes,
            "build_context_hashes": dict(bundle.build_context_hashes),
        },
        separators=(",", ":"),
    )
    script = _preflight_script(cfg_json)
    res = ssh.run_exec(stdin_bytes=_wrap_single_line(script), timeout_s=timeout_s)
    if res.returncode == 127 and last_remote_error_line(res.stderr, {REMOTE_PYTHON_MISSING.encode(_ENC_ASCII)}):
        raise PreflightError(
            REMOTE_PYTHON_MISSING, REMOTE_PYTHON_MISSING_REASON, remediation=format_remediation(REMOTE_PYTHON_MISSING),
        )
    try:
        parsed = json.loads(res.stdout.decode(_ENC_UTF8))
    except ValueError:
        raise PreflightError(
            _ERR_PROBE_FAILED,
            f"remote preflight returned non-JSON output (rc={res.returncode})",
            remediation=format_remediation(_ERR_PROBE_FAILED),
        ) from None
    if not isinstance(parsed, dict):
        raise PreflightError(
            _ERR_PROBE_FAILED,
            "remote preflight payload is not an object",
            remediation=format_remediation(_ERR_PROBE_FAILED),
        )
    is_ostree = bool(parsed.get("is_rpm_ostree", False))
    if res.returncode != 0 or parsed.get("ok") is not True:
        code = _sanitize_code(parsed.get("code"))
        path_failure = BUNDLE_PATH_FAILURES.get(code)
        detail = path_failure[0] if path_failure else _sanitize_ascii(parsed.get("detail"))
        detail = detail or "remote prerequisite check failed"
        raise PreflightError(code, detail, remediation=format_remediation(code, is_rpm_ostree=is_ostree))

    runtime_root, podman_version, disk_free, image_ids, image_status = _validate_preflight_payload(
        parsed,
        build_context_hashes=bundle.build_context_hashes,
        min_free_bytes=min_free_bytes,
        is_ostree=is_ostree,
    )
    _run_streamlocal_probe(ssh, runtime_root, is_rpm_ostree=is_ostree, timeout_s=timeout_s)
    return PreflightResult(
        runtime_root=runtime_root,
        podman_version=podman_version,
        selinux_enforcing=True,
        disk_free_bytes=disk_free,
        image_ids=image_ids,
        image_status=image_status,
    )
