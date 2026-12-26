"""Remote host preflight checks, StreamLocalForwarding nonce probe, and 0600 image ledger."""

import base64
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass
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

from .bundle import RemoteBundle
from .ssh import terminate_process_group

DEFAULT_MIN_FREE_BYTES = 4 * 1024 * 1024 * 1024
MAX_RUNTIME_ROOT_LEN = 45
MAX_REMOTE_SOCK_LEN = 95
MAX_LOCAL_SOCK_LEN = 107
MAX_LEDGER_BYTES = 65_536
MAX_IMAGE_AGE_SECONDS = 7 * 86_400
ALLOWED_ROLES = frozenset({"agent", "relay"})
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_SAFE_ABS_RE = re.compile(r"\A/[A-Za-z0-9._/-]+\Z", re.ASCII)
_RUNTIME_ROOT_RE = re.compile(r"\A(?:/run/user/\d+|/tmp/oc-rs-\d+)\Z", re.ASCII)
_CODE_RE = re.compile(r"\A[a-z0-9_]{1,64}\Z", re.ASCII)
_ANSI_RE = re.compile(r"\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~])")
_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_REG_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_WRITE_OPEN_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC

_ERR_INVALID_DIGEST = "invalid_digest"
_ERR_INVALID_ROLE = "invalid_role"
_ERR_LEDGER_CORRUPT = "ledger_corrupt"
_ERR_PODMAN_MISSING = "podman_missing"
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


class PreflightError(RuntimeError):
    """Fail-closed remote preflight or trusted image-ledger error."""

    def __init__(self, code: str, message: str, *, remediation: str = "") -> None:
        self.code = code
        self.message = message
        self.remediation = remediation
        full = f"{code}: {message}" if not remediation else f"{code}: {message} ({remediation})"
        super().__init__(full)


@dataclass(frozen=True)
class PreflightResult:
    """Verified remote host capabilities and current trusted image IDs."""

    runtime_root: str
    podman_version: str
    selinux_enforcing: bool
    disk_free_bytes: int
    image_ids: dict[str, str]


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
    ) -> _RunResultLike: ...

    def start_reverse_tunnel(
        self,
        socket_forwards: Sequence[tuple[str, str]],
    ) -> subprocess.Popen[bytes]: ...


def _require(condition: bool, code: str, message: str, *, remediation: str = "") -> None:
    if not condition:
        raise PreflightError(code, message, remediation=remediation)


def _validate_hex64(value: object, label: str) -> str:
    if not isinstance(value, str) or not _HEX64_RE.fullmatch(value):
        raise PreflightError(_ERR_INVALID_DIGEST, f"invalid {label}")
    return value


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


def _open_private_dir(path: Path) -> int:
    fd = -1
    try:
        fd = os.open(path, _DIR_OPEN_FLAGS)
        info = os.fstat(fd)
        _require(stat.S_ISDIR(info.st_mode), _ERR_LEDGER_CORRUPT, f"expected directory: {path}")
        _require(info.st_uid == os.geteuid(), _ERR_LEDGER_CORRUPT, f"directory owner mismatch: {path}")
        _require((stat.S_IMODE(info.st_mode) & 0o077) == 0, _ERR_LEDGER_CORRUPT, f"non-private dir: {path}")
        out = fd
        fd = -1
        return out
    except OSError as exc:
        raise PreflightError(_ERR_LEDGER_CORRUPT, f"unsafe ledger dir {path}: {exc}") from None
    finally:
        if fd >= 0:
            os.close(fd)


class RemoteImageLedger:
    """Owner-only 0600 ledger mapping (role, build_context_hash) -> verified 64-hex image_id."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def _validate_entries(self, raw: object) -> dict[str, dict[str, object]]:
        if not isinstance(raw, dict):
            raise PreflightError(_ERR_LEDGER_CORRUPT, "image ledger root must be a JSON object")
        cleaned: dict[str, dict[str, object]] = {}
        for key, entry in raw.items():
            _require(isinstance(key, str) and ":" in key, _ERR_LEDGER_CORRUPT, "malformed ledger key")
            role, ctx_hash = key.split(":", 1)
            _require(role in ALLOWED_ROLES, _ERR_LEDGER_CORRUPT, f"invalid ledger role: {role}")
            _validate_hex64(ctx_hash, _KEY_CTX_HASH)
            if not isinstance(entry, dict):
                raise PreflightError(_ERR_LEDGER_CORRUPT, f"malformed ledger entry: {key}")
            img_id = _validate_hex64(entry.get(_KEY_IMAGE_ID), _KEY_IMAGE_ID)
            built = entry.get(_KEY_BUILT_AT)
            _require(type(built) is int and built >= 0, _ERR_LEDGER_CORRUPT, f"invalid built_at_epoch: {key}")
            cleaned[key] = {_KEY_IMAGE_ID: img_id, _KEY_BUILT_AT: built}
        return cleaned

    def load(self) -> dict[str, dict[str, object]]:
        parent_fd = _open_private_dir(self.path.parent)
        fd = -1
        try:
            try:
                fd = os.open(self.path.name, _REG_OPEN_FLAGS, dir_fd=parent_fd)
            except FileNotFoundError:
                return {}
            info = os.fstat(fd)
            _require(stat.S_ISREG(info.st_mode), _ERR_LEDGER_CORRUPT, "ledger is not a regular file")
            _require(info.st_uid == os.geteuid(), _ERR_LEDGER_CORRUPT, "ledger owner mismatch")
            _require(info.st_nlink == 1, _ERR_LEDGER_CORRUPT, "hardlinked ledger refused")
            _require(stat.S_IMODE(info.st_mode) == 0o600, _ERR_LEDGER_CORRUPT, "ledger must be mode 0600")
            _require(info.st_size <= MAX_LEDGER_BYTES, _ERR_LEDGER_CORRUPT, _MSG_LEDGER_CAP)
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                data = handle.read(MAX_LEDGER_BYTES + 1)
            _require(len(data) <= MAX_LEDGER_BYTES, _ERR_LEDGER_CORRUPT, _MSG_LEDGER_CAP)
        except OSError as exc:
            raise PreflightError(_ERR_LEDGER_CORRUPT, f"cannot read ledger: {exc}") from None
        finally:
            if fd >= 0:
                os.close(fd)
            os.close(parent_fd)
        try:
            parsed = json.loads(data.decode(_ENC_UTF8))
        except ValueError as exc:
            raise PreflightError(_ERR_LEDGER_CORRUPT, f"invalid ledger JSON: {exc}") from None
        return self._validate_entries(parsed)

    def lookup(
        self,
        role: str,
        build_context_hash: str,
        *,
        inspect_image: Callable[[str], str | None],
        now: float | None = None,
    ) -> str | None:
        _require(role in ALLOWED_ROLES, _ERR_INVALID_ROLE, f"unsupported image role: {role}")
        _validate_hex64(build_context_hash, _KEY_CTX_HASH)
        entries = self.load()
        entry = entries.get(f"{role}:{build_context_hash}")
        if entry is None:
            return None
        current = int(time.time()) if now is None else int(now)
        built = int(entry[_KEY_BUILT_AT])  # type: ignore[arg-type]
        age = current - built
        if age < 0 or age > MAX_IMAGE_AGE_SECONDS:
            return None
        image_id = str(entry[_KEY_IMAGE_ID])
        inspected = inspect_image(image_id)
        if inspected != image_id:
            return None
        return image_id

    def record(
        self,
        role: str,
        build_context_hash: str,
        image_id: str,
        *,
        now: float | None = None,
    ) -> None:
        _require(role in ALLOWED_ROLES, _ERR_INVALID_ROLE, f"unsupported image role: {role}")
        _validate_hex64(build_context_hash, _KEY_CTX_HASH)
        _validate_hex64(image_id, _KEY_IMAGE_ID)
        entries = self.load()
        entries[f"{role}:{build_context_hash}"] = {
            _KEY_IMAGE_ID: image_id,
            _KEY_BUILT_AT: int(time.time()) if now is None else int(now),
        }
        encoded = (json.dumps(entries, indent=2, sort_keys=True) + "\n").encode(_ENC_UTF8)
        _require(len(encoded) <= MAX_LEDGER_BYTES, _ERR_LEDGER_CORRUPT, _MSG_LEDGER_CAP)

        parent_fd = _open_private_dir(self.path.parent)
        tmp_name = f".ledger-{secrets.token_hex(6)}.tmp"
        try:
            fd = os.open(tmp_name, _WRITE_OPEN_FLAGS, 0o600, dir_fd=parent_fd)
            with os.fdopen(fd, "wb") as handle:
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            os.fsync(parent_fd)
        except OSError as exc:
            with suppress(OSError):
                os.unlink(tmp_name, dir_fd=parent_fd)
            raise PreflightError(_ERR_LEDGER_CORRUPT, f"cannot write ledger: {exc}") from None
        finally:
            os.close(parent_fd)


def format_remediation(code: str, *, is_rpm_ostree: bool = False) -> str:
    """Return actionable OS-aware remediation for a remote preflight failure code."""
    pkg_cmd = "rpm-ostree install" if is_rpm_ostree else "sudo dnf install -y"
    table = {
        "unsupported_os": "Use a direct Linux host running rootless Podman with SELinux Enforcing.",
        "python_version": f"Install Python 3.11+ on the remote host ({pkg_cmd} python3).",
        "pidfd_missing": "Upgrade the remote kernel and Python runtime so os.pidfd_open is available.",
        "libselinux_missing": f"Install libselinux on the remote host ({pkg_cmd} libselinux).",
        _ERR_PODMAN_MISSING: f"Install rootless Podman on the remote host ({pkg_cmd} podman).",
        "podman_not_rootless": "Configure rootless Podman (subuid/subgid and podman system migrate).",
        "podman_selinux_disabled": "Enable SELinux in Podman containers.conf and keep SELinux Enforcing.",
        _ERR_SELINUX: "Set SELinux to Enforcing (/etc/selinux/config and sudo setenforce 1).",
        "setsockcreatecon_failed": "Verify stock SELinux container-selinux policy allows container_t sockets.",
        _ERR_RUNTIME_ROOT: 'Enable user lingering (loginctl enable-linger "$USER") so /run/user/$UID exists.',
        _ERR_DISK_LOW: "Free at least 4 GiB on the remote Podman image store and workspace filesystem.",
        _ERR_STREAMLOCAL: "Set 'AllowStreamLocalForwarding yes' in /etc/ssh/sshd_config and reload sshd.",
        _ERR_LEDGER_CORRUPT: "Inspect or remove ~/.local/share/oc-sandbox-remote/image-ledger.json on the remote host.",
    }
    return table.get(code, "Verify remote SSH, rootless Podman, and SELinux Enforcing prerequisites.")


_REMOTE_PREFLIGHT_SCRIPT = """\
import ctypes, json, os, pathlib, re, socket, stat, subprocess, sys, time
cfg = json.loads({cfg_json!r})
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

image_ids = {{}}
def read_ledger_bytes():
    cur = os.open(home_dir, DFLAGS)
    try:
        for seg, mask in ((".local", 0o022), ("share", 0o022), ("oc-sandbox-remote", 0o077)):
            try:
                nxt = os.open(seg, DFLAGS, dir_fd=cur)
            except FileNotFoundError:
                return None
            except OSError as exc:
                fail("ledger_corrupt", str(exc))
            os.close(cur)
            cur = nxt
            st_d = os.fstat(cur)
            if not stat.S_ISDIR(st_d.st_mode) or st_d.st_uid != ruid or (stat.S_IMODE(st_d.st_mode) & mask) != 0:
                fail("ledger_corrupt", "unsafe ledger directory custody")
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
    now = int(time.time())
    for role, ctx_hash in cfg["build_context_hashes"].items():
        ent = entries.get(f"{{role}}:{{ctx_hash}}")
        if ent is None:
            continue
        if 0 <= now - ent["built_at_epoch"] <= {max_age}:
            try:
                got = subprocess.check_output([podman_bin, "image", "inspect", "--format", "{{{{.Id}}}}", ent["image_id"]], env=sub_env, stderr=subprocess.DEVNULL, timeout=10).decode("ascii").strip()
            except (OSError, subprocess.SubprocessError, ValueError):
                got = ""
            if got == ent["image_id"]:
                image_ids[role] = got

version = str(info.get("version", {{}}).get("Version", "unknown"))
sys.stdout.write(json.dumps({{
    "ok": True,
    "runtime_root": runtime_root,
    "podman_version": version,
    "selinux_enforcing": True,
    "disk_free_bytes": free_bytes,
    "image_ids": image_ids,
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


def _run_streamlocal_probe(
    ssh: SshTransport,
    runtime_root: str,
    *,
    is_rpm_ostree: bool,
    timeout_s: float,
) -> None:
    nonce = secrets.token_bytes(16)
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
                    cfg_json = json.dumps(
                        {
                            "remote_sock": remote_sock,
                            "nonce_hex": nonce.hex(),
                            "wait_s": min(timeout_s, 5.0),
                        },
                        separators=(",", ":"),
                    )
                    probe_stdin = _wrap_single_line(_REMOTE_NONCE_PROBE_SCRIPT.format(cfg_json=cfg_json))
                    res = ssh.run_exec(stdin_bytes=probe_stdin, timeout_s=timeout_s)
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
        "AllowStreamLocalForwarding nonce round-trip probe failed",
        remediation=format_remediation(_ERR_STREAMLOCAL, is_rpm_ostree=is_rpm_ostree),
    )


def _validate_preflight_payload(
    parsed: dict[str, object],
    *,
    min_free_bytes: int,
    is_ostree: bool,
) -> tuple[str, str, int, dict[str, str]]:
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
    return runtime_root, podman_version, disk_free, image_ids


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
    script = _REMOTE_PREFLIGHT_SCRIPT.format(
        cfg_json=cfg_json,
        max_rt_len=MAX_RUNTIME_ROOT_LEN,
        max_age=MAX_IMAGE_AGE_SECONDS,
        max_ledger=MAX_LEDGER_BYTES,
    )
    res = ssh.run_exec(stdin_bytes=_wrap_single_line(script), timeout_s=timeout_s)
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
        detail = _sanitize_ascii(parsed.get("detail")) or "remote prerequisite check failed"
        raise PreflightError(code, detail, remediation=format_remediation(code, is_rpm_ostree=is_ostree))

    runtime_root, podman_version, disk_free, image_ids = _validate_preflight_payload(
        parsed,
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
    )
