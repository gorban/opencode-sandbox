"""Remote rootless Podman image builder, hardened git pin stager, and safe pruner.

Runs inside the verified remote bundle over an open-stdin SSH control channel so
stdin EOF or signals terminate the active build process group cleanly.
"""

from collections.abc import Callable, Mapping, Sequence
import contextlib
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import stat
import subprocess
import sys
import threading
import time
from typing import Any

from .image_ledger import (
    ALLOWED_ROLES,
    IMAGE_STATUS_OK,
    PreflightError,
    RemoteImageLedger,
    validate_hex64,
)
from .templates import (
    OHMYZSH_COMMIT,
    OHMYZSH_URL,
    REMOTE_OHMYZSH_RECEIPT,
    ZSH_VI_MODE_COMMIT,
    ZSH_VI_MODE_URL,
    remote_build_context_hashes,
)

DEFAULT_MIN_FREE_BYTES = 4 * 1024 * 1024 * 1024
DEFAULT_GIT_BIN = "/usr/bin/git"
DEFAULT_PODMAN_BIN = "/usr/bin/podman"
DEFAULT_KILL_GRACE_S = 2.0
DEFAULT_HEARTBEAT_S = 25.0

_STATE_DIR_PARTS = (".local", "share", "oc-sandbox-remote")
_LOCK_NAME = "image-build.lock"
_LEDGER_NAME = "image-ledger.json"
_OMZ_DIR_NAME = "oh-my-zsh-pinned"
_OMZ_RECEIPT_NAME = ".oc-omz-receipt.json"
_MAX_OMZ_RECEIPT_BYTES = 8192
_MAX_IID_BYTES = 128
_MAX_STDERR_BYTES = 8192
_ALLOWED_PAYLOAD_KEYS = frozenset({"podman_bin", "rebuild"})
_BUILD_ROLES_ORDER = ("relay", "agent")
_SHA256_PREFIX = "sha256:"
_MSG_BUILD_ABORTED = "Remote image build was interrupted"

_SWEEP_RE = re.compile(r"\A(?:\.build-[0-9a-f]{12}|\.omz-(?:stage|old)-[0-9a-f]{12})\Z", re.ASCII)
_ANSI_ESC_RE = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_COMMIT40_RE = re.compile(r"\A[0-9a-f]{40}\Z", re.ASCII)
_SAFE_ABS_RE = re.compile(r"\A/[A-Za-z0-9._/-]+\Z", re.ASCII)
_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_REG_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_LOCK_OPEN_FLAGS = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
_WRITE_OPEN_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC

_GIT_HARDENED_ARGS = (
    "-c", "core.hooksPath=/dev/null",
    "-c", "protocol.allow=never",
    "-c", "protocol.https.allow=always",
    "-c", "http.followRedirects=false",
    "-c", "transfer.fsckObjects=true",
    "-c", "fetch.fsckObjects=true",
    "-c", "submodule.recurse=false",
    "-c", "core.symlinks=false",
    "-c", "core.fsmonitor=false",
    "-c", "core.autocrlf=false",
    "-c", "filter.lfs.smudge=",
    "-c", "filter.lfs.clean=",
    "-c", "filter.lfs.process=",
    "-c", "credential.helper=",
)


class ImageBuildError(RuntimeError):
    """Structured remote image build error."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = _sanitize_ascii(message, max_len=400)
        super().__init__(f"{code}: {self.message}")


@dataclass(frozen=True)
class BuildConfig:
    """Validated build parameters for one remote build-images invocation."""

    podman_bin: str = DEFAULT_PODMAN_BIN
    git_bin: str = DEFAULT_GIT_BIN
    rebuild: bool = False
    min_free_bytes: int = DEFAULT_MIN_FREE_BYTES
    kill_grace_s: float = DEFAULT_KILL_GRACE_S
    heartbeat_s: float = DEFAULT_HEARTBEAT_S
    ohmyzsh_url: str = OHMYZSH_URL
    ohmyzsh_commit: str = OHMYZSH_COMMIT
    zsh_vi_mode_url: str = ZSH_VI_MODE_URL
    zsh_vi_mode_commit: str = ZSH_VI_MODE_COMMIT


def _sanitize_ascii(text: str, *, max_len: int = 240) -> str:
    stripped = _ANSI_ESC_RE.sub(" ", text)
    cleaned = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in stripped)
    return " ".join(cleaned.split())[:max_len]


def _format_stderr_tail(err_text: str, *, max_lines: int = 4, max_chars: int = 320) -> str:
    """Return the last non-empty sanitized stderr lines for user-facing failure messages."""
    lines = [cleaned for raw in err_text.splitlines() if (cleaned := _sanitize_ascii(raw, max_len=max_chars))]
    if not lines:
        return ""
    joined = " | ".join(lines[-max_lines:])
    return joined[-max_chars:] if len(joined) > max_chars else joined


def _require(condition: bool, code: str, message: str) -> None:
    if not condition:
        raise ImageBuildError(code, message)


def _validate_executable(path_str: str, *, err_code: str, label: str) -> str:
    _require(
        isinstance(path_str, str)
        and bool(_SAFE_ABS_RE.fullmatch(path_str))
        and ".." not in Path(path_str).parts
        and Path(path_str).as_posix() == path_str,
        err_code,
        f"{label} binary path must be canonical and absolute",
    )
    try:
        fd = os.open(path_str, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        raise ImageBuildError(err_code, f"{label} binary unavailable: {exc}") from None
    try:
        info = os.fstat(fd)
    finally:
        os.close(fd)
    mode = stat.S_IMODE(info.st_mode)
    _require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid in (0, os.geteuid())
        and (mode & 0o022) == 0
        and bool(mode & 0o111),
        err_code,
        f"{label} binary must be a non-writable regular executable",
    )
    return path_str


def _open_verified_dir_fd(target: str | Path, *, parent_fd: int | None = None, strict_0700: bool = True) -> int:
    euid = os.geteuid()
    try:
        fd = os.open(target, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
    except OSError as exc:
        raise ImageBuildError("unsafe_dir", f"directory unavailable: {exc}") from None
    try:
        info = os.fstat(fd)
        mask = 0o077 if strict_0700 else 0o022
        _require(
            stat.S_ISDIR(info.st_mode) and info.st_uid == euid and (stat.S_IMODE(info.st_mode) & mask) == 0,
            "unsafe_dir",
            "directory failed ownership or permission check",
        )
    except BaseException:
        os.close(fd)
        raise
    return fd


def _ensure_state_root(state_root: Path | None, *, home_dir: Path | None = None) -> tuple[Path, int]:
    if state_root is not None:
        resolved = state_root
        try:
            os.mkdir(resolved, 0o700)
        except FileExistsError:
            pass
        except OSError as exc:
            raise ImageBuildError("unsafe_dir", f"cannot create state root: {exc}") from None
        return resolved, _open_verified_dir_fd(resolved, strict_0700=True)
    home = Path.home() if home_dir is None else home_dir
    cur_fd = _open_verified_dir_fd(home, strict_0700=False)
    cur_path = home
    try:
        for seg, strict in ((".local", False), ("share", False), ("oc-sandbox-remote", True)):
            mode = 0o700 if strict else 0o755
            try:
                os.mkdir(seg, mode, dir_fd=cur_fd)
            except FileExistsError:
                pass
            except OSError as exc:
                raise ImageBuildError("unsafe_dir", f"cannot create {seg}: {exc}") from None
            nxt_fd = _open_verified_dir_fd(seg, parent_fd=cur_fd, strict_0700=strict)
            os.close(cur_fd)
            cur_fd = nxt_fd
            cur_path = cur_path / seg
        out_fd = cur_fd
        cur_fd = -1
        return cur_path, out_fd
    finally:
        if cur_fd >= 0:
            os.close(cur_fd)


def _safe_rmtree_fd(parent_fd: int, name: str) -> None:
    try:
        st = os.lstat(name, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        with contextlib.suppress(OSError):
            os.unlink(name, dir_fd=parent_fd)
        return
    dfd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
    try:
        for entry in os.listdir(dfd):
            est = os.lstat(entry, dir_fd=dfd)
            if stat.S_ISDIR(est.st_mode) and not stat.S_ISLNK(est.st_mode):
                _safe_rmtree_fd(dfd, entry)
            else:
                os.unlink(entry, dir_fd=dfd)
    finally:
        os.close(dfd)
    os.rmdir(name, dir_fd=parent_fd)


def _sweep_stale_remnants(root_fd: int) -> list[str]:
    """Remove anchored temporary build/staging directories left by crashed builds."""
    removed: list[str] = []
    for entry in sorted(os.listdir(root_fd)):
        if _SWEEP_RE.fullmatch(entry):
            _safe_rmtree_fd(root_fd, entry)
            removed.append(entry)
    return removed


@contextlib.contextmanager
def _acquire_build_lock(root_fd: int):
    """Acquire non-blocking inode-verified LOCK_EX on image-build.lock without ever unlinking it."""
    euid = os.geteuid()
    try:
        lock_fd = os.open(_LOCK_NAME, _LOCK_OPEN_FLAGS, 0o600, dir_fd=root_fd)
    except OSError as exc:
        raise ImageBuildError("unsafe_lock", f"cannot open {_LOCK_NAME}: {exc}") from None
    locked = False
    try:
        info = os.fstat(lock_fd)
        _require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == euid
            and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) == 0o600,
            "unsafe_lock",
            f"{_LOCK_NAME} failed ownership or mode 0600 check",
        )
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ImageBuildError(
                "image_build_in_progress",
                "Another remote image build is already running",
            ) from None
        locked = True
        disk_info = os.lstat(_LOCK_NAME, dir_fd=root_fd)
        _require(
            (disk_info.st_dev, disk_info.st_ino) == (info.st_dev, info.st_ino),
            "unsafe_lock",
            f"{_LOCK_NAME} inode changed while acquiring lock",
        )
        yield lock_fd
    finally:
        if locked:
            with contextlib.suppress(OSError):
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def _podman_env(home_dir: Path) -> dict[str, str]:
    env = {"PATH": "/usr/bin:/bin", "HOME": str(home_dir), "LC_ALL": "C"}
    run_user = Path(f"/run/user/{os.getuid()}")
    with contextlib.suppress(OSError):
        st = os.lstat(run_user)
        if stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) == 0o700:
            env["XDG_RUNTIME_DIR"] = str(run_user)
    return env


def _git_env(empty_home: Path) -> dict[str, str]:
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": str(empty_home),
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "/bin/true",
        "GIT_SSH_COMMAND": "/bin/false",
        "GIT_ALLOW_PROTOCOL": "https",
    }


def _proc_exited_unreaped(pid: int) -> bool:
    try:
        return os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
    except ChildProcessError:
        return True


def _kill_process_group_and_reap(proc: subprocess.Popen[bytes], *, grace_s: float) -> None:
    """Terminate process group with SIGTERM -> WNOWAIT grace -> SIGKILL before reaping."""
    if proc.poll() is not None:
        return
    pid = proc.pid
    is_pg_leader = False
    if isinstance(pid, int) and pid > 1:
        with contextlib.suppress(OSError):
            is_pg_leader = os.getpgid(pid) == pid
    if not is_pg_leader:
        with contextlib.suppress(OSError):
            proc.terminate()
        try:
            proc.wait(timeout=max(0.05, grace_s))
            return
        except subprocess.TimeoutExpired:
            pass
        with contextlib.suppress(OSError):
            proc.kill()
        with contextlib.suppress(subprocess.TimeoutExpired, OSError):
            proc.wait(timeout=5.0)
        return

    with contextlib.suppress(ProcessLookupError, OSError):
        os.killpg(pid, signal.SIGTERM)
    deadline = time.monotonic() + max(0.05, grace_s)
    while time.monotonic() < deadline and not _proc_exited_unreaped(pid):
        time.sleep(0.02)
    # Keep pid pinned via WNOWAIT until SIGKILL sweeps any surviving process-group grandchildren.
    with contextlib.suppress(ProcessLookupError, OSError):
        os.killpg(pid, signal.SIGKILL)
    with contextlib.suppress(subprocess.TimeoutExpired, OSError):
        proc.wait(timeout=5.0)


class _BuildWatchdog:
    """Monitor control stdin EOF and signals, letting run_process terminate active child groups."""

    def __init__(self, *, in_stream: Any, kill_grace_s: float) -> None:
        self._in_stream = in_stream
        self._kill_grace_s = kill_grace_s
        self._aborted = False
        self._stopped = threading.Event()
        self._thread: threading.Thread | None = None
        self._prev_handlers: dict[int, Any] = {}

    @property
    def aborted(self) -> bool:
        return self._aborted

    def trigger_abort(self) -> None:
        """Lock-free, non-blocking abort latch safe for signal handlers and EOF thread."""
        self._aborted = True

    def _read_stdin_byte(self, fd: int) -> bytes | None:
        if fd < 0:
            try:
                return self._in_stream.read(1)
            except (OSError, ValueError):
                return b""
        try:
            ready, _, _ = select.select([fd], [], [], 0.05)
        except (OSError, ValueError):
            return b""
        if not ready:
            return None
        try:
            return os.read(fd, 1)
        except OSError:
            return b""

    def _stdin_loop(self) -> None:
        try:
            fd = self._in_stream.fileno()
        except (AttributeError, OSError, ValueError):
            fd = -1
        while not self._stopped.is_set():
            chunk = self._read_stdin_byte(fd)
            if chunk is None:
                continue
            if not chunk:
                if not self._stopped.is_set():
                    self.trigger_abort()
                return

    def __enter__(self) -> "_BuildWatchdog":
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                self._prev_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, lambda _s, _f: self.trigger_abort())
        if self._in_stream is not None:
            self._thread = threading.Thread(target=self._stdin_loop, name="oc-build-eof", daemon=True)
            self._thread.start()
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        self._stopped.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None
        for sig, prev in self._prev_handlers.items():
            signal.signal(sig, prev)
        self._prev_handlers.clear()

    def run_process(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str],
        on_heartbeat: Callable[[], None] | None = None,
        heartbeat_s: float = DEFAULT_HEARTBEAT_S,
        capture_stdout: bool = False,
    ) -> tuple[int, bytes, bytes]:
        if self.aborted:
            raise ImageBuildError("build_aborted", _MSG_BUILD_ABORTED)
        proc = subprocess.Popen(
            list(argv),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture_stdout else subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env=dict(env),
            start_new_session=True,
        )
        try:
            return self._wait_with_heartbeats(proc, on_heartbeat=on_heartbeat, heartbeat_s=heartbeat_s)
        finally:
            _kill_process_group_and_reap(proc, grace_s=self._kill_grace_s)
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    with contextlib.suppress(OSError):
                        stream.close()

    @staticmethod
    def _drain_stream(stream: Any, buf: bytearray, cap: int, *, keep_tail: bool = False) -> None:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                return
            if keep_tail:
                buf.extend(chunk)
                if len(buf) > cap:
                    del buf[:-cap]
            elif len(buf) < cap:
                buf.extend(chunk[: cap - len(buf)])

    def _start_readers(self, proc: subprocess.Popen[bytes], out_buf: bytearray, err_buf: bytearray) -> list[threading.Thread]:
        readers: list[threading.Thread] = []
        stream_specs = (
            (proc.stdout, out_buf, 1_048_576, False),
            (proc.stderr, err_buf, _MAX_STDERR_BYTES, True),
        )
        for stream, buf, cap, keep_tail in stream_specs:
            if stream is not None:
                reader = threading.Thread(
                    target=self._drain_stream,
                    args=(stream, buf, cap),
                    kwargs={"keep_tail": keep_tail},
                    daemon=True,
                )
                reader.start()
                readers.append(reader)
        return readers

    def _wait_with_heartbeats(
        self,
        proc: subprocess.Popen[bytes],
        *,
        on_heartbeat: Callable[[], None] | None,
        heartbeat_s: float,
    ) -> tuple[int, bytes, bytes]:
        out_buf = bytearray()
        err_buf = bytearray()
        readers = self._start_readers(proc, out_buf, err_buf)
        last_beat = time.monotonic()
        while True:
            if self.aborted:
                _kill_process_group_and_reap(proc, grace_s=self._kill_grace_s)
                for reader in readers:
                    reader.join(timeout=1.0)
                raise ImageBuildError("build_aborted", _MSG_BUILD_ABORTED)
            if proc.poll() is not None:
                break
            now = time.monotonic()
            if on_heartbeat is not None and now - last_beat >= heartbeat_s:
                on_heartbeat()
                last_beat = now
            time.sleep(0.05)

        for reader in readers:
            reader.join(timeout=2.0)
        if self.aborted:
            raise ImageBuildError("build_aborted", _MSG_BUILD_ABORTED)
        return int(proc.returncode or 0), bytes(out_buf), bytes(err_buf)


def _nearest_existing_dir(path_str: str) -> str:
    cur = path_str
    while cur and not os.path.exists(cur):
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return cur or os.sep


def _check_disk_space(
    podman_bin: str,
    *,
    home_dir: Path,
    min_free_bytes: int,
    watchdog: _BuildWatchdog,
) -> int:
    rc, stdout, stderr = watchdog.run_process(
        [podman_bin, "info", "--format", "json"],
        env=_podman_env(home_dir),
        capture_stdout=True,
    )
    if rc != 0:
        raise ImageBuildError("podman_missing", f"podman info failed: {_sanitize_ascii(stderr.decode('utf-8', 'ignore'))}")
    try:
        info = json.loads(stdout.decode("utf-8"))
    except ValueError as exc:
        raise ImageBuildError("podman_missing", f"podman info returned invalid JSON: {exc}") from None
    graph_root = _nearest_existing_dir(str(info.get("store", {}).get("graphRoot") or home_dir))
    free_vals = []
    for target in (graph_root, str(home_dir)):
        sv = os.statvfs(target)
        free_vals.append(sv.f_bavail * sv.f_frsize)
    free_bytes = min(free_vals)
    _require(free_bytes >= min_free_bytes, "disk_low", f"insufficient disk space ({free_bytes} bytes free)")
    return free_bytes


def _read_verified_file_bytes(dfd: int, name: str, *, rel: str, euid: int) -> bytes:
    rfd = os.open(name, _REG_OPEN_FLAGS, dir_fd=dfd)
    try:
        fst = os.fstat(rfd)
        _require(
            stat.S_ISREG(fst.st_mode) and fst.st_uid == euid and fst.st_nlink == 1,
            "unsafe_omz_cache",
            f"unsafe file: {rel}",
        )
        with os.fdopen(rfd, "rb") as fh:
            rfd = -1
            return fh.read()
    finally:
        if rfd >= 0:
            os.close(rfd)


def _walk_and_hash_tree(root_fd: int, *, skip_root_file: str | None = None) -> str:
    """Walk a private directory tree with O_NOFOLLOW, verifying safety and computing a tree SHA-256."""
    euid = os.geteuid()
    hasher = hashlib.sha256()

    def _visit(dfd: int, prefix: str) -> None:
        for name in sorted(os.listdir(dfd)):
            if not prefix and name == skip_root_file:
                continue
            rel = f"{prefix}/{name}" if prefix else name
            st = os.lstat(name, dir_fd=dfd)
            _require(not stat.S_ISLNK(st.st_mode), "unsafe_omz_cache", f"symlink refused in oh-my-zsh: {rel}")
            _require(st.st_uid == euid, "unsafe_omz_cache", f"owner mismatch in oh-my-zsh: {rel}")
            _require((stat.S_IMODE(st.st_mode) & 0o022) == 0, "unsafe_omz_cache", f"writable entry refused: {rel}")
            if stat.S_ISDIR(st.st_mode):
                child_fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=dfd)
                try:
                    _visit(child_fd, rel)
                finally:
                    os.close(child_fd)
            else:
                _require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "unsafe_omz_cache", f"non-regular entry: {rel}")
                data = _read_verified_file_bytes(dfd, name, rel=rel, euid=euid)
                hasher.update(rel.encode("utf-8") + b"\x00" + str(len(data)).encode("ascii") + b"\x00")
                hasher.update(data)

    _visit(root_fd, "")
    return hasher.hexdigest()


def _verify_omz_cache(root_fd: int, expected_receipt: str) -> bool:
    try:
        omz_fd = _open_verified_dir_fd(_OMZ_DIR_NAME, parent_fd=root_fd, strict_0700=True)
    except ImageBuildError:
        return False
    try:
        rfd = -1
        try:
            rfd = os.open(_OMZ_RECEIPT_NAME, _REG_OPEN_FLAGS, dir_fd=omz_fd)
            rst = os.fstat(rfd)
            if (
                not stat.S_ISREG(rst.st_mode)
                or rst.st_uid != os.geteuid()
                or rst.st_nlink != 1
                or stat.S_IMODE(rst.st_mode) != 0o600
                or rst.st_size > _MAX_OMZ_RECEIPT_BYTES
            ):
                return False
            with os.fdopen(rfd, "rb") as fh:
                rfd = -1
                raw = fh.read(_MAX_OMZ_RECEIPT_BYTES + 1)
            if len(raw) > _MAX_OMZ_RECEIPT_BYTES:
                return False
        except OSError:
            return False
        finally:
            if rfd >= 0:
                os.close(rfd)
        try:
            doc = json.loads(raw.decode("utf-8"))
        except ValueError:
            return False
        if not isinstance(doc, dict) or doc.get("receipt") != expected_receipt:
            return False
        want_hash = doc.get("tree_sha256")
        if not isinstance(want_hash, str) or not _HEX64_RE.fullmatch(want_hash):
            return False
        try:
            actual_hash = _walk_and_hash_tree(omz_fd, skip_root_file=_OMZ_RECEIPT_NAME)
        except ImageBuildError:
            return False
        return actual_hash == want_hash
    finally:
        os.close(omz_fd)


def _clone_pinned_git_repo(
    git_bin: str,
    *,
    url: str,
    commit: str,
    dest: Path,
    empty_home: Path,
    watchdog: _BuildWatchdog,
    on_heartbeat: Callable[[], None],
    heartbeat_s: float,
) -> None:
    _require(url.startswith("https://"), "invalid_git_pin", f"git URL must use https://: {url}")
    _require(bool(_COMMIT40_RE.fullmatch(commit)), "invalid_git_pin", f"invalid pinned commit SHA: {commit}")
    env = _git_env(empty_home)

    def _run_git(args: Sequence[str], *, capture_stdout: bool = False) -> bytes:
        rc, out, err = watchdog.run_process(
            [git_bin, *_GIT_HARDENED_ARGS, *args],
            env=env,
            on_heartbeat=on_heartbeat,
            heartbeat_s=heartbeat_s,
            capture_stdout=capture_stdout,
        )
        if rc != 0:
            raise ImageBuildError(
                "git_fetch_failed",
                f"git {' '.join(args[:2])} failed: {_sanitize_ascii(err.decode('utf-8', 'ignore'))}",
            )
        return out

    _run_git(["init", "-q", "--template=", str(dest)])
    _run_git(["-C", str(dest), "fetch", "-q", "--no-tags", "--depth", "1", url, commit])
    fetch_head = _run_git(["-C", str(dest), "rev-parse", "--verify", "FETCH_HEAD"], capture_stdout=True).decode("ascii", "ignore").strip()
    _require(fetch_head == commit, "git_pin_mismatch", f"FETCH_HEAD {fetch_head} != pinned {commit}")
    _run_git(["-C", str(dest), "checkout", "-q", "--detach", "FETCH_HEAD"])
    head_sha = _run_git(["-C", str(dest), "rev-parse", "--verify", "HEAD"], capture_stdout=True).decode("ascii", "ignore").strip()
    _require(head_sha == commit, "git_pin_mismatch", f"HEAD {head_sha} != pinned {commit}")


def _strip_git_and_harden_perms(root_fd: int) -> None:
    def _walk(dfd: int) -> None:
        for name in os.listdir(dfd):
            st = os.lstat(name, dir_fd=dfd)
            if name == ".git":
                _safe_rmtree_fd(dfd, name)
                continue
            _require(not stat.S_ISLNK(st.st_mode), "unsafe_omz_cache", f"symlink refused in fetched repo: {name}")
            if stat.S_ISDIR(st.st_mode):
                cfd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=dfd)
                try:
                    os.fchmod(cfd, 0o700)
                    _walk(cfd)
                finally:
                    os.close(cfd)
            else:
                _require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "unsafe_omz_cache", f"non-regular file: {name}")
                rfd = os.open(name, _REG_OPEN_FLAGS, dir_fd=dfd)
                try:
                    is_exec = bool(stat.S_IMODE(os.fstat(rfd).st_mode) & 0o100)
                    os.fchmod(rfd, 0o700 if is_exec else 0o600)
                finally:
                    os.close(rfd)

    _walk(root_fd)
    os.fchmod(root_fd, 0o700)


def _swap_omz_directory(root_fd: int, stage_name: str) -> None:
    old_name = f".omz-old-{secrets.token_hex(6)}"
    had_existing = False
    try:
        os.lstat(_OMZ_DIR_NAME, dir_fd=root_fd)
        had_existing = True
    except FileNotFoundError:
        had_existing = False
    if had_existing:
        os.rename(_OMZ_DIR_NAME, old_name, src_dir_fd=root_fd, dst_dir_fd=root_fd)
    try:
        os.rename(stage_name, _OMZ_DIR_NAME, src_dir_fd=root_fd, dst_dir_fd=root_fd)
    except OSError:
        if had_existing:
            with contextlib.suppress(OSError):
                os.rename(old_name, _OMZ_DIR_NAME, src_dir_fd=root_fd, dst_dir_fd=root_fd)
        raise
    os.fsync(root_fd)
    if had_existing:
        _safe_rmtree_fd(root_fd, old_name)


def _ensure_oh_my_zsh_pinned(
    state_root: Path,
    root_fd: int,
    *,
    expected_receipt: str,
    cfg: BuildConfig,
    watchdog: _BuildWatchdog,
    emit: Callable[[dict[str, object]], None],
) -> None:
    if not cfg.rebuild and _verify_omz_cache(root_fd, expected_receipt):
        return
    git_bin = _validate_executable(cfg.git_bin, err_code="git_missing", label="git")
    emit({"event": "progress", "role": "agent", "stage": "fetch-oh-my-zsh", "status": "fetching pinned oh-my-zsh"})
    stage_name = f".omz-stage-{secrets.token_hex(6)}"
    home_name = f".build-{secrets.token_hex(6)}"
    os.mkdir(stage_name, 0o700, dir_fd=root_fd)
    os.mkdir(home_name, 0o700, dir_fd=root_fd)
    stage_path = state_root / stage_name
    empty_home = state_root / home_name
    hb = lambda: emit({"event": "heartbeat", "role": "agent", "stage": "fetch-oh-my-zsh"})
    swapped = False
    try:
        _clone_pinned_git_repo(
            git_bin,
            url=cfg.ohmyzsh_url,
            commit=cfg.ohmyzsh_commit,
            dest=stage_path,
            empty_home=empty_home,
            watchdog=watchdog,
            on_heartbeat=hb,
            heartbeat_s=cfg.heartbeat_s,
        )
        plugins_dir = stage_path / "custom" / "plugins"
        plugins_dir.mkdir(parents=True, exist_ok=True)
        _clone_pinned_git_repo(
            git_bin,
            url=cfg.zsh_vi_mode_url,
            commit=cfg.zsh_vi_mode_commit,
            dest=plugins_dir / "zsh-vi-mode",
            empty_home=empty_home,
            watchdog=watchdog,
            on_heartbeat=hb,
            heartbeat_s=cfg.heartbeat_s,
        )
        sfd = _open_verified_dir_fd(stage_name, parent_fd=root_fd, strict_0700=True)
        try:
            _strip_git_and_harden_perms(sfd)
            tree_sha256 = _walk_and_hash_tree(sfd)
            receipt_bytes = (
                json.dumps({"receipt": expected_receipt, "tree_sha256": tree_sha256}, sort_keys=True) + "\n"
            ).encode("utf-8")
            rfd = os.open(_OMZ_RECEIPT_NAME, _WRITE_OPEN_FLAGS, 0o600, dir_fd=sfd)
            with os.fdopen(rfd, "wb") as fh:
                fh.write(receipt_bytes)
                fh.flush()
                os.fsync(fh.fileno())
            os.fsync(sfd)
        finally:
            os.close(sfd)
        _swap_omz_directory(root_fd, stage_name)
        swapped = True
    finally:
        _safe_rmtree_fd(root_fd, home_name)
        if not swapped:
            _safe_rmtree_fd(root_fd, stage_name)


def _copy_regular_entry(sfd: int, dfd: int, name: str) -> None:
    rfd = os.open(name, _REG_OPEN_FLAGS, dir_fd=sfd)
    try:
        st = os.fstat(rfd)
        _require(
            stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1,
            "unsafe_omz_cache",
            f"unsafe file during copy: {name}",
        )
        is_exec = bool(stat.S_IMODE(st.st_mode) & 0o100)
        with os.fdopen(rfd, "rb") as rf:
            rfd = -1
            data = rf.read()
    finally:
        if rfd >= 0:
            os.close(rfd)
    wfd = os.open(name, _WRITE_OPEN_FLAGS, 0o700 if is_exec else 0o600, dir_fd=dfd)
    with os.fdopen(wfd, "wb") as wf:
        wf.write(data)


def _copy_verified_tree(src_fd: int, dst_fd: int, *, skip_root_file: str | None = None) -> None:
    def _copy(sfd: int, dfd: int, is_root: bool) -> None:
        for name in sorted(os.listdir(sfd)):
            if is_root and name == skip_root_file:
                continue
            st = os.lstat(name, dir_fd=sfd)
            _require(not stat.S_ISLNK(st.st_mode), "unsafe_omz_cache", f"symlink refused during copy: {name}")
            if stat.S_ISDIR(st.st_mode):
                os.mkdir(name, 0o700, dir_fd=dfd)
                cs = os.open(name, _DIR_OPEN_FLAGS, dir_fd=sfd)
                cd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=dfd)
                try:
                    _copy(cs, cd, False)
                finally:
                    os.close(cs)
                    os.close(cd)
            else:
                _require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "unsafe_omz_cache", f"non-regular file: {name}")
                _copy_regular_entry(sfd, dfd, name)

    _copy(src_fd, dst_fd, True)


def _extract_build_context(bundle_files: Mapping[str, bytes]) -> dict[str, bytes]:
    ctx: dict[str, bytes] = {}
    for rel, data in bundle_files.items():
        if rel.startswith("build/"):
            leaf = rel[len("build/"):]
            _require(bool(leaf) and "/" not in leaf and leaf not in (".", ".."), "invalid_bundle", f"bad build file: {rel}")
            ctx[leaf] = data
    _require("Containerfile.agent" in ctx and "Containerfile.relay" in ctx, "invalid_bundle", "bundle missing Containerfiles")
    return ctx


def _stage_build_context(
    root_fd: int,
    build_name: str,
    *,
    role: str,
    build_ctx: Mapping[str, bytes],
) -> None:
    os.mkdir(build_name, 0o700, dir_fd=root_fd)
    bfd = _open_verified_dir_fd(build_name, parent_fd=root_fd, strict_0700=True)
    try:
        names = ["Containerfile.relay"] if role == "relay" else sorted(build_ctx)
        for name in names:
            data = build_ctx[name]
            wfd = os.open(name, _WRITE_OPEN_FLAGS, 0o600, dir_fd=bfd)
            with os.fdopen(wfd, "wb") as fh:
                fh.write(data)
        if role == "agent":
            os.mkdir(_OMZ_DIR_NAME, 0o700, dir_fd=bfd)
            dst_omz = _open_verified_dir_fd(_OMZ_DIR_NAME, parent_fd=bfd, strict_0700=True)
            src_omz = _open_verified_dir_fd(_OMZ_DIR_NAME, parent_fd=root_fd, strict_0700=True)
            try:
                _copy_verified_tree(src_omz, dst_omz, skip_root_file=_OMZ_RECEIPT_NAME)
            finally:
                os.close(src_omz)
                os.close(dst_omz)
    finally:
        os.close(bfd)


def _inspect_image_id(podman_bin: str, image_id: str, *, home_dir: Path, watchdog: _BuildWatchdog) -> str:
    rc, stdout, _ = watchdog.run_process(
        [podman_bin, "image", "inspect", "--format", "{{.Id}}", image_id],
        env=_podman_env(home_dir),
        capture_stdout=True,
    )
    if rc != 0:
        return ""
    return stdout.decode("ascii", "ignore").strip().removeprefix(_SHA256_PREFIX)


def _parse_iid_file(root_fd: int, build_name: str, role: str) -> str:
    bfd = _open_verified_dir_fd(build_name, parent_fd=root_fd, strict_0700=True)
    try:
        try:
            fd = os.open(f"{role}.iid", _REG_OPEN_FLAGS, dir_fd=bfd)
        except OSError as exc:
            raise ImageBuildError("image_build_failed", f"missing iidfile for {role}: {exc}") from None
        try:
            st = os.fstat(fd)
            _require(
                stat.S_ISREG(st.st_mode)
                and st.st_uid == os.geteuid()
                and st.st_nlink == 1
                and st.st_size <= _MAX_IID_BYTES,
                "image_build_failed",
                f"unsafe or oversized iidfile for {role}",
            )
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                raw_bytes = fh.read(_MAX_IID_BYTES + 1)
        finally:
            if fd >= 0:
                os.close(fd)
    finally:
        os.close(bfd)
    _require(len(raw_bytes) <= _MAX_IID_BYTES, "image_build_failed", f"oversized iidfile for {role}")
    raw = raw_bytes.decode("ascii", "ignore").strip().removeprefix(_SHA256_PREFIX)
    try:
        return validate_hex64(raw, f"{role} image_id")
    except PreflightError as exc:
        raise ImageBuildError("image_build_failed", exc.message) from None


def _prune_one_old_image(
    podman_bin: str,
    *,
    role: str,
    old_id: str,
    env: Mapping[str, str],
    watchdog: _BuildWatchdog,
) -> str | None:
    rc, out, _ = watchdog.run_process(
        [podman_bin, "image", "inspect", "--format", "json", old_id],
        env=env,
        capture_stdout=True,
    )
    if rc != 0:
        return f"Left previous {role} image {old_id[:12]} in place (inspect unavailable)."
    try:
        docs = json.loads(out.decode("utf-8"))
        doc = docs[0] if isinstance(docs, list) and len(docs) == 1 and isinstance(docs[0], dict) else None
    except ValueError:
        doc = None
    if doc is None:
        return f"Left previous {role} image {old_id[:12]} in place (ambiguous inspect output)."
    inspected_id = str(doc.get("Id", "")).removeprefix(_SHA256_PREFIX)
    labels = doc.get("Labels") if isinstance(doc.get("Labels"), dict) else {}
    owns_image = (
        inspected_id == old_id
        and labels.get("oc.sandbox") == "1"
        and labels.get("oc.remote") == "1"
        and labels.get("oc.role") == role
        and not (doc.get("RepoTags") or [])
    )
    if not owns_image:
        return f"Left previous {role} image {old_id[:12]} in place (labels or tags did not match)."
    rmi_rc, _, rmi_err = watchdog.run_process([podman_bin, "rmi", old_id], env=env)
    if rmi_rc != 0:
        reason = _sanitize_ascii(rmi_err.decode("utf-8", "ignore")) or f"exit {rmi_rc}"
        return f"Left previous {role} image {old_id[:12]} in place ({reason})."
    return None


def _prune_old_role_images(
    podman_bin: str,
    *,
    role: str,
    old_ids: Sequence[str],
    home_dir: Path,
    watchdog: _BuildWatchdog,
    emit: Callable[[dict[str, object]], None],
) -> list[str]:
    notes: list[str] = []
    env = _podman_env(home_dir)
    for old_id in old_ids:
        note = _prune_one_old_image(podman_bin, role=role, old_id=old_id, env=env, watchdog=watchdog)
        if note is not None:
            notes.append(note)
            emit({"event": "note", "role": role, "message": note})
    return notes


def _build_one_role(
    *,
    role: str,
    ctx_hash: str,
    state_root: Path,
    root_fd: int,
    home_dir: Path,
    build_ctx: Mapping[str, bytes],
    cfg: BuildConfig,
    ledger: RemoteImageLedger,
    watchdog: _BuildWatchdog,
    emit: Callable[[dict[str, object]], None],
    now_fn: Callable[[], float],
) -> tuple[str, list[str]]:
    _check_disk_space(cfg.podman_bin, home_dir=home_dir, min_free_bytes=cfg.min_free_bytes, watchdog=watchdog)
    if role == "agent":
        expected_receipt = build_ctx.get("oh-my-zsh-pinned.receipt", REMOTE_OHMYZSH_RECEIPT.encode("utf-8")).decode("utf-8")
        _ensure_oh_my_zsh_pinned(
            state_root,
            root_fd,
            expected_receipt=expected_receipt,
            cfg=cfg,
            watchdog=watchdog,
            emit=emit,
        )
    build_name = f".build-{secrets.token_hex(6)}"
    build_dir = state_root / build_name
    emit({"event": "progress", "role": role, "stage": "podman-build", "status": f"building {role} image"})
    try:
        _stage_build_context(root_fd, build_name, role=role, build_ctx=build_ctx)
        iid_file = build_dir / f"{role}.iid"
        argv = [
            cfg.podman_bin, "build", "--pull=missing",
            *(["--no-cache"] if cfg.rebuild else []),
            "--format", "oci",
            "--label", "oc.sandbox=1",
            "--label", "oc.remote=1",
            "--label", f"oc.role={role}",
            "--label", f"oc.build_context_hash={ctx_hash}",
            *(["--build-arg", f"OHMYZSH_DIR={_OMZ_DIR_NAME}"] if role == "agent" else []),
            "--iidfile", str(iid_file),
            "-f", str(build_dir / f"Containerfile.{role}"),
            str(build_dir),
        ]
        rc, _, stderr = watchdog.run_process(
            argv,
            env=_podman_env(home_dir),
            on_heartbeat=lambda: emit({"event": "heartbeat", "role": role, "stage": "podman-build"}),
            heartbeat_s=cfg.heartbeat_s,
        )
        if rc != 0:
            err_text = stderr.decode("utf-8", "ignore")
            tail = _format_stderr_tail(err_text) or f"exit {rc}"
            if "no space left on device" in err_text.lower() or "enospc" in err_text.lower():
                raise ImageBuildError("disk_low", f"disk full while building {role}: {tail}")
            raise ImageBuildError("image_build_failed", f"podman build failed for {role}: {tail}")
        img_id = _parse_iid_file(root_fd, build_name, role)
        inspected = _inspect_image_id(cfg.podman_bin, img_id, home_dir=home_dir, watchdog=watchdog)
        _require(inspected == img_id, "image_build_failed", f"built {role} image did not verify via podman inspect")
    finally:
        _safe_rmtree_fd(root_fd, build_name)

    try:
        pruned_ids = ledger.record_and_prune_role(role, ctx_hash, img_id, now=now_fn())
    except PreflightError as exc:
        raise ImageBuildError(exc.code, exc.message) from None
    notes = _prune_old_role_images(
        cfg.podman_bin,
        role=role,
        old_ids=pruned_ids,
        home_dir=home_dir,
        watchdog=watchdog,
        emit=emit,
    )
    emit({"event": "progress", "role": role, "stage": "done", "status": f"built {role} ({img_id[:12]})"})
    return img_id, notes


def _write_json_line(out_stream: Any, payload: Mapping[str, object]) -> None:
    line = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    out_stream.write(line)
    out_stream.flush()


def _config_from_payload(payload: Mapping[str, object], *, podman_bin: str | None) -> BuildConfig:
    extra = sorted(k for k in payload if k not in _ALLOWED_PAYLOAD_KEYS)
    _require(not extra, "invalid_payload", f"unexpected build-images payload keys: {', '.join(extra)}")
    raw_podman = payload.get("podman_bin") if podman_bin is None else podman_bin
    resolved_podman = DEFAULT_PODMAN_BIN if raw_podman is None else str(raw_podman)
    raw_rebuild = payload.get("rebuild", False)
    _require(type(raw_rebuild) is bool, "invalid_payload", "rebuild must be a boolean")
    return BuildConfig(
        podman_bin=_validate_executable(resolved_podman, err_code="podman_missing", label="podman"),
        git_bin=DEFAULT_GIT_BIN,
        rebuild=raw_rebuild,
        min_free_bytes=DEFAULT_MIN_FREE_BYTES,
    )


def _inspect_existing_roles(
    existing_entries: Mapping[str, Mapping[str, object]],
    *,
    ctx_hashes: Mapping[str, str],
    podman_bin: str,
    home_dir: Path,
    watchdog: _BuildWatchdog,
) -> dict[str, str]:
    inspected: dict[str, str] = {}
    for role in _BUILD_ROLES_ORDER:
        ent = existing_entries.get(f"{role}:{ctx_hashes[role]}")
        if ent is not None:
            img_id = str(ent["image_id"])
            if img_id not in inspected:
                inspected[img_id] = _inspect_image_id(podman_bin, img_id, home_dir=home_dir, watchdog=watchdog)
    return inspected


def _execute_locked_build(
    *,
    resolved_root: Path,
    root_fd: int,
    home: Path,
    build_ctx: Mapping[str, bytes],
    ctx_hashes: Mapping[str, str],
    cfg: BuildConfig,
    watchdog: _BuildWatchdog,
    emit: Callable[[dict[str, object]], None],
    now_fn: Callable[[], float],
) -> None:
    _sweep_stale_remnants(root_fd)
    ledger = RemoteImageLedger(resolved_root / _LEDGER_NAME)
    try:
        existing_entries = ledger.load()
    except PreflightError as exc:
        raise ImageBuildError(exc.code, exc.message) from None

    inspected = _inspect_existing_roles(
        existing_entries,
        ctx_hashes=ctx_hashes,
        podman_bin=cfg.podman_bin,
        home_dir=home,
        watchdog=watchdog,
    )
    current_ids, current_status = RemoteImageLedger.classify_entries(
        existing_entries,
        build_context_hashes=ctx_hashes,
        inspected_ids=inspected,
        now=int(now_fn()),
    )
    result_ids = dict(current_ids)
    built_roles: list[str] = []
    notes: list[str] = []
    for role in _BUILD_ROLES_ORDER:
        if not cfg.rebuild and current_status.get(role) == IMAGE_STATUS_OK and role in result_ids:
            continue
        img_id, role_notes = _build_one_role(
            role=role,
            ctx_hash=ctx_hashes[role],
            state_root=resolved_root,
            root_fd=root_fd,
            home_dir=home,
            build_ctx=build_ctx,
            cfg=cfg,
            ledger=ledger,
            watchdog=watchdog,
            emit=emit,
            now_fn=now_fn,
        )
        result_ids[role] = img_id
        built_roles.append(role)
        notes.extend(role_notes)
    emit({"event": "result", "ok": True, "image_ids": result_ids, "built_roles": built_roles, "notes": notes})


def run_build_images(
    payload: Mapping[str, object],
    *,
    bundle_files: Mapping[str, bytes],
    in_stream: Any = None,
    out_stream: Any = None,
    state_root: Path | None = None,
    home_dir: Path | None = None,
    podman_bin: str | None = None,
    config_override: BuildConfig | None = None,
    now_fn: Callable[[], float] = time.time,
) -> int:
    """Build missing/stale remote agent and relay images and record them in 0600 image-ledger.json."""
    out = sys.stdout.buffer if out_stream is None else out_stream
    in_src = sys.stdin.buffer if in_stream is None else in_stream
    home = Path.home() if home_dir is None else home_dir

    def _emit(msg: Mapping[str, object]) -> None:
        _write_json_line(out, msg)

    try:
        cfg = _config_from_payload(payload, podman_bin=podman_bin) if config_override is None else config_override
        if config_override is not None:
            _validate_executable(cfg.podman_bin, err_code="podman_missing", label="podman")
        build_ctx = _extract_build_context(bundle_files)
        ctx_hashes = remote_build_context_hashes(build_ctx)
        resolved_root, root_fd = _ensure_state_root(state_root, home_dir=home)
        try:
            with _acquire_build_lock(root_fd), _BuildWatchdog(in_stream=in_src, kill_grace_s=cfg.kill_grace_s) as watchdog:
                _execute_locked_build(
                    resolved_root=resolved_root,
                    root_fd=root_fd,
                    home=home,
                    build_ctx=build_ctx,
                    ctx_hashes=ctx_hashes,
                    cfg=cfg,
                    watchdog=watchdog,
                    emit=_emit,
                    now_fn=now_fn,
                )
                return 0
        finally:
            os.close(root_fd)
    except ImageBuildError as exc:
        _emit({"event": "error", "ok": False, "code": exc.code, "message": exc.message})
        return 1
