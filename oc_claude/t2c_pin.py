"""Exact whole-tree binary pinning, SDK/version pair verification, and TOCTOU closure (I2)."""

from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
import re
import resource
import select
import stat
import subprocess
import sys
import time

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from oc_claude.t2c_launch import PINNED_SDK_VERSION, T2cRefusal, _strict_parse_settings_json
from oc_claude.t2c_namespace import (
    HOST_BWRAP_PATH,
    _BIN_MOUNT,
    _bwrap_readonly_root_mounts,
    _verify_early_bwrap_binary,
    _verify_early_python_binary,
    build_t2c_holder_seccomp_bpf,
    create_sealed_seccomp_memfd,
    reserve_t2c_unit,
    stop_t2c_unit,
    systemd_user_bus_env,
    verify_trusted_bwrap_binary,
)
from oc_claude.t2c_protocol import MAX_JSON_DEPTH


_HEX64_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_VERSION_RE = re.compile(r"\d+\.\d+\.\d+[a-zA-Z0-9._-]{0,32}\Z", re.ASCII)
_MAX_TREE_FILES = 4096
_MAX_FILE_BYTES = 1024 * 1024 * 1024
_MAX_TREE_BYTES = 1024 * 1024 * 1024
_READ_CHUNK = 1024 * 1024
_MSG_PIN = "binary_pin"
_DIR_HOST = "host"
_OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_OPEN_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_EXEC_PROBE_FLAG = "--exec-probe"
_PROBE_STDIN_FD = 0
_MAX_PROBE_REQUEST = 32 * 1024
_PROBE_REQUEST_TIMEOUT_S = 5.0


@dataclass(frozen=True, slots=True)
class ClaudeBinaryPin:
    """Host-trusted exact pin for one compatible (SDK version, claude binary tree) pair."""

    sdk_version: str
    claude_version: str
    tree_sha256: str
    entrypoint_relpath: str
    feature_flag_state: Mapping[str, object] | None = None

    def __post_init__(self) -> None:
        if (
            type(self.sdk_version) is not str or _VERSION_RE.fullmatch(self.sdk_version) is None
            or type(self.claude_version) is not str or _VERSION_RE.fullmatch(self.claude_version) is None
            or type(self.tree_sha256) is not str or _HEX64_RE.fullmatch(self.tree_sha256) is None
            or type(self.entrypoint_relpath) is not str or not _is_safe_relpath(self.entrypoint_relpath)
        ):
            raise T2cRefusal("invalid_binary_pin_spec", direction=_DIR_HOST, message_type=_MSG_PIN, refusal_class="upstream")


def _is_safe_relpath(relpath: str) -> bool:
    if not relpath or relpath.startswith("/") or relpath.endswith("/") or "\x00" in relpath:
        return False
    return not any(seg in ("", ".", "..") for seg in relpath.split("/"))


def _check_safe_name(name: str) -> None:
    if "\n" in name or "\r" in name or "\x00" in name:
        raise T2cRefusal("unsafe_pin_filename", direction=_DIR_HOST, message_type=_MSG_PIN, refusal_class="upstream")
    try:
        name.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        raise T2cRefusal("unsafe_pin_filename", direction=_DIR_HOST, message_type=_MSG_PIN, refusal_class="upstream") from None


def _check_safe_ownership_and_mode(info: os.stat_result, *, expected_uid: int) -> None:
    if info.st_uid != expected_uid:
        raise T2cRefusal("untrusted_pin_owner", direction=_DIR_HOST, message_type=_MSG_PIN, refusal_class="upstream")
    if stat.S_IMODE(info.st_mode) & 0o6022:
        raise T2cRefusal("writable_pin_entry", direction=_DIR_HOST, message_type=_MSG_PIN, refusal_class="upstream")


def _hash_regular_file(
    dir_fd: int, name: str, *, expected_uid: int, tree_bytes: list[int],
) -> tuple[str, int]:
    try:
        fd = os.open(name, _OPEN_FILE, dir_fd=dir_fd)
    except OSError:
        raise T2cRefusal("unreadable_pin_entry", direction=_DIR_HOST, message_type=_MSG_PIN, refusal_class="upstream") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise T2cRefusal("non_regular_pin_file", direction=_DIR_HOST, message_type=_MSG_PIN, refusal_class="upstream")
        _check_safe_ownership_and_mode(info, expected_uid=expected_uid)
        if info.st_size > _MAX_FILE_BYTES:
            raise T2cRefusal(
                "pin_file_too_large", direction=_DIR_HOST, message_type=_MSG_PIN,
                field=f"{info.st_size}>{_MAX_FILE_BYTES}", refusal_class="upstream",
            )
        if tree_bytes[0] + info.st_size > _MAX_TREE_BYTES:
            raise T2cRefusal(
                "pin_tree_bytes_too_large", direction=_DIR_HOST, message_type=_MSG_PIN,
                field=f"{tree_bytes[0] + info.st_size}>{_MAX_TREE_BYTES}", refusal_class="upstream",
            )
        digest = sha256()
        total_read = 0
        while True:
            chunk = os.read(fd, _READ_CHUNK)
            if not chunk:
                break
            total_read += len(chunk)
            if total_read > _MAX_FILE_BYTES:
                raise T2cRefusal(
                    "pin_file_too_large", direction=_DIR_HOST, message_type=_MSG_PIN,
                    field=f"{total_read}>{_MAX_FILE_BYTES}", refusal_class="upstream",
                )
            if tree_bytes[0] + total_read > _MAX_TREE_BYTES:
                raise T2cRefusal(
                    "pin_tree_bytes_too_large", direction=_DIR_HOST, message_type=_MSG_PIN,
                    field=f"{tree_bytes[0] + total_read}>{_MAX_TREE_BYTES}", refusal_class="upstream",
                )
            digest.update(chunk)
        tree_bytes[0] += total_read
        exec_bit = 1 if (stat.S_IMODE(info.st_mode) & 0o100) else 0
        return digest.hexdigest(), exec_bit
    finally:
        os.close(fd)


def _check_lexical_symlink_depth(rel_parent: str, target: str) -> None:
    depth = len([seg for seg in rel_parent.split("/") if seg]) if rel_parent else 0
    for seg in target.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            depth -= 1
            if depth < 0:
                raise T2cRefusal("escaping_pin_symlink", direction=_DIR_HOST, message_type=_MSG_PIN, refusal_class="upstream")
        else:
            depth += 1


def _validate_symlink_target(dir_fd: int, name: str, *, root: Path, rel_parent: str) -> str:
    target = os.readlink(name, dir_fd=dir_fd)
    _check_safe_name(target)
    if target.startswith("/"):
        raise T2cRefusal("absolute_pin_symlink", direction=_DIR_HOST, message_type=_MSG_PIN, refusal_class="upstream")
    _check_lexical_symlink_depth(rel_parent, target)
    resolved = (root / rel_parent / target).resolve()
    if resolved != root and not resolved.is_relative_to(root):
        raise T2cRefusal("escaping_pin_symlink", direction=_DIR_HOST, message_type=_MSG_PIN, refusal_class="upstream")
    return target


def _walk_subdir(
    dir_fd: int, name: str, rel: str, *, root: Path, expected_uid: int, records: list[str],
    tree_bytes: list[int],
) -> None:
    try:
        sub_fd = os.open(name, _OPEN_DIR, dir_fd=dir_fd)
    except OSError:
        raise T2cRefusal("unreadable_pin_entry", direction=_DIR_HOST, message_type=_MSG_PIN, refusal_class="upstream") from None
    try:
        _check_safe_ownership_and_mode(os.fstat(sub_fd), expected_uid=expected_uid)
        records.append(f"D\0{rel}")
        _walk_dir_entries(sub_fd, rel, root=root, expected_uid=expected_uid, records=records, tree_bytes=tree_bytes)
    finally:
        os.close(sub_fd)


def _walk_dir_entries(
    dir_fd: int, rel_prefix: str, *, root: Path, expected_uid: int, records: list[str],
    tree_bytes: list[int],
) -> None:
    names = sorted(os.listdir(dir_fd))
    for name in names:
        _check_safe_name(name)
        if len(records) >= _MAX_TREE_FILES:
            raise T2cRefusal("pin_tree_too_large", direction=_DIR_HOST, message_type=_MSG_PIN, refusal_class="upstream")
        rel = f"{rel_prefix}/{name}" if rel_prefix else name
        info = os.lstat(name, dir_fd=dir_fd)
        mode = info.st_mode
        if stat.S_ISDIR(mode):
            _walk_subdir(dir_fd, name, rel, root=root, expected_uid=expected_uid, records=records, tree_bytes=tree_bytes)
        elif stat.S_ISREG(mode):
            file_hash, exec_bit = _hash_regular_file(dir_fd, name, expected_uid=expected_uid, tree_bytes=tree_bytes)
            records.append(f"F\0{rel}\0{exec_bit}\0{file_hash}")
        elif stat.S_ISLNK(mode):
            target = _validate_symlink_target(dir_fd, name, root=root, rel_parent=rel_prefix)
            records.append(f"L\0{rel}\0{target}")
        else:
            raise T2cRefusal("special_pin_entry", direction=_DIR_HOST, message_type=_MSG_PIN, refusal_class="upstream")


def compute_tree_digest(root: Path, *, expected_uid: int | None = None) -> str:
    """Compute canonical SHA-256 over an entire pinned installation directory tree."""
    uid = os.getuid() if expected_uid is None else expected_uid
    if not isinstance(root, Path) or not root.is_absolute():
        raise T2cRefusal("invalid_pin_root", direction=_DIR_HOST, message_type=_MSG_PIN, refusal_class="upstream")
    try:
        resolved_root = root.resolve(strict=True)
        root_fd = os.open(resolved_root, _OPEN_DIR)
    except OSError:
        raise T2cRefusal("unreadable_pin_root", direction=_DIR_HOST, message_type=_MSG_PIN, refusal_class="upstream") from None
    records: list[str] = []
    tree_bytes = [0]
    try:
        _check_safe_ownership_and_mode(os.fstat(root_fd), expected_uid=uid)
        _walk_dir_entries(root_fd, "", root=resolved_root, expected_uid=uid, records=records, tree_bytes=tree_bytes)
    finally:
        os.close(root_fd)
    hasher = sha256()
    hasher.update(b"oc-claude-pin-tree:v1\n")
    for line in records:
        hasher.update(line.encode("utf-8") + b"\n")
    return hasher.hexdigest()


_MAX_FEATURE_FLAG_BYTES = 64 * 1024
_MAX_VERSION_PROBE_STDOUT = 256
_RUN_HOST_ROOT = Path("/", "run", "host")
_PROBE_SCRUBBED_ENV: dict[str, str] = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}


def _feature_flags_equal(observed: Mapping[str, object], expected: Mapping[str, object]) -> bool:
    if set(observed) != set(expected):
        return False
    return all(type(observed[k]) is type(expected[k]) and observed[k] == expected[k] for k in expected)


def _check_json_depth(obj: object) -> None:
    stack: list[tuple[object, int]] = [(obj, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise T2cRefusal(
                "feature_flag_state_unreadable",
                direction=_DIR_HOST, message_type=_MSG_PIN, field="feature_flag_state", refusal_class="upstream",
            )
        children = node.values() if type(node) is dict else node
        for child in children:
            if type(child) in (dict, list):
                stack.append((child, depth + 1))


def _unreadable_flags_refusal() -> T2cRefusal:
    return T2cRefusal(
        "feature_flag_state_unreadable",
        direction=_DIR_HOST, message_type=_MSG_PIN, field="feature_flag_state", refusal_class="upstream",
    )


def _extract_scalar_section(section, prefix: str, out: dict[str, object]) -> None:
    if section is None:
        return
    if type(section) is not dict:
        raise _unreadable_flags_refusal()
    for key, val in section.items():
        if type(val) not in (str, bool, int):
            raise _unreadable_flags_refusal()
        out[f"{prefix}.{key}"] = val


def _extract_flags_from_settings(src: str, obj: Mapping[str, object], out: dict[str, object]) -> None:
    _extract_scalar_section(obj.get("env"), f"{src}.env", out)
    _extract_scalar_section(obj.get("featureFlags"), f"{src}.featureFlags", out)


def _read_allowlisted_flag_file(dir_fd: int, filename: str, *, uid: int) -> dict[str, object] | None:
    try:
        fd = os.open(filename, _OPEN_FILE, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError:
        raise T2cRefusal(
            "feature_flag_state_unreadable",
            direction=_DIR_HOST, message_type=_MSG_PIN, field="feature_flag_state", refusal_class="upstream",
        ) from None
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != uid
            or (stat.S_IMODE(st.st_mode) & 0o022)
            or st.st_size > _MAX_FEATURE_FLAG_BYTES
        ):
            raise T2cRefusal(
                "feature_flag_state_unreadable",
                direction=_DIR_HOST, message_type=_MSG_PIN, field="feature_flag_state", refusal_class="upstream",
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(_READ_CHUNK, _MAX_FEATURE_FLAG_BYTES - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_FEATURE_FLAG_BYTES:
                raise T2cRefusal(
                    "feature_flag_state_unreadable",
                    direction=_DIR_HOST, message_type=_MSG_PIN, field="feature_flag_state", refusal_class="upstream",
                )
            chunks.append(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    try:
        parsed = _strict_parse_settings_json(raw.decode("utf-8", errors="strict"))
    except (ValueError, RecursionError):
        raise _unreadable_flags_refusal() from None
    if type(parsed) is not dict:
        raise T2cRefusal(
            "feature_flag_state_unreadable",
            direction=_DIR_HOST, message_type=_MSG_PIN, field="feature_flag_state", refusal_class="upstream",
        )
    _check_json_depth(parsed)
    return parsed


def _open_trusted_flag_dir(directory: Path, *, uid: int) -> int:
    try:
        dfd = os.open(directory, _OPEN_DIR)
    except OSError:
        raise T2cRefusal(
            "feature_flag_state_unreadable",
            direction=_DIR_HOST, message_type=_MSG_PIN, field="feature_flag_state", refusal_class="upstream",
        ) from None
    try:
        st = os.fstat(dfd)
        if st.st_uid != uid or (stat.S_IMODE(st.st_mode) & 0o022):
            raise T2cRefusal(
                "feature_flag_state_unreadable",
                direction=_DIR_HOST, message_type=_MSG_PIN, field="feature_flag_state", refusal_class="upstream",
            )
        return dfd
    except BaseException:
        os.close(dfd)
        raise


def read_observed_feature_flags(
    config_dir: Path,
    *,
    managed_settings_dir: Path | None = None,
    expected_uid: int | None = None,
) -> dict[str, object]:
    """Read feature flags ONLY from closed non-credential settings allowlist (never opens .credentials.json)."""
    uid = os.getuid() if expected_uid is None else expected_uid
    out: dict[str, object] = {}
    cfg_fd = _open_trusted_flag_dir(config_dir, uid=uid)
    try:
        for src, fname in (("settings", "settings.json"), ("settings.local", "settings.local.json")):
            parsed = _read_allowlisted_flag_file(cfg_fd, fname, uid=uid)
            if parsed is not None:
                _extract_flags_from_settings(src, parsed, out)
    finally:
        os.close(cfg_fd)
    if managed_settings_dir is not None:
        managed_fd = _open_trusted_flag_dir(managed_settings_dir, uid=uid)
        try:
            parsed_m = _read_allowlisted_flag_file(managed_fd, "managed-settings.json", uid=uid)
            if parsed_m is not None:
                _extract_flags_from_settings("managed-settings", parsed_m, out)
        finally:
            os.close(managed_fd)
    return out


def _parse_claude_version_output(raw: bytes) -> str:
    if not raw or len(raw) > _MAX_VERSION_PROBE_STDOUT:
        raise T2cRefusal("claude_version_probe_failed", direction=_DIR_HOST, message_type=_MSG_PIN, field="claude_version", refusal_class="upstream")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise T2cRefusal("claude_version_probe_failed", direction=_DIR_HOST, message_type=_MSG_PIN, field="claude_version", refusal_class="upstream") from None
    if text.endswith("\r\n"):
        line = text[:-2]
    elif text.endswith("\n"):
        line = text[:-1]
    else:
        line = text
    if (
        not line
        or line != line.strip()
        or any(ord(ch) < 32 or 127 <= ord(ch) < 160 for ch in line)
    ):
        raise T2cRefusal("claude_version_probe_failed", direction=_DIR_HOST, message_type=_MSG_PIN, field="claude_version", refusal_class="upstream")
    parts = line.split(" ")
    if _VERSION_RE.fullmatch(parts[0]) is None:
        raise T2cRefusal("claude_version_probe_failed", direction=_DIR_HOST, message_type=_MSG_PIN, field="claude_version", refusal_class="upstream")
    if len(parts) > 1 and parts[1:] != ["(Claude", "Code)"]:
        raise T2cRefusal("claude_version_probe_failed", direction=_DIR_HOST, message_type=_MSG_PIN, field="claude_version", refusal_class="upstream")
    return parts[0]


def _is_container_env(run_host_root: Path) -> bool:
    try:
        fd = os.open(run_host_root, _OPEN_DIR)
    except OSError:
        return False
    os.close(fd)
    return True


def _read_bounded_pipe(fd: int, *, max_bytes: int, deadline: float) -> bytes:
    buf = bytearray()
    while len(buf) <= max_bytes:
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            raise subprocess.TimeoutExpired(cmd="claude-version-probe", timeout=0.0)
        ready, _, _ = select.select([fd], [], [], remaining)
        if not ready:
            raise subprocess.TimeoutExpired(cmd="claude-version-probe", timeout=0.0)
        chunk = os.read(fd, (max_bytes + 1) - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _harden_probe_child() -> None:
    """Disable core dumps and enforce 0077 umask before execing bwrap; fail closed on rlimit error."""
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (OSError, ValueError):
        raise T2cRefusal(
            "claude_version_probe_failed",
            direction=_DIR_HOST, message_type=_MSG_PIN, field="claude_version", refusal_class="upstream",
        ) from None
    os.umask(0o077)


def _encode_probe_request(bpf_bytes: bytes, bwrap_argv: Sequence[str]) -> bytes:
    return json.dumps({"argv": list(bwrap_argv), "seccomp": bpf_bytes.hex()}, sort_keys=True, separators=(",", ":")).encode("ascii")


def _decode_probe_request(raw: bytes) -> tuple[bytes, list[str]]:
    """Return (seccomp program, bwrap argv); accept only the exact form that _encode_probe_request() writes."""
    try:
        if len(raw) > _MAX_PROBE_REQUEST:
            raise ValueError("probe request is too long")
        request = json.loads(raw)
        bpf_bytes, argv = bytes.fromhex(request["seccomp"]), request["argv"]
        if not isinstance(argv, list) or not all(isinstance(arg, str) for arg in argv):
            raise ValueError("probe argv is not a list of strings")
        if argv[0] != HOST_BWRAP_PATH or _encode_probe_request(bpf_bytes, argv) != raw:
            raise ValueError("probe request is not canonical")
    except (ValueError, TypeError, LookupError, RecursionError):
        raise T2cRefusal("claude_version_probe_failed", direction=_DIR_HOST, message_type=_MSG_PIN, field="claude_version", refusal_class="upstream") from None
    return bpf_bytes, argv


def _filled_probe_pipe(request: bytes) -> int:
    """Return the read end of a pipe that already holds the whole request; never wait for a reader."""
    read_fd, write_fd = os.pipe()
    try:
        os.set_blocking(write_fd, False)
        if len(request) > _MAX_PROBE_REQUEST or os.write(write_fd, request) != len(request):
            raise OSError("probe request does not fit into a pipe")
    except OSError:
        os.close(read_fd)
        raise
    finally:
        os.close(write_fd)
    return read_fd


def _run_bounded_probe_cmd(
    cmd: Sequence[str],
    *,
    env: Mapping[str, str],
    timeout_s: float,
    pass_fds: tuple[int, ...] = (),
    harden_child: bool = False,
    stdin: int = subprocess.DEVNULL,
) -> subprocess.CompletedProcess[bytes]:
    """Run version probe reading at most _MAX_VERSION_PROBE_STDOUT + 1 bytes (never unbounded RAM)."""
    proc = subprocess.Popen(
        list(cmd),
        stdin=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=dict(env),
        pass_fds=pass_fds,
        close_fds=True,
        preexec_fn=_harden_probe_child if harden_child else None,
        umask=0o077 if harden_child else -1,
    )
    assert proc.stdout is not None
    deadline = time.monotonic() + max(0.05, timeout_s)
    try:
        raw = _read_bounded_pipe(proc.stdout.fileno(), max_bytes=_MAX_VERSION_PROBE_STDOUT, deadline=deadline)
        if len(raw) > _MAX_VERSION_PROBE_STDOUT:
            proc.kill()
            proc.wait(timeout=2.0)
            return subprocess.CompletedProcess(list(cmd), 1, raw, b"")
        rc = proc.wait(timeout=max(0.05, deadline - time.monotonic()))
        return subprocess.CompletedProcess(list(cmd), rc, raw, b"")
    except BaseException:
        with suppress(OSError):
            proc.kill()
        with suppress(OSError, subprocess.SubprocessError):
            proc.wait(timeout=2.0)
        raise
    finally:
        with suppress(OSError):
            proc.stdout.close()


def _exec_version_probe_on_host(
    argv: Sequence[str],
    *,
    execve_fn: Callable[[str, Sequence[str], Mapping[str, str]], None] | None = None,
) -> None:
    """Real-host entrypoint: read the request from stdin, verify /usr/bin/bwrap (UID 0 only), disable core dumps, seal seccomp memfd, execve."""
    if list(argv) != [_EXEC_PROBE_FLAG]:
        raise T2cRefusal("claude_version_probe_failed", direction=_DIR_HOST, message_type=_MSG_PIN, field="claude_version", refusal_class="upstream")
    raw = _read_bounded_pipe(_PROBE_STDIN_FD, max_bytes=_MAX_PROBE_REQUEST, deadline=time.monotonic() + _PROBE_REQUEST_TIMEOUT_S)
    bpf_bytes, bwrap_argv = _decode_probe_request(raw)
    verify_trusted_bwrap_binary(HOST_BWRAP_PATH, allow_nobody_uid=False)
    null_fd = os.open(os.devnull, os.O_RDONLY | os.O_CLOEXEC)
    os.dup2(null_fd, _PROBE_STDIN_FD)
    os.close(null_fd)
    _harden_probe_child()
    seccomp_fd = create_sealed_seccomp_memfd(bpf_bytes)
    os.set_inheritable(seccomp_fd, True)
    try:
        (execve_fn or os.execve)(HOST_BWRAP_PATH, [HOST_BWRAP_PATH, "--seccomp", str(seccomp_fd), *bwrap_argv[1:]], _PROBE_SCRUBBED_ENV)
    except BaseException:
        os.close(seccomp_fd)
        raise


def _run_container_version_probe(
    *,
    bwrap_base: Sequence[str],
    bpf_bytes: bytes,
    run_host_root: Path,
    bus_env_fn: Callable[[], dict[str, str]],
    run_cmd: Callable[..., subprocess.CompletedProcess[bytes]] | None,
    stop_unit_fn: Callable[[str], None],
    timeout_s: float,
) -> subprocess.CompletedProcess[bytes]:
    _verify_early_bwrap_binary(run_host_root)
    _verify_early_python_binary(run_host_root)
    unit = reserve_t2c_unit()
    cmd = [
        "/usr/bin/systemd-run", "--user", f"--unit={unit}", "--quiet", "--wait", "--pipe", "--collect",
        "--property=KillMode=control-group",
        "--property=RuntimeMaxSec=10s",
        "--property=TimeoutStopSec=3s",
        "--property=NoNewPrivileges=yes",
        "--property=LimitCORE=0",
        "--property=UMask=0077",
        "--expand-environment=no",
        "--",
        "/usr/bin/python3", "-IB", str(Path(__file__).resolve()), _EXEC_PROBE_FLAG,
    ]
    try:
        request_fd = _filled_probe_pipe(_encode_probe_request(bpf_bytes, bwrap_base))
        try:
            if run_cmd is None:
                res = _run_bounded_probe_cmd(cmd, env=bus_env_fn(), timeout_s=timeout_s, stdin=request_fd)
            else:
                res = run_cmd(cmd, env=bus_env_fn(), stdin=request_fd, capture_output=True, timeout=timeout_s, check=False)
        finally:
            os.close(request_fd)
    except (OSError, subprocess.SubprocessError):
        with suppress(T2cRefusal, OSError, subprocess.SubprocessError):
            stop_unit_fn(unit)
        raise T2cRefusal("claude_version_probe_failed", direction=_DIR_HOST, message_type=_MSG_PIN, field="claude_version", refusal_class="upstream") from None
    if res.returncode != 0:
        with suppress(T2cRefusal, OSError, subprocess.SubprocessError):
            stop_unit_fn(unit)
    return res


def _run_direct_host_version_probe(
    *,
    bwrap_base: Sequence[str],
    bpf_bytes: bytes,
    run_cmd: Callable[..., subprocess.CompletedProcess[bytes]] | None,
    timeout_s: float,
) -> subprocess.CompletedProcess[bytes]:
    verify_trusted_bwrap_binary(HOST_BWRAP_PATH, allow_nobody_uid=False)
    seccomp_fd = create_sealed_seccomp_memfd(bpf_bytes)
    try:
        cmd = [bwrap_base[0], "--seccomp", str(seccomp_fd), *bwrap_base[1:]]
        if run_cmd is None:
            return _run_bounded_probe_cmd(
                cmd, env=_PROBE_SCRUBBED_ENV, timeout_s=timeout_s, pass_fds=(seccomp_fd,), harden_child=True,
            )
        return run_cmd(
            cmd, env=_PROBE_SCRUBBED_ENV, stdin=subprocess.DEVNULL, capture_output=True,
            timeout=timeout_s, check=False, pass_fds=(seccomp_fd,),
        )
    except (OSError, subprocess.SubprocessError):
        raise T2cRefusal("claude_version_probe_failed", direction=_DIR_HOST, message_type=_MSG_PIN, field="claude_version", refusal_class="upstream") from None
    finally:
        os.close(seccomp_fd)


def probe_pinned_claude_version(
    install_root: Path,
    pin: ClaudeBinaryPin,
    *,
    run_cmd: Callable[..., subprocess.CompletedProcess[bytes]] | None = None,
    expected_uid: int | None = None,
    run_host_root: Path = _RUN_HOST_ROOT,
    bus_env_fn: Callable[[], dict[str, str]] = systemd_user_bus_env,
    stop_unit_fn: Callable[[str], None] = stop_t2c_unit,
    timeout_s: float = 5.0,
) -> tuple[str, str]:
    """Verify whole-tree digest first, then run confined network-free --version probe; return (version, digest)."""
    actual_digest = compute_tree_digest(install_root, expected_uid=expected_uid)
    if not hmac.compare_digest(actual_digest, pin.tree_sha256):
        raise T2cRefusal("binary_tree_digest_mismatch", direction=_DIR_HOST, message_type=_MSG_PIN, field="tree_sha256", refusal_class="upstream")
    resolved_root = install_root.resolve(strict=True)
    entry = resolved_root / pin.entrypoint_relpath
    try:
        info = entry.lstat()
    except OSError:
        raise T2cRefusal("missing_pinned_entrypoint", direction=_DIR_HOST, message_type=_MSG_PIN, field="entrypoint", refusal_class="upstream") from None
    if not stat.S_ISREG(info.st_mode) or not (stat.S_IMODE(info.st_mode) & 0o100) or not entry.resolve(strict=True).is_relative_to(resolved_root):
        raise T2cRefusal("non_executable_pinned_entrypoint", direction=_DIR_HOST, message_type=_MSG_PIN, field="entrypoint", refusal_class="upstream")

    in_container = _is_container_env(run_host_root)
    sys_root = run_host_root if in_container else Path("/")
    bwrap_base = (
        HOST_BWRAP_PATH,
        "--unshare-all", "--unshare-user", "--disable-userns",
        "--cap-drop", "ALL", "--new-session", "--die-with-parent",
        "--clearenv",
        *_bwrap_readonly_root_mounts(sys_root=sys_root, include_ld_cache=True),
        "--proc", "/proc", "--dev", "/dev",
        "--ro-bind", str(resolved_root), _BIN_MOUNT,
        "--tmpfs", str(Path("/", "tmp")),
        "--",
        f"{_BIN_MOUNT}/{pin.entrypoint_relpath}", "--version",
    )
    bpf_bytes = build_t2c_holder_seccomp_bpf()
    if in_container:
        res = _run_container_version_probe(
            bwrap_base=bwrap_base,
            bpf_bytes=bpf_bytes,
            run_host_root=run_host_root,
            bus_env_fn=bus_env_fn,
            run_cmd=run_cmd,
            stop_unit_fn=stop_unit_fn,
            timeout_s=timeout_s,
        )
    else:
        res = _run_direct_host_version_probe(
            bwrap_base=bwrap_base,
            bpf_bytes=bpf_bytes,
            run_cmd=run_cmd,
            timeout_s=timeout_s,
        )
    if res.returncode != 0:
        raise T2cRefusal("claude_version_probe_failed", direction=_DIR_HOST, message_type=_MSG_PIN, field="claude_version", refusal_class="upstream")
    return _parse_claude_version_output(res.stdout), actual_digest


def verify_pinned_installation(
    root: Path,
    pin: ClaudeBinaryPin,
    *,
    observed_sdk_version: str = PINNED_SDK_VERSION,
    observed_claude_version: str | None = None,
    observed_feature_flags: Mapping[str, object] | None = None,
    expected_uid: int | None = None,
    precomputed_tree_digest: str | None = None,
) -> Path:
    """Verify exact (SDK, claude version, whole-tree digest, executable entrypoint, feature flags) before spawn."""
    if observed_sdk_version != pin.sdk_version:
        raise T2cRefusal("sdk_pin_mismatch", direction=_DIR_HOST, message_type=_MSG_PIN, field="sdk_version", refusal_class="upstream")
    if observed_claude_version is not None and observed_claude_version != pin.claude_version:
        raise T2cRefusal("claude_version_pin_mismatch", direction=_DIR_HOST, message_type=_MSG_PIN, field="claude_version", refusal_class="upstream")
    if precomputed_tree_digest is not None:
        if type(precomputed_tree_digest) is not str or _HEX64_RE.fullmatch(precomputed_tree_digest) is None:
            raise T2cRefusal("binary_tree_digest_mismatch", direction=_DIR_HOST, message_type=_MSG_PIN, field="tree_sha256", refusal_class="upstream")
        actual_digest = precomputed_tree_digest
    else:
        actual_digest = compute_tree_digest(root, expected_uid=expected_uid)
    if not hmac.compare_digest(actual_digest, pin.tree_sha256):
        raise T2cRefusal("binary_tree_digest_mismatch", direction=_DIR_HOST, message_type=_MSG_PIN, field="tree_sha256", refusal_class="upstream")
    expected_flags = {} if pin.feature_flag_state is None else dict(pin.feature_flag_state)
    observed_flags = {} if observed_feature_flags is None else dict(observed_feature_flags)
    if not _feature_flags_equal(observed_flags, expected_flags):
        raise T2cRefusal("feature_flag_state_mismatch", direction=_DIR_HOST, message_type=_MSG_PIN, field="feature_flag_state", refusal_class="upstream")
    resolved_root = root.resolve(strict=True)
    entry = resolved_root / pin.entrypoint_relpath
    try:
        info = entry.lstat()
    except OSError:
        raise T2cRefusal("missing_pinned_entrypoint", direction=_DIR_HOST, message_type=_MSG_PIN, field="entrypoint", refusal_class="upstream") from None
    if not stat.S_ISREG(info.st_mode) or not (stat.S_IMODE(info.st_mode) & 0o100) or not entry.resolve(strict=True).is_relative_to(resolved_root):
        raise T2cRefusal("non_executable_pinned_entrypoint", direction=_DIR_HOST, message_type=_MSG_PIN, field="entrypoint", refusal_class="upstream")
    return entry


def main(argv: Sequence[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    try:
        _exec_version_probe_on_host(args)
        return 0
    except (OSError, ValueError) as exc:  # includes T2cRefusal (ValueError subclass)
        sys.stderr.write(f"oc-claude version probe error: {exc}\n")
        return 126


if __name__ == "__main__":
    raise SystemExit(main())
