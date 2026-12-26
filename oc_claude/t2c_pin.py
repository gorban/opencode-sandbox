"""Exact whole-tree binary pinning, SDK/version pair verification, and TOCTOU closure (I2)."""

from collections.abc import Mapping
from dataclasses import dataclass
from hashlib import sha256
import hmac
import os
from pathlib import Path
import re
import stat

from .t2c_launch import PINNED_SDK_VERSION, T2cRefusal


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


def verify_pinned_installation(
    root: Path,
    pin: ClaudeBinaryPin,
    *,
    observed_sdk_version: str = PINNED_SDK_VERSION,
    observed_claude_version: str | None = None,
    observed_feature_flags: Mapping[str, object] | None = None,
    expected_uid: int | None = None,
) -> Path:
    """Verify exact (SDK, claude version, whole-tree digest, executable entrypoint, feature flags) before spawn."""
    if observed_sdk_version != pin.sdk_version:
        raise T2cRefusal("sdk_pin_mismatch", direction=_DIR_HOST, message_type=_MSG_PIN, field="sdk_version", refusal_class="upstream")
    if observed_claude_version is not None and observed_claude_version != pin.claude_version:
        raise T2cRefusal("claude_version_pin_mismatch", direction=_DIR_HOST, message_type=_MSG_PIN, field="claude_version", refusal_class="upstream")
    actual_digest = compute_tree_digest(root, expected_uid=expected_uid)
    if not hmac.compare_digest(actual_digest, pin.tree_sha256):
        raise T2cRefusal("binary_tree_digest_mismatch", direction=_DIR_HOST, message_type=_MSG_PIN, field="tree_sha256", refusal_class="upstream")
    expected_flags = {} if pin.feature_flag_state is None else dict(pin.feature_flag_state)
    observed_flags = {} if observed_feature_flags is None else dict(observed_feature_flags)
    if observed_flags != expected_flags:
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
