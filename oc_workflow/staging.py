"""Host-trusted $STATE/staging atomic O_NOFOLLOW materializer, verifier, and cleanup helpers."""

from collections.abc import Sequence
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import threading
from typing import Any

from oc_workflow.canonical import (
    PLAN_DIGEST_DOMAIN,
    canonical_json_bytes,
    check_no_control_or_bidi,
    domain_sha256,
    require_strict_int,
    validate_hex_sha256,
    validate_opaque_id,
)
from oc_workflow.errors import (
    ERR_INVALID_PLAN_DATA_ARGS,
    ERR_INVALID_SKILL_MOUNT_LIST,
    ERR_INVALID_SKILL_MOUNT_NAME,
    ERR_PLAN_DIGEST_MISMATCH,
    ERR_SKILL_NAMESPACE_COLLISION,
    ERR_STAGED_SKILL_CONFLICT,
    ERR_UNSUPPORTED_LOCK_SEMANTICS_VERSION,
    WorkflowPolicyError,
    WorkflowSchemaError,
    WorkflowStoreError,
)
from oc_workflow.plan import verify_snapshot_integrity

DEFAULT_MAX_SKILL_BYTES = 256 * 1024
DEFAULT_MAX_LOCK_BYTES = 1024 * 1024
ALLOWED_STAGED_SKILL_MODES: frozenset[int] = frozenset({0o400, 0o444})
_READ_CHUNK_BYTES = 65536
_MAX_FILENAME_BYTES = 255
_HEX_CHARS = frozenset("0123456789abcdef")
_ANCESTOR_OPEN_FLAGS = getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY | os.O_NOFOLLOW
_LEAF_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_SKILL_FILENAME = "SKILL.md"
_PLAN_DATA_FILENAME = "plan-data.json"
_WAVE1_SEMANTICS = "wave1-statechart-v1"
_WAVE2_SEMANTICS = "wave2-statechart-v1"
_WORKFLOW_SKILL_SLUG_RE = re.compile(r"^wf-(?:builtin|user)-[a-z0-9][a-z0-9-]{0,63}$", re.ASCII)
_L3_SKILL_MOUNT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", re.ASCII)
_STAGING_DIRNAME = "staging"
_SKILLS_DIRNAME = "skills"
_PLANS_DIRNAME = "plans"
_SANDBOX_DIRNAME = "opencode-sandbox"
_SYSTEM_HOME_NAME = "home"
_SYSTEM_HOME_PREFIX = Path("/home")
_VAR_HOME_PREFIX = Path("/var/home")
_ERR_INVALID_FILENAME = "INVALID_FILENAME"
_ERR_INVALID_LOCK_JSON = "INVALID_LOCK_JSON"
_ERR_SKILL_SHA_MISMATCH = "STAGED_SKILL_SHA256_MISMATCH"
_ERR_LOCK_DIGEST_MISMATCH = "LOCK_DIGEST_MISMATCH"
_ERR_UNTRUSTED_SANDBOX_PATH = "UNTRUSTED_SANDBOX_PATH"


@dataclass(frozen=True, slots=True)
class StagedPlanArtifacts:
    """Verified paths and digests for a plan staged under $STATE/staging."""

    plan_digest: str
    skill_dir: Path
    skill_path: Path
    lock_path: Path
    skill_sha256: str
    lock_sha256: str
    skill_mode: int = 0o400
    plan_data_path: Path | None = None
    plan_data_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class StagingCleanupReport:
    """Summary of descriptor-anchored O_NOFOLLOW cleanup for a plan digest."""

    plan_digest: str
    live_refcount: int
    removed_tmp_files: tuple[str, ...]
    removed_shared_files: tuple[str, ...]
    removed_skill_dir: bool


def _validate_filename(filename: str) -> str:
    """Reject empty names, dot entries, NUL bytes, path separators, and >255-byte names."""
    if type(filename) is not str or not filename or filename in (".", ".."):
        raise WorkflowStoreError(_ERR_INVALID_FILENAME, f"Invalid filename: {filename!r}")
    if "/" in filename or "\\" in filename or "\x00" in filename:
        raise WorkflowStoreError(_ERR_INVALID_FILENAME, f"Path separator or NUL in {filename!r}")
    if len(filename.encode("utf-8")) > _MAX_FILENAME_BYTES:
        raise WorkflowStoreError(
            _ERR_INVALID_FILENAME, f"Filename exceeds {_MAX_FILENAME_BYTES} bytes"
        )
    return filename


def _validate_file_mode(mode: int) -> int:
    """Require a strict int permission mode within 0o777 and non-group/world-writable."""
    if type(mode) is not int or (mode & ~0o777) != 0 or (mode & 0o022) != 0:
        raise WorkflowStoreError("UNSAFE_FILE_MODE", f"Unsafe or invalid file mode: {mode!r}")
    return mode


def _assert_trusted_ancestor_stat(st: os.stat_result, label: str) -> None:
    """Verify an ancestor dir is root-sticky or owned by root/euid with no group/other write."""
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise WorkflowStoreError("UNTRUSTED_PARENT_TYPE", f"Parent {label} must be a real directory")
    mode = stat.S_IMODE(st.st_mode)
    if st.st_uid == 0 and bool(mode & stat.S_ISVTX):
        return
    if st.st_uid not in (0, os.geteuid()):
        raise WorkflowStoreError(
            "UNTRUSTED_PARENT_OWNER",
            f"Parent {label} is owned by untrusted uid {st.st_uid}",
        )
    if (mode & 0o022) != 0:
        if mode & stat.S_IWOTH:
            raise WorkflowStoreError(
                "UNTRUSTED_PARENT_WORLD_WRITABLE",
                f"Parent {label} is world-writable without root sticky bit",
            )
        raise WorkflowStoreError(
            "UNTRUSTED_PARENT_MODE",
            f"Parent {label} has unsafe writable mode {oct(mode)}",
        )


def _assert_trusted_dir_stat(
    st: os.stat_result,
    label: str,
    *,
    max_mode_mask: int,
) -> None:
    """Verify stat result is a non-symlink directory owned by current euid with safe mode."""
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise WorkflowStoreError("UNTRUSTED_DIR_TYPE", f"{label} must be a real directory")
    if st.st_uid != os.geteuid():
        raise WorkflowStoreError("UNTRUSTED_DIR_OWNER", f"{label} is not owned by current uid")
    if (stat.S_IMODE(st.st_mode) & max_mode_mask) != 0:
        raise WorkflowStoreError(
            "UNTRUSTED_DIR_MODE",
            f"{label} has unsafe mode {oct(stat.S_IMODE(st.st_mode))}",
        )


def _prepare_absolute_path(path: Path) -> Path:
    """Validate path has no NUL or '..' traversal and return an absolute Path."""
    raw = os.fspath(path)
    if type(raw) is not str or "\x00" in raw:
        raise WorkflowStoreError("INVALID_PATH", "Path must be a str/Path without NUL bytes")
    target = Path(raw)
    if ".." in target.parts:
        raise WorkflowStoreError("UNTRUSTED_DIR_TRAVERSAL", f"Parent traversal in {target}")
    return target if target.is_absolute() else Path.cwd() / target


def _home_prefix_alias(candidate: Path) -> Path | None:
    """Return Fedora Atomic /home <-> /var/home alias for candidate when applicable."""
    parts = candidate.parts
    if parts[:2] == ("/", _SYSTEM_HOME_NAME) and len(parts) >= 3:
        return _VAR_HOME_PREFIX.joinpath(*parts[2:])
    if parts[:3] == ("/", "var", _SYSTEM_HOME_NAME) and len(parts) >= 4:
        return _SYSTEM_HOME_PREFIX.joinpath(*parts[3:])
    return None


def _expand_home_variants(base: Path) -> list[Path]:
    """Return logical, resolved, and Fedora Atomic /home <-> /var/home variants for a home path."""
    candidates = [base]
    try:
        candidates.append(base.resolve(strict=False))
    except OSError:
        pass
    variants: list[Path] = []
    for candidate in candidates:
        variants.append(candidate)
        alias = _home_prefix_alias(candidate)
        if alias is not None:
            variants.append(alias)
    return variants


def _collect_home_roots() -> list[Path]:
    """Collect candidate home directories from Path.home() and pwd; fail closed if both unavailable."""
    raw_homes: list[Path] = []
    try:
        home = Path.home()
        if home.is_absolute():
            raw_homes.append(home)
    except RuntimeError:
        pass
    try:
        pw_dir = pwd.getpwuid(os.geteuid()).pw_dir
        if pw_dir:
            pw_path = Path(pw_dir)
            if pw_path.is_absolute():
                raw_homes.append(pw_path)
    except (KeyError, OSError):
        pass
    if not raw_homes:
        raise WorkflowStoreError(
            _ERR_UNTRUSTED_SANDBOX_PATH,
            "Cannot determine user home directory for sandbox exclusion",
        )
    out: list[Path] = []
    for base in raw_homes:
        out.extend(_expand_home_variants(base))
    return out


def _sandbox_roots() -> tuple[Path, ...]:
    """Return all forbidden logical and resolved sandbox root paths."""
    raw_roots: list[Path] = [Path("/sandbox")]
    try:
        raw_roots.append(Path("/sandbox").resolve(strict=False))
    except OSError:
        pass
    for home_root in _collect_home_roots():
        sb = home_root / _SANDBOX_DIRNAME
        raw_roots.append(sb)
        try:
            raw_roots.append(sb.resolve(strict=False))
        except OSError:
            pass
    seen: dict[Path, None] = {}
    for root in raw_roots:
        seen[root] = None
    return tuple(seen)


def assert_not_in_sandbox(path: Path) -> None:
    """Reject any path whose logical or resolved location is equal to or inside a sandbox root."""
    abs_path = _prepare_absolute_path(path)
    try:
        resolved_path = abs_path.resolve(strict=False)
    except OSError as exc:
        raise WorkflowStoreError(
            _ERR_UNTRUSTED_SANDBOX_PATH, f"Cannot resolve {abs_path}: {exc}"
        ) from exc
    for root in _sandbox_roots():
        if abs_path.is_relative_to(root) or resolved_path.is_relative_to(root):
            raise WorkflowStoreError(
                _ERR_UNTRUSTED_SANDBOX_PATH,
                f"Path {abs_path} resolves inside forbidden sandbox root {root}",
            )


def _is_fedora_atomic_home_symlink(root_fd: int, comp: str, *, is_root_level: bool) -> bool:
    """Return True iff comp is the root-owned '/home' symlink pointing to var/home."""
    if not is_root_level or comp != _SYSTEM_HOME_NAME:
        return False
    try:
        info = os.lstat(comp, dir_fd=root_fd)
    except OSError:
        return False
    if not stat.S_ISLNK(info.st_mode) or info.st_uid != 0:
        return False
    try:
        target = os.readlink(comp, dir_fd=root_fd)
    except OSError:
        return False
    return target in ("var/home", "/var/home")


def _step_ancestor_nofollow(cur_fd: int, comp: str) -> int:
    """Open one ancestor component via O_NOFOLLOW | O_DIRECTORY and verify its stat."""
    try:
        next_fd = os.open(comp, _ANCESTOR_OPEN_FLAGS, dir_fd=cur_fd)
    except OSError as exc:
        raise WorkflowStoreError(
            "UNTRUSTED_PARENT_OPEN", f"Cannot traverse parent {comp!r}: {exc}"
        ) from exc
    try:
        _assert_trusted_ancestor_stat(os.fstat(next_fd), comp)
    except Exception:
        os.close(next_fd)
        raise
    return next_fd


def _advance_ancestor_fd(cur_fd: int, comp: str, *, is_root_level: bool) -> int:
    """Advance cur_fd by one component, allowing only root-owned /home -> var/home."""
    if _is_fedora_atomic_home_symlink(cur_fd, comp, is_root_level=is_root_level):
        var_fd = _step_ancestor_nofollow(cur_fd, "var")
        try:
            return _step_ancestor_nofollow(var_fd, _SYSTEM_HOME_NAME)
        finally:
            os.close(var_fd)
    return _step_ancestor_nofollow(cur_fd, comp)


def _walk_ancestors_nofollow(ancestors: tuple[str, ...]) -> int:
    """Traverse from '/' through ancestors using dir_fd + O_NOFOLLOW | O_DIRECTORY."""
    try:
        cur_fd = os.open("/", _ANCESTOR_OPEN_FLAGS)
    except OSError as exc:
        raise WorkflowStoreError("UNTRUSTED_PARENT_OPEN", f"Cannot open '/': {exc}") from exc
    try:
        _assert_trusted_ancestor_stat(os.fstat(cur_fd), "/")
        for idx, comp in enumerate(ancestors):
            next_fd = _advance_ancestor_fd(cur_fd, comp, is_root_level=(idx == 0))
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def open_trusted_dir_nofollow(path: Path, *, max_mode_mask: int = 0o077) -> int:
    """Verify path is outside sandbox, traverse from '/' via O_NOFOLLOW, and return leaf dir_fd."""
    abs_target = _prepare_absolute_path(path)
    assert_not_in_sandbox(abs_target)
    parts = abs_target.parts
    if len(parts) == 1 and parts[0] == "/":
        try:
            leaf_fd = os.open("/", _LEAF_OPEN_FLAGS)
        except OSError as exc:
            raise WorkflowStoreError("UNTRUSTED_DIR_OPEN", f"Failed to open '/': {exc}") from exc
    else:
        parent_fd = _walk_ancestors_nofollow(parts[1:-1])
        try:
            leaf_fd = os.open(parts[-1], _LEAF_OPEN_FLAGS, dir_fd=parent_fd)
        except FileNotFoundError as exc:
            raise WorkflowStoreError(
                "UNTRUSTED_DIR_MISSING", f"Directory does not exist: {abs_target}"
            ) from exc
        except OSError as exc:
            raise WorkflowStoreError(
                "UNTRUSTED_DIR_OPEN", f"Failed to open {abs_target}: {exc}"
            ) from exc
        finally:
            os.close(parent_fd)
    try:
        _assert_trusted_dir_stat(os.fstat(leaf_fd), str(abs_target), max_mode_mask=max_mode_mask)
    except Exception:
        os.close(leaf_fd)
        raise
    return leaf_fd


def assert_trusted_dir(path: Path, *, max_mode_mask: int = 0o077) -> None:
    """Fail closed unless path is a real, owned, safely-moded directory with trusted parents."""
    dir_fd = open_trusted_dir_nofollow(path, max_mode_mask=max_mode_mask)
    os.close(dir_fd)


def _open_subdir_nofollow(
    parent_fd: int,
    name: str,
    *,
    max_mode_mask: int = 0o077,
) -> int | None:
    """Open an immediate child directory via O_NOFOLLOW; return None on ENOENT."""
    _validate_filename(name)
    try:
        sub_fd = os.open(name, _LEAF_OPEN_FLAGS, dir_fd=parent_fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise WorkflowStoreError(
            "UNTRUSTED_SUBDIR_OPEN", f"Cannot open subdir {name}: {exc}"
        ) from exc
    try:
        _assert_trusted_dir_stat(os.fstat(sub_fd), name, max_mode_mask=max_mode_mask)
    except Exception:
        os.close(sub_fd)
        raise
    return sub_fd


def _require_subdir_nofollow(parent_fd: int, name: str, *, max_mode_mask: int = 0o077) -> int:
    """Open an existing immediate child directory via O_NOFOLLOW or fail closed."""
    sub_fd = _open_subdir_nofollow(parent_fd, name, max_mode_mask=max_mode_mask)
    if sub_fd is None:
        raise WorkflowStoreError("UNTRUSTED_DIR_MISSING", f"Required subdir missing: {name}")
    return sub_fd


def _ensure_subdir_nofollow(parent_fd: int, name: str, *, mode: int = 0o700) -> int:
    """Create immediate child directory if absent and open it via O_NOFOLLOW with strict mode."""
    _validate_filename(name)
    try:
        os.mkdir(name, mode, dir_fd=parent_fd)
    except FileExistsError:
        pass
    except OSError as exc:
        raise WorkflowStoreError(
            "SUBDIR_CREATE_FAILED", f"Cannot create subdir {name}: {exc}"
        ) from exc
    return _require_subdir_nofollow(parent_fd, name, max_mode_mask=0o077)


def _write_all_fd(fd: int, data: bytes) -> None:
    """Write all bytes in data to fd, handling short writes."""
    view = memoryview(data)
    written = 0
    total = len(view)
    while written < total:
        n = os.write(fd, view[written:])
        if n <= 0:
            raise WorkflowStoreError("SHORT_WRITE", "os.write returned non-positive byte count")
        written += n


def _read_bounded_fd(fd: int, max_bytes: int, label: str) -> bytes:
    """Read at most max_bytes from fd, raising WorkflowStoreError on overflow."""
    chunks: list[bytes] = []
    total = 0
    limit = max_bytes + 1
    while total < limit:
        want = min(_READ_CHUNK_BYTES, limit - total)
        chunk = os.read(fd, want)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    if total > max_bytes:
        raise WorkflowStoreError("FILE_TOO_LARGE", f"{label} exceeds {max_bytes} bytes")
    return b"".join(chunks)


def _verify_target_absent_or_regular(dir_fd: int, filename: str) -> None:
    """Refuse to overwrite an existing symlink, directory, or special file."""
    try:
        st = os.lstat(filename, dir_fd=dir_fd)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise WorkflowStoreError("TARGET_STAT_FAILED", f"Cannot lstat {filename}: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise WorkflowStoreError(
            "NON_REGULAR_TARGET", f"Refusing to replace non-regular entry {filename}"
        )


def _unlink_regular_dirfd(dir_fd: int, filename: str) -> bool:
    """Unlink filename in dir_fd strictly if lstat confirms a regular non-symlink file."""
    _validate_filename(filename)
    try:
        st = os.lstat(filename, dir_fd=dir_fd)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise WorkflowStoreError("UNLINK_STAT_FAILED", f"Cannot lstat {filename}: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise WorkflowStoreError(
            "NON_REGULAR_UNLINK_TARGET", f"Entry {filename} is not a regular file"
        )
    try:
        os.unlink(filename, dir_fd=dir_fd)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise WorkflowStoreError("UNLINK_FAILED", f"Cannot unlink {filename}: {exc}") from exc
    return True


def degraded_marker_present_or_unsafe(
    state_dir: Path,
    filename: str = ".coord_degraded",
) -> bool:
    """Fail-closed check for the on-disk degraded marker.

    Returns False ONLY when state_dir is a trusted directory and lstat on
    state_dir / filename raises FileNotFoundError. Any existing file, symlink,
    directory, unsafe directory permissions, NUL byte, or unexpected OSError returns True.
    """
    try:
        _validate_filename(filename)
        dir_fd = open_trusted_dir_nofollow(state_dir)
    except (WorkflowStoreError, OSError, TypeError, ValueError):
        return True
    try:
        os.lstat(filename, dir_fd=dir_fd)
        return True
    except FileNotFoundError:
        return False
    except (WorkflowStoreError, OSError):
        return True
    finally:
        os.close(dir_fd)


def _write_temp_and_replace(
    dir_fd: int,
    filename: str,
    data: bytes,
    *,
    mode: int,
) -> None:
    """Write data to a target-scoped CSPRNG temp file in dir_fd and atomically replace filename."""
    _validate_filename(filename)
    _validate_file_mode(mode)
    _verify_target_absent_or_regular(dir_fd, filename)
    tmp_name = f".{filename}.tmp.{secrets.token_hex(8)}"
    _validate_filename(tmp_name)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(tmp_name, flags, 0o600, dir_fd=dir_fd)
    replaced = False
    try:
        try:
            _write_all_fd(fd, data)
            os.fchmod(fd, mode)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
        os.fsync(dir_fd)
    finally:
        if not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass


def write_file_atomic_nofollow(
    parent_dir: Path,
    filename: str,
    data: bytes,
    *,
    mode: int = 0o400,
) -> Path:
    """Atomically write data to parent_dir / filename via dir_fd + O_NOFOLLOW."""
    _validate_filename(filename)
    _validate_file_mode(mode)
    if type(data) is not bytes:
        raise WorkflowStoreError("INVALID_PAYLOAD_TYPE", "data must be bytes")
    dir_fd = open_trusted_dir_nofollow(parent_dir)
    try:
        _write_temp_and_replace(dir_fd, filename, data, mode=mode)
    except WorkflowStoreError:
        raise
    except OSError as exc:
        raise WorkflowStoreError("ATOMIC_WRITE_FAILED", f"Failed writing {filename}: {exc}") from exc
    finally:
        os.close(dir_fd)
    return Path(parent_dir) / filename


def _validate_regular_file_stat(
    st: os.stat_result,
    filename: str,
    *,
    max_bytes: int,
    require_mode: int | None,
) -> None:
    """Verify fstat invariants for a host-trusted regular file."""
    if not stat.S_ISREG(st.st_mode):
        raise WorkflowStoreError("NOT_REGULAR_FILE", f"{filename} is not a regular file")
    if st.st_uid != os.geteuid():
        raise WorkflowStoreError("UNTRUSTED_FILE_OWNER", f"{filename} is not owned by current uid")
    if st.st_nlink != 1:
        raise WorkflowStoreError("UNSAFE_HARDLINK", f"{filename} has st_nlink={st.st_nlink} != 1")
    if st.st_size > max_bytes:
        raise WorkflowStoreError("FILE_TOO_LARGE", f"{filename} size {st.st_size} > {max_bytes}")
    if require_mode is not None and stat.S_IMODE(st.st_mode) != require_mode:
        raise WorkflowStoreError(
            "UNTRUSTED_FILE_MODE",
            f"{filename} mode {oct(stat.S_IMODE(st.st_mode))} != {oct(require_mode)}",
        )


def _read_regular_dirfd(
    dir_fd: int,
    filename: str,
    *,
    max_bytes: int,
    require_mode: int | None = None,
) -> bytes:
    """Open filename inside dir_fd with O_NOFOLLOW, check fstat invariants, and read bounded."""
    _validate_filename(filename)
    if type(max_bytes) is not int or max_bytes < 0:
        raise WorkflowStoreError("INVALID_MAX_BYTES", "max_bytes must be a non-negative int")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(filename, flags, dir_fd=dir_fd)
    except OSError as exc:
        raise WorkflowStoreError("READ_OPEN_FAILED", f"Cannot open {filename}: {exc}") from exc
    try:
        _validate_regular_file_stat(
            os.fstat(fd), filename, max_bytes=max_bytes, require_mode=require_mode
        )
        return _read_bounded_fd(fd, max_bytes, filename)
    finally:
        os.close(fd)


def read_regular_nofollow(
    parent_dir: Path,
    filename: str,
    *,
    max_bytes: int,
    require_mode: int | None = None,
) -> bytes:
    """Open parent_dir/filename via O_NOFOLLOW, verify fstat invariants, and read bounded bytes."""
    dir_fd = open_trusted_dir_nofollow(parent_dir)
    try:
        return _read_regular_dirfd(dir_fd, filename, max_bytes=max_bytes, require_mode=require_mode)
    finally:
        os.close(dir_fd)


def unlink_nofollow(parent_dir: Path, filename: str) -> bool:
    """Unlink a regular file in parent_dir strictly via dir_fd + O_NOFOLLOW."""
    _validate_filename(filename)
    try:
        dir_fd = open_trusted_dir_nofollow(parent_dir)
    except WorkflowStoreError as exc:
        if exc.code == "UNTRUSTED_DIR_MISSING":
            return False
        raise
    try:
        return _unlink_regular_dirfd(dir_fd, filename)
    finally:
        os.close(dir_fd)


def _reject_json_constant(token: str) -> Any:
    raise WorkflowStoreError(_ERR_INVALID_LOCK_JSON, f"Non-standard JSON constant: {token}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise WorkflowStoreError(_ERR_INVALID_LOCK_JSON, f"Duplicate JSON key: {key!r}")
        out[key] = value
    return out


def _parse_strict_lock_json(lock_bytes: bytes) -> dict[str, Any]:
    """Decode lock JSON strictly, rejecting NaN/Infinity, duplicate keys, and non-objects."""
    try:
        parsed = json.loads(
            lock_bytes.decode("utf-8"),
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except WorkflowStoreError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkflowStoreError(_ERR_INVALID_LOCK_JSON, f"Cannot decode lock JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise WorkflowStoreError(_ERR_INVALID_LOCK_JSON, "Lock JSON root must be an object")
    return parsed


def _require_digest_field_match(
    mapping: dict[str, Any],
    key: str,
    expected: str,
    *,
    error_code: str,
) -> None:
    """Require mapping[key] to be an ASCII str equal to expected via constant-time compare."""
    value = mapping.get(key)
    if (
        type(value) is not str
        or not value.isascii()
        or not expected.isascii()
        or not hmac.compare_digest(value, expected)
    ):
        raise WorkflowStoreError(error_code, f"Lock field {key!r} mismatch or missing")


def _validate_staged_skill_mode(mode: object) -> int:
    if type(mode) is not int or mode not in ALLOWED_STAGED_SKILL_MODES:
        raise WorkflowStoreError(
            "UNSAFE_FILE_MODE",
            f"Staged SKILL.md mode must be in (0o400, 0o444), got {mode!r}",
        )
    return mode


def assert_no_skill_namespace_collision(
    workflow_skill_slug: str,
    l3_skill_mount_names: Sequence[str],
) -> None:
    """Enforce reserved wf- namespace isolation against prd_l3.md named skill-set mounts."""
    if type(workflow_skill_slug) is not str or _WORKFLOW_SKILL_SLUG_RE.fullmatch(workflow_skill_slug) is None:
        raise WorkflowPolicyError(
            ERR_INVALID_SKILL_MOUNT_NAME,
            f"Invalid workflow_skill_slug: {workflow_skill_slug!r}",
        )
    if isinstance(l3_skill_mount_names, (str, bytes)) or not isinstance(l3_skill_mount_names, Sequence):
        raise WorkflowSchemaError(
            ERR_INVALID_SKILL_MOUNT_LIST,
            "l3_skill_mount_names must be a sequence of strings, not str/bytes",
        )
    wf_lower = workflow_skill_slug.lower()
    seen_lower: set[str] = set()
    for entry in l3_skill_mount_names:
        if type(entry) is not str:
            raise WorkflowPolicyError(
                ERR_INVALID_SKILL_MOUNT_NAME,
                f"L3 skill mount name must be str, got {type(entry).__name__}",
            )
        try:
            check_no_control_or_bidi(entry, label="l3_skill_mount_name", allow_newlines=False)
        except WorkflowSchemaError as exc:
            raise WorkflowPolicyError(ERR_INVALID_SKILL_MOUNT_NAME, str(exc)) from exc
        if _L3_SKILL_MOUNT_RE.fullmatch(entry) is None:
            raise WorkflowPolicyError(
                ERR_INVALID_SKILL_MOUNT_NAME,
                f"Invalid L3 skill mount segment: {entry!r}",
            )
        lower = entry.lower()
        if lower.startswith("wf-") or lower == wf_lower or lower in seen_lower:
            raise WorkflowPolicyError(
                ERR_SKILL_NAMESPACE_COLLISION,
                f"Skill mount {entry!r} collides with reserved workflow namespace or duplicate entry",
            )
        seen_lower.add(lower)


def _extract_plan_body_pins(plan_body: dict[str, Any]) -> tuple[str, str, str, str, str]:
    """Extract required string pin fields from plan_body for full snapshot integrity verification."""
    spec_digest = plan_body.get("spec_digest")
    workflow_id = plan_body.get("workflow_id")
    route_kind = plan_body.get("route_kind")
    semantics_version = plan_body.get("semantics_version")
    autonomy = plan_body.get("autonomy")
    fields = (spec_digest, workflow_id, route_kind, semantics_version, autonomy)
    if any(type(item) is not str for item in fields):
        raise WorkflowStoreError(
            _ERR_INVALID_LOCK_JSON, "Lock plan_body missing required string identity fields"
        )
    if route_kind not in ("synthetic", "live") or (
        semantics_version != _WAVE2_SEMANTICS and route_kind != "synthetic"
    ):
        raise WorkflowStoreError(
            _ERR_INVALID_LOCK_JSON,
            f"Lock plan_body route_kind must be 'synthetic', got {route_kind!r}",
        )
    return spec_digest, workflow_id, route_kind, semantics_version, autonomy


def _verify_lock_json_digest(
    lock_bytes: bytes,
    *,
    expected_plan_digest: str,
    expected_skill_sha256: str,
    expected_plan_data_sha256: str | None = None,
) -> tuple[str, str, str, str | None, str | None]:
    """Parse lock JSON strictly and enforce version-dispatched snapshot integrity parity."""
    parsed = _parse_strict_lock_json(lock_bytes)
    plan_body = parsed.get("plan_body")
    if not isinstance(plan_body, dict):
        raise WorkflowStoreError(_ERR_INVALID_LOCK_JSON, "Lock JSON 'plan_body' must be an object")
    _require_digest_field_match(
        parsed, "workflow_plan_digest", expected_plan_digest, error_code=ERR_PLAN_DIGEST_MISMATCH
    )
    _require_digest_field_match(
        parsed, "skill_sha256", expected_skill_sha256, error_code=_ERR_SKILL_SHA_MISMATCH
    )
    if "skill_sha256" in plan_body:
        _require_digest_field_match(
            plan_body, "skill_sha256", expected_skill_sha256, error_code=_ERR_SKILL_SHA_MISMATCH
        )
    try:
        computed_digest = domain_sha256(PLAN_DIGEST_DOMAIN, plan_body)
    except (TypeError, ValueError) as exc:
        raise WorkflowStoreError(_ERR_INVALID_LOCK_JSON, f"Non-canonical plan_body: {exc}") from exc
    if not hmac.compare_digest(computed_digest, expected_plan_digest):
        raise WorkflowStoreError(
            ERR_PLAN_DIGEST_MISMATCH,
            f"Lock plan_body digest {computed_digest} != {expected_plan_digest}",
        )
    raw_sem = plan_body.get("semantics_version")
    if type(raw_sem) is str and raw_sem not in (_WAVE1_SEMANTICS, _WAVE2_SEMANTICS):
        raise WorkflowStoreError(
            ERR_UNSUPPORTED_LOCK_SEMANTICS_VERSION,
            f"Unsupported lock semantics_version: {raw_sem!r}",
        )
    spec_digest, workflow_id, route_kind, semantics_version, autonomy = _extract_plan_body_pins(
        plan_body
    )
    lock_sha = hashlib.sha256(lock_bytes).hexdigest()
    if semantics_version == _WAVE1_SEMANTICS:
        _require_digest_field_match(
            plan_body, "skill_sha256", expected_skill_sha256, error_code=_ERR_SKILL_SHA_MISMATCH
        )
        if not verify_snapshot_integrity(
            parsed,
            expected_plan_digest=expected_plan_digest,
            expected_spec_digest=spec_digest,
            expected_workflow_id=workflow_id,
            expected_route_kind=route_kind,
            expected_semantics_version=semantics_version,
            expected_skill_sha256=expected_skill_sha256,
            expected_autonomy=autonomy,
        ):
            raise WorkflowStoreError(
                _ERR_LOCK_DIGEST_MISMATCH,
                "Staged lock JSON failed full snapshot integrity verification",
            )
        return lock_sha, semantics_version, workflow_id, None, None

    from oc_workflow.statechart_v2 import verify_wave2_statechart_snapshot_integrity

    if not verify_wave2_statechart_snapshot_integrity(
        parsed,
        expected_plan_digest=expected_plan_digest,
        expected_spec_digest=spec_digest,
        expected_workflow_id=workflow_id,
        expected_route_kind=route_kind,
        expected_semantics_version=semantics_version,
        expected_autonomy=autonomy,
        expected_skill_sha256=expected_skill_sha256,
        expected_plan_data_sha256=expected_plan_data_sha256,
        require_skill_envelope=True,
    ):
        raise WorkflowStoreError(
            _ERR_LOCK_DIGEST_MISMATCH,
            "Staged Wave 2 lock JSON failed 18-key skill envelope verification",
        )
    return (
        lock_sha,
        semantics_version,
        workflow_id,
        str(parsed["plan_data_sha256"]),
        str(parsed["source_provenance"]),
    )


def _is_hex16(suffix: str) -> bool:
    return len(suffix) == 16 and all(ch in _HEX_CHARS for ch in suffix)


def _bundle_names(
    plan_digest: str,
    *,
    skill_sha256: str | None,
) -> tuple[str, str, str, str]:
    """Return (mutex_key, skill_dirname, lock_filename, lock_stem) for Wave 1 or Wave 2."""
    if skill_sha256 is None:
        return plan_digest, f"wf-{plan_digest}", f"{plan_digest}.lock.json", plan_digest
    tag = skill_sha256[:16]
    stem = f"{plan_digest}.{tag}"
    return f"{plan_digest}:{tag}", f"wf-{plan_digest}-{tag}", f"{stem}.lock.json", stem


def _is_plan_tmp_entry(entry: str, lock_stem: str) -> bool:
    """Match only temp files scoped to this lock_stem in shared staging/plans/."""
    for prefix in (f".{lock_stem}.lock.json.tmp.", f"{lock_stem}.lock.json.tmp."):
        if entry.startswith(prefix) and _is_hex16(entry[len(prefix) :]):
            return True
    return False


def _is_skill_tmp_entry(entry: str) -> bool:
    """Match scoped SKILL.md, plan-data.json, or legacy .tmp.<16-hex> entries in per-bundle dir."""
    for prefix in (
        f".{_SKILL_FILENAME}.tmp.",
        f"{_SKILL_FILENAME}.tmp.",
        f".{_PLAN_DATA_FILENAME}.tmp.",
        f"{_PLAN_DATA_FILENAME}.tmp.",
        ".tmp.",
    ):
        if entry.startswith(prefix) and _is_hex16(entry[len(prefix) :]):
            return True
    return False


def _check_existing_regular_match(
    dir_fd: int,
    filename: str,
    *,
    expected_sha256: str,
    expected_mode: int,
    max_bytes: int,
) -> bool:
    """Directly open filename via O_NOFOLLOW; return False if absent, True if exact match, else fail closed."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(filename, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise WorkflowStoreError(
            "NON_REGULAR_TARGET", f"Cannot open existing {filename} without symlinks: {exc}"
        ) from exc
    try:
        st = os.fstat(fd)
        _validate_regular_file_stat(st, filename, max_bytes=max_bytes, require_mode=None)
        raw = _read_bounded_fd(fd, max_bytes, filename)
    finally:
        os.close(fd)
    actual_mode = stat.S_IMODE(st.st_mode)
    actual_sha = hashlib.sha256(raw).hexdigest()
    if actual_mode != expected_mode or not hmac.compare_digest(actual_sha, expected_sha256):
        raise WorkflowStoreError(
            ERR_STAGED_SKILL_CONFLICT,
            f"Existing staged {filename} conflicts in content or mode",
        )
    return True


class WorkflowStagingManager:
    """Manages canonical $STATE/staging skill & lock artifacts with per-bundle locking."""

    def __init__(
        self,
        state_dir: Path,
        *,
        max_skill_bytes: int = DEFAULT_MAX_SKILL_BYTES,
        max_lock_bytes: int = DEFAULT_MAX_LOCK_BYTES,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.staging_root = self.state_dir / _STAGING_DIRNAME
        self.skills_root = self.staging_root / _SKILLS_DIRNAME
        self.plans_root = self.staging_root / _PLANS_DIRNAME
        self._max_skill_bytes = require_strict_int(
            max_skill_bytes, label="max_skill_bytes", min_value=1
        )
        self._max_lock_bytes = require_strict_int(
            max_lock_bytes, label="max_lock_bytes", min_value=1
        )
        self._locks_guard = threading.Lock()
        self._digest_locks: dict[str, threading.Lock] = {}

    def _get_bundle_lock(self, mutex_key: str) -> threading.Lock:
        """Return the per-bundle in-process mutex (plan_digest or plan_digest:skill_tag)."""
        with self._locks_guard:
            lock = self._digest_locks.get(mutex_key)
            if lock is None:
                lock = threading.Lock()
                self._digest_locks[mutex_key] = lock
            return lock

    def _verify_staged_fds(
        self,
        wf_skill_fd: int,
        plans_fd: int,
        plan_digest: str,
        *,
        skill_dirname: str,
        lock_name: str,
        expected_skill_sha256: str,
        expected_skill_mode: int,
        expected_plan_data_sha256: str | None,
        expected_semantics_version: str,
        expected_canonical_bytes: bytes | None,
    ) -> StagedPlanArtifacts:
        """Re-read staged files via open dir_fds and verify mode, hashes, invariants, and parity."""
        skill_raw = _read_regular_dirfd(
            wf_skill_fd,
            _SKILL_FILENAME,
            max_bytes=self._max_skill_bytes,
            require_mode=expected_skill_mode,
        )
        skill_sha = hashlib.sha256(skill_raw).hexdigest()
        if not hmac.compare_digest(skill_sha, expected_skill_sha256):
            raise WorkflowStoreError(
                _ERR_SKILL_SHA_MISMATCH,
                f"{_SKILL_FILENAME} digest {skill_sha} != {expected_skill_sha256}",
            )
        lock_raw = _read_regular_dirfd(
            plans_fd, lock_name, max_bytes=self._max_lock_bytes, require_mode=0o400
        )
        lock_sha, semantics_version, workflow_id, lock_pd_sha, lock_prov = _verify_lock_json_digest(
            lock_raw,
            expected_plan_digest=plan_digest,
            expected_skill_sha256=expected_skill_sha256,
            expected_plan_data_sha256=expected_plan_data_sha256,
        )
        if semantics_version != expected_semantics_version:
            raise WorkflowStoreError(
                _ERR_LOCK_DIGEST_MISMATCH,
                f"Lock semantics_version {semantics_version!r} != expected {expected_semantics_version!r}",
            )
        skill_dir = self.skills_root / skill_dirname
        plan_data_path: Path | None = None
        plan_data_sha: str | None = None
        if semantics_version == _WAVE2_SEMANTICS:
            from oc_workflow.skill_compiler import (
                MAX_PLAN_DATA_BYTES,
                verify_compiled_skill_invariants,
            )

            verify_compiled_skill_invariants(
                skill_raw,
                expected_workflow_id=workflow_id,
                expected_plan_digest=plan_digest,
                expect_mermaid_fence=True,
                expected_canonical_bytes=expected_canonical_bytes,
                expected_semantics_version=semantics_version,
                expected_source_provenance=lock_prov,
                expected_plan_data_sha256=lock_pd_sha,
            )
            pd_raw = _read_regular_dirfd(
                wf_skill_fd,
                _PLAN_DATA_FILENAME,
                max_bytes=MAX_PLAN_DATA_BYTES,
                require_mode=expected_skill_mode,
            )
            plan_data_sha = hashlib.sha256(pd_raw).hexdigest()
            if lock_pd_sha is None or not hmac.compare_digest(plan_data_sha, lock_pd_sha):
                raise WorkflowStoreError(
                    _ERR_LOCK_DIGEST_MISMATCH,
                    "Staged plan-data.json SHA-256 does not match lock plan_data_sha256",
                )
            plan_data_path = skill_dir / _PLAN_DATA_FILENAME

        return StagedPlanArtifacts(
            plan_digest=plan_digest,
            skill_dir=skill_dir,
            skill_path=skill_dir / _SKILL_FILENAME,
            lock_path=self.plans_root / lock_name,
            skill_sha256=skill_sha,
            lock_sha256=lock_sha,
            skill_mode=expected_skill_mode,
            plan_data_path=plan_data_path,
            plan_data_sha256=plan_data_sha,
        )

    @staticmethod
    def _validate_wave2_materialization_payload(
        *,
        plan_digest: str,
        workflow_id: str,
        source_provenance: str | None,
        skill_bytes: bytes,
        plan_data_bytes: bytes | None,
        expected_plan_data_sha256: str | None,
        expected_canonical_bytes: bytes | None,
    ) -> None:
        from oc_workflow.skill_compiler import (
            MAX_PLAN_DATA_BYTES,
            verify_compiled_skill_invariants,
        )

        if (
            plan_data_bytes is None
            or expected_plan_data_sha256 is None
            or expected_canonical_bytes is None
        ):
            raise WorkflowStoreError(
                ERR_INVALID_PLAN_DATA_ARGS,
                "plan_data_bytes, expected_plan_data_sha256, and expected_canonical_bytes are required for wave2-statechart-v1",
            )
        if type(plan_data_bytes) is not bytes:
            raise WorkflowStoreError("INVALID_PAYLOAD_TYPE", "plan_data_bytes must be bytes")
        if len(plan_data_bytes) > MAX_PLAN_DATA_BYTES:
            raise WorkflowStoreError("FILE_TOO_LARGE", "plan_data_bytes exceeds MAX_PLAN_DATA_BYTES")
        validate_hex_sha256(expected_plan_data_sha256, label="expected_plan_data_sha256")
        if not hmac.compare_digest(
            hashlib.sha256(plan_data_bytes).hexdigest(), expected_plan_data_sha256
        ):
            raise WorkflowStoreError(
                _ERR_LOCK_DIGEST_MISMATCH,
                "plan_data_bytes SHA-256 does not match expected_plan_data_sha256",
            )
        verify_compiled_skill_invariants(
            skill_bytes,
            expected_workflow_id=workflow_id,
            expected_plan_digest=plan_digest,
            expect_mermaid_fence=True,
            expected_canonical_bytes=expected_canonical_bytes,
            expected_semantics_version=_WAVE2_SEMANTICS,
            expected_source_provenance=source_provenance,
            expected_plan_data_sha256=expected_plan_data_sha256,
        )

    def _validate_materialization_inputs(
        self,
        plan_digest: str,
        *,
        skill_bytes: bytes,
        expected_skill_sha256: str,
        lock_json_bytes: bytes,
        skill_mode: int,
        plan_data_bytes: bytes | None,
        expected_plan_data_sha256: str | None,
        expected_canonical_bytes: bytes | None,
    ) -> tuple[str, str, str]:
        """Fail closed before writing to disk; returns (expected_lock_sha, semantics_version, workflow_id)."""
        validate_hex_sha256(plan_digest, label="plan_digest")
        validate_hex_sha256(expected_skill_sha256, label="expected_skill_sha256")
        _validate_staged_skill_mode(skill_mode)
        if (plan_data_bytes is None) != (expected_plan_data_sha256 is None):
            raise WorkflowStoreError(
                ERR_INVALID_PLAN_DATA_ARGS,
                "plan_data_bytes and expected_plan_data_sha256 must be provided together",
            )
        if type(skill_bytes) is not bytes or type(lock_json_bytes) is not bytes:
            raise WorkflowStoreError(
                "INVALID_PAYLOAD_TYPE", "skill_bytes and lock_json_bytes must be bytes"
            )
        if len(skill_bytes) > self._max_skill_bytes:
            raise WorkflowStoreError("FILE_TOO_LARGE", "skill_bytes exceeds max_skill_bytes")
        if len(lock_json_bytes) > self._max_lock_bytes:
            raise WorkflowStoreError("FILE_TOO_LARGE", "lock_json_bytes exceeds max_lock_bytes")
        if not hmac.compare_digest(hashlib.sha256(skill_bytes).hexdigest(), expected_skill_sha256):
            raise WorkflowStoreError(
                _ERR_SKILL_SHA_MISMATCH,
                "skill_bytes SHA-256 does not match expected_skill_sha256",
            )
        lock_sha, semantics_version, workflow_id, _, lock_prov = _verify_lock_json_digest(
            lock_json_bytes,
            expected_plan_digest=plan_digest,
            expected_skill_sha256=expected_skill_sha256,
            expected_plan_data_sha256=expected_plan_data_sha256,
        )
        if semantics_version == _WAVE1_SEMANTICS:
            if plan_data_bytes is not None or expected_canonical_bytes is not None:
                raise WorkflowStoreError(
                    ERR_INVALID_PLAN_DATA_ARGS,
                    "plan_data_bytes and expected_canonical_bytes are forbidden for wave1-statechart-v1",
                )
        else:
            self._validate_wave2_materialization_payload(
                plan_digest=plan_digest,
                workflow_id=workflow_id,
                source_provenance=lock_prov,
                skill_bytes=skill_bytes,
                plan_data_bytes=plan_data_bytes,
                expected_plan_data_sha256=expected_plan_data_sha256,
                expected_canonical_bytes=expected_canonical_bytes,
            )
        return lock_sha, semantics_version, workflow_id

    def materialize_and_verify(
        self,
        plan_digest: str,
        *,
        skill_bytes: bytes,
        expected_skill_sha256: str,
        lock_json_bytes: bytes,
        skill_mode: int = 0o400,
        plan_data_bytes: bytes | None = None,
        expected_plan_data_sha256: str | None = None,
        expected_canonical_bytes: bytes | None = None,
    ) -> StagedPlanArtifacts:
        """Atomically write SKILL.md, optional plan-data.json, and lock via anchored dir_fds and verify."""
        expected_lock_sha, semantics_version, _ = self._validate_materialization_inputs(
            plan_digest,
            skill_bytes=skill_bytes,
            expected_skill_sha256=expected_skill_sha256,
            lock_json_bytes=lock_json_bytes,
            skill_mode=skill_mode,
            plan_data_bytes=plan_data_bytes,
            expected_plan_data_sha256=expected_plan_data_sha256,
            expected_canonical_bytes=expected_canonical_bytes,
        )
        is_wave2 = semantics_version == _WAVE2_SEMANTICS
        mutex_key, skill_dirname, lock_name, _ = _bundle_names(
            plan_digest, skill_sha256=expected_skill_sha256 if is_wave2 else None
        )
        with self._get_bundle_lock(mutex_key):
            state_fd = open_trusted_dir_nofollow(self.state_dir)
            staging_fd = skills_fd = wf_skill_fd = plans_fd = -1
            try:
                staging_fd = _ensure_subdir_nofollow(state_fd, _STAGING_DIRNAME, mode=0o700)
                skills_fd = _ensure_subdir_nofollow(staging_fd, _SKILLS_DIRNAME, mode=0o700)
                wf_skill_fd = _ensure_subdir_nofollow(skills_fd, skill_dirname, mode=0o700)
                plans_fd = _ensure_subdir_nofollow(staging_fd, _PLANS_DIRNAME, mode=0o700)

                skill_matches = _check_existing_regular_match(
                    wf_skill_fd,
                    _SKILL_FILENAME,
                    expected_sha256=expected_skill_sha256,
                    expected_mode=skill_mode,
                    max_bytes=self._max_skill_bytes,
                )
                lock_matches = _check_existing_regular_match(
                    plans_fd,
                    lock_name,
                    expected_sha256=expected_lock_sha,
                    expected_mode=0o400,
                    max_bytes=self._max_lock_bytes,
                )
                pd_matches = True
                if is_wave2 and plan_data_bytes is not None and expected_plan_data_sha256 is not None:
                    from oc_workflow.skill_compiler import MAX_PLAN_DATA_BYTES

                    pd_matches = _check_existing_regular_match(
                        wf_skill_fd,
                        _PLAN_DATA_FILENAME,
                        expected_sha256=expected_plan_data_sha256,
                        expected_mode=skill_mode,
                        max_bytes=MAX_PLAN_DATA_BYTES,
                    )

                if not skill_matches:
                    _write_temp_and_replace(wf_skill_fd, _SKILL_FILENAME, skill_bytes, mode=skill_mode)
                if not pd_matches and plan_data_bytes is not None:
                    _write_temp_and_replace(
                        wf_skill_fd, _PLAN_DATA_FILENAME, plan_data_bytes, mode=skill_mode
                    )
                if not lock_matches:
                    _write_temp_and_replace(plans_fd, lock_name, lock_json_bytes, mode=0o400)

                artifacts = self._verify_staged_fds(
                    wf_skill_fd,
                    plans_fd,
                    plan_digest,
                    skill_dirname=skill_dirname,
                    lock_name=lock_name,
                    expected_skill_sha256=expected_skill_sha256,
                    expected_skill_mode=skill_mode,
                    expected_plan_data_sha256=expected_plan_data_sha256,
                    expected_semantics_version=semantics_version,
                    expected_canonical_bytes=expected_canonical_bytes,
                )
                if not hmac.compare_digest(artifacts.lock_sha256, expected_lock_sha):
                    raise WorkflowStoreError(
                        "STAGED_LOCK_SHA256_MISMATCH", "Readback lock SHA-256 mismatch"
                    )
                return artifacts
            except WorkflowStoreError:
                raise
            except OSError as exc:
                raise WorkflowStoreError("STAGING_MATERIALIZE_FAILED", str(exc)) from exc
            finally:
                for fd in (plans_fd, wf_skill_fd, skills_fd, staging_fd, state_fd):
                    if fd >= 0:
                        os.close(fd)

    @staticmethod
    def _validate_verify_args(
        *,
        semantics_version: str,
        expected_plan_data_sha256: str | None,
        expected_canonical_bytes: bytes | None,
    ) -> None:
        if semantics_version not in (_WAVE1_SEMANTICS, _WAVE2_SEMANTICS):
            raise WorkflowStoreError(
                ERR_UNSUPPORTED_LOCK_SEMANTICS_VERSION,
                f"Unsupported semantics_version: {semantics_version!r}",
            )
        if semantics_version == _WAVE1_SEMANTICS:
            if expected_plan_data_sha256 is not None or expected_canonical_bytes is not None:
                raise WorkflowStoreError(
                    ERR_INVALID_PLAN_DATA_ARGS,
                    "expected_plan_data_sha256 and expected_canonical_bytes are forbidden for wave1-statechart-v1",
                )
            return
        if expected_canonical_bytes is None:
            raise WorkflowStoreError(
                ERR_INVALID_PLAN_DATA_ARGS,
                "expected_canonical_bytes is required for wave2-statechart-v1",
            )
        if type(expected_canonical_bytes) is not bytes:
            raise WorkflowStoreError("INVALID_PAYLOAD_TYPE", "expected_canonical_bytes must be bytes")
        if expected_plan_data_sha256 is not None:
            validate_hex_sha256(expected_plan_data_sha256, label="expected_plan_data_sha256")

    def verify_staged_artifacts(
        self,
        plan_digest: str,
        *,
        expected_skill_sha256: str,
        expected_skill_mode: int = 0o400,
        expected_plan_data_sha256: str | None = None,
        semantics_version: str = _WAVE1_SEMANTICS,
        expected_canonical_bytes: bytes | None = None,
    ) -> StagedPlanArtifacts:
        """Verify staged SKILL.md, lock, and (for Wave 2) plan-data.json via anchored dir_fds."""
        validate_hex_sha256(plan_digest, label="plan_digest")
        validate_hex_sha256(expected_skill_sha256, label="expected_skill_sha256")
        _validate_staged_skill_mode(expected_skill_mode)
        self._validate_verify_args(
            semantics_version=semantics_version,
            expected_plan_data_sha256=expected_plan_data_sha256,
            expected_canonical_bytes=expected_canonical_bytes,
        )
        is_wave2 = semantics_version == _WAVE2_SEMANTICS
        mutex_key, skill_dirname, lock_name, _ = _bundle_names(
            plan_digest, skill_sha256=expected_skill_sha256 if is_wave2 else None
        )
        with self._get_bundle_lock(mutex_key):
            state_fd = open_trusted_dir_nofollow(self.state_dir)
            staging_fd = skills_fd = wf_skill_fd = plans_fd = -1
            try:
                staging_fd = _require_subdir_nofollow(state_fd, _STAGING_DIRNAME, max_mode_mask=0o077)
                skills_fd = _require_subdir_nofollow(staging_fd, _SKILLS_DIRNAME, max_mode_mask=0o077)
                wf_skill_fd = _require_subdir_nofollow(
                    skills_fd, skill_dirname, max_mode_mask=0o077
                )
                plans_fd = _require_subdir_nofollow(staging_fd, _PLANS_DIRNAME, max_mode_mask=0o077)
                return self._verify_staged_fds(
                    wf_skill_fd,
                    plans_fd,
                    plan_digest,
                    skill_dirname=skill_dirname,
                    lock_name=lock_name,
                    expected_skill_sha256=expected_skill_sha256,
                    expected_skill_mode=expected_skill_mode,
                    expected_plan_data_sha256=expected_plan_data_sha256,
                    expected_semantics_version=semantics_version,
                    expected_canonical_bytes=expected_canonical_bytes,
                )
            finally:
                for fd in (plans_fd, wf_skill_fd, skills_fd, staging_fd, state_fd):
                    if fd >= 0:
                        os.close(fd)

    def _cleanup_skill_dir(
        self,
        staging_fd: int,
        skill_dir_name: str,
        *,
        remove_shared: bool,
        removed_tmp: list[str],
        removed_shared: list[str],
    ) -> bool:
        """Clean staging/skills/<skill_dir_name> and rmdir when empty and refcount == 0."""
        skills_fd = _open_subdir_nofollow(staging_fd, _SKILLS_DIRNAME, max_mode_mask=0o077)
        if skills_fd is None:
            return False
        try:
            wf_skill_fd = _open_subdir_nofollow(skills_fd, skill_dir_name, max_mode_mask=0o077)
            if wf_skill_fd is None:
                return False
            try:
                for entry in sorted(os.listdir(wf_skill_fd)):
                    if _is_skill_tmp_entry(entry) and _unlink_regular_dirfd(wf_skill_fd, entry):
                        removed_tmp.append(entry)
                if remove_shared:
                    for shared_name in (_SKILL_FILENAME, _PLAN_DATA_FILENAME):
                        if _unlink_regular_dirfd(wf_skill_fd, shared_name):
                            removed_shared.append(shared_name)
            finally:
                os.close(wf_skill_fd)
            if remove_shared:
                try:
                    os.rmdir(skill_dir_name, dir_fd=skills_fd)
                    return True
                except OSError:
                    return False
            return False
        finally:
            os.close(skills_fd)

    def _cleanup_plans_dir(
        self,
        staging_fd: int,
        lock_stem: str,
        lock_name: str,
        *,
        remove_shared: bool,
        removed_tmp: list[str],
        removed_shared: list[str],
    ) -> None:
        """Clean only lock_stem-scoped temp files and optionally <lock_name>."""
        plans_fd = _open_subdir_nofollow(staging_fd, _PLANS_DIRNAME, max_mode_mask=0o077)
        if plans_fd is None:
            return
        try:
            for entry in sorted(os.listdir(plans_fd)):
                if _is_plan_tmp_entry(entry, lock_stem) and _unlink_regular_dirfd(plans_fd, entry):
                    removed_tmp.append(entry)
            if remove_shared and _unlink_regular_dirfd(plans_fd, lock_name):
                removed_shared.append(lock_name)
        finally:
            os.close(plans_fd)

    def cleanup_incomplete_staging(
        self,
        plan_digest: str,
        *,
        live_refcount: int,
        skill_sha256: str | None = None,
    ) -> StagingCleanupReport:
        """Remove scoped .tmp.* partials always; remove shared files & skill dir only if refcount == 0."""
        validate_hex_sha256(plan_digest, label="plan_digest")
        if skill_sha256 is not None:
            validate_hex_sha256(skill_sha256, label="skill_sha256")
        refcount = require_strict_int(live_refcount, label="live_refcount", min_value=0)
        remove_shared = refcount == 0
        removed_tmp: list[str] = []
        removed_shared: list[str] = []
        removed_skill_dir = False
        mutex_key, skill_dirname, lock_name, lock_stem = _bundle_names(
            plan_digest, skill_sha256=skill_sha256
        )

        with self._get_bundle_lock(mutex_key):
            state_fd = open_trusted_dir_nofollow(self.state_dir)
            try:
                staging_fd = _open_subdir_nofollow(state_fd, _STAGING_DIRNAME, max_mode_mask=0o077)
                if staging_fd is not None:
                    try:
                        removed_skill_dir = self._cleanup_skill_dir(
                            staging_fd,
                            skill_dirname,
                            remove_shared=remove_shared,
                            removed_tmp=removed_tmp,
                            removed_shared=removed_shared,
                        )
                        self._cleanup_plans_dir(
                            staging_fd,
                            lock_stem,
                            lock_name,
                            remove_shared=remove_shared,
                            removed_tmp=removed_tmp,
                            removed_shared=removed_shared,
                        )
                    finally:
                        os.close(staging_fd)
            finally:
                os.close(state_fd)

        return StagingCleanupReport(
            plan_digest=plan_digest,
            live_refcount=refcount,
            removed_tmp_files=tuple(removed_tmp),
            removed_shared_files=tuple(removed_shared),
            removed_skill_dir=removed_skill_dir,
        )


REVOCATIONS_DIR_NAME = ".revocations"
MAX_TOMBSTONE_BYTES = 16 * 1024
_MAX_TOMBSTONE_BYTES = MAX_TOMBSTONE_BYTES
_TOMBSTONE_KEYS = frozenset({"run_id", "revoked_by", "reason", "revoked_at_us"})
_ERR_REVOCATION_TOMBSTONE_UNPROVED = "REVOCATION_TOMBSTONE_UNPROVED"


def _parse_tombstone_bytes(filename: str, raw: bytes) -> dict[str, Any]:
    if not filename.endswith(".json") or filename.startswith("."):
        raise WorkflowStoreError(
            _ERR_REVOCATION_TOMBSTONE_UNPROVED,
            f"Unexpected entry in {REVOCATIONS_DIR_NAME}: {filename!r}",
        )
    stem = filename[:-5]
    try:
        validate_opaque_id(stem, label="run_id")
        parsed = json.loads(
            raw.decode("utf-8"),
            parse_constant=_reject_json_constant,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except Exception as exc:
        raise WorkflowStoreError(
            _ERR_REVOCATION_TOMBSTONE_UNPROVED,
            f"Malformed revocation tombstone {filename!r}: {exc}",
        ) from exc
    if not isinstance(parsed, dict) or set(parsed.keys()) != _TOMBSTONE_KEYS:
        raise WorkflowStoreError(
            _ERR_REVOCATION_TOMBSTONE_UNPROVED,
            f"Invalid tombstone schema in {filename!r}",
        )
    if (
        parsed["run_id"] != stem
        or type(parsed["revoked_by"]) is not str
        or not parsed["revoked_by"]
        or type(parsed["reason"]) is not str
        or not parsed["reason"]
        or type(parsed["revoked_at_us"]) is not int
        or parsed["revoked_at_us"] < 0
    ):
        raise WorkflowStoreError(
            _ERR_REVOCATION_TOMBSTONE_UNPROVED,
            f"Invalid tombstone fields in {filename!r}",
        )
    return parsed


def write_revocation_tombstone(
    state_dir: Path,
    *,
    run_id: str,
    revoked_by: str,
    reason: str,
    revoked_at_us: int,
) -> Path:
    """Atomically persist a durable O_NOFOLLOW revocation tombstone under state_dir/.revocations."""
    validate_opaque_id(run_id, label="run_id")
    require_strict_int(revoked_at_us, label="revoked_at_us", min_value=0)
    if type(revoked_by) is not str or not revoked_by or type(reason) is not str or not reason:
        raise WorkflowStoreError("INVALID_TOMBSTONE", "revoked_by and reason must be non-empty str")
    try:
        revoked_by.encode("utf-8")
        reason.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise WorkflowStoreError(
            "INVALID_TOMBSTONE", "revoked_by and reason must be valid UTF-8"
        ) from exc
    payload = canonical_json_bytes(
        {
            "reason": reason,
            "revoked_at_us": revoked_at_us,
            "revoked_by": revoked_by,
            "run_id": run_id,
        }
    )
    if len(payload) > _MAX_TOMBSTONE_BYTES:
        raise WorkflowStoreError(
            "TOMBSTONE_TOO_LARGE",
            f"Tombstone payload size {len(payload)} exceeds {_MAX_TOMBSTONE_BYTES} bytes",
        )
    state_fd = open_trusted_dir_nofollow(state_dir, max_mode_mask=0o077)
    try:
        rev_fd = _ensure_subdir_nofollow(state_fd, REVOCATIONS_DIR_NAME, mode=0o700)
        os.close(rev_fd)
    finally:
        os.close(state_fd)
    return write_file_atomic_nofollow(
        Path(state_dir) / REVOCATIONS_DIR_NAME,
        f"{run_id}.json",
        payload,
        mode=0o600,
    )


def has_revocation_tombstone(state_dir: Path, run_id: str) -> bool:
    """Return True if a durable tombstone exists for run_id, failing closed on unsafe FS state."""
    validate_opaque_id(run_id, label="run_id")
    try:
        state_fd = open_trusted_dir_nofollow(state_dir, max_mode_mask=0o077)
    except (WorkflowStoreError, OSError):
        return True
    try:
        rev_fd = _open_subdir_nofollow(state_fd, REVOCATIONS_DIR_NAME, max_mode_mask=0o077)
        if rev_fd is None:
            return False
        try:
            fd = os.open(
                f"{run_id}.json",
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=rev_fd,
            )
            try:
                _validate_regular_file_stat(
                    os.fstat(fd),
                    f"{run_id}.json",
                    max_bytes=_MAX_TOMBSTONE_BYTES,
                    require_mode=None,
                )
            finally:
                os.close(fd)
            return True
        except FileNotFoundError:
            return False
        except (WorkflowStoreError, OSError):
            return True
        finally:
            os.close(rev_fd)
    except (WorkflowStoreError, OSError):
        return True
    finally:
        os.close(state_fd)


def scan_revocation_tombstones(state_dir: Path) -> list[tuple[str, dict[str, Any]]]:
    """Read and validate all tombstones in state_dir/.revocations; fail closed on any anomaly."""
    state_fd = open_trusted_dir_nofollow(state_dir, max_mode_mask=0o077)
    try:
        rev_fd = _open_subdir_nofollow(state_fd, REVOCATIONS_DIR_NAME, max_mode_mask=0o077)
        if rev_fd is None:
            return []
        try:
            names = sorted(os.listdir(rev_fd))
            results: list[tuple[str, dict[str, Any]]] = []
            for name in names:
                raw = _read_regular_dirfd(rev_fd, name, max_bytes=_MAX_TOMBSTONE_BYTES)
                results.append((name, _parse_tombstone_bytes(name, raw)))
            return results
        except WorkflowStoreError:
            raise
        except OSError as exc:
            raise WorkflowStoreError(
                _ERR_REVOCATION_TOMBSTONE_UNPROVED,
                f"Failed scanning {REVOCATIONS_DIR_NAME}: {exc}",
            ) from exc
        finally:
            os.close(rev_fd)
    finally:
        os.close(state_fd)


def unlink_revocation_tombstones(state_dir: Path, filenames: Sequence[str]) -> None:
    """Unlink only the exact snapshotted tombstone filenames under state_dir/.revocations."""
    if not filenames:
        return
    rev_dir = Path(state_dir) / REVOCATIONS_DIR_NAME
    for name in filenames:
        unlink_nofollow(rev_dir, name)


def mark_store_degraded_best_effort(state_dir: Path, *, reason: str) -> bool:
    """Attempt to write .coord_degraded atomically via O_NOFOLLOW; return False on I/O failure."""
    try:
        write_file_atomic_nofollow(
            state_dir,
            ".coord_degraded",
            f"{reason}\n".encode("utf-8"),
            mode=0o600,
        )
        return True
    except (WorkflowStoreError, OSError):
        return False
