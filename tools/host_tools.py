#!/usr/bin/env python3
"""Trusted host-side mise runner and path validation for PRD F pinned tools."""

from __future__ import annotations

from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tomllib
from typing import Any, cast, Iterator, Mapping, Sequence

PINNED_TOOLS: dict[str, str] = {
    "conda:nss": "3.118",
    "conda:openssl": "3.5.9",
}
PINNED_PLATFORMS: list[str] = ["linux-x64", "linux-arm64"]
ALLOWED_TOOLS: frozenset[str] = frozenset({"certutil", "openssl"})
SCRUB_ENV_PREFIXES: tuple[str, ...] = ("MISE_", "LD_", "OPENSSL_", "NSS_")
FORWARDED_XDG_DIR_KEYS: tuple[str, ...] = (
    "XDG_DATA_HOME",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
)
FORWARDED_HOST_DIR_KEYS: tuple[str, ...] = ("HOME", *FORWARDED_XDG_DIR_KEYS)
ALLOWED_EXTRA_ENV: frozenset[str] = frozenset(FORWARDED_HOST_DIR_KEYS)

MISE_DIR_SUBS: dict[str, str] = {
    "MISE_CONFIG_DIR": "config",
    "MISE_DATA_DIR": "data",
    "MISE_CACHE_DIR": "cache",
    "MISE_STATE_DIR": "state",
    "MISE_SYSTEM_CONFIG_DIR": "system-config",
    "MISE_SYSTEM_DATA_DIR": "system-data",
    "MISE_SYSTEM_INSTALLS_DIR": "system-installs",
    "MISE_INSTALLS_DIR": "installs",
    "MISE_SHARED_INSTALL_DIRS": "shared-installs",
}

MISE_TRUST_TIMEOUT = 30
MISE_INSTALL_TIMEOUT = 300
TOOL_EXEC_TIMEOUT = 30
MAX_SYMLINK_HOPS = 40
MAX_FILE_BYTES = 1024 * 1024
MISE_MISSING_MESSAGE = (
    "oc-sandbox: mise is required for local HTTPS (https://mise.jdx.dev); "
    "it is not installed automatically"
)
INSTALL_NOTICE = "installing pinned tools (nss, openssl) from the checksummed lock; about 80 MB"

_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
_MANIFEST_KEYS = frozenset({"min_version", "tool_config", "settings", "tools"})
_NOBODY_UID = 65534
_STICKY_TMP = Path("/tmp")  # NOSONAR(S5443) — checks sticky-bit ancestor during O_NOFOLLOW walk
_MISE_TOML = "mise.toml"
_INSTALLS_SUBDIR = "installs"
_UTF8 = "utf-8"
_REPLACE = "replace"


class HostToolsError(RuntimeError):
    """Base error for host tool validation and execution."""


class UnsafePathError(HostToolsError):
    """Raised when a path violates host-trusted or symlink/ownership boundaries."""


class MiseMissingError(HostToolsError):
    """Raised when `mise` is not installed on PATH."""


class ChecksumMismatchError(HostToolsError):
    """Raised when mise reports a lockfile checksum mismatch (fatal, never retried)."""


class MiseInstallError(HostToolsError):
    """Raised when `mise install --locked` or `mise trust` fails."""


class MiseConfigError(HostToolsError):
    """Raised when mise.toml, mise.lock, or effective mise config fails validation."""


@dataclass(frozen=True)
class WalkResult:
    """Result of `trusted_walk`."""

    existing_dir: Path
    leaf: Path | None
    missing_tail: tuple[str, ...]


def has_control_chars(value: str) -> bool:
    """Return True if `value` contains NUL or ASCII control characters."""
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _require_clean_abs_str(value: str, label: str) -> str:
    if not isinstance(value, str) or not value.startswith("/") or has_control_chars(value):
        raise UnsafePathError(f"invalid absolute path for {label}")
    return value


def is_within_any(path: Path, roots: Sequence[Path]) -> bool:
    """Return True if `path` equals or lies inside any directory in `roots`."""
    return any(path == root or path.is_relative_to(root) for root in roots)


def _append_home_sandbox(candidates: list[str], home_text: str) -> None:
    if home_text.startswith("/") and not has_control_chars(home_text):
        candidates.append(str(Path(home_text) / "opencode-sandbox"))


def sandbox_roots(
    sandbox_home: Path | str,
    base_env: Mapping[str, str],
    extra_env: Mapping[str, str] | None = None,
    *,
    extra_homes: Sequence[Path | str] = (),
) -> tuple[Path, ...]:
    """Return deduplicated lexical and resolved sandbox root paths."""
    candidates: list[str] = [_require_clean_abs_str(str(sandbox_home), "sandbox_home")]
    _append_home_sandbox(candidates, pwd.getpwuid(os.geteuid()).pw_dir)
    for mapping in (base_env, extra_env or {}):
        _append_home_sandbox(candidates, mapping.get("HOME", ""))
    for home in extra_homes:
        _append_home_sandbox(candidates, str(home))
    seen: list[Path] = []
    for raw in candidates:
        for resolved in (Path(os.path.abspath(raw)), Path(os.path.realpath(raw))):
            if resolved not in seen:
                seen.append(resolved)
    return tuple(seen)


def _ancestor_chain(directory: Path) -> list[Path]:
    ancestors: list[Path] = []
    cur = directory
    while True:
        ancestors.append(cur)
        if cur == cur.parent:
            return ancestors
        cur = cur.parent


def _check_one_ancestor(anc: Path, euid: int, private_owner: bool) -> bool:
    info = os.lstat(anc)
    if not stat.S_ISDIR(info.st_mode):
        raise UnsafePathError(f"ancestor is not a directory: {anc}")
    mode = stat.S_IMODE(info.st_mode)
    if anc == _STICKY_TMP and info.st_uid in (0, _NOBODY_UID) and (mode & stat.S_ISVTX):
        return private_owner
    if info.st_uid not in (0, euid):
        raise UnsafePathError(f"untrusted ancestor owner: {anc}")
    if not private_owner and (mode & 0o022):
        raise UnsafePathError(f"group/world writable ancestor: {anc}")
    return private_owner or (info.st_uid == euid and (mode & 0o077) == 0)


def _validate_ancestor_modes(directory: Path) -> None:
    euid = os.geteuid()
    private_owner = False
    for anc in reversed(_ancestor_chain(directory)):
        private_owner = _check_one_ancestor(anc, euid, private_owner)


def _expand_symlink(
    link_path: Path,
    hops: int,
    todo: deque[str],
) -> tuple[Path, int]:
    hops += 1
    if hops > MAX_SYMLINK_HOPS:
        raise UnsafePathError(f"too many symlink hops: {link_path}")
    target = os.readlink(link_path)
    if not target or has_control_chars(target):
        raise UnsafePathError(f"unsafe symlink target at {link_path}")
    target_parts = [p for p in target.split("/") if p]
    for part in reversed(target_parts):
        todo.appendleft(part)
    next_cur = Path("/") if target.startswith("/") else link_path.parent
    return next_cur, hops


def _lstat_or_missing(nxt: Path, allow_missing_tail: bool) -> os.stat_result | None:
    try:
        return os.lstat(nxt)
    except FileNotFoundError:
        if not allow_missing_tail:
            raise
        return None


def _walk_components(
    parts: Sequence[str],
    forbidden_roots: Sequence[Path],
    *,
    allow_missing_tail: bool,
) -> tuple[Path, tuple[str, ...]]:
    cur = Path("/")
    hops = 0
    todo: deque[str] = deque(parts)
    while todo:
        comp = todo.popleft()
        if comp in ("", "."):
            continue
        if comp == "..":
            cur = cur.parent
            continue
        nxt = cur / comp
        if is_within_any(nxt, forbidden_roots):
            raise UnsafePathError(f"path enters forbidden root: {nxt}")
        info = _lstat_or_missing(nxt, allow_missing_tail)
        if info is None:
            return cur, (comp, *todo)
        cur, hops = _expand_symlink(nxt, hops, todo) if stat.S_ISLNK(info.st_mode) else (nxt, hops)
    return cur, ()


def _check_missing_tail(
    existing_dir: Path,
    missing_tail: tuple[str, ...],
    forbidden_roots: Sequence[Path],
) -> None:
    cur = existing_dir
    for part in missing_tail:
        if part in ("", ".", "..") or has_control_chars(part):
            raise UnsafePathError(f"invalid tail component: {part!r}")
        cur = cur / part
        if is_within_any(cur, forbidden_roots):
            raise UnsafePathError(f"missing tail enters forbidden root: {cur}")


def _maybe_check_ancestors(directory: Path, enabled: bool) -> None:
    if enabled:
        _validate_ancestor_modes(directory)


def _resolve_nofollow_leaf(
    existing: Path,
    leaf_name: str,
    forbidden_roots: Sequence[Path],
    *,
    allow_missing_tail: bool,
    check_ancestor_modes: bool,
) -> WalkResult:
    leaf = existing / leaf_name
    if is_within_any(leaf, forbidden_roots):
        raise UnsafePathError(f"leaf enters forbidden root: {leaf}")
    leaf_stat = _lstat_or_missing(leaf, allow_missing_tail)
    if leaf_stat is None:
        _maybe_check_ancestors(existing, check_ancestor_modes)
        return WalkResult(existing_dir=existing, leaf=None, missing_tail=(leaf_name,))
    if stat.S_ISLNK(leaf_stat.st_mode):
        raise UnsafePathError(f"leaf symlink refused: {leaf}")
    _maybe_check_ancestors(existing, check_ancestor_modes)
    return WalkResult(existing_dir=existing, leaf=leaf, missing_tail=())


def trusted_walk(
    path: Path,
    forbidden_roots: Sequence[Path],
    *,
    follow_final: bool = False,
    allow_missing_tail: bool = False,
    check_ancestor_modes: bool = True,
) -> WalkResult:
    """Walk `path` component-by-component without entering `forbidden_roots`."""
    text = _require_clean_abs_str(str(path), "path")
    if len(path.parts) < 2 or ".." in path.parts:
        raise UnsafePathError(f"refusing root or parent-traversal path: {text}")
    walk_parts = path.parts[1:] if follow_final else path.parts[1:-1]
    existing, tail = _walk_components(
        walk_parts,
        forbidden_roots,
        allow_missing_tail=allow_missing_tail,
    )
    if tail:
        full_tail = tail if follow_final else (*tail, path.name)
        _check_missing_tail(existing, full_tail, forbidden_roots)
        _maybe_check_ancestors(existing, check_ancestor_modes)
        return WalkResult(existing_dir=existing, leaf=None, missing_tail=full_tail)
    if follow_final:
        _maybe_check_ancestors(existing.parent, check_ancestor_modes)
        return WalkResult(existing_dir=existing.parent, leaf=existing, missing_tail=())
    return _resolve_nofollow_leaf(
        existing,
        path.name,
        forbidden_roots,
        allow_missing_tail=allow_missing_tail,
        check_ancestor_modes=check_ancestor_modes,
    )


def _open_dir_nofollow(parent: Path, name: str) -> int:
    parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        return os.open(
            name,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=parent_fd,
        )
    finally:
        os.close(parent_fd)


def validate_forwarded_host_dir(
    raw_path: str,
    sb_roots: Sequence[Path],
    *,
    allow_missing_tail: bool = False,
) -> Path:
    """Validate a forwarded HOME or XDG_*_HOME host directory outside sandbox and /etc/pki."""
    _require_clean_abs_str(raw_path, "forwarded host dir")
    forbidden = (*sb_roots, Path("/etc/pki"))
    walk = trusted_walk(
        Path(raw_path),
        forbidden,
        follow_final=False,
        allow_missing_tail=allow_missing_tail,
        check_ancestor_modes=False,
    )
    anchor = walk.existing_dir if walk.missing_tail else cast(Path, walk.leaf)
    if anchor == Path("/"):
        raise UnsafePathError("forwarded host dir cannot anchor at /")
    fd = _open_dir_nofollow(anchor.parent, anchor.name)
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
            raise UnsafePathError(f"forwarded host dir not owned by current user: {anchor}")
    finally:
        os.close(fd)
    return walk.existing_dir.joinpath(*walk.missing_tail) if walk.missing_tail else anchor


def _create_private_tail(existing_dir: Path, missing_tail: tuple[str, ...]) -> None:
    euid = os.geteuid()
    cur_fd = os.open(existing_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for part in missing_tail:
            try:
                os.mkdir(part, 0o700, dir_fd=cur_fd)
            except FileExistsError:
                pass
            next_fd = os.open(
                part,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=cur_fd,
            )
            os.close(cur_fd)
            cur_fd = next_fd
            info = os.fstat(cur_fd)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != euid or (stat.S_IMODE(info.st_mode) & 0o077):
                raise UnsafePathError(f"created private dir has unsafe mode/owner: {part}")
    finally:
        os.close(cur_fd)


def validate_private_dir(
    path: Path,
    sb_roots: Sequence[Path],
    *,
    create: bool = False,
) -> Path:
    """Validate (and optionally create) a private 0o700 user-owned directory outside sandbox."""
    walk = trusted_walk(
        path,
        sb_roots,
        follow_final=False,
        allow_missing_tail=create,
        check_ancestor_modes=True,
    )
    target = walk.existing_dir.joinpath(*walk.missing_tail) if walk.missing_tail else cast(Path, walk.leaf)
    if any(sb == target or sb.is_relative_to(target) for sb in sb_roots):
        raise UnsafePathError(f"private directory contains sandbox root: {target}")
    if walk.missing_tail:
        _create_private_tail(walk.existing_dir, walk.missing_tail)
        return target
    fd = _open_dir_nofollow(target.parent, target.name)
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or (stat.S_IMODE(info.st_mode) & 0o077):
            raise UnsafePathError(f"private directory has unsafe mode/owner: {target}")
    finally:
        os.close(fd)
    return target


def validate_private_regular(
    path: Path,
    *,
    create_empty: bool = False,
    max_bytes: int | None = None,
) -> Path:
    """Validate (and optionally create) a private 0o600 user-owned regular file."""
    parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if create_empty:
            flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
            fd = os.open(path.name, flags, 0o600, dir_fd=parent_fd)
        else:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            fd = os.open(path.name, flags, dir_fd=parent_fd)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or (stat.S_IMODE(info.st_mode) & 0o077):
                raise UnsafePathError(f"private file has unsafe mode/owner: {path}")
            if max_bytes is not None and info.st_size > max_bytes:
                raise UnsafePathError(f"private file exceeds {max_bytes} bytes: {path}")
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)
    return path


@contextmanager
def persistent_flock(lock_path: Path) -> Iterator[None]:
    """Acquire an exclusive flock on a persistent 0o600 lock file without unlinking it."""
    parent_fd = os.open(lock_path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fd = os.open(
            lock_path.name,
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=parent_fd,
        )
    finally:
        os.close(parent_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or (stat.S_IMODE(info.st_mode) & 0o077):
            raise UnsafePathError(f"lock file has unsafe mode/owner: {lock_path}")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def read_dir_bounded_regular(
    dir_fd: int,
    filename: str,
    *,
    limit: int = MAX_FILE_BYTES,
    allowed_uids: tuple[int, ...] | None = None,
    forbidden_mode_mask: int = 0o022,
) -> bytes:
    """Read a bounded regular file relative to `dir_fd` with O_NOFOLLOW and pre-fdopen fstat."""
    fd = os.open(
        filename,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
        dir_fd=dir_fd,
    )
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise UnsafePathError(f"expected regular file: {filename}")
        uids = (0, os.geteuid()) if allowed_uids is None else allowed_uids
        if info.st_uid not in uids or (stat.S_IMODE(info.st_mode) & forbidden_mode_mask):
            raise UnsafePathError(f"unsafe owner/mode for file: {filename}")
        if info.st_size > limit:
            raise UnsafePathError(f"file exceeds {limit} bytes: {filename}")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise UnsafePathError(f"file exceeds {limit} bytes: {filename}")
        return data
    finally:
        os.close(fd)


def _validate_manifest_schema(manifest: dict[str, Any]) -> None:
    if set(manifest) != _MANIFEST_KEYS:
        raise MiseConfigError("unexpected keys in tools/mise.toml")
    min_version = manifest["min_version"]
    if not isinstance(min_version, str) or not _VERSION_RE.fullmatch(min_version):
        raise MiseConfigError("invalid min_version in tools/mise.toml")
    tool_config = manifest["tool_config"]
    if tool_config != {"locked": True} or tool_config["locked"] is not True:
        raise MiseConfigError("tools/mise.toml must set [tool_config] locked = true")
    settings = manifest["settings"]
    expected_settings = {"lockfile": True, "lockfile_platforms": PINNED_PLATFORMS}
    if settings != expected_settings or settings["lockfile"] is not True:
        raise MiseConfigError("tools/mise.toml settings do not match pinned lockfile_platforms")
    tools = manifest["tools"]
    if tools != PINNED_TOOLS or not all(type(val) is str for val in tools.values()):
        raise MiseConfigError("tools/mise.toml does not match exact pinned tools")


def _validate_https_sha256(spec: Any, label: str) -> None:
    if not isinstance(spec, dict):
        raise MiseConfigError(f"expected table for {label}")
    url = spec.get("url")
    checksum = spec.get("checksum")
    if not isinstance(url, str) or not url.startswith("https://"):
        raise MiseConfigError(f"invalid url for {label}")
    if not isinstance(checksum, str) or not _SHA256_RE.fullmatch(checksum):
        raise MiseConfigError(f"invalid sha256 checksum for {label}")


def _validate_conda_deps(
    platform: str,
    plat_spec: dict[str, Any],
    conda_packages: dict[str, Any],
) -> None:
    deps = plat_spec.get("conda_deps")
    if not isinstance(deps, list) or not all(isinstance(d, str) and d for d in deps):
        raise MiseConfigError(f"invalid conda_deps for {platform}")
    plat_pkgs = conda_packages.get(platform)
    if not isinstance(plat_pkgs, dict):
        raise MiseConfigError(f"missing conda-packages.{platform}")
    for dep in deps:
        if dep not in plat_pkgs:
            raise MiseConfigError(f"missing conda package {dep} for {platform}")
        _validate_https_sha256(plat_pkgs[dep], f"conda-packages.{platform}.{dep}")


def _validate_lock_tool_entry(
    tool_name: str,
    expected_version: str,
    entries: Any,
    conda_packages: dict[str, Any],
) -> None:
    if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict):
        raise MiseConfigError(f"expected single lock entry for {tool_name}")
    entry = entries[0]
    if entry.get("version") != expected_version or entry.get("backend") != tool_name:
        raise MiseConfigError(f"version/backend mismatch in lock for {tool_name}")
    for plat in PINNED_PLATFORMS:
        plat_spec = entry.get(f"platforms.{plat}")
        _validate_https_sha256(plat_spec, f"{tool_name}.{plat}")
        _validate_conda_deps(plat, cast(dict[str, Any], plat_spec), conda_packages)


def _validate_lock_schema(lock: dict[str, Any]) -> None:
    lock_ver = lock.get("lockfile_version")
    if type(lock_ver) is not int or lock_ver < 3:
        raise MiseConfigError("invalid lockfile_version in tools/mise.lock")
    tools = lock.get("tools")
    conda_packages = lock.get("conda-packages")
    if not isinstance(tools, dict) or set(tools) != set(PINNED_TOOLS):
        raise MiseConfigError("tools/mise.lock tools set does not match pinned tools")
    if not isinstance(conda_packages, dict):
        raise MiseConfigError("missing conda-packages table in tools/mise.lock")
    for tool_name, expected_version in PINNED_TOOLS.items():
        _validate_lock_tool_entry(tool_name, expected_version, tools[tool_name], conda_packages)


def validate_tools_dir(tools_dir: Path, sb_roots: Sequence[Path]) -> Path:
    """Validate `tools_dir`, `mise.toml`, and `mise.lock` strictly."""
    walk = trusted_walk(
        tools_dir,
        sb_roots,
        follow_final=False,
        allow_missing_tail=False,
        check_ancestor_modes=True,
    )
    physical = cast(Path, walk.leaf)
    dir_fd = _open_dir_nofollow(physical.parent, physical.name)
    try:
        info = os.fstat(dir_fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.geteuid()) or (stat.S_IMODE(info.st_mode) & 0o022):
            raise UnsafePathError(f"tools directory has unsafe mode/owner: {physical}")
        toml_bytes = read_dir_bounded_regular(dir_fd, _MISE_TOML)
        lock_bytes = read_dir_bounded_regular(dir_fd, "mise.lock")
    finally:
        os.close(dir_fd)
    try:
        manifest = tomllib.loads(toml_bytes.decode(_UTF8))
        lock = tomllib.loads(lock_bytes.decode(_UTF8))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise MiseConfigError(f"invalid TOML in tools_dir: {exc}") from exc
    _validate_manifest_schema(manifest)
    _validate_lock_schema(lock)
    return physical


def validate_mise_bin(base_env: Mapping[str, str], sb_roots: Sequence[Path]) -> Path:
    """Locate and validate the `mise` executable outside sandbox roots."""
    found = shutil.which("mise", path=base_env.get("PATH"))
    if not found:
        raise MiseMissingError(MISE_MISSING_MESSAGE)
    walk = trusted_walk(
        Path(found),
        sb_roots,
        follow_final=True,
        allow_missing_tail=False,
        check_ancestor_modes=True,
    )
    leaf = cast(Path, walk.leaf)
    fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or (stat.S_IMODE(info.st_mode) & 0o022):
            raise UnsafePathError(f"mise binary has unsafe mode/owner: {leaf}")
    finally:
        os.close(fd)
    if not os.access(leaf, os.X_OK):
        raise UnsafePathError(f"mise binary is not executable: {leaf}")
    return leaf


def _validate_one_xdg_var(
    key: str,
    env: dict[str, str],
    extra_env: Mapping[str, str] | None,
    effective_sb: Sequence[Path],
) -> None:
    if extra_env and key in extra_env:
        env[key] = str(validate_forwarded_host_dir(extra_env[key], effective_sb, allow_missing_tail=True))
    elif key in env:
        if env[key] == "":
            del env[key]
        else:
            env[key] = str(validate_forwarded_host_dir(env[key], effective_sb, allow_missing_tail=True))


def _validate_forwarded_env_dirs(
    env: dict[str, str],
    extra_env: Mapping[str, str] | None,
    effective_sb: Sequence[Path],
) -> None:
    if extra_env and "HOME" in extra_env:
        env["HOME"] = str(validate_forwarded_host_dir(extra_env["HOME"], effective_sb, allow_missing_tail=False))
    elif "HOME" in env:
        env["HOME"] = str(validate_forwarded_host_dir(env["HOME"], effective_sb, allow_missing_tail=False))
    for key in FORWARDED_XDG_DIR_KEYS:
        _validate_one_xdg_var(key, env, extra_env, effective_sb)


def build_mise_env(
    mise_root: Path,
    tools_dir: Path,
    base_env: Mapping[str, str],
    sb_roots: Sequence[Path],
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build a scrubbed, isolated environment for every `mise` invocation."""
    if extra_env:
        unknown = sorted(set(extra_env) - ALLOWED_EXTRA_ENV)
        if unknown:
            raise ValueError(f"disallowed extra_env keys: {unknown}")
    effective_sb = tuple(dict.fromkeys((*sb_roots, *sandbox_roots(sb_roots[0], base_env, extra_env))))
    env = {
        k: v
        for k, v in base_env.items()
        if not k.startswith(SCRUB_ENV_PREFIXES) and k != "TMPDIR"
    }
    _validate_forwarded_env_dirs(env, extra_env, effective_sb)
    mise_dirs = {
        var: str(validate_private_dir(mise_root / sub, effective_sb, create=True))
        for var, sub in MISE_DIR_SUBS.items()
    }
    tmp_dir = validate_private_dir(mise_root / "tmp", effective_sb, create=True)
    empty_toml = validate_private_regular(mise_root / "empty.toml", create_empty=True, max_bytes=0)
    env.update(mise_dirs)
    env.update(
        {
            "TMPDIR": str(tmp_dir),
            "MISE_TMP_DIR": str(tmp_dir),
            "MISE_GLOBAL_CONFIG_FILE": str(empty_toml),
            "MISE_SYSTEM_CONFIG_FILE": str(empty_toml),
            "MISE_OVERRIDE_CONFIG_FILENAMES": "mise.toml",
            "MISE_OVERRIDE_TOOL_VERSIONS_FILENAMES": ".oc-disabled-tool-versions",
            "MISE_IDIOMATIC_VERSION_FILE_ENABLE_TOOLS": "",
            "MISE_CEILING_PATHS": str(tools_dir.parent),
            "MISE_NO_ENV": "1",
            "MISE_NO_HOOKS": "1",
            "MISE_AUTO_INSTALL": "0",
            "MISE_PARANOID": "1",
            "MISE_LOCKED": "1",
        }
    )
    return env


def unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """JSON object_pairs_hook rejecting duplicate keys."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise MiseConfigError("duplicate key in JSON output")
    return result


def _last_lines(text: str, count: int = 8) -> str:
    lines = [line for line in text.splitlines() if line.strip()]
    return "\n".join(lines[-count:])


def _run_mise(
    mise_bin: Path,
    tools_dir: Path,
    args: Sequence[str],
    env: Mapping[str, str],
    *,
    timeout: int = TOOL_EXEC_TIMEOUT,
    stdin_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [str(mise_bin), "--cd", str(tools_dir), *args],
        cwd=str(tools_dir),
        env=dict(env),
        capture_output=True,
        input=stdin_bytes,
        stdin=(subprocess.DEVNULL if stdin_bytes is None else None),
        timeout=timeout,
        check=False,
    )


def verify_effective_config(
    mise_bin: Path,
    tools_dir: Path,
    empty_toml: Path,
    env: Mapping[str, str],
) -> None:
    """Verify `mise config ls --json` loads only `tools/mise.toml` and `empty.toml`."""
    res = _run_mise(mise_bin, tools_dir, ["config", "ls", "--json"], env, timeout=MISE_TRUST_TIMEOUT)
    if res.returncode != 0:
        raise MiseConfigError(f"mise config ls failed: {_last_lines(res.stderr.decode(_UTF8, _REPLACE))}")
    try:
        configs = json.loads(res.stdout.decode(_UTF8), object_pairs_hook=unique_json_object)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MiseConfigError(f"invalid mise config ls JSON: {exc}") from exc
    expected = {
        str(tools_dir / _MISE_TOML): sorted(PINNED_TOOLS),
        str(empty_toml): [],
    }
    if not isinstance(configs, list) or len(configs) != len(expected):
        raise MiseConfigError("unexpected effective mise config files")
    for entry in configs:
        if (
            not isinstance(entry, dict)
            or set(entry) != {"path", "tools", "override"}
            or not isinstance(entry["path"], str)
            or entry["path"] not in expected
            or entry["override"] is not False
            or not isinstance(entry["tools"], list)
            or sorted(entry["tools"]) != expected.pop(entry["path"])
        ):
            raise MiseConfigError("unexpected effective mise config entry")


def verify_pinned_tool_path(
    mise_bin: Path,
    tools_dir: Path,
    installs_dir: Path,
    tool: str,
    env: Mapping[str, str],
) -> Path:
    """Verify `mise which <tool>` resolves inside `installs_dir` to an executable file."""
    res = _run_mise(mise_bin, tools_dir, ["which", tool], env, timeout=MISE_TRUST_TIMEOUT)
    if res.returncode != 0:
        raise MiseConfigError(f"mise which {tool} failed: {_last_lines(res.stderr.decode(_UTF8, _REPLACE))}")
    lines = [line for line in res.stdout.decode(_UTF8, _REPLACE).splitlines() if line.strip()]
    if len(lines) != 1:
        raise MiseConfigError(f"mise which {tool} did not return a single path")
    candidate = Path(lines[0])
    real_installs = installs_dir.resolve(strict=True)
    if (
        not candidate.is_absolute()
        or not candidate.is_relative_to(installs_dir)
        or not candidate.resolve(strict=True).is_relative_to(real_installs)
        or not candidate.is_file()
        or not os.access(candidate, os.X_OK)
    ):
        raise MiseConfigError(f"mise selected {tool} outside {installs_dir}: {candidate}")
    return candidate


class HostToolsRunner:
    """Stateful runner ensuring once-per-command verified installation of pinned host tools."""

    def __init__(
        self,
        *,
        tools_dir: Path,
        mise_root: Path,
        sandbox_home: Path,
        base_env: Mapping[str, str] | None = None,
    ) -> None:
        self.tools_dir = tools_dir
        self.mise_root = mise_root
        self.sandbox_home = sandbox_home
        self.base_env: dict[str, str] = dict(os.environ if base_env is None else base_env)
        self.installed = False
        self.mise_bin: Path | None = None
        self.mise_root_real: Path | None = None
        self.tools_dir_real: Path | None = None
        self.sb_roots: tuple[Path, ...] = ()

    def ensure_installed(self) -> None:
        """Trust, verify config, and install pinned tools once per command under lock."""
        if self.installed:
            return
        sb_roots = sandbox_roots(self.sandbox_home, self.base_env)
        mise_bin = validate_mise_bin(self.base_env, sb_roots)
        mise_root = validate_private_dir(self.mise_root, sb_roots, create=True)
        tools_dir = validate_tools_dir(self.tools_dir, sb_roots)
        env = build_mise_env(mise_root, tools_dir, self.base_env, sb_roots)
        with persistent_flock(mise_root / "install.lock"):
            trust_res = _run_mise(
                mise_bin,
                tools_dir,
                ["trust", str(tools_dir / _MISE_TOML)],
                env,
                timeout=MISE_TRUST_TIMEOUT,
            )
            if trust_res.returncode != 0:
                raise MiseInstallError(
                    f"mise trust failed: {_last_lines(trust_res.stderr.decode(_UTF8, _REPLACE))}"
                )
            verify_effective_config(mise_bin, tools_dir, mise_root / "empty.toml", env)
            print(INSTALL_NOTICE, file=sys.stderr)
            inst_res = _run_mise(
                mise_bin,
                tools_dir,
                ["install", "--locked"],
                env,
                timeout=MISE_INSTALL_TIMEOUT,
            )
            if inst_res.returncode != 0:
                combined = (
                    inst_res.stdout.decode(_UTF8, _REPLACE)
                    + "\n"
                    + inst_res.stderr.decode(_UTF8, _REPLACE)
                )
                tail = _last_lines(combined)
                if "checksum mismatch" in combined.lower():
                    raise ChecksumMismatchError(tail)
                raise MiseInstallError(f"{tail}\ncheck network access to conda.anaconda.org")
            installs_dir = mise_root / _INSTALLS_SUBDIR
            for tool in sorted(ALLOWED_TOOLS):
                verify_pinned_tool_path(mise_bin, tools_dir, installs_dir, tool, env)
        self.sb_roots = sb_roots
        self.mise_bin = mise_bin
        self.mise_root_real = mise_root
        self.tools_dir_real = tools_dir
        self.installed = True

    def exec_tool(
        self,
        tool: str,
        args: Sequence[str],
        *,
        extra_env: Mapping[str, str] | None = None,
        stdin_bytes: bytes | None = None,
        timeout: int = TOOL_EXEC_TIMEOUT,
    ) -> subprocess.CompletedProcess[bytes]:
        """Run an allowlisted pinned tool (`certutil` or `openssl`) through `mise exec`."""
        if tool not in ALLOWED_TOOLS:
            raise ValueError(f"disallowed host tool: {tool}")
        self.ensure_installed()
        mise_bin = cast(Path, self.mise_bin)
        mise_root_real = cast(Path, self.mise_root_real)
        tools_dir_real = cast(Path, self.tools_dir_real)
        env = build_mise_env(
            mise_root_real,
            tools_dir_real,
            self.base_env,
            self.sb_roots,
            extra_env=extra_env,
        )
        verify_pinned_tool_path(
            mise_bin,
            tools_dir_real,
            mise_root_real / _INSTALLS_SUBDIR,
            tool,
            env,
        )
        return _run_mise(
            mise_bin,
            tools_dir_real,
            ["exec", "--", tool, *args],
            env,
            timeout=timeout,
            stdin_bytes=stdin_bytes,
        )
