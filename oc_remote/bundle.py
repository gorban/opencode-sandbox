"""Deterministic content-addressed remote bundle, 1:1 MANIFEST verifier, and stdin bootstrap."""

import base64
from collections.abc import Mapping
from contextlib import suppress
from dataclasses import dataclass
from hashlib import sha256
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import tarfile

from .templates import remote_build_context, remote_build_context_hashes

MANIFEST_NAME = "MANIFEST.sha256"
MAX_BUNDLE_BYTES = 16 * 1024 * 1024
MAX_BUNDLE_FILES = 256
MAX_CONTROL_BOOTSTRAP_BYTES = 131_072
_BUNDLE_FOLDERS = (
    ("", "home", 0o022, "The remote home folder", "~"),
    (".local", "local", 0o022, "The remote folder ~/.local", "~/.local"),
    ("share", "share", 0o022, "The remote folder ~/.local/share", "~/.local/share"),
    ("oc-sandbox-remote", "state", 0o077, "The remote folder ~/.local/share/oc-sandbox-remote",
     "~/.local/share/oc-sandbox-remote"),
    ("bundles", "bundles", 0o077, "The remote folder ~/.local/share/oc-sandbox-remote/bundles",
     "~/.local/share/oc-sandbox-remote/bundles"),
)
BUNDLE_PATH_ERROR = "unsafe_bundle_path"
_BUNDLE_PATH_RULES = tuple(
    (segment, (mask, f"bundle_{key}_owner", f"bundle_{key}_mode"))
    for segment, key, mask, _, _ in _BUNDLE_FOLDERS
)
BUNDLE_HOME_RULE = _BUNDLE_PATH_RULES[0][1]
BUNDLE_DIRECTORY_RULES = _BUNDLE_PATH_RULES[1:]
BUNDLE_PATH_FAILURES = {
    BUNDLE_PATH_ERROR: (
        "Cannot safely open the remote folder chain from the home folder to ~/.local/share/oc-sandbox-remote/bundles",
        "Check the remote directory chain for symlinks, non-directory entries, or inaccessible folders",
    ),
    **{
        f"bundle_{key}_owner": (
            f"{label} does not belong to this account",
            "Ask the remote administrator to correct ownership of this folder",
        )
        for _, key, _, label, _ in _BUNDLE_FOLDERS
    },
    **{
        f"bundle_{key}_mode": (
            f"{label} is {'writable by' if mask == 0o022 else 'accessible to'} the group or others",
            f"On the remote host, run 'chmod {'go-w' if mask == 0o022 else '0700'} {path}'",
        )
        for _, key, mask, label, path in _BUNDLE_FOLDERS
    },
}
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_CMD_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,63}\Z", re.ASCII)
_SEGMENT_RE = re.compile(r"\A[A-Za-z0-9._-]+\Z", re.ASCII)
_BUILD_PREFIX = "build/"
_LABEL_BUNDLE_HASH = "bundle_hash"
_MSG_TAR_LIMIT = "bundle tar exceeds 16 MiB limit"
_ENC_ASCII = "ascii"
_REPO_MODULES = (
    "oc_claude/t2c_relay.py",
    "oc_claude/t2c_shim.py",
    "oc_openai/session_relay.py",
    "oc_openai/managed/relay.py",
    "oc_providers/contracts.py",
    "oc_remote/image_builder.py",
    "oc_remote/image_ledger.py",
    "oc_remote/templates.py",
    "oc_remote/transfer.py",
)
_OPTIONAL_WORKER = "oc_remote/worker.py"
_PACKAGE_INITS = (
    "oc_openai/__init__.py",
    "oc_openai/managed/__init__.py",
    "oc_providers/__init__.py",
    "oc_remote/__init__.py",
)
_ROOT_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_REG_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_WRITE_OPEN_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


class BundleError(RuntimeError):
    """Fail-closed remote bundle build, installation, or verification error."""


@dataclass(frozen=True)
class RemoteBundle:
    """Content-addressed remote worker and build-context bundle."""

    bundle_hash: str
    tar_bytes: bytes
    manifest_sha256: str
    build_context_hashes: dict[str, str]


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise BundleError(message)


def _validate_hex64(value: str, label: str) -> str:
    _require(isinstance(value, str) and bool(_HEX64_RE.fullmatch(value)), f"invalid {label}")
    return value


def _validate_relpath(relpath: str) -> str:
    _require(isinstance(relpath, str) and bool(relpath), "empty bundle path")
    _require(not relpath.startswith("/") and "\\" not in relpath, f"unsafe bundle path: {relpath}")
    parts = PurePosixPath(relpath).parts
    _require(bool(parts), f"unsafe bundle path: {relpath}")
    for part in parts:
        _require(
            part not in (".", "..") and bool(_SEGMENT_RE.fullmatch(part)),
            f"unsafe bundle path segment: {relpath}",
        )
    normalized = "/".join(parts)
    _require(normalized == relpath, f"non-canonical bundle path: {relpath}")
    return normalized


def _walk_open_subdir(root_fd: int, parts: tuple[str, ...]) -> int:
    cur_fd = os.dup(root_fd)
    try:
        for seg in parts:
            nxt_fd = os.open(seg, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt_fd
        out = cur_fd
        cur_fd = -1
        return out
    except OSError as exc:
        raise BundleError(f"unsafe source directory {'/'.join(parts)}: {exc}") from None
    finally:
        if cur_fd >= 0:
            os.close(cur_fd)


def _read_regular_rel_fd(root_fd: int, relpath: str) -> bytes:
    parts = PurePosixPath(relpath).parts
    dir_fd = _walk_open_subdir(root_fd, parts[:-1])
    fd = -1
    try:
        fd = os.open(parts[-1], _REG_OPEN_FLAGS, dir_fd=dir_fd)
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode), f"expected regular file: {relpath}")
        _require(info.st_size <= MAX_BUNDLE_BYTES, f"source file exceeds size limit: {relpath}")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read(MAX_BUNDLE_BYTES + 1)
        _require(len(data) <= MAX_BUNDLE_BYTES, f"source file exceeds size limit: {relpath}")
        return data
    except OSError as exc:
        raise BundleError(f"cannot read {relpath}: {exc}") from None
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(dir_fd)


def _read_optional_rel_fd(root_fd: int, relpath: str) -> bytes | None:
    parts = PurePosixPath(relpath).parts
    dir_fd = _walk_open_subdir(root_fd, parts[:-1])
    try:
        os.lstat(parts[-1], dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    finally:
        os.close(dir_fd)
    return _read_regular_rel_fd(root_fd, relpath)


def _pack_deterministic_tar(entries: Mapping[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for relpath in sorted(entries):
            data = entries[relpath]
            info = tarfile.TarInfo(name=relpath)
            info.size = len(data)
            info.mode = 0o600
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
    tar_bytes = buf.getvalue()
    _require(len(tar_bytes) <= MAX_BUNDLE_BYTES, _MSG_TAR_LIMIT)
    return tar_bytes


def build_remote_bundle(
    script_dir: Path,
    *,
    extra_files: Mapping[str, bytes] | None = None,
) -> RemoteBundle:
    """Build a deterministic content-addressed bundle with MANIFEST.sha256."""
    files: dict[str, bytes] = dict.fromkeys(_PACKAGE_INITS, b"")
    try:
        root_fd = os.open(script_dir, _ROOT_DIR_OPEN_FLAGS)
    except OSError as exc:
        raise BundleError(f"cannot open {script_dir}: {exc}") from None
    try:
        for relpath in _REPO_MODULES:
            files[relpath] = _read_regular_rel_fd(root_fd, relpath)
        worker_bytes = _read_optional_rel_fd(root_fd, _OPTIONAL_WORKER)
        if worker_bytes is not None:
            files[_OPTIONAL_WORKER] = worker_bytes
    finally:
        os.close(root_fd)

    build_ctx = remote_build_context(script_dir)
    for name, data in build_ctx.items():
        files[_BUILD_PREFIX + name] = data
    build_hashes = remote_build_context_hashes(build_ctx)

    if extra_files is not None:
        for raw_path, data in extra_files.items():
            relpath = _validate_relpath(raw_path)
            _require(relpath != MANIFEST_NAME, "cannot override MANIFEST.sha256")
            _require(isinstance(data, bytes), f"bundle content must be bytes: {relpath}")
            files[relpath] = data

    _require(len(files) <= MAX_BUNDLE_FILES, "bundle exceeds maximum file count")
    manifest_lines = [f"{sha256(files[rel]).hexdigest()}  {rel}\n" for rel in sorted(files)]
    manifest_text = "".join(manifest_lines)
    manifest_bytes = manifest_text.encode(_ENC_ASCII)
    bundle_hash = sha256(manifest_bytes).hexdigest()

    tar_entries = dict(files)
    tar_entries[MANIFEST_NAME] = manifest_bytes
    tar_bytes = _pack_deterministic_tar(tar_entries)
    return RemoteBundle(
        bundle_hash=bundle_hash,
        tar_bytes=tar_bytes,
        manifest_sha256=manifest_text,
        build_context_hashes=build_hashes,
    )


def _open_private_dir(path: str | Path, *, parent_fd: int | None = None) -> int:
    fd = -1
    try:
        target: str | Path = Path(path).name if parent_fd is not None else path
        fd = os.open(target, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
        info = os.fstat(fd)
        _require(stat.S_ISDIR(info.st_mode), f"expected directory: {path}")
        _require(info.st_uid == os.geteuid(), f"directory not owned by current user: {path}")
        _require((stat.S_IMODE(info.st_mode) & 0o077) == 0, f"non-private directory mode: {path}")
        opened = fd
        fd = -1
        return opened
    except OSError as exc:
        raise BundleError(f"unsafe directory {path}: {exc}") from None
    finally:
        if fd >= 0:
            os.close(fd)


def _read_private_regular_fd(dir_fd: int, name: str) -> bytes:
    fd = -1
    try:
        fd = os.open(name, _REG_OPEN_FLAGS, dir_fd=dir_fd)
        info = os.fstat(fd)
        _require(stat.S_ISREG(info.st_mode), f"expected regular file: {name}")
        _require(info.st_uid == os.geteuid(), f"file not owned by current user: {name}")
        _require(info.st_nlink == 1, f"hardlinked file refused: {name}")
        _require((stat.S_IMODE(info.st_mode) & 0o077) == 0, f"non-private file mode: {name}")
        _require(info.st_size <= MAX_BUNDLE_BYTES, f"file exceeds size limit: {name}")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read(MAX_BUNDLE_BYTES + 1)
        _require(len(data) <= MAX_BUNDLE_BYTES, f"file exceeds size limit: {name}")
        return data
    except OSError as exc:
        raise BundleError(f"cannot read {name}: {exc}") from None
    finally:
        if fd >= 0:
            os.close(fd)


def _parse_manifest(manifest_bytes: bytes) -> dict[str, str]:
    try:
        text = manifest_bytes.decode(_ENC_ASCII)
    except ValueError:
        raise BundleError("MANIFEST.sha256 is not ASCII") from None
    entries: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.split("  ")
        _require(len(parts) == 2, "malformed MANIFEST.sha256 line")
        digest_hex, raw_rel = parts
        _validate_hex64(digest_hex, "manifest digest")
        rel = _validate_relpath(raw_rel)
        _require(rel != MANIFEST_NAME and rel not in entries, f"invalid manifest entry: {rel}")
        entries[rel] = digest_hex
    _require(bool(entries) and len(entries) <= MAX_BUNDLE_FILES, "invalid manifest entry count")
    return entries


def _walk_private_tree(dir_fd: int, prefix: str, files_out: dict[str, bytes], dirs_out: set[str]) -> None:
    for name in sorted(os.listdir(dir_fd)):
        rel = f"{prefix}/{name}" if prefix else name
        info = os.lstat(name, dir_fd=dir_fd)
        _require(not stat.S_ISLNK(info.st_mode), f"symlink refused in bundle: {rel}")
        if stat.S_ISDIR(info.st_mode):
            dirs_out.add(rel)
            sub_fd = _open_private_dir(rel, parent_fd=dir_fd)
            try:
                _walk_private_tree(sub_fd, rel, files_out, dirs_out)
            finally:
                os.close(sub_fd)
        else:
            files_out[rel] = _read_private_regular_fd(dir_fd, name)


def _verify_bundle_fd(root_fd: int, expected_bundle_hash: str) -> dict[str, bytes]:
    manifest_bytes = _read_private_regular_fd(root_fd, MANIFEST_NAME)
    _require(sha256(manifest_bytes).hexdigest() == expected_bundle_hash, "MANIFEST.sha256 hash mismatch")
    expected = _parse_manifest(manifest_bytes)

    found_files: dict[str, bytes] = {}
    found_dirs: set[str] = set()
    _walk_private_tree(root_fd, "", found_files, found_dirs)

    expected_dirs = {
        "/".join(PurePosixPath(rel).parts[:idx])
        for rel in expected
        for idx in range(1, len(PurePosixPath(rel).parts))
    }
    _require(found_dirs == expected_dirs, "unexpected directory membership in bundle")
    _require(
        set(found_files) == set(expected) | {MANIFEST_NAME},
        "bundle file membership does not match MANIFEST.sha256 1:1",
    )
    _require(found_files[MANIFEST_NAME] == manifest_bytes, "MANIFEST.sha256 changed during verification")

    verified: dict[str, bytes] = {}
    for rel, want_hex in expected.items():
        data = found_files[rel]
        _require(sha256(data).hexdigest() == want_hex, f"bundle file digest mismatch: {rel}")
        verified[rel] = data
    return verified


def verify_bundle_dir(bundle_dir: Path, expected_bundle_hash: str) -> dict[str, bytes]:
    """Verify MANIFEST.sha256, every file digest, and exact 1:1 directory membership."""
    _validate_hex64(expected_bundle_hash, _LABEL_BUNDLE_HASH)
    root_fd = _open_private_dir(bundle_dir)
    try:
        return _verify_bundle_fd(root_fd, expected_bundle_hash)
    finally:
        os.close(root_fd)


def _mkdir_private_chain(root_fd: int, parts: tuple[str, ...]) -> int:
    cur_fd = os.dup(root_fd)
    try:
        for seg in parts:
            try:
                os.mkdir(seg, 0o700, dir_fd=cur_fd)
            except FileExistsError:
                pass
            next_fd = _open_private_dir(seg, parent_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
        result = cur_fd
        cur_fd = -1
        return result
    finally:
        if cur_fd >= 0:
            os.close(cur_fd)


def _write_new_private_file(dir_fd: int, name: str, data: bytes) -> None:
    try:
        fd = os.open(name, _WRITE_OPEN_FLAGS, 0o600, dir_fd=dir_fd)
    except OSError as exc:
        raise BundleError(f"cannot extract {name}: {exc}") from None
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def _rmtree_fd(parent_fd: int, name: str) -> None:
    with suppress(OSError):
        dfd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
        try:
            for entry in os.listdir(dfd):
                info = os.lstat(entry, dir_fd=dfd)
                if stat.S_ISDIR(info.st_mode):
                    _rmtree_fd(dfd, entry)
                else:
                    os.unlink(entry, dir_fd=dfd)
        finally:
            os.close(dfd)
        os.rmdir(name, dir_fd=parent_fd)


def _extract_tar_to_stage_fd(stage_fd: int, tar_bytes: bytes) -> None:
    seen: set[str] = set()
    total_size = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as archive:
            for member in archive:
                _require(len(seen) < MAX_BUNDLE_FILES + 1, "bundle tar exceeds file limit")
                _require(not member.pax_headers, f"PAX headers refused in bundle tar: {member.name}")
                _require(member.isfile(), f"non-regular member refused in bundle tar: {member.name}")
                rel = _validate_relpath(member.name)
                _require(rel not in seen, f"duplicate tar member refused: {rel}")
                seen.add(rel)
                total_size += member.size
                _require(total_size <= MAX_BUNDLE_BYTES, "bundle tar exceeds expanded size limit")
                stream = archive.extractfile(member)
                _require(stream is not None, f"unreadable tar member: {rel}")
                data = stream.read(member.size + 1)
                _require(len(data) == member.size, f"truncated tar member: {rel}")
                parts = PurePosixPath(rel).parts
                parent_fd = _mkdir_private_chain(stage_fd, parts[:-1])
                try:
                    _write_new_private_file(parent_fd, parts[-1], data)
                finally:
                    os.close(parent_fd)
    except tarfile.TarError as exc:
        raise BundleError(f"invalid bundle tar: {exc}") from None


def _verify_child_dir(root_fd: int, name: str, bundle_hash: str) -> dict[str, bytes]:
    child_fd = _open_private_dir(name, parent_fd=root_fd)
    try:
        return _verify_bundle_fd(child_fd, bundle_hash)
    finally:
        os.close(child_fd)


def _entry_exists_in(root_fd: int, name: str) -> bool:
    try:
        os.lstat(name, dir_fd=root_fd)
        return True
    except FileNotFoundError:
        return False


def install_bundle_tar(bundles_root: Path, bundle_hash: str, tar_bytes: bytes) -> Path:
    """Safely install a content-addressed bundle tar under bundles_root and verify 1:1."""
    _validate_hex64(bundle_hash, _LABEL_BUNDLE_HASH)
    _require(len(tar_bytes) <= MAX_BUNDLE_BYTES, _MSG_TAR_LIMIT)
    root_fd = _open_private_dir(bundles_root)
    try:
        final_dir = bundles_root / bundle_hash
        if _entry_exists_in(root_fd, bundle_hash):
            _verify_child_dir(root_fd, bundle_hash, bundle_hash)
            return final_dir

        stage_name = f".stage-{bundle_hash[:12]}-{secrets.token_hex(6)}"
        os.mkdir(stage_name, 0o700, dir_fd=root_fd)
        try:
            stage_fd = _open_private_dir(stage_name, parent_fd=root_fd)
            try:
                _extract_tar_to_stage_fd(stage_fd, tar_bytes)
            finally:
                os.close(stage_fd)
            # Btrfs can list the directory state from when the handle was opened.
            _verify_child_dir(root_fd, stage_name, bundle_hash)
            try:
                os.rename(stage_name, bundle_hash, src_dir_fd=root_fd, dst_dir_fd=root_fd)
            except OSError:
                if _entry_exists_in(root_fd, bundle_hash):
                    _rmtree_fd(root_fd, stage_name)
                    _verify_child_dir(root_fd, bundle_hash, bundle_hash)
                    return final_dir
                raise
        except Exception:
            _rmtree_fd(root_fd, stage_name)
            raise
        _verify_child_dir(root_fd, bundle_hash, bundle_hash)
        return final_dir
    finally:
        os.close(root_fd)


_BOOTSTRAP_TEMPLATE = """\
import base64, errno, hashlib, importlib.abc, importlib.machinery, io, json, os, pathlib, re, secrets, stat, sys, tarfile
sys.dont_write_bytecode = True
BUNDLE_HASH = {bundle_hash!r}
COMMAND = {command!r}
PAYLOAD = json.loads({payload_json!r})
TAR_B64 = {tar_b64!r}
HEX64 = re.compile(r"\\A[0-9a-f]{{64}}\\Z", re.ASCII)
SEG = re.compile(r"\\A[A-Za-z0-9._-]+\\Z", re.ASCII)
DFLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
RFLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
WFLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
MAX_BYTES = {max_bytes}
MAX_FILES = {max_files}
BUNDLE_HOME_RULE = {bundle_home_rule!r}
BUNDLE_DIRECTORY_RULES = {bundle_directory_rules!r}
BUNDLE_PATH_ERROR = {bundle_path_error!r}
INTERNAL_DIR_ERROR = "unsafe dir"
SYSTEM_FAILURE_REASON = "bundle_system_error"
OS_FAILURE_REASONS = {{
    errno.ENOSPC: "bundle_disk_full",
    errno.EDQUOT: "bundle_quota_full",
    errno.EROFS: "bundle_read_only",
    errno.EACCES: "bundle_permission_denied",
    errno.EPERM: "bundle_operation_not_permitted",
}}

def req(ok, msg):
    if not ok:
        raise SystemExit(msg)

def vrel(p):
    req(bool(p) and not p.startswith("/") and "\\\\" not in p, "bad path")
    parts = pathlib.PurePosixPath(p).parts
    req(bool(parts) and all(s not in (".", "..") and SEG.fullmatch(s) for s in parts), "bad path")
    req("/".join(parts) == p, "non-canonical path")
    return parts

def opendir(target, dfd=None, rule=None):
    mask, owner_error, mode_error = (0o077, INTERNAL_DIR_ERROR, INTERNAL_DIR_ERROR) if rule is None else rule
    path_error = INTERNAL_DIR_ERROR if rule is None else BUNDLE_PATH_ERROR
    try:
        fd = os.open(target, DFLAGS, dir_fd=dfd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise SystemExit(path_error) from None
        raise
    try:
        st = os.fstat(fd)
        req(stat.S_ISDIR(st.st_mode), path_error)
        req(st.st_uid == os.geteuid(), owner_error)
        req((stat.S_IMODE(st.st_mode) & mask) == 0, mode_error)
        out, fd = fd, -1
        return out
    finally:
        if fd >= 0:
            os.close(fd)

def ensure_chain_fd(root_fd, steps):
    cur = os.dup(root_fd)
    try:
        for seg, rule in steps:
            try:
                os.mkdir(seg, 0o700, dir_fd=cur)
            except FileExistsError:
                pass
            nxt = opendir(seg, cur, rule)
            os.close(cur)
            cur = nxt
        out, cur = cur, -1
        return out
    finally:
        if cur >= 0:
            os.close(cur)

def rmtree_fd(pfd, name):
    try:
        dfd = os.open(name, DFLAGS, dir_fd=pfd)
    except OSError:
        return
    try:
        for entry in os.listdir(dfd):
            st = os.lstat(entry, dir_fd=dfd)
            if stat.S_ISDIR(st.st_mode):
                rmtree_fd(dfd, entry)
            else:
                os.unlink(entry, dir_fd=dfd)
    except OSError:
        pass
    finally:
        os.close(dfd)
    try:
        os.rmdir(name, dir_fd=pfd)
    except OSError:
        pass

def readreg(dfd, name):
    fd = os.open(name, RFLAGS, dir_fd=dfd)
    try:
        st = os.fstat(fd)
        req(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1 and (stat.S_IMODE(st.st_mode) & 0o077) == 0 and st.st_size <= MAX_BYTES, "unsafe file")
        with os.fdopen(fd, "rb") as h:
            fd = -1
            data = h.read(MAX_BYTES + 1)
        req(len(data) <= MAX_BYTES, "file too large")
        return data
    finally:
        if fd >= 0:
            os.close(fd)

def verify_dir_fd(rfd):
    mbytes = readreg(rfd, "MANIFEST.sha256")
    req(hashlib.sha256(mbytes).hexdigest() == BUNDLE_HASH, "manifest hash mismatch")
    want = {{}}
    for line in mbytes.decode("ascii").splitlines():
        parts = line.split("  ")
        req(len(parts) == 2 and bool(HEX64.fullmatch(parts[0])), "bad manifest line")
        vrel(parts[1])
        req(parts[1] != "MANIFEST.sha256" and parts[1] not in want, "bad manifest entry")
        want[parts[1]] = parts[0]
    req(0 < len(want) <= MAX_FILES, "bad manifest count")
    found, fdirs = {{}}, set()
    def walk(dfd, pref):
        for nm in sorted(os.listdir(dfd)):
            rel = f"{{pref}}/{{nm}}" if pref else nm
            st = os.lstat(nm, dir_fd=dfd)
            req(not stat.S_ISLNK(st.st_mode), "symlink refused")
            if stat.S_ISDIR(st.st_mode):
                fdirs.add(rel)
                sfd = opendir(nm, dfd)
                try:
                    walk(sfd, rel)
                finally:
                    os.close(sfd)
            else:
                found[rel] = readreg(dfd, nm)
    walk(rfd, "")
    wdirs = {{"/".join(pathlib.PurePosixPath(r).parts[:i]) for r in want for i in range(1, len(pathlib.PurePosixPath(r).parts))}}
    req(fdirs == wdirs and set(found) == set(want) | {{"MANIFEST.sha256"}} and found["MANIFEST.sha256"] == mbytes, "bundle drift")
    out = {{}}
    for rel, wh in want.items():
        req(hashlib.sha256(found[rel]).hexdigest() == wh, "file hash mismatch")
        out[rel] = found[rel]
    return out

def verify_child(bfd, name):
    cfd = opendir(name, bfd)
    try:
        return verify_dir_fd(cfd)
    finally:
        os.close(cfd)

def exists_in(bfd, name):
    try:
        os.lstat(name, dir_fd=bfd)
        return True
    except FileNotFoundError:
        return False

def load_bundle(home):
    hfd = opendir(home, rule=BUNDLE_HOME_RULE)
    try:
        bfd = ensure_chain_fd(hfd, BUNDLE_DIRECTORY_RULES)
    finally:
        os.close(hfd)
    try:
        if exists_in(bfd, BUNDLE_HASH):
            files = verify_child(bfd, BUNDLE_HASH)
        else:
            req(TAR_B64 is not None, "bundle not installed")
            tbytes = base64.b64decode(TAR_B64)
            req(len(tbytes) <= MAX_BYTES, "tar too large")
            sname = f".stage-{{BUNDLE_HASH[:12]}}-{{secrets.token_hex(6)}}"
            os.mkdir(sname, 0o700, dir_fd=bfd)
            try:
                sfd = opendir(sname, bfd)
                seen, total = set(), 0
                try:
                    with tarfile.open(fileobj=io.BytesIO(tbytes), mode="r:") as tf:
                        for m in tf:
                            req(len(seen) < MAX_FILES + 1, "too many tar members")
                            req(not m.pax_headers and m.isfile(), "unsafe tar member")
                            parts = vrel(m.name)
                            req(m.name not in seen, "duplicate tar member")
                            seen.add(m.name)
                            total += m.size
                            req(total <= MAX_BYTES, "expanded tar too large")
                            ef = tf.extractfile(m)
                            req(ef is not None, "unreadable tar member")
                            data = ef.read(m.size + 1)
                            req(len(data) == m.size, "truncated tar member")
                            pfd = ensure_chain_fd(sfd, ((seg, None) for seg in parts[:-1]))
                            try:
                                wfd = os.open(parts[-1], WFLAGS, 0o600, dir_fd=pfd)
                                with os.fdopen(wfd, "wb") as h:
                                    h.write(data)
                            finally:
                                os.close(pfd)
                finally:
                    os.close(sfd)
                # Btrfs can list the directory state from when the handle was opened.
                verify_child(bfd, sname)
                try:
                    os.rename(sname, BUNDLE_HASH, src_dir_fd=bfd, dst_dir_fd=bfd)
                except OSError:
                    if exists_in(bfd, BUNDLE_HASH):
                        rmtree_fd(bfd, sname)
                    else:
                        raise
            except BaseException:
                rmtree_fd(bfd, sname)
                raise
            files = verify_child(bfd, BUNDLE_HASH)
    finally:
        os.close(bfd)
    return files

home = pathlib.Path.home()
bdir = home.joinpath(*(seg for seg, _ in BUNDLE_DIRECTORY_RULES), BUNDLE_HASH)
try:
    files = load_bundle(home)
except OSError as exc:
    raise SystemExit(OS_FAILURE_REASONS.get(exc.errno, SYSTEM_FAILURE_REASON)) from None

if COMMAND == "install-bundle":
    sys.stdout.write(json.dumps({{"ok": True, "bundle_hash": BUNDLE_HASH, "files": len(files)}}) + "\\n")
    sys.stdout.flush()
else:
    class MemLoader(importlib.abc.MetaPathFinder, importlib.abc.Loader):
        def _path(self, name):
            base = name.replace(".", "/")
            if f"{{base}}/__init__.py" in files:
                return f"{{base}}/__init__.py", True
            if f"{{base}}.py" in files:
                return f"{{base}}.py", False
            return None, False
        def find_spec(self, name, path, target=None):
            rel, is_pkg = self._path(name)
            if rel is None:
                return None
            return importlib.machinery.ModuleSpec(name, self, is_package=is_pkg)
        def create_module(self, spec):
            return None
        def exec_module(self, mod):
            rel, _ = self._path(mod.__name__)
            exec(compile(files[rel], f"<bundle:{{rel}}>", "exec"), mod.__dict__)
    sys.meta_path.insert(0, MemLoader())
    import oc_remote.worker as _worker
    rc = _worker.run_command(COMMAND, PAYLOAD, bundle_files=files, bundle_dir=bdir)
    raise SystemExit(0 if rc is None else int(rc))
"""


def build_stdin_bootstrap(
    *,
    bundle_hash: str,
    command: str,
    payload: dict[str, object],
    tar_bytes: bytes | None = None,
) -> bytes:
    """Build a single-line shell-neutral Python bootstrap for stdin (exec or control)."""
    _validate_hex64(bundle_hash, _LABEL_BUNDLE_HASH)
    _require(isinstance(command, str) and bool(_CMD_RE.fullmatch(command)), f"invalid command: {command!r}")
    payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True, allow_nan=False)
    tar_b64: str | None = None
    if tar_bytes is not None:
        _require(len(tar_bytes) <= MAX_BUNDLE_BYTES, _MSG_TAR_LIMIT)
        tar_b64 = base64.b64encode(tar_bytes).decode(_ENC_ASCII)
    source = _BOOTSTRAP_TEMPLATE.format(
        bundle_hash=bundle_hash,
        command=command,
        payload_json=payload_json,
        tar_b64=tar_b64,
        max_bytes=MAX_BUNDLE_BYTES,
        max_files=MAX_BUNDLE_FILES,
        bundle_home_rule=BUNDLE_HOME_RULE,
        bundle_directory_rules=BUNDLE_DIRECTORY_RULES,
        bundle_path_error=BUNDLE_PATH_ERROR,
    )
    encoded = base64.urlsafe_b64encode(source.encode("utf-8")).decode(_ENC_ASCII)
    line = f"import base64;exec(base64.urlsafe_b64decode(b'{encoded}'))\n".encode(_ENC_ASCII)
    if tar_bytes is None:
        _require(
            len(line) <= MAX_CONTROL_BOOTSTRAP_BYTES,
            "control bootstrap exceeds 128 KiB readline bound",
        )
    return line
