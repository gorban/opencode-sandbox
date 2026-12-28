"""Hardened outbound push and untrusted return transfers for remote sandboxes."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass
import hashlib
import io
import os
from pathlib import Path
import re
import secrets
import stat
import struct
import tarfile
from typing import BinaryIO
import zlib

MAX_TRANSFER_FILES = 20_000
MAX_TRANSFER_BYTES = 256 * 1024 * 1024
MAX_PATCH_BYTES = 32 * 1024 * 1024
MAX_UNTRACKED_BYTES = 4 * 1024 * 1024
MAX_GZIP_RATIO = 20
MAX_NESTING_DEPTH = 64
EMPTY_TREE_HASH = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

_OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_OPEN_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_CREATE_FILE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
_TMP_DIR = Path("/", "tmp")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)
_HEX32_RE = re.compile(r"^[0-9a-f]{32}\Z", re.ASCII)
_SESSION_ID_RE = re.compile(r"^[0-9a-f]{16,64}\Z", re.ASCII)
_WS_DIR_RE = re.compile(r"^ws-[0-9a-f]{12}\Z", re.ASCII)
_MCS_LEVEL_RE = re.compile(r"^s0:c(\d+),c(\d+)\Z", re.ASCII)
_SAFE_ABS_PATH_RE = re.compile(r"^/[A-Za-z0-9._/@+-]+\Z", re.ASCII)
_HUNK_HDR_RE = re.compile(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")
_BIDI_CHARS = frozenset({
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
    "\u200e", "\u200f", "\u061c",
})
_CHUNK = 65_536
_ERR_PATCH_TOO_LARGE = "patch exceeds maximum byte limit"
_ERR_UNTRACKED_TOO_LARGE = "untracked file listing exceeds maximum byte limit"
_CONTAINER_TMP = os.path.join("/", "tmp")
_CONTAINER_GITDIR = os.path.join(_CONTAINER_TMP, "oc-gitdir")
_PULL_FILES_CONTAINER_SCRIPT = (
    "import os,stat,sys,tarfile\n"
    f"MAX_F={MAX_TRANSFER_FILES};MAX_B={MAX_TRANSFER_BYTES}\n"
    "OPEN_D=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC\n"
    "OPEN_F=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC\n"
    "cnt=[0,0]\n"
    "def walk(dfd,rel,tf):\n"
    " for name in sorted(os.listdir(dfd)):\n"
    "  if name=='.git': continue\n"
    "  st=os.lstat(name,dir_fd=dfd)\n"
    "  p=name if not rel else rel+'/'+name\n"
    "  if stat.S_ISDIR(st.st_mode):\n"
    "   sub=os.open(name,OPEN_D,dir_fd=dfd)\n"
    "   try: walk(sub,p,tf)\n"
    "   finally: os.close(sub)\n"
    "  elif stat.S_ISREG(st.st_mode) and st.st_nlink==1:\n"
    "   fd=os.open(name,OPEN_F,dir_fd=dfd)\n"
    "   try:\n"
    "    fst=os.fstat(fd)\n"
    "    if not stat.S_ISREG(fst.st_mode) or fst.st_nlink!=1: continue\n"
    "    cnt[0]+=1;cnt[1]+=fst.st_size\n"
    "    if cnt[0]>MAX_F or cnt[1]>MAX_B: raise RuntimeError('limit')\n"
    "    ti=tarfile.TarInfo(p);ti.size=fst.st_size;ti.mode=0o600;ti.mtime=0\n"
    "    with os.fdopen(fd,'rb',closefd=False) as fh: tf.addfile(ti,fh)\n"
    "   finally: os.close(fd)\n"
    "root=os.open('/sandbox',OPEN_D)\n"
    "try:\n"
    " with tarfile.open(fileobj=sys.stdout.buffer,mode='w|',format=tarfile.USTAR_FORMAT) as tf: walk(root,'',tf)\n"
    "finally: os.close(root)\n"
)


class TransferError(RuntimeError):
    """Raised when an outbound push or untrusted return transfer is refused."""


@dataclass(frozen=True, slots=True)
class TransferSummary:
    """Summary counters for a completed workspace pack or extraction."""

    file_count: int
    total_bytes: int
    skipped_git_hooks: int = 0


@dataclass(frozen=True, slots=True)
class PatchImportReceipt:
    """Metadata for a validated, atomically stored untrusted patch import."""

    patch_path: Path
    sha256: str
    byte_size: int
    changed_files: tuple[str, ...]
    untracked_files: tuple[str, ...]


def sanitize_printable_ascii(text: str) -> str:
    """Replace any non-printable-ASCII character with '?' for safe terminal display."""
    return "".join(ch if 32 <= ord(ch) <= 126 else "?" for ch in text)


def new_pull_patch_nonce() -> str:
    """Return a fresh 128-bit hex nonce for delimiting pull-patch container stdout."""
    return secrets.token_hex(16)


def make_untracked_sentinel(sentinel_nonce: str) -> bytes:
    """Validate a 32-hex nonce and return the exact binary separator bytes."""
    if not _HEX32_RE.fullmatch(sentinel_nonce):
        raise TransferError("sentinel_nonce must be a 32-hex string")
    return f"\x00__OC_UNTRACKED_{sentinel_nonce}__\x00".encode("ascii")


def encode_pull_patch_frame(patch_bytes: bytes, untracked_bytes: bytes) -> bytes:
    """Length-frame validated pull-patch diff and untracked bytes for binary transport."""
    if len(patch_bytes) > MAX_PATCH_BYTES or len(untracked_bytes) > MAX_UNTRACKED_BYTES:
        raise TransferError("pull-patch frame exceeds byte limits")
    return struct.pack("!II", len(patch_bytes), len(untracked_bytes)) + patch_bytes + untracked_bytes


def decode_pull_patch_frame(
    frame: bytes,
    *,
    max_patch_bytes: int = MAX_PATCH_BYTES,
    max_untracked_bytes: int = MAX_UNTRACKED_BYTES,
) -> tuple[bytes, bytes]:
    """Decode a length-framed pull-patch response strictly without sentinel ambiguity."""
    if len(frame) < 8:
        raise TransferError("truncated pull-patch frame header")
    patch_len, untracked_len = struct.unpack("!II", frame[:8])
    if patch_len > max_patch_bytes:
        raise TransferError(_ERR_PATCH_TOO_LARGE)
    if untracked_len > max_untracked_bytes:
        raise TransferError(_ERR_UNTRACKED_TOO_LARGE)
    if len(frame) != 8 + patch_len + untracked_len:
        raise TransferError("pull-patch frame length mismatch")
    return frame[8:8 + patch_len], frame[8 + patch_len:]


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    offset = 0
    while offset < len(view):
        written = os.write(fd, view[offset:])
        if written <= 0:
            raise TransferError("short write produced zero bytes")
        offset += written


def _rmtree_fd(parent_fd: int, name: str) -> None:
    """Remove a directory tree strictly via dir_fd + O_NOFOLLOW."""
    with suppress(OSError):
        dfd = os.open(name, _OPEN_DIR, dir_fd=parent_fd)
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


def parse_mcs_pair(level: str) -> frozenset[int]:
    """Validate and normalize an SELinux MCS pair 's0:cA,cB' (0..1023, cA != cB)."""
    match = _MCS_LEVEL_RE.fullmatch(level)
    if not match:
        raise TransferError("invalid MCS level format")
    c1, c2 = int(match.group(1)), int(match.group(2))
    if not (0 <= c1 <= 1023 and 0 <= c2 <= 1023) or c1 == c2:
        raise TransferError("MCS category pair out of range or degenerate")
    return frozenset((c1, c2))


def verify_workspace_selinux_label(label: str, expected_mcs_level: str) -> str:
    """Verify a workspace SELinux xattr is container_file_t with the exact expected MCS pair."""
    expected_pair = parse_mcs_pair(expected_mcs_level)
    prefix = "system_u:object_r:container_file_t:"
    if not label.startswith(prefix):
        raise TransferError("workspace SELinux label must be system_u:object_r:container_file_t:<mcs>")
    if parse_mcs_pair(label.removeprefix(prefix)).symmetric_difference(expected_pair):
        raise TransferError("workspace SELinux MCS level does not match agent MCS level")
    return label


def read_workspace_selinux_label(
    workspace_dir: Path,
    *,
    getxattr: Callable[[int, bytes], bytes] = os.getxattr,
) -> str:
    """Read security.selinux xattr from a verified non-symlink workspace directory fd."""
    ws_real = _walk_checked_dir(workspace_dir)
    fd = os.open(ws_real, _OPEN_DIR)
    try:
        raw = getxattr(fd, b"security.selinux")
    except OSError as exc:
        raise TransferError(f"failed to read workspace SELinux label: {exc}") from exc
    finally:
        os.close(fd)
    try:
        label = raw.rstrip(b"\x00").decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TransferError(f"workspace SELinux label is not valid UTF-8: {exc}") from exc
    if not label:
        raise TransferError("workspace SELinux label is empty")
    return label


def _check_ancestor_dir(info: os.stat_result, *, current: Path, is_immediate_parent: bool) -> None:
    euid = os.geteuid()
    mode = stat.S_IMODE(info.st_mode)
    if not stat.S_ISDIR(info.st_mode):
        raise TransferError(f"ancestor is not a directory: {current}")
    is_sticky_tmp = (
        not is_immediate_parent
        and bool(mode & stat.S_ISVTX)
        and (info.st_uid == 0 or (info.st_uid == 65534 and current == _TMP_DIR))
    )
    if info.st_uid not in (0, euid) and not is_sticky_tmp:
        raise TransferError(f"ancestor has unsafe owner: {current}")
    if (mode & 0o022) and not is_sticky_tmp:
        raise TransferError(f"ancestor is group- or world-writable: {current}")


def _walk_dir_components(path: Path, *, allow_root_symlinks: bool) -> None:
    cur = Path("/")
    parts = path.parts[1:]
    last_idx = len(parts) - 1
    for idx, part in enumerate(parts):
        if part in ("", ".", ".."):
            raise TransferError(f"unsafe path segment in {path}")
        cur = cur / part
        try:
            st = os.lstat(cur)
        except OSError as exc:
            raise TransferError(f"missing or inaccessible path component {cur}: {exc}") from exc
        is_last = idx == last_idx
        if stat.S_ISLNK(st.st_mode):
            if is_last or not allow_root_symlinks or st.st_uid != 0:
                raise TransferError(f"user-owned or leaf symlink refused: {cur}")
            resolved = Path(os.path.realpath(cur))
            _walk_dir_components(resolved, allow_root_symlinks=False)
            _check_ancestor_dir(os.lstat(resolved), current=resolved, is_immediate_parent=(idx == last_idx - 1))
        elif not is_last:
            _check_ancestor_dir(st, current=cur, is_immediate_parent=(idx == last_idx - 1))
        elif not stat.S_ISDIR(st.st_mode):
            raise TransferError(f"non-directory target refused: {cur}")


def _walk_checked_dir(path: Path, *, require_private_leaf: bool = False) -> Path:
    """Validate directory ancestors allowing root-owned intermediate symlinks (e.g. /home -> /var/home)."""
    if not path.is_absolute() or len(path.parts) < 2:
        raise TransferError(f"path must be a non-root absolute path: {path}")
    _walk_dir_components(path, allow_root_symlinks=True)
    real_path = Path(os.path.realpath(path))
    st = os.lstat(real_path)
    if require_private_leaf:
        if st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            raise TransferError(f"directory must be user-owned and 0700: {path}")
    elif st.st_uid not in (0, os.geteuid()) or (stat.S_IMODE(st.st_mode) & 0o022) != 0:
        raise TransferError(f"directory has unsafe ownership or write permissions: {path}")
    return real_path


def _is_git_hooks_dir(child_parts: tuple[str, ...]) -> bool:
    if child_parts[-1] != "hooks":
        return False
    if len(child_parts) >= 2 and child_parts[-2] == ".git":
        return True
    return any(child_parts[i:i + 2] == (".git", "modules") for i in range(len(child_parts) - 2))


_ERR_FILE_LIMIT = "outbound workspace exceeds file count limit"


def _pack_regular_file(
    dfd: int,
    name: str,
    child_parts: tuple[str, ...],
    tf: tarfile.TarFile,
    *,
    max_files: int,
    max_bytes: int,
    counters: list[int],
) -> None:
    counters[3] += 1
    if counters[3] > max_files:
        raise TransferError(_ERR_FILE_LIMIT)
    counters[0] += 1
    try:
        fd = os.open(name, _OPEN_FILE, dir_fd=dfd)
    except OSError as exc:
        raise TransferError(f"cannot open regular file during pack {'/'.join(child_parts)}: {exc}") from exc
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_nlink != 1:
            raise TransferError(f"file changed type or link count during pack: {'/'.join(child_parts)}")
        if counters[1] + fst.st_size > max_bytes:
            raise TransferError("outbound workspace exceeds byte limit")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(max_bytes - counters[1] + 1)
    finally:
        os.close(fd)
    if counters[1] + len(data) > max_bytes:
        raise TransferError("outbound workspace exceeds byte limit")
    counters[1] += len(data)
    info = tarfile.TarInfo(name="/".join(child_parts))
    info.size = len(data)
    info.mode = 0o755 if (fst.st_mode & 0o111) else 0o644
    info.uid = 0
    info.gid = 0
    info.mtime = 0
    info.type = tarfile.REGTYPE
    tf.addfile(info, io.BytesIO(data))


def _list_pack_dir(dfd: int, rel_parts: tuple[str, ...]) -> list[str]:
    try:
        return sorted(os.listdir(dfd))
    except OSError as exc:
        where = "/".join(rel_parts) or "."
        raise TransferError(f"cannot list directory during pack {where}: {exc}") from exc


def _pack_subdir(
    dfd: int,
    name: str,
    child_parts: tuple[str, ...],
    tf: tarfile.TarFile,
    *,
    max_files: int,
    max_bytes: int,
    counters: list[int],
) -> None:
    counters[3] += 1
    if counters[3] > max_files:
        raise TransferError(_ERR_FILE_LIMIT)
    try:
        sub_fd = os.open(name, _OPEN_DIR, dir_fd=dfd)
    except OSError as exc:
        raise TransferError(f"cannot open directory during pack {'/'.join(child_parts)}: {exc}") from exc
    try:
        _pack_dir_entries(sub_fd, child_parts, tf, max_files=max_files, max_bytes=max_bytes, counters=counters)
    finally:
        os.close(sub_fd)


def _pack_dir_entries(
    dfd: int,
    rel_parts: tuple[str, ...],
    tf: tarfile.TarFile,
    *,
    max_files: int,
    max_bytes: int,
    counters: list[int],
) -> None:
    for name in _list_pack_dir(dfd, rel_parts):
        child_parts = (*rel_parts, name)
        if len(child_parts) > MAX_NESTING_DEPTH:
            raise TransferError("outbound workspace exceeds maximum nesting depth")
        if _is_git_hooks_dir(child_parts):
            counters[2] += 1
            continue
        try:
            st = os.lstat(name, dir_fd=dfd)
        except OSError as exc:
            raise TransferError(f"cannot stat entry during pack {'/'.join(child_parts)}: {exc}") from exc
        if stat.S_ISDIR(st.st_mode):
            _pack_subdir(dfd, name, child_parts, tf, max_files=max_files, max_bytes=max_bytes, counters=counters)
            continue
        if not stat.S_ISREG(st.st_mode):
            raise TransferError(f"non-regular file refused during outbound push: {'/'.join(child_parts)}")
        if st.st_nlink != 1:
            raise TransferError(f"hardlinked file refused during outbound push: {'/'.join(child_parts)}")
        _pack_regular_file(dfd, name, child_parts, tf, max_files=max_files, max_bytes=max_bytes, counters=counters)


def validate_outbound_workspace(
    subdir: Path,
    *,
    sandbox_root: Path,
) -> Path:
    """Validate an outbound --push-workspace directory locally without packing files."""
    sb_real = _walk_checked_dir(sandbox_root)
    sub_real = _walk_checked_dir(subdir)
    if sub_real == sb_real or not sub_real.is_relative_to(sb_real):
        raise TransferError("outbound workspace must be a strict subdirectory of sandbox_root")
    bridge_dir = sb_real / ".bridge"
    if sub_real == bridge_dir or sub_real.is_relative_to(bridge_dir):
        raise TransferError("outbound workspace must not include .bridge")
    return sub_real


def pack_outbound_workspace(
    subdir: Path,
    *,
    sandbox_root: Path,
    max_files: int = MAX_TRANSFER_FILES,
    max_bytes: int = MAX_TRANSFER_BYTES,
) -> tuple[bytes, TransferSummary]:
    """Pack a trusted sandbox subdirectory into deterministic USTAR tar bytes without running git."""
    sub_real = validate_outbound_workspace(subdir, sandbox_root=sandbox_root)

    buf = io.BytesIO()
    counters = [0, 0, 0, 0]
    root_fd = os.open(sub_real, _OPEN_DIR)
    try:
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            _pack_dir_entries(root_fd, (), tf, max_files=max_files, max_bytes=max_bytes, counters=counters)
    finally:
        os.close(root_fd)
    return buf.getvalue(), TransferSummary(counters[0], counters[1], counters[2])


def _parse_tar_member_parts(raw_name: str, *, is_reg: bool, forbid_dot_git: bool) -> tuple[str, ...]:
    if not raw_name or raw_name.startswith("/") or "\x00" in raw_name:
        raise TransferError(f"unsafe tar member path: {raw_name!r}")
    if is_reg and raw_name.endswith("/"):
        raise TransferError(f"regular file member ends with slash: {raw_name!r}")
    parts = tuple(raw_name.rstrip("/").split("/"))
    if len(parts) > MAX_NESTING_DEPTH:
        raise TransferError(f"tar member exceeds nesting depth limit: {raw_name!r}")
    if any(part in ("", ".", "..") or any(ord(ch) < 32 or ord(ch) == 127 for ch in part) for part in parts):
        raise TransferError(f"unsafe tar member path component: {raw_name!r}")
    if forbid_dot_git and ".git" in parts:
        raise TransferError(f".git entries are forbidden in pulled files: {raw_name!r}")
    return parts


def _validate_tar_member(member: tarfile.TarInfo, seen: set[str], *, forbid_dot_git: bool) -> tuple[str, ...]:
    if member.pax_headers:
        raise TransferError("PAX headers are refused in transfer tar archive")
    if not (member.isreg() or member.isdir()):
        raise TransferError(f"unsupported tar member type refused: {member.name!r}")
    parts = _parse_tar_member_parts(member.name, is_reg=member.isreg(), forbid_dot_git=forbid_dot_git)
    norm = "/".join(parts)
    if norm in seen:
        raise TransferError(f"duplicate tar member refused: {norm!r}")
    seen.add(norm)
    return parts


def _ensure_subdir_nofollow(
    root_fd: int,
    dir_parts: Sequence[str],
    *,
    dir_mode: int,
    entry_budget: list[int],
    max_entries: int,
) -> int:
    cur_fd = os.dup(root_fd)
    try:
        for part in dir_parts:
            try:
                os.mkdir(part, dir_mode, dir_fd=cur_fd)
                entry_budget[0] += 1
                if entry_budget[0] > max_entries:
                    raise TransferError("archive exceeds file and directory entry limit")
            except FileExistsError:
                pass
            nxt_fd = os.open(part, _OPEN_DIR, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt_fd
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise


def _write_tar_regular_file(
    parent_fd: int,
    filename: str,
    src: BinaryIO,
    *,
    file_mode: int,
    remaining_bytes: int,
) -> int:
    out_fd = os.open(filename, _CREATE_FILE, file_mode, dir_fd=parent_fd)
    written = 0
    try:
        os.fchmod(out_fd, file_mode)
        while True:
            chunk = src.read(_CHUNK)
            if not chunk:
                break
            written += len(chunk)
            if written > remaining_bytes:
                raise TransferError("archive exceeds expanded byte limit")
            _write_all(out_fd, chunk)
    finally:
        os.close(out_fd)
    return written


def _resolve_member_mode(member: tarfile.TarInfo, fixed_file_mode: int | None) -> int:
    if fixed_file_mode is not None:
        return fixed_file_mode
    return 0o755 if (member.mode & 0o111) else 0o644


def _extract_regular_member(
    tf: tarfile.TarFile,
    member: tarfile.TarInfo,
    parts: tuple[str, ...],
    root_fd: int,
    *,
    remaining_bytes: int,
    fixed_file_mode: int | None,
    entry_budget: list[int],
    max_entries: int,
) -> int:
    if member.size < 0 or member.size > remaining_bytes:
        raise TransferError("archive exceeds expanded byte limit")
    src = tf.extractfile(member)
    if src is None:
        raise TransferError(f"unreadable tar regular file member: {member.name!r}")
    parent_fd = _ensure_subdir_nofollow(
        root_fd, parts[:-1], dir_mode=0o700, entry_budget=entry_budget, max_entries=max_entries,
    )
    try:
        file_mode = _resolve_member_mode(member, fixed_file_mode)
        return _write_tar_regular_file(parent_fd, parts[-1], src, file_mode=file_mode, remaining_bytes=remaining_bytes)
    finally:
        os.close(parent_fd)


def _extract_tar_into_root_fd(
    stream: io.RawIOBase,
    root_fd: int,
    *,
    max_files: int,
    max_bytes: int,
    forbid_dot_git: bool,
    fixed_file_mode: int | None,
) -> TransferSummary:
    seen: set[str] = set()
    file_count = 0
    total_bytes = 0
    entry_budget = [0]
    try:
        with tarfile.open(fileobj=stream, mode="r|", errorlevel=2) as tf:
            for member in tf:
                if tf.pax_headers:
                    raise TransferError("PAX global headers are refused in transfer tar archive")
                parts = _validate_tar_member(member, seen, forbid_dot_git=forbid_dot_git)
                if member.isdir():
                    dfd = _ensure_subdir_nofollow(
                        root_fd, parts, dir_mode=0o700, entry_budget=entry_budget, max_entries=max_files,
                    )
                    os.close(dfd)
                    continue
                file_count += 1
                entry_budget[0] += 1
                if file_count > max_files or entry_budget[0] > max_files:
                    raise TransferError("archive exceeds file and directory entry limit")
                total_bytes += _extract_regular_member(
                    tf, member, parts, root_fd,
                    remaining_bytes=max_bytes - total_bytes,
                    fixed_file_mode=fixed_file_mode,
                    entry_budget=entry_budget,
                    max_entries=max_files,
                )
    except TransferError:
        raise
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise TransferError(f"failed to extract tar archive: {exc}") from exc
    return TransferSummary(file_count=file_count, total_bytes=total_bytes)


def _create_empty_private_dir_fd(parent_fd: int, dirname: str) -> int:
    os.mkdir(dirname, 0o700, dir_fd=parent_fd)
    root_fd = os.open(dirname, _OPEN_DIR, dir_fd=parent_fd)
    try:
        os.fchmod(root_fd, 0o700)
    except BaseException:
        os.close(root_fd)
        raise
    return root_fd


class _BoundedWireReader(io.RawIOBase):
    """Stream wrapper enforcing a hard pre-decompression wire byte cap."""

    def __init__(self, inner: BinaryIO, max_wire_bytes: int) -> None:
        self._inner = inner
        self._max_wire_bytes = max_wire_bytes
        self.wire_bytes = 0

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        n = _CHUNK if size is None or size < 0 else min(size, _CHUNK)
        data = self._inner.read(n)
        self.wire_bytes += len(data)
        if self.wire_bytes > self._max_wire_bytes:
            raise TransferError("wire stream exceeds maximum byte limit")
        return data


class _BoundedGzipReader(io.RawIOBase):
    """Streaming single-member gzip decompressor enforcing wire cap, expanded cap, and ratio."""

    def __init__(self, wire: _BoundedWireReader, *, max_expanded_bytes: int, max_ratio: int) -> None:
        self._wire = wire
        self._max_expanded = max_expanded_bytes
        self._max_ratio = max_ratio
        self._decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
        self._pending = bytearray()
        self._eof = False
        self.expanded_bytes = 0

    def readable(self) -> bool:
        return True

    def _check_limits(self, added: int) -> None:
        self.expanded_bytes += added
        if self.expanded_bytes > self._max_expanded:
            raise TransferError("decompressed archive exceeds expanded byte limit")
        if self.expanded_bytes > _CHUNK and self.expanded_bytes > self._max_ratio * max(self._wire.wire_bytes, 1):
            raise TransferError("decompressed archive exceeds maximum compression ratio")

    def _finish_stream(self) -> None:
        if self._decomp.unused_data or self._wire.read(1):
            raise TransferError("trailing data after gzip member refused")
        out = self._decomp.flush()
        self._check_limits(len(out))
        self._pending.extend(out)
        self._eof = True

    def read(self, size: int = -1) -> bytes:
        want = _CHUNK if size is None or size < 0 else size
        while len(self._pending) < want and not self._eof:
            if self._decomp.unconsumed_tail:
                out = self._decomp.decompress(self._decomp.unconsumed_tail, want)
                self._check_limits(len(out))
                self._pending.extend(out)
                continue
            if self._decomp.eof:
                self._finish_stream()
                break
            raw = self._wire.read(_CHUNK)
            if not raw:
                raise TransferError("truncated gzip stream")
            try:
                out = self._decomp.decompress(raw, want)
            except zlib.error as exc:
                raise TransferError(f"corrupt gzip stream: {exc}") from exc
            self._check_limits(len(out))
            self._pending.extend(out)
        chunk = bytes(self._pending[:want])
        del self._pending[:want]
        return chunk

    def verify_eof(self) -> None:
        """Drain any remaining decompressed padding and enforce strict single-member gzip EOF."""
        while not self._eof:
            self.read(_CHUNK)


def _open_empty_prepared_workspace_fd(workspace_dir: Path) -> int:
    ws_real = _walk_checked_dir(workspace_dir, require_private_leaf=True)
    if not _WS_DIR_RE.fullmatch(ws_real.name):
        raise TransferError("workspace_dir name must match ws-<12 hex>")
    parent_fd = os.open(ws_real.parent, _OPEN_DIR)
    try:
        ws_fd = os.open(ws_real.name, _OPEN_DIR, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)
    try:
        st = os.fstat(ws_fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
            raise TransferError("prepared workspace must be owned by current user with mode 0700")
        if os.listdir(ws_fd):
            raise TransferError("prepared workspace must be empty before push")
        return ws_fd
    except BaseException:
        os.close(ws_fd)
        raise


def extract_into_prepared_workspace(
    tar_stream: BinaryIO,
    *,
    workspace_dir: Path,
    max_files: int = MAX_TRANSFER_FILES,
    max_bytes: int = MAX_TRANSFER_BYTES,
) -> TransferSummary:
    """Extract an outbound workspace tar into an existing verified empty 0700 ws-<12 hex> dir."""
    ws_fd = _open_empty_prepared_workspace_fd(workspace_dir)
    wire = _BoundedWireReader(tar_stream, max_bytes + 8 * 1024 * 1024)
    try:
        return _extract_tar_into_root_fd(
            wire,
            ws_fd,
            max_files=max_files,
            max_bytes=max_bytes,
            forbid_dot_git=False,
            fixed_file_mode=None,
        )
    finally:
        os.close(ws_fd)


def _validate_safe_abs_path(value: str, label: str) -> str:
    if not _SAFE_ABS_PATH_RE.fullmatch(value) or ".." in Path(value).parts:
        raise TransferError(f"invalid {label}")
    return value


def _validate_throwaway_container_args(
    *,
    podman_bin: str,
    agent_image_id: str,
    seccomp_path: str,
    agent_mcs_level: str,
    workspace_dir: Path,
    workspace_label: str,
) -> list[str]:
    _validate_safe_abs_path(podman_bin, "podman_bin path")
    if not _HEX64_RE.fullmatch(agent_image_id):
        raise TransferError("agent_image_id must be a 64-hex image ID")
    _validate_safe_abs_path(seccomp_path, "seccomp_path")
    verify_workspace_selinux_label(workspace_label, agent_mcs_level)
    ws_text = _validate_safe_abs_path(str(workspace_dir), "workspace_dir")
    return [
        podman_bin, "run", "--rm", "--pull=never",
        "--network=none",
        "--http-proxy=false",
        "--image-volume=ignore",
        "--restart=no",
        "--ipc=private",
        "--pid=private",
        "--cgroupns=private",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--security-opt", f"seccomp={seccomp_path}",
        "--security-opt", f"label=level:{agent_mcs_level}",
        "--ulimit", "core=0",
        "--read-only",
        "--pids-limit=64",
        "--memory=256m",
        "--memory-swap=256m",
        "-v", f"{ws_text}:/sandbox:ro,rprivate,nosuid,nodev,noexec",
    ]


def build_pull_patch_container_argv(
    *,
    podman_bin: str,
    agent_image_id: str,
    seccomp_path: str,
    agent_mcs_level: str,
    workspace_dir: Path,
    workspace_label: str,
    sentinel_nonce: str,
) -> list[str]:
    """Build hardened throwaway :ro container argv (no :Z, isolated empty git config)."""
    make_untracked_sentinel(sentinel_nonce)
    base = _validate_throwaway_container_args(
        podman_bin=podman_bin,
        agent_image_id=agent_image_id,
        seccomp_path=seccomp_path,
        agent_mcs_level=agent_mcs_level,
        workspace_dir=workspace_dir,
        workspace_label=workspace_label,
    )
    # Build an isolated git-dir in tmpfs referencing only non-config metadata so agent-writable
    # /sandbox/.git/config, /sandbox/.git/info/attributes, and /sandbox/.git/commondir are NEVER parsed by git.
    # Refuse symlinked/missing .git and any commondir (git reads config from commondir).
    git_cmd = (
        "set -eu; "
        "if [ ! -d /sandbox/.git ] || [ -L /sandbox/.git ]; then echo 'missing or unsafe .git directory' >&2; exit 1; fi; "
        "if [ -e /sandbox/.git/commondir ] || [ -L /sandbox/.git/commondir ]; then echo 'git commondir unsupported' >&2; exit 1; fi; "
        f"GD={_CONTAINER_GITDIR}; mkdir -m 0700 -p \"$GD\"; : > \"$GD/config\"; "
        "if [ -f /sandbox/.git/HEAD ] && [ ! -L /sandbox/.git/HEAD ]; then cp /sandbox/.git/HEAD \"$GD/HEAD\"; fi; "
        "for e in objects refs packed-refs index; do "
        "if [ -e \"/sandbox/.git/$e\" ] && [ ! -L \"/sandbox/.git/$e\" ]; then ln -s \"/sandbox/.git/$e\" \"$GD/$e\"; fi; "
        "done; "
        "G='git --git-dir='\"$GD\"' --work-tree=/sandbox -c core.attributesFile=/dev/null "
        "-c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.pager=cat "
        "-c diff.external= -c protocol.allow=never -c safe.directory=/sandbox'; "
        "if $G rev-parse --verify -q HEAD >/dev/null 2>&1; then "
        "$G diff --no-ext-diff --no-textconv HEAD; "
        f"else $G diff --no-ext-diff --no-textconv {EMPTY_TREE_HASH}; fi; "
        f"printf '\\0__OC_UNTRACKED_{sentinel_nonce}__\\0'; "
        "$G status --porcelain=v1 -z -uall"
    )
    return [
        *base,
        "--tmpfs", f"{_CONTAINER_TMP}:rw,noexec,nosuid,nodev,size=16m",
        "--timeout=30",
        "-e", "GIT_CONFIG_NOSYSTEM=1",
        "-e", "GIT_CONFIG_GLOBAL=/dev/null",
        "--entrypoint", "/bin/sh",
        agent_image_id,
        "-c", git_cmd,
    ]


def build_pull_files_container_argv(
    *,
    podman_bin: str,
    agent_image_id: str,
    seccomp_path: str,
    agent_mcs_level: str,
    workspace_dir: Path,
    workspace_label: str,
) -> list[str]:
    """Build hardened throwaway :ro container argv (no :Z) packing regular files without .git."""
    base = _validate_throwaway_container_args(
        podman_bin=podman_bin,
        agent_image_id=agent_image_id,
        seccomp_path=seccomp_path,
        agent_mcs_level=agent_mcs_level,
        workspace_dir=workspace_dir,
        workspace_label=workspace_label,
    )
    return [
        *base,
        "--timeout=60",
        "--entrypoint", "/usr/bin/python3",
        agent_image_id,
        "-IBS", "-c", _PULL_FILES_CONTAINER_SCRIPT,
    ]


def split_pull_patch_output(
    raw: bytes,
    *,
    sentinel_nonce: str,
    max_patch_bytes: int = MAX_PATCH_BYTES,
    max_untracked_bytes: int = MAX_UNTRACKED_BYTES,
) -> tuple[bytes, bytes]:
    """Split raw pull-patch container stdout requiring exact single occurrence of random sentinel."""
    sentinel = make_untracked_sentinel(sentinel_nonce)
    if raw.count(sentinel) != 1:
        raise TransferError("pull-patch stream must contain exact single untracked separator")
    idx = raw.index(sentinel)
    patch_bytes = raw[:idx]
    untracked_bytes = raw[idx + len(sentinel):]
    if len(patch_bytes) > max_patch_bytes:
        raise TransferError(_ERR_PATCH_TOO_LARGE)
    if len(untracked_bytes) > max_untracked_bytes:
        raise TransferError(_ERR_UNTRACKED_TOO_LARGE)
    return patch_bytes, untracked_bytes


def _advance_hunk_counters(line: str, old_rem: int, new_rem: int) -> tuple[int, int]:
    if line.startswith(" "):
        return max(0, old_rem - 1), max(0, new_rem - 1)
    if line.startswith("-"):
        return max(0, old_rem - 1), new_rem
    if line.startswith("+"):
        return old_rem, max(0, new_rem - 1)
    return old_rem, new_rem


def _parse_hunk_header(line: str) -> tuple[int, int] | None:
    hunk = _HUNK_HDR_RE.match(line)
    if not hunk:
        return None
    old_c = int(hunk.group(1)) if hunk.group(1) is not None else 1
    new_c = int(hunk.group(2)) if hunk.group(2) is not None else 1
    return old_c, new_c


def _parse_changed_files(patch_text: str) -> tuple[str, ...]:
    """Parse changed/added/deleted filenames from diff headers while ignoring hunk bodies."""
    names: list[str] = []
    old_rem = 0
    new_rem = 0
    pending_old: str | None = None
    for line in patch_text.splitlines():
        if old_rem > 0 or new_rem > 0:
            old_rem, new_rem = _advance_hunk_counters(line, old_rem, new_rem)
            continue
        counts = _parse_hunk_header(line)
        if counts is not None:
            old_rem, new_rem = counts
            continue
        if line.startswith("--- a/"):
            pending_old = sanitize_printable_ascii(line[6:])
        elif line.startswith("+++ b/"):
            names.append(sanitize_printable_ascii(line[6:]))
            pending_old = None
        elif line == "+++ /dev/null" and pending_old is not None:
            names.append(pending_old)
            pending_old = None
    return tuple(dict.fromkeys(names))


def _parse_untracked_porcelain_z(raw: bytes) -> tuple[str, ...]:
    """Parse git status --porcelain=v1 -z skipping the second NUL path of R/C rename/copy records."""
    entries = raw.split(b"\x00")
    untracked: list[str] = []
    idx = 0
    while idx < len(entries):
        entry = entries[idx]
        if len(entry) >= 3 and (entry[0:1] in (b"R", b"C") or entry[1:2] in (b"R", b"C")):
            idx += 2
            continue
        if entry.startswith(b"?? "):
            untracked.append(sanitize_printable_ascii(entry[3:].decode("utf-8", errors="replace")))
        idx += 1
    return tuple(untracked)


def _validate_patch_text(patch_bytes: bytes, *, max_bytes: int) -> str:
    if len(patch_bytes) > max_bytes:
        raise TransferError(_ERR_PATCH_TOO_LARGE)
    if b"\x00" in patch_bytes:
        raise TransferError("patch contains NUL byte")
    try:
        patch_text = patch_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TransferError(f"patch is not valid UTF-8: {exc}") from exc
    for ch in patch_text:
        code = ord(ch)
        if ch in _BIDI_CHARS:
            raise TransferError("patch contains forbidden Unicode bidirectional control character")
        if (code < 32 and ch not in ("\n", "\t")) or 127 <= code <= 159:
            raise TransferError("patch contains forbidden control character")
    return patch_text


def _open_owned_session_dir(imp_real: Path, session_id: str) -> tuple[Path, int]:
    imp_fd = os.open(imp_real, _OPEN_DIR)
    try:
        imp_st = os.fstat(imp_fd)
        if imp_st.st_uid != os.geteuid() or (stat.S_IMODE(imp_st.st_mode) & 0o077) != 0:
            raise TransferError("imports_root must be user-owned and 0700")
        try:
            os.mkdir(session_id, 0o700, dir_fd=imp_fd)
        except FileExistsError:
            pass
        sess_fd = os.open(session_id, _OPEN_DIR, dir_fd=imp_fd)
    except TransferError:
        raise
    except OSError as exc:
        raise TransferError(f"session import directory unusable: {exc}") from exc
    finally:
        os.close(imp_fd)
    st = os.fstat(sess_fd)
    if st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
        os.close(sess_fd)
        raise TransferError("session import directory must be user-owned and 0700")
    return imp_real / session_id, sess_fd


def validate_and_store_patch(
    patch_bytes: bytes,
    *,
    untracked_nul_bytes: bytes,
    imports_root: Path,
    session_id: str,
    sandbox_root: Path,
    max_bytes: int = MAX_PATCH_BYTES,
    max_untracked_bytes: int = MAX_UNTRACKED_BYTES,
) -> PatchImportReceipt:
    """Validate an untrusted patch stream and store it atomically as 0600 without applying it."""
    if not _SESSION_ID_RE.fullmatch(session_id):
        raise TransferError("invalid session_id")
    if len(untracked_nul_bytes) > max_untracked_bytes:
        raise TransferError(_ERR_UNTRACKED_TOO_LARGE)
    patch_text = _validate_patch_text(patch_bytes, max_bytes=max_bytes)

    sb_real = _walk_checked_dir(sandbox_root)
    imp_real = _walk_checked_dir(imports_root, require_private_leaf=True)
    if imp_real == sb_real or imp_real.is_relative_to(sb_real):
        raise TransferError("imports_root must not reside inside sandbox_root")

    sess_dir, sess_fd = _open_owned_session_dir(imp_real, session_id)
    filename = f"{secrets.token_hex(16)}.patch"
    try:
        fd = os.open(filename, _CREATE_FILE, 0o600, dir_fd=sess_fd)
        try:
            os.fchmod(fd, 0o600)
            _write_all(fd, patch_bytes)
            os.fsync(fd)
        except BaseException:
            os.close(fd)
            os.unlink(filename, dir_fd=sess_fd)
            raise
        os.close(fd)
    finally:
        os.close(sess_fd)

    return PatchImportReceipt(
        patch_path=sess_dir / filename,
        sha256=hashlib.sha256(patch_bytes).hexdigest(),
        byte_size=len(patch_bytes),
        changed_files=_parse_changed_files(patch_text),
        untracked_files=_parse_untracked_porcelain_z(untracked_nul_bytes),
    )


def default_forbidden_pull_dest_roots(
    *,
    home_dir: Path,
    script_dir: Path,
    sandbox_root: Path,
) -> tuple[Path, ...]:
    """Return the standard workstation paths forbidden as pull-files --dest targets."""
    return (
        script_dir,
        home_dir / "code" / "opencode-sandbox",
        sandbox_root / ".bridge",
        home_dir / ".ssh",
        home_dir / ".gnupg",
        home_dir / ".config",
        home_dir / ".local",
    )


def _check_home_and_forbidden(target: Path, *, home_dir: Path, forbidden_roots: Sequence[Path]) -> None:
    home_variants = dict.fromkeys((home_dir, home_dir.resolve()))
    for home_cand in home_variants:
        if target == home_cand:
            raise TransferError("pull-files --dest must not be HOME root")
        if target.is_relative_to(home_cand):
            first_rel = target.relative_to(home_cand).parts[0]
            if first_rel.startswith("."):
                raise TransferError("pull-files --dest must not target a dot-path under HOME")
    for forbidden in forbidden_roots:
        for forb_cand in dict.fromkeys((forbidden, forbidden.resolve())):
            if target == forb_cand or target.is_relative_to(forb_cand) or forb_cand.is_relative_to(target):
                raise TransferError(f"pull-files --dest overlaps forbidden root: {forbidden}")


def validate_pull_files_dest(
    dest: Path,
    *,
    home_dir: Path,
    forbidden_roots: Sequence[Path],
) -> Path:
    """Validate that pull-files --dest is a new, safe, non-dot, non-forbidden workstation path."""
    if not dest.is_absolute():
        raise TransferError("pull-files --dest must be an absolute path")
    if any(part in ("..", ".") for part in dest.parts[1:]):
        raise TransferError("pull-files --dest must be normalized without '.' or '..'")
    if not dest.name or any(ord(ch) < 32 or ord(ch) == 127 for ch in dest.name):
        raise TransferError("pull-files --dest has an invalid target directory name")
    if dest.exists() or dest.is_symlink():
        raise TransferError("pull-files --dest must not already exist")
    parent_real = _walk_checked_dir(dest.parent)
    target = parent_real / dest.name
    _check_home_and_forbidden(target, home_dir=home_dir, forbidden_roots=forbidden_roots)
    return target


def extract_pulled_files(
    wire_stream: BinaryIO,
    *,
    dest: Path,
    home_dir: Path,
    forbidden_roots: Sequence[Path],
    compressed: bool = False,
    max_wire_bytes: int = MAX_TRANSFER_BYTES,
    max_expanded_bytes: int = MAX_TRANSFER_BYTES,
    max_files: int = MAX_TRANSFER_FILES,
    max_ratio: int = MAX_GZIP_RATIO,
) -> TransferSummary:
    """Safely extract untrusted pulled files into a brand-new 0700 directory (files 0600, no .git)."""
    target = validate_pull_files_dest(dest, home_dir=home_dir, forbidden_roots=forbidden_roots)
    parent_fd = os.open(target.parent, _OPEN_DIR)
    try:
        root_fd = _create_empty_private_dir_fd(parent_fd, target.name)
        wire = _BoundedWireReader(wire_stream, max_wire_bytes)
        gz_reader = _BoundedGzipReader(wire, max_expanded_bytes=max_expanded_bytes, max_ratio=max_ratio) if compressed else None
        stream: io.RawIOBase = gz_reader if gz_reader is not None else wire
        try:
            summary = _extract_tar_into_root_fd(
                stream,
                root_fd,
                max_files=max_files,
                max_bytes=max_expanded_bytes,
                forbid_dot_git=True,
                fixed_file_mode=0o600,
            )
            if gz_reader is not None:
                gz_reader.verify_eof()
        except BaseException:
            os.close(root_fd)
            _rmtree_fd(parent_fd, target.name)
            raise
        os.close(root_fd)
        return summary
    finally:
        os.close(parent_fd)
