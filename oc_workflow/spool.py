"""Immutable host-trusted $STATE/inbox-spool/ helpers, UTF-8 paging, and click-time verification."""

from collections.abc import Mapping
import ctypes
from dataclasses import dataclass
import errno
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
from typing import Any

from oc_workflow.canonical import (
    HEX_SHA256_RE,
    INBOX_ARTIFACT_DIGEST_DOMAIN,
    REPO_ID_RE,
    canonical_json_bytes,
    check_no_control_or_bidi,
    domain_sha256,
    require_strict_int,
)
from oc_workflow.errors import (
    ERR_EMPTY_DIFF_NO_CHANGES,
    ERR_PROBE_DIFF_TOO_LARGE,
    ERR_TARGET_CHANGED,
    WorkflowSchemaError,
    WorkspaceProbeError,
)
from oc_workflow.staging import open_trusted_dir_nofollow

MAX_PROBE_DIFF_BYTES = 4 * 1024 * 1024
MAX_DASHBOARD_ARTIFACT_BYTES = 256 * 1024
EVIDENCE_PAGE_BYTES = 16 * 1024
MAX_APPROVABLE_PAGES = 16
MAX_RESOLUTION_NOTE_BYTES = 2048
MAX_VERIFY_OUTPUT_BYTES = 8 * 1024

_DIFF_FILENAME = "base_diff.patch"
_VERIFY_FILENAME = "verify_evidence.json"
_MANIFEST_FILENAME = "manifest.json"
_INBOX_SPOOL_DIRNAME = "inbox-spool"
_GATES_DIRNAME = "gates"
_UTF8_ENCODING = "utf-8"
_STAGE_PREFIX = ".tmp-"
_PROVENANCE_WORKER = "worker_influenced_evidence"
_READ_CHUNK_BYTES = 65536
_RENAME_NOREPLACE = 1

_KEY_BASE_COMMIT_SHA = "base_commit_sha"
_KEY_COMMIT_SHA = "commit_sha"
_KEY_DIFF_DIGEST = "diff_digest"
_KEY_DIFF_SIZE_BYTES = "diff_size_bytes"
_KEY_DIFF_TOO_LARGE = "diff_too_large_for_dashboard"
_KEY_ITEM_ID = "item_id"
_KEY_REPO_ID = "repo_id"
_KEY_RUN_ID = "run_id"
_KEY_TREE_OID = "tree_oid"
_KEY_VERIFY_DIGEST = "verify_evidence_digest"

GATE_SPOOL_FILE_CAPS: Mapping[str, int] = {
    _DIFF_FILENAME: MAX_PROBE_DIFF_BYTES,
    _VERIFY_FILENAME: 64 * 1024,
    _MANIFEST_FILENAME: 64 * 1024,
}
GATE_SPOOL_FILES = frozenset(GATE_SPOOL_FILE_CAPS.keys())

EXPECTED_MANIFEST_KEYS = frozenset(
    {
        _KEY_BASE_COMMIT_SHA,
        _KEY_COMMIT_SHA,
        _KEY_DIFF_DIGEST,
        _KEY_DIFF_SIZE_BYTES,
        _KEY_DIFF_TOO_LARGE,
        _KEY_ITEM_ID,
        _KEY_REPO_ID,
        _KEY_RUN_ID,
        _KEY_TREE_OID,
        _KEY_VERIFY_DIGEST,
    }
)

HEX_OID_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?\Z")
GATE_ITEM_ID_RE = re.compile(r"^gate_[0-9a-f]{24}\Z")
SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")

_LIBC: ctypes.CDLL | None = None
_SPOOL_META_ERR = "SPOOL_BAD_FILE_META"
_SPOOL_MANIFEST_ERR = "SPOOL_MANIFEST_INVALID"
_SPOOL_DIR_ERR = "SPOOL_BAD_DIR_META"
_SPOOL_EXISTS_ERR = "SPOOL_ALREADY_EXISTS"
_SPOOL_TOO_LARGE_ERR = "SPOOL_FILE_TOO_LARGE"
_SPOOL_SLUG_ERR = "INVALID_SPOOL_SLUG"
_VERIFY_INVALID_ERR = "INVALID_VERIFY_EVIDENCE"
_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_CREATE_EXCL_FLAGS = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC

FileStatTuple = tuple[int, int, int, int, int, int, int, int]
DirStatTuple = tuple[int, int, int, int, int]


@dataclass(frozen=True, slots=True)
class ProbeSnapshotResult:
    """Verified git commit, tree OID, and raw base-relative diff returned by WorkspaceProbe."""

    base_commit_sha: str
    commit_sha: str
    tree_oid: str
    diff_bytes: bytes


@dataclass(frozen=True, slots=True)
class VerifyEvidence:
    """Base-ref pinned verification evidence tagged strictly as worker-influenced."""

    exit_code: int
    passed: bool
    base_commit_sha: str
    candidate_commit_sha: str
    candidate_tree_oid: str
    output_excerpt: str
    provenance: str = _PROVENANCE_WORKER

    def to_dict(self) -> dict[str, Any]:
        return {
            _KEY_BASE_COMMIT_SHA: self.base_commit_sha,
            "candidate_commit_sha": self.candidate_commit_sha,
            "candidate_tree_oid": self.candidate_tree_oid,
            "exit_code": self.exit_code,
            "output_excerpt": self.output_excerpt,
            "passed": self.passed,
            "provenance": self.provenance,
        }


@dataclass(frozen=True, slots=True)
class SpoolPinRecord:
    """Immutable host pin record returned by publish_gate_spool / prepare_gate_spool."""

    spool_relpath: str
    repo_id: str
    base_commit_sha: str
    commit_sha: str
    tree_oid: str
    diff_digest: str
    diff_size_bytes: int
    total_pages: int
    artifact_digest: str
    verify_evidence_digest: str
    diff_too_large_for_dashboard: bool


@dataclass(frozen=True, slots=True)
class SpoolVerificationStamp:
    """Pre-transaction spool digest plus full inode/ctime metadata for in-txn TOCTOU checks."""

    artifact_digest: str
    dir_stat: DirStatTuple
    file_stats: Mapping[str, FileStatTuple]
    manifest: Mapping[str, Any]
    diff_bytes: bytes
    total_pages: int


def _ascii_digest_equal(left: object, right: str) -> bool:
    return (
        type(left) is str
        and left.isascii()
        and right.isascii()
        and hmac.compare_digest(left, right)
    )


def validate_safe_slug(value: str, *, label: str = "slug") -> str:
    """Validate a single-segment host path component (rejects '..', '/', '\\', NUL)."""
    if type(value) is not str or not SAFE_SLUG_RE.match(value) or ".." in value:
        raise WorkspaceProbeError(_SPOOL_SLUG_ERR, f"Invalid {label}: {value!r}")
    return value


def validate_gate_item_id(item_id: str) -> str:
    """Validate deterministic gate_<24-hex> item identifier."""
    if type(item_id) is not str or not GATE_ITEM_ID_RE.match(item_id):
        raise WorkspaceProbeError("INVALID_GATE_ITEM_ID", f"Invalid gate item_id: {item_id!r}")
    return item_id


def validate_git_oid(oid: str, *, label: str) -> str:
    """Validate lowercase 40-hex (SHA-1) or 64-hex (SHA-256) git object ID."""
    if type(oid) is not str or not HEX_OID_RE.match(oid):
        raise WorkspaceProbeError(f"INVALID_PROBE_OID:{label}", f"Invalid git OID for {label}")
    return oid


def _utf8_seq_len(lead_byte: int) -> int:
    if lead_byte < 0x80:
        return 1
    if 0xC2 <= lead_byte <= 0xDF:
        return 2
    if 0xE0 <= lead_byte <= 0xEF:
        return 3
    if 0xF0 <= lead_byte <= 0xF4:
        return 4
    return 0


def _adjust_utf8_cut(raw_bytes: bytes, pos: int, cut: int) -> int:
    """Step back at most 3 bytes only if cut splits a valid complete multi-byte UTF-8 sequence."""
    if cut >= len(raw_bytes) or (raw_bytes[cut] & 0xC0) != 0x80:
        return cut
    scan_floor = max(pos, cut - 3)
    for idx in range(cut - 1, scan_floor - 1, -1):
        lead = raw_bytes[idx]
        if (lead & 0xC0) == 0x80:
            continue
        seq_len = _utf8_seq_len(lead)
        if seq_len <= 1 or idx <= pos or idx + seq_len <= cut or idx + seq_len > len(raw_bytes):
            return cut
        try:
            raw_bytes[idx : idx + seq_len].decode(_UTF8_ENCODING)
        except UnicodeDecodeError:
            return cut
        return idx
    return cut


def partition_utf8_pages(
    raw_bytes: bytes,
    page_bytes: int = EVIDENCE_PAGE_BYTES,
) -> tuple[bytes, ...]:
    """Slice raw bytes into <= page_bytes pages without splitting multi-byte UTF-8 codepoints."""
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise WorkspaceProbeError("INVALID_DIFF_BYTES", "raw_bytes must be bytes")
    data = bytes(raw_bytes)
    if not data:
        raise WorkspaceProbeError(ERR_EMPTY_DIFF_NO_CHANGES, "Diff payload is empty")
    require_strict_int(page_bytes, label="page_bytes", min_value=4)
    pages: list[bytes] = []
    pos = 0
    total = len(data)
    while pos < total:
        raw_cut = min(pos + page_bytes, total)
        cut = _adjust_utf8_cut(data, pos, raw_cut)
        if cut <= pos:
            cut = raw_cut
        pages.append(data[pos:cut])
        pos = cut
    return tuple(pages)


def _get_libc() -> ctypes.CDLL:
    global _LIBC
    if _LIBC is None:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.renameat2.argtypes = [
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_uint,
        ]
        libc.renameat2.restype = ctypes.c_int
        _LIBC = libc
    return _LIBC


def _validate_single_segment(name: str, *, label: str) -> str:
    if (
        type(name) is not str
        or not name
        or name in (".", "..")
        or "/" in name
        or "\\" in name
        or "\x00" in name
    ):
        raise WorkspaceProbeError(_SPOOL_SLUG_ERR, f"Invalid {label}: {name!r}")
    try:
        encoded = name.encode(_UTF8_ENCODING)
    except UnicodeEncodeError as exc:
        raise WorkspaceProbeError(_SPOOL_SLUG_ERR, f"Invalid UTF-8 in {label}") from exc
    if len(encoded) > 255:
        raise WorkspaceProbeError(_SPOOL_SLUG_ERR, f"{label} exceeds 255 bytes")
    return name


def rename_noreplace(parent_fd: int, src_name: str, dst_name: str) -> None:
    """Atomically rename src_name -> dst_name inside parent_fd via renameat2(RENAME_NOREPLACE)."""
    require_strict_int(parent_fd, label="parent_fd", min_value=0)
    _validate_single_segment(src_name, label="src_name")
    _validate_single_segment(dst_name, label="dst_name")
    libc = _get_libc()
    ctypes.set_errno(0)
    rc = libc.renameat2(
        parent_fd,
        os.fsencode(src_name),
        parent_fd,
        os.fsencode(dst_name),
        _RENAME_NOREPLACE,
    )
    if rc == 0:
        return
    err = ctypes.get_errno()
    if err in (errno.EEXIST, errno.ENOTEMPTY):
        raise WorkspaceProbeError(_SPOOL_EXISTS_ERR, f"Target {dst_name!r} already exists")
    raise OSError(err, os.strerror(err), src_name, None, dst_name)


def read_exact_bounded(fd: int, cap: int) -> bytes:
    """Read an entire regular file from fd, failing closed if it exceeds cap bytes."""
    require_strict_int(cap, label="cap", min_value=1)
    chunks: list[bytes] = []
    total = 0
    while True:
        remaining = (cap + 1) - total
        chunk = os.read(fd, min(_READ_CHUNK_BYTES, remaining))
        if not chunk:
            break
        total += len(chunk)
        if total > cap:
            raise WorkspaceProbeError(_SPOOL_TOO_LARGE_ERR, f"File exceeds cap of {cap} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise WorkspaceProbeError("SPOOL_SHORT_WRITE", "Short write while staging spool file")
        written += n


def write_exclusive_readonly(dir_fd: int, name: str, data: bytes) -> None:
    """Write a brand-new regular file inside dir_fd, lock mode to 0o400, and fsync it."""
    validate_safe_slug(name, label="filename")
    fd = os.open(name, _CREATE_EXCL_FLAGS, 0o600, dir_fd=dir_fd)
    try:
        _write_all(fd, data)
        os.fchmod(fd, 0o400)
        os.fsync(fd)
    finally:
        os.close(fd)


def open_verified_dir_fd(
    parent_fd: int,
    name: str,
    *,
    expected_uid: int,
    required_mode: int | None = None,
    max_mode_mask: int = 0o077,
) -> int:
    """Open subdir via O_NOFOLLOW|O_DIRECTORY and verify owner, type, and permissions."""
    _validate_single_segment(name, label="dirname")
    try:
        sub_fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
    except OSError as exc:
        raise WorkspaceProbeError(_SPOOL_DIR_ERR, f"Cannot open dir {name!r}: {exc}") from exc
    try:
        st = os.fstat(sub_fd)
        mode = stat.S_IMODE(st.st_mode)
        bad_mode = (
            (required_mode is not None and mode != required_mode)
            or (required_mode is None and (mode & (max_mode_mask | 0o7000)) != 0)
        )
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != expected_uid or bad_mode:
            raise WorkspaceProbeError(
                _SPOOL_DIR_ERR, f"Dir {name!r} has invalid owner or mode {oct(mode)}"
            )
    except Exception:
        os.close(sub_fd)
        raise
    return sub_fd


def ensure_subdir_fd_fsync(parent_fd: int, name: str, *, expected_uid: int) -> int:
    """Create 0o700 subdir if missing, fsync parent_fd when created, and return verified dir_fd."""
    validate_safe_slug(name, label="dirname")
    created = False
    try:
        os.mkdir(name, 0o700, dir_fd=parent_fd)
        created = True
    except FileExistsError:
        created = False
    if created:
        os.fsync(parent_fd)
    return open_verified_dir_fd(parent_fd, name, expected_uid=expected_uid, max_mode_mask=0o077)


def _is_valid_stage_dir_name(stage_name: object) -> bool:
    if type(stage_name) is not str or not stage_name.startswith(_STAGE_PREFIX):
        return False
    if ".." in stage_name or "/" in stage_name or "\\" in stage_name or "\x00" in stage_name:
        return False
    try:
        return len(stage_name.encode(_UTF8_ENCODING)) <= 255
    except UnicodeEncodeError:
        return False


def cleanup_stage_dir(parent_fd: int, stage_name: str) -> bool:
    """Best-effort descriptor-anchored removal of an unpublished .tmp-* staging directory."""
    if type(parent_fd) is not int or parent_fd < 0 or not _is_valid_stage_dir_name(stage_name):
        return False
    try:
        stage_fd = os.open(stage_name, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
    except OSError:
        return False
    try:
        st = os.fstat(stage_fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
            return False
        os.fchmod(stage_fd, 0o700)
        entries = os.listdir(stage_fd)
        for entry in entries:
            try:
                os.unlink(entry, dir_fd=stage_fd)
            except OSError:
                pass
    except OSError:
        return False
    finally:
        os.close(stage_fd)
    try:
        os.rmdir(stage_name, dir_fd=parent_fd)
        return True
    except OSError:
        return False


def _file_stat_tuple(st: os.stat_result) -> FileStatTuple:
    return (
        st.st_dev,
        st.st_ino,
        st.st_size,
        st.st_mtime_ns,
        st.st_ctime_ns,
        st.st_mode,
        st.st_nlink,
        st.st_uid,
    )


def _dir_stat_tuple(st: os.stat_result) -> DirStatTuple:
    return (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_nlink)


def _read_and_stat_spool_file(
    dir_fd: int,
    name: str,
    cap: int,
    *,
    expected_uid: int,
) -> tuple[bytes, FileStatTuple]:
    try:
        fd = os.open(name, _FILE_OPEN_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        raise WorkspaceProbeError(f"{_SPOOL_META_ERR}:{name}", f"Open failed: {exc}") from exc
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or stat.S_IMODE(st.st_mode) != 0o400
            or st.st_nlink != 1
            or st.st_uid != expected_uid
        ):
            raise WorkspaceProbeError(f"{_SPOOL_META_ERR}:{name}", "Invalid spool file metadata")
        if st.st_size > cap:
            raise WorkspaceProbeError(f"{_SPOOL_TOO_LARGE_ERR}:{name}", "Spool file exceeds cap")
        raw = read_exact_bounded(fd, cap)
        if len(raw) != st.st_size:
            raise WorkspaceProbeError(f"{_SPOOL_META_ERR}:{name}", "Spool file size changed")
        return raw, _file_stat_tuple(st)
    finally:
        os.close(fd)


def _reject_json_constant(token: str) -> Any:
    raise WorkspaceProbeError(_SPOOL_MANIFEST_ERR, f"Non-standard JSON constant {token!r}")


def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise WorkspaceProbeError(_SPOOL_MANIFEST_ERR, f"Duplicate JSON key {key!r}")
        obj[key] = value
    return obj


def _validate_manifest_pins(manifest: Mapping[str, Any]) -> None:
    try:
        validate_git_oid(manifest[_KEY_BASE_COMMIT_SHA], label=_KEY_BASE_COMMIT_SHA)
        validate_git_oid(manifest[_KEY_COMMIT_SHA], label=_KEY_COMMIT_SHA)
        validate_git_oid(manifest[_KEY_TREE_OID], label=_KEY_TREE_OID)
        validate_gate_item_id(manifest[_KEY_ITEM_ID])
        validate_safe_slug(manifest[_KEY_RUN_ID], label=_KEY_RUN_ID)
    except WorkspaceProbeError as exc:
        raise WorkspaceProbeError(_SPOOL_MANIFEST_ERR, f"Invalid manifest pin: {exc}") from exc
    repo_id = manifest[_KEY_REPO_ID]
    if type(repo_id) is not str or not REPO_ID_RE.fullmatch(repo_id):
        raise WorkspaceProbeError(_SPOOL_MANIFEST_ERR, f"Invalid manifest repo_id: {repo_id!r}")


def _parse_and_validate_manifest(
    manifest_bytes: bytes,
    diff_bytes: bytes,
    verify_bytes: bytes,
) -> tuple[dict[str, Any], int]:
    try:
        manifest = json.loads(
            manifest_bytes.decode(_UTF8_ENCODING),
            parse_constant=_reject_json_constant,
            object_pairs_hook=_strict_object_pairs_hook,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WorkspaceProbeError(_SPOOL_MANIFEST_ERR, f"Malformed manifest JSON: {exc}") from exc
    if not isinstance(manifest, dict) or set(manifest.keys()) != EXPECTED_MANIFEST_KEYS:
        raise WorkspaceProbeError(_SPOOL_MANIFEST_ERR, "Manifest key set mismatch")
    _validate_manifest_pins(manifest)
    actual_diff_size = len(diff_bytes)
    if actual_diff_size <= 0:
        raise WorkspaceProbeError(ERR_EMPTY_DIFF_NO_CHANGES, "Spool diff is empty")
    if (
        type(manifest[_KEY_DIFF_SIZE_BYTES]) is not int
        or manifest[_KEY_DIFF_SIZE_BYTES] != actual_diff_size
    ):
        raise WorkspaceProbeError("SPOOL_DIFF_SIZE_MISMATCH", "Manifest diff_size_bytes mismatch")
    total_pages = len(partition_utf8_pages(diff_bytes, EVIDENCE_PAGE_BYTES))
    expected_too_large = (
        actual_diff_size > MAX_DASHBOARD_ARTIFACT_BYTES or total_pages > MAX_APPROVABLE_PAGES
    )
    if manifest[_KEY_DIFF_TOO_LARGE] is not expected_too_large:
        raise WorkspaceProbeError(
            "SPOOL_DASHBOARD_SIZE_FLAG_MISMATCH",
            "Manifest diff_too_large_for_dashboard disagrees with diff size or page count",
        )
    actual_diff_digest = hashlib.sha256(diff_bytes).hexdigest()
    if not _ascii_digest_equal(manifest[_KEY_DIFF_DIGEST], actual_diff_digest):
        raise WorkspaceProbeError("SPOOL_DIFF_DIGEST_MISMATCH", "Manifest diff_digest mismatch")
    actual_verify_digest = hashlib.sha256(verify_bytes).hexdigest()
    if not _ascii_digest_equal(manifest[_KEY_VERIFY_DIGEST], actual_verify_digest):
        raise WorkspaceProbeError(
            "SPOOL_VERIFY_DIGEST_MISMATCH", "Manifest verify_evidence_digest mismatch"
        )
    return manifest, total_pages


def compute_spool_artifact_digest(
    dir_fd: int,
    *,
    expected_uid: int,
) -> SpoolVerificationStamp:
    """Verify exact 3-file set, 0o500 dir, metadata, 10-key manifest, and compute digest."""
    fresh_fd = -1
    try:
        dir_st = os.fstat(dir_fd)
        # Re-open "." relative to dir_fd so filesystems like Btrfs (whose opendir snapshots
        # dir last_index at open time) always enumerate entries created after dir_fd opened.
        fresh_fd = os.open(".", _DIR_OPEN_FLAGS, dir_fd=dir_fd)
        fresh_st = os.fstat(fresh_fd)
        if (fresh_st.st_dev, fresh_st.st_ino) != (dir_st.st_dev, dir_st.st_ino):
            raise WorkspaceProbeError(_SPOOL_DIR_ERR, "Spool directory identity changed")
        names = sorted(os.listdir(fresh_fd))
    except OSError as exc:
        raise WorkspaceProbeError(_SPOOL_DIR_ERR, f"Spool directory read failed: {exc}") from exc
    finally:
        _close_fds(fresh_fd)
    if (
        not stat.S_ISDIR(dir_st.st_mode)
        or stat.S_IMODE(dir_st.st_mode) != 0o500
        or dir_st.st_uid != expected_uid
        or dir_st.st_nlink < 1
    ):
        raise WorkspaceProbeError(_SPOOL_DIR_ERR, "Invalid spool directory state")
    if set(names) != GATE_SPOOL_FILES:
        raise WorkspaceProbeError("SPOOL_UNEXPECTED_FILE_SET", f"Unexpected entries: {names!r}")
    file_bytes: dict[str, bytes] = {}
    file_stats: dict[str, FileStatTuple] = {}
    for name in names:
        raw, st_tuple = _read_and_stat_spool_file(
            dir_fd, name, GATE_SPOOL_FILE_CAPS[name], expected_uid=expected_uid
        )
        file_bytes[name] = raw
        file_stats[name] = st_tuple
    manifest, total_pages = _parse_and_validate_manifest(
        file_bytes[_MANIFEST_FILENAME],
        file_bytes[_DIFF_FILENAME],
        file_bytes[_VERIFY_FILENAME],
    )
    artifact_digest = domain_sha256(INBOX_ARTIFACT_DIGEST_DOMAIN, manifest)
    return SpoolVerificationStamp(
        artifact_digest=artifact_digest,
        dir_stat=_dir_stat_tuple(dir_st),
        file_stats=file_stats,
        manifest=manifest,
        diff_bytes=file_bytes[_DIFF_FILENAME],
        total_pages=total_pages,
    )


def open_gate_spool_fds(
    state_root: Path,
    run_id: str,
    item_id: str,
    *,
    expected_uid: int,
) -> tuple[int, int]:
    """Open trusted (gates_fd, item_dir_fd) for an immutable 0o500 published gate spool."""
    validate_safe_slug(run_id, label=_KEY_RUN_ID)
    validate_gate_item_id(item_id)
    root_fd = open_trusted_dir_nofollow(state_root, max_mode_mask=0o077)
    spool_fd = run_fd = gates_fd = item_fd = -1
    try:
        spool_fd = open_verified_dir_fd(root_fd, _INBOX_SPOOL_DIRNAME, expected_uid=expected_uid)
        run_fd = open_verified_dir_fd(spool_fd, run_id, expected_uid=expected_uid)
        gates_fd = open_verified_dir_fd(run_fd, _GATES_DIRNAME, expected_uid=expected_uid)
        item_fd = open_verified_dir_fd(
            gates_fd, item_id, expected_uid=expected_uid, required_mode=0o500
        )
        result = (gates_fd, item_fd)
        gates_fd = -1
        item_fd = -1
        return result
    finally:
        for fd in (item_fd, gates_fd, run_fd, spool_fd, root_fd):
            if fd >= 0:
                os.close(fd)


def verify_spool_unchanged_in_tx(
    gates_fd: int,
    item_id: str,
    item_dir_fd: int,
    stamp: SpoolVerificationStamp,
    *,
    expected_uid: int,
) -> None:
    """O(1) in-transaction fstat/fstatat check blocking post-hash spool mutation or dir swap."""
    validate_gate_item_id(item_id)
    if set(stamp.file_stats.keys()) != GATE_SPOOL_FILES:
        raise WorkspaceProbeError(ERR_TARGET_CHANGED, "Incomplete spool verification stamp")
    try:
        gates_st = os.fstat(gates_fd)
        cur_dir_st = os.fstat(item_dir_fd)
        linked_dir_st = os.stat(item_id, dir_fd=gates_fd, follow_symlinks=False)
    except OSError as exc:
        raise WorkspaceProbeError(ERR_TARGET_CHANGED, f"Gate spool stat failed: {exc}") from exc
    if (
        not stat.S_ISDIR(gates_st.st_mode)
        or gates_st.st_uid != expected_uid
        or gates_st.st_nlink < 1
        or not stat.S_ISDIR(cur_dir_st.st_mode)
        or stat.S_IMODE(cur_dir_st.st_mode) != 0o500
        or cur_dir_st.st_uid != expected_uid
        or cur_dir_st.st_nlink < 1
        or _dir_stat_tuple(cur_dir_st) != stamp.dir_stat
        or _dir_stat_tuple(linked_dir_st) != stamp.dir_stat
    ):
        raise WorkspaceProbeError(ERR_TARGET_CHANGED, "Gate spool directory changed before commit")
    for name in sorted(GATE_SPOOL_FILES):
        try:
            cur_st = os.stat(name, dir_fd=item_dir_fd, follow_symlinks=False)
        except OSError as exc:
            raise WorkspaceProbeError(ERR_TARGET_CHANGED, f"Spool file {name} vanished") from exc
        if _file_stat_tuple(cur_st) != stamp.file_stats[name]:
            raise WorkspaceProbeError(
                ERR_TARGET_CHANGED, f"Spool file {name} metadata changed before commit"
            )


def canonicalize_verify_evidence(
    verify_evidence: VerifyEvidence,
    *,
    expected_base_commit_sha: str | None = None,
) -> tuple[dict[str, Any], bytes, str]:
    """Validate bounded VerifyEvidence and return (canonical_dict, canonical_bytes, sha256)."""
    if not isinstance(verify_evidence, VerifyEvidence):
        raise WorkspaceProbeError(_VERIFY_INVALID_ERR, "verify_evidence must be VerifyEvidence")
    if verify_evidence.provenance != _PROVENANCE_WORKER:
        raise WorkspaceProbeError(
            "INVALID_VERIFY_PROVENANCE",
            "VerifyEvidence provenance must be worker_influenced_evidence",
        )
    if expected_base_commit_sha is not None and not _ascii_digest_equal(
        verify_evidence.base_commit_sha, expected_base_commit_sha
    ):
        raise WorkspaceProbeError(
            "VERIFY_BASE_COMMIT_MISMATCH",
            "verify_evidence.base_commit_sha does not match expected base_commit_sha",
        )
    validate_git_oid(verify_evidence.base_commit_sha, label=_KEY_BASE_COMMIT_SHA)
    validate_git_oid(verify_evidence.candidate_commit_sha, label="candidate_commit_sha")
    validate_git_oid(verify_evidence.candidate_tree_oid, label="candidate_tree_oid")
    if type(verify_evidence.exit_code) is not int:
        raise WorkspaceProbeError(_VERIFY_INVALID_ERR, "exit_code must be a strict int")
    if type(verify_evidence.passed) is not bool or verify_evidence.passed != (
        verify_evidence.exit_code == 0
    ):
        raise WorkspaceProbeError(
            _VERIFY_INVALID_ERR, "passed must match (exit_code == 0)"
        )
    if type(verify_evidence.output_excerpt) is not str:
        raise WorkspaceProbeError(_VERIFY_INVALID_ERR, "output_excerpt must be a str")
    try:
        clean_excerpt = check_no_control_or_bidi(
            verify_evidence.output_excerpt, label="output_excerpt", allow_newlines=True
        )
    except WorkflowSchemaError as exc:
        raise WorkspaceProbeError(_VERIFY_INVALID_ERR, exc.detail) from exc
    try:
        excerpt_bytes = clean_excerpt.encode(_UTF8_ENCODING)
    except UnicodeEncodeError as exc:
        raise WorkspaceProbeError(_VERIFY_INVALID_ERR, "Invalid UTF-8 excerpt") from exc
    if len(excerpt_bytes) > MAX_VERIFY_OUTPUT_BYTES:
        raise WorkspaceProbeError(
            "VERIFY_EXCERPT_TOO_LARGE",
            f"output_excerpt exceeds {MAX_VERIFY_OUTPUT_BYTES} bytes",
        )
    doc = verify_evidence.to_dict()
    verify_bytes = canonical_json_bytes(doc)
    if len(verify_bytes) > GATE_SPOOL_FILE_CAPS[_VERIFY_FILENAME]:
        raise WorkspaceProbeError(_SPOOL_TOO_LARGE_ERR, "verify_evidence.json exceeds 64 KiB cap")
    return doc, verify_bytes, hashlib.sha256(verify_bytes).hexdigest()


def _validate_verify_evidence(
    verify_evidence: VerifyEvidence,
    probe_result: ProbeSnapshotResult,
) -> bytes:
    if (
        verify_evidence.base_commit_sha != probe_result.base_commit_sha
        or verify_evidence.candidate_commit_sha != probe_result.commit_sha
        or verify_evidence.candidate_tree_oid != probe_result.tree_oid
    ):
        raise WorkspaceProbeError(
            "VERIFY_SNAPSHOT_MISMATCH",
            "VerifyEvidence commit/tree pins do not match ProbeSnapshotResult",
        )
    _, verify_bytes, _ = canonicalize_verify_evidence(
        verify_evidence,
        expected_base_commit_sha=probe_result.base_commit_sha,
    )
    return verify_bytes


def _validate_publish_inputs(
    *,
    run_id: str,
    item_id: str,
    repo_id: str,
    probe_result: ProbeSnapshotResult,
    verify_evidence: VerifyEvidence,
) -> tuple[bytes, int, int, bool, bytes, dict[str, Any]]:
    validate_safe_slug(run_id, label=_KEY_RUN_ID)
    validate_gate_item_id(item_id)
    if type(repo_id) is not str or not REPO_ID_RE.fullmatch(repo_id):
        raise WorkspaceProbeError("INVALID_REPO_ID", f"Invalid repo_id: {repo_id!r}")
    validate_git_oid(probe_result.base_commit_sha, label=_KEY_BASE_COMMIT_SHA)
    validate_git_oid(probe_result.commit_sha, label=_KEY_COMMIT_SHA)
    validate_git_oid(probe_result.tree_oid, label=_KEY_TREE_OID)
    if not isinstance(probe_result.diff_bytes, (bytes, bytearray)):
        raise WorkspaceProbeError("INVALID_DIFF_BYTES", "diff_bytes must be bytes")
    diff_bytes = bytes(probe_result.diff_bytes)
    verify_bytes = _validate_verify_evidence(verify_evidence, probe_result)
    diff_size_bytes = len(diff_bytes)
    if diff_size_bytes <= 0:
        raise WorkspaceProbeError(ERR_EMPTY_DIFF_NO_CHANGES, "Snapshot diff is empty")
    if diff_size_bytes > MAX_PROBE_DIFF_BYTES:
        raise WorkspaceProbeError(ERR_PROBE_DIFF_TOO_LARGE, "Snapshot diff exceeds 4 MiB ceiling")
    total_pages = len(partition_utf8_pages(diff_bytes, EVIDENCE_PAGE_BYTES))
    diff_too_large = (
        diff_size_bytes > MAX_DASHBOARD_ARTIFACT_BYTES or total_pages > MAX_APPROVABLE_PAGES
    )
    manifest_obj = {
        _KEY_BASE_COMMIT_SHA: probe_result.base_commit_sha,
        _KEY_COMMIT_SHA: probe_result.commit_sha,
        _KEY_DIFF_DIGEST: hashlib.sha256(diff_bytes).hexdigest(),
        _KEY_DIFF_SIZE_BYTES: diff_size_bytes,
        _KEY_DIFF_TOO_LARGE: diff_too_large,
        _KEY_ITEM_ID: item_id,
        _KEY_REPO_ID: repo_id,
        _KEY_RUN_ID: run_id,
        _KEY_TREE_OID: probe_result.tree_oid,
        _KEY_VERIFY_DIGEST: hashlib.sha256(verify_bytes).hexdigest(),
    }
    return diff_bytes, diff_size_bytes, total_pages, diff_too_large, verify_bytes, manifest_obj


def _close_fds(*fds: int) -> None:
    for fd in fds:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _is_valid_incarnation(value: object) -> bool:
    return type(value) is str and bool(HEX_SHA256_RE.match(value))


def _fsync_spool_ancestors(state_root: Path, run_id: str, *, expected_uid: int) -> None:
    """Fsync gates, run, inbox-spool, and state_root descriptors to restore durability on replay."""
    validate_safe_slug(run_id, label=_KEY_RUN_ID)
    root_fd = open_trusted_dir_nofollow(state_root, max_mode_mask=0o077)
    spool_fd = run_fd = gates_fd = -1
    try:
        spool_fd = open_verified_dir_fd(root_fd, _INBOX_SPOOL_DIRNAME, expected_uid=expected_uid)
        run_fd = open_verified_dir_fd(spool_fd, run_id, expected_uid=expected_uid)
        gates_fd = open_verified_dir_fd(run_fd, _GATES_DIRNAME, expected_uid=expected_uid)
        os.fsync(gates_fd)
        os.fsync(run_fd)
        os.fsync(spool_fd)
        os.fsync(root_fd)
    finally:
        _close_fds(gates_fd, run_fd, spool_fd, root_fd)


def publish_gate_spool(
    *,
    state_root: Path,
    run_id: str,
    item_id: str,
    repo_id: str,
    probe_result: ProbeSnapshotResult,
    verify_evidence: VerifyEvidence,
    expected_uid: int | None = None,
    same_incarnation_spools: set[tuple[str, str, str]] | None = None,
    daemon_incarnation: str | None = None,
) -> SpoolPinRecord:
    """Atomically publish an immutable 3-file gate spool via RENAME_NOREPLACE."""
    uid = os.geteuid() if expected_uid is None else expected_uid
    diff_bytes, diff_size_bytes, total_pages, diff_too_large, verify_bytes, manifest_obj = (
        _validate_publish_inputs(
            run_id=run_id,
            item_id=item_id,
            repo_id=repo_id,
            probe_result=probe_result,
            verify_evidence=verify_evidence,
        )
    )
    manifest_bytes = canonical_json_bytes(manifest_obj)
    if len(manifest_bytes) > GATE_SPOOL_FILE_CAPS[_MANIFEST_FILENAME]:
        raise WorkspaceProbeError(_SPOOL_TOO_LARGE_ERR, "manifest.json exceeds 64 KiB cap")

    root_fd = open_trusted_dir_nofollow(state_root, max_mode_mask=0o077)
    spool_fd = run_fd = gates_fd = stage_fd = -1
    stage_name = f"{_STAGE_PREFIX}{item_id}-{secrets.token_hex(16)}"
    stage_created = False
    try:
        spool_fd = ensure_subdir_fd_fsync(root_fd, _INBOX_SPOOL_DIRNAME, expected_uid=uid)
        run_fd = ensure_subdir_fd_fsync(spool_fd, run_id, expected_uid=uid)
        gates_fd = ensure_subdir_fd_fsync(run_fd, _GATES_DIRNAME, expected_uid=uid)
        os.mkdir(stage_name, 0o700, dir_fd=gates_fd)
        stage_created = True
        stage_fd = open_verified_dir_fd(gates_fd, stage_name, expected_uid=uid)

        write_exclusive_readonly(stage_fd, _DIFF_FILENAME, diff_bytes)
        write_exclusive_readonly(stage_fd, _VERIFY_FILENAME, verify_bytes)
        write_exclusive_readonly(stage_fd, _MANIFEST_FILENAME, manifest_bytes)
        os.fchmod(stage_fd, 0o500)
        os.fsync(stage_fd)
        stamp = compute_spool_artifact_digest(stage_fd, expected_uid=uid)

        _close_fds(stage_fd)
        stage_fd = -1

        rename_noreplace(gates_fd, stage_name, item_id)
        stage_created = False
        if isinstance(same_incarnation_spools, set) and _is_valid_incarnation(daemon_incarnation):
            same_incarnation_spools.add((str(daemon_incarnation), run_id, item_id))
        os.fsync(gates_fd)
        os.fsync(run_fd)
        os.fsync(spool_fd)
        os.fsync(root_fd)
        return SpoolPinRecord(
            spool_relpath=f"{_GATES_DIRNAME}/{item_id}",
            repo_id=repo_id,
            base_commit_sha=probe_result.base_commit_sha,
            commit_sha=probe_result.commit_sha,
            tree_oid=probe_result.tree_oid,
            diff_digest=str(manifest_obj[_KEY_DIFF_DIGEST]),
            diff_size_bytes=diff_size_bytes,
            total_pages=total_pages,
            artifact_digest=stamp.artifact_digest,
            verify_evidence_digest=str(manifest_obj[_KEY_VERIFY_DIGEST]),
            diff_too_large_for_dashboard=diff_too_large,
        )
    except Exception:
        if stage_fd >= 0:
            _close_fds(stage_fd)
            stage_fd = -1
        if stage_created:
            cleanup_stage_dir(gates_fd, stage_name)
        raise
    finally:
        _close_fds(stage_fd, gates_fd, run_fd, spool_fd, root_fd)


def prepare_gate_spool(
    *,
    state_root: Path,
    run_id: str,
    item_id: str,
    repo_id: str,
    probe_result: ProbeSnapshotResult,
    verify_evidence: VerifyEvidence,
    expected_uid: int | None = None,
    same_incarnation_spools: set[tuple[str, str, str]] | None = None,
    daemon_incarnation: str | None = None,
) -> SpoolPinRecord:
    """Publish an uncommitted gate spool or replay only with current-incarnation provenance.

    Committed gates are verified read-only via open_gate_spool_fds / verify_spool_unchanged_in_tx,
    never through prepare_gate_spool. Replaying an existing uncommitted spool requires an explicit
    current-incarnation provenance record in same_incarnation_spools; omission or a fresh daemon
    fails closed with STALE_PRIOR_INCARNATION_SPOOL even when bytes match (independent Gate 1 V9
    refusal alongside Wave 1C boot-exclusive orphan gate-spool GC).
    """
    uid = os.geteuid() if expected_uid is None else expected_uid
    try:
        return publish_gate_spool(
            state_root=state_root,
            run_id=run_id,
            item_id=item_id,
            repo_id=repo_id,
            probe_result=probe_result,
            verify_evidence=verify_evidence,
            expected_uid=uid,
            same_incarnation_spools=same_incarnation_spools,
            daemon_incarnation=daemon_incarnation,
        )
    except WorkspaceProbeError as exc:
        if exc.code != _SPOOL_EXISTS_ERR:
            raise
    if (
        not isinstance(same_incarnation_spools, set)
        or not _is_valid_incarnation(daemon_incarnation)
        or (str(daemon_incarnation), run_id, item_id) not in same_incarnation_spools
    ):
        raise WorkspaceProbeError(
            "STALE_PRIOR_INCARNATION_SPOOL",
            "Existing uncommitted spool lacks current-incarnation provenance",
        )
    _, diff_size_bytes, total_pages, diff_too_large, _, expected_manifest = (
        _validate_publish_inputs(
            run_id=run_id,
            item_id=item_id,
            repo_id=repo_id,
            probe_result=probe_result,
            verify_evidence=verify_evidence,
        )
    )
    expected_artifact_digest = domain_sha256(INBOX_ARTIFACT_DIGEST_DOMAIN, expected_manifest)
    gates_fd, item_fd = open_gate_spool_fds(state_root, run_id, item_id, expected_uid=uid)
    try:
        stamp = compute_spool_artifact_digest(item_fd, expected_uid=uid)
        os.fsync(item_fd)
    finally:
        _close_fds(item_fd, gates_fd)
    if (
        stamp.manifest != expected_manifest
        or stamp.total_pages != total_pages
        or not _ascii_digest_equal(stamp.artifact_digest, expected_artifact_digest)
        or not _ascii_digest_equal(
            stamp.manifest[_KEY_DIFF_DIGEST], str(expected_manifest[_KEY_DIFF_DIGEST])
        )
        or not _ascii_digest_equal(
            stamp.manifest[_KEY_VERIFY_DIGEST], str(expected_manifest[_KEY_VERIFY_DIGEST])
        )
    ):
        raise WorkspaceProbeError(
            "SPOOL_REUSE_MISMATCH",
            "Existing published spool does not match caller snapshot and verify_evidence",
        )
    _fsync_spool_ancestors(state_root, run_id, expected_uid=uid)
    return SpoolPinRecord(
        spool_relpath=f"{_GATES_DIRNAME}/{item_id}",
        repo_id=repo_id,
        base_commit_sha=probe_result.base_commit_sha,
        commit_sha=probe_result.commit_sha,
        tree_oid=probe_result.tree_oid,
        diff_digest=str(expected_manifest[_KEY_DIFF_DIGEST]),
        diff_size_bytes=diff_size_bytes,
        total_pages=total_pages,
        artifact_digest=stamp.artifact_digest,
        verify_evidence_digest=str(expected_manifest[_KEY_VERIFY_DIGEST]),
        diff_too_large_for_dashboard=diff_too_large,
    )


@dataclass(frozen=True, slots=True)
class OrphanSpoolCleanupReport:
    """Summary of boot-exclusive orphan $STATE/inbox-spool/ cleanup."""

    removed_tmp_dirs: tuple[str, ...] = ()
    removed_orphan_items: tuple[str, ...] = ()
    removed_orphan_runs: tuple[str, ...] = ()
    failed_removals: tuple[str, ...] = ()


def _listdir_fd_fresh(dir_fd: int) -> list[str]:
    """Reopen '.' via O_NOFOLLOW | O_CLOEXEC before os.listdir so dir offsets start at 0."""
    dup_fd = os.open(".", _DIR_OPEN_FLAGS, dir_fd=dir_fd)
    try:
        return sorted(os.listdir(dup_fd))
    finally:
        os.close(dup_fd)


def _remove_immutable_gate_dir(gates_fd: int, item_name: str, *, expected_uid: int) -> bool:
    """Safely chmod 0o700 + unlink regular files + rmdir a published 0o500 gate spool dir."""
    try:
        item_fd = open_verified_dir_fd(gates_fd, item_name, expected_uid=expected_uid)
    except (WorkspaceProbeError, OSError):
        return False
    try:
        entries = _listdir_fd_fresh(item_fd)
        for entry in entries:
            st = os.lstat(entry, dir_fd=item_fd)
            if not stat.S_ISREG(st.st_mode):
                return False
        os.fchmod(item_fd, 0o700)
        for entry in entries:
            os.unlink(entry, dir_fd=item_fd)
    except OSError:
        return False
    finally:
        os.close(item_fd)
    try:
        os.rmdir(item_name, dir_fd=gates_fd)
        return True
    except OSError:
        return False


def _sweep_run_gates_dir(
    gates_fd: int,
    *,
    run_name: str,
    run_is_live: bool,
    open_gate_item_ids: frozenset[str],
    expected_uid: int,
    removed_tmp: list[str],
    removed_items: list[str],
    failed_removals: list[str],
) -> None:
    for entry in _listdir_fd_fresh(gates_fd):
        if _is_valid_stage_dir_name(entry):
            if cleanup_stage_dir(gates_fd, entry):
                removed_tmp.append(f"{run_name}/{entry}")
            else:
                failed_removals.append(f"{run_name}/{entry}")
            continue
        if not run_is_live or entry not in open_gate_item_ids:
            if _remove_immutable_gate_dir(gates_fd, entry, expected_uid=expected_uid):
                removed_items.append(f"{run_name}/{entry}")
            else:
                failed_removals.append(f"{run_name}/{entry}")


def _try_rmdir(parent_fd: int, name: str) -> bool:
    try:
        os.rmdir(name, dir_fd=parent_fd)
        return True
    except OSError:
        return False


def _cleanup_single_run_spool_dir(
    spool_fd: int,
    *,
    run_name: str,
    run_is_live: bool,
    open_gate_item_ids: frozenset[str],
    expected_uid: int,
    removed_tmp: list[str],
    removed_items: list[str],
    removed_runs: list[str],
    failed_removals: list[str],
) -> None:
    try:
        validate_safe_slug(run_name, label=_KEY_RUN_ID)
        run_fd = open_verified_dir_fd(spool_fd, run_name, expected_uid=expected_uid)
    except WorkspaceProbeError:
        return
    try:
        try:
            gates_fd = open_verified_dir_fd(run_fd, _GATES_DIRNAME, expected_uid=expected_uid)
        except WorkspaceProbeError:
            gates_fd = -1
        if gates_fd >= 0:
            try:
                _sweep_run_gates_dir(
                    gates_fd,
                    run_name=run_name,
                    run_is_live=run_is_live,
                    open_gate_item_ids=open_gate_item_ids,
                    expected_uid=expected_uid,
                    removed_tmp=removed_tmp,
                    removed_items=removed_items,
                    failed_removals=failed_removals,
                )
            finally:
                os.close(gates_fd)
            if not run_is_live:
                _try_rmdir(run_fd, _GATES_DIRNAME)
    finally:
        os.close(run_fd)
    if not run_is_live and _try_rmdir(spool_fd, run_name):
        removed_runs.append(run_name)


def cleanup_orphan_gate_spools(
    state_root: Path,
    *,
    live_run_ids: frozenset[str],
    open_gate_item_ids: frozenset[str],
    expected_uid: int | None = None,
) -> OrphanSpoolCleanupReport:
    """Boot-exclusive GC sweeping stale .tmp-* dirs and orphan closed-gate spools."""
    uid = os.geteuid() if expected_uid is None else expected_uid
    root_fd = open_trusted_dir_nofollow(state_root, max_mode_mask=0o077)
    removed_tmp: list[str] = []
    removed_items: list[str] = []
    removed_runs: list[str] = []
    failed_removals: list[str] = []
    spool_fd = -1
    try:
        try:
            spool_fd = open_verified_dir_fd(root_fd, _INBOX_SPOOL_DIRNAME, expected_uid=uid)
        except WorkspaceProbeError:
            return OrphanSpoolCleanupReport()
        for run_name in _listdir_fd_fresh(spool_fd):
            _cleanup_single_run_spool_dir(
                spool_fd,
                run_name=run_name,
                run_is_live=run_name in live_run_ids,
                open_gate_item_ids=open_gate_item_ids,
                expected_uid=uid,
                removed_tmp=removed_tmp,
                removed_items=removed_items,
                removed_runs=removed_runs,
                failed_removals=failed_removals,
            )
    finally:
        _close_fds(spool_fd, root_fd)
    return OrphanSpoolCleanupReport(
        removed_tmp_dirs=tuple(removed_tmp),
        removed_orphan_items=tuple(removed_items),
        removed_orphan_runs=tuple(removed_runs),
        failed_removals=tuple(failed_removals),
    )
