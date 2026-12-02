"""Hardened WorkspaceProbe lifecycle fence, clean-git verification, and base-ref verify."""

from collections.abc import Callable, Iterator, Mapping, Sequence
import contextlib
from dataclasses import dataclass
import errno
import fcntl
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import sqlite3
import stat
import subprocess
import tempfile
import threading
import time
from typing import IO, Literal, Protocol

from oc_workflow.canonical import require_strict_int
from oc_workflow.errors import (
    ERR_EMPTY_DIFF_NO_CHANGES,
    ERR_LANE_CONTAINER_CGROUP_NOT_QUIESCED,
    ERR_LANE_CONTAINER_STILL_ALIVE,
    ERR_LANE_OWNERSHIP_MISMATCH,
    ERR_LANE_PROBE_FENCE_UNPROVABLE,
    ERR_LANE_UNMANAGED_RESTART_POLICY,
    ERR_LANE_WORKTREE_BIND_MISMATCH,
    ERR_PROBE_DIFF_TOO_LARGE,
    ERR_PROBE_LIFECYCLE_FENCE_BROKEN,
    ERR_STORE_DEGRADED_HALT,
    ERR_WORKTREE_PROBE_IN_PROGRESS,
    ERR_WORKTREE_REPLACEMENT_WRITER_DETECTED,
    WorkflowDegradedError,
    WorkflowLeaseError,
    WorkflowStoreError,
    WorkspaceProbeError,
)
from oc_workflow.ports import (
    ClockPort,
    TrustedClock,
    WorkflowLeasePort,
    persisted_lease_expiry_reason,
    read_clock_bracket,
)
from oc_workflow.spool import (
    EXPECTED_MANIFEST_KEYS,
    GATE_ITEM_ID_RE,
    GATE_SPOOL_FILES,
    GATE_SPOOL_FILE_CAPS,
    HEX_OID_RE,
    MAX_DASHBOARD_ARTIFACT_BYTES,
    MAX_PROBE_DIFF_BYTES,
    MAX_RESOLUTION_NOTE_BYTES,
    MAX_VERIFY_OUTPUT_BYTES,
    ProbeSnapshotResult,
    SpoolPinRecord,
    SpoolVerificationStamp,
    VerifyEvidence,
    compute_spool_artifact_digest,
    ensure_subdir_fd_fsync,
    partition_utf8_pages,
    prepare_gate_spool,
    publish_gate_spool,
    read_exact_bounded,
    validate_git_oid,
)
from oc_workflow.staging import open_trusted_dir_nofollow
from oc_workflow.store import WorkflowStore

__all__ = [
    "ALLOWED_TREE_MODES",
    "CONTAINER_ID_RE",
    "EXPECTED_MANIFEST_KEYS",
    "FANOUT_DIR_RE",
    "FORBIDDEN_CANDIDATE_CONFIG_FILES",
    "GATE_ITEM_ID_RE",
    "GATE_SPOOL_FILES",
    "GATE_SPOOL_FILE_CAPS",
    "HARDENED_GIT_FLAGS",
    "HEX_OID_RE",
    "IMAGE_ID_RE",
    "LANE_CLONE_HARDENED_GIT_CONFIG",
    "LOOSE_OBJ_RE",
    "MAX_COMMITS_IN_RANGE",
    "MAX_DASHBOARD_ARTIFACT_BYTES",
    "MAX_EXTRACTED_TREE_FILES",
    "MAX_GIT_OBJECT_BYTES",
    "MAX_GIT_OBJECT_FILES",
    "MAX_PROBE_DIFF_BYTES",
    "MAX_RESOLUTION_NOTE_BYTES",
    "MAX_STDERR_BYTES",
    "MAX_UNCOMPRESSED_TREE_BYTES",
    "MAX_VERIFY_OUTPUT_BYTES",
    "PACK_FILE_RE",
    "VERIFY_PROFILE_ALLOWLIST",
    "WORKTREE_ID_RE",
    "LaneContainerInspectState",
    "LaneLeaseFence",
    "LaneWorktreeProbeFence",
    "ManagedLaneOwnership",
    "ObservedContainerMount",
    "PodmanProbePort",
    "ProbeSnapshotResult",
    "SpoolPinRecord",
    "SpoolVerificationStamp",
    "VerifiedCgroupIdentity",
    "VerifyEvidence",
    "WorktreeProbeRequest",
    "acquire_worktree_probe_fence",
    "assert_exclusive_lane_lease_and_step",
    "assert_lane_container_quiesced",
    "assert_no_other_containers_on_worktree",
    "assert_probe_fence_intact_post_capture",
    "assert_tree_safe_and_bounded",
    "build_clean_git_dir",
    "build_probe_podman_argv",
    "compute_spool_artifact_digest",
    "copy_verified_git_objects",
    "extract_tree_raw",
    "partition_utf8_pages",
    "prepare_gate_spool",
    "probe_snapshot_worktree",
    "publish_gate_spool",
    "run_base_ref_verify_worktree",
    "run_workspace_probe",
    "strip_forbidden_candidate_configs",
    "verified_cgroup_retired_or_unpopulated",
    "verify_worktree_mountpoint_identity",
    "worktree_lifecycle_mutex",
]

MAX_STDERR_BYTES = 16 * 1024
MAX_COMMITS_IN_RANGE = 256
MAX_GIT_OBJECT_FILES = 8192
MAX_GIT_OBJECT_BYTES = 128 * 1024 * 1024
MAX_EXTRACTED_TREE_FILES = 8192
MAX_UNCOMPRESSED_TREE_BYTES = 64 * 1024 * 1024
MAX_LS_TREE_BYTES = 16 * 1024 * 1024
_MAX_REF_FILE_BYTES = 16 * 1024 * 1024
_MAX_GIT_REF_FILES = 4096
_MAX_GIT_REF_BYTES = 4 * 1024 * 1024
_MAX_GIT_WALK_ENTRIES = 32768
_MAX_DIR_WALK_DEPTH = 64
_READ_CHUNK_BYTES = 65536

ALLOWED_TREE_MODES = frozenset({"100644", "100755"})
FORBIDDEN_CANDIDATE_CONFIG_FILES = frozenset(
    {
        "conftest.py",
        "pytest.ini",
        "pyproject.toml",
        "setup.cfg",
        "tox.ini",
        ".envrc",
        "sitecustomize.py",
        "usercustomize.py",
    }
)

HARDENED_GIT_FLAGS: tuple[str, ...] = (
    "-c",
    "protocol.allow=never",
    "-c",
    "protocol.file.allow=never",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.alternateRefsCommand=",
    "-c",
    "core.sshCommand=/bin/false",
    "-c",
    "core.askPass=",
    "-c",
    "credential.helper=",
    "-c",
    "diff.external=",
    "-c",
    "core.attributesFile=/dev/null",
    "-c",
    "core.pager=cat",
    "-c",
    "core.symlinks=false",
    "-c",
    "color.ui=false",
    "-c",
    "diff.noprefix=false",
    "-c",
    "diff.srcPrefix=a/",
    "-c",
    "diff.dstPrefix=b/",
    "-c",
    "diff.orderFile=/dev/null",
    "-c",
    "diff.ignoreSubmodules=none",
    "-c",
    "core.commitGraph=false",
    "-c",
    "core.multiPackIndex=false",
    "-c",
    "core.useReplaceRefs=false",
    "-c",
    "safe.directory=/tmp/clean-git",
    "-c",
    "pack.windowMemory=64m",
    "-c",
    "core.packedGitLimit=128m",
    "-c",
    "core.deltaBaseCacheLimit=32m",
    "-c",
    "core.bigFileThreshold=16m",
)

LANE_CLONE_HARDENED_GIT_CONFIG: tuple[tuple[str, str], ...] = (
    ("gc.auto", "0"),
    ("gc.writeCommitGraph", "false"),
    ("pack.writeReverseIndex", "false"),
)

# Container-private ephemeral --tmpfs mount path (never a shared host directory).
_VERIFY_CONTAINER_ROOT = PurePosixPath("/", "tmp", "verify").as_posix()
VERIFY_PROFILE_ALLOWLIST: Mapping[str, tuple[str, ...]] = {
    "pytest_unit": (
        "python3",
        "-I",
        "-m",
        "pytest",
        "-q",
        "--maxfail=5",
        "-c",
        f"{_VERIFY_CONTAINER_ROOT}/base_pytest.ini",
        f"--rootdir={_VERIFY_CONTAINER_ROOT}",
        "-o",
        "addopts=",
        f"{_VERIFY_CONTAINER_ROOT}/tests",
    ),
}

IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{64}\Z")
WORKTREE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\Z")
FANOUT_DIR_RE = re.compile(r"^[0-9a-f]{2}\Z")
LOOSE_OBJ_RE = re.compile(r"^[0-9a-f]{38}(?:[0-9a-f]{24})?\Z")
PACK_FILE_RE = re.compile(r"^pack-[0-9a-f]{40}(?:[0-9a-f]{24})?\.(pack|idx)\Z")
_LOOSE_OBJ_SHA1_RE = re.compile(r"^[0-9a-f]{38}\Z")
_LOOSE_OBJ_SHA256_RE = re.compile(r"^[0-9a-f]{62}\Z")
_PACK_FILE_SHA1_RE = re.compile(r"^pack-[0-9a-f]{40}\.(pack|idx)\Z")
_PACK_FILE_SHA256_RE = re.compile(r"^pack-[0-9a-f]{64}\.(pack|idx)\Z")
_ST_ESC = 1
_ST_ESC_INT = 2
_ST_CSI = 3
_ST_OSC = 4
_ST_STR = 5
_ST_OSC_ESC = 6
_ST_STR_ESC = 7
_C1_INTRODUCERS: Mapping[int, int] = {
    0x1B: _ST_ESC,
    0x9B: _ST_CSI,
    0x9D: _ST_OSC,
    0x90: _ST_STR,
    0x98: _ST_STR,
    0x9E: _ST_STR,
    0x9F: _ST_STR,
}
_ZERO_WIDTH_CODEPOINTS = frozenset({0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF})
_BIDI_RANGES: tuple[tuple[int, int], ...] = (
    (0x061C, 0x061C),
    (0x200E, 0x200F),
    (0x202A, 0x202E),
    (0x2066, 0x2069),
)
_MCS_LEVEL_RE = re.compile(r"^s\d+(?::c\d+(?:[.,]c\d+)*)?\Z", re.ASCII)

_DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_CREATE_EXCL_FLAGS = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC
_LOCK_OPEN_FLAGS = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC

_UTF8 = "utf-8"
_ASCII = "ascii"
_OBJECT_FORMAT_SHA1: Literal["sha1"] = "sha1"
_OBJECT_FORMAT_SHA256: Literal["sha256"] = "sha256"
GitObjectFormat = Literal["sha1", "sha256"]
_LABEL_WORKTREE_ID = "oc.workflow.worktree_id"
_REPLACE_REFS_PREFIX = "refs/replace/"
_PACKED_REFS_NAME = "packed-refs"
_CLEAN_GIT_CONFIG_SHA1 = (
    "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n"
)
_CLEAN_GIT_CONFIG_SHA256 = (
    "[core]\n\trepositoryformatversion = 1\n\tfilemode = true\n\tbare = true\n"
    "[extensions]\n\tobjectformat = sha256\n"
)
_WORKER_INFLUENCED_PROVENANCE = "worker_influenced_evidence"
_ERR_HOSTILE_GIT_SYMLINK = "HOSTILE_GIT_SYMLINK"
_ERR_HOSTILE_GIT_REPLACE_REF = "HOSTILE_GIT_REPLACE_REF"
_ERR_HOSTILE_GIT_OBJECTS_INFO = "HOSTILE_GIT_OBJECTS_INFO"
_ERR_GIT_OBJECTS_BYTE_LIMIT = "PROBE_GIT_OBJECTS_BYTE_LIMIT"
_ERR_CAT_FILE_MISMATCH = "CAT_FILE_MISMATCH"

_WORKTREE_MUTEX_GUARD = threading.Lock()
_WORKTREE_MUTEXES: dict[str, threading.Lock] = {}

VerifyCommandRunner = Callable[[tuple[str, ...], Path, int], tuple[int, bytes, bytes]]


@dataclass(frozen=True, slots=True)
class VerifiedCgroupIdentity:
    """Held cgroup2fs directory descriptor and inode identity bound to one container incarnation."""

    dir_fd: int
    st_dev: int
    st_ino: int
    container_id: str
    incarnation_id: str


@dataclass(frozen=True, slots=True)
class ManagedLaneOwnership:
    """Immutable host launch provenance stamped onto a workflow-managed lane container."""

    run_id: str
    lane_key: str
    spawn_step_id: str
    incarnation_id: str
    launch_daemon_incarnation: str
    worktree_id: str
    lane_container_id: str


@dataclass(frozen=True, slots=True)
class LaneLeaseFence:
    """Authoritative SQLite run/lane/lease coordinates required across a probe capture."""

    active_step_id: str
    sandbox_addr: str
    incarnation_id: str
    grant_generation: int
    state_version: int
    lane_seq: int


@dataclass(frozen=True, slots=True)
class LaneContainerInspectState:
    """Host-inspected Podman container state for lifecycle quiescence verification."""

    container_id: str
    running: bool
    status: str
    pid: int
    restart_policy_name: str
    restart_policy_max_retries: int
    auto_remove: bool
    labels: Mapping[str, str]
    cgroup_parent_is_systemd_service: bool
    workspace_mount_dev_ino: tuple[int, int] | None
    restart_count: int
    started_at: str
    finished_at: str


@dataclass(frozen=True, slots=True)
class ObservedContainerMount:
    """Container summary returned by `podman ps -a` inspection for overlap detection."""

    container_id: str
    labels: Mapping[str, str]
    mount_sources: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class LaneWorktreeProbeFence:
    """Active host lifecycle fence held from pre-probe quiescence through post-capture check."""

    ownership: ManagedLaneOwnership
    current_daemon_incarnation: str
    expected_lane_fence: LaneLeaseFence
    lane_container_id: str
    recorded_cgroup: VerifiedCgroupIdentity
    verified_worktree_host_path: Path
    pre_restart_count: int
    pre_started_at: str
    pre_finished_at: str
    wt_pre_identity: tuple[int, int, int]
    locks_dir_fd: int
    lock_name: str
    lock_fd: int
    lock_pre_dev_ino: tuple[int, int]


@dataclass(frozen=True, slots=True)
class WorktreeProbeRequest:
    """Request envelope for fenced WorkspaceProbe execution."""

    state_root: Path
    ownership: ManagedLaneOwnership
    current_daemon_incarnation: str
    expected_lane_fence: LaneLeaseFence
    lane_container_id: str
    recorded_cgroup: VerifiedCgroupIdentity | None
    verified_worktree_host_path: Path
    expected_uid: int | None = None
    forbidden_sandbox_roots: tuple[Path, ...] = ()
    mcs_level: str = "s0:c100,c200"
    pinned_image_id: str = ""
    timeout_s: int = 60
    memory_mb: int = 512
    pids_limit: int = 64
    probe_script: str = ""
    probe_args: tuple[str, ...] = ()


class PodmanProbePort(Protocol):
    """Injectable host Podman inspection and bounded probe runner interface."""

    def inspect_lane_container(self, container_id: str) -> LaneContainerInspectState: ...

    def list_all_containers(self) -> Sequence[ObservedContainerMount]: ...

    def run_bounded_probe(
        self,
        argv: Sequence[str],
        *,
        max_stdout_bytes: int,
        max_stderr_bytes: int,
    ) -> bytes: ...


def worktree_lifecycle_mutex(worktree_id: str) -> threading.Lock:
    """Return the process-wide lifecycle mutex keyed by canonical worktree_id."""
    if type(worktree_id) is not str or not WORKTREE_ID_RE.match(worktree_id):
        raise WorkspaceProbeError(ERR_LANE_PROBE_FENCE_UNPROVABLE, f"Invalid worktree_id: {worktree_id!r}")
    with _WORKTREE_MUTEX_GUARD:
        lock = _WORKTREE_MUTEXES.get(worktree_id)
        if lock is None:
            lock = threading.Lock()
            _WORKTREE_MUTEXES[worktree_id] = lock
        return lock


def _matches_recorded_cgroup_dir(
    st: os.stat_result,
    recorded_cgroup: VerifiedCgroupIdentity,
) -> bool:
    return (
        stat.S_ISDIR(st.st_mode)
        and (st.st_dev, st.st_ino) == (recorded_cgroup.st_dev, recorded_cgroup.st_ino)
    )


def _cgroup_dir_retired(recorded_cgroup: VerifiedCgroupIdentity) -> bool:
    try:
        st_after = os.fstat(recorded_cgroup.dir_fd)
    except OSError:
        return False
    return _matches_recorded_cgroup_dir(st_after, recorded_cgroup) and st_after.st_nlink == 0


def _retired_after_events_error(exc: OSError, recorded_cgroup: VerifiedCgroupIdentity) -> bool:
    if exc.errno in (errno.ENOENT, errno.ENODEV):
        return _cgroup_dir_retired(recorded_cgroup)
    return False


def _read_cgroup_events_or_retired(recorded_cgroup: VerifiedCgroupIdentity) -> bool:
    try:
        ev_fd = os.open(
            "cgroup.events",
            _FILE_OPEN_FLAGS,
            dir_fd=recorded_cgroup.dir_fd,
        )
    except OSError as exc:
        return _retired_after_events_error(exc, recorded_cgroup)
    try:
        ev_st = os.fstat(ev_fd)
        if not stat.S_ISREG(ev_st.st_mode):
            return False
        raw = os.read(ev_fd, 4096).decode(_ASCII, errors="strict")
    except OSError as exc:
        return _retired_after_events_error(exc, recorded_cgroup)
    except UnicodeDecodeError:
        return False
    finally:
        os.close(ev_fd)
    return "populated 0" in raw.splitlines()


def verified_cgroup_retired_or_unpopulated(
    recorded_cgroup: VerifiedCgroupIdentity | None,
) -> bool:
    """Verify original cgroup quiescence strictly via the held cgroup2fs dir_fd."""
    if recorded_cgroup is None or recorded_cgroup.dir_fd < 0:
        return False
    try:
        st = os.fstat(recorded_cgroup.dir_fd)
    except OSError:
        return False
    if not _matches_recorded_cgroup_dir(st, recorded_cgroup):
        return False
    if st.st_nlink == 0:
        return True
    return _read_cgroup_events_or_retired(recorded_cgroup)


def _check_managed_container_policy(info: LaneContainerInspectState) -> None:
    if (
        info.restart_policy_name not in ("", "no")
        or info.restart_policy_max_retries != 0
        or info.auto_remove
        or "PODMAN_SYSTEMD_UNIT" in info.labels
        or info.cgroup_parent_is_systemd_service
    ):
        raise WorkspaceProbeError(
            ERR_LANE_UNMANAGED_RESTART_POLICY,
            "Lane container does not satisfy managed non-restarting policy",
        )


def _check_managed_container_labels(
    info: LaneContainerInspectState,
    expected_ownership: ManagedLaneOwnership,
) -> None:
    expected_labels = {
        "oc.workflow.run_id": expected_ownership.run_id,
        "oc.workflow.lane_key": expected_ownership.lane_key,
        "oc.workflow.step_id": expected_ownership.spawn_step_id,
        "oc.workflow.incarnation_id": expected_ownership.incarnation_id,
        "oc.workflow.launch_daemon_incarnation": expected_ownership.launch_daemon_incarnation,
        _LABEL_WORKTREE_ID: expected_ownership.worktree_id,
    }
    if any(info.labels.get(key) != val for key, val in expected_labels.items()):
        raise WorkspaceProbeError(ERR_LANE_OWNERSHIP_MISMATCH, "Container ownership labels mismatch")


def _validate_host_mount_path(path: Path) -> str:
    if not isinstance(path, Path) or not path.is_absolute():
        raise WorkspaceProbeError(
            ERR_LANE_PROBE_FENCE_UNPROVABLE, f"Worktree mount path must be absolute: {path!r}"
        )
    raw = os.fspath(path)
    if (
        "," in raw
        or '"' in raw
        or "\x00" in raw
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)
    ):
        raise WorkspaceProbeError(
            ERR_LANE_PROBE_FENCE_UNPROVABLE, f"Unsafe characters in worktree mount path: {raw!r}"
        )
    return raw


def _validate_quiescence_binding(
    *,
    lane_container_id: str,
    recorded_cgroup: VerifiedCgroupIdentity | None,
    expected_ownership: ManagedLaneOwnership | None,
    current_daemon_incarnation: str,
) -> None:
    if (
        expected_ownership is None
        or recorded_cgroup is None
        or recorded_cgroup.dir_fd < 0
        or type(lane_container_id) is not str
        or not CONTAINER_ID_RE.match(lane_container_id)
        or type(expected_ownership.incarnation_id) is not str
        or not expected_ownership.incarnation_id
        or not _incarnations_match(
            expected_ownership.launch_daemon_incarnation, current_daemon_incarnation
        )
        or expected_ownership.lane_container_id != lane_container_id
        or recorded_cgroup.container_id != lane_container_id
        or recorded_cgroup.incarnation_id != expected_ownership.incarnation_id
    ):
        raise WorkspaceProbeError(
            ERR_LANE_PROBE_FENCE_UNPROVABLE,
            "Missing, mismatched, or unprovable fence/cgroup/incarnation binding",
        )


def assert_lane_container_quiesced(
    *,
    port: PodmanProbePort,
    lane_container_id: str,
    recorded_cgroup: VerifiedCgroupIdentity | None,
    expected_ownership: ManagedLaneOwnership | None,
    expected_worktree_dev_ino: tuple[int, int],
    current_daemon_incarnation: str,
) -> LaneContainerInspectState:
    """Verify container ID, daemon incarnation, cgroup binding, restart policy, labels, and quiescence."""
    _validate_quiescence_binding(
        lane_container_id=lane_container_id,
        recorded_cgroup=recorded_cgroup,
        expected_ownership=expected_ownership,
        current_daemon_incarnation=current_daemon_incarnation,
    )
    try:
        info = port.inspect_lane_container(lane_container_id)
    except WorkspaceProbeError:
        raise
    except Exception as exc:
        raise WorkspaceProbeError(ERR_LANE_PROBE_FENCE_UNPROVABLE, f"Inspect failed: {exc}") from exc
    if info.container_id != lane_container_id:
        raise WorkspaceProbeError(ERR_LANE_OWNERSHIP_MISMATCH, "Inspected container ID mismatch")
    _check_managed_container_policy(info)
    # _validate_quiescence_binding has already refused a missing expected_ownership.
    assert expected_ownership is not None
    _check_managed_container_labels(info, expected_ownership)
    if info.workspace_mount_dev_ino != expected_worktree_dev_ino:
        raise WorkspaceProbeError(ERR_LANE_WORKTREE_BIND_MISMATCH, "Workspace mount dev/ino mismatch")
    if info.running or info.status not in ("exited", "stopped") or info.pid != 0:
        raise WorkspaceProbeError(ERR_LANE_CONTAINER_STILL_ALIVE, "Lane container is still active")
    if not verified_cgroup_retired_or_unpopulated(recorded_cgroup):
        raise WorkspaceProbeError(
            ERR_LANE_CONTAINER_CGROUP_NOT_QUIESCED,
            "Recorded lane container cgroup is not retired or unpopulated",
        )
    return info


def _paths_overlap(path_a: Path, path_b: Path) -> bool:
    return path_a == path_b or path_a.is_relative_to(path_b) or path_b.is_relative_to(path_a)


def _resolve_path_strict_fail_closed(path: Path) -> Path:
    try:
        return path.resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise WorkspaceProbeError(
            ERR_LANE_PROBE_FENCE_UNPROVABLE, f"Cannot resolve path {path}: {exc}"
        ) from exc


def _check_container_worktree_overlap(
    entry: ObservedContainerMount,
    *,
    worktree_id: str,
    wt_canonical: Path,
) -> None:
    if entry.labels.get(_LABEL_WORKTREE_ID) == worktree_id:
        raise WorkspaceProbeError(
            ERR_WORKTREE_REPLACEMENT_WRITER_DETECTED,
            f"Container {entry.container_id} references worktree_id {worktree_id}",
        )
    for src in entry.mount_sources:
        if not src:
            continue
        mount_canonical = _resolve_path_strict_fail_closed(Path(src))
        if _paths_overlap(mount_canonical, wt_canonical):
            raise WorkspaceProbeError(
                ERR_WORKTREE_REPLACEMENT_WRITER_DETECTED,
                f"Container {entry.container_id} mount {src!r} overlaps worktree",
            )


def assert_no_other_containers_on_worktree(
    *,
    port: PodmanProbePort,
    worktree_id: str,
    verified_worktree_host_path: Path,
    allowed_quiesced_container_id: str,
) -> None:
    """Reject any container other than allowed_quiesced_container_id referencing or overlapping worktree."""
    wt_canonical = _resolve_path_strict_fail_closed(verified_worktree_host_path)
    try:
        containers = port.list_all_containers()
    except WorkspaceProbeError:
        raise
    except Exception as exc:
        raise WorkspaceProbeError(
            ERR_LANE_PROBE_FENCE_UNPROVABLE, f"Container listing failed: {exc}"
        ) from exc
    for entry in containers:
        if entry.container_id == allowed_quiesced_container_id:
            continue
        _check_container_worktree_overlap(entry, worktree_id=worktree_id, wt_canonical=wt_canonical)


def _assert_outside_forbidden_roots(path: Path, forbidden_roots: tuple[Path, ...]) -> None:
    if not forbidden_roots:
        return
    abs_path = path if path.is_absolute() else Path.cwd() / path
    resolved = _resolve_path_strict_fail_closed(abs_path)
    for root in forbidden_roots:
        root_abs = root if root.is_absolute() else Path.cwd() / root
        root_res = _resolve_path_strict_fail_closed(root_abs)
        if (
            abs_path.is_relative_to(root_abs)
            or resolved.is_relative_to(root_abs)
            or abs_path.is_relative_to(root_res)
            or resolved.is_relative_to(root_res)
        ):
            raise WorkspaceProbeError(
                ERR_LANE_PROBE_FENCE_UNPROVABLE,
                f"Path {path} resolves inside forbidden sandbox root {root}",
            )


def verify_worktree_mountpoint_identity(
    *,
    worktree_id: str,
    verified_worktree_host_path: Path,
    expected_uid: int,
    forbidden_sandbox_roots: tuple[Path, ...] = (),
) -> os.stat_result:
    """Verify worktree_id, path safety, non-sandbox location, O_NOFOLLOW ancestors, and fstat."""
    if type(worktree_id) is not str or not WORKTREE_ID_RE.match(worktree_id):
        raise WorkspaceProbeError(ERR_LANE_PROBE_FENCE_UNPROVABLE, f"Invalid worktree_id: {worktree_id!r}")
    _validate_host_mount_path(verified_worktree_host_path)
    _assert_outside_forbidden_roots(verified_worktree_host_path, forbidden_sandbox_roots)
    try:
        wt_fd = open_trusted_dir_nofollow(verified_worktree_host_path, max_mode_mask=0o077)
    except (WorkflowStoreError, OSError) as exc:
        raise WorkspaceProbeError(
            ERR_LANE_PROBE_FENCE_UNPROVABLE, f"Untrusted worktree mountpoint: {exc}"
        ) from exc
    try:
        st = os.fstat(wt_fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != expected_uid:
            raise WorkspaceProbeError(
                ERR_LANE_PROBE_FENCE_UNPROVABLE, "Worktree directory type or UID mismatch"
            )
        return st
    finally:
        os.close(wt_fd)


def _open_worktree_lock_fd(
    state_root: Path,
    worktree_id: str,
    *,
    expected_uid: int,
    forbidden_sandbox_roots: tuple[Path, ...],
) -> tuple[int, str, int]:
    _assert_outside_forbidden_roots(state_root, forbidden_sandbox_roots)
    try:
        root_fd = open_trusted_dir_nofollow(state_root, max_mode_mask=0o077)
    except (WorkflowStoreError, OSError) as exc:
        raise WorkspaceProbeError(
            ERR_LANE_PROBE_FENCE_UNPROVABLE, f"Untrusted state_root: {exc}"
        ) from exc
    locks_dir_fd = -1
    lock_fd = -1
    lock_name = f"worktree-{worktree_id}.lock"
    try:
        locks_dir_fd = ensure_subdir_fd_fsync(root_fd, "locks", expected_uid=expected_uid)
        lock_fd = os.open(lock_name, _LOCK_OPEN_FLAGS, 0o600, dir_fd=locks_dir_fd)
        st = os.fstat(lock_fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_uid != expected_uid
            or stat.S_IMODE(st.st_mode) != 0o600
        ):
            raise WorkspaceProbeError(
                ERR_LANE_PROBE_FENCE_UNPROVABLE, "Worktree lockfile has unsafe type, owner, or mode"
            )
        res = (locks_dir_fd, lock_name, lock_fd)
        locks_dir_fd = -1
        lock_fd = -1
        return res
    except WorkspaceProbeError:
        raise
    except OSError as exc:
        raise WorkspaceProbeError(
            ERR_LANE_PROBE_FENCE_UNPROVABLE, f"Cannot open worktree lockfile: {exc}"
        ) from exc
    finally:
        if lock_fd >= 0:
            os.close(lock_fd)
        if locks_dir_fd >= 0:
            os.close(locks_dir_fd)
        os.close(root_fd)


def _incarnations_match(left: str, right: str) -> bool:
    return (
        type(left) is str
        and type(right) is str
        and bool(left)
        and left.isascii()
        and right.isascii()
        and hmac.compare_digest(left, right)
    )


def _sample_probe_clock(
    clock: Callable[[], int] | None,
    clock_port: ClockPort | None,
) -> tuple[int, int | None, str | None]:
    if clock_port is not None:
        _, wall_us, boot_after_us, current_boot_id = read_clock_bracket(clock_port)
        return wall_us, boot_after_us, current_boot_id
    if clock is None:
        _, wall_us, boot_after_us, current_boot_id = read_clock_bracket(TrustedClock())
        return wall_us, boot_after_us, current_boot_id
    owner = getattr(clock, "__self__", None)
    if owner is not None and hasattr(owner, "read_bracket_us") and hasattr(owner, "boot_id"):
        _, wall_us, boot_after_us, current_boot_id = read_clock_bracket(owner)
        return wall_us, boot_after_us, current_boot_id
    return clock(), None, None


def _verify_run_lease_port_authority(
    conn: sqlite3.Connection,
    *,
    lease_port: WorkflowLeasePort,
    run_id: str,
    run_row: Mapping[str, object],
    expected_fence: LaneLeaseFence,
    current_daemon_incarnation: str,
    now_us: int,
    boottime_us: int | None = None,
    boot_id: str | None = None,
) -> None:
    try:
        grant = lease_port.verify_active_lease(
            conn,
            run_id=run_id,
            grant_generation=expected_fence.grant_generation,
            expected_plan_digest=str(run_row["workflow_plan_digest"]),
            expected_spec_digest=str(run_row["spec_digest"]),
            expected_route_kind=str(run_row["route_kind"]),
            expected_semantics_version=str(run_row["semantics_version"]),
            expected_instance_name=str(run_row["instance_name"]),
            expected_run_parameters_digest=str(run_row["run_parameters_digest"]),
            now_us=now_us,
            boottime_us=boottime_us,
            boot_id=boot_id,
        )
    except WorkflowLeaseError as exc:
        raise WorkspaceProbeError(
            ERR_LANE_PROBE_FENCE_UNPROVABLE, f"Active lease verification failed: {exc}"
        ) from exc
    if not _incarnations_match(grant.daemon_incarnation, current_daemon_incarnation):
        raise WorkspaceProbeError(
            ERR_LANE_PROBE_FENCE_UNPROVABLE, "Active lease daemon_incarnation mismatch"
        )


def _assert_not_degraded(degraded_checker: Callable[[], None] | None) -> None:
    if degraded_checker is None or not callable(degraded_checker):
        raise WorkflowDegradedError(
            ERR_STORE_DEGRADED_HALT,
            "degraded_checker callback is required for probe execution authority",
        )
    degraded_checker()


def assert_exclusive_lane_lease_and_step(
    db: WorkflowStore,
    *,
    run_id: str,
    lane_key: str,
    expected_fence: LaneLeaseFence,
    current_daemon_incarnation: str,
    lease_port: WorkflowLeasePort,
    degraded_checker: Callable[[], None],
    clock: Callable[[], int] | None = None,
    clock_port: ClockPort | None = None,
) -> None:
    """Verify durable exclusive lane lease, active run/state_version, lease TTL, and lease_port."""
    _assert_not_degraded(degraded_checker)
    if lease_port is None:
        raise WorkspaceProbeError(ERR_LANE_PROBE_FENCE_UNPROVABLE, "WorkflowLeasePort is required")
    with db.write_tx() as conn:
        _assert_not_degraded(degraded_checker)
        now_us, boottime_us, boot_id = _sample_probe_clock(clock, clock_port)
        run_row = conn.execute(
            """
            SELECT status, state_version, is_exclusive, grant_generation, lease_expires_at_us,
                   lease_boot_id, lease_boottime_expires_at_us,
                   workflow_plan_digest, spec_digest, route_kind, semantics_version,
                   instance_name, run_parameters_digest
              FROM workflow_runs
             WHERE run_id = ?
            """,
            (run_id,),
        ).fetchone()
        if (
            run_row is None
            or run_row["status"] != "running"
            or int(run_row["state_version"]) != expected_fence.state_version
            or int(run_row["is_exclusive"]) != 1
            or int(run_row["grant_generation"]) != expected_fence.grant_generation
            or persisted_lease_expiry_reason(
                run_row,
                wall_us=now_us,
                boottime_us=boottime_us,
                boot_id=boot_id,
            )
            is not None
        ):
            raise WorkspaceProbeError(
                ERR_LANE_PROBE_FENCE_UNPROVABLE, "SQLite workflow_runs fence mismatch or lease expired"
            )

        lane_row = conn.execute(
            """
            SELECT status, active_step_id, lane_seq, target_addr, target_incarnation_id
              FROM workflow_lane_state
             WHERE run_id = ? AND lane_key = ?
            """,
            (run_id, lane_key),
        ).fetchone()
        if (
            lane_row is None
            or lane_row["status"] != "active"
            or lane_row["active_step_id"] != expected_fence.active_step_id
            or int(lane_row["lane_seq"]) != expected_fence.lane_seq
            or lane_row["target_addr"] != expected_fence.sandbox_addr
            or lane_row["target_incarnation_id"] != expected_fence.incarnation_id
        ):
            raise WorkspaceProbeError(
                ERR_LANE_PROBE_FENCE_UNPROVABLE, "SQLite workflow_lane_state fence mismatch"
            )

        lease_row = conn.execute(
            """
            SELECT owner_workflow_run_id, is_exclusive, grant_generation
              FROM workflow_lane_leases
             WHERE sandbox_addr = ? AND incarnation_id = ?
            """,
            (expected_fence.sandbox_addr, expected_fence.incarnation_id),
        ).fetchone()
        if (
            lease_row is None
            or lease_row["owner_workflow_run_id"] != run_id
            or int(lease_row["is_exclusive"]) != 1
            or int(lease_row["grant_generation"]) != expected_fence.grant_generation
        ):
            raise WorkspaceProbeError(
                ERR_LANE_PROBE_FENCE_UNPROVABLE, "SQLite workflow_lane_leases fence mismatch"
            )

        _verify_run_lease_port_authority(
            conn,
            lease_port=lease_port,
            run_id=run_id,
            run_row=run_row,
            expected_fence=expected_fence,
            current_daemon_incarnation=current_daemon_incarnation,
            now_us=now_us,
            boottime_us=boottime_us,
            boot_id=boot_id,
        )


def _verify_flocked_inode(
    locks_dir_fd: int,
    lock_name: str,
    lock_fd: int,
    *,
    expected_dev_ino: tuple[int, int] | None = None,
    err_code: str = ERR_LANE_PROBE_FENCE_UNPROVABLE,
) -> tuple[int, int]:
    try:
        fd_st = os.fstat(lock_fd)
        path_st = os.stat(lock_name, dir_fd=locks_dir_fd, follow_symlinks=False)
    except OSError as exc:
        raise WorkspaceProbeError(err_code, f"Lockfile stat failed: {exc}") from exc
    dev_ino = (fd_st.st_dev, fd_st.st_ino)
    if (
        not stat.S_ISREG(fd_st.st_mode)
        or fd_st.st_nlink < 1
        or dev_ino != (path_st.st_dev, path_st.st_ino)
        or (expected_dev_ino is not None and dev_ino != expected_dev_ino)
    ):
        raise WorkspaceProbeError(err_code, "Permanent worktree lockfile inode diverged")
    return dev_ino


def _validate_probe_request_pre_lock(request: WorktreeProbeRequest, lease_port: WorkflowLeasePort) -> None:
    ownership = request.ownership
    recorded_cgroup = request.recorded_cgroup
    lane_container_id = request.lane_container_id
    if (
        lease_port is None
        or ownership is None
        or recorded_cgroup is None
        or recorded_cgroup.dir_fd < 0
        or type(ownership.worktree_id) is not str
        or not WORKTREE_ID_RE.match(ownership.worktree_id)
        or type(lane_container_id) is not str
        or not CONTAINER_ID_RE.match(lane_container_id)
        or type(ownership.incarnation_id) is not str
        or not ownership.incarnation_id
        or ownership.incarnation_id != request.expected_lane_fence.incarnation_id
        or ownership.lane_container_id != lane_container_id
        or recorded_cgroup.container_id != lane_container_id
        or recorded_cgroup.incarnation_id != ownership.incarnation_id
        or not _incarnations_match(ownership.launch_daemon_incarnation, request.current_daemon_incarnation)
    ):
        raise WorkspaceProbeError(ERR_LANE_PROBE_FENCE_UNPROVABLE, "Unprovable launch provenance or cgroup")


@contextlib.contextmanager
def acquire_worktree_probe_fence(
    *,
    db: WorkflowStore,
    port: PodmanProbePort,
    request: WorktreeProbeRequest,
    lease_port: WorkflowLeasePort,
    degraded_checker: Callable[[], None],
    clock: Callable[[], int] | None = None,
) -> Iterator[LaneWorktreeProbeFence]:
    """Acquire the cooperative host-managed lifecycle fence around a WorkspaceProbe capture.

    Permanent per-worktree lockfiles (`$STATE/locks/worktree-<worktree_id>.lock`) are never
    unlinked at runtime; `(st_dev, st_ino)` and `st_nlink >= 1` are verified on acquisition and
    re-verified post-capture. Fails closed with `STORE_DEGRADED_HALT` if degraded or missing
    `degraded_checker`, and with `LANE_PROBE_FENCE_UNPROVABLE` if launch provenance does not match
    `current_daemon_incarnation`, `recorded_cgroup` is absent/unbound,
    `ownership.incarnation_id != expected_lane_fence.incarnation_id`, or `lease_port` is missing.
    """
    _assert_not_degraded(degraded_checker)
    _validate_probe_request_pre_lock(request, lease_port)
    ownership = request.ownership
    recorded_cgroup = request.recorded_cgroup
    lane_container_id = request.lane_container_id
    # _validate_probe_request_pre_lock has already refused a missing recorded_cgroup.
    assert recorded_cgroup is not None

    uid = os.geteuid() if request.expected_uid is None else request.expected_uid
    mutex = worktree_lifecycle_mutex(ownership.worktree_id)
    if not mutex.acquire(blocking=False):
        raise WorkspaceProbeError(ERR_WORKTREE_PROBE_IN_PROGRESS, "Worktree lifecycle mutex busy")

    locks_dir_fd = -1
    lock_fd = -1
    try:
        locks_dir_fd, lock_name, lock_fd = _open_worktree_lock_fd(
            request.state_root,
            ownership.worktree_id,
            expected_uid=uid,
            forbidden_sandbox_roots=request.forbidden_sandbox_roots,
        )
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise WorkspaceProbeError(
                ERR_WORKTREE_PROBE_IN_PROGRESS, "Worktree lockfile already held"
            ) from exc
        except OSError as exc:
            raise WorkspaceProbeError(
                ERR_LANE_PROBE_FENCE_UNPROVABLE, f"Worktree flock failed: {exc}"
            ) from exc
        lock_dev_ino = _verify_flocked_inode(locks_dir_fd, lock_name, lock_fd)

        assert_exclusive_lane_lease_and_step(
            db,
            run_id=ownership.run_id,
            lane_key=ownership.lane_key,
            expected_fence=request.expected_lane_fence,
            current_daemon_incarnation=request.current_daemon_incarnation,
            lease_port=lease_port,
            degraded_checker=degraded_checker,
            clock=clock,
        )
        wt_pre_st = verify_worktree_mountpoint_identity(
            worktree_id=ownership.worktree_id,
            verified_worktree_host_path=request.verified_worktree_host_path,
            expected_uid=uid,
            forbidden_sandbox_roots=request.forbidden_sandbox_roots,
        )
        pre_info = assert_lane_container_quiesced(
            port=port,
            lane_container_id=lane_container_id,
            recorded_cgroup=recorded_cgroup,
            expected_ownership=ownership,
            expected_worktree_dev_ino=(wt_pre_st.st_dev, wt_pre_st.st_ino),
            current_daemon_incarnation=request.current_daemon_incarnation,
        )
        assert_no_other_containers_on_worktree(
            port=port,
            worktree_id=ownership.worktree_id,
            verified_worktree_host_path=request.verified_worktree_host_path,
            allowed_quiesced_container_id=lane_container_id,
        )

        yield LaneWorktreeProbeFence(
            ownership=ownership,
            current_daemon_incarnation=request.current_daemon_incarnation,
            expected_lane_fence=request.expected_lane_fence,
            lane_container_id=lane_container_id,
            recorded_cgroup=recorded_cgroup,
            verified_worktree_host_path=request.verified_worktree_host_path,
            pre_restart_count=pre_info.restart_count,
            pre_started_at=pre_info.started_at,
            pre_finished_at=pre_info.finished_at,
            wt_pre_identity=(wt_pre_st.st_dev, wt_pre_st.st_ino, wt_pre_st.st_ctime_ns),
            locks_dir_fd=locks_dir_fd,
            lock_name=lock_name,
            lock_fd=lock_fd,
            lock_pre_dev_ino=lock_dev_ino,
        )
    finally:
        try:
            try:
                if lock_fd >= 0:
                    try:
                        fcntl.flock(lock_fd, fcntl.LOCK_UN)
                    finally:
                        os.close(lock_fd)
            finally:
                if locks_dir_fd >= 0:
                    os.close(locks_dir_fd)
        finally:
            mutex.release()


def assert_probe_fence_intact_post_capture(
    *,
    db: WorkflowStore,
    port: PodmanProbePort,
    fence: LaneWorktreeProbeFence,
    lease_port: WorkflowLeasePort,
    degraded_checker: Callable[[], None],
    expected_uid: int | None = None,
    forbidden_sandbox_roots: tuple[Path, ...] = (),
    clock: Callable[[], int] | None = None,
) -> None:
    """Defense-in-depth post-capture re-check over observable host state alongside the cooperative lock.

    Re-verifies non-degraded store state, permanent lockfile inode identity (`LOCK_INODE_CHANGED`),
    container quiescence and unchanged lifecycle timestamps, zero overlapping containers, unchanged
    worktree root identity, and unchanged SQLite/lease execution authority before accepting probe output.
    """
    _assert_not_degraded(degraded_checker)
    uid = os.geteuid() if expected_uid is None else expected_uid
    try:
        if fence.ownership.incarnation_id != fence.expected_lane_fence.incarnation_id:
            raise WorkspaceProbeError(ERR_LANE_PROBE_FENCE_UNPROVABLE, "Incarnation binding mismatch")
        _verify_flocked_inode(
            fence.locks_dir_fd,
            fence.lock_name,
            fence.lock_fd,
            expected_dev_ino=fence.lock_pre_dev_ino,
            err_code="LOCK_INODE_CHANGED",
        )
        post_info = assert_lane_container_quiesced(
            port=port,
            lane_container_id=fence.lane_container_id,
            recorded_cgroup=fence.recorded_cgroup,
            expected_ownership=fence.ownership,
            expected_worktree_dev_ino=fence.wt_pre_identity[:2],
            current_daemon_incarnation=fence.current_daemon_incarnation,
        )
        if (
            post_info.restart_count != fence.pre_restart_count
            or post_info.started_at != fence.pre_started_at
            or post_info.finished_at != fence.pre_finished_at
        ):
            raise WorkspaceProbeError("CONTAINER_LIFECYCLE_CHANGED", "Container timestamps or restart_count changed")
        assert_no_other_containers_on_worktree(
            port=port,
            worktree_id=fence.ownership.worktree_id,
            verified_worktree_host_path=fence.verified_worktree_host_path,
            allowed_quiesced_container_id=fence.lane_container_id,
        )
        wt_post_st = verify_worktree_mountpoint_identity(
            worktree_id=fence.ownership.worktree_id,
            verified_worktree_host_path=fence.verified_worktree_host_path,
            expected_uid=uid,
            forbidden_sandbox_roots=forbidden_sandbox_roots,
        )
        if (wt_post_st.st_dev, wt_post_st.st_ino, wt_post_st.st_ctime_ns) != fence.wt_pre_identity:
            raise WorkspaceProbeError("WORKTREE_IDENTITY_CHANGED", "Worktree root inode or ctime changed")
        assert_exclusive_lane_lease_and_step(
            db,
            run_id=fence.ownership.run_id,
            lane_key=fence.ownership.lane_key,
            expected_fence=fence.expected_lane_fence,
            current_daemon_incarnation=fence.current_daemon_incarnation,
            lease_port=lease_port,
            degraded_checker=degraded_checker,
            clock=clock,
        )
    except WorkflowDegradedError:
        raise
    except WorkspaceProbeError as exc:
        if exc.code.startswith(ERR_PROBE_LIFECYCLE_FENCE_BROKEN):
            raise
        raise WorkspaceProbeError(f"{ERR_PROBE_LIFECYCLE_FENCE_BROKEN}:{exc.code}", exc.detail) from exc
    except WorkflowStoreError as exc:
        raise WorkspaceProbeError(f"{ERR_PROBE_LIFECYCLE_FENCE_BROKEN}:{exc.code}", exc.detail) from exc


def build_probe_podman_argv(
    *,
    fence: LaneWorktreeProbeFence,
    mcs_level: str,
    pinned_image_id: str,
    timeout_s: int,
    memory_mb: int,
    pids_limit: int,
    probe_script: str,
    probe_args: tuple[str, ...] = (),
) -> list[str]:
    """Build hardened read-only Podman argv for a fenced WorkspaceProbe container."""
    mount_src = _validate_host_mount_path(fence.verified_worktree_host_path)
    if type(pinned_image_id) is not str or not IMAGE_ID_RE.match(pinned_image_id):
        raise WorkspaceProbeError("UNPINNED_PROBE_IMAGE_ID", "Probe image must be pinned sha256:<64-hex>")
    if type(mcs_level) is not str or not _MCS_LEVEL_RE.match(mcs_level):
        raise WorkspaceProbeError("INVALID_PROBE_MCS_LEVEL", f"Unsafe SELinux MCS level: {mcs_level!r}")
    if type(probe_script) is not str or not probe_script.strip() or "\x00" in probe_script:
        raise WorkspaceProbeError("INVALID_PROBE_SCRIPT", "probe_script must be non-empty without NUL")
    if any(type(arg) is not str or "\x00" in arg for arg in probe_args):
        raise WorkspaceProbeError("INVALID_PROBE_ARGS", "probe_args must be str without NUL")
    require_strict_int(timeout_s, label="timeout_s", min_value=1, max_value=3600)
    require_strict_int(memory_mb, label="memory_mb", min_value=64, max_value=16384)
    require_strict_int(pids_limit, label="pids_limit", min_value=8, max_value=4096)
    outer_timeout = timeout_s + 10
    return [
        "timeout",
        "-k",
        "5s",
        f"{outer_timeout}s",
        "podman",
        "run",
        "--rm",
        "--network=none",
        "--http-proxy=false",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,size=256m",
        f"--timeout={timeout_s}",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--security-opt=label=level:{mcs_level}",
        "--cpus=1",
        f"--pids-limit={pids_limit}",
        f"--memory={memory_mb}m",
        "--userns=keep-id",
        f"--mount=type=bind,src={mount_src},dst=/workspace,readonly=true",
        "--entrypoint",
        "python3",
        pinned_image_id,
        "-I",
        "-c",
        probe_script,
        *probe_args,
    ]


def run_workspace_probe(
    *,
    db: WorkflowStore,
    port: PodmanProbePort,
    request: WorktreeProbeRequest,
    lease_port: WorkflowLeasePort,
    degraded_checker: Callable[[], None],
    clock: Callable[[], int] | None = None,
) -> bytes:
    """Execute a read-only probe strictly inside a continuously held LaneWorktreeProbeFence."""
    _assert_not_degraded(degraded_checker)
    with acquire_worktree_probe_fence(
        db=db,
        port=port,
        request=request,
        lease_port=lease_port,
        degraded_checker=degraded_checker,
        clock=clock,
    ) as fence:
        argv = build_probe_podman_argv(
            fence=fence,
            mcs_level=request.mcs_level,
            pinned_image_id=request.pinned_image_id,
            timeout_s=request.timeout_s,
            memory_mb=request.memory_mb,
            pids_limit=request.pids_limit,
            probe_script=request.probe_script,
            probe_args=request.probe_args,
        )
        _assert_not_degraded(degraded_checker)
        raw_stdout = port.run_bounded_probe(
            argv,
            max_stdout_bytes=MAX_PROBE_DIFF_BYTES + 8192,
            max_stderr_bytes=MAX_STDERR_BYTES,
        )
        assert_probe_fence_intact_post_capture(
            db=db,
            port=port,
            fence=fence,
            lease_port=lease_port,
            degraded_checker=degraded_checker,
            expected_uid=request.expected_uid,
            forbidden_sandbox_roots=request.forbidden_sandbox_roots,
            clock=clock,
        )
        return raw_stdout


def _open_dir_nofollow(path: Path | str, *, err_code: str) -> int:
    try:
        fd = os.open(os.fspath(path), _DIR_OPEN_FLAGS)
    except OSError as exc:
        raise WorkspaceProbeError(err_code, f"Cannot open directory {path}: {exc}") from exc
    # O_DIRECTORY | O_NOFOLLOW opens only a real directory, never a symlink or another file type.
    return fd


def _open_dir_at_nofollow(parent_fd: int, name: str, *, err_code: str) -> int:
    try:
        fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=parent_fd)
    except OSError as exc:
        raise WorkspaceProbeError(err_code, f"Cannot open subdir {name!r}: {exc}") from exc
    # O_DIRECTORY | O_NOFOLLOW opens only a real directory, never a symlink or another file type.
    return fd


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise WorkspaceProbeError("PROBE_SHORT_WRITE", "Short write while staging clean-git file")
        written += n


def _write_exclusive_at(dir_fd: int, name: str, data: bytes, *, mode: int) -> None:
    fd = os.open(name, _CREATE_EXCL_FLAGS, mode, dir_fd=dir_fd)
    try:
        _write_all_fd(fd, data)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def _read_regular_file_at_bounded(
    dir_fd: int,
    name: str,
    *,
    max_bytes: int,
    meta_err_code: str,
    size_err_code: str,
) -> bytes:
    try:
        fd = os.open(name, _FILE_OPEN_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        raise WorkspaceProbeError(meta_err_code, f"Cannot open file {name!r}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise WorkspaceProbeError(meta_err_code, f"Invalid file metadata for {name!r}")
        if st.st_size > max_bytes:
            raise WorkspaceProbeError(size_err_code, f"File {name!r} exceeds byte limit")
        if max_bytes == 0:
            if os.read(fd, 1):
                raise WorkspaceProbeError(size_err_code, f"File {name!r} exceeds byte limit")
            return b""
        try:
            return read_exact_bounded(fd, max_bytes)
        except WorkspaceProbeError as exc:
            raise WorkspaceProbeError(size_err_code, exc.detail) from exc
    finally:
        os.close(fd)


def _validate_object_format(object_format: str) -> GitObjectFormat:
    if object_format == _OBJECT_FORMAT_SHA1:
        return _OBJECT_FORMAT_SHA1
    if object_format == _OBJECT_FORMAT_SHA256:
        return _OBJECT_FORMAT_SHA256
    raise WorkspaceProbeError(
        "INVALID_GIT_OBJECT_FORMAT",
        f"Unsupported git object_format: {object_format!r}",
    )


def _git_object_format_from_oid(oid: str) -> GitObjectFormat:
    validate_git_oid(oid, label="expected_base_commit_sha")
    return _OBJECT_FORMAT_SHA256 if len(oid) == 64 else _OBJECT_FORMAT_SHA1


def _copy_object_subdir(
    sub_src_fd: int,
    sub_dst_fd: int,
    entry: str,
    *,
    file_count: int,
    total_bytes: int,
    max_files: int,
    max_bytes: int,
    object_format: GitObjectFormat = _OBJECT_FORMAT_SHA1,
) -> tuple[int, int]:
    pack_re = _PACK_FILE_SHA256_RE if object_format == _OBJECT_FORMAT_SHA256 else _PACK_FILE_SHA1_RE
    loose_re = _LOOSE_OBJ_SHA256_RE if object_format == _OBJECT_FORMAT_SHA256 else _LOOSE_OBJ_SHA1_RE
    for fname in sorted(os.listdir(sub_src_fd)):
        if entry == "pack":
            if not pack_re.match(fname):
                raise WorkspaceProbeError(f"HOSTILE_GIT_PACK_FILE:{fname}")
        elif not loose_re.match(fname):
            raise WorkspaceProbeError(f"HOSTILE_GIT_LOOSE_OBJ:{entry}/{fname}")
        file_count += 1
        if file_count > max_files:
            raise WorkspaceProbeError("PROBE_GIT_OBJECTS_FILE_LIMIT", "Git object file limit exceeded")
        remaining = max_bytes - total_bytes
        if remaining < 0:
            raise WorkspaceProbeError(_ERR_GIT_OBJECTS_BYTE_LIMIT, "Git object byte limit exceeded")
        data = _read_regular_file_at_bounded(
            sub_src_fd,
            fname,
            max_bytes=remaining,
            meta_err_code=f"HOSTILE_GIT_OBJECT_META:{entry}/{fname}",
            size_err_code=_ERR_GIT_OBJECTS_BYTE_LIMIT,
        )
        total_bytes += len(data)
        _write_exclusive_at(sub_dst_fd, fname, data, mode=0o400)
    return file_count, total_bytes


def copy_verified_git_objects(
    git_fd: int,
    dst_objects_dir: str | Path,
    *,
    max_files: int = MAX_GIT_OBJECT_FILES,
    max_bytes: int = MAX_GIT_OBJECT_BYTES,
    object_format: GitObjectFormat = _OBJECT_FORMAT_SHA1,
) -> tuple[int, int]:
    """Copy verified regular files from .git/objects into clean-git/objects under strict caps."""
    fmt = _validate_object_format(object_format)
    src_obj_fd = _open_dir_at_nofollow(git_fd, "objects", err_code="HOSTILE_GIT_OBJECTS_DIR")
    dst_obj_fd = -1
    file_count = 0
    total_bytes = 0
    try:
        os.mkdir(dst_objects_dir, 0o700)
        dst_obj_fd = _open_dir_nofollow(dst_objects_dir, err_code="CLEAN_GIT_OBJECTS_DIR")
        for entry in sorted(os.listdir(src_obj_fd)):
            if entry not in ("info", "pack") and not FANOUT_DIR_RE.match(entry):
                raise WorkspaceProbeError(f"HOSTILE_GIT_OBJECTS_DIR:{entry}")
            sub_src_fd = _open_dir_at_nofollow(src_obj_fd, entry, err_code=f"HOSTILE_GIT_OBJECTS_DIR:{entry}")
            try:
                if entry == "info":
                    info_entries = sorted(os.listdir(sub_src_fd))
                    if info_entries:
                        raise WorkspaceProbeError(f"{_ERR_HOSTILE_GIT_OBJECTS_INFO}:{info_entries[0]}")
                    continue
                os.mkdir(entry, 0o700, dir_fd=dst_obj_fd)
                sub_dst_fd = _open_dir_at_nofollow(dst_obj_fd, entry, err_code="CLEAN_GIT_OBJECTS_DIR")
                try:
                    file_count, total_bytes = _copy_object_subdir(
                        sub_src_fd,
                        sub_dst_fd,
                        entry,
                        file_count=file_count,
                        total_bytes=total_bytes,
                        max_files=max_files,
                        max_bytes=max_bytes,
                        object_format=fmt,
                    )
                finally:
                    os.close(sub_dst_fd)
            finally:
                os.close(sub_src_fd)
        return file_count, total_bytes
    finally:
        if dst_obj_fd >= 0:
            os.close(dst_obj_fd)
        os.close(src_obj_fd)


def _reject_any_symlink_under(
    dir_fd: int,
    *,
    depth: int = 0,
    entry_counter: list[int] | None = None,
) -> None:
    if depth > _MAX_DIR_WALK_DEPTH:
        raise WorkspaceProbeError("HOSTILE_GIT_DEPTH", "Excessive nesting inside .git")
    counter = [0] if entry_counter is None else entry_counter
    for name in sorted(os.listdir(dir_fd)):
        counter[0] += 1
        if counter[0] > _MAX_GIT_WALK_ENTRIES:
            raise WorkspaceProbeError("HOSTILE_GIT_ENTRY_LIMIT", "Excessive entries inside .git")
        st = os.lstat(name, dir_fd=dir_fd)
        if stat.S_ISLNK(st.st_mode):
            raise WorkspaceProbeError(_ERR_HOSTILE_GIT_SYMLINK, f"Symlink found in .git: {name!r}")
        if stat.S_ISDIR(st.st_mode):
            sub_fd = _open_dir_at_nofollow(dir_fd, name, err_code=_ERR_HOSTILE_GIT_SYMLINK)
            try:
                _reject_any_symlink_under(sub_fd, depth=depth + 1, entry_counter=counter)
            finally:
                os.close(sub_fd)


def _path_exists_nofollow(root_fd: int, parts: tuple[str, ...]) -> bool:
    cur_fd = root_fd
    opened: list[int] = []
    try:
        for comp in parts[:-1]:
            try:
                nxt = os.open(comp, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except FileNotFoundError:
                return False
            except OSError as exc:
                raise WorkspaceProbeError("HOSTILE_GIT_DIR", f"Cannot traverse .git/{comp}: {exc}") from exc
            opened.append(nxt)
            cur_fd = nxt
        try:
            os.lstat(parts[-1], dir_fd=cur_fd)
            return True
        except FileNotFoundError:
            return False
    finally:
        for fd in reversed(opened):
            os.close(fd)


def _reject_replace_refs_dir(git_fd: int) -> None:
    try:
        refs_fd = os.open("refs", _DIR_OPEN_FLAGS, dir_fd=git_fd)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise WorkspaceProbeError(_ERR_HOSTILE_GIT_REPLACE_REF, f"Invalid .git/refs: {exc}") from exc
    try:
        try:
            rep_fd = os.open("replace", _DIR_OPEN_FLAGS, dir_fd=refs_fd)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise WorkspaceProbeError(
                _ERR_HOSTILE_GIT_REPLACE_REF, f"Invalid .git/refs/replace: {exc}"
            ) from exc
        try:
            if os.listdir(rep_fd):
                raise WorkspaceProbeError(_ERR_HOSTILE_GIT_REPLACE_REF, "Non-empty refs/replace directory")
        finally:
            os.close(rep_fd)
    finally:
        os.close(refs_fd)


def _reject_packed_replace_refs(git_fd: int) -> bytes | None:
    try:
        os.lstat(_PACKED_REFS_NAME, dir_fd=git_fd)
    except FileNotFoundError:
        return None
    raw = _read_regular_file_at_bounded(
        git_fd,
        _PACKED_REFS_NAME,
        max_bytes=_MAX_REF_FILE_BYTES,
        meta_err_code="HOSTILE_GIT_PACKED_REFS",
        size_err_code="HOSTILE_GIT_PACKED_REFS",
    )
    text = raw.decode(_UTF8, errors="replace")
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("^"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) == 2 and parts[1].startswith(_REPLACE_REFS_PREFIX):
            raise WorkspaceProbeError(_ERR_HOSTILE_GIT_REPLACE_REF, "packed-refs contains refs/replace/")
    return raw


def _copy_single_ref_file(
    src_fd: int,
    dst_fd: int,
    name: str,
    counters: list[int],
) -> None:
    counters[0] += 1
    if counters[0] > _MAX_GIT_REF_FILES:
        raise WorkspaceProbeError("PROBE_GIT_REFS_LIMIT", "Excessive git ref files")
    remaining = _MAX_GIT_REF_BYTES - counters[1]
    if remaining <= 0:
        raise WorkspaceProbeError("PROBE_GIT_REFS_LIMIT", "Excessive git ref bytes")
    data = _read_regular_file_at_bounded(
        src_fd,
        name,
        max_bytes=min(4096, remaining),
        meta_err_code="HOSTILE_GIT_REFS",
        size_err_code="PROBE_GIT_REFS_LIMIT",
    )
    counters[1] += len(data)
    _write_exclusive_at(dst_fd, name, data, mode=0o400)


def _copy_refs_subdir(
    src_fd: int,
    dst_fd: int,
    name: str,
    rel: str,
    depth: int,
    counters: list[int],
) -> None:
    os.mkdir(name, 0o700, dir_fd=dst_fd)
    sub_src = _open_dir_at_nofollow(src_fd, name, err_code="HOSTILE_GIT_REFS")
    sub_dst = -1
    try:
        sub_dst = _open_dir_at_nofollow(dst_fd, name, err_code="CLEAN_GIT_REFS")
        _copy_refs_tree(sub_src, sub_dst, rel_prefix=f"{rel}/", depth=depth + 1, totals=counters)
    finally:
        if sub_dst >= 0:
            os.close(sub_dst)
        os.close(sub_src)


def _copy_refs_tree(
    src_fd: int,
    dst_fd: int,
    *,
    rel_prefix: str = "",
    depth: int = 0,
    totals: list[int] | None = None,
) -> None:
    if depth > _MAX_DIR_WALK_DEPTH:
        raise WorkspaceProbeError("HOSTILE_GIT_DEPTH", "Excessive nesting inside .git/refs")
    counters = [0, 0] if totals is None else totals
    for name in sorted(os.listdir(src_fd)):
        rel = f"{rel_prefix}{name}"
        st = os.lstat(name, dir_fd=src_fd)
        if stat.S_ISLNK(st.st_mode):
            raise WorkspaceProbeError(_ERR_HOSTILE_GIT_SYMLINK, f"Symlink in refs/{rel}")
        if rel == "replace" and stat.S_ISDIR(st.st_mode):
            continue
        if rel == "replace" or rel.startswith("replace/"):
            raise WorkspaceProbeError(_ERR_HOSTILE_GIT_REPLACE_REF, f"Forbidden ref path refs/{rel}")
        if stat.S_ISDIR(st.st_mode):
            _copy_refs_subdir(src_fd, dst_fd, name, rel, depth, counters)
        else:
            _copy_single_ref_file(src_fd, dst_fd, name, counters)


def _copy_verified_head_and_refs(git_fd: int, dst_git_fd: int, packed_refs: bytes | None) -> None:
    head_bytes = _read_regular_file_at_bounded(
        git_fd,
        "HEAD",
        max_bytes=4096,
        meta_err_code="HOSTILE_GIT_HEAD",
        size_err_code="HOSTILE_GIT_HEAD",
    )
    _write_exclusive_at(dst_git_fd, "HEAD", head_bytes, mode=0o400)
    if packed_refs is not None:
        _write_exclusive_at(dst_git_fd, _PACKED_REFS_NAME, packed_refs, mode=0o400)
    os.mkdir("refs", 0o700, dir_fd=dst_git_fd)
    src_refs_fd = _open_dir_at_nofollow(git_fd, "refs", err_code="HOSTILE_GIT_REFS")
    dst_refs_fd = -1
    try:
        dst_refs_fd = _open_dir_at_nofollow(dst_git_fd, "refs", err_code="CLEAN_GIT_REFS")
        _copy_refs_tree(src_refs_fd, dst_refs_fd)
    finally:
        if dst_refs_fd >= 0:
            os.close(dst_refs_fd)
        os.close(src_refs_fd)


def build_clean_git_dir(
    wt_fd: int,
    clean_git_dir: str | Path,
    *,
    max_object_files: int = MAX_GIT_OBJECT_FILES,
    max_object_bytes: int = MAX_GIT_OBJECT_BYTES,
    object_format: GitObjectFormat = _OBJECT_FORMAT_SHA1,
) -> Path:
    """Build a self-contained bare clean-git directory from wt_fd/.git without trusting .git/config."""
    fmt = _validate_object_format(object_format)
    clean_config = _CLEAN_GIT_CONFIG_SHA256 if fmt == _OBJECT_FORMAT_SHA256 else _CLEAN_GIT_CONFIG_SHA1
    git_fd = _open_dir_at_nofollow(wt_fd, ".git", err_code="HOSTILE_GIT_DIR")
    dst_path = Path(clean_git_dir)
    try:
        _reject_any_symlink_under(git_fd)
        forbidden_entries = (
            (("objects", "info", "alternates"), _ERR_HOSTILE_GIT_OBJECTS_INFO),
            (("info", "grafts"), "HOSTILE_GIT_GRAFTS"),
            (("shallow",), "HOSTILE_GIT_SHALLOW"),
            (("commondir",), "HOSTILE_GIT_COMMONDIR"),
        )
        for parts, err_code in forbidden_entries:
            if _path_exists_nofollow(git_fd, parts):
                raise WorkspaceProbeError(err_code, f"Forbidden .git entry: {'/'.join(parts)}")
        _reject_replace_refs_dir(git_fd)
        packed_refs = _reject_packed_replace_refs(git_fd)

        os.mkdir(dst_path, 0o700)
        dst_git_fd = _open_dir_nofollow(dst_path, err_code="CLEAN_GIT_DIR")
        try:
            _write_exclusive_at(dst_git_fd, "config", clean_config.encode(_UTF8), mode=0o400)
            _copy_verified_head_and_refs(git_fd, dst_git_fd, packed_refs)
        finally:
            os.close(dst_git_fd)
        copy_verified_git_objects(
            git_fd,
            dst_path / "objects",
            max_files=max_object_files,
            max_bytes=max_object_bytes,
            object_format=fmt,
        )
    finally:
        os.close(git_fd)
    return dst_path


def _hardened_git_env(clean_git_dir: Path) -> dict[str, str]:
    git_str = str(clean_git_dir)
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_DIR": git_str,
        "GIT_COMMON_DIR": git_str,
        "GIT_OBJECT_DIRECTORY": str(clean_git_dir / "objects"),
        "GIT_ALTERNATE_OBJECT_DIRECTORIES": "",
        "GIT_GRAFT_FILE": "/dev/null",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ALLOW_PROTOCOL": "none",
        "LC_ALL": "C",
    }


def _kill_and_reap(proc: subprocess.Popen[bytes]) -> None:
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def _record_pipe_chunk(
    *,
    is_stdout: bool,
    chunk: bytes,
    out_chunks: list[bytes],
    err_chunks: list[bytes],
    counts: list[int],
    max_stdout_bytes: int,
    max_stderr_bytes: int,
    proc: subprocess.Popen[bytes],
    overflow_code: str,
) -> None:
    if is_stdout:
        counts[0] += len(chunk)
        if counts[0] > max_stdout_bytes:
            _kill_and_reap(proc)
            raise WorkspaceProbeError(overflow_code, "Probe stdout exceeded ceiling")
        out_chunks.append(chunk)
        return
    if counts[1] < max_stderr_bytes:
        keep = chunk[: max_stderr_bytes - counts[1]]
        err_chunks.append(keep)
        counts[1] += len(keep)


def _step_pipe_selector(
    sel: selectors.BaseSelector,
    *,
    wait_s: float,
    out_chunks: list[bytes],
    err_chunks: list[bytes],
    counts: list[int],
    max_stdout_bytes: int,
    max_stderr_bytes: int,
    proc: subprocess.Popen[bytes],
    overflow_code: str,
) -> None:
    for key, _ in sel.select(timeout=wait_s):
        try:
            chunk = os.read(key.fd, _READ_CHUNK_BYTES)
        except BlockingIOError:
            continue
        if not chunk:
            sel.unregister(key.fileobj)
            continue
        _record_pipe_chunk(
            is_stdout=bool(key.data),
            chunk=chunk,
            out_chunks=out_chunks,
            err_chunks=err_chunks,
            counts=counts,
            max_stdout_bytes=max_stdout_bytes,
            max_stderr_bytes=max_stderr_bytes,
            proc=proc,
            overflow_code=overflow_code,
        )


def _drain_bounded_pipes(
    proc: subprocess.Popen[bytes],
    *,
    max_stdout_bytes: int,
    max_stderr_bytes: int,
    timeout_s: float,
    overflow_code: str,
) -> tuple[int, bytes, bytes]:
    stdout_pipe = proc.stdout
    stderr_pipe = proc.stderr
    if stdout_pipe is None or stderr_pipe is None:
        raise WorkspaceProbeError("PROBE_PIPE_ERROR", "Missing subprocess pipes")
    os.set_blocking(stdout_pipe.fileno(), False)
    os.set_blocking(stderr_pipe.fileno(), False)
    sel = selectors.DefaultSelector()
    sel.register(stdout_pipe, selectors.EVENT_READ, data=True)
    sel.register(stderr_pipe, selectors.EVENT_READ, data=False)
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    counts = [0, 0]
    deadline = time.monotonic() + timeout_s
    try:
        while sel.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _kill_and_reap(proc)
                raise WorkspaceProbeError("PROBE_TIMEOUT", "Probe subprocess timed out")
            _step_pipe_selector(
                sel,
                wait_s=min(remaining, 0.25),
                out_chunks=out_chunks,
                err_chunks=err_chunks,
                counts=counts,
                max_stdout_bytes=max_stdout_bytes,
                max_stderr_bytes=max_stderr_bytes,
                proc=proc,
                overflow_code=overflow_code,
            )
    finally:
        sel.close()
        stdout_pipe.close()
        stderr_pipe.close()
    remaining = max(0.1, deadline - time.monotonic())
    try:
        rc = proc.wait(timeout=remaining)
    except subprocess.TimeoutExpired as exc:
        _kill_and_reap(proc)
        raise WorkspaceProbeError("PROBE_TIMEOUT", "Probe subprocess timed out waiting for exit") from exc
    return rc, b"".join(out_chunks), b"".join(err_chunks)


def _run_git_bytes(
    clean_git_dir: Path,
    *git_args: str,
    max_bytes: int,
    overflow_code: str = "PROBE_GIT_OUTPUT_TOO_LARGE",
    timeout_s: float = 60.0,
) -> bytes:
    argv = [
        "git",
        *HARDENED_GIT_FLAGS,
        "-c",
        f"safe.directory={clean_git_dir}",
        *git_args,
    ]
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_hardened_git_env(clean_git_dir),
    )
    rc, stdout_b, stderr_b = _drain_bounded_pipes(
        proc,
        max_stdout_bytes=max_bytes,
        max_stderr_bytes=MAX_STDERR_BYTES,
        timeout_s=timeout_s,
        overflow_code=overflow_code,
    )
    if rc != 0:
        err_text = stderr_b.decode(_UTF8, errors="replace").strip()
        raise WorkspaceProbeError("PROBE_GIT_FAILED", f"git {git_args[0]} failed ({rc}): {err_text}")
    return stdout_b


def _run_git_text(clean_git_dir: Path, *git_args: str, max_bytes: int = 65536) -> str:
    raw = _run_git_bytes(clean_git_dir, *git_args, max_bytes=max_bytes)
    try:
        return raw.decode(_UTF8, errors="strict").strip()
    except UnicodeDecodeError as exc:
        raise WorkspaceProbeError("PROBE_GIT_NON_UTF8", f"Non-UTF-8 git output: {exc}") from exc


def _git_rev_parse_oid(clean_git_dir: Path, spec: str, *, label: str) -> str:
    return validate_git_oid(
        _run_git_text(clean_git_dir, "rev-parse", "--verify", spec),
        label=label,
    )


def _validate_tree_relpath(
    relpath: str,
    *,
    seen_folded: set[str],
    seen_dirs: set[str],
) -> tuple[str, ...]:
    if not relpath or relpath.startswith("/") or relpath.endswith("/"):
        raise WorkspaceProbeError(f"HOSTILE_TREE_PATH:{relpath!r}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in relpath):
        raise WorkspaceProbeError(f"HOSTILE_TREE_CONTROL_CHAR:{relpath!r}")
    parts = tuple(relpath.split("/"))
    for comp in parts:
        if comp in ("", ".", "..") or comp.lower() == ".git":
            raise WorkspaceProbeError(f"HOSTILE_TREE_COMPONENT:{relpath!r}")
    folded = relpath.casefold()
    if folded in seen_folded or folded in seen_dirs:
        raise WorkspaceProbeError(f"HOSTILE_TREE_DUPLICATE_OR_CLASH:{relpath!r}")
    seen_folded.add(folded)
    for idx in range(1, len(parts)):
        prefix = "/".join(parts[:idx]).casefold()
        if prefix in seen_folded:
            raise WorkspaceProbeError(f"HOSTILE_TREE_FILE_DIR_CLASH:{relpath!r}")
        seen_dirs.add(prefix)
    return parts


def _parse_ls_tree_record(rec: bytes, *, with_size: bool) -> tuple[str, str, int, str]:
    meta_b, sep, path_b = rec.partition(b"\t")
    if not sep:
        raise WorkspaceProbeError("MALFORMED_LS_TREE_RECORD")
    try:
        tokens = meta_b.decode(_ASCII, errors="strict").split()
    except UnicodeDecodeError as exc:
        raise WorkspaceProbeError("MALFORMED_LS_TREE_RECORD", f"Non-ASCII ls-tree metadata: {exc}") from exc
    expected_len = 4 if with_size else 3
    if len(tokens) != expected_len:
        raise WorkspaceProbeError("MALFORMED_LS_TREE_RECORD")
    mode_s, obj_type_s, oid_s = tokens[0], tokens[1], tokens[2]
    if mode_s not in ALLOWED_TREE_MODES or obj_type_s != "blob" or not HEX_OID_RE.match(oid_s):
        raise WorkspaceProbeError(f"HOSTILE_TREE_MODE:{mode_s}:{obj_type_s}")
    try:
        size_val = int(tokens[3]) if with_size else 0
    except ValueError as exc:
        raise WorkspaceProbeError("MALFORMED_LS_TREE_RECORD", f"Invalid blob size: {exc}") from exc
    try:
        relpath = path_b.decode(_UTF8, errors="strict")
    except UnicodeDecodeError as exc:
        raise WorkspaceProbeError("HOSTILE_TREE_PATH", f"Non-UTF-8 tree path: {exc}") from exc
    return mode_s, oid_s, size_val, relpath


def assert_tree_safe_and_bounded(
    clean_git_dir: Path,
    tree_oid: str,
    *,
    max_files: int = MAX_EXTRACTED_TREE_FILES,
    max_bytes: int = MAX_UNCOMPRESSED_TREE_BYTES,
) -> None:
    """Validate every entry in tree_oid against ALLOWED_TREE_MODES, path hygiene, and caps."""
    validate_git_oid(tree_oid, label="tree_oid")
    raw_listing = _run_git_bytes(
        clean_git_dir, "ls-tree", "-r", "-l", "-z", tree_oid, max_bytes=MAX_LS_TREE_BYTES
    )
    seen_folded: set[str] = set()
    seen_dirs: set[str] = set()
    file_count = 0
    total_bytes = 0
    for rec in raw_listing.split(b"\x00"):
        if not rec:
            continue
        _, _, size_val, relpath = _parse_ls_tree_record(rec, with_size=True)
        _validate_tree_relpath(relpath, seen_folded=seen_folded, seen_dirs=seen_dirs)
        file_count += 1
        total_bytes += size_val
        if file_count > max_files:
            raise WorkspaceProbeError("PROBE_TREE_FILE_COUNT_EXCEEDED")
        if total_bytes > max_bytes:
            raise WorkspaceProbeError("PROBE_TREE_SIZE_EXCEEDED")


def _write_tree_blob_nofollow(
    dst_root_fd: int,
    parts: tuple[str, ...],
    blob_bytes: bytes,
    *,
    mode: int,
) -> None:
    cur_fd = dst_root_fd
    opened: list[int] = []
    try:
        for comp in parts[:-1]:
            try:
                os.mkdir(comp, 0o700, dir_fd=cur_fd)
            except FileExistsError:
                pass
            nxt = _open_dir_at_nofollow(cur_fd, comp, err_code="EXTRACT_DIR_UNSAFE")
            opened.append(nxt)
            cur_fd = nxt
        _write_exclusive_at(cur_fd, parts[-1], blob_bytes, mode=mode)
    finally:
        for fd in reversed(opened):
            os.close(fd)


def _read_exact_stream(stream: IO[bytes], length: int) -> bytes:
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = stream.read(min(_READ_CHUNK_BYTES, remaining))
        if not chunk:
            raise WorkspaceProbeError("CAT_FILE_TRUNCATED", "Unexpected EOF reading cat-file blob")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _parse_ls_tree_entries(
    raw_listing: bytes,
    *,
    max_files: int,
    subpath_prefix: str | None,
) -> list[tuple[str, str, tuple[str, ...]]]:
    entries: list[tuple[str, str, tuple[str, ...]]] = []
    seen_folded: set[str] = set()
    seen_dirs: set[str] = set()
    for rec in raw_listing.split(b"\x00"):
        if not rec:
            continue
        mode_s, oid_s, _, relpath = _parse_ls_tree_record(rec, with_size=False)
        parts = _validate_tree_relpath(relpath, seen_folded=seen_folded, seen_dirs=seen_dirs)
        if subpath_prefix is not None:
            if not relpath.startswith(subpath_prefix):
                continue
            stripped = relpath[len(subpath_prefix) :]
            if not stripped:
                raise WorkspaceProbeError("HOSTILE_TREE_EMPTY_SUBPATH")
            parts = tuple(stripped.split("/"))
        entries.append((mode_s, oid_s, parts))
        if len(entries) > max_files:
            raise WorkspaceProbeError("PROBE_TREE_FILE_COUNT_EXCEEDED")
    return entries


def _close_popen_pipes(proc: subprocess.Popen[bytes]) -> None:
    for pipe in (proc.stdin, proc.stdout, proc.stderr):
        if pipe is not None and not pipe.closed:
            pipe.close()


def _extract_single_cat_file_blob(
    proc: subprocess.Popen[bytes],
    *,
    mode_s: str,
    oid_s: str,
    parts: tuple[str, ...],
    dst_root_fd: int,
    total_bytes: int,
    max_bytes: int,
) -> int:
    stdin_pipe = proc.stdin
    stdout_pipe = proc.stdout
    if stdin_pipe is None or stdout_pipe is None:
        raise WorkspaceProbeError("CAT_FILE_PIPE_ERROR")
    stdin_pipe.write(f"{oid_s}\n".encode(_ASCII))
    stdin_pipe.flush()
    try:
        header = stdout_pipe.readline().decode(_ASCII, errors="strict").rstrip("\n")
    except UnicodeDecodeError as exc:
        raise WorkspaceProbeError(f"{_ERR_CAT_FILE_MISMATCH}:{oid_s}", f"Non-ASCII cat-file header: {exc}") from exc
    header_parts = header.split(" ")
    if len(header_parts) != 3 or header_parts[0] != oid_s or header_parts[1] != "blob":
        raise WorkspaceProbeError(f"{_ERR_CAT_FILE_MISMATCH}:{oid_s}")
    try:
        blob_size = int(header_parts[2])
    except ValueError as exc:
        raise WorkspaceProbeError(f"{_ERR_CAT_FILE_MISMATCH}:{oid_s}", f"Invalid blob size: {exc}") from exc
    if blob_size < 0 or total_bytes + blob_size > max_bytes:
        raise WorkspaceProbeError("PROBE_TREE_SIZE_EXCEEDED")
    blob_bytes = _read_exact_stream(stdout_pipe, blob_size)
    if stdout_pipe.read(1) != b"\n":
        raise WorkspaceProbeError("CAT_FILE_FRAMING_ERROR")
    file_mode = 0o755 if mode_s == "100755" else 0o644
    _write_tree_blob_nofollow(dst_root_fd, parts, blob_bytes, mode=file_mode)
    return total_bytes + blob_size


def extract_tree_raw(
    clean_git_dir: Path,
    tree_oid: str,
    dst_dir: str | Path,
    *,
    max_files: int = MAX_EXTRACTED_TREE_FILES,
    max_bytes: int = MAX_UNCOMPRESSED_TREE_BYTES,
    subpath_prefix: str | None = None,
) -> int:
    """Raw tree extraction via `git ls-tree -r -z` + `git cat-file --batch` (never `git archive`)."""
    validate_git_oid(tree_oid, label="tree_oid")
    raw_listing = _run_git_bytes(
        clean_git_dir, "ls-tree", "-r", "-z", tree_oid, max_bytes=MAX_LS_TREE_BYTES
    )
    entries = _parse_ls_tree_entries(raw_listing, max_files=max_files, subpath_prefix=subpath_prefix)
    dst_path = Path(dst_dir)
    os.makedirs(dst_path, mode=0o700, exist_ok=True)
    dst_root_fd = _open_dir_nofollow(dst_path, err_code="EXTRACT_DIR_UNSAFE")
    total_bytes = 0
    argv = [
        "git",
        *HARDENED_GIT_FLAGS,
        "-c",
        f"safe.directory={clean_git_dir}",
        "cat-file",
        "--batch",
    ]
    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=_hardened_git_env(clean_git_dir),
    )
    try:
        for mode_s, oid_s, parts in entries:
            total_bytes = _extract_single_cat_file_blob(
                proc,
                mode_s=mode_s,
                oid_s=oid_s,
                parts=parts,
                dst_root_fd=dst_root_fd,
                total_bytes=total_bytes,
                max_bytes=max_bytes,
            )
        # stdin=PIPE, so Popen always provides the pipe.
        assert proc.stdin is not None
        proc.stdin.close()
        rc = proc.wait(timeout=30)
        if rc != 0:
            raise WorkspaceProbeError("CAT_FILE_FAILED", f"git cat-file exited {rc}")
        return len(entries)
    except Exception:
        _kill_and_reap(proc)
        raise
    finally:
        _close_popen_pipes(proc)
        os.close(dst_root_fd)


def _unlink_tree_nofollow(parent_fd: int, name: str, *, depth: int = 0) -> None:
    if depth > _MAX_DIR_WALK_DEPTH:
        raise WorkspaceProbeError("PROBE_TREE_DEPTH_EXCEEDED")
    try:
        st = os.lstat(name, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise WorkspaceProbeError("HOSTILE_TREE_SYMLINK", f"Unexpected symlink: {name!r}")
    if stat.S_ISDIR(st.st_mode):
        sub_fd = _open_dir_at_nofollow(parent_fd, name, err_code="HOSTILE_TREE_SYMLINK")
        try:
            for child in sorted(os.listdir(sub_fd)):
                _unlink_tree_nofollow(sub_fd, child, depth=depth + 1)
        finally:
            os.close(sub_fd)
        os.rmdir(name, dir_fd=parent_fd)
        return
    os.unlink(name, dir_fd=parent_fd)


def _strip_configs_in_dir(
    dir_fd: int,
    *,
    rel_prefix: str,
    removed: list[str],
    depth: int = 0,
) -> None:
    if depth > _MAX_DIR_WALK_DEPTH:
        raise WorkspaceProbeError("PROBE_TREE_DEPTH_EXCEEDED")
    for name in sorted(os.listdir(dir_fd)):
        st = os.lstat(name, dir_fd=dir_fd)
        if stat.S_ISLNK(st.st_mode):
            raise WorkspaceProbeError("HOSTILE_TREE_SYMLINK", f"Symlink in extracted tree: {rel_prefix}{name}")
        if stat.S_ISDIR(st.st_mode):
            sub_fd = _open_dir_at_nofollow(dir_fd, name, err_code="HOSTILE_TREE_SYMLINK")
            try:
                _strip_configs_in_dir(
                    sub_fd,
                    rel_prefix=f"{rel_prefix}{name}/",
                    removed=removed,
                    depth=depth + 1,
                )
            finally:
                os.close(sub_fd)
        elif name in FORBIDDEN_CANDIDATE_CONFIG_FILES:
            os.unlink(name, dir_fd=dir_fd)
            removed.append(f"{rel_prefix}{name}")


def strip_forbidden_candidate_configs(src_dir: Path) -> tuple[str, ...]:
    """Recursively strip all FORBIDDEN_CANDIDATE_CONFIG_FILES under src_dir via O_NOFOLLOW."""
    root_fd = _open_dir_nofollow(src_dir, err_code="VERIFY_SRC_DIR_UNSAFE")
    removed: list[str] = []
    try:
        _strip_configs_in_dir(root_fd, rel_prefix="", removed=removed)
    finally:
        os.close(root_fd)
    return tuple(removed)


def probe_snapshot_worktree(
    worktree_path: Path,
    expected_base_commit_sha: str,
    *,
    scratch_root: Path | None = None,
    max_commits: int = MAX_COMMITS_IN_RANGE,
    max_object_files: int = MAX_GIT_OBJECT_FILES,
    max_object_bytes: int = MAX_GIT_OBJECT_BYTES,
    max_tree_files: int = MAX_EXTRACTED_TREE_FILES,
    max_tree_bytes: int = MAX_UNCOMPRESSED_TREE_BYTES,
    max_diff_bytes: int = MAX_PROBE_DIFF_BYTES,
) -> ProbeSnapshotResult:
    """Copy clean-git, run fsck and bounds checks, and capture canonical base-relative diff."""
    object_format = _git_object_format_from_oid(expected_base_commit_sha)
    wt_fd = _open_dir_nofollow(worktree_path, err_code=ERR_LANE_PROBE_FENCE_UNPROVABLE)
    try:
        with tempfile.TemporaryDirectory(prefix="oc-probe-", dir=scratch_root) as tmp_dir:
            clean_git = build_clean_git_dir(
                wt_fd,
                Path(tmp_dir) / "clean-git",
                max_object_files=max_object_files,
                max_object_bytes=max_object_bytes,
                object_format=object_format,
            )
            commit_sha = _git_rev_parse_oid(clean_git, "HEAD^{commit}", label="commit_sha")
            tree_oid = _git_rev_parse_oid(clean_git, "HEAD^{tree}", label="tree_oid")
            base_sha = _git_rev_parse_oid(
                clean_git, f"{expected_base_commit_sha}^{{commit}}", label="base_commit_sha"
            )
            if base_sha != expected_base_commit_sha:
                raise WorkspaceProbeError(
                    "BASE_COMMIT_OID_MISMATCH", "expected_base_commit_sha peeled to a different commit OID"
                )
            if base_sha == commit_sha:
                raise WorkspaceProbeError("EMPTY_DIFF_NO_COMMITS", "HEAD equals base_commit_sha")
            _run_git_text(clean_git, "merge-base", "--is-ancestor", base_sha, commit_sha)
            try:
                commit_count = int(_run_git_text(clean_git, "rev-list", "--count", f"{base_sha}..{commit_sha}"))
            except ValueError as exc:
                raise WorkspaceProbeError("PROBE_COMMIT_COUNT_EXCEEDED", f"Invalid commit count: {exc}") from exc
            if commit_count <= 0 or commit_count > max_commits:
                raise WorkspaceProbeError(
                    "PROBE_COMMIT_COUNT_EXCEEDED",
                    f"Commit count {commit_count} outside 1..{max_commits}",
                )
            _run_git_text(clean_git, "fsck", "--strict", "--no-dangling")
            assert_tree_safe_and_bounded(
                clean_git,
                tree_oid,
                max_files=max_tree_files,
                max_bytes=max_tree_bytes,
            )
            diff_bytes = _run_git_bytes(
                clean_git,
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--no-renames",
                "--binary",
                "--full-index",
                f"{base_sha}..{commit_sha}",
                max_bytes=max_diff_bytes,
                overflow_code=ERR_PROBE_DIFF_TOO_LARGE,
            )
            if not diff_bytes:
                raise WorkspaceProbeError(ERR_EMPTY_DIFF_NO_CHANGES, "Diff between base and HEAD is empty")
            return ProbeSnapshotResult(
                base_commit_sha=base_sha,
                commit_sha=commit_sha,
                tree_oid=tree_oid,
                diff_bytes=diff_bytes,
            )
    finally:
        os.close(wt_fd)


def _is_ignored_escape_pad(code: int) -> bool:
    return (code < 0x20 and code not in (0x18, 0x1A, 0x1B)) or code == 0x7F


def _step_esc_dispatch(stack: list[int], code: int) -> bool:
    if _is_ignored_escape_pad(code):
        return True
    if code in (0x18, 0x1A):
        stack.pop()
        return True
    intro = _C1_INTRODUCERS.get(code)
    if intro is not None:
        stack.append(intro)
        return True
    if code == 0x5B:
        stack[-1] = _ST_CSI
        return True
    if code == 0x5D:
        stack[-1] = _ST_OSC
        return True
    if code in (0x50, 0x58, 0x5E, 0x5F):
        stack[-1] = _ST_STR
        return True
    if 0x20 <= code <= 0x2F:
        stack[-1] = _ST_ESC_INT
        return True
    stack.pop()
    return 0x30 <= code <= 0x7E


def _step_csi_or_interm(stack: list[int], state: int, code: int) -> bool:
    if _is_ignored_escape_pad(code):
        return True
    if code in (0x18, 0x1A):
        stack.pop()
        return True
    intro = _C1_INTRODUCERS.get(code)
    if intro is not None:
        stack.append(intro)
        return True
    cont_hi = 0x2F if state == _ST_ESC_INT else 0x3F
    final_lo = 0x30 if state == _ST_ESC_INT else 0x40
    if 0x20 <= code <= cont_hi:
        return True
    stack.pop()
    return final_lo <= code <= 0x7E


def _step_string_escape(stack: list[int], state: int, code: int) -> bool:
    if state in (_ST_OSC_ESC, _ST_STR_ESC):
        if _is_ignored_escape_pad(code) or code == 0x1B:
            return True
        if code in (0x5C, 0x18, 0x1A):
            stack.pop()
            return True
        stack[-1] = _ST_ESC
        return False
    if code in (0x9C, 0x18, 0x1A) or (state == _ST_OSC and code == 0x07):
        stack.pop()
        return True
    if code == 0x1B:
        stack[-1] = _ST_OSC_ESC if state == _ST_OSC else _ST_STR_ESC
    return True


def _advance_escape_stack(stack: list[int], code: int) -> bool:
    state = stack[-1]
    if state == _ST_ESC:
        return _step_esc_dispatch(stack, code)
    if state in (_ST_ESC_INT, _ST_CSI):
        return _step_csi_or_interm(stack, state, code)
    return _step_string_escape(stack, state, code)


def _strip_escape_sequences(text: str) -> str:
    """Linear-time stack FSM stripping 7-bit/8-bit, nested, padded, and split escapes."""
    out: list[str] = []
    stack: list[int] = []
    for ch in text:
        code = ord(ch)
        while stack:
            if _advance_escape_stack(stack, code):
                break
        else:
            intro = _C1_INTRODUCERS.get(code)
            if intro is not None:
                stack.append(intro)
            else:
                out.append(ch)
    return "".join(out)


def _is_forbidden_output_char(ch: str) -> bool:
    code = ord(ch)
    if code == 0x7F or 0x80 <= code <= 0x9F or 0xD800 <= code <= 0xDFFF:
        return True
    if code < 0x20 and ch not in ("\n", "\t"):
        return True
    if code in _ZERO_WIDTH_CODEPOINTS:
        return True
    return any(lo <= code <= hi for lo, hi in _BIDI_RANGES)


def _scrub_and_bound_output(stdout_b: bytes, stderr_b: bytes) -> str:
    combined = stdout_b + (b"\n" + stderr_b if stdout_b and stderr_b else stderr_b)
    text = combined.decode(_UTF8, errors="replace")
    stripped = _strip_escape_sequences(text)
    cleaned = "".join(ch for ch in stripped if not _is_forbidden_output_char(ch))
    encoded = cleaned.encode(_UTF8)
    if len(encoded) <= MAX_VERIFY_OUTPUT_BYTES:
        return cleaned
    # cleaned is valid UTF-8, so the only invalid bytes after the cut are an incomplete final
    # character, which "ignore" drops.
    return encoded[:MAX_VERIFY_OUTPUT_BYTES].decode(_UTF8, errors="ignore")


def _default_verify_runner(argv: tuple[str, ...], cwd: Path, timeout_s: int) -> tuple[int, bytes, bytes]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LC_ALL": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    proc = subprocess.Popen(
        list(argv),
        cwd=str(cwd),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    return _drain_bounded_pipes(
        proc,
        max_stdout_bytes=MAX_VERIFY_OUTPUT_BYTES * 4,
        max_stderr_bytes=MAX_STDERR_BYTES,
        timeout_s=float(timeout_s),
        overflow_code="VERIFY_OUTPUT_OVERFLOW",
    )


def _rewrite_verify_argv(template: tuple[str, ...], verify_root: Path) -> tuple[str, ...]:
    root_str = str(verify_root)
    return tuple(arg.replace(_VERIFY_CONTAINER_ROOT, root_str) for arg in template)


def run_base_ref_verify_worktree(
    worktree_path: Path,
    expected_base_commit_sha: str,
    *,
    profile: str = "pytest_unit",
    scratch_root: Path | None = None,
    timeout_s: int = 60,
    command_runner: VerifyCommandRunner | None = None,
) -> VerifyEvidence:
    """Raw-extract HEAD^{tree} + base tests/, strip candidate configs, and run isolated verify."""
    object_format = _git_object_format_from_oid(expected_base_commit_sha)
    if profile not in VERIFY_PROFILE_ALLOWLIST:
        raise WorkspaceProbeError("UNSUPPORTED_VERIFY_PROFILE", f"Unknown verify profile: {profile!r}")
    wt_fd = _open_dir_nofollow(worktree_path, err_code=ERR_LANE_PROBE_FENCE_UNPROVABLE)
    try:
        with tempfile.TemporaryDirectory(prefix="oc-verify-", dir=scratch_root) as tmp_dir:
            tmp_path = Path(tmp_dir)
            clean_git = build_clean_git_dir(
                wt_fd,
                tmp_path / "clean-git",
                object_format=object_format,
            )
            commit_sha = _git_rev_parse_oid(clean_git, "HEAD^{commit}", label="commit_sha")
            tree_oid = _git_rev_parse_oid(clean_git, "HEAD^{tree}", label="tree_oid")
            base_sha = _git_rev_parse_oid(
                clean_git, f"{expected_base_commit_sha}^{{commit}}", label="base_commit_sha"
            )
            if base_sha != expected_base_commit_sha:
                raise WorkspaceProbeError(
                    "BASE_COMMIT_OID_MISMATCH", "expected_base_commit_sha peeled to a different commit OID"
                )
            base_tree_oid = _git_rev_parse_oid(
                clean_git, f"{expected_base_commit_sha}^{{tree}}", label="base_tree_oid"
            )
            _run_git_text(clean_git, "merge-base", "--is-ancestor", base_sha, commit_sha)
            _run_git_text(clean_git, "fsck", "--strict", "--no-dangling")
            assert_tree_safe_and_bounded(clean_git, tree_oid)

            verify_root = tmp_path / "verify"
            src_dir = verify_root / "src"
            tests_dir = verify_root / "tests"
            os.mkdir(verify_root, 0o700)
            extract_tree_raw(clean_git, tree_oid, src_dir)
            src_fd = _open_dir_nofollow(src_dir, err_code="VERIFY_SRC_DIR_UNSAFE")
            try:
                _unlink_tree_nofollow(src_fd, "tests")
            finally:
                os.close(src_fd)
            strip_forbidden_candidate_configs(src_dir)
            extract_tree_raw(clean_git, base_tree_oid, tests_dir, subpath_prefix="tests/")

            verify_fd = _open_dir_nofollow(verify_root, err_code="VERIFY_ROOT_UNSAFE")
            try:
                _write_exclusive_at(
                    verify_fd,
                    "base_pytest.ini",
                    b"[pytest]\naddopts =\n",
                    mode=0o400,
                )
                src_lit = json.dumps(str(src_dir))
                conftest_src = (
                    "import sys\n"
                    f"if {src_lit} not in sys.path:\n"
                    f"    sys.path.append({src_lit})\n"
                ).encode(_UTF8)
                _write_exclusive_at(verify_fd, "conftest.py", conftest_src, mode=0o400)
            finally:
                os.close(verify_fd)

            argv = _rewrite_verify_argv(VERIFY_PROFILE_ALLOWLIST[profile], verify_root)
            runner = _default_verify_runner if command_runner is None else command_runner
            rc, stdout_b, stderr_b = runner(argv, verify_root, timeout_s)
            return VerifyEvidence(
                exit_code=rc,
                passed=(rc == 0),
                base_commit_sha=base_sha,
                candidate_commit_sha=commit_sha,
                candidate_tree_oid=tree_oid,
                output_excerpt=_scrub_and_bound_output(stdout_b, stderr_b),
                provenance=_WORKER_INFLUENCED_PROVENANCE,
            )
    finally:
        os.close(wt_fd)
