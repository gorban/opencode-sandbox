"""Verify and finalize the acquisition-owned guest stage.

The caller must have exclusive write custody of its private stage from save
through finalization. If finalization raises or is interrupted, quarantine the
entire stage and inspect its owned files for cleanup. Either receipt can be
absent, incomplete or complete after a failure. Receipts on disk alone confer
no authority and this function never unlinks or retries publication.
"""

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
import stat
import sys
import time

from peer_acquisition_commands import AcquisitionCommandError, GuestPaths, _check_path
from peer_image_archive import (
    ArchiveError,
    _DIR_FLAGS,
    _HEX,
    _MAX_ARCHIVE,
    _MAX_JSON,
    _close_on_exit,
    _file_fingerprint,
    _hash_fd,
    _private_parent,
    verify_archive,
)


SOURCE_RECEIPT_NAME = "source.json"
EXPORT_RECEIPT_NAME = "export.json"
_READ_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
_CREATE_FLAGS = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


class StageError(ValueError):
    """Finalization did not establish a complete acquisition stage."""


@dataclass(frozen=True, slots=True)
class FinalizedStage:
    """Disk pins returned only after both receipts and path identities are checked."""

    archive_size: int
    archive_sha256: str
    source_receipt_sha256: str
    export_receipt_sha256: str
    export_receipt: bytes


def _canonical_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _require_canonical_source(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_JSON:
        raise StageError("Expected bounded canonical source receipt bytes")
    try:
        record = json.loads(raw.decode("ascii"))
        if type(record) is dict and _canonical_bytes(record) == raw:
            return
    except (ValueError, RecursionError):
        pass
    raise StageError("Expected bounded canonical source receipt bytes")


def _check_regular(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600):
        raise StageError("Expected an owned single-link 0600 stage file")


def _require_receipt_names_absent(stage):
    for name in (SOURCE_RECEIPT_NAME, EXPORT_RECEIPT_NAME):
        try:
            os.stat(name, dir_fd=stage, follow_symlinks=False)
        except FileNotFoundError:
            continue
        raise StageError("Receipt already exists in the acquisition stage")


def _check_current_file(stage, name, fd, fingerprint):
    current = os.stat(name, dir_fd=stage, follow_symlinks=False)
    if (_file_fingerprint(current) != fingerprint
            or _file_fingerprint(os.fstat(fd)) != fingerprint):
        raise StageError("An acquisition stage file changed during finalization")


def _check_current_archive(path, stage, archive_fd, fingerprint):
    with _private_parent(path) as (current_stage, name):
        if not os.path.samestat(os.fstat(stage), os.fstat(current_stage)):
            raise StageError("The acquisition stage directory changed during finalization")
        _check_current_file(current_stage, name, archive_fd, fingerprint)


@contextmanager
def _open_archive(stage, name):
    info = os.stat(name, dir_fd=stage, follow_symlinks=False)
    _check_regular(info)
    if not 0 < info.st_size <= _MAX_ARCHIVE:
        raise StageError("Acquisition archive exceeds its size bound or is empty")
    fingerprint = _file_fingerprint(info)
    fd = os.open(name, _READ_FLAGS, dir_fd=stage)
    with _close_on_exit(lambda: os.close(fd)):
        _check_current_file(stage, name, fd, fingerprint)
        yield fd, info.st_size, fingerprint


@contextmanager
def _create_receipt(stage, name, raw):
    fd = os.open(name, _CREATE_FLAGS, 0o600, dir_fd=stage)
    with _close_on_exit(lambda: os.close(fd)):
        os.fchmod(fd, 0o600)
        pending = memoryview(raw)
        while pending:
            written = os.write(fd, pending)
            if written == 0:
                raise StageError("Short acquisition receipt write")
            pending = pending[written:]
        os.fsync(fd)
        info = os.fstat(fd)
        _check_regular(info)
        pin = hashlib.sha256(raw).hexdigest()
        if info.st_size != len(raw) or _hash_fd(fd, len(raw)) != pin:
            raise StageError("Acquisition receipt changed during publication")
        yield fd, _file_fingerprint(info), pin


def _finalize(archive_path, source_receipt, stage, name):
    if name in {SOURCE_RECEIPT_NAME, EXPORT_RECEIPT_NAME}:
        raise StageError("Acquisition archive name collides with a receipt")
    _require_receipt_names_absent(stage)
    with _open_archive(stage, name) as (archive_fd, size, fingerprint):
        _check_current_archive(archive_path, stage, archive_fd, fingerprint)
        archive_sha = _hash_fd(archive_fd, size)
        source_sha = hashlib.sha256(source_receipt).hexdigest()
        report = verify_archive(archive_path, size, archive_sha, source_receipt,
                                expected_source_sha256=source_sha)
        export_receipt = _canonical_bytes(report)
        os.fsync(archive_fd)
        _check_current_archive(archive_path, stage, archive_fd, fingerprint)
        with _create_receipt(stage, SOURCE_RECEIPT_NAME, source_receipt) as source:
            source_fd, source_identity, published_source_sha = source
            _check_current_file(stage, SOURCE_RECEIPT_NAME, source_fd, source_identity)
            _check_current_archive(archive_path, stage, archive_fd, fingerprint)
            with _create_receipt(stage, EXPORT_RECEIPT_NAME, export_receipt) as export:
                os.fsync(stage)
                export_fd, export_identity, export_sha = export
                _check_current_file(stage, SOURCE_RECEIPT_NAME, source_fd, source_identity)
                _check_current_file(stage, EXPORT_RECEIPT_NAME, export_fd, export_identity)
                _check_current_archive(archive_path, stage, archive_fd, fingerprint)
                return FinalizedStage(size, archive_sha, published_source_sha, export_sha,
                                      export_receipt)


def finalize_stage(archive_path: str, source_receipt: bytes) -> FinalizedStage:
    """Finalize a completed export by its canonical absolute guest path.

    The archive and exclusive receipt names reside in the same caller-owned
    0700 directory, reached component by component without following links.
    Verification has byte and work bounds. The acquisition supervisor enforces
    the wall-clock budget and must handle cleanup before transferring artifacts.
    """
    _require_canonical_source(source_receipt)
    try:
        with _private_parent(archive_path) as (stage, name):
            return _finalize(archive_path, source_receipt, stage, name)
    except (ArchiveError, OSError) as exc:
        raise StageError("Acquisition stage did not finalize") from exc


def _check_handoff_deadline(deadline):
    if type(deadline) not in (int, float) or not 0 < deadline <= sys.float_info.max or time.monotonic() >= deadline:
        raise StageError("Guest stage handoff deadline expired or invalid")


@contextmanager
def _handoff_parent(archive_path, deadline):
    parts = archive_path[1:].split("/")
    if len(parts) < 2 or parts[-1] in {SOURCE_RECEIPT_NAME, EXPORT_RECEIPT_NAME}:
        raise StageError("Invalid guest stage archive path")
    directory = os.open("/", _DIR_FLAGS)
    with _close_on_exit(lambda: os.close(directory)):
        for part in parts[:-1]:
            _check_handoff_deadline(deadline)
            child = os.open(part, _DIR_FLAGS, dir_fd=directory)
            previous, directory = directory, child
            os.close(previous)
        yield directory, parts[-1]


def _owner_fingerprint(info):
    return (*_file_fingerprint(info), info.st_gid)


def _stable_metadata(info):
    # A successful fchown changes owner and ctime, but preserves these pins.
    return info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size, info.st_mtime_ns


def _stage_snapshot(archive_path, stage_fd, identity, owner, *, finalized, deadline):
    with _handoff_parent(archive_path, deadline) as (visible, name):
        held_info = os.fstat(stage_fd)
        if (not stat.S_ISDIR(held_info.st_mode) or stat.S_IMODE(held_info.st_mode) != 0o700
                or held_info.st_nlink == 0 or (held_info.st_dev, held_info.st_ino) != identity
                or (held_info.st_uid, held_info.st_gid) != owner
                or _owner_fingerprint(os.fstat(visible)) != _owner_fingerprint(held_info)):
            raise StageError("Guest stage identity, ownership or mode did not match")
        names = {name, SOURCE_RECEIPT_NAME, EXPORT_RECEIPT_NAME} if finalized else {name}
        with os.scandir(visible) as entries:
            for entry in entries:
                if entry.name not in names:
                    raise StageError("Guest stage inventory did not match")
                names.remove(entry.name)
        if names:
            raise StageError("Guest stage inventory was incomplete")
        archive_info = os.stat(name, dir_fd=visible, follow_symlinks=False)
        _check_handoff_deadline(deadline)
        return held_info, archive_info


def _check_handoff_archive(info, device, owner):
    if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
            or not 0 < info.st_size <= _MAX_ARCHIVE or info.st_dev != device
            or (info.st_uid, info.st_gid) != owner):
        raise StageError("Expected a bounded owned single-link 0600 guest archive")


def _check_held_archive(archive_fd, visible, prior, device, owner):
    observed = os.fstat(archive_fd)
    _check_handoff_archive(observed, device, owner)
    if _owner_fingerprint(observed) != _owner_fingerprint(visible) or _stable_metadata(prior) != _stable_metadata(observed):
        raise StageError("Guest archive identity changed during handoff")


def _handoff_and_finalize(archive_path, source_receipt, stage_fd, identity, owner, deadline):
    initial_dir, initial_archive = _stage_snapshot(
        archive_path, stage_fd, identity, owner, finalized=False, deadline=deadline,
    )
    _check_handoff_archive(initial_archive, identity[0], owner)
    name = archive_path.rsplit("/", 1)[1]
    archive_fd = os.open(name, _READ_FLAGS, dir_fd=stage_fd)
    with _close_on_exit(lambda: os.close(archive_fd)):
        _check_held_archive(archive_fd, initial_archive, initial_archive, identity[0], owner)
        _check_handoff_deadline(deadline)
        os.fchown(archive_fd, 0, 0)
        directory, root_archive = _stage_snapshot(
            archive_path, stage_fd, identity, owner, finalized=False, deadline=deadline,
        )
        if _owner_fingerprint(directory) != _owner_fingerprint(initial_dir):
            raise StageError("Guest stage changed before directory handoff")
        _check_held_archive(archive_fd, root_archive, initial_archive, identity[0], (0, 0))
        _check_handoff_deadline(deadline)
        os.fchown(stage_fd, 0, 0)
        root_dir, visible_archive = _stage_snapshot(
            archive_path, stage_fd, identity, (0, 0), finalized=False, deadline=deadline,
        )
        if (_stable_metadata(root_dir) != _stable_metadata(initial_dir)
                or _owner_fingerprint(visible_archive) != _owner_fingerprint(root_archive)):
            raise StageError("Guest stage or archive changed before finalization")
        _check_held_archive(archive_fd, visible_archive, root_archive, identity[0], (0, 0))
        _check_handoff_deadline(deadline)
        result = _finalize(archive_path, source_receipt, stage_fd, name)
        _, visible_archive = _stage_snapshot(
            archive_path, stage_fd, identity, (0, 0), finalized=True, deadline=deadline,
        )
        if _owner_fingerprint(visible_archive) != _owner_fingerprint(root_archive):
            raise StageError("Guest archive changed during finalization")
        _check_held_archive(archive_fd, visible_archive, root_archive, identity[0], (0, 0))
    _check_handoff_deadline(deadline)
    return result


def finalize_guest_stage(paths: GuestPaths, source_receipt: bytes, source_receipt_sha256: str, *,
                         stage_fd: int, stage_dev: int, stage_ino: int, source_uid: int,
                         source_gid: int, deadline: float) -> FinalizedStage:
    """Take custody from the closed acquisition UID, then use the usual finalizer.

    The root supervisor retains the original stage FD, verifies closure of
    all acquisition-UID processes and exclusive path/mount custody, and owns
    the synchronous I/O watchdog. Any error requires terminal stage quarantine.
    The caller's descriptor is borrowed. Ownership changes are never retried
    or reversed, and files on disk after an error carry no receipt authority.
    """
    if (type(paths) is not GuestPaths or type(stage_fd) is not int or stage_fd < 3
            or type(stage_dev) is not int or stage_dev < 0 or type(stage_ino) is not int or stage_ino <= 0
            or any(type(value) is not int or not 1 <= value <= 2**32 - 2 for value in (source_uid, source_gid))):
        raise StageError("Invalid held guest stage pins")
    if os.getresuid() != (0, 0, 0) or os.getresgid() != (0, 0, 0):
        raise StageError("Guest stage handoff requires the dedicated root supervisor")
    _check_handoff_deadline(deadline)
    try:
        _check_path(paths.archive)
    except AcquisitionCommandError:
        raise StageError("Invalid guest stage archive path") from None
    _require_canonical_source(source_receipt)
    if (type(source_receipt_sha256) is not str or not _HEX.fullmatch(source_receipt_sha256)
            or hashlib.sha256(source_receipt).hexdigest() != source_receipt_sha256):
        raise StageError("Guest stage source receipt pin did not match")
    try:
        return _handoff_and_finalize(paths.archive, source_receipt, stage_fd, (stage_dev, stage_ino),
                                     (source_uid, source_gid), deadline)
    except (ArchiveError, OSError):
        raise StageError("Guest acquisition stage handoff failed") from None
