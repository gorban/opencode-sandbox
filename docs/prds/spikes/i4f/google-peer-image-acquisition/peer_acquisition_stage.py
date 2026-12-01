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

from peer_image_archive import (
    ArchiveError,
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
