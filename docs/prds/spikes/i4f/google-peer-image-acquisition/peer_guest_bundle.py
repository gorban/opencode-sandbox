"""Verify the exact acquisition role source bundle before guest deployment.

The trusted supervisor pins this verifier, the expected manifest SHA-256 and
the destination directory descriptor. It keeps exclusive custody of the
private root-owned directory while these files are created. Before allowing
either role UID to traverse the directory, the supervisor validates the full
deployment and ancestry, excludes bytecode and other import sources, and
seals and publishes the root-owned source directory read-only.
"""

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
import re
import stat
import tarfile


ROLE_SOURCE_NAMES = (
    "peer_acquisition_commands.py",
    "peer_acquisition_exec.py",
    "peer_acquisition_firewall.py",
    "peer_acquisition_job.py",
    "peer_acquisition_plan.py",
    "peer_acquisition_quiescence.py",
    "peer_acquisition_stage.py",
    "peer_acquisition_transaction.py",
    "peer_deny_entry.py",
    "peer_guest_held_role.py",
    "peer_guest_identity.py",
    "peer_image_archive.py",
    "peer_image_inspect.py",
    "peer_image_receipt.py",
    "peer_origin_proxy.py",
    "peer_origin_server.py",
    "peer_proxy_entry.py",
    "peer_proxy_records.py",
)

_SCHEMA = "google-peer-role-source-v1"
_FIELDS = {"schema", "source_commit", "source_tree", "archive_bytes", "archive_sha256", "members"}
_SHA256 = re.compile(r"[a-f0-9]{64}")
_GIT_ID = re.compile(r"[a-f0-9]{40}")
_MAX_MANIFEST = 16 * 1024
_MAX_ARCHIVE = 1024 * 1024
_MAX_SOURCE = 64 * 1024
_BLOCK = tarfile.BLOCKSIZE
_CREATE_FLAGS = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


class BundleError(ValueError):
    """The exact guest source bundle or its private materialization failed."""


@dataclass(frozen=True, slots=True)
class RoleSource:
    name: str
    sha256: str
    data: bytes


@dataclass(frozen=True, slots=True)
class VerifiedRoleBundle:
    manifest_sha256: str
    archive_sha256: str
    archive_size: int
    source_commit: str
    source_tree: str
    members: tuple[RoleSource, ...]


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise BundleError("Duplicate role source manifest field")
        result[key] = value
    return result


def _reject_number(_value):
    raise BundleError("Unexpected role source manifest number")


def _is_digest(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None


def _read_manifest(raw, expected_sha256):
    if (type(raw) is not bytes or not 0 < len(raw) <= _MAX_MANIFEST
            or not _is_digest(expected_sha256, _SHA256)
            or hashlib.sha256(raw).hexdigest() != expected_sha256):
        raise BundleError("Role source manifest pin or size did not match")
    try:
        record = json.loads(raw.decode("ascii"), object_pairs_hook=_unique_object,
                            parse_float=_reject_number, parse_constant=_reject_number)
        if type(record) is dict:
            canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")
            if canonical + b"\n" == raw:
                return record
    except BundleError:
        raise
    except (ValueError, RecursionError):
        pass
    raise BundleError("Expected a canonical role source manifest object")


def _check_manifest(record, expected_inventory):
    if (type(expected_inventory) is not tuple or len(expected_inventory) != len(ROLE_SOURCE_NAMES)
            or any(type(name) is not str for name in expected_inventory)
            or expected_inventory != ROLE_SOURCE_NAMES):
        raise BundleError("Unexpected reviewed role source inventory")
    if (record.keys() != _FIELDS or record["schema"] != _SCHEMA
            or not _is_digest(record["source_commit"], _GIT_ID)
            or not _is_digest(record["source_tree"], _GIT_ID)
            or not _is_digest(record["archive_sha256"], _SHA256)
            or type(record["archive_bytes"]) is not int
            or not 0 < record["archive_bytes"] <= _MAX_ARCHIVE):
        raise BundleError("Unexpected role source manifest fields")

    members = record["members"]
    if type(members) is not dict or tuple(members) != expected_inventory:
        raise BundleError("Role source archive member inventory did not match")
    for member in members.values():
        if (type(member) is not dict or member.keys() != {"sha256", "size"}
                or not _is_digest(member["sha256"], _SHA256)
                or type(member["size"]) is not int or not 0 < member["size"] <= _MAX_SOURCE):
            raise BundleError("Invalid role source member pin")


def _header(name, size):
    member = tarfile.TarInfo(name)
    member.mode = 0o444
    member.size = size
    return member.tobuf(tarfile.USTAR_FORMAT, encoding="ascii", errors="strict")


def _read_members(archive, members):
    offset = 0
    verified = []
    for name, pins in members.items():
        size, pin = pins["size"], pins["sha256"]
        start = offset + _BLOCK
        end = start + size
        following = end + (-end % _BLOCK)
        if following > len(archive) or archive[offset:start] != _header(name, size):
            raise BundleError("Expected the corresponding regular canonical USTAR member")
        data = archive[start:end]
        if any(archive[end:following]) or hashlib.sha256(data).hexdigest() != pin:
            raise BundleError("Role source member content or padding did not match")
        verified.append(RoleSource(name, pin, data))
        offset = following

    trailer_size = 2 * _BLOCK + (-(offset + 2 * _BLOCK) % tarfile.RECORDSIZE)
    if len(archive) - offset != trailer_size or any(archive[offset:]):
        raise BundleError("Unexpected role source archive trailer")
    return tuple(verified)


def verify_bundle(
    manifest_bytes: bytes, archive_bytes: bytes, expected_manifest_sha256: str, *,
    expected_inventory: tuple[str, ...] = ROLE_SOURCE_NAMES,
) -> VerifiedRoleBundle:
    """Validate canonical manifest, exact plain USTAR bytes and each source pin."""
    record = _read_manifest(manifest_bytes, expected_manifest_sha256)
    _check_manifest(record, expected_inventory)
    if (type(archive_bytes) is not bytes or len(archive_bytes) != record["archive_bytes"]
            or hashlib.sha256(archive_bytes).hexdigest() != record["archive_sha256"]):
        raise BundleError("Role source archive pin or size did not match")
    members = _read_members(archive_bytes, record["members"])
    return VerifiedRoleBundle(expected_manifest_sha256, record["archive_sha256"], len(archive_bytes),
                              record["source_commit"], record["source_tree"], members)


def _trusted_uid(uid):
    return uid == 0


def _require_directory(fd, dev, ino):
    info = os.fstat(fd)
    if (not _trusted_uid(os.geteuid()) or not _trusted_uid(info.st_uid)
            or not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700
            or info.st_nlink == 0 or (info.st_dev, info.st_ino) != (dev, ino)):
        raise BundleError("Expected the exact root-owned private role source directory")


def _check_directory_names(fd, expected):
    names = set()
    with os.scandir(fd) as entries:
        for entry in entries:
            if entry.name not in expected:
                raise BundleError("Unexpected entry in the role source directory")
            names.add(entry.name)
    if names != expected:
        raise BundleError("Role source directory inventory did not match")


@contextmanager
def _owned_file(fd):
    control = None
    try:
        yield fd
    except (KeyboardInterrupt, SystemExit) as exc:
        control = exc
        raise
    finally:
        try:
            os.close(fd)
        except OSError as exc:
            if control is None:
                raise
            control.add_note(f"Closing a role source descriptor failed (errno {exc.errno})")


def _fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _require_source_bytes(fd, member):
    offset = 0
    while offset < len(member.data):
        block = os.pread(fd, len(member.data) - offset, offset)
        if not block or block != member.data[offset:offset + len(block)]:
            raise BundleError("Materialized role source bytes did not match")
        offset += len(block)
    if os.pread(fd, 1, offset):
        raise BundleError("Materialized role source exceeded its bound")


def _write_source(directory_fd, member, dev):
    fd = os.open(member.name, _CREATE_FLAGS, 0o600, dir_fd=directory_fd)
    with _owned_file(fd):
        pending = memoryview(member.data)
        while pending:
            count = os.write(fd, pending)
            if count == 0:
                raise BundleError("Incomplete role source materialization")
            pending = pending[count:]
        os.fchmod(fd, 0o444)
        os.fsync(fd)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or not _trusted_uid(info.st_uid)
                or stat.S_IMODE(info.st_mode) != 0o444 or info.st_nlink != 1
                or info.st_dev != dev or info.st_size != len(member.data)):
            raise BundleError("Invalid materialized role source identity")
        fingerprint = _fingerprint(info)
        _require_source_bytes(fd, member)
        visible = os.stat(member.name, dir_fd=directory_fd, follow_symlinks=False)
        if fingerprint != _fingerprint(visible) or fingerprint != _fingerprint(os.fstat(fd)):
            raise BundleError("Materialized role source identity changed")
        return fingerprint


def materialize_bundle(
    directory_fd: int, expected_dev: int, expected_ino: int,
    manifest_bytes: bytes, archive_bytes: bytes, expected_manifest_sha256: str, *,
    expected_inventory: tuple[str, ...] = ROLE_SOURCE_NAMES,
) -> VerifiedRoleBundle:
    """Create verified read-only files in a fresh private root-owned directory.

    Each destination is created exclusively relative to the retained directory.
    On error or interruption the caller quarantines the whole private directory
    for cleanup. The caller owns the descriptor, staged publication and all
    subsequent execution decisions.
    """
    if (type(directory_fd) is not int or directory_fd < 0
            or type(expected_dev) is not int or expected_dev < 0
            or type(expected_ino) is not int or expected_ino <= 0):
        raise BundleError("Missing exact role source directory pin")
    result = verify_bundle(manifest_bytes, archive_bytes, expected_manifest_sha256,
                           expected_inventory=expected_inventory)
    try:
        _require_directory(directory_fd, expected_dev, expected_ino)
        _check_directory_names(directory_fd, set())
        fingerprints = {}
        for member in result.members:
            _require_directory(directory_fd, expected_dev, expected_ino)
            fingerprints[member.name] = _write_source(directory_fd, member, expected_dev)
        os.fsync(directory_fd)
        _check_directory_names(directory_fd, fingerprints.keys())
        for name, fingerprint in fingerprints.items():
            visible = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            if fingerprint != _fingerprint(visible):
                raise BundleError("Role source identity changed before completion")
        _require_directory(directory_fd, expected_dev, expected_ino)
    except OSError as exc:
        raise BundleError("Private role source materialization failed") from exc
    return result
