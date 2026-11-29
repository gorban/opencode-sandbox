"""Offline verification of the provisional split-capture staging format."""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import date, datetime, timezone
import hashlib
import json
import os
import re
import stat


_MANIFEST = "split-manifest.json"
_MAX_MANIFEST = 4096
_MAX_STAGE_FD = (1 << 31) - 1
_CHUNK = 128 * 1024
_DIGEST = re.compile(r"[0-9a-f]{64}")
_ISO_DAY = re.compile(r"\d{4}-\d{2}-\d{2}", re.ASCII)
_ARTIFACTS = (
    "source.tar",
    "fixture/WALKTHROUGH.md",
    "fixture/capture.py",
    "fixture/check_capture.py",
    "stock/opencode",
    "stock/lib/ld-musl-x86_64.so.1",
    "stock/lib/libstdc++.so.6",
    "stock/lib/libgcc_s.so.1",
)


class PreflightError(ValueError):
    """The staged inputs did not pass offline verification."""


@dataclass(frozen=True, slots=True)
class FileIdentity:
    device: int
    inode: int
    mode: int
    links: int
    size: int
    mtime_ns: int
    ctime_ns: int


@dataclass(frozen=True, slots=True)
class VerifiedFile:
    path: str
    sha256: str
    identity: FileIdentity


@dataclass(frozen=True, slots=True)
class Verification:
    stage: FileIdentity
    manifest: VerifiedFile
    utc_day: date
    artifacts: tuple[VerifiedFile, ...]


def _require(condition, message):
    if not condition:
        raise PreflightError(message)


def _identity(fd):
    entry = os.fstat(fd)
    return FileIdentity(entry.st_dev, entry.st_ino, entry.st_mode, entry.st_nlink,
                        entry.st_size, entry.st_mtime_ns, entry.st_ctime_ns)


@contextmanager
def _opened(path, flags, *, dir_fd=None):
    fd = os.open(path, flags | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _at(directory, path):
    parent, sep, name = path.partition("/")
    if sep:
        with (
            _opened(parent, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory) as child,
            _at(child, name) as fd,
        ):
            yield fd
    else:
        with _opened(parent, os.O_PATH | os.O_NOFOLLOW, dir_fd=directory) as fd:
            yield fd


@contextmanager
def _readable(directory, path):
    # Inspect the pinned inode before opening it for reading. This also refuses
    # special files without opening a device or waiting for a FIFO writer.
    with _at(directory, path) as entry:
        before = _identity(entry)
        _require(stat.S_ISREG(before.mode), f"expected a regular staged file at {path}")
        # Suppress access-time writes on a writable fixture filesystem.
        readonly = os.fstatvfs(entry).f_flag & os.ST_RDONLY
        flags = os.O_RDONLY if readonly else os.O_RDONLY | os.O_NOATIME
        with _opened(f"/proc/self/fd/{entry}", flags) as fd:
            _require(_identity(fd) == before, f"staged file changed at {path}")
            yield fd, before
            _require(_identity(fd) == before, f"staged file changed at {path}")


def _read_chunks(fd, size):
    # Read at most one byte past the measured size so growth cannot keep us reading.
    remaining = size + 1
    while remaining:
        block = os.read(fd, min(_CHUNK, remaining))
        if not block:
            break
        yield block
        remaining -= len(block)


def _is_digest(value):
    return type(value) is str and _DIGEST.fullmatch(value) is not None


def _unique_keys(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, "duplicate manifest key")
        result[key] = value
    return result


def _parse_manifest(raw):
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys)
    except PreflightError:
        raise
    except (ValueError, RecursionError):
        raise PreflightError("invalid manifest JSON") from None
    _require(type(data) is dict and data.keys() == {"version", "utc_day", "files"},
             "invalid manifest fields")
    _require(type(data["version"]) is int and data["version"] == 1, "unsupported manifest version")

    day = data["utc_day"]
    _require(type(day) is str and _ISO_DAY.fullmatch(day), "invalid manifest UTC day")
    try:
        utc_day = date.fromisoformat(day)
    except ValueError:
        raise PreflightError("invalid manifest UTC day") from None

    files = data["files"]
    _require(type(files) is dict and files.keys() == set(_ARTIFACTS), "invalid manifest file set")
    for path, spec in files.items():
        _require(type(spec) is dict and spec.keys() == {"sha256", "size"} and
                 _is_digest(spec["sha256"]) and type(spec["size"]) is int and spec["size"] > 0,
                 f"invalid manifest file specification at {path}")
    return utc_day, files


def _require_utc_day(utc_day):
    _require(datetime.now(timezone.utc).date() == utc_day, "current UTC day differs from manifest")


def _verify_file(directory, path, spec):
    digest = hashlib.sha256()
    with _readable(directory, path) as (fd, identity):
        _require(identity.size == spec["size"], f"staged size differs at {path}")
        length = 0
        for block in _read_chunks(fd, identity.size):
            digest.update(block)
            length += len(block)
        _require(length == identity.size and digest.hexdigest() == spec["sha256"],
                 f"staged digest differs at {path}")
    return VerifiedFile(path, spec["sha256"], identity)


def verify(stage_fd: int, reviewed_manifest_sha256: str) -> Verification:
    """Measure a caller-selected trusted stage against a separately supplied pin.

    The fixture format requires regular files at fixed relative paths. This
    Linux helper assumes trusted procfs and staging custody. Open the stage
    on a read-only filesystem or with permission to suppress atime writes.
    The result records observations during the call and grants no authority to
    reopen paths, mount files, start a guest or execute any staged artifact.
    """
    _require(_is_digest(reviewed_manifest_sha256), "invalid reviewed manifest digest")
    _require(type(stage_fd) is int and 0 <= stage_fd <= _MAX_STAGE_FD,
             "expected an open stage directory")
    try:
        stage = _identity(stage_fd)
        _require(stat.S_ISDIR(stage.mode), "expected an open stage directory")
        with _readable(stage_fd, _MANIFEST) as (fd, identity):
            _require(0 < identity.size <= _MAX_MANIFEST, "manifest size outside bound")
            raw = b"".join(_read_chunks(fd, identity.size))
            _require(len(raw) == identity.size and hashlib.sha256(raw).hexdigest() == reviewed_manifest_sha256,
                     "staged manifest digest differs from reviewed digest")
        manifest = VerifiedFile(_MANIFEST, reviewed_manifest_sha256, identity)
        utc_day, files = _parse_manifest(raw)
        _require_utc_day(utc_day)
        artifacts = tuple(_verify_file(stage_fd, path, files[path]) for path in _ARTIFACTS)
        for entry in (manifest, *artifacts):
            with _at(stage_fd, entry.path) as fd:
                _require(_identity(fd) == entry.identity, f"staged path changed at {entry.path}")
        _require(_identity(stage_fd) == stage, "stage directory changed")
        _require_utc_day(utc_day)
        return Verification(stage, manifest, utc_day, artifacts)
    except OSError:
        raise PreflightError("staged input or UTC clock unavailable") from None
