"""Verify the closed, owner-staged package before loading its native bootstrap."""

from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from fixture_case import FixtureRefused
from fixture_outside import run_prepared_case
from fixture_protocol import make_case, require_case_budget


_MANIFEST_CAP = 2 * 1024 * 1024
_FILE_CAP = 256 * 1024 * 1024
_BOOTSTRAP = "root/fixture/client-intent.json"
_CLIENT = "root/fixture/client-source"
_NATIVE_BOOTSTRAP = "bootstrap.so"
_HEX = re.compile(r"[0-9a-f]{64}")
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


def _digest(text):
    return type(text) is str and _HEX.fullmatch(text) is not None


def _check_manifest_row(path, mode, digest, previous):
    if type(path) is not str or path <= previous or any(
        not part or part in {".", ".."} for part in path.split("/")
    ):
        raise FixtureRefused()
    if type(mode) is not int or not 0 <= mode <= 0o755 or mode & 0o022:
        raise FixtureRefused()
    if digest is not None and not _digest(digest):
        raise FixtureRefused()


def _index(raw, expected_manifest):
    if not _digest(expected_manifest) or hashlib.sha256(raw).hexdigest() != expected_manifest:
        raise FixtureRefused()
    try:
        version, entries = json.loads(raw)
        if type(version) is not int or version != 1 or type(entries) is not list:
            raise FixtureRefused()
        if raw != json.dumps((version, entries), ensure_ascii=True, separators=(",", ":")).encode("ascii"):
            raise FixtureRefused()
        index = {}
        previous = ""
        for path, mode, digest in entries:
            _check_manifest_row(path, mode, digest, previous)
            index[path] = mode, digest
            previous = path
        if {key.split("/")[0] for key in index} != {"root", _NATIVE_BOOTSTRAP}:
            raise FixtureRefused()
        if _BOOTSTRAP in index or index.get("root", (None, 1))[1] is not None:
            raise FixtureRefused()
        if index.get(_CLIENT, (None, 1))[1] is not None or not _digest(index.get(_NATIVE_BOOTSTRAP, (None, 0))[1]):
            raise FixtureRefused()
    except Exception:
        raise FixtureRefused() from None
    return index


def _open_file(parent, name):
    descriptor = os.open(name, _FILE, dir_fd=parent)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise FixtureRefused()
        if not 0 <= info.st_size <= _FILE_CAP:
            raise FixtureRefused()
        return descriptor, info
    except BaseException:
        os.close(descriptor)
        raise


def _hash_file(descriptor, original):
    digest = hashlib.sha256()
    size = 0
    while piece := os.read(descriptor, 65536):
        size += len(piece)
        if size > original.st_size:
            raise FixtureRefused()
        digest.update(piece)
    final = os.fstat(descriptor)
    if size != final.st_size or (original.st_ctime_ns, original.st_mtime_ns) != (final.st_ctime_ns, final.st_mtime_ns):
        raise FixtureRefused()
    return digest.hexdigest()


def _verify_file(parent, name, mode, digest):
    descriptor, info = _open_file(parent, name)
    try:
        if stat.S_IMODE(info.st_mode) != mode or _hash_file(descriptor, info) != digest:
            raise FixtureRefused()
    finally:
        os.close(descriptor)


def _verify(parent, expected, prefix):
    for name in sorted(os.listdir(parent)):
        if not prefix and name == "manifest.json":
            continue
        path = f"{prefix}/{name}" if prefix else name
        mode, digest = expected.pop(path)
        if digest is None:
            descriptor = os.open(name, _DIR, dir_fd=parent)
            try:
                info = os.fstat(descriptor)
                if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != mode:
                    raise FixtureRefused()
                _verify(descriptor, expected, path)
            finally:
                os.close(descriptor)
        else:
            _verify_file(parent, name, mode, digest)


def run_owned_package(package: Path, expected_manifest: str, case: str, attempt: str, cutoff_ns: int):
    """Run from a private, reviewed package with an independently supplied digest."""
    require_case_budget(cutoff_ns)
    if type(package) is not type(Path("/")) or not package.is_absolute():
        raise FixtureRefused()
    _, bootstrap, _ = make_case(case, attempt, cutoff_ns)
    with ExitStack() as stack:
        directory = os.open(package, _DIR)
        stack.callback(os.close, directory)
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise FixtureRefused()
        manifest, info = _open_file(directory, "manifest.json")
        stack.callback(os.close, manifest)
        if not 0 < info.st_size <= _MANIFEST_CAP or stat.S_IMODE(info.st_mode) != 0o400:
            raise FixtureRefused()
        raw = b""
        while len(raw) <= _MANIFEST_CAP:
            chunk = os.read(manifest, min(65536, _MANIFEST_CAP + 1 - len(raw)))
            if not chunk:
                break
            raw += chunk
        expected = _index(raw, expected_manifest)
        native_pin = expected[_NATIVE_BOOTSTRAP][1]
        expected[_BOOTSTRAP] = 0o400, hashlib.sha256(bootstrap).hexdigest()
        try:
            _verify(directory, expected, "")
            if expected:
                raise FixtureRefused()
            native, info = _open_file(directory, _NATIVE_BOOTSTRAP)
            stack.callback(os.close, native)
            if _hash_file(native, info) != native_pin:
                raise FixtureRefused()
            root = os.open("root", _DIR, dir_fd=directory)
            stack.callback(os.close, root)
            libexec = os.open(_CLIENT, _DIR, dir_fd=directory)
            stack.callback(os.close, libexec)
        except (OSError, KeyError, UnicodeError):
            raise FixtureRefused() from None
        return run_prepared_case(
            native=native, root=root, libexec=libexec, case=case, attempt=attempt, cutoff=cutoff_ns,
        )
