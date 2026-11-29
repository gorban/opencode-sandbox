"""Private offline verification of synthetic Google CLI bundles on Linux x86-64."""

from contextlib import ExitStack
import ctypes
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
import re
import stat
import struct
import sys

from .native_cli_elf import LOADER, dependency_names, object_name


_ARGV = ["/bin/agy", "acp"]
_ENTRY = "bin/agy"
_LOADER_PATH = f"lib64/{LOADER}"
_RUNTIME_RECORD = "runtime.json"
_SETTINGS_RECORD = "settings.json"
_RECORDS = ("release.json", _RUNTIME_RECORD, _SETTINGS_RECORD, "effective.json")
_SETTINGS = {
    "externalConfig": False,
    "network": False,
    "tools": [],
    "useG1Credits": False,
}
_ENVIRONMENT = {
    "HOME": "/synthetic/home",
    "XDG_CACHE_HOME": "/synthetic/cache",
    "XDG_CONFIG_HOME": "/synthetic/config",
    "XDG_DATA_HOME": "/synthetic/data",
    "XDG_RUNTIME_DIR": "/synthetic/runtime",
    "XDG_STATE_HOME": "/synthetic/state",
}
_MAX_JSON = 16 * 1024
_MAX_MEMBER = 1024 * 1024
_MAX_TOTAL = 8 * 1024 * 1024
_MAX_LIBRARIES = 32
_SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
_PATH_FLAGS = os.O_PATH | os.O_CLOEXEC if hasattr(os, "O_PATH") else 0
# Linux openat2 ABI on x86-64. All descendant lookups reject mount transitions,
# including a bind mount backed by the same underlying device.
_OPENAT2 = 437
_RESOLVE = 0x01 | 0x04 | 0x08  # NO_XDEV | NO_SYMLINKS | BENEATH


class _OpenHow(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64)]


class ArtifactRefusal(RuntimeError):
    """A sanitized refusal of offline verification or native admission."""


@dataclass(frozen=True, slots=True)
class SyntheticBundleVerified:
    """Evidence for an offline fixture with its independently fixed manifest pin."""

    manifest_sha256: str


@dataclass(frozen=True, slots=True)
class _Member:
    size: int
    digest: str
    role: str

    @property
    def mode(self):
        return 0o555 if self.role in {"entry", "loader"} else 0o444


def refuse_native_admission(*_args, **_kwargs):
    """Refuse native admission before interpreting any input."""
    raise ArtifactRefusal("Google CLI native admission is closed")


def _require(condition):
    if not condition:
        raise ArtifactRefusal("Synthetic Google CLI bundle refused")


def _digest(value):
    return type(value) is str and _SHA256.fullmatch(value) is not None


def _pairs(items):
    result = {}
    for key, value in items:
        _require(key not in result)
        result[key] = value
    return result


def _reject_number(_value):
    raise ValueError("unexpected JSON number")


def _json(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=_pairs, parse_float=_reject_number,
                      parse_constant=_reject_number)


def _same_json(actual, expected):
    # JSON serialization preserves the distinction between booleans and integers.
    return json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)


def _manifest(data):
    obj = _json(data)
    _require(type(obj) is dict and obj.keys() == {"schema", "kind", "architecture", "argv", "files"})
    _require(obj["schema"] == "google-cli-artifacts@1" and obj["kind"] == "synthetic"
             and obj["architecture"] == "x86_64-gnu-linux" and obj["argv"] == _ARGV)
    files = obj["files"]
    _require(type(files) is dict and len(files) <= 1 + len(_RECORDS) + _MAX_LIBRARIES
             and {_ENTRY, _LOADER_PATH, *_RECORDS} <= files.keys())

    members = {}
    for path, info in files.items():
        if path == _ENTRY:
            role = "entry"
        elif path == _LOADER_PATH:
            role = "loader"
        elif path in _RECORDS:
            role = "record"
        else:
            _require(path.startswith("lib64/") and object_name(path[6:]))
            role = "library"
        _require(type(info) is dict and info.keys() == {"role", "size", "sha256"} and info["role"] == role)
        size = info["size"]
        limit = _MAX_JSON if role == "record" else _MAX_MEMBER
        _require(type(size) is int and 0 < size <= limit and _digest(info["sha256"]))
        members[path] = _Member(size, info["sha256"], role)
    return members


def _openat2(parent, name, flags):
    _require(_PATH_FLAGS and sys.platform == "linux" and struct.calcsize("P") == 8
             and os.uname().machine == "x86_64")
    how = _OpenHow(flags, 0, _RESOLVE)
    syscall = ctypes.CDLL(None, use_errno=True).syscall
    syscall.restype = ctypes.c_long
    fd = syscall(ctypes.c_long(_OPENAT2), ctypes.c_int(parent), ctypes.c_char_p(name.encode("ascii")),
                 ctypes.byref(how), ctypes.c_size_t(ctypes.sizeof(how)))
    _require(fd >= 0)
    return fd


def _owned(stack, fd):
    stack.callback(os.close, fd)
    return fd


def _fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _directory(fd, owner):
    info = os.fstat(fd)
    _require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o555 and info.st_uid == owner)
    return _fingerprint(info)


def _inventory(fd, names):
    with ExitStack() as stack:
        listing = _owned(stack, _openat2(fd, ".", _DIR_FLAGS))
        _require(_fingerprint(os.fstat(listing)) == _fingerprint(os.fstat(fd)))
        remaining = names.copy()
        with os.scandir(listing) as entries:
            for entry in entries:
                _require(entry.name in remaining)
                remaining.remove(entry.name)
        _require(not remaining)


def _read_pinned(fd, info, size, expected):
    with ExitStack() as stack:
        # Open only the regular object already captured by O_PATH. The trusted
        # caller provides procfs. Comparing identity also authenticates the reopen.
        data_fd = _owned(stack, os.open(f"/proc/self/fd/{fd}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC))
        _require(_fingerprint(os.fstat(data_fd)) == info)
        buffer = bytearray()
        while len(buffer) < size:
            chunk = os.read(data_fd, min(size - len(buffer), 65536))
            _require(bool(chunk))
            buffer.extend(chunk)
        _require(not os.read(data_fd, 1))
        data = bytes(buffer)
        _require(hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected))
        _require(_fingerprint(os.fstat(data_fd)) == info)
        return data


class _Snapshot:
    def __init__(self, stack, root, owner):
        self.stack = stack
        self.owner = owner
        anchor = _owned(stack, os.dup(root))
        self.directories = {"": (anchor, _directory(anchor, owner))}
        self.files = {}
        self.inodes = set()

    def _parent(self, path):
        directory, _, name = path.rpartition("/")
        return self.directories[directory][0], name

    def open_directories(self, inventory):
        anchor = self.directories[""][0]
        for directory in ("bin", "lib64"):
            fd = _owned(self.stack, _openat2(anchor, directory, _PATH_FLAGS | os.O_DIRECTORY))
            self.directories[directory] = fd, _directory(fd, self.owner)
        for directory, names in inventory.items():
            _inventory(self.directories[directory][0], names)

    def capture(self, path, mode, maximum, digest, *, size=None):
        parent, name = self._parent(path)
        fd = _owned(self.stack, _openat2(parent, name, _PATH_FLAGS))
        info = os.fstat(fd)
        inode = info.st_dev, info.st_ino
        _require(stat.S_ISREG(info.st_mode) and info.st_uid == self.owner
                 and stat.S_IMODE(info.st_mode) == mode and info.st_nlink == 1 and inode not in self.inodes)
        _require(0 < info.st_size <= maximum and (size is None or size == info.st_size))
        fingerprint = _fingerprint(info)
        self.inodes.add(inode)
        self.files[path] = fd, fingerprint
        return _read_pinned(fd, fingerprint, info.st_size, digest)

    def confirm(self, inventory):
        anchor = self.directories[""][0]
        with ExitStack() as stack:
            current = {"": anchor}
            for directory in ("bin", "lib64"):
                current[directory] = _owned(stack, _openat2(anchor, directory, _PATH_FLAGS | os.O_DIRECTORY))
            for path, (fd, expected) in self.files.items():
                directory, _, name = path.rpartition("/")
                with ExitStack() as member:
                    reopened = _owned(member, _openat2(current[directory], name, _PATH_FLAGS))
                    _require(_fingerprint(os.fstat(reopened)) == _fingerprint(os.fstat(fd)) == expected)
            for directory, (fd, expected) in self.directories.items():
                _inventory(current[directory], inventory[directory])
                _require(_directory(current[directory], self.owner) == _directory(fd, self.owner) == expected)


def _inventory_for(members):
    return {
        "": {"manifest.json", "bin", "lib64", *_RECORDS},
        "bin": {"agy"},
        "lib64": {path[6:] for path in members if path.startswith("lib64/")},
    }


def _closure(graph):
    pending = [_ENTRY, _LOADER_PATH]
    visited = set()
    while pending:
        path = pending.pop()
        if path not in visited:
            _require(path in graph)
            visited.add(path)
            pending.extend(f"lib64/{name}" for name in graph[path])
    _require(visited == graph.keys())


def _confirm_records(records, members, graph):
    entry = members[_ENTRY].digest
    expected = {
        "release.json": {"schema": "synthetic-release@1", "kind": "synthetic", "entrySha256": entry},
        _RUNTIME_RECORD: {
            "schema": "synthetic-runtime@1",
            "image": "synthetic-google-cli-guest@1",
            "policy": "synthetic-deny-tools-network-credits@1",
            "libraryPath": "/lib64",
            "loader": _LOADER_PATH,
            "needed": {path: list(deps) for path, deps in graph.items()},
        },
        _SETTINGS_RECORD: {"schema": "synthetic-settings@1", **_SETTINGS},
        "effective.json": {
            "schema": "synthetic-effective@1",
            "entrySha256": entry,
            "runtimeSha256": members[_RUNTIME_RECORD].digest,
            "settingsSha256": members[_SETTINGS_RECORD].digest,
            "configInputs": ["/settings.json"],
            "argv": _ARGV,
            "cwd": "/synthetic/empty",
            "environment": _ENVIRONMENT,
            "settings": _SETTINGS,
        },
    }
    _require(all(_same_json(records[path], expected[path]) for path in _RECORDS))


def verify_synthetic_bundle(root_fd: int, owner_uid: int, manifest_sha256: str) -> SyntheticBundleVerified:
    """Measure a caller-anchored fixture tree under exclusive trusted custody."""
    try:
        _require(type(root_fd) is int and 0 <= root_fd <= 0x7fffffff
                 and type(owner_uid) is int and 0 <= owner_uid < 0xffffffff
                 and _digest(manifest_sha256))
        with ExitStack() as stack:
            snapshot = _Snapshot(stack, root_fd, owner_uid)
            manifest = snapshot.capture("manifest.json", 0o444, _MAX_JSON, manifest_sha256)
            members = _manifest(manifest)
            _require(len(manifest) + sum(member.size for member in members.values()) <= _MAX_TOTAL)
            del manifest
            inventory = _inventory_for(members)
            snapshot.open_directories(inventory)
            graph, records = {}, {}
            for path, member in members.items():
                data = snapshot.capture(path, member.mode, member.size, member.digest, size=member.size)
                if member.role == "record":
                    records[path] = _json(data)
                else:
                    graph[path] = dependency_names(data, entry=path == _ENTRY)
                del data
            _closure(graph)
            _confirm_records(records, members, graph)
            snapshot.confirm(inventory)
    except (OSError, ValueError, OverflowError, RecursionError):
        raise ArtifactRefusal("Synthetic Google CLI bundle refused") from None
    return SyntheticBundleVerified(manifest_sha256)
