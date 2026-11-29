"""Capture the reviewed inert ELF tree for offline inspection under PR #164."""

from contextlib import ExitStack
import ctypes
from dataclasses import dataclass, field
import os
import stat
import sys

import runnable_elf as elf


_OPENAT2_X86_64 = 437
# RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH.
_RESOLVE = 0x01 | 0x04 | 0x08
_DIRS = (".", "bin", "lib64")
_REFUSAL = "Inert ELF fixture capture refused"


@dataclass(frozen=True)
class CapturedMember:
    relative_path: str
    device: int
    inode: int
    size: int
    sha256: str
    dependencies: tuple[str, ...]
    interpreter: str | None
    data: bytes = field(repr=False)


@dataclass(frozen=True)
class StaticCapture:
    manifest_sha256: str
    members: tuple[CapturedMember, ...]


class _OpenHow(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64),
                ("resolve", ctypes.c_uint64)]


def _require(condition):
    if not condition:
        raise elf.Refused(_REFUSAL)


def _owned(stack, fd):
    stack.callback(os.close, fd)
    return fd


def _open_beneath(stack, parent, name, flags):
    how = _OpenHow(flags | os.O_CLOEXEC, 0, _RESOLVE)
    syscall = ctypes.CDLL(None, use_errno=True).syscall
    syscall.restype = ctypes.c_long
    fd = syscall(ctypes.c_long(_OPENAT2_X86_64), ctypes.c_int(parent), name.encode("ascii"),
                 ctypes.byref(how), ctypes.c_size_t(ctypes.sizeof(how)))
    _require(fd >= 0)
    return _owned(stack, fd)


def _identity(info):
    return (
        info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
        info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
    )


def _check_directory(fd, uid, gid):
    info = os.fstat(fd)
    _require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o555
             and (info.st_uid, info.st_gid) == (uid, gid))
    return _identity(info)


def _check_inventory(fd, expected):
    remaining = expected.copy()
    with ExitStack() as stack:
        listing = _open_beneath(stack, fd, ".", os.O_RDONLY | os.O_DIRECTORY)
        _require(_identity(os.fstat(listing)) == _identity(os.fstat(fd)))
        with os.scandir(listing) as entries:
            for entry in entries:
                _require(entry.name in remaining)
                remaining.remove(entry.name)
    _require(not remaining)


def _read_exact(fd, info):
    # The trusted caller provides procfs. Open only the captured regular inode.
    with ExitStack() as stack:
        reader = _owned(stack, os.open(f"/proc/self/fd/{fd}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC))
        expected = _identity(info)
        _require(_identity(os.fstat(reader)) == expected)
        data = bytearray()
        while len(data) < info.st_size:
            chunk = os.read(reader, min(65536, info.st_size - len(data)))
            _require(bool(chunk))
            data.extend(chunk)
        _require(not os.read(reader, 1) and _identity(os.fstat(reader)) == expected)
        return bytes(data)


def _capture_files(stack, manifest, members, dirs, uid, gid):
    captures = {}
    inodes = set()
    for path, expected in members.items():
        directory, name = path[1:].split("/")
        fd = _open_beneath(stack, dirs[directory], name, os.O_PATH)
        info = os.fstat(fd)
        inode = info.st_dev, info.st_ino
        _require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == int(expected["mode"], 8)
                 and (info.st_uid, info.st_gid) == (uid, gid)
                 and info.st_nlink == 1 and inode not in inodes and info.st_size == expected["size"])
        inodes.add(inode)
        data = _read_exact(fd, info)
        measurement = elf.inspect_member(manifest, path, data)
        captures[path] = (fd, info, data, measurement)
    return captures


def _resolve_closure(measurements):
    graph = {}
    for path, measurement in measurements.items():
        dependencies = []
        for needed in measurement.needed:
            target = f"/lib64/{needed}"
            _require(target in measurements and measurements[target].soname == needed)
            dependencies.append(target)
        interpreter = measurement.interpreter
        if interpreter is not None:
            _require(interpreter == elf._LOADER and interpreter in measurements)
        graph[path] = tuple(dependencies), interpreter

    pending = [elf._ENTRY]
    visited = set()
    while pending:
        path = pending.pop()
        if path in visited:
            continue
        _require(path in graph)
        visited.add(path)
        dependencies, interpreter = graph[path]
        pending.extend(dependencies)
        if path == elf._ENTRY and interpreter is not None:
            pending.append(interpreter)
    _require(visited == graph.keys())
    return graph


def _recheck(stack, anchor, captures, directory_ids, inventory, uid, gid):
    current = {".": anchor}
    for directory in _DIRS[1:]:
        current[directory] = _open_beneath(stack, anchor, directory, os.O_PATH | os.O_DIRECTORY)
    for path, (held, info, _, _) in captures.items():
        directory, name = path[1:].split("/")
        reopened = _open_beneath(stack, current[directory], name, os.O_PATH)
        _require(_identity(os.fstat(held)) == _identity(os.fstat(reopened)) == _identity(info))
    for directory, fd in current.items():
        _check_inventory(fd, inventory[directory])
        _require(_check_directory(fd, uid, gid) == directory_ids[directory])


def capture_static_bundle(root_fd: int, uid: int, gid: int, manifest: bytes) -> StaticCapture:
    """Read one fixed tree from a trusted descriptor under exclusive staging custody.

    The detached manifest is independently pinned by the parser. The resulting byte
    strings are the only supported input for an eventual image builder.
    """
    _require(sys.platform == "linux" and os.uname().machine == "x86_64"
             and ctypes.sizeof(ctypes.c_void_p) == 8 and hasattr(os, "O_PATH"))
    _require(type(root_fd) is int and 0 <= root_fd < 2**31
             and type(uid) is int and 0 <= uid < 2**32 - 1
             and type(gid) is int and 0 <= gid < 2**32 - 1)
    members = elf._manifest(manifest)
    inventory = {".": {"bin", "lib64"}, "bin": set(), "lib64": set()}
    for path in members:
        directory, name = path[1:].split("/")
        inventory[directory].add(name)

    try:
        with ExitStack() as stack:
            anchor = _owned(stack, os.dup(root_fd))
            dirs = {".": anchor}
            directory_ids = {".": _check_directory(anchor, uid, gid)}
            for directory in _DIRS[1:]:
                fd = _open_beneath(stack, anchor, directory, os.O_PATH | os.O_DIRECTORY)
                dirs[directory] = fd
                directory_ids[directory] = _check_directory(fd, uid, gid)
            for directory, fd in dirs.items():
                _check_inventory(fd, inventory[directory])

            captures = _capture_files(stack, manifest, members, dirs, uid, gid)
            graph = _resolve_closure({path: values[3] for path, values in captures.items()})
            _recheck(stack, anchor, captures, directory_ids, inventory, uid, gid)
            for directory, fd in dirs.items():
                _require(_check_directory(fd, uid, gid) == directory_ids[directory])
            result = []
            for path, (_, info, data, _) in captures.items():
                dependencies, interpreter = graph[path]
                result.append(CapturedMember(path[1:], info.st_dev, info.st_ino, info.st_size, members[path]["sha256"],
                                             tuple(target[1:] for target in dependencies),
                                             interpreter[1:] if interpreter is not None else None, data))
            return StaticCapture(elf._MANIFEST_SHA256, tuple(result))
    except OSError:
        raise elf.Refused(_REFUSAL) from None
