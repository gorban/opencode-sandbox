"""Verify the frozen #175 source archive as data, without extracting members.

Run in a trusted Linux mount namespace whose procfs configuration is outside
the intake producer's control.
"""

import ctypes
import hashlib
import json
import os
import re
import stat
import sys
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass


ARCHIVE = "candidate-source.tar"
MANIFEST = "source-manifest.json"
SOURCE_CAP = 15_441_920
MANIFEST_CAP = 512 * 1024
MEMBER_CAP = 1024
FILE_CAP = 1024 * 1024
PATH_CAP = 1024
TRAILER_SIZE = 6144
BLOCK = 512
EMPTY_BLOCK = bytes(BLOCK)
DIGEST = re.compile(r"[0-9a-f]{64}")
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
O_PATH = getattr(os, "O_PATH", 0)
PIN_FLAGS = O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
READ_FLAGS = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
PROC_SUPER_MAGIC = 0x9FA0
UNSAFE_MEMBER_PATH = "unsafe member path"
SOURCE_INVENTORY_MISMATCH = "source inventory mismatch"


@dataclass(frozen=True)
class SourceBinding:
    head: str
    tree: str
    size: int
    digest: str
    driver: str
    launcher: str


FROZEN = SourceBinding(
    head="be7720d78760c9e8c15e94842b31ef332b3c56b0",
    tree="e50f662fb49374163a57fa55e8b8c46253237361",
    size=15_441_920,
    digest="f22532fdfc6f11dbf2e48bc3fc9f2fcd8bb58e378f483ee26e41c3a89ef4d8d8",
    driver="f31581de29cd895819bed43959dbb5dfad957b2cf5a60bc503811638ca9ff5c1",
    launcher="49caa590cc33d700d44024ff80b7f477b402a2d986b21c45297c1c6ed14f5526",
)
HEADING = {"tests/claude_picker_guest.py": "driver", "oc-sandbox": "launcher"}


class Rejected(ValueError):
    """Offline rejection carrying a fixed, non-input diagnostic."""


def require(condition, reason):
    if not condition:
        raise Rejected(reason)


def is_digest(value):
    return type(value) is str and DIGEST.fullmatch(value) is not None


def canonical_path(path):
    require(type(path) is str and 0 < len(path) <= PATH_CAP, UNSAFE_MEMBER_PATH)
    require(
        all(" " <= character <= "~" for character in path)
        and "\\" not in path
        and all(part not in ("", ".", "..") for part in path.split("/")),
        UNSAFE_MEMBER_PATH,
    )
    return path


def ancestors_match(entries):
    for path in entries:
        ancestor = path.rpartition("/")[0]
        if ancestor:
            require(entries.get(ancestor) == {"kind": "directory"}, "invalid member ancestry")


def unique_fields(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs), "duplicate manifest field")
    return fields


def manifest_entries(raw, expected_digest, binding):
    require(is_digest(expected_digest), "invalid independent manifest pin")
    require(hashlib.sha256(raw).hexdigest() == expected_digest, "manifest digest mismatch")
    try:
        document = json.loads(raw.decode("ascii"), object_pairs_hook=unique_fields)
    except Rejected:
        raise
    except (ValueError, RecursionError):
        raise Rejected("invalid source manifest") from None
    require(
        type(document) is dict and set(document) == {"head", "tree", "entries"}
        and document["head"] == binding.head and document["tree"] == binding.tree
        and type(document["entries"]) is list and 0 < len(document["entries"]) <= MEMBER_CAP,
        "invalid source manifest",
    )
    entries = {}
    for item in document["entries"]:
        require(type(item) is dict and "path" in item, "invalid manifest entry")
        path = canonical_path(item["path"])
        require(path not in entries, "duplicate manifest member")
        entry = {key: value for key, value in item.items() if key != "path"}
        if entry != {"kind": "directory"}:
            require(
                set(entry) == {"kind", "size", "executable", "sha256"}
                and entry["kind"] == "file"
                and type(entry["size"]) is int and 0 <= entry["size"] <= FILE_CAP
                and type(entry["executable"]) is bool and is_digest(entry["sha256"]),
                "invalid manifest entry",
            )
        entries[path] = entry
    ancestors_match(entries)
    for path, attribute in HEADING.items():
        header = entries.get(path, {})
        require(header.get("sha256") == getattr(binding, attribute), "source heading pin mismatch")
    return entries


def exact(stream, size):
    raw = bytearray()
    while len(raw) < size:
        remaining = size - len(raw)
        part = stream.read(remaining)
        require(part and len(part) <= remaining, "truncated input")
        raw.extend(part)
    return bytes(raw)


def octal(raw):
    require(re.fullmatch(rb"[0-7]+\x00", raw) is not None, "invalid tar numeric field")
    return int(raw[:-1], 8)


def header_path(raw, kind):
    name, _, padding = raw.partition(b"\0")
    require(not any(padding), "invalid tar name field")
    try:
        path = name.decode("ascii")
    except UnicodeError:
        raise Rejected(UNSAFE_MEMBER_PATH) from None
    if kind == b"5":
        path = path.removesuffix("/")
    return name, canonical_path(path)


def tar_header(raw):
    require(
        octal(raw[148:156]) == sum(raw[:148]) + 8 * ord(" ") + sum(raw[156:]),
        "tar checksum mismatch",
    )
    kind = raw[156:157]
    require(kind in (b"0", b"5"), "unsupported tar entry type")
    require(
        not any(raw[157:257]) and raw[257:265] == b"ustar\x0000"
        and raw[329:345] == b"0000000\x000000000\x00" and not any(raw[345:]),
        "unsupported tar header layout",
    )
    require(
        raw[108:124] == b"0000000\x000000000\x00"
        and raw[265:329] == b"root".ljust(32, b"\0") * 2,
        "invalid tar ownership",
    )
    octal(raw[136:148])  # This field is covered by the pinned archive digest.
    mode, size = octal(raw[100:108]), octal(raw[124:136])
    if kind == b"5":
        require(mode == 0o775 and size == 0, "invalid tar directory metadata")
    else:
        require(mode in (0o664, 0o775) and size <= FILE_CAP, "invalid tar file metadata")
    name, path = header_path(raw[:100], kind)
    return name, path, kind, mode, size


def verify_archive(stream, expected, binding):
    require(TRAILER_SIZE <= binding.size <= SOURCE_CAP, "invalid archive length pin")
    count = 0
    seen_names, found = set(), set()
    digest = hashlib.sha256()
    while count < binding.size:
        raw = exact(stream, BLOCK)
        count += BLOCK
        digest.update(raw)
        if raw == EMPTY_BLOCK:
            require(binding.size - count == TRAILER_SIZE - BLOCK, "invalid tar ending")
            rest = exact(stream, TRAILER_SIZE - BLOCK)
            require(not any(rest) and stream.read(1) == b"", "invalid tar ending")
            digest.update(rest)
            break
        require(len(found) < MEMBER_CAP, "too many archive members")
        name, path, kind, mode, size = tar_header(raw)
        require(name not in seen_names and path not in found, "duplicate tar member")
        seen_names.add(name)
        found.add(path)
        expected_entry = expected.get(path)
        if kind == b"5":
            require(expected_entry == {"kind": "directory"}, SOURCE_INVENTORY_MISMATCH)
            continue
        pad = (-size) % BLOCK
        require(count + size + pad <= binding.size - TRAILER_SIZE, "invalid tar payload boundary")
        payload = exact(stream, size)
        padding = exact(stream, pad)
        require(not any(padding), "invalid tar member padding")
        digest.update(payload)
        digest.update(padding)
        count += size + pad
        require(
            expected_entry == {
                "kind": "file", "size": size, "executable": mode == 0o775,
                "sha256": hashlib.sha256(payload).hexdigest(),
            },
            SOURCE_INVENTORY_MISMATCH,
        )
    else:
        raise Rejected("missing tar ending")
    require(found == expected.keys(), SOURCE_INVENTORY_MISMATCH)
    require(digest.hexdigest() == binding.digest, "archive digest mismatch")


def identity(info):
    return (
        info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns,
        info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
    )


@contextmanager
def directory_path(parts):
    with ExitStack() as resources:
        directory = os.open("/", DIR_FLAGS)
        resources.callback(os.close, directory)
        for part in parts:
            directory = os.open(part, DIR_FLAGS, dir_fd=directory)
            resources.callback(os.close, directory)
        yield directory


@contextmanager
def private_stage(path):
    require(type(path) is str and path.startswith("/") and len(path) <= PATH_CAP, "unsafe stage path")
    parts = path[1:].split("/")
    require(all(part not in ("", ".", "..") for part in parts), "unsafe stage path")
    with directory_path(parts) as directory:
        info = os.fstat(directory)
        require(
            info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
            "unsafe stage ownership or mode",
        )
        with os.scandir(directory) as rows:
            names = set()
            for row in rows:
                require(row.name in (ARCHIVE, MANIFEST), "unexpected stage entry")
                names.add(row.name)
            require(names == {ARCHIVE, MANIFEST}, "missing stage entry")
        yield directory
        require(identity(os.fstat(directory)) == identity(info), "stage changed during verification")
        with directory_path(parts) as resumed:
            require(identity(os.fstat(resumed)) == identity(info), "stage changed during verification")


def regular_input(info, cap, size):
    require(
        stat.S_ISREG(info.st_mode) and info.st_nlink == 1
        and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) in (0o400, 0o600),
        "unsafe input metadata",
    )
    require(0 < info.st_size <= cap and (size is None or info.st_size == size), "invalid input length")


def is_procfs(fd):
    # Linux/glibc statfs starts with f_type, a native long. Provide ample
    # aligned storage for the remaining platform fields, which we do not read.
    buffer = (ctypes.c_long * 64)()
    fstatfs = ctypes.CDLL(None).fstatfs
    fstatfs.argtypes = (ctypes.c_int, ctypes.POINTER(ctypes.c_long))
    fstatfs.restype = ctypes.c_int
    return fstatfs(fd, buffer) == 0 and buffer[0] == PROC_SUPER_MAGIC


@contextmanager
def proc_descriptor_directory():
    require(sys.platform == "linux" and O_PATH, "Linux descriptor pinning is required")
    with ExitStack() as resources:
        root = os.open("/proc", DIR_FLAGS)
        resources.callback(os.close, root)
        root_info = os.fstat(root)
        require(not root_info.st_mode & 0o022 and is_procfs(root), "verified procfs is required")
        pid = str(os.getpid())
        require(os.readlink("self", dir_fd=root) == pid, "unexpected procfs PID namespace")
        process = os.open(pid, DIR_FLAGS, dir_fd=root)
        resources.callback(os.close, process)
        fd_dir = os.open("fd", DIR_FLAGS, dir_fd=process)
        resources.callback(os.close, fd_dir)
        require(
            os.fstat(fd_dir).st_dev == root_info.st_dev and is_procfs(fd_dir),
            "verified procfs is required",
        )
        yield fd_dir


@contextmanager
def open_input(directory, proc_directory, name, cap, size=None):
    # O_PATH pins the object without opening a FIFO or a device for I/O.
    pinned = os.open(name, PIN_FLAGS, dir_fd=directory)
    try:
        entry = os.fstat(pinned)
        regular_input(entry, cap, size)
        # Follow only the numerical magic link in the verified procfs fd
        # directory. The O_PATH pin stays open through all readback checks.
        fd = os.open(str(pinned), READ_FLAGS, dir_fd=proc_directory)
        with os.fdopen(fd, "rb", buffering=0) as stream:
            opened = os.fstat(stream.fileno())
            require(identity(opened) == identity(entry), "input changed during open")
            yield stream, opened.st_size
            require(identity(os.fstat(stream.fileno())) == identity(opened), "input changed during verification")
            require(
                identity(os.stat(name, dir_fd=directory, follow_symlinks=False)) == identity(opened),
                "input changed during verification",
            )
    finally:
        os.close(pinned)


def verify_source(stage, manifest_pin, *, binding=FROZEN):
    require(is_digest(manifest_pin), "invalid independent manifest pin")
    with private_stage(stage) as directory, proc_descriptor_directory() as proc_directory:
        with open_input(directory, proc_directory, MANIFEST, MANIFEST_CAP) as (manifest, size):
            raw = exact(manifest, size)
            require(manifest.read(1) == b"", "manifest length changed")
            expected = manifest_entries(raw, manifest_pin, binding)
            with open_input(directory, proc_directory, ARCHIVE, SOURCE_CAP, binding.size) as (archive, _):
                verify_archive(archive, expected, binding)
    return {
        "scope": "offline-source-only", "head": binding.head, "tree": binding.tree,
        "archive_sha256": binding.digest, "manifest_sha256": manifest_pin, "members": len(expected),
    }


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        print("Usage: verify_source.py PRIVATE_STAGE INDEPENDENT_MANIFEST_SHA256", file=sys.stderr)
        return 2
    try:
        result = verify_source(*args)
    except Rejected as error:
        print(f"Offline source rejected ({error}).", file=sys.stderr)
        return 1
    except (OSError, OverflowError, ValueError):
        print("Offline source rejected (input unavailable or unsafe).", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
