"""Verify the frozen #175 source and optionally measure opaque artifact bytes.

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
PIN_FILE = "expected-artifacts.json"
CACHE_FILE = "pinned-build-cache.tar"
PIN_CAP = 65_536
CHUNK_CAP = 1024 * 1024
CACHE_CAP = 134_217_728
CACHE_PROFILE_CAP = 16 * 1024 * 1024
ARTIFACT_TOTAL_CAP = 9_261_023_232
CACHE_TREE = "06feaf556d0821cc59cea53842e663687ad8d30fd51182feec2d88db093d74d6"
CACHE_RECEIPT_SIZE = 271
CACHE_RECEIPT_DIGEST = "07ee50987a5b45cb4e703010b5947ddc0a6a5936d9e66d2818e48135a3198eec"
ARTIFACT_OPTION = "--artifact-bytes"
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


@dataclass(frozen=True)
class ImagePolicy:
    filename: str
    owner: str
    oc_hash: str
    cap: int

    @property
    def alias(self):
        return f"localhost/{self.filename.removesuffix('.tar')}:latest"


IMAGES = (
    ImagePolicy("oc-agent.tar", "agent", "422b089348ad5418192860a89014b5051a324313f0e0801f5dc218e67bfaa380",
                4_294_967_296),
    ImagePolicy("oc-chromium.tar", "chromium", "8c5acfce1e347bde18895ef41c48c9a8b39a178474065e33113e7c346713e5af",
                4_294_967_296),
    ImagePolicy("oc-openai-relay.tar", "relay", "85def4f5ca1d3da51f45d699aa5b94c301be8de3baa8a1a8015b7367be31cc9e",
                536_870_912),
)
IMAGE_FIELDS = {"filename", "alias", "owner", "oc_hash", "size", "sha256", "config_id"}
CACHE_FIELDS = {
    "filename", "size", "sha256", "tree_sha256", "uid", "gid",
    "zero_tail_size", "receipt_size", "receipt_sha256",
}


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


def reject_json_number(_):
    raise Rejected("non-integer JSON number")


def strict_json_options():
    return {"parse_float": reject_json_number, "parse_constant": reject_json_number}


def manifest_entries(raw, expected_digest, binding, *, strict=False):
    require(is_digest(expected_digest), "invalid independent manifest pin")
    require(hashlib.sha256(raw).hexdigest() == expected_digest, "manifest digest mismatch")
    try:
        options = strict_json_options() if strict else {}
        document = json.loads(raw.decode("ascii"), object_pairs_hook=unique_fields, **options)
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


def verify_archive(stream, expected, binding, *, write_member=None):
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
        if write_member is not None:
            write_member(path, payload, expected_entry)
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


def stage_parts(path):
    require(type(path) is str and path.startswith("/") and len(path) <= PATH_CAP, "unsafe stage path")
    parts = path[1:].split("/")
    require(all(part not in ("", ".", "..") for part in parts), "unsafe stage path")
    return parts


@contextmanager
def private_stage(path, names=(ARCHIVE, MANIFEST)):
    parts = stage_parts(path)
    with directory_path(parts) as directory:
        info = os.fstat(directory)
        require(
            info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
            "unsafe stage ownership or mode",
        )
        with os.scandir(directory) as rows:
            observed = set()
            for row in rows:
                require(row.name in names, "unexpected stage entry")
                observed.add(row.name)
            require(observed == set(names), "missing stage entry")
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
def proc_descriptor_directory(name="fd"):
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
        fd_dir = os.open(name, DIR_FLAGS, dir_fd=process)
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


def read_document(stream, size):
    raw = exact(stream, size)
    require(stream.read(1) == b"", "document length changed")
    return raw


def verify_source(stage, manifest_pin, *, binding=FROZEN):
    require(is_digest(manifest_pin), "invalid independent manifest pin")
    with (
        private_stage(stage) as directory,
        proc_descriptor_directory() as proc_directory,
        open_input(directory, proc_directory, MANIFEST, MANIFEST_CAP) as (manifest, size),
    ):
        raw = exact(manifest, size)
        require(manifest.read(1) == b"", "manifest length changed")
        expected = manifest_entries(raw, manifest_pin, binding)
        with open_input(directory, proc_directory, ARCHIVE, SOURCE_CAP, binding.size) as (archive, _):
            verify_archive(archive, expected, binding)
    return {
        "scope": "offline-source-only", "head": binding.head, "tree": binding.tree,
        "archive_sha256": binding.digest, "manifest_sha256": manifest_pin, "members": len(expected),
    }


def source_pins(binding, manifest_pin):
    return {
        "head": binding.head, "tree": binding.tree,
        "archive_sha256": binding.digest, "manifest_sha256": manifest_pin,
    }


def check_artifact_record(record, fields, filename, cap):
    require(type(record) is dict and record.keys() == fields, "invalid artifact fields")
    require(record["filename"] == filename and is_digest(record["sha256"]), "invalid artifact binding")
    require(type(record["size"]) is int and 0 < record["size"] <= cap, "invalid artifact size")


def check_image(record, policy):
    check_artifact_record(record, IMAGE_FIELDS, policy.filename, policy.cap)
    require(
        record["alias"] == policy.alias and record["owner"] == policy.owner
        and record["oc_hash"] == policy.oc_hash and is_digest(record["config_id"]),
        "invalid image declaration",
    )


def check_cache(record):
    check_artifact_record(record, CACHE_FIELDS, CACHE_FILE, min(CACHE_CAP, CACHE_PROFILE_CAP))
    require(
        record["tree_sha256"] == CACHE_TREE and type(record["receipt_size"]) is int
        and record["receipt_size"] == CACHE_RECEIPT_SIZE
        and record["receipt_sha256"] == CACHE_RECEIPT_DIGEST,
        "invalid cache declaration",
    )
    require(
        all(type(record[key]) is int and 0 <= record[key] < 2**32 - 1 for key in ("uid", "gid")),
        "invalid cache owner declaration",
    )
    tail = record["zero_tail_size"]
    require(
        type(tail) is int and 1024 <= tail <= record["size"] and tail % BLOCK == 0,
        "invalid cache tail declaration",
    )


def artifact_records(raw, pin, expected_source):
    require(hashlib.sha256(raw).hexdigest() == pin, "independent artifact pin mismatch")
    try:
        document = json.loads(raw.decode("ascii"), object_pairs_hook=unique_fields, **strict_json_options())
    except Rejected:
        raise
    except (ValueError, RecursionError):
        raise Rejected("invalid artifact pin document") from None
    require(
        type(document) is dict and document.keys() == {"schema", "source", "images", "cache"}
        and type(document["schema"]) is int and document["schema"] == 1
        and document["source"] == expected_source,
        "invalid artifact pin document",
    )
    images = document["images"]
    require(type(images) is list and len(images) == len(IMAGES), "invalid image inventory")
    for record, policy in zip(images, IMAGES, strict=True):
        check_image(record, policy)
    cache = document["cache"]
    check_cache(cache)
    artifacts = [*images, cache]
    require(len({entry["config_id"] for entry in images}) == len(images), "duplicate declared image ID")
    require(len({entry["sha256"] for entry in artifacts}) == len(artifacts), "duplicate artifact digest")
    require(sum(entry["size"] for entry in artifacts) <= ARTIFACT_TOTAL_CAP, "artifact total exceeds cap")
    return artifacts


def check_distinct_inputs(inputs):
    stats = [os.fstat(stream.fileno()) for stream, _ in inputs.values()]
    require(len({(info.st_dev, info.st_ino) for info in stats}) == len(stats), "aliased intake inputs")


def measure_artifact(stream, record):
    size = record["size"]
    remaining = size
    digest = hashlib.sha256()
    while remaining:
        payload = exact(stream, min(remaining, CHUNK_CAP))
        digest.update(payload)
        remaining -= len(payload)
    require(stream.read(1) == b"", "artifact length changed")
    measured = digest.hexdigest()
    require(measured == record["sha256"], "artifact digest mismatch")
    return {"filename": record["filename"], "size": size, "sha256": measured}


def verify_artifact_bytes(stage, manifest_pin, pin_directory, pin_digest, *, binding=FROZEN):
    require(is_digest(manifest_pin) and is_digest(pin_digest), "invalid independent pin")
    caps = {policy.filename: policy.cap for policy in IMAGES}
    caps[CACHE_FILE] = min(CACHE_CAP, CACHE_PROFILE_CAP)
    source = source_pins(binding, manifest_pin)
    with (
        private_stage(stage, (ARCHIVE, MANIFEST, *caps)) as directory,
        private_stage(pin_directory, (PIN_FILE,)) as pin_dir,
        proc_descriptor_directory() as proc,
        ExitStack() as resources,
    ):
        inputs = {
            name: resources.enter_context(open_input(directory, proc, name, cap))
            for name, cap in {ARCHIVE: SOURCE_CAP, MANIFEST: MANIFEST_CAP, **caps}.items()
        }
        inputs[PIN_FILE] = resources.enter_context(open_input(pin_dir, proc, PIN_FILE, PIN_CAP))
        check_distinct_inputs(inputs)
        require(inputs[ARCHIVE][1] == binding.size, "invalid source length")
        require(sum(inputs[name][1] for name in caps) <= ARTIFACT_TOTAL_CAP, "artifact total exceeds cap")
        pin_bytes = read_document(*inputs[PIN_FILE])
        records = artifact_records(pin_bytes, pin_digest, source)
        require(
            all(inputs[record["filename"]][1] == record["size"] for record in records),
            "artifact size mismatch",
        )
        manifest = read_document(*inputs[MANIFEST])
        entries = manifest_entries(manifest, manifest_pin, binding, strict=True)
        verify_archive(inputs[ARCHIVE][0], entries, binding)
        measured = [measure_artifact(inputs[record["filename"]][0], record) for record in records]
    return {
        "scope": "offline-artifact-bytes", "source": source, "members": len(entries),
        "pins_sha256": pin_digest, "artifacts": measured,
        "declared_image_ids": [entry["config_id"] for entry in records[:-1]],
    }


def artifact_main(args):
    if len(args) != 4:
        print("Usage: verify_source.py --artifact-bytes STAGE MANIFEST_SHA256 PIN_DIR PIN_SHA256", file=sys.stderr)
        return 2
    try:
        result = verify_artifact_bytes(*args)
    except (OSError, OverflowError, ValueError):
        print("Offline artifact bytes rejected.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if args and args[0] == ARTIFACT_OPTION:
        return artifact_main(args[1:])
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
