"""Inspect the exact R4 musl OCI archive without importing or extracting it.

Run with trusted Linux procfs and trusted reviewer code. The result measures
archive bytes and computes a staging budget. It confers no staging custody.
"""

import argparse
from contextlib import ExitStack
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import tarfile
import zlib

# The helper is part of this trusted source tree. Permit isolated Python mode
# without allowing the working directory or PYTHONPATH to supply the helper.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from split_preflight import (
    PreflightError, _at, _identity, _opened, _read_chunks, _readable, _require, _unique_keys,
)


IMAGE = "image.tar"
SOURCE = "capture-source.tar"
IMAGE_SIZE = 348_703_232
SOURCE_SIZE = 13_117_440
IMAGE_SHA = "763aee4f63bb7949e127d594bb8ca21314fd885d150c6dff78354ed3ceec8c70"
SOURCE_SHA = "0fcff3af0274a579399631c173177e415e1245bab96976e1d5f4dd64a9489d1b"
SOURCE_HEAD = "23ba920c5577171ed00c848b3169c9fb19d2893e"
SOURCE_TREE = "2feb4cbcf6a10cd6cd6136029d90c8ad0d4922b9"
LOCAL_MANIFEST = "sha256:b64fb652103c214e0307c82f670bd202cfad1c463610a03c38c6e135cd48f6a5"
MANIFEST = "sha256:f827b7012fe476e8d2ff2dde137f5fdff8b6df2c91828e2a76adf8dc56de9074"
CONFIG = "sha256:8e0f3f88e92c1065568673beb7675aa47170579e5b56b3b52ff4b50cda057e91"
RUNTIME_HEAD = "5611c115b70978c123d06570fa61850ccfc79cf0"
RUNTIME_TREE = "27e18d076888aa474a7ab591f0ba04010d67b56f"
LAUNCHER_SHA = "49caa590cc33d700d44024ff80b7f477b402a2d986b21c45297c1c6ed14f5526"
CAPTURE_SHA = "c935c4b06e44399ae8d887c61e7e6f36c0f62ace36ddf0809841b8398d1d38ec"

STOCK = "usr/local/bin/opencode"
LOADER = "lib/ld-musl-x86_64.so.1"
LIBSTD = "usr/lib/libstdc++.so.6.0.34"
LIBGCC = "usr/lib/libgcc_s.so.1"
LIBC_NAME = "libc.musl-x86_64.so.1"
LIBSTD_NAME = "libstdc++.so.6"
LIBGCC_NAME = "libgcc_s.so.1"
ELFS = {
    STOCK: ("9e0cb0e096666f955c3f72d1b517fd2cb5cca65c2876e1012492d955fc974a7b",
            f"/{LOADER}", None, [LIBSTD_NAME, LIBC_NAME]),
    LOADER: ("095b047c631447e4fa50401fa7ffce01f678587040d65ba18c574981dc630de5",
             None, LIBC_NAME, []),
    LIBSTD: ("67a940194aec6c44c3eb47a98e44c53d248e4dac5f4eb57c0971c0d6286eafe5",
             None, LIBSTD_NAME, [LIBC_NAME, LIBGCC_NAME]),
    LIBGCC: ("5ea51dd885b6fc691eccc569d0bda739204204f6161e97075b26dc9c050d1ca1",
             None, LIBGCC_NAME, [LIBC_NAME]),
}
ALIASES = {f"lib/{LIBC_NAME}": Path(LOADER).name, f"usr/lib/{LIBSTD_NAME}": Path(LIBSTD).name}
# The measured musl loader uses the default /lib:/usr/local/lib:/usr/lib
# search when there is no path file or loader environment override.
LOOKUP_DIRS = {"lib", "usr/local/lib", "usr/lib"}
ABSENT = (
    {f"{directory}/{name}" for directory in LOOKUP_DIRS for name in (LIBC_NAME, LIBSTD_NAME, LIBGCC_NAME)}
    - {*ALIASES, LIBGCC}
) | {"etc/ld-musl-x86_64.path"}
WATCHED = {*ELFS, *ALIASES, *ABSENT}
ANCESTORS = {str(parent) for path in WATCHED for parent in Path(path).parents} - {"."}

MIB = 1024 * 1024
MAX_JSON = 32 * 1024
LAYER_COUNT = 14
MAX_LAYER_BYTES = 2 * 1024 * MIB
MAX_EXPANDED_BYTES = 3 * 1024 * MIB
MAX_LAYER_MEMBERS = 32_768
INDEX_NAME = "index.json"
CONFIG_TYPE = "application/vnd.oci.image.config.v1+json"
INDEX_TYPE = "application/vnd.oci.image.index.v1+json"
MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"
LAYER_TYPE = "application/vnd.oci.image.layer.v1.tar+gzip"
OCI_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
DYNAMIC_ENTRY = struct.Struct("<qQ")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def archive_digest(fd, size, expected_size, sha256):
    _require(size == expected_size, "archive size mismatch")
    hasher = hashlib.sha256()
    actual_size = 0
    for chunk in _read_chunks(fd, size):
        hasher.update(chunk)
        actual_size += len(chunk)
    _require(actual_size == size and hasher.hexdigest() == sha256, "archive digest mismatch")
    os.lseek(fd, 0, os.SEEK_SET)


def reject_constant(_value):
    raise PreflightError("non-finite OCI JSON value")


def read_json(archive, entry):
    _require(0 < entry.size <= MAX_JSON, "OCI JSON size outside bound")
    with archive.extractfile(entry) as stream:
        raw = stream.read(MAX_JSON + 1)
    result = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys, parse_constant=reject_constant)
    _require(type(result) is dict, "OCI JSON object required")
    return result


class OCIEntry(tarfile.TarInfo):
    """Refuse extension headers before tarfile tries to parse their payloads."""

    def _proc_member(self, archive):
        _require(self.type in (tarfile.REGTYPE, tarfile.DIRTYPE), "unsupported outer OCI tar header")
        return super()._proc_member(archive)


def index_members(archive):
    files = {}
    directories = set()
    for index, entry in enumerate(archive):
        _require(index < LAYER_COUNT + 6, "too many outer OCI archive members")
        name = entry.name
        _require(not entry.pax_headers and entry.offset_data == entry.offset + 512,
                 "unexpected outer OCI header extension")
        if entry.isdir():
            _require(name in {"blobs", "blobs/sha256"} and name not in directories and entry.size == 0,
                     "unexpected outer OCI directory")
            directories.add(name)
        else:
            _require(entry.type == tarfile.REGTYPE and name not in files and (
                name in {"oci-layout", INDEX_NAME} or re.fullmatch(r"blobs/sha256/[0-9a-f]{64}", name)
            ), "unexpected outer OCI member")
            files[name] = entry
    _require(directories == {"blobs", "blobs/sha256"} and {"oci-layout", INDEX_NAME} <= files.keys(),
             "incomplete OCI layout")
    archive.fileobj.seek(archive.offset)
    tail = archive.fileobj.read(tarfile.RECORDSIZE + 1)
    _require(1024 <= len(tail) <= tarfile.RECORDSIZE and len(tail) % 512 == 0 and not any(tail),
             "unexpected outer OCI trailer")
    return files


def reference(record, media_type, files, seen, expected=None):
    _require(type(record) is dict and record.keys() == {"digest", "size", "mediaType"}
             and record["mediaType"] == media_type, "unsupported OCI descriptor")
    sha = record["digest"]
    _require(type(sha) is str and OCI_DIGEST.fullmatch(sha) and (expected is None or sha == expected),
             "OCI descriptor digest mismatch")
    name = f"blobs/sha256/{sha[7:]}"
    _require(name in files and name not in seen and type(record["size"]) is int
             and 0 < record["size"] == files[name].size, "OCI descriptor size or inventory mismatch")
    seen.add(name)
    return files[name]


def checked_json(archive, entry, sha):
    with archive.extractfile(entry) as stream:
        _require(0 < entry.size <= MAX_JSON and digest(stream.read(MAX_JSON)) == sha[7:],
                 "OCI JSON blob digest mismatch")
    return read_json(archive, entry)


def image_graph(archive, files):
    _require(read_json(archive, files["oci-layout"]) == {"imageLayoutVersion": "1.0.0"},
             "unsupported OCI layout")
    index = read_json(archive, files[INDEX_NAME])
    refs = index.get("manifests")
    _require(index.keys() == {"schemaVersion", "mediaType", "manifests"}
             and type(index["schemaVersion"]) is int and index["schemaVersion"] == 2
             and index["mediaType"] == INDEX_TYPE and type(refs) is list and len(refs) == 1,
             "unexpected OCI index")
    seen = {"oci-layout", INDEX_NAME}
    manifest = checked_json(archive, reference(refs[0], MANIFEST_TYPE, files, seen, MANIFEST), MANIFEST)
    layers = manifest.get("layers")
    _require(manifest.keys() == {"schemaVersion", "mediaType", "config", "layers", "annotations"}
             and manifest["mediaType"] == MANIFEST_TYPE
             and type(manifest["schemaVersion"]) is int and manifest["schemaVersion"] == 2
             and type(layers) is list and len(layers) == LAYER_COUNT, "unexpected OCI image manifest")
    config = checked_json(archive, reference(manifest["config"], CONFIG_TYPE, files, seen, CONFIG), CONFIG)
    entries = [reference(layer, LAYER_TYPE, files, seen) for layer in layers]
    _require(seen == files.keys(), "unreferenced OCI archive member")
    rootfs = config.get("rootfs")
    runtime = config.get("config")
    _require(config.get("architecture") == "amd64" and config.get("os") == "linux"
             and type(rootfs) is dict and rootfs.keys() == {"type", "diff_ids"} and rootfs["type"] == "layers"
             and type(runtime) is dict and type(runtime.get("Env")) is list
             and all(type(row) is str and not row.startswith("LD_") for row in runtime["Env"]),
             "unexpected OCI configuration")
    ids = rootfs["diff_ids"]
    _require(type(ids) is list and len(ids) == LAYER_COUNT
             and all(type(row) is str and OCI_DIGEST.fullmatch(row) for row in ids),
             "invalid OCI diff ID list")
    return layers, entries, ids, runtime


class MeasuredStream:
    """Count and hash bytes as layers are streamed through the tar reader."""

    def __init__(self, stream, cap):
        self.stream = stream
        self.cap = cap
        self.count = 0
        self.hash = hashlib.sha256()

    def read(self, size):
        _require(0 <= size <= MIB, "layer read exceeds chunk bound")
        data = self.stream.read(min(size, self.cap - self.count + 1))
        self.count += len(data)
        _require(self.count <= self.cap, "layer exceeds byte bound")
        self.hash.update(data)
        return data

    def check(self, expected, size=None):
        _require((size is None or self.count == size) and self.hash.hexdigest() == expected[7:],
                 "OCI layer digest or size mismatch")


def elf_segments(prefix, size):
    _require(len(prefix) >= ELF_HEADER.size, "truncated ELF64 header")
    header = ELF_HEADER.unpack_from(prefix)
    ident, kind, machine, version = header[:4]
    phoff, ehsize, phsize, count = header[5], header[8], header[9], header[10]
    _require(ident[:7] == b"\x7fELF\x02\x01\x01" and kind in (2, 3) and machine == 62
             and version == 1 and ehsize == ELF_HEADER.size and phsize == PROGRAM_HEADER.size
             and 0 < count <= 64 and ehsize <= phoff <= len(prefix) - count * phsize,
             "unexpected ELF64 header")
    segments = []
    for kind, _, offset, address, _, file_size, mem_size, _ in struct.iter_unpack(
        PROGRAM_HEADER.format, prefix[phoff:phoff + count * phsize]
    ):
        _require(offset + file_size <= size and file_size <= mem_size, "invalid ELF segment bounds")
        segments.append((kind, offset, address, file_size))
    return segments


def dynamic_string(table, start):
    _require(start < len(table), "ELF dynamic string outside table")
    stop = table.find(b"\0", start, start + 256)
    _require(stop > start, "invalid ELF dynamic string")
    return table[start:stop].decode("ascii")


def elf_links(prefix, segments, dynamic):
    interpreters = [(offset, size) for kind, offset, _, size in segments if kind == 3]
    _require(len(interpreters) <= 1, "multiple ELF interpreters")
    interpreter = None
    if interpreters:
        offset, size = interpreters[0]
        _require(0 < size <= 256 and offset + size <= len(prefix) and prefix[offset + size - 1] == 0,
                 "invalid ELF interpreter")
        interpreter = prefix[offset:offset + size - 1].decode("ascii")
    fields = list(DYNAMIC_ENTRY.iter_unpack(dynamic))
    end = next((i for i, field in enumerate(fields) if field[0] == 0), len(fields))
    _require(end < len(fields) and not any(tag or value for tag, value in fields[end:]),
             "malformed ELF dynamic segment")
    entries = fields[:end]
    forbidden = {15, 29, 0x6FFFFEFB, 0x6FFFFEFC, 0x7FFFFFFD, 0x7FFFFFFF}
    _require(not forbidden.intersection(tag for tag, _ in entries), "ELF loader override")
    tables = [value for tag, value in entries if tag == 5]
    lengths = [value for tag, value in entries if tag == 10]
    _require(len(tables) == len(lengths) == 1 and 0 < lengths[0] <= MIB, "invalid ELF string table")
    address, length = tables[0], lengths[0]
    matches = [offset + address - virtual for kind, offset, virtual, size in segments
               if kind == 1 and virtual <= address and address + length <= virtual + size]
    _require(len(matches) == 1 and matches[0] + length <= len(prefix), "ELF string table outside prefix")
    table = prefix[matches[0]:matches[0] + length]
    sonames = [dynamic_string(table, value) for tag, value in entries if tag == 14]
    _require(len(sonames) <= 1, "multiple ELF sonames")
    return interpreter, next(iter(sonames), None), [dynamic_string(table, value) for tag, value in entries if tag == 1]


def read_elf(stream, size, path):
    sha, interpreter, soname, needed = ELFS[path]
    prefix = stream.read(min(size, MIB))
    segments = elf_segments(prefix, size)
    segments_dynamic = [(offset, count) for kind, offset, _, count in segments if kind == 2]
    _require(len(segments_dynamic) == 1, "unexpected number of ELF dynamic segments")
    offset, count = segments_dynamic[0]
    _require(0 < count <= 4096 and count % DYNAMIC_ENTRY.size == 0, "ELF dynamic segment exceeds bound")
    end = offset + count
    hasher = hashlib.sha256(prefix)
    dynamic = bytearray(prefix[offset:end])
    position = len(prefix)
    while position < size:
        chunk = stream.read(min(MIB, size - position))
        _require(chunk, "truncated ELF member")
        if position < end and offset < position + len(chunk):
            dynamic.extend(chunk[max(0, offset - position):end - position])
        hasher.update(chunk)
        position += len(chunk)
    _require(hasher.hexdigest() == sha and len(dynamic) == count, "ELF bytes differ from reviewed pin")
    _require(elf_links(prefix, segments, dynamic) == (interpreter, soname, needed),
             "unexpected ELF loader or dependencies")
    return {"sha256": sha, "bytes": size, "interpreter": interpreter, "soname": soname, "needed": needed}


def layer_path(entry):
    path = entry.name.removeprefix("./").rstrip("/")
    _require(len(path) <= 4096 and all(part not in ("", ".", "..") for part in path.split("/")),
             "noncanonical OCI layer path")
    return path


def whiteout(path):
    directory, _, name = path.rpartition("/")
    if name == ".wh..wh..opq":
        return not directory or directory in ANCESTORS
    if name.startswith(".wh."):
        target = f"{directory}/{name[4:]}" if directory else name[4:]
        return target in ANCESTORS or target in WATCHED
    return False


def measure_members(stream, measurements, aliases):
    with tarfile.open(fileobj=stream, mode="r|") as layer:
        for index, entry in enumerate(layer):
            _require(index < MAX_LAYER_MEMBERS, "too many OCI layer members")
            path = layer_path(entry)
            _require(not whiteout(path), "whiteout affects ELF closure")
            if path in ANCESTORS:
                _require(entry.isdir() and not any("overlay." in key for key in entry.pax_headers),
                         "unexpected ELF ancestor metadata")
            elif path in WATCHED:
                _require(path not in ABSENT and path not in measurements and path not in aliases,
                         "unexpected ELF path or repeated layer member")
                if path in ALIASES:
                    _require(entry.issym() and entry.linkname == ALIASES[path] and entry.size == 0,
                             "ELF alias target mismatch")
                    aliases[path] = entry.linkname
                else:
                    _require(entry.type == tarfile.REGTYPE and not entry.issparse()
                             and 0 < entry.size <= 512 * MIB, "unexpected ELF file metadata")
                    with layer.extractfile(entry) as member:
                        measurements[path] = read_elf(member, entry.size, path)


def verify_layers(archive, records, entries, diff_ids):
    total = 0
    measured_layers = []
    files = {}
    aliases = {}
    for desc, entry, diff_id in zip(records, entries, diff_ids, strict=True):
        with archive.extractfile(entry) as raw:
            blobs = MeasuredStream(raw, entry.size)
            with gzip.GzipFile(fileobj=blobs, mode="rb") as gzip_stream:
                expanded = MeasuredStream(gzip_stream, min(MAX_LAYER_BYTES, MAX_EXPANDED_BYTES - total))
                measure_members(expanded, files, aliases)
                # The tar iterator stops at its first end marker. The OCI diff
                # ID covers the complete decompressed stream, including padding.
                while True:
                    if not expanded.read(MIB):
                        break
            expanded.check(diff_id)
            blobs.check(desc["digest"], entry.size)
        total += expanded.count
        measured_layers.append({"digest": desc["digest"], "bytes": entry.size,
                                "diff_id": diff_id, "expanded_bytes": expanded.count})
    _require(files.keys() == ELFS.keys() and aliases == ALIASES, "incomplete stock ELF closure")
    return measured_layers, files, aliases


def containerfile(launcher):
    marker = b'atomic_host_file "$BUILD/Containerfile.agent" 0644 <<\'EOF\'\n'
    prefix, found, suffix = launcher.partition(marker)
    block, ended, _ = suffix.partition(b"\nEOF\n")
    _require(found and ended and prefix.endswith(b"\n") and launcher.count(marker) == 1,
             "missing unique embedded Containerfile.agent")
    return block + b"\n"


def build_provenance(source):
    with tarfile.open(fileobj=source, mode="r:") as archive:
        _require(archive.pax_headers == {"comment": SOURCE_HEAD}, "image source commit comment mismatch")
        matches = [entry for entry in archive if entry.name == "oc-sandbox"]
        _require(len(matches) == 1 and matches[0].type == tarfile.REGTYPE and 0 < matches[0].size <= MIB,
                 "missing pinned image source launcher")
        with archive.extractfile(matches[0]) as launcher:
            return digest(containerfile(launcher.read(MIB)))


def trusted_source(path, want):
    # These two paths belong to the trusted code package, not the stage.
    with path.open("rb") as stream:
        raw = stream.read(MIB + 1)
    _require(len(raw) <= MIB and digest(raw) == want, "stale runtime source pin")
    return raw


def runtime_provenance(base):
    root = base.parents[4]
    launcher = trusted_source(root / "oc-sandbox", LAUNCHER_SHA)
    trusted_source(base / "capture.py", CAPTURE_SHA)
    return {"commit": RUNTIME_HEAD, "tree": RUNTIME_TREE, "launcher_sha256": LAUNCHER_SHA,
            "capture_sha256": CAPTURE_SHA, "containerfile_agent_sha256": digest(containerfile(launcher))}


def budget(layers, package_bytes, evidence_bytes, free_bytes, quota_bytes, *,
           image_bytes=IMAGE_SIZE, source_bytes=SOURCE_SIZE):
    _require(type(package_bytes) is int and 0 < package_bytes <= 128 * MIB,
             "package budget outside bound")
    _require(type(evidence_bytes) is int and 0 < evidence_bytes <= 512 * MIB,
             "evidence budget outside bound")
    _require(type(image_bytes) is int and 0 < image_bytes <= IMAGE_SIZE
             and type(source_bytes) is int and 0 < source_bytes <= SOURCE_SIZE,
             "archive sizes outside budget bounds")
    expansion = sum(layer["expanded_bytes"] for layer in layers)
    staged = image_bytes + source_bytes + package_bytes
    costs = {
        "staged_inputs_bytes": staged,
        "expanded_layers_bytes": expansion,
        "temporary_import_bytes": image_bytes + expansion,
        "storage_metadata_allowance_bytes": 128 * MIB,
        "bounded_evidence_bytes": evidence_bytes,
        "cleanup_headroom_bytes": 256 * MIB,
    }
    required = sum(costs.values())
    _require(type(free_bytes) is int and type(quota_bytes) is int
             and required <= min(free_bytes, quota_bytes) <= max(free_bytes, quota_bytes) <= (1 << 63) - 1,
             "declared capacity falls short of staging budget or exceeds numeric bound")
    return {**costs, "current_package_bytes": package_bytes, "required_bytes": required,
            "declared_free_bytes": free_bytes, "declared_quota_remaining_bytes": quota_bytes}


def measure_archives(image_fd, source_fd):
    """Measure frozen archives on caller-held readable, identity-checked descriptors."""
    os.lseek(image_fd, 0, os.SEEK_SET)
    os.lseek(source_fd, 0, os.SEEK_SET)
    image_size = os.fstat(image_fd).st_size
    source_size = os.fstat(source_fd).st_size
    archive_digest(image_fd, image_size, IMAGE_SIZE, IMAGE_SHA)
    archive_digest(source_fd, source_size, SOURCE_SIZE, SOURCE_SHA)
    with os.fdopen(os.dup(image_fd), "rb") as image, os.fdopen(os.dup(source_fd), "rb") as source:
        old_containerfile = build_provenance(source)
        with tarfile.open(fileobj=image, mode="r:", tarinfo=OCIEntry) as archive:
            outer = index_members(archive)
            records, entries, diff_ids, config_runtime = image_graph(archive, outer)
            layers, files, aliases = verify_layers(archive, records, entries, diff_ids)
    return {
        "file": IMAGE, "bytes": IMAGE_SIZE, "sha256": IMAGE_SHA, "manifest": MANIFEST,
        "source_local_manifest_pin": LOCAL_MANIFEST, "config_id": CONFIG, "config_runtime": config_runtime,
        "referenced_blob_count": len(layers) + 2, "layers": layers, "elf": files, "aliases": aliases,
    }, {
        "file": SOURCE, "bytes": SOURCE_SIZE, "sha256": SOURCE_SHA, "commit": SOURCE_HEAD,
        "tree": SOURCE_TREE, "containerfile_agent_sha256": old_containerfile,
    }


def inspect_archives(stage, runtime, package_bytes, evidence_bytes, free_bytes, quota_bytes):
    with (
        _readable(stage, IMAGE) as (image_fd, image_stat),
        _readable(stage, SOURCE) as (source_fd, source_stat),
    ):
        _require((image_stat.device, image_stat.inode) != (source_stat.device, source_stat.inode)
                 and image_stat.links == source_stat.links == 1, "aliased archive inputs")
        _require(all(os.fstat(fd).st_uid == os.geteuid() and stat.S_IMODE(item.mode) in (0o400, 0o600)
                     for fd, item in ((image_fd, image_stat), (source_fd, source_stat))),
                 "unsafe archive permissions")
        image, source = measure_archives(image_fd, source_fd)
        for name, identity in ((IMAGE, image_stat), (SOURCE, source_stat)):
            with _at(stage, name) as current:
                _require(_identity(current) == identity, "archive path changed during verification")
    return {
        "schema": "oc-musl-intake-v1",
        "scope": "read-only-archive-intake",
        "image_build_source": source,
        "current_runtime_baseline": runtime,
        "containerfile_agent_changed": source["containerfile_agent_sha256"] != runtime["containerfile_agent_sha256"],
        "image": image,
        "capacity_assessment": budget(image["layers"], package_bytes, evidence_bytes, free_bytes, quota_bytes),
    }


def verify(stage_path, package_bytes, evidence_bytes, free_bytes, quota_bytes):
    runtime = runtime_provenance(Path(__file__).resolve().parent)
    path = Path(stage_path)
    _require(path.anchor == "/" and ".." not in path.parts and len(path.parts) > 1
             and len(os.fspath(path)) <= 4096 and len(path.parts) <= 64, "invalid stage path")
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as opened:
        stage = opened.enter_context(_opened("/", flags))
        for part in path.parts[1:]:
            stage = opened.enter_context(_opened(part, flags, dir_fd=stage))
        before = _identity(stage)
        _require(stat.S_IMODE(before.mode) == 0o700 and os.fstat(stage).st_uid == os.geteuid(),
                 "unsafe stage directory permissions")
        result = inspect_archives(stage, runtime, package_bytes, evidence_bytes, free_bytes, quota_bytes)
        _require(_identity(stage) == before, "stage directory changed during verification")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", help="private directory containing the two pinned archives")
    parser.add_argument("--package-bytes", type=int, required=True)
    parser.add_argument("--evidence-bytes", type=int, required=True)
    parser.add_argument("--free-bytes", type=int, required=True, help="reviewer-supplied disk free bytes")
    parser.add_argument("--quota-bytes", type=int, required=True, help="reviewer-supplied remaining quota bytes")
    args = parser.parse_args()
    try:
        report = verify(args.stage, args.package_bytes, args.evidence_bytes, args.free_bytes, args.quota_bytes)
    except PreflightError as error:
        print(f"Offline musl intake rejected ({error}).", file=sys.stderr)
        return 1
    except (EOFError, OSError, OverflowError, ValueError, RecursionError, tarfile.TarError, zlib.error):
        print("Offline musl intake rejected (input unavailable or malformed).", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
