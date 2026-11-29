"""Offline comparisons for the inert EROFS projection in Proposal A."""

from dataclasses import dataclass
import hashlib
import re

from capture_runnable_elf import CapturedMember, StaticCapture
import runnable_elf as elf


_BLOCK_BYTES = 4096
_SHA256_BYTES = 32
_HASHES_PER_BLOCK = _BLOCK_BYTES // _SHA256_BYTES
_MAX_DATA_BLOCKS = 16 * 1024 * 1024 // _BLOCK_BYTES
_MAX_HASH_BLOCKS = 1024 * 1024 // _BLOCK_BYTES
_MAX_DISK_BLOCKS = 32 * 1024 * 1024 // _BLOCK_BYTES
_EROFS_MAGIC = 0xE0F5E1E2
# Linux statvfs: ST_RDONLY | ST_NOSUID | ST_NODEV | ST_NOEXEC.
_REQUIRED_MOUNT_FLAGS = 0x01 | 0x02 | 0x04 | 0x08
_REFUSAL = "Inert projection evidence refused"


@dataclass(frozen=True)
class VerityGeometry:
    """Normalized regions relative to the start of the held raw disk."""

    version: int
    data_block_size: int
    hash_block_size: int
    raw_blocks: int
    data_start: int
    data_blocks: int
    hash_start: int
    hash_blocks: int
    algorithm: str
    salt: str
    root_digest: str
    optional_args: tuple[str, ...]


@dataclass(frozen=True)
class ImageManifest:
    source_tree: str
    capture_manifest_sha256: str
    recipe_sha256: str
    raw_disk_sha256: str
    geometry: VerityGeometry


@dataclass(frozen=True)
class ReadbackFacts:
    """Normalized observations for synthetic comparison or a future trusted collector."""

    geometry: VerityGeometry
    verified_bytes: int
    status: str
    filesystem_magic: int
    mount_flags: int


def _require(condition):
    if not condition:
        raise elf.Refused(_REFUSAL)


def _hex(value, length):
    return type(value) is str and len(value) == length and re.fullmatch("[0-9a-f]+", value) is not None


def _minimum_hash_blocks(data_blocks):
    # Version 1 pads entries to a power of two. SHA-256 already takes 32 bytes.
    # Each level consumes ceil(previous / 128) blocks, ending at the root block.
    # One data block uses its digest directly and needs no on-disk tree.
    blocks = 0
    while data_blocks > 1:
        data_blocks = (data_blocks + _HASHES_PER_BLOCK - 1) // _HASHES_PER_BLOCK
        blocks += data_blocks
    return blocks


def _verify_geometry(value):
    _require(type(value) is VerityGeometry)
    counts = (
        value.version, value.data_block_size, value.hash_block_size, value.raw_blocks,
        value.data_start, value.data_blocks, value.hash_start, value.hash_blocks,
    )
    _require(all(type(count) is int for count in counts))
    _require(value.version == 1 and value.data_block_size == value.hash_block_size == _BLOCK_BYTES
             and 0 < value.raw_blocks <= _MAX_DISK_BLOCKS)
    _require(0 < value.data_blocks <= _MAX_DATA_BLOCKS and 0 < value.hash_blocks <= _MAX_HASH_BLOCKS
             and 0 <= value.data_start < value.hash_start
             and value.data_start + value.data_blocks <= value.hash_start
             and value.hash_start + value.hash_blocks <= value.raw_blocks)
    _require(type(value.algorithm) is str and value.algorithm == "sha256"
             and _hex(value.salt, 64) and _hex(value.root_digest, 64)
             and type(value.optional_args) is tuple and not value.optional_args)
    # Reserved hash-region padding remains part of the independently pinned raw disk.
    _require(value.hash_blocks >= _minimum_hash_blocks(value.data_blocks))


def _verify_manifest(value):
    _require(type(value) is ImageManifest
             and _hex(value.source_tree, 40)
             and type(value.capture_manifest_sha256) is str
             and value.capture_manifest_sha256 == elf._MANIFEST_SHA256
             and _hex(value.recipe_sha256, 64) and _hex(value.raw_disk_sha256, 64))
    _verify_geometry(value.geometry)


def verify_capture(capture: StaticCapture, detached_manifest: bytes) -> None:
    """Check exact retained byte strings and ordered edges before builder handoff."""
    members = elf._manifest(detached_manifest)
    _require(type(capture) is StaticCapture
             and type(capture.manifest_sha256) is str and capture.manifest_sha256 == elf._MANIFEST_SHA256
             and type(capture.members) is tuple and len(capture.members) == len(members))
    for path, member in zip(members, capture.members, strict=True):
        pin = members[path]
        _require(type(member) is CapturedMember and type(member.relative_path) is str
                 and member.relative_path == path[1:]
                 and type(member.size) is int and member.size == pin["size"]
                 and type(member.sha256) is str and member.sha256 == pin["sha256"])
        measured = elf.inspect_member(detached_manifest, path, member.data)
        interpreter = measured.interpreter[1:] if measured.interpreter else None
        _require(type(member.dependencies) is tuple
                 and all(type(dependency) is str for dependency in member.dependencies)
                 and (member.interpreter is None or type(member.interpreter) is str))
        _require(member.dependencies == tuple(f"lib64/{name}" for name in measured.needed)
                 and member.interpreter == interpreter)


def verify_image(expected: ImageManifest, measured: ImageManifest, raw: bytes, rebuilt: bytes) -> None:
    """Compare a build and an independent repeat against the caller-held pin."""
    _verify_manifest(expected)
    _verify_manifest(measured)
    _require(measured == expected and type(raw) is bytes and type(rebuilt) is bytes
             and len(raw) == len(rebuilt) == expected.geometry.raw_blocks * _BLOCK_BYTES)
    _require(hashlib.sha256(raw).hexdigest() == expected.raw_disk_sha256 and raw == rebuilt)


def verify_readback(expected: ImageManifest, observed: ReadbackFacts) -> None:
    """Compare typed facts. This function performs no acquisition or publication."""
    _verify_manifest(expected)
    _require(type(observed) is ReadbackFacts)
    _verify_geometry(observed.geometry)
    _require(observed.geometry == expected.geometry
             and type(observed.verified_bytes) is int
             and observed.verified_bytes == expected.geometry.data_blocks * _BLOCK_BYTES
             and type(observed.status) is str and observed.status == "V"
             and type(observed.filesystem_magic) is int and observed.filesystem_magic == _EROFS_MAGIC
             and type(observed.mount_flags) is int and 0 <= observed.mount_flags <= 0xffffffff
             and observed.mount_flags & _REQUIRED_MOUNT_FLAGS == _REQUIRED_MOUNT_FLAGS)
