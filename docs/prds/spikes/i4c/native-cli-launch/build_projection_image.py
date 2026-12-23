"""Build a candidate inert EROFS projection through reviewed offline capabilities."""

from dataclasses import dataclass
from hashlib import sha256
from hmac import compare_digest
import tarfile
from typing import Protocol

from capture_runnable_elf import StaticCapture
import projection_manifest as projection
import runnable_elf as elf


_BLOCK_BYTES = projection._BLOCK_BYTES
_TAR_BLOCK = tarfile.BLOCKSIZE
_TAR_EOF = bytes(2 * _TAR_BLOCK)
_SALT = sha256(b"oc-sandbox-gemini-inert-verity-v1").hexdigest()
_REFUSAL = "Inert projection build refused"


@dataclass(frozen=True)
class ProjectionBuildReadback:
    """Independent verification of the actual raw bytes and interpreted extent."""

    raw_sha256: str
    recipe_sha256: str
    geometry: projection.VerityGeometry
    erofs_data_blocks: int


class ProjectionFormatter(Protocol):
    """Return immutable, bounded readbacks after retiring each output writer."""

    def format_erofs(self, archive: bytes) -> bytes: ...

    def format_verity(self, data: bytes) -> tuple[bytes, str]: ...


class ProjectionVerifier(Protocol):
    """Independently verify the entire filesystem inventory and verity tree."""

    def verify_projection(self, raw: bytes, recipe_sha256: str,
                          geometry: projection.VerityGeometry) -> ProjectionBuildReadback: ...


def _require(condition):
    if not condition:
        raise elf.Refused(_REFUSAL)


def _invoke(capability, method, *arguments):
    try:
        return getattr(capability, method)(*arguments)
    except Exception:
        # Capability failures can contain private scratch or tool diagnostics.
        pass
    raise elf.Refused(_REFUSAL)


def _tar_entries(capture, detached_manifest):
    pins = elf._manifest(detached_manifest)
    directories = tuple((name, 0o555, None) for name in (".", "bin", "lib64"))
    files = tuple((member.relative_path, int(pins["/" + member.relative_path]["mode"], 8), member.data)
                  for member in capture.members)
    return directories + files


def _tar_padding(size):
    return (-size) % _TAR_BLOCK


def _serialize_ustar(entries):
    archive = bytearray()
    for name, mode, data in entries:
        member = tarfile.TarInfo(name)
        member.mode = mode
        member.mtime = 1
        if data is None:
            member.type = tarfile.DIRTYPE
        else:
            member.size = len(data)
        archive.extend(member.tobuf(format=tarfile.USTAR_FORMAT, encoding="ascii", errors="strict"))
        if data is not None:
            archive.extend(data)
            archive.extend(bytes(_tar_padding(len(data))))
    return bytes(archive) + _TAR_EOF


def _check_tar_header(header, name, mode, data):
    expected_type = tarfile.DIRTYPE if data is None else tarfile.REGTYPE
    _require(header[156:157] == expected_type and header[257:265] == tarfile.POSIX_MAGIC)
    try:
        member = tarfile.TarInfo.frombuf(header, encoding="ascii", errors="strict")
    except (tarfile.HeaderError, UnicodeError):
        raise elf.Refused(_REFUSAL) from None
    expected_name = name + "/" if data is None else name
    _require(header[:100] == expected_name.encode("ascii").ljust(100, b"\x00"))
    # Require canonical octal fields and reject ignored link, owner and extension bytes.
    size = 0 if data is None else len(data)
    numbers = f"{mode:07o}\0{0:07o}\0{0:07o}\0{size:011o}\0{1:011o}\0"
    _require(header[100:148] == numbers.encode("ascii"))
    checksum = sum(header[:148]) + sum(b"        ") + sum(header[156:])
    _require(header[148:156] == f"{checksum:06o}\0 ".encode("ascii"))
    _require(not any(header[157:257]) and not any(header[265:]))
    _require((member.name, member.mode, member.type) == (name, mode, expected_type))
    _require((member.uid, member.gid, member.mtime) == (0, 0, 1))
    _require((member.uname, member.gname, member.linkname, member.devmajor, member.devminor) == ("", "", "", 0, 0))
    _require(member.size == size)


def _verify_ustar(archive, entries):
    offset = 0
    for name, mode, data in entries:
        end_header = offset + _TAR_BLOCK
        _check_tar_header(archive[offset:end_header], name, mode, data)
        offset = end_header
        if data is not None:
            end_data = offset + len(data)
            offset = end_data + _tar_padding(len(data))
            _require(archive[end_header:end_data] == data and archive[end_data:offset] == bytes(offset - end_data))
    _require(archive[offset:] == _TAR_EOF)


def _build_raw(formatter, archive):
    data = _invoke(formatter, "format_erofs", archive)
    _require(type(data) is bytes)
    data_blocks, remainder = divmod(len(data), _BLOCK_BYTES)
    _require(remainder == 0 and 2 <= data_blocks <= projection._MAX_DATA_BLOCKS)
    output = _invoke(formatter, "format_verity", data)
    _require(type(output) is tuple and len(output) == 2)
    hash_tree, root_digest = output
    hash_blocks = projection._minimum_hash_blocks(data_blocks)
    _require(type(hash_tree) is bytes and len(hash_tree) == hash_blocks * _BLOCK_BYTES)
    _require(projection._hex(root_digest, 64))
    raw_blocks = data_blocks + hash_blocks
    _require(hash_blocks <= projection._MAX_HASH_BLOCKS and raw_blocks <= projection._MAX_DISK_BLOCKS)
    geometry = projection.VerityGeometry(
        version=1, data_block_size=_BLOCK_BYTES, hash_block_size=_BLOCK_BYTES,
        raw_blocks=raw_blocks, data_start=0, data_blocks=data_blocks,
        hash_start=data_blocks, hash_blocks=hash_blocks, algorithm="sha256",
        salt=_SALT, root_digest=root_digest, optional_args=(),
    )
    return data + hash_tree, geometry


def _verify_projection(verifier, raw, recipe_sha256, geometry):
    readback = _invoke(verifier, "verify_projection", raw, recipe_sha256, geometry)
    _require(type(readback) is ProjectionBuildReadback)
    _require(type(readback.erofs_data_blocks) is int and readback.erofs_data_blocks == geometry.data_blocks)
    projection._verify_geometry(readback.geometry)
    _require(compare_digest(readback.geometry.root_digest, geometry.root_digest) and readback.geometry == geometry)
    _require(projection._hex(readback.raw_sha256, 64) and projection._hex(readback.recipe_sha256, 64))
    raw_sha256 = sha256(raw).hexdigest()
    _require(compare_digest(readback.raw_sha256, raw_sha256) and compare_digest(readback.recipe_sha256, recipe_sha256))
    return raw_sha256


def build_projection_image(
    capture: StaticCapture,
    detached_manifest: bytes,
    *,
    source_tree: str,
    recipe_sha256: str,
    first: ProjectionFormatter,
    repeat: ProjectionFormatter,
    verifier: ProjectionVerifier,
) -> tuple[bytes, projection.ImageManifest]:
    """Offer one independently verified candidate for adoption against a separate pin.

    The caller supplies reviewed, isolated capabilities with separate scratch
    custody. Object distinctness is only a structural check of that contract.
    """
    _require(projection._hex(source_tree, 40) and projection._hex(recipe_sha256, 64))
    _require(first is not repeat and verifier is not first and verifier is not repeat)
    projection.verify_capture(capture, detached_manifest)

    entries = _tar_entries(capture, detached_manifest)
    archive = _serialize_ustar(entries)
    _verify_ustar(archive, entries)
    raw, geometry = _build_raw(first, archive)
    rebuilt, repeated_geometry = _build_raw(repeat, archive)
    _require(compare_digest(geometry.root_digest, repeated_geometry.root_digest))
    _require(geometry == repeated_geometry and raw == rebuilt)

    raw_sha256 = _verify_projection(verifier, raw, recipe_sha256, geometry)
    return raw, projection.ImageManifest(
        source_tree=source_tree, capture_manifest_sha256=capture.manifest_sha256,
        recipe_sha256=recipe_sha256, raw_disk_sha256=raw_sha256, geometry=geometry,
    )
