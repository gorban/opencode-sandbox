"""Bounded, read-only OCI export verification for the synthetic peer control.

This module neither pulls nor imports an image. It only compares a closed OCI
archive graph with a separately recorded Podman source receipt.
"""

from contextlib import contextmanager
import hashlib
import json
import os
import re
import stat
import tarfile
import zlib


class ArchiveError(ValueError):
    """The OCI archive or its source binding is incomplete or inconsistent."""


_HEX = re.compile(r"[a-f0-9]{64}\Z")
_DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
_BASE_DIGEST = "sha256:6d43704baacd1bfbe7c295d7f13079d5d8104ed33568873133f8fc69980419df"
_BLOB = re.compile(r"blobs/sha256/([a-f0-9]{64})\Z")
_INDEX = "application/vnd.oci.image.index.v1+json"
_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
_CONFIG = "application/vnd.oci.image.config.v1+json"
_LAYER_RAW = "application/vnd.oci.image.layer.v1.tar"
_LAYER_GZIP = _LAYER_RAW + "+gzip"
_MAX_ARCHIVE = 512 * 1024 * 1024
_MAX_JSON = 64 * 1024
_MAX_MEMBERS = 128
_MAX_LAYERS = 64
_MAX_GZIP_MEMBERS = 128
_MAX_LAYER_EXPANDED = 1024 * 1024 * 1024
_MAX_TOTAL_EXPANDED = 2 * 1024 * 1024 * 1024
_CHUNK = 1024 * 1024


def _require(condition, message):
    if not condition:
        raise ArchiveError(message)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, "Duplicate OCI JSON key")
        result[key] = value
    return result


def _reject_constant(_value):
    raise ArchiveError("Non-finite OCI JSON number")


class _StrictHeader(tarfile.TarInfo):
    @classmethod
    def frombuf(cls, buf, encoding, errors):
        member = super().frombuf(buf, encoding, errors)
        name = member.name.encode("ascii", errors="strict")
        accepted = {name.ljust(100, b"\0")}
        if member.isdir():
            accepted.add((name + b"/").ljust(100, b"\0"))
        # All allowed OCI names fit the simple tar name field.
        _require(buf[:100] in accepted and not any(buf[157:257])
                 and not any(buf[345:512]), "Ambiguous outer OCI header")
        return member

    def _proc_member(self, archive):
        _require(self.type in (tarfile.REGTYPE, tarfile.DIRTYPE),
                 "Unsupported outer OCI header")
        return super()._proc_member(archive)


def _inventory(archive, archive_size):
    files = {}
    directories = set()
    for number, member in enumerate(archive):
        _require(number < _MAX_MEMBERS and not member.pax_headers
                 and member.offset_data == member.offset + 512,
                 "Unsupported outer OCI member")
        end = member.offset_data + member.size
        padded_end = (end + 511) // 512 * 512
        _require(0 <= member.size <= _MAX_ARCHIVE and padded_end <= archive_size - 1024,
                 "Outer OCI member exceeds archive")
        archive.fileobj.seek(end)
        _require(archive.fileobj.read(padded_end - end) == bytes(padded_end - end),
                 "Nonzero outer OCI member padding")
        if member.isdir():
            _require(member.name in {"blobs", "blobs/sha256"}
                     and member.name not in directories and member.size == 0,
                     "Unexpected OCI directory")
            directories.add(member.name)
        else:
            _require(member.type == tarfile.REGTYPE and member.name not in files
                     and (member.name in {"index.json", "oci-layout"}
                          or _BLOB.fullmatch(member.name))
                     and 0 < member.size <= _MAX_ARCHIVE,
                     "Unexpected OCI file")
            files[member.name] = member
    _require({"index.json", "oci-layout"} <= files.keys(), "Missing OCI layout")
    _require(set(files) - {"index.json", "oci-layout"}, "Missing OCI blobs")
    _require(archive.offset <= archive_size, "OCI archive offset exceeded file")
    archive.fileobj.seek(archive.offset)
    trailer = archive.fileobj.read(_MAX_JSON + 1)
    _require(1024 <= len(trailer) <= 10 * 1024 and len(trailer) % 512 == 0
             and not any(trailer)
             and archive.offset + len(trailer) == archive_size,
             "Unexpected OCI trailer")
    return files


def _blob_bytes(archive, member, cap):
    _require(0 < member.size <= cap, "OCI metadata exceeds bound")
    with archive.extractfile(member) as stream:
        data = stream.read(cap + 1)
    _require(len(data) == member.size, "Short OCI metadata blob")
    return data


def _json(raw):
    result = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                        parse_constant=_reject_constant)
    _require(type(result) is dict, "Expected OCI JSON object")
    return result


def _annotations(record):
    if "annotations" in record:
        annotations = record["annotations"]
        _require(type(annotations) is dict
                 and all(type(value) is str for value in annotations.values()),
                 "Invalid OCI annotations")


def _reference(descriptor, allowed_types, files, seen, *, allow_platform=False):
    fields = {"mediaType", "digest", "size", "annotations"}
    if allow_platform:
        fields.add("platform")
    _require(type(descriptor) is dict
             and {"mediaType", "digest", "size"} <= descriptor.keys()
             and set(descriptor) <= fields
             and type(descriptor["mediaType"]) is str
             and descriptor["mediaType"] in allowed_types
             and type(descriptor["digest"]) is str
             and _DIGEST.fullmatch(descriptor["digest"])
             and type(descriptor["size"]) is int,
             "Invalid OCI descriptor")
    _annotations(descriptor)
    name = "blobs/sha256/" + descriptor["digest"][7:]
    _require(name in files and name not in seen and files[name].size == descriptor["size"],
             "Missing, reused or mismatched OCI blob")
    seen.add(name)
    return files[name]


def _checked_json(archive, descriptor, media_type, files, seen, *, allow_platform=False):
    member = _reference(descriptor, {media_type}, files, seen, allow_platform=allow_platform)
    raw = _blob_bytes(archive, member, _MAX_JSON)
    _require("sha256:" + hashlib.sha256(raw).hexdigest() == descriptor["digest"],
             "OCI metadata digest mismatch")
    return _json(raw)


def _compressed_blocks(stream, digest):
    while block := stream.read(_CHUNK):
        digest.update(block)
        yield block


def _gzip_blocks(blocks):
    inflater = None
    members = 0
    for data in blocks:
        while data:
            if inflater is None:
                members += 1
                _require(members <= _MAX_GZIP_MEMBERS, "Too many OCI gzip members")
                inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
            yield inflater.decompress(data, _CHUNK)
            if inflater.eof:
                data = inflater.unused_data
                inflater = None
            else:
                data = inflater.unconsumed_tail
    _require(members > 0 and inflater is None, "Incomplete OCI gzip layer")


def _measure_layer(archive, member, media_type, expected_digest, expected_diff, budget):
    compressed = hashlib.sha256()
    expanded = hashlib.sha256()
    output_count = 0
    with archive.extractfile(member) as stream:
        blocks = _compressed_blocks(stream, compressed)
        if media_type == _LAYER_GZIP:
            blocks = _gzip_blocks(blocks)
        for block in blocks:
            output_count += len(block)
            _require(output_count <= min(_MAX_LAYER_EXPANDED, budget),
                     "OCI layer expansion exceeded bound")
            expanded.update(block)
        _require(stream.tell() == member.size, "Short OCI layer")
    _require(compressed.hexdigest() == expected_digest[7:]
             and expanded.hexdigest() == expected_diff[7:], "OCI layer digest or diff ID mismatch")
    return output_count


def _source_record(raw, expected_sha256):
    _require(type(raw) is bytes and 0 < len(raw) <= _MAX_JSON
             and hashlib.sha256(raw).hexdigest() == expected_sha256,
             "Source image receipt SHA-256 mismatch")
    source = _json(raw)
    _require(set(source) == {"schema", "requested_digest", "image_id", "os",
                             "architecture", "diff_ids"}
             and source["schema"] == "google-peer-source-image-v1"
             and source["requested_digest"] == _BASE_DIGEST
             and type(source["image_id"]) is str
             and _HEX.fullmatch(source["image_id"])
             and source["os"] == "linux"
             and source["architecture"] == "amd64"
             and type(source["diff_ids"]) is list
             and 0 < len(source["diff_ids"]) <= _MAX_LAYERS
             and all(type(item) is str and _DIGEST.fullmatch(item)
                     for item in source["diff_ids"]),
             "Invalid source image receipt")
    return source


_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK


@contextmanager
def _close_on_exit(close):
    """Run one owned close and preserve any active interrupt or exit."""
    control = None
    try:
        yield
    except (KeyboardInterrupt, SystemExit) as exc:
        control = exc
        raise
    finally:
        try:
            close()
        except OSError as exc:
            if control is None:
                raise
            control.add_note(f"Closing an acquisition descriptor failed (errno {exc.errno})")


@contextmanager
def _private_parent(path):
    _require(type(path) is str and len(path) <= 4096 and path.startswith("/")
             and "\0" not in path, "Expected an absolute OCI archive path")
    parts = path[1:].split("/")
    _require(len(parts) >= 2 and all(part not in ("", ".", "..") for part in parts),
             "Invalid OCI archive path")
    fd = os.open("/", _DIR_FLAGS)
    with _close_on_exit(lambda: os.close(fd)):
        for part in parts[:-1]:
            child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            previous, fd = fd, child
            os.close(previous)
        info = os.fstat(fd)
        _require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                 "OCI archive directory lacks private ownership")
        yield fd, parts[-1]


def _file_fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_nlink, info.st_uid, info.st_mode,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _verify_file(path, expected_size, expected_sha256, source, source_sha256):
    with _private_parent(path) as (parent, name):
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                 and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600
                 and info.st_size == expected_size, "Invalid OCI archive file identity")
        fd = os.open(name, _FILE_FLAGS, dir_fd=parent)
        with _close_on_exit(lambda: os.close(fd)):
            _require(_file_fingerprint(info) == _file_fingerprint(os.fstat(fd)),
                     "OCI archive changed while opening")
            _require(_hash_fd(fd, expected_size) == expected_sha256, "OCI archive SHA-256 mismatch")
            stream = os.fdopen(fd, "rb", closefd=False)
            with _close_on_exit(stream.close):
                with tarfile.open(fileobj=stream, mode="r:", tarinfo=_StrictHeader) as archive:
                    receipt = _verify_graph(archive, expected_size, expected_sha256, source)
            _require(_hash_fd(fd, expected_size) == expected_sha256,
                     "OCI archive bytes changed during verification")
            with _private_parent(path) as (current_parent, current_name):
                _require(os.path.samestat(os.fstat(parent), os.fstat(current_parent)),
                         "OCI archive directory changed during verification")
                current = os.stat(current_name, dir_fd=current_parent, follow_symlinks=False)
                _require(_file_fingerprint(info) == _file_fingerprint(os.fstat(fd))
                         == _file_fingerprint(current), "OCI archive changed during verification")
    receipt["source_receipt_sha256"] = source_sha256
    return receipt


def verify_archive(path, expected_size, expected_sha256, source_receipt, *,
                   expected_source_sha256):
    """Verify one exact OCI export against the pinned calibration receipt bytes."""
    _require(type(expected_size) is int and 0 < expected_size <= _MAX_ARCHIVE
             and type(expected_sha256) is str and _HEX.fullmatch(expected_sha256)
             and type(expected_source_sha256) is str and _HEX.fullmatch(expected_source_sha256),
             "Missing exact OCI archive or source receipt pin")
    try:
        source = _source_record(source_receipt, expected_source_sha256)
        return _verify_file(path, expected_size, expected_sha256, source, expected_source_sha256)
    except ArchiveError:
        raise
    except (OSError, ValueError, EOFError, RecursionError, tarfile.TarError, zlib.error) as exc:
        raise ArchiveError("Invalid OCI archive or source receipt") from exc


def _hash_fd(fd, expected_size):
    digest = hashlib.sha256()
    offset = 0
    while offset < expected_size:
        block = os.pread(fd, min(_CHUNK, expected_size - offset), offset)
        _require(block, "OCI archive shrank during hashing")
        digest.update(block)
        offset += len(block)
    _require(not os.pread(fd, 1, offset), "OCI archive grew during hashing")
    return digest.hexdigest()


def _verify_graph(archive, archive_size, archive_sha, source):
    files = _inventory(archive, archive_size)
    _require(_json(_blob_bytes(archive, files["oci-layout"], _MAX_JSON))
             == {"imageLayoutVersion": "1.0.0"}, "Unsupported OCI layout")
    index = _json(_blob_bytes(archive, files["index.json"], _MAX_JSON))
    refs = index.get("manifests")
    _require(type(index.get("schemaVersion")) is int and index["schemaVersion"] == 2
             and set(index) <= {"schemaVersion", "mediaType", "manifests", "annotations"}
             and index.get("mediaType", _INDEX) == _INDEX
             and type(refs) is list and len(refs) == 1, "Expected one OCI image manifest")
    _annotations(index)
    seen = {"oci-layout", "index.json"}
    descriptor = refs[0]
    manifest = _checked_json(archive, descriptor, _MANIFEST, files, seen, allow_platform=True)
    if "platform" in descriptor:
        platform = descriptor["platform"]
        _require(type(platform) is dict and set(platform) == {"os", "architecture"}
                 and platform["os"] == source["os"]
                 and platform["architecture"] == source["architecture"],
                 "OCI index platform changed")
    layers = manifest.get("layers")
    _require(type(manifest.get("schemaVersion")) is int and manifest["schemaVersion"] == 2
             and set(manifest) <= {"schemaVersion", "mediaType", "config", "layers", "annotations"}
             and manifest.get("mediaType", _MANIFEST) == _MANIFEST
             and type(layers) is list and len(layers) == len(source["diff_ids"]),
             "Invalid OCI image manifest")
    _annotations(manifest)
    config = _checked_json(archive, manifest.get("config"), _CONFIG, files, seen)
    rootfs = config.get("rootfs")
    _require(config.get("os") == source["os"]
             and config.get("architecture") == source["architecture"]
             and type(rootfs) is dict and rootfs.get("type") == "layers"
             and rootfs.get("diff_ids") == source["diff_ids"]
             and manifest["config"]["digest"] == "sha256:" + source["image_id"],
             "OCI config does not match source image")
    budget = _MAX_TOTAL_EXPANDED
    layer_digests = []
    for descriptor, diff_id in zip(layers, source["diff_ids"], strict=True):
        member = _reference(descriptor, {_LAYER_RAW, _LAYER_GZIP}, files, seen)
        expanded = _measure_layer(archive, member, descriptor["mediaType"],
                                  descriptor["digest"], diff_id, budget)
        budget -= expanded
        layer_digests.append(descriptor["digest"])
    _require(seen == files.keys(), "Unreferenced OCI blob")
    return {
        "schema": "google-peer-oci-export-v1",
        "archive_sha256": archive_sha,
        "archive_size": archive_size,
        "manifest_digest": refs[0]["digest"],
        "config_digest": manifest["config"]["digest"],
        "layer_digests": layer_digests,
        "diff_ids": source["diff_ids"],
    }
