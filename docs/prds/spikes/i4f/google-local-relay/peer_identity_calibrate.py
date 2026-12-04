"""Private guest entrypoint for a reviewed, positive-only identity calibration."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import sys
import types


class EvidenceError(RuntimeError):
    """The isolated calibration cannot verify its bounded input."""


_HEX = re.compile(r"[a-f0-9]{64}\Z")
_SOURCES = frozenset({
    "peer_identity_control.py", "peer_identity_helper.py",
    "peer_identity_guest.py", "peer_identity_calibrate.py",
})
_MAX_MANIFEST = 8192
_MAX_RESULT = 65536
_MAX_ARCHIVE = 512 * 1024 * 1024
# Historical base pinned by the reviewed positive-control design.
_BASE_DIGEST = "sha256:6d43704baacd1bfbe7c295d7f13079d5d8104ed33568873133f8fc69980419df"
_MANIFEST_SHAPE_ERROR = "Calibration manifest shape is not closed"
_PULL_MANIFEST = "google-peer-calibration-manifest-v1"
_RETAINED_MANIFEST = "google-peer-calibration-retained-manifest-v1"
_RETAINED_RECEIPT = {
    "schema": "google-peer-retained-source-image-v1",
    "origin_kind": "retained-oci",
    "requested_index_digest": _BASE_DIGEST,
    "selected_registry_manifest_digest":
        "sha256:aa679aa4eed6eb56c1dc6ad3f1b98b7d2d788fd961596779d188fdedad97fb38",
    "archive_manifest_digest":
        "sha256:c6e9205553f78e275255d62be9594f7a4c2f84a36b83d9519c2b23e793b7a9c1",
    "archive_sha256": "268626c64badfe94a64d70d90dc3f73cf3e2d45cab3ce98e3f6ff6a4ae39efd9",
    "archive_size": 18_628_608,
    "attestation_sha256": "89b68fc199508af9849c600dbaf2e0ba8892edaa426c23983b54d76b011a6816",
    "image_id": "2893cf9f584f34cfa2d0b8dd6ba9e63dfacd1e1105a304bb4f72317b00f89029",
    "os": "linux",
    "architecture": "amd64",
    "ordered_diff_ids": [
        "sha256:34884abbe92863fce933ed7c39c0e045631af0ed86d5cc0dfbdf9fdca426ce3c",
        "sha256:c83582aeaa36eca050f912d75169d201e89677463d58c2ce5a04dd2a562c46ab",
        "sha256:e93d90c70bdffabd4d86fb87571951f5372d4a403138d03305e6eef4fa8be229",
        "sha256:8e5e9a87b99a1854e8092efc0af2e6705f903feee92924e884fe710add465b9d",
    ],
    "raw_registry_manifests_retained": False,
}
_RETAINED_MANIFEST_PINS = {
    "image_id": "image_id",
    "image_archive_sha256": "archive_sha256",
    "image_archive_size": "archive_size",
    "image_archive_manifest_digest": "archive_manifest_digest",
}
# Use nonblocking opens so a FIFO cannot stall the regular-file check.
_INPUT_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK


def _closed_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceError("Duplicate calibration manifest key")
        result[key] = value
    return result


@contextmanager
def _private_directory(path):
    if (type(path) is not str or not path.startswith("/") or path.startswith("//")
            or any(part in ("", ".", "..") for part in path[1:].split("/"))):
        raise EvidenceError("Invalid private guest directory")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in path[1:].split("/"):
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                              dir_fd=fd)
            previous_fd, fd = fd, next_fd
            os.close(previous_fd)
        info = os.fstat(fd)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise EvidenceError("Guest directory lacks private ownership")
        yield fd
    finally:
        os.close(fd)


def _regular_bytes(parent_fd, name, limit, *, allowed_modes=(0o600, 0o644)):
    if type(name) is not str or name in ("", ".", "..") or "/" in name:
        raise EvidenceError("Invalid guest file name")
    fd = os.open(name, _INPUT_FLAGS, dir_fd=parent_fd)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) not in allowed_modes
                or info.st_size > limit):
            raise EvidenceError("Unpinned guest input file")
        data = bytearray()
        while len(data) <= limit:
            part = os.read(fd, min(8192, limit + 1 - len(data)))
            if not part:
                break
            data.extend(part)
        after = os.fstat(fd)
        if (len(data) != info.st_size or len(data) > limit
                or (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise EvidenceError("Guest input size changed during read")
        return bytes(data)
    finally:
        os.close(fd)


def _hash_regular_file(path, limit, *, expected_size=None):
    with _private_directory(str(Path(path).parent)) as parent_fd:
        fd = os.open(Path(path).name, _INPUT_FLAGS, dir_fd=parent_fd)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600
                    or not 0 < info.st_size <= limit):
                raise EvidenceError("Unpinned guest archive or receipt")
            if expected_size is not None and info.st_size != expected_size:
                raise EvidenceError("Unpinned guest archive size")
            digest = hashlib.sha256()
            remaining = info.st_size
            while remaining:
                block = os.read(fd, min(1024 * 1024, remaining))
                if not block:
                    raise EvidenceError("Guest archive changed during hashing")
                digest.update(block)
                remaining -= len(block)
            after = os.fstat(fd)
            if (os.read(fd, 1)
                    or (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                    != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
                raise EvidenceError("Guest archive changed during hashing")
            return digest.hexdigest()
        finally:
            os.close(fd)


def _manifest(path, expected_sha):
    if _HEX.fullmatch(expected_sha) is None:
        raise EvidenceError("Missing exact manifest digest")
    with _private_directory(str(Path(path).parent)) as parent_fd:
        data = _regular_bytes(parent_fd, Path(path).name, _MAX_MANIFEST)
    if hashlib.sha256(data).hexdigest() != expected_sha:
        raise EvidenceError("Calibration manifest bytes changed")
    record = json.loads(data, object_pairs_hook=_closed_object)
    fields = {
        "schema", "image_id", "image_archive_sha256", "image_archive_path",
        "source_receipt_sha256", "source_receipt_path",
        "source_sha256",
        "guest_kernel", "guest_arch", "podman_version", "home", "runtime_dir",
    }
    _check_manifest_fields(record, fields)
    if (any(type(record[key]) is not str for key in fields - {"source_sha256"})
            or _HEX.fullmatch(record["image_id"]) is None
            or _HEX.fullmatch(record["image_archive_sha256"]) is None
            or _HEX.fullmatch(record["source_receipt_sha256"]) is None
            or type(record["source_sha256"]) is not dict
            or set(record["source_sha256"]) != _SOURCES
            or any(type(value) is not str or _HEX.fullmatch(value) is None
                   for value in record["source_sha256"].values())
            or record["guest_arch"] != "x86_64"):
        raise EvidenceError(_MANIFEST_SHAPE_ERROR)
    return record


def _check_manifest_fields(record, common_fields):
    if type(record) is not dict:
        raise EvidenceError(_MANIFEST_SHAPE_ERROR)
    schema = record.get("schema")
    if schema == _PULL_MANIFEST and set(record) == common_fields:
        return
    retained_fields = common_fields | _RETAINED_MANIFEST_PINS.keys()
    if schema != _RETAINED_MANIFEST or set(record) != retained_fields:
        raise EvidenceError(_MANIFEST_SHAPE_ERROR)
    if type(record["image_archive_size"]) is not int or any(
            record[field] != _RETAINED_RECEIPT[pin] for field, pin in _RETAINED_MANIFEST_PINS.items()):
        raise EvidenceError("Retained calibration manifest pins changed")


def _check_sources(expected):
    source = Path(__file__).resolve().parent
    bodies = {}
    with _private_directory(str(source)) as source_fd:
        for name in _SOURCES:
            data = _regular_bytes(source_fd, name, 131072)
            if hashlib.sha256(data).hexdigest() != expected[name]:
                raise EvidenceError("Calibration source hash changed")
            bodies[name] = data
    return source, bodies


def _load_verified(name, body):
    if name in sys.modules:
        raise EvidenceError("Calibration module was loaded before source verification")
    module = types.ModuleType(name)
    module.__file__ = name + ".py"
    sys.modules[name] = module
    try:
        exec(compile(body, module.__file__, "exec"), module.__dict__)
    except BaseException:
        del sys.modules[name]
        raise
    return module


def _read_source_receipt(path, expected_sha):
    with _private_directory(str(Path(path).parent)) as parent_fd:
        raw = _regular_bytes(parent_fd, Path(path).name, 65536, allowed_modes=(0o600,))
    if hashlib.sha256(raw).hexdigest() != expected_sha:
        raise EvidenceError("Source image receipt digest changed")
    return json.loads(raw, object_pairs_hook=_closed_object)


def _source_receipt(path, expected_sha):
    receipt = _read_source_receipt(path, expected_sha)
    fields = {"schema", "requested_digest", "image_id", "os", "architecture", "diff_ids"}
    if (type(receipt) is not dict or set(receipt) != fields
            or receipt["schema"] != "google-peer-source-image-v1"
            or receipt["requested_digest"] != _BASE_DIGEST
            or type(receipt["image_id"]) is not str or _HEX.fullmatch(receipt["image_id"]) is None
            or receipt["os"] != "linux" or receipt["architecture"] != "amd64"
            or type(receipt["diff_ids"]) is not list
            or not 0 < len(receipt["diff_ids"]) <= 64
            or any(type(value) is not str or not value.startswith("sha256:")
                   or _HEX.fullmatch(value[7:]) is None for value in receipt["diff_ids"])):
        raise EvidenceError("Source image receipt shape changed")
    return receipt


def _retained_source_receipt(path, expected_sha):
    receipt = _read_source_receipt(path, expected_sha)
    if (type(receipt) is not dict or receipt != _RETAINED_RECEIPT
            or type(receipt["archive_size"]) is not int
            or receipt["raw_registry_manifests_retained"] is not False):
        raise EvidenceError("Retained source image receipt shape or pins changed")
    return receipt


def _check_archive(record):
    archive_sha = _hash_regular_file(record["image_archive_path"], _MAX_ARCHIVE,
                                     expected_size=record.get("image_archive_size"))
    if archive_sha != record["image_archive_sha256"]:
        raise EvidenceError("Calibration archive provenance changed")


def _calibration_source(record):
    receipt_args = (record["source_receipt_path"], record["source_receipt_sha256"])
    if record["schema"] == _PULL_MANIFEST:
        receipt = _source_receipt(*receipt_args)
        if receipt["image_id"] != record["image_id"]:
            raise EvidenceError("Image ID differs from pinned source receipt")
        origin = "registry-pull"
    else:
        retained = _retained_source_receipt(*receipt_args)
        if any(record[field] != retained[pin] for field, pin in _RETAINED_MANIFEST_PINS.items()):
            raise EvidenceError("Retained receipt differs from calibration manifest")
        receipt = {key: retained[key] for key in ("image_id", "os", "architecture")}
        receipt["diff_ids"] = retained["ordered_diff_ids"]
        origin = retained["origin_kind"]
    _check_archive(record)
    return origin, receipt


def _verify_imported_image(podman, receipt):
    raw = podman.run("image", "inspect", receipt["image_id"]).stdout
    image = json.loads(raw, object_pairs_hook=_closed_object)
    if (type(image) is not list or len(image) != 1 or type(image[0]) is not dict
            or image[0].get("Id", "").removeprefix("sha256:") != receipt["image_id"]
            or image[0].get("Os") != receipt["os"]
            or image[0].get("Architecture") != receipt["architecture"]
            or (image[0].get("RootFS") or {}).get("Layers") != receipt["diff_ids"]):
        raise EvidenceError("Imported image differs from source receipt")


def _write_result(path, result):
    if Path(path).name in ("", ".", ".."):
        raise EvidenceError("Invalid output name")
    payload = json.dumps(result, sort_keys=True, separators=(",", ":")).encode("ascii")
    if len(payload) > _MAX_RESULT:
        raise EvidenceError("Calibration evidence exceeded its budget")
    with _private_directory(str(Path(path).parent)) as parent_fd:
        fd = os.open(Path(path).name,
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=parent_fd)
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise EvidenceError("Calibration result write made no progress")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(parent_fd)
    return hashlib.sha256(payload).hexdigest()


def _check_guest_isolation(record):
    if (os.geteuid() == 0 or platform.release() != record["guest_kernel"]
            or platform.machine() != record["guest_arch"]
            or Path("/sys/fs/selinux/enforce").read_bytes() != b"1\n"
            or not Path("/sys/fs/cgroup/cgroup.controllers").is_file()):
        raise EvidenceError("Guest isolation preflight failed")


def run(manifest_path, manifest_sha, output_path):
    if not sys.dont_write_bytecode or sys.flags.isolated != 1:
        raise EvidenceError("Calibration requires isolated no-bytecode Python")
    record = _manifest(manifest_path, manifest_sha)
    source, verified = _check_sources(record["source_sha256"])
    _load_verified("peer_identity_control", verified["peer_identity_control.py"])
    guest = _load_verified("peer_identity_guest", verified["peer_identity_guest.py"])
    origin, receipt = _calibration_source(record)
    _check_guest_isolation(record)
    podman = guest.GuestPodman(home=record["home"], runtime_dir=record["runtime_dir"])
    security = podman.run(
        "info", "--format", "{{.Host.Security.Rootless}} {{.Host.Security.SELinuxEnabled}}",
    ).stdout.decode("ascii").strip()
    version = podman.run("version", "--format", "{{.Client.Version}}").stdout.decode("ascii").strip()
    if (security != "true true" or version != record["podman_version"]):
        raise EvidenceError("Guest Podman or image differs from pin")
    _verify_imported_image(podman, receipt)
    before_inventory = podman.inventory()
    if any(before_inventory[kind] for kind in ("containers", "pods", "volumes")):
        raise EvidenceError("Calibration guest Podman store is not clean")
    result = guest.calibrate(podman, image=record["image_id"], source_dir=source,
                             source_hashes=record["source_sha256"])
    after_inventory = podman.inventory()
    if after_inventory != before_inventory:
        raise EvidenceError("Calibration left a Podman resource")
    _check_sources(record["source_sha256"])
    _check_archive(record)
    if _hash_regular_file(record["source_receipt_path"], 65536) != record["source_receipt_sha256"]:
        raise EvidenceError("Calibration provenance changed during cases")
    if record["schema"] == _RETAINED_MANIFEST:
        _verify_imported_image(podman, receipt)
    result["origin_kind"] = origin
    result["production_verdict"] = "UNQUALIFIED"
    result["image_id"] = record["image_id"]
    result["image_archive_sha256"] = record["image_archive_sha256"]
    result["source_receipt_sha256"] = record["source_receipt_sha256"]
    result["manifest_sha256"] = manifest_sha
    result["source_sha256"] = record["source_sha256"]
    result["podman_inventory_before"] = before_inventory
    result["podman_inventory_after"] = after_inventory
    return _write_result(output_path, result)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    digest = run(args.manifest, args.manifest_sha256, args.output)
    print("Calibration evidence SHA-256: " + digest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
