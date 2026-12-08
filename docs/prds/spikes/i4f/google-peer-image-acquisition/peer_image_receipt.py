"""Build a source receipt from the pinned acquisition client's local readback.

This records Podman's attribution for the exact digest pull and selected
platform. It supplies no independent registry-manifest evidence.
"""

import json
import re


class ReceiptError(ValueError):
    """The acquisition client's pull and inspect evidence cannot be bound."""


_REPO = "docker.io/library/python"
_REQUESTED_DIGEST = "sha256:6d43704baacd1bfbe7c295d7f13079d5d8104ed33568873133f8fc69980419df"
_REQUESTED_REFERENCE = f"{_REPO}@{_REQUESTED_DIGEST}"
_HEX = re.compile(r"[a-f0-9]{64}")
_DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
_INSPECT_FIELDS = {"Id", "RepoDigests", "Os", "Architecture", "RootFS"}
_MAX_INSPECT = 64 * 1024
_MAX_DIGESTS = 64


def _closed_object(pairs):
    record = {}
    for key, value in pairs:
        if key in record:
            raise ReceiptError("Duplicate Podman inspect key")
        record[key] = value
    return record


def _reject_constant(_value):
    raise ReceiptError("Invalid Podman inspect number")


def _image_id(value):
    if type(value) is not str:
        raise ReceiptError("Expected a full Podman image ID")
    image_id = value.removeprefix("sha256:")
    if not _HEX.fullmatch(image_id):
        raise ReceiptError("Expected a full Podman image ID")
    return image_id


def _pull_image_id(stdout):
    if type(stdout) is not bytes or not 64 <= len(stdout) <= 72:
        raise ReceiptError("Expected one bounded Podman pull image ID")
    try:
        return _image_id(stdout.decode("ascii").removesuffix("\n"))
    except UnicodeDecodeError as exc:
        raise ReceiptError("Expected an ASCII Podman pull image ID") from exc


def _inspect_record(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_INSPECT:
        raise ReceiptError("Podman inspect evidence exceeds its size bound")
    try:
        entries = json.loads(raw.decode("utf-8"), object_pairs_hook=_closed_object,
                             parse_constant=_reject_constant)
    except ReceiptError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ReceiptError("Malformed Podman inspect JSON") from exc
    if (type(entries) is not list or len(entries) != 1 or type(entries[0]) is not dict
            or set(entries[0]) != _INSPECT_FIELDS):
        raise ReceiptError("Expected one cleaned Podman inspect record")
    return entries[0]


def _verify_repo_digests(values):
    if type(values) is not list or not 0 < len(values) <= _MAX_DIGESTS:
        raise ReceiptError("Invalid Podman inspect repository digests")
    seen = set()
    for value in values:
        if type(value) is not str or not value.startswith(_REPO + "@"):
            raise ReceiptError("Unexpected Podman inspect repository")
        digest = value.removeprefix(_REPO + "@")
        if not _DIGEST.fullmatch(digest) or value in seen:
            raise ReceiptError("Invalid or duplicate Podman inspect repository digest")
        seen.add(value)
    if _REQUESTED_REFERENCE not in seen:
        raise ReceiptError("Podman inspect did not retain the requested repository digest")


def _rootfs_diff_ids(rootfs):
    if type(rootfs) is not dict or set(rootfs) != {"Type", "Layers"} or rootfs["Type"] != "layers":
        raise ReceiptError("Unexpected Podman inspect rootfs")
    diff_ids = rootfs["Layers"]
    if (type(diff_ids) is not list or not 0 < len(diff_ids) <= _MAX_DIGESTS
            or any(type(value) is not str or not _DIGEST.fullmatch(value) for value in diff_ids)):
        raise ReceiptError("Invalid Podman inspect rootfs diff IDs")
    return diff_ids


def build_source_receipt(inspect_json: bytes, pull_stdout: bytes) -> bytes:
    """Return canonical receipt bytes from one cleaned inspect and one quiet pull.

    The inspect input is a singleton JSON array retaining only Id, RepoDigests,
    Os, Architecture and RootFS (Type and Layers). The pull bytes contain a full
    image ID with optional sha256 prefix and a single optional final LF. The
    acquisition controller pins the pull reference, platform, and inspect
    target, checks both exit statuses, and preserves the inspect record count
    and identity fields when producing the cleaned JSON.
    """
    image_id = _pull_image_id(pull_stdout)
    inspect = _inspect_record(inspect_json)
    if _image_id(inspect["Id"]) != image_id:
        raise ReceiptError("Podman pull and inspect image IDs differ")
    if inspect["Os"] != "linux" or inspect["Architecture"] != "amd64":
        raise ReceiptError("Podman inspect did not report Linux amd64")
    _verify_repo_digests(inspect["RepoDigests"])
    receipt = {
        "schema": "google-peer-source-image-v1",
        "requested_digest": _REQUESTED_DIGEST,
        "image_id": image_id,
        "os": "linux",
        "architecture": "amd64",
        "diff_ids": _rootfs_diff_ids(inspect["RootFS"]),
    }
    return json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("ascii")
