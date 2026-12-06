"""Project Podman inspect JSON to the fields used by the source receipt."""

import json


class InspectError(ValueError):
    """Inspect stdout could not be projected safely."""


_MAX_RAW_BYTES = 128 * 1024
_MAX_PROJECTED_BYTES = 64 * 1024


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InspectError("Duplicate Podman inspect JSON key")
        result[key] = value
    return result


def _reject_constant(_value):
    raise InspectError("Nonstandard Podman inspect JSON number")


def _decode(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object,
                          parse_constant=_reject_constant)
    except InspectError:
        raise
    except (ValueError, RecursionError):
        pass
    raise InspectError("Malformed Podman inspect JSON")


def _string_fields(record, names):
    fields = {}
    for name in names:
        value = record.get(name)
        if type(value) is not str:
            raise InspectError("Missing or invalid Podman inspect string field")
        fields[name] = value
    return fields


def _string_list(record, name):
    values = record.get(name)
    if type(values) is not list or any(type(value) is not str for value in values):
        raise InspectError("Missing or invalid Podman inspect list field")
    return values


def project_image_inspect(raw: bytes) -> bytes:
    """Project one complete inspect record without changing selected values.

    The caller checks command status and bounds stdout as it is collected.
    The receipt builder checks the pull identity, repository, platform and
    digests in the result.
    """
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_RAW_BYTES:
        raise InspectError("Expected bounded Podman inspect stdout bytes")
    entries = _decode(raw)
    if type(entries) is not list or len(entries) != 1 or type(entries[0]) is not dict:
        raise InspectError("Expected one Podman inspect object")
    entry = entries[0]
    rootfs = entry.get("RootFS")
    if type(rootfs) is not dict:
        raise InspectError("Missing or invalid Podman inspect RootFS object")

    projected = _string_fields(entry, ("Id", "Os", "Architecture"))
    projected["RepoDigests"] = _string_list(entry, "RepoDigests")
    projected["RootFS"] = _string_fields(rootfs, ("Type",))
    projected["RootFS"]["Layers"] = _string_list(rootfs, "Layers")
    try:
        encoded = json.dumps([projected], sort_keys=True, separators=(",", ":"),
                             ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError:
        pass
    else:
        if len(encoded) <= _MAX_PROJECTED_BYTES:
            return encoded
        raise InspectError("Projected Podman inspect exceeds receipt input bound")
    raise InspectError("Invalid Unicode in selected Podman inspect fields")
