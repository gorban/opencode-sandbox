"""Decode complete native container inspection evidence supplied by the host owner."""

from collections.abc import Iterator
import json
import re
from typing import TypeGuard, cast

from oc_providers.relay_launch_identity import ContainerInvocationObservation

_REFUSAL = "relay container invocation readback refused"
_MAX_DOCUMENT_BYTES = 128 * 1024
_MAX_DEPTH = 32
_MAX_NUMBER_LENGTH = 64
_MAX_WORD_LENGTH = 1024
_MAX_ENV_WORD_LENGTH = 64
_FULL_HEX_ID = re.compile(r"[0-9a-f]{64}")
_VISIBLE_ASCII = re.compile(r"[!-~]+")
_JSON_NUMBER = object()


class RelayContainerObservationRefused(ValueError):
    """The native inspection receipt or its independent pins were invalid."""


def _full_hex_id(value: object) -> bool:
    return type(value) is str and len(value) == 64 and _FULL_HEX_ID.fullmatch(value) is not None


def _skip_quoted(characters: Iterator[str]) -> None:
    for character in characters:
        if character == '"':
            return
        if character == "\\":
            next(characters, None)


def _bounded_json_depth(document: str) -> bool:
    # The JSON decoder checks syntax. This scan bounds nesting before decoding.
    depth = 0
    characters = iter(document)
    for character in characters:
        if character == '"':
            _skip_quoted(characters)
        elif character in "[{":
            depth += 1
            if depth > _MAX_DEPTH:
                return False
        elif character in "]}":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _bounded_number(token: str) -> object:
    if len(token) > _MAX_NUMBER_LENGTH:
        raise ValueError
    return _JSON_NUMBER


def _refuse_constant(_token: str) -> None:
    raise ValueError


def _decode_json(inspect_json: bytes) -> object:
    try:
        document = inspect_json.decode("utf-8")
        if document.startswith("\ufeff") or not _bounded_json_depth(document):
            return None
        return json.loads(
            document,
            object_pairs_hook=_unique_object,
            parse_int=_bounded_number,
            parse_float=_bounded_number,
            parse_constant=_refuse_constant,
        )
    except (ValueError, RecursionError, MemoryError):
        return None


def _word(value: object, maximum: int) -> TypeGuard[str]:
    return (
        type(value) is str
        and 1 <= len(value) <= maximum
        and _VISIBLE_ASCII.fullmatch(value) is not None
    )


def _word_list(
    value: object, minimum: int, maximum: int, word_limit: int
) -> tuple[str, ...] | None:
    if type(value) is not list:
        return None
    words = cast(list[object], value)
    if not minimum <= len(words) <= maximum or not all(_word(word, word_limit) for word in words):
        return None
    return tuple(cast(list[str], words))


def _project_invocation(
    record: dict[str, object], expected_container_id: str, observed_source_manifest_sha256: str
) -> ContainerInvocationObservation | None:
    container_id = record.get("Id")
    if not _full_hex_id(container_id) or container_id != expected_container_id:
        return None
    config = record.get("Config")
    if type(config) is not dict:
        return None
    entrypoint = _word_list(config.get("Entrypoint"), 1, 1, _MAX_WORD_LENGTH)
    command = _word_list(config.get("Cmd"), 5, 20, _MAX_WORD_LENGTH)
    environment = _word_list(config.get("Env"), 0, 16, _MAX_ENV_WORD_LENGTH)
    cwd = config.get("WorkingDir")
    if entrypoint is None or command is None or environment is None or not _word(cwd, _MAX_WORD_LENGTH):
        return None
    return ContainerInvocationObservation(entrypoint, command, environment, cwd, observed_source_manifest_sha256)


def _decode_invocation(
    inspect_json: bytes, expected_container_id: str, observed_source_manifest_sha256: str
) -> ContainerInvocationObservation | None:
    if type(inspect_json) is not bytes or not 1 <= len(inspect_json) <= _MAX_DOCUMENT_BYTES:
        return None
    if not _full_hex_id(expected_container_id) or not _full_hex_id(observed_source_manifest_sha256):
        return None
    decoded = _decode_json(inspect_json)
    if type(decoded) is not list:
        return None
    records = cast(list[object], decoded)
    if len(records) != 1 or type(records[0]) is not dict:
        return None
    record = cast(dict[str, object], records[0])
    return _project_invocation(record, expected_container_id, observed_source_manifest_sha256)


def decode_relay_container_invocation(
    inspect_json: bytes, *, expected_container_id: str, observed_source_manifest_sha256: str
) -> ContainerInvocationObservation:
    """Project one full-ID-matched config and the independently observed digest."""
    observation = _decode_invocation(inspect_json, expected_container_id, observed_source_manifest_sha256)
    if observation is None:
        # Keep raw inputs out of the refusal's decoder frame as well as its message.
        del inspect_json, expected_container_id, observed_source_manifest_sha256
        raise RelayContainerObservationRefused(_REFUSAL) from None
    return observation
