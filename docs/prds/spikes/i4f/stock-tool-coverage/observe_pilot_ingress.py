"""Observe declaration evidence from a trusted caller's raw worker body."""

from dataclasses import dataclass
import hashlib
import json
from typing import Literal, cast

from check_receipts import (
    MAX_BYTES, PHASES, PILOT_DECLARATIONS, Refusal, digest, enum, identity, integer,
    reject_number, require, unique_object,
)


_MAX_DEPTH = 32


@dataclass(frozen=True)
class ObservedDeclaration:
    name: str
    type: Literal["function"]
    digest: str


@dataclass(frozen=True)
class WorkerIngressObservation:
    phase: str
    capture: str
    request: str
    tools_shape: Literal["absent", "empty", "present"]
    declarations: tuple[ObservedDeclaration, ...]


def _decode(raw_body: bytes) -> dict:
    require(type(raw_body) is bytes and 0 < len(raw_body) <= MAX_BYTES, "SIZE")
    try:
        body = json.loads(raw_body.decode("utf-8"), object_pairs_hook=unique_object,
                          parse_int=integer, parse_float=reject_number, parse_constant=reject_number)
    except Refusal:
        raise
    except RecursionError:
        reason = "DEPTH"
    except ValueError:
        reason = "JSON"
    else:
        require(type(body) is dict, "JSON")
        return body
    # Do not chain decoder exceptions that contain raw request fragments.
    raise Refusal(reason)


def _require_bounded_depth(body: dict) -> None:
    containers = [(body, 1)]
    while containers:
        container, depth = containers.pop()
        require(depth <= _MAX_DEPTH, "DEPTH")
        children = container.values() if type(container) is dict else container
        containers.extend((child, depth + 1) for child in children if type(child) in (dict, list))


def _observe_declarations(tools: object) -> tuple[ObservedDeclaration, ...]:
    require(type(tools) is list and len(tools) <= len(PILOT_DECLARATIONS), "INVENTORY")
    names = set()
    declarations = []
    for tool in cast(list, tools):
        require(type(tool) is dict and type(tool.get("parameters")) is dict, "DECLARATION")
        name = tool.get("name")
        enum(tool.get("type"), "function")
        require(type(name) is str and name in PILOT_DECLARATIONS, "TOOL")
        require(name not in names, "INVENTORY")
        names.add(name)
        declarations.append(ObservedDeclaration(name, "function", digest(tool)))
    return tuple(declarations)


def _observe_worker_ingress(
    raw_body: bytes, *, phase: str, capture_id: str,
) -> WorkerIngressObservation:
    enum(phase, *PHASES)
    identity(capture_id)
    body = _decode(raw_body)
    _require_bounded_depth(body)
    request = hashlib.sha256(raw_body).hexdigest()
    if "tools" not in body:
        return WorkerIngressObservation(phase, capture_id, request, "absent", ())
    declarations = _observe_declarations(body["tools"])
    return WorkerIngressObservation(
        phase, capture_id, request, "present" if declarations else "empty", declarations,
    )


def observe_worker_ingress(
    raw_body: bytes, *, phase: str, capture_id: str,
) -> WorkerIngressObservation:
    """Hash exact worker bytes and report observed tools. The caller owns custody."""
    try:
        return _observe_worker_ingress(raw_body, phase=phase, capture_id=capture_id)
    except Refusal as refusal:
        reason = str(refusal)
    # Discard parsing frames and input arguments before constructing the refusal.
    del raw_body, phase, capture_id
    raise Refusal(reason)
