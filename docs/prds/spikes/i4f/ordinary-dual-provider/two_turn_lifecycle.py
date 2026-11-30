"""Validate an in-memory synthetic two-turn lifecycle receipt against independent pins."""

from dataclasses import dataclass, fields
from itertools import pairwise
import re
from types import UnionType
from typing import Annotated, Any, Literal, cast, get_args, get_origin


MAX_EVENT = (1 << 63) - 1
_ZERO_ID = "0" * 32
_HEX_ID = re.compile(r"[0-9a-f]{32}", re.ASCII)
_SHA256 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_LABEL = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*", re.ASCII)
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", re.ASCII)

Id = Annotated[str, _HEX_ID, 32]
Digest = Annotated[str, _SHA256, 64]
Label = Annotated[str, _LABEL, 32]
Model = Annotated[str, _MODEL, 64]
Position = Annotated[int, 1, MAX_EVENT]
Counter = Annotated[int, 0, MAX_EVENT]
Kind = Literal["openai", "google"]
Row = tuple[Kind, Label, Model]
Narrowing = tuple[Kind, Label]
Coverage = Literal["COMPLETE"]
WindowKind = Literal["INITIAL_DISCOVERY", "CANCELED_PROPOSAL"]
Boundary = Literal["OPEN", "CLOSE"]


@dataclass(frozen=True, slots=True)
class Invocation:
    foreground_id: Id
    owner_instance_id: Id
    workspace_id: Id
    clock_domain_id: Id
    mode: Literal["FULL"]
    config_sha256: Digest
    narrowing: Narrowing | None


@dataclass(frozen=True, slots=True)
class TurnPin:
    row: Row
    input_epoch_id: Id
    literal_sha256: Digest
    reply_sha256: Digest
    generation_id: Id
    session_id: Id
    custody_sha256: Digest
    original_stream_id: Id
    release_id: Id


@dataclass(frozen=True, slots=True)
class WindowScope:
    foreground_id: Id
    clock_domain_id: Id
    kind: WindowKind
    window_id: Id


@dataclass(frozen=True, slots=True)
class ExecutableState:
    generation_id: Id
    custody_sha256: Digest
    phase: Literal["QUARANTINED", "ACTIVE", "RETIRING"]
    authority: Literal["CURRENT", "DENIED"]
    authority_sha256: Digest
    grant_set_id: Id


@dataclass(frozen=True, slots=True)
class ResourceState:
    identity: Id
    generation_id: Id
    state_sha256: Digest


ResourceStates = Annotated[tuple[ResourceState, ...], 4]


@dataclass(frozen=True, slots=True)
class Inventory:
    executable: Annotated[tuple[ExecutableState, ...], 2]
    relays: ResourceStates
    listeners: ResourceStates
    bearers: ResourceStates
    grants: ResourceStates


@dataclass(frozen=True, slots=True)
class InventoryRead:
    scope: WindowScope
    lifecycle_observer_id: Id
    receipt_id: Id
    boundary: Boundary
    at: Position
    coverage: Coverage
    inventory: Inventory


@dataclass(frozen=True, slots=True)
class MutationInterval:
    scope: WindowScope
    lifecycle_observer_id: Id
    opened_at: Position
    closed_at: Position
    coverage: Coverage
    creates: Counter
    removals: Counter
    revocations: Counter
    updates: Counter
    substitutions: Counter
    retirements: Counter


@dataclass(frozen=True, slots=True)
class AttemptInterval:
    scope: WindowScope
    destination_observer_id: Id
    opened_at: Position
    closed_at: Position
    coverage: Coverage
    destination_attempts: Counter


@dataclass(frozen=True, slots=True)
class WindowEvidence:
    opening: InventoryRead
    closing: InventoryRead
    mutations: MutationInterval
    attempts: AttemptInterval


@dataclass(frozen=True, slots=True)
class InitialDiscovery:
    discovery_id: Id
    release_id: Id
    lifecycle_producer_id: Id
    opened_at: Position
    retire_commit_at: Position
    quiescent_at: Position
    release_read_at: Position
    effects: WindowEvidence


@dataclass(frozen=True, slots=True)
class CanceledProposal:
    owner_producer_id: Id
    epoch_id: Id
    proposed_row: Row
    opened_at: Position
    proposal_at: Position
    cancel_at: Position
    closed_at: Position
    effects: WindowEvidence


@dataclass(frozen=True, slots=True)
class Submit:
    owner_producer_id: Id
    row: Row
    input_epoch_id: Id
    literal_sha256: Digest
    action: Literal["NEW_CONVERSATION"]
    display_at: Position
    submit_at: Position


@dataclass(frozen=True, slots=True)
class Placement:
    lifecycle_producer_id: Id
    generation_id: Id
    custody_sha256: Digest
    created_at: Position
    singleton_row: Row
    activated_at: Position


@dataclass(frozen=True, slots=True)
class Request:
    observer_id: Id
    generation_id: Id
    session_id: Id
    original_stream_id: Id
    row: Row
    literal_sha256: Digest
    history_parts: Counter
    tool_parts: Counter
    coverage: Coverage
    destination_attempts: Counter
    request_count: Counter
    off_target_attempts: Counter
    first_write_at: Position


@dataclass(frozen=True, slots=True)
class Settlement:
    settlement_producer_id: Id
    generation_id: Id
    session_id: Id
    original_stream_id: Id
    row: Row
    reply_sha256: Digest
    status: Literal["DURABLE_SETTLED"]
    settled_at: Position
    delivered_at: Position


@dataclass(frozen=True, slots=True)
class Visible:
    visible_producer_id: Id
    generation_id: Id
    session_id: Id
    row: Row
    reply_sha256: Digest
    seen_at: Position


@dataclass(frozen=True, slots=True)
class Release:
    lifecycle_producer_id: Id
    generation_id: Id
    custody_sha256: Digest
    release_id: Id
    retire_commit_at: Position
    quiescent_at: Position
    release_read_at: Position
    owned_remaining: Counter


@dataclass(frozen=True, slots=True)
class Turn:
    generation_id: Id
    session_id: Id
    custody_sha256: Digest
    submit: Submit
    placement: Placement
    request: Request
    settlement: Settlement
    visible: Visible
    release: Release


@dataclass(frozen=True, slots=True)
class Expected:
    version: Literal[1]
    invocation: Invocation
    case: Literal["CROSS_ROUTE", "SAME_ROUTE_FRESH"]
    eligible: tuple[Row, Row]
    initial_discovery_id: Id
    initial_discovery_release_id: Id
    cancel_epoch_id: Id
    active_inventory: Inventory
    inventory_receipt_ids: tuple[Id, Id, Id, Id]
    turns: tuple[TurnPin, TurnPin]
    # Owner, lifecycle, lifecycle observer, destination observer, settlement, visible.
    producers: tuple[Id, Id, Id, Id, Id, Id]


@dataclass(frozen=True, slots=True)
class Observed:
    version: Literal[1]
    invocation: Invocation
    initial: InitialDiscovery
    canceled: CanceledProposal
    turns: tuple[Turn, Turn]


class ReceiptRefusal(ValueError):
    """Indicate that the supplied receipts do not establish the modeled lifecycle."""


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise ReceiptRefusal(reason)


_MISSING = object()
_ROUTE_MISMATCH = "scoped route mismatch"
_INVALID_ACTIVE_INVENTORY = "invalid pinned active inventory"
_EMPTY_INVENTORY = Inventory((), (), (), (), ())


def _valid_annotation(value: object, annotation: Any) -> bool:
    """Walk the fixed declarations above before comparing any received fields."""
    origin = get_origin(annotation)
    if origin is Annotated:
        base, *bounds = get_args(annotation)
        return _valid_bounded(value, base, bounds)
    if origin is tuple:
        items = get_args(annotation)
        return (type(value) is tuple and len(value) == len(items)
                and all(_valid_annotation(item, declared) for item, declared in zip(value, items)))
    if origin is Literal:
        return any(type(value) is type(item) and value == item for item in get_args(annotation))
    if origin is UnionType:
        return any(_valid_annotation(value, option) for option in get_args(annotation))
    if annotation is type(None):
        return value is None
    return type(value) is annotation and all(
        _valid_annotation(getattr(value, field.name, _MISSING), field.type)
        for field in fields(annotation)
    )


def _valid_bounded(value: object, base: object, bounds: list) -> bool:
    if base is str:
        pattern, max_length = bounds
        return (type(value) is str and len(value) <= max_length and pattern.fullmatch(value) is not None
                and (pattern is not _HEX_ID or value != _ZERO_ID))
    if base is int:
        minimum, maximum = bounds
        return type(value) is int and minimum <= value <= maximum
    # The only other bounded declarations are homogeneous inventory tuples.
    if type(value) is not tuple:
        return False
    items = cast(tuple[object, ...], value)
    item_type, _ = get_args(base)
    return len(items) <= bounds[0] and all(_valid_annotation(item, item_type) for item in items)


def _distinct(*values: str) -> bool:
    return len(set(values)) == len(values)


def _resources(inventory: Inventory) -> tuple[ResourceStates, ...]:
    return inventory.relays, inventory.listeners, inventory.bearers, inventory.grants


def _inventory_state(inventory: Inventory) -> tuple[frozenset, ...]:
    _require(_distinct(*(item.generation_id for item in inventory.executable)),
             "duplicate executable generation")
    resources = _resources(inventory)
    _require(all(_distinct(*(item.identity for item in group)) for group in resources),
             "duplicate resource identity")
    return (frozenset(inventory.executable), *(frozenset(group) for group in resources))


def _active_state(inventory: Inventory, pin: TurnPin) -> tuple[frozenset, ...]:
    state = _inventory_state(inventory)
    _require(len(inventory.executable) == 1, _INVALID_ACTIVE_INVENTORY)
    (active,) = inventory.executable
    _require((active.generation_id, active.custody_sha256, active.phase, active.authority)
             == (pin.generation_id, pin.custody_sha256, "ACTIVE", "CURRENT"),
             _INVALID_ACTIVE_INVENTORY)
    _require(all(item.generation_id == pin.generation_id
                 for group in _resources(inventory) for item in group),
             _INVALID_ACTIVE_INVENTORY)
    return state


def _check_freshness(expected: Expected) -> None:
    first, second = expected.turns
    groups = (
        (expected.initial_discovery_id, first.generation_id, second.generation_id),
        (expected.initial_discovery_release_id, first.release_id, second.release_id),
        (expected.cancel_epoch_id, first.input_epoch_id, second.input_epoch_id),
        (first.session_id, second.session_id),
        (first.original_stream_id, second.original_stream_id),
        (first.custody_sha256, second.custody_sha256),
    )
    _require(all(_distinct(*group) for group in groups), "reused turn identity")
    _require(_distinct(*expected.producers), "duplicate producer identity")
    _require(_distinct(*expected.inventory_receipt_ids), "duplicate inventory receipt pin")


def _check_routes(expected: Expected, observed: Observed) -> None:
    rows = {row[0]: row for row in expected.eligible}
    _require(set(rows) == set(get_args(Kind)), "invalid eligible inventory")
    gpt, gemini = rows["openai"], rows["google"]
    first, second = expected.turns
    proposed = observed.canceled.proposed_row
    _require(proposed in expected.eligible, _ROUTE_MISMATCH)
    _require(first.row == gpt, _ROUTE_MISMATCH)
    narrowing = expected.invocation.narrowing
    if expected.case == "CROSS_ROUTE":
        _require(narrowing is None, "invalid invocation narrowing")
        _require(second.row == gemini, _ROUTE_MISMATCH)
        return
    _require(second.row == gpt, _ROUTE_MISMATCH)
    if narrowing is not None:
        _require(any(row[:2] == narrowing for row in expected.eligible), "invalid invocation narrowing")
        _require(first.row[:2] == narrowing and proposed[:2] == narrowing, _ROUTE_MISMATCH)


def _check_read(read: InventoryRead, scope: WindowScope, producer: str, receipt: str,
                boundary: Boundary, at: int, inventory_state: tuple[frozenset, ...]) -> None:
    _require((read.scope, read.lifecycle_observer_id, read.receipt_id, read.boundary, read.at)
             == (scope, producer, receipt, boundary, at), "window inventory identity mismatch")
    _require(_inventory_state(read.inventory) == inventory_state, "window inventory state mismatch")


def _check_window(evidence: WindowEvidence, scope: WindowScope, cuts: tuple[int, int],
                  ids: tuple[str, str], producers: tuple[str, str],
                  inventory_state: tuple[frozenset, ...]) -> None:
    lifecycle_observer, destination_observer = producers
    _check_read(evidence.opening, scope, lifecycle_observer, ids[0], "OPEN", cuts[0], inventory_state)
    _check_read(evidence.closing, scope, lifecycle_observer, ids[1], "CLOSE", cuts[1], inventory_state)

    mutations, attempts = evidence.mutations, evidence.attempts
    _require((mutations.scope, mutations.lifecycle_observer_id, mutations.opened_at, mutations.closed_at)
             == (scope, lifecycle_observer, *cuts), "window mutation identity mismatch")
    _require((attempts.scope, attempts.destination_observer_id, attempts.opened_at, attempts.closed_at)
             == (scope, destination_observer, *cuts), "window attempt identity mismatch")
    _require(not any((mutations.creates, mutations.removals, mutations.revocations, mutations.updates,
                      mutations.substitutions, mutations.retirements)), "window lifecycle effect")
    _require(attempts.destination_attempts == 0, "window destination attempt")


def _check_windows(expected: Expected, observed: Observed, inventory_state: tuple[frozenset, ...]) -> None:
    owner, lifecycle, lifecycle_observer, destination_observer, _, _ = expected.producers
    initial, canceled = observed.initial, observed.canceled
    _require((initial.discovery_id, initial.release_id, initial.lifecycle_producer_id)
             == (expected.initial_discovery_id, expected.initial_discovery_release_id, lifecycle),
             "initial discovery identity mismatch")
    _require((canceled.epoch_id, canceled.owner_producer_id) == (expected.cancel_epoch_id, owner),
             "canceled proposal identity mismatch")
    foreground = expected.invocation.foreground_id
    clock = expected.invocation.clock_domain_id
    initial_open, initial_close, cancel_open, cancel_close = expected.inventory_receipt_ids
    observers = (lifecycle_observer, destination_observer)
    _check_window(
        initial.effects, WindowScope(foreground, clock, "INITIAL_DISCOVERY", expected.initial_discovery_id),
        (initial.opened_at, initial.release_read_at), (initial_open, initial_close), observers,
        _inventory_state(_EMPTY_INVENTORY),
    )
    _check_window(
        canceled.effects, WindowScope(foreground, clock, "CANCELED_PROPOSAL", expected.cancel_epoch_id),
        (canceled.opened_at, canceled.closed_at), (cancel_open, cancel_close), observers, inventory_state,
    )


def _check_turn(turn: Turn, pin: TurnPin, producers: tuple[Id, Id, Id, Id, Id, Id]) -> None:
    owner, lifecycle, _, destination, settlement_source, visible_source = producers
    submit, placement, request = turn.submit, turn.placement, turn.request
    settlement, visible, release = turn.settlement, turn.visible, turn.release
    _require((turn.generation_id, turn.session_id, turn.custody_sha256)
             == (pin.generation_id, pin.session_id, pin.custody_sha256), "turn identity mismatch")
    _require(all(row == pin.row for row in (
        submit.row, placement.singleton_row, request.row, settlement.row, visible.row,
    )), _ROUTE_MISMATCH)
    _require((submit.owner_producer_id, submit.input_epoch_id, submit.literal_sha256)
             == (owner, pin.input_epoch_id, pin.literal_sha256), "owner submission mismatch")

    custody = (pin.generation_id, pin.custody_sha256)
    _require((placement.generation_id, placement.custody_sha256)
             == (turn.generation_id, turn.custody_sha256) == custody
             and placement.lifecycle_producer_id == lifecycle, "placement identity mismatch")

    stream = (pin.generation_id, pin.session_id, pin.original_stream_id)
    _require((request.generation_id, request.session_id, request.original_stream_id) == stream
             and request.observer_id == destination and request.literal_sha256 == pin.literal_sha256,
             "request identity mismatch")
    _require((request.history_parts, request.tool_parts, request.off_target_attempts,
              request.destination_attempts, request.request_count) == (0, 0, 0, 1, 1),
             "unexpected request effects")
    _require((settlement.generation_id, settlement.session_id, settlement.original_stream_id) == stream
             and settlement.settlement_producer_id == settlement_source
             and settlement.reply_sha256 == pin.reply_sha256, "settlement identity mismatch")
    _require((visible.generation_id, visible.session_id, visible.reply_sha256)
             == (pin.generation_id, pin.session_id, pin.reply_sha256)
             and visible.visible_producer_id == visible_source, "visible reply identity mismatch")

    _require((release.generation_id, release.custody_sha256)
             == (turn.generation_id, turn.custody_sha256) == custody
             and (release.lifecycle_producer_id, release.release_id) == (lifecycle, pin.release_id)
             and release.owned_remaining == 0, "invalid turn release")


def _in_order(*positions: int) -> bool:
    return all(before < after for before, after in pairwise(positions))


def _check_order(observed: Observed) -> None:
    initial, canceled = observed.initial, observed.canceled
    first, second = observed.turns
    _require(_in_order(initial.opened_at, first.submit.display_at, first.submit.submit_at,
                       initial.retire_commit_at, initial.quiescent_at, initial.release_read_at,
                       first.placement.created_at), "invalid discovery order")
    for turn in observed.turns:
        _require(_in_order(turn.placement.created_at, turn.placement.activated_at,
                           turn.request.first_write_at, turn.settlement.settled_at,
                           turn.settlement.delivered_at, turn.visible.seen_at, turn.release.retire_commit_at,
                           turn.release.quiescent_at, turn.release.release_read_at), "invalid turn order")
    _require(_in_order(first.visible.seen_at, canceled.opened_at, canceled.proposal_at, canceled.cancel_at,
                       canceled.closed_at, second.submit.display_at, second.submit.submit_at,
                       first.release.retire_commit_at), "invalid cancellation order")
    _require(first.release.release_read_at < second.placement.created_at, "invalid generation handoff")


def validate_two_turn(expected: Expected, observed: Observed) -> None:
    """Refuse inconsistent synthetic evidence without reflecting receipt data."""
    _require(_valid_annotation(expected, Expected), "invalid expected receipt schema")
    _require(_valid_annotation(observed, Observed), "invalid observed receipt schema")
    _require(observed.invocation == expected.invocation, "invocation identity mismatch")
    _check_freshness(expected)
    _check_routes(expected, observed)
    active_state = _active_state(expected.active_inventory, expected.turns[0])
    _check_windows(expected, observed, active_state)
    for turn, pin in zip(observed.turns, expected.turns):
        _check_turn(turn, pin, expected.producers)
    _check_order(observed)
