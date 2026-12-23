"""Inspect a held fake-pair scratch snapshot. This module cannot launch it."""

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import os
import re
import stat
from uuid import UUID

from fake_pair_probe import (
    CAPTURE_PORT, CaptureInconclusive, GenerationPins, GuardPin, Route, RunPins,
    StockIdentity, capture_config, discovery_config,
)
from split_preflight import FileIdentity, _at, _identity, _opened, _readable, _read_chunks
from submit_witness import ClockScope

_DISCOVERY, _PREPARED = "discovery", "prepared"
_LOADER = "/lib64/ld-linux-x86-64.so.2"
_LOADER_FILE = "stock/lib/ld-linux-x86-64.so.2"
_CONFIG_FILE = "config.json"
_IMAGE_ARCHIVE = "image.tar"
_SOURCE_ARCHIVE = "source.tar"
_MIB = 1024**2
_FILE_LIMITS = {
    _SOURCE_ARCHIVE: 64 * _MIB, _IMAGE_ARCHIVE: 2048 * _MIB, "stock/opencode": 512 * _MIB,
    _LOADER_FILE: 128 * _MIB, _CONFIG_FILE: 64 * 1024,
}
_DIGEST = re.compile(r"[0-9a-f]{64}")
_TOKEN = re.compile(r"[A-Za-z0-9_.:-]{1,96}")
_LIBRARY = re.compile(r"lib[A-Za-z0-9_.+-]{1,80}\.so(?:\.\d{1,4})*", re.ASCII)
_ROLE_FDS = {
    "operator": ("display_in", "input_out"),
    "owner": ("display_out", "input_in", "pty_master", "lifecycle_out", "worktree_out",
              "lifecycle_pidfd", "worktree_pidfd", "receipts"),
    "stock": ("pty_slave",),
    "lifecycle_guard": ("control", "lock"),
    "worktree_guard": ("control", "lock"),
    "trace": ("trace_out",),
    "packet": ("packet_out",),
}
_PREPARED_FDS = {
    "relay": ("listener", "handoff_relay"),
    "capture": ("handoff_capture", "capture_scratch"),
}
_CHANNELS = (
    (("operator", "display_in"), ("owner", "display_out")),
    (("operator", "input_out"), ("owner", "input_in")),
    (("owner", "pty_master"), ("stock", "pty_slave")),
    (("owner", "lifecycle_out"), ("lifecycle_guard", "control")),
    (("owner", "worktree_out"), ("worktree_guard", "control")),
)
_HANDOFF = (("relay", "handoff_relay"), ("capture", "handoff_capture"))
_ENDPOINT_ACCESS = {
    "display_in": "read", "input_out": "write", "display_out": "write", "input_in": "read",
    "pty_master": "master", "pty_slave": "slave", "lifecycle_out": "write", "worktree_out": "write",
    "lifecycle_pidfd": "pidfd", "worktree_pidfd": "pidfd", "receipts": "write",
    "control": "read", "lock": "lock", "trace_out": "write", "packet_out": "write",
    "listener": "listener", "handoff_relay": "duplex", "handoff_capture": "duplex",
    "capture_scratch": "directory",
}


@dataclass(frozen=True)
class ArtifactPin:
    path: str
    sha256: str
    identity: FileIdentity


@dataclass(frozen=True)
class GlibcClosure:
    abi: str
    loader: str
    libraries: tuple[str, ...]


@dataclass(frozen=True)
class Endpoint:
    name: str
    identity: str
    channel: str
    access: str


@dataclass(frozen=True)
class Process:
    role: str
    identity: str
    pid: int
    start: int
    pid_namespace: str
    mount_namespace: str
    network_namespace: str
    endpoints: tuple[Endpoint, ...]


@dataclass(frozen=True)
class BarrierPin:
    role: str
    process: str
    pid: int
    start: int
    scope: ClockScope
    epoch: int
    gate: str


@dataclass(frozen=True)
class HeldBarrier:
    pin: BarrierPin
    blocked: bool


@dataclass(frozen=True)
class HeldPins:
    case: str
    phase: str
    generations: RunPins
    route: Route | None
    directory: FileIdentity
    artifacts: tuple[ArtifactPin, ...]
    image_id: str
    closure: GlibcClosure
    processes: tuple[Process, ...]
    barriers: tuple[BarrierPin, ...]


@dataclass(frozen=True)
class HeldGuard:
    pin: GuardPin
    held: bool


@dataclass(frozen=True)
class Listener:
    role: str
    endpoint: str
    namespace: str
    address: str
    port: int


@dataclass(frozen=True)
class ObserverReadback:
    identity: str
    trace: str
    packet: str
    ready: bool
    lost: int
    truncated: bool
    foreign_writer_paths: tuple[str, ...]


@dataclass(frozen=True)
class HeldObservation:
    case: str
    phase: str
    generation: GenerationPins
    image_id: str
    closure: GlibcClosure
    processes: tuple[Process, ...]
    guards: tuple[HeldGuard, ...]
    barriers: tuple[HeldBarrier, ...]
    stock_entries: tuple[str, ...]
    listeners: tuple[Listener, ...]
    peer_paths: tuple[str, ...]
    observer: ObserverReadback


@dataclass(frozen=True)
class HeldSnapshot:
    case: str
    phase: str
    epoch: int
    source_sha256: str
    image_sha256: str
    image_id: str
    config_sha256: str
    custody_sha256: str


def _require(condition, message):
    if not condition:
        raise CaptureInconclusive(message)


def _token(value):
    return type(value) is str and _TOKEN.fullmatch(value) is not None


def _digest(value):
    return type(value) is str and _DIGEST.fullmatch(value) is not None


def _positive(value):
    return type(value) is int and 0 < value < 2**63


def _validate_generation(generation, prepared):
    _require(type(generation) is GenerationPins and type(generation.stock) is StockIdentity,
             "Invalid generation")
    stock = generation.stock
    scope = stock.scope
    _require(all(_positive(value) for value in (stock.pid, stock.start, stock.epoch))
             and _token(stock.terminal) and _token(stock.namespace) and type(scope) is ClockScope,
             "Invalid stock identity")
    _require(type(scope.generation) is UUID and scope.generation.int != 0
             and type(scope.boot_id) is UUID and scope.boot_id.int != 0 and _token(scope.time_namespace),
             "Invalid clock identity")
    resources = generation.resource_ids
    _require(type(resources) is tuple and len(resources) == (3 if prepared else 2)
             and all(_digest(item) for item in resources) and len(set(resources)) == len(resources)
             and _digest(generation.custody_sha256) and _token(generation.observer)
             and _digest(generation.worker_incarnation), "Invalid custody pins")
    _require((_digest(generation.relay_incarnation) and generation.relay_incarnation != generation.worker_incarnation)
             if prepared else generation.relay_incarnation is None, "Invalid relay pin")
    guards = generation.guards
    _require(type(guards) is tuple and len(guards) == 2 and all(type(item) is GuardPin for item in guards)
             and all(_token(item.role) and _token(item.inode) and _token(item.holder) for item in guards)
             and {item.role for item in guards} == {"lifecycle", "worktree"},
             "Invalid guard pins")
    _require(len({item.inode for item in guards}) == len({item.holder for item in guards}) == 2,
             "Shared guard identity")


def _select_generation(expected, observed):
    _require(type(expected.generations) is RunPins and type(expected.phase) is str
             and expected.phase in (_DISCOVERY, _PREPARED)
             and type(expected.case) is str and expected.case in {
                 "ordinary", "collision", "unavailable-default", "stale-selection",
             }, "Invalid held case")
    _require(type(observed.case) is str and type(observed.phase) is str
             and (observed.case, observed.phase) == (expected.case, expected.phase), "Stale held case")
    discovery, prepared = expected.generations.discovery, expected.generations.prepared
    _validate_generation(discovery, False)
    _validate_generation(prepared, True)
    old, new = discovery.stock, prepared.stock
    _require(old.epoch < new.epoch and (old.pid, old.start) != (new.pid, new.start)
             and old.scope.generation != new.scope.generation
             and (old.scope.boot_id, old.scope.time_namespace) == (new.scope.boot_id, new.scope.time_namespace)
             and discovery.custody_sha256 != prepared.custody_sha256
             and not set(discovery.resource_ids).intersection(prepared.resource_ids)
             and discovery.worker_incarnation not in (prepared.worker_incarnation, prepared.relay_incarnation),
             "Prepared generation is not fresh")
    current = prepared if expected.phase == _PREPARED else discovery
    _validate_generation(observed.generation, expected.phase == _PREPARED)
    _require(observed.generation == current, "Held generation differs from pins")
    return current


def _processes(records, layout):
    _require(type(records) is tuple and len(records) == len(layout), "Incomplete held roles")
    roles, endpoints = {}, {}
    for item in records:
        _require(type(item) is Process and type(item.role) is str and item.role in layout
                 and item.role not in roles and _positive(item.pid) and _positive(item.start)
                 and all(_token(value) for value in
                         (item.identity, item.pid_namespace, item.mount_namespace, item.network_namespace)),
                 "Invalid held role")
        names = layout[item.role]
        _require(type(item.endpoints) is tuple and len(item.endpoints) == len(names), "Incomplete held endpoints")
        for endpoint in item.endpoints:
            _require(type(endpoint) is Endpoint and type(endpoint.name) is str and endpoint.name in names
                     and _token(endpoint.identity) and _token(endpoint.channel)
                     and type(endpoint.access) is str and endpoint.access == _ENDPOINT_ACCESS[endpoint.name],
                     "Invalid held endpoint")
            address = (item.role, endpoint.name)
            _require(address not in endpoints, "Duplicate held endpoint")
            endpoints[address] = endpoint
        roles[item.role] = item
    _require(len({item.identity for item in roles.values()}) == len(roles)
             and len({item.pid for item in roles.values()}) == len(roles)
             and len({item.identity for item in endpoints.values()}) == len(endpoints),
             "Shared held identity")
    return roles, endpoints


def _validate_channels(endpoints, prepared):
    pairs = (*_CHANNELS, _HANDOFF) if prepared else _CHANNELS
    by_channel = {}
    for name, endpoint in endpoints.items():
        by_channel.setdefault(endpoint.channel, set()).add(name)
    for first, second in pairs:
        _require(by_channel[endpoints[first].channel] == {first, second}, "Wrong held endpoint pairing")
    expected_pairs = {frozenset(pair) for pair in pairs}
    _require(all(len(group) == 1 or frozenset(group) in expected_pairs for group in by_channel.values()),
             "Unexpected shared endpoint channel")


def _validate_roles(expected, observed, generation):
    prepared = expected.phase == _PREPARED
    layout = {**_ROLE_FDS, **_PREPARED_FDS} if prepared else _ROLE_FDS
    pinned_roles, pinned_fds = _processes(expected.processes, layout)
    roles, endpoints = _processes(observed.processes, layout)
    _require(roles == pinned_roles and endpoints == pinned_fds, "Held role or endpoint differs from pins")
    _validate_channels(endpoints, prepared)
    stock = roles["stock"]
    wanted = generation.stock
    _require((stock.pid, stock.start, stock.network_namespace) == (wanted.pid, wanted.start, wanted.namespace)
             and stock.identity == generation.worker_incarnation
             and endpoints[("stock", "pty_slave")].channel == wanted.terminal,
             "Stock role differs from generation")
    _require(all(person.network_namespace != stock.network_namespace for role, person in roles.items()
                 if role not in ("stock", "relay")), "Unexpected access to stock network namespace")
    sensitive = ("stock", "relay", "capture") if prepared else ("stock",)
    # Controller-only actors may share an explicitly pinned namespace.
    for field in ("mount_namespace", "pid_namespace"):
        holders = Counter(getattr(person, field) for person in roles.values())
        _require(all(holders[getattr(roles[role], field)] == 1 for role in sensitive),
                 "Unexpected shared sensitive namespace")
    if prepared:
        relay = roles["relay"]
        _require(relay.identity == generation.relay_incarnation and relay.network_namespace == stock.network_namespace,
                 "Relay placement differs from stock isolation")
    return roles, endpoints


def _barrier_pins(pins, roles, stock):
    required = {"stock", "relay"} if "relay" in roles else {"stock"}
    _require(type(pins) is tuple and len(pins) == len(required), "Incomplete execution barrier pins")
    by_role = {}
    for pin in pins:
        _require(type(pin) is BarrierPin and type(pin.role) is str and pin.role in required
                 and pin.role not in by_role and _token(pin.gate) and _token(pin.process)
                 and all(_positive(value) for value in (pin.pid, pin.start, pin.epoch))
                 and type(pin.scope) is ClockScope and type(pin.scope.generation) is UUID
                 and type(pin.scope.boot_id) is UUID and _token(pin.scope.time_namespace),
                 "Invalid execution barrier pin")
        person = roles[pin.role]
        _require((pin.process, pin.pid, pin.start) == (person.identity, person.pid, person.start)
                 and (pin.scope, pin.epoch) == (stock.scope, stock.epoch),
                 "Execution barrier differs from held role or epoch")
        by_role[pin.role] = pin
    _require(len({pin.gate for pin in by_role.values()}) == len(by_role), "Shared execution barrier")
    return by_role


def _validate_barriers(expected, observed, roles, stock):
    pinned = _barrier_pins(expected, roles, stock)
    _require(type(observed) is tuple and len(observed) == len(pinned)
             and all(type(item) is HeldBarrier and item.blocked is True for item in observed),
             "Incomplete held execution barrier observation")
    actual = _barrier_pins(tuple(item.pin for item in observed), roles, stock)
    _require(actual == pinned, "Held execution barrier differs from pins")


def _validate_controls(observed, generation, roles, endpoints):
    guards = observed.guards
    _require(type(guards) is tuple and len(guards) == 2
             and all(type(item) is HeldGuard and type(item.pin) is GuardPin and item.held is True
                     for item in guards)
             and tuple(item.pin for item in guards) == generation.guards, "Held guards differ from pins")
    for pin in generation.guards:
        role = "lifecycle_guard" if pin.role == "lifecycle" else "worktree_guard"
        _require(roles[role].identity == pin.holder and endpoints[(role, "lock")].channel == pin.inode
                 and endpoints[("owner", f"{pin.role}_pidfd")].channel == pin.holder,
                 "Guard holder, pidfd or lock differs from pins")
    observer = observed.observer
    _require(type(observer) is ObserverReadback
             and all(_token(value) for value in (observer.identity, observer.trace, observer.packet))
             and observer.identity == generation.observer
             and observer.trace == endpoints[("trace", "trace_out")].identity
             and observer.packet == endpoints[("packet", "packet_out")].identity
             and observer.ready is True and type(observer.lost) is int and observer.lost == 0
             and observer.truncated is False and type(observer.foreign_writer_paths) is tuple
             and not observer.foreign_writer_paths, "Observer readiness or ownership differs from pins")
    _require(type(observed.stock_entries) is tuple and not observed.stock_entries, "Stock state is not empty")
    _require(type(observed.peer_paths) is tuple and not observed.peer_paths, "Peer path present")
    listeners = observed.listeners
    _require(type(listeners) is tuple, "Invalid held listeners")
    if observed.phase == _DISCOVERY:
        _require(not listeners, "Discovery has a listener")
    else:
        wanted = Listener("relay", endpoints[("relay", "listener")].identity,
                          generation.stock.namespace, "127.0.0.1", CAPTURE_PORT)
        _require(len(listeners) == 1 and type(listeners[0]) is Listener
                 and type(listeners[0].port) is int
                 and all(_token(value) for value in (listeners[0].role, listeners[0].endpoint,
                                                      listeners[0].namespace, listeners[0].address))
                 and listeners[0] == wanted, "Wrong capture listener")


def _validate_closure(closure):
    _require(type(closure) is GlibcClosure and type(closure.abi) is str and type(closure.loader) is str
             and closure.abi == "glibc-x86_64" and closure.loader == _LOADER,
             "Wrong stock loader or ABI")
    names = closure.libraries
    _require(type(names) is tuple and 1 <= len(names) <= 16
             and all(type(name) is str and len(name) <= 96 and _LIBRARY.fullmatch(name) for name in names)
             and tuple(sorted(set(names))) == names and "libc.so.6" in names, "Invalid glibc closure")
    return {f"stock/lib/{name}": 128 * _MIB for name in names}


def _config_digest(expected):
    if expected.phase == _DISCOVERY:
        _require(expected.route is None, "Discovery has a capture route")
        raw, _ = discovery_config(expected.case)
    else:
        _require(expected.case == "ordinary" and type(expected.route) is Route, "Missing eligible capture route")
        try:
            raw = capture_config(expected.route)
        except ValueError:
            raise CaptureInconclusive("Invalid capture route") from None
    return sha256(raw).hexdigest()


def _identity_shape(identity):
    return (type(identity) is FileIdentity and all(type(value) is int and 0 <= value < 2**64
            for value in (identity.device, identity.inode, identity.mode, identity.links,
                          identity.size, identity.mtime_ns, identity.ctime_ns)))


def _exact_entries(fd, expected):
    entries = set()
    with os.scandir(fd) as listing:
        for entry in listing:
            _require(entry.name in expected and entry.name not in entries, "Unexpected staged inventory")
            entries.add(entry.name)
    _require(entries == expected, "Incomplete staged inventory")


def _check_inventory(stage_fd, library_files):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    if not os.fstatvfs(stage_fd).f_flag & os.ST_RDONLY:
        flags |= os.O_NOATIME
    with (
        _opened(".", flags, dir_fd=stage_fd) as root,
        _opened("stock", flags, dir_fd=root) as stock_fd,
        _opened("lib", flags, dir_fd=stock_fd) as lib_fd,
        _opened("state", flags, dir_fd=root) as state_fd,
    ):
        _require(_identity(root) == _identity(stage_fd), "Held stage changed during inventory")
        _exact_entries(root, {_SOURCE_ARCHIVE, _IMAGE_ARCHIVE, _CONFIG_FILE, "stock", "state"})
        _exact_entries(stock_fd, {"opencode", "lib"})
        _exact_entries(lib_fd, {path.rsplit("/", 1)[1] for path in library_files} | {_LOADER.rsplit("/", 1)[1]})
        _exact_entries(state_fd, set())


def _check_artifacts(stage_fd, expected, observed):
    library_files = _validate_closure(expected.closure)
    limits = _FILE_LIMITS | library_files
    _validate_closure(observed.closure)
    _require(observed.closure == expected.closure and type(expected.image_id) is str
             and expected.image_id.startswith("sha256:") and _digest(expected.image_id[7:])
             and type(observed.image_id) is str and observed.image_id == expected.image_id,
             "Image or closure differs from pins")
    _check_inventory(stage_fd, library_files)
    artifacts = expected.artifacts
    _require(type(artifacts) is tuple and len(artifacts) == len(limits), "Incomplete held artifacts")
    digests, inodes = {}, set()
    for pin in artifacts:
        _require(type(pin) is ArtifactPin and type(pin.path) is str and pin.path in limits
                 and pin.path not in digests and _digest(pin.sha256) and _identity_shape(pin.identity),
                 "Invalid artifact pin")
        with _readable(stage_fd, pin.path) as (fd, identity):
            _require(identity == pin.identity and identity.links == 1 and 0 < identity.size <= limits[pin.path],
                     "Staged artifact identity or size differs from pins")
            checksum = sha256()
            length = 0
            for block in _read_chunks(fd, identity.size):
                length += len(block)
                checksum.update(block)
            _require(length == identity.size and checksum.hexdigest() == pin.sha256,
                     "Staged artifact digest differs from pins")
        inode = (identity.device, identity.inode)
        _require(inode not in inodes, "Shared staged inode")
        inodes.add(inode)
        digests[pin.path] = pin.sha256
    _require(digests[_CONFIG_FILE] == _config_digest(expected), "Wrong phase configuration")
    _check_inventory(stage_fd, library_files)
    for pin in artifacts:
        with _at(stage_fd, pin.path) as current:
            _require(_identity(current) == pin.identity, "Staged artifact path changed")
    return digests


def inspect_held(stage_fd, expected, observed):
    """Compare held scratch records and return redacted fixture evidence only."""
    _require(type(stage_fd) is int and 0 <= stage_fd < 2**31
             and type(expected) is HeldPins and type(observed) is HeldObservation
             and _identity_shape(expected.directory), "Invalid held inspection inputs")
    generation = _select_generation(expected, observed)
    roles, endpoints = _validate_roles(expected, observed, generation)
    _validate_barriers(expected.barriers, observed.barriers, roles, generation.stock)
    _validate_controls(observed, generation, roles, endpoints)
    try:
        directory = _identity(stage_fd)
        _require(stat.S_ISDIR(directory.mode) and directory == expected.directory, "Wrong held stage")
        digests = _check_artifacts(stage_fd, expected, observed)
        _require(_identity(stage_fd) == directory, "Held stage directory changed")
    except OSError:
        raise CaptureInconclusive("Held artifact unavailable") from None
    except ValueError as error:
        # The split helper's failures may include fixture paths. Keep the
        # cross-fixture refusal limited to this inspector's fixed messages.
        if type(error) is CaptureInconclusive:
            raise
        raise CaptureInconclusive("Held artifact changed") from None
    return HeldSnapshot(expected.case, expected.phase, generation.stock.epoch,
                        digests[_SOURCE_ARCHIVE], digests[_IMAGE_ARCHIVE], expected.image_id,
                        digests[_CONFIG_FILE], generation.custody_sha256)
