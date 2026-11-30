"""Check synthetic held-musl records against independently supplied pins."""

from dataclasses import dataclass, fields
from datetime import date
from functools import cache
from hashlib import sha256
from ipaddress import IPv4Address, ip_network
import json
import re
from types import NoneType, UnionType
from typing import Annotated, Literal, Union, get_args, get_origin, get_type_hints

_SCHEMA = "oc-held-musl-records-v1"
_NS_PER_DAY = 86_400_000_000_000
_ZERO_TOKEN = "0" * 32
_CAPABILITY_ERROR = "CENSUS"
_SCOPE_ERROR = "SCOPE"
_ORDER_ERROR = "ORDER"
_ACCOUNTING_ERROR = "ACCOUNTING"
_FILE_ERROR = "FILES"
_LOSS_ERROR = "MONITOR_LOSS"
_STATE = "/run/oc-stock"
_CONFIG_PATH = "/run/oc-stock-config/opencode.json"
_WORKSPACE = "/sandbox/construct"
_STATE_DIRS = frozenset(f"{_STATE}/{name}" for name in ("home", "config", "data", "state", "cache", "run"))
_EMPTY = _STATE_DIRS | {_WORKSPACE, f"{_STATE}/config-defaults", f"{_STATE}/data-defaults"}
# Pinned to the merged musl intake, cross-checked by the offline suite.
# Static values keep validation independent of the intake's filesystem setup.
_IMAGE = "8e0f3f88e92c1065568673beb7675aa47170579e5b56b3b52ff4b50cda057e91"
_MANIFEST = "f827b7012fe476e8d2ff2dde137f5fdff8b6df2c91828e2a76adf8dc56de9074"
_ABSENT = frozenset((
    "/etc/ld-musl-x86_64.path", "/etc/opencode", "/lib/libgcc_s.so.1", "/lib/libstdc++.so.6",
    "/usr/lib/libc.musl-x86_64.so.1", "/usr/local/lib/libc.musl-x86_64.so.1",
    "/usr/local/lib/libgcc_s.so.1", "/usr/local/lib/libstdc++.so.6",
))
_LOADER = "/lib/ld-musl-x86_64.so.1"
_ALIASES = {
    "/lib/libc.musl-x86_64.so.1": "ld-musl-x86_64.so.1",
    "/usr/lib/libstdc++.so.6": "libstdc++.so.6.0.34",
}
_LIBRARIES = {
    "/stock/lib/libstdc++.so.6": "67a940194aec6c44c3eb47a98e44c53d248e4dac5f4eb57c0971c0d6286eafe5",
    "/stock/lib/libgcc_s.so.1": "5ea51dd885b6fc691eccc569d0bda739204204f6161e97075b26dc9c050d1ca1",
}
_NATIVE = {
    "/stock/opencode": "9e0cb0e096666f955c3f72d1b517fd2cb5cca65c2876e1012492d955fc974a7b",
    _LOADER: "095b047c631447e4fa50401fa7ffce01f678587040d65ba18c574981dc630de5",
    **_LIBRARIES,
}
_ROLE_NAMES = frozenset(("controller", "holder", "observer", "pty_writer", "packet", "destination"))
_TARGETS = {"A": ("127.0.0.1", 46001), "B": ("192.0.2.1", 46002), "C": ("127.0.0.1", 46003)}
_PTY_KINDS = frozenset(("pty_master", "pty_slave"))
_MISSING = object()


class RecordError(ValueError):
    """The finite refusal reason for a malformed or inconsistent bundle."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise RecordError(reason)


@dataclass(frozen=True, slots=True)
class _Range:
    lo: int
    hi: int


@dataclass(frozen=True, slots=True)
class _Array:
    maximum: int


def _printable(value: str) -> bool:
    return value.isascii() and value.isprintable()


def _path(value: str) -> bool:
    if not (1 <= len(value) <= 256 and _printable(value) and value.startswith("/")):
        return False
    parts = value[1:].split("/")
    return value == "/" or (len(parts) <= 24 and all(part not in ("", ".", "..") for part in parts))


def _target(value: str) -> bool:
    return not value.startswith("/") and _path(f"/{value}")


def _matches(pattern: str):
    return re.compile(pattern, re.ASCII).fullmatch


_Digest = Annotated[str, _matches(r"[0-9a-f]{64}")]
_Token = Annotated[str, lambda value: value != _ZERO_TOKEN and _TOKEN_PATTERN(value) is not None]
_TOKEN_PATTERN = _matches(r"[0-9a-f]{32}")
_Day = Annotated[str, _matches(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")]
_Path = Annotated[str, _path]
_Target = Annotated[str, _target]
_Label = Annotated[str, _matches(r"[!-~]{1,128}")]
_InterfaceName = Annotated[str, _matches(r"[a-zA-Z0-9_.-]{1,15}")]
_Ip = Annotated[str, _matches(r"[0-9a-f:.]{1,39}")]
_U32 = Annotated[int, _Range(0, 2**32 - 1)]
_PID = Annotated[int, _Range(1, 2**32 - 1)]
_U64 = Annotated[int, _Range(0, 2**64 - 1)]
_Positive = Annotated[int, _Range(1, 2**64 - 1)]
_FdNumber = Annotated[int, _Range(0, 1023)]
_Mode = Annotated[int, _Range(0, 0o7777)]
_Port = Annotated[int, _Range(1, 65535)]
_Sequence = Annotated[int, _Range(1, 16)]
_Length = Annotated[int, _Range(0, 128)]
_ExitCode = Annotated[int, _Range(0, 255)]


@dataclass(frozen=True, slots=True)
class Interval:
    lo_ns: _U64
    hi_ns: _U64

    def before(self, later: "Interval") -> bool:
        return self.hi_ns < later.lo_ns


@dataclass(frozen=True, slots=True)
class Backing:
    dev: _U64
    ino: _Positive


@dataclass(frozen=True, slots=True)
class Interface:
    name: _InterfaceName
    ifindex: _PID
    up: bool
    loopback: bool


@dataclass(frozen=True, slots=True)
class Namespaces:
    pid: Backing
    user: Backing
    mount: Backing
    net: Backing
    ipc: Backing
    time: Backing


@dataclass(frozen=True, slots=True)
class Capabilities:
    effective: _U64
    permitted: _U64
    inheritable: _U64
    ambient: _U64
    bounding: _U64


@dataclass(frozen=True, slots=True)
class ActorRef:
    pid: _PID
    start_ticks: _Positive
    pidfd_ref: _Token


@dataclass(frozen=True, slots=True)
class Actor:
    pid: _PID
    start_ticks: _Positive
    pidfd_ref: _Token
    exe_sha256: _Digest
    uid: _U32
    gid: _U32
    cgroup_id: _Positive
    ns: Namespaces
    label: _Label
    caps: Capabilities
    no_new_privs: bool

    @property
    def ref(self) -> ActorRef:
        return ActorRef(self.pid, self.start_ticks, self.pidfd_ref)


@dataclass(frozen=True, slots=True)
class Fd:
    number: _FdNumber
    kind: Literal["null", "pty_master", "pty_slave", "hold", "pipe", "evidence", "net", "pidfd", "namespace"]
    access: Literal["read", "write", "read_write"]
    backing: Backing
    cloexec: bool
    tty_pair: _Token | None


@dataclass(frozen=True, slots=True)
class Tty:
    mode: Literal["none", "slave"]
    terminal: _Token | None
    pgrp: _U32
    tpgid: _U32


@dataclass(frozen=True, slots=True)
class Role:
    name: Literal["controller", "holder", "observer", "pty_writer", "packet", "destination"]
    actor: Actor
    fds: Annotated[tuple[Fd, ...], _Array(32)]
    tty: Tty


@dataclass(frozen=True, slots=True)
class Mount:
    path: _Path
    id: _Positive
    parent_id: _Positive
    backing: Backing
    ro: bool
    nosuid: bool
    nodev: bool
    noexec: bool


@dataclass(frozen=True, slots=True)
class File:
    path: _Path
    kind: Literal["regular", "dir", "symlink"]
    backing: Backing
    mount_id: _Positive
    uid: _U32
    gid: _U32
    mode: _Mode
    links: _U64
    bytes: _U64 | None
    sha256: _Digest | None
    target: _Target | None


@dataclass(frozen=True, slots=True)
class Census:
    container_id: _Digest
    image_id: _Digest
    manifest: _Digest
    diff_ids: Annotated[tuple[_Digest, ...], _Array(14)]
    roles: Annotated[tuple[Role, ...], _Array(6)]
    mounts: Annotated[tuple[Mount, ...], _Array(48)]
    files: Annotated[tuple[File, ...], _Array(64)]
    absent: Annotated[tuple[_Path, ...], _Array(32)]
    empty: Annotated[tuple[_Path, ...], _Array(16)]
    interfaces: Annotated[tuple[Interface, ...], _Array(8)]
    selinux_enforcing: bool
    publish_count: _U64


@dataclass(frozen=True, slots=True)
class Collector:
    packet_actor: Actor
    destination_actor: Actor
    packet_attachment: _Token
    destination_attachment: _Token
    clock_ns: Backing
    armed: Interval
    final: Interval
    continuous: bool
    packet_lost: _U64
    destination_lost: _U64
    truncated: bool
    packet_count: _U64
    destination_count: _U64


@dataclass(frozen=True, slots=True, order=True)
class Route:
    family: Literal[4, 6]
    prefix: _Ip
    length: _Length
    kind: Literal["local", "unicast", "unreachable"]
    table: _U32
    metric: _U32
    ifindex: _U32


@dataclass(frozen=True, slots=True)
class RouteState:
    at: Interval
    routes: Annotated[tuple[Route, ...], _Array(32)]


@dataclass(frozen=True, slots=True)
class Exit:
    at: Interval
    code: _ExitCode
    descendant_count: _U64
    live_tasks: _U64
    holder_only: bool


@dataclass(frozen=True, slots=True)
class Attempt:
    action: Literal["A", "B", "C"]
    actor: Actor
    fds: Annotated[tuple[Fd, ...], _Array(3)]
    tty: Tty
    launched: Interval
    destination_refs: Annotated[tuple[_Sequence, ...], _Array(16)]
    packet_refs: Annotated[tuple[_Sequence, ...], _Array(16)]
    exit: Exit


@dataclass(frozen=True, slots=True)
class SocketTuple:
    src_ip: _Ip | None
    src_port: _Port | None
    dst_ip: _Ip
    dst_port: _Port
    transport: Literal["tcp"]

    def reverse(self) -> "SocketTuple":
        if self.src_ip is None or self.src_port is None:
            raise RecordError(_ACCOUNTING_ERROR)
        return SocketTuple(self.dst_ip, self.dst_port, self.src_ip, self.src_port, self.transport)


@dataclass(frozen=True, slots=True)
class DestinationEvent:
    seq: _Sequence
    attachment: _Token
    at: Interval
    actor: ActorRef
    cgroup_id: _Positive
    net: Backing
    kind: Literal["connect_enter", "post_bind", "connect_exit"]
    tuple: SocketTuple
    cookie: _Positive | None
    errno: Literal["ECONNREFUSED", "EHOSTUNREACH"] | None


@dataclass(frozen=True, slots=True)
class PacketEvent:
    seq: _Sequence
    attachment: _Token
    at: Interval
    net: Backing
    ifindex: _PID
    kind: Literal["syn", "rst_ack"]
    tuple: SocketTuple


@dataclass(frozen=True, slots=True)
class Final:
    at: Interval
    holder_reaped: bool
    probe_tasks: _U64
    monitors_reaped: bool
    fd_owners: _U64
    cgroups: _U64
    mounts: _U64
    scratch: _U64
    stopped: bool


@dataclass(frozen=True, slots=True)
class Epoch:
    generation: _Token
    census: Census
    collector: Collector
    route_states: Annotated[tuple[RouteState, ...], _Array(3)]
    attempts: Annotated[tuple[Attempt, ...], _Array(3)]
    packet_records: Annotated[tuple[PacketEvent, ...], _Array(16)]
    destination_records: Annotated[tuple[DestinationEvent, ...], _Array(16)]
    final: Final


@dataclass(frozen=True, slots=True)
class _Bundle:
    schema: Literal["oc-held-musl-records-v1"]
    case: _Token
    boot: _Token
    utc_day: _Day
    bracket: Epoch
    loss: Epoch


@dataclass(frozen=True, slots=True)
class EpochPins:
    generation: _Token
    census: Census
    routes: Annotated[tuple[Annotated[tuple[Route, ...], _Array(32)], ...], _Array(3)]
    config_sha256: _Digest
    probe_sha256: _Digest
    probe_fds: Annotated[tuple[Fd, ...], _Array(3)]
    packet_attachment: _Token
    destination_attachment: _Token
    # Helper executables are pinned by every role's full actor in census.


@dataclass(frozen=True, slots=True)
class ControlPins:
    case: _Token
    boot: _Token
    utc_day: _Day
    bracket: EpochPins
    loss: EpochPins


@dataclass(frozen=True, slots=True)
class ControlSummary:
    case: str
    bracket_generation: str
    loss_generation: str
    bundle_sha256: str
    loss_refusal: Literal["MONITOR_LOSS"]


def _check_depth(raw: bytes) -> None:
    depth = 0
    quote = False
    escape = False
    for byte in raw:
        if quote:
            if escape:
                escape = False
            elif byte == 92:
                escape = True
            elif byte == 34:
                quote = False
        elif byte == 34:
            quote = True
        elif byte in (91, 123):
            depth += 1
            _require(depth <= 12, "DEPTH")
        elif byte in (93, 125):
            depth -= 1
            _require(depth >= 0, "FORMAT")


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    entries = dict(pairs)
    _require(len(entries) == len(pairs), "KEYS")
    return entries


def _json_integer(value: str) -> int:
    _require(len(value) <= 21, "FORMAT")
    return int(value)


def _reject_number(_value: str):
    raise RecordError("FORMAT")


@cache
def _field_types(record: type) -> dict[str, object]:
    return get_type_hints(record, include_extras=True)


def _scalar_matches(raw, expected: tuple) -> bool:
    return any(type(raw) is type(value) and raw == value for value in expected)


def _typed(raw, annotation, *, pins: bool = False):
    """Read only the closed schema declared by the record types above."""
    origin = get_origin(annotation)
    options = get_args(annotation)
    reason = "PINS" if pins else "FORMAT"
    if origin is Annotated:
        base, constraint = options
        return _constrained(raw, base, constraint, pins=pins)
    if origin in (Union, UnionType):
        _require(len(options) == 2 and NoneType in options, reason)
        nonnull = options[1] if options[0] is NoneType else options[0]
        return None if raw is None else _typed(raw, nonnull, pins=pins)
    if origin is Literal:
        _require(_scalar_matches(raw, options), reason)
        return raw
    if annotation in (int, str, bool):
        _require(type(raw) is annotation, reason)
        return raw
    return _record(raw, annotation, pins=pins)


def _constrained(raw, base, constraint, *, pins: bool):
    reason = "PINS" if pins else "FORMAT"
    if isinstance(constraint, _Array):
        _require(type(raw) is (tuple if pins else list) and len(raw) <= constraint.maximum, reason)
        return tuple(_typed(item, get_args(base)[0], pins=pins) for item in raw)
    value = _typed(raw, base, pins=pins)
    if isinstance(constraint, _Range):
        _require(constraint.lo <= value <= constraint.hi, reason)
    else:
        _require(bool(constraint(value)), reason)
    return value


def _record(raw, record, *, pins: bool):
    schema = _field_types(record)
    if pins:
        _require(type(raw) is record, "PINS")
        values = {name: getattr(raw, name, _MISSING) for name in schema}
        _require(all(value is not _MISSING for value in values.values()), "PINS")
    else:
        _require(type(raw) is dict and raw.keys() == schema.keys(), "KEYS")
        values = raw
    return record(**{name: _typed(values[name], annotation, pins=pins) for name, annotation in schema.items()})


def _decode(raw: bytes) -> _Bundle:
    _require(type(raw) is bytes and len(raw) <= 128 * 1024, "SIZE")
    _check_depth(raw)
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_keys,
            parse_int=_json_integer,
            parse_float=_reject_number,
            parse_constant=_reject_number,
        )
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise RecordError("FORMAT") from None
    return _typed(value, _Bundle)


def _day_bounds(day: str) -> tuple[int, int]:
    try:
        start = (date.fromisoformat(day) - date(1970, 1, 1)).days * _NS_PER_DAY
    except ValueError:
        raise RecordError("DAY") from None
    return start, start + _NS_PER_DAY


@dataclass(frozen=True, slots=True)
class _Clock:
    start: int
    end: int

    def interval(self, at: Interval) -> None:
        _require(self.start <= at.lo_ns <= at.hi_ns < self.end, _ORDER_ERROR)
        _require(at.hi_ns - at.lo_ns <= 1_000_000, _ORDER_ERROR)


def _inventory(items, key, reason):
    indexed = {key(item): item for item in items}
    _require(len(indexed) == len(items), reason)
    return indexed


def _unique(items, reason: str) -> None:
    values = tuple(items)
    _require(len(set(values)) == len(values), reason)


def _below(path: str, parent: str) -> bool:
    return path.startswith(parent.rstrip("/") + "/") and path != parent


def _under(path: str, parent: str) -> bool:
    return path == parent or _below(path, parent)


def _mount_for(path: str, mounts: dict[str, Mount]) -> Mount:
    return max((mount for mount in mounts.values() if _under(path, mount.path)), key=lambda m: len(m.path))


def _check_file_shape(item: File) -> None:
    regular = item.kind == "regular"
    symlink = item.kind == "symlink"
    _require((item.bytes is not None) == regular and (item.sha256 is not None) == regular, _FILE_ERROR)
    _require((item.target is not None) == symlink, _FILE_ERROR)


def _check_manifest(census: Census, pins: Census) -> None:
    _require(census.container_id == pins.container_id, _CAPABILITY_ERROR)
    _require(census.image_id == pins.image_id == _IMAGE, _CAPABILITY_ERROR)
    _require(census.manifest == pins.manifest == _MANIFEST, _CAPABILITY_ERROR)
    _require(census.diff_ids == pins.diff_ids and len(census.diff_ids) == 14, _CAPABILITY_ERROR)
    _require(census.selinux_enforcing and pins.selinux_enforcing, _CAPABILITY_ERROR)
    _require(census.publish_count == pins.publish_count == 0, _CAPABILITY_ERROR)


def _check_mounts(census: Census, pins: Census) -> dict[str, Mount]:
    mounts = _inventory(census.mounts, lambda mount: mount.path, _FILE_ERROR)
    _require(mounts == _inventory(pins.mounts, lambda mount: mount.path, "PINS"), _FILE_ERROR)
    _unique((mount.id for mount in mounts.values()), _FILE_ERROR)
    _require("/" in mounts and mounts["/"].ro, _FILE_ERROR)
    for item in mounts.values():
        if item.path == "/":
            continue
        parent = _mount_for(item.path.rsplit("/", 1)[0] or "/", mounts)
        _require(item.id != item.parent_id and item.parent_id == parent.id, _FILE_ERROR)
    return mounts


def _check_empty_roots(files: dict[str, File], mounts: dict[str, Mount], holder: Actor, owner: Actor) -> None:
    paths = {*files, *mounts}
    for path in _ABSENT:
        _require(not any(_under(item, path) for item in paths), _FILE_ERROR)
    for path in _EMPTY:
        _require(not any(_below(item, path) for item in paths), _FILE_ERROR)
        item = files.get(path)
        _require(item is not None and item.kind == "dir", _FILE_ERROR)
        mount = _mount_for(path, mounts)
        _require(mount.nosuid and mount.nodev and mount.noexec, _FILE_ERROR)
        if path in _STATE_DIRS:
            _require(not mount.ro and item.uid == holder.uid and item.mode & 0o200 != 0, _FILE_ERROR)
        elif path != _WORKSPACE:
            _require(item.uid == owner.uid and item.mode & 0o022 == 0, _FILE_ERROR)


def _check_projection(files: dict[str, File], mounts: dict[str, Mount], owner: Actor, config: str) -> None:
    libraries = {path for path in files.keys() | mounts.keys() if _below(path, "/stock/lib")}
    _require(libraries == _LIBRARIES.keys(), _FILE_ERROR)
    projected = (*_NATIVE, *_ALIASES, _CONFIG_PATH)
    for item in files.values():
        if item.kind != "dir":
            _require(not any(_below(path, item.path) for path in projected), _FILE_ERROR)
    for path, digest in _NATIVE.items():
        item = files.get(path)
        _require(item is not None and item.kind == "regular" and item.sha256 == digest, _FILE_ERROR)
        _require(_mount_for(path, mounts).ro, _FILE_ERROR)
        if path != _LOADER:
            _require(item.uid == owner.uid and item.mode & 0o022 == 0, _FILE_ERROR)
    _unique((files[path].backing for path in _NATIVE), _FILE_ERROR)
    for path, target in _ALIASES.items():
        item = files.get(path)
        _require(item is not None and item.kind == "symlink" and item.target == target, _FILE_ERROR)
        _require(_mount_for(path, mounts).ro, _FILE_ERROR)
    item = files.get(_CONFIG_PATH)
    _require(item is not None and item.kind == "regular" and item.sha256 == config, _FILE_ERROR)
    _require(item.uid == owner.uid and item.mode & 0o022 == 0, _FILE_ERROR)
    mount = _mount_for(_CONFIG_PATH, mounts)
    _require(mount.ro and mount.nosuid and mount.nodev and mount.noexec, _FILE_ERROR)


def _check_files(census: Census, pins: EpochPins, roles: dict[str, Role]) -> None:
    mounts = _check_mounts(census, pins.census)
    files = _inventory(census.files, lambda item: item.path, _FILE_ERROR)
    _require(files == _inventory(pins.census.files, lambda item: item.path, "PINS"), _FILE_ERROR)
    _require(len(census.absent) == len(_ABSENT) and set(census.absent) == _ABSENT, _FILE_ERROR)
    _require(len(census.empty) == len(_EMPTY) and set(census.empty) == _EMPTY, _FILE_ERROR)
    _require(len(pins.census.absent) == len(_ABSENT) and set(pins.census.absent) == _ABSENT, "PINS")
    _require(len(pins.census.empty) == len(_EMPTY) and set(pins.census.empty) == _EMPTY, "PINS")
    for item in files.values():
        _check_file_shape(item)
        _require(item.mount_id == _mount_for(item.path, mounts).id, _FILE_ERROR)
    owner, holder = roles["controller"].actor, roles["holder"].actor
    state = files.get(_STATE)
    _require(state is not None and state.kind == "dir" and state.uid == owner.uid, _FILE_ERROR)
    _require(state.mode & 0o022 == 0, _FILE_ERROR)
    _check_empty_roots(files, mounts, holder, owner)
    _check_projection(files, mounts, owner, pins.config_sha256)


def _check_fd_shape(fd: Fd) -> None:
    _require((fd.tty_pair is not None) == (fd.kind in _PTY_KINDS), "FD")


def _check_tty(tty: Tty) -> None:
    if tty.mode == "none":
        _require(tty.terminal is None and tty.pgrp == tty.tpgid == 0, "TTY")
    else:
        _require(tty.terminal is not None and tty.pgrp == tty.tpgid > 0, "TTY")


def _check_hold_pipe(held: dict[int, Fd], fds: dict[str, dict[int, Fd]]) -> None:
    _require(len(held) == 4 and {0, 1, 2} <= held.keys(), "FD")
    reader = next(fd for number, fd in held.items() if number > 2)
    _require(reader.kind == "hold" and reader.access == "read", "FD")
    owners = [(role, fd) for role, entries in fds.items() for fd in entries.values()
              if fd.kind == "hold" or fd.backing == reader.backing]
    writers = [fd for role, fd in owners if role == "controller" and fd.kind == "hold" and fd.access == "write"]
    _require(len(writers) == 1 and len(owners) == 2 and writers[0].backing == reader.backing, "FD")


def _check_pty(fds: dict[str, dict[int, Fd]], roles: dict[str, Role]) -> None:
    descriptors = tuple((role, fd) for role, entries in fds.items() for fd in entries.values())
    masters = [(role, fd) for role, fd in descriptors if fd.kind == "pty_master"]
    _require(len(masters) == 1 and masters[0][0] == "pty_writer", "TTY")
    master_fd = masters[0][1]
    _require(sum(fd.backing == master_fd.backing for _, fd in descriptors) == 1, "TTY")
    holder = roles["holder"]
    _require(holder.tty.mode == "slave" and holder.tty.terminal == master_fd.tty_pair, "TTY")
    slaves = [fd for fd in fds["holder"].values() if fd.kind == "pty_slave"]
    _require(len(slaves) == 3 and all(fd.tty_pair == holder.tty.terminal for fd in slaves), "TTY")
    _require(len({fd.backing for fd in slaves}) == 1 and slaves[0].backing != master_fd.backing, "TTY")
    for name in roles.keys() - {"holder"}:
        _require(roles[name].tty.mode == "none", "TTY")
        _require(not any(fd.kind == "pty_slave" or fd.backing == slaves[0].backing for fd in fds[name].values()),
                 "TTY")


def _check_unprivileged(actor: Actor) -> None:
    _require(actor.caps == Capabilities(0, 0, 0, 0, 0) and actor.no_new_privs, _CAPABILITY_ERROR)


def _check_roles(census: Census, pins: Census) -> dict[str, Role]:
    roles = _inventory(census.roles, lambda item: item.name, _CAPABILITY_ERROR)
    expected = _inventory(pins.roles, lambda item: item.name, "PINS")
    _require(roles.keys() == expected.keys() == _ROLE_NAMES, _CAPABILITY_ERROR)
    fds = {}
    for name, role in roles.items():
        pin = expected[name]
        _require(role.actor == pin.actor and role.tty == pin.tty, _CAPABILITY_ERROR)
        entries = _inventory(role.fds, lambda fd: fd.number, "FD")
        _require(entries == _inventory(pin.fds, lambda fd: fd.number, "PINS"), "FD")
        for fd in entries.values():
            _check_fd_shape(fd)
        _check_tty(role.tty)
        fds[name] = entries
    controller, holder, observer = (roles[name].actor for name in ("controller", "holder", "observer"))
    _unique((actor.uid for actor in (controller, holder, observer)), _CAPABILITY_ERROR)
    _check_unprivileged(holder)
    _require(all(role.actor.cgroup_id != holder.cgroup_id for name, role in roles.items() if name != "holder"),
             _SCOPE_ERROR)
    _require(observer.ns.net == holder.ns.net, _SCOPE_ERROR)
    _require(observer.ns.mount != holder.ns.mount and observer.ns.pid != holder.ns.pid, _SCOPE_ERROR)
    _check_hold_pipe(fds["holder"], fds)
    _check_pty(fds, roles)
    return roles


def _check_interface(census: Census, pins: Census) -> Interface:
    _inventory(census.interfaces, lambda item: item.name, _SCOPE_ERROR)
    _inventory(census.interfaces, lambda item: item.ifindex, _SCOPE_ERROR)
    _require(census.interfaces == pins.interfaces and len(census.interfaces) == 1, _SCOPE_ERROR)
    held = census.interfaces[0]
    _require(held.up and held.loopback, _SCOPE_ERROR)
    return held


def _check_route(row: Route, interface: Interface) -> None:
    try:
        network = ip_network(f"{row.prefix}/{row.length}", strict=True)
    except ValueError:
        raise RecordError("ROUTE") from None
    _require(str(network.network_address) == row.prefix and network.version == row.family, "ROUTE")
    _require(row.length > 0 and network.is_loopback == (row.kind != "unreachable"), "ROUTE")
    expected = 0 if row.kind == "unreachable" else interface.ifindex
    _require(row.ifindex == expected, "ROUTE")


def _is_control_route(row: Route) -> bool:
    return (row.family, row.prefix, row.length, row.kind) == (4, "192.0.2.1", 32, "unreachable")


def _check_route_states(epoch: Epoch, pins: EpochPins, interface: Interface, clock: _Clock) -> None:
    states = epoch.route_states
    _require(tuple(state.routes for state in states) == pins.routes, "ROUTE")
    for state in states:
        clock.interval(state.at)
        _require(tuple(sorted(set(state.routes))) == state.routes, "ROUTE")
        for row in state.routes:
            _check_route(row, interface)
            _require(row.kind != "unreachable" or _is_control_route(row), "ROUTE")
    edge = (epoch.collector.armed, *(state.at for state in states), epoch.collector.final)
    _require(all(a.before(b) for a, b in zip(edge, edge[1:])), _ORDER_ERROR)


def _check_bracket_routes(states: tuple[RouteState, ...], loss: RouteState) -> None:
    pre, blocked, restored = (state.routes for state in states)
    _require(pre == restored == loss.routes and all(row.kind != "unreachable" for row in pre), "ROUTE")
    additions = set(blocked) - set(pre)
    _require(len(additions) == 1 and set(pre) <= set(blocked), "ROUTE")
    _require(_is_control_route(next(iter(additions))), "ROUTE")


def _in_order(intervals) -> None:
    """Reject definite inversions while allowing overlapping event uncertainty."""
    earliest = 0
    for at in intervals:
        earliest = max(earliest, at.lo_ns)
        _require(earliest <= at.hi_ns, _ORDER_ERROR)


def _check_observations(records, count, attachment, collector, net, clock) -> None:
    _require(len(records) == count, _ACCOUNTING_ERROR)
    for sequence, record in enumerate(records, 1):
        _require(record.seq == sequence, _ACCOUNTING_ERROR)
        _require(record.attachment == attachment and record.net == net, _SCOPE_ERROR)
        clock.interval(record.at)
        _require(collector.armed.before(record.at) and record.at.before(collector.final), _ORDER_ERROR)
    _in_order(record.at for record in records)


def _check_collector(epoch: Epoch, pins: EpochPins, roles: dict[str, Role], clock: _Clock) -> None:
    collector = epoch.collector
    _require(collector.packet_actor == roles["packet"].actor, _SCOPE_ERROR)
    _require(collector.destination_actor == roles["destination"].actor, _SCOPE_ERROR)
    _require(collector.packet_attachment == pins.packet_attachment, _SCOPE_ERROR)
    _require(collector.destination_attachment == pins.destination_attachment, _SCOPE_ERROR)
    _require(all(role.actor.ns.time == collector.clock_ns for role in roles.values()), _SCOPE_ERROR)
    clock.interval(collector.armed)
    clock.interval(collector.final)
    net = roles["holder"].actor.ns.net
    _check_observations(epoch.packet_records, collector.packet_count, collector.packet_attachment,
                        collector, net, clock)
    _check_observations(epoch.destination_records, collector.destination_count, collector.destination_attachment,
                        collector, net, clock)


def _check_final(final: Final, collector: Collector, clock: _Clock) -> None:
    clock.interval(final.at)
    _require(collector.final.before(final.at), _ORDER_ERROR)
    _require(final.holder_reaped and final.monitors_reaped and final.stopped, "CLEANUP")
    _require(not any((final.probe_tasks, final.fd_owners, final.cgroups, final.mounts, final.scratch)), "CLEANUP")


@dataclass(frozen=True, slots=True)
class _HeldScope:
    holder: Actor
    interface: Interface
    protected_fds: frozenset[Backing]


def _check_epoch(epoch: Epoch, pins: EpochPins, clock: _Clock) -> _HeldScope:
    _require(epoch.generation == pins.generation, _SCOPE_ERROR)
    _check_manifest(epoch.census, pins.census)
    roles = _check_roles(epoch.census, pins.census)
    _check_files(epoch.census, pins, roles)
    interface = _check_interface(epoch.census, pins.census)
    _check_collector(epoch, pins, roles, clock)
    _check_route_states(epoch, pins, interface, clock)
    _check_final(epoch.final, epoch.collector, clock)
    protected_fds = frozenset(fd.backing for role in roles.values() for fd in role.fds
                              if fd.kind in ("hold", "net") or fd.tty_pair is not None)
    return _HeldScope(roles["holder"].actor, interface, protected_fds)


def _check_probe_fds(expected: tuple[Fd, ...], attempt: Attempt, protected_fds: frozenset[Backing]) -> None:
    stdio = _inventory(attempt.fds, lambda fd: fd.number, "FD")
    _require(stdio == _inventory(expected, lambda fd: fd.number, "PINS"), "FD")
    _require(stdio.keys() == {0, 1, 2}, "FD")
    _require(stdio[0].kind == "null" and stdio[0].access == "read", "FD")
    for fd in stdio.values():
        _check_fd_shape(fd)
        _require(fd.kind in ("null", "pipe", "evidence") and fd.backing not in protected_fds, "FD")
    _check_tty(attempt.tty)
    _require(attempt.tty.mode == "none", "TTY")


def _check_probe(
    attempt: Attempt, pins: EpochPins, held: _HeldScope, left: Interval, right: Interval, clock: _Clock,
) -> None:
    actor, holder = attempt.actor, held.holder
    _require(actor.exe_sha256 == pins.probe_sha256, _SCOPE_ERROR)
    _require((actor.uid, actor.gid, actor.ns) == (holder.uid, holder.gid, holder.ns), _SCOPE_ERROR)
    _require((actor.cgroup_id, actor.label) == (holder.cgroup_id, holder.label), _SCOPE_ERROR)
    _check_unprivileged(actor)
    _check_probe_fds(pins.probe_fds, attempt, held.protected_fds)
    clock.interval(attempt.launched)
    probe_exit = attempt.exit
    clock.interval(probe_exit.at)
    _require(left.before(attempt.launched) and attempt.launched.before(probe_exit.at) and probe_exit.at.before(right),
             _ORDER_ERROR)
    _require(probe_exit.code == probe_exit.descendant_count == probe_exit.live_tasks == 0 and probe_exit.holder_only,
             "CLEANUP")


def _check_own_lifetime(attempt: Attempt, at: Interval) -> None:
    _require(attempt.launched.before(at) and at.before(attempt.exit.at), _ORDER_ERROR)


def _ipv4(value: str) -> bool:
    try:
        return str(IPv4Address(value)) == value
    except ValueError:
        return False


def _check_socket_tuple(value: SocketTuple, *, complete: bool) -> None:
    _require(_ipv4(value.dst_ip), _ACCOUNTING_ERROR)
    if complete:
        _require(value.src_ip is not None and value.src_port is not None and _ipv4(value.src_ip), _ACCOUNTING_ERROR)
    else:
        _require(value.src_ip is None and value.src_port is None, _ACCOUNTING_ERROR)


def _check_destination(attempt: Attempt, events: tuple[DestinationEvent, ...]) -> int | None:
    enter, end = events[0], events[-1]
    bound = attempt.action != "B"
    kinds = ("connect_enter", "post_bind", "connect_exit") if bound else ("connect_enter", "connect_exit")
    _require(tuple(event.kind for event in events) == kinds, _ACCOUNTING_ERROR)
    for event in events:
        _check_own_lifetime(attempt, event.at)
        _require(event.actor == attempt.actor.ref and event.cgroup_id == attempt.actor.cgroup_id, _SCOPE_ERROR)
        _check_socket_tuple(event.tuple, complete=bound and event.kind != "connect_enter")
        _require((event.tuple.dst_ip, event.tuple.dst_port) == _TARGETS[attempt.action], _ACCOUNTING_ERROR)
    _require(all(event.errno is None for event in events[:-1]), _ACCOUNTING_ERROR)
    cookies = {event.cookie for event in events if event.cookie is not None}
    _require(len(cookies) <= 1, _ACCOUNTING_ERROR)
    if bound:
        post_bind = events[1]
        _require(post_bind.tuple == end.tuple and post_bind.tuple.src_ip == "127.0.0.1", _ACCOUNTING_ERROR)
        _require(post_bind.cookie == end.cookie and end.cookie is not None, _ACCOUNTING_ERROR)
        _require(end.errno == "ECONNREFUSED", _ACCOUNTING_ERROR)
    else:
        _require(enter.tuple == end.tuple and end.errno == "EHOSTUNREACH", _ACCOUNTING_ERROR)
    return next(iter(cookies), None)


def _check_packets(
    attempt: Attempt, packets: tuple[PacketEvent, ...], events: tuple[DestinationEvent, ...], interface: Interface,
) -> SocketTuple | None:
    if attempt.action == "B":
        _require(not packets, _ACCOUNTING_ERROR)
        return None
    _require(tuple(packet.kind for packet in packets) == ("syn", "rst_ack"), _ACCOUNTING_ERROR)
    bound = events[1].tuple
    for packet, expected in zip(packets, (bound, bound.reverse()), strict=True):
        _check_own_lifetime(attempt, packet.at)
        _require(packet.tuple == expected and packet.ifindex == interface.ifindex, _ACCOUNTING_ERROR)
    _in_order((events[0].at, events[1].at, packets[0].at, packets[1].at, events[-1].at))
    return bound


@dataclass(slots=True)
class _Observations:
    packets: tuple[PacketEvent, ...]
    destinations: tuple[DestinationEvent, ...]
    packet_index: int = 0
    destination_index: int = 0

    def take(self, attempt: Attempt) -> tuple[tuple[PacketEvent, ...], tuple[DestinationEvent, ...]]:
        packet_count, destination_count = (0, 2) if attempt.action == "B" else (2, 3)
        next_packet = self.packet_index + packet_count
        next_destination = self.destination_index + destination_count
        packets = self.packets[self.packet_index:next_packet]
        destinations = self.destinations[self.destination_index:next_destination]
        _require(len(packets) == packet_count and len(destinations) == destination_count, _ACCOUNTING_ERROR)
        _require(attempt.packet_refs == tuple(event.seq for event in packets), _ACCOUNTING_ERROR)
        _require(attempt.destination_refs == tuple(event.seq for event in destinations), _ACCOUNTING_ERROR)
        self.packet_index = next_packet
        self.destination_index = next_destination
        return packets, destinations

    def finish(self) -> None:
        _require(self.packet_index == len(self.packets) == 4, _ACCOUNTING_ERROR)
        _require(self.destination_index == len(self.destinations) == 8, _ACCOUNTING_ERROR)


def _check_bracket(epoch: Epoch, pins: EpochPins, held: _HeldScope, clock: _Clock) -> None:
    _require(tuple(attempt.action for attempt in epoch.attempts) == ("A", "B", "C"), _ACCOUNTING_ERROR)
    edge = (*(state.at for state in epoch.route_states), epoch.collector.final)
    observations = _Observations(epoch.packet_records, epoch.destination_records)
    cookies = []
    flows = []
    for attempt, left, right in zip(epoch.attempts, edge, edge[1:]):
        _check_probe(attempt, pins, held, left, right, clock)
        packets, destinations = observations.take(attempt)
        cookie = _check_destination(attempt, destinations)
        if cookie is not None:
            cookies.append(cookie)
        flow = _check_packets(attempt, packets, destinations, held.interface)
        if flow is not None:
            flows.append(flow)
    observations.finish()
    _unique(cookies, _ACCOUNTING_ERROR)
    _unique(flows, _ACCOUNTING_ERROR)


def _check_health(collector: Collector) -> None:
    _require(collector.continuous and not collector.truncated, "MONITOR_HEALTH")
    _require(collector.packet_lost == collector.destination_lost == 0, _LOSS_ERROR)


def _check_loss(epoch: Epoch) -> Literal["MONITOR_LOSS"]:
    _require(not any((epoch.attempts, epoch.packet_records, epoch.destination_records)), _ACCOUNTING_ERROR)
    collector = epoch.collector
    _require(collector.packet_lost == 1 and collector.destination_lost == 0, "LOSS_CHALLENGE")
    try:
        _check_health(collector)
    except RecordError as error:
        if error.reason == _LOSS_ERROR:
            return "MONITOR_LOSS"
        raise
    raise RecordError("LOSS_CHALLENGE")


def check_control(expected: ControlPins, raw: bytes) -> ControlSummary:
    """Verify one bounded offline bundle and compute the isolated loss refusal."""
    pins = _typed(expected, ControlPins, pins=True)
    bundle = _decode(raw)
    _require((bundle.case, bundle.boot, bundle.utc_day) == (pins.case, pins.boot, pins.utc_day), _SCOPE_ERROR)
    bracket, loss = bundle.bracket, bundle.loss
    _unique((pins.case, pins.boot, pins.bracket.generation, pins.loss.generation), "PINS")
    _unique((pins.bracket.packet_attachment, pins.bracket.destination_attachment,
             pins.loss.packet_attachment, pins.loss.destination_attachment), "PINS")
    _require(len(bracket.route_states) == 3 and len(loss.route_states) == 1, "ROUTE")
    clock = _Clock(*_day_bounds(pins.utc_day))
    held = _check_epoch(bracket, pins.bracket, clock)
    _check_epoch(loss, pins.loss, clock)
    actors = [role.actor for epoch in (bracket, loss) for role in epoch.census.roles]
    actors.extend(attempt.actor for epoch in (bracket, loss) for attempt in epoch.attempts)
    _unique(((actor.pid, actor.start_ticks) for actor in actors), _SCOPE_ERROR)
    _unique((actor.pidfd_ref for actor in actors), _SCOPE_ERROR)
    _check_bracket_routes(bracket.route_states, loss.route_states[0])
    _check_bracket(bracket, pins.bracket, held, clock)
    _check_health(bracket.collector)
    refusal = _check_loss(loss)
    return ControlSummary(bundle.case, bracket.generation, loss.generation, sha256(raw).hexdigest(), refusal)
