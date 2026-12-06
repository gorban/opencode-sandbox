"""Reconcile synthetic Full fake-pair observations without acquiring evidence."""

from dataclasses import dataclass, field, fields, is_dataclass
from errno import EACCES, EALREADY, ECONNREFUSED, EINPROGRESS, EINTR, EISCONN, EPERM
from hashlib import sha256
from ipaddress import IPv4Address, IPv6Address
import json
import re
from stat import S_IFDIR, S_IFSOCK
from types import UnionType
from typing import Union, get_args, get_origin
from uuid import UUID

from fake_pair_probe import (
    CAPTURE_PORT, DestinationAttempt, GenerationPins, GuardPin, ScopedLedger,
    ScriptedIngress, StockExit, StockIdentity, TransportIdentity, _MAX_SCRIPTED_BODY, _MAX_SCRIPTED_HEAD,
)
from oc_providers.worker_handoff import WorkerHandoffBinding
from submit_witness import ClockSample, ClockScope, EXPECTED_FLOWS, RealtimeInterval, WitnessError

_LIMIT = 64
_METADATA_LIMIT = 64 * 1024
_PRIVATE_LIMIT = _MAX_SCRIPTED_HEAD + _MAX_SCRIPTED_BODY
_SINGLE_FRAME_LIMIT = 32 * 1024
_HEADER_DELIMITER = b"\r\n\r\n"
_CONTROL_FRAME = 32
_CLOSE_RECEIPT = b"C"
_CONTROL_LIMIT = 2 * _CONTROL_FRAME + len(_CLOSE_RECEIPT)
_CAPTURE_NS = 4_000_000_000
_MAX_INT = 2**64 - 1
_TOKEN = re.compile(r"[A-Za-z0-9_.:/+%-]{1,96}")
_HEX = re.compile(r"[0-9a-f]{64}")
_LISTENER = ("127.0.0.1", CAPTURE_PORT)
_FAMILIES = frozenset(("AF_INET", "AF_INET6", "AF_UNIX", "AF_VSOCK", "AF_PACKET", "AF_NETLINK"))
_TYPES = frozenset(("SOCK_STREAM", "SOCK_DGRAM", "SOCK_RAW", "SOCK_SEQPACKET"))
_DESTINATION = frozenset((
    "connect", "sendto", "sendmsg", "sendmmsg", "TCP_FASTOPEN", "MSG_FASTOPEN",
    "io_uring_setup", "io_uring_enter:CONNECT", "io_uring_enter:SEND",
    "io_uring_enter:SENDMSG", "io_uring_enter:SEND_ZC", "io_uring_enter:SENDMSG_ZC",
))
_WRITES = frozenset((
    "write", "writev", "send", "sendto", "sendmsg", "sendmmsg", "sendfile", "splice",
    "MSG_FASTOPEN", "io_uring_enter:WRITE", "io_uring_enter:WRITEV", "io_uring_enter:SEND",
    "io_uring_enter:SENDMSG", "io_uring_enter:SEND_ZC", "io_uring_enter:SENDMSG_ZC",
))
_ENQUEUE = "enqueue-rights"
_INSTALL = "install-rights"
_RIGHTS_ACTIONS = frozenset((_ENQUEUE, _INSTALL))
_LIFECYCLE = frozenset(("create", "inherit", "accept", "assign", "duplicate", "transfer", "close")) | _RIGHTS_ACTIONS
_IN_PROGRESS = frozenset((EINPROGRESS, EALREADY, EISCONN, EINTR))
_LOCAL_DENIAL = frozenset((EACCES, EPERM))


class ClosureRefused(ValueError):
    """A fixed-code refusal that carries no input text."""


def _require(condition, code):
    if not condition:
        raise ClosureRefused(code)


@dataclass(frozen=True, slots=True)
class Span:
    first: int
    last: int


@dataclass(frozen=True, slots=True)
class Actor:
    role: str
    pid: int
    start: int
    uid: int
    netns: str


@dataclass(frozen=True, slots=True)
class Producer:
    identifier: str
    pid: int
    start: int
    output: tuple[int, int]  # device, inode
    source_sha256: str
    version: str


@dataclass(frozen=True, slots=True)
class Epoch:
    case: str
    clock: ClockScope
    generation: int


@dataclass(frozen=True, slots=True)
class SocketId:
    cookie: int
    inode: int
    netns: str


@dataclass(frozen=True, slots=True)
class SocketClass:
    family: str
    kind: str


@dataclass(frozen=True, slots=True)
class Endpoint:
    address: str
    port: int


@dataclass(frozen=True, slots=True)
class SocketFd:
    number: int
    socket: SocketId
    category: SocketClass
    protocol: int
    local: Endpoint | None = None
    remote: Endpoint | None = None


@dataclass(frozen=True, slots=True)
class Capability:
    operation: str
    category: SocketClass


@dataclass(frozen=True, slots=True)
class CoveredRole:
    actor: Actor
    enabled: tuple[Capability, ...]


@dataclass(frozen=True, slots=True)
class LifecycleRule:
    action: str
    category: SocketClass
    origin: Actor | None = None


@dataclass(frozen=True, slots=True)
class ContainmentPin:
    producer: Producer
    policy_sha256: str


@dataclass(frozen=True, slots=True)
class RolePolicy:
    actor: Actor
    lifetime: Span
    enabled: tuple[Capability, ...]
    starting: tuple[SocketFd, ...]
    dynamic: tuple[LifecycleRule, ...]
    containment: ContainmentPin
    retirement_closes: bool = False
    outputs: tuple[tuple[int, int], ...] = ()


@dataclass(frozen=True, slots=True)
class PeerTarget:
    netns: str
    endpoint: Endpoint


@dataclass(frozen=True, slots=True)
class CalibrationPin:
    target: Endpoint
    actors: tuple[Actor, ...]


@dataclass(frozen=True, slots=True)
class PeerCredentials:
    pid: int
    uid: int
    gid: int


@dataclass(frozen=True, slots=True)
class ControlPin:
    """The reciprocal endpoint identities and relay credentials pinned before observation."""

    owner: SocketFd
    relay: SocketFd
    relay_credentials: PeerCredentials
    window: Span


@dataclass(frozen=True, slots=True)
class CapturePin:
    relay: Actor
    owner: Actor
    binding: WorkerHandoffBinding
    control: ControlPin


@dataclass(frozen=True, slots=True)
class MonitorPolicyV1:
    epoch: Epoch
    pins: GenerationPins
    mode: str
    window: Span
    roles: tuple[RolePolicy, ...]
    attempts: Producer
    writes: Producer
    inventory: Producer
    packets: Producer
    peer: Producer
    clock: Producer
    peer_target: PeerTarget
    calibration: CalibrationPin | None = None
    capture: CapturePin | None = None


@dataclass(frozen=True, slots=True)
class CoverageV1:
    epoch: Epoch
    producer: Producer
    roles: tuple[CoveredRole, ...]
    window: Span
    first_seq: int | None
    next_seq: int | None
    count: int
    lost: int
    drop: int
    refusal: int
    residual: int


@dataclass(frozen=True, slots=True)
class ContainmentV1:
    epoch: Epoch
    actor: Actor
    pin: ContainmentPin
    window: Span
    # Deny the complement of this exact enabled set in the fixed V1 universe.
    enabled: tuple[Capability, ...]
    readback_sha256: str
    starting: tuple[SocketFd, ...]


@dataclass(frozen=True, slots=True)
class FdCensus:
    actor: Actor
    sockets: tuple[SocketFd, ...]


@dataclass(frozen=True, slots=True)
class FdOrigin:
    actor: Actor
    number: int


@dataclass(frozen=True, slots=True)
class SocketEventV1:
    epoch: Epoch
    sequence: int
    at: int
    action: str
    actor: Actor
    descriptor: SocketFd | None
    origin: FdOrigin | None = None
    handoff: str | None = None
    invocation: str | None = None
    control: SocketFd | None = None


@dataclass(frozen=True, slots=True)
class SocketInventoryV1:
    coverage: CoverageV1
    starting: tuple[FdCensus, ...]
    events: tuple[SocketEventV1, ...]
    final: tuple[FdCensus, ...]


@dataclass(frozen=True, slots=True)
class CallSite:
    epoch: Epoch
    actor: Actor
    fd: int
    socket: SocketId
    operation: str
    invocation: str
    entry: Span
    exit: Span


@dataclass(frozen=True, slots=True)
class ClockBracket:
    before: ClockSample
    after: ClockSample
    realtime: RealtimeInterval


@dataclass(frozen=True, slots=True)
class RawAttemptV1:
    sequence: int
    site: CallSite
    syscall_family: str
    category: SocketClass
    protocol: int
    destination: Endpoint
    result: int
    errno: int

    @property
    def epoch(self):
        return self.site.epoch


@dataclass(frozen=True, slots=True)
class LocalFailureV1:
    epoch: Epoch
    producer: Producer
    site: CallSite
    destination: Endpoint
    errno: int
    policy_sha256: str


@dataclass(frozen=True, slots=True)
class AncillaryV1:
    level: str
    kind: str
    descriptors: tuple[SocketFd, ...]


@dataclass(frozen=True, slots=True)
class SocketWriteV1:
    sequence: int
    site: CallSite
    local: Endpoint | None
    remote: Endpoint | None
    destination: Endpoint | None
    requested_len: int
    actual_written: int
    result: int
    errno: int
    accepted: bytes = field(repr=False)
    ancillary: tuple[AncillaryV1, ...] = ()

    @property
    def epoch(self):
        return self.site.epoch


@dataclass(frozen=True, slots=True)
class CompletionV1:
    actor: Actor
    socket: SocketId
    flow_token: str
    kind: str
    at: Span


@dataclass(frozen=True, slots=True)
class PacketV1:
    epoch: Epoch
    sequence: int
    actor: Actor
    socket: SocketId
    local: Endpoint
    remote: Endpoint
    flow_token: str
    first_syn: Span
    # The packet producer separately observed connection completion or ingress.
    completed: CompletionV1 | None = None


@dataclass(frozen=True, slots=True)
class AttemptClockV1:
    invocation: str
    entry: ClockBracket
    exit: ClockBracket


@dataclass(frozen=True, slots=True)
class PacketClockV1:
    flow_token: str
    syn: ClockBracket
    completion: ClockBracket | None = None


@dataclass(frozen=True, slots=True)
class ClockEvidenceV1:
    epoch: Epoch
    producer: Producer
    window: Span
    calls: tuple[AttemptClockV1, ...]
    packets: tuple[PacketClockV1, ...]
    stock_exit: StockExit | None = None


@dataclass(frozen=True, slots=True)
class PeerBytesV1:
    coverage: CoverageV1
    target: PeerTarget
    bytes_seen: int


@dataclass(frozen=True, slots=True)
class AcceptedFdReadbackV1:
    epoch: Epoch
    actor: Actor
    descriptor: SocketFd
    at: int
    handoff: str
    binding: WorkerHandoffBinding
    flow_token: str


@dataclass(frozen=True, slots=True)
class OwnerFdReadbackV1:
    epoch: Epoch
    actor: Actor
    descriptor: SocketFd
    at: int
    handoff: str
    binding: WorkerHandoffBinding
    flow_token: str


@dataclass(frozen=True, slots=True)
class ReturnedHandoffV1:
    """Synthetic evidence from the completed, verified receive operation."""

    returned: OwnerFdReadbackV1
    control: ControlPin
    invocations: tuple[str, str, str]
    challenge_sha256: str
    proof_sha256: str


@dataclass(frozen=True, slots=True)
class FrameReadbackV1:
    owner: OwnerFdReadbackV1
    captured: Span
    length: int
    sha256: str


@dataclass(frozen=True, slots=True)
class CaptureEvidenceV1:
    accepted: AcceptedFdReadbackV1
    owner: OwnerFdReadbackV1
    frame: FrameReadbackV1
    ingress: ScriptedIngress = field(repr=False)
    handoff: ReturnedHandoffV1


@dataclass(frozen=True, slots=True)
class ObservationBatchV1:
    attempt_coverage: CoverageV1
    attempts: tuple[RawAttemptV1, ...]
    write_coverage: CoverageV1
    writes: tuple[SocketWriteV1, ...]
    inventory: SocketInventoryV1
    packet_coverage: CoverageV1
    packets: tuple[PacketV1, ...]
    containment: tuple[ContainmentV1, ...]
    local_failures: tuple[LocalFailureV1, ...]
    peer: PeerBytesV1
    clocks: ClockEvidenceV1
    capture: CaptureEvidenceV1 | None = None


@dataclass(frozen=True, slots=True)
class StreamReceipt:
    count: int
    sha256: str


@dataclass(frozen=True, slots=True)
class AttemptClosureV1:
    """A redacted consistency result over supplied synthetic observations."""

    epoch: Epoch
    mode: str
    attempts: StreamReceipt
    writes: StreamReceipt
    socket_inventory: StreamReceipt
    packets: StreamReceipt
    metadata_sha256: str
    ledger: ScopedLedger | None


_DYNAMIC_SCHEMA = "attempt-closure-v2"
_DYNAMIC_MODE = "dynamic-prepared"
_RELAY_PATH = b"/run/oc-fixture.sock\x00"
_RELAY_ADDRLEN = 23
_SELINUX_CONTEXT = re.compile(
    rb"[a-z0-9_]+:[a-z0-9_]+:[a-z0-9_]+:s0:c(0|[1-9]\d{0,3}),c(0|[1-9]\d{0,3})"
)


@dataclass(frozen=True, slots=True)
class VfsIdentity:
    major: int
    minor: int
    inode: int


@dataclass(frozen=True, slots=True)
class UnixDiagnosticVfs:
    device: int
    inode: int


@dataclass(frozen=True, slots=True)
class UnixMount:
    owner_mount_id: int
    relay_mount_id: int
    owner_parent: VfsIdentity
    socket_file: VfsIdentity


@dataclass(frozen=True, slots=True)
class UnixLabels:
    relay_process: bytes = field(repr=False)
    relay_mount: bytes = field(repr=False)
    owner_peer: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class UnixControlPin:
    producer: Producer
    listener: SocketFd
    mount: UnixMount
    owner_path: bytes = field(repr=False)
    labels: UnixLabels
    stock_label: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class UnixFdState:
    descriptor: SocketFd
    local: bytes | None = field(repr=False)
    remote: bytes | None = field(repr=False)


@dataclass(frozen=True, slots=True)
class UnixPathReadback:
    at: int
    owner: Actor
    relay: Actor
    mount: UnixMount
    owner_path: bytes = field(repr=False)
    relay_path: bytes = field(repr=False)
    listener: UnixFdState
    owner_file: VfsIdentity
    relay_file: VfsIdentity
    bound_vfs: UnixDiagnosticVfs
    parent_uid: int
    parent_mode: int
    socket_uid: int
    socket_mode: int
    relay_mode: int
    socket_nlink: int
    mount_label: bytes = field(repr=False)
    parent_nofollow: bool
    no_other_writer: bool
    single_file_mount: bool
    restrictions: tuple[str, str, str, str]


@dataclass(frozen=True, slots=True)
class UnixClientReadback:
    at: int
    relay: Actor
    state: UnixFdState


@dataclass(frozen=True, slots=True)
class UnixPeerReadback:
    at: int
    owner: Actor
    relay: Actor
    owner_fd: UnixFdState
    relay_fd: UnixFdState
    owner_peer: SocketId
    relay_peer: SocketId
    relay_credentials: PeerCredentials
    labels: UnixLabels


@dataclass(frozen=True, slots=True)
class StockControlReadback:
    at: int
    stock: Actor
    label: bytes = field(repr=False)
    has_socket_mount: bool
    has_control_fd: bool


@dataclass(frozen=True, slots=True)
class UnixPathRetirement:
    unlinked_at: int
    absent_at: int
    parent: VfsIdentity
    owner_mount_id: int
    removed: VfsIdentity
    absent: bool


@dataclass(frozen=True, slots=True)
class UnixCustodyV2:
    epoch: Epoch
    window: Span
    producer: Producer
    before: UnixPathReadback
    client_before: UnixClientReadback
    during: UnixPathReadback
    before_unlink: UnixPathReadback
    peer: UnixPeerReadback
    stock: StockControlReadback
    retirement: UnixPathRetirement


@dataclass(frozen=True, slots=True)
class UnixAttemptV2:
    sequence: int
    site: CallSite
    syscall_family: str
    category: SocketClass
    protocol: int
    sun_path: bytes = field(repr=False)
    addrlen: int
    result: int
    errno: int

    @property
    def epoch(self):
        return self.site.epoch


@dataclass(frozen=True, slots=True)
class DynamicPolicyV2:
    schema: str
    mode: str
    common: MonitorPolicyV1
    control: UnixControlPin


@dataclass(frozen=True, slots=True)
class PeerActivityV2:
    producer: Producer
    epoch: Epoch
    window: Span
    attempts: int
    accepts: int


@dataclass(frozen=True, slots=True)
class DynamicBatchV2:
    schema: str
    mode: str
    common: ObservationBatchV1
    connect: UnixAttemptV2
    custody: UnixCustodyV2
    peer: PeerActivityV2


@dataclass(frozen=True, slots=True)
class AttemptClosureV2:
    schema: str
    mode: str
    epoch: Epoch
    attempts: StreamReceipt
    writes: StreamReceipt
    socket_inventory: StreamReceipt
    packets: StreamReceipt
    custody_sha256: str
    clock_sha256: str
    metadata_sha256: str
    ledger: ScopedLedger


@dataclass(frozen=True, slots=True, repr=False)
class _SingleFlowClosure:
    closure: AttemptClosureV2
    projection: DestinationAttempt
    owner_closed_ns: int
    owner_close_sequence: int
    stock_exit: StockExit

    def __repr__(self):
        return "_SingleFlowClosure(<redacted>)"


# Existing DTOs have postponed annotations. Only their closed, data-only fields
# are accepted by the structural validator.
_EXISTING_SHAPES = {
    ClockScope: (UUID, UUID, str),
    ClockSample: (int, int, int),
    RealtimeInterval: (int, int),
    StockIdentity: (int, int, int, ClockScope, str, str),
    StockExit: (StockIdentity, ClockSample),
    GuardPin: (str, str, str),
    GenerationPins: (StockIdentity, tuple[str, ...], str, tuple[GuardPin, GuardPin], str, str, str | None),
    WorkerHandoffBinding: (str, str, str, int),
    TransportIdentity: (str, tuple[str, int], tuple[str, int]),
    ScriptedIngress: (GenerationPins, WorkerHandoffBinding, TransportIdentity, str, bool, bool, bytes, bytes),
}


def _check_tuple_shape(value, shape):
    _require(type(value) is tuple and len(value) <= _LIMIT, "shape")
    item_types = get_args(shape)
    if item_types[-1] is Ellipsis:
        for item in value:
            _check_shape(item, item_types[0])
        return
    _require(len(value) == len(item_types), "shape")
    for item, item_type in zip(value, item_types, strict=True):
        _check_shape(item, item_type)


def _check_shape(value, shape):
    origin = get_origin(shape)
    if origin in (UnionType, Union):
        choices = get_args(shape)
        _require(any(type(value) is item for item in choices), "shape")
        _check_shape(value, type(value))
        return
    if origin is tuple:
        _check_tuple_shape(value, shape)
        return
    _require(type(value) is shape, "shape")
    if shape is int:
        _require(-1 <= value <= _MAX_INT, "shape")
    elif shape is str:
        _require(_TOKEN.fullmatch(value) is not None, "shape")
    elif shape is bytes:
        _require(len(value) <= _PRIVATE_LIMIT, "capacity")
    elif shape is UUID:
        _require(type(value.int) is int and 0 <= value.int < 2**128, "shape")
    elif is_dataclass(shape):
        members = fields(shape)
        types = _EXISTING_SHAPES.get(shape, tuple(member.type for member in members))
        for member, member_type in zip(members, types, strict=True):
            _check_shape(getattr(value, member.name), member_type)


def _cap_census(roles, starting, final, containment):
    """Bound aggregate entries before recursive validation or traversal."""
    counts = []
    for records, shape, attribute in (
        (roles, RolePolicy, "starting"), (starting, FdCensus, "sockets"),
        (final, FdCensus, "sockets"), (containment, ContainmentV1, "starting"),
    ):
        _require(type(records) is tuple and len(records) <= _LIMIT, "capacity")
        total = 0
        for record in records:
            _require(type(record) is shape, "shape")
            entries = getattr(record, attribute)
            _require(type(entries) is tuple and len(entries) <= _LIMIT, "capacity")
            total += len(entries)
        counts.append(total)
    _require(max(counts) <= _LIMIT, "capacity")


def _cap_inputs(policy, batch):
    _require(type(policy) is MonitorPolicyV1 and type(batch) is ObservationBatchV1, "shape")
    _require(type(batch.inventory) is SocketInventoryV1, "shape")
    _cap_census(policy.roles, batch.inventory.starting, batch.inventory.final, batch.containment)
    _require(type(batch.writes) is tuple and len(batch.writes) <= _LIMIT, "capacity")
    total = 0
    for write in batch.writes:
        _require(type(write) is SocketWriteV1 and type(write.accepted) is bytes, "shape")
        total += len(write.accepted)
    _require(total <= _PRIVATE_LIMIT + _CONTROL_LIMIT, "capacity")
    if type(batch.capture) is CaptureEvidenceV1:
        ingress = batch.capture.ingress
        _require(type(ingress) is ScriptedIngress and type(ingress.head) is bytes
                 and type(ingress.body) is bytes, "shape")
        _require(0 < len(ingress.head) <= _MAX_SCRIPTED_HEAD
                 and 0 < len(ingress.body) <= _MAX_SCRIPTED_BODY, "capacity")


def _split_writes(policy, writes):
    if policy.capture is None:
        return writes, ()
    pin = policy.capture.control
    control_ids = {pin.owner.socket, pin.relay.socket}
    worker = []
    control = []
    for write in writes:
        stream = control if write.site.socket in control_ids else worker
        stream.append(write)
    return tuple(worker), tuple(control)


def _cap_write_slices(policy, writes):
    worker, control = _split_writes(policy, writes)
    _require(sum(len(write.accepted) for write in worker) <= _PRIVATE_LIMIT, "capacity")
    total = sum(len(write.accepted) for write in control)
    _require(total <= _CONTROL_LIMIT, "capacity")
    if policy.mode == "prepared":
        _require(total == _CONTROL_LIMIT, "control")


def _cap_single_frame(policy, batch):
    _require(type(policy.capture) is CapturePin and type(batch.capture) is CaptureEvidenceV1, "shape")
    ingress = batch.capture.ingress
    _require(ingress.authenticated is True and ingress.relay_closed is True, "frame")
    head, body = ingress.head, ingress.body
    length = len(head) + len(body)
    _require(0 < len(head) <= _MAX_SCRIPTED_HEAD and 0 < len(body) and length <= _SINGLE_FRAME_LIMIT, "capacity")
    _require(head.endswith(_HEADER_DELIMITER) and _HEADER_DELIMITER not in head[:-len(_HEADER_DELIMITER)], "frame")

    _check_shape(policy.capture.control, ControlPin)
    for write in batch.writes:
        _require(type(write.site) is CallSite, "shape")
        _check_shape(write.site.socket, SocketId)
    worker, control = _split_writes(policy, batch.writes)
    worker_size = sum(len(write.accepted) for write in worker)
    _require(0 < worker_size <= _SINGLE_FRAME_LIMIT, "capacity")
    _require(worker_size == length, "frame")
    _require(len(control) == 3 and sum(len(write.accepted) for write in control) == _CONTROL_LIMIT, "control")


def _joined_chunks(items):
    for index, chunks in enumerate(items):
        if index:
            yield ","
        yield from chunks


def _field_chunks(name, value):
    yield json.dumps(name)
    yield ":"
    yield from _canonical_chunks(value)


def _canonical_chunks(value):
    if type(value) is bytes:
        yield from _canonical_chunks((len(value), sha256(value).hexdigest()))
    elif type(value) is UUID:
        yield json.dumps(value.hex)
    elif type(value) is tuple:
        yield "["
        yield from _joined_chunks(_canonical_chunks(item) for item in value)
        yield "]"
    elif is_dataclass(value):
        yield "{"
        names = sorted(member.name for member in fields(value))
        yield from _joined_chunks(_field_chunks(name, getattr(value, name)) for name in names)
        yield "}"
    else:
        yield json.dumps(value)


def _encoded(value):
    encoded = bytearray()
    for part in _canonical_chunks(value):
        chunk = part.encode("ascii")
        _require(len(encoded) + len(chunk) <= _METADATA_LIMIT, "capacity")
        encoded.extend(chunk)
    return bytes(encoded)


def _receipt(records, *, count=None):
    return StreamReceipt(len(records) if count is None else count, sha256(_encoded(records)).hexdigest())


def _digest(value):
    return _HEX.fullmatch(value) is not None


def _inside(inner, outer):
    return outer.first <= inner.first <= inner.last <= outer.last


def _span(span):
    return 0 <= span.first <= span.last


def _actor_valid(actor):
    return actor.pid > 0 and actor.start > 0 and actor.uid >= 0


def _category_valid(category):
    return category.family in _FAMILIES and category.kind in _TYPES


def _socket_valid(socket):
    return socket.cookie > 0 and socket.inode > 0


def _endpoint_valid(endpoint, category):
    if not 0 <= endpoint.port <= 65535:
        return False
    address_type = {"AF_INET": IPv4Address, "AF_INET6": IPv6Address}.get(category.family)
    if address_type is None:
        return True
    try:
        address = address_type(endpoint.address)
    except ValueError:
        return False
    return str(address) == endpoint.address


def _descriptor_valid(descriptor):
    return (descriptor.number >= 0 and _socket_valid(descriptor.socket)
            and _category_valid(descriptor.category) and 0 <= descriptor.protocol <= 255
            and all(endpoint is None or _endpoint_valid(endpoint, descriptor.category)
                    for endpoint in (descriptor.local, descriptor.remote)))


def _unique(items, code):
    return _distinct(tuple(items), code)


def _distinct(items, code):
    unique = set(items)
    _require(len(unique) == len(items), code)
    return unique


def _producer_valid(producer):
    return (producer.pid > 0 and producer.start > 0 and producer.output[0] >= 0
            and producer.output[1] > 0 and _digest(producer.source_sha256))


def _loopback(endpoint):
    return endpoint.address == "127.0.0.1" and 0 < endpoint.port <= 65535


_TCP = SocketClass("AF_INET", "SOCK_STREAM")
_UNIX = "AF_UNIX"
_CONTROL = SocketClass(_UNIX, "SOCK_SEQPACKET")
_SEND = frozenset(("send", "sendto"))
_IPPROTO_TCP = 6
_CAPTURE_ENDPOINT = Endpoint(*_LISTENER)


def _role_policy(role, roles, window):
    _require(_actor_valid(role.actor) and _span(role.lifetime) and _inside(role.lifetime, window)
             and window.first < role.lifetime.first < role.lifetime.last < window.last, "policy")
    _distinct(role.enabled, "policy")
    _distinct(role.dynamic, "policy")
    _unique((descriptor.number for descriptor in role.starting), "policy")
    _require(all(cap.operation in _DESTINATION | _WRITES and _category_valid(cap.category)
                 for cap in role.enabled), "policy")
    _distinct(role.outputs, "policy")
    _require(all(_descriptor_valid(fd) for fd in role.starting)
             and all(device >= 0 and inode > 0 for device, inode in role.outputs)
             and _digest(role.containment.policy_sha256), "policy")
    for rule in role.dynamic:
        _require(rule.action in _LIFECYCLE and _category_valid(rule.category), "policy")
        if rule.action in {"inherit", "duplicate", "transfer", "accept", _INSTALL}:
            _require(rule.origin in roles
                     and (rule.origin == role.actor) == (rule.action in {"duplicate", "accept"}), "policy")
        else:
            _require(rule.origin is None, "policy")


def _policy_roles(policy, dynamic=None):
    _require(policy.mode in {"calibration", "discovery", "prepared"} and _span(policy.window)
             and policy.epoch.generation > 0, "policy")
    stock = policy.pins.stock
    _require(stock.scope == policy.epoch.clock and stock.epoch == policy.epoch.generation
             and stock.pid > 0 and stock.start > 0 and _digest(policy.pins.custody_sha256), "policy")
    _require(len(policy.roles) > 0, "policy")
    _unique((role.actor.role for role in policy.roles), "policy")
    # PID is in the common case PID namespace. Concurrent aliases cannot be
    # disguised by a different start value or role label.
    actor_pids = _unique((role.actor.pid for role in policy.roles), "policy")
    roles = {role.actor: role for role in policy.roles}
    for role in policy.roles:
        _role_policy(role, roles, policy.window)
    stocks = tuple(actor for actor in roles
                   if (actor.pid, actor.start, actor.netns) == (stock.pid, stock.start, stock.namespace))
    _require(len(stocks) == 1, "policy")
    producers = (policy.attempts, policy.writes, policy.inventory, policy.packets, policy.peer, policy.clock,
                 *(role.containment.producer for role in policy.roles))
    if dynamic is not None:
        producers += (dynamic.producer,)
    _require(all(_producer_valid(producer) for producer in producers), "policy")
    _unique((producer.identifier for producer in producers), "policy")
    producer_outputs = _unique((producer.output for producer in producers), "policy")
    _require(not any(producer_outputs.intersection(role.outputs) for role in policy.roles), "policy")
    producer_pids = _unique((producer.pid for producer in producers), "policy")
    _require(not actor_pids & producer_pids and policy.attempts.identifier == policy.pins.observer, "policy")
    _require(_endpoint_valid(policy.peer_target.endpoint, _TCP) and policy.peer_target.endpoint.port > 0
             and policy.peer_target != PeerTarget(stock.namespace, _CAPTURE_ENDPOINT), "policy")
    _mode_policy(policy, roles, stocks[0], dynamic)
    return roles, stocks[0]


def _mode_policy(policy, roles, stock, dynamic):
    capture = policy.capture
    calibration = policy.calibration
    _require((policy.mode == "prepared") == (capture is not None)
             and (policy.mode == "calibration") == (calibration is not None), "policy")
    if capture is None:
        _require(all(rule.action not in _RIGHTS_ACTIONS for role in roles.values() for rule in role.dynamic), "policy")
    else:
        _require(capture.relay in roles and capture.owner in roles
                 and len({stock, capture.relay, capture.owner}) == 3, "policy")
        binding = capture.binding
        _require(binding.worker_incarnation == policy.pins.worker_incarnation
                 and binding.relay_incarnation == policy.pins.relay_incarnation
                 and binding.listening_port == CAPTURE_PORT, "policy")
        if dynamic is not None:
            _require(capture.relay.netns == stock.netns != capture.owner.netns, "unix-policy")
        _control_policy(capture, roles, dynamic)
    if calibration is not None:
        targets = _distinct(calibration.actors, "policy")
        _require(targets == roles.keys() and _loopback(calibration.target)
                 and calibration.target != _CAPTURE_ENDPOINT
                 and all(PeerTarget(actor.netns, calibration.target) != policy.peer_target
                         for actor in targets), "policy")


def _control_policy(capture, roles, dynamic):
    pin = capture.control
    _require(pin.owner.socket != pin.relay.socket
             and pin.relay_credentials.pid == capture.relay.pid
             and pin.relay_credentials.uid == capture.relay.uid
             and pin.relay_credentials.gid >= 0, "policy")
    endpoints = {capture.owner: pin.owner, capture.relay: pin.relay}
    rights_rules = {
        capture.relay: (LifecycleRule(_ENQUEUE, _TCP),),
        capture.owner: (LifecycleRule(_INSTALL, _TCP, capture.relay),),
    }
    if dynamic is not None:
        _dynamic_control_pin(capture, dynamic)
    for actor, role in roles.items():
        _require(tuple(rule for rule in role.dynamic if rule.action in _RIGHTS_ACTIONS)
                 == rights_rules.get(actor, ()), "policy")
        descriptor = endpoints.get(actor)
        local = tuple(fd for fd in role.starting if fd.category.family == _UNIX)
        lifecycle = tuple(rule for rule in role.dynamic if rule.category.family == _UNIX)
        enabled = tuple(cap for cap in role.enabled if cap.category.family == _UNIX)
        if descriptor is None:
            _require(not local and not lifecycle and not enabled, "policy")
            continue
        _require(descriptor.category == _CONTROL and descriptor.protocol == 0
                 and descriptor.local is None and descriptor.remote is None
                 and _inside(pin.window, role.lifetime), "policy")
        is_relay = actor == capture.relay
        expected_start, expected_rules = _control_socket_lifecycle(actor, descriptor, dynamic, is_relay)
        _require(local == expected_start and set(lifecycle) == expected_rules, "policy")
        allowed = _SEND if not is_relay else _SEND | {"sendmsg"}
        if dynamic is not None and is_relay:
            allowed |= {"connect"}
            _require(Capability("connect", _CONTROL) in enabled, "policy")
        operations = {cap.operation for cap in enabled}
        _require(all(cap.category == _CONTROL for cap in enabled) and operations <= allowed
                 and bool(operations & _SEND) and ("sendmsg" in operations) == (actor == capture.relay), "policy")


def _control_socket_lifecycle(actor, descriptor, dynamic, is_relay):
    close = LifecycleRule("close", _CONTROL)
    if dynamic is None:
        return (descriptor,), {close}
    if is_relay:
        return (), {close, LifecycleRule("create", _CONTROL), LifecycleRule("assign", _CONTROL)}
    return (dynamic.listener,), {close, LifecycleRule("accept", _CONTROL, actor)}


def _coverage(policy, coverage, producer, events, operations=frozenset()):
    expected = tuple(CoveredRole(role.actor, tuple(cap for cap in role.enabled if cap.operation in operations))
                     for role in policy.roles)
    _require(coverage.epoch == policy.epoch and coverage.producer == producer
             and coverage.roles == expected and coverage.window == policy.window, "coverage")
    _require((coverage.lost, coverage.drop, coverage.refusal, coverage.residual) == (0, 0, 0, 0), "coverage")
    count = len(events)
    expected_range = (1, count + 1) if count else (None, None)
    _require(coverage.count == count and (coverage.first_seq, coverage.next_seq) == expected_range, "sequence")
    _require(all(event.sequence == number and event.epoch == policy.epoch
                 for number, event in enumerate(events, 1)), "sequence")


def _containment(policy, proofs, roles):
    _require(len(proofs) == len(roles), "containment")
    _unique((proof.actor for proof in proofs), "containment")
    for proof in proofs:
        role = roles.get(proof.actor)
        _require(role is not None and proof.epoch == policy.epoch and proof.pin == role.containment
                 and proof.window == policy.window and proof.enabled == role.enabled
                 and proof.readback_sha256 == proof.pin.policy_sha256 and proof.starting == role.starting, "containment")


def _census(records, roles):
    _require(len(records) == len(roles), "inventory")
    _unique((record.actor for record in records), "inventory")
    result = {}
    for record in records:
        _require(record.actor in roles and all(_descriptor_valid(fd) for fd in record.sockets), "inventory")
        _unique((fd.number for fd in record.sockets), "inventory")
        result[record.actor] = {fd.number: fd for fd in record.sockets}
    return result


@dataclass(slots=True)
class _OwnedFd:
    opened: int
    closed: int
    states: list[tuple[int, SocketFd]]
    introduction: str
    close_event: SocketEventV1 | None = None

    @property
    def explicit_close(self):
        return self.close_event is not None

    def state_at(self, span):
        """Accept a state only when it is stable throughout the observation."""
        end = self.closed
        for start, descriptor in reversed(self.states):
            if start < span.first <= span.last < end:
                return descriptor
            end = start
        raise ClosureRefused("ownership")


class _Inventory:
    def __init__(self, roles, starting, final, unix_accept=None):
        self._roles = roles
        self._unix_accept = unix_accept
        self.control_accept = None
        self.tcp_accepts = {}
        self._final = final
        self._active = {actor: {} for actor in roles}
        self._history = {}
        self._sockets = {}
        self._cookies = set()
        self._inodes = set()
        self._retired = set()
        self.transfers = []
        self.enqueues = {}
        self._pending_rights = {}
        for actor, descriptors in starting.items():
            for descriptor in descriptors.values():
                self._introduce(descriptor, allow_existing=True)
                self._open(actor, descriptor, roles[actor].lifetime.first, "starting")

    def _introduce(self, descriptor, *, allow_existing=False):
        socket = descriptor.socket
        signature = descriptor.category, descriptor.protocol, descriptor.local, descriptor.remote
        if socket in self._sockets:
            _require(allow_existing and self._sockets[socket] == signature, "inventory")
            return
        # Distinct sockets may cross namespaces, but a repeated identity in
        # this bounded capture window is not safe to reconcile.
        cookie = socket.cookie
        inode = socket.inode
        _require(cookie not in self._cookies and inode not in self._inodes, "inventory")
        self._cookies.add(cookie)
        self._inodes.add(inode)
        self._sockets[socket] = signature

    def _open(self, actor, descriptor, at, action):
        _require(descriptor.number not in self._active[actor], "inventory")
        entry = _OwnedFd(at, self._roles[actor].lifetime.last, [(at, descriptor)], action)
        self._active[actor][descriptor.number] = entry
        self._history.setdefault((actor, descriptor.number), []).append(entry)

    def _fd(self, actor, number, at):
        pending = self._active.get(actor, {}).get(number)
        _require(pending is not None and pending.opened < at < pending.closed, "inventory")
        return pending.states[-1][1]

    def _retire(self, event, role):
        _require(event.at == role.lifetime.last and event.descriptor is None
                 and event.origin is None and event.handoff is None and event.invocation is None
                 and event.control is None, "inventory")
        actual = {number: entry.states[-1][1] for number, entry in self._active[event.actor].items()}
        _require(actual == self._final[event.actor] and (not actual or role.retirement_closes), "inventory")
        self._active[event.actor].clear()
        self._retired.add(event.actor)

    def _copy(self, event, descriptor):
        origin = self._fd(event.origin.actor, event.origin.number, event.at)
        _require(_same_socket(origin, descriptor), "inventory")
        if event.action == "transfer":
            _require(event.handoff is not None, "inventory")
            self.transfers.append(event)
        self._open(event.actor, descriptor, event.at, event.action)

    def _control_fd(self, event):
        control = event.control
        _require(control.category == _CONTROL and self._fd(event.actor, control.number, event.at) == control,
                 "inventory")

    def _enqueue_rights(self, event, descriptor):
        self._control_fd(event)
        _require(self._fd(event.actor, descriptor.number, event.at) == descriptor
                 and event.handoff not in self.enqueues, "inventory")
        self.enqueues[event.handoff] = event
        self._pending_rights[event.handoff] = event

    def _install_rights(self, event, descriptor):
        self._control_fd(event)
        enqueued = self._pending_rights.pop(event.handoff, None)
        # SCM_RIGHTS retains the socket while queued, independent of the
        # sender's descriptor lifetime. Receiver ownership starts here.
        _require(enqueued is not None and enqueued.at < event.at
                 and event.origin == FdOrigin(enqueued.actor, enqueued.descriptor.number)
                 and event.invocation == enqueued.invocation
                 and _same_socket(enqueued.descriptor, descriptor), "inventory")
        self.transfers.append(event)
        self._open(event.actor, descriptor, event.at, event.action)

    def _accept(self, event, descriptor):
        listener = self._fd(event.origin.actor, event.origin.number, event.at)
        if self._unix_accept is not None and descriptor.category == _CONTROL:
            _require(self.control_accept is None
                     and (event.actor, listener, descriptor) == self._unix_accept, "inventory")
            self.control_accept = event
        else:
            self._accept_addressed(event, descriptor, listener)
            if self._unix_accept is not None and descriptor.category == _TCP:
                self.tcp_accepts[descriptor.socket] = (event.actor, listener)
        self._introduce(descriptor)
        self._open(event.actor, descriptor, event.at, event.action)

    def _accept_addressed(self, event, descriptor, listener):
        _require(event.origin.actor == event.actor and listener.category == descriptor.category
                 and listener.protocol == descriptor.protocol and listener.local == descriptor.local and listener.remote is None
                 and descriptor.local is not None and descriptor.remote is not None
                 and listener.socket.netns == descriptor.socket.netns, "inventory")

    def _assign(self, event, descriptor):
        previous = self._fd(event.actor, descriptor.number, event.at)
        if self._unix_accept is None or descriptor.category != _CONTROL:
            _require(previous != descriptor, "inventory")
        _require(previous.socket == descriptor.socket and previous.category == descriptor.category
                 and previous.protocol == descriptor.protocol
                 and (previous.local is None or previous.local == descriptor.local)
                 and (previous.remote is None or previous.remote == descriptor.remote), "inventory")
        updated = descriptor.category, descriptor.protocol, descriptor.local, descriptor.remote
        for descriptors in self._active.values():
            for fd, entry in descriptors.items():
                current = entry.states[-1][1]
                if current.socket == descriptor.socket:
                    _require(entry.opened < event.at, "inventory")
                    entry.states.append((event.at, SocketFd(fd, descriptor.socket, *updated)))
        self._sockets[descriptor.socket] = updated

    def apply(self, event):
        role = self._roles.get(event.actor)
        _require(role is not None and event.actor not in self._retired, "inventory")
        if event.action == "retire":
            self._retire(event, role)
            return
        descriptor = event.descriptor
        _require(role.lifetime.first < event.at < role.lifetime.last
                 and descriptor is not None and _descriptor_valid(descriptor), "inventory")
        origin = event.origin.actor if event.origin is not None else None
        carries_rights = event.action in _RIGHTS_ACTIONS
        _require(LifecycleRule(event.action, descriptor.category, origin) in role.dynamic
                 and (event.handoff is not None) == (carries_rights or event.action == "transfer")
                 and (event.invocation is not None) == carries_rights
                 and (event.control is not None) == carries_rights, "inventory")
        if event.action in {"create", "accept"}:
            _require(descriptor.socket.netns == event.actor.netns, "inventory")
            if event.action == "accept":
                self._accept(event, descriptor)
            else:
                self._introduce(descriptor)
                self._open(event.actor, descriptor, event.at, event.action)
        elif event.action == _ENQUEUE:
            self._enqueue_rights(event, descriptor)
        elif event.action == _INSTALL:
            self._install_rights(event, descriptor)
        elif event.action in {"inherit", "duplicate", "transfer"}:
            self._copy(event, descriptor)
        elif event.action == "assign":
            self._assign(event, descriptor)
        else:
            _require(self._fd(event.actor, descriptor.number, event.at) == descriptor, "inventory")
            entry = self._active[event.actor].pop(descriptor.number)
            entry.closed = event.at
            entry.close_event = event

    def finish(self):
        _require(self._retired == self._roles.keys() and not self._pending_rights, "inventory")
        _unique((event.handoff for event in self.transfers), "inventory")
        _unique((event.invocation for event in self.enqueues.values()), "inventory")

    def owned(self, actor, number, socket, span):
        for entry in self._history.get((actor, number), ()):
            if (entry.opened < span.first <= span.last < entry.closed
                    and entry.states[0][1].socket == socket):
                return entry
        raise ClosureRefused("ownership")

    def single_flow_close(self, capture):
        owner = capture.owner
        fd = owner.descriptor
        entry = self.owned(owner.actor, fd.number, fd.socket, capture.frame.captured)
        history = self._history[(owner.actor, fd.number)]
        close = entry.close_event
        _require(len(history) == 1 and close is not None and close.action == "close"
                 and close.actor == owner.actor and close.descriptor == fd and close.at == entry.closed, "frame")
        return close

    def covers_only(self, sockets):
        return self._sockets.keys() == set(sockets)

    def sole_holder(self, socket, actor, number):
        owners = [(holder, fd) for (holder, fd), entries in self._history.items()
                  for entry in entries if entry.states[0][1].socket == socket]
        return owners == [(actor, number)]

    def owners(self, socket):
        return tuple(entry for entries in self._history.values() for entry in entries
                     if entry.states[0][1].socket == socket)


def _same_socket(left, right):
    return (left.socket, left.category, left.protocol, left.local, left.remote) == (
        right.socket, right.category, right.protocol, right.local, right.remote,
    )


def _inventory(batch, policy, roles, stock, unix_accept=None):
    inventory = batch.inventory
    _coverage(policy, inventory.coverage, policy.inventory, inventory.events)
    starting = _census(inventory.starting, roles)
    final = _census(inventory.final, roles)
    _require(all(starting[actor] == {fd.number: fd for fd in role.starting}
                 for actor, role in roles.items()), "inventory")
    timeline = _Inventory(roles, starting, final, unix_accept)
    previous = policy.window.first
    stock_exit = batch.clocks.stock_exit
    for event in inventory.events:
        _require(previous < event.at < policy.window.last, "inventory")
        if stock_exit is not None and event.at >= stock_exit.clock.monotonic_ns:
            # Retirement may coincide with exit or document an empty census later.
            if event.actor == stock:
                _require(event.action == "retire" and (
                    event.at == stock_exit.clock.monotonic_ns or not final[stock]), "timing")
            _require(event.origin is None or event.origin.actor != stock, "timing")
        timeline.apply(event)
        previous = event.at
    timeline.finish()
    return timeline


def _event_timing(site, roles):
    role = roles.get(site.actor)
    _require(role is not None and site.fd >= 0 and _socket_valid(site.socket)
             and _span(site.entry) and _span(site.exit) and site.entry.last < site.exit.first, "timing")
    full = Span(site.entry.first, site.exit.last)
    _require(role.lifetime.first < full.first < full.last < role.lifetime.last, "timing")
    return role, full


def _capability(role, operation, category, operations):
    _require(operation in operations and Capability(operation, category) in role.enabled, "operation")


def _result(result, errno):
    _require((result >= 0 and errno == 0) or (result == -1 and 0 < errno <= 4095), "result")


def _clock_mapping(span, bracket, offsets_seen):
    before, after = bracket.before, bracket.after
    before_rt = RealtimeInterval(before.realtime_before_ns, before.realtime_after_ns)
    after_rt = RealtimeInterval(after.realtime_before_ns, after.realtime_after_ns)
    _require(_span(span) and before.precedes(after)
             and 0 <= before.monotonic_ns < span.first <= span.last < after.monotonic_ns, "clock")
    before_offset = before_rt.earliest_ns - before.monotonic_ns, before_rt.latest_ns - before.monotonic_ns
    after_offset = after_rt.earliest_ns - after.monotonic_ns, after_rt.latest_ns - after.monotonic_ns
    _require(max(before_offset[0], after_offset[0]) <= min(before_offset[1], after_offset[1]), "clock")
    # Endpoint overlap checks continuity. The event must still cover the wider
    # envelope, including either endpoint's measurement uncertainty.
    offsets = min(before_offset[0], after_offset[0]), max(before_offset[1], after_offset[1])
    observed = bracket.realtime
    RealtimeInterval(observed.earliest_ns, observed.latest_ns)
    _require(before_rt.latest_ns < observed.earliest_ns
             <= span.first + offsets[0] <= span.last + offsets[1] <= observed.latest_ns
             < after_rt.earliest_ns, "clock")
    offsets_seen.append(offsets)
    return observed


def _attempt(attempt, clock, roles, timeline, offsets_seen):
    site = attempt.site
    role, full = _event_timing(site, roles)
    entry = timeline.owned(site.actor, site.fd, site.socket, full)
    descriptor = entry.states[0][1]
    category = descriptor.category
    _capability(role, site.operation, category, _DESTINATION)
    family = "io_uring" if site.operation.startswith("io_uring_") else "native"
    _require(attempt.category == category and attempt.protocol == descriptor.protocol
             and _endpoint_valid(attempt.destination, category)
             and attempt.syscall_family == family and site.socket.netns == site.actor.netns, "attempt")
    _result(attempt.result, attempt.errno)
    entry_clock = _clock_mapping(site.entry, clock.entry, offsets_seen)
    exit_clock = _clock_mapping(site.exit, clock.exit, offsets_seen)
    _require(entry_clock.latest_ns < exit_clock.earliest_ns, "clock")
    return entry, entry_clock, exit_clock


def _write(write, roles, timeline):
    site = write.site
    role, full = _event_timing(site, roles)
    entry = timeline.owned(site.actor, site.fd, site.socket, full)
    fd = entry.state_at(full)
    _capability(role, site.operation, fd.category, _WRITES)
    _require(fd.local == write.local and fd.remote == write.remote
             and (write.destination is None
                  or (site.operation in _DESTINATION and _endpoint_valid(write.destination, fd.category))),
             "write")
    _result(write.result, write.errno)
    _require(0 <= write.actual_written <= write.requested_len <= _PRIVATE_LIMIT
             and write.actual_written == max(0, write.result)
             and len(write.accepted) == write.actual_written, "write")


def _dual_calls(attempts, writes):
    """Require exact record pairs for invocations visible to both producers."""
    by_token = {attempt.site.invocation: attempt for attempt in attempts}
    write_tokens = set()
    for write in writes:
        operation = write.site.operation
        dual = operation == "MSG_FASTOPEN" or (write.destination is not None and operation in _DESTINATION)
        match = by_token.get(write.site.invocation)
        _require((match is not None) == dual, "invocation")
        if dual:
            _require(match.site == write.site and match.destination == write.destination
                     and (match.result, match.errno) == (write.result, write.errno), "invocation")
            write_tokens.add(write.site.invocation)
    for attempt in attempts:
        if attempt.site.operation in _WRITES:
            _require(attempt.site.invocation in write_tokens, "invocation")


def _packets(packets):
    _require(all(packet.socket.netns == packet.actor.netns for packet in packets), "packet")
    _unique((packet.socket for packet in packets), "packet")
    _unique((packet.flow_token for packet in packets), "packet")
    _unique(((packet.socket.netns, packet.local, packet.remote) for packet in packets), "packet")
    return {packet.socket: packet for packet in packets}


def _match_packet(attempt, packet, clock, entry, entry_clock, exit_clock, offsets_seen):
    site = attempt.site
    syn = packet.first_syn
    transport = entry.state_at(syn)
    _require(packet.actor == site.actor and packet.socket == site.socket
             and packet.remote == attempt.destination and packet.remote == transport.remote
             and packet.local == transport.local and transport.category == _TCP
             and transport.protocol == _IPPROTO_TCP, "packet")
    _require(site.entry.last < syn.first <= syn.last
             and syn.last - site.entry.first <= _CAPTURE_NS, "packet")
    if attempt.errno in _IN_PROGRESS:
        completed = packet.completed
        _require(completed is not None and clock.completion is not None and completed.kind in {"completion", "ingress"}
                 and (completed.actor, completed.socket, completed.flow_token)
                 == (packet.actor, packet.socket, packet.flow_token)
                 and syn.last < completed.at.first <= completed.at.last
                 and completed.at.last - site.entry.first <= _CAPTURE_NS, "packet")
        _require(entry.state_at(completed.at) == transport, "packet")
        completed_clock = _clock_mapping(completed.at, clock.completion, offsets_seen)
        _require(clock.syn.realtime.latest_ns < completed_clock.earliest_ns, "clock")
    else:
        _require(syn.last < site.exit.first and packet.completed is None and clock.completion is None, "packet")
    syn_clock = _clock_mapping(syn, clock.syn, offsets_seen)
    _require(entry_clock.latest_ns < syn_clock.earliest_ns, "clock")
    if attempt.errno not in _IN_PROGRESS:
        _require(syn_clock.latest_ns < exit_clock.earliest_ns, "clock")
    return syn_clock


def _local_failure(attempt, failure, roles):
    role = roles[attempt.site.actor]
    pin = role.containment
    _require(attempt.errno in _LOCAL_DENIAL and failure is not None
             and failure.epoch == attempt.site.epoch and failure.site == attempt.site
             and failure.producer == pin.producer and failure.policy_sha256 == pin.policy_sha256
             and failure.destination == attempt.destination and failure.errno == attempt.errno, "local-failure")


def _clock_brackets(clock):
    for call in clock.calls:
        yield call.entry
        yield call.exit
    for packet in clock.packets:
        yield packet.syn
        if packet.completion is not None:
            yield packet.completion


def _raw_attempts(batch, connect):
    if connect is None:
        return batch.attempts
    before = connect.sequence - 1
    _require(0 <= before <= len(batch.attempts), "sequence")
    return batch.attempts[:before] + (connect,) + batch.attempts[before:]


def _clock_index(policy, batch, connect=None):
    clock = batch.clocks
    _require((clock.epoch, clock.producer, clock.window) == (policy.epoch, policy.clock, policy.window)
             and (clock.stock_exit is not None) == (policy.mode == "prepared"), "clock")
    _require(all(clock.window.first <= bracket.before.monotonic_ns <= bracket.after.monotonic_ns <= clock.window.last
                 for bracket in _clock_brackets(clock)), "clock")
    call_ids = _unique((record.invocation for record in clock.calls), "clock")
    packet_ids = _unique((record.flow_token for record in clock.packets), "clock")
    expected_calls = {attempt.site.invocation for attempt in _raw_attempts(batch, connect)}
    _require(call_ids == expected_calls
             and packet_ids == {packet.flow_token for packet in batch.packets}, "clock")
    return ({record.invocation: record for record in clock.calls},
            {record.flow_token: record for record in clock.packets})


def _flow_evidence(batch, policy, roles, timeline, offsets_seen, connect=None):
    packets = _packets(batch.packets)
    call_clocks, packet_clocks = _clock_index(policy, batch, connect)
    _unique((attempt.site.invocation for attempt in _raw_attempts(batch, connect)), "invocation")
    _unique((write.site.invocation for write in batch.writes), "invocation")
    _unique((failure.site.invocation for failure in batch.local_failures), "local-failure")
    failures = {failure.site.invocation: failure for failure in batch.local_failures}
    resolved = []
    for attempt in batch.attempts:
        entry, entry_clock, exit_clock = _attempt(
            attempt, call_clocks[attempt.site.invocation], roles, timeline, offsets_seen,
        )
        packet = packets.pop(attempt.site.socket, None)
        if packet is None:
            _local_failure(attempt, failures.pop(attempt.site.invocation, None), roles)
        else:
            syn_clock = _match_packet(
                attempt, packet, packet_clocks[packet.flow_token], entry, entry_clock, exit_clock, offsets_seen,
            )
            resolved.append((attempt, packet, entry_clock, syn_clock))
    _require(not packets and not failures, "packet")
    for write in batch.writes:
        _write(write, roles, timeline)
    _dual_calls(_raw_attempts(batch, connect), batch.writes)
    return resolved, call_clocks


def _capture_transfer(evidence, policy, timeline, packet):
    accepted, owner, capture = evidence.accepted, evidence.owner, evidence.frame
    capture_pin = policy.capture
    _require(accepted.epoch == owner.epoch == policy.epoch
             and accepted.actor == capture_pin.relay and owner.actor == capture_pin.owner
             and accepted.binding == owner.binding == capture_pin.binding
             and accepted.handoff == owner.handoff and accepted.flow_token == owner.flow_token == packet.flow_token,
             "handoff")
    a_fd, o_fd = accepted.descriptor, owner.descriptor
    _require(a_fd.socket == o_fd.socket and a_fd.category == o_fd.category == _TCP
             and a_fd.protocol == o_fd.protocol == _IPPROTO_TCP
             and a_fd.local == o_fd.local == packet.remote
             and a_fd.remote == o_fd.remote == packet.local
             and a_fd.socket.netns == packet.socket.netns
             and a_fd.socket.cookie != packet.socket.cookie and a_fd.socket.inode != packet.socket.inode,
             "handoff")
    a_span, o_span = Span(accepted.at, accepted.at), Span(owner.at, owner.at)
    a_entry = timeline.owned(accepted.actor, a_fd.number, a_fd.socket, a_span)
    o_entry = timeline.owned(owner.actor, o_fd.number, o_fd.socket, o_span)
    _require(a_entry.state_at(a_span) == a_fd and o_entry.state_at(o_span) == o_fd
             and a_entry.introduction == "accept" and o_entry.introduction == _INSTALL
             and len(timeline.owners(a_fd.socket)) == 2 and packet.first_syn.last < a_entry.opened, "handoff")
    events = tuple(event for event in timeline.transfers if event.descriptor.socket == a_fd.socket)
    _require(len(events) == 1 and len(timeline.enqueues) == 1, "handoff")
    installed = events[0]
    enqueued = timeline.enqueues.get(owner.handoff)
    _require(enqueued is not None and enqueued.actor == accepted.actor and enqueued.descriptor == a_fd
             and enqueued.control == capture_pin.control.relay
             and installed.origin == FdOrigin(accepted.actor, a_fd.number)
             and installed.actor == owner.actor and installed.descriptor == o_fd
             and installed.handoff == owner.handoff and installed.control == capture_pin.control.owner
             and accepted.at < enqueued.at < installed.at == o_entry.opened < owner.at
             and a_entry.explicit_close and enqueued.at < a_entry.closed < owner.at, "handoff")
    _require(capture.owner == owner and o_entry.explicit_close and owner.at < capture.captured.first
             <= capture.captured.last < o_entry.closed
             and o_entry.state_at(capture.captured) == o_fd, "frame")
    return enqueued, a_entry.closed


def _control_write(write, actor, descriptor, operations, length, window):
    site = write.site
    _require((site.actor, site.fd, site.socket) == (actor, descriptor.number, descriptor.socket)
             and site.operation in operations and write.destination is None
             and write.actual_written == write.requested_len == length and write.errno == 0
             and _inside(Span(site.entry.first, site.exit.last), window), "control")


def _control_custody(timeline, pin, packet, accepted, dynamic=False):
    sockets = (pin.owner.socket, pin.relay.socket, packet.socket, accepted.socket)
    _unique((socket.cookie for socket in sockets), "control")
    _unique((socket.inode for socket in sockets), "control")
    introduced = ("accept", "create") if dynamic else ("starting", "starting")
    for descriptor, introduction in zip((pin.owner, pin.relay), introduced, strict=True):
        owners = timeline.owners(descriptor.socket)
        _require(len(owners) == 1, "control")
        owner = owners[0]
        _require(owner.introduction == introduction and owner.explicit_close and pin.window.last < owner.closed
                 and owner.state_at(pin.window) == descriptor, "control")


def _control_frames(writes, capture, evidence, enqueued, relay_closed):
    receipt = evidence.handoff
    pin = capture.control
    _require(len(writes) == 3 and receipt.returned == evidence.owner and receipt.control == pin
             and _inside(Span(evidence.owner.at, evidence.owner.at), pin.window), "control")
    challenge, proof, closed = writes
    _control_write(challenge, capture.owner, pin.owner, _SEND, _CONTROL_FRAME, pin.window)
    _control_write(proof, capture.relay, pin.relay, {"sendmsg"}, _CONTROL_FRAME, pin.window)
    _control_write(closed, capture.relay, pin.relay, _SEND, len(_CLOSE_RECEIPT), pin.window)
    rights = AncillaryV1("SOL_SOCKET", "SCM_RIGHTS", (evidence.accepted.descriptor,))
    _require(not challenge.ancillary and proof.ancillary == (rights,) and not closed.ancillary, "control")
    _require(receipt.invocations == (challenge.site.invocation, proof.site.invocation, closed.site.invocation)
             and enqueued.invocation == proof.site.invocation, "control")
    _require(challenge.site.exit.last < proof.site.entry.first
             and evidence.accepted.at < proof.site.entry.first
             and proof.site.entry.last < enqueued.at < proof.site.exit.first
             and proof.site.exit.last < relay_closed < closed.site.entry.first
             and closed.site.exit.last < evidence.owner.at, "control")
    _require(sha256(challenge.accepted).hexdigest() == receipt.challenge_sha256
             and sha256(proof.accepted).hexdigest() == receipt.proof_sha256
             and closed.accepted == _CLOSE_RECEIPT, "control")


def _stock_exit(exit_proof, stock, lifetime, resolved, offsets_seen):
    stock_exit = exit_proof.clock.monotonic_ns
    exit_clock = RealtimeInterval(exit_proof.clock.realtime_before_ns, exit_proof.clock.realtime_after_ns)
    _require(exit_proof.stock == stock and lifetime.first < stock_exit <= lifetime.last, "timing")
    offsets_seen.append((exit_clock.earliest_ns - stock_exit, exit_clock.latest_ns - stock_exit))
    _require(all(attempt.site.exit.last < stock_exit and packet.first_syn.last < stock_exit
                 and (packet.completed is None or packet.completed.at.last < stock_exit)
                 for attempt, packet, _, _ in resolved), "timing")
    return stock_exit


def _capture_bytes(batch, policy, stock, stock_exit, timeline, resolved, projections, dynamic):
    evidence = batch.capture
    _require(evidence is not None, "frame")
    ingress = evidence.ingress
    worker, control = _split_writes(policy, batch.writes)
    _require(ingress.pins == policy.pins and ingress.binding == policy.capture.binding
             and ingress.authenticated and worker, "frame")
    pairs = tuple((packet, projected) for (_, packet, _, _), projected in zip(resolved, projections, strict=True)
                  if packet.flow_token == ingress.flow_token and projected.transport == ingress.transport)
    _require(len(pairs) == 1, "frame")
    packet, _ = pairs[0]
    enqueued, relay_closed = _capture_transfer(evidence, policy, timeline, packet)
    _control_custody(timeline, policy.capture.control, packet, evidence.accepted.descriptor, dynamic)
    _control_frames(control, policy.capture, evidence, enqueued, relay_closed)
    frame = ingress.head + ingress.body
    _require(evidence.frame.length == len(frame) and evidence.frame.sha256 == sha256(frame).hexdigest(), "frame")
    previous = packet.first_syn.last
    for write in worker:
        site = write.site
        _require(not write.ancillary and site.actor == stock and site.socket == packet.socket
                 and write.local == packet.local and write.remote == packet.remote and write.destination is None
                 and write.actual_written == write.requested_len > 0 and write.errno == 0
                 and previous < site.entry.first <= site.exit.last < stock_exit
                 and site.exit.last < evidence.frame.captured.last, "write")
        previous = site.exit.last
    _require(b"".join(write.accepted for write in worker) == frame, "frame")


def _prepared(batch, policy, stock, roles, timeline, resolved, offsets_seen, *, dynamic=False,
              expected_flows=EXPECTED_FLOWS):
    _require(len(batch.attempts) == len(resolved) == expected_flows, "prepared")
    projections = []
    for attempt, packet, entry_clock, syn_clock in resolved:
        _require(attempt.site.actor == stock and attempt.site.operation == "connect" and attempt.category == _TCP
                 and attempt.protocol == _IPPROTO_TCP
                 and attempt.destination == _CAPTURE_ENDPOINT
                 and (attempt.result == 0 or attempt.errno in _IN_PROGRESS)
                 and packet.socket.netns == stock.netns and packet.remote == _CAPTURE_ENDPOINT
                 and _loopback(packet.local) and packet.local.port != CAPTURE_PORT, "prepared")
        transport = TransportIdentity(stock.netns, _LISTENER, (packet.local.address, packet.local.port))
        projections.append(DestinationAttempt(policy.pins.stock, transport, entry_clock, syn_clock, packet.flow_token))
    exited = _stock_exit(batch.clocks.stock_exit, policy.pins.stock, roles[stock].lifetime, resolved, offsets_seen)
    _capture_bytes(batch, policy, stock, exited, timeline, resolved, projections, dynamic)
    return tuple(projections)


def _calibrate(batch, policy, resolved):
    expected = policy.calibration
    _require(len(batch.attempts) == len(expected.actors) and not batch.writes and batch.capture is None,
             "calibration")
    _require(_unique((attempt.site.actor for attempt in batch.attempts), "calibration") == set(expected.actors),
             "calibration")
    _require(all(_loopback(packet.local) and packet.local.port != expected.target.port
                 for _, packet, _, _ in resolved), "calibration")
    with_syn = {attempt.site.invocation for attempt, _, _, _ in resolved}
    for attempt in batch.attempts:
        expected_errors = {ECONNREFUSED} if attempt.site.invocation in with_syn else _LOCAL_DENIAL
        _require(attempt.site.operation == "connect" and attempt.category == _TCP
                 and attempt.protocol == _IPPROTO_TCP
                 and attempt.destination == expected.target and attempt.errno in expected_errors, "calibration")


def reconcile(policy: MonitorPolicyV1, batch: ObservationBatchV1) -> AttemptClosureV1:
    """Return redacted synthetic closure or raise a fixed-code ClosureRefused."""
    try:
        _cap_inputs(policy, batch)
        _check_shape(policy, MonitorPolicyV1)
        _check_shape(batch, ObservationBatchV1)
    except AttributeError:
        raise ClosureRefused("shape") from None
    _cap_write_slices(policy, batch.writes)
    metadata = _encoded((policy, batch))
    try:
        return _reconcile(policy, batch, metadata)
    except WitnessError:
        raise ClosureRefused("clock") from None


def _reconcile(policy, batch, metadata):
    roles, stock = _policy_roles(policy)
    _containment(policy, batch.containment, roles)
    _coverage(policy, batch.attempt_coverage, policy.attempts, batch.attempts, _DESTINATION)
    _coverage(policy, batch.write_coverage, policy.writes, batch.writes, _WRITES)
    _coverage(policy, batch.packet_coverage, policy.packets, batch.packets)
    _coverage(policy, batch.peer.coverage, policy.peer, ())
    _require(batch.peer.target == policy.peer_target and batch.peer.bytes_seen == 0, "peer")
    timeline = _inventory(batch, policy, roles, stock)
    offsets_seen = []
    resolved, _ = _flow_evidence(batch, policy, roles, timeline, offsets_seen)
    if policy.mode == "calibration":
        _calibrate(batch, policy, resolved)
        ledger = None
    elif policy.mode == "discovery":
        _require(not batch.attempts and not batch.writes and batch.capture is None, "discovery")
        ledger = ScopedLedger(policy.pins, (), 0, batch.peer.bytes_seen, 0, True)
    else:
        attempts = _prepared(batch, policy, stock, roles, timeline, resolved, offsets_seen)
        ledger = ScopedLedger(policy.pins, attempts, 0, batch.peer.bytes_seen, 0, True)
    _require(not offsets_seen or max(low for low, _ in offsets_seen) <= min(high for _, high in offsets_seen),
             "clock")
    return AttemptClosureV1(
        policy.epoch, policy.mode, _receipt(batch.attempts), _receipt(batch.writes),
        _receipt(batch.inventory, count=len(batch.inventory.events)), _receipt(batch.packets),
        sha256(metadata).hexdigest(), ledger,
    )


def _canonical_owner_path(path):
    if not (2 <= len(path) <= 108 and path.startswith(b"/") and path.endswith(b"/owner.sock\x00")):
        return False
    parts = path[1:-1].split(b"/")
    return len(parts) >= 2 and all(part and part not in {b".", b".."} and b"\x00" not in part for part in parts)


def _mcs(label):
    match = _SELINUX_CONTEXT.fullmatch(label) if len(label) <= 255 else None
    _require(match is not None, "unix-labels")
    low, high = map(int, match.groups())
    _require(low < high <= 1023, "unix-labels")
    return {low, high}


def _valid_vfs(identity):
    return 0 <= identity.major < 2**12 and 0 <= identity.minor < 2**20 and identity.inode > 0


def _dynamic_control_pin(capture, dynamic):
    listener, mount = dynamic.listener, dynamic.mount
    sockets = (listener, capture.control.owner, capture.control.relay)
    owners = (capture.owner, capture.owner, capture.relay)
    for fd, owner in zip(sockets, owners, strict=True):
        # Refuse socket inode values that cannot be matched without truncation
        # to the kernel UNIX peer diagnostic field used by this evidence contract.
        _require(_descriptor_valid(fd) and fd.category == _CONTROL and fd.protocol == 0
                 and fd.local is None and fd.remote is None and fd.socket.netns == owner.netns
                 and fd.socket.inode < 2**32, "unix-policy")
    _require(_canonical_owner_path(dynamic.owner_path)
             and _valid_vfs(mount.owner_parent) and _valid_vfs(mount.socket_file)
             and mount.socket_file.inode < 2**32 and mount.owner_parent != mount.socket_file
             and mount.owner_mount_id > 0 and mount.relay_mount_id > 0
             and mount.owner_mount_id != mount.relay_mount_id, "unix-policy")
    labels = dynamic.labels
    categories = _mcs(labels.relay_process)
    _require(categories == _mcs(labels.relay_mount) == _mcs(labels.owner_peer)
             and categories.isdisjoint(_mcs(dynamic.stock_label)), "unix-labels")


def _unix_attempt(connect, clock, capture, timeline, roles, offsets_seen):
    site = connect.site
    relay_fd = capture.control.relay
    relay_role, full = _event_timing(site, roles)
    _require((site.actor, site.fd, site.socket) == (capture.relay, relay_fd.number, relay_fd.socket)
             and site.operation == "connect" and connect.syscall_family == "native"
             and connect.category == _CONTROL and connect.protocol == 0
             and (connect.sun_path, connect.addrlen) == (_RELAY_PATH, _RELAY_ADDRLEN)
             and (connect.result, connect.errno) == (0, 0), "unix-connect")
    _capability(relay_role, site.operation, _CONTROL, _DESTINATION)
    owned = timeline.owned(site.actor, site.fd, site.socket, full)
    _require(owned.state_at(full) == relay_fd and owned.introduction == "create", "unix-connect")
    entry = _clock_mapping(site.entry, clock.entry, offsets_seen)
    exit_time = _clock_mapping(site.exit, clock.exit, offsets_seen)
    _require(entry.latest_ns < exit_time.earliest_ns, "clock")
    return owned


def _unix_inventory_events(events, capture, listener):
    """The common inventory tracks descriptor identity; UNIX addresses stay in V2."""
    pin = capture.control
    expected = {
        (capture.relay, "create", pin.relay), (capture.relay, "assign", pin.relay),
        (capture.relay, "close", pin.relay), (capture.owner, "accept", pin.owner),
        (capture.owner, "close", pin.owner), (capture.owner, "close", listener),
    }
    actual = _unique(
        ((event.actor, event.action, event.descriptor) for event in events
         if event.descriptor is not None and event.descriptor.category.family == _UNIX),
        "unix-inventory",
    )
    _require(actual == expected, "unix-inventory")


def _unix_paths(custody, dynamic, capture, timeline, listener, connector, challenge):
    path = dynamic.owner_path
    mount = dynamic.mount
    retire = custody.retirement
    accepted = timeline.control_accept.at
    expected_diagnostic = UnixDiagnosticVfs(
        (mount.socket_file.major << 20) | mount.socket_file.minor, mount.socket_file.inode,
    )
    for readback in (custody.before, custody.during, custody.before_unlink):
        at = Span(readback.at, readback.at)
        expected_listener = UnixFdState(dynamic.listener, path, None)
        _require(readback.owner == capture.owner and readback.relay == capture.relay
                 and readback.mount == mount
                 and readback.owner_file == readback.relay_file == mount.socket_file
                 and readback.bound_vfs == expected_diagnostic
                 and readback.owner_path == path and readback.relay_path == _RELAY_PATH
                 and readback.mount_label == dynamic.labels.relay_mount
                 and readback.listener == expected_listener and listener.state_at(at) == dynamic.listener,
                 "unix-path")
        _require((readback.parent_uid, readback.socket_uid) == (capture.owner.uid, capture.owner.uid)
                 and readback.parent_mode == S_IFDIR | 0o700
                 and readback.socket_mode == readback.relay_mode == S_IFSOCK | 0o600
                 and readback.socket_nlink == 1
                 and readback.parent_nofollow and readback.no_other_writer and readback.single_file_mount
                 and set(readback.restrictions) == {"ro", "nosuid", "nodev", "noexec"}, "unix-path")
    _require(custody.before.at < connector.entry.first
             and max(accepted, connector.exit.last) < custody.during.at <= custody.peer.at < custody.before_unlink.at
             < retire.unlinked_at < listener.closed < challenge, "unix-path-time")
    _require(retire.parent == mount.owner_parent and retire.owner_mount_id == mount.owner_mount_id
             and retire.removed == mount.socket_file and retire.absent, "unix-retirement")


def _unix_peer(custody, dynamic, capture, timeline, listener, client, challenge):
    credentials = capture.control.relay_credentials
    owner_fd, relay_fd = capture.control.owner, capture.control.relay
    peers = custody.peer
    at = Span(peers.at, peers.at)
    owner = timeline.owned(capture.owner, owner_fd.number, owner_fd.socket, at)
    _require(owner.state_at(at) == owner_fd and client.state_at(at) == relay_fd, "unix-peer")
    _require(peers.owner == capture.owner and peers.relay == capture.relay
             and peers.owner_fd == UnixFdState(owner_fd, dynamic.owner_path, None)
             and peers.relay_fd == UnixFdState(relay_fd, None, dynamic.owner_path)
             and peers.owner_peer == relay_fd.socket and peers.relay_peer == owner_fd.socket
             and peers.relay_credentials == credentials and peers.labels == dynamic.labels, "unix-peer")
    initialized = custody.client_before
    initial = Span(initialized.at, initialized.at)
    _require(initialized.relay == capture.relay and initialized.state == UnixFdState(relay_fd, None, None)
             and client.state_at(initial) == relay_fd, "unix-client")
    assigned, _ = client.states[-1]
    _require(len(client.states) == 2 and assigned < peers.at < challenge, "unix-peer-time")
    _require(listener.introduction == "starting" and listener.explicit_close
             and len(timeline.owners(dynamic.listener.socket)) == 1, "unix-retirement")
    return assigned


def _live_stock_control(common, observed, role, readback, label):
    exit_proof = observed.clocks.stock_exit
    _require(exit_proof is not None and exit_proof.stock == common.pins.stock
             and role.lifetime.first < readback.at < exit_proof.clock.monotonic_ns <= role.lifetime.last,
             "stock-control-time")
    _require(readback.stock == role.actor and readback.label == label
             and not readback.has_socket_mount and not readback.has_control_fd, "stock-control")


def _dynamic_custody(policy, batch, stock_role, relay_role, timeline, client):
    capture = policy.common.capture
    dynamic, custody = policy.control, batch.custody
    _require((custody.epoch, custody.window, custody.producer)
             == (policy.common.epoch, policy.common.window, dynamic.producer), "unix-custody")
    _live_stock_control(policy.common, batch.common, stock_role, custody.stock, dynamic.stock_label)
    # The held listener proves the owner's view. Each readback also needs a live relay mount view.
    relay_lifetime = relay_role.lifetime
    _require(all(relay_lifetime.first < readback.at < relay_lifetime.last
                 for readback in (custody.before, custody.during, custody.before_unlink)), "unix-path-time")
    _require(timeline.control_accept is not None, "unix-inventory")
    listener, = timeline.owners(dynamic.listener.socket)
    tcp_accept = batch.common.capture.accepted
    _, control = _split_writes(policy.common, batch.common.writes)
    _require(len(control) == 3, "control")
    site = batch.connect.site
    window = capture.control.window
    accepted_at = timeline.control_accept.at
    _require(timeline.control_accept.origin == FdOrigin(capture.owner, dynamic.listener.number), "unix-inventory")
    tcp_entry = timeline.owned(tcp_accept.actor, tcp_accept.descriptor.number, tcp_accept.descriptor.socket,
                               Span(tcp_accept.at, tcp_accept.at))
    assigned = _unix_peer(custody, dynamic, capture, timeline, listener, client, window.first)
    _require(tcp_entry.opened < client.opened < custody.client_before.at < site.entry.first
             and site.entry.last < accepted_at
             and site.exit.last < assigned and max(accepted_at, assigned) < custody.peer.at, "unix-connect-time")
    _unix_paths(custody, dynamic, capture, timeline, listener, site, window.first)
    lifetime = max(role.lifetime.last for role in policy.common.roles)
    _require(lifetime < custody.retirement.absent_at < custody.window.last, "unix-retirement")


def _check_dynamic_inputs(policy, batch, *, single_flow=False):
    try:
        _require(type(policy) is DynamicPolicyV2 and type(batch) is DynamicBatchV2, "shape")
        _cap_inputs(policy.common, batch.common)
        if single_flow:
            _cap_single_frame(policy.common, batch.common)
        _check_shape(policy, DynamicPolicyV2)
        _check_shape(batch, DynamicBatchV2)
        if single_flow:
            _require(type(batch.common.clocks.stock_exit) is StockExit, "stock-control-time")
    except AttributeError:
        raise ClosureRefused("shape") from None
    _require((policy.schema, policy.mode) == (batch.schema, batch.mode) == (_DYNAMIC_SCHEMA, _DYNAMIC_MODE)
             and policy.common.mode == "prepared" and batch.common.capture is not None, "schema")
    if not single_flow:
        _cap_write_slices(policy.common, batch.common.writes)


def reconcile_dynamic_prepared(policy: DynamicPolicyV2, batch: DynamicBatchV2) -> AttemptClosureV2:
    """Reconcile supplied V2 evidence for one no-forward dynamic prepared fixture."""
    _check_dynamic_inputs(policy, batch)
    try:
        closure, _ = _reconcile_dynamic(policy, batch, expected_flows=EXPECTED_FLOWS)
    except WitnessError:
        raise ClosureRefused("clock") from None
    return closure


def _check_single_flow_inputs(policy: DynamicPolicyV2, batch: DynamicBatchV2):
    """Check the private frame and write caps before any decoder or payload join."""
    _check_dynamic_inputs(policy, batch, single_flow=True)


def _reconcile_dynamic_single_flow(policy: DynamicPolicyV2, batch: DynamicBatchV2) -> _SingleFlowClosure:
    _check_single_flow_inputs(policy, batch)
    try:
        closure, timeline = _reconcile_dynamic(policy, batch, expected_flows=1)
    except WitnessError:
        raise ClosureRefused("clock") from None
    close = timeline.single_flow_close(batch.common.capture)
    return _SingleFlowClosure(closure, closure.ledger.attempts[0], close.at, close.sequence,
                              batch.common.clocks.stock_exit)


def _dynamic_peer_counts(policy, observed, peer):
    coverage = observed.coverage
    _coverage(policy, coverage, policy.peer, ())
    _require(observed.target == policy.peer_target
             and (observed.bytes_seen, peer.attempts, peer.accepts) == (0, 0, 0)
             and (peer.producer, peer.epoch, peer.window) == (coverage.producer, coverage.epoch, coverage.window),
             "peer")


def _dynamic_socket_scope(policy, observed, timeline):
    capture = policy.common.capture
    control = capture.control
    original = observed.capture.accepted.descriptor.socket
    accepted_from = timeline.tcp_accepts.get(original)
    _require(accepted_from is not None and len(timeline.tcp_accepts) == 1, "inventory")
    relay, listener = accepted_from
    _require(relay == capture.relay and timeline.sole_holder(listener.socket, relay, listener.number), "inventory")
    _require(all(timeline.sole_holder(site.socket, site.actor, site.fd)
                 for site in (attempt.site for attempt in observed.attempts)), "inventory")
    # The original accepted TCP socket's sole relay-to-owner transfer is
    # checked separately by _capture_transfer.
    sockets = (
        policy.control.listener.socket, control.owner.socket, control.relay.socket,
        original, listener.socket, *(packet.socket for packet in observed.packets),
    )
    _distinct(sockets, "inventory")
    _require(timeline.covers_only(sockets), "inventory")


def _reconcile_dynamic(policy, batch, *, expected_flows):
    common, observed = policy.common, batch.common
    roles, stock = _policy_roles(common, policy.control)
    _containment(common, observed.containment, roles)
    attempts = _raw_attempts(observed, batch.connect)
    _require(len(attempts) == expected_flows + 1 and not observed.local_failures, "unix-connect")
    _coverage(common, observed.attempt_coverage, common.attempts, attempts, _DESTINATION)
    _coverage(common, observed.write_coverage, common.writes, observed.writes, _WRITES)
    _coverage(common, observed.packet_coverage, common.packets, observed.packets)
    _dynamic_peer_counts(common, observed.peer, batch.peer)
    capture = common.capture
    _unix_inventory_events(observed.inventory.events, capture, policy.control.listener)
    unix_accept = (capture.owner, policy.control.listener, capture.control.owner)
    timeline = _inventory(observed, common, roles, stock, unix_accept)
    offsets = []
    resolved, calls = _flow_evidence(observed, common, roles, timeline, offsets, batch.connect)
    client = _unix_attempt(batch.connect, calls[batch.connect.site.invocation], capture, timeline, roles, offsets)
    _dynamic_socket_scope(policy, observed, timeline)
    _dynamic_custody(policy, batch, roles[stock], roles[capture.relay], timeline, client)
    projections = _prepared(observed, common, stock, roles, timeline, resolved, offsets,
                            dynamic=True, expected_flows=expected_flows)
    _require(max(low for low, _ in offsets) <= min(high for _, high in offsets), "clock")
    closure = AttemptClosureV2(
        policy.schema, policy.mode, common.epoch, _receipt(attempts), _receipt(observed.writes),
        _receipt(observed.inventory, count=len(observed.inventory.events)), _receipt(observed.packets),
        sha256(_encoded(batch.custody)).hexdigest(), sha256(_encoded(observed.clocks)).hexdigest(),
        sha256(_encoded((policy, batch))).hexdigest(), ScopedLedger(common.pins, projections, 0, 0, 0, True),
    )
    return closure, timeline
