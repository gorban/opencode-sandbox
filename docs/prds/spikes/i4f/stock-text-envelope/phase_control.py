"""Binary phase frames for the offline sealed-capture replay.

The frame checks bind bytes to an independently supplied context and turn.
They do not attest descriptor ownership or prove that an event happened.
"""

from dataclasses import dataclass
from enum import IntEnum
from struct import Struct
from typing import NoReturn
from uuid import UUID

from submit_witness import ClockSample, ClockScope, SubmitWrite, WitnessError


class ProtocolError(ValueError):
    """The phase-control evidence failed the reviewed protocol."""


class Operation(IntEnum):
    ARM = 1
    ARMED = 2
    SUBMIT = 3
    COMMITTED = 4
    EXPORT = 5
    EXPORT_ACK = 6


MAGIC = b"OCSPLIT1"
VERSION = 1
SUBMIT_BYTE = b"\r"
_HEADER = Struct(">8sBBH16s16sQQ")
_SAMPLE = Struct(">QQQ")
_SUBMIT = Struct(">16scB")
_U64_MAX = (1 << 64) - 1
_DIGEST_BYTES = 32
_BODIES = {
    Operation.ARM: 0,
    Operation.ARMED: _SAMPLE.size,
    Operation.SUBMIT: _SUBMIT.size + 2 * _SAMPLE.size,
    Operation.COMMITTED: _SAMPLE.size,
    Operation.EXPORT: _SAMPLE.size + _DIGEST_BYTES,
    Operation.EXPORT_ACK: 0,
}
MAX_FRAME_BYTES = _HEADER.size + max(_BODIES.values())


def require(condition: bool, reason: str) -> None:
    if not condition:
        refuse(reason)


def refuse(reason: str) -> NoReturn:
    raise ProtocolError(reason)


def uint64(value: int) -> bool:
    return type(value) is int and 0 <= value <= _U64_MAX


def valid_digest(value: bytes) -> bool:
    return type(value) is bytes and len(value) == _DIGEST_BYTES


def _nonzero_uuid(value: UUID) -> bool:
    return type(value) is UUID and value.int != 0


@dataclass(frozen=True, slots=True)
class Context:
    generation: UUID
    boot_id: UUID
    namespace_device: int
    namespace_inode: int
    terminal: UUID

    def __post_init__(self) -> None:
        require(all(map(_nonzero_uuid, (self.generation, self.boot_id, self.terminal))),
                "invalid control UUID")
        require(uint64(self.namespace_device) and uint64(self.namespace_inode) and self.namespace_inode != 0,
                "invalid control namespace identity")

    @property
    def clock_scope(self) -> ClockScope:
        return ClockScope(self.generation, self.boot_id, f"{self.namespace_device:016x}:{self.namespace_inode:016x}")


@dataclass(frozen=True, slots=True)
class Export:
    sample: ClockSample
    shutdown_digest: bytes


Body = ClockSample | SubmitWrite | Export | None


def frame_size(operation: Operation) -> int:
    require(type(operation) is Operation, "invalid control operation")
    return _HEADER.size + _BODIES[operation]


def _header(context: Context, operation: Operation) -> bytes:
    require(type(context) is Context, "invalid control context")
    return _HEADER.pack(MAGIC, VERSION, operation, 0, context.generation.bytes, context.boot_id.bytes,
                        context.namespace_device, context.namespace_inode)


def _encode_sample(sample: ClockSample) -> bytes:
    require(type(sample) is ClockSample, "missing control clock sample")
    fields = (sample.realtime_before_ns, sample.monotonic_ns, sample.realtime_after_ns)
    require(all(map(uint64, fields)), "invalid control clock width")
    return _SAMPLE.pack(*fields)


def _decode_sample(raw: bytes, at: int = 0) -> ClockSample:
    try:
        return ClockSample(*_SAMPLE.unpack_from(raw, at))
    except WitnessError:
        raise ProtocolError("invalid control clock bracket") from None


def _encode_submit(context: Context, write: SubmitWrite) -> bytes:
    require(type(write) is SubmitWrite and type(write.scope) is ClockScope and write.scope == context.clock_scope
            and type(write.terminal) is str and write.terminal == str(context.terminal), "wrong submit identity")
    require(type(write.payload) is bytes and write.payload == SUBMIT_BYTE
            and type(write.written) is int and write.written == 1, "invalid submit write result")
    return (_SUBMIT.pack(context.terminal.bytes, SUBMIT_BYTE, 1)
            + _encode_sample(write.before) + _encode_sample(write.after))


def _decode_submit(context: Context, raw: bytes) -> SubmitWrite:
    terminal, payload, written = _SUBMIT.unpack_from(raw)
    require(terminal == context.terminal.bytes, "wrong submit identity")
    require(payload == SUBMIT_BYTE and written == 1, "invalid submit write result")
    return SubmitWrite(context.clock_scope, str(context.terminal), payload, written,
                       _decode_sample(raw, _SUBMIT.size), _decode_sample(raw, _SUBMIT.size + _SAMPLE.size))


def _encode_body(context: Context, operation: Operation, body: Body) -> bytes:
    if operation in (Operation.ARM, Operation.EXPORT_ACK):
        require(body is None, "unexpected control body")
        return b""
    if operation in (Operation.ARMED, Operation.COMMITTED):
        return _encode_sample(body)
    if operation is Operation.SUBMIT:
        return _encode_submit(context, body)
    require(type(body) is Export and valid_digest(body.shutdown_digest), "invalid shutdown digest")
    return _encode_sample(body.sample) + body.shutdown_digest


def encode(context: Context, operation: Operation, body: Body = None) -> bytes:
    frame_size(operation)
    return _header(context, operation) + _encode_body(context, operation, body)


def decode(context: Context, operation: Operation, frame: bytes) -> Body:
    size = frame_size(operation)
    require(type(frame) is bytes and len(frame) == size, "invalid control frame length")
    require(frame[:_HEADER.size] == _header(context, operation), "wrong control header, operation or scope")
    body = frame[_HEADER.size:]
    if operation in (Operation.ARM, Operation.EXPORT_ACK):
        return None
    if operation in (Operation.ARMED, Operation.COMMITTED):
        return _decode_sample(body)
    if operation is Operation.SUBMIT:
        return _decode_submit(context, body)
    return Export(_decode_sample(body), body[_SAMPLE.size:])
