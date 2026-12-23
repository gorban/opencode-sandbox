"""Private OpenAI Full terminal frames for the offline one-flow fixture."""

from dataclasses import dataclass
from enum import IntEnum
from hashlib import sha256
from struct import Struct

from phase_control import ProtocolError, _decode_sample, _encode_sample, valid_digest
from submit_witness import ClockSample, WitnessError


class CloseError(ValueError):
    """The terminal frame or checkpoint bytes are invalid."""


class Operation(IntEnum):
    FULL_CLOSE1 = 1
    FULL_CLOSE1_ACK = 2


_MAGIC = b"OCFULCL1"
_VERSION = 1
_HEADER = Struct(">8sBBH")
_BODY_LENGTHS = {Operation.FULL_CLOSE1: 88, Operation.FULL_CLOSE1_ACK: 120}
_DIGEST_SIZE = 32
_SAMPLE_SIZE = 24
_INVALID_CLOCK_SAMPLE = "invalid terminal clock sample"
_CHECKPOINT_MAX_BYTES = 16 * 1024
_CHECKPOINT_DOMAIN = b"oc-sandbox/openai-full/checkpoint-1/v1\x00"


@dataclass(frozen=True, slots=True, repr=False)
class TerminalFrame:
    operation: Operation
    subject_digest: bytes
    sample: ClockSample
    checkpoint_digest: bytes
    close_frame_sha256: bytes | None = None

    def __repr__(self) -> str:
        return "TerminalFrame(<redacted>)"


def _header(operation: Operation) -> bytes:
    if type(operation) is not Operation:
        raise CloseError("invalid terminal operation")
    return _HEADER.pack(_MAGIC, _VERSION, operation, _BODY_LENGTHS[operation])


def encode(frame: TerminalFrame) -> bytes:
    if type(frame) is not TerminalFrame:
        raise CloseError("invalid terminal frame")
    try:
        operation = frame.operation
        header = _header(operation)
        subject = frame.subject_digest
        sample = frame.sample
        checkpoint = frame.checkpoint_digest
        close_digest = frame.close_frame_sha256
    except AttributeError:
        raise CloseError("invalid terminal frame") from None

    if not valid_digest(subject) or not valid_digest(checkpoint):
        raise CloseError("invalid terminal digest")
    if operation is Operation.FULL_CLOSE1:
        if close_digest is not None:
            raise CloseError("unexpected close frame digest")
        close_digest = b""
    elif not valid_digest(close_digest):
        raise CloseError("invalid close frame digest")

    if type(sample) is not ClockSample:
        raise CloseError(_INVALID_CLOCK_SAMPLE)
    try:
        ClockSample.__post_init__(sample)
        sample_bytes = _encode_sample(sample)
    except (AttributeError, ProtocolError, WitnessError):
        raise CloseError(_INVALID_CLOCK_SAMPLE) from None
    return header + subject + sample_bytes + checkpoint + close_digest


def decode(operation: Operation, raw: bytes) -> TerminalFrame:
    header = _header(operation)
    if type(raw) is not bytes or len(raw) != _HEADER.size + _BODY_LENGTHS[operation]:
        raise CloseError("invalid terminal frame length")
    if raw[:_HEADER.size] != header:
        raise CloseError("invalid terminal header")

    sample_start = _HEADER.size + _DIGEST_SIZE
    checkpoint_start = sample_start + _SAMPLE_SIZE
    checkpoint_end = checkpoint_start + _DIGEST_SIZE
    try:
        sample = _decode_sample(raw, sample_start)
    except ProtocolError:
        raise CloseError(_INVALID_CLOCK_SAMPLE) from None
    close_digest = raw[checkpoint_end:] if operation is Operation.FULL_CLOSE1_ACK else None
    return TerminalFrame(operation, raw[_HEADER.size:sample_start], sample,
                         raw[checkpoint_start:checkpoint_end], close_digest)


def checkpoint_digest(body: bytes) -> bytes:
    """Hash the bounded bytes of an independently canonicalized checkpoint."""
    if type(body) is not bytes or not 0 < len(body) <= _CHECKPOINT_MAX_BYTES:
        raise CloseError("invalid checkpoint body length")
    return sha256(_CHECKPOINT_DOMAIN + len(body).to_bytes(4, "big") + body).digest()
