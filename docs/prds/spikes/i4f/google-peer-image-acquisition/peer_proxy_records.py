"""Validate proxy pipe lines against the supervisor's expected incarnation.

The supervisor must bind the pipe to its exact process, bound frame
collection, enforce record order and
EOF, and require verified process exit zero and cgroup closure before accepting
a terminal outcome.
"""

from dataclasses import dataclass
import json

from peer_acquisition_firewall import _MAX_UID
from peer_acquisition_plan import AcquisitionPlan, _SHA256
from peer_origin_server import LOOPBACK_ADDRESS, ServeOutcome
from peer_proxy_entry import (
    _GENERATION,
    _MAX_RECORD_BYTES,
    _OUTCOME_FIELDS,
    _PURPOSE_LIMITS,
    _SCHEMA,
    _outcome_record,
)


class ProxyRecordError(ValueError):
    """A pipe frame did not match the closed proxy process protocol."""


_ENVELOPE = frozenset({"schema", "event", "plan_sha256", "generation", "purpose"})
_READY = _ENVELOPE | {"address", "port", "proxy_uid"}
_OUTCOME = _ENVELOPE | {"outcome"}
_COUNTS = frozenset(_OUTCOME_FIELDS)


@dataclass(frozen=True, slots=True)
class ProxyRecordExpectation:
    """The independently established values for one proxy process."""

    plan_sha256: str
    generation: str
    purpose: str
    address: str
    port: int
    proxy_uid: int

    def __post_init__(self):
        if (type(self.plan_sha256) is not str or _SHA256.fullmatch(self.plan_sha256) is None
                or type(self.generation) is not str or _GENERATION.fullmatch(self.generation) is None
                or type(self.purpose) is not str or self.purpose not in _PURPOSE_LIMITS):
            raise ProxyRecordError("Invalid expected proxy record identity")
        if (type(self.address) is not str or self.address != LOOPBACK_ADDRESS
                or type(self.port) is not int or not 1024 <= self.port <= 65535
                or type(self.proxy_uid) is not int or not 1 <= self.proxy_uid <= _MAX_UID):
            raise ProxyRecordError("Invalid expected proxy endpoint or UID")

    @classmethod
    def from_plan(cls, plan: AcquisitionPlan, generation: str, purpose: str) -> "ProxyRecordExpectation":
        if type(plan) is not AcquisitionPlan:
            raise ProxyRecordError("Expected a validated acquisition plan")
        return cls(plan.sha256, generation, purpose, plan.proxy_address, plan.proxy_port, plan.proxy_uid)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ProxyRecordError("Duplicate proxy record key")
        result[key] = value
    return result


def _reject_number(_value):
    raise ProxyRecordError("Unexpected proxy record number")


def _decode_line(raw):
    if type(raw) is not bytes or not 1 <= len(raw) <= _MAX_RECORD_BYTES or not raw.endswith(b"\n"):
        raise ProxyRecordError("Expected one bounded LF-terminated proxy record")
    try:
        record = json.loads(raw[:-1].decode("ascii"), object_pairs_hook=_unique_object,
                            parse_float=_reject_number, parse_constant=_reject_number)
    except ProxyRecordError:
        raise
    except (ValueError, RecursionError):
        pass
    else:
        canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
        if canonical == raw and type(record) is dict:
            return record
    raise ProxyRecordError("Expected one canonical ASCII proxy object")


def _parse_envelope(raw, expected, event, fields):
    if type(expected) is not ProxyRecordExpectation:
        raise ProxyRecordError("Missing exact expected proxy identity")
    record = _decode_line(raw)
    if record.keys() != fields or record["schema"] != _SCHEMA or record["event"] != event:
        raise ProxyRecordError("Unexpected proxy record schema or event")
    if (record["plan_sha256"], record["generation"], record["purpose"]) != (
        expected.plan_sha256, expected.generation, expected.purpose,
    ):
        raise ProxyRecordError("Proxy record does not identify the expected process")
    return record


def parse_ready(raw: bytes, expected: ProxyRecordExpectation) -> None:
    """Require one readiness record with the expected loopback endpoint and UID."""
    record = _parse_envelope(raw, expected, "ready", _READY)
    if (type(record["port"]) is not int or type(record["proxy_uid"]) is not int
            or (record["address"], record["port"], record["proxy_uid"])
            != (expected.address, expected.port, expected.proxy_uid)):
        raise ProxyRecordError("Proxy readiness endpoint or UID differs")


def parse_outcome(raw: bytes, expected: ProxyRecordExpectation) -> ServeOutcome:
    """Return closed counts. A valid record can describe a failed operation."""
    record = _parse_envelope(raw, expected, "outcome", _OUTCOME)
    counts = record["outcome"]
    if type(counts) is not dict or counts.keys() != _COUNTS:
        raise ProxyRecordError("Unexpected proxy outcome fields")
    outcome = ServeOutcome(**counts)
    _, maximum = _PURPOSE_LIMITS[expected.purpose]
    try:
        _outcome_record(outcome, maximum)
    except ValueError as exc:
        raise ProxyRecordError("Proxy outcome counts did not reconcile") from exc
    return outcome
