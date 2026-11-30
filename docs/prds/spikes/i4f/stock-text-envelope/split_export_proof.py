"""Verify normalized stock LIST/EXPORT evidence in memory.

Expected scope, records and stream bounds come from independent control and
observation. This verifier does not acquire those pins or establish their
provenance. In particular, a digest supplied by the same evidence as its
payload cannot serve as the expected digest.

LIST and EXPORT may include other JSON fields. This verifier checks the
fields required by the reviewed capture proof and leaves the full stock
schema and treatment of unused metadata to exact-package qualification.
"""

from dataclasses import dataclass, field
from decimal import Decimal, DecimalException
from hashlib import sha256
import json
import re

from capture import CaptureError, TITLE, export_proof


_GENERATION = re.compile(r"[0-9a-f]{32}")
_SESSION_ID = re.compile(r"ses_[A-Za-z0-9]{1,64}")


class ExportProofError(ValueError):
    """Refusal with a fixed message that omits private evidence."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ExportProofError(message)


def _digest(value: bytes) -> bool:
    return type(value) is bytes and len(value) == 32


def _session_id(value: str) -> bool:
    return type(value) is str and _SESSION_ID.fullmatch(value) is not None


@dataclass(frozen=True, slots=True)
class Scope:
    """Independent source, generation, shared custody and TUI shutdown pins.

    The custody pin must cover the package's boot, namespace, mount, label
    and descriptor bindings. The shutdown pin is from the completed
    shutdown-digest EXPORT/ACK/EOF barrier.
    """

    source_sha256: bytes
    generation: str
    custody_sha256: bytes
    shutdown_sha256: bytes

    def __post_init__(self) -> None:
        _require(type(self.generation) is str and _GENERATION.fullmatch(self.generation) is not None
                 and self.generation != "0" * 32, "invalid stock generation")
        _require(all(map(_digest, (self.source_sha256, self.custody_sha256, self.shutdown_sha256))),
                 "invalid stock scope digest")


@dataclass(frozen=True, slots=True)
class StreamPin:
    length: int
    sha256: bytes

    def __post_init__(self) -> None:
        _require(type(self.length) is int and self.length >= 0 and _digest(self.sha256),
                 "invalid completed stock stream pin")


@dataclass(frozen=True, slots=True)
class RoleRecord:
    """One normalized observation, including pipe and whole-role retirement.

    The exec pin identifies the particular exec with its lifetime. The
    cgroup and task-exits pins attest the observed role-subtree identity and
    task-exit accounting, respectively. Retirement includes descendants and
    accounting for migration.
    """

    scope: Scope
    role: str
    exec_sha256: bytes
    cgroup_sha256: bytes
    task_exits_sha256: bytes
    exit_status: int
    stdout_eof: bool
    stderr_eof: bool
    tree_retired: bool
    stdout: StreamPin
    stderr: StreamPin
    export_id: str | None = field(repr=False)

    def __post_init__(self) -> None:
        _require(type(self.scope) is Scope and type(self.role) is str and self.role in ("list", "export"),
                 "invalid completed stock role")
        _require(all(map(_digest, (self.exec_sha256, self.cgroup_sha256, self.task_exits_sha256))),
                 "invalid completed stock identity pin")
        _require(type(self.exit_status) is int
                 and all(type(value) is bool for value in (self.stdout_eof, self.stderr_eof, self.tree_retired)),
                 "invalid stock retirement evidence")
        _require(type(self.stdout) is StreamPin and type(self.stderr) is StreamPin,
                 "invalid stock stream record")
        _require(self.export_id is None if self.role == "list" else _session_id(self.export_id),
                 "invalid observed stock role ID")


@dataclass(frozen=True, slots=True)
class ExpectedRole:
    """Exact independent role pin and byte caps from the reviewed package."""

    record: RoleRecord
    stdout_limit: int
    stderr_limit: int

    def __post_init__(self) -> None:
        _require(type(self.record) is RoleRecord
                 and all(type(limit) is int and limit > 0 for limit in (self.stdout_limit, self.stderr_limit)),
                 "invalid independent stock role pins")


@dataclass(frozen=True, slots=True)
class RoleEvidence:
    record: RoleRecord
    stdout: bytes = field(repr=False)
    stderr: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class SessionProof:
    session_id_sha256: str


def _checked_stream(raw: bytes, expected: StreamPin, limit: int) -> None:
    _require(type(raw) is bytes and len(raw) <= limit, "stock stream exceeded bound or was invalid")
    _require(len(raw) == expected.length and sha256(raw).digest() == expected.sha256,
             "stock stream differs from its independent pin")


def _completed_stdout(scope: Scope, role: str, expected: ExpectedRole, evidence: RoleEvidence) -> bytes:
    _require(type(scope) is Scope and type(expected) is ExpectedRole and type(evidence) is RoleEvidence
             and type(evidence.record) is RoleRecord, "missing stock role evidence")
    record = evidence.record
    _require(record.scope == scope and record.role == role, "stock role scope mismatch")
    _require(record == expected.record, "stock role record differs from its independent pin")
    _require(record.exit_status == 0 and record.stdout_eof and record.stderr_eof and record.tree_retired,
             "stock role did not close and retire successfully")
    _checked_stream(evidence.stdout, record.stdout, expected.stdout_limit)
    _checked_stream(evidence.stderr, record.stderr, expected.stderr_limit)
    return evidence.stdout


def _object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj = {}
    for key, value in pairs:
        _require(key not in obj, "duplicate stock JSON key")
        obj[key] = value
    return obj


def _invalid_constant(_value: str) -> None:
    raise ExportProofError("invalid stock JSON number")


def _json(raw: bytes) -> object:
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_object,
                          parse_float=Decimal, parse_int=Decimal, parse_constant=_invalid_constant)
    except (UnicodeError, json.JSONDecodeError, DecimalException, RecursionError):
        raise ExportProofError("invalid stock JSON document") from None


def verify_list(scope: Scope, expected: ExpectedRole, evidence: RoleEvidence) -> str:
    """Return the private ID for this generation's completed singleton LIST."""
    sessions = _json(_completed_stdout(scope, "list", expected, evidence))
    shape_error = "stock LIST did not return exactly one session"
    if not isinstance(sessions, list):
        raise ExportProofError(shape_error)
    _require(type(sessions) is list and len(sessions) == 1, shape_error)
    (session,) = sessions
    if type(session) is not dict:
        raise ExportProofError(shape_error)
    session_id = session.get("id")
    _require(_session_id(session_id), "invalid stock LIST session ID")
    return session_id


def verify_session(scope: Scope, expected_list: ExpectedRole, expected_export: ExpectedRole,
                   listed: RoleEvidence, exported: RoleEvidence) -> SessionProof:
    """Independently recheck LIST, then verify EXPORT and project only the ID digest."""
    session_id = verify_list(scope, expected_list, listed)
    raw = _completed_stdout(scope, "export", expected_export, exported)
    _require(listed.record.exec_sha256 != exported.record.exec_sha256,
             "stock LIST and EXPORT must have distinct exec identities")
    _require(exported.record.export_id == session_id, "stock EXPORT exec did not use the verified LIST ID")
    session = _json(raw)
    if type(session) is not dict:
        raise ExportProofError("invalid stock EXPORT document")
    info = session.get("info")
    if type(info) is not dict:
        raise ExportProofError("invalid stock EXPORT document")
    _require(info.get("id") == session_id, "stock EXPORT output did not match the verified LIST ID")
    _require(info.get("title") == TITLE, "stock EXPORT did not have the expected title")
    try:
        export_proof(session)
    except (CaptureError, KeyError, TypeError):
        raise ExportProofError("stock EXPORT did not prove the expected tool-free reply") from None
    return SessionProof(sha256(session_id.encode("ascii")).hexdigest())
