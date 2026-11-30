"""Pure model of the private stock bootstrap release and stock exec inputs."""

import re
from dataclasses import dataclass
from struct import Struct

_MAGIC = b"OCBOOT01"
_HEADER = Struct(">8s16sBB")
_GENERATION = re.compile(r"[0-9a-f]{32}")
_SESSION_ID = re.compile(rb"ses_[A-Za-z0-9]{1,64}")
_ROLE_BYTE = {"tui": 1, "list": 2, "export": 3}
MAX_FRAME_BYTES = _HEADER.size + 68
_MAX_MONOTONIC_NS = (1 << 64) - 1

_EXECUTABLE = b"/stock/opencode"
_WORKSPACE = b"/sandbox/construct"
_STANDALONE = (_EXECUTABLE, b"--standalone", b"session")
_STOCK_ENV = (
    b"PATH=/usr/bin:/bin",
    b"TERM=xterm-256color",
    b"LANG=C.UTF-8",
    b"OPENCODE_CONFIG_PROJECT_DISABLE=true",
    b"OPENCODE_DISABLE_MODELS_FETCH=true",
    b"OPENCODE_DISABLE_FREE_MODELS=true",
    b"OPENCODE_DISABLE_AUTOUPDATE=true",
    b"OPENCODE_DISABLE_CLAUDE_CODE=true",
    b"LD_LIBRARY_PATH=/stock/lib",
    b"HOME=/run/oc-stock/home",
    b"XDG_CONFIG_HOME=/run/oc-stock/config",
    b"XDG_DATA_HOME=/run/oc-stock/data",
    b"XDG_STATE_HOME=/run/oc-stock/state",
    b"XDG_CACHE_HOME=/run/oc-stock/cache",
    b"XDG_RUNTIME_DIR=/run/oc-stock/run",
    b"XDG_CONFIG_DIRS=/run/oc-stock/config-defaults",
    b"XDG_DATA_DIRS=/run/oc-stock/data-defaults",
    b"OPENCODE_CONFIG=/run/oc-stock-config/opencode.json",
)


class RoleFrameError(ValueError):
    """The supplied frame or expected release inputs failed validation."""


@dataclass(frozen=True, slots=True)
class StockProjection:
    argv: tuple[bytes, ...]
    env: tuple[bytes, ...]
    cwd: bytes


def _role_and_generation(role: str, generation_hex: str) -> tuple[int, bytes]:
    if type(role) is not str or role not in _ROLE_BYTE:
        raise RoleFrameError("invalid bootstrap role")
    if (type(generation_hex) is not str or _GENERATION.fullmatch(generation_hex) is None
            or generation_hex == "0" * 32):
        raise RoleFrameError("invalid bootstrap generation")
    return _ROLE_BYTE[role], bytes.fromhex(generation_hex)


def _check_session_id(role: str, session_id: bytes) -> None:
    if type(session_id) is not bytes:
        raise RoleFrameError("invalid session ID type")
    if role == "export":
        if _SESSION_ID.fullmatch(session_id) is None:
            raise RoleFrameError("invalid export session ID")
    elif session_id:
        raise RoleFrameError("unexpected session ID")


def encode(role: str, generation_hex: str, session_id: bytes = b"") -> bytes:
    """Encode one frame for the controller's one-shot writer."""
    role_byte, generation = _role_and_generation(role, generation_hex)
    _check_session_id(role, session_id)
    return _HEADER.pack(_MAGIC, generation, role_byte, len(session_id)) + session_id


def decode(
    frame: bytes,
    *,
    expected_role: str,
    expected_generation_hex: str,
    eof_observed_ns: int | None,
    deadline_ns: int,
) -> bytes:
    """Return the role's ID bytes after validating a trusted reader's observations.

    The caller supplies role and generation independently of the frame. The EOF
    timestamp models a zero-byte read after the supplied bytes, on the same
    monotonic clock as the absolute deadline. None models an absent EOF.
    """
    role_byte, generation = _role_and_generation(expected_role, expected_generation_hex)
    if (type(eof_observed_ns) is not int or type(deadline_ns) is not int
            or not 0 <= eof_observed_ns <= deadline_ns <= _MAX_MONOTONIC_NS):
        raise RoleFrameError("missing or late release EOF, or invalid deadline")
    if type(frame) is not bytes or not _HEADER.size <= len(frame) <= MAX_FRAME_BYTES:
        raise RoleFrameError("invalid release frame length")
    magic, actual_generation, actual_role, count = _HEADER.unpack_from(frame)
    if magic != _MAGIC or actual_generation != generation or actual_role != role_byte:
        raise RoleFrameError("wrong release magic, generation or role")
    if len(frame) != _HEADER.size + count:
        raise RoleFrameError("release ID count does not match frame length")
    session_id = frame[_HEADER.size:]
    _check_session_id(expected_role, session_id)
    return session_id


def project(
    frame: bytes,
    *,
    expected_role: str,
    expected_generation_hex: str,
    eof_observed_ns: int | None,
    deadline_ns: int,
) -> StockProjection:
    """Bind a validated release to the role's fixed stock argv, env and CWD."""
    session_id = decode(
        frame,
        expected_role=expected_role,
        expected_generation_hex=expected_generation_hex,
        eof_observed_ns=eof_observed_ns,
        deadline_ns=deadline_ns,
    )
    if expected_role == "tui":
        argv = (_EXECUTABLE, _WORKSPACE)
    elif expected_role == "list":
        argv = _STANDALONE + (b"list", b"--format", b"json")
    else:
        argv = _STANDALONE + (b"export", session_id)
    return StockProjection(argv, _STOCK_ENV, _WORKSPACE)
