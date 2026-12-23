"""Read one measured standalone ACP request on a private enrollment connection."""

from dataclasses import dataclass, field
import json
import re
from threading import Lock
import time

from oc_orchestrator.protocol import bad_constant, unique

from .account_binding import _valid_bearer
from .metadata_destination import (
    InferenceForwardReceipt,
    MetadataDestinationError,
    MetadataRoute,
    _remaining,
)
from .oauth_exchange import _valid_client


_HEADER_LIMIT = 8192
_HEADER_VALUE_LIMIT = 4096
_REQUEST_SECONDS = 2.5
_TRAILING_SECONDS = 0.015
_DELIMITER = b"\r\n\r\n"
_COMMON_HEADERS = frozenset({
    b"host", b"authorization", b"accept-encoding", b"connection", b"content-type",
    b"content-length", b"user-agent",
})
_TOKEN_HEADERS = _COMMON_HEADERS | {b"accept"}
_REFRESH_HEADERS = (_TOKEN_HEADERS - {b"authorization"}) | {b"x-goog-api-client"}
_INITIAL_ROUTES = frozenset({MetadataRoute.TOKEN, MetadataRoute.LOAD_CODE_ASSIST})
_LENGTH = re.compile(rb"[1-9]\d{0,4}")
_INFERENCE_LENGTH = re.compile(rb"[1-9]\d{0,5}")
_INFERENCE_ROUTES = frozenset({
    MetadataRoute.TOKEN,
    MetadataRoute.LOAD_CODE_ASSIST,
    MetadataRoute.FETCH_AVAILABLE_MODELS,
    MetadataRoute.STREAM_GENERATE_CONTENT,
})
_INFERENCE_TOP_KEYS = frozenset({"model", "project", "request"})
_INFERENCE_REQ_KEYS = frozenset({"contents", "generationConfig", "sessionId", "systemInstruction", "toolConfig"})
_INFERENCE_GEN_KEYS = frozenset({"maxOutputTokens"})
_MAX_OUTPUT_TOKENS = 65_535
_SERVER_OVERHEAD_TOKENS = 16_384
_MAX_INFERENCE_BODY = 524_288
_MAX_REFRESH_PER_PROCESS = 20
_MIN_REFRESH_INTERVAL_S = 60.0
_FORBIDDEN_BODY = (
    b'{"error":{"code":403,"message":"Inference call refused by host policy","status":"PERMISSION_DENIED"}}'
)


class MetadataIngressError(ValueError):
    """A redacted rejection of an unexpected native request."""


@dataclass(frozen=True, slots=True)
class NativeMetadataRequest:
    """Inert request fields for the controller to validate under its own fence."""

    route: MetadataRoute
    authorization: bytes | None = field(repr=False)
    body: bytes = field(repr=False)

    def __reduce_ex__(self, _protocol):
        raise TypeError("Native metadata request must remain in memory")


def _read(connection, size, deadline):
    connection.settimeout(_remaining(deadline))
    chunk = connection.recv(size)
    if not chunk or len(chunk) > size:
        raise MetadataIngressError("Incomplete native metadata request")
    return chunk


def _read_header(connection, deadline):
    data = bytearray()
    while _DELIMITER not in data:
        if len(data) == _HEADER_LIMIT:
            raise MetadataIngressError("Native metadata request headers exceeded the size limit")
        data.extend(_read(connection, min(4096, _HEADER_LIMIT - len(data)), deadline))
    header, _, body = data.partition(_DELIMITER)
    request_line, *lines = bytes(header).split(b"\r\n")
    return request_line, lines, body


def _fields(lines, expected):
    fields = {}
    if len(lines) != len(expected):
        raise MetadataIngressError("Unexpected native metadata request headers")
    for line in lines:
        name, delimiter, raw = line.partition(b": ")
        key = name.lower()
        if (not delimiter or key not in expected or key in fields or not 1 <= len(raw) <= _HEADER_VALUE_LIMIT
                or raw != raw.strip(b" ") or any(not 32 <= char <= 126 for char in raw)):
            raise MetadataIngressError("Unexpected native metadata request headers")
        fields[key] = raw
    return fields


def _read_body(connection, body, size, deadline):
    if len(body) > size:
        raise MetadataIngressError("Unexpected bytes after native metadata request")
    while len(body) < size:
        body.extend(_read(connection, min(4096, size - len(body)), deadline))

    # The client may wait for a response, so a clean connection need not EOF.
    # Check for already observed trailing bytes. The owner closes this channel
    # after one request and never treats a delayed request as another operation.
    connection.settimeout(min(_TRAILING_SECONDS, _remaining(deadline)))
    try:
        trailing = connection.recv(1)
    except TimeoutError:
        trailing = b""
    if trailing:
        raise MetadataIngressError("Unexpected bytes after native metadata request")
    _remaining(deadline)
    return bytes(body)


def _read_request(connection, route, deadline, *, refresh=False):
    host, method, target, media, max_body, _ = route.value
    target_line, lines, initial_body = _read_header(connection, deadline)
    if target_line != method + b" " + target + b" HTTP/1.1":
        raise MetadataIngressError("Unexpected native metadata request route")
    token = route is MetadataRoute.TOKEN
    expected = _TOKEN_HEADERS if token else _COMMON_HEADERS
    if refresh:
        expected = _REFRESH_HEADERS
    fields = _fields(lines, expected)
    connection_modes = (b"close", b"keep-alive") if token else (b"close",)
    if (fields[b"host"] != host.encode("ascii") or fields[b"content-type"] != media
            or fields[b"connection"] not in connection_modes):
        raise MetadataIngressError("Unexpected native metadata request framing")

    authorization = fields.get(b"authorization")
    if not refresh:
        authorized = (_valid_client(authorization) if token else
                      authorization.startswith(b"Bearer ") and _valid_bearer(authorization[7:]))
        if not authorized:
            raise MetadataIngressError("Invalid native metadata authorization framing")

    length = fields[b"content-length"]
    length_re = _INFERENCE_LENGTH if route is MetadataRoute.STREAM_GENERATE_CONTENT else _LENGTH
    if not length_re.fullmatch(length) or int(length) > max_body:
        raise MetadataIngressError("Invalid native metadata request length")
    return NativeMetadataRequest(route, authorization, _read_body(connection, initial_body, int(length), deadline))


def _read_bounded_request(connection, route, deadline, *, refresh=False):
    try:
        _remaining(deadline)
        return _read_request(connection, route, min(deadline, time.monotonic() + _REQUEST_SECONDS), refresh=refresh)
    except (OSError, MetadataDestinationError):
        pass
    raise MetadataIngressError("Native metadata request did not settle")


def read_enrollment_request(
    connection, *, route: MetadataRoute, deadline: float,
) -> NativeMetadataRequest:
    """Read the exact expected request on a controller-verified connection.

    The controller authenticates the private TLS placement and admits one
    request per connection, then closes it. A parsed request does not grant
    outbound authority. The controller still verifies the code or bearer and
    application body before any delivery.
    """
    if type(route) is not MetadataRoute or route not in _INITIAL_ROUTES:
        raise MetadataIngressError("Native metadata route is unavailable during enrollment")
    return _read_bounded_request(connection, route, deadline)


def read_cold_refresh_request(connection, *, deadline: float) -> NativeMetadataRequest:
    """Read the exact form-only token request on the verified cold native channel."""
    return _read_bounded_request(connection, MetadataRoute.TOKEN, deadline, refresh=True)


def read_cold_metadata_request(connection, *, route: MetadataRoute, deadline: float) -> NativeMetadataRequest:
    """Read an authenticated metadata request after the cold subject check."""
    if route not in (MetadataRoute.LOAD_CODE_ASSIST, MetadataRoute.FETCH_AVAILABLE_MODELS):
        raise MetadataIngressError("Native metadata route is unavailable after cold refresh")
    return _read_bounded_request(connection, route, deadline)


def read_inference_request(connection, *, route: MetadataRoute, deadline: float) -> NativeMetadataRequest:
    """Read one measured inference-session request (512 KiB widened ONLY for streamGenerateContent)."""
    if type(route) is not MetadataRoute or route not in _INFERENCE_ROUTES:
        raise MetadataIngressError("Native inference route is unavailable")
    return _read_bounded_request(connection, route, deadline, refresh=(route is MetadataRoute.TOKEN))


def _valid_ascii_id(value: object) -> bool:
    return (
        isinstance(value, str)
        and type(value) is str
        and 1 <= len(value) <= 128
        and value.isascii()
        and all(32 <= ord(ch) <= 126 for ch in value)
    )


def _validate_text_parts(parts: object) -> list[dict[str, str]]:
    if not isinstance(parts, list) or type(parts) is not list or not parts:
        raise MetadataIngressError("Invalid inference message parts")
    cleaned: list[dict[str, str]] = []
    for part in parts:
        if type(part) is not dict or part.keys() != {"text"} or type(part["text"]) is not str:
            raise MetadataIngressError("Non-text part refused by host forwarder")
        cleaned.append({"text": part["text"]})
    return cleaned


def _validate_contents(contents: object) -> list[dict[str, object]]:
    if not isinstance(contents, list) or type(contents) is not list or not contents:
        raise MetadataIngressError("Invalid inference contents")
    cleaned: list[dict[str, object]] = []
    for entry in contents:
        if type(entry) is not dict or entry.keys() != {"role", "parts"} or entry["role"] not in ("user", "model"):
            raise MetadataIngressError("Invalid inference content item")
        cleaned.append({"role": entry["role"], "parts": _validate_text_parts(entry["parts"])})
    return cleaned


def _validate_system_instruction(value: object) -> dict[str, object]:
    if not isinstance(value, dict) or type(value) is not dict or not {"parts"} <= value.keys() <= {"role", "parts"}:
        raise MetadataIngressError("Invalid inference systemInstruction")
    cleaned: dict[str, object] = {"parts": _validate_text_parts(value["parts"])}
    if "role" in value:
        if value["role"] not in ("user", "system"):
            raise MetadataIngressError("Invalid inference systemInstruction role")
        cleaned["role"] = value["role"]
    return cleaned


def _validate_tool_config(value: object) -> dict[str, dict[str, str]]:
    if (
        not isinstance(value, dict)
        or type(value) is not dict
        or value.keys() != {"functionCallingConfig"}
        or type(value["functionCallingConfig"]) is not dict
        or value["functionCallingConfig"] != {"mode": "AUTO"}
    ):
        raise MetadataIngressError("Invalid inference toolConfig")
    return {"functionCallingConfig": {"mode": "AUTO"}}


def _validate_generation_config(value: object) -> dict[str, int]:
    if value is None:
        return {"maxOutputTokens": _MAX_OUTPUT_TOKENS}
    if not isinstance(value, dict) or type(value) is not dict or not value.keys() <= _INFERENCE_GEN_KEYS:
        raise MetadataIngressError("Unmeasured generationConfig key refused")
    raw_max = value.get("maxOutputTokens")
    if raw_max is None:
        return {"maxOutputTokens": _MAX_OUTPUT_TOKENS}
    if type(raw_max) is not int or raw_max < 1:
        raise MetadataIngressError("Invalid maxOutputTokens")
    return {"maxOutputTokens": min(raw_max, _MAX_OUTPUT_TOKENS)}


def _validate_inference_request_object(req: object) -> dict[str, object]:
    if not isinstance(req, dict) or type(req) is not dict or not {"contents"} <= req.keys() <= _INFERENCE_REQ_KEYS:
        raise MetadataIngressError("Unmeasured request key refused by host forwarder")
    cleaned: dict[str, object] = {
        "contents": _validate_contents(req["contents"]),
        "generationConfig": _validate_generation_config(req.get("generationConfig")),
    }
    if "systemInstruction" in req:
        cleaned["systemInstruction"] = _validate_system_instruction(req["systemInstruction"])
    if "toolConfig" in req:
        cleaned["toolConfig"] = _validate_tool_config(req["toolConfig"])
    if "sessionId" in req:
        if not _valid_ascii_id(req["sessionId"]):
            raise MetadataIngressError("Invalid inference sessionId")
        cleaned["sessionId"] = req["sessionId"]
    return cleaned


def _check_secret_canaries(reencoded: bytes, secret_canaries: tuple[bytes, ...]) -> None:
    ascii_form = json.dumps(reencoded.decode("utf-8"), ensure_ascii=True).encode("ascii")
    for canary in secret_canaries:
        if canary and (canary in reencoded or canary in ascii_form):
            raise MetadataIngressError("Inference body contained a staged credential canary")


def validate_inference_request_body(
    raw_body: bytes,
    *,
    expected_model: str,
    secret_canaries: tuple[bytes, ...] = (),
) -> tuple[bytes, int]:
    """Validate strict measured allowlist, clamp maxOutputTokens, scan canaries, and re-encode."""
    if type(raw_body) is not bytes or not 0 < len(raw_body) <= _MAX_INFERENCE_BODY:
        raise MetadataIngressError("Invalid inference body size")
    try:
        parsed = json.loads(raw_body.decode("utf-8"), object_pairs_hook=unique, parse_constant=bad_constant)
    except (ValueError, RecursionError):
        raise MetadataIngressError("Invalid inference JSON body") from None
    if type(parsed) is not dict or parsed.keys() != _INFERENCE_TOP_KEYS:
        raise MetadataIngressError("Invalid inference top-level keys")
    if parsed["model"] != expected_model or not _valid_ascii_id(parsed["project"]):
        raise MetadataIngressError("Inference model or project mismatch")
    cleaned = {
        "model": expected_model,
        "project": parsed["project"],
        "request": _validate_inference_request_object(parsed["request"]),
    }
    reencoded = json.dumps(cleaned, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(reencoded) > _MAX_INFERENCE_BODY:
        raise MetadataIngressError("Re-encoded inference body exceeded 512 KiB")
    _check_secret_canaries(reencoded, secret_canaries)
    return reencoded, len(reencoded) + _SERVER_OVERHEAD_TOKENS


class TurnPermit:
    """One-shot host forwarder permit authorizing at most one upstream inference call."""

    def __init__(self, *, expected_model: str):
        self.expected_model = expected_model
        self._lock = Lock()
        self._remaining = 1
        self.refused_extra_call = False
        self.refused_validation = False
        self.claim_error: BaseException | None = None
        self.receipt: InferenceForwardReceipt | None = None

    def claim_call(self) -> bool:
        with self._lock:
            if self._remaining <= 0:
                self.refused_extra_call = True
                return False
            self._remaining -= 1
            return True


class InferenceGateState:
    """Bounded per-process metadata accounting and 403 exit gate for one live agy process."""

    def __init__(self, *, secret_canaries: tuple[bytes, ...] = ()):
        self._lock = Lock()
        self._canaries: set[bytes] = {c for c in secret_canaries if c}
        self._startup_phase = True
        self._startup_tokens = 0
        self._startup_short_ttl_allowed = False
        self._load_calls = 0
        self._models_calls = 0
        self._total_tokens = 0
        self._last_token_ts: float | None = None

    def add_canary(self, secret: bytes) -> None:
        if secret:
            with self._lock:
                self._canaries.add(secret)

    def canaries(self) -> tuple[bytes, ...]:
        with self._lock:
            return tuple(self._canaries)

    def mark_startup_short_ttl(self) -> None:
        with self._lock:
            self._startup_short_ttl_allowed = True

    def enter_session_phase(self) -> None:
        with self._lock:
            self._startup_phase = False

    def _admit_token_locked(self, now: float) -> bool:
        if self._total_tokens >= _MAX_REFRESH_PER_PROCESS:
            return False
        if self._startup_phase:
            limit = 2 if self._startup_short_ttl_allowed else 1
            if self._startup_tokens >= limit:
                return False
            self._startup_tokens += 1
            self._total_tokens += 1
            self._last_token_ts = now
            return True
        if self._last_token_ts is not None and (now - self._last_token_ts) < _MIN_REFRESH_INTERVAL_S:
            return False
        self._total_tokens += 1
        self._last_token_ts = now
        return True

    def admit_metadata(self, route: MetadataRoute, *, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else now
        with self._lock:
            if route is MetadataRoute.TOKEN:
                return self._admit_token_locked(ts)
            if not self._startup_phase:
                return False
            if route is MetadataRoute.LOAD_CODE_ASSIST and self._load_calls == 0:
                self._load_calls += 1
                return True
            if route is MetadataRoute.FETCH_AVAILABLE_MODELS and self._models_calls == 0:
                self._models_calls += 1
                return True
            return False

    @staticmethod
    def forbidden_response() -> bytes:
        return (
            b"HTTP/1.1 403 Forbidden\r\n"
            b"Content-Type: application/json\r\n"
            b"Connection: close\r\n"
            + f"Content-Length: {len(_FORBIDDEN_BODY)}\r\n\r\n".encode("ascii")
            + _FORBIDDEN_BODY
        )
