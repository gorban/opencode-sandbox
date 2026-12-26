"""Single-connection HTTP/1.1 transport for the four Google metadata routes."""

from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import Enum
import ipaddress
import json
import logging
import os
from queue import Empty, Queue
import re
import select
import socket
import ssl
from threading import Thread, get_ident
import time
from typing import Callable

from oc_orchestrator.protocol import bad_constant, unique

from .account_binding import _valid_bearer
from .oauth_exchange import _valid_client
from .token_diagnostic import TokenStage


_INVALID_RESPONSE_FRAMING = "Invalid Google metadata response framing"
_HEADER_LIMIT = 8192
_ADDRESS_LIMIT = 32
_MAX_OPERATION_SECONDS = 30
_MAX_REVOKE_SECONDS = 15
_MAX_INFERENCE_SECONDS = 180
_REVOKE_ERROR_DESC_LIMIT = 512
_JSON = b"application/json"
_SSE = b"text/event-stream"
_FORM = b"application/x-www-form-urlencoded"
_DELIMITER = b"\r\n\r\n"
_HEADER_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_LENGTH = re.compile(rb"[1-9]\d{0,5}")
_REVOKE_LENGTH = re.compile(rb"(?:0|[1-9]\d{0,3})")
_REVOKE_TOKEN = re.compile(rb"[A-Za-z0-9._~+%-]+")
_HEX_PAIR = re.compile(rb"[0-9A-Fa-f]{2}")
_INFERENCE_REPLY_LENGTH = re.compile(rb"(?:0|[1-9]\d{0,6})")
_CHUNK_SIZE = re.compile(rb"[0-9A-Fa-f]{1,8}")
_CHUNK_LINE_LIMIT = 10
_CHUNK_HEADER_LIMIT = 2048
_CHUNK_OVERHEAD_LIMIT = 32 * 1024


class MetadataRoute(Enum):
    """Exact request endpoints and per-route byte bounds."""

    TOKEN = ("oauth2.googleapis.com", b"POST", b"/token", _FORM, 8192, 32768)
    USERINFO = ("www.googleapis.com", b"GET", b"/oauth2/v2/userinfo?fields=id", None, 0, 1024)
    LOAD_CODE_ASSIST = ("cloudcode-pa.googleapis.com", b"POST", b"/v1internal:loadCodeAssist", _JSON, 32768, 131072)
    FETCH_AVAILABLE_MODELS = (
        "daily-cloudcode-pa.googleapis.com", b"POST", b"/v1internal:fetchAvailableModels", _JSON, 32768, 131072,
    )
    STREAM_GENERATE_CONTENT = (
        "daily-cloudcode-pa.googleapis.com",
        b"POST",
        b"/v1internal:streamGenerateContent?alt=sse",
        _JSON,
        524_288,
        4 * 1024 * 1024,
    )
    REVOKE = ("oauth2.googleapis.com", b"POST", b"/revoke", _FORM, 4096, 4096)


class RevokeOutcome(Enum):
    """Confirmed upstream outcomes of a host-only OAuth refresh-token revocation."""

    ACCEPTED = "accepted"
    INVALID_TOKEN = "invalid_token"


class MetadataDestinationError(RuntimeError):
    """A redacted refusal or unsettled Google metadata exchange."""


class _ResponseRefused(MetadataDestinationError):
    def __init__(self, message, stage):
        super().__init__(message)
        self.token_stage = stage


class _MetadataDeadlineError(MetadataDestinationError):
    """The existing monotonic deadline check refused further work."""


class _MetadataSetupError(MetadataDestinationError):
    """The destination could not reach application write admission."""


@dataclass(frozen=True, slots=True, eq=False)
class _ObservedDelivery:
    """Bind an initial enrollment observation to one exact route call."""

    route: MetadataRoute
    deliver: Callable = field(repr=False)
    _observe: Callable = field(repr=False)

    def __call__(self, send):
        return self.deliver(send)


class _ObservedPostDelivery(_ObservedDelivery):
    """Observe an exact protected response for a post-token stage."""

    __slots__ = ()


def _remaining(deadline):
    if type(deadline) not in (int, float):
        raise MetadataDestinationError("Invalid Google metadata deadline")
    try:
        remaining = deadline - time.monotonic()
    except OverflowError:
        remaining = 0
    if not 0 < remaining < float("inf"):
        raise _MetadataDeadlineError("Google metadata deadline expired")
    return remaining


def _request(route, authorization, body):
    if type(route) is not MetadataRoute:
        raise _MetadataSetupError("Unknown Google metadata route")
    host, method, target, media, max_request, max_reply = route.value
    if type(body) is not bytes or len(body) > max_request or (media is not None and not body):
        raise _MetadataSetupError("Invalid Google metadata request size")
    if route is MetadataRoute.TOKEN:
        authorized = authorization is None or _valid_client(authorization)
    elif route is MetadataRoute.REVOKE:
        authorized = authorization is None
    else:
        authorized = (type(authorization) is bytes and len(authorization) <= 8199
                      and authorization.startswith(b"Bearer ") and _valid_bearer(authorization[7:]))
    if not authorized:
        raise _MetadataSetupError("Invalid Google metadata authorization")
    packet = [
        method + b" " + target + b" HTTP/1.1",
        b"Host: " + host.encode("ascii"),
        b"Accept: application/json",
        b"Accept-Encoding: identity",
        b"Connection: close",
        b"User-Agent: oc-sandbox",
    ]
    if authorization is not None:
        packet.append(b"Authorization: " + authorization)
    if media is not None:
        packet.extend((b"Content-Type: " + media, b"Content-Length: " + str(len(body)).encode("ascii")))
    return host, b"\r\n".join(packet) + _DELIMITER + body, max_reply


def _numeric_address(record):
    family, kind, number, _canonical, address = record
    if kind != socket.SOCK_STREAM or number != socket.IPPROTO_TCP or type(address) is not tuple:
        raise ValueError
    if family == socket.AF_INET and len(address) == 2:
        ip, port = address
        version = 4
    elif family == socket.AF_INET6 and len(address) == 4 and address[2:] == (0, 0):
        ip, port = address[:2]
        version = 6
    else:
        raise ValueError
    if type(ip) is not str or "%" in ip or type(port) is not int or port != 443:
        raise ValueError
    value = ipaddress.ip_address(ip)
    if (value.version != version or not value.is_global or value.is_multicast or value.is_reserved
            or value.is_loopback or value.is_link_local or value.is_unspecified
            or getattr(value, "is_site_local", False) or getattr(value, "ipv4_mapped", None) is not None
            or getattr(value, "sixtofour", None) is not None or getattr(value, "teredo", None) is not None):
        raise ValueError
    exact = (str(value), port)
    return family, exact if version == 4 else (*exact, 0, 0)


def _resolve(host, deadline):
    pending = Queue(maxsize=1)

    def resolve():
        try:
            pending.put(socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP))
        except OSError:
            pending.put(None)

    # libc DNS has no per-call timeout. A late worker owns only the fixed lookup,
    # never a credential, a socket, or authority to connect.
    Thread(target=resolve, daemon=True).start()
    try:
        records = pending.get(timeout=_remaining(deadline))
        if not records or len(records) > _ADDRESS_LIMIT:
            raise ValueError
        addresses = tuple(map(_numeric_address, records))
    except (Empty, ValueError, TypeError):
        pass
    else:
        return addresses[0]
    raise _MetadataSetupError("Google metadata DNS did not return a bounded public address set")


def _system_tls_context():
    paths = ssl.get_default_verify_paths()
    # The non-openssl fields incorporate SSL_CERT_FILE and SSL_CERT_DIR.
    cafile, capath = paths.openssl_cafile, paths.openssl_capath
    cafile = cafile if cafile and os.path.isabs(cafile) and os.path.isfile(cafile) else None
    capath = capath if capath and os.path.isabs(capath) and os.path.isdir(capath) else None
    if cafile is None and capath is None:
        raise _MetadataSetupError("Google metadata system trust is unavailable")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=cafile, capath=capath)
    context.set_alpn_protocols(["http/1.1"])
    return context


def _recv(connection, count, deadline):
    connection.settimeout(_remaining(deadline))
    return connection.recv(count)


def _status_stage(status):
    match = re.fullmatch(rb"HTTP/1\.1 (\d{3}) [ -~]*", status)
    if match is not None:
        code = match[1]
        if code == b"400":
            return TokenStage.HTTP_400
        if code in (b"401", b"403"):
            return TokenStage.HTTP_401_403
        if code == b"429":
            return TokenStage.HTTP_429
        if code.startswith(b"5"):
            return TokenStage.HTTP_5XX
    return TokenStage.HTTP_OTHER


def _invalid_chunks():
    return _ResponseRefused("Invalid Google metadata chunk framing", TokenStage.CHUNKED)


class _ChunkReader:
    """Consume the prefetched body and refill only as the decoder needs."""

    def __init__(self, connection, pending, deadline):
        self.connection = connection
        self.pending = pending
        self.deadline = deadline
        self.cursor = 0

    def _fill(self, limit):
        del self.pending[:self.cursor]
        self.cursor = 0
        chunk = _recv(self.connection, limit, self.deadline)
        if not chunk:
            raise _invalid_chunks()
        self.pending.extend(chunk)

    def size(self, limit):
        while True:
            end = self.pending.find(b"\r\n", self.cursor, self.cursor + limit)
            if end != -1:
                digits = self.pending[self.cursor:end]
                self.cursor = end + 2
                if _CHUNK_SIZE.fullmatch(digits) is None:
                    raise _invalid_chunks()
                return int(digits, 16), len(digits) + 2
            remaining = limit - (len(self.pending) - self.cursor)
            if remaining <= 0:
                raise _invalid_chunks()
            self._fill(remaining)

    def append(self, target, size):
        while size:
            if self.cursor == len(self.pending):
                self._fill(min(4096, size))
            count = min(size, len(self.pending) - self.cursor)
            target.extend(self.pending[self.cursor:self.cursor + count])
            self.cursor += count
            size -= count

    def delimiter(self):
        ending = bytearray()
        self.append(ending, 2)
        if ending != b"\r\n":
            raise _invalid_chunks()

    def has_pending(self):
        return self.cursor < len(self.pending)


def _chunked_body(connection, pending, limit, deadline, *, allow_empty=False):
    reader = _ChunkReader(connection, pending, deadline)
    body = bytearray()
    overhead = 0
    for _ in range(_CHUNK_HEADER_LIMIT):
        # Reserve the body delimiter or empty trailer terminator as well.
        line_limit = min(_CHUNK_LINE_LIMIT, _CHUNK_OVERHEAD_LIMIT - overhead - 2)
        if line_limit < 3:
            raise _invalid_chunks()
        size, width = reader.size(line_limit)
        overhead += width + 2
        if size > limit - len(body) or (size == 0 and not body and not allow_empty):
            raise _invalid_chunks()
        reader.append(body, size)
        reader.delimiter()
        if size == 0:
            if reader.has_pending():
                raise _ResponseRefused("Unexpected bytes after Google metadata response", TokenStage.TRAILING)
            return body
    raise _invalid_chunks()


def _check_response_end(connection, deadline):
    connection.settimeout(_remaining(deadline))
    try:
        tail = connection.recv(1)
    except ssl.SSLEOFError:
        # The complete HTTP body was already recovered from authenticated records.
        return
    if tail:
        raise _ResponseRefused("Unexpected bytes after Google metadata response", TokenStage.TRAILING)


def _response_head(connection, deadline):
    buffer = bytearray()
    while _DELIMITER not in buffer:
        if len(buffer) == _HEADER_LIMIT:
            raise _ResponseRefused("Google metadata response header limit", TokenStage.FRAMING)
        chunk = _recv(connection, min(4096, _HEADER_LIMIT - len(buffer)), deadline)
        if not chunk:
            raise _ResponseRefused("Incomplete Google metadata response", TokenStage.FRAMING)
        buffer.extend(chunk)
    return buffer.partition(_DELIMITER)


def _parse_header_lines(lines):
    fields = {}
    for line in lines:
        name, separator, value = line.partition(b":")
        name = name.lower()
        if not separator or not _HEADER_NAME.fullmatch(name) or not re.fullmatch(rb"[ -~]*", value):
            raise _ResponseRefused("Invalid Google metadata response header", TokenStage.HEADER)
        if name == b"vary":
            continue
        if name in fields:
            raise _ResponseRefused("Duplicate Google metadata response header", TokenStage.DUPLICATE_HEADER)
        fields[name] = value.strip(b" ")
    if ({b"trailer", b"upgrade"} & fields.keys()
            or fields.get(b"content-encoding", b"identity").lower() != b"identity"
            or fields.get(b"connection", b"close").lower() != b"close"):
        raise _ResponseRefused(_INVALID_RESPONSE_FRAMING, TokenStage.FRAMING)
    return fields


def _response_fields(head):
    status, *lines = bytes(head).split(b"\r\n")
    if not re.fullmatch(rb"HTTP/1\.1 200 [ -~]*", status):
        raise _ResponseRefused("Unexpected Google metadata HTTP status", _status_stage(status))
    fields = _parse_header_lines(lines)
    if fields.get(b"content-type", b"").lower() not in {_JSON, _JSON + b"; charset=utf-8"}:
        raise _ResponseRefused(_INVALID_RESPONSE_FRAMING, TokenStage.FRAMING)
    return fields


def _read_sized_body(connection, body, length, limit, deadline, *, pattern=_LENGTH):
    if not pattern.fullmatch(length) or not len(body) <= int(length) <= limit:
        raise _ResponseRefused(_INVALID_RESPONSE_FRAMING, TokenStage.FRAMING)
    size = int(length)
    while len(body) < size:
        chunk = _recv(connection, min(4096, size - len(body)), deadline)
        if not chunk:
            raise _ResponseRefused("Incomplete Google metadata response", TokenStage.FRAMING)
        body.extend(chunk)


def _revoke_response_fields(head):
    status, *lines = bytes(head).split(b"\r\n")
    match = re.fullmatch(rb"HTTP/1\.1 (200|400) [ -~]*", status)
    if match is None:
        raise _ResponseRefused("Unexpected Google revocation HTTP status", _status_stage(status))
    return int(match[1]), _parse_header_lines(lines)


def _read_revoke_body(connection, body, fields, limit, deadline, *, allow_empty):
    transfer = fields.get(b"transfer-encoding")
    if transfer is not None:
        if transfer.lower() != b"chunked" or b"content-length" in fields:
            raise _ResponseRefused(_INVALID_RESPONSE_FRAMING, TokenStage.FRAMING)
        body = _chunked_body(connection, body, limit, deadline, allow_empty=allow_empty)
    else:
        length = fields.get(b"content-length", b"")
        pattern = _REVOKE_LENGTH if allow_empty else _LENGTH
        _read_sized_body(connection, body, length, limit, deadline, pattern=pattern)
    _check_response_end(connection, deadline)
    return bytes(body)


def _decode_revoke_json(raw):
    try:
        parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=bad_constant)
    except (ValueError, RecursionError):
        raise _ResponseRefused(_INVALID_RESPONSE_FRAMING, TokenStage.FRAMING) from None
    if type(parsed) is not dict:
        raise _ResponseRefused(_INVALID_RESPONSE_FRAMING, TokenStage.FRAMING)
    return parsed


def _validate_revoke_reply(status_code, fields, raw):
    is_json = fields.get(b"content-type", b"").lower() in {_JSON, _JSON + b"; charset=utf-8"}
    if status_code == 200:
        if not raw:
            return RevokeOutcome.ACCEPTED
        if not is_json:
            raise _ResponseRefused(_INVALID_RESPONSE_FRAMING, TokenStage.FRAMING)
        _decode_revoke_json(raw)
        return RevokeOutcome.ACCEPTED
    if not is_json:
        raise _ResponseRefused(_INVALID_RESPONSE_FRAMING, TokenStage.FRAMING)
    parsed = _decode_revoke_json(raw)
    keys = parsed.keys()
    if not ({"error"} <= keys <= {"error", "error_description"} and parsed["error"] == "invalid_token"):
        raise _ResponseRefused("Google revocation refused with unconfirmed error", TokenStage.HTTP_400)
    if "error_description" in parsed:
        desc = parsed["error_description"]
        if type(desc) is not str or len(desc) > _REVOKE_ERROR_DESC_LIMIT:
            raise _ResponseRefused(_INVALID_RESPONSE_FRAMING, TokenStage.FRAMING)
    return RevokeOutcome.INVALID_TOKEN


def _is_revoke_body(body: bytes) -> bool:
    """Accept exactly `token=<value>`; every percent sign in the value starts a two-digit escape."""
    name, _, token = body.partition(b"=")
    return (
        name == b"token"
        and _REVOKE_TOKEN.fullmatch(token) is not None
        and all(_HEX_PAIR.match(part) for part in token.split(b"%")[1:])
    )


def exchange_revoke(body: bytes, *, deadline: float) -> RevokeOutcome:
    """Send one host-only OAuth refresh-token revocation POST to oauth2.googleapis.com/revoke."""
    try:
        remaining = _remaining(deadline)
    except _MetadataDeadlineError as error:
        raise _MetadataSetupError(str(error)) from None
    if remaining > _MAX_REVOKE_SECONDS:
        raise _MetadataSetupError("Google revocation deadline exceeds the operation limit")
    if type(body) is not bytes or len(body) > 4096 or not _is_revoke_body(body):
        raise _MetadataSetupError("Invalid Google revocation request body")
    host, packet, limit = _request(MetadataRoute.REVOKE, None, body)
    sent_started = False
    try:
        with _metadata_connection(host, deadline) as connection:
            try:
                connection.settimeout(_remaining(deadline))
            except _MetadataDeadlineError as error:
                raise _MetadataSetupError(str(error)) from None
            sent_started = True
            connection.sendall(packet)
            head, _, pending = _response_head(connection, deadline)
            status_code, fields = _revoke_response_fields(head)
            raw = _read_revoke_body(connection, pending, fields, limit, deadline, allow_empty=(status_code == 200))
    except OSError:
        if not sent_started:
            raise _MetadataSetupError("Google revocation connection could not be established") from None
        raise MetadataDestinationError("Google revocation transport did not settle") from None
    return _validate_revoke_reply(status_code, fields, raw)


def _response(connection, limit, deadline):
    head, _, body = _response_head(connection, deadline)
    fields = _response_fields(head)
    length = fields.get(b"content-length", b"")
    transfer = fields.get(b"transfer-encoding")
    if transfer is not None:
        if transfer.lower() != b"chunked" or b"content-length" in fields:
            raise _ResponseRefused(_INVALID_RESPONSE_FRAMING, TokenStage.FRAMING)
        body = _chunked_body(connection, body, limit, deadline)
    else:
        _read_sized_body(connection, body, length, limit, deadline)
    _check_response_end(connection, deadline)
    return bytes(body)


def _send_under_gate(connection, packet, deadline, deliver):
    owner = get_ident()
    active = True
    attempted = False
    sent = False
    # Prepare the nonblocking TLS write before durable admission. A socket
    # that cannot accept the complete request in one call stays spent.
    connection.settimeout(0)

    def send():
        nonlocal attempted, sent
        if get_ident() != owner or not active or attempted:
            raise MetadataDestinationError("Google metadata write authority is unavailable")
        attempted = True
        _remaining(deadline)
        if connection.send(packet) != len(packet):
            raise MetadataDestinationError("Google metadata write was incomplete")
        sent = True

    try:
        deliver(send)
    finally:
        active = False
        packet = None
        connection = None
    if not sent:
        raise MetadataDestinationError("Google metadata request was not sent")


@contextmanager
def _metadata_connection(host, deadline):
    family, address = _resolve(host, deadline)
    context = _system_tls_context()
    with socket.socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP) as plain:
        plain.settimeout(_remaining(deadline))
        plain.connect(address)
        plain.settimeout(_remaining(deadline))
        with context.wrap_socket(plain, server_hostname=host, suppress_ragged_eofs=False) as connection:
            if connection.selected_alpn_protocol() not in (None, "http/1.1"):
                raise _MetadataSetupError("Unexpected Google metadata TLS protocol")
            yield connection


def _delivery_observation(route, authorization, deliver):
    observed = deliver if type(deliver) in (_ObservedDelivery, _ObservedPostDelivery) and route is deliver.route else None
    observe_token = type(observed) is _ObservedDelivery and route is MetadataRoute.TOKEN and authorization is not None
    observe_userinfo = type(observed) is _ObservedDelivery and route is MetadataRoute.USERINFO and authorization is not None
    observe_post_reply = type(observed) is _ObservedPostDelivery
    return observed, observe_token, observe_userinfo, observe_post_reply


def exchange(
    route: MetadataRoute, *, authorization: bytes | None, body: bytes = b"", deadline: float,
    deliver: Callable[[Callable[[], None]], None],
) -> bytes:
    """Return one bounded raw JSON response from the exact metadata route.

    The trusted caller validates application data and supplies a monotonic
    deadline no more than 30 seconds ahead. TLS setup sends no HTTP
    application bytes. The caller's deliver
    function must durably spend the exact operation and hold the revocation
    fence while invoking its one-use send closure synchronously. Any uncertain
    write remains the caller's blocking receipt. No automatic retry is made.
    """
    observed, observe_token, observe_userinfo, observe_post_reply = _delivery_observation(route, authorization, deliver)
    post_reply_error = None
    admission_started = False
    written = False

    def admit(send):
        nonlocal admission_started
        admission_started = True
        return deliver(send)

    try:
        if route is MetadataRoute.REVOKE:
            raise _MetadataSetupError("Google revocation route is host-only")
        if _remaining(deadline) > _MAX_OPERATION_SECONDS:
            raise _MetadataSetupError("Google metadata deadline exceeds the operation limit")
        host, packet, limit = _request(route, authorization, body)
        with _metadata_connection(host, deadline) as connection:
            _send_under_gate(connection, packet, deadline, admit if observe_userinfo else deliver)
            written = True
            try:
                reply = _response(connection, limit, deadline)
            except (MetadataDestinationError, OSError) as error:
                if observe_post_reply:
                    post_reply_error = error
                raise
    except (_ResponseRefused, _MetadataDeadlineError, _MetadataSetupError) as error:
        _observe_destination_failure(
            error, observed=observed, post_reply=error is post_reply_error,
            token_written=observe_token and written, userinfo_pre_write=observe_userinfo and not admission_started,
        )
        raise
    except OSError as error:
        stage = TokenStage.TLS_EOF if isinstance(error, ssl.SSLEOFError) else TokenStage.TRANSPORT
        post_reply_io_failure = error is post_reply_error
    else:
        return _observed_reply(reply, observed, observe_token, observe_post_reply)
    raise _transport_failure(
        stage, observed=observed, post_reply=post_reply_io_failure,
        token_written=observe_token and written, userinfo_pre_write=observe_userinfo and not admission_started,
    )


def _observed_reply(reply, observed, observe_token, observe_post_reply):
    if observe_token or observe_post_reply:
        observed._observe(reply)
    return reply


def _observe_destination_failure(error, *, observed, post_reply, token_written, userinfo_pre_write):
    if post_reply:
        observed._observe(error)
    elif token_written and type(error) is not _MetadataSetupError:
        if type(error) is _MetadataDeadlineError:
            error.token_stage = TokenStage.TRANSPORT
        observed._observe(error)
    elif userinfo_pre_write and type(error) is not _ResponseRefused:
        error.token_stage = TokenStage.USERINFO_PRE_WRITE
        observed._observe(error)


def _transport_failure(stage, *, observed, post_reply, token_written, userinfo_pre_write):
    message = "Google metadata transport did not settle"
    if userinfo_pre_write:
        error = _ResponseRefused(message, TokenStage.USERINFO_PRE_WRITE)
    elif token_written:
        error = _ResponseRefused(message, stage)
    else:
        error = MetadataDestinationError(message)
    if userinfo_pre_write or token_written or post_reply:
        observed._observe(error)
    return error


_SSE_IGNORED_PREFIXES = (b"event:", b"id:", b"retry:")
_UTF8_BOM = b"\xef\xbb\xbf"
_SSE_DONE = b"[DONE]"
_KEY_RESPONSE = "response"
_KEY_CANDIDATES = "candidates"
_KEY_CONTENT = "content"
_KEY_PARTS = "parts"
_KEY_FINISH_REASON = "finishReason"
_KEY_USAGE = "usageMetadata"
_KEY_MODEL_VERSION = "modelVersion"
_KEY_FUNCTION_CALL = "functionCall"
_KEY_THOUGHT_SIG = "thoughtSignature"
_ALLOWED_TEXT_PART_KEYS = frozenset({"text", "thought", _KEY_THOUGHT_SIG})
_ALLOWED_CALL_PART_KEYS = frozenset({_KEY_FUNCTION_CALL, _KEY_THOUGHT_SIG})
_ALLOWED_CALL_OBJ_KEYS = frozenset({"id", "name", "args"})
_TOOL_LIKE_PART_KEYS = frozenset({"functioncall", "executablecode"})
_USAGE_FIELDS = ("promptTokenCount", "candidatesTokenCount", "thoughtsTokenCount", "totalTokenCount")
_MAX_TOOLS_INFERENCE_BODY = 786_432
_MAX_OBSERVED_FUNCTION_CALLS = 16
_MAX_OBSERVED_THOUGHT_SIGNATURES = 32
_MAX_DIAGNOSTIC_KEY_LEN = 40
_MAX_ERROR_STATUS_BYTES = 4096
_ALLOWED_UPSTREAM_ERROR_STATUSES = frozenset({
    "PERMISSION_DENIED",
    "NOT_FOUND",
    "RESOURCE_EXHAUSTED",
    "INVALID_ARGUMENT",
})
PROMPT_BLOCKED_MESSAGE = "Google declined this prompt"
_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class ObservedFunctionCall:
    """One parsed upstream functionCall part captured by the host forwarder."""

    name: str
    args_json: str
    call_id: str | None = None


@dataclass(frozen=True, slots=True)
class InferenceForwardReceipt:
    """Host-authoritative observation of one upstream streamGenerateContent call."""

    status: int
    raw_sse: bytes = field(repr=False)
    complete_200_sse: bool
    finish_reason: str | None
    prompt_tokens: int | None
    candidates_tokens: int | None
    thoughts_tokens: int | None
    total_tokens: int | None
    saw_function_call: bool
    saw_malformed_frame: bool = False
    canonical_sse: bytes = field(default=b"", repr=False)
    function_calls: tuple[ObservedFunctionCall, ...] = ()
    thought_signatures: tuple[str, ...] = ()
    malformed_function_call: bool = False
    unknown_part_key: str | None = None
    prompt_blocked: bool = False
    upstream_error_status: str | None = None

    @property
    def output_tokens(self) -> int | None:
        if self.candidates_tokens is None:
            return None
        return self.candidates_tokens + (self.thoughts_tokens or 0)


def _non_neg_int(value) -> int | None:
    if type(value) is int and value >= 0:
        return value
    return None


def _is_valid_utf8(raw: bytes) -> bool:
    try:
        raw.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def _classify_sse_line(line: bytes, current: list[bytes]) -> bool:
    """Process one non-empty SSE line; return True if malformed."""
    if not _is_valid_utf8(line):
        return True
    if line.startswith(b":") or line.startswith(_SSE_IGNORED_PREFIXES):
        return False
    if line.startswith(b"data:"):
        payload = line[5:]
        current.append(payload[1:] if payload.startswith(b" ") else payload)
        return False
    return True


def _extract_sse_events(raw_sse: bytes) -> tuple[list[bytes], bool]:
    """Strictly split SSE events on CRLF/CR/LF, rejecting BOM, invalid UTF-8, and unknown fields."""
    malformed = raw_sse.startswith(_UTF8_BOM)
    data = raw_sse[len(_UTF8_BOM):] if malformed else raw_sse
    frames: list[bytes] = []
    current: list[bytes] = []
    for line in data.replace(b"\r\n", b"\n").replace(b"\r", b"\n").split(b"\n"):
        if not line:
            if current:
                frames.append(b"\n".join(current))
                current = []
        elif _classify_sse_line(line, current):
            malformed = True
    if current:
        frames.append(b"\n".join(current))
    return frames, malformed


def _extract_sse_data_lines(raw_sse: bytes) -> list[bytes]:
    return _extract_sse_events(raw_sse)[0]


def _extract_usage(usage: object) -> tuple[int | None, int | None, int | None, int | None]:
    if not isinstance(usage, dict) or type(usage) is not dict:
        return None, None, None, None
    prompt = _non_neg_int(usage.get("promptTokenCount"))
    candidates = _non_neg_int(usage.get("candidatesTokenCount"))
    thoughts_raw = usage.get("thoughtsTokenCount")
    thoughts = 0 if thoughts_raw is None else _non_neg_int(thoughts_raw)
    total = _non_neg_int(usage.get("totalTokenCount"))
    if prompt is None or candidates is None or thoughts is None:
        return None, None, None, None
    return prompt, candidates, thoughts, total


def _rebuild_usage_metadata(
    usage: object,
) -> tuple[dict[str, int] | None, tuple[int | None, int | None, int | None, int | None], bool]:
    if not isinstance(usage, dict) or type(usage) is not dict:
        return None, (None, None, None, None), True
    rebuilt: dict[str, int] = {}
    for field_name in _USAGE_FIELDS:
        if field_name in usage:
            val = _non_neg_int(usage[field_name])
            if val is not None:
                rebuilt[field_name] = val
    return (rebuilt or None), _extract_usage(usage), False


def _parse_sse_object(raw_frame: bytes) -> dict | None:
    try:
        obj = json.loads(raw_frame.decode("utf-8"), object_pairs_hook=unique, parse_constant=bad_constant)
    except (ValueError, RecursionError):
        return None
    return obj if type(obj) is dict else None


def _parse_sse_frame(raw_frame: bytes) -> dict | None:
    if raw_frame == _SSE_DONE:
        return None
    obj = _parse_sse_object(raw_frame)
    if obj is None:
        return None
    inner = obj.get(_KEY_RESPONSE)
    return inner if type(inner) is dict else obj


def _has_tool_like_part_key(part: dict) -> bool:
    return any(
        isinstance(key, str) and key.lower().replace("_", "") in _TOOL_LIKE_PART_KEYS
        for key in part
    )


def _utf8_bytes(value: object) -> bytes | None:
    if not isinstance(value, str) or type(value) is not str:
        return None
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError:
        return None


def _valid_thought_sig(sig: object) -> bool:
    raw = _utf8_bytes(sig)
    return raw is not None and len(raw) > 0


def _copy_validated_text_fields(part: dict) -> dict[str, object] | None:
    rebuilt: dict[str, object] = {}
    if "text" in part:
        if _utf8_bytes(part["text"]) is None:
            return None
        rebuilt["text"] = part["text"]
    if "thought" in part:
        if type(part["thought"]) is not bool:
            return None
        rebuilt["thought"] = part["thought"]
    if _KEY_THOUGHT_SIG in part:
        if not _valid_thought_sig(part[_KEY_THOUGHT_SIG]):
            return None
        rebuilt[_KEY_THOUGHT_SIG] = part[_KEY_THOUGHT_SIG]
    return rebuilt


def _valid_ascii_call_id(value: object) -> bool:
    return (
        isinstance(value, str)
        and type(value) is str
        and 1 <= len(value) <= 128
        and all(32 <= ord(ch) <= 126 for ch in value)
    )


def _parse_observed_function_call(raw_call: object) -> tuple[ObservedFunctionCall, dict[str, object]] | None:
    if (
        not isinstance(raw_call, dict)
        or type(raw_call) is not dict
        or not {"name"} <= raw_call.keys() <= _ALLOWED_CALL_OBJ_KEYS
    ):
        return None
    name = raw_call["name"]
    args = raw_call.get("args", {}) if "args" not in raw_call else raw_call["args"]
    call_id = raw_call.get("id")
    raw_name = _utf8_bytes(name)
    if raw_name is None or not raw_name or not isinstance(args, dict) or type(args) is not dict:
        return None
    if call_id is not None and not _valid_ascii_call_id(call_id):
        return None
    try:
        canonical = json.dumps(args, separators=(",", ":"), sort_keys=True, ensure_ascii=False, allow_nan=False)
        canonical.encode("utf-8")
    except (TypeError, ValueError):
        return None
    rebuilt_fc: dict[str, object] = {"name": name, "args": json.loads(canonical)}
    if call_id is not None:
        rebuilt_fc["id"] = call_id
    return ObservedFunctionCall(name=name, args_json=canonical, call_id=call_id), rebuilt_fc


def _sanitize_diagnostic_key(raw_key: object) -> str:
    """Keep at most 40 ASCII letters, digits, and underscores from a key name (never a value)."""
    if not isinstance(raw_key, str) or type(raw_key) is not str:
        return "unknown"
    cleaned = "".join(ch for ch in raw_key if ch.isascii() and (ch.isalnum() or ch == "_"))
    return cleaned[:_MAX_DIAGNOSTIC_KEY_LEN] or "unknown"


def _first_unknown_key(part: dict, allowed: frozenset[str]) -> str | None:
    for key in part:
        if key not in allowed:
            return _sanitize_diagnostic_key(key)
    return None


def describe_sse_receipt_error(receipt: InferenceForwardReceipt) -> str:
    """Return a clean user-facing error message for a non-acceptable Google SSE receipt."""
    if receipt.prompt_blocked:
        return PROMPT_BLOCKED_MESSAGE
    if receipt.saw_malformed_frame or receipt.malformed_function_call:
        return "Upstream response contained a malformed SSE frame"
    return "Google upstream returned incomplete 200 SSE stream"


class _SseToolCollector:
    """Collect validated observed functionCalls, thoughtSignatures, and diagnostics during canonical rebuild."""

    def __init__(self, *, allow_function_calls: bool = False):
        self.allow_function_calls = allow_function_calls
        self.calls: list[ObservedFunctionCall] = []
        self.signatures: list[str] = []
        self.malformed_call = False
        self.unknown_part_key: str | None = None
        self.prompt_blocked = False

    def record_unknown_part_key(self, key: str | None) -> None:
        if key is not None and self.unknown_part_key is None:
            self.unknown_part_key = key

    def record_signature(self, sig: str) -> None:
        if sig in self.signatures:
            return
        if len(self.signatures) >= _MAX_OBSERVED_THOUGHT_SIGNATURES:
            self.malformed_call = True
            return
        self.signatures.append(sig)

    def rebuild_function_call_part(self, part: dict) -> dict[str, object] | None:
        if not part.keys() <= _ALLOWED_CALL_PART_KEYS:
            self.record_unknown_part_key(_first_unknown_key(part, _ALLOWED_CALL_PART_KEYS))
            self.malformed_call = True
            return None
        rebuilt: dict[str, object] = {}
        if _KEY_THOUGHT_SIG in part:
            sig = part[_KEY_THOUGHT_SIG]
            if not _valid_thought_sig(sig):
                self.malformed_call = True
                return None
            self.record_signature(sig)
            rebuilt[_KEY_THOUGHT_SIG] = sig
        raw_fc = part[_KEY_FUNCTION_CALL]
        if isinstance(raw_fc, dict) and type(raw_fc) is dict and not raw_fc.keys() <= _ALLOWED_CALL_OBJ_KEYS:
            self.record_unknown_part_key(_first_unknown_key(raw_fc, _ALLOWED_CALL_OBJ_KEYS))
        parsed = _parse_observed_function_call(raw_fc)
        if parsed is None or len(self.calls) >= _MAX_OBSERVED_FUNCTION_CALLS:
            self.malformed_call = True
            return None
        observed, rebuilt_fc = parsed
        self.calls.append(observed)
        rebuilt[_KEY_FUNCTION_CALL] = rebuilt_fc
        return rebuilt


def _record_unknown_key(part: dict, allowed: frozenset[str], collector: _SseToolCollector | None) -> None:
    if collector is not None:
        collector.record_unknown_part_key(_first_unknown_key(part, allowed))


def _rebuild_part(
    part: object, collector: _SseToolCollector | None = None,
) -> tuple[dict[str, object] | None, bool, bool]:
    if not isinstance(part, dict) or type(part) is not dict or not part:
        return None, False, True
    if _KEY_FUNCTION_CALL in part:
        if collector is not None and collector.allow_function_calls:
            return collector.rebuild_function_call_part(part), True, False
        return None, True, False
    if _has_tool_like_part_key(part):
        _record_unknown_key(part, _ALLOWED_TEXT_PART_KEYS, collector)
        return None, True, True
    if not part.keys() <= _ALLOWED_TEXT_PART_KEYS or not (part.keys() & {"text", _KEY_THOUGHT_SIG}):
        _record_unknown_key(part, _ALLOWED_TEXT_PART_KEYS, collector)
        return None, False, True
    rebuilt = _copy_validated_text_fields(part)
    if rebuilt is None:
        return None, False, True
    if collector is not None and _KEY_THOUGHT_SIG in rebuilt:
        collector.record_signature(str(rebuilt[_KEY_THOUGHT_SIG]))
    return rebuilt, False, False


def _validated_nonempty_str(value: object) -> str | None:
    raw = _utf8_bytes(value)
    if not raw:
        return None
    return str(value)


def _rebuild_parts_list(
    parts: object, collector: _SseToolCollector | None,
) -> tuple[list[dict[str, object]] | None, bool, bool]:
    if not isinstance(parts, list) or type(parts) is not list:
        return None, False, True
    rebuilt_parts: list[dict[str, object]] = []
    saw_call = False
    malformed = False
    for part in parts:
        rp, p_call, p_mal = _rebuild_part(part, collector)
        saw_call = saw_call or p_call
        malformed = malformed or p_mal
        if rp is not None:
            rebuilt_parts.append(rp)
    return rebuilt_parts, saw_call, malformed


def _rebuild_content(
    content: object, collector: _SseToolCollector | None = None,
) -> tuple[dict[str, object] | None, bool, bool]:
    if not isinstance(content, dict) or type(content) is not dict:
        return None, False, True
    rebuilt: dict[str, object] = {}
    if "role" in content:
        if content["role"] != "model":
            return None, False, True
        rebuilt["role"] = "model"
    saw_call = False
    malformed = False
    if _KEY_PARTS in content:
        rebuilt_parts, saw_call, malformed = _rebuild_parts_list(content[_KEY_PARTS], collector)
        if rebuilt_parts is None:
            return None, False, True
        rebuilt[_KEY_PARTS] = rebuilt_parts
    return (rebuilt or None), saw_call, malformed


def _rebuild_candidate(
    candidate: object, collector: _SseToolCollector | None = None,
) -> tuple[dict[str, object] | None, str | None, bool, bool]:
    if not isinstance(candidate, dict) or type(candidate) is not dict:
        return None, None, False, True
    rebuilt: dict[str, object] = {}
    finish: str | None = None
    saw_call = False
    malformed = False
    if _KEY_CONTENT in candidate:
        rc, saw_call, malformed = _rebuild_content(candidate[_KEY_CONTENT], collector)
        if rc is not None:
            rebuilt[_KEY_CONTENT] = rc
    if _KEY_FINISH_REASON in candidate and candidate[_KEY_FINISH_REASON] is not None:
        reason = _validated_nonempty_str(candidate[_KEY_FINISH_REASON])
        if reason is None:
            malformed = True
        else:
            finish = reason
            rebuilt[_KEY_FINISH_REASON] = reason
    if "index" in candidate:
        idx = _non_neg_int(candidate["index"])
        if idx is None:
            malformed = True
        else:
            rebuilt["index"] = idx
    return (rebuilt or None), finish, saw_call, malformed


def _rebuild_candidates_list(
    cands: object, collector: _SseToolCollector | None = None,
) -> tuple[list[dict[str, object]] | None, str | None, bool, bool]:
    if not isinstance(cands, list) or type(cands) is not list:
        return None, None, False, True
    rebuilt: list[dict[str, object]] = []
    finish: str | None = None
    saw_call = False
    malformed = False
    for cand in cands:
        rc, reason, c_call, c_mal = _rebuild_candidate(cand, collector)
        if reason is not None:
            finish = reason
        saw_call = saw_call or c_call
        malformed = malformed or c_mal
        if rc is not None:
            rebuilt.append(rc)
    return (rebuilt or None), finish, saw_call, malformed


def _check_prompt_feedback_blocked(body: dict, collector: _SseToolCollector | None) -> None:
    if collector is None:
        return
    feedback = body.get("promptFeedback")
    if type(feedback) is dict:
        reason = feedback.get("blockReason")
        if type(reason) is str and reason:
            collector.prompt_blocked = True


def _rebuild_response_body(
    body: dict, collector: _SseToolCollector | None = None,
) -> tuple[dict[str, object] | None, str | None, tuple[int | None, int | None, int | None, int | None], bool, bool]:
    _check_prompt_feedback_blocked(body, collector)
    rebuilt: dict[str, object] = {}
    finish: str | None = None
    usage_tuple: tuple[int | None, int | None, int | None, int | None] = (None, None, None, None)
    saw_call = False
    malformed = False
    if _KEY_CANDIDATES in body:
        rcands, finish, saw_call, c_mal = _rebuild_candidates_list(body[_KEY_CANDIDATES], collector)
        malformed = malformed or c_mal
        if rcands is not None:
            rebuilt[_KEY_CANDIDATES] = rcands
    if _KEY_USAGE in body:
        rusage, parsed_usage, u_mal = _rebuild_usage_metadata(body[_KEY_USAGE])
        malformed = malformed or u_mal
        if rusage is not None:
            rebuilt[_KEY_USAGE] = rusage
        if parsed_usage[0] is not None:
            usage_tuple = parsed_usage
    if _KEY_MODEL_VERSION in body:
        mv = _validated_nonempty_str(body[_KEY_MODEL_VERSION])
        if mv is None:
            malformed = True
        else:
            rebuilt[_KEY_MODEL_VERSION] = mv
    return (rebuilt or None), finish, usage_tuple, saw_call, malformed


def _unwrap_sse_envelope(obj: dict) -> tuple[dict | None, bool]:
    if _KEY_RESPONSE in obj:
        inner = obj[_KEY_RESPONSE]
        if type(inner) is not dict or _KEY_CANDIDATES in obj:
            return None, True
        return inner, True
    return obj, False


def _encode_canonical_sse_frame(body: dict[str, object], *, wrapped: bool) -> bytes:
    emitted = {_KEY_RESPONSE: body} if wrapped else body
    payload = json.dumps(emitted, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    return b"data: " + payload + b"\r\n\r\n"


def _walk_json_strings(node: object, out: list[str]) -> None:
    stack = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str) and type(cur) is str:
            out.append(cur)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)


def extract_sse_decoded_strings(raw_sse: bytes) -> tuple[str, ...]:
    """Extract all decoded JSON strings across every SSE frame before unknown keys are dropped."""
    strings: list[str] = []
    for raw_frame in _extract_sse_events(raw_sse)[0]:
        if raw_frame == _SSE_DONE:
            continue
        try:
            parsed = json.loads(raw_frame.decode("utf-8", errors="replace"), object_pairs_hook=list)
        except (ValueError, RecursionError):
            continue
        _walk_json_strings(parsed, strings)
    return tuple(strings)


def _process_one_sse_frame(
    raw_frame: bytes, collector: _SseToolCollector,
) -> tuple[bytes | None, str | None, tuple[int | None, int | None, int | None, int | None], bool, bool]:
    obj = _parse_sse_object(raw_frame)
    if obj is None:
        return None, None, (None, None, None, None), False, True
    inner, wrapped = _unwrap_sse_envelope(obj)
    if inner is None:
        return None, None, (None, None, None, None), False, True
    rebuilt, reason, parsed_usage, has_call, frame_mal = _rebuild_response_body(inner, collector)
    can_emit = rebuilt is not None and not frame_mal and (collector.allow_function_calls or not has_call)
    encoded = _encode_canonical_sse_frame(rebuilt, wrapped=wrapped) if can_emit else None
    return encoded, reason, parsed_usage, has_call, frame_mal


def _accumulate_sse_frames(
    frames: list[bytes], collector: _SseToolCollector, *, initial_malformed: bool,
) -> tuple[str | None, bool, bool, tuple[int | None, int | None, int | None, int | None], list[bytes]]:
    finish_reason: str | None = None
    saw_function_call = False
    saw_malformed_frame = initial_malformed
    usage_tuple: tuple[int | None, int | None, int | None, int | None] = (None, None, None, None)
    canonical_chunks: list[bytes] = []
    for raw_frame in frames:
        if raw_frame == _SSE_DONE:
            continue
        encoded, reason, parsed_usage, has_call, frame_mal = _process_one_sse_frame(raw_frame, collector)
        if reason is not None:
            finish_reason = reason
        if parsed_usage[0] is not None:
            usage_tuple = parsed_usage
        saw_function_call = saw_function_call or has_call
        saw_malformed_frame = saw_malformed_frame or frame_mal
        if encoded is not None:
            canonical_chunks.append(encoded)
    return finish_reason, saw_function_call, saw_malformed_frame, usage_tuple, canonical_chunks


def _extract_upstream_error_status(raw_body: bytes) -> str | None:
    """Strictly extract closed Google RPC error.status from <= 4 KiB JSON; never touch error.message."""
    if type(raw_body) is not bytes or not 0 < len(raw_body) <= _MAX_ERROR_STATUS_BYTES:
        return None
    try:
        parsed = json.loads(raw_body.decode("utf-8"), object_pairs_hook=unique, parse_constant=bad_constant)
    except (ValueError, RecursionError):
        return None
    if type(parsed) is not dict:
        return None
    err = parsed.get("error")
    if type(err) is not dict:
        return None
    code = err.get("status")
    return code if type(code) is str and code in _ALLOWED_UPSTREAM_ERROR_STATUSES else None


def parse_inference_sse_receipt(
    status: int, raw_sse: bytes, *, allow_function_calls: bool = False,
) -> InferenceForwardReceipt:
    """Strictly parse SSE frames and rebuild canonical closed-schema SSE on the host forwarder."""
    if status != 200:
        return InferenceForwardReceipt(
            status,
            raw_sse,
            False,
            None,
            None,
            None,
            None,
            None,
            False,
            False,
            b"",
            upstream_error_status=_extract_upstream_error_status(raw_sse),
        )
    frames, initial_malformed = _extract_sse_events(raw_sse)
    collector = _SseToolCollector(allow_function_calls=allow_function_calls)
    finish_reason, saw_function_call, saw_malformed_frame, usage_tuple, canonical_chunks = _accumulate_sse_frames(
        frames, collector, initial_malformed=initial_malformed,
    )
    if collector.unknown_part_key is not None:
        _LOGGER.warning("Refused Google SSE part with unknown key: %s", collector.unknown_part_key)
    complete = finish_reason is not None and not saw_malformed_frame and not collector.malformed_call
    canonical_ok = complete and (allow_function_calls or not saw_function_call)
    canonical_sse = b"".join(canonical_chunks) if canonical_ok else b""
    return InferenceForwardReceipt(
        status=200,
        raw_sse=raw_sse,
        complete_200_sse=complete,
        finish_reason=finish_reason,
        prompt_tokens=usage_tuple[0],
        candidates_tokens=usage_tuple[1],
        thoughts_tokens=usage_tuple[2],
        total_tokens=usage_tuple[3],
        saw_function_call=saw_function_call,
        saw_malformed_frame=saw_malformed_frame,
        canonical_sse=canonical_sse,
        function_calls=tuple(collector.calls),
        thought_signatures=tuple(collector.signatures),
        malformed_function_call=collector.malformed_call,
        unknown_part_key=collector.unknown_part_key,
        prompt_blocked=collector.prompt_blocked and finish_reason is None,
    )


def _inference_request_packet(
    authorization: bytes, body: bytes, *, max_request_bytes: int | None = None,
) -> tuple[str, bytes, int]:
    host, method, target, media, default_max_request, max_reply = MetadataRoute.STREAM_GENERATE_CONTENT.value
    effective_max = default_max_request if max_request_bytes is None else max_request_bytes
    if (
        not isinstance(effective_max, int)
        or type(effective_max) is not int
        or not 1 <= effective_max <= _MAX_TOOLS_INFERENCE_BODY
    ):
        raise _MetadataSetupError("Invalid Google inference request bound")
    if type(body) is not bytes or not 0 < len(body) <= effective_max:
        raise _MetadataSetupError("Invalid Google inference request size")
    authorized = (
        type(authorization) is bytes
        and len(authorization) <= 8199
        and authorization.startswith(b"Bearer ")
        and _valid_bearer(authorization[7:])
    )
    if not authorized:
        raise _MetadataSetupError("Invalid Google inference authorization")
    packet = [
        method + b" " + target + b" HTTP/1.1",
        b"Host: " + host.encode("ascii"),
        b"Accept: text/event-stream",
        b"Accept-Encoding: identity",
        b"Connection: close",
        b"User-Agent: oc-sandbox",
        b"Authorization: " + authorization,
        b"Content-Type: " + media,
        b"Content-Length: " + str(len(body)).encode("ascii"),
    ]
    return host, b"\r\n".join(packet) + _DELIMITER + body, max_reply


def _parse_inference_status_and_headers(head: bytes) -> tuple[int, dict[bytes, bytes]]:
    status_line, *lines = head.split(b"\r\n")
    match = re.fullmatch(rb"HTTP/1\.1 (\d{3}) [ -~]*", status_line)
    if match is None:
        raise _ResponseRefused(_INVALID_RESPONSE_FRAMING, TokenStage.FRAMING)
    status = int(match[1])
    fields: dict[bytes, bytes] = {}
    for line in lines:
        name, sep, value = line.partition(b":")
        low = name.lower()
        if not sep or not _HEADER_NAME.fullmatch(low) or not re.fullmatch(rb"[ -~]*", value):
            raise _ResponseRefused("Invalid Google inference response header", TokenStage.HEADER)
        if low == b"vary":
            continue
        if low in fields:
            raise _ResponseRefused("Duplicate Google inference response header", TokenStage.DUPLICATE_HEADER)
        fields[low] = value.strip(b" ")
    if {b"trailer", b"upgrade"} & fields.keys() or fields.get(b"content-encoding", b"identity").lower() != b"identity":
        raise _ResponseRefused(_INVALID_RESPONSE_FRAMING, TokenStage.FRAMING)
    return status, fields


def _read_close_delimited(connection, body: bytearray, limit: int, deadline: float) -> bytes:
    while len(body) <= limit:
        try:
            chunk = _recv(connection, min(16384, limit - len(body) + 1), deadline)
        except ssl.SSLEOFError:
            break
        if not chunk:
            break
        body.extend(chunk)
    if len(body) > limit:
        raise _ResponseRefused(_INVALID_RESPONSE_FRAMING, TokenStage.FRAMING)
    return bytes(body)


def _read_inference_sized_body(connection, body: bytearray, size: int, deadline: float) -> bytes:
    while len(body) < size:
        chunk = _recv(connection, min(16384, size - len(body)), deadline)
        if not chunk:
            raise _ResponseRefused("Incomplete Google inference response", TokenStage.FRAMING)
        body.extend(chunk)
    return bytes(body)


def _read_inference_body(connection, body: bytearray, fields: dict[bytes, bytes], limit: int, deadline: float) -> bytes:
    transfer = fields.get(b"transfer-encoding")
    if transfer is not None:
        if transfer.lower() != b"chunked" or b"content-length" in fields:
            raise _ResponseRefused(_INVALID_RESPONSE_FRAMING, TokenStage.FRAMING)
        return bytes(_chunked_body(connection, body, limit, deadline))
    length = fields.get(b"content-length")
    if length is not None:
        if not _INFERENCE_REPLY_LENGTH.fullmatch(length) or not len(body) <= int(length) <= limit:
            raise _ResponseRefused(_INVALID_RESPONSE_FRAMING, TokenStage.FRAMING)
        return _read_inference_sized_body(connection, body, int(length), deadline)
    return _read_close_delimited(connection, body, limit, deadline)


def _write_all_nonblocking(connection, packet: bytes, deadline: float) -> None:
    view = memoryview(packet)
    offset = 0
    while offset < len(view):
        remaining = _remaining(deadline)
        try:
            written = connection.send(view[offset:])
        except (ssl.SSLWantWriteError, BlockingIOError):
            select.select([], [connection], [], min(0.1, remaining))
            continue
        if written <= 0:
            raise MetadataDestinationError("Google inference write was incomplete")
        offset += written


def _send_all_under_gate(connection, packet: bytes, deadline: float, deliver) -> None:
    owner = get_ident()
    active = True
    attempted = False
    sent = False
    connection.settimeout(0)

    def send():
        nonlocal attempted, sent
        if get_ident() != owner or not active or attempted:
            raise MetadataDestinationError("Google inference write authority is unavailable")
        attempted = True
        _write_all_nonblocking(connection, packet, deadline)
        sent = True

    try:
        deliver(send)
    finally:
        active = False
        packet = b""
        connection = None
    if not sent:
        raise MetadataDestinationError("Google inference request was not sent")


def _is_sse_content_type(raw_ctype: bytes) -> bool:
    parts = [p.strip().lower() for p in raw_ctype.split(b";")]
    if not parts or parts[0] != _SSE:
        return False
    return len(parts) == 1 or (len(parts) == 2 and parts[1] == b"charset=utf-8")


def exchange_inference_sse(
    *,
    authorization: bytes,
    body: bytes,
    deadline: float,
    deliver: Callable[[Callable[[], None]], None],
    max_request_bytes: int | None = None,
    allow_function_calls: bool = False,
) -> InferenceForwardReceipt:
    """Send one validated streamGenerateContent?alt=sse request and return a host receipt."""
    if _remaining(deadline) > _MAX_INFERENCE_SECONDS:
        raise _MetadataSetupError("Google inference deadline exceeds the operation limit")
    host, packet, limit = _inference_request_packet(authorization, body, max_request_bytes=max_request_bytes)
    try:
        with _metadata_connection(host, deadline) as connection:
            _send_all_under_gate(connection, packet, deadline, deliver)
            head, _, initial_body = _response_head(connection, deadline)
            status, fields = _parse_inference_status_and_headers(bytes(head))
            if status == 200 and not _is_sse_content_type(fields.get(b"content-type", b"")):
                raise _ResponseRefused(_INVALID_RESPONSE_FRAMING, TokenStage.FRAMING)
            raw = _read_inference_body(connection, initial_body, fields, limit, deadline)
            return parse_inference_sse_receipt(status, raw, allow_function_calls=allow_function_calls)
    except (MetadataDestinationError, OSError) as error:
        if isinstance(error, MetadataDestinationError):
            raise
        raise MetadataDestinationError("Google inference transport did not settle") from None
