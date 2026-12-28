"""Read one measured standalone ACP request on a private enrollment connection."""

import base64
from dataclasses import dataclass, field
import json
import math
import re
from threading import Lock
import time
from urllib.parse import quote_from_bytes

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
_INFERENCE_TOOLS_REQ_KEYS = _INFERENCE_REQ_KEYS | {"tools"}
_INFERENCE_GEN_KEYS = frozenset({"maxOutputTokens"})
_DECL_ALLOWED_KEYS = frozenset({"name", "description", "parametersJsonSchema"})
_FUNC_CALL_PART_KEYS = frozenset({"functionCall", "thoughtSignature"})
_FUNC_CALL_OBJ_KEYS = frozenset({"id", "name", "args"})
_FUNC_RESP_OBJ_KEYS = frozenset({"id", "name", "response"})
_DENIED_RESP_KEYS = frozenset({"output", "error"})
_KEY_FUNCTION_CALL = "functionCall"
_KEY_FUNCTION_RESPONSE = "functionResponse"
_KEY_THOUGHT_SIGNATURE = "thoughtSignature"
_KEY_DESCRIPTION = "description"
_KEY_PARAMS_SCHEMA = "parametersJsonSchema"
_KEY_FUNCTION_DECLS = "functionDeclarations"
_ERR_INVALID_DECL = "Invalid inference function declaration"
_ERR_INVALID_PART = "Invalid inference tool part"
_MAX_OUTPUT_TOKENS = 65_535
_SERVER_OVERHEAD_TOKENS = 16_384
_MAX_INFERENCE_BODY = 524_288
_MAX_TOOLS_INFERENCE_BODY = 786_432
_MAX_DECL_DESC_BYTES = 8_192
_MAX_DECL_DEPTH = 16
_MAX_TOOL_JSON_DEPTH = 32
_MAX_TOOL_JSON_NODES = 4_096
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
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


def _validate_request_authorization(authorization: bytes | None, *, token: bool, refresh: bool) -> None:
    if refresh:
        return
    authorized = (
        _valid_client(authorization)
        if token
        else authorization.startswith(b"Bearer ") and _valid_bearer(authorization[7:])
    )
    if not authorized:
        raise MetadataIngressError("Invalid native metadata authorization framing")


def _read_request(connection, route, deadline, *, refresh=False, max_body=None):
    host, method, target, media, route_max_body, _ = route.value
    limit = route_max_body if max_body is None else max_body
    target_line, lines, initial_body = _read_header(connection, deadline)
    if target_line != method + b" " + target + b" HTTP/1.1":
        raise MetadataIngressError("Unexpected native metadata request route")
    token = route is MetadataRoute.TOKEN
    if refresh:
        expected = _REFRESH_HEADERS
    else:
        expected = _TOKEN_HEADERS if token else _COMMON_HEADERS
    fields = _fields(lines, expected)
    connection_modes = (b"close", b"keep-alive") if token else (b"close",)
    if (fields[b"host"] != host.encode("ascii") or fields[b"content-type"] != media
            or fields[b"connection"] not in connection_modes):
        raise MetadataIngressError("Unexpected native metadata request framing")
    authorization = fields.get(b"authorization")
    _validate_request_authorization(authorization, token=token, refresh=refresh)
    length = fields[b"content-length"]
    length_re = _INFERENCE_LENGTH if route is MetadataRoute.STREAM_GENERATE_CONTENT else _LENGTH
    if not length_re.fullmatch(length) or int(length) > limit:
        raise MetadataIngressError("Invalid native metadata request length")
    return NativeMetadataRequest(route, authorization, _read_body(connection, initial_body, int(length), deadline))


def _read_bounded_request(connection, route, deadline, *, refresh=False, max_body_override=None):
    try:
        _remaining(deadline)
        return _read_request(
            connection,
            route,
            min(deadline, time.monotonic() + _REQUEST_SECONDS),
            refresh=refresh,
            max_body=max_body_override,
        )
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


def read_inference_request(
    connection, *, route: MetadataRoute, deadline: float, allow_tools: bool = False,
) -> NativeMetadataRequest:
    """Read one measured inference-session request (512 KiB text-only; 768 KiB when allow_tools=True)."""
    if type(route) is not MetadataRoute or route not in _INFERENCE_ROUTES:
        raise MetadataIngressError("Native inference route is unavailable")
    if type(allow_tools) is not bool:
        raise MetadataIngressError("Invalid allow_tools flag")
    max_body = _MAX_TOOLS_INFERENCE_BODY if (allow_tools and route is MetadataRoute.STREAM_GENERATE_CONTENT) else None
    return _read_bounded_request(
        connection,
        route,
        deadline,
        refresh=(route is MetadataRoute.TOKEN),
        max_body_override=max_body,
    )


@dataclass(frozen=True, slots=True)
class _ToolValidationPolicy:
    """Closed per-turn validation sets for tools-enabled inference requests."""

    declared_tools: frozenset[str] = frozenset()
    callable_tools: frozenset[str] = frozenset()
    thought_signatures: frozenset[str] = frozenset()
    denied_or_unknown_calls: frozenset[tuple[str, str | None]] = frozenset()

    @property
    def allow_tools(self) -> bool:
        return bool(self.declared_tools)


def _push_json_dict(cur: dict, depth: int, stack: list[tuple[object, int]], error_msg: str) -> None:
    for key, item in cur.items():
        if not isinstance(key, str) or type(key) is not str:
            raise MetadataIngressError(error_msg)
        stack.append((item, depth + 1))


def _validate_json_node(cur: object, depth: int, stack: list[tuple[object, int]], error_msg: str) -> None:
    if isinstance(cur, dict) and type(cur) is dict:
        _push_json_dict(cur, depth, stack, error_msg)
        return
    if isinstance(cur, list) and type(cur) is list:
        stack.extend((item, depth + 1) for item in cur)
        return
    if isinstance(cur, float) and type(cur) is float:
        if not math.isfinite(cur):
            raise MetadataIngressError(error_msg)
        return
    if not (cur is None or type(cur) in (bool, int, str)):
        raise MetadataIngressError(error_msg)


def _validate_json_tree(value: object, *, max_depth: int, max_nodes: int, error_msg: str) -> None:
    stack: list[tuple[object, int]] = [(value, 0)]
    nodes = 0
    while stack:
        cur, depth = stack.pop()
        nodes += 1
        if depth > max_depth or nodes > max_nodes:
            raise MetadataIngressError(error_msg)
        _validate_json_node(cur, depth, stack, error_msg)


def _validate_function_declaration(decl: object, allowed_declared: frozenset[str], seen: set[str]) -> dict[str, object]:
    if (
        not isinstance(decl, dict)
        or type(decl) is not dict
        or not {"name"} <= decl.keys() <= _DECL_ALLOWED_KEYS
    ):
        raise MetadataIngressError(_ERR_INVALID_DECL)
    name = decl["name"]
    if not isinstance(name, str) or type(name) is not str or name not in allowed_declared or name in seen:
        raise MetadataIngressError(_ERR_INVALID_DECL)
    seen.add(name)
    cleaned: dict[str, object] = {"name": name}
    if _KEY_DESCRIPTION in decl:
        desc = decl[_KEY_DESCRIPTION]
        if not isinstance(desc, str) or type(desc) is not str or len(desc.encode("utf-8")) > _MAX_DECL_DESC_BYTES:
            raise MetadataIngressError(_ERR_INVALID_DECL)
        cleaned[_KEY_DESCRIPTION] = desc
    if _KEY_PARAMS_SCHEMA in decl:
        schema = decl[_KEY_PARAMS_SCHEMA]
        if not isinstance(schema, dict) or type(schema) is not dict:
            raise MetadataIngressError(_ERR_INVALID_DECL)
        _validate_json_tree(schema, max_depth=_MAX_DECL_DEPTH, max_nodes=_MAX_TOOL_JSON_NODES, error_msg=_ERR_INVALID_DECL)
        cleaned[_KEY_PARAMS_SCHEMA] = schema
    return cleaned


def _validate_tools_field(tools: object, allowed_declared: frozenset[str]) -> list[dict[str, object]]:
    if (
        not isinstance(tools, list)
        or type(tools) is not list
        or len(tools) != 1
        or not isinstance(tools[0], dict)
        or type(tools[0]) is not dict
        or tools[0].keys() != {_KEY_FUNCTION_DECLS}
    ):
        raise MetadataIngressError(_ERR_INVALID_DECL)
    raw_decls = tools[0][_KEY_FUNCTION_DECLS]
    if not isinstance(raw_decls, list) or type(raw_decls) is not list or len(raw_decls) != len(allowed_declared):
        raise MetadataIngressError(_ERR_INVALID_DECL)
    seen: set[str] = set()
    cleaned = [_validate_function_declaration(decl, allowed_declared, seen) for decl in raw_decls]
    return [{_KEY_FUNCTION_DECLS: cleaned}]


def _validate_tool_call_identity(obj: dict, policy: _ToolValidationPolicy) -> tuple[str, str | None, bool]:
    name = obj["name"]
    call_id = obj.get("id")
    if not isinstance(name, str) or type(name) is not str or not name:
        raise MetadataIngressError(_ERR_INVALID_PART)
    if call_id is not None and not _valid_ascii_id(call_id):
        raise MetadataIngressError(_ERR_INVALID_PART)
    is_callable = name in policy.callable_tools
    if not is_callable and (name, call_id) not in policy.denied_or_unknown_calls:
        raise MetadataIngressError(_ERR_INVALID_PART)
    return name, call_id, is_callable


def _validate_function_call_part(part: dict, policy: _ToolValidationPolicy) -> dict[str, object]:
    if not {_KEY_FUNCTION_CALL} <= part.keys() <= _FUNC_CALL_PART_KEYS:
        raise MetadataIngressError(_ERR_INVALID_PART)
    fc = part[_KEY_FUNCTION_CALL]
    if not isinstance(fc, dict) or type(fc) is not dict or not {"name", "args"} <= fc.keys() <= _FUNC_CALL_OBJ_KEYS:
        raise MetadataIngressError(_ERR_INVALID_PART)
    name, call_id, _ = _validate_tool_call_identity(fc, policy)
    args = fc["args"]
    if not isinstance(args, dict) or type(args) is not dict:
        raise MetadataIngressError(_ERR_INVALID_PART)
    _validate_json_tree(args, max_depth=_MAX_TOOL_JSON_DEPTH, max_nodes=_MAX_TOOL_JSON_NODES, error_msg=_ERR_INVALID_PART)
    cleaned_fc: dict[str, object] = {"name": name, "args": args}
    if call_id is not None:
        cleaned_fc["id"] = call_id
    cleaned_part: dict[str, object] = {_KEY_FUNCTION_CALL: cleaned_fc}
    if _KEY_THOUGHT_SIGNATURE in part:
        sig = part[_KEY_THOUGHT_SIGNATURE]
        if (
            not isinstance(sig, str)
            or type(sig) is not str
            or not sig
            or sig not in policy.thought_signatures
        ):
            raise MetadataIngressError(_ERR_INVALID_PART)
        cleaned_part[_KEY_THOUGHT_SIGNATURE] = sig
    return cleaned_part


def _validate_function_response_part(part: dict, policy: _ToolValidationPolicy) -> dict[str, object]:
    if part.keys() != {_KEY_FUNCTION_RESPONSE}:
        raise MetadataIngressError(_ERR_INVALID_PART)
    fr = part[_KEY_FUNCTION_RESPONSE]
    if not isinstance(fr, dict) or type(fr) is not dict or not {"name", "response"} <= fr.keys() <= _FUNC_RESP_OBJ_KEYS:
        raise MetadataIngressError(_ERR_INVALID_PART)
    name, call_id, is_callable = _validate_tool_call_identity(fr, policy)
    resp = fr["response"]
    if not isinstance(resp, dict) or type(resp) is not dict:
        raise MetadataIngressError(_ERR_INVALID_PART)
    if not is_callable:
        if not resp or not resp.keys() <= _DENIED_RESP_KEYS or any(
            not isinstance(val, str) or type(val) is not str for val in resp.values()
        ):
            raise MetadataIngressError(_ERR_INVALID_PART)
    else:
        _validate_json_tree(resp, max_depth=_MAX_TOOL_JSON_DEPTH, max_nodes=_MAX_TOOL_JSON_NODES, error_msg=_ERR_INVALID_PART)
    cleaned_fr: dict[str, object] = {"name": name, "response": resp}
    if call_id is not None:
        cleaned_fr["id"] = call_id
    return {_KEY_FUNCTION_RESPONSE: cleaned_fr}


def _validate_one_model_tool_part(part: object, policy: _ToolValidationPolicy) -> dict[str, object]:
    if not isinstance(part, dict) or type(part) is not dict:
        raise MetadataIngressError(_ERR_INVALID_PART)
    if part.keys() == {"text"} and type(part["text"]) is str:
        return {"text": part["text"]}
    if _KEY_FUNCTION_CALL in part:
        return _validate_function_call_part(part, policy)
    if _KEY_FUNCTION_RESPONSE in part:
        return _validate_function_response_part(part, policy)
    raise MetadataIngressError(_ERR_INVALID_PART)


def _validate_model_tool_parts(parts: object, policy: _ToolValidationPolicy) -> list[dict[str, object]]:
    if not isinstance(parts, list) or type(parts) is not list or not parts:
        raise MetadataIngressError("Invalid inference message parts")
    return [_validate_one_model_tool_part(part, policy) for part in parts]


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


def _validate_contents(contents: object, *, policy: _ToolValidationPolicy | None = None) -> list[dict[str, object]]:
    if not isinstance(contents, list) or type(contents) is not list or not contents:
        raise MetadataIngressError("Invalid inference contents")
    allow_tools = policy is not None and policy.allow_tools
    cleaned: list[dict[str, object]] = []
    for entry in contents:
        if type(entry) is not dict or entry.keys() != {"role", "parts"} or entry["role"] not in ("user", "model"):
            raise MetadataIngressError("Invalid inference content item")
        role = entry["role"]
        parts = (
            _validate_model_tool_parts(entry["parts"], policy)
            if allow_tools and role == "model"
            else _validate_text_parts(entry["parts"])
        )
        cleaned.append({"role": role, "parts": parts})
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


def _validate_generation_config(
    value: object, *, max_output_tokens: int = _MAX_OUTPUT_TOKENS,
) -> dict[str, int]:
    if value is None:
        return {"maxOutputTokens": max_output_tokens}
    if not isinstance(value, dict) or type(value) is not dict or not value.keys() <= _INFERENCE_GEN_KEYS:
        raise MetadataIngressError("Unmeasured generationConfig key refused")
    raw_max = value.get("maxOutputTokens")
    if raw_max is None:
        return {"maxOutputTokens": max_output_tokens}
    if type(raw_max) is not int or raw_max < 1:
        raise MetadataIngressError("Invalid maxOutputTokens")
    return {"maxOutputTokens": min(raw_max, max_output_tokens)}


def _validate_inference_request_object(
    req: object,
    *,
    policy: _ToolValidationPolicy | None = None,
    max_output_tokens: int = _MAX_OUTPUT_TOKENS,
) -> dict[str, object]:
    allow_tools = policy is not None and policy.allow_tools
    allowed_keys = _INFERENCE_TOOLS_REQ_KEYS if allow_tools else _INFERENCE_REQ_KEYS
    if not isinstance(req, dict) or type(req) is not dict or not {"contents"} <= req.keys() <= allowed_keys:
        raise MetadataIngressError("Unmeasured request key refused by host forwarder")
    cleaned: dict[str, object] = {
        "contents": _validate_contents(req["contents"], policy=policy),
        "generationConfig": _validate_generation_config(
            req.get("generationConfig"), max_output_tokens=max_output_tokens
        ),
    }
    if "systemInstruction" in req:
        cleaned["systemInstruction"] = _validate_system_instruction(req["systemInstruction"])
    if "toolConfig" in req:
        cleaned["toolConfig"] = _validate_tool_config(req["toolConfig"])
    if "sessionId" in req:
        if not _valid_ascii_id(req["sessionId"]):
            raise MetadataIngressError("Invalid inference sessionId")
        cleaned["sessionId"] = req["sessionId"]
    if allow_tools:
        if "tools" not in req:
            raise MetadataIngressError(_ERR_INVALID_DECL)
        cleaned["tools"] = _validate_tools_field(req["tools"], policy.declared_tools)
    return cleaned


def _canary_variants(canary: bytes) -> tuple[bytes, ...]:
    variants: list[bytes] = [canary]
    trim = len(canary) >= 9 and len(canary) % 3 != 0
    for encoder in (base64.b64encode, base64.urlsafe_b64encode):
        encoded = encoder(canary).rstrip(b"=")
        variant = encoded[:-1] if trim else encoded
        if variant not in variants:
            variants.append(variant)
    pct = quote_from_bytes(canary, safe=b"").encode("ascii")
    variants.append(pct)
    low_pct = pct.lower()
    if low_pct != pct:
        variants.append(low_pct)
    return tuple(variants)


def contains_secret_canary(
    payload: bytes,
    secret_canaries: tuple[bytes, ...],
    *,
    decoded_strings: tuple[str, ...] = (),
) -> bool:
    """Return True if any canary appears raw, JSON-escaped, base64, URL-encoded, or inside decoded strings."""
    if not secret_canaries:
        return False
    ascii_form = json.dumps(payload.decode("utf-8", errors="replace"), ensure_ascii=True).encode("ascii")
    decoded_blob = b"\n".join(text.encode("utf-8", errors="replace") for text in decoded_strings) if decoded_strings else b""
    for canary in secret_canaries:
        if not canary:
            continue
        for variant in _canary_variants(canary):
            if variant in payload or variant in ascii_form or (decoded_blob and variant in decoded_blob):
                return True
    return False


def _check_secret_canaries(reencoded: bytes, secret_canaries: tuple[bytes, ...]) -> None:
    if contains_secret_canary(reencoded, secret_canaries):
        raise MetadataIngressError("Inference body contained a staged credential canary")


_MAX_REQUEST_JSON_DEPTH = 64


def _sanitize_json_value(val: object, depth: int, stack: list[tuple[object, object, int]]) -> object:
    if isinstance(val, str) and type(val) is str:
        return _SURROGATE_RE.sub("\ufffd", val)
    if isinstance(val, dict) and type(val) is dict:
        child: dict[object, object] = {}
        stack.append((val, child, depth + 1))
        return child
    if isinstance(val, list) and type(val) is list:
        child_list: list[object] = []
        stack.append((val, child_list, depth + 1))
        return child_list
    return val


def _sanitize_json_dict(node: dict, depth: int, stack: list[tuple[object, object, int]]) -> dict[object, object]:
    out: dict[object, object] = {}
    for key, val in node.items():
        if isinstance(key, str) and _SURROGATE_RE.search(key) is not None:
            raise MetadataIngressError("Invalid surrogate in inference JSON key")
        out[key] = _sanitize_json_value(val, depth, stack)
    return out


def _sanitize_request_surrogates(root: object) -> object:
    """Iteratively replace lone UTF-16 surrogates in JSON string values with U+FFFD; refuse in keys."""
    stack: list[tuple[object, object, int]] = []
    target = _sanitize_json_value(root, -1, stack)
    while stack:
        src, dst, depth = stack.pop()
        if depth > _MAX_REQUEST_JSON_DEPTH:
            raise MetadataIngressError("Inference JSON exceeded maximum nesting depth")
        if isinstance(src, dict) and isinstance(dst, dict):
            dst.update(_sanitize_json_dict(src, depth, stack))
        else:
            dst.extend(_sanitize_json_value(item, depth, stack) for item in src)  # type: ignore[union-attr]
    return target


def validate_inference_request_body(
    raw_body: bytes,
    *,
    expected_model: str,
    secret_canaries: tuple[bytes, ...] = (),
    allowed_declared_tools: frozenset[str] = frozenset(),
    allowed_callable_tools: frozenset[str] = frozenset(),
    allowed_thought_signatures: frozenset[str] = frozenset(),
    observed_denied_or_unknown_calls: frozenset[tuple[str, str | None]] = frozenset(),
    max_output_tokens: int = _MAX_OUTPUT_TOKENS,
) -> tuple[bytes, int]:
    """Validate strict measured allowlist, clamp maxOutputTokens, scan canaries, and re-encode."""
    if type(max_output_tokens) is not int or not 1 <= max_output_tokens <= _MAX_OUTPUT_TOKENS:
        raise MetadataIngressError("Invalid max_output_tokens bound")
    if not allowed_callable_tools <= allowed_declared_tools:
        raise MetadataIngressError("Invalid inference tool policy")
    policy = _ToolValidationPolicy(
        declared_tools=allowed_declared_tools,
        callable_tools=allowed_callable_tools,
        thought_signatures=allowed_thought_signatures,
        denied_or_unknown_calls=observed_denied_or_unknown_calls,
    )
    max_body = _MAX_TOOLS_INFERENCE_BODY if policy.allow_tools else _MAX_INFERENCE_BODY
    if type(raw_body) is not bytes or not 0 < len(raw_body) <= max_body:
        raise MetadataIngressError("Invalid inference body size")
    try:
        parsed = json.loads(raw_body.decode("utf-8"), object_pairs_hook=unique, parse_constant=bad_constant)
    except (ValueError, RecursionError):
        raise MetadataIngressError("Invalid inference JSON body") from None
    parsed = _sanitize_request_surrogates(parsed)
    if type(parsed) is not dict or parsed.keys() != _INFERENCE_TOP_KEYS:
        raise MetadataIngressError("Invalid inference top-level keys")
    if parsed["model"] != expected_model or not _valid_ascii_id(parsed["project"]):
        raise MetadataIngressError("Inference model or project mismatch")
    cleaned = {
        "model": expected_model,
        "project": parsed["project"],
        "request": _validate_inference_request_object(
            parsed["request"], policy=policy, max_output_tokens=max_output_tokens,
        ),
    }
    reencoded = json.dumps(cleaned, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(reencoded) > max_body:
        raise MetadataIngressError(f"Re-encoded inference body exceeded {max_body // 1024} KiB")
    _check_secret_canaries(reencoded, secret_canaries)
    return reencoded, len(reencoded) + _SERVER_OVERHEAD_TOKENS


class TurnPermit:
    """One-shot host forwarder permit authorizing at most one upstream inference call."""

    def __init__(
        self,
        *,
        expected_model: str,
        allowed_declared_tools: frozenset[str] = frozenset(),
        allowed_callable_tools: frozenset[str] = frozenset(),
        allowed_thought_signatures: frozenset[str] = frozenset(),
        observed_denied_or_unknown_calls: frozenset[tuple[str, str | None]] = frozenset(),
        max_output_tokens: int = _MAX_OUTPUT_TOKENS,
    ):
        if type(max_output_tokens) is not int or not 1 <= max_output_tokens <= _MAX_OUTPUT_TOKENS:
            raise ValueError("max_output_tokens must be an integer between 1 and 65535")
        self.expected_model = expected_model
        self.max_output_tokens = max_output_tokens
        self.allowed_declared_tools = frozenset(allowed_declared_tools)
        self.allowed_callable_tools = frozenset(allowed_callable_tools)
        if not self.allowed_callable_tools.issubset(self.allowed_declared_tools):
            raise ValueError("allowed_callable_tools must be a subset of allowed_declared_tools")
        self.allowed_thought_signatures = frozenset(allowed_thought_signatures)
        self.observed_denied_or_unknown_calls = frozenset(observed_denied_or_unknown_calls)
        self._lock = Lock()
        self._remaining = 1
        self.closed = False
        self.refused_extra_call = False
        self.refused_validation = False
        self.incomplete_200_sse = False
        self.claim_error: BaseException | None = None
        self.receipt: InferenceForwardReceipt | None = None

    @property
    def allow_tools(self) -> bool:
        return bool(self.allowed_declared_tools)

    @property
    def max_request_bytes(self) -> int:
        return _MAX_TOOLS_INFERENCE_BODY if self.allow_tools else _MAX_INFERENCE_BODY

    def close(self) -> None:
        with self._lock:
            self.closed = True
            self._remaining = 0

    def claim_call(self) -> bool:
        with self._lock:
            if self.closed or self._remaining <= 0:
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
