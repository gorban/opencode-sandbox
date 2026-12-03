"""Validate one synthetic stock read within a bound Google ACP turn.

The caller owns the fence and authenticates transports, durable receipts and
writes. This module consumes their evidence and returns bounded proposals.
"""

from contextlib import contextmanager
from dataclasses import asdict, dataclass
from enum import Enum, auto
from hashlib import sha256
import json
import re
import unicodedata

from oc_openai.connection_state import decode_json
from oc_openai.session_protocol import RequestRefused, StreamAborted, encode_chunk, sse_frame, sse_response_headers

from .text_protocol import (
    MAX_ACP_REPLY, MAX_ANSWER_BYTES, MAX_DELTAS, MAX_HTTP_BODY, MAX_PROMPT_BYTES,
    _REQUEST_KEYS, _decode_frame, _single_record, _stock_controls, _terminal,
    _update_text, collect_reply, prompt_packet, response_events,
)
from .text_turn import GoogleTextBinding

_MCP_REQUEST_LIMIT = 4096
_MCP_REPLY_LIMIT = 8192
_INPUT_TOKENS = 1024
_MCP_ID_LIMIT = 2_147_483_647
_CALL_ID = re.compile(r"[A-Za-z0-9_-]{1,128}", re.ASCII)
_ITEM_ID = re.compile(r"fc_local_[1-9][0-9]{0,117}", re.ASCII)
_READ_REQUEST = {"name": "read", "arguments": {"path": "marker.txt"}}
_REFUSAL = "Google tool continuation refused."


class ContinuationRefused(ValueError):
    """The owner must retire this one-use fixture turn."""


class TurnState(Enum):
    BOUND = auto()
    PROMPT_CLAIMED = auto()
    TOOL_PENDING = auto()
    TOOL_SUBMITTED = auto()
    CONTINUATION_ELIGIBLE = auto()
    RESULT_CONSUMED = auto()
    RESULT_DELIVERED = auto()
    TERMINAL_USAGE_SETTLED = auto()
    TEXT_DELIVERED = auto()
    FAILED = auto()
    UNCERTAIN = auto()


class EvidenceKind(Enum):
    PROMPT_WRITTEN = auto()
    TOOL_PENDING = auto()
    TOOL_WRITTEN = auto()
    TOOL_SUBMITTED = auto()
    RESULT_WRITTEN = auto()
    USAGE_SETTLED = auto()
    TEXT_WRITTEN = auto()


@dataclass(frozen=True, slots=True)
class TurnBinding:
    route: GoogleTextBinding
    worker: str
    acp_endpoint: str
    mcp_endpoint: str
    acp_session: str
    stock_session: str
    deadline: float
    instructions_digest: str
    output_limit: int
    initial_tools_digest: str
    successor_tools_digest: str
    worker_path: str
    expected_output: str
    call_id: str
    item_id: str


@dataclass(frozen=True, slots=True)
class WorkerTransfer:
    worker: str
    identity: str


@dataclass(frozen=True, slots=True)
class Delivery:
    destination: str
    ticket: str
    payload: bytes


@dataclass(frozen=True, slots=True)
class Evidence:
    """An exact milestone independently verified by the trusted caller."""

    kind: EvidenceKind
    ticket: str


def _require(condition):
    if not condition:
        raise ContinuationRefused(_REFUSAL)


def _wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _digest(data):
    return sha256(data).hexdigest()


def _read_object(raw, limit):
    _require(type(raw) is bytes and 0 < len(raw) <= limit)
    body = decode_json(raw.decode("utf-8"))
    _require(type(body) is dict)
    return body


def _bounded_text(text, limit):
    return (
        type(text) is str and 0 < len(text.encode("utf-8")) <= limit
        and not any(unicodedata.category(char) == "Cc" and char not in "\n\t" for char in text)
    )


def _validate_tool_binding(binding):
    _require(type(binding.call_id) is str and _CALL_ID.fullmatch(binding.call_id))
    _require(type(binding.item_id) is str and _ITEM_ID.fullmatch(binding.item_id))
    _require(binding.call_id != binding.item_id)
    _require(_bounded_text(binding.worker_path, MAX_ANSWER_BYTES))
    _require(_bounded_text(binding.expected_output, MAX_ANSWER_BYTES))
    # The request ID is still unknown. Reserve space for its longest accepted encoding.
    _mcp_reply(_MCP_ID_LIMIT, binding.expected_output)


def _model_body(raw, binding, tools_digest):
    body = _read_object(raw, MAX_HTTP_BODY)
    _require(body.keys() == _REQUEST_KEYS | {"tools"})
    _require(_stock_controls(body, binding.route.model, binding.instructions_digest, binding.output_limit))
    _require(body["prompt_cache_key"] == binding.stock_session)
    tools = body["tools"]
    _require(type(tools) is list and len(tools) <= 1 and _digest(_wire(tools)) == tools_digest)
    if tools:
        _require(type(tools[0]) is dict and tools[0].get("name") == "read")
    return body


def _user_prompt(history):
    item = _single_record(history, {"type", "role", "content"})
    part = _single_record(item["content"], {"type", "text"})
    _require((item["type"], item["role"], part["type"]) == ("message", "user", "input_text"))
    prompt = part["text"]
    _require(_bounded_text(prompt, MAX_PROMPT_BYTES) and prompt.strip())
    return prompt


def _mcp_request(raw):
    _require(type(raw) is bytes and 0 < len(raw) <= _MCP_REQUEST_LIMIT)
    _require(raw.endswith(b"\n") and raw.count(b"\n") == 1)
    body = _decode_frame(raw[:-1])
    _require(body.keys() == {"jsonrpc", "id", "method", "params"})
    _require(type(body["id"]) is int and 1 <= body["id"] <= _MCP_ID_LIMIT)
    _require(body["method"] == "tools/call" and body["params"] == _READ_REQUEST)
    return body["id"]


def _mcp_reply(request_id, text):
    payload = _wire({
        "jsonrpc": "2.0", "id": request_id,
        "result": {"content": [{"type": "text", "text": text}], "isError": False},
    }) + b"\n"
    _require(len(payload) <= _MCP_REPLY_LIMIT)
    return payload


def _evidence(proof, kind, delivery):
    _require(type(proof) is Evidence and proof.kind is kind and proof.ticket == delivery.ticket)


def _stock_wire(events):
    chunks = (encode_chunk(sse_frame(event["type"], event)) for event in events)
    return b"".join((sse_response_headers(), *chunks, b"0\r\n\r\n"))


def _tool_events(call, model, response_id):
    response = {"id": response_id, "status": "in_progress", "model": model, "output": []}
    item = {**call, "status": "completed"}
    position = {"item_id": item["id"], "output_index": 0}
    yield {"type": "response.created", "response": response}
    yield {"type": "response.output_item.added", "output_index": 0,
           "item": {**call, "arguments": "", "status": "in_progress"}}
    yield {"type": "response.function_call_arguments.delta", **position, "delta": call["arguments"]}
    yield {"type": "response.function_call_arguments.done", **position, "arguments": call["arguments"]}
    yield {"type": "response.output_item.done", "output_index": 0, "item": item}
    yield {"type": "response.completed", "response": {**response, "status": "completed", "output": [item],
           "usage": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}}}


class ToolContinuation:
    """One synthetic read on a single caller-owned, serialized turn.

    The owner may inspect prepared payloads for logging their digests. It sends
    only the deliveries returned by the corresponding authorize operations.
    Effect confirmations must come from the original authenticated streams.
    """

    def __init__(self, binding, *, current, claim_prompt, clock):
        self._binding = binding
        self._current = current
        self._claim_prompt = claim_prompt
        self._clock = clock
        self._state = TurnState.BOUND
        self._prompt_written = False
        self._tool_authorized = False
        self._reply_frames = bytearray()
        self._delta_count = 0
        self._terminal_seen = False
        self._text = None
        self._inside_step = False

    @property
    def state(self):
        return self._state

    def _fail(self):
        if self._state is TurnState.BOUND:
            self._state = TurnState.FAILED
        elif self._state not in (TurnState.FAILED, TurnState.UNCERTAIN, TurnState.TEXT_DELIVERED):
            self._state = TurnState.UNCERTAIN

    def cancel(self):
        self._fail()

    def _require_current(self):
        _require(self._current(self._binding) is True and self._clock() < self._binding.deadline)

    @contextmanager
    def _step(self, state):
        if self._inside_step:
            self._fail()
            raise ContinuationRefused(_REFUSAL)
        self._inside_step = True
        try:
            _require(self._state is state)
            self._require_current()
            _require(self._state is state)
            yield
        except (ValueError, RecursionError, RequestRefused, StreamAborted):
            self._fail()
            raise ContinuationRefused(_REFUSAL) from None
        except BaseException:
            self._fail()
            raise
        finally:
            self._inside_step = False

    def _worker(self, transfer):
        _require(type(transfer) is WorkerTransfer and transfer.worker == self._binding.worker)
        _require(type(transfer.identity) is str and _CALL_ID.fullmatch(transfer.identity))
        return transfer.identity

    def _delivery(self, kind, destination, payload, parent):
        ticket = _digest(_wire([self._anchor, kind, destination, _digest(payload), parent]))
        return Delivery(destination, ticket, payload)

    def begin(self, raw, transfer):
        with self._step(TurnState.BOUND):
            binding = self._binding
            _validate_tool_binding(binding)
            self._initial = self._worker(transfer)
            body = _model_body(raw, binding, binding.initial_tools_digest)
            _require(len(body["tools"]) == 1 and binding.acp_endpoint != binding.mcp_endpoint)
            self._history = _wire(body["input"])
            self._anchor = _digest(_wire([asdict(binding), self._initial, _digest(raw), _digest(self._history)]))
            payload = prompt_packet(binding.acp_session, _user_prompt(body["input"]))
            self._prompt = self._delivery("prompt", binding.acp_endpoint, payload, "")
            self._state = TurnState.PROMPT_CLAIMED
            _require(self._claim_prompt(self._prompt.ticket) is True)
            self._require_current()
            _require(self._state is TurnState.PROMPT_CLAIMED)
            return self._prompt

    def confirm_prompt(self, proof):
        with self._step(TurnState.PROMPT_CLAIMED):
            _require(not self._prompt_written)
            _evidence(proof, EvidenceKind.PROMPT_WRITTEN, self._prompt)
            self._prompt_written = True

    def prepare_tool(self, raw, endpoint):
        with self._step(TurnState.PROMPT_CLAIMED):
            binding = self._binding
            _require(self._prompt_written and endpoint == binding.mcp_endpoint)
            self._request_id = _mcp_request(raw)
            self._call = {
                "type": "function_call", "id": binding.item_id, "call_id": binding.call_id,
                "name": "read", "arguments": _wire({"path": binding.worker_path}).decode("ascii"),
            }
            wire = _stock_wire(_tool_events(self._call, binding.route.model, "resp_local_tool_" + self._anchor[:32]))
            self._tool = self._delivery("tool", self._initial, wire, [self._prompt.ticket, endpoint, self._request_id])
            self._state = TurnState.TOOL_PENDING
            return self._tool.ticket

    def authorize_tool(self, pending):
        with self._step(TurnState.TOOL_PENDING):
            _require(not self._tool_authorized)
            _evidence(pending, EvidenceKind.TOOL_PENDING, self._tool)
            self._tool_authorized = True
            return self._tool

    def confirm_tool(self, proof):
        with self._step(TurnState.TOOL_PENDING):
            _require(self._tool_authorized)
            _evidence(proof, EvidenceKind.TOOL_WRITTEN, self._tool)
            self._state = TurnState.TOOL_SUBMITTED

    def enable_continuation(self, proof):
        with self._step(TurnState.TOOL_SUBMITTED):
            _evidence(proof, EvidenceKind.TOOL_SUBMITTED, self._tool)
            self._state = TurnState.CONTINUATION_ELIGIBLE

    def consume_result(self, raw, transfer):
        with self._step(TurnState.CONTINUATION_ELIGIBLE):
            binding = self._binding
            self._successor = self._worker(transfer)
            _require(self._successor != self._initial)
            body = _model_body(raw, binding, binding.successor_tools_digest)
            history = body["input"]
            _require(type(history) is list and len(history) == 3)
            _require(_wire(history[:1]) == self._history and _wire(history[1]) == _wire(self._call))
            output = history[2]
            _require(type(output) is dict and output.keys() == {"type", "call_id", "output"})
            _require(output["type"] == "function_call_output" and output["call_id"] == binding.call_id)
            text = output["output"]
            _require(_bounded_text(text, MAX_ANSWER_BYTES) and text == binding.expected_output)
            payload = _mcp_reply(self._request_id, text)
            self._result = self._delivery(
                "result", binding.mcp_endpoint, payload, [self._tool.ticket, self._successor, _digest(raw)],
            )
            self._state = TurnState.RESULT_CONSUMED
            return self._result

    def confirm_result(self, proof):
        with self._step(TurnState.RESULT_CONSUMED):
            _evidence(proof, EvidenceKind.RESULT_WRITTEN, self._result)
            self._state = TurnState.RESULT_DELIVERED

    def accept_acp_frame(self, raw, endpoint):
        with self._step(TurnState.RESULT_DELIVERED):
            binding = self._binding
            _require(not self._terminal_seen and endpoint == binding.acp_endpoint)
            _require(type(raw) is bytes and len(raw) + len(self._reply_frames) <= MAX_ACP_REPLY)
            _require(raw.endswith(b"\n") and raw.count(b"\n") == 1)
            event = _decode_frame(raw[:-1])
            if "id" in event:
                _require(self._delta_count > 0)
                _terminal(event, prompt_limit=_INPUT_TOKENS, output_limit=binding.output_limit)
                self._terminal_seen = True
            else:
                _require(self._delta_count < MAX_DELTAS)
                _update_text(event, binding.acp_session)
                self._delta_count += 1
            self._reply_frames.extend(raw)

    def prepare_text(self):
        with self._step(TurnState.RESULT_DELIVERED):
            _require(self._terminal_seen and self._text is None)
            binding = self._binding
            packet = bytes(self._reply_frames)
            reply = collect_reply(
                packet, session_id=binding.acp_session, prompt_limit=_INPUT_TOKENS,
                output_limit=binding.output_limit,
            )
            payload = _stock_wire(response_events(reply, binding.route.model))
            self._text = self._delivery(
                "text", self._successor, payload, [self._result.ticket, _digest(packet)],
            )
            return self._text.ticket, (reply.input_tokens, reply.output_tokens)

    def authorize_text(self, proof):
        with self._step(TurnState.RESULT_DELIVERED):
            _require(self._text is not None)
            _evidence(proof, EvidenceKind.USAGE_SETTLED, self._text)
            self._state = TurnState.TERMINAL_USAGE_SETTLED
            return self._text

    def confirm_text(self, proof):
        with self._step(TurnState.TERMINAL_USAGE_SETTLED):
            _evidence(proof, EvidenceKind.TEXT_WRITTEN, self._text)
            self._state = TurnState.TEXT_DELIVERED
