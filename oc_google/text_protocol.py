"""Bounded text translation for the synthetic Google ACP route."""

from dataclasses import dataclass
from hashlib import sha256
import json
import re
import unicodedata

from oc_openai.connection_state import decode_json
from oc_openai.session_protocol import RequestRefused, StreamAborted

MAX_PROMPT_BYTES = 512
MAX_ANSWER_BYTES = 4096
MAX_HTTP_BODY = 32 * 1024
MAX_ACP_REPLY = 12 * 1024
MAX_DELTAS = 16
PROMPT_ID = 3
_REQUEST_KEYS = {
    "model", "input", "instructions", "max_output_tokens", "include", "prompt_cache_key", "store", "stream",
}
_STOCK_SESSION = re.compile(r"ses_[A-Za-z0-9]{1,124}")


def _reject():
    raise RequestRefused(403, "google_text_shape", "The Google text request was not authorized.")


def _single_record(items, keys):
    if type(items) is not list or len(items) != 1 or type(items[0]) is not dict or items[0].keys() != keys:
        _reject()
    return items[0]


def _bounded_text(value, limit):
    return (type(value) is str and bool(value.strip()) and "\0" not in value
            and len(value.encode("utf-8", errors="strict")) <= limit)


def _stock_controls(body, model, instructions_digest, output_limit):
    instructions = body["instructions"]
    cache_key = body["prompt_cache_key"]
    return (
        body["model"] == model and body["stream"] is True and body["store"] is False
        and body["include"] == ["reasoning.encrypted_content"]
        and type(body["max_output_tokens"]) is int and body["max_output_tokens"] == output_limit
        and type(cache_key) is str and _STOCK_SESSION.fullmatch(cache_key)
        and type(instructions) is str and sha256(instructions.encode("utf-8")).hexdigest() == instructions_digest
    )


def lower_text_request(raw_body, *, model, instructions_digest, output_limit):
    """Extract one user text part from the measured stock Responses envelope."""
    if not 0 < len(raw_body) <= MAX_HTTP_BODY:
        _reject()
    try:
        body = decode_json(raw_body.decode("utf-8"))
        if type(body) is not dict or body.keys() != _REQUEST_KEYS:
            _reject()
        if not _stock_controls(body, model, instructions_digest, output_limit):
            _reject()
        message = _single_record(body["input"], {"type", "role", "content"})
        part = _single_record(message["content"], {"type", "text"})
        if (message["type"], message["role"], part["type"]) != ("message", "user", "input_text"):
            _reject()
        prompt = part["text"]
        if not _bounded_text(prompt, MAX_PROMPT_BYTES):
            _reject()
    except (ValueError, RecursionError):
        _reject()
    return prompt


def prompt_packet(session_id, prompt):
    """Serialize only the locally bound session and the admitted user text."""
    return (json.dumps({
        "jsonrpc": "2.0", "id": PROMPT_ID, "method": "session/prompt",
        "params": {"sessionId": session_id, "prompt": [{"type": "text", "text": prompt}]},
    }, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n")


def _decode_frame(raw):
    if not raw or b"\r" in raw or raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError
    event = decode_json(raw.decode("utf-8"))
    if type(event) is not dict or event.get("jsonrpc") != "2.0":
        raise ValueError
    return event


def _update_text(event, session_id):
    if event.keys() != {"jsonrpc", "method", "params"} or event["method"] != "session/update":
        raise ValueError
    params = event["params"]
    if type(params) is not dict or params.keys() != {"sessionId", "update"} or params["sessionId"] != session_id:
        raise ValueError
    update = params["update"]
    if type(update) is not dict or update.keys() != {"sessionUpdate", "content"}:
        raise ValueError
    content = update["content"]
    if (update["sessionUpdate"] != "agent_message_chunk" or type(content) is not dict
            or content.keys() != {"type", "text"} or content["type"] != "text" or type(content["text"]) is not str):
        raise ValueError
    text = content["text"]
    if any(unicodedata.category(char) == "Cc" and char not in "\n\t" for char in text):
        raise ValueError
    return text


@dataclass(frozen=True, slots=True)
class TextReply:
    text: str
    input_tokens: int
    output_tokens: int


def _terminal(event, *, prompt_limit, output_limit):
    if (event.keys() != {"jsonrpc", "id", "result"} or type(event["id"]) is not int
            or event["id"] != PROMPT_ID):
        raise ValueError
    result = event["result"]
    if type(result) is not dict or result.keys() != {"stopReason", "usage"} or result["stopReason"] != "end_turn":
        raise ValueError
    usage = result["usage"]
    if type(usage) is not dict or usage.keys() != {"inputTokens", "outputTokens", "totalTokens"}:
        raise ValueError
    prompt, output, total = usage["inputTokens"], usage["outputTokens"], usage["totalTokens"]
    if not _usage_valid(prompt, output, total, prompt_limit, output_limit):
        raise ValueError
    return prompt, output


def _usage_valid(prompt, output, total, prompt_limit, output_limit):
    return (all(type(count) is int for count in (prompt, output, total))
            and 0 < prompt <= prompt_limit and 0 < output <= output_limit and total == prompt + output)


def collect_reply(packet, *, session_id, prompt_limit, output_limit):
    """Withhold the entire synthetic ACP answer until all updates and usage validate."""
    try:
        if not 0 < len(packet) <= MAX_ACP_REPLY or not packet.endswith(b"\n"):
            raise ValueError
        lines = packet[:-1].split(b"\n")
        if not 2 <= len(lines) <= MAX_DELTAS + 1:
            raise ValueError
        text = "".join(_update_text(_decode_frame(line), session_id) for line in lines[:-1])
        if not _bounded_text(text, MAX_ANSWER_BYTES):
            raise ValueError
        usage = _terminal(_decode_frame(lines[-1]), prompt_limit=prompt_limit, output_limit=output_limit)
    except (ValueError, RecursionError):
        raise StreamAborted("google_acp_reply_invalid") from None
    return TextReply(text, *usage)


def response_events(reply, model):
    """Translate validated ACP text into the existing stock Responses projection."""
    response = {"id": "resp_google", "status": "in_progress", "model": model}
    item = {"id": "msg_google", "type": "message", "role": "assistant", "status": "in_progress", "content": []}
    part = {"type": "output_text", "text": reply.text}
    position = {"item_id": item["id"], "output_index": 0, "content_index": 0}
    done = {**item, "status": "completed", "content": [part]}
    usage = {"input_tokens": reply.input_tokens, "output_tokens": reply.output_tokens,
             "total_tokens": reply.input_tokens + reply.output_tokens}
    yield {"type": "response.created", "response": response}
    yield {"type": "response.output_item.added", "output_index": 0, "item": item}
    yield {"type": "response.content_part.added", **position, "part": {**part, "text": ""}}
    yield {"type": "response.output_text.delta", **position, "delta": reply.text}
    yield {"type": "response.output_text.done", **position, "text": reply.text}
    yield {"type": "response.content_part.done", **position, "part": part}
    yield {"type": "response.output_item.done", "output_index": 0, "item": done}
    yield {
        "type": "response.completed",
        "response": {**response, "status": "completed", "output": [done], "usage": usage},
    }
