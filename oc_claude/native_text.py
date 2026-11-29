"""Bounded text validation for the offline native-holder fixture."""

import json
import re


PROMPT = "Reply with exactly: ok"
MODEL = "claude-fixture"
MAX_LINE = 8192
MAX_STDOUT = 65536
MAX_STDERR = 16384
MAX_FRAMES = 32
_SESSION = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


class HolderRefused(RuntimeError):
    def __init__(self):
        super().__init__("Offline Claude holder refused the turn")


def require(condition):
    if not condition:
        raise HolderRefused()


def unique_object(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs))
    return fields


def reject_constant(_value):
    raise HolderRefused()


def decode_line(line):
    require(type(line) is bytes and 1 < len(line) <= MAX_LINE and line.endswith(b"\n"))
    require(b"\n" not in line[:-1] and b"\r" not in line)
    try:
        message = json.loads(line.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=reject_constant)
    except (ValueError, RecursionError):
        raise HolderRefused() from None
    require(type(message) is dict)
    return message


def verify_init(line):
    message = decode_line(line)
    session = message.get("session_id")
    require(type(session) is str and _SESSION.fullmatch(session))
    require(message == {
        "type": "system", "subtype": "init", "session_id": session, "model": MODEL,
        "apiKeySource": "none", "tools": [], "mcp_servers": [], "plugins": [],
    })
    return session


def native_user_frame(message_id):
    require(type(message_id) is str and _SESSION.fullmatch(message_id))
    message = {
        "type": "user", "uuid": message_id, "parent_tool_use_id": None,
        "message": {"role": "user", "content": [{"type": "text", "text": PROMPT}]},
    }
    return json.dumps(message, separators=(",", ":")).encode("ascii") + b"\n"


def expect_delta_part(event):
    delta = event.get("delta")
    require(type(delta) is dict and delta.keys() == {"type", "text"} and delta["type"] == "text_delta")
    text = delta["text"]
    require(type(text) is str and text in {"o", "k", "ok"})
    require(type(event.get("index")) is int and event["index"] == 0)
    require(event.keys() == {"type", "index", "delta"})
    return text


def verify_terminal(frame, message_id):
    usage = frame.get("usage")
    require(type(usage) is dict and usage.keys() == {
        "input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens",
    })
    require(all(type(value) is int and 0 <= value <= 65536 for value in usage.values()))
    require(0 < usage["input_tokens"] and 0 < usage["output_tokens"] <= 1024)
    require(type(frame.get("num_turns")) is int and frame["num_turns"] == 1)
    require(frame.get("is_error") is False)
    require(frame == {
        "type": "result", "subtype": "success", "is_error": False, "num_turns": 1,
        "stop_reason": "end_turn", "result": "ok", "user_message_uuid": message_id,
        "usage": usage, "permission_denials": [],
        "modelUsage": {MODEL: {
            "inputTokens": usage["input_tokens"], "outputTokens": usage["output_tokens"],
            "cacheCreationInputTokens": usage["cache_creation_input_tokens"],
            "cacheReadInputTokens": usage["cache_read_input_tokens"], "webSearchRequests": 0,
        }},
    })
    require(type(frame["modelUsage"][MODEL]["webSearchRequests"]) is int)
    for name in ("inputTokens", "outputTokens", "cacheCreationInputTokens", "cacheReadInputTokens"):
        require(type(frame["modelUsage"][MODEL][name]) is int)
    return usage


def verify_turn(lines, session, message_id):
    delta_text = ""
    final = False
    usage = None
    total = 0
    for count, line in enumerate(lines, start=1):
        total += len(line)
        require(count <= MAX_FRAMES and total <= MAX_STDOUT and usage is None)
        frame = decode_line(line)
        require(frame.pop("session_id", None) == session)
        kind = frame.get("type")
        if kind == "stream_event":
            require(not final and frame.keys() == {"type", "event"} and type(frame["event"]) is dict)
            event = frame["event"]
            require(event.get("type") == "content_block_delta")
            delta_text += expect_delta_part(event)
            require("ok".startswith(delta_text))
        elif kind == "assistant":
            require(not final and delta_text == "ok" and frame == {
                "type": "assistant", "message": {
                    "role": "assistant", "model": MODEL, "content": [{"type": "text", "text": "ok"}],
                },
                "parent_tool_use_id": None,
            })
            final = True
        else:
            require(kind == "result" and final)
            usage = verify_terminal(frame, message_id)
    require(usage is not None)
    return usage
