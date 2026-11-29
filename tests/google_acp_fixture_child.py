"""Inert stdio fixture. It runs as PID 1 in a private namespace."""

import hashlib
import json
from pathlib import Path
import os
import sys
import time


SESSION = "fixture-session"
MODEL = "fixture-gemini"
PROMPT = "Reply with exactly: ok"


def emit(message, *, padding=0):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", **message}, separators=(",", ":")) + " " * padding + "\n")
    sys.stdout.flush()


def response(ident, result):
    emit({"id": ident, "result": result})


def read(ident, method):
    raw = sys.stdin.buffer.readline(4097)
    assert len(raw) <= 4096 and raw.endswith(b"\n")
    obj = json.loads(raw)
    assert obj == {"jsonrpc": "2.0", "id": ident, "method": method, "params": obj["params"]}
    return raw, obj["params"]


def update(binding, text="ok", kind="agent_message_chunk", *, padding=0):
    emit({"method": "session/update", "params": {**binding, "update": {
        "sessionUpdate": kind, "content": {"type": "text", "text": text},
    }}}, padding=padding)


def handshake(case):
    assert read(1, "initialize")[1] == {"protocolVersion": 1, "clientCapabilities": {}}
    if case == "large_frame":
        sys.stdout.buffer.write(b" " * (16 * 1024) + b"\n")
        sys.stdout.buffer.flush()
        return False
    if case == "duplicate":
        print('{"jsonrpc":"2.0","id":1,"id":1,"result":{"protocolVersion":1}}', flush=True)
        return False
    if case == "bool_id":
        response(True, {"protocolVersion": 1})
        return False
    response(1, {"protocolVersion": True if case == "bool_version" else 1})
    if case == "bool_version":
        return False
    assert read(2, "session/new")[1] == {"cwd": "/scratch", "mcpServers": []}
    response(2, {"sessionId": "/" if case == "wrong_session_id" else SESSION,
                 "modelOption": {"id": "model", "values": [MODEL]}})
    if case == "wrong_session_id":
        return False
    assert read(3, "session/set_config_option")[1] == {"sessionId": SESSION, "configId": "model", "value": MODEL}
    response(2 if case == "wrong_phase" else 3,
             {"sessionId": SESSION, "model": "wrong" if case == "wrong_model" else MODEL})
    return case not in {"wrong_phase", "wrong_model"}


def early_reply():
    while not Path("/scratch/send-early").exists():
        time.sleep(.005)
    binding = {"sessionId": SESSION}
    update(binding)
    response(4, {**binding, "stopReason": "end_turn"})
    Path("/scratch/queued").touch()
    sys.stdin.buffer.read()


def prompt_binding():
    raw, params = read(4, "session/prompt")
    challenge = params["fixtureChallenge"]
    assert isinstance(challenge, str) and len(challenge) == 64 and all(ch in "0123456789abcdef" for ch in challenge)
    assert params == {"sessionId": SESSION, "fixtureChallenge": challenge,
                      "prompt": [{"type": "text", "text": PROMPT}]}
    assert sys.stdin.buffer.read(1) == b""
    return {"sessionId": SESSION, "fixtureChallenge": challenge,
            "fixturePromptSha256": hashlib.sha256(raw).hexdigest()}


def reply(case, binding):
    if case == "callback":
        emit({"id": 5, "method": "session/request_permission", "params": {}})
    if case == "stderr_overflow":
        sys.stderr.write("e" * 4097)
        sys.stderr.flush()
    changes = {
        "stale_challenge": {"fixtureChallenge": "0" * 64},
        "bad_digest": {"fixturePromptSha256": "0" * 64},
        "cross_session": {"sessionId": "other"},
    }
    altered = {**binding, **changes.get(case, {})}
    if case == "stdout_limit":
        for _ in range(5):
            update(binding, "a", padding=15 * 1024)
    elif case == "text_limit":
        for _ in range(2):
            update(binding, "a" * 4096)
    elif case == "frame_count":
        for _ in range(65):
            update(binding, "a")
    else:
        update(altered, kind="tool_call" if case == "tool_event" else "agent_message_chunk")
    terminal = binding
    if case == "bad_terminal":
        terminal = {**binding, "fixtureChallenge": "0" * 64}
    response(4, {**terminal, "stopReason": "end_turn"})
    if case == "late":
        sys.stdout.write(" ")
        sys.stdout.flush()
    if case == "child_keeps_stdout":
        descendant = os.fork()
        if not descendant:
            while True:
                time.sleep(1)
        Path("/scratch/descendant").touch()
        while True:
            time.sleep(1)


def main(case):
    Path("/scratch/fixture-started").touch()
    assert os.getpid() == 1
    assert not Path("/proc").exists()
    assert not Path("/etc").exists()
    assert os.environ == {"HOME": "/scratch/home", "LANG": "C.UTF-8", "PWD": "/scratch"}
    assert os.getcwd() == "/scratch"
    assert Path(os.environ["HOME"]).is_dir()
    if not handshake(case):
        return
    if case == "early":
        early_reply()
        return
    if case == "no_prompt":
        assert sys.stdin.buffer.read() == b""
        Path("/scratch/no-prompt").touch()
        return
    reply(case, prompt_binding())
    if case == "bad_exit":
        sys.exit(1)


if __name__ == "__main__":
    main(sys.argv[1])
