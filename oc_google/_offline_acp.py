"""Private wire client for the finite, synthetic Google ACP fixture."""

import hashlib
import json
import os
import re
import secrets
import selectors
import stat
import subprocess
import time


PROMPT = "Reply with exactly: ok"
MODEL = "fixture-gemini"
FRAME_LIMIT = 16 * 1024
STDOUT_LIMIT = 64 * 1024
STDERR_LIMIT = 4 * 1024
TEXT_LIMIT = 4 * 1024
FRAME_COUNT_LIMIT = 64
DIALOGUE_SECONDS = 5
SESSION = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z", re.ASCII)
_VERSION = "2.0"


class FixtureRefused(ValueError):
    """The offline fixture did not produce an admissible complete response."""


def _require(condition):
    if not condition:
        raise FixtureRefused("Offline Google ACP exchange refused")


def _unique(pairs):
    result = dict(pairs)
    _require(len(result) == len(pairs))
    return result


def _bad_constant(_value):
    _require(False)


def _decode(raw):
    try:
        message = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_bad_constant)
    except (ValueError, RecursionError):
        raise FixtureRefused("Invalid offline Google ACP frame") from None
    _require(type(message) is dict and message.get("jsonrpc") == _VERSION)
    return message


def _request(ident, method, params):
    packet = {"jsonrpc": _VERSION, "id": ident, "method": method, "params": params}
    return json.dumps(packet, separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"


def _result(message, ident):
    _require(message.keys() == {"jsonrpc", "id", "result"}
             and type(message["id"]) is int and message["id"] == ident
             and type(message["result"]) is dict)
    return message["result"]


def _verify_session(result):
    _require(result.keys() == {"sessionId", "modelOption"}
             and type(result["sessionId"]) is str and SESSION.fullmatch(result["sessionId"])
             and result["modelOption"] == {"id": "model", "values": [MODEL]})
    return result["sessionId"]


def _update(message, binding):
    _require(message.keys() == {"jsonrpc", "method", "params"}
             and message["method"] == "session/update")
    fields = message["params"]
    _require(type(fields) is dict and fields.keys() == binding.keys() | {"update"}
             and all(fields[key] == value for key, value in binding.items()))
    update = fields["update"]
    _require(type(update) is dict and update.keys() == {"sessionUpdate", "content"}
             and update["sessionUpdate"] == "agent_message_chunk")
    content = update["content"]
    _require(type(content) is dict and content.keys() == {"type", "text"}
             and content["type"] == "text" and type(content["text"]) is str and content["text"])
    return content["text"].encode("utf-8")


class _FixturePipes:
    def __init__(self, process, selector, deadline, owner_current):
        self._process = process
        self._selector = selector
        self._deadline = deadline
        self._owner_current = owner_current
        self._stdin = process.stdin.fileno()
        self._stdout = process.stdout.fileno()
        self._stderr = process.stderr.fileno()
        for descriptor in (self._stdin, self._stdout, self._stderr):
            _require(stat.S_ISFIFO(os.fstat(descriptor).st_mode))
            os.set_blocking(descriptor, False)
        self._max_write = os.fpathconf(self._stdin, "PC_PIPE_BUF")
        self._selector.register(self._stdout, selectors.EVENT_READ)
        self._selector.register(self._stderr, selectors.EVENT_READ)
        self._input = bytearray()
        self._stdout_size = 0
        self._stderr_size = 0
        self._frames = 0
        self._stdout_done = False

    def checkpoint(self):
        _require(time.monotonic() < self._deadline and self._owner_current() is True)
        remaining = self._deadline - time.monotonic()
        _require(remaining > 0)
        return remaining

    def _poll(self):
        return self._selector.select(min(.05, self.checkpoint()))

    def _read(self, descriptor):
        try:
            chunk = os.read(descriptor, 4096)
        except BlockingIOError:
            return
        if not chunk:
            self._selector.unregister(descriptor)
        if descriptor == self._stdout:
            self._stdout_done = not chunk
            self._stdout_size += len(chunk)
            _require(self._stdout_size <= STDOUT_LIMIT)
            self._input.extend(chunk)
        else:
            self._stderr_size += len(chunk)
            _require(self._stderr_size <= STDERR_LIMIT)

    def send(self, packet, *, before_write=None):
        _require(len(packet) <= self._max_write)
        self._selector.register(self._stdin, selectors.EVENT_WRITE)
        try:
            while True:
                ready = self._poll()
                for key, _ in ready:
                    if key.fd == self._stderr:
                        self._read(key.fd)
                _require(not self._input and all(key.fd != self._stdout for key, _ in ready))
                if any(key.fd == self._stdin for key, _ in ready):
                    break
            if before_write is not None:
                before_write()
            self.checkpoint()
            _require(os.write(self._stdin, packet) == len(packet))
        finally:
            self._selector.unregister(self._stdin)

    def frame(self):
        while b"\n" not in self._input:
            _require(len(self._input) < FRAME_LIMIT and not self._stdout_done)
            for key, _ in self._poll():
                self._read(key.fd)
        raw, _, tail = self._input.partition(b"\n")
        self._input = tail
        self._frames += 1
        _require(len(raw) + 1 <= FRAME_LIMIT and self._frames <= FRAME_COUNT_LIMIT)
        return _decode(raw)

    def finish(self):
        while self._selector.get_map():
            _require(not self._input)
            for key, _ in self._poll():
                self._read(key.fd)
        _require(not self._input and self._stdout_done)
        self._process.wait(timeout=self.checkpoint())
        _require(self._process.returncode == 0)


def _prompt(pipes, process, session_id, claim, before_prompt_write):
    pipes.checkpoint()
    _require(claim() is True)
    challenge = secrets.token_hex(32)
    packet = _request(4, "session/prompt", {
        "sessionId": session_id, "prompt": [{"type": "text", "text": PROMPT}],
        "fixtureChallenge": challenge,
    })
    binding = {
        "sessionId": session_id, "fixtureChallenge": challenge,
        "fixturePromptSha256": hashlib.sha256(packet).hexdigest(),
    }
    pipes.send(packet, before_write=before_prompt_write)
    process.stdin.close()
    text = bytearray()
    while True:
        message = pipes.frame()
        if "id" in message:
            _require(_result(message, 4) == {**binding, "stopReason": "end_turn"})
            _require(text)
            return text.decode("utf-8")
        text.extend(_update(message, binding))
        _require(len(text) <= TEXT_LIMIT)


def _offline_exchange(process, *, owner_current, claim, retired, deadline, before_prompt_write=None):
    """Return text only after every pipe and the pinned namespace have settled."""
    try:
        with selectors.DefaultSelector() as selector:
            pipes = _FixturePipes(process, selector, deadline, owner_current)
            pipes.send(_request(1, "initialize", {"protocolVersion": 1, "clientCapabilities": {}}))
            initialization = _result(pipes.frame(), 1)
            _require(initialization.keys() == {"protocolVersion"}
                     and type(initialization["protocolVersion"]) is int and initialization["protocolVersion"] == 1)
            pipes.send(_request(2, "session/new", {"cwd": "/scratch", "mcpServers": []}))
            session_id = _verify_session(_result(pipes.frame(), 2))
            pipes.send(_request(3, "session/set_config_option", {
                "sessionId": session_id, "configId": "model", "value": MODEL,
            }))
            _require(_result(pipes.frame(), 3) == {"sessionId": session_id, "model": MODEL})
            result = _prompt(pipes, process, session_id, claim, before_prompt_write)
            pipes.finish()
            _require(retired() is True)
            pipes.checkpoint()
            return result
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        raise FixtureRefused("Offline Google ACP exchange did not settle") from None
