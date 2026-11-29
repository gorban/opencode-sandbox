#!/usr/bin/python3
"""Measure synthetic stock OpenCode Full HTTP envelopes offline."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import select
import socket
import stat
import sys
import tempfile
from threading import Lock, Thread
import time

PORT = 8401
PROMPT = "Reply with exactly: ok"
TITLE_PROMPT = f"Here is the first message of the conversation:\n\n<message>\n{PROMPT}\n</message>\n\nReply with only the title."
TITLE = "Synthetic text"
PUBLIC_FIXTURE_MARKER = "stock-text-synthetic-only"
MODEL = "gpt-6.2-sol"
PROVIDER = "openai--harbor"
WORKSPACE = Path("/sandbox/construct")
EVIDENCE_PATH = Path("/evidence/first.json")
MAX_HEAD = 16 * 1024
MAX_BODY = 64 * 1024
MAX_CONNECTIONS = 12
HEAD_NAME = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
REQUEST_LINE = re.compile(rb"([A-Z]{1,12}) ([\x21-\x7e]+) HTTP/(1\.[01])")
INNOCUOUS_HEADERS = frozenset({
    "accept", "accept-encoding", "connection", "content-length", "content-type",
    "host", "user-agent", "x-stainless-arch", "x-stainless-lang", "x-stainless-os",
    "x-stainless-package-version", "x-stainless-retry-count", "x-stainless-runtime",
    "x-stainless-runtime-version", "x-stainless-timeout",
})
SENSITIVE_FIELD = re.compile(r"authorization|password|secret|cookie|access.token|refresh.token|api.key", re.I)


class CaptureError(ValueError):
    """Fixed failure messages avoid reflecting request data."""


def guard(condition, error):
    if not condition:
        raise CaptureError(error)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def stable_json(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def unique_keys(items):
    obj = {}
    for key, value in items:
        guard(key not in obj, "duplicate JSON key")
        guard(not SENSITIVE_FIELD.search(key), "unexpected sensitive body field")
        obj[key] = value
    return obj


def invalid_constant(_value):
    raise CaptureError("non-finite JSON value")


def receive(sock, limit, deadline):
    remaining = deadline - time.monotonic()
    guard(remaining > 0, "request exceeded duration bound")
    sock.settimeout(remaining)
    data = sock.recv(limit)
    guard(bool(data), "incomplete request")
    return data


def read_request(sock):
    deadline = time.monotonic() + 4
    wire = bytearray()
    while b"\r\n\r\n" not in wire:
        guard(len(wire) < MAX_HEAD, "request head exceeded bound")
        wire.extend(receive(sock, min(4096, MAX_HEAD - len(wire)), deadline))
    head, rest = wire.split(b"\r\n\r\n", 1)
    request_line, *lines = head.split(b"\r\n")
    match = REQUEST_LINE.fullmatch(request_line)
    guard(match is not None, "unsupported request line")
    method, target, version = (part.decode("ascii") for part in match.groups())
    fields = {}
    order = []
    for line in lines:
        name, sep, raw = line.partition(b":")
        guard(sep and HEAD_NAME.fullmatch(name) and all(byte == 9 or 32 <= byte <= 126 for byte in raw),
              "invalid header syntax")
        key = name.lower().decode("ascii")
        guard(key not in fields, "repeated request header")
        fields[key] = raw.strip(b" \t")
        order.append(name.decode("ascii"))
    guard(not {"transfer-encoding", "expect", "trailer", "upgrade"} & fields.keys(),
          "unsupported framing or protocol")
    length = fields.get("content-length", b"0")
    guard(re.fullmatch(rb"0|[1-9]\d{0,5}", length) is not None, "invalid content length")
    size = int(length)
    guard(size <= MAX_BODY and len(rest) <= size, "oversize body or extra request bytes")
    while len(rest) < size:
        rest.extend(receive(sock, min(4096, size - len(rest)), deadline))
    sock.setblocking(False)
    try:
        queued = sock.recv(1, socket.MSG_PEEK)
    except BlockingIOError:
        queued = b""
    guard(not queued, "extra bytes queued at framing check")
    return method, target, version, fields, order, bytes(head) + b"\r\n\r\n", bytes(rest)


def classify_body(raw):
    body = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys, parse_constant=invalid_constant)
    guard(type(body) is dict and body.get("model") == MODEL and body.get("stream") is True,
          "unexpected stock model or stream")
    guard("tools" not in body or body["tools"] == [], "stock request declared tools")
    guard(not {"previous_response_id", "conversation", "conversation_id", "session_id",
               "resume_from", "response_id"} & body.keys(), "stock first request included continuation state")
    guard("tool_choice" not in body or body["tool_choice"] == "none", "stock first request enabled tool selection")
    guard("store" not in body or body["store"] is False, "stock first request enabled storage")
    entries = body.get("input")
    guard(type(entries) is list and entries and all(
        type(entry) is dict and type(entry.get("role")) is str and
        entry["role"] in {"system", "developer", "user"} and
        entry.get("type", "message") == "message"
        for entry in entries
    ), "stock history or unsupported input")
    users = [entry for entry in entries if entry["role"] == "user"]
    guard(len(users) == 1, "expected one user entry")
    content = users[0].get("content")
    if type(content) is list:
        guard(len(content) == 1 and type(content[0]) is dict and content[0].get("type") == "input_text",
              "expected one user text item")
        content = content[0].get("text")
    guard(content in (PROMPT, TITLE_PROMPT), "unexpected stock prompt")
    return ("title" if content == TITLE_PROMPT else "turn"), body


def evidence_headers(fields, order, head):
    guard(fields.get("authorization") == f"Bearer {PUBLIC_FIXTURE_MARKER}".encode(), "unexpected bearer")
    values = []
    lines = head.split(b"\r\n")[1:-2]
    for name, line in zip(order, lines, strict=True):
        key = name.lower()
        value = fields[key]
        raw = line.partition(b":")[2]
        lead = len(raw) - len(raw.lstrip(b" \t"))
        trailing = raw[lead + len(value):]
        if key == "authorization":
            recorded = {"synthetic_bearer_matches": True}
        elif key in INNOCUOUS_HEADERS:
            recorded = {"value": value.decode("ascii")}
        else:
            guard(not SENSITIVE_FIELD.search(key), "unexpected sensitive header name")
            recorded = {"value_omitted": True, "bytes": len(value)}
        values.append({"name": name, "leading_ows": raw[:lead].decode("ascii"),
                       "trailing_ows": trailing.decode("ascii"), **recorded})
    return values


def reply(sock, status, content_type, body):
    sock.settimeout(2)
    head = (f"HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n")
    sock.sendall(head.encode("ascii") + body)


def finish_ingress(sock):
    """After reply FIN, witness the client's orderly EOF or reject a trailing byte."""
    sock.shutdown(socket.SHUT_WR)
    sock.settimeout(4)
    guard(sock.recv(1) == b"", "trailing request bytes before peer EOF")


def fixed_reason(error):
    return str(error) if type(error) is CaptureError else type(error).__name__


def phase_clock_sample():
    # The controller reconciles this VM CLOCK_REALTIME with host packet timestamps.
    before = time.time_ns()
    monotonic = time.monotonic_ns()
    after = time.time_ns()
    return {"realtime_before_ns": before, "realtime_after_ns": after, "monotonic_ns": monotonic}


class Observer:
    def __init__(self, response_events, encode_sse):
        self.response_events = response_events
        self.encode_sse = encode_sse
        self.lock = Lock()
        self.jobs = []
        self.classes = set()
        self.phase = "startup"
        self.phase_events = [{"phase": self.phase, **phase_clock_sample()}]
        self.error = None
        self.stopped = False
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.socket.bind(("127.0.0.1", PORT))
            self.socket.listen(MAX_CONNECTIONS)
            self.socket.setblocking(False)
        except BaseException:
            self.socket.close()
            raise

    def fail(self, error):
        with self.lock:
            if self.error is None:
                self.error = CaptureError(fixed_reason(error))

    def observe(self, conn, identity):
        evidence = dict(identity)
        sent = False
        with conn:
            try:
                method, target, version, fields, order, head, raw = read_request(conn)
                if method != "POST" or target != "/v1/responses":
                    evidence["class"] = "discovery" if target.split("?", 1)[0] in {"/models", "/v1/models"} else "other"
                    raise CaptureError("unexpected HTTP route")
                guard(identity["phase"] == "prompt-submitted", "unexpected inference phase")
                headers = evidence_headers(fields, order, head)
                guard(fields.get("host") == f"127.0.0.1:{PORT}".encode() and
                      "content-length" in fields and fields.get("content-type") == b"application/json",
                      "unexpected Responses framing")
                classification, body = classify_body(raw)
                evidence.update({
                    "class": classification, "method": method, "path": target, "http_version": version,
                    "headers": headers, "head_bytes": len(head), "head_sha256": sha(head),
                    "body_bytes": len(raw), "body_sha256": sha(raw), "body_utf8": raw.decode("utf-8"),
                    "body_keys": list(body),
                })
                with self.lock:
                    guard(classification not in self.classes, "duplicate title or chat request")
                    self.classes.add(classification)
                result = TITLE if classification == "title" else "ok"
                response = self.encode_sse(self.response_events(classification, reply=result))
                sent = True
                reply(conn, "200 OK", "text/event-stream", response)
                finish_ingress(conn)
                evidence["outcome"] = "peer-eof"
            except Exception as error:
                self.fail(error)
                evidence.update(outcome="refused", reason=fixed_reason(error))
                if not sent:
                    try:
                        reply(conn, "400 Bad Request", "text/plain", b"synthetic observation refused")
                    except OSError:
                        pass
        return evidence

    def run(self):
        try:
            with ThreadPoolExecutor(max_workers=MAX_CONNECTIONS) as pool:
                while True:
                    ready, _, _ = select.select((self.socket,), (), (), .1)
                    with self.lock:
                        if self.stopped:
                            return
                        if not ready:
                            continue
                        try:
                            conn, peer = self.socket.accept()
                        except BlockingIOError:
                            continue
                        identity = {"ordinal": len(self.jobs) + 1, "phase": self.phase,
                                    "peer_address": peer[0], "peer_port": peer[1],
                                    "accepted_realtime_ns": time.time_ns()}
                    if identity["ordinal"] > MAX_CONNECTIONS:
                        conn.close()
                        self.jobs.append((identity, None))
                        raise CaptureError("connection count exceeded bound")
                    try:
                        future = pool.submit(self.observe, conn, identity)
                    except BaseException:
                        conn.close()
                        self.jobs.append((identity, None))
                        raise
                    self.jobs.append((identity, future))
        except Exception as error:
            self.fail(error)
        except BaseException as error:
            self.fail(error)
            raise

    def advance_phase(self, previous, next_phase):
        with self.lock:
            guard(self.phase == previous, "capture phase changed out of order")
            sample = phase_clock_sample()
            last = self.phase_events[-1]
            guard(last["realtime_after_ns"] < sample["realtime_before_ns"] <= sample["realtime_after_ns"]
                  and last["monotonic_ns"] < sample["monotonic_ns"], "capture clock order is uncertain")
            self.phase_events.append({"phase": next_phase, **sample})
            self.phase = next_phase

    def mark_submitted(self):
        self.advance_phase("startup", "prompt-submitted")

    def mark_export(self):
        self.advance_phase("prompt-submitted", "export-only")

    def check(self):
        with self.lock:
            if self.error is not None:
                raise self.error

    def shutdown(self, thread):
        with self.lock:
            self.stopped = True
        thread.join(20)
        self.socket.close()
        guard(not thread.is_alive(), "observer did not stop")

    def summary(self):
        records = []
        for identity, future in self.jobs:
            try:
                guard(future is not None, "accepted socket has no completed observer")
                # A worker's exit request must fail the capture regardless of its exit code.
                if isinstance(future.exception(timeout=0), SystemExit):
                    raise CaptureError("SystemExit")
                record = future.result(timeout=0)
                guard(type(record) is dict and all(record.get(k) == v for k, v in identity.items())
                      and record.get("outcome") in {"peer-eof", "refused"}, "missing terminal socket identity")
            except Exception as error:
                self.fail(error)
                record = {**identity, "outcome": "internal-error", "reason": fixed_reason(error)}
            records.append(record)
        return records


def verify_scope():
    guard({name for _, name in socket.if_nameindex()} == {"lo"}, "network namespace exposes non-loopback interface")
    routes4 = Path("/proc/net/route").read_text().splitlines()[1:]
    routes6 = Path("/proc/net/ipv6_route").read_text().splitlines()
    guard(not routes4 and all(line.split()[-1] == "lo" for line in routes6),
          "network namespace exposes unexpected routes")
    guard(WORKSPACE.resolve(strict=True) == WORKSPACE and WORKSPACE.is_dir()
          and not any(WORKSPACE.iterdir()), "stock workspace must be empty and nonsymlinked")


def make_config(adapter_cls, catalog, contracts):
    preflight = contracts.InstancePreflight(contracts.ProviderInstanceSpec("openai", "harbor", True, "subscription"),
                                        contracts.ReadinessState.READY, (MODEL,))
    plan = catalog.ResolvedLaunchPlan((preflight,), (), {}, PROVIDER, MODEL, "full", "fixture")
    assignments = {"plan": plan, "slot_ports": {PROVIDER: PORT}, "slot_tokens": {PROVIDER: PUBLIC_FIXTURE_MARKER}}
    payload = catalog.build_multi_provider_opencode_config(adapters={"openai": adapter_cls()}, **assignments)
    payload.pop("mcp")
    payload.update(snapshots=False, permissions=[{"action": "*", "resource": "*", "effect": "deny"}],
                   plugins=["-opencode.tool.*"])
    payload["providers"][PROVIDER]["models"][MODEL]["capabilities"]["tools"] = False
    catalog.validate_opencode_config(payload, proof_hardened=True, **assignments)
    return stable_json(payload)


def export_proof(exported):
    messages = exported["messages"]
    guard([entry["type"] for entry in messages] == ["user", "assistant", "idle"], "unexpected stock export history")
    user, assistant, idle = messages
    guard(user["text"] == PROMPT and not user["files"] and not user["agents"], "unexpected stock user export")
    guard(assistant["model"]["id"] == MODEL and assistant["model"]["providerID"] == PROVIDER,
          "stock export used another provider or model")
    guard(assistant["content"] == [{"type": "text", "text": "ok"}] and idle["outcome"] == "succeeded"
          and exported["info"]["outcome"] == "succeeded", "stock export did not show exact tool-free success")


def drive_stock(command, config, observer, stock, scratch):
    env = dict(stock.JOB_ENV)
    for name, key in (("home", "HOME"), ("config", "XDG_CONFIG_HOME"), ("data", "XDG_DATA_HOME"),
                      ("state", "XDG_STATE_HOME"), ("cache", "XDG_CACHE_HOME"), ("run", "XDG_RUNTIME_DIR"),
                      ("config-defaults", "XDG_CONFIG_DIRS"), ("data-defaults", "XDG_DATA_DIRS")):
        directory = scratch / name
        directory.mkdir(mode=0o700)
        env[key] = str(directory)
    config_path = scratch / "opencode.json"
    config_path.write_bytes(config)
    config_path.chmod(0o400)
    env["OPENCODE_CONFIG"] = str(config_path)
    terminal = stock.Terminal(scratch, env, allow_autostart=False)
    server = terminal.launch_server()
    try:
        terminal.await_server(server)
        terminal.start(*command, str(WORKSPACE))
        terminal.await_screen(lambda screen: "Ask anything" in screen, "stock Full input", observer)
        time.sleep(3)
        observer.check()
        terminal.run("send-keys", "-t", "stock", "-l", PROMPT)
        observer.mark_submitted()
        terminal.run("send-keys", "-t", "stock", "Enter")
        terminal.await_screen(lambda screen: any(line.strip(" │┃▏●") == "ok" for line in screen.splitlines()),
                              "exact visible ok", observer)
        time.sleep(3)
        observer.check()
    finally:
        try:
            terminal.stop_server(server)
        finally:
            if server.poll() is None:
                server.kill()
                server.wait(timeout=2)

    observer.mark_export()
    exported = stock.session_export(command, env)
    export_proof(exported)
    time.sleep(1)
    observer.check()


def publish(path, record):
    guard(path == EVIDENCE_PATH, "evidence path must match the fixed guest output")
    parent = os.open(EVIDENCE_PATH.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(parent)
        guard(info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700, "evidence directory must be private")
        fd = os.open(EVIDENCE_PATH.name, os.O_WRONLY | os.O_EXCL | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        with os.fdopen(fd, "wb") as raw:
            raw.write(stable_json(record))
            raw.flush()
            os.fsync(raw.fileno())
        os.fsync(parent)
    finally:
        os.close(parent)


def capture(args):
    verify_scope()
    repo = args.repo.resolve(strict=True)
    sys.path[:0] = [str(repo / "tests/e2e"), str(repo)]
    import stock_worker_tools_capture as stock
    from stock_worker_tools_protocol import encode_sse, response_events
    from oc_openai.session_adapter import OpenAISessionAdapter
    from oc_providers import catalog, contracts

    config = make_config(OpenAISessionAdapter, catalog, contracts)
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    guard(re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot_id), "VM boot identity unavailable")
    observer = Observer(response_events, encode_sse)
    serving = Thread(target=observer.run, daemon=True)
    serving.start()
    success = False
    reason = "unknown"
    try:
        with (
            stock.measured_command(args.binary, args.libraries) as command,
            tempfile.TemporaryDirectory(prefix="oc-text-") as scratch,
        ):
            drive_stock(command, config, observer, stock, Path(scratch))
        success = True
        reason = ""
    except Exception as error:
        reason = str(error) if type(error) is CaptureError else type(error).__name__
    finally:
        try:
            observer.shutdown(serving)
        except CaptureError as error:
            success = False
            reason = str(error)

    listener_finished = not serving.is_alive()
    records = observer.summary() if listener_finished else []
    accounted = len(observer.jobs) if listener_finished else None
    try:
        observer.check()
        guard([event["phase"] for event in observer.phase_events] == ["startup", "prompt-submitted", "export-only"],
              "capture phase markers incomplete")
        _, submit, export = observer.phase_events
        guard(accounted == len(records) == 2 and
              [entry["ordinal"] for entry in records] == [1, 2] and
              all(entry["phase"] == "prompt-submitted" and entry["outcome"] == "peer-eof"
                  and submit["realtime_after_ns"] < entry["accepted_realtime_ns"] < export["realtime_before_ns"]
                  for entry in records)
              and sorted(entry["class"] for entry in records) == ["title", "turn"],
              "expected exactly two successful and fully accounted TUI connections")
    except CaptureError as error:
        success = False
        reason = str(error)
    report_config = json.loads(config)
    report_config["providers"][PROVIDER]["settings"]["apiKey"] = "<fixed synthetic bearer omitted>"
    report = {
        "source_revision": args.source_revision, "oci_image_id": args.image_id,
        "harness_sha256": sha(Path(__file__).read_bytes()), "binary_sha256_expected": stock.STOCK_SHA256,
        "musl_loader_sha256_expected": stock.MUSL_LOADER_SHA256, "library_sha256_expected": stock.MUSL_PINS,
        "config_sha256": sha(config), "source_config": report_config, "records": records,
        "listener_connections": accounted, "exact_visible_ok_and_export": success, "reason": reason,
        "phase_clock": {"name": "CLOCK_REALTIME", "boot_id": boot_id},
        "phase_events": observer.phase_events,
        "independent_wire_reconciliation_required": True,
    }
    publish(args.evidence, report)
    return 0 if success else 1


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--libraries", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--source-revision", required=True)
    parser.add_argument("--image-id", required=True)
    args = parser.parse_args()
    try:
        guard(re.fullmatch("[0-9a-f]{40}", args.source_revision) and
              re.fullmatch("sha256:[0-9a-f]{64}", args.image_id), "invalid controller identity inputs")
        return capture(args)
    except Exception as error:
        print(str(error) if type(error) is CaptureError else type(error).__name__, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
