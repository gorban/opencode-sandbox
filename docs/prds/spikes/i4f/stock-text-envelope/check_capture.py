"""Synthetic local checks. Does not launch OpenCode, containers or a provider."""
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import nullcontext
import errno
import hashlib
import importlib.util
import json
from pathlib import Path
import socket
import sys
import tempfile
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import capture

HEAD = b"POST /v1/responses HTTP/1.1\r\n"
FIXTURE_MARKER = capture.PUBLIC_FIXTURE_MARKER
AUTH = f"Authorization: Bearer {FIXTURE_MARKER}\r\n".encode()
HOST = f"Host: 127.0.0.1:{capture.PORT}\r\n".encode()
TYPE = b"Content-Type: application/json\r\n"
HTTP_OK = b"HTTP/1.1 200 OK"
EVIDENCE_FILENAME = "first.json"


def body(prompt, **changes):
    payload = {
        "model": capture.MODEL, "stream": True,
        "input": [{"type": "message", "role": "user", "content": [{"type": "input_text", "text": prompt}]}],
        **changes,
    }
    return json.dumps(payload).encode()


def rx(wire):
    reader, writer = socket.socketpair()
    with reader, writer:
        writer.sendall(wire)
        writer.shutdown(socket.SHUT_WR)
        return capture.read_request(reader)


def request(raw):
    return HEAD + AUTH + HOST + TYPE + f"Content-Length: {len(raw)}\r\n\r\n".encode() + raw


class CaptureTests(unittest.TestCase):
    def test_complete_exact_wire(self):
        raw = body(capture.PROMPT)
        method, path, version, fields, names, head, measured = rx(request(raw))
        self.assertEqual((method, path, version, measured), ("POST", "/v1/responses", "1.1", raw))
        self.assertEqual(head + measured, request(raw))
        self.assertEqual(capture.evidence_headers(fields, names, head)[0],
                         {"name": "Authorization", "synthetic_bearer_matches": True,
                          "leading_ows": " ", "trailing_ows": ""})

    def test_bad_framing(self):
        raw = body(capture.PROMPT)
        for bad in (
            request(raw)[:-1], request(raw) + b"x",
            HEAD + b"Content-Length: 0\r\nContent-Length: 0\r\n\r\n",
            HEAD + b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            HEAD + b"Content-Length: 0\r\n folded\r\n\r\n",
        ):
            with self.subTest(bad=bad), self.assertRaises(capture.CaptureError):
                rx(bad)

    def test_synthetic_shapes(self):
        self.assertEqual(capture.classify_body(body(capture.PROMPT))[0], "turn")
        self.assertEqual(capture.classify_body(body(capture.TITLE_PROMPT, tools=[]))[0], "title")
        for bad in (
            body(capture.PROMPT, tools=[{"name": "tool"}]), body("different"),
            body(capture.PROMPT, access_token="forbidden"),
            body(capture.PROMPT).replace(b'"stream": true', b'"stream": true, "stream": true'),
        ):
            with self.subTest(bad=bad), self.assertRaises(capture.CaptureError):
                capture.classify_body(bad)

    def test_sensitive_header_refusal(self):
        for fields, order in (
            ({"authorization": b"mismatch"}, ["Authorization"]),
            ({"authorization": f"Bearer {FIXTURE_MARKER}".encode(), "cookie": b"other"}, ["Cookie"]),
        ):
            with self.subTest(order=order), self.assertRaises(capture.CaptureError):
                capture.evidence_headers(fields, order, b"GET / HTTP/1.1\r\nCookie: other\r\n\r\n")

    def test_exact_redacted_header_whitespace(self):
        ordinary = request(body(capture.PROMPT))
        changed = ordinary.replace(AUTH, AUTH.replace(b": ", b":\t").replace(b"\r", b" \r"))
        _, _, _, fields, names, head, _ = rx(changed)
        auth, *_ = capture.evidence_headers(fields, names, head)
        self.assertEqual(auth["leading_ows"], "\t")
        self.assertEqual(auth["trailing_ows"], " ")
        self.assertNotIn(FIXTURE_MARKER, json.dumps(auth))

    def test_first_turn_controls(self):
        for changes in (
            {"previous_response_id": "prior"}, {"conversation": None}, {"conversation_id": "prior"},
            {"tool_choice": "required"}, {"tool_choice": {}}, {"store": True}, {"store": "false"},
        ):
            raw = body(capture.PROMPT, **changes)
            with self.subTest(changes=changes), self.assertRaises(capture.CaptureError):
                capture.classify_body(raw)
        self.assertEqual(capture.classify_body(body(capture.PROMPT, tool_choice="none", store=False))[0], "turn")

    def test_private_publication(self):
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "evidence.json"
            with patch.object(capture, "EVIDENCE_PATH", path, create=True):
                capture.publish(path, {"synthetic": True})
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                self.assertEqual(json.loads(path.read_text()), {"synthetic": True})
                with self.assertRaises(FileExistsError):
                    capture.publish(path, {"different": True})

    def test_private_publication_uses_fixed_guest_output(self):
        with tempfile.TemporaryDirectory() as scratch:
            mount = Path(scratch) / "evidence"
            mount.mkdir(mode=0o700)
            path = mount / EVIDENCE_FILENAME
            outside = Path(scratch) / "outside.json"
            traversed = mount / ".." / "traversed.json"
            with patch.object(capture, "EVIDENCE_PATH", path, create=True):
                for requested in (mount / "elsewhere.json", outside, traversed):
                    with self.subTest(requested=requested), self.assertRaisesRegex(
                        capture.CaptureError, "fixed guest output"
                    ):
                        capture.publish(requested, {"synthetic": True})
            self.assertEqual(list(mount.iterdir()), [])
            self.assertFalse(outside.exists())
            self.assertFalse(traversed.exists())

    def test_private_publication_refuses_symlinks_and_public_directory(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            mount = root / "evidence"
            backing = root / "backing"
            backing.mkdir(mode=0o700)
            path = mount / EVIDENCE_FILENAME
            with patch.object(capture, "EVIDENCE_PATH", path, create=True):
                mount.symlink_to(backing)
                with self.assertRaises(OSError):
                    capture.publish(path, {"synthetic": True})
                mount.unlink()
                mount.mkdir(mode=0o755)
                mount.chmod(0o755)
                with self.assertRaisesRegex(capture.CaptureError, "directory must be private"):
                    capture.publish(path, {"synthetic": True})
                mount.chmod(0o700)
                target = backing / EVIDENCE_FILENAME
                path.symlink_to(target)
                with self.assertRaises(FileExistsError):
                    capture.publish(path, {"synthetic": True})
                self.assertFalse(target.exists())

    def test_repo_config_contract(self):
        sys.path.insert(0, str(SOURCE))
        from oc_openai.session_adapter import OpenAISessionAdapter
        from oc_providers import catalog, contracts
        wire = capture.make_config(OpenAISessionAdapter, catalog, contracts)
        payload = json.loads(wire)
        self.assertEqual(list(payload["providers"]), [capture.PROVIDER])
        self.assertEqual(list(payload["providers"][capture.PROVIDER]["models"]), [capture.MODEL])
        self.assertFalse(payload["snapshots"])
        self.assertFalse(payload["providers"][capture.PROVIDER]["models"][capture.MODEL]["capabilities"]["tools"])
        self.assertNotIn("mcp", payload)
        digest = hashlib.sha256(wire).hexdigest()
        self.assertEqual(digest, "804ee8dce3aaeedd6c1044dd4995d581021904f75a5c408ad6fff6e418f8d504")
        print("config_sha256=" + digest)

    def test_listener_interrupt_records_failure_and_propagates(self):
        with patch.object(capture, "PORT", 0):
            observer = capture.Observer(None, None)
        with (
            observer.socket,
            patch.object(capture.select, "select", side_effect=SystemExit),
            self.assertRaises(SystemExit),
        ):
            observer.run()
        with self.assertRaisesRegex(capture.CaptureError, "^SystemExit$"):
            observer.check()

    def test_worker_interrupt_propagates_through_summary(self):
        with patch.object(capture, "PORT", 0):
            observer = capture.Observer(None, None)
        future = Future()
        future.set_exception(KeyboardInterrupt())
        observer.jobs.append(({"ordinal": 1}, future))
        with observer.socket, self.assertRaises(KeyboardInterrupt):
            observer.summary()


class CaptureEntryTests(unittest.TestCase):
    """Exercise the actual observer, entry result and durable publication with fake clients."""

    @staticmethod
    def exchange(outbound, *, delayed=b"", delayed_sent=None):
        with socket.create_connection(("127.0.0.1", capture.PORT), timeout=5) as client:
            host = f"Host: 127.0.0.1:{capture.PORT}\r\n".encode()
            client.sendall(outbound.replace(HOST, host))
            response = b""
            if delayed:
                response = client.recv(4096)
                if not response.startswith(HTTP_OK):
                    raise AssertionError("test did not send a trailing request after the first response")
                client.sendall(delayed)
                delayed_sent.set()
            try:
                client.shutdown(socket.SHUT_WR)
                while chunk := client.recv(4096):
                    response += chunk
            except OSError as error:
                if not delayed or error.errno not in {errno.ECONNRESET, errno.EPIPE, errno.ENOTCONN}:
                    raise
            return response

    def invoke(self, scripted_tui, *, first_response_wait=None):
        sys.path[:0] = [str(SOURCE / "tests/e2e"), str(SOURCE)]
        import stock_worker_tools_capture as stock
        reply = capture.reply
        waited = False

        def synchronize_reply(sock, status, content_type, value):
            nonlocal waited
            reply(sock, status, content_type, value)
            if status == "200 OK" and first_response_wait is not None and not waited:
                waited = True
                if not first_response_wait.wait(4):
                    raise AssertionError("test failed to send late bytes while response was open")

        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            port = reserved.getsockname()[1]
        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp) / "evidence.json"
            args = SimpleNamespace(repo=SOURCE, binary=None, libraries=None, evidence=evidence,
                                   source_revision="0" * 40, image_id="sha256:" + "0" * 64)
            invoke_fixture = {"verify_scope": lambda: None, "PORT": port, "reply": synchronize_reply}
            if scripted_tui is not None:
                invoke_fixture["drive_stock"] = scripted_tui
            with (
                patch.multiple(capture, **invoke_fixture),
                patch.object(capture, "EVIDENCE_PATH", evidence, create=True),
                patch.object(stock, "measured_command", return_value=nullcontext(())),
            ):
                rc = capture.capture(args)
            return rc, json.loads(evidence.read_bytes())

    def clean_turn_and_title(self):
        self.assertTrue(self.exchange(request(body(capture.PROMPT))).startswith(HTTP_OK))
        self.assertTrue(self.exchange(request(body(capture.TITLE_PROMPT))).startswith(HTTP_OK))

    def test_clean_entry(self):
        def drive(_command, _config, observer, _stock, _scratch):
            observer.mark_submitted()
            self.clean_turn_and_title()
            observer.mark_export()

        rc, report = self.invoke(drive)
        self.assertEqual(rc, 0)
        self.assertEqual(report["listener_connections"], 2)
        self.assertTrue(report["exact_visible_ok_and_export"])
        self.assertEqual([r["outcome"] for r in report["records"]], ["peer-eof", "peer-eof"])
        startup, submit, export = report["phase_events"]
        self.assertEqual(report["phase_clock"]["name"], "CLOCK_REALTIME")
        self.assertEqual([e["phase"] for e in (startup, submit, export)], ["startup", "prompt-submitted", "export-only"])
        for record in report["records"]:
            self.assertLess(submit["realtime_after_ns"], record["accepted_realtime_ns"])
            self.assertLess(record["accepted_realtime_ns"], export["realtime_before_ns"])

    def test_startup_accept_cannot_inherit_submission_phase(self):
        accepted = Event()
        submitted = Event()

        class PausedAccept:
            def __init__(self, sock):
                self.sock = sock
                self.first = True

            def __getattr__(self, name):
                return getattr(self.sock, name)

            def accept(self):
                result = self.sock.accept()
                if self.first:
                    self.first = False
                    accepted.set()
                    submitted.wait(.3)
                return result

        class RaceObserver(capture.Observer):
            def __init__(self, *args):
                super().__init__(*args)
                self.socket = PausedAccept(self.socket)

        statuses = []

        def drive(_command, _config, observer, _stock, _scratch):
            def submit():
                observer.mark_submitted()
                submitted.set()

            with ThreadPoolExecutor(max_workers=2) as pool:
                turn = pool.submit(self.exchange, request(body(capture.PROMPT)))
                self.assertTrue(accepted.wait(3))
                marker = pool.submit(submit)
                statuses.append(turn.result(timeout=4).split(b"\r\n", 1)[0])
                marker.result(timeout=4)
                statuses.append(self.exchange(request(body(capture.TITLE_PROMPT))).split(b"\r\n", 1)[0])
            observer.mark_export()

        with patch.object(capture, "Observer", RaceObserver):
            rc, report = self.invoke(drive)
        self.assertEqual(rc, 1)
        self.assertFalse(report["exact_visible_ok_and_export"])
        self.assertEqual(statuses, [b"HTTP/1.1 400 Bad Request", HTTP_OK])
        first, second = report["records"]
        self.assertEqual(first["phase"], "startup")
        self.assertEqual(first["outcome"], "refused")
        self.assertEqual(second["phase"], "prompt-submitted")
        self.assertLess(first["accepted_realtime_ns"], report["phase_events"][1]["realtime_before_ns"])

    def test_delayed_discovery_on_first_socket(self):
        sent = Event()

        def drive(_command, _config, observer, _stock, _scratch):
            observer.mark_submitted()
            trailing = b"GET /v1/models HTTP/1.1\r\nHost: loopback\r\n\r\n"
            response = self.exchange(request(body(capture.PROMPT)), delayed=trailing, delayed_sent=sent)
            self.assertTrue(response.startswith(HTTP_OK))
            self.assertTrue(self.exchange(request(body(capture.TITLE_PROMPT))).startswith(HTTP_OK))

        rc, report = self.invoke(drive, first_response_wait=sent)
        self.assertEqual(rc, 1)
        self.assertFalse(report["exact_visible_ok_and_export"])
        self.assertEqual(report["listener_connections"], 2)
        self.assertEqual(report["records"][0]["outcome"], "refused")
        self.assertIn("trailing", report["records"][0]["reason"])

    def test_malformed_role_third_connection(self):
        def drive(_command, _config, observer, _stock, _scratch):
            observer.mark_submitted()
            self.clean_turn_and_title()
            self.exchange(request(body(capture.PROMPT, input=[{"role": [], "content": "invalid"}])))

        rc, report = self.invoke(drive)
        self.assertEqual(rc, 1)
        self.assertFalse(report["exact_visible_ok_and_export"])
        self.assertEqual(report["listener_connections"], 3)
        self.assertEqual([r["ordinal"] for r in report["records"]], [1, 2, 3])
        self.assertEqual(report["records"][-1]["outcome"], "refused")

    def test_exception_escaping_worker_is_accounted(self):
        self.assert_escaped_worker_is_accounted(RuntimeError("injected escaped future exception"))

    def test_worker_exit_zero_is_a_capture_failure_with_evidence(self):
        self.assert_escaped_worker_is_accounted(SystemExit(0))

    def assert_escaped_worker_is_accounted(self, failure):
        observe = capture.Observer.observe

        def fail_third(observer, conn, *args):
            identity = args[0]
            if type(identity) is dict and identity["ordinal"] == 3:
                conn.close()
                raise failure
            return observe(observer, conn, *args)

        def drive(_command, _config, observer, _stock, _scratch):
            observer.mark_submitted()
            self.clean_turn_and_title()
            try:
                self.exchange(request(body(capture.PROMPT)))
            except ConnectionResetError:
                pass

        with patch.object(capture.Observer, "observe", fail_third):
            rc, report = self.invoke(drive)
        self.assertEqual(rc, 1)
        self.assertFalse(report["exact_visible_ok_and_export"])
        self.assertEqual(report["listener_connections"], 3)
        self.assertEqual(report["records"][-1]["outcome"], "internal-error")
        self.assertEqual(report["records"][-1]["reason"], type(failure).__name__)

    def test_export_runs_after_terminal_stop_and_cannot_supply_title(self):
        terminal_stopped = Event()
        export_observations = []
        instance = self
        sys.path[:0] = [str(SOURCE / "tests/e2e"), str(SOURCE)]
        import stock_worker_tools_capture as stock

        class Terminal:
            def __init__(self, *_args, **_kwargs):
                # The fake never opens a tmux socket.
                pass

            def launch_server(self):
                return SimpleNamespace(poll=lambda: 0 if terminal_stopped.is_set() else None)

            def await_server(self, _server):
                # The fake server is ready as soon as it is constructed.
                pass

            def start(self, *_args):
                # The fixture drives requests directly when Enter is sent.
                pass

            def await_screen(self, *_args):
                # This control exercises the export transition without a screen.
                pass

            def run(self, *args):
                if args[-1] == "Enter":
                    instance.assertTrue(instance.exchange(request(body(capture.PROMPT))).startswith(HTTP_OK))

            def stop_server(self, _server):
                terminal_stopped.set()

        def export(_command, _env):
            response = instance.exchange(request(body(capture.TITLE_PROMPT)))
            export_observations.append((terminal_stopped.is_set(), response.split(b"\r\n", 1)[0]))
            return {
                "info": {"outcome": "succeeded"},
                "messages": [
                    {"type": "user", "text": capture.PROMPT, "files": [], "agents": []},
                    {"type": "assistant", "model": {"id": capture.MODEL, "providerID": capture.PROVIDER},
                     "content": [{"type": "text", "text": "ok"}]},
                    {"type": "idle", "outcome": "succeeded"},
                ],
            }

        with patch.multiple(stock, Terminal=Terminal, session_export=export), patch.object(capture.time, "sleep"):
            rc, report = self.invoke(None)
        self.assertEqual(rc, 1)
        self.assertEqual(report["listener_connections"], 2)
        self.assertEqual(report["records"][1]["phase"], "export-only")
        self.assertEqual(report["records"][1]["outcome"], "refused")
        self.assertEqual(export_observations, [(True, b"HTTP/1.1 400 Bad Request")])


if __name__ == "__main__":
    SOURCE = Path(sys.argv.pop(1))
    if len(sys.argv) > 1 and sys.argv[1].endswith(".py"):
        spec = importlib.util.spec_from_file_location("reviewed_capture", sys.argv.pop(1))
        capture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(capture)
    unittest.main()
