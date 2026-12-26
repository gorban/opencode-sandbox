"""Edge cases of the orchestrator proof modules that the scenario suite does not reach."""

from array import array
from contextlib import ExitStack
import hashlib
import io
import json
import os
import runpy
import shutil
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
import unittest.mock
from unittest.mock import patch

from oc_orchestrator import capture as capture_mod
from oc_orchestrator import claude, claude_fixture, claude_protocol, owner, protocol, relay
from oc_orchestrator.claude import Broker, RetirementUnverified
from oc_orchestrator import runtime
from oc_orchestrator.runtime import Failure
from oc_orchestrator.protocol import Refused


def _pair():
    left, right = socket.socketpair()
    return left, right


class ProtocolEdgeTests(unittest.TestCase):
    def refused(self, call, *args, **kwargs):
        with self.assertRaises(Refused):
            call(*args, **kwargs)

    def test_parsing_refuses_duplicates_expired_deadlines_and_closed_peers(self):
        self.refused(protocol.unique, [("a", 1), ("a", 2)])
        left, right = _pair()
        with left, right:
            self.refused(protocol.recv, left, 1, time.monotonic() - 1)
            right.close()
            self.refused(protocol.recv, left, 1, time.monotonic() + 5)

    def request(self, raw, port=8401):
        left, right = _pair()
        with left, right:
            right.sendall(raw)
            right.shutdown(socket.SHUT_WR)
            return protocol.request_body(left, time.monotonic() + 5, port)

    def test_request_heads_must_be_bounded_exact_and_known(self):
        good = (b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:8401\r\n"
                b"Authorization: Bearer offline-fixture\r\nContent-Type: application/json\r\n"
                b"Content-Length: 2\r\n\r\n{}")
        self.assertEqual(self.request(good), b"{}")
        for raw in (b"x" * protocol.HEADER_LIMIT,
                    good.replace(b"POST /v1/chat", b"GET /v1/chat"),
                    good.replace(b"Host:", b"X-Unknown: 1\r\nHost:"),
                    good.replace(b"Content-Length: 2", b"Content-Length: 0")):
            with self.subTest(raw=raw[:40]):
                self.refused(self.request, raw)

    def test_text_requests_need_an_object_and_one_dated_system_message(self):
        self.refused(protocol.accept_text, b"[]")
        system = {"role": "system", "content": "no date"}
        for first in ([], system):
            body = {**protocol.OPTIONS, "messages": [first, {"role": "user", "content": protocol.PROMPT}]}
            with self.subTest(first=first):
                self.refused(protocol.accept_text, json.dumps(body).encode())

    def test_only_one_loopback_tcp_client_is_accepted(self):
        control, peer = _pair()
        extra_a, extra_b = _pair()
        with control, peer, extra_a, extra_b:
            rights = (socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [extra_a.fileno(), extra_b.fileno()]))
            peer.sendmsg([b"F"], [rights])
            self.refused(protocol.receive_client, control, 8401)
        control, peer = _pair()
        with control, peer:
            control.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            peer.sendmsg([b"F"])
            self.refused(protocol.receive_client, control, 8401)
        control, peer = _pair()
        unix_a, unix_b = _pair()
        with control, peer, unix_a, unix_b:
            peer.sendmsg([b"F"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", [unix_a.fileno()]))])
            self.refused(protocol.receive_client, control, 8401)

    def test_replies_are_bounded_before_the_fixed_transcript_check(self):
        self.refused(protocol.reply_bytes, (b"{}",) * 129)
        self.refused(protocol.reply_bytes, (b" " * (protocol.FRAME_LIMIT + 1),))


class RecordingFakeEdgeTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.address = Path(directory.name) / "provider.sock"

    def test_a_failed_bind_closes_the_listener(self):
        self.address.write_bytes(b"taken")
        with patch.object(socket.socket, "close", autospec=True, side_effect=socket.socket.close) as closed, \
                self.assertRaises(OSError):
            protocol.RecordingFake(self.address, b"p" * 32)
        self.assertEqual(closed.call_count, 1)

    def test_an_idle_broker_keeps_waiting_until_revoked(self):
        with protocol.RecordingFake(self.address, b"p" * 32) as broker:
            time.sleep(0.5)
            self.assertTrue(broker.thread.is_alive())
        self.assertFalse(broker.thread.is_alive())

    def test_a_broker_that_cannot_stop_is_reported(self):
        broker = protocol.RecordingFake(self.address, b"p" * 32)
        broker.thread = SimpleNamespace(join=lambda timeout: None, is_alive=lambda: True)
        with self.assertRaises(RuntimeError):
            broker.__exit__(None, None, None)

    def test_an_unauthorized_connection_is_refused_and_counted(self):
        with protocol.RecordingFake(self.address, b"p" * 32, authorized=lambda: False) as broker:
            with socket.socket(socket.AF_UNIX) as client:
                client.connect(str(self.address))
                client.recv(1)
            deadline = time.monotonic() + 5
            while broker.receipt()[1] == 0 and time.monotonic() < deadline:
                time.sleep(0.01)
        self.assertEqual(broker.receipt(), (0, 1, "unsent", None))

    def test_a_short_send_is_refused(self):
        broker = protocol.RecordingFake(self.address, b"p" * 32)
        self.addCleanup(broker.listener.close)
        client = SimpleNamespace(setblocking=lambda flag: None, send=lambda data: len(data) - 1)
        with self.assertRaises(Refused):
            broker.write(client, b"response")


class CaptureEdgeTests(unittest.TestCase):
    def test_stderr_is_drained_but_not_returned(self):
        result = capture_mod.capture(["/bin/sh", "-c", "echo out; echo err >&2"], env={"PATH": "/usr/bin:/bin"},
                                     timeout=5, limit=1024)
        self.assertEqual((result.returncode, result.stdout), (0, b"out\n"))

    def test_a_command_that_outlives_its_deadline_is_killed(self):
        with self.assertRaises(capture_mod.CaptureError):
            capture_mod.capture(["/bin/sh", "-c", "exec sleep 5"], env={"PATH": "/usr/bin:/bin"}, timeout=0.3,
                                limit=1024)

    def test_owner_loss_kills_the_group_and_runs_the_revoke_hook(self):
        revoked = []
        for hook in (lambda: revoked.append("hook"), None):
            with self.subTest(hook=hook):
                result = capture_mod.capture(["/bin/sh", "-c", "exec sleep 5"], env={"PATH": "/usr/bin:/bin"},
                                             timeout=3, limit=1024, lifeline=_LossAtStart(), on_revoke=hook)
                self.assertEqual(result.returncode, -9)
        self.assertEqual(revoked, ["hook"])


class _LossAtStart:
    """A lifeline whose owner is already gone when the command starts."""

    def revoke_on_loss(self, revoke):
        class _Scope:
            def __enter__(self):
                revoke()
                return self

            def __exit__(self, *_):
                return False

        return _Scope()


class RelayEdgeTests(unittest.TestCase):
    def test_a_short_rights_message_fails_the_handoff(self):
        with TemporaryDirectory() as directory:
            address = Path(directory) / "broker.sock"
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(str(address))
                listener.listen(1)
                with (socket.socket() as client,
                      patch.object(socket.socket, "sendmsg", return_value=0)):
                    with self.assertRaises(OSError):
                        relay.handoff(client, address, b"p" * 32)

    def test_main_refuses_a_bad_proof_and_stops_at_its_lifetime(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "proof").write_bytes(b"short")
            with patch.object(relay, "Path", return_value=root), self.assertRaises(SystemExit):
                relay.main()
            (root / "proof").write_bytes(b"p" * 32)
            with patch.object(relay, "Path", return_value=root), patch.object(relay, "PORT", 0), \
                    patch.object(relay, "LIFETIME", 0.2):
                start = time.monotonic()
                relay.main()
                self.assertLess(time.monotonic() - start, 2)
            with patch.object(relay, "Path", return_value=root), patch.object(relay, "PORT", 0), \
                    patch.object(relay, "LIFETIME", -1):
                relay.main()

    def test_the_module_runs_main_when_executed(self):
        with self.assertRaises(FileNotFoundError):
            runpy.run_path(relay.__file__, run_name="__main__")

    def test_main_hands_each_client_over_and_survives_a_failed_handoff(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "proof").write_bytes(b"p" * 32)
            handed = []

            def accept_once(listener_self):
                if handed:
                    raise TimeoutError()
                a, b = socket.socketpair()
                handed.append(b)
                return a, None

            def fail(client, address, proof):
                handed.append((address, proof))
                raise OSError("broker gone")

            with patch.object(relay, "Path", return_value=root), patch.object(relay, "PORT", 0), \
                    patch.object(socket.socket, "accept", accept_once), patch.object(relay, "handoff", fail):
                relay.main()
            handed[0].close()
            self.assertEqual(handed[1], (root / "provider.sock", b"p" * 32))


class OwnerEdgeTests(unittest.TestCase):
    def test_loss_revokes_once_and_check_refuses_afterwards(self):
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        lifeline = owner.Lifeline(read_fd)
        revoked = []
        with lifeline.revoke_on_loss(lambda: revoked.append(1)):
            os.close(write_fd)
            self.assertTrue(lifeline.lost.wait(5))
        self.assertEqual(revoked, [1])
        self.assertFalse(lifeline.active())
        with self.assertRaises(owner.OwnerLost):
            lifeline.check()

    def test_a_watcher_read_error_still_counts_as_loss(self):
        lifeline = owner.Lifeline.__new__(owner.Lifeline)
        lifeline.lost = owner.threading.Event()
        lifeline.lock = owner.threading.Lock()
        lifeline.revoke = None
        with patch.object(owner.os, "read", side_effect=OSError("closed")):
            lifeline.watch(-1)
        self.assertTrue(lifeline.lost.is_set())

    def test_supervise_and_accept_launch_hand_over_the_lifeline(self):
        with TemporaryDirectory() as directory:
            script = Path(directory) / "owner.py"
            script.write_text(
                "import sys\n"
                f"sys.path.insert(0, {str(Path(__file__).resolve().parents[1])!r})\n"
                "from oc_orchestrator.owner import accept_launch\n"
                "lifeline = accept_launch()\n"
                "lifeline.check()\n"
                "import os; os.write(1, b'done:' + sys.argv[2].encode())\n")
            self.assertEqual(owner.supervise(script, "arg"), 0)
            self.assertEqual(owner.supervise(script, "arg", output=True), (0, b"done:arg"))
            refused = Path(directory) / "refuse.py"
            refused.write_text("raise SystemExit(3)\n")
            self.assertEqual(owner.supervise(refused), 3)

    def test_supervise_closes_the_lifeline_on_interrupt(self):
        with TemporaryDirectory() as directory:
            script = Path(directory) / "wait.py"
            script.write_text("import os, sys\nos.write(1, b'R')\nos.read(0, 1)\nos.read(0, 1)\n")
            with patch.object(owner.subprocess.Popen, "wait", side_effect=[KeyboardInterrupt(), 0]), \
                    self.assertRaises(KeyboardInterrupt):
                owner.supervise(script)

    def test_accept_launch_returns_the_lifeline_on_stdin(self):
        fifo = os.stat_result((0o010600,) + (0,) * 9)
        with patch.object(owner.os, "fstat", return_value=fifo), patch.object(owner.os, "write") as wrote, \
                patch.object(owner.os, "read", return_value=b"S"), patch.object(owner, "Lifeline") as lifeline:
            self.assertIs(owner.accept_launch(), lifeline.return_value)
        wrote.assert_called_once_with(1, b"R")
        lifeline.assert_called_once_with(0)

    def test_accept_launch_needs_pipes_and_a_start_byte(self):
        with patch.object(owner.os, "fstat", return_value=os.stat_result((0o100600,) + (0,) * 9)), \
                self.assertRaises(owner.OwnerLost):
            owner.accept_launch()
        fifo = os.stat_result((0o010600,) + (0,) * 9)
        with patch.object(owner.os, "fstat", return_value=fifo), patch.object(owner.os, "write"), \
                patch.object(owner.os, "read", return_value=b"X"), self.assertRaises(owner.OwnerLost):
            owner.accept_launch()


class ClaudeFixtureEdgeTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_feed_copies_stdin_until_eof_and_stops_on_a_closed_peer(self):
        left, right = socket.socketpair()
        with left, right, patch.object(claude_fixture.os, "read", side_effect=[b"abc", b""]):
            claude_fixture.feed(left)
            self.assertEqual(right.recv(10), b"abc")
            self.assertEqual(right.recv(10), b"")
        broken = SimpleNamespace(sendall=lambda block: (_ for _ in ()).throw(BrokenPipeError()))
        with patch.object(claude_fixture.os, "read", return_value=b"x"):
            self.assertIsNone(claude_fixture.feed(broken))

    def test_descriptors_closed_while_listing_are_skipped(self):
        import errno
        entries = [Path("/proc/self/fd/7"), Path("/proc/self/fd/8"), Path("/proc/self/fd/1")]
        with patch.object(Path, "iterdir", return_value=entries), \
                patch.object(claude_fixture.os, "fstat", side_effect=[OSError(errno.EBADF, "closed"), None]):
            self.assertEqual(list(claude_fixture.extra_descriptors()), [8])
        with patch.object(Path, "iterdir", return_value=entries[:1]), \
                patch.object(claude_fixture.os, "fstat", side_effect=OSError(errno.EIO, "io")), \
                self.assertRaises(OSError):
            list(claude_fixture.extra_descriptors())

    def boundary(self, **changes):
        job = self.root / "job.txt"
        job.write_text(changes.pop("job", "synthetic job data"))
        values = {"CREDENTIAL": self.root / "absent", "JOB_DATA": job}
        values.update(changes)
        with patch.multiple(claude_fixture, **values), patch.object(claude_fixture, "extra_descriptors", return_value=[]):
            claude_fixture.verify_frontend_boundary()

    def test_the_frontend_boundary_hides_the_login_alternate_auth_and_foreign_job_data(self):
        self.boundary()
        secret = self.root / "profile"
        secret.write_bytes(b"login")
        for changes in ({"CREDENTIAL": secret}, {"job": "other"}):
            with self.subTest(changes=list(changes)), self.assertRaises(RuntimeError):
                self.boundary(**changes)
        with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "k"}), self.assertRaises(RuntimeError):
            self.boundary()

    def test_the_shim_relays_its_route_argv_and_output(self):
        address = self.root / "native.sock"
        route = self.root / "route.json"
        route.write_text(json.dumps({"slot": "s"}))
        received = []
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(address))
            listener.listen(1)

            def serve():
                connection, _ = listener.accept()
                with connection, connection.makefile("rb") as stream:
                    received.append(json.loads(stream.readline()))
                    connection.sendall(b"native output")

            server = owner.threading.Thread(target=serve)
            server.start()
            out = io.BytesIO()
            with patch.multiple(claude_fixture, SOCKET=str(address), ROUTE_FILE=str(route),
                                verify_frontend_boundary=lambda: None), \
                    patch.object(claude_fixture.os, "read", return_value=b""), \
                    patch.object(sys, "argv", ["claude-shim", "--flag"]), \
                    patch.object(sys, "stdout", SimpleNamespace(buffer=out)):
                claude_fixture.shim()
            server.join(5)
        self.assertEqual(received, [{"route": {"slot": "s"}, "argv": ["--flag"]}])
        self.assertEqual(out.getvalue(), b"native output")

    def test_the_native_fixture_answers_controls_and_turns(self):
        credential = self.root / "profile"
        credential.write_bytes(b"login")
        digest = hashlib.sha256(b"login").hexdigest()
        control = {"type": "control_request", "request_id": "r1", "request": {"subtype": "set_model"}}
        lines = claude_protocol.encode(control) + claude_protocol.encode({"type": "user"})
        out = io.BytesIO()
        absent = self.root / "absent"
        with patch.multiple(claude_fixture, CREDENTIAL=credential, SOCKET=str(absent), ROUTE_FILE=str(absent),
                            JOB_DATA=absent), \
                patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(lines))), \
                patch.object(sys, "stdout", SimpleNamespace(buffer=out)):
            claude_fixture.native("0" * 8 + "-0000-4000-8000-" + "0" * 12, digest)
        replies = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual(replies[0]["type"], "control_response")
        self.assertEqual(len(replies), 9)

    def test_the_script_entry_points_import_by_path_and_dispatch_on_their_name(self):
        shim = self.root / "claude-shim"
        shim.symlink_to(claude_fixture.__file__)
        saved = list(sys.path)
        # A script run through its symlink looks beside the link, where the installed program keeps its modules.
        sys.path.insert(0, str(Path(claude_fixture.__file__).parent))
        try:
            for path, error in ((shim, (RuntimeError, OSError)), (Path(claude_fixture.__file__), OSError)):
                with self.subTest(path=path.name), patch.object(sys, "argv", [str(path), "s", "d"]), \
                        self.assertRaises(error):
                    runpy.run_path(str(path), run_name="__main__")
        finally:
            sys.path[:] = saved

    def test_control_replies_are_fixed_per_subtype(self):
        for subtype, body in (("get_context_usage", {"rawMaxTokens": 1048576}), ("set_model", {})):
            with self.subTest(subtype=subtype):
                reply = claude_protocol.control_reply({"request_id": "r", "request": {"subtype": subtype}})
                self.assertEqual(reply["response"]["response"], body)


_LIFE = SimpleNamespace(check=lambda: None, active=lambda: True)


def _mode(path):
    return os.stat(path).st_mode & 0o777


class ClaudeProofEdgeTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_the_fixture_config_denies_every_extension_point(self):
        config = claude.config()
        self.assertEqual(config["model"], claude_protocol.STOCK_MODEL)
        self.assertIn({"action": "provider.use", "resource": "claude-agent", "effect": "allow"}, config["policies"])

    def test_provider_config_must_come_from_a_trusted_source_and_name_a_usable_default(self):
        package = self.root / "oc_providers"
        package.mkdir()
        for name in ("__init__.py", "config.py", "contracts.py"):
            (package / name).write_text("")
        (package / "config.py").chmod(0o666)
        with patch.object(claude, "PACKAGE", self.root / "oc_orchestrator"):
            with self.assertRaisesRegex(Failure, "untrusted"):
                claude.fixture_instances(self.root)
        from oc_providers.contracts import ProviderIntegrityError
        spec = SimpleNamespace(kind="claude", enabled=True, auth_mode="subscription", credential_ref=None, cli_path=None,
                               scoped_id="claude-personal", qualified_name="claude/personal")
        other = SimpleNamespace(launch=SimpleNamespace(default_provider=("claude", "team")), instances=(spec,))
        no_default = SimpleNamespace(launch=SimpleNamespace(default_provider=None), instances=())
        for index, (loaded, message) in enumerate(((ProviderIntegrityError("bad"), "could not be loaded"),
                                                   (None, "has no default"), (no_default, "has no default"),
                                                   (other, "unavailable default"))):
            with self.subTest(message=message):
                root = self.root / f"case-{index}"
                root.mkdir()
                patched = {"side_effect": loaded} if isinstance(loaded, Exception) else {"return_value": loaded}
                with patch("oc_providers.config.load_provider_config", **patched):
                    with self.assertRaisesRegex(Failure, message):
                        claude.fixture_instances(root)

    def seed_with(self, content=b"", *, fifo=False, **patches):
        home = self.root / "home"
        binary = home / ".cache/oc-sandbox/fixtures/opencode-2.3.0"
        binary.parent.mkdir(parents=True, exist_ok=True)
        if fifo:
            os.mkfifo(binary)
        else:
            binary.write_bytes(content)
        target = self.root / f"seed-{len(list(self.root.iterdir()))}"
        target.mkdir()
        values = {"OPENCODE_SHA256": hashlib.sha256(content).hexdigest()}
        values.update(patches)
        try:
            with patch.object(claude.pwd, "getpwuid", return_value=SimpleNamespace(pw_dir=str(home))), \
                    patch.multiple(claude, **values):
                claude.seed(target)
        finally:
            binary.unlink()
        return target

    def test_seed_copies_only_the_pinned_bounded_regular_release(self):
        program = self.seed_with(b"opencode") / "program"
        self.assertEqual((program / "opencode").read_bytes(), b"opencode")
        self.assertEqual((_mode(program / "opencode"), _mode(program / "claude-shim")), (0o500, 0o500))
        self.assertTrue((program / "config" / "opencode" / "opencode.jsonc").exists())
        for kwargs, message in (({"content": b"x", "OPENCODE_SHA256": "0" * 64}, "digest differs"),
                                ({"content": b"xx", "OPENCODE_SIZE_LIMIT": 1}, "size bound"),
                                ({"fifo": True}, "not a regular file")):
            with self.subTest(message=message), self.assertRaisesRegex(Failure, message):
                self.seed_with(**kwargs)

    def test_seed_resolves_linked_home_before_opening_fixture(self):
        real_home = (self.root / "var-home" / "u").resolve()
        binary = real_home / ".cache/oc-sandbox/fixtures/opencode-2.3.0"
        binary.parent.mkdir(parents=True, exist_ok=True)
        content = b"opencode-linked"
        binary.write_bytes(content)
        sym_parent = self.root / "home"
        sym_parent.symlink_to(self.root / "var-home")
        sym_home = sym_parent / "u"
        target = self.root / "seed-linked"
        target.mkdir()
        opened = []
        real_open = os.open

        def record_open(path, *args, **kwargs):
            opened.append(Path(path))
            return real_open(path, *args, **kwargs)

        with patch.object(claude.pwd, "getpwuid", return_value=SimpleNamespace(pw_dir=str(sym_home))), \
                patch.object(claude, "OPENCODE_SHA256", hashlib.sha256(content).hexdigest()), \
                patch.object(claude.os, "open", side_effect=record_open):
            claude.seed(target)
        self.assertEqual(opened, [binary])
        self.assertEqual((target / "program" / "opencode").read_bytes(), content)

    def test_retire_kills_only_live_children_and_activation_needs_a_clean_discovery(self):
        broker = Broker(self.root, _LIFE, {}, {})
        broker.children.add(unittest.mock.Mock(poll=lambda: 0))
        with patch.object(claude, "kill_group") as killed:
            broker.retire()
        killed.assert_not_called()
        broker = Broker(self.root, _LIFE, {}, {})
        broker.errors.append(ValueError("x"))
        with self.assertRaisesRegex(Failure, "did not complete discovery cleanly"):
            broker.activate((1, "s", "haiku"), claude_protocol.STOCK_MODEL)

    def test_poll_refuses_a_flood_of_queued_requests_and_records_listener_errors(self):
        broker = Broker(self.root, _LIFE, {}, {})
        finished = owner.threading.Event()
        clients = []

        def accept():
            pair = socket.socketpair()
            clients.extend(pair)
            return pair[0], None

        with patch.object(broker, "serve_job", side_effect=lambda client: time.sleep(0.2)):
            broker.poll(SimpleNamespace(accept=accept), finished)
        for client in clients:
            client.close()
        self.assertIn("unexpected queued", str(broker.errors[0]))
        broker = Broker(self.root, _LIFE, {}, {})
        broker.poll(SimpleNamespace(accept=lambda: (_ for _ in ()).throw(OSError("listener gone"))), finished)
        self.assertIsInstance(broker.errors[0], OSError)
        broker = Broker(self.root, _LIFE, {}, {})
        finished.set()
        broker.stop.set()
        broker.poll(SimpleNamespace(accept=lambda: self.fail("accepted")), finished)
        self.assertEqual(broker.errors, [])

    def test_scratch_removal_refuses_a_non_directory_root(self):
        path = self.root / "file"
        path.write_bytes(b"")
        with self.assertRaisesRegex(Failure, "scratch directory is invalid"):
            claude.remove_scratch(path)

    def stage(self, thread):
        shutil.rmtree(self.root / "socket", ignore_errors=True)
        (self.root / "socket" / "discovery").mkdir(parents=True)
        broker = Broker(self.root, _LIFE, {}, {})
        with patch.object(claude, "Thread", return_value=thread), \
                patch.object(claude, "run_frontend", return_value="ran"):
            return claude.run_stage(self.root, "discovery", _LIFE, broker)

    def test_the_stage_broker_thread_must_start_and_retire(self):
        unstarted = SimpleNamespace(start=lambda: (_ for _ in ()).throw(RuntimeError("no threads")), ident=None,
                                    is_alive=lambda: False)
        with self.assertRaisesRegex(Failure, "could not start"):
            self.stage(unstarted)
        for error in (RuntimeError("join failed"), ValueError("join failed")):
            broken = SimpleNamespace(start=lambda: None, ident=1, is_alive=lambda: False,
                                     join=lambda timeout, error=error: (_ for _ in ()).throw(error))
            with self.subTest(error=type(error).__name__), self.assertRaises(RetirementUnverified):
                self.stage(broken)

    def test_discovery_exchanges_three_controls_then_waits_for_the_native_exit(self):
        broker = Broker(self.root, _LIFE, {}, {})
        read_fd, write_fd = os.pipe()
        requests = [{"type": "control_request", "request_id": f"r{index}", "request": control}
                    for index, control in enumerate(claude_protocol.DISCOVERY_CONTROLS)]
        stream = io.BytesIO(b"".join(claude_protocol.encode(request) for request in requests))

        class Stdin:
            def write(self, data):
                reply = claude_protocol.control_reply(claude_protocol.decode(data))
                os.write(write_fd, claude_protocol.encode(reply))

            def flush(self):
                pass

            def close(self):
                os.close(write_fd)

        with os.fdopen(read_fd, "rb") as stdout:
            process = SimpleNamespace(stdin=Stdin(), stdout=stdout, wait=lambda timeout: 0)
            sent = []
            broker.exchange(SimpleNamespace(sendall=sent.append), stream, process, (1, "s", "haiku"), None)
        self.assertEqual([claude_protocol.decode(line)["response"]["request_id"] for line in sent], ["r0", "r1", "r2"])

    def test_serve_runs_the_native_exchange_for_an_approved_discovery_route(self):
        broker = Broker(self.root, _LIFE, {"slot": SimpleNamespace(models=("haiku",))}, {"slot": "d" * 64})
        route = broker.offer("slot", "haiku")
        argv = [*claude_protocol.PREFIX, "--no-session-persistence", *claude_protocol.SETTINGS]
        client, peer = socket.socketpair()
        with peer:
            peer.sendall(claude_protocol.encode({"route": route, "argv": argv}))
            fake = unittest.mock.MagicMock()
            with patch.object(claude, "native_process", return_value=fake), \
                    patch.object(Broker, "exchange") as exchange:
                broker.serve(client)
        exchange.assert_called_once()
        self.assertEqual(exchange.call_args.args[3:], ((1, "slot", "haiku"), None))

    def proof(self, *, stages, remove=None):
        root = self.root / "scratch"
        root.mkdir()
        lifeline = SimpleNamespace(check=lambda: None, active=lambda: True)
        with ExitStack() as stack:
            stack.enter_context(patch.object(claude, "mkdtemp", return_value=str(root)))
            stack.enter_context(patch.object(claude, "seed"))
            stack.enter_context(patch.object(claude, "run_stage", side_effect=stages))
            if remove is not None:
                stack.enter_context(patch.object(claude, "remove_scratch", side_effect=remove))
            return claude.run_proof(lifeline)

    @staticmethod
    def turn_result(root, stage, lifeline, broker):
        if stage == "discovery":
            return subprocess.CompletedProcess([], 0, stdout=claude_protocol.STOCK_MODEL.encode() + b"\n")
        broker.sends = 1
        broker.receipt = broker.selection
        events = [{"type": kind, "sessionID": "s", "part": {"type": part, "sessionID": "s", "messageID": "m", **extra}}
                  for kind, part, extra in (("step_start", "step-start", {}),
                                            ("text", "text", {"text": claude_protocol.REPLY}),
                                            ("step_finish", "step-finish", {"reason": "stop"}))]
        return subprocess.CompletedProcess([], 0, stdout=b"".join(json.dumps(event).encode() + b"\n"
                                                                  for event in events))

    def test_a_complete_proof_returns_the_reply_and_removes_its_scratch(self):
        self.assertEqual(self.proof(stages=self.turn_result), claude_protocol.REPLY)
        self.assertFalse((self.root / "scratch").exists())

    def test_an_interrupt_while_retiring_keeps_and_names_the_scratch(self):
        # An interrupt can land in run_stage's join or child check, or in broker.retire(), and cut
        # retirement short. A native child may still be running in the scratch, so it stays.
        for case in ("stage", "retire"):
            with self.subTest(case=case):
                shutil.rmtree(self.root / "scratch", ignore_errors=True)
                stages = KeyboardInterrupt() if case == "stage" else self.turn_result
                retire = KeyboardInterrupt() if case == "retire" else None
                with patch.object(Broker, "retire", side_effect=retire), \
                        patch.object(sys, "stderr", io.StringIO()) as stderr, self.assertRaises(KeyboardInterrupt):
                    self.proof(stages=stages)
                self.assertTrue((self.root / "scratch").is_dir())
                self.assertIn(f"scratch kept after an interrupt: {self.root / 'scratch'}", stderr.getvalue())

    def test_a_failed_notice_does_not_replace_the_interrupt(self):
        class GoneTerminal:
            def write(self, text):
                raise BrokenPipeError("terminal gone")

            def flush(self):
                raise BrokenPipeError("terminal gone")

        with patch.object(sys, "stderr", GoneTerminal()), self.assertRaises(KeyboardInterrupt):
            self.proof(stages=KeyboardInterrupt())
        self.assertTrue((self.root / "scratch").is_dir())

    def test_an_interrupt_outside_the_retirement_window_still_cleans_up(self):
        for target in ("fixture_instances", "verify_result"):
            with self.subTest(target=target):
                shutil.rmtree(self.root / "scratch", ignore_errors=True)
                with patch.object(claude, target, side_effect=KeyboardInterrupt()), \
                        self.assertRaises(KeyboardInterrupt):
                    self.proof(stages=self.turn_result)
                self.assertFalse((self.root / "scratch").exists())

    def test_any_ordinary_failure_of_a_retirement_step_is_unverified(self):
        with patch.object(Broker, "retire", side_effect=ValueError("bounded wait expired")), \
                self.assertRaisesRegex(Failure, "retirement could not be verified"):
            self.proof(stages=self.turn_result)
        self.assertTrue((self.root / "scratch").is_dir())

    def test_proof_failures_are_reported_without_leaking_scratch(self):
        with self.assertRaisesRegex(Failure, "could not bind the approved route"):
            self.proof(stages=claude_protocol.ProtocolError("bad route"))
        shutil.rmtree(self.root / "scratch", ignore_errors=True)
        with self.assertRaisesRegex(Failure, "scratch could not be removed"):
            self.proof(stages=self.turn_result, remove=OSError("busy"))
        shutil.rmtree(self.root / "scratch", ignore_errors=True)
        with self.assertRaisesRegex(Failure, "scratch could not be removed"):
            self.proof(stages=self.turn_result, remove=lambda root: None)



def _done(stdout=b"", code=0):
    return subprocess.CompletedProcess([], code, stdout=stdout)


class FakeHost:
    """An in-memory host for runtime.capture: just enough Podman for the restricted placement."""

    VALUE_FLAGS = {"--network", "--name", "--label", "--memory", "--memory-swap", "--entrypoint", "--volume", "--env",
                   "--tmpfs", "--security-opt", "--ulimit"}
    DEFAULT_SECCOMP = json.dumps({
        "defaultAction": "SCMP_ACT_ERRNO",
        "syscalls": [{"names": ["read", "add_key", "keyctl", "request_key"], "action": "SCMP_ACT_ALLOW"}],
    }).encode("utf-8")

    def __init__(self, root):
        self.root = root
        self.containers = {}
        self.overrides = {}
        self.commands = []
        self.wire = b""
        self.version = b"opencode v2.3.0\n"

    def __call__(self, command, *, env, timeout, limit):
        index = next(i for i, part in enumerate(command) if part.startswith("/usr/bin/") and i > 4
                     and part != "/usr/bin/env" and part != "/usr/bin/timeout")
        program, args = command[index].removeprefix("/usr/bin/"), list(command[index + 1:])
        if program == "podman":
            args = args[2:]
        self.commands.append((program, args))
        key = (program, args[0] if args else "")
        if key in self.overrides:
            result = self.overrides[key]
            return result(args) if callable(result) else result
        return getattr(self, f"run_{program}")(args)

    def run_id(self, args):
        return _done(f"{os.getuid()}\n".encode())

    def run_cat(self, args):
        return _done(b"1\n" if args[0] == "/sys/fs/selinux/enforce" else b"0\n")

    def run_stat(self, args):
        info = os.lstat(args[-1])
        fmt = args[1] if len(args) >= 2 and args[0] == "-c" else "%d:%i:%u:%f"
        if "%h" in fmt:
            return _done(f"{info.st_dev}:{info.st_ino}:{info.st_uid}:{info.st_mode:x}:{info.st_nlink}\n".encode())
        return _done(f"{info.st_dev}:{info.st_ino}:{info.st_uid}:{info.st_mode:x}\n".encode())

    def run_realpath(self, args):
        return _done((os.path.realpath(args[-1]) + "\n").encode())

    def run_python3(self, args):
        return _done(self.DEFAULT_SECCOMP)

    def run_readlink(self, args):
        return _done(b"host:[1]\n")

    def run_podman(self, args):
        sub = args[0]
        if sub == "info":
            if any("SECCOMPProfilePath" in a for a in args):
                return _done(b"/usr/share/containers/seccomp.json\n")
            return _done(b"true true v2\n")
        if sub == "image":
            image = args[2]
            env = sorted(runtime.ALLOWED_IMAGE_ENV[image])
            return _done(json.dumps([{"Id": "sha256:" + image, "Config": {"Env": [f"{k}=x" for k in env]}}]).encode())
        if sub == "create":
            return self.create(args[1:])
        if sub == "container":
            return _done(json.dumps([self.containers[args[2]]]).encode())
        if sub == "exec":
            return self.exec(args[1:])
        if sub == "ps":
            if "--quiet" in args:
                return _done(b"")
            rows = [f"{cid} {data['Name'].removeprefix('/')}" for cid, data in self.containers.items()]
            return _done("\n".join(rows).encode())
        if sub == "rm":
            self.containers.pop(args[-1], None)
            return _done()
        if sub == "start":
            return _done()
        raise AssertionError(f"unexpected Podman subcommand: {args}")

    def create(self, args):
        options, rest = {}, []
        env, tmpfs, labels, sec_opts, ulimits = {}, [], {}, [], []
        iterator = iter(args)
        for part in iterator:
            if part in self.VALUE_FLAGS:
                value = next(iterator)
                if part == "--env":
                    key, _, val = value.partition("=")
                    env[key] = val
                elif part == "--tmpfs":
                    tmpfs.append(value.split(":", 1)[0])
                elif part == "--label":
                    key, _, val = value.partition("=")
                    labels[key] = val
                elif part == "--security-opt":
                    sec_opts.append(value)
                elif part == "--ulimit":
                    if value == "core=0":
                        ulimits.append({"Name": "RLIMIT_CORE", "Soft": 0, "Hard": 0})
                else:
                    options[part] = value
            elif part.startswith("--security-opt="):
                sec_opts.append(part.split("=", 1)[1])
            elif part.startswith("--"):
                continue
            else:
                rest.append(part)
        image = rest[0]
        source, target, _ = options["--volume"].split(":", 2)
        memory = 1024 ** 3 if image == runtime.OPEN_CODE else 128 * 1024 ** 2
        identifier = f"{len(self.containers) + 1:064x}"
        inherited = {k: "x" for k in runtime.ALLOWED_IMAGE_ENV[image]}
        category = f"c{len(self.containers) * 2 + 1},c{len(self.containers) * 2 + 2}"
        self.containers[identifier] = {
            "Id": identifier, "Name": "/" + options["--name"], "Image": "sha256:" + image,
            "Config": {"Labels": labels, "User": "0:0",
                       "Env": [f"{k}={v}" for k, v in {**inherited, **env, "container": "podman"}.items()]},
            "HostConfig": {"IpcMode": "private", "PidMode": "private", "CgroupMode": "private",
                           "NetworkMode": options["--network"], "ReadonlyRootfs": True, "AutoRemove": True,
                           "PidsLimit": 192, "Memory": memory, "MemorySwap": memory,
                           "SecurityOpt": sec_opts, "Ulimits": ulimits, "Tmpfs": {path: "" for path in tmpfs}},
            "NetworkSettings": {"Networks": {"none": {}}},
            "Mounts": [{"Type": "bind", "RW": False, "Source": source, "Destination": target, "Mode": "Z",
                        "Propagation": "rprivate", "Options": ["nosuid", "nodev", "noexec"]}],
            "ProcessLabel": f"u:r:container_t:s0:{category}", "MountLabel": f"u:r:container_file_t:s0:{category}",
        }
        return _done(identifier.encode() + b"\n")

    def exec(self, args):
        if args[0] == "--workdir":
            return _done(self.wire)
        identifier, command = args[0], args[1:]
        if command[0] == "/usr/bin/readlink":
            return _done(f"{command[1].rsplit('/', 1)[1]}:[worker]\n".encode())
        if command[0] == "opencode":
            return _done(self.version)
        if command[0] == runtime.RELAY_PYTHON and "readlink" in command[3]:
            kind = command[4].rsplit("/", 1)[1]
            return _done(f"{kind}:[{'worker' if kind == 'net' else 'relay'}]\n".encode())
        if command[0] == runtime.RELAY_PYTHON and "/proc/net/tcp" in command[3]:
            return _done(b"header\n 0: 0100007F:20D1 00000000:0000 0A\n")
        if command[0] == runtime.RELAY_PYTHON:
            return _done(b"HTTP/1.1 403 Forbidden\n")
        return _done()


def _wire(text="ok"):
    events = [{"type": kind, "sessionID": "s", "part": {"type": part, "sessionID": "s", "messageID": "m", **extra}}
              for kind, part, extra in (("step_start", "step-start", {}), ("text", "text", {"text": text}),
                                        ("step_finish", "step-finish", {"reason": "stop"}))]
    return b"".join(json.dumps(event).encode() + b"\n" for event in events)


class _Broker:
    def __init__(self, *args, **kwargs):
        self.receipts = [(1, 0, "recorded_offline", b"body"), (1, 1, "recorded_offline", b"body")]

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def revoke(self):
        pass

    def receipt(self):
        return self.receipts.pop(0) if len(self.receipts) > 1 else self.receipts[0]


class RuntimeEdgeTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.root.chmod(0o700)
        self.host = FakeHost(self.root)
        self.host.wire = _wire()
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(runtime, "capture", self.host))
        stack.enter_context(patch.object(runtime, "scratch_parent", return_value=self.root))
        self.lifeline = SimpleNamespace(check=lambda: None, active=lambda: True,
                                        revoke_on_loss=lambda revoke: ExitStack())

    def failure(self, message, call, *args, **kwargs):
        with self.assertRaisesRegex(Failure, message):
            call(*args, **kwargs)

    def bridge(self, **fields):
        info = {"st_mode": 0o100755, "st_uid": 0}
        info.update(fields)
        return patch.object(runtime.Path, "lstat", autospec=True,
                            side_effect=lambda path: SimpleNamespace(**info) if str(path) == "/usr/bin/host-spawn"
                            else os.lstat(path))

    def test_a_complete_proof_places_runs_and_removes_both_containers(self):
        with self.bridge(), patch.object(runtime, "RecordingFake", _Broker):
            runtime.run_proof(self.lifeline)
        self.assertEqual(self.host.containers, {})
        self.assertEqual(list(self.root.iterdir()), [])

    def test_host_and_podman_failures_are_redacted(self):
        self.host.overrides[("id", "-ru")] = _done(code=1)
        self.failure("host id -ru did not complete", runtime.host, "id", "-ru")
        self.assertEqual(runtime.host("id", "-ru", check=False).returncode, 1)
        with patch.object(runtime, "capture", side_effect=capture_mod.CaptureError("slow")):
            self.failure("did not complete within its time", runtime.host, "id", "-ru")
        self.host.overrides[("podman", "info")] = _done(code=125)
        self.failure("Podman info did not complete", runtime.podman, "info")
        self.assertEqual(runtime.podman("info", check=False).returncode, 125)
        self.host.overrides[("podman", "image")] = _done(b"{}")
        self.failure("unexpected Podman inspection receipt", runtime.inspect, "image", "x")

    def test_preflight_needs_a_safe_bridge_and_the_qualified_host(self):
        for fields in ({"st_uid": 1000}, {"st_mode": 0o100777}, {"st_mode": 0o040755}):
            with self.subTest(fields=fields), self.bridge(**fields):
                self.failure("unsafe host bridge", runtime.preflight)
        self.host.overrides[("cat", "/sys/fs/selinux/enforce")] = _done(b"0\n")
        with self.bridge():
            self.failure("qualified rootless SELinux host", runtime.preflight)

    def test_the_scratch_directory_must_be_private_and_shared_with_the_host(self):
        loose = self.root / "loose"
        loose.mkdir(mode=0o755)
        loose.chmod(0o755)
        self.failure("unsafe private scratch directory", runtime.check_private_directory, loose)
        self.host.overrides[("stat", "-c")] = _done(b"0:0:0:0\n")
        self.failure("do not share the private scratch path", runtime.check_private_directory, self.root)

    def test_image_environments_are_unique_and_the_config_is_offline(self):
        self.failure("duplicate image environment key", runtime.environment, ["A=1", "A=2"])
        self.assertEqual(runtime.config()["providers"]["local"]["settings"]["apiKey"], "offline-fixture")

    def placement(self):
        profile = runtime.prepare_seccomp_profile(self.root)
        placement = runtime.Placement(self.root, self.lifeline, seccomp_profile=profile)
        source = self.root / "opencode.json"
        source.write_text("{}")
        return placement, source

    def test_seccomp_profile_preparation_and_enforcement_fail_closed(self):
        # Local host mode reads directly via read_checked_source_file
        local_src = self.root / "default-seccomp.json"
        local_src.write_bytes(FakeHost.DEFAULT_SECCOMP)
        local_src.chmod(0o644)
        runtime.configure_host_mode("local")
        try:
            self.host.overrides[("podman", "info")] = _done((str(local_src) + "\n").encode())
            prof = runtime.prepare_seccomp_profile(self.root)
            self.assertTrue(prof.path.is_file())
            self.assertEqual(prof.host_path, os.path.realpath(str(prof.path)))
        finally:
            runtime.configure_host_mode("distrobox")
            self.host.overrides.pop(("podman", "info"), None)

        # Bad UTF-8, relative path, or invalid JSON fails closed
        self.host.overrides[("podman", "info")] = _done(b"\xff\xfe\n")
        self.failure("invalid host default seccomp", runtime.prepare_seccomp_profile, self.root)
        self.host.overrides[("podman", "info")] = _done(b"relative/seccomp.json\n")
        self.failure("invalid host default seccomp", runtime.prepare_seccomp_profile, self.root)
        self.host.overrides.pop(("podman", "info"), None)
        self.host.overrides[("python3", "-IB")] = _done(b"{bad-json")
        self.failure("unsafe seccomp profile", runtime.prepare_seccomp_profile, self.root)
        self.host.overrides.pop(("python3", "-IB"), None)

        # Missing or tampered profile refused at Placement.create
        no_prof = runtime.Placement(self.root, self.lifeline)
        self.failure("missing seccomp profile", no_prof.create, "open-code", runtime.OPEN_CODE, "none",
                     self.root / "opencode.json", "/etc/x", {}, (), "/bin/sh")
        placement, source = self.placement()
        placement.seccomp_profile.path.write_bytes(b"{}")
        self.failure("unsafe seccomp profile", placement.create, "open-code", runtime.OPEN_CODE, "none",
                     source, "/etc/x", {}, (), "/bin/sh")

    def test_creation_refuses_drifted_images_and_unexpected_ids(self):
        placement, source = self.placement()
        self.host.overrides[("podman", "image")] = _done(json.dumps(
            [{"Id": "sha256:" + "0" * 64, "Config": {}}]).encode())
        self.failure("unexpected pinned image identity", placement.create, "open-code", runtime.OPEN_CODE, "none",
                     source, "/etc/x", {}, (), "/bin/sh")
        del self.host.overrides[("podman", "image")]
        self.host.overrides[("podman", "create")] = _done(b"short\n")
        self.failure("missing immutable container ID", placement.create, "open-code", runtime.OPEN_CODE, "none",
                     source, "/etc/x", {}, (), "/bin/sh")

    def test_inspected_identity_and_mount_must_match_the_launch(self):
        placement, source = self.placement()
        worker = placement.create("open-code", runtime.OPEN_CODE, "none", source, "/etc/x", {}, (), "/bin/sh")
        self.host.containers[worker]["Name"] = "/someone-else"
        self.failure("identity did not match", placement.identity, worker, "open-code")
        data = dict(self.host.containers[worker], Mounts=[{"Type": "volume"}])
        env = {k: "x" for k in runtime.ALLOWED_IMAGE_ENV[runtime.OPEN_CODE]} | {"container": "podman"}
        self.failure("unexpected container mount", runtime.Placement.verify, data, runtime.OPEN_CODE, "none",
                     source, "/etc/x", env, (), placement.seccomp_profile)
        privileged = dict(data, HostConfig={**data["HostConfig"], "Privileged": True})
        self.failure("did not match the restricted placement", runtime.Placement.verify, privileged,
                     runtime.OPEN_CODE, "none", source, "/etc/x", env, (), placement.seccomp_profile)
        unconfined = dict(data, HostConfig={**data["HostConfig"], "SecurityOpt": ["no-new-privileges"]})
        self.failure("did not match the restricted placement", runtime.Placement.verify, unconfined,
                     runtime.OPEN_CODE, "none", source, "/etc/x", env, (), placement.seccomp_profile)
        self.failure("invalid container SELinux labels", runtime.container_categories, {"ProcessLabel": "unconfined"})

    def test_the_pair_needs_distinct_labels_and_shares_only_the_network(self):
        placement, source = self.placement()
        worker = placement.create("open-code", runtime.OPEN_CODE, "none", source, "/etc/x", {}, (), "/bin/sh")
        relay_id = placement.create("relay", runtime.RELAY, f"container:{worker}", source, "/fixture", {}, (),
                                    runtime.RELAY_PYTHON)
        placement.verify_pair(worker, relay_id)
        self.host.containers[relay_id]["ProcessLabel"] = self.host.containers[worker]["ProcessLabel"]
        self.host.containers[relay_id]["MountLabel"] = self.host.containers[worker]["MountLabel"]
        self.failure("categories are not distinct", placement.verify_pair, worker, relay_id)
        self.host.containers[relay_id]["ProcessLabel"] = "u:r:container_t:s0:c8,c9"
        self.host.containers[relay_id]["MountLabel"] = "u:r:container_file_t:s0:c8,c9"
        self.host.overrides[("readlink", "/proc/self/ns/net")] = _done(b"net:[worker]\n")
        self.failure("unexpected net namespace placement", placement.verify_pair, worker, relay_id)
        placement.close()
        self.assertEqual(self.host.containers, {})

    def test_host_and_verify_pair_resolve_linked_home_and_refuse_both_spellings(self):
        real_home = (self.root / "var-home" / "u").resolve()
        real_home.mkdir(parents=True, mode=0o700)
        sym_parent = self.root / "home"
        sym_parent.symlink_to(self.root / "var-home")
        sym_home = sym_parent / "u"
        account = SimpleNamespace(pw_dir=str(sym_home))
        seen = []

        def spy_capture(command, **kwargs):
            seen.append((command, kwargs.get("env")))
            return self.host(command, **kwargs)

        with patch.object(runtime.pwd, "getpwuid", return_value=account), \
                patch.object(runtime, "capture", side_effect=spy_capture):
            runtime.host("id", "-ru")
            placement, source = self.placement()
            worker = placement.create("open-code", runtime.OPEN_CODE, "none", source, "/etc/x", {}, (), "/bin/sh")
            relay_id = placement.create("relay", runtime.RELAY, f"container:{worker}", source, "/fixture", {}, (),
                                        runtime.RELAY_PYTHON)
            placement.verify_pair(worker, relay_id)
            placement.close()
        first_cmd, first_env = seen[0]
        self.assertIn(f"HOME={real_home}", first_cmd)
        self.assertEqual(first_env["HOME"], str(real_home))
        probes = [cmd for cmd, _ in seen if "test ! -e /var/run/docker.sock" in " ".join(cmd)]
        self.assertEqual(len(probes), 1)
        self.assertIn('test ! -e "$1" && test ! -e "$2"', " ".join(probes[0]))
        self.assertEqual(probes[0][-3:], ["fixture", str(sym_home), str(real_home)])

    def test_cleanup_finds_containers_by_label_and_ignores_strangers(self):
        placement, _source = self.placement()
        placement.attempted = True
        self.host.containers["f" * 64] = {"Name": "/" + placement.names["relay"]}
        self.host.overrides[("podman", "ps")] = lambda args: _done(
            b"" if "--quiet" in args else f"{'f' * 64} {placement.names['relay']}\nbad row\n".encode())
        placement.close()
        unattempted = runtime.Placement(self.root, self.lifeline)
        unattempted.close()

    def test_open_code_must_be_the_pinned_version_and_finish_one_turn(self):
        placement, source = self.placement()
        worker = placement.create("open-code", runtime.OPEN_CODE, "none", source, "/etc/x", {}, (), "/bin/sh")
        runtime.run_open_code(worker)
        self.host.version = b"opencode v9\n"
        self.failure("unexpected OpenCode version", runtime.run_open_code, worker)

    def test_the_relay_must_listen_and_refuse_a_replay(self):
        placement, source = self.placement()
        worker = placement.create("open-code", runtime.OPEN_CODE, "none", source, "/etc/x", {}, (), "/bin/sh")
        relay_id = placement.create("relay", runtime.RELAY, f"container:{worker}", source, "/fixture", {}, (),
                                    runtime.RELAY_PYTHON)
        runtime.wait_relay(relay_id)
        self.assertEqual(runtime.fixture_request(relay_id, b"{}", count_bytes=True), b"HTTP/1.1 403 Forbidden\n")
        self.host.overrides[("podman", "exec")] = lambda args: _done(b"header\n")
        with patch.object(runtime.time, "monotonic", side_effect=[0, 0, 10]), patch.object(runtime.time, "sleep"):
            self.failure("did not listen", runtime.wait_relay, relay_id)
        del self.host.overrides[("podman", "exec")]
        for receipts, message in (([(0, 0, "unsent", None)], "exactly one text-only send"),
                                  ([(1, 0, "recorded_offline", b"b")] * 2, "did not refuse the auxiliary request")):
            broker = SimpleNamespace(receipt=lambda receipts=receipts: receipts.pop(0) if len(receipts) > 1
                                     else receipts[0])
            with self.subTest(message=message):
                self.failure(message, runtime.verify_one_admission, broker, relay_id)


class RuntimeScratchTests(unittest.TestCase):
    def test_the_scratch_parent_is_the_user_runtime_directory(self):
        self.assertEqual(runtime.scratch_parent(), Path("/run/user") / str(os.getuid()))


class ClaudeLaunchEdgeTests(unittest.TestCase):
    """The launcher normally runs inside the synthetic OpenCode namespace."""

    @classmethod
    def setUpClass(cls):
        saved = list(sys.path)
        try:
            from oc_orchestrator import claude_launch
        finally:
            sys.path[:] = saved
        cls.launch = claude_launch

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.log = self.root / "server.log"

    def test_the_endpoint_waits_for_the_listening_line_while_the_server_runs(self):
        self.log.write_text("starting\n")

        def later(_seconds):
            self.log.write_text("starting\nserver listening on http://127.0.0.1:4096\n")

        with patch.object(self.launch.time, "sleep", side_effect=later):
            self.assertEqual(self.launch.endpoint(SimpleNamespace(poll=lambda: None), self.log),
                             "http://127.0.0.1:4096")
        with self.assertRaisesRegex(RuntimeError, "did not listen"):
            self.launch.endpoint(SimpleNamespace(poll=lambda: 1), self.log)

    def test_requests_go_to_the_pinned_binary_and_the_given_server(self):
        with patch.object(self.launch.subprocess, "run", return_value="done") as run:
            self.assertEqual(self.launch.request("http://127.0.0.1:1", "models"), "done")
        self.assertEqual(run.call_args.args[0], [self.launch.CODE, "models", "--server", "http://127.0.0.1:1"])

    def run_stage(self, stage, *, models=(claude_protocol.STOCK_MODEL.encode(),), kill=None):
        server = unittest.mock.MagicMock()
        server.__enter__.return_value = server
        if kill is not None:
            server.kill.side_effect = kill
        calls = []

        def request(address, *args):
            calls.append(args)
            return SimpleNamespace(stdout=b"\n".join(models) if args == ("models",) else b"turn output")

        out = io.BytesIO()
        with ExitStack() as stack:
            stack.enter_context(patch.object(self.launch, "verify_frontend_boundary"))
            stack.enter_context(patch.object(self.launch, "Path", return_value=self.log))
            stack.enter_context(patch.object(self.launch.subprocess, "Popen", return_value=server))
            stack.enter_context(patch.object(self.launch, "endpoint", return_value="http://127.0.0.1:2"))
            stack.enter_context(patch.object(self.launch, "request", side_effect=request))
            stack.enter_context(patch.object(sys, "stdout", SimpleNamespace(buffer=out)))
            stack.enter_context(patch.dict(os.environ))
            self.launch.run(stage)
        server.wait.assert_called_once_with(timeout=2)
        return out.getvalue(), calls

    def test_discovery_reports_the_stock_model_and_a_turn_returns_the_run_output(self):
        output, calls = self.run_stage("discovery")
        self.assertEqual(output, claude_protocol.STOCK_MODEL.encode() + b"\n")
        self.assertEqual(calls, [("auth", "login", "claude-agent"), ("models",)])
        output, calls = self.run_stage("turn", kill=ProcessLookupError())
        self.assertEqual(output, b"turn output")
        self.assertEqual(calls[-1][:2], ("run", "--agent"))

    def test_unknown_stages_and_a_missing_model_are_refused(self):
        with self.assertRaisesRegex(RuntimeError, "unknown fixture stage"):
            self.launch.run("other")
        with patch.object(self.launch.time, "monotonic", side_effect=[0, 0, 0, 100]), \
                patch.object(self.launch.time, "sleep"), self.assertRaisesRegex(RuntimeError, "model unavailable"):
            self.run_stage("discovery", models=(b"other",))

    def test_the_script_entry_point_runs_the_named_stage(self):
        saved = list(sys.path)
        try:
            with patch.object(sys, "argv", [self.launch.__file__, "other"]), \
                    self.assertRaisesRegex(RuntimeError, "unknown fixture stage"):
                runpy.run_path(self.launch.__file__, run_name="__main__")
        finally:
            sys.path[:] = saved
