"""Exercise registry and connection publication through the workstation facade."""

from contextlib import contextmanager
from dataclasses import replace
import fcntl
from io import BytesIO
import json
from pathlib import Path
import os
import pwd
import select
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from oc_openai.acceptance import run_attended
from oc_openai import cli, historical_catalog
from oc_openai.connection import Connection, ConnectionError, REFRESH_SECONDS
from oc_openai.connection_state import MAX_STATE, Store
from oc_openai.profile_backend import ProfileBackend
from oc_openai.profiles import ProfileError
from oc_openai.responses import API_HOST, AUTH_HOST, MODELS, OpenAITransport, TOKEN
from test_openai_connection import FixtureBrowser, FixtureTransport, FixtureVerifier
from test_openai_live import Terminal, proposal_events
from test_openai_worker import fixture_events
from tests.fixtures.seccomp_profile import guard_real_accounts

setUpModule = guard_real_accounts


class ProofTransport(FixtureTransport):
    @contextmanager
    def responses(self, body, bearer, cancellation, dispatch):
        cancellation.check()
        dispatch(lambda: self.calls.append(("synthetic", "proof", body, None)))
        if "instructions" in body:
            yield fixture_events(body, deadline=time.monotonic() + 5, cancelled=cancellation.event)
        else:
            yield proposal_events()


class ProfileBackendTests(unittest.TestCase):
    def setUp(self):
        def _forbid_host_browser(url):
            raise AssertionError(f"unit test attempted to open host browser: {url}")

        self.enterContext(patch("oc_openai.connection._open_host_browser", side_effect=_forbid_host_browser))
        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="oc-i4a-profile-", dir=home)))
        self.transports = {}
        self.transport_type = FixtureTransport
        self.backends = {}

    def connection(self, path):
        if path not in self.backends:
            browser = FixtureBrowser()
            browser.client = f"oaiapp_{path.name}"
            transport = self.transport_type()
            self.transports[path] = transport
            self.backends[path] = Connection(path, transport=transport, verifier=FixtureVerifier(), browser=browser)
        return self.backends[path]

    def backend(self, *, reviewed=True):
        return ProfileBackend(self.state, connection=self.connection, reviewed=reviewed)

    def test_pending_code_review_does_not_start_or_create_profile(self):
        backend = self.backend(reviewed=False)
        with self.assertRaises(cli.RouteUnavailable) as blocked:
            backend.connect("fixture")
        self.assertIs(blocked.exception.reason, cli.Reason.QUALIFICATION)
        self.assertEqual(list(self.state.iterdir()), [])
        self.assertFalse(self.backends)

    def test_verified_credentials_without_registry_publication_are_recoverable(self):
        backend = self.backend()
        backend.connect("previous")
        previous = backend.connection()
        original = backend.profiles._write
        def fail_selection(directory, state):
            if state["active"] == "additional":
                raise ProfileError("profile_storage_unavailable")
            original(directory, state)
        with patch.object(backend.profiles, "_write", side_effect=fail_selection):
            with self.assertRaisesRegex(ProfileError, "profile_storage_unavailable"):
                backend.connect("additional")
        self.assertEqual(backend.connection(), previous)
        sent = sum(len(transport.calls) for transport in self.transports.values())
        backend.connect("additional")
        self.assertEqual(sum(len(transport.calls) for transport in self.transports.values()), sent)
        self.assertEqual(backend.connection().label, "additional")
        backend.select("previous")
        again = backend.connection()
        self.assertEqual(again.registration_id, previous.registration_id)
        self.assertNotEqual(again.selection_epoch, previous.selection_epoch)

    def test_new_same_label_credentials_recover_after_registry_write_failure(self):
        backend = self.backend()
        backend.connect("personal")
        previous = backend.connection()
        self.assertTrue(backend.disconnect())
        original = backend.profiles._write
        def fail_completion(directory, state):
            if not state["registrations"]["personal"]["retiring"]:
                raise ProfileError("profile_storage_unavailable")
            original(directory, state)
        with patch.object(backend.profiles, "_write", side_effect=fail_completion):
            with self.assertRaisesRegex(ProfileError, "profile_storage_unavailable"):
                backend.connect("personal")
        self.assertIsNone(backend.connection())
        backend.connect("personal")
        self.assertNotEqual(backend.connection().generation, previous.generation)

    def test_interruption_before_registry_retirement_cannot_revive_old_binding(self):
        backend = self.backend()
        backend.connect("fixture")
        old = backend.connection()
        with patch.object(backend.profiles, "_write", side_effect=ProfileError("profile_storage_unavailable")):
            with self.assertRaisesRegex(ProfileError, "profile_storage_unavailable"):
                backend.disconnect()
        self.assertIsNone(backend.connection())
        self.assertEqual(backend.active_label(), "fixture")
        self.assertFalse(backend.status().saved[0].connected)
        selected = backend.profiles.selected()
        self.assertNotEqual(self.connection(selected.directory).status(), "connected")
        backend.connect("fixture")
        self.assertNotEqual(backend.connection().generation, old.generation)
        self.assertEqual(old.label, selected.label)

    def test_failed_local_retirement_does_not_publish_a_retired_selection(self):
        backend = self.backend()
        backend.connect("fixture")
        selected = backend.profiles.selected()
        binding = backend.connection()
        connection = self.connection(selected.directory)
        with patch.object(connection, "begin_disconnect", side_effect=ConnectionError("connection_storage_busy")):
            with self.assertRaises(cli.RouteUnavailable):
                backend.disconnect()
        self.assertEqual(backend.profiles.selected(), selected)
        self.assertEqual(backend.connection(), binding)
        self.assertTrue(backend.disconnect())
        self.assertIsNone(backend.connection())

    def test_disconnect_preserves_inactive_connected_registration_with_recovery_candidate(self):
        backend = self.backend()
        backend.connect("personal")
        personal = backend.profiles.selected()
        backend.connect("work")
        backend.profiles.begin("personal")
        sent = len(self.transports[personal.directory].calls)
        self.assertTrue(backend.disconnect())
        saved = backend.status().saved
        self.assertEqual(len(saved), 2)
        self.assertRegex(saved[0].last_renewed_date or "", r"^\d{4}-\d{2}-\d{2}$")
        self.assertEqual(saved, (
            cli.SavedProfile("personal", True, last_renewed_date=saved[0].last_renewed_date),
            cli.SavedProfile("work", False),
        ))
        self.assertEqual(len(self.transports[personal.directory].calls), sent)

    def test_failed_local_prerequisite_allocates_no_registrations(self):
        backend = self.backend()
        with patch.object(FixtureVerifier, "preflight", side_effect=ConnectionError("openai_jose_prerequisite_missing")):
            for index in range(20):
                with self.assertRaises(cli.RouteUnavailable):
                    backend.connect(f"failed-{index}")
        self.assertEqual(list(self.state.iterdir()), [])
        self.assertEqual(backend.status().saved, ())
        backend.connect("works")
        self.assertEqual(backend.active_label(), "works")

    def test_clean_failed_signin_releases_capacity_without_deleting_directory(self):
        backend = self.backend()
        with patch.object(FixtureBrowser, "__call__", side_effect=ConnectionError("fixture_browser_unavailable")):
            for index in range(20):
                with self.assertRaises(cli.RouteUnavailable):
                    backend.connect(f"failed-{index}")
        self.assertEqual(backend.profiles.snapshot().unpublished, ())
        self.assertGreater(len(tuple((self.state / "registrations").iterdir())), 16)
        backend.connect("works")
        self.assertEqual(backend.active_label(), "works")

    def test_cancelled_browser_releases_capacity_after_disconnect_finishes(self):
        backend = self.backend()
        cancelled = backend.profiles.begin("cancelled")
        for index in range(15):
            backend.profiles.begin(f"reserved-{index}")
        connection = self.connection(cancelled.profile.directory)
        connection._browser.hold = True
        finishing = threading.Event()
        release = threading.Event()
        signed_in = []
        disconnected = []
        finish = connection.finish_disconnect

        def hold_finish(retirement):
            finishing.set()
            if not release.wait(4):
                raise AssertionError("fixture failed to release disconnect")
            return finish(retirement)

        def connect():
            try:
                backend.connect("cancelled")
            except cli.RouteUnavailable as error:
                signed_in.append(error)

        sign_in = threading.Thread(target=connect, daemon=True)
        sign_out = threading.Thread(target=lambda: disconnected.append(backend.disconnect()), daemon=True)
        with patch.object(connection, "finish_disconnect", side_effect=hold_finish):
            sign_in.start()
            try:
                self.assertTrue(connection._browser.ready.wait(3))
                sign_out.start()
                self.assertTrue(finishing.wait(3))
                sign_in.join(3)
                self.assertFalse(sign_in.is_alive())
                self.assertEqual(len(signed_in), 1)
                self.assertEqual(len(backend.profiles.snapshot().unpublished), 16)
                self.assertFalse(connection.reclaimable_registration())
            finally:
                release.set()
                sign_in.join(3)
                if sign_out.ident is not None:
                    sign_out.join(3)
        self.assertEqual(disconnected, [True])
        self.assertTrue(connection.reclaimable_registration())
        backend.connect("new")
        self.assertEqual(backend.active_label(), "new")
        self.assertTrue(cancelled.profile.directory.exists())

    def test_connect_lifetime_refuses_concurrent_attempt_and_recovers_crashed_claim(self):
        for disconnect, possible_exchange in ((False, False), (True, False), (False, True), (True, True)):
            with self.subTest(disconnect=disconnect, possible_exchange=possible_exchange):
                state = self.state / f"claims-{int(disconnect)}-{int(possible_exchange)}"
                backend = ProfileBackend(state, connection=self.connection, reviewed=True)
                for index in range(15):
                    client_id = f"oaiapp_fixture_{index}"
                    saved = backend.profiles.begin(f"saved-{index}")
                    with backend.profiles.publish(saved, client_id):
                        store = Store(saved.profile.directory)
                        with store.locked(create=True) as directory:
                            store.write(directory, {"client": client_id})
                process = subprocess.Popen(
                    [sys.executable, "-B", "-c", """
from pathlib import Path
import sys
import time
from oc_openai.connection_state import Store
from oc_openai.profiles import Profiles

profiles = Profiles(Path(sys.argv[1]))
with profiles.connect_candidate("crashed") as candidate:
    store = Store(candidate.profile.directory)
    pending = {"expires": time.time() + 300}
    if sys.argv[2] == "1":
        pending.update(consumed=True, may_have_sent=True)
    with profiles.authorize(candidate), store.locked(create=True) as directory:
        store.write(directory, {"generation": "g" * 43, "pending": pending})
    print("ready", flush=True)
    sys.stdin.readline()
    import os
    os._exit(0)
""", str(state), str(int(possible_exchange))],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                try:
                    self.assertTrue(select.select([process.stdout], [], [], 3)[0])
                    self.assertEqual(process.stdout.readline().strip(), "ready")
                    snapshot = backend.profiles.snapshot()
                    self.assertEqual(len(snapshot.unpublished), 1)
                    crashed = snapshot.unpublished[0]
                    with self.assertRaisesRegex(ProfileError, "^profile_connect_busy$"):
                        backend.connect("new")
                    self.assertEqual(backend.profiles.snapshot(), snapshot)
                finally:
                    process.communicate(input="exit\n", timeout=4)
                self.assertEqual(process.returncode, 0)
                self.assertEqual(backend.profiles.snapshot().unpublished, (crashed,))
                if disconnect:
                    self.assertIs(backend.disconnect(), not possible_exchange)
                if possible_exchange:
                    with self.assertRaisesRegex(ProfileError, "^profile_limit$"):
                        backend.connect("new")
                    (retained,) = backend.profiles.snapshot().unpublished
                    self.assertEqual((retained.label, retained.directory), (crashed.label, crashed.directory))
                    self.assertIn(cli.SavedProfile("crashed", False, True, False), backend.status().saved)
                    self.assertEqual(backend.active_label(), "saved-14")
                else:
                    backend.connect("new")
                    self.assertEqual(backend.active_label(), "new")
                    self.assertEqual(backend.profiles.snapshot().unpublished, ())
                self.assertTrue(crashed.directory.exists())

    def test_acknowledged_callback_survives_crash_before_exchange_and_preserves_slot(self):
        backend = self.backend()
        for index in range(15):
            client_id = f"oaiapp_fixture_{index}"
            saved = backend.profiles.begin(f"saved-{index}")
            with backend.profiles.publish(saved, client_id):
                store = Store(saved.profile.directory)
                with store.locked(create=True) as directory:
                    store.write(directory, {"client": client_id})
        tests = Path(__file__).resolve().parent
        result = subprocess.run([sys.executable, "-B", "-c", """
import contextlib
import os
from pathlib import Path
import sys
from oc_openai.connection import Connection
from oc_openai.profiles import Profiles
from test_openai_connection import FixtureBrowser, FixtureTransport, FixtureVerifier

profiles = Profiles(Path(sys.argv[1]))
browser = FixtureBrowser()
transport = FixtureTransport()
with profiles.connect_candidate("crashed") as candidate:
    connection = Connection(candidate.profile.directory, transport=transport,
                            verifier=FixtureVerifier(), browser=browser)
    admissions = 0

    @contextlib.contextmanager
    def authorize():
        global admissions
        admissions += 1
        if admissions == 2:
            if not browser.finished.wait(2) or browser.assertions is not None or transport.calls:
                raise RuntimeError("Expected callback acknowledgement before provider request")
            print("HTTP 200 received; no provider request", flush=True)
            os._exit(73)
        with profiles.authorize(candidate):
            yield

    connection.connect(installation_host=candidate.profile.host_id, authorization=authorize)
""", str(self.state)], cwd=tests.parent, env={**os.environ, "PYTHONPATH": str(tests)},
            capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 73, result.stderr)
        self.assertEqual(result.stdout.strip(), "HTTP 200 received; no provider request")
        (crashed,) = backend.profiles.snapshot().unpublished
        self.assertEqual(crashed.label, "crashed")
        record = json.loads((crashed.directory / "state.json").read_bytes())
        self.assertEqual(set(record), {"version", "generation", "host_id", "profile",
                                       "pending", "registration_observed"})
        self.assertIs(record["registration_observed"], True)
        self.assertEqual(set(record["pending"]), {"expires"})
        self.assertFalse(self.connection(crashed.directory).revocation_unconfirmed())
        with self.assertRaisesRegex(ProfileError, "^profile_limit$"):
            backend.connect("new")
        self.assertEqual(backend.profiles.snapshot().unpublished, (crashed,))
        self.assertFalse(any(transport.calls for transport in self.transports.values()))

    def test_cross_process_disconnect_orders_pending_first_exchange(self):
        for send_first in (False, True):
            with self.subTest(send_first=send_first):
                state = self.state / f"case-{int(send_first)}"
                release = threading.Event()
                browser = FixtureBrowser()
                browser.hold = not send_first
                transport = FixtureTransport()
                if send_first:
                    transport.token_block = release
                failures = []

                def connection(path):
                    return Connection(path, transport=transport, verifier=FixtureVerifier(), browser=browser)

                backend = ProfileBackend(state, connection=connection, reviewed=True)

                def sign_in():
                    try:
                        backend.connect("pending")
                    except Exception as error:
                        failures.append(error)

                thread = threading.Thread(target=sign_in, daemon=True)
                thread.start()
                try:
                    self.assertTrue(browser.ready.wait(3))
                    if send_first:
                        self.assertTrue(transport.token_started.wait(3))
                    process = subprocess.run(
                        [sys.executable, "-B", "-c", """
from pathlib import Path
import sys
sys.path.insert(0, "tests")
from oc_openai.connection import Connection
from oc_openai.profile_backend import ProfileBackend
from test_openai_connection import FixtureBrowser, FixtureTransport, FixtureVerifier

def connection(path):
    return Connection(path, transport=FixtureTransport(), verifier=FixtureVerifier(), browser=FixtureBrowser())

backend = ProfileBackend(Path(sys.argv[1]), connection=connection)
print(backend.disconnect())
""", str(state)],
                        capture_output=True, text=True, timeout=5, check=True,
                    )
                    self.assertEqual(process.stdout.strip(), "False" if send_first else "True")
                    if not send_first:
                        browser.send()
                finally:
                    release.set()
                    thread.join(4)
                self.assertFalse(thread.is_alive())
                self.assertEqual(len(failures), 1)
                self.assertIsNone(backend.active_label())
                self.assertEqual(transport.token_started.is_set(), send_first)
                if send_first:
                    self.assertEqual(backend.status().saved, (cli.SavedProfile("pending", False, True, False),))
                else:
                    self.assertFalse(any(profile.revocation_unconfirmed for profile in backend.status().saved))

    @unittest.skipUnless(os.environ.get("OC_OPENAI_WORKER_REAL") == "1", "requires pinned Podman/devbox host")
    def test_pinned_opencode_via_attended_proof_and_real_broker_with_fake_openai(self):
        self.transport_type = ProofTransport
        backend = self.backend()
        backend.connect("personal")
        terminal = Terminal(True, True)
        self.assertEqual(run_attended(terminal, backend_factory=lambda: backend), 0, terminal.output)
        selected = backend.profiles.selected()
        self.connection(selected.directory).require_switchable()
        proof_requests = [call for call in self.transports[selected.directory].calls if call[0] == "synthetic"]
        self.assertEqual(len(proof_requests), 3)
        self.assertTrue(backend.disconnect())


class MetadataTransport:
    def __init__(self):
        self.paths = []
        self.models = [cli.MODEL, "other-model"]
        self.sends = (None,)
        self.on_send = lambda: None
        self.on_complete = lambda: None
        self.status = 200
        self.cancel_after_response = False

    def json(self, host, path, *, cancellation, dispatch, body=None, bearer=None):
        self.paths.append((host, path))
        if (host, path) == (AUTH_HOST, TOKEN):
            dispatch(lambda: 1)
            return 200, {
                "access_token": "fixture-access",
                "refresh_token": "fixture-replacement",
                "scope": "chatgpt.tokens.use.direct",
                "token_type": "bearer",
                "expires_in": 3600,
            }
        if (host, path) != (API_HOST, MODELS):
            raise AssertionError("unexpected transport destination")
        for written in self.sends:
            def send():
                self.on_send()
                return written
            dispatch(send)
        self.on_complete()
        if self.cancel_after_response:
            cancellation.cancel()
        return self.status, {"models": [{"visibility": "list", "slug": slug} for slug in self.models]}


class HistoricalCatalogTests(unittest.TestCase):
    def setUp(self):
        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="oc-history-", dir=home)))
        self.transport = MetadataTransport()
        self.clock = lambda: 100
        self.backend = ProfileBackend(self.root, connection=self.connection)
        self.profile = self.seed("personal")
        self.store = Store(self.profile.directory)
        self.state = self.profile.directory / "state.json"
        self.receipt = self.profile.directory / "historical-catalog.json"

    def connection(self, path):
        return Connection(path, transport=self.transport, clock=self.clock)

    def seed(self, label):
        candidate = self.backend.profiles.begin(label)
        client = f"oaiapp_fixture-{label}"
        store = Store(candidate.profile.directory)
        with self.backend.profiles.publish(candidate, client):
            with store.locked(create=True) as directory:
                store.write(directory, {
                    "client": client,
                    "host_id": candidate.profile.host_id,
                    "profile": f"private-fixture-profile-{label}",
                    "subject": "private-fixture-subject",
                    "generation": f"private-fixture-generation-{label}",
                    "tokens": {"access": "fixture-access", "refresh": "fixture-refresh", "expiry": 1500},
                })
        return self.backend.profiles.selected()

    def update_state(self, **updates):
        with self.store.locked() as directory:
            record = self.store.read(directory)
            record.update(updates)
            self.store.write(directory, record)

    def read(self, *, backend=None):
        return (backend or self.backend).read_historical_catalog("personal")

    def assert_refused(self):
        with self.assertRaisesRegex(ConnectionError, "^historical_catalog_unavailable$"):
            self.read()

    def test_only_explicit_verify_retains_allowlisted_history_and_keeps_original_result(self):
        self.assertIsNone(self.read())
        connection = self.connection(self.profile.directory)
        self.assertEqual(connection.models(connection.binding()), tuple(self.transport.models))
        self.backend.status()
        self.assertFalse(self.receipt.exists())
        self.transport.paths.clear()
        original = self.state.read_bytes()
        state_inode = self.state.stat().st_ino
        terminal = Terminal([])
        self.assertEqual(cli._run_verify(terminal, self.backend), 0)
        self.assertEqual(self.transport.paths, [(API_HOST, MODELS)])
        self.assertIn("gpt-6.2-sol, other-model", terminal.output[-1])
        self.assertEqual(self.state.read_bytes(), original)
        self.assertEqual(self.state.stat().st_ino, state_inode)

        self.seed("work")
        disallowed_transport = Mock(side_effect=AssertionError("historical read called transport"))
        reopened = ProfileBackend(self.root, connection=lambda path: Connection(path, transport=disallowed_transport))
        self.assertEqual(self.read(backend=reopened), historical_catalog.HistoricalCatalog(100, (cli.MODEL,)))
        self.assertIsNone(reopened.read_historical_catalog("work"))
        disallowed_transport.assert_not_called()
        self.assertEqual(stat.S_IMODE(self.receipt.stat().st_mode), 0o600)
        sidecar = self.receipt.read_text()
        for marker in ("private-fixture", "fixture-access", "fixture-refresh", "oaiapp_fixture", "other-model"):
            with self.subTest(marker=marker):
                self.assertNotIn(marker, sidecar)

    def test_projection_can_be_empty_but_refuses_duplicate_invalid_or_oversize_input(self):
        self.transport.models = ["other-model"]
        self.backend.verify()
        previous = self.receipt.read_bytes()
        self.assertEqual(self.read(), historical_catalog.HistoricalCatalog(100, ()))
        self.clock = lambda: 110
        for models in ([cli.MODEL, cli.MODEL], ["odd@model"], [f"model-{n}" for n in range(65)]):
            with self.subTest(models=models):
                self.transport.models = models
                self.assertEqual(self.backend.verify().models, tuple(models))
                self.assertEqual(self.receipt.read_bytes(), previous)

    def test_missing_repeated_and_zero_dispatch_do_not_publish(self):
        for sends in ((), (0,), (False,), (1, 1)):
            with self.subTest(sends=sends):
                self.transport.sends = sends
                self.assertEqual(self.backend.verify().models, tuple(self.transport.models))
                self.assertIsNone(self.read())

    def test_positive_partial_send_can_finish_and_incomplete_transport_leaves_receipt_unchanged(self):
        self.transport.sends = (1,)
        self.backend.verify()
        previous = self.receipt.read_bytes()
        self.clock = lambda: 110
        self.transport.on_complete = Mock(side_effect=ConnectionError("provider_network_error"))
        with self.assertRaises(cli.RouteUnavailable):
            self.backend.verify()
        self.assertEqual(self.receipt.read_bytes(), previous)

    def test_cancelled_response_adds_no_receipt_without_changing_verify_result(self):
        self.transport.cancel_after_response = True
        self.assertEqual(self.backend.verify().models, tuple(self.transport.models))
        self.assertIsNone(self.read())

    def test_native_partial_write_must_finish_the_same_request(self):
        body = json.dumps({"models": [{"visibility": "list", "slug": cli.MODEL}]}).encode()
        reply = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body
        )
        local = Mock()
        local.__enter__ = Mock(return_value=local)
        local.__exit__ = Mock(return_value=False)
        local.send.side_effect = [OSError("failed before a write"), 1, 1]
        local.sendall.side_effect = [OSError("failed after a partial write"), None]
        local.makefile.return_value = BytesIO(reply)
        self.transport = OpenAITransport()
        with patch("oc_openai.responses._connect", return_value=local):
            for _ in range(2):
                with self.assertRaises(cli.RouteUnavailable):
                    self.backend.verify()
                self.assertIsNone(self.read())
            self.assertEqual(self.backend.verify().models, (cli.MODEL,))
        self.assertEqual(local.send.call_count, 3)
        self.assertEqual(local.sendall.call_count, 2)
        self.assertEqual(self.read().models, (cli.MODEL,))

    def test_provider_refusal_preserves_error_and_interrupt_closes_dispatch_fd(self):
        self.transport.status = 503
        with self.assertRaises(cli.RouteUnavailable):
            self.backend.verify()
        self.assertIsNone(self.read())

        duplicates = []
        real_fcntl = fcntl.fcntl

        def observe_duplicate(fd, action, value=0):
            duplicate = real_fcntl(fd, action, value)
            if action == fcntl.F_DUPFD_CLOEXEC:
                self.assertFalse(os.get_inheritable(duplicate))
                duplicates.append(duplicate)
            return duplicate

        self.transport.status = 200
        for interruption in (KeyboardInterrupt, SystemExit):
            with self.subTest(interruption=interruption):
                self.transport.on_complete = Mock(side_effect=interruption)
                with patch.object(fcntl, "fcntl", side_effect=observe_duplicate):
                    with self.assertRaises(interruption):
                        self.backend.verify()
                duplicate = duplicates.pop()
                with self.assertRaises(OSError):
                    os.fstat(duplicate)
                self.assertIsNone(self.read())

    def test_capture_duplication_failure_retains_original_verify(self):
        with patch.object(fcntl, "fcntl", side_effect=OSError("synthetic duplicate failure")):
            self.assertEqual(self.backend.verify().models, tuple(self.transport.models))
        self.assertIsNone(self.read())

    def test_same_byte_inode_replacement_after_send_cannot_publish(self):
        initial = self.state.read_bytes()
        original_inode = self.state.stat().st_ino

        def replace_state():
            temporary = self.state.with_name("synthetic-replacement")
            temporary.write_bytes(initial)
            temporary.chmod(0o600)
            temporary.replace(self.state)
            self.assertNotEqual(self.state.stat().st_ino, original_inode)

        self.transport.on_complete = replace_state
        self.assertEqual(self.backend.verify().models, tuple(self.transport.models))
        self.assertIsNone(self.read())

    def test_same_bearer_refresh_then_old_token_restoration_cannot_publish(self):
        initial_tokens = json.loads(self.state.read_bytes())["tokens"]

        def replace_and_restore():
            self.update_state(tokens={**initial_tokens, "refresh": "rotated-with-same-bearer"})
            self.update_state(tokens=initial_tokens)

        self.transport.on_complete = replace_and_restore
        self.assertEqual(self.backend.verify().models, tuple(self.transport.models))
        self.assertIsNone(self.read())

    def test_normal_refresh_keeps_same_grant_history(self):
        self.backend.verify()
        self.clock = lambda: 1485
        connection = self.connection(self.profile.directory)
        connection.models(connection.binding())
        self.assertIn((AUTH_HOST, TOKEN), self.transport.paths)
        self.assertEqual(json.loads(self.state.read_bytes())["tokens"]["refresh"], "fixture-replacement")
        self.assertEqual(self.read(), historical_catalog.HistoricalCatalog(100, (cli.MODEL,)))

    def test_disconnect_after_existing_success_check_prevents_publication(self):
        connection = self.connection(self.profile.directory)
        real_require_active = connection.require_active

        def retire_after_check(binding):
            real_require_active(binding)
            separate = self.connection(self.profile.directory)
            separate.begin_disconnect()

        with (
            patch.object(self.backend, "_connection", return_value=connection),
            patch.object(connection, "require_active", side_effect=retire_after_check),
        ):
            self.assertEqual(self.backend.verify().models, tuple(self.transport.models))
        self.assertFalse(self.receipt.exists())
        self.assert_refused()

    def test_pending_registry_entry_disallows_publication_and_named_readback(self):
        self.transport.on_complete = lambda: self.backend.profiles.begin("personal")
        self.assertEqual(self.backend.verify().models, tuple(self.transport.models))
        self.assertFalse(self.receipt.exists())
        self.assert_refused()

    def test_lineage_replacement_and_cross_profile_copy_are_inert(self):
        self.backend.verify()
        saved = self.receipt.read_bytes()
        other = self.seed("work")
        other_receipt = other.directory / self.receipt.name
        other_receipt.write_bytes(saved)
        other_receipt.chmod(0o600)
        self.assertIsNone(self.backend.read_historical_catalog("work"))
        self.update_state(subject="new-subject")
        self.assertIsNone(self.read())
        self.update_state(subject="private-fixture-subject", generation="new-generation")
        self.assertIsNone(self.read())
        self.update_state(host_id=other.host_id + "-different")
        self.assert_refused()
        self.assertEqual(self.receipt.read_bytes(), saved)

    def test_nonempty_or_unreadable_hold_census_disallows_history_without_recovery(self):
        self.backend.verify()
        marker = self.profile.directory / ".lease-hold-fixture"
        marker.write_bytes(b"synthetic")
        before = set(self.profile.directory.iterdir())
        self.assert_refused()
        self.assertEqual(set(self.profile.directory.iterdir()), before)
        marker.unlink()
        with patch.object(Store, "lease_hold_names", return_value=None):
            self.assert_refused()

    def test_unsettled_connection_states_are_refused(self):
        self.backend.verify()
        initial = json.loads(self.state.read_bytes())
        cases = (
            {"retiring": 105},
            {"worker_retiring": True},
            {"pending": {"expires": 105}},
            {"refresh_pending": {"ticket": "fixture", "until": 105}},
            {"scope_missing": True},
            {"revocation_unconfirmed": True},
            {"client": "different-client"},
        )
        for updates in cases:
            with self.subTest(updates=updates):
                with self.store.locked() as directory:
                    self.store.write(directory, {**initial, **updates})
                self.assert_refused()

    def test_bounded_closed_schema_is_validated_before_lineage_comparison(self):
        self.backend.verify()
        raw = self.receipt.read_bytes()
        payload = {**json.loads(raw), "lineage": "0" * 64}
        malformed = (
            json.dumps({**payload, "version": True}).encode(),
            json.dumps({**payload, "version": 2}).encode(),
            json.dumps({**payload, "observed_at": False}).encode(),
            json.dumps({**payload, "observed_at": float("inf")}).encode(),
            json.dumps({**payload, "models": [cli.MODEL, cli.MODEL]}).encode(),
            json.dumps({**payload, "extra": True}).encode(),
            b'{"version":1,"version":1}',
            b" " * 257,
        )
        for data in malformed:
            with self.subTest(data=data):
                self.receipt.write_bytes(data)
                self.assert_refused()
        self.receipt.write_text(json.dumps(payload))
        self.assertIsNone(self.read())

    def test_unsafe_sidecar_does_not_change_state_or_verify(self):
        self.backend.verify()
        previous_state = self.state.read_bytes()
        raw = self.receipt.read_bytes()
        self.receipt.unlink()
        other = self.profile.directory / "unrelated"
        other.write_bytes(raw)
        other.chmod(0o600)
        for link in (self.receipt.symlink_to, lambda path: os.link(path, self.receipt)):
            with self.subTest(link=link):
                link(other)
                self.assert_refused()
                self.backend.verify()
                self.assertEqual(other.read_bytes(), raw)
                self.receipt.unlink()
        self.receipt.write_bytes(raw)
        self.receipt.chmod(0o640)
        self.assert_refused()
        self.assertEqual(self.state.read_bytes(), previous_state)

    def test_pre_replace_failure_and_uncertain_directory_sync_leave_verify_result_intact(self):
        self.backend.verify()
        self.clock = lambda: 110
        before = set(self.profile.directory.iterdir())
        state = self.state.read_bytes()
        with patch.object(os, "replace", side_effect=OSError("synthetic replace failure")):
            self.assertEqual(self.backend.verify().models, tuple(self.transport.models))
        self.assertEqual(self.read().observed_at, 100)

        real_fsync = os.fsync

        def fsync(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError("synthetic directory sync failure")
            real_fsync(fd)

        with patch.object(os, "fsync", side_effect=fsync):
            self.assertEqual(self.backend.verify().models, tuple(self.transport.models))
        self.assertEqual(self.read().observed_at, 110)
        self.assertEqual(set(self.profile.directory.iterdir()), before)
        self.assertEqual(self.state.read_bytes(), state)

    def test_receipt_mode_is_owner_read_write_even_with_restrictive_umask(self):
        previous_mask = os.umask(0o777)
        try:
            result = self.backend.verify()
        finally:
            os.umask(previous_mask)
        self.assertEqual(result.models, tuple(self.transport.models))
        self.assertEqual(stat.S_IMODE(self.receipt.stat().st_mode), 0o600)
        self.assertEqual(self.read().models, (cli.MODEL,))

    def test_mode_setting_failure_leaves_prior_receipt_and_verify_result(self):
        self.backend.verify()
        self.clock = lambda: 110
        previous = self.receipt.read_bytes()
        entries = set(self.profile.directory.iterdir())
        with patch.object(os, "fchmod", side_effect=OSError("synthetic mode-setting failure")) as set_mode:
            result = self.backend.verify()
        set_mode.assert_called_once()
        self.assertEqual(result.models, tuple(self.transport.models))
        self.assertEqual(self.receipt.read_bytes(), previous)
        self.assertEqual(set(self.profile.directory.iterdir()), entries)
        self.assertEqual(self.read().observed_at, 100)

    def test_malformed_sidecar_is_ignored_by_near_limit_mandatory_state_operations(self):
        connection = self.connection(self.profile.directory)
        now, ticket = 100, "fixture-refresh-ticket"
        with self.store.locked() as directory:
            initial = self.store.read(directory)
        tokens = {**initial["tokens"], "expiry": now + 10}
        initial.update(tokens=tokens, padding="")
        expected_growth = {"ticket": ticket, "until": now + REFRESH_SECONDS}
        grown = {**initial, "refresh_pending": expected_growth}
        initial["padding"] = "x" * (MAX_STATE - len(json.dumps(grown, allow_nan=False).encode()))

        def refresh_intent():
            with self.store.locked() as directory:
                self.store.write(directory, initial)
                before = self.state.read_bytes()
                record = self.store.read(directory)
                connection._decide_refresh_action(directory, record, tokens, ticket, now)
            after = self.state.read_bytes()
            self.assertLess(len(before), len(after))
            self.assertEqual(len(after), MAX_STATE)
            self.assertEqual(json.loads(after)["refresh_pending"], expected_growth)
            return before, after

        original = refresh_intent()
        self.receipt.write_bytes(b"{" * MAX_STATE)
        self.receipt.chmod(0o600)
        self.assertEqual(refresh_intent(), original)
        self.assertEqual(self.receipt.stat().st_size, MAX_STATE)


class ScriptedConnection:
    """A connection whose answers the test sets per registration directory; nothing reaches a provider."""

    def __init__(self, directory, script):
        self.directory = directory
        self.script = script

    def _answer(self, name, default=None):
        value = self.script.get((self.directory.name, name), self.script.get(name, default))
        if isinstance(value, BaseException):
            raise value
        return value() if callable(value) else value

    def revocation_unconfirmed(self):
        return self._answer("revocation_unconfirmed", False)

    def reclaimable_registration(self, **_options):
        return self._answer("reclaimable_registration", False)

    def status(self):
        return self._answer("status", "connected")

    def require_prerequisites(self):
        self._answer("require_prerequisites")

    def require_switchable(self, **_options):
        self._answer("require_switchable")

    def binding(self, **_options):
        return self._answer("binding", "binding")

    def has_active_leases(self, **_options):
        return self._answer("has_active_leases", False)

    def physical_host_for_retirement(self):
        return self._answer("physical_host_for_retirement")

    def begin_disconnect(self, **_options):
        return self._answer("begin_disconnect", "retirement")

    def finish_disconnect(self, _retirement):
        return self._answer("finish_disconnect", True)

    def fenced_write(self, binding, fence, action):
        self._answer("fenced_write")
        with fence():
            return action()

    @contextmanager
    def session_lease(self, binding, job, **_options):
        self._answer("lease_enter")
        try:
            yield "lease"
        finally:
            self._answer("lease_exit")


class ProfileBackendEdgeTests(unittest.TestCase):
    def setUp(self):
        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="oc-i4a-profile-", dir=home)))
        self.script = {}

    def backend(self, *, reviewed=True):
        return ProfileBackend(self.state, connection=lambda path: ScriptedConnection(path, self.script),
                              reviewed=reviewed)

    def save(self, backend, label, client):
        candidate = backend.profiles.begin(label)
        with backend.profiles.publish(candidate, client):
            pass
        return backend.profiles.selected()

    def assertReason(self, reason, operation, *args, **kwargs):
        with self.assertRaises(cli.RouteUnavailable) as caught:
            operation(*args, **kwargs)
        self.assertIs(caught.exception.reason, reason)

    def test_an_unreviewed_backend_refuses_every_entry_point(self):
        backend = self.backend(reviewed=False)
        operations = (
            backend.verify, backend.active_connection, lambda: backend.profile_connection("personal"),
            lambda: backend.connect("personal"), lambda: backend.require_acceptance(None),
            lambda: backend.session_lease("personal", "epoch", None, None).__enter__(),
            lambda: backend.recovery_proof(None, "a" * 64).__enter__(),
        )
        for operation in operations:
            with self.subTest(operation=operation):
                self.assertReason(cli.Reason.QUALIFICATION, operation)
        with self.assertRaisesRegex(ConnectionError, "historical_catalog_unavailable"):
            backend.read_historical_catalog("personal")
        self.assertFalse((self.state / "profiles").exists())

    def test_no_active_registration_refuses_the_billed_operations(self):
        backend = self.backend()
        for operation in (backend.verify, backend.active_connection, lambda: backend.require_acceptance(None),
                          lambda: backend.require_acceptance(None, recovery=object()),
                          lambda: backend.propose(None), lambda: backend.prove(None),
                          lambda: backend.recovery_proof(None, "a" * 64).__enter__()):
            with self.subTest(operation=operation):
                self.assertReason(cli.Reason.CONNECTION_CHANGED, operation)
        self.assertReason(cli.Reason.PROFILE_NOT_FOUND, backend.profile_connection, "personal")
        for label in ("missing", 7):
            with self.subTest(label=label), self.assertRaisesRegex(ConnectionError, "historical_catalog_unavailable"):
                backend.read_historical_catalog(label)

    def test_connection_failures_are_mapped_on_status_selection_and_binding(self):
        backend = self.backend()
        personal = self.save(backend, "personal", "client-one")
        self.save(backend, "work", "client-two")
        self.script["status"] = ConnectionError("managed_retirement_incomplete")
        self.assertReason(cli.Reason.MANAGED_RETIREMENT, backend.status)
        del self.script["status"]
        self.script[(personal.directory.name, "binding")] = ConnectionError("openai_reconnect_required")
        self.assertReason(cli.Reason.SIGN_IN_EXPIRED, backend.select, "personal")
        self.assertEqual(backend.active_label(), "work")
        self.script["require_switchable"] = ConnectionError("managed_retirement_incomplete")
        self.assertReason(cli.Reason.MANAGED_RETIREMENT, backend.select, "personal")
        del self.script["require_switchable"]
        work = backend.profiles.selected()
        self.script[(work.directory.name, "binding")] = ConnectionError("openai_model_unavailable")
        self.assertReason(cli.Reason.MODEL_UNAVAILABLE, backend.active_connection)
        self.assertReason(cli.Reason.MODEL_UNAVAILABLE, backend.profile_connection, "work")

    def test_a_previous_registration_must_be_idle_before_switching(self):
        backend = self.backend()
        personal = self.save(backend, "personal", "client-one")
        self.save(backend, "work", "client-two")
        with patch.object(backend.ledger, "require_quiescent", side_effect=historical_catalog.ConnectionError("x")):
            self.assertReason(cli.Reason.PROOF_FAILED, backend.select, "personal")
        from oc_openai.exposure import ExposureError

        with patch.object(backend.ledger, "require_quiescent", side_effect=ExposureError("unsettled_exposure")):
            self.assertReason(cli.Reason.EXPOSURE, backend.select, "personal")
        self.assertEqual(backend.active_label(), "work")
        backend.select("personal")
        self.assertEqual(backend.profiles.selected().directory, personal.directory)

    def test_a_registry_change_after_lookup_is_a_changed_connection(self):
        backend = self.backend()
        personal = self.save(backend, "personal", "client-one")
        with patch.object(backend.profiles, "profile_fence", side_effect=ProfileError("profile_stale")):
            self.assertReason(cli.Reason.CONNECTION_CHANGED, backend.profile_connection, "personal")
            self.assertFalse(backend.profile_valid("personal", personal.epoch, directory=personal.directory,
                                                   client_id="client-one"))
            self.assertReason(cli.Reason.CONNECTION_CHANGED, backend.profile_fence(
                "personal", personal.epoch, directory=personal.directory, client_id="client-one").__enter__)
            with self.assertRaisesRegex(ConnectionError, "historical_catalog_unavailable"):
                backend.read_historical_catalog("personal")
        with patch.object(backend.profiles, "selected_fence", side_effect=ProfileError("profile_stale")):
            self.assertReason(cli.Reason.CONNECTION_CHANGED, backend.active_connection)
        # The fence admits a profile that differs from the snapshot it was asked about.
        with patch.object(backend.profiles, "profile_fence") as fence:
            fence.return_value.__enter__.return_value = replace(personal, epoch="x" * 43)
            with self.assertRaisesRegex(ConnectionError, "historical_catalog_unavailable"):
                backend.read_historical_catalog("personal")
        self.assertTrue(backend.profile_valid("personal", personal.epoch, directory=personal.directory,
                                              client_id="client-one"))

    def test_session_lease_and_fenced_write_failures_are_mapped(self):
        backend = self.backend()
        personal = self.save(backend, "personal", "client-one")
        options = dict(directory=personal.directory, client_id="client-one")
        with backend.profile_session_lease("personal", personal.epoch, "binding", "job", **options) as lease:
            self.assertEqual(lease, "lease")
        self.script["lease_enter"] = ConnectionError("connection_retired")
        self.assertReason(cli.Reason.CONNECTION_CHANGED, backend.session_lease(
            "personal", personal.epoch, "binding", "job").__enter__)
        del self.script["lease_enter"]
        self.script["lease_exit"] = ConnectionError("managed_retirement_incomplete")
        with self.assertRaises(cli.RouteUnavailable) as caught:
            with backend.session_lease("personal", personal.epoch, "binding", "job"):
                pass
        self.assertIs(caught.exception.reason, cli.Reason.MANAGED_RETIREMENT)
        self.assertIsNone(caught.exception.__cause__)
        self.script["fenced_write"] = ConnectionError("connection_retired")
        action = Mock()
        conn = ScriptedConnection(personal.directory, self.script)
        self.assertReason(cli.Reason.CONNECTION_CHANGED, backend.canary_fenced_write,
                          "personal", personal.epoch, conn, "binding", action)
        action.assert_not_called()

    def test_disconnect_retires_each_registration_once_and_maps_failures(self):
        backend = self.backend()
        personal = self.save(backend, "personal", "client-one")
        self.save(backend, "work", "client-two")
        self.script[(personal.directory.name, "has_active_leases")] = ConnectionError("managed_retirement_incomplete")
        self.assertReason(cli.Reason.MANAGED_RETIREMENT, backend.disconnect)
        del self.script[(personal.directory.name, "has_active_leases")]
        retired = []
        self.script["begin_disconnect"] = lambda: retired.append(1) or "retirement"
        self.script["finish_disconnect"] = ConnectionError("managed_retirement_incomplete")
        self.assertReason(cli.Reason.MANAGED_RETIREMENT, backend.disconnect)
        self.assertTrue(retired)
        # A retried pass treats each directory retired in the first pass as already handled.
        backend = self.backend()
        passes = []
        real = backend._begin_disconnect_pass

        def flaky(hosts, retired_dirs, retirements, **options):
            passes.append(set(retired_dirs))
            if len(passes) == 1:
                retired_dirs.add(personal.directory)
                raise cli.RouteUnavailable(cli.Reason.MANAGED_RETIREMENT)
            return real(hosts, retired_dirs, retirements, **options)

        self.script.pop("finish_disconnect")
        with patch.object(backend, "_begin_disconnect_pass", side_effect=flaky):
            self.assertTrue(backend.disconnect())
        self.assertEqual(passes, [set(), {personal.directory}])

    def test_an_active_registration_delegates_each_billed_operation_under_the_foreground_lock(self):
        from oc_openai.live import WorkstationBackend

        backend = self.backend()
        self.save(backend, "personal", "client-one")
        ledger = Mock()
        with patch.object(WorkstationBackend, "require_acceptance", return_value="ticket") as accept, \
                patch.object(WorkstationBackend, "propose", return_value="marker"), \
                patch.object(WorkstationBackend, "prove", return_value="evidence"), \
                patch.object(WorkstationBackend, "recovery_proof", return_value=Mock(ledger=ledger)):
            self.assertEqual(backend.require_acceptance("proposal"), "ticket")
            self.assertEqual(backend.require_acceptance("proposal", recovery="first"), "ticket")
            self.assertEqual(accept.call_args_list[-1].kwargs, {"recovery": "first"})
            self.assertEqual(backend.propose("approval"), "marker")
            self.assertEqual(backend.prove("approval"), "evidence")
            with backend.recovery_proof("approval", "a" * 64) as proof:
                ledger.close.assert_not_called()
            self.assertIs(proof.ledger, ledger)
            ledger.close.assert_called_once_with()

    def test_a_retiring_or_unclaimed_registration_is_not_listed_or_selected(self):
        backend = self.backend()
        self.save(backend, "personal", "client-one")
        backend.profiles.begin("draft")
        self.script["reclaimable_registration"] = True
        self.assertEqual([entry.label for entry in backend.status().saved], ["personal"])
        self.script["reclaimable_registration"] = False
        self.assertEqual([entry.label for entry in backend.status().saved], ["draft", "personal"])
        self.assertIsNotNone(backend.active_selection())
        backend.profiles.begin_disconnect(lambda profile: True)
        self.assertIsNone(backend.active_selection())

    def test_historical_evidence_is_kept_only_for_the_same_settled_registration(self):
        backend = self.backend()
        personal = self.save(backend, "personal", "client-one")
        conn = Mock()
        with patch.object(backend.profiles, "selected_fence") as fence:
            fence.return_value.__enter__.return_value = replace(personal, epoch="x" * 43)
            backend._retain_historical_catalog(personal, conn, "capture")
        conn.publish_historical_catalog.assert_not_called()
        backend._retain_historical_catalog(personal, conn, "capture")
        conn.publish_historical_catalog.assert_called_once_with(personal, "capture")

    def test_a_lease_for_a_changed_selection_or_failing_on_release_is_mapped(self):
        backend = self.backend()
        personal = self.save(backend, "personal", "client-one")
        self.assertReason(cli.Reason.CONNECTION_CHANGED, backend.session_lease(
            "personal", "stale", "binding", "job").__enter__)
        self.script["lease_exit"] = ConnectionError("managed_retirement_incomplete")
        with self.assertRaises(cli.RouteUnavailable) as caught:
            with backend.session_lease("personal", personal.epoch, "binding", "job"):
                raise ValueError("body failed")
        self.assertIs(caught.exception.reason, cli.Reason.MANAGED_RETIREMENT)
        self.assertIs(type(caught.exception.__cause__), ValueError)

    def test_an_unreadable_host_proof_still_retires_without_one(self):
        backend = self.backend()
        self.save(backend, "personal", "client-one")
        hosts = []
        self.script["physical_host_for_retirement"] = OSError("no host")
        real = backend._begin_disconnect_pass

        def record(physical_hosts, *args, **options):
            hosts.append(dict(physical_hosts))
            return real(physical_hosts, *args, **options)

        with patch.object(backend, "_begin_disconnect_pass", side_effect=record):
            self.assertTrue(backend.disconnect())
        self.assertEqual(hosts, [{}])

    def test_disconnect_retries_once_and_only_after_an_incomplete_managed_retirement(self):
        backend = self.backend()
        self.save(backend, "personal", "client-one")
        for reasons, expected in (
            ((cli.Reason.MANAGED_RETIREMENT, cli.Reason.MANAGED_RETIREMENT), (cli.Reason.MANAGED_RETIREMENT, 2)),
            ((cli.Reason.CONNECTION_CHANGED,), (cli.Reason.CONNECTION_CHANGED, 1)),
        ):
            with self.subTest(reasons=reasons):
                passes = []

                def failing(*args, **options):
                    passes.append(1)
                    raise cli.RouteUnavailable(reasons[min(len(passes), len(reasons)) - 1])

                with patch.object(backend, "_begin_disconnect_pass", side_effect=failing), \
                        patch.object(backend, "_collect_retirement_hosts", return_value={}) as hosts:
                    with self.assertRaises(cli.RouteUnavailable) as caught:
                        backend.disconnect()
                self.assertEqual((caught.exception.reason, len(passes)), expected)
                self.assertEqual(hosts.call_count, len(passes))

    def test_unpublished_profile_never_masks_hold_scope_retirement_or_corrupt_store(self):
        from types import SimpleNamespace
        from oc_providers.ordinary_holds import (
            AccountHoldInspection,
            OrdinaryHoldError,
            OrdinaryHoldLockBusyError,
        )

        backend = self.backend()
        with backend.profiles.connect_candidate("personal") as candidate:
            profile = candidate.profile

        class _StubConn:
            def __init__(self, *, status="disconnected", uncertain=False, subject=None, err=None, has_subj=True):
                self._status = status
                self._uncertain = uncertain
                self._subject = subject
                self._err = err
                if has_subj:
                    self.saved_account_subject = self._saved_account_subject

            def _saved_account_subject(self, *, expected_client=None):
                del expected_client
                if self._err is not None:
                    raise self._err
                return self._subject

            def status(self):
                return self._status

            def revocation_unconfirmed(self):
                return self._uncertain

        # 1. Clean unpublished profile -> NOT_SIGNED_IN (with and without saved_account_subject)
        for stub in (_StubConn(), _StubConn(has_subj=False)):
            with patch.object(backend, "_connection", return_value=stub):
                with self.assertRaises(cli.RouteUnavailable) as caught:
                    backend.profile_connection("personal")
                self.assertIs(caught.exception.reason, cli.Reason.NOT_SIGNED_IN)
                self.assertEqual(caught.exception.label, "personal")

        # 2. scope_missing -> ROUTE_SCOPE (not SIGN_IN_EXPIRED)
        with patch.object(backend, "_connection", return_value=_StubConn(status="chatgpt_plan_scope_missing")):
            with self.assertRaises(cli.RouteUnavailable) as caught:
                backend.profile_connection("personal")
            self.assertIs(caught.exception.reason, cli.Reason.ROUTE_SCOPE)
            self.assertEqual(caught.exception.label, "personal")

        # 3. revocation_unconfirmed / disconnecting -> MANAGED_RETIREMENT
        for stub in (_StubConn(uncertain=True), _StubConn(status="disconnecting")):
            with patch.object(backend, "_connection", return_value=stub):
                with self.assertRaises(cli.RouteUnavailable) as caught:
                    backend.profile_connection("personal")
                self.assertIs(caught.exception.reason, cli.Reason.MANAGED_RETIREMENT)
                self.assertEqual(caught.exception.label, "personal")

        # 4. connected tokens on unpublished dir -> SIGN_IN_EXPIRED
        with patch.object(backend, "_connection", return_value=_StubConn(status="connected")):
            with self.assertRaises(cli.RouteUnavailable) as caught:
                backend.profile_connection("personal")
            self.assertIs(caught.exception.reason, cli.Reason.SIGN_IN_EXPIRED)
            self.assertEqual(caught.exception.label, "personal")

        # 5. Active hold, busy hold lock, and corrupt/untrusted hold store are never masked
        with patch.object(backend, "_connection", return_value=_StubConn(subject="sub-held")):
            with patch.object(
                backend._ordinary_holds, "inspect_account",
                return_value=AccountHoldInspection(held=True, reason="ambiguous_send_hold", recoverable=True),
            ):
                with self.assertRaises(cli.RouteUnavailable) as caught:
                    backend.profile_connection("personal")
                self.assertIs(caught.exception.reason, cli.Reason.ORDINARY_HOLD)
                self.assertTrue(caught.exception.recoverable)
                self.assertEqual(caught.exception.label, "personal")

            with patch.object(
                backend._ordinary_holds, "inspect_account",
                side_effect=OrdinaryHoldLockBusyError("busy"),
            ):
                with self.assertRaises(cli.RouteUnavailable) as caught:
                    backend.profile_connection("personal")
                self.assertIs(caught.exception.reason, cli.Reason.HOLD_LOCK_BUSY)
                self.assertEqual(caught.exception.label, "personal")

            with patch.object(
                backend._ordinary_holds, "inspect_account",
                side_effect=OrdinaryHoldError("hold_store_untrusted", "corrupt"),
            ):
                with self.assertRaises(cli.RouteUnavailable) as caught:
                    backend.profile_connection("personal")
                self.assertIs(caught.exception.reason, cli.Reason.ORDINARY_HOLD)
                self.assertFalse(caught.exception.recoverable)
                self.assertEqual(caught.exception.label, "personal")

            with patch.object(
                backend._ordinary_holds, "inspect_account",
                return_value=AccountHoldInspection(held=False),
            ):
                with self.assertRaises(cli.RouteUnavailable) as caught:
                    backend.profile_connection("personal")
                self.assertIs(caught.exception.reason, cli.Reason.NOT_SIGNED_IN)

        # 6. ConnectionError during unpublished inspection maps cleanly with label
        with patch.object(
            backend, "_connection",
            return_value=_StubConn(err=ConnectionError("invalid_connection_state")),
        ):
            with self.assertRaises(cli.RouteUnavailable) as caught:
                backend.profile_connection("personal")
            self.assertIs(caught.exception.reason, cli.Reason.PROOF_FAILED)
            self.assertEqual(caught.exception.label, "personal")

        # 7. Retiring unpublished profile -> PROFILE_NOT_FOUND; retiring saved profile -> CONNECTION_CHANGED
        with patch.object(backend.profiles, "snapshot") as snap_mock:
            snap_mock.return_value = SimpleNamespace(
                saved=(), unpublished=(replace(profile, retiring=True),), active=None,
            )
            self.assertReason(cli.Reason.PROFILE_NOT_FOUND, backend.profile_connection, "personal")
            snap_mock.return_value = SimpleNamespace(
                saved=(replace(profile, retiring=True, client_id="c1"),), unpublished=(), active=None,
            )
            self.assertReason(cli.Reason.CONNECTION_CHANGED, backend.profile_connection, "personal")

    def test_connect_candidate_and_resolve_account_key_preserve_label_on_error(self):
        from types import SimpleNamespace
        backend = self.backend()
        self.save(backend, "personal", "client-one")
        with patch.object(
            backend, "_connection",
            return_value=SimpleNamespace(
                saved_account_subject=lambda expected_client=None: (_ for _ in ()).throw(
                    ConnectionError("chatgpt_plan_scope_missing")
                )
            ),
        ):
            with self.assertRaises(cli.RouteUnavailable) as caught:
                backend.resolve_saved_account_key("personal")
            self.assertIs(caught.exception.reason, cli.Reason.ROUTE_SCOPE)
            self.assertEqual(caught.exception.label, "personal")
            self.assertIn("oc-sandbox openai connect personal", cli._unavailable_message(caught.exception))

        candidate = SimpleNamespace(profile=SimpleNamespace(label="work", directory=self.state / "x", host_id="h"))
        with patch.object(
            backend, "_connection",
            return_value=SimpleNamespace(
                saved_registration=lambda: None,
                connect=lambda **_kw: (_ for _ in ()).throw(ConnectionError("chatgpt_plan_scope_missing")),
            ),
        ):
            with self.assertRaises(cli.RouteUnavailable) as caught:
                backend._connect_candidate(candidate, None)
            self.assertIs(caught.exception.reason, cli.Reason.ROUTE_SCOPE)
            self.assertEqual(caught.exception.label, "work")
            self.assertIn("oc-sandbox openai connect work", cli._unavailable_message(caught.exception))
            self.assertNotIn("<label>", cli._unavailable_message(caught.exception))

    def test_profile_backend_helpers_preserve_profile_label_on_connection_error(self):
        backend = self.backend()
        personal = self.save(backend, "personal", "client-one")
        work = self.save(backend, "work", "client-two")
        conn = ScriptedConnection(work.directory, self.script)

        # 1. session_lease enter & exit
        self.script["lease_enter"] = ConnectionError("chatgpt_plan_scope_missing")
        with self.assertRaises(cli.RouteUnavailable) as caught:
            backend.session_lease("work", work.epoch, "binding", "job").__enter__()
        self.assertEqual(caught.exception.label, "work")
        self.assertIn("oc-sandbox openai connect work", cli._unavailable_message(caught.exception))
        del self.script["lease_enter"]

        self.script["lease_exit"] = ConnectionError("chatgpt_plan_scope_missing")
        with self.assertRaises(cli.RouteUnavailable) as caught:
            with backend.session_lease("work", work.epoch, "binding", "job"):
                pass
        self.assertEqual(caught.exception.label, "work")
        self.assertIn("oc-sandbox openai connect work", cli._unavailable_message(caught.exception))
        del self.script["lease_exit"]

        # 2. canary_fenced_write
        self.script["fenced_write"] = ConnectionError("chatgpt_plan_scope_missing")
        with self.assertRaises(cli.RouteUnavailable) as caught:
            backend.canary_fenced_write("work", work.epoch, conn, "binding", Mock())
        self.assertEqual(caught.exception.label, "work")
        self.assertIn("oc-sandbox openai connect work", cli._unavailable_message(caught.exception))
        del self.script["fenced_write"]

        # 3. connect prerequisites
        self.script["require_prerequisites"] = ConnectionError("chatgpt_plan_scope_missing")
        with self.assertRaises(cli.RouteUnavailable) as caught:
            backend.connect("work")
        self.assertEqual(caught.exception.label, "work")
        self.assertIn("oc-sandbox openai connect work", cli._unavailable_message(caught.exception))
        del self.script["require_prerequisites"]

        # 4. status, _require_all_idle, _require_idle
        self.script["status"] = ConnectionError("chatgpt_plan_scope_missing")
        with self.assertRaises(cli.RouteUnavailable) as caught:
            backend.status()
        self.assertEqual(caught.exception.label, "personal")
        del self.script["status"]

        self.script["require_switchable"] = ConnectionError("chatgpt_plan_scope_missing")
        with self.assertRaises(cli.RouteUnavailable) as caught:
            backend._require_all_idle((personal,))
        self.assertEqual(caught.exception.label, "personal")
        with self.assertRaises(cli.RouteUnavailable) as caught:
            backend._require_idle(work, personal)
        self.assertEqual(caught.exception.label, "work")
        del self.script["require_switchable"]

        # 5. disconnect (has_leases, begin_disconnect, finish_disconnect)
        self.script[(personal.directory.name, "has_active_leases")] = ConnectionError("chatgpt_plan_scope_missing")
        with self.assertRaises(cli.RouteUnavailable) as caught:
            backend.disconnect()
        self.assertEqual(caught.exception.label, "personal")
        del self.script[(personal.directory.name, "has_active_leases")]

        self.script["begin_disconnect"] = ConnectionError("chatgpt_plan_scope_missing")
        with self.assertRaises(cli.RouteUnavailable) as caught:
            backend.disconnect("personal")
        self.assertEqual(caught.exception.label, "personal")
        del self.script["begin_disconnect"]

        self.script["finish_disconnect"] = ConnectionError("chatgpt_plan_scope_missing")
        with self.assertRaises(cli.RouteUnavailable) as caught:
            backend.disconnect("personal")
        self.assertEqual(caught.exception.label, "personal")
        del self.script["finish_disconnect"]
