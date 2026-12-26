"""Exercise the workstation connection with synthetic issuer and Responses traffic."""

import contextlib
from html.parser import HTMLParser
import http.client
import json
import os
import pwd
from pathlib import Path
import tempfile
import threading
import time
import unittest
import unittest.mock
from unittest.mock import patch
from urllib.parse import parse_qs, unquote, urlencode, urlsplit

from oc_openai.connection import (AUTHORIZE, CONNECT_SECONDS, Binding, Connection, ConnectionError,
                                  DIRECT_SCOPE, INITIAL_CLIENT, POLL_SECONDS, RESOURCE)
from oc_openai.profiles import ProfileError
from oc_openai.responses import API_HOST, AUTH_HOST, DISCOVERY, JWKS, MODELS, TOKEN


CLIENT = "oaiapp_fixture-registration"
SUBJECT = "opaque-fixture-subject"
REVOKE = "/api/accounts/oauth/revoke"
MODEL = "gpt-6.2-sol"
BODY = {"model": MODEL, "store": False, "stream": True,
        "input": [{"role": "user", "content": "synthetic"}]}


class FixtureVerifier:
    def __init__(self):
        self.subject = SUBJECT
        self.last = None

    def preflight(self):
        pass

    def verify(self, token, keys, client, nonce):
        self.last = token, keys, client, nonce
        return self.subject


class FixtureBrowser:
    def __init__(self):
        self.last = None
        self.client = CLIENT
        self.assertions = None
        self.ready = threading.Event()
        self.finished = threading.Event()
        self.hold = False
        self.invalid = False
        self.redirect = None
        self.mode = None
        self.referrer = None
        self.callback_status = 200
        self.callback_body = None

    def __call__(self, target):
        class Meta(HTMLParser):
            def handle_starttag(self, tag, attrs):
                if tag == "meta":
                    self.fields.append(dict(attrs))

        uri = urlsplit(target)
        if uri.scheme != "file" or uri.netloc or uri.query or uri.fragment:
            raise AssertionError("authorization material passed directly to browser launcher")
        self.redirect = Path(unquote(uri.path))
        self.mode = self.redirect.stat().st_mode & 0o777
        meta = Meta()
        meta.fields = []
        meta.feed(self.redirect.read_text())
        refresh = next(item["content"] for item in meta.fields if item.get("http-equiv") == "refresh")
        self.referrer = next(item["content"] for item in meta.fields if item.get("name") == "referrer")
        self.last = urlsplit(refresh.removeprefix("0;url="))
        self.ready.set()
        if not self.hold:
            threading.Thread(target=self.send, daemon=True).start()

    def send(self):
        values = parse_qs(self.last.query)
        address = urlsplit(values["redirect_uri"][0])
        query = {"state": values["state"][0], "code": "first-use-code"}
        if self.client is not None:
            query["client_id"] = self.client
        try:
            with contextlib.closing(http.client.HTTPConnection(
                address.hostname, address.port, timeout=2,
            )) as client:
                if self.invalid:
                    for malformed in (
                        {"state": "wrong", "code": "rejected"},
                        {"state": [query["state"], query["state"]], "code": "duplicated"},
                    ):
                        client.request("GET", address.path + "?" + urlencode(malformed, doseq=True))
                        response = client.getresponse()
                        if response.status != 400:
                            raise AssertionError(f"unexpected callback status {response.status}")
                        response.read()
                client.request("GET", address.path + "?" + urlencode(query))
                response = client.getresponse()
                self.callback_body = response.read()
                if response.status != self.callback_status:
                    raise AssertionError(f"unexpected callback status {response.status}")
        except BaseException as error:
            self.assertions = error
        finally:
            self.finished.set()


class FixtureTransport:
    def __init__(self):
        self.calls = []
        self.tokens = {"id_token": "test-identity", "access_token": "test-access",
                       "refresh_token": "test-refresh", "token_type": "Bearer",
                       "expires_in": 3600, "scope": DIRECT_SCOPE}
        self.next_tokens = {**self.tokens, "access_token": "next-access",
                            "refresh_token": "next-refresh"}
        self.token_block = None
        self.before_token_dispatch = None
        self.record_token_dispatch = None
        self.token_started = threading.Event()
        self.revoke_block = None
        self.revoke_started = threading.Event()
        self.response_block = False
        self.response_started = threading.Event()
        self.response_cancelled = threading.Event()
        self.sent = 0
        self.exchange_status = 200
        self.refresh_outcome = None
        self.models_outcome = None
        self.interrupt_token = False

    def json(self, host, path, *, cancellation, dispatch, body=None, bearer=None,
             revocation=False):
        form = parse_qs(body.decode()) if body else None
        token = (host, path) == (AUTH_HOST, TOKEN)
        if token and self.before_token_dispatch is not None:
            self.before_token_dispatch()

        def written():
            if token and self.record_token_dispatch is not None:
                self.record_token_dispatch()
            self.calls.append((host, path, form, bearer))

        dispatch(written)
        if token:
            self.token_started.set()
            if self.interrupt_token:
                raise KeyboardInterrupt
            if self.token_block is not None and not self.token_block.wait(3):
                raise AssertionError("test did not release token request")
            if form["grant_type"] == ["refresh_token"]:
                if self.refresh_outcome is not None:
                    return self.refresh_outcome
                return 200, self.next_tokens.copy()
            return self.exchange_status, self.tokens.copy()
        if (host, path) == (AUTH_HOST, JWKS):
            return 200, {"keys": ["synthetic"]}
        if (host, path) == (AUTH_HOST, DISCOVERY):
            return 200, {"issuer": "https://auth.openai.com",
                         "revocation_endpoint": "https://auth.openai.com" + REVOKE}
        if (host, path) == (AUTH_HOST, REVOKE) and revocation:
            self.revoke_started.set()
            if self.revoke_block is not None and not self.revoke_block.wait(3):
                raise AssertionError("test did not release revocation request")
            return 200, {}
        if (host, path) == (API_HOST, MODELS):
            if self.models_outcome is not None:
                return self.models_outcome
            return 200, {"models": [{"slug": MODEL, "visibility": "list"},
                                    {"slug": "hidden", "visibility": "hide"}]}
        raise AssertionError("unexpected provider destination")

    @contextlib.contextmanager
    def responses(self, body, bearer, cancellation, dispatch):
        def send():
            self.sent += 1
            self.calls.append((API_HOST, "/v1/responses", body, bearer))

        dispatch(send)

        def events():
            self.response_started.set()
            if self.response_block:
                if not cancellation.event.wait(3):
                    raise AssertionError("active request did not observe cross-instance retirement")
                self.response_cancelled.set()
                cancellation.check()
            yield {"type": "response.completed"}

        yield events()


class ConnectionTests(unittest.TestCase):
    def setUp(self):
        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        self.tmp = self.enterContext(tempfile.TemporaryDirectory(prefix="oc-siwc-test-", dir=home))
        self.state = Path(self.tmp) / "local"
        self.transport = FixtureTransport()
        self.browser = FixtureBrowser()
        self.verifier = FixtureVerifier()
        self.now = 1_000_000
        self.connection = self.make_connection()

    def make_connection(self):
        return Connection(self.state, transport=self.transport, verifier=self.verifier,
                          browser=self.browser, clock=lambda: self.now)

    def assert_code(self, code, callback):
        with self.assertRaises(ConnectionError) as caught:
            callback()
        self.assertEqual(caught.exception.code, code)

    def start(self, callback):
        result = []

        def run():
            try:
                result.append(callback())
            except BaseException as error:
                result.append(error)

        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 4)
        return worker, result

    def auth(self, **options):
        try:
            return self.connection.connect(**options)
        finally:
            if not self.browser.hold:
                self.assertTrue(self.browser.finished.wait(2))
                if self.browser.assertions:
                    raise self.browser.assertions

    def test_manual_handoff_uses_same_loopback_and_survives_unavailable_opener(self):
        for opener in ("manual", "unavailable", "started"):
            with self.subTest(opener=opener):
                automatic = opener != "manual"
                if automatic:
                    self.assertTrue(self.connection.disconnect())
                    self.browser.finished.clear()
                launches = []
                link, ready = [], threading.Event()

                def open_browser(uri):
                    launches.append(uri)
                    if opener == "unavailable":
                        raise ConnectionError("host_browser_unavailable")

                def handoff(uri, launch):
                    if automatic:
                        self.assertEqual(launch(), opener == "started")
                    link.append(urlsplit(uri))
                    ready.set()

                self.connection._browser = open_browser
                with patch("oc_openai.connection._check_browser_placement"):
                    worker, result = self.start(lambda: self.connection.connect(handoff=handoff))
                    self.assertTrue(ready.wait(2), result)
                    self.assertEqual(len(list(self.state.glob(".browser-*.html"))), int(automatic))
                    start = link[0]
                    self.assertEqual((start.scheme, start.hostname, start.query, start.fragment),
                                     ("http", "127.0.0.1", "", ""))
                    for method, path, headers in (
                        ("GET", "/start/incorrect", {}),
                        ("GET", "/" + start.path, {}),
                        ("GET", start.path + "?extra=1", {}),
                        ("GET", start.path, {"Host": "invalid.example"}),
                        ("GET", start.path, {"Origin": "https://invalid.example"}),
                        ("GET", start.path, {"Sec-Fetch-Site": "cross-site"}),
                        ("POST", start.path, {}),
                        ("HEAD", start.path, {}),
                    ):
                        status, response_headers, body = self.request_start(start, method, path, headers)
                        self.assertIn(status, (404, 501))
                        self.assertNotIn("Location", response_headers)
                        self.assertNotIn(start.path.encode(), body)
                    status, headers, body = self.request_start(start, headers={"Sec-Fetch-Site": "none"})
                    self.assertEqual((status, body), (303, b""))
                    self.assertEqual(headers["Cache-Control"], "no-store")
                    self.assertEqual(headers["Referrer-Policy"], "no-referrer")
                    self.browser.last = urlsplit(headers["Location"])
                    self.assertEqual(self.browser.last.geturl().split("?")[0], AUTHORIZE)
                    self.assertNotIn("Location", self.request_start(start)[1])
                    self.browser.send()
                    worker.join(2)
                    self.assertIsNone(self.browser.assertions)
                    self.assertEqual(len(result), 1)
                    self.assertIsInstance(result[0], Binding)
                self.assertEqual(len(launches), int(automatic))
                self.assertEqual(list(self.state.glob(".browser-*.html")), [])

    def request_start(self, target, method="GET", path=None, headers=None):
        with contextlib.closing(http.client.HTTPConnection(target.hostname, target.port, timeout=2)) as client:
            client.request(method, path or target.path, headers=headers or {})
            response = client.getresponse()
            return response.status, dict(response.getheaders()), response.read()

    def test_browser_start_rechecks_registry_authorization_before_redirect(self):
        allowed, ready = threading.Event(), threading.Event()
        allowed.set()
        link = []

        @contextlib.contextmanager
        def authorize():
            if not allowed.is_set():
                raise ProfileError("profile_stale")
            yield

        def handoff(uri, _launch):
            link.append(urlsplit(uri))
            ready.set()

        with patch("oc_openai.connection._check_browser_placement"):
            worker, result = self.start(lambda: self.connection.connect(handoff=handoff, authorization=authorize))
            self.assertTrue(ready.wait(2), result)
            allowed.clear()
            status, headers, _body = self.request_start(link[0])
            self.assertEqual(status, 410)
            self.assertNotIn("Location", headers)
            worker.join(2)
        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], ProfileError)
        self.assertEqual(self.transport.calls, [])

    def test_browser_start_cannot_redirect_after_expiry(self):
        link, ready = [], threading.Event()

        def handoff(uri, _launch):
            link.append(urlsplit(uri))
            ready.set()

        with patch("oc_openai.connection._check_browser_placement"):
            worker, result = self.start(lambda: self.connection.connect(handoff=handoff))
            self.assertTrue(ready.wait(2), result)
            self.now += CONNECT_SECONDS
            try:
                status, headers, _body = self.request_start(link[0])
            except OSError:
                pass  # The expiry watcher may already have shut down the listener.
            else:
                self.assertEqual(status, 410)
                self.assertNotIn("Location", headers)
            worker.join(2)
        self.assertEqual(len(result), 1)
        self.assertIsInstance(result[0], ConnectionError)
        self.assertEqual(self.transport.calls, [])

    def test_failed_handoff_cleans_document_before_browser_or_exchange(self):
        uris = []

        def refuse(uri, _launch):
            uris.append(uri)
            raise RuntimeError("fixture presentation failed")

        with patch("oc_openai.connection._check_browser_placement"), self.assertRaisesRegex(
            RuntimeError, "fixture presentation failed",
        ):
            self.connection.connect(handoff=refuse)
        self.assertEqual(len(uris), 1)
        self.assertEqual(list(self.state.glob(".browser-*.html")), [])
        with self.assertRaises(OSError):
            self.request_start(urlsplit(uris[0]))
        self.assertFalse(self.browser.ready.is_set())
        self.assertEqual(self.transport.calls, [])

    def test_manual_and_automatic_handoff_reject_unqualified_workstation(self):
        for automatic in (False, True):
            with self.subTest(automatic=automatic):
                presented = []

                def handoff(uri, launch):
                    presented.append(uri)
                    if automatic:
                        self.fail("unqualified automatic handoff could launch the browser")
                    self.fail("unqualified manual handoff presented a link")

                error = ConnectionError("host_browser_placement_unavailable")
                with patch("oc_openai.connection._check_browser_placement", side_effect=error):
                    self.assert_code(error.code, lambda: self.connection.connect(handoff=handoff))
                self.assertEqual(presented, [])
                self.assertEqual(self.transport.calls, [])
                self.assertFalse(self.state.exists())

    def test_connect_catalog_and_responses(self):
        self.browser.invalid = True
        self.assertEqual(self.connection.status(), "disconnected")
        self.assertFalse(self.state.exists())
        binding = self.auth()
        self.assertIsInstance(binding, Binding)
        self.assertEqual(self.connection.binding(), binding)
        self.assertEqual(self.connection.status(), "connected")
        self.assertEqual(self.connection.models(binding), (MODEL,))
        self.assertEqual(self.transport.sent, 0)
        self.assertEqual(self.transport.calls[0][0:2], (AUTH_HOST, TOKEN))
        fields = parse_qs(self.browser.last.query)
        self.assertEqual(self.browser.last.geturl().split("?")[0], AUTHORIZE)
        self.assertEqual(self.browser.mode, 0o600)
        self.assertEqual(self.browser.referrer, "no-referrer")
        self.assertFalse(self.browser.redirect.exists())
        self.assertEqual(fields["client_id"], [INITIAL_CLIENT])
        self.assertEqual(fields["agent_name_hint"], ["oc-sandbox"])
        self.assertEqual(fields["resource"], [RESOURCE])
        self.assertEqual(fields["code_challenge_method"], ["S256"])
        self.assertEqual(fields["redirect_uri"], self.transport.calls[0][2]["redirect_uri"])
        self.assertEqual(self.verifier.last, ("test-identity", {"keys": ["synthetic"]},
                                               CLIENT, fields["nonce"][0]))
        recorded = []

        def before():
            self.assertEqual(self.transport.sent, 0)
            recorded.append("recorded")

        with self.connection.responses(binding, BODY, before) as events:
            self.assertEqual(list(events), [{"type": "response.completed"}])
        self.assertEqual(recorded, ["recorded"])
        self.assertEqual(self.transport.calls[-1], (API_HOST, "/v1/responses", BODY, "test-access"))
        self.assertEqual(self.transport.calls[-2][0:2], (API_HOST, MODELS))
        self.assertEqual(self.transport.calls[-2][-1], self.transport.calls[-1][-1])
        self.assertEqual((self.state / "state.json").stat().st_mode & 0o777, 0o600)
        self.assertNotIn(SUBJECT, repr(binding))
        self.assertNotIn(CLIENT, repr(binding))

    def test_no_direct_grant_uses_token_scope_not_callback_and_retains_registration(self):
        self.transport.tokens["scope"] = "openid email offline_access"
        self.assert_code("chatgpt_plan_scope_missing", self.auth)
        self.assertEqual(self.connection.status(), "chatgpt_plan_scope_missing")
        self.assert_code("openai_connection_required", self.connection.binding)
        self.assertEqual(self.transport.sent, 0)
        self.assertNotIn("test-refresh", (self.state / "state.json").read_text())

    def test_reauthorize_omitted_client_and_reject_mismatch(self):
        first = self.auth()
        initial_host = parse_qs(self.browser.last.query)["ext_agent_host_id"]
        self.assertTrue(self.connection.disconnect())
        self.assert_code("connection_retired", lambda: self.connection.require_active(first))
        self.browser.client = "oaiapp_substituted"
        self.assert_code("invalid_openai_callback", self.auth)
        self.assertEqual([call[1] for call in self.transport.calls].count(TOKEN), 1)
        self.browser.client = None
        self.verifier.subject = "different-fixture-subject"
        self.assert_code("openai_account_mismatch", self.auth)
        self.verifier.subject = SUBJECT
        second = self.auth()
        self.assertEqual(second.profile, first.profile)
        self.assertNotEqual(second.generation, first.generation)
        fields = parse_qs(self.browser.last.query)
        self.assertEqual(fields["client_id"], [CLIENT])
        self.assertEqual(fields["ext_agent_host_id"], initial_host)
        self.assertNotIn("agent_name_hint", fields)

    def test_failed_code_exchange_retains_issued_registration_for_next_authorization(self):
        self.transport.exchange_status = 400
        self.assert_code("openai_exchange_failed", self.auth)
        self.transport.exchange_status = 200
        self.browser.client = None
        self.auth()
        self.assertEqual(parse_qs(self.browser.last.query)["client_id"], [CLIENT])

    def test_disconnect_fences_exchange_and_durable_revoke_goes_first(self):
        self.transport.token_block = threading.Event()
        worker, result = self.start(self.auth)
        self.assertTrue(self.transport.token_started.wait(2))
        other = self.make_connection()
        self.assertFalse(other.disconnect())  # exchange may have completed upstream
        self.transport.token_block.set()
        worker.join(3)
        self.assertEqual(result[0].code, "connection_retired")
        self.assertEqual(other.status(), "disconnected")

    def test_disconnect_fences_pending_unconsumed_callback(self):
        self.browser.hold = True
        worker, result = self.start(self.auth)
        self.assertTrue(self.browser.ready.wait(2))
        self.assertTrue(self.make_connection().disconnect())
        worker.join(3)
        self.assertEqual(result[0].code, "connection_retired")
        self.assertEqual(self.transport.calls, [])

    def registry_authorization(self):
        lock = threading.Lock()
        state = {"valid": True}

        @contextlib.contextmanager
        def guard():
            with lock:
                if not state["valid"]:
                    raise ConnectionError("profile_stale")
                yield

        def invalidate():
            with lock:
                state["valid"] = False

        return guard, invalidate, lock

    def test_candidate_invalidated_before_start_has_no_store_or_browser_effects(self):
        guard, invalidate, _ = self.registry_authorization()
        invalidate()
        self.assert_code("profile_stale", lambda: self.connection.connect(authorization=guard))
        self.assertFalse(self.state.exists())
        self.assertFalse(self.browser.ready.is_set())
        self.assertTrue(self.connection.reclaimable_registration())

    def test_candidate_invalidated_during_browser_wait_cannot_journal_callback(self):
        guard, invalidate, _ = self.registry_authorization()
        self.browser.hold = True
        worker, result = self.start(lambda: self.auth(authorization=guard))
        self.assertTrue(self.browser.ready.wait(2))
        self.assertFalse(self.connection.reclaimable_registration())
        invalidate()
        self.browser.send()
        worker.join(3)
        self.assertEqual(result[0].code, "profile_stale")
        self.assertEqual(self.transport.calls, [])
        snapshot = json.loads((self.state / "state.json").read_bytes())
        self.assertNotIn("pending_client", snapshot)
        self.assertTrue(snapshot["registration_observed"])
        self.assertFalse(self.connection.reclaimable_registration())
        self.assertFalse(self.connection.revocation_unconfirmed())

    def test_candidate_invalidated_after_callback_before_write_has_no_exchange(self):
        guard, invalidate, _ = self.registry_authorization()
        self.transport.before_token_dispatch = invalidate
        self.assert_code("profile_stale", lambda: self.auth(authorization=guard))
        self.assertEqual(self.transport.calls, [])
        self.assertFalse(self.connection.revocation_unconfirmed())
        self.assertFalse(self.connection.reclaimable_registration())  # The issued client ID was observed.

    def test_callback_acknowledgement_fails_closed_when_observation_cannot_commit(self):
        self.browser.callback_status = 503
        original = self.connection._store.write

        def fail_observation(directory, record):
            if record.get("registration_observed") is True:
                raise ConnectionError("connection_storage_unavailable")
            original(directory, record)

        with patch.object(self.connection._store, "write", side_effect=fail_observation):
            self.assert_code("connection_storage_unavailable", self.auth)
        self.assertEqual(self.browser.callback_body,
                         b"Callback unavailable. Return to the oc-sandbox terminal.")
        self.assertEqual(self.transport.calls, [])

    def test_retirement_between_valid_callback_and_journal_preserves_issuance_only(self):
        retired = self.make_connection()
        newer_browser = FixtureBrowser()
        newer_browser.hold = True
        newer = Connection(self.state, transport=self.transport, verifier=self.verifier,
                           browser=newer_browser, clock=lambda: self.now)
        newer_attempt = []
        authorizations = 0

        @contextlib.contextmanager
        def guard():
            nonlocal authorizations
            authorizations += 1
            if authorizations == 2:
                self.assertTrue(retired.disconnect())
                newer_attempt.extend(self.start(newer.connect))
                self.assertTrue(newer_browser.ready.wait(2))
            yield

        try:
            self.assert_code("connection_retired", lambda: self.auth(authorization=guard))
            snapshot = json.loads((self.state / "state.json").read_bytes())
            self.assertTrue(snapshot["registration_observed"])
            self.assertIn("pending", snapshot)
            self.assertNotIn("consumed", snapshot["pending"])
            self.assertNotIn("pending_client", snapshot)
            self.assertNotIn("client", snapshot)
            self.assertNotIn("tokens", snapshot)
            self.assertEqual(self.transport.calls, [])
        finally:
            if newer_attempt:
                self.assertTrue(newer.disconnect())
                worker, result = newer_attempt
                worker.join(3)
                self.assertEqual(result[0].code, "connection_retired")
        self.assertFalse(retired.reclaimable_registration())
        self.assertFalse(retired.revocation_unconfirmed())

    def test_candidate_invalidated_after_write_preserves_uncertainty(self):
        guard, invalidate, lock = self.registry_authorization()
        self.transport.token_block = threading.Event()

        def written():
            self.assertTrue(lock.locked())
            # The atomic snapshot already carries uncertainty at the write boundary.
            snapshot = json.loads((self.state / "state.json").read_bytes())
            self.assertIs(snapshot["pending"]["may_have_sent"], True)

        self.transport.record_token_dispatch = written
        worker, result = self.start(lambda: self.auth(authorization=guard))
        self.assertTrue(self.transport.token_started.wait(2))
        invalidate()
        self.transport.token_block.set()
        worker.join(3)
        self.assertEqual(result[0].code, "profile_stale")
        self.assertEqual([call[1] for call in self.transport.calls].count(TOKEN), 1)
        restarted = self.make_connection()
        self.assertTrue(restarted.revocation_unconfirmed())
        self.assertFalse(restarted.reclaimable_registration())
        self.assertIsNone(restarted.saved_registration())

    def test_untyped_uncertainty_never_classifies_registration_as_reclaimable(self):
        self.auth()
        with self.connection._store.locked() as directory:
            snapshot = self.connection._store.read(directory)
            snapshot["revocation_unconfirmed"] = "false"
            self.connection._store.write(directory, snapshot)
        for read in (self.connection.revocation_unconfirmed, self.connection.reclaimable_registration):
            self.assert_code("invalid_connection_state", read)

    def test_abandoned_attempt_reclaims_only_unissued_and_unambiguous_registration(self):
        store = self.connection._store
        pending = {"expires": self.now + 180}
        with store.locked(create=True) as directory:
            store.write(directory, {"pending": pending})
        self.assertFalse(self.connection.reclaimable_registration())
        self.assertTrue(self.connection.reclaimable_registration(abandoned_attempt=True))

        for observed in (
            {"pending": {**pending, "may_have_sent": True}},
            {"pending_client": CLIENT},
            {"registration_observed": True},
            {"revocation_unconfirmed": True},
            {"retiring": self.now + 35},
            {"worker_retiring": True},
        ):
            with self.subTest(observed=observed):
                with store.locked() as directory:
                    store.write(directory, {"pending": pending, **observed})
                self.assertFalse(self.connection.reclaimable_registration(abandoned_attempt=True))

    def test_parallel_refresh_uses_new_token_once_and_does_not_hold_state_lock(self):
        binding = self.auth()
        self.now += 3590
        self.transport.token_started.clear()
        self.transport.token_block = threading.Event()
        first, first_result = self.start(lambda: self.connection.models(binding))
        self.assertTrue(self.transport.token_started.wait(2))
        second, second_result = self.start(lambda: self.make_connection().models(binding))
        self.assertEqual(self.connection.status(), "connected")
        self.transport.token_block.set()
        first.join(3)
        second.join(3)
        self.assertEqual(first_result, [(MODEL,)])
        self.assertEqual(second_result, [(MODEL,)])
        refreshes = [entry[2] for entry in self.transport.calls if entry[1] == TOKEN
                     and entry[2]["grant_type"] == ["refresh_token"]]
        self.assertEqual(len(refreshes), 1)
        self.assertEqual(refreshes[0]["refresh_token"], ["test-refresh"])
        self.assertNotIn("scope", refreshes[0])
        self.assertEqual([entry[3] for entry in self.transport.calls if entry[1] == MODELS],
                         ["next-access", "next-access"])
        self.assertNotIn("test-refresh", (self.state / "state.json").read_text())

    def test_disconnect_cancels_refresh_and_prevents_late_replacement(self):
        binding = self.auth()
        self.now += 3590
        self.transport.token_started.clear()
        self.transport.token_block = threading.Event()
        refresh, refresh_outcome = self.start(lambda: self.connection.models(binding))
        self.assertTrue(self.transport.token_started.wait(2))
        self.transport.revoke_block = threading.Event()
        other = self.make_connection()
        retire, retire_result = self.start(other.disconnect)
        self.assertTrue(self.transport.revoke_started.wait(2))
        self.assert_code("connection_retired", lambda: self.connection.require_active(binding))
        self.assertEqual(other.status(), "disconnecting")
        self.transport.token_block.set()
        self.transport.revoke_block.set()
        refresh.join(3)
        retire.join(3)
        self.assertEqual(refresh_outcome[0].code, "connection_retired")
        self.assertEqual(retire_result, [False])
        state = (self.state / "state.json").read_text()
        self.assertNotIn("next-refresh", state)
        self.assertNotIn("test-refresh", state)
        self.assertEqual(other.status(), "disconnected")

    def test_terminal_refresh_requires_connection_and_transient_preserves_it(self):
        binding = self.auth()
        self.now += 3590
        self.transport.refresh_outcome = (503, {"error": "temporarily_unavailable"})
        self.assert_code("openai_refresh_failed", lambda: self.connection.models(binding))
        self.assertEqual(self.connection.status(), "connected")
        self.now += 31
        self.transport.refresh_outcome = (400, {"error": "invalid_grant"})
        self.assert_code("openai_reconnect_required", lambda: self.connection.models(binding))
        self.assertEqual(self.connection.status(), "disconnected")

    def test_interrupted_exchange_uncertainty_survives_a_later_successful_revoke(self):
        self.transport.interrupt_token = True
        with self.assertRaises(KeyboardInterrupt):
            self.auth()
        self.assertFalse(self.make_connection().disconnect())
        self.transport.interrupt_token = False
        self.browser.client = None
        self.auth()
        self.assertFalse(self.make_connection().disconnect())
        self.assertFalse(self.make_connection().disconnect())
        self.assertTrue(any(call[1] == REVOKE for call in self.transport.calls))

    def test_interrupted_refresh_cannot_reuse_rotating_token(self):
        binding = self.auth()
        self.now += 3590
        self.transport.interrupt_token = True
        with self.assertRaises(KeyboardInterrupt):
            self.connection.models(binding)
        self.assert_code("connection_retired", lambda: self.make_connection().models(binding))
        self.assertFalse(self.make_connection().disconnect())
        self.assertNotIn("test-refresh", (self.state / "state.json").read_text())

    def test_restart_with_durable_refresh_dispatch_marker_refuses_replay(self):
        binding = self.auth()
        store = self.connection._store
        with store.locked() as directory:
            snapshot = store.read(directory)
            snapshot["refresh_pending"] = {
                "ticket": "orphaned-transaction", "until": self.now + 35, "may_have_sent": True,
            }
            store.write(directory, snapshot)
        self.now += 36
        calls = self.transport.calls.copy()
        restarted = self.make_connection()
        self.assert_code("openai_reconnect_required", lambda: restarted.models(binding))
        self.assertEqual(self.transport.calls, calls)
        self.assertFalse(restarted.disconnect())

    def test_catalog_missing_model_does_not_spend(self):
        binding = self.auth()
        self.transport.models_outcome = (200, {"models": [{"slug": MODEL, "visibility": "hide"}]})

        def send():
            with self.connection.responses(binding, BODY, lambda: self.fail("spent")):
                self.fail("sent")

        self.assert_code("openai_model_unavailable", send)
        self.assertEqual(self.transport.sent, 0)

    def test_rotation_after_catalog_refuses_old_token_before_spend(self):
        binding = self.auth()
        self.now += 3570 - 1

        original = self.transport.responses

        @contextlib.contextmanager
        def rotate(body, bearer, cancellation, dispatch):
            self.now += 2
            self.assertEqual(self.make_connection().models(binding), (MODEL,))
            with original(body, bearer, cancellation, dispatch) as results:
                yield results

        self.transport.responses = rotate

        def send():
            with self.connection.responses(binding, BODY, lambda: self.fail("spent")):
                self.fail("sent")

        self.assert_code("openai_access_token_changed", send)
        self.assertEqual(self.transport.sent, 0)

    def test_retirement_between_spend_hook_and_upstream_write(self):
        binding = self.auth()
        recorded = []

        def spend():
            recorded.append(True)
            self.assertTrue(self.make_connection().disconnect())

        def invoke():
            with self.connection.responses(binding, BODY, spend):
                self.fail("retired proof allowed")

        self.assert_code("connection_retired", invoke)
        self.assertEqual(recorded, [True])
        self.assertEqual(self.transport.sent, 0)

    def test_durable_retirement_interrupts_active_reads_in_independent_instance(self):
        binding = self.auth()
        self.transport.response_block = True

        def send():
            with self.connection.responses(binding, BODY, lambda: None) as events:
                return list(events)

        worker, result = self.start(send)
        self.assertTrue(self.transport.response_started.wait(2))
        self.assertTrue(self.make_connection().disconnect())
        self.assertTrue(self.transport.response_cancelled.wait(2))
        worker.join(3)
        self.assertEqual(result[0].code, "connection_retired")
        self.assertEqual(self.transport.sent, 1)

    def test_caller_stop_interrupts_reads_without_retiring_connection(self):
        binding = self.auth()
        stopped = threading.Event()
        self.transport.response_block = True

        def send():
            with self.connection.responses(binding, BODY, lambda: None,
                                           deadline=time.monotonic() + 3, cancelled=stopped) as events:
                return list(events)

        worker, result = self.start(send)
        self.assertTrue(self.transport.response_started.wait(2))
        stopped.set()
        self.assertTrue(self.transport.response_cancelled.wait(2))
        worker.join(3)
        self.assertEqual(result[0].code, "openai_operation_cancelled")
        self.connection.require_active(binding)
        self.assertEqual(self.transport.sent, 1)

    def test_expired_deadline_and_preset_stop_neither_refresh_nor_spend(self):
        binding = self.auth()
        self.now += 3590
        calls = self.transport.calls.copy()
        stop = threading.Event()
        stop.set()

        def send(**options):
            with self.connection.responses(binding, BODY, lambda: self.fail("spent"), **options):
                self.fail("sent")

        self.assert_code("openai_operation_cancelled", lambda: send(cancelled=stop))
        self.assert_code("openai_operation_timed_out", lambda: send(deadline=time.monotonic() - 1))
        self.assertEqual(calls, self.transport.calls)

    def test_rejects_symlink_and_nonprivate_snapshot(self):
        self.auth()
        snapshot = self.state / "state.json"
        os.chmod(snapshot, 0o644)
        self.assert_code("untrusted_connection_file", self.connection.status)
        os.chmod(snapshot, 0o600)
        other = snapshot.with_name("renamed")
        snapshot.rename(other)
        snapshot.symlink_to(other.name)
        with self.assertRaises(ConnectionError):
            self.connection.status()
        data = json.loads(other.read_bytes())
        self.assertEqual(data["tokens"]["access"], "test-access")


    def edit(self, change):
        with self.connection._store.locked() as directory:
            record = self.connection._store.read(directory)
            change(record)
            self.connection._store.write(directory, record)

    def test_identity_and_key_failures_stop_the_exchange(self):
        real = self.transport.json

        def unavailable_keys(host, path, **options):
            status, value = real(host, path, **options)
            return (503, value) if (host, path) == (AUTH_HOST, JWKS) else (status, value)

        with patch.object(self.transport, "json", side_effect=unavailable_keys):
            self.assert_code("openai_keys_unavailable", self.auth)
        self.transport.tokens = {**self.transport.tokens, "id_token": ""}
        self.assert_code("invalid_openai_identity", self.auth)
        self.assertEqual(self.connection.status(), "disconnected")

    def test_a_consumed_declined_or_foreign_callback_is_refused(self):
        with self.connection._store.locked(create=True) as directory:
            self.connection._store.write(directory, {"pending": {"expires": self.now + 60}})
        consume = self.connection._consume_callback
        cases = (
            ("denied", None, CLIENT, "openai_consent_declined"),
            ("ok", None, None, "invalid_openai_callback"),
            ("ok", "not a client", None, "invalid_openai_callback"),
        )
        for kind, returned, client, code in cases:
            with self.subTest(kind=kind, returned=returned):
                self.edit(lambda record: record["pending"].pop("consumed", None))
                self.assert_code(code, lambda: consume(contextlib.nullcontext, lambda record: None, kind, returned,
                                                       client))
        # A refused callback never persists its claim, so only a recorded one is a replay.
        self.edit(lambda record: record["pending"].update(consumed=True))
        self.assert_code("invalid_openai_callback", lambda: consume(
            contextlib.nullcontext, lambda record: None, "ok", CLIENT, CLIENT))

    def test_a_reconnect_after_missing_scope_asks_for_consent_again(self):
        binding = self.auth()
        self.assertTrue(self.connection.disconnect())
        self.edit(lambda record: record.update(scope_missing=True))
        self.auth()
        self.assertEqual(parse_qs(self.browser.last.query)["prompt"], ["consent"])
        self.assertNotEqual(self.connection.binding(), binding)

    def test_an_abandoned_send_before_reconnect_is_remembered_as_unconfirmed(self):
        self.auth()
        self.assertTrue(self.connection.disconnect())
        self.edit(lambda record: record.update(pending={"expires": self.now - 1, "may_have_sent": True}))
        self.auth()
        self.assertTrue(self.connection.revocation_unconfirmed())

    def test_registration_evidence_belongs_to_one_profile_and_host(self):
        self.auth()
        record = self.connection._store
        with record.locked() as directory:
            profile, host = (record.read(directory)[key] for key in ("profile", "host_id"))
        self.assert_code("connection_retired", lambda: self.connection._observe_registration("other", host))
        self.connection._observe_registration(profile, host)
        self.connection._observe_registration(profile, host)

    def test_refresh_retries_are_deferred_and_expired_slots_released(self):
        binding = self.auth()
        self.now += 3590
        self.edit(lambda record: record.update(refresh_retry_after=self.now + 60))
        self.assertEqual(self.connection.models(binding), (MODEL,))
        self.now += 20
        self.assert_code("openai_refresh_deferred", lambda: self.connection.models(binding))
        self.edit(lambda record: (record.pop("refresh_retry_after"),
                                  record.update(refresh_pending={"ticket": "other", "until": self.now - 1})))
        self.assertEqual(self.connection.models(binding), (MODEL,))
        self.assertEqual(self.transport.calls[-2][2]["grant_type"], ["refresh_token"])

    def test_a_refresh_that_repeats_its_token_or_loses_the_scope_is_refused(self):
        binding = self.auth()
        self.now += 3590
        self.transport.refresh_outcome = (200, {**self.transport.next_tokens,
                                                "refresh_token": self.transport.tokens["refresh_token"]})
        self.assert_code("invalid_openai_token_response", lambda: self.connection.models(binding))
        # The refresh may have reached the provider, so the tokens are gone; connect again.
        self.assertEqual(self.connection.status(), "disconnected")
        self.connection.disconnect()
        binding = self.auth()
        self.now += 3590
        self.transport.refresh_outcome = (200, {**self.transport.next_tokens, "scope": "openid"})
        self.assert_code("chatgpt_plan_scope_missing", lambda: self.connection.models(binding))
        with self.connection._store.locked() as directory:
            self.assertTrue(self.connection._store.read(directory).get("scope_missing"))

    def test_a_refresh_held_by_another_caller_is_awaited_until_cancelled(self):
        binding = self.auth()
        self.now += 3590
        self.edit(lambda record: record.update(refresh_pending={"ticket": "other", "until": self.now + 60}))
        cancelled = threading.Event()
        threading.Timer(0.2, cancelled.set).start()
        with self.assertRaises(ConnectionError):
            self.connection.models(binding, cancelled=cancelled)
        self.assertTrue(cancelled.is_set())

    def test_a_pending_refresh_without_cancellation_is_rechecked_after_waiting(self):
        binding = self.auth()
        expires = self.now + 60
        self.edit(lambda record: record.update(refresh_pending={"ticket": "other", "until": expires}))
        prior_calls = len(self.transport.calls)
        original_sleep = time.sleep

        def expire_pending(_pause):
            self.assertIs(time.sleep, original_sleep)
            self.now = expires

        with patch("oc_openai.connection.time", wraps=time) as clock:
            clock.sleep.side_effect = expire_pending
            self.assertEqual(self.connection.models(binding), (MODEL,))

        clock.sleep.assert_called_once_with(POLL_SECONDS)
        self.assertEqual([call[1] for call in self.transport.calls[prior_calls:]], [MODELS])

    def test_a_catalog_without_a_model_list_is_refused(self):
        binding = self.auth()
        self.transport.models_outcome = (200, {"models": "none"})
        self.assert_code("invalid_openai_models", lambda: self.connection.models(binding))

    def test_streamed_requests_need_the_catalog_model_and_pass_media_observation(self):
        binding = self.auth()
        seen = []
        real = self.transport.responses

        @contextlib.contextmanager
        def responses(body, bearer, cancellation, dispatch, **options):
            seen.append(sorted(options))
            with real(body, bearer, cancellation, dispatch) as events:
                yield events

        with patch.object(self.transport, "responses", responses):
            with self.connection.responses(binding, BODY, lambda: None, observe_media=print) as events:
                list(events)
            from oc_openai.responses import INTERACTIVE_STREAM_LIMITS

            self.transport.models_outcome = (200, {"models": [{"slug": "other", "visibility": "list"}]})
            self.assert_code("openai_model_unavailable", lambda: self.connection.interactive_responses(
                binding, BODY, limits=INTERACTIVE_STREAM_LIMITS).__enter__())
            self.transport.models_outcome = None
            body = {key: BODY[key] for key in ("model", "input", "store", "stream")}
            with self.connection.canary_responses(binding, body, authorization=contextlib.nullcontext,
                                                  before_write=lambda: None) as events:
                list(events)
        self.assertEqual(seen[0], ["observe_media"])

    def test_disconnect_refuses_while_retiring_and_revocation_needs_a_valid_endpoint(self):
        from oc_openai.connection import Retirement

        self.auth()
        retirement = self.connection.begin_disconnect()
        self.assert_code("openai_disconnect_in_progress", self.connection.begin_disconnect)
        real = self.transport.json
        cases = (
            lambda host, path, **o: (500, {}) if path == DISCOVERY else real(host, path, **o),
            lambda host, path, **o: (200, {"issuer": "https://auth.openai.com",
                                           "revocation_endpoint": "https://elsewhere.invalid/revoke"})
            if path == DISCOVERY else real(host, path, **o),
            lambda host, path, **o: (_ for _ in ()).throw(ConnectionError("provider_network_error")),
        )
        for index, behaviour in enumerate(cases):
            # Each attempt clears the retiring mark in its cleanup, so restore it for the next case.
            self.edit(lambda record: record.update(retiring=self.now + 60))
            with self.subTest(case=index), patch.object(self.transport, "json", side_effect=behaviour):
                self.assertFalse(self.connection.finish_disconnect(Retirement(
                    retirement.generation, retirement.client, retirement.refresh, False)))
        self.now += 10_000
        self.assertFalse(self.connection.finish_disconnect(Retirement("stale", CLIENT, "refresh", False)))

    def test_a_dispatch_is_used_once_and_never_after_a_possible_send(self):
        binding = self.auth()
        from oc_openai.responses import Cancellation

        cancellation = Cancellation(time.monotonic() + 5)
        dispatch = self.connection._dispatch(lambda record: None, cancellation, before_send=lambda: None)
        dispatch(lambda: None)
        self.assert_code("openai_dispatch_already_attempted", lambda: dispatch(lambda: None))
        self.edit(lambda record: record.update(refresh_pending={"ticket": "t", "until": self.now + 60,
                                                                "may_have_sent": True}))
        journaled = self.connection._dispatch(lambda record: None, cancellation, journal="refresh_pending")
        writes = []
        self.assert_code("openai_dispatch_already_attempted", lambda: journaled(lambda: writes.append(1)))
        self.assertEqual(writes, [])
        del binding

    def test_only_an_unavailable_host_browser_falls_back_to_the_link(self):
        from oc_openai.responses import Cancellation

        cancellation = Cancellation(time.monotonic() + 5)
        for code, fallback in (("host_browser_unavailable", True), ("host_browser_placement_unavailable", False)):
            with self.subTest(code=code):
                self.connection._browser = unittest.mock.Mock(side_effect=ConnectionError(code))
                if fallback:
                    self.assertFalse(self.connection._try_browser("file:///target", cancellation))
                else:
                    self.assert_code(code, lambda: self.connection._try_browser("file:///target", cancellation))

    def test_operations_of_one_generation_are_tracked_until_the_last_ends(self):
        binding = self.auth()
        check = self.connection._current(binding)
        with self.connection._operation(binding.generation, check):
            with self.connection._operation(binding.generation, check):
                self.assertEqual(len(self.connection._running[binding.generation]), 2)
            self.assertEqual(len(self.connection._running[binding.generation]), 1)
        self.assertNotIn(binding.generation, self.connection._running)

    def test_a_scope_missing_connect_without_a_refresh_token_is_not_marked_unconfirmed(self):
        self.transport.tokens = {key: value for key, value in self.transport.tokens.items()
                                 if key != "refresh_token"} | {"scope": "openid"}
        self.assert_code("chatgpt_plan_scope_missing", self.auth)
        self.assertFalse(self.connection.revocation_unconfirmed())

    def test_refresh_failures_before_or_after_a_send_settle_the_slot(self):
        binding = self.auth()
        self.now += 3590
        real = self.transport.json

        def unsent(host, path, **options):
            if (host, path) == (AUTH_HOST, TOKEN):
                raise ConnectionError("provider_network_error")
            return real(host, path, **options)

        with patch.object(self.transport, "json", side_effect=unsent):
            self.assert_code("provider_network_error", lambda: self.connection.models(binding))
        self.assertEqual(self.connection.status(), "connected")
        self.transport.refresh_outcome = (500, {"error": "server_error"})
        self.assert_code("openai_refresh_failed", lambda: self.connection.models(binding))
        self.assertEqual(self.connection.status(), "disconnected")

    def test_an_interactive_turn_can_leave_media_inspection_off(self):
        from oc_openai.responses import INTERACTIVE_STREAM_LIMITS

        binding = self.auth()
        seen = []
        real = self.transport.responses

        @contextlib.contextmanager
        def responses(body, bearer, cancellation, dispatch, **options):
            seen.append(options.get("inspect_media"))
            with real(body, bearer, cancellation, dispatch) as events:
                yield events

        with patch.object(self.transport, "responses", responses):
            with self.connection.interactive_responses(binding, BODY, limits=INTERACTIVE_STREAM_LIMITS,
                                                       inspect_media=False) as events:
                list(events)
        self.assertEqual(seen, [None])

    def test_no_retirement_proof_without_a_physical_host(self):
        with self.connection._store.locked(create=True) as directory:
            self.connection._store.write(directory, {"worker_lease": {"root": "oc-i4a-abcdefgh"}})
        connection = Connection(self.state, transport=self.transport, verifier=self.verifier,
                                browser=self.browser, clock=lambda: self.now, host_probe=lambda: "not a host")
        with patch("oc_openai.connection.WorkerLease.parse", side_effect=lambda value: value):
            self.assertIsNone(connection.physical_host_for_retirement())

    def test_models_with_metadata_preserves_id_only_capture_and_require_active_retries_busy(self):
        from oc_openai.responses import Cancellation

        binding = self.auth()
        models_payload = {
            "models": [
                {
                    "slug": "gpt-6-luna",
                    "visibility": "list",
                    "context_window": 1_050_000,
                    "input_modalities": ["text", "image"],
                    "supported_reasoning_levels": [{"effort": "low"}, {"effort": "max"}, {"effort": "bogus"}],
                },
                {"slug": "hidden-model", "visibility": "hide"},
            ]
        }
        captured = []

        class _Capture:
            def begin_dispatch(self):
                return None

            def wrote(self, _count):
                return None

            def complete(self, models, _clock, _cancellation):
                captured.append(models)

        orig_json = self.transport.json

        def custom_json(host, path, **kwargs):
            if path == "/v1/models":
                kwargs["dispatch"](lambda: 1)
                return 200, models_payload
            return orig_json(host, path, **kwargs)

        with patch.object(self.transport, "json", side_effect=custom_json):
            slugs, metadata = self.connection.models_with_metadata(binding, catalog_capture=_Capture())
        self.assertEqual(slugs, ("gpt-6-luna",))
        self.assertEqual(captured, [("gpt-6-luna",)])
        self.assertEqual(metadata["gpt-6-luna"].context, 1_050_000)
        self.assertEqual(metadata["gpt-6-luna"].reasoning_efforts, ("low", "max"))

        # _require_active_retry retries transient connection_storage_busy and immediately fails closed on retirement.
        calls = {"n": 0}
        orig_req = self.connection.require_active

        def flaky_req(b):
            calls["n"] += 1
            if calls["n"] < 3:
                raise ConnectionError("connection_storage_busy")
            return orig_req(b)

        with patch.object(self.connection, "require_active", side_effect=flaky_req):
            self.connection._require_active_retry(binding, Cancellation(time.monotonic() + 5))
        self.assertEqual(calls["n"], 3)

        with patch.object(
            self.connection, "require_active", side_effect=ConnectionError("connection_retired")
        ):
            with self.assertRaisesRegex(ConnectionError, "connection_retired"):
                self.connection._require_active_retry(binding, Cancellation(time.monotonic() + 5))


class _Jwt:
    """A stand-in PyJWT module: it answers from the test's header and claims, and verifies nothing."""

    class PyJWTError(Exception):
        pass

    def __init__(self, header, claims, *, key_size=2048, has_crypto=True):
        import types

        self.header, self.claims = header, claims
        size = key_size
        algorithms = types.SimpleNamespace(
            has_crypto=has_crypto,
            RSAAlgorithm=types.SimpleNamespace(from_jwk=lambda jwk: types.SimpleNamespace(key_size=size)),
        )
        self.algorithms = algorithms

    def get_unverified_header(self, token):
        return dict(self.header)

    def decode(self, token, key, **options):
        if isinstance(self.claims, Exception):
            raise self.claims
        return dict(self.claims)

    @contextlib.contextmanager
    def installed(self):
        with patch.dict("sys.modules", {"jwt": self, "jwt.algorithms": self.algorithms}):
            yield


class IdentityVerifierChecksTests(unittest.TestCase):
    """The checks around signature verification, which run without PyJWT installed."""

    header = {"alg": "RS256", "kid": "key-1"}
    keys = {"keys": [{"kid": "key-1", "kty": "RSA"}]}
    claims = {"sub": "subject", "aud": CLIENT, "nonce": "nonce", "exp": 2, "iat": 1}

    def verify(self, jwt, keys=None):
        from oc_openai.connection import IDTokenVerifier

        with jwt.installed():
            return IDTokenVerifier().verify("token", self.keys if keys is None else keys, CLIENT, "nonce")

    def test_only_one_exact_rsa_key_and_exact_claims_identify_the_account(self):
        self.assertEqual(self.verify(_Jwt(self.header, self.claims)), "subject")
        self.assertEqual(self.verify(_Jwt(self.header, {**self.claims, "aud": [CLIENT]})), "subject")
        key = self.keys["keys"][0]
        cases = (
            (_Jwt({**self.header, "alg": "HS256"}, self.claims), None),
            (_Jwt({**self.header, "kid": "bad kid"}, self.claims), None),
            (_Jwt({**self.header, "crit": ["x"]}, self.claims), None),
            (_Jwt(self.header, self.claims), {"keys": "none"}),
            (_Jwt(self.header, self.claims), {"keys": [key] * 65}),
            (_Jwt(self.header, self.claims), {"keys": [key, key]}),
            (_Jwt(self.header, self.claims), {"keys": [{**key, "kty": "EC"}]}),
            (_Jwt(self.header, self.claims), {"keys": [{**key, "use": "enc"}]}),
            (_Jwt(self.header, self.claims, key_size=1024), None),
            (_Jwt(self.header, {**self.claims, "aud": "other"}), None),
            (_Jwt(self.header, {**self.claims, "nonce": "other"}), None),
            (_Jwt(self.header, {**self.claims, "exp": 2.5}), None),
            (_Jwt(self.header, {**self.claims, "azp": "other"}), None),
            (_Jwt(self.header, {**self.claims, "sub": ""}), None),
            (_Jwt(self.header, _Jwt.PyJWTError("bad signature")), None),
        )
        for index, (jwt, keys) in enumerate(cases):
            with self.subTest(case=index):
                with self.assertRaises(ConnectionError) as caught:
                    self.verify(jwt, keys)
                self.assertEqual(caught.exception.code, "invalid_openai_identity")

    def test_a_library_without_rsa_support_is_a_missing_prerequisite(self):
        from oc_openai.connection import IDTokenVerifier

        with _Jwt(self.header, self.claims, has_crypto=False).installed():
            with self.assertRaises(ConnectionError) as caught:
                IDTokenVerifier().preflight()
        self.assertEqual(caught.exception.code, "openai_jose_prerequisite_missing")
        with patch.dict("sys.modules", {"jwt": None}):
            with self.assertRaises(ConnectionError):
                IDTokenVerifier().preflight()


class CallbackHandlerTests(unittest.TestCase):
    def handler(self, path, *, host=None, server=None):
        import email
        import io
        from oc_openai import connection

        handler = connection._Callback.__new__(connection._Callback)
        server = server or type("Server", (), {"server_port": 4242, "state": "s" * 43, "result": None,
                                               "failure": None, "observe_registration": None})()
        handler.server = server
        handler.path = path
        handler.headers = email.message_from_string(f"Host: {host or '127.0.0.1:4242'}\n\n")
        handler.request_version = "HTTP/1.1"
        handler.requestline = f"GET {path} HTTP/1.1"
        handler.command = "GET"
        handler.client_address = ("127.0.0.1", 1)
        handler.wfile = io.BytesIO()
        return handler, server

    def test_the_callback_result_must_be_exactly_one_consent_answer(self):
        from oc_openai.connection import CALLBACK

        state = "s" * 43
        handler, server = self.handler("/")
        cases = (
            (f"{CALLBACK}?state={state}&error=access_denied", ("denied", None, None)),
            (f"{CALLBACK}?state={state}&code=abc&client_id={CLIENT}", ("ok", "abc", CLIENT)),
        )
        for path, expected in cases:
            with self.subTest(path=path):
                handler.path = path
                self.assertEqual(handler._parse_callback_result(server, "127.0.0.1:4242"), expected)
        for path in (f"{CALLBACK}?state={state}&error=" + "x" * 129, f"{CALLBACK}?state={state}&code=" + "x" * 4097,
                     f"{CALLBACK}?state={state}&code=a%20b"):
            with self.subTest(path=path[:60]), self.assertRaises(ValueError):
                handler.path = path
                handler._parse_callback_result(server, "127.0.0.1:4242")

    def test_a_second_callback_or_an_unregistered_client_is_refused(self):
        from oc_openai.connection import CALLBACK

        state = "s" * 43
        handler, server = self.handler(f"{CALLBACK}?state={state}&code=abc&client_id={CLIENT}")
        server.result = ("ok", "first", CLIENT)
        handler.do_GET()
        self.assertIn(b" 400 ", handler.wfile.getvalue().split(b"\r\n", 1)[0])
        self.assertEqual(server.result, ("ok", "first", CLIENT))
        observed = []
        handler, server = self.handler(f"{CALLBACK}?state={state}&code=abc&client_id=not-a-client")
        server.observe_registration = lambda: observed.append(1)
        handler.do_GET()
        self.assertIn(b" 400 ", handler.wfile.getvalue().split(b"\r\n", 1)[0])
        self.assertEqual((observed, server.result), ([], None))

    def test_the_callback_server_closes_a_client_it_cannot_attach(self):
        import socket
        from oc_openai import connection

        class Refusing:
            def attach(self, sock):
                raise ConnectionError("openai_operation_cancelled")

            def close(self):
                pass

        server = connection._CallbackServer(("127.0.0.1", 0), connection._Callback)
        self.addCleanup(server.server_close)
        server.cancellation = Refusing()
        client = socket.create_connection(server.server_address)
        self.addCleanup(client.close)
        with self.assertRaises(ConnectionError):
            server.get_request()
        client.settimeout(2)
        self.assertEqual(client.recv(1), b"")
        self.assertIsNone(server.handle_error(None, None))


class HostBrowserTests(unittest.TestCase):
    def test_the_host_browser_runs_only_from_the_users_private_runtime(self):
        import stat as stat_module
        from oc_openai import connection

        uid = os.getuid()

        def fake_stat(directory_mode, bus_mode, owner=uid):
            def stat(path, follow_symlinks=True):
                mode = bus_mode if path.endswith("/bus") else directory_mode
                return os.stat_result((mode, 0, 0, 1, owner, 0, 0, 0, 0, 0))
            return stat

        good = fake_stat(stat_module.S_IFDIR | 0o700, stat_module.S_IFSOCK | 0o600)
        with patch.object(connection.os, "stat", good):
            self.assertEqual(connection._check_browser_placement()[0], f"/run/user/{uid}")
        for stat in (fake_stat(stat_module.S_IFDIR | 0o750, stat_module.S_IFSOCK | 0o600),
                     fake_stat(stat_module.S_IFDIR | 0o700, stat_module.S_IFREG | 0o600),
                     fake_stat(stat_module.S_IFDIR | 0o700, stat_module.S_IFSOCK | 0o600, owner=uid + 1)):
            with self.subTest(stat=stat), patch.object(connection.os, "stat", stat):
                with self.assertRaises(ConnectionError) as caught:
                    connection._check_browser_placement()
                self.assertEqual(caught.exception.code, "host_browser_placement_unavailable")
        with patch.object(connection.os, "stat", side_effect=FileNotFoundError), self.assertRaises(ConnectionError):
            connection._check_browser_placement()
        placement = ("/run/user/1", "/run/host/run/user/1", "/run/host/run/user/1/bus")
        with patch.object(connection, "_check_browser_placement", return_value=placement), \
                patch.object(connection.subprocess, "Popen") as popen:
            connection._open_host_browser("file:///state/browser.html")
            argv = popen.call_args.args[0]
            self.assertEqual(argv[-2:], ["/usr/bin/xdg-open", "file:///state/browser.html"])
            popen.side_effect = OSError("no host-spawn")
            with self.assertRaises(ConnectionError) as caught:
                connection._open_host_browser("file:///state/browser.html")
            self.assertEqual(caught.exception.code, "host_browser_unavailable")


class ConnectionRecordTests(unittest.TestCase):
    def setUp(self):
        home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)
        self.tmp = self.enterContext(tempfile.TemporaryDirectory(prefix="oc-siwc-edge-", dir=home))
        self.state = Path(self.tmp) / "local"
        self.transport = FixtureTransport()
        self.browser = FixtureBrowser()
        self.now = 1_000_000
        self.connection = Connection(self.state, transport=self.transport, verifier=FixtureVerifier(),
                                     browser=self.browser, clock=lambda: self.now)

    def store(self, record):
        with self.connection._store.locked(create=True) as directory:
            self.connection._store.write(directory, record)

    def stored(self):
        with self.connection._store.locked() as directory:
            return self.connection._store.read(directory)

    def assert_code(self, code, callback):
        with self.assertRaises(ConnectionError) as caught:
            callback()
        self.assertEqual(caught.exception.code, code)

    def test_token_responses_need_the_plan_scope_and_bounded_fields(self):
        from oc_openai.connection import _parse_tokens

        valid = {"access_token": "a", "refresh_token": "r", "scope": DIRECT_SCOPE, "token_type": "bearer",
                 "expires_in": 60}
        self.assertEqual(_parse_tokens(valid, 0)["access"], "a")
        self.assertEqual(_parse_tokens({**valid, "earliest_refresh_at": 30}, 0)["earliest"], 30)
        for earliest in (61, -1, "30"):
            with self.subTest(earliest=earliest):
                self.assertIsNone(_parse_tokens({**valid, "earliest_refresh_at": earliest}, 0)["earliest"])
        self.assert_code("chatgpt_plan_scope_missing", lambda: _parse_tokens({**valid, "scope": "openid"}, 0))
        for change in ({"expires_in": 0}, {"token_type": "mac"}, {"scope": None}, {"access_token": ""}):
            with self.subTest(change=change):
                self.assert_code("invalid_openai_token_response", lambda: _parse_tokens({**valid, **change}, 0))

    def test_status_and_connect_refuse_while_another_attempt_is_live(self):
        self.store({"pending": {"expires": self.now + 30}, "profile": "p", "host_id": "h"})
        self.assertEqual(self.connection.status(), "connecting")
        self.assert_code("openai_connect_in_progress", self.connection.connect)
        self.store({"retiring": self.now + 30, "profile": "p", "host_id": "h"})
        self.assert_code("openai_disconnect_in_progress", self.connection.connect)
        self.store({"profile": "p", "host_id": "h", "generation": "g", "client": CLIENT,
                    "tokens": {"access": "a", "refresh": "r", "expiry": self.now + 3600}})
        self.assert_code("openai_already_connected", self.connection.connect)
        self.store({"profile": "p", "host_id": "urn:uuid:other"})
        self.assert_code("openai_account_mismatch", lambda: self.connection.connect(installation_host="urn:uuid:mine"))
        self.assertEqual(self.transport.calls, [])

    def test_a_registration_matches_only_its_own_identity(self):
        match = Connection._registration_matches_or_empty
        self.assertTrue(match({}, Binding("g", "p")))
        self.assertFalse(match({}, Binding("g", "p", CLIENT)))
        self.assertFalse(match({"profile": "other"}, Binding("g", "p")))
        self.assertFalse(match({"profile": "p", "client": "other"}, Binding("g", "p", CLIENT)))
        self.assertTrue(match({"profile": "p", "generation": "old"}, Binding("g", "p")))
        self.assertFalse(match({"profile": "p", "generation": "old", "tokens": {}}, Binding("g", "p")))

    def test_a_closed_release_gate_retains_the_session_lease(self):
        outcome = self.connection._commit_session_lease_removal(None, {}, {}, None, release_gate=lambda: False)
        self.assertEqual(outcome, ("retained_gate_closed", None))

    def test_an_absent_release_is_verified_only_for_an_empty_matching_store(self):
        verify = self.connection._verify_absent_session_release
        self.assertFalse(verify(Binding("g", "p"), "root"))
        self.store({"profile": "p", "generation": "g"})
        self.assertTrue(verify(Binding("g", "p"), "root"))
        self.assertFalse(verify(Binding("g", "p"), "root", before_publish=lambda: False))
        self.store({"profile": "p", "generation": "g", "worker_leases": {"root": {}}})
        self.assertFalse(verify(Binding("g", "p"), "root"))

    def test_fenced_writes_need_the_current_active_registration(self):
        action = unittest.mock.Mock(return_value="written")
        self.store({"profile": "p", "generation": "g", "client": CLIENT,
                    "tokens": {"access": "a", "refresh": "r", "expiry": self.now + 3600}})
        self.assertEqual(self.connection.fenced_write(Binding("g", "p", CLIENT), contextlib.nullcontext, action),
                         "written")
        self.assert_code("connection_retired", lambda: self.connection.fenced_write(
            Binding("h", "p", CLIENT), contextlib.nullcontext, action))
        action.assert_called_once_with()

    def test_a_response_request_outside_the_fixed_shape_is_refused_before_any_send(self):
        binding = Binding("g", "p", CLIENT)
        for body in ({**BODY, "store": True}, {**BODY, "model": "other"}, {**BODY, "tools": []}, []):
            with self.subTest(body=body):
                with self.assertRaises(ConnectionError):
                    with self.connection.responses(binding, body, lambda: None):
                        pass
        for deadline in (float("inf"), "soon"):
            with self.subTest(deadline=deadline):
                self.assert_code("invalid_openai_deadline", lambda: self.connection.responses(
                    binding, BODY, lambda: None, deadline=deadline).__enter__())
        from oc_openai.responses import INTERACTIVE_STREAM_LIMITS

        validate = Connection._validate_interactive_request
        for body, limits in (({**BODY, "model": ""}, INTERACTIVE_STREAM_LIMITS), (BODY, object())):
            with self.subTest(body=body, limits=limits):
                self.assert_code("invalid_responses_body", lambda: validate(body, limits, None))
        self.assert_code("invalid_openai_deadline", lambda: validate(BODY, INTERACTIVE_STREAM_LIMITS, float("nan")))
        self.assert_code("invalid_responses_body", lambda: self.connection.canary_responses(
            binding, {**BODY, "instructions": "x"}, authorization=contextlib.nullcontext,
            before_write=lambda: None).__enter__())
        self.assertEqual(self.transport.calls, [])

    def test_transient_and_sustained_storage_lock_contention_across_connection_profiles_and_backend(self):
        import fcntl
        import tempfile
        from pathlib import Path
        from oc_openai import connection as conn_mod
        from oc_openai.cli import Reason, RouteUnavailable
        from oc_openai.profile_backend import ProfileBackend
        from oc_openai.profiles import ProfileError, Profiles
        from oc_openai.responses import Cancellation

        with tempfile.TemporaryDirectory(dir=Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()) as td:
            root = Path(td).resolve()
            conn_state = root / "conn"
            conn = Connection(conn_state, transport=self.transport, verifier=FixtureVerifier(),
                              browser=self.browser, clock=lambda: self.now)
            with conn._store.locked(create=True) as directory:
                conn._store.write(directory, {"profile": "p", "generation": "g", "client": CLIENT,
                                              "tokens": {"access": "a", "refresh": "r", "expiry": self.now + 3600}})
            binding = Binding("g", "p", CLIENT)

            # 1. _require_active_retry recovers from brief lock busy, aborts immediately if revoked
            #    during the wait, and raises connection_storage_busy when storage stays locked past deadline.
            attempts = {"n": 0}
            real_require = conn.require_active

            def flaky_require(b):
                attempts["n"] += 1
                if attempts["n"] == 1:
                    raise ConnectionError("connection_storage_busy")
                return real_require(b)

            with unittest.mock.patch.object(conn, "require_active", side_effect=flaky_require):
                conn._require_active_retry(binding, cancellation=Cancellation(time.monotonic() + 30.0))
            self.assertEqual(attempts["n"], 2)

            revoked_cancel = Cancellation(time.monotonic() + 30.0)
            revoked_cancel.cancel(expired=False)
            with unittest.mock.patch.object(
                conn, "require_active", side_effect=ConnectionError("connection_storage_busy")
            ):
                self.assert_code(
                    "connection_retired",
                    lambda: conn._require_active_retry(binding, cancellation=revoked_cancel),
                )

            with unittest.mock.patch.object(
                conn, "require_active", side_effect=ConnectionError("connection_storage_busy")
            ), unittest.mock.patch.object(conn_mod, "TRANSIENT_LOCK_RETRY_SECONDS", 0.01):
                self.assert_code(
                    "connection_storage_busy",
                    lambda: conn._require_active_retry(binding, cancellation=Cancellation(time.monotonic() + 30.0)),
                )

            # 2. _monitor_poll_once tolerates transient storage lock busy for < TRANSIENT_LOCK_RETRY_SECONDS
            #    and cancels the active operation once continuous busy reaches TRANSIENT_LOCK_RETRY_SECONDS.
            cancel_obj = Cancellation(time.monotonic() + 30.0)
            with unittest.mock.patch.object(
                conn._store, "locked", side_effect=ConnectionError("connection_storage_busy")
            ):
                keep_going, started = conn._monitor_poll_once(lambda _rec: None, cancel_obj, None)
                self.assertTrue(keep_going)
                self.assertIsNotNone(started)
                self.assertFalse(cancel_obj.event.is_set())

                # Once continuous busy reaches the 5 s threshold, the watcher aborts the operation.
                expired_start = started - conn_mod.TRANSIENT_LOCK_RETRY_SECONDS - 0.1
                keep_going2, _ = conn._monitor_poll_once(lambda _rec: None, cancel_obj, expired_start)
                self.assertFalse(keep_going2)
                self.assertTrue(cancel_obj.event.is_set())

            # When contention clears before the 5 s threshold, busy_since resets cleanly.
            cancel_recover = Cancellation(time.monotonic() + 30.0)
            keep_ok, cleared = conn._monitor_poll_once(lambda _rec: None, cancel_recover, time.monotonic())
            self.assertTrue(keep_ok)
            self.assertIsNone(cleared)

            # 3. Profiles translates live LOCK_EX contention on profiles/.lock to profile_storage_busy,
            #    and ProfileBackend distinguishes transient profile_storage_busy from terminal storage errors.
            state_dir = root / "state"
            state_dir.mkdir(mode=0o700)
            pstore = Profiles(state_dir)
            # Initialize store directory and lock file by reading once while unlocked.
            self.assertIsNone(pstore.selected())
            lock_file = pstore._store.path / "state.lock"
            lock_file.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            lock_fd = os.open(lock_file, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                # Direct Profiles raises profile_storage_busy under live exclusive lock contention.
                with self.assertRaises(ProfileError) as pe:
                    pstore.selected()
                self.assertEqual(pe.exception.code, "profile_storage_busy")

                backend = ProfileBackend(state_dir, reviewed=True)
                # profile_connection maps profile_storage_busy -> RouteUnavailable(PROFILE_BUSY).
                with self.assertRaises(RouteUnavailable) as ru:
                    backend.profile_connection("work")
                self.assertEqual(ru.exception.reason, Reason.PROFILE_BUSY)
                # profile_valid and profile_fence propagate profile_storage_busy (not retired).
                with self.assertRaises(ProfileError) as pe_act:
                    backend.profile_valid("work", "ep1", directory=state_dir / "d", client_id=CLIENT)
                self.assertEqual(pe_act.exception.code, "profile_storage_busy")
                with self.assertRaises(ProfileError) as pe_fence:
                    with backend.profile_fence("work", "ep1", directory=state_dir / "d", client_id=CLIENT):
                        pass
                self.assertEqual(pe_fence.exception.code, "profile_storage_busy")
            finally:
                os.close(lock_fd)

            # Non-busy ProfileError (e.g. profile_storage_unavailable) propagates from active_connection and profile_connection.
            backend = ProfileBackend(state_dir, reviewed=True)
            with unittest.mock.patch.object(
                backend.profiles, "selected", side_effect=ProfileError("profile_storage_unavailable")
            ):
                with self.assertRaises(ProfileError) as pe_unavail:
                    backend.active_connection()
                self.assertEqual(pe_unavail.exception.code, "profile_storage_unavailable")
            with unittest.mock.patch.object(
                backend.profiles, "snapshot", side_effect=ProfileError("profile_storage_unavailable")
            ):
                with self.assertRaises(ProfileError) as pe_snap:
                    backend.profile_connection("work")
                self.assertEqual(pe_snap.exception.code, "profile_storage_unavailable")


if __name__ == "__main__":
    unittest.main()
