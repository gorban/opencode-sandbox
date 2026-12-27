"""Offline end-to-end test through plain `oc-sandbox` (config + SessionBroker + relay).

Only two things are fake:
  1. The provider's network end (`oc_openai.responses._connect` returning a local TLS 1.3 socketpair
     peer backed by an in-process synthetic OpenAI HTTPS server; no live network, no real credentials).
  2. The clock (`FakeClock` injected into `Connection(..., clock=...)`).

Nothing in parsing, relay framing, grant/lease fencing, ExposureLedger dispatch fencing,
SessionStreamProjector, ReasoningVault, OpenAISessionAdapter, plan_interactive_launch,
build_multi_provider_opencode_config, or validate_opencode_config is stubbed.

No Podman, no network, no real credentials, no production code edits.

Stock OpenCode request shape provenance:
  Recorded in repository (tests/e2e/stock_worker_tools_history.py, oc_openai/session_protocol.py):
    - HTTP/1.1 POST /v1/responses with Host, Authorization: Bearer, Content-Type: application/json,
      Accept: text/event-stream, Accept-Encoding: identity, Connection: close, Content-Length,
      plus allowed OpenCode/Stainless headers (x-opencode-session, x-opencode-client, user-agent).
    - JSON envelope keys: model, input, instructions, stream=True, store=False,
      prompt_cache_key="ses_...", include=["reasoning.encrypted_content"],
      max_output_tokens=16384, tools=[...].
    - Input item shapes:
      * user message: {"type":"message","role":"user","content":[{"type":"input_text","text":...}]}
      * assistant message echo: {"type":"message","id":...,"role":"assistant","status":"completed",
                                 "content":[{"type":"output_text","text":...}]}
      * function_call echo: {"type":"function_call","id":...,"call_id":...,"name":...,"arguments":...}
      * function_call_output: {"type":"function_call_output","call_id":...,"output":...}
      * reasoning items left out across turns (and vaulted handle echoed when replayed).
  Guessed (exact text not committed in repository, only digests/names are recorded):
    - Exact prose text of `instructions` (repository records only its SHA-256 digest).
    - Exact JSON schema descriptions inside `tools` entries (repository records tool names,
      SHA-256 digests, and parameter field names/types).
    - Exact values of optional `user-agent` and `x-opencode-client` headers.
"""

from __future__ import annotations

from contextlib import ExitStack, closing, suppress
from hashlib import sha256
from html.parser import HTMLParser
import http.client
import json
import os
from pathlib import Path
import pwd
import secrets
import shlex
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, unquote, urlencode, urlsplit

from oc_claude.t2c_session_adapter import ClaudeT2cSessionAdapter
from oc_google.session_adapter import GoogleSessionAdapter
from oc_openai import responses as openai_responses
from oc_openai import session_relay
from oc_openai.connection import Connection, DIRECT_SCOPE
from oc_openai.connection_job import PhysicalHost
from oc_openai.exposure import ExposureLedger
from oc_openai.managed import relay as managed_relay
from oc_openai.profile_backend import ProfileBackend
from oc_openai.responses import API_HOST, AUTH_HOST, DISCOVERY, JWKS, MODELS, RESPONSES, TOKEN
from oc_openai.session_broker import _budget_for_admitted_item, _make_launch_budget_coordinator
from oc_providers.catalog import (
    LaunchRefusedError,
    LaunchTerminal,
    build_multi_provider_opencode_config,
    plan_interactive_launch,
)
from oc_providers.config import LaunchDefaults, ProviderConfig
from oc_providers.contracts import (
    InstancePreflight,
    PersistedSelection,
    ProviderInstanceSpec,
    ProviderIntegrityError,
    ReadinessState,
    SelectionState,
)
from oc_providers.registry import UnqualifiedProviderAdapter, default_session_adapters
from tests.fixtures.seccomp_profile import account_home, guard_real_accounts, launcher_checkout

setUpModule = guard_real_accounts


# Exact pinned model slug used by tests/e2e/stock_worker_tools_protocol.py.
_MODEL = "gpt-6.2-sol"
_STOCK_SESSION_ID = "ses_MainE2EStock000001"
# GUESSED prose (repo stores only SHA-256 of pinned binary's instructions in stock_worker_tools_history.py).
_GUESSED_INSTRUCTIONS = (
    "You are OpenCode running inside /sandbox. Use workspace tools directly and answer concisely."
)
# GUESSED header values (header names are recorded in oc_openai/session_protocol.py:_ALLOWED_HEADERS).
_GUESSED_USER_AGENT = "opencode-stock-pinned/1.0"
_GUESSED_OPENCODE_CLIENT = "tui"

# GUESSED schema descriptions; names & parameter keys match tests/e2e/stock_worker_tools_history.py.
_STOCK_TOOLS = [
    {
        "type": "function",
        "name": "read",
        "description": "Read a file inside /sandbox.",
        "parameters": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "offset": {"type": "integer"},
                "limit": {"type": "integer"},
            },
            "required": ["path"],
        },
    },
    {
        "type": "function",
        "name": "patch",
        "description": "Apply a patch inside /sandbox.",
        "parameters": {
            "type": "object",
            "properties": {"patchText": {"type": "string"}},
            "required": ["patchText"],
        },
    },
    {
        "type": "function",
        "name": "shell",
        "description": "Run a shell command inside /sandbox.",
        "parameters": {
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "workdir": {"type": "string"},
                "timeout": {"type": "integer"},
                "background": {"type": "boolean"},
            },
            "required": ["command"],
        },
    },
]


class StrictHttpProtocolError(AssertionError):
    """Raised when the worker-facing HTTP/1.1 response violates strict framing or SSE rules."""


class FakeClock:
    """Deterministic fake wall clock for Connection token issuance and expiry."""

    def __init__(self, initial: float = 1_760_000_000.0) -> None:
        self._now = initial
        self._lock = threading.Lock()

    def time(self) -> float:
        with self._lock:
            return self._now

    def advance(self, seconds: float) -> float:
        with self._lock:
            self._now += seconds
            return self._now


class _SyntheticIDTokenVerifier:
    """Offline OIDC verifier used only during initial ProfileBackend.connect() fixture setup."""

    def __init__(self, subjects: dict[str, str] | None = None) -> None:
        self._subjects = dict(subjects or {"synthetic-id-token": "synthetic-sub-work"})

    def preflight(self) -> None:
        return None

    def verify(self, token: str, keys: dict, client: str, nonce: str) -> str:
        assert token in self._subjects, f"Unexpected synthetic id_token: {token!r}"
        assert isinstance(keys, dict) and keys.get("keys")
        assert client and nonce
        return self._subjects[token]


class _SyntheticOAuthBrowser:
    """Drives the local OAuth callback server during ProfileBackend.connect() without a browser."""

    def __init__(self, client_id: str | list[str]) -> None:
        self._client_ids = [client_id] if isinstance(client_id, str) else list(client_id)
        self._index = 0
        self._lock = threading.Lock()
        self.error: BaseException | None = None
        self._threads: list[threading.Thread] = []

    def _next_client_id(self) -> str:
        with self._lock:
            idx = min(self._index, len(self._client_ids) - 1)
            value = self._client_ids[idx]
            self._index += 1
            return value

    def __call__(self, url: str) -> None:
        cid = self._next_client_id()
        thread = threading.Thread(target=self._run, args=(url, cid), daemon=True)
        self._threads.append(thread)
        thread.start()

    def join(self) -> None:
        for thread in self._threads:
            thread.join(timeout=5.0)
            assert not thread.is_alive(), "OAuth callback helper thread did not exit"
        self._threads.clear()
        if self.error is not None:
            raise self.error

    def _run(self, url: str, client_id: str) -> None:
        try:
            target = urlsplit(url)
            if target.scheme == "file":
                class _Meta(HTMLParser):
                    def __init__(self) -> None:
                        super().__init__()
                        self.fields: list[dict[str, str | None]] = []

                    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                        if tag == "meta":
                            self.fields.append(dict(attrs))

                meta = _Meta()
                meta.feed(Path(unquote(target.path)).read_text(encoding="utf-8"))
                refresh = next(
                    item["content"] for item in meta.fields if item.get("http-equiv") == "refresh"
                )
                assert refresh is not None
                target = urlsplit(refresh.removeprefix("0;url="))
            if target.scheme == "http" and target.hostname == "127.0.0.1":
                with closing(http.client.HTTPConnection(target.hostname, target.port, timeout=3.0)) as conn:
                    conn.request("GET", target.path + (f"?{target.query}" if target.query else ""))
                    resp = conn.getresponse()
                    body = resp.read()
                    assert resp.status in (302, 303), f"Unexpected browser-start status {resp.status}: {body!r}"
                    location = resp.getheader("Location")
                assert location, "Missing Location header from browser-start"
                target = urlsplit(location)
            params = parse_qs(target.query)
            redirect = urlsplit(params["redirect_uri"][0])
            query = urlencode({
                "state": params["state"][0],
                "code": "synthetic-auth-code",
                "client_id": client_id,
            })
            with closing(http.client.HTTPConnection(redirect.hostname, redirect.port, timeout=3.0)) as conn:
                conn.request("GET", f"{redirect.path}?{query}")
                cb = conn.getresponse()
                cb_body = cb.read()
                cb_loc = cb.getheader("Location")
                assert cb.status == 303, f"Unexpected callback status {cb.status}: {cb_body!r}"
                assert cb_loc == "/auth/received", f"Unexpected callback redirect: {cb_loc!r}"
            with closing(http.client.HTTPConnection(redirect.hostname, redirect.port, timeout=3.0)) as conn:
                conn.request("GET", cb_loc)
                page = conn.getresponse()
                page_body = page.read()
                assert page.status == 200, f"Unexpected result page status {page.status}: {page_body!r}"
        except BaseException as exc:
            self.error = exc


def _generate_local_tls_contexts(cert_dir: Path) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """Generate an ephemeral self-signed ECDSA P-384 cert for local TLS 1.3 socketpairs."""
    cert_path = cert_dir / "provider.crt"
    key_path = cert_dir / "provider.key"
    cmd = [
        "openssl", "req", "-x509", "-newkey", "ec",
        "-pkeyopt", "ec_paramgen_curve:secp384r1",
        "-keyout", str(key_path),
        "-out", str(cert_path),
        "-days", "1",
        "-nodes",
        "-subj", f"/CN={API_HOST}",
        "-addext", f"subjectAltName=DNS:{API_HOST},DNS:{AUTH_HOST}",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"openssl failed: {proc.stderr}")
    os.chmod(key_path, 0o600)
    os.chmod(cert_path, 0o600)

    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    server_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    client_ctx.load_verify_locations(cafile=str(cert_path))
    return server_ctx, client_ctx


def _chunked(data: bytes) -> bytes:
    if not data:
        return b"0\r\n\r\n"
    return f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n0\r\n\r\n"


def _sse_bytes(events: list[dict]) -> bytes:
    parts = []
    for event in events:
        kind = event["type"]
        payload = json.dumps(event, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        parts.append(f"event: {kind}\ndata: ".encode("ascii") + payload + b"\n\n")
    return b"".join(parts)


class FakeOpenAINetworkEnd:
    """In-process TLS 1.3 fake network peer for auth.openai.com and api.openai.com.

    This is the ONLY network fake: real OpenAITransport builds HTTP/1.1 bytes, sends them
    over a real TLS 1.3 SSLSocket, reads and validates the HTTP/1.1 + SSE response, and
    verifies clean TLS close_notify.
    """

    def __init__(
        self,
        cert_dir: Path,
        responses_handler,
        *,
        token_responses: list[dict[str, object]] | None = None,
    ) -> None:
        self._server_ctx, self._client_ctx = _generate_local_tls_contexts(cert_dir)
        self._responses_handler = responses_handler
        self._token_responses = list(token_responses) if token_responses is not None else [
            {
                "id_token": "synthetic-id-token",
                "access_token": "synthetic-access-token",
                "refresh_token": "synthetic-refresh-token",
                "token_type": "Bearer",
                "expires_in": 3600,
                "scope": DIRECT_SCOPE,
            }
        ]
        self._token_index = 0
        self._lock = threading.Lock()
        self._threads: list[threading.Thread] = []
        self.models_calls: list[dict] = []
        self.responses_calls: list[dict] = []
        self.auth_calls: list[tuple[str, str]] = []
        self.server_errors: list[BaseException] = []

    def connect(self, host: str, cancellation) -> ssl.SSLSocket:
        """Replacement for `oc_openai.responses._connect` returning a real TLS 1.3 SSLSocket."""
        cancellation.check()
        client_raw, server_raw = socket.socketpair()
        server_ready = threading.Event()
        thread = threading.Thread(
            target=self._serve_one,
            args=(host, server_raw, server_ready),
            daemon=True,
        )
        with self._lock:
            self._threads.append(thread)
        thread.start()
        client_tls: ssl.SSLSocket | None = None
        try:
            cancellation.attach(client_raw)
            client_raw.settimeout(5.0)
            client_tls = self._client_ctx.wrap_socket(
                client_raw,
                server_hostname=host,
                do_handshake_on_connect=False,
                suppress_ragged_eofs=False,
            )
            cancellation.attach(client_tls)
            client_tls.do_handshake()
            return client_tls
        except BaseException:
            with suppress(OSError):
                (client_tls if client_tls is not None else client_raw).close()
            raise

    def join_all(self) -> None:
        with self._lock:
            threads = list(self._threads)
            self._threads.clear()
        for thread in threads:
            thread.join(timeout=5.0)
            assert not thread.is_alive(), "Fake provider server thread did not exit"
        if self.server_errors:
            raise self.server_errors[0]

    @staticmethod
    def _read_http_request(tls: ssl.SSLSocket) -> tuple[str, str, dict[str, str], bytes]:
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = tls.recv(4096)
            if not chunk:
                raise EOFError("Client closed before request headers")
            buf.extend(chunk)
        head, _, rest = bytes(buf).partition(b"\r\n\r\n")
        lines = head.decode("ascii").split("\r\n")
        method, path, version = lines[0].split(" ")
        assert version == "HTTP/1.1"
        headers: dict[str, str] = {}
        for line in lines[1:]:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
        length = int(headers.get("content-length", "0"))
        body = bytearray(rest)
        while len(body) < length:
            chunk = tls.recv(length - len(body))
            if not chunk:
                raise EOFError("Client closed before request body")
            body.extend(chunk)
        return method, path, headers, bytes(body[:length])

    @staticmethod
    def _json_response(payload: dict) -> bytes:
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        return (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/json\r\n"
            b"Connection: close\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
            + body
        )

    @staticmethod
    def _sse_response(events: list[dict]) -> bytes:
        raw_sse = _sse_bytes(events)
        return (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/event-stream\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Connection: close\r\n\r\n"
            + _chunked(raw_sse)
        )

    def _serve_one(self, host: str, server_raw: socket.socket, server_ready: threading.Event) -> None:
        server_ready.set()
        try:
            server_raw.settimeout(5.0)
            with server_raw, self._server_ctx.wrap_socket(server_raw, server_side=True) as tls:
                method, path, headers, body = self._read_http_request(tls)
                if host == AUTH_HOST:
                    with self._lock:
                        self.auth_calls.append((method, path))
                    if (method, path) == ("GET", DISCOVERY):
                        wire = self._json_response({
                            "issuer": "https://auth.openai.com",
                            "revocation_endpoint": "https://auth.openai.com/api/accounts/oauth/revoke",
                        })
                    elif (method, path) == ("GET", JWKS):
                        wire = self._json_response({"keys": [{"kid": "synthetic"}]})
                    elif (method, path) == ("POST", TOKEN):
                        with self._lock:
                            idx = min(self._token_index, len(self._token_responses) - 1)
                            token_payload = self._token_responses[idx]
                            self._token_index += 1
                        wire = self._json_response(token_payload)
                    else:
                        raise AssertionError(f"Unexpected AUTH request: {method} {path}")
                elif host == API_HOST and (method, path) == ("GET", MODELS):
                    with self._lock:
                        self.models_calls.append({"headers": headers})
                    wire = self._json_response({
                        "models": [{"slug": _MODEL, "visibility": "list"}],
                    })
                elif host == API_HOST and (method, path) == ("POST", RESPONSES):
                    parsed_body = json.loads(body.decode("utf-8"))
                    with self._lock:
                        idx = len(self.responses_calls)
                        self.responses_calls.append({"headers": headers, "body": parsed_body})
                    events = self._responses_handler(idx, parsed_body, headers)
                    wire = self._sse_response(events)
                else:
                    raise AssertionError(f"Unexpected provider request: {host} {method} {path}")
                tls.sendall(wire)
                # Perform clean TLS close_notify so OpenAITransport._verify_tls_close succeeds.
                with suppress(OSError, ssl.SSLError):
                    tls.unwrap()
        except BaseException as exc:
            with self._lock:
                self.server_errors.append(exc)


class StrictStockOpenCodeClient:
    """Strict HTTP/1.1 worker client configured exclusively from generated opencode.json."""

    def __init__(
        self,
        opencode_config: dict,
        *,
        provider_id: str | None = None,
        connect_host: str | None = None,
    ) -> None:
        default_provider_id, default_model_slug = opencode_config["model"].split("/", 1)
        chosen_provider_id = provider_id if provider_id is not None else default_provider_id
        provider_cfg = opencode_config["providers"][chosen_provider_id]
        model_slug = default_model_slug if default_model_slug in provider_cfg["models"] else next(iter(provider_cfg["models"]))
        settings = provider_cfg["settings"]
        parsed_url = urlsplit(settings["baseURL"])
        assert parsed_url.scheme == "http" and parsed_url.hostname == "127.0.0.1"
        assert parsed_url.path == "/v1"
        self.host = parsed_url.hostname
        self.connect_host = connect_host if connect_host is not None else self.host
        self.port = int(parsed_url.port)
        self.api_key = settings["apiKey"]
        self.model = model_slug
        self.store = settings.get("store", False)
        self.include = list(settings.get("include", ["reasoning.encrypted_content"]))
        self.provider_id = chosen_provider_id

    @staticmethod
    def _read_all(sock: socket.socket) -> bytes:
        chunks = []
        while True:
            data = sock.recv(16_384)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)

    @staticmethod
    def _parse_strict_http11(raw: bytes) -> tuple[int, dict[str, str], bytes]:
        head, sep, rest = raw.partition(b"\r\n\r\n")
        if not sep:
            raise StrictHttpProtocolError(f"Missing HTTP/1.1 header terminator: {raw[:120]!r}")
        lines = head.split(b"\r\n")
        status_line = lines[0]
        if not status_line.startswith(b"HTTP/1.1 "):
            raise StrictHttpProtocolError(f"Invalid HTTP/1.1 status line: {status_line!r}")
        parts = status_line.split(b" ", 2)
        if len(parts) < 2 or not parts[1].isdigit():
            raise StrictHttpProtocolError(f"Malformed status code: {status_line!r}")
        status = int(parts[1])
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if b":" not in line:
                raise StrictHttpProtocolError(f"Malformed HTTP header line: {line!r}")
            name, value = line.split(b":", 1)
            low = name.decode("ascii").strip().lower()
            if low in headers:
                raise StrictHttpProtocolError(f"Duplicate HTTP header: {low}")
            headers[low] = value.decode("ascii").strip()
        if headers.get("transfer-encoding", "").lower() == "chunked":
            if "content-length" in headers:
                raise StrictHttpProtocolError("Both Transfer-Encoding and Content-Length present")
            body = StrictStockOpenCodeClient._decode_chunked_strict(rest)
        else:
            if "content-length" not in headers or not headers["content-length"].isdigit():
                raise StrictHttpProtocolError("Missing valid Content-Length on non-chunked response")
            expected_len = int(headers["content-length"])
            if len(rest) != expected_len:
                raise StrictHttpProtocolError(f"Body length {len(rest)} != Content-Length {expected_len}")
            body = rest
        return status, headers, body

    @staticmethod
    def _decode_chunked_strict(raw: bytes) -> bytes:
        pos = 0
        out = bytearray()
        total = len(raw)
        while True:
            crlf = raw.find(b"\r\n", pos)
            if crlf < 0:
                raise StrictHttpProtocolError("Truncated chunk size line")
            size_hex = raw[pos:crlf]
            if not size_hex or not all(c in b"0123456789abcdefABCDEF" for c in size_hex):
                raise StrictHttpProtocolError(f"Invalid chunk size hex: {size_hex!r}")
            size = int(size_hex, 16)
            pos = crlf + 2
            if size == 0:
                if raw[pos:] != b"\r\n":
                    raise StrictHttpProtocolError(f"Unexpected trailing bytes after final chunk: {raw[pos:]!r}")
                return bytes(out)
            if pos + size + 2 > total or raw[pos + size:pos + size + 2] != b"\r\n":
                raise StrictHttpProtocolError("Truncated chunk payload or missing CRLF")
            out.extend(raw[pos:pos + size])
            pos += size + 2

    @staticmethod
    def _parse_sse_strict(body: bytes) -> list[dict]:
        if not body.endswith(b"\n\n"):
            raise StrictHttpProtocolError("SSE body did not end with blank line")
        events: list[dict] = []
        for block in body[:-2].split(b"\n\n"):
            event_name = None
            data_lines = []
            for line in block.split(b"\n"):
                if line.startswith(b"event: "):
                    event_name = line[7:].decode("ascii")
                elif line.startswith(b"data: "):
                    data_lines.append(line[6:])
                else:
                    raise StrictHttpProtocolError(f"Unexpected SSE line: {line!r}")
            if not data_lines:
                raise StrictHttpProtocolError("SSE block missing data line")
            obj = json.loads(b"\n".join(data_lines).decode("utf-8"))
            if event_name is not None and obj.get("type") != event_name:
                raise StrictHttpProtocolError(f"SSE event {event_name!r} != JSON type {obj.get('type')!r}")
            events.append(obj)
        return events

    def get_models(self) -> tuple[int, dict]:
        req = (
            f"GET /v1/models HTTP/1.1\r\n"
            f"Host: {self.host}:{self.port}\r\n"
            f"Authorization: Bearer {self.api_key}\r\n"
            f"Accept: application/json\r\n"
            f"Accept-Encoding: identity\r\n"
            f"Connection: close\r\n"
            f"User-Agent: {_GUESSED_USER_AGENT}\r\n"
            f"X-OpenCode-Client: {_GUESSED_OPENCODE_CLIENT}\r\n"
            f"X-OpenCode-Session: {_STOCK_SESSION_ID}\r\n\r\n"
        ).encode("ascii")
        with socket.create_connection((self.connect_host, self.port), timeout=5.0) as sock:
            sock.settimeout(5.0)
            sock.sendall(req)
            raw = self._read_all(sock)
        status, headers, body = self._parse_strict_http11(raw)
        assert headers.get("content-type") == "application/json"
        assert headers.get("cache-control") == "no-store"
        return status, json.loads(body.decode("utf-8"))

    def post_responses_raw(
        self, input_items: list[dict], *, api_key: str | None = None
    ) -> tuple[int, dict[str, str], bytes]:
        payload = {
            "model": self.model,
            "input": input_items,
            "instructions": _GUESSED_INSTRUCTIONS,
            "stream": True,
            "store": self.store,
            "prompt_cache_key": _STOCK_SESSION_ID,
            "include": self.include,
            "max_output_tokens": 16_384,
            "tools": _STOCK_TOOLS,
        }
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        bearer = self.api_key if api_key is None else api_key
        req = (
            f"POST /v1/responses HTTP/1.1\r\n"
            f"Host: {self.host}:{self.port}\r\n"
            f"Authorization: Bearer {bearer}\r\n"
            f"Content-Type: application/json\r\n"
            f"Accept: text/event-stream\r\n"
            f"Accept-Encoding: identity\r\n"
            f"Connection: close\r\n"
            f"User-Agent: {_GUESSED_USER_AGENT}\r\n"
            f"X-OpenCode-Client: {_GUESSED_OPENCODE_CLIENT}\r\n"
            f"X-OpenCode-Session: {_STOCK_SESSION_ID}\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode("ascii") + body
        with socket.create_connection((self.connect_host, self.port), timeout=5.0) as sock:
            sock.settimeout(5.0)
            sock.sendall(req)
            raw = self._read_all(sock)
        return self._parse_strict_http11(raw)

    def post_responses(self, input_items: list[dict]) -> tuple[int, dict[str, str], list[dict]]:
        status, headers, decoded = self.post_responses_raw(input_items)
        if status != 200:
            raise StrictHttpProtocolError(f"Non-200 response {status}: {decoded!r}")
        if headers.get("content-type") != "text/event-stream":
            raise StrictHttpProtocolError(f"Expected text/event-stream, got {headers.get('content-type')!r}")
        if headers.get("cache-control") != "no-store":
            raise StrictHttpProtocolError(f"Expected Cache-Control: no-store, got {headers.get('cache-control')!r}")
        if headers.get("transfer-encoding", "").lower() != "chunked":
            raise StrictHttpProtocolError("Expected Transfer-Encoding: chunked")
        events = self._parse_sse_strict(decoded)
        if not events or events[-1].get("type") != "response.completed":
            raise StrictHttpProtocolError("SSE stream did not end with response.completed")
        return status, headers, events


def _reserve_exclusive_loopback_host(stack: ExitStack, guard_port: int = 8401) -> str:
    """Reserve an exclusive 127.16.x.y loopback address held by a non-listening guard socket."""
    assert session_relay.PROVIDER == ("127.0.0.1", 8401)
    for _ in range(128):
        host = f"127.16.{secrets.randbelow(256)}.{1 + secrets.randbelow(254)}"
        guard = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            guard.bind((host, guard_port))
        except OSError:
            guard.close()
            continue
        stack.callback(guard.close)
        return host
    raise RuntimeError("Could not reserve an exclusive 127.16.x.y loopback host")


def _wait_for_relay_ready(
    relay_host: str,
    port: int,
    relay_errors: list[BaseException],
    relay_thread: threading.Thread,
    timeout: float = 5.0,
) -> None:
    """Wait for our exclusively held (relay_host, port) relay to accept connections."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if relay_errors:
            raise relay_errors[0]
        if not relay_thread.is_alive():
            raise RuntimeError(f"Relay thread exited before listening on {relay_host}:{port}")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            if sock.connect_ex((relay_host, port)) == 0:
                return
        time.sleep(0.01)
    raise TimeoutError(f"Relay did not listen on {relay_host}:{port}")


def _make_short_slot_root(stack: ExitStack, prefix: str = "oc-chat-") -> Path:
    """Create a 0700 slot root matching WorkerLease's root-owned sticky /tmp + _LEAF invariant."""
    # oc_openai/connection_job.py:83,189 requires job.root.parent == "/tmp" (root-owned sticky dir)
    # and leaf matching r"oc-(?:i4a|chat)-[a-z0-9_]{8}" — satisfied by TemporaryDirectory(prefix="oc-chat-", dir="/tmp").
    slot_root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix=prefix, dir="/tmp")))
    os.chmod(slot_root, 0o700)
    return slot_root


def _make_profile_state_parent(stack: ExitStack, prefix: str) -> Path:
    """Create a scratch state parent directly under pw_dir (zero permanent .cache subdir)."""
    home = Path(os.path.realpath(pwd.getpwuid(os.getuid()).pw_dir))
    parent = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix=prefix, dir=home)))
    os.chmod(parent, 0o700)
    return parent


def _isolated_session_adapters(stack: ExitStack, backend: ProfileBackend) -> dict:
    """The production adapter map, with an empty scratch account for Claude and for Google."""
    account = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="oc-e2e-account-")))
    with account_home(account):
        adapters = default_session_adapters(backend_factory=lambda: backend)

    def no_start(**_kwargs):
        raise AssertionError("no test here starts Claude Code")

    isolated = {
        "claude": ClaudeT2cSessionAdapter(home_dir=account, runner_factory=no_start),
        "google": GoogleSessionAdapter(profile_loader=lambda: {}, hold_state_dir=account / "google"),
    }
    for kind, adapter in isolated.items():
        if type(adapters[kind]) is not type(adapter):
            raise AssertionError(f"the production adapter for {kind} is {type(adapters[kind]).__name__}")
    return adapters | isolated


def _open_fds() -> set[int]:
    return {int(name) for name in os.listdir("/proc/self/fd")}


class _AutoConfirmTerminal(LaunchTerminal):
    def __init__(self) -> None:
        self.lines: list[str] = []

    def write(self, text: str) -> None:
        self.lines.append(text)

    def error(self, text: str) -> None:
        self.lines.append(f"ERROR: {text}")

    def confirm(self, prompt: str) -> bool:
        self.lines.append(f"CONFIRM: {prompt}")
        return True

    def choose(self, prompt: str, options: list[str]) -> int:
        self.lines.append(f"CHOOSE: {prompt}")
        return 0


def _build_gpt_conversation_events(turn_index: int, body: dict, headers: dict) -> list[dict]:
    """Deterministic fake GPT Responses stream for the 3-stage conversation (4 upstream POSTs)."""
    assert headers.get("authorization") == "Bearer synthetic-access-token"
    assert body["model"] == _MODEL
    assert body["stream"] is True and body["store"] is False
    # SessionProtocol strips max_output_tokens per SIWC direct-token route rules.
    assert "max_output_tokens" not in body
    assert body["instructions"] == _GUESSED_INSTRUCTIONS
    assert body["prompt_cache_key"] == _STOCK_SESSION_ID
    assert body["include"] == ["reasoning.encrypted_content"]

    def _base_events(resp_id: str) -> list[dict]:
        return [
            {
                "type": "response.created",
                "response": {
                    "id": resp_id, "object": "response", "model": _MODEL,
                    "status": "in_progress", "output": [],
                },
            },
            {
                "type": "response.metadata",
                "response_id": resp_id,
                "sequence_number": 1,
                "metadata": {
                    "openai_chatgpt_moderation_metadata": {
                        "prompt": {"outputs": [{"is_blocked": False}]},
                    }
                },
            },
        ]

    if turn_index == 0:
        # Stage 1: First message -> reply (includes both an unvaulted reasoning item and a vaulted one).
        assert len(body["input"]) == 1
        assert body["input"][0]["role"] == "user"
        assert body["input"][0]["content"] == [{"type": "input_text", "text": "Summarize the sandbox workspace."}]
        r_unvaulted = {"id": "rs_up_1", "type": "reasoning", "summary": [{"type": "summary_text", "text": "Checking"}]}
        r_vaulted = {
            "id": "rs_up_2", "type": "reasoning", "summary": [],
            "encrypted_content": "enc_turn1_vault_ciphertext_v1",
        }
        reply_text = "The sandbox workspace is ready."
        msg = {
            "id": "msg_up_1", "type": "message", "role": "assistant", "status": "completed",
            "content": [{"type": "output_text", "text": reply_text, "annotations": []}],
        }
        return _base_events("resp_up_1") + [
            {"type": "response.output_item.added", "output_index": 0, "item": r_unvaulted},
            {"type": "response.output_item.done", "output_index": 0, "item": r_unvaulted},
            {"type": "response.output_item.added", "output_index": 1, "item": r_vaulted},
            {"type": "response.output_item.done", "output_index": 1, "item": r_vaulted},
            {"type": "response.output_item.added", "output_index": 2, "item": {**msg, "status": "in_progress", "content": []}},
            {"type": "response.content_part.added", "item_id": "msg_up_1", "output_index": 2, "content_index": 0, "part": {"type": "output_text", "text": "", "annotations": []}},
            {"type": "response.output_text.delta", "item_id": "msg_up_1", "output_index": 2, "content_index": 0, "delta": reply_text},
            {"type": "response.output_text.done", "item_id": "msg_up_1", "output_index": 2, "content_index": 0, "text": reply_text},
            {"type": "response.content_part.done", "item_id": "msg_up_1", "output_index": 2, "content_index": 0, "part": msg["content"][0]},
            {"type": "response.output_item.done", "output_index": 2, "item": msg},
            {
                "type": "response.completed",
                "response": {
                    "id": "resp_up_1", "object": "response", "model": _MODEL, "status": "completed",
                    "output": [r_unvaulted, r_vaulted, msg],
                    "usage": {"input_tokens": 110, "output_tokens": 15, "total_tokens": 125},
                },
            },
        ]

    if turn_index == 1:
        # Stage 2 Hop 1: Worker left out Turn 1 reasoning items; asks for a workspace read.
        assert not any(item.get("type") == "reasoning" for item in body["input"])
        assert [item.get("role") for item in body["input"]] == ["user", "assistant", "user"]
        r_hop1 = {
            "id": "rs_up_3", "type": "reasoning", "summary": [],
            "encrypted_content": "enc_turn2_hop1_ciphertext_v1",
        }
        args = json.dumps({"path": "/sandbox/proof.txt"}, separators=(",", ":"))
        call = {
            "id": "fc_up_1", "type": "function_call", "call_id": "call_read_proof_1",
            "name": "read", "arguments": args, "status": "completed",
        }
        return _base_events("resp_up_2") + [
            {"type": "response.output_item.added", "output_index": 0, "item": r_hop1},
            {"type": "response.output_item.done", "output_index": 0, "item": r_hop1},
            {"type": "response.output_item.added", "output_index": 1, "item": {**call, "arguments": "", "status": "in_progress"}},
            {"type": "response.function_call_arguments.delta", "item_id": "fc_up_1", "output_index": 1, "delta": args},
            {"type": "response.function_call_arguments.done", "item_id": "fc_up_1", "output_index": 1, "arguments": args},
            {"type": "response.output_item.done", "output_index": 1, "item": call},
            {
                "type": "response.completed",
                "response": {
                    "id": "resp_up_2", "object": "response", "model": _MODEL, "status": "completed",
                    "output": [r_hop1, call],
                    "usage": {"input_tokens": 150, "output_tokens": 30, "total_tokens": 180},
                },
            },
        ]

    if turn_index == 2:
        # Stage 2 Hop 2: Worker returns tool result AND echoes vaulted reasoning handle (broker must restore ciphertext).
        reasoning_items = [item for item in body["input"] if item.get("type") == "reasoning"]
        assert len(reasoning_items) == 1
        assert reasoning_items[0]["id"] == "rs_up_3"
        assert reasoning_items[0]["encrypted_content"] == "enc_turn2_hop1_ciphertext_v1"
        tool_out = [item for item in body["input"] if item.get("type") == "function_call_output"]
        assert len(tool_out) == 1 and tool_out[0]["call_id"] == "call_read_proof_1"
        assert "worker-proof-workspace-marker" in tool_out[0]["output"]
        reply_text = "proof.txt contains worker-proof-workspace-marker."
        msg = {
            "id": "msg_up_2", "type": "message", "role": "assistant", "status": "completed",
            "content": [{"type": "output_text", "text": reply_text, "annotations": []}],
        }
        return _base_events("resp_up_3") + [
            {"type": "response.output_item.added", "output_index": 0, "item": {**msg, "status": "in_progress", "content": []}},
            {"type": "response.content_part.added", "item_id": "msg_up_2", "output_index": 0, "content_index": 0, "part": {"type": "output_text", "text": "", "annotations": []}},
            {"type": "response.output_text.delta", "item_id": "msg_up_2", "output_index": 0, "content_index": 0, "delta": reply_text},
            {"type": "response.output_text.done", "item_id": "msg_up_2", "output_index": 0, "content_index": 0, "text": reply_text},
            {"type": "response.content_part.done", "item_id": "msg_up_2", "output_index": 0, "content_index": 0, "part": msg["content"][0]},
            {"type": "response.output_item.done", "output_index": 0, "item": msg},
            {
                "type": "response.completed",
                "response": {
                    "id": "resp_up_3", "object": "response", "model": _MODEL, "status": "completed",
                    "output": [msg],
                    "usage": {"input_tokens": 210, "output_tokens": 24, "total_tokens": 234},
                },
            },
        ]

    if turn_index == 3:
        # Stage 3: Further message in the same conversation, leaving out all reasoning items.
        assert not any(item.get("type") == "reasoning" for item in body["input"])
        assert body["input"][-1]["role"] == "user"
        assert body["input"][-1]["content"] == [{"type": "input_text", "text": "Confirm the marker in one word."}]
        reply_text = "worker-proof-workspace-marker"
        msg = {
            "id": "msg_up_3", "type": "message", "role": "assistant", "status": "completed",
            "content": [{"type": "output_text", "text": reply_text, "annotations": []}],
        }
        return _base_events("resp_up_4") + [
            {"type": "response.output_item.added", "output_index": 0, "item": {**msg, "status": "in_progress", "content": []}},
            {"type": "response.content_part.added", "item_id": "msg_up_3", "output_index": 0, "content_index": 0, "part": {"type": "output_text", "text": "", "annotations": []}},
            {"type": "response.output_text.delta", "item_id": "msg_up_3", "output_index": 0, "content_index": 0, "delta": reply_text},
            {"type": "response.output_text.done", "item_id": "msg_up_3", "output_index": 0, "content_index": 0, "text": reply_text},
            {"type": "response.content_part.done", "item_id": "msg_up_3", "output_index": 0, "content_index": 0, "part": msg["content"][0]},
            {"type": "response.output_item.done", "output_index": 0, "item": msg},
            {
                "type": "response.completed",
                "response": {
                    "id": "resp_up_4", "object": "response", "model": _MODEL, "status": "completed",
                    "output": [msg],
                    "usage": {"input_tokens": 250, "output_tokens": 8, "total_tokens": 258},
                },
            },
        ]

    raise AssertionError(f"Unexpected extra upstream Responses call #{turn_index}")


class TestMainOcSandboxGptE2EOffline(unittest.TestCase):
    """End-to-end offline GPT conversation through main 8f6aab85 plain `oc-sandbox` path."""

    def _assert_no_secrets_leaked(self, forbidden_tokens: tuple[str, ...], **artifacts: str) -> None:
        for artifact_name, text in artifacts.items():
            for token in forbidden_tokens:
                self.assertNotIn(token, text, f"Synthetic credential {token!r} leaked into {artifact_name}")

    def test_gpt_full_conversation_through_config_relay_and_session_broker(self):
        threads_before = set(threading.enumerate())
        fds_before = _open_fds()
        clock = FakeClock()
        host = PhysicalHost("a" * 64, "11111111-2222-3333-4444-555555555555")
        worker_token = "tok-main-e2e-gpt-0123456789abcdef"
        synthetic_secrets = (
            "synthetic-access-token",
            "synthetic-refresh-token",
            "synthetic-id-token",
        )

        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="oc-main-e2e-")))
            os.chmod(root, 0o700)
            state_parent = _make_profile_state_parent(stack, "oc-e2e-st-")
            state_dir = state_parent / "openai_state"
            cert_dir = root / "certs"
            workspace_dir = root / "workspace"
            for d in (state_dir, cert_dir, workspace_dir):
                d.mkdir(mode=0o700)
            proof_file = workspace_dir / "proof.txt"
            proof_file.write_text("worker-proof-workspace-marker\n", encoding="utf-8")

            fake_net = FakeOpenAINetworkEnd(cert_dir, _build_gpt_conversation_events)
            stack.callback(fake_net.join_all)
            stack.enter_context(patch.object(openai_responses, "_connect", side_effect=fake_net.connect))
            browser = _SyntheticOAuthBrowser("oaiapp_main_e2e_work")

            def _make_conn(directory):
                return Connection(
                    directory,
                    verifier=_SyntheticIDTokenVerifier(),
                    browser=browser,
                    clock=clock.time,
                    host_probe=lambda: host,
                )

            backend = ProfileBackend(state_dir, connection=_make_conn)
            try:
                backend.connect("work")
            finally:
                browser.join()
            backend.select("work")

            # 1. Production adapter map, interactive launch plan, and generated opencode.json.
            adapters = _isolated_session_adapters(stack, backend)
            terminal = _AutoConfirmTerminal()
            plan = plan_interactive_launch(
                instance_name="default",
                cwd="project",
                provider_filter="",
                cli_ui_mode="default",
                config=None,
                adapters=adapters,
                terminal=terminal,
            )
            self.assertEqual(len(plan.admitted), 1)
            admitted = plan.admitted[0]
            self.assertEqual(admitted.spec.scoped_id, "openai--work")
            self.assertEqual(plan.initial_model, _MODEL)

            # 2. Reserve an exclusive 127.16.x.y loopback host (guard held on port 8401 without SO_REUSEADDR)
            #    while asserting opencode.json still projects http://127.0.0.1:{port}/v1.
            relay_host = _reserve_exclusive_loopback_host(stack, guard_port=8401)
            port = 8410
            opencode_cfg = build_multi_provider_opencode_config(
                plan=plan,
                adapters=adapters,
                slot_ports={admitted.spec.scoped_id: port},
                slot_tokens={admitted.spec.scoped_id: worker_token},
            )
            self.assertEqual(opencode_cfg["model"], f"openai--work/{_MODEL}")
            self.assertEqual(
                opencode_cfg["providers"]["openai--work"]["settings"]["baseURL"],
                f"http://127.0.0.1:{port}/v1",
            )
            self.assertTrue(opencode_cfg["providers"]["openai--work"]["models"][_MODEL]["capabilities"]["tools"])

            revocations: list[int] = []
            relay_errors: list[BaseException] = []
            slot_root = _make_short_slot_root(stack, prefix="oc-chat-")
            budget_coord = _make_launch_budget_coordinator(plan)
            slot_budget = _budget_for_admitted_item(budget_coord, plan, admitted)

            with patch.object(session_relay, "PROVIDER", (relay_host, 8401)):
                with adapters["openai"].open_slot(
                    admitted,
                    slot_index=0,
                    slot_root=slot_root,
                    port=port,
                    worker_token=worker_token,
                    acknowledged_exposure_digest=None,
                    on_revoke=revocations.append,
                    request_budget=slot_budget,
                ) as slot:
                    with patch.object(managed_relay, "PROVIDER_SOCKET", str(slot.job.provider_socket)):
                        def _run_relay() -> None:
                            try:
                                session_relay.serve(slot.job.lease, slot.job.relay_proof, port=port)
                            except BaseException as exc:
                                relay_errors.append(exc)

                        relay_thread = threading.Thread(target=_run_relay, name="e2e-session-relay", daemon=True)
                        relay_thread.start()
                        try:
                            slot.activate_route()
                            _wait_for_relay_ready(relay_host, port, relay_errors, relay_thread)

                            worker = StrictStockOpenCodeClient(opencode_cfg, connect_host=relay_host)

                            # Discovery GET /v1/models through relay -> SessionBroker.
                            m_status, m_body = worker.get_models()
                            self.assertEqual(m_status, 200)
                            self.assertEqual([item["id"] for item in m_body["data"]], [_MODEL])

                            # Stage 1: First message -> reply.
                            clock.advance(1.0)
                            history: list[dict] = [
                                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Summarize the sandbox workspace."}]},
                            ]
                            s1, _h1, ev1 = worker.post_responses(history)
                            self.assertEqual(s1, 200)
                            completed1 = ev1[-1]["response"]
                            self.assertEqual(completed1["model"], _MODEL)
                            # Vaulted reasoning handle is opaque (oc_rs_...), never raw upstream ciphertext.
                            r_items_1 = [item for item in completed1["output"] if item["type"] == "reasoning"]
                            self.assertEqual(len(r_items_1), 2)
                            self.assertNotIn("encrypted_content", r_items_1[0])
                            self.assertTrue(r_items_1[1]["encrypted_content"].startswith("oc_rs_"))
                            self.assertNotIn("enc_turn1_vault_ciphertext_v1", json.dumps(ev1))
                            msg1 = [item for item in completed1["output"] if item["type"] == "message"][0]
                            self.assertEqual(msg1["content"][0]["text"], "The sandbox workspace is ready.")

                            # Stage 2: Message needing one tool call -> tool result -> reply.
                            # Leave out BOTH Turn 1 reasoning items in the worker's next turn history.
                            clock.advance(1.0)
                            history.append({
                                "type": "message", "id": msg1["id"], "role": "assistant", "status": "completed",
                                "content": [{"type": "output_text", "text": msg1["content"][0]["text"]}],
                            })
                            history.append({
                                "type": "message", "role": "user",
                                "content": [{"type": "input_text", "text": "Read proof.txt and report its contents."}],
                            })
                            s2a, _h2a, ev2a = worker.post_responses(history)
                            self.assertEqual(s2a, 200)
                            completed2a = ev2a[-1]["response"]
                            r_hop1 = [item for item in completed2a["output"] if item["type"] == "reasoning"][0]
                            call_item = [item for item in completed2a["output"] if item["type"] == "function_call"][0]
                            self.assertEqual(call_item["name"], "read")
                            self.assertEqual(call_item["call_id"], "call_read_proof_1")
                            self.assertEqual(json.loads(call_item["arguments"]), {"path": "/sandbox/proof.txt"})
                            self.assertTrue(r_hop1["encrypted_content"].startswith("oc_rs_"))

                            # Execute the local sandbox read tool and send tool result (echoing vaulted reasoning handle).
                            clock.advance(1.0)
                            file_text = proof_file.read_text(encoding="utf-8").rstrip("\n")
                            tool_output = f"Read file /sandbox/proof.txt, lines 1-1\n1: {file_text}"
                            hop2_history = list(history) + [
                                {
                                    "type": "reasoning", "id": r_hop1["id"], "summary": r_hop1["summary"],
                                    "encrypted_content": r_hop1["encrypted_content"],
                                },
                                {
                                    "type": "function_call", "id": call_item["id"], "call_id": call_item["call_id"],
                                    "name": call_item["name"], "arguments": call_item["arguments"],
                                },
                                {
                                    "type": "function_call_output", "call_id": call_item["call_id"],
                                    "output": tool_output,
                                },
                            ]
                            s2b, _h2b, ev2b = worker.post_responses(hop2_history)
                            self.assertEqual(s2b, 200)
                            completed2b = ev2b[-1]["response"]
                            msg2 = [item for item in completed2b["output"] if item["type"] == "message"][0]
                            self.assertEqual(msg2["content"][0]["text"], "proof.txt contains worker-proof-workspace-marker.")

                            # Stage 3: Further message in the same conversation, leaving out all reasoning items.
                            clock.advance(1.0)
                            turn3_history = list(history) + [
                                {
                                    "type": "function_call", "id": call_item["id"], "call_id": call_item["call_id"],
                                    "name": call_item["name"], "arguments": call_item["arguments"],
                                },
                                {
                                    "type": "function_call_output", "call_id": call_item["call_id"],
                                    "output": tool_output,
                                },
                                {
                                    "type": "message", "id": msg2["id"], "role": "assistant", "status": "completed",
                                    "content": [{"type": "output_text", "text": msg2["content"][0]["text"]}],
                                },
                                {
                                    "type": "message", "role": "user",
                                    "content": [{"type": "input_text", "text": "Confirm the marker in one word."}],
                                },
                            ]
                            s3, _h3, ev3 = worker.post_responses(turn3_history)
                            self.assertEqual(s3, 200)
                            completed3 = ev3[-1]["response"]
                            msg3 = [item for item in completed3["output"] if item["type"] == "message"][0]
                            self.assertEqual(msg3["content"][0]["text"], "worker-proof-workspace-marker")
                        finally:
                            # Close broker first (stops watch thread cleanly), then revoke grant so session_relay exits.
                            slot.close_broker()
                            slot.revoke_grant()
                            relay_thread.join(timeout=5.0)
                        self.assertFalse(relay_thread.is_alive(), "session_relay thread did not exit after grant revoke")

            # 3. Verify upstream calls, credential non-leakage, per-request usage logging, and zero holds.
            fake_net.join_all()
            self.assertEqual(relay_errors, [])
            self.assertEqual(revocations, [])
            self.assertEqual(len(fake_net.responses_calls), 4)
            self.assertEqual(slot_budget._used, 4)
            self.assertEqual(budget_coord._total_used, 4)
            self.assertGreater(slot_budget._usage_used, 0)
            self.assertEqual(slot_budget._uncertain_charges, 0)

            usage_log = state_dir / "session_usage.jsonl"
            self.assertTrue(usage_log.exists(), "SessionBroker did not write session_usage.jsonl")
            usage_text = usage_log.read_text(encoding="utf-8")
            self._assert_no_secrets_leaked(
                synthetic_secrets,
                opencode_cfg=json.dumps(opencode_cfg),
                models_body=json.dumps(m_body),
                ev1=json.dumps(ev1),
                ev2a=json.dumps(ev2a),
                ev2b=json.dumps(ev2b),
                ev3=json.dumps(ev3),
                usage_log=usage_text,
                terminal="\n".join(terminal.lines),
            )
            usage_rows = [json.loads(line) for line in usage_text.splitlines() if line.strip()]
            self.assertEqual(len(usage_rows), 4)
            self.assertEqual([row["outcome"] for row in usage_rows], ["completed"] * 4)
            self.assertEqual(
                [(row["profile"], row["model"], row["input_tokens"], row["output_tokens"]) for row in usage_rows],
                [
                    ("work", _MODEL, 110, 15),
                    ("work", _MODEL, 150, 30),
                    ("work", _MODEL, 210, 24),
                    ("work", _MODEL, 250, 8),
                ],
            )
            self.assertFalse(ExposureLedger(state_dir).inspect_hold().blocked)

            # 4. Verify nothing is left open at the end (exclusively held relay_host makes port check deterministic).
            self.assertEqual(slot.route_state(), "retired")
            self.assertEqual(slot.job.lease.status(), "terminal")
            self.assertFalse(slot.job.provider_socket.exists())
            self.assertFalse(slot.has_active_clients())
            _, conn, _ = backend.profile_connection("work")
            self.assertFalse(conn.has_active_leases())
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                self.assertNotEqual(probe.connect_ex((relay_host, port)), 0)

        threads_after = set(threading.enumerate())
        self.assertEqual(threads_after, threads_before, f"Leaked threads: {threads_after - threads_before}")
        fds_after = _open_fds()
        self.assertEqual(fds_after, fds_before, f"Leaked FDs: {fds_after - fds_before}")

    def test_two_open_gpt_instances_route_each_request_to_chosen_instance(self):
        """Two open GPT instances + text-only switch: A->B->A, GPT->text-only->GPT, and 400 error text."""
        threads_before = set(threading.enumerate())
        fds_before = _open_fds()
        clock = FakeClock()
        host = PhysicalHost("c" * 64, "33333333-4444-5555-6666-777777777777")
        work_token = "tok-main-e2e-gpt-work-0123456789"
        personal_token = "tok-main-e2e-gpt-pers-abcdef0123"
        synthetic_secrets = (
            "synthetic-access-token",
            "synthetic-refresh-token",
            "synthetic-id-token",
            "synthetic-access-token-personal",
            "synthetic-refresh-token-personal",
            "synthetic-id-token-personal",
        )

        def _make_msg_events(resp_id: str, msg_id: str, reply_text: str, *,
                             reasoning_id: str | None = None, encrypted: str | None = None,
                             in_tok: int = 60, out_tok: int = 8) -> list[dict]:
            out: list[dict] = [
                {
                    "type": "response.created",
                    "response": {"id": resp_id, "object": "response", "model": _MODEL, "status": "in_progress", "output": []},
                },
            ]
            output_items: list[dict] = []
            idx = 0
            if reasoning_id is not None and encrypted is not None:
                r_item = {"id": reasoning_id, "type": "reasoning", "summary": [], "encrypted_content": encrypted}
                out.append({"type": "response.output_item.added", "output_index": idx, "item": r_item})
                out.append({"type": "response.output_item.done", "output_index": idx, "item": r_item})
                output_items.append(r_item)
                idx += 1
            msg = {
                "id": msg_id, "type": "message", "role": "assistant", "status": "completed",
                "content": [{"type": "output_text", "text": reply_text, "annotations": []}],
            }
            out.extend([
                {"type": "response.output_item.added", "output_index": idx, "item": {**msg, "status": "in_progress", "content": []}},
                {"type": "response.content_part.added", "item_id": msg_id, "output_index": idx, "content_index": 0, "part": {"type": "output_text", "text": "", "annotations": []}},
                {"type": "response.output_text.delta", "item_id": msg_id, "output_index": idx, "content_index": 0, "delta": reply_text},
                {"type": "response.output_text.done", "item_id": msg_id, "output_index": idx, "content_index": 0, "text": reply_text},
                {"type": "response.content_part.done", "item_id": msg_id, "output_index": idx, "content_index": 0, "part": msg["content"][0]},
                {"type": "response.output_item.done", "output_index": idx, "item": msg},
            ])
            output_items.append(msg)
            out.append({
                "type": "response.completed",
                "response": {
                    "id": resp_id, "object": "response", "model": _MODEL, "status": "completed",
                    "output": output_items,
                    "usage": {"input_tokens": in_tok, "output_tokens": out_tok, "total_tokens": in_tok + out_tok},
                },
            })
            return out

        def _dual_responses_handler(turn_index: int, body: dict, headers: dict) -> list[dict]:
            auth = headers.get("authorization")
            if turn_index == 0:
                # Sequence A->B->A step 1: A (work) returns a vaulted reasoning item + reply.
                assert auth == "Bearer synthetic-access-token"
                return _make_msg_events(
                    "resp_dual_a1", "msg_dual_a1", "routed-via-work-1",
                    reasoning_id="rs_work_1", encrypted="enc_work_turn1_v1", in_tok=50, out_tok=6,
                )
            if turn_index == 1:
                # Sequence A->B->A step 2: B (personal) receives Turn 1 history with A's reasoning dropped & id stripped.
                assert auth == "Bearer synthetic-access-token-personal"
                assert not any(item.get("type") == "reasoning" for item in body["input"])
                assert [item.get("role") for item in body["input"]] == ["user", "assistant", "user"]
                return _make_msg_events(
                    "resp_dual_b2", "msg_dual_b2", "routed-via-personal-2",
                    reasoning_id="rs_personal_2", encrypted="enc_personal_turn2_v1", in_tok=70, out_tok=7,
                )
            if turn_index == 2:
                # Sequence A->B->A step 3: back to A (work); A's original vaulted reasoning handle is restored cleanly.
                assert auth == "Bearer synthetic-access-token"
                r_items = [item for item in body["input"] if item.get("type") == "reasoning"]
                assert len(r_items) == 1
                assert r_items[0]["id"] == "rs_work_1"
                assert r_items[0]["encrypted_content"] == "enc_work_turn1_v1"
                return _make_msg_events(
                    "resp_dual_a3", "msg_dual_a3", "routed-via-work-3", in_tok=90, out_tok=8,
                )
            if turn_index == 3:
                # Sequence GPT->text-only->GPT step 3: back to A (work) after text-only turn (text-only id stripped,
                # A's own reasoning handle still restored cleanly).
                assert auth == "Bearer synthetic-access-token"
                r_items = [item for item in body["input"] if item.get("type") == "reasoning"]
                assert len(r_items) == 1 and r_items[0]["encrypted_content"] == "enc_work_turn1_v1"
                assistant_texts = [
                    item["content"][0]["text"]
                    for item in body["input"]
                    if item.get("role") == "assistant"
                ]
                assert "routed-via-text-only-4" in assistant_texts
                return _make_msg_events(
                    "resp_dual_a5", "msg_dual_a5", "routed-via-work-after-text-only-5", in_tok=110, out_tok=9,
                )
            raise AssertionError(f"Unexpected extra upstream Responses call #{turn_index}")

        with ExitStack() as stack:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="oc-dual-e2e-")))
            os.chmod(root, 0o700)
            state_parent = _make_profile_state_parent(stack, "oc-dual-st-")
            state_dir = state_parent / "openai_state"
            cert_dir = root / "certs"
            state_dir.mkdir(mode=0o700)
            cert_dir.mkdir(mode=0o700)

            fake_net = FakeOpenAINetworkEnd(
                cert_dir,
                _dual_responses_handler,
                token_responses=[
                    {
                        "id_token": "synthetic-id-token",
                        "access_token": "synthetic-access-token",
                        "refresh_token": "synthetic-refresh-token",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "scope": DIRECT_SCOPE,
                    },
                    {
                        "id_token": "synthetic-id-token-personal",
                        "access_token": "synthetic-access-token-personal",
                        "refresh_token": "synthetic-refresh-token-personal",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "scope": DIRECT_SCOPE,
                    },
                ],
            )
            stack.callback(fake_net.join_all)
            stack.enter_context(patch.object(openai_responses, "_connect", side_effect=fake_net.connect))
            browser = _SyntheticOAuthBrowser(["oaiapp_main_e2e_work", "oaiapp_main_e2e_personal"])
            verifier = _SyntheticIDTokenVerifier({
                "synthetic-id-token": "synthetic-sub-work",
                "synthetic-id-token-personal": "synthetic-sub-personal",
            })

            def _make_conn(directory):
                return Connection(
                    directory,
                    verifier=verifier,
                    browser=browser,
                    clock=clock.time,
                    host_probe=lambda: host,
                )

            backend = ProfileBackend(state_dir, connection=_make_conn)
            for label in ("work", "personal"):
                try:
                    backend.connect(label)
                finally:
                    browser.join()
            backend.select("work")

            adapters = _isolated_session_adapters(stack, backend)
            dual_cfg = ProviderConfig(
                instances=(
                    ProviderInstanceSpec(kind="openai", label="work", enabled=True, auth_mode="subscription"),
                    ProviderInstanceSpec(kind="openai", label="personal", enabled=True, auth_mode="subscription"),
                ),
                provider_defaults={},
                launch=LaunchDefaults(),
            )
            terminal = _AutoConfirmTerminal()
            plan = plan_interactive_launch(
                instance_name="default",
                cwd="project",
                provider_filter="",
                cli_ui_mode="default",
                config=dual_cfg,
                adapters=adapters,
                terminal=terminal,
            )
            self.assertEqual([item.spec.scoped_id for item in plan.admitted], ["openai--work", "openai--personal"])

            relay_host = _reserve_exclusive_loopback_host(stack, guard_port=8401)
            port_work, port_personal = 8410, 8411
            opencode_cfg = build_multi_provider_opencode_config(
                plan=plan,
                adapters=adapters,
                slot_ports={"openai--work": port_work, "openai--personal": port_personal},
                slot_tokens={"openai--work": work_token, "openai--personal": personal_token},
            )
            self.assertEqual(set(opencode_cfg["providers"].keys()), {"openai--work", "openai--personal"})

            # Local synthetic text-only Responses endpoint on the same exclusively held relay_host
            # to exercise the measured GPT -> text-only -> GPT wire transition (reasoning dropped, ids stripped).
            text_only_calls: list[dict] = []
            text_only_errors: list[BaseException] = []
            text_only_listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            stack.callback(text_only_listener.close)
            text_only_listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            text_only_listener.bind((relay_host, 8412))
            text_only_listener.listen(4)
            text_only_listener.settimeout(0.2)
            text_only_stop = threading.Event()

            def _serve_text_only() -> None:
                try:
                    while not text_only_stop.is_set():
                        try:
                            conn, _ = text_only_listener.accept()
                        except TimeoutError:
                            continue
                        except OSError:
                            break
                        with conn:
                            conn.settimeout(5.0)
                            buf = bytearray()
                            while b"\r\n\r\n" not in buf:
                                chunk = conn.recv(4096)
                                if not chunk:
                                    break
                                buf.extend(chunk)
                            head, _, rest = bytes(buf).partition(b"\r\n\r\n")
                            hdrs = {}
                            for line in head.decode("ascii").split("\r\n")[1:]:
                                k, v = line.split(":", 1)
                                hdrs[k.strip().lower()] = v.strip()
                            clen = int(hdrs.get("content-length", "0"))
                            body_b = bytearray(rest)
                            while len(body_b) < clen:
                                chunk = conn.recv(clen - len(body_b))
                                if not chunk:
                                    break
                                body_b.extend(chunk)
                            parsed = json.loads(bytes(body_b[:clen]).decode("utf-8"))
                            text_only_calls.append(parsed)
                            events = _make_msg_events("resp_text_only_4", "msg_text_only_4", "routed-via-text-only-4")
                            payload = _chunked(_sse_bytes(events))
                            conn.sendall(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                                b"Cache-Control: no-store\r\nTransfer-Encoding: chunked\r\n"
                                b"Connection: close\r\n\r\n" + payload
                            )
                except BaseException as exc:
                    if not text_only_stop.is_set():
                        text_only_errors.append(exc)
                finally:
                    with suppress(OSError):
                        text_only_listener.close()

            t_text_only = threading.Thread(target=_serve_text_only, name="e2e-text-only", daemon=True)
            t_text_only.start()
            def _stop_text_only() -> None:
                text_only_stop.set()
                with suppress(OSError):
                    text_only_listener.close()
                t_text_only.join(timeout=5.0)
            stack.callback(_stop_text_only)

            revocations: list[int] = []
            relay_errors: list[BaseException] = []
            slot_root_work = _make_short_slot_root(stack, prefix="oc-chat-")
            slot_root_personal = _make_short_slot_root(stack, prefix="oc-chat-")
            budget_coord = _make_launch_budget_coordinator(plan)
            budget_work = _budget_for_admitted_item(budget_coord, plan, plan.admitted[0])
            budget_personal = _budget_for_admitted_item(budget_coord, plan, plan.admitted[1])

            with patch.object(session_relay, "PROVIDER", (relay_host, 8401)):
                with adapters["openai"].open_slot(
                    plan.admitted[0],
                    slot_index=0,
                    slot_root=slot_root_work,
                    port=port_work,
                    worker_token=work_token,
                    acknowledged_exposure_digest=None,
                    on_revoke=revocations.append,
                    request_budget=budget_work,
                ) as slot_work, adapters["openai"].open_slot(
                    plan.admitted[1],
                    slot_index=1,
                    slot_root=slot_root_personal,
                    port=port_personal,
                    worker_token=personal_token,
                    acknowledged_exposure_digest=None,
                    on_revoke=revocations.append,
                    request_budget=budget_personal,
                ) as slot_personal:
                    socket_by_proof = {
                        slot_work.job.relay_proof: str(slot_work.job.provider_socket),
                        slot_personal.job.relay_proof: str(slot_personal.job.provider_socket),
                    }

                    def _dispatch_handle_client(worker_sock, lease, proof) -> None:
                        if not lease.active():
                            return
                        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as broker_sock:
                            broker_sock.settimeout(managed_relay.GRANT_POLL)
                            broker_sock.connect(socket_by_proof[proof])
                            session_relay.forward_stream(
                                worker_sock, broker_sock, lease, proof, time.monotonic() + session_relay.STREAM_TIMEOUT
                            )

                    with patch.object(session_relay, "_handle_client", side_effect=_dispatch_handle_client):
                        def _serve_slot(active_slot, active_port) -> None:
                            try:
                                session_relay.serve(active_slot.job.lease, active_slot.job.relay_proof, port=active_port)
                            except BaseException as exc:
                                relay_errors.append(exc)

                        t_work = threading.Thread(target=_serve_slot, args=(slot_work, port_work), name="e2e-relay-work", daemon=True)
                        t_personal = threading.Thread(target=_serve_slot, args=(slot_personal, port_personal), name="e2e-relay-personal", daemon=True)
                        t_work.start()
                        t_personal.start()
                        try:
                            slot_work.activate_route()
                            slot_personal.activate_route()
                            _wait_for_relay_ready(relay_host, port_work, relay_errors, t_work)
                            _wait_for_relay_ready(relay_host, port_personal, relay_errors, t_personal)

                            client_work = StrictStockOpenCodeClient(opencode_cfg, provider_id="openai--work", connect_host=relay_host)
                            client_personal = StrictStockOpenCodeClient(opencode_cfg, provider_id="openai--personal", connect_host=relay_host)
                            text_only_cfg = {
                                "model": f"text-only/{_MODEL}",
                                "providers": {
                                    "text-only": {
                                        "settings": {"baseURL": "http://127.0.0.1:8412/v1", "apiKey": "tok-text-only", "store": False},
                                        "models": {_MODEL: {"capabilities": {"tools": False}}},
                                    }
                                },
                            }
                            client_text_only = StrictStockOpenCodeClient(text_only_cfg, provider_id="text-only", connect_host=relay_host)

                            # 1. A -> B -> A (same model): Turn 1 on A (work) produces vaulted reasoning handle.
                            clock.advance(1.0)
                            user1 = {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Hello work."}]}
                            sw1, _, ev_a1 = client_work.post_responses([user1])
                            self.assertEqual(sw1, 200)
                            a1_out = ev_a1[-1]["response"]["output"]
                            a1_reasoning = [item for item in a1_out if item["type"] == "reasoning"][0]
                            a1_msg = [item for item in a1_out if item["type"] == "message"][0]
                            self.assertTrue(a1_reasoning["encrypted_content"].startswith("oc_rs_"))
                            self.assertEqual(a1_msg["content"][0]["text"], "routed-via-work-1")
                            self.assertEqual(fake_net.responses_calls[0]["headers"]["authorization"], "Bearer synthetic-access-token")

                            # 2. Switch to B (personal) on Turn 2: A's reasoning dropped & item id stripped (measured OpenCode behavior).
                            clock.advance(1.0)
                            user2 = {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Continue on personal."}]}
                            b2_hist = [
                                user1,
                                {"type": "message", "role": "assistant", "status": "completed",
                                 "content": [{"type": "output_text", "text": a1_msg["content"][0]["text"]}]},
                                user2,
                            ]
                            sp2, _, ev_b2 = client_personal.post_responses(b2_hist)
                            self.assertEqual(sp2, 200)
                            b2_msg = [item for item in ev_b2[-1]["response"]["output"] if item["type"] == "message"][0]
                            self.assertEqual(b2_msg["content"][0]["text"], "routed-via-personal-2")
                            self.assertEqual(fake_net.responses_calls[1]["headers"]["authorization"], "Bearer synthetic-access-token-personal")

                            # 3. Switch back to A (work) on Turn 3: A's own reasoning handle & id restored -> zero invalid_reasoning_handle.
                            clock.advance(1.0)
                            user3 = {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Back to work."}]}
                            a3_hist = [
                                user1,
                                {"type": "reasoning", "id": a1_reasoning["id"], "summary": a1_reasoning["summary"],
                                 "encrypted_content": a1_reasoning["encrypted_content"]},
                                {"type": "message", "id": a1_msg["id"], "role": "assistant", "status": "completed",
                                 "content": [{"type": "output_text", "text": a1_msg["content"][0]["text"]}]},
                                user2,
                                {"type": "message", "role": "assistant", "status": "completed",
                                 "content": [{"type": "output_text", "text": b2_msg["content"][0]["text"]}]},
                                user3,
                            ]
                            sw3, _, ev_a3 = client_work.post_responses(a3_hist)
                            self.assertEqual(sw3, 200)
                            a3_msg = [item for item in ev_a3[-1]["response"]["output"] if item["type"] == "message"][0]
                            self.assertEqual(a3_msg["content"][0]["text"], "routed-via-work-3")
                            self.assertEqual(fake_net.responses_calls[2]["headers"]["authorization"], "Bearer synthetic-access-token")

                            # 4. GPT -> text-only -> GPT: send conversation (reasoning dropped, ids stripped) to text-only, then back to A.
                            clock.advance(1.0)
                            user4 = {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Ask text-only."}]}
                            t4_hist = [
                                user1,
                                {"type": "message", "role": "assistant", "status": "completed",
                                 "content": [{"type": "output_text", "text": a1_msg["content"][0]["text"]}]},
                                user4,
                            ]
                            st4, _, ev_t4 = client_text_only.post_responses(t4_hist)
                            self.assertEqual(st4, 200)
                            t4_msg = [item for item in ev_t4[-1]["response"]["output"] if item["type"] == "message"][0]
                            self.assertEqual(t4_msg["content"][0]["text"], "routed-via-text-only-4")
                            self.assertEqual(len(text_only_calls), 1)
                            self.assertFalse(any(item.get("type") == "reasoning" for item in text_only_calls[0]["input"]))

                            clock.advance(1.0)
                            user5 = {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Back to GPT after text-only."}]}
                            a5_hist = [
                                user1,
                                {"type": "reasoning", "id": a1_reasoning["id"], "summary": a1_reasoning["summary"],
                                 "encrypted_content": a1_reasoning["encrypted_content"]},
                                {"type": "message", "id": a1_msg["id"], "role": "assistant", "status": "completed",
                                 "content": [{"type": "output_text", "text": a1_msg["content"][0]["text"]}]},
                                user4,
                                {"type": "message", "role": "assistant", "status": "completed",
                                 "content": [{"type": "output_text", "text": t4_msg["content"][0]["text"]}]},
                                user5,
                            ]
                            sw5, _, ev_a5 = client_work.post_responses(a5_hist)
                            self.assertEqual(sw5, 200)
                            a5_msg = [item for item in ev_a5[-1]["response"]["output"] if item["type"] == "message"][0]
                            self.assertEqual(a5_msg["content"][0]["text"], "routed-via-work-after-text-only-5")
                            self.assertEqual(len(fake_net.responses_calls), 4)

                            # 5. Verify HTTP 400 error text reaches the worker cleanly (e.g., foreign reasoning handle sent to B)
                            #    with zero upstream call, plus cross-slot worker token 401 isolation.
                            foreign_hist = [
                                user1,
                                {"type": "reasoning", "id": a1_reasoning["id"], "summary": a1_reasoning["summary"],
                                 "encrypted_content": a1_reasoning["encrypted_content"]},
                                user2,
                            ]
                            st_400, hdr_400, body_400 = client_personal.post_responses_raw(foreign_hist)
                            self.assertEqual(st_400, 400)
                            self.assertEqual(hdr_400.get("content-type"), "application/json")
                            err_400 = json.loads(body_400.decode("utf-8"))
                            self.assertEqual(err_400["error"]["code"], "invalid_reasoning_handle")
                            self.assertTrue(err_400["error"]["message"])
                            st_wrong_p, _, _ = client_personal.post_responses_raw([user1], api_key=work_token)
                            self.assertEqual(st_wrong_p, 401)
                            st_wrong_w, _, _ = client_work.post_responses_raw([user1], api_key=personal_token)
                            self.assertEqual(budget_work._used, 3)
                            self.assertEqual(budget_personal._used, 1)
                            self.assertEqual(budget_coord._total_used, 4)
                            self.assertEqual(budget_work._uncertain_charges, 0)
                            self.assertEqual(budget_personal._uncertain_charges, 0)
                            self.assertEqual(st_wrong_w, 401)
                            self.assertEqual(len(fake_net.responses_calls), 4)
                        finally:
                            for active_slot in (slot_work, slot_personal):
                                active_slot.close_broker()
                                active_slot.revoke_grant()
                            t_work.join(timeout=5.0)
                            t_personal.join(timeout=5.0)
                        self.assertFalse(t_work.is_alive())
                        self.assertFalse(t_personal.is_alive())

            fake_net.join_all()
            self.assertEqual(relay_errors, [])
            self.assertEqual(text_only_errors, [])
            self.assertEqual(revocations, [])

            usage_log = state_dir / "session_usage.jsonl"
            usage_text = usage_log.read_text(encoding="utf-8")
            self._assert_no_secrets_leaked(
                synthetic_secrets,
                opencode_cfg=json.dumps(opencode_cfg),
                ev_a1=json.dumps(ev_a1),
                ev_b2=json.dumps(ev_b2),
                ev_a3=json.dumps(ev_a3),
                ev_t4=json.dumps(ev_t4),
                ev_a5=json.dumps(ev_a5),
                err_400=body_400.decode("utf-8"),
                usage_log=usage_text,
                terminal="\n".join(terminal.lines),
            )
            usage_rows = [json.loads(line) for line in usage_text.splitlines() if line.strip()]
            self.assertEqual(
                [(row["profile"], row["outcome"]) for row in usage_rows],
                [
                    ("work", "completed"),
                    ("personal", "completed"),
                    ("work", "completed"),
                    ("work", "completed"),
                ],
            )
            for closed_port in (port_work, port_personal):
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                    self.assertNotEqual(probe.connect_ex((relay_host, closed_port)), 0)

        threads_after = set(threading.enumerate())
        self.assertEqual(threads_after, threads_before, f"Leaked threads: {threads_after - threads_before}")
        fds_after = _open_fds()
        self.assertEqual(fds_after, fds_before, f"Leaked FDs: {fds_after - fds_before}")

    def test_durable_ordinary_hold_persists_across_relaunch_and_clears_on_recover_hold(self):
        from oc_openai.cli import run as openai_cli_run
        from oc_openai.session_adapter import OpenAISessionAdapter
        from oc_providers.contracts import ProviderInstanceSpec, ReadinessState
        from oc_providers.launch_limits import LaunchBudgetCoordinator
        from oc_providers.ordinary_holds import derive_openai_account_key

        threads_before = set(threading.enumerate())
        fds_before = _open_fds()
        with ExitStack() as stack:
            clock = FakeClock()
            host = PhysicalHost("c" * 64, "33333333-4444-5555-6666-777777777777")
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="oc-l2-e2e-")))
            os.chmod(root, 0o700)
            state_parent = _make_profile_state_parent(stack, "oc-l2-st-")
            state_dir = state_parent / "openai_state"
            cert_dir = root / "certs"
            slot_root = root / "slot"
            for d in (state_dir, cert_dir, slot_root):
                d.mkdir(mode=0o700)

            def _overage_events(call_idx: int, _body: dict, _headers: dict) -> list[dict]:
                msg = {
                    "id": f"msg_ov_{call_idx}",
                    "type": "message",
                    "role": "assistant",
                    "status": "completed",
                    "content": [{"type": "output_text", "text": "overage-turn", "annotations": []}],
                }
                return [
                    {
                        "type": "response.created",
                        "response": {
                            "id": f"resp_ov_{call_idx}", "object": "response",
                            "model": _MODEL, "status": "in_progress", "output": [],
                        },
                    },
                    {"type": "response.output_item.added", "output_index": 0, "item": {**msg, "status": "in_progress", "content": []}},
                    {"type": "response.content_part.added", "item_id": msg["id"], "output_index": 0, "content_index": 0, "part": {"type": "output_text", "text": "", "annotations": []}},
                    {"type": "response.output_text.delta", "item_id": msg["id"], "output_index": 0, "content_index": 0, "delta": "overage-turn"},
                    {"type": "response.output_text.done", "item_id": msg["id"], "output_index": 0, "content_index": 0, "text": "overage-turn"},
                    {"type": "response.content_part.done", "item_id": msg["id"], "output_index": 0, "content_index": 0, "part": {"type": "output_text", "text": "overage-turn", "annotations": []}},
                    {"type": "response.output_item.done", "output_index": 0, "item": msg},
                    {
                        "type": "response.completed",
                        "response": {
                            "id": f"resp_ov_{call_idx}",
                            "object": "response",
                            "model": _MODEL,
                            "status": "completed",
                            "output": [msg],
                            "usage": {"input_tokens": 950_000, "output_tokens": 500, "total_tokens": 950_500},
                        },
                    },
                ]

            fake_net = FakeOpenAINetworkEnd(cert_dir, _overage_events)
            stack.callback(fake_net.join_all)
            stack.enter_context(patch.object(openai_responses, "_connect", side_effect=fake_net.connect))
            browser = _SyntheticOAuthBrowser("oaiapp_l2_e2e")
            verifier = _SyntheticIDTokenVerifier()

            def _make_conn(directory):
                return Connection(
                    directory, verifier=verifier, browser=browser,
                    clock=clock.time, host_probe=lambda: host,
                )

            backend = ProfileBackend(state_dir, connection=_make_conn)
            try:
                backend.connect("work")
            finally:
                browser.join()
            backend.select("work")

            adapter = OpenAISessionAdapter(backend)
            spec = ProviderInstanceSpec("openai", "work", True, "subscription")
            pf1 = adapter.preflight_instance(spec)
            self.assertIs(pf1.readiness, ReadinessState.READY)

            relay_host = _reserve_exclusive_loopback_host(stack, guard_port=8401)
            relay_port = 8410
            worker_token = "tok-l2-e2e-" + "a" * 24
            slot_root = _make_short_slot_root(stack, prefix="oc-chat-")
            budget = LaunchBudgetCoordinator().budget_for("openai--work", "openai/work", max_requests=5, max_concurrent=2)
            opencode_cfg = {
                "model": f"openai--work/{_MODEL}",
                "providers": {
                    "openai--work": {
                        "settings": {"baseURL": f"http://127.0.0.1:{relay_port}/v1", "apiKey": worker_token, "store": False},
                        "models": {_MODEL: {"capabilities": {"tools": False}}},
                    }
                },
            }
            with patch.object(session_relay, "PROVIDER", (relay_host, 8401)):
                with adapter.open_slot(
                    pf1, slot_index=0, slot_root=slot_root, port=relay_port,
                    worker_token=worker_token, acknowledged_exposure_digest=None,
                    on_revoke=lambda _i: None, request_budget=budget,
                ) as slot:
                    def _dispatch_one(worker_sock, lease, proof) -> None:
                        if not lease.active():
                            return
                        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as broker_sock:
                            broker_sock.settimeout(managed_relay.GRANT_POLL)
                            broker_sock.connect(str(slot.job.provider_socket))
                            session_relay.forward_stream(
                                worker_sock, broker_sock, lease, proof, time.monotonic() + session_relay.STREAM_TIMEOUT
                            )

                    relay_errors: list[BaseException] = []
                    with patch.object(session_relay, "_handle_client", side_effect=_dispatch_one):
                        def _serve() -> None:
                            try:
                                session_relay.serve(slot.job.lease, slot.job.relay_proof, port=relay_port)
                            except BaseException as exc:
                                relay_errors.append(exc)

                        t_relay = threading.Thread(target=_serve, name="e2e-l2-relay", daemon=True)
                        t_relay.start()
                        try:
                            slot.activate_route()
                            _wait_for_relay_ready(relay_host, relay_port, relay_errors, t_relay)
                            client = StrictStockOpenCodeClient(opencode_cfg, provider_id="openai--work", connect_host=relay_host)
                            st1, _, _ = client.post_responses([
                                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "trigger overage"}]}
                            ])
                            self.assertEqual(st1, 200)
                            # Second turn in same launch is blocked with 400 overage_hold!
                            st2, _, body2 = client.post_responses_raw([
                                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "blocked"}]}
                            ])
                            self.assertEqual(st2, 400)
                            self.assertIn(b"overage_hold", body2)
                        finally:
                            slot.close_broker()
                            slot.revoke_grant()
                            t_relay.join(timeout=5.0)
                        self.assertEqual(relay_errors, [])
            fake_net.join_all()

            # Relaunch preflight (new adapter) sees durable HELD with ZERO new /models calls!
            models_before = len(fake_net.models_calls)
            pf2 = OpenAISessionAdapter(backend).preflight_instance(spec)
            self.assertIs(pf2.readiness, ReadinessState.HELD)
            self.assertEqual(pf2.ordinary_hold.reason, "overage_hold")
            self.assertEqual(len(fake_net.models_calls), models_before)

            # Attended `recover-hold work` archives and clears the hold -> next preflight is READY!
            class _AttendTerm:
                def __init__(self): self.lines = []
                def attended(self): return True
                def write(self, msg): self.lines.append(msg)
                error = write
                def confirm(self, msg): self.lines.append(msg); return True

            term = _AttendTerm()
            rc = openai_cli_run(["recover-hold", "work"], terminal=term, backend_factory=lambda: backend)
            self.assertEqual(rc, 0, term.lines)
            acct_key, _ = backend.resolve_saved_account_key("work")
            rec_dir = state_dir / "ordinary-holds" / acct_key / "recovered"
            self.assertEqual(len(list(rec_dir.glob("*.json"))), 1)
            pf3 = OpenAISessionAdapter(backend).preflight_instance(spec)
            self.assertIs(pf3.readiness, ReadinessState.READY)

        threads_after = set(threading.enumerate())
        self.assertEqual(threads_after, threads_before, f"Leaked threads: {threads_after - threads_before}")
        fds_after = _open_fds()
        self.assertEqual(fds_after, fds_before, f"Leaked FDs: {fds_after - fds_before}")


class TestMainOcSandboxClaudeAndGeminiRefusalsOffline(unittest.TestCase):
    """Verify exact refusal points for Claude and Gemini through plain `oc-sandbox` on main 8f6aab85.

    Does NOT invent missing production adapters, brokers, or CLI commands.
    """

    def _make_connected_openai_backend(self, stack: ExitStack) -> tuple[ProfileBackend, FakeOpenAINetworkEnd]:
        clock = FakeClock()
        host = PhysicalHost("b" * 64, "22222222-3333-4444-5555-666666666666")
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="oc-cg-e2e-")))
        os.chmod(root, 0o700)
        state_parent = _make_profile_state_parent(stack, "oc-cg-st-")
        state_dir = state_parent / "openai_state"
        cert_dir = root / "certs"
        state_dir.mkdir(mode=0o700)
        cert_dir.mkdir(mode=0o700)

        fake_net = FakeOpenAINetworkEnd(cert_dir, _build_gpt_conversation_events)
        stack.callback(fake_net.join_all)
        stack.enter_context(patch.object(openai_responses, "_connect", side_effect=fake_net.connect))
        browser = _SyntheticOAuthBrowser("oaiapp_main_e2e_cg")

        def _make_conn(directory):
            return Connection(
                directory,
                verifier=_SyntheticIDTokenVerifier(),
                browser=browser,
                clock=clock.time,
                host_probe=lambda: host,
            )

        backend = ProfileBackend(state_dir, connection=_make_conn)
        try:
            backend.connect("work")
        finally:
            browser.join()
        backend.select("work")
        return backend, fake_net

    def test_claude_and_gemini_refused_in_registry_planner_config_and_slot_open(self):
        threads_before = set(threading.enumerate())
        fds_before = _open_fds()

        with ExitStack() as stack:
            backend, fake_net = self._make_connected_openai_backend(stack)
            adapters = _isolated_session_adapters(stack, backend)

            # 1. Production registry binds claude to closed-route ClaudeT2cSessionAdapter and google to GoogleSessionAdapter.
            claude_adapter = adapters["claude"]
            self.assertIsInstance(claude_adapter, ClaudeT2cSessionAdapter)
            self.assertFalse(claude_adapter.is_qualified("subscription", "sandbox"))
            self.assertEqual(claude_adapter.discover_instances(), ())
            self.assertEqual(claude_adapter.selection_state(), PersistedSelection(SelectionState.UNSET))

            claude_spec = ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription")
            claude_pf = claude_adapter.preflight_instance(claude_spec)
            self.assertEqual(
                claude_pf,
                InstancePreflight(
                    spec=claude_spec,
                    readiness=ReadinessState.UNQUALIFIED,
                    route_policy="Claude is not available yet: required protections are still missing.",
                ),
            )

            with self.assertRaises(ProviderIntegrityError) as cfg_err:
                claude_adapter.provider_config_entry(claude_pf, port=8402, worker_token="tok-unused")
            self.assertEqual(cfg_err.exception.code, "route_unqualified")

            slot_root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="oc-claude-")))
            with self.assertRaises(ProviderIntegrityError) as slot_err:
                with claude_adapter.open_slot(
                    claude_pf,
                    slot_index=1,
                    slot_root=slot_root,
                    port=8402,
                    worker_token="tok-unused",
                    acknowledged_exposure_digest=None,
                    on_revoke=lambda _idx: None,
                ):
                    self.fail("open_slot unexpectedly succeeded for claude")
            self.assertEqual(slot_err.exception.code, "route_unqualified")

            # Google is now qualified via GoogleSessionAdapter (isolated empty loader -> disconnected when not connected).
            self.assertIsInstance(adapters["google"], GoogleSessionAdapter)
            self.assertTrue(adapters["google"].is_qualified("subscription", "sandbox"))

            # 2. Narrowed launch with no label -> no_active_selection for both claude and unconnected google.
            for kind in ("claude", "google"):
                with self.assertRaises(LaunchRefusedError) as no_sel:
                    plan_interactive_launch(
                        instance_name="default",
                        cwd="project",
                        provider_filter=kind,
                        cli_ui_mode="default",
                        config=None,
                        adapters=adapters,
                        terminal=_AutoConfirmTerminal(),
                    )
                self.assertEqual(no_sel.exception.code, "no_active_selection")
                self.assertEqual(
                    str(no_sel.exception),
                    f"No active '{kind}' registration selected. Run `oc-sandbox {kind} connect <label>` first.",
                )

            # 3. Narrowed launch with explicit label -> route_unqualified for claude, provider_disconnected for unconnected google.
            with self.assertRaises(LaunchRefusedError) as unqual:
                plan_interactive_launch(
                    instance_name="default",
                    cwd="project",
                    provider_filter="claude/work",
                    cli_ui_mode="default",
                    config=None,
                    adapters=adapters,
                    terminal=_AutoConfirmTerminal(),
                )
            self.assertEqual(unqual.exception.code, "route_unqualified")
            self.assertEqual(
                str(unqual.exception),
                "Provider instance 'claude/work' (subscription) is not qualified for sandbox launch.",
            )
            with self.assertRaises(LaunchRefusedError) as disc:
                plan_interactive_launch(
                    instance_name="default",
                    cwd="project",
                    provider_filter="google/work",
                    cli_ui_mode="default",
                    config=None,
                    adapters=adapters,
                    terminal=_AutoConfirmTerminal(),
                )
            self.assertEqual(disc.exception.code, "provider_disconnected")

            # 4. providers.toml with ONLY Claude and unconnected Gemini enabled -> no_admitted_providers.
            only_cg_cfg = ProviderConfig(
                instances=(
                    ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription"),
                    ProviderInstanceSpec(kind="google", label="work", enabled=True, auth_mode="subscription"),
                ),
                provider_defaults={},
                launch=LaunchDefaults(),
            )
            only_cg_term = _AutoConfirmTerminal()
            with self.assertRaises(LaunchRefusedError) as no_admitted:
                plan_interactive_launch(
                    instance_name="default",
                    cwd="project",
                    provider_filter="",
                    cli_ui_mode="default",
                    config=only_cg_cfg,
                    adapters=adapters,
                    terminal=only_cg_term,
                )
            self.assertEqual(no_admitted.exception.code, "no_admitted_providers")
            self.assertEqual(
                only_cg_term.lines,
                [
                    "Excluded provider claude/work: subscription route is not yet qualified for sandbox launch (zero relay started).",
                    "Excluded provider google/work: disconnected (zero relay started).",
                ],
            )

            # 5. providers.toml with OpenAI + Claude + unconnected Gemini -> Claude & Gemini excluded; opencode.json contains ONLY OpenAI.
            mixed_cfg = ProviderConfig(
                instances=(
                    ProviderInstanceSpec(kind="openai", label="work", enabled=True, auth_mode="subscription"),
                    ProviderInstanceSpec(kind="claude", label="work", enabled=True, auth_mode="subscription"),
                    ProviderInstanceSpec(kind="google", label="work", enabled=True, auth_mode="subscription"),
                ),
                provider_defaults={},
                launch=LaunchDefaults(),
            )
            mixed_term = _AutoConfirmTerminal()
            plan = plan_interactive_launch(
                instance_name="default",
                cwd="project",
                provider_filter="",
                cli_ui_mode="default",
                config=mixed_cfg,
                adapters=adapters,
                terminal=mixed_term,
            )
            self.assertEqual([item.spec.scoped_id for item in plan.admitted], ["openai--work"])
            self.assertEqual(
                {(ex.kind, ex.label, ex.reason) for ex in plan.excluded},
                {("claude", "work", "unqualified"), ("google", "work", "disconnected")},
            )
            opencode_cfg = build_multi_provider_opencode_config(
                plan=plan,
                adapters=adapters,
                slot_ports={"openai--work": 8401},
                slot_tokens={"openai--work": "tok-mixed-only-openai"},
            )
            self.assertEqual(list(opencode_cfg["providers"].keys()), ["openai--work"])
            self.assertNotIn("claude--work", opencode_cfg["providers"])
            self.assertNotIn("google--work", opencode_cfg["providers"])
            fake_net.join_all()

        threads_after = set(threading.enumerate())
        self.assertEqual(threads_after, threads_before, f"Leaked threads: {threads_after - threads_before}")
        fds_after = _open_fds()
        self.assertEqual(fds_after, fds_before, f"Leaked FDs: {fds_after - fds_before}")

    def test_claude_and_gemini_refused_by_oc_sandbox_cli_option_parser(self):
        """Plain `oc-sandbox --provider claude` and invalid Google labels die before any container/Podman step."""
        with tempfile.TemporaryDirectory(prefix="oc-cli-home-") as base_str:
            base = Path(base_str)
            os.chmod(base, 0o700)
            script = launcher_checkout(base)
            home = base / "home"
            tmp_dir = base / "tmp"
            stub_bin = base / "stub-bin"
            stub_log = base / "stub-calls.log"
            for d in (home, tmp_dir, stub_bin):
                d.mkdir(mode=0o700)
            for rel in (".local/share/oc-sandbox", ".config/oc-sandbox", ".local/bin", ".config/systemd/user", "opencode-sandbox"):
                p = home / rel
                p.mkdir(parents=True, mode=0o700, exist_ok=True)
            quoted_stub_log = shlex.quote(str(stub_log))
            for tool in ("podman", "distrobox-host-exec", "systemctl", "curl", "wget"):
                stub_path = stub_bin / tool
                stub_path.write_text(
                    "#!/bin/sh\n"
                    f"printf '%s %s\\n' '{tool}' \"$*\" >> {quoted_stub_log}\n"
                    f"printf 'FAIL-CLOSED STUB INVOKED: %s %s\\n' '{tool}' \"$*\" >&2\n"
                    "exit 99\n",
                    encoding="utf-8",
                )
                os.chmod(stub_path, 0o700)

            env = {
                "HOME": str(home),
                "TMPDIR": str(tmp_dir),
                "XDG_DATA_HOME": str(home / ".local/share"),
                "XDG_CONFIG_HOME": str(home / ".config"),
                "PATH": f"{stub_bin}:/usr/bin:/bin",
                "LANG": "C.UTF-8",
            }
            for target in ("claude", "claude/work"):
                proc = subprocess.run(
                    ["/bin/bash", str(script), "--provider", target],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertFalse(
                    stub_log.exists(),
                    f"Fail-closed host stub stopped --provider {target}: "
                    f"{stub_log.read_text(encoding='utf-8').strip() if stub_log.exists() else ''}",
                )
                self.assertEqual(proc.returncode, 2, f"Expected rc=2 refusal for --provider {target}")
                self.assertEqual(
                    proc.stderr.strip(),
                    "oc-sandbox: Claude is not available yet: required protections are still missing.",
                )
            proc = subprocess.run(
                ["/bin/bash", str(script), "claude", "connect", "work"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertFalse(
                stub_log.exists(),
                f"Fail-closed host stub stopped `claude connect work`: "
                f"{stub_log.read_text(encoding='utf-8').strip() if stub_log.exists() else ''}",
            )
            self.assertEqual(proc.returncode, 2, "Expected rc=2 refusal for `claude connect work`")
            self.assertEqual(
                proc.stderr.strip(),
                "oc-sandbox: usage: oc-sandbox claude {connect LABEL --install-root PATH|attest-billing LABEL [--ttl-days N]|status|recover-hold LABEL|disconnect LABEL}",
            )
            # P3-1: bash --ttl-days rejects 64-bit wrap (2^64 + 1) and out-of-range values before Python
            for bad_ttl in ("18446744073709551617", "31", "0", "07"):
                proc_ttl = subprocess.run(
                    ["/bin/bash", str(script), "claude", "attest-billing", "work", "--ttl-days", bad_ttl],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(proc_ttl.returncode, 2, f"Expected rc=2 for --ttl-days {bad_ttl}: {proc_ttl.stderr}")
                self.assertTrue(
                    proc_ttl.stderr.strip().startswith("oc-sandbox: usage:"),
                    f"Expected shell wrapper refusal for --ttl-days {bad_ttl}, got: {proc_ttl.stderr!r}",
                )
                self.assertFalse(stub_log.exists(), f"Host stub should not run for bad --ttl-days {bad_ttl}")
            # `oc-sandbox google connect work` goes to the Google CLI before any host tool or network step. The CLI is
            # a stand-in here: the real one finds the account of the person who runs the tests, whatever HOME says.
            # Its refusal of a HOME that is not the account's is in test_provider_config.
            proc_g = subprocess.run(
                ["/bin/bash", str(script), "google", "connect", "work"],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertFalse(
                stub_log.exists(),
                f"Fail-closed host stub stopped `google connect work`: "
                f"{stub_log.read_text(encoding='utf-8').strip() if stub_log.exists() else ''}",
            )
            self.assertEqual(proc_g.returncode, 0, proc_g.stderr)
            self.assertEqual(json.loads(proc_g.stdout), ["oc_google/cli_entry.py", "local", "connect", "work"])
            for bad_google in (["google", "connect", "BAD_LABEL"], ["google", "recover-hold", "BAD_LABEL"]):
                proc_bad = subprocess.run(
                    ["/bin/bash", str(script), *bad_google],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertFalse(stub_log.exists())
                self.assertEqual(proc_bad.returncode, 2)


if __name__ == "__main__":
    unittest.main()
