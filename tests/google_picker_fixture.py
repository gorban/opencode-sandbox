"""Synthetic-only adapters for the isolated public Gemini picker fixture."""

from contextlib import contextmanager
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import socket
import stat
import threading
import time

from oc_openai.connection import ConnectionError
from oc_openai.managed.runtime import atomic_write
from oc_openai.session_adapter import OpenAISessionAdapter, _SlotReleaseGate
from oc_openai.session_broker import SessionBroker, SessionPolicy, _SessionJob, _build_relay_args
from oc_openai.session_protocol import RequestRefused
from oc_providers.catalog import expected_provider_display_name
from oc_providers.config import ProviderConfigError, _open_trusted_dir, load_provider_config_with_digest
from oc_providers.contracts import (
    InstancePreflight,
    PersistedSelection,
    ProviderIntegrityError,
    ProviderInstanceSpec,
    ReadinessState,
    RelayMountPaths,
    SelectionState,
    SlotHandle,
)
from oc_providers.launch_limits import (
    DEFAULT_MAX_CONCURRENT_REQUESTS,
    DEFAULT_MAX_REQUESTS_PER_INSTANCE,
    DEFAULT_MAX_USAGE_TOKENS_PER_INSTANCE,
    InstanceRequestBudget,
    LaunchBudgetCoordinator,
)
from oc_providers.ordinary_holds import OrdinaryHoldStore


class _FixtureRequestBudget(InstanceRequestBudget):
    """Synthetic fixture budget that does not trigger transport backoff on fixture-refused turns."""

    @contextmanager
    def attempt(self, *, worst_case_units: int, attempts: int = 1):
        with super().attempt(worst_case_units=worst_case_units, attempts=attempts) as state:
            try:
                yield state
            except RequestRefused:
                state["skip_backoff"] = True
                raise


MODEL = "shared-text-model"
OTHER_MODEL = "shared-text-model-v2"
ROUTES = ("openai/personal", "google/personal", "google/work")
PROMPT = "Describe a quiet fictional moon in one sentence."
MAX_PACKET = 1024
REPLY_PATTERN = r"The fictional moon glows silver\. Fixture [0-9a-f]{16}\."
DELIVERY_RECEIPT = "broker-delivery"
GUEST_ACCOUNT = "oc-gemini-picker"
MANIFEST = "google-picker-manifest.json"


def _mirror_matches(source, manifest_digest):
    def check(path, mode, kind):
        info = path.lstat()
        return (kind(info.st_mode) and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == mode
                and (kind != stat.S_ISREG or (info.st_nlink == 1 and 0 < info.st_size <= 1024 * 1024)))

    def fail(error):
        raise error

    if not check(source, 0o500, stat.S_ISDIR):
        return False
    digests = {}
    manifest = None
    for parent, dirs, files in os.walk(source, onerror=fail):
        path = Path(parent)
        if any(not check(path / name, 0o500, stat.S_ISDIR) for name in dirs):
            return False
        for name in files:
            node = path / name
            relative = node.relative_to(source).as_posix()
            if not check(node, 0o500 if relative == "oc-sandbox" else 0o400, stat.S_ISREG):
                return False
            data = node.read_bytes()
            if relative == MANIFEST:
                if sha256(data).hexdigest() != manifest_digest:
                    return False
                manifest = json.loads(data)
            else:
                digests[relative] = sha256(data).hexdigest()
                if len(digests) > 256:
                    return False
    return type(manifest) is dict and manifest.get("files") == digests


@dataclass(frozen=True)
class TurnBinding:
    route: str
    model: str
    incarnation: str
    config_digest: str

    def packet(self):
        return json.dumps({**asdict(self), "prompt": PROMPT}, sort_keys=True).encode("ascii")


class ConfirmedLaunch:
    """The fixture grants inference only after the launcher returns the confirmed plan."""

    def __init__(self, snapshot, current_snapshot):
        self._snapshot = snapshot
        self._current_snapshot = current_snapshot
        config, digest = snapshot
        if config is None or config.launch.default_provider is None or config.launch.default_model != MODEL:
            raise ValueError("The synthetic route must have an exact configured default.")
        self.selected = "/".join(config.launch.default_provider)
        self.digest = digest
        expected = {ProviderInstanceSpec(kind, label, True, "subscription")
                    for kind, label in (route.split("/") for route in ROUTES)}
        if self.selected not in ROUTES or set(config.instances) != expected or not re.fullmatch(r"[0-9a-f]{64}", digest or ""):
            raise ValueError("The synthetic provider configuration changed.")
        self._approved = None

    def confirm(self, plan):
        selected_models = [item.models for item in plan.admitted if item.spec.qualified_name == self.selected]
        if (
            self._approved is not None or plan.initial_provider_id != self.selected.replace("/", "--")
            or plan.initial_model != MODEL or selected_models != [(MODEL, OTHER_MODEL)]
            or {item.spec.qualified_name for item in plan.admitted} != set(ROUTES)
            or len(plan.admitted) != len(ROUTES) or self._current_snapshot() != self._snapshot
        ):
            raise ValueError("The confirmed synthetic launch plan or config changed.")
        self._approved = (self.selected, MODEL, self.digest)

    def permits(self, route, model, digest):
        return self._approved == (route, model, digest) and self._current_snapshot() == self._snapshot


def _allowed_turn(body, model):
    if (
        body.get("model") != model
        or body.get("tools") not in (None, [])
        or body.get("tool_choice") not in (None, "none", "auto")
        or body.get("parallel_tool_calls") is True
    ):
        return False
    items = body.get("input")
    if type(items) is not list or len(items) != 1:
        return False
    message = items[0]
    return (
        type(message) is dict and message.keys() == {"type", "role", "content"}
        and message["type"] == "message" and message["role"] == "user"
        and message["content"] in (PROMPT, [{"type": "input_text", "text": PROMPT}])
    )


def no_tool_opencode_config(config_payload):
    """Remove tool registrations from the synthetic worker's stock OpenCode configuration."""
    config = config_payload.copy()
    config.pop("mcp")
    config["permissions"] = [{"action": "*", "resource": "*", "effect": "deny"}]
    config["plugins"] = ["-opencode.tool.*"]
    config["snapshots"] = False
    return config


def _response_events(model, text):
    response = {"id": "resp_picker", "status": "in_progress", "model": model}
    item = {"id": "msg_picker", "type": "message", "role": "assistant", "status": "in_progress", "content": []}
    part = {"type": "output_text", "text": text}
    position = {"item_id": item["id"], "output_index": 0, "content_index": 0}
    done = {**item, "status": "completed", "content": [part]}
    yield {"type": "response.created", "response": response}
    yield {"type": "response.output_item.added", "output_index": 0, "item": item}
    yield {"type": "response.content_part.added", **position, "part": {**part, "text": ""}}
    yield {"type": "response.output_text.delta", **position, "delta": text}
    yield {"type": "response.output_text.done", **position, "text": text}
    yield {"type": "response.content_part.done", **position, "part": part}
    yield {"type": "response.output_item.done", "output_index": 0, "item": done}
    yield {
        "type": "response.completed",
        "response": {**response, "status": "completed", "output": [done],
                     "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}},
    }


class FakeConnection:
    """One Unix datagram is the entire synthetic upstream effect for this slot."""

    def __init__(self, binding, *, approved, attempt_dir, authority):
        self.binding = binding
        self.approved = approved
        self.attempt_dir = attempt_dir
        self.authority = authority
        self._spent = False
        self._fence = threading.Lock()
        self._transport, self.peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self._transport.setblocking(False)
        self.peer.settimeout(.1)
        self._stopped = threading.Event()
        self._failed = threading.Event()
        self._observer = threading.Thread(target=self._observe, daemon=True)
        self._observer.start()

    def require_active(self, binding):
        if binding is not self.binding or self._stopped.is_set() or self._failed.is_set():
            raise ConnectionError("connection_retired")

    def _observe(self):
        receipt = self.attempt_dir / (self.binding.route.replace("/", "--") + ".json")
        while not self._stopped.is_set():
            try:
                packet = self.peer.recv(MAX_PACKET + 1)
            except TimeoutError:
                continue
            try:
                if not self.approved or packet != self.binding.packet():
                    raise ValueError("unexpected synthetic upstream request")
                reply = f"The fictional moon glows silver. Fixture {secrets.token_hex(8)}."
                with receipt.open("x", encoding="ascii") as stream:
                    json.dump({"received": json.loads(packet), "reply": reply}, stream)
                self.peer.sendall(reply.encode("ascii"))
            except (OSError, ValueError):
                self._failed.set()
                return

    @contextmanager
    def interactive_responses(self, binding, body, before_write, *, write_fence, deadline, cancelled, **_):
        if not self.approved or not _allowed_turn(body, self.binding.model):
            raise RequestRefused(403, "fixture_turn_denied", "The synthetic turn was not approved.")
        packet = self.binding.packet()
        with self._fence, write_fence():
            self.require_active(binding)
            if self._spent or not self.authority() or cancelled.is_set() or time.monotonic() >= deadline:
                raise RequestRefused(403, "fixture_grant_closed", "The synthetic grant is closed.")
            before_write()
            self._spent = True
            if self._transport.send(packet) != len(packet):
                raise OSError("partial synthetic upstream write")

        while not cancelled.is_set() and time.monotonic() < deadline:
            self.require_active(binding)
            try:
                reply = self._transport.recv(MAX_PACKET + 1).decode("ascii")
            except BlockingIOError:
                cancelled.wait(.02)
                continue
            if not re.fullmatch(REPLY_PATTERN, reply):
                raise ValueError("invalid synthetic upstream text")
            yield _response_events(binding.model, reply)
            # A normal exit from SessionBroker's context follows stream finalization and the HTTP end chunk.
            # A truncated stream or failed write throws into the yield and never publishes this receipt.
            delivered = {"received": json.loads(packet), "reply": reply}
            atomic_write(self.attempt_dir / DELIVERY_RECEIPT, json.dumps(delivered).encode("ascii"))
            return
        raise TimeoutError("synthetic upstream response unavailable")

    def close(self):
        with self._fence:
            self._stopped.set()
        self._observer.join(timeout=2)
        if self._observer.is_alive():
            raise RuntimeError("synthetic peer retirement unverified")
        self._transport.close()
        self.peer.close()
        if self._failed.is_set():
            raise RuntimeError("synthetic peer received an invalid request")


class PickerAdapter:
    def __init__(self, kind, *, approved_launch, attempt_dir):
        self.kind = kind
        self.approved_launch = approved_launch
        self.attempt_dir = attempt_dir
        self.specs = tuple(
            ProviderInstanceSpec(kind, label, True, "subscription")
            for provider, label in (route.split("/") for route in ROUTES) if provider == kind
        )

    def is_qualified(self, auth_mode, placement):
        return auth_mode == "subscription" and placement == "sandbox"

    def active_label(self):
        return None

    def selection_state(self):
        return PersistedSelection(SelectionState.UNSET)

    def discover_instances(self):
        return ()

    def preflight_instance(self, instance):
        if instance not in self.specs:
            raise ProviderIntegrityError("fixture_config_drift", "Unexpected synthetic provider settings.")
        return InstancePreflight(instance, ReadinessState.READY, (MODEL, OTHER_MODEL), route_policy="synthetic")

    def provider_config_entry(self, preflight, *, port, worker_token, display_label):
        return {
            "name": expected_provider_display_name(preflight, display_label),
            "package": "@opencode/ai/providers/openai-compatible/responses",
            "settings": {"baseURL": f"http://127.0.0.1:{port}/v1", "apiKey": worker_token, "store": False},
            "models": {
                model: {
                    "name": f"{model} - {display_label}",
                    "capabilities": {"tools": False, "input": ["text"], "output": ["text"]},
                    "limit": {"context": 65536, "output": 2048},
                }
                for model in preflight.models
            },
        }

    @contextmanager
    def open_slot(self, preflight, *, slot_index, slot_root, port, worker_token,
                  acknowledged_exposure_digest, on_revoke, request_budget=None):
        if acknowledged_exposure_digest is not None or self.preflight_instance(preflight.spec) != preflight:
            raise ProviderIntegrityError("fixture_config_drift", "Synthetic slot preflight changed.")
        job = _SessionJob(slot_root, "inc_" + secrets.token_hex(16))
        job.prepare()
        release = _SlotReleaseGate()
        route = preflight.spec.qualified_name
        binding = TurnBinding(route, MODEL, job.incarnation, self.approved_launch.digest)
        broker = None
        connection = None
        try:
            connection = FakeConnection(
                binding, approved=route == self.approved_launch.selected, attempt_dir=self.attempt_dir,
                authority=lambda: self.approved_launch.permits(route, MODEL, binding.config_digest),
            )
            hold_dir = Path(slot_root) / "holds"
            hold_dir.mkdir(mode=0o700, exist_ok=True)
            os.chmod(hold_dir, 0o700)
            broker = SessionBroker(
                socket_path=job.provider_socket, relay_proof=job.relay_proof, worker_token=worker_token,
                lease=job.lease, connection=connection, binding=binding, models=preflight.models,
                profile_label=preflight.spec.label, expected_port=port,
                policy=SessionPolicy(
                    exposure_dir=self.attempt_dir,
                    on_revoke=lambda: on_revoke(slot_index),
                    request_budget=(
                        request_budget
                        if request_budget is not None
                        else _FixtureRequestBudget(
                            LaunchBudgetCoordinator(),
                            preflight.spec.scoped_id,
                            route,
                            DEFAULT_MAX_REQUESTS_PER_INSTANCE,
                            DEFAULT_MAX_CONCURRENT_REQUESTS,
                            DEFAULT_MAX_USAGE_TOKENS_PER_INSTANCE,
                        )
                    ),
                    ordinary_hold_store=OrdinaryHoldStore(hold_dir, self.kind, require_scope_key=False),
                    account_key=sha256(route.encode("ascii")).hexdigest(),
                ),
            )
            broker.start()

            def relay_args(spec):
                return _build_relay_args(spec, job, slot_index=slot_index, port=port, provider_label=route)

            def active_clients():
                with broker._lock:
                    return bool(broker._clients)

            yield SlotHandle(
                slot_index=slot_index, scoped_id=preflight.spec.scoped_id, provider_label=route, port=port,
                job=job, broker=object(), lease=object(), build_relay_args=relay_args,
                mark_relay_created=release.mark_relay_created, confirm_relay_removed=release.confirm_relay_removed,
                authorize_lease_release=release.authorize_release, deny_lease_release=release.deny_release,
                bind_release_authority=release.bind_authority, lease_release_confirmed=release.is_release_confirmed,
                relay_paths=RelayMountPaths(job.source_dir, job.provider_socket, job.grant, job.proof_file),
                revoke_grant=job.revoke, close_broker=broker.close, activate_route=job.activate,
                route_state=lambda: OpenAISessionAdapter._job_route_state(job),
                is_revoked=broker._revoked.is_set, has_active_clients=active_clients,
            )
        finally:
            try:
                try:
                    job.revoke()
                finally:
                    try:
                        if broker is not None:
                            broker.close()
                    finally:
                        if connection is not None:
                            connection.close()
            except BaseException:
                release.deny_release()
                raise
            if release.allows_release():
                release.record_outcome("removed")


def fixture_admission(config, digest):
    """Compose synthetic adapters around the exact public launch admission snapshot."""
    account = pwd.getpwuid(os.geteuid())
    home = Path(account.pw_dir).resolve(strict=True)
    sandbox = home / "opencode-sandbox"
    attempt = home / ".oc-gemini-picker/current"
    source = attempt / "source"
    if (
        account.pw_name != GUEST_ACCOUNT or os.geteuid() == 0
        or Path(__file__) != source / "oc_providers/google_picker_fixture.py"
    ):
        raise ValueError("The synthetic Google registry requires the sealed fixture account and source.")
    fd = _open_trusted_dir(attempt, sandbox=sandbox)
    if fd is None:
        raise ValueError("The synthetic launch attempt is missing.")
    try:
        attempt_stat = os.fstat(fd)
        if attempt_stat.st_uid != os.geteuid() or stat.S_IMODE(attempt_stat.st_mode) != 0o700:
            raise ValueError("the guest launch mirror requires a private attempt directory")
        with os.fdopen(os.open("source-pin", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd),
                       "rb") as pin:
            info = os.fstat(pin.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_nlink != 1 or info.st_size != 64):
                raise ValueError("invalid guest mirror source pin")
            manifest_digest = pin.read(65).decode("ascii")
        lock_fd = os.open("launch", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                          0o600, dir_fd=fd)
        os.close(lock_fd)
    finally:
        os.close(fd)
    def current_snapshot():
        try:
            matched = attempt.stat(follow_symlinks=False)
            if (matched.st_dev, matched.st_ino) == (attempt_stat.st_dev, attempt_stat.st_ino) and _mirror_matches(
                source, manifest_digest,
            ):
                return load_provider_config_with_digest()
        except (OSError, ProviderConfigError, ValueError):
            return None
        return None

    snapshot = (config, digest)
    if current_snapshot() != snapshot:
        raise ValueError("The synthetic launch attempt changed.")
    approved_launch = ConfirmedLaunch(snapshot, current_snapshot)
    fixture_adapters = {kind: PickerAdapter(kind, approved_launch=approved_launch, attempt_dir=attempt)
                        for kind in ("openai", "google")}
    return fixture_adapters, approved_launch.confirm
