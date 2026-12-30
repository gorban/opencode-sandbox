"""Host-side interactive ChatGPT Responses broker and foreground pod supervisor."""

from collections.abc import Callable, Mapping, Sequence
from contextlib import contextmanager, nullcontext, suppress
from dataclasses import dataclass
import fcntl
import hashlib
import hmac
import inspect
import json
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time

from oc_orchestrator.runtime import get_host_mode
from oc_providers.catalog import (
    CHROME_DEVTOOLS_MCP_COMMAND,
    DIALOG_REPAIR_MOUNT,
    LaunchRefusedError,
    build_multi_provider_opencode_config,
    claude_dialog_repair_eligible,
    parse_provider_filter,
    plan_interactive_launch,
    validate_opencode_config,
)
from oc_providers.config import (
    LaunchDefaults,
    ProviderConfigError,
    _account_home,
    _check_dir_stat,
    _inside_sandbox,
    default_config_dir,
    load_provider_config,
)
from oc_providers.contracts import (
    ProviderIntegrityError,
    RELAY_PORT_MAX,
    RELAY_PORT_MIN,
    RelayMountPaths,
    SlotHandle,
)
from oc_providers.launch_limits import (
    BudgetExceededError,
    LaunchBudgetCoordinator,
    compute_worst_case_turn_tokens,
    has_replayed_reasoning_items,
    resolve_effective_instance_limits,
)
from oc_providers.ordinary_holds import (
    LiveSlotLock,
    OrdinaryHoldActiveError,
    OrdinaryHoldError,
    OrdinaryHoldLockBusyError,
    OrdinaryHoldRecord,
    OrdinaryHoldStore,
    PendingSendEntry,
    PendingWriteDirSyncError,
)
from oc_providers.prepared_route import PreparedRouteGrant, build_prepared_worker_config
from oc_providers.registry import default_session_adapters
from .cli import Reason, RouteUnavailable, StreamTerminal, report_failure
from .connection import ConnectionError
from .connection_state import CONTEXT_TOO_LONG, decode_json
from .exposure import ExposureError, ExposureLedger
from .live import make_backend
from .profiles import ProfileError
from .proof_gate import ProofGateError
from .responses import encode_responses_body
from .session_attach import filtered_attach_evidence, private_shared_file, verify_shared_file
from .session_relay import READY_MARKER, RELAY_MEMORY_LIMIT, readiness_mac
from .managed import relay as relay_mod
from .managed.runtime import (
    HOST_SPAWN,
    IMAGE_ID,
    JobRuntimeError,
    MOUNT_LABEL,
    PROCESS_LABEL,
    SHARED_TMP,
    account_home,
    atomic_write,
    check_devbox,
    check_host,
    host_output,
    inspected,
    limited_operation_wait,
    podman,
)
from .responses import INTERACTIVE_STREAM_LIMITS, StreamFailure
from .session_protocol import (
    CONTEXT_TOO_LONG_MESSAGE,
    MAX_INTERACTIVE_BODY,
    MAX_INTERACTIVE_HEADER,
    ReasoningVault,
    RequestRefused,
    SessionStreamProjector,
    StreamAborted,
    VALID_REASONING_EFFORTS,
    encode_chunk,
    format_error_response,
    format_models_response,
    parse_worker_request,
    resolve_openai_model_metadata,
    sse_response_headers,
)

SESSION_TTL_NS = 12 * 3600 * 10**9
TURN_TIMEOUT_SECONDS = 300
HIGH_EFFORT_TURN_TIMEOUT_SECONDS = 600
_TRANSIENT_LOCK_RETRY_SECONDS = 5.0
_HIGH_EFFORT_LEVELS = frozenset({"xhigh", "max"})
_VALID_REASONING_EFFORT_SET = frozenset(VALID_REASONING_EFFORTS)
_COMPLETED_FRAME_PREFIX = b"event: response.completed\n"
_SESSION_INACTIVE_MSG = "ChatGPT session is no longer active."
MAX_CLIENTS = 8
MAX_REQUEST_FRAME = MAX_INTERACTIVE_HEADER + 4 + MAX_INTERACTIVE_BODY
REQUEST_LENGTH = struct.Struct("!I")
USAGE_LOG_LIMIT = 512 * 1024
USAGE_LOG_NAME = "session_usage.jsonl"
_INSTANCE_NAME = re.compile(r"(?:default|[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?)\Z")
_LEVEL_RE = re.compile(r"s0:c(\d+),c(\d+)\Z", re.ASCII)
_MEM_RE = re.compile(r"[1-9]\d{0,5}[kmgKMG]?\Z", re.ASCII)
_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_PROFILE_NAME_RE = re.compile(r"seccomp-([0-9a-f]{32})\.json\Z", re.ASCII)
_REL_SEG_RE = re.compile(r"[A-Za-z0-9._@+-]+\Z")
_TERM_RE = re.compile(r"[A-Za-z0-9._+-]{1,64}\Z")
_ATTACH_REAP_SECONDS = 2
_PORT_KEY_RE = re.compile(r"(\d+)/tcp\Z", re.ASCII)
_PORT_LABEL_RE = re.compile(r"\d+:\d+\Z", re.ASCII)
_RELAY_MODULE = "relay.py"
_SESSION_RELAY_MODULE = "session_relay.py"
_IMAGE_DIGEST_PREFIX = "sha256:"
_SANDBOX_LABEL = "oc.sandbox"
_INSTANCE_LABEL = "oc.instance"
_ROLE_LABEL = "oc.role"
_ERR_UNTRUSTED_LOCK = "Untrusted session lock directory"
_ERR_LOCK_CHANGED = "Session lock directory changed during acquisition"
_ERR_CLEANUP_DEADLINE = "Provider session cleanup deadline expired"
_RESERVED_INSTANCES = frozenset({
    "agent", "chromium", "chrome", "postgres", "pg", "dind", "home",
    "openai-relay", "openai-home", "relay",
})
_RELAY_INSTANCE_RE = re.compile(r"relay(?:-\d+)?\Z", re.ASCII)
_BASE_SPEC_KEYS = frozenset({
    "instance", "pod", "agent", "relay", "relay_image", "agent_image",
    "agent_mem", "level", "sandbox", "cwd", "home_vol", "chromium",
    "postgres", "pg_secret", "dind", "dind_run",
    "seccomp", "seccomp_digest", "hardening",
})
_OPTIONAL_SPEC_KEYS = frozenset({"provider_filter", "cli_ui_mode"})
_SPEC_KEYS = _BASE_SPEC_KEYS | _OPTIONAL_SPEC_KEYS
_VALID_CLI_UI_MODES = frozenset({"default", "full", "mini"})

_ERR_PROOF_NOT_ARMED = "proof_gate_not_armed"
_EXPOSURE_REFUSALS = frozenset({
    "exposure_hold_active", "exposure_hold_changed", "invalid_exposure_record",
    "untrusted_exposure_store", "exposure_store_unavailable",
})
_OPERATION_CANCELLED = "openai_operation_cancelled"

_ERROR_MAP = {
    "chatgpt_usage_limit": (429, "rate_limit_exceeded", "ChatGPT plan usage limit reached."),
    "chatgpt_auth_rejected": (401, "auth_rejected", "ChatGPT authentication was rejected."),
    "chatgpt_access_refused": (403, "access_refused", "ChatGPT access was refused."),
    "chatgpt_plan_ineligible": (403, "plan_ineligible", "ChatGPT plan is not eligible for this route."),
    "chatgpt_route_unavailable": (503, "route_unavailable", "ChatGPT route is unavailable."),
    "chatgpt_request_unsupported": (400, "request_unsupported", "Request capability is unsupported."),
    "chatgpt_reasoning_effort_unsupported": (
        400,
        "reasoning_effort_unsupported",
        "Requested reasoning effort is not supported for this model on this ChatGPT plan.",
    ),
    "connection_storage_busy": (503, "storage_busy", "ChatGPT session state is temporarily busy; retry shortly."),
    "profile_storage_busy": (503, "storage_busy", "ChatGPT profile state is temporarily busy; retry shortly."),
    "provider_request_too_large": (
        413,
        "request_too_large",
        "Request exceeds the sandbox size limit after reasoning expansion. Run /compact or start a new session to shorten the conversation.",
    ),
    "chatgpt_context_too_long": (400, CONTEXT_TOO_LONG, CONTEXT_TOO_LONG_MESSAGE),
    "chatgpt_usage_unavailable": (503, "usage_unavailable", "ChatGPT usage service is unavailable."),
    "chatgpt_unavailable": (503, "provider_unavailable", "OpenAI is temporarily unavailable."),
    "openai_model_unavailable": (400, "model_unavailable", "Requested model is unavailable on this plan."),
    "connection_retired": (401, "session_revoked", "ChatGPT session has been disconnected or revoked."),
    "openai_operation_timed_out": (504, "timeout", "Upstream response timed out."),
    _OPERATION_CANCELLED: (503, "cancelled", "Request was cancelled."),
    "exposure_hold_active": (403, "exposure_hold", "ChatGPT interactive dispatch is blocked by an exposure hold."),
    "exposure_hold_changed": (403, "exposure_hold", "ChatGPT exposure hold changed; interactive dispatch blocked."),
    "exposure_lock_busy": (503, "exposure_busy", "ChatGPT exposure ledger is temporarily busy; retry shortly."),
    "ordinary_hold_lock_busy": (503, "ordinary_hold_busy", "Ordinary hold store is temporarily busy; retry shortly."),
    "invalid_exposure_record": (403, "exposure_hold", "ChatGPT exposure record is invalid; interactive dispatch blocked."),
    "untrusted_exposure_store": (403, "exposure_hold", "ChatGPT exposure store failed trust checks."),
    _ERR_PROOF_NOT_ARMED: (403, _ERR_PROOF_NOT_ARMED, "Proof gate is closed during discovery."),
    "proof_gate_spent": (403, "proof_gate_spent", "Proof gate single-send latch already spent."),
    "proof_gate_incarnation_mismatch": (403, "proof_gate_incarnation_mismatch", "Proof gate job incarnation mismatch."),
    "proof_slot_not_approved": (403, "proof_slot_not_approved", "Slot is not approved for this proof run."),
    "proof_gate_foreground_lost": (403, "proof_gate_foreground_lost", "Foreground workstation terminal authority lost."),
    "proof_gate_approval_drift": (403, "proof_gate_approval_drift", "Approved registration or provider policy drifted."),
    "proof_evidence_sync_failed": (403, "proof_evidence_sync_failed", "Durable proof evidence sync failed."),
    "proof_gate_relay_unverified": (403, "proof_gate_relay_unverified", "Replacement turn relay verification incomplete."),
    "exposure_history_mutated": (403, "exposure_history_mutated", "Exposure history changed before proof write."),
    "exposure_store_unavailable": (403, "exposure_hold", "ChatGPT exposure store is unavailable."),
    "provider_tls_close_timeout": (502, "provider_error", "OpenAI stream did not close cleanly."),
}


def append_session_usage(state_dir: Path, entry: dict) -> None:
    """Append one redacted, size-bounded JSONL accounting entry under flock."""
    line = (json.dumps(entry, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")
    flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        dir_fd = os.open(state_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return
    try:
        dir_info = os.fstat(dir_fd)
        if dir_info.st_uid != os.getuid() or dir_info.st_mode & 0o077:
            return
        fd = os.open(USAGE_LOG_NAME, flags, 0o600, dir_fd=dir_fd)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077 or info.st_nlink != 1):
                return
            fcntl.flock(fd, fcntl.LOCK_EX)
            size = os.fstat(fd).st_size
            if size + len(line) > USAGE_LOG_LIMIT:
                os.ftruncate(fd, 0)
            os.lseek(fd, 0, os.SEEK_END)
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def _read_exact(sock: socket.socket, size: int, deadline: float) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("broker read timed out")
        sock.settimeout(rem)
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise EOFError("broker peer closed")
        buf.extend(chunk)
    return bytes(buf)


@dataclass(frozen=True)
class SessionPolicy:
    """Optional exposure hold, selection fence, revocation, and proof-gate callbacks for SessionBroker."""

    exposure_dir: Path | None = None
    acknowledged_exposure_digest: str | None = None
    authorization: object = None
    is_selected: object = None
    on_revoke: object = None
    proof_gate: object = None
    job_incarnation: str | None = None
    request_budget: object = None
    ordinary_hold_store: object = None
    account_key: str | None = None
    launch_id: str | None = None
    hold_on_ambiguity: bool = False


@dataclass(frozen=True)
class ProofSessionOptions:
    """In-process proof-session hooks supplied only by the verified foreground owner."""

    proof_gate: object
    preconfirmed_plan: object = None
    agent_runner: object = None
    on_session_root_created: object = None
    on_slot_prepare: object = None
    on_slot_begin: object = None
    on_slot_finish: object = None
    on_slot_lease_released: object = None


class _TransientFenceBusy(RuntimeError):
    """Internal signal that a storage lock was momentarily busy during a fenced send."""


def _classify_lock_error(error: BaseException) -> str:
    """Return 'busy' for transient lock contention, else 'retired'."""
    if isinstance(error, ConnectionError) and error.code == "connection_storage_busy":
        return "busy"
    if isinstance(error, ProfileError) and error.code == "profile_storage_busy":
        return "busy"
    return "retired"


def _requested_effort_from_body(body: dict) -> str | None:
    reasoning = body.get("reasoning")
    if not isinstance(reasoning, dict):
        return None
    effort = reasoning.get("effort")
    return effort if type(effort) is str and effort in _VALID_REASONING_EFFORT_SET else None


class SessionBroker:
    """Host-side UDS broker mediating multi-turn OpenCode Responses requests."""

    def __init__(
        self,
        *,
        socket_path: Path,
        relay_proof: bytes,
        worker_token: str,
        lease: relay_mod.Lease,
        connection,
        binding,
        models: tuple[str, ...],
        profile_label: str,
        usage_dir: Path | None = None,
        policy: SessionPolicy | None = None,
        expected_port: int = RELAY_PORT_MIN,
    ):
        active_policy = policy or SessionPolicy()
        self.socket_path = Path(socket_path)
        self._proof = relay_proof
        self._worker_token = worker_token
        self._expected_port = expected_port
        self._lease = lease
        self._connection = connection
        self._binding = binding
        self._models = tuple(models)
        self._allowed_models = frozenset(models)
        self._profile_label = profile_label
        self._usage_dir = Path(usage_dir) if usage_dir is not None else None
        resolved_exposure = active_policy.exposure_dir if active_policy.exposure_dir is not None else usage_dir
        self._exposure_dir = Path(resolved_exposure) if resolved_exposure is not None else None
        self._acknowledged_exposure_digest = active_policy.acknowledged_exposure_digest
        self._authorization = active_policy.authorization
        self._is_selected = active_policy.is_selected
        self._on_revoke = active_policy.on_revoke
        self._proof_gate = active_policy.proof_gate
        self._job_incarnation = active_policy.job_incarnation
        self._request_budget = active_policy.request_budget
        self._ordinary_hold_store = active_policy.ordinary_hold_store
        self._account_key = active_policy.account_key
        self._launch_id = active_policy.launch_id or secrets.token_hex(16)
        self._slot_live_id = secrets.token_hex(16)
        self._hold_on_ambiguity = bool(active_policy.hold_on_ambiguity)
        self._live_lock: LiveSlotLock | None = None
        self._active_turns: dict[str, dict[str, object]] = {}
        self._pending_removals: set[str] = set()
        self._vault = ReasoningVault()
        self._vault_lock = threading.Lock()
        self._turn_counter = 0
        self._stopped = threading.Event()
        self._revoked = threading.Event()
        self._exposure_revoked = False
        self._generic_revoked = False
        self._revoke_notified = False
        self._lock = threading.Lock()
        self._clients: dict[socket.socket, threading.Thread] = {}
        self._client_arrivals: dict[socket.socket, object] = {}
        self._possible_send_peers: set[socket.socket] = set()
        # True only when exposure revocation first set this request's event.
        self._cancels: dict[threading.Event, bool] = {}
        self._listener: socket.socket | None = None
        self._wake_r: int | None = None
        self._wake_w: int | None = None
        self._accept_thread: threading.Thread | None = None
        self._watch_thread: threading.Thread | None = None
        self._watch_busy_since: float | None = None
        self._socket_id: tuple[int, int] | None = None

    def _wake_accept_loop(self) -> None:
        wake_w = self._wake_w
        if wake_w is not None:
            with suppress(OSError):
                os.write(wake_w, b"\x01")

    def _drain_wakeup(self) -> None:
        wake_r = self._wake_r
        if wake_r is None:
            return
        with suppress(OSError):
            os.read(wake_r, 64)

    def _bind_nonblocking_listener(self, path: Path) -> tuple[socket.socket, tuple[int, int]]:
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        bound_id: tuple[int, int] | None = None
        try:
            listener.bind(str(path))
            info = path.lstat()
            bound_id = (info.st_dev, info.st_ino)
            path.chmod(0o600)
            listener.listen(MAX_CLIENTS)
            listener.setblocking(False)
            return listener, bound_id
        except BaseException:
            with suppress(OSError):
                listener.close()
            if bound_id is not None:
                with suppress(OSError):
                    cur = path.lstat()
                    if (cur.st_dev, cur.st_ino) == bound_id:
                        path.unlink()
            raise

    def _revoke_listener_on_publication_failure(self) -> None:
        self._trigger_revocation()
        old = self._listener
        self._listener = None
        if old is not None:
            with suppress(OSError):
                old.close()
        self._wake_accept_loop()

    def start(self) -> None:
        if self._ordinary_hold_store is not None and self._account_key is not None:
            self._live_lock = self._ordinary_hold_store.acquire_live_slot(
                self._account_key, slot_live_id=self._slot_live_id,
            )
        try:
            wake_r, wake_w = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
            try:
                listener, self._socket_id = self._bind_nonblocking_listener(self.socket_path)
            except BaseException:
                os.close(wake_r)
                os.close(wake_w)
                raise
        except BaseException:
            if self._live_lock is not None:
                self._ordinary_hold_store.release_live_slot_clean(self._live_lock)
                self._live_lock = None
            raise
        self._wake_r = wake_r
        self._wake_w = wake_w
        self._listener = listener
        reg_drain = getattr(self._proof_gate, "register_accept_drain", None)
        if callable(reg_drain):
            try:
                reg_drain(self._rotate_listener_locked, self._revoke_listener_on_publication_failure)
            except TypeError:
                reg_drain(self._rotate_listener_locked)
        self._accept_thread = threading.Thread(target=self._accept_loop, name="oc-chat-broker", daemon=True)
        self._watch_thread = threading.Thread(target=self._watch_revocation, name="oc-chat-watch", daemon=True)
        self._accept_thread.start()
        self._watch_thread.start()

    def _exposure_mutated(self) -> bool:
        if self._exposure_dir is None:
            return False
        try:
            hold = ExposureLedger(self._exposure_dir).inspect_hold()
        except ExposureError as exc:
            code = exc.args[0] if exc.args and type(exc.args[0]) is str else ""
            if code == "exposure_lock_busy":
                return False
            return True
        if hold.blocked:
            return (
                self._acknowledged_exposure_digest is None
                or not hmac.compare_digest(hold.digest, self._acknowledged_exposure_digest)
            )
        return self._acknowledged_exposure_digest is not None

    def _trigger_revocation(self, *, exposure: bool = False, exclude_peer: socket.socket | None = None) -> None:
        with self._lock:
            if not exposure and self._generic_revoked:
                self._revoked.set()
                return
            if exposure:
                self._exposure_revoked = True
            else:
                self._generic_revoked = True
            self._revoked.set()
            self._cancel_active_turns_locked(exposure=exposure, exclude_peer=exclude_peer)
            notify = not self._revoke_notified
            self._revoke_notified = True
        if notify and self._on_revoke is not None:
            with suppress(Exception):
                self._on_revoke()

    def _binding_or_profile_status(self) -> str:
        try:
            self._connection.require_active(self._binding)
            if self._is_selected is not None and not self._is_selected():
                return "retired"
            return "active"
        except (ConnectionError, ProfileError) as error:
            return _classify_lock_error(error)

    def _binding_or_profile_is_retired(self, *, now: float | None = None) -> bool:
        """Return True when retired or continuously busy beyond the transient retry budget."""
        status = self._binding_or_profile_status()
        if status == "busy":
            ts = time.monotonic() if now is None else now
            if self._watch_busy_since is None:
                self._watch_busy_since = ts
            return (ts - self._watch_busy_since) >= _TRANSIENT_LOCK_RETRY_SECONDS
        self._watch_busy_since = None
        return status == "retired"

    def _watch_revocation_loop(self) -> None:
        while not self._stopped.is_set():
            with self._lock:
                if self._generic_revoked:
                    return
            if self._binding_or_profile_is_retired() or self._lease.status() == "terminal":
                self._trigger_revocation()
                return
            with self._lock:
                if self._stopped.is_set() or self._generic_revoked:
                    return
                check_exposure = not self._exposure_revoked
            if check_exposure and self._exposure_mutated():
                self._trigger_revocation(exposure=True)
            self._stopped.wait(0.15)

    def _watch_revocation(self) -> None:
        try:
            self._watch_revocation_loop()
        except Exception:
            self._trigger_revocation()

    def _cancel_active_turns_locked(self, *, exposure: bool = False, exclude_peer: socket.socket | None = None) -> None:
        exposure_only = exposure and not (self._generic_revoked or self._stopped.is_set())
        for event in self._cancels:
            if exposure_only and not event.is_set():
                self._cancels[event] = True
            event.set()
        targets = self._possible_send_peers if exposure else self._clients
        for peer in targets:
            if peer is exclude_peer:
                continue
            with suppress(OSError):
                peer.shutdown(socket.SHUT_RDWR)

    def _revocation_error_locked(self) -> str | None:
        if self._stopped.is_set() or self._generic_revoked:
            return "connection_retired"
        if self._exposure_revoked:
            return "exposure_hold_active"
        if self._revoked.is_set():
            return "connection_retired"
        return None

    def _try_accept_from(self, listener: socket.socket | None) -> tuple[socket.socket | None, bool]:
        """Return (peer, fatal_error). BlockingIOError/EINTR/ECONNABORTED are non-fatal empty drains."""
        if listener is None or self._stopped.is_set():
            return None, False
        try:
            peer, _ = listener.accept()
            return peer, False
        except (BlockingIOError, InterruptedError, ConnectionAbortedError):
            return None, False
        except OSError:
            if self._stopped.is_set() or listener is not self._listener:
                return None, False
            return None, True

    def _try_accept_nonblocking(self) -> socket.socket | None:
        peer, fatal = self._try_accept_from(self._listener)
        if fatal:
            self._trigger_revocation()
        return peer

    def _dispatch_accepted_peer(self, peer: socket.socket, arrival) -> None:
        with suppress(OSError):
            peer.setblocking(True)
        with self._lock:
            if self._stopped.is_set() or len(self._clients) >= MAX_CLIENTS:
                peer.close()
                return
            worker = threading.Thread(target=self._handle_peer, args=(peer,), daemon=True)
            self._clients[peer] = worker
            self._client_arrivals[peer] = arrival
            try:
                worker.start()
            except RuntimeError:
                self._clients.pop(peer, None)
                self._client_arrivals.pop(peer, None)
                peer.close()

    def _rotate_listener_locked(self, pre_snapshot=None) -> None:
        """Atomically replace UDS listener (os.replace) and drain old backlog with pre_snapshot."""
        if self._stopped.is_set() or self._listener is None:
            return
        old_listener = self._listener
        tmp_path = self.socket_path.parent / f"s.{secrets.token_hex(4)}"
        new_listener, tmp_id = self._bind_nonblocking_listener(tmp_path)
        try:
            os.replace(tmp_path, self.socket_path)
            info = self.socket_path.lstat()
        except BaseException:
            with suppress(OSError):
                new_listener.close()
            with suppress(OSError):
                cur = tmp_path.lstat()
                if (cur.st_dev, cur.st_ino) == tmp_id:
                    tmp_path.unlink()
            raise
        self._listener = new_listener
        self._socket_id = (info.st_dev, info.st_ino)
        self._wake_accept_loop()
        # Every connection enqueued by the kernel BEFORE os.replace landed on old_listener.
        drain_arrival = pre_snapshot
        if drain_arrival is None and self._proof_gate is not None:
            drain_arrival = self._proof_gate.snapshot_arrival()
        try:
            while not self._stopped.is_set():
                peer, _ = self._try_accept_from(old_listener)
                if peer is None:
                    break
                self._dispatch_accepted_peer(peer, drain_arrival)
        finally:
            with suppress(OSError):
                old_listener.close()

    def _accept_one_serialized(self) -> tuple[socket.socket | None, object]:
        accept_fenced = getattr(self._proof_gate, "accept_with_snapshot", None)
        if callable(accept_fenced):
            return accept_fenced(self._try_accept_nonblocking)
        peer = self._try_accept_nonblocking()
        if peer is None:
            return None, None
        arrival = self._proof_gate.snapshot_arrival() if self._proof_gate is not None else None
        return peer, arrival

    def _handle_poll_events(self, events, listener, wake_r: int | None) -> bool:
        for fd, mask in events:
            if wake_r is not None and fd == wake_r:
                self._drain_wakeup()
            elif mask & (select.POLLERR | select.POLLNVAL) and listener is self._listener and not self._stopped.is_set():
                self._trigger_revocation()
                return False
        return True

    def _poll_listener_once(self) -> bool:
        listener = self._listener
        wake_r = self._wake_r
        if listener is None:
            return False
        poller = select.poll()
        try:
            listen_fd = listener.fileno()
            if listen_fd < 0:
                return False
            poller.register(listen_fd, select.POLLIN)
            if wake_r is not None:
                poller.register(wake_r, select.POLLIN)
            events = poller.poll(int(relay_mod.GRANT_POLL * 1000))
        except (OSError, ValueError):
            if self._stopped.is_set():
                return False
            if listener is not self._listener:
                return True
            self._trigger_revocation()
            return False
        return self._handle_poll_events(events, listener, wake_r)

    def _accept_loop(self) -> None:
        while not self._stopped.is_set():
            if not self._poll_listener_once():
                if self._stopped.is_set() or self._revoked.is_set():
                    return
                continue
            while not self._stopped.is_set():
                peer, arrival = self._accept_one_serialized()
                if peer is None:
                    break
                self._dispatch_accepted_peer(peer, arrival)

    def _record_usage(self, *, model: str | None, outcome: str, usage: tuple[int, int, int] | None = None,
                      reasoning_left_out: int = 0) -> None:
        if self._usage_dir is None:
            return
        entry = {
            "ts": int(time.time()),
            "profile": self._profile_label,
            "model": model or "",
            "outcome": outcome,
            "input_tokens": usage[0] if usage else None,
            "output_tokens": usage[1] if usage else None,
            "reasoning_left_out": reasoning_left_out,
        }
        append_session_usage(self._usage_dir, entry)

    def _next_response_id(self) -> str:
        with self._vault_lock:
            self._turn_counter += 1
            return f"resp_local_{self._turn_counter}"

    def _read_peer_request(self, peer: socket.socket) -> bytes | None:
        deadline = time.monotonic() + 15
        expected = relay_mod.PROOF_PREFIX + self._proof
        got = _read_exact(peer, len(expected), deadline)
        if not hmac.compare_digest(got, expected):
            return None
        size, = REQUEST_LENGTH.unpack(_read_exact(peer, REQUEST_LENGTH.size, deadline))
        if not 0 < size <= MAX_REQUEST_FRAME:
            return None
        return _read_exact(peer, size, deadline)

    @contextmanager
    def _exposure_fence(self, peer: socket.socket | None = None):
        if self._exposure_dir is None:
            raise ConnectionError("exposure_store_unavailable")
        write_error = None
        try:
            with ExposureLedger(self._exposure_dir).dispatch_fence(
                acknowledged_digest=self._acknowledged_exposure_digest,
                wait=0.5,
            ):
                try:
                    yield
                except OSError as exc:
                    # The ledger translates OSError inside its context as an
                    # unavailable store. Preserve failures from the write itself.
                    write_error = exc
        except ExposureError as exc:
            code = exc.args[0] if exc.args and type(exc.args[0]) is str else "exposure_hold_active"
            if code != "exposure_lock_busy":
                self._trigger_revocation(exposure=True, exclude_peer=peer)
            raise ConnectionError(code) from None
        if write_error is not None:
            raise write_error

    def _is_turn_inactive(self) -> bool:
        return self._stopped.is_set() or self._revoked.is_set() or not self._lease.active()

    def _check_selected_with_retry(self, *, fail_exc) -> None:
        if self._is_selected is None:
            return
        deadline = time.monotonic() + _TRANSIENT_LOCK_RETRY_SECONDS
        while True:
            if self._is_turn_inactive():
                raise fail_exc()
            try:
                if not self._is_selected():
                    raise fail_exc()
                return
            except ProfileError as error:
                if _classify_lock_error(error) != "busy" or time.monotonic() >= deadline:
                    raise fail_exc() from None
                time.sleep(0.025)

    def _require_turn_active(self) -> None:
        if self._is_turn_inactive():
            raise StreamAborted("session_revoked")
        self._check_selected_with_retry(fail_exc=lambda: StreamAborted("session_revoked"))

    def _verify_fenced_state_locked(self, active_fence) -> None:
        if self._is_turn_inactive():
            raise StreamAborted("session_revoked")
        if self._authorization is None and self._is_selected is not None and not self._is_selected():
            raise StreamAborted("session_revoked")
        if active_fence is None:
            self._connection.require_active(self._binding)

    def _send_slice_fenced(self, peer: socket.socket, chunk: memoryview) -> int:
        authorize = self._authorization or nullcontext
        active_fence = getattr(self._connection, "active_fence", None)
        conn_fence = (lambda: active_fence(self._binding)) if active_fence is not None else nullcontext
        prev_timeout = peer.gettimeout()
        try:
            with authorize(), conn_fence(), self._lease.fence():
                self._verify_fenced_state_locked(active_fence)
                peer.setblocking(False)
                try:
                    sent = peer.send(chunk)
                except BlockingIOError:
                    return 0
                finally:
                    peer.settimeout(prev_timeout)
                if sent <= 0:
                    raise OSError("peer closed during fenced send")
                return sent
        except (ConnectionError, ProfileError) as error:
            if _classify_lock_error(error) == "busy":
                raise _TransientFenceBusy() from None
            raise StreamAborted("session_revoked") from None
        except RouteUnavailable:
            raise StreamAborted("session_revoked") from None

    def _wait_transient_busy(self, deadline: float) -> None:
        if self._is_turn_inactive():
            raise StreamAborted("session_revoked")
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("fenced peer write timed out")
        time.sleep(min(0.025, rem))

    def _send_fenced(self, peer: socket.socket, payload: bytes) -> None:
        if not payload:
            return
        view = memoryview(payload)
        offset = 0
        deadline = time.monotonic() + _TRANSIENT_LOCK_RETRY_SECONDS
        while offset < len(view):
            if self._is_turn_inactive():
                raise StreamAborted("session_revoked")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("fenced peer write timed out")
            _, writable, _ = select.select([], [peer], [], min(0.1, remaining))
            if not writable:
                continue
            try:
                offset += self._send_slice_fenced(peer, view[offset:])
            except _TransientFenceBusy:
                self._wait_transient_busy(deadline)

    @contextmanager
    def _ordinary_hold_fence(self, write_ctx: dict[str, object] | None = None):
        if self._ordinary_hold_store is None or not self._account_key:
            yield
            return
        try:
            with self._ordinary_hold_store.write_fence(self._account_key, wait=0.5) as acct:
                if write_ctx is not None:
                    write_ctx["acct"] = acct
                try:
                    yield
                finally:
                    if write_ctx is not None:
                        write_ctx["acct"] = None
        except OrdinaryHoldLockBusyError:
            raise ConnectionError("ordinary_hold_lock_busy") from None
        except OrdinaryHoldActiveError:
            raise
        except OrdinaryHoldError as exc:
            self._latch_in_memory_hold(exc.code)
            raise OrdinaryHoldActiveError(exc.code, exc.message) from None

    @contextmanager
    def _first_write_fence(self, peer: socket.socket | None = None, *, write_ctx: dict[str, object] | None = None):
        # Lock order: profiles/state.lock -> conn state.lock -> lease.fence -> exposure.lock -> ordinary-hold.lock -> leaf locks.
        with self._lease.fence(), self._exposure_fence(peer), self._ordinary_hold_fence(write_ctx):
            yield

    def _claim_proof_write(self, arrival, outbound_body) -> None:
        if self._proof_gate is None:
            return
        try:
            self._proof_gate.claim_for_write(
                arrival,
                outbound_body,
                job_incarnation=self._job_incarnation or "",
            )
        except ProofGateError as exc:
            code = exc.args[0] if exc.args and type(exc.args[0]) is str else _ERR_PROOF_NOT_ARMED
            raise ConnectionError(code) from None
        except Exception:
            raise ConnectionError(_ERR_PROOF_NOT_ARMED) from None

    def _require_first_write_active(self) -> None:
        with self._lock:
            reason = self._revocation_error_locked()
        if reason == "connection_retired" or not self._lease.active():
            raise ConnectionError("connection_retired")
        if reason is not None:
            raise ConnectionError(reason)
        if self._authorization is None:
            self._check_selected_with_retry(fail_exc=lambda: ConnectionError("connection_retired"))

    def _enroll_possible_send(self, peer: socket.socket, cancel: threading.Event) -> None:
        with self._lock:
            reason = self._revocation_error_locked()
            if reason is not None:
                raise ConnectionError(reason)
            if cancel.is_set():
                raise ConnectionError(_OPERATION_CANCELLED)
            self._possible_send_peers.add(peer)

    def _latch_in_memory_hold(self, reason: str) -> None:
        latch = getattr(self._request_budget, "latch_hold", None)
        if callable(latch):
            latch(reason, account_key=self._account_key)

    def _prepare_turn_budget(self, outbound_body: dict) -> tuple[int, int, int]:
        if self._request_budget is None and self._proof_gate is None:
            raise ProviderIntegrityError(
                "missing_request_budget",
                "Interactive OpenAI turn requires a launch request budget.",
            )
        if (
            self._proof_gate is None
            and self._request_budget is not None
            and self._exposure_dir is not None
            and (self._ordinary_hold_store is None or not self._account_key)
        ):
            raise ProviderIntegrityError(
                "missing_ordinary_hold_store",
                "Interactive OpenAI turn requires a durable ordinary hold store.",
            )
        wire_bytes = len(encode_responses_body(outbound_body, max_json=INTERACTIVE_STREAM_LIMITS.max_json))
        return compute_worst_case_turn_tokens(
            wire_bytes,
            has_replayed_encrypted_reasoning=has_replayed_reasoning_items(outbound_body),
        )

    def _record_budget_warnings(self, model: str, claim: object) -> None:
        warnings = getattr(claim, "warnings", ()) if claim is not None else ()
        if not warnings:
            return
        with suppress(Exception):
            self._record_usage(model=model, outcome="budget_warning:" + ",".join(warnings))

    def _build_hold_record(
        self, model: str, claim, reason: str, usage_pair: tuple[int, int] | None,
    ) -> OrdinaryHoldRecord:
        missing_streak = int(getattr(self._request_budget, "consecutive_missing_usage", 0))
        return OrdinaryHoldRecord(
            provider="openai",
            account_key=str(self._account_key),
            reason=reason,
            created_at_unix=int(time.time()),
            launch_id=self._launch_id,
            slot_live_id=self._slot_live_id,
            operation_id=claim.claim_id,
            model=model,
            worst_case_input=claim.worst_case_input,
            worst_case_output=claim.worst_case_output,
            worst_case_units=claim.worst_case_units,
            observed_input=usage_pair[0] if usage_pair is not None else None,
            observed_output=usage_pair[1] if usage_pair is not None else None,
            consecutive_missing_usage=missing_streak,
        )

    def _fail_closed_durable_settlement(self, reason: str) -> None:
        self._latch_in_memory_hold(reason)
        # Release first: while the lock is held, another start takes the unsettled send for a running one.
        live_lock = self._live_lock
        if live_lock is not None:
            live_lock.release_without_unlink()
        self._trigger_revocation(exposure=False)

    def _drain_pending_removals(self, *, wait: float = 0.5) -> None:
        if self._ordinary_hold_store is None or not self._account_key:
            return
        with self._lock:
            pending = list(self._pending_removals)
        for op_id in pending:
            try:
                self._ordinary_hold_store.settle_pending_send(
                    self._account_key,
                    operation_id=op_id,
                    settlement_outcome="ok",
                    hold_on_ambiguity=self._hold_on_ambiguity,
                    wait=wait,
                )
            except OrdinaryHoldLockBusyError:
                return
            except (OrdinaryHoldError, OSError):
                self._fail_closed_durable_settlement("hold_store_untrusted")
                return
            with self._lock:
                self._pending_removals.discard(op_id)

    def _durable_hold_reason(self, result: str) -> str | None:
        if result in ("overage_hold", "telemetry_missing_hold"):
            return result
        if result == "uncertain_charged" and self._hold_on_ambiguity:
            return "ambiguous_send_hold"
        return None

    def _settle_durable_hold(
        self, model: str, claim, result: str, usage_pair: tuple[int, int] | None, *, wait: float = 2.0,
    ) -> None:
        if self._ordinary_hold_store is None or not self._account_key:
            return
        hold_reason = self._durable_hold_reason(result)
        hold_record = (
            self._build_hold_record(model, claim, hold_reason, usage_pair)
            if hold_reason is not None else None
        )
        try:
            self._ordinary_hold_store.settle_pending_send(
                self._account_key,
                operation_id=claim.claim_id,
                settlement_outcome=result,
                hold_on_ambiguity=self._hold_on_ambiguity,
                hold_record=hold_record,
                wait=wait,
            )
            if hold_reason is not None:
                self._latch_in_memory_hold(hold_reason)
            self._drain_pending_removals(wait=0.2)
        except OrdinaryHoldLockBusyError:
            if hold_reason is not None:
                self._fail_closed_durable_settlement(hold_reason)
            else:
                with self._lock:
                    self._pending_removals.add(claim.claim_id)
        except (OrdinaryHoldError, OSError):
            self._fail_closed_durable_settlement(hold_reason or "hold_store_untrusted")

    def _settle_turn_budget(
        self, model: str, attempt_state: dict[str, object], projector: SessionStreamProjector, *, wait: float = 2.0,
    ) -> None:
        claim = attempt_state.get("claim")
        if self._request_budget is None or claim is None:
            return
        with self._lock:
            if attempt_state.get("settled"):
                return
            attempt_state["settled"] = True
            turn_rec = self._active_turns.get(claim.claim_id)
        try:
            if (
                attempt_state.get("clean_prestream_refusal") is True
                and not projector.completed_seen
                and projector.events_seen == 0
            ):
                usage_pair: tuple[int, int] | None = (0, 0)
                upstream_completed = True
            else:
                usage_pair = (projector.usage[0], projector.usage[1]) if projector.usage is not None else None
                upstream_completed = projector.completed_seen
            result = self._request_budget.record_completed_usage(
                claim, actual_usage=usage_pair, upstream_completed=upstream_completed,
            )
            self._settle_durable_hold(model, claim, result, usage_pair, wait=wait)
            if result in ("overage_hold", "telemetry_missing_hold", "telemetry_missing_warn"):
                with suppress(Exception):
                    self._record_usage(model=model, outcome=result, usage=projector.usage)
        finally:
            with self._lock:
                if turn_rec is not None:
                    turn_rec["done"].set()
                self._active_turns.pop(claim.claim_id, None)

    def _record_pending_and_register_turn(
        self,
        peer: socket.socket,
        model: str,
        attempt_state: dict[str, object],
        projector: SessionStreamProjector | None,
        claim,
        write_ctx: dict[str, object],
    ) -> None:
        if self._ordinary_hold_store is None or not self._account_key:
            return
        if projector is None:
            err = OrdinaryHoldError("hold_store_untrusted", "Ordinary hold requires an active turn projector.")
            self._rollback_unwritten_pending(peer, attempt_state, claim, None, err)
            raise err
        acct = write_ctx.get("acct")
        entry = PendingSendEntry(
            operation_id=claim.claim_id,
            launch_id=self._launch_id,
            slot_live_id=self._slot_live_id,
            model=model,
            worst_case_input=claim.worst_case_input,
            worst_case_output=claim.worst_case_output,
            worst_case_units=claim.worst_case_units,
            created_at_unix=int(time.time()),
        )
        try:
            self._ordinary_hold_store.record_pending_send_locked(acct, entry)
        except (OrdinaryHoldError, OSError) as exc:
            self._rollback_unwritten_pending(peer, attempt_state, claim, acct, exc)
            raise OrdinaryHoldActiveError(
                getattr(exc, "code", "hold_store_untrusted"),
                str(exc),
            ) from None
        with self._lock:
            self._active_turns[claim.claim_id] = {
                "model": model,
                "attempt_state": attempt_state,
                "projector": projector,
                "done": threading.Event(),
            }

    def _rollback_unwritten_pending(
        self, peer: socket.socket, attempt_state: dict[str, object], claim, acct, error: BaseException,
    ) -> None:
        abort = getattr(self._request_budget, "abort_unwritten_claim", None)
        if callable(abort):
            abort(attempt_state, claim)
        with self._lock:
            self._possible_send_peers.discard(peer)
        if isinstance(error, PendingWriteDirSyncError) and acct is not None:
            try:
                self._ordinary_hold_store.remove_pending_send_locked(acct, claim.claim_id)
            except (OrdinaryHoldError, OSError):
                with self._lock:
                    self._pending_removals.add(claim.claim_id)
        self._latch_in_memory_hold(getattr(error, "code", "hold_store_untrusted"))

    def _check_ordinary_hold_before_write(self, active_write_ctx: dict[str, object]) -> None:
        if self._ordinary_hold_store is None or not self._account_key:
            return
        if self._live_lock is None or not self._live_lock.active:
            self._latch_in_memory_hold("live_slot_lock_inactive")
            raise OrdinaryHoldActiveError("live_slot_lock_inactive", "Broker slot live lock is not active.")
        acct = active_write_ctx.get("acct")
        if acct is None:
            self._latch_in_memory_hold("hold_store_untrusted")
            raise OrdinaryHoldActiveError("hold_store_untrusted", "Ordinary hold write fence was not entered.")
        try:
            self._ordinary_hold_store.check_dispatch_allowed_locked(
                acct, own_slot_live_id=self._slot_live_id,
            )
        except OrdinaryHoldError as exc:
            self._latch_in_memory_hold(exc.code)
            raise OrdinaryHoldActiveError(exc.code, exc.message) from None

    def _make_before_write_hook(
        self,
        peer: socket.socket,
        cancel: threading.Event,
        arrival,
        outbound_body: dict,
        attempt_state: dict[str, object],
        bounds: tuple[int, int, int],
        *,
        model: str = "",
        projector: SessionStreamProjector | None = None,
        write_ctx: dict[str, object] | None = None,
    ):
        wc_in, wc_out, wc_total = bounds
        active_write_ctx = write_ctx if write_ctx is not None else {}

        def before_write():
            self._require_first_write_active()
            if self._request_budget is not None:
                self._request_budget.check_claimable(worst_case_units=wc_total, attempts=1)
            self._check_ordinary_hold_before_write(active_write_ctx)
            self._claim_proof_write(arrival, outbound_body)
            self._enroll_possible_send(peer, cancel)
            if self._request_budget is not None:
                op_id = secrets.token_hex(16)
                try:
                    claim = self._request_budget.claim_before_write(
                        attempt_state, worst_case_input=wc_in, worst_case_output=wc_out,
                        attempts=1, claim_id=op_id,
                    )
                except BudgetExceededError:
                    with self._lock:
                        self._possible_send_peers.discard(peer)
                    raise
                self._record_pending_and_register_turn(
                    peer, model, attempt_state, projector, claim, active_write_ctx,
                )

        return before_write

    def _project_event(self, projector: SessionStreamProjector, event: dict) -> list[bytes]:
        with self._vault_lock:
            frames = projector.feed(event)
        if projector.context_too_long and self._proof_gate is not None:
            raise StreamAborted("provider_response_failed")
        return frames

    def _pump_upstream_events(
        self, peer: socket.socket, upstream_events, projector: SessionStreamProjector,
        state: dict, claim: object,
    ) -> None:
        peer.settimeout(5)
        headers = sse_response_headers(budget_claim=claim)
        state["headers_sent"] = True
        state["delivered_completed"] = False
        self._send_fenced(peer, headers)
        for event in upstream_events:
            self._require_turn_active()
            for frame in self._project_event(projector, event):
                self._send_fenced(peer, encode_chunk(frame))
            if projector.context_too_long:
                break  # Nothing after a failure is of use, so the connection to OpenAI ends here.
        self._require_turn_active()
        with self._vault_lock:
            tail = projector.finalize()
        for frame in tail:
            self._send_fenced(peer, encode_chunk(frame))
            if projector.completed_seen and frame.startswith(_COMPLETED_FRAME_PREFIX):
                state["delivered_completed"] = True
        try:
            self._send_fenced(peer, b"0\r\n\r\n")
        except (OSError, StreamAborted):
            if self._proof_gate is not None or not (projector.completed_seen and state["delivered_completed"]):
                raise

    def _record_turn_error_flags(
        self, error: BaseException, attempt_state: dict[str, object], state: dict, requested_effort: str | None,
    ) -> None:
        if isinstance(error, ConnectionError):
            if error.code in ("exposure_lock_busy", "ordinary_hold_lock_busy", "connection_storage_busy"):
                attempt_state["skip_backoff"] = True
            if (
                error.code == "chatgpt_reasoning_effort_unsupported"
                and not state["headers_sent"]
                and requested_effort is not None
            ):
                attempt_state["clean_prestream_refusal"] = True
                attempt_state["skip_backoff"] = True
        elif isinstance(error, ProfileError) and error.code == "profile_storage_busy":
            attempt_state["skip_backoff"] = True

    def _stream_responses_turn(self, peer: socket.socket, parsed, cancel: threading.Event,
                               state: dict, *, arrival=None) -> tuple[str, tuple[int, int, int] | None]:
        outbound_body = parsed.body
        allowed_tools = parsed.allowed_tools
        if self._proof_gate is not None:
            outbound_body = self._proof_gate.validate_and_canonicalize(
                parsed.raw_body, arrival=arrival, job_incarnation=self._job_incarnation or "",
            )
            allowed_tools = frozenset()
        requested_effort = _requested_effort_from_body(outbound_body)
        state["requested_effort"] = requested_effort
        state["model"] = parsed.model
        turn_timeout = (
            HIGH_EFFORT_TURN_TIMEOUT_SECONDS if requested_effort in _HIGH_EFFORT_LEVELS else TURN_TIMEOUT_SECONDS
        )
        turn_deadline = min(time.monotonic() + turn_timeout, self._lease.deadline_ns / 1e9)
        bounds = self._prepare_turn_budget(outbound_body)
        projector = SessionStreamProjector(
            model=parsed.model, local_response_id=self._next_response_id(), vault=self._vault,
            allowed_tools=allowed_tools,
        )
        attempt_cm = (
            self._request_budget.attempt(worst_case_units=bounds[2], attempts=1)
            if self._request_budget is not None
            else nullcontext({"claimed": False, "claim": None})
        )
        with attempt_cm as attempt_state:
            write_ctx: dict[str, object] = {"acct": None}
            before_write = self._make_before_write_hook(
                peer, cancel, arrival, outbound_body, attempt_state, bounds,
                model=parsed.model, projector=projector, write_ctx=write_ctx,
            )
            try:
                with self._connection.interactive_responses(
                    self._binding, outbound_body, before_write,
                    authorization=self._authorization,
                    write_fence=lambda: self._first_write_fence(peer, write_ctx=write_ctx),
                    limits=INTERACTIVE_STREAM_LIMITS, deadline=turn_deadline,
                    cancelled=cancel, inspect_media=True, observe_media=lambda _kind: None,
                ) as upstream_events:
                    claim = attempt_state.get("claim")
                    self._record_budget_warnings(parsed.model, claim)
                    self._pump_upstream_events(peer, upstream_events, projector, state, claim)
                    if self._proof_gate is not None:
                        self._proof_gate.record_delivery_complete(
                            usage=projector.usage,
                            completed_text=projector.completed_assistant_text,
                            streamed_text=projector.streamed_assistant_text,
                            tool_calls=projector.tool_calls,
                        )
                    outcome = "chatgpt_context_too_long" if projector.context_too_long else "completed"
                    return outcome, projector.usage
            except (ConnectionError, ProfileError) as error:
                self._record_turn_error_flags(error, attempt_state, state, requested_effort)
                raise
            finally:
                self._settle_turn_budget(parsed.model, attempt_state, projector)

    def _send_peer_error(
        self, peer: socket.socket, headers_sent: bool, status: int, code: str, message: str,
        *, retry_after: int | None = None,
    ) -> None:
        if not headers_sent:
            with suppress(OSError):
                peer.sendall(format_error_response(status, code, message, retry_after=retry_after))

    def _classify_peer_error(self, peer: socket.socket, cancel: threading.Event, code: str) -> str | None:
        explicit_exposure = code in _EXPOSURE_REFUSALS
        cancelled = code == _OPERATION_CANCELLED
        if not (explicit_exposure or cancelled):
            return code
        lease_active = self._lease.active()
        with self._lock:
            exposure_cancelled = cancelled and self._cancels.get(cancel, False)
            broker_cancelled = cancelled and cancel in self._cancels and cancel.is_set()
            if peer in self._possible_send_peers and (explicit_exposure or broker_cancelled):
                return None
            if not (explicit_exposure or broker_cancelled):
                return code
            if not lease_active or self._revocation_error_locked() == "connection_retired":
                return "connection_retired"
            return "exposure_hold_active" if exposure_cancelled else code

    def _reply_peer_error(self, peer: socket.socket, code: str, *, state: dict | None = None) -> None:
        status, error, message = _ERROR_MAP.get(code, (502, "provider_error", "OpenAI request failed."))
        if code == "chatgpt_reasoning_effort_unsupported" and state is not None:
            effort = state.get("requested_effort")
            model = state.get("model")
            if (
                type(effort) is str
                and effort in _VALID_REASONING_EFFORT_SET
                and type(model) is str
                and model in self._allowed_models
            ):
                message = (
                    f"Reasoning effort '{effort}' is not supported for '{model}' on this ChatGPT plan. "
                    "Choose a lower effort level."
                )
        with suppress(OSError):
            if code in _EXPOSURE_REFUSALS:
                timeout = peer.gettimeout()
                peer.settimeout(5 if timeout is None else min(5, timeout))
            peer.sendall(format_error_response(status, error, message))

    def _register_peer_cancel(self, cancel: threading.Event) -> None:
        reason = self._revocation_error_locked()
        self._cancels[cancel] = reason == "exposure_hold_active"
        if reason is not None:
            cancel.set()

    def _early_peer_refusal(self) -> str | None:
        if not self._lease.active():
            return "connection_retired"
        with self._lock:
            return self._revocation_error_locked()

    def _reply_early_peer_refusal(self, peer: socket.socket, refusal: str) -> None:
        if refusal == "connection_retired":
            self._send_peer_error(peer, False, 401, "session_revoked", _SESSION_INACTIVE_MSG)
        else:
            self._reply_peer_error(peer, refusal)

    def _classify_unstarted_peer_error(
        self, peer: socket.socket, cancel: threading.Event, headers_sent: bool, code: str,
    ) -> str | None:
        if headers_sent:
            return None
        return self._classify_peer_error(peer, cancel, code)

    def _handle_route_or_connection_error(
        self, peer: socket.socket, cancel: threading.Event, state: dict, error: BaseException,
    ) -> bool:
        if isinstance(error, ProfileError) and error.code == "profile_storage_busy":
            state["outcome"] = error.code
            self._send_peer_error(
                peer, state["headers_sent"], 503, "storage_busy",
                "ChatGPT profile state is temporarily busy; retry shortly.",
            )
            return True
        if isinstance(error, (ProfileError, RouteUnavailable)):
            state["outcome"] = "connection_retired"
            self._send_peer_error(peer, state["headers_sent"], 401, "session_revoked", _SESSION_INACTIVE_MSG)
            return True
        if isinstance(error, ConnectionError):
            refusal = self._classify_unstarted_peer_error(peer, cancel, state["headers_sent"], error.code)
            if refusal is not None:
                state["outcome"] = refusal
                self._reply_peer_error(peer, refusal, state=state)
                return True
            state["outcome"] = error.code
            return True
        return False

    def _handle_peer_exception(
        self, peer: socket.socket, cancel: threading.Event, state: dict, error: BaseException,
    ) -> None:
        if isinstance(error, BudgetExceededError):
            state["outcome"] = error.code
            retry = error.retry_after if error.http_status == 429 else None
            self._send_peer_error(
                peer, state["headers_sent"], error.http_status, error.code, error.user_message(),
                retry_after=retry,
            )
            return
        if isinstance(error, OrdinaryHoldActiveError):
            state["outcome"] = error.code
            msg = (
                f"ChatGPT registration '{self._profile_label}' is held ({error.code}). "
                f"Exit OpenCode and run `oc-sandbox openai recover-hold {self._profile_label}` on the workstation."
            )
            self._send_peer_error(peer, state["headers_sent"], 400, error.code, msg)
            return
        if isinstance(error, OrdinaryHoldLockBusyError):
            state["outcome"] = error.code
            self._send_peer_error(peer, state["headers_sent"], 503, error.code, "Ordinary hold state is temporarily busy; retry.")
            return
        if isinstance(error, OrdinaryHoldError):
            state["outcome"] = error.code
            self._send_peer_error(peer, state["headers_sent"], 400, error.code, "Ordinary hold state unavailable.")
            return
        if isinstance(error, ProviderIntegrityError):
            state["outcome"] = error.code
            self._send_peer_error(peer, state["headers_sent"], 400, error.code, "Interactive request budget unavailable.")
            return
        if isinstance(error, RequestRefused):
            state["outcome"] = error.code
            self._send_peer_error(peer, state["headers_sent"], error.status, error.code, error.message)
            return
        if isinstance(error, StreamAborted):
            state["outcome"] = error.code
            self._send_peer_error(peer, state["headers_sent"], 502, error.code, "Upstream response failed safety checks.")
            return
        if not self._handle_route_or_connection_error(peer, cancel, state, error):
            state["outcome"] = "transport_error"

    def _cleanup_peer(
        self, peer: socket.socket, cancel: threading.Event,
        model: str | None, outcome: str, usage: tuple[int, int, int] | None, reasoning_left_out: int = 0,
    ) -> None:
        if model is not None:
            with suppress(Exception):
                self._record_usage(
                    model=model, outcome=outcome, usage=usage, reasoning_left_out=reasoning_left_out)
        with self._lock:
            self._cancels.pop(cancel, None)
            self._possible_send_peers.discard(peer)
            with suppress(OSError):
                peer.shutdown(socket.SHUT_RDWR)
            with suppress(OSError):
                peer.close()
            self._clients.pop(peer, None)
            self._client_arrivals.pop(peer, None)

    def _handle_peer(self, peer: socket.socket) -> None:
        cancel = threading.Event()
        with self._lock:
            arrival = self._client_arrivals.pop(peer, None)
            self._register_peer_cancel(cancel)
        state = {"headers_sent": False, "outcome": "error", "reasoning_left_out": 0}
        model: str | None = None
        usage = None
        try:
            if arrival is None and self._proof_gate is not None:
                arrival = self._proof_gate.snapshot_arrival()
            raw = self._read_peer_request(peer)
            if raw is None:
                return
            refusal = self._early_peer_refusal()
            if refusal is not None:
                state["outcome"] = "session_revoked" if refusal == "connection_retired" else refusal
                self._reply_early_peer_refusal(peer, refusal)
                return
            with self._vault_lock:
                parsed = parse_worker_request(
                    raw, expected_token=self._worker_token,
                    allowed_models=self._allowed_models, vault=self._vault,
                    expected_port=self._expected_port,
                )
            if parsed.route == "models":
                peer.sendall(format_models_response(self._models))
                state["outcome"] = "models_ok"
                return
            model = parsed.model
            state["reasoning_left_out"] = parsed.reasoning_left_out
            state["outcome"], usage = self._stream_responses_turn(peer, parsed, cancel, state, arrival=arrival)
        except (
            BudgetExceededError, OrdinaryHoldError, ProviderIntegrityError, RequestRefused, StreamAborted,
            ProfileError, RouteUnavailable, ConnectionError, OSError, EOFError,
        ) as error:
            self._handle_peer_exception(peer, cancel, state, error)
        finally:
            self._cleanup_peer(peer, cancel, model, state["outcome"], usage, state["reasoning_left_out"])

    def _close_wake_pipe(self) -> None:
        for attr in ("_wake_r", "_wake_w"):
            fd = getattr(self, attr)
            if fd is not None:
                setattr(self, attr, None)
                with suppress(OSError):
                    os.close(fd)

    def _finalize_ordinary_hold_shutdown(self) -> None:
        with self._lock:
            remaining = list(self._active_turns.values())
        for turn_rec in remaining:
            with suppress(Exception):
                self._settle_turn_budget(
                    str(turn_rec["model"]),
                    turn_rec["attempt_state"],
                    turn_rec["projector"],
                    wait=2.0,
                )
            turn_rec["done"].wait(timeout=2.0)
        self._drain_pending_removals(wait=2.0)
        live_lock = self._live_lock
        self._live_lock = None
        if live_lock is not None and self._ordinary_hold_store is not None:
            with suppress(Exception):
                self._ordinary_hold_store.release_live_slot_clean(live_lock, wait=2.0)

    def close(self) -> None:
        with self._lock:
            self._stopped.set()
        unreg_drain = getattr(self._proof_gate, "unregister_accept_drain", None)
        if callable(unreg_drain):
            unreg_drain(self._rotate_listener_locked)
        self._wake_accept_loop()
        with self._lock:
            self._cancel_active_turns_locked()
        if self._listener is not None:
            with suppress(OSError):
                self._listener.close()
        current = threading.current_thread()
        if self._accept_thread is not None and self._accept_thread is not current:
            self._accept_thread.join(timeout=limited_operation_wait(1.5))
        if self._watch_thread is not None and self._watch_thread is not current:
            self._watch_thread.join(timeout=limited_operation_wait(1.5))
        self._close_wake_pipe()
        with self._lock:
            threads = list(self._clients.values())
        deadline = time.monotonic() + limited_operation_wait(2)
        for thread in threads:
            if thread is not current:
                thread.join(timeout=max(0.0, deadline - time.monotonic()))
        self._finalize_ordinary_hold_shutdown()
        if self._socket_id is not None and self.socket_path.exists():
            info = self.socket_path.lstat()
            if (info.st_dev, info.st_ino) == self._socket_id:
                with suppress(OSError):
                    self.socket_path.unlink()


def build_openai_provider_entry(
    *, label: str, port: int, worker_token: str, models: tuple[str, ...],
    model_metadata: Mapping[str, object] | None = None,
) -> dict:
    """Build one OpenCode `providers[<id>]` entry pointing at an isolated OpenAI relay port."""
    model_defs = {}
    for slug in models:
        meta = resolve_openai_model_metadata(slug, provided=model_metadata)
        model_defs[slug] = {
            "name": slug,
            "capabilities": {
                "tools": True,
                "input": ["text"],
                "output": ["text"],
                "reasoning": {
                    "supported": True,
                    "effort": list(meta.reasoning_efforts),
                },
            },
            "limit": {
                "context": meta.context,
                "input": meta.input,
                "output": meta.output,
            },
            "variants": [
                {"id": effort, "settings": {"reasoningEffort": effort}}
                for effort in meta.reasoning_efforts
            ],
        }
    return {
        "name": f"ChatGPT Subscription ({label})",
        "package": "@opencode/ai/providers/openai-compatible/responses",
        "settings": {
            "baseURL": f"http://127.0.0.1:{port}/v1",
            "apiKey": worker_token,
            "store": False,
            "include": ["reasoning.encrypted_content"],
        },
        "models": model_defs,
    }


def generate_opencode_config(
    *, worker_token: str, models: tuple[str, ...],
    model_metadata: Mapping[str, object] | None = None,
) -> dict:
    """Build the read-only /etc/opencode/opencode.json enforcing local-only ChatGPT routing."""
    default_model = "gpt-6.2-sol" if "gpt-6.2-sol" in models else models[0]
    provider = build_openai_provider_entry(
        label="Workstation Broker", port=RELAY_PORT_MIN, worker_token=worker_token, models=models,
        model_metadata=model_metadata,
    )
    provider["name"] = "ChatGPT Subscription (Workstation Broker)"
    return {
        "$schema": "https://opencode.ai/config.json",
        "model": f"local/{default_model}",
        "update": "disable",
        "mcp": {
            "chrome-devtools": {
                "type": "local",
                "command": list(CHROME_DEVTOOLS_MCP_COMMAND),
            }
        },
        "providers": {"local": provider},
        "policies": [
            {"action": "integration.connect", "resource": "*", "effect": "deny"},
            {"action": "provider.use", "resource": "*", "effect": "deny"},
            {"action": "provider.use", "resource": "local", "effect": "allow"},
        ],
    }


class SlotGrantUnavailable(JobRuntimeError):
    """The provider grant changed before activation."""


class _SessionJob:
    """Private /tmp/oc-chat-XXXXXXXX grant, socket, and proof directory for one session."""

    def __init__(self, root: Path, incarnation: str, generation: int = 1):
        self.root = root
        self.incarnation = incarnation
        self.generation = generation
        self.grant = root / "grant"
        self.provider_socket = root / "provider" / "provider.sock"
        self.ready_path = root / "relay-ready.log"
        self.ready_fd: int | None = None
        self.proof_file = root / "proof" / "relay"
        self.source_dir = root / "source"
        self.opencode_config = root / "opencode" / "opencode.json"
        self.opencode_xdg = root / "opencode-xdg"
        self.relay_proof = secrets.token_bytes(relay_mod.PROOF_SIZE)
        self.lease: relay_mod.Lease | None = None
        self._lifetime_fd: int | None = None
        self._terminal = False

    @contextmanager
    def relay_ready_log(self):
        with private_shared_file(self.ready_path) as fd:
            self.ready_fd = fd
            try:
                yield
            finally:
                self.ready_fd = None

    def prepare(self, config_payload: dict | None = None) -> None:
        self.root.chmod(0o700)
        subdirs = ("grant", "provider", "proof", "source", "opencode") if config_payload is not None else (
            "grant", "provider", "proof", "source"
        )
        for sub in subdirs:
            (self.root / sub).mkdir(mode=0o700)
        (self.grant / "lock").touch(mode=0o600)
        lifetime = self.grant / "lifetime"
        lifetime.touch(mode=0o600)
        fd = os.open(lifetime, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self._lifetime_fd = fd
        atomic_write(self.grant / "state", b"pending\n")
        (self.grant / "state").chmod(0o600)
        atomic_write(self.proof_file, self.relay_proof)
        self.proof_file.chmod(0o600)
        pkg_dir = Path(__file__).resolve().parent
        shutil.copyfile(pkg_dir / "managed" / _RELAY_MODULE, self.source_dir / _RELAY_MODULE)
        shutil.copyfile(pkg_dir / _SESSION_RELAY_MODULE, self.source_dir / _SESSION_RELAY_MODULE)
        (self.source_dir / _RELAY_MODULE).chmod(0o444)
        (self.source_dir / _SESSION_RELAY_MODULE).chmod(0o444)
        if config_payload is not None:
            cfg_bytes = (json.dumps(config_payload, indent=2, ensure_ascii=True) + "\n").encode("ascii")
            atomic_write(self.opencode_config, cfg_bytes)
            self.opencode_config.chmod(0o444)
            _prepare_session_opencode_xdg(self.root)
        deadline_ns = time.monotonic_ns() + SESSION_TTL_NS
        active = relay_mod.grant_record(self.incarnation, self.generation, True)
        self.lease = relay_mod.Lease(self.grant, active, deadline_ns)

    def activate(self, verify=None) -> None:
        with self.lease.fence():
            if self.lease.status() != "pending":
                raise SlotGrantUnavailable("The workstation session grant is no longer pending")
            if verify is not None:
                verify()
            atomic_write(self.grant / "state", self.lease.active_record)
            (self.grant / "state").chmod(0o600)

    def revoke(self) -> None:
        if self._terminal or self.lease is None:
            return
        self._terminal = True
        terminal = relay_mod.grant_record(self.incarnation, self.generation, False)
        error: Exception | None = None
        try:
            with self.lease.fence():
                atomic_write(self.grant / "state", terminal)
                (self.grant / "state").chmod(0o600)
        except OSError as exc:
            error = exc
        finally:
            if self._lifetime_fd is not None:
                fd, self._lifetime_fd = self._lifetime_fd, None
                with suppress(OSError):
                    os.close(fd)
        if error is not None:
            raise error


_SIBLING_PROCESS_LABEL = re.compile(r"[^:]+:[^:]+:[A-Za-z0-9_.-]+:s0:c(\d+),c(\d+)\Z", re.ASCII)


def _mcs_pair(label: str, *, allow_custom_type: bool = False) -> set[int] | None:
    pattern = _SIBLING_PROCESS_LABEL if allow_custom_type else PROCESS_LABEL
    match = pattern.fullmatch(label or "")
    if not match:
        return None
    pair = set(map(int, match.groups()))
    return pair if len(pair) == 2 else None


def _is_forbidden_pod_port(target: int, *, allow_postgres: bool) -> bool:
    return (
        not 1 <= target <= 65535
        or target == 9222
        or RELAY_PORT_MIN <= target <= RELAY_PORT_MAX
        or (target == 5432 and not allow_postgres)
    )


def _parse_pod_port_bindings(key, values, *, allow_postgres: bool) -> list[str]:
    match = _PORT_KEY_RE.fullmatch(key) if type(key) is str else None
    if not match or type(values) is not list:
        raise RuntimeError("Pod has unsupported port bindings")
    target = int(match.group(1))
    if _is_forbidden_pod_port(target, allow_postgres=allow_postgres):
        raise RuntimeError(f"Pod publishes forbidden port {target}")
    mapped: list[str] = []
    for entry in values:
        if type(entry) is not dict or entry.get("HostIp") != "127.0.0.1":
            raise RuntimeError("Pod publishes a non-loopback port")
        hp = entry.get("HostPort", "")
        if type(hp) is not str or not hp.isdecimal() or not 1 <= int(hp) <= 65535:
            raise RuntimeError("Pod has invalid host port binding")
        mapped.append(f"{int(hp)}:{target}")
    return mapped


def _verify_pod_ports(bindings, port_label: str, *, allow_postgres: bool) -> None:
    if bindings is None:
        bindings = {}
    if type(bindings) is not dict:
        raise RuntimeError("Pod port bindings are malformed")
    actual: list[str] = []
    for key, values in bindings.items():
        actual.extend(_parse_pod_port_bindings(key, values, allow_postgres=allow_postgres))
    expected = port_label.split(",") if port_label else []
    if any(not _PORT_LABEL_RE.fullmatch(item) for item in expected) or sorted(actual) != sorted(expected):
        raise RuntimeError("Pod port bindings do not match oc.ports label")


def _verify_pod_with_containers(spec: dict) -> tuple[str, list[dict]]:
    pod_info = inspected("pod", "inspect", spec["pod"])
    pod_id = pod_info.get("Id") or ""
    labels = pod_info.get("Labels") or {}
    if (type(pod_id) is not str or not IMAGE_ID.fullmatch(pod_id)
            or type(labels) is not dict
            or labels.get(_SANDBOX_LABEL) != "1"
            or labels.get(_INSTANCE_LABEL) != spec["instance"]):
        raise RuntimeError("Pod failed ownership verification")
    port_label = labels.get("oc.ports", "")
    if type(port_label) is not str:
        raise RuntimeError("Pod port label is malformed")
    infra = pod_info.get("InfraConfig") or {}
    if type(infra) is not dict:
        raise RuntimeError("Pod infra config is malformed")
    _verify_pod_ports(infra.get("PortBindings"), port_label, allow_postgres=bool(spec["pg_secret"]))
    containers = pod_info.get("Containers") or []
    if type(containers) is not list:
        raise RuntimeError("Pod container listing is malformed")
    return pod_id, [entry for entry in containers if type(entry) is dict]


def _verify_pod(spec: dict) -> str:
    pod_id, _containers = _verify_pod_with_containers(spec)
    return pod_id


_VALID_SLOT_ROUTE_STATES = frozenset({"pending", "active", "retired"})
_REQUIRED_CALLABLE_SLOT_HOOKS = (
    "revoke_grant",
    "close_broker",
    "activate_route",
    "route_state",
    "is_revoked",
    "has_active_clients",
    "mark_relay_created",
    "confirm_relay_removed",
    "authorize_lease_release",
    "deny_lease_release",
    "bind_release_authority",
    "lease_release_confirmed",
)


_OPTIONAL_CALLABLE_SLOT_HOOKS: tuple[str, ...] = ()


def _is_openai_slot_identity(handle: SlotHandle) -> bool:
    return (
        type(handle.scoped_id) is str
        and handle.scoped_id.startswith("openai--")
        and type(handle.provider_label) is str
        and handle.provider_label.startswith(("openai/", "openai--"))
    )


def _adapter_allows_legacy(adapter: object, kind: str) -> bool:
    return kind == "openai" and getattr(adapter, "kind", "openai") == "openai"


def _is_legacy_openai_handle(handle: SlotHandle, *, allow_legacy: bool = True) -> bool:
    if not allow_legacy or not _is_openai_slot_identity(handle):
        return False
    if isinstance(handle.job, _SessionJob) and isinstance(handle.broker, SessionBroker):
        return True
    has_legacy_broker = hasattr(handle.broker, "close") and hasattr(handle.broker, "_revoked")
    if isinstance(handle.job, _SessionJob) and has_legacy_broker:
        return True
    return hasattr(handle.job, "revoke") and has_legacy_broker


def _validate_relay_paths(paths: object, provider_label: str) -> RelayMountPaths:
    if not isinstance(paths, RelayMountPaths):
        raise ProviderIntegrityError(
            "incomplete_slot_handle",
            f"Slot handle for '{provider_label}' must provide RelayMountPaths.",
        )
    for field_name in ("source_dir", "provider_socket", "grant_dir", "proof_file"):
        if not isinstance(getattr(paths, field_name), Path):
            raise ProviderIntegrityError(
                "incomplete_slot_handle",
                f"Slot handle for '{provider_label}' has invalid relay path '{field_name}'.",
            )
    return paths


def _path_within_root(path: Path, root: Path) -> bool:
    if not path.is_absolute() or ".." in path.parts or "." in path.parts:
        return False
    if not path.is_relative_to(root):
        return False
    try:
        resolved_root = root.resolve(strict=True)
        resolved_parent = path.parent.resolve(strict=True)
    except OSError:
        return False
    if not (resolved_parent == resolved_root or resolved_parent.is_relative_to(resolved_root)):
        return False
    with suppress(OSError):
        if path.is_symlink():
            return False
    return True


def _verify_slot_handle_identity(
    handle: SlotHandle,
    *,
    expected_slot_index: int,
    expected_scoped_id: str,
    expected_provider_label: str,
    expected_port: int,
    expected_slot_root: Path,
    allow_legacy: bool = False,
) -> None:
    if (
        type(handle.slot_index) is not int
        or type(handle.scoped_id) is not str
        or type(handle.provider_label) is not str
        or type(handle.port) is not int
        or handle.slot_index != expected_slot_index
        or handle.scoped_id != expected_scoped_id
        or handle.provider_label != expected_provider_label
        or handle.port != expected_port
    ):
        raise ProviderIntegrityError(
            "slot_identity_mismatch",
            f"Slot handle identity did not match planned slot '{expected_provider_label}'.",
        )
    if (
        handle.relay_paths is None
        and _is_legacy_openai_handle(handle, allow_legacy=allow_legacy)
        and not hasattr(handle.job, "source_dir")
    ):
        return
    paths = _slot_relay_paths(handle, allow_legacy=allow_legacy)
    for field_name in ("source_dir", "provider_socket", "grant_dir", "proof_file"):
        candidate = getattr(paths, field_name)
        if not _path_within_root(candidate, expected_slot_root):
            raise ProviderIntegrityError(
                "slot_identity_mismatch",
                f"Slot handle relay path '{field_name}' escaped planned slot root.",
            )


def _validate_slot_handle(handle: SlotHandle, *, allow_legacy: bool = False) -> None:
    for opt_hook in _OPTIONAL_CALLABLE_SLOT_HOOKS:
        val = getattr(handle, opt_hook, None)
        if val is not None and not callable(val):
            raise ProviderIntegrityError(
                "invalid_slot_hook",
                f"Slot handle for '{handle.provider_label}' has non-callable hook '{opt_hook}'.",
            )
    if _is_legacy_openai_handle(handle, allow_legacy=allow_legacy):
        if handle.relay_paths is not None:
            _validate_relay_paths(handle.relay_paths, handle.provider_label)
        return
    _validate_relay_paths(handle.relay_paths, handle.provider_label)
    for hook_name in _REQUIRED_CALLABLE_SLOT_HOOKS:
        if not callable(getattr(handle, hook_name, None)):
            raise ProviderIntegrityError(
                "incomplete_slot_handle",
                f"Slot handle for '{handle.provider_label}' is missing required hook '{hook_name}'.",
            )


def _slot_relay_paths(handle: SlotHandle, *, allow_legacy: bool = False) -> RelayMountPaths:
    if handle.relay_paths is not None:
        return _validate_relay_paths(handle.relay_paths, handle.provider_label)
    if _is_legacy_openai_handle(handle, allow_legacy=allow_legacy) and hasattr(handle.job, "source_dir"):
        return RelayMountPaths(
            source_dir=handle.job.source_dir,
            provider_socket=handle.job.provider_socket,
            grant_dir=handle.job.grant,
            proof_file=handle.job.proof_file,
        )
    raise ProviderIntegrityError(
        "incomplete_slot_handle",
        f"Slot handle for '{handle.provider_label}' is missing relay_paths.",
    )


def _slot_is_revoked(handle: SlotHandle, *, allow_legacy: bool = False) -> bool:
    if handle.is_revoked is not None:
        result = handle.is_revoked()
        if type(result) is not bool:
            raise ProviderIntegrityError("invalid_slot_hook", "Slot is_revoked hook must return bool.")
        return result
    if _is_legacy_openai_handle(handle, allow_legacy=allow_legacy):
        return bool(handle.broker._revoked.is_set())
    raise ProviderIntegrityError(
        "incomplete_slot_handle",
        f"Slot handle for '{handle.provider_label}' is missing is_revoked hook.",
    )


def _legacy_lease_route_state(lease) -> str:
    if lease is None:
        return "retired"
    status = lease.status()
    if status == "pending":
        return "pending" if lease.deadline_ns > time.monotonic_ns() else "retired"
    if status == "active":
        return "active" if lease.active() else "retired"
    return "retired"


def _slot_route_state(handle: SlotHandle, *, allow_legacy: bool = False) -> str:
    if handle.route_state is not None:
        result = handle.route_state()
        if type(result) is not str or result not in _VALID_SLOT_ROUTE_STATES:
            raise ProviderIntegrityError("invalid_slot_hook", "Slot route_state hook returned invalid state.")
        return result
    if _is_legacy_openai_handle(handle, allow_legacy=allow_legacy):
        return _legacy_lease_route_state(getattr(handle.job, "lease", None))
    raise ProviderIntegrityError(
        "incomplete_slot_handle",
        f"Slot handle for '{handle.provider_label}' is missing route_state hook.",
    )


def _slot_has_active_clients(handle: SlotHandle, *, allow_legacy: bool = False) -> bool:
    if handle.has_active_clients is not None:
        result = handle.has_active_clients()
        if type(result) is not bool:
            raise ProviderIntegrityError("invalid_slot_hook", "Slot has_active_clients hook must return bool.")
        return result
    if _is_legacy_openai_handle(handle, allow_legacy=allow_legacy):
        if isinstance(handle.broker, SessionBroker):
            with handle.broker._lock:
                return bool(handle.broker._clients)
        return False
    raise ProviderIntegrityError(
        "incomplete_slot_handle",
        f"Slot handle for '{handle.provider_label}' is missing has_active_clients hook.",
    )


def _slot_revoke_grant(handle: SlotHandle, *, allow_legacy: bool = False) -> None:
    if handle.revoke_grant is not None:
        handle.revoke_grant()
        return
    if _is_legacy_openai_handle(handle, allow_legacy=allow_legacy):
        handle.job.revoke()
        return
    raise ProviderIntegrityError(
        "incomplete_slot_handle",
        f"Slot handle for '{handle.provider_label}' is missing revoke_grant hook.",
    )


def _slot_close_broker(handle: SlotHandle, *, allow_legacy: bool = False) -> None:
    if handle.close_broker is not None:
        handle.close_broker()
        return
    if _is_legacy_openai_handle(handle, allow_legacy=allow_legacy):
        handle.broker.close()
        return
    raise ProviderIntegrityError(
        "incomplete_slot_handle",
        f"Slot handle for '{handle.provider_label}' is missing close_broker hook.",
    )


def _slot_activate_route(handle: SlotHandle, *, allow_legacy: bool = False) -> None:
    if handle.activate_route is not None:
        handle.activate_route()
        return
    if _is_legacy_openai_handle(handle, allow_legacy=allow_legacy):
        handle.job.activate()
        return
    raise ProviderIntegrityError(
        "incomplete_slot_handle",
        f"Slot handle for '{handle.provider_label}' is missing activate_route hook.",
    )


def _slot_lease_release_confirmed(handle: SlotHandle, *, allow_legacy: bool = False) -> bool:
    checker = handle.lease_release_confirmed
    if checker is not None:
        result = checker()
        if type(result) is not bool:
            raise ProviderIntegrityError(
                "invalid_slot_hook", "Slot lease_release_confirmed hook must return bool.",
            )
        return result
    if _is_legacy_openai_handle(handle, allow_legacy=allow_legacy):
        return True
    raise ProviderIntegrityError(
        "incomplete_slot_handle",
        f"Slot handle for '{handle.provider_label}' is missing lease_release_confirmed hook.",
    )


def _extract_mount_paths(job_or_paths: _SessionJob | RelayMountPaths) -> RelayMountPaths:
    if isinstance(job_or_paths, RelayMountPaths):
        return job_or_paths
    return RelayMountPaths(
        source_dir=job_or_paths.source_dir,
        provider_socket=job_or_paths.provider_socket,
        grant_dir=job_or_paths.grant,
        proof_file=job_or_paths.proof_file,
    )


def _verify_relay_mounts(details: dict, job: _SessionJob | RelayMountPaths) -> None:
    paths = _extract_mount_paths(job)
    expected = {
        "/source": paths.source_dir,
        "/provider": paths.provider_socket.parent,
        "/grant": paths.grant_dir,
        "/proof": paths.proof_file.parent,
    }
    actual_mounts = details.get("Mounts") or []
    if len(actual_mounts) != len(expected) or {m.get("Destination") for m in actual_mounts} != set(expected):
        raise RuntimeError("Unexpected relay mount set")
    for binding in actual_mounts:
        target = expected.get(binding.get("Destination"))
        opts = set(binding.get("Options") or ())
        if (target is None or binding.get("Type") != "bind" or binding.get("Source") != str(target)
                or binding.get("RW") is not False or binding.get("Mode") not in ("Z", "")
                or binding.get("Propagation") != "rprivate"
                or not {"nosuid", "nodev", "noexec"} <= opts):
            raise RuntimeError("Relay bind mount failed verification")


def _verify_relay_labels(
    relay_id: str, details: dict, job: _SessionJob | RelayMountPaths, *, prepared: bool = False,
) -> None:
    if not prepared:
        expected_proc = (details.get("ProcessLabel") or "").encode("ascii")
        effective_proc = podman("exec", relay_id, "cat", "/proc/self/attr/current").stdout.removesuffix(b"\0")
        if effective_proc != expected_proc:
            raise RuntimeError("Unexpected effective relay SELinux process label")
    expected_mount = (details.get("MountLabel") or "").encode("ascii")
    mount_paths = _extract_mount_paths(job)
    paths = (
        mount_paths.source_dir,
        mount_paths.provider_socket.parent,
        mount_paths.provider_socket,
        mount_paths.grant_dir,
        mount_paths.proof_file.parent,
        mount_paths.proof_file,
    )
    for path in paths:
        label = host_output("getfattr", "--only-values", "-n", "security.selinux", "--", str(path)).removesuffix(b"\0")
        if label != expected_mount:
            raise RuntimeError("Unexpected effective relay SELinux mount label")


def _inspect_sibling_mcs(name: str) -> set[int] | None:
    probe = podman("container", "inspect", name, check=False)
    if probe.returncode != 0:
        exists = podman("container", "exists", name, check=False)
        if exists.returncode == 1:
            return None
        raise RuntimeError(f"Could not inspect sibling container {name}")
    try:
        parsed = json.loads(probe.stdout)
    except ValueError:
        raise RuntimeError(f"Malformed inspect data for sibling container {name}") from None
    if type(parsed) is not list or len(parsed) != 1 or type(parsed[0]) is not dict:
        raise RuntimeError(f"Malformed inspect data for sibling container {name}")
    other_mcs = _mcs_pair(parsed[0].get("ProcessLabel") or "", allow_custom_type=True)
    if not other_mcs:
        raise RuntimeError(f"Missing SELinux label for sibling container {name}")
    return other_mcs


def _verify_sibling_mcs(other_containers: list[str], relay_mcs: set[int]) -> None:
    for name in other_containers:
        other_mcs = _inspect_sibling_mcs(name)
        if other_mcs is not None and other_mcs == relay_mcs:
            raise RuntimeError(f"Relay MCS collided with sibling container {name}")


def _valid_relay_security_opt(sec_opt: object, expected_level: str, seccomp: str) -> bool:
    if not isinstance(sec_opt, list) or type(sec_opt) is not list or not all(type(item) is str for item in sec_opt):
        return False
    profile = f"seccomp={seccomp}"
    if len(sec_opt) == 2 and set(sec_opt) == {"no-new-privileges", profile}:
        return True
    return len(sec_opt) == 3 and set(sec_opt) == {"no-new-privileges", f"label=level:{expected_level}", profile}


def _valid_core_limit(ulimits: object) -> bool:
    """Podman reports the applied --ulimit core=0 as a single RLIMIT_CORE entry of 0/0."""
    if not isinstance(ulimits, list):
        return False
    cores = [item for item in ulimits if isinstance(item, dict) and item.get("Name") == "RLIMIT_CORE"]
    return (
        len(cores) == 1
        and type(cores[0].get("Soft")) is int and cores[0].get("Soft") == 0
        and type(cores[0].get("Hard")) is int and cores[0].get("Hard") == 0
    )


def _random_relay_mcs_level(forbidden_level: str) -> str:
    forbidden_match = _LEVEL_RE.fullmatch(forbidden_level or "")
    forbidden_pair = set(map(int, forbidden_match.groups())) if forbidden_match else set()
    while True:
        first = secrets.randbelow(1024)
        second = secrets.randbelow(1024)
        if first != second and {first, second} != forbidden_pair:
            low, high = (first, second) if first < second else (second, first)
            return f"s0:c{low},c{high}"


def _verify_relay_host_flags(details: dict, relay_level: str, *, require_effective_caps: bool, seccomp: str) -> bool:
    host = details["HostConfig"]
    config = details["Config"]
    caps_ok = (not details.get("EffectiveCaps")) if require_effective_caps else True
    return (
        bool(host.get("ReadonlyRootfs"))
        and not host.get("Privileged")
        and host.get("IpcMode") == "private"
        and host.get("PidMode") == "private"
        and host.get("CgroupMode") == "private"
        and config.get("User") == "0:0"
        and caps_ok
        and _valid_relay_security_opt(host.get("SecurityOpt"), relay_level, seccomp)
        and _valid_core_limit(host.get("Ulimits"))
    )


def _verify_relay_static_config(
    details: dict,
    relay_image: str,
    pod_id: str,
    agent_level: str,
    *,
    require_effective_caps: bool,
    seccomp: str,
    expected_id: str | None = None,
) -> set[int]:
    relay_mcs = _mcs_pair(details.get("ProcessLabel") or "")
    mount_label = details.get("MountLabel") or ""
    relay_level = (details.get("ProcessLabel") or "").split(":", 3)[-1]
    image_ok = (
        details.get("Image", "").removeprefix(_IMAGE_DIGEST_PREFIX)
        == relay_image.removeprefix(_IMAGE_DIGEST_PREFIX)
    )
    labels_ok = bool(relay_mcs) and bool(MOUNT_LABEL.fullmatch(mount_label)) and relay_level == mount_label.split(":", 3)[-1]
    if (
        (expected_id is not None and details.get("Id") != expected_id)
        or not labels_ok
        or details.get("Pod") != pod_id
        or not image_ok
        or not _verify_relay_host_flags(
            details, relay_level, require_effective_caps=require_effective_caps, seccomp=seccomp,
        )
    ):
        raise RuntimeError("Relay container failed isolation verification")
    agent_match = _LEVEL_RE.fullmatch(agent_level)
    if not agent_match or set(map(int, agent_match.groups())) == relay_mcs:
        raise RuntimeError("Relay MCS collided with agent level")
    return relay_mcs


def _verify_relay_prestart(
    relay_id: str,
    relay_image: str,
    pod_id: str,
    agent_level: str,
    job: _SessionJob | RelayMountPaths,
    other_containers: list[str],
    *,
    seccomp: str,
    expected_id: str | None = None,
) -> None:
    """Verify relay config, mounts, and non-colliding MCS against agent and siblings BEFORE start."""
    details = inspected("container", "inspect", relay_id)
    relay_mcs = _verify_relay_static_config(
        details, relay_image, pod_id, agent_level,
        require_effective_caps=False, seccomp=seccomp, expected_id=expected_id,
    )
    _verify_relay_mounts(details, job)
    _verify_sibling_mcs(other_containers, relay_mcs)


def _verify_relay_isolation(
    relay_id: str,
    relay_image: str,
    pod_id: str,
    agent_level: str,
    job: _SessionJob | RelayMountPaths,
    other_containers: list[str],
    *,
    seccomp: str,
    prepared: bool = False,
    ready_path: Path | None = None,
) -> bytes:
    details = inspected("container", "inspect", relay_id)
    relay_mcs = _verify_relay_static_config(
        details, relay_image, pod_id, agent_level,
        require_effective_caps=True, seccomp=seccomp, expected_id=relay_id if prepared else None,
    )
    if prepared:
        resolved_ready = ready_path if ready_path is not None else getattr(job, "ready_path", None)
        if resolved_ready is None:
            raise RuntimeError("Missing prepared provider relay readiness path")
        _verify_prepared_relay_log(details, resolved_ready)
    _verify_relay_mounts(details, job)
    _verify_relay_labels(relay_id, details, job, prepared=prepared)
    _verify_sibling_mcs(other_containers, relay_mcs)
    return details["ProcessLabel"].encode("ascii")


def _remove_container_verified(container_id: str) -> None:
    podman("rm", "-f", container_id, check=False, timeout=8)
    exists = podman("container", "exists", container_id, check=False, timeout=4)
    if exists.returncode != 1:
        raise RuntimeError(f"Could not confirm container removal ({container_id[:12]})")


def _normalize_lock_root(state_dir: Path) -> Path:
    path = Path(state_dir)
    if not path.is_absolute():
        raise RuntimeError("Session lock directory must be absolute")
    parts = [part for part in path.parts[1:] if part]
    if not parts or any(part in (".", "..") for part in parts):
        raise RuntimeError("Session lock directory is not normalized")
    if parts[0] == "home":
        home_path = Path("/home")
        var_home = Path("/var/home")
        try:
            home_stat = os.lstat(home_path)
            if stat.S_ISLNK(home_stat.st_mode) and home_stat.st_uid == 0 and home_path.resolve(strict=True) == var_home:
                vh_stat = os.lstat(var_home)
                if stat.S_ISDIR(vh_stat.st_mode) and vh_stat.st_uid == 0:
                    return var_home.joinpath(*parts[1:])
        except OSError:
            raise RuntimeError(_ERR_UNTRUSTED_LOCK) from None
    return Path("/", *parts)


_SESSION_LOCK_DIRNAME = "session-locks"
_LEGACY_SESSION_LOCK_DIRNAME = "openai"


def _default_session_lock_dir() -> Path:
    """Resolve the provider-neutral host-private session lock root (~/.config/oc-sandbox/session-locks)."""
    try:
        cfg_dir = default_config_dir()
    except ProviderConfigError as exc:
        raise RouteUnavailable(Reason.PROOF_FAILED) from exc
    return cfg_dir / _SESSION_LOCK_DIRNAME


def _legacy_companion_lock_dir(state_dir: Path) -> Path | None:
    """Return the legacy ~/.config/oc-sandbox/openai lock root when locking the default root."""
    try:
        home = _normalize_lock_root(_account_home())
    except ProviderConfigError:
        return None
    target = _normalize_lock_root(state_dir)
    default_root = _normalize_lock_root(home / ".config" / "oc-sandbox" / _SESSION_LOCK_DIRNAME)
    if target != default_root:
        return None
    return default_root.parent / _LEGACY_SESSION_LOCK_DIRNAME


def _creatable_lock_ancestors(target: Path, home: Path) -> frozenset[Path]:
    default_root = _normalize_lock_root(home / ".config" / "oc-sandbox" / _SESSION_LOCK_DIRNAME)
    if target != default_root:
        return frozenset()
    return frozenset({default_root.parent.parent, default_root.parent, default_root})


def _open_or_create_lock_component(dir_fd: int, part: str, *, allow_create: bool) -> int:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        return os.open(part, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        if not allow_create:
            raise
        try:
            os.mkdir(part, 0o700, dir_fd=dir_fd)
        except FileExistsError:
            pass
        return os.open(part, flags, dir_fd=dir_fd)


def _open_lock_parent_fd(state_dir: Path, *, create_default: bool = False) -> int:
    target = _normalize_lock_root(state_dir)
    uid = os.geteuid()
    try:
        home = _normalize_lock_root(_account_home())
        sandbox = home / "opencode-sandbox"
    except ProviderConfigError as exc:
        raise RuntimeError(f"Untrusted account home for session lock: {exc}") from None
    creatable = _creatable_lock_ancestors(target, home) if create_default else frozenset()
    parts = [part for part in target.parts[1:] if part]
    dir_fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    current = Path("/")
    try:
        for index, part in enumerate(parts):
            current = current / part
            is_last = index == len(parts) - 1
            if _inside_sandbox(current, sandbox, check_contains=is_last):
                raise RuntimeError("Session lock directory overlaps agent sandbox")
            next_fd = _open_or_create_lock_component(dir_fd, part, allow_create=(current in creatable))
            os.close(dir_fd)
            dir_fd = next_fd
            try:
                info = os.fstat(dir_fd)
                _check_dir_stat(info, current=current, is_target=is_last, uid=uid)
            except ProviderConfigError:
                raise RuntimeError(_ERR_UNTRUSTED_LOCK) from None
            if is_last and (info.st_mode & 0o077):
                raise RuntimeError(_ERR_UNTRUSTED_LOCK)
        return dir_fd
    except BaseException:
        os.close(dir_fd)
        raise


def _verify_locked_path_identity(
    state_dir: Path, parent_fd: int, sess_fd: int, lock_fd: int, lock_name: str, uid: int,
) -> None:
    """Recheck parent, sessions dir, and lock file inodes against their live paths after flock."""
    live_parent_fd = _open_lock_parent_fd(state_dir)
    try:
        if not os.path.samestat(os.fstat(parent_fd), os.fstat(live_parent_fd)):
            raise RuntimeError(_ERR_LOCK_CHANGED)
        try:
            live_sess = os.stat("sessions", dir_fd=live_parent_fd, follow_symlinks=False)
        except OSError:
            raise RuntimeError(_ERR_LOCK_CHANGED) from None
        pinned_sess = os.fstat(sess_fd)
        if (
            not stat.S_ISDIR(live_sess.st_mode)
            or live_sess.st_uid != uid
            or live_sess.st_mode & 0o077
            or not os.path.samestat(pinned_sess, live_sess)
        ):
            raise RuntimeError(_ERR_LOCK_CHANGED)
        post_fd = os.fstat(lock_fd)
        try:
            post_path = os.stat(lock_name, dir_fd=sess_fd, follow_symlinks=False)
        except OSError:
            raise RuntimeError("Session lock file changed during acquisition") from None
        if not os.path.samestat(post_fd, post_path) or post_fd.st_nlink != 1:
            raise RuntimeError("Session lock file changed during acquisition")
    finally:
        os.close(live_parent_fd)


def _id_filter(container_id: str) -> str:
    if not IMAGE_ID.fullmatch(container_id):
        raise RuntimeError("Invalid full container identity")
    return f"id=^{container_id}$"


def _owned_container_selector(container_id: str, instance: str, name: str, role=None, marker=None):
    filters = [
        _id_filter(container_id), "label=oc.sandbox=1", f"label=oc.instance={instance}",
        f"name=^{re.escape(name)}$",
    ]
    if role:
        filters.append(f"label=oc.role={role}")
    if marker is not None:
        filters.append(f"label=oc.session.create={marker}")
    return tuple(arg for expr in filters for arg in ("--filter", expr))


def _filtered_container_exists(container_id: str) -> bool:
    result = podman("ps", "-a", "--no-trunc", "--filter", _id_filter(container_id),
                    "--format", "json", check=False, timeout=4)
    if result.returncode == 0:
        try:
            rows = decode_json(result.stdout)
        except ValueError:
            raise RuntimeError("Malformed filtered container inventory") from None
        if rows == []:
            return False
        if type(rows) is list and len(rows) == 1 and type(rows[0]) is dict and rows[0].get("Id") == container_id:
            return True
    raise RuntimeError("Could not confirm filtered container inventory")


def _remove_filtered_container(container_id: str, selector: tuple[str, ...], *, force=False) -> None:
    args = ("rm", "-f") if force else ("rm",)
    result = podman(*args, *selector, check=False, timeout=8)
    if result.returncode != 0 or _filtered_container_exists(container_id):
        raise RuntimeError("Could not confirm removal by the exact container selector")


def _open_instance_lock_at_parent(state_dir: Path, parent_fd: int, instance: str, uid: int) -> int:
    try:
        os.mkdir("sessions", 0o700, dir_fd=parent_fd)
    except FileExistsError:
        pass
    sess_fd = os.open("sessions", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
    try:
        sinfo = os.fstat(sess_fd)
        if sinfo.st_uid != uid or sinfo.st_mode & 0o077:
            raise RuntimeError(_ERR_UNTRUSTED_LOCK)
        lock_name = f"{instance}.lock"
        lock_fd = os.open(
            lock_name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=sess_fd
        )
        try:
            linfo = os.fstat(lock_fd)
            if (
                not stat.S_ISREG(linfo.st_mode)
                or linfo.st_uid != uid
                or linfo.st_mode & 0o077
                or linfo.st_nlink != 1
            ):
                raise RuntimeError("Untrusted session lock file")
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            _verify_locked_path_identity(state_dir, parent_fd, sess_fd, lock_fd, lock_name, uid)
        except BaseException:
            os.close(lock_fd)
            raise
        return lock_fd
    finally:
        os.close(sess_fd)


def _open_instance_lock(state_dir: Path, instance: str):
    """Acquire an exclusive per-instance launch lock under a host-private lock root."""
    if type(instance) is not str or not _INSTANCE_NAME.fullmatch(instance):
        raise RuntimeError("Malformed instance name for session lock")
    uid = os.geteuid()
    parent_fd = _open_lock_parent_fd(state_dir, create_default=True)
    try:
        return _open_instance_lock_at_parent(state_dir, parent_fd, instance, uid)
    finally:
        os.close(parent_fd)


def _open_optional_legacy_lock(legacy_dir: Path, instance: str) -> int | None:
    """Acquire the legacy openai/sessions/<instance>.lock when legacy_dir exists; skip only if absent."""
    uid = os.geteuid()
    try:
        parent_fd = _open_lock_parent_fd(legacy_dir, create_default=False)
    except FileNotFoundError:
        return None
    try:
        return _open_instance_lock_at_parent(legacy_dir, parent_fd, instance, uid)
    finally:
        os.close(parent_fd)


def _open_instance_locks(state_dir: Path, instance: str) -> list[int]:
    """Acquire the primary lock and, for the default root, coordinate with any existing legacy lock."""
    primary_fd = _open_instance_lock(state_dir, instance)
    legacy_dir = _legacy_companion_lock_dir(state_dir)
    if legacy_dir is None:
        return [primary_fd]
    try:
        legacy_fd = _open_optional_legacy_lock(legacy_dir, instance)
    except BaseException:
        os.close(primary_fd)
        raise
    if legacy_fd is None:
        return [primary_fd]
    return [primary_fd, legacy_fd]


def _wait_relay_bound(relay_id: str, port: int = RELAY_PORT_MIN) -> None:
    if type(port) is not int or not RELAY_PORT_MIN <= port <= RELAY_PORT_MAX:
        raise RuntimeError("Invalid relay port")
    probe = (
        f"import socket; s=socket.create_connection(('127.0.0.1', {port}), 1); s.close()"
    )
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        res = podman("exec", relay_id, "python3", "-c", probe, check=False, timeout=3)
        if res.returncode == 0:
            return
        time.sleep(0.1)
    raise RuntimeError(f"Interactive provider relay did not bind 127.0.0.1:{port}")


def _verify_prepared_relay_log(details: dict, path: Path) -> None:
    log = details["HostConfig"].get("LogConfig") or {}
    if log.get("Type") != "k8s-file" or log.get("Path") != str(path) or details["State"].get("Running") is not True:
        raise RuntimeError("Prepared provider relay log or running state is unverified")


def _require_relay_ready_record(job: _SessionJob, process_label: bytes, port: int) -> None:
    fd = job.ready_fd
    if fd is None:
        raise RuntimeError("Missing prepared provider relay readiness file")
    mac = readiness_mac(job.relay_proof, job.lease.active_record, port, process_label).hex().encode("ascii")
    expected = b"stdout F " + READY_MARKER + b" " + mac + b"\n"
    received = os.pread(fd, 257, 0)
    info = os.fstat(fd)
    if (
        len(received) > 256 or received.count(b"\n") != 1 or info.st_size != len(received)
        or not os.path.samestat(info, job.ready_path.lstat())
    ):
        raise RuntimeError("Invalid prepared provider relay readiness")
    stamp, _, record = received.partition(b" ")
    if not re.fullmatch(rb"[!-~]+", stamp) or not hmac.compare_digest(record, expected):
        raise RuntimeError("Invalid prepared provider relay readiness")


def _wait_prepared_relay_bound(job: _SessionJob, process_label: bytes, port: int, cancelled) -> None:
    fd = job.ready_fd
    if fd is None:
        raise RuntimeError("Missing prepared provider relay readiness file")
    deadline = time.monotonic() + limited_operation_wait(8)
    while time.monotonic() < deadline and not cancelled.is_set() and job.lease.status() == "pending":
        if os.fstat(fd).st_size:
            verify_shared_file(job.ready_path, fd)
            _require_relay_ready_record(job, process_label, port)
            return
        cancelled.wait(0.05)
    raise RuntimeError("Prepared provider relay did not confirm readiness")


def _valid_sandbox_path(path: str) -> bool:
    if not path.startswith("/") or any(ch in path for ch in ":, \t\r\n\x00"):
        return False
    parts = [part for part in path.split("/") if part]
    return bool(parts) and all(part not in (".", "..") for part in parts)


def _valid_relpath(path: str) -> bool:
    if not path or path.startswith("/") or path.endswith("/"):
        return False
    parts = path.split("/")
    return all(_REL_SEG_RE.fullmatch(part) and part not in (".", "..") for part in parts)


def _validate_optional_pair(first: str, second: str, exp_first: str, exp_second: str) -> bool:
    return (first == "" and second == "") or (first == exp_first and second == exp_second)


def _validate_spec_options(spec: dict) -> dict:
    provider_filter = spec.get("provider_filter", "")
    cli_ui_mode = spec.get("cli_ui_mode", "default")
    if type(provider_filter) is not str or type(cli_ui_mode) is not str:
        raise ValueError("Invalid launch spec option")
    if provider_filter:
        try:
            parse_provider_filter(provider_filter)
        except LaunchRefusedError:
            raise ValueError("Invalid provider filter in launch spec") from None
    if cli_ui_mode not in _VALID_CLI_UI_MODES:
        raise ValueError("Invalid cli_ui_mode in launch spec")
    normalized = dict(spec)
    normalized["provider_filter"] = provider_filter
    normalized["cli_ui_mode"] = cli_ui_mode
    return normalized


def _validate_session_instance(instance: str) -> None:
    if (
        not _INSTANCE_NAME.fullmatch(instance)
        or instance in _RESERVED_INSTANCES
        or _RELAY_INSTANCE_RE.fullmatch(instance) is not None
    ):
        raise ValueError("Malformed instance name")


def _validate_spec(spec: dict) -> dict:
    if (
        type(spec) is not dict
        or not _BASE_SPEC_KEYS <= set(spec) <= _SPEC_KEYS
        or not all(type(v) is str for v in spec.values())
    ):
        raise ValueError("Invalid launch spec")
    instance = spec["instance"]
    _validate_session_instance(instance)
    expected_pod = "oc" if instance == "default" else f"oc-{instance}"
    level_match = _LEVEL_RE.fullmatch(spec["level"])
    level_ok = level_match is not None and len(set(map(int, level_match.groups()))) == 2
    derived_ok = (
        spec["pod"] == expected_pod
        and spec["agent"] == f"{expected_pod}-agent"
        and spec["relay"] == f"{expected_pod}-openai-relay"
        and spec["chromium"] == f"{expected_pod}-chromium"
        and spec["home_vol"] == f"{expected_pod}-openai-home"
        and _validate_optional_pair(spec["postgres"], spec["pg_secret"], f"{expected_pod}-postgres", f"{expected_pod}-pg-passfile")
        and _validate_optional_pair(spec["dind"], spec["dind_run"], f"{expected_pod}-dind", f"{expected_pod}-dind-run")
    )
    if (not derived_ok or not level_ok
            or not IMAGE_ID.fullmatch(spec["relay_image"])
            or not IMAGE_ID.fullmatch(spec["agent_image"])
            or not _MEM_RE.fullmatch(spec["agent_mem"])
            or not _valid_sandbox_path(spec["sandbox"])
            or not _valid_relpath(spec["cwd"])
            or not _valid_hardening(spec)):
        raise ValueError("Malformed launch spec field")
    return _validate_spec_options(spec)


def _valid_hardening(spec: dict) -> bool:
    """The launcher's derived profile: its stored path, full digest and the label naming both."""
    path, digest = spec["seccomp"], spec["seccomp_digest"]
    name = _PROFILE_NAME_RE.fullmatch(os.path.basename(path))
    return (
        _SHA256_RE.fullmatch(digest) is not None
        and name is not None and name.group(1) == digest[:32]
        and os.path.isabs(path) and os.path.normpath(path) == path and "\n" not in path
        and spec["hardening"] == f"seccomp-{digest[:32]}-core0"
    )


def _hardening_args(spec: dict) -> list[str]:
    return [
        "--security-opt", f"seccomp={spec['seccomp']}", "--ulimit", "core=0",
        "--label", f"oc.hardening={spec['hardening']}",
    ]


def _check_seccomp_profile(spec: dict) -> None:
    """Refuse unless the stored profile is still the launcher's: checked just before each create."""
    try:
        fd = os.open(spec["seccomp"], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise RuntimeError(
            f"The sandbox seccomp profile is missing or not visible from this environment: {spec['seccomp']}"
        ) from None
    except OSError:
        raise RuntimeError("The sandbox seccomp profile is unreadable or unsafe") from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                or info.st_mode & 0o022):
            raise RuntimeError("The sandbox seccomp profile changed")
        with os.fdopen(fd, "rb", closefd=False) as source:
            body = source.read()
    finally:
        os.close(fd)
    if not hmac.compare_digest(hashlib.sha256(body).hexdigest(), spec["seccomp_digest"]):
        raise RuntimeError("The sandbox seccomp profile changed")


def _require_hardening(args: list[str], spec: dict) -> None:
    hardening = _hardening_args(spec)
    if not any(args[i:i + len(hardening)] == hardening for i in range(len(args))):
        raise RuntimeError("Container arguments lack the sandbox hardening")
    _check_seccomp_profile(spec)


def _remove_stopped_owned_container(container_id: str) -> None:
    res = podman("rm", container_id, check=False, timeout=8)
    if res.returncode != 0:
        raise RuntimeError(f"Could not remove stopped container ({container_id[:12]})")
    exists = podman("container", "exists", container_id, check=False, timeout=4)
    if exists.returncode != 1:
        raise RuntimeError(f"Could not confirm stopped container removal ({container_id[:12]})")


def _inspect_existing_container(cname: str) -> dict | None:
    probe = podman("container", "inspect", cname, check=False)
    if probe.returncode != 0:
        exists = podman("container", "exists", cname, check=False)
        if exists.returncode == 1:
            return None
        raise RuntimeError(f"Could not inspect existing container {cname}")
    try:
        parsed = json.loads(probe.stdout)
    except ValueError:
        raise RuntimeError(f"Malformed inspect data for container {cname}") from None
    if type(parsed) is not list or len(parsed) != 1 or type(parsed[0]) is not dict:
        raise RuntimeError(f"Malformed inspect data for container {cname}")
    return parsed[0]


def _verify_stopped_container_owner(
    details: dict, cname: str, instance: str, expected_roles: tuple[str | None, ...],
    *, expected_pod: str | None = None, expected_id: str | None = None,
) -> str:
    cid = details.get("Id") or ""
    state = details.get("State") or {}
    labels = (details.get("Config") or {}).get("Labels") or {}
    if type(state) is not dict or type(labels) is not dict:
        raise RuntimeError(f"Malformed inspect metadata for container {cname}")
    if state.get("Running") is True or state.get("Status") in ("running", "paused", "restarting", "stopping"):
        raise RuntimeError(f"Container {cname} is already running")
    role = labels.get(_ROLE_LABEL)
    normalized_role = None if role in (None, "") else role
    if (type(cid) is not str or not IMAGE_ID.fullmatch(cid)
            or labels.get(_SANDBOX_LABEL) != "1"
            or labels.get(_INSTANCE_LABEL) != instance
            or normalized_role not in expected_roles
            or (expected_pod is not None and details.get("Pod") != expected_pod)
            or (expected_pod is not None and state.get("Status") not in {
                "exited", "stopped", "created", "configured", "initialized",
            })
            or (expected_id is not None and cid != expected_id)):
        raise RuntimeError(f"Refusing to remove unowned stopped container {cname}")
    return cid


def _ensure_single_container_idle(
    cname: str, instance: str, expected_roles: tuple[str | None, ...],
    *, expected_pod: str | None = None,
) -> None:
    details = _inspect_existing_container(cname)
    if details is None:
        return
    cid = _verify_stopped_container_owner(details, cname, instance, expected_roles, expected_pod=expected_pod)
    _remove_verified_predecessor(details, cid, instance, cname, expected_pod)


def _remove_verified_predecessor(details, cid, instance, name, expected_pod):
    if expected_pod is None:
        _remove_stopped_owned_container(cid)
        return
    actual_name = (details.get("Name") or "").lstrip("/")
    if actual_name != name:
        raise RuntimeError("Stopped container name changed before removal")
    role = details["Config"]["Labels"].get(_ROLE_LABEL)
    _remove_filtered_container(cid, _owned_container_selector(cid, instance, name, role))


def _prepared_create_args(args: list[str], spec: dict) -> tuple[list[str], str | None]:
    _require_hardening(args, spec)
    if "_prepared_pod" not in spec:
        return args, None
    marker = secrets.token_hex(16)
    return [args[0], "--label", f"oc.session.create={marker}", *args[1:]], marker


@dataclass(frozen=True)
class _PreparedCreateReceipt:
    container_id: str
    instance: str
    pod_id: str
    name: str
    role: str | None
    image: str
    marker: str

    @property
    def selector(self) -> tuple[str, ...]:
        return _owned_container_selector(self.container_id, self.instance, self.name, self.role, self.marker)


def _inspect_prepared_identity(receipt: _PreparedCreateReceipt) -> dict:
    details = inspected("container", "inspect", receipt.container_id)
    name_on_host = details.get("Name")
    image_on_host = details.get("Image")
    labels = (details.get("Config") or {}).get("Labels") or {}
    role = labels.get(_ROLE_LABEL) if isinstance(labels, dict) else None
    if (
        details.get("Id") != receipt.container_id or details.get("Pod") != receipt.pod_id
        or type(name_on_host) is not str or name_on_host.lstrip("/") != receipt.name
        or type(image_on_host) is not str or image_on_host.removeprefix(_IMAGE_DIGEST_PREFIX) != receipt.image
        or type(labels) is not dict or labels.get(_SANDBOX_LABEL) != "1"
        or labels.get(_INSTANCE_LABEL) != receipt.instance or (role or None) != receipt.role
        or labels.get("oc.session.create") != receipt.marker
    ):
        raise RuntimeError("Created container failed placement and ownership verification")
    return details


def _verify_prepared_create(receipt: _PreparedCreateReceipt) -> None:
    details = _inspect_prepared_identity(receipt)
    _verify_stopped_container_owner(
        details, receipt.name, receipt.instance, (receipt.role,),
        expected_pod=receipt.pod_id, expected_id=receipt.container_id,
    )


def _ensure_pod_attached_idle(
    pod_containers: list[dict], instance: str, sidecar_names: set[str],
    *, expected_pod: str | None = None,
) -> None:
    for entry in pod_containers:
        cid = entry.get("Id")
        cname = entry.get("Name") or cid or "unknown"
        if type(cid) is not str or not IMAGE_ID.fullmatch(cid):
            raise RuntimeError("Malformed container entry in pod inspect")
        details = _inspect_existing_container(cid)
        if details is None or details.get("IsInfra") is True:
            continue
        actual_name = (details.get("Name") or "").lstrip("/")
        if actual_name in sidecar_names:
            continue
        verified_id = _verify_stopped_container_owner(
            details, actual_name or cname, instance, (None, "openai-relay", "provider-relay"),
            expected_pod=expected_pod, expected_id=cid if expected_pod is not None else None,
        )
        _remove_verified_predecessor(details, verified_id, instance, actual_name or cname, expected_pod)


def _ensure_containers_idle(
    agent_name: str,
    relay_name: str,
    instance: str,
    *,
    extra_relays: tuple[str, ...] = (),
    pod_containers: list[dict] | None = None,
    sidecar_names: set[str] | None = None,
    expected_pod: str | None = None,
) -> None:
    if pod_containers:
        _ensure_pod_attached_idle(pod_containers, instance, sidecar_names or set(), expected_pod=expected_pod)
    _ensure_single_container_idle(agent_name, instance, (None,), expected_pod=expected_pod)
    _ensure_single_container_idle(relay_name, instance, ("openai-relay",), expected_pod=expected_pod)
    for slot_relay in extra_relays:
        _ensure_single_container_idle(slot_relay, instance, ("provider-relay",), expected_pod=expected_pod)


def _build_relay_args(
    spec: dict,
    job: _SessionJob,
    *,
    slot_index: int | None = None,
    port: int = RELAY_PORT_MIN,
    provider_label: str = "openai",
    relay_name_override: str | None = None,
    defer_bind: bool = False,
) -> list[str]:
    if type(port) is not int or not RELAY_PORT_MIN <= port <= RELAY_PORT_MAX:
        raise ValueError("Invalid relay port")
    if slot_index is None:
        relay_name = relay_name_override or spec["relay"]
        role_labels = ["--label", "oc.role=openai-relay"]
        mcs_args: list[str] = []
        port_args: list[str] = [str(port), "--defer-bind"] if defer_bind else []
    else:
        relay_name = relay_name_override or f"{spec['pod']}-relay-{slot_index}"
        role_labels = [
            "--label", "oc.role=provider-relay",
            "--label", f"oc.provider-slot={slot_index}",
            "--label", f"oc.provider={provider_label}",
        ]
        mcs_args = ["--security-opt", f"label=level:{_random_relay_mcs_level(spec.get('level', ''))}"]
        port_args = [str(port), "--defer-bind"] if defer_bind else [str(port)]
    log_args = ["--log-driver=none"]
    if "_prepared_pod" in spec:
        if defer_bind:
            raise ValueError("Prepared relay readiness requires listen while pending")
        port_args = [str(port), "--verify-ready"]
        log_args = ["--log-driver=k8s-file", "--log-opt", f"path={job.ready_path}", "--log-opt", "max-size=64kb"]
    return [
        "create", "--pull=never", "--name", relay_name, "--pod", spec.get("_prepared_pod", spec["pod"]),
        "--label", "oc.sandbox=1", "--label", f"oc.instance={spec['instance']}",
        *role_labels,
        "--http-proxy=false", "--image-volume=ignore", *log_args, "--restart=no",
        "--user=0:0", "--ipc=private", "--pid=private", "--cgroupns=private",
        "--cap-drop=ALL", "--security-opt=no-new-privileges", *mcs_args, *_hardening_args(spec),
        "--read-only", "--pids-limit=64",
        f"--memory={RELAY_MEMORY_LIMIT}", f"--memory-swap={RELAY_MEMORY_LIMIT}",
        "-v", f"{job.source_dir}:/source:ro,Z,nosuid,nodev,noexec",
        "-v", f"{job.provider_socket.parent}:/provider:ro,Z,nosuid,nodev,noexec",
        "-v", f"{job.grant}:/grant:ro,Z,nosuid,nodev,noexec",
        "-v", f"{job.proof_file.parent}:/proof:ro,Z,nosuid,nodev,noexec",
        spec["relay_image"],
        "python3", "-B", "/source/session_relay.py",
        job.incarnation, str(job.generation), str(job.lease.deadline_ns), *port_args,
    ]


_OPENCODE_XDG_MOUNT = "/etc/opencode-xdg"
_OPENCODE_CONFIG_MOUNT = "/etc/opencode/opencode.json"
_STAGED_OPENCODE_CONFIG = Path(_OPENCODE_CONFIG_MOUNT).relative_to("/etc")
_OPENCODE_XDG_RESTORE_NAME = "restore-xdg.sh"
_OPENCODE_XDG_RESTORE_SCRIPT = (
    f'if [ "${{XDG_CONFIG_HOME:-}}" = "{_OPENCODE_XDG_MOUNT}" ]; then unset XDG_CONFIG_HOME; fi\n'
).encode("ascii")


def _ensure_private_dir_fd(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if st.st_uid != os.geteuid():
            raise ValueError("Invalid opencode XDG directory owner")
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)


def _read_checked_restore_script(xdg_fd: int) -> bool:
    fd = os.open(
        _OPENCODE_XDG_RESTORE_NAME,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
        dir_fd=xdg_fd,
    )
    with os.fdopen(fd, "rb") as stream:
        fst = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(fst.st_mode)
            or fst.st_uid != os.geteuid()
            or fst.st_nlink != 1
            or stat.S_IMODE(fst.st_mode) != 0o400
        ):
            return False
        data = stream.read(len(_OPENCODE_XDG_RESTORE_SCRIPT) + 1)
    return data == _OPENCODE_XDG_RESTORE_SCRIPT


def _prepare_session_opencode_xdg(root: Path) -> Path:
    """Create host-owned XDG_CONFIG_HOME mount with empty opencode/ and child-shell restore hook.

    Host directories stay 0700 so shutil.rmtree(root) succeeds cleanly on teardown;
    container enforcement relies on the kernel :ro,Z,nosuid,nodev,noexec bind mount.
    """
    _ensure_private_dir_fd(root)
    xdg_dir = root / "opencode-xdg"
    xdg_dir.mkdir(mode=0o700, exist_ok=True)
    _ensure_private_dir_fd(xdg_dir)
    oc_dir = xdg_dir / "opencode"
    oc_dir.mkdir(mode=0o700, exist_ok=True)
    _ensure_private_dir_fd(oc_dir)
    restore_path = xdg_dir / _OPENCODE_XDG_RESTORE_NAME
    atomic_write(restore_path, _OPENCODE_XDG_RESTORE_SCRIPT)
    xdg_fd = os.open(xdg_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fd = os.open(
            _OPENCODE_XDG_RESTORE_NAME,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=xdg_fd,
        )
        try:
            os.fchmod(fd, 0o400)
        finally:
            os.close(fd)
    finally:
        os.close(xdg_fd)
    return _validate_opencode_xdg_dir(xdg_dir)


def _validate_opencode_xdg_dir(xdg_dir: Path) -> Path:
    if (
        not isinstance(xdg_dir, Path)
        or not xdg_dir.is_absolute()
        or ".." in xdg_dir.parts
        or any(ch in str(xdg_dir) for ch in (":", "\n", "\r", "\x00"))
    ):
        raise ValueError("Invalid opencode XDG config directory")
    try:
        xdg_fd = os.open(xdg_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            xdg_st = os.fstat(xdg_fd)
            xdg_entries = set(os.listdir(xdg_fd))
            oc_fd = os.open("opencode", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=xdg_fd)
            try:
                oc_st = os.fstat(oc_fd)
                oc_nonempty = bool(os.listdir(oc_fd))
            finally:
                os.close(oc_fd)
            restore_ok = _read_checked_restore_script(xdg_fd)
        finally:
            os.close(xdg_fd)
    except OSError as exc:
        raise ValueError("Missing opencode XDG config directory") from exc
    uid = os.geteuid()
    valid = (
        xdg_st.st_uid == uid
        and oc_st.st_uid == uid
        and stat.S_IMODE(xdg_st.st_mode) == 0o700
        and stat.S_IMODE(oc_st.st_mode) == 0o700
        and xdg_entries == {"opencode", _OPENCODE_XDG_RESTORE_NAME}
        and not oc_nonempty
        and restore_ok
    )
    if not valid:
        raise ValueError("Invalid opencode XDG config directory layout")
    return xdg_dir


def _validate_claude_mount_path(path: object, label: str) -> Path:
    if (
        not isinstance(path, Path)
        or not path.is_absolute()
        or ".." in path.parts
        or any(ch in str(path) for ch in (":", "\n", "\r", "\x00"))
    ):
        raise ValueError(f"Invalid Claude agent mount path: {label}")
    return path


def _validate_claude_staged_dir(
    name: str, expected_mode: int, uid: int, *, dir_fd: int,
) -> None:
    try:
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    except OSError as exc:
        raise ValueError(f"Missing Claude agent mount directory: {name}") from exc
    try:
        st = os.fstat(fd)
        has_entries = bool(os.listdir(fd))
    finally:
        os.close(fd)
    if st.st_uid != uid or stat.S_IMODE(st.st_mode) != expected_mode or has_entries:
        raise ValueError(f"Invalid Claude agent mount directory layout: {name}")


def _validate_claude_staged_file(name: str, expected_mode: int, uid: int, *, dir_fd: int) -> None:
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
    except OSError as exc:
        raise ValueError(f"Missing Claude agent mount file: {name}") from exc
    try:
        st = os.fstat(fd)
    finally:
        os.close(fd)
    if (
        not stat.S_ISREG(st.st_mode)
        or st.st_uid != uid
        or st.st_nlink != 1
        or stat.S_IMODE(st.st_mode) != expected_mode
    ):
        raise ValueError(f"Invalid Claude agent mount file layout: {name}")


_CLAUDE_STAGED_SHIM = "shim"
_CLAUDE_STAGED_ROUTES = "routes.json"
_CLAUDE_STAGED_EMPTY = "empty-config"


def _validate_claude_dialog_repair_path(path: object, root: Path) -> None:
    if path is None:
        return
    from oc_claude.t2c_session_adapter import validate_staged_dialog_repair

    repair = _validate_claude_mount_path(path, "dialog repair")
    if repair.parent != root:
        raise ValueError("Claude dialog repair must be staged in the session root")
    validate_staged_dialog_repair(repair)


def _validate_claude_agent_mounts(claude_mounts):
    shim_path = _validate_claude_mount_path(getattr(claude_mounts, "shim_path", None), _CLAUDE_STAGED_SHIM)
    routes_path = _validate_claude_mount_path(getattr(claude_mounts, "routes_path", None), "routes")
    empty_dir = _validate_claude_mount_path(getattr(claude_mounts, "empty_config_dir", None), _CLAUDE_STAGED_EMPTY)
    parent = shim_path.parent
    expected_names = (_CLAUDE_STAGED_SHIM, _CLAUDE_STAGED_ROUTES, _CLAUDE_STAGED_EMPTY)
    if (
        routes_path.parent != parent
        or empty_dir.parent != parent
        or (shim_path.name, routes_path.name, empty_dir.name) != expected_names
    ):
        raise ValueError("Invalid Claude agent mount parent directory")
    uid = os.geteuid()
    try:
        parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise ValueError(f"Missing Claude agent mount directory: {parent.name}") from exc
    try:
        parent_st = os.fstat(parent_fd)
        entries = set(os.listdir(parent_fd))
        if (
            parent_st.st_uid != uid
            or stat.S_IMODE(parent_st.st_mode) != 0o700
            or entries != set(expected_names)
        ):
            raise ValueError(f"Invalid Claude agent mount directory layout: {parent.name}")
        _validate_claude_staged_file(_CLAUDE_STAGED_SHIM, 0o500, uid, dir_fd=parent_fd)
        _validate_claude_staged_file(_CLAUDE_STAGED_ROUTES, 0o400, uid, dir_fd=parent_fd)
        _validate_claude_staged_dir(_CLAUDE_STAGED_EMPTY, 0o500, uid, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)
    _validate_claude_dialog_repair_path(getattr(claude_mounts, "dialog_repair_dir", None), parent.parent)
    return claude_mounts


def _build_agent_args(
    spec: dict,
    config_source: _SessionJob | Path,
    xdg_dir: Path,
    *,
    ui_mode: str = "full",
    provider_label: str = "managed",
    claude_mounts=None,
) -> list[str]:
    if ui_mode not in ("full", "mini"):
        raise ValueError("Invalid ui_mode")
    config_path = config_source.opencode_config if isinstance(config_source, _SessionJob) else Path(config_source)
    validated_xdg = _validate_opencode_xdg_dir(xdg_dir)
    restore_target = f"{_OPENCODE_XDG_MOUNT}/{_OPENCODE_XDG_RESTORE_NAME}"
    args = [
        "create", "-it", "--rm", "--pull=never", "--name", spec["agent"],
        "--pod", spec.get("_prepared_pod", spec["pod"]),
        "--label", "oc.sandbox=1", "--label", f"oc.instance={spec['instance']}",
        "--label", f"oc.provider={provider_label}",
        "--label", f"oc.ui_mode={ui_mode}",
        "--http-proxy=false", "--image-volume=ignore", "--restart=no",
        # Its terminal shows prompts and answers. Podman's default log driver would copy them to the journal.
        "--log-driver=none",
        "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--security-opt", f"label=level:{spec['level']}", *_hardening_args(spec),
        "--pids-limit=512", "--memory", spec["agent_mem"],
        "-v", f"{spec['sandbox']}:/sandbox",
        "-v", f"{spec['home_vol']}:/root:Z",
        "-v", f"{config_path}:/etc/opencode/opencode.json:ro,Z,nosuid,nodev,noexec",
        "-v", f"{validated_xdg}:{_OPENCODE_XDG_MOUNT}:ro,Z,nosuid,nodev,noexec",
        "-w", f"/sandbox/{spec['cwd']}",
        "-e", f"OC_INSTANCE={spec['instance']}",
        "-e", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "-e", "OPENCODE_CONFIG=/etc/opencode/opencode.json",
        "-e", "OPENCODE_CONFIG_PROJECT_DISABLE=true",
        "-e", "OPENCODE_DISABLE_MODELS_FETCH=true",
        "-e", "OPENCODE_DISABLE_FREE_MODELS=true",
        "-e", "OPENCODE_DISABLE_AUTOUPDATE=true",
        "-e", "OPENCODE_DISABLE_CLAUDE_CODE=true",
        "-e", f"XDG_CONFIG_HOME={_OPENCODE_XDG_MOUNT}",
        "-e", f"BASH_ENV={restore_target}",
        "-e", f"ENV={restore_target}",
    ]
    if claude_mounts is not None:
        validated_claude = _validate_claude_agent_mounts(claude_mounts)
        args.extend([
            "-v", f"{validated_claude.shim_path}:/run/oc-claude/shim:ro,Z,nosuid,nodev",
            "-v", f"{validated_claude.routes_path}:/etc/oc-claude/routes.json:ro,Z,nosuid,nodev,noexec",
            "-v", f"{validated_claude.empty_config_dir}:/run/oc-claude/empty-config:ro,Z,nosuid,nodev,noexec",
            "-e", "OPENCODE_CLAUDE_PATH=/run/oc-claude/shim",
            "-e", "CLAUDE_CONFIG_DIR=/run/oc-claude/empty-config",
        ])
        repair = getattr(validated_claude, "dialog_repair_dir", None)
        if repair is not None:
            _validate_dialog_repair_entry(config_path, repair, ui_mode=ui_mode)
            args.extend(["-v", f"{repair}:{DIALOG_REPAIR_MOUNT}:ro,Z,nosuid,nodev,noexec"])
    if spec["pg_secret"]:
        args.extend([
            "--secret", f"{spec['pg_secret']},type=mount,target=/run/secrets/oc-pgpass,mode=0600",
            "-e", "PGPASSFILE=/run/secrets/oc-pgpass",
        ])
    if spec["dind_run"]:
        args.extend([
            "-v", f"{spec['dind_run']}:/run/dind",
            "-e", "DOCKER_HOST=unix:///run/dind/podman.sock",
            "-e", "CONTAINER_HOST=unix:///run/dind/podman.sock",
        ])
    args.append(spec["agent_image"])
    if ui_mode == "mini":
        args.append("mini")
    # The background service writes service.json into XDG_CONFIG_HOME, which is mounted
    # read-only here. A private server needs no such file and ends together with the UI.
    args.append("--standalone")
    return args


def _sanitized_term() -> str:
    raw = os.environ.get("TERM", "xterm-256color")
    return raw if _TERM_RE.fullmatch(raw) else "xterm-256color"


class _AgentTransportUnverified(JobRuntimeError):
    """The owned local attach process could not be reaped."""


class _AgentAttachUnverified(JobRuntimeError):
    """The reaped transport supplied no positive attached-selection evidence."""


def _reap_agent_transport(child: subprocess.Popen) -> int:
    try:
        try:
            return child.wait(timeout=_ATTACH_REAP_SECONDS)
        except subprocess.TimeoutExpired:
            with suppress(OSError):
                child.kill()
            return child.wait(timeout=_ATTACH_REAP_SECONDS)
    except (subprocess.TimeoutExpired, OSError):
        raise _AgentTransportUnverified("Could not reap the managed worker attach transport.") from None


def _cancel_agent_attach(child: subprocess.Popen, selector: tuple[str, ...]) -> int:
    with suppress(OSError):
        child.terminate()
    try:
        stopped = podman("stop", "-t", "2", *selector, check=False, timeout=6)
    finally:
        status = _reap_agent_transport(child)
    if stopped.returncode != 0:
        raise JobRuntimeError("Podman did not confirm worker stop")
    return status


def _poll_agent_exit(child: subprocess.Popen, stop_event: threading.Event) -> int | None:
    while (status := child.poll()) is None:
        if stop_event.wait(0.2):
            return None
    return status


def _launch_agent_tty(
    agent_id: str, stop_event: threading.Event, *,
    container_selector: tuple[str, ...] | None = None, attach_evidence=None,
) -> int:
    uid = os.getuid()
    runtime_dir = f"/run/user/{uid}"
    home_dir = str(account_home())
    term = _sanitized_term()
    host_env = {
        "PATH": "/usr/bin:/bin",
        "HOME": home_dir,
        "TERM": term,
        "XDG_RUNTIME_DIR": runtime_dir,
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime_dir}/bus",
    }
    spawn_env = {
        "PATH": "/usr/bin:/bin",
        "HOME": home_dir,
        "TERM": term,
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/host{runtime_dir}/bus",
    }
    if attach_evidence is not None:
        host_env.update(attach_evidence.variables)
    selector = container_selector if container_selector is not None else (agent_id,)
    options = () if attach_evidence is None else attach_evidence.options
    # Podman's default Ctrl-P, Ctrl-Q detach sequence buffers Ctrl-P (OpenCode's Commands palette
    # and dialog/autocomplete navigation in both Full and Mini) and lets Ctrl-P Ctrl-Q detach early.
    cmd = [
        HOST_SPAWN, "--env=", "/usr/bin/env", "-i",
        *(f"{k}={v}" for k, v in host_env.items()),
        "/usr/bin/podman", "--remote=false", "--default-mounts-file=/dev/null",
        *options, "start", "-ai", "--detach-keys=", *selector,
    ]
    if stop_event.is_set():
        raise ConnectionError("connection_retired")
    child_proc = subprocess.Popen(cmd, env=spawn_env)
    try:
        status = _poll_agent_exit(child_proc, stop_event)
    except KeyboardInterrupt:
        _cancel_agent_attach(child_proc, selector)
        raise
    if status is None:
        cancelled_status = _cancel_agent_attach(child_proc, selector)
        if cancelled_status == 0 and attach_evidence is not None:
            raise ConnectionError("connection_retired")
        return cancelled_status
    if status == 0 and attach_evidence is not None:
        try:
            attach_evidence.verify()
        except (ValueError, OSError, JobRuntimeError):
            raise _AgentAttachUnverified("Could not verify the attached worker selection.") from None
    return status


class _SlotState:
    def __init__(self, slot_cm, handle: SlotHandle, slot_root: Path, *, allow_legacy: bool = False):
        self.slot_cm = slot_cm
        self.handle = handle
        self.slot_root = slot_root
        self.allow_legacy = allow_legacy
        self.relay_id: str | None = None
        self.creating_relay = False
        self.create_unconfirmed = False
        self.retiring = False
        self.retired = False
        self.retire_owner_active = False
        self.retire_timed_out = False
        self.grant_revoked = False
        self.broker_closed = False
        self.revoke_or_close_failed = False
        self.release_gate_opened = False
        self.exited = False
        self.store_released = False
        self.lease_confirmed_released = False


class _SessionSlotCoordinator:
    """Thread-safe coordinator for multi-instance slot startup, single-slot revocation, and teardown."""

    def __init__(self, stop_event: threading.Event):
        self._stop_event = stop_event
        self._lock = threading.Lock()
        self._slots: dict[int, _SlotState] = {}
        self._pre_revoked: set[int] = set()
        self._slot_roots: list[Path] = []
        self._slot_root_ids: dict[Path, tuple[int, int]] = {}
        self._slot_root_fds: dict[Path, tuple[int, int]] = {}
        self._created_containers: list[str] = []
        self._removed_containers: set[str] = set()
        self._pending_creates: dict[_PreparedCreateReceipt, int | None] = {}
        self._verified_creates: dict[str, _PreparedCreateReceipt] = {}
        self._retire_threads: list[threading.Thread] = []
        self._retire_thread_slots: dict[threading.Thread, int] = {}
        self._post_exit_notices: list[Callable[[], str | None]] = []
        self._cleanup_error: Exception | None = None
        self.guarded_creation = False
        self.prepared_scope = False

    def _close_slot_root_fd(self, slot_root: Path) -> None:
        fds = self._slot_root_fds.pop(slot_root, None)
        if fds is not None:
            for fd in reversed(fds):
                with suppress(OSError):
                    os.close(fd)

    def release_slot_root_pins(self) -> None:
        with self._lock:
            while self._slot_root_fds:
                _, fds = self._slot_root_fds.popitem()
                for fd in reversed(fds):
                    with suppress(OSError):
                        os.close(fd)

    def __del__(self) -> None:
        self.release_slot_root_pins()

    def _remember_slot_root_locked(self, slot_root: Path) -> None:
        from .shell_cleanup_owner import _open_owned_dir_pin

        if slot_root not in self._slot_roots:
            self._slot_roots.append(slot_root)
        if slot_root not in self._slot_root_ids:
            pinned = _open_owned_dir_pin(str(slot_root))
            if pinned is not None:
                parent_fd, fd, dev, ino = pinned
                self._slot_root_ids[slot_root] = (dev, ino)
                self._slot_root_fds[slot_root] = (parent_fd, fd)

    def slot_allows_legacy(self, slot_index: int) -> bool:
        with self._lock:
            state = self._slots.get(slot_index)
            return bool(state.allow_legacy) if state is not None else False

    def _bind_registered_authority(self, state: _SlotState) -> None:
        if state.handle.bind_release_authority is None:
            return
        try:
            state.handle.bind_release_authority(lambda s=state: self._is_release_authorized(s))
        except Exception:
            with self._lock:
                self._slots.pop(state.handle.slot_index, None)
            raise

    def register_slot(
        self,
        slot_cm,
        handle: SlotHandle,
        slot_root: Path | None = None,
        *,
        allow_legacy: bool | None = None,
    ) -> _SlotState:
        effective_legacy = _is_openai_slot_identity(handle) if allow_legacy is None else bool(allow_legacy)
        _validate_slot_handle(handle, allow_legacy=effective_legacy)
        if slot_root is not None:
            resolved_root = slot_root
        elif _is_legacy_openai_handle(handle, allow_legacy=effective_legacy):
            resolved_root = handle.job.root
        else:
            raise ProviderIntegrityError(
                "incomplete_slot_handle",
                f"Slot handle for '{handle.provider_label}' requires explicit slot_root.",
            )
        state = _SlotState(slot_cm, handle, resolved_root, allow_legacy=effective_legacy)
        try:
            already_revoked = _slot_is_revoked(handle, allow_legacy=effective_legacy)
        except Exception as exc:
            self._record_error(exc)
            already_revoked = True
        with self._lock:
            if handle.slot_index in self._slots:
                raise ProviderIntegrityError(
                    "duplicate_slot_registration",
                    f"Slot index {handle.slot_index} is already registered.",
                )
            self._slots[handle.slot_index] = state
            if handle.post_exit_notice is not None:
                self._post_exit_notices.append(handle.post_exit_notice)
            self._remember_slot_root_locked(resolved_root)
            should_revoke = handle.slot_index in self._pre_revoked or already_revoked
            self._pre_revoked.discard(handle.slot_index)
        self._bind_registered_authority(state)
        if should_revoke:
            self.on_revoke(handle.slot_index)
        return state

    def track_slot_root(self, slot_root: Path) -> None:
        with self._lock:
            self._remember_slot_root_locked(slot_root)

    def remove_slot_roots(self, *, require_confirmed_leases: bool = False) -> None:
        from .shell_cleanup_owner import _remove_pinned_dir

        with self._lock:
            roots = list(self._slot_roots)
            root_ids = dict(self._slot_root_ids)
            confirmed = (
                {
                    s.slot_root
                    for s in self._slots.values()
                    if s.lease_confirmed_released and s.handle.lease_release_confirmed is not None
                }
                if require_confirmed_leases
                else None
            )
        for slot_root in roots:
            if confirmed is not None and slot_root not in confirmed:
                continue
            ident = root_ids.get(slot_root)
            fds = self._slot_root_fds.get(slot_root)
            parent_fd = fds[0] if fds is not None else None
            root_fd = fds[1] if fds is not None else None
            try:
                if ident is not None:
                    _remove_pinned_dir(
                        slot_root,
                        ident[0],
                        ident[1],
                        pinned_fd=root_fd,
                        pinned_parent_fd=parent_fd,
                    )
            finally:
                self._close_slot_root_fd(slot_root)

    def begin_relay_create(self, slot_index: int) -> bool:
        with self._lock:
            state = self._slots.get(slot_index)
            if state is None or state.retiring or (self.guarded_creation and self._stop_event.is_set()):
                return False
            state.creating_relay = True
            if state.handle.mark_relay_created is not None:
                state.handle.mark_relay_created()
            return True

    def finish_relay_create(self, slot_index: int, relay_id: str | None) -> bool:
        deny_state: _SlotState | None = None
        result = False
        with self._lock:
            state = self._slots.get(slot_index)
            if state is None:
                return False
            state.creating_relay = False
            if relay_id is not None:
                self._created_containers.append(relay_id)
                state.relay_id = relay_id
                if state.handle.mark_relay_created is not None:
                    state.handle.mark_relay_created()
                result = not state.retiring
            else:
                state.create_unconfirmed = True
                deny_state = state
                if self._cleanup_error is None:
                    self._cleanup_error = RuntimeError(
                        "Podman relay create did not complete with a verified container ID"
                    )
        if deny_state is not None:
            self._deny_slot_release(deny_state)
        return result

    def verify_create_receipt(self, receipt: _PreparedCreateReceipt, *, slot_index: int | None = None) -> None:
        with self._lock:
            self._pending_creates[receipt] = slot_index
        _verify_prepared_create(receipt)
        with self._lock:
            del self._pending_creates[receipt]
            self._verified_creates[receipt.container_id] = receipt

    def _recover_pending_creates(self) -> None:
        # The guarded create may return a full ID just as its budget is cancelled.
        # Retry only read-only inspection with the separate cleanup budget.
        with self._lock:
            pending = tuple(self._pending_creates.items())
        for receipt, slot_index in pending:
            try:
                _verify_prepared_create(receipt)
            except Exception as exc:
                self._record_error(exc)
                if slot_index is not None:
                    self.finish_relay_create(slot_index, None)
                continue
            with self._lock:
                del self._pending_creates[receipt]
                self._verified_creates[receipt.container_id] = receipt
            if slot_index is None:
                self.record_container(receipt.container_id)
            else:
                self.finish_relay_create(slot_index, receipt.container_id)

    def verified_receipt(self, container_id: str) -> _PreparedCreateReceipt | None:
        with self._lock:
            return self._verified_creates.get(container_id)

    def remove_created_container(self, container_id: str) -> None:
        receipt = self.verified_receipt(container_id)
        if receipt is None:
            if self.prepared_scope:
                raise RuntimeError("Prepared cleanup is missing the verified create receipt")
            _remove_container_verified(container_id)
        elif _filtered_container_exists(container_id):
            _inspect_prepared_identity(receipt)
            _remove_filtered_container(container_id, receipt.selector, force=True)

    def record_container(self, container_id: str, *, slot_index: int | None = None) -> bool:
        with self._lock:
            self._created_containers.append(container_id)
            if slot_index is not None:
                state = self._slots.get(slot_index)
                if state is not None:
                    state.creating_relay = False
                    state.relay_id = container_id
                    if state.handle.mark_relay_created is not None:
                        state.handle.mark_relay_created()
                    if state.retiring:
                        return False
            return True

    def _record_error_locked(self, exc: Exception) -> None:
        if self._cleanup_error is None:
            self._cleanup_error = exc

    def _record_error(self, exc: Exception) -> None:
        with self._lock:
            self._record_error_locked(exc)

    def _is_release_authorized_locked(self, state: _SlotState) -> bool:
        relay_gone = state.relay_id is None or state.relay_id in self._removed_containers
        return (
            state.exited
            and not state.creating_relay
            and not state.create_unconfirmed
            and not state.retire_timed_out
            and state.grant_revoked
            and state.broker_closed
            and not state.revoke_or_close_failed
            and relay_gone
        )

    def _is_release_authorized(self, state: _SlotState) -> bool:
        with self._lock:
            return self._is_release_authorized_locked(state)

    def _claim_slot_settlement(self, state: _SlotState, leaf_claim: Callable[[], bool]) -> bool:
        """Authorize publication under state.lock -> coordinator._lock -> release_gate._lock (zero I/O)."""
        with self._lock:
            if (
                not self._is_release_authorized_locked(state)
                or not state.store_released
                or state.lease_confirmed_released
            ):
                return False
            return leaf_claim() is True

    def _deny_slot_release(self, state: _SlotState) -> None:
        if state.handle.deny_lease_release is not None:
            try:
                state.handle.deny_lease_release()
            except Exception as exc:
                self._record_error(exc)

    def _invoke_slot_finalize(self, state: _SlotState, finalize: Callable[..., bool]) -> bool:
        try:
            if "authorizer" in inspect.signature(finalize).parameters:
                settled = finalize(
                    authorizer=lambda leaf_claim, s=state: self._claim_slot_settlement(s, leaf_claim),
                )
            else:
                settled = finalize()
        except Exception as exc:
            self._deny_slot_release(state)
            self._record_error(exc)
            return False
        if settled is not True:
            self._record_error(
                RuntimeError("Slot durable lease hold could not be settled after retirement")
            )
            return False
        return True

    def _finalize_slot_hold(self, state: _SlotState) -> None:
        with self._lock:
            if state.retire_timed_out or state.revoke_or_close_failed or not state.store_released:
                return
            if state.lease_confirmed_released:
                return
        finalize = getattr(state.handle, "finalize_lease_release", None)
        if callable(finalize) and not self._invoke_slot_finalize(state, finalize):
            return
        try:
            confirmed = _slot_lease_release_confirmed(state.handle, allow_legacy=state.allow_legacy)
        except Exception as exc:
            self._record_error(exc)
            return
        if not confirmed:
            self._record_error(
                RuntimeError("Slot lease release was not confirmed in the connection store")
            )
            return
        with self._lock:
            if not state.retire_timed_out:
                state.lease_confirmed_released = True
                state.retired = True

    def _exit_slot_lease(self, state: _SlotState, *, finalize_hold: bool) -> None:
        try:
            state.slot_cm.__exit__(None, None, None)
        except Exception as exc:
            self._deny_slot_release(state)
            self._record_error(exc)
            return
        with self._lock:
            if state.retire_timed_out:
                return
            state.store_released = True
        if finalize_hold or getattr(state.handle, "finalize_lease_release", None) is None:
            self._finalize_slot_hold(state)

    def _claim_retire_ownership(self, state: _SlotState) -> tuple[bool, bool, str | None]:
        """Return (already_done, claimed, fallback_relay_id_to_remove)."""
        with self._lock:
            if state.exited and state.lease_confirmed_released and not state.retire_timed_out:
                return True, False, None
            if not (state.retire_owner_active or state.retire_timed_out):
                state.retire_owner_active = True
                return False, True, None
            # Another owner is still retiring this slot, or already timed out: never release it here.
            state.retire_timed_out = True
            rid = state.relay_id
            fallback_rid = rid if (rid is not None and rid not in self._removed_containers) else None
        self._deny_slot_release(state)
        return False, False, fallback_rid

    def _run_slot_shutdown_step(self, state: _SlotState, action: Callable[[], None], flag_attr: str) -> None:
        try:
            action()
            with self._lock:
                setattr(state, flag_attr, True)
        except Exception as exc:
            with self._lock:
                state.revoke_or_close_failed = True
            self._deny_slot_release(state)
            self._record_error(exc)

    def _revoke_and_close_slot(self, state: _SlotState) -> None:
        with self._lock:
            need_revoke = not state.grant_revoked
            need_close = not state.broker_closed
        if need_revoke:
            self._run_slot_shutdown_step(
                state, lambda: _slot_revoke_grant(state.handle, allow_legacy=state.allow_legacy), "grant_revoked",
            )
        if need_close:
            self._run_slot_shutdown_step(
                state, lambda: _slot_close_broker(state.handle, allow_legacy=state.allow_legacy), "broker_closed",
            )

    def _remove_slot_relay_if_needed(self, state: _SlotState) -> bool:
        with self._lock:
            relay_id = state.relay_id
            creating = state.creating_relay
            already_removed = relay_id in self._removed_containers if relay_id is not None else True
        if creating and relay_id is None:
            return False
        if relay_id is not None and not already_removed:
            try:
                self.remove_created_container(relay_id)
                with self._lock:
                    self._removed_containers.add(relay_id)
            except Exception as exc:
                self._record_error(exc)
        return True

    def _check_broker_quiescent(self, state: _SlotState) -> bool:
        try:
            has_clients = _slot_has_active_clients(state.handle, allow_legacy=state.allow_legacy)
        except Exception as exc:
            self._deny_slot_release(state)
            self._record_error(exc)
            return False
        if has_clients:
            self._deny_slot_release(state)
            self._record_error(RuntimeError("Slot broker still has active clients during teardown"))
            return False
        return True

    def _can_release_slot_locked(self, state: _SlotState, *, broker_quiescent: bool) -> bool:
        relay_gone = state.relay_id is None or state.relay_id in self._removed_containers
        return (
            not state.creating_relay
            and not state.create_unconfirmed
            and not state.retire_timed_out
            and state.grant_revoked
            and state.broker_closed
            and not state.revoke_or_close_failed
            and broker_quiescent
            and relay_gone
        )

    def _remove_timed_out_fallback_relay(self, fallback_rid: str | None, *, remove_relay_if_timed_out: bool) -> None:
        self._record_error(RuntimeError("Slot retirement worker is still active"))
        if not remove_relay_if_timed_out or fallback_rid is None:
            return
        try:
            self.remove_created_container(fallback_rid)
            with self._lock:
                self._removed_containers.add(fallback_rid)
        except Exception as exc:
            self._record_error(exc)

    def _open_relay_confirm_gate(self, state: _SlotState, *, broker_quiescent: bool) -> bool:
        open_confirm_relay = False
        invariants_ok = True
        with self._lock:
            if not self._can_release_slot_locked(state, broker_quiescent=broker_quiescent):
                self._record_error_locked(RuntimeError("Slot release invariants were not satisfied during teardown"))
                invariants_ok = False
            elif state.relay_id is not None and not state.release_gate_opened:
                state.release_gate_opened = True
                open_confirm_relay = True
        if not invariants_ok:
            self._deny_slot_release(state)
            return False
        if open_confirm_relay and state.handle.confirm_relay_removed is not None:
            try:
                state.handle.confirm_relay_removed()
            except Exception as exc:
                with self._lock:
                    state.revoke_or_close_failed = True
                self._deny_slot_release(state)
                self._record_error(exc)
                return False
        return True

    def _authorize_slot_release(self, state: _SlotState) -> bool:
        if state.handle.authorize_lease_release is not None:
            try:
                state.handle.authorize_lease_release()
            except Exception as exc:
                with self._lock:
                    state.revoke_or_close_failed = True
                self._deny_slot_release(state)
                self._record_error(exc)
                return False
        if not self._is_release_authorized(state):
            self._deny_slot_release(state)
            self._record_error(RuntimeError("Slot release authority lapsed before lease exit"))
            return False
        return True

    def _complete_slot_release(
        self, state: _SlotState, *, broker_quiescent: bool, finalize_hold: bool,
    ) -> None:
        if not self._open_relay_confirm_gate(state, broker_quiescent=broker_quiescent):
            return
        should_exit = False
        invariants_ok = True
        with self._lock:
            if not self._can_release_slot_locked(state, broker_quiescent=broker_quiescent):
                self._record_error_locked(RuntimeError("Slot release invariants changed before lease exit"))
                invariants_ok = False
            elif not state.exited:
                state.exited = True
                should_exit = True
        if not invariants_ok:
            self._deny_slot_release(state)
            return
        if should_exit and self._authorize_slot_release(state):
            self._exit_slot_lease(state, finalize_hold=finalize_hold)
        with self._lock:
            if state.lease_confirmed_released and not state.retire_timed_out:
                state.retired = True

    def _try_release_slot_lease(
        self,
        state: _SlotState,
        *,
        remove_relay_if_timed_out: bool = False,
        finalize_hold: bool = True,
    ) -> None:
        done, claimed, fallback_rid = self._claim_retire_ownership(state)
        if done:
            return
        if not claimed:
            self._remove_timed_out_fallback_relay(
                fallback_rid, remove_relay_if_timed_out=remove_relay_if_timed_out,
            )
            return
        try:
            self._revoke_and_close_slot(state)
            if not self._remove_slot_relay_if_needed(state):
                return
            broker_quiescent = self._check_broker_quiescent(state)
            self._complete_slot_release(state, broker_quiescent=broker_quiescent, finalize_hold=finalize_hold)
        finally:
            with self._lock:
                state.retire_owner_active = False

    def _finish_slot_retirement(self, state: _SlotState, *, finalize_hold: bool = True) -> None:
        self._try_release_slot_lease(state, finalize_hold=finalize_hold)

    def _start_slot_retirement(self, slot_index: int, *, stop_if_last: bool) -> None:
        with self._lock:
            if self.guarded_creation:
                # Before attach, cancel instead of starting effects in another thread
                # that could outlive the launcher's bounded lifecycle guard.
                self._stop_event.set()
                return
            state = self._slots.get(slot_index)
            if state is None:
                self._pre_revoked.add(slot_index)
                return
            if state.retiring:
                return
            state.retiring = True
            active_remaining = sum(1 for item in self._slots.values() if not item.retiring)
            worker = threading.Thread(
                target=self._finish_slot_retirement,
                args=(state,),
                kwargs={"finalize_hold": False},
                name=f"oc-slot-retire-{slot_index}",
                daemon=False,
            )
            self._retire_threads.append(worker)
            self._retire_thread_slots[worker] = slot_index
            try:
                worker.start()
            except RuntimeError as exc:
                self._retire_threads.remove(worker)
                self._retire_thread_slots.pop(worker, None)
                state.retiring = False
                if self._cleanup_error is None:
                    self._cleanup_error = exc
                self._stop_event.set()
                return
        if stop_if_last and active_remaining == 0:
            self._stop_event.set()

    def on_revoke(self, slot_index: int) -> None:
        """Retire only the revoked slot; stop the whole session iff zero active slots remain."""
        self._start_slot_retirement(slot_index, stop_if_last=True)

    def write_post_exit_notices(self, terminal: StreamTerminal) -> None:
        with self._lock:
            sources = tuple(self._post_exit_notices)
        emitted: set[str] = set()
        for source in sources:
            notice = source()
            if notice and notice not in emitted:
                emitted.add(notice)
                terminal.write(notice)

    def retire_slot_for_cutover(self, slot_index: int) -> None:
        """Retire the discovery slot cleanly during two-phase cutover without stopping the session."""
        self._start_slot_retirement(slot_index, stop_if_last=False)

    def any_active(self) -> bool:
        with self._lock:
            candidates = [state for state in self._slots.values() if not state.retiring]
        for state in candidates:
            try:
                if (
                    _slot_is_revoked(state.handle, allow_legacy=state.allow_legacy) is False
                    and _slot_route_state(state.handle, allow_legacy=state.allow_legacy) == "active"
                ):
                    return True
            except Exception:
                continue
        return False

    def _remove_leftover_container(self, cid: str, slot: _SlotState | None) -> None:
        if slot is not None:
            self._try_release_slot_lease(slot, remove_relay_if_timed_out=True)
            return
        try:
            self.remove_created_container(cid)
            with self._lock:
                self._removed_containers.add(cid)
        except Exception as exc:
            self._record_error(exc)

    def _exit_uncreated_slots(self) -> None:
        with self._lock:
            pending = [
                s for s in self._slots.values()
                if not s.exited or not s.lease_confirmed_released
            ]
        for slot in pending:
            if not limited_operation_wait(1):
                self._record_error(RuntimeError(_ERR_CLEANUP_DEADLINE))
                break
            self._try_release_slot_lease(slot, remove_relay_if_timed_out=True)
        with self._lock:
            still_unconfirmed = any(
                s.creating_relay
                or s.create_unconfirmed
                or s.retire_timed_out
                or not s.exited
                or not s.lease_confirmed_released
                for s in self._slots.values()
            )
        if still_unconfirmed:
            self._record_error(RuntimeError("Slot relay state remained unconfirmed during teardown"))

    def _handle_retire_thread_result(self, thread: threading.Thread, *, timed_out: bool) -> None:
        state: _SlotState | None = None
        with self._lock:
            slot_idx = self._retire_thread_slots.get(thread)
            if slot_idx is not None and slot_idx in self._slots:
                state = self._slots[slot_idx]
                if timed_out:
                    state.retire_timed_out = True
        if timed_out:
            if state is not None:
                self._deny_slot_release(state)
            self._record_error(
                RuntimeError(
                    f"Slot retirement thread '{thread.name}' did not finish; "
                    "durable lease publication state is uncertain"
                )
            )
            return
        if state is not None:
            self._finalize_slot_hold(state)

    def _join_retire_threads(self, threads: list[threading.Thread]) -> None:
        for thread in threads:
            thread.join(timeout=limited_operation_wait(15))
            self._handle_retire_thread_result(thread, timed_out=thread.is_alive())

    def teardown_all(self, agent_id: str | None) -> Exception | None:
        self._recover_pending_creates()
        if agent_id is not None:
            try:
                self.remove_created_container(agent_id)
                with self._lock:
                    self._removed_containers.add(agent_id)
            except Exception as exc:
                self._record_error(exc)

        with self._lock:
            threads = list(self._retire_threads)
            remaining_slots = [state for state in self._slots.values() if not state.retiring]
            for state in remaining_slots:
                state.retiring = True

        self._join_retire_threads(threads)

        for state in remaining_slots:
            if not limited_operation_wait(1):
                self._record_error(RuntimeError(_ERR_CLEANUP_DEADLINE))
                break
            self._finish_slot_retirement(state)

        with self._lock:
            leftover = [cid for cid in self._created_containers if cid not in self._removed_containers]
            slots_by_relay = {state.relay_id: state for state in self._slots.values() if state.relay_id is not None}
        for cid in reversed(leftover):
            if not limited_operation_wait(1):
                self._record_error(RuntimeError(_ERR_CLEANUP_DEADLINE))
                break
            self._remove_leftover_container(cid, slots_by_relay.get(cid))

        self._exit_uncreated_slots()
        with self._lock:
            return self._cleanup_error


def _write_session_opencode_config(root: Path, config_payload: dict) -> Path:
    root.chmod(0o700)
    cfg_dir = root / "opencode"
    cfg_dir.mkdir(mode=0o700, exist_ok=True)
    cfg_path = cfg_dir / "opencode.json"
    cfg_bytes = (json.dumps(config_payload, indent=2, ensure_ascii=True) + "\n").encode("ascii")
    atomic_write(cfg_path, cfg_bytes)
    cfg_path.chmod(0o444)
    _prepare_session_opencode_xdg(root)
    return cfg_path


def _relay_create_name(args: Sequence[str], default: str) -> str:
    for idx, arg in enumerate(args):
        if arg == "--name" and idx + 1 < len(args):
            return args[idx + 1]
        if arg.startswith("--name="):
            return arg.removeprefix("--name=")
    return default


def _start_slot_relay_deferred(
    spec: dict,
    pod_id: str,
    handle: SlotHandle,
    coordinator: _SessionSlotCoordinator,
    siblings: list[str],
    started_relay_ids: list[str],
    stop_event: threading.Event,
) -> str:
    """Create, pre-verify, start, and post-verify a deferred-bind relay before activation or TCP bind."""
    effective_legacy = coordinator.slot_allows_legacy(handle.slot_index)
    _validate_slot_handle(handle, allow_legacy=effective_legacy)
    if not coordinator.begin_relay_create(handle.slot_index):
        raise ConnectionError("connection_retired")
    receipt = None
    try:
        args, marker = _prepared_create_args(handle.build_relay_args(spec), spec)
        res = podman(*args, check=False)
        if res.returncode != 0:
            raise JobRuntimeError(f"Podman create failed ({res.returncode})")
        relay_id = res.stdout.decode("ascii").strip()
        if not IMAGE_ID.fullmatch(relay_id):
            raise RuntimeError("Podman did not return a complete relay container ID")
        if marker is not None:
            relay_name = _relay_create_name(args, f"{spec['pod']}-relay-{handle.slot_index}")
            receipt = _PreparedCreateReceipt(
                relay_id, spec["instance"], spec["_prepared_pod"], relay_name,
                "provider-relay", spec["relay_image"], marker,
            )
            coordinator.verify_create_receipt(receipt, slot_index=handle.slot_index)
    except BaseException:
        # A lost or unverified receipt cannot confer permission to start or remove the ID.
        # Retain the lease and grant directory for a host-side outcome that may still exist.
        if receipt is None:
            coordinator.finish_relay_create(handle.slot_index, None)
        raise
    if not coordinator.finish_relay_create(handle.slot_index, relay_id):
        raise ConnectionError("connection_retired")
    relay_paths = _slot_relay_paths(handle, allow_legacy=effective_legacy)
    other_containers = [*siblings, *started_relay_ids]
    _verify_relay_prestart(
        relay_id,
        spec["relay_image"],
        pod_id,
        spec["level"],
        relay_paths,
        other_containers,
        seccomp=spec["seccomp"],
        expected_id=relay_id if receipt is not None else None,
    )
    _start_verified_relay(relay_id, receipt)
    process_label = _verify_relay_isolation(
        relay_id,
        spec["relay_image"],
        pod_id,
        spec["level"],
        relay_paths,
        other_containers,
        seccomp=spec["seccomp"],
        prepared=receipt is not None,
        ready_path=handle.job.ready_path if receipt is not None else None,
    )
    if receipt is not None:
        _wait_prepared_relay_bound(handle.job, process_label, handle.port, stop_event)
    if (
        stop_event.is_set()
        or _slot_is_revoked(handle, allow_legacy=effective_legacy)
        or _slot_route_state(handle, allow_legacy=effective_legacy) != "pending"
    ):
        raise ConnectionError("connection_retired")
    return relay_id


def _start_verified_relay(relay_id: str, receipt: _PreparedCreateReceipt | None) -> None:
    if receipt is None:
        podman("start", relay_id)
        return
    _verify_prepared_create(receipt)
    started = podman("start", *receipt.selector)
    if started.stdout.splitlines() != [relay_id.encode("ascii")]:
        raise RuntimeError("Podman did not confirm the verified relay start")


def _check_relay_activation(
    handle: SlotHandle, stop_event: threading.Event, *, allow_legacy: bool = True,
) -> None:
    if (
        stop_event.is_set()
        or _slot_is_revoked(handle, allow_legacy=allow_legacy)
        or _slot_route_state(handle, allow_legacy=allow_legacy) != "pending"
    ):
        raise ConnectionError("connection_retired")


def _activate_prepared_relay(
    handle: SlotHandle, receipt: _PreparedCreateReceipt, stop_event, *, allow_legacy: bool = True,
) -> None:
    job = handle.job
    details = _inspect_prepared_identity(receipt)
    _verify_prepared_relay_log(details, job.ready_path)
    verify_shared_file(job.ready_path, job.ready_fd)
    process_label = details["ProcessLabel"].encode("ascii")

    def verify():
        _require_relay_ready_record(job, process_label, handle.port)
        _check_relay_activation(handle, stop_event, allow_legacy=allow_legacy)

    job.activate(verify)


def _start_and_verify_slot_relay(
    spec: dict,
    pod_id: str,
    handle: SlotHandle,
    coordinator: _SessionSlotCoordinator,
    siblings: list[str],
    started_relay_ids: list[str],
    stop_event: threading.Event,
) -> str:
    effective_legacy = coordinator.slot_allows_legacy(handle.slot_index)
    prepared = "_prepared_pod" in spec
    if prepared and not hasattr(handle.job, "relay_ready_log"):
        raise RuntimeError("Prepared relay requires a session job with readiness log")
    guard = handle.job.relay_ready_log() if prepared else nullcontext()
    with guard:
        relay_id = _start_slot_relay_deferred(
            spec, pod_id, handle, coordinator, siblings, started_relay_ids, stop_event,
        )
        if prepared:
            receipt = coordinator.verified_receipt(relay_id)
            if receipt is None:
                raise RuntimeError("Prepared relay has no verified create receipt")
            _activate_prepared_relay(handle, receipt, stop_event, allow_legacy=effective_legacy)
        else:
            _wait_relay_bound(relay_id, port=handle.port)
            _check_relay_activation(handle, stop_event, allow_legacy=effective_legacy)
            _slot_activate_route(handle, allow_legacy=effective_legacy)
    return relay_id


def _notify_slot_prepare(proof_options, slot_key: str, *, container_name: str, slot_root: str = "") -> None:
    if proof_options is not None and proof_options.on_slot_prepare is not None:
        proof_options.on_slot_prepare(slot_key, container_name=container_name, slot_root=slot_root)


def _notify_slot_begin(proof_options, slot_key: str, *, container_name: str, grant_dir: str = "", slot_root: str = "") -> None:
    if proof_options is not None and proof_options.on_slot_begin is not None:
        proof_options.on_slot_begin(
            slot_key,
            container_name=container_name,
            grant_dir=grant_dir,
            slot_root=slot_root,
        )


def _notify_slot_finish(proof_options, slot_key: str, cid: str) -> None:
    if proof_options is not None and proof_options.on_slot_finish is not None:
        proof_options.on_slot_finish(slot_key, cid)


def _notify_slot_lease_released(proof_options, slot_key: str) -> None:
    if proof_options is not None and proof_options.on_slot_lease_released is not None:
        proof_options.on_slot_lease_released(slot_key)


def _make_launch_budget_coordinator(plan) -> LaunchBudgetCoordinator:
    launch = getattr(plan, "launch", None)
    if not isinstance(launch, LaunchDefaults):
        launch = LaunchDefaults()
    return LaunchBudgetCoordinator(
        max_total_requests=launch.max_total_requests_per_launch,
        max_total_usage_tokens=launch.max_total_usage_tokens_per_launch,
    )


def _budget_for_admitted_item(budget_coord: LaunchBudgetCoordinator, plan, item):
    launch = getattr(plan, "launch", None)
    if not isinstance(launch, LaunchDefaults):
        launch = LaunchDefaults()
    spec = item.spec
    eff_req, eff_conc, eff_tok = resolve_effective_instance_limits(launch, spec)
    return budget_coord.budget_for(
        spec.scoped_id,
        spec.qualified_name,
        max_requests=eff_req,
        max_concurrent=eff_conc,
        max_usage_tokens=eff_tok,
    )


def _open_fn_accepts_request_budget(open_fn) -> bool:
    try:
        sig = inspect.signature(open_fn)
    except (TypeError, ValueError):
        return True
    params = sig.parameters
    return "request_budget" in params or any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())


def _slot_budget_kwargs(
    budget_coord: LaunchBudgetCoordinator | None, plan, item, open_fn, *, allow_legacy: bool,
) -> dict:
    if budget_coord is None:
        return {}
    if allow_legacy and not _open_fn_accepts_request_budget(open_fn):
        return {}
    return {"request_budget": _budget_for_admitted_item(budget_coord, plan, item)}


class _ProofTurnCutover:
    """Manage two-phase discovery-to-turn relay cutover for the single approved proof slot."""

    def __init__(self, *, spec: dict, pod_id: str, coordinator: _SessionSlotCoordinator,
                 sidecars: list[str], started_relay_ids: list[str], stop_event: threading.Event,
                 proof_options: ProofSessionOptions, budget_coord: LaunchBudgetCoordinator | None = None,
                 plan=None):
        self._spec = spec
        self._pod_id = pod_id
        self._coordinator = coordinator
        self._sidecars = sidecars
        self._started_relay_ids = started_relay_ids
        self._stop_event = stop_event
        self._proof_options = proof_options
        self._budget_coord = budget_coord
        self._plan = plan
        self._approved_info: dict[str, object] | None = None
        self.tracked_slot_keys: list[str] = []
        self.tracked_slot_indices: dict[str, int] = {}

    def record_discovery_slot(self, *, slot_index: int, item, adapter, port: int,
                              worker_token: str, ack_digest: str | None) -> None:
        self._approved_info = {
            "slot_index": slot_index,
            "item": item,
            "adapter": adapter,
            "port": port,
            "worker_token": worker_token,
            "ack_digest": ack_digest,
        }

    def arm_turn_route(self, observed_row: str, observed_screen_digest: str) -> str:
        if self._approved_info is None or self._stop_event.is_set():
            raise ProofGateError(_ERR_PROOF_NOT_ARMED)
        gate = self._proof_options.proof_gate
        gate.verify_ready_for_arm()
        idx = int(self._approved_info["slot_index"])
        # Step A: completely retire discovery listener, join every discovery thread, verify relay & lease gone.
        self._coordinator.retire_slot_for_cutover(idx)
        with self._coordinator._lock:
            retire_entries = list(self._coordinator._retire_threads)
        self._coordinator._join_retire_threads(retire_entries)
        with self._coordinator._lock:
            disc_state = self._coordinator._slots.get(idx)
            still_running = any(t.is_alive() for t in self._coordinator._retire_threads)
            if (
                disc_state is None
                or not disc_state.retired
                or not disc_state.lease_confirmed_released
                or disc_state.handle.lease_release_confirmed is None
                or still_running
                or self._coordinator._cleanup_error is not None
            ):
                raise ProofGateError(_ERR_PROOF_NOT_ARMED)
        try:
            active_disc_clients = _slot_has_active_clients(disc_state.handle, allow_legacy=disc_state.allow_legacy)
        except Exception:
            raise ProofGateError(_ERR_PROOF_NOT_ARMED) from None
        if active_disc_clients:
            raise ProofGateError(_ERR_PROOF_NOT_ARMED)
        with self._coordinator._lock:
            if disc_state.relay_id in self._started_relay_ids:
                self._started_relay_ids.remove(disc_state.relay_id)
        disc_key = f"disc-{idx}"
        _notify_slot_lease_released(self._proof_options, disc_key)

        # Step B: prepare slot & arm BEFORE starting any worker-reachable replacement turn relay.
        turn_slot_index = len(self._coordinator._slots) + 100
        turn_root = Path(tempfile.mkdtemp(prefix="oc-chat-", dir=SHARED_TMP))
        self._coordinator.track_slot_root(turn_root)
        slot_key = f"turn-{idx}"
        turn_cname = f"{self._spec['pod']}-relay-{turn_slot_index}"
        self.tracked_slot_keys.append(slot_key)
        self.tracked_slot_indices[slot_key] = turn_slot_index
        _notify_slot_prepare(self._proof_options, slot_key, container_name=turn_cname, slot_root=str(turn_root))
        adapter = self._approved_info["adapter"]
        item = self._approved_info["item"]
        port = int(self._approved_info["port"])
        worker_token = str(self._approved_info["worker_token"])
        ack_digest = self._approved_info["ack_digest"]
        allow_legacy = _adapter_allows_legacy(adapter, item.spec.kind)
        budget_kwargs = _slot_budget_kwargs(
            self._budget_coord, self._plan, item, adapter.open_slot, allow_legacy=True,
        )
        slot_cm = adapter.open_slot(
            item,
            slot_index=turn_slot_index,
            slot_root=turn_root,
            port=port,
            worker_token=worker_token,
            acknowledged_exposure_digest=ack_digest,
            on_revoke=self._coordinator.on_revoke,
            **budget_kwargs,
        )
        handle = slot_cm.__enter__()
        try:
            _validate_slot_handle(handle, allow_legacy=allow_legacy)
            _verify_slot_handle_identity(
                handle,
                expected_slot_index=turn_slot_index,
                expected_scoped_id=item.spec.scoped_id,
                expected_provider_label=item.spec.qualified_name,
                expected_port=port,
                expected_slot_root=turn_root,
                allow_legacy=allow_legacy,
            )
            self._coordinator.register_slot(slot_cm, handle, turn_root, allow_legacy=allow_legacy)
        except BaseException:
            slot_cm.__exit__(None, None, None)
            raise
        # Arm BEFORE creating or starting the deferred-bind replacement turn relay.
        arm_nonce = gate.arm(observed_row=observed_row, observed_screen_digest=observed_screen_digest)
        _notify_slot_begin(
            self._proof_options,
            slot_key,
            container_name=turn_cname,
            grant_dir=str(_slot_relay_paths(handle, allow_legacy=allow_legacy).grant_dir),
            slot_root=str(turn_root),
        )
        # B4: relay runs with --defer-bind (127.0.0.1:<port> stays unbound throughout isolation verification).
        turn_relay_id = _start_slot_relay_deferred(
            self._spec, self._pod_id, handle, self._coordinator,
            self._sidecars, self._started_relay_ids, self._stop_event,
        )
        _notify_slot_finish(self._proof_options, slot_key, turn_relay_id)
        self._started_relay_ids.append(turn_relay_id)
        # B5: mark verified -> activate (enables bind) -> wait bound.
        gate.mark_relay_verified(turn_relay_id)
        _slot_activate_route(handle, allow_legacy=allow_legacy)
        _wait_relay_bound(turn_relay_id, port=handle.port)
        return arm_nonce


def _open_single_admitted_slot(
    idx: int,
    item,
    session_ctx: dict[str, object],
) -> None:
    spec = session_ctx["spec"]
    pod_id = session_ctx["pod_id"]
    adapters = session_ctx["adapters"]
    coordinator = session_ctx["coordinator"]
    sidecars = session_ctx["sidecars"]
    started_relay_ids = session_ctx["started_relay_ids"]
    stop_event = session_ctx["stop_event"]
    proof_options = session_ctx["proof_options"]
    cutover = session_ctx["cutover"]
    approved_scoped = session_ctx["approved_scoped"]
    port = session_ctx["slot_ports"][item.spec.scoped_id]
    worker_token = session_ctx["slot_tokens"][item.spec.scoped_id]

    adapter = adapters[item.spec.kind]
    prepared_route = session_ctx.get("prepared_route")
    if (getattr(adapter, "requires_prepared_grant", False) is True) != (prepared_route is not None):
        raise ProviderIntegrityError("prepared_slot_authority_mismatch")
    allow_legacy = _adapter_allows_legacy(adapter, item.spec.kind)
    ack_digest = (
        session_ctx["plan"].acknowledged_digests.get(item.exposure_hold.scope_id)
        if item.exposure_hold is not None
        else None
    )
    slot_root = Path(tempfile.mkdtemp(prefix="oc-chat-", dir=SHARED_TMP))
    coordinator.track_slot_root(slot_root)
    is_approved_disc = approved_scoped is not None and item.spec.scoped_id == approved_scoped
    slot_key = f"disc-{idx}" if is_approved_disc else f"slot-{idx}"
    cname = f"{spec['pod']}-relay-disc-{idx}" if is_approved_disc else f"{spec['pod']}-relay-{idx}"
    if cutover is not None:
        cutover.tracked_slot_keys.append(slot_key)
        cutover.tracked_slot_indices[slot_key] = idx
    _notify_slot_prepare(proof_options, slot_key, container_name=cname, slot_root=str(slot_root))
    open_fn = adapter.open_discovery_slot if is_approved_disc else adapter.open_slot
    prepared_kwargs = (
        {"prepared_grant": prepared_route.for_open_slot(item)} if prepared_route is not None else {}
    )
    budget_kwargs = _slot_budget_kwargs(
        session_ctx.get("budget_coord"), session_ctx["plan"], item, open_fn, allow_legacy=allow_legacy,
    )
    slot_cm = open_fn(
        item,
        slot_index=idx,
        slot_root=slot_root,
        port=port,
        worker_token=worker_token,
        acknowledged_exposure_digest=ack_digest,
        on_revoke=coordinator.on_revoke,
        **prepared_kwargs,
        **budget_kwargs,
    )
    handle = slot_cm.__enter__()
    try:
        _validate_slot_handle(handle, allow_legacy=allow_legacy)
        _verify_slot_handle_identity(
            handle,
            expected_slot_index=idx,
            expected_scoped_id=item.spec.scoped_id,
            expected_provider_label=item.spec.qualified_name,
            expected_port=port,
            expected_slot_root=slot_root,
            allow_legacy=allow_legacy,
        )
        coordinator.register_slot(slot_cm, handle, slot_root, allow_legacy=allow_legacy)
    except BaseException:
        slot_cm.__exit__(None, None, None)
        raise
    if handle.relay_paths is not None:
        grant_dir = str(handle.relay_paths.grant_dir)
    else:
        # _validate_slot_handle above admits a handle without relay_paths only as a legacy OpenAI handle.
        grant_dir = str(getattr(handle.job, "grant", ""))
    _notify_slot_begin(
        proof_options, slot_key, container_name=cname,
        grant_dir=grant_dir, slot_root=str(slot_root),
    )
    relay_id = _start_and_verify_slot_relay(
        spec, pod_id, handle, coordinator, sidecars, started_relay_ids, stop_event,
    )
    _notify_slot_finish(proof_options, slot_key, relay_id)
    started_relay_ids.append(relay_id)
    if is_approved_disc and cutover is not None:
        cutover.record_discovery_slot(
            slot_index=idx, item=item, adapter=adapter,
            port=port, worker_token=worker_token, ack_digest=ack_digest,
        )


def _prepare_claude_session_mounts(root: Path, spec: dict, plan, adapters: dict, slot_ports: dict, slot_tokens: dict,
                                  *, enable_dialog_repair: bool = False):
    claude_items = [item for item in plan.admitted if item.spec.kind == "claude"]
    if not claude_items:
        return None
    from oc_claude.t2c_launch import derive_host_workspace_path
    from oc_claude.t2c_session_adapter import claude_opaque_model_id, prepare_claude_agent_mounts

    mounts = prepare_claude_agent_mounts(
        root, plan=plan, slot_ports=slot_ports, slot_tokens=slot_tokens, enable_dialog_repair=enable_dialog_repair,
    )
    adapter = adapters.get("claude")
    configure = getattr(adapter, "configure_launch_context", None)
    if callable(configure):
        foreign_labels = {
            claude_opaque_model_id(item.spec.scoped_id, slug, slot_tokens[item.spec.scoped_id]): item.spec.label
            for item in claude_items
            for slug in item.models
        }
        configure(
            derived_cwd=derive_host_workspace_path(spec["cwd"]),
            claude_slot_count=len(claude_items),
            foreign_model_labels=foreign_labels,
        )
    return mounts


def _claude_mount_kwargs(claude_mounts) -> dict[str, object]:
    return {"claude_mounts": claude_mounts} if claude_mounts is not None else {}


_AGENT_BASE_MOUNTS = frozenset({
    "/sandbox",
    "/root",
    _OPENCODE_CONFIG_MOUNT,
    _OPENCODE_XDG_MOUNT,
})
_CLAUDE_AGENT_RO_MOUNTS = frozenset({
    "/run/oc-claude/shim",
    "/etc/oc-claude/routes.json",
    "/run/oc-claude/empty-config",
})
_CLAUDE_AGENT_ENV = frozenset({
    "OPENCODE_CLAUDE_PATH=/run/oc-claude/shim",
    "CLAUDE_CONFIG_DIR=/run/oc-claude/empty-config",
})


def _allowed_agent_mounts(spec: dict, *, claude_mounts=None) -> frozenset[str]:
    allowed = set(_AGENT_BASE_MOUNTS)
    if spec.get("pg_secret"):
        allowed.add("/run/secrets/oc-pgpass")
    if spec.get("dind_run"):
        allowed.add("/run/dind")
    if claude_mounts is not None:
        allowed.update(_CLAUDE_AGENT_RO_MOUNTS)
    if getattr(claude_mounts, "dialog_repair_dir", None) is not None:
        allowed.add(DIALOG_REPAIR_MOUNT)
    return frozenset(allowed)


def _matches_staged_source(actual: object, expected: Path) -> bool:
    if not isinstance(actual, str) or not actual:
        return False
    try:
        st = os.lstat(expected)
    except OSError:
        return False
    if (
        stat.S_ISLNK(st.st_mode)
        or os.path.islink(expected.parent)
        or os.path.islink(expected.parent.parent)
    ):
        return False
    canonical = os.path.realpath(expected)
    return actual in {str(expected), canonical} and not os.path.islink(actual)


def _valid_claude_agent_confinement(mounts: list[dict], env: list[str], claude_mounts) -> bool:
    expected_sources = {
        "/run/oc-claude/shim": claude_mounts.shim_path,
        "/etc/oc-claude/routes.json": claude_mounts.routes_path,
        "/run/oc-claude/empty-config": claude_mounts.empty_config_dir,
    }
    repair = getattr(claude_mounts, "dialog_repair_dir", None)
    if repair is not None:
        from oc_claude.t2c_session_adapter import validate_staged_dialog_repair

        config_path = repair.parent / _STAGED_OPENCODE_CONFIG
        _validate_dialog_repair_entry(config_path, repair, ui_mode="full")
        validate_staged_dialog_repair(repair)
        expected_sources[DIALOG_REPAIR_MOUNT] = repair
        expected_sources[_OPENCODE_CONFIG_MOUNT] = config_path
    claude_bindings = [
        m for m in mounts if m["Destination"] in expected_sources
    ]
    claude_env = [
        entry for entry in env
        if entry.startswith(("OPENCODE_CLAUDE_PATH=", "CLAUDE_CONFIG_DIR="))
    ]
    return (
        len(claude_bindings) == len(expected_sources)
        and all(
            m.get("Type") == "bind"
            and m.get("RW") is False
            and _matches_staged_source(m.get("Source"), expected_sources[m["Destination"]])
            for m in claude_bindings
        )
        and len(claude_env) == len(_CLAUDE_AGENT_ENV)
        and set(claude_env) == _CLAUDE_AGENT_ENV
    )


def _validate_dialog_repair_entry(config_path: Path, repair: Path | None, *, ui_mode: str) -> None:
    config = json.loads(config_path.read_bytes())
    if not isinstance(config, dict):
        raise ValueError("Invalid staged OpenCode config")
    if repair is not None:
        if (ui_mode != "full" or config_path != repair.parent / _STAGED_OPENCODE_CONFIG
                or config.get("plugins") != [DIALOG_REPAIR_MOUNT]):
            raise ValueError("Claude dialog repair mount requires its exact Full config entry")
    elif config.get("plugins", ["-opencode.tool.*"]) != ["-opencode.tool.*"]:
        raise ValueError("OpenCode plugin entry does not match the staged mounts")


def _validate_agent_claude_config(plan, config_path: Path, claude_mounts, proof_options) -> None:
    has_claude = any(item.spec.kind == "claude" for item in plan.admitted)
    if (claude_mounts is not None) != has_claude:
        raise ValueError("Claude agent mounts must match admitted Claude slots")
    repair = getattr(claude_mounts, "dialog_repair_dir", None)
    if repair is not None and proof_options is not None:
        raise ValueError("Claude dialog repair is outside hardened proof")
    if has_claude and repair is None:
        _validate_dialog_repair_entry(config_path, repair, ui_mode=plan.ui_mode)


def _start_session_agent(
    spec: dict,
    plan,
    config_path: Path,
    xdg_dir: Path,
    coordinator: _SessionSlotCoordinator,
    proof_options,
    *,
    claude_mounts=None,
) -> str:
    _validate_agent_claude_config(plan, config_path, claude_mounts, proof_options)
    provider_label = (
        plan.admitted[0].spec.kind
        if len({item.spec.kind for item in plan.admitted}) == 1
        else "multi"
    )
    _notify_slot_begin(proof_options, "agent", container_name=spec["agent"])
    receipt = None
    try:
        args, marker = _prepared_create_args(
            _build_agent_args(
                spec,
                config_path,
                xdg_dir,
                ui_mode=plan.ui_mode,
                provider_label=provider_label,
                claude_mounts=claude_mounts,
            ),
            spec,
        )
        agent_id = podman(*args).stdout.decode("ascii").strip()
        if not IMAGE_ID.fullmatch(agent_id):
            raise RuntimeError("Podman did not return a complete agent container ID")
        if marker is not None:
            receipt = _PreparedCreateReceipt(
                agent_id, spec["instance"], spec["_prepared_pod"], spec["agent"], None, spec["agent_image"], marker,
            )
            coordinator.verify_create_receipt(receipt)
    except BaseException:
        if "_prepared_pod" in spec and receipt is None:
            coordinator._record_error(RuntimeError("Podman worker create outcome is unverified"))
        raise
    coordinator.record_container(agent_id)
    _verify_agent_hardening(agent_id, spec, xdg_dir=xdg_dir, **_claude_mount_kwargs(claude_mounts))
    _notify_slot_finish(proof_options, "agent", agent_id)
    return agent_id


def _valid_agent_xdg_confinement(
    details: dict,
    config: dict,
    *,
    allowed_mounts: frozenset[str] = _AGENT_BASE_MOUNTS,
    xdg_dir: Path | None = None,
    claude_mounts=None,
) -> bool:
    mounts = details.get("Mounts")
    env = config.get("Env")
    if (
        not isinstance(mounts, list)
        or not all(isinstance(m, dict) and isinstance(m.get("Destination"), str) for m in mounts)
        or not isinstance(env, list)
        or not all(isinstance(entry, str) for entry in env)
    ):
        return False
    destinations = [m["Destination"] for m in mounts]
    if len(set(destinations)) != len(destinations) or any(dest not in allowed_mounts for dest in destinations):
        return False
    restore_target = f"{_OPENCODE_XDG_MOUNT}/{_OPENCODE_XDG_RESTORE_NAME}"
    expected_env = {
        f"XDG_CONFIG_HOME={_OPENCODE_XDG_MOUNT}",
        f"BASH_ENV={restore_target}",
        f"ENV={restore_target}",
    }
    xdg_env = [
        entry for entry in env
        if entry.startswith(("XDG_CONFIG_HOME=", "BASH_ENV=", "ENV=", "OPENCODE_CONFIG_DIR="))
    ]
    xdg_mounts = [m for m in mounts if m["Destination"] == _OPENCODE_XDG_MOUNT]
    xdg_ok = (
        len(xdg_mounts) == 1
        and xdg_mounts[0].get("Type") == "bind"
        and xdg_mounts[0].get("RW") is False
        and (xdg_dir is None or _matches_staged_source(xdg_mounts[0].get("Source"), xdg_dir))
        and len(xdg_env) == len(expected_env)
        and set(xdg_env) == expected_env
    )
    if not xdg_ok:
        return False
    if claude_mounts is not None:
        return _valid_claude_agent_confinement(mounts, env, claude_mounts)
    return not any(
        entry.startswith(("OPENCODE_CLAUDE_PATH=", "CLAUDE_CONFIG_DIR="))
        for entry in env
    )


def _verify_agent_hardening(
    agent_id: str,
    spec: dict,
    *,
    xdg_dir: Path | None = None,
    claude_mounts=None,
) -> None:
    """The created agent must carry the applied profile, core limit, label, and XDG confinement, and keep no log."""
    details = inspected("container", "inspect", agent_id)
    host = details.get("HostConfig") if type(details.get("HostConfig")) is dict else {}
    config = details.get("Config") if type(details.get("Config")) is dict else {}
    options = host.get("SecurityOpt")
    log = host.get("LogConfig")
    labels = config.get("Labels")
    expected = {"no-new-privileges", f"label=level:{spec['level']}", f"seccomp={spec['seccomp']}"}
    allowed_mounts = _allowed_agent_mounts(spec, claude_mounts=claude_mounts)
    if (not isinstance(options, list) or len(options) != len(expected) or set(options) != expected
            or not _valid_core_limit(host.get("Ulimits"))
            or type(log) is not dict or log.get("Type") != "none"
            or type(labels) is not dict or labels.get("oc.hardening") != spec["hardening"]
            or not _valid_agent_xdg_confinement(
                details, config, allowed_mounts=allowed_mounts, xdg_dir=xdg_dir, claude_mounts=claude_mounts,
            )):
        raise RuntimeError("Agent container failed hardening verification")


def _all_proof_slots_lease_confirmed(
    coordinator: _SessionSlotCoordinator,
    cutover: _ProofTurnCutover,
) -> bool:
    with coordinator._lock:
        for slot_key in cutover.tracked_slot_keys:
            slot_idx = cutover.tracked_slot_indices.get(slot_key)
            state = coordinator._slots.get(slot_idx) if slot_idx is not None else None
            if (
                state is None
                or not state.lease_confirmed_released
                or state.handle.lease_release_confirmed is None
            ):
                return False
    return True


def _release_pins_and_fail_teardown(
    coordinator: _SessionSlotCoordinator,
    root: Path,
    terminal: StreamTerminal,
) -> bool:
    if hasattr(coordinator, "release_slot_root_pins"):
        coordinator.release_slot_root_pins()
    terminal.error(f"Provider session cleanup needs verification. Retained directory {root}")
    return False


def _finalize_session_teardown(
    coordinator: _SessionSlotCoordinator,
    agent_id: str | None,
    cutover: _ProofTurnCutover | None,
    proof_options,
    cleanup_state: dict,
    root: Path,
    terminal: StreamTerminal,
) -> bool:
    cleanup_error = coordinator.teardown_all(agent_id)
    if cleanup_error is not None:
        return _release_pins_and_fail_teardown(coordinator, root, terminal)
    if proof_options is not None and cutover is not None:
        if not _all_proof_slots_lease_confirmed(coordinator, cutover):
            return _release_pins_and_fail_teardown(coordinator, root, terminal)
        for key in (*cutover.tracked_slot_keys, "agent"):
            _notify_slot_lease_released(proof_options, key)
    if proof_options is None or proof_options.on_slot_lease_released is None:
        coordinator.remove_slot_roots(require_confirmed_leases=(proof_options is not None))
    elif hasattr(coordinator, "release_slot_root_pins"):
        coordinator.release_slot_root_pins()
    cleanup_state["clean"] = True
    return True


def _spec_for_verified_pod(spec, pod_id, prepared_pod):
    if prepared_pod is None:
        return spec
    if pod_id != prepared_pod:
        raise LaunchRefusedError("prepared_pod_changed", "The prepared pod changed. Start a fresh launch.")
    return {**spec, "_prepared_pod": prepared_pod}


def _release_session_creation_guard(coordinator, stop_event, cleanup_state):
    created = cleanup_state.get("created")
    if created is not None:
        created()
        with coordinator._lock:
            coordinator.guarded_creation = False
        checkpoint = cleanup_state["checkpoint"]
        checkpoint()
        if stop_event.is_set():
            raise ConnectionError("connection_retired")


def _attach_session_worker(agent_id, coordinator, stop_event, root, cleanup_state, cutover):
    proof_options = cleanup_state.get("proof_options")
    if stop_event.is_set() or not coordinator.any_active():
        raise ConnectionError("connection_retired")
    if proof_options is not None and proof_options.agent_runner is not None:
        _release_session_creation_guard(coordinator, stop_event, cleanup_state)
        return proof_options.agent_runner(agent_id, stop_event, cutover.arm_turn_route)
    try:
        if cleanup_state.get("prepared_pod") is None:
            return _launch_agent_tty(agent_id, stop_event)
        receipt = coordinator.verified_receipt(agent_id)
        if receipt is None:
            raise RuntimeError("Prepared worker has no verified launch receipt")
        with filtered_attach_evidence(root, agent_id) as evidence:
            _verify_prepared_create(receipt)
            _release_session_creation_guard(coordinator, stop_event, cleanup_state)
            return _launch_agent_tty(
                agent_id, stop_event, container_selector=receipt.selector, attach_evidence=evidence,
            )
    except _AgentTransportUnverified as error:
        coordinator._record_error(error)
        raise


def _session_worker_config(plan, adapters, slot_ports, slot_tokens, projection, proof_options):
    if projection is not None:
        config_payload = build_prepared_worker_config(projection, adapters, slot_ports, slot_tokens)
    else:
        use_claude_agent = getattr(adapters.get("claude"), "uses_claude_agent_provider", False) is True
        config_payload = build_multi_provider_opencode_config(
            plan=plan, adapters=adapters, slot_ports=slot_ports, slot_tokens=slot_tokens,
            claude_dialog_repair=proof_options is None and claude_dialog_repair_eligible(
                plan, claude_agent_provider=use_claude_agent,
            ),
        )
    if proof_options is not None:
        config_payload = proof_options.proof_gate.harden_opencode_config(config_payload)
        approval = proof_options.proof_gate.approval
        validate_opencode_config(
            config_payload,
            plan=plan,
            slot_ports=slot_ports,
            slot_tokens=slot_tokens,
            proof_hardened=True,
            expected_model=f"{approval.scoped_provider_id}/{approval.approved_model}",
            claude_agent_provider=getattr(adapters.get("claude"), "uses_claude_agent_provider", False) is True,
        )
    return config_payload


def _run_multi_slot_session(
    spec: dict,
    plan,
    adapters: dict,
    root: Path,
    stop_event: threading.Event,
    terminal: StreamTerminal,
    cleanup_state: dict,
) -> int:
    coordinator = _SessionSlotCoordinator(stop_event)
    proof_options = cleanup_state.get("proof_options")
    prepared_route = cleanup_state.get("prepared_route")
    prepared_pod = cleanup_state.get("prepared_pod")
    if prepared_pod is not None:
        coordinator.guarded_creation = True
        coordinator.prepared_scope = True
    checkpoint = cleanup_state.get("checkpoint") or (lambda: None)
    before_lease = cleanup_state.get("before_lease") or (lambda: None)
    cleanup_budget = cleanup_state.get("cleanup_budget") or nullcontext
    cutover: _ProofTurnCutover | None = None
    agent_id: str | None = None
    budget_coord: LaunchBudgetCoordinator | None = None
    rc = 1
    try:
        checkpoint()
        projection = None
        if prepared_route is not None:
            if proof_options is not None:
                raise ProviderIntegrityError("conflicting_session_authority")
            projection = prepared_route.project_launch(plan)
            plan = projection.worker_plan
        pod_id, pod_containers = _verify_pod_with_containers(spec)
        spec = _spec_for_verified_pod(spec, pod_id, prepared_pod)
        slot_ports = {item.spec.scoped_id: RELAY_PORT_MIN + idx for idx, item in enumerate(plan.admitted)}
        slot_tokens = {item.spec.scoped_id: secrets.token_urlsafe(32) for item in plan.admitted}
        slot_names = [f"{spec['pod']}-relay-{idx}" for idx in range(len(plan.admitted))]

        config_payload = _session_worker_config(
            plan, adapters, slot_ports, slot_tokens, projection, proof_options,
        )
        claude_mounts = _prepare_claude_session_mounts(
            root, spec, plan, adapters, slot_ports, slot_tokens,
            enable_dialog_repair=config_payload.get("plugins") == [DIALOG_REPAIR_MOUNT],
        )
        config_path = _write_session_opencode_config(root, config_payload)

        sidecars = [name for name in (spec["chromium"], spec["postgres"], spec["dind"]) if name]
        checkpoint()
        _ensure_containers_idle(
            spec["agent"], spec["relay"], spec["instance"],
            extra_relays=tuple(slot_names), pod_containers=pod_containers, sidecar_names=set(sidecars),
            **({"expected_pod": prepared_pod} if prepared_pod is not None else {}),
        )

        budget_coord = _make_launch_budget_coordinator(plan)
        started_relay_ids: list[str] = []
        if proof_options is not None:
            cutover = _ProofTurnCutover(
                spec=spec, pod_id=pod_id, coordinator=coordinator,
                sidecars=sidecars, started_relay_ids=started_relay_ids,
                stop_event=stop_event, proof_options=proof_options,
                budget_coord=budget_coord, plan=plan,
            )
        approved_scoped = (
            proof_options.proof_gate.approval.scoped_provider_id
            if proof_options is not None
            else None
        )
        session_ctx = {
            "spec": spec, "pod_id": pod_id, "plan": plan, "adapters": adapters,
            "coordinator": coordinator, "sidecars": sidecars,
            "started_relay_ids": started_relay_ids, "stop_event": stop_event,
            "proof_options": proof_options, "cutover": cutover,
            "approved_scoped": approved_scoped, "slot_ports": slot_ports,
            "slot_tokens": slot_tokens,
            "prepared_route": prepared_route,
            "budget_coord": budget_coord,
        }
        for idx, item in enumerate(plan.admitted):
            checkpoint()
            before_lease()
            checkpoint()
            _open_single_admitted_slot(idx, item, session_ctx)

        checkpoint()
        if stop_event.is_set() or not coordinator.any_active():
            raise ConnectionError("connection_retired")
        agent_id = _start_session_agent(
            spec,
            plan,
            config_path,
            root / "opencode-xdg",
            coordinator,
            proof_options,
            **_claude_mount_kwargs(claude_mounts),
        )

        rc = _attach_session_worker(agent_id, coordinator, stop_event, root, cleanup_state, cutover)
    finally:
        if prepared_route is not None:
            prepared_route.retire()
        with cleanup_budget():
            if not _finalize_session_teardown(
                coordinator, agent_id, cutover, proof_options, cleanup_state, root, terminal,
            ):
                rc = 1
        coordinator.write_post_exit_notices(terminal)
        _emit_budget_summary(terminal, budget_coord)
    return rc


def _emit_budget_summary(terminal: StreamTerminal, budget_coord: LaunchBudgetCoordinator | None) -> None:
    if budget_coord is None:
        return
    for summary_line in budget_coord.post_exit_summary_lines():
        terminal.write(f"[budget] {summary_line}")


def _report_session_error(terminal: StreamTerminal, error: BaseException) -> int:
    if isinstance(error, (LaunchRefusedError, ProviderIntegrityError)):
        terminal.error(str(error))
        return 1
    return report_failure(terminal, error, operation="Provider session")


def _spec_limits_match(plan_spec, cfg_spec) -> bool:
    return (
        getattr(plan_spec, "max_requests_per_instance", None) == getattr(cfg_spec, "max_requests_per_instance", None)
        and getattr(plan_spec, "max_concurrent_requests", None) == getattr(cfg_spec, "max_concurrent_requests", None)
        and getattr(plan_spec, "max_usage_tokens_per_instance", None) == getattr(cfg_spec, "max_usage_tokens_per_instance", None)
        and getattr(plan_spec, "tools", "off") == getattr(cfg_spec, "tools", "off")
        and getattr(plan_spec, "rolling_5h_tokens", None) == getattr(cfg_spec, "rolling_5h_tokens", None)
        and getattr(plan_spec, "rolling_7d_tokens", None) == getattr(cfg_spec, "rolling_7d_tokens", None)
    )


def _validate_plan_entries_against_config(plan, config, err_plan_mismatch: str, err_config_mismatch: str) -> dict:
    enabled_by_scoped = {item.scoped_id: item for item in config.instances if item.enabled}
    seen_ids: set[str] = set()
    for item in plan.admitted:
        sid = item.spec.scoped_id
        if sid in seen_ids:
            raise LaunchRefusedError(err_plan_mismatch, "Preconfirmed plan contains duplicate admitted provider slots.")
        seen_ids.add(sid)
        cfg_item = enabled_by_scoped.get(sid)
        if (
            cfg_item is None
            or cfg_item.kind != item.spec.kind
            or cfg_item.label != item.spec.label
            or cfg_item.auth_mode != item.spec.auth_mode
            or not _spec_limits_match(item.spec, cfg_item)
        ):
            raise LaunchRefusedError(err_config_mismatch, "Preconfirmed plan slot is no longer enabled in current providers.toml.")
    return enabled_by_scoped


def _validate_plan_adapters_qualified(plan, active_adapters: dict | None) -> None:
    if active_adapters is None:
        return
    for item in plan.admitted:
        adapter = active_adapters.get(item.spec.kind)
        is_qual = getattr(adapter, "is_qualified", None)
        if not callable(is_qual) or is_qual(item.spec.auth_mode, "sandbox") is not True:
            raise LaunchRefusedError(
                "provider_unqualified",
                f"Provider '{item.spec.qualified_name}' is not qualified for sandbox execution.",
            )


def _validate_preconfirmed_plan(
    plan,
    proof_gate,
    config,
    live_config_digest: str | None,
    *,
    active_adapters: dict | None = None,
) -> None:
    err_plan_mismatch = "proof_plan_mismatch"
    err_config_mismatch = "proof_config_mismatch"
    approval = proof_gate.approval
    if plan.ui_mode != approval.ui_mode:
        raise LaunchRefusedError(err_plan_mismatch, "Preconfirmed plan ui_mode does not match proof approval.")
    if plan.initial_provider_id != approval.scoped_provider_id or plan.initial_model != approval.approved_model:
        raise LaunchRefusedError(err_plan_mismatch, "Preconfirmed plan initial route does not match proof approval.")
    admitted = [
        item for item in plan.admitted
        if item.spec.scoped_id == approval.scoped_provider_id
        and approval.approved_model in item.models
    ]
    if len(admitted) != 1:
        raise LaunchRefusedError(err_plan_mismatch, "Approved proof route is not uniquely admitted in preconfirmed plan.")
    if config is None:
        raise LaunchRefusedError(err_config_mismatch, "Current provider configuration does not admit the approved proof route.")
    if getattr(plan, "launch", LaunchDefaults()) != getattr(config, "launch", LaunchDefaults()):
        raise LaunchRefusedError(err_config_mismatch, "Preconfirmed plan launch limits do not match current providers.toml.")
    enabled_by_scoped = _validate_plan_entries_against_config(plan, config, err_plan_mismatch, err_config_mismatch)
    _validate_plan_adapters_qualified(plan, active_adapters)
    approved_cfg = enabled_by_scoped.get(approval.scoped_provider_id)
    if approved_cfg is None or approved_cfg.auth_mode != approval.auth_mode:
        raise LaunchRefusedError(err_config_mismatch, "Approved proof route is no longer enabled in current providers.toml.")
    if (
        not approval.providers_config_digest
        or live_config_digest is None
        or not hmac.compare_digest(live_config_digest, approval.providers_config_digest)
    ):
        raise LaunchRefusedError("proof_config_digest_drift", "Current providers.toml digest drifted from approved proof configuration.")


def _resolve_session_plan(
    spec: dict,
    config,
    active_adapters: dict,
    terminal: StreamTerminal,
    proof_options: ProofSessionOptions | None,
    *,
    live_config_digest: str | None = None,
):
    if proof_options is not None and proof_options.preconfirmed_plan is not None:
        if proof_options.proof_gate is None:
            raise LaunchRefusedError("proof_gate_required", "Preconfirmed launch plan requires an active proof gate.")
        _validate_preconfirmed_plan(
            proof_options.preconfirmed_plan,
            proof_options.proof_gate,
            config,
            live_config_digest,
            active_adapters=active_adapters,
        )
        return proof_options.preconfirmed_plan
    return plan_interactive_launch(
        instance_name=spec["instance"],
        cwd=spec["cwd"],
        provider_filter=spec["provider_filter"],
        cli_ui_mode=spec["cli_ui_mode"],
        config=config,
        adapters=active_adapters,
        terminal=terminal,
    )


def _load_session_config(config_dir: Path | None, proof_options: ProofSessionOptions | None):
    if proof_options is not None and proof_options.preconfirmed_plan is not None:
        from oc_providers.config import load_managed_provider_config_with_digest
        return load_managed_provider_config_with_digest(config_dir=config_dir)
    return load_provider_config(config_dir=config_dir), None


def _resolve_adapters_and_lock_dir(
    adapters: dict | None,
    lock_dir: Path | None,
    proof_options: ProofSessionOptions | None,
) -> tuple[dict, Path]:
    proof_gate = proof_options.proof_gate if proof_options is not None else None
    resolved_lock = lock_dir if lock_dir is not None else _default_session_lock_dir()
    if adapters is None:
        backend = make_backend()
        return (
            default_session_adapters(backend_factory=lambda: backend, proof_gate=proof_gate),
            resolved_lock,
        )
    return adapters, resolved_lock


def _qualify_session(terminal: StreamTerminal) -> int:
    if not terminal.attended():
        terminal.error("An attended foreground workstation terminal is required for managed provider sessions.")
        return 2
    try:
        if get_host_mode() != "distrobox":
            raise JobRuntimeError("Managed provider sessions require devbox mode")
        check_devbox()
        check_host()
    except Exception:
        terminal.error("Interactive managed provider sessions require the qualified devbox host with SELinux enforcing.")
        return 1
    return 0


def _existing_workspace_prefix(sandbox_dir: Path, cwd: str) -> str:
    """Return the existing prefix of cwd under sandbox_dir, preserving any symlink or error component."""
    existing_parts: list[str] = []
    cur = sandbox_dir
    for part in cwd.split("/"):
        nxt = cur / part
        try:
            st = os.lstat(nxt)
        except FileNotFoundError:
            break
        except OSError:
            existing_parts.append(part)
            break
        existing_parts.append(part)
        if not stat.S_ISDIR(st.st_mode):
            break
        cur = nxt
    return "/".join(existing_parts)


def _configure_claude_preflight_context_for_intent(active_adapters: dict, intent: dict) -> None:
    adapter = active_adapters.get("claude")
    configure = getattr(adapter, "configure_preflight_context", None)
    if not callable(configure):
        return
    from oc_claude.t2c_launch import derive_host_workspace_path

    sandbox_dir = Path(intent["sandbox"])
    cwd = intent["cwd"]
    if intent.get("workspace_mode") == "automatic":
        prefix = _existing_workspace_prefix(sandbox_dir, cwd)
        derived_cwd = derive_host_workspace_path(prefix) if prefix else "/sandbox"
    else:
        derived_cwd = derive_host_workspace_path(cwd)
    configure(derived_cwd=derived_cwd, mounted_homes=(sandbox_dir,))


def _configure_claude_preflight_context(active_adapters: dict, spec: dict) -> None:
    adapter = active_adapters.get("claude")
    configure = getattr(adapter, "configure_preflight_context", None)
    if not callable(configure):
        return
    from oc_claude.t2c_launch import derive_host_workspace_path
    from oc_claude.t2c_preflight import scan_podman_volume_competing_credentials

    derived_cwd = derive_host_workspace_path(spec["cwd"])
    sandbox_dir = Path(spec["sandbox"])
    home_vol = spec["home_vol"]
    relay_image = spec["relay_image"]
    selinux_level = spec["level"]

    def _scan_home_vol() -> tuple[str, ...]:
        return scan_podman_volume_competing_credentials(
            home_vol,
            relay_image=relay_image,
            run_podman=podman,
            selinux_level=selinux_level,
        )

    configure(
        derived_cwd=derived_cwd,
        mounted_homes=(sandbox_dir,),
        home_vol_scanner=_scan_home_vol,
    )


def _verify_local_claude_workstation_preflight(plan, spec: dict) -> None:
    if not any(item.spec.kind == "claude" for item in plan.admitted):
        return
    from oc_claude.t2c_preflight import (
        WorkstationClaudePreflightError,
        claude_unit_paths_for_plan,
        verify_workstation_claude_preflight,
    )

    script_dir = Path(__file__).resolve().parent.parent
    paths = claude_unit_paths_for_plan(plan, script_dir=script_dir)
    try:
        verify_workstation_claude_preflight(paths, sandbox_root=Path(spec["sandbox"]))
    except WorkstationClaudePreflightError as exc:
        raise LaunchRefusedError(exc.code, f"{exc.detail}. Next step: {exc.hint}.") from None


def run_interactive_session(
    spec: dict,
    terminal: StreamTerminal,
    *,
    config_dir: Path | None = None,
    adapters: dict | None = None,
    lock_dir: Path | None = None,
    proof_options: ProofSessionOptions | None = None,
) -> int:
    """Supervise one interactive multi-provider oc-sandbox OpenCode session."""
    spec = _validate_spec(spec)
    qualification_error = _qualify_session(terminal)
    if qualification_error:
        return qualification_error

    try:
        config, live_config_digest = _load_session_config(config_dir, proof_options)
        active_adapters, resolved_lock_dir = _resolve_adapters_and_lock_dir(adapters, lock_dir, proof_options)
        _configure_claude_preflight_context(active_adapters, spec)
        plan = _resolve_session_plan(
            spec,
            config,
            active_adapters,
            terminal,
            proof_options,
            live_config_digest=live_config_digest,
        )
        _verify_local_claude_workstation_preflight(plan, spec)
    except Exception as error:
        return _report_session_error(terminal, error)

    stop_event = threading.Event()
    prev_term = signal.signal(signal.SIGTERM, lambda _s, _f: stop_event.set())
    prev_hup = signal.signal(signal.SIGHUP, lambda _s, _f: stop_event.set())
    try:
        return _run_admitted_session(
            spec, plan, active_adapters, resolved_lock_dir, terminal, proof_options,
            stop_event=stop_event,
        )
    finally:
        signal.signal(signal.SIGTERM, prev_term)
        signal.signal(signal.SIGHUP, prev_hup)


def _run_admitted_session(
    spec, plan, adapters, lock_dir, terminal, proof_options, *,
    stop_event, prepared_pod=None, checkpoint=None, before_lease=None, created=None, cleanup_budget=None,
    prepared_route: PreparedRouteGrant | None = None,
):
    try:
        if checkpoint is not None:
            checkpoint()
        instance_lock_fds = _open_instance_locks(lock_dir, spec["instance"])
    except BlockingIOError:
        terminal.error(f"Instance '{spec['instance']}' already has an active provider session launch.")
        return 1
    except (OSError, RuntimeError) as error:
        terminal.error(f"Could not acquire instance session lock: {error}")
        return 1

    owner_removes_session_root = proof_options is not None and proof_options.on_session_root_created is not None
    root = None
    rc = 1
    cleanup_state = {
        "clean": False, "proof_options": proof_options, "prepared_pod": prepared_pod,
        "checkpoint": checkpoint, "before_lease": before_lease,
        "created": created, "cleanup_budget": cleanup_budget, "prepared_route": prepared_route,
    }
    try:
        root = Path(tempfile.mkdtemp(prefix="oc-chat-", dir=SHARED_TMP))
        if owner_removes_session_root:
            proof_options.on_session_root_created(str(root))
        rc = _run_multi_slot_session(
            spec, plan, adapters, root, stop_event, terminal, cleanup_state,
        )
    except KeyboardInterrupt:
        rc = 130
    except Exception as error:
        return _report_session_error(terminal, error)
    finally:
        for lock_fd in reversed(instance_lock_fds):
            with suppress(OSError):
                os.close(lock_fd)
        if root is not None and cleanup_state["clean"] and not owner_removes_session_root:
            with suppress(OSError):
                shutil.rmtree(root)
    return rc
