"""Claude T2c multi-provider session adapter, host UDS broker, and agent mount staging."""

from collections.abc import Callable, Mapping, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass, replace
import hmac
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import selectors
import socket
import struct
import subprocess
import threading
import time
import uuid

from oc_openai.session_adapter import OpenAISessionAdapter, _SlotReleaseGate
from oc_openai.session_broker import _SessionJob, _build_relay_args
from oc_providers.catalog import claude_opaque_model_id
from oc_providers.contracts import (
    InstancePreflight,
    OrdinaryHoldSummary,
    PersistedSelection,
    ProviderId,
    ProviderInstanceSpec,
    ProviderIntegrityError,
    ReadinessState,
    SelectionState,
    SlotHandle,
    RelayMountPaths,
    format_model_name,
    is_valid_instance_label,
)
from oc_providers.ordinary_holds import OrdinaryHoldError, OrdinaryHoldRecord, OrdinaryHoldStore

from .live_route import CLAUDE_UNAVAILABLE_MESSAGE, is_live_route_open, require_live_route_open
from .t2c_accounting import (
    ClaudeCallAccountant,
    DEFAULT_5H_TOKEN_CAP,
    DEFAULT_7D_TOKEN_CAP,
    DEFAULT_CONTEXT_WINDOW_TOKENS,
    DurableRollingLedger,
    SharedJobCallCounter,
    SpawnRateLimiter,
    extract_claude_usage_pair,
    format_hold_message,
    format_spawn_busy_message,
    reconcile_orphaned_reservations,
    resolve_claude_max_live_spawns,
)
from .t2c_correlator import JobStrikeTracker
from .t2c_egress import (
    ANTHROPIC_ALLOWED_HOSTS,
    assert_holder_env_no_proxy_or_override,
    validate_client_hello_for_anthropic,
    validate_egress_target,
)
from .t2c_egress_bridge import start_bridged_unit_process
from .t2c_holder import ClaudeT2cHolder, HolderConfig
from .t2c_profiles import (
    BillingAttestation,
    ClaudeProfileError,
    ClaudeProfileManager,
    _STATE_READY,
    format_billing_refusal_message,
    verify_billing_attestation,
)
from .t2c_launch import (
    DEFAULT_RESERVED_OUTPUT_TOKENS,
    PINNED_SDK_VERSION,
    T2cRefusal,
    build_holder_argv,
    build_holder_env,
    derive_host_workspace_path,
    validate_launch_inputs,
)
from .t2c_namespace import (
    _BIN_MOUNT,
    _CFG_MOUNT,
    _SCRATCH_MOUNT,
    make_unit_stopper,
    prepare_t2c_namespace,
)
from .t2c_pin import ClaudeBinaryPin, verify_pinned_installation
from .t2c_preflight import scan_competing_credentials
from .t2c_protocol import HolderPrivatePaths, _has_random_path_segment, encode_t2c_line
from .t2c_relay import MAX_FRAME_BYTES, PROOF_PREFIX, PROOF_SIZE
from .t2c_shim import MAX_OPEN_PAYLOAD_BYTES


CLAUDE_AGENT_PROVIDER_ID = "claude-agent"
_SANDBOX_DIR = "/sandbox"
_SANDBOX_PREFIX = f"{_SANDBOX_DIR}/"
HANDSHAKE_TIMEOUT_S = 5.0
_FRAME_HDR = struct.Struct("!I")
_HEX64_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_CLAUDE_MODEL_LIMITS: dict[str, tuple[int, int]] = {
    "claude-sonnet-4-6": (DEFAULT_CONTEXT_WINDOW_TOKENS, DEFAULT_RESERVED_OUTPUT_TOKENS),
    "claude-opus-4-6": (DEFAULT_CONTEXT_WINDOW_TOKENS, DEFAULT_RESERVED_OUTPUT_TOKENS),
    "claude-haiku-4-5": (DEFAULT_CONTEXT_WINDOW_TOKENS, DEFAULT_RESERVED_OUTPUT_TOKENS),
    "claude-sonnet-4-5": (DEFAULT_CONTEXT_WINDOW_TOKENS, DEFAULT_RESERVED_OUTPUT_TOKENS),
    "claude-opus-4-5": (DEFAULT_CONTEXT_WINDOW_TOKENS, DEFAULT_RESERVED_OUTPUT_TOKENS),
}
_SHIM_SOURCE_PATH = Path(__file__).resolve().with_name("t2c_shim.py")
_RELAY_SOURCE_PATH = Path(__file__).resolve().with_name("t2c_relay.py")
_ERR_INVALID_SLOT = "claude_slot_invalid"
_ERR_PIN_MISMATCH = "claude_pin_mismatch"


def claude_model_limits(slug: str) -> tuple[int, int]:
    """Single source of truth for (context_window, max_output_tokens) across picker config and accounting."""
    return _CLAUDE_MODEL_LIMITS.get(slug, (DEFAULT_CONTEXT_WINDOW_TOKENS, DEFAULT_RESERVED_OUTPUT_TOKENS))


def _is_valid_account_key(value: object) -> bool:
    return type(value) is str and _HEX64_RE.fullmatch(value) is not None


def _account_home() -> Path:
    return Path(pwd.getpwuid(os.getuid()).pw_dir).resolve(strict=True)


def _same_dir_identity(a: Path, b: Path) -> bool:
    try:
        sa = os.stat(a)
        sb = os.stat(b)
    except OSError:
        return False
    return (sa.st_dev, sa.st_ino) == (sb.st_dev, sb.st_ino)


def _home_spellings(home: Path) -> tuple[str, ...]:
    raw = str(home).rstrip("/")
    resolved = str(home.resolve(strict=False)).rstrip("/")
    out: list[str] = []
    for candidate in (raw, resolved):
        if len(candidate) > 1 and candidate not in out:
            out.append(candidate)
    alt = ""
    if raw.startswith("/home/"):
        alt = "/var" + raw
    elif raw.startswith("/var/home/"):
        alt = raw[4:]
    if alt and alt not in out and _same_dir_identity(home, Path(alt)):
        out.append(alt)
    return tuple(out)


def _expand_home_aliases(path_text: str, spellings: tuple[str, ...]) -> tuple[str, ...]:
    out = [path_text]
    for src in spellings:
        if path_text == src or path_text.startswith(src + "/"):
            suffix = path_text[len(src):]
            for dst in spellings:
                aliased = dst + suffix
                if aliased not in out:
                    out.append(aliased)
    return tuple(out)


@dataclass(frozen=True, slots=True)
class ClaudeProfileSnapshot:
    """Verified workstation Claude registration metadata (never holds raw tokens)."""

    label: str
    account_hold_key: str
    install_root: Path
    binary_pin: ClaudeBinaryPin
    observed_claude_version: str
    models: tuple[str, ...]
    config_dir: Path
    generation: str = "gen1"
    billing_attestation: BillingAttestation | None = None


@dataclass(frozen=True, slots=True)
class ClaudeAgentMounts:
    """Host-staged read-only paths mounted into the agent container when >= 1 Claude slot is admitted."""

    shim_path: Path
    routes_path: Path
    empty_config_dir: Path


@dataclass(frozen=True, slots=True)
class SpawnedClaudeProcess:
    """Spawned child process plus mandatory host kill/stop and control-channel callbacks."""

    proc: subprocess.Popen[bytes]
    kill_fn: Callable[[], None]
    namespace_plan: object = None
    on_turn_state: Callable[[bool], None] | None = None
    consume_egress_refusal: Callable[[], tuple[str, str] | None] | None = None
    close_control: Callable[[], None] | None = None


def authorize_claude_egress_connection(
    *,
    hostname: str,
    port: int,
    resolved_ip: str,
    client_hello: bytes,
) -> tuple[str, str]:
    """Enforce I8 host/port/IP allowlist and TLS ClientHello SNI parity before opening any upstream flow."""
    try:
        ip = validate_egress_target(hostname, port, resolved_ip)
        sni = validate_client_hello_for_anthropic(client_hello, expected_host=hostname)
    except T2cRefusal as ref:
        if ref.code == "disallowed_egress_host":
            allowed = ", ".join(f"{host}:443" for host in sorted(ANTHROPIC_ALLOWED_HOSTS))
            raise ProviderIntegrityError(
                "claude_egress_host_refused",
                f"Claude tried to connect to disallowed host '{hostname}'; only {allowed} is permitted.",
            ) from None
        raise ProviderIntegrityError(
            "claude_egress_refused",
            f"Claude outbound connection refused ({ref.code}).",
        ) from None
    return sni, str(ip)


def _open_private_dir_fd(parent_fd: int, name: str, *, mode: int) -> int:
    try:
        os.mkdir(name, mode, dir_fd=parent_fd)
    except FileExistsError:
        pass
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
    try:
        st = os.fstat(fd)
        if st.st_uid != os.geteuid():
            raise ValueError(f"unsafe Claude mount directory owner: {name}")
        os.fchmod(fd, mode)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _write_private_file_at(dir_fd: int, name: str, data: bytes, *, mode: int) -> None:
    tmp_name = f".{name}.{secrets.token_hex(6)}.tmp"
    fd = os.open(
        tmp_name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        mode,
        dir_fd=dir_fd,
    )
    try:
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)


def _write_private_file(path: Path, data: bytes, *, mode: int) -> None:
    parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        _write_private_file_at(parent_fd, path.name, data, mode=mode)
    finally:
        os.close(parent_fd)


def build_claude_routes_payload(
    *,
    plan,
    slot_ports: Mapping[str, int],
    slot_tokens: Mapping[str, str],
) -> dict[str, object] | None:
    """Build the routes.json payload mapping opaque Claude model IDs to loopback port + worker_token."""
    models_map: dict[str, dict[str, object]] = {}
    default_route: dict[str, object] | None = None
    for item in plan.admitted:
        if item.spec.kind != "claude":
            continue
        sid = item.spec.scoped_id
        route_entry: dict[str, object] = {"port": slot_ports[sid], "worker_token": slot_tokens[sid]}
        if default_route is None or sid == plan.initial_provider_id:
            default_route = route_entry
        for slug in item.models:
            opaque_id = claude_opaque_model_id(sid, slug, slot_tokens[sid])
            models_map[opaque_id] = route_entry
    if not models_map:
        return None
    return {"models": models_map, "default_route": default_route}


def prepare_claude_agent_mounts(
    root: Path,
    *,
    plan,
    slot_ports: Mapping[str, int],
    slot_tokens: Mapping[str, str],
    shim_source: Path = _SHIM_SOURCE_PATH,
) -> ClaudeAgentMounts:
    """Stage RO executable shim (0500), routes.json (0400 in 0700 dir), and empty-config (0500)."""
    root_parent_fd = os.open(root.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        root_fd = _open_private_dir_fd(root_parent_fd, root.name, mode=0o700)
    finally:
        os.close(root_parent_fd)
    try:
        claude_fd = _open_private_dir_fd(root_fd, "claude", mode=0o700)
        try:
            shim_bytes = shim_source.read_bytes()
            _write_private_file_at(claude_fd, "shim", shim_bytes, mode=0o500)

            routes_obj = build_claude_routes_payload(plan=plan, slot_ports=slot_ports, slot_tokens=slot_tokens)
            routes_payload = json.dumps(
                routes_obj if routes_obj is not None else {"models": {}, "default_route": None},
                ensure_ascii=True, sort_keys=True, separators=(",", ":"),
            ).encode("ascii") + b"\n"
            _write_private_file_at(claude_fd, "routes.json", routes_payload, mode=0o400)

            empty_fd = _open_private_dir_fd(claude_fd, "empty-config", mode=0o500)
            os.close(empty_fd)
        finally:
            os.close(claude_fd)
    finally:
        os.close(root_fd)
    claude_dir = root / "claude"
    return ClaudeAgentMounts(
        shim_path=claude_dir / "shim",
        routes_path=claude_dir / "routes.json",
        empty_config_dir=claude_dir / "empty-config",
    )


def _read_exact_deadline(sock: socket.socket, length: int, deadline: float) -> bytes:
    buf = bytearray()
    while len(buf) < length:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("handshake_timeout")
        sock.settimeout(rem)
        chunk = sock.recv(length - len(buf))
        if not chunk:
            raise EOFError("handshake_eof")
        buf.extend(chunk)
    return bytes(buf)


def _send_framed_line(sock: socket.socket, line: bytes) -> None:
    """Send one framed line on a synchronous pre-pump socket (handshake/refusal replies only)."""
    sock.settimeout(HANDSHAKE_TIMEOUT_S)
    sock.sendall(_FRAME_HDR.pack(len(line)) + line)


def _send_framed_line_nb(sock: socket.socket, line: bytes, *, stop_event: threading.Event) -> bool:
    """Send one framed line on a dedicated non-blocking socket with zero 5s cutoff (holder stall clock governs)."""
    view = memoryview(_FRAME_HDR.pack(len(line)) + line)
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(sock, selectors.EVENT_WRITE)
            while view and not stop_event.is_set():
                events = sel.select(0.05)
                if not events:
                    continue
                try:
                    sent = sock.send(view)
                except BlockingIOError:
                    continue
                if sent == 0:
                    return False
                view = view[sent:]
    except (OSError, ValueError):
        return False
    return not view


def _synthetic_error_line(code: str, message: str, *, session_id: str = "") -> bytes:
    return encode_t2c_line({
        "type": "result",
        "subtype": "error_during_execution",
        "is_error": True,
        "result": message,
        "errors": [code],
        "session_id": session_id,
    })


def _pump_uds_to_pipe(conn: socket.socket, pipe_wfd: int, *, stop_event: threading.Event) -> None:
    try:
        conn.setblocking(False)
        buf = bytearray()
        with selectors.DefaultSelector() as sel:
            sel.register(conn, selectors.EVENT_READ)
            while not stop_event.is_set():
                if not sel.select(0.05):
                    continue
                try:
                    chunk = conn.recv(65_536)
                except BlockingIOError:
                    continue
                if not chunk:
                    break
                buf.extend(chunk)
                if not _flush_uds_frames_to_pipe(buf, pipe_wfd):
                    break
    except (OSError, ValueError):
        pass
    finally:
        with suppress(OSError):
            os.close(pipe_wfd)
        with suppress(OSError):
            conn.close()


def _flush_uds_frames_to_pipe(buf: bytearray, pipe_wfd: int) -> bool:
    while len(buf) >= 4:
        flen = _FRAME_HDR.unpack_from(buf, 0)[0]
        if flen == 0 or flen > MAX_FRAME_BYTES:
            return False
        if len(buf) < 4 + flen:
            return True
        payload = bytes(buf[4 : 4 + flen])
        del buf[: 4 + flen]
        view = memoryview(payload)
        while view:
            try:
                written = os.write(pipe_wfd, view)
            except OSError:
                return False
            view = view[written:]
    return True


def _pump_pipe_to_uds(pipe_rfd: int, conn: socket.socket, *, stop_event: threading.Event) -> None:
    buf = bytearray()
    try:
        conn.setblocking(False)
        while True:
            try:
                chunk = os.read(pipe_rfd, 65_536)
            except OSError:
                break
            if not chunk:
                break
            buf.extend(chunk)
            while b"\n" in buf:
                idx = buf.index(b"\n") + 1
                line = bytes(buf[:idx])
                del buf[:idx]
                if not _send_framed_line_nb(conn, line, stop_event=stop_event):
                    return
    finally:
        with suppress(OSError):
            os.close(pipe_rfd)
        with suppress(OSError):
            conn.close()


def _build_namespace_holder_env(snapshot: ClaudeProfileSnapshot, host_env: Mapping[str, str]) -> dict[str, str]:
    """Map host holder env into exact in-namespace bwrap mount paths for _default_namespace_runner."""
    ns_entrypoint = Path(f"{_BIN_MOUNT}/{snapshot.binary_pin.entrypoint_relpath}")
    max_out_raw = host_env.get("CLAUDE_CODE_MAX_OUTPUT_TOKENS")
    max_out = int(max_out_raw) if max_out_raw is not None and max_out_raw.isdecimal() else None
    ns_env = build_holder_env(
        pinned_bin_dir=str(ns_entrypoint.parent),
        claude_config_dir=_CFG_MOUNT,
        home_dir=f"{_SCRATCH_MOUNT}/home",
        tmp_dir=os.path.join("/", "tmp"),
        runtime_dir=f"{_SCRATCH_MOUNT}/runtime",
        max_output_tokens=max_out,
        model_max_output=max_out if max_out is not None else DEFAULT_RESERVED_OUTPUT_TOKENS,
    )
    assert_holder_env_no_proxy_or_override(ns_env)
    return ns_env


def _default_namespace_runner(
    *,
    snapshot: ClaudeProfileSnapshot,
    entrypoint: Path,
    holder_argv: Sequence[str],
    holder_env: Mapping[str, str],
    derived_cwd: str,
    private_root: Path,
    allow_closed_live_route_for_testing: bool = False,
) -> SpawnedClaudeProcess:
    require_live_route_open(allow_closed_live_route_for_testing=allow_closed_live_route_for_testing)
    ns_root = private_root / "ns"
    ns_argv = (f"{_BIN_MOUNT}/{snapshot.binary_pin.entrypoint_relpath}", *holder_argv[1:])
    ns_env = _build_namespace_holder_env(snapshot, holder_env)
    del entrypoint
    proc, plan, control_srv, kill_fn = start_bridged_unit_process(
        ns_root=ns_root,
        pinned_tree_root=snapshot.install_root,
        pinned_tree_sha256=snapshot.binary_pin.tree_sha256,
        entrypoint_relpath=snapshot.binary_pin.entrypoint_relpath,
        claude_config_dir=snapshot.config_dir,
        derived_workspace_path=derived_cwd,
        holder_argv=ns_argv,
        holder_env=ns_env,
        passwd_home=str(_account_home()),
        popen_fn=subprocess.Popen,
        allow_closed_live_route_for_testing=allow_closed_live_route_for_testing,
    )
    return SpawnedClaudeProcess(
        proc=proc,
        kill_fn=kill_fn,
        namespace_plan=plan,
        on_turn_state=control_srv.notify_turn_state,
        consume_egress_refusal=control_srv.consume_egress_refusal,
        close_control=control_srv.close,
    )


@dataclass(frozen=True, slots=True)
class ClaudeBrokerOptions:
    """Optional settings of one ClaudeT2cBroker; every default is the behaviour without the setting."""

    derived_cwd: str = _SANDBOX_DIR
    exit_after_normal_result: bool = False
    foreign_model_labels: Mapping[str, str] | None = None
    on_revoke: Callable[[], None] | None = None
    runner_factory: Callable[..., SpawnedClaudeProcess] | None = None
    spawn_limiter: SpawnRateLimiter | None = None
    lease_active: Callable[[], bool] | None = None
    work_root: Path | None = None
    host_home: Path | None = None
    handshake_timeout_s: float = HANDSHAKE_TIMEOUT_S
    close_join_timeout_s: float = 15.0
    profile_dir: Path | None = None
    sandbox_root: Path | None = None
    wall_clock: Callable[[], float] | None = None
    monotonic_clock: Callable[[], float] | None = None


class ClaudeT2cBroker:
    """Host-side UDS broker mediating framed T2c sessions for one admitted Claude slot."""

    def __init__(
        self,
        *,
        snapshot: ClaudeProfileSnapshot,
        socket_path: Path,
        relay_proof: bytes,
        worker_token: str,
        allowed_opaque_models: Mapping[str, str],
        projected_models: Sequence[Mapping[str, object]],
        hold_store: OrdinaryHoldStore,
        rolling_ledger: DurableRollingLedger,
        request_budget,
        tools_enabled: bool,
        options: ClaudeBrokerOptions | None = None,
    ) -> None:
        opts = options if options is not None else ClaudeBrokerOptions()
        self._snapshot = snapshot
        self.socket_path = Path(socket_path)
        self._proof = relay_proof
        self._worker_token = worker_token
        self._allowed_opaque = dict(allowed_opaque_models)
        self._projected_models = tuple(projected_models)
        self._hold_store = hold_store
        self._rolling_ledger = rolling_ledger
        self._request_budget = request_budget
        self._tools_enabled = bool(tools_enabled)
        self._derived_cwd = opts.derived_cwd
        self._exit_after_normal_result = bool(opts.exit_after_normal_result)
        self._foreign_labels = dict(opts.foreign_model_labels or {})
        self._on_revoke = opts.on_revoke
        self._runner_factory = opts.runner_factory or _default_namespace_runner
        self._lease_active = opts.lease_active or (lambda: True)
        self._stopped = threading.Event()
        self._revoked = threading.Event()
        self._admissions_closed = threading.Event()
        effective_max_live = resolve_claude_max_live_spawns(request_budget)
        if opts.spawn_limiter is not None:
            if opts.spawn_limiter.max_live > effective_max_live:
                raise ValueError(
                    f"spawn_limiter.max_live ({opts.spawn_limiter.max_live}) exceeds effective limit ({effective_max_live})"
                )
            self._spawn_limiter = opts.spawn_limiter
        else:
            self._spawn_limiter = SpawnRateLimiter(
                max_live=effective_max_live,
                is_aborted=lambda: (
                    self._stopped.is_set()
                    or self._revoked.is_set()
                    or self._admissions_closed.is_set()
                    or not self._lease_active()
                ),
            )
        self._work_root = opts.work_root if opts.work_root is not None else self.socket_path.parent
        self._host_home = Path(opts.host_home) if opts.host_home is not None else _account_home()
        self._handshake_timeout_s = opts.handshake_timeout_s
        self._close_join_timeout_s = opts.close_join_timeout_s
        self._profile_dir = Path(opts.profile_dir) if opts.profile_dir is not None else self._snapshot.config_dir.parent
        self._sandbox_root = Path(opts.sandbox_root) if opts.sandbox_root is not None else (self._host_home / "opencode-sandbox")
        self._wall_clock = opts.wall_clock if opts.wall_clock is not None else time.time
        self._monotonic_clock = opts.monotonic_clock if opts.monotonic_clock is not None else time.monotonic

        self._launch_id = secrets.token_hex(16)
        self._strikes = JobStrikeTracker()
        self._lock = threading.Lock()
        self._clients: set[socket.socket] = set()
        self._threads: list[threading.Thread] = []
        self._server: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._live_lock = None
        self._slot_live_id: str = ""
        self._job_call_counter = SharedJobCallCounter()
        self._acct_lock = threading.Lock()

    def start(self) -> None:
        """Acquire exclusive live slot lock, reconcile orphan reservations, and bind UDS (0600)."""
        self._live_lock = self._hold_store.acquire_live_slot(self._snapshot.account_hold_key)
        self._slot_live_id = self._live_lock.slot_live_id
        try:
            reconcile_orphaned_reservations(
                self._hold_store,
                self._rolling_ledger,
                account_key=self._snapshot.account_hold_key,
                own_slot_live_id=self._live_lock.slot_live_id,
            )
            if self.socket_path.exists():
                self.socket_path.unlink()
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(self.socket_path))
            os.chmod(self.socket_path, 0o600)
            srv.listen(16)
            srv.setblocking(False)
            self._server = srv
            self._accept_thread = threading.Thread(target=self._accept_loop, name="oc-claude-broker", daemon=True)
            self._accept_thread.start()
        except BaseException:
            self._release_live_lock(clean=True)
            raise

    def _release_live_lock(self, *, clean: bool) -> None:
        lock = self._live_lock
        self._live_lock = None
        if lock is not None:
            with suppress(OSError):
                if clean:
                    self._hold_store.release_live_slot_clean(lock)
                else:
                    lock.release_without_unlink()

    def has_active_clients(self) -> bool:
        with self._lock:
            return bool(self._clients)

    def close_new_admissions(self) -> None:
        """Block new spawns/streams while a verdict is pending without tearing down active peers."""
        self._admissions_closed.set()
        self._spawn_limiter.wake_waiters()

    def revoke(self) -> None:
        if not self._revoked.is_set():
            self._revoked.set()
            self._spawn_limiter.wake_waiters()
            on_revoke = getattr(self, "_on_revoke", None)
            if on_revoke is not None:
                on_revoke()

    def close(self) -> None:
        self._stopped.set()
        self._spawn_limiter.wake_waiters()
        deadline = time.monotonic() + self._close_join_timeout_s
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=max(0.0, deadline - time.monotonic()))
        with self._lock:
            clients = list(self._clients)
            threads = list(self._threads)
        for peer in clients:
            with suppress(OSError):
                peer.shutdown(socket.SHUT_RDWR)
        for thread in threads:
            thread.join(timeout=max(0.0, deadline - time.monotonic()))
        accept_stopped = self._accept_thread is None or not self._accept_thread.is_alive()
        all_stopped = accept_stopped and all(not t.is_alive() for t in threads)
        if accept_stopped and self._server is not None:
            with suppress(OSError):
                self._server.close()
        if all_stopped:
            with self._lock:
                remaining = list(self._clients)
                self._clients.clear()
            for peer in remaining:
                with suppress(OSError):
                    peer.close()
        with suppress(OSError):
            self.socket_path.unlink()
        self._release_live_lock(clean=all_stopped)

    def _accept_loop(self) -> None:
        srv = self._server
        if srv is None:
            return
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(srv, selectors.EVENT_READ)
                while not self._stopped.is_set():
                    events = sel.select(0.05)
                    for _, _ in events:
                        try:
                            conn, _ = srv.accept()
                        except OSError:
                            continue
                        self._dispatch_client(conn)
        except (OSError, ValueError):
            return

    def _dispatch_client(self, conn: socket.socket) -> None:
        with self._lock:
            if self._stopped.is_set() or self._revoked.is_set():
                conn.close()
                return
            self._clients.add(conn)
            worker = threading.Thread(target=self._serve_client, args=(conn,), daemon=True)
            self._threads.append(worker)
            worker.start()

    def _authenticate_handshake(self, conn: socket.socket) -> dict[str, object]:
        deadline = time.monotonic() + self._handshake_timeout_s
        header = _read_exact_deadline(conn, len(PROOF_PREFIX) + PROOF_SIZE, deadline)
        if not header.startswith(PROOF_PREFIX) or not hmac.compare_digest(header[len(PROOF_PREFIX) :], self._proof):
            raise T2cRefusal("invalid_relay_proof", direction="sandbox_to_holder", message_type="handshake")
        len_raw = _read_exact_deadline(conn, 4, deadline)
        open_len = _FRAME_HDR.unpack(len_raw)[0]
        if open_len == 0 or open_len > MAX_OPEN_PAYLOAD_BYTES:
            raise T2cRefusal("invalid_open_frame_length", direction="sandbox_to_holder", message_type="handshake")
        body = _read_exact_deadline(conn, open_len, deadline)
        try:
            payload = json.loads(body.decode("utf-8", errors="strict"))
        except ValueError:
            raise T2cRefusal("invalid_open_payload", direction="sandbox_to_holder", message_type="handshake") from None
        if type(payload) is not dict or set(payload) != {"worker_token", "argv", "cwd", "env"}:
            raise T2cRefusal("invalid_open_payload", direction="sandbox_to_holder", message_type="handshake")
        tok = payload["worker_token"]
        if type(tok) is not str or not hmac.compare_digest(tok, self._worker_token):
            raise T2cRefusal("invalid_worker_token", direction="sandbox_to_holder", message_type="handshake")
        return payload

    def _serve_client(self, conn: socket.socket) -> None:
        try:
            open_req = self._authenticate_handshake(conn)
            self._handle_authenticated_stream(conn, open_req)
        except T2cRefusal as ref:
            with suppress(OSError):
                _send_framed_line(conn, _synthetic_error_line(ref.code, str(ref)))
        except (OSError, EOFError):
            pass
        finally:
            with self._lock:
                self._clients.discard(conn)
            with suppress(OSError):
                conn.close()

    def _check_billing_attestation(self, *, deadline_monotonic: float | None = None) -> tuple[BillingAttestation, float]:
        now_mono = self._monotonic_clock()
        if deadline_monotonic is not None and now_mono >= deadline_monotonic:
            raise T2cRefusal(
                "billing_attestation_expired",
                direction="host",
                message_type="billing",
                refusal_class="upstream",
            )
        now_wall = int(self._wall_clock())
        att = verify_billing_attestation(
            self._profile_dir,
            label=self._snapshot.label,
            account_hold_key=self._snapshot.account_hold_key,
            sandbox_root=self._sandbox_root,
            now_unix=now_wall,
        )
        eff_deadline = (
            deadline_monotonic
            if deadline_monotonic is not None
            else now_mono + max(0.0, float(att.expires_at_unix - now_wall))
        )
        return att, eff_deadline

    def _pre_spawn_refusal(self) -> tuple[str, str] | None:
        if self._strikes.route_retired:
            return (
                "claude_route_retired",
                "Claude route was retired for this launch after repeated protocol violations; start a fresh `oc-sandbox` launch to resume.",
            )
        if self._revoked.is_set() or self._admissions_closed.is_set() or self._stopped.is_set() or not self._lease_active():
            return (
                "claude_route_revoked",
                "Claude route was revoked for this launch; start a fresh `oc-sandbox` launch to resume.",
            )
        insp = self._hold_store.inspect_account(self._snapshot.account_hold_key)
        if insp.held:
            return (insp.reason, format_hold_message(self._snapshot.label, insp.reason))
        try:
            self._check_billing_attestation()
        except T2cRefusal as ref:
            return (ref.code, format_billing_refusal_message(self._snapshot.label, ref.code))
        return None

    def _latch_credential_leak_hold(self, model: str) -> None:
        """Revoke and latch in-memory FIRST, then persist durable ambiguous_send_hold (survives discovery slot / disk full / busy lock)."""
        self.revoke()
        if self._request_budget is not None:
            self._request_budget.latch_hold("ambiguous_send_hold", account_key=self._snapshot.account_hold_key)
        slot_id = getattr(self, "_slot_live_id", "") or (
            self._live_lock.slot_live_id if self._live_lock is not None else ""
        )
        if not slot_id:
            return
        c_win, m_out = claude_model_limits(model)
        op_id = secrets.token_hex(16)
        record = OrdinaryHoldRecord(
            provider="claude",
            account_key=self._snapshot.account_hold_key,
            reason="ambiguous_send_hold",
            created_at_unix=int(time.time()),
            launch_id=self._launch_id,
            slot_live_id=slot_id,
            operation_id=op_id,
            model=model,
            worst_case_input=c_win,
            worst_case_output=m_out,
            worst_case_units=c_win + m_out,
            observed_input=None,
            observed_output=None,
            consecutive_missing_usage=0,
        )
        with suppress(OSError, OrdinaryHoldError):
            self._hold_store.settle_pending_send(
                self._snapshot.account_hold_key,
                operation_id=op_id,
                settlement_outcome="uncertain_charged",
                hold_on_ambiguity=True,
                hold_record=record,
            )

    def _handle_authenticated_stream(self, conn: socket.socket, open_req: Mapping[str, object]) -> None:
        refused = self._pre_spawn_refusal()
        if refused is not None:
            _send_framed_line(conn, _synthetic_error_line(refused[0], refused[1]))
            return
        try:
            entrypoint = verify_pinned_installation(
                self._snapshot.install_root,
                self._snapshot.binary_pin,
                observed_sdk_version=PINNED_SDK_VERSION,
                observed_claude_version=self._snapshot.observed_claude_version,
            )
        except T2cRefusal as ref:
            msg = f"Claude binary pin mismatch ({ref.code}); update or re-verify the pinned installation before launching."
            _send_framed_line(conn, _synthetic_error_line(ref.code, msg))
            return
        launch = validate_launch_inputs(
            open_req["argv"],  # type: ignore[arg-type]
            open_req["cwd"],
            open_req["env"],  # type: ignore[arg-type]
            expected_derived_cwd=self._derived_cwd,
            allowed_opaque_models=self._allowed_opaque,
        )
        initial_opaque = launch.opaque_model_id or next(iter(self._allowed_opaque))
        initial_real = launch.real_model_slug or self._allowed_opaque[initial_opaque]
        try:
            self._spawn_limiter.acquire()
        except T2cRefusal as ref:
            busy_msg = format_spawn_busy_message(
                ref.code,
                max_live=self._spawn_limiter.max_live,
                max_waiters=self._spawn_limiter.max_waiters,
                max_wait_s=self._spawn_limiter.max_wait_s,
            )
            _send_framed_line(conn, _synthetic_error_line(ref.code, busy_msg))
            return
        try:
            self._run_holder_session(conn, entrypoint, launch, initial_opaque, initial_real)
        finally:
            self._spawn_limiter.release()

    def _make_accountant(self) -> ClaudeCallAccountant | None:
        if self._request_budget is None:
            return None
        return ClaudeCallAccountant(
            budget=self._request_budget,
            hold_store=self._hold_store,
            rolling_ledger=self._rolling_ledger,
            account_key=self._snapshot.account_hold_key,
            label=self._snapshot.label,
            launch_id=self._launch_id,
            slot_live_id=self._slot_live_id,
            job_call_counter=self._job_call_counter,
        )

    def _build_holder_private_paths(self, private_root: Path) -> HolderPrivatePaths:
        home_spellings = _home_spellings(self._host_home)
        priv_list = list(_expand_home_aliases(str(private_root), home_spellings))
        known_list = ["/etc/claude-code", _CFG_MOUNT, _BIN_MOUNT, _SCRATCH_MOUNT, *home_spellings]
        for host_path in (str(self._snapshot.config_dir), str(self._snapshot.install_root)):
            expanded = _expand_home_aliases(host_path, home_spellings)
            if _has_random_path_segment(host_path):
                priv_list.extend(expanded)
            else:
                known_list.extend(expanded)
        return HolderPrivatePaths(
            private_paths=tuple(priv_list),
            known_paths=tuple(known_list),
            host_home=str(self._host_home),
        )

    def _build_turn_callbacks(
        self,
        *,
        accountant: ClaudeCallAccountant | None,
        billing_deadline_mono: float,
        holder_ref: list[ClaudeT2cHolder],
        initial_real: str,
        max_output_tokens: int | None,
    ) -> tuple[Callable[[str], None], Callable[[str], None], Callable[[Mapping[str, object], bool], None] | None, Callable[[T2cRefusal], None]]:
        def _active_model() -> str:
            return holder_ref[0].active_real_model if holder_ref else initial_real

        def _claim_turn(_kind: str) -> None:
            self._check_billing_attestation(deadline_monotonic=billing_deadline_mono)
            if accountant is None:
                return
            model = _active_model()
            c_win, m_out = claude_model_limits(model)
            with self._acct_lock:
                accountant.reset_dispatch_count()
                accountant.claim_next_call(
                    model=model,
                    context_window=c_win,
                    requested_max_output=max_output_tokens,
                    model_max_output=m_out,
                    is_mid_dispatch=False,
                )

        def _recheck_mid(_kind: str) -> None:
            self._check_billing_attestation(deadline_monotonic=billing_deadline_mono)
            if accountant is None:
                return
            model = _active_model()
            c_win, m_out = claude_model_limits(model)
            step_usage = holder_ref[0].consume_step_usage() if holder_ref else None
            with self._acct_lock:
                accountant.settle_mid_step(usage_pair=step_usage)
                accountant.claim_next_call(
                    model=model,
                    context_window=c_win,
                    requested_max_output=max_output_tokens,
                    model_max_output=m_out,
                    is_mid_dispatch=True,
                )

        def _settle_turn(frame: Mapping[str, object], completed: bool) -> None:
            assert accountant is not None
            last_step = holder_ref[0].consume_step_usage() if holder_ref else None
            with self._acct_lock:
                accountant.settle_turn_result(
                    usage_pair=extract_claude_usage_pair(frame),
                    last_step_usage=last_step,
                    upstream_completed=completed,
                )

        def _on_cred_leak(_ref: T2cRefusal) -> None:
            with self._acct_lock:
                self._latch_credential_leak_hold(_active_model())

        return _claim_turn, _recheck_mid, (_settle_turn if accountant is not None else None), _on_cred_leak

    def _run_holder_session(
        self, conn: socket.socket, entrypoint: Path, launch, initial_opaque: str, initial_real: str,
    ) -> None:
        holder_sid = str(uuid.uuid4())
        session_alias = launch.session_alias or str(uuid.uuid4())
        ctx_window, model_max_out = claude_model_limits(initial_real)
        del ctx_window
        private_root = self._work_root / f"spawn-{secrets.token_hex(8)}"
        for sub in ("home", "tmp", "run", "managed-settings", "empty-cwd"):
            (private_root / sub).mkdir(parents=True, exist_ok=True, mode=0o700)
        holder_argv = build_holder_argv(launch, executable_path=str(entrypoint), holder_session_id=holder_sid)
        holder_env = build_holder_env(
            pinned_bin_dir=str(entrypoint.parent),
            claude_config_dir=str(self._snapshot.config_dir),
            home_dir=str(private_root / "home"),
            tmp_dir=str(private_root / "tmp"),
            runtime_dir=str(private_root / "run"),
            max_output_tokens=launch.max_output_tokens,
            model_max_output=model_max_out,
        )
        assert_holder_env_no_proxy_or_override(holder_env)
        accountant = self._make_accountant()
        _, billing_deadline_mono = self._check_billing_attestation()
        holder_ref: list[ClaudeT2cHolder] = []
        claim_cb, recheck_cb, settle_cb, cred_leak_cb = self._build_turn_callbacks(
            accountant=accountant,
            billing_deadline_mono=billing_deadline_mono,
            holder_ref=holder_ref,
            initial_real=initial_real,
            max_output_tokens=launch.max_output_tokens,
        )

        cfg = HolderConfig(
            holder_session_id=holder_sid,
            session_alias=session_alias,
            initial_opaque_model=initial_opaque,
            initial_real_model=initial_real,
            allowed_opaque_models=self._allowed_opaque,
            projected_models=self._projected_models,
            pinned_claude_version=self._snapshot.binary_pin.claude_version,
            derived_cwd=self._derived_cwd,
            tools_enabled=self._tools_enabled,
            exit_after_normal_result=self._exit_after_normal_result,
            foreign_model_labels=self._foreign_labels,
            private_paths=self._build_holder_private_paths(private_root),
        )
        entered_pending = [False]

        def _on_pending() -> None:
            entered_pending[0] = True
            self.close_new_admissions()

        spawned = self._runner_factory(
            snapshot=self._snapshot,
            entrypoint=entrypoint,
            holder_argv=holder_argv,
            holder_env=holder_env,
            derived_cwd=self._derived_cwd,
            private_root=private_root,
        )
        holder = ClaudeT2cHolder(
            cfg,
            strike_tracker=self._strikes,
            on_turn_claim=claim_cb,
            on_mid_dispatch_recheck=recheck_cb,
            on_turn_settle=settle_cb,
            on_credential_leak=cred_leak_cb,
            on_verdict_pending=_on_pending,
            on_turn_state=spawned.on_turn_state,
            consume_egress_refusal=spawned.consume_egress_refusal,
        )
        holder_ref.append(holder)
        in_r, in_w = os.pipe()
        out_r, out_w = os.pipe()
        bridge_stop = threading.Event()
        conn_read = conn.dup()
        conn_write = conn.dup()
        t_in = threading.Thread(target=_pump_uds_to_pipe, args=(conn_read, in_w), kwargs={"stop_event": bridge_stop}, daemon=True)
        t_out = threading.Thread(target=_pump_pipe_to_uds, args=(out_r, conn_write), kwargs={"stop_event": bridge_stop}, daemon=True)
        t_in.start()
        t_out.start()
        retired = False
        try:
            outcome = holder.run_subprocess_session(
                spawned.proc,
                sandbox_rfd=in_r,
                sandbox_wfd=out_w,
                namespace_plan=spawned.namespace_plan,
                kill_fn=spawned.kill_fn,
            )
            retired = outcome.route_retired
        finally:
            if spawned.close_control is not None:
                with suppress(OSError):
                    spawned.close_control()
            with suppress(OSError):
                os.close(out_w)
            t_out.join(timeout=self._close_join_timeout_s)
            if retired or entered_pending[0]:
                self.revoke()
            bridge_stop.set()
            with suppress(OSError):
                os.close(in_r)
            t_in.join(timeout=2.0)


def _default_claude_profile_loader() -> dict[str, ClaudeProfileSnapshot]:
    """Offline default loader: zero host filesystem probes while live Claude is closed."""
    return {}


class ClaudeT2cSessionAdapter:
    """ProviderSessionAdapter for Claude T2c (placement b, tools off/on, closed-route gated)."""

    kind: ProviderId = "claude"
    requires_prepared_grant: bool = False
    uses_claude_agent_provider: bool = True

    def __init__(
        self,
        *,
        config_root: Path | None = None,
        sandbox_root: Path | None = None,
        state_root: Path | None = None,
        home_dir: Path | None = None,
        mounted_homes: Sequence[Path] = (),
        profile_loader: Callable[[], dict[str, ClaudeProfileSnapshot]] | None = None,
        runner_factory: Callable[..., SpawnedClaudeProcess] | None = None,
        scan_credentials: bool = True,
        placement: str = "sandbox",
        allow_closed_live_route_for_testing: bool = False,
    ) -> None:
        if placement not in ("sandbox", "remote"):
            raise ValueError("invalid_claude_placement")
        self._config_root = Path(config_root) if config_root is not None else None
        self._sandbox_root = Path(sandbox_root) if sandbox_root is not None else None
        self._state_root = Path(state_root) if state_root is not None else None
        self._home_dir = Path(home_dir) if home_dir is not None else None
        self._mounted_homes = tuple(Path(p) for p in mounted_homes)
        self._home_vol_scanner: Callable[[], tuple[str, ...]] | None = None
        self._profile_loader = profile_loader
        self._runner_factory = runner_factory
        self._scan_credentials = scan_credentials
        self._allow_closed_live_route_for_testing = allow_closed_live_route_for_testing is True
        self._placement = placement
        self._derived_cwd = _SANDBOX_DIR
        self._multi_instance = False
        self._foreign_labels: dict[str, str] = {}
        self._damaged_labels: dict[str, str] = {}
        self._store_load_error: str = ""

    def for_remote_placement(self) -> "ClaudeT2cSessionAdapter":
        """Return a remote-placement adapter sharing the same roots, profile loader, and runner factory."""
        return ClaudeT2cSessionAdapter(
            config_root=self._config_root,
            sandbox_root=self._sandbox_root,
            state_root=self._state_root,
            home_dir=self._home_dir,
            mounted_homes=self._mounted_homes,
            profile_loader=self._profile_loader,
            runner_factory=self._runner_factory,
            scan_credentials=self._scan_credentials,
            placement="remote",
            allow_closed_live_route_for_testing=self._allow_closed_live_route_for_testing,
        )

    def configure_preflight_context(
        self,
        *,
        derived_cwd: str,
        mounted_homes: Sequence[Path],
        home_vol_scanner: Callable[[], tuple[str, ...]] | None = None,
    ) -> None:
        """Bind host-derived cwd, mounted sandbox homes, and home_vol scanner before preflight."""
        self._derived_cwd = derived_cwd
        self._mounted_homes = tuple(Path(p) for p in mounted_homes)
        self._home_vol_scanner = home_vol_scanner

    def configure_launch_context(
        self,
        *,
        derived_cwd: str,
        claude_slot_count: int,
        foreign_model_labels: Mapping[str, str] = (),
    ) -> None:
        """Bind host-derived cwd and (e0) multi-instance mode before opening slots."""
        self._derived_cwd = derived_cwd
        self._multi_instance = claude_slot_count >= 2
        self._foreign_labels = dict(foreign_model_labels)

    def _resolved_roots(self) -> tuple[Path, Path, Path, Path]:
        home = self._home_dir if self._home_dir is not None else _account_home()
        cfg = self._config_root if self._config_root is not None else (home / ".config" / "oc-sandbox")
        sbox = self._sandbox_root if self._sandbox_root is not None else (home / "opencode-sandbox")
        state = self._state_root if self._state_root is not None else (home / ".local" / "state" / "oc-sandbox" / "claude")
        return home, cfg, sbox, state

    def _make_hold_store(self) -> OrdinaryHoldStore:
        _home, _cfg, sbox, state = self._resolved_roots()
        holds_root = state / "holds"
        holds_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        return OrdinaryHoldStore(holds_root, "claude", require_scope_key=True, sandbox_root=sbox)

    def is_qualified(self, auth_mode: str, placement: str) -> bool:
        if not is_live_route_open(allow_closed_live_route_for_testing=self._allow_closed_live_route_for_testing):
            return False
        return auth_mode == "subscription" and placement in ("sandbox", "remote")

    def _safe_load_profiles(self) -> dict[str, ClaudeProfileSnapshot]:
        self._store_load_error = ""
        if not self.is_qualified("subscription", self._placement):
            return {}
        self._damaged_labels = {}
        if self._profile_loader is not None:
            return dict(self._profile_loader())
        home, cfg, sbox, state = self._resolved_roots()
        mgr = ClaudeProfileManager(home_dir=home, config_root=cfg, sandbox_root=sbox, state_root=state)
        try:
            records = mgr.load_records()
        except (ClaudeProfileError, OSError) as exc:
            self._store_load_error = str(exc) or "untrusted Claude state directory"
            return {}
        out: dict[str, ClaudeProfileSnapshot] = {}
        for rec in records:
            if rec.state != _STATE_READY:
                self._damaged_labels[rec.label] = rec.damaged_reason or rec.state
                continue
            out[rec.label] = ClaudeProfileSnapshot(
                label=rec.label,
                account_hold_key=rec.account_hold_key,
                install_root=rec.install_root,
                binary_pin=rec.binary_pin,
                observed_claude_version=rec.observed_claude_version,
                models=rec.models,
                config_dir=rec.config_dir,
            )
        return out

    def active_label(self) -> str | None:
        labels = sorted(self._safe_load_profiles())
        return labels[0] if len(labels) == 1 else None

    def selection_state(self) -> PersistedSelection:
        label = self.active_label()
        if label is not None:
            return PersistedSelection(SelectionState.SELECTED, label=label)
        return PersistedSelection(SelectionState.UNSET)

    def discover_instances(self) -> tuple[ProviderInstanceSpec, ...]:
        return tuple(
            ProviderInstanceSpec(kind="claude", label=label, enabled=True, auth_mode="subscription")
            for label in sorted(self._safe_load_profiles())
            if is_valid_instance_label(label)
        )

    def _inspect_hold(self, instance: ProviderInstanceSpec, account_key: str) -> InstancePreflight | None:
        store = self._make_hold_store()
        try:
            insp = store.inspect_account(account_key)
        except OrdinaryHoldError:
            return InstancePreflight(spec=instance, readiness=ReadinessState.NEEDS_VERIFY)
        if not insp.held:
            return None
        recovery_cmd = f"oc-sandbox claude recover-hold {instance.label}" if insp.recoverable else ""
        return InstancePreflight(
            spec=instance,
            readiness=ReadinessState.HELD,
            ordinary_hold=OrdinaryHoldSummary(
                provider="claude",
                reason=insp.reason,
                digest=insp.digest,
                recovery_command=recovery_cmd,
                detail=format_hold_message(instance.label, insp.reason),
            ),
        )

    def _scan_mounted_homes(self, instance: ProviderInstanceSpec) -> InstancePreflight | None:
        if not self._scan_credentials:
            return None
        if not self._mounted_homes:
            return InstancePreflight(
                spec=instance,
                readiness=ReadinessState.NEEDS_VERIFY,
                route_policy="competing Claude credentials check refused (empty_mounted_homes)",
            )
        if self._derived_cwd == _SANDBOX_DIR:
            rel_cwd = ""
        elif self._derived_cwd.startswith(_SANDBOX_PREFIX):
            rel_cwd = self._derived_cwd[len(_SANDBOX_PREFIX):]
        else:
            return InstancePreflight(
                spec=instance,
                readiness=ReadinessState.NEEDS_VERIFY,
                route_policy="competing Claude credentials check refused (invalid_derived_cwd)",
            )
        for mounted_home in self._mounted_homes:
            hits = scan_competing_credentials(home_dir=mounted_home, rel_cwd=rel_cwd)
            if hits:
                return InstancePreflight(
                    spec=instance,
                    readiness=ReadinessState.NEEDS_VERIFY,
                    route_policy=f"competing Claude credentials detected ({hits[0]})",
                )
        if self._home_vol_scanner is not None:
            try:
                vol_hits = tuple(self._home_vol_scanner())
            except Exception:
                vol_hits = ("untrusted_cred_candidate:home_vol_scan_failed",)
            if vol_hits:
                return InstancePreflight(
                    spec=instance,
                    readiness=ReadinessState.NEEDS_VERIFY,
                    route_policy=f"competing Claude credentials detected ({vol_hits[0]})",
                )
        return None

    def _inspect_billing_attestation(
        self, instance: ProviderInstanceSpec, snap: ClaudeProfileSnapshot,
    ) -> tuple[BillingAttestation | None, InstancePreflight | None]:
        _home, _cfg, sbox, state = self._resolved_roots()
        profile_dir = state / "profiles" / instance.label
        try:
            att = verify_billing_attestation(
                profile_dir,
                label=instance.label,
                account_hold_key=snap.account_hold_key,
                sandbox_root=sbox,
            )
        except T2cRefusal as ref:
            return None, InstancePreflight(
                spec=instance,
                readiness=ReadinessState.NEEDS_VERIFY,
                route_policy=format_billing_refusal_message(instance.label, ref.code),
            )
        return att, None

    @staticmethod
    def _format_ready_route_policy(instance: ProviderInstanceSpec, att: BillingAttestation) -> str:
        cap_5h = instance.rolling_5h_tokens or DEFAULT_5H_TOKEN_CAP
        cap_7d = instance.rolling_7d_tokens or DEFAULT_7D_TOKEN_CAP
        now_wall = int(time.time())
        billing_note = f"extra_usage={att.mode}, expires={att.expiry_iso_date()}"
        if att.needs_renewal_reminder(now_wall):
            billing_note += "; renew soon (<3d left)"
        elif att.extra_usage_enabled:
            billing_note += "; PAID OVERAGE ENABLED"
        return f"subscription T2c (tools={instance.tools}; 5h={cap_5h:,}, 7d={cap_7d:,}; {billing_note}; text-only)"

    def preflight_instance(self, instance: ProviderInstanceSpec) -> InstancePreflight:
        if not is_live_route_open(allow_closed_live_route_for_testing=self._allow_closed_live_route_for_testing):
            return InstancePreflight(
                spec=instance,
                readiness=ReadinessState.UNQUALIFIED,
                route_policy=CLAUDE_UNAVAILABLE_MESSAGE,
            )
        if instance.kind != "claude" or not instance.enabled or not self.is_qualified(instance.auth_mode, self._placement):
            return InstancePreflight(spec=instance, readiness=ReadinessState.UNQUALIFIED)
        profiles = self._safe_load_profiles()
        if self._store_load_error:
            return InstancePreflight(
                spec=instance,
                readiness=ReadinessState.NEEDS_VERIFY,
                route_policy=f"Claude state unavailable ({self._store_load_error})",
            )
        if instance.label in self._damaged_labels:
            return InstancePreflight(
                spec=instance,
                readiness=ReadinessState.NEEDS_VERIFY,
                route_policy=f"Claude profile damaged ({self._damaged_labels[instance.label]}); disconnect and reconnect",
            )
        snap = profiles.get(instance.label)
        if snap is None:
            return InstancePreflight(spec=instance, readiness=ReadinessState.DISCONNECTED)
        if not snap.models or not _is_valid_account_key(snap.account_hold_key):
            return InstancePreflight(spec=instance, readiness=ReadinessState.NEEDS_VERIFY, route_policy="invalid claude snapshot")
        try:
            verify_pinned_installation(
                snap.install_root,
                snap.binary_pin,
                observed_sdk_version=PINNED_SDK_VERSION,
                observed_claude_version=snap.observed_claude_version,
            )
        except T2cRefusal as ref:
            return InstancePreflight(
                spec=instance,
                readiness=ReadinessState.NEEDS_VERIFY,
                route_policy=f"Claude binary pin mismatch ({ref.code}); re-verify pinned installation",
            )
        competing = self._scan_mounted_homes(instance)
        if competing is not None:
            return competing
        held = self._inspect_hold(instance, snap.account_hold_key)
        if held is not None:
            return held
        att, billing_refused = self._inspect_billing_attestation(instance, snap)
        if billing_refused is not None:
            return billing_refused
        assert att is not None
        return InstancePreflight(
            spec=instance,
            readiness=ReadinessState.READY,
            models=snap.models,
            route_policy=self._format_ready_route_policy(instance, att),
            handle=replace(snap, billing_attestation=att),
        )

    def provider_config_entry(
        self,
        preflight: InstancePreflight,
        *,
        port: int,
        worker_token: str,
        display_label: str | None = None,
    ) -> dict:
        del port
        if preflight.readiness != ReadinessState.READY:
            raise ProviderIntegrityError("route_unqualified", f"Claude route '{preflight.spec.scoped_id}' is not ready.")
        label = display_label or preflight.spec.label
        models_block: dict[str, dict[str, object]] = {}
        for slug in preflight.models:
            opaque_id = claude_opaque_model_id(preflight.spec.scoped_id, slug, worker_token)
            ctx_window, max_out = claude_model_limits(slug)
            models_block[opaque_id] = {
                "name": f"{format_model_name('claude', slug)} - {label}",
                "capabilities": {
                    "tools": preflight.spec.tools == "on",
                    "input": ["text"],
                    "output": ["text"],
                },
                "limit": {"context": ctx_window, "output": max_out},
            }
        return {"models": models_block}

    @contextmanager
    def _open_slot_impl(
        self,
        preflight: InstancePreflight,
        *,
        slot_index: int,
        slot_root: Path,
        port: int,
        worker_token: str,
        acknowledged_exposure_digest: str | None,
        on_revoke: Callable[[int], None],
        request_budget=None,
        discovery_only: bool = False,
    ):
        del acknowledged_exposure_digest
        if not is_live_route_open(allow_closed_live_route_for_testing=self._allow_closed_live_route_for_testing):
            raise ProviderIntegrityError("route_unqualified", CLAUDE_UNAVAILABLE_MESSAGE)
        if preflight.readiness is ReadinessState.UNQUALIFIED:
            raise ProviderIntegrityError("route_unqualified", f"Claude route '{preflight.spec.scoped_id}' is not qualified.")
        snap = preflight.handle
        if not isinstance(snap, ClaudeProfileSnapshot) or preflight.readiness is not ReadinessState.READY:
            raise ProviderIntegrityError(_ERR_INVALID_SLOT, "Missing verified Claude preflight snapshot.")
        if not discovery_only and request_budget is None:
            raise ProviderIntegrityError("missing_request_budget", "Interactive Claude slot requires a launch request budget.")
        hold_store = self._make_hold_store()
        insp = hold_store.inspect_account(snap.account_hold_key)
        if insp.held:
            raise ProviderIntegrityError(insp.reason, format_hold_message(snap.label, insp.reason))
        bind = getattr(request_budget, "bind_account_key", None)
        if callable(bind):
            bind(snap.account_hold_key)

        slot_root.mkdir(mode=0o700, exist_ok=True)
        job = _SessionJob(slot_root, "inc_" + secrets.token_hex(16))
        job.prepare(config_payload=None)
        _write_private_file(job.source_dir / "t2c_relay.py", _RELAY_SOURCE_PATH.read_bytes(), mode=0o444)

        _home, _cfg, _sbox, state = self._resolved_roots()
        ledger_dir = state / "rolling" / snap.account_hold_key
        cap_5h = preflight.spec.rolling_5h_tokens or DEFAULT_5H_TOKEN_CAP
        cap_7d = preflight.spec.rolling_7d_tokens or DEFAULT_7D_TOKEN_CAP
        rolling_ledger = DurableRollingLedger(ledger_dir, cap_5h=cap_5h, cap_7d=cap_7d)
        allowed_opaque = {
            claude_opaque_model_id(preflight.spec.scoped_id, slug, worker_token): slug
            for slug in preflight.models
        }
        projected = tuple(
            {"value": oid, "displayName": format_model_name("claude", slug), "description": format_model_name("claude", slug)}
            for oid, slug in allowed_opaque.items()
        )
        release = _SlotReleaseGate()
        broker = ClaudeT2cBroker(
            snapshot=snap,
            socket_path=job.provider_socket,
            relay_proof=job.relay_proof,
            worker_token=worker_token,
            allowed_opaque_models=allowed_opaque,
            projected_models=projected,
            hold_store=hold_store,
            rolling_ledger=rolling_ledger,
            request_budget=request_budget,
            tools_enabled=preflight.spec.tools == "on",
            options=ClaudeBrokerOptions(
                derived_cwd=self._derived_cwd,
                exit_after_normal_result=self._multi_instance,
                foreign_model_labels={k: v for k, v in self._foreign_labels.items() if k not in allowed_opaque},
                on_revoke=lambda: on_revoke(slot_index),
                runner_factory=self._runner_factory,
                lease_active=job.lease.active,
                work_root=slot_root,
                host_home=_home,
                profile_dir=state / "profiles" / snap.label,
                sandbox_root=_sbox,
            ),
        )
        broker.start()
        try:
            yield self._build_slot_handle(
                preflight=preflight, slot_index=slot_index, port=port,
                job=job, broker=broker, release=release,
            )
        finally:
            try:
                job.revoke()
            finally:
                broker.close()
            if release.allows_release():
                release.record_outcome("removed")

    def _build_slot_handle(
        self,
        *,
        preflight: InstancePreflight,
        slot_index: int,
        port: int,
        job: _SessionJob,
        broker: ClaudeT2cBroker,
        release: _SlotReleaseGate,
    ) -> SlotHandle:
        def relay_args(spec: dict) -> list[str]:
            base = _build_relay_args(spec, job, slot_index=slot_index, port=port, provider_label=preflight.spec.qualified_name)
            return ["/source/t2c_relay.py" if item == "/source/session_relay.py" else item for item in base]

        paths = RelayMountPaths(job.source_dir, job.provider_socket, job.grant, job.proof_file)
        return SlotHandle(
            slot_index=slot_index, scoped_id=preflight.spec.scoped_id,
            provider_label=preflight.spec.qualified_name, port=port,
            job=job, broker=broker, lease=job.lease,
            build_relay_args=relay_args, relay_paths=paths,
            mark_relay_created=release.mark_relay_created,
            confirm_relay_removed=release.confirm_relay_removed,
            authorize_lease_release=release.authorize_release,
            deny_lease_release=release.deny_release,
            bind_release_authority=release.bind_authority,
            lease_release_confirmed=release.is_release_confirmed,
            revoke_grant=job.revoke, close_broker=broker.close, activate_route=job.activate,
            route_state=lambda: OpenAISessionAdapter._job_route_state(job),
            is_revoked=broker._revoked.is_set, has_active_clients=broker.has_active_clients,
        )

    def open_slot(self, preflight: InstancePreflight, **kwargs):
        return self._open_slot_impl(preflight, discovery_only=False, **kwargs)

    def open_discovery_slot(self, preflight: InstancePreflight, **kwargs):
        return self._open_slot_impl(preflight, discovery_only=True, **kwargs)
