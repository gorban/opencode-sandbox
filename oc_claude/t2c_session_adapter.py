"""Claude T2c multi-provider session adapter, host UDS broker, and agent mount staging."""

from collections.abc import Callable, Mapping, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field, replace
import hmac
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import selectors
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import uuid

from oc_openai.session_adapter import OpenAISessionAdapter, _SlotReleaseGate
from oc_openai.session_broker import _SessionJob, _build_relay_args
from oc_providers.catalog import CLAUDE_MODEL_REQUIRED, DIALOG_REPAIR_MOUNT, claude_opaque_model_id
from oc_providers.claude_effort import CLAUDE_MODEL_EFFORTS, format_effort_refusal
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
from oc_providers.ordinary_holds import POST_RUN_ANOMALY_FINDING_KINDS, OrdinaryHoldError, OrdinaryHoldRecord, OrdinaryHoldStore

from .live_route import CLAUDE_UNAVAILABLE_MESSAGE, is_live_route_open, require_live_route_open
from .t2c_accounting import (
    CLAUDE_STEP_CALLS,
    ClaudeCallAccountant,
    ClaudeHoldStoreRefusal,
    ClaudeStepUsage,
    DEFAULT_5H_TOKEN_CAP,
    DEFAULT_7D_TOKEN_CAP,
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
from .t2c_connect import probe_confined_auth_status_signed_out
from .t2c_egress_bridge import EgressActivitySnapshot, start_bridged_unit_process
from .t2c_egress import ACCOUNT_EMAIL_INACTIVE_NOTICE, LaunchEmailExemptionState
from .t2c_holder import (
    ACCOUNT_STOPPED_MESSAGE, HOLDER_PROGRAM_ERROR_MESSAGE, ClaudeT2cHolder, HolderConfig, HolderOutcome,
    _format_refusal_user_message,
)
from .t2c_profiles import (
    APPROVED_CLAUDE_MODELS,
    UNLISTED_MODEL_WARNING,
    claude_display_limits,
    claude_reservation_limits,
    BillingAttestation,
    ClaudeProfileError,
    ClaudeProfileManager,
    _STATE_READY,
    _open_state_dir,
    check_state_paths,
    format_billing_refusal_message,
    format_signed_out_message,
    open_rolling_ledger,
    read_profile_signed_out_reason,
    record_profile_signed_out,
    verify_billing_attestation,
)
from .t2c_launch import (
    DEFAULT_RESERVED_OUTPUT_TOKENS,
    MIN_EXPLICIT_OUTPUT_TOKENS,
    HOLDER_CONNECTION_CLOSE_HEADER,
    HOLDER_CUSTOM_HEADERS_ENV,
    CLAUDE_WIRE_COUNT_VERSION,
    PINNED_SDK_VERSION,
    T2cEffortLaunchRefusal,
    T2cRefusal,
    T2cVersionRefusal,
    build_holder_argv,
    build_holder_env,
    derive_host_workspace_path,
    resolve_effective_output_tokens,
    validate_launch_inputs,
)
from .t2c_namespace import (
    T2cNamespacePlan,
    _BIN_MOUNT,
    _CFG_MOUNT,
    _OPEN_DIR,
    _SCRATCH_MOUNT,
    check_profile_run_open_marker,
    classify_post_run_anomalies,
    cleanup_stale_oauth_refresh_lock,
    create_profile_run_open_marker,
    make_unit_stopper,
    prepare_t2c_namespace,
    profile_refresh_lock_filename,
    remove_profile_run_open_marker,
    scan_post_run_state,
    shared_config_refresh_lock,
)
from .t2c_pin import (
    ClaudeBinaryPin,
    probe_pinned_claude_version,
    read_observed_feature_flags,
    verify_pinned_installation,
)
from .t2c_preflight import scan_competing_credentials
from .t2c_protocol import (
    MAX_INITIALIZE_BYTES,
    HolderPrivatePaths,
    _has_random_path_segment,
    decode_t2c_line,
    encode_control_error_response,
    encode_error_result_line,
    is_valid_request_id,
)
from .t2c_relay import MAX_FRAME_BYTES, PROOF_PREFIX, PROOF_SIZE
from .t2c_shim import MAX_OPEN_PAYLOAD_BYTES


CLAUDE_AGENT_PROVIDER_ID = "claude-agent"
_SANDBOX_DIR = "/sandbox"
_SANDBOX_PREFIX = f"{_SANDBOX_DIR}/"
HANDSHAKE_TIMEOUT_S = 5.0
PRE_INIT_READ_TIMEOUT_S = 0.5
PRE_INIT_ABORT_DRAIN_S = 0.02
_FRAME_HDR = struct.Struct("!I")
_HEX64_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_SHIM_SOURCE_PATH = Path(__file__).resolve().with_name("t2c_shim.py")
_RELAY_SOURCE_PATH = Path(__file__).resolve().with_name("t2c_relay.py")
_ERR_INVALID_SLOT = "claude_slot_invalid"
_ERR_PIN_MISMATCH = "claude_pin_mismatch"
_PROBE_HOLD_FINDING_KIND: dict[str, str] = {
    "post_run_state_anomaly": "post_run_scan_error",
    "signin_reap_unconfirmed": "holder_termination_unconfirmed",
    "run_marker_remove_failed": "holder_termination_unconfirmed",
}


def _valid_models(models: Sequence[str]) -> bool:
    if not models:
        return False
    try:
        for name in models:
            claude_reservation_limits(name)
    except T2cRefusal:
        return False
    return True


def _admitted_models(models: Sequence[str], profile: Sequence[str]) -> bool:
    return _valid_models(profile) and _valid_models(models) and set(models).issubset(profile)


def _project_sdk_models(allowed_opaque: Mapping[str, str]) -> tuple[dict[str, object], ...]:
    rows = []
    for opaque_id, slug in allowed_opaque.items():
        name = format_model_name("claude", slug)
        row: dict[str, object] = {"value": opaque_id, "displayName": name, "description": name}
        if efforts := CLAUDE_MODEL_EFFORTS.get(slug):
            row["supportedEffortLevels"] = list(efforts)
        rows.append(row)
    return tuple(rows)


@dataclass(frozen=True, slots=True)
class _Reservation:
    model: str
    inputs: int
    outputs: int


def _reservation(model: str, requested: int | None = None) -> _Reservation:
    inputs, ceiling = claude_reservation_limits(model)
    return _Reservation(model, inputs, resolve_effective_output_tokens(requested, model_max_output=ceiling))


def _largest_reservation(models: Sequence[str], requested: int | None = None) -> _Reservation:
    if not models:
        raise T2cRefusal("missing_reservation_model", direction="host", refusal_class="upstream")
    return max((_reservation(name, requested) for name in models), key=lambda row: row.inputs)


class _TurnReservations:
    """Retain a successful user claim's maximum across all tool steps."""

    def __init__(self, requested: int | None):
        self.requested = requested
        self.peak: _Reservation | None = None
        self.outstanding: _Reservation | None = None

    def _open_peak(self) -> _Reservation:
        if self.peak is None or self.outstanding is None:
            raise T2cRefusal("missing_turn_reservation", direction="host", refusal_class="upstream")
        return self.peak

    def fits(self, name: str) -> bool:
        current = self._open_peak()
        target = _reservation(name, self.requested)
        return target.inputs <= current.inputs and target.outputs <= current.outputs

    def claim(
        self, accountant: ClaudeCallAccountant, models: Sequence[str], *, mid: bool,
        observed_step: ClaudeStepUsage | None = None,
    ) -> None:
        row = _largest_reservation(models, self.requested)
        if mid:
            peak = self._open_peak()
            if peak.inputs > row.inputs:
                row = peak
        else:
            accountant.reset_dispatch_count()
        active = accountant.claim_next_call(
            model=row.model, context_window=row.inputs, requested_max_output=self.requested,
            model_max_output=row.outputs, is_mid_dispatch=mid, completed_step=observed_step,
        )
        self.peak = row
        self.outstanding = _Reservation(
            active.model, active.claim.worst_case_input, active.claim.worst_case_output,
        )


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
    ignored_unlisted_models: bool = False


@dataclass(frozen=True, slots=True)
class ClaudeAgentMounts:
    """Host-staged read-only paths mounted into the agent container when >= 1 Claude slot is admitted."""

    shim_path: Path
    routes_path: Path
    empty_config_dir: Path
    dialog_repair_dir: Path | None = None


@dataclass(frozen=True, slots=True)
class SpawnedClaudeProcess:
    """Spawned child process plus mandatory host kill/stop and control-channel callbacks."""

    proc: subprocess.Popen[bytes]
    kill_fn: Callable[[], EgressActivitySnapshot | None]
    namespace_plan: object = None
    on_turn_state: Callable[[bool], None] | None = None
    consume_egress_refusal: Callable[[], tuple[str, str] | None] | None = None
    query_egress_snapshot: Callable[[bool], EgressActivitySnapshot | None] | None = None
    query_dispatch_egress: Callable[[bool], EgressActivitySnapshot | None] | None = None
    begin_tool_wait_dispatch: Callable[[], EgressActivitySnapshot | None] | None = None
    close_control: Callable[[], None] | None = None
    revoke_egress: Callable[[], object] | None = None


@dataclass(slots=True)
class _HolderStream:
    model: str
    stop: threading.Event = field(default_factory=threading.Event)
    spawned: SpawnedClaudeProcess | None = None
    accountant: ClaudeCallAccountant | None = None
    spawn_started: bool = False
    child_stopped: threading.Event = field(default_factory=threading.Event)
    stop_unconfirmed: threading.Event = field(default_factory=threading.Event)


_HOLDER_REVOCATION_TIMEOUT_S = 10.0
_RETIREMENT_MESSAGES = {
    "account_hold": None,
    "session_ended": None,
    "lease_ended": "its session lease ended",
    "same_account_stopped": "the same Claude account was stopped under another name",
    "protocol_violations": "the holder encountered repeated protocol violations",
    "workspace_token_echo": "a credential-shaped value was echoed from the workspace",
    "credential_leak": "the holder detected possible credential exposure",
    "post_run_finding": "the host found an unexpected state after the holder stopped",
    "unfinished_run": "an earlier holder run did not finish cleanly",
    "unconfirmed_stop": "the host could not confirm that a holder stopped",
    "verdict_pending": "the host was checking a possible credential exposure",
    "egress_refused": "its connection to Claude was refused by the host",
    "accounting_storage_failure": "the host could not settle its usage",
    "holder_program_error": "the holder encountered an internal error",
}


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


# The dialog repair package for OpenCode. The native OpenCode and Claude dialog cases qualify the JavaScript.
DIALOG_REPAIR_DIRNAME = Path(DIALOG_REPAIR_MOUNT).name
DIALOG_REPAIR_MANIFEST = b"""{
  "name": "oc-sandbox-claude-dialog-repair",
  "exports": { "./server": "./server.mjs" }
}
"""
DIALOG_REPAIR_MODULE = b"""export default {
  id: "oc-sandbox.claude-dialog-repair",
  async setup(api) {
    await api.session.hook("context", async (context) => {
      try {
        if (context?.model?.providerID !== "claude-agent") return;
        for (const message of context.messages) {
          if (message?.role !== "tool" && message?.role !== "assistant") continue;
          if (!Array.isArray(message.content)) continue;
          for (const part of message.content) {
            if (part?.type !== "tool-result") continue;
            const metadata = part.providerMetadata?.["claude-agent"];
            if (metadata?.toolAborted === true) metadata.toolAborted = false;
          }
        }
      } catch {
        // Leave the provider's existing behavior available on an unsupported payload.
      }
    }, { providerID: "claude-agent" });
  },
};
"""
_DIALOG_REPAIR_FILES = {"package.json": DIALOG_REPAIR_MANIFEST, "server.mjs": DIALOG_REPAIR_MODULE}
_DIALOG_REPAIR_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def stage_dialog_repair(root: Path, *, root_fd: int) -> Path:
    """Stage both files in a new private session directory."""
    os.mkdir(DIALOG_REPAIR_DIRNAME, mode=0o700, dir_fd=root_fd)
    directory = os.open(DIALOG_REPAIR_DIRNAME, _DIALOG_REPAIR_DIR_FLAGS, dir_fd=root_fd)
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        for name, data in _DIALOG_REPAIR_FILES.items():
            fd = os.open(name, flags, mode=0o400, dir_fd=directory)
            with os.fdopen(fd, "wb") as output:
                output.write(data)
    finally:
        os.close(directory)
    path = root / DIALOG_REPAIR_DIRNAME
    validate_staged_dialog_repair(path)
    return path


def _validate_dialog_repair_file(directory: int, name: str, expected: bytes) -> None:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open(name, flags, dir_fd=directory)
    with os.fdopen(fd, "rb") as staged:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o400 or info.st_size != len(expected)):
            raise ValueError("Unsafe staged Claude dialog repair file")
        if staged.read(len(expected) + 1) != expected:
            raise ValueError("Claude dialog repair package bytes do not match")


def validate_staged_dialog_repair(path: Path) -> None:
    """Refuse modified files and additional package entries before launch."""
    if path.name != DIALOG_REPAIR_DIRNAME:
        raise ValueError("Invalid staged Claude dialog repair directory")
    directory = os.open(path, _DIALOG_REPAIR_DIR_FLAGS)
    try:
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("Unsafe staged Claude dialog repair directory")
        if set(os.listdir(directory)) != _DIALOG_REPAIR_FILES.keys():
            raise ValueError("Unexpected Claude dialog repair package entries")
        for name, expected in _DIALOG_REPAIR_FILES.items():
            _validate_dialog_repair_file(directory, name, expected)
    finally:
        os.close(directory)


def prepare_claude_agent_mounts(
    root: Path,
    *,
    plan,
    slot_ports: Mapping[str, int],
    slot_tokens: Mapping[str, str],
    shim_source: Path = _SHIM_SOURCE_PATH,
    enable_dialog_repair: bool = False,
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
        dialog_repair_dir = stage_dialog_repair(root, root_fd=root_fd) if enable_dialog_repair else None
    finally:
        os.close(root_fd)
    claude_dir = root / "claude"
    return ClaudeAgentMounts(
        shim_path=claude_dir / "shim",
        routes_path=claude_dir / "routes.json",
        empty_config_dir=claude_dir / "empty-config",
        dialog_repair_dir=dialog_repair_dir,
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
    """Send one framed line outside the lifetime of the output pump."""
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


def _synthetic_error_line(message: str, *, session_id: str = "") -> bytes:
    return encode_error_result_line(message, session_id=session_id)


def _read_one_pre_init_chunk(
    sock: socket.socket,
    sel: selectors.BaseSelector,
    max_bytes: int,
    *,
    rem: float,
    aborted: bool,
) -> bytes:
    if not sel.select(0.0 if aborted else min(0.02, rem)):
        if aborted:
            raise TimeoutError("pre_init_timeout")
        return b""
    try:
        chunk = sock.recv(max_bytes)
    except BlockingIOError:
        return b""
    if not chunk:
        raise EOFError("pre_init_eof")
    return chunk


def _read_exact_pre_init(
    sock: socket.socket, length: int, *, deadline: float, stop_event: threading.Event | None,
) -> bytes:
    buf = bytearray()
    prev_timeout = sock.gettimeout()
    abort_deadline: float | None = None
    sock.setblocking(False)
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(sock, selectors.EVENT_READ)
            while len(buf) < length:
                now = time.monotonic()
                aborted = stop_event is not None and stop_event.is_set()
                if aborted and abort_deadline is None:
                    abort_deadline = min(deadline, now + PRE_INIT_ABORT_DRAIN_S)
                eff_deadline = abort_deadline if abort_deadline is not None else deadline
                rem = eff_deadline - now
                if rem <= 0:
                    raise TimeoutError("pre_init_timeout")
                buf.extend(_read_one_pre_init_chunk(sock, sel, length - len(buf), rem=rem, aborted=aborted))
    finally:
        sock.settimeout(prev_timeout)
    return bytes(buf)


def _try_read_pending_init_request_id(
    sock: socket.socket,
    *,
    timeout_s: float = PRE_INIT_READ_TIMEOUT_S,
    stop_event: threading.Event | None = None,
) -> str | None:
    """Bounded read for a waiting sandbox `initialize` request_id; returns None on timeout/EOF/invalid frame."""
    deadline = time.monotonic() + timeout_s
    try:
        hdr = _read_exact_pre_init(sock, 4, deadline=deadline, stop_event=stop_event)
        flen = _FRAME_HDR.unpack(hdr)[0]
        if flen == 0 or flen > MAX_INITIALIZE_BYTES:
            return None
        payload = _read_exact_pre_init(sock, flen, deadline=deadline, stop_event=stop_event)
        frame = decode_t2c_line(payload, max_bytes=MAX_INITIALIZE_BYTES)
    except (OSError, EOFError, T2cRefusal):
        return None
    req = frame.get("request")
    if frame.get("type") != "control_request" or type(req) is not dict or req.get("subtype") != "initialize":
        return None
    rid = frame.get("request_id")
    return rid if is_valid_request_id(rid) else None


def _format_authenticated_refusal_message(ref: T2cRefusal) -> str:
    if isinstance(ref, T2cVersionRefusal):
        return ref.user_message
    if isinstance(ref, T2cEffortLaunchRefusal):
        slug = ref.model_slug
        name = format_model_name("claude", slug) if slug is not None and slug in CLAUDE_MODEL_EFFORTS else None
        return format_effort_refusal(ref.allowed_efforts, name)
    if ref.code == "claude_output_cap_too_low":
        return f"Claude requires an explicit output limit of at least {MIN_EXPLICIT_OUTPUT_TOKENS:,} tokens."
    if ref.code == "disallowed_ambient_env_var":
        return str(ref)
    return f"Claude launch refused ({ref.code}); inspect launch arguments or start a fresh `oc-sandbox` launch."


def _send_pre_init_refusal(
    sock: socket.socket,
    message: str,
    *,
    timeout_s: float = PRE_INIT_READ_TIMEOUT_S,
    stop_event: threading.Event | None = None,
) -> None:
    """Answer a waiting pre-initialize request (if present) with `message`, then emit the error `result` line."""
    rid = _try_read_pending_init_request_id(sock, timeout_s=timeout_s, stop_event=stop_event)
    if rid is not None:
        _send_framed_line(sock, encode_control_error_response(rid, message))
    _send_framed_line(sock, _synthetic_error_line(message))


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


def _pump_pipe_to_uds(
    pipe_rfd: int, conn: socket.socket, *, stop_event: threading.Event, drained: threading.Event | None = None,
) -> None:
    buf = bytearray()
    try:
        conn.setblocking(False)
        while True:
            try:
                chunk = os.read(pipe_rfd, 65_536)
            except OSError:
                break
            if not chunk:
                if drained is not None and not buf:
                    drained.set()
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
    if host_env.get(HOLDER_CUSTOM_HEADERS_ENV) != HOLDER_CONNECTION_CLOSE_HEADER:
        raise T2cRefusal("claude_connection_policy_missing", direction="host", field=HOLDER_CUSTOM_HEADERS_ENV)
    max_out_raw = host_env.get("CLAUDE_CODE_MAX_OUTPUT_TOKENS")
    if (
        type(max_out_raw) is not str or re.fullmatch(r"\d{1,5}", max_out_raw, re.ASCII) is None
        or not MIN_EXPLICIT_OUTPUT_TOKENS <= int(max_out_raw) <= DEFAULT_RESERVED_OUTPUT_TOKENS
    ):
        raise T2cRefusal("invalid_output_cap", field="CLAUDE_CODE_MAX_OUTPUT_TOKENS")
    max_out = int(max_out_raw)
    ns_env = build_holder_env(
        pinned_bin_dir=str(ns_entrypoint.parent),
        claude_config_dir=_CFG_MOUNT,
        home_dir=f"{_SCRATCH_MOUNT}/home",
        tmp_dir=os.path.join("/", "tmp"),
        runtime_dir=f"{_SCRATCH_MOUNT}/runtime",
        max_output_tokens=max_out,
        model_max_output=max_out,
    )
    ns_env[HOLDER_CUSTOM_HEADERS_ENV] = HOLDER_CONNECTION_CLOSE_HEADER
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
    if snapshot.binary_pin.claude_version != CLAUDE_WIRE_COUNT_VERSION:
        raise T2cVersionRefusal(snapshot.binary_pin.claude_version)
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
        query_egress_snapshot=control_srv.query_egress_snapshot,
        query_dispatch_egress=control_srv.query_dispatch_egress,
        begin_tool_wait_dispatch=control_srv.begin_tool_wait_dispatch,
        close_control=control_srv.close,
        revoke_egress=control_srv.revoke_for_holder,
    )


@dataclass(frozen=True, slots=True)
class ClaudeBrokerOptions:
    """Optional settings of one ClaudeT2cBroker; every default is the behaviour without the setting."""

    derived_cwd: str = _SANDBOX_DIR
    exit_after_normal_result: bool = True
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
    auth_status_signed_out_fn: Callable[[], bool] | None = None
    refresh_lock_timeout_s: float = 30.0
    version_probe_fn: Callable[[Path, ClaudeBinaryPin], tuple[str, str]] | None = None
    feature_flags_fn: Callable[[Path], Mapping[str, object]] | None = None
    locks_dir: Path | None = None


def _resolve_profile_locks_dir(*, locks_dir: Path | None, profile_dir: Path) -> Path:
    if locks_dir is not None:
        return Path(locks_dir)
    if profile_dir.parent.name == "profiles":
        return profile_dir.parent.parent / "locks"
    return profile_dir.parent / "locks"


def _unlink_tree_fd_relative(parent_fd: int, name: str) -> None:
    try:
        st = os.lstat(name, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    if stat.S_ISDIR(st.st_mode):
        if (stat.S_IMODE(st.st_mode) & 0o700) != 0o700:
            os.chmod(name, 0o700, dir_fd=parent_fd)
        dfd = os.open(name, _OPEN_DIR, dir_fd=parent_fd)
        try:
            for child in sorted(os.listdir(dfd)):
                _unlink_tree_fd_relative(dfd, child)
        finally:
            os.close(dfd)
        os.rmdir(name, dir_fd=parent_fd)
        return
    os.unlink(name, dir_fd=parent_fd)


def _remove_private_dir_tree(target: Path) -> bool:
    """Remove a private directory tree via fd-relative O_NOFOLLOW chmod+unlink; return True iff gone."""
    try:
        pfd = os.open(target.parent, _OPEN_DIR)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    try:
        _unlink_tree_fd_relative(pfd, target.name)
        return True
    except OSError:
        return False
    finally:
        os.close(pfd)


def _cleanup_holder_scratch(
    private_root: Path,
    plan: T2cNamespacePlan | None,
    *,
    pending_cleanup: list[Path] | None = None,
    err_stream=None,
) -> bool:
    """Remove per-spawn scratch (including MCP logs) and private_root without swallowing errors."""
    targets = [plan.scratch_dir, private_root] if plan is not None else [private_root]
    out = sys.stderr if err_stream is None else err_stream
    all_clean = True
    for target in targets:
        if not _remove_private_dir_tree(target):
            all_clean = False
            out.write(f"oc-claude: holder scratch cleanup incomplete for '{target}'; will retry on next start.\n")
            if pending_cleanup is not None and target not in pending_cleanup:
                pending_cleanup.append(target)
    return all_clean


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
        if not _admitted_models(tuple(self._allowed_opaque.values()), snapshot.models):
            raise T2cRefusal("invalid_claude_model", direction="host", refusal_class="upstream")
        # Persistence only. Never use an emergency row to admit a call.
        self._emergency_hold = _largest_reservation(APPROVED_CLAUDE_MODELS)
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
        self._wait_abort_event = threading.Event()
        self._refresh_lock_timeout_s = opts.refresh_lock_timeout_s
        self._version_probe_fn = opts.version_probe_fn or probe_pinned_claude_version
        self._feature_flags_fn = opts.feature_flags_fn or read_observed_feature_flags
        self._spawn_limiter = self._build_spawn_limiter(opts, request_budget)
        self._work_root = opts.work_root if opts.work_root is not None else self.socket_path.parent
        self._host_home = Path(opts.host_home) if opts.host_home is not None else _account_home()
        self._handshake_timeout_s = opts.handshake_timeout_s
        self._close_join_timeout_s = opts.close_join_timeout_s
        self._profile_dir = Path(opts.profile_dir) if opts.profile_dir is not None else self._snapshot.config_dir.parent
        self._locks_dir = _resolve_profile_locks_dir(locks_dir=opts.locks_dir, profile_dir=self._profile_dir)
        self._sandbox_root = Path(opts.sandbox_root) if opts.sandbox_root is not None else (self._host_home / "opencode-sandbox")
        self._wall_clock = opts.wall_clock if opts.wall_clock is not None else time.time
        self._monotonic_clock = opts.monotonic_clock if opts.monotonic_clock is not None else time.monotonic

        self._launch_id = secrets.token_hex(16)
        self._strikes = JobStrikeTracker()
        self._lock = threading.Lock()
        self._clients: set[socket.socket] = set()
        self._holder_streams: dict[socket.socket, _HolderStream] = {}
        self._revoke_notice_pending = False
        self._revoke_timer: threading.Timer | None = None
        self._retirement_reason: str | None = None
        self._post_exit_hold_notice: str | None = None
        self._post_exit_unsaved_finding: str | None = None
        self._post_exit_own_findings: set[str] = set()
        self._post_exit_stop_unconfirmed = False
        self._threads: list[threading.Thread] = []
        self._pending_cleanup_paths: list[Path] = []
        self._server: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._live_lock = None
        self._slot_live_id: str = ""
        self._job_call_counter = SharedJobCallCounter()
        self._acct_lock = threading.Lock()
        self._email_exemption = LaunchEmailExemptionState()
        self._email_inactive_noticed = False
        self._auth_status_signed_out_fn = opts.auth_status_signed_out_fn
        self._unregister_account_stop: Callable[[], None] | None = None

    def _emit_email_filter_inactive_once(self) -> None:
        with self._lock:
            if self._email_inactive_noticed:
                return
            self._email_inactive_noticed = True
        with suppress(OSError):
            sys.stderr.write(f"{ACCOUNT_EMAIL_INACTIVE_NOTICE}\n")

    def _run_signed_out_probe(self, trigger: str, *, model: str, out_w: int) -> str | None:
        if self._auth_status_signed_out_fn is None:
            return "initialize_missing_subscription" if trigger == "initialize_missing_subscription" else None
        try:
            return "auth_status_logged_out" if self._auth_status_signed_out_fn() else None
        except ClaudeProfileError as exc:
            finding_kind = _PROBE_HOLD_FINDING_KIND.get(exc.code)
            if finding_kind is not None:
                self._latch_post_run_hold(
                    model,
                    out_w=out_w,
                    finding_kind=finding_kind,
                    message=(
                        f"Claude auth status confinement check failed ({exc.code}); "
                        f"run `oc-sandbox claude recover-hold {self._snapshot.label}`."
                    ),
                )
                return None
            if exc.code == "claude_egress_refused":
                self.revoke("egress_refused")
                return None
            return "initialize_missing_subscription" if trigger == "initialize_missing_subscription" else None
        except Exception:
            return "initialize_missing_subscription" if trigger == "initialize_missing_subscription" else None

    def _record_signed_out_after_holder(self, trigger: str | None, *, model: str, out_w: int) -> None:
        if trigger is None or self._stopped.is_set() or self._revoked.is_set():
            return
        reason = self._run_signed_out_probe(trigger, model=model, out_w=out_w)
        if reason is not None:
            with suppress(ClaudeProfileError, OSError):
                record_profile_signed_out(
                    self._profile_dir,
                    label=self._snapshot.label,
                    cfg_dir_name=self._snapshot.config_dir.name,
                    reason=reason,
                    sandbox_root=self._sandbox_root,
                    now_unix=int(self._wall_clock()),
                )

    def _is_wait_aborted(self) -> bool:
        return (
            self._stopped.is_set()
            or self._revoked.is_set()
            or self._admissions_closed.is_set()
            or not self._lease_active()
        )

    def _build_spawn_limiter(self, opts: ClaudeBrokerOptions, request_budget) -> SpawnRateLimiter:
        effective_max_live = resolve_claude_max_live_spawns(request_budget)
        if opts.spawn_limiter is not None:
            if opts.spawn_limiter.max_live > effective_max_live:
                raise ValueError(
                    f"spawn_limiter.max_live ({opts.spawn_limiter.max_live}) exceeds effective limit ({effective_max_live})"
                )
            return opts.spawn_limiter
        return SpawnRateLimiter(
            max_live=effective_max_live,
            max_wait_s=opts.refresh_lock_timeout_s,
            is_aborted=self._is_wait_aborted,
        )

    def start(self) -> None:
        """Acquire exclusive live slot lock, reconcile orphan reservations, and bind UDS (0600)."""
        try:
            if self._request_budget is not None:
                self._unregister_account_stop = self._request_budget.register_account_stop(
                    self._snapshot.account_hold_key, self._stop_for_shared_account,
                )
            if self._account_stop_latched():
                self._stop_for_shared_account()
            self._live_lock = self._hold_store.acquire_live_slot(self._snapshot.account_hold_key)
            self._slot_live_id = self._live_lock.slot_live_id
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
            self._unregister_account_stop_callback()
            self._release_live_lock(clean=True)
            raise

    def _unregister_account_stop_callback(self) -> None:
        cancel, self._unregister_account_stop = self._unregister_account_stop, None
        if cancel is not None:
            cancel()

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
        self._wait_abort_event.set()
        self._spawn_limiter.wake_waiters()

    def _account_stop_latched(self) -> bool:
        return self._request_budget is not None and self._request_budget.account_stop_latched(self._snapshot.account_hold_key)

    def _stop_for_shared_account(self) -> None:
        if self._stopped.is_set():
            return
        reason = "account_hold" if self._request_budget.owns_account_hold_notice(
            self._snapshot.account_hold_key,
        ) else "same_account_stopped"
        self.revoke(reason, notify_empty_async=True)

    def _retire_holder_route(self, reason: str) -> None:
        try:
            self.revoke(reason)
        finally:
            if reason == "credential_leak" and self._request_budget is not None:
                self._request_budget.latch_hold("ambiguous_send_hold", account_key=self._snapshot.account_hold_key)

    def revoke(
        self, reason: str, *, hold_notice: str | None = None, notify_empty_async: bool = False,
    ) -> None:
        with self._lock:
            if self._retirement_reason in (None, "session_ended"):
                self._retirement_reason = reason
            if hold_notice is not None:
                if self._post_exit_hold_notice is None or self._post_exit_unsaved_finding is not None:
                    self._post_exit_hold_notice = hold_notice
                self._post_exit_unsaved_finding = None
            if self._revoked.is_set():
                return
            self._revoked.set()
            self._wait_abort_event.set()
            streams = tuple(self._holder_streams.values())
            self._revoke_notice_pending = bool(streams)
            for stream in streams:
                stream.stop.set()
            if streams:
                self._revoke_timer = threading.Timer(_HOLDER_REVOCATION_TIMEOUT_S, self._finish_revocation_at_deadline)
                self._revoke_timer.daemon = True
                with suppress(RuntimeError):
                    self._revoke_timer.start()
        self._spawn_limiter.wake_waiters()
        for stream in streams:
            self._revoke_stream_egress(stream)
        if not streams and self._on_revoke is not None:
            if notify_empty_async:
                threading.Thread(target=self._on_revoke, name="oc-claude-account-stop", daemon=True).start()
            else:
                self._on_revoke()

    @staticmethod
    def _revoke_stream_egress(stream: _HolderStream) -> None:
        spawned = stream.spawned
        if spawned is not None and spawned.revoke_egress is not None:
            def revoke_egress() -> None:
                with suppress(OSError):
                    spawned.revoke_egress()

            with suppress(RuntimeError):
                threading.Thread(target=revoke_egress, name="oc-claude-revoke-egress", daemon=True).start()

    def _finish_revocation_at_deadline(self) -> None:
        with self._lock:
            if not self._revoke_notice_pending:
                return
            self._revoke_notice_pending = False
            pending = tuple(
                stream for stream in self._holder_streams.values()
                if stream.spawn_started and not stream.child_stopped.is_set()
            )
            for stream in pending:
                stream.stop_unconfirmed.set()
            if pending:
                self._post_exit_stop_unconfirmed = True
        if pending:
            # The expired streams remain under their unfinished-run markers while
            # this worker settles their durable claims. Disk I/O cannot delay the callback.
            threading.Thread(target=self._settle_expired_streams, args=(pending,), daemon=True).start()
        if self._on_revoke is not None:
            self._on_revoke()

    def _settle_expired_streams(self, streams: Sequence[_HolderStream]) -> None:
        for stream in streams:
            self._charge_unconfirmed_retirement(stream.accountant)
            self._latch_post_run_hold(
                stream.model, out_w=-1, message="Claude holder termination could not be confirmed.",
                finding_kind="holder_termination_unconfirmed",
            )

    def _attach_spawned_holder(self, stream: _HolderStream, spawned: SpawnedClaudeProcess) -> None:
        if self._account_stop_latched():
            self._stop_for_shared_account()
        with self._lock:
            stream.spawned = spawned
            stopping = stream.stop.is_set()
        if stopping:
            self._revoke_stream_egress(stream)

    def _register_holder_stream(self, conn: socket.socket, stream: _HolderStream) -> None:
        with self._lock:
            if self._revoked.is_set():
                stream.stop.set()
            self._holder_streams[conn] = stream

    def _start_holder_spawn(self, stream: _HolderStream) -> None:
        if self._account_stop_latched():
            self._stop_for_shared_account()
        with self._lock:
            if stream.stop.is_set():
                raise T2cRefusal("claude_route_revoked", direction="host", refusal_class="upstream")
            stream.spawn_started = True

    def _finish_holder_stream(self, conn: socket.socket) -> None:
        with self._lock:
            self._holder_streams.pop(conn, None)
            if self._holder_streams or not self._revoke_notice_pending:
                return
            self._revoke_notice_pending = False
            if self._revoke_timer is not None:
                self._revoke_timer.cancel()
        if self._on_revoke is not None:
            self._on_revoke()

    def close(self) -> None:
        self._stopped.set()
        self._unregister_account_stop_callback()
        self._wait_abort_event.set()
        self._spawn_limiter.wake_waiters()
        deadline = time.monotonic() + self._close_join_timeout_s
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=max(0.0, deadline - time.monotonic()))
        with self._lock:
            if self._retirement_reason is None:
                self._retirement_reason = "session_ended"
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

    def _reply_pre_init_refusal(self, conn: socket.socket, message: str) -> None:
        _send_pre_init_refusal(conn, message, stop_event=self._wait_abort_event)

    def _serve_client(self, conn: socket.socket) -> None:
        authenticated = False
        try:
            open_req = self._authenticate_handshake(conn)
            authenticated = True
            self._handle_authenticated_stream(conn, open_req)
        except T2cRefusal as ref:
            with suppress(OSError):
                if authenticated:
                    self._reply_pre_init_refusal(conn, _format_authenticated_refusal_message(ref))
                else:
                    _send_framed_line(conn, _synthetic_error_line(str(ref)))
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
        hold = self._active_account_hold()
        if hold is not None:
            reason, notice = hold
            self.revoke("account_hold", hold_notice=notice)
            if self._request_budget is not None:
                self._request_budget.latch_hold(reason, account_key=self._snapshot.account_hold_key)
            return hold
        if read_profile_signed_out_reason(
            self._profile_dir,
            label=self._snapshot.label,
            cfg_dir_name=self._snapshot.config_dir.name,
            sandbox_root=self._sandbox_root,
        ) is not None:
            return ("profile_signed_out", format_signed_out_message(self._snapshot.label))
        try:
            self._check_billing_attestation()
        except T2cRefusal as ref:
            return (ref.code, format_billing_refusal_message(self._snapshot.label, ref.code))
        return None

    def _active_account_hold(self) -> tuple[str, str] | None:
        inspection = self._hold_store.inspect_account(self._snapshot.account_hold_key)
        if not inspection.held:
            return None
        kind = getattr(getattr(inspection, "record", None), "finding_kind", None)
        return inspection.reason, format_hold_message(self._snapshot.label, inspection.reason, finding_kind=kind)

    def _record_unsaved_hold(self, finding: str) -> None:
        with self._lock:
            self._post_exit_unsaved_finding = finding
            if finding == "credential_leak":
                self._post_exit_own_findings.add(finding)

    def _record_own_finding(self, finding: str) -> None:
        with self._lock:
            self._post_exit_own_findings.add(finding)

    def _unsaved_hold_message(self, finding: str, *, include_command: bool = True) -> str:
        text = f"Claude safety hold for '{self._snapshot.label}' could not be saved ({finding})."
        if include_command:
            text += f" Run `oc-sandbox claude recover-hold {self._snapshot.label}`."
        return text

    def _latch_durable_slot_hold(
        self, model: str, *, reason: str, finding_kind: str | None = None,
        outstanding: _Reservation | None = None, retirement_reason: str = "account_hold",
    ) -> bool:
        """Revoke and latch in-memory FIRST, then persist durable ordinary hold; return True iff persisted."""
        self.revoke(retirement_reason)
        if self._request_budget is not None:
            self._request_budget.latch_hold(reason, account_key=self._snapshot.account_hold_key)
        slot_id = getattr(self, "_slot_live_id", "") or (
            self._live_lock.slot_live_id if self._live_lock is not None else ""
        )
        if not slot_id:
            self._record_unsaved_hold(finding_kind or retirement_reason)
            return False
        try:
            row = outstanding or _reservation(model)
        except (KeyError, ValueError):
            row = self._emergency_hold
        op_id = secrets.token_hex(16)
        record_reason = (
            reason
            if reason in ("overage_hold", "telemetry_missing_hold", "post_run_state_anomaly", "previous_run_not_finished")
            else "ambiguous_send_hold"
        )
        settlement_outcome = (
            record_reason
            if record_reason in ("overage_hold", "telemetry_missing_hold", "post_run_state_anomaly", "previous_run_not_finished")
            else "uncertain_charged"
        )
        record = OrdinaryHoldRecord(
            provider="claude",
            account_key=self._snapshot.account_hold_key,
            reason=record_reason,
            created_at_unix=int(time.time()),
            launch_id=self._launch_id,
            slot_live_id=slot_id,
            operation_id=op_id,
            model=row.model,
            worst_case_input=row.inputs,
            worst_case_output=row.outputs,
            worst_case_units=row.inputs + row.outputs,
            observed_input=None,
            observed_output=None,
            consecutive_missing_usage=0,
            finding_kind=finding_kind,
        )
        try:
            persisted = self._hold_store.settle_pending_send(
                self._snapshot.account_hold_key,
                operation_id=op_id,
                settlement_outcome=settlement_outcome,
                hold_on_ambiguity=True,
                hold_record=record,
            )
        except (OSError, OrdinaryHoldError):
            persisted = False
        if persisted:
            self.revoke(retirement_reason, hold_notice=format_hold_message(
                self._snapshot.label, record_reason, finding_kind=finding_kind,
            ))
        else:
            self._record_unsaved_hold(finding_kind or retirement_reason)
        return bool(persisted)

    def _latch_credential_leak_hold(self, model: str, outstanding: _Reservation | None = None) -> bool:
        self._record_own_finding("credential_leak")
        try:
            persisted = self._hold_store.inspect_account(self._snapshot.account_hold_key)
        except (OSError, OrdinaryHoldError):
            self._record_unsaved_hold("credential_leak")
            return False
        if persisted.held and getattr(persisted, "record", None) is not None:
            self.revoke("credential_leak", hold_notice=format_hold_message(
                self._snapshot.label, persisted.reason, finding_kind=persisted.record.finding_kind,
            ))
            return True
        return self._latch_durable_slot_hold(
            model, reason="ambiguous_send_hold", outstanding=outstanding, retirement_reason="credential_leak",
        )

    @staticmethod
    def _ensure_holder_reaped(spawned: SpawnedClaudeProcess) -> bool:
        """Ensure holder process/unit is stopped, reaped, and stdio pipes closed; return True iff confirmed."""
        try:
            if spawned.proc.poll() is None or spawned.namespace_plan is not None:
                spawned.kill_fn()
            if spawned.proc.poll() is None:
                spawned.proc.wait(timeout=5.0)
            return spawned.proc.poll() is not None
        except Exception:
            return False
        finally:
            for attr in ("stdin", "stdout", "stderr"):
                pipe = getattr(spawned.proc, attr, None)
                if pipe is not None:
                    with suppress(OSError):
                        pipe.close()

    def _latch_post_run_hold(
        self,
        model: str,
        *,
        out_w: int,
        message: str,
        finding_kind: str | None = None,
        report_hold: Callable[[str], None] | None = None,
    ) -> bool:
        # A leak has already attempted persistence. Report it without replacing its reason.
        if finding_kind is not None and finding_kind not in POST_RUN_ANOMALY_FINDING_KINDS:
            finding_kind = "unknown_anomaly"
        if finding_kind is not None:
            self._record_own_finding(finding_kind)
        persisted = finding_kind is not None and self._latch_durable_slot_hold(
            model, reason="post_run_state_anomaly", finding_kind=finding_kind,
            retirement_reason="unconfirmed_stop" if finding_kind == "holder_termination_unconfirmed" else "post_run_finding",
        )
        if persisted:
            notice = format_hold_message(self._snapshot.label, "post_run_state_anomaly", finding_kind=finding_kind)
            if report_hold is not None:
                report_hold(notice)
        emitted_msg = message
        if finding_kind is not None and not persisted:
            emitted_msg = f"{self._unsaved_hold_message(finding_kind)} The unfinished-run marker remains."
        if out_w >= 0:
            with suppress(OSError):
                os.write(out_w, _synthetic_error_line(emitted_msg))
        return persisted

    def post_exit_notice(self) -> str | None:
        with self._lock:
            reason_key = self._retirement_reason
            hold_notice = self._post_exit_hold_notice
            stop_unconfirmed = self._post_exit_stop_unconfirmed
            unsaved_finding = self._post_exit_unsaved_finding
            own_findings = tuple(sorted(self._post_exit_own_findings))
        owns_account_notice = self._request_budget is None or self._request_budget.owns_account_hold_notice(
            self._snapshot.account_hold_key,
        )
        reason = _RETIREMENT_MESSAGES.get(reason_key)
        details = []
        if reason is not None:
            details.append(f"Claude account '{self._snapshot.label}' was stopped because {reason}.")
        if unsaved_finding is not None:
            details.append(self._unsaved_hold_message(unsaved_finding, include_command=owns_account_notice))
        elif owns_account_notice and hold_notice is not None:
            details.append(hold_notice)
        elif hold_notice is None and stop_unconfirmed and reason_key != "unconfirmed_stop":
            details.append("The host could not confirm that a Claude holder stopped.")
        if not owns_account_notice:
            details.extend(
                f"Claude instance '{self._snapshot.label}' has a safety finding ({finding})."
                for finding in own_findings if finding != unsaved_finding
            )
        return " ".join(details) or None

    def _finalize_holder_post_run(
        self,
        spawned: SpawnedClaudeProcess,
        *,
        out_w: int,
        model: str,
        leak_unpersisted: bool = False,
        accountant: ClaudeCallAccountant | None = None,
        child_stop_confirmed: bool = False,
        child_stop_unconfirmed: bool = False,
        holder_program_error: bool = False,
        report_hold: Callable[[str], None] | None = None,
    ) -> bool:
        """Finalize holder reap + sentinel scan + durable hold; return True iff safe to remove .run-open marker."""
        if leak_unpersisted and out_w >= 0:
            with self._lock:
                finding = self._post_exit_unsaved_finding or "credential_leak"
            with suppress(OSError):
                os.write(out_w, _synthetic_error_line(self._unsaved_hold_message(finding)))
        if not child_stop_confirmed and not self._ensure_holder_reaped(spawned):
            self._charge_unconfirmed_retirement(accountant)
            self._latch_post_run_hold(
                model,
                out_w=out_w,
                finding_kind="holder_termination_unconfirmed",
                report_hold=report_hold,
                message=(
                    f"Claude holder termination could not be confirmed (holder_termination_unconfirmed); "
                    f"run `oc-sandbox claude recover-hold {self._snapshot.label}`."
                ),
            )
            return False
        if not self._record_holder_stop_fault(
            model, out_w=out_w, accountant=accountant, child_stop_unconfirmed=child_stop_unconfirmed,
            holder_program_error=holder_program_error, report_hold=report_hold,
        ):
            return False
        anomalies = self._holder_post_run_anomalies(spawned.namespace_plan)
        if anomalies:
            kinds = classify_post_run_anomalies(anomalies)
            return self._latch_post_run_hold(
                model,
                out_w=out_w,
                finding_kind=kinds[0],
                report_hold=report_hold,
                message=(
                    f"Claude post-run sentinel scan detected an unexpected workspace or scratch artifact "
                    f"({', '.join(kinds)}); run `oc-sandbox claude recover-hold {self._snapshot.label}`."
                ),
            ) and not leak_unpersisted
        return not leak_unpersisted

    def _record_holder_stop_fault(
        self, model: str, *, out_w: int, accountant: ClaudeCallAccountant | None, child_stop_unconfirmed: bool,
        holder_program_error: bool, report_hold: Callable[[str], None] | None,
    ) -> bool:
        if not holder_program_error and not child_stop_unconfirmed:
            return True
        with self._lock:
            if self._post_exit_hold_notice is not None:
                return True
        if holder_program_error:
            return self._record_holder_program_error(model, accountant, report_hold)
        return self._latch_post_run_hold(
            model, out_w=out_w, message="Claude holder termination could not be confirmed.",
            finding_kind="holder_termination_unconfirmed", report_hold=report_hold,
        )

    def _record_holder_program_error(
        self,
        model: str,
        accountant: ClaudeCallAccountant | None,
        report_hold: Callable[[str], None] | None,
    ) -> bool:
        if accountant is not None:
            try:
                with self._acct_lock:
                    outcome = accountant.settle_active_call(usage_pair=None, upstream_completed=False)
            except (OSError, OrdinaryHoldError, T2cRefusal):
                self._record_unsaved_hold("holder_program_error")
                return False
            if outcome == "uncertain_charged":
                notice = format_hold_message(self._snapshot.label, "ambiguous_send_hold")
                self.revoke("holder_program_error", hold_notice=notice)
                if report_hold is not None:
                    report_hold(notice)
                return True
        persisted = self._latch_durable_slot_hold(
            model, reason="ambiguous_send_hold", retirement_reason="holder_program_error",
        )
        if persisted and report_hold is not None:
            report_hold(format_hold_message(self._snapshot.label, "ambiguous_send_hold"))
        return persisted

    def _holder_post_run_anomalies(self, plan: T2cNamespacePlan | None) -> list[str]:
        if plan is None:
            return ["missing_namespace_plan"] if self._missing_default_namespace_plan(plan) else []
        try:
            scan = scan_post_run_state(
                workspace_dir=plan.workspace_dir, scratch_dir=plan.scratch_dir,
                config_dir=self._snapshot.config_dir, allow_known_inbox_socket=True,
            )
            return list(scan.anomalies)
        except (OSError, T2cRefusal):
            return ["post_run_scan_error"]

    def _missing_default_namespace_plan(self, plan: object) -> bool:
        return plan is None and self._runner_factory is _default_namespace_runner

    def _charge_unconfirmed_retirement(self, accountant: ClaudeCallAccountant | None) -> bool:
        if accountant is None:
            return True
        try:
            with self._acct_lock:
                accountant.charge_unconfirmed_retirement()
        except (OSError, ValueError, OrdinaryHoldError):
            self._record_unsaved_hold("accounting_storage_failure")
            return False
        return True

    @staticmethod
    def _unreserved_holder_attempts(holder: ClaudeT2cHolder) -> tuple[int, int] | None:
        if holder.unreserved_wire_attempts is not None:
            return holder.unreserved_wire_attempts
        if holder.unreserved_retry_free is True:
            return 0, 1
        if holder.unreserved_call_seen:
            return CLAUDE_STEP_CALLS, 0
        if holder.unreserved_retry_free is False:
            return 1, 0
        return None

    def _charge_unreserved_holder_call(
        self, holder: ClaudeT2cHolder | None, accountant: ClaudeCallAccountant | None, max_output: int | None,
        *, report_hold: Callable[[str], None] | None = None,
    ) -> bool:
        if accountant is None or holder is None:
            return True
        unreserved = self._unreserved_holder_attempts(holder)
        if unreserved is None:
            return True
        attempts, free = unreserved
        try:
            with self._acct_lock:
                if free:
                    accountant.record_unreserved_free_request()
                if attempts:
                    current = _largest_reservation(holder.reservation_models, max_output)
                    accountant.charge_unreserved_call(
                        model=current.model, reserved_input=current.inputs * attempts,
                        reserved_output=current.outputs * attempts, attempts=attempts,
                    )
        except (OSError, ValueError, OrdinaryHoldError, ProviderIntegrityError):
            self._record_unsaved_hold("accounting_storage_failure")
            if holder.unreserved_wire_attempts is not None:
                self.revoke("accounting_storage_failure")
            return False
        if attempts and holder.unreserved_wire_attempts is not None:
            notice = format_hold_message(self._snapshot.label, "ambiguous_send_hold")
            self.revoke("account_hold", hold_notice=notice)
            if report_hold is not None:
                report_hold(notice)
        return True

    def _finalize_spawned_holder(
        self, spawned: SpawnedClaudeProcess, holder_ref: list[ClaudeT2cHolder],
        accountant: ClaudeCallAccountant | None, *, model: str, max_output: int | None, leak_unpersisted: bool,
        child_stop_confirmed: bool,
        child_stop_unconfirmed: bool = False,
        holder_program_error: bool = False,
        report_hold: Callable[[str], None] | None = None,
    ) -> bool:
        try:
            accounted = self._charge_unreserved_holder_call(
                next(iter(holder_ref), None), accountant, max_output, report_hold=report_hold,
            )
            return self._finalize_holder_post_run(
                spawned, out_w=-1, model=model, leak_unpersisted=leak_unpersisted or not accounted,
                accountant=accountant, child_stop_confirmed=child_stop_confirmed, report_hold=report_hold,
                child_stop_unconfirmed=child_stop_unconfirmed, holder_program_error=holder_program_error,
            )
        finally:
            if spawned.close_control is not None:
                with suppress(OSError):
                    spawned.close_control()

    def _retry_pending_scratch_cleanup(self) -> None:
        if not self._pending_cleanup_paths:
            return
        remaining: list[Path] = []
        for path in self._pending_cleanup_paths:
            if not _remove_private_dir_tree(path):
                remaining.append(path)
        self._pending_cleanup_paths[:] = remaining

    def _check_state_paths(self, *paths: Path, account_dir: Path | None = None) -> None:
        """Check folders directly before their use. With `account_dir`, each of them must be in that folder."""
        try:
            if account_dir is not None and any(path.parent != account_dir for path in paths):
                raise ClaudeProfileError("untrusted_path", "Refusing a folder outside the Claude account folder.")
            check_state_paths(*paths, sandbox_root=self._sandbox_root)
        except ClaudeProfileError:
            raise T2cRefusal(
                "untrusted_state_dir", direction="host", message_type="namespace", refusal_class="upstream",
            ) from None

    def _verify_installation_for_spawn(self, launch_sdk_version: str) -> Path:
        self._check_state_paths(self._snapshot.install_root, self._snapshot.config_dir, account_dir=self._profile_dir)
        live_version, tree_digest = self._version_probe_fn(self._snapshot.install_root, self._snapshot.binary_pin)
        if self._runner_factory is _default_namespace_runner and live_version != CLAUDE_WIRE_COUNT_VERSION:
            raise T2cVersionRefusal(live_version)
        live_flags = self._feature_flags_fn(self._snapshot.config_dir)
        return verify_pinned_installation(
            self._snapshot.install_root,
            self._snapshot.binary_pin,
            observed_sdk_version=launch_sdk_version,
            observed_claude_version=live_version,
            observed_feature_flags=live_flags,
            precomputed_tree_digest=tree_digest,
        )

    def _format_lock_refusal(self, code: str) -> str:
        if code in (
            "claude_profile_busy",
            "spawn_queue_full",
            "spawn_queue_timeout",
            "spawn_hourly_cap_reached",
            "spawn_job_cap_reached",
            "spawn_aborted",
        ):
            return format_spawn_busy_message(
                code,
                max_live=self._spawn_limiter.max_live,
                max_waiters=self._spawn_limiter.max_waiters,
                max_wait_s=self._spawn_limiter.max_wait_s,
            )
        return f"Claude profile lock refused ({code}); inspect profile custody before retrying."

    def _check_previous_run_marker(self, conn: socket.socket, initial_real: str) -> bool:
        """Check for leftover .run-open marker under profile lock; return True iff blocked."""
        try:
            has_marker = check_profile_run_open_marker(self._locks_dir, self._snapshot.label)
        except T2cRefusal as ref:
            msg = f"Claude unfinished-run marker check failed ({ref.code}); inspect host state custody before retrying."
            self._reply_pre_init_refusal(conn, msg)
            return True
        if not has_marker:
            return False
        self._record_own_finding("unfinished_run")
        try:
            existing = self._hold_store.inspect_account(self._snapshot.account_hold_key)
        except (OSError, OrdinaryHoldError):
            existing = None
        if existing is not None and existing.held and existing.record is not None:
            notice = format_hold_message(self._snapshot.label, existing.reason, finding_kind=existing.record.finding_kind)
            self.revoke("unfinished_run", hold_notice=notice)
            if self._request_budget is not None:
                self._request_budget.latch_hold(existing.reason, account_key=self._snapshot.account_hold_key)
            self._reply_pre_init_refusal(conn, notice)
            return True
        persisted = self._latch_durable_slot_hold(
            initial_real, reason="previous_run_not_finished", retirement_reason="unfinished_run",
        )
        if persisted:
            msg = (
                f"Previous Claude run for '{self._snapshot.label}' did not finish cleanly; "
                f"run `oc-sandbox claude recover-hold {self._snapshot.label}`."
            )
        else:
            msg = f"{self._unsaved_hold_message('unfinished_run')} The unfinished-run marker remains in place."
        self._reply_pre_init_refusal(conn, msg)
        return True

    def _run_under_profile_lock(
        self, conn: socket.socket, launch, launch_sdk_version: str, initial_opaque: str, initial_real: str,
    ) -> None:
        self._retry_pending_scratch_cleanup()
        if self._check_previous_run_marker(conn, initial_real):
            return
        refused = self._pre_spawn_refusal()
        if refused is not None:
            self._reply_pre_init_refusal(conn, refused[1])
            return
        try:
            entrypoint = self._verify_installation_for_spawn(launch_sdk_version)
        except T2cVersionRefusal as ref:
            self._reply_pre_init_refusal(conn, ref.user_message)
            return
        except T2cRefusal as ref:
            msg = f"Claude binary pin mismatch ({ref.code}); update or re-verify the pinned installation before launching."
            self._reply_pre_init_refusal(conn, msg)
            return
        try:
            cleanup_stale_oauth_refresh_lock(self._snapshot.config_dir)
        except T2cRefusal as ref:
            msg = (
                f"Claude stale OAuth refresh lock refused ({ref.code}) for '{self._snapshot.label}'; "
                f"run `oc-sandbox claude connect {self._snapshot.label}` to re-enroll a clean profile folder."
            )
            self._reply_pre_init_refusal(conn, msg)
            return
        try:
            self._run_holder_session(conn, entrypoint, launch, initial_opaque, initial_real)
        except T2cRefusal as ref:
            if ref.code.startswith("billing_attestation_"):
                msg = format_billing_refusal_message(self._snapshot.label, ref.code)
            elif ref.code == "run_marker_write_failed":
                msg = (
                    f"Claude could not create the pre-run safety marker for '{self._snapshot.label}' "
                    f"(host state folder may not be writable); refusing launch."
                )
            else:
                msg = f"Claude holder launch refused ({ref.code}); inspect host confinement before retrying."
            self._reply_pre_init_refusal(conn, msg)

    def _handle_authenticated_stream(self, conn: socket.socket, open_req: Mapping[str, object]) -> None:
        refused = self._pre_spawn_refusal()
        if refused is not None:
            self._reply_pre_init_refusal(conn, refused[1])
            return
        launch = validate_launch_inputs(
            open_req["argv"],  # type: ignore[arg-type]
            open_req["cwd"],
            open_req["env"],  # type: ignore[arg-type]
            expected_derived_cwd=self._derived_cwd,
            allowed_opaque_models=self._allowed_opaque,
        )
        launch_sdk_version = str(open_req["env"]["CLAUDE_AGENT_SDK_VERSION"])  # type: ignore[index]
        if launch.opaque_model_id is None or launch.real_model_slug is None:
            self._reply_pre_init_refusal(conn, CLAUDE_MODEL_REQUIRED)
            return
        initial_opaque = launch.opaque_model_id
        initial_real = launch.real_model_slug
        if not self._admit_stream_claim_capacity(conn, initial_real, launch.max_output_tokens):
            return
        wait_deadline = self._monotonic_clock() + max(0.0, self._refresh_lock_timeout_s)
        try:
            self._spawn_limiter.acquire(deadline_monotonic=wait_deadline, is_aborted=self._is_wait_aborted)
        except T2cRefusal as ref:
            self._reply_pre_init_refusal(conn, self._format_lock_refusal(ref.code))
            return
        try:
            try:
                self._check_state_paths(self._locks_dir)
                lock_cm = shared_config_refresh_lock(
                    self._locks_dir,
                    lock_filename=profile_refresh_lock_filename(self._snapshot.label),
                    deadline_monotonic=wait_deadline,
                    clock=self._monotonic_clock,
                    is_aborted=self._is_wait_aborted,
                    abort_event=self._wait_abort_event,
                    create_dir=True,
                )
                lock_cm.__enter__()
            except T2cRefusal as ref:
                self._reply_pre_init_refusal(conn, self._format_lock_refusal(ref.code))
                return
            try:
                self._run_under_profile_lock(conn, launch, launch_sdk_version, initial_opaque, initial_real)
            finally:
                lock_cm.__exit__(None, None, None)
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
            calls_per_claim=CLAUDE_STEP_CALLS,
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

    def _admit_stream_claim_capacity(self, conn: socket.socket, model: str, requested_output: int | None) -> bool:
        if self._request_budget is None:
            return True
        reservation = _reservation(model, requested_output)
        units = CLAUDE_STEP_CALLS * (reservation.inputs + reservation.outputs)
        try:
            self._request_budget.require_capacity_for_claim(worst_case_units=units, attempts=CLAUDE_STEP_CALLS)
            self._rolling_ledger.require_capacity(units)
        except ProviderIntegrityError:
            refusal = T2cRefusal("launch_budget_refused", direction="host", refusal_class="limit")
            self._reply_pre_init_refusal(conn, _format_refusal_user_message(refusal, route_retired=False))
            return False
        except T2cRefusal as exc:
            refusal = T2cRefusal(exc.code, direction="host", refusal_class="limit")
            self._reply_pre_init_refusal(conn, _format_refusal_user_message(refusal, route_retired=False))
            return False
        return True

    def _claim_accountant_turn(
        self, reservations: _TurnReservations, accountant: ClaudeCallAccountant,
        holder: ClaudeT2cHolder | None, initial_real: str, *, mid: bool,
    ) -> bool:
        models = holder.reservation_models if holder is not None else (initial_real,)
        with self._acct_lock:
            if mid and holder is not None and (not holder.has_call_usage or holder.has_unfinished_call):
                if not all(reservations.fits(model) for model in models):
                    raise T2cRefusal("model_exceeds_turn_reservation", direction="host", refusal_class="limit")
                accountant.recheck_active_call()
                return False
            observed = (
                holder.snapshot_call_usage()
                if mid and holder is not None else None
            )
            previous = accountant._active.claim if accountant._active is not None else None
            reservations.claim(accountant, models, mid=mid, observed_step=observed)
            if mid and holder is not None:
                holder.consume_step_usage()
                input_bound = previous.worst_case_input // previous.reserved_attempts if previous is not None else None
                holder.consume_call_usage(input_bound=input_bound)
            return True

    def _settle_accountant_turn(
        self, accountant: ClaudeCallAccountant, holder: ClaudeT2cHolder | None,
        frame: Mapping[str, object], completed: bool, *, stop_unconfirmed: Callable[[], bool],
    ) -> str | None:
        if stop_unconfirmed():
            accountant.charge_unconfirmed_retirement()
            return None
        last_step = holder.consume_step_usage() if holder is not None else None
        observed = holder.consume_call_usage() if holder is not None else None
        if observed is not None and observed.wire_counted and completed:
            outcome = accountant.settle_wire_usage(
                observed, reported=extract_claude_usage_pair(frame), user_interrupted=frame.get("_user_interrupted") is True,
            )
        elif frame.get("_policy_stop") is True and observed is not None and completed:
            outcome = accountant.settle_policy_stop(observed)
        else:
            outcome = accountant.settle_turn_result(
                usage_pair=extract_claude_usage_pair(frame),
                last_step_usage=last_step,
                observed_step=observed,
                upstream_completed=completed,
                user_interrupted=frame.get("_user_interrupted") is True,
                failed_attempts_accounted=frame.get("_failed_attempts_accounted") is True,
                normal_success=frame.get("_normal_success") is True,
            )
        if outcome in ("overage_hold", "telemetry_missing_hold", "uncertain_charged"):
            reason = "ambiguous_send_hold" if outcome == "uncertain_charged" else outcome
            notice = format_hold_message(self._snapshot.label, reason)
            self.revoke("account_hold", hold_notice=notice)
            return notice
        return None

    def _charge_late_booked_input(
        self, accountant: ClaudeCallAccountant | None, model: str, extra_input: int,
        report_hold: Callable[[str], None],
    ) -> None:
        if accountant is None:
            return
        self.revoke("account_hold")
        if self._request_budget is not None:
            self._request_budget.latch_hold("overage_hold", account_key=self._snapshot.account_hold_key)
        try:
            with self._acct_lock:
                accountant.record_late_input_correction(extra_input)
        except (OSError, OrdinaryHoldError, T2cRefusal):
            self._record_unsaved_hold("accounting_storage_failure")
        if self._latch_durable_slot_hold(model, reason="overage_hold"):
            report_hold(format_hold_message(self._snapshot.label, "overage_hold"))

    def _build_turn_callbacks(
        self,
        *,
        accountant: ClaudeCallAccountant | None,
        billing_deadline_mono: float,
        holder_ref: list[ClaudeT2cHolder],
        initial_real: str,
        max_output_tokens: int | None,
        leak_unpersisted: list[bool],
        stop_unconfirmed: Callable[[], bool] = lambda: False,
        on_accounting_hold: Callable[[str], None] | None = None,
    ) -> tuple[
        Callable[[str], None],
        Callable[[str], bool],
        Callable[[Mapping[str, object], bool], None] | None,
        Callable[[T2cRefusal], None],
        Callable[[], str],
    ]:
        reservations = _TurnReservations(max_output_tokens)

        def _active_model() -> str:
            return holder_ref[0].active_real_model if holder_ref else initial_real

        def _claim(*, mid: bool) -> bool:
            self._validate_holder_claim(mid=mid, billing_deadline_mono=billing_deadline_mono)
            if accountant is None:
                return False
            try:
                return self._claim_accountant_turn(
                    reservations, accountant, holder_ref[0] if holder_ref else None, initial_real, mid=mid,
                )
            except ClaudeHoldStoreRefusal:
                self._record_unsaved_hold("hold_store_unavailable")
                self.revoke("accounting_storage_failure")
                raise

        def _claim_turn(_kind: str) -> None:
            _claim(mid=False)

        def _recheck_mid(_kind: str) -> bool:
            return _claim(mid=True)

        def _settle_turn(frame: Mapping[str, object], completed: bool) -> None:
            assert accountant is not None
            notice = self._settle_holder_claim(
                accountant, next(iter(holder_ref), None), frame, completed, reservations,
                stop_unconfirmed=stop_unconfirmed,
            )
            if notice is not None and on_accounting_hold is not None:
                on_accounting_hold(notice)

        def _on_cred_leak(_ref: T2cRefusal) -> None:
            leak_unpersisted[0] = True
            with self._acct_lock:
                if self._latch_credential_leak_hold(_active_model(), reservations.outstanding):
                    leak_unpersisted[0] = False

        return (
            _claim_turn, _recheck_mid, _settle_turn if accountant is not None else None,
            _on_cred_leak, _active_model,
        )

    def _validate_holder_claim(self, *, mid: bool, billing_deadline_mono: float) -> None:
        if (self._is_wait_aborted() if mid else self._revoked.is_set()):
            raise T2cRefusal("claude_route_revoked", direction="host", refusal_class="upstream")
        self._check_billing_attestation(deadline_monotonic=billing_deadline_mono)

    def _settle_holder_claim(
        self, accountant: ClaudeCallAccountant, holder: ClaudeT2cHolder | None,
        frame: Mapping[str, object], completed: bool, reservations: _TurnReservations,
        *, stop_unconfirmed: Callable[[], bool],
    ) -> str | None:
        try:
            with self._acct_lock:
                notice = self._settle_accountant_turn(accountant, holder, frame, completed, stop_unconfirmed=stop_unconfirmed)
                reservations.outstanding = None
            return notice
        except (OSError, OrdinaryHoldError, T2cRefusal):
            self._record_unsaved_hold("accounting_storage_failure")
            self.revoke("accounting_storage_failure")
            raise

    @staticmethod
    def _open_holder_io_channels(conn: socket.socket) -> tuple[int, int, int, int, socket.socket, socket.socket]:
        """Allocate pipes and duplicated sockets BEFORE spawning any child; close all on error."""
        in_r = in_w = out_r = out_w = -1
        conn_read: socket.socket | None = None
        conn_write: socket.socket | None = None
        try:
            in_r, in_w = os.pipe()
            out_r, out_w = os.pipe()
            conn_read = conn.dup()
            conn_write = conn.dup()
            return in_r, in_w, out_r, out_w, conn_read, conn_write
        except BaseException:
            for fd in (in_r, in_w, out_r, out_w):
                if fd >= 0:
                    with suppress(OSError):
                        os.close(fd)
            for sock in (conn_read, conn_write):
                if sock is not None:
                    with suppress(OSError):
                        sock.close()
            raise

    def _spawn_with_run_marker(
        self,
        *,
        entrypoint: Path,
        holder_argv: Sequence[str],
        holder_env: Mapping[str, str],
        private_root: Path,
        marker_state: list[bool],
        stop_requested: Callable[[], bool],
    ) -> SpawnedClaudeProcess:
        """Create .run-open before spawn; mark ordinary pre-spawn Exception (never BaseException) safe to remove."""
        create_profile_run_open_marker(
            self._locks_dir, self._snapshot.label, launch_id=self._launch_id, wall_clock=self._wall_clock,
        )
        marker_state[0] = True
        try:
            if stop_requested():
                raise T2cRefusal("claude_route_revoked", direction="host", refusal_class="upstream")
            return self._runner_factory(
                snapshot=self._snapshot,
                entrypoint=entrypoint,
                holder_argv=holder_argv,
                holder_env=holder_env,
                derived_cwd=self._derived_cwd,
                private_root=private_root,
            )
        except Exception:
            marker_state[1] = True
            raise

    def _close_holder_stream(
        self, conn: socket.socket, closing_result: bytes | None, *, marker_removable: bool, session_alias: str,
        output_complete: bool = True, post_run_hold: str | None = None, revoked_answer: bool = False,
    ) -> None:
        try:
            if not output_complete:
                return
            with self._lock:
                peer_stopped = self._retirement_reason == "same_account_stopped"
            if not marker_removable:
                warning = "The unfinished-run marker remains in place."
                if post_run_hold is None:
                    with self._lock:
                        finding = self._post_exit_unsaved_finding or "unfinished_run"
                    warning = f"{self._unsaved_hold_message(finding)} {warning}"
                closing_result = encode_error_result_line(
                    f"{post_run_hold} {warning}" if post_run_hold else warning,
                    session_id=session_alias,
                )
            elif post_run_hold is not None:
                closing_result = encode_error_result_line(post_run_hold, session_id=session_alias)
            elif revoked_answer and peer_stopped:
                closing_result = encode_error_result_line(ACCOUNT_STOPPED_MESSAGE, session_id=session_alias)
            if closing_result is not None:
                _send_framed_line(conn, closing_result)
        except (OSError, OrdinaryHoldError):
            pass
        finally:
            with suppress(OSError):
                conn.shutdown(socket.SHUT_WR)

    def _run_holder_session(
        self,
        conn: socket.socket,
        entrypoint: Path,
        launch,
        initial_opaque: str,
        initial_real: str,
    ) -> None:
        holder_sid = str(uuid.uuid4())
        session_alias = launch.session_alias or str(uuid.uuid4())
        _, model_max_out = claude_reservation_limits(initial_real)
        private_root = self._work_root / f"spawn-{secrets.token_hex(8)}"
        for sub in ("home", "tmp", "run", "managed-settings", "empty-cwd"):
            (private_root / sub).mkdir(parents=True, exist_ok=True, mode=0o700)
        spawned: SpawnedClaudeProcess | None = None
        stream = _HolderStream(initial_real)
        self._register_holder_stream(conn, stream)
        try:
            if stream.stop.is_set():
                raise T2cRefusal("claude_route_revoked", direction="host", refusal_class="upstream")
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
            holder_env[HOLDER_CUSTOM_HEADERS_ENV] = HOLDER_CONNECTION_CLOSE_HEADER
            assert_holder_env_no_proxy_or_override(holder_env)
            accountant = self._make_accountant()
            stream.accountant = accountant
            _, billing_deadline_mono = self._check_billing_attestation()
            holder_ref: list[ClaudeT2cHolder] = []
            leak_unpersisted = [False]
            own_accounting_holds: list[str] = []
            claim_cb, recheck_cb, settle_cb, cred_leak_cb, active_model_cb = self._build_turn_callbacks(
                accountant=accountant,
                billing_deadline_mono=billing_deadline_mono,
                holder_ref=holder_ref,
                initial_real=initial_real,
                max_output_tokens=launch.max_output_tokens,
                leak_unpersisted=leak_unpersisted,
                stop_unconfirmed=stream.stop_unconfirmed.is_set,
                on_accounting_hold=own_accounting_holds.append,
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
                email_exemption=self._email_exemption,
                on_email_filter_inactive=self._emit_email_filter_inactive_once,
                profile_label=self._snapshot.label,
                defer_closing_result=True,
                explicit_output_limit=launch.max_output_tokens is not None,
                forward_partial_messages=launch.include_partial_messages,
                on_route_retired=self._retire_holder_route,
                on_booked_input=lambda extra: self._charge_late_booked_input(
                    accountant, active_model_cb(), extra, own_accounting_holds.append,
                ),
            )
            entered_pending = [False]

            def _on_pending() -> None:
                entered_pending[0] = True
                self.close_new_admissions()

            in_r, in_w, out_r, out_w, conn_read, conn_write = self._open_holder_io_channels(conn)
            bridge_stop = threading.Event()
            t_in = threading.Thread(target=_pump_uds_to_pipe, args=(conn_read, in_w), kwargs={"stop_event": bridge_stop}, daemon=True)
            output_drained = threading.Event()
            t_out = threading.Thread(
                target=_pump_pipe_to_uds, args=(out_r, conn_write),
                kwargs={"stop_event": bridge_stop, "drained": output_drained}, daemon=True,
            )
            in_started = False
            out_started = False
            retired = False
            signed_out_trigger: str | None = None
            closing_result: bytes | None = None
            output_complete = True
            child_stop_confirmed = False
            child_stop_unconfirmed = False
            holder_program_error = False
            post_run_holds: list[str] = []
            revoked_answer = False
            marker_state = [False, False]
            try:
                self._start_holder_spawn(stream)
                spawned = self._spawn_with_run_marker(
                    entrypoint=entrypoint,
                    holder_argv=holder_argv,
                    holder_env=holder_env,
                    private_root=private_root,
                    marker_state=marker_state,
                    stop_requested=stream.stop.is_set,
                )
                self._attach_spawned_holder(stream, spawned)
                if self._missing_default_namespace_plan(spawned.namespace_plan):
                    # Finalization reaps the child and reports the missing plan before closing.
                    output_drained.set()
                    return
                holder = ClaudeT2cHolder(
                    replace(
                        cfg, query_dispatch_egress=spawned.query_dispatch_egress,
                        begin_tool_wait_dispatch=spawned.begin_tool_wait_dispatch,
                    ),
                    strike_tracker=self._strikes,
                    on_turn_claim=claim_cb,
                    on_mid_dispatch_recheck=recheck_cb,
                    on_turn_settle=settle_cb,
                    on_credential_leak=cred_leak_cb,
                    on_verdict_pending=_on_pending,
                    on_turn_state=spawned.on_turn_state,
                    consume_egress_refusal=spawned.consume_egress_refusal,
                    query_egress_snapshot=spawned.query_egress_snapshot,
                    # Intentionally empty in production: the supervisor never opens .credentials.json;
                    # TokenShapeTripwire runs on documented Anthropic prefixes and generic token shapes,
                    # while token_canaries is reserved for synthetic offline test values.
                    token_canaries=(),
                )
                holder_ref.append(holder)
                t_in.start()
                in_started = True
                t_out.start()
                out_started = True
                outcome = self._run_started_holder(holder, spawned, stream, in_r=in_r, out_w=out_w, alias=session_alias)
                retired = outcome.route_retired
                signed_out_trigger = outcome.signed_out_trigger
                closing_result = outcome.closing_result
                output_complete = outcome.closing_output_complete
                child_stop_confirmed = outcome.child_stop_confirmed
                child_stop_unconfirmed = outcome.child_stop_unconfirmed
                holder_program_error = outcome.exit_reason == "holder_program_error"
                revoked_answer = outcome.exit_reason == "provider_revoked"
            finally:
                can_remove_marker = marker_state[1]
                if spawned is not None:
                    can_remove_marker = self._finalize_spawned_holder(
                        spawned, holder_ref, accountant, model=active_model_cb(), max_output=launch.max_output_tokens,
                        leak_unpersisted=leak_unpersisted[0], child_stop_confirmed=child_stop_confirmed,
                        child_stop_unconfirmed=child_stop_unconfirmed, holder_program_error=holder_program_error,
                        report_hold=post_run_holds.append,
                    )
                expired = stream.stop_unconfirmed.is_set()
                can_remove_marker &= not expired
                self._finish_run_marker(
                    created=marker_state[0], removable=can_remove_marker, signed_out_trigger=signed_out_trigger,
                    model=active_model_cb(),
                )
                self._close_holder_output(t_out, out_r, out_w, conn_write, started=out_started)
                if spawned is not None:
                    self._close_holder_stream(
                        conn, closing_result, marker_removable=can_remove_marker, session_alias=session_alias,
                        output_complete=output_drained.is_set() and output_complete and not expired,
                        post_run_hold=next(iter(post_run_holds or own_accounting_holds), None),
                        revoked_answer=revoked_answer,
                    )
                if retired or entered_pending[0]:
                    self.revoke("verdict_pending" if entered_pending[0] else "protocol_violations")
                self._close_holder_input(bridge_stop, t_in, in_r, in_w, conn_read, started=in_started)
        finally:
            try:
                _cleanup_holder_scratch(
                    private_root,
                    spawned.namespace_plan if spawned is not None else None,
                    pending_cleanup=getattr(self, "_pending_cleanup_paths", None),
                )
            finally:
                # The callback can terminate a remote session with only this slot.
                self._finish_holder_stream(conn)

    def _finish_run_marker(self, *, created: bool, removable: bool, signed_out_trigger: str | None, model: str) -> None:
        if not created:
            return
        if removable:
            remove_profile_run_open_marker(self._locks_dir, self._snapshot.label)
            self._record_signed_out_after_holder(signed_out_trigger, model=model, out_w=-1)
        else:
            self._record_own_finding("unfinished_run")

    def _close_holder_output(
        self, worker: threading.Thread, read_fd: int, write_fd: int, conn: socket.socket, *, started: bool,
    ) -> None:
        with suppress(OSError):
            os.close(write_fd)
        if started:
            worker.join(timeout=self._close_join_timeout_s)
            return
        with suppress(OSError):
            os.close(read_fd)
        with suppress(OSError):
            conn.close()

    @staticmethod
    def _close_holder_input(
        stop: threading.Event, worker: threading.Thread, read_fd: int, write_fd: int, conn: socket.socket, *, started: bool,
    ) -> None:
        stop.set()
        with suppress(OSError):
            os.close(read_fd)
        if started:
            worker.join(timeout=2.0)
            return
        with suppress(OSError):
            os.close(write_fd)
        with suppress(OSError):
            conn.close()

    def _holder_stop_requested(self, stream: _HolderStream) -> bool:
        if stream.stop.is_set() or self._stopped.is_set():
            return True
        if self._account_stop_latched():
            self._stop_for_shared_account()
            return True
        if self._lease_active():
            return False
        self.revoke("lease_ended")
        return True

    def _run_started_holder(
        self, holder: ClaudeT2cHolder, spawned: SpawnedClaudeProcess, stream: _HolderStream,
        *, in_r: int, out_w: int, alias: str,
    ) -> HolderOutcome:
        try:
            return holder.run_subprocess_session(
                spawned.proc, sandbox_rfd=in_r, sandbox_wfd=out_w, namespace_plan=spawned.namespace_plan,
                kill_fn=spawned.kill_fn, stop_requested=lambda: self._holder_stop_requested(stream),
                confirm_child_stop=stream.child_stopped.set,
            )
        except Exception:
            self.revoke("holder_program_error")
            return HolderOutcome(
                "holder_program_error", closing_result=encode_error_result_line(HOLDER_PROGRAM_ERROR_MESSAGE, session_id=alias),
                child_stop_confirmed=stream.child_stopped.is_set(),
            )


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
        version_probe_fn: Callable[[Path, ClaudeBinaryPin], tuple[str, str]] | None = None,
        feature_flags_fn: Callable[[Path], Mapping[str, object]] | None = None,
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
        self._version_probe_fn = version_probe_fn
        self._feature_flags_fn = feature_flags_fn
        self._placement = placement
        self._derived_cwd = _SANDBOX_DIR
        self._multi_instance = False
        self._foreign_labels: dict[str, str] = {}
        self._damaged_labels: dict[str, str] = {}
        self._warned_model_labels: set[str] = set()
        self._store_load_error: str = ""
        self._auth_status_probe_fn = probe_confined_auth_status_signed_out

    def for_remote_placement(self) -> "ClaudeT2cSessionAdapter":
        """Return a remote-placement adapter sharing roots/loaders without scanning unmounted local homes."""
        return ClaudeT2cSessionAdapter(
            config_root=self._config_root,
            sandbox_root=self._sandbox_root,
            state_root=self._state_root,
            home_dir=self._home_dir,
            mounted_homes=(),
            profile_loader=self._profile_loader,
            runner_factory=self._runner_factory,
            scan_credentials=False,
            placement="remote",
            allow_closed_live_route_for_testing=self._allow_closed_live_route_for_testing,
            version_probe_fn=self._version_probe_fn,
            feature_flags_fn=self._feature_flags_fn,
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

    def _make_hold_store(self, *, create: bool = True) -> OrdinaryHoldStore:
        _home, _cfg, sbox, state = self._resolved_roots()
        holds_root = state / "holds"
        if create:
            try:
                os.close(_open_state_dir(holds_root, state_root=state, sandbox_root=sbox, uid=os.getuid(), create=True))
            except ClaudeProfileError as exc:
                raise OrdinaryHoldError("hold_store_untrusted", str(exc)) from None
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
                reason = rec.damaged_reason or rec.state
                self._damaged_labels[rec.label] = reason if rec.repairable or rec.foreign_owner else (
                    f"Claude profile damaged ({reason}); "
                    f"run `oc-sandbox claude disconnect {rec.label}` before reconnecting."
                )
                continue
            out[rec.label] = ClaudeProfileSnapshot(
                label=rec.label,
                account_hold_key=rec.account_hold_key,
                install_root=rec.install_root,
                binary_pin=rec.binary_pin,
                observed_claude_version=rec.observed_claude_version,
                models=rec.models,
                ignored_unlisted_models=rec.ignored_unlisted_models,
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
        try:
            insp = self._make_hold_store().inspect_account(account_key)
        except OrdinaryHoldError as exc:
            return InstancePreflight(
                spec=instance, readiness=ReadinessState.NEEDS_VERIFY, route_policy=f"Claude state unavailable ({exc})",
            )
        if not insp.held:
            return None
        recovery_cmd = f"oc-sandbox claude recover-hold {instance.label}" if insp.recoverable else ""
        kind = getattr(getattr(insp, "record", None), "finding_kind", None)
        return InstancePreflight(
            spec=instance,
            readiness=ReadinessState.HELD,
            ordinary_hold=OrdinaryHoldSummary(
                provider="claude",
                reason=insp.reason,
                digest=insp.digest,
                recovery_command=recovery_cmd,
                detail=format_hold_message(instance.label, insp.reason, finding_kind=kind),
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
        return (
            f"subscription T2c (tools={instance.tools}; 5h={cap_5h:,}, 7d={cap_7d:,}; "
            f"concurrency=1 (serialized for single-use token safety); {billing_note}; text-only)"
        )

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
                route_policy=self._damaged_labels[instance.label],
            )
        snap = profiles.get(instance.label)
        if snap is None:
            return InstancePreflight(spec=instance, readiness=ReadinessState.DISCONNECTED)
        return self._preflight_snapshot(instance, snap)

    def _preflight_snapshot(self, instance: ProviderInstanceSpec, snap: ClaudeProfileSnapshot) -> InstancePreflight:
        if snap.ignored_unlisted_models and snap.label not in self._warned_model_labels:
            self._warned_model_labels.add(snap.label)
            print(f"{snap.label}: {UNLISTED_MODEL_WARNING}", file=sys.stderr)
        if not _valid_models(snap.models) or not _is_valid_account_key(snap.account_hold_key):
            return InstancePreflight(spec=instance, readiness=ReadinessState.NEEDS_VERIFY, route_policy="invalid claude snapshot")
        _home, _cfg, _sbox, _state = self._resolved_roots()
        if read_profile_signed_out_reason(
            _state / "profiles" / snap.label,
            label=snap.label,
            cfg_dir_name=snap.config_dir.name,
            sandbox_root=_sbox,
        ) is not None:
            return InstancePreflight(
                spec=instance,
                readiness=ReadinessState.DISCONNECTED,
                route_policy=format_signed_out_message(instance.label),
            )
        try:
            probe_fn = self._version_probe_fn or probe_pinned_claude_version
            flags_fn = self._feature_flags_fn or read_observed_feature_flags
            live_version, tree_digest = probe_fn(snap.install_root, snap.binary_pin)
            live_flags = flags_fn(snap.config_dir)
            verify_pinned_installation(
                snap.install_root,
                snap.binary_pin,
                observed_sdk_version=PINNED_SDK_VERSION,
                observed_claude_version=live_version,
                observed_feature_flags=live_flags,
                precomputed_tree_digest=tree_digest,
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
        try:
            open_rolling_ledger(_state / "rolling", snap.account_hold_key, sandbox_root=_sbox, existing_only=True)
        except ClaudeProfileError as exc:
            return InstancePreflight(
                spec=instance, readiness=ReadinessState.NEEDS_VERIFY, route_policy=f"Claude state unavailable ({exc})",
            )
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
        if not _valid_models(preflight.models):
            raise ProviderIntegrityError(_ERR_INVALID_SLOT, "Invalid Claude picker models.")
        label = display_label or preflight.spec.label
        models_block: dict[str, dict[str, object]] = {}
        for slug in preflight.models:
            opaque_id = claude_opaque_model_id(preflight.spec.scoped_id, slug, worker_token)
            ctx_window, max_out = claude_display_limits(slug)
            models_block[opaque_id] = {
                "name": f"{format_model_name('claude', slug)} - {label}",
                "capabilities": {
                    "tools": preflight.spec.tools == "on",
                    "input": ["text"],
                    "output": ["text"],
                },
                "limit": {"context": ctx_window, "output": max_out},
            }
            if efforts := CLAUDE_MODEL_EFFORTS.get(slug):
                models_block[opaque_id]["variants"] = [{"id": level, "settings": {"effort": level}} for level in efforts]
        return {"models": models_block}

    @staticmethod
    def _validate_slot_budget(preflight: InstancePreflight, budget, *, discovery_only: bool) -> None:
        if budget is None:
            if not discovery_only:
                raise ProviderIntegrityError("missing_request_budget", "Interactive Claude slot requires a launch request budget.")
            return
        reservation = _largest_reservation(preflight.models, requested=1_024)
        claim_units = CLAUDE_STEP_CALLS * (reservation.inputs + reservation.outputs)
        budget.require_capacity_for_claim(worst_case_units=claim_units, attempts=CLAUDE_STEP_CALLS)
        for setting, limit in (
            ("rolling_5h_tokens", preflight.spec.rolling_5h_tokens),
            ("rolling_7d_tokens", preflight.spec.rolling_7d_tokens),
        ):
            if limit is not None and limit < claim_units:
                raise ProviderIntegrityError(
                    "insufficient_claim_capacity", f"Claude requires {setting} of at least {claim_units:,}.",
                )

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
        # An existing safety hold takes diagnostic precedence, even for an empty projection.
        valid_models = _admitted_models(preflight.models, snap.models)
        hold_store = self._make_hold_store(create=valid_models)
        insp = hold_store.inspect_account(snap.account_hold_key)
        if insp.held:
            kind = getattr(getattr(insp, "record", None), "finding_kind", None)
            raise ProviderIntegrityError(insp.reason, format_hold_message(snap.label, insp.reason, finding_kind=kind))
        if not valid_models:
            raise ProviderIntegrityError(_ERR_INVALID_SLOT, "Invalid Claude slot models.")
        self._validate_slot_budget(preflight, request_budget, discovery_only=discovery_only)
        bind = getattr(request_budget, "bind_account_key", None)
        if callable(bind):
            bind(snap.account_hold_key)

        _home, _cfg, _sbox, state = self._resolved_roots()
        try:
            rolling_ledger = open_rolling_ledger(
                state / "rolling", snap.account_hold_key, sandbox_root=_sbox,
                cap_5h=preflight.spec.rolling_5h_tokens or DEFAULT_5H_TOKEN_CAP,
                cap_7d=preflight.spec.rolling_7d_tokens or DEFAULT_7D_TOKEN_CAP,
            )
        except ClaudeProfileError as exc:
            raise ProviderIntegrityError(_ERR_INVALID_SLOT, str(exc)) from None

        slot_root.mkdir(mode=0o700, exist_ok=True)
        job = _SessionJob(slot_root, "inc_" + secrets.token_hex(16))
        job.prepare(config_payload=None)
        _write_private_file(job.source_dir / "t2c_relay.py", _RELAY_SOURCE_PATH.read_bytes(), mode=0o444)

        allowed_opaque = {
            claude_opaque_model_id(preflight.spec.scoped_id, slug, worker_token): slug
            for slug in preflight.models
        }
        release = _SlotReleaseGate()
        broker = ClaudeT2cBroker(
            snapshot=snap,
            socket_path=job.provider_socket,
            relay_proof=job.relay_proof,
            worker_token=worker_token,
            allowed_opaque_models=allowed_opaque,
            projected_models=_project_sdk_models(allowed_opaque),
            hold_store=hold_store,
            rolling_ledger=rolling_ledger,
            request_budget=request_budget,
            tools_enabled=preflight.spec.tools == "on",
            options=ClaudeBrokerOptions(
                derived_cwd=self._derived_cwd,
                exit_after_normal_result=True,
                foreign_model_labels={k: v for k, v in self._foreign_labels.items() if k not in allowed_opaque},
                on_revoke=lambda: on_revoke(slot_index),
                runner_factory=self._runner_factory,
                lease_active=job.lease.active,
                work_root=slot_root,
                host_home=_home,
                profile_dir=state / "profiles" / snap.label,
                locks_dir=state / "locks",
                sandbox_root=_sbox,
                version_probe_fn=self._version_probe_fn,
                feature_flags_fn=self._feature_flags_fn,
                auth_status_signed_out_fn=lambda: self._auth_status_probe_fn(
                    label=snap.label,
                    bin_dir=snap.install_root,
                    cfg_dir=snap.config_dir,
                    state_root=state,
                    sandbox_root=_sbox,
                    allow_closed_live_route_for_testing=self._allow_closed_live_route_for_testing,
                ),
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
            post_exit_notice=broker.post_exit_notice,
        )

    def open_slot(self, preflight: InstancePreflight, **kwargs):
        return self._open_slot_impl(preflight, discovery_only=False, **kwargs)

    def open_discovery_slot(self, preflight: InstancePreflight, **kwargs):
        return self._open_slot_impl(preflight, discovery_only=True, **kwargs)
