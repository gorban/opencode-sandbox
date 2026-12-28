"""Zero-JSON, zero-token isolated relay sidecar for Claude T2c loopback <-> host UDS framing."""

from collections.abc import Callable, Sequence
import contextlib
import ctypes
import hmac
import importlib
import os
from pathlib import Path
import resource
import select
import selectors
import socket
import struct
import sys
import threading
import time


PROVIDER_HOST = "127.0.0.1"
RELAY_PORT_MIN = 8401
RELAY_PORT_MAX = 8416
MAX_CONCURRENT_STREAMS = 12
MAX_FRAME_BYTES = 16 * 1024 * 1024
PROOF_PREFIX = b"OC_RELAY_PROOF_V1:"
PROOF_SIZE = 32
GRANT_POLL_S = 0.05
READY_MARKER = b"OC_RELAY_READY"
DEFAULT_GRANT_DIR = Path("/grant")
DEFAULT_PROOF_PATH = Path("/proof/relay")
DEFAULT_PROVIDER_SOCKET = "/provider/provider.sock"
_FRAME_HDR = struct.Struct("!I")
_OUT_HIGH_WATER = 1 * 1024 * 1024
_PROC_SELF_ATTR_CURRENT = "/proc/self/attr/current"


class T2cRelayError(ValueError):
    """Typed framing, lease, or proof refusal on the T2c binary relay."""


def readiness_mac(proof: bytes, active_record: bytes, port: int, process_label: bytes) -> bytes:
    """Compute the exact HMAC-SHA256 prepared-relay readiness tag expected by session_broker."""
    scope = b"oc-sandbox relay readiness v1\0" + active_record + b"\0" + str(port).encode("ascii") + b"\0"
    return hmac.digest(proof, scope + process_label, "sha256")


def _extract_complete_frames(in_buf: bytearray, out_buf: bytearray, *, max_frame_bytes: int) -> None:
    while len(in_buf) >= 4:
        frame_len = _FRAME_HDR.unpack_from(in_buf, 0)[0]
        if frame_len == 0 or frame_len > max_frame_bytes:
            raise T2cRelayError("invalid_frame_length")
        if len(in_buf) < 4 + frame_len:
            return
        out_buf.extend(in_buf[: 4 + frame_len])
        del in_buf[: 4 + frame_len]


def _recv_nb(sock: socket.socket, size: int) -> tuple[bytes, bool]:
    try:
        chunk = sock.recv(size)
    except BlockingIOError:
        return b"", False
    except OSError:
        return b"", True
    return chunk, not chunk


def _send_nb(sock: socket.socket, buf: bytearray) -> bool:
    try:
        sent = sock.send(buf)
    except BlockingIOError:
        return True
    except OSError:
        buf.clear()
        return False
    del buf[:sent]
    return True


def _pump_peer_read(
    sock: socket.socket, in_buf: bytearray, out_buf: bytearray, *, max_frame_bytes: int,
) -> bool:
    chunk, eof = _recv_nb(sock, 65_536)
    if chunk:
        in_buf.extend(chunk)
        _extract_complete_frames(in_buf, out_buf, max_frame_bytes=max_frame_bytes)
    return not eof


def _build_relay_select_lists(
    worker: socket.socket, broker: socket.socket, *,
    w_open: bool, b_open: bool, to_broker: bytearray, to_worker: bytearray,
) -> tuple[list[socket.socket], list[socket.socket]]:
    rlist = ([worker] if w_open and len(to_broker) < _OUT_HIGH_WATER else []) + (
        [broker] if b_open and len(to_worker) < _OUT_HIGH_WATER else []
    )
    wlist = ([broker] if b_open and to_broker else []) + ([worker] if to_worker else [])
    return rlist, wlist


def _maybe_shutdown_broker_write(broker: socket.socket, *, w_open: bool, to_broker: bytearray, closed: bool) -> bool:
    if not w_open and not to_broker and not closed:
        with contextlib.suppress(OSError):
            broker.shutdown(socket.SHUT_WR)
        return True
    return closed


def _flush_relay_writes(
    worker: socket.socket, broker: socket.socket, w_ready: Sequence[socket.socket],
    *, to_broker: bytearray, to_worker: bytearray,
) -> bool:
    if broker in w_ready and to_broker and not _send_nb(broker, to_broker):
        return False
    if worker in w_ready and to_worker and not _send_nb(worker, to_worker):
        return False
    return True


def forward_framed_stream(
    worker: socket.socket,
    broker: socket.socket,
    lease_active: Callable[[], bool],
    proof: bytes,
    *,
    max_frame_bytes: int = MAX_FRAME_BYTES,
    select_fn: Callable[..., tuple[list[socket.socket], list[socket.socket], list[socket.socket]]] = select.select,
    poll_timeout_s: float = GRANT_POLL_S,
) -> None:
    """Forward length-prefixed binary frames between worker TCP and host UDS with zero JSON parsing."""
    if type(proof) is not bytes or len(proof) != PROOF_SIZE:
        raise T2cRelayError("invalid_relay_proof")
    worker.setblocking(False)
    broker.setblocking(False)
    w_in, b_in = bytearray(), bytearray()
    to_broker, to_worker = bytearray(PROOF_PREFIX + proof), bytearray()
    w_open = b_open = True
    broker_wr_closed = False
    while lease_active() and (b_open or to_worker):
        broker_wr_closed = _maybe_shutdown_broker_write(broker, w_open=w_open, to_broker=to_broker, closed=broker_wr_closed)
        rlist, wlist = _build_relay_select_lists(
            worker, broker, w_open=w_open, b_open=b_open, to_broker=to_broker, to_worker=to_worker,
        )
        r_ready, w_ready, _ = select_fn(rlist, wlist, [], poll_timeout_s)
        if not _flush_relay_writes(worker, broker, w_ready, to_broker=to_broker, to_worker=to_worker):
            break
        if worker in r_ready:
            w_open = _pump_peer_read(worker, w_in, to_broker, max_frame_bytes=max_frame_bytes)
        if broker in r_ready:
            b_open = _pump_peer_read(broker, b_in, to_worker, max_frame_bytes=max_frame_bytes)


def _notify_bound(
    active_record: bytes, proof: bytes, port: int, *,
    attr_path: Path = Path(_PROC_SELF_ATTR_CURRENT),
    lease_status: Callable[[], str],
    out_stream=None,
) -> str:
    label = attr_path.read_bytes()[:128].removesuffix(b"\0")
    if not label or len(label) >= 128 or lease_status() != "pending":
        raise T2cRelayError("no_pending_verified_readiness")
    tag = readiness_mac(proof, active_record, port, label).hex()
    line = f"{READY_MARKER.decode('ascii')} {tag}\n"
    target = sys.stdout if out_stream is None else out_stream
    target.write(line)
    target.flush()
    return tag


def _wait_until_active(lease_status: Callable[[], str], *, sleep_fn: Callable[[float], None] = time.sleep) -> bool:
    while True:
        status = lease_status()
        if status == "terminal":
            return False
        if status == "active":
            return True
        sleep_fn(GRANT_POLL_S)


def serve(
    *,
    lease_status: Callable[[], str],
    lease_active: Callable[[], bool],
    active_record: bytes,
    proof: bytes,
    provider_socket_path: str | Path,
    port: int = RELAY_PORT_MIN,
    defer_bind: bool = False,
    verify_ready: bool = False,
    attr_path: Path = Path(_PROC_SELF_ATTR_CURRENT),
    out_stream=None,
    on_bound: Callable[[int], None] | None = None,
) -> None:
    """Accept up to 12 concurrent loopback streams and forward framed bytes to host provider UDS."""
    if type(port) is not int or (port != 0 and not RELAY_PORT_MIN <= port <= RELAY_PORT_MAX):
        raise T2cRelayError("invalid_relay_port")
    if defer_bind:
        if not _wait_until_active(lease_status):
            return
    elif lease_status() == "terminal":
        return
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((PROVIDER_HOST, port))
        bound_port = listener.getsockname()[1]
        listener.listen(MAX_CONCURRENT_STREAMS)
        if verify_ready:
            _notify_bound(active_record, proof, bound_port, attr_path=attr_path, lease_status=lease_status, out_stream=out_stream)
        if on_bound is not None:
            on_bound(bound_port)
        slots = threading.BoundedSemaphore(MAX_CONCURRENT_STREAMS)
        peers: set[socket.socket] = set()
        peers_lock = threading.Lock()
        _accept_loop(
            listener, lease_status=lease_status, lease_active=lease_active,
            proof=proof, provider_socket_path=str(provider_socket_path),
            slots=slots, peers=peers, peers_lock=peers_lock, was_active=defer_bind,
        )


def _accept_loop(
    listener: socket.socket,
    *,
    lease_status: Callable[[], str],
    lease_active: Callable[[], bool],
    proof: bytes,
    provider_socket_path: str,
    slots: threading.BoundedSemaphore,
    peers: set[socket.socket],
    peers_lock: threading.Lock,
    was_active: bool,
) -> None:
    def _handle(client: socket.socket) -> None:
        with client:
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as broker:
                    broker.settimeout(5.0)
                    broker.connect(provider_socket_path)
                    forward_framed_stream(client, broker, lease_active, proof)
            except (OSError, T2cRelayError):
                pass
            finally:
                with peers_lock:
                    peers.discard(client)
                slots.release()

    try:
        with selectors.DefaultSelector() as sel:
            sel.register(listener, selectors.EVENT_READ)
            while True:
                status = lease_status()
                if status == "terminal" or (was_active and status != "active"):
                    break
                was_active = status == "active"
                for _, _ in sel.select(GRANT_POLL_S):
                    client, _ = listener.accept()
                    if not lease_active() or not slots.acquire(blocking=False):
                        client.close()
                        continue
                    with peers_lock:
                        peers.add(client)
                    threading.Thread(target=_handle, args=(client,), daemon=True).start()
    finally:
        with peers_lock:
            for client in peers:
                with contextlib.suppress(OSError):
                    client.shutdown(socket.SHUT_RDWR)


def parse_cli_args(argv: Sequence[str]) -> tuple[str, int, int, int, bool, bool]:
    """Parse relay sidecar CLI arguments (incarnation, generation, deadline_ns, [port], [flag])."""
    if len(argv) not in (4, 5, 6):
        raise T2cRelayError("invalid_relay_arguments")
    bind_port = RELAY_PORT_MIN
    flags = list(argv[5:])
    if len(argv) >= 5:
        if not argv[4].isdecimal():
            raise T2cRelayError("invalid_relay_port")
        bind_port = int(argv[4])
        if not RELAY_PORT_MIN <= bind_port <= RELAY_PORT_MAX:
            raise T2cRelayError("invalid_relay_port")
    if flags not in ([], ["--defer-bind"], ["--verify-ready"]):
        raise T2cRelayError("invalid_relay_arguments")
    if not argv[2].isdecimal() or not argv[3].isdecimal():
        raise T2cRelayError("invalid_relay_arguments")
    return argv[1], int(argv[2]), int(argv[3]), bind_port, flags == ["--defer-bind"], flags == ["--verify-ready"]


def _load_managed_relay():
    return importlib.import_module("oc_openai.managed.relay" if __package__ else "relay")


def _disable_core_dumps() -> None:
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if resource.getrlimit(resource.RLIMIT_CORE) != (0, 0):
        raise OSError("could not set RLIMIT_CORE to 0")
    libc = ctypes.CDLL(None, use_errno=True)
    prctl = libc.prctl
    prctl.argtypes = (ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong)
    prctl.restype = ctypes.c_int
    if prctl(4, 0, 0, 0, 0) != 0 or prctl(3, 0, 0, 0, 0) != 0:  # PR_SET/GET_DUMPABLE
        raise OSError(ctypes.get_errno(), "could not mark the process non-dumpable")


def main(
    argv: Sequence[str] | None = None,
    *,
    grant_dir: Path = DEFAULT_GRANT_DIR,
    proof_path: Path = DEFAULT_PROOF_PATH,
    provider_socket: str | Path = DEFAULT_PROVIDER_SOCKET,
    attr_path: Path = Path(_PROC_SELF_ATTR_CURRENT),
    out_stream=None,
    lease_factory: Callable[[Path, bytes, int], object] | None = None,
) -> int:
    try:
        _disable_core_dumps()
        incarnation, generation, deadline_ns, port, defer_bind, verify_ready = parse_cli_args(
            sys.argv if argv is None else argv,
        )
        proof = Path(proof_path).read_bytes()
        if len(proof) != PROOF_SIZE:
            raise T2cRelayError("invalid_relay_proof")
        active_record = f"{incarnation} {generation} active\n".encode("ascii")
        if lease_factory is not None:
            lease = lease_factory(grant_dir, active_record, deadline_ns)
        else:
            managed = _load_managed_relay()
            lease = managed.Lease(grant_dir, active_record, deadline_ns)
        os.umask(0o077)
        serve(
            lease_status=lease.status,
            lease_active=lease.active,
            active_record=active_record,
            proof=proof,
            provider_socket_path=provider_socket,
            port=port,
            defer_bind=defer_bind,
            verify_ready=verify_ready,
            attr_path=attr_path,
            out_stream=out_stream,
        )
        return 0
    except (OSError, ValueError) as exc:
        sys.stderr.write(f"oc-claude relay error: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
