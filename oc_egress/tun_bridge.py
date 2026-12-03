"""Host-side zero-parsing TUN <-> AF_UNIX SOCK_SEQPACKET byte pump for PRD L1a Slice 2."""

from __future__ import annotations

from collections.abc import Callable, Sequence
import argparse
from dataclasses import dataclass
import errno
import fcntl
import hmac
import ipaddress
import json
import math
import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import sys
import threading

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from oc_egress.control_ipc import get_peer_cred, read_launch_nonce, reject_duplicate_json_keys, validate_nonce_hex
from oc_egress.host_view import MSG_TRUNC_FLAG, connect_control_uds_safe

DEFAULT_TUN_MTU = 1500
MIN_TUN_MTU_IPV4 = 68
MIN_TUN_MTU_IPV6 = 1280
MAX_TUN_MTU = 65535
TUN_IFACE_NAME = "tun0"
TUN_IPV4_CIDR = str(ipaddress.IPv4Interface(((100 << 24) | (64 << 16) | 2, 30)))
TUN_IPV4_GW = str(ipaddress.IPv4Address((100 << 24) | (64 << 16) | 1))
TUN_IPV6_CIDR = str(ipaddress.IPv6Interface(((0xFD00 << 112) | (0x0C5A << 96) | 2, 126)))
TUN_IPV6_GW = str(ipaddress.IPv6Address((0xFD00 << 112) | (0x0C5A << 96) | 1))
TUN_SOCK_NAME = "tun.sock"
TUN_NONCE_FILENAME = "tun.nonce"
TUN_PING_GROUP_RANGE = "0 65534"
TUN_AUTH_TIMEOUT_S = 5.0
TUN_AUTH_MAX_BYTES = 1024

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000

SOCK_SEQPACKET_TYPE = getattr(socket, "SOCK_SEQPACKET", 5)
TRANSIENT_SEND_ERRNOS: frozenset[int] = frozenset({
    errno.EAGAIN,
    errno.EWOULDBLOCK,
    errno.ENOBUFS,
})

_OP_TUN_HELLO = "tun_hello"
_OP_TUN_HELLO_OK = "tun_hello_ok"
_KEY_NONCE = "nonce"
_IP_BIN = "/usr/bin/ip"
_NSENTER_BIN = "/usr/bin/nsenter"
_PING_GROUP_SYSCTL = Path("/proc/sys/net/ipv4/ping_group_range")
_UTF8 = "utf-8"


def _decode_strict_json_dict(raw: bytes, max_bytes: int) -> dict[str, object]:
    if not raw or len(raw) > max_bytes:
        raise ValueError("invalid auth frame size")
    try:
        parsed = json.loads(raw.decode(_UTF8), object_pairs_hook=reject_duplicate_json_keys)
    except ValueError as exc:
        raise ValueError("invalid auth JSON") from exc
    if not isinstance(parsed, dict):
        raise ValueError("auth frame must be a JSON object")
    return parsed


def _validate_positive_int(value: int, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValueError(f"{label} must be a positive integer")
    return value


def _validate_tun_mtu(mtu: int, *, ipv6: bool = False) -> int:
    min_mtu = MIN_TUN_MTU_IPV6 if ipv6 else MIN_TUN_MTU_IPV4
    if not isinstance(mtu, int) or isinstance(mtu, bool) or mtu < min_mtu or mtu > MAX_TUN_MTU:
        raise ValueError(f"mtu must be an integer in {min_mtu}..{MAX_TUN_MTU}, got {mtu!r}")
    return mtu


def _validate_positive_float(value: float, label: str) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{label} must be a positive finite number")
    return float(value)


def _recv_auth_frame(sock: socket.socket, timeout_s: float) -> bytes:
    _validate_positive_float(timeout_s, "timeout_s")
    prev_timeout = sock.gettimeout()
    sock.settimeout(timeout_s)
    try:
        data, _, flags, _ = sock.recvmsg(TUN_AUTH_MAX_BYTES + 1)
    finally:
        sock.settimeout(prev_timeout)
    if (flags & MSG_TRUNC_FLAG) or len(data) > TUN_AUTH_MAX_BYTES:
        raise PermissionError("truncated or oversized tun auth frame")
    if not data:
        raise PermissionError("tun peer closed before completing auth handshake")
    return data


def authenticate_tun_client(
    sock: socket.socket,
    nonce: str,
    timeout_s: float = TUN_AUTH_TIMEOUT_S,
) -> None:
    """Complete client-side SOCK_SEQPACKET tun_hello / tun_hello_ok handshake."""
    _validate_positive_float(timeout_s, "timeout_s")
    normalized = validate_nonce_hex(nonce)
    frame = json.dumps({_KEY_NONCE: normalized, "op": _OP_TUN_HELLO}, separators=(",", ":"), sort_keys=True).encode(
        _UTF8
    )
    prev_timeout = sock.gettimeout()
    sock.settimeout(timeout_s)
    try:
        if sock.send(frame) != len(frame):
            raise OSError("short tun_hello write")
    finally:
        sock.settimeout(prev_timeout)
    raw_reply = _recv_auth_frame(sock, timeout_s)
    reply = _decode_strict_json_dict(raw_reply, TUN_AUTH_MAX_BYTES)
    if reply != {"op": _OP_TUN_HELLO_OK}:
        raise PermissionError("unexpected tun auth reply")


def authenticate_tun_server(
    conn: socket.socket,
    expected_nonce: str,
    expected_uid: int | None = None,
    timeout_s: float = TUN_AUTH_TIMEOUT_S,
) -> tuple[int, int]:
    """Verify SO_PEERCRED UID and constant-time tun_hello nonce on router SOCK_SEQPACKET server."""
    normalized = validate_nonce_hex(expected_nonce)
    target_uid = os.getuid() if expected_uid is None else expected_uid
    if not isinstance(target_uid, int) or isinstance(target_uid, bool) or target_uid < 0:
        raise ValueError("expected_uid must be a non-negative integer")
    peer_pid, peer_uid, _ = get_peer_cred(conn)
    if peer_uid != target_uid:
        raise PermissionError(f"tun peer uid mismatch: {peer_uid} != {target_uid}")
    raw_hello = _recv_auth_frame(conn, timeout_s)
    try:
        hello = _decode_strict_json_dict(raw_hello, TUN_AUTH_MAX_BYTES)
    except ValueError as exc:
        raise PermissionError(str(exc)) from exc
    if set(hello.keys()) != {"op", _KEY_NONCE} or hello["op"] != _OP_TUN_HELLO:
        raise PermissionError("invalid tun_hello frame")
    supplied = hello[_KEY_NONCE]
    try:
        supplied_norm = validate_nonce_hex(supplied)  # type: ignore[arg-type]
    except ValueError as exc:
        raise PermissionError("invalid tun_hello nonce format") from exc
    if not hmac.compare_digest(supplied_norm, normalized):
        raise PermissionError("tun_hello nonce mismatch")
    reply = json.dumps({"op": _OP_TUN_HELLO_OK}, separators=(",", ":"), sort_keys=True).encode(_UTF8)
    prev_timeout = conn.gettimeout()
    conn.settimeout(timeout_s)
    try:
        if conn.send(reply) != len(reply):
            raise OSError("short tun_hello_ok write")
    finally:
        conn.settimeout(prev_timeout)
    return peer_pid, peer_uid


def connect_and_authenticate_tun(
    tun_dir: Path,
    router_pid: int,
    expected_uid: int,
    nonce: str,
    sock_name: str = TUN_SOCK_NAME,
    timeout_s: float = TUN_AUTH_TIMEOUT_S,
) -> socket.socket:
    """Connect symlink-free SOCK_SEQPACKET to router tun.sock and complete tun_hello auth."""
    sock = connect_control_uds_safe(
        tun_dir,
        sock_name,
        expected_relay_pid=router_pid,
        expected_uid=expected_uid,
        timeout_s=timeout_s,
        sock_type=SOCK_SEQPACKET_TYPE,
    )
    try:
        authenticate_tun_client(sock, nonce, timeout_s=timeout_s)
        return sock
    except BaseException:
        sock.close()
        raise


@dataclass
class TunPumpStats:
    """Counters recorded by the zero-parsing TUN <-> SOCK_SEQPACKET byte pump."""

    tun_to_uds_packets: int = 0
    uds_to_tun_packets: int = 0
    dropped_oversize_tun: int = 0
    dropped_oversize_uds: int = 0
    dropped_backpressure_uds: int = 0
    dropped_backpressure_tun: int = 0


def _forward_tun_to_uds(
    tun_fd: int,
    uds_sock: socket.socket,
    mtu: int,
    stats: TunPumpStats,
    read_fn: Callable[[int, int], bytes],
) -> bool:
    try:
        pkt = read_fn(tun_fd, mtu + 1)
    except BlockingIOError:
        return True
    except OSError:
        return False
    if not pkt:
        return False
    if len(pkt) > mtu:
        stats.dropped_oversize_tun += 1
        return True
    try:
        sent = uds_sock.send(pkt)
    except OSError as exc:
        if exc.errno in TRANSIENT_SEND_ERRNOS:
            stats.dropped_backpressure_uds += 1
            return True
        return False
    if sent != len(pkt):
        return False
    stats.tun_to_uds_packets += 1
    return True


def _forward_uds_to_tun(
    tun_fd: int,
    uds_sock: socket.socket,
    mtu: int,
    stats: TunPumpStats,
    write_fn: Callable[[int, bytes], int],
) -> bool:
    try:
        pkt, _, flags, _ = uds_sock.recvmsg(mtu + 1)
    except BlockingIOError:
        return True
    except OSError:
        return False
    if not pkt:
        return False
    if (flags & MSG_TRUNC_FLAG) or len(pkt) > mtu:
        stats.dropped_oversize_uds += 1
        return True
    try:
        written = write_fn(tun_fd, pkt)
    except OSError as exc:
        if exc.errno in TRANSIENT_SEND_ERRNOS:
            stats.dropped_backpressure_tun += 1
            return True
        return False
    if written != len(pkt):
        return False
    stats.uds_to_tun_packets += 1
    return True


def pump_tun_seqpacket_once(
    tun_fd: int,
    uds_sock: socket.socket,
    mtu: int,
    stats: TunPumpStats,
    *,
    poll_timeout_s: float = 0.2,
    select_fn: Callable[..., tuple[list[object], list[object], list[object]]] = select.select,
    read_fn: Callable[[int, int], bytes] = os.read,
    write_fn: Callable[[int, bytes], int] = os.write,
) -> bool:
    """Run one bounded select() cycle of the zero-parsing TUN <-> SOCK_SEQPACKET pump."""
    ready, _, _ = select_fn([tun_fd, uds_sock], [], [], poll_timeout_s)
    if tun_fd in ready and not _forward_tun_to_uds(tun_fd, uds_sock, mtu, stats, read_fn):
        return False
    if uds_sock in ready and not _forward_uds_to_tun(tun_fd, uds_sock, mtu, stats, write_fn):
        return False
    return True


def run_tun_seqpacket_pump(
    tun_fd: int,
    uds_sock: socket.socket,
    stop_event: threading.Event,
    *,
    mtu: int = DEFAULT_TUN_MTU,
    poll_timeout_s: float = 0.2,
    select_fn: Callable[..., tuple[list[object], list[object], list[object]]] = select.select,
    read_fn: Callable[[int, int], bytes] = os.read,
    write_fn: Callable[[int, bytes], int] = os.write,
) -> TunPumpStats:
    """Pump raw frames between tun_fd and SOCK_SEQPACKET until stop_event or permanent error."""
    _validate_tun_mtu(mtu, ipv6=False)
    _validate_positive_float(poll_timeout_s, "poll_timeout_s")
    stats = TunPumpStats()
    while not stop_event.is_set():
        keep_going = pump_tun_seqpacket_once(
            tun_fd,
            uds_sock,
            mtu,
            stats,
            poll_timeout_s=poll_timeout_s,
            select_fn=select_fn,
            read_fn=read_fn,
            write_fn=write_fn,
        )
        if not keep_going:
            break
    return stats


def configure_pod_tun_interface(
    *,
    mtu: int = DEFAULT_TUN_MTU,
    ipv6: bool = True,
    open_fn: Callable[[str, int], int] = os.open,
    ioctl_fn: Callable[[int, int, bytes], object] = fcntl.ioctl,
    set_blocking_fn: Callable[[int, bool], None] = os.set_blocking,
    run_cmd: Callable[..., object] = subprocess.run,
    ping_group_path: Path = _PING_GROUP_SYSCTL,
) -> int:
    """Open /dev/net/tun inside the pod netns, bring up tun0 + default routes, and set ping_group_range."""
    _validate_tun_mtu(mtu, ipv6=ipv6)
    tun_fd = open_fn("/dev/net/tun", os.O_RDWR | os.O_CLOEXEC)
    try:
        ifr = struct.pack("16sH22x", TUN_IFACE_NAME.encode("ascii"), IFF_TUN | IFF_NO_PI)
        ioctl_fn(tun_fd, TUNSETIFF, ifr)
        set_blocking_fn(tun_fd, False)
        ip_cmds: list[list[str]] = [
            [_IP_BIN, "link", "set", "dev", TUN_IFACE_NAME, "mtu", str(mtu), "up"],
            [_IP_BIN, "addr", "add", TUN_IPV4_CIDR, "dev", TUN_IFACE_NAME],
            [_IP_BIN, "route", "replace", "default", "via", TUN_IPV4_GW, "dev", TUN_IFACE_NAME],
        ]
        if ipv6:
            ip_cmds.extend(
                [
                    [_IP_BIN, "-6", "addr", "add", TUN_IPV6_CIDR, "dev", TUN_IFACE_NAME],
                    [_IP_BIN, "-6", "route", "replace", "default", "via", TUN_IPV6_GW, "dev", TUN_IFACE_NAME],
                ]
            )
        for cmd in ip_cmds:
            run_cmd(cmd, check=True, capture_output=True)
        # Never set net.ipv4.conf.tun0.route_localnet=1; only enable unprivileged ICMP echo range.
        ping_group_path.write_text(f"{TUN_PING_GROUP_RANGE}\n", encoding="ascii")
        return tun_fd
    except BaseException:
        os.close(tun_fd)
        raise


def build_tun_bridge_nsenter_argv(
    infra_pid: int,
    router_pid: int,
    expected_uid: int,
    tun_dir: Path,
    nonce_path: Path,
    *,
    ipv6: bool = True,
    mtu: int = DEFAULT_TUN_MTU,
    podman_cmd: Sequence[str] = ("podman",),
    python_bin: str = sys.executable,
    script_path: Path | None = None,
) -> list[str]:
    """Build hardened podman unshare nsenter argv to launch the host-side TUN byte pump."""
    _validate_positive_int(infra_pid, "infra_pid")
    _validate_positive_int(router_pid, "router_pid")
    _validate_tun_mtu(mtu, ipv6=ipv6)
    if not isinstance(expected_uid, int) or isinstance(expected_uid, bool) or expected_uid < 0:
        raise ValueError("expected_uid must be a non-negative integer")
    if not tun_dir.is_absolute() or not nonce_path.is_absolute():
        raise ValueError("tun_dir and nonce_path must be absolute paths")
    if not python_bin or not os.path.isabs(python_bin):
        raise ValueError("python_bin must be an absolute path")
    entry_script = Path(__file__).resolve() if script_path is None else script_path
    if not entry_script.is_absolute() or os.fspath(entry_script).startswith("-"):
        raise ValueError("script_path must be an absolute path")
    args = [
        *podman_cmd,
        "unshare",
        _NSENTER_BIN,
        "-t",
        str(infra_pid),
        "-n",
        "--",
        python_bin,
        "-IB",
        os.fspath(entry_script),
        "--router-pid",
        str(router_pid),
        "--expected-uid",
        str(expected_uid),
        "--tun-dir",
        os.fspath(tun_dir),
        "--nonce-file",
        os.fspath(nonce_path),
        "--mtu",
        str(mtu),
    ]
    if not ipv6:
        args.append("--no-ipv6")
    return args


def parse_tun_bridge_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the host-side TUN <-> SOCK_SEQPACKET byte pump."""
    parser = argparse.ArgumentParser(prog="oc_egress.tun_bridge")
    parser.add_argument("--router-pid", type=int, required=True)
    parser.add_argument("--expected-uid", type=int, required=True)
    parser.add_argument("--tun-dir", type=Path, required=True)
    parser.add_argument("--nonce-file", type=Path, required=True)
    parser.add_argument("--mtu", type=int, default=DEFAULT_TUN_MTU)
    parser.add_argument("--no-ipv6", action="store_true")
    return parser.parse_args(argv)


def _resolve_under_root(candidate: Path, allowed_root: Path) -> Path:
    if not candidate.is_absolute() or ".." in candidate.parts or candidate.is_symlink():
        raise PermissionError("invalid runtime path")
    root_real = os.path.realpath(os.fspath(allowed_root))
    parent_real = os.path.realpath(os.fspath(candidate.parent))
    resolved = os.path.normpath(os.path.join(parent_real, candidate.name))
    if not resolved.startswith(root_real + os.sep):
        raise PermissionError("path escapes allowed runtime root")
    return Path(resolved)


def _default_runtime_root() -> Path:
    raw = os.environ.get("XDG_RUNTIME_DIR", "")
    if not raw or not os.path.isabs(raw):
        raise PermissionError("XDG_RUNTIME_DIR must be an absolute path")
    return Path(raw)


def run_tun_bridge_cli(
    argv: Sequence[str] | None = None,
    *,
    allowed_root: Path | None = None,
    connect_fn: Callable[..., socket.socket] = connect_and_authenticate_tun,
    configure_fn: Callable[..., int] = configure_pod_tun_interface,
    pump_fn: Callable[..., TunPumpStats] = run_tun_seqpacket_pump,
    close_fd_fn: Callable[[int], None] = os.close,
    install_signals: bool = True,
) -> int:
    """Authenticate to router tun.sock first, configure pod tun0, and pump until exit."""
    args = parse_tun_bridge_args(argv)
    ipv6_enabled = not args.no_ipv6
    _validate_tun_mtu(args.mtu, ipv6=ipv6_enabled)
    root = _default_runtime_root() if allowed_root is None else allowed_root
    safe_tun_dir = _resolve_under_root(args.tun_dir, root)
    safe_nonce_file = _resolve_under_root(args.nonce_file, root)
    nonce = read_launch_nonce(safe_nonce_file)
    stop_event = threading.Event()
    if install_signals:
        def _stop_handler(_signum: int, _frame: object) -> None:
            stop_event.set()

        signal.signal(signal.SIGTERM, _stop_handler)
        signal.signal(signal.SIGINT, _stop_handler)
    uds_sock = connect_fn(safe_tun_dir, args.router_pid, args.expected_uid, nonce)
    tun_fd: int | None = None
    try:
        uds_sock.setblocking(False)
        tun_fd = configure_fn(mtu=args.mtu, ipv6=ipv6_enabled)
        pump_fn(tun_fd, uds_sock, stop_event, mtu=args.mtu)
    finally:
        if tun_fd is not None:
            close_fd_fn(tun_fd)
        uds_sock.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(run_tun_bridge_cli())
