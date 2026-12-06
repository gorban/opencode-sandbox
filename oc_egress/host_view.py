"""Host-side live network view (Linux dual-socket NETLINK_ROUTE) and Placement 4-D IPC client."""

from __future__ import annotations

from contextlib import suppress
import errno
import ipaddress
import os
from pathlib import Path
import select
import socket
import stat
import struct
import threading
import time
from typing import Callable, Protocol

from .config import (
    CONTROL_RPC_TIMEOUT_S,
    HEARTBEAT_INTERVAL_S,
    HostSnapshot,
    IPAddress,
    IPNetwork,
    RouteLookupResult,
)
from .control_ipc import (
    decode_control_frame,
    encode_control_frame,
    get_peer_cred,
    read_control_line,
    validate_ip_string,
)
from .policy import WELL_KNOWN_NAT64, extract_rfc6052_v4, is_valid_reference_route

NETLINK_ROUTE = 0
NLMSG_NOOP = 1
NLMSG_ERROR = 2
NLMSG_DONE = 3
NLM_F_REQUEST = 0x0001
NLM_F_DUMP = 0x0300

RTM_NEWADDR = 20
RTM_GETADDR = 22
RTM_NEWROUTE = 24
RTM_GETROUTE = 26
RTM_F_FIB_MATCH = 0x2000

IFA_ADDRESS = 1
IFA_LOCAL = 2

RTA_DST = 1
RTA_OIF = 4
RTA_GATEWAY = 5
RTA_TABLE = 15
RTA_UID = 25

RT_SCOPE_UNIVERSE = 0
RT_SCOPE_LINK = 253

RTMGRP_IPV4_IFADDR = 0x0010
RTMGRP_IPV4_ROUTE = 0x0040
RTMGRP_IPV6_IFADDR = 0x0100
RTMGRP_IPV6_ROUTE = 0x0400
MCAST_GROUPS = RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_IFADDR | RTMGRP_IPV6_ROUTE

RTN_NAMES: dict[int, str] = {
    0: "UNSPEC",
    1: "UNICAST",
    2: "LOCAL",
    3: "BROADCAST",
    4: "ANYCAST",
    5: "MULTICAST",
    6: "BLACKHOLE",
    7: "UNREACHABLE",
    8: "PROHIBIT",
    9: "THROW",
    10: "NAT",
    11: "XRESOLVE",
}

# Half-space reference probes constructed as integers (avoids hardcoded IP string literals)
REF_V4_LOW = ipaddress.IPv4Address(0x01010101)
REF_V4_HIGH = ipaddress.IPv4Address(0xC6290004)
REF_V6_LOW = ipaddress.IPv6Address((0x2606 << 112) | (0x4700 << 96) | (0x4700 << 80) | 0x1111)
REF_V6_HIGH = ipaddress.IPv6Address((0x2801 << 112) | (0x01B8 << 96) | (0x0010 << 80) | 0x000B)
RFC7050_V4_TARGETS: frozenset[ipaddress.IPv4Address] = frozenset({
    ipaddress.IPv4Address(0xC00000AA),
    ipaddress.IPv4Address(0xC00000AB),
})
RFC7050_PREFIX_LENS: tuple[int, ...] = (96, 64, 56, 48, 40, 32)
MSG_TRUNC_FLAG = getattr(socket, "MSG_TRUNC", 0x20)
O_PATH_FLAG = getattr(os, "O_PATH", 0x200000)
_RTMSG_FMT = "=BBBBBBBBI"
_IFADDR_FMT = "=BBBBI"
_NLMSG_HDR_FMT = "=IHHII"


class HostViewBackend(Protocol):
    """Platform-independent host network view port (Linux netlink; future macOS PF_ROUTE)."""

    def capture_snapshot(self) -> HostSnapshot:
        """Capture a complete host address, on-link prefix, NAT64, and reference-route snapshot."""

    def check_route(self, ip: IPAddress) -> RouteLookupResult | None:
        """Query the host FIB for the route selected for ip."""

    def close(self) -> None:
        """Release underlying OS descriptors."""


def _align4(length: int) -> int:
    return (length + 3) & ~3


def build_nlattr(attr_type: int, payload: bytes) -> bytes:
    """Encode a 4-byte aligned netlink attribute."""
    raw_len = 4 + len(payload)
    padded = _align4(raw_len)
    return struct.pack("=HH", raw_len, attr_type) + payload + b"\x00" * (padded - raw_len)


def build_nlmsg(msg_type: int, flags: int, seq: int, pid: int, body: bytes) -> bytes:
    """Encode a netlink message header + body."""
    total_len = 16 + len(body)
    return struct.pack(_NLMSG_HDR_FMT, total_len, msg_type, flags, seq, pid) + body


def parse_netlink_attrs(payload: bytes, offset: int) -> dict[int, bytes]:
    """Parse rtattr TLV sequence starting at offset, failing closed on truncation."""
    attrs: dict[int, bytes] = {}
    pos = offset
    total = len(payload)
    while pos < total:
        if pos + 4 > total:
            raise ValueError("truncated netlink attribute header")
        rta_len, rta_type = struct.unpack_from("=HH", payload, pos)
        if rta_len < 4 or pos + rta_len > total:
            raise ValueError("invalid netlink attribute length")
        attrs[rta_type & 0x3FFF] = payload[pos + 4 : pos + rta_len]
        pos += _align4(rta_len)
    return attrs


def _raise_if_nlmsg_error(body: bytes) -> None:
    if len(body) < 4:
        raise ValueError("truncated NLMSG_ERROR")
    err_code = struct.unpack_from("=i", body, 0)[0]
    if err_code != 0:
        raise OSError(-err_code, os.strerror(-err_code))


def _unpack_nlmsg_at(data: bytes, pos: int) -> tuple[int, int, int, bytes, int]:
    if pos + 16 > len(data):
        raise ValueError("truncated netlink message header")
    nl_len, nl_type, _, nl_seq, nl_pid = struct.unpack_from(_NLMSG_HDR_FMT, data, pos)
    if nl_len < 16 or pos + nl_len > len(data):
        raise ValueError("invalid netlink message length")
    return nl_type, nl_seq, nl_pid, data[pos + 16 : pos + nl_len], pos + _align4(nl_len)


def parse_nlmsg_stream(
    data: bytes,
    expected_seq: int,
    expected_pid: int,
) -> tuple[list[tuple[int, bytes]], bool]:
    """Parse a raw netlink datagram into [(msg_type, body), ...] and done flag."""
    messages: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(data):
        nl_type, nl_seq, nl_pid, body, pos = _unpack_nlmsg_at(data, pos)
        if nl_seq != expected_seq or nl_pid not in (0, expected_pid) or nl_type == NLMSG_NOOP:
            continue
        if nl_type == NLMSG_DONE:
            return messages, True
        if nl_type == NLMSG_ERROR:
            _raise_if_nlmsg_error(body)
            continue
        messages.append((nl_type, body))
    return messages, False


def _bytes_to_ip(raw: bytes, family: int) -> IPAddress:
    if family == socket.AF_INET and len(raw) == 4:
        return ipaddress.IPv4Address(raw)
    if family == socket.AF_INET6 and len(raw) == 16:
        return ipaddress.IPv6Address(raw)
    raise ValueError("invalid address byte length for family")


def _extract_ifaddr_body(
    body: bytes,
    host_ips: set[IPAddress],
    prefixes: set[IPNetwork],
) -> None:
    if len(body) < 8:
        raise ValueError("truncated ifaddrmsg")
    family, prefixlen, _, _, _ = struct.unpack_from(_IFADDR_FMT, body, 0)
    if family not in (socket.AF_INET, socket.AF_INET6):
        return
    attrs = parse_netlink_attrs(body, 8)
    for attr_id in (IFA_LOCAL, IFA_ADDRESS):
        raw = attrs.get(attr_id)
        if raw is None:
            continue
        addr = _bytes_to_ip(raw, family)
        host_ips.add(addr)
        if prefixlen > 0:
            prefixes.add(ipaddress.ip_network((addr, prefixlen), strict=False))


def parse_ifaddr_messages(
    messages: list[tuple[int, bytes]],
) -> tuple[frozenset[IPAddress], tuple[IPNetwork, ...]]:
    """Extract ALL host interface IPs (IFA_LOCAL + IFA_ADDRESS) and /prefixlen networks."""
    host_ips: set[IPAddress] = set()
    prefixes: set[IPNetwork] = set()
    for msg_type, body in messages:
        if msg_type == RTM_NEWADDR:
            _extract_ifaddr_body(body, host_ips, prefixes)
    return frozenset(host_ips), tuple(sorted(prefixes, key=lambda n: (n.version, str(n))))


def _extract_onlink_prefix(body: bytes) -> IPNetwork | None:
    if len(body) < 12:
        raise ValueError("truncated rtmsg")
    family, dst_len, _, _, _, _, scope, rtype, _ = struct.unpack_from(_RTMSG_FMT, body, 0)
    if family not in (socket.AF_INET, socket.AF_INET6) or dst_len == 0:
        return None
    if RTN_NAMES.get(rtype) != "UNICAST":
        return None
    max_ref = 1 if family == socket.AF_INET else 4
    if scope == RT_SCOPE_UNIVERSE and dst_len <= max_ref:
        return None
    attrs = parse_netlink_attrs(body, 12)
    if (scope != RT_SCOPE_LINK and RTA_GATEWAY in attrs) or RTA_DST not in attrs:
        return None
    dst_ip = _bytes_to_ip(attrs[RTA_DST], family)
    return ipaddress.ip_network((dst_ip, dst_len), strict=False)


def parse_route_dump_onlink(messages: list[tuple[int, bytes]]) -> tuple[IPNetwork, ...]:
    """Extract on-link and gateway-less non-default prefixes from an RTM_GETROUTE dump."""
    prefixes: set[IPNetwork] = set()
    for msg_type, body in messages:
        if msg_type != RTM_NEWROUTE:
            continue
        net = _extract_onlink_prefix(body)
        if net is not None:
            prefixes.add(net)
    return tuple(sorted(prefixes, key=lambda n: (n.version, str(n))))


def parse_single_route(body: bytes, expected_family: int) -> RouteLookupResult:
    """Decode one RTM_NEWROUTE response from an RTM_F_FIB_MATCH query."""
    if len(body) < 12:
        raise ValueError("truncated single rtmsg")
    family, dst_len, _, _, table_byte, _, scope, rtype, _ = struct.unpack_from(_RTMSG_FMT, body, 0)
    if family != expected_family:
        raise ValueError("route response family mismatch")
    attrs = parse_netlink_attrs(body, 12)
    table = table_byte
    if RTA_TABLE in attrs and len(attrs[RTA_TABLE]) == 4:
        table = struct.unpack_from("=I", attrs[RTA_TABLE], 0)[0]
    gateway: str | None = None
    if RTA_GATEWAY in attrs:
        gateway = str(_bytes_to_ip(attrs[RTA_GATEWAY], family))
    oif: int | None = None
    if RTA_OIF in attrs and len(attrs[RTA_OIF]) == 4:
        oif = struct.unpack_from("=I", attrs[RTA_OIF], 0)[0]
    ver = 4 if family == socket.AF_INET else 6
    return RouteLookupResult(
        family=ver,
        rtype=RTN_NAMES.get(rtype, f"TYPE_{rtype}"),
        scope=scope,
        dst_len=dst_len,
        table=table,
        gateway=gateway,
        oif=oif,
        error=None,
    )


def detect_nat64_prefixes(
    resolve_ipv4only: Callable[[], list[ipaddress.IPv6Address]],
    has_v4_default: bool,
) -> tuple[bool, tuple[ipaddress.IPv6Network, ...]]:
    """Detect RFC 7050 NAT64 well-known / network-specific PREF64 prefixes."""
    try:
        answers = resolve_ipv4only()
    except OSError:
        return False, ()
    has_wkp = False
    nsp: set[ipaddress.IPv6Network] = set()
    for addr in answers:
        if addr in WELL_KNOWN_NAT64 and extract_rfc6052_v4(addr, 96) in RFC7050_V4_TARGETS:
            has_wkp = True
            continue
        for prefix_len in RFC7050_PREFIX_LENS:
            if extract_rfc6052_v4(addr, prefix_len) in RFC7050_V4_TARGETS:
                nsp.add(ipaddress.IPv6Network((addr, prefix_len), strict=False))
                break
    ipv6_only_nat64 = (not has_v4_default) and has_wkp
    return ipv6_only_nat64, tuple(sorted(nsp, key=str))


def default_resolve_ipv4only() -> list[ipaddress.IPv6Address]:
    """Resolve ipv4only.arpa AAAA records via the host resolver (RFC 7050)."""
    infos = socket.getaddrinfo("ipv4only.arpa", None, socket.AF_INET6, socket.SOCK_STREAM)
    return [ipaddress.IPv6Address(info[4][0]) for info in infos]


class LinuxNetlinkHostView:
    """Dual-socket Linux NETLINK_ROUTE HostViewBackend (synchronous req + multicast watcher)."""

    def __init__(
        self,
        dial_uid: int | None = None,
        resolve_ipv4only: Callable[[], list[ipaddress.IPv6Address]] = default_resolve_ipv4only,
        req_sock: socket.socket | None = None,
        mcast_sock: socket.socket | None = None,
        clock: Callable[[], float] = time.monotonic,
        req_sock_factory: Callable[[], socket.socket] | None = None,
    ) -> None:
        self._dial_uid = os.getuid() if dial_uid is None else dial_uid
        self._resolve_ipv4only = resolve_ipv4only
        self._clock = clock
        self._seq_lock = threading.Lock()
        self._seq = 1
        self._req_sock_factory = self._open_req_socket if req_sock_factory is None else req_sock_factory
        self._req_sock = self._req_sock_factory() if req_sock is None else req_sock
        self._local_pid = self._req_sock.getsockname()[0]
        self._mcast_sock = self._open_mcast_socket() if mcast_sock is None else mcast_sock

    def _reset_req_socket(self) -> None:
        with suppress(OSError):
            self._req_sock.close()
        self._req_sock = self._req_sock_factory()
        self._local_pid = self._req_sock.getsockname()[0]

    @staticmethod
    def _open_req_socket() -> socket.socket:
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_CLOEXEC, NETLINK_ROUTE)
        sock.bind((0, 0))
        sock.settimeout(2.0)
        return sock

    @staticmethod
    def _open_mcast_socket() -> socket.socket:
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_CLOEXEC, NETLINK_ROUTE)
        sock.bind((0, MCAST_GROUPS))
        sock.setblocking(False)
        return sock

    def _next_seq(self) -> int:
        seq = self._seq
        self._seq += 1
        return seq

    def _recv_checked(self, sock: socket.socket) -> bytes:
        data, _, msg_flags, _ = sock.recvmsg(65536)
        if msg_flags & MSG_TRUNC_FLAG:
            raise OSError(errno.EMSGSIZE, "netlink message truncated")
        return data

    def _dump(self, msg_type: int, body: bytes) -> list[tuple[int, bytes]]:
        with self._seq_lock:
            seq = self._next_seq()
            packet = build_nlmsg(msg_type, NLM_F_REQUEST | NLM_F_DUMP, seq, self._local_pid, body)
            try:
                self._req_sock.settimeout(2.0)
                self._req_sock.send(packet)
                collected: list[tuple[int, bytes]] = []
                while True:
                    raw = self._recv_checked(self._req_sock)
                    batch, done = parse_nlmsg_stream(raw, seq, self._local_pid)
                    collected.extend(batch)
                    if done:
                        return collected
            except TimeoutError:
                self._reset_req_socket()
                raise
            except OSError as exc:
                if exc.errno == errno.EMSGSIZE:
                    self._reset_req_socket()
                raise

    def _route_error(self, version: int, message: str) -> RouteLookupResult:
        return RouteLookupResult(
            family=version,
            rtype="ERROR",
            scope=-1,
            dst_len=-1,
            table=-1,
            gateway=None,
            oif=None,
            error=message,
        )

    def _recv_matching_route(self, seq: int, family: int, deadline: float) -> RouteLookupResult | None:
        while True:
            remaining = deadline - self._clock()
            if remaining <= 0:
                raise TimeoutError("netlink route lookup deadline exceeded")
            self._req_sock.settimeout(max(0.01, remaining))
            raw = self._recv_checked(self._req_sock)
            messages, done = parse_nlmsg_stream(raw, seq, self._local_pid)
            for msg_type, body in messages:
                if msg_type == RTM_NEWROUTE:
                    return parse_single_route(body, family)
            if done:
                return None

    def check_route(self, ip: IPAddress) -> RouteLookupResult | None:
        """Query kernel FIB for ip using RTM_GETROUTE | RTM_F_FIB_MATCH + RTA_UID."""
        family = socket.AF_INET if ip.version == 4 else socket.AF_INET6
        dst_len = 32 if ip.version == 4 else 128
        rtmsg = struct.pack(_RTMSG_FMT, family, dst_len, 0, 0, 0, 0, 0, 0, RTM_F_FIB_MATCH)
        attrs = build_nlattr(RTA_DST, ip.packed) + build_nlattr(RTA_UID, struct.pack("=I", self._dial_uid))
        with self._seq_lock:
            seq = self._next_seq()
            packet = build_nlmsg(RTM_GETROUTE, NLM_F_REQUEST, seq, self._local_pid, rtmsg + attrs)
            deadline = self._clock() + CONTROL_RPC_TIMEOUT_S
            try:
                self._req_sock.settimeout(2.0)
                self._req_sock.send(packet)
                return self._recv_matching_route(seq, family, deadline)
            except TimeoutError as exc:
                self._reset_req_socket()
                return self._route_error(ip.version, str(exc))
            except OSError as exc:
                if exc.errno == errno.EMSGSIZE:
                    self._reset_req_socket()
                return self._route_error(ip.version, str(exc))

    def capture_snapshot(self) -> HostSnapshot:
        """Capture complete host addresses, on-link prefixes, NAT64 flags, and reference routes."""
        addr_msgs = self._dump(RTM_GETADDR, struct.pack(_IFADDR_FMT, socket.AF_UNSPEC, 0, 0, 0, 0))
        host_ips, iface_prefixes = parse_ifaddr_messages(addr_msgs)
        route_msgs = self._dump(RTM_GETROUTE, struct.pack(_RTMSG_FMT, socket.AF_UNSPEC, 0, 0, 0, 0, 0, 0, 0, 0))
        onlink_prefixes = parse_route_dump_onlink(route_msgs)
        all_prefixes = tuple(sorted(set(iface_prefixes) | set(onlink_prefixes), key=lambda n: (n.version, str(n))))
        ref_v4_low = self.check_route(REF_V4_LOW)
        ref_v4_high = self.check_route(REF_V4_HIGH)
        ref_v6_low = self.check_route(REF_V6_LOW)
        ref_v6_high = self.check_route(REF_V6_HIGH)
        has_v4_default = is_valid_reference_route(ref_v4_low, 4) or is_valid_reference_route(ref_v4_high, 4)
        ipv6_only_nat64, pref64s = detect_nat64_prefixes(self._resolve_ipv4only, has_v4_default)
        return HostSnapshot(
            captured_at=self._clock(),
            host_ips=host_ips,
            host_and_onlink_prefixes=all_prefixes,
            ipv6_only_nat64=ipv6_only_nat64,
            network_specific_pref64s=pref64s,
            ref_v4_low=ref_v4_low,
            ref_v4_high=ref_v4_high,
            ref_v6_low=ref_v6_low,
            ref_v6_high=ref_v6_high,
        )

    def poll_mcast_change(self, timeout_s: float = 0.2) -> bool:
        """Wait up to timeout_s for a netlink multicast event (True on event or ENOBUFS)."""
        ready, _, _ = select.select([self._mcast_sock], [], [], timeout_s)
        if not ready:
            return False
        changed = False
        while True:
            try:
                data = self._mcast_sock.recv(65536)
                if not data:
                    break
                changed = True
            except BlockingIOError:
                break
            except OSError as exc:
                if exc.errno == errno.ENOBUFS:
                    return True
                raise
        return changed

    def close(self) -> None:
        """Close both NETLINK_ROUTE sockets."""
        with suppress(OSError):
            self._req_sock.close()
        with suppress(OSError):
            self._mcast_sock.close()


ALLOWED_UDS_SOCK_TYPES: frozenset[int] = frozenset({
    socket.SOCK_STREAM,
    getattr(socket, "SOCK_SEQPACKET", 5),
})


def _validate_uds_connect_args(
    expected_relay_pid: int,
    sock_name: str,
    expected_uid: int | None,
    sock_type: int,
) -> int:
    if not isinstance(expected_relay_pid, int) or isinstance(expected_relay_pid, bool) or expected_relay_pid <= 0:
        raise ValueError("expected_relay_pid must be a positive integer")
    if not sock_name or "/" in sock_name or sock_name in (".", ".."):
        raise ValueError("sock_name must be a single path segment")
    if isinstance(sock_type, bool) or sock_type not in ALLOWED_UDS_SOCK_TYPES:
        raise ValueError(f"unsupported UDS sock_type: {sock_type!r}")
    if expected_uid is None:
        return os.getuid()
    if not isinstance(expected_uid, int) or isinstance(expected_uid, bool) or expected_uid < 0:
        raise ValueError("expected_uid must be a non-negative integer")
    return expected_uid


def connect_control_uds_safe(
    ctrl_dir: Path,
    sock_name: str,
    expected_relay_pid: int,
    expected_uid: int | None = None,
    timeout_s: float = CONTROL_RPC_TIMEOUT_S,
    sock_type: int = socket.SOCK_STREAM,
) -> socket.socket:
    """Symlink-free O_PATH|O_NOFOLLOW + /proc/self/fd connect with mandatory SO_PEERCRED check."""
    target_uid = _validate_uds_connect_args(expected_relay_pid, sock_name, expected_uid, sock_type)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    dir_fd = os.open(os.fspath(ctrl_dir), dir_flags)
    try:
        path_fd = os.open(sock_name, O_PATH_FLAG | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)
    try:
        st = os.fstat(path_fd)
        if not stat.S_ISSOCK(st.st_mode):
            raise PermissionError("control path is not a Unix domain socket")
        if st.st_uid != target_uid:
            raise PermissionError(f"control socket owner uid mismatch: {st.st_uid} != {target_uid}")
        sock = socket.socket(socket.AF_UNIX, sock_type)
        try:
            sock.settimeout(timeout_s)
            sock.connect(f"/proc/self/fd/{path_fd}")
            peer_pid, peer_uid, _ = get_peer_cred(sock)
            if peer_uid != target_uid or peer_pid != expected_relay_pid:
                raise PermissionError(
                    f"control peer mismatch: pid={peer_pid} uid={peer_uid} "
                    f"(expected pid={expected_relay_pid} uid={target_uid})"
                )
            return sock
        except BaseException:
            sock.close()
            raise
    finally:
        os.close(path_fd)


class HostViewControlClient:
    """Host-side Placement 4-D IPC client serving snapshots, route queries, and revocations."""

    def __init__(
        self,
        sock: socket.socket,
        backend: HostViewBackend,
        nonce: str,
        heartbeat_interval_s: float = HEARTBEAT_INTERVAL_S,
        rpc_timeout_s: float = CONTROL_RPC_TIMEOUT_S,
    ) -> None:
        self._sock = sock
        self._backend = backend
        self._nonce = nonce
        self._heartbeat_interval_s = heartbeat_interval_s
        self._rpc_timeout_s = rpc_timeout_s
        self._send_lock = threading.Lock()
        self._stop = threading.Event()
        self._buf = bytearray()

    def authenticate_and_push_initial(self) -> HostSnapshot:
        """Complete hello nonce handshake and push the first HostSnapshot."""
        self._send_frame({"op": "hello", "nonce": self._nonce})
        line = read_control_line(self._sock, self._buf, timeout_s=self._rpc_timeout_s)
        if line is None:
            raise PermissionError("relay closed control channel before hello_ok")
        reply = decode_control_frame(line)
        if reply != {"op": "hello_ok"}:
            raise PermissionError("unexpected control hello reply")
        return self.push_snapshot()

    def _send_frame(self, frame: dict[str, object]) -> None:
        payload = encode_control_frame(frame)
        with self._send_lock:
            self._sock.sendall(payload)

    def push_snapshot(self) -> HostSnapshot:
        """Capture and push a fresh HostSnapshot to the relay."""
        snap = self._backend.capture_snapshot()
        self._send_frame({"op": "snapshot", "snapshot": snap.to_dict()})
        return snap

    def handle_one_request(self, timeout_s: float = 0.2) -> bool:
        """Process one incoming route_query frame if available. Returns False on EOF/error."""
        try:
            line = read_control_line(self._sock, self._buf, timeout_s=timeout_s)
        except TimeoutError:
            return True
        except (OSError, ValueError):
            return False
        if line is None:
            return False
        try:
            frame = decode_control_frame(line)
            if set(frame.keys()) != {"op", "id", "ip"} or frame["op"] != "route_query":
                return False
            req_id = frame["id"]
            if not isinstance(req_id, int) or isinstance(req_id, bool):
                return False
            target_ip = validate_ip_string(frame["ip"])
            result = self._backend.check_route(target_ip)
            self._send_frame({
                "op": "route_result",
                "id": req_id,
                "result": None if result is None else result.to_dict(),
            })
        except (OSError, ValueError):
            return False
        return True

    def serve_forever(
        self,
        poll_change: Callable[[float], bool] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Serve route queries, periodic heartbeats, and live multicast refreshes until stopped."""
        last_push = clock()
        try:
            while not self._stop.is_set():
                if not self.handle_one_request(timeout_s=0.1):
                    break
                now = clock()
                try:
                    mcast_changed = poll_change(0.0) if poll_change is not None else False
                except OSError:
                    break
                if mcast_changed or (now - last_push) >= self._heartbeat_interval_s:
                    try:
                        self.push_snapshot()
                    except OSError:
                        break
                    last_push = clock()
        finally:
            self.revoke()
            self.close()

    def revoke(self) -> None:
        """Push an immediate revoke frame and stop the serving loop."""
        self._stop.set()
        with suppress(OSError):
            self._send_frame({"op": "revoke"})

    def close(self) -> None:
        """Stop serving and close the control socket."""
        self._stop.set()
        with suppress(OSError):
            self._sock.shutdown(socket.SHUT_RDWR)
        with suppress(OSError):
            self._sock.close()
