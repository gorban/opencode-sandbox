"""Unit and adversarial tests for oc_egress.host_view and oc_egress.control_ipc."""

from __future__ import annotations

import errno
import ipaddress
import json
import os
from pathlib import Path
import queue
import socket
import struct
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

from oc_egress.config import HostSnapshot, RouteLookupResult
from oc_egress.control_ipc import (
    MAX_CONTROL_LINE_BYTES,
    RelayControlChannel,
    decode_control_frame,
    encode_control_frame,
    get_peer_cred,
    read_control_line,
    read_launch_nonce,
    validate_ip_string,
)
from oc_egress.host_view import (
    IFA_ADDRESS,
    IFA_LOCAL,
    MSG_TRUNC_FLAG,
    NLMSG_DONE,
    NLMSG_ERROR,
    NLMSG_NOOP,
    RTA_DST,
    RTA_GATEWAY,
    RTA_OIF,
    RTA_TABLE,
    RT_SCOPE_LINK,
    RT_SCOPE_UNIVERSE,
    RTM_NEWADDR,
    RTM_NEWROUTE,
    HostViewControlClient,
    LinuxNetlinkHostView,
    build_nlattr,
    build_nlmsg,
    connect_control_uds_safe,
    default_resolve_ipv4only,
    detect_nat64_prefixes,
    parse_ifaddr_messages,
    parse_netlink_attrs,
    parse_nlmsg_stream,
    parse_route_dump_onlink,
    parse_single_route,
)


def _sample_route(family: int = 4, dst_len: int = 0) -> RouteLookupResult:
    return RouteLookupResult(
        family=family,
        rtype="UNICAST",
        scope=RT_SCOPE_UNIVERSE,
        dst_len=dst_len,
        table=254,
        gateway="192.0.2.1" if family == 4 else "fe80::1",
        oif=2,
        error=None,
    )


def _sample_snapshot(captured_at: float = 100.0) -> HostSnapshot:
    return HostSnapshot(
        captured_at=captured_at,
        host_ips=frozenset({ipaddress.ip_address("192.168.1.10")}),
        host_and_onlink_prefixes=(ipaddress.ip_network("192.168.1.0/24"),),
        ipv6_only_nat64=False,
        network_specific_pref64s=(),
        ref_v4_low=_sample_route(4),
        ref_v4_high=_sample_route(4),
        ref_v6_low=_sample_route(6),
        ref_v6_high=_sample_route(6),
    )


class NetlinkBinaryParserTests(unittest.TestCase):
    def test_parse_attrs_and_nlmsg_stream(self) -> None:
        raw_attrs = build_nlattr(IFA_LOCAL, ipaddress.IPv4Address("192.168.1.10").packed)
        parsed = parse_netlink_attrs(raw_attrs, 0)
        self.assertEqual(parsed[IFA_LOCAL], ipaddress.IPv4Address("192.168.1.10").packed)

        with self.assertRaises(ValueError):
            parse_netlink_attrs(b"\x01\x02", 0)
        with self.assertRaises(ValueError):
            parse_netlink_attrs(struct.pack("=HH", 2, 1), 0)

        # Build stream with wrong-seq (skipped), NOOP, NLMSG_ERROR(0), valid msg, DONE
        body = b"abcd"
        stream = (
            build_nlmsg(RTM_NEWADDR, 0, seq=99, pid=100, body=body)
            + build_nlmsg(NLMSG_NOOP, 0, seq=1, pid=100, body=b"")
            + build_nlmsg(NLMSG_ERROR, 0, seq=1, pid=100, body=struct.pack("=i", 0))
            + build_nlmsg(RTM_NEWADDR, 0, seq=1, pid=100, body=body)
            + build_nlmsg(NLMSG_DONE, 0, seq=1, pid=100, body=b"")
        )
        msgs, done = parse_nlmsg_stream(stream, expected_seq=1, expected_pid=100)
        self.assertTrue(done)
        self.assertEqual(msgs, [(RTM_NEWADDR, body)])

        # NLMSG_ERROR with errno raises OSError
        err_stream = build_nlmsg(NLMSG_ERROR, 0, seq=1, pid=100, body=struct.pack("=i", -errno.EACCES))
        with self.assertRaises(PermissionError):
            parse_nlmsg_stream(err_stream, expected_seq=1, expected_pid=100)

        # Truncated/invalid nlmsg errors
        with self.assertRaises(ValueError):
            parse_nlmsg_stream(b"\x00" * 4, 1, 100)
        with self.assertRaises(ValueError):
            parse_nlmsg_stream(struct.pack("=IHHII", 8, 1, 0, 1, 100), 1, 100)
        with self.assertRaises(ValueError):
            parse_nlmsg_stream(build_nlmsg(NLMSG_ERROR, 0, 1, 100, b"\x00\x00"), 1, 100)

    def test_parse_ifaddr_both_local_and_address_and_route_dump_onlink(self) -> None:
        # IPv4 point-to-point interface with BOTH IFA_LOCAL and IFA_ADDRESS + IPv6 GUA + ignored AF_PACKET
        v4_body = (
            struct.pack("=BBBBI", socket.AF_INET, 24, 0, 0, 2)
            + build_nlattr(IFA_LOCAL, ipaddress.IPv4Address("10.0.0.2").packed)
            + build_nlattr(IFA_ADDRESS, ipaddress.IPv4Address("10.0.0.1").packed)
        )
        v6_body = (
            struct.pack("=BBBBI", socket.AF_INET6, 64, 0x01, 0, 2)  # IFA_F_TEMPORARY
            + build_nlattr(IFA_ADDRESS, ipaddress.IPv6Address("2606:2800:220:1::99").packed)
        )
        v6_zero_prefix = (
            struct.pack("=BBBBI", socket.AF_INET6, 0, 0, 0, 2)
            + build_nlattr(IFA_ADDRESS, ipaddress.IPv6Address("fe80::1").packed)
        )
        other_fam = struct.pack("=BBBBI", socket.AF_UNIX, 0, 0, 0, 1)
        ips, prefixes = parse_ifaddr_messages([
            (RTM_NEWROUTE, b""),
            (RTM_NEWADDR, other_fam),
            (RTM_NEWADDR, v4_body),
            (RTM_NEWADDR, v6_body),
            (RTM_NEWADDR, v6_zero_prefix),
        ])
        self.assertIn(ipaddress.IPv4Address("10.0.0.2"), ips)
        self.assertIn(ipaddress.IPv4Address("10.0.0.1"), ips)
        self.assertIn(ipaddress.IPv6Address("2606:2800:220:1::99"), ips)
        self.assertIn(ipaddress.IPv4Network("10.0.0.0/24"), prefixes)
        self.assertIn(ipaddress.IPv6Network("2606:2800:220:1::/64"), prefixes)

        with self.assertRaises(ValueError):
            parse_ifaddr_messages([(RTM_NEWADDR, b"\x00" * 4)])
        bad_len_attr = struct.pack("=BBBBI", socket.AF_INET, 24, 0, 0, 2) + build_nlattr(IFA_LOCAL, b"\x01\x02")
        with self.assertRaises(ValueError):
            parse_ifaddr_messages([(RTM_NEWADDR, bad_len_attr)])

        # Route dump on-link extraction: includes RT_SCOPE_LINK + gateway-less dst_len>max_ref;
        # skips default, WireGuard/OpenVPN half-space universe defaults (0/1, 128/1, 2000::/4), non-unicast, gated universe, missing DST
        rt_link = (
            struct.pack("=BBBBBBBBI", socket.AF_INET6, 64, 0, 0, 254, 0, RT_SCOPE_LINK, 1, 0)
            + build_nlattr(RTA_DST, ipaddress.IPv6Address("2606:2800:220:2::").packed)
        )
        rt_wg_v4_low = (
            struct.pack("=BBBBBBBBI", socket.AF_INET, 1, 0, 0, 254, 0, RT_SCOPE_UNIVERSE, 1, 0)
            + build_nlattr(RTA_DST, ipaddress.IPv4Address("0.0.0.0").packed)
        )
        rt_wg_v4_high = (
            struct.pack("=BBBBBBBBI", socket.AF_INET, 1, 0, 0, 254, 0, RT_SCOPE_UNIVERSE, 1, 0)
            + build_nlattr(RTA_DST, ipaddress.IPv4Address("128.0.0.0").packed)
        )
        rt_wg_v6_split = (
            struct.pack("=BBBBBBBBI", socket.AF_INET6, 4, 0, 0, 254, 0, RT_SCOPE_UNIVERSE, 1, 0)
            + build_nlattr(RTA_DST, ipaddress.IPv6Address("2000::").packed)
        )
        rt_wg_subnet = (
            struct.pack("=BBBBBBBBI", socket.AF_INET, 16, 0, 0, 254, 0, RT_SCOPE_UNIVERSE, 1, 0)
            + build_nlattr(RTA_DST, ipaddress.IPv4Address("10.50.0.0").packed)
        )
        rt_default = struct.pack("=BBBBBBBBI", socket.AF_INET, 0, 0, 0, 254, 0, RT_SCOPE_UNIVERSE, 1, 0)
        rt_local = struct.pack("=BBBBBBBBI", socket.AF_INET, 32, 0, 0, 255, 0, 254, 2, 0)
        rt_gated = (
            struct.pack("=BBBBBBBBI", socket.AF_INET, 24, 0, 0, 254, 0, RT_SCOPE_UNIVERSE, 1, 0)
            + build_nlattr(RTA_DST, ipaddress.IPv4Address("198.51.100.0").packed)
            + build_nlattr(RTA_GATEWAY, ipaddress.IPv4Address("192.0.2.1").packed)
        )
        rt_no_dst = struct.pack("=BBBBBBBBI", socket.AF_INET, 24, 0, 0, 254, 0, RT_SCOPE_LINK, 1, 0)
        onlink = parse_route_dump_onlink([
            (RTM_NEWADDR, b""),
            (RTM_NEWROUTE, rt_default),
            (RTM_NEWROUTE, rt_wg_v4_low),
            (RTM_NEWROUTE, rt_wg_v4_high),
            (RTM_NEWROUTE, rt_wg_v6_split),
            (RTM_NEWROUTE, rt_local),
            (RTM_NEWROUTE, rt_gated),
            (RTM_NEWROUTE, rt_no_dst),
            (RTM_NEWROUTE, rt_wg_subnet),
            (RTM_NEWROUTE, rt_link),
        ])
        self.assertEqual(
            onlink,
            (
                ipaddress.IPv4Network("10.50.0.0/16"),
                ipaddress.IPv6Network("2606:2800:220:2::/64"),
            ),
        )
        with self.assertRaises(ValueError):
            parse_route_dump_onlink([(RTM_NEWROUTE, b"\x00" * 4)])

    def test_parse_single_route_and_nat64_detection(self) -> None:
        rt_v4 = (
            struct.pack("=BBBBBBBBI", socket.AF_INET, 0, 0, 0, 254, 0, RT_SCOPE_UNIVERSE, 1, 0)
            + build_nlattr(RTA_TABLE, struct.pack("=I", 51820))
            + build_nlattr(RTA_GATEWAY, ipaddress.IPv4Address("192.0.2.1").packed)
            + build_nlattr(RTA_OIF, struct.pack("=I", 3))
        )
        res = parse_single_route(rt_v4, socket.AF_INET)
        self.assertEqual((res.family, res.rtype, res.dst_len, res.table, res.gateway, res.oif), (4, "UNICAST", 0, 51820, "192.0.2.1", 3))

        rt_v6_dev = (
            struct.pack("=BBBBBBBBI", socket.AF_INET6, 0, 0, 0, 254, 0, RT_SCOPE_UNIVERSE, 1, 0)
            + build_nlattr(RTA_OIF, struct.pack("=I", 4))
        )
        res6 = parse_single_route(rt_v6_dev, socket.AF_INET6)
        self.assertEqual((res6.family, res6.gateway, res6.oif, res6.table), (6, None, 4, 254))
        # Route without RTA_OIF leaves oif=None
        rt_no_oif = struct.pack("=BBBBBBBBI", socket.AF_INET, 0, 0, 0, 254, 0, RT_SCOPE_UNIVERSE, 1, 0)
        self.assertIsNone(parse_single_route(rt_no_oif, socket.AF_INET).oif)

        with self.assertRaises(ValueError):
            parse_single_route(b"\x00" * 4, socket.AF_INET)
        with self.assertRaises(ValueError):
            parse_single_route(rt_v4, socket.AF_INET6)

        # RFC 7050 NAT64 detection: WKP + NSP + resolver OSError
        wkp_addr = ipaddress.IPv6Address("64:ff9b::192.0.0.170")
        nsp_addr = ipaddress.IPv6Address("2606:4700:64::192.0.0.171")
        unrelated = ipaddress.IPv6Address("2606:4700::1")
        v6_only, nsps = detect_nat64_prefixes(lambda: [wkp_addr, nsp_addr, unrelated], has_v4_default=False)
        self.assertTrue(v6_only)
        self.assertEqual(nsps, (ipaddress.IPv6Network("2606:4700:64::/96"),))

        v6_only_dual, _ = detect_nat64_prefixes(lambda: [wkp_addr], has_v4_default=True)
        self.assertFalse(v6_only_dual)

        def fail_resolve() -> list[ipaddress.IPv6Address]:
            raise OSError("nxdomain")

        self.assertEqual(detect_nat64_prefixes(fail_resolve, has_v4_default=False), (False, ()))

        fake_ai = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("64:ff9b::c000:aa", 0, 0, 0))]
        with patch("oc_egress.host_view.socket.getaddrinfo", return_value=fake_ai):
            self.assertEqual(default_resolve_ipv4only(), [ipaddress.IPv6Address("64:ff9b::c000:aa")])


class FakeNetlinkSocketsTests(unittest.TestCase):
    def test_linux_netlink_host_view_dual_sockets_and_enobufs(self) -> None:
        pid = 4242

        class _FakeReqSock:
            def __init__(self) -> None:
                self.sent_seqs: list[tuple[int, int]] = []
                self.responses: list[tuple[bytes, int]] = []
                self.closed = False
                self.timeout: float | None = None

            def getsockname(self) -> tuple[int, int]:
                return (pid, 0)

            def settimeout(self, timeout: float) -> None:
                self.timeout = timeout

            def send(self, packet: bytes) -> int:
                _, msg_type, _, seq, _ = struct.unpack_from("=IHHII", packet, 0)
                self.sent_seqs.append((msg_type, seq))
                return len(packet)

            def recvmsg(self, _bufsize: int) -> tuple[bytes, list[object], int, object]:
                data, flags = self.responses.pop(0)
                return data, [], flags, None

            def close(self) -> None:
                self.closed = True

        req = _FakeReqSock()
        mcast = MagicMock()

        # Sequence 1: RTM_GETADDR dump (2 chunks, then DONE)
        v4_ifaddr = (
            struct.pack("=BBBBI", socket.AF_INET, 24, 0, 0, 2)
            + build_nlattr(IFA_LOCAL, ipaddress.IPv4Address("192.168.1.5").packed)
        )
        req.responses.append((build_nlmsg(RTM_NEWADDR, 0, 1, pid, v4_ifaddr), 0))
        req.responses.append((build_nlmsg(NLMSG_DONE, 0, 1, pid, b""), 0))
        # Sequence 2: RTM_GETROUTE dump
        req.responses.append((build_nlmsg(NLMSG_DONE, 0, 2, pid, b""), 0))
        # Sequences 3..6: 4 reference route lookups (v4 low/high, v6 low/high)
        rt4 = (
            struct.pack("=BBBBBBBBI", socket.AF_INET, 0, 0, 0, 254, 0, RT_SCOPE_UNIVERSE, 1, 0)
            + build_nlattr(RTA_GATEWAY, ipaddress.IPv4Address("192.0.2.1").packed)
            + build_nlattr(RTA_OIF, struct.pack("=I", 2))
        )
        rt6 = (
            struct.pack("=BBBBBBBBI", socket.AF_INET6, 0, 0, 0, 254, 0, RT_SCOPE_UNIVERSE, 1, 0)
            + build_nlattr(RTA_OIF, struct.pack("=I", 2))
        )
        req.responses.append((build_nlmsg(RTM_NEWROUTE, 0, 3, pid, rt4), 0))
        req.responses.append((build_nlmsg(RTM_NEWROUTE, 0, 4, pid, rt4), 0))
        req.responses.append((build_nlmsg(RTM_NEWROUTE, 0, 5, pid, rt6), 0))
        req.responses.append((build_nlmsg(RTM_NEWROUTE, 0, 6, pid, rt6), 0))

        resets = [0]

        def make_fresh_req() -> _FakeReqSock:
            resets[0] += 1
            return req

        view = LinuxNetlinkHostView(
            dial_uid=1000,
            resolve_ipv4only=lambda: [],
            req_sock=req,  # type: ignore[arg-type]
            mcast_sock=mcast,
            clock=lambda: 50.0,
            req_sock_factory=make_fresh_req,  # type: ignore[arg-type]
        )
        snap = view.capture_snapshot()
        self.assertEqual(snap.captured_at, 50.0)
        self.assertIn(ipaddress.IPv4Address("192.168.1.5"), snap.host_ips)
        self.assertIsNotNone(snap.ref_v4_low)
        self.assertIsNotNone(snap.ref_v6_high)

        # Seq 7: MSG_TRUNC triggers error RouteLookupResult AND resets _req_sock
        req.responses.append((b"short", MSG_TRUNC_FLAG))
        err_res = view.check_route(ipaddress.IPv4Address("1.1.1.1"))
        self.assertIsNotNone(err_res)
        assert err_res is not None
        self.assertIsNotNone(err_res.error)
        self.assertEqual(resets[0], 1)

        # Seq 8: stale seq packet skipped, then matching seq RTM_NEWROUTE succeeds without desync!
        req.responses.append((build_nlmsg(RTM_NEWROUTE, 0, 1, pid, rt4), 0))
        req.responses.append((build_nlmsg(RTM_NEWROUTE, 0, 8, pid, rt4), 0))
        synced_res = view.check_route(ipaddress.IPv4Address("1.1.1.1"))
        self.assertIsNotNone(synced_res)
        assert synced_res is not None
        self.assertEqual(synced_res.gateway, "192.0.2.1")

        # Seq 9: non-RTM_NEWROUTE + NLMSG_DONE returns None cleanly
        req.responses.append((build_nlmsg(RTM_NEWADDR, 0, 9, pid, b"1234") + build_nlmsg(NLMSG_DONE, 0, 9, pid, b""), 0))
        self.assertIsNone(view.check_route(ipaddress.IPv4Address("1.1.1.1")))

        # Seq 10: NLMSG_ERROR (-ENETUNREACH) returns error WITHOUT resetting socket
        req.responses.append((build_nlmsg(NLMSG_ERROR, 0, 10, pid, struct.pack("=i", -errno.ENETUNREACH)), 0))
        unreach_res = view.check_route(ipaddress.IPv4Address("1.1.1.1"))
        self.assertIsNotNone(unreach_res)
        assert unreach_res is not None
        self.assertIsNotNone(unreach_res.error)
        self.assertEqual(resets[0], 1)

        # Seq 11: deadline exceeded resets _req_sock
        tick = [10.0, 10.0, 100.0]
        view._clock = lambda: tick.pop(0) if tick else 100.0
        req.responses.append((build_nlmsg(NLMSG_NOOP, 0, 11, pid, b""), 0))
        to_res = view.check_route(ipaddress.IPv4Address("1.1.1.1"))
        self.assertIsNotNone(to_res)
        assert to_res is not None
        self.assertIn("deadline", to_res.error or "")
        self.assertEqual(resets[0], 2)
        view._clock = lambda: 50.0

        # _dump restores 2.0s socket timeout after a shrunken route lookup timeout
        req.timeout = 0.01
        req.responses.append((build_nlmsg(NLMSG_DONE, 0, 12, pid, b""), 0))
        self.assertEqual(view._dump(RTM_NEWADDR, b""), [])
        self.assertEqual(req.timeout, 2.0)

        # _dump resets _req_sock on TimeoutError or EMSGSIZE (MSG_TRUNC), and re-raises other OSError without reset
        req.responses.append((b"trunc", MSG_TRUNC_FLAG))
        with self.assertRaises(OSError):
            view._dump(RTM_NEWADDR, b"")
        self.assertEqual(resets[0], 3)

        with patch.object(req, "recvmsg", side_effect=TimeoutError("timed out")), self.assertRaises(TimeoutError):
            view._dump(RTM_NEWADDR, b"")
        self.assertEqual(resets[0], 4)

        with patch.object(req, "recvmsg", side_effect=OSError(errno.EPERM, "eperm")), self.assertRaises(OSError):
            view._dump(RTM_NEWADDR, b"")
        self.assertEqual(resets[0], 4)

        # Multicast watcher: timeout -> False; event -> True; EOF -> False; ENOBUFS -> True; other OSError -> raises
        with patch("oc_egress.host_view.select.select", return_value=([], [], [])):
            self.assertFalse(view.poll_mcast_change(0.01))
        mcast.recv.side_effect = [b"pkt", BlockingIOError()]
        with patch("oc_egress.host_view.select.select", return_value=([mcast], [], [])):
            self.assertTrue(view.poll_mcast_change(0.01))
        mcast.recv.side_effect = [b""]
        with patch("oc_egress.host_view.select.select", return_value=([mcast], [], [])):
            self.assertFalse(view.poll_mcast_change(0.01))
        mcast.recv.side_effect = OSError(errno.ENOBUFS, "enobufs")
        with patch("oc_egress.host_view.select.select", return_value=([mcast], [], [])):
            self.assertTrue(view.poll_mcast_change(0.01))
        mcast.recv.side_effect = OSError(errno.EBADF, "badf")
        with (
            patch("oc_egress.host_view.select.select", return_value=([mcast], [], [])),
            self.assertRaises(OSError),
        ):
            view.poll_mcast_change(0.01)

        view.close()
        self.assertTrue(req.closed)

    def test_live_netlink_host_view_open_and_capture(self) -> None:
        # Runs real read-only Linux NETLINK_ROUTE socket against current kernel
        view = LinuxNetlinkHostView(resolve_ipv4only=lambda: [])
        try:
            snap = view.capture_snapshot()
            self.assertIsInstance(snap.host_ips, frozenset)
            self.assertFalse(view.poll_mcast_change(0.0))
        finally:
            view.close()


class ControlIpcAndSymlinkTrapTests(unittest.TestCase):
    def test_frame_encoding_decoding_and_nonce_reader(self) -> None:
        raw = encode_control_frame({"op": "revoke"})
        self.assertEqual(decode_control_frame(raw), {"op": "revoke"})
        with self.assertRaises(ValueError):
            encode_control_frame({"op": "x", "pad": "a" * MAX_CONTROL_LINE_BYTES})
        with self.assertRaises(ValueError):
            decode_control_frame(b"a" * (MAX_CONTROL_LINE_BYTES + 1))
        with self.assertRaises(ValueError):
            decode_control_frame(b"\xff\xfe\n")
        with self.assertRaises(ValueError):
            decode_control_frame(b"[]\n")
        self.assertEqual(validate_ip_string("1.1.1.1"), ipaddress.IPv4Address("1.1.1.1"))
        with self.assertRaises(ValueError):
            validate_ip_string(123)  # type: ignore[arg-type]

        # read_control_line edge cases on socketpair
        s1, s2 = socket.socketpair()
        try:
            s2.sendall(b'{"op":"revoke"}\n')
            buf = bytearray()
            self.assertEqual(read_control_line(s1, buf, timeout_s=1.0), b'{"op":"revoke"}\n')
            with self.assertRaises(TimeoutError):
                read_control_line(s1, buf, timeout_s=0.01)
            with self.assertRaises(TimeoutError):
                read_control_line(s1, buf, timeout_s=0.0)
            s2.sendall(b"partial_no_nl")
            s2.close()
            with self.assertRaises(ValueError):
                read_control_line(s1, buf, timeout_s=1.0)
        finally:
            s1.close()

        # Oversized line buffer
        s3, s4 = socket.socketpair()
        try:
            with self.assertRaises(ValueError):
                read_control_line(s3, bytearray(b"a" * MAX_CONTROL_LINE_BYTES), timeout_s=1.0)
            with self.assertRaises(ValueError):
                read_control_line(s3, bytearray(b"a" * MAX_CONTROL_LINE_BYTES + b"\n"), timeout_s=1.0)
            s4.close()
            self.assertIsNone(read_control_line(s3, bytearray(), timeout_s=1.0))
        finally:
            s3.close()

        # read_launch_nonce regular/symlink/dir/bad-len
        with tempfile.TemporaryDirectory(prefix="oc-eg-") as tmp:
            root = Path(tmp)
            good = root / "nonce"
            good.write_text("a" * 64 + "\n", encoding="ascii")
            self.assertEqual(read_launch_nonce(good), "a" * 64)
            for bad_text in ("abc\n", "+0x" + "a" * 61 + "\n", "a" * 31 + "_" + "a" * 32 + "\n"):
                bad = root / "bad_nonce"
                bad.write_text(bad_text, encoding="ascii")
                with self.assertRaises(ValueError):
                    read_launch_nonce(bad)
            sub = root / "dir"
            sub.mkdir()
            with self.assertRaises(ValueError):
                read_launch_nonce(sub)

    def test_symlink_trap_and_peercred_validation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oc-eg-") as tmp:
            root = Path(tmp)
            # Invalid pid / sock_name fail closed immediately
            for bad_pid in (0, -1, True, "123"):
                with self.assertRaises(ValueError):
                    connect_control_uds_safe(root, "hostview.sock", bad_pid)  # type: ignore[arg-type]
            for bad_name in ("", "..", "sub/hostview.sock"):
                with self.assertRaises(ValueError):
                    connect_control_uds_safe(root, bad_name, os.getpid())

            # Real socket in a separate dir; symlink inside ctrl_dir MUST be rejected by S_ISSOCK after O_PATH|O_NOFOLLOW!
            real_sock_path = root / "real.sock"
            ctrl_dir = root / "ctrl"
            ctrl_dir.mkdir()
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                srv.bind(os.fspath(real_sock_path))
                srv.listen(1)
                (ctrl_dir / "hostview.sock").symlink_to(real_sock_path)
                with self.assertRaises(PermissionError):
                    connect_control_uds_safe(ctrl_dir, "hostview.sock", os.getpid())
            finally:
                srv.close()

            # Real socket inside ctrl_dir with wrong expected PID and wrong expected UID rejected
            direct_sock = ctrl_dir / "direct.sock"
            srv2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                srv2.bind(os.fspath(direct_sock))
                srv2.listen(1)
                with self.assertRaises(PermissionError):
                    connect_control_uds_safe(ctrl_dir, "direct.sock", os.getpid(), expected_uid=os.getuid() + 9999)
                with self.assertRaises(PermissionError):
                    connect_control_uds_safe(ctrl_dir, "direct.sock", os.getpid() + 1)
                # Matching PID & UID succeeds!
                conn = connect_control_uds_safe(ctrl_dir, "direct.sock", os.getpid())
                peer_pid, peer_uid, _ = get_peer_cred(conn)
                self.assertEqual((peer_pid, peer_uid), (os.getpid(), os.getuid()))
                conn.close()
            finally:
                srv2.close()

    def test_end_to_end_control_channel_and_client_lifecycle(self) -> None:
        nonce = "ab" * 32
        snapshots_seen: list[HostSnapshot] = []
        revokes_seen: list[str] = []
        revoked_cb_done = threading.Event()

        def on_revoke(reason: str) -> None:
            revokes_seen.append(reason)
            revoked_cb_done.set()

        class _StubBackend:
            def __init__(self) -> None:
                self.count = 0

            def capture_snapshot(self) -> HostSnapshot:
                self.count += 1
                return _sample_snapshot(captured_at=float(self.count))

            def check_route(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> RouteLookupResult | None:
                if str(ip) == "1.1.1.1":
                    return _sample_route(4)
                return None

            def close(self) -> None:
                return None

        with tempfile.TemporaryDirectory(prefix="oc-eg-") as tmp:
            ctrl_dir = Path(tmp)
            sock_path = ctrl_dir / "hostview.sock"
            # Pre-create stale file to cover unlink path
            sock_path.write_text("stale", encoding="ascii")

            with self.assertRaises(ValueError):
                RelayControlChannel(sock_path, expected_nonce="short")

            channel = RelayControlChannel(
                sock_path,
                expected_nonce=nonce,
                expected_peer_uid=os.getuid(),
                rpc_timeout_s=1.0,
                on_snapshot=snapshots_seen.append,
                on_revoke=on_revoke,
            )
            with self.assertRaises(RuntimeError):
                channel.accept_once_and_authenticate(timeout_s=0.1)
            self.assertFalse(channel.is_ready())
            self.assertIsNone(channel.latest_snapshot())
            self.assertIsNone(channel.check_route(ipaddress.IPv4Address("1.1.1.1")))

            channel.bind()
            accept_err: list[BaseException] = []

            def accept_worker() -> None:
                try:
                    channel.accept_once_and_authenticate(timeout_s=2.0)
                except BaseException as exc:
                    accept_err.append(exc)

            t_acc = threading.Thread(target=accept_worker, daemon=True)
            t_acc.start()
            client_sock = connect_control_uds_safe(ctrl_dir, "hostview.sock", os.getpid())
            backend = _StubBackend()
            client = HostViewControlClient(client_sock, backend, nonce=nonce, heartbeat_interval_s=0.05)
            client.authenticate_and_push_initial()
            t_acc.join(timeout=2.0)
            self.assertEqual(accept_err, [])

            # Single-client listener is already closed; second connect MUST fail!
            with self.assertRaises(OSError):
                connect_control_uds_safe(ctrl_dir, "hostview.sock", os.getpid())

            # Wait briefly for initial snapshot to be processed
            deadline = time.monotonic() + 2.0
            while not channel.is_ready() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(channel.is_ready())
            self.assertIsNotNone(channel.latest_snapshot())

            # Serve route queries + multicast change in background thread
            mcast_calls = [True, False]

            def fake_poll(_timeout: float) -> bool:
                return mcast_calls.pop(0) if mcast_calls else False

            t_srv = threading.Thread(target=client.serve_forever, args=(fake_poll,), daemon=True)
            t_srv.start()
            try:
                res_ok = channel.check_route(ipaddress.IPv4Address("1.1.1.1"))
                self.assertIsNotNone(res_ok)
                assert res_ok is not None
                self.assertEqual(res_ok.gateway, "192.0.2.1")
                self.assertIsNone(channel.check_route(ipaddress.IPv4Address("9.9.9.9")))
                # Wait for heartbeat/mcast refresh
                time.sleep(0.15)
                self.assertGreaterEqual(len(snapshots_seen), 2)
                # Revoke tears down channel < 1s
                client.revoke()
                self.assertTrue(channel.revoked_event.wait(timeout=1.0))
                self.assertTrue(revoked_cb_done.wait(timeout=1.0))
                self.assertFalse(channel.is_ready())
                self.assertEqual(revokes_seen, ["control_revoked"])
            finally:
                client.close()
                t_srv.join(timeout=2.0)
                channel.close()

    def test_control_channel_auth_and_protocol_failure_edges(self) -> None:
        nonce = "cd" * 32
        with tempfile.TemporaryDirectory(prefix="oc-eg-") as tmp:
            root = Path(tmp)

            # Bind failure closes socket cleanly
            with patch("oc_egress.control_ipc.os.chmod", side_effect=OSError("chmod")):
                ch_bad = RelayControlChannel(root / "bad.sock", nonce, expected_peer_uid=os.getuid())
                with self.assertRaises(OSError):
                    ch_bad.bind()
                ch_bad.close()

            # Close while listening
            ch_listen = RelayControlChannel(root / "listen.sock", nonce, expected_peer_uid=os.getuid())
            ch_listen.bind()
            ch_listen.close()

            # Auth failures: wrong uid, EOF before hello, wrong op, wrong nonce
            for case, peer_uid, send_bytes in (
                ("wrong_uid", os.getuid() + 1, None),
                ("eof", os.getuid(), b""),
                ("wrong_op", os.getuid(), encode_control_frame({"op": "revoke"})),
                ("wrong_nonce", os.getuid(), encode_control_frame({"op": "hello", "nonce": "00" * 32})),
            ):
                s_srv, s_cli = socket.socketpair()
                ch = RelayControlChannel(root / f"{case}.sock", nonce, expected_peer_uid=peer_uid, rpc_timeout_s=0.5)
                if send_bytes is not None:
                    if send_bytes:
                        s_cli.sendall(send_bytes)
                    else:
                        s_cli.close()
                with self.assertRaises(PermissionError):
                    ch._authenticate_connection(s_srv)
                s_cli.close()

            # Authenticated channel with on_snapshot=None before first snapshot stays closed (not ready)
            s_ns1, s_ns2 = socket.socketpair()
            ch_ns = RelayControlChannel(root / "ns.sock", nonce, expected_peer_uid=os.getuid())
            s_ns2.sendall(encode_control_frame({"op": "hello", "nonce": nonce}))
            try:
                ch_ns._authenticate_connection(s_ns1)
                self.assertFalse(ch_ns.is_ready())
                self.assertIsNone(ch_ns.latest_snapshot())
            finally:
                s_ns2.close()
                ch_ns.close()

            # Dispatch frame errors & unknown/duplicate waiter
            ch2 = RelayControlChannel(root / "d.sock", nonce, expected_peer_uid=os.getuid())
            with self.assertRaises(ValueError):
                ch2._dispatch_frame({"op": "snapshot"})
            with self.assertRaises(ValueError):
                ch2._dispatch_frame({"op": "route_result"})
            with self.assertRaises(ValueError):
                ch2._dispatch_frame({"op": "route_result", "id": True, "result": None})
            with self.assertRaises(ValueError):
                ch2._dispatch_frame({"op": "revoke", "extra": 1})
            with self.assertRaises(ValueError):
                ch2._dispatch_frame({"op": "unknown"})
            # Unknown req_id on route_result & snapshot with on_snapshot=None
            self.assertTrue(ch2._dispatch_frame({"op": "route_result", "id": 999, "result": None}))
            self.assertTrue(ch2._dispatch_frame({"op": "snapshot", "snapshot": _sample_snapshot().to_dict()}))
            # _reader_loop immediately exits if already revoked
            ch2._revoked.set()
            s_pre1, s_pre2 = socket.socketpair()
            ch2._reader_loop(s_pre1, bytearray())
            s_pre1.close()
            s_pre2.close()

            # Send error & RPC timeout fail closed and trigger revoke
            s_a, s_b = socket.socketpair()
            ch3 = RelayControlChannel(root / "t.sock", nonce, expected_peer_uid=os.getuid(), rpc_timeout_s=0.05)
            ch3._conn = s_a
            ch3._authenticated = True
            self.assertIsNone(ch3.check_route(ipaddress.IPv4Address("1.1.1.1")))
            self.assertTrue(ch3.revoked_event.is_set())
            ch3.close()
            s_b.close()

            s_c, s_d = socket.socketpair()
            ch4 = RelayControlChannel(root / "se.sock", nonce, expected_peer_uid=os.getuid(), rpc_timeout_s=0.5)
            ch4._conn = s_c
            ch4._authenticated = True
            s_c.close()
            self.assertIsNone(ch4.check_route(ipaddress.IPv4Address("1.1.1.1")))
            self.assertTrue(ch4.revoked_event.is_set())
            ch4.close()
            s_d.close()

            # Trigger revoke with already-full pending queue suppresses queue.Full
            ch5 = RelayControlChannel(root / "full.sock", nonce, expected_peer_uid=os.getuid())
            full_q: queue.Queue[RouteLookupResult | None] = queue.Queue(maxsize=1)
            full_q.put(None)
            ch5._pending[1] = full_q
            ch5._trigger_revoke("test")

            # Reader loop protocol error & clean EOF & timeout continue
            s_e, s_f = socket.socketpair()
            ch6 = RelayControlChannel(root / "err.sock", nonce, expected_peer_uid=os.getuid())
            ch6._conn = s_e
            s_f.sendall(b"not-json\n")
            ch6._reader_loop(s_e, bytearray())
            self.assertTrue(ch6.revoked_event.is_set())
            s_f.close()

            s_g, s_h = socket.socketpair()
            ch7 = RelayControlChannel(root / "eof.sock", nonce, expected_peer_uid=os.getuid())
            ch7._conn = s_g
            s_h.close()
            ch7._reader_loop(s_g, bytearray())
            self.assertTrue(ch7.revoked_event.is_set())

            s_i, s_j = socket.socketpair()
            ch8 = RelayControlChannel(root / "to.sock", nonce, expected_peer_uid=os.getuid())
            ch8._conn = s_i
            t_close = threading.Timer(0.6, s_j.close)
            t_close.start()
            ch8._reader_loop(s_i, bytearray())
            t_close.join()
            self.assertTrue(ch8.revoked_event.is_set())

    def test_host_view_control_client_error_edges(self) -> None:
        nonce = "ef" * 32
        backend = MagicMock()
        backend.capture_snapshot.return_value = _sample_snapshot()

        # EOF before hello_ok (peer reads hello then closes cleanly)
        s1, s2 = socket.socketpair()
        cli1 = HostViewControlClient(s1, backend, nonce=nonce, rpc_timeout_s=0.5)

        def drop_after_hello() -> None:
            s2.recv(4096)
            s2.close()

        t_drop = threading.Thread(target=drop_after_hello, daemon=True)
        t_drop.start()
        with self.assertRaises(PermissionError):
            cli1.authenticate_and_push_initial()
        t_drop.join(timeout=1.0)
        cli1.close()

        # Bad hello_ok reply
        s3, s4 = socket.socketpair()
        cli2 = HostViewControlClient(s3, backend, nonce=nonce, rpc_timeout_s=0.5)
        s4.sendall(encode_control_frame({"op": "nope"}))
        with self.assertRaises(PermissionError):
            cli2.authenticate_and_push_initial()
        s4.close()
        cli2.close()

        # handle_one_request bad frames & OSError & push_snapshot OSError in serve_forever
        s5, s6 = socket.socketpair()
        cli3 = HostViewControlClient(s5, backend, nonce=nonce, heartbeat_interval_s=0.01)
        self.assertTrue(cli3.handle_one_request(timeout_s=0.01))
        s6.sendall(b"bad-json\n")
        self.assertFalse(cli3.handle_one_request(timeout_s=0.5))
        s6.sendall(encode_control_frame({"op": "wrong"}))
        self.assertFalse(cli3.handle_one_request(timeout_s=0.5))
        s6.sendall(encode_control_frame({"op": "route_query", "id": True, "ip": "1.1.1.1"}))
        self.assertFalse(cli3.handle_one_request(timeout_s=0.5))
        s6.sendall(b"truncated_without_newline")
        s6.close()
        self.assertFalse(cli3.handle_one_request(timeout_s=0.5))
        cli3.close()

        # serve_forever exits cleanly on handle_one_request EOF, push_snapshot OSError, or when already stopped
        s_eof1, s_eof2 = socket.socketpair()
        cli_eof = HostViewControlClient(s_eof1, backend, nonce=nonce, heartbeat_interval_s=10.0)
        s_eof2.close()
        cli_eof.serve_forever()
        cli_eof.close()

        # push_snapshot OSError terminates serve_forever, pushes revoke, and closes the channel
        s7, s8 = socket.socketpair()
        cli4 = HostViewControlClient(s7, backend, nonce=nonce, heartbeat_interval_s=0.0)
        with patch.object(cli4, "push_snapshot", side_effect=OSError("broken")):
            cli4.serve_forever()
        s8.settimeout(1.0)
        self.assertEqual(json.loads(s8.recv(4096).decode("utf-8").strip()), {"op": "revoke"})
        self.assertEqual(s8.recv(4096), b"")
        s8.close()

        # poll_change OSError terminates serve_forever, pushes revoke, and delivers EOF to peer
        s9, s10 = socket.socketpair()
        cli5 = HostViewControlClient(s9, backend, nonce=nonce, heartbeat_interval_s=10.0)
        cli5.serve_forever(poll_change=lambda _t: (_ for _ in ()).throw(OSError("netlink_closed")))
        s10.settimeout(1.0)
        self.assertEqual(json.loads(s10.recv(4096).decode("utf-8").strip()), {"op": "revoke"})
        self.assertEqual(s10.recv(4096), b"")
        s10.close()

        # Already-stopped client exits immediately and still closes its socket
        s11, s12 = socket.socketpair()
        cli6 = HostViewControlClient(s11, backend, nonce=nonce, heartbeat_interval_s=10.0)
        cli6._stop.set()
        cli6.serve_forever()
        s12.settimeout(1.0)
        self.assertEqual(json.loads(s12.recv(4096).decode("utf-8").strip()), {"op": "revoke"})
        self.assertEqual(s12.recv(4096), b"")
        s12.close()

    def test_on_snapshot_callback_check_route_no_deadlock_and_relay_local_expiry(self) -> None:
        nonce = "aa" * 32
        with tempfile.TemporaryDirectory(prefix="oc-eg-") as tmp:
            ctrl_dir = Path(tmp)
            sock_path = ctrl_dir / "hostview.sock"
            with self.assertRaises(ValueError):
                RelayControlChannel(sock_path, expected_nonce=nonce, max_snapshot_age_s=0.0)

            callback_results: list[RouteLookupResult | None] = []
            callback_done = threading.Event()
            revoked_reasons: list[str] = []
            revoke_done = threading.Event()
            clock_now = [100.0]

            class _Backend:
                def capture_snapshot(self) -> HostSnapshot:
                    return _sample_snapshot(captured_at=999999.0)

                def check_route(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> RouteLookupResult | None:
                    return _sample_route(4) if str(ip) == "1.1.1.1" else None

                def close(self) -> None:
                    return None

            channel: RelayControlChannel

            def on_snapshot(_snap: HostSnapshot) -> None:
                # Re-entering check_route from on_snapshot MUST NOT deadlock _reader_loop!
                res = channel.check_route(ipaddress.IPv4Address("1.1.1.1"))
                callback_results.append(res)
                callback_done.set()

            def on_revoke(reason: str) -> None:
                revoked_reasons.append(reason)
                revoke_done.set()

            channel = RelayControlChannel(
                sock_path,
                expected_nonce=nonce,
                expected_peer_uid=os.getuid(),
                rpc_timeout_s=1.0,
                max_snapshot_age_s=0.25,
                on_snapshot=on_snapshot,
                on_revoke=on_revoke,
                clock=lambda: clock_now[0],
            )
            self.assertFalse(channel._is_snapshot_expired())
            channel.bind()
            t_acc = threading.Thread(target=channel.accept_once_and_authenticate, args=(2.0,), daemon=True)
            t_acc.start()
            cli_sock = connect_control_uds_safe(ctrl_dir, "hostview.sock", os.getpid())
            client = HostViewControlClient(cli_sock, _Backend(), nonce=nonce, heartbeat_interval_s=60.0)
            t_srv: threading.Thread | None = None
            try:
                client.authenticate_and_push_initial()
                t_acc.join(timeout=2.0)
                t_srv = threading.Thread(target=client.serve_forever, daemon=True)
                t_srv.start()

                # Callback ran off-thread and got route_result back cleanly!
                self.assertTrue(callback_done.wait(timeout=2.0))
                self.assertEqual(len(callback_results), 1)
                assert callback_results[0] is not None
                self.assertEqual(callback_results[0].gateway, "192.0.2.1")
                self.assertTrue(channel.is_ready())
                self.assertIsNotNone(channel.latest_snapshot())

                # Wait > 0.2s so _snapshot_dispatch_loop also exercises its idle timeout branch cleanly
                time.sleep(0.25)

                # Advance relay-local monotonic clock past max_snapshot_age_s while peer stays OPEN and idle!
                clock_now[0] = 101.0
                self.assertFalse(channel.is_ready())
                self.assertIsNone(channel.latest_snapshot())
                self.assertTrue(channel.revoked_event.wait(timeout=1.5))
                self.assertTrue(revoke_done.wait(timeout=1.5))
                self.assertEqual(revoked_reasons, ["control_snapshot_stale"])
            finally:
                client.close()
                if t_srv is not None:
                    t_srv.join(timeout=2.0)
                channel.close()

            # Raising on_snapshot callback MUST fail closed (revoke channel immediately, never stay ready!)
            cb_revokes: list[str] = []
            cb_revoke_done = threading.Event()

            def raising_on_snapshot(_snap: HostSnapshot) -> None:
                raise RuntimeError("boom")

            def on_cb_revoke(reason: str) -> None:
                cb_revokes.append(reason)
                cb_revoke_done.set()

            sock_err = ctrl_dir / "hostview_err.sock"
            ch_err = RelayControlChannel(
                sock_err,
                expected_nonce=nonce,
                expected_peer_uid=os.getuid(),
                rpc_timeout_s=1.0,
                on_snapshot=raising_on_snapshot,
                on_revoke=on_cb_revoke,
            )
            ch_err.bind()
            t_acc2 = threading.Thread(target=ch_err.accept_once_and_authenticate, args=(2.0,), daemon=True)
            t_acc2.start()
            cli_sock2 = connect_control_uds_safe(ctrl_dir, "hostview_err.sock", os.getpid())
            client2 = HostViewControlClient(cli_sock2, _Backend(), nonce=nonce, heartbeat_interval_s=60.0)
            try:
                client2.authenticate_and_push_initial()
                t_acc2.join(timeout=2.0)
                self.assertTrue(ch_err.revoked_event.wait(timeout=1.5))
                self.assertTrue(cb_revoke_done.wait(timeout=1.5))
                self.assertFalse(ch_err.is_ready())
                self.assertEqual(cb_revokes, ["snapshot_callback_error"])
            finally:
                client2.close()
                ch_err.close()


class Slice2TunBridgeTests(unittest.TestCase):
    """Full unit and branch tests for parameterized UDS connect and oc_egress.tun_bridge."""

    def test_connect_uds_safe_sock_type_and_expected_uid_validation(self) -> None:
        from oc_egress.tun_bridge import SOCK_SEQPACKET_TYPE

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            for bad_type in (socket.SOCK_DGRAM, True, 999):
                with self.assertRaises(ValueError):
                    connect_control_uds_safe(d, "tun.sock", os.getpid(), sock_type=bad_type)  # type: ignore[arg-type]
            for bad_uid in (-1, True, "0"):
                with self.assertRaises(ValueError):
                    connect_control_uds_safe(d, "tun.sock", os.getpid(), expected_uid=bad_uid)  # type: ignore[arg-type]

            sock_path = d / "tun.sock"
            srv = socket.socket(socket.AF_UNIX, SOCK_SEQPACKET_TYPE)
            srv.bind(os.fspath(sock_path))
            os.chmod(sock_path, 0o600)
            srv.listen(1)
            try:
                cli = connect_control_uds_safe(
                    d,
                    "tun.sock",
                    os.getpid(),
                    expected_uid=os.getuid(),
                    sock_type=SOCK_SEQPACKET_TYPE,
                )
                srv_conn, _ = srv.accept()
                try:
                    cli.send(b"hello-seqpacket")
                    self.assertEqual(srv_conn.recv(64), b"hello-seqpacket")
                finally:
                    cli.close()
                    srv_conn.close()
            finally:
                srv.close()

    def test_tun_auth_handshake_success_and_all_failure_modes(self) -> None:
        from oc_egress.tun_bridge import (
            SOCK_SEQPACKET_TYPE,
            TUN_AUTH_MAX_BYTES,
            _decode_strict_json_dict,
            authenticate_tun_client,
            authenticate_tun_server,
            connect_and_authenticate_tun,
        )

        # _decode_strict_json_dict edge cases
        with self.assertRaises(ValueError):
            _decode_strict_json_dict(b"", 1024)
        with self.assertRaises(ValueError):
            _decode_strict_json_dict(b"x" * 1025, 1024)
        with self.assertRaises(ValueError):
            _decode_strict_json_dict(b"{not-json", 1024)
        with self.assertRaises(ValueError):
            _decode_strict_json_dict(b'{"a":1,"a":2}', 1024)
        with self.assertRaises(ValueError):
            _decode_strict_json_dict(b"[1,2,3]", 1024)

        nonce = "ab" * 32

        # End-to-end connect_and_authenticate_tun success
        with tempfile.TemporaryDirectory() as td:
            tun_dir = Path(td)
            srv = socket.socket(socket.AF_UNIX, SOCK_SEQPACKET_TYPE)
            srv.bind(os.fspath(tun_dir / "tun.sock"))
            os.chmod(tun_dir / "tun.sock", 0o600)
            srv.listen(2)
            srv_result: list[tuple[int, int]] = []

            def _accept_ok() -> None:
                c, _ = srv.accept()
                try:
                    srv_result.append(authenticate_tun_server(c, nonce, expected_uid=os.getuid()))
                finally:
                    c.close()

            t = threading.Thread(target=_accept_ok, daemon=True)
            t.start()
            cli = connect_and_authenticate_tun(tun_dir, os.getpid(), os.getuid(), nonce.upper())
            cli.close()
            t.join(timeout=2.0)
            self.assertEqual(srv_result, [(os.getpid(), os.getuid())])

            # Client connect_and_authenticate_tun closes socket when auth fails
            def _accept_bad_reply() -> None:
                c, _ = srv.accept()
                try:
                    c.recv(1024)
                    c.send(b'{"op":"wrong"}')
                finally:
                    c.close()

            t2 = threading.Thread(target=_accept_bad_reply, daemon=True)
            t2.start()
            with self.assertRaises(PermissionError):
                connect_and_authenticate_tun(tun_dir, os.getpid(), os.getuid(), nonce)
            t2.join(timeout=2.0)
            srv.close()

        # Socketpair unit tests for every server/client failure branch
        def _pair() -> tuple[socket.socket, socket.socket]:
            return socket.socketpair(socket.AF_UNIX, SOCK_SEQPACKET_TYPE)

        # Invalid expected_uid on server
        a, b = _pair()
        try:
            with self.assertRaises(ValueError):
                authenticate_tun_server(a, nonce, expected_uid=-1)
            with self.assertRaises(PermissionError):
                authenticate_tun_server(a, nonce, expected_uid=os.getuid() + 1)
        finally:
            a.close()
            b.close()

        # Server rejects EOF, oversized frame, bad JSON/dup keys, bad keys/op, bad nonce fmt, wrong nonce
        bad_hellos = [
            None,  # EOF
            b"x" * (TUN_AUTH_MAX_BYTES + 10),
            b'{"op":"tun_hello","op":"tun_hello"}',
            b'{"op":"wrong","nonce":"' + nonce.encode() + b'"}',
            b'{"op":"tun_hello","nonce":"short"}',
            b'{"op":"tun_hello","nonce":"' + ("cd" * 32).encode() + b'"}',
        ]
        for payload in bad_hellos:
            a, b = _pair()
            try:
                if payload is None:
                    b.close()
                else:
                    b.send(payload)
                with self.assertRaises(PermissionError):
                    authenticate_tun_server(a, nonce)
            finally:
                a.close()
                b.close()

        # Client rejects EOF, oversized reply, non-ok reply
        for reply in (None, b"y" * (TUN_AUTH_MAX_BYTES + 10), b'{"op":"nope"}'):
            a, b = _pair()
            try:
                def _responder(r: bytes | None = reply, peer: socket.socket = b) -> None:
                    peer.recv(2048)
                    if r is not None:
                        peer.send(r)
                    peer.close()

                th = threading.Thread(target=_responder, daemon=True)
                th.start()
                with self.assertRaises(PermissionError):
                    authenticate_tun_client(a, nonce, timeout_s=2.0)
                th.join(timeout=2.0)
            finally:
                a.close()
                b.close()

        # Short auth frame writes fail closed on both client and server
        short_cli = MagicMock()
        short_cli.gettimeout.return_value = 1.0
        short_cli.send.return_value = 1
        with self.assertRaises(OSError):
            authenticate_tun_client(short_cli, nonce, timeout_s=1.0)

        a_srv, b_srv = _pair()
        try:
            b_srv.send(f'{{"nonce":"{nonce}","op":"tun_hello"}}'.encode())
            with patch.object(socket.socket, "send", return_value=1), self.assertRaises(OSError):
                authenticate_tun_server(a_srv, nonce, timeout_s=1.0)
        finally:
            a_srv.close()
            b_srv.close()

    def test_tun_seqpacket_pump_and_interface_configuration(self) -> None:
        from oc_egress.tun_bridge import (
            DEFAULT_TUN_MTU,
            SOCK_SEQPACKET_TYPE,
            TUN_IPV4_CIDR,
            TUN_IPV6_CIDR,
            TUN_PING_GROUP_RANGE,
            TunPumpStats,
            build_tun_bridge_nsenter_argv,
            configure_pod_tun_interface,
            pump_tun_seqpacket_once,
            run_tun_seqpacket_pump,
        )

        a, b = socket.socketpair(socket.AF_UNIX, SOCK_SEQPACKET_TYPE)
        a.setblocking(False)
        b.setblocking(False)
        try:
            # 1. Normal bi-directional pump + oversize drops + BlockingIOError + transient ENOBUFS drops
            stats = TunPumpStats()
            tun_reads = [b"pkt-1", b"x" * 1501, BlockingIOError(), b"pkt-2"]
            tun_writes: list[bytes] = []

            def _read(_fd: int, _n: int) -> bytes:
                item = tun_reads.pop(0)
                if isinstance(item, BaseException):
                    raise item
                return item

            def _write(_fd: int, data: bytes) -> int:
                tun_writes.append(data)
                return len(data)

            # Empty select (idle)
            self.assertTrue(
                pump_tun_seqpacket_once(99, a, 1500, stats, select_fn=lambda *_args: ([], [], []))
            )
            # Valid tun -> uds
            self.assertTrue(
                pump_tun_seqpacket_once(
                    99, a, 1500, stats, select_fn=lambda *_args: ([99], [], []), read_fn=_read
                )
            )
            self.assertEqual(b.recv(2048), b"pkt-1")
            # Oversize tun -> dropped (non-fatal)
            self.assertTrue(
                pump_tun_seqpacket_once(
                    99, a, 1500, stats, select_fn=lambda *_args: ([99], [], []), read_fn=_read
                )
            )
            self.assertEqual(stats.dropped_oversize_tun, 1)
            # BlockingIOError on tun read -> non-fatal
            self.assertTrue(
                pump_tun_seqpacket_once(
                    99, a, 1500, stats, select_fn=lambda *_args: ([99], [], []), read_fn=_read
                )
            )
            # Valid uds -> tun, plus oversize uds -> dropped, plus BlockingIOError on uds recv
            b.send(b"reply-1")
            self.assertTrue(
                pump_tun_seqpacket_once(
                    99, a, 1500, stats, select_fn=lambda *_args: ([a], [], []), write_fn=_write
                )
            )
            self.assertEqual(tun_writes, [b"reply-1"])
            b.send(b"z" * 1501)
            self.assertTrue(
                pump_tun_seqpacket_once(
                    99, a, 1500, stats, select_fn=lambda *_args: ([a], [], []), write_fn=_write
                )
            )
            self.assertEqual(stats.dropped_oversize_uds, 1)
            # Empty non-blocking uds -> BlockingIOError (non-fatal)
            self.assertTrue(
                pump_tun_seqpacket_once(
                    99, a, 1500, stats, select_fn=lambda *_args: ([a], [], []), write_fn=_write
                )
            )

            # Transient backpressure on uds send & tun write (non-fatal) vs permanent error (fatal)
            class _FakeUds:
                def __init__(self, send_err: OSError | None = None, recv_err: OSError | None = None) -> None:
                    self._send_err = send_err
                    self._recv_err = recv_err

                def send(self, _pkt: bytes) -> int:
                    if self._send_err is not None:
                        raise self._send_err
                    return 1

                def recvmsg(self, _n: int) -> tuple[bytes, list[object], int, object]:
                    if self._recv_err is not None:
                        raise self._recv_err
                    return b"ok", [], 0, None

            fake_enobufs = _FakeUds(send_err=OSError(errno.ENOBUFS, "full"))
            self.assertTrue(
                pump_tun_seqpacket_once(
                    99,
                    fake_enobufs,  # type: ignore[arg-type]
                    1500,
                    stats,
                    select_fn=lambda *_args: ([99], [], []),
                    read_fn=lambda _fd, _n: b"abc",
                )
            )
            self.assertEqual(stats.dropped_backpressure_uds, 1)

            fake_epipe = _FakeUds(send_err=OSError(errno.EPIPE, "broken"))
            self.assertFalse(
                pump_tun_seqpacket_once(
                    99,
                    fake_epipe,  # type: ignore[arg-type]
                    1500,
                    stats,
                    select_fn=lambda *_args: ([99], [], []),
                    read_fn=lambda _fd, _n: b"abc",
                )
            )
            # Fatal tun EOF & OSError
            self.assertFalse(
                pump_tun_seqpacket_once(
                    99, a, 1500, stats, select_fn=lambda *_args: ([99], [], []), read_fn=lambda _fd, _n: b""
                )
            )
            def _raise_eio(_fd: int, _n: int) -> bytes:
                raise OSError(errno.EIO, "io")

            def _raise_enobufs_write(_fd: int, _d: bytes) -> int:
                raise OSError(errno.ENOBUFS, "full")

            def _raise_eio_write(_fd: int, _d: bytes) -> int:
                raise OSError(errno.EIO, "io")

            self.assertFalse(
                pump_tun_seqpacket_once(
                    99,
                    a,
                    1500,
                    stats,
                    select_fn=lambda *_args: ([99], [], []),
                    read_fn=_raise_eio,
                )
            )
            # Transient tun write ENOBUFS vs permanent tun write EIO vs uds recv OSError vs uds EOF
            fake_ok = _FakeUds()
            self.assertTrue(
                pump_tun_seqpacket_once(
                    99,
                    fake_ok,  # type: ignore[arg-type]
                    1500,
                    stats,
                    select_fn=lambda *_args: ([fake_ok], [], []),
                    write_fn=_raise_enobufs_write,
                )
            )
            self.assertEqual(stats.dropped_backpressure_tun, 1)
            self.assertFalse(
                pump_tun_seqpacket_once(
                    99,
                    fake_ok,  # type: ignore[arg-type]
                    1500,
                    stats,
                    select_fn=lambda *_args: ([fake_ok], [], []),
                    write_fn=_raise_eio_write,
                )
            )
            fake_recv_err = _FakeUds(recv_err=OSError(errno.ECONNRESET, "reset"))
            self.assertFalse(
                pump_tun_seqpacket_once(
                    99,
                    fake_recv_err,  # type: ignore[arg-type]
                    1500,
                    stats,
                    select_fn=lambda *_args: ([fake_recv_err], [], []),
                    write_fn=_write,
                )
            )
            # Short write lengths on BOTH pump directions fail closed without incrementing packet counters
            before_t2u = stats.tun_to_uds_packets
            before_u2t = stats.uds_to_tun_packets
            fake_short_send = _FakeUds()
            self.assertFalse(
                pump_tun_seqpacket_once(
                    99,
                    fake_short_send,  # type: ignore[arg-type]
                    1500,
                    stats,
                    select_fn=lambda *_args: ([99], [], []),
                    read_fn=lambda _fd, _n: b"abc",
                )
            )
            self.assertEqual(stats.tun_to_uds_packets, before_t2u)
            self.assertFalse(
                pump_tun_seqpacket_once(
                    99,
                    fake_short_send,  # type: ignore[arg-type]
                    1500,
                    stats,
                    select_fn=lambda *_args: ([fake_short_send], [], []),
                    write_fn=lambda _fd, _d: 1,
                )
            )
            self.assertEqual(stats.uds_to_tun_packets, before_u2t)

            # run_tun_seqpacket_pump loops when keep_going=True, exits on EOF or stop_event
            stop_evt = threading.Event()
            loop_ticks = [0]

            def _select_once_then_stop(*_args: object) -> tuple[list[object], list[object], list[object]]:
                loop_ticks[0] += 1
                if loop_ticks[0] >= 2:
                    stop_evt.set()
                return ([], [], [])

            pump_loop = run_tun_seqpacket_pump(99, a, stop_evt, select_fn=_select_once_then_stop)
            self.assertEqual(pump_loop.tun_to_uds_packets, 0)
            self.assertEqual(loop_ticks[0], 2)

            stop_evt.clear()
            b.close()
            pump_stats = run_tun_seqpacket_pump(
                99, a, stop_evt, mtu=DEFAULT_TUN_MTU, select_fn=lambda *_args: ([a], [], [])
            )
            self.assertEqual(pump_stats.uds_to_tun_packets, 0)
            stop_evt.set()
            pump_stats2 = run_tun_seqpacket_pump(99, a, stop_evt)
            self.assertEqual(pump_stats2.tun_to_uds_packets, 0)
            with self.assertRaises(ValueError):
                run_tun_seqpacket_pump(99, a, stop_evt, mtu=0)
            with self.assertRaises(ValueError):
                run_tun_seqpacket_pump(99, a, stop_evt, poll_timeout_s=float("nan"))
            with self.assertRaises(ValueError):
                run_tun_seqpacket_pump(99, a, stop_evt, poll_timeout_s=float("inf"))
        finally:
            a.close()
            b.close()

        # configure_pod_tun_interface (IPv4+IPv6, 40-byte ifreq, MTU bounds, IPv4-only, and failure closes FD)
        with tempfile.TemporaryDirectory() as td:
            pg = Path(td) / "ping_group_range"
            cmds: list[list[str]] = []
            seen_ifrs: list[bytes] = []
            r_fd, w_fd = os.pipe()
            try:
                got_fd = configure_pod_tun_interface(
                    ipv6=True,
                    open_fn=lambda _p, _f: r_fd,
                    ioctl_fn=lambda _fd, _req, ifr: seen_ifrs.append(ifr),
                    set_blocking_fn=lambda _fd, _b: None,
                    run_cmd=lambda cmd, **_kw: cmds.append(cmd),
                    ping_group_path=pg,
                )
                self.assertEqual(got_fd, r_fd)
                self.assertEqual(len(seen_ifrs[0]), 40)
                self.assertEqual(pg.read_text(encoding="ascii"), f"{TUN_PING_GROUP_RANGE}\n")
                self.assertTrue(any(TUN_IPV4_CIDR in c for c in cmds))
                self.assertTrue(any(TUN_IPV6_CIDR in c for c in cmds))
                self.assertFalse(any("route_localnet" in " ".join(c) for c in cmds))
            finally:
                os.close(r_fd)
                os.close(w_fd)

            with self.assertRaises(ValueError):
                configure_pod_tun_interface(mtu=1279, ipv6=True)
            with self.assertRaises(ValueError):
                configure_pod_tun_interface(mtu=67, ipv6=False)
            with self.assertRaises(ValueError):
                configure_pod_tun_interface(mtu=65536, ipv6=False)

            cmds_v4: list[list[str]] = []
            r_fd2, w_fd2 = os.pipe()
            try:
                configure_pod_tun_interface(
                    ipv6=False,
                    open_fn=lambda _p, _f: r_fd2,
                    ioctl_fn=lambda _fd, _req, _ifr: b"",
                    set_blocking_fn=lambda _fd, _b: None,
                    run_cmd=lambda cmd, **_kw: cmds_v4.append(cmd),
                    ping_group_path=pg,
                )
                self.assertFalse(any("-6" in c for c in cmds_v4))
            finally:
                os.close(r_fd2)
                os.close(w_fd2)

            def _raise_ioctl_err(_fd: int, _req: int, _ifr: bytes) -> bytes:
                raise OSError("ioctl failed")

            r_fd3, w_fd3 = os.pipe()
            try:
                with self.assertRaises(OSError):
                    configure_pod_tun_interface(
                        open_fn=lambda _p, _f: r_fd3,
                        ioctl_fn=_raise_ioctl_err,
                        ping_group_path=pg,
                    )
            finally:
                os.close(w_fd3)

        # build_tun_bridge_nsenter_argv validation, -IB script invocation, and subprocess checkout test
        import subprocess
        import sys

        argv_v6 = build_tun_bridge_nsenter_argv(
            1234, 5678, 0, Path("/run/user/1000/tun"), Path("/run/user/1000/nonce/tun.nonce"), ipv6=True
        )
        self.assertIn("--router-pid", argv_v6)
        self.assertNotIn("-m", argv_v6)
        self.assertNotIn("--no-ipv6", argv_v6)
        sep_idx = argv_v6.index("--")
        py_argv = argv_v6[sep_idx + 1 : sep_idx + 4]
        proc = subprocess.run([*py_argv, "--help"], cwd="/", env={}, capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        argv_v4 = build_tun_bridge_nsenter_argv(
            1234, 5678, 0, Path("/run/user/1000/tun"), Path("/run/user/1000/nonce/tun.nonce"), ipv6=False
        )
        self.assertIn("--no-ipv6", argv_v4)
        with self.assertRaises(ValueError):
            build_tun_bridge_nsenter_argv(0, 5678, 0, Path("/a"), Path("/b"))
        with self.assertRaises(ValueError):
            build_tun_bridge_nsenter_argv(1, 2, -1, Path("/a"), Path("/b"))
        with self.assertRaises(ValueError):
            build_tun_bridge_nsenter_argv(1, 2, 0, Path("rel"), Path("/b"))
        with self.assertRaises(ValueError):
            build_tun_bridge_nsenter_argv(1, 2, 0, Path("/a"), Path("/b"), python_bin="python3")
        with self.assertRaises(ValueError):
            build_tun_bridge_nsenter_argv(1, 2, 0, Path("/a"), Path("/b"), script_path=Path("rel.py"))
        with self.assertRaises(ValueError):
            build_tun_bridge_nsenter_argv(1, 2, 0, Path("/a"), Path("/b"), mtu=1000, ipv6=True)

    def test_tun_bridge_cli_and_module_entrypoint(self) -> None:
        import contextlib
        import io
        import runpy
        import signal
        import sys
        from oc_egress import tun_bridge as tb_mod
        from oc_egress.tun_bridge import TunPumpStats, run_tun_bridge_cli

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tun_dir = root / "tun"
            tun_dir.mkdir()
            nonce_path = root / "tun.nonce"
            nonce_path.write_text(("ef" * 32) + "\n", encoding="ascii")
            base_argv = [
                "--router-pid",
                "1234",
                "--expected-uid",
                "1000",
                "--tun-dir",
                os.fspath(tun_dir),
                "--nonce-file",
                os.fspath(nonce_path),
                "--mtu",
                "1500",
                "--no-ipv6",
            ]

            from collections.abc import Callable

            installed: dict[int, Callable[[int, object], None]] = {}
            closed_fds: list[int] = []
            fake_sock = MagicMock()

            def _capture_sig(sig: int, handler: Callable[[int, object], None]) -> None:
                installed[sig] = handler

            def _pump(tun_fd: int, uds_sock: object, stop_event: threading.Event, *, mtu: int) -> TunPumpStats:
                self.assertEqual(tun_fd, 77)
                self.assertIs(uds_sock, fake_sock)
                self.assertEqual(mtu, 1500)
                installed[signal.SIGTERM](signal.SIGTERM, None)
                self.assertTrue(stop_event.is_set())
                return TunPumpStats()

            # Uses XDG_RUNTIME_DIR default root when allowed_root is omitted
            with (
                patch.dict(os.environ, {"XDG_RUNTIME_DIR": os.fspath(root)}),
                patch("oc_egress.tun_bridge.signal.signal", side_effect=_capture_sig),
            ):
                rc = run_tun_bridge_cli(
                    base_argv,
                    connect_fn=lambda *_a: fake_sock,
                    configure_fn=lambda **_kw: 77,
                    pump_fn=_pump,
                    close_fd_fn=closed_fds.append,
                    install_signals=True,
                )
            self.assertEqual(rc, 0)
            self.assertEqual(closed_fds, [77])
            fake_sock.setblocking.assert_called_with(False)
            fake_sock.close.assert_called_once()

            # Pre-connect MTU validation fails before connect_fn is invoked
            connect_mock = MagicMock()
            with self.assertRaises(ValueError):
                run_tun_bridge_cli(
                    [
                        "--router-pid", "1234", "--expected-uid", "1000",
                        "--tun-dir", os.fspath(tun_dir), "--nonce-file", os.fspath(nonce_path),
                        "--mtu", "1200",
                    ],
                    allowed_root=root,
                    connect_fn=connect_mock,
                    install_signals=False,
                )
            connect_mock.assert_not_called()

            # Runtime-root containment and missing XDG_RUNTIME_DIR fail closed
            with patch.dict(os.environ, {"XDG_RUNTIME_DIR": ""}, clear=False), self.assertRaises(PermissionError):
                run_tun_bridge_cli(base_argv, connect_fn=connect_mock, install_signals=False)
            sym_nonce = root / "sym.nonce"
            sym_nonce.symlink_to(nonce_path)
            for bad_path in (Path("rel"), root / ".." / "etc" / "passwd", sym_nonce, Path("/etc/passwd"), root):
                with self.assertRaises(PermissionError):
                    tb_mod._resolve_under_root(bad_path, root)

            # Failure during configure_fn closes uds_sock without closing non-existent tun_fd
            fake_sock2 = MagicMock()

            def _fail_cfg(**_kw: object) -> int:
                raise OSError("tun open failed")

            with self.assertRaises(OSError):
                run_tun_bridge_cli(
                    base_argv,
                    allowed_root=root,
                    connect_fn=lambda *_a: fake_sock2,
                    configure_fn=_fail_cfg,
                    pump_fn=_pump,
                    close_fd_fn=closed_fds.append,
                    install_signals=False,
                )
            fake_sock2.close.assert_called_once()

            # Direct script execution via runpy.run_path exercises __package__ bootstrap + __main__
            assert tb_mod.__file__ is not None
            orig_path = list(sys.path)
            try:
                with (
                    patch.object(sys, "argv", [tb_mod.__file__, "--help"]),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    with self.assertRaises(SystemExit) as cm:
                        runpy.run_path(tb_mod.__file__, run_name="__main__")
                    self.assertEqual(cm.exception.code, 0)
            finally:
                sys.path[:] = orig_path


if __name__ == "__main__":
    unittest.main()
