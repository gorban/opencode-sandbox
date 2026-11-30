import contextlib
from dataclasses import replace
from hashlib import sha256
import io
import struct
import unittest

import packet_readback as readback


_WALL_NS = 1_790_000_000_000_000_000
_LOOPBACK = bytes((127, 0, 0, 1))
_BOOT = "3dd35326-80f1-4fe2-b4cc-89bc6be93899"
_ATTACHMENT = "bracket-packet-1"


def _frame(
    sport, dport, seq, ack, flags, options=b"", *, source=_LOOPBACK, destination=_LOOPBACK,
    mac=bytes(12), ether=b"\x08\x00", fragment=0x4000, version_ihl=0x45, protocol=6,
):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack,
                      (20 + len(options)) // 4 << 4, flags, 0, 0, 0) + options
    ip = struct.pack("!BBHHHBBH4s4s", version_ihl, 0, 20 + len(tcp), 0, fragment,
                     64, protocol, 0, source, destination)
    return mac + ether + ip + tcp


def _frames():
    return [
        _frame(49901, 46001, 0xFFFFFFFF, 0, 2, b"\x02\x04\xff\xd7"),
        _frame(46001, 49901, 0, 0, 20),
        _frame(49903, 46003, 100, 0, 2),
        _frame(46003, 49903, 0, 101, 20),
    ]


def _pcap(frames=None, *, endian="<", stamps=None, **overrides):
    frames = _frames() if frames is None else frames
    stamps = stamps or tuple(_WALL_NS + n * 1000 for n in (1, 2, 500, 501, 502))
    magic = {"<": b"\x4d\x3c\xb2\xa1", ">": b"\xa1\xb2\x3c\x4d"}[endian]
    header = {"major": 2, "minor": 4, "zone": 0, "sigfigs": 0, "snaplen": 262144, "link": 1}
    header.update(overrides)
    return magic + struct.pack(endian + "HHIIII", *header.values()) + b"".join(
        struct.pack(endian + "IIII", *divmod(stamp, 10**9), len(frame), len(frame)) + frame
        for stamp, frame in zip(stamps, frames)
    )


def _stats(received=8):
    return (
        "tcpdump: data link type EN10MB\n"
        "dropped privs to oc-hm-packet\n"
        "tcpdump: listening on lo, link-type EN10MB (Ethernet), snapshot length 262144 bytes\n"
        f"4 packets captured\n{received} packets received by filter\n0 packets dropped by kernel\n"
    ).encode("ascii")


class ReadbackTests(unittest.TestCase):
    def setUp(self):
        self.interface = readback.Loopback(4, 4026533060, 1, "lo", 772)
        self.placement = readback.Placement(
            _BOOT, self.interface, "a" * 64, "b" * 64, "c" * 64, "oc-hm-packet",
        )
        self.pins = readback.CapturePins(
            self.placement, _ATTACHMENT, 2000, 3000,
            sha256(_pcap()).hexdigest(), sha256(_stats()).hexdigest(),
        )
        self.calibration = readback.FilterCalibration(self.placement, "calibration", 1000, 2, 2, 4, 0)
        self.before = readback.RtnlLinkStats64(_BOOT, _ATTACHMENT, self.interface, 1900, 0, 0)
        self.after = replace(self.before, sample_monotonic_ns=3500)

    def read(self, *, pcap=None, stats=None, pin_bytes=True, **overrides):
        pcap = _pcap() if pcap is None else pcap
        stats = _stats() if stats is None else stats
        arguments = dict(pins=self.pins, calibration=self.calibration, before=self.before, after=self.after)
        arguments.update(overrides)
        if pin_bytes:
            arguments["pins"] = replace(
                arguments["pins"], pcap_sha256=sha256(pcap).hexdigest(), stats_sha256=sha256(stats).hexdigest(),
            )
        return readback.read_packets(pcap=pcap, tcpdump_stats=stats, **arguments)

    def test_raw_records_and_rollover(self):
        packets = self.read()
        self.assertEqual(
            [(p.seq, p.kind, p.sport, p.dport, p.tcp_sequence, p.tcp_ack) for p in packets],
            [(1, "syn", 49901, 46001, 0xFFFFFFFF, 0), (2, "rst_ack", 46001, 49901, 0, 0),
             (3, "syn", 49903, 46003, 100, 0), (4, "rst_ack", 46003, 49903, 0, 101)],
        )
        self.assertEqual([p.realtime_ns for p in packets],
                         [_WALL_NS + 1000, _WALL_NS + 2000, _WALL_NS + 500000, _WALL_NS + 501000])
        for packet in packets:
            self.assertEqual((packet.interface, packet.attachment), (self.interface, _ATTACHMENT))
            self.assertEqual((packet.source, packet.destination), ("127.0.0.1", "127.0.0.1"))
            self.assertNotIn("127.0.0.1", repr(packet))

    def test_big_endian_and_single_receive_count_require_separate_calibration(self):
        self.assertEqual(len(self.read(pcap=_pcap(endian=">"), stats=_stats(4),
                                      calibration=replace(self.calibration, received_by_filter=2))), 4)
        with self.assertRaisesRegex(readback.Inconclusive, "tcpdump"):
            self.read(stats=_stats(4))

    def test_real_loopback_source_port_may_equal_another_role_destination(self):
        frames = _frames()
        frames[:2] = [_frame(46002, 46001, 1, 0, 2), _frame(46001, 46002, 0, 2, 20)]
        self.assertEqual(self.read(pcap=_pcap(frames))[0].sport, 46002)

    def test_artifact_pins_reject_substitution(self):
        for changes in (dict(pcap=_pcap(endian=">")), dict(stats=_stats() + b"0 packets dropped by interface\n")):
            with self.subTest(changes=tuple(changes)), self.assertRaisesRegex(readback.Inconclusive, "pinned"):
                self.read(pin_bytes=False, **changes)

    def test_malformed_pcap_headers_and_record_boundaries(self):
        valid = _pcap()
        broken = (
            b"", valid[:23], b"\xd4\xc3\xb2\xa1" + valid[4:], _pcap(major=3),
            _pcap(zone=1), _pcap(sigfigs=1), _pcap(snaplen=65535), _pcap(link=113),
            valid[:-1], valid + b"garbage",
            valid[:28] + struct.pack("<I", 10**9) + valid[32:],
            valid[:36] + struct.pack("<I", 120) + valid[40:],
            _pcap(_frames() + [_frames()[0]]), _pcap(_frames()[:3]), bytes(513),
        )
        for index, data in enumerate(broken):
            with self.subTest(index=index), self.assertRaises(readback.Inconclusive):
                self.read(pcap=data)

    def test_malformed_link_ipv4_or_tcp(self):
        changes = [
            dict(mac=b"\x01" + bytes(11)), dict(ether=b"\x86\xdd"), dict(fragment=0x2000),
            dict(version_ihl=0x46), dict(protocol=17), dict(options=b"\x02\x00\x00\x00"),
            dict(options=b"\x00\x00\x01\x00"), dict(options=b"\x01\x01\x02\xff"),
            dict(options=b"\x02\x03\x00\x00"), dict(options=b"\x05\x04\x00\x00"),
        ]
        for fields in changes:
            with self.subTest(fields=tuple(fields)), self.assertRaises(readback.Inconclusive):
                self.read(pcap=_pcap([_frame(49901, 46001, 0xFFFFFFFF, 0, 2, **fields), *_frames()[1:]]))

    def test_wrong_tuple_and_tcp_control_fields(self):
        replacements = (
            (0, _frame(49901, 46002, 0xFFFFFFFF, 0, 2)),
            (0, _frame(0, 46001, 0xFFFFFFFF, 0, 2)),
            (0, _frame(46001, 46001, 0xFFFFFFFF, 0, 2)),
            (0, _frame(49901, 46001, 0xFFFFFFFF, 1, 2)),
            (0, _frame(49901, 46001, 0xFFFFFFFF, 0, 0x42)),
            (0, _frame(49901, 46001, 0xFFFFFFFF, 0, 2, source=bytes((127, 0, 0, 2)))),
            (0, _frame(49901, 46001, 0xFFFFFFFF, 0, 2, destination=bytes((127, 0, 0, 2)))),
            (1, _frame(46001, 49901, 0, 1, 20)),
            (1, _frame(46001, 49901, 1, 0, 20)),
            (1, _frame(46001, 49902, 0, 0, 20)),
            (1, _frame(46001, 49901, 0, 0, 4)),
            (3, _frame(46003, 49903, 0, 99, 20)),
        )
        for index, (slot, frame) in enumerate(replacements):
            frames = _frames()
            frames[slot] = frame
            with self.subTest(index=index), self.assertRaisesRegex(readback.Inconclusive, "SYN or reset"):
                self.read(pcap=_pcap(frames))

    def test_wrong_frame_or_timestamp_order(self):
        for frames in (list(reversed(_frames())), _frames()[2:] + _frames()[:2]):
            with self.assertRaises(readback.Inconclusive):
                self.read(pcap=_pcap(frames))
        for deltas in ((1, 1, 3, 4), (1, 3, 2, 4)):
            with self.assertRaisesRegex(readback.Inconclusive, "timestamp order"):
                self.read(pcap=_pcap(stamps=tuple(_WALL_NS + offset for offset in deltas)))

    def test_exact_stats_and_no_interface_default(self):
        zero_footer = b"0 packets dropped by interface\n"
        self.assertEqual(len(self.read(stats=_stats() + zero_footer)), 4)
        with self.assertRaisesRegex(readback.Inconclusive, "loopback drop"):
            self.read(stats=_stats() + zero_footer, after=None)
        changes = (
            b"", _stats() + b"extra\n", _stats() + b"\xff\n", _stats() + zero_footer * 2,
            _stats() + zero_footer.replace(b"0", b"1"), _stats()[:-1],
            _stats().replace(b"oc-hm-packet", b"another"), _stats().replace(b"lo,", b"eth0,"),
            _stats().replace(b"0 packets dropped by kernel\n", b""),
            _stats().replace(b"0 packets dropped by kernel", b"1 packet dropped by kernel"),
            _stats().replace(b"8 packets", b"0008 packets"),
            _stats().replace(b"8 packets", b"4294967304 packets"),
            _stats().replace(b"8 packets", b"-8 packets"),
            b"\n".join(reversed(_stats().split(b"\n"))), bytes(513),
        )
        for index, data in enumerate(changes):
            with self.subTest(index=index), self.assertRaises(readback.Inconclusive):
                self.read(stats=data)

    def test_kernel_receive_multiplier_is_not_a_free_input(self):
        for field, value in (
            ("attachment", _ATTACHMENT), ("attachment", "a" * 65), ("finished_monotonic_ns", 2000),
            ("finished_monotonic_ns", self.before.sample_monotonic_ns), ("saved_frames", True),
            ("independently_observed_frames", 1), ("received_by_filter", 3),
            ("received_by_filter", 2**64 + 4), ("dropped_by_kernel", 1),
        ):
            with self.subTest(field=field), self.assertRaises(readback.Inconclusive):
                self.read(calibration=replace(self.calibration, **{field: value}))
        for field, value in (
            ("boot_id", "3dd35326-80f1-4fe2-b4cc-89bc6be93898"),
            ("interface", replace(self.interface, ifindex=2)), ("tcpdump_sha256", "d" * 64),
            ("libpcap_sha256", "d" * 64), ("filter_sha256", "d" * 64), ("drop_user", "other"),
        ):
            with self.subTest(field=field), self.assertRaisesRegex(readback.Inconclusive, "calibration"):
                self.read(calibration=replace(self.calibration, placement=replace(self.placement, **{field: value})))

    def test_link_stats_are_typed_explicit_zero_and_custody_bound(self):
        changes = (
            dict(boot_id="3dd35326-80f1-4fe2-b4cc-89bc6be93898"), dict(attachment="other"),
            dict(interface=replace(self.interface, netns_device=5)),
            dict(interface=replace(self.interface, netns_inode=4026533061)),
            dict(interface=replace(self.interface, ifindex=2)),
            dict(interface=replace(self.interface, name="eth0")),
            dict(interface=replace(self.interface, arphrd_type=1)),
            dict(rx_dropped=None), dict(tx_dropped=False), dict(rx_dropped=-1),
            dict(tx_dropped=2**64), dict(rx_dropped=1), dict(tx_dropped=1),
        )
        for value in (None, {"rx_dropped": 0, "tx_dropped": 0}):
            with self.assertRaises(readback.Inconclusive):
                self.read(before=value)
        for change in changes:
            for label, sample in (("before", self.before), ("after", self.after)):
                with self.subTest(change=change, label=label), self.assertRaises(readback.Inconclusive):
                    self.read(**{label: replace(sample, **change)})
        with self.assertRaises(readback.Inconclusive):
            self.read(before=replace(self.before, rx_dropped=1), after=replace(self.after, rx_dropped=1))

    def test_link_snapshot_order_capture_bounds_and_distinctness(self):
        for change in (
            dict(before=self.after, after=self.before), dict(after=self.before),
            dict(before=replace(self.before, sample_monotonic_ns=2000)),
            dict(after=replace(self.after, sample_monotonic_ns=3000)),
            dict(after=replace(self.after, sample_monotonic_ns=30_000_001_901)),
        ):
            with self.subTest(change=tuple(change)), self.assertRaisesRegex(readback.Inconclusive, "Link snapshots"):
                self.read(**change)

    def test_invalid_pin_schema(self):
        for fields in (
            dict(attachment=""), dict(attachment="secret\n"), dict(armed_monotonic_ns=False),
            dict(quiesced_monotonic_ns=2000), dict(quiesced_monotonic_ns=30_000_002_001),
            dict(pcap_sha256="A" * 64), dict(stats_sha256="a" * 63),
            dict(placement=replace(self.placement, boot_id="not-a-boot")),
        ):
            with self.subTest(fields=tuple(fields)), self.assertRaisesRegex(readback.Inconclusive, "capture pins"):
                self.read(pin_bytes=False, pins=replace(self.pins, **fields))

    def test_no_print_or_raw_data_in_rejection(self):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream):
            try:
                self.read(stats=_stats() + b"SECRET injected\n")
            except readback.Inconclusive as exc:
                self.assertNotIn("SECRET", str(exc))
            else:
                self.fail("expected a rejection")
            self.read()
        self.assertEqual(stream.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
