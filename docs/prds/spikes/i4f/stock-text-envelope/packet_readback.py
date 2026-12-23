"""Read pinned held-musl packet evidence offline, without clock reconciliation."""

from dataclasses import dataclass
from hashlib import sha256
import re

from _r8_pcap import Inconclusive, pcap_packets, require


_LOOPBACK = "127.0.0.1"  # HD_LOOPBACK
_PORTS = (46001, 46003)  # HD_PORT_A and HD_PORT_C
_MAX_WINDOW_NS = 30_000_000_000  # HD_MAX_WINDOW_NS
_MAX_CAPTURE_BYTES = 24 + 4 * (16 + 14 + 20 + 60)
_MAX_STATS_BYTES = 512
_U64_MAX = 2**64 - 1
_TOKEN = re.compile(r"[A-Za-z0-9._-]{1,64}", re.ASCII)
_USER = re.compile(r"[a-z_][a-z0-9_-]{0,30}", re.ASCII)
_DIGEST = re.compile(r"[0-9a-f]{64}", re.ASCII)
_BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.ASCII)


@dataclass(frozen=True, slots=True)
class Loopback:
    netns_device: int
    netns_inode: int
    ifindex: int
    name: str
    arphrd_type: int


@dataclass(frozen=True, slots=True)
class Placement:
    boot_id: str
    interface: Loopback
    tcpdump_sha256: str
    libpcap_sha256: str
    filter_sha256: str
    drop_user: str


@dataclass(frozen=True, slots=True)
class CapturePins:
    placement: Placement
    attachment: str
    armed_monotonic_ns: int
    quiesced_monotonic_ns: int
    pcap_sha256: str
    stats_sha256: str


@dataclass(frozen=True, slots=True)
class FilterCalibration:
    """A separately witnessed positive calibration from the same placement."""

    placement: Placement
    attachment: str
    finished_monotonic_ns: int
    saved_frames: int
    independently_observed_frames: int
    received_by_filter: int
    dropped_by_kernel: int


@dataclass(frozen=True, slots=True)
class RtnlLinkStats64:
    """Custodied RTM_NEWLINK/IFLA_STATS64 snapshot in initial guest MONOTONIC."""

    boot_id: str
    attachment: str
    interface: Loopback
    sample_monotonic_ns: int
    rx_dropped: int
    tx_dropped: int


@dataclass(frozen=True, slots=True, repr=False)
class RawPacket:
    seq: int
    attachment: str
    interface: Loopback
    realtime_ns: int
    kind: str
    source: str
    destination: str
    sport: int
    dport: int
    tcp_sequence: int
    tcp_ack: int


def _matches(pattern, value):
    return type(value) is str and len(value) <= 64 and pattern.fullmatch(value) is not None


def _uint(value, low=0, high=_U64_MAX):
    return type(value) is int and low <= value <= high


def _is_loopback(interface):
    return (
        type(interface) is Loopback
        and _uint(interface.netns_device)
        and _uint(interface.netns_inode, 1)
        and _uint(interface.ifindex, 1, 2**31 - 1)
        and type(interface.name) is str and interface.name == "lo"
        and _uint(interface.arphrd_type, 772, 772)
    )


def _is_placement(placement):
    return (
        type(placement) is Placement
        and _matches(_BOOT_ID, placement.boot_id)
        and _is_loopback(placement.interface)
        and _matches(_DIGEST, placement.tcpdump_sha256)
        and _matches(_DIGEST, placement.libpcap_sha256)
        and _matches(_DIGEST, placement.filter_sha256)
        and _matches(_USER, placement.drop_user)
    )


def _check_pins(pins):
    require(
        type(pins) is CapturePins
        and _is_placement(pins.placement)
        and _matches(_TOKEN, pins.attachment)
        and _uint(pins.armed_monotonic_ns, 1)
        and _uint(pins.quiesced_monotonic_ns, 1)
        and 0 < pins.quiesced_monotonic_ns - pins.armed_monotonic_ns <= _MAX_WINDOW_NS
        and _matches(_DIGEST, pins.pcap_sha256)
        and _matches(_DIGEST, pins.stats_sha256),
        "Invalid capture pins",
    )


def _receive_multiplier(pins, calibration):
    require(
        type(calibration) is FilterCalibration
        and _is_placement(calibration.placement)
        and calibration.placement == pins.placement
        and _matches(_TOKEN, calibration.attachment)
        and calibration.attachment != pins.attachment
        and _uint(calibration.finished_monotonic_ns, 1, pins.armed_monotonic_ns - 1)
        and _uint(calibration.saved_frames, 1, 4)
        and _uint(calibration.independently_observed_frames,
                  calibration.saved_frames, calibration.saved_frames)
        and _uint(calibration.received_by_filter, 1, 8)
        and _uint(calibration.dropped_by_kernel, 0, 0),
        "Missing or mismatched filter calibration",
    )
    received = calibration.received_by_filter
    saved = calibration.saved_frames
    require(received in (saved, 2 * saved), "Invalid calibrated receive count")
    return received // saved


def _check_link_snapshot(pins, snapshot):
    require(
        type(snapshot) is RtnlLinkStats64
        and type(snapshot.boot_id) is str and snapshot.boot_id == pins.placement.boot_id
        and type(snapshot.attachment) is str and snapshot.attachment == pins.attachment
        and _is_loopback(snapshot.interface) and snapshot.interface == pins.placement.interface
        and _uint(snapshot.sample_monotonic_ns, 1)
        and _uint(snapshot.rx_dropped, 0, 0)
        and _uint(snapshot.tx_dropped, 0, 0),
        "Missing, inconsistent or nonzero loopback drop statistics",
    )


def _check_link(pins, calibration, before, after):
    _check_link_snapshot(pins, before)
    _check_link_snapshot(pins, after)
    _check_link_order(pins, calibration, before, after)


def _check_link_order(pins, calibration, before, after):
    require(
        calibration.finished_monotonic_ns < before.sample_monotonic_ns < pins.armed_monotonic_ns
        < pins.quiesced_monotonic_ns < after.sample_monotonic_ns
        and after.sample_monotonic_ns - before.sample_monotonic_ns <= _MAX_WINDOW_NS,
        "Link snapshots do not bound this capture",
    )


def _check_artifact(data, limit, digest, error):
    require(type(data) is bytes and 0 < len(data) <= limit and sha256(data).hexdigest() == digest, error)


def _check_tcpdump_stats(data, drop_user, multiple):
    _check_capture_stats(data, drop_user, multiple, 4)


def _check_capture_stats(data, drop_user, multiple, saved_frames):
    # The pinned C-locale stderr transcript. An optional zero ps_ifdrop line
    # corroborates the rtnetlink receipts but cannot replace them.
    expected = (
        "tcpdump: data link type EN10MB\n"
        f"dropped privs to {drop_user}\n"
        "tcpdump: listening on lo, link-type EN10MB (Ethernet), snapshot length 262144 bytes\n"
        f"{saved_frames} packets captured\n"
        f"{saved_frames * multiple} packets received by filter\n"
        "0 packets dropped by kernel\n"
    ).encode("ascii")
    require(data in (expected, expected + b"0 packets dropped by interface\n"),
            "Invalid or lossy tcpdump statistics")


def _check_pair(syn, rst, port):
    require(
        (syn.source, syn.destination, rst.source, rst.destination) == (_LOOPBACK,) * 4
        and 0 < syn.sport <= 65535 and syn.sport != port
        and (syn.dport, syn.flags, syn.ack) == (port, 0x02, 0)
        and (rst.sport, rst.dport, rst.flags, rst.sequence, rst.ack)
        == (port, syn.sport, 0x14, 0, (syn.sequence + 1) % 2**32),
        "Unexpected SYN or reset flow",
    )


def read_packets(
    *,
    pcap: bytes,
    tcpdump_stats: bytes,
    pins: CapturePins,
    calibration: FilterCalibration,
    before: RtnlLinkStats64,
    after: RtnlLinkStats64,
) -> tuple[RawPacket, ...]:
    """Return four private records; inconsistent inputs raise Inconclusive."""
    _check_pins(pins)
    multiple = _receive_multiplier(pins, calibration)
    _check_link(pins, calibration, before, after)
    _check_artifact(pcap, _MAX_CAPTURE_BYTES, pins.pcap_sha256, "Invalid pinned pcap")
    _check_artifact(tcpdump_stats, _MAX_STATS_BYTES, pins.stats_sha256, "Invalid pinned tcpdump statistics")
    _check_tcpdump_stats(tcpdump_stats, pins.placement.drop_user, multiple)
    packets = pcap_packets(pcap)
    require(
        len(packets) == 4 and packets[0].time_ns > 0
        and all(a.time_ns < b.time_ns for a, b in zip(packets, packets[1:])),
        "Unexpected packet count or ambiguous timestamp order",
    )
    _check_pair(packets[0], packets[1], _PORTS[0])
    _check_pair(packets[2], packets[3], _PORTS[1])
    return tuple(
        RawPacket(seq, pins.attachment, pins.placement.interface, packet.time_ns, kind,
                  packet.source, packet.destination, packet.sport, packet.dport, packet.sequence, packet.ack)
        for seq, (packet, kind) in enumerate(
            zip(packets, ("syn", "rst_ack", "syn", "rst_ack"), strict=True), start=1
        )
    )
