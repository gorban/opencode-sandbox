"""Classic pcap parser adapted from the pinned held-monitor R8 source."""

from dataclasses import dataclass
import socket
import struct

PCAP_LIMIT = 16 * 1024**2


SNAPLEN = 262144


class Inconclusive(RuntimeError):
    """One of the required physical observations is missing or inconsistent."""


def require(condition, reason):
    if not condition:
        raise Inconclusive(reason)


@dataclass(frozen=True)
class Packet:
    time_ns: int
    source: str
    destination: str
    sport: int
    dport: int
    sequence: int
    ack: int
    flags: int


_TCP_OPTION_LENGTHS = {2: 4, 3: 3, 4: 2, 8: 10}


def _check_tcp_options(options):
    while options:
        kind = options[0]
        if kind == 0:
            require(not any(options), "Nonzero padding after TCP end of options")
            return
        if kind == 1:
            options = options[1:]
            continue
        require(len(options) >= 2 and 2 <= options[1] <= len(options), "Malformed TCP option")
        length = options[1]
        require(length == _TCP_OPTION_LENGTHS.get(kind, length), "Malformed fixed-length TCP option")
        if kind == 5:
            require(length in (10, 18, 26, 34), "Malformed TCP SACK blocks")
        options = options[length:]


def _packet(frame, stamp):
    require(len(frame) >= 54 and not any(frame[:12])
            and frame[12:14] == b"\x08\x00", "Unexpected frame")
    ip = frame[14:]
    version, header_len = ip[0] >> 4, (ip[0] & 15) * 4
    total_len, fragment = struct.unpack_from("!HxxH", ip, 2)
    require(version == 4 and header_len == 20 and 20 + header_len <= total_len == len(ip)
            and (fragment & 0xbfff) == 0 and ip[9] == 6, "Unexpected IPv4 frame")
    tcp = ip[header_len:]
    sport, dport, sequence, ack, offset, flags = struct.unpack_from("!HHIIBB", tcp)
    require(offset & 15 == 0 and (offset >> 4) * 4 == len(tcp), "Unexpected TCP payload")
    _check_tcp_options(tcp[20:])
    return Packet(stamp, socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20]),
                  sport, dport, sequence, ack, flags)


def pcap_header(data):
    require(len(data) == 24, "Incomplete pcap global header")
    endian = {b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}.get(data[:4])
    require(endian is not None, "Expected classic pcap with nanosecond precision")
    version_major, version_minor, zone, sigfigs, snaplen, link = struct.unpack_from(
        endian + "HHIIII", data, 4)
    require((version_major, version_minor, zone, sigfigs, snaplen, link)
            == (2, 4, 0, 0, SNAPLEN, 1), "Unexpected pcap format")
    return endian


def pcap_packets(data):
    return _pcap_packets(data, 4)


def _pcap_packets(data, record_limit):
    require(24 <= len(data) < PCAP_LIMIT, "Pcap outside its size bound")
    endian = pcap_header(data[:24])
    packets = []
    pos = 24
    while pos < len(data):
        require(len(packets) < record_limit and len(data) - pos >= 16, "Unexpected or incomplete pcap records")
        seconds, nanos, captured, wire = struct.unpack_from(endian + "IIII", data, pos)
        pos += 16
        require(nanos < 10**9 and 54 <= captured == wire <= SNAPLEN
                and captured <= len(data) - pos, "Truncated or invalid packet")
        packets.append(_packet(data[pos:pos + captured], seconds * 10**9 + nanos))
        pos += captured
    return packets
