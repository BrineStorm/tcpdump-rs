"""Packets and capture files for the generators of maint/.

A generator imports it after putting its own folder first in sys.path, since
python -I leaves that folder out.
"""
import struct

DLT_EN10MB = 1


class Cut(bytes):
    """A packet captured up to `caplen` bytes of its length."""

    def __new__(cls, data, caplen):
        packet = super().__new__(cls, data)
        packet.caplen = caplen
        return packet


def cuts(frame, start):
    """Copies of the frame cut at every length from `start` on."""
    return [Cut(frame, n) for n in range(start, len(frame))]


def pcap(linktype, packets):
    """A pcap file with the packets one second apart."""
    data = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, linktype)
    for i, p in enumerate(packets):
        caplen = p.caplen if isinstance(p, Cut) else len(p)
        data += struct.pack('<IIII', 1000 + i, i, caplen, len(p)) + p[:caplen]
    return data


def cksum(data):
    """The Internet checksum of RFC 1071."""
    if len(data) % 2:
        data += b'\x00'
    total = sum(struct.unpack('>%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff


def ether(ethertype, payload):
    return b'\x00\x01\x02\x03\x04\x05\x00\x0a\x0b\x0c\x0d\x0e' + struct.pack('>H', ethertype) + payload


def ipv4(proto, payload, ttl=64, src=b'\x0a\x00\x00\x01', dst=b'\x0a\x00\x00\x02'):
    header = struct.pack('>BBHHHBBH', 0x45, 0, 20 + len(payload), 1, 0, ttl, proto, 0) + src + dst
    header = header[:10] + struct.pack('>H', cksum(header)) + header[12:]
    return header + payload


def udp(sport, dport, payload):
    return struct.pack('>HHHH', sport, dport, 8 + len(payload), 0) + payload


def tcp(sport, dport, payload):
    header = struct.pack('>HHIIBBHHH', sport, dport, 1, 2, 5 << 4, 0x18, 1000, 0, 0)
    return header + payload
