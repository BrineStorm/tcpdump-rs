"""Writes captures for the printers that no test of the original reaches.

Usage, inside Linux from the root of the project:
    sh maint/build-oracle.sh
    python3 -I maint/printer_pcaps.py

Writes tests/printers/<printer>.pcap and the list tests/printers/CASES,
then the expected outputs with the build of the original. Each capture has
well-formed packets, odd ones and copies cut at every length from the start
of the printed protocol, since cut packets are where printers differ most.
"""
import os
import re
import shlex
import struct
import subprocess
import sys

sys.stdout.reconfigure(newline='\n')
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcaplib import Cut, cuts, pcap, cksum, ether, ipv4, tcp, DLT_EN10MB  # noqa: E402

OUT = os.path.join('tests', 'printers')
ORACLE = os.path.join('target', 'oracle', 'root', 'bin', 'tcpdump')


IP_START = 14 + 20
TCP_START = IP_START + 20


def ip_frames(proto, payloads, ttl=64):
    """Ethernet frames with the payloads over IPv4, and the last one cut."""
    frames = [ether(0x0800, ipv4(proto, p, ttl)) for p in payloads]
    return frames + cuts(frames[-1], IP_START)


def with_cksum(data, at):
    """The data with the Internet checksum stored at `at`."""
    data = data[:at] + b'\x00\x00' + data[at + 2:]
    return data[:at] + struct.pack('>H', cksum(data)) + data[at + 2:]


def carp():
    """print-carp.c, after the IPv4 protocol of VRRP and -T carp."""
    adv = with_cksum(struct.pack('>BBBBBBH', 0x21, 7, 100, 7, 0, 1, 0) + struct.pack('>Q', 42)
                     + bytes(20), 6)
    bad = adv[:6] + b'\xde\xad' + adv[8:]
    frames = [ether(0x0800, ipv4(112, p, 255)) for p in
              [adv, bad, b'\x11' + adv[1:], b'\x22' + adv[1:]]]
    frames.append(ether(0x0800, ipv4(112, adv, 1)))
    frames += cuts(frames[0], IP_START)
    return DLT_EN10MB, frames, ['-T carp', '-T carp -v']


def mobile():
    """print-mobile.c, after the IPv4 protocol 55."""
    plain = with_cksum(struct.pack('>HH', 0x0400, 0) + b'\x0a\x00\x00\x09', 2)
    source = with_cksum(struct.pack('>HH', 0x0680, 0) + b'\x0a\x00\x00\x09\x0a\x00\x00\x08', 2)
    payloads = [plain + b'\x0a\x00\x00\x08', plain[:2] + b'\x12\x34' + plain[4:] + bytes(4),
                source, source[:2] + b'\x00\x01' + source[4:], b'\x04\x00\x00',
                plain + bytes(4) + b'data']
    frames = [ether(0x0800, ipv4(55, p)) for p in payloads]
    frames += cuts(frames[2], IP_START)
    return DLT_EN10MB, frames, ['', '-v']


def egp_header(type_, code, status, handg=b'\x00\x00', pands=b'\x00\x00\x00\x00'):
    """The 16 bytes of struct egp_packet, with AS 65000 and sequence 77."""
    return struct.pack('>BBBBHHH', 2, type_, code, status, 0, 65000, 77) + handg + pands


def egp():
    """print-egp.c, after the IPv4 protocol 8."""
    hello_poll = struct.pack('>H', 30), struct.pack('>HH', 120, 0)
    payloads = [egp_header(3, code, status, *hello_poll)
                for code in range(6) for status in [0, 1, 2, 3, 4, 7, 9]]
    payloads += [egp_header(5, code, status) for code in (0, 1, 2) for status in (0, 1, 2, 3)]
    payloads += [egp_header(2, 0, 1, pands=b'\x0a\x01\x00\x00'), egp_header(2, 0, 7),
                 egp_header(8, 0, 2, b'\x00\x03'), egp_header(8, 0, 9, b'\x00\x09'),
                 egp_header(9, 0, 0), egp_header(1, 0, 2, b'\x00\x00')]
    # Updates with gateways in source networks of every class: the host
    # part of each gateway, then its distances and their networks.
    updates = []
    for net, host in [(b'\x0a\x00\x00\x00', b'\x00\x00\x05'), (b'\x80\x01\x00\x00', b'\x00\x06'),
                      (b'\xc0\x00\x02\x00', b'\x07'), (b'\xe0\x00\x00\x00', b''),
                      (b'\x0a\x00\x00\x81', b'\x09'), (b'\x0a\x00\x00\xc1', b'\x09')]:
        internal = host + b'\x02' + b'\x01\x02' + b'\x0b' + b'\x81\x02' + b'\x03\x01' + b'\xc1\x02\x03'
        external = host + b'\x01' + b'\x04\x01' + b'\x0c'
        updates.append(egp_header(1, 0, 0x81, b'\x01\x01', net) + internal + external)
    payloads += updates
    # An update that ends in a gateway, a distance or a network.
    payloads += [updates[0][:n] for n in range(16, len(updates[0]))]
    payloads += [b'\x02\x01', b'\x03' + bytes(15), b'\x02' + bytes(14)]
    frames = [ether(0x0800, ipv4(8, p)) for p in payloads]
    frames += cuts(ether(0x0800, ipv4(8, updates[1])), IP_START)
    return DLT_EN10MB, frames, ['', '-v']


def beep():
    """print-beep.c, after the TCP port 10288."""
    words = [b'MSG 0 1 . 0 52\r\n', b'RPY 0 1 . 0 1\r\n', b'ERR 1', b'ANS 2', b'NUL 3', b'SEQ 4',
             b'END\r\n', b'MSG', b'MSG\x00', b'END', b'XYZ 1', b'RPY', b'']
    frames = [ether(0x0800, ipv4(6, tcp(10288, 4000, w))) for w in words]
    frames.append(ether(0x0800, ipv4(6, tcp(4000, 10288, b'SEQ 1 2 3'))))
    frames += cuts(frames[0], TCP_START)
    return DLT_EN10MB, frames, ['']


def msdp_sa(type_, entries, data=b''):
    body = struct.pack('>B', entries) + b'\x0a\x00\x00\x63'
    for i in range(entries):
        body += struct.pack('>I', 32) + bytes([224, 1, 1, i]) + bytes([10, 9, 9, i])
    body += data
    return struct.pack('>BH', type_, 3 + len(body)) + body


def msdp():
    """print-msdp.c, after the TCP port 639."""
    inner = ipv4(17, struct.pack('>HHHH', 53, 53, 12, 0) + b'abcd')
    keepalive = b'\x04\x00\x03'
    payloads = [
        msdp_sa(1, 2), msdp_sa(3, 1), msdp_sa(1, 1, inner), msdp_sa(1, 0),
        b'\x02\x00\x08\x00\xe0\x01\x02\x03', b'\x02\x00\x0a\x00\xe0\x01\x02\x03\x00\x00',
        keepalive, b'\x04\x00\x05\x00\x00', b'\x05\x00\x07abcd', b'\x07\x00\x04x',
        keepalive + keepalive + msdp_sa(1, 1),
        b'\x00\x00\x03', b'\x08\x00\x03', b'\x04\x00\x02', b'\x04\x06\x00' + bytes(5),
        b'\x04\x05\xdd' + bytes(1500), keepalive + b'\x05\x05\xdd' + bytes(1400),
        keepalive + b'\x04\x00\x02', keepalive + b'\x04\x00\x09', keepalive + b'\x04',
        b'\x01\x00\x03', b'\x01\x00\x05\x02\x00', b'\x02\x00\x03', b'\x02\x00\x05\x00\x00',
        b'\x01\x00\x08\x05' + bytes(4),
    ]
    frames = [ether(0x0800, ipv4(6, tcp(639, 4000, p))) for p in payloads]
    frames += cuts(frames[2], TCP_START)
    frames += cuts(frames[10], TCP_START)
    return DLT_EN10MB, frames, ['', '-v', '-vv']


def udp_ipv4(data=b'hello'):
    """An IPv4 datagram with UDP from port 1234 to an unknown port."""
    return ipv4(17, struct.pack('>HHHH', 1234, 40000, 8 + len(data), 0) + data)


def udp_ipv6(data=b'hello'):
    """An IPv6 datagram with UDP from port 1234 to an unknown port."""
    payload = struct.pack('>HHHH', 1234, 40000, 8 + len(data), 0) + data
    return (struct.pack('>IHBB', 0x60000000, len(payload), 17, 64)
            + bytes(15) + b'\x01' + bytes(15) + b'\x02' + payload)


def head_cuts(frame, n):
    """Copies of the frame cut at the lengths from 1 to `n`."""
    return [Cut(frame, k) for k in range(1, n + 1)]


def ap1394():
    """print-ap1394.c, the link type of IP over FireWire."""
    def frame(type_, payload):
        return bytes(range(1, 9)) + bytes(range(0x11, 0x19)) + struct.pack('>H', type_) + payload
    frames = [frame(0x0800, udp_ipv4()), frame(0x86dd, udp_ipv6()), frame(0x1234, b'abcdef'),
              frame(0x0600, b'xyz')]
    frames += head_cuts(frames[0], 20)
    return 138, frames, ['', '-e', '-e -q', '-q']


def symantec():
    """print-symantec.c, the link type of the Symantec firewall."""
    def frame(type_, payload):
        return bytes(range(6)) + struct.pack('>H', type_) + bytes(range(36)) + payload
    frames = [frame(0x0800, udp_ipv4()), frame(0x86dd, udp_ipv6()), frame(0x1234, b'abcdef'),
              frame(0x05dc, b'xyz'), frame(0x05dd, b'xyz')]
    frames += head_cuts(frames[0], 46)
    return 99, frames, ['', '-e', '-e -q', '-q']


def ipfc():
    """print-ipfc.c, the link type of IP over Fibre Channel."""
    head = b'\x10\x00' + bytes(range(1, 7)) + b'\x10\x00' + bytes(range(0x11, 0x17))
    snap = b'\xaa\xaa\x03\x00\x00\x00'
    frames = [head + snap + b'\x08\x00' + udp_ipv4(), head + snap + b'\x12\x34' + b'abcdef',
              head + b'\x12\x12\x03' + b'abcdef', head + b'\xaa']
    frames += head_cuts(frames[0], 25)
    return 122, frames, ['', '-e', '-v']


def enc():
    """print-enc.c, the link type of the IPsec interface of OpenBSD."""
    def frame(af, flags, payload, order='<'):
        return (struct.pack(order + 'I', af) + struct.pack('>I', 0x1234abcd)
                + struct.pack(order + 'I', flags) + payload)
    frames = [frame(2, flags, udp_ipv4()) for flags in
              [0, 0x0800, 0x0400, 0x0c00, 0x1000, 0x1800, 0x1400, 0x1c00]]
    frames += [frame(2, 0x0c00, udp_ipv4(), '>'), frame(2, 0x0800, udp_ipv4(), '>'),
               frame(24, 0x0400, udp_ipv6()), frame(28, 0, udp_ipv6()), frame(30, 0, udp_ipv6()),
               frame(99, 0, b'abc'), frame(0x00010001, 0x0800, b'abc'),
               frame(0x00010001, 0x0800, b'abc', '>')]
    frames += head_cuts(frames[0], 14)
    return 109, frames, ['', '-v', '-e']


def udp_to(port, data):
    """An IPv4 datagram with UDP to `port`."""
    return ipv4(17, struct.pack('>HHHH', 40000, port, 8 + len(data), 0) + data)


def zep():
    """print-zep.c, after the UDP port 17754."""
    # An 802.15.4 data frame with short addresses and one PAN, and an
    # acknowledgement, both with the checksum.
    data = b'\x41\x88\x05\x34\x12\xff\xff\x01\x00hi\x00\x00'
    ack = b'\x02\x00\x05\x00\x00'
    v1 = b'EX\x01\x0b\x12\x34\x00\xff' + bytes(7)
    v2 = (b'EX\x02\x01\x0b\x12\x34\x00\xff' + struct.pack('>II', 0xe5a1b2c3, 0x80000000)
          + struct.pack('>I', 77) + bytes(10))
    payloads = [
        v1 + bytes([len(data)]) + data, v1 + bytes([len(ack)]) + ack,
        v1[:6] + b'\x01' + v1[7:] + bytes([len(ack)]) + ack, v1 + b'\x00' + b'tail',
        v2 + bytes([len(data)]) + data, v2[:7] + b'\x01' + v2[8:] + bytes([len(ack)]) + ack,
        v2 + b'\x00' + b'tail', v2[:3] + b'\x07' + v2[4:] + b'\x00',
        b'EX\x02\x02' + struct.pack('>I', 99), b'EX\x02\x02' + struct.pack('>I', 99) + b'xy',
        b'AB\x01', b'\xc1\x01\x01', b'EX\x01' + bytes(10), b'EX\x02\x02\x00',
        b'EX\x02\x01' + bytes(20), v1 + b'\x40' + data,
    ]
    frames = [ether(0x0800, udp_to(17754, p)) for p in payloads]
    frames += cuts(frames[4], IP_START + 8)
    return DLT_EN10MB, frames, ['', '-v']


def mpcp():
    """print-mpcp.c, after the Ethernet type 0x8808."""
    def frame(opcode, body):
        return ether(0x8808, struct.pack('>HI', opcode, 123456) + body)
    grants = struct.pack('>IH', 1000, 20) + struct.pack('>IH', 2000, 30)
    payloads = [
        frame(1, b''), frame(2, b'\x0a' + grants + b'\x00\x07'), frame(2, b'\xf0\x00\x01'),
        frame(2, b'\x00\x00\x09'), frame(3, b'\x03\x05\x00\x01\x00\x02\x00\x81\x00\x03\x00\x04'),
        frame(3, b'\x01'), frame(3, b'\x00'), frame(4, b'\x03\x04'), frame(4, b'\x00\x01'),
        frame(4, b'\x01\x02'), frame(5, b'\x00\x10\x04\x00\x20\x05'),
        frame(5, b'\x00\x10\x03\x00\x20\x05'), frame(5, b'\x00\x10\x00\x00\x20\x05'),
        frame(6, b'\x01\x00\x10\x00\x20'), frame(6, b'\x00\x00\x10\x00\x20'),
        frame(9, b'abcdefgh'),
    ]
    frames = payloads + cuts(payloads[1], 14) + cuts(payloads[4], 14)
    return DLT_EN10MB, frames, ['', '-v']


def realtek():
    """print-realtek.c, after the Ethernet type 0x8899."""
    mac = bytes(range(0x21, 0x27))
    reply = b'\x01\x80\x23\x79\x01\x02' + mac + b'\x83\x16' + struct.pack('>I', 0x5ca1ab1e)
    config = (b'\x23\x79' + struct.pack('<HI', 0x0218, 0x12345678)
              + struct.pack('>II', 0x11111111, 0x22222222))
    payloads = [
        b'\x01\x00\x23\x79', reply, b'\x01\x01' + config, b'\x01\x82' + config,
        b'\x01\x05\x23\x79', b'\x01\x00', b'\x02', b'\x03', b'\x23', b'\x04', b'\x91', b'\xa5',
        b'\x77',
    ]
    frames = [ether(0x8899, p) for p in payloads]
    frames += cuts(frames[1], 14) + cuts(frames[2], 14)
    return DLT_EN10MB, frames, ['', '-e']


def udp_ports(sport, dport, data):
    """An IPv4 datagram with UDP between the ports."""
    return ipv4(17, struct.pack('>HHHH', sport, dport, 8 + len(data), 0) + data)


def rpc():
    """print-sunrpc.c, after -T rpc."""
    def call(proc, rpcvers=2):
        return struct.pack('>8I', 0x1234abcd, 0, rpcvers, 100000, 2, proc, 0, 0)
    payloads = [call(p) for p in (0, 1, 2, 3, 4, 5, 9)] + [call(3, 3), call(3)[:31]]
    frames = [ether(0x0800, udp_ports(800, 111, p)) for p in payloads]
    frames.append(ether(0x86dd, udp_ipv6(call(5))))
    frames += cuts(frames[3], IP_START + 8)
    return DLT_EN10MB, frames, ['-T rpc', '-T rpc -v']


def cnfp():
    """print-cnfp.c, after -T cnfp."""
    def header(ver, count, uptime, extra=b''):
        return struct.pack('>HHIII', ver, count, uptime, 1700000000, 5) + extra
    def record(proto, flags, v1):
        common = (b'\x0a\x01\x02\x03\xc0\xa8\x00\x01\x0a\x00\x00\xfe'
                  + struct.pack('>HHIIII', 3, 4, 10, 1500, 12345, 67890)
                  + struct.pack('>HH', 1025, 80))
        if v1:
            return common + b'\x00\x00' + bytes([proto, 0x10, flags]) + bytes(7)
        return (common + bytes([0, flags, proto, 0x08]) + struct.pack('>HH', 65001, 65002)
                + b'\x18\x10' + b'\x02\x03' + b'\x0a\x00\x00\x09')
    recs1 = record(6, 0x12, True) + record(17, 0, True)
    recs5 = record(6, 0x3f, False) + record(1, 0, False)
    seq = struct.pack('>IBBH', 42, 1, 2, 0)
    payloads = [
        header(1, 0, (2 << 16) | 345) + recs1, header(1, 1, 999) + recs1,
        header(5, 0, (2 << 16) | 7) + seq + recs5, header(6, 0, (2 << 16) | 7) + seq + recs5,
        header(6, 0, (1 << 16)) + seq + record(6, 0, False), header(7, 0, 0),
        header(1, 0, 0) + b'xyz', header(5, 0, 0),
    ]
    frames = [ether(0x0800, udp_ports(2055, 9996, p)) for p in payloads]
    frames += cuts(frames[3], IP_START + 8)
    return DLT_EN10MB, frames, ['-T cnfp', '-T cnfp -v']


def lwapp():
    """print-lwapp.c, after the UDP ports 12222 and 12223."""
    ident = b'\x00\x0b\x85\x01\x02\x03'
    def msg(mtype, body):
        return struct.pack('>BBHI', mtype, 7, len(body), 0xdeadbeef) + body
    def transport(flags, body, rid=2, length=None):
        return struct.pack('>BBH', (rid << 3) | flags, 9,
                           len(body) if length is None else length) + b'\x00\x00' + body
    msgs = msg(1, b'abcd') + msg(22, b'') + msg(99, b'xy')
    payloads = [
        (12345, 12223, ident + transport(4, msgs)),
        (12223, 12345, transport(5, msg(2, b'ok'))),
        (12345, 12223, ident + transport(6, msg(3, b'abcd'), length=10)),
        (12345, 12223, ident + transport(4, b'', length=5)),
        (12345, 12223, ident + transport(4, b'')),
        (12345, 12223, ident + b'\x40' + bytes(5)),
        (12345, 12223, ident + transport(4, msg(3, b'abcd'))[:14]),
        (12345, 12223, ident[:4]),
        (12222, 12345, transport(0, b'\x08\x02' + bytes(22), length=30)),
        (12345, 12222, transport(1, b'', length=3)),
        (12345, 12222, b'\xc0' + bytes(5)),
        (12345, 12222, b'\x00\x01'),
        (12345, 12222, transport(0, b'abcdef', length=100)),
    ]
    frames = [ether(0x0800, udp_ports(s, d, p)) for s, d, p in payloads]
    frames += cuts(frames[0], IP_START + 8)
    return DLT_EN10MB, frames, ['', '-v']


SNAP_IPV4 = b'\xaa\xaa\x03\x00\x00\x00\x08\x00'


def token():
    """print-token.c, the link type IEEE802."""
    dhost, shost = bytes(range(1, 7)), bytes(range(0x11, 0x17))
    snap = SNAP_IPV4 + udp_ipv4()
    def frame(fc, body, route=None):
        src = shost if route is None else bytes([shost[0] | 0x80]) + shost[1:]
        return b'\x10' + bytes([fc]) + dhost + src + (route or b'') + body
    frames = [
        frame(0x40, snap),
        frame(0x40, snap, struct.pack('>HHH', 0xc6b0, 0x0011, 0x0022)),
        frame(0x41, snap, struct.pack('>HHHH', 0x0820, 0x1234, 0xfff1, 0xabcd)),
        frame(0x40, snap, struct.pack('>H', 0x0000)),
        frame(0x40, b'x' + snap, struct.pack('>H', 0x0170)),
        frame(0x40, snap, struct.pack('>H', 0x2340)),
        frame(0x00, b'macdata'),
        frame(0x00, b'macdata', struct.pack('>HH', 0x0450, 0x0101)),
        frame(0x40, b'\x42\x42\x03junk'),
        frame(0x40, b'', struct.pack('>H', 0x1f00)),
        frame(0x40, b'')[:10],
        frame(0x40, b'', b'\x06'),
    ]
    frames += head_cuts(frames[1], 30)
    return 6, frames, ['', '-e', '-v', '-e -q']


def fddi():
    """print-fddi.c, the link type FDDI."""
    dhost, shost = bytes(range(1, 7)), bytes(range(0x11, 0x17))
    snap = SNAP_IPV4 + udp_ipv4()
    def frame(fc, body):
        return bytes([fc]) + dhost + shost + body
    ring = b'\x10\x40' + dhost + shost + snap
    frames = [frame(0x50, snap), frame(0x57, b'\x42\x42\x03junk')]
    frames += [frame(fc, b'abcd') for fc in (0x40, 0x41, 0x4f, 0x80, 0xc0, 0xc2, 0xc3, 0xc5,
                                              0xd3, 0x61, 0xe2, 0x00, 0x9a)]
    frames += [frame(0x50, b'\xaa\xaa\x03\x00\x80\xc2\x00\x09' + ring),
               frame(0x50, b'\xaa\xaa\x03\x00\x80\xc2\x00\x0a\x00' + frame(0x50, snap)),
               frame(0x50, b'\xaa\xaa\x03\x00\x80\xc2\x00\x0a'),
               frame(0x50, b''), frame(0x50, b'')[:12]]
    frames += head_cuts(frames[0], 22)
    return 10, frames, ['', '-e', '-v', '-e -q']


def lane():
    """print-lane.c, through the link type SUNATM."""
    def cell(body, tx=False):
        return bytes([0x81 if tx else 0x01, 1]) + struct.pack('>H', 100) + body
    def control(opcode, rest=b''):
        return b'\xff\x00\x01\x02' + struct.pack('>H', opcode) + rest
    frames = [
        cell(b'\x00\x07' + ether(0x0800, udp_ipv4())),
        cell(control(0x0006, bytes(4)), tx=True),
        cell(control(0x0109)),
        cell(control(0x0200)),
        cell(b'\xff\x00\x01\x02\x00'),
        cell(b'\x12\x34' + ether(0x0800, udp_ipv4())[:10]),
        cell(b'\x12'),
        cell(b''),
    ]
    frames += head_cuts(frames[0], 24)
    return 123, frames, ['', '-e', '-v']


def ppi():
    """print-ppi.c, the link type PPI."""
    def header(dlt, extra=b'', ver=0, length=None):
        size = 8 + len(extra) if length is None else length
        return struct.pack('<BBHI', ver, 0, size, dlt) + extra
    frame = ether(0x0800, udp_ipv4())
    frames = [
        header(1) + frame,
        header(1, b'\x02\x00\x04\x00abcd') + frame,
        header(9999, ver=3) + b'payload',
        header(105, length=7) + frame,
        header(1, length=65533) + frame,
        header(1, length=40) + b'short',
        header(1)[:6],
        header(1) + frame[:10],
    ]
    frames += head_cuts(frames[0], 12)
    return 192, frames, ['', '-e', '-e -q', '-x']


def bt():
    """print-bt.c, the link type of Bluetooth HCI H4 with the direction."""
    frames = [b'\x00\x00\x00\x01\x01\x03\x0c\x00', b'\x00\x00\x00\x00\x04\x0e\x04\x01\x03\x0c\x00',
              b'\x00\x00\x00\x00', b'\x00\x00\x01', b'']
    return 201, frames, ['', '-e']


def usb_frames(header_len):
    """USB captures of Linux with headers of `header_len` bytes."""
    def urb(event, transfer, data=b''):
        head = struct.pack('<QBBBBHBBqiiII', 0x1234, ord(event), transfer, 0x81, 5, 258, 0,
                           0 if data else 1, 1000, 5, 0, len(data), len(data))
        return head + bytes(header_len - len(head)) + data
    frames = [urb(e, t) for t in (0, 1, 2, 3, 7) for e in 'SCEX']
    frames += [urb('C', 3, b'\x01\x02\x03\x04'), urb('S', 2)[:header_len - 1]]
    return frames


def usb():
    """print-usb.c, the link type USB_LINUX."""
    return 189, usb_frames(48), ['', '-q', '-x']


def usb_mmapped():
    """print-usb.c, the link type USB_LINUX_MMAPPED."""
    return 220, usb_frames(64), ['', '-q', '-x']


def pflog():
    """print-pflog.c, the link type PFLOG."""
    def header(af, action=1, reason=0, direction=1, subrule=0xffffffff, length=61,
               ruleset=b''):
        head = struct.pack('>BBBB16s16sIIIiIiB3x', length, af, action, reason, b'em0\x00junk',
                           ruleset, 7, subrule, 0, -1, 0, -1, direction)
        return head + bytes(max(0, ((length + 3) & ~3) - len(head)))
    # Whole frames have at least 100 bytes, the size of the structure on
    # OpenBSD, so that they print the same on every system.
    frames = [
        header(2, length=69) + udp_ipv4(),
        header(24, 0, 3, 2, 4, ruleset=b'anchor') + udp_ipv6(),
        header(28, 10, 14, 0) + udp_ipv6(),
        # Values that no system of pflog.h has.
        header(30, 16, 17, 4, length=70) + udp_ipv6(),
        header(99, 2, 99, 9, length=98) + b'payload',
        header(2, length=60) + udp_ipv4(),
        header(2, length=200)[:100],
        header(2, length=88) + udp_ipv4()[:12],
        b'\x40',
    ]
    frames += head_cuts(frames[0], 3)
    return 117, frames, ['', '-e', '-v']


def wpan_fcs(frame):
    """The frame with its FCS, the CRC-16 of 802.15.4."""
    crc = 0
    for byte in frame:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return frame + struct.pack('<H', crc)


def wpan():
    """print-802_15_4.c, the auxiliary security header and command data."""
    # Short addresses and one PAN, as with PAN ID compression before version 2.
    addrs = b'\x34\x12\x02\x00\x01\x00'
    secured = struct.pack('<HB', 0x8849, 7) + addrs
    command = struct.pack('<HB', 0x8843, 9) + addrs
    counter = b'\x04\x03\x02\x01'
    frames = [
        secured + b'\x05' + counter + b'data' + b'\xa1\xa2\xa3\xa4',
        secured + b'\x0e' + counter + b'\x07' + b'data' + bytes(range(8)),
        secured + b'\x17' + counter + b'\xcd\xab\x34\x12\x09' + b'data' + bytes(range(16)),
        secured + b'\x3b' + b'\x01\x02\x03\x04\x05\x06\x07\x08\x0a' + b'data' + bytes(range(16)),
        secured + b'\x02' + counter + b'abc',
        secured + b'\x30',
        secured + b'\x00' + b'\x01\x02',
    ]
    frames = [wpan_fcs(f) for f in frames]
    frames += head_cuts(frames[3], 12)
    for data in [b'\x01\xde', b'\x01\x02\x03', b'\x02\x34\x12\x00', b'\x02\x34\x12\x80',
                 b'\x02\x34\x12\x55', b'\x02\x34', b'\x03\x01', b'\x03\x02', b'\x03\x07',
                 b'\x03\x00', b'\x04', b'\x04xx', b'\x08\x34\x12\x01\x00\x0b\x02\x00',
                 b'\x08\x34\x12\x01\x00\x0b\x02\x00\x81', b'\x08\x34\x12\x01\x00\x0b\x02\x00\x02',
                 b'\x08\x34\x12', b'\x09\x35', b'\x09\x02', b'\x09', b'\x13\x01\x02',
                 b'\x40\x01\x02']:
        frames.append(wpan_fcs(command + data))
    frames.append(command + b'\x03\x07')
    return 195, frames, ['', '-v', '-vv', '-vvv -e']


def header_ie(element_id, data, type1=False):
    return struct.pack('<H', len(data) | element_id << 7 | (0x8000 if type1 else 0)) + data


def payload_ie(group_id, data, type0=False):
    return struct.pack('<H', len(data) | group_id << 11 | (0 if type0 else 0x8000)) + data


def mlme_ie(sub_id, data, long=False):
    if long:
        return struct.pack('<H', len(data) | sub_id << 11 | 0x8000) + data
    return struct.pack('<H', len(data) | sub_id << 8) + data


def wpan_ie():
    """print-802_15_4.c, the header and payload IEs of version 2 frames."""
    # A data frame with IEs, short addresses and the PAN of the destination.
    head = struct.pack('<HB', 0xaa41, 5) + b'\x34\x12\x02\x00\x01\x00'
    dsme = (b'\xff\xcf\x00\x5f' + bytes(range(1, 7)) + b'\x10\x00\x01\x00\x02\x00\xaa\xbb'
            + b'\x03\x04\x05\x00\x01\x00')
    dsme_ext = (b'\xff\xcf\x00\x0f\x1d' + bytes(range(1, 7)) + b'\x10\x00\x01\x00\x01\x00\xaa'
                + b'\x03\x04\x05\x00\x00\x00' + b'\x02\x0b\x00\x0c\x00')
    headers = b''.join([
        header_ie(0x1a, b'\x01\x00\x02\x00'), header_ie(0x1a, b'\x01\x00\x02\x00\x03\x00'),
        header_ie(0x1a, b'\x01\x00\x02\x00\x03'), header_ie(0x1a, b'\x01\x00'),
        header_ie(0x1b, b'\x01\x02\x03\x00'), header_ie(0x1b, b'\x01\x02\x03'),
        header_ie(0x1d, b'\x01\x00\x02\x00'), header_ie(0x1d, b'\x01\x00\x02'),
        header_ie(0x1e, b'\x34\x02'), header_ie(0x1e, b'\x34\x8e'),
        header_ie(0x00, b'\x00\x12\x4b\x01\x02'), header_ie(0x00, b'\x00\x12'),
        header_ie(0x2a, b'\x01\x02'), header_ie(0x05, b''), header_ie(0x10, b'\x01', type1=True),
        header_ie(0x7f, b''),
    ])
    slotframes = (b'\x02' + b'\x01\x65\x00\x02' + b'\x02\x00\x03\x00\x1f' + b'\x04\x00\x05\x00\x03'
                  + b'\x02\x66\x00\x03' + b'\x06\x00\x07\x00\x01')
    hopping = (b'\x01\x09\x0a\x00\x01\x02\x03\x04\xff\x03' + b'\x02\x00\x0b\x00\x0c\x00'
               + b'\x05\x00')
    mlme = b''.join([
        mlme_ie(0x1a, b'\x01\x02\x03\x04\x05\x06'), mlme_ie(0x1a, b'\x01\x02\x03\x04'),
        mlme_ie(0x1b, slotframes), mlme_ie(0x1c, b'\x07'), mlme_ie(0x1c, bytes(range(25))),
        mlme_ie(0x1c, bytes(range(27))), mlme_ie(0x1c, b'\x01\x02\x03'),
        mlme_ie(0x09, hopping, long=True), mlme_ie(0x09, b'\x04', long=True),
        mlme_ie(0x09, b'\x04\x00\x01', long=True), mlme_ie(0x08, b'\x00\x12\x4b\x09', long=True),
        mlme_ie(0x20, b'\x01\x02'), mlme_ie(0x21, b''),
    ])
    payloads = b''.join([
        payload_ie(0x1, mlme), payload_ie(0x2, b'\x00\x12\x4b\x01'), payload_ie(0x2, b'\x00'),
        payload_ie(0x3, b'\x08\x01\x02\xc0'), payload_ie(0x3, b'\x09\xc1'),
        payload_ie(0x3, b'\x0a\x00\x10\x00\x02\x00\xc2'), payload_ie(0x3, b'\x0a\x01\xc3'),
        payload_ie(0x3, b'\x0c\x02\xc4'), payload_ie(0x3, b'\x0a\x00\x10'),
        payload_ie(0x3, b'\x0e'), payload_ie(0x3, b'\x0e\x00\x01'),
        payload_ie(0x3, b'\x0e\x00\x01\x02'), payload_ie(0x3, b'\x0b\xc5'),
        payload_ie(0x3, b'\x08\x01'), payload_ie(0x5, b'\x01\x02\x03'), payload_ie(0x0, b'\x01'),
        payload_ie(0x4, b''), payload_ie(0xf, b''),
    ])
    frames = [
        head + headers + b'data',
        head + header_ie(0x1c, dsme) + header_ie(0x21, dsme_ext) + header_ie(0x1c, b'\xff\xcf')
        + header_ie(0x21, dsme[:3]) + header_ie(0x7e, b'') + payloads + b'tail',
        head + header_ie(0x7e, b'') + payload_ie(0x6, b'\x01', type0=True) + b'\x10\x88\x01',
        head + header_ie(0x7e, b'') + payload_ie(0x1, b'\x01\x02\x03'),
        head + header_ie(0x7e, b'') + payload_ie(0x1, mlme_ie(0x1a, b'\x01\x02\x03\x04') + b'\x00'),
        head + header_ie(0x1a, b'\x01\x00\x02\x00')[:4],
        head + header_ie(0x7e, b''),
        struct.pack('<HB', 0xaa49, 5) + b'\x34\x12\x02\x00\x01\x00' + b'\x25\x01\x00\x00\x00'
        + header_ie(0x7e, b'') + b'secret' + b'\x01\x02\x03\x04',
    ]
    frames = [wpan_fcs(f) for f in frames]
    frames += cuts(frames[0], 9)
    return 195, frames, ['', '-vvv', '-vvvv -e']


def wpan_mp():
    """print-802_15_4.c, multipurpose frames with a short or a long frame control."""
    src = bytes(range(1, 9))
    # A short frame control with a short destination and a long source.
    short = wpan_fcs(b'\xe5\x07' + b'\x02\x00' + src + b'data')
    # A long frame control with the PAN and both addresses short, version 1.
    long_head = struct.pack('<HB', 0x01ad | 0x5800, 9) + b'\x34\x12' + b'\x02\x00\x01\x00'
    terminate = header_ie(0x7e, b'')
    vendor = payload_ie(0x2, b'\x00\x12\x4b\x01')
    frames = [
        short,
        b'\x05\x01' + b'data',
        wpan_fcs(b'\x05'),
        b'\x05\x00',
        b'\x45\x01\x02\x00',
        b'\x15\x01\x02\x00',
        wpan_fcs(long_head + b'data'),
        # Security level 1 with a MIC of 4 bytes, then IEs.
        wpan_fcs(struct.pack('<H', 0x83ad) + b'\x0a\x34\x12\x02\x00\x01\x00'
                 + b'\x09\x01\x00\x00\x00\x05' + terminate + vendor + b'abc' + b'\x01\x02\x03\x04'),
        # Security level 5 encrypts the payload IEs.
        wpan_fcs(struct.pack('<H', 0x83ad) + b'\x0b\x34\x12\x02\x00\x01\x00'
                 + b'\x0d\x01\x00\x00\x00\x05' + terminate + vendor + b'\x01\x02\x03\x04'),
        # The sequence number suppressed, no PAN and no addresses.
        wpan_fcs(struct.pack('<H', 0x040d) + b'tail'),
        struct.pack('<H', 0x040d),
        struct.pack('<H', 0x000d),
        struct.pack('<H', 0x01ad) + b'\x01\x34',
        struct.pack('<H', 0x00ad) + b'\x01\x34\x12\x02',
        struct.pack('<H', 0x80ad) + b'\x01\x34\x12\x02\x00' + header_ie(0x2a, b'\x01\x02'),
        struct.pack('<H', 0x02ad) + b'\x01\x34\x12\x02\x00\x01',
    ]
    frames += cuts(frames[7], 3)
    return 195, frames, ['', '-v', '-vvv -e']


DLT_LTALK = 114


def ddp(type_, payload, hops=0, snet=0x1234, snode=5, sskt=0x80, dnet=0x00ff, dnode=7, dskt=2):
    """appletalk.h, struct atDDP, with the length of the datagram."""
    length = (hops << 10) | (13 + len(payload))
    return struct.pack('>HHHHBBBBB', length, 0, dnet, snet, dnode, snode, dskt, sskt, type_) + payload


def nbp_tuple(net=0x1234, node=5, skt=0x80, enum=0, names=(b'obj', b'type', b'*')):
    data = struct.pack('>HBBB', net, node, skt, enum)
    for name in names:
        data += bytes([len(name)]) + name
    return data


def atalk_payloads():
    """DDP payloads for print-atalk.c, ddp_print, atp_print and nbp_print."""
    atp = [
        struct.pack('>BBHI', control, bitmap, 0x4242, 0xdeadbeef)
        for control, bitmap in (
            (0x40, 0xff), (0x50, 0x01), (0x48, 0x03), (0x58, 0x07), (0x60, 0x00), (0x41, 0x0f),
            (0x80, 0x00), (0x83, 0x05), (0xa0, 0x02), (0x88, 0x00), (0xa8, 0x01), (0x81, 0x80),
            (0xc0, 0x00), (0xd0, 0x00), (0xf8, 0x00), (0xc1, 0x00), (0x00, 0x00), (0x1f, 0x12),
        )
    ]
    atp += [atp[0] + b'data', atp[6] + b'more data', atp[12] + b'x', atp[0][:5]]
    nbp = [
        b'\x21\x07' + nbp_tuple(),
        b'\x11\x08' + nbp_tuple(),
        b'\x23\x09' + nbp_tuple(net=0x4321, node=9, skt=3, enum=4),
        b'\x31\x0a' + nbp_tuple(enum=1),
        b'\x33\x0b' + nbp_tuple(enum=1) + nbp_tuple(skt=0x81, enum=2) + nbp_tuple(net=1, node=2, enum=1),
        b'\x32\x0c' + nbp_tuple(enum=1),
        b'\x21\x0d' + nbp_tuple(names=(b'x' * 40, b'y', b'z')),
        b'\x21\x0e' + nbp_tuple(names=(b'a\x01\x80b', b'', b'')),
        b'\x21\x0f' + nbp_tuple()[:9],
        b'\x50\x10' + nbp_tuple(),
        b'\x21',
        b'\x21\x11\x00\x00\x00',
        b'\x31\x12' + struct.pack('>HBBB', 0x1234, 5, 0x80, 1) + b'\x05ab',
    ]
    payloads = [(3, p) for p in atp] + [(2, p) for p in nbp]
    payloads += [(t, b'\x01\x02\x03\x04') for t in (1, 4, 5, 6, 22, 23, 75, 200)]
    payloads.append((88, bytes.fromhex('02050000000000000000000000ff')))
    return payloads


def llap(type_, payload, dst=7, src=5):
    return bytes([dst, src, type_]) + payload


def ltalk():
    """print-atalk.c, llap_print on LocalTalk."""
    frames = [llap(2, ddp(t, p)) for t, p in atalk_payloads()]
    frames.append(llap(2, ddp(3, atalk_payloads()[0][1], hops=3, snet=0, dnet=0)))
    frames += [llap(1, struct.pack('>HBBB', 5 + len(p), 0x81, 0x82, t) + p) for t, p in atalk_payloads()[:3]]
    frames.append(llap(1, struct.pack('>HBBB', 9, 4, 4, 4) + b'\x01ech'))
    frames += [llap(ord('K'), b'klap data'), llap(9, b'other'), llap(1, b'\x00\x05'), llap(2, b'\x00' * 12),
               b'\x07\x05', b'\x07']
    frames += cuts(frames[0], 1) + cuts(frames[len(atalk_payloads()) + 1], 1)
    return DLT_LTALK, frames, ['', '-v']


def atalk():
    """print-atalk.c, atalk_print and aarp_print on Ethernet, and llap_print
    through UDP on the ports of KIP."""
    frames = [ether(0x809b, ddp(t, p)) for t, p in atalk_payloads()]
    frames.append(ether(0x809b, ddp(3, atalk_payloads()[3][1], dnet=0, snet=0)))

    def aarp(op, htype=1, ptype=0x809b, halen=6, palen=4):
        return struct.pack('>HHBBH', htype, ptype, halen, palen, op) + \
            b'\x00\x0a\x0b\x0c\x0d\x0e' + b'\x00\x12\x34\x05' + b'\x00' * 6 + b'\x00\x00\xff\x07'
    aarps = [aarp(op) for op in (1, 2, 3, 4)] + [aarp(1, htype=6), aarp(1, ptype=0x800),
                                                  aarp(1, halen=8), aarp(1, palen=3)]
    frames += [ether(0x80f3, a) for a in aarps]
    frames += [ether(0x80f3, aarps[0][:20]), ether(0x809b, b'\x00\x0d\x00')]
    for sport, dport in ((200, 1000), (1000, 768), (16512, 16600), (200, 328)):
        frames.append(ether(0x0800, udp_ports(sport, dport, llap(2, ddp(2, b'\x21\x07' + nbp_tuple())))))
    frames.append(ether(0x0800, udp_ports(200, 201, llap(1, b'\x00\x05\x01\x02\x03'))))
    frames += cuts(frames[0], 14) + cuts(frames[len(atalk_payloads()) + 1], 14) + cuts(frames[-3], IP_START)
    return DLT_EN10MB, frames, ['', '-v']


def lwres():
    """print-lwres.c, lwres_print on UDP port 921."""
    def packet(opcode, body, flags=0, version=0, length=None, extra=b''):
        size = 28 + len(body) if length is None else length
        return struct.pack('>IHHIIIIHH', size, version, flags, 0x11223344, opcode, 5, 1024, 0, 0) + body + extra

    def name(text, nul=b'\x00'):
        return struct.pack('>H', len(text)) + text + nul

    def addr(family, data):
        return struct.pack('>IH', family, len(data)) + data

    v4 = addr(1, b'\x0a\x00\x00\x01')
    v6 = addr(2, bytes(range(16)))
    bodies = [
        (0, 0, b'\x00\x04data'),
        (0x00010001, 0, struct.pack('>II', 7, 1) + name(b'example.com')),
        (0x00010001, 0, struct.pack('>II', 0, 2) + name(b'a')),
        (0x00010001, 0, struct.pack('>II', 0, 3) + name(b'b.c')),
        (0x00010001, 0, struct.pack('>II', 0, 12) + name(b'')),
        (0x00010001, 2, struct.pack('>II', 0, 1) + name(b'no-nul', b'x')),
        (0x00010002, 0, struct.pack('>I', 3) + v4),
        (0x00010002, 0, struct.pack('>I', 0) + v6),
        (0x00010002, 0, struct.pack('>I', 0) + addr(9, b'\x01\x02\x03')),
        (0x00010002, 0, struct.pack('>I', 0) + addr(1, b'\x01\x02')),
        (0x00010002, 0, struct.pack('>I', 0) + addr(2, b'\x01' * 8)),
        (0x00010003, 0, struct.pack('>IHH', 1, 1, 1) + name(b'host')),
        (0x00010003, 0, struct.pack('>IHH', 0, 3, 28) + name(b'host')),
        (0x00010003, 0, struct.pack('>IHH', 0, 77, 999) + name(b'host')),
        (0x00010009, 0, b'\x01\x02'),
        (0, 1, b'\x00\x00'),
        (0x00010001, 1, struct.pack('>IHHH', 7, 2, 2, 4) + b'real\x00' + name(b'al1') + name(b'alias2')
         + v4 + v6),
        (0x00010001, 1, struct.pack('>IHHH', 0, 0, 1, 1) + b'r\x00' + addr(1, b'\x01')),
        (0x00010001, 1, struct.pack('>IHHH', 0, 0, 1, 1) + b'r\x00' + addr(7, b'\xaa\xbb')),
        (0x00010002, 1, struct.pack('>IHH', 5, 1, 4) + b'real\x00' + name(b'alias')),
        (0x00010002, 1, struct.pack('>IHH', 0, 0, 2) + b'rlx'),
        (0x00010003, 1, struct.pack('>IHHIHH', 1, 1, 16, 3600, 2, 1) + name(b'real') +
         struct.pack('>H', 3) + b'\x01\x02\x03' + struct.pack('>H', 0) + struct.pack('>H', 2) + b'\xff\xee'),
        (0x00010003, 1, struct.pack('>IHHIHH', 0, 4, 6, 90061, 0, 0) + name(b'r')),
        (0x00010009, 1, b''),
        (0x00010001, 7, struct.pack('>II', 0, 1) + name(b'x')),
    ]
    payloads = [packet(op, body, flags) for op, flags, body in bodies]
    payloads += [
        packet(0x00010001, struct.pack('>II', 0, 1) + name(b'x'), length=100),
        packet(0x00010001, struct.pack('>II', 0, 1) + name(b'x'), extra=b'\x00\x00\x00'),
        packet(0x00010001, struct.pack('>II', 0, 1) + name(b'x'), length=48, extra=b'\x00\x00\x00'),
        packet(0, b'abcd', version=1),
        packet(0, b'abcd', version=2, length=200),
        packet(0, b'')[:20],
    ]
    frames = [ether(0x0800, udp_ports(1000, 921, p)) for p in payloads]
    frames.append(ether(0x0800, udp_ports(921, 1000, payloads[16])))
    frames += cuts(frames[16], IP_START + 8) + cuts(frames[21], IP_START + 8)
    return DLT_EN10MB, frames, ['', '-v', '-vv', '-vvv']


DLT_LINUX_SLL = 113
DLT_LINUX_SLL2 = 276


def cooked_payloads():
    """(protocol, hatype, payload) for print-sll.c, sll_if_print and sll2_if_print."""
    ip = udp_ipv4()
    radiotap = b'\x00\x00\x08\x00\x00\x00\x00\x00' + b'\x48\x01' + b'\x00' * 22
    return [
        (0x0800, 1, ip),
        (0x86dd, 1, udp_ipv6()),
        (0x0806, 1, bytes.fromhex('0001080006040001000a0b0c0d0e0a000001000000000000' + '0a000002')),
        (0x0001, 1, bytes.fromhex('ffff001e0000000000010001020304050451000000000002000a0b0c0d0e0452')),
        (0x0004, 1, b'\xaa\xaa\x03\x00\x00\x00\x08\x00' + ip),
        (0x0004, 1, b'\xf0\xf0\x03' + b'data'),
        (0x0004, 1, b'\xaa\xaa\x03\x00\x00\x0c\x12\x34' + b'data'),
        (0x0003, 1, b'raw data'),
        (0x8100, 1, b'\x20\x05\x08\x00' + ip),
        (0x8100, 1, b'\x00\x07\x00\x20' + b'\xaa\xaa\x03\x00\x00\x00\x08\x00' + ip),
        (0x8100, 1, b'\x00\x07\x81\x00\x00\x08\x08\x00' + ip),
        (0x8100, 1, b'\x00\x07'),
        (0x1234, 1, b'unknown ethertype'),
        (0x0800, 803, radiotap),
        (0x0800, 772, ip),
    ]


def sll_header(pkttype, hatype, halen, protocol):
    return struct.pack('>HHH', pkttype, hatype, halen) + b'\x00\x0a\x0b\x0c\x0d\x0e\x00\x00' + \
        struct.pack('>H', protocol)


def sll2_header(pkttype, hatype, halen, protocol, ifindex=0x7fff0000):
    return struct.pack('>HHIHBB', protocol, 0, ifindex, hatype, pkttype, halen) + \
        b'\x00\x0a\x0b\x0c\x0d\x0e\x00\x00'


def cooked_frames(header):
    frames = [header(0, hatype, 6, proto) + p for proto, hatype, p in cooked_payloads()]
    frames += [header(t, 1, 6, 0x0800) + udp_ipv4() for t in (1, 2, 3, 4, 7)]
    frames += [header(0, 1, 4, 0x0800) + udp_ipv4(), header(0, 1, 0, 0x0004) + b'\xf0\xf0\x03x']
    frames += cuts(frames[0], 0) + cuts(frames[9], 0)
    return frames


def sll():
    """print-sll.c, sll_if_print."""
    return DLT_LINUX_SLL, cooked_frames(sll_header), ['', '-e', '-q', '-eq']


def sll2():
    """print-sll.c, sll2_if_print, with an interface index that no system has."""
    return DLT_LINUX_SLL2, cooked_frames(sll2_header), ['', '-e', '-q', '-eq']


def udp6_ports(sport, dport, data):
    """An IPv6 datagram with UDP between the ports."""
    payload = struct.pack('>HHHH', sport, dport, 8 + len(data), 0) + data
    return (struct.pack('>IHBB', 0x60000000, len(payload), 17, 64)
            + bytes(15) + b'\x01' + bytes(15) + b'\x02' + payload)


def aodv():
    """print-aodv.c, aodv_print on UDP port 654 over IPv4 and IPv6."""
    a4, b4 = b'\x0a\x00\x00\x03', b'\x0a\x00\x00\x04'
    a6, b6 = bytes(range(16)), bytes(range(16, 32))
    hello = b'\x01\x04\x00\x00\x03\xe8'
    exts = [b'', hello, b'\x01\x02\x00\x00\x00\x00', b'\x07\x03abc', b'\x01\x04\x00\x00', b'\x05']
    rreq = struct.pack('>BBBBI', 1, 0xf8, 0, 3, 0x1234) + a4 + struct.pack('>I', 10) + b4 + struct.pack('>I', 20)
    rrep = struct.pack('>BBBB', 2, 0xc0, 0x3f, 2) + a4 + struct.pack('>I', 11) + b4 + struct.pack('>I', 3000)
    rreq6 = struct.pack('>BBBBI', 1, 0, 0, 3, 0x1234) + a6 + struct.pack('>I', 10) + b6 + struct.pack('>I', 20)
    rrep6 = struct.pack('>BBBB', 2, 0, 5, 2) + a6 + struct.pack('>I', 11) + b6 + struct.pack('>I', 3000)
    dreq = struct.pack('>BBBBIII', 16, 0, 0, 1, 7, 8, 9) + a6 + b6
    drep = struct.pack('>BBBBI', 17, 0, 4, 1, 8) + a6 + b6 + struct.pack('>I', 500)

    def rerr(type_, flags, count, entries):
        return struct.pack('>BBBB', type_, flags, 0, count) + b''.join(entries)
    e4 = [a4 + struct.pack('>I', 1), b4 + struct.pack('>I', 2)]
    e6 = [a6 + struct.pack('>I', 1), b6 + struct.pack('>I', 2)]
    both = [dreq + x for x in exts] + [drep + x for x in exts] + [
        rerr(18, 0x80, 2, e6), rerr(18, 0, 3, e6), rerr(18, 0, 0, []), dreq[:40], drep[:40],
        b'\x04\x00', b'\x13\x00', b'\x63abc', b'\x03\x00']
    v4 = [rreq + x for x in exts] + [rrep + x for x in exts] + [
        rerr(3, 0x80, 2, e4), rerr(3, 0, 3, e4), rerr(3, 0, 2, [e4[0][:6]]), rreq[:20], rrep[:16]] + both
    v6 = [rreq6 + x for x in exts] + [rrep6 + x for x in exts] + [
        rerr(3, 0x80, 2, e6), rerr(3, 0, 3, e6), rreq6[:40], rrep6[:40]] + both
    frames = [ether(0x0800, udp_ports(654, 654, m)) for m in v4]
    frames += [ether(0x86dd, udp6_ports(654, 654, m)) for m in v6]
    frames += cuts(frames[1], IP_START + 8) + cuts(frames[len(v4) + 1], 14 + 40 + 8)
    return DLT_EN10MB, frames, ['', '-v']


def lmp():
    """print-lmp.c, lmp_print on UDP port 701."""
    def obj(cls, ctype, body):
        return struct.pack('>BBH', ctype, cls, 4 + len(body)) + body

    def msg(mtype, objs, flags=0x03, length=None, version=0x1000):
        body = b''.join(objs)
        return struct.pack('>HBBH2x', version, flags, mtype, 8 + len(body) if length is None else length) + body
    w = bytes(range(1, 5))
    v6 = bytes(range(16))
    status = struct.pack('>I', 0xc0000001)
    bw = struct.pack('>f', 1.25e8)
    subobjs = (struct.pack('>BBBB', 1, 12, 51, 8) + bw + bw + struct.pack('>BBHI', 2, 8, 0, 1550)
               + struct.pack('>BBH', 9, 4, 0))
    good = []
    for cls in (1, 2):
        good += [obj(cls, 0x81, w), obj(cls, 2, w), obj(cls, 2, w + w), obj(cls, 9, w)]
    for cls in (3, 4):
        good += [obj(cls, 1, w), obj(cls, 0x82, w), obj(cls, 3, v6), obj(cls, 4, v6), obj(cls, 5, w),
                 obj(cls, 6, w), obj(cls, 1, v6), obj(cls, 3, w), obj(cls, 5, v6), obj(cls, 7, w)]
    good += [obj(5, 1, w), obj(5, 2, w), obj(5, 1, w + w), obj(5, 3, w),
             obj(6, 1, b'\x00\x05\x00\x0f'), obj(6, 1, w + w), obj(6, 2, w),
             obj(7, 1, w + w), obj(7, 1, w), obj(7, 2, w),
             obj(8, 1, struct.pack('>HHIIIHBB', 0x8000, 0, 100, 5, 2, 1550, 51, 0)),
             obj(8, 1, w), obj(8, 2, w),
             obj(9, 1, w), obj(9, 1, w + w), obj(10, 1, w), obj(10, 1, w + w),
             obj(11, 1, b'\x07\x00\x00\x00' + w + w), obj(11, 2, b'\x01\x00\x00\x00' + v6 + v6),
             obj(11, 3, b'\x00\x00\x00\x00' + w + w), obj(11, 1, w), obj(11, 2, w), obj(11, 3, w),
             obj(11, 4, w),
             obj(12, 1, b'\x03\x00\x00\x00' + w + w + subobjs), obj(12, 2, b'\x00\x00\x00\x00' + v6 + v6 + subobjs),
             obj(12, 3, b'\x01\x00\x00\x00' + w + w + subobjs[:12]), obj(12, 1, w),
             obj(12, 2, w), obj(12, 3, w), obj(12, 4, w),
             obj(12, 1, b'\x00\x00\x00\x00' + w + w + b'\x01\x02\x00\x00'),
             obj(12, 1, b'\x00\x00\x00\x00' + w + w + b'\x01\x06\x00\x00\x00\x00\x00\x00'),
             obj(12, 1, b'\x00\x00\x00\x00' + w + w + b'\x01\x10\x00\x00\x00\x00\x00\x00'),
             obj(13, 1, w + status + w + b'\x00\x00\x00\x02'), obj(13, 2, v6 + status),
             obj(13, 3, w + b'\x40\x00\x00\x07'), obj(13, 4, w),
             obj(14, 1, w + w), obj(14, 2, v6), obj(14, 3, w), obj(14, 5, w),
             obj(20, 1, struct.pack('>I', 0x1f)), obj(20, 2, struct.pack('>I', 0x7f)), obj(20, 1, w + w),
             obj(20, 3, w),
             obj(51, 1, b'\x1f\x00\x00\x01'), obj(51, 1, w + w),
             obj(51, 2, struct.pack('>BBBBIHHHH', 5, 8, 0, 0, 0x7f, 1, 2, 3, 4)),
             obj(51, 2, struct.pack('>BBBBI', 6, 9, 0, 0, 3) + bytes(8)),
             obj(51, 2, struct.pack('>BBBBI', 7, 1, 0, 0, 3) + bytes(8)), obj(51, 2, w),
             obj(51, 3, struct.pack('>II', 0xffffffff, 0xff)), obj(51, 3, w),
             obj(51, 4, b'\x00\x00\x00\x07'), obj(51, 4, w + w), obj(51, 5, w),
             obj(99, 1, w + w)]
    msgs = [msg(t, [good[i % len(good)], good[(i + 1) % len(good)]]) for i, t in
            enumerate([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 50, 51, 52, 77])]
    msgs += [msg(1, good[i:i + 6]) for i in range(0, len(good), 6)]
    msgs += [msg(1, [b'\x01\x01\x00\x02']), msg(1, [b'\x01\x01\x00\x06\x00\x00\x00\x00']),
             msg(1, [obj(1, 1, w)], length=4), msg(1, [obj(1, 1, w)], length=200),
             msg(1, [obj(1, 1, w)], length=12), msg(1, [obj(1, 1, w)], version=0x2000),
             msg(1, [obj(1, 1, w)], flags=0xfc), msg(1, [b'\x01\x01\x00\x40' + w])]
    frames = [ether(0x0800, udp_ports(701, 701, m)) for m in msgs]
    frames += cuts(frames[30], IP_START + 8)
    return DLT_EN10MB, frames, ['', '-v', '-vv']


def juniper_header(flags=0x01, ext=None):
    """The header of print-juniper.c, juniper_parse_header, with the magic number "MGC"."""
    if ext is None:
        return b'MGC' + bytes([flags])
    return b'MGC' + bytes([flags | 0x80]) + struct.pack('>H', len(ext)) + ext


def juniper_bodies():
    """What follows the header for each link type of print-juniper.c, as (flags, bytes)."""
    ip, ip6 = udp_ipv4(), udp_ipv6()
    junk = b'\x01\x02\x03\x04\x05\x06\x07\x08'
    oam = b'\x00\x00\x00\x0a' + b'\x18' + bytes(47)
    mpls = struct.pack('>I', (100 << 12) | 0x100 | 64) + ip

    def as_cookie(c4, c5):
        return b'\x47\x00\x00\x00' + bytes([c4, c5]) + b'\x01\x28'

    def lsq(*extra):
        return ([as_cookie(0, 0x00) + ip, as_cookie(0x0c, 0x00) + b'\xff\x03\x00\x21' + ip,
                 as_cookie(0, 0x10) + ip6, as_cookie(0, 0x20) + mpls,
                 as_cookie(0, 0x30) + b'\x83\x1b\x01\x00\x10\x01\x00\x00', as_cookie(0, 0x40) + junk]
                + list(extra))

    def ggsn_cookie(proto):
        return bytes([1, 0, proto, 0]) + b'\x00\x0a\x00\x00'

    def ipsec(kind):
        return struct.pack('>HBBI', 7, 64, kind, 0x1234) + b'\x0a\x00\x00\x01\x0a\x00\x00\x02'
    service = b'\x01\x02\x00\x05\x00\x00\x00\x07'
    bodies = {
        'ggsn': (133, [ggsn_cookie(2) + ip, ggsn_cookie(6) + ip6, ggsn_cookie(1) + ip, ggsn_cookie(9) + junk,
                       as_cookie(0, 0) + ip, b'\x54' + bytes(9) + ip]),
        'es': (132, [ipsec(1) + ip, ipsec(2) + ip, ipsec(3) + ip, ipsec(4) + ip, ipsec(5) + ip, ipsec(6) + ip,
                     b'\x54\x00' + ipsec(3) + ip, as_cookie(0, 0) + ipsec(3) + ip]),
        'monitor': (164, [service + ip, service + ip6, service + junk, as_cookie(0, 0) + ip,
                          b'\x54' + bytes(9) + ip]),
        'services': (136, [service + ip, service + ip6, service + junk, as_cookie(0, 0) + ip6]),
        'pppoe': (167, [ether(0x0800, ip), ether(0x86dd, ip6), b'\x54\x00' + ether(0x0800, ip)]),
        'pppoe_atm': (168, [b'\x08\x00' + ip, b'\x86\xdd' + ip6, b'\x12\x34' + junk, b'\x88\x64\x11\x00\x00\x01\x00\x00']),
        'ether': (178, [ether(0x0800, ip), ether(0x86dd, ip6), ether(0x1234, junk)]),
        'ppp': (179, [b'\xff\x03\x00\x21' + ip, b'\xff\x03\x00\x57' + ip6, b'\xff\x03\xc0\x21\x09\x01\x00\x08\x00\x00\x00\x01']),
        'frelay': (180, [b'\x18\x41\x03\xcc' + ip, b'\x18\x41\x03\x8e' + ip6, b'\x18\x41\x03\x80' + junk]),
        'chdlc': (181, [b'\x0f\x00\x08\x00' + ip, b'\x8f\x00\x86\xdd' + ip6, b'\x0f\x00\x12\x34' + junk]),
        'mlppp': (130, [b'\xff\x03\x00\x21' + ip, b'\x00\x23\x83\x1b\x01\x00\x10\x01\x00\x00',
                        b'\x01\x02\xff\x03\x00\x21' + ip, b'\x54\x07\x00\x00' + ip,
                        b'\x54\x07\x45\x00\xff\x03\x00\x21' + ip] + lsq()),
        'mlfr': (131, [b'\x00\x00\x00\x03\x83\x1b\x01\x00\x10\x01\x00\x00', b'\x01\x02\x03\x00\xcc' + ip,
                       b'\x00\x00\x00\x01\x03\x08\x00\x01\x02\x75\x95\x01\x01\x01',
                       b'\x01\x02\x03\xcc' + ip, b'\x01\x02\x03\x8e' + ip6, b'\x01\x02\x12\x34' + junk,
                       b'\x54\x01\x00\x00\x03\xcc' + ip] + lsq()),
        'mfr': (134, [b'\x01\x00\x00\x01\x03\xcc' + ip, b'\x01\x02\x03\x04\xfe\xfe\x03\x83\x1b\x01',
                      b'\x01\x02\x03\x04\x03\x8e' + ip6, b'\x01\x02\x03\x04\x12\x34' + junk,
                      b'\xc0\x01\x00\x01\x00\x00\x00\x00', b'\xc2\x03\x00\x01\x00\x00\x00\x00',
                      b'\x54\x01\x00\x00\x00\x00\x03\xcc' + ip] + lsq()),
        'atm1': (137, [b'\x80\x00\x00\x00' + oam, b'\x00\x00\x00\x01\xaa\xaa\x03\x00\x00\x00\x08\x00' + ip,
                       b'\x00\x00\x00\x01\xfe\xfe\x03\xcc' + ip, b'\x00\x00\x00\x01\x03\xcc' + ip,
                       b'\x00\x00\x00\x01' + ip, b'\x00\x00\x00\x01' + ip6, b'\x00\x00\x00\x01' + junk,
                       b'\x54\x00\x00\x00\x00\x01' + ip, as_cookie(0, 0) + ip]),
        'atm2': (135, [bytes(7) + b'\x10' + b'\x08\x38\x00\x00' + oam, bytes(7) + b'\x20' + bytes(4) + oam,
                       bytes(7) + b'\x30' + b'\x08\x00\x00\x00' + oam, bytes(7) + b'\x40' + b'\x01\x02\x03\x04' + oam,
                       bytes(8) + b'\xaa\xaa\x03\x00\x00\x00\x08\x00' + ip, bytes(8) + b'\x03\xcc' + ip,
                       bytes(8) + b'\x00\x21' + ip, bytes(8) + ip, bytes(8) + ip6, bytes(8) + junk,
                       (0x00, b'\x00\x00\x00\x01' + bytes(4) + ether(0x0800, ip)),
                       (0x00, bytes(8) + ip), b'\x54' + bytes(9) + ip, as_cookie(0, 0) + ip]),
    }
    return {name: (dlt, [b if isinstance(b, tuple) else (0x01, b) for b in body])
            for name, (dlt, body) in bodies.items()}


def juniper_printer(name):
    """A printer of the captures for one link type of print-juniper.c."""
    def make():
        dlt, bodies = juniper_bodies()[name]
        tlvs = (b'\x01\x04\xd2\x04\x00\x00' + b'\x02\x04ge-0' + b'\x03\x01\x01' + b'\x04\x02\x10\x00'
                + b'\x05\x03\x01\x00\x00' + b'\x06\x02\x02\x00' + b'\x07\x01\x05' + b'\x08\x01\x99'
                + b'\x81\x04\x00\x00\x01\x00' + b'\x09\x05abcde' + b'\x83\x02\x00\x01')
        frames = [juniper_header(flags) + body for flags, body in bodies]
        first = bodies[0][1]
        frames += [juniper_header(0x01, tlvs) + first, juniper_header(0x41, b'\x01\x04\x01\x00\x00\x00\x00\x02') + first,
                   juniper_header(0x01, b'\x01\x09\x01\x00') + first, juniper_header(0x01, b'\x01\x01') + first,
                   juniper_header(0x03) + bytes(4) + udp_ipv4(), juniper_header(0x07) + bytes(4) + udp_ipv6(),
                   juniper_header(0x02) + bytes(4) + b'\x01\x02', b'MGD\x01' + first,
                   juniper_header(0x82, b'\x01\x04\x00\x00\x00\x00') + bytes(4) + udp_ipv4()]
        frames += cuts(frames[0], 4) + cuts(frames[len(bodies)], 6)
        return dlt, frames, ['', '-evv']
    make.__name__ = 'juniper_' + name
    return make


def rsvp():
    """print-rsvp.c, rsvp_print as IP protocol 46."""
    def obj(cls, ctype, body):
        return struct.pack('>HBB', 4 + len(body), cls, ctype) + body

    def msg(mtype, objs, version=0x10, length=None):
        body = b''.join(objs)
        return struct.pack('>BBHBBH', version, mtype, 0xabcd, 63, 0,
                           8 + len(body) if length is None else length) + body
    pattern = bytes((i * 7 + 1) & 0xff for i in range(48))
    a4, a6 = b'\x0a\x00\x00\x09', bytes(range(32, 48))
    classes = [1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 19, 20, 21, 22, 23, 24, 25, 34, 35,
               36, 37, 50, 63, 66, 125, 129, 130, 131, 134, 195, 196, 204, 205, 207, 229, 230, 236, 240]
    sweep = [obj(c, t, pattern) for c in classes for t in range(1, 15)]
    short = [obj(c, t, b'') for c in classes for t in (1, 2, 3, 4, 7, 12, 13, 14)]

    def ero(*subs):
        return b''.join(subs)
    eros = [ero(b'\x01\x08' + a4 + b'\x20\x00', b'\x81\x08' + a4 + b'\x18\x00', b'\x01\x06' + a4,
                b'\x03\x08\x01\x02\x00\x00\x01\x00', b'\x83\x04\x00\x02', b'\x20\x04\x00\x00'),
            ero(b'\x01\x00\x00\x00'), ero(b'\x01\x10' + a4 + b'\x20\x00')]
    unis = [b'\x00\x08\x01\x01' + a4 + b'\x00\x14\x02\x02' + a6 + b'\x00\x08\x01\x03' + a4
            + b'\x00\x10\x04\x00\x80\x00\x00\x05\x00\x00\x00\x06\x00\x00\x00\x07'
            + b'\x00\x08\x05\x00\x09\x00\x00\x00' + b'\x00\x08\x03\x00' + a4 + b'\x00\x08\x09\x00' + a4,
            b'\x00\x04\x01\x01\x00\x10\x01\x01' + a4, b'\x00\x02\x01\x01', b'\x00\x08\x01\x01\x0a\x00',
            b'\x00\x04\x01\x02\x00\x08\x04\x00' + a4 + b'\x00\x04\x05\x00']
    bw = struct.pack('>f', 1.25e6)
    params = (b'\x04\x00\x00\x01\x00\x00\x00\x03' + b'\x06\x00\x00\x01' + bw + b'\x08\x00\x00\x01\x00\x00\x00\x10'
              + b'\x08\x00\x00\x01\xff\xff\xff\xff' + b'\x0a\x00\x00\x01\x00\x00\x05\xdc'
              + b'\x7f\x00\x00\x05' + bw + bw + bw + b'\x00\x00\x00\x40\x00\x00\x05\xdc'
              + b'\x82\x00\x00\x02' + bw + b'\x00\x00\x00\x0a' + b'\x85\x00\x00\x01\x00\x00\x00\x01'
              + b'\x86\x00\x00\x01\x00\x00\x00\x02' + b'\x87\x00\x00\x01\x00\x00\x00\x03'
              + b'\x88\x00\x00\x01\x00\x00\x00\x04' + b'\xc8\x00\x00\x01\x00\x00\x00\x05'
              + b'\x7f\x00\x00\x01\x00\x00\x00\x00' + b'\x04\x00\x00\x09')
    intserv = (b'\x00\x00\x00\x1f' + b'\x01\x80' + struct.pack('>H', len(params) // 4) + params
               + b'\x05\x00\x00\x00' + b'\x02\x00\x00\x08')
    frr = struct.pack('>BBBB', 7, 7, 2, 0x03) + bw + struct.pack('>III', 1, 2, 3)
    targeted = ([obj(20, 1, e) for e in eros] + [obj(21, 1, e) for e in eros]
                + [obj(229, 1, u) for u in unis]
                + [obj(c, 2, intserv) for c in (9, 12, 13)] + [obj(9, 2, b'\x00\x00\x00\x01\x05\x00\x00\x02')]
                + [obj(207, 7, b'\x07\x07\x1f\x05lsp-1\x00\x00\x00'), obj(207, 7, b'\x07\x07\x00\x10ab\x00\x00'),
                   obj(204, 1, b'\x00\x01' + b'\x01\x04\x01\x02' + b'\x02\x06\x00\x00\x00\x01' + b'\x03\x02'),
                   obj(204, 1, b'\x00\x01\x01\x10\x00\x00'), obj(204, 1, b'\x00\x01\x01\x01\x00\x00'),
                   obj(25, 1, b'\x00\x00\x00\x05\x00\x00\x00\x01\x00\x00\x00\x02'),
                   obj(23, 1, b'\x00\x00\x00\x05\x00\x00\x00\x01'), obj(24, 2, b'\x00\x00\x00\x05\x00\x00\x00\x02')]
                + [obj(6, t, a + struct.pack('>BBH', 0x03, code, value))
                   for t, a in ((1, a4), (2, a6), (3, a4), (4, a6))
                   for code, value in ((24, 5), (28, 3), (125, 2), (1, 0), (25, 1))]
                + [obj(36, 1, struct.pack('>BBHI', a, 0, 0x0100, 0x10) + b'\x00\x00\x00\x20') for a in range(5)]
                + [obj(36, 1, b'\x00\x00\x01\x00'), obj(36, 1, b'\x00\x00\x02\x00\x00\x00\x00\x01')]
                + [obj(205, 1, frr), obj(205, 7, frr[:16]), obj(4, 1, b'\x80\x00\x00\x00' + bytes(8) + struct.pack('>I', 9) + bytes(16)),
                   obj(4, 1, b'\x00\x00\x00\x00' + bytes(8) + struct.pack('>I', 9) + bytes(16)),
                   obj(196, 1, b'\x80\x00\x00\x07'), obj(130, 1, pattern[:12]), obj(37, 1, pattern[:8]),
                   obj(63, 7, a4 + a4 + a4 + a4), obj(66, 1, b'\x00\x00\x00\x03'), obj(125, 1, b'\x00\x00\x00\x09'),
                   obj(16, 1, b'\x00\x00\x01\x00\x00\x00\x02\x00'), obj(16, 2, b'\x00\x00\x00\x01'),
                   obj(16, 3, b'\x00\x01\x02\x03\x00\x00\x00\x04\x00\x00\x00\x05'),
                   obj(19, 1, b'\x00\x00\x08\x00\x00\x00\x86\xdd'), obj(19, 2, b'\x00\x00\x08\x00\x00\x10\x00\x20\x00\x30\x00\x40'),
                   obj(19, 3, b'\x00\x00\x08\x00\x00\x01\x00\x02\x00\x03\x00\x04'), obj(19, 4, b'\x02\x09\x00\x0a'),
                   obj(8, 1, b'\x00\x00\x00\x0a'), obj(8, 1, b'\x00\x00\x00\x11'), obj(8, 1, b'\x00\x00\x00\x12')])
    groups = [sweep[i:i + 2] for i in range(0, len(sweep), 2)] + [[o] for o in short]
    groups += [[o] for o in targeted]
    types = [1, 2, 3, 4, 5, 6, 7, 13, 14, 15, 20]
    msgs = [msg(types[i % len(types)], g) for i, g in enumerate(groups)]
    inner = msg(1, [obj(1, 1, a4 + b'\x11\x00\x00\x50')])
    msgs += [msg(12, [inner, msg(20, [obj(22, 1, pattern[:8])])]), msg(12, [inner, msg(1, [], version=0x20)]),
             msg(12, [inner, msg(1, [], length=4)]), msg(12, [inner[:-4] + b'\xff\xff\xff\xff', msg(1, [], length=40)]),
             msg(99, [obj(1, 1, pattern[:8])]), msg(1, [], version=0x20), msg(1, [obj(1, 1, pattern[:8])], length=4),
             msg(1, [obj(1, 1, pattern[:8])], length=100), msg(1, [b'\x00\x06\x01\x01\x00\x00\x00\x00']),
             msg(1, [b'\x00\x00\x01\x01']), msg(1, [b'\x00\x40\x01\x01\x00\x00\x00\x00']),
             msg(1, [obj(204, 1, b'\x00\x01\x01\x00\x00\x00')])]
    frames = [ether(0x0800, ipv4(46, m)) for m in msgs]
    frames += cuts(frames[len(groups) - 2], IP_START)
    return DLT_EN10MB, frames, ['', '-v', '-vv']


def slow():
    """print-slow.c, slow_print on the Ethertype 0x8809."""
    mac = b'\x00\x11\x22\x33\x44\x55'
    actor = struct.pack('>H', 0x8000) + mac + struct.pack('>HHHB3x', 5, 0x80, 7, 0x3d)
    lacp_tlvs = (b'\x01\x14' + actor + b'\x02\x14' + actor + b'\x03\x10\x00\x0a' + bytes(12)
                 + b'\x09\x04\x01\x02' + b'\x00\x00')
    marker = b'\x01\x10\x00\x05' + mac + b'\x00\x00\x00\x09\x00\x00' + b'\x02\x04\xaa\xbb' + b'\x00\x00'
    info = struct.pack('>BBBHBBH', 1, 16, 1, 2, 0x05, 0x1f, 1518) + b'\x00\x10\x18' + struct.pack('>I', 3)
    event = struct.pack('>BBH', 1, 40, 0x0102) + struct.pack('>QQQQI', 10, 20, 30, 40, 5)
    oams = [b'\x00\x50' + b'\x00' + info + b'\x02\x10' + info[2:] + b'\xfe\x06\x00\x10\x18\x00' + b'\x07\x04\x01\x02'
            + b'\x00\x00',
            b'\x00\x00\x00' + b'\x01\x0c' + info[2:12], b'\x00\x00\x00\x01\x01', b'\x00\x00\x00\x01\x40' + info[2:],
            b'\x00\x00\x01\x00\x07' + event + event[:1] + b'\x02' + event[2:] + b'\x03' + event[1:]
            + b'\x04' + event[1:] + b'\xfe\x06\x00\x10\x18\x00' + b'\x09\x04\x01\x02' + b'\x00\x00',
            b'\x00\x00\x01\x00\x07' + b'\x01\x20' + event[2:32], b'\x00\x00\x01\x00\x07\x01\x01',
            b'\x00\x00\x01\x00', b'\x00\x00\x01', b'\x00\x00\x01\x00\x07\x01\x60' + event[2:],
            b'\x00\x00\x02\x07\x00\x01\x02\x03', b'\x00\x00\x03\x07\x00\x01\x02\x03',
            b'\x00\x00\x04\x01', b'\x00\x00\x04\x02', b'\x00\x00\x04\x07', b'\x00\x00\x04',
            b'\xff\xff\xfe\x00\x10\x18\x01', b'\x00\x00\x09\x01\x02']
    pdus = ([b'\x01\x01' + lacp_tlvs, b'\x01\x01\x01\x10' + actor[:14], b'\x01\x01\x03\x0e' + bytes(12),
             b'\x01\x01\x01\x01', b'\x01\x01\x01\x40' + actor, b'\x01\x02' + lacp_tlvs, b'\x01',
             b'\x02\x01' + marker, b'\x02\x01\x01\x0c' + mac + b'\x00\x00\x00\x09', b'\x02\x03' + marker, b'\x02',
             b'\x05\x01\x02\x03', b'\x0a\x00\x00\x00', b'', b'\x03', b'\x01\x01\x01']
            + [b'\x03' + o for o in oams])
    frames = [ether(0x8809, p) for p in pdus]
    frames += cuts(frames[0], 14) + cuts(frames[len(pdus) - len(oams) + 4], 14)
    return DLT_EN10MB, frames, ['', '-v', '-vv']


def l2tp():
    """print-l2tp.c, l2tp_print on UDP port 1701."""
    def avp(attr, value, flags=0x8000, vendor=0):
        return struct.pack('>HHH', flags | (6 + len(value)), vendor, attr) + value

    def control(avps, flags=0xc802, length=None):
        body = struct.pack('>HHHH', 3, 4, 1, 2) + b''.join(avps)
        return struct.pack('>HH', flags, 4 + len(body) if length is None else length) + body
    pattern = bytes((i * 13 + 0x41) & 0x7f or 0x41 for i in range(30))
    sweep = [avp(a, v) for a in range(48) for v in (b'', b'\x00', b'\x00\x01\x02', pattern)]
    values = ([avp(0, struct.pack('>H', t)) for t in range(22)]
              + [avp(1, b'\x00\x02\x00\x06hello'), avp(1, b'\x00\x02\x00\x06'), avp(1, b'\x00\x02'), avp(1, b'\x00\x02\x00'),
                 avp(2, b'\x01\x00'), avp(3, b'\x00\x00\x00\x03'), avp(3, b'\x00\x00\x00\x00'), avp(4, b'\x00\x00\x00\x03'),
                 avp(12, b'\x00\x10\x05'), avp(12, b'\x00\x10\x05advice'), avp(18, b'\x00\x00\x00\x03'),
                 avp(19, b'\x00\x00\x00\x03'), avp(29, b'\x00\x05'), avp(29, b'\x00\x02'), avp(32, b'\x00\x07'),
                 avp(34, b'\x00\x00' + struct.pack('>IIIIII', 1, 2, 3, 4, 5, 6)), avp(34, b'\x00\x00\x00\x00\x00\x01'),
                 avp(35, b'\x00\x00\xff\xff\xff\xff\x00\x00\x00\x00'), avp(35, b'\x00\x00\xff\xff'),
                 avp(46, b'\x00\x01\xc0\x21\x01bye'), avp(46, b'\x00\x01\xc0\x21\x02'), avp(46, b'\x00\x01\xc0\x21'),
                 avp(7, b'host', flags=0xc000), avp(9, b'\x00\x01', flags=0x0000),
                 avp(5, pattern[:8], vendor=9), avp(39, b''), avp(99, b'\x01\x02')])
    msgs = [control(sweep[i:i + 4]) for i in range(0, len(sweep), 4)]
    msgs += [control(values[i:i + 3]) for i in range(0, len(values), 3)]
    msgs += [control([b'\x80\x04\x00\x00']), control([b'\x80\x40\x00\x00\x00\x00']), control([]),
             control([avp(0, b'\x00\x01')], length=200), control([avp(0, b'\x00\x01')], length=6),
             control([avp(0, b'\x00\x01')], flags=0x8802), control([avp(0, b'\x00\x01')], flags=0xcb02)]
    ppp = b'\xff\x03\x00\x21' + ipv4(17, struct.pack('>HHHH', 1, 2, 13, 0) + b'hello')
    msgs += [b'\x00\x02\x00\x05\x00\x06' + ppp, b'\x08\x02\x00\x05\x00\x06\x00\x01\x00\x02' + ppp,
             b'\x02\x02\x00\x05\x00\x06\x00\x02\xaa\xbb' + ppp, b'\x01\x02\x00\x05\x00\x06' + ppp,
             b'\x42\x02\x00\x40\x00\x05\x00\x06\x00\x00' + ppp, b'\x40\x02\x00\x04\x00\x05\x00\x06' + ppp,
             b'\x02\x02\x00\x05\x00\x06\x00\x40', b'\x00\x01\x00\x05', b'\x00\x03\x00\x05', b'\x00\x0f']
    frames = [ether(0x0800, udp_ports(1701, 1701, m)) for m in msgs]
    frames += cuts(frames[len(sweep) // 4 + 2], IP_START + 8)
    return DLT_EN10MB, frames, ['', '-v']


def pgm():
    """print-pgm.c, pgm_print over IPv4, IPv6 and UDP."""
    def hdr(type_, options=0, length=0):
        return struct.pack('>HHBBH6sH', 1000, 2000, type_, options, 0, b'\x01\x02\x03\x04\x05\x06', length)

    def nla(afi):
        return struct.pack('>HH', afi, 0) + {1: b'\x0a\x00\x00\x09', 2: bytes(15) + b'\x09'}.get(afi, b'')

    def opt(type_, fields):
        return bytes([type_, 4 + len(fields)]) + b'\x00\x00' + fields

    def opts(items, total=None, first=b'\x00\x04'):
        body = b''.join(items[:-1]) + bytes([items[-1][0] | 0x80]) + items[-1][1:] if items else b''
        return first + struct.pack('>H', 4 + len(body) if total is None else total) + body
    addr4, addr6 = b'\x0a\x00\x00\x07', bytes(15) + b'\x07'
    valid = [opt(0, b''), opt(1, struct.pack('>III', 1, 2, 3)), opt(2, struct.pack('>III', 5, 6, 7)),
             opt(3, struct.pack('>I', 9)), opt(4, struct.pack('>II', 1, 2)), opt(5, struct.pack('>II', 3, 4)),
             opt(7, b'\x00\x01\x00\x00' + addr4), opt(7, b'\x00\x02\x00\x00' + addr6),
             opt(8, struct.pack('>I', 4)), opt(9, struct.pack('>I', 5)), opt(10, struct.pack('>I', 6)),
             opt(11, b''), opt(12, b'\x01\x02\x03\x04'), opt(13, b''), opt(14, b''), opt(15, b''),
             opt(16, b'\x01\x02'), opt(17, b''),
             opt(18, struct.pack('>IHH', 7, 1, 0) + addr4), opt(18, struct.pack('>IHH', 7, 2, 0) + addr6),
             opt(19, struct.pack('>IHH', 8, 1, 0) + addr4), opt(19, struct.pack('>IHH', 8, 2, 0) + addr6),
             opt(0x20, b'\xaa\xbb'), opt(0x40, b'')]
    bad = ([opt(t, bytes(n)) for t in (0, 1, 3, 4, 5, 8, 9, 10, 11, 13, 14, 15, 17) for n in (2, 16)]
           + [opt(2, bytes(6)), opt(7, b''), opt(7, b'\x00\x01\x00\x00' + addr6), opt(7, b'\x00\x02\x00\x00' + addr4),
              opt(7, b'\x00\x03\x00\x00' + addr4), opt(18, b'\x00\x00'), opt(19, b'\x00\x00'),
              opt(18, struct.pack('>IHH', 7, 1, 0) + addr6), opt(18, struct.pack('>IHH', 7, 2, 0) + addr4),
              opt(18, struct.pack('>IHH', 7, 3, 0)), opt(19, struct.pack('>IHH', 8, 1, 0) + addr6),
              opt(19, struct.pack('>IHH', 8, 2, 0) + addr4), opt(19, struct.pack('>IHH', 8, 3, 0)),
              b'\x0d\x02\x00\x00', b'\x0d\x20\x00\x00'])
    bodies = [hdr(0) + struct.pack('>III', 1, 2, 3) + nla(1), hdr(0) + struct.pack('>III', 1, 2, 3) + nla(2),
              hdr(0) + struct.pack('>III', 1, 2, 3) + nla(3), hdr(0) + struct.pack('>III', 1, 2, 3),
              hdr(1) + struct.pack('>IHH', 4, 5, 6) + nla(1) + struct.pack('>III', 7, 8, 9),
              hdr(1) + struct.pack('>IHH', 4, 5, 6) + nla(2) + struct.pack('>III', 7, 8, 9),
              hdr(1) + struct.pack('>IHH', 4, 5, 6) + nla(5), hdr(2) + struct.pack('>IHH', 10, 11, 0),
              hdr(4) + struct.pack('>II', 12, 13) + b'data', hdr(5) + struct.pack('>II', 14, 15) + b'data',
              hdr(11) + struct.pack('>II', 16, 0xff00ff00), hdr(12), hdr(3), hdr(13), hdr(0xff)]
    for t in (8, 9, 10):
        bodies += [hdr(t) + struct.pack('>I', 20) + nla(1) + nla(1), hdr(t) + struct.pack('>I', 20) + nla(2) + nla(2),
                   hdr(t) + struct.pack('>I', 20) + nla(1) + nla(7), hdr(t) + struct.pack('>I', 20) + nla(7)]
    data = hdr(4, 0x01) + struct.pack('>II', 12, 13) + opts(valid) + b'payload'
    # SPMR and unknown types leave the options pointer at the PGM header, so the
    # original reads its ports as options. One of each keeps that, the rest use ACK.
    ack = hdr(11, 0x01) + struct.pack('>II', 16, 0)
    bodies += [data, hdr(12, 0x01) + opts(valid[:3]), hdr(13, 0x01) + opts(valid[:3])]
    bodies += [ack + opts([o]) for o in valid + bad]
    bodies += [ack + opts([valid[1]], first=b'\x01\x04'), ack + opts([valid[1]], first=b'\x00\x05'),
               ack + opts([], total=2), ack + opts([], total=6) + b'\x01\x02', ack + opts([valid[3]], total=10),
               ack + b'\x00\x04', ack + opts(valid[1:4], total=12) + valid[2], ack]
    ip6 = [struct.pack('>IHBB', 0x60000000, len(b), 113, 64) + bytes(15) + b'\x01' + bytes(15) + b'\x02' + b
           for b in bodies[:12]]
    zmtp = hdr(4) + struct.pack('>II', 12, 13) + b'\x00\x01\x05\x01hello'
    udp = [udp_ports(1000, 3055, b) for b in (zmtp, hdr(5) + struct.pack('>II', 1, 2) + b'\x80\x05\x05\x00abcd', data)]
    frames = ([ether(0x0800, ipv4(113, b)) for b in bodies] + [ether(0x86dd, p) for p in ip6]
              + [ether(0x0800, u) for u in udp] + [ether(0x0800, ipv4(113, b'\x03'))])
    frames += cuts(ether(0x0800, ipv4(113, data)), IP_START)
    return DLT_EN10MB, frames, ['', '-v', '-vT pgm_zmtp1']


def dvmrp():
    """print-dvmrp.c, dvmrp_print inside IGMP type 0x13."""
    def msg(code, body, minor=0xff, major=3):
        return with_cksum(bytes([0x13, code, 0, 0, 0, 0, minor, major]) + body, 2)
    a, b, c = b'\x0a\x00\x00\x01', b'\x0a\x00\x00\x02', b'\xc0\xa8\x01\x01'
    report = (b'\x00\x00\x00' + b'\x0a\x01' + b'\x0b\x82' + b'\xff\x00\x00' + b'\x0a\x01\x05'
              + b'\x0b\x02\x06\x81' + b'\xff\xff\x00' + b'\xc0\xa8\x01\x03' + b'\xff\xff\xff' + c + b'\x84')
    bodies = [msg(1, struct.pack('>I', 7) + a + b), msg(1, struct.pack('>I', 7) + a + b'\x01'), msg(1, b'\x00\x01'),
              msg(2, report), msg(2, b'\xff\x00\x00\x0a\x01'), msg(2, b'\xff\x00'), msg(2, b'\x00\x00\x00\x0a\x01'),
              msg(3, b''), msg(5, b''), msg(10, b'abc'),
              msg(4, a + b'\x02\x10\x02' + b + c + a + b'\x01\x01\x01' + b), msg(4, a + b'\x02\x10\x03' + b),
              msg(4, a + b'\x02\x10'),
              msg(6, a + b'\x02\x10\x73\x02' + b + c + a + b'\x01\x01\x00\x01' + b, minor=3, major=3),
              msg(6, a + b'\x02\x10\x01\x05' + b, minor=0xff), msg(6, a + b'\x02\x10\x01\x01' + b'\x01\x02'),
              msg(6, a + b'\x02\x10\x00'), msg(6, b'', minor=0, major=0),
              msg(7, a + b + struct.pack('>I', 3725)), msg(7, a + b + b'\x00\x01'), msg(7, a),
              msg(8, a + b), msg(8, a), msg(9, a + b), msg(9, b''), bytes([0x13, 1, 0, 0, 0])]
    frames = [ether(0x0800, ipv4(2, m)) for m in bodies]
    frames += cuts(frames[0], IP_START) + cuts(frames[3], IP_START) + cuts(frames[13], IP_START)
    return DLT_EN10MB, frames, ['', '-v', '-vv']


def cfm():
    """print-cfm.c, cfm_print on the Ethertype 0x8902."""
    def tlv(type_, value):
        return struct.pack('>BH', type_, len(value)) + value

    def ccm(names, flags=0x04, offset=70, tlvs=b'\x00'):
        return bytes([0x60, 1, flags, offset]) + struct.pack('>IH', 9, 0x123) + names.ljust(48, b'\x00') + bytes(16) + tlvs

    def sender(chassis, dom=b'', addr=b'', tail=b''):
        return tlv(1, chassis + bytes([len(dom)]) + dom + bytes([len(addr)]) + addr + tail)
    mac = b'\x00\x11\x22\x33\x44\x55'
    tlvs = (tlv(2, b'\x02') + tlv(2, b'\x07') + tlv(3, b'\x01') + tlv(3, b'\x09') + tlv(31, b'\x00\x00\x0c\x05xy')
            + tlv(4, b'datadata') + tlv(5, b'\x01' + mac) + tlv(6, b'\x02' + mac) + tlv(9, b'\xaa\xbb')
            + sender(b'\x06\x04' + mac) + sender(b'\x05\x05\x01\x0a\x00\x00\x01')
            + sender(b'\x11\x05\x02' + bytes(15) + b'\x01') + sender(b'\x05\x05\x09\x01\x02\x03\x04')
            + sender(b'\x04\x05\x01\x0a\x00\x00') + sender(b'\x06\x06eth0/1', b'\x06\x01\x02', b'\x0a\x00\x00\x01')
            + sender(b'\x00', b'\x01', b'\x02\x03', b'\x04')
            + sender(b'\x00', b'\x01\x02') + tlv(1, b'\x00\x03\x01') + tlv(1, b'\x00\x00\x05\x01')
            + sender(b'\x03\x02abc') + sender(b'\x03\x07abc') + sender(b'\x03\x01abc') + sender(b'\x03\x03abc')
            + sender(b'\x03\x09abc') + sender(b'\x00') + b'\x00')
    names = [b'\x01\x03\x05abcde', b'\x04\x04dom1\x02\x03ma1', b'\x02\x07x.y.org\x01\x02\x00\x07',
             b'\x03\x06' + mac + b'\x03\x04\x00\x00\x00\x01', b'\x03\x02ab\x04\x07\x00\x00\x01\x00\x00\x00\x02',
             b'\x00\x02\x01\x02\x00\x02\x00\x05', b'\x09\x01z\x09\x02zz', b'\x04\x30' + b'a' * 46,
             b'\x04\x2c' + b'a' * 44 + b'\x02\x10', b'\x01\x02\x03abc']
    pdus = [ccm(n) for n in names]
    pdus += [ccm(names[1], flags=f) for f in (0x80, 0x01, 0x02, 0x03, 0x05, 0x06, 0x07, 0x00)]
    pdus += [ccm(names[1], tlvs=tlvs), ccm(names[1], offset=60), ccm(names[1], offset=200),
             ccm(names[1], offset=74, tlvs=b'\x01\x02\x03\x04\x00'), bytes([0x60, 1, 0, 70]) + b'\x00\x01',
             bytes([0x41, 1, 0, 70]), bytes([0x60, 1]),
             bytes([0x40, 3, 0, 4]) + struct.pack('>I', 77) + tlv(4, b'payload') + b'\x00',
             bytes([0x40, 2, 0, 4]) + struct.pack('>I', 78) + b'\x00',
             bytes([0x20, 5, 0x80, 17]) + struct.pack('>IB', 5, 64) + mac + mac[::-1] + tlv(7, mac + b'\x00\x05') + b'\x00',
             bytes([0x20, 5, 0, 10]) + struct.pack('>IB', 5, 64), bytes([0x20, 5, 0, 17]) + struct.pack('>IB', 5, 64),
             bytes([0x20, 4, 0xe0, 6]) + struct.pack('>IBB', 6, 63, 1) + tlv(5, b'\x01' + mac + b'\x02port') + b'\x00',
             bytes([0x20, 4, 0x40, 6]) + struct.pack('>IBB', 6, 63, 9) + b'\x00',
             bytes([0x20, 4, 0, 4]) + struct.pack('>I', 6), bytes([0x20, 4, 0, 6]) + struct.pack('>IB', 6, 1),
             bytes([0x00, 0x30, 0, 2]) + b'\x01\x02' + tlv(2, b'\x01'), bytes([0x00, 0x30, 0, 0]),
             bytes([0x40, 3, 0, 4]) + struct.pack('>I', 77) + tlv(2, b''), bytes([0x40, 3, 0, 4]) + struct.pack('>I', 77) + tlv(3, b''),
             bytes([0x40, 3, 0, 4]) + struct.pack('>I', 77) + tlv(31, b'\x01'),
             bytes([0x40, 3, 0, 4]) + struct.pack('>I', 77) + tlv(2, b'\x01\x02\x03'),
             bytes([0x40, 3, 0, 4]) + struct.pack('>I', 77) + b'\x02\x00',
             bytes([0x40, 3, 0, 4]) + struct.pack('>I', 77) + b'\x02\x00\x09\x01']
    frames = [ether(0x8902, p) for p in pdus]
    frames += cuts(frames[len(names) + 8], 14)
    return DLT_EN10MB, frames, ['', '-v', '-vv']


def lspping():
    """print-lspping.c, lspping_print on UDP port 3503."""
    def tlv(type_, value, length=None):
        return struct.pack('>HH', type_, len(value) if length is None else length) + value

    def msg(tlvs, mtype=1, code=0, sub=0, rcvd=0, version=1):
        return struct.pack('>HHBBBBIIIIII', version, 1, mtype, 2, code, sub, 0x11, 0x22, 5, 0, rcvd, 0) + b''.join(tlvs)
    a4, b4, a6 = b'\x0a\x00\x00\x01', b'\x0a\x00\x00\x02', bytes(15) + b'\x01'
    rd = b'\x00\x00\x00\x64\x00\x00\x00\x01'
    subs = [(1, a4 + b'\x18'), (2, a6 + b'\x40'), (12, a4 + b'\x10'), (13, a6 + b'\x30'),
            (3, a4 + b'\x00\x00\x00\x07' + b4 + a4 + b'\x00\x00\x00\x09'),
            (4, a6 + b'\x00\x00\x00\x07' + a6 + a6 + b'\x00\x00\x00\x09'),
            (6, rd + a4 + b'\x18'), (7, rd + a6 + b'\x40'), (8, rd + struct.pack('>HHH', 1, 2, 4)),
            (9, a4 + struct.pack('>IH', 5, 0x8005)), (10, a4 + b4 + struct.pack('>IH', 5, 5)),
            (11, b'\x01\x02\x03'), (5, b''), (16, b'\x00\x00\x00\x03')]
    # The original moves to the next subTLV without its header, so only the first
    # one of a stack prints right. One stack keeps that, the rest have one each.
    fec_ok = [tlv(1, b''.join(tlv(t, v) + bytes(-len(v) % 4) for t, v in subs))]
    fec_ok += [tlv(1, tlv(t, v) + bytes(-len(v) % 4)) for t, v in subs]
    fec_bad = [tlv(1, tlv(t, v + b'\x00') + bytes(-(len(v) + 1) % 4)) for t, v in subs[:11]]
    fec_bad += [tlv(1, b'\x00\x01'), tlv(1, tlv(1, a4 + b'\x18', length=9) + bytes(3)),
                tlv(1, tlv(1, a4 + b'\x18'))]
    ds = [tlv(2, struct.pack('>HBB', 1500, 1, 0x03) + a4 + b4 + b'\x00\x00\x00\x00'),
          tlv(2, struct.pack('>HBB', 1500, 2, 0x00) + a4 + b'\x00\x00\x00\x05' + b'\x08\x00\x00\x04abcd'),
          tlv(2, struct.pack('>HBB', 1500, 3, 0x01) + a6 + a6 + b'\x00\x00\x00\x00'),
          tlv(2, struct.pack('>HBB', 1500, 4, 0x02) + a6 + b'\x00\x00\x00\x05' + b'\x00\x00\x00\x00'),
          tlv(2, struct.pack('>HBB', 1500, 9, 0x00) + b'\x00\x00\x00\x00'),
          tlv(2, b'\x05\xdc'), tlv(2, struct.pack('>HBB', 1500, 1, 0) + a4),
          tlv(2, struct.pack('>HBB', 1500, 2, 0) + a4), tlv(2, struct.pack('>HBB', 1500, 3, 0) + a6),
          tlv(2, struct.pack('>HBB', 1500, 4, 0) + a6), tlv(2, struct.pack('>HBB', 1500, 1, 0) + a4 + b4)]
    others = [tlv(15, b'\x00\x00\x00\x2a'), tlv(15, b'\x00\x2a'), tlv(5, b'\x00\x00\x00\x09rest'), tlv(5, b'\x00'),
              tlv(3, b'\x01\x00\x00'), tlv(9, b'\x01\x02\x03\x04'), tlv(0xfc00, b'\x00\x00\x00\x09ab'),
              tlv(7, b'\x00\x01'), tlv(10, b'\x80\x00\x00\x00'), tlv(99, b'xyz'), tlv(4, b'')]
    msgs = [msg([t]) for t in fec_ok + fec_bad + ds + others]
    msgs += [msg([tlv(15, b'\x00\x00\x00\x2a')], mtype=2, code=c, sub=s, rcvd=0x12345)
             for c, s in ((3, 1), (4, 2), (8, 3), (10, 4), (11, 5), (12, 6), (1, 0), (5, 9), (99, 1))]
    msgs += [msg([], mtype=7, version=2), msg([], mtype=9), msg([b'\x00\x01']), msg([tlv(1, b'', length=40)]),
             msg([tlv(15, b'\x00\x00\x00')]), msg([])[:20], msg(others[:4])]
    frames = [ether(0x0800, udp_ports(3503, 3503, m)) for m in msgs]
    frames += cuts(frames[0], IP_START + 8)
    return DLT_EN10MB, frames, ['', '-v', '-vv']


def rx_opcodes():
    """The opcodes of every AFS service table in print-rx.c, by table name."""
    text = open('upstream/print-rx.c', encoding='utf-8').read()
    tables = {}
    for name, body in re.findall(r'static const struct tok (\w+_req)\[\] = \{(.*?)\n\};', text, re.S):
        tables[name] = [int(n) for n in re.findall(r'\{\s*(\d+),', body)]
    return tables


def rx():
    """print-rx.c, AFS calls and replies over Rx on UDP ports 7000 to 7009."""
    a, b = b'\x0a\x00\x00\x01', b'\x0a\x00\x00\x02'
    calls = [0]

    def udp(sport, dport, data, src=a, dst=b):
        return ether(0x0800, ipv4(17, struct.pack('>HHHH', sport, dport, 8 + len(data), 0) + data, src=src, dst=dst))

    def hdr(type_, flags, call, seq=1, service=1):
        return struct.pack('>IIIIIBBBBHH', 0x5000, 0x77, call, seq, 3, type_, flags, 0, 2, 0, service)

    def exchange(port, op, req, rep, rep_type=1):
        calls[0] += 1
        c = calls[0]
        return [udp(40000, port, hdr(1, 1, c) + struct.pack('>I', op) + req),
                udp(port, 40000, hdr(rep_type, 0, c) + rep, src=b, dst=a)]

    ones = struct.pack('>I', 1) * 80
    fives = struct.pack('>I', 0x1f) * 80
    names = (struct.pack('>I', 4) + b'abcd') * 40
    ubik = list(range(10000, 10008)) + list(range(20000, 20014))
    services = [(7000, 'fs_req', []), (7001, 'cb_req', []), (7002, 'pt_req', ubik),
                (7003, 'vldb_req', ubik), (7004, 'kauth_req', ubik), (7005, 'vol_req', []),
                (7007, 'bos_req', [])]
    tables = rx_opcodes()
    frames = []
    for port, table, extra in services:
        for op in tables[table] + extra + [99999]:
            for body in (ones, fives, names):
                frames += exchange(port, op, body, body)
        for err in (101, 112, 0xffffff9c, 5):
            frames += exchange(port, tables[table][0], ones, struct.pack('>I', err), rep_type=4)
    fid = struct.pack('>III', 1, 2, 3)
    for acl in (b'2 1\nalice 127\nbob 3\neve 4\n', b'x', b'1 0\n', b'0 1\nbad\n', b'1 1\nuser 1\n',
                b'1 0\nlong 64\n' + bytes(4)):
        blob = struct.pack('>I', len(acl)) + acl + bytes(-len(acl) % 4)
        frames += exchange(7000, 134, fid + blob, ones)
        frames += exchange(7000, 131, fid, blob)
    frames += exchange(7000, 155, bytes(4), ones)
    frames += exchange(7000, 65536, bytes(4), ones)
    acks = [(bytes([1, 1, 1, 0, 0, 1, 0, 1, 1]), 1), (bytes([0, 0, 0, 1]), 2), (bytes([1, 0, 1, 0]), 3),
            (b'', 6), (bytes([2, 1, 1]), 10), (bytes([0, 1, 1, 0, 0]), 99)]
    for i, (ack, reason) in enumerate(acks):
        body = struct.pack('>HHIIIBB', 32, 4, 100, 99, 7, reason, len(ack)) + ack + bytes(3)
        extra = struct.pack('>IIII', 1444, 1500, 32, 16)
        frames.append(udp(7000, 40000, hdr(2, 0x22, 900 + i) + body + extra[:4 * (i % 5)]))
    frames.append(udp(7000, 40000, hdr(2, 0, 950) + struct.pack('>HHIIIBB', 32, 4, 100, 99, 7, 1, 20)))
    frames.append(udp(7000, 40000, hdr(2, 0, 951) + bytes(10)))
    for type_ in list(range(1, 14)) + [99]:
        frames.append(udp(40000, 7000, hdr(type_, 0xff, 960, seq=2) + bytes(8)))
    frames.append(udp(40000, 7009, hdr(1, 1, 970) + bytes(8)))
    frames.append(udp(40000, 7000, hdr(1, 1, 971)))
    frames.append(udp(7000, 40000, hdr(1, 0, 4242) + bytes(8), src=b, dst=a))
    frames.append(udp(40000, 7000, b'\x00' * 10))
    store = exchange(7000, 133, names, names)
    frames += cuts(store[0], IP_START + 8)
    ubik_pair = exchange(7002, 10000, ones, ones)
    frames += [ubik_pair[0]] + cuts(ubik_pair[1], IP_START + 8)
    # print-rx.c, vldb_reply_print prints the label of the server count
    # before it reads the count.
    entry = exchange(7003, 503, ones, ones)
    frames += [entry[0]] + cuts(entry[1], IP_START + 8)
    return DLT_EN10MB, frames, ['', '-v', '-vvv']


def tok_codes(source, table):
    """The codes of a tok table of the original, with its macros resolved."""
    text = open(source, encoding='utf-8').read()
    defines = dict(re.findall(r'#define\s+(\w+)\s+(0x[0-9a-fA-F]+|\d+)\b', text))
    body = re.search(r'static const struct tok %s\[\] = \{(.*?)\n\};' % table, text, re.S).group(1)
    codes = []
    for code in re.findall(r'\{\s*(\w+)\s*,', body):
        code = defines.get(code, code)
        if re.fullmatch(r'0x[0-9a-fA-F]+|\d+', code) and code not in ('0', 'NULL'):
            codes.append(int(code, 0))
    return codes


def isoclns():
    """print-isoclns.c, IS-IS, CLNP and ES-IS over LLC."""
    src = 'upstream/print-isoclns.c'
    pattern = (b'\x41\x20\x00\x00\x01\x02\x03\x04\x05\x06\x07\x08\x10\x20\x30\x40' * 20)

    def tlv(type_, value):
        return bytes([type_, len(value)]) + value

    def llc(pdu):
        return ether(len(pdu) + 3, b'\xfe\xfe\x03' + pdu)

    def isis(pdu_type, tlvs=b'', fixed=None, version=1, id_len=0, max_area=0, pdu_len=None):
        sizes = {15: 19, 16: 19, 17: 12, 18: 19, 20: 19, 24: 25, 25: 25, 26: 9, 27: 9}
        body = bytearray(pattern[:sizes.get(pdu_type, 4)])
        total = 8 + len(body) + len(tlvs)
        length = total if pdu_len is None else pdu_len
        if pdu_type in (15, 16, 17):
            body[0] = 3
            body[9:11] = struct.pack('>H', length)
        elif pdu_type in (18, 20):
            body[0:2] = struct.pack('>H', length)
        elif pdu_type in (24, 25, 26, 27):
            body[0:2] = struct.pack('>H', length)
        head = bytes([0x83, 8 + len(body) if fixed is None else fixed, version, id_len, pdu_type, 1, 0, max_area])
        return llc(head + bytes(body) + tlvs)

    def psnp(tlvs):
        return isis(26, tlvs)

    lens = (0, 1, 3, 5, 12, 40)
    frames = []
    for type_ in tok_codes(src, 'isis_tlv_values') + [99]:
        for n in lens:
            frames.append(psnp(tlv(type_, pattern[:n])))
    is_subs = tok_codes(src, 'isis_ext_is_reach_subtlv_values') + [99]
    for st in is_subs:
        subs = b''.join(tlv(st, pattern[:n]) for n in (1, 4, 8, 32, 36))
        neighbor = pattern[:7] + b'\x00\x00\x0a' + bytes([len(subs)]) + subs
        frames.append(psnp(tlv(22, neighbor)))
    neighbor = pattern[:7] + b'\x00\x00\x0a\x06' + tlv(3, b'\x00\x00\x00\x07')
    frames += [psnp(tlv(222, b'\x00\x02' + neighbor + neighbor)), psnp(tlv(223, b'\x00\x02' + neighbor)),
               psnp(tlv(22, neighbor + neighbor[:5])), psnp(tlv(22, pattern[:7] + b'\x00\x00\x0a\x09'))]
    for st in tok_codes(src, 'isis_ext_ip_reach_subtlv_values') + [99]:
        subs = b''.join(tlv(st, pattern[:n]) for n in (1, 4, 8, 12))
        v4 = b'\x00\x00\x00\x0a' + bytes([0xc0 | 24]) + b'\x0a\x01\x02' + bytes([len(subs)]) + subs
        v6 = b'\x00\x00\x00\x0a' + b'\xe0\x40' + bytes(8) + bytes([len(subs)]) + subs
        frames += [psnp(tlv(135, v4)), psnp(tlv(236, v6))]
    v4 = b'\x00\x00\x00\x0a\x18\x0a\x01\x02'
    v6 = b'\x00\x00\x00\x0a\x00\x40' + bytes(8)
    frames += [psnp(tlv(235, b'\x00\x02' + v4 + v4)), psnp(tlv(237, b'\x00\x02' + v6 + v6)),
               psnp(tlv(135, b'\x00\x00\x00\x0a\x21')), psnp(tlv(236, b'\x00\x00\x00\x0a\x00\x81')),
               psnp(tlv(135, v4 + v4[:3]))]
    for st in tok_codes(src, 'isis_router_capability_subtlv_values') + [99]:
        subs = b''.join(tlv(st, pattern[:n]) for n in (1, 3, 5, 9, 14))
        frames.append(psnp(tlv(242, b'\x0a\x00\x00\x01\x03' + subs)))
    for table, outer in (('isis_mt_capability_subtlv_values', 144), ('isis_mt_port_cap_subtlv_values', 143)):
        for st in tok_codes(src, table) + [99]:
            for n in (1, 4, 8, 19, 27, 36, 110):
                frames.append(psnp(tlv(outer, b'\x00\x02' + tlv(st, pattern[:n]))))
    for st in tok_codes(src, 'isis_subtlv_auth_values') + [99]:
        for n in (0, 2, 5, 16):
            frames.append(psnp(tlv(10, bytes([st]) + pattern[:n])))
    for st in tok_codes(src, 'isis_subtlv_idrp_values') + [99]:
        for n in (0, 1, 2, 5):
            frames.append(psnp(tlv(131, bytes([st]) + pattern[:n])))
    frames += [psnp(tlv(1, b'\x03\x49\x00\x01\x05\x49')), psnp(tlv(229, b'\x00\x02\x40\x00\x00')),
               psnp(tlv(229, b'\x00\x02\x00')), psnp(tlv(9, pattern[:16])), psnp(tlv(240, b'\x02')),
               psnp(tlv(240, b'\x02\x00\x00\x00\x05')), psnp(tlv(240, b'\x02\x00\x00\x00\x05' + pattern[:11])),
               psnp(tlv(211, b'\x03\x00\x1e')), psnp(tlv(211, b'\x07\x00\x1e' + pattern[:6]))]
    for type_ in tok_codes(src, 'isis_pdu_values') + [99]:
        tlvs = tlv(1, b'\x03\x49\x00\x01') + tlv(129, b'\xcc\x8e')
        frames += [isis(type_, tlvs), isis(type_, tlvs, fixed=8), isis(type_, tlvs, pdu_len=12)]
    frames += [isis(26, version=2), isis(26, id_len=3), isis(26, max_area=255), isis(26, fixed=4),
               isis(26, id_len=255), isis(26, max_area=3), isis(26, tlv(1, b'')[:1]),
               isis(18, tlv(12, b'\x00\x00')), isis(18, tlv(12, b'\x00'))]

    def clnp(type_flags, options=b'', data=b'', version=1, li=None, seg=b''):
        addrs = b'\x03\x49\x00\x01' + b'\x03\x49\x00\x02'
        fixed = 9 + len(addrs) + len(seg) + len(options)
        head = bytes([0x81, fixed if li is None else li, version, 20, type_flags]) + struct.pack('>HH', fixed + len(data), 0)
        return llc(head + addrs + seg + options + data)
    for op in tok_codes(src, 'clnp_option_values') + [99]:
        for n in (0, 1, 2, 6):
            frames.append(clnp(0x1c, tlv(op, pattern[:n])))
    for op in (0xc8, 0xcb):
        for value in (b'\x00\x01', b'\x01\x00', b'\x01\x09', b'\x00\x03\x03\x49\x00\x01\x00\x02\x49\x00',
                      b'\x00\x03\x09\x49'):
            frames.append(clnp(0x1c, tlv(op, value)))
    for err in (0x00, 0x05, 0x80, 0x81, 0x90, 0x91, 0xa0, 0xa1, 0xb0, 0xb1, 0xc0, 0xc1, 0xd0, 0xd1, 0xf0):
        frames.append(clnp(0x01, tlv(0xc1, bytes([err]))))
    for qos in (b'\xc0', b'\xc7', b'\x40', b'\x80'):
        frames.append(clnp(0x1c, tlv(0xc3, qos)))
    inner = clnp(0x1c, data=b'xyz')[17:]
    frames += [clnp(0x01, tlv(0xc1, b'\x81'), inner), clnp(0x01, data=b'\x00\x01\x02'),
               clnp(0x1e, data=inner), clnp(0x1f, data=b'abc'), clnp(0x1c, data=b'abcdef'),
               clnp(0x9c, seg=struct.pack('>HHH', 7, 8, 100)), clnp(0x9c, li=17), clnp(0x1c, version=2),
               clnp(0x1c, li=200), clnp(0x1c, li=4), clnp(0x1c, li=10), clnp(0x1c, li=13), clnp(0x1c, li=15),
               clnp(0x1c, b'\xc3'), clnp(0x1c, b'\xc3\x05\x00'), clnp(0x1c, tlv(0xcc, b'\x05\x05')),
               clnp(0x05, data=b'x')]

    def esis(type_, body, options=b'', version=1, li=None):
        fixed = 9 + len(body) + len(options)
        return llc(bytes([0x82, fixed if li is None else li, version, 0, type_, 0, 30, 0, 0]) + body + options)
    for op in tok_codes(src, 'esis_option_values') + [99]:
        for n in (0, 1, 2, 4, 6):
            frames.append(esis(4, b'\x03\x49\x00\x01', tlv(op, pattern[:n])))
    frames += [esis(2, b'\x02\x03\x49\x00\x01\x02\x49\x02'), esis(2, b'\x00'), esis(2, b'\x02\x03\x49'),
               esis(6, b'\x03\x49\x00\x01\x06' + pattern[:6] + b'\x03\x49\x00\x02'),
               esis(6, b'\x03\x49\x00\x01\x06' + pattern[:6] + b'\x00'), esis(6, b'\x03\x49'),
               esis(4, b''), esis(4, b'\x09\x49'), esis(99, b'abcd'), esis(4, b'\x03\x49\x00\x01', version=2),
               esis(4, b'\x03\x49\x00\x01', li=200), esis(4, b'\x03\x49\x00\x01', li=5)]
    frames += [llc(bytes([nlpid]) + pattern[:12]) for nlpid in (0x00, 0x08, 0x80, 0xcc, 0x8e, 0x99)]
    frames += cuts(isis(18, tlv(1, b'\x03\x49\x00\x01') + tlv(22, neighbor)), 17)
    return DLT_EN10MB, frames, ['', '-v', '-vv']


def bgp():
    """print-bgp.c, messages over TCP port 179."""
    src = 'upstream/print-bgp.c'
    ones = bytes(range(1, 65))

    def msg(type_, body, length=None):
        return b'\xff' * 16 + struct.pack('>HB', 19 + len(body) if length is None else length, type_) + body

    def frame(*msgs):
        return ether(0x0800, ipv4(6, tcp(179, 1179, b''.join(msgs))))

    def attr(type_, value, flags=0x40):
        if flags & 0x10:
            return struct.pack('>BBH', flags, type_, len(value)) + value
        return struct.pack('>BBB', flags, type_, len(value)) + value

    def update(attrs=b'', nlri=b'', withdrawn=b''):
        return msg(2, struct.pack('>H', len(withdrawn)) + withdrawn + struct.pack('>H', len(attrs)) + attrs + nlri)

    rd0 = b'\x00\x00\x00\x64\x00\x00\x00\x07'
    rds = [rd0, b'\x00\x01\x0a\x00\x00\x01\x00\x07', b'\x00\x02\x00\x01\x00\x02\x00\x07', b'\x00\x09' + bytes(6)]
    label = b'\x00\x01\x41'
    nsap = b'\x47\x00\x06\x01' + ones[:16]
    v6 = b'\x20\x01\x0d\xb8' + bytes(11) + b'\x01'
    mvpn = []
    for rt in range(0, 9):
        for body in (rd0 + b'\x0a\x00\x00\x01', rd0 + b'\x00\x00\xfd\xe8' + b'\x20\x0a\x00\x00\x01\x20\xe0\x00\x00\x01',
                     rd0 + b'\x20\x0a\x00\x00\x01\x20\xe0\x00\x00\x01\x0a\x00\x00\x02',
                     rd0 + b'\x80' + v6 + b'\x80' + v6, rd0 + v6, rd0, rd0[:3]):
            mvpn.append(bytes([rt, len(body)]) + body)
    l2 = [struct.pack('>H', 12) + rd0 + b'\x0a\x00\x00\x01',
          struct.pack('>H', 21) + rd0 + b'\x00\x01\x00\x02\x00\x10\x01' + b'\x01\x00\x10\xaa\xbb' + b'\x01',
          struct.pack('>H', 24) + rd0 + b'\x00\x01\x00\x02\x00\x10\x01' + b'\x07\x00\x20\x01\x02\x03\x04' + b'\x01\x00',
          struct.pack('>H', 19) + rd0 + b'\x00\x01\x00\x02\x00\x10\x01' + b'\x01\x00\x40\xaa',
          struct.pack('>H', 20) + rd0 + b'\x00\x01\x00\x02\x00\x10\x01' + b'\x07\x00\x40\xaa\xbb',
          struct.pack('>H', 14) + rd0 + b'\x0a\x00\x00\x01\x00\x00']
    families = {
        (1, 1): [b'\x18\x0a\x01\x02', b'\x00', b'\x28' + ones[:5], b'\x20\x0a\x00\x00\x01'],
        (1, 4): [b'\x30' + label + b'\x0a\x01\x02', b'\x30\x80\x00\x00\x0a\x01\x02', b'\x10' + label[:2],
                 b'\x48' + label + ones[:6]],
        (1, 128): [bytes([24 + 64 + 24]) + label + rd + b'\x0a\x01\x02' for rd in rds] + [b'\x40' + ones[:8],
                   bytes([24 + 64 + 40]) + label + rd0 + ones[:5]],
        (1, 132): [b'\x00', b'\x60\x00\x00\xfd\xe8\x00\x02\xfd\xe8\x00\x00\x00\x07',
                   b'\x60\x00\x00\xfd\xe8\x01\x02\x0a\x00\x00\x01\x00\x07',
                   b'\x60\x00\x00\xfd\xe8\x02\x02\x00\x01\x00\x02\x00\x07',
                   b'\x48\x00\x00\xfd\xe8\x00\x02\xfd\xe8\x00', b'\x30\x00\x00\xfd\xe8\x09\x02',
                   b'\x28\x00\x00\xfd\xe8\x07', b'\x10', b'\x78' + ones[:15]],
        (1, 5): mvpn,
        (1, 66): [b'\x80' + rd0 + b'\x0a\x00\x00\x01\xe0\x00\x00\x01', b'\x40' + rd0],
        (2, 1): [b'\x40' + v6[:8], b'\x00', b'\x88' + ones[:17], b'\x80' + v6],
        (2, 4): [b'\x58' + label + v6[:8], b'\x18' + label, b'\xa0' + label + ones[:17]],
        (2, 128): [bytes([24 + 64 + 64]) + label + rd + v6[:8] for rd in rds] + [b'\x40' + ones[:8],
                   bytes([24 + 64 + 136]) + label + rd0 + ones[:17]],
        (2, 5): mvpn[:14],
        (25, 65): l2, (196, 128): l2, (196, 129): l2[:2],
        (3, 1): [b'\x98' + nsap[:19], b'\x00', b'\xa8' + nsap + b'\x00'],
        (3, 128): [bytes([24 + 64 + 152]) + label + rd0 + nsap[:19], b'\x40' + ones[:8]],
        (1, 70): [b'\x18\x0a\x01\x02'], (99, 1): [b'\x18\x0a\x01\x02'],
    }
    nexthops = {1: [b'\x0a\x00\x00\x01', b'\x0a\x00\x00\x01\x0a\x00\x00\x02', b'\x0a\x00'],
                2: [v6, v6 + v6[:4] + bytes(12), b'\x20\x01'],
                3: [nsap, b'\x35\x00\x00' + ones[:9], b'\x99' + ones[:10]],
                25: [b'\x0a\x00\x00\x01', b'\x0a\x00'], 196: [b'\x0a\x00\x00\x01', b'\x0a']}
    vpn_nh = {1: [rd0 + b'\x0a\x00\x00\x01', rd0[:4]], 2: [rd0 + v6, rd0 + v6[:4]],
              3: [rd0 + b'\x47\x00\x06\x01' + ones[:16], rd0 + b'\x35\x00\x00' + ones[:9], rd0 + b'\x99', rd0]}
    frames = []
    for (afi, safi), nlris in families.items():
        hops = (vpn_nh.get(afi, []) if safi in (128, 129, 130) and afi != 196 else nexthops.get(afi, [b'\x01\x02']))
        for i, hop in enumerate(hops + [b'']):
            reach = struct.pack('>HBB', afi, safi, len(hop)) + hop + (b'\x00' if i else b'\x02\x01\xaa\x02\xbb\xcc')
            frames.append(frame(update(attr(14, reach + b''.join(nlris), 0x90))))
        for n in nlris:
            frames.append(frame(update(attr(14, struct.pack('>HBB', afi, safi, len(hops[0]) if hops else 0)
                                            + (hops[0] if hops else b'') + b'\x00' + n, 0x90))))
            frames.append(frame(update(attr(15, struct.pack('>HB', afi, safi) + n, 0x90))))
        frames.append(frame(update(attr(15, struct.pack('>HB', afi, safi) + b''.join(nlris), 0x90))))
    frames += [frame(update(attr(14, b'\x00\x01'))), frame(update(attr(14, b'\x00\x01\x01'))),
               frame(update(attr(14, b'\x00\x01\x01\x08\x0a'))), frame(update(attr(14, b'\x00\x01\x01\x00\x03\x01'))),
               frame(update(attr(14, b'\x00\x01\x01\x00'))), frame(update(attr(15, b'\x00\x01'))),
               frame(update(attr(15, b'\x00\x01\x01')))]
    for type_ in tok_codes(src, 'bgp_attr_values') + [99, 200]:
        for n in (0, 1, 2, 3, 4, 6, 8, 10, 12, 16, 24):
            frames.append(frame(update(attr(type_, ones[:n]))))
    as_path = [b'\x02\x02\x00\x01\x00\x02', b'\x01\x02\x00\x01\x00\x02\x03\x01\x00\x03\x04\x01\x00\x04',
               b'\x02\x01\x00\x00\x00\x01\x02\x01\x00\x00\xfd\xe8', b'\x09\x01\x00\x01', b'\x02\x05\x00\x01',
               b'\x02\x01\x00\x01\x00\x00']
    for value in as_path:
        frames += [frame(update(attr(2, value))), frame(update(attr(17, value, 0xc0)))]
    comms = [0xffffff01, 0xffffff02, 0xffffff03, 0xffffff04, 0xffff0000, 0xffff029a, 0x00010002, 0xffff0007]
    frames.append(frame(update(attr(8, b''.join(struct.pack('>I', c) for c in comms), 0xc0))))
    ext = []
    for t in tok_codes(src, 'bgp_extd_comm_subtype_values') + [0x0099, 0x4099]:
        for value in (ones[:6], b'\x0a\x00\x00\x01\x00\x07', b'\x00\x00\xfd\xe8\x00\x07', b'\x00\x01\x00\x00\x00\x00'):
            ext.append(struct.pack('>H', t) + value)
    for i in range(0, len(ext), 24):
        frames.append(frame(update(attr(16, b''.join(ext[i:i + 24]), 0xd0))))
    frames.append(frame(update(attr(16, ext[0][:2] + b'\x01', 0xc0))))
    for tunnel in range(0, 8):
        for value in (b'\x0a\x00\x00\x01\x0a\x00\x00\x02\xe0\x00\x00\x01', b'\x0a\x00\x00\x01\x00\x00\x00\x07', b''):
            for flags in (0, 1):
                frames.append(frame(update(attr(22, bytes([flags, tunnel]) + b'\x00\x01\x41' + value, 0xc0))))
    frames += [frame(update(attr(22, b'\x00\x01\x00', 0xc0)))]
    for value in (b'\x01\x00\x0b' + bytes(8), b'\x01\x00\x03', b'\x02\x00\x05\xaa\xbb', b'\x01\x00\x0b\x00',
                  b'\x01\x00\x02', b'\x01\x00\x0b' + bytes(8) + b'\x05\x00\x04\x01'):
        frames.append(frame(update(attr(26, value, 0x80))))
    inner = attr(1, b'\x00') + attr(2, as_path[0]) + attr(3, b'\x0a\x00\x00\x01') + attr(8, b'\x00\x01\x00\x02', 0xd0)
    for value in (b'\x00\x00\xfd\xe8' + inner, b'\x00\x00\xfd\xe8' + b'\x40', b'\x00\x00\xfd\xe8' + b'\x50\x01\x00',
                  b'\x00\x00\xfd\xe8' + b'\x40\x01\x09\x00', b'\x00\x01', b'\x00\x00\xfd\xe8' + attr(128, b'\x00\x00\x00\x01' + inner, 0xc0)):
        frames.append(frame(update(attr(128, value, 0xc0))))
    frames.append(frame(update(attr(32, ones[:12] + ones[:12], 0xc0))))
    for flags in (0x00, 0x20, 0x60, 0xe0, 0x50):
        frames.append(frame(update(attr(5, b'\x00\x00\x00\x64', flags))))
    plain = attr(1, b'\x00') + attr(3, b'\x0a\x00\x00\x01')
    frames += [frame(update(plain, b'\x18\x0a\x01\x02\x10\x0a\x02', b'\x18\x0a\x03\x04')),
               frame(update(plain, b'\x00\x00\x00\x01\x18\x0a\x01\x02\x00\x00\x00\x02\x10\x0a\x02',
                            b'\x00\x00\x00\x01\x18\x0a\x03\x04')),
               frame(update(plain, b'\x28' + ones[:5], b'\x28' + ones[:5])),
               frame(update(plain, b'\x00\x00\x00\x01\x28' + ones[:5])),
               frame(msg(2, b'\x00\x05\x18\x0a')), frame(msg(2, b'\x00')), frame(msg(2, b'\x00\x00\x00\x09\x40')),
               frame(msg(2, b'\x00\x00\x00\x03\x40\x01')), frame(msg(2, b'\x00\x00\x00\x04\x50\x01\x00'))]
    caps = tok_codes(src, 'bgp_capcode_values') + [99]
    bodies = [b'', b'\x00\x01', b'\x00\x01\x00\x01', b'\x80\x78\x00\x01\x01\x80\x00\x02\x80\x00',
              b'\x00\x01\x01\x03\x00\x02\x80\x01', b'\x00\x01\x00\x01\x00\x02', b'\x00\x00\xfd\xe8',
              b'\x00\x01\x00\x01\x01\x02\x40\x01\x80\x02\x03\x01', ones[:9], ones[:14],
              b'\x00\x01\x80\x00\x00\x0a\x00\x02\x80\x00\x00\x0b' + bytes(2)]
    for cap in caps:
        opts = b''.join(b'\x02' + bytes([len(b) + 2, cap, len(b)]) + b for b in bodies)
        frames.append(frame(msg(1, struct.pack('>BHH', 4, 65000, 90) + b'\x0a\x00\x00\x01' + bytes([len(opts)]) + opts)))
    opts = [b'\x01\x02\xaa\xbb', b'\x07\x01\x00', b'\x02\x09\x01\x04\x00\x01\x00\x01', b'\x02\x03\x01\x09\x00',
            b'\x02\x04\x01\x04\x00', b'\x02\x00']
    for opt in opts:
        for extra in (b'', b'\x02\x02\x02\x00'):
            body = opt + extra
            frames.append(frame(msg(1, struct.pack('>BHH', 4, 23456, 90) + b'\x0a\x00\x00\x01' + bytes([len(body)]) + body)))
    frames += [frame(msg(1, struct.pack('>BHH', 4, 1, 90) + b'\x0a\x00\x00\x01\x09\x02\x02\x02\x00')),
               frame(msg(1, struct.pack('>BHH', 4, 1, 90) + b'\x0a\x00\x00\x01\x02\x02\x08' + b'\x01\x00')),
               frame(msg(1, b'\x04\x00\x01'))]
    for major in range(0, 8):
        for minor in range(0, 13):
            frames.append(frame(msg(3, bytes([major, minor]))))
    for minor in (1, 2, 4, 9):
        for data in (b'\x00\x01\x01\x00\x00\x00\x64', b'\x00\x01\x01\x00\x00\x00\x64\xaa', b'\x05hello',
                     b'\x05hello\xaa\xbb', b'\x00', b'\x00\xcc', b'\x40ab', b'\x05hel'):
            frames.append(frame(msg(3, bytes([6, minor]) + data)))
    frames += [frame(msg(3, b'\x02\x02\x00\x01\x02')), frame(msg(3, b'\x01'))]
    for afi, safi in ((1, 1), (2, 128), (99, 99), (1, 5)):
        for sub in (0, 1, 2, 9):
            frames.append(frame(msg(5, struct.pack('>HBB', afi, sub, safi))))
            frames.append(frame(msg(5, struct.pack('>HBB', afi, sub, safi) + ones[:6])))
    frames += [frame(msg(5, b'\x00')), frame(msg(4, b'')), frame(msg(4, b'', 18)), frame(msg(9, ones[:5])),
               frame(msg(4, b'') + msg(4, b'') + msg(3, b'\x06\x02')), frame(b'\xfe' + msg(4, b'')[1:]),
               frame(msg(4, b'', 4097)), frame(msg(4, b'')[:10] + msg(4, b'')),
               frame(msg(4, b'') + b'\xff' * 16 + b'\x00')]
    frames += cuts(frame(update(attr(14, struct.pack('>HBB', 1, 128, 12) + rd0 + b'\x0a\x00\x00\x01\x00'
                                     + families[(1, 128)][0], 0x90) + plain, b'\x18\x0a\x01\x02')), TCP_START + 20)
    frames += cuts(frame(msg(1, struct.pack('>BHH', 4, 65000, 90) + b'\x0a\x00\x00\x01\x08\x02\x06\x01\x04\x00\x01\x00\x01')),
                   TCP_START + 20)
    return DLT_EN10MB, frames, ['', '-v', '-vv']


def isakmp():
    """print-isakmp.c, IKEv1 and IKEv2 over UDP ports 500 and 4500."""
    ones = bytes(range(1, 65))
    icookie, rcookie = b'\x11' * 8, b'\x22' * 8

    def gen(np, body, critical=0):
        return struct.pack('>BBH', np, critical, 4 + len(body)) + body

    def chain(payloads):
        """Payloads (type, body) linked by their next payload fields."""
        out = b''
        for i, (_, body) in enumerate(payloads):
            nxt = payloads[i + 1][0] if i + 1 < len(payloads) else 0
            out += gen(nxt, body)
        return out

    def message(payloads, vers=0x10, etype=2, flags=0, msgid=0, rck=rcookie, length=None, ick=icookie):
        first = payloads[0][0] if payloads else 0
        body = chain(payloads)
        total = 28 + len(body) if length is None else length
        return ick + rck + struct.pack('>BBBBII', first, vers, etype, flags, msgid, total) + body

    def udp(data, sport=500, dport=500, back=False):
        src, dst = b'\x0a\x00\x00\x01', b'\x0a\x00\x00\x02'
        if back:
            src, dst = dst, src
        return ether(0x0800, ipv4(17, struct.pack('>HHHH', sport, dport, 8 + len(data), 0) + data, src=src, dst=dst))

    def attrs(types, tv=True):
        out = b''
        for t in types:
            if tv:
                out += struct.pack('>HH', 0x8000 | t, (t % 7) + 1)
            else:
                out += struct.pack('>HH', t, 4) + b'\x00\x00\x0e\x10'
        return out

    def v1_t(t_id, body, t_no=1):
        return bytes([t_no, t_id]) + b'\x00\x00' + body

    def v1_p(prot, transforms, spi=b''):
        return bytes([1, prot, len(spi), len(transforms)]) + spi + chain([(3, t) for t in transforms])

    def v1_sa(props, doi=1, sit=1):
        extra = b'' if sit == 1 else b'\x00\x00\x00\x05'
        return struct.pack('>II', doi, sit) + extra + chain([(2, p) for p in props])

    frames = []
    v1_maps = {1: range(0, 5), 2: range(0, 8), 3: range(0, 20), 4: range(0, 6), 7: range(0, 3)}
    for prot, ids in v1_maps.items():
        transforms = [v1_t(i, attrs(range(1, 22)), n) for n, i in enumerate(ids)]
        transforms.append(v1_t(1, attrs(range(1, 22), tv=False)))
        transforms.append(v1_t(1, attrs([1, 2]) + b'\x00\x05\x00\x09\xaa'))
        sa = v1_sa([v1_p(prot, transforms, b'\xaa\xbb\xcc\xdd' if prot != 1 else b'')])
        for msgid in (0, 1):
            frames.append(udp(message([(1, sa)], msgid=msgid, rck=bytes(8))))
    for doi, sit in ((1, 1), (1, 3), (1, 7), (1, 0), (2, 1)):
        frames.append(udp(message([(1, v1_sa([v1_p(1, [v1_t(1, b'')])], doi, sit))])))
    for id_type in range(0, 14):
        for data in (b'\x0a\x00\x00\x01', b'\x0a\x00\x00\x01\xff\xff\xff\x00', b'host.example',
                     bytes(15) + b'\x01', bytes(15) + b'\x01' + b'\xff' * 16, ones[:2], b''):
            body = bytes([id_type, 17]) + b'\x01\xf4' + data
            for msgid in ((0, 1) if data == b'\x0a\x00\x00\x01' else (1,)):
                frames.append(udp(message([(5, body)], msgid=msgid)))
    frames += [udp(message([(5, b'\x01\x00')])), udp(message([(5, b'\x01\x06\x00\x00\x0a\x00\x00\x01')], msgid=1))]
    for t in list(range(0, 31)) + [8191, 8192, 16383, 16384, 24575, 24576, 24577, 24578, 24579, 32768, 40000]:
        frames.append(udp(message([(11, struct.pack('>IBBH', 3, 3, 0, t))], etype=5)))
        for doi in (1,):
            for spi, data in ((b'', b''), (b'\xaa\xbb\xcc\xdd', b'\x00\x00\x00\x01'),
                              (b'\xaa' * 16, b'\x00\x01\x00\x02\x80\x0b\x00\x01\x00\x0c\x00\x04\x00\x00\x0e\x10'),
                              (b'', ones[:40])):
                body = struct.pack('>IBBH', doi, 3, len(spi), t) + spi + data
                frames.append(udp(message([(11, body)], etype=5)))
    for doi in (1, 3):
        for spi_size, n in ((4, 2), (16, 1), (0, 3), (4, 0)):
            body = struct.pack('>IBBH', doi, 3, spi_size, n) + ones[:spi_size * n]
            frames.append(udp(message([(12, body)], etype=5)))
    frames.append(udp(message([(12, b'\x00\x00\x00\x01\x03\x04\x00\x05\xaa')], etype=5)))
    for np in range(0, 20):
        for n in (0, 4, 20):
            frames.append(udp(message([(np, ones[:n])], etype=4)))
    vids = [b'\xaf\xca\xd7\x13\x68\xa1\xf1\xc9\x6b\x86\x96\xfc\x77\x57\x01\x00', b'\x4a\x13\x1c\x81\x07\x03\x58\x45\x5c\x57\x28\xf2\x0e\x95\x45\x2f']
    frames.append(udp(message([(13, v) for v in vids] + [(13, ones[:16])])))
    for cert in range(0, 16):
        frames += [udp(message([(6, bytes([cert]) + ones[:8])])), udp(message([(7, bytes([cert]) + ones[:8])]))]
    for etype in list(range(0, 8)) + [32, 33, 99]:
        for flags in (0, 1, 2, 3, 4, 7):
            frames.append(udp(message([(10, ones[:16])], etype=etype, flags=flags)))
    frames += [udp(message([(1, ones[:20])], flags=1)), udp(message([(10, ones[:8])], length=100)),
               udp(message([(10, ones[:8])], vers=0x30)), udp(message([], vers=0x10)),
               udp(message([(10, ones[:8])])[:28 + 2]), udp(message([(10, ones[:8])])[:20]),
               udp(message([(1, v1_sa([v1_p(1, [v1_t(1, b'')])]))])[:28 + 4 + 8 + 2]),
               udp(message([(1, v1_sa([], doi=1, sit=2))])), udp(gen(0, ones[:4]) * 2)]
    # The initiator and responder of a phase 1 exchange, matched by the cookie cache.
    sa = v1_sa([v1_p(1, [v1_t(1, attrs([1, 2, 3, 4]))])])
    frames += [udp(message([(1, sa)], rck=bytes(8), ick=b'\x33' * 8)),
               udp(message([(1, sa)], ick=b'\x33' * 8), back=True),
               udp(message([(10, ones[:8])], ick=b'\x33' * 8)), udp(message([(10, ones[:8])], ick=b'\x33' * 8), back=True),
               udp(message([(1, sa)], rck=bytes(8), ick=b'\x44' * 8), sport=501),
               udp(message([(10, ones[:8])], ick=b'\x44' * 8), sport=501, back=True)]
    for ick in (b'\x55' * 8, b'\x66' * 8):
        first = message([(1, sa)], rck=bytes(8), ick=ick)
        frames.append(ether(0x86dd, udp6_ports(500, 500, first)))
        frames.append(ether(0x86dd, udp6_ports(500, 500, message([(10, ones[:8])], ick=ick))))
    frames.append(udp(message([(10, ones[:8])], ick=b'\x55' * 8)))

    # IKEv2
    def v2_t(type_, id_, attr=b'', last=True):
        body = struct.pack('>BBH', 0 if last else 3, 0, 8 + len(attr)) + struct.pack('>BBH', type_, 0, id_) + attr
        return body

    def v2_p(prot, transforms, spi=b'', last=True, num=1):
        body = bytes([num, prot, len(spi), len(transforms)]) + spi + b''.join(transforms)
        return struct.pack('>BBH', 0 if last else 2, 0, 4 + len(body)) + body

    transforms = []
    for type_ in range(0, 7):
        for id_ in range(0, 35):
            transforms.append(v2_t(type_, id_, b'\x80\x0e\x00\x80' if id_ % 5 == 0 else b'', last=False))
    for prot in range(0, 5):
        props = [v2_p(prot, transforms[i:i + 40], b'\xaa\xbb\xcc\xdd' if prot > 1 else b'', last=i + 40 >= 245)
                 for i in range(0, 245 if prot == 1 else 40, 40)]
        frames.append(udp(message([(33, b''.join(props))], vers=0x20, etype=34, flags=8)))
    frames += [udp(message([(33, v2_p(1, [v2_t(1, 12, b'\x00\x0e\x00\x02\x00\x80')]))], vers=0x20, etype=34)),
               udp(message([(33, v2_p(1, [v2_t(1, 12)], num=2))], vers=0x20, etype=34)),
               udp(message([(33, v2_p(1, [v2_t(1, 12)[:6]]))], vers=0x20, etype=34)),
               udp(message([(33, b'\x00\x00\x00\x02')], vers=0x20, etype=34))]
    v2_bodies = {
        34: [struct.pack('>HH', g, 0) + ones[:n] for g in (1, 2, 14, 19, 99) for n in (0, 8, 40)],
        35: [bytes([t, 0, 0, 0]) + d for t in range(0, 13) for d in (b'\x0a\x00\x00\x01', b'host.example', bytes(15) + b'\x01')],
        37: [bytes([c]) + ones[:n] for c in range(0, 16) for n in (0, 8)],
        38: [bytes([c]) + ones[:20] for c in (4, 99)],
        39: [bytes([m, 0, 0, 0]) + ones[:n] for m in (0, 1, 2, 3, 9, 14, 99) for n in (0, 8, 32)],
        40: [ones[:n] for n in (0, 16, 40)],
        42: [struct.pack('>BBH', p, s, n) + ones[:s * n] for p, s, n in ((1, 0, 0), (3, 4, 2), (2, 4, 1), (3, 4, 9))],
        43: [ones[:n] for n in (0, 8, 40)] + vids,
        44: [b'\x01\x00\x00\x00' + struct.pack('>BBHHH', 7, 6, 16, 0, 65535) + b'\x0a\x00\x00\x01\x0a\x00\x00\xff',
             b'\x02\x00\x00\x00' + (struct.pack('>BBHHH', 8, 17, 40, 500, 500) + bytes(15) + b'\x01' + bytes(15) + b'\x02') * 2,
             b'\x01\x00\x00\x00' + struct.pack('>BBHHH', 9, 0, 8, 0, 0)],
        46: [ones[:n] for n in (0, 8, 40)],
        47: [bytes([t, 0, 0, 0]) + struct.pack('>HH', a, 4) + b'\x0a\x00\x00\x01' for t in (1, 2, 3, 4, 9) for a in (1, 3, 8)],
        48: [struct.pack('>BBHB', c, 1, 5 + n, 1) + ones[:n] for c in (1, 2, 3, 4, 9) for n in (0, 4)] + [b'\x01'],
        53: [ones[:n] for n in (0, 4, 8, 40)],
    }
    v2_bodies[36] = v2_bodies[35][:6]
    v2_bodies[45] = v2_bodies[44][:1]
    for np, bodies in v2_bodies.items():
        for body in bodies:
            frames.append(udp(message([(np, body)], vers=0x20, etype=35, flags=0x20, msgid=1)))
    for t in list(range(0, 50)) + [8191, 8192, 16384, 16385, 16386, 16387, 16388, 16389, 16390, 16391, 16392, 16393,
                                   16394, 16395, 16396, 16397, 16398, 16399, 16400, 16401, 16402, 16403, 16404, 40000]:
        for prot, spi, data in ((0, b'', b''), (3, b'\xaa\xbb\xcc\xdd', ones[:8]), (1, b'', ones[:40])):
            body = struct.pack('>BBH', prot, len(spi), t) + spi + data
            frames.append(udp(message([(41, body)], vers=0x20, etype=37, flags=0x08)))
    for etype in (34, 35, 36, 37, 38, 99):
        for flags in (0x00, 0x08, 0x10, 0x20, 0x38):
            frames.append(udp(message([(40, ones[:16])], vers=0x20, etype=etype, flags=flags)))
    frames += [udp(message([(46, ones[:32])], vers=0x20, etype=35, flags=1)),
               udp(message([(40, ones[:8])], vers=0x20, length=10)),
               udp(message([(99, ones[:8]), (40, ones[:4])], vers=0x20)),
               udp(message([(40, ones[:8])], vers=0x20)[:30]),
               udp(message([(33, b'')], vers=0x20))]
    critical = message([(40, b'')], vers=0x20)
    frames.append(udp(critical[:29] + b'\x80' + critical[30:]))
    # NAT traversal on port 4500
    frames += [udp(b'\x00' * 4 + message([(10, ones[:8])]), 4500, 4500), udp(b'\xff', 4500, 4500),
               udp(b'\x00\x00\x01\x00' + ones[:20], 4500, 4500), udp(b'\x00\x00', 4500, 4500),
               udp(b'\x00' * 4, 4500, 4500), udp(b'\x00' * 4 + message([(40, ones[:8])], vers=0x20), 4500, 4500)]
    frames += cuts(udp(message([(1, sa), (5, b'\x01\x11\x01\xf4\x0a\x00\x00\x01'), (11, struct.pack('>IBBH', 1, 1, 0, 24578))])), IP_START + 8)
    frames += cuts(udp(message([(33, v2_p(1, transforms[:3])), (40, ones[:8]), (41, b'\x00\x00\x40\x04' + ones[:20])],
                               vers=0x20, etype=34)), IP_START + 8 + 28)
    return DLT_EN10MB, frames, ['', '-v', '-vv', '-vvvv']


MAC1, MAC2, MAC3, MAC4 = (bytes([0x02, 0, 0, 0, 0, n]) for n in (1, 2, 3, 4))


def wlan_frames():
    """802.11 frames of every type and subtype, print-802_11.c."""
    ones = bytes(range(1, 65))

    def hdr(type_, subtype, flags=0, addr4=False):
        fc = bytes([(subtype << 4) | (type_ << 2), flags])
        h = fc + b'\x3a\x01' + MAC1 + MAC2 + MAC3 + b'\x10\x00'
        return h + (MAC4 if addr4 else b'')

    def el(eid, value):
        return bytes([eid, len(value)]) + value

    elements = [
        el(0, b''), el(0, b'net-one'), el(0, b'x' * 33), el(1, b''), el(1, b'\x82\x84\x0b\x16'),
        el(1, b'\x82\x84\x8b\x96\x0c\x12\x18\x24\x30'), el(2, b'\x64\x00\x01\x02\x03'), el(2, b'\x01'),
        el(3, b'\x06'), el(3, b'\x06\x07'), el(4, b'\x01\x02\x03\x00\x04\x00'), el(4, b'\x01\x02'),
        el(5, b''), el(5, b'\x00\x01\x00'), el(5, b'\x00\x01\x00\x0f\xff'), el(5, b'\x00\x01\x00' + b'\xaa' * 252),
        el(6, b'\x02\x00'), el(16, b''), el(16, b'challenge text'), el(16, b'c' * 254), el(221, ones[:10]),
        el(0, b'second'), el(1, b'\x02\x04'), b'\x00', b'\x05\x09\x00']
    full = b''.join(elements[:-2])
    fixed = {0: b'\x01\x04\x0a\x00', 1: b'\x01\x04\x00\x00\x01\xc0', 2: b'\x01\x04\x0a\x00' + MAC4,
             3: b'\x01\x04\x00\x00\x01\xc0', 4: b'', 5: ones[:8] + b'\x64\x00\x01\x04', 8: ones[:8] + b'\x64\x00\x31\x04',
             10: b'\x08\x00', 11: b'\x00\x00\x01\x00\x00\x00', 12: b'\x03\x00', 9: b''}
    frames = []
    for st in range(16):
        body = fixed.get(st, b'')
        frames.append(hdr(0, st) + body + full)
        frames.append(hdr(0, st) + body)
        frames.append(hdr(0, st) + body[:1])
        for e in elements:
            frames.append(hdr(0, st) + body + e)
    for alg, seq, status in ((0, 1, 0), (1, 2, 0), (1, 3, 1), (1, 4, 99), (2, 1, 0), (3, 1, 0), (99, 1, 0), (1, 5, 0)):
        frames.append(hdr(0, 11) + struct.pack('<HHH', alg, seq, status) + el(16, b'challenge'))
    for reason in list(range(0, 26)) + [45, 99]:
        frames += [hdr(0, 10) + struct.pack('<H', reason), hdr(0, 12) + struct.pack('<H', reason)]
    for status in list(range(0, 50, 3)) + [99]:
        frames.append(hdr(0, 1) + struct.pack('<HHH', 0x0401, status, 0xc001) + full)
    for cat in (0, 1, 2, 3, 7, 13, 14, 15, 99, 127):
        for act in range(0, 12):
            frames.append(hdr(0, 13) + bytes([cat, act]) + ones[:4])
    frames += [hdr(0, 13) + b'\x03', hdr(0, 13), hdr(0, 13, 0x40) + ones[:20], hdr(0, 8, 0x80) + fixed[8] + full,
               hdr(0, 5, 0x08) + fixed[5] + b'\x00\x03net', hdr(0, 0)[:20], hdr(0, 4, 0x01, True)]
    ctrl = {7: MAC1 + b'\x00\x00' + ones[:4] + ones[:10], 8: MAC1 + MAC2 + b'\x05\x00\x10\x00',
            9: MAC1 + MAC2 + b'\x05\x00\x10\x00' + ones[:8], 10: MAC1 + MAC2, 11: MAC1 + MAC2, 12: MAC1, 13: MAC1,
            14: MAC1 + MAC2, 15: MAC1 + MAC2}
    for st in range(16):
        body = ctrl.get(st, MAC1 + MAC2)
        fc = bytes([(st << 4) | 4, 0])
        frames.append(fc + b'\x3a\x01' + body)
        frames += [fc + b'\x3a\x01' + body[:n] for n in (0, 3, 6, 9, 12, len(body) - 1) if n < len(body)]
        frames.append(fc + b'\x3a\x01' + body + ones[:8])
    llc = b'\xaa\xaa\x03\x00\x00\x00\x08\x00' + ipv4(17, struct.pack('>HHHH', 1, 2, 12, 0) + b'abcd')
    for st in range(16):
        for flags in (0, 1, 2, 3, 0x40, 0x80 | 2, 0x08 | 0x10 | 0x20 | 0x04):
            qos = b'\x05\x00' if st & 8 else b''
            ht = b'\x00\x00\x00\x00' if (flags & 0x80) and qos else b''
            frames.append(hdr(2, st, flags, (flags & 3) == 3) + qos + ht + llc)
    for mesh in (b'\x00\x05\x01\x00\x00\x00', b'\x01\x05\x01\x00\x00\x00' + MAC4, b'\x02\x05\x01\x00\x00\x00' + MAC4 + MAC3,
                 b'\x03\x05\x01\x00\x00\x00' + MAC4 + MAC3):
        frames.append(hdr(2, 8, 3, True) + b'\x00\x01' + mesh + llc)
    frames += [hdr(2, 8, 3, True) + b'\x00\x01' + b'\x02', hdr(2, 0, 0x40) + ones[:4] + ones[:20],
               hdr(2, 0, 0x40) + ones[:3], hdr(2, 0)[:22], hdr(3, 0) + ones[:8], bytes([1, 0]) + ones[:20],
               b'\x08', hdr(2, 0, 3)[:26], hdr(2, 8)[:25]]
    return frames


def wlan():
    """print-802_11.c on DLT_IEEE802_11."""
    frames = wlan_frames()
    return 105, frames + cuts(wlan_frames()[0][:36] + b'\x00\x03net\x01\x02\x82\x84\x03\x01\x06', 0), ['', '-v', '-e']


def radiotap():
    """print-802_11.c, the radiotap header before 802.11 frames."""
    sizes = {0: (8, 8), 1: (1, 1), 2: (1, 1), 3: (2, 4), 4: (1, 2), 5: (1, 1), 6: (1, 1), 7: (2, 2), 8: (2, 2),
             9: (2, 2), 10: (1, 1), 11: (1, 1), 12: (1, 1), 13: (1, 1), 14: (2, 2), 15: (2, 2), 16: (1, 1),
             17: (1, 1), 18: (4, 8), 19: (1, 3), 20: (4, 8), 21: (2, 12), 22: (8, 12), 23: (2, 12)}

    def rt(words, values, tail=b'', length=None):
        """A radiotap header with the presence words and the field values in order."""
        data = bytearray(b'\x00\x00\x00\x00' + b''.join(struct.pack('<I', w) for w in words))
        for align, value in values:
            while len(data) % align:
                data.append(0)
            data += value
        n = len(data) if length is None else length
        data[2:4] = struct.pack('<H', n)
        return bytes(data) + tail

    def fields(word, pick):
        vals = []
        for bit in range(32):
            if word & (1 << bit) and bit in sizes:
                align, size = sizes[bit]
                vals.append((align, pick(bit, size)))
        return vals

    beacon = wlan_frames()[0][:36] + b'\x00\x03net\x01\x02\x82\x84\x03\x01\x06'
    frames = []
    word = sum(1 << b for b in sizes)
    for seed in range(6):
        def pick(bit, size, seed=seed):
            return bytes((seed * 37 + bit * 11 + i * 5) & 0xff for i in range(size))
        frames.append(rt([word], fields(word, pick), beacon))
    for bit in sizes:
        for value in (b'\x00', b'\xff', b'\x80', b'\x10', b'\x07', b'\x8f', b'\x02'):
            body = (value * sizes[bit][1])[:sizes[bit][1]]
            frames.append(rt([1 << bit], [(sizes[bit][0], body)], beacon))
    for rate in list(range(0x80, 0x90)) + [0x02, 0x0b, 0x6c, 0x90]:
        frames.append(rt([1 << 2], [(1, bytes([rate]))], beacon))
    for freq in (2412, 2484, 5180, 4920, 900, 0):
        for flags in (0x00a0, 0x0140, 0x0480, 0x00c0, 0x0010, 0x0020, 0x2000, 0x4000, 0x8000, 0x1000, 0x0800, 0x0100):
            frames.append(rt([1 << 3], [(2, struct.pack('<HH', freq, flags))], beacon))
            frames.append(rt([1 << 18], [(4, struct.pack('<IHBB', flags | 0x40000 | 0x20000, freq, 6, 20))], beacon))
        frames.append(rt([(1 << 3) | (1 << 18)], [(2, struct.pack('<HH', freq, 0xa0)), (4, struct.pack('<IHBB', 0xa0, freq, 6, 20))], beacon))
    for known in (0x00, 0x02, 0x3f, 0x07, 0x7f):
        for flags in (0x00, 0x01, 0x02, 0x03, 0x04, 0x08, 0x10, 0x20, 0x60, 0x17, 0x7f):
            for mcs in (0, 7, 31, 76, 77, 200):
                frames.append(rt([1 << 19], [(1, bytes([known, flags, mcs]))], beacon))
    for flags in (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x0f, 0x3f):
        frames.append(rt([1 << 20], [(4, struct.pack('<IHBB', 7, flags, 3, 0))], beacon))
    for known in (0x0000, 0x01ff, 0x0040, 0x0004):
        for bw in list(range(0, 27)) + [31]:
            frames.append(rt([1 << 21], [(2, struct.pack('<HBB', known, 0x3f, bw) + b'\x12\x34\x56\x78\x01\x00\x01\x00')], beacon))
    for flags in (0x10, 0x20, 0x40, 0x30, 0x01, 0x02, 0x04, 0x08):
        frames.append(rt([1 << 1], [(1, bytes([flags]))], beacon[:2] + beacon[2:] + b'\x00\x00\x00\x00'))
        frames.append(rt([1 << 1], [(1, bytes([flags]))], wlan_frames()[-20]))
    ns = (1 << 29) | (1 << 31)
    vend = (1 << 30) | (1 << 31)
    frames += [
        rt([(1 << 1) | (1 << 31), 1 << 2], [(1, b'\x00'), (1, b'\x02')], beacon),
        rt([(1 << 1) | vend, 0x3, 1 << 2], [(1, b'\x00'), (2, b'\x00\x11\x22\x01\x04\x00'), (1, b'\xaa\xbb\xcc\xdd'), (1, b'\x0c')], beacon),
        rt([(1 << 1) | vend, (1 << 29) | (1 << 31), 1 << 2], [(1, b'\x00'), (2, b'\x00\x11\x22\x01\x02\x00'), (1, b'\xaa\xbb'), (1, b'\x0c')], beacon),
        rt([(1 << 1) | ns | (1 << 30)], [(1, b'\x00')], beacon),
        rt([(1 << 1) | vend], [(1, b'\x00'), (2, b'\x00\x11\x22\x01\x40\x00')], beacon),
        rt([(1 << 1) | vend], [(1, b'\x00'), (2, b'\x00\x11')], b''),
        rt([1 << 31, 1 << 31, 1 << 31, 1 << 1], [(1, b'\x10')], beacon),
        rt([1 << 31], [], b'', length=8), rt([1 << 0], [], beacon[:0], length=12),
        rt([1 << 1], [(1, b'\x00')], beacon, length=4), rt([1 << 1], [(1, b'\x00')], beacon, length=300),
        rt([1 << 24], [(1, b'\x00\x00')], beacon), rt([1 << 1 | 1 << 2], [(1, b'\x00')], b'', length=9),
        b'\x00\x00\x08', rt([0], [], beacon)[:6], rt([1 << 0], [(8, b'\x01' * 4)], b''),
    ]
    for word in (0x0001, 0x000f, 0x00ff, 0x0fff, 0xffff, 0xffffff):
        frames.append(rt([word], fields(word, lambda bit, size: b'\x41' * size), b'')[:-3])
    frames += cuts(frames[0], 0)
    return 127, frames, ['', '-e']


def prism():
    """print-802_11.c, Prism and AVS headers before 802.11 frames."""
    beacon = wlan_frames()[0][:36] + b'\x00\x03net\x01\x02\x82\x84\x03\x01\x06'
    data = wlan_frames()[-20]
    frames = []
    for cookie in (0x80211001, 0x80211002):
        for hlen in (64, 8, 4, 2000):
            for frame in (beacon, data):
                frames.append(struct.pack('>II', cookie, hlen) + bytes(56) + frame)
    frames += [b'\x80\x21', b'\x80\x21\x10\x01\x00\x00', bytes(144) + beacon, bytes(144) + data, bytes(100),
               bytes(144)]
    frames += cuts(struct.pack('>II', 0x80211001, 64) + bytes(56) + beacon, 0)
    return 119, frames, ['', '-e']


def avs():
    """print-802_11.c on DLT_IEEE802_11_RADIO_AVS."""
    beacon = wlan_frames()[0]
    frames = [struct.pack('>II', 0x80211001, hlen) + bytes(56) + beacon for hlen in (64, 8, 4, 2000)]
    frames += [b'\x80\x21\x10\x01', struct.pack('>II', 0x80211001, 64) + bytes(56) + beacon[:10]]
    return 163, frames, ['', '-e']


def snmp():
    """print-snmp.c, SNMPv1, v2c and v3 over UDP ports 161 and 162."""
    def ber(tag, value, long_len=False):
        n = len(value)
        if long_len or n > 127:
            size = n.to_bytes(2, 'big')
            return bytes([tag, 0x80 | len(size)]) + size + value
        return bytes([tag, n]) + value

    def integer(v):
        return ber(0x02, v.to_bytes(max(1, (v.bit_length() + 8) // 8), 'big', signed=True))

    def seq(*items):
        return ber(0x30, b''.join(items))

    def octets(s):
        return ber(0x04, s)

    def oid(*arcs):
        out = bytearray()
        for a in (arcs[0] * 40 + arcs[1],) + arcs[2:]:
            chunk = [a & 0x7f]
            a >>= 7
            while a:
                chunk.append(0x80 | (a & 0x7f))
                a >>= 7
            out += bytes(reversed(chunk))
        return ber(0x06, bytes(out))

    sysdescr = oid(1, 3, 6, 1, 2, 1, 1, 1, 0)
    values = [b'\x05\x00', integer(0), integer(-1), integer(2 ** 31 - 1), integer(-2 ** 31), integer(2 ** 40),
              octets(b'Linux box'), octets(b'\x00\x01\xff\x10'), octets(b''), octets(b'tab\there\nline'),
              oid(1, 3, 6, 1, 4, 1, 2021, 4294967295), oid(2, 999, 3), oid(0, 0), ber(0x06, b''), ber(0x06, b'\x2b\x86'),
              ber(0x40, b'\x0a\x00\x00\x01'), ber(0x40, b'\x0a\x00'), ber(0x41, b'\xff\xff\xff\xff'), ber(0x42, b'\x01\x00'),
              ber(0x43, b'\x00\x01\x86\xa0'), ber(0x44, b'\x01\x02'), ber(0x45, b'\x01'), ber(0x46, b'\x01' * 8),
              ber(0x46, b'\x00\xff\xff\xff\xff\xff\xff\xff\xff'), ber(0x46, b'\x01'), ber(0x47, b'\x01'),
              ber(0x80, b''), ber(0x81, b''), ber(0x82, b''), ber(0x83, b''), ber(0x02, b''), ber(0x02, b'\x80' + bytes(8)),
              ber(0x41, b''), ber(0x41, b'\x01' * 6), ber(0x43, b'\xff'), ber(0x05, b'\x01'), ber(0x01, b'\x01'),
              ber(0x09, b'\x01'), ber(0x1f, b'\x01'), b'\x1f\x81\x01\x00', b'\x1f\x81', b'\x5f\x01\x00', b'\xc4\x00',
              ber(0xa0, b''), ber(0x31, integer(1)), ber(0x23, octets(b'ab')), ber(0xe1, b''), b'\x04\x82\x00',
              b'\x04\x85\x01\x00\x00\x00\x00', b'\x04\x80\x01\x00\x00', b'\x04\x10ab', b'\x04', b'',
              ber(0x04, b'long-length', long_len=True)]
    varbinds = [seq(sysdescr, v) for v in values]

    def pdu(tag, binds, reqid=1234, status=0, index=0):
        return ber(tag, integer(reqid) + integer(status) + integer(index) + seq(*binds))

    def message(version, community, body):
        return seq(integer(version), octets(community), body)

    def udp(data, dport=161, sport=1161):
        return ether(0x0800, udp_ports(sport, dport, data))

    frames = []
    for i in range(0, len(varbinds), 8):
        frames.append(udp(message(1, b'public', pdu(0xa2, varbinds[i:i + 8]))))
    for v in values:
        frames.append(udp(message(1, b'public', pdu(0xa2, [seq(sysdescr, v)]))))
    for tag in range(0xa0, 0xaa):
        for version in (0, 1, 2, 3, 7):
            frames.append(udp(message(version, b'public', pdu(tag, varbinds[:3]))))
    for status in list(range(0, 20)) + [99, -1]:
        for index in (0, 1, 2, 5):
            frames.append(udp(message(1, b'private', pdu(0xa2, varbinds[:2], status=status, index=index))))
    frames += [udp(message(1, b'public', ber(0xa5, integer(1) + integer(0) + integer(10) + seq(*varbinds[:2])))),
               udp(message(1, b'pu\x01lic', pdu(0xa0, [seq(sysdescr, b'\x05\x00')]))),
               udp(message(1, b'', pdu(0xa0, [seq(sysdescr, b'\x05\x00')])))]
    for generic in range(0, 8):
        for addr in (ber(0x40, b'\x0a\x00\x00\x01'), integer(5), ber(0x40, b'\x0a')):
            trap = ber(0xa4, oid(1, 3, 6, 1, 4, 1, 99) + addr + integer(generic) + integer(17)
                       + ber(0x43, b'\x01\x02') + seq(*varbinds[:2]))
            frames.append(udp(message(0, b'public', trap), 162))
    trap_parts = [oid(1, 3, 6, 1, 4, 1, 99), ber(0x40, b'\x0a\x00\x00\x01'), integer(6), integer(17), ber(0x43, b'\x01\x02'),
                  seq(*varbinds[:2])]
    for k in range(len(trap_parts)):
        bad = trap_parts[:k] + [octets(b'x')] + trap_parts[k + 1:]
        frames.append(udp(message(0, b'public', ber(0xa4, b''.join(bad))), 162))
        frames.append(udp(message(0, b'public', ber(0xa4, b''.join(trap_parts[:k]))), 162))
    pdu_parts = [integer(1), integer(0), integer(0), seq(*varbinds[:2])]
    for k in range(len(pdu_parts)):
        bad = pdu_parts[:k] + [octets(b'x')] + pdu_parts[k + 1:]
        frames.append(udp(message(1, b'public', ber(0xa0, b''.join(bad)))))
        frames.append(udp(message(1, b'public', ber(0xa0, b''.join(pdu_parts[:k])))))
    for bind in (seq(octets(b'x'), b'\x05\x00'), seq(sysdescr), octets(b'x'), seq(), ber(0x30, sysdescr + b'\x05')):
        frames.append(udp(message(1, b'public', pdu(0xa0, [bind]))))
    frames.append(udp(message(1, b'public', ber(0xa0, integer(1) + integer(0) + integer(0) + octets(b'x')))))
    msg_parts = [integer(1), octets(b'public'), pdu(0xa0, varbinds[:1])]
    for k in range(len(msg_parts)):
        bad = msg_parts[:k] + [ber(0x05, b'')] + msg_parts[k + 1:]
        frames.append(udp(seq(*bad)))
        frames.append(udp(seq(*msg_parts[:k])))
    frames += [udp(octets(b'x')), udp(b''), udp(seq(integer(1), octets(b'p'), pdu(0xa0, [])) + b'\x00'),
               udp(b'\x30\x80' + integer(1)), udp(b'\x30\x84\x00\x00\x00\x05\x02\x01\x01'),
               udp(b'\x30\x82\x01'), udp(b'\x30\x10' + integer(1))]

    # SNMPv3
    def usm(engine=b'\x80\x00\x1f\x88\x04engine', boots=3, time=100, user=b'admin', auth=b'', priv=b''):
        return seq(octets(engine), integer(boots), integer(time), octets(user), octets(auth), octets(priv))

    def v3(flags=b'\x04', model=3, secparams=None, scoped=None, msgid=77, maxsize=65507):
        if secparams is None:
            secparams = octets(usm())
        if scoped is None:
            scoped = seq(octets(b'\x80\x00\x1f\x88\x04engine'), octets(b'ctx'), pdu(0xa0, varbinds[:1]))
        return seq(integer(3), seq(integer(msgid), integer(maxsize), octets(flags), integer(model)), secparams, scoped)

    for flags in (b'\x00', b'\x01', b'\x02', b'\x03', b'\x04', b'\x07', b'\x08', b'', b'\x01\x02'):
        frames.append(udp(v3(flags=flags)))
    for model in (0, 1, 2, 3, 4, 99):
        frames.append(udp(v3(model=model)))
    frames += [udp(v3(flags=b'\x03', scoped=octets(b'\x01\x02\x03\x04encrypted'))),
               udp(v3(secparams=octets(usm(auth=b'\xaa' * 12, priv=b'\xbb' * 8)))),
               udp(v3(secparams=octets(b'\x05\x00'))), udp(v3(secparams=integer(1))),
               udp(v3(scoped=integer(1))), udp(v3(scoped=seq(octets(b''), octets(b''), pdu(0xa2, varbinds[:2])))),
               udp(v3(scoped=seq(integer(1)))), udp(v3(scoped=seq(octets(b'e'), integer(1)))),
               udp(v3(scoped=seq(octets(b'e'), octets(b'c'), octets(b'x')))), udp(v3(scoped=seq(octets(b'e'))))]
    usm_parts = [octets(b'\x80\x00'), integer(3), integer(100), octets(b'admin'), octets(b''), octets(b'')]
    for k in range(len(usm_parts)):
        bad = usm_parts[:k] + [ber(0x05, b'')] + usm_parts[k + 1:]
        frames.append(udp(v3(secparams=octets(seq(*bad)))))
        frames.append(udp(v3(secparams=octets(seq(*usm_parts[:k])))))
    frames.append(udp(v3(secparams=octets(octets(b'x')))))
    head_parts = [integer(77), integer(65507), octets(b'\x04'), integer(3)]
    for k in range(len(head_parts)):
        bad = head_parts[:k] + [ber(0x05, b'')] + head_parts[k + 1:]
        frames.append(udp(seq(integer(3), seq(*bad), octets(usm()), seq())))
        frames.append(udp(seq(integer(3), seq(*head_parts[:k]))))
    frames += [udp(seq(integer(3), octets(b'x'))), udp(seq(integer(3))), udp(v3(msgid=-1, maxsize=100)),
               udp(seq(integer(3), seq(*head_parts), octets(usm())))]
    frames += cuts(udp(message(0, b'public', ber(0xa4, b''.join(trap_parts)))), IP_START + 8)
    frames += cuts(udp(v3(secparams=octets(usm(auth=b'\xaa' * 4)))), IP_START + 8)
    return DLT_EN10MB, frames, ['', '-v']


def ppp_bodies():
    """print-ppp.c, the payloads behind a PPP protocol number."""
    def cp(code, ident, data, length=None):
        return bytes([code, ident]) + (4 + len(data) if length is None else length).to_bytes(2, 'big') + data

    def opts(kinds, payloads=(b'', b'\x01', b'\x01\x02', b'\x00\x01\x02\x03', b'\x00\x00\x00\x00\x00\x00\x00\x00\x01\x02')):
        out = []
        for kind in kinds:
            for data in payloads:
                out.append(bytes([kind, 2 + len(data)]) + data)
            out.append(bytes([kind, 1]))
            out.append(bytes([kind, 0]))
        return out

    ip = ipv4(17, b'\x00\x01\x00\x02\x00\x0a\x00\x00ab')
    bodies = []
    lcp_extra = [b'\x00\x06\x00\x00\x0c\x01', b'\x00\x0a\x00\x10\x00\x01\x02\x03\x04\x05', b'\x03\x04\xc0\x23',
                 b'\x03\x05\xc2\x23\x05', b'\x03\x05\xc2\x23\x80', b'\x03\x05\xc2\x23\x81', b'\x03\x05\xc2\x23\x99',
                 b'\x03\x04\xc2\x27', b'\x03\x04\xc0\x27', b'\x03\x04\xc1\x23', b'\x03\x04\x12\x34', b'\x03\x06\xc2\x23\x05\x00',
                 b'\x04\x08\xc0\x25\x00\x00\x00\x10', b'\x04\x04\x12\x34', b'\x0d\x03\x00', b'\x0d\x03\x06', b'\x0d\x03\x09',
                 b'\x13\x03\x00', b'\x13\x07\x01\x01\x02\x03\x04', b'\x13\x07\x02\x0a\x00\x00\x01', b'\x13\x09\x03' + bytes(6),
                 b'\x13\x09\x04\x01\x02\x03\x04\x05\x06', b'\x13\x05\x05\x01\x02', b'\x13\x04\x09\x00', b'\x13\x03\x02',
                 b'\x13\x03\x03', b'\x13\x05\x03\x01\x02']
    lcp_opts = opts(range(0, 33)) + lcp_extra
    for i in range(0, len(lcp_opts), 6):
        bodies.append((0xc021, cp(1, 1, b''.join(lcp_opts[i:i + 6]))))
    for o in lcp_opts:
        bodies.append((0xc021, cp(2, 2, o)))
    for code in range(0, 18):
        for data in (b'', b'\x01\x02', b'\x00\x00\x12\x34', b'\x00\x00\x12\x34\x00\x00\x00\x3c\x41\x42',
                     b'\x00\x00\x12\x34\x00\x00\x0c\x05abcdef', b'\xc0\x21\x01\x02\x00\x04'):
            bodies.append((0xc021, cp(code, 3, data)))
    bodies += [(0xc021, cp(1, 1, b'', 2)), (0xc021, cp(1, 1, b'\x01\x04\x05\xdc', 40)), (0xc021, b'\x01\x01\x00'),
               (0xc021, cp(1, 1, b'\x01\x04\x05\xdc\x02')), (0xc021, cp(4, 1, b'\x01\x04'))]
    ipcp_extra = [b'\x02\x06\x00\x2d\x0f\x01', b'\x02\x04\x00\x2d', b'\x02\x0e\x00\x61\x00\x0f\x00\x0f\x00\x0f\x00\x0f\x01\x02',
                  b'\x02\x10\x00\x61\x00\x0f\x00\x0f\x00\x0f\x00\x0f\x01\x02\x03\x04',
                  b'\x02\x12\x00\x61\x00\x0f\x00\x0f\x00\x0f\x00\x0f\x01\x02\x03\x04\x05\x06', b'\x02\x0c\x00\x61\x00\x0f\x00\x0f\x00\x0f\x00\x0f',
                  b'\x02\x0e\x00\x61\x00\x0f\x00\x0f\x00\x0f\x00\x0f\x09\x02', b'\x02\x0f\x00\x61\x00\x0f\x00\x0f\x00\x0f\x00\x0f\x01\x02\x00',
                  b'\x02\x0e\x00\x61\x00\x0f\x00\x0f\x00\x0f\x00\x0f\x01\x01', b'\x02\x06\x12\x34\x00\x00',
                  b'\x01\x0a\x0a\x00\x00\x01\x0a\x00\x00\x02', b'\x03\x06\x0a\x00\x00\x01', b'\x81\x06\x08\x08\x08\x08']
    ipcp_opts = opts(list(range(0, 5)) + list(range(0x81, 0x86)) + [0x90]) + ipcp_extra
    for o in ipcp_opts:
        bodies.append((0x8021, cp(1, 4, o)))
    ip6cp_opts = opts(range(0, 4)) + [b'\x01\x0a\x00\x00\x00\x00\x00\x00\x00\x01', b'\x02\x04\x00\x4f']
    for o in ip6cp_opts:
        bodies.append((0x8057, cp(1, 5, o)))
    ccp_opts = opts(list(range(0, 28)) + [255]) + [b'\x15\x03\x41', b'\x15\x03\x3f', b'\x11\x06\x01\x00\x01\x00',
                                                   b'\x12\x06\x01\x00\x00\x01', b'\x1a\x04\x78\x00', b'\x18\x04\x00\x00']
    for i in range(0, len(ccp_opts), 4):
        bodies.append((0x80fd, cp(1, 6, b''.join(ccp_opts[i:i + 4]))))
    for code in (14, 15, 1, 99):
        bodies.append((0x80fd, cp(code, 7, b'\x01\x02')))
    for o in opts(range(0, 3)) + [b'\x01\x06\x12\x34\x56\x78']:
        bodies.append((0xc02b, cp(1, 8, o)))
    for proto in (0x8023, 0x8281):
        bodies.append((proto, cp(1, 9, b'\x01\x04\x00\x00')))
    for proto in (0xc02d, 0x8025, 0xc025, 0x00fd, 0x0201, 0x1234, 0x0031):
        bodies.append((proto, b'\x01\x02\x03\x04'))
    # CHAP and PAP
    for code in range(0, 6):
        for data in (b'', b'\x04\xaa\xbb\xcc\xddname', b'\x10' + b'\x11' * 16 + b'host', b'\x08ab', b'Welcome\x01', b'\x05'):
            bodies.append((0xc223, cp(code, 10, data)))
            bodies.append((0xc023, cp(code, 11, data)))
    bodies += [(0xc023, cp(1, 1, b'\x04user\x04pass')), (0xc023, cp(1, 1, b'\x04user\x09pass')),
               (0xc023, cp(1, 1, b'\x09user')), (0xc023, cp(2, 1, b'\x02ok')), (0xc023, cp(3, 1, b'\x05no')),
               (0xc023, cp(2, 1, b'\x09no')), (0xc023, cp(1, 1, b'\x04user\x04pass', 40)), (0xc023, cp(1, 1, b'', 3)),
               (0xc223, cp(1, 1, b'\x04aaaa', 40)), (0xc223, cp(1, 1, b'', 3))]
    for proto in (0xc021, 0xc223, 0xc023):
        bodies += [(proto, b''), (proto, b'\x01'), (proto, b'\x01\x02\x00')]
    # Multilink
    for flags in (0x00, 0x40, 0x80, 0xc0, 0x3f):
        bodies.append((0x003d, bytes([flags, 0x00, 0x01, 0x02]) + b'\x00\x21' + ip))
    bodies += [(0x003d, b'\x80'), (0x003d, b'')]
    # Network protocols
    for proto in (0x0021, 0x0057, 0x002b, 0x0023, 0x0281, 0x0283, 0x002f, 0x0800, 0x86dd, 0x8137):
        bodies.append((proto, ip if proto not in (0x0057, 0x86dd) else ipv6_bytes()))
    return bodies


def ipv6_bytes():
    return (b'\x60\x00\x00\x00\x00\x08\x11\x40' + b'\xfe\x80' + bytes(13) + b'\x01' + b'\xfe\x80' + bytes(13) + b'\x02'
            + b'\x00\x01\x00\x02\x00\x08\x00\x00')


def ppp():
    """print-ppp.c over DLT_PPP: address and control, PFC, pppd direction and HDLC escapes."""
    frames = []
    for proto, body in ppp_bodies():
        frames.append(b'\xff\x03' + proto.to_bytes(2, 'big') + body)
    sample = ppp_bodies()[0][1]
    frames += [b'\x00\x03\xc0\x21' + sample, b'\x01\x03\xc0\x21' + sample, b'\xc0\x21' + sample, b'\x21' + ipv4(17, b'\x00' * 8),
               b'\xff\x03\x21' + ipv4(17, b'\x00' * 8), b'\x00\x03\x80\x21' + sample, b'\xff', b'\xff\x03', b'\xff\x03\xc0', b'\x02\x03']
    escaped = b'\xff\x7d\x23\xc0\x21\x01\x01\x00\x08\x7d\x21\x04\x05\xdc'
    for start in (b'\xff\x03\x7e\x00', b'\xff\x03\x7e\xff', b'\x7e\x00', b'\xff\x03\x7d\x23'):
        frames.append(start + escaped)
        frames.append(start + b'\x7d')
        frames.append(start + b'\x21' + ipv4(17, b'\x00' * 8))
        frames.append(start + b'\x7d\x5d\x7d')
    frames += cuts(b'\xff\x03\xc0\x21' + sample, 2)
    return 9, frames, ['', '-v', '-e']


def ppp_serial():
    """print-ppp.c, ppp_hdlc_if_print: PPP in HDLC framing or Cisco HDLC."""
    frames = []
    for proto, body in ppp_bodies()[::7]:
        frames.append(b'\xff\x03' + proto.to_bytes(2, 'big') + body)
    ip = ipv4(17, b'\x00' * 8)
    frames += [b'\x0f\x00\x08\x00' + ip, b'\x8f\x00\x08\x00' + ip, b'\x0f\x00\x80\x35' + bytes(20), b'\x12\x34\x56\x78',
               b'\xff\x03\x00\x21' + ip, b'\xff', b'\x0f', b'\x0f\x00', b'\xff\x03\xc0', b'\xff\x03\x00\x57' + ipv6_bytes()]
    return 50, frames, ['', '-e']


def ppp_pppd():
    """print-ppp.c over DLT_PPP_PPPD."""
    sample = ppp_bodies()[0][1]
    ip = ipv4(17, b'\x00' * 8)
    frames = [b'\xff\x03\xc0\x21' + sample, b'\x00\x03\xc0\x21' + sample, b'\x01\x03\x00\x21' + ip, b'\x00\x21' + ip,
              b'\x21' + ip, b'\xff\x03\x12\x34ab', b'\x00']
    return 166, frames, ['', '-e']


def icmp6():
    """print-icmp6.c: errors with the quoted packet, MLD, neighbour discovery, node information, renumbering, RPL."""
    lla = b'\xfe\x80' + bytes(13) + b'\x01'
    glob = b'\x20\x01\x0d\xb8' + bytes(11) + b'\x05'

    def ip6(nh, payload, src=lla, dst=b'\xff\x02' + bytes(13) + b'\x01', plen=None):
        return (struct.pack('>IHBB', 0x60000000, len(payload) if plen is None else plen, nh, 255) + src + dst + payload)

    def msg(kind, code, body, fix=True):
        data = bytes([kind, code, 0, 0]) + body
        if fix:
            pseudo = lla + b'\xff\x02' + bytes(13) + b'\x01' + struct.pack('>IxxxB', len(data), 58)
            data = data[:2] + struct.pack('>H', cksum(pseudo + data)) + data[4:]
        return ether(0x86dd, ip6(58, data))

    def opt(kind, data):
        return bytes([kind, (2 + len(data) + 7) // 8]) + data + bytes((-(2 + len(data))) % 8)

    def name(*labels):
        return b''.join(bytes([len(x)]) + x for x in labels) + b'\x00'

    quoted_udp = ip6(17, struct.pack('>HHHH', 1234, 53, 8, 0), src=glob, dst=lla)
    quoted_tcp = ip6(6, struct.pack('>HHIIBBHHH', 1234, 80, 1, 0, 0x50, 2, 1024, 0, 0), src=glob, dst=lla)
    hbh = b'\x11\x00' + bytes(6)
    frag0, frag1 = b'\x11\x00\x00\x00\x00\x00\x00\x01', b'\x11\x00\x00\x08\x00\x00\x00\x01'
    ah = b'\x11\x04\x00\x00' + bytes(20)
    quoted = [quoted_udp, quoted_tcp, ip6(0, hbh + struct.pack('>HHHH', 7, 9, 8, 0)), ip6(60, hbh + b'\x00\x07\x00\x09'),
              ip6(43, hbh + b'\x00\x07'), ip6(44, frag0 + b'\x00\x07\x00\x09'), ip6(44, frag1 + b'\x00\x07\x00\x09'),
              ip6(51, ah + b'\x00\x07\x00\x09'), ip6(51, b'\x11'), ip6(0, b'\x11'), ip6(44, b'\x11\x00'), ip6(58, b'\x80\x00'),
              b'\x60\x00\x00\x00\x00\x00', b'', ip6(17, b'\x04')]
    frames = []
    for code in range(0, 9):
        for q in quoted[:2] + ([] if code != 4 else quoted[2:]):
            frames.append(msg(1, code, bytes(4) + q))
    frames += [msg(2, 0, struct.pack('>I', 1280) + quoted_udp), msg(2, 1, struct.pack('>I', 1280))]
    for code in range(0, 3):
        frames.append(msg(3, code, bytes(4) + quoted_udp))
    for code in range(0, 6):
        frames.append(msg(4, code, struct.pack('>I', 40) + quoted_udp))
    frames += [msg(128, 0, b'\x12\x34\x00\x01abcd'), msg(129, 0, b'\x12\x34\x00\x02'), msg(128, 0, b'\x12'),
               msg(255, 0, b'abcd'), msg(99, 3, b''), msg(128, 0, b'\x12\x34\x00\x01', fix=False)]
    # MLD
    mld = struct.pack('>HH', 1000, 0) + b'\xff\x02' + bytes(13) + b'\x05'
    frames += [msg(130, 0, mld), msg(131, 0, mld), msg(132, 0, mld), msg(130, 0, mld[:10])]
    for qrv in (0x00, 0x0a, 0x02):
        for qqic in (0, 125, 200):
            for srcs in (0, 1, 2):
                q = struct.pack('>HH', 0x8000 if qqic == 200 else 100, 0) + bytes(16) + bytes([qrv, qqic]) + struct.pack('>H', srcs)
                frames.append(msg(130, 0, q + glob * srcs))
    frames += [msg(130, 0, struct.pack('>HH', 100, 0) + bytes(16) + b'\x02\x7d\x00\x05' + glob),
               msg(130, 0, struct.pack('>HH', 100, 0) + bytes(16) + b'\x02\x7d')]
    for rtype in range(1, 8):
        for srcs in (0, 1, 2):
            rec = bytes([rtype, 0]) + struct.pack('>H', srcs) + b'\xff\x0e' + bytes(13) + b'\x01' + glob * srcs
            frames.append(msg(143, 0, struct.pack('>HH', 0, 2) + rec + rec))
    frames += [msg(143, 0, struct.pack('>HH', 0, 3) + b'\x01\x00\x00\x09' + bytes(16)), msg(143, 0, b'\x00\x00'),
               msg(143, 0, struct.pack('>HH', 0, 1) + b'\x01\x00')]
    # Neighbour discovery
    options = [opt(1, b'\x00\x11\x22\x33\x44\x55'), opt(2, b'\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99'),
               opt(1, b''), opt(2, b'\x01'),
               opt(3, bytes([64, 0xc0]) + struct.pack('>II', 0xffffffff, 3600) + bytes(4) + glob),
               opt(3, bytes([48, 0x20]) + struct.pack('>II', 86400, 0) + bytes(4) + glob + bytes(8)),
               opt(3, bytes([64, 0x00]) + struct.pack('>II', 59, 61)), opt(4, bytes(6) + quoted_udp),
               opt(5, b'\x00\x00' + struct.pack('>I', 1500)), opt(5, b'\x00\x00' + struct.pack('>I', 1500) + bytes(8)),
               opt(25, b'\x00\x00' + struct.pack('>I', 600) + glob + lla), opt(25, b'\x00\x00' + struct.pack('>I', 600)),
               opt(31, b'\x00\x00' + struct.pack('>I', 0xffffffff) + name(b'example', b'com') + name(b'lab')),
               opt(31, b'\x00\x00' + struct.pack('>I', 30) + b'\x07exam'), opt(7, b'\x00\x00' + struct.pack('>I', 1000)),
               opt(8, b'\x00\x00\x00\x0a\x0e\x10'), opt(24, bytes([0, 0x08]) + struct.pack('>I', 1800)),
               opt(24, bytes([48, 0x18]) + struct.pack('>I', 1800) + b'\x20\x01\x0d\xb8\x00\x01\x00\x00'),
               opt(24, bytes([64, 0x10]) + struct.pack('>I', 0xffffffff) + glob), opt(24, bytes([64, 0x18]) + struct.pack('>I', 1) + glob + bytes(8)),
               opt(14, b'abcdef'), opt(200, b'\x01\x02\x03\x04\x05\x06'), b'\x01\x00' + bytes(6), b'\x05\x08' + bytes(6)]
    ra = struct.pack('>BBHII', 64, 0xd8, 1800, 30000, 1000)
    bodies = [(133, bytes(4)), (134, ra), (134, struct.pack('>BBHII', 0, 0x00, 0, 0, 0)), (134, struct.pack('>BBHII', 255, 0x18, 9000, 1, 2)),
              (135, bytes(4) + glob), (136, b'\xe0\x00\x00\x00' + glob), (136, b'\x00\x00\x00\x00' + glob), (137, bytes(4) + glob + lla)]
    for kind, body in bodies:
        frames.append(msg(kind, 0, body))
        for i in range(0, len(options), 5):
            frames.append(msg(kind, 0, body + b''.join(options[i:i + 5])))
    for o in options:
        frames.append(msg(134, 0, ra + o))
    frames += [msg(134, 0, ra + b'\x03\x04' + bytes(4)), msg(135, 0, bytes(4) + glob[:8]), msg(136, 0, bytes(4)),
               msg(137, 0, bytes(4) + glob), msg(134, 0, ra[:8]), msg(133, 0, b'')]
    # Router renumbering
    match = bytes([1, 6, 1, 64, 48, 64, 0, 0]) + glob
    use = bytes([64, 48, 0xc0, 0x80]) + struct.pack('>IIBxxx', 3600, 1800, 0x40) + glob
    for code in (0, 1, 255):
        for flags in (0x00, 0xf8):
            for seg in (0, 7):
                head = struct.pack('>IBBH', 42, seg, flags, 1000) + bytes(4)
                frames.append(msg(138, code, head + match + use))
    for op in range(0, 6):
        frames.append(msg(138, 0, struct.pack('>IBBH', 1, 0, 0, 0) + bytes(4) + bytes([op]) + match[1:] + use + use))
    frames += [msg(138, 1, struct.pack('>IBBH', 1, 0, 0, 0) + bytes(4) + b'\x00\x03' + bytes(2) + glob),
               msg(138, 0, struct.pack('>IBBH', 1, 0, 0, 0)), msg(138, 0, struct.pack('>IBBH', 1, 0, 0, 0) + bytes(4) + match[:10])]
    # Node information
    nonce = b'\x01\x02\x03\x04\x05\x06\x07\x08'
    for qtype in range(0, 6):
        for flags in (0, 0x3f, 0x01):
            for code, subj in ((0, glob), (1, name(b'host', b'example')), (2, b'\x0a\x00\x00\x01'), (0, glob[:4]),
                               (2, b'\x0a\x00'), (1, b''), (5, b'xy')):
                frames.append(msg(139, code, struct.pack('>HH', qtype, flags) + nonce + subj))
    frames += [msg(139, 0, struct.pack('>HH', 0, 0) + nonce), msg(139, 0, struct.pack('>HH', 0, 0)),
               msg(139, 0, struct.pack('>HH', 0, 0) + nonce + b'\x00')]
    for qtype in range(0, 6):
        for code in (0, 1, 2, 9):
            for data in (b'', struct.pack('>I', 30) + name(b'host', b'example') + name(b'other'),
                         struct.pack('>I', 30) + glob + struct.pack('>I', 60) + lla, struct.pack('>I', 30) + b'\x0a\x00\x00\x01',
                         struct.pack('>I', 30) + b'\x04host', b'\x00\x00\x00\x1e\x04host\x00\x00', bytes(3)):
                frames.append(msg(140, code, struct.pack('>HH', qtype, 0x0007) + nonce + data))
    # Inverse ND, mobility, home agent discovery
    for kind in (141, 142):
        frames.append(msg(kind, 0, bytes(4) + options[0] + options[1]))
    frames += [msg(144, 0, b'\x12\x34\x00\x00'), msg(146, 0, b'\x12\x34\x00\x00'),
               msg(145, 0, b'\x12\x34\x00\x00' + glob + lla), msg(145, 0, b'\x12\x34\x00\x00' + glob[:6]),
               msg(147, 0, b'\x12\x34\xc0\x00' + options[4]), msg(147, 0, b'\x12\x34\x00\x00'), msg(144, 0, b'\x12')]
    # RPL
    dag = b'\xfd\x00' + bytes(13) + b'\x09'
    rpl_opts = [b'\x00', b'\x01\x02\x00\x00', b'\x02\x06' + bytes(6), b'\x03\x04\x00\x40\x00\x00', b'\x04\x0e' + bytes(14),
                b'\x05\x12\x40' + bytes(17), b'\x06\x10\x00\x00' + bytes(12), b'\x07\x00', b'\x09\x01', b'\x08\x02\x00\x00']
    dio = struct.pack('>BBHBBBB', 1, 2, 256, 0x88, 4, 0, 0) + dag
    for i in range(0, len(rpl_opts), 3):
        frames.append(msg(155, 1, dio + b''.join(rpl_opts[i:i + 3])))
    for mop in (0x00, 0x08, 0x18, 0x28, 0x38, 0x07):
        frames.append(msg(155, 1, struct.pack('>BBHBBBB', 1, 2, 256, mop, 4, 0, 0) + dag))
    for flags in (0x00, 0x40, 0x80, 0xc0):
        frames.append(msg(155, 2, bytes([1, flags, 0, 7]) + (dag if flags & 0x40 else b'') + rpl_opts[1] + rpl_opts[5]))
        frames.append(msg(155, 3, bytes([1, flags & 0x80, 7, 0]) + (dag if flags & 0x80 else b'')))
    frames += [msg(155, 0, b'\x00\x00' + rpl_opts[1]), msg(155, 0x80, bytes(8)), msg(155, 0x81, bytes(8)), msg(155, 0x82, bytes(8)),
               msg(155, 0x83, bytes(8)), msg(155, 0x8a, bytes(8)), msg(155, 9, bytes(8)), msg(155, 2, b'\x01\x40'),
               msg(155, 2, b'\x01\x40\x00\x07\xfd'), msg(155, 3, b'\x01\x80\x07\x00\xfd'), msg(155, 3, b'\x01'),
               msg(155, 1, dio[:10]), msg(155, 1, dio + b'\x02\x09\x00'), msg(155, 1, dio + b'\x02')]
    frames += [ether(0x86dd, ip6(58, b'', plen=0)), ether(0x86dd, ip6(58, b'\x80'))]
    frames += cuts(msg(134, 0, ra + b''.join(options[:6])), 14 + 40)
    return DLT_EN10MB, frames, ['', '-v', '-vvv']


def ospf():
    """print-ospf.c, OSPFv2 packets, every LSA type, opaque TE, grace and RI LSAs, LLS."""
    rid, area = b'\x0a\x00\x00\x01', b'\x00\x00\x00\x01'

    def packet(kind, body, auth=0, authdata=bytes(8), version=2, area=area, extra=b'', length=None):
        total = 24 + len(body) if length is None else length
        head = struct.pack('>BBH', version, kind, total) + rid + area + struct.pack('>HH', 0, auth) + authdata
        return ether(0x0800, ipv4(89, head + body + extra, dst=b'\xe0\x00\x00\x05'))

    def lsa(kind, body, lsid=b'\x0a\x00\x00\x09', options=0x02, length=None):
        return struct.pack('>HBB', 10, options, kind) + lsid + rid + struct.pack('>IHH', 0x80000001, 0x1234,
                                                                              20 + len(body) if length is None else length) + body

    def tlv(kind, data, length=None):
        return struct.pack('>HH', kind, len(data) if length is None else length) + data + bytes(-len(data) % 4)

    bw = struct.pack('>f', 1.25e8)
    te_sub = [tlv(1, b'\x01'), tlv(1, b'\x02'), tlv(1, b'\x07'), tlv(1, b''), tlv(2, b'\x0a\x00\x00\x02'),
              tlv(3, b'\x0a\x00\x00\x03\x0a\x00\x00\x04'), tlv(4, b'\x0a\x00\x00\x05'), tlv(5, b'\x00\x00\x00\x0a'),
              tlv(6, bw), tlv(7, bw), tlv(8, bw * 8), tlv(8, bw * 2), tlv(9, b'\x00\x00\x00\x81'),
              tlv(11, b'\x00\x00\x00\x01\x00\x00\x00\x02'), tlv(11, b'\x00\x00\x00\x01'), tlv(14, b'\x0f\x00\x00\x00'),
              tlv(14, b'\x00'), tlv(15, b'\x01\x02\x00\x00' + bw * 8 + b'\x00\x00\x05\xdc\x00\x00\x00\x00'),
              tlv(15, b'\x33\x01\x00\x00' + bw * 8), tlv(15, b'\x01'), tlv(16, b'\x00\x00\x00\x01\x00\x00\x00\x02'),
              tlv(16, b'\x00\x00'), tlv(17, b'\x00' + bytes(3) + bw * 3), tlv(17, b'\x09' + bytes(3) + bw * 9),
              tlv(17, b'\x01'), tlv(3, b'\x0a'), tlv(6, b'\x01'), tlv(9, b'\x01'), tlv(99, b'abcd'), tlv(0, b'xyz1'),
              tlv(5, b'\x00\x00\x00\x0a', 40)]
    te_tlvs = [tlv(1, b'\x0a\x00\x00\x01'), tlv(1, b'\x0a'), tlv(1, b'\x0a\x00\x00\x01\x00\x00\x00\x00'), tlv(5, b'abcd'),
               tlv(0, b'abcd'), tlv(2, b'\x00\x00'), tlv(2, b'', 60), tlv(2, b'\x00\x01\x00\x00')]
    for i in range(0, len(te_sub), 4):
        te_tlvs.append(tlv(2, b''.join(te_sub[i:i + 4])))
    grace = [tlv(1, b'\x00\x00\x00\x78'), tlv(2, b'\x01'), tlv(2, b'\x09'), tlv(3, b'\x0a\x00\x00\x01'), tlv(1, b'\x01'),
             tlv(2, b''), tlv(3, b'\x0a'), tlv(9, b'ab'), tlv(1, b'\x00\x00\x00\x01', 40)]
    ri = [tlv(1, b'\xf0\x00\x00\x00'), tlv(1, b'\x00'), tlv(1, b'\x00\x00\x00\x01\x00\x00\x00\x01'), tlv(2, b'abcd'),
          tlv(1, b'', 40)]
    router_links = b''
    for ltype in (1, 2, 3, 4, 9):
        router_links += b'\x0a\x00\x00\x02\x0a\x00\x00\x03' + struct.pack('>BBH', ltype, 1, 10) + b'\x01\x00\x00\x14'
    lsas = [lsa(1, struct.pack('>BxH', 0x07, 5) + router_links), lsa(1, struct.pack('>BxH', 0x00, 1) + router_links[:12]),
            lsa(1, struct.pack('>BxH', 0x00, 2) + b'\x0a\x00\x00\x02\x0a\x00\x00\x03\x01\x00\x00\x0a'),
            lsa(2, b'\xff\xff\xff\x00\x0a\x00\x00\x01\x0a\x00\x00\x02'), lsa(2, b'\xff\xff'),
            lsa(3, b'\xff\xff\xff\x00\x00\x00\x00\x0a\x01\x00\x00\x14'), lsa(4, b'\x00\x00\x00\x00\x00\x00\x00\x0a'),
            lsa(3, b'\xff\xff\xff\x00\x00\x00\x00\x0a\x01\x00'),
            lsa(5, b'\xff\xff\x00\x00\x80\x00\x00\x14\x0a\x00\x00\x01\x00\x00\x00\x07\x05\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00'),
            lsa(5, b'\xff\xff\x00\x00\x00\x00\x00\x14\x00\x00\x00\x00\x00\x00\x00\x00'),
            lsa(7, b'\xff\xff\x00\x00\x80\x00\x00\x14\x0a\x00\x00\x01\x00\x00\x00\x07'),
            lsa(6, b'\x00\x00\x00\x01\x0a\x00\x00\x01\x00\x00\x00\x02\x0a\x00\x00\x02\x00\x00\x00\x07\x0a\x00\x00\x03'),
            lsa(8, b'abcd'), lsa(99, b'abcd'), lsa(1, b'', length=10), lsa(2, b'\xff\xff\xff\x00', length=200)]
    for opaque in (9, 10, 11):
        lsas.append(lsa(opaque, b''.join(te_tlvs[:4]), lsid=b'\x01\x00\x00\x07'))
    for t in te_tlvs:
        lsas.append(lsa(10, t, lsid=b'\x01\x00\x00\x07'))
    lsas += [lsa(9, b''.join(grace), lsid=b'\x03\x00\x00\x00'), lsa(10, b''.join(ri), lsid=b'\x04\x00\x00\x00'),
             lsa(10, b'abcd', lsid=b'\x63\x00\x00\x00'), lsa(10, b'\x00\x01', lsid=b'\x01\x00\x00\x00'),
             lsa(10, b'\x00\x01', lsid=b'\x03\x00\x00\x00'), lsa(10, b'\x00\x01', lsid=b'\x04\x00\x00\x00')]
    for g in grace + ri:
        lsas.append(lsa(9, g, lsid=b'\x03\x00\x00\x00'))
        lsas.append(lsa(10, g, lsid=b'\x04\x00\x00\x00'))
    frames = []
    for i in range(0, len(lsas), 4):
        frames.append(packet(4, struct.pack('>I', len(lsas[i:i + 4])) + b''.join(lsas[i:i + 4])))
    frames.append(packet(4, struct.pack('>I', 9) + lsas[0]))
    hello = b'\xff\xff\xff\x00' + struct.pack('>HBBI', 10, 0x02, 1, 40) + b'\x0a\x00\x00\x01\x0a\x00\x00\x02\x0a\x00\x00\x03'
    lls = struct.pack('>HH', 0xabcd, 9) + tlv(1, b'\x00\x00\x00\x03') + tlv(2, b'\x00\x00\x00\x05' + b'\xaa' * 16) + tlv(1, b'\x01')\
        + tlv(2, b'\x01') + tlv(7, b'ab')
    for opts in (0x02, 0x12, 0xff, 0x00):
        frames.append(packet(1, b'\xff\xff\xff\x00' + struct.pack('>HBBI', 10, opts, 1, 40) + hello[12:], extra=lls if opts & 0x10 else b''))
    frames += [packet(1, hello[:8]), packet(1, hello + b'\x0a\x00'),
               packet(1, b'\xff\xff\xff\x00' + struct.pack('>HBBI', 10, 0x12, 1, 40) + hello[12:], extra=b'\x12\x34'),
               packet(1, b'\xff\xff\xff\x00' + struct.pack('>HBBI', 10, 0x12, 1, 40) + hello[12:], auth=2,
                      authdata=b'\x00\x00\x01\x10\x00\x00\x00\x05', extra=b'\xaa' * 16 + lls)]
    for flags in (0x00, 0x07, 0x08, 0x0f):
        for opts in (0x02, 0x52):
            frames.append(packet(2, struct.pack('>HBBI', 1500, opts, flags, 0x1234) + lsas[0][:20] + lsas[3][:20],
                                 extra=lls if opts & 0x10 else b''))
    frames += [packet(2, struct.pack('>HBBI', 1500, 0x12, 0, 1), extra=b'\x00\x00\x00\x04' + tlv(1, b'\x00\x00\x00\x01')),
               packet(2, struct.pack('>HBB', 1500, 2, 0))]
    req = b''
    for kind, lsid in ((1, b'\x0a\x00\x00\x01'), (10, b'\x01\x00\x00\x07'), (9, b'\x04\x00\x00\x00'), (11, b'\x03\x00\x00\x01'), (5, b'\x0a\x00\x00\x00')):
        req += struct.pack('>I', kind) + lsid + rid
    frames += [packet(3, req), packet(3, req[:6]), packet(5, lsas[0][:20] + lsas[5][:20] + lsas[20][:20]),
               packet(5, lsas[0][:10]), packet(4, b'\x00\x00\x00\x01' + lsas[0][:12])]
    for auth, data in ((0, bytes(8)), (1, b'secret\x00\x00'), (1, b'12345678'), (2, b'\x00\x00\x01\x10\x00\x00\x00\x05'), (3, bytes(8)), (99, bytes(8))):
        frames.append(packet(1, hello, auth=auth, authdata=data, extra=b'\xaa' * 16 if auth == 2 else b''))
    frames += [packet(1, hello, area=bytes(4)), packet(9, b'abcd'), packet(0, b'abcd'), packet(1, hello, version=3),
               packet(1, hello, version=1), packet(1, hello, length=30), packet(1, hello, length=200), packet(1, b'', length=24),
               ether(0x0800, ipv4(89, b'\x02\x01\x00')), ether(0x0800, ipv4(89, b''))]
    frames += cuts(packet(4, struct.pack('>I', 2) + lsas[0] + lsas[30]), IP_START + 20)
    return DLT_EN10MB, frames, ['', '-v', '-vv']


def nfs_exchanges(transport):
    """NFS calls and their replies, matched by xid, over one transport.

    transport(payload, reply) gives the frame of an RPC message from the
    client, or from the server when reply is true."""
    xids = [0x1000]
    fh = bytes(range(32))

    def call(vers, proc, body, prog=100003):
        xids[0] += 1
        head = struct.pack('>IIIIIIIIII', xids[0], 0, 2, prog, vers, proc, 0, 0, 0, 0)
        return transport(head + (struct.pack('>I', 32) + fh if vers == 3 else fh) + body, False)

    def reply(body, stat=0, accept=0):
        head = struct.pack('>IIIII', xids[0], 1, stat, 0, 0)
        return transport(head + (struct.pack('>I', accept) if stat == 0 else b'') + body, True)

    ones = struct.pack('>I', 1) * 60
    names = (struct.pack('>I', 4) + b'abcd') * 30
    zeros = bytes(240)
    many = struct.pack('>I', 0x3f) * 60
    pairs = [(ones, b'\x00\x00\x00\x00' + ones), (names, b'\x00\x00\x00\x00' + names),
             (zeros, b'\x00\x00\x00\x00' + zeros), (many, b'\x00\x00\x00\x00' + many),
             (ones, struct.pack('>I', 70) + ones), (ones[:12], b'\x00\x00\x00\x00' + ones[:12])]
    frames = []
    for vers, procs in ((2, range(0, 19)), (3, range(0, 23)), (4, (1, 99))):
        for proc in procs:
            for req, rep in pairs:
                frames += [call(vers, proc, req), reply(rep)]
    return frames


def nfs_rejects(transport):
    """RPC replies to an NFS call that the server rejects or cannot run."""
    frames = []
    xid = 0x2000
    for stat, body in [(1, struct.pack('>III', 0, 2, 3)), (7, b'')] + [
            (1, struct.pack('>II', 1, why)) for why in (1, 2, 3, 4, 5, 6, 7, 99)] + [
            (1, struct.pack('>I', 5))] + [(0, struct.pack('>III', 0, 0, a)) for a in (1, 2, 3, 4, 5, 9)] + [
            (0, struct.pack('>II', 0, 500))]:
        xid += 1
        frames.append(transport(struct.pack('>IIIIIIIIII', xid, 0, 2, 100003, 3, 1, 0, 0, 0, 0)
                                + struct.pack('>I', 32) + bytes(32), False))
        frames.append(transport(struct.pack('>III', xid, 1, stat) + body, True))
    return frames


def nfs():
    """print-nfs.c, NFS calls and replies over UDP, TCP and IPv6."""
    a, b = b'\x0a\x00\x00\x01', b'\x0a\x00\x00\x02'
    a6, b6 = bytes(15) + b'\x01', bytes(15) + b'\x02'

    def udp4(data, rep):
        ports = (2049, 800) if rep else (800, 2049)
        src, dst = (b, a) if rep else (a, b)
        return ether(0x0800, ipv4(17, struct.pack('>HHHH', *ports, 8 + len(data), 0) + data, src=src, dst=dst))

    def udp6(data, rep):
        ports = (2049, 800) if rep else (800, 2049)
        src, dst = (b6, a6) if rep else (a6, b6)
        payload = struct.pack('>HHHH', *ports, 8 + len(data), 0) + data
        return ether(0x86dd, struct.pack('>IHBB', 0x60000000, len(payload), 17, 64) + src + dst + payload)

    def tcp4(data, rep):
        ports = (2049, 800) if rep else (800, 2049)
        src, dst = (b, a) if rep else (a, b)
        return ether(0x0800, ipv4(6, tcp(*ports, struct.pack('>I', 0x80000000 | len(data)) + data),
                                  src=src, dst=dst))
    frames = nfs_exchanges(udp4) + nfs_rejects(udp4)
    small = nfs_exchanges(udp6)
    frames += small[:20] + nfs_rejects(udp6)[:6] + nfs_exchanges(tcp4)[:20] + nfs_rejects(tcp4)[:6]
    # The calls and replies of version 3 WRITE, number 7, after the 19 of version 2.
    frames += cuts(frames[314], IP_START + 8) + [frames[314]] + cuts(frames[315], IP_START + 8)
    return DLT_EN10MB, frames, ['', '-v', '-vv', '-u']


def nfs_rpc():
    """print-nfs.c, NFS replies after -T rpc, which also print the addresses."""
    _, frames, _ = nfs()
    return DLT_EN10MB, frames[:72] + frames[562:582], ['-T rpc', '-vT rpc']


def zephyr_packet(kind=b'2', cls=b'MESSAGE', inst=b'personal', opcode=b'', sender=b'alice@EX.ORG',
                  recipient=b'bob@EX.ORG', extra=(), version=b'ZEPH0.2'):
    """A Zephyr notice, its fields separated by NUL as print-zephyr.c parses them."""
    fields = [version, b'11', kind, b'uid', b'801', b'0', b'0', b'', cls, inst, opcode,
              sender, recipient, b'', b'0', b'0', b'muid'] + list(extra)
    return b'\x00'.join(fields) + b'\x00'


def zephyr():
    """print-zephyr.c, after the UDP ports 2103 and 2104."""
    z = zephyr_packet
    triple = (b'cls', b'inst', b'')
    payloads = [
        z(), z(opcode=b'PING'), z(recipient=b''), z(sender=b''),
        z(kind=b'5', extra=[b'SENT']), z(kind=b'5', extra=[b'LOST']), z(kind=b'5'),
        z(cls=b'USER_LOCATE', opcode=b'USER_HIDE'), z(cls=b'USER_LOCATE', opcode=b'USER_UNHIDE'),
        z(cls=b'USER_LOCATE', inst=b'bob', opcode=b'USER_LOCATE'),
        z(cls=b'ZEPHYR_ADMIN', opcode=b'BRAIN_DUMP'),
        z(cls=b'ZEPHYR_CTL', inst=b'CLIENT', opcode=b'SUBSCRIBE', extra=triple + (b'c2', b'i2', b'r2')),
        z(cls=b'ZEPHYR_CTL', inst=b'CLIENT', opcode=b'SUBSCRIBE_NODEFS', extra=triple),
        z(cls=b'ZEPHYR_CTL', inst=b'CLIENT', opcode=b'UNSUBSCRIBE', extra=triple),
        z(cls=b'ZEPHYR_CTL', inst=b'CLIENT', opcode=b'SUBSCRIBE', extra=(b'only',)),
        z(kind=b'5', cls=b'ZEPHYR_CTL', inst=b'CLIENT', opcode=b'SUBSCRIBE', extra=(b'SENT',) + triple),
        z(cls=b'ZEPHYR_CTL', inst=b'CLIENT', opcode=b'GIMME'),
        z(cls=b'ZEPHYR_CTL', inst=b'CLIENT', opcode=b'GIMMEDEFS'),
        z(cls=b'ZEPHYR_CTL', inst=b'CLIENT', opcode=b'CLEARSUB'),
        z(cls=b'ZEPHYR_CTL', inst=b'CLIENT', opcode=b'FLUSH'),
        z(cls=b'ZEPHYR_CTL', inst=b'HM', opcode=b'BOOT'),
        z(cls=b'ZEPHYR_CTL', inst=b'REALM', opcode=b'ADD_SUBSCRIBE'),
        z(cls=b'ZEPHYR_CTL', inst=b'REALM', opcode=b'REQ_SUBSCRIBE'),
        z(cls=b'ZEPHYR_CTL', inst=b'REALM', opcode=b'RLM_SUBSCRIBE'),
        z(cls=b'ZEPHYR_CTL', inst=b'REALM', opcode=b'RLM_UNSUBSCRIBE'),
        z(cls=b'ZEPHYR_CTL', inst=b'REALM', opcode=b'OTHER'),
        z(cls=b'ZEPHYR_CTL', inst=b'OTHER', opcode=b'X'),
        z(cls=b'HM_CTL', opcode=b'SERVER_SHUTDOWN'),
        z(cls=b'HM_STAT', inst=b'HMST_CLIENT', opcode=b'GIMMESTATS'),
        z(cls=b'HM_STAT', inst=b'HMST_CLIENT', opcode=b'OTHER'),
        z(cls=b'WG_CTL', opcode=b'WG_REREAD'),
        z(cls=b'LOGIN', opcode=b'USER_FLUSH'),
    ] + [z(cls=b'LOGIN', opcode=e) for e in (b'NONE', b'OPSTAFF', b'REALM-VISIBLE', b'REALM-ANNOUNCED',
                                              b'NET-VISIBLE', b'NET-ANNOUNCED', b'OTHER')] + [
        z(kind=k) for k in (b'0', b'1', b'3', b'4', b'6', b'7', b'8', b'9', b'0x8', b'-1', b'+5', b' 3',
                            b'ffffffffff', b'fffffffffffffffffffff', b'zz', b'')] + [
        z(version=b'ZEPH0.3'), z(version=b'ZEPH'), z(version=b'ZEPHYR'), z(version=b'ZEP'),
        z(version=b'XEPH0.2'), z()[:40], b'ZEPH0.2', b'', b'\x00',
        z(sender=b'al\x01ce\x7f\xe9'), z(cls=b'C' * 300, inst=b'I' * 10),
        z(cls=b'ZEPHYR_CTL', inst=b'CLIENT', opcode=b'SUBSCRIBE', extra=(b'c' * 200, b'i' * 100, b'r')),
        z(kind=b'5', extra=[b'A' * 300]), z() + b'trailing',
    ]
    frames = [ether(0x0800, udp_ports(2104, 2103, p)) for p in payloads]
    frames += [ether(0x0800, udp_ports(2103, 40000, payloads[0])),
               ether(0x86dd, udp6_ports(40000, 2104, payloads[1]))]
    frames += cuts(frames[11], IP_START + 8)
    return DLT_EN10MB, frames, ['', '-v']


def ripng_entry(prefix=b'\x20\x01\x0d\xb8' + bytes(12), tag=0, plen=32, metric=1):
    return prefix + struct.pack('>HBB', tag, plen, metric)


def ripng():
    """print-ripng.c, after the UDP port 521."""
    dump = ripng_entry(bytes(16), 0, 0, 16)
    entries = (ripng_entry() + ripng_entry(b'\xfe\x80' + bytes(14), 0x1234, 64, 3)
               + ripng_entry(bytes(16), 0, 0, 16))
    payloads = [
        b'\x01\x01\x00\x00' + dump, b'\x01\x01\x00\x00' + dump + dump,
        b'\x01\x01\x00\x00' + entries, b'\x01\x01\x00\x00',
        b'\x02\x01\x00\x00' + entries, b'\x02\x01\x00\x00', b'\x02\x01\x00\x00' + entries + b'\x01\x02',
        b'\x01\x01\x00\x00' + dump[:10], b'\x02\x02\x00\x00' + entries, b'\x01\x00\x00\x00' + dump,
        b'\x03\x01\x00\x00' + entries, b'\x00\x01\x00\x00', b'\x02\x01', b'\x02',
        b'\x02\x01\x00\x00' + ripng_entry(metric=0) + ripng_entry(metric=255, plen=200),
    ]
    frames = [ether(0x86dd, udp6_ports(521, 521, p)) for p in payloads]
    frames += [ether(0x0800, udp_ports(521, 40000, payloads[4])),
               ether(0x0800, udp_ports(40000, 521, payloads[0]))]
    frames += cuts(frames[4], 14 + 40 + 8)
    return DLT_EN10MB, frames, ['', '-v', '-vv']


def wb_header(type_, flags=0):
    return struct.pack('>IIHBB', 0x0a000001, 1000, 1, type_, flags)


def wb_dop(type_, body=b'', ts=0):
    """A drawing operation, padded to four bytes as DOP_NEXT steps."""
    data = struct.pack('>IHBB', ts, len(body), 0, type_) + body
    return data + bytes(-len(data) % 4)


def wb():
    """print-wb.c, after the UDP port 4567."""
    page = struct.pack('>4sI', b'\x0a\x00\x00\x07', 3)
    ident = (struct.pack('>I', 9) + page + struct.pack('>I', 4) + page
             + struct.pack('>HH', 2, 0) + struct.pack('>4sI', b'\x0a\x00\x00\x08', 100)
             + struct.pack('>4sI', b'\x0a\x00\x00\x09', 200) + b'site\x01name')
    dops = (wb_dop(2, b'abcd') + wb_dop(3) + wb_dop(14, ts=3) + wb_dop(9, b'hello')
            + wb_dop(99) + wb_dop(15, ts=1))
    rrep = struct.pack('>I', 0x0a000005) + page + struct.pack('>II', 1, 4) + dops
    prep_state = struct.pack('>I', 1) + page + b'\x02\x00\x00\x00'
    prep_io = struct.pack('>4sI', b'\x0a\x00\x00\x08', 1) * 2
    payloads = [
        wb_header(4), wb_header(4, 1), wb_header(1) + ident, wb_header(1) + ident[:28],
        wb_header(1) + ident[:27], wb_header(1, 2) + ident[:40],
        wb_header(2) + struct.pack('>I', 0x0a000005) + page + struct.pack('>II', 5, 9),
        wb_header(2) + bytes(19),
        wb_header(3) + rrep, wb_header(3) + rrep[:20], wb_header(3) + rrep[:19],
        wb_header(3) + struct.pack('>I', 0x0a000005) + page + struct.pack('>II', 1, 6) + dops,
        wb_header(3) + struct.pack('>I', 0x0a000005) + page + struct.pack('>II', 1, 9) + dops,
        wb_header(3) + struct.pack('>I', 0x0a000005) + page + struct.pack('>II', 5, 4) + dops,
        wb_header(3) + struct.pack('>I', 0x0a000005) + page + struct.pack('>II', 4, 5) + wb_dop(14, ts=2),
        wb_header(0) + rrep[4:], wb_header(0) + rrep[4:20], wb_header(0) + rrep[4:19],
        wb_header(0) + page + struct.pack('>II', 1, 0xffffffff) + dops,
        wb_header(5) + page + struct.pack('>II', 7, 8), wb_header(5) + page + bytes(7),
        wb_header(7) + struct.pack('>I', 2) + prep_state + prep_io + prep_state + prep_io,
        wb_header(7) + struct.pack('>I', 0), wb_header(7) + b'\x00\x00\x00',
        wb_header(7) + struct.pack('>I', 3) + prep_state + prep_io,
        wb_header(6) + b'data', wb_header(255), wb_header(1)[:11], b'',
    ]
    frames = [ether(0x0800, udp_ports(40000, 4567, p)) for p in payloads]
    frames += [ether(0x0800, udp_ports(4567, 40000, payloads[0]))]
    frames += cuts(frames[2], IP_START + 8) + cuts(frames[8], IP_START + 8)
    return DLT_EN10MB, frames, ['', '-v']


def ipx_packet(dskt, data, length=None, sskt=0x4000):
    """An IPX header, print-ipx.c, struct ipxHdr, and the data after it."""
    length = 30 + len(data) if length is None else length
    return (struct.pack('>HHBBI6sHI6sH', 0xffff, length, 0, 4, 0x11223344, b'\x00\x01\x02\x03\x04\x05',
                        dskt, 0xaabbccdd, b'\x0a\x0b\x0c\x0d\x0e\x0f', sskt) + data)


def ipx():
    """print-ipx.c, after the Ethernet type 0x8137 and in Ethernet_802.3 frames."""
    sap_entry = struct.pack('>H', 4) + b'SERVER'.ljust(48, b'\x00') + bytes(10) + struct.pack('>HH', 0x451, 1)
    rip_entry = struct.pack('>IHH', 0x11223344, 1, 2)
    packets = [
        ipx_packet(0x0451, b'ncp'), ipx_packet(0x0455, b'netbios'), ipx_packet(0x0456, b'diag'),
        ipx_packet(0x0553, b'nwlink'), ipx_packet(0x1234, b'other'), ipx_packet(0x0451, b''),
        ipx_packet(0x0452, struct.pack('>HH', 1, 4)), ipx_packet(0x0452, struct.pack('>HH', 3, 0x278)),
        ipx_packet(0x0452, struct.pack('>HH', 1, 0x9999)),
        ipx_packet(0x0452, struct.pack('>H', 2) + sap_entry * 2),
        ipx_packet(0x0452, struct.pack('>H', 4) + sap_entry * 9),
        ipx_packet(0x0452, struct.pack('>H', 2) + sap_entry[:40]),
        ipx_packet(0x0452, struct.pack('>H', 2) + sap_entry[:55]),
        ipx_packet(0x0452, struct.pack('>H', 2) + sap_entry[:62]),
        ipx_packet(0x0452, struct.pack('>H', 2) + sap_entry[:1]),
        ipx_packet(0x0452, struct.pack('>H', 7)), ipx_packet(0x0452, b'\x00'),
        ipx_packet(0x0453, struct.pack('>H', 1)), ipx_packet(0x0453, struct.pack('>H', 1) + rip_entry),
        ipx_packet(0x0453, struct.pack('>H', 1) + rip_entry[:5]),
        ipx_packet(0x0453, struct.pack('>H', 2) + rip_entry * 3),
        ipx_packet(0x0453, struct.pack('>H', 2) + rip_entry * 51),
        ipx_packet(0x0453, struct.pack('>H', 2) + rip_entry + b'\x01'),
        ipx_packet(0x0453, struct.pack('>H', 9)),
        ipx_packet(0x85be, b'\x02\x05\x00\x00' + bytes(16)),
        ipx_packet(0x0451, b'ncp', length=20), ipx_packet(0x0451, b'ncp', length=200),
        ipx_packet(0x0453, struct.pack('>H', 2) + rip_entry, length=34),
    ]
    frames = [ether(0x8137, p) for p in packets]
    raw = packets[20]
    frames.append(b'\x00\x01\x02\x03\x04\x05\x00\x0a\x0b\x0c\x0d\x0e' + struct.pack('>H', len(raw)) + raw)
    frames += cuts(frames[9], 14) + head_cuts(frames[20], 13)
    return DLT_EN10MB, frames, ['', '-e', '-v']


DLT_ARCNET = 7
DLT_ARCNET_LINUX = 129


def arcnet_payloads():
    """The protocols print-arcnet.c, arcnet_encap_print, hands on to."""
    arp = struct.pack('>HHBBH', 7, 0x0800, 1, 4, 1) + b'\x05\x0a\x00\x00\x01\x00\x0a\x00\x00\x02'
    return {
        'ip': udp_ipv4(), 'ip6': udp_ipv6(), 'arp': arp, 'ipx': ipx_packet(0x0451, b'ncp'),
        'atalk': ddp(2, b'\x01\x02', snode=5), 'other': b'unknown',
    }


def arcnet():
    """print-arcnet.c, arcnet_if_print, the BSD header."""
    p = arcnet_payloads()
    frames = [
        b'\x01\x02\xf0' + p['ip'], b'\x01\x02\xf1' + p['arp'], b'\x01\x02\x80' + p['other'],
        b'\x01\x02\xd4\x00\x12\x34' + p['ip'], b'\x01\x02\xd5\x00\x12\x34' + p['arp'],
        b'\x01\x02\xd6\x00\x12\x34' + p['arp'], b'\x01\x02\xdd\x00\x12\x34' + p['atalk'],
        b'\x01\x02\xfa\x00\x12\x34' + p['ipx'], b'\x01\x02\xc4\x00\x12\x34' + p['ip6'],
        b'\x01\x02\xf7\x00\x12\x34' + p['other'], b'\x01\x02\x42\x00\x12\x34' + p['other'],
        b'\x01\x02\xd4\x01\x12\x34' + p['ip'], b'\x01\x02\xd4\x05\x12\x34' + p['ip'],
        b'\x01\x02\xd4\x02\x12\x34' + p['ip'], b'\x01\x02\xd4\x04\x12\x34' + p['ip'],
        b'\x01\x02\xd4\xff\xff\xff\xd4\x00\x56\x78' + p['ip'],
        b'\x01\x02\xd4\xff\xff\xff\xd4\x03\x56\x78' + p['ip'],
        b'\x01\x02\xd4\xff\xff\xff\xd4\x06\x56\x78' + p['ip'],
    ]
    frames += head_cuts(frames[3], 7) + head_cuts(frames[15], 11) + head_cuts(frames[0], 4)
    return DLT_ARCNET, frames, ['', '-e', '-eq', '-v']


def arcnet_linux():
    """print-arcnet.c, arcnet_linux_if_print, the Linux header with the offset."""
    p = arcnet_payloads()
    frames = [
        b'\x01\x02\x00\x00\xf0' + p['ip'], b'\x01\x02\x00\x00\xf1' + p['arp'],
        b'\x01\x02\x00\x00\x80' + p['other'],
        b'\x01\x02\x00\x00\xd4\x00\x12\x34' + p['ip'], b'\x01\x02\x00\x00\xd5\x00\x12\x34' + p['arp'],
        b'\x01\x02\x00\x00\xd6\x00\x12\x34' + p['arp'], b'\x01\x02\x00\x00\xdd\x00\x12\x34' + p['atalk'],
        b'\x01\x02\x00\x00\xfa\x00\x12\x34' + p['ipx'], b'\x01\x02\x00\x00\xc4\x00\x12\x34' + p['ip6'],
        b'\x01\x02\x00\x00\x42\x01\x12\x34' + p['other'],
    ]
    frames += head_cuts(frames[3], 9) + head_cuts(frames[0], 6)
    return DLT_ARCNET_LINUX, frames, ['', '-e', '-eq']


def rpki_pdu(type_, body=b'', session=0x1234, version=0, length=None):
    length = 8 + len(body) if length is None else length
    return struct.pack('>BBHI', version, type_, session, length) + body


def rpki_error(code, encap=b'', text=b''):
    body = struct.pack('>I', len(encap)) + encap + struct.pack('>I', len(text)) + text
    return rpki_pdu(10, body, session=code)


def rpki_rtr():
    """print-rpki-rtr.c, after the TCP port 323."""
    v4 = rpki_pdu(4, struct.pack('>BBBB4sI', 1, 16, 24, 0, b'\xc0\x00\x02\x00', 64496))
    v6 = rpki_pdu(6, struct.pack('>BBBB16sI', 0, 32, 48, 0, b'\x20\x01\x0d\xb8' + bytes(12), 65551))
    pdus = [
        rpki_pdu(0, struct.pack('>I', 7)), rpki_pdu(1, struct.pack('>I', 8)), rpki_pdu(7, struct.pack('>I', 9)),
        rpki_pdu(2), rpki_pdu(8), rpki_pdu(3), v4, v6,
        rpki_error(2, text=b'no data'), rpki_error(3, encap=rpki_pdu(1, struct.pack('>I', 1)), text=b'bad'),
        rpki_error(99, encap=rpki_error(1, text=b'inner'), text=b''),
        rpki_error(0, encap=rpki_error(1, encap=rpki_pdu(2), text=b'x'), text=b'deep'),
        rpki_error(5, encap=rpki_pdu(1, struct.pack('>I', 1))[:6], text=b'\x01text\xff'),
        rpki_error(4), rpki_pdu(9, b'unknown data'), rpki_pdu(9),
        rpki_pdu(0, struct.pack('>I', 7), version=1) + rpki_pdu(2),
        rpki_pdu(0, struct.pack('>II', 7, 8)), rpki_pdu(2, b'xx'), rpki_pdu(3, b'xx'),
        rpki_pdu(4, bytes(4)), rpki_pdu(6, bytes(4)), rpki_pdu(2, length=4), rpki_pdu(2, length=100),
        rpki_pdu(10, b'\x00\x00'), rpki_pdu(10, struct.pack('>I', 50) + bytes(8)),
        rpki_pdu(10, struct.pack('>I', 0) + struct.pack('>I', 50) + b'short'),
        rpki_pdu(10, struct.pack('>I', 0) + b'\x00\x00'), b'\x00\x02\x00',
    ]
    segments = [pdus[0] + pdus[3] + v4 + v6 + pdus[9], pdus[6] + b'\x00\x00\x00\x00'] + pdus
    frames = [ether(0x0800, ipv4(6, tcp(40000, 323, s))) for s in segments]
    frames.append(ether(0x0800, ipv4(6, tcp(323, 40000, v4))))
    frames += cuts(frames[0], TCP_START)
    return DLT_EN10MB, frames, ['', '-v', '-vv']


def vqp_tlv(type_, value, length=None):
    return struct.pack('>IH', type_, len(value) if length is None else length) + value


def vqp():
    """print-vqp.c, after the UDP port 1589."""
    mac = b'\x00\x11\x22\x33\x44\x55'
    items = [vqp_tlv(0x0c01, b'\x0a\x00\x00\x09'), vqp_tlv(0x0c02, b'Fa0/1'), vqp_tlv(0x0c03, b'vlan10'),
             vqp_tlv(0x0c04, b'domain'), vqp_tlv(0x0c05, b'\x01\x02frame'), vqp_tlv(0x0c06, mac),
             vqp_tlv(0x0c08, mac), vqp_tlv(0x0c07, b'unknown value')]

    def msg(type_, error, objs, nitems=None, version=1):
        nitems = len(objs) if nitems is None else nitems
        return struct.pack('>BBBBI', version, type_, error, nitems, 0x01020304) + b''.join(objs)
    payloads = [
        msg(1, 0, items), msg(2, 0, items[2:4]), msg(3, 3, items[:2]), msg(4, 4, []), msg(9, 5, items[6:]),
        msg(2, 7, items[:1]), msg(1, 0, items, nitems=3), msg(1, 0, items[:2], nitems=5),
        msg(1, 0, [vqp_tlv(0x0c01, b'\x0a\x00\x00\x09\x00')]), msg(1, 0, [vqp_tlv(0x0c08, mac[:5])]),
        msg(1, 0, [vqp_tlv(0x0c06, mac + b'\x00')]), msg(1, 0, [vqp_tlv(0, b'x')] + items[:1]),
        msg(1, 0, [vqp_tlv(0x0c02, b'', 0)] + items[:1]), msg(1, 0, [vqp_tlv(0x0c02, b'Fa0', 40)]),
        msg(1, 0, [b'\x00\x00\x0c']), msg(1, 0, items, version=2), msg(1, 0, [])[:7], b'',
        msg(1, 0, [vqp_tlv(0x0c02, b'port\x00\x01name\x80')]),
    ]
    frames = [ether(0x0800, udp_ports(40000, 1589, p)) for p in payloads]
    frames += [ether(0x0800, udp_ports(1589, 40000, payloads[1]))]
    frames += cuts(frames[0], IP_START + 8)
    return DLT_EN10MB, frames, ['', '-v', '-vv']


PRINTERS = [carp, mobile, egp, beep, msdp, ap1394, symantec, ipfc, enc, zep, mpcp,
            realtek, rpc, cnfp, lwapp, token, fddi, lane, ppi, bt, usb, usb_mmapped, pflog,
            wpan, wpan_ie, wpan_mp, ltalk, atalk, lwres, sll, sll2, aodv, lmp, rsvp, slow, l2tp, pgm,
            dvmrp, cfm, lspping, rx, nfs, nfs_rpc, isoclns, bgp, isakmp, wlan, radiotap, prism, avs, snmp, ppp, ppp_serial, ppp_pppd, icmp6, ospf,
            zephyr, ripng, wb, ipx, arcnet, arcnet_linux, rpki_rtr, vqp] + [
            juniper_printer(name) for name in juniper_bodies()]


def case_name(printer, args):
    suffix = args.replace('-T ' + printer, '').replace(' ', '').replace('-', '')
    return printer + ('-' + suffix if suffix else '')


def main():
    os.makedirs(OUT, exist_ok=True)
    cases = []
    for make in PRINTERS:
        linktype, packets, argsets = make()
        name = make.__name__
        with open(os.path.join(OUT, name + '.pcap'), 'wb') as f:
            f.write(pcap(linktype, packets))
        for args in argsets:
            cases.append((case_name(name, args), name + '.pcap', case_name(name, args) + '.out', args))
    with open(os.path.join(OUT, 'CASES'), 'w', newline='\n') as f:
        for case in cases:
            f.write(' '.join(case).rstrip() + '\n')
    if not os.access(ORACLE, os.X_OK):
        print('no build of the original, the expected outputs stay as they are')
        return
    env = dict(os.environ, TZ='GMT0')
    for name, pcap_name, out, args in cases:
        # The command line of TESTrun, runtest.
        cmd = [ORACLE, '-#', '-n', '-r', os.path.join(OUT, pcap_name), '-tttt'] + shlex.split(args)
        p = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        output = p.stdout
        if p.returncode:
            code = p.returncode & 0xff
            output += b'EXIT CODE %08x: dump:0 code: %d\n' % (code << 8, code)
        with open(os.path.join(OUT, out), 'wb') as f:
            f.write(output)
    print(len(cases), 'cases written')


main()
