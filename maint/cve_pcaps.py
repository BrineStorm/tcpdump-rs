"""Writes captures for the CVEs of the original whose fixes came without a test.

Usage, inside Linux from the root of the project:
    sh maint/build-oracle.sh
    python3 -I maint/cve_pcaps.py

Writes tests/cve/<name>.pcap and the list tests/cve/CASES, then the expected
outputs with the build of the original. maint/cve_corpus.py links each
capture to its CVE in tests/CVE.txt.
"""
import os
import shlex
import struct
import subprocess
import sys

sys.stdout.reconfigure(newline='\n')

OUT = os.path.join('tests', 'cve')
ORACLE = os.path.join('target', 'oracle', 'root', 'bin', 'tcpdump')

DLT_EN10MB = 1
DLT_PPP = 9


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


def ipv4(proto, payload):
    header = struct.pack('>BBHHHBBH', 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0)
    header += b'\x0a\x00\x00\x01\x0a\x00\x00\x02'
    return header[:10] + struct.pack('>H', cksum(header)) + header[12:] + payload


def udp(sport, dport, payload):
    return struct.pack('>HHHH', sport, dport, 8 + len(payload), 0) + payload


def tcp(sport, dport, payload):
    return struct.pack('>HHIIBBHHH', sport, dport, 1, 2, 5 << 4, 0x18, 1000, 0, 0) + payload


def escape(data):
    """The octet escapes of PPP in HDLC-like framing, RFC 1662."""
    out = b''
    for b in data:
        out += bytes([0x7d, b ^ 0x20]) if b in (0x7d, 0x7e) else bytes([b])
    return out


def ppp_hdlc():
    """CVE-2014-9140 and CVE-2024-2397, print-ppp.c, ppp_hdlc. A protocol
    field of 0x7e?? makes the printer remove the escapes into a buffer of
    its own and print the frame from there."""
    ip = ipv4(17, udp(1024, 2048, b'\x7e\x7d\x00\x7d\x7e'))
    frames = [
        # A one-byte protocol field, IPv4.
        b'\xff\x03\x7e\x21' + escape(ip),
        # Address and control bytes, the second one escaped, then IPv4.
        b'\xff\x03\x7e\xff\x7d\x23\x00\x21' + escape(ip),
        # A two-byte protocol field, IPv4.
        b'\xff\x03\x7e\x00\x21' + escape(ip),
        # A protocol field that is an escape code again.
        b'\xff\x03\x7e\x7e\x7d\x5e\x21' + escape(ip),
        b'\xff\x03\x7e\xff\x03\x7e\x21',
        # An escape as the last byte.
        b'\xff\x03\x7e\x21' + escape(ip) + b'\x7d',
        b'\xff\x03\x7e\x7d',
        b'\xff\x03\x7e\x21',
        b'\xff\x03\x7e\x00',
    ]
    return DLT_PPP, frames + cuts(frames[0], 2), ['', '-v']


def bgp_attr(flags, atype, value):
    length = struct.pack('>H' if flags & 0x10 else '>B', len(value))
    return struct.pack('>BB', flags, atype) + length + value


def bgp_update(levels):
    """A BGP UPDATE with ATTR_SET attributes nested `levels` deep."""
    attrs = bgp_attr(0x40, 1, b'\x00')
    for i in range(levels):
        attrs = bgp_attr(0xd0, 128, struct.pack('>I', 65000 + i) + attrs)
    update = struct.pack('>HH', 0, len(attrs)) + attrs
    return b'\xff' * 16 + struct.pack('>HB', 19 + len(update), 2) + update


def bgp_attr_set():
    """CVE-2018-16300, print-bgp.c, bgp_attr_print. The printer stops
    going into nested ATTR_SET attributes after ten levels."""
    frames = [ether(0x0800, ipv4(6, tcp(1024, 179, bgp_update(n)))) for n in (1, 9, 10, 11, 12)]
    return DLT_EN10MB, frames + cuts(frames[-1], 14 + 20 + 20), ['-v']


CAPTURES = [ppp_hdlc, bgp_attr_set]


def case_name(name, args):
    return name + ''.join(args.split())


def main():
    os.makedirs(OUT, exist_ok=True)
    cases = []
    for make in CAPTURES:
        linktype, packets, argsets = make()
        name = make.__name__.replace('_', '-')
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
