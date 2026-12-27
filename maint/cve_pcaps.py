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
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcaplib import Cut, cuts, pcap, cksum, ether, ipv4, udp, tcp, DLT_EN10MB  # noqa: E402

OUT = os.path.join('tests', 'cve')
ORACLE = os.path.join('target', 'oracle', 'root', 'bin', 'tcpdump')

DLT_PPP = 9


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


def ah():
    """CVE-2016-7922, print-ah.c, ah_print. The sequence number after the
    SPI needs a bounds check of its own."""
    header = struct.pack('>BBHII', 17, 4, 0, 0x12345678, 7) + bytes(range(12))
    frame = ether(0x0800, ipv4(51, header + udp(1024, 2048, b'abcd')))
    return DLT_EN10MB, [frame] + cuts(frame, 14 + 20)[:len(header) + 2], ['', '-v']


def zmtp1():
    """CVE-2016-7938, print-zeromq.c, zmtp1_print_frame. A declared body
    length near 2^64 made the next frame wrap around to the same one."""
    good = b'\x06\x00hello'
    wrap = b'\xff' + struct.pack('>Q', 0xfffffffffffffff7) + b'\x00'
    frames = [
        ether(0x0800, ipv4(6, tcp(1024, 5555, good + good))),
        ether(0x0800, ipv4(6, tcp(1024, 5555, good + wrap + good))),
        ether(0x0800, ipv4(6, tcp(1024, 5555, wrap))),
        ether(0x0800, ipv4(6, tcp(1024, 5555, b'\x00' + good))),
    ]
    return DLT_EN10MB, frames + cuts(frames[1], 14 + 20 + 20), ['-T zmtp1', '-v -T zmtp1']


def dns_ttl():
    """CVE-2016-7993, util-print.c, unsigned_relts_print. Relative times at
    and above 2^31 overflowed a table of units."""
    question = b'\x01a\x00' + struct.pack('>HH', 1, 1)
    ttls = (0, 59, 86400, 0x7fffffff, 0x80000000, 0x80000001, 0xffffffff)
    answers = b''.join(b'\xc0\x0c' + struct.pack('>HHIH', 1, 1, t, 4) + b'\x0a\x00\x00\x03'
                       for t in ttls)
    dns = struct.pack('>HHHHHH', 1, 0x8180, 1, len(ttls), 0, 0) + question + answers
    return DLT_EN10MB, [ether(0x0800, ipv4(17, udp(53, 1024, dns)))], ['-vvv']


def clnp():
    """CVE-2017-5202, print-isoclns.c, clnp_print. The lengths of the
    destination and the source address need bounds checks."""
    addresses = b'\x04\x49\x00\x01\x02' + b'\x04\x49\x00\x01\x03'
    li = 9 + len(addresses)
    data = b'payload'
    pdu = struct.pack('>BBBBBHH', 0x81, li, 1, 30, 0x1c, li + len(data), 0) + addresses + data
    llc = b'\xfe\xfe\x03' + pdu
    frame = b'\x00\x01\x02\x03\x04\x05\x00\x0a\x0b\x0c\x0d\x0e' + struct.pack('>H', len(llc)) + llc
    return DLT_EN10MB, [frame] + cuts(frame, 14 + 3), ['', '-v']


def bootp():
    """CVE-2017-5203, print-bootp.c, bootp_print. The hardware address
    length needs a bounds check."""
    msg = struct.pack('>BBBBIHH', 1, 1, 6, 0, 0x01020304, 0, 0) + bytes(16)
    msg += b'\x00\x0a\x0b\x0c\x0d\x0e' + bytes(10) + bytes(64 + 128)
    msg += b'\x63\x82\x53\x63' + b'\x35\x01\x01\xff'
    frame = ether(0x0800, ipv4(17, udp(68, 67, msg)))
    return DLT_EN10MB, [frame] + cuts(frame, 14 + 20 + 8)[:16], ['', '-v']


def tunnels():
    """CVE-2017-5342, ether_print of print-ether.c in the tunnels of GRE,
    Geneve, VXLAN, VXLAN GPE and NSH. The dump of a frame with an unknown
    type ends with the captured bytes."""
    inner = ether(0x9999, bytes(range(40)))
    nsh = struct.pack('>II', 63 << 22 | 2 << 16 | 2 << 8 | 3, 0x123 << 8 | 255)
    headers = [
        (47, None, struct.pack('>HH', 0, 0x6558)),
        (17, 6081, struct.pack('>BBHI', 0, 0, 0x6558, 7 << 8)),
        (17, 4789, struct.pack('>II', 0x08 << 24, 7 << 8)),
        (17, 4790, struct.pack('>II', 0x0c << 24 | 3, 7 << 8)),
        (17, 4790, struct.pack('>II', 0x0c << 24 | 4, 7 << 8) + nsh),
    ]
    frames = []
    for proto, port, header in headers:
        payload = header + inner
        frame = ether(0x0800, ipv4(proto, udp(1024, port, payload) if port else payload))
        start = len(frame) - len(inner)
        frames += [frame] + [Cut(frame, start + n) for n in (0, 13, 14, 15, 30, 53)]
    return DLT_EN10MB, frames, ['', '-v']


CAPTURES = [ppp_hdlc, bgp_attr_set, ah, zmtp1, dns_ttl, clnp, bootp, tunnels]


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
