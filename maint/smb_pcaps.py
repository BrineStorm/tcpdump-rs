"""Writes captures for the SMB printer, which the original builds with
ENABLE_SMB and which few of its tests reach.

Usage, inside Linux from the root of the project:
    SMB=1 sh maint/build-oracle.sh
    python3 -I maint/smb_pcaps.py

Writes tests/smb/<name>.pcap and the list tests/smb/CASES, then the expected
outputs with the SMB build of the original. The messages are SMB headers
with random words and bytes for every command of smb_fns, AndX chains, the
SMB messages of the captures of the original with other commands, the
other NetBIOS session packets, NetBEUI frames and copies cut at every
length. A fixed seed keeps the captures the same on every run.
"""
import glob
import os
import re
import shlex
import struct
import subprocess
import sys

sys.stdout.reconfigure(newline='\n')

OUT = os.path.join('tests', 'smb')
ORACLE = os.path.join('target', 'oracle-smb', 'root', 'bin', 'tcpdump')

DLT_EN10MB = 1
# Ethernet, IPv4 and TCP before the NetBIOS session header.
TCP_HEADERS = 14 + 20 + 20


class Cut(bytes):
    """A packet captured up to `caplen` bytes of its length."""

    def __new__(cls, data, caplen):
        packet = super().__new__(cls, data)
        packet.caplen = caplen
        return packet


def pcap(linktype, packets):
    data = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, linktype)
    for i, p in enumerate(packets):
        caplen = p.caplen if isinstance(p, Cut) else len(p)
        data += struct.pack('<IIII', 1000 + i, i, caplen, len(p)) + p[:caplen]
    return data


class Rng:
    """A linear congruential generator, the same on every system."""

    def __init__(self, seed):
        self.state = seed

    def next(self):
        self.state = (self.state * 6364136223846793005 + 1442695040888963407) % 2**64
        return self.state >> 33

    def bytes(self, n):
        return bytes(self.next() & 0xff for _ in range(n))


def cksum(data):
    """The Internet checksum of RFC 1071."""
    if len(data) % 2:
        data += b'\x00'
    total = sum(struct.unpack('>%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff


MACS = bytes.fromhex('000000000002000000000001')


def tcp_frame(sport, dport, payload, seq):
    tcp = struct.pack('>HHIIBBHHH', sport, dport, seq, 1, 0x50, 0x18, 8192, 0, 0) + payload
    ip = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0,
                     bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    ip = ip[:10] + struct.pack('>H', cksum(ip)) + ip[12:]
    return MACS + b'\x08\x00' + ip + tcp


def llc_frame(payload):
    """An 802.3 frame with the LLC header of NetBEUI."""
    body = b'\xf0\xf0\x03' + payload
    return MACS + struct.pack('>H', len(body)) + body


def records(path):
    """The packets of a pcap file in either byte order."""
    with open(path, 'rb') as f:
        data = f.read()
    order = {b'\xd4\xc3\xb2\xa1': '<', b'\xa1\xb2\xc3\xd4': '>'}.get(data[:4])
    if order is None:
        return
    at = 24
    while at + 16 <= len(data):
        caplen = struct.unpack(order + 'I', data[at + 8:at + 12])[0]
        yield data[at + 16:at + 16 + caplen]
        at += 16 + caplen


def commands():
    """The command codes of smb_fns in print-smb.c, from the defines of smb.h."""
    with open(os.path.join('upstream', 'smb.h'), encoding='utf-8') as f:
        codes = {name: int(value, 16)
                 for name, value in re.findall(r'#define\s+(SMB\w+)\s+(0x[0-9a-fA-F]+)', f.read())}
    with open(os.path.join('upstream', 'print-smb.c'), encoding='utf-8') as f:
        source = f.read()
    table = source[source.index('smb_fns[] = {'):]
    table = table[:table.index('};')]
    return sorted({codes[name] for name in re.findall(r'\{\s*(SMB\w+),', table)})


def header(cmd, status, resp, flags2):
    return (b'\xffSMB' + bytes([cmd]) + status + bytes([resp]) + struct.pack('<H', flags2)
            + bytes(12) + struct.pack('<HHHH', 1, 2, 3, 4))


def messages(rng, seeds):
    smbs = []
    # Two codes that smb_fns lacks take its first row.
    for cmd in commands() + [0x99, 0xfe]:
        for resp in (0, 0x80):
            for shape in range(3):
                wct = [0, rng.next() % 20, 3 + rng.next() % 30][shape]
                words = rng.bytes(wct * 2)
                bcc = [0, rng.next() % 40, rng.next() % 120][shape]
                data = rng.bytes(bcc)
                flags2 = [0, 0x8000, 0x4000, 0xc001][rng.next() % 4]
                status = rng.bytes(4) if shape == 2 else bytes(4)
                smbs.append(header(cmd, status, resp, flags2) + bytes([wct]) + words
                            + struct.pack('<H', bcc) + data)
        for seed in seeds[:2]:
            smbs.append(seed[:4] + bytes([cmd]) + seed[5:])
    # AndX chains of session setup, tree connect, open, read, write and
    # locking, with offsets in and out of the message.
    for cmd in (0x73, 0x75, 0x2d, 0x2e, 0x2f, 0x24, 0xa2, 0x74):
        for resp in (0, 0x80):
            for andx in (0xff, 0x75, 0x2e, 0x73, 0x00):
                wct = 4 + rng.next() % 12
                words = bytearray(rng.bytes(wct * 2))
                words[0:2] = bytes([andx, 0])
                offset = 32 + 1 + wct * 2 + 2 + 6
                words[2:4] = struct.pack('<H', offset if rng.next() % 4 else rng.next() % 300)
                body = bytes([wct]) + bytes(words) + struct.pack('<H', 6) + rng.bytes(6)
                second = bytes([2]) + rng.bytes(4) + struct.pack('<H', 5) + rng.bytes(5)
                smbs.append(header(cmd, bytes(4), resp, 0) + body + second)
    return smbs


def session(smb):
    """A NetBIOS session message around an SMB message."""
    return b'\x00' + struct.pack('>I', len(smb))[1:] + smb


def main():
    rng = Rng(12345)
    # The SMB messages of the captures of the original.
    seeds = []
    for path in sorted(glob.glob(os.path.join('upstream', 'tests', '*.pcap'))):
        for packet in records(path):
            at = packet.find(b'\xffSMB')
            if at >= 0 and len(packet) - at >= 33 and packet[at:] not in seeds:
                seeds.append(packet[at:])
    seeds = seeds[:12]
    smbs = messages(rng, seeds)

    captures = {}
    captures['tcp445'] = [tcp_frame(*((40000, 445) if i % 2 else (445, 40000)), session(smb), i)
                          for i, smb in enumerate(smbs)]
    frames = [tcp_frame(139, 40000, session(smb), i) for i, smb in enumerate(smbs[::6])]
    # The other session packets, with lengths that agree and that do not.
    for kind in (0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x00, 0x7f):
        for n in (0, 1, 4, 34, 68, 72):
            body = rng.bytes(n)
            for flags, length in ((0, n), (1, n + 9), (0, max(n - 2, 0))):
                frames.append(tcp_frame(40000, 139, bytes([kind, flags]) + struct.pack('>H', length) + body, 7))
    captures['tcp139'] = frames
    frames = []
    for i, smb in enumerate(smbs[::4]):
        cmd = (0x00, 0x08, 0x0a, 0x0e, 0x14, 0x15, 0x16, 0x1f, 0x99)[i % 9]
        for length in (14, 44):
            nb = struct.pack('<H', length) + b'\xff\xef' + bytes([cmd]) + rng.bytes(length - 5)
            frames.append(llc_frame(nb + smb))
    for cmd in range(0x20):
        for length in (5, 14, 44, 46):
            nb = struct.pack('<H', length) + b'\xff\xef' + bytes([cmd]) + rng.bytes(length - 5)
            frames.append(llc_frame(nb + rng.bytes(cmd)))
    captures['netbeui'] = frames
    # Messages of the original cut at every length from the session header.
    frames = []
    for seed in seeds[:4]:
        frame = tcp_frame(445, 40000, session(seed), 1)
        frames += [Cut(frame, n) for n in range(TCP_HEADERS, len(frame))]
    captures['cuts'] = frames

    argsets = {'tcp445': ['', '-vvv'], 'tcp139': ['-vvv'], 'netbeui': ['', '-vvv'], 'cuts': ['-vvv']}
    os.makedirs(OUT, exist_ok=True)
    cases = []
    for name, packets in captures.items():
        with open(os.path.join(OUT, name + '.pcap'), 'wb') as f:
            f.write(pcap(DLT_EN10MB, packets))
        for args in argsets[name]:
            case = name + ('-' + args.replace('-', '').replace(' ', '') if args else '')
            cases.append((case, name + '.pcap', case + '.out', args))
    with open(os.path.join(OUT, 'CASES'), 'w', newline='\n') as f:
        for case in cases:
            f.write(' '.join(case).rstrip() + '\n')
    if not os.access(ORACLE, os.X_OK):
        print('no SMB build of the original, the expected outputs stay as they are')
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
