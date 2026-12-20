"""Builds large captures for timing the port against the original.

Usage: python3 -I maint/bench_pcaps.py <out dir> [packets]

Writes http.pcap, one HTTP session of the test suite repeated, and mix.pcap,
the first 200 packets of every little-endian Ethernet capture of the test
suite, repeated. Each file has about a million packets by default.
"""
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS = os.path.join(ROOT, 'upstream', 'tests')
SNAPLEN = 262144


def records(path):
    """Returns the packet records of a little-endian Ethernet pcap file."""
    with open(path, 'rb') as f:
        data = f.read()
    if len(data) < 24 or data[:4] != b'\xd4\xc3\xb2\xa1':
        return []
    if struct.unpack('<I', data[20:24])[0] != 1:
        return []
    recs = []
    off = 24
    while off + 16 <= len(data):
        cap = struct.unpack('<I', data[off + 8:off + 12])[0]
        if cap > SNAPLEN or off + 16 + cap > len(data):
            break
        recs.append(data[off:off + 16 + cap])
        off += 16 + cap
    return recs


def write(out, name, recs, target):
    header = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, SNAPLEN, 1)
    block = b''.join(recs)
    times = max(1, target // len(recs))
    with open(os.path.join(out, name), 'wb') as f:
        f.write(header)
        for _ in range(times):
            f.write(block)
    size = (24 + len(block) * times) >> 20
    print(f'{name}: {len(recs) * times} packets, {size} MiB')


def main():
    out = sys.argv[1]
    target = int(sys.argv[2]) if len(sys.argv) > 2 else 1_000_000
    os.makedirs(out, exist_ok=True)
    write(out, 'http.pcap', records(os.path.join(TESTS, 'print-flags.pcap')), target)
    mix = []
    for name in sorted(os.listdir(TESTS)):
        if name.endswith('.pcap'):
            mix.extend(records(os.path.join(TESTS, name))[:200])
    write(out, 'mix.pcap', mix, target)


main()
