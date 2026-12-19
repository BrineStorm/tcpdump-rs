"""Writes the captures of tests/regress that are made from a capture of the
original instead of a fuzz case.

Usage, from the root of the project:
    python -I maint/regress_pcaps.py

maint/regress_outputs.py then writes their expected outputs.
"""
import os
import struct

TESTS = os.path.join('upstream', 'tests')
OUT = os.path.join('tests', 'regress')


def packets(path):
    """The header and the records of a little-endian pcap file."""
    data = open(path, 'rb').read()
    assert data[:4] == b'\xd4\xc3\xb2\xa1', path
    records, off = [], 24
    while off + 16 <= len(data):
        caplen = struct.unpack('<I', data[off + 8:off + 12])[0]
        records.append((data[off:off + 16], data[off + 16:off + 16 + caplen]))
        off += 16 + caplen
    return data[:24], records


def forces_negative_class():
    """print-forces.c prints an unknown LFB class with tok2str and "#%d", so a
    class above 0x7fffffff comes out negative. The LFB selectors of class 3,
    instance 1 in forces1.pcap get the class 0xff000001."""
    header, records = packets(os.path.join(TESTS, 'forces1.pcap'))
    old = b'\x00\x00\x00\x03\x00\x00\x00\x01'
    new = b'\xff\x00\x00\x01\x00\x00\x00\x01'
    out = header + b''.join(h + body.replace(old, new) for h, body in records if old in body)
    with open(os.path.join(OUT, 'forces-negative-class.pcap'), 'wb') as f:
        f.write(out)


forces_negative_class()
