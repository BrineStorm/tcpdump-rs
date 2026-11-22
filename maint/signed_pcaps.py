"""Writes captures with HMAC-MD5 and TCP-MD5 signatures to tests/signed.

Usage, from the root of the project:
    python3 -I maint/signed_pcaps.py

Each capture has a packet signed with the secret "secret", the same
packet with a damaged signature and the signed packet cut by a byte. The
expected outputs come from the build of the original, see
maint/build-oracle.sh, with the options that tests/signed/CASES lists.
"""
import hashlib
import hmac
import os
import struct

SECRET = b'secret'
OUT = os.path.join('tests', 'signed')


def pcap(packets):
    data = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    for i, p in enumerate(packets):
        length = len(p)
        if isinstance(p, Cut):
            p = p[:-1]
        data += struct.pack('<IIII', 1000 + i, 0, len(p), length) + p
    return data


class Cut(bytes):
    """A packet captured without its last byte."""


def ether(ethertype, payload, dst=b'\x00\x01\x02\x03\x04\x05'):
    return dst + b'\x00\x0a\x0b\x0c\x0d\x0e' + struct.pack('>H', ethertype) + payload


def ipv4(proto, payload, src=b'\x0a\x00\x00\x01', dst=b'\x0a\x00\x00\x02'):
    return struct.pack('>BBHHHBBH', 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0) + src + dst + payload


def ipv6(nxt, payload):
    src = bytes(15) + b'\x01'
    dst = bytes(15) + b'\x02'
    return struct.pack('>IHBB', 0x60000000, len(payload), nxt, 64) + src + dst + payload


def damaged(packet, at):
    """The packet with the first byte of its signature flipped."""
    return packet[:at] + bytes([packet[at] ^ 0xff]) + packet[at + 1:]


def isis():
    """An L1 LSP over LLC with an authentication TLV of type MD5."""
    lsp_id = b'\x11\x22\x33\x44\x55\x66\x00\x00'
    tlv = b'\x0a\x11\x36' + bytes(16) + b'\x89\x02r1'
    pdu_len = 27 + len(tlv)
    pdu = (b'\x83\x1b\x01\x00\x12\x01\x00\x00'
           + struct.pack('>HH', pdu_len, 1200) + lsp_id
           + struct.pack('>IHB', 7, 0x1234, 0x03) + tlv)
    sig_at = 27 + 3
    # isis_clear_checksum_lifetime clears the lifetime and the checksum.
    clear = bytearray(pdu)
    clear[10:12] = b'\x00\x00'
    clear[24:26] = b'\x00\x00'
    sig = hmac.new(SECRET, bytes(clear), hashlib.md5).digest()
    pdu = pdu[:sig_at] + sig + pdu[sig_at + 16:]
    llc = b'\xfe\xfe\x03' + pdu
    frame = (b'\x01\x80\xc2\x00\x00\x14' + b'\x00\x0a\x0b\x0c\x0d\x0e'
             + struct.pack('>H', len(llc)) + llc)
    return [frame, damaged(frame, 14 + 3 + sig_at), Cut(frame)]


def rsvp():
    """A Path message with an integrity object, RFC 2747."""
    body = b'\x80\x00' + b'\x00\x00\x00\x00\x00\x2a' + struct.pack('>Q', 99) + bytes(16)
    obj = struct.pack('>HBB', 4 + len(body), 4, 1) + body
    obj += struct.pack('>HBB', 12, 1, 1) + b'\x0a\x00\x00\x02\x11\x00\x00\x35'
    msg_len = 8 + len(obj)
    msg = struct.pack('>BBHBBH', 0x10, 1, 0xabcd, 64, 0, msg_len) + obj
    clear = bytearray(msg)
    clear[2:4] = b'\x00\x00'
    sig = hmac.new(SECRET, bytes(clear), hashlib.md5).digest()
    sig_at = 8 + 4 + 16
    msg = msg[:sig_at] + sig + msg[sig_at + 16:]
    frame = ether(0x0800, ipv4(46, msg))
    return [frame, damaged(frame, 14 + 20 + sig_at), Cut(frame)]


def tcp_segment(pseudo, payload):
    """A segment with a TCP-MD5 option, RFC 2385."""
    options = b'\x13\x12' + bytes(16) + b'\x01\x01'
    header = struct.pack('>HHIIBBHHH', 179, 50000, 1, 2, (20 + len(options)) // 4 << 4, 0x18,
                         1000, 0, 0)
    digest = hashlib.md5(pseudo + header + payload + SECRET).digest()
    return header + b'\x13\x12' + digest + b'\x01\x01' + payload


def tcp4():
    payload = b'hello'
    seg_len = 40 + len(payload)
    src, dst = b'\x0a\x00\x00\x01', b'\x0a\x00\x00\x02'
    pseudo = src + dst + b'\x00\x06' + struct.pack('>H', seg_len)
    frame = ether(0x0800, ipv4(6, tcp_segment(pseudo, payload), src, dst))
    return [frame, damaged(frame, 14 + 20 + 22), Cut(frame)]


def tcp6():
    payload = b'hello'
    seg_len = 40 + len(payload)
    pseudo = bytes(15) + b'\x01' + bytes(15) + b'\x02' + struct.pack('>I', seg_len) + b'\x00\x00\x00\x06'
    frame = ether(0x86dd, ipv6(6, tcp_segment(pseudo, payload)))
    return [frame, damaged(frame, 14 + 40 + 22)]


os.makedirs(OUT, exist_ok=True)
for name, packets in [('isis-md5', isis()), ('rsvp-md5', rsvp()), ('tcp-md5', tcp4() + tcp6())]:
    with open(os.path.join(OUT, name + '.pcap'), 'wb') as f:
        f.write(pcap(packets))
