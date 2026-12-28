"""Builds packets from nothing for maint/fuzz.py.

Damage to a captured packet mostly breaks a length or a checksum, so the
printers stop early and seldom see a message type that no capture has. The
packets of this module have lengths that agree with their contents, while
their types, codes, flags and values are random. Most types are ones that the
printer knows, and the sizes of the values are those of the usual fields.

BUILDERS lists the printers, each with the function that makes a message and
the place of the message in a packet. The printers that captures reach least
come from the report of maint/fuzz_cov.py.
"""
import struct

import pcaplib

DLT_NULL, DLT_EN10MB, DLT_ARCNET, DLT_RAW, DLT_FRELAY, DLT_ARCNET_LINUX, DLT_PKTAP = (
    0, 1, 7, 101, 107, 129, 258)
SIZES = [0, 1, 2, 3, 4, 4, 5, 6, 8, 8, 10, 12, 16, 16, 20, 24, 32, 40]
EDGES = [b'\x00', b'\x01', b'\x7f', b'\x80', b'\xff']


def num(rng, size):
    """A number of `size` bytes, often small or an edge."""
    kind = rng.random()
    if kind < 0.45:
        return rng.randrange(10).to_bytes(size, 'big')
    if kind < 0.6:
        return rng.choice(EDGES) * size
    return rng.randbytes(size)


def nums(rng, *sizes):
    return b''.join(num(rng, size) for size in sizes)


def pick(rng, known, limit=256):
    """One of the known values, or now and then any value below the limit."""
    return rng.choice(known) if rng.random() < 0.95 else rng.randrange(limit)


def text(rng, most=20):
    return bytes(rng.choice(b'abcdefgXYZ0189-_. ') for _ in range(rng.randint(0, most)))


def value(rng, sizes=SIZES):
    """The value of a field, a number, a text or random bytes."""
    kind = rng.random()
    if kind < 0.25:
        return text(rng)
    size = rng.choice(sizes)
    if kind < 0.6:
        return b''.join(num(rng, 1) for _ in range(size))
    return rng.randbytes(size)


def some(rng, make, most=6):
    """A few items of `make` one after another."""
    return b''.join(make() for _ in range(rng.randint(0, most)))


def pad(data, to=4):
    return data + bytes(-len(data) % to)


def tlv8(kind, data, own=0):
    """A type and a length of one byte. `own` is what the length counts of
    the header itself."""
    data = data[:255 - own]
    return bytes([kind & 0xff, len(data) + own]) + data


def tlv16(kind, data, own=0):
    return struct.pack('>HH', kind & 0xffff, len(data) + own) + data


def ip4(rng):
    return rng.choice([b'\x0a\x00\x00\x01', b'\xe0\x00\x00\x05', b'\x00' * 4, b'\xff' * 4, rng.randbytes(4)])


def ip6(rng):
    return rng.choice([b'\xfe\x80' + bytes(13) + b'\x01', b'\xff\x02' + bytes(13) + b'\x02',
                       bytes(16), bytes(10) + b'\xff\xff\x0a\x00\x00\x01', rng.randbytes(16)])


def name(rng):
    """A domain name, at times with a pointer to the start of the message."""
    labels = b''.join(tlv8(0, text(rng, 8) or b'a')[1:] for _ in range(rng.randint(0, 3)))
    return labels + rng.choice([b'\x00', b'\x00', b'\x00', b'\xc0\x0c'])


# The places of a message.

def raw_ip(rng, proto, data):
    if rng.random() < 0.7:
        return pcaplib.ipv4(proto, data)
    return struct.pack('>IHBB', 0x60000000, len(data), proto, 64) + ip6(rng) + ip6(rng) + data


def ip(proto):
    return DLT_RAW, lambda rng, data: raw_ip(rng, proto, data)


def udp(*ports):
    def place(rng, data):
        ends = [rng.choice(ports), rng.choice([40000, rng.choice(ports)])]
        rng.shuffle(ends)
        return raw_ip(rng, 17, pcaplib.udp(*ends, data))
    return DLT_RAW, place


def tcp(*ports):
    def place(rng, data):
        ends = [rng.choice(ports), 40000]
        rng.shuffle(ends)
        return raw_ip(rng, 6, pcaplib.tcp(*ends, data))
    return DLT_RAW, place


def ether(ethertype):
    return DLT_EN10MB, lambda rng, data: pcaplib.ether(ethertype, data)


def snap(oui, pid):
    def place(rng, data):
        body = b'\xaa\xaa\x03' + struct.pack('>I', oui)[1:] + struct.pack('>H', pid) + data
        return pcaplib.ether(len(body), body)
    return DLT_EN10MB, place


def link(dlt):
    return dlt, lambda rng, data: data


# The messages.

def forces(rng):
    """print-forces.c. An SCTP packet with the message in a DATA chunk."""
    def ilv():
        data = value(rng)
        return pad(num(rng, 4) + struct.pack('>I', 8 + len(data)) + data)

    def tlv(kind, data):
        return pad(tlv16(kind, data, 4))

    def path(depth=0):
        ids = rng.randint(0, 3)
        flags = rng.choice([0, 0, 1, 2, 3, 0x8000])
        data = struct.pack('>HH', flags, ids) + nums(rng, *[4] * ids)
        if flags & 1:
            data += tlv(0x111, num(rng, 4) + tlv(0x112, value(rng)))
        if flags & 2:
            data += tlv(0x117, nums(rng, 4, 4))
        inner = rng.randrange(5)
        if inner == 0 and depth < 3:
            data += some(rng, lambda: path(depth + 1), 2)
        elif inner == 1:
            data += tlv(0x112, value(rng))
        elif inner == 2:
            data += tlv(0x113, some(rng, ilv, 3))
        elif inner == 3:
            data += tlv(0x114, nums(rng, 1, 3))
        return tlv(0x110, data)

    def oper():
        return tlv(pick(rng, list(range(1, 20)), 65536), some(rng, path, 2))

    def top():
        kind = rng.randrange(5)
        if kind == 0:
            return tlv(0x0001, tlv(0x115, some(rng, ilv, 3)) + tlv(0x116, value(rng)))
        if kind == 1:
            return tlv(rng.choice([0x0010, 0x0011]), num(rng, 4))
        return tlv(0x1000, nums(rng, 4, 4) + some(rng, oper, 3))

    body = some(rng, top, 3)
    kind = pick(rng, [1, 2, 3, 4, 5, 6, 15, 0x11, 0x13, 0x14])
    message = (bytes([0x10, kind]) + struct.pack('>H', (24 + len(body)) // 4)
               + b''.join(struct.pack('>I', rng.randrange(4) << 30 | rng.randrange(1 << 20)) for _ in range(2))
               + rng.randbytes(12) + body)
    chunk = b'\x00\x03' + struct.pack('>H', 16 + len(message)) + nums(rng, 4, 2, 2, 4) + message
    return struct.pack('>HHII', 40000, rng.choice([6704, 6705, 6706]), 1, 0) + pad(chunk)


def decnet(rng):
    """print-decnet.c."""
    def image():
        data = value(rng, [0, 1, 2, 6, 8])[:39]
        return bytes([len(data)]) + data

    def nsp():
        kind = rng.choice([0x00, 0x20, 0x40, 0x60, 0x30, 0x10, 0x04, 0x14, 0x24, 0x08,
                           0x18, 0x28, 0x38, 0x48, 0x68, rng.randrange(256)])
        acks = b''.join(struct.pack('<H', rng.choice([0x8000, 0x9000, 0xa000, 0xb000]) | rng.randrange(4096))
                        for _ in range(rng.randint(0, 2)))
        body = bytes([kind]) + nums(rng, 2, 2)
        if kind in (0x18, 0x68):
            def end():
                form = rng.randrange(4)
                return bytes([form]) + {0: num(rng, 1), 1: b'\x00' + image(),
                                        2: nums(rng, 1, 4) + image()}.get(form, num(rng, 1))
            menu = rng.randrange(16)
            return (body + num(rng, 1) + bytes([rng.randrange(4)]) + num(rng, 2) + end() + end()
                    + bytes([menu]) + some(rng, image, 4))
        if kind == 0x28:
            return body + nums(rng, 1, 1, 2) + image()
        if kind in (0x38, 0x48):
            reason = rng.choice([0, 1, 3, 4, 5, 6, 7, 8, 9, 32, 33, 34, 36, 37, 38, 39, 41, 42, 43])
            return body + struct.pack('<H', reason) + image()
        return body + acks + struct.pack('<H', rng.randrange(8192)) + value(rng)

    node = lambda: b'\xaa\x00\x04\x00' + rng.randbytes(2)
    kind = rng.randrange(9)
    if kind < 3:
        body = bytes([rng.choice([0x02, 0x0a, 0x12, 0x22])]) + rng.randbytes(4) + num(rng, 1) + nsp()
    elif kind < 5:
        body = (bytes([rng.choice([0x06, 0x26, 0x2e])]) + bytes(2) + node() + bytes(2) + node()
                + nums(rng, 1, 1, 1, 1) + nsp())
    elif kind == 5:
        info = bytes([rng.randrange(16)])
        body = b'\x01' + rng.randbytes(2) + info + nums(rng, 2, 1, 1, 1, 2, 1)
    elif kind == 6:
        flags = rng.choice([0x03, 0x05])
        body = bytes([flags]) + rng.randbytes(2) + rng.choice([b'\xaa' * 4, value(rng)])
    elif kind == 7:
        flags = rng.choice([0x07, 0x09])
        words = [rng.randrange(65536) for _ in range(rng.randint(1, 9))]
        if flags == 0x07:
            words[:2] = [len(words) - 2 & 0xffff, rng.randrange(1024)]
        data = b''.join(struct.pack('<H', w) for w in words)
        total = sum(words) + (0 if flags == 0x07 else 1)
        total = (total & 0xffff) + (total >> 16)
        body = bytes([flags]) + rng.randbytes(2) + b'\x00' + data + struct.pack('<H', total & 0xffff)
    else:
        info = bytes([rng.randrange(4) | rng.choice([0, 4, 0x20, 0x40])])
        start = b'\x02\x00\x00' + node() + info + num(rng, 2)
        if rng.random() < 0.5:
            body = b'\x0b' + start + nums(rng, 1, 1, 2, 1) + value(rng)
        else:
            body = b'\x0d' + start + num(rng, 1) + bytes(8) + node() + nums(rng, 2, 1, 1)
    if rng.random() < 0.2:
        fill = rng.randint(1, 4)
        body = bytes([0x80 | fill]) + bytes(fill - 1) + body
    return struct.pack('<H', len(body)) + body


def whiteboard(rng):
    """print-wb.c."""
    def dop():
        data = value(rng)
        return num(rng, 4) + struct.pack('>HBB', len(data), rng.randrange(4),
                                         pick(rng, list(range(1, 17)))) + pad(data)

    def dops():
        return nums(rng, 4, 4) + b''.join(struct.pack('>I', rng.randrange(5)) for _ in range(2)) + some(rng, dop, 4)

    kind = pick(rng, [0, 1, 2, 3, 4, 5, 7])
    if kind == 1:
        ids = rng.randint(0, 4)
        body = nums(rng, 4, 4, 4, 4, 4, 4) + struct.pack('>HH', ids, 0) + rng.randbytes(8 * ids) + text(rng) + b'\x00'
    elif kind == 2:
        body = nums(rng, *[4] * 5)
    elif kind == 3:
        body = num(rng, 4) + dops()
    elif kind == 5:
        body = nums(rng, *[4] * 4)
    elif kind == 7:
        count = rng.randint(0, 3)
        body = struct.pack('>I', count)
        for _ in range(count):
            ids = rng.randint(0, 3)
            body += nums(rng, 4, 4, 4) + struct.pack('>HH', ids, 0) + rng.randbytes(8 * ids)
    else:
        body = dops()
    return nums(rng, 4, 4) + struct.pack('>HBB', 1, kind, rng.randrange(4)) + body


ZEPHYR_CLASSES = {
    b'USER_LOCATE': ([b'x'], [b'USER_HIDE', b'USER_UNHIDE', b'LOCATE']),
    b'ZEPHYR_ADMIN': ([b'x'], [b'STATS']),
    b'ZEPHYR_CTL': ([b'CLIENT', b'HM', b'REALM'],
                    [b'SUBSCRIBE', b'SUBSCRIBE_NODEFS', b'UNSUBSCRIBE', b'GIMME', b'GIMMEDEFS', b'CLEARSUB',
                     b'BOOT', b'ADD_SUBSCRIBE', b'REQ_SUBSCRIBE', b'RLM_SUBSCRIBE', b'RLM_UNSUBSCRIBE']),
    b'HM_CTL': ([b'CLIENT', b'SERVER'], [b'FLUSH']),
    b'HM_STAT': ([b'HMST_CLIENT', b'x'], [b'GIMMESTATS', b'x']),
    b'WG_CTL': ([b'USER'], [b'REREAD']),
    b'LOGIN': ([b'x'], [b'USER_FLUSH', b'NONE', b'OPSTAFF', b'REALM-VISIBLE', b'NET-ANNOUNCED', b'x']),
    b'MESSAGE': ([b'PERSONAL', b''], [b'', b'PING']),
}


def zephyr(rng):
    """print-zephyr.c."""
    cls = rng.choice(list(ZEPHYR_CLASSES))
    insts, opcodes = ZEPHYR_CLASSES[cls]
    number = lambda n: b'0x%08X' % n
    fields = [rng.choice([b'ZEPH0.2', b'ZEPH0.2', b'ZEPH0.2', b'ZEPH0.1', b'ZEPH1.0']), number(17),
              number(rng.randrange(10)), b'0x12345678 0x00000001 0x00000002', number(2104), number(1),
              number(4), b'auth', cls, rng.choice(insts), rng.choice(opcodes), text(rng), text(rng),
              b'default', number(0), b'', b'0x1', rng.choice([b'SENT', b'LOST', b'c']), b'i', b'r']
    return b'\x00'.join(fields[:rng.choice([20, 20, 20, 18, 17, rng.randint(1, 20)])]) + b'\x00'


def vqp(rng):
    """print-vqp.c."""
    count = rng.randint(0, 5)
    objects = b''
    for _ in range(count):
        kind = pick(rng, [0x0c01, 0x0c02, 0x0c03, 0x0c04, 0x0c05, 0x0c06, 0x0c08], 65536)
        data = value(rng, {0x0c01: [4], 0x0c06: [6], 0x0c08: [6]}.get(kind, SIZES))
        objects += struct.pack('>IH', kind, len(data)) + data
    return bytes([1, pick(rng, [1, 2, 3, 4]), rng.choice([0, 3, 4, 5, 9]), count]) + num(rng, 4) + objects


def timed(rng):
    """print-timed.c."""
    return bytes([pick(rng, list(range(25))), 1]) + nums(rng, 2, 4, 4) + text(rng) + b'\x00' + bytes(rng.randrange(8))


def rpki(rng):
    """print-rpki-rtr.c."""
    def pdu(depth=0):
        kind = pick(rng, [0, 1, 2, 3, 4, 6, 7, 8, 10])
        body = {0: lambda: num(rng, 4), 1: lambda: num(rng, 4), 7: lambda: num(rng, 4),
                4: lambda: bytes([rng.randrange(2), 24, 24, 0]) + ip4(rng) + num(rng, 4),
                6: lambda: bytes([rng.randrange(2), 48, 64, 0]) + ip6(rng) + num(rng, 4)}.get(kind, bytes)()
        if kind == 10:
            inner = pdu(depth + 1) if depth < 2 and rng.random() < 0.7 else b''
            message = text(rng)
            body = struct.pack('>I', len(inner)) + inner + struct.pack('>I', len(message)) + message
        return bytes([rng.choice([0, 0, 0, 1, 2]), kind]) + num(rng, 2) + struct.pack('>I', 8 + len(body)) + body
    return pdu() + some(rng, pdu, 3)


def eigrp(rng):
    """print-eigrp.c, for IP and for IPX."""
    def tlv():
        kind = pick(rng, [1, 2, 3, 4, 5, 0x102, 0x103, 0x202, 0x203, 0x204, 0x302, 0x303], 65536)
        size = {1: 8, 4: 4, 0x102: 25, 0x103: 45, 0x202: 21, 0x203: 41, 0x204: 8, 0x302: 32, 0x303: 48}.get(kind)
        data = value(rng) if size is None else bytearray(rng.randbytes(size))
        if kind in (0x102, 0x103):
            # The prefix length and the bytes of the prefix that it needs.
            plen = rng.randrange(34)
            data[-5:] = bytes([plen]) + rng.randbytes((plen + 7) // 8)
        return tlv16(kind, bytes(data), 4)
    return b'\x02' + bytes([pick(rng, [1, 3, 4, 5, 6, 7])]) + num(rng, 2) + bytes(3) + bytes(
        [rng.randrange(4)]) + nums(rng, 4, 4, 2, 2) + some(rng, tlv)


def ipx(rng):
    """print-ipx.c."""
    socket = pick(rng, [0x0451, 0x0452, 0x0453, 0x0455, 0x0456, 0x0553, 0x85be], 65536)
    if socket == 0x0452:
        kind = pick(rng, [1, 2, 3, 4], 65536)
        body = struct.pack('>H', kind)
        if kind in (1, 3):
            body += num(rng, 2) + text(rng)
        else:
            body += some(rng, lambda: num(rng, 2) + text(rng).ljust(48, b'\x00')[:48] + nums(rng, 4, 6, 2, 2), 4)
    elif socket == 0x0453:
        body = struct.pack('>H', pick(rng, [1, 2], 65536)) + some(rng, lambda: nums(rng, 4, 2, 2), 5)
    else:
        body = eigrp(rng) if socket == 0x85be else value(rng)
    return (b'\xff\xff' + struct.pack('>H', 30 + len(body)) + nums(rng, 1, 1, 4, 6) + struct.pack('>H', socket)
            + nums(rng, 4, 6, 2) + body)


def arcnet_body(rng):
    kind = pick(rng, [240, 241, 212, 213, 214, 221, 250, 0xc4, 0x80])
    if kind in (240, 212):
        body = pcaplib.ipv4(17, pcaplib.udp(1000, 9, value(rng)))
    elif kind in (241, 213, 214):
        body = arp(rng)
    else:
        body = ipx(rng) if kind == 250 else value(rng)
    return kind, body


def arcnet(rng):
    """print-arcnet.c, arcnet_if_print."""
    kind, body = arcnet_body(rng)
    header = rng.randbytes(2) + bytes([kind])
    if kind not in (240, 241, 0x80):
        flag = rng.choice([0, 0, 0, 1, 2, 3, 4, 0xff])
        header += bytes([flag]) + num(rng, 2)
        if flag == 0xff:
            header += bytes([rng.randrange(4)]) + num(rng, 2)
    return header + body


def arcnet_linux(rng):
    """print-arcnet.c, arcnet_linux_if_print."""
    kind, body = arcnet_body(rng)
    header = rng.randbytes(2) + bytes(2) + bytes([kind])
    return header + (b'' if kind in (240, 241) else num(rng, 3)) + body


def arp(rng):
    """print-arp.c."""
    hrd = pick(rng, [1, 6, 15, 19, 24, 32, 37], 65536)
    if hrd == 19:
        # An address of ATM has the type and the length in one byte.
        sizes = [rng.choice([0, 0x14, 0x48, 8, 4]) for _ in range(6)]
        sizes[2] = rng.choice([0, 4])
        sizes[5] = rng.choice([0, 4])
        body = struct.pack('>HHBBHBBBB', hrd, 0x0800, sizes[0], sizes[1], pick(rng, [1, 2, 8, 9, 10], 65536),
                           sizes[2], sizes[3], sizes[4], sizes[5])
        return body + b''.join(rng.randbytes(size & 0x3f) for size in sizes)
    halen, palen = rng.choice([6, 6, 6, 8, 20, 0]), rng.choice([4, 4, 4, 4, 16, 0])
    return (struct.pack('>HHBBH', hrd, pick(rng, [0x0800, 0x0800, 0x1000], 65536), halen, palen,
                        pick(rng, list(range(1, 11)), 65536))
            + rng.randbytes(halen) + (ip4(rng) if palen == 4 else rng.randbytes(palen))
            + rng.randbytes(halen) + (ip4(rng) if palen == 4 else rng.randbytes(palen)))


def olsr(rng):
    """print-olsr.c."""
    def message():
        kind = pick(rng, [1, 2, 3, 4, 128, 130, 201, 202])
        addr = rng.choice([4, 4, 16])
        if kind in (1, 201):
            step = addr + (4 if kind == 201 else 0)
            body = nums(rng, 2, 1, 1)
            for _ in range(rng.randint(0, 3)):
                count = rng.randint(0, 3)
                body += bytes([rng.randrange(16), 0]) + struct.pack('>H', 4 + step * count) + rng.randbytes(step * count)
        elif kind in (2, 202):
            body = nums(rng, 2, 2) + rng.randbytes((addr + (4 if kind == 202 else 0)) * rng.randint(0, 4))
        elif kind == 130:
            count = rng.randint(0, 3)
            body = struct.pack('>HH', 1, count)
            for _ in range(count):
                label = text(rng)
                body += struct.pack('>HH', rng.randrange(4), len(label)) + rng.randbytes(addr) + pad(label)
        elif kind == 4:
            body = b''.join(rng.choice([bytes(4), b'\x0a\x01\x00\x00', b'\x00\x01\x05\x05'])
                            + rng.choice([bytes(4), b'\xff\xff\x00\x00']) for _ in range(rng.randint(0, 6)))
        else:
            body = rng.randbytes(addr * rng.randint(0, 4))
        return (bytes([kind, rng.randrange(256)]) + struct.pack('>H', 8 + addr + len(body)) + rng.randbytes(addr)
                + nums(rng, 1, 1, 2) + body)
    body = message() + some(rng, message, 3)
    return struct.pack('>H', 4 + len(body)) + num(rng, 2) + body


def hncp(rng):
    """print-hncp.c."""
    prefix = lambda: (lambda n: bytes([n]) + rng.randbytes((n + 7) // 8))(rng.choice([0, 8, 48, 64, 96, 120, 128, 130]))
    fixed = {1: [0], 2: [4], 3: [8], 4: [8], 8: [12], 9: [8], 10: [40], 32: [5, 9], 42: [32]}

    def tlv(depth=0):
        kind = pick(rng, [1, 2, 3, 4, 5, 8, 9, 10, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 768], 65536)
        inner = lambda: some(rng, lambda: tlv(depth + 1), 3) if depth < 3 else b''
        if kind in fixed:
            data = value(rng, fixed[kind])
        elif kind == 5:
            data = rng.randbytes(20) + inner()
        elif kind == 33:
            data = inner()
        elif kind == 34:
            data = nums(rng, 4, 4) + pad(prefix()) + inner()
        elif kind == 35:
            data = nums(rng, 4, 1) + pad(prefix()) + inner()
        elif kind == 36:
            data = num(rng, 4) + ip6(rng) + inner()
        elif kind == 37:
            data = some(rng, lambda: tlv8(rng.choice([6, 42, 119, 5]), rng.choice([ip4(rng), name(rng)])), 3)
        elif kind == 38:
            data = some(rng, lambda: tlv16(rng.choice([23, 24, 31, 5]), rng.choice([ip6(rng), name(rng)])), 3)
        elif kind == 39:
            data = ip6(rng) + num(rng, 1) + name(rng) + inner()
        elif kind == 40:
            data = name(rng)
        elif kind == 41:
            data = ip6(rng) + tlv8(0, text(rng) or b'a')[1:]
        elif kind == 43:
            policy = rng.choice([0, 64, 128, 129, 130, 131, 140])
            data = bytes([policy]) + (rng.randbytes((policy + 7) // 8) if policy <= 128 else name(rng))
        else:
            data = value(rng)
        return pad(tlv16(kind, data))
    return some(rng, tlv)


def eap(rng):
    """print-eap.c."""
    frame = pick(rng, [0, 0, 0, 0, 1, 2, 3, 4])
    if frame == 0:
        code = pick(rng, [1, 1, 2, 2, 3, 4])
        body = b''
        if code in (1, 2):
            kind = pick(rng, [0, 1, 2, 3, 4, 5, 6, 13, 18, 21, 23, 43, 254, 255])
            body = bytes([kind]) + {
                3: lambda: num(rng, 1), 18: lambda: bytes([rng.choice([1, 2, 4, 5, 10, 11, 12, 13, 14])]),
                23: lambda: bytes([rng.choice([1, 2, 4, 5, 12, 13, 14])]),
                13: lambda: bytes([rng.choice([0, 0x80, 0x40, 0x20, 0xc5])]) + num(rng, 4),
                21: lambda: bytes([rng.choice([0, 0x80, 0x40, 0x20, 0xc5])]) + num(rng, 4),
                43: lambda: bytes([rng.choice([0x01, 0x81])]) + num(rng, 4) + tlv16(4, value(rng)),
            }.get(kind, lambda: value(rng))() + value(rng)
        body = bytes([code]) + num(rng, 1) + struct.pack('>H', 4 + len(body)) + body
    else:
        body = value(rng)
    return bytes([rng.randint(1, 3), frame]) + struct.pack('>H', len(body)) + body


def vtp(rng):
    """print-vtp.c."""
    kind = pick(rng, [1, 2, 2, 2, 3, 4])
    domain = text(rng, 32)
    header = bytes([rng.randint(1, 3), kind, rng.randrange(4), len(domain)]) + domain.ljust(32, b'\x00')
    if kind == 1:
        return header + num(rng, 4) + ip4(rng) + rng.randbytes(28)
    if kind == 2:
        def vlan():
            label = text(rng, 12)
            tlvs = some(rng, lambda: bytes([pick(rng, list(range(1, 11))), 1]) + num(rng, 2), 4)
            return (bytes([12 + len(pad(label)) + len(tlvs), rng.randrange(2), rng.randrange(1, 7), len(label)])
                    + nums(rng, 2, 2, 4) + pad(label) + tlvs)
        return header + num(rng, 4) + some(rng, vlan)
    return header + num(rng, 4) + value(rng)


PPTP_BODIES = {
    1: (2, 2, 4, 4, 2, 2, 64, 64), 2: (2, 1, 1, 4, 4, 2, 2, 64, 64), 3: (1, 1, 2), 4: (1, 1, 2), 5: (4,),
    6: (4, 1, 1, 2), 7: (2, 2, 4, 4, 4, 4, 2, 2, 2, 2, 64, 64), 8: (2, 2, 1, 1, 2, 4, 2, 2, 4),
    9: (2, 2, 4, 4, 2, 2, 64, 64, 64), 10: (2, 2, 1, 1, 2, 2, 2), 11: (2, 2, 4, 2, 2, 4), 12: (2, 2),
    13: (2, 1, 1, 2, 2, 128), 14: (2, 2, 4, 4, 4, 4, 4, 4), 15: (2, 2, 4, 4),
}


def pptp(rng):
    """print-pptp.c."""
    kind = pick(rng, list(PPTP_BODIES))
    body = b''.join(text(rng).ljust(size, b'\x00') if size >= 64 else num(rng, size)
                    for size in PPTP_BODIES.get(kind, ()))
    return (struct.pack('>HHIHH', 12 + len(body), rng.choice([1, 1, 1, 2]), 0x1a2b3c4d, kind, rng.choice([0, 0, 5]))
            + body)


def gre(rng):
    """print-gre.c."""
    proto = pick(rng, [0x0800, 0x86dd, 0x8847, 0x8137, 0x809b, 0x00fe, 0x6558, 0x880b], 65536)
    body = {0x0800: lambda: pcaplib.ipv4(17, pcaplib.udp(9, 9, value(rng))), 0x8137: lambda: ipx(rng),
            0x6558: lambda: pcaplib.ether(0x0806, arp(rng)),
            0x8847: lambda: struct.pack('>I', rng.randrange(1 << 20) << 12 | 0x140) + pcaplib.ipv4(1, icmp(rng)),
            }.get(proto, lambda: value(rng))()
    if rng.random() < 0.3:
        flags = 0x2001 | rng.choice([0, 0x1000]) | rng.choice([0, 0x80])
        return (struct.pack('>HHH', flags, 0x880b, len(body)) + num(rng, 2)
                + (num(rng, 4) if flags & 0x1000 else b'') + (num(rng, 4) if flags & 0x80 else b'') + body)
    flags = sum(bit for bit in (0x8000, 0x4000, 0x2000, 0x1000, 0x0800) if rng.random() < 0.4)
    data = struct.pack('>HH', flags, proto)
    if flags & 0xc000:
        data += nums(rng, 2, 2)
    data += (num(rng, 4) if flags & 0x2000 else b'') + (num(rng, 4) if flags & 0x1000 else b'')
    if flags & 0x4000:
        for _ in range(rng.randint(0, 3)):
            af = pick(rng, [0x0800, 0xfffe], 65536)
            size = rng.choice([4, 8, 12]) if af == 0x0800 else rng.choice([2, 4, 6])
            data += struct.pack('>HBB', af, rng.choice([0, 2, 4, size]), size) + rng.randbytes(size)
        data += bytes(4)
    return data + body


def icmp(rng):
    """print-icmp.c."""
    kind = pick(rng, [0, 3, 3, 3, 4, 5, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18])
    code = rng.randrange(17) if kind == 3 else rng.randrange(4)
    if kind in (3, 4, 5, 11, 12):
        proto = rng.choice([17, 6, 1])
        ports = rng.choice([53, 69, 111, 520, 40000])
        inner = pcaplib.ipv4(proto, struct.pack('>HHHH', 40000, ports, 8, 0) + bytes(100))
        body = num(rng, 4) + inner
        if rng.random() < 0.5:
            # The extensions of RFC 4884 after 128 bytes of the packet.
            objects = some(rng, lambda: (lambda d: struct.pack('>HBB', 4 + len(d), pick(rng, [1, 2, 3]), rng.randrange(256)) + d)(
                pad(value(rng))), 3)
            extension = b'\x20\x00' + bytes(2) + objects
            extension = extension[:2] + struct.pack('>H', pcaplib.cksum(extension)) + extension[4:]
            body = body.ljust(132, b'\x00')[:132] + extension
    elif kind == 9:
        count, size = rng.randint(0, 3), rng.choice([2, 2, 2, 3])
        body = bytes([count, size]) + num(rng, 2) + rng.randbytes(8 * count)
    elif kind in (13, 14):
        body = nums(rng, 2, 2, 4, 4, 4)
    elif kind in (17, 18):
        body = nums(rng, 2, 2) + rng.choice([b'\xff\xff\xff\x00', b'\xff\x00\xff\x00'])
    else:
        body = nums(rng, 2, 2) + value(rng)
    data = bytes([kind, code, 0, 0]) + body
    return data[:2] + struct.pack('>H', pcaplib.cksum(data)) + data[4:]


def igmp(rng):
    """print-igmp.c."""
    kind = pick(rng, [0x11, 0x11, 0x12, 0x16, 0x17, 0x22, 0x22, 0x13, 0x14, 0x1f, 0x1e])
    if kind == 0x22:
        count = rng.randint(0, 3)
        body = struct.pack('>HH', 0, count)
        for _ in range(count):
            sources = rng.randint(0, 3)
            body += bytes([pick(rng, [1, 2, 3, 4, 5, 6]), 0]) + struct.pack('>H', sources) + ip4(rng) + rng.randbytes(4 * sources)
    elif kind == 0x11 and rng.random() < 0.6:
        sources = rng.randint(0, 3)
        body = ip4(rng) + nums(rng, 1, 1) + struct.pack('>H', sources) + rng.randbytes(4 * sources)
    elif kind in (0x1f, 0x1e):
        body = nums(rng, 4, 4, 4, 2, 2)
    else:
        body = ip4(rng)
    data = bytes([kind]) + num(rng, 1) + bytes(2) + body
    return data[:2] + struct.pack('>H', pcaplib.cksum(data)) + data[4:]


BOOTP_SIZES = {1: [4], 2: [4], 3: [4, 8], 6: [4, 8], 28: [4], 33: [8, 16], 50: [4], 51: [4], 52: [1], 53: [1], 54: [4],
               57: [2], 58: [4], 59: [4], 61: [7, 9, 12], 81: [3, 8], 82: [6, 12], 90: [11, 20], 116: [1], 121: [5, 8, 9]}


def bootp(rng):
    """print-bootp.c."""
    def option():
        kind = rng.choice(list(BOOTP_SIZES)) if rng.random() < 0.6 else rng.randrange(1, 255)
        if kind == 53:
            return tlv8(53, bytes([rng.randrange(1, 19)]))
        if kind == 82:
            return tlv8(82, some(rng, lambda: tlv8(pick(rng, list(range(1, 13)) + [151, 152]), value(rng)), 3))
        if kind == 121:
            return tlv8(121, some(rng, lambda: (lambda n: bytes([n]) + rng.randbytes((n + 7) // 8 + 4))(rng.randrange(33)), 3))
        if kind == 125:
            return tlv8(125, num(rng, 4) + tlv8(0, some(rng, lambda: tlv8(rng.randrange(1, 6), value(rng)), 2))[1:])
        return tlv8(kind, value(rng, BOOTP_SIZES.get(kind, SIZES)))
    vendor = rng.random()
    if vendor < 0.85:
        options = b'\x63\x82\x53\x63' + some(rng, option, 12) + b'\xff'
    else:
        options = rng.choice([b'CMU\x00' + nums(rng, 1, 3, *[4] * 7), rng.randbytes(8)])
    return (bytes([rng.choice([1, 2, 3]), pick(rng, [1, 1, 6, 32]), rng.choice([6, 6, 16]), rng.randrange(3)])
            + nums(rng, 4, 2, 2) + ip4(rng) + ip4(rng) + ip4(rng) + ip4(rng) + rng.randbytes(16)
            + text(rng).ljust(64, b'\x00') + text(rng).ljust(128, b'\x00') + options)


def dhcp6(rng):
    """print-dhcp6.c."""
    def option(depth=0):
        kind = rng.randrange(1, 70) if rng.random() < 0.95 else rng.randrange(65536)
        inner = lambda: some(rng, lambda: option(depth + 1), 3) if depth < 3 else b''
        if kind in (1, 2):
            duid = rng.choice([1, 2, 3, 4])
            data = struct.pack('>H', duid) + nums(rng, 2, 4) + rng.randbytes(rng.choice([6, 6, 8, 2]))
        elif kind == 3 or kind == 25:
            data = nums(rng, 4, 4, 4) + inner()
        elif kind == 4:
            data = num(rng, 4) + inner()
        elif kind == 5:
            data = ip6(rng) + nums(rng, 4, 4) + inner()
        elif kind == 26:
            data = nums(rng, 4, 4) + bytes([rng.choice([48, 64])]) + ip6(rng) + inner()
        elif kind == 9 and depth < 3:
            data = message(depth + 1)
        elif kind in (6, 43):
            data = b''.join(struct.pack('>H', rng.randrange(1, 70)) for _ in range(rng.randint(0, 5)))
        elif kind == 8:
            data = num(rng, 2)
        elif kind == 13:
            data = struct.pack('>H', rng.randrange(12)) + text(rng)
        elif kind in (21, 24, 29, 30, 33, 51, 58, 64):
            data = name(rng)
        elif kind in (12, 22, 23, 27, 28, 31, 34, 40):
            data = b''.join(ip6(rng) for _ in range(rng.randint(1, 3)))
        elif kind == 11:
            data = nums(rng, 1, 1, 1, 8) + value(rng)
        elif kind == 56:
            data = some(rng, lambda: tlv16(rng.randrange(1, 5), rng.choice([ip6(rng), name(rng)])), 2)
        else:
            data = value(rng, [0, 1, 2, 4, 4, 8, 16])
        return tlv16(kind, data)

    def message(depth=0):
        kind = pick(rng, list(range(1, 14)))
        if kind in (12, 13):
            return bytes([kind]) + num(rng, 1) + ip6(rng) + ip6(rng) + some(rng, lambda: option(depth))
        return bytes([kind]) + num(rng, 3) + some(rng, lambda: option(depth), 8)
    return message()


def radius(rng):
    """print-radius.c."""
    def attribute():
        kind = rng.randrange(1, 256) if rng.random() < 0.3 else rng.randrange(1, 124)
        if kind == 26:
            vendor = rng.choice([9, 311, 2636, 4874, 529, 1, rng.randrange(65536)])
            return tlv8(26, struct.pack('>I', vendor) + some(rng, lambda: tlv8(num(rng, 1)[0], value(rng), 2), 3), 2)
        if kind in (97, 123):
            plen = rng.randrange(130)
            return tlv8(kind, bytes([0, plen]) + rng.randbytes((min(plen, 128) + 7) // 8), 2)
        return tlv8(kind, value(rng, [0, 1, 2, 4, 4, 4, 4, 4, 5, 6, 8, 14, 16]), 2)
    code = pick(rng, [1, 2, 3, 4, 5, 11, 12, 13, 40, 41, 42, 43, 44, 45])
    body = rng.randbytes(16) + some(rng, attribute, 12)
    return bytes([code]) + num(rng, 1) + struct.pack('>H', 4 + len(body)) + body


def lldp(rng):
    """print-lldp.c."""
    def tlv(kind, data):
        data = data[:511]
        return struct.pack('>H', kind << 9 | len(data)) + data

    def address():
        family, data = rng.choice([(1, ip4(rng)), (2, ip6(rng)), (6, rng.randbytes(6)), (num(rng, 1)[0], value(rng))])
        return bytes([1 + len(data), family]) + data

    def private():
        oui, last = rng.choice([(b'\x00\x80\xc2', 15), (b'\x00\x12\x0f', 5), (b'\x00\x12\xbb', 12),
                                (b'\x00\x1b\x21', 3), (b'\x00\x0e\xcf', 7), (b'\x00\x00\x0c', 2), (b'\x00\x01\x42', 2)])
        kind = rng.randrange(last + 1)
        data = value(rng, [1, 2, 3, 4, 5, 6, 7, 9, 13, 16, 20, 24, 25])
        if oui == b'\x00\x12\xbb' and kind == 3:
            form = rng.randint(1, 3)
            place = {1: rng.randbytes(16), 3: text(rng, 25)}.get(form)
            if place is None:
                parts = some(rng, lambda: tlv8(rng.randrange(35), text(rng)), 4)
                place = bytes([3 + len(parts), rng.randrange(3)]) + b'US' + parts
            data = bytes([form]) + place
        if oui == b'\x00\x1b\x21':
            subs = some(rng, lambda: tlv(rng.randint(1, 5), nums(rng, 1, 1, 1, 1) + value(rng, [1, 2, 6, 9, 13])), 4)
            data = subs
        return tlv(127, oui + bytes([kind]) + data)

    def optional():
        kind = pick(rng, [4, 5, 6, 7, 8, 127, 127, 127, 127], 128)
        if kind == 7:
            return tlv(7, rng.randbytes(4))
        if kind == 8:
            return tlv(8, address() + nums(rng, 1, 4) + tlv8(0, value(rng))[1:])
        return private() if kind == 127 else tlv(kind, text(rng))

    def ident(kind, last, net):
        form = rng.randrange(last + 2)
        data = address()[1:] if form == net else rng.choice([rng.randbytes(6), text(rng)])
        return tlv(kind, bytes([form]) + data)
    return ident(1, 7, 5) + ident(2, 7, 4) + tlv(3, num(rng, 2)) + some(rng, optional, 8) + bytes(2)


def cdp(rng):
    """print-cdp.c."""
    def tlv():
        kind = pick(rng, list(range(1, 0x18)), 65536)
        if kind in (2, 0x16):
            count = rng.randint(0, 3)
            data = struct.pack('>I', count)
            for _ in range(count):
                proto, addr = rng.choice([(b'\x01\x01\xcc', ip4(rng)), (b'\x01\x01\x81', rng.randbytes(5)),
                                          (b'\x02\x08\xaa\xaa\x03\x00\x00\x00\x86\xdd', ip6(rng)),
                                          (b'\x01\x02\x00\x00', value(rng))])
                data += proto + struct.pack('>H', len(addr)) + addr
        elif kind == 7:
            data = b''.join(ip4(rng) + bytes([rng.randrange(33)]) for _ in range(rng.randint(0, 3)))
        else:
            data = value(rng, {4: [4], 0x0a: [2], 0x0b: [1], 0x0e: [3], 0x0f: [3], 0x10: [2], 0x11: [4],
                               0x12: [1], 0x13: [1]}.get(kind, SIZES))
        return tlv16(kind, data, 4)
    return bytes([rng.choice([1, 2])]) + num(rng, 1) + num(rng, 2) + some(rng, tlv, 8)


def babel(rng):
    """print-babel.c."""
    def sub():
        kind = pick(rng, [0, 1, 2, 3, 128])
        return b'\x00' if kind == 0 else tlv8(kind, value(rng, [0, 1, 4, 8]))

    def message():
        kind = pick(rng, list(range(20)))
        if kind == 0:
            return b'\x00'
        ae = rng.randrange(5)
        plen = rng.choice([0, 8, 24, 32]) if ae in (0, 1) else rng.choice([0, 64, 96, 128])
        prefix = rng.randbytes((plen + 7) // 8)
        address = {1: 4, 2: 16, 3: 8}.get(ae, 0)
        src = rng.choice([0, 16, 32])
        data = {
            2: lambda: nums(rng, 2, 2, 2), 3: lambda: num(rng, 2), 4: lambda: nums(rng, 2, 2, 2),
            5: lambda: bytes([ae, 0]) + nums(rng, 2, 2) + rng.randbytes(address), 6: lambda: rng.randbytes(10),
            7: lambda: bytes([ae, 0]) + rng.randbytes(address),
            8: lambda: bytes([ae, rng.choice([0, 0x40, 0x80]), plen, rng.choice([0, 0, 1])]) + nums(rng, 2, 2, 2) + prefix,
            9: lambda: bytes([ae, plen]) + prefix,
            10: lambda: bytes([ae, plen]) + nums(rng, 2, 1, 1, 8) + prefix,
            11: lambda: nums(rng, 2, 4), 12: lambda: num(rng, 2) + rng.randbytes(16),
            13: lambda: bytes([ae, src, plen, 0]) + nums(rng, 2, 2, 2) + prefix + rng.randbytes(src // 8),
            14: lambda: bytes([ae, plen, src]) + prefix + rng.randbytes(src // 8),
            15: lambda: bytes([ae, plen]) + nums(rng, 2, 1) + bytes([src]) + num(rng, 8) + prefix + rng.randbytes(src // 8),
            16: lambda: rng.randbytes(16), 17: lambda: num(rng, 4) + rng.randbytes(8),
        }.get(kind, lambda: value(rng))()
        return tlv8(kind, data + (some(rng, sub, 3) if rng.random() < 0.4 else b''))
    body = some(rng, message, 8)
    return b'\x2a' + rng.choice([b'\x02', b'\x02', b'\x02', b'\x03']) + struct.pack('>H', len(body)) + body


def ahcp(rng):
    """print-ahcp.c."""
    def option():
        kind = pick(rng, list(range(14)))
        size = {2: 4, 3: 4}.get(kind)
        if kind == 0:
            return b'\x00'
        return tlv8(kind, rng.randbytes(size if size else rng.choice([4, 5, 16, 17, 32])))
    body = some(rng, option)
    return (b'\x2b\x01' + nums(rng, 1, 1, 4, 8, 8) + bytes([pick(rng, list(range(6))), 0])
            + struct.pack('>H', len(body)) + body)


def ldp(rng):
    """print-ldp.c."""
    def tlv():
        kind = pick(rng, [0x100, 0x101, 0x103, 0x104, 0x200, 0x201, 0x202, 0x300, 0x301, 0x302, 0x400, 0x401,
                          0x402, 0x403, 0x500, 0x501, 0x502, 0x503, 0x600, 0x8506], 65536)
        if kind == 0x100:
            data = b''
            for _ in range(rng.randint(0, 3)):
                fec = rng.choice([1, 2, 2, 3, 128, 129])
                if fec == 2:
                    af, bits = rng.choice([(1, 32), (2, 128)])
                    plen = rng.randrange(bits + 1)
                    data += b'\x02' + struct.pack('>HB', af, plen) + rng.randbytes((plen + 7) // 8)
                elif fec == 128:
                    params = some(rng, lambda: tlv8(pick(rng, [1, 2, 3, 4, 12]), value(rng, [2, 4]), 2), 3)
                    data += (b'\x80' + struct.pack('>HB', 0x8000 | rng.randrange(20), (4 + len(params)) & 0xff)
                             + num(rng, 4) + num(rng, 4) + params)
                else:
                    data += bytes([fec])
        elif kind == 0x101:
            af, size = rng.choice([(1, 4), (2, 16)])
            data = struct.pack('>H', af) + rng.randbytes(size * rng.randint(0, 3))
        elif kind == 0x503:
            data = rng.randbytes(rng.choice([8, 12]))
        else:
            data = value(rng, [1, 4, 4, 8, 10, 14, 16])
        return tlv16(kind, data)

    def message():
        body = num(rng, 4) + some(rng, tlv, 4)
        return tlv16(pick(rng, [1, 0x100, 0x200, 0x201, 0x300, 0x301, 0x400, 0x401, 0x402, 0x403, 0x404], 65536), body)
    body = ip4(rng) + num(rng, 2) + message() + some(rng, message, 3)
    return tlv16(1, body)


def dccp(rng):
    """print-dccp.c."""
    def option():
        kind = pick(rng, [0, 1, 2, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 128, 192, 193, 194])
        if kind < 32:
            return bytes([kind])
        data = value(rng, [1, 2, 4, 6, 8])
        if kind in (32, 33, 34, 35):
            data = bytes([rng.randrange(1, 12)]) + value(rng, [1, 2, 6])
        return tlv8(kind, data[:20], 2)
    kind = pick(rng, list(range(10)), 16)
    long = rng.random() < 0.7
    extra = {0: 4, 1: 12, 3: 8, 4: 8, 5: 8, 6: 8, 7: 12, 8: 8, 9: 8}.get(kind, 0) if long else (4 if kind in (3, 4) else 0)
    options = pad(some(rng, option))
    size = (16 if long else 12) + extra + len(options)
    sequence = num(rng, 1) + rng.randbytes(6) if long else rng.randbytes(3)
    return (struct.pack('>HHBBH', 40000, 5001, size // 4, rng.randrange(256), 0) + bytes([kind << 1 | long])
            + sequence + nums(rng, *[1] * extra) + options + value(rng))


def sctp(rng):
    """print-sctp.c."""
    def chunk():
        kind = pick(rng, list(range(16)) + [0x80, 0xc1])
        body = {
            0: lambda: nums(rng, 4, 2, 2, 4) + value(rng),
            3: lambda: num(rng, 4) + num(rng, 4) + struct.pack('>HH', 1, 1) + nums(rng, 2, 2, 4),
        }.get(kind, lambda: value(rng))()
        if kind in (1, 2):
            params = some(rng, lambda: pad(tlv16(pick(rng, [5, 6, 7, 9, 11, 12, 0x8000, 0xc000], 65536),
                                                 value(rng, [0, 2, 4, 16]), 4)), 5)
            body = nums(rng, 4, 4, 2, 2, 4) + params
        elif kind in (4, 5):
            body = tlv16(1, value(rng), 4)
        elif kind in (6, 9):
            body = some(rng, lambda: pad(tlv16(rng.randrange(1, 14), value(rng), 4)), 3)
        return pad(bytes([kind, rng.randrange(8)]) + struct.pack('>H', 4 + len(body)) + body)
    return struct.pack('>HHII', rng.choice([80, 5060, 2905]), 40000, 1, 0) + chunk() + some(rng, chunk, 4)


def m3ua(rng):
    """print-m3ua.c, in a DATA chunk of SCTP."""
    params = some(rng, lambda: pad(tlv16(pick(rng, [4, 6, 7, 8, 9, 11, 12, 13, 17, 18, 0x200, 0x204, 0x205, 0x210], 65536),
                                         value(rng), 4)))
    cls, last = rng.choice([(0, 1), (1, 1), (2, 6), (3, 6), (4, 4), (9, 4), (7, 3)])
    message = b'\x01\x00' + bytes([cls, rng.randrange(last + 1)]) + struct.pack('>I', 8 + len(params)) + params
    chunk = b'\x00\x03' + struct.pack('>H', 16 + len(message)) + nums(rng, 4, 2, 2) + struct.pack('>I', 3) + message
    return struct.pack('>HHII', 2905, 2905, 1, 0) + pad(chunk)


def ripng(rng):
    """print-ripng.c."""
    def entry():
        return (rng.choice([ip6(rng), ip6(rng), bytes(16)]) + num(rng, 2)
                + bytes([rng.choice([0, 48, 64, 128]), rng.choice([1, 2, 15, 16, 0xff])]))
    return bytes([pick(rng, [1, 2, 3, 4]), 1, 0, 0]) + rng.choice([entry(), bytes(19) + b'\x10']) + some(rng, entry, 4)


def tftp(rng):
    """print-tftp.c."""
    kind = pick(rng, [1, 2, 3, 4, 5, 6], 65536)
    words = b''.join(rng.choice([b'octet', b'netascii', b'blksize', b'512', text(rng)]) + b'\x00'
                     for _ in range(rng.randint(1, 5)))
    body = {3: lambda: num(rng, 2) + value(rng), 4: lambda: num(rng, 2),
            5: lambda: struct.pack('>H', rng.randrange(10)) + text(rng) + b'\x00'}.get(kind, lambda: words)()
    return struct.pack('>H', kind) + body


def telnet(rng):
    """print-telnet.c."""
    def command():
        kind = rng.randrange(236, 256)
        if kind == 250:
            option = rng.choice([24, 31, 32, 33, 35, 36, 37, 38, 39])
            data = bytes([rng.randrange(4), rng.randrange(8), rng.randrange(8)]) + rng.randbytes(rng.randrange(4)).replace(b'\xff', b'')
            return b'\xff\xfa' + bytes([option]) + data + b'\xff\xf0'
        return b'\xff' + bytes([kind]) + (bytes([rng.randrange(50)]) if 251 <= kind <= 254 else b'')
    return text(rng) + some(rng, command, 8)


RR_SIZES = {1: [4], 28: [16], 11: [5, 9], 44: [22], 13: [4], 19: [4], 108: [6], 109: [8]}


def domain(rng):
    """print-domain.c."""
    kinds = [1, 2, 5, 6, 12, 15, 16, 24, 28, 33, 35, 36, 38, 39, 41, 43, 46, 47, 48, 52, 64, 65, 249, 250, 257]

    def question():
        return name(rng) + struct.pack('>HH', pick(rng, kinds + [251, 252, 255], 65536), rng.choice([1, 1, 3, 255, 0x8001]))

    def record(kind=None):
        kind = kind or pick(rng, kinds, 65536)
        data = {
            2: lambda: name(rng), 5: lambda: name(rng), 12: lambda: name(rng), 39: lambda: name(rng),
            6: lambda: name(rng) + name(rng) + nums(rng, *[4] * 5), 15: lambda: num(rng, 2) + name(rng),
            16: lambda: some(rng, lambda: tlv8(0, text(rng))[1:], 3), 33: lambda: nums(rng, 2, 2, 2) + name(rng),
            38: lambda: (lambda n: bytes([n]) + rng.randbytes(16 - n // 8) + name(rng))(rng.randrange(129)),
            41: lambda: some(rng, lambda: tlv16(rng.randrange(1, 17), value(rng, [0, 2, 4, 8, 18])), 4),
            250: lambda: name(rng) + nums(rng, 2, 4, 2) + tlv16(0, rng.randbytes(16))[2:] + nums(rng, 2, 2, 2),
        }.get(kind, lambda: value(rng, RR_SIZES.get(kind, SIZES)))()
        return name(rng) + struct.pack('>HH', kind, rng.choice([1, 1, 1, 3, 4096, 0x8001])) + num(rng, 4) + tlv16(0, data)[2:]
    counts = [rng.randint(0, 2) for _ in range(4)]
    flags = rng.choice([0, 0x0100, 0x8180, 0x8583, 0x2800, 0xa800, rng.randrange(65536)])
    return (num(rng, 2) + struct.pack('>HHHHH', flags, *counts) + b''.join(question() for _ in range(counts[0]))
            + b''.join(record() for _ in range(sum(counts[1:]))))


def pim(rng):
    """print-pim.c, version 2."""
    v6 = rng.random() < 0.3
    addr = lambda: ip6(rng) if v6 else ip4(rng)
    unicast = lambda: bytes([2 if v6 else 1, 0]) + addr()
    group = lambda: bytes([2 if v6 else 1, 0, rng.randrange(256), rng.randrange(33)]) + addr()
    source = lambda: bytes([2 if v6 else 1, 0, rng.randrange(8), 128 if v6 else 32]) + addr()

    def hello():
        kind = pick(rng, [1, 2, 18, 19, 20, 21, 22, 24, 65001], 65536)
        data = b''.join(unicast() for _ in range(rng.randint(0, 2))) if kind in (24, 65001) else value(
            rng, {1: [2], 2: [4], 19: [4], 20: [4], 21: [4]}.get(kind, [0, 2, 4]))
        return tlv16(kind, data)

    def rps():
        count = rng.randint(0, 2)
        return group() + bytes([count, rng.randint(0, count), 0, 0]) + b''.join(
            unicast() + nums(rng, 2, 1, 1) for _ in range(count))
    kind = pick(rng, list(range(12)), 16)
    if kind in (3, 6, 7):
        count = rng.randint(0, 2)
        body = unicast() + bytes([0, count]) + num(rng, 2)
        for _ in range(count):
            joins, prunes = rng.randint(0, 2), rng.randint(0, 2)
            body += group() + struct.pack('>HH', joins, prunes) + b''.join(source() for _ in range(joins + prunes))
    else:
        body = {
            0: lambda: some(rng, hello), 2: lambda: group() + unicast(),
            1: lambda: rng.choice([bytes(4), b'\x40' + bytes(3), b'\x80' + bytes(3)]) + pcaplib.ipv4(17, pcaplib.udp(9, 9, value(rng))),
            4: lambda: nums(rng, 2, 1, 1) + unicast() + some(rng, rps, 3), 5: lambda: group() + unicast() + nums(rng, 4, 4),
            8: lambda: bytes([rng.randrange(3)]) + nums(rng, 1, 2) + unicast() + some(rng, group, 2),
            9: lambda: nums(rng, 2, 2, 2, 2) + unicast(), 10: lambda: group() + source() + unicast(),
        }.get(kind, lambda: value(rng))()
    data = bytes([0x20 | kind & 15, 0, 0, 0]) + body
    return data[:2] + struct.pack('>H', pcaplib.cksum(data)) + data[4:]


def ntp(rng):
    """print-ntp.c."""
    mode = rng.randrange(8)
    first = bytes([rng.randrange(4) << 6 | rng.randrange(1, 5) << 3 | mode])
    if mode == 6:
        data = value(rng)
        return first + bytes([rng.randrange(256)]) + nums(rng, 2, 2, 2, 2) + struct.pack('>H', len(data)) + pad(data)
    if mode == 7:
        return first + nums(rng, 1, 1, 1) + value(rng)
    return (first + bytes([rng.choice([0, 1, 2, 16])]) + nums(rng, 1, 1, 4, 4) + rng.choice([b'GPS\x00', ip4(rng)])
            + b''.join(rng.choice([bytes(8), rng.randbytes(8)]) for _ in range(4))
            + rng.choice([b'', b'', num(rng, 4), num(rng, 4) + rng.randbytes(16), num(rng, 4) + rng.randbytes(20), value(rng)]))


def frame_relay(rng):
    """print-fr.c."""
    address = rng.choice([b'\x00\x01', b'\x18\x41', b'\x00\x00\x01', b'\xfc\xf1', b'\x18\x40\x00\x03'])
    kind = rng.randrange(6)
    if kind < 3:
        def element():
            code = pick(rng, [0x01, 0x03, 0x07, 0x51, 0x53, 0x57, 0x08, 0x95])
            return bytes([code]) if code & 0x80 else tlv8(code, value(rng, [1, 2, 3, 5]))
        message = pick(rng, [0x75, 0x7d, 0x7b, 0x01, 0x05, 0x07, 0x5a])
        head = rng.choice([b'\x08\x00', b'\x09\x00', b'\x08\x02\x00\x01'])
        lock = rng.choice([b'', b'\x95'])
        return rng.choice([b'\x00\x01', b'\xfc\xf1']) + b'\x03' + head + bytes([message]) + lock + some(rng, element, 5)
    if kind == 3:
        flags = rng.choice([0x80, 0x40, 0xc0, 0xe0, 0x20]) | rng.randrange(16) << 1 & 0x1e | 1
        return address + b'\x03\xb1' + bytes([flags]) + num(rng, 1) + b'\x03\xcc' + pcaplib.ipv4(17, pcaplib.udp(9, 9, b''))
    if kind == 4:
        return address + b'\x03\x00\x80' + b'\x00\x00\x00\x08\x06' + arp(rng)
    return address + b'\x03' + bytes([pick(rng, [0xcc, 0x8e, 0x81, 0x82, 0x83, 0xb0, 0xcf, 0x08])]) + value(rng)


def tipc(rng):
    """print-tipc.c."""
    user = pick(rng, list(range(16)), 16)
    words = rng.choice([6, 8, 10, 11, 15])
    body = value(rng)
    size = words * 4 + len(body)
    first = 2 << 29 | user << 25 | words << 21 | rng.randrange(2) << 20 | size & 0x1ffff
    second = rng.randrange(8) << 29 | rng.randrange(1 << 25)
    return struct.pack('>II', first, second) + b''.join(num(rng, 4) for _ in range(words - 2)) + body


def macsec(rng):
    """print-macsec.c."""
    tci = rng.choice([0x00, 0x04, 0x08, 0x0c, 0x20, 0x2c, 0x40, 0x10, 0x50, 0x80]) | rng.randrange(4)
    body = struct.pack('>H', 0x0806) + arp(rng)
    return (bytes([tci, rng.choice([0, 0, len(body) & 63])]) + num(rng, 4)
            + (rng.randbytes(8) if tci & 0x20 else b'') + body + rng.randbytes(16))


def ip6_options(rng):
    """print-ip6opts.c, a chain of extension headers after an IPv6 header."""
    def option():
        kind = pick(rng, [0, 1, 1, 4, 5, 0xc2, 0xc9, 0xc6, 0x03, 0x04, 0x02])
        if kind == 0:
            return b'\x00'
        return tlv8(kind, value(rng, {5: [2], 0xc2: [4], 0xc9: [16], 0xc6: [8]}.get(kind, [0, 1, 2, 4])))

    data, following = icmp(rng), 58
    for kind in rng.sample([0, 60, 43, 44], rng.randint(1, 3)):
        if kind == 44:
            data = bytes([following, 0]) + struct.pack('>HI', rng.choice([0, 0, 1, 8]), 1) + data
        else:
            if kind == 43:
                form = rng.choice([0, 2, 3, 4, 253])
                count = rng.randint(0, 2)
                body = bytes([form, rng.randint(0, count)]) + nums(rng, 1, 1, 2) + b''.join(ip6(rng) for _ in range(count))
            else:
                body = some(rng, option)
            body = body + bytes(-(len(body) + 2) % 8)
            data = bytes([following, (len(body) + 2) // 8 - 1]) + body + data
        following = kind
    return struct.pack('>IHBB', 0x60000000, len(data), following, 64) + ip6(rng) + ip6(rng) + data


def pktap(rng):
    """print-pktap.c."""
    dlt, body = rng.choice([(1, pcaplib.ether(0x0806, arp(rng))), (12, pcaplib.ipv4(1, icmp(rng))),
                            (0, b'\x02\x00\x00\x00' + pcaplib.ipv4(1, icmp(rng))), (rng.randrange(300), value(rng))])
    size = rng.choice([108, 108, 108, 120, 156])
    header = (struct.pack('<II', size, rng.choice([1, 1, 1, 0, 2])) + text(rng, 23).ljust(24, b'\x00')
              + struct.pack('<IIIIIIi', rng.randrange(4), rng.choice([2, 30]), 14, 0, dlt, rng.randrange(1 << 16),
                            rng.choice([-1, 0, 500]))
              + text(rng, 19).ljust(20, b'\x00') + struct.pack('<IH2xI', 0, 1, 1) + text(rng, 19).ljust(20, b'\x00'))
    return header.ljust(size, b'\x00')[:size] + body


def null(rng):
    """print-null.c, with the family in both byte orders."""
    family = pick(rng, [2, 7, 23, 24, 26, 28, 30], 65536)
    body = {2: lambda: raw_ip(rng, 1, icmp(rng)), 23: lambda: ipx(rng)}.get(family, lambda: rng.choice([ip6_options(rng), value(rng)]))()
    return struct.pack(rng.choice(['<I', '>I']), family) + body


# The message of each printer, its place and the options that select it.
BUILDERS = {
    'forces': (forces, ip(132)),
    'decnet': (decnet, ether(0x6003)),
    'wb': (whiteboard, udp(4567), '-T', 'wb'),
    'zephyr': (zephyr, udp(2103, 2104)),
    'vqp': (vqp, udp(1589)),
    'timed': (timed, udp(525)),
    'rpki': (rpki, tcp(323)),
    'eigrp': (eigrp, ip(88)),
    'ipx': (ipx, ether(0x8137)),
    'arcnet': (arcnet, link(DLT_ARCNET)),
    'arcnet_linux': (arcnet_linux, link(DLT_ARCNET_LINUX)),
    'arp': (arp, ether(0x0806)),
    'rarp': (arp, ether(0x8035)),
    'olsr': (olsr, udp(698)),
    'hncp': (hncp, udp(8231)),
    'eap': (eap, ether(0x888e)),
    'vtp': (vtp, snap(0x00000c, 0x2003)),
    'pptp': (pptp, tcp(1723)),
    'gre': (gre, ip(47)),
    'icmp': (icmp, ip(1)),
    'igmp': (igmp, ip(2)),
    'bootp': (bootp, udp(67, 68)),
    'dhcp6': (dhcp6, udp(546, 547)),
    'radius': (radius, udp(1812, 1813, 3799)),
    'lldp': (lldp, ether(0x88cc)),
    'cdp': (cdp, snap(0x00000c, 0x2000)),
    'babel': (babel, udp(6696)),
    'ahcp': (ahcp, udp(5359)),
    'ldp': (ldp, udp(646)),
    'dccp': (dccp, ip(33)),
    'sctp': (sctp, ip(132)),
    'm3ua': (m3ua, ip(132)),
    'ripng': (ripng, udp(521)),
    'tftp': (tftp, udp(69)),
    'telnet': (telnet, tcp(23)),
    'domain': (domain, udp(53, 5353)),
    'pim': (pim, ip(103)),
    'ntp': (ntp, udp(123)),
    'fr': (frame_relay, link(DLT_FRELAY)),
    'tipc': (tipc, ether(0x88ca)),
    'macsec': (macsec, ether(0x88e5)),
    'ip6opts': (ip6_options, link(DLT_RAW)),
    'pktap': (pktap, link(DLT_PKTAP)),
    'null': (null, link(DLT_NULL)),
}


def build(rng):
    """The name of a printer, the link type of its packets, a function that
    makes one of them, and the options that select the printer."""
    printer = rng.choice(list(BUILDERS))
    make, (linktype, place), *options = BUILDERS[printer]
    return printer, linktype, lambda: place(rng, make(rng)), options
