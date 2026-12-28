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
import zlib

import pcaplib

DLT_NULL, DLT_EN10MB, DLT_ARCNET, DLT_RAW, DLT_FRELAY, DLT_ARCNET_LINUX, DLT_PKTAP = (
    0, 1, 7, 101, 107, 129, 258)
DLT_PPP, DLT_MFR = 9, 182
DLT_IEEE802_15_4_WITHFCS, DLT_IEEE802_15_4_NOFCS, DLT_IEEE802_15_4_TAP = 195, 230, 283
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


def peers(record=False):
    """A client and its server. The message has the port of the server, whether
    it is a reply, and the data. With `record` some go over TCP, after the
    record mark of RPC."""
    def place(rng, message):
        port, reply, data = message
        ports, ends = [40000, port], [b'\x0a\x00\x00\x01', b'\x0a\x00\x00\x02']
        if reply:
            ports, ends = ports[::-1], ends[::-1]
        if record and rng.random() < 0.2:
            return pcaplib.ipv4(6, pcaplib.tcp(*ports, struct.pack('>I', 0x80000000 | len(data)) + data), 64, *ends)
        return pcaplib.ipv4(17, pcaplib.udp(*ports, data), 64, *ends)
    return DLT_RAW, place


def ether(ethertype):
    return DLT_EN10MB, lambda rng, data: pcaplib.ether(ethertype, data)


def snap(oui, pid):
    def place(rng, data):
        body = b'\xaa\xaa\x03' + struct.pack('>I', oui)[1:] + struct.pack('>H', pid) + data
        return pcaplib.ether(len(body), body)
    return DLT_EN10MB, place


def llc(sap):
    def place(rng, data):
        return pcaplib.ether(len(data) + 3, bytes([sap, sap, 3]) + data)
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
        size = {1: 8, 4: 4, 0x102: 25, 0x103: 45, 0x202: 24, 0x203: 41, 0x204: 8, 0x302: 32, 0x303: 48}.get(kind)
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
            header += bytes([kind, rng.randrange(4)]) + num(rng, 2)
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
    def prefix():
        if rng.random() < 0.15:
            return bytes([120]) + bytes(10) + b'\xff\xff' + rng.randbytes(3)
        bits = rng.choice([0, 8, 48, 64, 96, 120, 128, 130])
        return bytes([bits]) + rng.randbytes((bits + 7) // 8)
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
            data = pad(nums(rng, 4, 1) + prefix()) + inner()
        elif kind == 36:
            data = num(rng, 4) + ip6(rng) + inner()
        elif kind == 37:
            data = some(rng, lambda: tlv8(rng.choice([6, 42, 119, 5]), rng.choice([ip4(rng), name(rng)])), 3)
        elif kind == 38:
            data = some(rng, lambda: tlv16(rng.choice([23, 24, 31, 5]), rng.choice([ip6(rng), name(rng)])), 3)
        elif kind == 39:
            data = pad(ip6(rng) + num(rng, 1) + name(rng)) + inner()
        elif kind == 40:
            data = name(rng)
        elif kind == 41:
            data = ip6(rng) + tlv8(0, text(rng) or b'a')[1:]
        elif kind == 43:
            policy = rng.choice([0, 64, 128, 129, 130, 131, 140])
            data = bytes([policy]) + (rng.randbytes((policy + 7) // 8) if policy <= 128 else
                                      b'' if policy == 131 else name(rng))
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
        body = ppp(rng)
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
            objects = some(rng, lambda: (lambda d: struct.pack('>HBB', 4 + len(d), pick(rng, [1, 2, 3]),
                                                               rng.randrange(256)) + d)(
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


def dvmrp(rng, code):
    """print-dvmrp.c, what follows the header of eight bytes."""
    def route():
        """The routes that share a mask, whose bytes that are not zero say
        how many bytes of an address follow."""
        width = rng.randrange(1, 5)
        out = bytes([255] * (width - 1)).ljust(3, b'\x00')
        metrics = [rng.randrange(128) for _ in range(rng.randrange(3))] + [0x80 | rng.randrange(64)]
        return out + b''.join(rng.randbytes(width) + bytes([metric]) for metric in metrics)

    def neighbor():
        count = rng.randrange(4)
        flags = nums(rng, 1) if code == 6 else b''
        return ip4(rng) + nums(rng, 1, 1) + flags + bytes([count]) + b''.join(ip4(rng) for _ in range(count))

    return {1: lambda: num(rng, 4) + some(rng, lambda: ip4(rng), 3), 2: lambda: some(rng, route, 3),
            4: lambda: some(rng, neighbor, 3), 6: lambda: some(rng, neighbor, 3),
            7: lambda: ip4(rng) + ip4(rng) + num(rng, 4), 8: lambda: ip4(rng) + ip4(rng),
            9: lambda: ip4(rng) + ip4(rng)}.get(code, lambda: value(rng))()


def pim1(rng, code):
    """print-pim.c, version 1, what follows the header of eight bytes."""
    mask = lambda: rng.choice([b'\xff' * 4, b'\xff\xff\xff\x00', rng.randbytes(4)])

    def joins():
        def group():
            join, prune = rng.randrange(3), rng.randrange(3)
            return ip4(rng) + mask() + struct.pack('>HH', join, prune) + b''.join(
                bytes([rng.randrange(8), rng.randrange(256)]) + ip4(rng) for _ in range(join + prune))
        count = rng.choice([1, 1, 0, 2, 3])
        return (ip4(rng) + bytes(2) + rng.choice([b'\x00\xb4', num(rng, 2)]) + bytes([0, 4, 4, count])
                + b''.join(group() for _ in range(count)))

    return {0: lambda: bytes([rng.randrange(4) << 4, 0]) + num(rng, 2),
            1: lambda: pcaplib.ipv4(17, pcaplib.udp(9, 9, value(rng))), 2: lambda: ip4(rng) + ip4(rng),
            4: lambda: ip4(rng) + mask() + ip4(rng) + nums(rng, 2, 2),
            5: lambda: ip4(rng) + mask() + ip4(rng) + nums(rng, 4, 4),
            3: joins, 6: joins, 7: joins}.get(code, lambda: value(rng))()


def igmp(rng):
    """print-igmp.c."""
    code = num(rng, 1)[0]
    kind = pick(rng, [0x11, 0x11, 0x12, 0x16, 0x17, 0x22, 0x22, 0x13, 0x14, 0x1f, 0x1e])
    if kind == 0x22:
        count = rng.randint(0, 3)
        body = struct.pack('>HH', 0, count)
        for _ in range(count):
            sources = rng.randint(0, 3)
            body += bytes([pick(rng, [1, 2, 3, 4, 5, 6]),
                           0]) + struct.pack('>H', sources) + ip4(rng) + rng.randbytes(4 * sources)
    elif kind == 0x11 and rng.random() < 0.6:
        sources = rng.randint(0, 3)
        body = ip4(rng) + nums(rng, 1, 1) + struct.pack('>H', sources) + rng.randbytes(4 * sources)
    elif kind in (0x1f, 0x1e):
        body = nums(rng, 4, 4, 4, 4, 1, 3)
    elif kind == 0x13:
        code = pick(rng, [1, 2, 3, 4, 5, 6, 7, 8, 9])
        body = num(rng, 4) + dvmrp(rng, code)
    elif kind == 0x14:
        code = pick(rng, range(8))
        body = b'\x10\x00\x00\x00' + pim1(rng, code)
    else:
        body = ip4(rng)
    data = bytes([kind, code]) + bytes(2) + body
    return data[:2] + struct.pack('>H', pcaplib.cksum(data)) + data[4:]


BOOTP_SIZES = {1: [4], 2: [4], 3: [4, 8], 6: [4, 8], 28: [4], 33: [8, 16], 50: [4], 51: [4], 52: [1], 53: [1], 54: [4],
               57: [2], 58: [4], 59: [4], 61: [7, 9, 12], 81: [3, 8], 82: [6, 12], 90: [11, 20], 116: [1],
               121: [5, 8, 9]}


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
        options = rng.choice([b'CMU\x00' + nums(rng, 1, 3, *[4] * 8), rng.randbytes(8)])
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
            data = struct.pack('>H', duid) + nums(rng, 2, 4) + rng.randbytes(10 if duid == 4 else rng.choice([6, 6, 8, 2]))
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
            proto = pick(rng, [2, 3, 3])
            data = bytes([proto]) + nums(rng, 1, 1, 8)
            data += (rng.randbytes(rng.choice([0, 20, 24])) if proto == 2 else
                     bytes([rng.randrange(1, 4)]) + rng.randbytes(16) if proto == 3 else value(rng))
        elif kind == 44:
            data = bytes([rng.randrange(1, 4)]) + ip6(rng) + inner()
        elif kind == 45:
            data = inner()
        elif kind == 47:
            data = ip6(rng) + value(rng)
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
                                (b'\x00\x1b\x21', 3), (b'\x00\x0e\xcf', 7), (b'\x00\x00\x0c', 2), (b'\x00\x01\x42', 2),
                                (b'\x00\x00\x5e', 1)])
        kind = rng.randrange(last + 1)
        data = value(rng, [1, 2, 3, 4, 5, 6, 7, 9, 13, 16, 20, 24, 25])
        if oui == b'\x00\x12\xbb' and kind == 3:
            form = rng.randint(1, 3)
            place = {1: rng.randbytes(16), 3: text(rng, 25)}.get(form)
            if place is None:
                parts = some(rng, lambda: tlv8(rng.randrange(35), text(rng)), 4)
                place = bytes([3 + len(parts), rng.randrange(3)]) + b'US' + parts + b'\x00'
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
            data = value(rng, {4: [4], 0x0a: [2], 0x0b: [1], 0x0e: [3], 0x0f: [2, 3], 0x10: [1, 2, 3], 0x11: [4],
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
            8: lambda: bytes([ae, rng.choice([0, 0x40, 0x80]), plen,
                              rng.choice([0, 0, 1])]) + nums(rng, 2, 2, 2) + prefix,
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
    return b'\x2a' + rng.choice([b'\x02', b'\x02', b'\x02', b'\x03']) + struct.pack('>H', len(body)) + body + (
        some(rng, message, 2) if rng.random() < 0.2 else b'')


def ahcp(rng):
    """print-ahcp.c."""
    def option():
        kind = pick(rng, list(range(14)))
        size = {2: 4, 3: 4}.get(kind)
        if kind in (0, 1):
            return bytes([kind])
        return tlv8(kind, rng.randbytes(size if size else rng.choice([4, 5, 16, 17, 32])))
    body = some(rng, option)
    return (b'\x2b\x01' + nums(rng, 1, 1, 4, 8, 8) + bytes([pick(rng, list(range(6))), 0])
            + struct.pack('>H', len(body)) + body)


def ldp(rng):
    """print-ldp.c."""
    def tlv():
        kind = pick(rng, [0x100, 0x101, 0x103, 0x104, 0x200, 0x201, 0x202, 0x300, 0x301, 0x302, 0x303, 0x400, 0x401,
                          0x402, 0x403, 0x500, 0x501, 0x502, 0x503, 0x600, 0x601, 0x8506], 65536)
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
    extra = {0: 4, 1: 12, 3: 8, 4: 8, 5: 8, 6: 8, 7: 12, 8: 8,
             9: 8}.get(kind, 0) if long else (4 if kind in (3, 4) else 0)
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
    params = some(rng, lambda: pad(tlv16(pick(rng, [4, 6, 7, 8, 9, 11, 12, 13, 17, 18, 0x200, 0x204, 0x205, 0x210],
                                              65536),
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
            data = bytes([rng.randrange(4), rng.randrange(8),
                          rng.randrange(8)]) + rng.randbytes(rng.randrange(4)).replace(b'\xff', b'')
            return b'\xff\xfa' + bytes([option]) + data + b'\xff\xf0'
        return b'\xff' + bytes([kind]) + (bytes([rng.randrange(50)]) if 251 <= kind <= 254 else b'')
    return text(rng) + some(rng, command, 8)


RR_SIZES = {1: [4], 28: [16], 11: [5, 9], 44: [22], 13: [4], 19: [4], 108: [6], 109: [8]}


def domain(rng):
    """print-domain.c."""
    kinds = [1, 2, 5, 6, 12, 15, 16, 24, 28, 33, 35, 36, 38, 39, 41, 43, 46, 47, 48, 52, 64, 65, 249, 250, 256, 257]

    def question():
        return name(rng) + struct.pack('>HH', pick(rng, kinds + [251, 252, 255], 65536),
                                       rng.choice([1, 1, 3, 255, 0x8001]))

    def record(kind=None):
        kind = kind or pick(rng, kinds, 65536)
        data = {
            2: lambda: name(rng), 5: lambda: name(rng), 12: lambda: name(rng), 39: lambda: name(rng),
            6: lambda: name(rng) + name(rng) + nums(rng, *[4] * 5), 15: lambda: num(rng, 2) + name(rng),
            16: lambda: some(rng, lambda: tlv8(0, text(rng))[1:], 3), 33: lambda: nums(rng, 2, 2, 2) + name(rng),
            38: lambda: (lambda n: bytes([n]) + rng.randbytes(16 - n // 8) + name(rng))(rng.randrange(129)),
            41: lambda: some(rng, lambda: tlv16(rng.randrange(1, 17), value(rng, [0, 2, 4, 8, 18])), 4),
            256: lambda: nums(rng, 2, 2) + text(rng),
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
            1: lambda: rng.choice([bytes(4), b'\x40' + bytes(3),
                                   b'\x80' + bytes(3)]) + pcaplib.ipv4(17, pcaplib.udp(9, 9, value(rng))),
            4: lambda: nums(rng, 2, 1, 1) + unicast() + some(rng, rps, 3),
            5: lambda: group() + unicast() + nums(rng, 4, 4),
            8: lambda: bytes([rng.randrange(3)]) + nums(rng, 1, 2) + unicast() + some(rng, group, 2),
            9: lambda: unicast() + group() + unicast() + num(rng, 2),
            10: lambda: unicast() + nums(rng, 4, 4) + unicast() + nums(rng, 4, 4, 2),
        }.get(kind, lambda: value(rng))()
    second = rng.randrange(6) << 4 if kind == 10 else 0
    data = bytes([0x20 | kind & 15, second, 0, 0]) + body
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
            + rng.choice([b'', b'', num(rng, 4), num(rng, 4) + rng.randbytes(16), num(rng, 4) + rng.randbytes(20),
                          value(rng)]))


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


def mfr(rng):
    """print-fr.c, mfr_print, link control and fragments of frame relay."""
    if rng.random() < 0.6:
        def element():
            kind = pick(rng, [1, 2, 3, 5, 6, 7])
            return tlv8(kind, rng.randbytes(4) if kind == 3 and rng.random() < 0.8 else value(rng), 2)
        return bytes([0xe0 | rng.randrange(2), 0, pick(rng, range(1, 8))]) + some(rng, element, 5)
    first = rng.choice([0xc0, 0x80, 0x40, 0]) | rng.randrange(16) << 1 | 1
    return bytes([first]) + num(rng, 1) + frame_relay(rng)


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
    pid = rng.choice([-1, 0, 500])
    header = (struct.pack('<III', size, rng.choice([1, 1, 1, 0, 2]), dlt) + text(rng, 23).ljust(24, b'\x00')
              + struct.pack('<IIIIi', rng.randrange(4), rng.choice([2, 30]), 14, 0, pid)
              + text(rng, 19).ljust(20, b'\x00') + struct.pack('<IHHi', 0, 1, 1, pid)
              + text(rng, 19).ljust(20, b'\x00'))
    return header.ljust(size, b'\x00')[:size] + body


def null(rng):
    """print-null.c, with the family in both byte orders."""
    family = pick(rng, [2, 7, 23, 24, 26, 28, 30], 65536)
    body = {2: lambda: raw_ip(rng, 1, icmp(rng)),
            7: lambda: isoclns(rng), 23: lambda: ipx(rng)}.get(family, lambda: rng.choice([ip6_options(rng), value(rng)]))()
    return struct.pack(rng.choice(['<I', '>I']), family) + body


# The numbers of the Rx calls by port and their arguments, in the letters
# of rx_fields.
RX_CALLS = {
    7000: {130: 'FUU', 131: 'F', 132: 'F', 133: 'FAUUU', 134: 'Fa', 135: 'FA', 136: 'FS', 137: 'FSA',
           138: 'FSFS', 139: 'FSS', 140: 'FSF', 141: 'FSA', 142: 'FS', 143: 'F', 144: 'F', 145: 'F',
           148: 'S', 149: 'U', 150: 'U', 151: '', 153: '', 154: 'S', 155: '*F', 156: 'F', 157: 'F',
           158: 'F', 65536: '*F', 65537: 'FLL', 65538: 'FALLL', 65541: 'U'},
    7001: {204: '*F *UUU', 205: '', 206: '', 207: '', 208: '', 213: '', 214: 'I'},
    7002: {500: 'SUU', 501: 'U', 502: 'U', 503: 'UU', 504: '*V', 505: '*U', 506: 'U', 507: 'UU', 508: 'U',
           509: 'SUU', 510: '', 511: 'UU', 512: 'U', 513: 'USUU', 514: 'U', 515: 'UU', 517: 'U', 518: 'U',
           519: 'U', 520: 'US', 530: 'U'},
    7003: {501: 'B', 502: 'UU', 503: 'UU', 504: 'S', 505: 'U', 506: 'UUB', 507: 'UU', 508: 'UU', 509: 'UU',
           510: 'U', 517: 'B', 518: 'UU', 519: 'S', 520: 'UUB', 521: 'U', 524: 'S', 526: 'UU', 527: 'S',
           529: 'U'},
    7004: {1: 'SS', 2: 'SS', 3: 'USTSS', 4: 'SSU', 5: 'SS', 6: 'SS', 7: 'SS', 8: 'SS', 12: 'S', 14: 'SS',
           15: 'SS', 21: 'SS', 22: 'SS', 23: 'USTSS'},
    7005: {100: 'USUU', 101: 'U', 102: 'UU', 103: 'UUDU', 104: 'U', 105: 'UUUS', 106: 'UU', 107: 'U',
           108: 'UUU', 109: 'UU', 110: 'U', 111: 'UU', 112: 'SUUU', 113: 'SUUU', 114: 'SUUU', 115: 'U',
           116: 'UU', 117: 'USUUUU', 119: 'S', 120: 'U', 121: 'UU', 122: 'UU', 123: 'UU', 124: 'UU',
           125: 'UU', 126: 'U', 128: 'UU *D', 65536: 'UU', 65538: 'UUU'},
    7007: {80: 'SS', 81: 'S', 82: 'SU', 83: 'S', 84: 'U', 85: 'S', 86: 'SU', 87: 'S', 88: 'S', 89: 'U',
           90: 'U', 91: 'U', 92: 'U', 93: 'S', 95: 'U', 96: 'S', 97: 'S', 98: 'SU', 104: 'S', 105: 'SUUU',
           106: 'S', 108: 'S', 112: 'S', 114: 'S'},
}
RX_REPLIES = {
    7000: {131: 'a', 137: 'F', 141: 'F', 151: 'S', 153: 'U'},
    7001: {213: 'I'},
    7002: {504: '*U', 505: '*V', 508: '*U', 510: 'UU', 514: '*U', 517: '*U', 518: '*U', 519: '*U'},
    7003: {503: 'BUU #24 UUU', 504: 'BUU #24 UUU', 505: 'U', 510: 'UUBUU #24 UUU', 518: 'BU #39 UUU',
           519: 'BU #39 UUU', 521: 'UUBU #39 UUU', 526: 'BUIIIIIIIIIIIII #39 UUU',
           527: 'BUIIIIIIIIIIIII #39 UUU', 529: 'UUBU #39 UUU'},
    7004: {},
    7005: {100: 'UU', 104: 'U', 105: 'U', 107: 'U', 108: 'U', 110: 'UU', 112: 'S', 113: '#16', 115: '*WU',
           116: '*WUUUUUUUUUUUUUUUUUUUUUU', 121: '*WUUUUUUUUUUUUUUUUUUUUUU'},
    7007: {},
}
# The calls that the database servers use among themselves.
RX_UBIK = {10000: 'UUXX', 10003: 'U', 20000: 'X', 20001: 'X', 20002: 'XUUUU', 20003: 'XUU', 20004: '',
           20005: 'U', 20006: 'UUX', 20007: 'X', 20008: 'X', 20009: 'XUU', 20010: 'X', 20012: 'XXX'}
RX_UBIK_REPLIES = {10000: 'X', 20004: 'X'}


def rx_fields(rng, layout):
    """The arguments of an Rx call. A star repeats the rest of the word as
    often as the number before it says, and # is a run of numbers."""
    def vector(size):
        return b''.join(struct.pack('>I', c) for c in text(rng, size - 1).ljust(size, b'\x00'))

    def string():
        data = text(rng)
        return struct.pack('>I', len(data)) + pad(data)

    def ticket():
        data = rng.randbytes(4 * rng.randrange(6))
        return struct.pack('>I', len(data)) + data

    def acl():
        lines = [[(text(rng, 6).strip() or b'a').replace(b' ', b'_') + b' %d\n' % rng.randrange(256)
                  for _ in range(rng.randrange(3))] for _ in range(2)]
        data = b'%d\n%d\n' % (len(lines[0]), len(lines[1])) + b''.join(lines[0] + lines[1])
        return struct.pack('>I', len(data)) + pad(data)

    kinds = {
        'F': lambda: nums(rng, 4, 4, 4), 'S': string, 'U': lambda: num(rng, 4), 'L': lambda: num(rng, 8),
        'A': lambda: struct.pack('>I', rng.randrange(32) | rng.choice([0, 0, 1024])) + nums(rng, 4, 4, 4, 4, 4),
        'a': acl,
        'V': lambda: vector(64), 'B': lambda: vector(65), 'W': lambda: vector(32),
        'T': ticket, 'I': lambda: nums(rng, *[4] * 11), 'X': lambda: nums(rng, 4, 4), 'D': lambda: nums(rng, 4, 4, 4),
    }
    out = b''
    for word in layout.split():
        if word[0] == '#':
            out += nums(rng, *[4] * int(word[1:]))
        elif word[0] == '*':
            count = rng.randrange(4)
            out += struct.pack('>I', count) + b''.join(kinds[c]() for _ in range(count) for c in word[1:])
        else:
            out += b''.join(kinds[c]() for c in word)
    return out


def rx(rng):
    """print-rx.c, a call with its reply, or another packet of the protocol."""
    port = rng.choice(list(RX_CALLS))
    number = rng.randrange(1, 1000)

    def packet(reply, kind, flags, body, seq=1):
        return port, reply, struct.pack('>IIIIIBBBBHH', 1, 4, number, seq, 1, kind, flags, rng.randrange(8),
                                        rng.randrange(4), 0, port % 100) + body

    def ack():
        count = rng.randrange(6)
        return (struct.pack('>HHIIIBB', 0, 0, rng.randrange(5), rng.randrange(5), 1, pick(rng, range(1, 10)), count)
                + bytes(rng.randrange(2) for _ in range(count)) + bytes(3) + nums(rng, *[4] * rng.randrange(5)))

    if rng.random() < 0.15:
        kind = pick(rng, [2, 2, 2, 3, 4, 5, 6, 7, 8, 9, 13])
        return [packet(rng.random() < 0.5, kind, rng.randrange(64), ack() if kind == 2 else value(rng))]
    calls, replies = RX_CALLS[port], RX_REPLIES[port]
    if port in (7002, 7003, 7004) and rng.random() < 0.2:
        calls, replies = RX_UBIK, RX_UBIK_REPLIES
    # Calls whose reply has contents come more often.
    code = rng.choice(list(replies) if replies and rng.random() < 0.5 else list(calls))
    call = packet(False, 1, 1 | rng.choice([0, 2, 4, 6, 8, 32]), struct.pack('>I', code) + rx_fields(rng, calls[code]))
    if rng.random() < 0.15:
        return [call, packet(True, 4, 0, num(rng, 4))]
    return [call, packet(True, 1, rng.choice([0, 2, 4, 6]), rx_fields(rng, replies.get(code, '')))]


def nfs(rng):
    """print-nfs.c, a call with its reply."""
    version = rng.choice([3, 3, 2])
    xid = rng.randrange(1, 1000)

    def u32(*numbers):
        return struct.pack('>%dI' % len(numbers), *numbers)

    def handle():
        return rng.randbytes(32) if version == 2 else (lambda n: u32(n) + rng.randbytes(n))(4 * rng.randint(1, 16))

    def name_():
        data = text(rng)
        return u32(len(data)) + pad(data)

    def optional(make):
        return u32(1) + make() if rng.random() < 0.7 else u32(0)

    def times():
        kind = rng.randrange(3)
        return u32(kind) + (nums(rng, 4, 4) if kind == 2 else b'')

    def sattr():
        if version == 2:
            return nums(rng, *[4] * 8)
        return (b''.join(optional(lambda: num(rng, 4)) for _ in range(3))
                + (u32(1) + num(rng, 8) if rng.random() < 0.15 else u32(0)) + times() + times())

    def fattr():
        kind = u32(pick(rng, range(1, 8)))
        return kind + nums(rng, *([4] * 16 if version == 2 else [4] * 4 + [8] * 2 + [4] * 2 + [8] * 2 + [4] * 6))

    def post():
        return optional(fattr)

    def wcc():
        return optional(lambda: nums(rng, 8, 4, 4, 4, 4)) + post()

    def entries():
        return b''.join(u32(1) + num(rng, 8) + name_() + num(rng, 8) for _ in range(rng.randrange(3))) + u32(0, 1)

    if version == 3:
        calls = {
            0: lambda: b'', 1: handle, 2: lambda: handle() + sattr() + u32(0), 3: lambda: handle() + name_(),
            4: lambda: handle() + u32(rng.choice([0x3f, 0x1f, 1, rng.randrange(256)])), 5: handle,
            6: lambda: handle() + nums(rng, 8, 4),
            7: lambda: handle() + nums(rng, 8, 4) + u32(rng.randrange(4)) + (lambda d: u32(len(d)) + pad(d))(value(rng)),
            8: lambda: handle() + name_() + u32(rng.randrange(3)) + sattr(), 9: lambda: handle() + name_() + sattr(),
            10: lambda: handle() + name_() + sattr() + name_(),
            11: lambda: handle() + name_() + u32(rng.randrange(1, 8)) + sattr() + nums(rng, 4, 4),
            12: lambda: handle() + name_(), 13: lambda: handle() + name_(),
            14: lambda: handle() + name_() + handle() + name_(), 15: lambda: handle() + handle() + name_(),
            16: lambda: handle() + num(rng, 8) + rng.randbytes(8) + num(rng, 4),
            17: lambda: handle() + num(rng, 8) + rng.randbytes(8) + nums(rng, 4, 4),
            18: handle, 19: handle, 20: handle, 21: lambda: handle() + nums(rng, 8, 4),
        }
        made = lambda: optional(handle) + post() + wcc()
        results = {
            1: fattr, 2: wcc, 3: lambda: handle() + post() + post(), 4: lambda: post() + num(rng, 4),
            5: lambda: post() + name_(),
            6: lambda: post() + num(rng, 4) + u32(rng.randrange(2)) + (lambda d: u32(len(d)) + pad(d))(value(rng)),
            7: lambda: wcc() + num(rng, 4) + u32(rng.randrange(4)) + num(rng, 8), 8: made, 9: made, 10: made,
            11: made, 12: wcc, 13: wcc, 14: lambda: wcc() + wcc(), 15: lambda: post() + wcc(),
            16: lambda: post() + num(rng, 8) + entries(), 17: lambda: post() + num(rng, 8) + entries(),
            18: lambda: post() + nums(rng, *[8] * 6 + [4]), 19: lambda: post() + nums(rng, *[4] * 7 + [8, 4, 4, 4]),
            20: lambda: post() + nums(rng, *[4] * 6), 21: lambda: wcc() + num(rng, 8),
        }
        failed = {3: post, 4: post, 5: post, 6: post, 15: lambda: post() + wcc(), 14: lambda: wcc() + wcc(),
                  16: post, 17: post, 18: post, 19: post, 20: post}
    else:
        calls = {
            0: lambda: b'', 1: handle, 2: lambda: handle() + sattr(), 4: lambda: handle() + name_(), 5: handle,
            6: lambda: handle() + nums(rng, 4, 4, 4), 8: lambda: handle() + nums(rng, 4, 4, 4, 4) + value(rng),
            9: lambda: handle() + name_() + sattr(), 10: lambda: handle() + name_(),
            11: lambda: handle() + name_() + handle() + name_(), 12: lambda: handle() + handle() + name_(),
            13: lambda: handle() + name_() + name_() + sattr(), 14: lambda: handle() + name_() + sattr(),
            15: lambda: handle() + name_(), 16: lambda: handle() + nums(rng, 4, 4), 17: handle,
        }
        found = lambda: handle() + fattr()
        results = {
            1: fattr, 2: fattr, 4: found, 5: name_, 6: lambda: fattr() + name_(), 8: fattr, 9: found, 14: found,
            16: lambda: nums(rng, 4, 4, 4), 17: lambda: nums(rng, *[4] * 5),
        }
        failed = {}

    proc = rng.choice(list(calls))
    status = rng.choice([0, 0, 0, 0, 0, 1, 2, 13, 70, 10001, 10008, rng.randrange(20000)])
    flavor = rng.choice([0, 1, 1, 6])
    unix = nums(rng, 4) + name_() + nums(rng, 4, 4) + (lambda n: u32(n) + nums(rng, *[4] * n))(rng.randrange(4))
    cred = u32(flavor, len(unix)) + unix if flavor else u32(0, 0)
    call = u32(xid, 0, 2, 100003, version, proc) + cred + u32(0, 0) + calls[proc]()
    kind = rng.random()
    if kind < 0.1:
        body = u32(1) + rng.choice([u32(0, 2, 2), u32(1, rng.randrange(8))])
    elif kind < 0.2:
        body = u32(0, 0, 0, rng.randrange(1, 7)) + nums(rng, 4, 4)
    else:
        result = results.get(proc, lambda: b'') if status == 0 else failed.get(proc, wcc if version == 3 else lambda: b'')
        body = u32(0, 0, 0, 0) + (u32(status) + result() if proc else b'')
    return [(2049, False, call), (2049, True, u32(xid, 1) + body)]


def isakmp(rng):
    """print-isakmp.c, a chain of payloads that name the kind of the next."""
    version = rng.choice([1, 2])

    def chain(items):
        """The kind of the first payload and all of them."""
        out, following = b'', 0
        for kind, body in reversed(items):
            out = struct.pack('>BBH', following, rng.choice([0, 0, 0x80]), len(body) + 4) + body + out
            following = kind
        return following, out

    def attributes():
        def one():
            kind = pick(rng, range(1, 18), 1 << 15)
            if rng.random() < 0.7:
                return struct.pack('>HH', 0x8000 | kind, rng.randrange(20))
            return tlv16(kind, value(rng))
        return some(rng, one, 5)

    def spi():
        return rng.randbytes(rng.choice([0, 4, 4, 8, 16]))

    def transform():
        if version == 1:
            return 3, bytes([rng.randrange(4), rng.randrange(14), 0, 0]) + attributes()
        keylen = rng.choice([b'', struct.pack('>HH', 0x800e, 256), attributes()])
        return 3, struct.pack('>BBH', pick(rng, range(1, 6)), 0, rng.randrange(26)) + keylen

    def proposal():
        items, ident = [transform() for _ in range(rng.randrange(4))], spi()
        return 2, bytes([rng.randrange(4), pick(rng, range(1, 5)), len(ident), len(items)]) + ident + chain(items)[1]

    def proposals():
        return chain([proposal() for _ in range(rng.randint(1, 3))])[1]

    def sa1():
        situation = rng.choice([1, 1, 1, 2, 4, 7])
        return struct.pack('>II', rng.choice([1, 1, 1, 0]),
                           situation) + (b'' if situation == 1 else num(rng, 4)) + proposals()

    def ident():
        kind = pick(rng, range(1, 12))
        size = {1: 4, 4: 8, 5: 16, 6: 32, 7: 8, 8: 32}.get(kind)
        data = rng.randbytes(size) if size else text(rng)
        if version == 2:
            return bytes([kind, 0, 0, 0]) + data
        return bytes([kind, rng.choice([0, 1, 6, 17])]) + num(rng, 2) + data

    def notify1():
        kind, data = pick(rng, [*range(31), 8192, 16384, 24576, 24576, 24577, 24578], 65536), spi()
        body = {24576: attributes, 24577: lambda: num(rng, 4)}.get(kind, lambda: value(rng))()
        return struct.pack('>IBBH', rng.choice([1, 1, 0]), pick(rng, range(1, 5)), len(data), kind) + data + body

    def notify2():
        kind, data = pick(rng, [1, 4, 5, 7, 9, 11, 14, 17, 24, 34, 35, 36, 37, 38, 39, *range(16384, 16397)],
                          65536), spi()
        return struct.pack('>BBH', pick(rng, range(1, 4)), len(data), kind) + data + value(rng)

    def delete():
        size, count = rng.choice([4, 4, 16]), rng.randrange(4)
        head = struct.pack('>I', 1) if version == 1 else b''
        return head + struct.pack('>BBH', pick(rng, range(1, 5)), size, count) + rng.randbytes(size * count)

    def certificate():
        return bytes([pick(rng, range(1, 14))]) + value(rng)

    plain = lambda: value(rng)
    if version == 1:
        payloads = {1: sa1, 4: plain, 5: ident, 6: certificate, 7: certificate, 8: plain, 9: plain, 10: plain,
                    11: notify1, 12: delete, 13: plain, 20: plain}
        exchange = pick(rng, [1, 2, 3, 4, 5, 32, 33])
        flags = rng.randrange(8) & rng.choice([0, 0, 6, 7])
    else:
        payloads = {33: proposals, 34: lambda: struct.pack('>HH', rng.randrange(20), 0) + plain(), 35: ident,
                    36: ident, 37: certificate, 38: certificate,
                    39: lambda: bytes([pick(rng, range(1, 4)), 0, 0, 0]) + plain(), 40: plain, 41: notify2,
                    42: delete, 43: plain, 44: plain, 45: plain, 46: plain, 47: plain, 48: plain}
        exchange = pick(rng, [34, 35, 36, 37])
        flags = rng.choice([0, 8, 32, 40, 16])
    items = [(kind, payloads[kind]()) for kind in rng.choices(list(payloads), k=rng.randint(1, 5))]
    first, body = chain(items)
    cookies = rng.choice([b'\x01' * 8, b'\x02' * 8]) + rng.choice([bytes(8), b'\x03' * 8])
    message = cookies + bytes([first, version << 4, exchange, flags])
    message += rng.choice([bytes(4), bytes(4), num(rng, 4)]) + struct.pack('>I', 28 + len(body)) + body
    return message


def isakmp_nat(rng):
    """print-isakmp.c, isakmp_rfc3948_print, IKE, ESP or a keepalive."""
    return rng.choice([b'\x00' * 4 + isakmp(rng), b'\x00' * 4 + isakmp(rng), b'\xff', rng.randbytes(40)])


def wpan(rng, checksum=0):
    """print-802_15_4.c, a frame with a checksum of 0, 2 or 4 bytes."""
    def le(size, number):
        return number.to_bytes(size, 'little')

    def address(mode):
        return rng.randbytes({2: 2, 3: 8}.get(mode, 0))

    def bitmap():
        data = value(rng, [1, 2, 4])
        return le(2, len(data)) + data

    def header_ie():
        kind = pick(rng, [0x00, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29,
                          0x2a])
        size = {0x1a: rng.choice([4, 6]), 0x1b: 4, 0x1d: 4, 0x1e: 2}.get(kind)
        if kind in (0x1c, 0x21):
            pending = rng.randrange(8) | rng.randrange(8) << 4
            data = (rng.randbytes(2) + bytes([pending]) + rng.randbytes(2 * (pending & 7) + 8 * (pending >> 4))
                    + rng.randbytes(11 if kind == 0x1c else 12) + bitmap() + rng.randbytes(4) + bitmap())
            if rng.random() < 0.5:
                hops = rng.randrange(5)
                data += bytes([hops]) + rng.randbytes(2 * hops)
        elif size and rng.random() < 0.9:
            data = rng.randbytes(size)
        else:
            data = value(rng)
        data = data[:127]
        return le(2, len(data) | kind << 7) + data

    def mlme_ie():
        kind = pick(rng, [0x08, 0x09, 0x1a, 0x1a, 0x1b, 0x1b, 0x1c, 0x1c, *range(0x1d, 0x40)], 128)
        if kind in (0x08, 0x09):
            data = value(rng, [12, 16, 24, 40])
            if kind == 9:
                hops = rng.randrange(5)
                page, channels = rng.choice([0, 2, 9, 10]), rng.randrange(1, 20)
                data = (rng.randbytes(1) + bytes([page]) + le(2, channels) + rng.randbytes(4)
                        + (rng.randbytes((channels + 7) // 8) if page > 8 else b'') + le(2, hops) + rng.randbytes(2 * hops + 2))
            return le(2, len(data) | kind << 11 | 0x8000) + data
        if kind == 0x1a:
            data = rng.randbytes(6)
        elif kind == 0x1b:
            frames = rng.randrange(3)
            data = bytes([frames])
            for _ in range(frames):
                links = rng.randrange(4)
                data += rng.randbytes(1) + le(2, rng.randrange(200)) + bytes([links]) + rng.randbytes(5 * links)
        elif kind == 0x1c:
            data = rng.randbytes(rng.choice([1, 25, 27]))
        else:
            data = value(rng)
        return le(2, len(data) | kind << 8) + data

    def multiplexed():
        kind, number = rng.randrange(8), rng.randrange(32)
        data = bytes([kind | number << 3])
        if kind in (2, 4):
            part = rng.randrange(3)
            data += bytes([part]) + (rng.randbytes(4) if part == 0 and kind == 2 else b'')
        elif kind == 6:
            return data + rng.choice([b'', rng.randbytes(2)])
        return data + num(rng, 2) + value(rng)

    def payload_ies():
        out = b''
        for _ in range(rng.randrange(4)):
            group = pick(rng, [1, 1, 1, 1, 2, 3, 3, 5], 15)
            data = {1: lambda: some(rng, mlme_ie, 4), 2: lambda: rng.randbytes(3) + value(rng),
                    3: multiplexed}.get(group, lambda: value(rng))()
            out += le(2, len(data) | group << 11 | 0x8000) + data
        return out + le(2, 0xf800)

    def ies():
        out = some(rng, header_ie, 4)
        if rng.random() < 0.7:
            return out + le(2, 0x7e << 7) + payload_ies()
        return out + rng.choice([b'', le(2, 0x7f << 7)])

    def security():
        """The security header and the check value at the end of the frame."""
        level, mode, no_counter = rng.randrange(8), rng.randrange(4), rng.random() < 0.2
        head = bytes([level | mode << 3 | no_counter << 5]) + (b'' if no_counter else rng.randbytes(4))
        head += rng.randbytes({0: 0, 1: 1, 2: 5, 3: 9}[mode])
        return head, rng.randbytes([0, 4, 8, 16][level & 3])

    def beacon():
        count = rng.randrange(8)
        gts = bytes([count | rng.choice([0, 0x80])]) + (rng.randbytes(1 + 3 * count) if count else b'')
        pending = rng.randrange(8) | rng.randrange(8) << 4
        return (rng.randbytes(2) + gts + bytes([pending]) + rng.randbytes(2 * (pending & 7) + 8 * (pending >> 4))
                + value(rng))

    def command():
        kind = pick(rng, range(1, 0x25))
        data = {1: lambda: rng.randbytes(1), 2: lambda: rng.randbytes(2) + bytes([rng.choice([0, 1, 2, 3, 0x80])]),
                3: lambda: bytes([rng.randrange(4)]), 8: lambda: rng.randbytes(rng.choice([7, 8])),
                9: lambda: rng.randbytes(1)}.get(kind, lambda: rng.choice([b'', value(rng)]))()
        return bytes([kind]) + data

    kind = pick(rng, [0, 0, 1, 2, 3, 3, 5, 5], 8)
    modes = [0, 2, 2, 3, 3, 1] if rng.random() < 0.2 else [0, 2, 3]
    to, source = rng.choice(modes), rng.choice(modes)
    check = b''
    if kind == 5:
        control = 5 | to << 4 | source << 6
        if rng.random() < 0.25:
            frame = bytes([control, rng.randrange(256)]) + address(to) + address(source) + value(rng)
        else:
            high = rng.randrange(256)
            frame = le(2, control | 8 | high << 8) + (b'' if high & 4 else b'\x07')
            frame += (rng.randbytes(2) if high & 1 else b'') + address(to) + address(source)
            if high & 2:
                head, check = security()
                frame += head
            frame += (ies() if high & 0x80 else b'') + value(rng)
    else:
        version = rng.choice([0, 1, 2, 2, 2, 3])
        secured, same, no_seq = rng.random() < 0.3, rng.random() < 0.5, version == 2 and rng.random() < 0.2
        has_ies = version == 2 and rng.random() < 0.7
        control = (kind | secured << 3 | rng.randrange(4) << 4 | same << 6 | no_seq << 8 | has_ies << 9
                   | to << 10 | version << 12 | source << 14)
        if version < 2:
            pans = bool(to), bool(source) and not (same and to)
        elif to and source:
            pans = (not same, False) if to == source == 3 else (True, not same)
        elif to or source:
            pans = bool(to) and not same, bool(source) and not same
        else:
            pans = same, False
        frame = le(2, control) + (b'' if no_seq else bytes([rng.randrange(256)]))
        frame += (rng.randbytes(2) if pans[0] else b'') + address(to)
        frame += (rng.randbytes(2) if pans[1] else b'') + address(source)
        if secured:
            head, check = security()
            frame += head
        frame += ies() if has_ies else b''
        frame += {0: beacon, 3: command}.get(kind, lambda: value(rng))()
    frame += check
    if checksum == 4:
        return frame + le(4, zlib.crc32(frame, 0xffffffff) ^ 0xffffffff)
    if checksum == 2:
        crc = 0
        for byte in frame:
            crc ^= byte
            for _ in range(8):
                crc = crc >> 1 ^ (0x8408 if crc & 1 else 0)
        return frame + le(2, crc)
    return frame


def wpan_fcs(rng):
    return wpan(rng, rng.choice([2, 2, 4]))


def wpan_tap(rng):
    """print-802_15_4.c, ieee802_15_4_tap_if_print."""
    checksum = rng.choice([0, 2, 4])
    head = struct.pack('<HHBxxx', 0, 1, checksum // 2) + rng.choice([b'', struct.pack('<HHHBx', 3, 3, 11, 0)])
    return struct.pack('<BxH', rng.choice([0] * 9 + [1]), 4 + len(head)) + head + wpan(rng, checksum)


def prefix(rng, bits, most):
    """A prefix of `bits` in as many bytes as it needs."""
    return rng.randbytes(min((bits + 7) // 8, most))


def bgp(rng):
    """print-bgp.c, messages after the marker of 16 bytes."""
    families = [(1, 1), (1, 2), (1, 3), (1, 4), (1, 5), (1, 66), (1, 128), (1, 129), (1, 130), (1, 132),
                (2, 1), (2, 2), (2, 3), (2, 4), (2, 5), (2, 128), (2, 129), (2, 130), (3, 1), (3, 2), (3, 3), (3, 128),
                (3, 129), (3, 130), (25, 65), (196, 128), (196, 129), (196, 130)]

    def distinguisher():
        return struct.pack('>H', rng.choice([0, 1, 2, 3])) + rng.randbytes(6)

    def labels():
        return b''.join(rng.randbytes(2) + bytes([rng.randrange(256) & 0xfe]) for _ in range(rng.randrange(2))) + (
            rng.randbytes(2) + bytes([rng.randrange(256) | 1]))

    def group():
        return rng.choice([b'\x20' + rng.randbytes(4), b'\x20' + rng.randbytes(4), b'\x80' + rng.randbytes(16)])

    def multicast_vpn():
        kind = pick(rng, range(1, 8))
        body = {1: lambda: distinguisher() + rng.randbytes(4), 2: lambda: distinguisher() + rng.randbytes(4),
                3: lambda: distinguisher() + group() + group() + rng.randbytes(4),
                4: lambda: distinguisher() + group() + group() + rng.randbytes(8),
                5: lambda: distinguisher() + group() + group(),
                6: lambda: distinguisher() + rng.randbytes(4) + group() + group(),
                7: lambda: distinguisher() + rng.randbytes(4) + group() + group()}.get(kind, lambda: value(rng))()
        return tlv8(kind, body)

    def layer2():
        if rng.random() < 0.3:
            return struct.pack('>H', 12) + distinguisher() + rng.randbytes(4)
        body = distinguisher() + rng.randbytes(7)
        for _ in range(rng.randrange(3)):
            data = value(rng, [1, 2, 4, 8])
            body += bytes([rng.choice([1, 1, 2])]) + struct.pack('>H', 8 * len(data)) + data
        return struct.pack('>H', len(body)) + body

    def route(family, sub):
        """One route of the family, with its length first."""
        if (family, sub) in ((25, 65), (196, 128), (196, 129), (196, 130)):
            return layer2()
        if (family, sub) == (1, 5):
            return multicast_vpn()
        if (family, sub) == (1, 66):
            return b'\x80' + rng.randbytes(16)
        if sub == 132:
            bits = rng.choice([0, 32, 48, 64, 96, 96])
            head = rng.randbytes(4) + struct.pack('>H', rng.choice([2, 0x102, 0x202, 3])) + rng.randbytes(6)
            return bytes([bits]) + head[:bits // 8]
        most = {1: 4, 2: 16, 3: 20}[family]
        bits = rng.randrange(8 * most + 1)
        head = b''
        if sub in (4, 128, 129, 130):
            head = labels() if family != 3 or sub == 4 else rng.randbytes(2) + b'\x01'
        if sub in (128, 129, 130):
            head += distinguisher()
        return bytes([min(bits + 8 * len(head), 255)]) + head + prefix(rng, bits, most)

    def routes(family, sub):
        return some(rng, lambda: rng.choice([b'', b'', b'', rng.randbytes(4)]) + route(family, sub), 4)

    def next_hop(family, sub):
        size = {1: 4, 2: rng.choice([16, 16, 32]), 3: 20, 25: 4, 196: 4}[family]
        return (distinguisher() if sub in (128, 129, 130) and family < 25 else b'') + rng.randbytes(size)

    def reach():
        family, sub = rng.choice(families)
        hop = next_hop(family, sub)
        links = rng.choice([b'\x00', b'\x00', b'\x00', b'\x01\x04' + rng.randbytes(4)])
        return struct.pack('>HBB', family, sub, len(hop)) + hop + links + routes(family, sub)

    def unreach():
        family, sub = rng.choice(families)
        return struct.pack('>HB', family, sub) + routes(family, sub)

    def path(size=None):
        size = size or rng.choice([2, 2, 4])

        def segment():
            count = rng.randrange(1, 5)
            return bytes([pick(rng, [1, 2, 3, 4]), count]) + rng.randbytes(size * count)
        return some(rng, segment, 3)

    def extended():
        kind = pick(rng, [0x0002, 0x0102, 0x0202, 0x0003, 0x0103, 0x0203, 0x4004, 0x0005, 0x0105, 0x0205, 0x8005,
                          0x0306, 0x8000, 0x030c, 0x0107, 0x8001, 0x800a, 0x0009, 0x010b, 0x000a, 0xf10a, 0x8800,
                          0x8801, 0x8802, 0x8803, 0x8804, 0x8805], 65536)
        if kind == 0x0306:
            return struct.pack('>H', kind) + rng.randbytes(4) + bytes([rng.randrange(1, 8), rng.randrange(2)])
        return struct.pack('>H', kind) + nums(rng, 2, 4)

    def tunnel():
        kind = pick(rng, range(0, 8))
        body = {1: lambda: ip4(rng) + rng.randbytes(8), 2: lambda: ip4(rng) + num(rng, 4),
                7: lambda: ip4(rng) + num(rng, 4),
                3: lambda: ip4(rng) + ip4(rng), 4: lambda: ip4(rng) + ip4(rng), 5: lambda: ip4(rng) + ip4(rng),
                6: lambda: ip4(rng)}.get(kind, lambda: value(rng))()
        return bytes([rng.randrange(2), kind]) + rng.randbytes(3) + body

    def engineering():
        capability = rng.choice([1, 2, 3, 4, 51, 100, 150, 200])
        return bytes([capability, rng.randrange(1, 13), 0, 0]) + rng.randbytes(32) + rng.choice([b'', rng.randbytes(8)])

    def attributes(depth=0):
        makers = {
            1: lambda: bytes([rng.randrange(4)]), 2: path, 3: lambda: ip4(rng), 4: lambda: num(rng, 4),
            5: lambda: num(rng, 4), 6: lambda: b'', 7: lambda: rng.randbytes(rng.choice([6, 8])),
            8: lambda: some(rng, lambda: rng.choice([b'\x00' * 4, b'\xff\xff\xff\x01', b'\xff\xff\xff\x02',
                                                     b'\xff\xff\xff\x03',
                                                     b'\xff\xff\x00\x00', rng.randbytes(4)])),
            9: lambda: ip4(rng), 10: lambda: some(rng, lambda: ip4(rng)), 14: reach, 15: unreach,
            16: lambda: some(rng, extended), 17: lambda: path(4), 18: lambda: rng.randbytes(8), 22: tunnel,
            23: lambda: some(rng, lambda: tlv16(rng.randrange(1, 9), value(rng)), 2), 24: engineering,
            25: lambda: rng.randbytes(20),
            26: lambda: some(rng, lambda: tlv8(1, b'')[:1] + b'\x00\x0b' + rng.randbytes(8), 2),
            32: lambda: some(rng, lambda: rng.randbytes(12), 3),
        }
        if depth < 2:
            makers[128] = lambda: rng.randbytes(4) + attributes(depth + 1)

        def one():
            kind = pick(rng, [*makers, 14, 14, 14, 15, 15, 16])
            body = makers.get(kind, lambda: value(rng))()
            if len(body) > 255 or rng.random() < 0.1:
                return struct.pack('>BBH', 0x50, kind, len(body)) + body
            return bytes([rng.choice([0x40, 0x80, 0xc0, 0xe0]), kind, len(body)]) + body
        return some(rng, one, 5 - 2 * depth)

    def capability():
        kind = pick(rng, [1, 2, 3, 4, 5, 6, 8, 64, 65, 66, 67, 68, 69, 70, 71, 73, 128])
        family = lambda: struct.pack('>H', rng.choice([1, 2, 25])) + bytes([rng.randrange(2), rng.choice([1, 2, 4, 128])])
        # The other capabilities have no reserved byte before the second number
        # of the family, and a byte of their own after it.
        marked = lambda: family()[:2] + bytes([rng.choice([1, 2, 4, 128]), rng.choice([0, 1, 2, 3, 0x80])])
        body = {1: family, 2: lambda: b'', 128: lambda: b'', 65: lambda: rng.randbytes(4),
                8: lambda: some(rng, marked, 3),
                64: lambda: rng.randbytes(2) + some(rng, marked, 3),
                69: lambda: some(rng, marked, 3)}.get(kind, lambda: value(rng))()
        return tlv8(kind, body)

    def open_message():
        options = b''.join(tlv8(2, some(rng, capability, 3)) if rng.random() < 0.9 else tlv8(rng.randrange(4), value(rng))
                           for _ in range(rng.randrange(4)))[:255]
        return bytes([4]) + rng.randbytes(8) + bytes([len(options)]) + options

    def update():
        gone, attrs = some(rng, lambda: route(1, 1), 3) if rng.random() < 0.3 else b'', attributes()
        return struct.pack('>H', len(gone)) + gone + struct.pack('>H', len(attrs)) + attrs + routes(1, 1)

    def notification():
        major, minor = rng.choice([(rng.randrange(1, 8), rng.randrange(12)), (6, 1), (6, 2), (6, 4)])
        reason = text(rng, 40)
        body = {1: lambda: b'\x00\x01\x01' + rng.randbytes(4)}.get(minor, lambda: bytes([len(reason)]) + reason)()
        return bytes([major, minor]) + rng.choice([b'', body, body])

    def message():
        kind = pick(rng, [1, 2, 2, 2, 2, 2, 3, 3, 4, 5], 8)
        family, sub = rng.choice(families)
        body = {1: open_message, 2: update, 3: notification, 4: lambda: b'',
                5: lambda: struct.pack('>HBB', family, 0, sub)}.get(kind, lambda: value(rng))()
        return b'\xff' * 16 + struct.pack('>HB', 19 + len(body), kind) + body

    return some(rng, message, 2) + message()


def isis_tlvs(rng):
    """The fields that follow the header of an IS-IS message."""
    def metrics():
        return bytes(rng.randrange(256) for _ in range(4))

    def segment_id():
        return rng.randbytes(rng.choice([3, 4]))

    def link():
        kind = pick(rng, [3, 4, 5, 6, 8, 9, 10, 11, 12, 18, 19, 20, 21, 22, 29, 32, 250])
        body = {
            3: lambda: num(rng, 4), 4: lambda: nums(rng, 4, 4), 5: lambda: nums(rng, 4, 4), 6: lambda: ip4(rng),
            8: lambda: ip4(rng), 9: lambda: rng.randbytes(4), 10: lambda: rng.randbytes(4),
            11: lambda: rng.randbytes(32),
            12: lambda: bytes([rng.randrange(3)]) + rng.randbytes(4 * rng.randrange(9)),
            22: lambda: bytes([rng.randrange(3)]) + rng.randbytes(4 * rng.randrange(9)), 18: lambda: num(rng, 3),
            19: lambda: num(rng, 2), 20: lambda: bytes([1 << rng.randrange(8), rng.randrange(8)]),
            21: lambda: bytes([rng.choice([1, 2, 3, 4, 51, 100, 150, 200]), rng.randrange(1, 13), 0,
                               0]) + rng.randbytes(
                rng.choice([32, 40, 44])),
            29: lambda: rng.randbytes(6), 32: lambda: rng.randbytes(8) + segment_id(),
        }.get(kind, lambda: value(rng))()
        return tlv8(kind, body)

    def neighbor():
        subs = some(rng, link, 4)[:200]
        return rng.randbytes(10) + bytes([len(subs)]) + subs

    def reach_subs():
        def one():
            kind = pick(rng, [1, 2, 3, 3, 117])
            body = {1: lambda: rng.randbytes(4 * rng.randrange(3)), 2: lambda: rng.randbytes(8 * rng.randrange(3)),
                    3: lambda: rng.randbytes(1) + bytes([rng.randrange(3)]) + segment_id(),
                    117: lambda: num(rng, 4)}.get(kind, lambda: value(rng))()
            return tlv8(kind, body)
        subs = some(rng, one, 3)
        return bytes([len(subs)]) + subs

    def route4():
        bits, has_subs = rng.randrange(33), rng.random() < 0.5
        return num(rng, 4) + bytes([bits | has_subs << 6 | rng.choice([0, 0x80])]) + prefix(rng, bits, 4) + (
            reach_subs() if has_subs else b'')

    def route6():
        bits, has_subs = rng.randrange(129), rng.random() < 0.5
        return num(rng, 4) + bytes([has_subs << 5 | rng.choice([0, 0x40, 0x80]), bits]) + prefix(rng, bits, 16) + (
            reach_subs() if has_subs else b'')

    def authentication():
        kind = pick(rng, [1, 3, 54, 255])
        return bytes([kind]) + {1: lambda: text(rng), 54: lambda: rng.randbytes(16),
                                3: lambda: num(rng, 2) + rng.randbytes(20)
                                }.get(kind, lambda: value(rng))()

    def port_capability():
        kind = pick(rng, [4, 5, 6])
        body = {4: lambda: rng.randbytes(102), 5: lambda: rng.randbytes(33),
                6: lambda: rng.randbytes(6 * rng.randrange(1, 4))
                }.get(kind, lambda: value(rng))()
        return tlv8(kind, body)

    def capability():
        if rng.random() < 0.5:
            count = rng.randrange(3)
            return tlv8(1, rng.randbytes(18) + bytes([count]) + rng.randbytes(8 * count))
        return tlv8(rng.choice([3, 3, 3, 9]), rng.randbytes(8 + 4 * rng.randrange(4)))

    def router_capability():
        count = rng.randrange(1, 3)
        segment = tlv8(2, bytes([rng.choice([0x80, 0x40, 0xc0])]) + rng.randbytes(3) + b''.join(
            tlv8(rng.choice([1, 1, 1, 2]), segment_id()) for _ in range(count)))
        return rng.randbytes(5) + rng.choice([segment, segment, some(rng, lambda: tlv8(rng.randrange(1, 25), value(rng)), 3)])

    def times(count, make):
        return b''.join(make() for _ in range(rng.randint(1, count)))

    makers = {
        1: lambda: times(3, lambda: tlv8(0, rng.randbytes(rng.choice([1, 3, 13])))[1:]),
        2: lambda: b'\x00' + times(3, lambda: metrics() + rng.randbytes(7)),
        3: lambda: times(3, lambda: metrics() + rng.randbytes(6)),
        4: lambda: rng.randbytes(6),
        5: lambda: metrics() + times(3, lambda: (lambda n: bytes([n]) + rng.randbytes(n // 2))(
            rng.randrange(1, 41))),
        6: lambda: times(3, lambda: rng.randbytes(6)), 7: lambda: times(4, lambda: num(rng, 2)),
        8: lambda: bytes(rng.randrange(20)),
        9: lambda: times(4, lambda: rng.randbytes(16)), 10: authentication, 12: lambda: rng.randbytes(2),
        13: lambda: rng.choice([b'\x01' + rng.randbytes(6), b'\x02' + rng.randbytes(12), rng.randbytes(7)]),
        14: lambda: num(rng, 2), 22: lambda: times(3, neighbor),
        24: lambda: rng.randbytes(7) + (lambda subs: bytes([len(subs)]) + subs)(some(rng, link, 3)[:200]),
        42: lambda: num(rng, 2),
        128: lambda: times(3, lambda: metrics() + ip4(rng) + rng.choice([b'\xff\xff\xff\x00', b'\xff' * 4,
                                                                         rng.randbytes(4)])),
        129: lambda: bytes(rng.choice([0x81, 0x82, 0x83, 0xcc, 0x8e, 0xc1]) for _ in range(rng.randrange(5))),
        130: lambda: times(3, lambda: metrics() + ip4(rng) + b'\xff\xff\x00\x00'),
        131: lambda: rng.choice([b'\x01' + value(rng), b'\x02' + num(rng, 2), b'\x00']),
        132: lambda: times(3, lambda: ip4(rng)),
        133: lambda: value(rng), 134: lambda: ip4(rng), 135: lambda: times(4, route4), 137: lambda: text(rng),
        138: lambda: rng.randbytes(7) + bytes([rng.randrange(2)]) + ip4(rng) + ip4(rng) + times(3, lambda: num(rng, 4)),
        143: lambda: num(rng, 2) + times(2, port_capability), 144: lambda: num(rng, 2) + times(3, capability),
        211: lambda: bytes([rng.randrange(8)]) + rng.choice([b'', num(rng, 2), num(rng, 2) + rng.randbytes(6)]),
        222: lambda: num(rng, 2) + times(3, neighbor), 229: lambda: times(4, lambda: rng.randbytes(2)),
        232: lambda: times(3, lambda: ip6(rng)), 235: lambda: num(rng, 2) + times(4, route4),
        236: lambda: times(4, route6),
        237: lambda: num(rng, 2) + times(4, route6),
        240: lambda: (bytes([rng.randrange(4)]) + rng.randbytes(14))[:rng.choice([1, 5, 11, 15, 15])],
        241: lambda: num(rng, 4), 242: router_capability, 250: lambda: rng.randbytes(3) + value(rng),
    }

    def one():
        kind = pick(rng, [*makers, 66, 176, 177])
        return tlv8(kind, makers.get(kind, lambda: value(rng))())
    return some(rng, one, 6)


def isoclns(rng):
    """print-isoclns.c, IS-IS, ES-IS and CLNP."""
    def address():
        return tlv8(0, rng.randbytes(rng.choice([3, 6, 7, 8, 13, 20])))[1:]

    def options(kinds, sizes):
        return some(rng, lambda: (lambda k: tlv8(k, rng.randbytes(sizes.get(k, rng.randrange(9)))))(pick(rng, kinds)),
                    4)

    def isis():
        kind = pick(rng, [15, 16, 17, 18, 18, 20, 20, 24, 25, 26, 27], 32)
        tlvs = isis_tlvs(rng)
        fixed = {15: 27, 16: 27, 17: 20, 18: 27, 20: 27, 24: 33, 25: 33, 26: 17, 27: 17}.get(kind, 27)
        size = struct.pack('>H', fixed + len(tlvs))
        head = {
            27: lambda: size + num(rng, 2) + rng.randbytes(12) + rng.choice([b'\x00\x00', rng.randbytes(2)]) + rng.randbytes(1),
            20: lambda: bytes([rng.randrange(1, 4)]) + rng.randbytes(6) + num(rng, 2) + size + b'\x01',
            33: lambda: size + rng.randbytes(23), 17: lambda: size + rng.randbytes(7)}[fixed]()
        if kind in (15, 16):
            head = bytes([rng.randrange(1, 4)]) + rng.randbytes(6) + num(rng, 2) + size + rng.randbytes(8)
        return bytes([0x83, fixed, 1, rng.choice([0, 0, 0, 6]), kind, 1, 0, rng.choice([0, 0, 3])]) + head + tlvs

    def esis():
        kind = pick(rng, [2, 4, 6], 32)
        count = rng.randrange(1, 4)
        body = {2: lambda: bytes([count]) + b''.join(address() for _ in range(count)), 4: address,
                6: lambda: address() + address() + rng.choice([b'\x00', address()])}.get(kind, lambda: b'')()
        body += options([129, 195, 197, 198, 205, 225, 226], {198: 2, 205: 1})
        body = body[:240]
        return bytes([0x82, 9 + len(body), 1, 0, kind]) + num(rng, 2) + rng.choice([b'\x00\x00', rng.randbytes(2)]) + body

    def clnp():
        kind = pick(rng, [1, 28, 28, 29, 30, 31], 32)
        flags = rng.randrange(8) << 5
        data = isis() if rng.random() < 0.3 else value(rng)
        body = address() + address() + (rng.randbytes(6) if flags & 0x80 else b'')

        def route():
            stops = some(rng, address, 3)
            return bytes([rng.randrange(2), 3]) + stops
        opts = some(rng, lambda: rng.choice([
            lambda: tlv8(193, bytes([rng.randrange(16) << 4 | rng.randrange(16), 0])), lambda: tlv8(195, bytes(
                [rng.choice([0x40, 0x80, 0xc0, 0]) | rng.randrange(64)]) + value(rng)),
                lambda: tlv8(205, bytes([rng.randrange(16)])),
            lambda: tlv8(197, bytes([rng.randrange(256)]) + value(rng)), lambda: tlv8(204, bytes(4)),
            lambda: tlv8(rng.choice([200, 203]), route())])(), 3)
        body = (body + opts)[:240]
        size = 9 + len(body)
        if kind == 1:
            data = bytes([0x81, 9 + 14, 1, 5, 28]) + struct.pack('>HH', 23, 0) + (b'\x06' + rng.randbytes(6)) * 2
        return (bytes([0x81, size, 1, rng.randrange(256), flags | kind]) + struct.pack('>HH', size + len(data), 0)
                + body + data)

    return rng.choice([isis, isis, isis, isis, esis, clnp])()


def rsvp(rng):
    """print-rsvp.c, objects of four bytes of header and their contents."""
    def label_words():
        return rng.randbytes(4 * rng.randint(1, 4))

    def hops():
        def one():
            kind = pick(rng, [1, 1, 2, 3, 3, 32, 64], 128)
            body = {1: lambda: ip4(rng) + bytes([rng.choice([32, 32, 32, rng.randrange(33)]), rng.randrange(4)]),
                    2: lambda: ip6(rng) + bytes(
                [128, rng.randrange(4)]), 3: lambda: rng.randbytes(1) + bytes([rng.randrange(1, 4)]) + rng.randbytes(4),
                    32: lambda: num(rng, 2)}.get(kind, lambda: rng.randbytes(2))()
            return tlv8(kind | rng.choice([0, 0x80]), body, 2)
        return some(rng, one, 5)

    def service():
        """The parameters of integrated services, lengths in words."""
        def parameter():
            kind = pick(rng, [1, 2, 4, 6, 8, 10, 127, 128, 129, 130, 131, 132, 133, 134, 135, 136])
            words = {1: 1, 4: 1, 6: 1, 8: 1, 10: 1, 127: 5, 128: 5, 130: 2, 133: 1, 134: 1, 135: 1,
                     136: 1}.get(kind, rng.randrange(4))
            return struct.pack('>BBH', kind, 0, words) + rng.randbytes(4 * words)

        def group():
            body = some(rng, parameter, 4)
            return struct.pack('>BBH', pick(rng, [1, 2, 5]), rng.choice([0, 0x80]), len(body) // 4) + body
        body = some(rng, group, 3)
        return struct.pack('>HH', 0, len(body) // 4) + body

    def tunnel(kind):
        return {1: lambda: ip4(rng) + nums(rng, 2, 2), 2: lambda: ip6(rng) + nums(rng, 2, 2),
                3: lambda: ip6(rng) + num(rng, 4),
                7: lambda: ip4(rng) + nums(rng, 2, 2), 8: lambda: ip6(rng) + nums(rng, 2, 2),
                12: lambda: ip4(rng) + nums(rng, 2, 2) + ip4(rng) + nums(rng, 2, 2),
                13: lambda: ip6(rng) + nums(rng, 2, 2) + ip6(rng) + nums(rng, 2, 2)}[kind]()

    def interface():
        def item():
            kind = pick(rng, [1, 2, 3, 4, 5])
            sub = rng.randrange(1, 4)
            body = {4: lambda: struct.pack('>H', 0) + bytes([rng.randrange(1, 13), rng.randrange(1, 4)]) + rng.randbytes(8),
                    5: lambda: num(rng, 4)}.get(kind, lambda: rng.choice([ip4, ip6, lambda r: r.randbytes(20)])(rng))()
            return struct.pack('>HBB', 4 + len(body), kind, sub) + body
        return some(rng, item, 3)

    named = lambda: (lambda n: bytes([rng.randrange(8), rng.randrange(8), rng.randrange(256),
                                      len(n)]) + pad(n))(text(rng))
    error = lambda: bytes([rng.randrange(8), rng.choice([1, 24, 25, 28, 125, rng.randrange(256)]), 0,
                           rng.randrange(20)])
    objects = {
        (1, 1): lambda: ip4(rng) + bytes([rng.choice([6, 17]), rng.randrange(2)]) + num(rng, 2),
        (1, 2): lambda: ip6(rng) + bytes([17, 0]) + num(rng, 2), (1, 7): lambda: ip4(rng) + nums(rng, 2, 2) + ip4(rng),
        (1, 8): lambda: ip6(rng) + nums(rng, 2, 2) + ip6(rng), (1, 11): lambda: ip4(rng) + nums(rng, 2, 2) + ip4(rng),
        (1, 13): lambda: nums(rng, 4, 2, 2) + ip4(rng), (1, 14): lambda: nums(rng, 4, 2, 2) + ip6(rng) + bytes(4),
        (3, 1): lambda: ip4(rng) + num(rng, 4), (3, 2): lambda: ip6(rng) + num(rng, 4),
        (3, 3): lambda: ip4(rng) + num(rng, 4) + tlv16(1, ip4(rng), 4), (3, 4): lambda: ip6(rng) + num(rng, 4),
        (4, 1): lambda: rng.randbytes(32), (5, 1): lambda: num(rng, 4), (6, 1): lambda: ip4(rng) + error(),
        (6, 2): lambda: ip6(rng) + error(), (6, 3): lambda: ip4(rng) + error(), (6, 4): lambda: ip6(rng) + error(),
        (7, 1): lambda: ip4(rng), (8, 1): lambda: struct.pack('>I', rng.choice([0x0a, 0x11, 0x12, 0])), (9, 2): service,
        (12, 2): service, (13, 2): service, (14, 1): lambda: value(rng), (15, 1): lambda: ip4(rng),
        (15, 2): lambda: ip6(rng),
        (16, 1): label_words, (16, 2): label_words, (16, 3): lambda: rng.randbytes(12),
        (19, 1): lambda: b'\x00\x00\x08\x00',
        (19, 2): lambda: rng.randbytes(12),
        (19, 3): lambda: b'\x00\x00\x08\x00' + bytes([rng.randrange(2), rng.choice([0, 0x80]), 0, 0]) * 2,
        (19, 4): lambda: bytes([rng.randrange(1, 13), rng.choice([1, 2, 51, 100, 150, 200]), 0, rng.randrange(60)]),
        (20, 1): hops, (21, 1): hops, (22, 1): lambda: nums(rng, 4, 4), (22, 2): lambda: nums(rng, 4, 4),
        (23, 1): lambda: rng.randbytes(8), (24, 1): lambda: rng.randbytes(8), (24, 2): lambda: rng.randbytes(8),
        (25, 1): lambda: rng.randbytes(4 * rng.randrange(1, 6)), (34, 1): label_words, (35, 2): label_words,
        (129, 3): lambda: rng.randbytes(12),
        (36, 1): lambda: bytes([rng.randrange(4), 0, 0, rng.randrange(4)]) + rng.randbytes(4 * rng.randrange(5)),
        (37, 1): lambda: rng.randbytes(4), (50, 1): lambda: ip4(rng), (50, 2): lambda: ip6(rng),
        (63, 7): lambda: some(rng, lambda: ip4(rng) + ip4(rng), 3), (66, 1): lambda: num(rng, 4),
        (125, 1): lambda: num(rng, 4),
        (130, 1): label_words, (131, 1): lambda: nums(rng, 4, 4), (134, 1): lambda: num(rng, 4),
        (195, 1): lambda: ip4(rng),
        (195, 2): lambda: ip6(rng), (196, 1): lambda: num(rng, 4),
        (204, 1): lambda: bytes([0, rng.randrange(4), 0, rng.choice([0, 0, 2])]) + some(
            rng, lambda: tlv8(rng.randrange(1, 4), rng.randbytes(rng.choice([2, 6])), 2), 3),
        (205, 1): lambda: bytes([rng.randrange(8), rng.randrange(8), 5, rng.randrange(4)]) + rng.randbytes(16),
        (205, 7): lambda: bytes([rng.randrange(8), rng.randrange(8), 5, 0]) + rng.randbytes(12), (207, 7): named,
        (207, 1): lambda: rng.randbytes(12) + named(), (229, 1): interface, (230, 1): lambda: rng.randbytes(16),
        (236, 1): lambda: rng.randbytes(4),
    }
    for kind in (10, 11):
        for sub in (1, 2, 3, 7, 8, 12, 13):
            objects[kind, sub] = lambda sub=sub: tunnel(sub)

    def one():
        kind, sub = rng.choice(list(objects))
        body = pad(objects[kind, sub]())
        if rng.random() < 0.05:
            sub = rng.randrange(16)
        return struct.pack('>HBB', 4 + len(body), kind, sub) + body

    def message(kind, body):
        return struct.pack('>BBHBBH', 0x10 | rng.randrange(2), kind, 0, 64, 0, 8 + len(body)) + body

    kind = pick(rng, [1, 2, 3, 4, 5, 6, 7, 12, 13, 14, 15, 20])
    if kind == 12:
        return message(12, b''.join(message(rng.choice([1, 2, 20]), some(rng, one, 3)) for _ in range(rng.randint(1, 3))))
    return message(kind, some(rng, one, 8))


def snmp(rng):
    """print-snmp.c, messages of versions 1, 2c and 3 in BER."""
    def ber(kind, data):
        size = len(data)
        if size < 128 and rng.random() < 0.97:
            return bytes([kind, size]) + data
        length = size.to_bytes(max(1, (size.bit_length() + 7) // 8), 'big')
        return bytes([kind, 0x80 | len(length)]) + length + data

    def integer(number=None, kind=2):
        if number is None:
            return ber(kind, num(rng, rng.choice([1, 1, 2, 3, 4, 4])))
        return ber(kind, number.to_bytes(max(1, number.bit_length() // 8 + 1), 'big'))

    def oid():
        known = [b'\x2b\x06\x01\x02\x01\x01\x01\x00', b'\x2b\x06\x01\x02\x01\x02\x02\x01\x0a\x03',
                 b'\x2b\x06\x01\x04\x01\x09\x02',
                 b'\x2b\x06\x01\x06\x03\x01\x01\x04\x01\x00', b'\x2b\x06\x01\x06\x03\x0f\x01\x01\x04\x00',
                 b'\x2b\x06\x01\x03', b'\x00', b'']
        return ber(6, rng.choice(known) + b''.join(rng.choice([b'\x01', b'\x07', b'\x81\x00', b'\xff\xff\xff\x7f'])
                                                   for _ in range(rng.randrange(5))))

    def variable():
        kind = rng.random()
        if kind < 0.15:
            return ber(rng.choice([0x80, 0x81, 0x82, 5]), b'')
        if kind < 0.3:
            return ber(4, rng.choice([text(rng), rng.randbytes(rng.randrange(20)), b'line\r\nline\x00']))
        return rng.choice([integer, oid, lambda: ber(0x40, ip4(rng)), lambda: integer(kind=0x41),
                           lambda: integer(kind=0x42),
                           lambda: integer(kind=0x43), lambda: ber(0x44, value(rng)),
                           lambda: ber(0x46, num(rng, rng.randrange(1, 9))),
                           lambda: ber(rng.randrange(256), value(rng)), lambda: ber(0x1f, b'\x01'),
                           lambda: ber(3, value(rng)),
                           lambda: ber(0x30, integer()), lambda: ber(1, num(rng, 1))])()

    def bindings():
        return ber(0x30, some(rng, lambda: ber(0x30, oid() + variable()), 4))

    def pdu():
        kind = rng.choice([0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa8])
        if kind == 0xa4:
            return ber(kind, oid() + ber(0x40, ip4(rng)) + integer(rng.randrange(8)) + integer() + integer(kind=0x43) + bindings())
        return ber(kind, integer() + integer(rng.choice([0, 0, rng.randrange(20)])) + integer(rng.randrange(5)) + bindings())

    version = rng.choice([0, 1, 1, 3, 3, rng.randrange(6)])
    if version != 3:
        return ber(0x30, integer(version) + ber(4, rng.choice([b'public', text(rng)])) + pdu())
    flags = rng.choice([0, 4, 4, 5, 7, rng.randrange(8)])
    model = rng.choice([3, 3, 3, 3, rng.randrange(1, 5)])
    header = ber(0x30, integer() + integer(65507) + ber(4, bytes([flags])) + integer(model))
    user = ber(0x30, ber(4, rng.randbytes(rng.choice([0, 12]))) + integer() + integer() + ber(4, text(rng, 10))
               + ber(4, rng.randbytes(12 if flags & 1 else 0)) + ber(4, rng.randbytes(8 if flags & 2 else 0)))
    scoped = ber(0x30, ber(4, rng.randbytes(rng.choice([0, 5, 12]))) + ber(4, text(rng, 8)) + pdu())
    return ber(0x30, integer(3) + header + ber(4, user) + (ber(4, rng.randbytes(24)) if flags & 2 else scoped))


def lmp(rng):
    """print-lmp.c."""
    def subobjects():
        return some(rng, lambda: rng.choice([tlv8(1, bytes([rng.choice([1, 51, 100, 150, 200]),
                                                            rng.randrange(1, 13)]) + rng.randbytes(8), 2),
                                             tlv8(2, b'\x00\x00' + num(rng, 4), 2),
                                             tlv8(rng.randrange(8), value(rng, [2, 6]), 2)]), 3)

    def ends(kind):
        return ip4(rng) if kind in (1, 2) else ip6(rng) if kind in (3, 4) else num(rng, 4)

    def link(sub):
        size = {1: ip4, 2: ip6}.get(sub, lambda r: num(r, 4))
        return bytes([rng.randrange(4), 0, 0, 0]) + size(rng) + size(rng)

    def status(sub):
        return some(rng, lambda: ends({1: 1, 2: 3}.get(sub, 5)) + rng.randbytes(1) + bytes([0, 0, rng.randrange(5)]), 3)

    makers = {
        1: lambda s: num(rng, 4), 2: lambda s: ip4(rng), 3: ends, 4: ends, 5: lambda s: num(rng, 4),
        6: lambda s: nums(rng, 2, 2),
        7: lambda s: nums(rng, 4, 4),
        8: lambda s: nums(rng, 2, 2, 4) + bytes([rng.randrange(1, 13), 0]) + num(rng, 2) + nums(rng, 4, 4),
        9: lambda s: num(rng, 4), 10: lambda s: num(rng, 4), 11: link, 12: lambda s: link(s) + subobjects(), 13: status,
        14: lambda s: some(rng, lambda: ends({1: 1, 2: 3}.get(s, 5)), 3), 20: lambda s: rng.randbytes(4),
        51: lambda s: {1: lambda: rng.randbytes(4), 2: lambda: bytes([rng.choice([5, 6, 5, 6, rng.randrange(256)])])
                       + rng.randbytes(15), 3: lambda: rng.randbytes(8)}.get(s, lambda: rng.randbytes(4))(),
    }

    def one():
        kind = pick(rng, list(makers))
        sub = pick(rng, {3: [1, 2, 3, 4, 5, 6], 4: [1, 2, 3, 4, 5, 6], 51: [1, 2, 3, 4], 11: [1, 2, 3], 12: [1, 2, 3],
                         13: [1, 2, 3], 14: [1, 2, 3],
                         1: [1, 2], 2: [1, 2], 5: [1, 2], 9: [1], 20: [1, 2]}.get(kind, [1]), 128)
        body = makers.get(kind, lambda s: value(rng))(sub)
        return struct.pack('>BBH', sub | rng.choice([0, 0x80]), kind, 4 + len(body)) + body

    body = some(rng, one, 6)
    return struct.pack('>BxBBHxx', 0x10, rng.randrange(4), pick(rng, [*range(1, 21), 50, 51, 52]), 8 + len(body)) + body


def ppp(rng):
    """print-ppp.c, the control protocols and compressed headers."""
    def option(kinds):
        def one():
            kind = pick(rng, list(kinds))
            return tlv8(kind, kinds.get(kind, lambda: value(rng))(), 2)
        return one

    def bits(*sizes):
        return lambda: nums(rng, *sizes)

    link_options = option({
        0: lambda: rng.randbytes(3) + value(rng), 1: bits(2), 2: bits(4),
        3: lambda: rng.choice([b'\xc0\x23', b'\xc2\x23' + bytes([pick(rng, [5, 6, 128, 129])]), b'\xc2\x27',
                               b'\xc0\x27', rng.randbytes(2)]),
        4: lambda: rng.choice([b'\xc0\x25' + num(rng, 4), rng.randbytes(2)]), 5: bits(4), 7: bits(), 8: bits(),
        9: bits(1), 10: bits(1),
        11: bits(2), 12: bits(), 13: lambda: bytes([rng.randrange(8)]) + text(rng), 17: bits(2), 18: bits(),
        19: lambda: bytes([rng.choice([0, 1, 2, 3, 4, 5, 6])]) + rng.choice([ip4(rng), rng.randbytes(6), text(rng)]),
        23: bits(2),
        27: bits(2), 28: bits(4), 29: bits(2), 30: bits(2)})
    address_options = option({
        1: lambda: ip4(rng) + ip4(rng),
        2: lambda: b'\x00\x2d' + bits(1, 1)() if rng.random() < 0.5 else b'\x00\x61' + rng.randbytes(10) + some(
            rng, lambda: tlv8(rng.choice([1, 2]), b'', 2), 2), 3: lambda: ip4(rng), 4: lambda: ip4(rng),
            129: lambda: ip4(rng), 130: lambda: ip4(rng),
        131: lambda: ip4(rng), 132: lambda: ip4(rng)})
    compression = option({0: lambda: rng.randbytes(4), 1: bits(), 2: bits(), 17: bits(2, 1), 18: bits(4),
                          21: lambda: bytes(
        [1 << 5 | rng.randrange(9, 17)]), 24: bits(1, 1, 1, 1), 26: lambda: bytes([0x78, 0])})

    def control(options, protocol):
        def make():
            code = pick(rng, [1, 1, 1, *range(16)])
            if code in (1, 2, 3, 4):
                body = some(rng, options, 6)
            elif code == 7:
                body = b'\x02\x01\x00\x04'
            elif code == 8:
                body = rng.choice([b'\x00\x21', b'\x80\x21']) + b'\x01\x01\x00\x04'
            elif code in (9, 10, 11):
                body = num(rng, 4) + value(rng)
            elif code in (12, 13):
                body = nums(rng, 4, 4) + text(rng)
            else:
                body = value(rng)
            return protocol, bytes([code, rng.randrange(256)]) + struct.pack('>H', 4 + len(body)) + body
        return make

    def password():
        code, one, two = pick(rng, [1, 2, 3]), text(rng), text(rng)
        body = tlv8(0, one)[1:] + (tlv8(0, two)[1:] if code == 1 else b'')
        return 0xc023, bytes([code, 1]) + struct.pack('>H', 4 + len(body)) + body

    def challenge():
        code = pick(rng, [1, 2, 3, 4])
        body = tlv8(0, rng.randbytes(16))[1:] + text(rng) if code < 3 else text(rng)
        return 0xc223, bytes([code, 1]) + struct.pack('>H', 4 + len(body)) + body

    def bandwidth():
        kind = pick(rng, range(1, 9))
        body = (bytes([rng.randrange(5)]) if kind in (2, 4, 6, 8) else b'') + value(rng)
        return 0xc02d, bytes([kind, 1]) + struct.pack('>H', 4 + len(body)) + body

    def fragment():
        return 0x3d, struct.pack('>H', rng.choice([0, 0x4000, 0x8000, 0xc000]) | rng.randrange(4096)) + value(rng)

    protocol, body = rng.choice([
        control(link_options, 0xc021), control(link_options, 0xc021), control(address_options, 0x8021),
        control(address_options, 0x8021),
        control(option({1: bits(8)}), 0x8057), control(compression, 0x80fd), control(option({1: bits(4)}), 0xc02b),
        control(link_options, 0x8281),
        control(link_options, 0x8023), password, challenge, bandwidth, fragment,
        lambda: (0x21, pcaplib.ipv4(1, icmp(rng))),
        lambda: (0x57, ip6_options(rng)), lambda: (rng.choice([0x23, 0x2b, 0x283, 0xfd, 0x281, 0xc025,
                                                               rng.randrange(65536)]), value(rng))])()
    head = struct.pack('>H', protocol) if protocol > 255 or rng.random() < 0.7 else bytes([protocol])
    return rng.choice([b'\xff\x03', b'\xff\x03', b'']) + head + body


def l2tp(rng):
    """print-l2tp.c."""
    makers = {
        0: lambda: struct.pack('>H', pick(rng, range(1, 17), 65536)), 1: lambda: nums(rng, 2, 2) + text(rng),
        2: lambda: b'\x01\x00',
        3: lambda: num(rng, 4), 4: lambda: num(rng, 4), 5: lambda: rng.randbytes(8), 6: lambda: num(rng, 2),
        7: lambda: text(rng),
        8: lambda: text(rng), 9: lambda: num(rng, 2), 10: lambda: num(rng, 2), 11: lambda: value(rng),
        12: lambda: nums(rng, 2, 1) + text(rng),
        13: lambda: rng.randbytes(16), 14: lambda: num(rng, 2), 15: lambda: num(rng, 4), 16: lambda: num(rng, 4),
        17: lambda: num(rng, 4),
        18: lambda: num(rng, 4), 19: lambda: num(rng, 4), 20: lambda: num(rng, 2), 21: lambda: text(rng),
        22: lambda: text(rng),
        23: lambda: text(rng), 24: lambda: num(rng, 4), 25: lambda: num(rng, 4), 26: lambda: value(rng),
        27: lambda: value(rng),
        28: lambda: value(rng), 29: lambda: struct.pack('>H', rng.randrange(6)), 30: lambda: text(rng),
        31: lambda: value(rng),
        32: lambda: num(rng, 2), 33: lambda: value(rng), 34: lambda: bytes(2) + nums(rng, *[4] * 6),
        35: lambda: bytes(2) + rng.randbytes(8),
        36: lambda: value(rng), 37: lambda: text(rng), 38: lambda: num(rng, 4), 39: lambda: b'',
        46: lambda: nums(rng, 2, 2) + bytes([rng.randrange(3)]) + text(rng),
    }

    def field(kind):
        data = makers.get(kind, lambda: value(rng))()
        vendor = 0 if rng.random() < 0.95 else rng.randrange(65536)
        return struct.pack('>HHH', rng.choice([0x8000, 0x8000, 0, 0xc000]) | 6 + len(data), vendor, kind) + data

    if rng.random() < 0.7:
        flags, body = 0xc802, rng.choice([b'', field(0) + some(rng, lambda: field(pick(rng, list(makers))), 8)])
    else:
        flags, body = 2 | rng.choice([0, 0x4000]) | rng.choice([0, 0x800]) | rng.choice([0, 0x200]) | rng.choice([0, 0x100]), ppp(rng)
    rest = nums(rng, 2, 2) + (nums(rng, 2, 2) if flags & 0x800 else b'')
    if flags & 0x200:
        skip = rng.randrange(5)
        rest += struct.pack('>H', skip) + bytes(skip)
    rest += body
    size = struct.pack('>H', 4 + len(rest)) if flags & 0x4000 else b''
    return struct.pack('>H', flags) + size + rest


def icmp6(rng):
    """print-icmp6.c."""
    def option():
        kind = pick(rng, [1, 2, 3, 4, 5, 7, 8, 9, 24, 25, 31, 37, 38])
        body = {1: lambda: rng.randbytes(6), 2: lambda: rng.randbytes(6),
                3: lambda: bytes([rng.randrange(129)]) + rng.randbytes(13) + ip6(rng),
                4: lambda: bytes(6) + ip6_options(rng), 5: lambda: nums(rng, 2, 4), 7: lambda: nums(rng, 2, 4),
                8: lambda: rng.randbytes(6) + ip6(rng),
                24: lambda: rng.randbytes(6) + ip6(rng)[:rng.choice([0, 8, 16])],
                25: lambda: nums(rng, 2, 4) + some(rng, lambda: ip6(rng), 3),
                31: lambda: nums(rng, 2, 4) + some(rng, lambda: name(rng), 3), 37: lambda: text(rng),
                38: lambda: rng.randbytes(14)}.get(kind, lambda: value(rng))()
        body += bytes(-(len(body) + 2) % 8)
        return bytes([kind, (len(body) + 2) // 8]) + body

    def rpl():
        """The messages of the routing protocol for lossy networks."""
        def item():
            kind = pick(rng, range(0, 10))
            if kind == 0:
                return b'\x00'
            return tlv8(kind, {3: lambda: rng.randbytes(6) + ip6(rng), 4: lambda: rng.randbytes(14),
                               5: lambda: b'\x00\x40' + ip6(rng)[:8],
                               6: lambda: rng.randbytes(4) + ip6(rng),
                               8: lambda: rng.randbytes(14) + ip6(rng)}.get(kind, lambda: value(rng))())
        code = pick(rng, [0, 1, 1, 2, 2, 3, 0x80, 0x81, 0x82, 0x83, 0x8a])
        base = {0: 2, 1: 24, 2: 4, 3: 4}.get(code & 0x7f, 8)
        body = rng.randbytes(base)
        if code == 2:
            body = body[:1] + bytes([rng.choice([0x40, 0xc0, 0, 0x80])]) + body[2:]
        if code == 2 and body[1] & 0x40 or code == 3 and body[1] & 0x80:
            body += ip6(rng)
        return code, body + some(rng, item, 4)

    def records():
        def one():
            count = rng.randrange(4)
            return bytes([pick(rng, range(1, 7)), 0]) + struct.pack('>H', count) + ip6(rng) + b''.join(ip6(rng) for _ in range(count))
        count = rng.randrange(4)
        return bytes(2) + struct.pack('>H', count) + b''.join(one() for _ in range(count))

    def query():
        count = rng.randrange(4)
        body = num(rng, 2) + bytes(2) + ip6(rng)
        return rng.choice([body, body + rng.randbytes(2) + struct.pack('>H', count) + b''.join(ip6(rng) for _ in range(count))])

    def node():
        kind = pick(rng, [0, 1, 2, 3, 4], 65536)
        return struct.pack('>HH', kind, rng.randrange(64)) + rng.randbytes(8) + rng.choice([
            b'', ip6(rng), num(rng, 4) + name(rng), num(rng, 4) + tlv8(0, text(rng))[1:], ip4(rng),
            num(rng, 4) + ip6(rng), name(rng), num(rng, 4) + ip4(rng)])

    def renumber():
        head = rng.randbytes(4) + bytes([rng.randrange(256), rng.randrange(256)]) + num(rng, 2) + bytes(4)

        def match():
            uses = rng.randrange(3)
            return (bytes([pick(rng, [1, 2, 3]), 3 + 4 * uses, 1, 64, 0, 128, 0, 0]) + ip6(rng)
                    + b''.join(rng.randbytes(4) + nums(rng, 4, 4)
                               + rng.choice([bytes(4), rng.randbytes(4)]) + ip6(rng) for _ in range(uses)))
        return head + rng.choice([some(rng, match, 2), rng.randbytes(8) + ip6(rng)])

    kind = pick(rng, [1, 2, 3, 4, 128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 143, 143, 144, 145,
                      146, 147, 148, 155, 155, 155])
    code = rng.choice([0, 0, rng.randrange(8)])
    if kind == 155:
        code, body = rpl()
    else:
        options = lambda: some(rng, option, 4)
        body = {
            130: query, 131: lambda: bytes(4) + ip6(rng), 132: lambda: bytes(4) + ip6(rng),
            133: lambda: bytes(4) + options(),
            134: lambda: bytes([64, rng.randrange(256)]) + nums(rng, 2, 4, 4) + options(),
            135: lambda: bytes(4) + ip6(rng) + options(),
            136: lambda: bytes([rng.randrange(256), 0, 0, 0]) + ip6(rng) + options(),
            137: lambda: bytes(4) + ip6(rng) + ip6(rng) + options(),
            138: renumber, 139: node, 140: node, 143: records, 144: lambda: nums(rng, 2, 2),
            145: lambda: nums(rng, 2, 2) + ip6(rng),
            146: lambda: nums(rng, 2, 2), 147: lambda: nums(rng, 2, 2) + options(),
            128: lambda: nums(rng, 2, 2) + value(rng),
            129: lambda: nums(rng, 2, 2) + value(rng)}.get(kind, lambda: num(rng, 4) + ip6_options(rng))()
        if kind == 138:
            code = rng.choice([0, 1, 255])
    data = bytes([kind, code, 0, 0]) + body
    return struct.pack('>IHBB', 0x60000000, len(data), 58, 255) + ip6(rng) + ip6(rng) + data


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
    'mfr': (mfr, link(DLT_MFR)),
    'tipc': (tipc, ether(0x88ca)),
    'macsec': (macsec, ether(0x88e5)),
    'ip6opts': (ip6_options, link(DLT_RAW)),
    'pktap': (pktap, link(DLT_PKTAP)),
    'null': (null, link(DLT_NULL)),
    'rx': (rx, peers()),
    'nfs': (nfs, peers(record=True)),
    'isakmp': (isakmp, udp(500)),
    'isakmp_nat': (isakmp_nat, udp(4500)),
    '802_15_4': (wpan, link(DLT_IEEE802_15_4_NOFCS), '-vvvv'),
    '802_15_4_fcs': (wpan_fcs, link(DLT_IEEE802_15_4_WITHFCS), '-vvvv'),
    '802_15_4_tap': (wpan_tap, link(DLT_IEEE802_15_4_TAP)),
    'bgp': (bgp, tcp(179)),
    'isoclns': (isoclns, llc(0xfe)),
    'rsvp': (rsvp, ip(46)),
    'snmp': (snmp, udp(161, 162)),
    'lmp': (lmp, udp(701)),
    'ppp': (ppp, link(DLT_PPP)),
    'l2tp': (l2tp, udp(1701)),
    'icmp6': (icmp6, link(DLT_RAW)),
}


def build(rng):
    """The name of a printer, the link type of its packets, a function that
    makes one of them, and the options that select the printer."""
    printer = rng.choice(list(BUILDERS))
    make, (linktype, place), *options = BUILDERS[printer]
    # A call and its reply come as a list and go into packets that follow each
    # other.
    waiting = []

    def packet():
        if not waiting:
            made = make(rng)
            waiting.extend(made if isinstance(made, list) else [made])
        return place(rng, waiting.pop(0))

    return printer, linktype, packet, options
