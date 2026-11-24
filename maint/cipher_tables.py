"""Writes crates/tcpdump/src/sboxes.rs, the substitution tables of the -E
ciphers that have no short formula.

Usage, inside Linux from the root of the project:
    python3 -I maint/cipher_tables.py

The tables of Blowfish are the hexadecimal digits of pi, which the script
computes. The others come from the libcrypto that the build of the original
links. libcrypto keeps them as bytes or spread over 32-bit words, so the
script looks for the first bytes of each table in every byte of a 1, 4 or
8 byte stride, or for the first word of a table of words. The test of
crates/tcpdump/src/evp.rs checks the ciphers that use them against the same
libcrypto.
"""
import os
import struct

LIBCRYPTO = '/lib/x86_64-linux-gnu/libcrypto.so.3'
OUT = os.path.join('crates', 'tcpdump', 'src', 'sboxes.rs')

# Name, comment and the first bytes of the table.
TABLES = [
    ('CAMELLIA_SBOX1', 'The S-box s1 of Camellia, RFC 3713.', '70822cecb327c0e5'),
    ('ARIA_SB2', 'The S-box SB2 of ARIA, RFC 5794.', 'e24e54fc94c24acc'),
    ('ARIA_SB4', 'The S-box SB4 of ARIA, RFC 5794.', '3068991b87b92178'),
    ('SM4_SBOX', 'The S-box of SM4, GB/T 32907-2016.', 'd690e9fecce13db7'),
    ('RC2_PITABLE', 'The permutation PITABLE of RC2, RFC 2268.', 'd978f9c419ddb5ed'),
]

# The first words of the S-boxes S1 to S8 of CAST5, RFC 2144.
CAST5 = [0x30fb40d4, 0x1f201094, 0x8defc240, 0x9db30420,
         0x7ec90c04, 0xf6fa8f9d, 0x85e04019, 0xe216300d]

# The first word of the table SS0 of SEED, RFC 4269.
SEED_SS0 = 0x2989a1a8
# The masks of SS0 to SS3, which repeat S0 and S1 in each byte.
SEED_MASKS = [0x3fcff3fc, 0xfc3fcff3, 0xf3fc3fcf, 0xcff3fc3f]


def find(data, signature):
    """The one permutation of 256 bytes that starts with `signature`."""
    found = set()
    for stride in (1, 4, 8):
        for start in range(stride):
            view = data[start::stride]
            i = view.find(signature)
            while i >= 0:
                table = view[i:i + 256]
                if len(set(table)) == 256:
                    found.add(table)
                i = view.find(signature, i + 1)
    if len(found) != 1:
        raise SystemExit('%s: %d tables' % (signature.hex(), len(found)))
    return found.pop()


def words(data, first, count):
    """The one table of `count` 32-bit words that starts with `first`."""
    found = set()
    i = data.find(struct.pack('<I', first))
    while i >= 0:
        if i + 4 * count <= len(data):
            found.add(struct.unpack_from('<%dI' % count, data, i))
        i = data.find(struct.pack('<I', first), i + 1)
    if len(found) != 1:
        raise SystemExit('%08x: %d tables' % (first, len(found)))
    return found.pop()


def pi_hex(n):
    """The first `n` hexadecimal digits of the fraction of pi, by the
    formula of Machin."""
    prec = 4 * n + 64
    one = 1 << prec

    def atan_inv(x):
        total, power, k, sign = 0, one // x, 1, 1
        while power:
            total += sign * (power // k)
            power //= x * x
            k += 2
            sign = -sign
        return total

    pi = 16 * atan_inv(5) - 4 * atan_inv(239)
    return (pi - 3 * one) >> (prec - 4 * n)


def seed_sboxes(data):
    """S0 and S1 of SEED, the bytes that the masks of SS0 and SS1 leave."""
    ss = words(data, SEED_SS0, 1024)
    tables = [ss[256 * i:256 * (i + 1)] for i in range(4)]
    s0 = bytes(b0 | b1 | b2 | b3 for b0, b1, b2, b3 in (w.to_bytes(4, 'little') for w in tables[0]))
    s1 = bytes(b0 | b1 | b2 | b3 for b0, b1, b2, b3 in (w.to_bytes(4, 'little') for w in tables[1]))
    for table, s, mask in zip(tables, [s0, s1, s0, s1], SEED_MASKS):
        if any(w != (b * 0x01010101) & mask for w, b in zip(table, s)):
            raise SystemExit('SEED: the tables have another form')
    return s0, s1


def byte_table(out, name, comment, table):
    out.append('/// ' + comment)
    out.append('pub const %s: [u8; 256] = [' % name)
    for row in range(0, 256, 16):
        out.append('    ' + ' '.join('0x%02x,' % b for b in table[row:row + 16]))
    out.append('];')
    out.append('')


def word_rows(out, table, indent):
    for row in range(0, len(table), 6):
        out.append(indent + ' '.join('0x%08x,' % w for w in table[row:row + 6]))


def main():
    data = open(LIBCRYPTO, 'rb').read()
    out = ['//! Substitution tables of the `-E` ciphers, written by',
           '//! maint/cipher_tables.py from libcrypto.', '']
    for name, comment, signature in TABLES:
        byte_table(out, name, comment, find(data, bytes.fromhex(signature)))
    s0, s1 = seed_sboxes(data)
    byte_table(out, 'SEED_S0', 'The S-box S0 of SEED, RFC 4269.', s0)
    byte_table(out, 'SEED_S1', 'The S-box S1 of SEED, RFC 4269.', s1)
    out.append('/// The S-boxes S1 to S8 of CAST5, RFC 2144.')
    out.append('pub const CAST5_S: [[u32; 256]; 8] = [')
    for first in CAST5:
        out.append('    [')
        word_rows(out, words(data, first, 256), '        ')
        out.append('    ],')
    out.append('];')
    out.append('')
    digits = pi_hex(8 * (18 + 1024)).to_bytes(4 * (18 + 1024), 'big')
    pi = struct.unpack('>%dI' % (18 + 1024), digits)
    out.append('/// The initial P-array of Blowfish, the first digits of the fraction of')
    out.append('/// pi.')
    out.append('pub const BLOWFISH_P: [u32; 18] = [')
    word_rows(out, pi[:18], '    ')
    out.append('];')
    out.append('')
    out.append('/// The initial S-boxes of Blowfish, the digits of pi after the P-array.')
    out.append('pub const BLOWFISH_S: [[u32; 256]; 4] = [')
    for i in range(4):
        out.append('    [')
        word_rows(out, pi[18 + 256 * i:18 + 256 * (i + 1)], '        ')
        out.append('    ],')
    out.append('];')
    out.append('')
    with open(OUT, 'w', newline='\n') as f:
        f.write('\n'.join(out))
    print('%d lines' % len(out))


main()
