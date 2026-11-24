"""Writes crates/tcpdump/src/sboxes.rs, the substitution tables of the -E
ciphers that have no short formula.

Usage, inside Linux from the root of the project:
    python3 -I maint/cipher_tables.py

The tables come from the libcrypto that the build of the original links.
libcrypto keeps them as bytes or spread over 32-bit words, so the script
looks for the first bytes of each table in every byte of a 1, 4 or 8 byte
stride. The test of crates/tcpdump/src/evp.rs checks the ciphers that use
them against the same libcrypto.
"""
import os

LIBCRYPTO = '/lib/x86_64-linux-gnu/libcrypto.so.3'
OUT = os.path.join('crates', 'tcpdump', 'src', 'sboxes.rs')

# Name, comment and the first bytes of the table.
TABLES = [
    ('CAMELLIA_SBOX1', 'The S-box s1 of Camellia, RFC 3713.', '70822cecb327c0e5'),
    ('ARIA_SB2', 'The S-box SB2 of ARIA, RFC 5794.', 'e24e54fc94c24acc'),
    ('ARIA_SB4', 'The S-box SB4 of ARIA, RFC 5794.', '3068991b87b92178'),
    ('SM4_SBOX', 'The S-box of SM4, GB/T 32907-2016.', 'd690e9fecce13db7'),
]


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


def main():
    data = open(LIBCRYPTO, 'rb').read()
    out = ['//! Substitution tables of the `-E` ciphers, written by',
           '//! maint/cipher_tables.py from libcrypto.', '']
    for name, comment, signature in TABLES:
        table = find(data, bytes.fromhex(signature))
        out.append('/// ' + comment)
        out.append('pub const %s: [u8; 256] = [' % name)
        for row in range(0, 256, 16):
            out.append('    ' + ' '.join('0x%02x,' % b for b in table[row:row + 16]))
        out.append('];')
        out.append('')
    with open(OUT, 'w', newline='\n') as f:
        f.write('\n'.join(out))
    print('%d tables' % len(TABLES))


main()
