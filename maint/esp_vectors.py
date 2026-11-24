"""Writes the test vectors of the -E ciphers from libcrypto.

Usage, inside Linux from the root of the project after maint/build-oracle.sh
and maint/esp_ciphers.py:
    python3 -I maint/esp_vectors.py

For every algorithm of crates/tcpdump/src/evp_names.rs it repeats the calls
of print-esp.c, do_decrypt, through the libcrypto that the build of the
original links. The ciphers of the legacy provider of OpenSSL 3 crash that
build, so they come from the legacy provider, the way OpenSSL 1.1 has them.

Each line of tests/esp_vectors.txt is one of
    NAME iv IV_LEN block BLOCK_SIZE
    NAME SECRET LEN RESULT
    NAME SECRET hex:CIPHERTEXT RESULT
where SECRET is `a` for the pattern secret and `z` for the zero one, LEN
names the pattern ciphertext of that length, and RESULT is the MD5 of the
plaintext buffer of do_decrypt or `!update` when EVP_DecryptUpdate fails.
The patterns are in crates/tcpdump/src/evp.rs.
"""
import ctypes
import hashlib
import os
import re

LIB = ctypes.CDLL('libcrypto.so.3')
OUT = os.path.join('tests', 'esp_vectors.txt')
NAMES = os.path.join('crates', 'tcpdump', 'src', 'evp_names.rs')
LENGTHS = [0, 1, 7, 8, 15, 16, 17, 24, 31, 32, 33, 40, 48, 100]

P = ctypes.c_void_p
LIB.EVP_get_cipherbyname.restype = P
LIB.EVP_get_cipherbyname.argtypes = [ctypes.c_char_p]
LIB.EVP_CIPHER_CTX_new.restype = P
LIB.EVP_CIPHER_CTX_free.argtypes = [P]
LIB.EVP_DecryptInit_ex.argtypes = [P, P, P, P, P]
LIB.EVP_EncryptInit_ex.argtypes = [P, P, P, P, P]
LIB.EVP_CIPHER_get_iv_length.argtypes = [P]
LIB.EVP_CIPHER_CTX_get_block_size.argtypes = [P]
LIB.EVP_CIPHER_CTX_set_padding.argtypes = [P, ctypes.c_int]
LIB.EVP_DecryptUpdate.argtypes = [P, P, ctypes.POINTER(ctypes.c_int), P, ctypes.c_int]
LIB.EVP_EncryptUpdate.argtypes = [P, P, ctypes.POINTER(ctypes.c_int), P, ctypes.c_int]
LIB.EVP_CIPHER_fetch.restype = P
LIB.EVP_CIPHER_fetch.argtypes = [P, ctypes.c_char_p, ctypes.c_char_p]
LIB.OSSL_PROVIDER_load.restype = P
LIB.OSSL_PROVIDER_load.argtypes = [P, ctypes.c_char_p]
LIB.EVP_CIPHER_CTX_set_flags.argtypes = [P, ctypes.c_int]


def pattern_secret():
    return bytes((i * 7 + 3) % 256 for i in range(64)) + bytes(192)


def pattern_iv(n):
    return bytes((i * 13 + 5) % 256 for i in range(n))


def pattern_ct(n):
    return bytes((j * 29 + n * 11 + 17) % 256 for j in range(n))


def legacy(name):
    """The libcrypto of the build has no legacy provider loaded."""
    return ctypes.cast(LIB.EVP_CIPHER_fetch(None, name.encode(), None), P).value is None


def cipher(name):
    evp = LIB.EVP_get_cipherbyname(name.encode())
    if legacy(name):
        evp = LIB.EVP_CIPHER_fetch(None, name.encode(), b'provider=legacy')
    return evp


def decrypt(evp, secret, iv, ct):
    """print-esp.c, do_decrypt. It ignores a failed init, see the check
    `< 0` of set_cipher_parameters."""
    ctx = LIB.EVP_CIPHER_CTX_new()
    key = ctypes.create_string_buffer(secret, 256)
    ivb = ctypes.create_string_buffer(iv + bytes(64))
    LIB.EVP_DecryptInit_ex(ctx, evp, None, key, None)
    LIB.EVP_DecryptInit_ex(ctx, None, None, None, ivb)
    LIB.EVP_CIPHER_CTX_set_padding(ctx, 0)
    out = ctypes.create_string_buffer(len(ct) + 64)
    n = ctypes.c_int(0)
    inp = ctypes.create_string_buffer(ct, len(ct) + 1)
    ok = LIB.EVP_DecryptUpdate(ctx, out, ctypes.byref(n), inp, len(ct))
    LIB.EVP_CIPHER_CTX_free(ctx)
    if not ok:
        return '!update'
    # do_decrypt hands over the whole calloc buffer of the ciphertext length.
    return hashlib.md5(out.raw[:n.value][:len(ct)].ljust(len(ct), b'\0')).hexdigest()


def encrypt(evp, secret, iv, pt):
    ctx = LIB.EVP_CIPHER_CTX_new()
    LIB.EVP_CIPHER_CTX_set_flags(ctx, 1)  # EVP_CIPHER_CTX_FLAG_WRAP_ALLOW
    key = ctypes.create_string_buffer(secret, 256)
    ivb = ctypes.create_string_buffer(iv + bytes(64))
    LIB.EVP_EncryptInit_ex(ctx, evp, None, key, ivb)
    LIB.EVP_CIPHER_CTX_set_padding(ctx, 0)
    out = ctypes.create_string_buffer(len(pt) + 64)
    n = ctypes.c_int(0)
    LIB.EVP_EncryptUpdate(ctx, out, ctypes.byref(n), pt, len(pt))
    LIB.EVP_CIPHER_CTX_free(ctx)
    return out.raw[:n.value]


def main():
    LIB.OSSL_PROVIDER_load(None, b'default')
    LIB.OSSL_PROVIDER_load(None, b'legacy')
    names = sorted(set(re.findall(r'"([A-Z0-9-]+)"\)', open(NAMES).read())))
    lines = []
    secrets = {'a': pattern_secret(), 'z': bytes(256)}
    for name in names:
        evp = cipher(name)
        ivlen = LIB.EVP_CIPHER_get_iv_length(evp)
        iv = pattern_iv(ivlen)
        ctx = LIB.EVP_CIPHER_CTX_new()
        LIB.EVP_DecryptInit_ex(ctx, evp, None, ctypes.create_string_buffer(secrets['a'], 256), None)
        block = LIB.EVP_CIPHER_CTX_get_block_size(ctx)
        LIB.EVP_CIPHER_CTX_free(ctx)
        lines.append('%s iv %d block %d' % (name, ivlen, block))
        for s, secret in secrets.items():
            for n in LENGTHS if s == 'a' else [32]:
                if n % block == 0:
                    lines.append('%s %s %d %s' % (name, s, n, decrypt(evp, secret, iv, pattern_ct(n))))
        if 'WRAP' in name:
            for n in [8, 16, 20, 24, 32]:
                ct = encrypt(evp, secrets['a'], iv, bytes(range(n)))
                if ct:
                    lines.append('%s a hex:%s %s' % (name, ct.hex(), decrypt(evp, secrets['a'], iv, ct)))
    with open(OUT, 'w', newline='\n') as f:
        f.write('\n'.join(lines) + '\n')
    print('%d ciphers, %d lines' % (len(names), len(lines)))


main()
