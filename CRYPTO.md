# Cryptography

The original takes its ciphers and hashes from libcrypto of OpenSSL. The port has no
dependencies, so it has its own code for them. This file shows why that code can be trusted
and how to check it yourself.

## What it is for

- `-E` decrypts ESP packets with the keys that the user gives, to print what is inside.
- `-M` checks the MD5 signatures of TCP and the HMAC-MD5 signatures of IS-IS and RSVP with
  the secret that the user gives.
- SHA-1 checks the triple DES key wrap of CMS, one of the ciphers of `-E`.

The code only decrypts and checks. It never encrypts and never protects data. It reads
traffic that the user already has the keys for, as the original does.

## Why it is correct

Each algorithm follows a public standard. The module names the standard and the section in
its first lines.

| Module | Standard |
| --- | --- |
| `aes.rs` | FIPS 197 |
| `des.rs` | FIPS 46-3, triple DES of NIST SP 800-67, DESX of RSA |
| `aria.rs` | RFC 5794 |
| `camellia.rs` | RFC 3713 |
| `seed.rs` | RFC 4269 |
| `sm4.rs` | GB/T 32907-2016 |
| `cast5.rs` | RFC 2144 |
| `rc2.rs` | RFC 2268 |
| `blowfish.rs` | The paper of Bruce Schneier |
| `rc4.rs` | RC4 as RFC 6229 describes it |
| `chacha20.rs` | RFC 8439 |
| `modes.rs` | NIST SP 800-38A (ECB, CBC, CFB, CFB1, CFB8, OFB, CTR), SP 800-38D (GCM), IEEE 1619 (XTS), RFC 7253 (OCB), RFC 3394 and 5649 (key wrap), RFC 3217 (triple DES key wrap) |
| `md5.rs` | RFC 1321, HMAC of RFC 2104 |
| `sha1.rs` | FIPS 180-4 |

Three kinds of tests check it.

1. **Known answers.** The tests of each cipher and hash run published examples, most of them
   from the standard itself, such as FIPS 197 appendix C, NIST SP 800-67 appendix B or
   RFC 8439 section 2.4.2. The modes of `modes.rs` are checked by the comparison below. CCM
   always fails, like in the original, since libcrypto needs the length of the message first.
2. **Comparison with libcrypto.** `maint/esp_vectors.py` calls libcrypto 3.0, the library of
   the original, the same way that `print-esp.c` does. It writes `tests/esp_vectors.txt`. That
   file covers every cipher name that `-E` takes, the pattern and zero keys, and ciphertexts
   from 0 to 100 bytes. Stream modes get 14 lengths. Modes that need whole blocks get every
   multiple of the block up to 48 bytes. `cargo test` decrypts them all and compares the
   result with libcrypto.
3. **The tests of the original.** The `-E` tests of `tests/TESTLIST` print the decrypted packets
   byte for byte like tcpdump.

## Limits

- The code is written in safe Rust. A wrong key or a broken packet gives an error or garbage
  output, and the program does not crash.
- The code does not run in constant time. That matters only for secrets that an attacker may
  probe through timing, and the program only reads captured files with keys the user typed.
- No cryptographer has reviewed this code. The tests above are the evidence.

## Check it yourself

```
cargo test
```

To build the vectors again from libcrypto on Linux, build the original with
`maint/build-oracle.sh`, then run `python3 -I maint/esp_ciphers.py` and
`python3 -I maint/esp_vectors.py`. `git diff tests/esp_vectors.txt` then shows nothing.
