# tcpdump-rs

A port of [tcpdump](https://github.com/the-tcpdump-group/tcpdump) to Rust. The output matches
the original byte for byte, and packets are parsed in safe code.

`tcpdump-rs` is a working name.

## Status

Early work. [STATUS.md](STATUS.md) lists what is done and what comes next.

## Cryptography

`-E` and `-M` use ciphers and hashes of the port in place of libcrypto.
[CRYPTO.md](CRYPTO.md) lists the standards they follow and the tests that compare them with
libcrypto.

## SMB

The SMB printer is built only with `cargo build --features smb`, like the `ENABLE_SMB` option
of the original. The original leaves it out by default and calls it possibly buggy.
`cargo test --features smb` runs the tests of the original for that build.

## Windows

The port reads `services` and `ethers` only from `System32\drivers\etc`, where only an
administrator writes. The original also reads a `services` file in the current folder and
`\etc\ethers` on the current drive, and any user may create both. The capture loads
`wpcap.dll` only from the Npcap folder or the system folder.

## Tests

The test suite of the original decides what is correct. Clone the release tag named in
`STATUS.md` into `upstream/` and run `cargo test`.

```
git clone --depth 1 --branch tcpdump-4.99.7 -c core.autocrlf=false -c core.eol=lf https://github.com/the-tcpdump-group/tcpdump upstream
cargo test
```

`cargo test original_test_suite -- --nocapture` prints the count of passing tests and the
first differences.

## Licence

BSD-3-Clause, the licence of the original. `LICENSE` and `CREDITS` are the files of the
original, unchanged.
