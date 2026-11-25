# tcpdump-rs

A port of [tcpdump](https://github.com/the-tcpdump-group/tcpdump) to Rust. The output matches
the original byte for byte, and packets are parsed in safe code.

`tcpdump-rs` is a working name.

## Status

All 642 tests of tcpdump 4.99.7 pass. [STATUS.md](STATUS.md) lists what is done and the known
gaps.

## Build

```
cargo build --release
```

The program is `target/release/tcpdump`. It is tested on Windows and 64-bit Linux. The build
stops on 32-bit Unix systems and on NetBSD. Capture from an interface loads libpcap of the
system at run time, which is Npcap on Windows. Reading and writing files needs no libpcap.

`cargo run` runs the program in the GMT zone, since `.cargo/config.toml` sets `TZ` for the
tests.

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

The test suite of the original decides what is correct. The tests read tcpdump 4.99.7 from
`upstream/`, libpcap 1.10.7 from `upstream-libpcap/` and the filter tests of libpcap master
from `upstream-libpcap-master/`.

```
git clone --depth 1 --branch tcpdump-4.99.7 -c core.autocrlf=false -c core.eol=lf https://github.com/the-tcpdump-group/tcpdump upstream
git clone --depth 1 --branch libpcap-1.10.7 -c core.autocrlf=false -c core.eol=lf https://github.com/the-tcpdump-group/libpcap upstream-libpcap
git clone -c core.autocrlf=false -c core.eol=lf https://github.com/the-tcpdump-group/libpcap upstream-libpcap-master
git -C upstream-libpcap-master checkout a18ae691ffb2bdec821d91d193a25c59b497ef36
cargo test
```

Git for Windows changes line ends without the two `-c` options, and the tests then fail.

`cargo test original_test_suite -- --nocapture` prints the count of passing tests and the
first differences.

## Licence

BSD-3-Clause, the licence of the original. `LICENSE` and `CREDITS` are the files of the
original, unchanged. The reading of capture files and the filter compiler follow libpcap
1.10.7, which has a BSD licence too. Each module starts with the copyright notice of the C file
it follows.
