<div align="center">

# tcpdump-rs

**The tcpdump packet analyzer, ported to Rust**

[![tcpdump 4.99.7](https://img.shields.io/badge/tcpdump-4.99.7-informational)](https://github.com/the-tcpdump-group/tcpdump/releases/tag/tcpdump-4.99.7)
[![libpcap 1.11.1](https://img.shields.io/badge/libpcap-1.11.1-informational)](https://github.com/the-tcpdump-group/libpcap/releases/tag/libpcap-1.11.1)
[![Tests 642/642](https://img.shields.io/badge/tests-642%2F642-brightgreen)](https://github.com/BrineStorm/tcpdump-rs/blob/main/STATUS.md)
[![Rust 2024](https://img.shields.io/badge/rust-2024%20edition-orange?logo=rust)](https://doc.rust-lang.org/edition-guide/rust-2024/)
[![Licence](https://img.shields.io/badge/licence-BSD--3--Clause-blue)](https://github.com/BrineStorm/tcpdump-rs/blob/main/LICENSE)

Every test of tcpdump passes · Same output byte for byte · Packets parsed in safe code

[Status](https://github.com/BrineStorm/tcpdump-rs/blob/main/STATUS.md) ·
[Architecture](https://github.com/BrineStorm/tcpdump-rs/blob/main/ARCHITECTURE.md) ·
[Cryptography](https://github.com/BrineStorm/tcpdump-rs/blob/main/CRYPTO.md) ·
[Performance](https://github.com/BrineStorm/tcpdump-rs/blob/main/PERFORMANCE.md) ·
[AI disclosure](https://github.com/BrineStorm/tcpdump-rs/blob/main/AI-disclosure.md)

</div>

The port follows tcpdump 4.99.7 and reads capture files and compiles filters like libpcap
1.11.1. On x86-64 and ARM64 Linux it also captures without libpcap. It builds with Cargo and Rust 1.88 or newer, without a C compiler or other crates.
[STATUS.md](https://github.com/BrineStorm/tcpdump-rs/blob/main/STATUS.md) lists what is done and the known gaps.

## Install

```
cargo install tcpdump-rs
```

The program is installed as `tcpdump` in the `bin` folder of Cargo. When that folder comes
before the system folders in `PATH`, the shell runs the port in place of the tcpdump of the
system.

Each release on GitHub also has ready programs for Linux, macOS and Windows. Homebrew and
Scoop install them from this repository.

```
brew tap BrineStorm/tcpdump-rs https://github.com/BrineStorm/tcpdump-rs
brew install tcpdump-rs

scoop bucket add tcpdump-rs https://github.com/BrineStorm/tcpdump-rs
scoop install tcpdump-rs
```

## Build

```
cargo build --release
```

The program is `target/release/tcpdump`. It is tested on Windows, 64-bit Linux, 32-bit Linux
with musl, macOS, FreeBSD, NetBSD and OpenBSD. On 32-bit Linux it reads and writes files and
does not capture. The build stops on other 32-bit Unix systems and on x32 and riscv32 Linux.
On x86-64 and ARM64 Linux the port captures with code of its own, from interfaces, USB
buses and netfilter, and lists them with `-D`. On other systems, and on Linux for the devices
that only libpcap handles such as D-Bus, it loads libpcap of the system at run time, which is
Npcap on Windows. Reading and writing files needs no libpcap.

`cargo run` runs the program in the GMT zone, since `.cargo/config.toml` sets `TZ` for the
tests.

## Cryptography

`-E` and `-M` use ciphers and hashes of the port in place of libcrypto.
[CRYPTO.md](https://github.com/BrineStorm/tcpdump-rs/blob/main/CRYPTO.md) lists the standards they follow and the tests that compare them with
libcrypto.

## SMB

The SMB printer is built only with `cargo build --features smb`, like the `ENABLE_SMB` option
of the original. The original leaves it out by default and calls it possibly buggy.
`cargo test --features smb` runs the tests of the original for that build.

## Windows

The port reads `services` and `ethers` only from `System32\drivers\etc`, next to `hosts`. The
capture loads `wpcap.dll` only from the Npcap folder or the system folder.

## Tests

The test suite of the original decides what is correct. The tests read tcpdump 4.99.7 from
`upstream/` and libpcap 1.11.1 from `upstream-libpcap/`. On x86-64 and ARM64 Linux they also read
libnl 3.7.0 from `upstream-libnl/` and compile a small C file with `cc` and the kernel headers.

```
git clone --depth 1 --branch tcpdump-4.99.7 -c core.autocrlf=false -c core.eol=lf https://github.com/the-tcpdump-group/tcpdump upstream
git clone --depth 1 --branch libpcap-1.11.1 -c core.autocrlf=false -c core.eol=lf https://github.com/the-tcpdump-group/libpcap upstream-libpcap
git clone --depth 1 --branch libnl3_7_0 -c core.autocrlf=false -c core.eol=lf https://github.com/thom311/libnl upstream-libnl
cargo test
```

Git for Windows changes line ends without the two `-c` options, and the tests then fail.

`cargo test original_test_suite -- --nocapture` prints the count of passing tests and the
first differences.

A fuzzer on GitHub Actions compares the port with a build of the original on damaged packets
and on packets built from nothing.
The [Kani](https://github.com/model-checking/kani) model checker proves that the reads of packet
bytes, the checksum, the search for the IPv4 and IPv6 destinations and the skipping of DNS names
never panic and stay inside the packet. Each proof covers every input up to a small fixed size,
from 8 to 72 bytes.

## Licence

BSD-3-Clause, the licence of the original. `LICENSE` and `CREDITS` are the files of the
original, unchanged. The reading of capture files, the filter compiler and the capture on Linux
follow libpcap 1.11.1, which has a BSD licence too. Each module starts with the copyright notice of the C file
it follows.
