# Changelog

## Unreleased

- Captures on x86-64 and ARM64 Linux without libpcap from Ethernet, CAN, tunnels, netfilter, USB and other interfaces, with the packet counters of the original
- `--version` on x86-64 and ARM64 Linux names libpcap 1.11.1, which the capture follows
- `-D`, `-j` and `-J` work on x86-64 and ARM64 Linux without libpcap
- `SIGUSR1` prints the packet counters during a capture (`SIGINFO` on macOS and BSD), and `SIGUSR2` flushes the `-w` file
- The program of `-z` runs at the lowest priority, like in the original
- `cargo binstall tcpdump-rs` downloads the ready program of the release
- Filters with `inbound`, `outbound`, `ifindex` and VLAN tests run in the Linux kernel like the original
- The same filters apply to the first packets of a capture on x86-64 and ARM64 Linux
- The pf actions and reasons of FreeBSD, NetBSD, OpenBSD and macOS are named there and work in filters
- RPC programs print with the names of the system on macOS, FreeBSD, NetBSD and OpenBSD
- `-D` on x86-64 and ARM64 Linux also lists the Bluetooth, D-Bus and RDMA devices of the system's libpcap
- AFS error replies that are cut before their code print `errcode` like the original
- `-w` names that are not UTF-8 keep their bytes with `-G`
- A file of `-E` secrets can name any number of other files
- The `tcpdump-rs` library exports the program, the reading of captures and the filter compiler, and its other modules are private
- The crates name Rust 1.88 as the oldest version that builds them

## 0.1.2

- Reading and printing take less CPU time, most of all with `-X`
- Checksums of IPv6 jumbograms match the original
- Captures from the loopback, IPsec and pf interfaces of OpenBSD print their packets
- Link types that have other numbers on FreeBSD, NetBSD and macOS work there in captures
- Refactoring, optimizations and security improvements
- Updated docs and tests

## 0.1.1

- Releases have ready programs for Linux, macOS and Windows
- Captures from interfaces on macOS, FreeBSD, NetBSD and OpenBSD
- Runs on 32-bit Linux for reading and writing files
- Fixed output differences from the original in NFS, AFS, BGP, DVMRP, ForCES, RTCP and RPKI-RTR packets and in IPv6 inside PPP
- The build with the `smb` feature works again
- Updated tests, now with the CVEs fixed in the original and fuzzing against the original

## 0.1.0

- First release, a port of tcpdump 4.99.7 to Rust that prints the same output byte for byte
- Passes all 642 tests of tcpdump and the filter tests of libpcap 1.11.1
- Reads pcap and pcapng files, compiles filters, writes `-w` files and captures from interfaces through libpcap
