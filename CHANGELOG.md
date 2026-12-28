# Changelog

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
