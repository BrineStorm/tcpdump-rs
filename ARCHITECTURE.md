# Architecture

How the port maps onto tcpdump 4.99.7 and libpcap 1.11.1. The modules follow the files of the
original, so a fix from a new version of tcpdump goes into the module with the same name.

## Main differences

In the port column green is the same as the original, yellow gives the same output with
another design inside, and grey is out of scope.

```mermaid
flowchart LR
  subgraph C["Original, C"]
    o1["GET_ macros read the packet and leave the printer with longjmp on a cut"]
    o2["netdissect_options"]
    o3["libpcap reads pcap and pcapng files"]
    o4["libpcap compiles filters with bison and flex"]
    o5["tcpdump links libpcap at build time"]
    o6["libcrypto decrypts ESP for -E and checks signatures for -M"]
    o7["getopt_long and strftime of the C library"]
    o8["print-smb.c built with ENABLE_SMB"]
    o9["The PPP printer of BSD/OS and print-vjc.c, built only on BSD/OS"]
  end
  subgraph R["Port, Rust"]
    p1["Checked reads return Result, and ? leaves the printer with the same marker"]
    p2["Netdissect, one context with the same fields"]
    p3["Its own reader with the errors of libpcap"]
    p4["Its own scanner, and LALR(1) tables built from grammar.y.in by the rules of bison"]
    p5["tcpdump-capture reads a packet socket on x86-64 and ARM64 Linux and loads libpcap at run time elsewhere"]
    p6["Its own ciphers and hashes, compared with libcrypto"]
    p7["Its own getopt_long and strftime, after the GNU C library"]
    p8["The feature smb"]
    p9["Out of scope. The builds of the original for Linux, macOS and Windows leave this code out as well"]
  end
  o1 -- "packet bytes" --> p1
  o2 -- "state" --> p2
  o3 -- "savefiles" --> p3
  o4 -- "filters" --> p4
  o5 -- "capture" --> p5
  o6 -- "cryptography" --> p6
  o7 -- "command line, time" --> p7
  o8 -- "SMB" --> p8
  o9 -- "BSD/OS" --> p9
  classDef c fill:#e8edff,stroke:#3d5bd9,color:#1b2230
  classDef same fill:#e2f4e9,stroke:#1f8a4c,color:#1b2230
  classDef other fill:#fbf0d6,stroke:#9a6a00,color:#1b2230
  classDef out fill:#eeeeee,stroke:#8a8a8a,color:#1b2230,stroke-dasharray:5 4
  class o1,o2,o3,o4,o5,o6,o7,o8,o9 c
  class p2,p8 same
  class p1,p3,p4,p5,p6,p7 other
  class p9 out
```

## Crates

| Crate | Folder | Role |
|---|---|---|
| tcpdump-rs | crates/tcpdump | The program `tcpdump`, its printers, the reader of capture files and the filter compiler |
| tcpdump-sys | crates/sys | Calls into the C library for host and service names, local time and the drop of root rights |
| tcpdump-capture | crates/capture | Capture from an interface, through a packet socket on x86-64 and ARM64 Linux and through libpcap loaded at run time elsewhere |

`tcpdump-sys` and `tcpdump-capture` are the only crates with unsafe code. The printers and
everything that reads a packet or a file are in `tcpdump-rs`, which forbids unsafe code.

## Printing a packet

| Stage | Original | Port, crates/tcpdump/src/ |
|---|---|---|
| Options and the main loop | tcpdump.c | main.rs, tcpdump.rs, getopt.rs |
| Time stamps, packet numbers, dumps | print.c, util-print.c | print.rs, util_print.rs |
| Choice of the printer for the link type | print.c, the table of printers | print.rs |
| Reads of packet bytes | extract.h, the GET_ macros | extract.rs |
| Cut packets | nd_trunc_longjmp() | `Truncated` goes up through `?` to the printer that prints the marker |
| Protocol printers | print-*.c | print_*.rs |

## Files of the original

| Original, tcpdump 4.99.7 | Port, crates/tcpdump/src/ |
|---|---|
| print-*.c, 158 files | print_*.rs, one module each, with `-` and `.` in a name written as `_` |
| print-isoclns.c | print_isoclns.rs, print_isoclns/ |
| netdissect.c, netdissect.h | netdissect.rs |
| status-exit-codes.h | lib.rs |
| addrtoname.c, addrtostr.c | addrtoname.rs |
| af.c, gmpls.c, ipproto.c, l2vpn.c, nlpid.c, oui.c | modules with the same names |
| checksum.c, in_cksum.c | checksum.rs, in_cksum.rs |
| ntp.c, parsenfsfh.c, signature.c, smbutil.c | ntp.rs, parsenfsfh.rs, signature.rs, smbutil.rs |
| cpack.c | print_802_11.rs, its only user |
| strtoaddr.c | print_esp.rs, its only user |
| fptype.c | tcpdump.rs |
| ethertype.h, tcp.h, udp.h, llc.h, ppp.h and other headers | modules with the same names |
| ascii_strcasecmp.c, netdissect-alloc.c | the standard library of Rust |
| machdep.c | out of scope, it works only on OSF/1 |
| instrument-functions.c | out of scope, a debug option of the build |
| print-vjc.c | out of scope, only the PPP printer of BSD/OS calls it |
| | evp.rs, modes.rs and the files of each cipher and hash, only in the port |

| Original, libpcap 1.11.1 | Port, crates/tcpdump/src/pcap/ |
|---|---|
| savefile.c, sf-pcap.c, sf-pcapng.c | mod.rs, sf_pcap.rs, sf_pcapng.rs |
| pcap-util.c | pcap_util.rs |
| scanner.l, grammar.y.in | scanner.rs, grammar.rs |
| gencode.c, optimize.c | gencode.rs, optimize.rs |
| bpf_filter.c, bpf_image.c, bpf_dump.c | bpf_filter.rs, bpf_image.rs, bpf_dump.rs |
| nametoaddr.c, etherent.c | nametoaddr.rs, etherent.rs |
| pcap/dlt.h, pcap-common.c | dlt.rs, and dlt.rs of the crate tcpdump-capture for the numbers of other systems |
| pcap/bpf.h | bpf.rs |
| pcap.c, the types of time stamps | tstamp.rs |
| pcap-linux.c | pcap_linux.rs, ring.rs and bpf_extensions.rs of the crate tcpdump-capture |
| the requests of pcap-linux.c to nl80211 for monitor mode | genetlink.rs of the crate tcpdump-capture, from the documentation of the kernel |
| strtol and sscanf of the C library in the names of devices | scan.rs of the crate tcpdump-capture |
| pcap-netfilter-linux.c | pcap_netfilter_linux.rs of the crate tcpdump-capture |
| pcap-usb-linux.c and pcap-usb-linux-common.h | pcap_usb_linux.rs of the crate tcpdump-capture |
| pcap.c, fad-getad.c and the lists of devices of pcap-linux.c, pcap-usb-linux.c and pcap-netfilter-linux.c | findalldevs.rs of the crate tcpdump-capture |
| the live capture, `-D`, `-j` and `-J` on other systems, and the devices of libpcap's other modules on Linux | libpcap, loaded by the crate tcpdump-capture |

## Tables

Tables of names and values, such as the ether types, the UDP ports, the MIB of the SNMP
printer and the substitution boxes of the ciphers, are written by the scripts in `maint/` from
the sources of the original or of libcrypto. Tests compare the tables of tcpdump and libpcap
with the C sources in `upstream/` and `upstream-libpcap/`. The cipher tables are checked by the
test vectors that [CRYPTO.md](CRYPTO.md) lists.

## Checks

`cargo test` runs every test of **tests/TESTLIST** of the original like **tests/TESTrun** does and
compares the output with the expected file byte for byte. **tests/PASSING.txt** lists the
passing tests. The filter tests of libpcap run the same way, and their lists are the other
**tests/FILTER_\*** files. The captures in **tests/printers**, **tests/smb**, **tests/signed** and
**tests/regress** add cases that the original lacks, and their expected outputs come from a
build of the original. Every six hours **maint/fuzz.py** damages packets of these captures for
three hours on GitHub, adds packets that **maint/fuzz_packets.py** builds from nothing and
compares the output of the port with a build of the original. On each push
**maint/capture_compare.py** captures the same traffic with both on Linux. Kani proves on each
push that the reads of packet bytes, the checksum, the destinations of IPv4 and IPv6 and the
skipping of DNS names never panic on any input up to a small fixed size. See the README for the
platforms and [PERFORMANCE.md](PERFORMANCE.md) for the speed.
