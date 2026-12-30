# Status

Upstream: tcpdump 4.99.7, tag `tcpdump-4.99.7`. Capture files are read the way libpcap 1.11.1
reads them.

Version 0.2.1 is published on crates.io as `tcpdump-rs`.

Original test suite: 642 of 642 tests pass, 11 more are skipped by the build settings. The
test run stands for a build with libcrypto. With the feature `smb` it stands for a build with
the SMB printer, and all 642 of its tests pass too. `tests/PASSING_SMB.txt` records them.

Filter tests of libpcap 1.11.1: all 4381 accept tests pass, 140 more are skipped. All 15671
reject tests pass, 450 more are skipped. All 1394 apply tests pass. All 178 tests of BPF
programs written by hand pass, 2 more are skipped.

## Done

- Stage 0, first step. Cargo workspace, the program stub and the run of the original test
  suite. The run follows `tests/TESTrun`, compares the output byte for byte and records the
  passing tests in `tests/PASSING.txt`.
- Stage 0, pcap files. The reader handles both byte orders, time stamps in microseconds and
  nanoseconds, the old order of the length fields and the modified record header, with the
  error texts of libpcap. A test reads every pcap file of the original test suite and
  compares the count of packets with the expected output.
- Stage 0, pcapng files. Sections, interfaces with their time stamp resolution and offset,
  and the enhanced, simple and obsolete packet blocks are read with the error texts of
  libpcap. The test of the original capture files also compares the time stamp of every
  packet with the expected output.
- Stage 0, printing. Packet numbers, every `-t` format, the `-x`, `-X` and `-A` dumps, the
  report of bad packet headers and the printer for link types without a printer. The table
  of link-type printers follows `print.c`.
- Stage 0, command line. Options are parsed like `getopt_long` of glibc with the error texts
  of the original. The options of the test suite set the flags of the printers, and the
  packet loop handles `-c`, `--count` and the errors of reading and writing. `-V` reads the
  files that a list names, one after another.
- Stage 1, Ethernet. The header with `-e` and `-q`, 802.1Q tags, the length field of 802.3
  and the dump of unknown types, also behind the netANALYZER pseudo-headers. Packet bytes
  are read through checked functions.
- Stage 1, IPv4. The header with every `-v` level, the header checksum, fragments, options
  with routes and time stamps, and the checks of bad lengths and versions. The payload goes
  to the printer of its protocol.
- Stage 1, UDP over IPv4. Ports, lengths, the checksum from `-vv` on, `-T` and the choice of
  the printer by port.
- Stage 1, TCP over IPv4. Flags, relative sequence numbers, every option, the checksum from
  `-v` on, the data of resets and the choice of the payload printer by port.
- Stage 1, IPv6. The header with `-v`, the length checks, fragments, the final destination
  of routing headers for checksums, and UDP and TCP over IPv6. Addresses are printed in the
  compressed form.
- Stage 1, LLC and SNAP. The 802.2 header with `-e`, U, S and I frames, XID, the SNAP header
  with its OUI and the dump of payloads that no printer knows, after 802.3 lengths and
  Jumbo frames.
- Stage 1, Linux cooked capture. The SLL and SLL2 headers with `-e` and `-q`, 802.1Q tags,
  LLC frames and the dump of unknown types.
- Stage 1, raw IP. Packets without a link-layer header go to IPv4 or IPv6 by their version.
- Stage 1, NULL and LOOP. The address family in either byte order with `-e` and `-q`, and
  the dump of unknown families.
- Stage 1, ARP and RARP. Ethernet, Frame Relay and ATM addresses, all operations, and the
  description of odd headers with `-v`.
- Stage 1, ICMP. Every message type, the checksum and the original datagram with `-v`, and
  the MPLS objects of the multi-part extensions.
- Stage 1, ICMPv6. Errors with the original destination, echo, neighbor discovery with its
  options, home agent and mobile prefix messages, multicast listener messages of both
  versions, RPL, node information and router renumbering.
- Stage 1, IPv6 extension headers. Hop-by-hop and destination options with Jumbo Payloads,
  routing headers of types 0, 2 and 4, and mobility messages with their options.
- Stage 2, DNS. Queries and responses over UDP and TCP, multicast DNS, every `-v` level,
  compressed and bit-string names, the common record types and the EDNS options. The DNSSL
  option of ICMPv6 prints its domain names.
- Stage 2, BGP, first part. Messages found by their marker in TCP segments, OPEN with its
  capabilities, UPDATE with IPv4 routes and path identifiers, NOTIFICATION with the
  shutdown communication, ROUTE-REFRESH and the common path attributes.
- Stage 2, BGP, multiprotocol routes. Next hops and routes of every address family the
  original decodes, with labels, route distinguishers, route targets, multicast VPN, MDT,
  layer 2 VPN and NSAP prefixes.
- Stage 2, BGP, last part. Extended communities with link bandwidth, OSPF and layer 2
  details, PMSI tunnels and AIGP metrics.
- Stage 2, OSI, first part. The NLPID of OSI packets after Ethernet, LLC and NULL, CLNP with
  its options and the original packet of error reports, ES-IS hellos and redirects, and the
  check of the OSI checksum.
- Stage 2, IS-IS. Hellos, link state PDUs and sequence number PDUs with every TLV the
  original decodes, such as reachability with its subTLVs, multi-topology, traffic
  engineering, segment routing, SPB and authentication.
- Stage 2, PPP. Frames of every PPP link type and after Ethernet and OSI, escaped frames,
  LCP, IPCP, IP6CP, CCP and BACP with their options, CHAP, PAP and multilink fragments.
- Stage 2, PIM. Both versions with every message type, the checksum, hello options, encoded
  addresses of both encodings and the packet inside a Register, and Cisco Auto-RP messages.
- Stage 2, Frame Relay. Q.922 addresses with their flags, Cisco and NLPID encapsulation,
  FRF.15 and FRF.16 fragments, multilink control frames and the LMI messages of Q.933.
- Stage 2, ISAKMP, first part. The header, the sides of an exchange told apart by their
  cookies, every IKEv1 payload with its attributes and the NAT traversal port of RFC 3948.
- Stage 2, ISAKMP, IKEv2. SA proposals and transforms with their attributes, key exchange,
  identities, authentication, nonces, notifications, vendor IDs and encrypted payloads.
- Stage 2, BOOTP. The header with every `-v` level, server and file names, the CMU vendor
  area and every DHCP option the original decodes, such as client IDs, FQDN, relay agent
  information, classless static routes, user classes and SZTP redirects.
- Stage 2, MPLS. Label stacks after Ethernet, PPP and UDP with the names of reserved labels,
  and the payload found by its label or first byte.
- Stage 2, BFD. Control packets of both versions with every `-v` level and their
  authentication sections, and echo packets.
- Stage 2, LLDP. Every TLV with every `-v` level, management addresses, and the extensions
  of IEEE 802.1, IEEE 802.3, LLDP-MED, IANA and DCBX.
- Stage 2, DHCPv6. Client, server and relay messages with every option the original
  decodes, including nested options and relayed messages.
- Stage 2, STP. Configuration, rapid, MSTP and SPB BPDUs with every MSTI message.
- Stage 2, Cisco HDLC. Frames of `DLT_C_HDLC`, `DLT_HDLC` and PPP serial links, and SLARP.
- Stage 2, text protocols. HTTP, RTSP and SIP requests and responses, and FTP, SMTP and
  WHOIS lines, with every line from `-v` on.
- Stage 2, IGMP. Queries and reports of every version, leaves, multicast traceroutes and the
  checksum.
- Stage 2, DVMRP. Probes, route reports, neighbor lists of both formats, prunes and grafts.
- Stage 2, DTP. Domain, status, type and neighbor TLVs after Cisco SNAP.
- Stage 2, NTP. Time messages with keys and digests, control messages and the shared
  time stamp printing.
- Stage 2, RADIUS. Every attribute of the original with its standard values, vendor
  attributes, EAP and EAP over LAN.
- Stage 2, OpenFlow, first part. The message headers of every version, and every message of
  version 1.3 the original decodes.
- Stage 2, OpenFlow 1.0. Every message the original decodes, with ports, matches, actions,
  queues, errors, statistics, vendor messages and the frames of packet messages.
- Stage 2, PGM and ZeroMQ. Every PGM message type and option, and ZMTP/1.0 frames over TCP
  and PGM.
- Stage 2, LSP ping. FEC stacks, downstream maps, BFD discriminators and vendor codes.
- Stage 2, MPTCP. Every option subtype inside TCP options.
- Stage 3, SLIP. Both link types and the compressed TCP headers with the lengths of each connection.
- Stage 3, MACsec. The SecTAG inside Ethernet, with encrypted payloads dumped and clear ones printed without the ICV.
- Stage 3, Babel. Version 2 packets with every TLV, sub-TLVs, the running prefixes of updates and the trailer.
- Stage 3, AHCP. Version 1 messages with the header, the body and every option.
- Stage 3, VRRP. Versions 2 and 3 with checksums over IPv4 and IPv6, addresses and the simple password.
- Stage 3, HSRP. Version 0 messages with the state, the timers and the password.
- Stage 3, VXLAN-GPE and NSH. The GPE header with its next protocol, NSH headers with the context headers and the TLVs.
- Stage 3, LISP. Map-Register and Map-Notify messages with every record, locator, xTR-ID and Site-ID.
- Stage 3, EIGRP. Every message type with every `-v` level, parameters, versions, and IP and AppleTalk routes.
- Stage 3, DSA and EDSA. Marvell switch tags of every mode inside Ethernet, with `-e` and without.
- Stage 3, PTP. Version 2 headers and every message type over UDP and Ethernet.
- Stage 3, NFS. Calls and replies of versions 2 and 3 over UDP and TCP with their arguments,
  results, attributes and errors.
- Stage 3, DCCP. Every packet type over IPv4 and IPv6 with partial checksums and every option.
- Stage 3, OSPFv3. Every packet type with every `-v` level, the LSAs the original decodes, link-local signaling and the authentication trailer.
- Stage 3, RSVP. Every message type with bundles, and every object the original decodes, such as routes, labels, integrated services, errors and GMPLS objects.
- Stage 3, LDP. Every PDU over TCP and UDP with every `-v` level, the TLVs the original decodes and Martini VC FECs with their interface parameters.
- Stage 3, AH. The header with every `-v` level, and the header after it over IPv4 and IPv6.
- Stage 3, RESP. Every message type with pipelining, nested arrays and inline commands, over the Redis port and with `-T resp`.
- Stage 3, timed. Every message type with times of every sign and the host name.
- Stage 3, TFTP. Every message type with options and error codes, over its port and with `-T tftp`.
- Stage 3, Arista. The timestamp header after its EtherType in both formats, then the frame inside.
- Stage 3, SSH. The version line at the start of a connection.
- Stage 3, RPKI-RTR. Every PDU type with nested error reports, over its TCP port.
- Stage 3, VTP. Summary and subset advertisements with VLAN TLVs, inside Cisco SNAP.
- Stage 3, vsock. The Linux vsock monitor link type with virtio headers.
- Stage 3, Broadcom LI. The shim over UDP with the packet inside it.
- Stage 3, PPPoE. Discovery tags and session data over Ethernet and its own link type.
- Stage 3, IPX. SAP and RIP messages, the other sockets by name, and IPX service names without -n.
- Stage 3, Solaris IPnet and IP over InfiniBand link types.
- Stage 3, Ethernet Loopback and MS NLB heartbeats.
- Stage 3, Broadcom switch tags, inside the frame and before it.
- Stage 3, GeoNetworking and CALM FAST.
- Stage 3, ATA over Ethernet.
- Stage 3, RIP versions 1 and 2.
- Stage 3, syslog.
- Stage 3, SOME/IP.
- Stage 3, ATM with OAM cells, ILMI, LANE and the SunATM header.
- Stage 3, UDLD, TIPC, ARCNET, AppleTalk, AARP, GRE, WB, CDP, vat, RTP, RTCP, OLSR, CFM, SCTP, M3UA, SNMP, Juniper, HNCP, sFlow, LMP, OSPF, AODV, lwres, PPTP, IPComp, Classical IP over ATM, IGRP, PKTAP, VQP, NFLOG, Geneve, RIPng, VXLAN, Kerberos, Zephyr, Telnet, Slow Protocols, L2TP, ESP, DECnet, AFS RX, ForCES, IEEE 802.15.4 and IEEE 802.11 with radiotap, AVS and Prism headers.
- Stage 4, writing. `-w` writes the packets of a capture file to a pcap file or the standard
  output with the header and error texts of libpcap. `-U` flushes it after every packet and
  `--print` prints the written packets. `-C` starts a new file after the given size and `-W`
  cycles through that many files. `-G` starts a new file after the given seconds and names
  it by the time with `strftime`, and with `-W` alone it ends the run after that many files.
  `strftime` follows glibc with its flags, widths and modifiers. `maint/strftime_cases.py`
  writes its outputs for `tests/STRFTIME.txt`.
- Signatures. `-M` checks TCP-MD5, IS-IS HMAC-MD5 and RSVP integrity signatures with an MD5
  of the port. `maint/signed_pcaps.py` writes the signed captures of `tests/signed`, and their
  expected outputs come from a build of the original.
- Printers that no test of the original reaches. `maint/printer_pcaps.py` writes captures
  for CARP, EGP, minimal IP encapsulation, BEEP, MSDP, IP over FireWire and Fibre Channel,
  the Symantec firewall, the IPsec interface of OpenBSD, ZEP, MPCP, the Realtek protocols,
  calls of the portmapper, NetFlow, LWAPP, token ring, FDDI, the LAN Emulation of ATM, PPI,
  Bluetooth, USB, pflog and the security header, commands, information elements and
  multipurpose frames of 802.15.4 into `tests/printers`. It also covers the printers the fuzzer
  reaches least, Zephyr, RIPng, WB, IPX, ARCNET, RPKI-RTR and VQP. Their expected outputs come
  from a build of the original.
- Decryption. `-E` reads secrets from the command line and from files, decrypts ESP with every
  cipher that libcrypto names and decrypts the encrypted payloads of IKEv2. The ciphers are the
  code of the port, and `CRYPTO.md` shows how they are checked.
  `maint/esp_probe.sh` compares bad secrets with a build of the original.
- SMB. SMB over NetBIOS sessions and TCP port 445, the NetBIOS name and datagram services,
  NetBEUI and IPX NetBIOS. The feature `smb` builds it, like `ENABLE_SMB` of the original.
  `maint/smb_tables.py` writes its tables, and tests compare them with the sources of the
  original. `maint/smb_pcaps.py` writes captures of every SMB command and of cut packets into
  `tests/smb`, and their expected outputs come from the SMB build of the original.
- Stage 4, filters. A port of the libpcap 1.11.1 compiler with the BPF interpreter, the
  validator, the `-d` formats, the scanner, the grammar, the core of gencode, the link-layer
  types, protocols, hosts, networks and ports given by numbers, networks with masks, MAC and
  ARCnet addresses, broadcast and multicast, direction and interface, VLAN, MPLS and PPPoE, LLC,
  pflog fields, ATM fields and signalling, MTP2 signal units, protocol chains, Geneve, host and
  network names, MTP3 fields, variable-length link-layer headers, ports and protocols given by
  names, the optimizer and the conversion into a program. The filter tests read host, MAC and
  network names from the lines that the test script of libpcap asks the system to have. The
  reject tests check the errors of libpcap 1.11.1. The program filters
  the packets it reads and prints the compiled filter with `-d`, and `-O`, `-F`, `-s` and `-y`
  work. The apply tests run filters over the savefiles of libpcap, and BPF programs written by
  hand are validated, printed and run over a savefile. The filters of NULL, LOOP and ENC
  savefiles check every value of `AF_INET6`, and a live capture takes the value of its system.
- Stage 4, capture from an interface. The crate `tcpdump-capture` loads libpcap when the
  program first needs it. That is the wpcap.dll of Npcap on Windows and the shared libpcap of
  the system elsewhere, `libpcap.so.1` or `libpcap.so.0.8` of Debian and Ubuntu. `-D` lists the
  interfaces, and `-i` captures with `-p`, `-I`, `-B` and `--immediate-mode`. The filter runs
  in libpcap, Ctrl+C ends the capture and the statistics follow. `ci.yml` captures on the
  loopback interface of each 64-bit system.
- Own capture on x86-64 and ARM64 Linux. `pcap_linux.rs` follows `pcap-linux.c` of libpcap 1.11.1 with
  a packet socket, the kernel filter and the cooked headers of `any`. The packets come through
  the same ring as in libpcap, TPACKET_V3 or TPACKET_V2 with `--immediate-mode`, so the counters
  at the end agree. The program's filter runs on the packets when the kernel can't run it.
  `findalldevs.rs` lists the interfaces for `-D`, interface numbers and a capture without `-i`
  in the order of libpcap 1.11.1, with USB buses and netfilter queues, and with the Bluetooth,
  D-Bus and RDMA devices that libpcap of the system lists. `-j` and `-J` ask the
  driver for its time stamps through ethtool. Every hardware type gets the link-layer type of
  libpcap, the tags of DSA switches too, and CAN frames get the header of `CAN_SOCKETCAN`.
  `pcap_netfilter_linux.rs` follows `pcap-netfilter-linux.c` for the log groups and queues of
  netfilter, and `pcap_usb_linux.rs` follows `pcap-usb-linux.c` for USB buses. Monitor mode adds
  and deletes the interfaces monN through nl80211 like libpcap 1.11.1 built with libnl.
  `maint/capture_compare.py` captures the same traffic with the port and the original and
  compares the outputs of over 100 command lines on Ethernet, CAN, tunnels, netfilter, USB and
  the simulated radios of mac80211_hwsim, and `ci.yml` runs it.
- CVEs. `maint/cve_corpus.py` links each CVE of the CHANGES file and the commits of the
  original to the tests that came with its fix and writes `tests/CVE.txt`. `maint/cve_pcaps.py`
  writes captures in `tests/cve` for fixes that came without a test. 165 of the 167 CVEs have
  tests, and a test checks that all of them pass. The other two are CVE-2017-5341 about OTV,
  which the original no longer decodes, and CVE-2018-10103 about SMB.
- Fuzzing. `maint/fuzz.py` damages the captures of the tests of the original and of this
  project, pcapng included, with the options `-T`, `-M` and `-E` of their tests. Three cases
  in ten have packets that `maint/fuzz_packets.py` builds from nothing for 60 printers. It
  compares the port with a build of the original that has AddressSanitizer.
  `maint/fuzz_cov.py` reports how much of each printer the cases reach, 87% of the lines of
  all printers with damaged captures alone and 96% together with the built packets.
  `coverage.yml` repeats the measurement.
- Windows. Lines end with CR LF like in the text mode of the original, and a dump file turns the
  standard output binary. `-z` is an invalid option like in the Windows build of the original.
- Speed. The port takes 0.65 of the CPU time of the original and about a fifth of it with
  `-X`, as [PERFORMANCE.md](PERFORMANCE.md) shows.

## Next

- Bluetooth, D-Bus and RDMA devices on Linux still go through libpcap, and so does capture on
  other systems. The author chooses which of them comes next.

## Deliberate differences

- On Windows the ethers and services files are read only from the system folder next to hosts.
- `-E` decrypts every cipher that libcrypto names, also those of the legacy provider of
  OpenSSL 3 such as Blowfish, like OpenSSL with that provider loaded. For the original without
  it see [tcpdump#1466](https://github.com/the-tcpdump-group/tcpdump/issues/1466).
- A file of secrets for `-E` may name other files, up to 16 levels deep. The files
  that it names can name any number of files, and deeper levels at most 1000 in all.
- `--version` prints no OpenSSL version, since the cryptography of the port is its own.
- The own capture on Linux prints a truncation marker for a message of the kernel that was cut.
- `inbound`, `outbound` and `ifindex` of the own capture on Linux also match in filters that the
  program runs itself, see [libpcap#1482](https://github.com/the-tcpdump-group/libpcap/issues/1482).

## Differences of the system

- The libpcap line of `--version` names libpcap 1.11.1 on x86-64 and ARM64 Linux, where the
  own capture follows it. Elsewhere it names the libpcap of the system, or 1.11.1 without one.
- The port follows a build of the original without libsmi, Capsicum and libcap-ng, and without a
  user or a directory for chroot set at build time.
- RPC programs print with the names of the system on macOS, FreeBSD, NetBSD and OpenBSD.
  Elsewhere they print as numbers with `#`, like the build of the original on
  Ubuntu, which has no `rpc/rpc.h`.
- On Unix with the standard output closed the port prints nothing and exits 0, since Rust opens
  `/dev/null` in its place at start. The original also exits 0 unless `-l` makes it flush after
  each packet. With `-l` it ends with `Bad file descriptor` and the status 14.
- On 32-bit Linux the port prints times after 2038 like the 64-bit builds and does not capture,
  since libpcap of such a system may have a `struct timeval` of either size. The build stops on
  other 32-bit Unix systems and on x32 and riscv32 Linux, where the C bindings of the port are
  unchecked. `ci.yml` runs the tests on x86-64 and ARM64 Linux, with musl on 64-bit and 32-bit Linux, with the SMB
  printer, on macOS, FreeBSD, NetBSD and OpenBSD, and captures on the loopback interface of
  macOS and the BSDs. The capture crate translates the link-layer types that have other numbers
  on macOS and the BSDs. The libpcap of OpenBSD has no settings of the time stamps, so there the
  port captures with microseconds and refuses `--nano`, `-j` and `-J`.

## Known gaps

- Errors of nl80211 in monitor mode on x86-64 and ARM64 Linux end with the text of the system where
  the original prints that of libnl, such as `Device or resource busy` for `Object busy`. A new
  interface takes the next name monN only when its name is taken, and any other error ends the
  capture.
- `SIGUSR2` flushes the `-w` file at the next packet. The original flushes it at once, which
  shows when `-r -` reads from a slow pipe. The file is complete at the end in both. During a
  capture through libpcap `SIGUSR2` and `SIGINFO` act at the end of its read timeout.
- A name of D-Bus, Bluetooth, RDMA, netmap, DAG or Myricom goes to libpcap of the system, which may be
  older than 1.11.1 and print other error texts.
- Names of files and interfaces that are not UTF-8 print with replacement characters in
  messages.
- Checksums of data over 64 KiB follow the 32-bit sum of the original on little-endian
  machines, where the reference outputs come from.
