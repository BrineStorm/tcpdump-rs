# Status

Upstream: tcpdump 4.99.7, tag `tcpdump-4.99.7`. Capture files are read the way libpcap 1.10.7
reads them.

Original test suite: 0 of 634 tests pass, 19 more are skipped by the build settings.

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

## Next

- Stage 0. Command line options, the packet loop, time stamps and the printer for link
  types without a printer.
- Stage 1. Ethernet, Linux cooked capture, NULL, LOOP and RAW link types, IPv4, IPv6, ARP,
  ICMP, ICMPv6, UDP and TCP, hex and ASCII dumps.

## Known gaps

- The program prints a `** Not implemented` line and nothing else. The reader of capture
  files is a library part without a caller yet.
- libpcap swaps the pseudo-headers of some link types in a file of the other byte order and
  fixes a length in memory-mapped USB captures. The reader names this work as missing.
- Tests that need ESP decryption or the SMB printer are skipped, like in a build of the
  original without them.
- The test run takes the build settings from a constant. The original asks the program
  through `--fp-type` and `--time-t-size`.
