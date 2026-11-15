# Status

Upstream: tcpdump 4.99.7, tag `tcpdump-4.99.7`. Capture files are read the way libpcap 1.10.7
reads them.

Original test suite: 4 of 634 tests pass, 19 more are skipped by the build settings.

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
  of link-type printers follows `print.c`, and a port that is still missing is named in a
  `** Not implemented` line.
- Stage 0, command line. Options are parsed like `getopt_long` of glibc with the error texts
  of the original. The options of the test suite set the flags of the printers, and the
  packet loop handles `-c`, `--count` and the errors of reading and writing.

## Next

- Stage 1. Ethernet, Linux cooked capture, NULL, LOOP and RAW link types, IPv4, IPv6, ARP,
  ICMP, ICMPv6, UDP and TCP, hex and ASCII dumps.

## Known gaps

- Options outside the test suite, filter expressions, capture from an interface and the
  usage text print a `** Not implemented` line.
- The standard error names the link type by its number. libpcap prints its name and
  description.
- Time stamps are printed in UTC. The original prints local time, which matches only in the
  GMT zone of the test suite.
- libpcap swaps the pseudo-headers of some link types in a file of the other byte order and
  fixes a length in memory-mapped USB captures. The reader names this work as missing.
- Tests that need ESP decryption or the SMB printer are skipped, like in a build of the
  original without them.
- The test run takes the build settings from a constant. The original asks the program
  through `--fp-type` and `--time-t-size`.
