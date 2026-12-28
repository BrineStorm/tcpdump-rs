# Performance

Reading a capture file and printing it, the port takes 0.71 of the CPU time of the original, as
the geometric mean of the cases below. It takes about a fifth of the time with `-X` and three
quarters of it on a capture of one HTTP session. On a capture of many protocols it takes the
same time as the original, except with `-X` and `-vvv -e`.

The original is tcpdump 4.99.7 with libpcap 1.11.1, built by `maint/build-oracle.sh` with
`-O2`. The port is built with `cargo build --release`. `cargo install tcpdump-rs` builds without
the link-time optimization of this workspace.

## Method

`maint/bench_pcaps.py` builds two captures of about a million packets each from the captures of
the tests of the original. `http.pcap` repeats one HTTP session, 629 MiB. `mix.pcap` repeats
the first 200 packets of every little-endian Ethernet capture of the tests, 532 MiB.
`maint/bench.sh` runs both programs on them in each mode three times and keeps the fastest run.
Output goes to `/dev/null`.

```
sh maint/build-oracle.sh
cargo build --release -p tcpdump-rs
python3 -I maint/bench_pcaps.py ~/bench
DIR=~/bench sh maint/bench.sh
```

The runs were made under WSL 2 on an Intel Core Ultra 7 155H, with the captures on the Linux
file system of WSL. Keep the captures on a Linux file system. On the Windows drive under
`/mnt/c` every read is slow, and the original reads through stdio in much smaller pieces than
the port. There it spent 1 to 2.7 s of system time against 0.2 s of the port.

## Results

User and system time in seconds. A ratio below 1 means the port is faster. Times under 0.1 s
are too short for a precise ratio.

| Capture | Mode | Original | Port | Port / original |
|---|---|---|---|---|
| http | `-n` | 0.91 + 0.11 | 0.73 + 0.05 | 0.76 |
| http | `-n -v` | 2.37 + 0.09 | 1.76 + 0.07 | 0.74 |
| http | `-n -vvv -e` | 2.48 + 0.11 | 1.85 + 0.09 | 0.75 |
| http | `-n -X` | 19.37 + 0.17 | 3.54 + 0.10 | 0.19 |
| http | `-n -q` | 0.47 + 0.05 | 0.35 + 0.04 | 0.75 |
| http | filter `tcp[13] & 2 != 0` | 0.25 + 0.05 | 0.19 + 0.06 | 0.83 |
| http | filter `udp port 53` | 0.05 + 0.04 | 0.05 + 0.03 | 0.89 |
| http | `-w /dev/null` | 0.05 + 0.07 | 0.03 + 0.07 | 0.83 |
| mix | `-n` | 1.24 + 0.04 | 1.28 + 0.05 | 1.04 |
| mix | `-n -v` | 2.61 + 0.06 | 2.62 + 0.06 | 1.00 |
| mix | `-n -vvv -e` | 4.89 + 0.07 | 3.37 + 0.08 | 0.70 |
| mix | `-n -X` | 17.74 + 0.09 | 3.55 + 0.07 | 0.20 |
| mix | `-n -q` | 0.56 + 0.05 | 0.55 + 0.06 | 1.00 |
| mix | filter `tcp[13] & 2 != 0` | 0.05 + 0.04 | 0.05 + 0.04 | 1.00 |
| mix | filter `udp port 53` | 0.09 + 0.05 | 0.08 + 0.04 | 0.86 |
| mix | `-w /dev/null` | 0.05 + 0.05 | 0.06 + 0.03 | 0.90 |

## Where the difference comes from

- **Hex dumps.** The original prints every one or two bytes of a dump with a call of `printf`.
  The port builds the whole dump of a packet and writes it at once.
- **Time stamps.** The port formats the date and the time of a second once and reuses the text
  for every packet of that second.
- **Reading.** The port reads the file in pieces of 256 KB and copies each packet straight into
  its buffer.
- **Printers.** The printers do the same work as in the original and write through formatted
  output too. The text of a packet goes to the standard output in one write at its end.

## Memory

On `mix.pcap` the port has a peak resident size of 6.1 MB with `-n` and 6.4 MB with
`-n -vvv -e`. The original has 5.2 MB and 5.4 MB, which makes 1.18 of it. Part of the
difference is the buffer of 256 KB that the port reads the file through.
