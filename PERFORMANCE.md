# Performance

Reading a capture file and printing it, version 0.1.2 takes 0.68 of the CPU time of the original,
as the geometric mean of the cases below. It takes about a fifth of the time with `-X` and 0.7 of
it on a capture of one HTTP session. On a capture of many protocols it takes 0.62 of the time with
`-vvv -e` and 0.91 to 0.98 with `-n`, `-v` and `-q`.

The original is tcpdump 4.99.7 with libpcap 1.11.1, built by `maint/build-oracle.sh` with
`-O2`. The port is built with `cargo build --release`. `cargo install tcpdump-rs` builds without
the link-time optimization of this workspace.

## Method

`maint/bench_pcaps.py` builds two captures of about a million packets each from the captures of
the tests of the original. `http.pcap` repeats one HTTP session, 629 MiB. `mix.pcap` repeats
the first 200 packets of every little-endian Ethernet capture of the tests, 532 MiB.
`maint/bench.sh` runs both programs on them in each mode three times and keeps the fastest run.
The table shows the faster of two runs of the script.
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
| http | `-n` | 1.02 + 0.08 | 0.72 + 0.06 | 0.71 |
| http | `-n -v` | 2.60 + 0.11 | 1.76 + 0.06 | 0.67 |
| http | `-n -vvv -e` | 2.71 + 0.11 | 1.85 + 0.11 | 0.70 |
| http | `-n -X` | 20.53 + 0.18 | 3.57 + 0.10 | 0.18 |
| http | `-n -q` | 0.49 + 0.07 | 0.30 + 0.08 | 0.68 |
| http | filter `tcp[13] & 2 != 0` | 0.27 + 0.06 | 0.17 + 0.06 | 0.70 |
| http | filter `udp port 53` | 0.05 + 0.05 | 0.05 + 0.05 | 1.00 |
| http | `-w /dev/null` | 0.07 + 0.07 | 0.05 + 0.06 | 0.79 |
| mix | `-n` | 1.28 + 0.05 | 1.23 + 0.07 | 0.98 |
| mix | `-n -v` | 2.78 + 0.06 | 2.54 + 0.05 | 0.91 |
| mix | `-n -vvv -e` | 5.29 + 0.10 | 3.27 + 0.06 | 0.62 |
| mix | `-n -X` | 18.93 + 0.11 | 3.63 + 0.12 | 0.20 |
| mix | `-n -q` | 0.57 + 0.06 | 0.53 + 0.06 | 0.94 |
| mix | filter `tcp[13] & 2 != 0` | 0.03 + 0.06 | 0.03 + 0.06 | 1.00 |
| mix | filter `udp port 53` | 0.08 + 0.06 | 0.07 + 0.04 | 0.79 |
| mix | `-w /dev/null` | 0.04 + 0.05 | 0.05 + 0.05 | 1.11 |

## Where the difference comes from

- **Hex dumps.** The original prints every one or two bytes of a dump with a call of `printf`.
  The port builds the whole dump of a packet and writes it at once.
- **Time stamps.** The port formats the date and the time of a second once and reuses the text
  for every packet of that second.
- **Reading.** The port reads the file in pieces of 256 KB and copies each packet straight into
  its buffer.
- **Printers.** The printers do the same work as in the original and write through formatted
  output too.

## Memory

On `mix.pcap` the port has a peak resident size of 6.3 MB with `-n` and 6.7 MB with
`-n -vvv -e`. The original has 5.2 MB and 5.4 MB, so the port takes about 1.2 of it. Part of the
difference is the buffer of 256 KB that the port reads the file through.
