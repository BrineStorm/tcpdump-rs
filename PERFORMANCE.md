# Performance

Reading a capture file and printing it, version 0.2.0 takes 0.65 of the CPU time of the original,
as the geometric mean of the cases below. It takes about a fifth of the time with `-X` and two
thirds of it on a capture of one HTTP session. On a capture of many protocols it takes 0.60 of
the time with `-vvv -e` and 0.87 to 0.94 with `-n`, `-v` and `-q`.

The original is tcpdump 4.99.7 with libpcap 1.11.1, built by `maint/build-oracle.sh` with
`-O2`. The port is built with `cargo build --release`. `cargo install tcpdump-rs` builds without
the link-time optimization of this workspace.

## Method

`maint/bench_pcaps.py` builds two captures of about a million packets each from the captures of
the tests of the original. `http.pcap` repeats one HTTP session, 629 MiB. `mix.pcap` repeats
the first 200 packets of every little-endian Ethernet capture of the tests, 532 MiB.
`maint/bench.sh` runs both programs on them in each mode three times and keeps the fastest run.
Output goes to `/dev/null`.
The table shows the faster of two runs of the script.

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
| http | `-n` | 0.95 + 0.06 | 0.66 + 0.03 | 0.68 |
| http | `-n -v` | 2.43 + 0.10 | 1.60 + 0.06 | 0.66 |
| http | `-n -vvv -e` | 2.57 + 0.09 | 1.71 + 0.08 | 0.67 |
| http | `-n -X` | 19.67 + 0.15 | 3.25 + 0.07 | 0.17 |
| http | `-n -q` | 0.45 + 0.08 | 0.32 + 0.04 | 0.68 |
| http | filter `tcp[13] & 2 != 0` | 0.23 + 0.07 | 0.16 + 0.04 | 0.67 |
| http | filter `udp port 53` | 0.03 + 0.06 | 0.01 + 0.06 | 0.78 |
| http | `-w /dev/null` | 0.05 + 0.07 | 0.05 + 0.04 | 0.75 |
| mix | `-n` | 1.22 + 0.05 | 1.15 + 0.05 | 0.94 |
| mix | `-n -v` | 2.62 + 0.08 | 2.28 + 0.07 | 0.87 |
| mix | `-n -vvv -e` | 4.98 + 0.09 | 2.95 + 0.07 | 0.60 |
| mix | `-n -X` | 17.81 + 0.14 | 3.28 + 0.07 | 0.19 |
| mix | `-n -q` | 0.53 + 0.07 | 0.50 + 0.04 | 0.90 |
| mix | filter `tcp[13] & 2 != 0` | 0.04 + 0.04 | 0.05 + 0.03 | 1.00 |
| mix | filter `udp port 53` | 0.06 + 0.07 | 0.05 + 0.05 | 0.77 |
| mix | `-w /dev/null` | 0.05 + 0.03 | 0.03 + 0.06 | 1.12 |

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

On `mix.pcap` the port has a peak resident size of 6.7 MB with `-n` and 7.1 MB with
`-n -vvv -e`. The original has 5.2 MB and 5.3 MB, so the port takes about 1.3 of it. Part of the
difference is the buffer of 256 KB that the port reads the file through.
