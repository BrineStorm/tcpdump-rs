#!/bin/sh
# Times the port against the oracle build on large captures.
# Run on Linux from the project root after maint/build-oracle.sh and
#     cargo build --release -p tcpdump-rs
#     python3 -I maint/bench_pcaps.py target/bench
# PORT and ORIG override the two programs, DIR the folder of the captures.
# Keep the captures on a Linux file system, as reads from /mnt/c under WSL are slow.
# Prints the user and system time of the faster of three runs.
set -u
PORT="${PORT:-target/release/tcpdump}"
ORIG="${ORIG:-target/oracle/root/bin/tcpdump}"
DIR="${DIR:-target/bench}"
export TZ=GMT0

best() {
    for _ in 1 2 3; do
        /usr/bin/time -f '%U %S' "$@" > /dev/null 2> "$DIR/.time" || true
        tail -1 "$DIR/.time"
    done | sort -n | head -1
}

row() {
    name=$1
    shift
    o=$(best "$ORIG" "$@")
    p=$(best "$PORT" "$@")
    ratio=$(echo "$o $p" | awk '{ t = $1 + $2; u = $3 + $4; printf "%.2f", (t > 0 ? u / t : 0) }')
    printf '%-8s %-26s orig %-12s port %-12s port/orig %s\n' "$f" "$name" "$o" "$p" "$ratio"
}

for f in http mix; do
    file="$DIR/$f.pcap"
    row "-n" -n -r "$file"
    row "-n -v" -n -v -r "$file"
    row "-n -vvv -e" -n -vvv -e -r "$file"
    row "-n -X" -n -X -r "$file"
    row "-n -q" -n -q -r "$file"
    row "filter tcp syn" -n -r "$file" 'tcp[13] & 2 != 0'
    row "filter udp port 53" -n -r "$file" 'udp port 53'
    row "-w copy" -r "$file" -w /dev/null
done
rm -f "$DIR/.time"
