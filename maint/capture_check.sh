#!/bin/sh
# Captures ping on a loopback interface and fails when the port prints other
# packets. The second capture has a filter, and the third one goes to a file,
# which the port then reads. ci.yml runs the script on each system it tests.
#
#   sh maint/capture_check.sh INTERFACE PROGRAM
set -eu
iface=$1
exe=$2
out=capture-check.txt
file=capture-check.pcap

# Runs the program with the arguments while ping sends packets.
capture() {
    sudo "$exe" -n -i "$iface" -c 3 "$@" > "$out" &
    pid=$!
    # A capture that sees no packets would wait for ever.
    (sleep 60; sudo kill "$pid") > /dev/null 2>&1 &
    timer=$!
    sleep 3
    # ping is in /sbin on the BSDs, outside the path of a user.
    PATH="$PATH:/sbin:/usr/sbin" ping -c 6 127.0.0.1 > /dev/null || true
    status=0
    wait "$pid" || status=$?
    kill "$timer" 2> /dev/null || true
    return "$status"
}

# Fails unless the output is three lines that match the expression.
check() {
    cat "$out"
    test "$(wc -l < "$out")" -eq 3
    test "$(grep -cE "$1" "$out")" -eq 3
}

ping='IP 127\.0\.0\.1 > 127\.0\.0\.1: ICMP echo (request|reply)'
# The filter leaves out other packets of the system, ICMP errors included.
echo='icmp[icmptype] = icmp-echo or icmp[icmptype] = icmp-echoreply'
# Without a filter another program of the system may send a packet too.
capture
check ' (IP|IP6|ARP),? '
capture "$echo"
check "$ping"
capture -w "$file" "$echo"
sudo "$exe" -n -r "$file" > "$out"
check "$ping"
