#!/bin/sh
# Captures three packets of ping on a loopback interface and fails when the
# port prints another number of them. ci.yml runs it on each system it tests.
#
#   sh maint/capture_check.sh INTERFACE PROGRAM
set -eu
iface=$1
exe=$2
out=capture-check.txt
sudo "$exe" -n -i "$iface" -c 3 > "$out" &
pid=$!
# A capture that sees no packets would wait for ever.
(sleep 60; sudo kill "$pid" 2> /dev/null) &
sleep 3
# ping is in /sbin on the BSDs, outside the path of a user.
PATH="$PATH:/sbin:/usr/sbin" ping -c 6 127.0.0.1 > /dev/null || true
wait "$pid"
cat "$out"
test "$(wc -l < "$out")" -eq 3
