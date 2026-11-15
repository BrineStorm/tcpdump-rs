"""Prints the UDP port numbers of upstream/udp.h as Rust constants for
crates/tcpdump/src/udp.rs.

Run from the root of the project: python -I maint/udp_ports.py
"""

import re
import sys

# Line ends stay LF on Windows too.
sys.stdout.reconfigure(newline='\n')

with open('upstream/udp.h', encoding='utf-8') as f:
    header = f.read()
for name, value in re.findall(r'^#define\s+(\w+_PORT\w*)\s+(\d+)', header, re.M):
    print(f'pub const {name}: u16 = {value};')
