"""Prints the IP protocol numbers of the original as Rust.

With no argument it prints the constants of upstream/ipproto.h, and with
"names" the table ipproto_values of upstream/ipproto.c, both for
crates/tcpdump/src/ipproto.rs.

Run from the root of the project: python -I maint/ipproto.py [names]
"""

import re
import sys

# Line ends stay LF on Windows too.
sys.stdout.reconfigure(newline='\n')

if sys.argv[1:] == ['names']:
    with open('upstream/ipproto.c', encoding='utf-8') as f:
        source = f.read()
    body = source.split('ipproto_values[] = {', 1)[1].split('{ 0, NULL }', 1)[0]
    print('pub const IPPROTO_VALUES: &[(u8, &str)] = &[')
    for name, text in re.findall(r'\{\s*(IPPROTO_\w+),\s*"([^"]*)"\s*\}', body):
        print(f'    ({name}, "{text}"),')
    print('];')
else:
    with open('upstream/ipproto.h', encoding='utf-8') as f:
        header = f.read()
    for name, value in re.findall(r'^#define\s+(IPPROTO_\w+)\s+(\d+)', header, re.M):
        print(f'pub const {name}: u8 = {value};')
