"""Prints the Ethernet types of the original as Rust.

With no argument it prints the constants of upstream/ethertype.h for
crates/tcpdump/src/ethertype.rs. With "names" it prints the table
ethertype_values of upstream/print-ether.c for print_ether.rs.

Run from the root of the project: python -I maint/ethertypes.py [names]
"""

import re
import sys

# Line ends stay LF on Windows too.
sys.stdout.reconfigure(newline='\n')

with open('upstream/ethertype.h', encoding='utf-8') as f:
    header = f.read()
defines = re.findall(r'^#define\s+(ETHERTYPE_\w+|MAX_ETHERNET_LENGTH_VAL)\s+(0x[0-9a-fA-F]+|\d+)',
                     header, re.M)

if sys.argv[1:] == ['names']:
    with open('upstream/print-ether.c', encoding='utf-8') as f:
        source = f.read()
    body = source.split('ethertype_values[] = {', 1)[1].split('{ 0, NULL}', 1)[0]
    print('pub const ETHERTYPE_VALUES: &[(u16, &str)] = &[')
    for name, text in re.findall(r'\{\s*(ETHERTYPE_\w+),\s*"([^"]*)"\s*\}', body):
        print(f'    ({name}, "{text}"),')
    print('];')
else:
    for name, value in defines:
        if value.startswith('0x'):
            value = '0x' + value[2:].lower().rjust(4, '0')
        print(f'pub const {name}: u16 = {value};')
