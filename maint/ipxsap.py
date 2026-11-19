"""Prints the IPX SAP names of addrtoname.c, ipxsap_db, as a Rust table.

A test of addrtoname.rs compares the table with the sources again.

Run from the root of the project: python -I maint/ipxsap.py
"""

import re
import sys

# Line ends stay LF on Windows too.
sys.stdout.reconfigure(newline='\n')

with open('upstream/addrtoname.c', encoding='utf-8') as f:
    source = f.read()
start = source.index('} ipxsap_db[] = {')
end = source.index('{ 0, (char *)0 }', start)
print('const IPXSAP_DB: &[(u16, &str)] = &[')
for value, name in re.findall(r'\{\s*(0x[0-9A-Fa-f]+),\s*"([^"]*)"\s*\}', source[start:end]):
    print(f'    (0x{int(value, 16):04x}, "{name}"),')
print('];')
