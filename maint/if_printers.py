"""Prints the link types that have a printer in the original, as Rust.

The table is printers in upstream/print.c. A DLT_ name counts when
upstream-libpcap-1.11.1/pcap/dlt.h defines it, like the #ifdef around each entry.
The last definition of a name wins, which is the one for Linux where dlt.h
has an #if for other systems.

Run from the root of the project: python -I maint/if_printers.py
"""

import re
import sys

# Line ends stay LF on Windows too.
sys.stdout.reconfigure(newline='\n')

defines = {}
with open('upstream-libpcap-1.11.1/pcap/dlt.h', encoding='utf-8') as f:
    for m in re.finditer(r'^#define\s+(DLT_\w+)\s+(\w+)', f.read(), re.M):
        defines[m.group(1)] = m.group(2)


def resolve(name):
    while name in defines:
        name = defines[name]
    return int(name, 0)


with open('upstream/print.c', encoding='utf-8') as f:
    source = f.read()
table = source[source.index('printers[]'):]
table = table[:table.index('{ NULL')]
rows = []
for m in re.finditer(r'\{\s*(\w+),\s*(DLT_\w+)\s*\}', table):
    printer, name = m.groups()
    if name in defines:
        rows.append((resolve(name), name, printer))

print('pub const IF_PRINTERS: &[(u32, &str)] = &[')
for value, name, printer in sorted(rows):
    print(f'    ({value}, "{printer}"), // {name}')
print('];')
