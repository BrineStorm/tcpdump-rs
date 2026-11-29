"""Prints the names and the descriptions of the link types of libpcap as Rust.

The table is dlt_choices[] in upstream-libpcap-1.11.1/pcap.c, in its order. The
values come from upstream-libpcap-1.11.1/pcap/dlt.h. The last definition of a name
wins, which is the one for Linux where dlt.h has an #if for other systems.

Run from the root of the project: python -I maint/dlt_names.py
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


with open('upstream-libpcap-1.11.1/pcap.c', encoding='utf-8') as f:
    source = f.read()
table = source[source.index('dlt_choices[] = {'):]
table = table[:table.index('DLT_CHOICE_SENTINEL')]

print('pub const DLT_NAMES: &[(u32, &str, &str)] = &[')
for m in re.finditer(r'DLT_CHOICE\((\w+), *"([^"]*)"\)', table):
    name, description = m.group(1), m.group(2)
    print(f'    ({resolve("DLT_" + name)}, "{name}", "{description}"),')
print('];')
