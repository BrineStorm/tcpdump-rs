"""Prints the IP protocol numbers of the original as Rust.

With no argument it prints the constants of upstream/ipproto.h, with
"names" the table ipproto_values of upstream/ipproto.c, and with "netdb"
its table netdb_protocol_names, all for crates/tcpdump/src/ipproto.rs.

Run from the root of the project: python -I maint/ipproto.py [names|netdb]
"""

import re
import sys

# Line ends stay LF on Windows too.
sys.stdout.reconfigure(newline='\n')



def netdb_names(source):
    """The entries of netdb_protocol_names, a name or None for NULL."""
    body = source.split('netdb_protocol_names[256] = {', 1)[1].split('};', 1)[0]
    body = re.sub(r'/\*.*?\*/', '', body, flags=re.S)
    return [None if e == 'NULL' else e.strip('"')
            for e in re.findall(r'"[^"]*"|NULL', body)]


if sys.argv[1:] == ['netdb']:
    with open('upstream/ipproto.c', encoding='utf-8') as f:
        names = netdb_names(f.read())
    assert len(names) == 256
    print('const NETDB_PROTOCOL_NAMES: [Option<&str>; 256] = [')
    for name in names:
        print(f'    Some("{name}"),' if name is not None else '    None,')
    print('];')
elif sys.argv[1:] == ['names']:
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
