"""Prints the media type and encapsulation tables of print-juniper.c as
Rust tables for print_juniper.rs, with the values of their defines.

A test of print_juniper.rs compares the tables with the sources again.

Run from the root of the project: python -I maint/juniper_tables.py
"""

import re
import sys

# Line ends stay LF on Windows too.
sys.stdout.reconfigure(newline='\n')

with open('upstream/print-juniper.c', encoding='utf-8') as f:
    source = f.read()

defines = dict(re.findall(r'^#define (JUNIPER_IF\w+)\s+(\d+)', source, re.M))

for table, rust in [('juniper_ifmt_values', 'JUNIPER_IFMT_VALUES'),
                    ('juniper_ifle_values', 'JUNIPER_IFLE_VALUES')]:
    body = source[source.index(f'struct tok {table}[] = {{'):]
    body = body[:body.index('{0,')]
    rows = re.findall(r'\{ (\w+), "([^"]*)" \}', body)
    print(f'/// print-juniper.c, {table}.')
    print(f'const {rust}: &[(u32, &str)] = &[')
    for name, text in rows:
        print(f'    ({defines[name]}, "{text}"),')
    print('];')
    print()
