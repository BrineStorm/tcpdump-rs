"""Prints the RADIUS attribute table and its value names as Rust.

The source is upstream/print-radius.c with its string arrays, like
serv_type, and the table attr_type. An array becomes NAME_VALUES without
its leading NULL, and a row becomes a call of `attr` or `attr_values`.
Run from the root of the project:
    python -I maint/radius_attrs.py > rows.rs
"""

import re
import sys

# Line ends stay LF on Windows too.
sys.stdout.reconfigure(newline='\n')

with open('upstream/print-radius.c', encoding='utf-8') as f:
    source = f.read()


def printer(name):
    """The variant of Printer for a C function such as print_attr_num."""
    for prefix in ('print_attr_', 'print_'):
        if name.startswith(prefix):
            name = name[len(prefix):]
            break
    return ''.join(part.capitalize() for part in name.split('_'))


table = source.split('} attr_type[]=', 1)[1].split('};', 1)[0]
rows = re.findall(r'\{\s*(NULL|"[^"]*"),\s*(\w+),\s*([^,]+),\s*(\d),\s*(\w+)\s*\}', table)
arrays = []
for name, subtypes, _, _, _ in rows:
    if subtypes != 'NULL' and subtypes not in arrays:
        arrays.append(subtypes)

for array in arrays:
    body = source.split(f'*{array}[]={{', 1)[1].split('};', 1)[0]
    body = re.sub(r'/\*.*?\*/', '', body, flags=re.S)
    strings = re.findall(r'"([^"]*)"', body)
    print(f'/// print-radius.c, {array}.')
    print(f'const {array.upper()}_VALUES: &[&str] = &[')
    for text in strings:
        print(f'    "{text}",')
    print('];')
    print()

print('/// print-radius.c, attr_type, indexed by the attribute type.')
print('const ATTR_TYPES: &[AttrType] = &[')
for index, (name, subtypes, size, first, func) in enumerate(rows):
    name = '""' if name == 'NULL' else name
    if subtypes == 'NULL':
        call = 'None' if func == 'NULL' else f'Some(Printer::{printer(func)})'
        print(f'    attr({name}, {call}),')
    else:
        assert func == 'print_attr_num', func
        print(f'    attr_values({name}, {subtypes.upper()}_VALUES, {first}),')
    if index % 10 == 9:
        print(f'    // ^ [{index - 9}, {index}] ^')
print('];')
