"""Prints the object tree of mib.h as a Rust table for mib.rs.

Each entry is (name, sub-id, child, next sibling), with the children and
the siblings as indexes into the table, in the order of mib.h. A test of
mib.rs compares the table with the sources again.

Run from the root of the project: python -I maint/mib.py
"""

import re
import sys

# Line ends stay LF on Windows too.
sys.stdout.reconfigure(newline='\n')

with open('upstream/mib.h', encoding='utf-8') as f:
    source = f.read()

pattern = re.compile(
    r'^_(\w+)_obj = \{\n\t"([^"]*)", (\d+), 0,\n\t(NULL|&_\w+_obj), (NULL|&_\w+_obj)\n\},?$',
    re.M)
objects = pattern.findall(source)
assert len(objects) == source.count('_obj = {'), 'every object parses'
index = {name: i for i, (name, *_rest) in enumerate(objects)}


def link(pointer):
    if pointer == 'NULL':
        return 'NIL'
    return str(index[pointer[2:-4]])


root = re.search(r'\*mibroot = &_(\w+)_obj;', source).group(1)
print(f'/// The root of the tree, mib.h, mibroot.')
print(f'pub const MIBROOT: u16 = {index[root]};')
for const, name in [('MIB', 'mib'), ('ENTERPRISES', 'enterprises'),
                    ('EXPERIMENTAL', 'experimental'), ('SNMP_MODULES', 'snmpModules')]:
    print(f'/// mib.h, _{name}_obj.')
    print(f'pub const {const}: u16 = {index[name]};')
print()
print('/// The objects of mib.h in their order there.')
print(f'pub const OBJECTS: [Obj; {len(objects)}] = [')
for name, desc, oid, child, next_ in objects:
    print(f'    ("{desc}", {oid}, {link(child)}, {link(next_)}),')
print('];')
