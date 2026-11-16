"""Prints the numeric #define lines of a header of the original as Rust.

Each argument after the header is PREFIX=TYPE. A constant whose name starts
with PREFIX becomes `pub const NAME: TYPE = VALUE;`, the first matching
prefix wins, and function-like macros are skipped. With "--table NAME FILE"
it also prints the table NAME of FILE as `(CONSTANT, "text")` rows.

Run from the root of the project, for example
    python -I maint/defines.py upstream/llc.h LLCSAP_=u8 LLC_GSAP=u8 LLC_IG=u8 LLC_=u16 PID_=u16
    python -I maint/defines.py upstream/oui.h OUI_=u32 --table oui_values upstream/oui.c
"""

import re
import sys

# Line ends stay LF on Windows too.
sys.stdout.reconfigure(newline='\n')

args = sys.argv[1:]
table = None
if '--table' in args:
    at = args.index('--table')
    table = args[at + 1:at + 3]
    args = args[:at]
header, prefixes = args[0], [a.split('=', 1) for a in args[1:]]

with open(header, encoding='utf-8') as f:
    source = f.read()
for name, value in re.findall(r'^#\s*define\s+(\w+)[ \t]+(0x[0-9a-fA-F]+|\d+)[uU]?\b', source, re.M):
    for prefix, rust_type in prefixes:
        if name.startswith(prefix):
            print(f'pub const {name}: {rust_type} = {value.lower()};')
            break

if table:
    name, path = table
    with open(path, encoding='utf-8') as f:
        source = f.read()
    body = source.split(f'{name}[] = {{', 1)[1].split('{ 0, NULL', 1)[0]
    print(f'pub const {name.upper()}: &[(u32, &str)] = &[')
    for constant, text in re.findall(r'\{\s*(\w+),\s*"([^"]*)"\s*\}', body):
        print(f'    ({constant}, "{text}"),')
    print('];')
