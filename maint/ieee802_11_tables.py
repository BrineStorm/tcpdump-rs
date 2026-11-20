"""Prints the string arrays and the HT rate table of print-802_11.c as Rust.

The arrays auth_alg_text, status_text and reason_text become
`const NAME: &[&str]`, with the adjacent C literals of an entry joined. With
--htrates the table ieee80211_float_htrates becomes a `[[[f32; 2]; 2]; N]`.
A test of the module compares the tables with the sources again.

Run from the root of the project:
    python -I maint/ieee802_11_tables.py upstream/print-802_11.c [--htrates]
"""

import re
import sys

# Line ends stay LF on Windows too.
sys.stdout.reconfigure(newline='\n')


def body(source, start):
    """The text between `start` and the closing `};`, without comments."""
    at = source.index(start) + len(start)
    text = source[at:source.index('};', at)]
    return re.sub(r'/\*.*?\*/', '', text, flags=re.S)


def strings(source, name):
    """The entries of a C array of strings, with adjacent literals joined."""
    entries = []
    current = None
    for token in re.findall(r'"(?:[^"\\]|\\.)*"|,', body(source, f'*{name}[]')):
        if token == ',':
            entries.append(current)
            current = None
        else:
            current = (current or '') + token[1:-1]
    if current is not None:
        entries.append(current)
    return entries


def rust_strings(name, entries):
    print(f'/// print-802_11.c, {name.lower()}.')
    print(f'const {name}: &[&str] = &[')
    for entry in entries:
        print(f'    "{entry}",')
    print('];')
    print()


def main():
    source = open(sys.argv[1], encoding='utf-8').read()
    for name in ('auth_alg_text', 'status_text', 'reason_text'):
        rust_strings(name.upper(), strings(source, name))
    if '--htrates' in sys.argv:
        numbers = re.findall(r'([0-9.]+)f', body(source, 'ieee80211_float_htrates'))
        rows = len(numbers) // 4
        print('/// print-802_11.c, ieee80211_float_htrates. By MCS index, 20 or 40 MHz,')
        print('/// and long or short guard interval.')
        print(f'const IEEE80211_FLOAT_HTRATES: [[[f32; 2]; 2]; {rows}] = [')
        for i in range(rows):
            n = numbers[i * 4:i * 4 + 4]
            print(f'    [[{n[0]}, {n[1]}], [{n[2]}, {n[3]}]],')
        print('];')


main()
