"""Finds the failing tests whose output differs from the original before the
first missing printer.

A line of the port that ends in "** Not implemented: ..." matches when the
line of the original starts with the text before the marker. Every other
line must be equal. The script prints the tests where the first difference
is a real one, with the two lines.

Run from the root of the project after the run of the test suite of the
original, which leaves its outputs in target/tmp/NEW:
    python -I maint/prefix_check.py
"""

import os
import sys

sys.stdout.reconfigure(newline='\n')

NEW = 'target/tmp/NEW'
TESTS = 'upstream/tests'
MARKER = '** Not implemented: '

bad = 0
for name in sorted(os.listdir(NEW)):
    if name.endswith('.stderr'):
        continue
    with open(os.path.join(NEW, name), encoding='utf-8', errors='replace') as f:
        port = f.read().split('\n')
    # The file name is the name of the test, a dot and the name of the
    # expected output.
    expected = None
    for i in range(len(name)):
        if name[i] == '.' and os.path.isfile(os.path.join(TESTS, name[i + 1:])):
            expected = os.path.join(TESTS, name[i + 1:])
            break
    if expected is None:
        continue
    with open(expected, encoding='utf-8', errors='replace') as f:
        original = f.read().split('\n')
    for number, (mine, theirs) in enumerate(zip(port, original), 1):
        if MARKER in mine:
            if theirs.startswith(mine.split(MARKER, 1)[0]):
                break
        elif mine == theirs:
            continue
        bad += 1
        print(f'{name}:{number}')
        print(f'  port:     {mine}')
        print(f'  original: {theirs}')
        break
print(f'{bad} tests differ before a missing printer')
