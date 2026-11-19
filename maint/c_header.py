"""Prints the comments at the top of a C file as Rust line comments.

Each Rust module starts with the copyright header of the C file it ports.
The header is every comment before the first line of code, except the
summary line of the printer.

Run from the root of the project: python -I maint/c_header.py upstream/print.c
"""

import sys

# Line ends stay LF on Windows too.
sys.stdout.reconfigure(encoding='utf-8', newline='\n')

with open(sys.argv[1], encoding='utf-8') as f:
    source = f.read()
blocks = []
pos = 0
while source[pos:].lstrip().startswith('/*'):
    start = source.index('/*', pos)
    end = source.index('*/', start)
    lines = source[start + 2:end].splitlines()
    # Drop the " *" of the C comment and keep the rest as it is.
    lines = [l[2:] if l.startswith(' *') else l for l in lines]
    lines = [l.rstrip() for l in lines]
    while lines and not lines[0]:
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()
    # The one-line summary of the printer is a description, not a header.
    if not (lines and lines[0].startswith(r' \summary:')):
        blocks.append(lines)
    pos = end + 2
out = []
for lines in blocks:
    if out:
        out.append('')
    out.extend(lines)
for line in out:
    print('//' + line if line else '//')
