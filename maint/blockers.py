"""Counts the printers that block the failing tests of the original test suite.

Reads the outputs of the last run in target/tmp/NEW and prints, for each printer named
in a `** Not implemented` line, how many failing tests it blocks first and in all.
"""
import collections, os, re, sys
sys.stdout.reconfigure(newline='\n')
NEW = 'target/tmp/NEW'
passing = set(l.split()[0] for l in open('tests/PASSING.txt') if l.strip())
first = collections.Counter()
anyc = collections.defaultdict(set)
for name in sorted(os.listdir(NEW)):
    if name.endswith('.stderr'):
        continue
    test = name.split('.')[0]
    if test in passing:
        continue
    text = open(os.path.join(NEW, name), encoding='utf-8', errors='replace').read()
    marks = re.findall(r'\*\* Not implemented: ([^\n]*)', text)
    if marks:
        first[marks[0]] += 1
        for m in set(marks):
            anyc[m].add(test)
for k, v in first.most_common(30):
    print(v, len(anyc[k]), k)
