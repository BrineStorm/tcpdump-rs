"""Reports how much of each printer of the original the fuzzer reaches.

Usage, inside Linux from the root of the project:
    CFLAGS="--coverage -O0" OUT=target/oracle-cov sh maint/build-oracle.sh
    python3 -I maint/fuzz_cov.py --reset
    python3 -I maint/fuzz.py --orig target/oracle-cov/root/bin/tcpdump --minutes N
    python3 -I maint/fuzz_cov.py

--reset clears the counts of the coverage build. Without it the script
writes target/fuzz/coverage.txt with a line per source file of the
printers, the least reached first. A line has the share of lines that ran,
the lines that ran and all lines, then the file. The printers that the
fuzzer reaches least need captures of their own in maint/printer_pcaps.py.
"""
import argparse
import os
import re
import subprocess
import sys

sys.stdout.reconfigure(newline='\n')

OBJ = os.path.join('target', 'oracle-cov', 'tcpdump', 'CMakeFiles', 'netdissect.dir')
REPORT = os.path.join('target', 'fuzz', 'coverage.txt')
FILE = re.compile(r"^File '(?:.*/)?([^/']+)'\nLines executed:([\d.]+)% of (\d+)", re.M)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--reset', action='store_true', help='clear the counts')
    opts = ap.parse_args()
    if not os.path.isdir(OBJ):
        sys.exit('missing %s, see the usage at the top of this file' % OBJ)
    names = sorted(n for n in os.listdir(OBJ) if n.endswith('.c.gcno'))
    if opts.reset:
        for n in names:
            data = os.path.join(OBJ, n[:-len('.gcno')] + '.gcda')
            if os.path.exists(data):
                os.remove(data)
        return
    # gcov writes nothing with -n and prints a summary for each source file.
    # A file that never ran has no data file, and gcov counts it as not run.
    p = subprocess.run(['gcov', '-n'] + [n[:-len('.gcno')] + '.gcda' for n in names],
                       cwd=OBJ, capture_output=True, text=True)
    rows = []
    for name, percent, total in FILE.findall(p.stdout):
        if not name.endswith('.c') or not (name.startswith('print-') or name.endswith('util.c')):
            continue
        total = int(total)
        ran = round(float(percent) * total / 100)
        rows.append((float(percent), ran, total, name))
    rows.sort()
    lines = ['%6.2f%% %5d %5d %s' % row for row in rows]
    ran = sum(r[1] for r in rows)
    total = sum(r[2] for r in rows)
    lines.append('%6.2f%% %5d %5d all printers' % (100 * ran / max(total, 1), ran, total))
    os.makedirs(os.path.dirname(REPORT), exist_ok=True)
    with open(REPORT, 'w', newline='\n') as f:
        f.write('\n'.join(lines) + '\n')
    print('\n'.join(lines[:15] + ['...'] + lines[-3:]))


main()
