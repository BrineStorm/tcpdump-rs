"""Writes the expected outputs of tests/regress with the build of the original.

Usage, inside Linux from the root of the project:
    sh maint/build-oracle.sh
    python3 -I maint/regress_outputs.py

tests/regress has captures where the port once printed something else than
the original. Each line of tests/regress/CASES names the test, the capture,
the expected output and the options, like tests/printers/CASES.
"""
import os
import shlex
import subprocess
import sys

DIR = os.path.join('tests', 'regress')
ORACLE = os.path.join('target', 'oracle', 'root', 'bin', 'tcpdump')

if not os.access(ORACLE, os.X_OK):
    sys.exit(f'{ORACLE} is missing, run maint/build-oracle.sh first')
env = dict(os.environ, TZ='GMT0')
with open(os.path.join(DIR, 'CASES'), encoding='utf-8') as cases:
    for line in cases:
        name, pcap, out, *args = line.split(' ', 3)
        args = shlex.split(args[0]) if args else []
        cmd = [ORACLE, '-#', '-n', '-r', os.path.join(DIR, pcap), '-tttt'] + args
        p = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        with open(os.path.join(DIR, out), 'wb') as f:
            f.write(p.stdout)
        print(name, len(p.stdout.splitlines()))
