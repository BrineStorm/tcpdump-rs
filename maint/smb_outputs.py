"""Writes the expected outputs of the SMB build where they differ.

Usage, inside Linux from the root of the project:
    SMB=1 sh maint/build-oracle.sh
    python3 -I maint/smb_outputs.py

The cases of tests/printers, tests/regress, tests/cve and tests/signed have
expected outputs of the usual build of the original. The SMB build prints
NetBIOS and SMB packets in full, so for a case where its output differs this
script writes it next to the usual one, as <name>.smb.out, and the tests of
the port built with the feature smb compare with that file.
"""
import os
import shlex
import subprocess
import sys

ORACLE = os.path.join('target', 'oracle-smb', 'root', 'bin', 'tcpdump')
DIRS = [os.path.join('tests', d) for d in ('printers', 'regress', 'cve', 'signed')]

if not os.access(ORACLE, os.X_OK):
    sys.exit(f'{ORACLE} is missing, run SMB=1 sh maint/build-oracle.sh first')
env = dict(os.environ, TZ='GMT0')
for d in DIRS:
    with open(os.path.join(d, 'CASES'), encoding='utf-8') as cases:
        for line in cases:
            name, pcap, out, *args = line.rstrip('\n').split(' ', 3)
            args = shlex.split(args[0]) if args else []
            cmd = [ORACLE, '-#', '-n', '-r', os.path.join(d, pcap), '-tttt'] + args
            p = subprocess.run(cmd, env=env, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL)
            smb = os.path.join(d, out[:-len('.out')] + '.smb.out')
            if p.stdout != open(os.path.join(d, out), 'rb').read():
                with open(smb, 'wb') as f:
                    f.write(p.stdout)
                print(smb)
            elif os.path.exists(smb):
                os.remove(smb)
