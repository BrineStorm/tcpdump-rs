"""Compares the port with a build of the original over a matrix of options.

Usage, inside Linux from the root of the project:
    sh maint/build-oracle.sh
    CARGO_TARGET_DIR=target/wsl cargo build --release
    python3 -I maint/matrix.py [workers]

For the SMB printer, build both with it and set SMB=1.
    SMB=1 sh maint/build-oracle.sh
    CARGO_TARGET_DIR=target/wsl cargo build --release --features smb
    SMB=1 python3 -I maint/matrix.py [workers]

Runs both programs on every capture of upstream/tests with option sets that
TESTLIST mostly leaves out. A capture counts only when the build of the
original gives the expected outputs of its tests. Prints a summary and
writes it to target/matrix-report.txt.
"""
import os
import re
import shlex
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

proj = os.getcwd()
workers = int(sys.argv[1]) if len(sys.argv) > 1 else os.cpu_count() or 4
tests = os.path.join(proj, 'upstream', 'tests')
smb = os.environ.get('SMB') == '1'
oracle = 'oracle-smb' if smb else 'oracle'
orig = os.path.join(proj, 'target', oracle, 'root', 'bin', 'tcpdump')
port = os.path.join(proj, 'target', 'wsl', 'release', 'tcpdump')
report_path = os.path.join(proj, 'target', 'matrix-smb-report.txt' if smb else 'matrix-report.txt')
env = dict(os.environ, TZ='GMT0')

FLAGSETS = [
    '', '-v', '-vv', '-vvv', '-e', '-e -vv', '-q', '-q -e', '-x', '-xx -v', '-X', '-A',
    '-t', '-tt', '-ttt', '-ttttt', '-S -v', '-N -v', '-K -v', '-u -vv', '-H -v', '-b -v',
    '-g -v', '--nano -v', '-v -x', '-vvv -e -x', '-v -X',
]


def run(exe, args, path):
    """The command line of TESTrun, runtest."""
    cmd = [exe, '-#', '-n', '-r', path]
    if not any(a.startswith('-t') for a in args):
        cmd.append('-tttt')
    cmd += args
    try:
        p = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=120)
        return p.returncode, p.stdout
    except subprocess.TimeoutExpired:
        return 'timeout', b''


def testlist():
    by_input = {}
    for line in open(os.path.join(tests, 'TESTLIST'), encoding='latin-1'):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        parts = line.split(None, 3)
        if len(parts) < 3:
            continue
        args = shlex.split(parts[3]) if len(parts) > 3 else []
        by_input.setdefault(parts[1], []).append((parts[2], args))
    if smb:
        # The tests of the SMB printer are in smb.tests, as Perl hashes.
        text = open(os.path.join(tests, 'smb.tests'), encoding='latin-1').read()
        for entry in re.findall(r'\{(.*?)\}', text, re.S):
            fields = dict(re.findall(r"(\w+)\s*=>\s*'([^']*)'", entry))
            if fields.get('config_set') == 'ENABLE_SMB':
                args = shlex.split(fields.get('args', ''))
                by_input.setdefault(fields['input'], []).append((fields['output'], args))
    return by_input


def baseline(name):
    """True when the build of the original gives the expected outputs."""
    path = os.path.join(tests, name)
    for out, args in by_input[name]:
        try:
            expected = open(os.path.join(tests, out), 'rb').read()
        except OSError:
            return False
        code, got = run(orig, args, path)
        if code != 0 or got != expected:
            return False
    return True


def compare(job):
    name, flags = job
    path = os.path.join(tests, name)
    args = flags.split()
    a = run(orig, args, path)
    b = run(port, args, path)
    if a == b:
        return None
    la, lb = a[1].split(b'\n'), b[1].split(b'\n')
    first = next((i for i, (x, y) in enumerate(zip(la, lb)) if x != y), min(len(la), len(lb)))
    xa = la[first] if first < len(la) else b'<end>'
    xb = lb[first] if first < len(lb) else b'<end>'
    return (name, flags, a[0], b[0], xa[:260], xb[:260])


def kind_of(d):
    if b'Not implemented' in d[5]:
        return 'not-implemented'
    if d[2] != d[3]:
        return 'exit-code'
    return 'other'


for exe in (orig, port):
    if not os.access(exe, os.X_OK):
        sys.exit('missing %s, see the usage at the top of this file' % exe)

by_input = testlist()
inputs = sorted(by_input)
with ThreadPoolExecutor(workers) as pool:
    clean = [n for n, ok in zip(inputs, pool.map(baseline, inputs)) if ok]
    jobs = [(n, f) for n in clean for f in FLAGSETS]
    diffs = [d for d in pool.map(compare, jobs) if d]

kinds = {}
for d in diffs:
    kinds.setdefault(kind_of(d), []).append(d)

lines = ['inputs %d, same as the suite on the build of the original %d' % (len(inputs), len(clean)),
         'runs %d, differences %d' % (len(jobs), len(diffs))]
for kind, items in sorted(kinds.items()):
    files = sorted({d[0] for d in items})
    lines.append('== %s: %d runs, %d files' % (kind, len(items), len(files)))
    seen = set()
    for d in items:
        if d[0] in seen:
            continue
        seen.add(d[0])
        if len(seen) > 40:
            break
        lines.append('  %s [%s] exit %s/%s' % (d[0], d[1], d[2], d[3]))
        lines.append('    orig: %s' % d[4].decode('latin-1'))
        lines.append('    port: %s' % d[5].decode('latin-1'))
report = '\n'.join(lines) + '\n'
with open(report_path, 'w', newline='\n') as f:
    f.write(report)
print(report)
