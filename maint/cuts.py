"""Compares the port with a build of the original on packets cut short.

Usage, inside Linux from the root of the project, after the builds that
maint/matrix.py needs:
    python3 -I maint/cuts.py [workers]

For every pcap of upstream/tests whose tests the build of the original
passes, writes target/cuts/<name>, where each of the first packets of the
capture comes once for every captured length shorter than its own, up to
MAX_CUT bytes. Both programs print these files with options that dump the
packets, and the first lines that differ go to target/cuts-report.txt.
"""
import os
import re
import struct
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

proj = os.getcwd()
workers = int(sys.argv[1]) if len(sys.argv) > 1 else os.cpu_count() or 4
tests = os.path.join(proj, 'upstream', 'tests')
orig = os.path.join(proj, 'target', 'oracle', 'root', 'bin', 'tcpdump')
port = os.path.join(proj, 'target', 'wsl', 'release', 'tcpdump')
out_dir = os.path.join(proj, 'target', 'cuts')
report_path = os.path.join(proj, 'target', 'cuts-report.txt')
env = dict(os.environ, TZ='GMT0')

PACKETS = 20
# The headers that the printers look at come first, and longer cuts of long
# packets would make files of gigabytes.
MAX_CUT = 512
FLAGSETS = ['-v -x', '-vvv -e -x']


def cut_capture(name):
    """Writes the file of cut packets and gives its path, or None for a
    capture that is not a classic pcap."""
    data = open(os.path.join(tests, name), 'rb').read()
    magic = data[:4]
    if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1'):
        e = '<'
    elif magic in (b'\xa1\xb2\xc3\xd4', b'\xa1\xb2\x3c\x4d'):
        e = '>'
    else:
        return None
    records = []
    at = 24
    while at + 16 <= len(data) and len(records) < PACKETS:
        sec, frac, caplen, length = struct.unpack(e + 'IIII', data[at:at + 16])
        body = data[at + 16:at + 16 + caplen]
        if len(body) < caplen:
            break
        at += 16 + caplen
        for n in range(1, min(caplen, MAX_CUT + 1)):
            records.append(struct.pack(e + 'IIII', sec, frac, n, length) + body[:n])
    if not records:
        return None
    path = os.path.join(out_dir, name)
    with open(path, 'wb') as f:
        f.write(data[:24])
        f.writelines(records)
    return path


def run(exe, flags, path):
    cmd = [exe, '-#', '-n', '-tttt', '-r', path] + flags.split()
    try:
        p = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=300)
        return p.returncode, p.stdout
    except subprocess.TimeoutExpired:
        return 'timeout', b''


def baseline(name):
    """True when the build of the original passes the tests of the capture."""
    for line in open(os.path.join(tests, 'TESTLIST'), encoding='latin-1'):
        parts = line.split(None, 3)
        if len(parts) < 3 or parts[0].startswith('#') or parts[1] != name:
            continue
        try:
            expected = open(os.path.join(tests, parts[2]), 'rb').read()
        except OSError:
            return False
        args = parts[3].split() if len(parts) > 3 else []
        code, got = run(orig, ' '.join(args), os.path.join(tests, name))
        if code != 0 or got != expected:
            return False
    return True


def compare(job):
    name, flags = job
    path = os.path.join(out_dir, name)
    a = run(orig, flags, path)
    b = run(port, flags, path)
    if a == b:
        return None
    la, lb = a[1].split(b'\n'), b[1].split(b'\n')
    first = next((i for i, (x, y) in enumerate(zip(la, lb)) if x != y), min(len(la), len(lb)))
    # The line with the number of the packet, for the cut that differs.
    head = min(first, len(la) - 1)
    while head > 0 and not re.match(rb' *\d+  \d{4}-', la[head]):
        head -= 1
    pick = lambda lines, i: lines[i][:200] if i < len(lines) else b'<end>'
    return (name, flags, a[0], b[0], pick(la, head), pick(la, first), pick(lb, first))


for exe in (orig, port):
    if not os.access(exe, os.X_OK):
        sys.exit('missing %s, see the usage at the top of maint/matrix.py' % exe)
os.makedirs(out_dir, exist_ok=True)

names = sorted({line.split(None, 3)[1] for line in open(os.path.join(tests, 'TESTLIST'),
                                                       encoding='latin-1')
                if len(line.split(None, 3)) >= 3 and not line.startswith('#')})
with ThreadPoolExecutor(workers) as pool:
    clean = [n for n, ok in zip(names, pool.map(baseline, names)) if ok]
    cut = [n for n, p in zip(clean, pool.map(cut_capture, clean)) if p]
    jobs = [(n, f) for n in cut for f in FLAGSETS]
    diffs = [d for d in pool.map(compare, jobs) if d]

lines = ['captures %d, cut %d, runs %d, differences %d' % (len(names), len(cut), len(jobs),
                                                          len(diffs))]
for d in diffs:
    lines.append('  %s [%s] exit %s/%s' % d[:4])
    lines.append('    at:   %s' % d[4].decode('latin-1'))
    lines.append('    orig: %s' % d[5].decode('latin-1'))
    lines.append('    port: %s' % d[6].decode('latin-1'))
report = '\n'.join(lines) + '\n'
with open(report_path, 'w', newline='\n') as f:
    f.write(report)
print(report)
