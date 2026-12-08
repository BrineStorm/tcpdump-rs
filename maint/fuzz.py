"""Compares the port with a build of the original on damaged packets.

Usage, inside Linux from the root of the project, after the builds that
maint/matrix.py needs:
    python3 -I maint/fuzz.py [--minutes N] [--workers N] [--seed N]
                             [--orig PATH] [--port PATH] [--case N]

Each case takes a few packets of a pcap file of upstream/tests, damages
them (flipped bits, edge values, bytes added or taken away, captures cut
short), writes them to a pcap file with the link type of the source and
prints it with both programs and a random set of options. A case counts as
a finding when the exit codes or the standard outputs differ, or when only
the port runs out of time. A case on which the original crashes is left
out, since its output is undefined.

Findings go to target/fuzz/findings.txt and their capture files to
target/fuzz/cases/. target/fuzz/log.txt gets a line per batch. With --seed
and --case, the script writes the capture file of the case that findings.txt
names to target/fuzz/cases/ and prints its options.
"""
import argparse
import os
import random
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

proj = os.getcwd()
tests = os.path.join(proj, 'upstream', 'tests')
out_dir = os.path.join(proj, 'target', 'fuzz')
cases_dir = os.path.join(out_dir, 'cases')
env = dict(os.environ, TZ='GMT0')

FLAGSETS = [
    '', '-v', '-vv', '-vvv', '-e', '-e -vv', '-q', '-x', '-xx -v', '-X', '-A', '-S -v',
    '-K -v', '-u -vv', '-H -v', '-b -v', '-g -v', '-v -x', '-vvv -e -x', '-v -X', '-ttt -vv',
]
EDGES = [0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff]
SAVED_MAX = 200
TIMEOUT = 20


def load_sources():
    """Packets of every classic pcap file of upstream/tests by link type."""
    sources = []
    for name in sorted(os.listdir(tests)):
        data = open(os.path.join(tests, name), 'rb').read()
        if len(data) < 24:
            continue
        magic = data[:4]
        if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1'):
            end = '<'
        elif magic in (b'\xa1\xb2\xc3\xd4', b'\xa1\xb2\x3c\x4d'):
            end = '>'
        else:
            continue
        header = data[:24]
        packets = []
        off = 24
        while off + 16 <= len(data) and len(packets) < 2000:
            sec, frac, caplen, length = struct.unpack(end + 'IIII', data[off:off + 16])
            body = data[off + 16:off + 16 + caplen]
            if len(body) < caplen:
                break
            packets.append((sec, frac, length, body))
            off += 16 + caplen
        if packets:
            sources.append((name, end, header, packets))
    return sources


def damage(rng, body):
    body = bytearray(body)
    for _ in range(rng.randint(1, 4)):
        kind = rng.randrange(6)
        pos = rng.randrange(len(body)) if body else 0
        if kind == 0 and body:
            body[pos] ^= 1 << rng.randrange(8)
        elif kind == 1 and body:
            body[pos] = rng.choice(EDGES)
        elif kind == 2 and len(body) > 1:
            n = min(rng.choice([2, 4]), len(body) - pos)
            body[pos:pos + n] = bytes([rng.choice(EDGES)]) * n
        elif kind == 3:
            body[pos:pos] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        elif kind == 4 and body:
            del body[pos:pos + rng.randint(1, 8)]
        elif kind == 5 and body:
            del body[rng.randrange(len(body)):]
    return bytes(body)


def make_case(sources, seed, number):
    """The capture file and the options of one case, the same for a seed and a number."""
    rng = random.Random('%d-%d' % (seed, number))
    name, end, header, packets = rng.choice(sources)
    out = bytearray(header[:16] + struct.pack(end + 'I', 262144) + header[20:24])
    for _ in range(rng.randint(1, 8)):
        sec, frac, length, body = rng.choice(packets)
        body = damage(rng, body)
        # A captured length below the length on the wire makes the printers
        # stop with the marker of a cut packet.
        wire = max(length, len(body)) if rng.random() < 0.5 else len(body)
        out += struct.pack(end + 'IIII', sec, frac, len(body), wire) + body
    return name, bytes(out), rng.choice(FLAGSETS).split()


def run(exe, args, path):
    """The command line of TESTrun, runtest."""
    cmd = [exe, '-#', '-n', '-r', path]
    if not any(a.startswith('-t') for a in args):
        cmd.append('-tttt')
    cmd += args
    try:
        p = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=TIMEOUT)
        return p.returncode, p.stdout
    except subprocess.TimeoutExpired:
        return 'timeout', b''


def check(job):
    orig, port, sources, seed, number = job
    name, data, args = make_case(sources, seed, number)
    path = os.path.join(out_dir, 'work', '%d.pcap' % number)
    with open(path, 'wb') as f:
        f.write(data)
    try:
        a = run(orig, args, path)
        if a[0] == 'timeout' or (isinstance(a[0], int) and a[0] < 0):
            return 'orig-crash', None
        b = run(port, args, path)
        if a == b:
            return 'same', None
        la, lb = a[1].split(b'\n'), b[1].split(b'\n')
        first = next((i for i, (x, y) in enumerate(zip(la, lb)) if x != y),
                     min(len(la), len(lb)))
        xa = la[first] if first < len(la) else b'<end>'
        xb = lb[first] if first < len(lb) else b'<end>'
        return 'finding', (number, name, args, a[0], b[0], xa[:300], xb[:300], data)
    finally:
        os.remove(path)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--minutes', type=float, default=10)
    ap.add_argument('--workers', type=int, default=os.cpu_count() or 4)
    ap.add_argument('--seed', type=int, default=random.SystemRandom().randrange(1 << 31))
    ap.add_argument('--orig', default=os.path.join(proj, 'target', 'oracle', 'root', 'bin', 'tcpdump'))
    ap.add_argument('--port', default=os.path.join(proj, 'target', 'wsl', 'release', 'tcpdump'))
    ap.add_argument('--case', type=int, help='run only this case of the seed and keep its file')
    opts = ap.parse_args()
    for exe in (opts.orig, opts.port):
        if not os.access(exe, os.X_OK):
            sys.exit('missing %s, see the usage at the top of this file' % exe)
    os.makedirs(os.path.join(out_dir, 'work'), exist_ok=True)
    os.makedirs(cases_dir, exist_ok=True)
    sources = load_sources()

    if opts.case is not None:
        name, data, args = make_case(sources, opts.seed, opts.case)
        path = os.path.join(cases_dir, '%d-%d.pcap' % (opts.seed, opts.case))
        with open(path, 'wb') as f:
            f.write(data)
        print('%s from %s, options %s' % (path, name, ' '.join(args)))
        return

    findings = open(os.path.join(out_dir, 'findings.txt'), 'a', newline='\n')
    log = open(os.path.join(out_dir, 'log.txt'), 'a', newline='\n')
    deadline = time.time() + opts.minutes * 60
    counts = {'same': 0, 'finding': 0, 'orig-crash': 0}
    number = 0
    batch = 500
    with ThreadPoolExecutor(opts.workers) as pool:
        while time.time() < deadline:
            jobs = [(opts.orig, opts.port, sources, opts.seed, n)
                    for n in range(number, number + batch)]
            number += batch
            for kind, d in pool.map(check, jobs):
                counts[kind] += 1
                if kind != 'finding':
                    continue
                if counts['finding'] <= SAVED_MAX:
                    n, name, args, ca, cb, xa, xb, data = d
                    with open(os.path.join(cases_dir, '%d-%d.pcap' % (opts.seed, n)), 'wb') as f:
                        f.write(data)
                    findings.write('seed %d case %d from %s [%s] exit %s/%s\n  orig: %s\n  port: %s\n'
                                   % (opts.seed, n, name, ' '.join(args), ca, cb,
                                      xa.decode('latin-1'), xb.decode('latin-1')))
                    findings.flush()
            line = 'seed %d cases %d same %d findings %d original crashed %d' % (
                opts.seed, number, counts['same'], counts['finding'], counts['orig-crash'])
            log.write(line + '\n')
            log.flush()
            print(line, flush=True)


main()
