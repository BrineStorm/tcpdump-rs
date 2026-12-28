"""Compares the port with a build of the original on damaged packets.

Usage, inside Linux from the root of the project, after the builds that
maint/matrix.py needs:
    python3 -I maint/fuzz.py [--minutes N] [--workers N] [--seed N]
                             [--orig PATH] [--port PATH] [--case N] [--smb]
                             [--built SHARE] [--orig-only]

Each case takes a few packets of a pcap or pcapng file of upstream/tests
or of the captures of this project in tests/printers, tests/regress,
tests/cve and tests/signed, damages them (flipped bits, edge values, bytes
added or taken away, captures cut short), writes them to a pcap file with
the link type of the source and prints it with both programs and a random
set of options. The options -T, -M and -E that a test of the source uses
come first, so the printers behind them see damaged packets too. One case
in ten decodes with a -T type of tcpdump.c picked at random instead, so the
printers that no test reaches through -T are fuzzed as well. One case in
twenty gets a damaged file header and one record in twenty a damaged length,
so the readers of the savefile see them too.

Three cases in ten have packets that maint/fuzz_packets.py builds from
nothing instead, with lengths that agree and random types. Half of these
packets are damaged afterwards. --built changes the share, and --case needs
the share of the run that it repeats.

A case counts as a finding when the exit codes or the standard outputs
differ, or when only the port runs out of time. A case in which the original
ends with a signal has no output to compare. Its capture goes to
target/fuzz/orig-crashes/ and a line to target/fuzz/orig-crashes.txt, with
the report of AddressSanitizer when the original is built with it (see
maint/build-oracle.sh).

A packet that -E decrypts counts as the same when one build ends its line
early with the marker of a cut packet, see cut_early.

With --smb the original is the SMB build in target/oracle-smb, the port
must be built with the feature smb, and the captures of tests/smb count too.

A build of the original with --coverage as --orig records which lines the
cases reach, and maint/fuzz_cov.py reports them for each printer. With
--orig-only the port does not run, since only the original is measured.

Findings go to target/fuzz/findings.txt and their capture files to
target/fuzz/cases/. target/fuzz/log.txt gets a line per batch. With --seed
and --case, the script writes the capture file of the case that findings.txt
names to target/fuzz/cases/ and prints its options.
"""
import argparse
import os
import random
import re
import shlex
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fuzz_packets

proj = os.getcwd()
SOURCE_DIRS = [os.path.join('upstream', 'tests')] + [
    os.path.join('tests', d) for d in ('printers', 'regress', 'cve', 'signed')]
out_dir = os.path.join(proj, 'target', 'fuzz')
cases_dir = os.path.join(out_dir, 'cases')
crashes_dir = os.path.join(out_dir, 'orig-crashes')
# AddressSanitizer ends the original with a signal.
env = dict(os.environ, TZ='GMT0', ASAN_OPTIONS='abort_on_error=1:detect_leaks=0')

FLAGSETS = [
    '', '-v', '-vv', '-vvv', '-e', '-e -vv', '-q', '-x', '-xx -v', '-X', '-A', '-S -v',
    '-K -v', '-u -vv', '-H -v', '-b -v', '-g -v', '-v -x', '-vvv -e -x', '-v -X', '-ttt -vv',
]
EDGES = [0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff]
# The share of cases with a damaged file header, and of records with a damaged
# length, and the sizes that the lengths take then.
HEADER_DAMAGE = 0.05
SIZES = [0, 1, 14, 64, 65535, 262144, 262145, 0x7fffffff, 0xffffffff]
# The share of cases with packets of fuzz_packets.py, and of these packets the
# share that is damaged.
BUILT = 0.3
BUILT_DAMAGE = 0.5
SAVED_MAX = 200
TIMEOUT = 20


# Options that decide which printer sees the packets or how it decodes them.
DECODING = ('-T', '-M', '-E')


def decoding_options(dirs):
    """The decoding options of the tests of each capture file, by its path.
    A file that some test reads without them has an empty set of options."""
    tests = os.path.join(proj, 'upstream', 'tests')
    lists = [(os.path.join('upstream', 'tests'), line.split(None, 3)[1::2])
             for line in open(os.path.join(tests, 'TESTLIST'), encoding='utf-8')
             if not line.startswith('#') and len(line.split()) >= 3]
    field = re.compile(r"\b(input|args)\s*=>\s*'([^']*)'")
    for entry in os.listdir(tests):
        if entry.endswith('.tests'):
            text = open(os.path.join(tests, entry), encoding='utf-8').read()
            for block in text.split('{')[1:]:
                fields = dict(field.findall(block.split('}')[0]))
                if 'input' in fields:
                    lists.append((os.path.join('upstream', 'tests'),
                                  [fields['input'], fields.get('args', '')]))
    for d in dirs:
        cases = os.path.join(proj, d, 'CASES')
        if os.path.exists(cases):
            lists += [(d, line.rstrip('\n').split(' ', 3)[1::2])
                      for line in open(cases, encoding='utf-8')]
    options = {}
    for d, (name, *rest) in lists:
        args = shlex.split(rest[0].replace('@TESTDIR@', tests)) if rest else []
        options.setdefault(os.path.join(d, name), set()).add(tuple(decoding_of(args)))
    return options


# Short options of tcpdump.c, SHORTOPTS, that take a value.
VALUED = set('BCEFGMQTVWZcijmrswyz')


def decoding_of(args):
    """The decoding options of a command line, read like getopt, so that a
    cluster such as -vT pgm_zmtp1 is found too."""
    kept = []
    i = 0
    while i < len(args):
        arg = args[i]
        i += 1
        if not arg.startswith('-') or arg.startswith('--') or arg == '-':
            continue
        for j, letter in enumerate(arg[1:], 2):
            if letter in VALUED:
                value = arg[j:]
                if not value and i < len(args):
                    value = args[i]
                    i += 1
                if '-' + letter in DECODING:
                    kept += ['-' + letter, value]
                break
    return kept


def packet_types():
    """The names that -T accepts, from tcpdump.c, main."""
    src = open(os.path.join(proj, 'upstream', 'tcpdump.c'), encoding='utf-8').read()
    start = src.index("case 'T':")
    block = src[start:src.index("case '", start + 1)]
    return re.findall(r'ascii_strcasecmp\(optarg, "([a-z0-9_]+)"\)', block)


# The share of cases that decode with a -T type picked at random, so that
# the printers that only -T reaches are fuzzed too.
RANDOM_T = 0.1
TYPES = packet_types()


def pcapng_packets(data):
    """The link type and the packets of the first interface of a pcapng file
    and of the other interfaces with the same link type."""
    if len(data) < 12 or data[:4] != b'\x0a\x0d\x0d\x0a':
        return None, []
    end = '<' if data[8:12] == b'\x4d\x3c\x2b\x1a' else '>'
    links, packets = [], []
    off = 0
    while off + 12 <= len(data) and len(packets) < 2000:
        kind, size = struct.unpack(end + 'II', data[off:off + 8])
        if size < 12 or off + size > len(data):
            break
        body = data[off + 8:off + size - 4]
        if kind == 1 and len(body) >= 8:
            links.append(struct.unpack(end + 'HHI', body[:8]))
        elif kind == 6 and len(body) >= 20:
            iface, high, low, caplen, length = struct.unpack(end + 'IIIII', body[:20])
            if iface < len(links) and links and links[iface][0] == links[0][0]:
                packets.append((high, low, length, body[20:20 + caplen]))
        elif kind == 3 and len(body) >= 4 and links:
            length, = struct.unpack(end + 'I', body[:4])
            caplen = min(length, links[0][2] or length)
            packets.append((0, len(packets), length, body[4:4 + caplen]))
        off += size
    return (links[0][0] if links else None), packets


def load_sources(dirs):
    """Packets of every classic pcap file of the folders by link type, with
    the decoding options of its tests."""
    options = decoding_options(dirs)
    sources = []
    for name in sorted(os.path.join(d, f) for d in dirs for f in os.listdir(os.path.join(proj, d))):
        data = open(os.path.join(proj, name), 'rb').read()
        if len(data) < 24:
            continue
        magic = data[:4]
        if magic == b'\x0a\x0d\x0d\x0a':
            linktype, packets = pcapng_packets(data)
            if linktype is not None and packets:
                sources.append((name, '<', pcap_header(linktype), packets, sorted(options.get(name, {()}))))
            continue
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
            sources.append((name, end, header, packets, sorted(options.get(name, {()}))))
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


def damage_header(rng, out, end):
    """Changes one field of the file header `out` in place: the magic number
    of nanosecond times, the version, the snapshot length or the link type
    with the bits of its FCS length."""
    kind = rng.randrange(4)
    if kind == 0:
        magic = 0xa1b23c4d if struct.unpack(end + 'I', out[:4])[0] == 0xa1b2c3d4 else 0xa1b2c3d4
        out[:4] = struct.pack(end + 'I', magic)
    elif kind == 1:
        out[4:8] = struct.pack(end + 'HH', *rng.choice([(2, 3), (2, 2), (1, 0), (3, 0), (2, 5)]))
    elif kind == 2:
        out[16:20] = struct.pack(end + 'I', rng.choice(SIZES))
    else:
        linktype = rng.randrange(300) if rng.random() < 0.7 else struct.unpack(end + 'I', out[20:24])[0]
        # pcap/pcap.h, LT_FCS_LENGTH_PRESENT and LT_RESERVED1.
        if rng.random() < 0.3:
            linktype |= 0x04000000 | rng.randrange(16) << 28
        elif rng.random() < 0.1:
            linktype |= 1 << rng.randrange(16, 26)
        out[20:24] = struct.pack(end + 'I', linktype & 0xffffffff)


def pcap_header(linktype):
    return struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, linktype)


def make_case(sources, seed, number, built=BUILT):
    """The capture file and the options of one case, the same for a seed, a
    number and a share of built packets."""
    rng = random.Random('%d-%d' % (seed, number))
    make = None
    if rng.random() < built:
        printer, linktype, make, options = fuzz_packets.build(rng)
        name, end, header, decoding = 'built ' + printer, '<', pcap_header(linktype), [options]
    else:
        name, end, header, packets, decoding = rng.choice(sources)
    out = bytearray(header[:16] + struct.pack(end + 'I', 262144) + header[20:24])
    if rng.random() < HEADER_DAMAGE:
        damage_header(rng, out, end)
    for _ in range(rng.randint(1, 8)):
        if make is None:
            sec, frac, length, body = rng.choice(packets)
        else:
            body = make()
            sec, frac, length = 1000, 0, len(body)
        if make is None or rng.random() < BUILT_DAMAGE:
            body = damage(rng, body)
        # A captured length below the length on the wire makes the printers
        # stop with the marker of a cut packet.
        wire = max(length, len(body)) if rng.random() < 0.5 else len(body)
        caplen = len(body)
        if rng.random() < HEADER_DAMAGE:
            # The reader of the savefile checks these against the snapshot
            # length and the size of the record, sf-pcap.c, pcap_next_packet.
            field = rng.choice(['caplen', 'wire'])
            value = rng.choice(SIZES + [caplen + 1, max(caplen - 1, 0)])
            caplen, wire = (value, wire) if field == 'caplen' else (caplen, value)
        out += struct.pack(end + 'IIII', sec, frac, caplen, wire) + body
    chosen = list(rng.choice(decoding))
    if rng.random() < RANDOM_T:
        chosen = ['-T', rng.choice(TYPES)]
    return name, bytes(out), chosen + rng.choice(FLAGSETS).split()


def run(exe, args, path, stderr=subprocess.DEVNULL):
    """The command line of TESTrun, runtest."""
    cmd = [exe, '-#', '-n', '-r', path]
    if not any(a.startswith('-t') for a in args):
        cmd.append('-tttt')
    cmd += args
    try:
        p = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=stderr,
                           timeout=TIMEOUT)
        return p.returncode, p.stdout, p.stderr or b''
    except subprocess.TimeoutExpired:
        return 'timeout', b'', b''


def crash_summary(stderr):
    """The line of AddressSanitizer that names the error and its place."""
    lines = stderr.decode('latin-1').splitlines()
    summary = next((l for l in lines if l.startswith('SUMMARY:')), '')
    frame = next((l.strip() for l in lines if ' in ' in l and '/upstream/' in l), '')
    return (summary + ' ' + frame).strip()


MARKER = re.compile(rb' ?\[\|[\w.-]+\]\Z')


# A line of the -x and -X dumps, with the bytes in hexadecimal.
DUMP = re.compile(rb'\t0x[0-9a-f]{4,}:  ((?:[0-9a-f]{2,4} ?)+)')


def dump_at(lines, i, _number):
    """The hexadecimal dump that starts at line `i`, and the line after it."""
    data = b''
    while i < len(lines) and (m := DUMP.match(lines[i])):
        data += m[1].replace(b' ', b'')
        i += 1
    return data, i


def text_at(lines, i, number):
    """The text of the -A dump of packet `number` that starts at line `i`, and
    the line of the next packet."""
    end = i
    while end < len(lines) and not lines[end].startswith(b'%5d  ' % (number + 1)):
        end += 1
    return b'\n'.join(lines[i:end]), end


def cut_early(args, a, b):
    """Whether the outputs `a` of the original and `b` of the port differ
    only in lines of decrypted packets that the original ends early with the
    marker of a cut packet. The dump of such a packet starts at its
    link-layer header, so it ends with the dump of the port."""
    if '-E' not in decoding_of(args) or a[0] != b[0]:
        return False
    la, lb = a[1].split(b'\n'), b[1].split(b'\n')
    i = j = number = 0
    while i < len(la) and j < len(lb):
        x, y = la[i], lb[j]
        i, j = i + 1, j + 1
        if x.startswith(b'%5d  ' % (number + 1)):
            number += 1
        if x == y:
            continue
        m = MARKER.search(x)
        if m is None or not y.startswith(x[:m.start()].rstrip(b' ')):
            return False
        read = text_at if '-A' in args else dump_at
        da, i = read(la, i, number)
        db, j = read(lb, j, number)
        if not da.endswith(db):
            return False
    return i == len(la) and j == len(lb)


def check(job):
    orig, port, sources, seed, number, built = job
    name, data, args = make_case(sources, seed, number, built)
    path = os.path.join(out_dir, 'work', '%d.pcap' % number)
    with open(path, 'wb') as f:
        f.write(data)
    try:
        a = run(orig, args, path, subprocess.PIPE)
        if a[0] == 'timeout' or (isinstance(a[0], int) and a[0] < 0):
            return 'orig-crash', (number, name, args, a[0], crash_summary(a[2]), data)
        if port is None:
            return 'same', None
        a = a[:2]
        b = run(port, args, path)[:2]
        if a == b or cut_early(args, a, b):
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
    ap.add_argument('--orig')
    ap.add_argument('--port', default=os.path.join(proj, 'target', 'wsl', 'release', 'tcpdump'))
    ap.add_argument('--case', type=int, help='run only this case of the seed and keep its file')
    ap.add_argument('--smb', action='store_true', help='compare the builds with the SMB printer')
    ap.add_argument('--built', type=float, default=BUILT, help='the share of cases with built packets')
    ap.add_argument('--orig-only', action='store_true', help='run only the original, to measure coverage')
    # The public CI log shows only counts. The results go into an encrypted
    # artifact, see .github/workflows/fuzz.yml.
    ap.add_argument('--quiet', action='store_true', help='print only the counts of cases and findings')
    opts = ap.parse_args()
    if opts.orig is None:
        build = 'oracle-smb' if opts.smb else 'oracle'
        opts.orig = os.path.join(proj, 'target', build, 'root', 'bin', 'tcpdump')
    if opts.orig_only:
        opts.port = None
    for exe in (opts.orig, opts.port):
        if exe is not None and not os.access(exe, os.X_OK):
            sys.exit('missing %s, see the usage at the top of this file' % exe)
    os.makedirs(os.path.join(out_dir, 'work'), exist_ok=True)
    os.makedirs(cases_dir, exist_ok=True)
    os.makedirs(crashes_dir, exist_ok=True)
    sources = load_sources(SOURCE_DIRS + ([os.path.join('tests', 'smb')] if opts.smb else []))

    if opts.case is not None:
        name, data, args = make_case(sources, opts.seed, opts.case, opts.built)
        path = os.path.join(cases_dir, '%d-%d.pcap' % (opts.seed, opts.case))
        with open(path, 'wb') as f:
            f.write(data)
        print('%s from %s, options %s' % (path, name, ' '.join(args)))
        return

    findings = open(os.path.join(out_dir, 'findings.txt'), 'a', newline='\n')
    log = open(os.path.join(out_dir, 'log.txt'), 'a', newline='\n')
    crashes = open(os.path.join(out_dir, 'orig-crashes.txt'), 'a', newline='\n')
    deadline = time.time() + opts.minutes * 60
    counts = {'same': 0, 'finding': 0, 'orig-crash': 0}
    number = 0
    batch = 500
    with ThreadPoolExecutor(opts.workers) as pool:
        while time.time() < deadline:
            jobs = [(opts.orig, opts.port, sources, opts.seed, n, opts.built)
                    for n in range(number, number + batch)]
            number += batch
            for kind, d in pool.map(check, jobs):
                counts[kind] += 1
                if kind == 'orig-crash' and counts[kind] <= SAVED_MAX:
                    n, name, args, code, summary, data = d
                    with open(os.path.join(crashes_dir, '%d-%d.pcap' % (opts.seed, n)), 'wb') as f:
                        f.write(data)
                    crashes.write('seed %d case %d from %s [%s] exit %s %s\n'
                                  % (opts.seed, n, name, ' '.join(args), code, summary))
                    crashes.flush()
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
            if opts.quiet:
                line = 'cases %d findings %d' % (number, counts['finding'])
            print(line, flush=True)


if __name__ == '__main__':
    main()
