"""Links the CVEs named in the CHANGES file or the commits of the original
to its tests.

Usage, from the root of the project:
    git clone --bare --filter=blob:none https://github.com/the-tcpdump-group/tcpdump \\
        target/upstream-full.git
    python -I maint/cve_corpus.py > tests/CVE.txt

A CVE is linked to a test when a commit names the CVE in its message and adds
or renames the capture file or the expected output of that test, or changes
it with the CVE named in the subject, or when a comment of TESTLIST names
the CVE just before the test. Commits of every branch count, since the
fixes of 4.9.3 went to their own branch first. Captures of this project
for CVEs whose fixes came without a test are named with their folder, such
as cve/ppp-hdlc, and the unit tests of tcpdump.rs with unit/. The output has a line per CVE of CHANGES or of a commit
message, the CVE first, then its tests, or a dash when it has none.
"""
import collections
import os
import re
import subprocess
import sys

sys.stdout.reconfigure(newline='\n')
REPO = os.path.join('target', 'upstream-full.git')
CVE = re.compile(r'CVE-\d{4}-\d{4,}')

# CHANGES also names CVEs by number alone after the first of a year, as in
# "CVE-2015-2153, 2154, 2155".
LISTED = re.compile(r'CVE-(\d{4})-(\d{4,})((?:,\s*\d{4,})*)')


def cves_in(text):
    found = set()
    for year, first, more in LISTED.findall(text.upper()):
        found |= {'CVE-%s-%s' % (year, n) for n in [first] + re.findall(r'\d+', more)}
    return found


changes = open(os.path.join('upstream', 'CHANGES'), encoding='utf-8').read()
cves = cves_in(changes)

# TESTLIST: name, input, output, options. A file can feed several tests.
# A comment that names a CVE, such as "# cve-2015-2153 -- fuzz testing on TCP
# printer", is about the test on the next line.
by_file = collections.defaultdict(set)
commented = collections.defaultdict(set)
comment_cves = set()
for line in open(os.path.join('upstream', 'tests', 'TESTLIST'), encoding='utf-8'):
    if line.startswith('#'):
        comment_cves = set(CVE.findall(line.upper()))
        continue
    fields = line.split()
    if len(fields) < 3:
        continue
    by_file[fields[1]].add(fields[0])
    by_file[fields[2]].add(fields[0])
    for cve in comment_cves:
        commented[cve].add(fields[0])
    comment_cves = set()

# The *.tests files hold Perl hashes with a name, an input and an output.
FIELD = re.compile(r"\b(name|input|output)\s*=>\s*'([^']*)'")
for entry in sorted(os.listdir(os.path.join('upstream', 'tests'))):
    if not entry.endswith('.tests'):
        continue
    text = open(os.path.join('upstream', 'tests', entry), encoding='utf-8').read()
    for block in text.split('{')[1:]:
        fields = dict(FIELD.findall(block.split('}')[0]))
        if 'name' in fields:
            for key in ('input', 'output'):
                if key in fields:
                    by_file[fields[key]].add(fields['name'])

def git(*args):
    return subprocess.run(['git', '-C', REPO, *args], capture_output=True, text=True,
                          encoding='utf-8', errors='replace', check=True).stdout


# Files renamed later, such as bgp_mvpn_6_and_7.pcap, keep their tests.
renamed = {}
for line in git('log', '--all', '--diff-filter=R', '--name-status', '--format=').splitlines():
    fields = line.split('\t')
    if len(fields) == 3 and fields[1].startswith('tests/'):
        renamed[fields[1]] = fields[2]


def tests_of(path):
    seen = set()
    while path in renamed and path not in seen:
        seen.add(path)
        path = renamed[path]
    return by_file.get(path[len('tests/'):], set()) if path.startswith('tests/') else set()


# Fixes whose message does not name the CVE, or whose test came in a later
# commit. The commit of the fix and of the test follow each CVE.
MANUAL = {
    # 28f61002, test in 2391d537 "AoE: Add a test for the previous fix".
    'CVE-2017-16808': {'aoe-oobr-1'},
    # 0b661e0a "(for 4.9.3) LMP: Add some missing bounds checks".
    'CVE-2019-15166': {'lmp-lmp_print_data_link_subobjs-oobr', 'lmpv1_busyloop'},
    # a152aebf "(for 4.9.3) VRRP: Add a missing bounds check", test in f29e996d.
    'CVE-2019-15167': {'vrrp-vrrp_print-oobr-2'},
    # 1af0defd "Do bounds checking when unescaping PPP." and b9811ef5 "ppp:
    # use the buffer stack for the de-escaping buffer." Captures of
    # maint/cve_pcaps.py.
    'CVE-2014-9140': {'cve/ppp-hdlc', 'cve/ppp-hdlc-v'},
    'CVE-2024-2397': {'cve/ppp-hdlc', 'cve/ppp-hdlc-v'},
    # 756d0a13 "BGP: prevent stack exhaustion". A capture of maint/cve_pcaps.py.
    'CVE-2018-16300': {'cve/bgp-attr-set-v'},
    # CHANGES names it for SMB. 9183b5cd adds the captures of the same
    # reporter, which the fix of 4.9.3 handles, and smb.tests lists them.
    'CVE-2018-10105': {'smb_data_print-oobr', 'smb_data_print-segv'},
    # 5caf4211 "smbutil.c: Fix the strftime buffer size". The random times of
    # maint/smb_pcaps.py include years of five digits.
    'CVE-2023-1801': {'smb/tcp445-vvv'},
    # 3cb7e038 "AH: Add a bounds check". A capture of maint/cve_pcaps.py.
    'CVE-2016-7922': {'cve/ah', 'cve/ah-v'},
    # 5a8f78fe "ZeroMQ: fix an infinite loop". A capture of maint/cve_pcaps.py.
    'CVE-2016-7938': {'cve/zmtp1-Tzmtp1', 'cve/zmtp1-v-Tzmtp1'},
    # d07e352f "Clean up relative time stamp printing". A capture of
    # maint/cve_pcaps.py.
    'CVE-2016-7993': {'cve/dns-ttl-vvv'},
    # 909fb307 "ISOCLNS: Add two bounds checks". A capture of maint/cve_pcaps.py.
    'CVE-2017-5202': {'cve/clnp', 'cve/clnp-v'},
    # 496be873 "BOOTP: Add a bounds check". A capture of maint/cve_pcaps.py.
    'CVE-2017-5203': {'cve/bootp', 'cve/bootp-v'},
    # 0db4dcaf "pass correct caplen value to ether_print()". A capture of
    # maint/cve_pcaps.py.
    'CVE-2017-5342': {'cve/tunnels', 'cve/tunnels-v'},
    # 7ade781c "Fix -V to fail invalid input safely".
    'CVE-2018-14879': {'unit/the_list_of_v_gives_one_name_a_line'},
    # faf8fb70, as ad7c25bc says, about the file of -F.
    'CVE-2018-16301': {'unit/a_filter_file_over_two_gibibytes_is_refused'},
    # 96480ab9 "(for 4.9.3) SMB: Add two missing bounds checks", tests in
    # 4bfd71ee.
    'CVE-2018-16451': {'smb_print_trans-oobr1', 'smb_print_trans-oobr2'},
    # 42857bd6 "SMB: prevent stack exhaustion". A capture of maint/smb_pcaps.py.
    'CVE-2018-16452': {'smb/lists-vvv'},
}

linked = collections.defaultdict(set, {cve: set(t) for cve, t in MANUAL.items()})
for cve, tests in commented.items():
    linked[cve] |= tests
# A commit that names the CVE in its subject is the fix, and every test whose
# files it adds or changes counts. A commit that names it only in its body,
# such as one that changes many expected outputs, counts with the tests it
# adds whose names contain the number of the CVE.
log = git('log', '--all', '-i', '--grep=CVE-', '--diff-filter=AMR', '--name-status',
          '--format=%x00%B%x01')
for entry in log.split('\0')[1:]:
    message, _, files = entry.partition('\x01')
    subject = message.split('\n', 1)[0].upper()
    tests = set()
    for line in files.splitlines():
        status, *paths = line.split('\t')
        if status == 'M' and not CVE.search(subject):
            continue
        if paths:
            tests |= tests_of(paths[-1])
    fix = CVE.search(subject)
    named = cves_in(message)
    cves |= named
    for cve in named:
        number = cve[len('CVE-'):]
        linked[cve] |= {t for t in tests if fix or number in t.replace('cve', '')}

for cve in sorted(cves, key=lambda c: tuple(map(int, c[4:].split('-')))):
    tests = sorted(linked.get(cve, ()))
    print(cve, ' '.join(tests) if tests else '-')
