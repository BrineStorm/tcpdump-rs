"""Writes tests/FILTER_REJECTS.txt, tests/FILTER_APPLIES.txt and
tests/FILTER_FCODES.txt, the filter reject and apply tests and the tests of
BPF programs written by hand of libpcap master.

testprogs/TESTrun builds the lists of these tests with Perl code, so this
script runs that code with perl and prints the lists. It keeps the lines of
TESTrun up to the end of the BPF programs and leaves out the reading of the
options and of config.h and the helper modules. The skip functions of
TESTlib.pm and the check of the name databases are replaced by the same
answers as `skip_function` in tests/filter.rs, for Linux with glibc on
little-endian x86-64 with the name databases of TESTrun.

Run it from the root of the project. Perl comes with Git for Windows.
"""

import subprocess

TESTRUN = 'upstream-libpcap-master/testprogs/TESTrun'
OUT = {'reject': 'tests/FILTER_REJECTS.txt', 'apply': 'tests/FILTER_APPLIES.txt',
       'fcode': 'tests/FILTER_FCODES.txt'}
SCRIPT = 'target/tmp/filter_tests.pl'

# The answers of TESTlib.pm and of the file checks.
STUBS = r'''
no warnings 'redefine';
sub skip_os { my $name = shift; return $name eq 'linux' ? "is $name" : ''; }
sub skip_os_not { my $name = shift; return $name ne 'linux' ? "is not $name" : ''; }
sub skip_config_def1 { return ''; }
sub skip_config_not_def1 { my $s = shift; return $s eq 'HAVE_GLIBC' ? '' : "$s!=1"; }
*skip_unless_file_contains_lines = sub { return ''; };
'''

# Prints one line per test, the kind of the test first.
DUMP = r'''
binmode STDOUT;
sub dump_fields {
	my $kind = shift;
	my $t = shift;
	my @f;
	foreach my $key (@_) {
		my $v = defined $t->{$key} ? $t->{$key} : '';
		$v = join (',', @$v) if ref $v eq 'ARRAY';
		$v =~ s/\\/\\\\/g;
		$v =~ s/\t/\\t/g;
		$v =~ s/\n/\\n/g;
		push @f, $v;
	}
	$f[0] = $kind . '_' . $f[0];
	print join ("\t", $kind, @f), "\n";
}
dump_fields 'reject', $_, qw(name DLT netmask expr errstr savefile skip)
	foreach @filter_reject_tests;
dump_fields 'apply', $_, qw(name netmask expr savefile results skip)
	foreach @filter_apply_blocks;
foreach my $t (@fcode_tests) {
	my $data = cbpfsfdata_from_string $t->{program};
	my $count = unpack ('n', substr ($data, CBPFSF_HEADER_SIZE - 2));
	die "$t->{name}: bad count" if $count * 8 != length ($data) - CBPFSF_HEADER_SIZE;
	my $dump = exists ($t->{dump}) ? $t->{dump} :
		is_cbpfsfdata ($t->{program}) ? '' : $t->{program};
	my %f = %$t;
	$f{code} = unpack ('H*', substr ($data, CBPFSF_HEADER_SIZE));
	$f{valid} = defined $dump ? 1 : 0;
	if (defined $dump) {
		$dump =~ s/^\s+//gm;
		$f{dump} = normalise_expected_output bpf_strip_comments $dump;
	}
	dump_fields 'fcode', \%f, qw(name code valid dump savefile results skip);
}
exit 0;
'''

HEADER = {
    'reject': r"""# Filter reject tests of libpcap master, one per line with tabs between the
# label, the link-layer type, the netmask, the expression, the substring of the
# error, the savefile and the reason to skip. `\t`, `\n` and `\\` stand for a
# tab, a newline and a backslash. maint/filter_tests.py writes the file from
# testprogs/TESTrun.
""",
    'apply': r"""# Filter apply blocks of libpcap master, one per line with tabs between the
# label, the netmask, the expression, the savefile in tests/filter/, the
# filter results for the packets of the savefile with commas between them and
# the reason to skip. Every block is a test with the optimizer and a test
# without it. `\t`, `\n` and `\\` stand for a tab, a newline and a backslash.
# maint/filter_tests.py writes the file from testprogs/TESTrun.
""",
    'fcode': r"""# BPF programs of libpcap master written by hand, one per line with tabs
# between the label, the instructions as hex in the byte order of a
# cbpf-savefile, 1 if the program is valid, the output of bpf_dump for a valid
# program, the savefile in tests/filter/, the filter results for the packets
# of the savefile with commas between them and the reason to skip. Every line
# is a test of the validation and a test of the results, where the program
# runs without validation. An empty dump of a valid program is not checked.
# `\t`, `\n` and `\\` stand for a tab, a newline and a backslash.
# maint/filter_tests.py writes the file from testprogs/TESTrun.
""",
}


def main():
    lines = open(TESTRUN, encoding='utf-8', newline='').read().split('\n')
    start_options = next(i for i, l in enumerate(lines) if l.startswith('if (! GetOptions ('))
    end_options = next(i for i, l in enumerate(lines) if l.startswith("die 'ERROR: This script"))
    start_fcodes = next(i for i, l in enumerate(lines) if l.startswith('my @fcode_tests'))
    end_rejects = next(i for i, l in enumerate(lines) if i > start_fcodes and l == ');') + 1
    out = []
    for i, line in enumerate(lines[:end_rejects]):
        if line.startswith('require $FindBin::RealBin'):
            continue
        if i == start_options:
            out.append(STUBS)
        if start_options <= i <= end_options:
            continue
        out.append(line)
    out.append(DUMP)
    with open(SCRIPT, 'w', encoding='utf-8', newline='') as f:
        f.write('\n'.join(out))
    text = subprocess.run(['perl', SCRIPT], check=True, capture_output=True).stdout
    text = text.decode('utf-8').replace('\r\n', '\n')
    for kind, path in OUT.items():
        rows = [l.split('\t', 1) for l in text.split('\n') if l]
        rows = [rest for k, rest in rows if k == kind]
        with open(path, 'w', encoding='utf-8', newline='') as f:
            f.write(HEADER[kind] + ''.join(r + '\n' for r in rows))
        print(len(rows), kind, 'tests')


main()
