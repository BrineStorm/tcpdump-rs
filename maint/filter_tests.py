"""Writes tests/FILTER_REJECTS.txt and tests/FILTER_APPLIES.txt, the filter
reject and apply tests of libpcap master.

testprogs/TESTrun builds the lists of these tests with Perl code, so this
script runs that code with perl and prints the lists. It keeps the lines of
TESTrun up to the end of the reject tests and leaves out the reading of the
options and of config.h and the helper modules. The skip functions of
TESTlib.pm and the check of the name databases are replaced by the same
answers as `skip_function` in tests/filter.rs, for Linux with glibc on
little-endian x86-64 with the name databases of TESTrun.

Run it from the root of the project. Perl comes with Git for Windows.
"""

import subprocess

TESTRUN = 'upstream-libpcap-master/testprogs/TESTrun'
OUT = {'reject': 'tests/FILTER_REJECTS.txt', 'apply': 'tests/FILTER_APPLIES.txt'}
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
}


def main():
    lines = open(TESTRUN, encoding='utf-8', newline='').read().split('\n')
    start_options = next(i for i, l in enumerate(lines) if l.startswith('if (! GetOptions ('))
    end_options = next(i for i, l in enumerate(lines) if l.startswith("die 'ERROR: This script"))
    end_rejects = next(i for i, l in enumerate(lines) if l.startswith('my @translate_accept_blocks'))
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
