"""Writes tests/FILTER_REJECTS.txt, the filter reject tests of libpcap master.

testprogs/TESTrun builds the list of reject tests with Perl code, so this
script runs that code with perl and prints the list. It keeps the lines of
TESTrun up to the end of the reject tests and leaves out the reading of the
options and of config.h and the helper modules. The skip functions of
TESTlib.pm and the check of the name databases are replaced by the same
answers as `skip_function` in tests/filter.rs, for Linux with glibc on
little-endian x86-64 with the name databases of TESTrun.

Run it from the root of the project. Perl comes with Git for Windows.
"""

import subprocess

TESTRUN = 'upstream-libpcap-master/testprogs/TESTrun'
OUT = 'tests/FILTER_REJECTS.txt'
SCRIPT = 'target/tmp/filter_rejects.pl'

# The answers of TESTlib.pm and of the file checks.
STUBS = r'''
no warnings 'redefine';
sub skip_os { my $name = shift; return $name eq 'linux' ? "is $name" : ''; }
sub skip_os_not { my $name = shift; return $name ne 'linux' ? "is not $name" : ''; }
sub skip_config_def1 { return ''; }
sub skip_config_not_def1 { my $s = shift; return $s eq 'HAVE_GLIBC' ? '' : "$s!=1"; }
*skip_unless_file_contains_lines = sub { return ''; };
'''

DUMP = r'''
binmode STDOUT;
foreach my $t (@filter_reject_tests) {
	my @f;
	foreach my $key (qw(name DLT netmask expr errstr savefile skip)) {
		my $v = defined $t->{$key} ? $t->{$key} : '';
		$v =~ s/\\/\\\\/g;
		$v =~ s/\t/\\t/g;
		$v =~ s/\n/\\n/g;
		push @f, $v;
	}
	$f[0] = 'reject_' . $f[0];
	print join ("\t", @f), "\n";
}
exit 0;
'''

HEADER = """# Filter reject tests of libpcap master, one per line with tabs between the
# label, the link-layer type, the netmask, the expression, the substring of the
# error, the savefile and the reason to skip. `\\t`, `\\n` and `\\\\` stand for a
# tab, a newline and a backslash. maint/filter_rejects.py writes the file from
# testprogs/TESTrun.
"""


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
    with open(OUT, 'w', encoding='utf-8', newline='') as f:
        f.write(HEADER + text)
    print(text.count('\n'), 'reject tests')


main()
