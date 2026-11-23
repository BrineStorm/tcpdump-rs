"""Writes tests/STRFTIME.txt, the output of strftime of glibc in the C
locale and the GMT zone for formats with every conversion, flag, width and
modifier. Runs on Linux, where the build of the original runs.

Each line is a format and its output for each time of the first line, split
by tabs. A backslash, a tab and a line end in the output are escaped.
"""

import ctypes
import os
import string
import sys

TIMES = [
    0,                  # 1970-01-01, a Thursday
    1234567890,         # 2009-02-13 23:31:30
    951825600 + 43200,  # 2000-02-29 12:00:00
    1609459200,         # 2021-01-01, in the last ISO week of 2020
    1735516800,         # 2024-12-30, in the first ISO week of 2025
    1672531200,         # 2023-01-01, a Sunday
    253402300799,       # 9999-12-31 23:59:59
    -1,                 # 1969-12-31 23:59:59
    -59011459200,       # 0100-01-01
    -62198755200,       # year -1
]

FLAGS = ['', '_', '-', '0', '^', '#', '5', '-5', '_12', '05']

EXTRAS = [
    '%', 'abc%', '%5', '%E', '%_', '%^', '%-5E', '%%%', 'x%Yy', '%#Z', '%^#p', '%#^p',
    '%^P', '%#P', '%^c', '%^#c', '%010c', '%-10c', '%_10F', '%010D', '%^10a', '%3z', '%-z',
    '%_6z', '%06s', '%-6s', '%_6s', '%^s', '%00005d', '%_0_5d', '%0_5d', '%-0d', '%E5Y',
    '%^Ec', '%_15Ex', '%#10b', '%Oy%OY', 'a%nb%tc\\',
]


class Tm(ctypes.Structure):
    _fields_ = [(name, ctypes.c_int) for name in
                ['sec', 'min', 'hour', 'mday', 'mon', 'year', 'wday', 'yday', 'isdst']]
    _fields_ += [('gmtoff', ctypes.c_long), ('zone', ctypes.c_char_p)]


def main():
    os.environ['TZ'] = 'GMT0'
    libc = ctypes.CDLL('libc.so.6')
    libc.tzset()
    libc.strftime.restype = ctypes.c_size_t
    tms = []
    for t in TIMES:
        tm = Tm()
        assert libc.gmtime_r(ctypes.byref(ctypes.c_long(t)), ctypes.byref(tm))
        tms.append(tm)

    formats = []
    for conversion in string.ascii_letters + '%+!':
        for modifier in ['', 'E', 'O']:
            for flag in FLAGS:
                formats.append(f'%{flag}{modifier}{conversion}')
    formats += EXTRAS

    buf = ctypes.create_string_buffer(4096)
    lines = ['\t'.join(['times'] + [str(t) for t in TIMES])]
    for fmt in formats:
        outputs = []
        for tm in tms:
            n = libc.strftime(buf, len(buf), fmt.encode(), ctypes.byref(tm))
            text = buf.raw[:n].decode('ascii')
            outputs.append(text.replace('\\', '\\\\').replace('\t', '\\t').replace('\n', '\\n'))
        lines.append('\t'.join([fmt] + outputs))
    path = os.path.join(os.path.dirname(sys.argv[0]), '..', 'tests', 'STRFTIME.txt')
    with open(path, 'w', encoding='ascii', newline='\n') as out:
        out.write('\n'.join(lines) + '\n')
    print(len(formats), 'formats written')


main()
