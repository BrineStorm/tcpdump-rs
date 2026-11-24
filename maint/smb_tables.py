"""Prints the tables of smbutil.c or print-smb.c as Rust.

`smbutil` prints the error tables of smbutil.c, `print-smb` the tables of
the commands and frames of print-smb.c. The ids of the commands are the
numbers of smb.h. Tests of smbutil.rs and print_smb.rs compare the tables
with the sources again.

Run from the root of the project, for example
    python -I maint/smb_tables.py print-smb
"""

import re
import sys

# Line ends stay LF on Windows too.
sys.stdout.reconfigure(newline='\n')


def read(name):
    with open('upstream/' + name, encoding='utf-8') as f:
        return f.read()


TOKEN = re.compile(r'/\*.*?\*/|//[^\n]*|"(?:[^"\\]|\\.)*"|[A-Za-z0-9_\-]+|[{},]|\s+', re.S)


def initializer(source, name):
    """The rows of the array `name`, each a nested list of tokens. Strings
    keep their C text, and adjacent strings are joined."""
    start = re.search(re.escape(name) + r'\[[^\]]*\]\s*=\s*\{', source).end()
    stack = [[]]
    pos = start
    joined = False
    while stack:
        m = TOKEN.match(source, pos)
        token = m.group(0)
        pos = m.end()
        if token.startswith(('/*', '//')) or token.isspace():
            continue
        if token == ',':
            pass
        elif token == '{':
            stack.append([])
        elif token == '}':
            done = stack.pop()
            if stack:
                stack[-1].append(done)
        elif token.startswith('"') and joined:
            stack[-1][-1] = stack[-1][-1][:-1] + token[1:]
        else:
            stack[-1].append(token)
        joined = token.startswith('"')
    return done


def defines(source):
    ids = {m[0]: int(m[1], 0) for m in re.findall(r'#define\s+(\w+)\s+(0x[0-9A-Fa-f]+|\d+)', source)}
    # '\377' is a char constant, -1 where char is signed as on x86 Linux.
    # A command byte never matches it.
    assert "#define pSETDIR '\\377'" in source
    ids['pSETDIR'] = -1
    return ids


def text(token):
    return 'None' if token == 'NULL' else f'Some({token})'


def smbutil():
    source = read('smbutil.c')
    for table in ('dos_msgs', 'server_msgs', 'hard_msgs'):
        print(f'const {table.upper()}: &[ErrCode] = &[')
        for name, code, message in initializer(source, table):
            if name != 'NULL':
                print(f'    ({name}, {code}, {message}),')
        print('];')
    print('const ERR_CLASSES: &[ErrClass] = &[')
    for code, name, msgs in initializer(source, 'err_classes'):
        if name != 'NULL':
            msgs = 'None' if msgs == 'NULL' else f'Some({msgs.upper()})'
            print(f'    ({code}, {name}, {msgs}),')
    print('];')
    print('const NT_ERRORS: &[(u32, &str)] = &[')
    for code, name in initializer(source, 'nt_errors'):
        if name != 'NULL':
            print(f'    (0x{int(code, 16):08x}, {name}),')
    print('];')


HANDLERS = {
    'print_negprot': 'Negprot',
    'print_sesssetup': 'Sesssetup',
    'print_lockingandx': 'Lockingandx',
    'print_trans2': 'Trans2',
    'print_trans': 'Trans',
    'trans2_findfirst': 'Findfirst',
    'trans2_qfsinfo': 'Qfsinfo',
}


def fns(source, table, ids):
    print(f'const {table.upper()}: &[SmbFns] = &[')
    for row in initializer(source, table):
        if row[1] == 'NULL':
            continue
        number, name, flags, descript = row
        if not number.lstrip('-').isdigit():
            number = ids[number]
            number = f'0x{number:02x}' if number >= 0 else str(number)
        if descript == 'DEFDESCRIPT':
            descript = ['NULL'] * 5
        assert len(descript) == 5, row
        formats = ', '.join(text(f) for f in descript[:4])
        handler = 'None' if descript[4] == 'NULL' else f'Some(Handler::{HANDLERS[descript[4]]})'
        print(f'    SmbFns::new({number}, {name}, {flags}, [{formats}], {handler}),')
    print('];')


def print_smb():
    source = read('print-smb.c')
    ids = defines(read('smb.h'))
    fns(source, 'smb_fns', ids)
    fns(source, 'trans2_fns', ids)
    print('const NBF_STRINGS: [NbfStrings; 0x20] = [')
    for name, nonverbose, verbose in initializer(source, 'nbf_strings'):
        print(f'    ({text(name)}, {text(nonverbose)}, {text(verbose)}),')
    print('];')
    print('const OPCODE_STR: &[(u32, &str)] = &[')
    for code, name in initializer(source, 'opcode_str'):
        if name != 'NULL':
            print(f'    ({code}, {name}),')
    print('];')


{'smbutil': smbutil, 'print-smb': print_smb}[sys.argv[1]]()
