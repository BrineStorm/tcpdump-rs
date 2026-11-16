"""Prints the struct tok tables of a C file and their constants as Rust.

Every table outside `#if 0` becomes `const NAME: &[(u32, &str)]`, and every
define a table names becomes a `const` before the tables. The value of a
define is evaluated like C, with `~` on 32 bits, and printed as a number or
as `1 << N`. Tables after --skip are left out, names after --const are
printed too, and headers after --context only give names to the values.
Masks of unassigned bits, such as `#define X_U (~(A | B))`, are found with
--masks. A test of the module compares every constant and table with the
sources again.

Run from the root of the project, for example
    python -I maint/tok_tables.py upstream/print-openflow-1.3.c --context upstream/openflow.h --masks
"""

import re
import sys

# Line ends stay LF on Windows too.
sys.stdout.reconfigure(newline='\n')


def option(name):
    """The words after --name up to the next option."""
    words = []
    if name in sys.argv:
        for word in sys.argv[sys.argv.index(name) + 1:]:
            if word.startswith('--'):
                break
            words.append(word)
    return words


def defines(source):
    """The object-like defines of a C source as name and value text, in order."""
    source = re.sub(r'\\\n', ' ', source)
    found = []
    for name, value in re.findall(r'^[ \t]*#[ \t]*define[ \t]+(\w+)([ \t].*)?$', source, re.M):
        value = re.sub(r'/\*.*?\*/', '', value or '').strip()
        if value:
            found.append((name, value))
    return found


def evaluate(text, values):
    """The value of a C expression, or None."""
    expression = re.sub(r'\b(0x[0-9a-fA-F]+|\d+)[uUlL]*\b', r'\1', text)
    names = set(re.findall(r'\b[A-Za-z_]\w*\b', expression))
    if not names <= values.keys() or re.search(r'[^\w\s()~|<+-]', expression):
        return None
    for name in sorted(names, key=len, reverse=True):
        expression = re.sub(rf'\b{name}\b', str(values[name]), expression)
    try:
        value = eval(expression, {'__builtins__': {}})
    except SyntaxError:
        return None
    return value & 0xffffffff if value < 0 else value


def rust_value(text, value):
    """The Rust form of a define: its own number, `1 << N`, or the value."""
    plain = re.fullmatch(r'(0x[0-9a-fA-F]+|\d+)[uU]?', text)
    if plain:
        return plain.group(1).lower()
    shift = re.fullmatch(r'\(\s*1[uU]?\s*<<\s*(\d+)\s*\)', text)
    if shift:
        return '1' if shift.group(1) == '0' else f'1 << {shift.group(1)}'
    if '~' in text or '|' in text:
        return f'0x{value:08x}'
    return str(value)


path = sys.argv[1]
with open(path, encoding='utf-8') as f:
    source = f.read()
values = {}
for header in option('--context'):
    with open(header, encoding='utf-8') as f:
        for name, text in defines(f.read()):
            value = evaluate(text, values)
            if value is not None:
                values[name] = value
texts = {}
for name, text in defines(source):
    value = evaluate(text, values)
    if value is not None:
        values[name] = value
        texts[name] = text
for header in option('--context'):
    with open(header, encoding='utf-8') as f:
        for name, text in defines(f.read()):
            texts.setdefault(name, text)

code = re.sub(r'^#if 0\b.*?^#endif.*?$', '', source, flags=re.S | re.M)
tables = re.findall(r'struct tok (\w+)\[\]\s*=\s*\{(.*?)\n\};', code, re.S)
skip = option('--skip')
tables = [(name, body) for name, body in tables if name not in skip]

def table_rows(name, body):
    """The rows of a table, with a key such as `X` or `1U << X`."""
    found = []
    for key, text in re.findall(r'\{\s*([^,{}"]+?)\s*,\s*"([^"]*)"\s*\}', body):
        shift = re.fullmatch(r'1[uU]?\s*<<\s*(\w+)', key)
        number = re.fullmatch(r'(0x[0-9a-fA-F]+|\d+)[uU]?', key)
        if number:
            found.append((number.group(1).lower(), None, text))
        elif shift:
            found.append((f'1 << {shift.group(1)}', shift.group(1), text))
        elif re.fullmatch(r'\w+', key):
            found.append((key, key, text))
        else:
            sys.exit(f'{name}: unknown key {key}')
    # Every row with a name has to be read.
    named = body.count('"') // 2
    if len(found) != named:
        sys.exit(f'{name}: {named} rows, {len(found)} read')
    return found


rows = {name: table_rows(name, body) for name, body in tables}

wanted = option('--const')
for _, table in rows.items():
    wanted += [constant for _, constant, _ in table if constant]
masks = []
if '--masks' in sys.argv:
    masks = [name for name, text in defines(code) if name.endswith('_U') and text.startswith('(~')]
names = [name for name in values if name in wanted]
for name in names + masks:
    kind = 'u64' if values[name] > 0xffffffff else 'u32'
    if name in masks:
        print(f'/// The bits that {path[len("upstream/"):]} leaves unassigned.')
    print(f'const {name}: {kind} = {rust_value(texts[name], values[name])};')
for name, table in rows.items():
    print()
    print(f'/// {path[len("upstream/"):]}, {name}.')
    print(f'const {name.upper()}: &[(u32, &str)] = &[')
    for key, _, text in table:
        print(f'    ({key}, "{text}"),')
    print('];')
