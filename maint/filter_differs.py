"""Writes tests/FILTER_DIFFERS.txt, the filter tests of libpcap master whose
expected programs or filter results differ from what the code of libpcap
1.10.7 gives, or that the code of libpcap 1.10.7 rejects.

Run `cargo test --test main filter` first. It writes the wrong programs into
target/tmp/filter-wrong.txt, the errors into target/tmp/filter-errors.txt,
the failed reject tests into target/tmp/filter-rejects.txt and the failed
apply tests into target/tmp/filter-applies.txt.
Every wrong program and every error other than a missing part of the port
needs a known difference of master, and the script stops on the first one
without it. The differences come from reading gencode.c, grammar.y,
nametoaddr.c and bpf_image.c of both versions.
"""

import re

HEADER = """# Filter tests of libpcap master whose expected programs or filter results
# differ from what the code of libpcap 1.10.7 gives. The tests run and must
# fail. Each line has the test with the number of the alias and the changes of
# master.
# maint/filter_differs.py writes the file.
#
# relation       comparisons of two values end with `jeq x`
# load-register  an index load frees its register before it takes a new one
# neg-constant   the negation of a constant gives the negated constant
# byteop-load    `byte N | V` and `byte N & V` load the byte first
# image          an instruction without an operand prints without padding
# host-linktype  a host or a network checks a narrower link-layer type once
#                for both addresses
# decnet-dst     a DECnet destination in a short header compares four bytes
# const-fold     `and` and `or` with a check that never or always matches
#                leave out the other check
# tran-load      an index into an IPv4 transport header checks only IPv4
# isis-pdu-mask  the IS-IS PDU type is compared under the mask 0x1f
# range-one      a port range of one port compares like a port
# port-any       a port without a protocol checks TCP, UDP and SCTP first and
#                the ports once
# arcnet-old     ARCnet checks only the system codes of RFC 1201 for IPv4 and ARP
# wlan-data      an 802.11 data frame is checked with one comparison under a mask
# field-neq      `!=` on an ATM or MTP3 field negates the comparison
# mtp3-load      the DPC and SLS fields of MTP3 are loaded with shorter loads
# slip-dir       the direction of SLIP compares the first byte with the codes
#                of both directions
# mpls-bos       the bottom-of-stack bit of an outer MPLS label is checked
#                with `jset`
# pppoes-sess    the PPPoE session number is loaded as a halfword
# protochain-ah  `protochain` skips an AH header by its length from the
#                current offset, and IPv4 has no extra `add #0`
# isis-hdlc      the IS-IS PDU type after a Cisco HDLC header is one byte
#                further
#
# The tests below fail because libpcap 1.10.7 rejects the filter.
#
# dsa-tag        filters on the DSA tags of Broadcom and Marvell
# bacnet         addresses and broadcast of BACnet MS/TP
# vxlan          the `vxlan` keyword
# wlan-ba        the 802.11 subtypes `ba` and `bar`
# ppi-wlan       802.11 types and directions after a PPI header
# eproto-names   the Ethernet protocols `lldp` and `slow`
# arith-const    a zero divisor and a long shift are found only in constants,
#                where 1.10.7 looks at the first load of the operand
# protochain-reg `protochain` without a protocol frees all its registers
# gateway        the `gateway` keyword, which 1.10.7 leaves out when it is
#                built with IPv6
# memregs        an expression uses fewer scratch registers
# jset-ones      the optimizer takes `jset #0xffffffff` as true for every
#                value of A, master takes it as A != 0
#
# The reject tests below fail because libpcap 1.10.7 gives another error or
# accepts the filter. The other error is one that the sources of 1.10.7 can
# print.
#
# message        master words the error in another way
# dlt-names      the names of link-layer types that 1.10.7 does not know
# new-check      master rejects values out of range, malformed DECnet
#                addresses and DECnet networks, which 1.10.7 accepts
"""

ORDER = ['relation', 'load-register', 'neg-constant', 'byteop-load', 'image',
         'host-linktype', 'decnet-dst', 'const-fold',
         'tran-load', 'isis-pdu-mask', 'range-one',
         'port-any', 'arcnet-old', 'wlan-data', 'field-neq', 'mtp3-load', 'slip-dir', 'mpls-bos', 'pppoes-sess',
         'protochain-ah', 'isis-hdlc',
         'dsa-tag', 'bacnet', 'vxlan', 'wlan-ba', 'ppi-wlan', 'eproto-names',
         'arith-const', 'protochain-reg', 'gateway', 'memregs', 'jset-ones',
         'message', 'dlt-names', 'new-check']

# The sources of libpcap 1.10.7 that print errors of filtertest.
SOURCES = ['gencode.c', 'grammar.y.in', 'scanner.l', 'nametoaddr.c', 'optimize.c',
           'savefile.c', 'sf-pcap.c', 'sf-pcapng.c', 'testprogs/filtertest.c']

# The checks of master that 1.10.7 lacks, by the expected error.
NEW_CHECKS = [r'greater than maximum', r"^invalid DECnet address '", r'^invalid 802\.11 direction$',
              r"^'decnet' is not a valid qualifier for 'net'$",
              r'^link-layer protocol filtering not implemented for DLT_']


# The text that a conversion of printf can give.
CONVERSIONS = {'d': '-?[0-9]+', 'i': '-?[0-9]+', 'u': '[0-9]+', 'x': '[0-9a-f]+',
               'X': '[0-9A-F]+', 'c': '.'}

# The reasons that change the loads, or the constants of the jumps, of a
# program. Any other reason keeps those of master.
LOAD_CHANGES = {'slip-dir', 'mtp3-load', 'pppoes-sess', 'decnet-dst', 'isis-pdu-mask',
                'protochain-ah', 'byteop-load'}
CONST_CHANGES = {'slip-dir', 'mtp3-load', 'decnet-dst', 'mpls-bos'}


def loads(lines):
    """The loads from the packet in the shape of a program."""
    return {line for line in lines if re.match(r'ld[bhx]* .*\[', line)}


def jump_constants(lines):
    """The constants that the jumps in the shape of a program compare."""
    return {m.group(1) for line in lines for m in [re.match(r'j\w+ #(0x[0-9a-f]+)', line)] if m}


def c_formats(root='upstream-libpcap'):
    """The string literals of the sources of libpcap 1.10.7 as regular
    expressions, with adjacent literals joined and a conversion matching any
    text."""
    literal = r'"(?:[^"\\\n]|\\.)*"'
    formats = []
    for name in SOURCES:
        text = open(root + '/' + name, encoding='utf-8', errors='replace', newline='').read()
        text = re.sub(r'/\*.*?\*/', ' ', text, flags=re.S)
        text = re.sub(r"'(?:\\.|[^'\\])'", ' ', text)
        for m in re.finditer(literal + r'(?:\s*(?:PRI[a-zA-Z0-9]+|' + literal + r'))*', text):
            parts = re.findall(literal + r'|PRI[a-zA-Z0-9]+', m.group(0))
            # A macro such as PRIu32 follows a literal that ends with `%`
            # and gives the letter of the conversion.
            value = ''.join(p[3] if p.startswith('PRI') else p[1:-1] for p in parts)
            value = value.replace('\\n', '\n').replace('\\"', '"').replace('\\\\', '\\')
            pattern = ''
            literal_text = False
            for piece in re.split(r'(%%|%[-#0-9.*]*(?:hh|h|ll|l|z|j)?[sdiuxXcp])', value):
                if piece == '%%':
                    pattern += '%'
                    literal_text = True
                elif piece.startswith('%'):
                    pattern += CONVERSIONS.get(piece[-1], '.*')
                else:
                    pattern += re.escape(piece)
                    literal_text = literal_text or bool(piece)
            # A format of conversions alone would match any message.
            if literal_text:
                formats.append((value, re.compile(pattern, re.S)))
    return formats


def dlt_names():
    """The names of link-layer types in pcap.c of libpcap 1.10.7."""
    text = open('upstream-libpcap/pcap.c', encoding='utf-8', newline='').read()
    return set(re.findall(r'DLT_CHOICE\((\w+),', text))


def reject_reason(label, expr, errstr, got, formats, dlts, master):
    """The reason why a reject test of master fails with libpcap 1.10.7."""
    if got == '<accepted>':
        return 'new-check' if any(re.search(c, errstr) for c in NEW_CHECKS) else None
    got = got.replace('\\n', '\n')
    m = re.fullmatch(r'invalid data link type (\w+)', got)
    if m:
        return 'dlt-names' if m.group(1) not in dlts else None
    reason = rejected_reason(label, expr, got)
    if reason:
        return reason
    # filtertest.c of master puts this before the error of a savefile.
    prefix = 'Failed opening: '
    if got.startswith(prefix) and errstr.startswith(prefix):
        got, errstr = got[len(prefix):], errstr[len(prefix):]
    ours = [value for value, f in formats if f.fullmatch(got)]
    if not ours:
        return None
    # Master no longer has the message at all.
    if not any(value in master for value in ours):
        return 'message'
    # The error of master must be one that 1.10.7 cannot print.
    # A quoted name or a number may come from a conversion.
    pattern = ''
    for piece in re.split(r"('[^']*'|0x[0-9a-fA-F]+|\d+)", errstr):
        if piece.startswith("'") and len(piece) > 1:
            pattern += "'(?:" + re.escape(piece[1:-1]) + "|%s)'"
        elif piece[:1].isdigit():
            pattern += '(?:' + re.escape(piece) + '|%[-#0-9.*]*[a-z]+)'
        else:
            pattern += re.escape(piece)
    if any(re.search(pattern, value) for value, _ in formats):
        return None
    return 'message'


def rejected_reason(label, expr, error):
    """The reason for an error of libpcap 1.10.7 on a filter of master."""
    if '_DSA_TAG_' in label:
        return 'dsa-tag'
    if '_BACNET_MS_TP' in label or label.startswith('apply_mstp_'):
        return 'bacnet'
    if re.search(r'\bvxlan\b', expr) and error.endswith('syntax error'):
        return 'vxlan'
    if (error.startswith('unknown 802.11 ')
            and re.search(r'\bsubtype ba(r)?$', expr)):
        return 'wlan-ba'
    if '_PPI' in label and re.search(r'only (on|with) 802.11', error):
        return 'ppi-wlan'
    if re.fullmatch(r"unknown ether proto '(lldp|slow)'", error):
        return 'eproto-names'
    if (error in ('division by zero', 'modulus by zero', 'shift by more than 31 bits')
            and re.search(r'([/%]|<<|>>) *\(', expr)):
        return 'arith-const'
    if (error == 'too many registers needed to evaluate expression'
            and re.search(r'^protochain \d+( and protochain \d+)+$', expr)):
        return 'protochain-reg'
    if error == "'gateway' not supported in this configuration":
        return 'gateway'
    if error == 'too many registers needed to evaluate expression':
        return 'memregs'
    if (error == 'expression rejects all packets'
            and re.search(r'& 0xFFFFFFFF == 0$', expr) and '_opt_' in label):
        return 'jset-ones'
    return None


def applied_reason(savefile, expr):
    """The reason for other filter results of libpcap 1.10.7 on a savefile.
    Each case comes from the programs of both versions for the savefile."""
    # gen_protochain of 1.10.7 misses the protocol after a second AH header.
    if savefile.startswith('AH-in-AH-') and re.fullmatch(r'protochain \d+', expr):
        return 'protochain-ah'
    if re.search(r'\b(h?sio|h?opc|h?dpc|h?sls|vpi|vci) *!=', expr):
        return 'field-neq'
    # The savefile has Cisco HDLC frames.
    if savefile == 'ISIS_p2p_adjacency.pcap':
        return 'isis-hdlc'
    # The direction byte of the savefile is neither code.
    if savefile == 'slip-bad-direction.pcap' and re.fullmatch(r'inbound|outbound', expr):
        return 'slip-dir'
    # 1.10.7 also takes the system codes of RFC 1051.
    if savefile.startswith('arcnet-rfc1051-') and re.fullmatch(r'ip|arp', expr):
        return 'arcnet-old'
    return None


def shape(prog, ours):
    """The program without register numbers and jump targets. In our program
    `sub x` with `jeq #0x0` becomes the `jeq x` of master."""
    lines = []
    for line in prog.strip('\n').split('\n'):
        line = re.sub(r'^\(\d+\) ', '', line).rstrip()
        line = re.sub(r'jt \d+\tjf \d+', 'J', line)
        line = re.sub(r'M\[\d+\]', 'M[]', line)
        lines.append(re.sub(r'\s+', ' ', line))
    if not ours:
        return lines
    out = []
    i = 0
    while i < len(lines):
        if lines[i] == 'sub x' and i + 1 < len(lines) and lines[i + 1].startswith('jeq #0x0 '):
            out.append('jeq x J')
            i += 2
        else:
            out.append(lines[i])
            i += 1
    return out


def reasons_of(key, expr, exp, got):
    reasons = set()
    if re.search(r'(sctp|tcp|udp|icmp|igmp|igrp|pim|vrrp|carp) *\[', expr):
        reasons.add('tran-load')
    if 'portrange' in expr and 'jge' in got and 'jge' not in exp:
        reasons.add('range-one')
    if re.search(r'\) sub +x$', got, re.M) and 'jeq      x' in exp:
        reasons.add('relation')
    if (re.search(r'\[x \+ \d+\]', got)
            and re.findall(r'M\[\d+\]', exp) != re.findall(r'M\[\d+\]', got)):
        reasons.add('load-register')
    if 'neg' in got and 'neg' not in exp:
        reasons.add('neg-constant')
    if key.startswith('accept_byte_or') or key.startswith('accept_byte_and'):
        reasons.add('byteop-load')
    if re.search(r'^\(\d+\) \S+ +$', got, re.M):
        reasons.add('image')
    if 'and      #0x1f\n' in exp and 'and      #0x1f\n' not in got:
        reasons.add('isis-pdu-mask')
    if 'and      #0xff07ffff' in exp and 'and      #0xff07ffff' not in got:
        reasons.add('decnet-dst')
    if ('ARCNET' in key and re.search(r'jeq +#0xf[01] ', got)
            and not re.search(r'jeq +#0xf[01] ', exp)):
        reasons.add('arcnet-old')
    if (re.search(r'and +#0xc\n\(\d+\) jeq +#0x8 ', exp)
            and re.search(r'jset +#0x4 ', got)):
        reasons.add('wlan-data')
    if re.search(r'\b(h?sio|h?opc|h?dpc|h?sls|vpi|vci) *!=', expr):
        reasons.add('field-neq')
    if re.search(r'\bh?(dpc|sls)\b', expr):
        reasons.add('mtp3-load')
    if key.startswith('accept_slip_') and re.fullmatch(r'inbound|outbound', expr):
        reasons.add('slip-dir')
    if (re.search(r'\bmpls\b.*\bmpls\b', expr) and 'jset     #0x1 ' in exp
            and 'jset     #0x1 ' not in got):
        reasons.add('mpls-bos')
    if re.search(r'\bpppoes +\d', expr) and 'and      #0xffff\n' in got:
        reasons.add('pppoes-sess')
    if 'protochain' in expr and 'txa' in got and 'txa' not in exp:
        reasons.add('protochain-ah')
    exp_lines, got_lines = shape(exp, False), shape(got, True)
    # The optimizer of 1.10.7 joins the checks in another order.
    if (re.search(r'\bport(range)?\b', expr) and not re.search(r'tcp|udp|sctp', expr)
            and (len(exp_lines) < len(got_lines)
                 or sorted(exp_lines) == sorted(got_lines))):
        reasons.add('port-any')
    # The optimizer of 1.10.7 leaves the load of such a check at the root.
    if (re.search(r'ld +#0x[01]\n\(\d+\) (jeq +#0x0 |ld)', got)
            and len(exp_lines) < len(got_lines)):
        reasons.add('const-fold')
    # Without other changes, the same checks with some of them repeated or
    # added.
    if (not reasons and len(got_lines) > len(exp_lines)
            and set(got_lines) >= set(exp_lines)):
        reasons.add('host-linktype')
    return reasons


def main():
    text = open('target/tmp/filter-wrong.txt', encoding='utf-8', newline='').read()
    entries = re.findall(
        r'^(accept_\S+) `(.*?)`\nexpected:\n(.*?)got:\n(.*?)\n(?=accept_|\Z)',
        text, re.S | re.M)
    marks = {}
    for label, expr, exp, got in entries:
        key = re.sub(r'_\d+$', '', label)
        reasons = reasons_of(key, expr, exp, got)
        assert reasons, f'no known difference for {label}'
        # Without the changes of the program, the programs must match.
        if reasons <= {'relation', 'load-register', 'image'}:
            assert shape(exp, False) == shape(got, True), f'other changes in {label}'
        # The negation swaps the returns.
        if reasons == {'field-neq'}:
            assert sorted(shape(exp, False)) == sorted(shape(got, True)), label
        # Our program must load the same fields and compare the same values
        # as master, unless a reason changes them.
        exp_lines, got_lines = shape(exp, False), shape(got, True)
        if not reasons & LOAD_CHANGES:
            assert loads(exp_lines) <= loads(got_lines), f'other loads in {label}'
        if not reasons & CONST_CHANGES:
            assert jump_constants(exp_lines) <= jump_constants(got_lines), f'other values in {label}'
        marks[label] = reasons
    errors = open('target/tmp/filter-errors.txt', encoding='utf-8', newline='').read()
    for line in errors.split('\n'):
        if not line:
            continue
        label, expr, error = line.split('\t', 2)
        if error.startswith('** Not implemented'):
            continue
        reason = rejected_reason(label, expr, error)
        assert reason, f'no known difference for {label}: {error}'
        marks.setdefault(label, set()).add(reason)
    formats, dlts = c_formats(), dlt_names()
    master = {value for value, _ in c_formats('upstream-libpcap-master')}
    rejects = open('target/tmp/filter-rejects.txt', encoding='utf-8', newline='').read()
    for line in rejects.split('\n'):
        if not line:
            continue
        label, _, expr, errstr, got = line.split('\t')
        reason = reject_reason(label, expr, errstr, got, formats, dlts, master)
        assert reason, f'no known difference for {label}: {errstr} | {got}'
        marks[label] = {reason}
    applies = open('target/tmp/filter-applies.txt', encoding='utf-8', newline='').read()
    for line in applies.split('\n'):
        if not line:
            continue
        label, savefile, expr, _, got = line.split('\t')
        if re.fullmatch(r'(-?\d+,)+', got):
            reason = applied_reason(savefile, expr)
        else:
            reason = rejected_reason(label, expr, got)
        assert reason, f'no known difference for {label}: {got}'
        marks[label] = {reason}
    # The dumps of the programs written by hand differ only in the padding.
    fcodes = open('target/tmp/filter-fcodes.txt', encoding='utf-8', newline='').read()
    for line in fcodes.split('\n'):
        if not line:
            continue
        label, got, exp = line.split('\t')
        unpadded = re.sub(r' +\\n', r'\\n', got)
        assert label.startswith('accept_') and unpadded == exp, f'no known difference for {label}'
        marks[label] = {'image'}
    with open('tests/FILTER_DIFFERS.txt', 'w', encoding='utf-8', newline='') as f:
        f.write(HEADER)
        for label in sorted(marks, key=alias_order):
            f.write(label + '\t' + ' '.join(r for r in ORDER if r in marks[label]) + '\n')
    print(len(marks), 'programs')


def alias_order(label):
    key, number = label.rsplit('_', 1)
    return (key, int(number)) if number.isdigit() else (label, -1)


main()
