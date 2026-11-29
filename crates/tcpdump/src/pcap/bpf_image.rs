// Copyright (c) 1990, 1991, 1992, 1994, 1995, 1996
//	The Regents of the University of California.  All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that: (1) source code distributions
// retain the above copyright notice and this paragraph in its entirety, (2)
// distributions including binary code include the above copyright notice and
// this paragraph in its entirety in the documentation or other materials
// provided with the distribution, and (3) all advertising materials mentioning
// features or use of this software display the following acknowledgement:
// ``This product includes software developed by the University of California,
// Lawrence Berkeley Laboratory and its contributors.'' Neither the name of
// the University nor the names of its contributors may be used to endorse
// or promote products derived from this software without specific prior
// written permission.
// THIS SOFTWARE IS PROVIDED ``AS IS'' AND WITHOUT ANY EXPRESS OR IMPLIED
// WARRANTIES, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE.

//! The text of a BPF instruction, after bpf_image.c of libpcap.

use super::bpf::*;

/// The names of the special loads of Linux, by their offset from
/// `SKF_AD_OFF`. The offsets come from linux/filter.h. bpf_image.c, offsets.
const OFFSETS: [(u32, &str); 16] = [
    (0, "proto"),
    (4, "type"),
    (8, "ifidx"),
    (12, "nla"),
    (16, "nlan"),
    (20, "mark"),
    (24, "queue"),
    (28, "hatype"),
    (32, "rxhash"),
    (36, "cpu"),
    (40, "xor_x"),
    (44, "vlan_tci"),
    (48, "vlanp"),
    (52, "poff"),
    (56, "random"),
    (60, "vlan_tpid"),
];

/// How an instruction shows its operand. The numbers in decimal are
/// signed, as `%d` prints them.
#[derive(Clone, Copy)]
enum Operand {
    Text(&'static str),
    Decimal,
    Hex,
    Absolute,
    Indexed,
    HeaderLength,
    Memory,
    JumpTarget,
}

use Operand::*;

/// The name and the operand of every known code. bpf_image.c, bpf_image.
const CODES: [(u16, &str, Operand); 49] = [
    (BPF_RET | BPF_K, "ret", Decimal),
    (BPF_RET | BPF_A, "ret", Text("")),
    (BPF_LD | BPF_W | BPF_ABS, "ld", Absolute),
    (BPF_LD | BPF_H | BPF_ABS, "ldh", Absolute),
    (BPF_LD | BPF_B | BPF_ABS, "ldb", Absolute),
    (BPF_LD | BPF_W | BPF_LEN, "ld", Text("#pktlen")),
    (BPF_LDX | BPF_W | BPF_LEN, "ldx", Text("#pktlen")),
    (BPF_LD | BPF_W | BPF_IND, "ld", Indexed),
    (BPF_LD | BPF_H | BPF_IND, "ldh", Indexed),
    (BPF_LD | BPF_B | BPF_IND, "ldb", Indexed),
    (BPF_LD | BPF_IMM, "ld", Hex),
    (BPF_LDX | BPF_IMM, "ldx", Hex),
    (BPF_LDX | BPF_MSH | BPF_B, "ldxb", HeaderLength),
    (BPF_LD | BPF_MEM, "ld", Memory),
    (BPF_LDX | BPF_MEM, "ldx", Memory),
    (BPF_ST, "st", Memory),
    (BPF_STX, "stx", Memory),
    (BPF_JMP | BPF_JA, "ja", JumpTarget),
    (BPF_JMP | BPF_JGT | BPF_K, "jgt", Hex),
    (BPF_JMP | BPF_JGE | BPF_K, "jge", Hex),
    (BPF_JMP | BPF_JEQ | BPF_K, "jeq", Hex),
    (BPF_JMP | BPF_JSET | BPF_K, "jset", Hex),
    (BPF_JMP | BPF_JGT | BPF_X, "jgt", Text("x")),
    (BPF_JMP | BPF_JGE | BPF_X, "jge", Text("x")),
    (BPF_JMP | BPF_JEQ | BPF_X, "jeq", Text("x")),
    (BPF_JMP | BPF_JSET | BPF_X, "jset", Text("x")),
    (BPF_ALU | BPF_ADD | BPF_X, "add", Text("x")),
    (BPF_ALU | BPF_SUB | BPF_X, "sub", Text("x")),
    (BPF_ALU | BPF_MUL | BPF_X, "mul", Text("x")),
    (BPF_ALU | BPF_DIV | BPF_X, "div", Text("x")),
    (BPF_ALU | BPF_MOD | BPF_X, "mod", Text("x")),
    (BPF_ALU | BPF_AND | BPF_X, "and", Text("x")),
    (BPF_ALU | BPF_OR | BPF_X, "or", Text("x")),
    (BPF_ALU | BPF_XOR | BPF_X, "xor", Text("x")),
    (BPF_ALU | BPF_LSH | BPF_X, "lsh", Text("x")),
    (BPF_ALU | BPF_RSH | BPF_X, "rsh", Text("x")),
    (BPF_ALU | BPF_ADD | BPF_K, "add", Decimal),
    (BPF_ALU | BPF_SUB | BPF_K, "sub", Decimal),
    (BPF_ALU | BPF_MUL | BPF_K, "mul", Decimal),
    (BPF_ALU | BPF_DIV | BPF_K, "div", Decimal),
    (BPF_ALU | BPF_MOD | BPF_K, "mod", Decimal),
    (BPF_ALU | BPF_AND | BPF_K, "and", Hex),
    (BPF_ALU | BPF_OR | BPF_K, "or", Hex),
    (BPF_ALU | BPF_XOR | BPF_K, "xor", Hex),
    (BPF_ALU | BPF_LSH | BPF_K, "lsh", Decimal),
    (BPF_ALU | BPF_RSH | BPF_K, "rsh", Decimal),
    (BPF_ALU | BPF_NEG, "neg", Text("")),
    (BPF_MISC | BPF_TAX, "tax", Text("")),
    (BPF_MISC | BPF_TXA, "txa", Text("")),
];

/// The operand of an absolute load, by name for a special load of Linux.
/// bpf_image.c, bpf_print_abs_load_operand.
fn absolute(k: u32) -> String {
    let special = k.checked_sub(SKF_AD_OFF).filter(|&off| off < SKF_AD_MAX);
    match special.and_then(|off| OFFSETS.iter().find(|&&(at, _)| at == off)) {
        Some((_, name)) => format!("[{name}]"),
        None => format!("[{}]", k as i32),
    }
}

/// The text of instruction `n` of a program, as `-d` prints it.
/// bpf_image.c, bpf_image.
pub fn bpf_image(p: &BpfInsn, n: i32) -> String {
    let k = p.k;
    let (op, operand) = match CODES.iter().find(|&&(code, _, _)| code == p.code) {
        Some(&(_, op, operand)) => (
            op,
            match operand {
                Text(text) => text.to_string(),
                Decimal => format!("#{}", k as i32),
                Hex => format!("#0x{k:x}"),
                Absolute => absolute(k),
                Indexed => format!("[x + {}]", k as i32),
                HeaderLength => format!("4*([{}]&0xf)", k as i32),
                Memory => format!("M[{}]", k as i32),
                // The sum is unsigned in the original.
                JumpTarget => format!("{}", (n as u32).wrapping_add(1).wrapping_add(k) as i32),
            },
        ),
        None => ("unimp", format!("0x{:x}", p.code)),
    };
    if bpf_class(p.code) == BPF_JMP && bpf_op(p.code) != BPF_JA {
        let jt = n.wrapping_add(1).wrapping_add(i32::from(p.jt));
        let jf = n.wrapping_add(1).wrapping_add(i32::from(p.jf));
        format!("({n:03}) {op:<8} {operand:<16} jt {jt}\tjf {jf}")
    } else if operand.is_empty() {
        // libpcap 1.11 prints an instruction without an operand unpadded.
        format!("({n:03}) {op}")
    } else {
        format!("({n:03}) {op:<8} {operand}")
    }
}

#[cfg(test)]
mod tests {
    use super::super::bpf::NAMES;
    use super::*;
    use std::path::Path;

    fn image(code: u16, k: u32, n: i32) -> String {
        bpf_image(&BpfInsn::stmt(code, k), n)
    }

    #[test]
    fn instructions_read_like_in_the_original() {
        assert_eq!(
            image(BPF_LD | BPF_H | BPF_ABS, 12, 0),
            "(000) ldh      [12]"
        );
        assert_eq!(
            bpf_image(&BpfInsn::jump(BPF_JMP | BPF_JEQ | BPF_K, 0x800, 0, 1), 1),
            "(001) jeq      #0x800           jt 2\tjf 3"
        );
        assert_eq!(image(BPF_RET | BPF_K, 262_144, 2), "(002) ret      #262144");
        assert_eq!(image(BPF_RET | BPF_A, 0, 3), "(003) ret");
        // The decimal numbers are signed.
        assert_eq!(
            image(BPF_ALU | BPF_ADD | BPF_K, u32::MAX, 4),
            "(004) add      #-1"
        );
        assert_eq!(
            image(BPF_LD | BPF_IMM, u32::MAX, 5),
            "(005) ld       #0xffffffff"
        );
        assert_eq!(
            image(BPF_LD | BPF_B | BPF_IND, 14, 6),
            "(006) ldb      [x + 14]"
        );
        assert_eq!(
            image(BPF_LDX | BPF_MSH | BPF_B, 14, 7),
            "(007) ldxb     4*([14]&0xf)"
        );
        assert_eq!(image(BPF_ST, 3, 8), "(008) st       M[3]");
        assert_eq!(
            image(BPF_LDX | BPF_W | BPF_LEN, 0, 9),
            "(009) ldx      #pktlen"
        );
        assert_eq!(image(BPF_MISC | BPF_TAX, 0, 10), "(010) tax");
        // ja shows its target, which may be behind it.
        assert_eq!(image(BPF_JMP | BPF_JA, 3, 11), "(011) ja       15");
        assert_eq!(
            image(BPF_JMP | BPF_JA, (-3i32) as u32, 11),
            "(011) ja       9"
        );
        assert_eq!(
            bpf_image(&BpfInsn::jump(BPF_JMP | BPF_JGT | BPF_X, 0, 255, 0), 1000),
            "(1000) jgt      x                jt 1256\tjf 1001"
        );
        assert_eq!(image(0x18, 7, 0), "(000) unimp    0x18");
        // An unknown jump has the branches of a conditional one.
        assert_eq!(
            image(BPF_JMP | 0x50, 0, 0),
            "(000) unimp    0x55             jt 1\tjf 1"
        );
    }

    #[test]
    fn special_loads_of_linux_have_names() {
        let vlanp = SKF_AD_OFF + SKF_AD_VLAN_TAG_PRESENT;
        assert_eq!(
            image(BPF_LD | BPF_B | BPF_ABS, vlanp, 0),
            "(000) ldb      [vlanp]"
        );
        let tci = SKF_AD_OFF + SKF_AD_VLAN_TAG;
        assert_eq!(
            image(BPF_LD | BPF_H | BPF_ABS, tci, 0),
            "(000) ldh      [vlan_tci]"
        );
        assert_eq!(
            image(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF, 0),
            "(000) ld       [proto]"
        );
        // Offsets without a name and past the last one show the number.
        assert_eq!(
            image(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF + 2, 0),
            "(000) ld       [-4094]"
        );
        assert_eq!(
            image(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF + SKF_AD_MAX, 0),
            "(000) ld       [-4032]"
        );
    }

    /// Compares the names with the table of bpf_image.c and the codes with
    /// its cases.
    #[test]
    fn names_match_the_sources_of_libpcap() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let source = std::fs::read_to_string(root.join("upstream-libpcap-1.11.1/bpf_image.c"))
            .expect("bpf_image.c");
        let names: Vec<&str> = source
            .lines()
            .filter(|line| line.trim_start().starts_with("[SKF_AD_"))
            .filter_map(|line| line.split('"').nth(1))
            .collect();
        let ours: Vec<&str> = OFFSETS.iter().map(|&(_, name)| name).collect();
        assert_eq!(names, ours);
        // Each case names its code and is followed by the op.
        let mut cases = Vec::new();
        let mut lines = source.lines().map(str::trim);
        while let Some(line) = lines.next() {
            if let Some(code) = line.strip_prefix("case ").and_then(|c| c.strip_suffix(':')) {
                let op = lines
                    .next()
                    .and_then(|l| l.split('"').nth(1))
                    .expect("an op");
                cases.push((code.to_string(), op.to_string()));
            }
        }
        assert_eq!(cases.len(), CODES.len());
        for ((code, op), &(value, name, _)) in cases.iter().zip(&CODES) {
            assert_eq!(op, name, "{code}");
            assert_eq!(code_value(code), value, "{code}");
        }
    }

    /// The value of a code like `BPF_LD|BPF_W|BPF_ABS`.
    fn code_value(code: &str) -> u16 {
        code.split('|')
            .map(|name| {
                let found = NAMES.iter().find(|&&(known, _)| known == name);
                found.expect("a known name").1
            })
            .fold(0, |code, part| code | part)
    }
}
