// Copyright (c) 1990, 1991, 1992, 1993, 1994, 1995, 1996, 1997
//	The Regents of the University of California.  All rights reserved.
//
// This code is derived from the Stanford/CMU enet packet filter,
// (net/enet.c) distributed as part of 4.3BSD, and code contributed
// to Berkeley by Steven McCanne and Van Jacobson both of Lawrence
// Berkeley Laboratory.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions
// are met:
// 1. Redistributions of source code must retain the above copyright
//    notice, this list of conditions and the following disclaimer.
// 2. Redistributions in binary form must reproduce the above copyright
//    notice, this list of conditions and the following disclaimer in the
//    documentation and/or other materials provided with the distribution.
// 3. Neither the name of the University nor the names of its contributors
//    may be used to endorse or promote products derived from this software
//    without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
// ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
// ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
// FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
// OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
// HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
// LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
// OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
// SUCH DAMAGE.
//
//      @(#)bpf.h       7.1 (Berkeley) 5/7/91

//! BPF instructions, after pcap/bpf.h of libpcap and linux/filter.h.

/// `struct bpf_insn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BpfInsn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

impl BpfInsn {
    /// `BPF_STMT`.
    pub const fn stmt(code: u16, k: u32) -> BpfInsn {
        BpfInsn {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    /// `BPF_JUMP`.
    pub const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> BpfInsn {
        BpfInsn { code, jt, jf, k }
    }
}

// Instruction classes.
pub const fn bpf_class(code: u16) -> u16 {
    code & 0x07
}
pub const BPF_LD: u16 = 0x00;
pub const BPF_LDX: u16 = 0x01;
pub const BPF_ST: u16 = 0x02;
pub const BPF_STX: u16 = 0x03;
pub const BPF_ALU: u16 = 0x04;
pub const BPF_JMP: u16 = 0x05;
pub const BPF_RET: u16 = 0x06;
pub const BPF_MISC: u16 = 0x07;

// The fields of ld and ldx.
pub const fn bpf_size(code: u16) -> u16 {
    code & 0x18
}
pub const BPF_W: u16 = 0x00;
pub const BPF_H: u16 = 0x08;
pub const BPF_B: u16 = 0x10;
pub const fn bpf_mode(code: u16) -> u16 {
    code & 0xe0
}
pub const BPF_IMM: u16 = 0x00;
pub const BPF_ABS: u16 = 0x20;
pub const BPF_IND: u16 = 0x40;
pub const BPF_MEM: u16 = 0x60;
pub const BPF_LEN: u16 = 0x80;
pub const BPF_MSH: u16 = 0xa0;

// The fields of alu and jmp.
pub const fn bpf_op(code: u16) -> u16 {
    code & 0xf0
}
pub const BPF_ADD: u16 = 0x00;
pub const BPF_SUB: u16 = 0x10;
pub const BPF_MUL: u16 = 0x20;
pub const BPF_DIV: u16 = 0x30;
pub const BPF_OR: u16 = 0x40;
pub const BPF_AND: u16 = 0x50;
pub const BPF_LSH: u16 = 0x60;
pub const BPF_RSH: u16 = 0x70;
pub const BPF_NEG: u16 = 0x80;
pub const BPF_MOD: u16 = 0x90;
pub const BPF_XOR: u16 = 0xa0;

pub const BPF_JA: u16 = 0x00;
pub const BPF_JEQ: u16 = 0x10;
pub const BPF_JGT: u16 = 0x20;
pub const BPF_JGE: u16 = 0x30;
pub const BPF_JSET: u16 = 0x40;
pub const fn bpf_src(code: u16) -> u16 {
    code & 0x08
}
pub const BPF_K: u16 = 0x00;
pub const BPF_X: u16 = 0x08;

// The fields of ret.
pub const fn bpf_rval(code: u16) -> u16 {
    code & 0x18
}
pub const BPF_A: u16 = 0x10;

// The fields of misc.
pub const fn bpf_miscop(code: u16) -> u16 {
    code & 0xf8
}
pub const BPF_TAX: u16 = 0x00;
pub const BPF_TXA: u16 = 0x80;

/// The number of scratch memory words.
pub const BPF_MEMWORDS: u32 = 16;

/// The offset of the special loads of Linux, `SKF_AD_OFF` in
/// linux/filter.h. The expected output of the tests comes from a build on
/// Linux, where libpcap knows them.
pub const SKF_AD_OFF: u32 = 0xffff_f000;
pub const SKF_AD_PKTTYPE: u32 = 4;
pub const SKF_AD_IFINDEX: u32 = 8;
pub const SKF_AD_VLAN_TAG: u32 = 44;
pub const SKF_AD_VLAN_TAG_PRESENT: u32 = 48;
pub const SKF_AD_MAX: u32 = 64;

/// The names of the values, for the tests that read the sources of
/// libpcap.
#[cfg(test)]
pub(super) const NAMES: [(&str, u16); 38] = [
    ("BPF_LD", BPF_LD),
    ("BPF_LDX", BPF_LDX),
    ("BPF_ST", BPF_ST),
    ("BPF_STX", BPF_STX),
    ("BPF_ALU", BPF_ALU),
    ("BPF_JMP", BPF_JMP),
    ("BPF_RET", BPF_RET),
    ("BPF_MISC", BPF_MISC),
    ("BPF_W", BPF_W),
    ("BPF_H", BPF_H),
    ("BPF_B", BPF_B),
    ("BPF_IMM", BPF_IMM),
    ("BPF_ABS", BPF_ABS),
    ("BPF_IND", BPF_IND),
    ("BPF_MEM", BPF_MEM),
    ("BPF_LEN", BPF_LEN),
    ("BPF_MSH", BPF_MSH),
    ("BPF_ADD", BPF_ADD),
    ("BPF_SUB", BPF_SUB),
    ("BPF_MUL", BPF_MUL),
    ("BPF_DIV", BPF_DIV),
    ("BPF_OR", BPF_OR),
    ("BPF_AND", BPF_AND),
    ("BPF_LSH", BPF_LSH),
    ("BPF_RSH", BPF_RSH),
    ("BPF_NEG", BPF_NEG),
    ("BPF_MOD", BPF_MOD),
    ("BPF_XOR", BPF_XOR),
    ("BPF_JA", BPF_JA),
    ("BPF_JEQ", BPF_JEQ),
    ("BPF_JGT", BPF_JGT),
    ("BPF_JGE", BPF_JGE),
    ("BPF_JSET", BPF_JSET),
    ("BPF_K", BPF_K),
    ("BPF_X", BPF_X),
    ("BPF_A", BPF_A),
    ("BPF_TAX", BPF_TAX),
    ("BPF_TXA", BPF_TXA),
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::Path;

    /// Compares the values with the defines of pcap/bpf.h.
    #[test]
    fn values_match_the_header_of_libpcap() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let bpf_h =
            std::fs::read_to_string(root.join("upstream-libpcap/pcap/bpf.h")).expect("bpf.h");
        let mut defines = BTreeMap::new();
        for line in bpf_h.lines() {
            let mut words = line.split_whitespace();
            if let (Some("#define"), Some(name), Some(value)) =
                (words.next(), words.next(), words.next())
                && let Some(hex) = value.strip_prefix("0x")
            {
                defines.insert(name, u16::from_str_radix(hex, 16).expect("a number"));
            }
        }
        for (name, value) in NAMES {
            assert_eq!(defines.get(name), Some(&value), "{name}");
        }
        assert!(bpf_h.contains("#define BPF_MEMWORDS 16"));
        for (mask, field) in [
            ("0x07", bpf_class(0xffff)),
            ("0x18", bpf_size(0xffff)),
            ("0xe0", bpf_mode(0xffff)),
            ("0xf0", bpf_op(0xffff)),
            ("0x08", bpf_src(0xffff)),
            ("0x18", bpf_rval(0xffff)),
            ("0xf8", bpf_miscop(0xffff)),
        ] {
            assert_eq!(format!("{field:#04x}"), mask);
        }
    }
}
