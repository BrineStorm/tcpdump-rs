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
// 3. All advertising materials mentioning features or use of this software
//    must display the following acknowledgement:
//	This product includes software developed by the University of
//	California, Berkeley and its contributors.
// 4. Neither the name of the University nor the names of its contributors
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
//	@(#)bpf.c	7.5 (Berkeley) 7/15/91

//! The BPF interpreter and validator, after bpf_filter.c of libpcap.
//!
//! The registers and the arithmetic are `u32` with the wrapping of
//! `uint32_t` in the original.

#![deny(clippy::indexing_slicing)]

use super::bpf::*;

/// The most backward jumps that one packet may take. `ip6 protochain`
/// loops with them.
const MAX_BACKWARD_JUMPS: u32 = 64;

/// The longest program that the interpreter runs, `BPF_MAXINSNS` of
/// bpf_filter.c. It is as long as the longest program that the compiler
/// can make without optimizing.
pub const BPF_MAXINSNS: usize = 3_060_000;

/// The `size` bytes at `x + k` of the packet, or `None` past its end.
fn bytes(p: &[u8], x: u32, k: u32, size: usize) -> Option<&[u8]> {
    let start = usize::try_from(u64::from(x) + u64::from(k)).ok()?;
    p.get(start..start.checked_add(size)?)
}

/// A big-endian value.
fn value(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0, |value, &b| value << 8 | u32::from(b))
}

/// Whether the code is an ALU operation other than negation, which has a
/// code of its own.
fn is_alu_op(code: u16) -> bool {
    bpf_class(code) == BPF_ALU && code & !0xf8 == BPF_ALU && bpf_op(code) != BPF_NEG
}

/// Runs the program on a packet with `wirelen` bytes on the wire, of which
/// `p` has the captured part. Returns the number of bytes to keep, 0 to
/// drop the packet. An unknown instruction, a load past the end of the
/// packet, a division by zero or a jump outside the program drops it.
/// bpf_filter.c, pcap_filter.
pub fn bpf_filter(prog: &[BpfInsn], p: &[u8], wirelen: u32) -> u32 {
    bpf_filter_with_aux_data(prog, p, wirelen, None)
}

/// What the Linux kernel knows of a captured packet beside its bytes, for
/// the special loads of its filters.
#[derive(Clone, Copy, Debug, Default)]
pub struct AuxData {
    /// The `PACKET_` type, such as `PACKET_OUTGOING`.
    pub pkttype: u32,
    /// The index of the interface.
    pub ifindex: u32,
    /// The VLAN tag that the kernel took out, with its priority.
    pub vlan_tci: Option<u32>,
}

impl AuxData {
    /// The value of a special load from the offset `k`, which has the same
    /// value for each size like in the kernel, see
    /// Documentation/networking/filter.rst of Linux. None for another
    /// offset.
    fn load(&self, k: u32) -> Option<u32> {
        match k.checked_sub(SKF_AD_OFF)? {
            SKF_AD_PKTTYPE => Some(self.pkttype),
            SKF_AD_IFINDEX => Some(self.ifindex),
            SKF_AD_VLAN_TAG => Some(self.vlan_tci.unwrap_or_default()),
            SKF_AD_VLAN_TAG_PRESENT => Some(u32::from(self.vlan_tci.is_some())),
            _ => None,
        }
    }
}

/// [`bpf_filter`] with the data of the special loads. The first packets of
/// a capture get the result that the kernel gives for the later ones.
/// bpf_filter.c, pcapint_filter_with_aux_data.
pub fn bpf_filter_with_aux_data(
    prog: &[BpfInsn],
    p: &[u8],
    wirelen: u32,
    aux: Option<&AuxData>,
) -> u32 {
    if prog.is_empty() || prog.len() > BPF_MAXINSNS {
        return 0;
    }
    let mut a: u32 = 0;
    let mut x: u32 = 0;
    let mut mem = [0u32; BPF_MEMWORDS as usize];
    let mut backward_jumps = 0;
    // The index of the next instruction.
    let mut pc: usize = 0;
    loop {
        let Some(insn) = prog.get(pc) else {
            return 0;
        };
        pc += 1;
        let k = insn.k;
        let branch = |taken: bool| usize::from(if taken { insn.jt } else { insn.jf });
        if let Some(aux) = aux
            && insn.code == BPF_LD | BPF_ABS | bpf_size(insn.code)
            && let Some(special) = aux.load(k)
        {
            a = special;
            continue;
        }
        // A load from the packet, `None` past its end.
        let load = match insn.code {
            c if c == BPF_LD | BPF_W | BPF_ABS => Some(bytes(p, 0, k, 4)),
            c if c == BPF_LD | BPF_H | BPF_ABS => Some(bytes(p, 0, k, 2)),
            c if c == BPF_LD | BPF_B | BPF_ABS => Some(bytes(p, 0, k, 1)),
            c if c == BPF_LD | BPF_W | BPF_IND => Some(bytes(p, x, k, 4)),
            c if c == BPF_LD | BPF_H | BPF_IND => Some(bytes(p, x, k, 2)),
            c if c == BPF_LD | BPF_B | BPF_IND => Some(bytes(p, x, k, 1)),
            _ => None,
        };
        if let Some(load) = load {
            match load {
                Some(b) => a = value(b),
                None => return 0,
            }
            continue;
        }
        match insn.code {
            c if c == BPF_RET | BPF_K => return k,
            c if c == BPF_RET | BPF_A => return a,
            c if c == BPF_LD | BPF_W | BPF_LEN => a = wirelen,
            c if c == BPF_LDX | BPF_W | BPF_LEN => x = wirelen,
            c if c == BPF_LDX | BPF_MSH | BPF_B => match bytes(p, 0, k, 1) {
                Some(b) => x = (value(b) & 0xf) << 2,
                None => return 0,
            },
            c if c == BPF_LD | BPF_IMM => a = k,
            c if c == BPF_LDX | BPF_IMM => x = k,
            c if c == BPF_LD | BPF_MEM => match mem.get(k as usize) {
                Some(&m) => a = m,
                None => return 0,
            },
            c if c == BPF_LDX | BPF_MEM => match mem.get(k as usize) {
                Some(&m) => x = m,
                None => return 0,
            },
            c if c == BPF_ST => match mem.get_mut(k as usize) {
                Some(m) => *m = a,
                None => return 0,
            },
            c if c == BPF_STX => match mem.get_mut(k as usize) {
                Some(m) => *m = x,
                None => return 0,
            },
            c if c == BPF_JMP | BPF_JA => {
                // The offset is signed, as "ip6 protochain" jumps back.
                let target = (pc as u32).wrapping_add(k);
                if target as usize >= prog.len() {
                    return 0;
                }
                if (k as i32) < 0 {
                    // A jump to itself never ends.
                    if k as i32 == -1 || backward_jumps >= MAX_BACKWARD_JUMPS {
                        return 0;
                    }
                    backward_jumps += 1;
                }
                pc = target as usize;
            }
            // A branch past the end drops the packet at the next turn.
            c if c == BPF_JMP | BPF_JGT | BPF_K => pc += branch(a > k),
            c if c == BPF_JMP | BPF_JGE | BPF_K => pc += branch(a >= k),
            c if c == BPF_JMP | BPF_JEQ | BPF_K => pc += branch(a == k),
            c if c == BPF_JMP | BPF_JSET | BPF_K => pc += branch(a & k != 0),
            c if c == BPF_JMP | BPF_JGT | BPF_X => pc += branch(a > x),
            c if c == BPF_JMP | BPF_JGE | BPF_X => pc += branch(a >= x),
            c if c == BPF_JMP | BPF_JEQ | BPF_X => pc += branch(a == x),
            c if c == BPF_JMP | BPF_JSET | BPF_X => pc += branch(a & x != 0),
            c if is_alu_op(c) => {
                let operand = if bpf_src(c) == BPF_X { x } else { k };
                match alu(bpf_op(c), a, operand) {
                    Some(result) => a = result,
                    None => return 0,
                }
            }
            c if c == BPF_ALU | BPF_NEG => a = 0u32.wrapping_sub(a),
            c if c == BPF_MISC | BPF_TAX => x = a,
            c if c == BPF_MISC | BPF_TXA => a = x,
            _ => return 0,
        }
    }
}

/// An ALU operation other than negation. `None` for a division by zero
/// and for the reserved operations.
fn alu(op: u16, a: u32, operand: u32) -> Option<u32> {
    Some(match op {
        BPF_ADD => a.wrapping_add(operand),
        BPF_SUB => a.wrapping_sub(operand),
        BPF_MUL => a.wrapping_mul(operand),
        BPF_DIV => a.checked_div(operand)?,
        BPF_MOD => a.checked_rem(operand)?,
        BPF_AND => a & operand,
        BPF_OR => a | operand,
        BPF_XOR => a ^ operand,
        // A shift by 32 bits or more leaves 0.
        BPF_LSH => a.checked_shl(operand).unwrap_or(0),
        BPF_RSH => a.checked_shr(operand).unwrap_or(0),
        _ => return None,
    })
}

/// Whether the instruction is valid on its own. The codes are those that
/// the interpreter runs. bpf_filter.c, pcapint_valid_insn.
pub(super) fn valid_insn(insn: &BpfInsn) -> bool {
    let code = insn.code;
    let k = insn.k;
    if code == BPF_LD | BPF_MEM || code == BPF_LDX | BPF_MEM || code == BPF_ST || code == BPF_STX {
        // A scratch memory register must exist.
        return k < BPF_MEMWORDS;
    }
    if is_alu_op(code) {
        return match (bpf_op(code), bpf_src(code)) {
            // A constant division or modulo by 0 is refused, and so is a
            // constant shift by more than 31 bits.
            (BPF_DIV | BPF_MOD, BPF_K) => k != 0,
            (BPF_LSH | BPF_RSH, BPF_K) => k < 32,
            (op, _) => op <= BPF_XOR,
        };
    }
    if bpf_class(code) == BPF_JMP && code & !0xf8 == BPF_JMP {
        // BPF_JA has no source, so it has a code of its own.
        return matches!(bpf_op(code), BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET)
            || code == BPF_JMP | BPF_JA;
    }
    [
        BPF_RET | BPF_K,
        BPF_RET | BPF_A,
        BPF_LD | BPF_W | BPF_ABS,
        BPF_LD | BPF_H | BPF_ABS,
        BPF_LD | BPF_B | BPF_ABS,
        BPF_LD | BPF_W | BPF_LEN,
        BPF_LDX | BPF_W | BPF_LEN,
        BPF_LD | BPF_W | BPF_IND,
        BPF_LD | BPF_H | BPF_IND,
        BPF_LD | BPF_B | BPF_IND,
        BPF_LDX | BPF_MSH | BPF_B,
        BPF_LD | BPF_IMM,
        BPF_LDX | BPF_IMM,
        BPF_ALU | BPF_NEG,
        BPF_MISC | BPF_TAX,
        BPF_MISC | BPF_TXA,
    ]
    .contains(&code)
}

/// Whether the program is valid. Every instruction must be valid, every
/// jump must land inside the program and the last instruction must be a
/// return. bpf_filter.c, pcapint_validate_filter.
pub fn validate_filter(prog: &[BpfInsn]) -> bool {
    if prog.is_empty() || prog.len() > BPF_MAXINSNS {
        return false;
    }
    let len = prog.len() as u32;
    for (i, insn) in prog.iter().enumerate() {
        if !valid_insn(insn) {
            return false;
        }
        if bpf_class(insn.code) == BPF_JMP {
            let from = i as u32 + 1;
            if bpf_op(insn.code) == BPF_JA {
                // The offset wraps, so a jump back lands inside too, but
                // a jump to itself never ends.
                if from.wrapping_add(insn.k) >= len || insn.k as i32 == -1 {
                    return false;
                }
            } else if from + u32::from(insn.jt) >= len || from + u32::from(insn.jf) >= len {
                return false;
            }
        }
    }
    prog.last()
        .is_some_and(|insn| bpf_class(insn.code) == BPF_RET)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stmt(code: u16, k: u32) -> BpfInsn {
        BpfInsn::stmt(code, k)
    }

    fn jump(code: u16, k: u32, jt: u8, jf: u8) -> BpfInsn {
        BpfInsn::jump(code, k, jt, jf)
    }

    const RET_A: BpfInsn = BpfInsn::stmt(BPF_RET | BPF_A, 0);

    /// Runs a program that ends by returning the accumulator.
    fn run(prog: &[BpfInsn], p: &[u8]) -> u32 {
        let mut prog = prog.to_vec();
        prog.push(RET_A);
        bpf_filter(&prog, p, 1000)
    }

    #[test]
    fn the_special_loads_read_the_aux_data() {
        let tagged = AuxData {
            pkttype: 4,
            ifindex: 0x12345,
            vlan_tci: Some(0x2123),
        };
        // net/core/filter.c of Linux, convert_bpf_extensions, takes the
        // loads of each size.
        for size in [BPF_W, BPF_H, BPF_B] {
            let with = |aux: Option<&AuxData>, k| {
                let prog = [stmt(BPF_LD | size | BPF_ABS, SKF_AD_OFF + k), RET_A];
                bpf_filter_with_aux_data(&prog, &[9; 4], 4, aux)
            };
            assert_eq!(with(Some(&tagged), SKF_AD_PKTTYPE), 4);
            assert_eq!(with(Some(&tagged), SKF_AD_IFINDEX), 0x12345);
            assert_eq!(with(Some(&tagged), SKF_AD_VLAN_TAG), 0x2123);
            assert_eq!(with(Some(&tagged), SKF_AD_VLAN_TAG_PRESENT), 1);
            let plain = AuxData::default();
            assert_eq!(with(Some(&plain), SKF_AD_VLAN_TAG_PRESENT), 0);
            // Other offsets are past the end of the packet, and so is each
            // of them for a packet of a file.
            assert_eq!(with(Some(&tagged), SKF_AD_PKTTYPE + 1), 0);
            assert_eq!(with(None, SKF_AD_IFINDEX), 0);
        }
        // An indexed load reads the packet.
        let prog = [
            stmt(BPF_LD | BPF_W | BPF_IND, SKF_AD_OFF + SKF_AD_IFINDEX),
            RET_A,
        ];
        assert_eq!(
            bpf_filter_with_aux_data(&prog, &[9; 4], 4, Some(&tagged)),
            0
        );
    }

    #[test]
    fn loads_read_big_endian_values_inside_the_packet() {
        let p = [0x12, 0x34, 0x56, 0x78, 0x9a];
        assert_eq!(run(&[stmt(BPF_LD | BPF_W | BPF_ABS, 1)], &p), 0x3456_789a);
        assert_eq!(run(&[stmt(BPF_LD | BPF_H | BPF_ABS, 3)], &p), 0x789a);
        assert_eq!(run(&[stmt(BPF_LD | BPF_B | BPF_ABS, 4)], &p), 0x9a);
        // One byte too far drops the packet.
        assert_eq!(run(&[stmt(BPF_LD | BPF_W | BPF_ABS, 2)], &p), 0);
        assert_eq!(run(&[stmt(BPF_LD | BPF_H | BPF_ABS, 4)], &p), 0);
        assert_eq!(run(&[stmt(BPF_LD | BPF_B | BPF_ABS, 5)], &p), 0);
        assert_eq!(run(&[stmt(BPF_LD | BPF_W | BPF_ABS, u32::MAX)], &p), 0);
        // The VLAN loads of Linux have no data outside the kernel.
        let vlan = SKF_AD_OFF + SKF_AD_VLAN_TAG_PRESENT;
        assert_eq!(run(&[stmt(BPF_LD | BPF_B | BPF_ABS, vlan)], &p), 0);
        // X + k must not wrap around.
        let indexed = |size, x, k| {
            run(
                &[stmt(BPF_LDX | BPF_IMM, x), stmt(BPF_LD | size | BPF_IND, k)],
                &p,
            )
        };
        assert_eq!(indexed(BPF_W, 1, 0), 0x3456_789a);
        assert_eq!(indexed(BPF_H, 2, 1), 0x789a);
        assert_eq!(indexed(BPF_B, 2, 2), 0x9a);
        assert_eq!(indexed(BPF_B, 2, 3), 0);
        assert_eq!(indexed(BPF_B, u32::MAX, 1), 0);
        assert_eq!(indexed(BPF_H, 1, u32::MAX), 0);
        assert_eq!(indexed(BPF_W, u32::MAX - 1, 2), 0);
        // ldxb 4*([k]&0xf), the length of an IPv4 header.
        let msh = [
            stmt(BPF_LDX | BPF_MSH | BPF_B, 0),
            stmt(BPF_MISC | BPF_TXA, 0),
        ];
        assert_eq!(run(&msh, &[0x46]), 24);
        assert_eq!(run(&msh, &[]), 0);
        // The lengths come from the wire.
        assert_eq!(run(&[stmt(BPF_LD | BPF_W | BPF_LEN, 0)], &p), 1000);
        let ldx_len = [
            stmt(BPF_LDX | BPF_W | BPF_LEN, 0),
            stmt(BPF_MISC | BPF_TXA, 0),
        ];
        assert_eq!(run(&ldx_len, &p), 1000);
    }

    #[test]
    fn scratch_memory_has_sixteen_words() {
        let prog = [
            stmt(BPF_LD | BPF_IMM, 7),
            stmt(BPF_ST, 15),
            stmt(BPF_LDX | BPF_MEM, 15),
            stmt(BPF_STX, 0),
            stmt(BPF_LD | BPF_MEM, 0),
        ];
        assert_eq!(run(&prog, &[]), 7);
        for code in [BPF_ST, BPF_STX, BPF_LD | BPF_MEM, BPF_LDX | BPF_MEM] {
            assert_eq!(run(&[stmt(BPF_LD | BPF_IMM, 1), stmt(code, 16)], &[]), 0);
        }
    }

    #[test]
    fn arithmetic_wraps_like_uint32_t() {
        let with_k = |op, a, k| {
            run(
                &[stmt(BPF_LD | BPF_IMM, a), stmt(BPF_ALU | op | BPF_K, k)],
                &[],
            )
        };
        let with_x = |op, a, x| {
            run(
                &[
                    stmt(BPF_LD | BPF_IMM, a),
                    stmt(BPF_LDX | BPF_IMM, x),
                    stmt(BPF_ALU | op | BPF_X, 0),
                ],
                &[],
            )
        };
        for f in [with_k, with_x] {
            assert_eq!(f(BPF_ADD, u32::MAX, 2), 1);
            assert_eq!(f(BPF_SUB, 1, 2), u32::MAX);
            assert_eq!(f(BPF_MUL, 0x8000_0001, 2), 2);
            assert_eq!(f(BPF_DIV, 7, 2), 3);
            assert_eq!(f(BPF_MOD, 7, 2), 1);
            // A division by zero drops the packet.
            assert_eq!(f(BPF_DIV, 7, 0), 0);
            assert_eq!(f(BPF_MOD, 7, 0), 0);
            assert_eq!(f(BPF_AND, 0b1100, 0b1010), 0b1000);
            assert_eq!(f(BPF_OR, 0b1100, 0b1010), 0b1110);
            assert_eq!(f(BPF_XOR, 0b1100, 0b1010), 0b0110);
            assert_eq!(f(BPF_LSH, 1, 31), 0x8000_0000);
            assert_eq!(f(BPF_LSH, 1, 32), 0);
            assert_eq!(f(BPF_RSH, 0x8000_0000, 31), 1);
            assert_eq!(f(BPF_RSH, u32::MAX, 32), 0);
            // Operations 0xb0 to 0xf0 are reserved.
            assert_eq!(f(0xb0, 1, 1), 0);
        }
        // Negation has no source, so the code with BPF_X is unknown.
        assert_eq!(with_k(BPF_NEG, 1, 0), u32::MAX);
        assert_eq!(with_k(BPF_NEG, 0x8000_0000, 0), 0x8000_0000);
        assert_eq!(with_x(BPF_NEG, 1, 0), 0);
    }

    #[test]
    fn jumps_take_the_branch_of_the_condition() {
        // Returns 1 if the condition is true for A = 5 and X = 3, else 2.
        let cond = |code, k| {
            bpf_filter(
                &[
                    stmt(BPF_LD | BPF_IMM, 5),
                    stmt(BPF_LDX | BPF_IMM, 3),
                    jump(BPF_JMP | code, k, 0, 1),
                    stmt(BPF_RET | BPF_K, 1),
                    stmt(BPF_RET | BPF_K, 2),
                ],
                &[],
                0,
            )
        };
        assert_eq!(cond(BPF_JGT | BPF_K, 4), 1);
        assert_eq!(cond(BPF_JGT | BPF_K, 5), 2);
        assert_eq!(cond(BPF_JGE | BPF_K, 5), 1);
        assert_eq!(cond(BPF_JGE | BPF_K, 6), 2);
        assert_eq!(cond(BPF_JEQ | BPF_K, 5), 1);
        assert_eq!(cond(BPF_JEQ | BPF_K, 4), 2);
        assert_eq!(cond(BPF_JSET | BPF_K, 4), 1);
        assert_eq!(cond(BPF_JSET | BPF_K, 2), 2);
        assert_eq!(cond(BPF_JGT | BPF_X, 0), 1);
        assert_eq!(cond(BPF_JGE | BPF_X, 0), 1);
        assert_eq!(cond(BPF_JEQ | BPF_X, 0), 2);
        assert_eq!(cond(BPF_JSET | BPF_X, 0), 1);
        // A branch past the end drops the packet.
        let past = [jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 1), RET_A];
        assert_eq!(bpf_filter(&past, &[], 0), 0);
        // A program that runs out of instructions drops it too.
        assert_eq!(bpf_filter(&[stmt(BPF_LD | BPF_IMM, 1)], &[], 0), 0);
        assert_eq!(bpf_filter(&[], &[], 0), 0);
    }

    #[test]
    fn unconditional_jumps_may_go_back_a_limited_number_of_times() {
        // M[0] counts the passes, which end when it reaches the limit.
        let looping = |limit| {
            bpf_filter(
                &[
                    stmt(BPF_LD | BPF_MEM, 0),
                    stmt(BPF_ALU | BPF_ADD | BPF_K, 1),
                    stmt(BPF_ST, 0),
                    jump(BPF_JMP | BPF_JGE | BPF_K, limit, 1, 0),
                    stmt(BPF_JMP | BPF_JA, (-5i32) as u32),
                    RET_A,
                ],
                &[],
                0,
            )
        };
        // The first pass and 64 jumps back make 65 passes.
        assert_eq!(looping(65), 65);
        assert_eq!(looping(66), 0);
        let forward = [stmt(BPF_JMP | BPF_JA, 1), RET_A, stmt(BPF_RET | BPF_K, 9)];
        assert_eq!(bpf_filter(&forward, &[], 0), 9);
        let itself = [stmt(BPF_JMP | BPF_JA, u32::MAX), RET_A];
        assert_eq!(bpf_filter(&itself, &[], 0), 0);
        let outside = [stmt(BPF_JMP | BPF_JA, 1), RET_A];
        assert_eq!(bpf_filter(&outside, &[], 0), 0);
        let before = [stmt(BPF_JMP | BPF_JA, (-2i32) as u32), RET_A];
        assert_eq!(bpf_filter(&before, &[], 0), 0);
    }

    #[test]
    fn the_valid_codes_are_the_codes_that_run() {
        // With A = X = 1, k = 1 and an 8-byte packet, every code that the
        // interpreter knows goes on to the return of 1, and every other
        // code drops the packet. Jumps are checked below.
        for code in (0..=0xffffu16).filter(|&code| bpf_class(code) != BPF_JMP) {
            let prog = [
                stmt(BPF_LD | BPF_IMM, 1),
                stmt(BPF_LDX | BPF_IMM, 1),
                stmt(code, 1),
                stmt(BPF_RET | BPF_K, 1),
            ];
            let runs = bpf_filter(&prog, &[0; 8], 8) == 1;
            assert_eq!(valid_insn(&stmt(code, 1)), runs, "{code:#x}");
        }
        assert!(!valid_insn(&stmt(BPF_ST, 16)));
        assert!(!valid_insn(&stmt(BPF_LDX | BPF_MEM, 16)));
        assert!(!valid_insn(&stmt(BPF_ALU | BPF_DIV | BPF_K, 0)));
        assert!(!valid_insn(&stmt(BPF_ALU | BPF_MOD | BPF_K, 0)));
        assert!(valid_insn(&stmt(BPF_ALU | BPF_DIV | BPF_X, 0)));
        assert!(!valid_insn(&stmt(BPF_ALU | BPF_LSH | BPF_K, 32)));
        assert!(valid_insn(&stmt(BPF_ALU | BPF_RSH | BPF_K, 31)));
        assert!(valid_insn(&stmt(BPF_ALU | BPF_LSH | BPF_X, 32)));
        for code in [BPF_JA, BPF_JEQ, BPF_JGT, BPF_JGE, BPF_JSET] {
            assert!(valid_insn(&stmt(BPF_JMP | code, 0)), "{code:#x}");
        }
        for code in [BPF_JEQ, BPF_JGT, BPF_JGE, BPF_JSET] {
            assert!(valid_insn(&stmt(BPF_JMP | code | BPF_X, 0)), "{code:#x}");
        }
        assert!(!valid_insn(&stmt(BPF_JMP | BPF_JA | BPF_X, 0)));
        assert!(!valid_insn(&stmt(BPF_JMP | 0x50, 0)));
        assert!(!valid_insn(&stmt(BPF_JMP | BPF_JEQ | 0x100, 0)));
    }

    #[test]
    fn valid_programs_jump_inside_and_end_with_a_return() {
        let ret = stmt(BPF_RET | BPF_K, 0);
        assert!(validate_filter(&[ret]));
        assert!(!validate_filter(&[]));
        assert!(!validate_filter(&[stmt(BPF_LD | BPF_IMM, 0)]));
        assert!(!validate_filter(&[stmt(BPF_ST, 16), ret]));
        let jeq = |jt, jf| jump(BPF_JMP | BPF_JEQ | BPF_K, 0, jt, jf);
        assert!(validate_filter(&[jeq(0, 1), ret, ret]));
        assert!(!validate_filter(&[jeq(2, 0), ret, ret]));
        assert!(!validate_filter(&[jeq(0, 2), ret, ret]));
        let ja = |k: i32| stmt(BPF_JMP | BPF_JA, k as u32);
        assert!(validate_filter(&[ret, ja(-2), ret]));
        assert!(!validate_filter(&[ret, ja(-3), ret]));
        assert!(!validate_filter(&[ret, ja(-1), ret]));
        assert!(!validate_filter(&[ja(1), ret]));
    }
}
